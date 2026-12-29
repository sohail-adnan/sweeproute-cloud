//! Durable webhook outbox: enqueue SQL, HMAC sender, retrying dispatch.

use worker::*;

pub(crate) const ENQUEUE_WEBHOOK_DELIVERY_SQL: &str = r#"
    INSERT INTO webhook_deliveries
        (id, invoice_id, destination_url, event_type, payload_json, signature_header,
         status, attempts, next_attempt_at_unix, created_at_unix)
    SELECT ?1, ?2, ?3, ?4, ?5, ?6, 'pending', 0, ?7, ?7
    FROM invoices WHERE id = ?2 AND status IN ('pending', 'confirming')
    ON CONFLICT(id) DO NOTHING
"#;
const SELECT_WEBHOOK_DELIVERIES_SQL: &str = r#"
    SELECT id, invoice_id, destination_url, event_type, payload_json, signature_header, attempts
    FROM webhook_deliveries
    WHERE (status = 'pending' AND next_attempt_at_unix <= ?1)
       OR (status = 'sending' AND lease_until_unix <= ?1)
    ORDER BY next_attempt_at_unix, created_at_unix, id LIMIT 100
"#;
const CLAIM_WEBHOOK_DELIVERY_SQL: &str = r#"
    UPDATE webhook_deliveries
    SET status = 'sending', attempts = attempts + 1, lease_until_unix = ?2
    WHERE id = ?1 AND ((status = 'pending' AND next_attempt_at_unix <= ?3)
       OR (status = 'sending' AND lease_until_unix <= ?3))
"#;
const MARK_WEBHOOK_DELIVERY_SENT_SQL: &str = r#"
    UPDATE webhook_deliveries SET status = 'delivered',
        lease_until_unix = NULL, delivered_at_unix = ?2
    WHERE id = ?1 AND status = 'sending'
"#;
const RETRY_WEBHOOK_DELIVERY_SQL: &str = r#"
    UPDATE webhook_deliveries SET status = 'pending',
        lease_until_unix = NULL, next_attempt_at_unix = ?2
    WHERE id = ?1 AND status = 'sending'
"#;

pub(crate) async fn post_hmac_webhook(
    url: &str,
    delivery: &sweeproute_core::payment_plane::WebhookEvent,
) -> Result<()> {
    // The one outbound webhook sender: strict shared SSRF validator,
    // manual redirects, non-2xx is a failed delivery (never follow a
    // redirect into an unvalidated destination).
    let parsed = sweeproute_core::webhook_url::validate_webhook_url(url)
        .map_err(|e| Error::RustError(format!("refusing unsafe webhook URL: {e}")))?;
    let url = parsed.as_str();
    let headers = Headers::new();
    headers.set("Content-Type", "application/json")?;
    headers.set("User-Agent", crate::sweep_phase::RELAYER_USER_AGENT)?;
    headers.set("X-SweepRoute-Signature", &delivery.signature_header)?;
    headers.set("X-SweepRoute-Event", &delivery.event_type)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_redirect(RequestRedirect::Manual)
        .with_body(Some(delivery.payload_json.clone().into()));
    let req = Request::new_with_init(url, &init)?;
    let resp = Fetch::Request(req).send().await?;
    let status = resp.status_code();
    if !webhook_response_is_success(status) {
        return Err(Error::RustError(format!(
            "webhook rejected or redirected (HTTP {status})"
        )));
    }
    Ok(())
}

fn webhook_response_is_success(status: u16) -> bool {
    (200..300).contains(&status)
}

#[cfg(test)]
mod webhook_tests {
    use super::webhook_response_is_success;

    #[test]
    fn redirects_and_non_2xx_statuses_are_failed_deliveries() {
        for status in [199, 300, 301, 302, 307, 308, 400, 500] {
            assert!(!webhook_response_is_success(status), "status {status}");
        }
        assert!(webhook_response_is_success(200));
        assert!(webhook_response_is_success(299));
    }
}

#[derive(serde::Deserialize)]
struct WebhookDeliveryRow {
    id: String,
    invoice_id: String,
    destination_url: String,
    event_type: String,
    payload_json: String,
    signature_header: String,
    attempts: i64,
}

/// Sends persisted events at least once; receivers deduplicate by the signed event ID.
pub(crate) async fn dispatch_webhook_outbox(db: &D1Database, now_unix: u64) -> Result<()> {
    let rows = db
        .prepare(SELECT_WEBHOOK_DELIVERIES_SQL)
        .bind(&[(now_unix as f64).into()])?
        .all()
        .await?
        .results::<WebhookDeliveryRow>()?;

    for row in rows {
        let lease_until = now_unix.saturating_add(300);
        let claim = db
            .prepare(CLAIM_WEBHOOK_DELIVERY_SQL)
            .bind(&[
                row.id.clone().into(),
                (lease_until as f64).into(),
                (now_unix as f64).into(),
            ])?
            .run()
            .await?;
        if claim.meta()?.and_then(|meta| meta.changes).unwrap_or(0) == 0 {
            continue;
        }

        let delivery = sweeproute_core::payment_plane::WebhookEvent {
            event_id: row.id.clone(),
            event_type: row.event_type,
            invoice_id: row.invoice_id,
            payload_json: row.payload_json,
            signature_header: row.signature_header,
        };
        match post_hmac_webhook(&row.destination_url, &delivery).await {
            Ok(()) => {
                db.prepare(MARK_WEBHOOK_DELIVERY_SENT_SQL)
                    .bind(&[row.id.into(), (now_unix as f64).into()])?
                    .run()
                    .await?;
            }
            Err(_) => {
                let attempt = (row.attempts.max(0) as u32).saturating_add(1);
                let shift = attempt.saturating_sub(1).min(11);
                let retry_delay = 60u64
                    .saturating_mul(1u64 << shift)
                    .min(sweeproute_core::edge::SECONDS_PER_DAY);
                db.prepare(RETRY_WEBHOOK_DELIVERY_SQL)
                    .bind(&[
                        row.id.into(),
                        (now_unix.saturating_add(retry_delay) as f64).into(),
                    ])?
                    .run()
                    .await?;
                console_log!("webhook delivery failed; retry scheduled");
            }
        }
    }
    Ok(())
}
