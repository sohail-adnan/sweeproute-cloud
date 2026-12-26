//! Scheduled-watcher RPC and HMAC webhook helpers for the Worker.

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

pub(crate) fn rpc_url_for_chain(env: &Env, chain_id: u64) -> Option<String> {
    let key = match chain_id {
        8453 => "BASE_RPC_URL",
        84532 => "BASE_SEPOLIA_RPC_URL",
        56 => "BSC_RPC_URL",
        97 => "BSC_TESTNET_RPC_URL",
        _ => return None,
    };
    // Secret first: an RPC URL carrying an API key belongs in
    // `wrangler secret put <CHAIN>_RPC_URL`, not in wrangler.toml [vars].
    // The deploy gate (scripts/verify_wrangler_config.py) attests the
    // secret name when the [vars] value is empty.
    let raw = env
        .secret(key)
        .ok()
        .map(|v| v.to_string())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env.var(key)
                .ok()
                .map(|v| v.to_string())
                .filter(|s| !s.trim().is_empty())
        })?;
    validate_outbound_url(&raw).then_some(raw)
}

/// Outbound RPC/relayer endpoints use the same shared SSRF policy as
/// webhooks (public HTTPS, no obfuscated/internal hosts). The only
/// exception is an exact local testnet endpoint: `http://127.0.0.1[:port]`
/// or `http://localhost[:port]` with no userinfo — prefix lookalikes such
/// as `http://localhost.evil.example` do not match.
pub(crate) fn validate_outbound_url(raw: &str) -> bool {
    if sweeproute_core::webhook_url::validate_webhook_url(raw).is_ok() {
        return true;
    }
    for prefix in ["http://127.0.0.1", "http://localhost"] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            let rest = rest.strip_prefix(':').map_or(rest, |after_colon| {
                let digits = after_colon
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>();
                if digits.is_empty() {
                    rest
                } else {
                    &after_colon[digits.len()..]
                }
            });
            return rest.is_empty() || rest.starts_with('/');
        }
    }
    false
}

pub(crate) async fn worker_rpc_call(
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    let headers = Headers::new();
    headers.set("Content-Type", "application/json")?;
    let body = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
        .to_string();
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));
    let req = Request::new_with_init(rpc_url, &init)?;
    let mut resp = Fetch::Request(req).send().await?;
    let val: serde_json::Value = resp.json().await?;
    if let Some(err) = val.get("error") {
        return Err(Error::RustError(format!("RPC error ({method}): {err}")));
    }
    val.get("result")
        .cloned()
        .ok_or_else(|| Error::RustError(format!("RPC missing result ({method})")))
}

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
                let retry_delay = 60u64.saturating_mul(1u64 << shift).min(86_400);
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

#[derive(serde::Deserialize)]
pub(crate) struct ScheduledInvoiceRow {
    pub(crate) id: String,
    pub(crate) chain_id: i64,
    pub(crate) deposit_address: String,
    pub(crate) token_address: String,
    pub(crate) expected_amount: String,
    pub(crate) confirmations_required: i64,
    pub(crate) status: String,
    pub(crate) webhook_url: Option<String>,
    pub(crate) webhook_secret: Option<String>,
}

#[derive(serde::Deserialize)]
pub(crate) struct ActiveEventRow {
    pub(crate) amount: String,
    pub(crate) block_number: i64,
}
