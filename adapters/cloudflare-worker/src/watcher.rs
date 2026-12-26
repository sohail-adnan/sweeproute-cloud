//! Scheduled-watcher RPC and HMAC webhook helpers for the Worker.

use worker::*;

pub(crate) fn rpc_url_for_chain(env: &Env, chain_id: u64) -> Option<String> {
    let key = match chain_id {
        8453 => "BASE_RPC_URL",
        84532 => "BASE_SEPOLIA_RPC_URL",
        56 => "BSC_RPC_URL",
        97 => "BSC_TESTNET_RPC_URL",
        _ => return None,
    };
    env.var(key)
        .ok()
        .map(|v| v.to_string())
        .filter(|s| !s.trim().is_empty())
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
    if !(200..300).contains(&status) {
        return Err(Error::RustError(format!(
            "webhook rejected or redirected (HTTP {status})"
        )));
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
