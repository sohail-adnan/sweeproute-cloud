//! Authenticated payment handlers: predict, fee-preview, invoices, calldata.

use std::sync::Arc;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use serde_json::{json, Value};
use sweeproute_core::evm::{format_eip55, parse_address, ZERO_ADDRESS};
use sweeproute_core::invoice_idempotency::validate_idempotency_key;
use sweeproute_core::{find_chain, MAX_BATCH_SIZE, SUPPORTED_CHAINS};
use sweeproute_fee_terms::{
    calldata_sweep_many_response, calldata_sweep_response, ensure_invoice_sweepable,
    fee_preview_response, invoice_idempotency_fingerprint_with_webhook, invoice_response,
    predict_response, terms_from_snapshot, validate_webhook_input, BuiltTerms, CreateInvoiceReq,
    FeePreviewReq, PredictReq, SweepItemInput, SweepManyReq, SweepReq,
};

use crate::helpers::init_hash;
use crate::{
    api_err, api_field_err, build_from_caller, check_api_auth, resolve_factory, ApiError, AppState,
    ValidatedJson,
};

pub(crate) async fn health(State(state): State<Arc<AppState>>) -> Result<Json<Value>, ApiError> {
    state
        .db
        .health_check()
        .await
        .map_err(|_| api_err(StatusCode::SERVICE_UNAVAILABLE, "database unavailable"))?;
    Ok(Json(json!({ "status": "ok" })))
}

pub(crate) async fn list_chains(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<&'static [sweeproute_core::ChainConfig]>, ApiError> {
    check_api_auth(&headers, &state)?;
    Ok(Json(SUPPORTED_CHAINS))
}

pub(crate) async fn predict(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(body): ValidatedJson<PredictReq>,
) -> Result<Json<Value>, ApiError> {
    check_api_auth(&headers, &state)?;
    let (factory, built) = build_from_caller(&state, body.chain_id, &body.terms).await?;
    Ok(Json(predict_response(body.chain_id, &factory, &built)))
}

pub(crate) async fn fee_preview(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(body): ValidatedJson<FeePreviewReq>,
) -> Result<Json<Value>, ApiError> {
    check_api_auth(&headers, &state)?;
    if find_chain(body.chain_id).is_none() {
        return Err(api_field_err(
            "chainId",
            format!("unsupported chainId: {}", body.chain_id),
        ));
    }
    let recipient = match body.recipient.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => parse_address(s).map_err(|e| api_field_err("recipient", e.to_string()))?,
        None => ZERO_ADDRESS,
    };
    let operator_collector = match body
        .operator_collector
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        Some(s) => {
            parse_address(s).map_err(|e| api_field_err("operatorCollector", e.to_string()))?
        }
        None => ZERO_ADDRESS,
    };
    let stored = state
        .db
        .get_policy(
            body.chain_id,
            &format_eip55(&operator_collector),
            &format_eip55(&recipient),
        )
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    fee_preview_response(
        body.chain_id,
        &body.amount,
        &format_eip55(&operator_collector),
        &format_eip55(&recipient),
        stored,
    )
    .map(Json)
    .map_err(|e| api_field_err("amount", e))
}

pub(crate) async fn create_invoice(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(body): ValidatedJson<CreateInvoiceReq>,
) -> Result<Json<Value>, ApiError> {
    check_api_auth(&headers, &state)?;
    // Webhook destination validated before any row is written (C22.E1).
    let webhook =
        validate_webhook_input(body.webhook_url.as_deref(), body.webhook_secret.as_deref())
            .map_err(|e| api_field_err("webhookUrl", e))?;
    // Merchant-key idempotency (C10): invalid key rejected before any row.
    let mut key_values = headers.get_all("idempotency-key").iter();
    let raw_key = match (key_values.next(), key_values.next()) {
        (None, None) => None,
        (Some(value), None) => Some(value.to_str().map_err(|_| {
            api_err(
                StatusCode::BAD_REQUEST,
                "Idempotency-Key must be printable ASCII without whitespace",
            )
        })?),
        _ => {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "Idempotency-Key must be supplied at most once",
            ));
        }
    };
    let idempotency_key =
        validate_idempotency_key(raw_key).map_err(|e| api_field_err("idempotencyKey", e))?;
    let (_factory, built) = build_from_caller(&state, body.chain_id, &body.terms).await?;
    let fingerprint =
        invoice_idempotency_fingerprint_with_webhook(&built.snapshot, webhook.as_ref());
    if let Some(key) = idempotency_key.as_deref() {
        if let Some((snapshot, stored_fingerprint)) = state
            .db
            .get_invoice_by_idempotency_key(key)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
        {
            return match sweeproute_core::invoice_idempotency::decide_idempotency(
                stored_fingerprint.as_deref(),
                &fingerprint,
            ) {
                sweeproute_core::invoice_idempotency::IdempotencyDecision::Replay => {
                    let mut value = invoice_response(&snapshot);
                    if let Some(obj) = value.as_object_mut() {
                        obj.insert("idempotentReplay".to_string(), json!(true));
                    }
                    Ok(Json(value))
                }
                _ => Err(api_err(
                    StatusCode::CONFLICT,
                    "Idempotency-Key already used with a different payload",
                )),
            };
        }
    }
    if let Some(existing) = state
        .db
        .get_invoice_by_chain_order(built.snapshot.chain_id, &built.snapshot.order_id)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    {
        return match sweeproute_fee_terms::decide_invoice_creation(Some(&existing), &built.snapshot)
        {
            sweeproute_fee_terms::InvoiceCreateDecision::ReturnExisting => {
                if idempotency_key.is_some() {
                    let result = state
                        .db
                        .create_invoice(
                            &built.snapshot,
                            idempotency_key
                                .as_deref()
                                .map(|key| (key, fingerprint.as_str())),
                            webhook.as_ref(),
                        )
                        .await
                        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
                        .map_err(|conflict| api_err(StatusCode::CONFLICT, conflict))?;
                    let (snapshot, replay) = result;
                    let mut value = invoice_response(&snapshot);
                    if let Some(obj) = value.as_object_mut() {
                        obj.insert("idempotentReplay".to_string(), json!(replay));
                    }
                    return Ok(Json(value));
                }
                let value = invoice_response(&existing);
                Ok(Json(value))
            }
            sweeproute_fee_terms::InvoiceCreateDecision::Conflict(msg) => {
                Err(api_err(StatusCode::CONFLICT, msg))
            }
            sweeproute_fee_terms::InvoiceCreateDecision::Create => Err(api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invoice lookup returned an inconsistent result",
            )),
        };
    }
    ensure_invoice_sweepable(body.chain_id, &built)
        .map_err(|e| api_field_err("terms.minGrossAmount", e))?;
    match state
        .db
        .create_invoice(
            &built.snapshot,
            idempotency_key
                .as_deref()
                .map(|key| (key, fingerprint.as_str())),
            webhook.as_ref(),
        )
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
    {
        Ok((snapshot, replay)) => {
            let mut value = invoice_response(&snapshot);
            if idempotency_key.is_some() {
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("idempotentReplay".to_string(), json!(replay));
                }
            }
            Ok(Json(value))
        }
        Err(conflict) => Err(api_err(StatusCode::CONFLICT, conflict)),
    }
}

pub(crate) async fn list_invoices(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_api_auth(&headers, &state)?;
    let invoices = state
        .db
        .list_invoices(100)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(json!({
        "invoices": invoices.iter().map(invoice_response).collect::<Vec<_>>()
    })))
}

pub(crate) fn parse_min_net(raw: Option<&str>) -> Result<u128, ApiError> {
    match raw.filter(|s| !s.trim().is_empty()) {
        Some(s) => s
            .trim()
            .parse()
            .map_err(|_| api_field_err("item.minNetAmount", "invalid minNetAmount")),
        None => Ok(0),
    }
}

pub(crate) async fn build_sweep_item(
    state: &AppState,
    chain_id: u64,
    item: &SweepItemInput,
) -> Result<([u8; 20], BuiltTerms, u128), ApiError> {
    let min_net_amount = parse_min_net(item.min_net_amount.as_deref())?;
    match (&item.terms, &item.invoice_id) {
        (Some(caller), None) => {
            let (factory, built) = build_from_caller(state, chain_id, caller).await?;
            Ok((factory, built, min_net_amount))
        }
        (None, Some(invoice_id)) => {
            let factory = resolve_factory(state, chain_id)?;
            let snapshot = state
                .db
                .get_invoice_by_salt(invoice_id.trim())
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?
                .ok_or_else(|| {
                    api_err(
                        StatusCode::NOT_FOUND,
                        format!("invoice not found: {invoice_id}"),
                    )
                })?;
            if snapshot.chain_id != chain_id {
                return Err(api_field_err(
                    "chainId",
                    format!(
                        "invoice chainId {} does not match requested chainId {chain_id}",
                        snapshot.chain_id
                    ),
                ));
            }
            let built = terms_from_snapshot(&factory, &init_hash(state)?, &snapshot)
                .map_err(|e| api_field_err("item.invoiceId", e))?;
            Ok((factory, built, min_net_amount))
        }
        _ => Err(api_field_err(
            "item",
            "exactly one of terms / invoiceId is required per sweep item",
        )),
    }
}

pub(crate) async fn calldata_sweep(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(body): ValidatedJson<SweepReq>,
) -> Result<Json<Value>, ApiError> {
    check_api_auth(&headers, &state)?;
    let (factory, built, min_net_amount) =
        build_sweep_item(&state, body.chain_id, &body.item).await?;
    calldata_sweep_response(body.chain_id, &factory, &built, min_net_amount)
        .map(Json)
        .map_err(|e| api_field_err("item", e))
}

pub(crate) async fn calldata_sweep_many(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(body): ValidatedJson<SweepManyReq>,
) -> Result<Json<Value>, ApiError> {
    check_api_auth(&headers, &state)?;
    if body.items.is_empty() {
        return Err(api_field_err("items", "items cannot be empty"));
    }
    if body.items.len() > MAX_BATCH_SIZE {
        return Err(api_field_err(
            "items",
            format!("batch size exceeds MAX_BATCH_SIZE={MAX_BATCH_SIZE}"),
        ));
    }
    let factory = resolve_factory(&state, body.chain_id)?;
    let mut parsed = Vec::with_capacity(body.items.len());
    for item in &body.items {
        let (_item_factory, built, min_net_amount) =
            build_sweep_item(&state, body.chain_id, item).await?;
        parsed.push((built, min_net_amount));
    }
    calldata_sweep_many_response(body.chain_id, &factory, &parsed)
        .map(Json)
        .map_err(|e| api_field_err("items", e))
}
