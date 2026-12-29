use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use sweeproute_fee_terms::parse_json_body;
use worker::*;

pub(crate) fn err_validation_json(
    _env: &Env,
    msg: impl Into<String>,
    field_errors: BTreeMap<String, String>,
) -> Result<Response> {
    crate::with_security_headers(
        Response::from_json(&serde_json::json!({
            "error": msg.into(),
            "fieldErrors": field_errors
        }))?
        .with_status(400),
    )
}

pub(crate) fn err_field_json(env: &Env, field: &str, msg: impl Into<String>) -> Result<Response> {
    let message = msg.into();
    let mut field_errors = BTreeMap::new();
    field_errors.insert(field.to_string(), message.clone());
    err_validation_json(env, message, field_errors)
}

pub(crate) async fn read_json_body<T: DeserializeOwned>(
    req: &mut Request,
    env: &Env,
) -> Result<std::result::Result<T, Response>> {
    let bytes = match req.bytes().await {
        Ok(b) => b,
        Err(_) => {
            return Ok(Err(err_field_json(
                env,
                "body",
                "failed to read request body",
            )?));
        }
    };
    match parse_json_body::<T>(&bytes) {
        Ok(parsed) => Ok(Ok(parsed)),
        Err(e) => Ok(Err(err_validation_json(env, e.message, e.field_errors)?)),
    }
}

/// The one query-parameter reader (hand-rolled list row 32):
/// first value for `name`, owned. Both routing sites used to
/// hand-roll `query_pairs().find(...)` separately.
pub(crate) fn query_param(url: &worker::Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}
