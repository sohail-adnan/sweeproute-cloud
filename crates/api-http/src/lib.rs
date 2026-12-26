//! Shared portable `axum` router for `sweeproute-cloud`.
//! Zero private keys, pinned factories/tokens, authenticated endpoints, strict CORS.
//!
//! Fee terms come from one source only: the stored policy for
//! `(chainId, operatorCollector, recipient)`, or the launch default when no
//! policy is stored. Caller-supplied fee fields are accepted for wire
//! compatibility but never used. Predict, fee-preview, invoice creation and
//! sweep calldata all resolve through `sweeproute-fee-terms`, the same
//! builder the Cloudflare Worker uses, so both adapters return
//! byte-for-byte identical salt, deposit address, invoice terms and calldata
//! for the same order and stored policy. Invoice creation persists the
//! resolved terms; calldata by `invoiceId` rebuilds from that snapshot, so a
//! later policy change never alters an existing invoice.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    http::StatusCode,
    middleware,
    routing::{get, post},
    Json, Router,
};
use serde_json::Value;
use sweeproute_core::{cors::CorsAllowlist, payment_plane::RateLimiter};
use tower_http::trace::TraceLayer;

mod cors_middleware;

use cors_middleware::strict_cors;

mod admin;
mod handlers;
mod helpers;
mod store;

pub(crate) use admin::{
    admin_css, admin_html, admin_js, create_operator, get_policy, list_audit_log, list_deployments,
    list_operators, upsert_deployment, upsert_policy,
};
#[cfg(test)]
pub(crate) use admin::{UpsertPolicyReq, ADMIN_CSS, ADMIN_HTML, ADMIN_JS};
pub(crate) use handlers::{
    calldata_sweep, calldata_sweep_many, create_invoice, fee_preview, health, list_chains,
    list_invoices, predict,
};
#[cfg(test)]
pub(crate) use helpers::ct_eq;
pub(crate) use helpers::{
    api_err, build_from_caller, check_api_auth, check_bearer, resolve_factory,
};
pub use store::{BoxFuture, CloudStore};

pub struct AppState {
    pub db: Arc<dyn CloudStore>,
    pub admin_token: String,
    pub api_token: String,
    pub allowed_origin: Option<String>,
    pub init_code_hash: String,
    pub factories: HashMap<u64, String>,
    pub pinned_tokens: HashMap<u64, (String, u8)>,
    pub rate_limiter: Arc<Mutex<RateLimiter>>,
}

pub fn build_router(state: Arc<AppState>) -> Router {
    // Strict CORS (CONTRACTS.md C4.R4/C4.E3): exact allowlist only, never a
    // wildcard, never credentials. `allowed_origin` holds the raw
    // comma-separated `ALLOWED_ORIGIN` value.
    let cors_allowlist = Arc::new(CorsAllowlist::parse(state.allowed_origin.as_deref()));

    Router::new()
        .route("/health", get(health))
        .route("/chains", get(list_chains))
        .route("/predict", post(predict))
        .route("/fee-preview", post(fee_preview))
        .route("/calldata/sweep", post(calldata_sweep))
        .route("/calldata/sweep-many", post(calldata_sweep_many))
        .route("/v1/invoices", get(list_invoices).post(create_invoice))
        .route(
            "/admin/operators",
            get(list_operators).post(create_operator),
        )
        .route("/admin/policies", get(get_policy).put(upsert_policy))
        .route("/admin/audit-log", get(list_audit_log))
        .route(
            "/admin/deployments",
            get(list_deployments).put(upsert_deployment),
        )
        .route("/admin", get(admin_html))
        .route("/admin.css", get(admin_css))
        .route("/admin.js", get(admin_js))
        .layer(middleware::from_fn_with_state(cors_allowlist, strict_cors))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub(crate) type ApiError = (StatusCode, Json<Value>);

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use axum::{
        extract::State,
        http::{HeaderMap, HeaderValue},
    };
    use serde_json::json;
    use sweeproute_core::{
        CoreError, FeePolicyConfig, MAX_BATCH_SIZE, MAX_OPERATOR_FEE_BPS, MAX_PLATFORM_FEE_BPS,
        MAX_PLATFORM_FLAT_USD_MICROS,
    };
    use sweeproute_db_postgres::{AuditLogRecord, FactoryDeploymentRecord, OperatorRecord};
    use sweeproute_evm::{parse_address, parse_bytes32};
    use sweeproute_fee_terms::{
        build_terms, calldata_sweep_response, decide_invoice_creation, invoice_response,
        predict_response, CallerTerms, InvoiceCreateDecision, PersistedInvoiceTerms, PredictReq,
        SweepItemInput, SweepReq,
    };

    use super::*;

    fn auth_hdr(val: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", HeaderValue::from_str(val).unwrap());
        h
    }

    #[test]
    fn bearer_auth_fails_closed_on_empty_or_wrong_token() {
        assert!(check_bearer(&HeaderMap::new(), "secret").is_err());
        assert!(check_bearer(&auth_hdr("Bearer "), "").is_err());
        assert!(check_bearer(&auth_hdr("Bearer wrong"), "secret").is_err());
        assert!(check_bearer(&auth_hdr("Bearer secret"), "secret").is_ok());
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "ab"));
    }

    #[test]
    fn request_structs_reject_caller_factory_or_hash_fields_gracefully() {
        // PredictReq exposes no factory or initCodeHash fields; even if caller injects them,
        // server resolves strictly from AppState.factories and AppState.init_code_hash.
        // Caller fee fields parse for wire compatibility but are never used
        // (proven by the handler tests below).
        let req: PredictReq = serde_json::from_value(json!({
            "chainId": 84532,
            "factory": "0x000000000000000000000000000000000000dead",
            "initCodeHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "terms": {
                "recipient": "0x000000000000000000000000000000000000A001",
                "orderId": "ord-1",
                "flatFeeUsdMicros": 1,
                "platformFeeBps": 1,
                "operatorFeeBps": 1
            }
        }))
        .unwrap();
        assert_eq!(req.chain_id, 84532);
        assert_eq!(req.terms.flat_fee_usd_micros, Some(1));
        assert_eq!(req.terms.platform_fee_bps, Some(1));
    }

    #[test]
    fn batch_size_cap_and_fee_caps_match_solidity() {
        assert_eq!(MAX_BATCH_SIZE, 50);
        assert_eq!(MAX_PLATFORM_FLAT_USD_MICROS, 1_000_000);
        assert_eq!(MAX_PLATFORM_FEE_BPS, 100);
        assert_eq!(MAX_OPERATOR_FEE_BPS, 1_500);
    }

    #[test]
    fn test_admin_ui_assets_xss_free_and_no_storage() {
        for (name, content) in [("admin.html", ADMIN_HTML), ("admin.js", ADMIN_JS)] {
            for forbidden in [
                "innerHTML",
                "outerHTML",
                "document.write",
                "localStorage",
                "sessionStorage",
                "PolicySigner",
                "EIP-712",
            ] {
                assert!(
                    !content.contains(forbidden),
                    "{name} contains forbidden token: {forbidden}"
                );
            }
            let price_key = ["price", "usd"].join("_");
            assert!(
                !content.contains(&price_key),
                "{name} contains forbidden token: {price_key}"
            );
        }
        assert!(ADMIN_HTML.contains("admin-panel"));
        assert!(ADMIN_CSS.contains("--bg:"));
        assert!(ADMIN_JS.contains("/admin/operators"));
        assert!(ADMIN_JS.contains("/admin/policies"));
        assert!(ADMIN_JS.contains("/admin/audit-log"));
    }

    // ---- Production-handler tests against an in-memory CloudStore ----

    const CHAIN: u64 = 84532;
    const RECIPIENT: &str = "0x000000000000000000000000000000000000A001";
    const OPERATOR: &str = "0x00000000000000000000000000000000000009E2";
    const FACTORY: &str = "0x1d1499e622D69689cdf9004d05Ec547d650Ff211";
    const TOKEN: &str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";

    #[derive(Default)]
    struct FakeStore {
        policies: Mutex<HashMap<(u64, String, String), FeePolicyConfig>>,
        invoices: Mutex<Vec<PersistedInvoiceTerms>>,
    }

    impl FakeStore {
        fn set_policy(&self, policy: FeePolicyConfig) {
            self.policies.lock().unwrap().insert(
                (
                    policy.chain_id,
                    policy.operator_collector.to_lowercase(),
                    policy.recipient.to_lowercase(),
                ),
                policy,
            );
        }
    }

    impl CloudStore for FakeStore {
        fn health_check(&self) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn get_policy(
            &self,
            chain_id: u64,
            operator_collector: &str,
            recipient: &str,
        ) -> BoxFuture<'_, Result<Option<FeePolicyConfig>, String>> {
            let found = self
                .policies
                .lock()
                .unwrap()
                .get(&(
                    chain_id,
                    operator_collector.to_lowercase(),
                    recipient.to_lowercase(),
                ))
                .cloned();
            Box::pin(async move { Ok(found) })
        }
        fn create_invoice(
            &self,
            snapshot: &PersistedInvoiceTerms,
        ) -> BoxFuture<'_, Result<Result<PersistedInvoiceTerms, String>, String>> {
            let snapshot = snapshot.clone();
            let mut invoices = self.invoices.lock().unwrap();
            let existing = invoices
                .iter()
                .find(|i| i.chain_id == snapshot.chain_id && i.order_id == snapshot.order_id)
                .cloned();
            let result = match decide_invoice_creation(existing.as_ref(), &snapshot) {
                InvoiceCreateDecision::Create => {
                    invoices.push(snapshot.clone());
                    Ok(snapshot)
                }
                InvoiceCreateDecision::ReturnExisting => Ok(existing.unwrap()),
                InvoiceCreateDecision::Conflict(msg) => Err(msg),
            };
            Box::pin(async move { Ok(result) })
        }
        fn get_invoice_by_salt(
            &self,
            salt: &str,
        ) -> BoxFuture<'_, Result<Option<PersistedInvoiceTerms>, String>> {
            let found = self
                .invoices
                .lock()
                .unwrap()
                .iter()
                .find(|i| i.salt.eq_ignore_ascii_case(salt))
                .cloned();
            Box::pin(async move { Ok(found) })
        }
        fn list_invoices(
            &self,
            _limit: i64,
        ) -> BoxFuture<'_, Result<Vec<PersistedInvoiceTerms>, String>> {
            let all = self.invoices.lock().unwrap().clone();
            Box::pin(async move { Ok(all) })
        }
        fn create_operator(
            &self,
            _name: &str,
            _operator_collector: &str,
        ) -> BoxFuture<'_, Result<OperatorRecord, String>> {
            Box::pin(async { Err("not implemented in FakeStore".to_string()) })
        }
        fn list_operators(&self) -> BoxFuture<'_, Result<Vec<OperatorRecord>, String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn upsert_policy(
            &self,
            policy: &FeePolicyConfig,
            _actor: &str,
            _reason: Option<&str>,
        ) -> BoxFuture<'_, Result<Result<(), CoreError>, String>> {
            self.set_policy(policy.clone());
            Box::pin(async { Ok(Ok(())) })
        }
        fn list_audit_logs(
            &self,
            _limit: i64,
        ) -> BoxFuture<'_, Result<Vec<AuditLogRecord>, String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn list_deployments(&self) -> BoxFuture<'_, Result<Vec<FactoryDeploymentRecord>, String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn upsert_deployment(
            &self,
            _rec: &FactoryDeploymentRecord,
        ) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn stored_policy() -> FeePolicyConfig {
        FeePolicyConfig {
            chain_id: CHAIN,
            operator_collector: OPERATOR.to_string(),
            recipient: RECIPIENT.to_string(),
            flat_fee_usd_micros: 500_000,
            platform_fee_bps: 50,
            operator_fee_bps: 150,
            epoch: 7,
        }
    }

    fn test_state(store: Arc<FakeStore>) -> Arc<AppState> {
        Arc::new(AppState {
            db: store,
            admin_token: "admin-secret".to_string(),
            api_token: "api-secret".to_string(),
            allowed_origin: None,
            init_code_hash: sweeproute_core::VERIFIED_INIT_CODE_HASH.to_string(),
            factories: HashMap::from([(CHAIN, FACTORY.to_string())]),
            pinned_tokens: HashMap::from([(CHAIN, (TOKEN.to_string(), 6u8))]),
            rate_limiter: Arc::new(Mutex::new(RateLimiter::new(10_000, 60))),
        })
    }

    /// Caller fees deliberately differ from the stored policy.
    fn caller_terms(order_id: &str) -> CallerTerms {
        serde_json::from_value(json!({
            "recipient": RECIPIENT,
            "operatorCollector": OPERATOR,
            "orderId": order_id,
            "flatFeeUsdMicros": 1_000_000,
            "platformFeeBps": 100,
            "operatorFeeBps": 0,
            "minGrossAmount": "50000000"
        }))
        .unwrap()
    }

    fn api_auth() -> HeaderMap {
        auth_hdr("Bearer api-secret")
    }

    #[tokio::test]
    async fn test_shared_builder_and_axum_responses_byte_for_byte() {
        // The Worker calls the same sweeproute-fee-terms builder functions;
        // the Axum handlers must return their output byte-for-byte.
        let store = Arc::new(FakeStore::default());
        store.set_policy(stored_policy());
        let state = test_state(store);

        let caller = caller_terms("ord-parity-1");
        let factory = parse_address(FACTORY).unwrap();
        let built = build_terms(
            CHAIN,
            &factory,
            &parse_bytes32(sweeproute_core::VERIFIED_INIT_CODE_HASH).unwrap(),
            &parse_address(TOKEN).unwrap(),
            6,
            &caller,
            Some(stored_policy()),
        )
        .unwrap();

        let predict = predict(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller.clone(),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            serde_json::to_string(&predict).unwrap(),
            serde_json::to_string(&predict_response(CHAIN, &factory, &built)).unwrap()
        );

        let invoice = create_invoice(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller.clone(),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            serde_json::to_string(&invoice).unwrap(),
            serde_json::to_string(&invoice_response(&built.snapshot)).unwrap()
        );
        assert_eq!(invoice["salt"], predict["salt"]);
        assert_eq!(invoice["depositAddress"], predict["depositAddress"]);
        assert_eq!(invoice["feeTerms"], predict["feeTerms"]);

        let calldata = calldata_sweep(
            State(state.clone()),
            api_auth(),
            Json(SweepReq {
                chain_id: CHAIN,
                item: SweepItemInput {
                    terms: Some(caller),
                    invoice_id: None,
                    min_net_amount: Some("48500000".to_string()),
                },
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            serde_json::to_string(&calldata).unwrap(),
            serde_json::to_string(
                &calldata_sweep_response(CHAIN, &factory, &built, 48_500_000).unwrap()
            )
            .unwrap()
        );
        assert_eq!(calldata["salt"], predict["salt"]);
        assert_eq!(calldata["feeTerms"]["flatFeeUsdMicros"], 500_000);
        assert_eq!(calldata["feeTerms"]["operatorFeeBps"], 150);
        assert_eq!(calldata["policyEpoch"], 7);
    }

    #[tokio::test]
    async fn test_axum_invoice_policy_change_isolation_end_to_end() {
        let store = Arc::new(FakeStore::default());
        store.set_policy(stored_policy());
        let state = test_state(store.clone());

        // Create invoice under epoch 7; persisted snapshot carries the terms.
        let invoice = create_invoice(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-iso-1"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(invoice["feeTerms"]["policyEpoch"], 7);
        let invoice_id = invoice["id"].as_str().unwrap().to_string();
        {
            let persisted = store.invoices.lock().unwrap();
            assert_eq!(persisted.len(), 1);
            assert_eq!(persisted[0].flat_fee_usd_micros, 500_000);
            assert_eq!(persisted[0].platform_fee_bps, 50);
            assert_eq!(persisted[0].operator_fee_bps, 150);
            assert_eq!(persisted[0].policy_epoch, 7);
            assert_eq!(persisted[0].salt, invoice_id);
        }
        let calldata_before = calldata_sweep(
            State(state.clone()),
            api_auth(),
            Json(SweepReq {
                chain_id: CHAIN,
                item: SweepItemInput {
                    terms: None,
                    invoice_id: Some(invoice_id.clone()),
                    min_net_amount: Some("48500000".to_string()),
                },
            }),
        )
        .await
        .unwrap()
        .0;

        // Policy changes to epoch 8 with different fees.
        let mut new_policy = stored_policy();
        new_policy.flat_fee_usd_micros = 250_000;
        new_policy.platform_fee_bps = 25;
        new_policy.operator_fee_bps = 300;
        new_policy.epoch = 8;
        store.set_policy(new_policy);

        // Calldata by invoiceId is unchanged byte-for-byte.
        let calldata_after = calldata_sweep(
            State(state.clone()),
            api_auth(),
            Json(SweepReq {
                chain_id: CHAIN,
                item: SweepItemInput {
                    terms: None,
                    invoice_id: Some(invoice_id.clone()),
                    min_net_amount: Some("48500000".to_string()),
                },
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            serde_json::to_string(&calldata_after).unwrap(),
            serde_json::to_string(&calldata_before).unwrap()
        );

        // Re-creating the same order returns the persisted invoice unchanged.
        let recreated = create_invoice(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-iso-1"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(
            serde_json::to_string(&recreated).unwrap(),
            serde_json::to_string(&invoice).unwrap()
        );
        assert_eq!(store.invoices.lock().unwrap().len(), 1);

        // Same order with a different recipient is a conflict, not a rewrite.
        let mut conflicting = caller_terms("ord-iso-1");
        conflicting.recipient = "0x000000000000000000000000000000000000B002".to_string();
        let err = create_invoice(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: conflicting,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);

        // A new order resolves the new policy.
        let fresh = predict(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-iso-2"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(fresh["feeTerms"]["policyEpoch"], 8);
        assert_eq!(fresh["feeTerms"]["flatFeeUsdMicros"], 250_000);
        assert_ne!(fresh["salt"], invoice["salt"]);

        // Fee preview also follows the stored policy, not caller fees.
        let preview = fee_preview(
            State(state.clone()),
            api_auth(),
            Json(
                serde_json::from_value(json!({
                    "chainId": CHAIN,
                    "amount": "50000000",
                    "recipient": RECIPIENT,
                    "operatorCollector": OPERATOR,
                    "flatFeeUsdMicros": 1_000_000,
                    "platformFeeBps": 100,
                    "operatorFeeBps": 0
                }))
                .unwrap(),
            ),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(preview["feeTerms"]["policyEpoch"], 8);
        assert_eq!(preview["platformFlatFee"], "250000");
        assert_eq!(preview["operatorFee"], "1500000");
    }

    #[tokio::test]
    async fn test_axum_no_policy_default_predict_invoice_calldata() {
        let store = Arc::new(FakeStore::default());
        let state = test_state(store);
        let predict = predict(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-def-1"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(predict["feeTerms"]["flatFeeUsdMicros"], 1_000_000);
        assert_eq!(predict["feeTerms"]["platformFeeBps"], 100);
        assert_eq!(predict["feeTerms"]["operatorFeeBps"], 0);
        assert_eq!(predict["feeTerms"]["policyEpoch"], 0);
        assert_eq!(predict["feeTerms"]["policySource"], "default");

        let invoice = create_invoice(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-def-1"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(invoice["salt"], predict["salt"]);
        assert_eq!(invoice["feeTerms"], predict["feeTerms"]);

        let calldata = calldata_sweep(
            State(state.clone()),
            api_auth(),
            Json(SweepReq {
                chain_id: CHAIN,
                item: SweepItemInput {
                    terms: None,
                    invoice_id: Some(invoice["id"].as_str().unwrap().to_string()),
                    min_net_amount: Some("48500000".to_string()),
                },
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(calldata["salt"], predict["salt"]);
        assert_eq!(calldata["feeTerms"], predict["feeTerms"]);
    }
    #[tokio::test]
    async fn test_axum_volume_policy_upsert_then_predict_invoice_calldata() {
        let store = Arc::new(FakeStore::default());
        let state = test_state(store.clone());
        let mut policy = stored_policy();
        policy.epoch = 9;
        let admin_auth = auth_hdr(&format!("Bearer {}", state.admin_token));
        let written = upsert_policy(
            State(state.clone()),
            admin_auth,
            Json(UpsertPolicyReq {
                policy,
                reason: Some("daily volume tier".to_string()),
                previous_day_settled_volume_usd_micros: Some(1_000_000_000_000),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(written["policy"]["flatFeeUsdMicros"], 1_000_000);
        assert_eq!(written["policy"]["platformFeeBps"], 40);
        assert_eq!(written["policy"]["operatorFeeBps"], 150);
        assert_eq!(written["policy"]["epoch"], 9);
        let predict = predict(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-tier-axum-1"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(predict["feeTerms"]["flatFeeUsdMicros"], 1_000_000);
        assert_eq!(predict["feeTerms"]["platformFeeBps"], 40);
        assert_eq!(predict["feeTerms"]["operatorFeeBps"], 150);
        assert_eq!(predict["feeTerms"]["policyEpoch"], 9);
        let invoice = create_invoice(
            State(state.clone()),
            api_auth(),
            Json(PredictReq {
                chain_id: CHAIN,
                terms: caller_terms("ord-tier-axum-1"),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(invoice["salt"], predict["salt"]);
        assert_eq!(invoice["feeTerms"], predict["feeTerms"]);
        {
            let persisted = store.invoices.lock().unwrap();
            assert_eq!(persisted[0].flat_fee_usd_micros, 1_000_000);
            assert_eq!(persisted[0].platform_fee_bps, 40);
            assert_eq!(persisted[0].operator_fee_bps, 150);
        }
        let calldata = calldata_sweep(
            State(state.clone()),
            api_auth(),
            Json(SweepReq {
                chain_id: CHAIN,
                item: SweepItemInput {
                    terms: None,
                    invoice_id: Some(invoice["id"].as_str().unwrap().to_string()),
                    min_net_amount: Some("47000000".to_string()),
                },
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(calldata["salt"], predict["salt"]);
        assert_eq!(calldata["feeTerms"], predict["feeTerms"]);
    }
}
