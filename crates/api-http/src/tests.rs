//! Production-handler tests against an in-memory CloudStore.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue},
};
use serde_json::json;
use sweeproute_core::evm::{parse_address, parse_bytes32};
use sweeproute_core::{
    CoreError, FeePolicyConfig, MAX_BATCH_SIZE, MAX_OPERATOR_FEE_BPS, MAX_PLATFORM_FEE_BPS,
    MAX_PLATFORM_FLAT_USD_MICROS,
};
use sweeproute_db_postgres::{AuditLogRecord, FactoryDeploymentRecord, OperatorRecord};
use sweeproute_fee_terms::{
    build_terms, calldata_sweep_response, decide_invoice_creation, invoice_response,
    predict_response, CallerTerms, CreateInvoiceReq, InvoiceCreateDecision, PersistedInvoiceTerms,
    PredictReq, SweepItemInput, SweepReq, WebhookInput,
};

use super::*;

fn auth_hdr(val: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("authorization", HeaderValue::from_str(val).unwrap());
    h
}

#[test]
fn bearer_auth_fails_closed_on_empty_or_wrong_token() {
    let secret = SecretString::from("secret".to_string());
    assert!(check_bearer(&HeaderMap::new(), &secret).is_err());
    assert!(check_bearer(&auth_hdr("Bearer "), &SecretString::from(String::new())).is_err());
    assert!(check_bearer(&auth_hdr("Bearer wrong"), &secret).is_err());
    assert!(check_bearer(&auth_hdr("Bearer secret"), &secret).is_ok());
    assert!(!format!("{secret:?}").contains("secret"));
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
    // idempotency key -> (request fingerprint, invoice salt)
    idempotency_keys: Mutex<HashMap<String, (String, String)>>,
    webhooks: Mutex<Vec<(String, String)>>,
    operators: Mutex<Vec<OperatorRecord>>,
    deployments: Mutex<Vec<FactoryDeploymentRecord>>,
    policy_delay: Option<Duration>,
    health_delay: Option<Duration>,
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
        let delay = self.health_delay;
        Box::pin(async move {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            Ok(())
        })
    }
    fn get_policy(
        &self,
        chain_id: u64,
        operator_collector: &str,
        recipient: &str,
    ) -> BoxFuture<'_, Result<Option<FeePolicyConfig>, String>> {
        let delay = self.policy_delay;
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
        Box::pin(async move {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            Ok(found)
        })
    }
    fn create_invoice(
        &self,
        snapshot: &PersistedInvoiceTerms,
        idempotency: Option<(&str, &str)>,
        webhook: Option<&WebhookInput>,
    ) -> BoxFuture<'_, Result<InvoiceCreateResult, String>> {
        if let Some(w) = webhook {
            // Record only on first creation below via pending slot.
            let _ = w;
        }
        let snapshot = snapshot.clone();
        let idempotency = idempotency.map(|(k, f)| (k.to_string(), f.to_string()));
        let mut invoices = self.invoices.lock().unwrap();
        let mut keys = self.idempotency_keys.lock().unwrap();
        if let Some((key, fingerprint)) = &idempotency {
            if let Some((stored_fingerprint, salt)) = keys.get(key) {
                let existing = invoices.iter().find(|i| &i.salt == salt).cloned().unwrap();
                let result = match sweeproute_core::invoice_idempotency::decide_idempotency(
                    Some(stored_fingerprint),
                    fingerprint,
                ) {
                    sweeproute_core::invoice_idempotency::IdempotencyDecision::Replay => {
                        Ok((existing, true))
                    }
                    _ => Err("Idempotency-Key already used with a different payload".to_string()),
                };
                return Box::pin(async move { Ok(result) });
            }
        }
        let existing = invoices
            .iter()
            .find(|i| i.chain_id == snapshot.chain_id && i.order_id == snapshot.order_id)
            .cloned();
        let result = match decide_invoice_creation(existing.as_ref(), &snapshot) {
            InvoiceCreateDecision::Create => {
                if let Some(w) = webhook {
                    self.webhooks
                        .lock()
                        .unwrap()
                        .push((w.url.clone(), w.secret.clone()));
                }
                if let Some((key, fingerprint)) = &idempotency {
                    keys.insert(key.clone(), (fingerprint.clone(), snapshot.salt.clone()));
                }
                invoices.push(snapshot.clone());
                Ok((snapshot, false))
            }
            InvoiceCreateDecision::ReturnExisting => {
                let existing = existing.unwrap();
                if let Some((key, fingerprint)) = &idempotency {
                    if let Some((stored_fingerprint, salt)) = keys.get(key) {
                        if salt != &existing.salt
                            || sweeproute_core::invoice_idempotency::decide_idempotency(
                                Some(stored_fingerprint),
                                fingerprint,
                            )
                                != sweeproute_core::invoice_idempotency::IdempotencyDecision::Replay
                        {
                            return Box::pin(async {
                                Ok(Err("Idempotency-Key already used with a different payload"
                                    .to_string()))
                            });
                        }
                    } else if keys.values().any(|(_, salt)| salt == &existing.salt) {
                        return Box::pin(async {
                            Ok(Err(
                                "Idempotency-Key cannot be bound to an existing invoice"
                                    .to_string(),
                            ))
                        });
                    } else {
                        keys.insert(key.clone(), (fingerprint.clone(), existing.salt.clone()));
                    }
                }
                Ok((existing, idempotency.is_some()))
            }
            InvoiceCreateDecision::Conflict(msg) => Err(msg),
        };
        Box::pin(async move { Ok(result) })
    }
    fn get_invoice_by_idempotency_key(
        &self,
        key: &str,
    ) -> BoxFuture<'_, Result<Option<(PersistedInvoiceTerms, Option<String>)>, String>> {
        let key_entry = self.idempotency_keys.lock().unwrap().get(key).cloned();
        let found = key_entry.and_then(|(fingerprint, salt)| {
            self.invoices
                .lock()
                .unwrap()
                .iter()
                .find(|invoice| invoice.salt == salt)
                .cloned()
                .map(|invoice| (invoice, Some(fingerprint)))
        });
        Box::pin(async move { Ok(found) })
    }
    fn get_invoice_by_chain_order(
        &self,
        chain_id: u64,
        order_id: &str,
    ) -> BoxFuture<'_, Result<Option<PersistedInvoiceTerms>, String>> {
        let found = self
            .invoices
            .lock()
            .unwrap()
            .iter()
            .find(|invoice| invoice.chain_id == chain_id && invoice.order_id == order_id)
            .cloned();
        Box::pin(async move { Ok(found) })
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
        name: &str,
        operator_collector: &str,
    ) -> BoxFuture<'_, Result<OperatorRecord, String>> {
        let rec: OperatorRecord = serde_json::from_value(json!({
            "id": "00000000-0000-0000-0000-000000000001",
            "name": name,
            "operatorCollector": operator_collector,
            "status": "active",
            "policyEpoch": 0,
            "createdAt": "1970-01-01T00:00:00Z"
        }))
        .unwrap();
        self.operators.lock().unwrap().push(rec.clone());
        Box::pin(async move { Ok(rec) })
    }
    fn list_operators(&self) -> BoxFuture<'_, Result<Vec<OperatorRecord>, String>> {
        Box::pin(async { Ok(self.operators.lock().unwrap().clone()) })
    }
    fn upsert_policy(
        &self,
        policy: &FeePolicyConfig,
        _actor: &str,
        _reason: Option<&str>,
    ) -> BoxFuture<'_, Result<Result<(), CoreError>, String>> {
        if let Err(e) = policy.validate() {
            return Box::pin(async move { Ok(Err(e)) });
        }
        self.set_policy(policy.clone());
        Box::pin(async { Ok(Ok(())) })
    }
    fn list_audit_logs(&self, _limit: i64) -> BoxFuture<'_, Result<Vec<AuditLogRecord>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn list_deployments(&self) -> BoxFuture<'_, Result<Vec<FactoryDeploymentRecord>, String>> {
        Box::pin(async { Ok(self.deployments.lock().unwrap().clone()) })
    }
    fn upsert_deployment(
        &self,
        rec: &FactoryDeploymentRecord,
    ) -> BoxFuture<'_, Result<(), String>> {
        self.deployments.lock().unwrap().push(rec.clone());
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
    test_state_with_burst(store, 10_000)
}

fn test_state_with_burst(store: Arc<FakeStore>, rate_limit_burst: u32) -> Arc<AppState> {
    Arc::new(AppState {
        db: store,
        admin_token: SecretString::from("admin-secret".to_string()),
        api_token: SecretString::from("api-secret".to_string()),
        allowed_origin: None,
        init_code_hash: sweeproute_core::VERIFIED_INIT_CODE_HASH.to_string(),
        factories: HashMap::from([(CHAIN, FACTORY.to_string())]),
        pinned_tokens: HashMap::from([(CHAIN, (TOKEN.to_string(), 6u8))]),
        rate_limit_burst,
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
        ValidatedJson(PredictReq {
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
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller.clone(),
            webhook_url: None,
            webhook_secret: None,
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
        ValidatedJson(SweepReq {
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
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-iso-1"),
            webhook_url: None,
            webhook_secret: None,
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
        ValidatedJson(SweepReq {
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
        ValidatedJson(SweepReq {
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
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-iso-1"),
            webhook_url: None,
            webhook_secret: None,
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
    // Operator removed so the proposed (default-policy) terms stay
    // sweepable: with an operator collector and the default 0 operator
    // bps they would be zero-fee unsweepable (C12.E4) and refused 400
    // before the identity-conflict decision is reached.
    let mut conflicting = caller_terms("ord-iso-1");
    conflicting.recipient = "0x000000000000000000000000000000000000B002".to_string();
    conflicting.operator_collector = None;
    let err = create_invoice(
        State(state.clone()),
        api_auth(),
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: conflicting,
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.0, StatusCode::CONFLICT);

    // A new order resolves the new policy.
    let fresh = predict(
        State(state.clone()),
        api_auth(),
        ValidatedJson(PredictReq {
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
        ValidatedJson(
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
    // C12.E4 zero-fee consequence: the launch default has 0 operator
    // bps, so an invoice naming an operator collector is unsweepable
    // under the default and refused; a stored policy with operator
    // bps > 0 is required for operator invoices. Predict still quotes.
    let err = create_invoice(
        State(state.clone()),
        api_auth(),
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-def-operator"),
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.0, StatusCode::BAD_REQUEST);
    // Without an operator collector the default terms sweep as before.
    let mut default_terms = caller_terms("ord-def-1");
    default_terms.operator_collector = None;
    let predict = predict(
        State(state.clone()),
        api_auth(),
        ValidatedJson(PredictReq {
            chain_id: CHAIN,
            terms: default_terms.clone(),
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
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: default_terms,
            webhook_url: None,
            webhook_secret: None,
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
        ValidatedJson(SweepReq {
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
    let admin_auth = auth_hdr("Bearer admin-secret");
    let written = upsert_policy(
        State(state.clone()),
        admin_auth,
        ValidatedJson(UpsertPolicyReq {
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
        ValidatedJson(PredictReq {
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
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-tier-axum-1"),
            webhook_url: None,
            webhook_secret: None,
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
        ValidatedJson(SweepReq {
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

#[tokio::test]
async fn test_axum_invoice_idempotent_by_merchant_key() {
    let store = Arc::new(FakeStore::default());
    store.set_policy(stored_policy());
    let state = test_state(store.clone());
    let mut headers = api_auth();
    headers.insert(
        "idempotency-key",
        HeaderValue::from_static("merchant-key-1"),
    );

    let first = create_invoice(
        State(state.clone()),
        headers.clone(),
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-idem-1"),
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(first["idempotentReplay"], false);

    // Identical retry replays the original invoice, no second row,
    // even after the stored policy changes (fingerprint excludes
    // server-resolved fees).
    let mut changed = stored_policy();
    changed.flat_fee_usd_micros = 250_000;
    changed.platform_fee_bps = 25;
    changed.epoch = 8;
    store.set_policy(changed);
    let replay = create_invoice(
        State(state.clone()),
        headers.clone(),
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-idem-1"),
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(replay["idempotentReplay"], true);
    assert_eq!(replay["id"], first["id"]);
    assert_eq!(replay["depositAddress"], first["depositAddress"]);
    assert_eq!(replay["feeTerms"], first["feeTerms"]);
    assert_eq!(store.invoices.lock().unwrap().len(), 1);

    // Same key, different payload: 409, original unchanged.
    let conflict = create_invoice(
        State(state.clone()),
        headers,
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-idem-2"),
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await;
    assert!(matches!(conflict, Err((StatusCode::CONFLICT, _))));
    assert_eq!(store.invoices.lock().unwrap().len(), 1);

    // Invalid key: 400 before any row is written.
    let mut bad = api_auth();
    bad.insert("idempotency-key", HeaderValue::from_static("has space"));
    let rejected = create_invoice(
        State(state.clone()),
        bad,
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-idem-3"),
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await;
    assert!(matches!(rejected, Err((StatusCode::BAD_REQUEST, _))));
    assert_eq!(store.invoices.lock().unwrap().len(), 1);

    let mut duplicate = api_auth();
    duplicate.append(
        "idempotency-key",
        HeaderValue::from_static("merchant-key-1"),
    );
    duplicate.append(
        "idempotency-key",
        HeaderValue::from_static("merchant-key-2"),
    );
    let rejected = create_invoice(
        State(state.clone()),
        duplicate,
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-idem-duplicate-header"),
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await;
    assert!(matches!(rejected, Err((StatusCode::BAD_REQUEST, _))));
    assert_eq!(store.invoices.lock().unwrap().len(), 1);

    let mut invalid_bytes = api_auth();
    invalid_bytes.insert("idempotency-key", HeaderValue::from_bytes(&[0x80]).unwrap());
    let rejected = create_invoice(
        State(state.clone()),
        invalid_bytes,
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-idem-invalid-bytes"),
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await;
    assert!(matches!(rejected, Err((StatusCode::BAD_REQUEST, _))));
    assert_eq!(store.invoices.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn test_axum_invoice_does_not_claim_unbound_second_key() {
    let store = Arc::new(FakeStore::default());
    store.set_policy(stored_policy());
    let state = test_state(store.clone());

    let mut first_key = api_auth();
    first_key.insert(
        "idempotency-key",
        HeaderValue::from_static("merchant-key-first"),
    );
    let _ = create_invoice(
        State(state.clone()),
        first_key,
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-two-keys"),
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await
    .unwrap();

    let mut second_key = api_auth();
    second_key.insert(
        "idempotency-key",
        HeaderValue::from_static("merchant-key-second"),
    );
    let rejected = create_invoice(
        State(state.clone()),
        second_key.clone(),
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-two-keys"),
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await;
    assert!(matches!(rejected, Err((StatusCode::CONFLICT, _))));

    let created = create_invoice(
        State(state),
        second_key,
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-second-key-new-order"),
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(created["idempotentReplay"], false);
    assert_eq!(store.invoices.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn test_axum_invoice_replay_survives_policy_becoming_unsweepable() {
    let store = Arc::new(FakeStore::default());
    store.set_policy(stored_policy());
    let state = test_state(store.clone());
    let mut headers = api_auth();
    headers.insert(
        "idempotency-key",
        HeaderValue::from_static("merchant-key-unsweepable-replay"),
    );

    let first = create_invoice(
        State(state.clone()),
        headers.clone(),
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-idem-unsweepable"),
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await
    .unwrap()
    .0;

    let mut unsweepable_policy = stored_policy();
    unsweepable_policy.operator_fee_bps = 0;
    unsweepable_policy.epoch = 8;
    store.set_policy(unsweepable_policy);

    let replay = create_invoice(
        State(state.clone()),
        headers,
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-idem-unsweepable"),
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(replay["idempotentReplay"], true);
    assert_eq!(replay["id"], first["id"]);
    assert_eq!(replay["feeTerms"], first["feeTerms"]);
    assert_eq!(store.invoices.lock().unwrap().len(), 1);

    let keyless_replay = create_invoice(
        State(state.clone()),
        api_auth(),
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-idem-unsweepable"),
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(keyless_replay["id"], first["id"]);
    assert_eq!(keyless_replay["feeTerms"], first["feeTerms"]);
    assert_eq!(store.invoices.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn test_axum_invoice_creation_rejects_dust_before_persisting() {
    let store = Arc::new(FakeStore::default());
    store.set_policy(stored_policy());
    let state = test_state(store.clone());
    let mut dust = caller_terms("ord-dust-1");
    dust.min_gross_amount = Some("1".to_string());

    let err = create_invoice(
        State(state),
        api_auth(),
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: dust,
            webhook_url: None,
            webhook_secret: None,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.0, StatusCode::BAD_REQUEST);
    assert!(store.invoices.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_tower_governor_429_isolation_and_body_cap() {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    let state = test_state_with_burst(Arc::new(FakeStore::default()), 2);
    let app = build_router(state);
    let get_chains = |token: &str| {
        Request::builder()
            .uri("/chains")
            .header("authorization", token)
            .body(Body::empty())
            .unwrap()
    };
    // API key: burst of 2 passes, third is 429.
    for _ in 0..2 {
        let resp = app
            .clone()
            .oneshot(get_chains("Bearer api-secret"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    let resp = app
        .clone()
        .oneshot(get_chains("Bearer api-secret"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    // Isolation: a different key (admin) is unaffected.
    let resp = app
        .clone()
        .oneshot(get_chains("Bearer admin-secret"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // Health is outside the governor.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // Body cap: >64 KiB is 413 before the handler runs (fresh key bucket).
    let big = "x".repeat(64 * 1024 + 1);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/predict")
                .header("authorization", "Bearer admin-secret")
                .header("content-type", "application/json")
                .body(Body::from(big))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Rotating fake tokens cannot mint unlimited buckets: the global
    // governor (10x per-key burst = 20 here) eventually returns 429 even
    // though every presented token is distinct.
    let flood_app = build_router(test_state_with_burst(Arc::new(FakeStore::default()), 2));
    let mut saw_ok = false;
    let mut saw_429 = false;
    for i in 0..30 {
        let resp = flood_app
            .clone()
            .oneshot(get_chains(&format!("Bearer {}-{}", "fake", i)))
            .await
            .unwrap();
        saw_ok |= resp.status() != StatusCode::TOO_MANY_REQUESTS;
        saw_429 |= resp.status() == StatusCode::TOO_MANY_REQUESTS;
    }
    assert!(
        saw_ok,
        "first rotating-token requests should pass the limiter"
    );
    assert!(saw_429, "global governor must bound rotating-token floods");

    // Missing and malformed bearer headers share the same unauthenticated
    // bucket, while an actual presented key retains an isolated bucket.
    let unauth_app = build_router(test_state_with_burst(Arc::new(FakeStore::default()), 2));
    let request = |authorization: Option<&str>| {
        let mut builder = Request::builder().uri("/chains");
        if let Some(value) = authorization {
            builder = builder.header("authorization", value);
        }
        builder.body(Body::empty()).unwrap()
    };
    for authorization in [None, Some("not-bearer api-secret")] {
        let resp = unauth_app
            .clone()
            .oneshot(request(authorization))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let resp = unauth_app.clone().oneshot(request(None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let resp = unauth_app
        .oneshot(request(Some("Bearer api-secret")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn router_auth_fails_closed_and_admin_auth_stays_separate() {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    let app = build_router(test_state(Arc::new(FakeStore::default())));
    for request in [
        Request::builder()
            .uri("/chains")
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .uri("/chains")
            .header("authorization", "Bearer ")
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .uri("/admin/operators")
            .header("authorization", "Bearer api-secret")
            .body(Body::empty())
            .unwrap(),
    ] {
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    let response = app
        .oneshot(
            Request::builder()
                .uri("/chains")
                .header("authorization", "Bearer admin-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let empty_secrets = Arc::new(AppState {
        db: Arc::new(FakeStore::default()),
        admin_token: SecretString::from(String::new()),
        api_token: SecretString::from(String::new()),
        allowed_origin: None,
        init_code_hash: sweeproute_core::VERIFIED_INIT_CODE_HASH.to_string(),
        factories: HashMap::from([(CHAIN, FACTORY.to_string())]),
        pinned_tokens: HashMap::from([(CHAIN, (TOKEN.to_string(), 6u8))]),
        rate_limit_burst: 10,
    });
    let response = build_router(empty_secrets)
        .oneshot(
            Request::builder()
                .uri("/chains")
                .header("authorization", "Bearer ")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn cors_preflight_bypasses_governors_and_refuses_unlisted_origins() {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    let mut state = test_state_with_burst(Arc::new(FakeStore::default()), 1);
    Arc::get_mut(&mut state).unwrap().allowed_origin = Some("https://app.example.com".to_string());
    let app = build_router(state);
    let allowed = app
        .clone()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/predict")
                .header("origin", "https://app.example.com")
                .header("access-control-request-method", "POST")
                .header(
                    "access-control-request-headers",
                    "authorization, content-type",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        allowed
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "https://app.example.com"
    );
    assert_eq!(
        allowed
            .headers()
            .get("access-control-allow-methods")
            .unwrap(),
        "GET, POST, PUT, OPTIONS"
    );
    assert_eq!(
        allowed
            .headers()
            .get("access-control-allow-headers")
            .unwrap(),
        "Authorization, Content-Type, Idempotency-Key"
    );
    assert!(allowed
        .headers()
        .get("access-control-allow-credentials")
        .is_none());
    assert!(allowed.headers().get("vary").is_some());

    let after_preflight = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/chains")
                .header("authorization", "Bearer api-secret")
                .header("origin", "https://app.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_preflight.status(), StatusCode::OK);

    let refused = app
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/predict")
                .header("origin", "https://evil.example.com")
                .header("access-control-request-method", "POST")
                .header("access-control-request-headers", "authorization")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(refused
        .headers()
        .get("access-control-allow-origin")
        .is_none());
    assert!(refused.headers().get("vary").is_some());
}

#[tokio::test]
async fn unauthenticated_requests_share_a_rate_limit_bucket() {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    let app = build_router(test_state_with_burst(Arc::new(FakeStore::default()), 2));
    let request = || {
        Request::builder()
            .uri("/chains")
            .body(Body::empty())
            .unwrap()
    };
    for _ in 0..2 {
        assert_eq!(
            app.clone().oneshot(request()).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        app.oneshot(request()).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn router_times_out_slow_store_requests() {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    let store = Arc::new(FakeStore {
        policy_delay: Some(Duration::from_millis(100)),
        health_delay: Some(Duration::from_millis(100)),
        ..FakeStore::default()
    });
    let app = build_router_with_timeout(test_state(store), Duration::from_millis(10));
    let api_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/predict")
                .header("authorization", "Bearer api-secret")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "chainId": CHAIN,
                        "terms": {
                            "recipient": RECIPIENT,
                            "operatorCollector": OPERATOR,
                            "orderId": "timeout-order",
                            "flatFeeUsdMicros": 1_000_000,
                            "platformFeeBps": 100,
                            "operatorFeeBps": 0,
                            "minGrossAmount": "50000000"
                        }
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_response.status(), StatusCode::REQUEST_TIMEOUT);

    let health_response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_response.status(), StatusCode::REQUEST_TIMEOUT);
}

#[tokio::test]
async fn test_authenticated_responses_send_cache_control_no_store() {
    use axum::body::Body;
    use axum::http::{header::CACHE_CONTROL, Request};
    use tower::ServiceExt;

    let app = build_router(test_state_with_burst(Arc::new(FakeStore::default()), 2));

    // Authenticated success: GET /chains (200)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/chains")
                .header("authorization", "Bearer api-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "authenticated 200 GET /chains must send Cache-Control: no-store"
    );

    // Authenticated success: GET /admin/operators (200)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/operators")
                .header("authorization", "Bearer admin-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "authenticated 200 GET /admin/operators must send Cache-Control: no-store"
    );

    // Authenticated error: 401 Unauthorized (missing token)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/chains")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "401 on authenticated route must send Cache-Control: no-store"
    );

    // Authenticated error: 400 Bad Request on POST /predict
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/predict")
                .header("authorization", "Bearer api-secret")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        resp.status().is_client_error(),
        "invalid /predict payload must return 4xx"
    );
    assert_eq!(
        resp.headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "4xx error on authenticated route must send Cache-Control: no-store"
    );

    // Authenticated error: 429 Too Many Requests (burst=2, 3rd request on same key)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/chains")
                .header("authorization", "Bearer api-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        resp.headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "429 on authenticated route must send Cache-Control: no-store"
    );

    // Public /health and embedded static UI assets (/admin, /admin.css, /admin.js)
    // must not be broken and must not be forced no-store.
    let public_app = build_router(test_state_with_burst(Arc::new(FakeStore::default()), 10));
    for path in ["/health", "/admin", "/admin.css", "/admin.js"] {
        let resp = public_app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "public {path} must return 200"
        );
        assert_ne!(
            resp.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "public {path} must not be forced Cache-Control: no-store"
        );
    }
}

async fn send_raw_write(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    body: &str,
) -> (StatusCode, String) {
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt;

    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

fn assert_400_field_error(
    status: StatusCode,
    raw_body: &str,
    expected_field: Option<&str>,
    ctx: &str,
) {
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "{ctx}: expected 400 Bad Request, got {status} body={raw_body}"
    );
    let parsed: serde_json::Value = serde_json::from_str(raw_body)
        .unwrap_or_else(|e| panic!("{ctx}: expected JSON error body, got {raw_body:?} ({e})"));
    assert!(
        parsed["error"].as_str().is_some_and(|s| !s.is_empty()),
        "{ctx}: missing non-empty error string in {parsed}"
    );
    let fields = parsed["fieldErrors"]
        .as_object()
        .unwrap_or_else(|| panic!("{ctx}: missing fieldErrors object in {parsed}"));
    assert!(
        !fields.is_empty(),
        "{ctx}: fieldErrors must not be empty in {parsed}"
    );
    if let Some(field) = expected_field {
        assert!(
            fields.contains_key(field),
            "{ctx}: expected fieldErrors[{field}] in {parsed}"
        );
    }
    let lower = raw_body.to_lowercase();
    for forbidden in [
        "panicked at",
        "stack backtrace",
        "at line ",
        "crates/",
        "sqlx",
        "predictreq",
        "feepreviewreq",
        "sweepreq",
        "sweepmanyreq",
        "createoperatorreq",
        "upsertpolicyreq",
    ] {
        assert!(
            !lower.contains(forbidden),
            "{ctx}: error body leaked internal string {forbidden:?}: {raw_body}"
        );
    }
}

#[tokio::test]
async fn test_c21_write_routes_malformed_and_invalid_inputs_return_400_field_errors() {
    let store = Arc::new(FakeStore::default());
    let state = test_state_with_burst(store.clone(), 500);
    let app = build_router(state);

    let write_routes = [
        "/predict",
        "/fee-preview",
        "/calldata/sweep",
        "/calldata/sweep-many",
        "/v1/invoices",
    ];

    for uri in write_routes {
        for bad_json in ["{not valid json", "", "null", "[]"] {
            let (st, body) = send_raw_write(&app, "POST", uri, "api-secret", bad_json).await;
            assert_400_field_error(st, &body, None, &format!("{uri} malformed {bad_json:?}"));
        }
        let (st, body) =
            send_raw_write(&app, "POST", uri, "api-secret", r#"{"chainId":"84532"}"#).await;
        assert_400_field_error(st, &body, Some("chainId"), &format!("{uri} wrong type"));

        let (st, body) = send_raw_write(&app, "POST", uri, "api-secret", "{}").await;
        assert_400_field_error(st, &body, None, &format!("{uri} missing fields"));
    }

    for (uri, payload) in [
        (
            "/fee-preview",
            json!({"chainId": CHAIN, "amount": "50000000", "unexpectedExtra": 1}).to_string(),
        ),
        (
            "/calldata/sweep",
            json!({"chainId": CHAIN, "item": {"invoiceId": "0x00"}, "unexpectedExtra": 1})
                .to_string(),
        ),
        (
            "/calldata/sweep-many",
            json!({"chainId": CHAIN, "items": [], "unexpectedExtra": 1}).to_string(),
        ),
    ] {
        let (st, body) = send_raw_write(&app, "POST", uri, "api-secret", &payload).await;
        assert_400_field_error(
            st,
            &body,
            Some("unexpectedExtra"),
            &format!("{uri} extra field"),
        );
    }

    let (st, body) = send_raw_write(
        &app,
        "POST",
        "/predict",
        "api-secret",
        &json!({
            "chainId": 999_999,
            "terms": { "recipient": RECIPIENT, "orderId": "ord-1" }
        })
        .to_string(),
    )
    .await;
    assert_400_field_error(st, &body, Some("chainId"), "/predict bad chainId");

    let (st, body) = send_raw_write(
        &app,
        "POST",
        "/v1/invoices",
        "api-secret",
        &json!({
            "chainId": CHAIN,
            "terms": {
                "recipient": "0x0000000000000000000000000000000000000000",
                "orderId": "ord-1",
                "minGrossAmount": "50000000"
            }
        })
        .to_string(),
    )
    .await;
    assert_400_field_error(
        st,
        &body,
        Some("terms.recipient"),
        "/v1/invoices zero recipient",
    );

    let (st, body) = send_raw_write(
        &app,
        "POST",
        "/v1/invoices",
        "api-secret",
        &json!({
            "chainId": CHAIN,
            "terms": {
                "recipient": RECIPIENT,
                "orderId": "ord-1",
                "minGrossAmount": "not-a-uint"
            }
        })
        .to_string(),
    )
    .await;
    assert_400_field_error(
        st,
        &body,
        Some("terms.minGrossAmount"),
        "/v1/invoices invalid amount",
    );

    let (st, body) = send_raw_write(
        &app,
        "POST",
        "/fee-preview",
        "api-secret",
        &json!({ "chainId": CHAIN, "amount": "-1" }).to_string(),
    )
    .await;
    assert_400_field_error(st, &body, Some("amount"), "/fee-preview negative amount");

    let (st, body) = send_raw_write(
        &app,
        "POST",
        "/fee-preview",
        "api-secret",
        &json!({ "chainId": CHAIN, "amount": "not-a-uint" }).to_string(),
    )
    .await;
    assert_400_field_error(st, &body, Some("amount"), "/fee-preview non-numeric amount");

    let (st, body) = send_raw_write(
        &app,
        "POST",
        "/calldata/sweep-many",
        "api-secret",
        &json!({ "chainId": CHAIN, "items": [] }).to_string(),
    )
    .await;
    assert_400_field_error(st, &body, Some("items"), "/calldata/sweep-many empty items");

    let too_many: Vec<serde_json::Value> = (0..51)
        .map(|i| {
            json!({
                "terms": {
                    "recipient": RECIPIENT,
                    "orderId": format!("ord-{i}"),
                    "minGrossAmount": "50000000"
                }
            })
        })
        .collect();
    let (st, body) = send_raw_write(
        &app,
        "POST",
        "/calldata/sweep-many",
        "api-secret",
        &json!({ "chainId": CHAIN, "items": too_many }).to_string(),
    )
    .await;
    assert_400_field_error(
        st,
        &body,
        Some("items"),
        "/calldata/sweep-many > MAX_BATCH_SIZE",
    );

    assert!(store.invoices.lock().unwrap().is_empty());
    assert!(store.policies.lock().unwrap().is_empty());
    assert!(store.idempotency_keys.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_c21_admin_write_routes_reject_invalid_inputs_no_state_change() {
    let store = Arc::new(FakeStore::default());
    let state = test_state_with_burst(store.clone(), 500);
    let app = build_router(state);

    for (method, uri) in [
        ("POST", "/admin/operators"),
        ("PUT", "/admin/policies"),
        ("PUT", "/admin/deployments"),
    ] {
        let (st, body) = send_raw_write(&app, method, uri, "admin-secret", "{bad").await;
        assert_400_field_error(st, &body, None, &format!("{method} {uri} malformed"));
    }

    let (st, body) = send_raw_write(
        &app,
        "POST",
        "/admin/operators",
        "admin-secret",
        &json!({ "name": "   ", "operatorCollector": OPERATOR }).to_string(),
    )
    .await;
    assert_400_field_error(st, &body, Some("name"), "empty operator name");

    let (st, body) = send_raw_write(
        &app,
        "POST",
        "/admin/operators",
        "admin-secret",
        &json!({ "name": "Op", "operatorCollector": "not-hex" }).to_string(),
    )
    .await;
    assert_400_field_error(
        st,
        &body,
        Some("operatorCollector"),
        "invalid operatorCollector",
    );

    let (st, body) = send_raw_write(
        &app,
        "POST",
        "/admin/operators",
        "admin-secret",
        &json!({ "name": "Op", "operatorCollector": OPERATOR, "extraField": true }).to_string(),
    )
    .await;
    assert_400_field_error(st, &body, Some("extraField"), "extra field on operator");

    let (st, body) = send_raw_write(
        &app,
        "PUT",
        "/admin/policies",
        "admin-secret",
        &json!({
            "policy": {
                "chainId": CHAIN,
                "operatorCollector": OPERATOR,
                "recipient": RECIPIENT,
                "flatFeeUsdMicros": 2_000_000,
                "platformFeeBps": 100,
                "operatorFeeBps": 50,
                "epoch": 1
            }
        })
        .to_string(),
    )
    .await;
    assert_400_field_error(st, &body, Some("policy.flatFeeUsdMicros"), "flat fee > cap");

    let (st, body) = send_raw_write(
        &app,
        "PUT",
        "/admin/policies",
        "admin-secret",
        &json!({
            "policy": {
                "chainId": 999_999,
                "operatorCollector": OPERATOR,
                "recipient": RECIPIENT,
                "flatFeeUsdMicros": 1_000_000,
                "platformFeeBps": 100,
                "operatorFeeBps": 50,
                "epoch": 1
            }
        })
        .to_string(),
    )
    .await;
    assert_400_field_error(st, &body, Some("policy.chainId"), "bad chainId on policy");

    let sample_hash = format!("0x{}", "11".repeat(32));
    let deployed_at = [2026, 360, 0, 0, 0, 0, 0, 0, 0];
    let (st, body) = send_raw_write(
        &app,
        "PUT",
        "/admin/deployments",
        "admin-secret",
        &json!({
            "chainId": 999_999,
            "factoryAddress": FACTORY,
            "initCodeHash": sample_hash,
            "feePolicySigner": "0x0000000000000000000000000000000000000000",
            "platformCollector": RECIPIENT,
            "deployedAt": deployed_at
        })
        .to_string(),
    )
    .await;
    assert_400_field_error(st, &body, Some("chainId"), "bad chainId on deployment");

    let (st, body) = send_raw_write(
        &app,
        "PUT",
        "/admin/deployments",
        "admin-secret",
        &json!({
            "chainId": CHAIN,
            "factoryAddress": "bad-addr",
            "initCodeHash": sample_hash,
            "feePolicySigner": "0x0000000000000000000000000000000000000000",
            "platformCollector": RECIPIENT,
            "deployedAt": deployed_at
        })
        .to_string(),
    )
    .await;
    assert_400_field_error(st, &body, Some("factoryAddress"), "bad factoryAddress");

    assert!(store.operators.lock().unwrap().is_empty());
    assert!(store.policies.lock().unwrap().is_empty());
    assert!(store.deployments.lock().unwrap().is_empty());
}

#[tokio::test]
async fn health_returns_minimal_body_only() {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    let app = build_router(test_state_with_burst(Arc::new(FakeStore::default()), 10));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&body_bytes).unwrap();
    let keys: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, vec!["status"]);
    assert_eq!(body, json!({ "status": "ok" }));

    // Detailed chain/status route is rejected when unauthenticated.
    let unauth_chains = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/chains")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_chains.status(), StatusCode::UNAUTHORIZED);

    // Authenticated detailed route still works.
    let auth_chains = app
        .oneshot(
            Request::builder()
                .uri("/chains")
                .header("authorization", "Bearer api-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_chains.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_axum_invoice_webhook_input_persisted_and_secret_never_returned() {
    let store = Arc::new(FakeStore::default());
    store.set_policy(stored_policy());
    let state = test_state(store.clone());
    let invoice = create_invoice(
        State(state.clone()),
        api_auth(),
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-hook-axum-1"),
            webhook_url: Some("https://merchant.example.com/hook".to_string()),
            webhook_secret: Some("webhook-secret-for-tests-123".to_string()),
        }),
    )
    .await
    .unwrap()
    .0;
    assert!(!serde_json::to_string(&invoice)
        .unwrap()
        .contains("webhook-secret-for-tests-123"));
    let saved = store.webhooks.lock().unwrap().clone();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].0, "https://merchant.example.com/hook");
    assert_eq!(saved[0].1, "webhook-secret-for-tests-123");
    // Invalid webhook input is rejected before any row is written.
    let err = create_invoice(
        State(state),
        api_auth(),
        ValidatedJson(CreateInvoiceReq {
            chain_id: CHAIN,
            terms: caller_terms("ord-hook-axum-2"),
            webhook_url: Some("http://127.0.0.1/hook".to_string()),
            webhook_secret: Some("webhook-secret-for-tests-123".to_string()),
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.0, StatusCode::BAD_REQUEST);
    assert_eq!(store.invoices.lock().unwrap().len(), 1);
}
