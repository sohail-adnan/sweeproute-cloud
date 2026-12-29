use crate::FeePolicyConfig;
use crate::payment_plane::*;
use crate::secret_util::SecretString;
use crate::{SplitRequest, quote_split};

fn sample_invoice(id: &str, addr: &str) -> InvoiceRecord {
    InvoiceRecord {
        id: id.to_string(),
        chain_id: 84532,
        order_id: format!("ord-{id}"),
        deposit_address: addr.to_string(),
        recipient: "0x000000000000000000000000000000000000A001".to_string(),
        operator_collector: "0x00000000000000000000000000000000000009E2".to_string(),
        expected_amount: 50_000_000,
        received_amount: 0,
        confirmations_required: 2,
        confirmations: 0,
        status: InvoiceStatus::Pending,
        sweep_batch_id: None,
    }
}

#[test]
fn test_invoice_watcher_webhook_end_to_end() {
    let mut ledger = PaymentLedger::default();
    ledger
        .create_invoice(sample_invoice(
            "inv1",
            "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB",
        ))
        .unwrap();
    assert!(ledger.record_transfer_log(TransferLog {
        chain_id: 84532,
        tx_hash: format!("0x{}", "11".repeat(32)),
        log_index: 0,
        block_number: 100,
        to_address: "0x886720a23db65b9bb1bc49e7cc6096f024cb97ab".to_string(),
        amount: 50_000_000,
        removed: false,
    }));
    assert_eq!(
        ledger
            .reconcile_confirmations(84532, Ok(100), "whsec_test", 1_700_000_000)
            .unwrap(),
        0
    );
    assert_eq!(ledger.invoices["inv1"].status, InvoiceStatus::Confirming);
    assert_eq!(
        ledger
            .reconcile_confirmations(84532, Ok(101), "whsec_test", 1_700_000_010)
            .unwrap(),
        1
    );
    assert_eq!(ledger.invoices["inv1"].status, InvoiceStatus::Confirmed);
    assert_eq!(ledger.webhooks.len(), 1);
    assert!(
        ledger.webhooks[0]
            .signature_header
            .starts_with("t=1700000010,v1=")
    );
}

#[test]
fn test_payment_replay_is_idempotent() {
    let mut ledger = PaymentLedger::default();
    ledger
        .create_invoice(sample_invoice(
            "inv1",
            "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB",
        ))
        .unwrap();
    let ev = TransferLog {
        chain_id: 84532,
        tx_hash: format!("0x{}", "22".repeat(32)),
        log_index: 3,
        block_number: 50,
        to_address: "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB".to_string(),
        amount: 50_000_000,
        removed: false,
    };
    assert!(ledger.record_transfer_log(ev.clone()));
    assert!(!ledger.record_transfer_log(ev));
    assert_eq!(ledger.invoices["inv1"].received_amount, 50_000_000);
}

#[test]
fn test_confirmed_payment_swept_exactly_once() {
    let mut ledger = PaymentLedger::default();
    ledger
        .create_invoice(sample_invoice(
            "inv1",
            "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB",
        ))
        .unwrap();
    ledger.record_transfer_log(TransferLog {
        chain_id: 84532,
        tx_hash: format!("0x{}", "33".repeat(32)),
        log_index: 0,
        block_number: 10,
        to_address: "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB".to_string(),
        amount: 50_000_000,
        removed: false,
    });
    ledger
        .reconcile_confirmations(84532, Ok(12), "sec", 100)
        .unwrap();
    let b1 = ledger
        .queue_sweep_once("b1", 84532)
        .expect("first batch queued");
    assert_eq!(b1.invoice_ids, vec!["inv1"]);
    assert!(ledger.queue_sweep_once("b2", 84532).is_none());
    assert!(ledger.confirm_sweep_receipt("b1", "", true).is_err());
    ledger
        .confirm_sweep_receipt("b1", &format!("0x{}", "44".repeat(32)), true)
        .unwrap();
    assert_eq!(ledger.invoices["inv1"].status, InvoiceStatus::Swept);
    assert!(ledger.queue_sweep_once("b3", 84532).is_none());
}

#[test]
fn test_watcher_failure_never_marks_paid() {
    let mut ledger = PaymentLedger::default();
    ledger
        .create_invoice(sample_invoice(
            "inv1",
            "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB",
        ))
        .unwrap();
    let res = ledger.reconcile_confirmations(84532, Err("rpc timeout"), "sec", 100);
    assert!(res.is_err());
    assert_eq!(ledger.invoices["inv1"].status, InvoiceStatus::Pending);
    assert_eq!(ledger.webhooks.len(), 0);
}

#[test]
fn test_api_token_never_defaults_to_admin() {
    assert!(resolve_api_token(None, "admin-secret").is_err());
    assert!(resolve_api_token(Some(""), "admin-secret").is_err());
    assert!(resolve_api_token(Some("admin-secret"), "admin-secret").is_err());
    assert_eq!(
        resolve_api_token(Some("api-only-secret"), "admin-secret").unwrap(),
        "api-only-secret"
    );
}

#[test]
fn test_rate_limit_enforced() {
    let mut rl = RateLimiter::new(2, 60);
    assert!(rl.allow("client-1", 100));
    assert!(rl.allow("client-1", 101));
    assert!(!rl.allow("client-1", 102));
    assert!(rl.allow("client-2", 102));
    assert!(rl.allow("client-1", 160));
}

#[test]
fn test_calldata_refuses_dust() {
    let dust = quote_split(&SplitRequest {
        chain_id: 8453,
        amount: "500000".to_string(),
        has_operator: false,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 100,
        operator_fee_bps: 0,
    })
    .unwrap();
    assert!(validate_calldata_guard(&dust, 500_000, 1).is_err());
    let ok = quote_split(&SplitRequest {
        chain_id: 8453,
        amount: "50000000".to_string(),
        has_operator: false,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 100,
        operator_fee_bps: 0,
    })
    .unwrap();
    assert!(validate_calldata_guard(&ok, 50_000_000, 0).is_err());
    assert!(validate_calldata_guard(&ok, 0, 1).is_err());
    let exact_net: u128 = ok.net_amount.parse().unwrap();
    assert_eq!(exact_net, 48_500_000);
    assert!(validate_calldata_guard(&ok, 50_000_000, exact_net).is_ok());
    assert!(validate_calldata_guard(&ok, 50_000_000, exact_net + 1).is_err());
}

#[test]
fn test_epoch_monotonic_and_audit_append_only() {
    assert!(enforce_monotonic_epoch(1, 2).is_ok());
    assert!(enforce_monotonic_epoch(2, 2).is_err());
    // A regression attempt is rejected just like a duplicate epoch.
    assert!(enforce_monotonic_epoch(3, 1).is_err());
    let mut audit = AuditTrail::default();
    audit.append(1, "admin-bearer");
    assert!(audit.try_delete(0).is_err());
    assert_eq!(audit.len(), 1);
}

#[test]
fn test_stored_policy_is_consumed() {
    let stored = FeePolicyConfig {
        chain_id: 8453,
        operator_collector: "0x00000000000000000000000000000000000009E2".to_string(),
        recipient: "0x000000000000000000000000000000000000A001".to_string(),
        flat_fee_usd_micros: 500_000,
        platform_fee_bps: 50,
        operator_fee_bps: 150,
        epoch: 2,
    };
    let eff = select_effective_policy(Some(stored.clone()), 8453).unwrap();
    assert_eq!(eff.flat_fee_usd_micros, 500_000);
    assert_eq!(eff.platform_fee_bps, 50);
    assert_eq!(eff.operator_fee_bps, 150);
    assert_eq!(eff.epoch, 2);
}

#[test]
fn test_worker_watcher_log_parsing_and_hmac_webhook() {
    let tx = format!("0x{}", "ab".repeat(32));
    let log = parse_erc20_transfer_fields(
        84532,
        ERC20_TRANSFER_TOPIC,
        &address_to_topic("0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB"),
        "0x0000000000000000000000000000000000000000000000000000000002faf080",
        &tx,
        "0x2",
        "0x64",
        false,
    )
    .unwrap();
    assert_eq!(log.amount, 50_000_000);
    assert_eq!(log.log_index, 2);
    assert_eq!(log.block_number, 100);
    assert_eq!(log.to_address, "0x886720a23db65b9bb1bc49e7cc6096f024cb97ab");
    assert!(!log.removed);

    // Non-Transfer topic ignored.
    assert!(
        parse_erc20_transfer_fields(
            84532,
            "0x0000000000000000000000000000000000000000000000000000000000000000",
            &address_to_topic("0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB"),
            "0x1",
            &tx,
            "0x0",
            "0x64",
            false,
        )
        .is_none()
    );

    assert_eq!(compute_confirmations(101, 100), 2);
    assert_eq!(sum_transfer_amounts([5, 7, 11]), Some(23));
    assert_eq!(sum_transfer_amounts([u128::MAX, 1]), None);
    assert_eq!(
        next_invoice_status(0, 50_000_000, 10, 2),
        InvoiceStatus::Pending
    );
    assert_eq!(
        next_invoice_status(50_000_000, 50_000_000, 1, 2),
        InvoiceStatus::Confirming
    );
    assert_eq!(
        next_invoice_status(50_000_000, 50_000_000, 2, 2),
        InvoiceStatus::Confirmed
    );

    let wh = build_webhook_delivery(
        "payment.confirmed",
        "inv-1",
        84532,
        50_000_000,
        2,
        "sec",
        1_700_000_000,
    );
    assert!(wh.signature_header.starts_with("t=1700000000,v1="));
    assert_eq!(wh.signature_header.len(), "t=1700000000,v1=".len() + 64);
    let payload: serde_json::Value = serde_json::from_str(&wh.payload_json).unwrap();
    assert_eq!(payload["eventId"], "payment.confirmed:inv-1");
    assert_eq!(payload["invoiceId"], "inv-1");
    assert_eq!(payload["receivedAmount"], "50000000");
    let webhook_secret = SecretString::from("sec".to_string());
    assert!(crate::secret_util::verify_webhook_hmac(
        &webhook_secret,
        &wh.signature_header,
        &wh.payload_json,
        1_700_000_000,
        0
    ));
    assert!(!crate::secret_util::verify_webhook_hmac(
        &webhook_secret,
        &wh.signature_header,
        &format!("{} ", wh.payload_json),
        1_700_000_000,
        0
    ));
    let retry = build_webhook_delivery(
        "payment.confirmed",
        "inv-1",
        84532,
        50_000_000,
        2,
        "sec",
        1_700_000_001,
    );
    assert_eq!(retry.event_id, wh.event_id);
    assert_eq!(retry.payload_json, wh.payload_json);

    let escaped = build_webhook_delivery(
        "payment.confirmed\"",
        "invoice\n1",
        84532,
        50_000_000,
        2,
        "sec",
        1_700_000_000,
    );
    let escaped_payload: serde_json::Value = serde_json::from_str(&escaped.payload_json).unwrap();
    assert_eq!(escaped_payload["invoiceId"], "invoice\n1");
    assert_eq!(escaped_payload["event"], "payment.confirmed\"");
}
