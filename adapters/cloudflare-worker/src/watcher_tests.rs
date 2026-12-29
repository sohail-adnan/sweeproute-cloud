use super::*;

#[test]
fn scan_ranges_cover_more_than_two_hundred_blocks_without_gaps() {
    assert_eq!(
        scan_ranges(10, 459).collect::<Vec<_>>(),
        vec![(10, 209), (210, 409), (410, 459)]
    );
    assert!(scan_ranges(5, 4).next().is_none());
    assert_eq!(scan_start(Some(1), 1000), 0);
    assert_eq!(scan_start(Some(900), 1000), 700);
    assert_eq!(scan_start(None, 1000), 800);
    assert_eq!(scan_start(Some(1000), 500), 300);
}

#[test]
fn malformed_json_rpc_envelopes_fail_closed() {
    let valid = serde_json::json!({"jsonrpc":"2.0","id":1,"result":null});
    assert_eq!(
        crate::rpc::rpc_result(&valid, "test"),
        Ok(serde_json::Value::Null)
    );
    for invalid in [
        serde_json::json!({"jsonrpc":"1.0","id":1,"result":"0x1"}),
        serde_json::json!({"jsonrpc":"2.0","id":2,"result":"0x1"}),
        serde_json::json!({"jsonrpc":"2.0","id":1}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"error":null,"result":"0x1"}),
    ] {
        assert!(crate::rpc::rpc_result(&invalid, "test").is_err());
    }
    let error_response =
        serde_json::json!({"jsonrpc":"2.0","id":1,"error":{"message":"secret-value"}});
    assert_eq!(
        crate::rpc::rpc_result(&error_response, "test").unwrap_err(),
        "RPC error response (test)"
    );
}

#[test]
fn rpc_hex_and_log_decoding_reject_malformed_values() {
    assert_eq!(parse_rpc_hex_u64("0x10", "test"), Ok(16));
    assert!(parse_rpc_hex_u64("0x", "test").is_err());
    assert!(parse_rpc_hex_u64("10", "test").is_err());
    assert!(parse_rpc_hex_u64("0xzz", "test").is_err());
    assert!(parse_watcher_log(&serde_json::json!({}), 84532).is_err());
    assert!(rpc_logs(&serde_json::json!({"logs":[]})).is_err());
    assert!(matches!(rpc_logs(&serde_json::json!([])), Ok(logs) if logs.is_empty()));

    let mut log = serde_json::json!({
        "topics": [
            payment_plane::ERC20_TRANSFER_TOPIC,
            payment_plane::address_to_topic("0x1111111111111111111111111111111111111111"),
            payment_plane::address_to_topic("0x2222222222222222222222222222222222222222")
        ],
        "data": format!("0x{}01", "00".repeat(31)),
        "transactionHash": format!("0x{}", "aa".repeat(32)),
        "logIndex": "0x1",
        "blockNumber": "0x10",
        "address": "0x3333333333333333333333333333333333333333",
        "removed": false
    });
    assert_eq!(
        parse_watcher_log(&log, 84532).map(|(parsed, _)| (parsed.amount, parsed.block_number)),
        Ok((1, 16))
    );
    log["data"] = serde_json::json!("0x1");
    assert!(parse_watcher_log(&log, 84532).is_err());
}

#[test]
fn invoice_address_batches_cover_more_than_one_hundred_addresses() {
    let addresses = vec![(); 201];
    let batches = addresses.chunks(LOG_ADDRESS_BATCH_SIZE).collect::<Vec<_>>();
    assert_eq!(
        batches.iter().map(|batch| batch.len()).collect::<Vec<_>>(),
        vec![100, 100, 1]
    );
}

#[test]
fn test_watcher_lookback_from_invoice_creation_block() {
    // No cursor, invoice created at 10_000, latest 10_100: look back
    // 5_000 blocks before creation so a pre-creation payment is found.
    assert_eq!(scan_start_with_creation(None, 10_100, &[10_000]), 5_000);
    // Cursor past creation but creation recent: lookback still applies.
    assert_eq!(
        scan_start_with_creation(Some(10_050), 10_100, &[10_000]),
        5_000
    );
    // Lookback already done (caller passes none): normal overlap only.
    assert_eq!(scan_start_with_creation(Some(20_050), 20_100, &[]), 19_850);
    // Cursor inside the lookback window: scan from lookback start
    // (bounded, events deduped) so pre-creation payments are found.
    assert_eq!(
        scan_start_with_creation(Some(9_000), 10_100, &[10_000]),
        5_000
    );
    // Stale cursor far behind earliest pending creation: jump to the
    // lookback start, never rescan the whole stale gap.
    assert_eq!(
        scan_start_with_creation(Some(1_000), 60_100, &[60_000]),
        55_000
    );
    // Old pending invoice lookback not done: its window starts at
    // block 0, so the minimum contribution is 0. Segment planning
    // (C22.E6) scans recent first and resumes this lookback by
    // persisted progress, so it cannot trap new payments.
    assert_eq!(
        scan_start_with_creation(Some(1_001), 10_100, &[500, 10_010]),
        0
    );
    // Cursor landed at created + 1 before the row was inserted.
    assert_eq!(
        scan_start_with_creation(Some(10_001), 10_100, &[10_000]),
        5_000
    );
    // Cursor already passed creation, but creation is within the last
    // lookback window: still scan from created - lookback (live proof
    // invoice sat pending exactly this way).
    assert_eq!(
        scan_start_with_creation(Some(14_000), 14_500, &[10_000]),
        5_000
    );
    // No creation block recorded: previous behaviour unchanged.
    assert_eq!(scan_start_with_creation(None, 1_000, &[]), 800);
    assert_eq!(scan_start_with_creation(Some(900), 1_000, &[]), 700);
}

#[test]
fn test_watcher_recent_segment_before_lookback_and_progress_resumes() {
    // Live defect shape: cursor 76875696, latest 76898313, old pending
    // created 76860693 with no lookback progress, new payment after cursor.
    // Recent segment must come first and cover the cursor area; lookback
    // segment is bounded and resumes from persisted progress next run.
    let pending = vec![(76860693, None), (76875696, None)];
    let segments = plan_scan_segments(Some(76875696), 76898313, &pending);
    assert_eq!(segments[0].0, 76875496);
    assert!(segments[0].1 >= 76876174);
    assert_eq!(segments[1], (76855693, 76857692));
    let resumed = plan_scan_segments(
        Some(76875696),
        76898313,
        &[(76860693, Some(76857693)), (76875696, None)],
    );
    assert_eq!(resumed[1].0, 76857693);
    // Stale cursor jumps to lookback start, single segment.
    assert_eq!(
        plan_scan_segments(Some(1_000), 60_100, &[(60_000, None)]),
        vec![(55_000, 56_999)]
    );
    // No lookback pending: single recent segment.
    assert_eq!(
        plan_scan_segments(Some(20_050), 20_100, &[]),
        vec![(19_850, 20_100)]
    );
}

#[test]
fn outbound_url_local_exception_matches_exact_endpoints_only() {
    // The local-testnet exception: exact loopback endpoints pass.
    for ok in [
        "http://127.0.0.1",
        "http://127.0.0.1:8545",
        "http://127.0.0.1:8545/",
        "http://127.0.0.1:8545/rpc",
        "http://localhost",
        "http://localhost:8545",
        "http://localhost:8545/rpc?key=1",
    ] {
        assert!(validate_outbound_url(ok), "expected pass: {ok}");
    }
    // Lookalikes, userinfo, bad ports and bare query/fragment
    // tails never pass through the exception.
    for no in [
        "http://localhost.evil.example",
        "http://127.0.0.1.evil.example",
        "http://127.0.0.1@evil.example",
        "http://user@localhost:8545",
        "http://localhost:abc",
        "http://localhost:",
        "http://localhost:8545extra",
        "http://localhost?x=1",
        "http://localhost#frag",
        "https://localhost:8545",
        "http://192.168.1.1:8545",
    ] {
        assert!(!validate_outbound_url(no), "expected refuse: {no}");
    }
}

#[test]
fn typed_log_shape_keeps_the_per_field_error_messages() {
    let valid = serde_json::json!({
        "topics": [
            payment_plane::ERC20_TRANSFER_TOPIC,
            payment_plane::address_to_topic("0x1111111111111111111111111111111111111111"),
            payment_plane::address_to_topic("0x2222222222222222222222222222222222222222")
        ],
        "data": format!("0x{}01", "00".repeat(31)),
        "transactionHash": format!("0x{}", "aa".repeat(32)),
        "logIndex": "0x1",
        "blockNumber": "0x10",
        "address": "0x3333333333333333333333333333333333333333",
        "removed": false
    });
    let mut missing_data = valid.clone();
    if let Some(obj) = missing_data.as_object_mut() {
        obj.remove("data");
    }
    assert_eq!(
        parse_watcher_log(&missing_data, 84532).unwrap_err(),
        "RPC log missing data"
    );
    let mut numeric_topic = valid.clone();
    numeric_topic["topics"][1] = serde_json::json!(7);
    assert_eq!(
        parse_watcher_log(&numeric_topic, 84532).unwrap_err(),
        "RPC log has malformed topic1"
    );
    let mut bad_removed = valid.clone();
    bad_removed["removed"] = serde_json::json!("no");
    assert_eq!(
        parse_watcher_log(&bad_removed, 84532).unwrap_err(),
        "RPC log has malformed removed flag"
    );
    let mut short_topics = valid.clone();
    short_topics["topics"] = serde_json::json!(["0x00"]);
    assert_eq!(
        parse_watcher_log(&short_topics, 84532).unwrap_err(),
        "RPC Transfer log has malformed topics"
    );
}

