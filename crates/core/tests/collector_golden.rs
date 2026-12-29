//! CORE-18 golden vector on the cloud side: the cloud signer and
//! the node verifier must agree on the exact canonical bytes of a
//! platform collector change, from shared core only.

use sweeproute_core::shared::signedconfig::collector::{
    PlatformCollectorChange, collector_canonical_bytes,
};

#[test]
fn core18_collector_canonical_bytes_golden_vector_cloud() {
    let change = PlatformCollectorChange {
        key_id: "platform-test".to_string(),
        operator_id: "op-A".to_string(),
        chain_id: 84532,
        epoch: 3,
        issued_at: 1_000,
        effective_at: 605_800,
        old_factory: [0x11; 20],
        old_collector: [0x22; 20],
        new_factory: [0x33; 20],
        new_collector: [0x44; 20],
        flat_micros: 1_000_000,
        platform_bps: 100,
        requested_by: "admin-1".to_string(),
        second_approver: "admin-2".to_string(),
        signing_key_ref: "secret://platform/collector-change-signing".to_string(),
    };
    let hex: String =
        collector_canonical_bytes(&change)
            .iter()
            .fold(String::new(), |mut acc, b| {
                use std::fmt::Write as _;
                let _ = write!(acc, "{b:02x}");
                acc
            });
    assert_eq!(
        hex,
        "7377656570726f7574653a706c6174666f726d2d636f6c6c6563746f722d6368616e67653a76310000000d706c6174666f726d2d74657374000000046f702d410000000761646d696e2d310000000761646d696e2d320000002a7365637265743a2f2f706c6174666f726d2f636f6c6c6563746f722d6368616e67652d7369676e696e670000000000014a34000000000000000300000000000003e80000000000093e681111111111111111111111111111111111111111222222222222222222222222222222222222222233333333333333333333333333333333333333334444444444444444444444444444444444444444000f42400064"
    );
}
