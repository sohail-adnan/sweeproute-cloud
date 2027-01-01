#!/usr/bin/env python3
"""Live SQLite execution test for Cloudflare D1 migrations.

Proves at runtime that:
- `invoices` CHECK rejects unsupported chain IDs (e.g. chain_id=1).
- `deposit_events` UNIQUE(chain_id, tx_hash, log_index) rejects replay inserts.
- `fee_policy_audit_log` triggers reject UPDATE and DELETE (append-only).
- `fee_policies` trigger rejects equal or decreasing `epoch` and accepts strictly increasing `epoch`.
- Invoice fee-terms snapshot columns (0003) round-trip, survive a later
  policy change unchanged, and `salt` is unique when present.
- Webhook confirmation/enqueue is atomic; delivery retries retain the same
  payload and signature across restart, with leases and successful completion.
"""
import pathlib
import re
import sqlite3
import uuid
import sys
import tempfile


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    mig_dir = root / "adapters" / "cloudflare-worker" / "migrations"
    sql_0001 = (mig_dir / "0001_d1_init.sql").read_text(encoding="utf-8")
    sql_0002 = (mig_dir / "0002_d1_payment_plane.sql").read_text(encoding="utf-8")
    sql_0003 = (mig_dir / "0003_d1_invoice_fee_terms.sql").read_text(encoding="utf-8")
    sql_0006 = (mig_dir / "0006_d1_policy_integrity_hardening.sql").read_text(encoding="utf-8")
    sql_0008 = (mig_dir / "0008_d1_webhook_outbox.sql").read_text(encoding="utf-8")

    conn = sqlite3.connect(":memory:")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(sql_0001)
    conn.executescript(sql_0002)
    conn.executescript(sql_0006)
    conn.executescript(sql_0003)
    conn.executescript(sql_0008)

    # 1. Unsupported chain_id MUST fail CHECK constraint.
    try:
        conn.execute(
            """INSERT INTO invoices
               (id, chain_id, order_id, deposit_address, recipient, operator_collector,
                token_address, token_decimals, expected_amount)
               VALUES ('inv-bad', 1, 'ord-1', '0x1111', '0x2222', '0x0000', '0x3333', 6, '50000000')"""
        )
        print("FAIL: invoices accepted unsupported chain_id=1", file=sys.stderr)
        return 1
    except sqlite3.IntegrityError:
        pass

    # 2. Valid invoice + deposit_event succeeds; replay on (chain_id, tx_hash, log_index) MUST fail UNIQUE.
    conn.execute(
        """INSERT INTO invoices
           (id, chain_id, order_id, deposit_address, recipient, operator_collector,
            token_address, token_decimals, expected_amount)
           VALUES ('inv-1', 84532, 'ord-1', '0x886720a23db65b9bb1bc49e7cc6096f024cb97ab',
                   '0xa001', '0x09e2', '0x036cbd53842c5426634e7929541ec2318f3dcf7e', 6, '50000000')"""
    )
    tx_hash = "0x" + "aa" * 32
    conn.execute(
        """INSERT INTO deposit_events (id, invoice_id, chain_id, tx_hash, log_index, block_number, amount, removed)
           VALUES ('ev-1', 'inv-1', 84532, ?, 0, 100, '50000000', 0)""",
        (tx_hash,),
    )
    try:
        conn.execute(
            """INSERT INTO deposit_events (id, invoice_id, chain_id, tx_hash, log_index, block_number, amount, removed)
               VALUES ('ev-2', 'inv-1', 84532, ?, 0, 100, '50000000', 0)""",
            (tx_hash,),
        )
        print("FAIL: deposit_events allowed duplicate (chain_id, tx_hash, log_index)", file=sys.stderr)
        return 1
    except sqlite3.IntegrityError:
        pass

    # 3. Audit log is append-only (UPDATE and DELETE MUST abort).
    conn.execute(
        """INSERT INTO fee_policy_audit_log
           (chain_id, operator_collector, recipient, new_flat_usd_micros,
            new_platform_bps, new_operator_bps, actor, reason)
           VALUES (8453, '0x09e2', '0xa001', 1000000, 100, 200, 'admin', 'init')"""
    )
    for stmt in (
        "UPDATE fee_policy_audit_log SET reason = 'tampered' WHERE id = 1",
        "DELETE FROM fee_policy_audit_log WHERE id = 1",
    ):
        try:
            conn.execute(stmt)
            print(f"FAIL: audit trigger did not block: {stmt}", file=sys.stderr)
            return 1
        except sqlite3.IntegrityError as exc:
            assert "append-only" in str(exc), f"unexpected error: {exc}"
    audit_row = conn.execute(
        "SELECT reason FROM fee_policy_audit_log WHERE id = 1"
    ).fetchone()
    assert audit_row == ("init",), f"audit mutation attempt changed the row: {audit_row}"

    # 4. Policy epoch MUST strictly increase.
    try:
        conn.execute(
            """INSERT INTO fee_policies
               (id, chain_id, operator_collector, recipient, epoch, updated_by)
               VALUES ('pol-negative', 8453, '0x09e2', '0xa002', -1, 'admin')"""
        )
        print("FAIL: fee_policies accepted a negative initial epoch", file=sys.stderr)
        return 1
    except sqlite3.IntegrityError as exc:
        assert "non-negative" in str(exc), f"unexpected error: {exc}"
    conn.execute(
        """INSERT INTO fee_policies (id, chain_id, operator_collector, recipient, epoch, updated_by)
           VALUES ('pol-1', 8453, '0x09e2', '0xa001', 1, 'admin')"""
    )
    for bad_epoch in (1, 0):
        try:
            conn.execute("UPDATE fee_policies SET epoch = ? WHERE id = 'pol-1'", (bad_epoch,))
            print(f"FAIL: epoch trigger accepted non-increasing epoch={bad_epoch}", file=sys.stderr)
            return 1
        except sqlite3.IntegrityError as exc:
            assert "strictly increase" in str(exc), f"unexpected error: {exc}"
    got_epoch = conn.execute("SELECT epoch FROM fee_policies WHERE id = 'pol-1'").fetchone()[0]
    assert got_epoch == 1, f"rejected epoch regression mutated the policy: {got_epoch}"
    conn.execute("UPDATE fee_policies SET epoch = 2 WHERE id = 'pol-1'")
    got_epoch = conn.execute("SELECT epoch FROM fee_policies WHERE id = 'pol-1'").fetchone()[0]
    assert got_epoch == 2, f"expected epoch 2, got {got_epoch}"

    # 5. Persisted invoice fee terms round-trip and are isolated from a
    # later policy change (issue #2 P0-3).
    salt = "0x" + "cd" * 32
    conn.execute(
        """INSERT INTO invoices
           (id, chain_id, order_id, deposit_address, recipient, operator_collector,
            token_address, token_decimals, expected_amount,
            flat_fee_usd_micros, platform_fee_bps, operator_fee_bps,
            policy_epoch, policy_source, salt)
           VALUES (?, 84532, 'ord-fee-1', '0x886720a23db65b9bb1bc49e7cc6096f024cb97ab',
                   '0xa001', '0x09e2', '0x036cbd53842c5426634e7929541ec2318f3dcf7e', 6,
                   '50000000', 500000, 50, 150, 7, 'stored', ?)""",
        (salt, salt),
    )
    # Policy changes afterwards (epoch must increase: pol-1 is at epoch 2).
    conn.execute(
        "UPDATE fee_policies SET flat_fee_usd_micros = 250000, platform_fee_bps = 25, "
        "operator_fee_bps = 300, epoch = 3 WHERE id = 'pol-1'"
    )
    row = conn.execute(
        "SELECT flat_fee_usd_micros, platform_fee_bps, operator_fee_bps, policy_epoch, "
        "policy_source, salt FROM invoices WHERE order_id = 'ord-fee-1'"
    ).fetchone()
    assert row == (500000, 50, 150, 7, "stored", salt), f"invoice terms mutated: {row}"
    # Duplicate salt is rejected; empty-salt legacy rows may coexist.
    try:
        conn.execute(
            """INSERT INTO invoices
               (id, chain_id, order_id, deposit_address, recipient, operator_collector,
                token_address, token_decimals, expected_amount, salt)
               VALUES ('inv-dup-salt', 84532, 'ord-fee-2', '0x1111', '0xa001', '0x09e2',
                       '0x3333', 6, '50000000', ?)""",
            (salt,),
        )
        print("FAIL: invoices allowed duplicate salt", file=sys.stderr)
        return 1
    except sqlite3.IntegrityError:
        pass
    # Fee caps are enforced on the snapshot columns too.
    try:
        conn.execute(
            """INSERT INTO invoices
               (id, chain_id, order_id, deposit_address, recipient, operator_collector,
                token_address, token_decimals, expected_amount, flat_fee_usd_micros)
               VALUES ('inv-bad-fee', 84532, 'ord-fee-3', '0x1111', '0xa001', '0x09e2',
                       '0x3333', 6, '50000000', 1000001)"""
        )
        print("FAIL: invoices accepted flat_fee_usd_micros above cap", file=sys.stderr)
        return 1
    except sqlite3.IntegrityError:
        pass

    # 6. Webhook confirmation and durable enqueue use the exact production
    # SQL; failed deliveries retain identical bytes and can retry after restart.
    watcher_rs = (
        root / "adapters" / "cloudflare-worker" / "src" / "watcher.rs"
    ).read_text(encoding="utf-8")
    outbox_rs = (
        root / "adapters" / "cloudflare-worker" / "src" / "webhook_outbox.rs"
    ).read_text(encoding="utf-8")
    worker_rs = (
        root / "adapters" / "cloudflare-worker" / "src" / "lib.rs"
    ).read_text(encoding="utf-8")

    def raw_sql_const(source, name, declaration):
        match = re.search(
            rf"{declaration} {name}: &str = r#\"(.*?)\"#;",
            source,
            re.S,
        )
        assert match, f"{name} SQL constant not found"
        return match.group(1)

    def bind_sql(sql, *params):
        return conn.execute(sql, {str(i + 1): value for i, value in enumerate(params)})

    enqueue_sql = raw_sql_const(
        outbox_rs, "ENQUEUE_WEBHOOK_DELIVERY_SQL", r"pub\(crate\) const"
    )
    select_sql = raw_sql_const(outbox_rs, "SELECT_WEBHOOK_DELIVERIES_SQL", "const")
    claim_sql = raw_sql_const(outbox_rs, "CLAIM_WEBHOOK_DELIVERY_SQL", "const")
    retry_sql = raw_sql_const(outbox_rs, "RETRY_WEBHOOK_DELIVERY_SQL", "const")
    delivered_sql = raw_sql_const(outbox_rs, "MARK_WEBHOOK_DELIVERY_SENT_SQL", "const")
    reconcile_sql = raw_sql_const(
        watcher_rs, "UPDATE_INVOICE_RECONCILIATION_SQL", "const"
    )
    conn.execute(
        """INSERT INTO invoices
           (id, chain_id, order_id, deposit_address, recipient, operator_collector,
            token_address, token_decimals, expected_amount)
           VALUES ('inv-wh-1', 84532, 'ord-wh-1', '0x4444', '0xa001', '0x09e2',
                   '0x3333', 6, '50000000')"""
    )
    conn.commit()
    try:
        with conn:
            bind_sql(
                enqueue_sql,
                "payment.confirmed:rollback",
                "inv-wh-1",
                "https://merchant.example/hook",
                "payment.confirmed",
                "{}",
                "t=1700000000,v1=" + "00" * 32,
                1700000000,
            )
            bind_sql(reconcile_sql, "50000000", 6, "invalid-status", "inv-wh-1", "pending")
        raise AssertionError("failed invoice transition must roll back webhook enqueue")
    except sqlite3.IntegrityError:
        pass
    rollback_status = conn.execute(
        "SELECT status FROM invoices WHERE id = 'inv-wh-1'"
    ).fetchone()
    assert rollback_status == ("pending",), rollback_status
    rollback_outbox = conn.execute(
        "SELECT COUNT(*) FROM webhook_deliveries WHERE id = 'payment.confirmed:rollback'"
    ).fetchone()
    assert rollback_outbox == (0,), rollback_outbox

    event_id = "payment.confirmed:inv-wh-1"
    body = '{"eventId":"payment.confirmed:inv-wh-1","event":"payment.confirmed"}'
    signature = "t=1700000000,v1=" + "ab" * 32
    with conn:
        bind_sql(
            enqueue_sql,
            event_id,
            "inv-wh-1",
            "https://merchant.example/hook",
            "payment.confirmed",
            body,
            signature,
            1700000000,
        )
        bind_sql(reconcile_sql, "50000000", 6, "confirmed", "inv-wh-1", "pending")
    outbox = conn.execute(
        """SELECT id, status, attempts, payload_json, signature_header
           FROM webhook_deliveries WHERE id = ?""",
        (event_id,),
    ).fetchone()
    assert outbox == (event_id, "pending", 0, body, signature), outbox
    outbox_columns = {
        row[1] for row in conn.execute("PRAGMA table_info(webhook_deliveries)")
    }
    assert not any("secret" in column.lower() for column in outbox_columns), outbox_columns
    bind_sql(
        enqueue_sql,
        "payment.confirmed:duplicate",
        "inv-wh-1",
        "https://merchant.example/hook",
        "payment.confirmed",
        body,
        signature,
        1700000000,
    )
    assert conn.execute(
        "SELECT COUNT(*) FROM webhook_deliveries WHERE invoice_id = 'inv-wh-1'"
    ).fetchone() == (1,), "confirmed invoice must not enqueue a second event"
    assert bind_sql(select_sql, 1700000000).fetchall()[0][0] == event_id

    claimed = bind_sql(claim_sql, event_id, 1700000300, 1700000000)
    assert claimed.rowcount == 1, "first webhook worker must claim delivery"
    duplicate_claim = bind_sql(claim_sql, event_id, 1700000300, 1700000000)
    assert duplicate_claim.rowcount == 0, "active lease must block duplicate send"
    bind_sql(retry_sql, event_id, 1700000060)
    assert bind_sql(select_sql, 1700000059).fetchall() == [], "retry must honor backoff"

    with tempfile.TemporaryDirectory() as temp_dir:
        db_path = pathlib.Path(temp_dir) / "webhook-retry.sqlite"
        conn.commit()
        disk_conn = sqlite3.connect(db_path)
        conn.backup(disk_conn)
        disk_conn.close()
        conn.close()
        conn = sqlite3.connect(db_path)
        conn.execute("PRAGMA foreign_keys = ON;")
        row = conn.execute(
            "SELECT payload_json, signature_header, attempts FROM webhook_deliveries WHERE id = ?",
            (event_id,),
        ).fetchone()
        assert row == (body, signature, 1), f"retry bytes/attempt not durable: {row}"
        assert bind_sql(select_sql, 1700000060).fetchall()[0][0] == event_id
        assert bind_sql(claim_sql, event_id, 1700000360, 1700000060).rowcount == 1
        assert bind_sql(delivered_sql, event_id, 1700000061).rowcount == 1
        final = conn.execute(
            "SELECT status, delivered_at_unix FROM webhook_deliveries WHERE id = ?",
            (event_id,),
        ).fetchone()
        assert final == ("delivered", 1700000061), final
        assert bind_sql(select_sql, 1700001000).fetchall() == [], "delivered event must not resend"
        conn.commit()
        reopened_db = sqlite3.connect(":memory:")
        conn.backup(reopened_db)
        conn.close()
        conn = reopened_db
    conn.execute("DELETE FROM webhook_deliveries WHERE id = ?", (event_id,))
    conn.execute("DELETE FROM invoices WHERE id = 'inv-wh-1'")
    conn.commit()

    print("OK: D1 migrations verified against real SQLite (UNIQUE, CHECK, append-only audit, monotonic epoch, persisted invoice fee terms)")
    # 5. P0-2 exactly-once sweep (migration 0003 + production SQL constants
    #    extracted from crates/sweep/src/lib.rs, executed for real).
    mig_0003 = mig_dir / "0005_d1_sweep_exactly_once.sql"
    if not mig_0003.exists():
        print("FAIL: 0005_d1_sweep_exactly_once.sql missing (confirmed payments never swept)", file=sys.stderr)
        return 1
    conn.executescript(mig_0003.read_text(encoding="utf-8"))
    mig_0007 = mig_dir / "0007_d1_watcher_cursors.sql"
    if not mig_0007.exists():
        print("FAIL: 0007_d1_watcher_cursors.sql missing (watcher catch-up is not persistent)", file=sys.stderr)
        return 1
    conn.executescript(mig_0007.read_text(encoding="utf-8"))

    cursor_upsert = (
        "INSERT INTO watcher_cursors (chain_id, next_block, updated_at) "
        "VALUES (?, ?, datetime('now')) "
        "ON CONFLICT (chain_id) DO UPDATE SET "
        "next_block = MAX(watcher_cursors.next_block, excluded.next_block), "
        "updated_at = datetime('now')"
    )
    conn.execute(cursor_upsert, (84532, 500))
    conn.execute(cursor_upsert, (84532, 250))
    conn.execute(cursor_upsert, (97, 1000))
    cursors = conn.execute(
        "SELECT chain_id, next_block FROM watcher_cursors ORDER BY chain_id"
    ).fetchall()
    assert cursors == [(97, 1000), (84532, 500)], f"chain cursor isolation/monotonicity failed: {cursors}"
    for bad_cursor in ((1, 10), (56, -1)):
        try:
            conn.execute(cursor_upsert, bad_cursor)
            print(f"FAIL: watcher cursor accepted invalid value {bad_cursor}", file=sys.stderr)
            return 1
        except sqlite3.IntegrityError:
            pass

    sweep_rs = (root / "crates" / "sweep" / "src" / "lib.rs").read_text(encoding="utf-8")

    def sql_const(name):
        m = re.search(rf'pub const {name}: &str =\s*"((?:[^"\\]|\\.)*)"', sweep_rs, re.S)
        assert m, f"{name} not found in crates/sweep/src/lib.rs"
        # Undo Rust string line-continuations and escapes.
        return re.sub(r"\\\n\s*", " ", m.group(1)).replace('\\"', '"')

    def ex(sql, *params):
        # ?N placeholders are named parameters for Python sqlite3.
        return conn.execute(sql, {str(i + 1): v for i, v in enumerate(params)})

    claim_sql = sql_const("CLAIM_CONFIRMED_SQL")
    create_sql = sql_const("CREATE_BATCH_SQL")

    # inv-1 becomes confirmed; a second confirmed invoice joins it.
    conn.execute(
        """UPDATE invoices SET status = 'confirmed', received_amount = '50000000',
           flat_fee_usd_micros = 1000000, platform_fee_bps = 100, operator_fee_bps = 200
           WHERE id = 'inv-1'"""
    )
    conn.execute(
        """INSERT INTO invoices
           (id, chain_id, order_id, deposit_address, recipient, operator_collector,
            token_address, token_decimals, expected_amount, received_amount, status)
           VALUES ('inv-2', 84532, 'ord-2', '0xbbbb', '0xa001', '0x09e2',
                   '0x036cbd53842c5426634e7929541ec2318f3dcf7e', 6, '50000000', '50000000', 'confirmed')"""
    )

    def new_batch():
        # CREATE_BATCH_SQL params are now ?1 batch id (generated in
        # Rust by the uuid crate, row 38), ?2 chain_id, ?3 now_unix.
        cur = ex(create_sql, "sweep-" + uuid.uuid4().hex, 84532, 1700000000)
        row = cur.fetchone()
        key = conn.execute(
            "SELECT idempotency_key FROM sweep_batches WHERE id = ?", (row[0],)
        ).fetchone()[0]
        assert key == row[0], f"batch creation must persist its idempotency key: {key}"
        return row[0]

    batch_a = new_batch()
    claimed_a = ex(claim_sql, batch_a, 84532, 50).fetchall()
    assert {r[0] for r in claimed_a} == {"inv-1", "inv-2"}, f"first claim: {claimed_a}"
    assert claimed_a[0][9] == 1000000, "persisted flat fee returned for calldata"

    # Concurrent/second claim wins nothing: exactly-once.
    batch_b = new_batch()
    claimed_b = ex(claim_sql, batch_b, 84532, 50).fetchall()
    assert claimed_b == [], f"second claim must win nothing, got {claimed_b}"

    # Idempotency key pinned to batch id and unique; tx hash unique.
    key_a = conn.execute("SELECT idempotency_key FROM sweep_batches WHERE id = ?", (batch_a,)).fetchone()[0]
    assert key_a == batch_a, f"idempotency key {key_a} != batch id {batch_a}"
    tx = "0x" + "cd" * 32
    conn.execute("UPDATE sweep_batches SET status = 'submitted', tx_hash = ? WHERE id = ?", (tx, batch_a))
    for stmt, params in (
        ("UPDATE sweep_batches SET idempotency_key = ? WHERE id = ?", (key_a, batch_b)),
        ("UPDATE sweep_batches SET tx_hash = ? WHERE id = ?", (tx, batch_b)),
        ("UPDATE sweep_batches SET status = 'bogus' WHERE id = ?", (batch_b,)),
    ):
        try:
            conn.execute(stmt, params)
            print(f"FAIL: sweep_batches accepted: {stmt}", file=sys.stderr)
            return 1
        except sqlite3.IntegrityError:
            pass
    # submission_unknown is a legal status (ambiguous relayer outcome).
    conn.execute("UPDATE sweep_batches SET status = 'submission_unknown' WHERE id = ?", (batch_b,))

    # Reverted sweep releases invoices for re-claim (production SQL).
    ex(sql_const("REVERT_BATCH_SQL"), batch_a, "reverted", 1700000100)
    ex(sql_const("RELEASE_INVOICES_SQL"), batch_a)
    batch_c = new_batch()
    claimed_c = ex(claim_sql, batch_c, 84532, 50).fetchall()
    assert {r[0] for r in claimed_c} == {"inv-1", "inv-2"}, "reverted invoices re-claimable"

    # Confirmed receipt marks only this batch's invoices swept.
    conn.execute("UPDATE sweep_batches SET status = 'submitted', tx_hash = ? WHERE id = ?",
                 ("0x" + "ef" * 32, batch_c))
    ex(sql_const("CONFIRM_BATCH_SQL"), batch_c, 1700000200)
    ex(sql_const("CONFIRM_INVOICES_SQL"), batch_c)
    swept = conn.execute("SELECT COUNT(*) FROM invoices WHERE status = 'swept'").fetchone()[0]
    assert swept == 2, f"expected 2 swept, got {swept}"

    # Keyset pages include every active invoice beyond the previous
    # one-page limit without skipping rows at page boundaries.
    conn.executemany(
        """INSERT INTO invoices
           (id, chain_id, order_id, deposit_address, recipient, operator_collector,
            token_address, token_decimals, expected_amount)
           VALUES (?, 84532, ?, '0x1111111111111111111111111111111111111111',
                   '0x2222222222222222222222222222222222222222',
                   '0x3333333333333333333333333333333333333333',
                   '0x4444444444444444444444444444444444444444', 6, '1')""",
        [(f"page-{i:03}", f"page-order-{i:03}") for i in range(205)],
    )
    paged_ids = []
    last_id = None
    while True:
        if last_id is None:
            page = conn.execute(
                "SELECT id FROM invoices WHERE status IN ('pending', 'confirming') "
                "ORDER BY id LIMIT 100"
            ).fetchall()
        else:
            page = conn.execute(
                "SELECT id FROM invoices WHERE status IN ('pending', 'confirming') AND id > ? "
                "ORDER BY id LIMIT 100",
                (last_id,),
            ).fetchall()
        if not page:
            break
        paged_ids.extend(row[0] for row in page)
        last_id = page[-1][0]
        if len(page) < 100:
            break
    assert [item for item in paged_ids if item.startswith("page-")] == [
        f"page-{i:03}" for i in range(205)
    ], "keyset pagination skipped or duplicated invoices past the first 100"

    mig_0009 = mig_dir / "0009_d1_invoice_created_block.sql"
    if not mig_0009.exists():
        print("FAIL: 0009_d1_invoice_created_block.sql missing (C22.E3 lookback)", file=sys.stderr)
        return 1
    conn.executescript(mig_0009.read_text(encoding="utf-8"))
    cols = [r[1] for r in conn.execute("PRAGMA table_info(invoices)").fetchall()]
    assert "created_block" in cols, f"created_block column missing: {cols}"
    conn.execute("UPDATE invoices SET created_block = 76815623 WHERE id = 'inv-1'")
    assert conn.execute(
        "SELECT created_block FROM invoices WHERE id = 'inv-1'"
    ).fetchone()[0] == 76815623

    mig_0010 = mig_dir / "0010_d1_watcher_lookback_done.sql"
    assert mig_0010.exists(), "0010 watcher lookback migration missing"
    conn.executescript(mig_0010.read_text(encoding="utf-8"))
    cols = [r[1] for r in conn.execute("PRAGMA table_info(invoices)").fetchall()]
    assert "watcher_lookback_done" in cols

    mig_0011 = mig_dir / "0011_d1_watcher_lookback_progress.sql"
    assert mig_0011.exists(), "0011 watcher lookback progress migration missing"
    conn.executescript(mig_0011.read_text(encoding="utf-8"))
    cols = [r[1] for r in conn.execute("PRAGMA table_info(invoices)").fetchall()]
    assert "watcher_lookback_next_block" in cols
    # C22.E6: progress advances even when created_block < 5000
    # (candidate saturates at block 0, never negative).
    progress_sql = raw_sql_const(watcher_rs, "LOOKBACK_PROGRESS_SQL", "const")
    conn.execute(
        "UPDATE invoices SET status = 'pending', chain_id = 84532, "
        "created_block = 500, watcher_lookback_done = 0, "
        "watcher_lookback_next_block = NULL WHERE id = 'inv-1'"
    )
    bind_sql(progress_sql, 200, 84532, 0)
    assert conn.execute(
        "SELECT watcher_lookback_next_block FROM invoices WHERE id = 'inv-1'"
    ).fetchone()[0] == 200

    # C23: admin moved to Worker; 0012 adds factory_deployments and
    # operators.policy_epoch, round-trips, and rejects bad chain ids.
    mig_0012 = mig_dir / "0012_d1_factory_deployments.sql"
    assert mig_0012.exists(), "0012 factory deployments migration missing (C23)"
    conn.executescript(mig_0012.read_text(encoding="utf-8"))
    op_cols = [r[1] for r in conn.execute("PRAGMA table_info(operators)").fetchall()]
    assert "policy_epoch" in op_cols, f"policy_epoch missing: {op_cols}"
    conn.execute(
        "INSERT INTO operators (id, name, operator_collector) VALUES ('op-1', 'Op', '0x09e2')"
    )
    assert conn.execute(
        "SELECT policy_epoch FROM operators WHERE id = 'op-1'"
    ).fetchone()[0] == 0
    conn.execute(
        "INSERT INTO factory_deployments (chain_id, factory_address, init_code_hash,"
        " fee_policy_signer, platform_collector) VALUES (84532, '0xfact', '0xhash', '0xsign', '0xcoll')"
    )
    assert conn.execute(
        "SELECT factory_address FROM factory_deployments WHERE chain_id = 84532"
    ).fetchone()[0] == "0xfact"
    try:
        conn.execute(
            "INSERT INTO factory_deployments (chain_id, factory_address, init_code_hash,"
            " fee_policy_signer, platform_collector) VALUES (1, '0xf', '0xh', '0xs', '0xc')"
        )
        print("FAIL: factory_deployments accepted chain_id=1", file=sys.stderr)
        return 1
    except sqlite3.IntegrityError:
        pass

    # U3: deployed admin search indexes the control audit stream,
    # whose seq/actor/action/detail shape matches the shadow's source.
    mig_0013 = mig_dir / "0013_d1_operator_control.sql"
    assert mig_0013.exists(), "0013 operator-control migration missing"
    conn.executescript(mig_0013.read_text(encoding="utf-8"))
    conn.execute(
        "INSERT INTO control_audit_log (actor, action, detail) "
        "VALUES ('admin', 'legacy.create', 'historic indexed phrase')"
    )

    # C6: 0014 adds credential_health (ported from shadow migration
    # 0006); the deployed Worker's list handler query, extracted
    # verbatim from admin.rs, returns the seeded rows joined with
    # operator names in (operator_id, name) order, and the status
    # CHECK rejects values outside ok/expiring/expired/missing.
    mig_0014 = mig_dir / "0014_d1_credential_health.sql"
    assert mig_0014.exists(), "0014 credential health migration missing (C6)"
    conn.executescript(mig_0014.read_text(encoding="utf-8"))
    # The reopened connection above does not inherit the FK pragma;
    # the FK assertion below needs it on (D1 enforces FKs itself).
    conn.commit()
    conn.execute("PRAGMA foreign_keys = ON;")
    assert conn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
    mig_0015 = mig_dir / "0015_d1_admin_search_fts.sql"
    assert mig_0015.exists(), "0015 admin-search FTS migration missing (U3)"
    search_migration = mig_0015.read_text(encoding="utf-8")
    conn.executescript(search_migration)
    conn.executescript(search_migration)
    admin_rs = (root / "adapters" / "cloudflare-worker" / "src" / "admin.rs").read_text(
        encoding="utf-8"
    )
    search_match = re.search(
        r'"(SELECT l\.seq AS seq.*?LIMIT 50)"', admin_rs, re.DOTALL
    )
    assert search_match, "admin search query not found in admin.rs"
    search_sql = re.sub(
        r"\s+", " ", search_match.group(1).replace("\\\n", " ")
    ).strip()
    history = conn.execute(search_sql, ('"historic indexed"',)).fetchall()
    assert history == [(1, "admin", "legacy.create", "historic indexed phrase")], history
    assert conn.execute(search_sql, ('"not present"',)).fetchall() == []
    conn.execute(
        "INSERT INTO control_audit_log (actor, action, detail) "
        "VALUES ('operator', 'config.publish', 'new trigger phrase')"
    )
    inserted = conn.execute(search_sql, ('"new trigger"',)).fetchall()
    assert inserted == [(2, "operator", "config.publish", "new trigger phrase")], inserted
    conn.execute(
        "UPDATE control_audit_log SET detail = 'updated trigger phrase' WHERE seq = 2"
    )
    assert conn.execute(search_sql, ('"new trigger"',)).fetchall() == []
    updated = conn.execute(search_sql, ('"updated trigger"',)).fetchall()
    assert updated == [(2, "operator", "config.publish", "updated trigger phrase")], updated
    conn.execute("DELETE FROM control_audit_log WHERE seq = 2")
    assert conn.execute(search_sql, ('"updated trigger"',)).fetchall() == []
    assert "CREATE VIRTUAL TABLE IF NOT EXISTS audit_search USING fts5(" in search_migration
    assert "content='control_audit_log'" in search_migration
    assert "VALUES('rebuild')" in search_migration

    admin_rs = (root / "adapters" / "cloudflare-worker" / "src" / "admin.rs").read_text(
        encoding="utf-8"
    )
    match = re.search(
        r'"(SELECT s\.operator_id AS operatorId.*?LIMIT 100)"', admin_rs, re.DOTALL
    )
    assert match, "credential-health list query not found in admin.rs"
    list_sql = re.sub(r"\s+", " ", match.group(1).replace("\\\n", " ")).strip()
    conn.execute(
        "INSERT INTO credential_health (operator_id, name, fingerprint, status,"
        " expires_at, reported_at) VALUES ('op-1', 'webhook', ?, 'missing', NULL, 1799999500)",
        ("cd" * 32,),
    )
    conn.execute(
        "INSERT INTO credential_health (operator_id, name, fingerprint, status,"
        " expires_at, reported_at) VALUES ('op-1', 'api-key', ?, 'expiring', 1800000000, 1799999000)",
        ("ab" * 32,),
    )
    rows = conn.execute(list_sql).fetchall()
    assert [r[2] for r in rows] == ["api-key", "webhook"], f"order/rows: {rows}"
    assert rows[0][0] == "op-1" and rows[0][1] == "Op", f"join columns: {rows[0]}"
    assert rows[0][4] == "expiring" and rows[0][5] == 1800000000
    assert rows[1][4] == "missing" and rows[1][5] is None
    try:
        conn.execute(
            "INSERT INTO credential_health (operator_id, name, fingerprint, status,"
            " expires_at, reported_at) VALUES ('op-1', 'bad', 'x', 'bogus', NULL, 1)"
        )
        print("FAIL: credential_health accepted status 'bogus'", file=sys.stderr)
        return 1
    except sqlite3.IntegrityError:
        pass
    try:
        conn.execute(
            "INSERT INTO credential_health (operator_id, name, fingerprint, status,"
            " expires_at, reported_at) VALUES ('ghost', 'api-key', 'x', 'ok', NULL, 1)"
        )
        print("FAIL: credential_health accepted unknown operator", file=sys.stderr)
        return 1
    except sqlite3.IntegrityError:
        pass

    # C6 ingest: the deployed Worker's writer is the upsert in
    # d1_store.rs (ported from the shadow's report_secret_health).
    # Extracted verbatim, it round-trips through the read handler's
    # SQL above: a first report lands, a second report for the same
    # (operator, name) updates that row instead of duplicating it.
    store_rs = (
        root / "adapters" / "cloudflare-worker" / "src" / "d1_store.rs"
    ).read_text(encoding="utf-8")
    match = re.search(
        r'"(INSERT INTO credential_health .*?reported_at = excluded\.reported_at)"',
        store_rs,
        re.DOTALL,
    )
    assert match, "credential-health ingest upsert not found in d1_store.rs"
    ingest_sql = re.sub(r"\s+", " ", match.group(1).replace("\\\n", " ")).strip()
    # sqlite3 wants qmark placeholders for a sequence; D1's ?N
    # numbering is positional, so the translation is exact.
    ingest_sql = re.sub(r"\?\d+", "?", ingest_sql)
    conn.execute(ingest_sql, ("op-1", "api-key", "ef" * 32, "ok", None, 1800001000))
    rows = conn.execute(list_sql).fetchall()
    assert [r[2] for r in rows] == ["api-key", "webhook"], f"ingest rows: {rows}"
    assert rows[0][3] == "ef" * 32 and rows[0][4] == "ok", f"ingest update: {rows[0]}"
    assert rows[0][5] is None and rows[0][6] == 1800001000
    conn.execute(
        ingest_sql, ("op-1", "api-key", "12" * 32, "expired", 1700000000, 1800002000)
    )
    count = conn.execute(
        "SELECT COUNT(*) FROM credential_health WHERE operator_id = 'op-1'"
        " AND name = 'api-key'"
    ).fetchone()[0]
    assert count == 1, f"re-report duplicated the row: count {count}"
    rows = conn.execute(list_sql).fetchall()
    assert rows[0][3] == "12" * 32 and rows[0][4] == "expired"
    assert rows[0][5] == 1700000000 and rows[0][6] == 1800002000

    print("OK: D1 migrations verified against real SQLite (constraints, FTS5 search rebuild/triggers, exactly-once sweep, monotonic isolated cursors, >100-invoice pagination, created_block lookback)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
