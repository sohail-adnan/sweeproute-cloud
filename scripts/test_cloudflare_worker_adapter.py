#!/usr/bin/env python3
"""Focused probes for Cloudflare Worker D1 and outbound-call invariants."""

import pathlib
import re
import sqlite3
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ADAPTER = ROOT / "adapters/cloudflare-worker/src"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def probe_idempotency_update() -> None:
    source = (ADAPTER / "d1_store.rs").read_text(encoding="utf-8")
    match = re.search(
        r'\.prepare\(\s*"(UPDATE invoices SET idempotency_key = .*?)"\s*,?\s*\)',
        source,
        re.DOTALL,
    )
    require(match is not None, "idempotency attachment SQL missing")
    sql = re.sub(r"\\\n\s*", " ", match.group(1))

    conn = sqlite3.connect(":memory:")
    conn.executescript(
        """
        CREATE TABLE invoices (
            chain_id INTEGER NOT NULL,
            order_id TEXT NOT NULL,
            idempotency_key TEXT UNIQUE,
            request_fingerprint TEXT,
            UNIQUE (chain_id, order_id)
        );
        INSERT INTO invoices (chain_id, order_id) VALUES (84532, 'order-a');
        """
    )
    conn.execute(sql, ("key-a", "a" * 64, 84532, "order-a"))
    require(conn.execute("SELECT changes()").fetchone()[0] == 1, "first key attach must update")
    conn.execute(sql, ("key-b", "b" * 64, 84532, "order-a"))
    require(conn.execute("SELECT changes()").fetchone()[0] == 0, "second key attach must be a no-op")
    row = conn.execute(
        "SELECT idempotency_key, request_fingerprint FROM invoices"
    ).fetchone()
    require(row == ("key-a", "a" * 64), f"existing key was overwritten: {row}")
    require(
        "meta()" in source
        and "m.changes" in source
        and "existing.salt.eq_ignore_ascii_case(expected_salt)" in source
        and "decide_idempotency" in source,
        "D1 attach must check affected rows and resolve races by salt+fingerprint",
    )
    request = (ADAPTER / "lib.rs").read_text(encoding="utf-8")
    require(
        "Idempotency-Key already used with a different payload" in source
        and "idempotency_response(" in request,
        "zero-row attach must resolve a replay or return conflict",
    )


def probe_outbound_rpc_and_hmac() -> None:
    watcher = (ADAPTER / "watcher.rs").read_text(encoding="utf-8")
    rpc = watcher.split("pub(crate) async fn worker_rpc_call", 1)[1]
    require("RequestRedirect::Manual" in rpc, "RPC redirects must not be followed")
    require(
        "".join(rpc.split()).index("status_code()") < "".join(rpc.split()).index("resp.json().await"),
        "RPC status must be checked before accepting a JSON result",
    )
    require("!(200..300).contains(&status)" in rpc, "non-2xx RPC response must fail")

    rpc_config = watcher.split("pub(crate) fn rpc_url_for_chain", 1)[1].split(
        "pub(crate) fn validate_outbound_url", 1
    )[0]
    require(
        rpc_config.index(".secret(key)") < rpc_config.index(".var(key)"),
        "secret RPC URL must take precedence over a plain variable",
    )
    outbox = (ADAPTER / "webhook_outbox.rs").read_text(encoding="utf-8")
    webhook = outbox.split("pub(crate) async fn post_hmac_webhook", 1)[1]
    require("RequestRedirect::Manual" in webhook, "webhook redirects must be refused")
    require(
        'headers.set("X-SweepRoute-Signature", &delivery.signature_header)' in webhook,
        "webhook must send the shared-core HMAC signature",
    )


def probe_watcher_fail_closed() -> None:
    # The scheduled handler delegates to watcher::run_payment_watcher; the
    # fail-closed logic lives in watcher.rs process_chain, not inline in
    # lib.rs. Probe the production location with ordering checks.
    lib = (ADAPTER / "lib.rs").read_text(encoding="utf-8")
    scheduled = lib.split("#[event(scheduled)]", 1)[1]
    require(
        "watcher::run_payment_watcher" in scheduled,
        "scheduled handler must delegate to the payment watcher",
    )
    watcher = (ADAPTER / "watcher.rs").read_text(encoding="utf-8")
    process = watcher.split("async fn process_chain", 1)[1]
    write_fail = process.index('"D1 deposit event write failed: {e}"))?;')
    reconcile = process.index("let mut reconciliations")
    require(
        write_fail < reconcile,
        "failed D1 event writes must stop reconciliation",
    )
    require(
        "rpc_logs(&logs)" in process
        and "malformed eth_getLogs entry" in process,
        "malformed RPC logs must not reconcile against stale D1 events",
    )
    require(
        ".amount" in process
        and ".parse::<u128>()" in process
        and "invoice.confirmations_required" in process
        and ".filter(|confirmations| *confirmations > 0)" in process,
        "invalid payment data must not be coerced into a confirmation",
    )
    outbox = (ADAPTER / "webhook_outbox.rs").read_text(encoding="utf-8")
    require(
        "ENQUEUE_WEBHOOK_DELIVERY_SQL" in process
        and ".batch(vec![enqueue_stmt, update_stmt])" in process
        and "webhook delivery failed; retry scheduled" in outbox,
        "confirmation must enqueue durably in the same batch; failed sends retry visibly",
    )
    auth = (ADAPTER / "auth.rs").read_text(encoding="utf-8")
    require(
        "Best-effort per-isolate rate limit" in auth
        and "not a global quota" in auth
        and "RateLimiter::new(120, 60)" in auth
        and "RateLimiter::new(600, 60)" in auth,
        "Worker rate-limit documentation/caps must remain honest and intact",
    )

def main() -> int:
    try:
        probe_idempotency_update()
        probe_outbound_rpc_and_hmac()
        probe_watcher_fail_closed()
    except (AssertionError, sqlite3.Error) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print("OK: Cloudflare Worker D1, RPC, rate-limit, and webhook probes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
