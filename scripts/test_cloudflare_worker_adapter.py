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
        "meta()" in source and "meta.changes" in source and "Ok(changes > 0)" in source,
        "D1 attach must return whether the conditional update affected a row",
    )
    request = (ADAPTER / "lib.rs").read_text(encoding="utf-8")
    require(
        "invoice already has a different Idempotency-Key" in request
        and "idempotency_response(" in request,
        "zero-row attach must resolve a replay or return conflict",
    )


def probe_outbound_rpc_and_hmac() -> None:
    watcher = (ADAPTER / "watcher.rs").read_text(encoding="utf-8")
    rpc = watcher.split("pub(crate) async fn worker_rpc_call", 1)[1].split(
        "pub(crate) async fn post_hmac_webhook", 1
    )[0]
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
    webhook = watcher.split("pub(crate) async fn post_hmac_webhook", 1)[1]
    require("RequestRedirect::Manual" in webhook, "webhook redirects must be refused")
    require(
        'headers.set("X-SweepRoute-Signature", &delivery.signature_header)' in webhook,
        "webhook must send the shared-core HMAC signature",
    )


def probe_watcher_fail_closed() -> None:
    source = (ADAPTER / "lib.rs").read_text(encoding="utf-8")
    scheduled = source.split("#[event(scheduled)]", 1)[1]
    require(
        "event_write_failed" in scheduled and "if event_write_failed" in scheduled,
        "failed D1 event writes must stop reconciliation",
    )
    require(
        "let Some(logs) = logs_val.as_array() else" in scheduled,
        "malformed RPC logs must not reconcile against stale D1 events",
    )
    require(
        "ev.amount.parse::<u128>()" in scheduled
        and "expected_amount.parse::<u128>()" in scheduled
        and "confirmations_required <= 0" in scheduled,
        "invalid payment data must not be coerced into a confirmation",
    )
    require(
        "scheduled watcher webhook delivery failed" in scheduled,
        "failed webhook sends must be visible without logging secrets or payloads",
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
