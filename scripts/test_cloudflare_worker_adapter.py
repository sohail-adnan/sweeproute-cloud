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


def probe_merchant_write_deleted() -> None:
    # C24.E7: invoice creation is deleted from cloud. No code path may
    # insert or update invoices here; the merchant POST paths are 410
    # tombstones in modules.rs, and the operator container owns writes.
    for name in ("lib.rs", "d1_store.rs"):
        source = (ADAPTER / name).read_text(encoding="utf-8")
        require("INSERT INTO invoices" not in source, f"{name} still creates invoices")
        require(
            "UPDATE invoices SET idempotency_key" not in source,
            f"{name} still attaches idempotency keys",
        )
    modules = (ADAPTER / "modules.rs").read_text(encoding="utf-8")
    require("MERCHANT_WRITE_TOMBSTONES" in modules, "410 tombstones missing")
    require(
        "MERCHANT_WRITE_FROZEN_STATUS: u16 = 410" in modules,
        "merchant write freeze must stay 410",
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
        "crate::config::secret_or_var(env, key)" in rpc_config,
        "watcher rpc_url_for_chain must delegate to central config::secret_or_var",
    )
    config = (ADAPTER / "config.rs").read_text(encoding="utf-8")
    secret_or_var = config.split("pub(crate) fn secret_or_var", 1)[1].split(
        "#[cfg(test)]", 1
    )[0]
    require(
        secret_or_var.index("read_secret(env, key)")
        < secret_or_var.index("read_var(env, key)"),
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
        probe_merchant_write_deleted()
        probe_outbound_rpc_and_hmac()
        probe_watcher_fail_closed()
    except (AssertionError, sqlite3.Error) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print("OK: Cloudflare Worker D1, RPC, rate-limit, and webhook probes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
