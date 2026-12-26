#!/usr/bin/env python3
"""C8.E3 / C9.I2 probe: vault-proof job shape + migration integrity.

Failing-test-first for the C8/C9 closure lane. Asserts:
- .github/workflows/c8c9-proof.yml exists, is workflow_dispatch only
  (never pull_request/push), main-only, typed confirmation, bound to
  the cloudflare-testnet environment (Sohail approval gate), masks
  both tokens, and runs scripts/c8c9_deployed_proof.py.
- The proof script prints status codes only: it must not print token
  values or response bodies, and must assert the exact status matrix.
- D1 migration numeric prefixes are unique, all migrations apply in
  order to a fresh SQLite database, and epoch/audit triggers reject
  violations at runtime (C9.I2; duplicate-0006 defect class).
- ci.yml wires this probe as ci_c8c9_proof_probe.
"""
import pathlib
import re
import sqlite3
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def fail(msg: str) -> int:
    print(f"FAIL: {msg}", file=sys.stderr)
    return 1


def main() -> int:
    wf_path = ROOT / ".github" / "workflows" / "c8c9-proof.yml"
    if not wf_path.is_file():
        return fail("c8c9-proof.yml missing (C8.E3 vault proof job)")
    wf = wf_path.read_text(encoding="utf-8")
    if "workflow_dispatch" not in wf:
        return fail("proof job must be workflow_dispatch only")
    if re.search(r"(?m)^\s*(pull_request|pull_request_target|push|workflow_run|schedule)\s*:", wf):
        return fail("proof job must never run on pull_request/push")
    if "prove-c8c9-testnet" not in wf:
        return fail("proof job needs typed confirmation prove-c8c9-testnet")
    if "refs/heads/main" not in wf:
        return fail("proof job must be main-only")
    if "cloudflare-testnet" not in wf:
        return fail("proof job must use cloudflare-testnet environment gate")
    if "::add-mask::" not in wf:
        return fail("proof job must mask token values")
    if "scripts/c8c9_deployed_proof.py" not in wf:
        return fail("proof job must run scripts/c8c9_deployed_proof.py")
    if "secrets.API_AUTH_TOKEN" not in wf or "secrets.ADMIN_AUTH_TOKEN" not in wf:
        return fail("proof job must read both tokens from the vault by name")

    script_path = ROOT / "scripts" / "c8c9_deployed_proof.py"
    if not script_path.is_file():
        return fail("scripts/c8c9_deployed_proof.py missing")
    script = script_path.read_text(encoding="utf-8")
    for needle in ("/admin/policies", "/chains", "401", "200",
                   "chainId=84532", "operatorCollector="):
        if needle not in script:
            return fail(f"proof script missing {needle}")
    # Status codes only: never print token variables or bodies.
    for bad in ("print(api_token", "print(admin_token", "print(body", "print(resp"):
        if bad in script:
            return fail(f"proof script may leak secrets/body via {bad}")

    mig_dir = ROOT / "adapters" / "cloudflare-worker" / "migrations"
    files = sorted(mig_dir.glob("*.sql"))
    prefixes = [f.name.split("_", 1)[0] for f in files]
    if len(prefixes) != len(set(prefixes)):
        return fail(f"duplicate D1 migration version prefix: {prefixes}")
    if prefixes != sorted(prefixes):
        return fail("D1 migration prefixes not in order")
    conn = sqlite3.connect(":memory:")
    conn.execute("PRAGMA foreign_keys = ON;")
    for f in files:
        try:
            conn.executescript(f.read_text(encoding="utf-8"))
        except sqlite3.Error as exc:
            return fail(f"migration {f.name} does not apply in order: {exc}")
    # Trigger runtime proof on the fully migrated schema.
    conn.execute(
        "INSERT INTO fee_policies (id, chain_id, operator_collector, recipient, epoch, updated_by)"
        " VALUES ('c9-pol', 8453, '0x09e2', '0xa001', 1, 'admin')"
    )
    for stmt in (
        "UPDATE fee_policies SET epoch = 1 WHERE id = 'c9-pol'",
        "UPDATE fee_policies SET epoch = 0 WHERE id = 'c9-pol'",
        "INSERT INTO fee_policies (id, chain_id, operator_collector, recipient, epoch, updated_by)"
        " VALUES ('c9-neg', 8453, '0x09e2', '0xa002', -1, 'admin')",
    ):
        try:
            conn.execute(stmt)
            return fail(f"epoch trigger accepted violation: {stmt}")
        except sqlite3.IntegrityError:
            pass
    conn.execute(
        "INSERT INTO fee_policy_audit_log"
        " (chain_id, operator_collector, recipient, new_flat_usd_micros,"
        "  new_platform_bps, new_operator_bps, actor, reason)"
        " VALUES (8453, '0x09e2', '0xa001', 1000000, 100, 200, 'admin', 'c9')"
    )
    for stmt in (
        "UPDATE fee_policy_audit_log SET reason = 'x' WHERE id = 1",
        "DELETE FROM fee_policy_audit_log WHERE id = 1",
    ):
        try:
            conn.execute(stmt)
            return fail(f"audit trigger accepted violation: {stmt}")
        except sqlite3.IntegrityError:
            pass

    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    if "ci_c8c9_proof_probe" not in ci or "test_c8c9_proof.py" not in ci:
        return fail("ci.yml does not wire ci_c8c9_proof_probe")
    print("OK: C8.E3 vault-proof job shape + C9.I2 migration/trigger proof")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
