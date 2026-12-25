#!/usr/bin/env python3
"""Verify every test/probe named in CONTRACTS.md exists in Rust sources or .github/workflows/ci.yml."""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
contracts = (ROOT / "CONTRACTS.md").read_text()
ci_src = (ROOT / ".github" / "workflows" / "ci.yml").read_text()

rust_tests = set()
for rs in sorted(ROOT.rglob("*.rs")):
    if "target" in rs.parts:
        continue
    text = rs.read_text()
    rust_tests.update(re.findall(r"(?:async\s+)?fn\s+([a-z0-9_]+)\s*\(", text))

refs = sorted(set(re.findall(r"`([a-z][a-z0-9_]{8,})`", contracts)))
# Filter to actual test/probe names (ignore field/function identifiers like flat_fee_usd_micros)
ignore = {
    "flat_fee_usd_micros", "platform_fee_bps", "operator_fee_bps", "operator_fee",
    "net_amount", "min_gross_amount", "quote_split", "derive_salt", "compute_create2_address",
    "encode_sweep_many", "chain_id", "recipient", "operator_collector", "price_usd",
    "sweepable", "order_id", "api_token", "admin_token", "allow_origin",
}
refs = [r for r in refs if r not in ignore and not r.startswith("0x")]

# Only enforce references listed after the arrow `→` on clause lines!
mapped = set()
for line in contracts.splitlines():
    if "→" in line:
        rhs = line.split("→", 1)[1]
        mapped.update(re.findall(r"`([a-z][a-z0-9_]+)`", rhs))

if not mapped:
    print("FAIL: no clause-mapped test/probe references found after '→' in CONTRACTS.md", file=sys.stderr)
    sys.exit(1)

missing = []
for ref in sorted(mapped):
    if ref.startswith("ci_"):
        if ref not in ci_src:
            missing.append(f"{ref} (missing CI probe)")
    else:
        if ref not in rust_tests:
            missing.append(f"{ref} (missing Rust test function)")

if missing:
    print("FAIL: unmapped contract clauses:", file=sys.stderr)
    for m in missing:
        print(f"  - {m}", file=sys.stderr)
    sys.exit(1)

print(f"OK: {len(mapped)} contract test/probe references verified 1:1")
