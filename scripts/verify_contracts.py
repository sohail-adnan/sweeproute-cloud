#!/usr/bin/env python3
"""Strict Rattle contract verifier for sweeproute-cloud.

Counts ONLY real Rust tests (#[test] / #[tokio::test] functions with assertions)
and real CI probe steps (`- name: ci_...` with non-echo `run:` in .github/workflows/ci.yml).
Maps multi-line bullets including Failure/Rollback lines and FAILS while any clause
(including [OPEN] clauses) is missing a real test or probe.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
contracts = (ROOT / "CONTRACTS.md").read_text()
ci_src = (ROOT / ".github" / "workflows" / "ci.yml").read_text()

# Real Rust tests: ONLY functions annotated with #[test] or #[tokio::test] (allowing extra attrs)
rust_tests = set()
test_pat = re.compile(
    r"#\[(?:tokio::)?test(?:\([^)]*\))?\]\s*(?:#\[[^\]]+\]\s*)*(?:async\s+)?fn\s+([a-z0-9_]+)\s*\([^)]*\)[^{]*\{"
)
for rs in sorted(ROOT.rglob("*.rs")):
    if "target" in rs.parts:
        continue
    src = rs.read_text()
    for m in test_pat.finditer(src):
        name = m.group(1)
        snippet = src[m.end():m.end() + 4000]
        if re.search(r"\b(assert!|assert_eq!|assert_ne!|matches!|expect\(|unwrap_err\()\b|\bassert(?:_eq|_ne)?!", snippet):
            rust_tests.add(name)

# Real CI steps: `- name: ci_xxx` followed by `run:` containing something other than just `echo`
ci_probes = set()
step_blocks = re.split(r"(?m)^\s*-\s+name:\s*", ci_src)
for block in step_blocks[1:]:
    first_line = block.splitlines()[0].strip()
    if re.match(r"^ci_[a-z0-9_]+$", first_line):
        run_m = re.search(r"(?ms)^\s*run:\s*(?:\|\s*\n(.*?)|(.+))(?:\Z|(?=^\s*-\s+name:))", block)
        if run_m:
            body = (run_m.group(1) or run_m.group(2) or "").strip()
            non_echo_lines = [
                ln.strip() for ln in body.splitlines()
                if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("echo ")
            ]
            if non_echo_lines:
                ci_probes.add(first_line)

open_sections = re.findall(r"(?m)^###\s+(C\d+\..*?)\[OPEN\]", contracts)
mapped = []
current_section = ""
buf = ""
for raw_line in contracts.splitlines():
    sec_m = re.match(r"^#{2,3}\s+(.*)$", raw_line)
    if sec_m:
        if buf and "→" in buf:
            rhs = buf.rsplit("→", 1)[1]
            for ref in re.findall(r"`([a-z][a-z0-9_]+)`", rhs):
                mapped.append((current_section, ref))
        buf = ""
        current_section = sec_m.group(1).strip()
        continue
    if raw_line.lstrip().startswith("- "):
        if buf and "→" in buf:
            rhs = buf.rsplit("→", 1)[1]
            for ref in re.findall(r"`([a-z][a-z0-9_]+)`", rhs):
                mapped.append((current_section, ref))
        buf = raw_line
    elif buf:
        buf += " " + raw_line.strip()
if buf and "→" in buf:
    rhs = buf.rsplit("→", 1)[1]
    for ref in re.findall(r"`([a-z][a-z0-9_]+)`", rhs):
        mapped.append((current_section, ref))

if not mapped:
    print("FAIL: no clause-mapped test/probe references found in CONTRACTS.md", file=sys.stderr)
    sys.exit(1)

missing = []
seen = set()
for section, ref in mapped:
    if (section, ref) in seen:
        continue
    seen.add((section, ref))
    if ref.startswith("ci_"):
        if ref not in ci_probes:
            missing.append(f"[{section}] {ref} (missing real non-echo CI step in .github/workflows/ci.yml)")
    else:
        if ref not in rust_tests:
            missing.append(f"[{section}] {ref} (missing real #[test]/#[tokio::test] function with assertions)")

print(f"Found {len(rust_tests)} real Rust tests, {len(ci_probes)} real CI probes, {len(open_sections)} [OPEN] sections.")
if missing:
    print("FAIL: unmapped or missing contract clauses:", file=sys.stderr)
    for m in missing:
        print(f"  - {m}", file=sys.stderr)
    sys.exit(1)

print(f"OK: all {len(seen)} contract test/probe mappings verified against real tests/probes.")
if open_sections:
    print("NOTE: [OPEN] sections still require owner review to close:")
    for s in open_sections:
        print(f"  - {s}")
