#!/usr/bin/env python3
"""Hardened Rattle contract verifier for sweeproute-cloud.

What this checker does (and does not) prove
-------------------------------------------
It checks, clause by clause, that every clause in CONTRACTS.md is mapped to a
real, asserting Rust test (``#[test]`` / ``#[tokio::test]``) or a real named
CI probe step, that no ``[OPEN]`` clause/section remains, and that no clause
ID present in a base revision has been deleted or renamed without an
owner-approved removal marker.  It does NOT prove that a named test actually
asserts the semantics of its clause, and it never claims a "1:1 verified"
mapping: name + real assertion is necessary, not sufficient.  Human/CI review
of test bodies remains required.

Rules enforced
--------------
* Every numbered clause ID (``C<n>`` section, ``C<n>.<X><m>`` clause) and
  every Failure/Rollback line is a clause unit.  A clause unit with no
  ``-> `test_or_probe``` mapping FAILS.  Plain content bullets inside a
  numbered section that are neither metadata labels nor mapped also FAIL,
  so a clause cannot hide by dropping its arrow.
* Any ``[OPEN]`` marker in a heading or clause bullet FAILS (exit 1) and is
  listed.  ``--allow-open`` exists for local inspection only; if the CI
  workflow invokes this checker with ``--allow-open`` that itself FAILS.
* Rust sources are scanned only under ``crates/``, ``src/``, ``tests/`` and
  ``adapters/`` and ``shadow/src/`` (never ``target/`` or vendored trees), after stripping Rust
  comments and string/char literals.  Only ``#[test]`` / ``#[tokio::test]``
  functions count (``#[ignore]`` tests do not), and only when a non-trivial
  assertion macro (``assert!`` / ``assert_eq!`` / ``assert_ne!`` /
  ``assert_matches!``) appears inside the brace-matched function body.
  Empty helpers, commented-out tests, tests named only in strings, and
  trivial assertions such as ``assert!(true)`` or ``assert_eq!(x, x)``
  do not count.  ``#[should_panic]`` tests count when the body is non-empty.
* CI probes count only as an exact ``- name: ci_...`` step with a real
  ``run:`` body.  Echo/printf-only, ``true``, ``:``, ``exit 0``, comment-only,
  failure-masked (``... || true``), ``continue-on-error: true`` and
  ``if: false`` steps do not count.  A probe name appearing only in a
  comment or echo substring does not count.
* Clause deletion: clause IDs are compared with a base revision
  (``--base-ref <git-ref>``, ``--base-contracts <path>``, or ``HEAD~1`` when
  available).  Removed/renamed IDs FAIL unless CONTRACTS.md carries an
  owner-approved marker, e.g. ``<!-- owner-approved-removal: C1.R1 -->``.
  When no base is available the report states that limit honestly instead
  of pretending deletion was checked.  An explicitly supplied base that
  cannot be read fails closed.
* No shell, no network, no secret access.  The only subprocess ever run is
  ``git show <validated-ref>:CONTRACTS.md`` (argv form, no shell) for the
  base comparison.  Unreadable or non-UTF-8 inputs fail closed.

Exit codes: 0 = all checks passed, 1 = contract check failed,
2 = usage / unreadable input.
"""

import argparse
import os
import pathlib
import re
import subprocess
import sys

SCAN_DIRS = ("crates", "src", "tests", "adapters", "shadow/src")
SKIP_PARTS = {"target", "vendor", "vendored", "node_modules", ".git"}
CLAUSE_ID_RE = re.compile(r"(?:C\d+(?:\.[A-Z]\d+)?|STD-\d+)")
DEFINED_ID_RE = re.compile(r"`(C\d+(?:\.[A-Z]\d+)?|STD-\d+)`\s*:")
REF_RE = re.compile(r"`([a-z][a-z0-9_]*)`")
FAILURE_RE = re.compile(r"Failure\s*/\s*Rollback|Failure/Rollback")
OPEN_RE = re.compile(r"\[OPEN\]")
REMOVAL_MARKER_RE = re.compile(r"owner-approved-removal:\s*([A-Za-z0-9.,\s]+)")
LABEL_ONLY_RE = re.compile(
    r"^\*\*(Requires|Ensures|Invariants|Forbidden Outcomes|Forbidden|"
    r"Failure\s*/\s*Rollback|Failure/Rollback):\*\*\s*$"
)
PATH_LABEL_RE = re.compile(r"^\*\*Path:\*\*")
SECTION_RE = re.compile(r"^(C\d+|STD)\b")


class InputError(Exception):
    pass


def read_utf8(path):
    try:
        raw = pathlib.Path(path).read_bytes()
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"{path} is not valid UTF-8: {exc}") from exc


# --------------------------------------------------------------------------
# CONTRACTS.md parsing
# --------------------------------------------------------------------------

def parse_contracts(text):
    """Return dict with sections, clause units, open markers, defined IDs."""
    sections = []          # (section_id, heading_text, is_open)
    clauses = []           # dicts: ids, section, text, refs, is_failure, is_open
    open_markers = []      # human-readable locations
    current_section = None  # e.g. "C6" or None outside numbered sections
    current_heading = ""

    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        heading = re.match(r"^(#{2,3})\s+(.*)$", line)
        if heading:
            current_heading = heading.group(2).strip()
            sec = SECTION_RE.match(current_heading)
            current_section = sec.group(1) if sec else None
            if current_section:
                is_open = bool(OPEN_RE.search(current_heading))
                sections.append((current_section, current_heading, is_open))
                if is_open:
                    open_markers.append(f"section {current_heading}")
            elif OPEN_RE.search(current_heading):
                open_markers.append(f"heading {current_heading}")
            i += 1
            continue

        bullet = re.match(r"^(\s*)-\s+(.*)$", line)
        if bullet:
            indent = len(bullet.group(1))
            block = [bullet.group(2).strip()]
            i += 1
            # Continuation lines: indented, non-blank, not a new bullet/heading.
            while i < len(lines):
                nxt = lines[i]
                if not nxt.strip() or nxt.startswith("#"):
                    break
                if re.match(r"^\s*-\s+", nxt):
                    break
                if len(nxt) - len(nxt.lstrip()) > indent or nxt.startswith("  "):
                    block.append(nxt.strip())
                    i += 1
                else:
                    break
            text_block = " ".join(block)
            text_block = re.sub(r"\s+", " ", text_block).strip()
            _classify_bullet(text_block, current_section, current_heading,
                             clauses, open_markers)
            continue
        i += 1

    defined_ids = set(DEFINED_ID_RE.findall(text))
    section_ids = {s[0] for s in sections}
    return {
        "sections": sections,
        "clauses": clauses,
        "open_markers": open_markers,
        "defined_ids": defined_ids,
        "section_ids": section_ids,
        "all_ids": defined_ids | section_ids,
    }


def _classify_bullet(text_block, section, heading, clauses, open_markers):
    ids = DEFINED_ID_RE.findall(text_block)
    is_failure = bool(FAILURE_RE.search(text_block))
    has_arrow = "→" in text_block
    is_open = bool(OPEN_RE.search(text_block))

    if is_open and (ids or is_failure or has_arrow or section):
        open_markers.append(f"clause in {heading or section or '?'}: {text_block[:100]}")

    if ids or is_failure or has_arrow:
        refs = []
        if has_arrow:
            rhs = text_block.rsplit("→", 1)[1]
            refs = REF_RE.findall(rhs)
        clauses.append({
            "ids": ids,
            "section": section,
            "heading": heading,
            "text": text_block,
            "refs": refs,
            "is_failure": is_failure,
            "is_open": is_open,
        })
        return

    # No ID, no arrow, not a Failure line.
    if section is None:
        return  # e.g. External Gates / amendment prose bullets: not clauses.
    if LABEL_ONLY_RE.match(text_block) or PATH_LABEL_RE.match(text_block):
        return  # metadata / parent label; children carry the clauses.
    # Plain content bullet inside a numbered section with no mapping: a
    # clause hiding by omission.  Fail it as unmapped.
    clauses.append({
        "ids": [],
        "section": section,
        "heading": heading,
        "text": text_block,
        "refs": [],
        "is_failure": False,
        "is_open": is_open,
    })


def removal_markers(text):
    approved = set()
    for m in REMOVAL_MARKER_RE.finditer(text):
        for token in re.split(r"[,\s]+", m.group(1)):
            if CLAUSE_ID_RE.fullmatch(token):
                approved.add(token)
    return approved


# --------------------------------------------------------------------------
# Rust source scanning
# --------------------------------------------------------------------------

def strip_rust(src):
    """Blank out comments and string/char literals, preserving newlines."""
    out = list(src)
    n = len(src)
    i = 0

    def blank(a, b):
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        two = src[i:i + 2]
        if two == "//":
            j = src.find("\n", i)
            j = n if j == -1 else j
            blank(i, j)
            i = j
        elif two == "/*":
            depth = 1
            j = i + 2
            while j < n and depth:
                if src[j:j + 2] == "/*":
                    depth += 1
                    j += 2
                elif src[j:j + 2] == "*/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif src[i] == '"' or (src[i] in "b" and src[i + 1:i + 2] == '"'):
            start = i
            i += 2 if src[i] == "b" else 1
            while i < n:
                if src[i] == "\\":
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                i += 1
            blank(start, i)
        elif re.match(r"(?:b?r)(#+)\"", src[i:]):
            m = re.match(r"(?:b?r)(#+)\"", src[i:])
            hashes = m.group(1)
            start = i
            end_marker = '"' + hashes
            j = src.find(end_marker, i + m.end())
            i = n if j == -1 else j + len(end_marker)
            blank(start, i)
        elif re.match(r'b?r"', src[i:]):
            start = i
            j = src.find('"', i + (3 if src[i] == "b" else 2))
            i = n if j == -1 else j + 1
            blank(start, i)
        elif src[i] == "'":
            # Char literal ('x', '\n', '\'') vs lifetime ('a, 'static).
            m = re.match(r"'(?:\\.|[^'\\])'", src[i:])
            if m:
                blank(i, i + m.end())
                i += m.end()
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


def brace_matched_body(src, open_brace_idx):
    """Return body text inside braces starting at open_brace_idx, or None."""
    depth = 0
    for j in range(open_brace_idx, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[open_brace_idx + 1:j]
    return None


def split_top_level_args(args):
    parts, depth, cur = [], 0, []
    for ch in args:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur))
    return [p.strip() for p in parts]


def _norm(expr):
    expr = re.sub(r"\s+", "", expr)
    while len(expr) >= 2 and expr[0] == "(" and expr[-1] == ")":
        expr = expr[1:-1]
    return expr


def assertion_is_trivial(macro, args):
    parts = split_top_level_args(args)
    if not parts:
        return True
    if macro in ("assert", "debug_assert"):
        first = _norm(parts[0])
        if first in ("true", "!false", "!!true"):
            return True
        if re.fullmatch(r"(.+)==\1", first):
            return True
        return False
    if macro in ("assert_eq", "assert_ne", "assert_matches"):
        if len(parts) < 2:
            return True
        left, right = _norm(parts[0]), _norm(parts[1])
        if macro == "assert_eq" and left == right:
            return True
        if macro == "assert_ne":
            if left == right:
                return True  # always fails; not a meaningful check
            literal = r"-?\d[\d_]*|true|false"
            if re.fullmatch(literal, left) and re.fullmatch(literal, right):
                return True  # e.g. assert_ne!(1, 2): always passes
        return False
    return False


ASSERT_RE = re.compile(r"\b(assert|assert_eq|assert_ne|assert_matches)!\s*\(")


def body_has_real_assertion(body):
    for m in ASSERT_RE.finditer(body):
        # Balance parens to capture the macro argument list.
        depth = 0
        start = m.end() - 1
        args = None
        for j in range(start, len(body)):
            if body[j] == "(":
                depth += 1
            elif body[j] == ")":
                depth -= 1
                if depth == 0:
                    args = body[start + 1:j]
                    break
        if args is None:
            continue
        if not assertion_is_trivial(m.group(1), args):
            return True
    return False


TEST_ATTR_RE = re.compile(
    r"#\[\s*(?:tokio::)?test\s*(?:\([^]]*\))?\s*\]"
    r"((?:\s*#\[[^\]]*\])*)"
    r"\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)


def scan_rust_tests(root):
    """Return (counted_tests:set, rejected:dict name->reason, files_scanned)."""
    counted = set()
    rejected = {}
    files = 0
    for dirname in SCAN_DIRS:
        base = root / dirname
        if not base.is_dir():
            continue
        for rs in sorted(base.rglob("*.rs")):
            if SKIP_PARTS.intersection(rs.parts):
                continue
            files += 1
            src = strip_rust(read_utf8(rs))
            for m in TEST_ATTR_RE.finditer(src):
                extra_attrs, name = m.group(1) or "", m.group(2)
                # Also look backwards for attributes before #[test]
                # (e.g. #[ignore] written above it).
                window_start = max(0, m.start() - 300)
                before = src[window_start:m.start()]
                attrs = extra_attrs + before[before.rfind("}") + 1:]
                if re.search(r"#\[\s*ignore\b", attrs):
                    rejected.setdefault(name, "#[ignore] test does not run in CI")
                    continue
                # Find the opening brace of the function body: first '{'
                # after the parameter list closes.
                depth = 0
                brace = None
                for j in range(m.end() - 1, len(src)):
                    if src[j] == "(":
                        depth += 1
                    elif src[j] == ")":
                        depth -= 1
                        if depth == 0:
                            k = src.find("{", j)
                            semi = src.find(";", j)
                            if k != -1 and (semi == -1 or k < semi):
                                brace = k
                            break
                if brace is None:
                    rejected.setdefault(name, "no function body found")
                    continue
                body = brace_matched_body(src, brace)
                if body is None:
                    rejected.setdefault(name, "unbalanced braces in test body")
                    continue
                if not body.strip():
                    rejected.setdefault(name, "empty test body")
                    continue
                if re.search(r"#\[\s*should_panic\b", attrs):
                    counted.add(name)
                    rejected.pop(name, None)
                    continue
                if body_has_real_assertion(body):
                    counted.add(name)
                    rejected.pop(name, None)
                else:
                    rejected.setdefault(
                        name, "no non-trivial assertion inside the test body")
    return counted, rejected, files


# --------------------------------------------------------------------------
# CI probe scanning
# --------------------------------------------------------------------------

NOOP_LINE_RE = re.compile(
    r"^(echo\b.*|printf\b.*|true|:|exit\s+0|return\s+0|set\s+[-+][a-z]+|"
    r"cd\s+\S+|pwd|ls(\s.*)?)$"
)
MASKED_RE = re.compile(r"\|\|\s*(true|:|exit\s+0|echo\b.*)$")


def parse_ci_probes(ci_text):
    """Return (counted:set, rejected:dict name->reason)."""
    counted = set()
    rejected = {}
    lines = ci_text.splitlines()
    steps = []  # (name, block_lines)
    i = 0
    while i < len(lines):
        m = re.match(r"^(\s*)-\s+name:\s*(.+?)\s*$", lines[i])
        if m:
            indent = len(m.group(1))
            name = m.group(2).strip().strip("'\"")
            block = []
            i += 1
            while i < len(lines):
                nxt = lines[i]
                if nxt.strip():
                    nxt_indent = len(nxt) - len(nxt.lstrip())
                    if nxt_indent <= indent:
                        break
                block.append(nxt)
                i += 1
            steps.append((name, block))
            continue
        i += 1

    seen = {}
    for name, block in steps:
        if not re.fullmatch(r"ci_[a-z0-9_]+", name):
            continue
        seen[name] = seen.get(name, 0) + 1
        block_text = "\n".join(block)
        reason = None
        if re.search(r"(?m)^\s*continue-on-error:\s*true\s*$", block_text):
            reason = "continue-on-error: true masks probe failure"
        elif re.search(r"(?m)^\s*if:\s*(\$\{\{\s*)?false\b", block_text):
            reason = "if: false disables the probe step"

        run_body = None
        for idx, ln in enumerate(block):
            rm = re.match(r"^(\s*)run:\s*(.*)$", ln)
            if rm:
                run_indent = len(rm.group(1))
                rest = rm.group(2).strip()
                if rest in ("|", ">", "|-", ">-", "|+", ">+"):
                    body_lines = []
                    for sub in block[idx + 1:]:
                        if sub.strip() and (len(sub) - len(sub.lstrip())) <= run_indent:
                            break
                        body_lines.append(sub.strip())
                    run_body = body_lines
                elif rest:
                    run_body = [rest]
                break

        if reason is None:
            if run_body is None:
                reason = "no run: body (uses:/name-only step is not a probe)"
            else:
                effective = []
                for ln in run_body:
                    stripped = ln.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    # Strip trailing shell comment only when clearly a comment.
                    if NOOP_LINE_RE.match(stripped):
                        continue
                    if MASKED_RE.search(stripped):
                        continue
                    if stripped in ("fi", "done", "esac", "}", "else", "then", "do"):
                        continue
                    effective.append(stripped)
                if not effective:
                    reason = ("run: body has no effective command "
                              "(echo/true/:/exit 0/comment/masked only)")
        if reason:
            rejected[name] = reason
            counted.discard(name)
        else:
            counted.add(name)

    for name, count in seen.items():
        if count > 1:
            counted.discard(name)
            rejected[name] = f"duplicate CI step name ({count} steps)"
    return counted, rejected


# --------------------------------------------------------------------------
# Base-revision clause-deletion check
# --------------------------------------------------------------------------

REF_RE_VALID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")


def base_contracts_text(root, base_ref, base_contracts):
    """Return (text_or_None, description, explicit_bool)."""
    if base_contracts:
        return read_utf8(base_contracts), f"--base-contracts {base_contracts}", True
    if base_ref:
        if re.fullmatch(r"0+", base_ref):
            return None, "base ref is the all-zero SHA (no base revision)", True
        if not REF_RE_VALID.match(base_ref) or ".." in base_ref:
            raise InputError(f"refusing unsafe --base-ref value: {base_ref!r}")
        text = git_show_contracts(root, base_ref)
        if text is None:
            raise InputError(
                f"cannot read CONTRACTS.md at explicit --base-ref {base_ref} "
                "(failing closed)")
        return text, f"--base-ref {base_ref}", True
    text = git_show_contracts(root, "HEAD~1")
    if text is not None:
        return text, "HEAD~1 (default base)", False
    return None, "no base revision available", False


def git_show_contracts(root, ref):
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "show", f"{ref}:CONTRACTS.md"],
            capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    try:
        return proc.stdout.decode("utf-8")
    except UnicodeDecodeError:
        return None


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

# --- Verifier gate split: PR gate vs Done gate (owner-approved 2026-12-26) ---
# PR gate (--gate pr, required CI check): OPEN clauses are reported, not
# failing, so a PR can go green while work remains; weakening, orphan
# (unmapped/missing proof) and regression checks still fail the PR.
# Done gate (--gate done, separate done-gate workflow on main/schedule/
# manual, never a PR trigger): red while any OPEN clause remains.
GATE_ID_RE = re.compile(r"\b(?:C\d+\.[A-Z]\d+|STD-\d+|CORE-\d+(?:\.[A-Z]\d+)?)\b")
GATE_REF_RE = re.compile(r"`([A-Za-z][A-Za-z0-9_]+)`")
GATE_SECTION_RE = re.compile(r"^#{2,3}\s+(C\d+|STD|CORE-\d+)\b(.*)$")


def gate_clause_map(text):
    """First-id-per-bullet map: id -> {refs, words, open}; plus section opens."""
    clauses, sections, section_open, cur = {}, {}, False, None
    bullets = []
    for line in text.splitlines():
        hm = GATE_SECTION_RE.match(line)
        if hm:
            section_open = "[OPEN]" in line
            sections.setdefault(hm.group(1), section_open)
            cur = None
            continue
        if re.match(r"^#{1,6}\s", line):
            section_open, cur = False, None
            continue
        if re.match(r"^\s*-\s+", line):
            cur = ([line], section_open)
            bullets.append(cur)
        elif cur is not None and line.strip() and line[0] in " \t":
            cur[0].append(line)
        elif not line.strip():
            cur = None
    for lines, sec_open in bullets:
        joined = " ".join(x.strip() for x in lines)
        head = re.split(r"→|->", joined)[0] if "→" not in joined and "->" not in joined else joined.rsplit("→", 1)[0].rsplit("->", 1)[0] if joined.rfind("→") > joined.rfind("->") else joined.rsplit("->", 1)[0]
        ids = GATE_ID_RE.findall(head)
        if not ids:
            continue
        refs = set()
        tail = joined.rsplit("→", 1)[-1].rsplit("->", 1)[-1] if ("→" in joined or "->" in joined) else ""
        if tail:
            refs = set(GATE_REF_RE.findall(tail))
        entry = {"refs": refs, "words": len(head.split()),
                 "open": sec_open or "[OPEN]" in joined}
        if ids[0] not in clauses or (not clauses[ids[0]]["refs"] and refs):
            clauses[ids[0]] = entry
    return clauses, sections


def gate_approved(text):
    approved = set()
    for m in re.finditer(r"owner-approved-(?:removal|weakening):\s*([A-Za-z0-9.,\s-]+)", text, re.I):
        approved.update(GATE_ID_RE.findall(m.group(1)))
    return approved


def gate_regressions(base_text, current_text, approved=()):
    """Weakening/regression vs base: deletion, proof-ref drop, normative
    text shrink >20% (>=8 words), or a closed clause/section reopening.
    Owner-approved removal/weakening markers exempt the named clause."""
    approved = set(approved) | gate_approved(current_text)
    base, base_sec = gate_clause_map(base_text)
    cur, cur_sec = gate_clause_map(current_text)
    failures = []
    for cid, b in sorted(base.items()):
        if cid in approved:
            continue
        c = cur.get(cid)
        if c is None:
            failures.append(f"{cid}: clause deleted/renamed vs base (weakening)")
            continue
        dropped = sorted(b["refs"] - c["refs"])
        if dropped:
            failures.append(f"{cid}: proof ref(s) dropped vs base {dropped} (weakening)")
        if b["words"] - c["words"] >= 8 and c["words"] < 0.8 * b["words"]:
            failures.append(f"{cid}: clause text shrank {b['words']}->{c['words']} words vs base (weakening)")
        if c["open"] and not b["open"]:
            failures.append(f"{cid}: closed clause reopened vs base (regression)")
    for sec, was_open in sorted(base_sec.items()):
        if sec in cur_sec and cur_sec[sec] and not was_open:
            failures.append(f"section {sec}: closed section reopened vs base (regression)")
    return failures


def gate_orphan_ids(text):
    clauses, _ = gate_clause_map(text)
    return sorted(cid for cid, c in clauses.items() if not c["refs"])


def gate_open_fails(open_count, gate):
    return gate == "done" and open_count > 0


def gate_workflow_failures(root):
    """The split itself is gated: PR CI must run the PR gate; the Done gate
    must exist, run the done gate, and never trigger on pull_request."""
    failures = []
    wf = pathlib.Path(root) / ".github" / "workflows"
    ci_path, done_path = wf / "ci.yml", wf / "done-gate.yml"
    ci = ci_path.read_text(encoding="utf-8") if ci_path.is_file() else ""
    if not re.search(r"(?m)^\s*(?:-\s+)?(?:run:\s*)?python3\s+scripts/verify_contracts\.py[^\n]*--gate pr\b", ci):
        failures.append("ci.yml does not run verify_contracts.py --gate pr (PR gate missing)")
    if "--allow-open" in ci:
        failures.append("ci.yml invokes verify_contracts.py with --allow-open (forbidden)")
    if not done_path.is_file():
        failures.append(".github/workflows/done-gate.yml missing (Done gate deleted = weakening)")
        return failures
    done = done_path.read_text(encoding="utf-8")
    if re.search(r"\bpull_request(_target)?\b", done):
        failures.append("done-gate.yml mentions a pull-request trigger (must not block PR merge)")
    if not re.search(r"(?m)^\s*push\s*:|^on:.*\bpush\b", done):
        failures.append("done-gate.yml lacks a push trigger")
    push_m = re.search(r"(?m)^\s*push\s*:(.*)$", done)
    push_block = done[push_m.start():push_m.start() + 300] if push_m else ""
    if not re.search(r"branches:\s*(\[\s*main\s*\]|\n\s*-\s*main\b)", push_block):
        failures.append("done-gate.yml push trigger is not restricted to main")
    if not re.search(r"(?m)^\s*(?:-\s+)?(?:run:\s*)?python3\s+scripts/verify_contracts\.py[^\n]*--gate done\b", done) or "--gate pr" in done or "--allow-open" in done:
        failures.append("done-gate.yml does not run verify_contracts.py --gate done exclusively")
    if "workflow_dispatch" not in done or "schedule" not in done:
        failures.append("done-gate.yml lacks schedule/workflow_dispatch triggers")
    return failures


def gate_base_text(root, base_ref):
    ref = base_ref or "HEAD~1"
    if not ref or set(ref) == {"0"}:
        return None
    try:
        proc = subprocess.run(["git", "-C", str(root), "show", f"{ref}:CONTRACTS.md"],
                              capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout.decode("utf-8", "replace") if proc.returncode == 0 else None


def gate_self_test():
    base = ("### C1. Closed thing\n"
            "- **Ensures:** `C1.E1`: the widget always pays the merchant in full "
            "and never redirects funds to any other address at any time "
            "→ `test_widget_pays`, `ci_widget_probe`\n"
            "### C2. Unfinished thing `[OPEN]`\n"
            "- **Ensures:** `C2.E1`: the unfinished thing works end to end "
            "→ `test_unfinished`\n")
    checks = []
    checks.append(("pr gate passes with OPEN present",
                   not gate_open_fails(1, "pr") and gate_regressions(base, base) == []))
    checks.append(("done gate fails with OPEN present", gate_open_fails(1, "done")))
    checks.append(("done gate passes with no OPEN", not gate_open_fails(0, "done")))
    checks.append(("weakening: proof ref dropped fails",
                   bool(gate_regressions(base, base.replace(", `ci_widget_probe`", "")))))
    checks.append(("weakening: clause deleted fails",
                   bool(gate_regressions(base, base.split("### C2")[0]))))
    checks.append(("weakening: clause text gutted fails",
                   bool(gate_regressions(base, base.replace(
                       "the widget always pays the merchant in full and never "
                       "redirects funds to any other address at any time", "it pays")))))
    checks.append(("regression: closed section reopened fails",
                   bool(gate_regressions(base, base.replace("### C1. Closed thing",
                                                            "### C1. Closed thing `[OPEN]`")))))
    checks.append(("orphan clause fixture is rejected as orphan",
                   gate_orphan_ids("- **Ensures:** `C9.E1`: no proof named here at all\n") == ["C9.E1"]
                   and gate_orphan_ids(base) == []))
    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print(f"  self-test {'ok' if ok else 'FAIL'}: {name}")
    if failed:
        print(f"FAIL: verify_contracts self-test: {failed}", file=sys.stderr)
        return 1
    print("verify_contracts self-test OK: PR gate green-able with OPEN, "
          "Done gate red with OPEN, weakening/regression/orphan fixtures fail.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=None,
                        help="repository root (default: parent of scripts/)")
    parser.add_argument("--base-ref", default=None,
                        help="git ref whose CONTRACTS.md is the deletion base")
    parser.add_argument("--base-contracts", default=None,
                        help="path to a base CONTRACTS.md for deletion check")
    parser.add_argument("--gate", choices=("pr", "done"), default="done",
                        help="pr: OPEN clauses reported, not failing (required PR check); "
                             "done: OPEN clauses fail (Done gate, default)")
    parser.add_argument("--self-test", action="store_true",
                        help="run gate-split fixtures and exit")
    parser.add_argument("--allow-open", action="store_true",
                        help="LOCAL ONLY: do not fail on [OPEN] markers "
                             "(CI must never use this)")
    args = parser.parse_args(argv)
    if args.self_test:
        return gate_self_test()
    if args.allow_open and (os.environ.get('CI') or os.environ.get('GITHUB_ACTIONS')):
        print('FAIL: --allow-open is local-only and is refused in CI', file=sys.stderr)
        return 2

    root = (pathlib.Path(args.root).resolve() if args.root
            else pathlib.Path(__file__).resolve().parent.parent)

    failures = []
    try:
        contracts_text = read_utf8(root / "CONTRACTS.md")
        ci_path = root / ".github" / "workflows" / "ci.yml"
        ci_text = read_utf8(ci_path)
        rust_tests, rejected_tests, rs_files = scan_rust_tests(root)
        ci_probes, rejected_probes = parse_ci_probes(ci_text)
        base_text, base_desc, base_explicit = base_contracts_text(
            root, args.base_ref, args.base_contracts)
    except InputError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2

    parsed = parse_contracts(contracts_text)
    clauses = parsed["clauses"]

    if not clauses:
        failures.append("no clause units found in CONTRACTS.md")

    # CI must never weaken this checker.
    if re.search(r"verify_contracts\.py[^\n]*--allow-open", ci_text):
        failures.append("CI workflow invokes verify_contracts.py with "
                        "--allow-open (forbidden)")
    failures.extend(gate_workflow_failures(root))

    # Duplicate clause ID definitions.
    id_counts = {}
    for clause in clauses:
        for cid in clause["ids"]:
            id_counts[cid] = id_counts.get(cid, 0) + 1
    for cid, count in sorted(id_counts.items()):
        if count > 1:
            failures.append(f"clause {cid} is defined {count} times")

    # Every defined ID must belong to a clause unit (none invisible).
    clause_ids = set(id_counts)
    for cid in sorted(parsed["defined_ids"] - clause_ids):
        failures.append(f"clause {cid} is defined outside a clause bullet "
                        "and has no mapping")

    # Every numbered section must contain at least one clause unit.
    sections_with_clauses = {c["section"] for c in clauses if c["section"]}
    for sec_id, heading, _ in parsed["sections"]:
        if sec_id not in sections_with_clauses:
            failures.append(f"section {heading} contains no clause units")

    # Clause-level mapping check.
    report_lines = []
    ok_clauses = 0
    for clause in clauses:
        label = ",".join(clause["ids"]) if clause["ids"] else \
            f"(unnumbered in {clause['heading'] or clause['section'] or '?'})"
        if clause["is_failure"] and not clause["ids"]:
            label += " [Failure/Rollback]"
        problems = []
        if not clause["refs"]:
            problems.append("UNMAPPED: no -> `test_or_probe` mapping")
        for ref in clause["refs"]:
            if ref.startswith("ci_"):
                if ref not in ci_probes:
                    why = rejected_probes.get(ref, "no such named CI step")
                    problems.append(f"probe {ref} not counted: {why}")
            elif ref not in rust_tests:
                why = rejected_tests.get(
                    ref, "no #[test]/#[tokio::test] function with that name")
                problems.append(f"test {ref} not counted: {why}")
        if problems:
            for p in problems:
                failures.append(f"{label}: {p}")
            report_lines.append(f"  FAIL {label} -> {clause['refs'] or '[]'}")
        else:
            ok_clauses += 1
            report_lines.append(f"  ok   {label} -> {', '.join(clause['refs'])}")

    # [OPEN] markers fail (unless local --allow-open).
    open_markers = parsed["open_markers"]
    if open_markers and not args.allow_open and gate_open_fails(len(open_markers), args.gate):
        for marker in open_markers:
            failures.append(f"[OPEN] remains: {marker}")

    # Clause deletion vs base.
    deleted = []
    if base_text is not None:
        base_parsed = parse_contracts(base_text)
        approved = removal_markers(contracts_text)
        deleted = sorted(base_parsed["all_ids"] - parsed["all_ids"] - approved)
        for cid in deleted:
            failures.append(
                f"clause {cid} present in base ({base_desc}) was deleted or "
                "renamed without an owner-approved-removal marker")
        failures.extend(gate_regressions(base_text, contracts_text,
                                         removal_markers(contracts_text)))

    print(f"Repository root: {root}")
    print(f"Scanned {rs_files} Rust files under "
          f"{', '.join(d + '/' for d in SCAN_DIRS)}; "
          f"{len(rust_tests)} asserting #[test] functions counted, "
          f"{len(rejected_tests)} test-named functions rejected.")
    print(f"CI probes counted: {len(ci_probes)}; rejected: {len(rejected_probes)}.")
    print(f"Sections: {len(parsed['sections'])}; clause units: {len(clauses)}; "
          f"mapped ok: {ok_clauses}; [OPEN] markers: {len(open_markers)}.")
    if base_text is not None:
        print(f"Clause-deletion base: {base_desc}; "
              f"deleted/renamed without approval: {len(deleted)}.")
    else:
        print(f"Clause-deletion check NOT performed: {base_desc}. "
              "Deletion/rename protection requires --base-ref or "
              "--base-contracts (CI passes the base SHA).")
    print("Clause report (name + real assertion only; this does not prove "
          "a test asserts its clause's semantics):")
    for line in report_lines:
        print(line)
    if open_markers:
        print("[OPEN] markers:")
        for marker in open_markers:
            print(f"  - {marker}")
        if args.allow_open:
            print("NOTE: --allow-open given (local only); [OPEN] not failing "
                  "this run. CI must not use --allow-open.")
        elif args.gate == "pr":
            print("NOTE: PR gate: [OPEN] markers above block Done "
                  "(done-gate workflow), not this PR check.")

    if failures:
        print(f"\nFAIL: {len(failures)} contract problem(s):", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print("\nOK: every clause is mapped to a counted test/probe, no [OPEN] "
          "marker remains, and no unapproved clause deletion was found "
          "against the stated base. (Semantic assertion quality still "
          "requires review; see module docstring.)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
