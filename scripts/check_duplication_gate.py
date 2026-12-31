#!/usr/bin/env python3
"""Token-based duplication gate (GATE-6-CLOUD).

Finds duplicated token runs (Type-2 clones) in production Rust under
`adapters/` and `crates/`: identifiers are normalised to `ID` and
literals to `LIT`/`NUM`, so a copied helper still matches after its
variables, names and constants are renamed. `shadow/` is out of scope:
it is excluded from the root workspace (`exclude = ["shadow"]` in
Cargo.toml), is not deployed, and is a separate parallel clean-rebuild
workspace with its own CI jobs, so its intentional parallels with the
live cloud are not production duplication.

Existing duplicates are frozen in `duplication-baseline.json` at the
repo root (mirroring `quality-baseline.json` for the quality gate):
each entry names its cleanup packet. The gate fails when

1. a duplicate appears that is not in the baseline (new clone),
2. a baselined duplicate's block count grows beyond its recorded
   count, or
3. the baseline itself grows versus `--base-ref` (more entries, a new
   entry id, or a higher count for an entry): the ratchet may only
   shrink. This gate's own base-ref rule: when the baseline file is
   absent at the base ref there is no earlier baseline to ratchet
   against (the first-introduction case); the working-tree baseline
   is still required and enforced either way, and a baseline that
   exists at the base ref may only shrink.

Stdlib only; fails closed. `--self-test` verifies that a planted
duplicated block is caught, a renamed-identifier copy is caught, a
clean synthetic tree passes, a grown baseline fails, and two copies
pasted back-to-back in one file are caught, offline.
`--generate-baseline` rewrites the baseline from the current tree
(preserving cleanup-packet names for entries that already exist).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASELINE_REL = "duplication-baseline.json"
SCAN_DIRS = ("adapters", "crates")
# 50 normalised tokens: small enough to catch a copied helper (a short
# function is typically 50-150 tokens), large enough to ignore the
# idiomatic boilerplate (derive lists, route registrations, error
# boilerplate) that stays well under 50 tokens.
THRESHOLD_TOKENS = 50

RUST_KEYWORDS = {
    "as", "async", "await", "break", "const", "continue", "crate",
    "dyn", "else", "enum", "extern", "false", "fn", "for", "if",
    "impl", "in", "let", "loop", "match", "mod", "move", "mut",
    "pub", "ref", "return", "self", "Self", "static", "struct",
    "super", "trait", "true", "type", "unsafe", "use", "where",
    "while",
}
CFG_TEST_MOD_RE = re.compile(
    r"#\[cfg\(test\)\]\s*(?:pub(?:\(crate\))?\s+)?mod\s+(\w+)\s*;"
)
CHAR_LITERAL_RE = re.compile(r"'(?:\\.|[^\\'])'")
REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*\Z")
MULTI_OPS = (
    "<<=", ">>=", "...", "..=",
    "::", "->", "=>", "==", "!=", "<=", ">=", "&&", "||",
    "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "..",
)


def tokenize(text: str) -> list[tuple[str, int]]:
    """Tokenise Rust source into (normalised_token, line) pairs.

    Hand-rolled remainder: no stdlib Rust lexer exists, so this is a
    small scanner in the style of the other gates' scanners. Comments
    are dropped, identifiers become `ID` (keywords are kept), string /
    char / byte literals become `LIT`, numbers become `NUM`, and
    lifetimes become `'ID`, so renamed copies produce identical token
    streams.
    """
    tokens: list[tuple[str, int]] = []
    i, line, n = 0, 1, len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in " \t\r":
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    if text[j] == "\n":
                        line += 1
                    j += 1
            i = j
            continue
        if ch == '"':  # plain string literal
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                if text[j] == "\n":
                    line += 1
                j += 1
            tokens.append(("LIT", line))
            i = j
            continue
        if ch == "'":
            m = CHAR_LITERAL_RE.match(text, i)
            if m:  # char literal
                tokens.append(("LIT", line))
                i = m.end()
            else:  # lifetime: normalise the name away
                j = i + 1
                while j < n and (text[j].isalnum() or text[j] == "_"):
                    j += 1
                tokens.append(("'ID", line))
                i = j
            continue
        if ch.isdigit():
            j = i
            while j < n and (text[j].isalnum() or text[j] in "._"):
                j += 1
            tokens.append(("NUM", line))
            i = j
            continue
        if ch.isalpha() or ch == "_":
            j = i
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            word = text[i:j]
            # Raw string r"..." / r#"..."#, byte string b"...",
            # raw byte string br#"..."#, byte char b'x', raw id r#name.
            if word in ("r", "b", "br") and j < n and text[j] in "\"'#":
                k = j
                hashes = 0
                while k < n and text[k] == "#":
                    hashes += 1
                    k += 1
                if k < n and text[k] == '"' and word in ("r", "br"):
                    end_marker = '"' + "#" * hashes
                    end = text.find(end_marker, k + 1)
                    end = n if end == -1 else end + len(end_marker)
                    line += text.count("\n", i, end)
                    tokens.append(("LIT", line))
                    i = end
                    continue
                if word == "b" and hashes == 0 and k < n and text[k] == '"':
                    end = k + 1
                    while end < n:
                        if text[end] == "\\":
                            end += 2
                            continue
                        if text[end] == '"':
                            end += 1
                            break
                        end += 1
                    tokens.append(("LIT", line))
                    i = end
                    continue
                if word == "b" and hashes == 0 and k < n and text[k] == "'":
                    m = CHAR_LITERAL_RE.match(text, k)
                    if m:
                        tokens.append(("LIT", line))
                        i = m.end()
                        continue
                if word == "r" and hashes and k < n and (text[k].isalpha() or text[k] == "_"):
                    while k < n and (text[k].isalnum() or text[k] == "_"):
                        k += 1
                    tokens.append(("ID", line))
                    i = k
                    continue
            tokens.append((word if word in RUST_KEYWORDS else "ID", line))
            i = j
            continue
        for op in MULTI_OPS:
            if text.startswith(op, i):
                tokens.append((op, line))
                i += len(op)
                break
        else:
            tokens.append((ch, line))
            i += 1
    return tokens


def production_files(root: pathlib.Path) -> list[pathlib.Path]:
    """Production Rust files under the scan dirs (repo convention:
    `tests/` trees, `tests.rs` / `*_tests.rs` files and `#[cfg(test)]`
    modules are test-only and excluded, as in quality_gate.py and
    check_worker_wiring.py)."""
    files: list[pathlib.Path] = []
    for rel_dir in SCAN_DIRS:
        base = root / rel_dir
        if base.is_dir():
            files.extend(sorted(base.rglob("*.rs")))
    files = [p for p in files if "target" not in p.parts]
    cfg_test_files: set[pathlib.Path] = set()
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in CFG_TEST_MOD_RE.finditer(text):
            cfg_test_files.add(path.parent / f"{match.group(1)}.rs")
            cfg_test_files.add(path.parent / match.group(1) / "mod.rs")
    return [
        p for p in files
        if "tests" not in p.relative_to(root).parts
        and p.name != "tests.rs"
        and not p.name.endswith("_tests.rs")
        and p not in cfg_test_files
    ]


def _smallest_period(seq: list[str]) -> int:
    """Length of the shortest token sequence whose repetition (a final
    partial repetition is allowed) produces `seq`, computed with the
    Knuth-Morris-Pratt prefix function. Returns len(seq) when the
    sequence has no smaller period."""
    if not seq:
        return 0
    pi = [0] * len(seq)
    for i in range(1, len(seq)):
        j = pi[i - 1]
        while j and seq[i] != seq[j]:
            j = pi[j - 1]
        if seq[i] == seq[j]:
            j += 1
        pi[i] = j
    return len(seq) - pi[-1]


def _run_occurrences(
    seq: list[str], threshold: int
) -> list[tuple[list[str], int]]:
    """Split one maximal covered run into the occurrences it holds,
    as (unit_token_stream, offset_in_run) pairs.

    A run is normally a single occurrence. When copies of a block are
    pasted back-to-back, however, their covered tokens merge into one
    run whose token stream is the block repeated, and counting runs
    would count the copies as one. So when the run's smallest
    repeating unit is at least `threshold` tokens long and at least
    two full copies of it fit in the run, the run is that many
    occurrences of the unit, wherever they sit. A run whose smallest
    repeating unit is below `threshold` (a data table or boilerplate
    series built from a small repeated fragment) stays a single run:
    its windows repeat only inside itself, which is not a duplicated
    block (see find_clones).
    """
    period = _smallest_period(seq)
    if threshold <= period and len(seq) >= 2 * period:
        unit = seq[:period]
        return [(unit, i * period) for i in range(len(seq) // period)]
    return [(seq, 0)]


def find_clones(
    root: pathlib.Path, threshold: int = THRESHOLD_TOKENS
) -> dict[str, dict]:
    """Return {clone_id: {"count": int, "locations": [str]}}.

    A token window of `threshold` tokens that occurs at two or more
    positions marks its tokens as duplicated; each maximal run of
    marked tokens of at least `threshold` tokens is a duplicated
    block, identified by the SHA-256 of its normalised token stream,
    and occurrences are counted as occurrences: a run that is a
    block repeated back-to-back contributes one count per copy
    (`_run_occurrences`), not one count for the merged run.
    Following the repo convention, only the production prefix of each
    file (text before the first `#[cfg(test)]`) is scanned.
    """
    per_file: list[tuple[str, list[str], list[int]]] = []
    windows: dict[tuple[str, ...], list[tuple[int, int]]] = {}
    for path in production_files(root):
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        prod = text.split("#[cfg(test)]", 1)[0]
        toks = tokenize(prod)
        words = [t for t, _ in toks]
        lines = [ln for _, ln in toks]
        idx = len(per_file)
        per_file.append((rel, words, lines))
        for start in range(max(0, len(words) - threshold + 1)):
            key = tuple(words[start:start + threshold])
            windows.setdefault(key, []).append((idx, start))

    covered: list[bytearray] = [bytearray(len(words)) for _, words, _ in per_file]
    for positions in windows.values():
        if len(positions) < 2:
            continue
        for idx, start in positions:
            covered[idx][start:start + threshold] = b"\x01" * threshold

    clones: dict[str, dict] = {}
    for idx, (rel, words, lines) in enumerate(per_file):
        marks, start = covered[idx], None
        for pos in range(len(words) + 1):
            if pos < len(words) and marks[pos]:
                if start is None:
                    start = pos
            elif start is not None:
                if pos - start >= threshold:
                    seq = words[start:pos]
                    for unit, offset in _run_occurrences(seq, threshold):
                        clone_id = hashlib.sha256(
                            "\x1f".join(unit).encode()
                        ).hexdigest()[:16]
                        entry = clones.setdefault(
                            clone_id, {"count": 0, "locations": []}
                        )
                        entry["count"] += 1
                        entry["locations"].append(
                            f"{rel}:{lines[start + offset]}"
                        )
                start = None
    # A clone is a block that occurs at least twice; a single run whose
    # windows only repeat inside itself is not a duplicated block.
    clones = {cid: e for cid, e in clones.items() if e["count"] >= 2}
    for entry in clones.values():
        entry["locations"].sort()
    return clones


def load_baseline(path: pathlib.Path) -> dict[str, dict]:
    """Load and validate the baseline file; raises ValueError."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("threshold_tokens") != THRESHOLD_TOKENS:
        raise ValueError(
            f"baseline threshold_tokens {data.get('threshold_tokens')!r} "
            f"!= gate threshold {THRESHOLD_TOKENS}"
        )
    entries: dict[str, dict] = {}
    raw = data.get("entries")
    if not isinstance(raw, list):
        raise ValueError("baseline entries must be a list")
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(f"baseline entry is not an object: {item!r}")
        clone_id, count = item.get("id"), item.get("count")
        packet, locations = item.get("cleanup_packet"), item.get("locations")
        if not isinstance(clone_id, str) or not clone_id:
            raise ValueError(f"baseline entry has invalid id: {item!r}")
        if clone_id in entries:
            raise ValueError(f"baseline entry id duplicated: {clone_id}")
        if not isinstance(count, int) or count < 1:
            raise ValueError(f"baseline entry {clone_id} has invalid count")
        if not isinstance(packet, str) or not packet.strip():
            raise ValueError(
                f"baseline entry {clone_id} must name its cleanup packet"
            )
        if not isinstance(locations, list) or not locations:
            raise ValueError(f"baseline entry {clone_id} has no locations")
        entries[clone_id] = {
            "count": count, "cleanup_packet": packet, "locations": locations,
        }
    return entries


def baseline_at_ref(root: pathlib.Path, ref: str) -> dict[str, dict] | None:
    """Baseline entries as of a git ref, or None when there is no
    earlier baseline to ratchet against. This gate's own rule: an
    all-zero ref (push events with no base) has no base baseline, and
    a ref at which the baseline file does not exist is the
    first-introduction case, so both return None; any other
    unreadable ref fails closed. Returning None never lifts the
    working-tree baseline: main() still requires it and enforces it,
    and when this does return entries the working-tree baseline may
    only have shrunk versus them."""
    if re.fullmatch(r"0+", ref):
        return None
    if not REF_RE.match(ref) or ".." in ref:
        raise ValueError(f"refusing unsafe --base-ref value: {ref!r}")
    proc = subprocess.run(
        ["git", "show", f"{ref}:{BASELINE_REL}"],
        cwd=str(root), capture_output=True, text=True,
    )
    if proc.returncode != 0:
        # A ref that predates the baseline file has no earlier
        # baseline to ratchet against: the change that introduces the
        # baseline is the one being reviewed, and the ratchet applies
        # from the first ref that carries a baseline. The
        # working-tree baseline is still required and enforced by
        # main() in this case.
        if "exists on disk, but not in" in proc.stderr or "does not exist" in proc.stderr:
            return None
        raise ValueError(
            f"cannot read {BASELINE_REL} at --base-ref {ref}: {proc.stderr.strip()}"
        )
    with tempfile.NamedTemporaryFile(
        "w", suffix=".json", delete=False, encoding="utf-8"
    ) as fh:
        fh.write(proc.stdout)
        tmp = pathlib.Path(fh.name)
    try:
        return load_baseline(tmp)
    finally:
        tmp.unlink(missing_ok=True)


def evaluate(
    current: dict[str, dict],
    baseline: dict[str, dict],
    base_baseline: dict[str, dict] | None,
) -> list[str]:
    """Compare current clones against the baseline and the base-ref
    ratchet. Returns a list of failure messages (empty = pass)."""
    errors: list[str] = []
    for clone_id, found in sorted(current.items()):
        entry = baseline.get(clone_id)
        if entry is None:
            errors.append(
                f"new duplicate {clone_id} x{found['count']} at "
                f"{', '.join(found['locations'])} (not in baseline; "
                "extract a shared helper or, for pre-existing debt, "
                "baseline it with a named cleanup packet)"
            )
        elif found["count"] > entry["count"]:
            errors.append(
                f"baselined duplicate {clone_id} grew: count "
                f"{found['count']} > recorded {entry['count']} at "
                f"{', '.join(found['locations'])}"
            )
    if base_baseline is not None:
        if len(baseline) > len(base_baseline):
            errors.append(
                f"baseline grew versus base ref: {len(baseline)} entries "
                f"> {len(base_baseline)} (ratchet may only shrink)"
            )
        for clone_id, entry in sorted(baseline.items()):
            base_entry = base_baseline.get(clone_id)
            if base_entry is None:
                errors.append(
                    f"baseline entry {clone_id} is new versus base ref "
                    "(ratchet may only shrink)"
                )
            elif entry["count"] > base_entry["count"]:
                errors.append(
                    f"baseline entry {clone_id} count grew versus base "
                    f"ref: {entry['count']} > {base_entry['count']} "
                    "(ratchet may only shrink)"
                )
    return errors


def _synthetic_block(fn_name: str, var: str, seed: int) -> str:
    """A >threshold-token Rust function; renaming the function, the
    variable and every literal leaves its normalised tokens unchanged."""
    # Structurally varied statements (no internal 50-token repeat), so
    # the only clone in the synthetic tree is the planted copy itself.
    lines = [f"pub fn {fn_name}({var}: i32) -> i32 {{"]
    lines.append(f"    let mut total = {var};")
    lines.append(f"    total = total + {seed};")
    lines.append(f"    if total > {seed + 1} {{ total -= {seed + 2}; }} else {{ total += {seed + 3}; }}")
    lines.append(f"    while total < {seed + 4} {{ total *= {seed + 5}; }}")
    lines.append(f"    for step in 0..{seed + 6} {{ total ^= step; }}")
    lines.append(f"    match total {{ 0 => total = {seed + 7}, 1 => total = {seed + 8}, _ => total = total >> 1 }}")
    lines.append(f"    let pair = (total, total | {seed + 9});")
    lines.append(f"    total = pair.0 % {seed + 10} + pair.1 & {seed + 11};")
    lines.append(f"    if total <= {seed + 12} && {var} != 0 {{ return total; }}")
    lines.append("    total")
    lines.append("}")
    return "\n".join(lines) + "\n"


def self_test() -> None:
    """Planted duplicate caught, renamed copy caught, clean tree
    passes, grown baseline fails, adjacent same-file copies caught."""
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        src = root / "crates" / "demo" / "src"
        src.mkdir(parents=True)
        (root / "adapters").mkdir()

        block = _synthetic_block("alpha", "value", 10)
        (src / "a.rs").write_text(block, encoding="utf-8")
        (src / "b.rs").write_text("pub fn tiny() -> i32 { 1 }\n", encoding="utf-8")

        # Clean tree: a single copy is not a duplicate and passes
        # against an empty baseline.
        clean = find_clones(root)
        assert clean == {}, f"clean tree must have no clones: {clean}"
        assert evaluate(clean, {}, None) == [], "clean tree must pass"

        # Planted duplicate: an exact second copy is caught, and it
        # fails against an empty baseline as a new duplicate.
        (src / "b.rs").write_text(block, encoding="utf-8")
        planted = find_clones(root)
        assert planted, "planted duplicate must be caught"
        assert evaluate(planted, {}, None), "planted duplicate must fail unbaselined"

        # Renamed copy: different function/variable names and literals
        # (Type-2 clone) is still caught with the same clone id.
        (src / "b.rs").write_text(
            _synthetic_block("omega", "input_thing", 900), encoding="utf-8"
        )
        renamed = find_clones(root)
        assert set(renamed) == set(planted), (
            f"renamed copy must match the planted clone id: "
            f"{set(renamed)} vs {set(planted)}"
        )

        # Baselined at its recorded count it passes; a third copy
        # (count growth) fails.
        baseline = {
            cid: {"count": f["count"], "cleanup_packet": "self-test packet",
                  "locations": f["locations"]}
            for cid, f in renamed.items()
        }
        assert evaluate(renamed, baseline, None) == [], "baselined clone must pass"
        (src / "c.rs").write_text(block, encoding="utf-8")
        grown_count = find_clones(root)
        assert evaluate(grown_count, baseline, None), "grown clone count must fail"

        # Grown baseline versus a base ref fails the ratchet.
        ratchet_errors = evaluate({}, baseline, {})
        assert ratchet_errors, "grown baseline must fail versus base ref"
        shrunk_errors = evaluate({}, {}, baseline)
        assert shrunk_errors == [], "shrunk baseline must pass the ratchet"

        # Adjacent same-file copies: two copies of the block pasted
        # back-to-back in ONE file merge into a single covered run,
        # but they are two occurrences of the same block and must be
        # counted as two (regression test for the merged-run blind
        # spot, where the pair evaded the gate as a single run).
        (src / "a.rs").write_text(block + block, encoding="utf-8")
        (src / "b.rs").write_text("pub fn tiny() -> i32 { 1 }\n", encoding="utf-8")
        (src / "c.rs").unlink()
        adjacent = find_clones(root)
        assert set(adjacent) == set(planted), (
            f"adjacent copies must yield the planted clone id: "
            f"{set(adjacent)} vs {set(planted)}"
        )
        assert all(f["count"] == 2 for f in adjacent.values()), (
            f"adjacent copies must count as 2 occurrences: {adjacent}"
        )
        assert evaluate(adjacent, {}, None), (
            "adjacent same-file copies must fail unbaselined"
        )

    print(
        "DUPLICATION GATE SELF-TEST OK (planted duplicate caught, "
        "renamed-identifier copy caught, clean tree passes, "
        "grown baseline fails, adjacent same-file copies caught)"
    )


def generate_baseline(root: pathlib.Path, baseline_path: pathlib.Path) -> None:
    """Rewrite the baseline from the current tree, preserving the
    cleanup-packet name of any entry that already exists."""
    current = find_clones(root)
    existing: dict[str, dict] = {}
    if baseline_path.is_file():
        try:
            existing = load_baseline(baseline_path)
        except ValueError:
            existing = {}
    entries = []
    for clone_id, found in sorted(current.items()):
        if clone_id in existing:
            packet = existing[clone_id]["cleanup_packet"]
        else:
            area = found["locations"][0].rsplit(":", 1)[0]
            packet = (
                f"Gate 6 cleanup packet: extract shared helper for the "
                f"duplicated block in {area}"
            )
        entries.append({
            "id": clone_id,
            "count": found["count"],
            "locations": found["locations"],
            "cleanup_packet": packet,
        })
    data = {
        "note": (
            "Gate 6 token-based duplication baseline (threshold "
            f"{THRESHOLD_TOKENS} normalised tokens, adapters/ + crates/ "
            "production Rust). Ratchet only: entries and counts may "
            "only shrink; every entry names its cleanup packet."
        ),
        "threshold_tokens": THRESHOLD_TOKENS,
        "entries": entries,
    }
    baseline_path.write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8"
    )
    print(f"BASELINE WRITTEN: {len(entries)} entries to {baseline_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--generate-baseline", action="store_true")
    parser.add_argument(
        "--base-ref", default=None,
        help="git ref to ratchet the baseline against (may only shrink)",
    )
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    baseline_path = ROOT / BASELINE_REL
    if args.generate_baseline:
        generate_baseline(ROOT, baseline_path)
        return

    if not baseline_path.is_file():
        print(f"DUPLICATION GATE FAILED: missing baseline {BASELINE_REL}")
        sys.exit(1)
    try:
        baseline = load_baseline(baseline_path)
        base_baseline = (
            baseline_at_ref(ROOT, args.base_ref) if args.base_ref else None
        )
    except ValueError as exc:
        print(f"DUPLICATION GATE FAILED: {exc}")
        sys.exit(1)

    current = find_clones(ROOT)
    errors = evaluate(current, baseline, base_baseline)
    total_blocks = sum(f["count"] for f in current.values())
    print(
        f"duplicated blocks: {total_blocks} in {len(current)} distinct "
        f"clones (baseline {len(baseline)} entries, threshold "
        f"{THRESHOLD_TOKENS} tokens, scope adapters/ + crates/)"
    )
    if errors:
        print("DUPLICATION GATE FAILED:")
        for error in errors:
            print(" -", error)
        sys.exit(1)
    print("DUPLICATION GATE OK")


if __name__ == "__main__":
    main()
