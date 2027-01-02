#!/usr/bin/env python3
"""Dead-code gate (GATE-7-CLOUD).

Fails when production Rust under `adapters/` and `crates/` (the same
scope as the Gate 6 duplication gate; `shadow/` is out of scope — it
is excluded from the root workspace and from every other gate) gains a
function or a module file that nothing references.

Detection method, chosen honestly: static caller analysis in Python,
not compiler warnings. `cargo check` / clippy `dead_code` warnings
never fire for `pub` items in library crates (the compiler assumes
they are reachable from outside the crate), and almost all of this
repo's surface is `pub` / `pub(crate)`, so a compiler-based gate
would be blind to exactly the unused exports this gate exists to
catch. Static analysis runs identically on a machine with no Rust
toolchain and in CI, like the other Python gates.

A function is a dead candidate when its name occurs nowhere else in
the repository's Rust sources (production code, test code and the
out-of-scope `shadow/` tree all count as reference corpora — a name
referenced only from tests is test-only, not dead, and is not gated
here). The reference search runs over raw source text, so a name
appearing inside a string literal counts as a reference.

Known false-positive classes of static caller analysis, and how each
is encoded so the gate does not cry wolf:

1. Serde string references — a helper named only inside an attribute
   string (`#[serde(default = "name")]`,
   `#[serde(deserialize_with = "name")]`) is alive. Encoded: the
   corpus is raw text including string contents, so the quoted name
   is found as a word occurrence.
2. Trait-impl methods — a method whose only "call" is through trait
   dispatch has no textual caller. Encoded: function definitions
   inside `impl Trait for Type` blocks and inside `trait` blocks are
   excluded from candidacy entirely.
3. Framework entry points — the Worker runtime calls handlers the
   source never names textually. Encoded: definitions carrying
   `#[no_mangle]`, `#[export_name = ...]`, `#[wasm_bindgen]`, an
   `extern "C"` signature, or a worker/event attribute macro, plus
   any function named `main`, are excluded.
4. Macro-generated calls — a call produced by a macro invocation is
   textually present at the invocation site (the macro is called
   with the function name as an argument) in the patterns used in
   this repo, so the raw-text search sees it. Calls a macro invents
   from token pasting (`concat!` / identifier pasting) would be
   invisible; no such pattern exists in the current tree, and if one
   is introduced the affected function must be proved alive and
   recorded in the baseline proof text rather than silently passed.

Existing candidates are frozen in `dead-code-baseline.json` at the
repo root: each entry records the caller search that proved the
candidate dead (word, substring, string-literal and
trait/dispatch/wrapper paths). The gate fails when

1. a dead candidate appears that is not in the baseline (new dead
   code),
2. a baselined candidate is still present but its recorded location
   drifted is NOT a failure (locations are informational), or
3. the baseline itself grows versus `--base-ref` (more entries or a
   new entry id): the ratchet may only shrink. When the baseline
   file is absent at the base ref there is no earlier baseline to
   ratchet against (the first-introduction case); the working-tree
   baseline is still required and enforced either way.

Scope follows the repo convention shared with Gate 6: only the
production prefix of each file (text before its first
`#[cfg(test)]`) supplies definitions, which inherits that family's
known blind spot — production code placed after an early
`#[cfg(test)]` marker in the same file is outside the gate's view.

A module file is a dead candidate when it is not a crate root
(`lib.rs`, `main.rs`, `build.rs`, `src/bin/`) and no `mod <stem>;`
declaration, `#[path = "..."]` attribute or filename mention exists
anywhere in the corpus.

Stdlib only; fails closed. `--self-test` verifies, on a synthetic
tree, that a planted uncalled function and a planted orphan file are
caught, a clean tree passes, a serde-string-referenced helper and a
trait-impl method are NOT flagged, a baselined candidate passes, and
a grown baseline fails. `--generate-baseline` rewrites the baseline
from the current tree (proof fields are preserved for entries that
already exist; new entries get a placeholder proof that a human must
replace with the recorded caller search before merging).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASELINE_REL = "dead-code-baseline.json"
SCAN_DIRS = ("adapters", "crates")
# Reference corpus: every Rust file in the repo except build output.
# Test code and the out-of-scope shadow/ tree count as references
# (test-only is not dead), never as definition scope.
CORPUS_DIRS = ("adapters", "crates", "shadow", "relayer")
REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*\Z")
CFG_TEST_MOD_RE = re.compile(
    r"#\[cfg\(test\)\]\s*(?:pub(?:\(crate\))?\s+)?mod\s+(\w+)\s*;"
)
FN_DEF_RE = re.compile(
    r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?"
    r"(?:extern\s+\"[^\"]*\"\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[(<]"
)
BLOCK_RE = re.compile(
    r"(?:^|\n)[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?(?:unsafe[ \t]+)?"
    r"(impl|trait)\b([^{;]*)\{"
)
ENTRY_ATTR_RE = re.compile(
    r"#\[(?:no_mangle|export_name|wasm_bindgen|event|fetch|scheduled|"
    r"worker::event|start)\b"
)
ROOT_FILES = {"lib.rs", "main.rs", "build.rs"}


def production_files(root: pathlib.Path) -> list[pathlib.Path]:
    """Production Rust files under the scan dirs (repo convention:
    `tests/` trees, `tests.rs` / `*_tests.rs` files and `#[cfg(test)]`
    module files are test-only and excluded, as in
    check_duplication_gate.py)."""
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


def corpus_files(root: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for rel_dir in CORPUS_DIRS:
        base = root / rel_dir
        if base.is_dir():
            files.extend(sorted(base.rglob("*.rs")))
    return [p for p in files if "target" not in p.parts]


def _balanced_end(text: str, open_idx: int) -> int:
    """Index just past the `}` balancing the `{` at open_idx."""
    depth, i, n = 0, open_idx, len(text)
    while i < n:
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def excluded_spans(text: str) -> list[tuple[int, int]]:
    """Spans whose function definitions are never candidates:
    `impl Trait for Type` blocks (trait dispatch has no textual
    caller) and `trait` definition blocks."""
    spans: list[tuple[int, int]] = []
    for match in BLOCK_RE.finditer(text):
        kind, header = match.group(1), match.group(2)
        if kind == "trait" or (kind == "impl" and " for " in header):
            open_idx = match.end() - 1
            spans.append((match.start(), _balanced_end(text, open_idx)))
    return spans


def _in_spans(pos: int, spans: list[tuple[int, int]]) -> bool:
    return any(start <= pos < end for start, end in spans)


def find_candidates(root: pathlib.Path) -> dict[str, dict]:
    """Return {candidate_id: {"kind", "file", "name", "line"}} for
    functions and module files with no reference outside their own
    definition site."""
    corpus: dict[str, str] = {}
    for path in corpus_files(root):
        corpus[path.relative_to(root).as_posix()] = path.read_text(
            encoding="utf-8", errors="replace"
        )
    corpus_text = "\n".join(corpus.values())

    candidates: dict[str, dict] = {}
    definitions: list[dict] = []
    for path in production_files(root):
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        # Production prefix only, per repo convention (text before
        # the first #[cfg(test)]).
        prod = text.split("#[cfg(test)]", 1)[0]
        spans = excluded_spans(prod)
        for match in FN_DEF_RE.finditer(prod):
            name = match.group(1)
            if name == "main" or _in_spans(match.start(), spans):
                continue
            # Framework / FFI entry points: an attribute macro or an
            # extern signature in the definition's own prelude.
            prelude = prod[max(0, match.start() - 300):match.start()]
            tail = prelude.rsplit("}", 1)[-1].rsplit(";", 1)[-1]
            if ENTRY_ATTR_RE.search(tail) or 'extern "' in match.group(0):
                continue
            line = prod.count("\n", 0, match.start()) + 1
            definitions.append(
                {"file": rel, "name": name, "line": line}
            )

    for definition in definitions:
        name = definition["name"]
        word_re = re.compile(rf"\b{re.escape(name)}\b")
        refs = 0
        for rel, text in corpus.items():
            for match in word_re.finditer(text):
                # An occurrence that is itself the name token of a
                # function definition is not a reference — neither
                # this function's own definition site nor a
                # same-named definition in another file (e.g. the
                # shadow tree's parallel implementation). The check
                # anchors on the text immediately before the name,
                # so a genuine call near an unrelated definition
                # still counts.
                before = text[max(0, match.start() - 120):match.start()]
                if re.search(
                    r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?"
                    r"(?:unsafe\s+)?(?:extern\s+\"[^\"]*\"\s+)?fn\s+$",
                    before,
                ):
                    continue
                refs += 1
        if refs == 0:
            cid = f"fn:{definition['file']}::{name}"
            candidates[cid] = {
                "kind": "function",
                "file": definition["file"],
                "name": name,
                "line": definition["line"],
            }

    # Module files: not a crate root and never declared or named.
    for path in production_files(root):
        rel = path.relative_to(root).as_posix()
        if path.name in ROOT_FILES or "bin" in path.parts:
            continue
        stem = path.stem
        declared = (
            re.search(rf"\bmod\s+{re.escape(stem)}\s*[;{{]", corpus_text)
            or path.name in corpus_text
        )
        if not declared:
            cid = f"file:{rel}"
            candidates[cid] = {
                "kind": "file", "file": rel, "name": stem, "line": 1,
            }
    return candidates


def load_baseline(path: pathlib.Path) -> dict[str, dict]:
    """Load and validate the baseline file; raises ValueError."""
    data = json.loads(path.read_text(encoding="utf-8"))
    entries: dict[str, dict] = {}
    raw = data.get("entries")
    if not isinstance(raw, list):
        raise ValueError("baseline entries must be a list")
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(f"baseline entry is not an object: {item!r}")
        cid, proof = item.get("id"), item.get("proof")
        if not isinstance(cid, str) or not cid:
            raise ValueError(f"baseline entry has invalid id: {item!r}")
        if cid in entries:
            raise ValueError(f"baseline entry id duplicated: {cid}")
        if not isinstance(proof, str) or not proof.strip():
            raise ValueError(
                f"baseline entry {cid} must record its caller-search proof"
            )
        entries[cid] = {"proof": proof}
    return entries


def baseline_at_ref(root: pathlib.Path, ref: str) -> dict[str, dict] | None:
    """Baseline entries as of a git ref, or None when there is no
    earlier baseline to ratchet against (all-zero ref, or the ref
    predates the baseline file — the first-introduction case). Any
    other unreadable ref fails closed. Returning None never lifts
    the working-tree baseline: main() still requires and enforces
    it."""
    if re.fullmatch(r"0+", ref):
        return None
    if not REF_RE.match(ref) or ".." in ref:
        raise ValueError(f"refusing unsafe --base-ref value: {ref!r}")
    proc = subprocess.run(
        ["git", "show", f"{ref}:{BASELINE_REL}"],
        cwd=str(root), capture_output=True, text=True,
    )
    if proc.returncode != 0:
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
    """Compare current candidates against the baseline and the
    base-ref ratchet. Returns failure messages (empty = pass)."""
    errors: list[str] = []
    for cid, found in sorted(current.items()):
        if cid not in baseline:
            errors.append(
                f"new dead {found['kind']} {cid} at "
                f"{found['file']}:{found['line']} (not in baseline; "
                "call it, delete it, or — for pre-existing debt only — "
                "baseline it with a recorded caller-search proof)"
            )
    for cid in sorted(baseline):
        if cid not in current:
            print(
                f"note: baseline entry {cid} no longer found; "
                "remove it (the baseline may only shrink)"
            )
    if base_baseline is not None:
        if len(baseline) > len(base_baseline):
            errors.append(
                f"baseline grew versus base ref: {len(baseline)} entries "
                f"> {len(base_baseline)} (ratchet may only shrink)"
            )
        for cid in sorted(baseline):
            if cid not in base_baseline:
                errors.append(
                    f"baseline entry {cid} is new versus base ref "
                    "(ratchet may only shrink)"
                )
    return errors


def self_test() -> None:
    """Planted dead function and orphan file caught; clean tree,
    serde-string helper and trait-impl method pass; baselined
    candidate passes; grown baseline fails."""
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        src = root / "crates" / "demo" / "src"
        src.mkdir(parents=True)
        (root / "adapters").mkdir()
        (src / "lib.rs").write_text(
            "pub mod a;\npub mod b;\n", encoding="utf-8"
        )
        (src / "a.rs").write_text(
            "pub fn used_fn() -> i32 { crate::b::caller() }\n"
            "pub fn dead_fn() -> i32 { 2 }\n"
            "#[derive(serde::Deserialize)]\n"
            "pub struct Cfg {\n"
            "    #[serde(default = \"serde_helper\")]\n"
            "    pub x: i32,\n"
            "}\n"
            "fn serde_helper() -> i32 { 0 }\n"
            "pub trait Greeter { fn greet(&self) -> i32; }\n"
            "pub struct Thing;\n"
            "impl Greeter for Thing {\n"
            "    fn greet(&self) -> i32 { 3 }\n"
            "}\n",
            encoding="utf-8",
        )
        (src / "b.rs").write_text(
            "pub fn caller() -> i32 { crate::a::used_fn() }\n",
            encoding="utf-8",
        )

        found = find_candidates(root)
        ids = set(found)
        assert ids == {"fn:crates/demo/src/a.rs::dead_fn"}, (
            f"only the planted dead fn must be flagged: {ids}"
        )
        assert evaluate(found, {}, None), "unbaselined dead fn must fail"
        baseline = {
            cid: {"proof": "self-test proof"} for cid in found
        }
        assert evaluate(found, baseline, None) == [], (
            "baselined candidate must pass"
        )
        ratchet = evaluate(found, baseline, {})
        assert ratchet, "grown baseline must fail versus base ref"
        assert evaluate({}, {}, baseline) == [], (
            "shrunk baseline must pass the ratchet"
        )

        # Orphan module file: declared nowhere, named nowhere.
        (src / "orphan.rs").write_text(
            "pub fn orphan_fn() -> i32 { 9 }\n", encoding="utf-8"
        )
        found2 = find_candidates(root)
        assert "file:crates/demo/src/orphan.rs" in found2, (
            f"orphan file must be flagged: {set(found2)}"
        )
        assert evaluate(found2, baseline, None), (
            "orphan file must fail unbaselined"
        )

        # Clean tree: remove the dead fn and the orphan file.
        (src / "orphan.rs").unlink()
        text = (src / "a.rs").read_text(encoding="utf-8")
        (src / "a.rs").write_text(
            text.replace("pub fn dead_fn() -> i32 { 2 }\n", ""),
            encoding="utf-8",
        )
        clean = find_candidates(root)
        assert clean == {}, f"clean tree must have no candidates: {clean}"
        assert evaluate(clean, {}, None) == [], "clean tree must pass"

    print(
        "DEAD-CODE GATE SELF-TEST OK (planted dead function caught, "
        "orphan file caught, serde-string helper and trait-impl "
        "method not flagged, baselined candidate passes, grown "
        "baseline fails, clean tree passes)"
    )


def generate_baseline(root: pathlib.Path, baseline_path: pathlib.Path) -> None:
    """Rewrite the baseline from the current tree, preserving the
    proof text of any entry that already exists."""
    current = find_candidates(root)
    existing: dict[str, dict] = {}
    if baseline_path.is_file():
        try:
            existing = load_baseline(baseline_path)
        except ValueError:
            existing = {}
    entries = []
    for cid, found in sorted(current.items()):
        proof = existing.get(cid, {}).get(
            "proof",
            "TODO: record the caller search (word, substring, "
            "string-literal, trait/dispatch/wrapper paths) that "
            "proved this candidate dead before merging.",
        )
        entries.append({
            "id": cid,
            "kind": found["kind"],
            "file": found["file"],
            "name": found["name"],
            "line": found["line"],
            "proof": proof,
        })
    data = {
        "note": (
            "Gate 7 dead-code baseline (static caller analysis, "
            "adapters/ + crates/ production Rust; shadow/ out of "
            "scope). Ratchet only: entries may only shrink; every "
            "entry records the caller search that proved it dead."
        ),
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
        print(f"DEAD-CODE GATE FAILED: missing baseline {BASELINE_REL}")
        sys.exit(1)
    try:
        baseline = load_baseline(baseline_path)
        base_baseline = (
            baseline_at_ref(ROOT, args.base_ref) if args.base_ref else None
        )
    except ValueError as exc:
        print(f"DEAD-CODE GATE FAILED: {exc}")
        sys.exit(1)

    current = find_candidates(ROOT)
    errors = evaluate(current, baseline, base_baseline)
    print(
        f"dead candidates: {len(current)} (baseline {len(baseline)} "
        "entries, scope adapters/ + crates/)"
    )
    if errors:
        print("DEAD-CODE GATE FAILED:")
        for error in errors:
            print(" -", error)
        sys.exit(1)
    print("DEAD-CODE GATE OK")


if __name__ == "__main__":
    main()
