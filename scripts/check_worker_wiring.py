#!/usr/bin/env python3
"""Worker adapter wiring gate (GATE-1-CLOUD).

Prevents wiring drift in `adapters/cloudflare-worker/src/` by failing
the build when production code introduces a new bypass outside the
checked-in allowlist (`scripts/worker-wiring-allowlist.json`):

1. `env_bindings`: direct `worker::Env` reads/bindings (`env.var`,
   `env.secret`, `env.kv`, `env.rate_limiter`, etc.) outside central
   config (`src/config.rs`, C-C1) and allowlisted bindings.
2. `d1_bindings`: direct `env.d1(...)` / `Env::d1(...)` binding calls
   outside the adapter's D1 store wiring.
3. `authz_decisions`: route-level authorisation decisions, bearer
   comparisons, or scope/role checks outside `src/auth.rs` (the single
   gateway to `crates/policy`, C-C2). Token authentication comparisons
   inside `src/auth.rs` are the existing design and are allowlisted.

Mechanical limit (Class 3): regex-based static scanning catches known
bearer/header/policy/scope/role primitives (`parse_bearer`,
`bearer_authorized`, `admin_auth_decision`, `constant_time_eq_secret`,
`headers().get("authorization")`, `strip_prefix("Bearer ")`,
`starts_with("Bearer ")`, `admin_allowed`, `operator_allowed`,
`AdminIdentity`, `Scope::*`, `casbin::*`, `require_scope`/`require_role`/
`has_scope`/`is_admin`), but cannot detect arbitrary custom-named header
or boolean comparisons without semantic control-flow analysis.

`--self-test` verifies that seeded violations of each class fail and a
clean synthetic tree passes, offline.
"""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALLOWLIST_REL = "scripts/worker-wiring-allowlist.json"
WORKER_SRC_REL = "adapters/cloudflare-worker/src"

ENV_BINDING_RE = re.compile(
    r"(?:\.|Env::)(?:"
    r"var|secret|rate_limiter|kv|bucket|durable_object|queue|service|"
    r"fetcher|analytics_engine|vectorize|hyperdrive|ai|assets|secret_store|version"
    r")\s*\("
)
D1_BINDING_RE = re.compile(r"(?:\.|Env::)d1\s*\(")
AUTHZ_PATTERNS = [
    (
        re.compile(
            r"\b(?:parse_bearer|bearer_authorized|admin_auth_decision|constant_time_eq_secret)\s*\("
        ),
        "direct bearer/token comparison outside auth module",
    ),
    (
        re.compile(r'\.headers\(\)\s*\.\s*get\(\s*"(?i:authorization)"\s*\)'),
        "direct Authorization header read outside auth module",
    ),
    (
        re.compile(r'\.(?:strip_prefix|starts_with)\(\s*"Bearer\s*"\s*\)'),
        "direct Bearer prefix check outside auth module",
    ),
    (
        re.compile(r"\b(?:admin_allowed|operator_allowed|AdminIdentity)\b"),
        "direct policy enforcer/identity call outside auth module",
    ),
    (
        re.compile(r"\bScope::\w+"),
        "inline Scope check outside policy/auth module",
    ),
    (
        re.compile(r"\bcasbin::"),
        "direct casbin usage outside crates/policy",
    ),
    (
        re.compile(r"\b(?:require_scope|require_role|has_scope|is_admin)\s*\("),
        "inline role/scope helper call outside policy/auth module",
    ),
]

CFG_TEST_MOD_RE = re.compile(
    r"#\[cfg\(test\)\]\s*(?:pub(?:\(crate\))?\s+)?mod\s+(\w+)\s*;"
)
BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
LINE_COMMENT_RE = re.compile(r"//.*")
STRING_LITERAL_RE = re.compile(r'"(?:\\.|[^"\\])*"')


def load_allowlist(path: pathlib.Path) -> dict[str, dict[str, str]]:
    """Load and validate the checked-in wiring allowlist JSON."""
    data = json.loads(path.read_text(encoding="utf-8"))
    required = ("env_bindings", "d1_bindings", "authz_decisions")
    for key in required:
        section = data.get(key)
        if not isinstance(section, dict):
            raise ValueError(f"allowlist missing object section {key!r}")
        for rel, reason in section.items():
            if not isinstance(rel, str) or not rel.strip():
                raise ValueError(f"allowlist {key} has invalid path {rel!r}")
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"allowlist {key}[{rel!r}] must have a non-empty reason")
    return data


def _blank_comments(text: str) -> str:
    """Replace comments with spaces while keeping newlines for line numbers."""
    def _preserve_newlines(match: re.Match[str]) -> str:
        return "".join("\n" if ch == "\n" else " " for ch in match.group(0))

    no_block = BLOCK_COMMENT_RE.sub(_preserve_newlines, text)
    return LINE_COMMENT_RE.sub("", no_block)


def _production_text(text: str) -> str:
    """Return the non-test prefix of a Rust source file with comments stripped."""
    prod = text.split("#[cfg(test)]", 1)[0]
    return _blank_comments(prod)


def _cfg_test_files(src_dir: pathlib.Path, rs_files: list[pathlib.Path]) -> set[pathlib.Path]:
    """Find `#[cfg(test)] mod <name>;` files so test-only modules are skipped."""
    excluded: set[pathlib.Path] = set()
    for path in rs_files:
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in CFG_TEST_MOD_RE.finditer(text):
            mod_name = match.group(1)
            # Rust resolves `mod <name>;` from a directory-owner file
            # (lib.rs, main.rs, mod.rs) to a sibling file, and from
            # any other file <stem>.rs to <stem>/<name>.rs. Excluding
            # both shapes for every declaration wrongly excluded
            # same-named production siblings of a test root (the
            # tests.rs declarations of `mod admin;` excluded the
            # production src/admin.rs from scanning — audit D-A1 on
            # PR 221). Resolve exactly the way the compiler does.
            if path.stem in ("lib", "main", "mod"):
                excluded.add(path.parent / f"{mod_name}.rs")
                excluded.add(path.parent / mod_name / "mod.rs")
            else:
                excluded.add(path.parent / path.stem / f"{mod_name}.rs")
                excluded.add(path.parent / path.stem / mod_name / "mod.rs")
    return excluded


def scan(root: pathlib.Path, allowlist: dict[str, dict[str, str]]) -> list[tuple[str, str, int, str]]:
    """Scan `adapters/cloudflare-worker/src` and return violations.

    Each violation is `(check_class, relative_path, line_number, detail)`.
    """
    src_dir = root / WORKER_SRC_REL
    if not src_dir.is_dir():
        raise FileNotFoundError(f"missing worker source directory: {src_dir}")

    rs_files = sorted(src_dir.rglob("*.rs"))
    test_files = _cfg_test_files(src_dir, rs_files)
    violations: list[tuple[str, str, int, str]] = []

    for path in rs_files:
        if path in test_files:
            continue
        rel = path.relative_to(root).as_posix()
        prod = _production_text(path.read_text(encoding="utf-8", errors="replace"))
        prod_no_strings = STRING_LITERAL_RE.sub('""', prod)

        if rel not in allowlist["env_bindings"]:
            for lineno, line in enumerate(prod_no_strings.splitlines(), 1):
                match = ENV_BINDING_RE.search(line)
                if match:
                    violations.append(
                        ("env_bindings", rel, lineno, f"direct Env binding `{match.group(0).strip()}` outside config")
                    )

        if rel not in allowlist["d1_bindings"]:
            for lineno, line in enumerate(prod_no_strings.splitlines(), 1):
                match = D1_BINDING_RE.search(line)
                if match:
                    violations.append(
                        ("d1_bindings", rel, lineno, f"direct D1 binding `{match.group(0).strip()}` outside D1 store wiring")
                    )

        if rel not in allowlist["authz_decisions"]:
            for lineno, line in enumerate(prod.splitlines(), 1):
                for pat, detail in AUTHZ_PATTERNS:
                    if pat.search(line):
                        violations.append(("authz_decisions", rel, lineno, detail))
                        break

    return violations


def self_test() -> None:
    """Verify seeded violations of every class fail and a clean tree passes."""
    import tempfile

    allowlist = {
        "env_bindings": {"adapters/cloudflare-worker/src/config.rs": "central config"},
        "d1_bindings": {"adapters/cloudflare-worker/src/d1_store.rs": "D1 store"},
        "authz_decisions": {"adapters/cloudflare-worker/src/auth.rs": "auth module"},
    }
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        src = root / WORKER_SRC_REL
        src.mkdir(parents=True)
        (src / "config.rs").write_text('pub fn v(env: &Env) { let _ = env.var("OK"); }\n', encoding="utf-8")
        (src / "d1_store.rs").write_text('pub fn d(env: &Env) { let _ = env.d1("DB"); }\n', encoding="utf-8")
        (src / "auth.rs").write_text("pub fn a() { let _ = bearer_authorized(\"x\", None); }\n", encoding="utf-8")
        (src / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
        (src / "watcher.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
        (src / "admin.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

        assert scan(root, allowlist) == [], "clean synthetic tree must pass"

        # Class 1: direct Env read outside config.rs
        (src / "lib.rs").write_text('pub fn bad(env: &Env) { let _ = env.var("BYPASS"); }\n', encoding="utf-8")
        v1 = scan(root, allowlist)
        assert any(v[0] == "env_bindings" and v[1].endswith("lib.rs") for v in v1), f"class 1 must fail: {v1}"
        (src / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

        # Class 2: direct D1 binding outside d1_store.rs
        (src / "watcher.rs").write_text('pub fn bad(env: &Env) { let _ = env.d1("DB"); }\n', encoding="utf-8")
        v2 = scan(root, allowlist)
        assert any(v[0] == "d1_bindings" and v[1].endswith("watcher.rs") for v in v2), f"class 2 must fail: {v2}"
        (src / "watcher.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

        # Class 3: bearer comparison / scope check outside auth.rs
        (src / "admin.rs").write_text(
            'pub fn bad(s: Scope) { let _ = bearer_authorized("a", Some("b")); let _ = Scope::ConfigRead; }\n',
            encoding="utf-8",
        )
        v3 = scan(root, allowlist)
        assert any(v[0] == "authz_decisions" and v[1].endswith("admin.rs") for v in v3), f"class 3 must fail: {v3}"
        (src / "admin.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

        assert scan(root, allowlist) == [], "tree must pass again once violations are removed"

    print("WORKER WIRING SELF-TEST OK (seeded class 1/2/3 violations fail, clean tree passes)")


def main() -> None:
    if "--self-test" in sys.argv[1:]:
        self_test()
        return

    allowlist_path = ROOT / ALLOWLIST_REL
    if not allowlist_path.is_file():
        print(f"WORKER WIRING GATE FAILED: missing allowlist {ALLOWLIST_REL}")
        sys.exit(1)

    allowlist = load_allowlist(allowlist_path)
    violations = scan(ROOT, allowlist)
    if violations:
        for cls, rel, lineno, detail in violations:
            print(f"WORKER WIRING GATE FAILED [{cls}]: {rel}:{lineno}: {detail}")
        print(
            "Route Env reads through src/config.rs, D1 bindings through D1 store wiring, "
            "and authz decisions through src/auth.rs -> crates/policy."
        )
        sys.exit(1)

    counts = {k: len(v) for k, v in allowlist.items()}
    print(
        "WORKER WIRING GATE OK "
        f"(allowlisted: env_bindings={counts['env_bindings']}, "
        f"d1_bindings={counts['d1_bindings']}, authz_decisions={counts['authz_decisions']})"
    )


if __name__ == "__main__":
    main()
