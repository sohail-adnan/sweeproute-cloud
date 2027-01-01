#!/usr/bin/env python3
"""Control coverage gate (GATE-5-CLOUD).

Gate 5 is the control-coverage gate: every operator control in the
control map must carry its required coverage, or be recorded as a
named, dated, uncovered baseline entry — never a silent pass.

The control set is extracted from code, never hand-listed:

- runtime controls: every environment key the deployed Worker reads
  through its one central config module
  (`adapters/cloudflare-worker/src/config.rs`, the only place
  `Env::var`/`Env::secret` reads live — Gate 1 keeps it that way),
  plus every `[vars]` key in
  `adapters/cloudflare-worker/wrangler.toml`. A runtime key is
  `covered` when it carries deploy evidence: its name appears in
  one of the checked evidence homes (the wrangler config itself,
  the deploy-profile gate `scripts/verify_wrangler_config.py`, the
  test plan `docs/CLOUDFLARE-TEST-PLAN.md`, the deploy-workflow
  contract test, the deploy workflow, or the repo's README /
  CONTRACTS records). The entry names that file and the key as its
  needle, verified on every run.
- build-time controls: every feature in every `Cargo.toml`
  `[features]` table in the repo, named `<manifest>:<feature>`.
  A feature is `covered` when code in its own crate actually gates
  on it (a `feature = "<name>"` cfg named as the entry's evidence).
  Each manifest's `default` bundle alias is `no-need`: it gates no
  code of its own, and the entry must say so.

Modes:
  (default)    Check docs/CONTROL-COVERAGE.toml against code.
  --generate   Regenerate docs/CONTROL-COVERAGE.toml from code.
  --self-test  Run offline unit checks (missing control, lost
               evidence, undated baseline all fail).
"""

import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAP_PATH = ROOT / "docs/CONTROL-COVERAGE.toml"
WORKER_CONFIG_RS = "adapters/cloudflare-worker/src/config.rs"
WRANGLER_TOML = "adapters/cloudflare-worker/wrangler.toml"
BASELINE_DATE = "2027-01-01"

# Ordered evidence homes for runtime controls (first hit wins).
RUNTIME_EVIDENCE_HOMES = [
    "adapters/cloudflare-worker/wrangler.toml",
    "scripts/verify_wrangler_config.py",
    "docs/CLOUDFLARE-TEST-PLAN.md",
    "scripts/test_cloudflare_deploy_workflow.py",
    ".github/workflows/cloudflare-deploy.yml",
    "README.md",
    "CONTRACTS.md",
    "docs/CONSOLE-ROUTE-MAP.md",
]

VALID_KINDS = {"runtime", "build-time"}
VALID_STATUSES = {"covered", "uncovered", "no-need"}

MAP_HEADER = """# Control Coverage Map (sweeproute-cloud, GATE-5-CLOUD)
#
# Generated and verified by `scripts/check_control_coverage.py`.
# Every operator control extracted from code must appear here:
#
# - runtime controls: the environment keys read through the one
#   central config module (adapters/cloudflare-worker/src/config.rs)
#   plus the [vars] keys of adapters/cloudflare-worker/wrangler.toml.
# - build-time controls: every [features] entry of every Cargo.toml
#   in the repo, named "<manifest>:<feature>".
#
# Status values:
# - "covered":   the control carries its required coverage; the
#                entry's evidence file must contain the evidence
#                needle (verified on every run).
# - "uncovered": a named, dated baseline entry, not a silent pass:
#                the entry names the reason and the closing packet,
#                and the gate prints the uncovered count every run.
# - "no-need":   no coverage is required; the entry must say why.
#
# Enforcement: the gate fails when a control exists in code with no
# map entry, when a map entry names no control in code, or when a
# covered entry's evidence is gone.
"""


def extract_controls(root: pathlib.Path = ROOT) -> dict[str, dict]:
    """Return {name: {"kind": ...}} extracted from code and config."""
    controls: dict[str, dict] = {}
    config_text = (root / WORKER_CONFIG_RS).read_text(encoding="utf-8")
    for key in re.findall(r'read_(?:var|secret)\(env, "([A-Z0-9_]+)"\)', config_text):
        controls[key] = {"kind": "runtime"}
    wrangler = tomllib.loads((root / WRANGLER_TOML).read_text(encoding="utf-8"))
    for key in wrangler.get("vars", {}):
        controls[key] = {"kind": "runtime"}

    for manifest in sorted(root.rglob("Cargo.toml")):
        rel = manifest.relative_to(root).as_posix()
        if "node_modules" in rel:
            continue
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        for feature in data.get("features", {}):
            controls[f"{rel}:{feature}"] = {"kind": "build-time"}
    return controls


def _crate_src_dir(root: pathlib.Path, manifest_rel: str) -> pathlib.Path:
    return root / pathlib.Path(manifest_rel).parent / "src"


def find_feature_evidence(
    root: pathlib.Path, manifest_rel: str, feature: str
) -> tuple[str, str] | None:
    """First file in the feature's own crate whose code gates on it."""
    needle = f'feature = "{feature}"'
    src_dir = _crate_src_dir(root, manifest_rel)
    if not src_dir.exists():
        return None
    for path in sorted(src_dir.rglob("*.rs")):
        if needle in path.read_text(encoding="utf-8", errors="ignore"):
            return (path.relative_to(root).as_posix(), needle)
    return None


def find_runtime_evidence(root: pathlib.Path, key: str) -> tuple[str, str] | None:
    """First checked evidence home that names this runtime key."""
    for rel in RUNTIME_EVIDENCE_HOMES:
        path = root / rel
        if path.exists() and key in path.read_text(encoding="utf-8", errors="ignore"):
            return (rel, key)
    return None


def build_entries(root: pathlib.Path = ROOT) -> list[dict]:
    """Build the map entries the current code truthfully supports."""
    controls = extract_controls(root)
    entries = []
    for name in sorted(controls, key=lambda n: (controls[n]["kind"], n)):
        info = controls[name]
        entry = {"name": name, "kind": info["kind"]}
        if info["kind"] == "runtime":
            found = find_runtime_evidence(root, name)
            if found:
                entry.update(
                    status="covered", evidence_file=found[0], evidence_needle=found[1]
                )
            else:
                entry.update(
                    status="uncovered",
                    reason=(
                        f"No deploy evidence names this key in the wrangler config, "
                        f"the deploy-profile gate, the test plan, or the deploy "
                        f"records. Recorded {BASELINE_DATE}; closing packet: "
                        f"GATE-5-CLOUD baseline follow-up."
                    ),
                )
        else:
            manifest_rel, feature = name.rsplit(":", 1)
            if feature == "default":
                entry.update(
                    status="no-need",
                    reason=(
                        "Bundle alias: `default` gates no code of its own; "
                        "each member feature is controlled individually."
                    ),
                )
            else:
                found = find_feature_evidence(root, manifest_rel, feature)
                if found:
                    entry.update(
                        status="covered",
                        evidence_file=found[0],
                        evidence_needle=found[1],
                    )
                else:
                    entry.update(
                        status="uncovered",
                        reason=(
                            f"No code in its own crate gates on this feature today. "
                            f"Recorded {BASELINE_DATE}; closing packet: GATE-5-CLOUD "
                            f"baseline follow-up."
                        ),
                    )
        entries.append(entry)
    return entries


def _toml_str(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def format_map(entries: list[dict]) -> str:
    out = [MAP_HEADER]
    for e in entries:
        out.append("[[control]]")
        out.append(f'name = {_toml_str(e["name"])}')
        out.append(f'kind = {_toml_str(e["kind"])}')
        out.append(f'status = {_toml_str(e["status"])}')
        if e["status"] == "covered":
            out.append(f'evidence_file = {_toml_str(e["evidence_file"])}')
            out.append(f'evidence_needle = {_toml_str(e["evidence_needle"])}')
        else:
            out.append(f'reason = {_toml_str(e["reason"])}')
        out.append("")
    return "\n".join(out)


def parse_map(map_text: str) -> list[dict]:
    return tomllib.loads(map_text).get("control", [])


def validate(
    controls: dict[str, dict], entries: list[dict], evidence_ok
) -> tuple[list[str], dict[str, int]]:
    """Validate the map against the extracted controls.

    `evidence_ok(file, needle)` is injected so the self-test can run
    offline against a scratch evidence predicate.
    """
    errors: list[str] = []
    by_name: dict[str, dict] = {}
    for e in entries:
        name = e.get("name", "")
        if name in by_name:
            errors.append(f"duplicate map entry: {name}")
        by_name[name] = e

    for name in sorted(set(controls) - set(by_name)):
        errors.append(f"control in code has no map entry: {name}")
    for name in sorted(set(by_name) - set(controls)):
        errors.append(f"map entry names no control in code: {name}")

    counts = {"total": 0, "covered": 0, "uncovered": 0, "no-need": 0}
    for name, e in sorted(by_name.items()):
        if name not in controls:
            continue
        counts["total"] += 1
        kind, status = e.get("kind"), e.get("status")
        if kind not in VALID_KINDS:
            errors.append(f"{name}: invalid kind '{kind}'")
            continue
        if kind != controls[name]["kind"]:
            errors.append(
                f"{name}: map kind '{kind}' != code kind '{controls[name]['kind']}'"
            )
        if status not in VALID_STATUSES:
            errors.append(f"{name}: invalid status '{status}'")
            continue
        counts[status] += 1
        if status == "covered":
            ev_file, ev_needle = e.get("evidence_file"), e.get("evidence_needle")
            if not ev_file or not ev_needle:
                errors.append(
                    f"{name}: covered entry must name evidence_file and evidence_needle"
                )
            elif not evidence_ok(ev_file, ev_needle):
                errors.append(
                    f"{name}: evidence lost — '{ev_needle}' not found in {ev_file}"
                )
        elif status == "uncovered":
            reason = e.get("reason", "")
            if not reason.strip():
                errors.append(f"{name}: uncovered entry must name a reason")
            if not re.search(r"\d{4}-\d{2}-\d{2}", reason):
                errors.append(f"{name}: uncovered entry must include a YYYY-MM-DD date")
        else:  # no-need
            if not e.get("reason", "").strip():
                errors.append(f"{name}: no-need entry must name a reason")
    return errors, counts


def self_test() -> None:
    controls = {
        "ALLOWED_ORIGIN": {"kind": "runtime"},
        "shadow/Cargo.toml:mod-operators": {"kind": "build-time"},
        "shadow/Cargo.toml:default": {"kind": "build-time"},
        "UNPROVEN_KEY": {"kind": "runtime"},
    }
    valid = [
        {"name": "ALLOWED_ORIGIN", "kind": "runtime", "status": "covered",
         "evidence_file": "adapters/cloudflare-worker/wrangler.toml",
         "evidence_needle": "ALLOWED_ORIGIN"},
        {"name": "shadow/Cargo.toml:mod-operators", "kind": "build-time",
         "status": "covered", "evidence_file": "shadow/src/lib.rs",
         "evidence_needle": 'feature = "mod-operators"'},
        {"name": "shadow/Cargo.toml:default", "kind": "build-time",
         "status": "no-need",
         "reason": "Bundle alias; members controlled individually."},
        {"name": "UNPROVEN_KEY", "kind": "runtime", "status": "uncovered",
         "reason": "No deploy evidence; recorded 2027-01-01; closing packet: GATE-5-CLOUD."},
    ]
    evidence_ok = lambda f, n: True  # noqa: E731
    errs, counts = validate(controls, valid, evidence_ok)
    assert not errs, f"valid map must pass, got {errs}"
    assert counts == {"total": 4, "covered": 2, "uncovered": 1, "no-need": 1}

    # (a) A control in code with no map entry -> must fail
    errs, _ = validate(controls, valid[:-1], evidence_ok)
    assert any("UNPROVEN_KEY" in e for e in errs), "missing control must be caught"

    # (b) Covered entry whose evidence is gone -> must fail
    errs, _ = validate(controls, valid, lambda f, n: False)
    assert any("evidence lost" in e for e in errs), "lost evidence must be caught"

    # (c) Uncovered entry without a date -> must fail
    undated = [dict(e) for e in valid]
    undated[3] = {"name": "UNPROVEN_KEY", "kind": "runtime", "status": "uncovered",
                  "reason": "No deploy evidence, no date recorded."}
    errs, _ = validate(controls, undated, evidence_ok)
    assert any("YYYY-MM-DD" in e for e in errs), "undated baseline entry must be caught"

    # (d) Map entry naming no control in code -> must fail
    extra = valid + [{"name": "GHOST_KEY", "kind": "runtime", "status": "uncovered",
                      "reason": "Ghost; recorded 2027-01-01."}]
    errs, _ = validate(controls, extra, evidence_ok)
    assert any("GHOST_KEY" in e for e in errs), "ghost entry must be caught"

    print("CONTROL COVERAGE SELF-TEST OK (missing control, lost evidence, "
          "undated baseline and ghost entry all fail)")


def main() -> None:
    args = sys.argv[1:]
    if "--self-test" in args:
        self_test()
        return
    if "--generate" in args:
        entries = build_entries()
        MAP_PATH.write_text(format_map(entries), encoding="utf-8")
        print(f"Generated {MAP_PATH.relative_to(ROOT)} with {len(entries)} controls.")
        return

    if not MAP_PATH.exists():
        print(f"CONTROL COVERAGE GATE FAILED: missing {MAP_PATH.relative_to(ROOT)} (fails closed)")
        sys.exit(1)

    controls = extract_controls()

    def evidence_ok(rel: str, needle: str) -> bool:
        path = ROOT / rel
        return path.exists() and needle in path.read_text(encoding="utf-8", errors="ignore")

    entries = parse_map(MAP_PATH.read_text(encoding="utf-8"))
    errors, counts = validate(controls, entries, evidence_ok)
    if errors:
        print("CONTROL COVERAGE GATE FAILED:")
        for err in errors:
            print(f"  - {err}")
        sys.exit(1)
    print(
        f"CONTROL COVERAGE GATE OK: {counts['total']} controls "
        f"({counts['covered']} covered, {counts['uncovered']} uncovered baseline, "
        f"{counts['no-need']} no-need)"
    )
    for e in entries:
        if e.get("status") == "uncovered":
            print(f"  UNCOVERED: {e['name']} — {e.get('reason', '')}")


if __name__ == "__main__":
    main()
