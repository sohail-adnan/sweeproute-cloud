#!/usr/bin/env python3
"""Control coverage gate (GATE-5-CLOUD).

Gate 5 is the control-coverage gate. Its data file,
`docs/CONTROL-COVERAGE.toml`, is this repo's copy of the programme
control map (CONTROL-MAP.md, compiled 2026-12-31 from the library,
feature, coverage and wiring audits): every capability the carried
libraries offer, classed in the map's own vocabulary —

- `runtime`:   an operator should be able to control it from a
               screen; coverage means screen/route/test evidence
               in this repo, named per entry and re-verified here.
- `build-time`: chosen when the program is compiled (the owner's
               ruling: modules are compile-time features, not
               dashboard clicks); coverage means the library or
               feature is accounted for on the manifest or in code,
               named per entry and re-verified here.
- `no-need`:   offered by a carried library and deliberately
               unused; coverage means accounted-for, not switched
               on — the entry must record the reason.

A runtime or build-time capability with no working coverage today
is an `uncovered` entry: a named, dated baseline entry with its
reason and the story that owes the surface — never a silent pass,
and the gate prints every uncovered entry on every run. The gate
fails when a covered entry's evidence is gone, when an uncovered
entry loses its reason, date or owing story, when the entry set
drifts from the control map's counts for this repo (cloud 17
capabilities + the 9 shared-core capabilities whose surfaces live
on the consuming sides), or when a classification breaks the rules
above. The C24-C28 cutover markers in the cloud Done gate are a
separate mechanism and are not touched by this gate.

Modes:
  (default)    Check docs/CONTROL-COVERAGE.toml against the tree.
  --self-test  Run offline unit checks (lost evidence, missing
               entry, undated baseline all fail).
"""

import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAP_PATH = ROOT / "docs/CONTROL-COVERAGE.toml"

# The control map's counts for this repo (CONTROL-MAP.md summary:
# cloud 17 capabilities — 10 runtime, 5 build-time, 2 no-need —
# plus the 9 shared-core capabilities: 2 runtime, 7 build-time).
EXPECTED = {"total": 26, "runtime": 12, "build-time": 12, "no-need": 2}

VALID_CLASSES = {"runtime", "build-time", "no-need"}
VALID_STATUSES = {"covered", "uncovered", "no-need"}


def parse_map(map_text: str) -> list[dict]:
    return tomllib.loads(map_text).get("control", [])


def validate(
    entries: list[dict], expected: dict, evidence_ok
) -> tuple[list[str], dict[str, int]]:
    """Validate control-map entries against their evidence.

    `evidence_ok(file, needle)` is injected so the self-test can
    run offline against a scratch evidence predicate.
    """
    errors: list[str] = []
    by_name: dict[str, dict] = {}
    for e in entries:
        name = e.get("name", "")
        if name in by_name:
            errors.append(f"duplicate control entry: {name}")
        by_name[name] = e

    class_counts = {"runtime": 0, "build-time": 0, "no-need": 0}
    counts = {"total": len(entries), "covered": 0, "uncovered": 0, "no-need": 0}
    for name, e in sorted(by_name.items()):
        cls, status = e.get("class"), e.get("status")
        if cls not in VALID_CLASSES:
            errors.append(f"{name}: invalid class '{cls}'")
            continue
        class_counts[cls] += 1
        if status not in VALID_STATUSES:
            errors.append(f"{name}: invalid status '{status}'")
            continue
        if cls == "no-need" and status != "no-need":
            errors.append(f"{name}: a no-need capability must carry status no-need")
        if cls != "no-need" and status == "no-need":
            errors.append(f"{name}: a {cls} capability cannot be recorded no-need")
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
            if not e.get("owed_by", "").strip():
                errors.append(f"{name}: uncovered entry must name the story that owes it")
        else:  # no-need
            if not e.get("reason", "").strip():
                errors.append(f"{name}: no-need entry must name a reason")

    if counts["total"] != expected["total"]:
        errors.append(
            f"control map drift: {counts['total']} entries, expected {expected['total']} "
            "(a capability added to or dropped from the map must update the map and "
            "this gate together)"
        )
    for cls in ("runtime", "build-time", "no-need"):
        if class_counts[cls] != expected[cls]:
            errors.append(
                f"control map drift: {class_counts[cls]} {cls} entries, "
                f"expected {expected[cls]}"
            )
    return errors, counts


def self_test() -> None:
    expected = {"total": 4, "runtime": 2, "build-time": 1, "no-need": 1}
    valid = [
        {"name": "operator-management", "side": "cloud", "class": "runtime",
         "status": "covered", "evidence_file": "docs/CONSOLE-ROUTE-MAP.md",
         "evidence_needle": "cloud-operators-page"},
        {"name": "worker-runtime-configuration", "side": "cloud", "class": "runtime",
         "status": "uncovered",
         "reason": "No screen exists; recorded 2027-01-01.",
         "owed_by": "PROPOSED cloud worker settings"},
        {"name": "canonical-payload-signing", "side": "cloud", "class": "build-time",
         "status": "covered", "evidence_file": "shadow/Cargo.toml",
         "evidence_needle": "ed25519-dalek"},
        {"name": "worker-optional-features", "side": "cloud", "class": "no-need",
         "status": "no-need", "reason": "Offered, off, no product need recorded."},
    ]
    evidence_ok = lambda f, n: True  # noqa: E731
    errs, counts = validate(valid, expected, evidence_ok)
    assert not errs, f"valid map must pass, got {errs}"
    assert counts == {"total": 4, "covered": 2, "uncovered": 1, "no-need": 1}

    # (a) A capability dropped from the map -> count drift fails
    errs, _ = validate(valid[:-1], expected, evidence_ok)
    assert any("drift" in e for e in errs), "dropped capability must be caught"

    # (b) Covered entry whose evidence is gone -> must fail
    errs, _ = validate(valid, expected, lambda f, n: False)
    assert any("evidence lost" in e for e in errs), "lost evidence must be caught"

    # (c) Uncovered entry without a date -> must fail
    undated = [dict(e) for e in valid]
    undated[1] = {"name": "worker-runtime-configuration", "side": "cloud",
                  "class": "runtime", "status": "uncovered",
                  "reason": "No screen exists.",
                  "owed_by": "PROPOSED cloud worker settings"}
    errs, _ = validate(undated, expected, evidence_ok)
    assert any("YYYY-MM-DD" in e for e in errs), "undated baseline entry must be caught"

    # (d) A runtime capability recorded no-need -> must fail
    demoted = [dict(e) for e in valid]
    demoted[0] = {"name": "operator-management", "side": "cloud", "class": "runtime",
                  "status": "no-need", "reason": "Trying to skip the screen."}
    errs, _ = validate(demoted, expected, evidence_ok)
    assert any("cannot be recorded no-need" in e for e in errs), "demotion must be caught"

    print("CONTROL COVERAGE SELF-TEST OK (dropped capability, lost evidence, "
          "undated baseline and demoted runtime capability all fail)")


def main() -> None:
    args = sys.argv[1:]
    if "--self-test" in args:
        self_test()
        return

    if not MAP_PATH.exists():
        print(f"CONTROL COVERAGE GATE FAILED: missing {MAP_PATH.relative_to(ROOT)} (fails closed)")
        sys.exit(1)

    def evidence_ok(rel: str, needle: str) -> bool:
        path = ROOT / rel
        return path.exists() and needle in path.read_text(encoding="utf-8", errors="ignore")

    entries = parse_map(MAP_PATH.read_text(encoding="utf-8"))
    errors, counts = validate(entries, EXPECTED, evidence_ok)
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
            print(f"  UNCOVERED: {e['name']} — owed by {e.get('owed_by', '')}: {e.get('reason', '')}")


if __name__ == "__main__":
    main()
