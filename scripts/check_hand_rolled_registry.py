#!/usr/bin/env python3
"""Mechanical gate for docs/HAND-ROLLED-REGISTRY.toml (GATE-2-CLOUD).

Verifies:
1. The registry parses cleanly and every entry carries a unique id, a valid
   kind (`hand_rolled`, `platform_exclusion`, or `rejection`), a non-empty
   location, a non-empty library, and a non-empty reason.
2. Every entry's named code location still exists (and any `:line` or
   `:start-end` suffix is within the file's line count).
3. No library marked `kind = "rejection"` appears as a dependency in any
   `Cargo.toml` or requirements file in the repository. Entries marked
   `kind = "platform_exclusion"` are recorded platform facts, not dependency
   bans.

`--self-test` exercises all failure modes on an isolated temporary tree
without modifying the repository.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
REGISTRY_REL = pathlib.Path("docs/HAND-ROLLED-REGISTRY.toml")
VALID_KINDS = {"hand_rolled", "platform_exclusion", "rejection"}
LOCATION_RE = re.compile(r"^(.+?)(?::(\d+)(?:-(\d+))?)?$")
REQ_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def normalize_pkg(name: str) -> str:
    """Normalize package/crate names for comparison (case and -/_ insensitive)."""
    return name.strip().lower().replace("-", "_")


def parse_location(location: str) -> tuple[str, int | None, int | None]:
    """Split `path[:start[-end]]` into (rel_path, start_line, end_line)."""
    match = LOCATION_RE.match(location.strip())
    if not match:
        raise ValueError(f"invalid location format: {location!r}")
    rel_path = match.group(1)
    start = int(match.group(2)) if match.group(2) else None
    end = int(match.group(3)) if match.group(3) else start
    return rel_path, start, end


def cargo_dependency_names(cargo_path: pathlib.Path) -> list[str]:
    """Return declared dependency names (including `package = ...` aliases) from a Cargo.toml."""
    data = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
    sections: list[dict] = []
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        if isinstance(data.get(key), dict):
            sections.append(data[key])
    workspace = data.get("workspace")
    if isinstance(workspace, dict) and isinstance(workspace.get("dependencies"), dict):
        sections.append(workspace["dependencies"])
    target = data.get("target")
    if isinstance(target, dict):
        for cfg in target.values():
            if not isinstance(cfg, dict):
                continue
            for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                if isinstance(cfg.get(key), dict):
                    sections.append(cfg[key])

    names: list[str] = []
    for section in sections:
        for dep_key, spec in section.items():
            names.append(dep_key)
            if isinstance(spec, dict) and isinstance(spec.get("package"), str):
                names.append(spec["package"])
    return names


def requirements_dependency_names(req_path: pathlib.Path) -> list[str]:
    """Return package names declared in a pip requirements file."""
    names: list[str] = []
    for raw_line in req_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        match = REQ_NAME_RE.match(line)
        if match:
            names.append(match.group(1))
    return names


def iter_manifests(root: pathlib.Path) -> tuple[list[pathlib.Path], list[pathlib.Path]]:
    """Find all Cargo.toml and requirements*.txt files under root (skipping .git/target)."""
    cargo_files: list[pathlib.Path] = []
    req_files: list[pathlib.Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if ".git" in path.parts or "target" in path.parts:
            continue
        if path.name == "Cargo.toml":
            cargo_files.append(path)
        elif re.fullmatch(r".*requirements.*\.txt", path.name):
            req_files.append(path)
    return sorted(cargo_files), sorted(req_files)


def validate_registry(root: pathlib.Path) -> tuple[list[str], dict[str, int]]:
    """Validate registry schema, locations, and rejected-library bans.

    Returns (errors, counts_by_kind).
    """
    errors: list[str] = []
    counts = {kind: 0 for kind in sorted(VALID_KINDS)}
    reg_path = root / REGISTRY_REL
    if not reg_path.is_file():
        return [f"missing registry file: {REGISTRY_REL}"], counts

    try:
        data = tomllib.loads(reg_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        return [f"failed to parse {REGISTRY_REL}: {exc}"], counts

    entries = data.get("entries")
    if not isinstance(entries, list) or not entries:
        return [f"{REGISTRY_REL}: `entries` must be a non-empty array of tables"], counts

    seen_ids: set[str] = set()
    rejected: dict[str, str] = {}

    for idx, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            errors.append(f"entry #{idx}: expected table")
            continue

        entry_id = entry.get("id")
        if not isinstance(entry_id, str) or not entry_id.strip():
            errors.append(f"entry #{idx}: missing or empty `id`")
            entry_id = f"#{idx}"
        elif entry_id in seen_ids:
            errors.append(f"entry {entry_id!r}: duplicate `id`")
        else:
            seen_ids.add(entry_id)

        kind = entry.get("kind")
        if not isinstance(kind, str) or kind not in VALID_KINDS:
            errors.append(
                f"entry {entry_id!r}: invalid `kind` {kind!r} (expected one of {sorted(VALID_KINDS)})"
            )
        else:
            counts[kind] += 1

        location = entry.get("location")
        library = entry.get("library")
        reason = entry.get("reason")

        if not isinstance(library, str) or not library.strip():
            errors.append(f"entry {entry_id!r}: missing or empty `library`")
        elif kind == "rejection":
            rejected[normalize_pkg(library)] = entry_id

        if not isinstance(reason, str) or not reason.strip():
            errors.append(f"entry {entry_id!r}: missing or empty `reason`")

        if not isinstance(location, str) or not location.strip():
            errors.append(f"entry {entry_id!r}: missing or empty `location`")
        else:
            rel_path, start, end = parse_location(location)
            target = root / rel_path
            if not target.is_file():
                errors.append(
                    f"entry {entry_id!r}: named location does not exist: {rel_path}"
                )
            elif start is not None:
                line_count = len(target.read_text(encoding="utf-8", errors="replace").splitlines())
                if start < 1 or (end is not None and (end < start or end > line_count)):
                    errors.append(
                        f"entry {entry_id!r}: line range {start}-{end} out of bounds for {rel_path} ({line_count} lines)"
                    )

    if rejected:
        cargo_files, req_files = iter_manifests(root)
        for cargo in cargo_files:
            rel = cargo.relative_to(root)
            for dep in cargo_dependency_names(cargo):
                norm = normalize_pkg(dep)
                if norm in rejected:
                    errors.append(
                        f"rejected library {dep!r} (registry {rejected[norm]}) found in {rel}"
                    )
        for req in req_files:
            rel = req.relative_to(root)
            for dep in requirements_dependency_names(req):
                norm = normalize_pkg(dep)
                if norm in rejected:
                    errors.append(
                        f"rejected library {dep!r} (registry {rejected[norm]}) found in {rel}"
                    )

    return errors, counts


def run_self_test() -> int:
    """Prove the gate catches rejected manifests, empty reasons, and missing locations."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = pathlib.Path(tmp)
        (tmp_root / "docs").mkdir()
        (tmp_root / "src").mkdir()
        (tmp_root / "src/lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
        (tmp_root / "Cargo.toml").write_text(
            '[package]\nname = "demo"\nversion = "0.1.0"\n\n[dependencies]\ntokio = "1"\n',
            encoding="utf-8",
        )
        clean_registry = (
            '[[entries]]\n'
            'id = "hr-1"\n'
            'kind = "hand_rolled"\n'
            'location = "src/lib.rs:1"\n'
            'library = "url"\n'
            'reason = "Valid domain reason."\n\n'
            '[[entries]]\n'
            'id = "pe-tokio"\n'
            'kind = "platform_exclusion"\n'
            'location = "src/lib.rs:1"\n'
            'library = "tokio"\n'
            'reason = "Platform waiver: dev-only, not banned."\n\n'
            '[[entries]]\n'
            'id = "rej-tantivy"\n'
            'kind = "rejection"\n'
            'location = "src/lib.rs:1"\n'
            'library = "tantivy"\n'
            'reason = "Fails on wasm32."\n'
        )
        reg_file = tmp_root / REGISTRY_REL
        reg_file.write_text(clean_registry, encoding="utf-8")

        errs, _ = validate_registry(tmp_root)
        assert not errs, f"expected clean synthetic tree to pass, got: {errs}"

        # 1. Scratch change adding a rejected library to Cargo.toml must be caught.
        (tmp_root / "Cargo.toml").write_text(
            '[package]\nname = "demo"\nversion = "0.1.0"\n\n[dependencies]\ntantivy = "0.22"\n',
            encoding="utf-8",
        )
        errs, _ = validate_registry(tmp_root)
        assert any("tantivy" in e and "Cargo.toml" in e for e in errs), (
            f"expected tantivy in Cargo.toml to be caught, got: {errs}"
        )
        (tmp_root / "Cargo.toml").write_text(
            '[package]\nname = "demo"\nversion = "0.1.0"\n',
            encoding="utf-8",
        )

        # 2. Scratch change adding a rejected library to requirements.txt must be caught.
        (tmp_root / "requirements.txt").write_text("tantivy==0.22.0\n", encoding="utf-8")
        errs, _ = validate_registry(tmp_root)
        assert any("tantivy" in e and "requirements.txt" in e for e in errs), (
            f"expected tantivy in requirements.txt to be caught, got: {errs}"
        )
        (tmp_root / "requirements.txt").unlink()

        # 3. Scratch entry with an empty reason must be caught.
        reg_file.write_text(
            clean_registry.replace('reason = "Valid domain reason."', 'reason = "   "'),
            encoding="utf-8",
        )
        errs, _ = validate_registry(tmp_root)
        assert any("empty `reason`" in e for e in errs), (
            f"expected empty reason to be caught, got: {errs}"
        )

        # 4. Scratch entry with missing location must be caught.
        reg_file.write_text(
            clean_registry.replace('location = "src/lib.rs:1"', 'location = "src/missing.rs:1"'),
            encoding="utf-8",
        )
        errs, _ = validate_registry(tmp_root)
        assert any("does not exist" in e for e in errs), (
            f"expected missing location to be caught, got: {errs}"
        )

    print(
        "HAND-ROLLED REGISTRY SELF-TEST OK "
        "(rejected dep in Cargo.toml/requirements.txt, empty reason, missing location all caught; "
        "platform_exclusion allowed; clean tree passes)"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run isolated self-tests and exit.",
    )
    args = parser.parse_args()
    if args.self_test:
        return run_self_test()

    errors, counts = validate_registry(ROOT)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    print(f"HAND-ROLLED REGISTRY GATE OK ({summary})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
