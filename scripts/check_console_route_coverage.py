#!/usr/bin/env python3
"""Console route coverage gate (GATE-4-CLOUD).

Extracts all HTTP routes from adapters/cloudflare-worker/src/*.rs and
verifies them against docs/CONSOLE-ROUTE-MAP.md and the console assets
in adapters/cloudflare-worker/assets/.

Modes:
  (default)    Check docs/CONSOLE-ROUTE-MAP.md against code and assets.
  --generate   Regenerate docs/CONSOLE-ROUTE-MAP.md from code, preserving
               existing annotations and marking new routes UNMAPPED.
  --self-test  Run offline unit checks (scratch route, missing page, drift).
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKER_SRC_DIR = ROOT / "adapters/cloudflare-worker/src"
ASSETS_DIR = ROOT / "adapters/cloudflare-worker/assets"
MAP_PATH = ROOT / "docs/CONSOLE-ROUTE-MAP.md"

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_docs_match_code import worker_routes  # noqa: E402

VALID_STATUSES = {"COVERED", "EXCLUDED", "GAP"}
MAP_HEADER = """# Cloud Console Route Coverage Map

This file is generated and verified by `scripts/check_console_route_coverage.py`.
Every HTTP route exposed by `adapters/cloudflare-worker/src/` must appear here
with one of three statuses:

- `COVERED`: called by a working console page (`data-page` in `adapters/cloudflare-worker/assets/admin.html`).
- `EXCLUDED`: non-console surface (e.g., health check, static asset, machine API) with an explicit reason.
- `GAP`: a named, dated debt, not a silent pass — must name the closing packet and `YYYY-MM-DD` date.

| Method | Path | Status | Console Page | Reason / Closing Packet |
| :--- | :--- | :--- | :--- | :--- |
"""


def extract_worker_routes(src_dir: pathlib.Path = WORKER_SRC_DIR) -> set[tuple[str, str]]:
    """Extract (METHOD, /path) pairs from non-test Rust sources."""
    routes: set[tuple[str, str]] = set()
    for path in sorted(src_dir.glob("*.rs")):
        if "tests" in path.name:
            continue
        text = path.read_text(encoding="utf-8")
        if "#[cfg(test)]" in text:
            text = text.split("#[cfg(test)]", 1)[0]
        routes.update(worker_routes(text))
    return routes


def extract_console_pages(html_text: str) -> set[str]:
    """Extract data-page="..." identifiers from admin.html."""
    return set(re.findall(r'data-page="([^"]+)"', html_text))


def extract_bundle_page_ids(assets_dir: pathlib.Path) -> set[str]:
    """Extract page identifiers from a built SPA bundle's chunk names.

    The cloud edition is a Vite SPA: its index.html carries no
    data-page attributes, so a COVERED entry could never name a page
    that exists in the served bundle. Each screen is emitted as a
    lazily loaded chunk named after its page module
    (e.g. ``cloud-keys-page-<hash>.js`` for ``cloud-keys-page.tsx``);
    the page identifier is the chunk stem with the content hash
    (``-<8 chars>``) stripped.
    """
    pages: set[str] = set()
    for path in sorted(assets_dir.glob("*.js")):
        stem = path.name[: -len(".js")]
        pages.add(re.sub(r"-[A-Za-z0-9_-]{8}$", "", stem))
    return pages


def parse_route_map(map_text: str) -> dict[tuple[str, str], tuple[str, str, str]]:
    """Parse markdown table rows into {(method, path): (status, page, reason)}."""
    entries: dict[tuple[str, str], tuple[str, str, str]] = {}
    for line in map_text.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        parts = [cell.strip() for cell in line.strip("|").split("|")]
        if len(parts) != 5:
            continue
        method, path, status, page, reason = parts
        method = method.strip("`").upper()
        path = path.strip("`")
        status = status.strip("`").upper()
        page = page.strip("`")
        if method in ("METHOD", ":---") or not path.startswith("/"):
            continue
        entries[(method, path)] = (status, page, reason)
    return entries


def format_route_map(
    routes: set[tuple[str, str]],
    existing: dict[tuple[str, str], tuple[str, str, str]],
) -> str:
    """Render docs/CONSOLE-ROUTE-MAP.md from extracted routes + existing metadata."""
    rows = []
    for method, path in sorted(routes, key=lambda r: (r[1], r[0])):
        if (method, path) in existing:
            status, page, reason = existing[(method, path)]
        else:
            status, page, reason = ("UNMAPPED", "-", "TODO: assign console page, exclusion, or GAP")
        rows.append(f"| `{method}` | `{path}` | `{status}` | `{page}` | {reason} |")
    return MAP_HEADER + "\n".join(rows) + "\n"


def validate_coverage(
    code_routes: set[tuple[str, str]],
    map_entries: dict[tuple[str, str], tuple[str, str, str]],
    console_pages: set[str],
    admin_js: str,
) -> tuple[list[str], dict[str, int], list[str]]:
    """Validate route map against code routes and console assets.

    Returns (errors, counts, gap_descriptions).
    """
    errors: list[str] = []
    map_routes = set(map_entries.keys())

    missing_in_map = sorted(code_routes - map_routes, key=lambda r: (r[1], r[0]))
    extra_in_map = sorted(map_routes - code_routes, key=lambda r: (r[1], r[0]))
    for method, path in missing_in_map:
        errors.append(f"route in code has no map entry: {method} {path}")
    for method, path in extra_in_map:
        errors.append(f"map entry has no matching route in code: {method} {path}")

    counts = {"total": len(code_routes), "covered": 0, "excluded": 0, "gap": 0}
    gaps: list[str] = []

    for (method, path), (status, page, reason) in sorted(
        map_entries.items(), key=lambda kv: (kv[0][1], kv[0][0])
    ):
        if status not in VALID_STATUSES:
            errors.append(f"{method} {path}: invalid status '{status}' (expected {sorted(VALID_STATUSES)})")
            continue
        if not reason.strip():
            errors.append(f"{method} {path}: empty reason / closing packet")

        if status == "EXCLUDED":
            counts["excluded"] += 1
        elif status in ("COVERED", "GAP"):
            if (status == "COVERED" or page != "-") and page not in console_pages:
                errors.append(
                    f"{method} {path}: console page '{page}' does not exist in console bundle"
                )
            if status == "COVERED":
                counts["covered"] += 1
                if path not in admin_js:
                    errors.append(
                        f"{method} {path}: marked COVERED on '{page}', but path not found in admin.js"
                    )
            else:
                counts["gap"] += 1
                if not re.search(r"\d{4}-\d{2}-\d{2}", reason):
                    errors.append(f"{method} {path}: GAP entry must include YYYY-MM-DD date")
                gaps.append(f"{method} {path} ({page}): {reason}")

    return errors, counts, gaps


def self_test() -> None:
    pages = {"operators", "fees"}
    js = 'api("/admin/operators"); api("/admin/policies");'
    base_code = {("GET", "/health"), ("GET", "/admin/operators"), ("GET", "/admin/policies")}
    valid_map = {
        ("GET", "/health"): ("EXCLUDED", "-", "Health check"),
        ("GET", "/admin/operators"): ("COVERED", "operators", "Operators view"),
        ("GET", "/admin/policies"): ("GAP", "fees", "2026-12-31 EC1: missing query params in loadAll()"),
    }

    errs, counts, gaps = validate_coverage(base_code, valid_map, pages, js)
    assert not errs, f"expected valid map to pass, got {errs}"
    assert counts == {"total": 3, "covered": 1, "excluded": 1, "gap": 1}
    assert len(gaps) == 1

    # (a) Scratch route added in code with no map entry -> must fail
    scratch_code = base_code | {("POST", "/admin/scratch-route")}
    errs, _, _ = validate_coverage(scratch_code, valid_map, pages, js)
    assert any("POST /admin/scratch-route" in e for e in errs), "scratch route must be caught"

    # (b) Map entry naming nonexistent console page -> must fail
    bad_page_map = dict(valid_map)
    bad_page_map[("GET", "/admin/operators")] = ("COVERED", "no-such-page", "broken")
    errs, _, _ = validate_coverage(base_code, bad_page_map, pages, js)
    assert any("no-such-page" in e for e in errs), "nonexistent page must be caught"

    # (b2) COVERED route not referenced in admin.js -> must fail
    errs, _, _ = validate_coverage(base_code, valid_map, pages, 'api("/other");')
    assert any("not found in admin.js" in e for e in errs), "missing admin.js call must be caught"

    # (c) Extra route in map that does not exist in code -> must fail
    extra_map = dict(valid_map)
    extra_map[("DELETE", "/admin/ghost")] = ("EXCLUDED", "-", "ghost")
    errs, _, _ = validate_coverage(base_code, extra_map, pages, js)
    assert any("DELETE /admin/ghost" in e for e in errs), "extra map route must be caught"

    # Round-trip format_route_map -> parse_route_map
    rendered = format_route_map(base_code, valid_map)
    parsed = parse_route_map(rendered)
    assert parsed == valid_map, f"round-trip mismatch: {parsed} != {valid_map}"

    print("CONSOLE ROUTE COVERAGE SELF-TEST OK (scratch route, bad page, and map drift all fail)")


def main() -> None:
    args = sys.argv[1:]
    if "--self-test" in args:
        self_test()
        return

    code_routes = extract_worker_routes()
    if "--generate" in args:
        existing = parse_route_map(MAP_PATH.read_text(encoding="utf-8")) if MAP_PATH.exists() else {}
        MAP_PATH.write_text(format_route_map(code_routes, existing), encoding="utf-8")
        print(f"Generated {MAP_PATH.relative_to(ROOT)} with {len(code_routes)} routes.")
        return

    if not MAP_PATH.exists():
        print(f"CONSOLE ROUTE COVERAGE FAILED: missing {MAP_PATH.relative_to(ROOT)}")
        sys.exit(1)

    map_entries = parse_route_map(MAP_PATH.read_text(encoding="utf-8"))
    cloud_dist = ASSETS_DIR / "cloud-dist"
    if (cloud_dist / "index.html").exists():
        console_pages = extract_console_pages((cloud_dist / "index.html").read_text(encoding="utf-8"))
        console_pages |= extract_bundle_page_ids(cloud_dist / "assets")
        admin_js = "\n".join(
            p.read_text(encoding="utf-8") for p in sorted((cloud_dist / "assets").glob("*.js"))
        )
    else:
        console_pages = extract_console_pages((ASSETS_DIR / "admin.html").read_text(encoding="utf-8"))
        admin_js = (ASSETS_DIR / "admin.js").read_text(encoding="utf-8")

    errors, counts, gaps = validate_coverage(code_routes, map_entries, console_pages, admin_js)
    if errors:
        print("CONSOLE ROUTE COVERAGE FAILED:")
        for err in errors:
            print(f"  - {err}")
        sys.exit(1)

    print(
        f"CONSOLE ROUTE COVERAGE OK: {counts['total']} routes "
        f"({counts['covered']} covered, {counts['excluded']} excluded, {counts['gap']} gaps)"
    )
    for g in gaps:
        print(f"  GAP: {g}")


if __name__ == "__main__":
    main()
