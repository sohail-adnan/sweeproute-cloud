#!/usr/bin/env python3
"""Shadow bundle measurement harness, smallest slice (CONTRACTS.md C27).

Measures only what exists in the shadow tree today: lock package count,
source file and line counts under src/, and the release binary size proxy.
There is worker bundle not measured yet yet, so the Worker bundle fields stay null
with status "unknown" and an explicit reason; no bundle size is invented.
"""

import argparse
import json
import pathlib
import sys

SCHEMA_VERSION = 1
RELEASE_BINARY_REL = pathlib.Path("target/release/sweeproute-cloud-shadow")
WORKER_BUNDLE_STATUS = "unknown"
WORKER_BUNDLE_REASON = "worker bundle not measured yet"


def parse_lock_package_count(lock_text):
    """Count [[package]] sections in Cargo.lock text."""
    return sum(1 for line in lock_text.splitlines() if line.strip() == "[[package]]")


def measure_shadow_root(root):
    """Measure a shadow root directory and return a deterministic report dict."""
    root = pathlib.Path(root)
    lock_path = root / "Cargo.lock"
    lock_text = lock_path.read_text(encoding="utf-8") if lock_path.is_file() else ""

    src_dir = root / "src"
    source_files = 0
    source_lines = 0
    if src_dir.is_dir():
        for path in sorted(src_dir.rglob("*")):
            if path.is_file():
                source_files += 1
                source_lines += len(
                    path.read_text(encoding="utf-8", errors="replace").splitlines()
                )

    release_binary = root / RELEASE_BINARY_REL
    release_binary_bytes = (
        release_binary.stat().st_size if release_binary.is_file() else None
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "lock_package_count": parse_lock_package_count(lock_text),
        "source_files": source_files,
        "source_lines": source_lines,
        "release_binary_bytes": release_binary_bytes,
        "worker_bundle_bytes": None,
        "worker_bundle_status": WORKER_BUNDLE_STATUS,
        "worker_bundle_reason": WORKER_BUNDLE_REASON,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Measure the shadow control-plane tree (no Worker bundle yet)."
    )
    parser.add_argument("--root", default="shadow", help="shadow root directory")
    parser.add_argument("--output", help="optional path to also write JSON report")
    args = parser.parse_args(argv)

    report = measure_shadow_root(args.root)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        output_path = pathlib.Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
