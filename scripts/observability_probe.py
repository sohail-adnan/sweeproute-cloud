#!/usr/bin/env python3
"""C18 static probe: D1 export guards + observability doc exist.

No Cloudflare call is made here (free/local); the live export+scratch
restore drill is an operator step in docs/OBSERVABILITY.md and stays
unproven until run against the testnet D1 with vault credentials.
"""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def need(path, *tokens):
    text = (ROOT / path).read_text()
    for tok in tokens:
        assert tok in text, f"{path} missing {tok!r}"


def main():
    subprocess.run(["bash", "-n", str(ROOT / "scripts/d1_export.sh")], check=True)
    need("scripts/d1_export.sh", "wrangler d1 export", "--remote", "chmod 600",
         "sha256sum", "umask 077", '"event":"d1_export"', "treat it as a secret")
    export = (ROOT / "scripts/d1_export.sh").read_text()
    for banned in ("CLOUDFLARE_API_TOKEN=", "--api-token", "echo $"):
        assert banned not in export, f"d1_export.sh leaks via {banned!r}"
    need("docs/OBSERVABILITY.md", "/health", "26 hours", "Time Travel",
         "scratch", "never secret", "submission_unknown")
    print("[PASS] ci_d1_backup_observability_probe")


if __name__ == "__main__":
    sys.exit(main())
