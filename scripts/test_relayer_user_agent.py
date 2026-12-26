#!/usr/bin/env python3
"""C22.E4 probe: relayer code is in-repo with a permanent User-Agent."""
import pathlib, sys
root = pathlib.Path(__file__).resolve().parent.parent
code = (root / "relayer" / "relayer.py").read_text(encoding="utf-8")
checks = [
    ('USER_AGENT = "sweeproute-relayer/1.0"' in code, "permanent relayer UA constant"),
    ('"User-Agent":USER_AGENT' in code, "RPC calls send the UA constant"),
    ("Python-urllib" not in code, "no runtime-default UA reliance"),
]
failed = [name for ok, name in checks if not ok]
for name in failed:
    print(f"FAIL: {name}", file=sys.stderr)
if failed:
    raise SystemExit(1)
print("OK: relayer in-repo with permanent User-Agent (C22.E4)")
