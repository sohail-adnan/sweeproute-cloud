#!/usr/bin/env python3
"""Free health alert check for SweepRoute testnet (MVP1 alerts).

Checks the public health endpoints (cloud Worker, relayer) with two
attempts each. Prints one JSON summary line with target NAMES only —
never URLs or response bodies (C16.E3). Exit 1 if any target is down.

Run by .github/workflows/health-alert.yml on a schedule; the workflow
turns a failure into a GitHub issue (alert) and closes it on recovery,
and fails the job so GitHub's own failure email fires. No paid service,
no secrets: endpoints are public and unauthenticated.

The node health endpoint is tailnet-only, so a GitHub runner cannot
reach it; set HEALTH_ALERT_NODE_URL only on a tailnet host to include it.

HEALTH_ALERT_SIMULATE_FAIL=1 forces a labelled simulated failure so the
alert path can be test-fired without breaking production.
"""
import json
import os
import sys
import time
import urllib.request

TARGETS = [
    ("cloud", os.environ.get(
        "HEALTH_ALERT_CLOUD_URL",
        "https://sweeproute-cloud-worker.sohail-adnan-c17.workers.dev/health")),
    ("relayer", os.environ.get(
        "HEALTH_ALERT_RELAYER_URL",
        "https://relayer-testnet.blackbyte.net/healthz")),
]
if os.environ.get("HEALTH_ALERT_NODE_URL"):
    TARGETS.append(("node", os.environ["HEALTH_ALERT_NODE_URL"]))


def check(url):
    for attempt in range(2):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "sweeproute-health-alert/1.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        if attempt == 0:
            time.sleep(5)
    return False


def main():
    simulate = os.environ.get("HEALTH_ALERT_SIMULATE_FAIL") == "1"
    results = {}
    for name, url in TARGETS:
        results[name] = False if simulate else check(url)
    down = [n for n, ok in results.items() if not ok]
    print(json.dumps({
        "event": "health_alert_check",
        "result": "down" if down else "ok",
        "targets": results,
        "down": down,
        "simulated": simulate,
    }, sort_keys=True))
    return 1 if down else 0


if __name__ == "__main__":
    sys.exit(main())
