#!/usr/bin/env python3
"""C8.E3 deployed auth-separation proof (status codes only).

Runs only inside the environment-gated c8c9-proof workflow, where
API_AUTH_TOKEN / ADMIN_AUTH_TOKEN come from the cloudflare-testnet
vault. Token values are never printed; response bodies are never
printed. Asserts against the deployed testnet Worker:
- vault tokens are present, non-empty and different from each other
- no token            -> GET /admin/policies = 401, GET /chains = 401
- API token           -> GET /admin/policies = 401 (never admin, C8)
- API token           -> GET /chains = 200 (API role works)
- admin token         -> GET /chains = 401 (roles not merged)
- admin token         -> GET /admin/policies?chainId=84532&operatorCollector=<test> = 200
  (admin role works; bare /admin/policies is 400 after auth because
  chainId and operatorCollector query parameters are required,
  proof run 52009620198)
- GET /health         -> 200
"""
import os
import sys
import urllib.error
import urllib.request

BASE = os.environ.get(
    "SWEEPROUTE_WORKER_URL",
    "https://sweeproute-cloud-worker.sohail-adnan-c17.workers.dev",
).rstrip("/")


def status(path: str, token: str | None) -> int:
    req = urllib.request.Request(BASE + path, method="GET")
    # Cloudflare edge returns 403 to the default Python-urllib agent
    # (proof run 52002169871: all cases 403); identify honestly.
    req.add_header("User-Agent", "Mozilla/5.0 (compatible; SweepRouteProof/1.0)")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp.read()
            return resp.status
    except urllib.error.HTTPError as exc:
        exc.read()
        return exc.code


def main() -> int:
    api_token = os.environ.get("API_AUTH_TOKEN", "")
    admin_token = os.environ.get("ADMIN_AUTH_TOKEN", "")
    if not api_token or not admin_token:
        print("FAIL: vault token missing (names only, values never shown)")
        return 1
    if api_token == admin_token:
        print("FAIL: API and admin vault tokens are identical (C8)")
        return 1
    print("OK: vault tokens present and distinct (values never shown)")
    # GET /admin/policies requires chainId + operatorCollector; a bare
    # path returns 400 after successful admin auth (run 52009620198).
    admin_policies = (
        "/admin/policies?chainId=84532"
        "&operatorCollector=0x000000000000000000000000000000000000dEaD"
    )
    cases = [
        ("health no token", "/health", None, 200),
        ("admin/policies no token", admin_policies, None, 401),
        ("chains no token", "/chains", None, 401),
        ("admin/policies with API token", admin_policies, api_token, 401),
        ("chains with API token", "/chains", api_token, 200),
        ("chains with admin token", "/chains", admin_token, 401),
        ("admin/policies with admin token", admin_policies, admin_token, 200),
    ]
    failed = 0
    for label, path, token, want in cases:
        got = status(path, token)
        ok = got == want
        print(f"{'OK' if ok else 'FAIL'}: {label} -> {got} (want {want})")
        failed += 0 if ok else 1
    if failed:
        print(f"FAIL: {failed} C8.E3 status case(s) mismatched")
        return 1
    print("OK: C8.E3 deployed auth separation proven (status codes only)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
