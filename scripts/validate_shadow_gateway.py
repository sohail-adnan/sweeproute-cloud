#!/usr/bin/env python3
"""Validate shadow gateway config-as-code against gateway.rs (C27).

Dry-run only: reads files, changes nothing, calls no network.
Fails on route/rate/scope drift, merchant routes in OpenAPI, live
hostname in shadow config, missing admin panels, or secret-like values.
"""
import json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GW = ROOT / "shadow" / "gateway"
errors = []

def check(cond, msg):
    if not cond:
        errors.append(msg)

src = (ROOT / "shadow/src/gateway.rs").read_text()
scope_map = {"ConfigRead": "config-read", "HeartbeatWrite": "heartbeat-write", "CatchupWrite": "catchup-write"}
caller_map = {"OperatorContainer": "operator-container", "Admin": "admin", "Public": "public"}
rust_rules = []
for m in re.finditer(r'GatewayRule \{\s+method: "(\w+)",\s+path: "([^"]+)",\s+caller: Caller::(\w+),\s+scope: (?:Some\(Scope::(\w+)\)|None),\s+rate_limit_per_minute: (\d+),\s+max_body_bytes: ([\d_]+),', src):
    method, path, caller, scope, rate, body = m.groups()
    rust_rules.append({"method": method, "path": path, "caller": caller_map[caller],
                       "scope": scope_map.get(scope), "rateLimitPerMinute": int(rate),
                       "maxBodyBytes": int(body.replace("_", ""))})
check(len(rust_rules) >= 10, "gateway.rs rules not parsed")

doc = json.loads((GW / "gateway.json").read_text())
check(doc["routes"] == rust_rules, "gateway.json routes drift from gateway.rs")
check(doc["dryRunOnly"] is True and doc["merchantsNeverDirect"] is True, "dry-run/merchant flags missing")
check(doc["status"] == "shadow-not-deployed", "status must stay shadow-not-deployed")
for name in ["waf-managed-rules", "bot-management", "rate-limit-per-key", "rate-limit-per-ip",
             "request-body-size-limit", "schema-validation", "audit-log-every-admin-write", "tls-only"]:
    check(name in doc["edgeProtections"], f"edge protection missing: {name}")
check(all(r["status"] == 410 for r in doc["merchantTombstones"]), "merchant tombstones must be 410")
check(not any(r["caller"] == "merchant" for r in doc["routes"]), "merchant caller route present")

openapi = (GW / "openapi.yaml").read_text()
api_paths = set(re.findall(r"^  (/[^\s:]*):$", openapi, re.M))
want_paths = {r["path"] for r in rust_rules if not r["path"].endswith((".css", ".js"))}
check(api_paths == want_paths, f"openapi paths {sorted(api_paths)} != gateway paths {sorted(want_paths)}")
for tomb in doc["merchantTombstones"]:
    check(tomb["path"] not in api_paths, f"merchant path in openapi: {tomb['path']}")
for scope in scope_map.values():
    check(scope in openapi, f"scope missing in openapi: {scope}")

rulesets = json.loads((GW / "cloudflare-rulesets.json").read_text())
phases = {p["phase"] for p in rulesets["phases"]}
check({"http_ratelimit", "http_request_firewall_custom", "http_request_firewall_managed"} <= phases,
      "ruleset phases missing")
check(rulesets["host"] == "__SHADOW_HOST__" and rulesets["zoneId"] == "__ZONE_ID__",
      "rulesets must keep placeholders until approved provisioning")

wrangler = (GW / "wrangler.shadow.toml.example").read_text()
check("sweeproute-cloud-shadow" in wrangler, "shadow worker name missing")
w_active = "\n".join(l for l in wrangler.splitlines() if not l.strip().startswith("#"))
check("routes" not in w_active and "custom_domain" not in w_active, "shadow wrangler must have no route/custom domain")
check("[triggers]" not in w_active and "crons" not in w_active, "shadow wrangler must have no cron")

admin = "\n".join((ROOT / f"shadow/src/admin.{ext}").read_text() for ext in ("html", "css", "js"))
for needle in ["Sweep fee", "Licence", "Revocation: immediate or grace", "grace",
               "Existing paid deposits settle in every licence state",
               "No token is stored in this page", "prefers-color-scheme: dark",
               'content="light dark"', "@media (max-width:760px)",
               "merchant", "operator container", "API Gateway", "Log out",
               "Testnet", "split-rail", "bottom-nav", "menu-sheet"]:
    check(needle in admin, f"admin assets missing: {needle}")
check("localStorage" not in admin and "sessionStorage" not in admin, "admin assets must not store tokens")

blob = "\n".join((GW / f).read_text() for f in
                 ["gateway.json", "openapi.yaml", "cloudflare-rulesets.json", "wrangler.shadow.toml.example"])
# Live hostname may appear once in gateway.json as must-not-use, nowhere else.
check(blob.count("sweeproute-testnet.blackbyte.net") == 2 and "__SHADOW_HOST__" in blob, "live hostname leaked into shadow config")  # gateway.json must-not-use + wrangler comment only
check(not re.search(r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|Bearer [A-Za-z0-9._-]{16,})", blob + admin),
      "secret-like value in gateway config/admin")

if errors:
    print("FAIL shadow gateway validation:")
    for e in errors:
        print(" -", e)
    sys.exit(1)
print(f"OK shadow gateway: {len(rust_rules)} routes match gateway.rs, "
      f"{len(api_paths)} openapi paths, {len(doc['merchantTombstones'])} merchant 410s, dry-run only")
