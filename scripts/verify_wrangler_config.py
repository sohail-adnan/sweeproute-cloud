#!/usr/bin/env python3
"""Section-aware `tomllib` validator for adapters/cloudflare-worker/wrangler.toml (cloud #5 / C7.E1).

Modes:
- default: structural template check (required top-level fields, active D1 binding DB, non-empty
  cron trigger, no INIT_CODE_HASH var (single-sourced from shared core, C12.R1), all 4 RPC vars declared).
- --deploy-profile: strict pre-deploy gate invoked by scripts/deploy_worker.sh before wrangler deploy.
  Rejects placeholder/invalid D1 UUID, malformed or all-zero factories, missing/invalid/obfuscated-host
  HTTPS RPC and relayer URLs, secrets committed in [vars], and missing secret attestation: the NAMES
  (never values) of Worker secrets present, supplied via SWEEPROUTE_ATTESTED_SECRETS (deploy_worker.sh
  fills it from `wrangler secret list`). API_AUTH_TOKEN and RELAYER_AUTH_TOKEN must be attested; an
  active factory's RPC URL may come from [vars] or from an attested secret of the same name.
- --self-test: proves --deploy-profile catches bad UUID, bad address, http/obfuscated-host RPC and
  relayer URLs, wrong hash, empty crons, placeholder template, and missing secret attestation,
  while accepting a valid populated deploy config with attested secrets.
"""
import datetime
import os
import ipaddress
import pathlib
import re
import sys
import tomllib
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
WRANGLER_PATH = ROOT / "adapters/cloudflare-worker/wrangler.toml"
CORE_LIB_PATH = ROOT / "crates/core/src/lib.rs"

ZERO_UUID = "00000000-0000-0000-0000-000000000000"
ZERO_ADDR = "0x0000000000000000000000000000000000000000"
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
HEX32_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
FACTORY_RPC_PAIRS = (
    ("BASE_FACTORY", "BASE_RPC_URL"),
    ("BASE_SEPOLIA_FACTORY", "BASE_SEPOLIA_RPC_URL"),
    ("BSC_FACTORY", "BSC_RPC_URL"),
    ("BSC_TESTNET_FACTORY", "BSC_TESTNET_RPC_URL"),
)


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def load_verified_init_hash() -> str:
    """Hash pin is single-sourced from shared core (C12.R1): cloud carries
    no literal except the golden assertion in crates/core/src/evm.rs.
    Verify the facade re-export exists and return that assertion's value
    only so self-test mutations can prove a mirrored var is rejected."""
    lib = CORE_LIB_PATH.read_text()
    if "pub use sweeproute_shared_core::constants::VERIFIED_INIT_CODE_HASH" not in lib:
        raise RuntimeError("crates/core/src/lib.rs missing shared-core VERIFIED_INIT_CODE_HASH re-export")
    evm = (ROOT / "crates/core/src/evm.rs").read_text()
    m = re.search(r'VERIFIED_INIT_CODE_HASH,\s*"(0x[0-9a-fA-F]{64})"', evm)
    if not m:
        raise RuntimeError("golden hash assertion missing in crates/core/src/evm.rs")
    return m.group(1).lower()


BLOCKED_TLDS = {
    "localhost", "local", "localdomain", "internal", "intranet", "corp",
    "home", "lan", "private", "arpa", "onion", "invalid", "test",
    "example", "alt",
}
LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")


def _numeric_ish_label(label: str) -> bool:
    if label.startswith(("0x", "0X")):
        return len(label) > 2 and all(c in "0123456789abcdefABCDEF" for c in label[2:])
    return label.isdigit()


def is_valid_https_url(val: str) -> bool:
    """Public HTTPS URL only; obfuscated/internal hosts rejected outright.

    Mirrors crates/core/src/webhook_url.rs (shared SSRF policy): trailing-dot
    hosts, userinfo, percent/non-ASCII hosts, single-label and reserved-TLD
    names, and shorthand/hex/octal/single-integer IPv4 forms are refused, as
    are non-global IPs and IPv4-embedding IPv6 forms.
    """
    if not isinstance(val, str) or val != val.strip() or any(c.isspace() for c in val):
        return False
    try:
        u = urllib.parse.urlparse(val)
        _ = u.port  # raises ValueError on a malformed/out-of-range port
    except ValueError:
        return False
    host = u.hostname
    if u.scheme != "https" or not host or u.username or u.password:
        return False
    if "%" in host or not host.isascii() or host.endswith("."):
        return False
    host = host.lower()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split(".")
        if len(labels) < 2 or not all(LABEL_RE.match(x) for x in labels):
            return False
        if labels[-1] in BLOCKED_TLDS or host.endswith(".home.arpa"):
            return False
        # Any all-numeric-ish label set is an obfuscated IPv4 (127.1,
        # 0177.0.0.1, 0x7f.0.0.1, 2130706433): a canonical dotted quad
        # would have parsed as an IP above.
        if all(_numeric_ish_label(x) for x in labels):
            return False
        return True
    if isinstance(ip, ipaddress.IPv6Address) and (
        ip.ipv4_mapped is not None or ip.sixtofour is not None or ip.teredo is not None
    ):
        return False
    return ip.is_global


CRON_FIELD_BOUNDS = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))


def is_valid_cron(expr: str) -> bool:
    fields = expr.split()
    if len(fields) != 5:
        return False
    for field, (lo, hi) in zip(fields, CRON_FIELD_BOUNDS):
        for part in field.split(","):
            base, slash, step = part.partition("/")
            if slash and (not step.isdigit() or int(step) == 0):
                return False
            if base == "*":
                continue
            lo_s, dash, hi_s = base.partition("-")
            if not lo_s.isdigit() or not (lo <= int(lo_s) <= hi):
                return False
            if dash and (not hi_s.isdigit() or not (int(lo_s) <= int(hi_s) <= hi)):
                return False
    return True


def check_config(text: str, deploy_profile: bool, verified_hash: str,
                 attested_secrets: frozenset = frozenset()) -> list[str]:
    errors: list[str] = []
    try:
        cfg = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return [f"invalid TOML: {exc}"]

    # [env.*] tables would override the validated top level at deploy time
    # (wrangler deploy --env ...); this validator only proves the top level,
    # so env overrides are refused outright rather than silently unvalidated.
    if "env" in cfg:
        errors.append("[env.*] overrides are not allowed (unvalidated deploy surface)")

    # Required top-level Wrangler fields
    for field in ("name", "main", "compatibility_date"):
        val = cfg.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"missing required top-level field: {field}")
    name = cfg.get("name")
    if isinstance(name, str) and not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        errors.append(f"invalid worker name: {name!r}")
    compat = cfg.get("compatibility_date")
    if isinstance(compat, str) and compat.strip():
        try:
            parsed_date = datetime.date.fromisoformat(compat.strip())
            if parsed_date > datetime.date.today():
                errors.append(f"compatibility_date is in the future: {compat!r}")
        except ValueError:
            errors.append(f"invalid compatibility_date (want YYYY-MM-DD): {compat!r}")
    build = cfg.get("build")
    if not isinstance(build, dict) or not str(build.get("command", "")).strip():
        errors.append("missing [build].command")

    # Gateway custom domain is pinned exactly (provisioned 2026-12-26):
    # a route typo must fail here, not silently at deploy.
    if cfg.get("routes") != [
        {"pattern": "sweeproute-testnet.blackbyte.net", "custom_domain": True}
    ]:
        errors.append(
            "routes must be exactly the pinned gateway custom domain "
            "sweeproute-testnet.blackbyte.net"
        )
    if cfg.get("workers_dev") is not True:
        errors.append("workers_dev must stay true (deploy health-smoke target)")

    # Active D1 binding DB
    dbs = cfg.get("d1_databases")
    db_entry = None
    if not isinstance(dbs, list) or not dbs:
        errors.append("missing active [[d1_databases]] binding")
    else:
        db_entries = [d for d in dbs if isinstance(d, dict) and d.get("binding") == "DB"]
        if len(db_entries) > 1:
            errors.append("duplicate [[d1_databases]] entries with binding = \"DB\"")
        db_entry = db_entries[0] if db_entries else None
        if db_entry is None:
            errors.append('missing [[d1_databases]] entry with binding = "DB"')
        else:
            if not isinstance(db_entry.get("database_name"), str) or not db_entry["database_name"].strip():
                errors.append("d1_databases[DB] missing database_name")
            if not isinstance(db_entry.get("migrations_dir"), str) or not db_entry["migrations_dir"].strip():
                errors.append("d1_databases[DB] missing migrations_dir")
            raw_id = db_entry.get("database_id", "")
            db_id = raw_id.strip() if isinstance(raw_id, str) else ""
            if not UUID_RE.match(db_id):
                errors.append(f"d1_databases[DB] invalid UUID format: {db_id!r}")
            elif deploy_profile and db_id == ZERO_UUID:
                errors.append("deploy-profile: placeholder D1 database_id (00000000-...)")

    # Active non-empty cron schedule
    triggers = cfg.get("triggers")
    crons = triggers.get("crons") if isinstance(triggers, dict) else None
    if not isinstance(crons, list) or not crons or not all(isinstance(c, str) and c.strip() for c in crons):
        errors.append("missing or empty [triggers].crons schedule")
    elif not all(is_valid_cron(c) for c in crons):
        errors.append(f"invalid cron expression in [triggers].crons: {crons!r}")

    # Section-aware [vars] checks
    v = cfg.get("vars")
    if not isinstance(v, dict):
        errors.append("missing [vars] section")
        return errors

    for key, val in v.items():
        if not isinstance(val, str):
            errors.append(f"[vars] {key} must be a string, got {type(val).__name__}")
    origin = v.get("ALLOWED_ORIGIN", "")
    if isinstance(origin, str) and origin.strip():
        for entry in origin.split(","):
            entry = entry.strip()
            if entry == "*" or not (
                entry.startswith(("https://", "http://")) and "." in entry
            ):
                errors.append(f"invalid ALLOWED_ORIGIN entry: {entry!r}")
    usdt = v.get("BSC_TESTNET_USDT", "")
    if isinstance(usdt, str) and usdt.strip() and (
        not ADDR_RE.match(usdt.strip()) or usdt.strip().lower() == ZERO_ADDR
    ):
        errors.append(f"invalid BSC_TESTNET_USDT address: {usdt!r}")
    for key, val in v.items():
        if isinstance(val, str) and val.strip() and key.endswith(("_TOKEN", "_SECRET", "_KEY")):
            errors.append(f"[vars] {key} looks like a secret; use `wrangler secret put {key}`, never wrangler.toml")
    relayer = v.get("RELAYER_URL", "")
    relayer = relayer.strip() if isinstance(relayer, str) else ""
    if relayer and not is_valid_https_url(relayer):
        errors.append("RELAYER_URL must be a valid public https:// URL without credentials or obfuscated/internal host")
    elif deploy_profile and not relayer:
        errors.append("deploy-profile: RELAYER_URL is empty (sweeps could never be submitted)")
    if deploy_profile:
        for secret_name in ("API_AUTH_TOKEN", "RELAYER_AUTH_TOKEN"):
            if secret_name not in attested_secrets:
                errors.append(
                    f"deploy-profile: secret {secret_name} not attested "
                    "(set it via `wrangler secret put` and attest names via SWEEPROUTE_ATTESTED_SECRETS)"
                )
    if "INIT_CODE_HASH" in v:
        errors.append(
            "INIT_CODE_HASH must not be set in [vars]: the pin is single-sourced "
            "from shared sweeproute-core (C12.R1), a mirrored literal is a second source"
        )

    active_factories = 0
    for fac_key, rpc_key in FACTORY_RPC_PAIRS:
        if fac_key not in v:
            errors.append(f"undeclared factory variable in [vars]: {fac_key}")
            continue
        if rpc_key not in v:
            errors.append(f"undeclared RPC variable in [vars]: {rpc_key}")
            continue
        fac_val = v[fac_key].strip() if isinstance(v[fac_key], str) else ""
        rpc_val = v[rpc_key].strip() if isinstance(v[rpc_key], str) else ""
        # Every factory must be EITHER explicitly disabled (ZERO_ADDR) OR a valid 20-byte hex address
        if not ADDR_RE.match(fac_val):
            errors.append(f"invalid factory address format for {fac_key}: {fac_val!r}")
            continue
        if fac_val.lower() != ZERO_ADDR:
            active_factories += 1
            # A non-empty RPC must be valid HTTPS in every profile; emptiness
            # is only tolerated in the committed template, never at deploy.
            if rpc_val and not is_valid_https_url(rpc_val):
                errors.append(f"{rpc_key} must be a valid https:// URL without credentials")
            elif deploy_profile and not rpc_val and rpc_key not in attested_secrets:
                errors.append(
                    f"deploy-profile: {fac_key} active but {rpc_key} is empty and not an attested secret"
                )
            if deploy_profile and fac_key == "BSC_TESTNET_FACTORY" and not str(
                v.get("BSC_TESTNET_USDT", "")
            ).strip():
                errors.append(
                    "deploy-profile: BSC_TESTNET_FACTORY active but BSC_TESTNET_USDT is empty"
                )
        elif rpc_val and not is_valid_https_url(rpc_val):
            errors.append(f"invalid RPC URL format for {rpc_key}: {rpc_val!r}")

    if deploy_profile and active_factories == 0:
        errors.append("deploy-profile: all factory addresses are disabled/zero")

    return errors


def self_test(verified_hash: str) -> None:
    repo_cfg = WRANGLER_PATH.read_text()
    tmpl_errs = check_config(repo_cfg, deploy_profile=False, verified_hash=verified_hash)
    require(not tmpl_errs, f"structural check failed on repo wrangler.toml: {tmpl_errs}")

    # Mutation cases below run against a synthetic placeholder template
    # derived from the committed file, so they keep proving the gate
    # rejects placeholders even after real (non-secret) deploy values are
    # committed to wrangler.toml. Every normalization must actually match,
    # or a renamed/removed var would silently weaken the self-test.
    def set_var(text: str, key: str, value: str) -> str:
        mutated, count = re.subn(
            rf'^{key} = ".*"$', f'{key} = "{value}"', text, count=1, flags=re.MULTILINE
        )
        require(count == 1, f"self-test normalization missed {key} in wrangler.toml")
        return mutated

    tmpl = repo_cfg
    for key, value in (
        ("ALLOWED_ORIGIN", ""),
        ("BASE_FACTORY", ZERO_ADDR),
        ("BASE_SEPOLIA_FACTORY", ZERO_ADDR),
        ("BSC_FACTORY", ZERO_ADDR),
        ("BSC_TESTNET_FACTORY", ZERO_ADDR),
        ("BSC_TESTNET_USDT", ""),
        ("RELAYER_URL", ""),
        ("BASE_RPC_URL", ""),
        ("BASE_SEPOLIA_RPC_URL", ""),
        ("BSC_RPC_URL", ""),
        ("BSC_TESTNET_RPC_URL", ""),
        ("database_id", ZERO_UUID),
    ):
        tmpl = set_var(tmpl, key, value)

    dp_errs = "\n".join(check_config(tmpl, deploy_profile=True, verified_hash=verified_hash))
    require("placeholder D1 database_id" in dp_errs, f"missed placeholder D1 id: {dp_errs}")
    require("all factory addresses are disabled/zero" in dp_errs, f"missed zero factories: {dp_errs}")

    bad_uuid = tmpl.replace(ZERO_UUID, "not-a-uuid")
    require(
        "invalid UUID format" in "\n".join(check_config(bad_uuid, False, verified_hash)),
        "missed invalid UUID",
    )
    bad_addr = tmpl.replace(f'BASE_FACTORY = "{ZERO_ADDR}"', 'BASE_FACTORY = "0x1234"')
    require(
        "invalid factory address format" in "\n".join(check_config(bad_addr, False, verified_hash)),
        "missed invalid factory address",
    )
    bad_hash = tmpl.replace('RELAYER_URL = ""', f'INIT_CODE_HASH = "{verified_hash}"\nRELAYER_URL = ""')
    require(
        "single-sourced" in "\n".join(check_config(bad_hash, False, verified_hash)),
        "missed mirrored INIT_CODE_HASH var",
    )
    bad_cron = tmpl.replace('crons = ["*/5 * * * *"]', "crons = []")
    require(
        "empty [triggers].crons" in "\n".join(check_config(bad_cron, False, verified_hash)),
        "missed empty crons",
    )
    bad_rpc = (
        tmpl.replace(ZERO_UUID, "11111111-2222-3333-4444-555555555555")
        .replace(f'BASE_SEPOLIA_FACTORY = "{ZERO_ADDR}"', 'BASE_SEPOLIA_FACTORY = "0x1111111111111111111111111111111111111111"')
        .replace('BASE_SEPOLIA_RPC_URL = ""', 'BASE_SEPOLIA_RPC_URL = "http://insecure.rpc"')
    )
    require(
        "must be a valid https:// URL" in "\n".join(check_config(bad_rpc, True, verified_hash)),
        "missed non-https RPC URL",
    )
    for label, mutated, needle in [
        ("bad cron", tmpl.replace('"*/5 * * * *"', '"not a cron"'), "invalid cron"),
        ("env override", tmpl + '\n[env.production.vars]\nBASE_FACTORY = "x"\n', "[env.*]"),
        (
            "duplicate DB",
            tmpl + '\n[[d1_databases]]\nbinding = "DB"\ndatabase_name = "x"\n'
            f'database_id = "{ZERO_UUID}"\nmigrations_dir = "migrations"\n',
            "duplicate",
        ),
        (
            "private RPC",
            tmpl.replace('BASE_RPC_URL = ""', 'BASE_RPC_URL = "https://127.0.0.1:8545"'),
            "invalid RPC URL",
        ),
        (
            "wildcard origin",
            tmpl.replace('ALLOWED_ORIGIN = ""', 'ALLOWED_ORIGIN = "*"'),
            "ALLOWED_ORIGIN",
        ),
        (
            "future compat date",
            tmpl.replace('compatibility_date = "2026-01-01"', 'compatibility_date = "2999-01-01"'),
            "compatibility_date",
        ),
    ]:
        errs = "\n".join(check_config(mutated, False, verified_hash))
        require(needle in errs, f"missed {label}: {errs}")
    good = (
        bad_rpc.replace("http://insecure.rpc", "https://sepolia.base.org")
        .replace('RELAYER_URL = ""', 'RELAYER_URL = "https://relayer.example.org/submit"')
    )
    attested = frozenset({"API_AUTH_TOKEN", "RELAYER_AUTH_TOKEN"})
    good_errs = check_config(good, deploy_profile=True, verified_hash=verified_hash,
                             attested_secrets=attested)
    require(not good_errs, f"valid populated config rejected unexpectedly: {good_errs}")
    # Secret attestation is mandatory at deploy: names only, never values.
    no_attest = "\n".join(check_config(good, True, verified_hash))
    require("API_AUTH_TOKEN not attested" in no_attest, f"missed missing API attestation: {no_attest}")
    require("RELAYER_AUTH_TOKEN not attested" in no_attest, f"missed missing relayer attestation: {no_attest}")
    # RPC supplied as attested secret instead of a [vars] URL is accepted.
    rpc_secret = good.replace('BASE_SEPOLIA_RPC_URL = "https://sepolia.base.org"', 'BASE_SEPOLIA_RPC_URL = ""')
    rpc_secret_errs = check_config(rpc_secret, True, verified_hash,
                                   attested_secrets=attested | {"BASE_SEPOLIA_RPC_URL"})
    require(not rpc_secret_errs, f"attested-secret RPC rejected: {rpc_secret_errs}")
    # Obfuscated / internal hosts and placeholder relayer fail closed.
    for label, mutated, needle in [
        ("octal RPC host", good.replace("sepolia.base.org", "0177.0.0.1"), "must be a valid https:// URL"),
        ("hex RPC host", good.replace("sepolia.base.org", "0x7f.0.0.1"), "must be a valid https:// URL"),
        ("shorthand RPC host", good.replace("sepolia.base.org", "127.1"), "must be a valid https:// URL"),
        ("integer RPC host", good.replace("sepolia.base.org", "2130706433"), "must be a valid https:// URL"),
        ("trailing-dot RPC host", good.replace("sepolia.base.org", "sepolia.base.org."), "must be a valid https:// URL"),
        ("internal RPC host", good.replace("sepolia.base.org", "metadata.google.internal"), "must be a valid https:// URL"),
        ("mapped-v6 RPC host", good.replace("https://sepolia.base.org", "https://[::ffff:127.0.0.1]"), "must be a valid https:// URL"),
        ("empty relayer", good.replace('RELAYER_URL = "https://relayer.example.org/submit"', 'RELAYER_URL = ""'), "RELAYER_URL is empty"),
        ("obfuscated relayer", good.replace("relayer.example.org", "0177.0.0.1"), "RELAYER_URL must be"),
        ("http relayer", good.replace("https://relayer.example.org", "http://relayer.example.org"), "RELAYER_URL must be"),
        ("secret in vars", good.replace('RELAYER_URL =', 'API_AUTH_TOKEN = "x"\nRELAYER_URL ='), "looks like a secret"),
    ]:
        errs = "\n".join(check_config(mutated, True, verified_hash, attested_secrets=attested))
        require(needle in errs, f"missed {label}: {errs}")
    print("[PASS] verify_wrangler_config.py --self-test (tomllib section-aware; UUID/addr/hash/cron/https RPC/deploy-profile all verified)")


def main() -> None:
    verified_hash = load_verified_init_hash()
    if "--self-test" in sys.argv:
        self_test(verified_hash)
        return
    deploy_profile = "--deploy-profile" in sys.argv
    attested = frozenset(
        name.strip()
        for name in os.environ.get("SWEEPROUTE_ATTESTED_SECRETS", "").split(",")
        if name.strip()
    )
    errs = check_config(WRANGLER_PATH.read_text(), deploy_profile=deploy_profile,
                        verified_hash=verified_hash, attested_secrets=attested)
    if errs:
        print("WRANGLER CONFIG CHECK FAILED:")
        for e in errs:
            print(" -", e)
        sys.exit(1)
    mode = "deploy-profile" if deploy_profile else "template-structure"
    print(f"[PASS] verify_wrangler_config.py ({mode})")


if __name__ == "__main__":
    main()
