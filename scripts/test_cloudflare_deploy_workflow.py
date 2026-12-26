#!/usr/bin/env python3
"""Static gate for the Cloudflare deploy workflow (CONTRACTS.md C16).

Proves the deploy-lane invariants that a YAML edit could silently break:
every action SHA-pinned (deploy + CI workflows), dispatch-only from main
with typed confirmations, a separate confirmation for applying D1
migrations, a dry-run that stops before deploy, environment-protection
verification before secret release with no fallback, exactly the two
vault secret names, no duplicate pull-request secret scan, and a
/health smoke check that logs pass/fail only, never the body.

Run by CI probe `ci_cloudflare_deploy_gate_probe`, together with
`verify_environment_protection.py --self-test`.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEPLOY = ROOT / ".github/workflows/cloudflare-deploy.yml"
CI = ROOT / ".github/workflows/ci.yml"

failures = []


def check(condition, label):
    if condition:
        print(f"  ok   {label}")
    else:
        print(f"  FAIL {label}")
        failures.append(label)


def main():
    # Comment lines explain the rules and may name the forbidden shapes;
    # invariants apply to the executable YAML only.
    def code(path):
        return "\n".join(
            line
            for line in path.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        )

    deploy = code(DEPLOY)
    ci = code(CI)

    for name, text in (("cloudflare-deploy.yml", deploy), ("ci.yml", ci)):
        uses = re.findall(r"^\s*uses:\s*(\S+)", text, flags=re.MULTILINE)
        check(bool(uses), f"{name} declares actions")
        for action in uses:
            check(
                re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", action) is not None,
                f"{name} action SHA-pinned: {action}",
            )
    check(
        "dtolnay/rust-toolchain@79536f047a033aa558f358128a1e991ee36b3583" in deploy,
        "rust-toolchain pinned by the 1.95.0 branch commit SHA",
    )

    check("workflow_dispatch:" in deploy, "deploy is dispatch-only")
    check(
        "pull_request" not in deploy,
        "no pull_request trigger duplicating the CI secret scan",
    )
    check(
        deploy.count("inputs.confirm == 'deploy-testnet'") >= 3,
        "every job requires the deploy-testnet confirmation",
    )
    check(
        deploy.count("github.ref == 'refs/heads/main'") >= 3,
        "every job requires main",
    )
    check(
        "inputs.migrations_confirm == 'apply-migrations'" in deploy
        and "apply-migrations" in deploy,
        "applying D1 migrations needs its separate confirmation",
    )
    check(
        "migrations_mode == 'dry-run'" in deploy
        and deploy.count("inputs.migrations_mode != 'dry-run'") >= 2,
        "dry-run lists migrations and skips deploy + smoke check",
    )
    check(
        "wrangler d1 migrations list sweeproute-testnet --remote" in deploy
        and "wrangler d1 migrations apply sweeproute-testnet --remote" in deploy,
        "D1 list (dry-run) precedes apply",
    )
    check(
        deploy.index("migrations list") < deploy.index("migrations apply"),
        "migration list runs before migration apply",
    )

    gate_job = deploy.split("  secret-scan:")[0]
    check(
        "environment-gate:" in gate_job
        and "verify_environment_protection.py" in gate_job,
        "environment-gate job verifies required reviewers",
    )
    check(
        "environment:" not in gate_job and "secrets." not in gate_job,
        "environment-gate has no environment binding and no secrets",
    )
    check(
        "needs: [environment-gate, secret-scan]" in deploy,
        "deploy needs environment-gate and secret-scan",
    )
    check(
        deploy.count("verify_environment_protection.py") >= 2,
        "deploy job re-verifies protection before using secrets",
    )
    check(
        "name: cloudflare-testnet" in deploy,
        "deploy bound to cloudflare-testnet environment",
    )
    check(
        "none|dry-run|apply" in deploy,
        "migrations_mode whitelisted in preflight (API dispatch cannot invent a mode)",
    )
    check(
        "url: ${{ inputs.worker_url }}" not in deploy,
        "worker_url not exposed as environment/deployment URL metadata",
    )
    check(
        "concurrency:" in deploy and "group: cloudflare-deploy" in deploy,
        "single serialised deploy lane (no duplicate deploy)",
    )

    deploy_job = deploy.split("  deploy:", 1)[1]
    check(
        deploy_job.index("secrets.") > deploy_job.rindex(
            "verify_environment_protection.py"
        ),
        "no step receives a secret before the in-job protection recheck",
    )
    check(
        "\n    env:\n      # Names only" not in deploy
        and deploy.count("CLOUDFLARE_API_TOKEN: ${{ secrets.") >= 5,
        "vault secrets are step-level env only, never job-level",
    )
    secret_refs = sorted(set(re.findall(r"secrets\.([A-Z_]+)", deploy)))
    check(
        secret_refs == ["CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN"],
        f"exactly the two vault secret names referenced: {secret_refs}",
    )
    check(
        "continue-on-error" not in deploy,
        "no continue-on-error masking a gate failure",
    )

    smoke = deploy.split("Smoke check - GET /health", 1)[1]
    check(
        'printf \'%s\\n\' "$body"' not in smoke
        and 'echo "$body"' not in smoke
        and "print(body" not in smoke,
        "health smoke check never logs the response body",
    )
    check(
        "OK: /health smoke check passed" in smoke
        and "FAIL: /health" in smoke,
        "health smoke check logs pass/fail only",
    )
    check(
        "--max-redirs 0" in smoke and "signingKeysHeld" in smoke,
        "health smoke check refuses redirects and checks zero signing keys",
    )

    check(
        "ci_cloudflare_deploy_gate_probe" in ci,
        "CI runs this gate probe",
    )
    check(
        "ci_secret_scan_gitleaks" in ci,
        "CI keeps the identical gitleaks scan gate (C15)",
    )

    if failures:
        print(f"[FAIL] {len(failures)} deploy-workflow invariant(s) broken")
        return 1
    print("[PASS] test_cloudflare_deploy_workflow.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
