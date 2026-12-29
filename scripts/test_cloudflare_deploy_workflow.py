#!/usr/bin/env python3
"""Static gate for the Cloudflare deploy workflow (CONTRACTS.md C16+C19).

Proves the deploy-lane invariants that a YAML edit could silently break:
every action SHA-pinned (deploy + CI workflows), PR preview secret-free,
push-to-main deploy automatic on green CI (no human approval since
2026-12-29), dispatch dry-run/deploy
from main only, migrations always list/apply/verify with no skip mode,
environment-policy
verification before secret release with no fallback, exactly the four
vault secret names (C22.E5 API/ADMIN sync), no duplicate pull-request secret scan, and a
/health smoke check that logs pass/fail only, never the body.

Run by CI probe `ci_cloudflare_deploy_gate_probe`, together with
`verify_environment_protection.py --self-test`.
"""

import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEPLOY = ROOT / ".github/workflows/cloudflare-deploy.yml"
CI = ROOT / ".github/workflows/ci.yml"
DEPLOY_WRAPPER = ROOT / "scripts/deploy_worker.sh"

failures = []


def check(condition, label):
    if condition:
        print(f"  ok   {label}")
    else:
        print(f"  FAIL {label}")
        failures.append(label)


def wrapper_fixtures():
    overrides = [
        ["--env", "testnet"],
        ["--env=testnet"],
        ["-e", "testnet"],
        ["-e=testnet"],
        ["-etestnet"],
        ["--var", "NAME:value"],
        ["--var=NAME:value"],
        ["--name", "other-worker"],
        ["--name=other-worker"],
        ["--config", "other.toml"],
        ["--config=other.toml"],
        ["-c", "other.toml"],
        ["-c=other.toml"],
        ["-cother.toml"],
    ]
    with tempfile.TemporaryDirectory() as temporary:
        temp = pathlib.Path(temporary)
        binary_dir = temp / "bin"
        binary_dir.mkdir()
        calls = temp / "wrangler-calls"
        wrangler = binary_dir / "wrangler"
        wrangler.write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' \"$*\" >> \"$WRANGLER_CALLS\"\n"
            "if [ \"$1\" = secret ] && [ \"$2\" = list ]; then\n"
            "  printf '%s\\n' "
            "'[{\"name\":\"API_AUTH_TOKEN\"}]'\n"
            "fi\n",
            encoding="utf-8",
        )
        wrangler.chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = f"{binary_dir}{os.pathsep}{env.get('PATH', '')}"
        env["WRANGLER_CALLS"] = str(calls)
        blocked = True
        for args in overrides:
            result = subprocess.run(
                [str(DEPLOY_WRAPPER), *args],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            blocked = blocked and result.returncode != 0
            blocked = blocked and "refusing deploy override" in result.stderr
            blocked = blocked and not calls.exists()
        check(blocked, "wrapper fixtures reject long, short, and attached override flags")

        env["SWEEPROUTE_ATTESTED_SECRETS"] = "API_AUTH_TOKEN,RELAYER_AUTH_TOKEN"
        result = subprocess.run(
            [str(DEPLOY_WRAPPER)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        calls_text = calls.read_text(encoding="utf-8") if calls.exists() else ""
        check(
            result.returncode != 0
            and "secret list" in calls_text
            and "deploy" not in calls_text,
            "wrapper fixture fetches Cloudflare secret names despite a caller-supplied list and fails closed",
        )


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

    shell_input_refs = []
    in_run_block = False
    run_indent = 0
    for line in deploy.splitlines():
        run_match = re.match(r"^(\s*)run:\s*[|>][-+]?\s*$", line)
        if run_match:
            in_run_block = True
            run_indent = len(run_match.group(1))
            continue
        if in_run_block:
            if line.strip() and len(line) - len(line.lstrip()) <= run_indent:
                in_run_block = False
            elif "${{ inputs." in line:
                shell_input_refs.append(line)
        inline_run = re.match(r"^\s*run:\s*(?![|>])(.+)$", line)
        if inline_run and "${{ inputs." in inline_run.group(1):
            shell_input_refs.append(line)
    check(
        not shell_input_refs,
        "workflow_dispatch inputs are never interpolated into shell source",
    )

    for name, text in (("cloudflare-deploy.yml", deploy), ("ci.yml", ci)):
        uses = re.findall(r"^\s*uses:\s*(\S+)", text, flags=re.MULTILINE)
        check(bool(uses), f"{name} declares actions")
        for action in uses:
            check(
                re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", action) is not None,
                f"{name} action SHA-pinned: {action}",
            )
    check(
        "dtolnay/rust-toolchain@4c1076c8ca0c844a9e464ff36e47574445b0b40a" in deploy,
        "rust-toolchain pinned by the 1.101.0 branch commit SHA",
    )

    pipeline = (ROOT / "scripts/deploy_pipeline.sh").read_text(encoding="utf-8")
    check("workflow_dispatch:" in deploy, "manual dispatch retained (dry-run/deploy)")
    check(
        "pull_request:" in deploy and "preview" in deploy,
        "PR preview job exists (C19)",
    )
    preview_job = deploy.split("  environment-gate:")[0]
    check(
        "secrets." not in preview_job and "environment:" not in preview_job,
        "PR preview is secret-free (no credentials to PR code)",
    )
    check(
        "push:" in deploy and "branches: [main]" in deploy,
        "push to main triggers gated deploy (merge = release)",
    )
    check(
        deploy.count("github.ref == 'refs/heads/main'") >= 3,
        "deploy jobs require main",
    )
    check(
        "migrations_mode" not in deploy and "apply-migrations" not in deploy,
        "no migrations skip mode: deploy always migrates (empty-DB gap closed)",
    )
    check(
        "scripts/deploy_pipeline.sh" in deploy
        and deploy.count("scripts/deploy_pipeline.sh") >= 2,
        "workflow runs the one shared pipeline script (preview + deploy)",
    )
    for needle, label in [
        ("wrangler d1 list --json", "pipeline verifies D1 by name/UUID"),
        ("wrangler d1 create", "pipeline creates D1 when missing"),
        ("wrangler d1 migrations list", "pipeline lists pending migrations"),
        ("wrangler d1 migrations apply", "pipeline applies migrations"),
        ("still pending after apply", "pipeline verifies none pending after apply"),
        ("wrangler rollback", "pipeline rolls back Worker on smoke failure"),
        ("deployments status --json", "pipeline records live version before deploy"),
        ("missing secret NAME", "pipeline checks secret names first"),
        ("RELAYER_URL is empty", "pipeline fails early on empty relayer config"),
        ("PUBLIC_WORKER_URL", "health smoke target from reviewed config, not typed input"),
        ("wrangler deploy --dry-run", "preview is a dry-run bundle, no traffic"),
    ]:
        check(needle in pipeline, label)
    check(
        pipeline.index("migrations list") < pipeline.index("migrations apply"),
        "migration list runs before migration apply",
    )
    check(
        "worker_url" not in deploy,
        "no hand-typed worker_url input (config is single source)",
    )

    gate_job = deploy.split("  secret-scan:")[0]
    check(
        "environment-gate:" in gate_job
        and "verify_environment_protection.py" in gate_job,
        "environment-gate job verifies the auto-deploy policy",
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
        "dry-run|deploy" in deploy,
        "dispatch mode whitelisted in preflight (API dispatch cannot invent a mode)",
    )
    check(
        "concurrency:" in deploy and "group:" in deploy and "'cloudflare-deploy-serialized'" in deploy,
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
        deploy_job.index("required secret names")
        < deploy_job.index("Install Rust toolchain"),
        "secret names checked early, before toolchain install/build",
    )
    check(
        "'cloudflare-deploy-serialized'" in deploy
        and "cloudflare-deploy-${{ github.event_name }}" not in deploy,
        "push and dispatch deploys share one serialised concurrency group",
    )
    check(
        "wrangler rollback \"$PREVIOUS_VERSION_ID\" --yes" in pipeline,
        "automatic rollback is non-interactive (--yes)",
    )
    check(
        "created D1" in pipeline and "reviewed PR" in pipeline,
        "D1 create stops for reviewed database_id PR, never deploys stale binding",
    )
    check(
        deploy.count("CLOUDFLARE_API_TOKEN: ${{ secrets.") >= 2,
        "vault secrets are step-level env only, never job-level",
    )
    secret_refs = sorted(set(re.findall(r"secrets\.([A-Z_]+)", deploy)))
    check(
        secret_refs == [
            "ADMIN_AUTH_TOKEN",
            "API_AUTH_TOKEN",
            "CLOUDFLARE_ACCOUNT_ID",
            "CLOUDFLARE_API_TOKEN",
        ],
        f"exactly the four vault secret names referenced: {secret_refs}",
    )
    check(
        "continue-on-error" not in deploy,
        "no continue-on-error masking a gate failure",
    )
    check(
        "wrangler secret list" in pipeline,
        "pipeline always attests Worker secret names from Cloudflare",
    )

    smoke = pipeline.split("health_ok()", 1)[1]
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
        'echo "$PUBLIC_WORKER_URL"' not in smoke
        and "curl --proto '=https'" in smoke
        and "2>/dev/null" in smoke,
        "health smoke fixture never logs the URL or curl error details",
    )
    check(
        "--max-redirs 0" in smoke and 'health == {"status": "ok"}' in smoke,
        "health smoke check refuses redirects and accepts only the C20 minimal body",
    )

    check(
        "ci_cloudflare_deploy_gate_probe" in ci,
        "CI runs this gate probe",
    )
    check(
        "ci_secret_scan_gitleaks" in ci,
        "CI keeps the identical gitleaks scan gate (C15)",
    )

    wrapper_fixtures()

    if failures:
        print(f"[FAIL] {len(failures)} deploy-workflow invariant(s) broken")
        return 1
    print("[PASS] test_cloudflare_deploy_workflow.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
