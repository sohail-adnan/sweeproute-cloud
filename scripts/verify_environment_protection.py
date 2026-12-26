#!/usr/bin/env python3
"""Verify the `cloudflare-testnet` GitHub Environment is really protected.

Naming an environment in a workflow is not an approval gate: a named but
nonexistent environment is auto-created with no protection rules, and an
existing environment can have its rules removed. This check therefore
queries the GitHub API and fails closed unless ALL of these hold:

- a `required_reviewers` protection rule exists and the repository owner
  is one of the reviewers (the sole operator must approve each deploy);
- `prevent_self_review` is off (the sole operator dispatches and
  approves; turning it on would block the intended flow, so it is a
  misconfiguration here, not extra safety);
- deployment branches are restricted by a custom branch policy whose
  only entry is the `main` branch (no tags, no other branches).

There is no fallback: typed workflow confirmations never substitute for
environment approval. If this check fails, fix the environment in
Settings -> Environments and dispatch again; do not deploy around it.

Modes:
- default: read GH_TOKEN and GITHUB_REPOSITORY from the environment,
  query the API, print pass/fail only. The token and the API response
  bodies are never printed.
- --self-test: offline fixtures proving protected/unprotected shapes are
  accepted/rejected as above (run by CI probe
  `ci_cloudflare_deploy_gate_probe`).
"""

import json
import os
import sys
import urllib.error
import urllib.request

ENVIRONMENT = "cloudflare-testnet"
API_BASE = "https://api.github.com"


class ProtectionError(ValueError):
    pass


def validate(environment, branch_policies, owner):
    """Raise ProtectionError unless the environment shape is protected."""
    if not isinstance(environment, dict):
        raise ProtectionError("environment response is not an object")
    if environment.get("name") != ENVIRONMENT:
        raise ProtectionError("environment name does not match")

    rules = environment.get("protection_rules")
    if not isinstance(rules, list):
        raise ProtectionError("protection_rules missing")
    reviewer_rules = [
        rule
        for rule in rules
        if isinstance(rule, dict) and rule.get("type") == "required_reviewers"
    ]
    if not reviewer_rules:
        raise ProtectionError("required reviewers are not configured")
    for rule in reviewer_rules:
        if rule.get("prevent_self_review") is not False:
            raise ProtectionError(
                "prevent_self_review is not explicitly off; the sole "
                "operator could not approve, or the rule shape is incomplete"
            )
        reviewers = rule.get("reviewers")
        if not isinstance(reviewers, list) or not reviewers:
            raise ProtectionError("required reviewers list is empty")
        logins = [
            entry.get("reviewer", {}).get("login", "").lower()
            for entry in reviewers
            if isinstance(entry, dict)
            and entry.get("type") == "User"
            and isinstance(entry.get("reviewer"), dict)
        ]
        if owner.lower() not in logins:
            raise ProtectionError("repository owner is not a required reviewer")

    branch_policy = environment.get("deployment_branch_policy")
    if not isinstance(branch_policy, dict):
        raise ProtectionError("deployment branch policy is not configured")
    if branch_policy.get("custom_branch_policies") is not True:
        raise ProtectionError("custom deployment branch policy is not enabled")
    if branch_policy.get("protected_branches") is True:
        raise ProtectionError("protected-branches policy is not the custom policy")

    if not isinstance(branch_policies, dict):
        raise ProtectionError("branch policies response is not an object")
    policies = branch_policies.get("branch_policies")
    if not isinstance(policies, list):
        raise ProtectionError("branch_policies missing")
    names = sorted(
        (policy.get("name"), policy.get("type"))
        for policy in policies
        if isinstance(policy, dict)
    )
    if len(names) != len(policies) or names != [("main", "branch")]:
        raise ProtectionError("deployment branch policy is not exactly main")


def fetch_json(path, token):
    request = urllib.request.Request(
        f"{API_BASE}{path}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        # Fail closed; never print the response body or the token.
        raise ProtectionError("unable to read environment protection rules") from None


def main():
    token = os.environ.get("GH_TOKEN", "")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    owner, separator, _repo = repository.partition("/")
    if not token or not separator or not owner:
        print("FAIL: GH_TOKEN / GITHUB_REPOSITORY not available")
        return 1
    try:
        environment = fetch_json(
            f"/repos/{repository}/environments/{ENVIRONMENT}", token
        )
        branch_policies = fetch_json(
            f"/repos/{repository}/environments/{ENVIRONMENT}"
            "/deployment-branch-policies",
            token,
        )
        validate(environment, branch_policies, owner)
    except ProtectionError as error:
        print(f"FAIL: {error}")
        return 1
    print(
        "OK: environment requires owner review and deploys only from main"
    )
    return 0


def _protected(owner="owner"):
    environment = {
        "name": ENVIRONMENT,
        "protection_rules": [
            {
                "type": "required_reviewers",
                "prevent_self_review": False,
                "reviewers": [
                    {"type": "User", "reviewer": {"login": owner}},
                ],
            }
        ],
        "deployment_branch_policy": {
            "protected_branches": False,
            "custom_branch_policies": True,
        },
    }
    policies = {"branch_policies": [{"name": "main", "type": "branch"}]}
    return environment, policies


def self_test():
    import copy

    environment, policies = _protected()
    validate(environment, policies, "owner")

    def rejected(mutate, label):
        env_copy, pol_copy = copy.deepcopy(environment), copy.deepcopy(policies)
        mutate(env_copy, pol_copy)
        try:
            validate(env_copy, pol_copy, "owner")
        except ProtectionError:
            return
        raise AssertionError(f"self-test: {label} was accepted")

    # The shape of an auto-created / unprotected environment.
    rejected(
        lambda e, p: e.update(protection_rules=[], deployment_branch_policy=None),
        "unprotected environment",
    )
    rejected(
        lambda e, p: e["protection_rules"][0].update(prevent_self_review=True),
        "prevent_self_review",
    )
    rejected(
        lambda e, p: e["protection_rules"][0].pop("prevent_self_review"),
        "prevent_self_review missing",
    )
    # GitHub logins are case-insensitive; owner casing must not matter.
    validate(environment, policies, "OWNER")
    rejected(
        lambda e, p: e["protection_rules"][0].update(
            reviewers=[{"type": "User", "reviewer": {"login": "someone-else"}}]
        ),
        "owner not a reviewer",
    )
    rejected(
        lambda e, p: e["protection_rules"][0].update(reviewers=[]),
        "empty reviewers",
    )
    rejected(
        lambda e, p: e.update(
            deployment_branch_policy={
                "protected_branches": True,
                "custom_branch_policies": False,
            }
        ),
        "protected-branches policy",
    )
    rejected(
        lambda e, p: p.update(
            branch_policies=[
                {"name": "main", "type": "branch"},
                {"name": "v*", "type": "tag"},
            ]
        ),
        "extra tag policy",
    )
    rejected(lambda e, p: p.update(branch_policies=[]), "no branch policy")
    rejected(lambda e, p: e.update(name="other"), "wrong environment name")
    print("[PASS] verify_environment_protection.py --self-test")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
    else:
        sys.exit(main())
