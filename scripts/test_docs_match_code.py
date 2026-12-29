#!/usr/bin/env python3
"""Check documented adapter routes and deployment examples against source."""

import pathlib
import re
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def worker_routes(source: str) -> set[tuple[str, str]]:
    # Two dispatch shapes exist: the remaining hand tuple checks
    # (health/root pre-auth shortcuts) and worker Router
    # registrations (hand-rolled list row 32).
    routes = {
        (method.upper(), path)
        for method, path in re.findall(
            r'Method::(Get|Post|Put|Delete)\s*,\s*"([^"]+)"', source
        )
    }
    routes.update(
        (method.upper(), path)
        for method, path in re.findall(
            r'\.(get|post|put|delete)(?:_async)?\s*\(\s*"(/[^"]*)"', source
        )
    )
    return routes


def documented_routes(line: str) -> set[tuple[str, str]]:
    routes = set()
    for span in re.findall(r"`([^`]+)`", line):
        method_group, separator, path = span.strip().partition(" ")
        methods = method_group.split("/")
        if separator and path.startswith("/") and all(
            method in {"GET", "POST", "PUT", "DELETE"} for method in methods
        ):
            routes.update((method, path) for method in methods)
    return routes


class RouteParserFixtures(unittest.TestCase):
    def test_worker_route_fixture_includes_public_root_and_health(self) -> None:
        fixture = """
            (Method::Get, "/")
            (Method::Get, "/health")
            (Method::Post, "/predict")
        """
        self.assertEqual(
            worker_routes(fixture),
            {("GET", "/"), ("GET", "/health"), ("POST", "/predict")},
        )

    def test_worker_route_fixture_includes_router_registrations(self) -> None:
        fixture = """
            let router = router.get_async("/admin/operators", handler);
            let router = router.put_async("/admin/policies", handler);
            let router = router.post("/webhooks", handler);
        """
        self.assertEqual(
            worker_routes(fixture),
            {
                ("GET", "/admin/operators"),
                ("PUT", "/admin/policies"),
                ("POST", "/webhooks"),
            },
        )

    def test_documented_method_fixture(self) -> None:
        fixture = "`GET /health`, `GET/POST /v1/invoices`, `PUT /admin/policies`"
        self.assertEqual(
            documented_routes(fixture),
            {
                ("GET", "/health"),
                ("GET", "/v1/invoices"),
                ("POST", "/v1/invoices"),
                ("PUT", "/admin/policies"),
            },
        )


class RepositoryDocsMatchCode(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.readme = (ROOT / "README.md").read_text()
        cls.worker_source = (ROOT / "adapters/cloudflare-worker/src/lib.rs").read_text() + (ROOT / "adapters/cloudflare-worker/src/admin.rs").read_text()
        cls.worker_auth = (ROOT / "adapters/cloudflare-worker/src/auth.rs").read_text()
        cls.test_plan = (ROOT / "docs/CLOUDFLARE-TEST-PLAN.md").read_text()
        cls.wrangler_text = (ROOT / "adapters/cloudflare-worker/wrangler.toml").read_text()
        cls.wrangler = tomllib.loads(cls.wrangler_text)

    def test_documented_worker_routes_match_dispatch(self) -> None:
        route_map = self.readme.split("## HTTP Routes", 1)[1]
        worker_line = route_map.split("**Cloudflare Worker:**", 1)[1].splitlines()[0]
        self.assertEqual(documented_routes(worker_line), worker_routes(self.worker_source))
        self.assertIn(("GET", "/health"), worker_routes(self.worker_source))
        # C24.E8/E9: both drain reads are 410 tombstones in modules.rs,
        # never dispatch arms in lib.rs.
        modules = (ROOT / "adapters/cloudflare-worker/src/modules.rs").read_text()
        for path in ("/v1/sweeps", "/v1/invoices"):
            self.assertNotIn(("GET", path), worker_routes(self.worker_source))
            self.assertIn(f'("GET", "{path}")', modules)
        # Cloud is Worker-only (owner-approved Axum removal, 2026-12-26).
        for rel in ("crates/api-http", "crates/db-postgres", "adapters/server"):
            self.assertFalse((ROOT / rel).exists(), rel)
        self.assertIn("sweeproute-testnet.blackbyte.net", self.readme)
        self.assertIn("sweeproute-testnet.blackbyte.net", self.wrangler_text)

    def test_auth_and_limiter_claims_are_adapter_specific(self) -> None:
        self.assertIn("except `GET /` and `GET /health`", self.readme)
        self.assertIn("distinct `ADMIN_AUTH_TOKEN` secret", self.readme)
        self.assertNotIn("every route except `/health`", self.readme)
        self.assertNotIn("fixed-window", self.readme)
        self.assertIn("bearer_authorized", self.worker_auth)
        self.assertIn("RateLimiter::new(120, 60)", self.worker_auth)
        self.assertIn("RateLimiter::new(600, 60)", self.worker_auth)
        worker_auth_check = self.worker_source.index("check_auth(&req, &env)")
        self.assertLess(
            self.worker_source.index('(Method::Get, "/health")'), worker_auth_check
        )
        self.assertLess(self.worker_source.index('(Method::Get, "/")'), worker_auth_check)


    def test_deleted_server_files_stay_deleted(self) -> None:
        for rel in (".env.example", "Dockerfile", "adapters/aws-lambda/README.md"):
            self.assertFalse((ROOT / rel).exists(), rel)
        self.assertNotIn("POLICY_SIGNER_BACKEND", self.test_plan)

    def test_cloudflare_plan_matches_committed_binding_and_vars(self) -> None:
        variables = self.wrangler["vars"]
        d1 = self.wrangler["d1_databases"][0]
        plan = self.test_plan

        self.assertEqual(d1["binding"], "DB")
        self.assertIn(f"Name `{d1['database_name']}`", plan)
        self.assertNotEqual(
            d1["database_id"], "00000000-0000-0000-0000-000000000000"
        )
        self.assertIn("a non-zero UUID is configured", plan)

        self.assertTrue(variables["ALLOWED_ORIGIN"].strip())
        self.assertIn("A preview HTTPS origin is currently configured", plan)
        self.assertTrue(variables["BASE_SEPOLIA_RPC_URL"].startswith("https://"))
        self.assertTrue(variables["BSC_TESTNET_RPC_URL"].startswith("https://"))
        self.assertIn("Public keyless HTTPS URLs are currently set in `[vars]`", plan)
        self.assertEqual(variables["BASE_RPC_URL"], "")
        self.assertEqual(variables["BSC_RPC_URL"], "")
        self.assertIn("Empty in `[vars]`", plan)
        self.assertNotIn("API_AUTH_TOKEN", variables)
        self.assertIn("GET /health", plan)
        self.assertIn(("GET", "/health"), worker_routes(self.worker_source))
        modules = (ROOT / "adapters/cloudflare-worker/src/modules.rs").read_text()
        # C24.E8/E9: both drain reads are 410 tombstones in modules.rs,
        # never dispatch arms in lib.rs, and the plan names them as 410
        # tombstones rather than live reads.
        for path in ("/v1/sweeps", "/v1/invoices"):
            self.assertIn(f'("GET", "{path}")', modules)
            self.assertNotIn(("GET", path), worker_routes(self.worker_source))
            matching = [
                line for line in plan.splitlines() if f"GET {path}" in line
            ]
            self.assertTrue(
                matching, f"test plan must name GET {path} as a tombstone"
            )
            for line in matching:
                self.assertIn("410", line)
                self.assertIn("tombstone", line)
        # C24.E7: merchant write handlers are deleted; their paths are
        # 410 tombstones in modules.rs, never dispatch arms in lib.rs.
        for path in ("/predict", "/fee-preview", "/calldata/sweep",
                     "/calldata/sweep-many", "/v1/invoices"):
            self.assertIn(f'("POST", "{path}")', modules)
            self.assertNotIn(("POST", path), worker_routes(self.worker_source))

    def test_c24_test_plan_names_merchant_writes_as_tombstones(self) -> None:
        modules = (ROOT / "adapters/cloudflare-worker/src/modules.rs").read_text()
        plan = self.test_plan
        # C24.E10: every deleted merchant POST path is a 410 tombstone in
        # modules.rs, never a dispatch arm, and the test plan may name it
        # only on lines that call it a 410 tombstone.
        for path in ("/predict", "/fee-preview", "/calldata/sweep",
                     "/calldata/sweep-many", "/v1/invoices"):
            self.assertIn(f'("POST", "{path}")', modules)
            self.assertNotIn(("POST", path), worker_routes(self.worker_source))
            matching = [
                line for line in plan.splitlines() if f"POST {path}" in line
            ]
            self.assertTrue(
                matching, f"test plan must name POST {path} as a tombstone"
            )
            for line in matching:
                self.assertIn("410", line)
                self.assertIn("tombstone", line)
        # The scheduled handler stays drain-only for pre-existing rows.
        self.assertIn("drain-only", plan)
        self.assertRegex(plan, r"scheduled\s+handler[^.]{0,120}drain-only")

    def test_c24_readme_names_merchant_flows_as_tombstones(self) -> None:
        modules = (ROOT / "adapters/cloudflare-worker/src/modules.rs").read_text()
        # C24.E11: README no longer describes deleted merchant flows as
        # live cloud behaviour; the seven removed paths are named only as
        # 410 tombstones and never as live Worker routes or flows.
        merchant_routes = (
            ("POST", "/predict"),
            ("POST", "/fee-preview"),
            ("POST", "/calldata/sweep"),
            ("POST", "/calldata/sweep-many"),
            ("POST", "/v1/invoices"),
            ("GET", "/v1/sweeps"),
            ("GET", "/v1/invoices"),
        )
        for method, path in merchant_routes:
            self.assertIn(f'("{method}", "{path}")', modules)
            self.assertNotIn((method, path), worker_routes(self.worker_source))
            matching = [
                line
                for line in self.readme.splitlines()
                if f"{method} {path}" in line
            ]
            self.assertTrue(
                matching, f"README must name {method} {path} as a tombstone"
            )
            for line in matching:
                self.assertIn("410", line)
                self.assertIn("tombstone", line)
        self.assertTrue(
            "operator-control" in self.readme or "operator control" in self.readme
        )
        self.assertIn("drain-only", self.readme)
        for stale in (
            "predict, fee-preview, invoice creation and sweep calldata resolve",
            "calldata/sweep` and `calldata/sweep-many` reject dust",
            "on payment routes",
            "predict/invoice/calldata responses",
            "stay visible unswept",
        ):
            self.assertNotIn(stale, self.readme)

    def test_c24_remaining_docs_name_merchant_ops_drain_only(self) -> None:
        observability = (ROOT / "docs/OBSERVABILITY.md").read_text()
        relayer = (ROOT / "docs/RELAYER-TESTNET.md").read_text()
        # C24.E12: both remaining docs name merchant watcher, webhook and
        # sweep capability as drain-only for pre-existing rows, owned by
        # the operator container for all new work.
        for name, doc in (
            ("docs/OBSERVABILITY.md", observability),
            ("docs/RELAYER-TESTNET.md", relayer),
        ):
            for phrase in ("drain-only", "pre-existing", "operator container"):
                self.assertIn(phrase, doc, f"{name} must contain {phrase!r}")
        # OBSERVABILITY.md: no unqualified watcher/webhook/sweep alert or
        # log line, and webhook secrets are pre-existing rows only.
        for stale in (
            "alert on repeated cron (watcher) failures",
            "| watcher cron failing |",
            "| dead-lettered webhooks > 0 |",
        ):
            self.assertNotIn(stale, observability)
        for line in observability.splitlines():
            if "webhook secret" in line:
                self.assertTrue(
                    "pre-existing" in line or "drain" in line,
                    f"OBSERVABILITY.md webhook-secret line not qualified: {line}",
                )
        # RELAYER-TESTNET.md: stale no-relayer-server sentence gone, and
        # the cloud sweep route is labelled drain-only legacy.
        self.assertNotIn(
            "No relayer server exists in any SweepRoute repo today", relayer
        )
        for line in relayer.splitlines():
            if "Chosen MVP route" in line:
                self.assertIn("drain-only", line)
            if "Cloud Worker cron sweep phase" in line:
                self.assertIn("drain-only", line)

    def test_open_contracts_remain_open_and_stale_limiter_notes_are_gone(self) -> None:
        contracts = (ROOT / "CONTRACTS.md").read_text()
        # C6/C7 closed 2026-12-26 only with the deployed proof recorded
        # in the clause text itself; closing without it must fail here.
        # C8/C9 closed 2026-12-26 the same way, on gated deploy run
        # 52011195032 and deployed proof run 52011658815 at main
        # e08e14128c406811892d8c76ebc0c8d2510da027; reopening either
        # section or dropping that proof record must fail here.
        for clause in ("C6", "C7", "C8", "C9"):
            self.assertIn(f"### {clause}.", contracts)
            self.assertNotRegex(contracts, rf"### {clause}\..*\[OPEN\]")
        self.assertIn("51976327383", contracts)
        self.assertIn("52011195032", contracts)
        self.assertIn("52011658815", contracts)

        standardization = (ROOT / "docs/CLOUD-STANDARD-RECORD.md").read_text()
        self.assertIn("core's `RateLimiter`", standardization)
        self.assertNotIn("tower-governor", standardization)
        self.assertNotIn("pending #63", standardization)
        self.assertNotIn("Until #63 lands", standardization)

    def test_readme_names_node_as_axum_gateway_home(self) -> None:
        self.assertIn("operator container with the Rust Axum gateway", self.readme)
        self.assertIn("sweeproute-node", self.readme)


if __name__ == "__main__":
    unittest.main(verbosity=2)
