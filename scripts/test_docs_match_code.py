#!/usr/bin/env python3
"""Check documented Cloudflare Worker routes and deployment docs against source."""

import pathlib
import re
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def worker_routes(source: str) -> set[tuple[str, str]]:
    return {
        (method.upper(), path)
        for method, path in re.findall(
            r'Method::(Get|Post|Put|Delete)\s*,\s*"([^"]+)"', source
        )
    }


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
        cls.worker_source = (ROOT / "adapters/cloudflare-worker/src/lib.rs").read_text()
        cls.worker_auth = (ROOT / "adapters/cloudflare-worker/src/auth.rs").read_text()
        cls.test_plan = (ROOT / "docs/CLOUDFLARE-TEST-PLAN.md").read_text()
        cls.wrangler_text = (ROOT / "adapters/cloudflare-worker/wrangler.toml").read_text()
        cls.wrangler = tomllib.loads(cls.wrangler_text)

    def test_documented_worker_routes_match_dispatch(self) -> None:
        route_map = self.readme.split("## HTTP Routes", 1)[1]
        worker_line = route_map.split("**Cloudflare Worker:**", 1)[1].splitlines()[0]
        self.assertEqual(documented_routes(worker_line), worker_routes(self.worker_source))
        self.assertIn(("GET", "/v1/sweeps"), worker_routes(self.worker_source))
        self.assertNotIn("Axum server:", route_map)

    def test_auth_and_limiter_claims_are_worker_only(self) -> None:
        self.assertIn("except `GET /` and `GET /health`", self.readme)
        self.assertIn("`ADMIN_AUTH_TOKEN`", self.readme)
        self.assertNotIn("every route except `/health`", self.readme)
        self.assertNotIn("fixed-window", self.readme)
        self.assertIn("RateLimiter::new(120, 60)", self.worker_auth)
        self.assertIn("RateLimiter::new(600, 60)", self.worker_auth)
        worker_auth_check = self.worker_source.index("check_auth(&req, &env)")
        self.assertLess(
            self.worker_source.index('(Method::Get, "/health")'), worker_auth_check
        )
        self.assertLess(self.worker_source.index('(Method::Get, "/")'), worker_auth_check)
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
        for method, path in (
            ("GET", "/health"),
            ("POST", "/calldata/sweep"),
            ("GET", "/v1/invoices"),
            ("POST", "/v1/invoices"),
            ("GET", "/v1/sweeps"),
        ):
            self.assertIn(f"{method} {path}", plan)
            self.assertIn((method, path), worker_routes(self.worker_source))

    def test_open_contracts_remain_open_and_stale_limiter_notes_are_gone(self) -> None:
        contracts = (ROOT / "CONTRACTS.md").read_text()
        for clause in ("C6", "C7", "C8", "C9"):
            self.assertIn(f"### {clause}.", contracts)
            self.assertRegex(contracts, rf"### {clause}\..*\[OPEN\]")

        standardization = (ROOT / "docs/CLOUD-STANDARD-RECORD.md").read_text()
        self.assertIn("shared core's `RateLimiter`", standardization)
        self.assertNotIn("pending #63", standardization)
        self.assertNotIn("Until #63 lands", standardization)


if __name__ == "__main__":
    unittest.main(verbosity=2)
