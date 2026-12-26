#!/usr/bin/env python3
"""Check documented adapter routes and deployment examples against source."""

import pathlib
import re
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def axum_routes(source: str) -> set[tuple[str, str]]:
    routes = set()
    for match in re.finditer(r'\.route\(\s*"([^"]+)"\s*,', source):
        depth = 0
        in_string = False
        escaped = False
        end = match.end()
        for end in range(source.find("(", match.start()), len(source)):
            char = source[end]
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
                continue
            if char == '"':
                in_string = True
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    break
        expression = source[match.end() : end]
        routes.update(
            (method.upper(), match.group(1))
            for method in re.findall(r"\b(get|post|put|delete)\s*\(", expression)
        )
    return routes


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
    def test_axum_route_fixture(self) -> None:
        fixture = """
            .route("/health", get(health))
            .route("/v1/invoices", get(list_invoices).post(create_invoice))
        """
        self.assertEqual(
            axum_routes(fixture),
            {("GET", "/health"), ("GET", "/v1/invoices"), ("POST", "/v1/invoices")},
        )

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
        cls.axum_source = (ROOT / "crates/api-http/src/lib.rs").read_text()
        cls.axum_helpers = (ROOT / "crates/api-http/src/helpers.rs").read_text()
        cls.axum_handlers = (ROOT / "crates/api-http/src/handlers.rs").read_text()
        cls.axum_admin = (ROOT / "crates/api-http/src/admin.rs").read_text()
        cls.worker_source = (ROOT / "adapters/cloudflare-worker/src/lib.rs").read_text()
        cls.worker_auth = (ROOT / "adapters/cloudflare-worker/src/auth.rs").read_text()
        cls.test_plan = (ROOT / "docs/CLOUDFLARE-TEST-PLAN.md").read_text()
        cls.wrangler_text = (ROOT / "adapters/cloudflare-worker/wrangler.toml").read_text()
        cls.wrangler = tomllib.loads(cls.wrangler_text)

    def test_documented_axum_routes_match_router(self) -> None:
        route_map = self.readme.split("## HTTP Routes", 1)[1]
        axum_line = route_map.split("**Axum server:**", 1)[1].splitlines()[0]
        self.assertEqual(documented_routes(axum_line), axum_routes(self.axum_source))

    def test_documented_worker_routes_match_dispatch(self) -> None:
        route_map = self.readme.split("## HTTP Routes", 1)[1]
        worker_line = route_map.split("**Cloudflare Worker:**", 1)[1].splitlines()[0]
        self.assertEqual(documented_routes(worker_line), worker_routes(self.worker_source))
        self.assertIn(("GET", "/v1/sweeps"), worker_routes(self.worker_source))
        self.assertNotIn(("GET", "/v1/sweeps"), axum_routes(self.axum_source))

    def test_auth_and_limiter_claims_are_adapter_specific(self) -> None:
        self.assertIn("except `GET /` and `GET /health`", self.readme)
        self.assertIn("admin JSON routes require the admin token", self.readme)
        self.assertIn("static admin UI assets are public", self.readme)
        self.assertNotIn("every route except `/health`", self.readme)
        self.assertNotIn("fixed-window", self.readme)
        self.assertIn("constant_time_eq_secret(token, &state.api_token)", self.axum_helpers)
        self.assertIn("constant_time_eq_secret(token, &state.admin_token)", self.axum_helpers)
        self.assertIn("check_bearer(&headers, &state.admin_token)", self.axum_admin)
        self.assertIn(".layer(rate_limit::governor_layer(state.rate_limit_burst))", self.axum_source)
        self.assertIn(".layer(rate_limit::global_governor_layer(state.rate_limit_burst))", self.axum_source)
        self.assertIn("RateLimiter::new(120, 60)", self.worker_auth)
        self.assertIn("RateLimiter::new(600, 60)", self.worker_auth)
        worker_auth_check = self.worker_source.index("check_auth(&req, &env)")
        self.assertLess(
            self.worker_source.index('(Method::Get, "/health")'), worker_auth_check
        )
        self.assertLess(self.worker_source.index('(Method::Get, "/")'), worker_auth_check)

        health_handler = self.axum_handlers.split("pub(crate) async fn health(", 1)[
            1
        ].split("\npub(crate) async fn list_chains(", 1)[0]
        self.assertNotIn("check_api_auth", health_handler)
        for name in ("admin_html", "admin_css", "admin_js"):
            handler = self.axum_admin.split(f"pub(crate) async fn {name}", 1)[
                1
            ].split("\n}\n", 1)[0]
            self.assertNotIn("check_bearer", handler)

    def test_env_example_has_only_current_server_settings(self) -> None:
        text = (ROOT / ".env.example").read_text()
        assignments = dict(
            re.findall(r"^([A-Z][A-Z0-9_]*)=(.*)$", text, flags=re.MULTILINE)
        )
        for name in ("DATABASE_URL", "ADMIN_API_TOKEN", "API_AUTH_TOKEN"):
            self.assertEqual(assignments.get(name), "")
        for obsolete in ("POLICY_SIGNER_BACKEND", "INIT_CODE_HASH", "BASE_CHAIN_ID"):
            self.assertNotIn(obsolete, assignments)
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
        # C8/C9 stay open until their named deployed proof exists.
        for clause in ("C8", "C9"):
            self.assertIn(f"### {clause}.", contracts)
            self.assertRegex(contracts, rf"### {clause}\..*\[OPEN\]")
        # C6/C7 closed 2026-12-26 only with the deployed proof recorded
        # in the clause text itself; closing without it must fail here.
        for clause in ("C6", "C7"):
            self.assertIn(f"### {clause}.", contracts)
            self.assertNotRegex(contracts, rf"### {clause}\..*\[OPEN\]")
        self.assertIn("51976327383", contracts)

        standardization = (ROOT / "docs/CLOUD-STANDARD-RECORD.md").read_text()
        self.assertIn("tower-governor / tower-http", standardization)
        self.assertIn("shared core's `RateLimiter`", standardization)
        self.assertNotIn("pending #63", standardization)
        self.assertNotIn("Until #63 lands", standardization)

    def test_cloud_container_guide_disclaims_unimplemented_adapters(self) -> None:
        guide = (ROOT / "adapters/aws-lambda/README.md").read_text()
        self.assertIn("does not include an AWS Lambda or Azure Functions adapter", guide)
        self.assertIn("does not include", guide)
        self.assertNotIn("implementing `PolicySigner`", guide)


if __name__ == "__main__":
    unittest.main(verbosity=2)
