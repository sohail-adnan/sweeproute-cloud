#!/usr/bin/env python3
"""C23 gate: cloud is Cloudflare Worker + D1 only (MVP1 dedupe).

Fails if the duplicate Axum/Postgres server path, its workspace members,
its server-only dependencies, or its deploy artefacts come back, and fails
if the Worker loses the routes node/merchants depend on (incl. /health).
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

FORBIDDEN_PATHS = [
    "crates/api-http",
    "crates/db-postgres",
    "adapters/server",
    "adapters/aws-lambda",
    "migrations",  # root Postgres migrations; D1 migrations live in the Worker adapter
    "Dockerfile",  # built only the Axum server binary
    ".env.example",  # Axum server env only
    "scripts/test_postgres_ledger.py",
]
FORBIDDEN_CARGO = [
    "api-http", "db-postgres", "adapters/server",
    "axum", "sqlx", "tower-http", "tower_governor", "governor",
    "tracing-subscriber",
]
WORKER_ROUTES = [
    '"/health"', '"/chains"', '"/predict"', '"/fee-preview"',
    '"/calldata/sweep"', '"/calldata/sweep-many"',
    '"/v1/invoices"', '"/v1/sweeps"', '"/admin/policies"',
]


class CloudOnlyWorker(unittest.TestCase):
    def test_no_axum_postgres_server_path(self):
        for rel in FORBIDDEN_PATHS:
            self.assertFalse((ROOT / rel).exists(), f"duplicate server path present: {rel}")

    def test_workspace_has_no_server_members_or_deps(self):
        cargo = (ROOT / "Cargo.toml").read_text()
        for needle in FORBIDDEN_CARGO:
            self.assertNotIn(needle, cargo, f"server-only entry in workspace Cargo.toml: {needle}")
        self.assertIn("adapters/cloudflare-worker", cargo)

    def test_worker_routes_unchanged(self):
        lib = (ROOT / "adapters/cloudflare-worker/src/lib.rs").read_text()
        for route in WORKER_ROUTES:
            self.assertIn(route, lib, f"Worker route missing: {route}")
        self.assertIn('{ "status": "ok" }', lib, "minimal /health body changed")


if __name__ == "__main__":
    sys.exit(unittest.main())
