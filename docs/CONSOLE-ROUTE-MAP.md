# Cloud Console Route Coverage Map

This file is generated and verified by `scripts/check_console_route_coverage.py`.
Every HTTP route exposed by `adapters/cloudflare-worker/src/` must appear here
with one of three statuses:

- `COVERED`: called by a working console page in the served cloud edition bundle (`adapters/cloudflare-worker/assets/cloud-dist/`).
- `EXCLUDED`: non-console surface (e.g., health check, static asset, machine API) with an explicit reason.
- `GAP`: a named, dated debt, not a silent pass — must name the closing packet and `YYYY-MM-DD` date.

Routes not yet wired into the U0 cloud edition shell (which ships the shared shell
and console home only; C1..C6 and U1 bind the individual screens) are recorded as
`GAP` entries below.

| Method | Path | Status | Console Page | Reason / Closing Packet |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/` | `EXCLUDED` | `-` | Machine/probe-facing health alias; console uses GET /health. |
| `GET` | `/admin` | `EXCLUDED` | `-` | Serves the built cloud edition SPA shell (`adapters/cloudflare-worker/assets/cloud-dist/index.html`; assets under `/assets/*`). |
| `GET` | `/admin/audit-log` | `COVERED` | `cloud-audit-page` | C5 audit log screen in the served cloud bundle (node f48911c) calls this route. |
| `GET` | `/admin/credential-health` | `COVERED` | `cloud-secrets-page` | C6 secret-status screen in the served cloud bundle (node 46f71e4) calls this route; the cloud login token proof also reads it. |
| `GET` | `/admin/deployments` | `GAP` | `-` | 2026-12-31 C4: U0 cloud edition ships shell + console home only; Deployments screen binds this route in packet C4. |
| `PUT` | `/admin/deployments` | `GAP` | `-` | 2026-12-31 C4: U0 cloud edition ships shell + console home only; Deployments screen binds this route in packet C4. |
| `POST` | `/admin/licence/revoke` | `COVERED` | `cloud-licence-page` | C3 licence screen in the served cloud bundle (node 46f71e4) calls this route. |
| `GET` | `/admin/operators` | `GAP` | `-` | 2026-12-31 C1: U0 cloud edition ships shell + console home only; Operators screen binds this route in packet C1. |
| `POST` | `/admin/operators` | `GAP` | `-` | 2026-12-31 C1: U0 cloud edition ships shell + console home only; Operators screen binds this route in packet C1. |
| `DELETE` | `/admin/operators/keys` | `COVERED` | `cloud-keys-page` | C2 scoped keys screen in the served cloud bundle (node 46f71e4) calls this route. |
| `GET` | `/admin/operators/keys` | `COVERED` | `cloud-keys-page` | C2 scoped keys screen in the served cloud bundle (node 46f71e4) calls this metadata-only key listing. |
| `POST` | `/admin/operators/keys` | `COVERED` | `cloud-keys-page` | C2 scoped keys screen in the served cloud bundle (node 46f71e4) calls this route. |
| `GET` | `/admin/policies` | `GAP` | `-` | 2026-12-31 C4: U0 cloud edition ships shell + console home only; Policies screen binds this route in packet C4. |
| `PUT` | `/admin/policies` | `GAP` | `-` | 2026-12-31 C4: U0 cloud edition ships shell + console home only; Policies screen binds this route in packet C4. |
| `DELETE` | `/admin/region-switches` | `COVERED` | `cloud-regions-page` | C3 region switches screen in the served cloud bundle (node 46f71e4) calls this route; cloud half of C42 region control (takes effect on next signed config). |
| `GET` | `/admin/region-switches` | `COVERED` | `cloud-regions-page` | C3 region switches screen in the served cloud bundle (node 46f71e4) calls this route; cloud half of C42 region control (takes effect on next signed config). |
| `PUT` | `/admin/region-switches` | `COVERED` | `cloud-regions-page` | C3 region switches screen in the served cloud bundle (node 46f71e4) calls this route; cloud half of C42 region control (takes effect on next signed config). |
| `GET` | `/admin/search` | `COVERED` | `cloud-audit-page` | U3 search port; the C5 audit screen in the served cloud bundle (node f48911c) calls this route. |
| `POST` | `/admin/signed-config` | `COVERED` | `cloud-signed-config-page` | C3 signed config screen in the served cloud bundle (node 46f71e4) calls this route. |
| `GET` | `/chains` | `EXCLUDED` | `-` | Machine/operator API authenticated with `API_AUTH_TOKEN`, not `ADMIN_AUTH_TOKEN`. |
| `GET` | `/health` | `EXCLUDED` | `-` | Public health check endpoint (non-admin surface; polled by console `#health-pill`). |
| `GET` | `/operator/config` | `EXCLUDED` | `-` | Ported in MCP-C2; operator-container read of latest signed config (`Scope::ConfigRead`). |
| `POST` | `/operator/credential-health` | `EXCLUDED` | `-` | Ported in C6 ingest packet; operator-container credential-health report ingest (`Scope::HeartbeatWrite`), machine API the console does not call. |
