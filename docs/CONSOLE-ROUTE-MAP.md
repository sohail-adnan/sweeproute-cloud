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
| `GET` | `/admin/audit-log` | `GAP` | `-` | 2026-12-31 C5: U0 cloud edition ships shell + console home only; Audit log screen binds this route in packet C5. |
| `GET` | `/admin/credential-health` | `GAP` | `-` | 2026-12-31 C6: route ported from the shadow control plane in this packet; the C6 secret-status screen (node PR 372) binds this route in packet C6, and the cloud login token proof reads it. |
| `GET` | `/admin/deployments` | `GAP` | `-` | 2026-12-31 C4: U0 cloud edition ships shell + console home only; Deployments screen binds this route in packet C4. |
| `PUT` | `/admin/deployments` | `GAP` | `-` | 2026-12-31 C4: U0 cloud edition ships shell + console home only; Deployments screen binds this route in packet C4. |
| `POST` | `/admin/licence/revoke` | `GAP` | `-` | 2026-12-31 C3: U0 cloud edition ships shell + console home only; Licence screen binds this route in packet C3. |
| `GET` | `/admin/operators` | `GAP` | `-` | 2026-12-31 C1: U0 cloud edition ships shell + console home only; Operators screen binds this route in packet C1. |
| `POST` | `/admin/operators` | `GAP` | `-` | 2026-12-31 C1: U0 cloud edition ships shell + console home only; Operators screen binds this route in packet C1. |
| `DELETE` | `/admin/operators/keys` | `GAP` | `-` | 2026-12-31 C2: U0 cloud edition ships shell + console home only; Scoped keys screen binds this route in packet C2. |
| `GET` | `/admin/operators/keys` | `EXCLUDED` | `-` | Ported in MCP-C2; metadata-only key listing for admin/MCP inspection (console does not call it yet). |
| `POST` | `/admin/operators/keys` | `GAP` | `-` | 2026-12-31 C2: U0 cloud edition ships shell + console home only; Scoped keys screen binds this route in packet C2. |
| `GET` | `/admin/policies` | `GAP` | `-` | 2026-12-31 C4: U0 cloud edition ships shell + console home only; Policies screen binds this route in packet C4. |
| `PUT` | `/admin/policies` | `GAP` | `-` | 2026-12-31 C4: U0 cloud edition ships shell + console home only; Policies screen binds this route in packet C4. |
| `DELETE` | `/admin/region-switches` | `EXCLUDED` | `-` | Ported in MCP-C2; cloud half of C42 region control (takes effect on next signed config). |
| `GET` | `/admin/region-switches` | `EXCLUDED` | `-` | Ported in MCP-C2; cloud half of C42 region control (takes effect on next signed config). |
| `PUT` | `/admin/region-switches` | `EXCLUDED` | `-` | Ported in MCP-C2; cloud half of C42 region control (takes effect on next signed config). |
| `POST` | `/admin/signed-config` | `GAP` | `-` | 2026-12-31 C3: U0 cloud edition ships shell + console home only; Licence screen binds this route in packet C3. |
| `GET` | `/chains` | `EXCLUDED` | `-` | Machine/operator API authenticated with `API_AUTH_TOKEN`, not `ADMIN_AUTH_TOKEN`. |
| `GET` | `/health` | `EXCLUDED` | `-` | Public health check endpoint (non-admin surface; polled by console `#health-pill`). |
| `GET` | `/operator/config` | `EXCLUDED` | `-` | Ported in MCP-C2; operator-container read of latest signed config (`Scope::ConfigRead`). |
| `POST` | `/operator/credential-health` | `EXCLUDED` | `-` | Ported in C6 ingest packet; operator-container credential-health report ingest (`Scope::HeartbeatWrite`), machine API the console does not call. |
