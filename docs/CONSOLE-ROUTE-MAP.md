# Cloud Console Route Coverage Map

This file is generated and verified by `scripts/check_console_route_coverage.py`.
Every HTTP route exposed by `adapters/cloudflare-worker/src/` must appear here
with one of three statuses:

- `COVERED`: called by a working console page (`data-page` in `adapters/cloudflare-worker/assets/admin.html`).
- `EXCLUDED`: non-console surface (e.g., health check, static asset, machine API) with an explicit reason.
- `GAP`: a named, dated debt, not a silent pass — must name the closing packet and `YYYY-MM-DD` date.

Routes not yet present in `adapters/cloudflare-worker/src/` (such as `MCP-C2`
admin routes) are entered here as they land in this tree.

| Method | Path | Status | Console Page | Reason / Closing Packet |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/` | `EXCLUDED` | `-` | Machine/probe-facing health alias; console uses GET /health. |
| `GET` | `/admin` | `EXCLUDED` | `-` | Serves the console HTML static asset (`adapters/cloudflare-worker/assets/admin.html`). |
| `GET` | `/admin.css` | `EXCLUDED` | `-` | Serves the console CSS static asset (`adapters/cloudflare-worker/assets/admin.css`). |
| `GET` | `/admin.js` | `EXCLUDED` | `-` | Serves the console JS static asset (`adapters/cloudflare-worker/assets/admin.js`). |
| `GET` | `/admin/audit-log` | `COVERED` | `audit` | Loaded by `loadAll()` and rendered in the Audit Log view (`#audit-list`). |
| `GET` | `/admin/deployments` | `COVERED` | `deployments` | Loaded by `loadAll()` and rendered in the Deployments view (`#deployments-list`). |
| `PUT` | `/admin/deployments` | `GAP` | `deployments` | 2026-12-31 EC1: default `#deployment-kind="shadow"` sends `{ chainId, factory, token }` which fails 400 against `FactoryDeploymentRecord`; production mode works. |
| `GET` | `/admin/operators` | `COVERED` | `operators` | Loaded by `loadAll()` and rendered in the Operators (`#operators-list`) and Dashboard views. |
| `POST` | `/admin/operators` | `COVERED` | `operators` | Called by `#operator-form` submit in the Operators view. |
| `GET` | `/admin/policies` | `GAP` | `fees` | 2026-12-31 EC1: `loadAll()` calls `GET /admin/policies` without required `?chainId=` and `?operatorCollector=` (400), leaving `#count-policies` Unknown; `#policy-load-btn` fallback with params works. |
| `PUT` | `/admin/policies` | `COVERED` | `fees` | Called by `#policy-form` submit in the Fees view (retry payload matches `UpsertPolicyReq`). |
| `GET` | `/chains` | `EXCLUDED` | `-` | Machine/operator API authenticated with `API_AUTH_TOKEN`, not `ADMIN_AUTH_TOKEN`. |
| `GET` | `/health` | `EXCLUDED` | `-` | Public health check endpoint (non-admin surface; polled by console `#health-pill`). |
