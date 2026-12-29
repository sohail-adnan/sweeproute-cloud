# RBAC Role Matrix — Cloud Mirror Note (Item K)

The full role matrix lives in the node repo
(`docs/RBAC-ROLE-MATRIX.md` in `sweeproute-node`). This note
records the cloud-relevant part: the three levels as the cloud
control plane sees them, and the wallet mirror boundaries.

## Levels

| Level | Who | Reach |
|---|---|---|
| PLATFORM | Named platform admins (`AdminIdentity`, must be named) | Across operators, **only** through the named-admin audited paths. Every wallet policy write records the real admin actor in the audit log. |
| OPERATOR (tenant owner) | An operator key identity (`Identity`: operator id from the key row, never from a request body) | Its own tenant only: itself plus its merchants. `require_self` refuses any cross-operator access. |
| MERCHANT | A merchant inside one operator's tenant | No cloud identity of its own. Merchants appear in the cloud only as the merchant segment of mirror keys and signed policies, always under their operator. |

## Wallet mirror boundaries (`shadow/src/wallet_mirror`)

Mirror rows are keyed `operator / merchant-or-operator / wallet`,
so two merchants of one operator never collide, and an
operator-scope row can never be confused with a merchant-scope
one.

- **Ingest** (`ingest_wallet_health`): an operator key needs the
  heartbeat-write scope and can report only its own wallets
  (`require_self`). Health never overwrites cloud policy state.
- **Operator view** (`list_wallets_for_operator`, added in
  Item K): the caller needs the config-read scope and must be
  the operator it asks for. It returns that operator's rows
  only — his own wallets plus his merchants' wallets. A
  cross-operator read is refused with the store's existing
  fail-closed `Forbidden`. Before Item K the mirror had **no**
  operator-scoped read at all; the only list was the
  cross-operator admin one. That gap is the disagreement this
  change fixes.
- **Platform view and policy writes** (`list_wallets`,
  `set_wallet_limit`, `set_wallet_paused`): named admins only,
  each write audited with the admin's real id, bumping the
  per-wallet policy epoch. The emitted `SignedWalletPolicy`
  carries limit + pause only, binds on the node only when its
  merchant scope matches the registry entry exactly, and never
  carries a secret, key or fund field — the mirror holds
  identifiers and status only.

## Tests

`shadow/src/wallet_mirror/tests.rs`:

- `operator_mirror_view_shows_only_its_own_tenant` — an
  operator's view contains his own and his merchants' wallets
  and no other operator's rows; cross-operator reads and
  missing-scope reads are refused; the named-admin list still
  sees all rows through the audited platform path.
- The pre-existing mirror tests cover scope-matched policy
  binding, epoch monotonicity, and ingest self-rules.
