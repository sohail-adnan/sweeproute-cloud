# Platform fee auto-sweep with exposure cap (item H follow-on)

Accrued platform fees inside an operator's system must not sit
uncollected. This packet adds the trigger and accounting layer
over the existing sweeper; it builds no second sweep engine.

## Unified fee ledger

The wallet registry's fee ledger records both sources of
platform-share accrual against the operator's main wallet, each
record naming its source path (`source` field):

- `fiatAllowancePull` — a fiat fee pulled against the main
  wallet's capped allowance.
- `cryptoSweepAccrual` — the platform share of a crypto sweep,
  accrued in the operator's main wallet.

Accrued-uncollected is the sum of ledger records with no
settlement. A record is marked settled only by a confirmed
sweep, with the sweep transaction reference stored on the
record (`settlement.sweepTxRef`). Settlement is
all-or-nothing over the records accrued at attempt time: a
failed or partial sweep settles nothing.

## Timer and threshold wording (on record)

The node checks accrued fees against the caps on a one-minute
timer. The check is near-continuous; the on-chain sweep is not.
An on-chain sweep runs only when the threshold is reached,
because sweeping per second would burn gas moving dust. The
timer is the backstop that notices the threshold was crossed
and retries a failed sweep; it never sweeps below threshold.

## Caps are signed-config values

`SignedWalletPolicy` carries two new fields, emitted by the
cloud mirror with the identical shape, through the same
signed-config channel and the same per-wallet epoch discipline:

- `feeSweepThresholdMinor` — at or above this accrued amount,
  the timer triggers a sweep to the platform collector (the
  collector address comes from signed config / shared core,
  exactly as the existing sweep split resolves it).
- `feeSweepHardCapMinor` — at or above this accrued amount,
  NEW invoices pause (crypto and fiat alike) until a sweep
  lands; in-flight payments complete.

The caps bind as a pair: both set with a positive threshold at
or below the hard cap, or both null. A half-set or inverted
pair is refused whole on both the cloud write and the node
apply path.

Absent policy = feature disabled: with no signed caps applied,
there is no auto-sweep and no pause. That is the default state.

## State machine (per main wallet)

- `Disabled` — no signed caps. No auto-sweep, no pause.
- `Collecting` — accrual below the threshold. New invoices
  allowed.
- `SweepDue` — accrual at or above the threshold, below the
  hard cap. The timer sweeps; new invoices still allowed.
- `PausedHardCap` — accrual at or above the hard cap
  (including after a failed sweep while accrual kept
  growing). New invoices pause; in-flight payments complete.
  The gate reopens only when a sweep lands and
  accrued-uncollected drops below the hard cap.

## Failure handling

Every sweep attempt — success or failure — is appended to the
sweep-attempt ledger and the registry audit log, naming the
collector and the amount. A failure records the sweeper's
reason verbatim, settles nothing, and is retried by the next
timer tick. Nothing is ever silently dropped or
fake-succeeded: a sweep that returns no transaction reference
is recorded as a failure.

Cloud admins change the caps with the named-admin audited
write `wallet.set_fee_sweep_caps`, following the same pattern
as `wallet.set_limit` / `wallet.pause` / `wallet.unpause`.
