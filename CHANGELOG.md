# Changelog

## 1.0.0

First public version. Earlier versions were internal drafts and were not published. Changes
from the first draft:

- The gate reads the value, area, build, provenance, and eligibility of an action from
  trusted components. The draft accepted them from the agent.
- Parameters are validated against a typed schema. Non-finite, negative, wrongly typed,
  missing, and undeclared values are rejected.
- Approvals are registered by the gate, bound to one transaction, and given only by a
  reviewer on the roster. The draft accepted an approval object from the caller.
- The final step repeats every condition, including eligibility for review, and refuses a
  transaction that was not cleared.
- An attempt is recorded before the effect. Failed and unknown results are recorded.
- Withdrawing the permission to delegate requires a stated choice about existing
  delegations. `narrow` can no longer widen a mandate, and a revoked mandate is final.
- A clock must be given. The draft defaulted to a constant, under which nothing expired.
- The authorization point and the effect share a lock with revocation. Guarded tools confirm
  authority at the moment they commit, so an expiry during a slow call stops the effect.
- A denial ends a transaction at once, and no decision can replace an earlier one.
- `narrow` tests and applies a change under one lock, so concurrent calls cannot widen.
- Incident reconstruction uses the mandate named in the receipt, matches the receipt fully to
  the recorded attempt, includes provenance, and checks that an approval preceded the attempt.
- An irreversible tool must be guarded; any other registration is refused. A permit works once,
  in the call that it was given to.
- The protected resource keeps a numbered, linked, and sealed receipt log with a commitment of
  its own. An omitted, duplicated, reordered, or truncated receipt is detected. Before, leaving
  out the receipt of a first call could hide that the call was repeated.
- Which attempt spent which approval is read from the ledger, not from the approval register.
- The reviewer deadline applies to the decision and not to the start of the review.
- New experiments: lifecycle exploration, reconstruction of incidents from records, and
  reviewer capacity.
