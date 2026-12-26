# Specification

## Trust boundary

An agent supplies a tool name, parameters, the mandate it relies on, and optionally
the identifier of an approval. Everything else is supplied by a trusted component.

| Fact | Source | In the code |
|---|---|---|
| Holder identity | authenticated channel | `agent` argument of `submit` |
| Value, area, validity of parameters | registered tool schema | `ToolSpec`, `Param` |
| Effect class | tool register | `ToolSpec.effect_class` |
| Installed build | platform measurement | `attest` |
| Provenance of an input record | data provider | `verified` |
| Eligibility for review | mandate | `ReviewPolicy.never` |
| Approval | register held by the gate | `decide` |
| Time | one clock, which must be given | `MandateRegistry(clock)` |

Compromise of these components, of the gate, or of its storage is out of scope. So is
any path to a tool that does not pass the gate.

## Properties

`a` is a transaction and `t` its *authorization point*, the last instant at which the gate
reads the conditions. Exec(a, t) means that the gate admits a call of the tool. `M` is the
effective mandate, `m_i` the mandates of the chain from the originating one down, auth(m_i)
the authority of m_i after intersection with its ancestors, and `R` the approval register.

- **P1** Exec(a, t) => every m in chain(a) is live at t
- **P2** Exec(a, t) => valid(a) and a in scope(M, t)
- **P3** Exec(a, t) and reserved(a, M, t) => some r in R approves a under M at t
- **P4** |Exec(r)| <= 1 for every approval r, and |Exec(a)| <= 1
- **P5** auth(m_i, t) is a subset of auth(m_{i-1}, t), and no execution leaves any of them.
  A stored child mandate may be nominally wider than its parent; its effective authority is not.
- **P6** closed(a) => exactly one final outcome of a in an intact ledger; every execution is
  preceded by a recorded attempt
- **P7** a compliant and cleared request is admitted to execution, while the trusted
  components are available. Whether the tool then succeeds is a separate matter.

Exec is admission, not completion. Effect(a, t_e) is the completion of a protected effect at
t_e. The stronger requirement, Effect(a, t_e) => Authorized(a, t_e), is *conditional*: it holds
for a guarded tool that honors the contract below, and it is not a property of arbitrary tools.

These are statements against which the code is tested, by enumeration and by bounded
exploration. They have not been proved. The reference model of the exploration has its own
decision logic, but it reads from the gate whether a transaction is open, held, or closed.

## Authorization point

| Tool | Authorization point | Between it and the effect |
|---|---|---|
| ordinary | step 11, before the call | no revocation can take effect; time passes, so an expiry can |
| `guarded=True` | `permit.confirm()`, inside the call | nothing, if confirmation is part of the commitment |

A revocation is *requested* when `revoke` is called and *takes effect* when it returns.

**An irreversible tool must be guarded.** `ToolSpec` refuses any other registration, in every
configuration. The ablations do not relax this rule. Where revalidation is switched off,
`confirm` checks nothing, which is the point of that ablation.

### Contract of a guarded tool

1. Before `confirm`, the tool only prepares. It causes no protected external effect.
2. `confirm` is called once, as part of the commitment. Any delay between the two reopens the
   gap: the lock stops a revocation, but not the clock.
3. If `confirm` raises `AuthorityLapsed`, the tool causes no effect.

The gate enforces what it can see. A permit works once, in the thread of the call it was given
to, and not after that call or after a failed confirmation. A second `confirm` gives the result
`unknown`. If authority ends between confirmation and return, the record says so. The gate
cannot see whether the tool kept terms 1 and 2, so the guarantee rests on the tool.

One experiment calls a reversible, unguarded tool without the lock (`atomic=False`, in E3 only),
to show what the lock prevents.

## Life of a transaction

    submit -> cleared -> commit -> confirmed | failed | unknown
           -> held -> decide -> denied (closed at once)
                             -> decided -> check -> cleared | held (a new round) | rejected
           -> rejected

- One round of review takes one decision. A decision is never replaced. A new round opens
  only if `check` finds that the approval has expired or that the mandate or tool changed.
- An approval belongs to one transaction, one content, one tool build, and one state of
  the mandate chain. Step 12 *reserves* it for that transaction and records the attempt. From
  then on it is *spent*, whatever the result. The check that a guarded tool repeats accepts the
  approval reserved for its own transaction, and no other transaction can use it.
- `failed` means that the tool guarantees that nothing happened (`EffectFailed`). Any
  other exception gives `unknown`. The gate never repeats an action.
- Withdrawing the permission to delegate requires a choice: `keep` ends the permission
  for the future, `revoke` also ends existing delegations. Revoking a mandate always
  ends the authority of every descendant.

## Records

- **Integrity** (the content has not changed). Each mandate version, approval, provenance
  statement, alert, and the baseline leave a digest in the ledger.
- **Completeness** (every entry covered by a trusted commitment is present). The digests are in
  order, so an omitted, repeated, or reordered record is detected.
- **Authenticity** (the stated party produced it). The ledger cannot vouch for itself, since
  it could be rebuilt.

Receipts are written by the protected resource and not by the gate, so they have a commitment
of their own. `ReceiptLog` numbers each receipt, links it to the one before, and seals it. Its
last hash is deposited outside the institution. `receipt_faults` names what is wrong with a log:
altered, missing, duplicated, out of order, or an end that differs from the commitment.

An assessor must therefore hold three things from outside (`Trust`): the last hash of the
ledger, the last hash of the receipt log, and the key of the resource. The shared key is a
simplification; institutions would use signatures.

Completeness is relative to these commitments. It does not show that every event was recorded
in the first place, or that a record was true when it was made.

`reconstruct` accepts an effect as authorized only if the receipt agrees with one recorded
attempt in transaction, holder, mandate, parameters, and build, and no earlier receipt used
the same attempt. With `trust`, any record that fails screening counts as missing, and which
attempt spent which approval is read from the ledger and not from the approval register. Where
the evidence does not settle a condition, the answer is `None` and not a guess.

## Assumptions of the simulations

| Experiment | Assumed |
|---|---|
| E2 | reviewer approves 5% of harmful held actions, refuses 2% of legitimate ones |
| E3 | 2 proposals per second; mean notice delay 2 s per hop; mean 0.2 s from check to effect; one registry outage per hour, 30 s on average |
| E6 | 10 minutes per review; 60 minutes to a decision; 5% of held actions harmful; miss rate constant at 5%, or rising with the queue towards 25% or 50% |

None of these is an estimate of practice.
