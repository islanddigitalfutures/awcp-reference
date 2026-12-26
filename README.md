# AWCP reference implementation

Reference implementation and evaluation code for the **Algorithmic Wakalah Control
Plane (AWCP)**, a policy layer that mediates the actions of AI agents. It translates
five elements of the Islamic law of agency (wakalah) into runtime controls: a bounded
mandate, a trust-and-liability allocation, containment of unauthorized acts,
revocation, and non-expanding sub-delegation.

It accompanies the paper by Mohamed Shareef and Ismail Nizam, which extends their
IEEE ICCA 2026 conference paper.

> **Scope.** This is research code. It shows that the rules behave as specified under
> scripted agents and stated assumptions. It is not a production gateway, it does not
> show that a deployment is safe, and it does not settle any question of fiqh.

## Run it

Python 3.10 or later. The gate and the experiments need no other packages and no installation.
Download or clone the repository, and run these commands in its folder:

    python -m unittest discover -s tests     # 70 tests, under a minute
    python run_all.py --quick                # every experiment on small samples, about a minute
    python run_all.py                        # every number in the paper, see REPRODUCIBILITY.md
    python run_all.py --only e3,e4 out       # selected experiments, into the folder `out`

Figures need matplotlib and numpy (`pip install matplotlib numpy`):

    python scripts/make_figures.py           # results/*.json -> figures/*.png
    python scripts/make_tables.py            # results/*.json -> Markdown tables

## What is here

| Path | Content |
|---|---|
| `awcp/core.py` | Algorithm 1: mandate registry, enforcement point, approval register, hash-chained ledger |
| `awcp/assessment.py` | Incident responsibility assessment, and reconstruction of facts from records |
| `experiments/e1_conformance.py` | Exhaustive check of seven properties, with and without each control |
| `experiments/e1_lifecycle.py` | Every short sequence of operations, against a reference model |
| `experiments/e2_threats.py` | Twelve threats, two deployments, baselines, ablations, reviewer error |
| `experiments/e3_revocation.py` | Actions that take effect after revocation, by enforcement design |
| `experiments/e4_evidence.py` | Which evidence the incident assessment needs, and incidents rebuilt from records |
| `experiments/e5_latency.py` | Cost of a decision |
| `experiments/e6_reviewers.py` | Capacity of the reviewing office |
| `docs/specification.md` | Trust boundary, properties, contract of guarded tools, records, and assumptions |
| `results/`, `figures/` | The results and figures reported in the paper |
| `CHECKSUMS.txt` | SHA-256 of the archived result files |

## A minimal example

```python
import time
from awcp import *

registry = MandateRegistry(clock=time.time)
tools = {"pay": ToolSpec("pay", "build-7", {"case": Param(), "amount": Param("number", 0),
                                            "region": Param()},
                         value_param="amount", area_param="region")}
gate = PolicyEnforcementPoint(registry, tools,
                              attest=lambda tool: "build-7",      # measured by the platform
                              reviewers=frozenset({"officer-12"}))
registry.grant(Mandate("M", "agent-1", frozenset({"pay"}),
                       Scope(max_value=1000, areas=frozenset({"north"})),
                       ReviewPolicy(value_threshold=500)))

pay = lambda action: print("paid", action.params["amount"])
out = gate.submit("agent-1", "M", "pay", {"case": "c7", "amount": 800, "region": "north"})
print(out.decision.value, "-", out.reason)                # hold - queued for human review
gate.decide(out.action_id, "officer-12", granted=True)
print(gate.check(out.action_id).decision.value)           # cleared
print(gate.commit(out.action_id, pay).decision.value)     # paid 800, execute
registry.revoke("M")
print(gate.handle("agent-1", "M", "pay",
                  {"case": "c8", "amount": 5, "region": "north"}, pay).reason)
```

## Execution and effect are different things

The gate admits a *call* of a tool. What the call achieves is recorded separately:

| Recorded result | Meaning |
|---|---|
| `execute` | the tool returned, and the effect is taken as confirmed |
| `failed` | the tool guarantees that nothing happened (`EffectFailed`) |
| `unknown` | any other error: a person must reconcile it, and the gate does not retry |

An ordinary tool is called as `effect(action)` while the gate holds the registry lock. A
revocation waits for it, but a mandate may still expire while it runs; the record then
says so. An irreversible tool must be registered with `guarded=True`, and a slow one should be.
Guarded tools are called without the lock and confirm authority as part of their commitment:

```python
def transfer(action, permit):
    draft = prepare(action)      # may take long, but must cause no external effect
    permit.confirm()             # repeats every check, raises AuthorityLapsed if one fails
    draft.commit()               # the effect, at once; the lock is held until the return
```

The gate cannot check that a tool keeps to this order. `docs/specification.md` states the contract.

## Known limits

- The authorization point and the effect are atomic within one process only, by a lock. A
  distributed deployment needs a transaction or a fencing token at the tool.
- Records can be checked only against things held outside the institution: the last hash of the
  ledger, the last hash of the receipt log, and the key of the protected resource. They show
  that nothing covered by those commitments is missing. They cannot show an event that was
  never recorded.
- The gate is as good as its trusted sources: the identity of the caller, the tool
  schemas, the measurement of installed builds, and the provenance service.
- The gate cannot stop an action that is harmful but inside the mandate (T12), or one
  that rests on wrong data that a provider has verified (T11).
- Agents are scripted, not language models. Threat coverage follows from the rules, so
  the results are conformance evidence and not estimates of real attack rates.
- Python cannot hide the state of the gate from code in the same process. Run agents in
  another process.

## License and citation

Apache License 2.0. See `LICENSE`, `NOTICE`, and `CITATION.cff`.
