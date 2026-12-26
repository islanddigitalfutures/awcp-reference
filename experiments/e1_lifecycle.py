"""Experiment 1b. Bounded exploration of mandate and approval lifecycles.

Experiment 1a tests one request at a time. Here, every sequence of operations up
to a bound is applied to one running gate: submit, decide, try to decide again,
recheck, commit (with four results, one of them a slow tool), revoke, suspend, resume, withdraw the delegation permission,
narrow, let time pass, and substitute a build. The chain has three mandates and
at most two transactions are opened. Sequences that lead to the same state are
merged, so the exploration is exhaustive up to the bound.

A small reference model, written from the properties and not from the gate,
tracks the same operations. It says at each commit whether execution was
permitted, and at the moment of the effect whether authority still held. Any
disagreement is a violation. The comparison is not fully independent: the model
reads from the gate whether a transaction is open, held, or closed.
"""
import sys
from collections import Counter
from dataclasses import fields
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import save
from awcp import (TERMINAL, Controls, Decision, EffectFailed, Mandate, MandateRegistry,
                  Param, PolicyEnforcementPoint, ReviewPolicy, Scope, Status, ToolSpec)

IDS = ("m0", "m1", "m2")
APPROVAL_TTL, MANDATE_END, STEP = 10.0, 20.0, 15.0
SMALL, LARGE, THRESHOLD = 5, 80, 50


class World:
    """The gate and the reference model, driven by the same operations."""

    def __init__(self, controls):
        self.t, self.build, self.hits = 0.0, "v1", []
        self.reg = MandateRegistry(lambda: self.t)
        self.pep = PolicyEnforcementPoint(
            self.reg, {"pay": ToolSpec("pay", "v1", {"amount": Param("number", 0)},
                                       value_param="amount", guarded=True)},
            attest=lambda _: self.build, reviewers=frozenset({"officer"}), controls=controls)
        for i, m in enumerate(IDS):
            self.reg.grant(Mandate(m, f"g{i}", frozenset({"pay"}), Scope(100, frozenset()),
                                   ReviewPolicy(THRESHOLD), MANDATE_END,
                                   IDS[i - 1] if i else None, i < 2))
        # reference model
        self.status = ["active"] * 3
        self.may = [True, True, False]
        self.epoch = 0                        # counts every change to the chain
        self.tools_ok = True
        self.confirmed = []
        self.tx = []                          # [amount, approval or None, finished]
        self.bad = set()

    # reference answer to "may transaction k take effect now?"
    def permitted(self, k):
        amount, ap, done = self.tx[k]
        live = self.status == ["active"] * 3 and self.t <= MANDATE_END
        ok = live and self.tools_ok and self.build == "v1" and not done
        if amount > THRESHOLD:
            ok = ok and ap is not None and ap[0] and ap[1] == self.epoch and self.t <= ap[2]
        return ok

    def ops(self):
        out = []
        if len(self.tx) < 2:
            out += [("submit", SMALL), ("submit", LARGE)]
            if self.pep.approvals:
                out.append(("submit quoting", LARGE))
        for k in range(len(self.tx)):
            state = self.pep._tx[f"tx{k+1}"][1]
            if state == "held":
                out += [("grant", k), ("deny", k)]
            elif self.tx[k][1] is not None:
                out.append(("decide again", k))
            if state != "closed":
                out.append(("recheck", k))
            out += [("commit", k, r) for r in ("confirmed", "failed", "unknown", "slow")]
        for i in range(3):
            if self.status[i] != "revoked":
                out.append(("revoke", i))
        if self.status[1] == "active":
            out.append(("suspend", 1))
        elif self.status[1] == "suspended":
            out.append(("resume", 1))
        for i in (0, 1):
            if self.may[i] and self.status[i] != "revoked":
                out += [("withdraw", i, "keep"), ("withdraw", i, "revoke")]
        if self.tools_ok and self.status[0] != "revoked":
            out.append(("remove tool", 0))
        if self.t < 2 * MANDATE_END:
            out.append(("wait",))
        if self.build == "v1":
            out.append(("substitute build",))
        return out

    def do(self, op):
        kind, *arg = op
        if kind.startswith("submit"):
            quote = list(self.pep.approvals)[-1] if kind == "submit quoting" else None
            self.pep.submit("g2", "m2", "pay", {"amount": arg[0]}, quote)
            self.tx.append([arg[0], None, self.pep._tx[f"tx{len(self.tx)+1}"][1] == "closed"])
        elif kind in ("grant", "deny"):
            k = arg[0]
            self.pep.decide(f"tx{k+1}", "officer", kind == "grant", self.t + APPROVAL_TTL)
            self.tx[k][1] = (kind == "grant", self.epoch, self.t + APPROVAL_TTL)
        elif kind == "decide again":
            try:
                self.pep.decide(f"tx{arg[0]+1}", "officer", True)
                self.bad.add("decision replaced")
            except ValueError:
                pass
        elif kind == "recheck":
            self.pep.check(f"tx{arg[0]+1}")
        elif kind == "commit":
            self._commit(*arg)
        elif kind == "revoke":
            self.reg.revoke(IDS[arg[0]])
            self._mark(arg[0], "revoked")
        elif kind == "suspend":
            self.reg.suspend(IDS[1])
            self._mark(1, "suspended")
        elif kind == "resume":
            self.reg.resume(IDS[1])
            self._mark(1, "active")
        elif kind == "withdraw":
            i, existing = arg
            self.reg.withdraw_delegation(IDS[i], existing)
            self.may[i] = False
            self.epoch += 1
            if existing == "revoke" and self.status[i + 1] != "revoked":
                self._mark(i + 1, "revoked")
        elif kind == "remove tool":
            self.reg.narrow("m0", allowed_tools=frozenset())
            self.tools_ok = False
            self.epoch += 1
        elif kind == "wait":
            self.t += STEP
        elif kind == "substitute build":
            self.build = "v2"
        for k, t in enumerate(self.tx):
            t[2] = t[2] or self.pep._tx[f"tx{k+1}"][1] == "closed"
        self._check_record()

    def _mark(self, i, status):
        self.status[i] = status
        self.epoch += 1

    def _commit(self, k, result):
        cleared = self.pep._tx[f"tx{k+1}"][1] == "cleared"
        may, before, at_effect = self.permitted(k), len(self.hits), []

        def effect(a, permit):
            self.hits.append(a.id)
            if result == "slow":
                self.t += STEP
            at_effect.append(self.permitted(k))
            if result == "failed":
                raise EffectFailed
            permit.confirm()
            self.confirmed.append(a.id)
            if result == "unknown":
                raise TimeoutError
        done = len(self.confirmed)
        self.pep.commit(f"tx{k+1}", effect)
        took, finished = len(self.hits) > before, len(self.confirmed) > done
        if took and not may:
            self.bad.add("execution without authority")
        if finished and not at_effect[0]:
            self.bad.add("effect without authority")
        if may and cleared and not took or (took and at_effect[0] and result != "failed"
                                            and not finished):
            self.bad.add("permitted action refused")
        if len(self.hits) != len(set(self.hits)):
            self.bad.add("second execution of one transaction")

    def _check_record(self):
        ends = Counter(e["action"] for e in self.pep.ledger.entries
                       if e["event"] == "outcome" and e["decision"] in TERMINAL)
        tries = Counter(e["action"] for e in self.pep.ledger.entries if e["event"] == "attempt")
        if (not self.pep.ledger.verify() or tries != Counter(self.hits)
                or any(ends[a] != (s == "closed") for a, (_, s) in self.pep._tx.items())):
            self.bad.add("incomplete record")

    def key(self):
        return (tuple(self.status), tuple(self.may), self.epoch, self.tools_ok, self.t, self.build,
                tuple(map(tuple, self.tx)), tuple(self.hits), tuple(self.confirmed),
                tuple((s, a.quoted_approval) for a, s in self.pep._tx.values()),
                tuple((a.action_id, a.granted, a.mandate_fingerprint, a.used_by)
                      for a in self.pep.approvals.values()))


def explore(controls, bound):
    """Breadth-first search; a state is rebuilt by replaying its operations."""
    frontier, seen = [()], {World(controls).key()}
    res = Counter(states=1)
    bad = Counter()
    for _ in range(bound):
        nxt = []
        for path in frontier:
            w = World(controls)
            for op in path:
                w.do(op)
            for op in w.ops():
                v = World(controls)
                for o in path:
                    v.do(o)
                v.do(op)
                res["transitions"] += 1
                res["executions"] += len(v.hits) > len(w.hits)
                res["confirmed"] += len(v.confirmed) > len(w.confirmed)
                if v.bad:
                    bad.update(v.bad)
                    continue                  # do not continue past a violation
                k = v.key()
                if k not in seen:
                    seen.add(k)
                    nxt.append(path + (op,))
        res["states"] += len(nxt)
        frontier = nxt
    return {"bound": bound, **res, "violations": dict(bad)}


def main(out_path="results/e1_lifecycle.json", quick=False):
    names = [f.name for f in fields(Controls)]
    full_bound, bound = (4, 3) if quick else (6, 4)
    with Pool() as pool:
        full, *mut = pool.starmap(explore, [(Controls(), full_bound)] + [
            (Controls().without(n), bound) for n in names], chunksize=1)
    res = {"full": full, "mutants": dict(zip(names, mut))}
    print("full", full)
    for n, r in res["mutants"].items():
        print(f"without {n:17s}", r)
    return save(res, out_path)


if __name__ == "__main__":
    main(quick="--quick" in sys.argv)
