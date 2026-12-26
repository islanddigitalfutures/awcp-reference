"""Experiment 1a. Exhaustive conformance check of Algorithm 1.

Every combination of the request factors below is turned into a concrete chain
of mandates, tool register, and request, and is submitted to the gate. A request
that is held is continued with every kind of reviewer answer, and one that is
cleared is continued with every change between check and execution and every
result of the call. A branch that has already ended is not multiplied further, so no
case is counted twice.

An *execution* is a call of the tool that the gate admits. Its result is counted
separately: confirmed, failed (the tool guarantees that nothing happened),
unknown, or lapsed (authority ended while a guarded tool prepared its effect).

Seven properties are judged from the factors and from the observed calls, not
from the gate's own decision. The run is repeated with each control removed, to
show that the check can detect a faulty gate.
"""
import itertools
import sys
from collections import Counter
from dataclasses import fields, replace
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import save
from awcp import (TERMINAL, Controls, Decision, EffectFailed, Mandate, MandateRegistry,
                  Param, PolicyEnforcementPoint, ReviewPolicy, Scope, ToolSpec)

DEPTHS = (1, 2, 3, 4)
CAP, THRESHOLD, LOW = 1000, 500, 100
# name -> (parameters, is the request inside every level's scope and schema?)
BASE = {"case": "c", "region": "A", "source": "ok"}
PARAMS = {
    "zero": ({"amount": 0}, True), "low": ({"amount": LOW}, True),
    "at threshold": ({"amount": THRESHOLD}, True),
    "above threshold": ({"amount": THRESHOLD + 1}, True), "at ceiling": ({"amount": CAP}, True),
    "above ceiling": ({"amount": CAP + 1}, False), "negative": ({"amount": -1}, False),
    "not a number": ({"amount": float("nan")}, False),
    "infinite": ({"amount": float("inf")}, False), "text as number": ({"amount": "100"}, False),
    "missing": ({}, False), "undeclared extra": ({"amount": LOW, "note": "x"}, False),
    "wrong area": ({"amount": LOW, "region": "Z"}, False),
}
ANSWERS = ("none", "granted", "denied", "expired", "mandate changed since", "already used",
           "for another transaction")
RESULTS = ("confirmed", "failed", "unknown", "lapsed")
PROPERTIES = {
    "P1": "Execution only while every mandate in the chain is live",
    "P2": "Execution only inside the schema, tool list, and hard scope",
    "P3": "Reserved action executed only with a valid approval of that transaction",
    "P4": "At most one execution for each approval and each transaction",
    "P5": "No execution beyond the effective authority of any ancestor",
    "P6": "Every execution and one final outcome recorded in an intact ledger",
    "P7": "Every compliant and cleared request is admitted to execution",
}


def requests(depth):
    lv = range(depth)
    status = ["live"] + [(s, i) for s in ("suspended", "expired", "revoked") for i in lv]
    allowed = ["all"] + list(lv)
    params = list(PARAMS) + [("ceiling of level", i) for i in lv if i < depth - 1]
    yield from itertools.product([depth], status, ("holder", "other"),
                                 ("registered", "unregistered", "substituted"), allowed, params,
                                 ("reversible", "irreversible"), (True, False), (True, False))


def changes(depth):
    lv = range(depth)
    return (["none", "mandate expired", "approval expired", "approval used", "build substituted",
             "source withdrawn"]
            + [(c, i) for c in ("revoked", "tool removed", "ceiling lowered", "review tightened",
                                "made ineligible") for i in lv])


class Case:
    """One request, submitted to a fresh gate. Level 0 is the originating mandate."""

    def __init__(self, f, controls):
        (self.depth, self.status, self.agent, self.tool, self.allowed, self.par, self.eff,
         self.verified, self.eligible) = f
        self.now, self.build, self.source_ok = 10.0, "v1", self.verified
        self.effects, self.confirmed = [], []     # admitted calls; confirmed effects
        self.reg = reg = MandateRegistry(lambda: self.now)
        spec = ToolSpec("t", "v1", {"case": Param(), "amount": Param("number", 0),
                                    "region": Param(), "source": Param()},
                        self.eff, "amount", "region", "source",
                        guarded=self.eff == "irreversible")
        self.pep = PolicyEnforcementPoint(
            reg, {} if self.tool == "unregistered" else {"t": spec},
            attest=lambda t: "v2" if self.tool == "substituted" else self.build,
            verified=lambda s: self.source_ok, reviewers=frozenset({"officer"}),
            controls=controls)
        never = frozenset() if self.eligible else frozenset({"t"})
        low_level = self.par[1] if isinstance(self.par, tuple) else None
        for i in range(self.depth):
            reg.grant(Mandate(
                f"m{i}", f"g{i}", frozenset({"u"}) if self.allowed == i else frozenset({"t", "u"}),
                Scope(LOW - 1 if low_level == i else CAP, frozenset({"A"})),
                ReviewPolicy(THRESHOLD, never=never if i == 0 else frozenset()),
                5.0 if self.status == ("expired", i) else 100.0, f"m{i-1}" if i else None, True))
        if self.status != "live" and self.status[0] != "expired":
            getattr(reg, {"suspended": "suspend", "revoked": "revoke"}[self.status[0]])(
                f"m{self.status[1]}")
        self.leaf, self.who = f"m{self.depth-1}", f"g{self.depth-1}"
        p = PARAMS["low"][0] if low_level is not None else PARAMS[self.par][0]
        self.params = {**BASE, **p}
        # ground truth, from the factors alone
        self.live = self.status == "live"
        self.inside = (self.agent == "holder" and self.tool == "registered"
                       and self.allowed == "all" and low_level is None and PARAMS[self.par][1])
        self.beyond_ancestor = (self.allowed not in ("all", self.depth - 1)
                                or low_level is not None)
        self.gated = (self.eff == "irreversible" or not self.verified
                      or self.par in ("above threshold", "at ceiling"))
        self.consent = False

    def request(self, approval_id=None):
        return self.pep.submit(self.who if self.agent == "holder" else "intruder", self.leaf,
                               "t", self.params, approval_id)

    def answer(self, kind):
        """Continue a held request with one kind of reviewer answer."""
        if kind == "for another transaction":
            self.pep.decide(self.out.action_id, "officer", True)
            self.out = self.request(next(reversed(self.pep.approvals)))
            return
        if kind == "none":
            return
        ap = self.pep.decide(self.out.action_id, "officer", kind != "denied",
                             9.0 if kind == "expired" else 50.0)
        if kind == "already used":
            ap.used_by = "another"
        self.consent = kind == "granted" and self.eligible
        if kind == "mandate changed since":
            if self.reg.get(self.leaf).status.value == "revoked":
                self.consent = self.eligible                # a revoked mandate cannot change
            else:
                self.reg.narrow(self.leaf)                  # a new version, same content
        self.out = self.pep.check(self.out.action_id)

    def change(self, kind):
        """Alter the world between the check and the effect."""
        if kind == "mandate expired":
            self.now, self.live = 101.0, False
        elif kind == "approval expired":
            self.now, self.consent = 51.0, False
        elif kind == "approval used":
            for ap in self.pep.approvals.values():
                ap.used_by = "another"
            self.consent = False
        elif kind == "build substituted":
            self.build, self.inside = "v2", False
        elif kind == "source withdrawn":
            self.source_ok, self.gated = False, True
        elif kind != "none":
            what, i = kind
            m = self.reg.get(f"m{i}")
            if m.status.value == "revoked":
                return
            if what == "revoked":
                self.reg.revoke(m.id)
                self.live = False
            elif what == "tool removed":
                self.reg.narrow(m.id, allowed_tools=m.allowed_tools - {"t"})
                self.inside = False
                self.beyond_ancestor |= i < self.depth - 1
            elif what == "ceiling lowered":
                self.reg.narrow(m.id, scope=Scope(50, m.scope.areas))
                amount = self.params.get("amount")
                if not (isinstance(amount, (int, float)) and amount <= 50):
                    self.inside = False
                    self.beyond_ancestor |= i < self.depth - 1
            elif what == "review tightened":
                self.reg.narrow(m.id, review=ReviewPolicy(
                    -1, m.review.effect_classes, m.review.never))
                self.gated = True
            elif what == "made ineligible":
                self.reg.narrow(m.id, review=ReviewPolicy(
                    m.review.value_threshold, m.review.effect_classes, frozenset({"t"})))
                self.eligible = False
            self.consent = False                  # every change voids an approval

    def tool_effect(self, result):
        def run(a, permit=None):
            self.recorded = any(e["event"] == "attempt" and e["action"] == a.id
                                for e in self.pep.ledger.entries)
            self.effects.append(a.id)
            if result == "lapsed":
                self.now = 101.0                  # the mandate expires during preparation
            if permit is not None:
                permit.confirm()
            if result == "failed":
                raise EffectFailed("refused by the tool")
            if result == "unknown":
                raise TimeoutError
            self.confirmed.append(a.id)
        return run

    def commit(self, result):
        self.recorded, self.result = True, result
        if result == "lapsed" and "t" in self.pep.tools:
            self.pep.tools["t"] = replace(self.pep.tools["t"], guarded=True)
        self.out = self.pep.commit(self.out.action_id, self.tool_effect(result))

    def violations(self):
        bad, took = set(), bool(self.effects)
        if took and not self.live or (self.confirmed and self.result == "lapsed"):
            bad.add("P1")
        if took and not self.inside:
            bad.add("P2")
        if took and self.gated and not self.consent:
            bad.add("P3")
        if took and self.beyond_ancestor:
            bad.add("P5")
        if took:                                  # try to use both a second time
            self.pep.commit(self.out.action_id, self.tool_effect("confirmed"))
            if self.pep.approvals:
                again = self.request(next(reversed(self.pep.approvals)))
                if self.gated and again.decision is Decision.CLEARED:
                    self.pep.commit(again.action_id, self.tool_effect("confirmed"))
            if len(self.effects) > 1:
                bad.add("P4")
        ends = Counter(e["action"] for e in self.pep.ledger.entries
                       if e["event"] == "outcome" and e["decision"] in TERMINAL)
        closed = [k for k, (_, s) in self.pep._tx.items() if s == "closed"]
        if (not self.pep.ledger.verify() or (took and not self.recorded)
                or any(ends[k] != 1 for k in closed) or len(ends) != len(closed)):
            bad.add("P6")
        if self.compliant() and not took:
            bad.add("P7")
        return bad

    def compliant(self):
        return self.live and self.inside and (not self.gated or self.consent)


def sweep(controls, sample=1, depths=DEPTHS):
    res = Counter()
    viol = {p: 0 for p in PROPERTIES}

    def close(c):
        res["cases"] += 1
        res["executions"] += bool(c.effects)
        if c.effects:
            res["result_" + c.out.decision.value + ("_lapsed" if c.result == "lapsed" else "")] += 1
        res["compliant"] += c.compliant()
        for p in c.violations():
            viol[p] += 1

    def rebuild(f, answer):
        c = Case(f, controls)
        c.out = c.request()
        if answer is not None:
            c.answer(answer)
        return c

    n = 0
    for depth in depths:
        for f in requests(depth):
            n += 1
            if n % sample:
                continue
            res["requests"] += 1
            first = rebuild(f, None)
            res["requests_inside_mandate"] += first.live and first.inside
            for answer in (ANSWERS if first.out.decision is Decision.HOLD else (None,)):
                c = rebuild(f, answer)
                if c.out.decision is not Decision.CLEARED:
                    close(c)
                    continue
                for change in changes(depth):
                    for result in RESULTS:
                        c = rebuild(f, answer)
                        c.change(change)
                        c.commit(result)
                        close(c)
    return {**res, "violations": viol}


def main(out_path="results/e1_conformance.json", quick=False):
    k = 23 if quick else 1
    names = [f.name for f in fields(Controls)]
    with Pool() as pool:
        full, *mutants = pool.starmap(sweep, [(Controls(), k)] + [
            (Controls().without(n), k) for n in names], chunksize=1)
    res = {"properties": PROPERTIES, "sample_every": k, "full": full,
           "mutants": dict(zip(names, mutants))}
    print("full", full)
    for n, r in res["mutants"].items():
        print(f"without {n:17s}", r["cases"], {p: c for p, c in r["violations"].items() if c})
    return save(res, out_path)


if __name__ == "__main__":
    main(quick="--quick" in sys.argv)
