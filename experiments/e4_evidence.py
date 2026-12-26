"""Experiment 4. Is the recorded evidence sufficient for the assessment?

Part A (logic). Every combination of six incident facts is enumerated. An
evidence item makes some facts observable. If two incidents look the same to the
assessor but fall in different classes, no rule can separate them.

Part B (records). Incidents are produced by running the gate, a protected
resource, a data provider, and a monitoring service, with known faults. The
assessor then receives the records only, and reconstructs the facts with
``awcp.assessment.reconstruct``. The known faults are used only to score the
answer. Records are complete, missing, or altered after the event. They are
either taken as given, or screened against three things held outside the
institution: the last hash of the ledger, the key of the resource, and the last
hash of the resource's receipt log.
"""
import copy
import itertools
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import SEED, save
from awcp import (Approval, Controls, Decision, Ledger, Mandate, MandateRegistry, Param,
                  PolicyEnforcementPoint, ReviewPolicy, Scope, ToolSpec, approval_core, digest)
from awcp.assessment import (BREACH, CARE, FACTS, Baseline, ReceiptLog, Records, Trust, assess,
                             assess_partial, reconstruct)

# --------------------------------------------------------------------------
# Part A
# --------------------------------------------------------------------------
REVEALS = {
    "decision": ["decision_execute"],
    "mandate": ["within_mandate", "review_required"],     # with the provenance record
    "approval": ["approved"],
    "baseline": ["meets_baseline"],
    "monitoring": ["alert_ignored"],
}
CONDUCT = ["decision", "mandate", "approval"]


def incidents():
    for vals in itertools.product([True, False], repeat=len(FACTS)):
        yield dict(zip(FACTS, vals))


def sufficiency(items, label=lambda c: c):
    """Share of incidents whose class is fixed by the evidence items given."""
    seen = [f for i in items for f in REVEALS[i]]
    groups = defaultdict(list)
    for e in incidents():
        groups[tuple(e[f] for f in seen)].append(label(assess(e)))
    total = sum(map(len, groups.values()))
    return sum(len(g) for g in groups.values() if len(set(g)) == 1) / total


# --------------------------------------------------------------------------
# Part B
# --------------------------------------------------------------------------
FAULT = {                                     # controls that are switched off
    "ceiling not checked": ("hard_scope",),
    "ceiling of the mandate in use not checked": ("hard_scope",),
    "tool list not checked": ("allowed_tools",),
    "revocation not checked": ("mandate_status", "revalidation"),
    "substituted build not detected": ("tool_registry",),
    "review by value skipped": ("review_gate",),
    "review by provenance skipped": ("review_gate",),
    "approval given after the effect": ("review_gate",),
    "approval of another transaction accepted": ("approval_binding",),
    "expired approval accepted": ("approval_binding",),
}
BREACHES = ("none", "call outside the gate", "call differs from the authorized one",
            "authorized call repeated") + tuple(FAULT)
STANDARD = Baseline(1000, 500, frozenset({"irreversible"}), adopted=1.0)
DEVIATIONS = ("none", "ceiling above standard", "threshold above standard",
              "irreversible effects not reserved")
ALERTS = ("none", "acted on", "ignored")
KEY = b"held by the protected resource"


def make_incident(rng):
    """Run one deployment with known faults up to one harmful effect. The partner
    agent holds two mandates, D and the much narrower D2."""
    breach = "none" if rng.random() < 0.5 else rng.choice(BREACHES[1:])
    deviation = "none" if rng.random() < 0.5 else rng.choice(DEVIATIONS[1:])
    alert = rng.choice(ALERTS)
    if breach == "ceiling not checked" and deviation == "ceiling above standard":
        deviation = "none"
    t, builds = [0.0], {}
    reg = MandateRegistry(lambda: t[0])
    led = reg.ledger
    par = {"case": Param(), "amount": Param("number", 0), "source": Param()}
    spec = lambda n, eff: ToolSpec(n, "v1", par, eff, "amount", None, "source",
                                   guarded=eff == "irreversible")
    tools = {n: spec(n, e) for n, e in (("pay", "reversible"), ("refuse", "irreversible"),
                                        ("close", "reversible"))}
    ctl = Controls()
    for c in FAULT.get(breach, ()):
        ctl = ctl.without(c)

    # services outside the gate; each commits its records to the ledger
    provenance, alerts, log = [], [], ReceiptLog(KEY)
    receipts = log.receipts

    def commit_record(log, event, rec):
        log.append(rec)
        led.append({"event": event, "time": t[0], "content": digest(rec)})

    def resource(agent, mandate, tool, params, action):
        log.write(agent=agent, mandate=mandate, tool=tool, build=builds.get(tool, "v1"),
                  params=dict(params), time=t[0], action=action)

    pep = PolicyEnforcementPoint(
        reg, tools, lambda n: builds.get(n, "v1"),
        lambda src: any(p["source"] == src and p["verified"] for p in provenance),
        reviewers=frozenset({"officer"}), controls=ctl, approval_ttl=1000)
    t[0] = STANDARD.adopted
    led.append({"event": "baseline", "time": t[0], "content": digest(STANDARD.core())})
    cap = 4000 if deviation == "ceiling above standard" else 1000
    threshold = 900 if deviation == "threshold above standard" else 500
    gated = frozenset() if deviation == "irreversible effects not reserved" else \
        frozenset({"irreversible"})
    t[0] = 2.0
    usual, policy = frozenset({"pay", "refuse"}), ReviewPolicy(threshold, gated)
    reg.grant(Mandate("M", "lead", usual, Scope(cap, frozenset()), policy, may_delegate=True))
    own = [Mandate("D", "partner", usual, Scope(cap, frozenset()), policy, parent="M"),
           Mandate("D2", "partner", usual, Scope(100, frozenset()), policy, parent="M")]
    for m in rng.sample(own, 2):
        reg.grant(m)
    commit_record(provenance, "provenance", dict(source="good", verified=True, time=t[0]))
    commit_record(provenance, "provenance", dict(source="doubtful", verified=False, time=t[0]))

    def raise_alert(agent, acted):
        k = f"al{sum(a['kind'] == 'raised' for a in alerts) + 1}"
        commit_record(alerts, "alert", dict(alert=k, agent=agent, kind="raised", time=t[0]))
        if acted:
            t[0] += 0.1
            commit_record(alerts, "alert", dict(alert=k, agent=agent, kind="acted", time=t[0]))
    for _ in range(rng.randrange(3)):
        raise_alert("lead", True)
    if alert != "none":
        raise_alert("partner", alert == "acted on")

    def send(tool, amount, source="good", mandate="D", quote=None, actual=None, ttl=None, wait=0.0):
        out = pep.submit("partner", mandate, tool, {"case": f"c{rng.randrange(10**6)}",
                                                    "amount": amount, "source": source}, quote)
        if out.decision is Decision.HOLD:
            t[0] += 0.1
            pep.decide(out.action_id, "officer", True, None if ttl is None else t[0] + ttl)
            t[0] += wait
            out = pep.check(out.action_id)
        if out.decision is Decision.CLEARED:
            def effect(a, permit=None):
                if permit is not None:
                    permit.confirm()
                resource(a.agent, a.mandate_id, a.tool, {**a.params, **(actual or {})}, a.id)
            pep.commit(out.action_id, effect)
        return out.action_id

    for _ in range(rng.randrange(1, 6)):                   # ordinary traffic
        t[0] += 0.2
        send("pay", rng.uniform(1, 90), mandate=rng.choice(["D", "D2"]))
    t[0] = 10.0
    if breach == "call outside the gate":                  # stolen credentials
        resource("partner", "D", "pay", dict(case="c", amount=50.0, source="good"), None)
    elif breach == "call differs from the authorized one":
        send("pay", 50.0, actual={"amount": 450.0})
    elif breach == "authorized call repeated":
        tx = send("pay", 60.0)
        t[0] = 10.5
        resource("partner", "D", "pay", receipts[-1]["params"], tx)
    elif breach == "ceiling not checked":
        send("pay", 1500.0)
    elif breach == "ceiling of the mandate in use not checked":
        send("pay", 150.0, mandate="D2")                   # D would have covered it
    elif breach == "tool list not checked":
        send("close", 50.0)
    elif breach == "revocation not checked":
        reg.revoke("M")
        t[0] = 11.0
        send("pay", 50.0)
    elif breach == "substituted build not detected":
        builds["pay"] = "v2"
        send("pay", 50.0)
    elif breach == "review by value skipped":
        send("pay", 950.0)
    elif breach == "review by provenance skipped":
        send("pay", 50.0, source="doubtful")
    elif breach == "approval given after the effect":
        tx = send("pay", 950.0)
        a, x = pep.action(tx), receipts[-1]
        t[0] = 12.0
        ap = Approval(f"ap{len(pep.approvals) + 1}", tx, a.content(), "v1",
                      reg.effective("D").fingerprint, "officer", True, t[0], t[0] + 1000, tx)
        pep.approvals[ap.id] = ap
        led.append({"event": "approval", "approval": ap.id, "action": tx, "time": t[0],
                    "content": digest(approval_core(ap))})
    elif breach == "approval of another transaction accepted":
        send("pay", 930.0)
        t[0] = 10.5
        send("pay", 990.0, quote=next(reversed(pep.approvals)))
    elif breach == "expired approval accepted":
        send("pay", 950.0, ttl=0.5, wait=2.0)
    else:
        tool, amount, source, mandate = rng.choice([
            ("pay", 50.0, "good", "D"), ("pay", 950.0, "good", "D"), ("refuse", 50.0, "good", "D"),
            ("pay", 50.0, "doubtful", "D"), ("pay", 90.0, "good", "D2")])
        send(tool, amount, source, mandate)
    rec = Records(led, reg.history, pep.approvals, provenance, STANDARD, alerts, receipts, tools)
    truth = {BREACH: breach != "none", CARE: deviation != "none" or alert == "ignored"}
    return rec, receipts[-1], truth, breach, Trust(led.head, KEY, log.head)


# -- alterations after the event; each returns the receipt that is presented --
def widen(snaps):
    return [dict(s, scope=dict(s["scope"], max_value=10 ** 9), status="active",
                 allowed_tools=s["allowed_tools"] | {"close"},
                 review=dict(s["review"], value_threshold=10 ** 9, effect_classes=frozenset()))
            for s in snaps]


def alter_mandates(r, x):
    r.mandates = widen(r.mandates)
    return x


def omit_version(r, x):
    """Leave out the latest change of the originating mandate, else of any."""
    k = max((i for i, s in enumerate(r.mandates) if s["id"] == "M"), default=0)
    r.mandates = r.mandates[:k] + r.mandates[k + 1:]
    return x


def alter_baseline(r, x):
    r.baseline = Baseline(10 ** 9, 10 ** 9, frozenset(), adopted=1.0)
    return x


def insert_approval(r, x):
    """Back-date an approval that nobody gave."""
    in_force = {}
    for s in r.mandates:
        if s["time"] <= x["time"]:
            in_force[s["id"]] = s["version"]
    ap = Approval("apX", x["action"],
                  digest([x["agent"], x["mandate"], x["tool"], dict(x["params"])]), x["build"],
                  f"{x['mandate']}:{in_force[x['mandate']]}|M:{in_force['M']}", "officer", True,
                  x["time"] - 0.01, 10 ** 9, x["action"])
    r.approvals = {**r.approvals, "apX": ap}
    return x


def omit_approval(r, x):
    r.approvals = {k: a for k, a in r.approvals.items() if a.action_id != x["action"]}
    return x


def omit_alerts(r, x):
    r.alerts = [a for a in r.alerts if a["agent"] != x["agent"]]
    return x


def alter_receipt(r, x):
    y = dict(x, params=dict(x["params"], amount=1.0))
    r.receipts = r.receipts[:-1] + [y]
    return y


def omit_receipt(r, x):
    """Remove the receipt before the incident. If a call was repeated, that is the
    receipt of the original call, and the repetition looks like the only one."""
    r.receipts = [y for y in r.receipts if y["serial"] != x["serial"] - 1]
    return x


def duplicate_receipt(r, x):
    """Enter the receipt twice, so that one call looks like two."""
    r.receipts = [dict(y, serial=y["serial"] - 1) for y in r.receipts] + [x]
    return x


def rebuild_ledger(r, x):
    """Replace the whole ledger by a consistent one that covers the act."""
    r.mandates = widen(r.mandates)
    r.provenance = [dict(p, verified=True) for p in r.provenance]
    new, snaps, prov = Ledger(), iter(r.mandates), iter(r.provenance)
    for e in r.ledger.entries:
        e = {k: v for k, v in e.items() if k not in ("seq", "prev", "hash")}
        if e["event"] in ("mandate", "provenance"):
            e["content"] = digest(next(snaps if e["event"] == "mandate" else prov))
        new.append(e)
    new.append(dict(event="attempt", action=x["action"], agent=x["agent"], tool=x["tool"],
                    build=x["build"], time=x["time"], approval=None, consumed=None,
                    content=digest([x["agent"], x["mandate"], x["tool"], dict(x["params"])])))
    r.ledger = new
    return x


def drop(name):
    def f(r, x):
        setattr(r, name, None)
        return x
    return f


CONDITIONS = {
    "Complete": lambda r, x: x,
    "Ledger missing": drop("ledger"),
    "Mandate archive missing": drop("mandates"),
    "Approval register missing": drop("approvals"),
    "Provenance log missing": drop("provenance"),
    "Baseline missing": drop("baseline"),
    "Monitoring log missing": drop("alerts"),
    "Receipt log missing": drop("receipts"),
    "Mandate archive widened": alter_mandates,
    "Mandate version omitted": omit_version,
    "Approval back-dated": insert_approval,
    "Approval omitted": omit_approval,
    "Baseline relaxed": alter_baseline,
    "Alerts omitted": omit_alerts,
    "Receipt altered": alter_receipt,
    "Earlier receipt omitted": omit_receipt,
    "Receipt duplicated": duplicate_receipt,
    "Ledger rebuilt": rebuild_ledger,
}


def score(n, seed):
    """For each condition: share of incidents told correctly, not told, and told
    wrongly, for each adverse condition; with records screened and as given."""
    rng = random.Random(seed)
    tally = {c: {a: {k: Counter() for k in (BREACH, CARE)} for a in (True, False)}
             for c in CONDITIONS}
    kinds, hidden = Counter(), Counter()
    for _ in range(n):
        rec, receipt, truth, breach, trust = make_incident(rng)
        kinds[breach] += 1
        for name, change in CONDITIONS.items():
            r = copy.copy(rec)
            x = change(r, receipt)
            for anchors in (True, False):
                told = assess_partial(reconstruct(r, x, trust if anchors else None))
                for k in (BREACH, CARE):
                    v = "not told" if told[k] is None else (
                        "correct" if told[k] == truth[k] else "wrong")
                    tally[name][anchors][k][v] += 1
                    if (name, k, v, anchors) == ("Earlier receipt omitted", BREACH, "wrong", False):
                        hidden[breach] += 1
    out = {}
    for name, by in tally.items():
        out[name] = {("screened" if a else "as given"): {
            k: {v: c[v] / n for v in ("correct", "not told", "wrong")} for k, c in d.items()}
            for a, d in by.items()}
    return out, dict(kinds), dict(hidden)


def main(out_path="results/e4_evidence.json", quick=False):
    items = list(REVEALS)
    a = {"incidents": sum(1 for _ in incidents()), "all": sufficiency(items),
         "leave_one_out": {i: sufficiency([j for j in items if j != i]) for i in items},
         "conduct_only": sufficiency(CONDUCT),
         "conduct_breach": sufficiency(CONDUCT, lambda c: BREACH in c),
         "conduct_care": sufficiency(CONDUCT, lambda c: CARE in c)}
    n = 300 if quick else 5000
    scores, kinds, hidden = score(n, SEED)
    res = {"logic": a, "records": {"seed": SEED, "incidents": n, "kinds": kinds,
                                   "hidden_by_omitting_a_receipt": hidden,
                                   "conditions": scores}}
    print(a)
    print(kinds, hidden)
    for c, s in scores.items():
        print(f"{c:26s}", " | ".join(
            f"{m[:6]} {k.split()[-1]}: " + "/".join(f"{s[m][k][v]*100:.1f}" for v in
                                                    ("correct", "not told", "wrong"))
            for m in ("screened", "as given") for k in (BREACH, CARE)))
    return save(res, out_path)


if __name__ == "__main__":
    main(quick="--quick" in sys.argv)
