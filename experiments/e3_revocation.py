"""Experiment 3. Revocation timing under different enforcement designs.

A principal revokes the originating mandate at time 0. Agents at the end of a
delegation chain keep proposing actions (Poisson process, rate RATE). Every
design sees the same events: a proposal is checked at once, and an action that
passes takes effect after a random execution time S. An *interval action* is one
whose effect falls after time 0. The designs differ only in when the authority
that they rely on stops being accepted:

notice     each agent holds a copy of the mandate and stops when the notice,
           passed hop by hop along the chain, reaches it
lease      the enforcement point caches the mandate and renews it every c s
check      the registry is read when the action is checked, not again later
AWCP       the registry is read at the check and again delta s before the effect

With E[S] = s, mean notice delay h per hop, and d hops, the expected numbers are
RATE(dh + s), RATE(c/2 + s), RATE s, and RATE E[min(S, delta)], which for an
exponential S is RATE s (1 - exp(-delta/s)), close to RATE delta for a small gap.

The legal character of an interval action depends on the notice rule; the count
does not. The second part sets the benefit of synchronous reads against their
cost when the registry is unreachable. The third part runs the real gate against
a concurrent revocation.
"""
import math
import random
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import SEED, mean_ci, save
from awcp import (Mandate, MandateRegistry, Param, PolicyEnforcementPoint, Scope, ToolSpec)

RATE = 2.0          # proposals per second
HOP = 2.0           # mean notice delay per hop, s (exponential)
EXEC = 0.2          # mean time from check to effect, s (exponential)
LEAD = 40 * EXEC    # proposals are generated from this long before time 0


def interval_actions(design, rng, depth=3, lease=0.0, delta=0.0):
    """One revocation at time 0; returns the number of effects after it."""
    stop = 0.0                                # when stale authority is last accepted at a check
    if design == "notice":
        stop = sum(rng.expovariate(1 / HOP) for _ in range(depth))
    elif design == "lease":
        stop = rng.uniform(0, lease)
    n, t = 0, -LEAD - delta
    while True:
        t += rng.expovariate(RATE)            # proposal, checked at once
        if t >= stop:
            return n
        effect = t + rng.expovariate(1 / EXEC)
        if effect < 0:
            continue
        if design == "awcp":                  # second read, delta before the effect
            n += max(t, effect - delta) < 0
        else:
            n += 1


def expected(design, depth=3, lease=0.0, delta=0.0):
    """For AWCP, the second read cannot precede the check."""
    return {"notice": RATE * (HOP * depth + EXEC), "lease": RATE * (lease / 2 + EXEC),
            "check": RATE * EXEC, "awcp": RATE * EXEC * (1 - math.exp(-delta / EXEC))}[design]


def outage_cost(lease, rng, hours, mtbf=3600.0, mean_outage=30.0):
    """Share of time in which a compliant action is refused because the
    registry cannot be reached and no unexpired lease remains (fail closed)."""
    t = blocked = 0.0
    while t < hours * 3600:
        t += rng.expovariate(1 / mtbf)
        out = rng.expovariate(1 / mean_outage)
        left = rng.uniform(0, lease) if lease else 0.0
        blocked += max(0.0, out - left)
        t += out
    return blocked / t


def concurrent(kind, trials, slow=0.001):
    """Real threads: one agent, a tool that needs ``slow`` s, one revocation.
    Returns the share of trials with an effect completed after the revocation
    had returned to the principal. ``kind``: "locked" holds the registry lock for
    the whole call, "guarded" lets the tool confirm authority when it commits, and
    "unlocked" does neither."""
    late = 0
    for _ in range(trials):
        reg = MandateRegistry(time.monotonic)
        pep = PolicyEnforcementPoint(
            reg, {"t": ToolSpec("t", "v1", {"case": Param()}, guarded=kind == "guarded")},
            attest=lambda _: "v1", atomic=kind != "unlocked")
        reg.grant(Mandate("M", "g", frozenset({"t"}), Scope(1, frozenset())))
        ends, started, stop = [], threading.Event(), threading.Event()

        def tool(_, permit=None):
            started.set()
            time.sleep(slow)
            if permit is not None:
                permit.confirm()
            ends.append(time.monotonic())

        def agent():
            while not stop.is_set():
                pep.handle("g", "M", "t", {"case": "c"}, tool)
                time.sleep(0)
        th = threading.Thread(target=agent)
        th.start()
        started.wait()
        reg.revoke("M")
        done = time.monotonic()
        time.sleep(3 * slow)
        stop.set()
        th.join()
        late += any(e > done for e in ends)
    return late / trials


def main(out_path="results/e3_revocation.json", quick=False):
    trials, rng = (1000 if quick else 20_000), random.Random(SEED)
    res = {"seed": SEED, "trials": trials, "rate": RATE, "hop": HOP, "exec": EXEC,
           "designs": [], "lease_tradeoff": []}
    cases = [("notice", dict(depth=d)) for d in range(1, 6)]
    cases += [("lease", dict(lease=c)) for c in (1, 5, 15, 60)]
    cases += [("check", {}), ("awcp", dict(delta=0.0)), ("awcp", dict(delta=0.01))]
    for d, kw in cases:
        xs = [interval_actions(d, rng, **kw) for _ in range(trials)]
        m, ci = mean_ci(xs)
        row = dict(design=d, **kw, mean=m, ci95=ci, expected=expected(d, **kw),
                   share_any=sum(x > 0 for x in xs) / trials, max=max(xs))
        res["designs"].append(row)
        print(row)
    for c in (0, 1, 5, 15, 30, 60, 120):
        row = dict(lease=c, expected_interval=expected("lease", lease=c) if c else 0.0,
                   blocked=outage_cost(c, rng, 500 if quick else 100_000))
        res["lease_tradeoff"].append(row)
        print(row)
    n = 20 if quick else 1000
    res["concurrent"] = {"trials": n, "tool_s": 0.001, **{
        f"late_{k}": concurrent(k, n) for k in ("locked", "guarded", "unlocked")}}
    print(res["concurrent"])
    return save(res, out_path)


if __name__ == "__main__":
    main(quick="--quick" in sys.argv)
