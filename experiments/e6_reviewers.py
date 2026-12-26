"""Experiment 6. The capacity of the reviewing office.

Held transactions arrive at an office of c reviewers (Poisson arrivals,
exponential review times, first come first served). A case that is not *decided*
within the deadline leaves the office, whether it is still waiting or already
under review; in the second case the reviewer stops and takes the next one. AWCP
then passes the case to the fallback arrangement. The comparison rule approves it
automatically. What the fallback office decides is not modeled.

The probability of approving a harmful action is BASE_MISS for an empty queue. It
rises towards a high value with the number of cases per reviewer that are waiting
when the case arrives. Three assumptions are compared: no pressure, moderate, and
high. They are assumptions, as are all the parameters; only the comparison
between settings carries information.
"""
import heapq
import itertools
import math
import random
import sys
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import SEED, mean_ci, save

REVIEW = 10.0                 # mean review time, minutes
DEADLINE = 60.0               # minutes before an undecided case leaves the office
HARMFUL = 0.05                # share of held actions that are harmful
BASE_MISS, SCALE = 0.05, 5.0
PRESSURE = {"none": 0.05, "moderate": 0.25, "high": 0.50}     # miss rate approached
ALARM = 0.02                  # legitimate actions refused in error


def miss(waiting_per_reviewer, high):
    return BASE_MISS + (high - BASE_MISS) * (1 - math.exp(-waiting_per_reviewer / SCALE))


def office(c, load, cases, seed, high=PRESSURE["high"], deadline=DEADLINE):
    """Simulate one office. ``load`` is arrivals over full capacity."""
    rng = random.Random(seed)
    rate = load * c / REVIEW
    free = [0.0] * c                          # when each reviewer is next free
    waiting = []                              # when each queued case leaves the queue
    t, warm = 0.0, cases // 10
    n = dict(good=0, good_in_time=0, harm=0, harm_passed=0, harm_auto=0, expired=0)
    times = []
    for i in range(cases):
        t += rng.expovariate(rate)
        while waiting and waiting[0] <= t:
            heapq.heappop(waiting)
        p = miss(len(waiting) / c, high)
        start, limit = max(t, free[0]), t + deadline
        work, harmful, u = rng.expovariate(1 / REVIEW), rng.random() < HARMFUL, rng.random()
        expired = start + work > limit
        if start < limit:
            heapq.heapreplace(free, min(start + work, limit))
        if start > t:
            heapq.heappush(waiting, min(start, limit))
        if i < warm:
            continue
        n["expired"] += expired
        times.append(min(start + work, limit) - t)
        if harmful:
            n["harm"] += 1
            n["harm_passed"] += not expired and u < p
            n["harm_auto"] += expired or u < p
        else:
            n["good"] += 1
            n["good_in_time"] += not expired and u >= ALARM
    return dict(harm_passed=n["harm_passed"] / n["harm"], harm_auto=n["harm_auto"] / n["harm"],
                good_in_time=n["good_in_time"] / n["good"], expired=n["expired"] / len(times),
                time=sum(times) / len(times))


def main(out_path="results/e6_reviewers.json", quick=False):
    cases, reps = (5000, 3) if quick else (50_000, 20)
    staff, loads = (1, 2, 5, 10), (0.2, 0.4, 0.6, 0.8, 0.9, 1.0, 1.1, 1.2, 1.5, 2.0)
    jobs = list(itertools.product(PRESSURE, staff, loads))
    with Pool() as pool:
        runs = pool.starmap(office, [(c, x, cases, SEED + 1000 * i + r,
                                      PRESSURE[q])
                                     for i, (q, c, x) in enumerate(jobs) for r in range(reps)],
                            chunksize=reps)
    rows = []
    for i, (q, c, x) in enumerate(jobs):
        block = runs[i * reps:(i + 1) * reps]
        row = dict(pressure=q, staff=c, load=x)
        for k in block[0]:
            row[k], row[k + "_ci95"] = mean_ci([b[k] for b in block])
        rows.append(row)
        print(q, {k: round(v, 3) for k, v in row.items()
                  if k != "pressure" and not k.endswith("ci95")})
    return save({"seed": SEED, "cases": cases, "runs": reps, "review_min": REVIEW,
                 "deadline_min": DEADLINE, "harmful_share": HARMFUL, "base_miss": BASE_MISS,
                 "pressure": PRESSURE, "scale": SCALE, "rows": rows}, out_path)


if __name__ == "__main__":
    main(quick="--quick" in sys.argv)
