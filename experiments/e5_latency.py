"""Experiment 5. Decision cost of the enforcement point (in-memory, one thread).

Each configuration is timed in several independent processes, after a warm-up.
Reported are the median over processes of each process's median and 99th
percentile, and the range of the medians. A second part measures how long a
revocation waits for a call in progress. The figures show the order of magnitude
of the policy logic and leave out networks, storage, and human review.
"""
import gc
import os
import platform
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import save
from awcp import (Controls, Mandate, MandateRegistry, Param, PolicyEnforcementPoint, Scope,
                  ToolSpec)

DEPTHS = (1, 2, 3, 5, 10, 20, 50)
MODES = {"AWCP": Controls(),
         "Per-call attribute checks": Controls(True, True, True, True, True, False, False,
                                               False, False)}


def one(mode, depth, n, warm):
    """Time n actions in this process; returns sorted microseconds."""
    call = lambda a: None
    if mode == "Direct call":
        f = lambda k: call({"case": "c", "amount": k})
    else:
        reg = MandateRegistry(time.monotonic)
        p = {"case": Param(), "amount": Param("number", 0), "region": Param()}
        pep = PolicyEnforcementPoint(reg, {"t": ToolSpec("t", "v1", p, "reversible", "amount",
                                                         "region")},
                                     attest=lambda _: "v1", controls=MODES[mode])
        for i in range(depth):
            reg.grant(Mandate(f"m{i}", f"g{i}", frozenset({"t", "u"}),
                              Scope(10 ** 9, frozenset({"A"})), parent=f"m{i-1}" if i else None,
                              may_delegate=True))
        who, leaf = f"g{depth-1}", f"m{depth-1}"
        f = lambda k: pep.handle(who, leaf, "t", {"case": "c", "amount": k, "region": "A"}, call)
    for k in range(warm):
        f(k)
    gc.collect()
    ts = []
    for k in range(n):
        t0 = time.perf_counter_ns()
        f(k)
        ts.append((time.perf_counter_ns() - t0) / 1000)
    return sorted(ts)


def revocation_wait(guarded, work, trials):
    """Time (ms) for which revoke() waits when a tool that works ``work`` s has
    just started. A guarded tool does the work before it confirms authority."""
    waits = []
    for _ in range(trials):
        reg = MandateRegistry(time.monotonic)
        pep = PolicyEnforcementPoint(reg, {"t": ToolSpec("t", "v1", {"case": Param()},
                                                         guarded=guarded)},
                                     attest=lambda _: "v1")
        reg.grant(Mandate("M", "g", frozenset({"t"}), Scope(1, frozenset())))
        started = threading.Event()

        def tool(_, permit=None):
            started.set()
            time.sleep(work)
            if permit is not None:
                permit.confirm()
        th = threading.Thread(target=lambda: pep.handle("g", "M", "t", {"case": "c"}, tool))
        th.start()
        started.wait()
        t0 = time.perf_counter()
        reg.revoke("M")
        waits.append(1000 * (time.perf_counter() - t0))
        th.join()
    return dict(guarded=guarded, work_ms=1000 * work, median_ms=statistics.median(waits),
                max_ms=max(waits))


def cpu():
    try:
        with open("/proc/cpuinfo") as f:
            return next(x.split(":", 1)[1].strip() for x in f if x.startswith("model name"))
    except (OSError, StopIteration):
        return platform.processor() or platform.machine()


def main(out_path="results/e5_latency.json", quick=False):
    n, warm, reps = (2000, 200, 2) if quick else (20_000, 2000, 10)
    jobs = [("Direct call", 1), ("Per-call attribute checks", 1)] + [("AWCP", d) for d in DEPTHS]
    got = {j: [] for j in jobs}
    for _ in range(reps):                                  # interleaved, one at a time
        for mode, d in jobs:
            r = subprocess.run([sys.executable, __file__, "--one", mode, str(d), str(n), str(warm)],
                               capture_output=True, text=True, check=True)
            got[mode, d].append([float(x) for x in r.stdout.split()])
    rows = []
    for (mode, d), xs in got.items():
        med, p99 = [x[0] for x in xs], [x[1] for x in xs]
        rows.append(dict(mode=mode, depth=d, median_us=statistics.median(med),
                         median_min=min(med), median_max=max(med), p99_us=statistics.median(p99)))
        print(rows[-1])
    wait = [revocation_wait(g, w, 10 if quick else 100) for w in (.01, .05) for g in (False, True)]
    for w in wait:
        print(w)
    return save({"revocation_wait": wait, "n": n, "warm_up": warm, "processes": reps, "python": platform.python_version(),
                 "os": platform.platform(), "cpu": cpu(), "cores": os.cpu_count(), "rows": rows},
                out_path)


if __name__ == "__main__":
    if "--one" in sys.argv:
        mode, d, n, warm = sys.argv[2:6]
        ts = one(mode, int(d), int(n), int(warm))
        print(statistics.median(ts), ts[int(.99 * len(ts))])
    else:
        main(quick="--quick" in sys.argv)
