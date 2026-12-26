"""Reproduce the results of the paper.

    python run_all.py [folder]            every number, about 20 minutes on two cores
    python run_all.py --quick             reduced samples, about a minute, into results_quick/
    python run_all.py --only e3,e4        selected experiments (e1, e1b, e2, ... e6)
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT), str(ROOT / "experiments")]
import e1_conformance
import e1_lifecycle
import e2_threats
import e3_revocation
import e4_evidence
import e5_latency
import e6_reviewers

ALL = {"e1": e1_conformance, "e1b": e1_lifecycle, "e2": e2_threats, "e3": e3_revocation,
       "e4": e4_evidence, "e6": e6_reviewers, "e5": e5_latency}

if __name__ == "__main__":
    args = sys.argv[1:]
    quick = "--quick" in args
    only = list(ALL)
    if "--only" in args:
        k = args.index("--only")
        only = args[k + 1].split(",")
        del args[k:k + 2]
    args = [a for a in args if not a.startswith("--")]
    out = Path(args[0]) if args else ROOT / ("results_quick" if quick else "results")
    for name in only:
        m = ALL[name]
        print(f"== {m.__name__}", flush=True)
        t = time.time()
        m.main(str(out / f"{m.__name__}.json"), quick)
        print(f"   {time.time() - t:.0f} s", flush=True)
