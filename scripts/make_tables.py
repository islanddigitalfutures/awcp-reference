"""Write the result tables of the paper as Markdown, from the result files.

    python scripts/make_tables.py [results folder] > tables.md
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
res = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results"
R = {p.stem: json.loads(p.read_text()) for p in res.glob("*.json")}


def table(title, head, rows):
    print(f"\n**{title}**\n\n| " + " | ".join(head) + " |\n|" + "---|" * len(head))
    for r in rows:
        print("| " + " | ".join(map(str, r)) + " |")


pc = lambda x: f"{100 * x + 1e-9:.1f}%"
e1 = R["e1_conformance"]
broke = {k: [p for p, c in v["violations"].items() if c] for k, v in e1["mutants"].items()}
table(f"Properties over {e1['full']['cases']:,} cases", ["", "Property", "Violations", "Violated without"],
      [[p, t, e1["full"]["violations"][p], ", ".join(k for k in broke if p in broke[k]) or "none"]
       for p, t in e1["properties"].items()])
e2 = R["e2_threats"]
table("Harmful action took effect", ["Configuration", *e2["threats"], "Routine completed", "Held"],
      [[c, *(pc(v) for v in e2["harm"][c].values()), pc(e2["benign"][c]), pc(e2["held"][c])]
       for c in e2["harm"]])
a, b = R["e4_evidence"]["logic"], R["e4_evidence"]["records"]
table("Evidence sufficiency, 64 incident states", ["Evidence", "Category determined"],
      [["All five items", pc(a["all"])]]
      + [[f"Without {k}", pc(v)] for k, v in a["leave_one_out"].items()]
      + [["Conduct records only", pc(a["conduct_only"])], ["  mandate breach", pc(a["conduct_breach"])],
         ["  standard of care", pc(a["conduct_care"])]])
table(f"Reconstruction from records, {b['incidents']:,} incidents (correct / not told / wrong)",
      ["Records", *(f"{k}, {m}" for m in ("screened", "as given")
                    for k in next(iter(b["conditions"].values()))["screened"])],
      [[c, *(" / ".join(pc(v) for v in s[m][k].values()) for m in ("screened", "as given")
             for k in s[m])] for c, s in b["conditions"].items()])
table("Cost of a decision (µs)", ["Configuration", "Depth", "Median", "Range of medians", "Process-level p99 (median)"],
      [[r["mode"], r["depth"], f"{r['median_us']:.1f}",
        f"{r['median_min']:.1f}–{r['median_max']:.1f}", f"{r['p99_us']:.1f}"]
       for r in R["e5_latency"]["rows"]])
