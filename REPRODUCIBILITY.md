# Reproducibility

## Environment of the reported results

- Python 3.13.18, standard library only, on Linux
- Intel Xeon at 2.10 GHz, two cores, shared virtual machine
- Figures: matplotlib, with Liberation Sans or Arial if present

## Expected run

`python run_all.py results_mine` took about 20 minutes there. `--quick` uses small samples,
takes about a minute, and writes to `results_quick/`. Its numbers differ from the paper.
`--only e1,e1b,e2,e3,e4,e5,e6` selects experiments.

The tests (`python -m unittest discover -s tests`) also pass on Python 3.10.

## What should match

`CHECKSUMS.txt` holds the SHA-256 of the archived results (`sha256sum -c CHECKSUMS.txt`).

| File | Match |
|---|---|
| `e1_conformance.json`, `e1_lifecycle.json` | exactly: nothing is random |
| `e2_threats.json`, `e4_evidence.json`, `e6_reviewers.json` | exactly with the same Python version, by fixed seeds |
| `e3_revocation.json` | as above, except `late_unlocked` under `concurrent` |
| `e5_latency.json` | not exactly: every value is a timing |

## Outputs that are not deterministic

- All of `e5_latency.json`, including `revocation_wait`. The paper reports these in Section 6.6.
- `concurrent` in `e3_revocation.json` uses real threads. `late_locked` and `late_guarded` must
  be 0 on every machine. `late_unlocked` depends on scheduling; the paper gives no number for it.

## Where each number of the paper comes from

| Paper | Source |
|---|---|
| Table 6 and Section 6.2 | `e1_conformance.json`, `e1_lifecycle.json` |
| Fig. 2 and Section 6.3 | `e2_threats.json` |
| Fig. 3 and Section 6.3 | `e6_reviewers.json` |
| Fig. 4 and Section 6.4 | `e3_revocation.json` |
| Tables 7 and 8, Section 6.5 | `e4_evidence.json` |
| Section 6.6 | `e5_latency.json` |
