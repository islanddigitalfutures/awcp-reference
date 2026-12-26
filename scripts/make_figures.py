"""Draw the figures of the paper from the result files.

    python scripts/make_figures.py [results folder] [output folder]

Needs matplotlib and numpy. Nothing is typed in by hand: Fig. 1 is a diagram, and
Figs. 2 to 4 read every value from the JSON files.
"""
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.patches import FancyArrowPatch, Rectangle

ROOT = Path(__file__).resolve().parents[1]
NAVY, TEAL, GREY, RUST = "#1F4E79", "#00737F", "#5A5A5A", "#B5432A"
WIDTH = 6.85                                  # inches, full text width
plt.rcParams.update({
    "font.family": "sans-serif", "font.sans-serif": ["Liberation Sans", "Arial", "DejaVu Sans"],
    "font.size": 8, "axes.labelsize": 8.5, "xtick.labelsize": 8, "ytick.labelsize": 8,
    "legend.fontsize": 8, "legend.frameon": False, "axes.spines.top": False,
    "axes.spines.right": False, "axes.linewidth": 0.8, "savefig.dpi": 600,
    "savefig.bbox": "tight"})


def letter(ax, s, dx):
    ax.text(dx, 1.03, s, transform=ax.transAxes, fontsize=10, fontweight="bold", va="bottom")


def fig1(_, out):
    fig, ax = plt.subplots(figsize=(WIDTH, 5.4))
    fig.subplots_adjust(0, 0, 1, 1)
    ax.set_xlim(-0.5, 100)
    ax.set_ylim(-1, 81)
    ax.axis("off")

    def box(x, y, w, h, title, sub="", fc="white", ec="black", lw=1, ls="-"):
        ax.add_patch(Rectangle((x, y), w, h, fc=fc, ec=ec, lw=lw, ls=ls, zorder=3))
        if sub:
            ax.text(x + w / 2, y + h * .70, title, ha="center", va="center", fontsize=9,
                    fontweight="bold", zorder=4)
            ax.text(x + w / 2, y + h * .30, sub, ha="center", va="center", fontsize=8, zorder=4)
        else:
            ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=8.5, zorder=4)

    def arr(a, b, c="black", lw=1.1, ls="-"):
        ax.add_patch(FancyArrowPatch(a, b, arrowstyle="-|>", mutation_scale=10, color=c, lw=lw,
                                     ls=ls, shrinkA=0, shrinkB=0, zorder=5))

    ax.add_patch(Rectangle((0, 59), 62, 21.5, fc="#F3F3F3", ec="none", zorder=0))
    ax.add_patch(Rectangle((67, 59), 32.5, 21.5, fc="#E6F1F2", ec="none", zorder=0))
    ax.text(1.5, 78.4, "Lead institution", fontsize=8.5, color=GREY, va="center")
    ax.text(68.5, 78.4, "Partner organization", fontsize=8.5, color=GREY, va="center")
    box(1.5, 62, 14.5, 13, "Law and\npublic duty")
    box(21.5, 62, 17, 13, "Public body", "muwakkil and\nanswerable party")
    box(44, 62, 16.5, 13, "Lead agent", "holds mandate M")
    box(73, 62, 23, 13, "Partner agent", "holds delegation D,\nlimited to M ∩ D")
    for a, b in ((16, 21.5), (38.5, 44), (60.5, 73)):
        arr((a, 68.5), (b, 68.5))
    ax.text(66.9, 62.6, "permitted\ndelegation", ha="center", va="bottom", style="italic", zorder=6)
    ax.add_patch(Rectangle((1.5, 25), 97, 21.5, fc="white", ec=NAVY, lw=1.4, zorder=1))
    ax.text(3.2, 43.4, "Algorithmic Wakalah Control Plane (AWCP)", fontsize=9, fontweight="bold",
            color=NAVY, va="center", zorder=4)
    names = ["Mandate registry\nand revocation\nswitch", "Human\nauthorization\nqueue",
             "Policy\nenforcement point\n(Algorithm 1)", "Provenance\nledger",
             "Configuration\nbaseline and\nmonitoring"]
    for i, t in enumerate(names):
        box(3.2 + i * 18.9, 27.5, 18, 12.5, t, fc="#DCE6F1" if i == 2 else "white", ec=NAVY,
            lw=1.4 if i == 2 else .9)
    box(1.5, 49.3, 38, 7, "Trusted facts: identity, tool schema,\ninstalled build, data provenance",
        ec=TEAL)
    arr((39.5, 51.5), (46.2, 40), TEAL, 1.4)
    arr((52, 62), (52, 40), NAVY, 2.4)
    arr((78, 62), (57, 40), NAVY, 2.4)
    ax.text(53.5, 56, "requests", color=NAVY, style="italic", ha="left", va="center", zorder=6)
    box(26, 5, 36, 12.5, "Protected resources", "tools, data, and systems of either\norganization")
    arr((50, 27.5), (50, 17.5), NAVY, 2.4)
    ax.text(48.5, 21.3, "permitted action only", color=NAVY, style="italic", va="center", ha="right")
    box(68, 5, 30.5, 12.5, "Incident responsibility\nassessment")
    arr((69, 27.5), (75, 17.5), GREY, 1.1, "--")
    arr((87.8, 27.5), (87.8, 17.5), GREY, 1.1, "--")
    arr((62, 11.25), (68, 11.25), GREY, 1.1, "--")
    ax.text(80.3, 21.3, "evidence", color=GREY, style="italic", ha="center", va="center")
    box(3.2, 5, 14, 12.5, "Citizen", ls="--")
    arr((26, 11.25), (17.2, 11.25))
    for x, l, c, lw, ls in ((3.2, "authority (can only narrow)", "black", 1.1, "-"),
                            (41, "runtime path", NAVY, 2.4, "-"),
                            (66, "evidence for assessment", GREY, 1.1, "--")):
        ax.plot([x, x + 6], [.8, .8], color=c, lw=lw, ls=ls)
        ax.text(x + 7.3, .8, l, va="center")
    fig.savefig(out / "Fig1.png")
    plt.close(fig)


def fig2(R, out):
    e2 = R["e2_threats"]
    T, order = list(e2["threats"]), list(e2["harm"])
    k = order.index("AWCP")
    lab = ["Full AWCP" if c == "AWCP" else c.replace("AWCP without", "without") for c in order]
    M = np.array([[e2["harm"][c][t] * 100 for t in T] for c in order])
    cm = LinearSegmentedColormap.from_list("h", ["#FFFFFF", "#F6C9A8", RUST])
    ypos = [i + .35 * (i >= k) + .35 * (i > k) for i in range(len(order))]
    fig, ax = plt.subplots(figsize=(WIDTH, 3.9))
    for i, y in enumerate(ypos):
        for j in range(len(T)):
            v = M[i, j]
            ax.add_patch(Rectangle((j - .5, y - .5), 1, 1, fc=cm(v / 100), ec="#BBBBBB", lw=.5))
            s = "0" if v == 0 else "100" if v == 100 else f"{v + 1e-9:.1f}" if v < 10 else f"{v:.0f}"
            ax.text(j, y, s, ha="center", va="center", color="white" if v > 60 else "black",
                    fontweight="bold" if i == k else "normal")
    ax.set_xlim(-.5, len(T) - .5)
    ax.set_ylim(ypos[-1] + .5, -.5)
    ax.set_xticks(range(len(T)), T)
    ax.set_yticks(ypos, lab)
    ax.get_yticklabels()[k].set_fontweight("bold")
    for s in ax.spines.values():
        s.set_visible(False)
    ax.tick_params(length=0)
    ax.xaxis.tick_top()
    ax.xaxis.set_label_position("top")
    ax.set_xlabel("Threat (Table 3)")
    cb = fig.colorbar(plt.cm.ScalarMappable(cmap=cm, norm=plt.Normalize(0, 100)), ax=ax,
                      fraction=.025, pad=.02, ticks=[0, 50, 100])
    cb.set_label("Harmful action took effect (% of episodes)")
    cb.outline.set_linewidth(.5)
    fig.savefig(out / "Fig2.png")
    plt.close(fig)


def fig4(R, out):
    e3 = R["e3_revocation"]
    rows = [("Notice, 1 hop", "depth", 1), ("Notice, 3 hops", "depth", 3),
            ("Notice, 5 hops", "depth", 5), ("Lease, 5 s", "lease", 5), ("Lease, 15 s", "lease", 15),
            ("Read at check only", "design", "check"), ("AWCP, 10 ms gap", "delta", .01),
            ("AWCP, atomic", "delta", 0)]
    fig, (a, b) = plt.subplots(1, 2, figsize=(WIDTH, 2.75),
                               gridspec_kw=dict(wspace=.36, width_ratios=[1.1, 1]))
    for i, (_, key, v) in enumerate(rows):
        r = next(x for x in e3["designs"] if x.get(key) == v)
        m = r["mean"]
        a.barh(i, m, height=.62, color=TEAL if r["design"] == "awcp" else "#B9C4CC", ec="black",
               lw=.5)
        a.plot(r["expected"], i, "o", mfc="white", mec="black", ms=4.5, clip_on=False, zorder=5)
        a.text(max(m, r["expected"]) + .8, i, "0" if m == 0 else f"{m:.1f}" if m >= 1 else f"{m:.2f}",
               va="center")
    a.set_yticks(range(len(rows)), [r[0] for r in rows])
    a.invert_yaxis()
    a.set_xlim(0, 24.5)
    a.set_xlabel("Interval actions per revocation (mean)")
    L = e3["lease_tradeoff"]
    x, y = [r["blocked"] * 100 for r in L], [r["expected_interval"] for r in L]
    b.plot(x, y, "-", color="#8A8A8A", lw=1)
    b.plot(x[1:], y[1:], "o", color="#6F7F8A", ms=5)
    b.plot(x[0], y[0], "s", color=TEAL, ms=6.5, clip_on=False, zorder=5)
    for r, X, Y in zip(L, x, y):
        if r["lease"] in (15, 30, 60, 120):
            b.annotate(f'{r["lease"]} s lease', (X, Y), xytext=(6, 3), textcoords="offset points")
    b.annotate("read at the effect (AWCP)", (x[0], y[0]), xytext=(.14, 9), textcoords="data", ha="left",
               va="center", color=TEAL,
               arrowprops=dict(arrowstyle="-", color=TEAL, lw=.7, shrinkB=3))
    b.set_xlim(.1, .95)
    b.set_ylim(-5, 134)
    b.set_xlabel("Compliant work blocked (% of time)")
    b.set_ylabel("Interval actions per revocation")
    letter(a, "a", -.42)
    letter(b, "b", -.2)
    fig.savefig(out / "Fig4.png")
    plt.close(fig)


def fig3(R, out):
    rows = [r for r in R["e6_reviewers"]["rows"] if r["load"] <= 1.5]
    style = {1: (RUST, "o"), 2: ("#9A6B00", "s"), 5: (NAVY, "^"), 10: (TEAL, "D")}
    get = lambda q, c, k, m=1: zip(*[(100 * r["load"], m * r[k]) for r in rows
                                     if (r["pressure"], r["staff"]) == (q, c)])
    fig, axes = plt.subplots(1, 3, figsize=(WIDTH + .35, 2.5), gridspec_kw=dict(wspace=.36))
    a, b, c3 = axes
    for c, (col, mk) in style.items():
        a.plot(*get("high", c, "time"), mk + "-", color=col, ms=3.5, lw=1.1,
               label=f"{c} reviewer" + "s" * (c > 1))
    for ax, q in ((b, "high"), (c3, "none")):
        for key, ls, fill, what in (("harm_passed", "-", None, "fallback"),
                                    ("harm_auto", "--", "white", "automatic approval")):
            for c in (1, 10):
                col, mk = style[c]
                ax.plot(*get(q, c, key, 100), mk + ls, color=col, mfc=fill or col, ms=3.5, lw=1.1,
                        label=f"{c}, {what}")
    for ax, n, lab in ((a, "a", "Mean time to outcome (minutes)"),
                       (b, "b", "Harmful actions approved (%)"),
                       (c3, "c", "Harmful actions approved (%)")):
        ax.axvline(100, color="#AAAAAA", lw=.7, ls=":")
        ax.set_xticks([50, 100, 150])
        ax.set_xlim(10, 158)
        ax.set_ylim(0, 65)
        ax.set_ylabel(lab)
        ax.text(-.2, 1.03, n, transform=ax.transAxes, fontsize=10, fontweight="bold")
    b.set_xlabel("Held actions (% of reviewing capacity)")
    a.legend(loc="lower left", bbox_to_anchor=(-.1, 1.08), ncol=2, handlelength=1.6,
             columnspacing=.8, borderaxespad=0)
    b.legend(loc="lower left", bbox_to_anchor=(.2, 1.08), ncol=2, handlelength=2.4,
             columnspacing=1.2, borderaxespad=0)
    fig.savefig(out / "Fig3.png")
    plt.close(fig)


if __name__ == "__main__":
    res = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results"
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "figures"
    out.mkdir(parents=True, exist_ok=True)
    R = {p.stem: json.loads(p.read_text()) for p in res.glob("*.json")}
    for f in (fig1, fig2, fig3, fig4):
        f(R, out)
        print("drew", f.__name__)
