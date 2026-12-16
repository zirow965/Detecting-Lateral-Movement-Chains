"""Draw the four running time figures of the report (Figs. 1-4) from the CSV
written by `cargo run --release -- all`.

Usage: python scripts/plot.py [results/all.csv] [figures/]

Writes runtime_scale, runtime_k, runtime_delta and runtime_density as .png and .pdf.
DFS runs stopped by the call budget (completed=false) are drawn as hollow
markers at the time they were stopped: a lower bound, not a measurement.
Needs matplotlib (pip install matplotlib).
"""
import csv
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

STYLE = {
    "dp": dict(color="#1f77b4", marker="o", label="DP + sorted deque"),
    "dfs": dict(color="#d62728", marker="^", label="DFS (brute force)"),
    "sort": dict(color="#7f7f7f", marker=".", label="sort (shared preprocessing)"),
}
# experiment -> (CSV column on the x axis, axis label)
XKEY = {
    "scale": ("n_events", "events E"),
    "density": ("n_events", "events per day"),
    "k": ("k", "chain length threshold k"),
    "delta": ("delta", "window Δ (s)"),
}


def runtime_plot(rows, exp, out):
    xk, xlabel = XKEY[exp]
    series = defaultdict(list)
    for r in rows:
        if r["experiment"] == exp and r["algo"] in STYLE:
            series[r["algo"]].append((float(r[xk]), float(r["median_s"]), r["completed"] == "true"))
    if not series:
        return
    fig, ax = plt.subplots(figsize=(5.5, 4.6))
    for algo, pts in series.items():
        st = STYLE[algo]
        pts.sort()
        xs = [p[0] for p in pts if p[2]]
        ys = [max(p[1], 1e-7) for p in pts if p[2]]
        ax.plot(xs, ys, linestyle="-", **st)
        stopped = [(p[0], p[1]) for p in pts if not p[2]]
        if stopped:
            ax.scatter([s[0] for s in stopped], [s[1] for s in stopped], facecolors="none",
                       edgecolors=st["color"], marker=st["marker"], s=70,
                       label=f"{st['label']}: stopped at budget")
    ax.set_yscale("log")
    lo, hi = ax.get_ylim()
    ax.set_ylim(lo, hi * 3)
    if exp in ("scale", "density", "delta"):
        ax.set_xscale("log")
    ax.set_xlabel(xlabel)
    ax.set_ylabel("running time (s, median)")
    ax.grid(True, which="both", alpha=0.3)
    ax.legend(fontsize=7, loc="upper center", bbox_to_anchor=(0.5, -0.16), ncol=2, frameon=False)
    fig.tight_layout()
    fig.savefig(out / f"runtime_{exp}.png", dpi=200)
    fig.savefig(out / f"runtime_{exp}.pdf")
    plt.close(fig)


def main():
    src = Path(sys.argv[1] if len(sys.argv) > 1 else "results/all.csv")
    out = Path(sys.argv[2] if len(sys.argv) > 2 else "figures")
    out.mkdir(parents=True, exist_ok=True)
    with open(src, newline="") as f:
        rows = list(csv.DictReader(f))
    for exp in XKEY:
        runtime_plot(rows, exp, out)
    print(f"figures written to {out}/")


if __name__ == "__main__":
    main()
