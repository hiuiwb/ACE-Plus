#!/usr/bin/env python3
"""
Plot System Performance results using seaborn.

Reads output/throughput.csv and output/component_breakdown.csv
and produces:
  output/throughput_scaling.pdf    — events/sec + ms/event vs log size
  output/wall_time.pdf             — wall time vs log size
  output/component_breakdown.pdf   — stacked bar of time fractions
"""
from __future__ import annotations

import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
import seaborn as sns
import pandas as pd
import numpy as np

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")

# ── Style ────────────────────────────────────────────────────────────────
sns.set_theme(style="whitegrid", font="serif", font_scale=1.0,
              rc={"figure.dpi": 150, "axes.edgecolor": ".3",
                  "grid.alpha": 0.35})

PALETTE = sns.color_palette("muted")
C_BLUE = PALETTE[0]
C_RED = PALETTE[3]
C_KB = PALETTE[0]       # blue
C_DET = PALETTE[1]      # orange
C_SCO = PALETTE[2]      # green


def _k_fmt(x, _):
    return f"{x/1000:.0f}K" if x >= 1000 else f"{int(x)}"


def plot_throughput(tp: pd.DataFrame):
    fig, ax1 = plt.subplots(figsize=(5.5, 3.5))

    sns.lineplot(x="events", y="events_per_sec", data=tp, ax=ax1,
                 marker="o", color=C_BLUE, linewidth=1.8, markersize=6,
                 label="Throughput")
    ax1.set_xlabel("Log size (events)")
    ax1.set_ylabel("Throughput (events/sec)")
    ax1.xaxis.set_major_formatter(ticker.FuncFormatter(_k_fmt))

    ax2 = ax1.twinx()
    sns.lineplot(x="events", y="ms_per_event", data=tp, ax=ax2,
                 marker="s", color=C_RED, linewidth=1.2, markersize=5,
                 linestyle="--", label="Latency")
    ax2.set_ylabel("Latency (ms/event)")

    lines1, labels1 = ax1.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax2.get_legend().remove()
    ax1.legend(lines1 + lines2, labels1 + labels2, loc="center right")

    fig.tight_layout()
    path = os.path.join(OUT_DIR, "throughput_scaling.pdf")
    fig.savefig(path, bbox_inches="tight")
    print(f"Saved: {path}")
    plt.close(fig)


def plot_component_breakdown(bd: pd.DataFrame):
    fig, ax = plt.subplots(figsize=(5.5, 3.5))

    labels = [_k_fmt(n, None) for n in bd["events"]]
    x = np.arange(len(bd))
    width = 0.55

    bottom = np.zeros(len(bd))
    for col, lbl, color in [("kb_incr_pct", "KB Update", C_KB),
                             ("detection_pct", "Detection", C_DET),
                             ("scoring_pct", "Scoring", C_SCO)]:
        vals = bd[col].values
        ax.bar(x, vals, width, bottom=bottom, label=lbl, color=color,
               edgecolor="white", linewidth=0.5)
        bottom += vals

    ax.set_xlabel("Log size")
    ax.set_ylabel("Time share (%)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.legend(loc="upper right", framealpha=0.9)
    ax.set_ylim(0, 105)
    sns.despine(left=True)

    fig.tight_layout()
    path = os.path.join(OUT_DIR, "component_breakdown.pdf")
    fig.savefig(path, bbox_inches="tight")
    print(f"Saved: {path}")
    plt.close(fig)


def plot_wall_time(tp: pd.DataFrame):
    fig, ax = plt.subplots(figsize=(5.5, 3.5))
    sns.lineplot(x="events", y="wall_sec", data=tp, ax=ax,
                 marker="o", color=C_BLUE, linewidth=1.8, markersize=6)
    ax.set_xlabel("Log size (events)")
    ax.set_ylabel("Wall time (seconds)")
    ax.xaxis.set_major_formatter(ticker.FuncFormatter(_k_fmt))
    sns.despine()

    fig.tight_layout()
    path = os.path.join(OUT_DIR, "wall_time.pdf")
    fig.savefig(path, bbox_inches="tight")
    print(f"Saved: {path}")
    plt.close(fig)


def main():
    tp = pd.read_csv(os.path.join(OUT_DIR, "throughput.csv"))
    bd = pd.read_csv(os.path.join(OUT_DIR, "component_breakdown.csv"))

    plot_throughput(tp)
    plot_component_breakdown(bd)
    plot_wall_time(tp)

    # Print LaTeX-ready table
    print("\n% LaTeX table rows:")
    for _, row in tp.iterrows():
        print(f"\\num{{{int(row['events'])}}} & "
              f"{row['wall_sec']:.2f} & "
              f"\\num{{{int(row['events_per_sec'])}}} & "
              f"{row['ms_per_event']:.3f} \\\\")


if __name__ == "__main__":
    main()
