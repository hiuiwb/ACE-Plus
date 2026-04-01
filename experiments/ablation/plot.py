#!/usr/bin/env python3
"""
Plot ablation study results for §V-D.

Produces:
  output/ablation_no_volume.pdf    — No Volume panel
  output/ablation_no_duration.pdf  — No Duration panel
  output/ablation_no_breadth.pdf   — No Breadth panel
  output/ablation_timelines.pdf    — combined 3-panel figure
"""
from __future__ import annotations
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import seaborn as sns
import pandas as pd
import numpy as np

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")

# Match comparison/plot.py style
sns.set_theme(style="white", font="serif", font_scale=1.2,
              rc={"figure.dpi": 150,
                  "axes.edgecolor": "black",
                  "axes.linewidth": 1.25,
                  "axes.grid": True,
                  "grid.color": "lightgray",
                  "grid.linestyle": "--",
                  "font.weight": "bold",
                  "axes.labelweight": "bold"})

LABEL_FONT_SIZE = 13
LEGEND_FONT_PROP = {'weight': 'bold', 'size': 11}

NAME_MAP = {
    "Clumsy Admin": "Repetitive",
    "Malicious Snooper": "Burst",
    "Persistent Lagger": "Chronic"
}

PATTERN_STYLE = {
    "Repetitive": {"color": "tab:blue",  "marker": "o", "linestyle": "-",  "markersize": 3},
    "Burst":      {"color": "tab:red",   "marker": "s", "linestyle": "--", "markersize": 3},
    "Chronic":    {"color": "tab:green", "marker": "^", "linestyle": "--", "markersize": 3},
}

PATTERN_LIST = ["Repetitive", "Burst", "Chronic"]

ABLATION_PANELS = [
    ("No Volume",   "(a) No Volume ($w_V=0$)",   "ablation_no_volume.pdf"),
    ("No Duration", "(b) No Duration ($w_T=0$)",  "ablation_no_duration.pdf"),
    ("No Breadth",  "(c) No Breadth ($w_B=0$)",   "ablation_no_breadth.pdf"),
]


def _plot_panel(ax, df_config, df_full=None, title=None):
    """Plot three pattern lines on a single axis, with Full model as faded reference."""
    # Full model reference lines (same color, 60% opacity, no markers)
    if df_full is not None:
        for pat_name in PATTERN_LIST:
            full_sub = df_full[df_full["pattern"] == pat_name]
            style = PATTERN_STYLE[pat_name]
            ax.plot(full_sub["date"], full_sub["score"],
                    color=style["color"], linewidth=1.5, linestyle="-",
                    alpha=0.6, label=f"{pat_name} (Full)")

    # Ablated config lines (full opacity, with markers)
    for pat_name in PATTERN_LIST:
        pat_sub = df_config[df_config["pattern"] == pat_name]
        style = PATTERN_STYLE[pat_name]
        ax.plot(pat_sub["date"], pat_sub["score"],
                color=style["color"], linewidth=2.0,
                linestyle=style["linestyle"],
                marker=style["marker"], markersize=style["markersize"],
                markevery=3, alpha=0.9,
                label=pat_name)

    if title:
        ax.set_title(title, fontweight="bold", fontsize=LABEL_FONT_SIZE)
    ax.set_ylim(-0.05, 1.05)
    ax.set_yticks(np.arange(0.0, 1.1, 0.2))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b '%y"))
    ax.xaxis.set_major_locator(mdates.MonthLocator(interval=3))
    plt.setp(ax.get_xticklabels(), rotation=0, ha="center",
             fontsize=LABEL_FONT_SIZE - 2, fontweight="bold")
    plt.setp(ax.get_yticklabels(), fontsize=LABEL_FONT_SIZE - 2, fontweight="bold")


def main():
    df = pd.read_csv(os.path.join(OUT_DIR, "ablation_timelines.csv"))
    df["date"] = pd.to_datetime(df["date"])
    df["pattern"] = df["pattern"].replace(NAME_MAP)

    df_full = df[df["config"] == "Full"]

    # ── Individual panel PDFs ───────────────────────────────────────────
    for config_name, title, fname in ABLATION_PANELS:
        fig, ax = plt.subplots(figsize=(6, 4))
        sub = df[df["config"] == config_name]
        _plot_panel(ax, sub, df_full)
        ax.set_xlabel("Timeline", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=8)
        ax.set_ylabel("Compliance Score", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=8)
        ax.legend(loc="lower right", ncol=2, frameon=True, edgecolor="black",
                  framealpha=0.7, prop=LEGEND_FONT_PROP)
        fig.tight_layout()
        path = os.path.join(OUT_DIR, fname)
        fig.savefig(path, bbox_inches="tight")
        print(f"Saved: {path}")
        plt.close(fig)

    # ── Combined 3-panel figure ─────────────────────────────────────────
    fig, axes = plt.subplots(1, 3, figsize=(18, 4.5), sharey=True)
    for idx, (config_name, title, _) in enumerate(ABLATION_PANELS):
        ax = axes[idx]
        sub = df[df["config"] == config_name]
        _plot_panel(ax, sub, df_full, title=title)
        ax.set_xlabel("Timeline", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=8)
        if idx == 0:
            ax.set_ylabel("Compliance Score", fontweight="bold",
                          fontsize=LABEL_FONT_SIZE, labelpad=8)
        ax.legend(loc="lower right", ncol=2, frameon=True, edgecolor="black",
                  framealpha=0.7, prop=LEGEND_FONT_PROP)

    fig.tight_layout()
    path = os.path.join(OUT_DIR, "ablation_timelines.pdf")
    fig.savefig(path, bbox_inches="tight")
    print(f"Saved: {path}")
    plt.close(fig)


if __name__ == "__main__":
    main()
