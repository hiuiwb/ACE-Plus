#!/usr/bin/env python3
"""
Plot adversarial attack pattern results for §V-E.
Style matches ablation/comparison plots.

Produces:
  output/attack_onoff.pdf, attack_sleeper.pdf, attack_escalation.pdf, attack_recovery.pdf
  output/attack_patterns.pdf (combined 2×2)
  output/recovery_analysis.pdf (heatmap)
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

# Match ablation/comparison style
sns.set_theme(style="white", font="serif", font_scale=1.2,
              rc={"figure.dpi": 150,
                  "axes.edgecolor": "black",
                  "axes.linewidth": 1.25,
                  "axes.grid": True,
                  "grid.color": "lightgray",
                  "grid.linestyle": "--",
                  "font.weight": "bold",
                  "axes.labelweight": "bold"})

LABEL_FONT_SIZE = 15
LEGEND_FONT_PROP = {'weight': 'bold', 'size': 13}

LAMBDA_STYLE = {
    0.01:  {"color": "tab:blue",  "marker": "o", "linestyle": "-",  "label": "λ=0.01"},
    0.005: {"color": "tab:red",   "marker": "s", "linestyle": "--", "label": "λ=0.005"},
    0.003: {"color": "tab:green", "marker": "^", "linestyle": "--", "label": "λ=0.003"},
}


def _setup_ax(ax, xlabel="Timeline"):
    ax.set_xlabel(xlabel, fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=8)
    ax.set_ylabel("Compliance Score", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=8)
    ax.set_ylim(-0.05, 1.05)
    ax.set_yticks(np.arange(0.0, 1.1, 0.2))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b '%y"))
    ax.xaxis.set_major_locator(mdates.MonthLocator(interval=2))
    plt.setp(ax.get_xticklabels(), rotation=0, ha="center",
             fontsize=LABEL_FONT_SIZE - 2, fontweight="bold")
    plt.setp(ax.get_yticklabels(), fontsize=LABEL_FONT_SIZE - 2, fontweight="bold")


def plot_single_lambda(ax, df_pattern, label="ACE+"):
    """Plot a single-λ pattern (On-Off, Sleeper, Escalation)."""
    sub = df_pattern[df_pattern["lambda"] == 0.01]
    ax.plot(sub["date"], sub["score"],
            color="tab:blue", linewidth=2.0, linestyle="-",
            marker="o", markersize=3, markevery=3, alpha=0.9,
            label=label)


def plot_multi_lambda(ax, df_pattern):
    """Plot a multi-λ pattern (Recovery) with different line styles."""
    for lam, style in LAMBDA_STYLE.items():
        sub = df_pattern[df_pattern["lambda"] == lam]
        if sub.empty:
            continue
        ax.plot(sub["date"], sub["score"],
                color=style["color"], linewidth=2.0,
                linestyle=style["linestyle"],
                marker=style["marker"], markersize=3, markevery=3, alpha=0.9,
                label=style["label"])


def _add_violation_shading(ax, day_ranges, max_date):
    """Add red shading for violation periods."""
    from datetime import datetime, timedelta
    BASE = datetime(2025, 1, 1)
    for d_start, d_end in day_ranges:
        ax.axvspan(BASE + timedelta(days=d_start),
                   BASE + timedelta(days=d_end),
                   alpha=0.10, color="red")


def main():
    df = pd.read_csv(os.path.join(OUT_DIR, "attack_trajectories.csv"))
    df["date"] = pd.to_datetime(df["date"])

    panels = [
        ("On-Off",     "attack_onoff.pdf",      [(0, 3), (63, 66), (126, 129)]),
        ("Sleeper",    "attack_sleeper.pdf",     [(90, 91)]),
        ("Escalation", "attack_escalation.pdf",  [(0, 100)]),
        ("Recovery",   "attack_recovery.pdf",    [(0, 6)]),
    ]

    # ── Individual panel PDFs ───────────────────────────────────────
    for name, fname, viol_ranges in panels:
        fig, ax = plt.subplots(figsize=(6, 4))
        sub = df[df["pattern"] == name]
        _add_violation_shading(ax, viol_ranges, sub["date"].max())

        if name == "Recovery":
            plot_multi_lambda(ax, sub)
        else:
            plot_single_lambda(ax, sub, label="ACE+")

        _setup_ax(ax)
        ax.legend(loc="lower right", frameon=True, edgecolor="black",
                  framealpha=0.7, prop=LEGEND_FONT_PROP)
        fig.tight_layout()
        path = os.path.join(OUT_DIR, fname)
        fig.savefig(path, bbox_inches="tight")
        print(f"Saved: {path}")
        plt.close(fig)

    # ── Combined 2×2 figure ─────────────────────────────────────────
    fig, axes = plt.subplots(2, 2, figsize=(12, 8))
    subtitles = ["(a) On-Off", "(b) Sleeper", "(c) Escalation", "(d) Recovery"]

    for idx, ((name, _, viol_ranges), subtitle) in enumerate(zip(panels, subtitles)):
        ax = axes.flat[idx]
        sub = df[df["pattern"] == name]
        _add_violation_shading(ax, viol_ranges, sub["date"].max())

        if name == "Recovery":
            plot_multi_lambda(ax, sub)
        else:
            plot_single_lambda(ax, sub, label="ACE+")

        _setup_ax(ax)
        ax.set_title(subtitle, fontweight="bold", fontsize=LABEL_FONT_SIZE)
        ax.legend(loc="lower right", frameon=True, edgecolor="black",
                  framealpha=0.7, prop=LEGEND_FONT_PROP)

    fig.tight_layout()
    path = os.path.join(OUT_DIR, "attack_patterns.pdf")
    fig.savefig(path, bbox_inches="tight")
    print(f"Saved: {path}")
    plt.close(fig)

    # ── Recovery heatmap ────────────────────────────────────────────
    rec_df = pd.read_csv(os.path.join(OUT_DIR, "recovery_times.csv"))
    pivot = rec_df.pivot(index="lambda", columns="threshold", values="recovery_months")
    pivot = pivot.sort_index(ascending=False)

    fig, ax = plt.subplots(figsize=(5, 3))
    mask = pivot.isna()
    sns.heatmap(pivot, annot=True, fmt=".1f", cmap="YlOrRd_r", ax=ax,
                linewidths=0.5, mask=mask, cbar_kws={"label": "Months"})
    for i in range(pivot.shape[0]):
        for j in range(pivot.shape[1]):
            if mask.iloc[i, j]:
                ax.text(j + 0.5, i + 0.5, ">9m", ha="center", va="center",
                        fontsize=9, color="gray")
    ax.set_xlabel("Score Threshold", fontweight="bold", fontsize=LABEL_FONT_SIZE)
    ax.set_ylabel("λ", fontweight="bold", fontsize=LABEL_FONT_SIZE)
    fig.tight_layout()
    path = os.path.join(OUT_DIR, "recovery_analysis.pdf")
    fig.savefig(path, bbox_inches="tight")
    print(f"Saved: {path}")
    plt.close(fig)


if __name__ == "__main__":
    main()
