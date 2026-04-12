#!/usr/bin/env python3
"""
Plot parameter calibration results for §V-F.
Style matches ablation/adversarial/comparison plots.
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

# Match ablation/adversarial style
sns.set_theme(style="white", font="serif", font_scale=1.2,
              rc={"figure.dpi": 150,
                  "axes.edgecolor": "black",
                  "axes.linewidth": 1.25,
                  "axes.grid": True,
                  "grid.color": "lightgray",
                  "grid.linestyle": "--",
                  "font.weight": "bold",
                  "axes.labelweight": "bold"})

LABEL_FONT_SIZE = 25
LEGEND_FONT_PROP = {'weight': 'bold', 'size': 25}

NAME_MAP = {
    "Clumsy Admin": "Repetitive",
    "Malicious Snooper": "Burst",
    "Persistent Lagger": "Chronic"
}

PATTERN_LIST = ["Repetitive", "Burst", "Chronic"]

# 3 distinct line styles for parameter values
PARAM_STYLES = [
    {"color": "tab:blue",  "marker": "o", "linestyle": "-",  "markersize": 3},
    {"color": "tab:red",   "marker": "s", "linestyle": "--", "markersize": 3},
    {"color": "tab:green", "marker": "^", "linestyle": "-.", "markersize": 3},
]


def _setup_ax(ax):
    ax.set_ylim(-0.05, 1.05)
    ax.set_yticks(np.arange(0.0, 1.1, 0.2))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b"))
    ax.xaxis.set_major_locator(mdates.MonthLocator(interval=2))
    plt.setp(ax.get_xticklabels(), rotation=0, ha="center",
             fontsize=LABEL_FONT_SIZE - 2, fontweight="bold")
    plt.setp(ax.get_yticklabels(), fontsize=LABEL_FONT_SIZE - 2, fontweight="bold")


def _plot_sweep(csv_file, param_col, param_values, param_fmt, fig_prefix, subtitles):
    """Generic 3-panel sweep plot: one panel per pattern, lines per param value."""
    df = pd.read_csv(os.path.join(OUT_DIR, csv_file))
    df["date"] = pd.to_datetime(df["date"])
    df["pattern"] = df["pattern"].replace(NAME_MAP)

    # Individual panels
    for pat_name in PATTERN_LIST:
        fig, ax = plt.subplots(figsize=(7, 5))
        for i, val in enumerate(param_values):
            sub = df[(df[param_col] == val) & (df["pattern"] == pat_name)]
            style = PARAM_STYLES[i]
            ax.plot(sub["date"], sub["score"],
                    color=style["color"], linewidth=2.0,
                    linestyle=style["linestyle"],
                    marker=style["marker"], markersize=style["markersize"],
                    markevery=3, alpha=0.9,
                    label=param_fmt(val))

        ax.set_title(pat_name, fontweight="bold", fontsize=30)
        ax.set_xlabel("Timeline", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=8)
        ax.set_ylabel("Compliance Score", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=8)
        _setup_ax(ax)
        ax.legend(loc="lower right", frameon=True, edgecolor="black",
                  framealpha=0.7, prop=LEGEND_FONT_PROP)
        fig.tight_layout()
        fname = f"{fig_prefix}_{pat_name.lower()}.pdf"
        path = os.path.join(OUT_DIR, fname)
        fig.savefig(path, bbox_inches="tight")
        print(f"Saved: {path}")
        plt.close(fig)

    # Combined 3-panel figure
    fig, axes = plt.subplots(1, 3, figsize=(18, 4.5), sharey=True)
    for idx, pat_name in enumerate(PATTERN_LIST):
        ax = axes[idx]
        for i, val in enumerate(param_values):
            sub = df[(df[param_col] == val) & (df["pattern"] == pat_name)]
            style = PARAM_STYLES[i]
            ax.plot(sub["date"], sub["score"],
                    color=style["color"], linewidth=2.0,
                    linestyle=style["linestyle"],
                    marker=style["marker"], markersize=style["markersize"],
                    markevery=3, alpha=0.9,
                    label=param_fmt(val))

        ax.set_title(subtitles[idx], fontweight="bold", fontsize=LABEL_FONT_SIZE)
        ax.set_xlabel("Timeline", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=8)
        if idx == 0:
            ax.set_ylabel("Compliance Score", fontweight="bold",
                          fontsize=LABEL_FONT_SIZE, labelpad=8)
        _setup_ax(ax)
        ax.legend(loc="lower right", frameon=True, edgecolor="black",
                  framealpha=0.7, prop=LEGEND_FONT_PROP)

    fig.tight_layout()
    path = os.path.join(OUT_DIR, f"{fig_prefix}_combined.pdf")
    fig.savefig(path, bbox_inches="tight")
    print(f"Saved: {path}")
    plt.close(fig)


def plot_threshold():
    """Threshold analysis: 3 patterns with zone shading."""
    df = pd.read_csv(os.path.join(OUT_DIR, "threshold_analysis.csv"))
    df["date"] = pd.to_datetime(df["date"])
    df["pattern"] = df["pattern"].replace(NAME_MAP)

    PATTERN_STYLE = {
        "Repetitive": {"color": "tab:blue",  "marker": "o", "linestyle": "-",  "markersize": 3},
        "Burst":      {"color": "tab:red",   "marker": "s", "linestyle": "--", "markersize": 3},
        "Chronic":    {"color": "tab:green", "marker": "^", "linestyle": "--", "markersize": 3},
    }

    fig, ax = plt.subplots(figsize=(7, 4.5))

    # Zone shading
    ax.axhspan(0.8, 1.05, alpha=0.08, color="green")
    ax.axhspan(0.5, 0.8, alpha=0.08, color="orange")
    ax.axhspan(-0.05, 0.5, alpha=0.08, color="red")
    ax.axhline(0.8, color="green", linestyle=":", linewidth=1.0, alpha=0.6)
    ax.axhline(0.5, color="orange", linestyle=":", linewidth=1.0, alpha=0.6)

    # Add zone labels
    ax.text(df["date"].iloc[-1], 0.9, " Compliant", fontsize=10,
            fontweight="bold", color="green", va="center")
    ax.text(df["date"].iloc[-1], 0.65, " Warning", fontsize=10,
            fontweight="bold", color="orange", va="center")
    ax.text(df["date"].iloc[-1], 0.25, " Non-compliant", fontsize=10,
            fontweight="bold", color="red", va="center")

    for pat_name in PATTERN_LIST:
        sub = df[df["pattern"] == pat_name]
        style = PATTERN_STYLE[pat_name]
        ax.plot(sub["date"], sub["score"],
                color=style["color"], linewidth=2.0,
                linestyle=style["linestyle"],
                marker=style["marker"], markersize=style["markersize"],
                markevery=3, alpha=0.9,
                label=pat_name)

    ax.set_xlabel("Timeline", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=8)
    ax.set_ylabel("Compliance Score", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=8)
    _setup_ax(ax)
    ax.legend(loc="lower right", frameon=True, edgecolor="black",
              framealpha=0.7, prop=LEGEND_FONT_PROP,
              bbox_to_anchor=(0.95, 0.0))

    fig.tight_layout()
    path = os.path.join(OUT_DIR, "calibration_threshold.pdf")
    fig.savefig(path, bbox_inches="tight")
    print(f"Saved: {path}")
    plt.close(fig)


def main():
    _plot_sweep("lambda_sensitivity.csv", "lambda", [0.005, 0.01, 0.02],
                lambda v: f"λ={v}", "calibration_lambda",
                ["(a) Repetitive", "(b) Burst", "(c) Chronic"])

    _plot_sweep("W_sensitivity.csv", "W", [30, 90, 180],
                lambda v: f"W={v}d", "calibration_window",
                ["(a) Repetitive", "(b) Burst", "(c) Chronic"])

    _plot_sweep("alpha_V_sensitivity.csv", "alpha_V", [5, 15, 30],
                lambda v: f"α_V={v}", "calibration_alpha",
                ["(a) Repetitive", "(b) Burst", "(c) Chronic"])

    plot_threshold()


if __name__ == "__main__":
    main()
