#!/usr/bin/env python3
"""
Plot scoring model comparison results for §V-C.

Produces:
  output/pattern_timelines.pdf   — combined ACE+ timelines (reference style)
  output/pattern_repetitive.pdf  — Repetitive Access: all methods
  output/pattern_burst.pdf       — Burst Breach: all methods
  output/pattern_chronic.pdf     — Chronic Non-compliance: all methods
  output/pattern_comparison.pdf  — grouped bar chart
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

# 全包围边框 (style="white") 并开启网格 (axes.grid=True)，并在 rc 中全局设定字体加粗
sns.set_theme(style="white", font="serif", font_scale=1.2,
              rc={"figure.dpi": 150, 
                  "axes.edgecolor": "black", 
                  "axes.linewidth": 1.25,
                  "axes.grid": True,
                  "grid.color": "lightgray",
                  "grid.linestyle": "--",
                  "font.weight": "bold",           # 全局默认字体加粗
                  "axes.labelweight": "bold"})     # 轴标签加粗

# 统一的字体大小设置：全局改为 15
LABEL_FONT_SIZE = 15
# 定义统一的图例字体属性（加粗+字号）
LEGEND_FONT_PROP = {'weight': 'bold', 'size': LABEL_FONT_SIZE}

# 映射字典：将老名字映射为简洁的新名字，兼容旧数据
NAME_MAP = {
    "Clumsy Admin": "Repetitive",
    "Malicious Snooper": "Burst",
    "Persistent Lagger": "Chronic"
}

# 使用新名称配置样式
PATTERN_STYLE = {
    "Repetitive": {"color": "tab:blue",  "marker": "o", "linestyle": "-",  "markersize": 3},
    "Burst":      {"color": "tab:red",   "marker": "s", "linestyle": "--", "markersize": 3},
    "Chronic":    {"color": "tab:green", "marker": "^", "linestyle": "--", "markersize": 3},
}

PATTERN_LIST = ["Repetitive", "Burst", "Chronic"]


def plot_combined_timelines():
    """Combined ACE+ timelines matching reference figure style."""
    df = pd.read_csv(os.path.join(OUT_DIR, "archetype_timelines.csv"))
    df["date"] = pd.to_datetime(df["date"])
    df["archetype"] = df["archetype"].replace(NAME_MAP)
    # 兼容处理：确保数据中的 ACE 都被统一为 ACE+
    df["method"] = df["method"].replace({"ACE": "ACE+"})

    fig, ax = plt.subplots(figsize=(6, 4))

    for pat_name in PATTERN_LIST:
        sub = df[(df["archetype"] == pat_name) & (df["method"] == "ACE+")]
        style = PATTERN_STYLE[pat_name]
        ax.plot(sub["date"], sub["score"],
                color=style["color"], linewidth=2.0,
                linestyle=style["linestyle"],
                marker=style["marker"], markersize=style["markersize"],
                markevery=3, alpha=0.9,
                label=f"ACE+: {pat_name}")

    ax.set_xlabel("Timeline", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=10)
    ax.set_ylabel("Compliance Score", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=10)
    
    ax.set_ylim(-0.05, 1.05)
    ax.set_yticks(np.arange(0.0, 1.1, 0.2))
    
    # 使用非常紧凑的 "Mar '25" 格式，大大节省横向空间
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b '%y"))
    ax.xaxis.set_major_locator(mdates.MonthLocator(interval=2))
    
    # 强制设置刻度字体大小为 15，并加粗
    plt.setp(ax.get_xticklabels(), rotation=0, ha="center", fontsize=LABEL_FONT_SIZE, fontweight="bold")
    plt.setp(ax.get_yticklabels(), fontsize=LABEL_FONT_SIZE, fontweight="bold")
    
    # 加入 framealpha=0.7 让白色背景透明一点，透出后面的线和网格，使用 prop 强制加粗图例文字
    ax.legend(loc="lower right", frameon=True, edgecolor="black", framealpha=0.7, prop=LEGEND_FONT_PROP)

    fig.tight_layout()
    os.makedirs(OUT_DIR, exist_ok=True)
    path = os.path.join(OUT_DIR, "pattern_timelines.pdf")
    fig.savefig(path, bbox_inches="tight")
    print(f"Saved: {path}")
    plt.close(fig)


def plot_per_pattern():
    """Separate figure for each pattern showing all methods as timelines."""
    df = pd.read_csv(os.path.join(OUT_DIR, "archetype_timelines.csv"))
    df["date"] = pd.to_datetime(df["date"])
    df["archetype"] = df["archetype"].replace(NAME_MAP)
    # 兼容处理：确保数据中的 ACE 都被统一为 ACE+
    df["method"] = df["method"].replace({"ACE": "ACE+"})

    # 将图例键值更新为 ACE+
    method_styles = {
        "ACE+":       {"color": "tab:blue",   "linewidth": 2.0, "marker": "o", "markersize": 4},
        "Count-Based":{"color": "tab:orange", "linewidth": 1.5, "marker": None, "markersize": 0},
        "Binary":     {"color": "tab:red",    "linewidth": 1.5, "marker": None, "markersize": 0},
        "Beta":       {"color": "tab:purple", "linewidth": 1.5, "marker": None, "markersize": 0},
        "SMA":        {"color": "tab:green",  "linewidth": 1.5, "marker": None, "markersize": 0},
    }

    for pat_name in PATTERN_LIST:
        fig, ax = plt.subplots(figsize=(6, 4))

        for method, style in method_styles.items():
            sub = df[(df["archetype"] == pat_name) & (df["method"] == method)]
            if sub.empty:
                continue
            ax.plot(sub["date"], sub["score"],
                    label=method, color=style["color"],
                    linewidth=style["linewidth"],
                    marker=style["marker"], markersize=style["markersize"],
                    markevery=3, alpha=0.85)

        ax.set_xlabel("Timeline", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=8)
        ax.set_ylabel("Compliance Score", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=8)
        
        ax.set_ylim(-0.05, 1.05)
        ax.set_yticks(np.arange(0.0, 1.1, 0.2))
        
        # 使用非常紧凑的 "Mar '25" 格式，大大节省横向空间
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%b '%y"))
        ax.xaxis.set_major_locator(mdates.MonthLocator(interval=2))
        
        # 强制设置刻度字体大小为 15，并加粗
        plt.setp(ax.get_xticklabels(), rotation=0, ha="center", fontsize=LABEL_FONT_SIZE, fontweight="bold")
        plt.setp(ax.get_yticklabels(), fontsize=LABEL_FONT_SIZE, fontweight="bold")
        
        # 加入 framealpha=0.7 让白色背景透明一点，使用 prop 强制加粗图例文字
        ax.legend(loc="lower right", ncol=2, frameon=True, edgecolor="black", framealpha=0.7, prop=LEGEND_FONT_PROP)

        fig.tight_layout()
        fname = pat_name.lower()
        path = os.path.join(OUT_DIR, f"pattern_{fname}.pdf")
        fig.savefig(path, bbox_inches="tight")
        print(f"Saved: {path}")
        plt.close(fig)


def plot_pattern_bar():
    """Grouped bar chart."""
    df = pd.read_csv(os.path.join(OUT_DIR, "archetype_scores.csv"))
    df["archetype"] = df["archetype"].replace(NAME_MAP)
    # 兼容处理
    df.rename(columns={"ACE": "ACE+"}, inplace=True)
    
    # 将列表中的 ACE 更新为 ACE+
    methods = ["Binary", "Count-Based", "Beta", "SMA", "ACE+"]
    patterns = df["archetype"].tolist()
    x = np.arange(len(patterns))
    width = 0.15
    
    bar_colors = ["tab:red", "tab:orange", "tab:purple", "tab:green", "tab:blue"]

    fig, ax = plt.subplots(figsize=(7, 4))
    for i, method in enumerate(methods):
        vals = df[method].values
        
        # 针对 ACE+ 设置透明度为 1.0
        bar_alpha = 1.0 if method == "ACE+" else 0.3
        
        ax.bar(x + i * width - width * 2, vals, width, label=method,
               color=bar_colors[i], edgecolor="black", linewidth=0.8, alpha=bar_alpha)

    ax.set_xlabel("Pattern", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=10)
    ax.set_ylabel("Compliance Score", fontweight="bold", fontsize=LABEL_FONT_SIZE, labelpad=10)
    ax.set_xticks(x)
    
    ax.set_ylim(0.0, 1.05)
    ax.set_yticks(np.arange(0.0, 1.1, 0.2))
    
    # 强制设置刻度字体大小为 15，并加粗
    ax.set_xticklabels(patterns, fontsize=LABEL_FONT_SIZE, fontweight="bold")
    plt.setp(ax.get_yticklabels(), fontsize=LABEL_FONT_SIZE, fontweight="bold")
    
    # 改为 "lower center"，y坐标设在轴外的上方 (1.05)，使用 prop 强制加粗图例文字
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.05), ncol=3, frameon=False, prop=LEGEND_FONT_PROP)

    fig.tight_layout()
    path = os.path.join(OUT_DIR, "pattern_comparison.pdf")
    fig.savefig(path, bbox_inches="tight")
    print(f"Saved: {path}")
    plt.close(fig)


def main():
    plot_combined_timelines()
    plot_per_pattern()
    plot_pattern_bar()


if __name__ == "__main__":
    main()