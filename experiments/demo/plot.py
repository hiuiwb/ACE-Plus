#!/usr/bin/env python3
"""
ACE+ Demo — 2 focused figures demonstrating scoring granularity.

  fig1_score_vs_violations.pdf — Scatter: same violation count → different scores
  score_timeline.pdf     — Timeline: principals with similar counts but divergent trajectories
  principal_summary.csv       — Per-principal data
  pipeline_metrics.csv        — Aggregate metrics
"""
from __future__ import annotations

import json
import os
import sys
import time
from collections import Counter, defaultdict
from datetime import timedelta

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import seaborn as sns
import numpy as np
import pandas as pd

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)

from models.event import SystemEvent
from kb.kb_manager import KnowledgeBaseManager
from policy.parser import load_policy
from auditing.auditor import ComplianceAuditor
from scoring.scorer import ComplianceScorer, ScoringConfig

# ── Unified style ────────────────────────────────────────────────────────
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
LEGEND_FONT_PROP = {'weight': 'bold', 'size': LABEL_FONT_SIZE}

ROLE_COLORS = {"System": "tab:red", "Billing Clerk": "tab:blue", "Doctor": "tab:green"}


def load_events(csv_path):
    df = pd.read_csv(csv_path)
    events = []
    for _, row in df.iterrows():
        attrs = json.loads(row["attrs"]) if pd.notna(row.get("attrs", None)) else {}
        events.append(SystemEvent(
            log_id=row["log_id"], actor=row["actor"], action=row["action"],
            target=row["target"], timestamp=row["timestamp"],
            attrs=attrs, label=row.get("label", ""),
        ))
    return events


def get_role(p):
    if p == "system": return "System"
    if p.startswith("bclerk"): return "Billing Clerk"
    if p.startswith("doc"): return "Doctor"
    return "Other"


def main():
    OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
    DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    os.makedirs(OUT_DIR, exist_ok=True)

    # ── Load & audit ─────────────────────────────────────────────────
    kb_path      = os.path.join(DATA_DIR, "knowledge_base.csv")
    policy_path  = os.path.join(PROJECT_ROOT, "policy", "policy.json")
    staff_path   = os.path.join(DATA_DIR, "staff_events.csv")
    request_path = os.path.join(DATA_DIR, "request_events.csv")

    print("Loading data ...")
    staff_events   = load_events(staff_path)
    request_events = load_events(request_path)
    all_events     = staff_events + request_events

    kb     = KnowledgeBaseManager(kb_path)
    policy = load_policy(policy_path)

    print(f"Auditing {len(all_events):,} events ...")
    t0 = time.time()
    auditor    = ComplianceAuditor(kb, policy)
    violations = auditor.audit_log(all_events)
    audit_time = time.time() - t0
    print(f"  {len(violations):,} violations in {audit_time:.2f}s")

    # ── Score all principals (incremental) ───────────────────────────
    print("Computing scores ...")
    cfg    = ScoringConfig()
    scorer = ComplianceScorer(cfg, kb)
    violations_sorted = sorted(violations, key=lambda v: v.timestamp)

    t_min = violations_sorted[0].timestamp
    t_max = violations_sorted[-1].timestamp
    all_actors = {e.actor for e in all_events}

    # Score all violations
    for v in violations_sorted:
        scorer.record_violation(v)
    final_scores = {p: scorer.query_score(p, t_max) for p in all_actors}

    # Violation stats
    viol_by_p = defaultdict(Counter)
    for v in violations:
        viol_by_p[v.principal][v.vtype] += 1

    viol_principals = {v.principal for v in violations}

    print("Generating figures ...")

    # Build scatter data for principal selection
    scatter_data = []
    for p in sorted(viol_principals):
        role = get_role(p)
        n_v  = sum(viol_by_p[p].values())
        s    = final_scores[p]
        scatter_data.append((p, role, n_v, s))
    df_scatter = pd.DataFrame(scatter_data, columns=["principal", "role", "violations", "score"])

    # ════════════════════════════════════════════════════════════════
    # Score Timeline + Per-Rule Violation Bars
    # ════════════════════════════════════════════════════════════════

    # Select 4 principals: 2 pairs with similar count but different score
    # Plus 1 clean principal for reference
    candidates = df_scatter.sort_values("violations", ascending=False)
    selected = []

    # Pick a high-score and low-score principal at similar violation count
    for target_n in [10, 8, 5, 4]:
        same = candidates[(candidates["violations"] >= target_n - 1) &
                           (candidates["violations"] <= target_n + 1)]
        if len(same) >= 2:
            hi_p = same.loc[same["score"].idxmax(), "principal"]
            lo_p = same.loc[same["score"].idxmin(), "principal"]
            if hi_p not in selected:
                selected.append(hi_p)
            if lo_p not in selected:
                selected.append(lo_p)
            if len(selected) >= 4:
                break

    # Fill to at least 3
    if len(selected) < 3:
        for _, row in candidates.iterrows():
            if row["principal"] not in selected:
                selected.append(row["principal"])
            if len(selected) >= 4:
                break

    selected = selected[:4]
    print(f"  Timeline principals: {selected}")

    # Compute incremental timelines
    n_points  = 200
    total_sec = (t_max - t_min).total_seconds()
    time_points = [t_min + timedelta(seconds=total_sec / n_points * i)
                   for i in range(n_points + 1)]

    scorer_tl = ComplianceScorer(cfg, kb)
    vi = 0
    timeline = {p: [] for p in selected}
    for t in time_points:
        while vi < len(violations_sorted) and violations_sorted[vi].timestamp <= t:
            scorer_tl.record_violation(violations_sorted[vi])
            vi += 1
        for p in selected:
            timeline[p].append(scorer_tl.query_score(p, t))

    # Collect per-rule (SID) violations with timestamps for selected principals
    sid_viols = []  # (principal, short_sid, timestamp)
    for v in violations:
        if v.principal in selected:
            for sid in v.sids:
                short_sid = sid.split(":")[0]
                sid_viols.append((v.principal, short_sid, v.timestamp))
    all_sids = sorted({s for _, s, _ in sid_viols})
    n_rules = len(all_sids)

    # Bin violations into monthly buckets aligned with timeline
    from datetime import datetime
    # Create monthly bins covering the full timeline
    month_starts = []
    cur = datetime(t_min.year, t_min.month, 1)
    end_month = datetime(t_max.year, t_max.month, 1) + timedelta(days=32)
    end_month = datetime(end_month.year, end_month.month, 1)
    while cur < end_month:
        month_starts.append(cur)
        if cur.month == 12:
            cur = datetime(cur.year + 1, 1, 1)
        else:
            cur = datetime(cur.year, cur.month + 1, 1)

    n_months = len(month_starts) - 1
    month_centers = [month_starts[i] + (month_starts[i+1] - month_starts[i]) / 2
                     for i in range(n_months)]
    month_labels = [f"{ms.strftime('%b')}" for ms in month_starts[:-1]]

    # Count violations per (month, rule, principal)
    month_rule_p = defaultdict(lambda: defaultdict(Counter))  # month_idx -> sid -> principal -> count
    for principal, sid, ts in sid_viols:
        for mi in range(n_months):
            if month_starts[mi] <= ts < month_starts[mi + 1]:
                month_rule_p[mi][sid][principal] += 1
                break

    markers_list = ["o", "s", "^", "D"]
    colors_list = ["tab:blue", "tab:red", "tab:green", "tab:purple"]
    rule_hatches = ["", "//", "\\\\", "xx", ".."]

    # ── Figure A: Score Timeline ──────────────────────────────────────
    fig, ax = plt.subplots(figsize=(10, 4))
    ax.axhspan(0.8, 1.05, alpha=0.06, color="green")
    ax.axhspan(0.5, 0.8, alpha=0.06, color="orange")
    ax.axhspan(-0.05, 0.5, alpha=0.06, color="red")
    ax.axhline(0.8, color="green", linestyle=":", linewidth=0.8, alpha=0.5)
    ax.axhline(0.5, color="orange", linestyle=":", linewidth=0.8, alpha=0.5)

    for i, p in enumerate(selected):
        n_v = sum(viol_by_p[p].values())
        s = final_scores[p]
        label = f"{p} ({n_v} viols, score={s:.2f})"
        ax.plot(time_points, timeline[p], label=label,
                color=colors_list[i], linewidth=1.8,
                marker=markers_list[i], markersize=3, markevery=5)

    ax.set_xlabel("Timeline", fontweight="bold", fontsize=LABEL_FONT_SIZE)
    ax.set_ylabel("Compliance Score", fontweight="bold", fontsize=LABEL_FONT_SIZE)
    ax.set_ylim(-0.05, 1.05)
    ax.set_yticks(np.arange(0.0, 1.1, 0.2))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b '%y"))
    ax.xaxis.set_major_locator(mdates.MonthLocator(interval=2))
    plt.setp(ax.get_xticklabels(), fontsize=LABEL_FONT_SIZE, fontweight="bold")
    plt.setp(ax.get_yticklabels(), fontsize=LABEL_FONT_SIZE, fontweight="bold")
    ax.legend(loc="lower left", frameon=True, edgecolor="black",
              framealpha=0.7, prop=LEGEND_FONT_PROP)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "score_timeline.pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(OUT_DIR, "score_timeline.png"), bbox_inches="tight")
    print(f"  Saved: score_timeline.pdf/png")
    plt.close(fig)

    # ── Figure B: Per-Rule Violation Bars ─────────────────────────────
    fig, ax = plt.subplots(figsize=(10, 4))
    group_width = 20
    bar_width = group_width / max(n_rules, 1)

    for mi in range(n_months):
        center = month_centers[mi]
        for ri, sid in enumerate(all_sids):
            offset_days = (ri - (n_rules - 1) / 2) * bar_width
            bar_x = center + timedelta(days=offset_days)
            hatch = rule_hatches[ri % len(rule_hatches)]

            bottom = 0
            p_counts = month_rule_p[mi].get(sid, {})
            for pi, p in enumerate(selected):
                cnt = p_counts.get(p, 0)
                draw_cnt = cnt if cnt > 0 else 0.15
                alpha = 1.0 if cnt > 0 else 0.25
                ax.bar(bar_x, draw_cnt, width=timedelta(days=bar_width * 0.85),
                       bottom=bottom, color=colors_list[pi],
                       edgecolor="black", linewidth=0.4,
                       hatch=hatch, alpha=alpha)
                bottom += draw_cnt

    ax.set_xlabel("Timeline", fontweight="bold", fontsize=LABEL_FONT_SIZE)
    ax.set_ylabel("Violations", fontweight="bold", fontsize=LABEL_FONT_SIZE)
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b '%y"))
    ax.xaxis.set_major_locator(mdates.MonthLocator(interval=2))
    plt.setp(ax.get_xticklabels(), fontsize=LABEL_FONT_SIZE, fontweight="bold",
             rotation=0, ha="center")
    plt.setp(ax.get_yticklabels(), fontsize=LABEL_FONT_SIZE, fontweight="bold")

    from matplotlib.patches import Patch
    rule_patches = [Patch(facecolor="lightgray", edgecolor="black",
                          hatch=rule_hatches[ri % len(rule_hatches)],
                          label=sid) for ri, sid in enumerate(all_sids)]
    ax.legend(handles=rule_patches, loc="upper left", frameon=True,
              edgecolor="black", framealpha=0.7, ncol=2,
              prop=LEGEND_FONT_PROP,
              title="Policy Rules", title_fontproperties={'weight': 'bold', 'size': LABEL_FONT_SIZE - 2})
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "violation_bars.pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(OUT_DIR, "violation_bars.png"), bbox_inches="tight")
    print(f"  Saved: violation_bars.pdf/png")
    plt.close(fig)

    # ════════════════════════════════════════════════════════════════
    # CSV
    # ════════════════════════════════════════════════════════════════
    rows = []
    for p in sorted(final_scores.keys()):
        vc = viol_by_p[p]
        rows.append({
            "principal": p, "role": get_role(p),
            "total_violations": sum(vc.values()),
            "vperm": vc.get("Vperm", 0), "vproh": vc.get("Vproh", 0),
            "vduty": vc.get("Vduty", 0),
            "final_score": round(final_scores[p], 6),
        })
    pd.DataFrame(rows).sort_values("final_score").to_csv(
        os.path.join(OUT_DIR, "principal_summary.csv"), index=False)

    scores_all = list(final_scores.values())
    metrics = [
        ("total_events", len(all_events)),
        ("total_violations", len(violations)),
        ("violation_rate", round(len(violations) / len(all_events), 4)),
        ("principals", len(final_scores)),
        ("violating_principals", len(viol_principals)),
        ("mean_score", round(np.mean(scores_all), 4)),
        ("median_score", round(np.median(scores_all), 4)),
        ("throughput_ev_sec", round(len(all_events) / audit_time, 0)),
    ]
    pd.DataFrame(metrics, columns=["metric", "value"]).to_csv(
        os.path.join(OUT_DIR, "pipeline_metrics.csv"), index=False)

    print(f"\nDone. {len(viol_principals)}/{len(final_scores)} violating principals")
    print(f"  Mean score: {np.mean(scores_all):.4f}")


if __name__ == "__main__":
    main()
