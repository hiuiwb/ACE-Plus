#!/usr/bin/env python3
"""Composite plot: monthly rule violations (stacked bars per principal) and compliance trends (line plot)."""
import os
import sys
import json
from datetime import datetime, timedelta

import matplotlib
matplotlib.use("Agg")
import matplotlib as mpl
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

from models.event import SystemEvent
from kb.kb_manager import KnowledgeBaseManager
from policy.parser import load_policy
from auditing.auditor import ComplianceAuditor
from scoring.scorer import ComplianceScorer, ScoringConfig

# ── Visual defaults (matching user style) ────────────────────────────────
FONT_SIZE = 15
mpl.rcParams['font.size'] = FONT_SIZE
mpl.rcParams['axes.titlesize'] = FONT_SIZE
mpl.rcParams['axes.labelsize'] = FONT_SIZE
mpl.rcParams['xtick.labelsize'] = FONT_SIZE
mpl.rcParams['ytick.labelsize'] = FONT_SIZE
mpl.rcParams['legend.fontsize'] = FONT_SIZE
mpl.rcParams['font.weight'] = 'bold'
mpl.rcParams['axes.titleweight'] = 'bold'

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
os.makedirs(OUT_DIR, exist_ok=True)
OUT_FILE = os.path.join(OUT_DIR, 'monthly_combined.pdf')


# ── Helpers ──────────────────────────────────────────────────────────────

def load_events(csv_path: str) -> list[SystemEvent]:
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


# ── Main ─────────────────────────────────────────────────────────────────

def main():
    # ── Load & audit ─────────────────────────────────────────────────
    kb_path      = os.path.join(PROJECT_ROOT, "kb",  "data", "knowledge_base.csv")
    policy_path  = os.path.join(PROJECT_ROOT, "policy", "policy.json")
    staff_path   = os.path.join(PROJECT_ROOT, "log", "data", "staff_events.csv")
    request_path = os.path.join(PROJECT_ROOT, "log", "data", "request_events.csv")

    print("Loading data ...")
    staff_events   = load_events(staff_path)
    request_events = load_events(request_path)
    all_events     = staff_events + request_events

    kb     = KnowledgeBaseManager(kb_path)
    policy = load_policy(policy_path)

    print(f"Auditing {len(all_events):,} events ...")
    auditor    = ComplianceAuditor(kb, policy)
    violations = auditor.audit_log(all_events)
    print(f"  {len(violations):,} violations detected")

    # ── Select 6 principals: 1 billing clerk + 5 doctors ────────────
    principals = ["bclerk_0", "doc_0", "doc_1", "doc_2", "doc_3", "doc_4"]

    colors = mpl.cm.tab20.colors
    color_map = {p: colors[i % len(colors)] for i, p in enumerate(principals)}

    # ── Build violation records for selected principals ──────────────
    viol_records = []
    for v in violations:
        if v.principal in principals:
            viol_records.append({
                "year":      v.timestamp.year,
                "month":     v.timestamp.month,
                "vtype":     v.vtype,
                "principal": v.principal,
            })

    viol_df  = pd.DataFrame(viol_records)
    grouped  = (viol_df.groupby(["year", "month", "vtype", "principal"])
                .size().reset_index(name="count"))

    # Month range: cover the full span of ALL violations so score lines
    # show decay even in months where the selected principals had none
    all_ym = {(v.timestamp.year, v.timestamp.month) for v in violations}
    months_sorted = sorted(all_ym)
    n_months      = len(months_sorted)

    rule_order = sorted(viol_df["vtype"].unique()) if not viol_df.empty else []

    # ── Compute monthly compliance scores ────────────────────────────
    print("Computing monthly scores ...")
    cfg    = ScoringConfig()
    scorer = ComplianceScorer(cfg, kb)
    violations_sorted = sorted(violations, key=lambda v: v.timestamp)

    vi = 0
    score_rows = []
    for year, month in months_sorted:
        if month == 12:
            month_end = datetime(year + 1, 1, 1) - timedelta(seconds=1)
        else:
            month_end = datetime(year, month + 1, 1) - timedelta(seconds=1)

        while vi < len(violations_sorted) and violations_sorted[vi].timestamp <= month_end:
            scorer.record_violation(violations_sorted[vi])
            vi += 1

        for p in principals:
            score_rows.append({
                "year": year, "month": month,
                "principal": p,
                "score": scorer.query_score(p, month_end),
            })

    df_c = pd.DataFrame(score_rows)
    df_c.to_csv(os.path.join(OUT_DIR, "monthly_compliance_scores.csv"), index=False)

    # ── Create combined plot ─────────────────────────────────────────
    print("Generating plot ...")
    fig_width = max(16, n_months * 1.6)
    fig, ax_line = plt.subplots(figsize=(fig_width, 4))

    month_centers = np.arange(n_months)

    # ── Primary axis: compliance score trend lines ───────────────────
    for p in principals:
        sub = df_c[df_c["principal"] == p]
        scores = []
        for yy, mm in months_sorted:
            r = sub[(sub["year"] == yy) & (sub["month"] == mm)]
            scores.append(r["score"].iloc[0] if not r.empty else float("nan"))
        ax_line.plot(month_centers, scores, marker="o", label=p,
                     color=color_map[p], linewidth=2.5, markersize=8)

    ax_line.set_xlim(-0.5, n_months - 0.5)
    ax_line.set_xticks(month_centers)
    ax_line.set_xticklabels([f"{y}-{m:02d}" for y, m in months_sorted], rotation=0)
    ax_line.set_ylabel("Compliance score", fontsize=FONT_SIZE, fontweight="bold")
    ax_line.set_ylim(-0.05, 1.05)
    ax_line.grid(True, linestyle="--", alpha=0.5)

    # ── Secondary axis: stacked violation bars ───────────────────────
    ax2 = ax_line.twinx()
    month_sums = grouped.groupby(["year", "month"])["count"].sum().to_dict()
    counts = [int(month_sums.get((yy, mm), 0)) for yy, mm in months_sorted]

    group_width = 0.8
    for mi, (yy, mm) in enumerate(months_sorted):
        sub = grouped[(grouped["year"] == yy) & (grouped["month"] == mm)]
        if sub.empty:
            continue
        piv = (sub.pivot(index="vtype", columns="principal", values="count")
               .reindex(index=rule_order).fillna(0))
        n_r = len(rule_order)
        offsets = (np.arange(n_r) - (n_r - 1) / 2) * (group_width / max(1, n_r))
        for ri, rule in enumerate(rule_order):
            bottoms = 0
            x = mi + offsets[ri]
            for p in principals:
                val = piv.at[rule, p] if p in piv.columns else 0
                if val > 0:
                    ax2.bar(x, val, bottom=bottoms,
                            width=(group_width / max(1, n_r)) * 0.9,
                            color=color_map[p], edgecolor="black", linewidth=0.6)
                    bottoms += val
            if bottoms > 0:
                ax2.text(x, bottoms + max(1, bottoms * 0.02), str(int(bottoms)),
                         ha="center", va="bottom", fontsize=12, fontweight="bold")

    ax2.set_ylabel("Violation counts", fontsize=FONT_SIZE, fontweight="bold")
    ax2.set_ylim(0, max(1, int(max(counts) * 1.15) if counts else 1))

    # Bold tick labels
    for lbl in ax_line.get_yticklabels():
        lbl.set_fontsize(FONT_SIZE)
        lbl.set_fontweight("bold")
    for lbl in ax2.get_yticklabels():
        lbl.set_fontsize(FONT_SIZE)
        lbl.set_fontweight("bold")

    # Single legend (shared for lines and bars)
    handles = [plt.Rectangle((0, 0), 1, 1, color=color_map[p]) for p in principals]
    ax_line.legend(handles, principals, title="Principal", loc="upper center",
                   bbox_to_anchor=(0.5, 0.95), ncol=len(principals),
                   frameon=False, fontsize=FONT_SIZE)

    plt.tight_layout()
    plt.savefig(OUT_FILE, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"Wrote {OUT_FILE}")


if __name__ == "__main__":
    main()
