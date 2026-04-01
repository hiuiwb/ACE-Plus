#!/usr/bin/env python3
"""
ACE Pipeline — Visualization & Performance Analysis.

Generates figures and CSV tables in demo/output/:
  fig1_score_timeline.png       — Compliance score trends (7 principals, 3 roles)
  fig2_violation_counts.png     — Violation counts by type per selected principal
  fig3_cumulative_violations.png— Cumulative violations over time (stacked area)
  fig4_score_distribution.png   — Final score distribution (all principals)
  fig5_policy_violations.png    — Violations per policy statement (top 10)
  fig6_score_vs_violations.png  — Score vs violation count scatter (all principals)
  principal_summary.csv         — Per-principal performance data
  pipeline_metrics.csv          — Overall pipeline performance metrics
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
import numpy as np
import pandas as pd

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

from models.event import SystemEvent
from kb.kb_manager import KnowledgeBaseManager
from policy.parser import load_policy
from auditing.auditor import ComplianceAuditor
from scoring.scorer import ComplianceScorer, ScoringConfig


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


def get_role(principal: str) -> str:
    if principal == "system":
        return "System"
    if principal.startswith("bclerk"):
        return "Billing Clerk"
    if principal.startswith("doc"):
        return "Doctor"
    return "Other"


ROLE_COLORS = {
    "System": "#e74c3c",
    "Billing Clerk": "#3498db",
    "Doctor": "#2ecc71",
}

VTYPE_COLORS = {
    "Vperm": "#3498db",
    "Vproh": "#e74c3c",
    "Vduty": "#f39c12",
}

# Per-role palettes for distinguishing individuals within a role
_ROLE_PALETTES = {
    "System":        ["#e74c3c"],
    "Billing Clerk": ["#2980b9", "#5dade2"],
    "Doctor":        ["#27ae60", "#82e0aa", "#1abc9c", "#f39c12"],
}


def select_principals(violations: list, n: int = 7) -> list[str]:
    """Select n principals covering different roles and violation levels."""
    by_principal: dict[str, int] = Counter(v.principal for v in violations)

    selected: list[str] = []

    # System (duty violations)
    if "system" in by_principal:
        selected.append("system")

    # Billing clerks: highest and lowest violation count
    bclerks = sorted(
        [(p, c) for p, c in by_principal.items() if p.startswith("bclerk")],
        key=lambda x: -x[1],
    )
    if bclerks:
        selected.append(bclerks[0][0])
        if len(bclerks) > 1:
            selected.append(bclerks[-1][0])

    # Doctors: highest, middle, lowest
    docs = sorted(
        [(p, c) for p, c in by_principal.items() if p.startswith("doc")],
        key=lambda x: -x[1],
    )
    if docs:
        selected.append(docs[0][0])
        if len(docs) > 2:
            selected.append(docs[len(docs) // 2][0])
        if len(docs) > 1:
            selected.append(docs[-1][0])

    # Fill remaining slots
    for p, _ in by_principal.most_common():
        if len(selected) >= n:
            break
        if p not in selected:
            selected.append(p)

    return selected[:n]


# ── Main ─────────────────────────────────────────────────────────────────

def main():
    OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
    os.makedirs(OUT_DIR, exist_ok=True)

    # ── Load & audit ─────────────────────────────────────────────────────
    kb_path    = os.path.join(PROJECT_ROOT, "kb",  "data", "knowledge_base.csv")
    policy_path = os.path.join(PROJECT_ROOT, "policy", "policy.json")
    staff_path  = os.path.join(PROJECT_ROOT, "log", "data", "staff_events.csv")
    request_path = os.path.join(PROJECT_ROOT, "log", "data", "request_events.csv")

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
    throughput = len(all_events) / audit_time
    print(f"  {len(violations):,} violations in {audit_time:.2f}s "
          f"({throughput:,.0f} events/sec)")

    duties      = auditor.state_mgr.duties
    duty_status = Counter(d.status for d in duties)

    # ── Select 7 principals (3 roles) ────────────────────────────────────
    selected = select_principals(violations, n=7)
    print(f"  Selected: {selected}")

    # ── Score timelines ──────────────────────────────────────────────────
    print("Computing score timelines ...")
    cfg    = ScoringConfig()
    scorer = ComplianceScorer(cfg, kb)

    violations_sorted = sorted(violations, key=lambda v: v.timestamp)
    t_min = violations_sorted[0].timestamp
    t_max = violations_sorted[-1].timestamp

    n_points  = 200
    total_sec = (t_max - t_min).total_seconds()
    time_points = [t_min + timedelta(seconds=total_sec / n_points * i)
                   for i in range(n_points + 1)]

    vi = 0
    timeline: dict[str, list[float]] = {p: [] for p in selected}
    for t in time_points:
        while vi < len(violations_sorted) and violations_sorted[vi].timestamp <= t:
            scorer.record_violation(violations_sorted[vi])
            vi += 1
        for p in selected:
            timeline[p].append(scorer.query_score(p, t))

    # Process remaining violations
    while vi < len(violations_sorted):
        scorer.record_violation(violations_sorted[vi])
        vi += 1

    # Final scores for every principal
    all_principals = sorted({v.principal for v in violations})
    final_scores   = {p: scorer.query_score(p, t_max) for p in all_principals}

    # ── Violation stats ──────────────────────────────────────────────────
    viol_by_principal: dict[str, Counter] = defaultdict(Counter)
    crit_by_principal: dict[str, list[float]] = defaultdict(list)
    res_by_principal:  dict[str, set[str]] = defaultdict(set)
    ts_by_principal:   dict[str, list] = defaultdict(list)

    for v in violations:
        viol_by_principal[v.principal][v.vtype] += 1
        crit_by_principal[v.principal].append(v.criticality)
        res_by_principal[v.principal].add(v.resource)
        ts_by_principal[v.principal].append(v.timestamp)

    vtype_counts = Counter(v.vtype for v in violations)

    sid_counts: Counter = Counter()
    for v in violations:
        for sid in v.sids:
            sid_counts[sid] += 1

    # Cumulative violations over time
    cum = {"Vperm": [], "Vproh": [], "Vduty": []}
    running = {"Vperm": 0, "Vproh": 0, "Vduty": 0}
    cum_times = []
    for v in violations_sorted:
        running[v.vtype] += 1
        for vt in cum:
            cum[vt].append(running[vt])
        cum_times.append(v.timestamp)

    # Detection accuracy on staff events (Vperm + Vproh only)
    direct_violation_eids = {v.event_id for v in violations
                            if v.vtype in ("Vperm", "Vproh")}
    tp = fp = fn = tn = 0
    for e in staff_events:
        is_labeled_viol = e.label.startswith("violation")
        is_detected     = e.log_id in direct_violation_eids
        if is_labeled_viol and is_detected:
            tp += 1
        elif not is_labeled_viol and is_detected:
            fp += 1
        elif is_labeled_viol and not is_detected:
            fn += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall    = tp / (tp + fn) if (tp + fn) else 0.0
    f1        = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    # ════════════════════════════════════════════════════════════════════
    # FIGURES
    # ════════════════════════════════════════════════════════════════════
    plt.rcParams.update({
        "figure.dpi": 150,
        "font.size": 10,
        "axes.titlesize": 13,
        "axes.labelsize": 11,
    })
    print("Generating figures ...")

    # ── Fig 1: Score Timeline ────────────────────────────────────────────
    fig, ax = plt.subplots(figsize=(12, 6))
    role_idx: dict[str, int] = defaultdict(int)
    for p in selected:
        role = get_role(p)
        idx  = role_idx[role]
        palette = _ROLE_PALETTES.get(role, ["#95a5a6"])
        color   = palette[idx % len(palette)]
        role_idx[role] += 1
        n_v = sum(viol_by_principal[p].values())
        ax.plot(time_points, timeline[p], label=f"{p}  ({role}, {n_v} viols)",
                color=color, linewidth=1.8)

    ax.set_xlabel("Time")
    ax.set_ylabel("Compliance Score  Comp(p, τ)")
    ax.set_title("Compliance Score Timeline — Selected Principals (3 Roles)")
    ax.set_ylim(-0.05, 1.05)
    ax.legend(loc="center right", fontsize=8, framealpha=0.9)
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %d"))
    ax.xaxis.set_major_locator(mdates.MonthLocator())
    fig.autofmt_xdate()
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "fig1_score_timeline.png"))
    plt.close(fig)

    # ── Fig 2: Violation Counts per Selected Principal ───────────────────
    fig, ax = plt.subplots(figsize=(10, 5))
    x     = np.arange(len(selected))
    width = 0.55
    vperm = [viol_by_principal[p].get("Vperm", 0) for p in selected]
    vproh = [viol_by_principal[p].get("Vproh", 0) for p in selected]
    vduty = [viol_by_principal[p].get("Vduty", 0) for p in selected]

    ax.bar(x, vperm, width, label="Vperm (permission)", color=VTYPE_COLORS["Vperm"])
    ax.bar(x, vproh, width, bottom=vperm, label="Vproh (prohibition)",
           color=VTYPE_COLORS["Vproh"])
    bottom2 = [a + b for a, b in zip(vperm, vproh)]
    ax.bar(x, vduty, width, bottom=bottom2, label="Vduty (duty)",
           color=VTYPE_COLORS["Vduty"])

    # Total count on top
    for i, p in enumerate(selected):
        total = vperm[i] + vproh[i] + vduty[i]
        ax.text(i, total + 5, str(total), ha="center", fontsize=9, fontweight="bold")

    ax.set_xticks(x)
    ax.set_xticklabels([f"{p}\n({get_role(p)})" for p in selected], fontsize=8)
    ax.set_ylabel("Violation Count")
    ax.set_title("Violations by Type — Selected Principals")
    ax.legend(loc="upper right")
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "fig2_violation_counts.png"))
    plt.close(fig)

    # ── Fig 3: Cumulative Violations Over Time ───────────────────────────
    fig, ax = plt.subplots(figsize=(11, 5))
    ax.fill_between(cum_times, 0, cum["Vperm"], alpha=0.7,
                    label=f"Vperm ({vtype_counts.get('Vperm',0):,})",
                    color=VTYPE_COLORS["Vperm"])
    layer2 = [a + b for a, b in zip(cum["Vperm"], cum["Vproh"])]
    ax.fill_between(cum_times, cum["Vperm"], layer2, alpha=0.7,
                    label=f"Vproh ({vtype_counts.get('Vproh',0):,})",
                    color=VTYPE_COLORS["Vproh"])
    layer3 = [a + b for a, b in zip(layer2, cum["Vduty"])]
    ax.fill_between(cum_times, layer2, layer3, alpha=0.7,
                    label=f"Vduty ({vtype_counts.get('Vduty',0):,})",
                    color=VTYPE_COLORS["Vduty"])

    ax.set_xlabel("Time")
    ax.set_ylabel("Cumulative Violations")
    ax.set_title("Cumulative Violation Detection Over Time")
    ax.legend(loc="upper left")
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %d"))
    ax.xaxis.set_major_locator(mdates.MonthLocator())
    fig.autofmt_xdate()
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "fig3_cumulative_violations.png"))
    plt.close(fig)

    # ── Fig 4: Score Distribution ────────────────────────────────────────
    fig, ax = plt.subplots(figsize=(8, 5))
    scores = list(final_scores.values())
    ax.hist(scores, bins=20, color="#3498db", edgecolor="white", alpha=0.85)
    ax.axvline(np.mean(scores), color="#e74c3c", linestyle="--", linewidth=1.5,
               label=f"Mean = {np.mean(scores):.4f}")
    ax.axvline(np.median(scores), color="#f39c12", linestyle="--", linewidth=1.5,
               label=f"Median = {np.median(scores):.4f}")
    ax.set_xlabel("Final Compliance Score  Comp(p, τ_final)")
    ax.set_ylabel("Number of Principals")
    ax.set_title(f"Compliance Score Distribution ({len(final_scores)} Principals)")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "fig4_score_distribution.png"))
    plt.close(fig)

    # ── Fig 5: Policy Statement Violations (Top 10) ──────────────────────
    fig, ax = plt.subplots(figsize=(10, 5))
    top_sids = sid_counts.most_common(10)
    labels_s = [s for s, _ in reversed(top_sids)]
    vals_s   = [c for _, c in reversed(top_sids)]
    cmap     = plt.cm.RdYlGn_r(np.linspace(0.2, 0.8, len(labels_s)))
    ax.barh(range(len(labels_s)), vals_s, color=cmap, edgecolor="white")
    ax.set_yticks(range(len(labels_s)))
    ax.set_yticklabels(labels_s, fontsize=8)
    ax.set_xlabel("Violation Count")
    ax.set_title("Violations by Policy Statement (Top 10)")
    for i, val in enumerate(vals_s):
        ax.text(val + 8, i, str(val), va="center", fontsize=8)
    ax.grid(axis="x", alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "fig5_policy_violations.png"))
    plt.close(fig)

    # ── Fig 6: Violations vs Score Scatter ───────────────────────────────
    fig, ax = plt.subplots(figsize=(8, 6))
    plotted_roles: set[str] = set()
    for p in all_principals:
        role = get_role(p)
        n_v  = sum(viol_by_principal[p].values())
        s    = final_scores[p]
        c    = ROLE_COLORS.get(role, "#95a5a6")
        lbl  = role if role not in plotted_roles else None
        plotted_roles.add(role)
        ax.scatter(n_v, s, c=c, s=60, alpha=0.7, edgecolors="white",
                   linewidth=0.5, label=lbl)

    ax.set_xlabel("Total Violations")
    ax.set_ylabel("Final Compliance Score")
    ax.set_title("Violations vs Compliance Score — All Principals")
    ax.legend(title="Role")
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT_DIR, "fig6_score_vs_violations.png"))
    plt.close(fig)

    # ════════════════════════════════════════════════════════════════════
    # CSV TABLES
    # ════════════════════════════════════════════════════════════════════
    print("Saving CSV tables ...")

    # ── principal_summary.csv ────────────────────────────────────────────
    rows = []
    for p in all_principals:
        vc    = viol_by_principal[p]
        total = sum(vc.values())
        crits = crit_by_principal[p]
        ts    = ts_by_principal[p]
        span  = ((max(ts) - min(ts)).total_seconds() / 86400.0
                 if len(ts) > 1 else 0.0)
        rows.append({
            "principal":        p,
            "role":             get_role(p),
            "total_violations": total,
            "vperm":            vc.get("Vperm", 0),
            "vproh":            vc.get("Vproh", 0),
            "vduty":            vc.get("Vduty", 0),
            "avg_criticality":  round(float(np.mean(crits)), 4) if crits else 0.0,
            "max_criticality":  round(max(crits), 2) if crits else 0.0,
            "unique_resources": len(res_by_principal[p]),
            "time_span_days":   round(span, 1),
            "final_score":      round(final_scores[p], 6),
        })
    df_p = pd.DataFrame(rows).sort_values("final_score")
    df_p.to_csv(os.path.join(OUT_DIR, "principal_summary.csv"), index=False)

    # ── pipeline_metrics.csv ─────────────────────────────────────────────
    avg_s = float(np.mean(scores))
    metrics = [
        # Event statistics
        ("total_events",                      len(all_events)),
        ("staff_events",                      len(staff_events)),
        ("request_events",                    len(request_events)),
        # Audit performance
        ("audit_time_sec",                    round(audit_time, 2)),
        ("audit_throughput_events_per_sec",   round(throughput, 0)),
        # Violation counts
        ("total_violations",                  len(violations)),
        ("vperm_count",                       vtype_counts.get("Vperm", 0)),
        ("vproh_count",                       vtype_counts.get("Vproh", 0)),
        ("vduty_count",                       vtype_counts.get("Vduty", 0)),
        ("violation_rate_per_event",          round(len(violations) / len(all_events), 4)),
        ("unique_policy_statements_violated", len(sid_counts)),
        # Duty lifecycle
        ("duty_instances_total",              len(duties)),
        ("duty_fulfilled",                    duty_status.get("fulfilled", 0)),
        ("duty_violated",                     duty_status.get("violated", 0)),
        ("duty_fulfillment_rate",             round(duty_status.get("fulfilled", 0) / max(len(duties), 1), 4)),
        # Detection accuracy (staff events, Vperm+Vproh)
        ("detection_true_positives",          tp),
        ("detection_false_positives",         fp),
        ("detection_false_negatives",         fn),
        ("detection_true_negatives",          tn),
        ("detection_precision",               round(precision, 4)),
        ("detection_recall",                  round(recall, 4)),
        ("detection_f1_score",                round(f1, 4)),
        # Compliance scores
        ("principals_scored",                 len(all_principals)),
        ("avg_compliance_score",              round(avg_s, 4)),
        ("median_compliance_score",           round(float(np.median(scores)), 4)),
        ("min_compliance_score",              round(min(scores), 6)),
        ("max_compliance_score",              round(max(scores), 4)),
        ("std_compliance_score",              round(float(np.std(scores)), 4)),
        # Knowledge base
        ("kb_fact_intervals_loaded",          len(kb.kb_df)),
        ("policy_normative_statements",       len(policy)),
        # Scoring parameters
        ("scoring_window_days",               cfg.window_days),
        ("scoring_decay_lambda",              cfg.decay_lambda),
    ]
    df_m = pd.DataFrame(metrics, columns=["metric", "value"])
    df_m.to_csv(os.path.join(OUT_DIR, "pipeline_metrics.csv"), index=False)

    # ── Print summary ────────────────────────────────────────────────────
    print(f"\nAll output saved to {OUT_DIR}/")
    print("  Figures:")
    for f in sorted(os.listdir(OUT_DIR)):
        if f.endswith(".png"):
            print(f"    {f}")
    print("  Tables:")
    for f in sorted(os.listdir(OUT_DIR)):
        if f.endswith(".csv"):
            print(f"    {f}")

    print(f"\n  Detection (staff events, Vperm+Vproh):")
    print(f"    Precision={precision:.4f}  Recall={recall:.4f}  F1={f1:.4f}")
    print(f"    TP={tp}  FP={fp}  FN={fn}  TN={tn}")
    print(f"  Duty fulfillment: {duty_status.get('fulfilled',0)}/{len(duties)} "
          f"({duty_status.get('fulfilled',0)/max(len(duties),1)*100:.1f}%)")
    print(f"  Avg compliance score: {avg_s:.4f}")


if __name__ == "__main__":
    main()
