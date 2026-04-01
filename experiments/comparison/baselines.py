#!/usr/bin/env python3
"""
Scoring Model Comparison Experiment (§V-C).

Exp 1: Baseline table — 5 methods on pipeline data
Exp 2: Archetype discrimination — 3 patterns scored by all methods
"""
from __future__ import annotations
import os, sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)

import pandas as pd
from scoring.scorer import ComplianceScorer, ScoringConfig
from experiments.comparison.common import (
    load_and_audit, score_binary, score_count_based, score_beta, score_sma,
    make_patterns, make_violations,
)


def main():
    data_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
    os.makedirs(out_dir, exist_ok=True)

    # ── Exp 1: Baseline table ───────────────────────────────────────────
    print("=" * 60)
    print("Exp 1: Baseline Comparison Table")
    print("=" * 60)

    violations, events, scorer, kb, ace_scores = load_and_audit(data_dir)

    binary_scores = score_binary(violations, events)
    count_scores = score_count_based(violations, events)
    beta_scores = score_beta(violations, events)
    sma_scores = score_sma(violations, events)

    methods = {
        "Binary": binary_scores,
        "Count-Based": count_scores,
        "Beta Reputation": beta_scores,
        "SMA (k=50)": sma_scores,
        "ACE (default)": ace_scores,
    }

    viol_principals = {v.principal for v in violations}

    rows = []
    for name, scores in methods.items():
        avg_all = sum(scores.values()) / len(scores) if scores else 0
        viol_scores = [s for p, s in scores.items() if p in viol_principals]
        avg_viol = sum(viol_scores) / len(viol_scores) if viol_scores else 0
        rows.append({
            "method": name,
            "avg_score_all": round(avg_all, 4),
            "avg_score_violators": round(avg_viol, 4),
            "n_principals": len(scores),
            "n_violators": len(viol_scores),
        })
        print(f"  {name:<20s}  avg_all={avg_all:.4f}  "
              f"avg_violators={avg_viol:.4f}  (n={len(scores)}, v={len(viol_scores)})")

    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(out_dir, "table_baselines.csv"), index=False)
    print(f"\nSaved: output/table_baselines.csv")

    # LaTeX table rows (using violator averages — more informative)
    print("\n% LaTeX table rows:")
    for _, r in df.iterrows():
        dist = "Yes" if r["method"] == "ACE (default)" else "No"
        print(f"{r['method']:<20s} & {r['avg_score_violators']:.4f} & {dist} \\\\")

    # ── Exp 2: Archetype discrimination ─────────────────────────────────
    print("\n" + "=" * 60)
    print("Exp 2: Archetype Discrimination")
    print("=" * 60)

    patterns = make_patterns()
    arch_rows = []

    for arch_name, arch_viols in patterns.items():
        # ACE score
        cfg = ScoringConfig()
        arch_scorer = ComplianceScorer(cfg)
        for v in sorted(arch_viols, key=lambda v: v.timestamp):
            arch_scorer.record_violation(v)
        ace_score = arch_scorer.query_score(arch_viols[0].principal,
                                            arch_viols[-1].timestamp)

        # For baselines, create synthetic events (100 total, 30 violations)
        from models.event import SystemEvent
        from datetime import timedelta
        base = arch_viols[0].timestamp
        p = arch_viols[0].principal
        synth_events = []
        viol_ids = {v.event_id for v in arch_viols}
        for i in range(100):
            ts = base + timedelta(days=i)
            eid = f"synth_{p}_{i}" if i < 30 else f"benign_{p}_{i}"
            synth_events.append(SystemEvent(
                log_id=eid, actor=p, action="read",
                target=f"res_{i}", timestamp=ts, attrs={}, label=""))

        binary = score_binary(arch_viols, synth_events)
        count = score_count_based(arch_viols, synth_events)
        beta = score_beta(arch_viols, synth_events)
        sma = score_sma(arch_viols, synth_events)

        row = {
            "pattern": arch_name,
            "n_violations": len(arch_viols),
            "ACE": round(ace_score, 4),
            "Binary": round(binary.get(p, 1.0), 4),
            "Count-Based": round(count.get(p, 1.0), 4),
            "Beta": round(beta.get(p, 1.0), 4),
            "SMA": round(sma.get(p, 1.0), 4),
        }
        arch_rows.append(row)
        print(f"\n  {arch_name} ({len(arch_viols)} violations):")
        print(f"    ACE={row['ACE']:.4f}  Binary={row['Binary']:.4f}  "
              f"Count={row['Count-Based']:.4f}  Beta={row['Beta']:.4f}  "
              f"SMA={row['SMA']:.4f}")

    arch_df = pd.DataFrame(arch_rows)
    arch_df.to_csv(os.path.join(out_dir, "pattern_scores.csv"), index=False)
    print(f"\nSaved: output/pattern_scores.csv")

    # ── Exp 3: Archetype score timelines (all methods, incremental) ─────
    print("\n" + "=" * 60)
    print("Exp 3: Archetype Score Timelines")
    print("=" * 60)

    from datetime import timedelta, datetime

    timeline_rows = []
    base_date = datetime(2025, 1, 1)
    total_days = 270  # shared 9-month observation window

    for arch_name, arch_viols in patterns.items():
        sorted_viols = sorted(arch_viols, key=lambda v: v.timestamp)
        p = sorted_viols[0].principal
        query_dates = [base_date + timedelta(days=d) for d in range(total_days + 1)]

        # ── ACE (incremental) ──
        cfg = ScoringConfig()
        ace_scorer = ComplianceScorer(cfg)
        viol_idx = 0
        for t in query_dates:
            while viol_idx < len(sorted_viols) and sorted_viols[viol_idx].timestamp <= t:
                ace_scorer.record_violation(sorted_viols[viol_idx])
                viol_idx += 1
            timeline_rows.append({
                "pattern": arch_name, "method": "ACE",
                "date": t.isoformat(), "day": (t - base_date).days,
                "score": round(ace_scorer.query_score(p, t), 6),
            })

        # ── All baselines (incremental: accumulate violations as they occur) ──
        # Each violation event counts as 1 event; between violations,
        # 1 compliant event per day accumulates.
        n_events_so_far = 0
        n_viols_so_far = 0
        viol_idx = 0
        from collections import deque
        sma_window: deque[float] = deque(maxlen=50)

        for t in query_dates:
            # Check for violations on this day
            day_had_violation = False
            while viol_idx < len(sorted_viols) and sorted_viols[viol_idx].timestamp <= t:
                n_viols_so_far += 1
                n_events_so_far += 1
                sma_window.append(0.0)
                day_had_violation = True
                viol_idx += 1

            # Count one compliant event per day (but skip day 0 to start clean)
            day = (t - base_date).days
            if not day_had_violation and day > 0:
                n_events_so_far += 1
                sma_window.append(1.0)

            # Before any events, all scores = 1.0
            if n_events_so_far == 0:
                for method in ["Binary", "Count-Based", "Beta", "SMA"]:
                    timeline_rows.append({
                        "pattern": arch_name, "method": method,
                        "date": t.isoformat(), "day": day,
                        "score": 1.0,
                    })
                continue

            n_compliant = n_events_so_far - n_viols_so_far

            binary_score = 0.0 if n_viols_so_far > 0 else 1.0
            cnt_score = 1.0 - n_viols_so_far / n_events_so_far
            # Beta with prior equivalent to 50 compliant events
            beta_prior = 50
            beta_score = (n_compliant + beta_prior) / (n_events_so_far + beta_prior + 1)
            sma_score = sum(sma_window) / len(sma_window) if sma_window else 1.0

            for method, score in [("Binary", binary_score),
                                   ("Count-Based", cnt_score),
                                   ("Beta", beta_score),
                                   ("SMA", sma_score)]:
                timeline_rows.append({
                    "pattern": arch_name, "method": method,
                    "date": t.isoformat(), "day": (t - base_date).days,
                    "score": round(score, 6),
                })

    tl_df = pd.DataFrame(timeline_rows)
    tl_df.to_csv(os.path.join(out_dir, "pattern_timelines.csv"), index=False)
    print(f"Saved: output/pattern_timelines.csv")


if __name__ == "__main__":
    main()
