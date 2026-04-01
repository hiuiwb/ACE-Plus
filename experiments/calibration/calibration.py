#!/usr/bin/env python3
"""
Parameter Calibration Experiment (§V-F).

Exp 1: λ sensitivity (decay rate)
Exp 2: W sensitivity (window size)
Exp 3: α sensitivity (normalization scale)
Exp 4: Threshold analysis

All use the same 3 violation patterns over 270-day timeline.
"""
from __future__ import annotations
import os, sys
from datetime import datetime, timedelta

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)

import pandas as pd
from scoring.scorer import ComplianceScorer, ScoringConfig
from experiments.comparison.common import make_patterns

BASE = datetime(2025, 1, 1)
TOTAL_DAYS = 270


def _incremental_trajectory(viols, cfg, total_days=TOTAL_DAYS):
    """Record violations incrementally (same as comparison/adversarial)."""
    sorted_viols = sorted(viols, key=lambda v: v.timestamp)
    scorer = ComplianceScorer(cfg)
    principal = sorted_viols[0].principal
    vi = 0
    trajectory = []
    for d in range(total_days + 1):
        t = BASE + timedelta(days=d)
        while vi < len(sorted_viols) and sorted_viols[vi].timestamp <= t:
            scorer.record_violation(sorted_viols[vi])
            vi += 1
        trajectory.append((d, scorer.query_score(principal, t)))
    return trajectory


def _run_sweep(patterns, param_name, param_values, cfg_overrides_fn, out_dir):
    """Generic sweep: vary one parameter, output timelines CSV."""
    rows = []
    for val in param_values:
        cfg = cfg_overrides_fn(val)
        for name, viols in patterns.items():
            traj = _incremental_trajectory(viols, cfg)
            for day, score in traj:
                rows.append({
                    param_name: val, "pattern": name,
                    "day": day,
                    "date": (BASE + timedelta(days=day)).isoformat(),
                    "score": round(score, 6),
                })
            min_s = min(s for _, s in traj)
            final = traj[-1][1]
            print(f"  {param_name}={val}, {name:<12s}: min={min_s:.3f}, final={final:.3f}")
    df = pd.DataFrame(rows)
    fname = f"{param_name}_sensitivity.csv"
    df.to_csv(os.path.join(out_dir, fname), index=False)
    print(f"Saved: output/{fname}")
    return df


def main():
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
    os.makedirs(out_dir, exist_ok=True)

    patterns = make_patterns()

    # ── Exp 1: λ sensitivity ────────────────────────────────────────
    print("=" * 60)
    print("Exp 1: λ Sensitivity")
    print("=" * 60)
    _run_sweep(patterns, "lambda", [0.005, 0.01, 0.02],
               lambda lam: ScoringConfig(decay_lambda=lam), out_dir)

    # ── Exp 2: W sensitivity ────────────────────────────────────────
    print(f"\n{'='*60}")
    print("Exp 2: W Sensitivity")
    print("=" * 60)
    _run_sweep(patterns, "W", [30, 90, 180],
               lambda W: ScoringConfig(window_days=W), out_dir)

    # ── Exp 3: α_V sensitivity ──────────────────────────────────────
    print(f"\n{'='*60}")
    print("Exp 3: α_V Sensitivity")
    print("=" * 60)
    _run_sweep(patterns, "alpha_V", [5, 15, 30],
               lambda aV: ScoringConfig(alpha_volume=aV), out_dir)

    # ── Exp 4: Threshold analysis (default params) ──────────────────
    print(f"\n{'='*60}")
    print("Exp 4: Threshold Analysis")
    print("=" * 60)
    cfg = ScoringConfig()
    rows = []
    for name, viols in patterns.items():
        traj = _incremental_trajectory(viols, cfg)
        for day, score in traj:
            rows.append({
                "pattern": name, "day": day,
                "date": (BASE + timedelta(days=day)).isoformat(),
                "score": round(score, 6),
            })
        # Find threshold crossings
        scores = [s for _, s in traj]
        for thresh, label in [(0.8, "warning"), (0.5, "non-compliant")]:
            cross_day = None
            for d, s in traj:
                if s < thresh:
                    cross_day = d
                    break
            recover_day = None
            if cross_day:
                for d, s in traj:
                    if d > cross_day and s >= thresh:
                        recover_day = d
                        break
            print(f"  {name:<12s}: crosses {thresh} at day {cross_day}, "
                  f"recovers at day {recover_day}")

    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(out_dir, "threshold_analysis.csv"), index=False)
    print(f"Saved: output/threshold_analysis.csv")


if __name__ == "__main__":
    main()
