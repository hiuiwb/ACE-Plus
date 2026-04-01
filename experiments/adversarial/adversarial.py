#!/usr/bin/env python3
"""
Adversarial Pattern Detection Experiment (§V-E).

Four attack patterns with incremental score trajectories.
Shared 270-day window. Parameters aligned with comparison experiment.
"""
from __future__ import annotations
import os, sys, math
from datetime import datetime, timedelta

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)

import pandas as pd
from scoring.scorer import ComplianceScorer, ScoringConfig
from experiments.comparison.common import make_violations

BASE = datetime(2025, 1, 1)
TOTAL_DAYS = 270


def _incremental_trajectory(viols, cfg, total_days=TOTAL_DAYS):
    """Record violations incrementally as time advances (same as comparison)."""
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


# ── Pattern 1: On-Off Attack ───────────────────────────────────────────

def on_off_attack():
    """3 bursts of 3 daily violations (χ=0.65), separated by 60-day gaps.
    9 violations total. Sawtooth: drop → partial recover → drop deeper."""
    viols = []
    for cycle in range(3):
        start = cycle * 63  # 3 days burst + 60 days gap
        for i in range(3):
            ts = BASE + timedelta(days=start + i)
            viols.extend(make_violations(
                "attacker_onoff", "Vperm", ["hipaa_auth_0"],
                [f"phi_onoff_{cycle}_{i}"], [ts], 0.65))
    return viols


# ── Pattern 2: Sleeper Attack ──────────────────────────────────────────

def sleeper_attack():
    """Clean for 90 days, then burst of 8 violations (χ=0.65) in 1 day.
    Same burst spec as comparison's Burst pattern."""
    viols = []
    for i in range(8):
        ts = BASE + timedelta(days=90, hours=i * 2)
        viols.extend(make_violations(
            "attacker_sleeper", "Vperm", ["hipaa_auth_0"],
            [f"phi_vip_{i}"], [ts], 0.65))
    return viols


# ── Pattern 3: Gradual Escalation ──────────────────────────────────────

def gradual_escalation():
    """Phase 1 (day 0-40): 1/20d; Phase 2 (day 40-80): 1/10d; Phase 3 (day 80-100): 1/5d.
    10 violations total, accelerating decline."""
    viols = []
    idx = 0
    schedule = [
        (0, 40, 20),    # 1 every 20 days: day 0, 20 (2 viols)
        (40, 80, 10),   # 1 every 10 days: day 40, 50, 60, 70 (4 viols)
        (80, 100, 5),   # 1 every 5 days: day 80, 85, 90, 95 (4 viols)
    ]
    for start, end, interval in schedule:
        day = start
        while day < end:
            ts = BASE + timedelta(days=day)
            viols.extend(make_violations(
                "attacker_escalation", "Vperm", ["hipaa_auth_0"],
                [f"phi_esc_{idx}"], [ts], 0.65))
            idx += 1
            day += interval
    return viols


# ── Pattern 4: Strategic Recovery ──────────────────────────────────────

def strategic_recovery():
    """6 critical violations (χ=1.0, sale of PHI) in 6 days, then stop.
    Show diverging recovery curves under different λ."""
    viols = []
    for i in range(6):
        ts = BASE + timedelta(days=i)
        viols.extend(make_violations(
            "attacker_recovery", "Vperm", ["hipaa_auth_4"],
            [f"phi_rec_{i}"], [ts], 1.00))
    return viols


# ── Main ────────────────────────────────────────────────────────────────

def main():
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
    os.makedirs(out_dir, exist_ok=True)

    all_rows = []

    # Patterns 1-3: single λ=0.01 (default)
    single_lambda = [("On-Off", on_off_attack()),
                     ("Sleeper", sleeper_attack()),
                     ("Escalation", gradual_escalation())]

    for name, viols in single_lambda:
        print(f"\n{'='*60}")
        print(f"{name}: {len(viols)} violations")
        print(f"{'='*60}")
        cfg = ScoringConfig()
        traj = _incremental_trajectory(viols, cfg)
        for day, score in traj:
            all_rows.append({
                "pattern": name, "lambda": 0.01,
                "day": day, "score": round(score, 6),
                "date": (BASE + timedelta(days=day)).isoformat(),
            })
        min_s = min(s for _, s in traj)
        min_d = [d for d, s in traj if s == min_s][0]
        print(f"  λ=0.01: min={min_s:.3f} (day {min_d}), final={traj[-1][1]:.3f}")

    # Pattern 4: multiple λ
    print(f"\n{'='*60}")
    viols_rec = strategic_recovery()
    print(f"Recovery: {len(viols_rec)} violations")
    print(f"{'='*60}")

    recovery_rows = []
    for lam in [0.01, 0.005, 0.003]:
        cfg = ScoringConfig(decay_lambda=lam)
        traj = _incremental_trajectory(viols_rec, cfg)
        for day, score in traj:
            all_rows.append({
                "pattern": "Recovery", "lambda": lam,
                "day": day, "score": round(score, 6),
                "date": (BASE + timedelta(days=day)).isoformat(),
            })
        min_s = min(s for _, s in traj)
        print(f"  λ={lam}: min={min_s:.3f}, day90={traj[90][1]:.3f}, "
              f"day180={traj[180][1]:.3f}, day270={traj[270][1]:.3f}")

        # Recovery times
        for threshold in [0.5, 0.8, 0.95]:
            rec_day = None
            for day, score in traj:
                if day > 6 and score >= threshold:
                    rec_day = day
                    break
            recovery_rows.append({
                "lambda": lam, "threshold": threshold,
                "recovery_day": rec_day,
                "recovery_months": round(rec_day / 30, 1) if rec_day else None,
            })

    recovery_df = pd.DataFrame(recovery_rows)
    recovery_df.to_csv(os.path.join(out_dir, "recovery_times.csv"), index=False)
    print(f"\nRecovery times:\n{recovery_df.to_string(index=False)}")

    traj_df = pd.DataFrame(all_rows)
    traj_df.to_csv(os.path.join(out_dir, "attack_trajectories.csv"), index=False)
    print(f"\nSaved: output/attack_trajectories.csv")
    print(f"Saved: output/recovery_times.csv")


if __name__ == "__main__":
    main()
