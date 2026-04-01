#!/usr/bin/env python3
"""
Ablation Study Experiment (§V-D).

For each ablated config (No Volume, No Duration, No Breadth),
compute ACE+ score timelines for the three violation patterns.
Compare against the Full model to show which patterns become
indistinguishable when a dimension is removed.
"""
from __future__ import annotations
import os, sys
from datetime import datetime, timedelta

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)

import pandas as pd
from scoring.scorer import ComplianceScorer, ScoringConfig
from experiments.comparison.common import make_patterns


ABLATION_CONFIGS = {
    "Full":        {"weight_volume": 0.4,  "weight_duration": 0.3,  "weight_breadth": 0.3},
    "No Volume":   {"weight_volume": 0.0,  "weight_duration": 0.5,  "weight_breadth": 0.5},
    "No Duration": {"weight_volume": 0.57, "weight_duration": 0.0,  "weight_breadth": 0.43},
    "No Breadth":  {"weight_volume": 0.57, "weight_duration": 0.43, "weight_breadth": 0.0},
}

BASE_DATE = datetime(2025, 1, 1)
TOTAL_DAYS = 270


def main():
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
    os.makedirs(out_dir, exist_ok=True)

    patterns = make_patterns()
    query_dates = [BASE_DATE + timedelta(days=d) for d in range(TOTAL_DAYS + 1)]

    timeline_rows = []

    for config_name, weights in ABLATION_CONFIGS.items():
        print(f"\n{'='*60}")
        print(f"Config: {config_name}")
        print(f"{'='*60}")

        cfg = ScoringConfig(**weights)

        for pat_name, viols in patterns.items():
            sorted_viols = sorted(viols, key=lambda v: v.timestamp)
            p = sorted_viols[0].principal

            # Incremental scoring: record violations as time progresses
            scorer = ComplianceScorer(cfg)
            viol_idx = 0
            min_score = 1.0

            for t in query_dates:
                while viol_idx < len(sorted_viols) and sorted_viols[viol_idx].timestamp <= t:
                    scorer.record_violation(sorted_viols[viol_idx])
                    viol_idx += 1
                score = scorer.query_score(p, t)
                min_score = min(min_score, score)
                timeline_rows.append({
                    "config": config_name,
                    "pattern": pat_name,
                    "day": (t - BASE_DATE).days,
                    "date": t.isoformat(),
                    "score": round(score, 6),
                })

            final_score = scorer.query_score(p, query_dates[-1])
            print(f"  {pat_name:<12s}: min={min_score:.3f}, final={final_score:.3f}")

    df = pd.DataFrame(timeline_rows)
    df.to_csv(os.path.join(out_dir, "ablation_timelines.csv"), index=False)
    print(f"\nSaved: output/ablation_timelines.csv")


if __name__ == "__main__":
    main()
