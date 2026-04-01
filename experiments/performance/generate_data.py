#!/usr/bin/env python3
"""
Generate dataset for the System Performance experiment.
Produces KB, staff log, and request log with overall violation rate < 10%.

Staff ratios:  ~93% benign, ~7% violations across all types.
Request ratios: ~92% benign, ~8% violations across GDPR articles.
"""
from __future__ import annotations

import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)

from kb.kb_generator import generate_kb
from log.staff_generator import StaffActivityGenerator, events_to_df as staff_to_df
from log.request_generator import PatientRequestGenerator, events_to_df as req_to_df


def main():
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    os.makedirs(out_dir, exist_ok=True)

    # ── 1. Generate KB (same parameters, different seed for fresh data) ──
    kb_path = os.path.join(out_dir, "knowledge_base.csv")
    kb_df, _ = generate_kb(
        num_doctors=50, num_patients=5000, num_bclerks=10,
        seed=2026, out_path=kb_path
    )
    print(f"KB: {len(kb_df)} fact-interval pairs")

    # ── 2. Staff events: ~93% benign, ~7% violations ────────────────────
    staff_ratios = {
        "benign": 0.93,
        "auth": 0.01,
        "min_nec": 0.01,
        "art18": 0.01,
        "psychotherapy": 0.015,
        "marketing": 0.015,
        "sale": 0.01,
    }
    staff_gen = StaffActivityGenerator(kb_df, seed=2026)
    # Generate a large pool; benchmark.py will sample subsets
    staff_events = staff_gen.generate(n=100_000, ratios=staff_ratios)
    staff_df = staff_to_df(staff_events)
    staff_path = os.path.join(out_dir, "staff_events.csv")
    staff_df.to_csv(staff_path, index=False)

    n_staff_viol = staff_df[staff_df["label"] != "benign"].shape[0]
    print(f"Staff: {len(staff_df)} events, "
          f"{n_staff_viol} violations ({100*n_staff_viol/len(staff_df):.1f}%)")
    print(staff_df["label"].value_counts())

    # ── 3. Request events: ~92% benign, ~8% violations ──────────────────
    req_ratios = {
        "benign_art15": 0.35,
        "benign_art17": 0.30,
        "benign_art18": 0.27,
        "viol_art15": 0.03,
        "viol_art17": 0.03,
        "viol_art18": 0.02,
    }
    req_gen = PatientRequestGenerator(kb_df, seed=2026)
    req_events = req_gen.generate(n=40_000, ratios=req_ratios)
    req_df = req_to_df(req_events)
    req_path = os.path.join(out_dir, "request_events.csv")
    req_df.to_csv(req_path, index=False)

    n_req_viol = req_df[req_df["label"].str.startswith("violation")].shape[0]
    n_req_benign = req_df[req_df["label"] == "benign"].shape[0]
    print(f"\nRequests: {len(req_df)} events, "
          f"{n_req_viol} violations, {n_req_benign} benign "
          f"({100*n_req_viol/len(req_df):.1f}% violation rate)")
    print(req_df["label"].value_counts().head(10))

    # ── 4. Combined summary ─────────────────────────────────────────────
    total = len(staff_df) + len(req_df)
    total_viol = n_staff_viol + n_req_viol
    print(f"\nTotal pool: {total} events, "
          f"{total_viol} violations ({100*total_viol/total:.1f}%)")


if __name__ == "__main__":
    main()
