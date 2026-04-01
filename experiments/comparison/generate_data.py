#!/usr/bin/env python3
"""Generate dataset for Scoring Model Comparison experiment (~8% violation rate)."""
from __future__ import annotations
import os, sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)

from kb.kb_generator import generate_kb
from log.staff_generator import StaffActivityGenerator, events_to_df as staff_to_df
from log.request_generator import PatientRequestGenerator, events_to_df as req_to_df


def main():
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    os.makedirs(out_dir, exist_ok=True)

    kb_path = os.path.join(out_dir, "knowledge_base.csv")
    kb_df, _ = generate_kb(num_doctors=50, num_patients=5000, num_bclerks=10,
                           seed=100, out_path=kb_path)
    print(f"KB: {len(kb_df)} fact-interval pairs")

    staff_ratios = {"benign": 0.93, "auth": 0.01, "min_nec": 0.01,
                    "art18": 0.01, "psychotherapy": 0.015,
                    "marketing": 0.015, "sale": 0.01}
    staff_gen = StaffActivityGenerator(kb_df, seed=100)
    staff_events = staff_gen.generate(n=5000, ratios=staff_ratios)
    staff_df = staff_to_df(staff_events)
    staff_df.to_csv(os.path.join(out_dir, "staff_events.csv"), index=False)

    req_ratios = {"benign_art15": 0.35, "benign_art17": 0.30,
                  "benign_art18": 0.27, "viol_art15": 0.03,
                  "viol_art17": 0.03, "viol_art18": 0.02}
    req_gen = PatientRequestGenerator(kb_df, seed=101)
    req_events = req_gen.generate(n=1000, ratios=req_ratios)
    req_df = req_to_df(req_events)
    req_df.to_csv(os.path.join(out_dir, "request_events.csv"), index=False)

    n_staff_viol = staff_df[staff_df["label"] != "benign"].shape[0]
    n_req_viol = req_df[req_df["label"].str.startswith("violation")].shape[0]
    total = len(staff_df) + len(req_df)
    total_viol = n_staff_viol + n_req_viol
    print(f"Staff: {len(staff_df)} events, {n_staff_viol} violations ({100*n_staff_viol/len(staff_df):.1f}%)")
    print(f"Requests: {len(req_df)} events, {n_req_viol} violations ({100*n_req_viol/len(req_df):.1f}%)")
    print(f"Total: {total} events, {total_viol} violations ({100*total_viol/total:.1f}%)")


if __name__ == "__main__":
    main()
