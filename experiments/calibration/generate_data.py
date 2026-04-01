#!/usr/bin/env python3
"""
Generate datasets for Parameter Calibration experiment.
Multiple violation rates {2%, 5%, 8%, 15%} × 3 seeds each.
"""
from __future__ import annotations
import os, sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)

from kb.kb_generator import generate_kb
from log.staff_generator import StaffActivityGenerator, events_to_df as staff_to_df
from log.request_generator import PatientRequestGenerator, events_to_df as req_to_df

RATES = {
    "02": {"benign": 0.98, "auth": 0.004, "min_nec": 0.003, "art18": 0.003,
           "psychotherapy": 0.003, "marketing": 0.003, "sale": 0.004},
    "05": {"benign": 0.95, "auth": 0.01, "min_nec": 0.008, "art18": 0.008,
           "psychotherapy": 0.008, "marketing": 0.008, "sale": 0.008},
    "08": {"benign": 0.93, "auth": 0.01, "min_nec": 0.01, "art18": 0.01,
           "psychotherapy": 0.015, "marketing": 0.015, "sale": 0.01},
    "15": {"benign": 0.85, "auth": 0.03, "min_nec": 0.02, "art18": 0.02,
           "psychotherapy": 0.03, "marketing": 0.025, "sale": 0.025},
}

REQ_RATES = {
    "02": {"benign_art15": 0.38, "benign_art17": 0.33, "benign_art18": 0.27,
           "viol_art15": 0.01, "viol_art17": 0.005, "viol_art18": 0.005},
    "05": {"benign_art15": 0.36, "benign_art17": 0.31, "benign_art18": 0.27,
           "viol_art15": 0.02, "viol_art17": 0.02, "viol_art18": 0.02},
    "08": {"benign_art15": 0.35, "benign_art17": 0.30, "benign_art18": 0.27,
           "viol_art15": 0.03, "viol_art17": 0.03, "viol_art18": 0.02},
    "15": {"benign_art15": 0.30, "benign_art17": 0.25, "benign_art18": 0.20,
           "viol_art15": 0.10, "viol_art17": 0.08, "viol_art18": 0.07},
}

N_SEEDS = 3
BASE_SEED = 400


def main():
    base_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    os.makedirs(base_dir, exist_ok=True)

    # Generate one shared KB (same for all rates/seeds)
    kb_path = os.path.join(base_dir, "knowledge_base.csv")
    kb_df, _ = generate_kb(num_doctors=50, num_patients=5000, num_bclerks=10,
                           seed=BASE_SEED, out_path=kb_path)
    print(f"KB: {len(kb_df)} fact-interval pairs")

    for rate_key, staff_ratios in RATES.items():
        req_ratios = REQ_RATES[rate_key]
        for seed_idx in range(N_SEEDS):
            seed = BASE_SEED + int(rate_key) * 10 + seed_idx
            out_dir = os.path.join(base_dir, f"rate_{rate_key}", f"seed_{seed_idx}")
            os.makedirs(out_dir, exist_ok=True)

            staff_gen = StaffActivityGenerator(kb_df, seed=seed)
            staff_events = staff_gen.generate(n=5000, ratios=staff_ratios)
            staff_df = staff_to_df(staff_events)
            staff_df.to_csv(os.path.join(out_dir, "staff_events.csv"), index=False)

            req_gen = PatientRequestGenerator(kb_df, seed=seed + 1000)
            req_events = req_gen.generate(n=1000, ratios=req_ratios)
            req_df = req_to_df(req_events)
            req_df.to_csv(os.path.join(out_dir, "request_events.csv"), index=False)

            # Symlink KB into each subdirectory
            kb_link = os.path.join(out_dir, "knowledge_base.csv")
            if not os.path.exists(kb_link):
                os.symlink(kb_path, kb_link)

            n_viol = (staff_df[staff_df["label"] != "benign"].shape[0] +
                      req_df[req_df["label"].str.startswith("violation")].shape[0])
            total = len(staff_df) + len(req_df)
            print(f"  rate={rate_key}% seed={seed_idx}: "
                  f"{total} events, {n_viol} violations ({100*n_viol/total:.1f}%)")


if __name__ == "__main__":
    main()
