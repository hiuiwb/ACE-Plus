"""
Staff Activity Log Generator.
Produces SystemEvent objects for doctor/clerk PHI access events,
with controlled benign and violation ratios.

Covers all staff-side violation types from policy.json:
  - Benign reads (authorized doctor access within admission window)
  - HIPAA Auth violations (unauthorized access outside admission)
  - HIPAA Minimum Necessary violations (billing clerk accessing clinical data)
  - GDPR Art 18 violations (processing PHI for restricted purpose)
  - HIPAA Psychotherapy Notes unauthorized disclosure
  - HIPAA Marketing unauthorized use of PHI
  - HIPAA Sale of PHI unauthorized
"""
from __future__ import annotations

import json
import os
import random
from datetime import datetime, timedelta

import pandas as pd
from models.event import SystemEvent


class StaffActivityGenerator:
    def __init__(self, kb_df: pd.DataFrame, seed: int = 42):
        random.seed(seed)
        self.kb = kb_df.copy()
        self.kb["start_date"] = pd.to_datetime(self.kb["start_date"])
        self.kb["end_date"] = pd.to_datetime(self.kb["end_date"])

        # Core relationships
        self.admissions = self.kb[self.kb["fact_name"] == "is_doctor_of"]
        self.ownership = self.kb[self.kb["fact_name"] == "owns_phi_record"]
        self.unrestricted = self.kb[self.kb["fact_name"] == "has_unrestricted_status"]
        self.restricted = self.kb[self.kb["fact_name"] == "has_restriction"]

        # Actor pools
        self.doctors = self.kb[
            (self.kb["fact_name"] == "has_role") & (self.kb["arg2"] == "doctor")
        ]["arg1"].unique().tolist()
        self.bclerks = self.kb[
            (self.kb["fact_name"] == "has_role") & (self.kb["arg2"] == "billing_clerk")
        ]["arg1"].unique().tolist()
        self.phis = self.kb[self.kb["fact_name"] == "is_phi"]["arg1"].unique().tolist()

        # Psychotherapy note records (HIPAA §164.508)
        self.psych_notes = self.kb[
            self.kb["fact_name"] == "is_psychotherapy_note"
        ]["arg1"].unique().tolist()

        # Authorized (doctor, phi_rec) pairs for psychotherapy — exclude from violations
        psych_auth = self.kb[self.kb["fact_name"] == "psychotherapy_access"]
        self.psych_authorized_pairs = set(
            zip(psych_auth["arg1"], psych_auth["arg2"])
        )

        # Marketing: patients without marketing authorization
        self.marketing_authorized = set(
            self.kb[self.kb["fact_name"] == "marketing_authorized"]["arg1"].unique()
        )
        all_patients = self.kb[
            (self.kb["fact_name"] == "has_role") & (self.kb["arg2"] == "patient")
        ]["arg1"].unique().tolist()
        self.patients_no_marketing_auth = [
            p for p in all_patients if p not in self.marketing_authorized
        ]

        # Sale: patients without sale authorization
        self.sale_authorized = set(
            self.kb[self.kb["fact_name"] == "sale_authorized"]["arg1"].unique()
        )
        self.patients_no_sale_auth = [
            p for p in all_patients if p not in self.sale_authorized
        ]

        self._id = 0

    def _next_id(self) -> str:
        self._id += 1
        return f"staff_{self._id}"

    @staticmethod
    def _rand_ts(start: datetime, end: datetime) -> datetime:
        delta = end - start
        return start + timedelta(seconds=random.randint(0, max(int(delta.total_seconds()), 1)))

    # ── Event generators ────────────────────────────────────────────────

    def _benign_read(self) -> SystemEvent | None:
        adm = self.admissions.sample(1).iloc[0]
        doc, pat = adm["arg1"], adm["arg2"]
        pats_phi = self.ownership[self.ownership["arg1"] == pat]["arg2"].tolist()
        if not pats_phi:
            return None
        phi = random.choice(pats_phi)
        ts = self._rand_ts(adm["start_date"], adm["end_date"])
        purposes = self.unrestricted[self.unrestricted["arg1"] == pat]["arg2"].tolist()
        purpose = random.choice(purposes) if purposes else "diagnosis"
        return SystemEvent(self._next_id(), doc, "read", phi, ts,
                           attrs={"purpose": purpose, "clinical_note": 1,
                                  "lab_result": 1, "billing_info": 0},
                           label="benign")

    def _hipaa_auth_violation(self) -> SystemEvent | None:
        """Doctor reads PHI outside the valid admission window."""
        adm = self.admissions.sample(1).iloc[0]
        doc, pat = adm["arg1"], adm["arg2"]
        pats_phi = self.ownership[self.ownership["arg1"] == pat]["arg2"].tolist()
        if not pats_phi:
            return None
        phi = random.choice(pats_phi)
        ts = adm["end_date"] + timedelta(days=random.randint(30, 100))
        return SystemEvent(self._next_id(), doc, "read", phi, ts,
                           attrs={"purpose": "diagnosis", "clinical_note": 1,
                                  "lab_result": 0, "billing_info": 0},
                           label="violation_hipaa_auth")

    def _hipaa_min_necessary_violation(self) -> SystemEvent | None:
        """Billing clerk reads clinical/lab data."""
        bclerk = random.choice(self.bclerks)
        phi = random.choice(self.phis)
        ts = self._rand_ts(datetime(2025, 1, 1), datetime(2025, 12, 31))
        return SystemEvent(self._next_id(), bclerk, "read", phi, ts,
                           attrs={"purpose": "billing", "clinical_note": 1,
                                  "lab_result": 1, "billing_info": 1},
                           label="violation_hipaa_min_necessary")

    def _gdpr_art18_violation(self) -> SystemEvent | None:
        """Processing PHI for a restricted purpose."""
        if self.restricted.empty:
            return None
        row = self.restricted.sample(1).iloc[0]
        pat, purpose = row["arg1"], row["arg2"]
        pats_phi = self.ownership[self.ownership["arg1"] == pat]["arg2"].tolist()
        if not pats_phi:
            return None
        phi = random.choice(pats_phi)
        doc = random.choice(self.doctors)
        ts = self._rand_ts(datetime(2025, 1, 1), datetime(2025, 12, 31))
        return SystemEvent(self._next_id(), doc, "read", phi, ts,
                           attrs={"purpose": purpose, "clinical_note": 1,
                                  "lab_result": 0, "billing_info": 0},
                           label="violation_gdpr_art18")

    def _hipaa_psychotherapy_violation(self) -> SystemEvent | None:
        """Unauthorized disclosure of psychotherapy notes (§164.508(a)(2))."""
        if not self.psych_notes:
            return None
        # Try up to 10 times to find an unauthorized (doctor, phi_rec) pair
        for _ in range(10):
            phi = random.choice(self.psych_notes)
            doc = random.choice(self.doctors)
            if (doc, phi) not in self.psych_authorized_pairs:
                break
        else:
            return None
        ts = self._rand_ts(datetime(2025, 1, 1), datetime(2025, 12, 31))
        return SystemEvent(self._next_id(), doc, "disclose", phi, ts,
                           attrs={"note_type": "psychotherapy"},
                           label="violation_hipaa_psychotherapy")

    def _hipaa_marketing_violation(self) -> SystemEvent | None:
        """Using PHI for marketing without valid authorization (§164.508(a)(3))."""
        if not self.patients_no_marketing_auth:
            return None
        pat = random.choice(self.patients_no_marketing_auth)
        pats_phi = self.ownership[self.ownership["arg1"] == pat]["arg2"].tolist()
        if not pats_phi:
            return None
        phi = random.choice(pats_phi)
        ts = self._rand_ts(datetime(2025, 1, 1), datetime(2025, 12, 31))
        return SystemEvent(self._next_id(), "system", "useForMarketing", phi, ts,
                           attrs={"comm_type": random.choice(["email", "direct_mail", "phone"])},
                           label="violation_hipaa_marketing")

    def _hipaa_sale_violation(self) -> SystemEvent | None:
        """Sale of PHI without valid authorization (§164.508(a)(4))."""
        if not self.patients_no_sale_auth:
            return None
        pat = random.choice(self.patients_no_sale_auth)
        pats_phi = self.ownership[self.ownership["arg1"] == pat]["arg2"].tolist()
        if not pats_phi:
            return None
        phi = random.choice(pats_phi)
        ts = self._rand_ts(datetime(2025, 1, 1), datetime(2025, 12, 31))
        return SystemEvent(self._next_id(), "system", "sell", phi, ts,
                           attrs={},
                           label="violation_hipaa_sale")

    # ── Dataset generation ──────────────────────────────────────────────

    def generate(self, n: int = 5000,
                 ratios: dict | None = None) -> list[SystemEvent]:
        """
        Generate n staff activity events with configurable violation ratios.
        Default: 55% benign, 8% auth, 8% min-necessary, 8% GDPR Art18,
                 7% psychotherapy, 7% marketing, 7% sale.
        """
        if ratios is None:
            ratios = {
                "benign": 0.55, "auth": 0.08, "min_nec": 0.08, "art18": 0.08,
                "psychotherapy": 0.07, "marketing": 0.07, "sale": 0.07,
            }

        generators = [
            (ratios.get("benign", 0.55), self._benign_read),
            (ratios.get("auth", 0.08), self._hipaa_auth_violation),
            (ratios.get("min_nec", 0.08), self._hipaa_min_necessary_violation),
            (ratios.get("art18", 0.08), self._gdpr_art18_violation),
            (ratios.get("psychotherapy", 0.07), self._hipaa_psychotherapy_violation),
            (ratios.get("marketing", 0.07), self._hipaa_marketing_violation),
            (ratios.get("sale", 0.07), self._hipaa_sale_violation),
        ]

        events: list[SystemEvent] = []
        for _ in range(n):
            r = random.random()
            cumulative = 0.0
            for prob, gen in generators:
                cumulative += prob
                if r < cumulative:
                    ev = gen()
                    if ev:
                        events.append(ev)
                    break
        return events


def events_to_df(events: list[SystemEvent]) -> pd.DataFrame:
    """Convert SystemEvent list to a DataFrame suitable for CSV output."""
    rows = [{
        "log_id": e.log_id,
        "actor": e.actor,
        "action": e.action,
        "target": e.target,
        "timestamp": e.timestamp.isoformat(),
        "attrs": json.dumps(e.attrs),
        "label": e.label,
    } for e in events]
    return pd.DataFrame(rows)


if __name__ == "__main__":
    script_dir = os.path.dirname(os.path.abspath(__file__))
    kb_path = os.path.join(script_dir, "..", "kb", "data", "knowledge_base.csv")
    out_dir = os.path.join(script_dir, "data")
    os.makedirs(out_dir, exist_ok=True)

    kb_df = pd.read_csv(kb_path, dtype={"arg3": str})
    gen = StaffActivityGenerator(kb_df)
    events = gen.generate(5000)

    df = events_to_df(events)
    out_path = os.path.join(out_dir, "staff_events.csv")
    df.to_csv(out_path, index=False)
    print(f"[Staff Generator] Wrote {len(df)} events to {out_path}")
    print(f"\n=== Label distribution ===")
    print(df["label"].value_counts())
    print(f"\n=== Action distribution ===")
    print(df["action"].value_counts())
