"""
Patient Request Log Generator.
Produces SystemEvent sequences for GDPR Art.15/Art.17/Art.18 requests,
including the triggering request event and duty fulfillment events.
Each request becomes 1-N separate events in the unified log.

Covers all duty-trigger policy rules from policy.json:
  GDPR Art 15:
    - Subject access request → confirmProcessing, provideAccess, provideProcessingInfo
    - Data copy request → provideCopy
    - Transfer safeguards request → provideSafeguardsInfo
  GDPR Art 17:
    - Erasure request → acknowledge, delete
    - Public data erasure → notifyThirdPartyControllers (+ acknowledge, delete)
  GDPR Art 18:
    - Restriction request → restrictProcessing
    - Restriction lift → informDataSubject (immediate P0D deadline)
"""
from __future__ import annotations

import json
import os
import random
from datetime import datetime, timedelta

import pandas as pd
from models.event import SystemEvent


class PatientRequestGenerator:
    def __init__(self, kb_df: pd.DataFrame, seed: int = 43):
        random.seed(seed)
        self.kb = kb_df.copy()
        self.kb["start_date"] = pd.to_datetime(self.kb["start_date"])
        self.kb["end_date"] = pd.to_datetime(self.kb["end_date"])

        self.ownership = self.kb[self.kb["fact_name"] == "owns_phi_record"]

        # Public data records (for Art 17 trigger 2)
        self.public_records = self.kb[
            self.kb["fact_name"] == "is_public_data"
        ]["arg1"].unique().tolist()

        # Records with international transfers (for Art 15 transfer info)
        self.intl_records = self.kb[
            self.kb["fact_name"] == "has_international_transfer"
        ]["arg1"].unique().tolist()

        # Controllers (for Art 18 lift trigger)
        self.controllers = self.kb[
            (self.kb["fact_name"] == "has_role") & (self.kb["arg2"] == "controller")
        ]["arg1"].unique().tolist()
        if not self.controllers:
            self.controllers = ["controller_0"]

        self._id = 0

    def _next_id(self) -> str:
        self._id += 1
        return f"req_{self._id}"

    def _random_owner(self):
        """Return (patient_id, phi_id)."""
        row = self.ownership.sample(1).iloc[0]
        return row["arg1"], row["arg2"]

    def _random_public_owner(self):
        """Return (patient_id, phi_id) where phi is public data."""
        if not self.public_records:
            return self._random_owner()
        phi = random.choice(self.public_records)
        owners = self.ownership[self.ownership["arg2"] == phi]["arg1"].tolist()
        if owners:
            return owners[0], phi
        return self._random_owner()

    def _random_intl_owner(self):
        """Return (patient_id, phi_id) where phi has international transfer."""
        if not self.intl_records:
            return self._random_owner()
        phi = random.choice(self.intl_records)
        owners = self.ownership[self.ownership["arg2"] == phi]["arg1"].tolist()
        if owners:
            return owners[0], phi
        return self._random_owner()

    def _req_ts(self) -> datetime:
        return datetime(2025, random.randint(1, 8), random.randint(1, 28), 10, 0, 0)

    def _fulfil_events(self, duty_actions: list[str], target: str,
                       req_ts: datetime, deadline_days: int,
                       mode: str, label: str) -> list[SystemEvent]:
        """
        Generate duty fulfillment events with actor='system'.

        mode:
          on_time  — all duties fulfilled before deadline
          late     — all duties fulfilled after deadline
          partial  — first duty on time, rest late
          missing  — no fulfillment events at all
        """
        if mode == "partial" and len(duty_actions) <= 1:
            mode = "late"

        events = []
        if mode == "on_time":
            for action in duty_actions:
                days = random.randint(1, max(deadline_days - 2, 1))
                events.append(SystemEvent(
                    self._next_id(), "system", action, target,
                    req_ts + timedelta(days=days), label=label))
        elif mode == "late":
            for action in duty_actions:
                days = random.randint(deadline_days + 5, deadline_days + 60)
                events.append(SystemEvent(
                    self._next_id(), "system", action, target,
                    req_ts + timedelta(days=days), label=label))
        elif mode == "partial":
            for i, action in enumerate(duty_actions):
                if i == 0:
                    days = random.randint(1, max(deadline_days - 2, 1))
                else:
                    days = random.randint(deadline_days + 5, deadline_days + 60)
                events.append(SystemEvent(
                    self._next_id(), "system", action, target,
                    req_ts + timedelta(days=days), label=label))
        # mode == "missing": return empty list
        return events

    # ── GDPR Art 15 ─────────────────────────────────────────────────────

    def _art15_access(self, scenario: str) -> list[SystemEvent]:
        """
        Trigger: requestAccess (gdpr_art15_trigger_1)
        Duties:  confirmProcessing, provideAccess, provideProcessingInfo (P1M each)
        """
        pat, phi = self._random_owner()
        req_ts = self._req_ts()
        label = "benign" if scenario == "benign" else f"violation_gdpr_art15_access_{scenario}"
        events = [SystemEvent(self._next_id(), pat, "requestAccess", phi, req_ts, label=label)]
        mode = "on_time" if scenario == "benign" else scenario
        events.extend(self._fulfil_events(
            ["confirmProcessing", "provideAccess", "provideProcessingInfo"],
            phi, req_ts, 30, mode, label))
        return events

    def _art15_copy(self, scenario: str) -> list[SystemEvent]:
        """
        Trigger: requestCopy (gdpr_art15_trigger_3)
        Duties:  provideCopy (P1M)
        """
        pat, phi = self._random_owner()
        req_ts = self._req_ts()
        label = "benign" if scenario == "benign" else f"violation_gdpr_art15_copy_{scenario}"
        events = [SystemEvent(self._next_id(), pat, "requestCopy", phi, req_ts, label=label)]
        mode = "on_time" if scenario == "benign" else scenario
        events.extend(self._fulfil_events(
            ["provideCopy"], phi, req_ts, 30, mode, label))
        return events

    def _art15_transfer(self, scenario: str) -> list[SystemEvent]:
        """
        Trigger: requestTransferInfo (gdpr_art15_trigger_2)
        Duties:  provideSafeguardsInfo (P1M)
        """
        pat, phi = self._random_intl_owner()
        req_ts = self._req_ts()
        label = "benign" if scenario == "benign" else f"violation_gdpr_art15_transfer_{scenario}"
        events = [SystemEvent(self._next_id(), pat, "requestTransferInfo", phi, req_ts, label=label)]
        mode = "on_time" if scenario == "benign" else scenario
        events.extend(self._fulfil_events(
            ["provideSafeguardsInfo"], phi, req_ts, 30, mode, label))
        return events

    # ── GDPR Art 17 ─────────────────────────────────────────────────────

    def _art17_erasure(self, scenario: str) -> list[SystemEvent]:
        """
        Trigger: requestErasure (gdpr_art17_trigger_1)
        Duties:  acknowledge (P1M), delete (P1M)
        """
        pat, phi = self._random_owner()
        req_ts = self._req_ts()
        label = "benign" if scenario == "benign" else f"violation_gdpr_art17_erasure_{scenario}"
        events = [SystemEvent(self._next_id(), pat, "requestErasure", phi, req_ts, label=label)]
        mode = "on_time" if scenario == "benign" else scenario
        events.extend(self._fulfil_events(
            ["acknowledge", "delete"], phi, req_ts, 30, mode, label))
        return events

    def _art17_public(self, scenario: str) -> list[SystemEvent]:
        """
        Trigger: requestErasure on public data (gdpr_art17_trigger_2)
        Duties:  acknowledge, delete (trigger 1) + notifyThirdPartyControllers (trigger 2)
        """
        pat, phi = self._random_public_owner()
        req_ts = self._req_ts()
        label = "benign" if scenario == "benign" else f"violation_gdpr_art17_public_{scenario}"
        events = [SystemEvent(self._next_id(), pat, "requestErasure", phi, req_ts, label=label)]
        mode = "on_time" if scenario == "benign" else scenario
        events.extend(self._fulfil_events(
            ["acknowledge", "delete", "notifyThirdPartyControllers"],
            phi, req_ts, 30, mode, label))
        return events

    # ── GDPR Art 18 ─────────────────────────────────────────────────────

    def _art18_restriction(self, scenario: str) -> list[SystemEvent]:
        """
        Trigger: requestRestriction (gdpr_art18_trigger_1)
        Duties:  restrictProcessing (P1M)
        """
        pat, phi = self._random_owner()
        req_ts = self._req_ts()
        label = "benign" if scenario == "benign" else f"violation_gdpr_art18_restriction_{scenario}"
        events = [SystemEvent(self._next_id(), pat, "requestRestriction", phi, req_ts, label=label)]
        mode = "on_time" if scenario == "benign" else scenario
        events.extend(self._fulfil_events(
            ["restrictProcessing"], phi, req_ts, 30, mode, label))
        return events

    def _art18_lift(self, scenario: str) -> list[SystemEvent]:
        """
        Trigger: liftRestriction by controller (gdpr_art18_trigger_2)
        Duties:  informDataSubject (P0D — immediate)
        """
        pat, phi = self._random_owner()
        controller = random.choice(self.controllers)
        req_ts = self._req_ts()
        label = "benign" if scenario == "benign" else f"violation_gdpr_art18_lift_{scenario}"
        events = [SystemEvent(
            self._next_id(), controller, "liftRestriction", phi, req_ts, label=label)]

        if scenario == "benign":
            # Immediate fulfillment (same timestamp for P0D deadline)
            events.append(SystemEvent(
                self._next_id(), "system", "informDataSubject", phi,
                req_ts, label=label))
        elif scenario == "late":
            # Even 1 day late violates P0D
            days = random.randint(1, 10)
            events.append(SystemEvent(
                self._next_id(), "system", "informDataSubject", phi,
                req_ts + timedelta(days=days), label=label))
        # scenario == "missing": no fulfillment event
        return events

    # ── Dataset generation ──────────────────────────────────────────────

    def generate(self, n: int = 1000,
                 ratios: dict | None = None) -> list[SystemEvent]:
        """
        Generate patient request event sequences.
        Default: ~60% benign, ~40% violations across all GDPR articles.
        """
        if ratios is None:
            ratios = {
                "benign_art15": 0.25,
                "benign_art17": 0.20,
                "benign_art18": 0.15,
                "viol_art15": 0.13,
                "viol_art17": 0.13,
                "viol_art18": 0.14,
            }

        events: list[SystemEvent] = []
        for _ in range(n):
            r = random.random()
            cum = 0.0

            cum += ratios.get("benign_art15", 0.25)
            if r < cum:
                sub = random.random()
                if sub < 0.70:
                    events.extend(self._art15_access("benign"))
                elif sub < 0.85:
                    events.extend(self._art15_copy("benign"))
                else:
                    events.extend(self._art15_transfer("benign"))
                continue

            cum += ratios.get("benign_art17", 0.20)
            if r < cum:
                if random.random() < 0.80:
                    events.extend(self._art17_erasure("benign"))
                else:
                    events.extend(self._art17_public("benign"))
                continue

            cum += ratios.get("benign_art18", 0.15)
            if r < cum:
                if random.random() < 0.55:
                    events.extend(self._art18_restriction("benign"))
                else:
                    events.extend(self._art18_lift("benign"))
                continue

            cum += ratios.get("viol_art15", 0.13)
            if r < cum:
                sub = random.random()
                if sub < 0.70:
                    scenario = random.choice(["late", "partial", "missing"])
                    events.extend(self._art15_access(scenario))
                elif sub < 0.85:
                    scenario = random.choice(["late", "missing"])
                    events.extend(self._art15_copy(scenario))
                else:
                    scenario = random.choice(["late", "missing"])
                    events.extend(self._art15_transfer(scenario))
                continue

            cum += ratios.get("viol_art17", 0.13)
            if r < cum:
                if random.random() < 0.70:
                    scenario = random.choice(["late", "partial", "missing"])
                    events.extend(self._art17_erasure(scenario))
                else:
                    scenario = random.choice(["late", "partial", "missing"])
                    events.extend(self._art17_public(scenario))
                continue

            # viol_art18
            scenario = random.choice(["late", "missing"])
            if random.random() < 0.55:
                events.extend(self._art18_restriction(scenario))
            else:
                events.extend(self._art18_lift(scenario))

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
    gen = PatientRequestGenerator(kb_df)
    events = gen.generate(1000)

    df = events_to_df(events)
    out_path = os.path.join(out_dir, "request_events.csv")
    df.to_csv(out_path, index=False)
    print(f"[Request Generator] Wrote {len(df)} events to {out_path}")
    print(f"\n=== Label distribution ===")
    print(df["label"].value_counts())
    print(f"\n=== Action distribution ===")
    print(df["action"].value_counts())
