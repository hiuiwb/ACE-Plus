#!/usr/bin/env python3
"""
Shared utilities for paper experiments.

Provides:
  - load_and_audit()     Full pipeline: load data, run auditor, score
  - Baseline scorers     Binary, Count-Based, Beta Reputation, SMA
  - make_violations()    Factory for synthetic ViolationInstance lists
  - make_patterns()    Standard pattern violation sets
"""
from __future__ import annotations

import json
import os
import sys
from collections import Counter
from datetime import datetime, timedelta

import pandas as pd

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)

from models.event import SystemEvent
from models.violation import ViolationInstance
from kb.kb_manager import KnowledgeBaseManager
from policy.parser import load_policy
from auditing.auditor import ComplianceAuditor
from scoring.scorer import ComplianceScorer, ScoringConfig


# ── Full pipeline wrapper ───────────────────────────────────────────────

def load_and_audit(data_dir: str, cfg: ScoringConfig | None = None):
    """
    Run the full ACE pipeline on data in data_dir.
    Returns (violations, all_events, scorer, kb, final_scores).
    """
    if cfg is None:
        cfg = ScoringConfig()

    kb_path = os.path.join(data_dir, "knowledge_base.csv")
    staff_path = os.path.join(data_dir, "staff_events.csv")
    req_path = os.path.join(data_dir, "request_events.csv")
    policy_path = os.path.join(PROJECT_ROOT, "policy", "policy.json")

    kb = KnowledgeBaseManager(kb_path)
    policy = load_policy(policy_path)
    staff_events = _load_events(staff_path)
    req_events = _load_events(req_path)
    all_events = staff_events + req_events

    auditor = ComplianceAuditor(kb, policy)
    violations = auditor.audit_log(all_events)

    kb.reset()
    scorer = ComplianceScorer(cfg, KnowledgeBaseManager(kb_path))
    final_scores = scorer.score_all(violations)

    # Include non-violating principals with score=1.0
    all_principals = {e.actor for e in all_events}
    if final_scores and violations:
        t_final = max(v.timestamp for v in violations)
        for p in all_principals:
            if p not in final_scores:
                final_scores[p] = scorer.query_score(p, t_final)

    return violations, all_events, scorer, kb, final_scores


def _load_events(csv_path: str) -> list[SystemEvent]:
    df = pd.read_csv(csv_path)
    events = []
    for _, row in df.iterrows():
        attrs = json.loads(row["attrs"]) if pd.notna(row.get("attrs", None)) else {}
        events.append(SystemEvent(
            log_id=row["log_id"], actor=row["actor"],
            action=row["action"], target=row["target"],
            timestamp=row["timestamp"],
            attrs=attrs, label=row.get("label", ""),
        ))
    return events


# ── Baseline scorers ────────────────────────────────────────────────────

def score_binary(violations: list[ViolationInstance],
                 events: list[SystemEvent]) -> dict[str, float]:
    """Binary: 0 if any violation, 1 otherwise."""
    all_principals = {e.actor for e in events}
    violating = {v.principal for v in violations}
    return {p: 0.0 if p in violating else 1.0 for p in all_principals}


def score_count_based(violations: list[ViolationInstance],
                      events: list[SystemEvent]) -> dict[str, float]:
    """Count-based: 1 - N_violations / N_events per principal."""
    event_counts = Counter(e.actor for e in events)
    viol_counts = Counter(v.principal for v in violations)
    scores = {}
    for p, n_events in event_counts.items():
        n_viol = viol_counts.get(p, 0)
        scores[p] = 1.0 - n_viol / n_events if n_events > 0 else 1.0
    return scores


def score_beta(violations: list[ViolationInstance],
               events: list[SystemEvent]) -> dict[str, float]:
    """Beta Reputation: alpha / (alpha + beta)."""
    event_counts = Counter(e.actor for e in events)
    viol_counts = Counter(v.principal for v in violations)
    scores = {}
    for p, n_events in event_counts.items():
        n_viol = viol_counts.get(p, 0)
        n_compliant = n_events - n_viol
        alpha = n_compliant + 1
        beta = n_viol + 1
        scores[p] = alpha / (alpha + beta)
    return scores


def score_sma(violations: list[ViolationInstance],
              events: list[SystemEvent], k: int = 50) -> dict[str, float]:
    """Simple Moving Average over last k events per principal."""
    from collections import deque
    viol_event_ids = {v.event_id for v in violations}
    events_sorted = sorted(events, key=lambda e: e.timestamp)
    windows: dict[str, deque] = {}
    for e in events_sorted:
        if e.actor not in windows:
            windows[e.actor] = deque(maxlen=k)
        outcome = 0.0 if e.log_id in viol_event_ids else 1.0
        windows[e.actor].append(outcome)
    return {p: sum(w) / len(w) for p, w in windows.items()}


# ── Synthetic violation factory ─────────────────────────────────────────

def make_violations(principal: str, vtype: str, sids: list[str],
                    resources: list[str], timestamps: list[datetime],
                    criticality: float) -> list[ViolationInstance]:
    """Create synthetic ViolationInstance list."""
    viols = []
    for i, (res, ts) in enumerate(zip(resources, timestamps)):
        viols.append(ViolationInstance(
            event_id=f"synth_{principal}_{i}",
            vtype=vtype, sids=sids,
            principal=principal, resource=res,
            timestamp=ts, criticality=criticality,
        ))
    return viols


# ── Standard patterns ─────────────────────────────────────────────────

def make_patterns(base_date: datetime | None = None):
    """
    Create 3 pattern violation sets with distinct temporal profiles.
    Each pattern has a different count, duration, and pattern.
    Returns dict: name -> list[ViolationInstance].
    """
    if base_date is None:
        base_date = datetime(2025, 1, 1)

    # Repetitive: 15 Vperm, 1 resource, daily from day 7
    # Pattern: habitual unauthorized access to same billing record every day
    # Feature: continuous decline (no recovery between violations), then smooth recovery
    admin_ts = [base_date + timedelta(days=7 + i) for i in range(15)]
    admin = make_violations(
        "clumsy_admin", "Vperm", ["hipaa_auth_0"],
        ["phi_rec_single"] * 15, admin_ts, criticality=0.65,
    )

    # Burst: 8 Vperm, 8 unique resources, burst at day 60
    # Pattern: insider threat — accesses VIP records in a single session
    # Feature: flat at 1.0 for 2 months, then cliff drop, slow recovery
    snooper_ts = [base_date + timedelta(days=60, hours=i * 2) for i in range(8)]
    snooper_res = [f"phi_vip_{i}" for i in range(8)]
    snooper = make_violations(
        "malicious_snooper", "Vperm", ["hipaa_auth_0"],
        snooper_res, snooper_ts, criticality=0.65,
    )

    # Chronic: 8 Vduty, 4 resources, every 10 days from day 1
    # Pattern: systematic failure to meet GDPR erasure deadlines over months
    # Feature: deep sustained decline to ~0.12, slow recovery
    lagger_ts = [base_date + timedelta(days=1 + i * 10) for i in range(8)]
    lagger_res = [f"phi_patient_{i % 4}" for i in range(8)]
    lagger = make_violations(
        "persistent_lagger", "Vduty", ["gdpr_art17_duty_2"],
        lagger_res, lagger_ts, criticality=0.80,
    )

    return {"Repetitive": admin, "Burst": snooper,
            "Chronic": lagger}
