#!/usr/bin/env python3
"""
ACE Compliance Engine — Full Pipeline Demo.

Demonstrates the complete architecture (architecture.txt) end-to-end:
  Layer 1: Data Sharing      — Load SystemEvent logs
  Layer 2: Automated Auditing — KB + Policy + Auditor → ViolationInstances
  Layer 3: Quantification    — Compliance scoring → Comp(p, tau) in (0,1]

The demo uses top-level entry points; internal components (detector, resolver,
state_manager, snapshot, models) are invoked inside ComplianceAuditor.
A dependency tree is printed at the start to show every script's role.
"""
from __future__ import annotations

import json
import os
import sys
import time
from collections import Counter
from datetime import datetime

import pandas as pd

# Ensure project root is on the path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

# ── Only import the top-level entry points we call directly ─────────────
from models.event import SystemEvent
from kb.kb_manager import KnowledgeBaseManager
from policy.parser import load_policy
from auditing.auditor import ComplianceAuditor
from scoring.scorer import ComplianceScorer, ScoringConfig

# Internal components are used INSIDE the modules above:
#   ComplianceAuditor (auditing/auditor.py) internally uses:
#     ├── kb/kb_snapshot.py       → SnapshotGenerator (Oxigraph RDF store)
#     ├── auditing/resolver.py    → ConflictResolver  (prohibition-over-permission)
#     │   └── auditing/detector.py → ViolationDetector (SPARQL ASK queries)
#     └── auditing/state_manager.py → NormativeStateManager (DutyInstance lifecycle)
#
#   load_policy (policy/parser.py) internally creates:
#     ├── models/policy.py  → NormativeStatement, DutyTemplate
#
#   NormativeStateManager internally creates:
#     ├── models/duty.py    → DutyInstance
#
#   ViolationDetector / ConflictResolver / StateManager internally create:
#     └── models/violation.py → ViolationInstance
#
#   ComplianceScorer (scoring/scorer.py) internally uses:
#     └── models/violation.py → ViolationInstance


# ── Helpers ──────────────────────────────────────────────────────────────

def load_events(csv_path: str) -> list[SystemEvent]:
    """Load SystemEvents from a CSV file."""
    df = pd.read_csv(csv_path)
    events = []
    for _, row in df.iterrows():
        attrs = json.loads(row["attrs"]) if pd.notna(row.get("attrs", None)) else {}
        events.append(SystemEvent(
            log_id=row["log_id"],
            actor=row["actor"],
            action=row["action"],
            target=row["target"],
            timestamp=row["timestamp"],
            attrs=attrs,
            label=row.get("label", ""),
        ))
    return events


def hr(title: str, char="─", width=72):
    pad = width - len(title) - 2
    print(f"\n{char*3} {title} {char * max(pad, 2)}")


def banner():
    print("=" * 72)
    print("        ACE — Automated Compliance Engine  |  Pipeline Demo")
    print("=" * 72)


# ── Main ─────────────────────────────────────────────────────────────────

def main():
    banner()

    # ── Component dependency tree ──────────────────────────────────────
    hr("Component Dependency Tree")
    print("""
  All project scripts participate in the pipeline. The demo calls the
  top-level entry points (*); internal dependencies are invoked automatically.

  demo/run_pipeline.py
  |
  |  DATA PREPARATION  (pre-generates CSV files used as input)
  |  ├── kb/kb_generator.py          → kb/data/knowledge_base.csv
  |  ├── log/staff_generator.py      → log/data/staff_events.csv
  |  └── log/request_generator.py    → log/data/request_events.csv
  |
  |  RUNTIME PIPELINE
  * ├── models/event.py              SystemEvent
  * ├── kb/kb_manager.py             KnowledgeBaseManager  (Eq 1-6)
  * ├── policy/parser.py             load_policy
  * |   └── models/policy.py             NormativeStatement, DutyTemplate
  * ├── auditing/auditor.py          ComplianceAuditor  (Def 5)
  * |   ├── kb/kb_snapshot.py            SnapshotGenerator  (Oxigraph, Eq 2,5-6)
  * |   ├── auditing/resolver.py         ConflictResolver   (Eq 13)
  * |   |   └── auditing/detector.py         ViolationDetector  (SPARQL, Eq 14-16)
  * |   └── auditing/state_manager.py    NormativeStateManager  (Def 4-5)
  * |       └── models/duty.py               DutyInstance
  * |   (all produce)→ models/violation.py   ViolationInstance  (Def 7)
  * └── scoring/scorer.py            ComplianceScorer  (Eq 21-30)
""")

    # Paths
    kb_path = os.path.join(PROJECT_ROOT, "kb", "data", "knowledge_base.csv")
    policy_path = os.path.join(PROJECT_ROOT, "policy", "policy.json")
    staff_path = os.path.join(PROJECT_ROOT, "log", "data", "staff_events.csv")
    request_path = os.path.join(PROJECT_ROOT, "log", "data", "request_events.csv")

    # ════════════════════════════════════════════════════════════════════
    # LAYER 1: DATA SHARING — SystemEvent Log
    # ════════════════════════════════════════════════════════════════════
    hr("Layer 1: Data Sharing  (models/event.py -> SystemEvent)")

    staff_events = load_events(staff_path)
    request_events = load_events(request_path)
    all_events = staff_events + request_events

    print(f"  Staff events:   {len(staff_events):>6,}  (from log/staff_generator.py)")
    print(f"  Request events: {len(request_events):>6,}  (from log/request_generator.py)")
    print(f"  Total events:   {len(all_events):>6,}")

    # Show sample events
    print(f"\n  Sample SystemEvent objects:")
    samples = [staff_events[0], request_events[0]]
    for e in samples:
        print(f"    SystemEvent(log_id={e.log_id!r}, actor={e.actor!r}, "
              f"action={e.action!r},")
        print(f"      target={e.target!r}, timestamp={e.timestamp.isoformat()},")
        print(f"      attrs={e.attrs}, label={e.label!r})")

    action_counts = Counter(e.action for e in all_events)
    print(f"\n  Action breakdown:")
    for action, count in action_counts.most_common():
        print(f"    {action:<30s} {count:>5,}")

    label_counts = Counter(e.label for e in all_events)
    n_benign = label_counts.get("benign", 0)
    n_viol = sum(v for k, v in label_counts.items() if k.startswith("violation"))
    print(f"\n  Ground-truth labels:  {n_benign:,} benign  |  {n_viol:,} violations")

    # ════════════════════════════════════════════════════════════════════
    # LAYER 2: AUTOMATED AUDITING
    # ════════════════════════════════════════════════════════════════════
    hr("Layer 2: Automated Auditing")

    # ── 2a. Knowledge Base K  (kb/kb_manager.py) ───────────────────────
    hr("2a. KnowledgeBaseManager  (kb/kb_manager.py, Eq 1-6)", char="·")

    kb = KnowledgeBaseManager(kb_path)
    n_facts = len(kb.kb_df)
    print(f"  Loaded {n_facts:,} fact-interval pairs  "
          f"(generated by kb/kb_generator.py)")
    print(f"  Incremental delta indexes built  "
          f"({len(kb._start_keys):,} by start_date, "
          f"{len(kb._end_keys):,} by end_date)")

    cats = kb.kb_df["category"].value_counts()
    print(f"\n  Fact categories:")
    for cat, count in cats.items():
        print(f"    {cat:<20s} {count:>7,}")

    # Demonstrate delta computation (Eq 3-4)
    t1 = datetime(2025, 3, 1)
    t2 = datetime(2025, 3, 15)
    d_add, d_rem = kb.get_delta(t1, t2)
    print(f"\n  Incremental delta example ({t1.date()} -> {t2.date()}):")
    print(f"    delta+  (Eq 3, newly active): {len(d_add):>5,}")
    print(f"    delta-  (Eq 4, expired):      {len(d_rem):>5,}")

    # Demonstrate full projection (Eq 2)
    active = kb.get_active_facts(t1)
    print(f"  G_tau at {t1.date()}: {len(active):,} active facts")

    # ── 2b. Policy  (policy/parser.py → NormativeStatement, DutyTemplate) ──
    hr("2b. Policy Parser  (policy/parser.py -> models/policy.py)", char="·")

    policy = load_policy(policy_path)
    n_perm = sum(1 for s in policy if s.modality == "perm")
    n_proh = sum(1 for s in policy if s.modality == "proh")
    n_triggers = sum(1 for s in policy
                     if s.constraint_id == "duty_trigger" and s.duties)
    n_duties = sum(len(s.duties) for s in policy if s.duties)

    print(f"  Parsed {len(policy)} NormativeStatement objects  "
          f"({n_perm} perm, {n_proh} proh)")
    print(f"  {n_triggers} duty triggers containing {n_duties} DutyTemplate objects")

    # Show NormativeStatements by type
    print(f"\n  Permission rules (constraint checks):")
    for s in policy:
        if s.modality == "perm" and s.constraint_id != "duty_trigger":
            print(f"    {s.sid:<50s} constraint={s.constraint_id}")
    print(f"\n  Duty triggers (Type C rules):")
    for s in policy:
        if s.constraint_id == "duty_trigger" and s.duties:
            duty_names = [d.ob_action for d in s.duties]
            print(f"    {s.sid:<50s} -> {duty_names}")
    print(f"\n  Prohibition rules:")
    for s in policy:
        if s.modality == "proh":
            print(f"    {s.sid:<50s} constraint={s.constraint_id}")

    # ── 2c. ComplianceAuditor — full run ───────────────────────────────
    hr("2c. ComplianceAuditor  (auditing/auditor.py, Def 5)", char="·")

    print(f"""
  The auditor orchestrates the full pipeline for each event:
    1. kb/kb_manager.py   → advance_to(tau)   → delta+, delta-
    2. kb/kb_snapshot.py   → apply_delta()     → update Oxigraph G_tau
    3. auditing/state_manager.py → process_event()
       Phase (i)   Timeout check    → DutyInstance.is_expired() → Vduty
       Phase (ii)  Fulfillment      → DutyInstance.try_fulfill()
       Phase (iii) Instantiation    → DutyTemplate → new DutyInstance
    4. auditing/resolver.py → resolve()
       → auditing/detector.py  → SPARQL ASK on Oxigraph → Vperm / Vproh
""")

    kb.reset()
    auditor = ComplianceAuditor(kb, policy)

    print(f"  Processing {len(all_events):,} events ...")
    t0 = time.time()
    violations = auditor.audit_log(all_events)
    elapsed = time.time() - t0
    print(f"  Done in {elapsed:.2f}s  ({len(all_events)/elapsed:,.0f} events/sec)")

    # ── Internal state from SnapshotGenerator (kb/kb_snapshot.py) ──────
    print(f"\n  [kb/kb_snapshot.py] Final Oxigraph world-state: "
          f"{auditor.snapshot.size:,} RDF triples")

    # ── Internal state from NormativeStateManager (auditing/state_manager.py) ──
    duties = auditor.state_mgr.duties
    duty_status = Counter(d.status for d in duties)
    print(f"\n  [auditing/state_manager.py] DutyInstance lifecycle "
          f"(models/duty.py):")
    print(f"    Total DutyInstances created: {len(duties):,}")
    print(f"    fulfilled: {duty_status.get('fulfilled', 0):>5,}  "
          f"(DutyInstance.try_fulfill matched)")
    print(f"    violated:  {duty_status.get('violated', 0):>5,}  "
          f"(deadline expired or terminal sweep)")
    print(f"    active:    {duty_status.get('active', 0):>5,}  "
          f"(still within deadline)")

    # Show sample DutyInstance objects
    print(f"\n  Sample DutyInstance objects:")
    shown_statuses = set()
    for d in duties:
        if d.status not in shown_statuses:
            shown_statuses.add(d.status)
            print(f"    DutyInstance(did={d.did!r}, sid={d.sid!r},")
            print(f"      principal={d.principal!r}, resource={d.resource!r},")
            print(f"      ob_action={d.ob_action!r}, "
                  f"due={d.tau_due.isoformat()}, status={d.status!r})")
        if len(shown_statuses) >= 3:
            break

    # ── ViolationInstance results (models/violation.py) ────────────────
    vtype_counts = Counter(v.vtype for v in violations)
    print(f"\n  [models/violation.py] ViolationInstances detected: "
          f"{len(violations):,}")
    for vt in ("Vperm", "Vproh", "Vduty"):
        src = {"Vperm": "auditing/resolver.py (permission constraint failed)",
               "Vproh": "auditing/resolver.py (prohibition triggered)",
               "Vduty": "auditing/state_manager.py (duty deadline missed)"}
        print(f"    {vt}: {vtype_counts.get(vt, 0):>5,}  <- {src[vt]}")

    # Violation details table
    if violations:
        print(f"\n  {'ID':<18s} {'Type':<6s} {'Principal':<16s} "
              f"{'Resource':<16s} {'Crit':>5s}  Detail")
        print(f"  {'─'*18} {'─'*6} {'─'*16} {'─'*16} {'─'*5}  {'─'*36}")
        display_limit = 25
        for v in violations[:display_limit]:
            detail_short = (v.detail[:36] + "..") if len(v.detail) > 38 else v.detail
            print(f"  {v.event_id:<18s} {v.vtype:<6s} {v.principal:<16s} "
                  f"{v.resource:<16s} {v.criticality:>5.2f}  {detail_short}")
        if len(violations) > display_limit:
            print(f"  ... and {len(violations) - display_limit} more")

    # Violations by policy statement
    sid_counts: dict[str, int] = Counter()
    for v in violations:
        for sid in v.sids:
            sid_counts[sid] += 1
    if sid_counts:
        print(f"\n  Violations by policy statement (NormativeStatement.sid):")
        for sid, count in sid_counts.most_common(15):
            print(f"    {sid:<55s} {count:>5,}")

    # ════════════════════════════════════════════════════════════════════
    # LAYER 3: QUANTIFICATION (Equations 21-30)
    # ════════════════════════════════════════════════════════════════════
    hr("Layer 3: Compliance Quantification  (scoring/scorer.py, Eq 21-30)")

    cfg = ScoringConfig()
    print(f"\n  ScoringConfig:")
    print(f"    window_days    = {cfg.window_days:<6}  (W — sliding window)")
    print(f"    decay_lambda   = {cfg.decay_lambda:<6}  (exponential decay rate)")
    print(f"    alpha_volume   = {cfg.alpha_volume:<6}  (volume normalisation)")
    print(f"    alpha_duration = {cfg.alpha_duration:<6}  (duration normalisation)")
    print(f"    alpha_breadth  = {cfg.alpha_breadth:<6}  (breadth normalisation)")
    print(f"    weight_volume  = {cfg.weight_volume:<6}  (w_V)")
    print(f"    weight_duration= {cfg.weight_duration:<6}  (w_T)")
    print(f"    weight_breadth = {cfg.weight_breadth:<6}  (w_B)")

    print(f"""
  Scoring pipeline per ViolationInstance:
    1. Sliding window: M_V (volume), M_T (duration), M_B (breadth)
    2. Normalise:      S(M) = 1 - exp(-M/alpha)
    3. Magnitude:      M = S_V^w_V * S_T^w_T * S_B^w_B
    4. Impact:         chi * M  (criticality-weighted)
    5. Penalty:        P(tau) = P(tau-1) * exp(-lambda*dt) + Impact
    6. Score:          Comp(p, tau) = 1 - tanh(Penalty)
""")

    scorer = ComplianceScorer(cfg, kb)

    # Step-through for first few violations
    if violations:
        violations_sorted = sorted(violations, key=lambda v: v.timestamp)
        print(f"  Score evolution (first 10 violations):")
        print(f"  {'ViolationInstance':<55s} {'Impact':>7s} {'Score':>7s}")
        print(f"  {'─'*55} {'─'*7} {'─'*7}")
        for v in violations_sorted[:10]:
            score = scorer.record_violation(v)
            impact = scorer.compute_impact(v, v.timestamp)
            sid_short = v.sids[0][:28] if v.sids else "?"
            detail = f"{v.vtype} {v.principal:<14s} {sid_short}"
            print(f"  {detail:<55s} {impact:>7.4f} {score:>7.4f}")

        scorer.reset()

    # Full batch scoring
    final_scores = scorer.score_all(violations)

    if final_scores:
        ranked = sorted(final_scores.items(), key=lambda x: x[1])

        print(f"\n  Final compliance scores ({len(final_scores)} principals):")
        print(f"  {'Principal':<20s} {'#Viols':>7s} {'Score':>8s}  Bar")
        print(f"  {'─'*20} {'─'*7} {'─'*8}  {'─'*30}")

        principal_viol_count = Counter(v.principal for v in violations)
        display_count = min(25, len(ranked))
        for principal, score in ranked[:display_count]:
            n_v = principal_viol_count.get(principal, 0)
            bar_len = int(score * 30)
            bar = "█" * bar_len + "░" * (30 - bar_len)
            print(f"  {principal:<20s} {n_v:>7,} {score:>8.4f}  {bar}")
        if len(ranked) > display_count:
            print(f"  ... and {len(ranked) - display_count} more")

        # Score distribution
        bins = [(0.0, 0.2), (0.2, 0.4), (0.4, 0.6), (0.6, 0.8), (0.8, 1.01)]
        print(f"\n  Score distribution:")
        for lo, hi in bins:
            count = sum(1 for _, s in ranked if lo <= s < hi)
            bar = "█" * min(count, 50)
            label = f"[{lo:.1f}, {hi:.1f})" if hi < 1.01 else f"[{lo:.1f}, 1.0]"
            print(f"    {label:<12s} {bar:<50s} {count}")

        avg_score = sum(s for _, s in ranked) / len(ranked)
        print(f"\n  Average score:  {avg_score:.4f}")
        print(f"  Worst:          {ranked[0][1]:.4f}  ({ranked[0][0]})")
        print(f"  Best:           {ranked[-1][1]:.4f}  ({ranked[-1][0]})")

    # ════════════════════════════════════════════════════════════════════
    # SUMMARY
    # ════════════════════════════════════════════════════════════════════
    hr("Summary")

    print(f"""
  Pipeline completed — all 3 layers exercised, all project scripts used.

  ┌───────────────────────────────┬────────────────────────────────────┐
  │ Script                        │ Role in pipeline                   │
  ├───────────────────────────────┼────────────────────────────────────┤
  │ kb/kb_generator.py            │ Generated {n_facts:>7,} KB facts        │
  │ log/staff_generator.py        │ Generated {len(staff_events):>7,} staff events    │
  │ log/request_generator.py      │ Generated {len(request_events):>7,} request events │
  │ models/event.py               │ SystemEvent data class             │
  │ models/policy.py              │ NormativeStatement + DutyTemplate  │
  │ models/duty.py                │ DutyInstance ({len(duties):,} tracked)        │
  │ models/violation.py           │ ViolationInstance ({len(violations):,} found)    │
  │ kb/kb_manager.py              │ KB + incremental delta (Eq 1-6)    │
  │ kb/kb_snapshot.py             │ Oxigraph world-state (Eq 2,5-6)    │
  │ policy/parser.py              │ ODRL -> {len(policy)} NormativeStatements      │
  │ auditing/detector.py          │ SPARQL constraint checks (Eq14-16) │
  │ auditing/resolver.py          │ Prohibition-over-Permission (Eq13) │
  │ auditing/state_manager.py     │ Duty lifecycle (Def 4-5)           │
  │ auditing/auditor.py           │ Orchestrator (Def 5 transition)    │
  │ scoring/scorer.py             │ Compliance score (Eq 21-30)        │
  ├───────────────────────────────┼────────────────────────────────────┤
  │ Vperm detected                │ {vtype_counts.get("Vperm", 0):>7,}                            │
  │ Vproh detected                │ {vtype_counts.get("Vproh", 0):>7,}                            │
  │ Vduty detected                │ {vtype_counts.get("Vduty", 0):>7,}                            │
  │ Total violations              │ {len(violations):>7,}                            │
  │ Principals scored             │ {len(final_scores):>7,}                            │
  │ Throughput                    │ {len(all_events)/elapsed:>7,.0f} events/sec             │
  └───────────────────────────────┴────────────────────────────────────┘
""")


if __name__ == "__main__":
    main()
