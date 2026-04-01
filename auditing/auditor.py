"""
ComplianceAuditor — Main orchestrator.
Processes a chronologically-sorted event log against ODRL policies,
detecting all three violation classes (Vperm, Vproh, Vduty).

Uses Oxigraph for the world-state graph and incremental delta updates
(Equations 5-6) to avoid rebuilding G_tau from scratch at every event.
"""
from __future__ import annotations

from datetime import datetime
from models.event import SystemEvent
from models.policy import NormativeStatement
from models.violation import ViolationInstance
from kb.kb_manager import KnowledgeBaseManager
from kb.kb_snapshot import SnapshotGenerator
from auditing.resolver import ConflictResolver
from auditing.state_manager import NormativeStateManager


class ComplianceAuditor:
    def __init__(self, kb: KnowledgeBaseManager, policy: list[NormativeStatement]):
        self.kb = kb
        self.policy = policy
        self.state_mgr = NormativeStateManager()
        self.snapshot = SnapshotGenerator()

    def _duty_trigger_statements(self, event: SystemEvent) -> list[NormativeStatement]:
        """Find statements whose duty templates should be instantiated by this event."""
        triggered = []
        for s in self.policy:
            if s.constraint_id == "duty_trigger" and s.duties:
                if s.structural_match(event):
                    triggered.append(s)
        return triggered

    def audit_log(self, events: list[SystemEvent],
                  t_end: datetime | None = None) -> list[ViolationInstance]:
        """
        Process the entire event log sequentially (Definition 5 transition system).
        Uses incremental delta updates (Equations 5-6) for the world state.
        Returns the full list of detected violations.
        """
        events_sorted = sorted(events, key=lambda e: e.timestamp)
        all_violations: list[ViolationInstance] = []

        # Reset incremental state for a fresh audit pass
        self.kb.reset()

        for event in events_sorted:
            # 1. Incrementally update G_tau (Equations 5-6)
            delta_add, delta_remove, is_initial = self.kb.advance_to(event.timestamp)
            if is_initial:
                import pandas as pd
                self.snapshot.build_g_tau(pd.DataFrame(delta_add))
            else:
                self.snapshot.apply_delta(delta_add, delta_remove)

            store = self.snapshot.store

            # 2. Normative state transition (timeout + fulfillment + instantiation)
            triggered = self._duty_trigger_statements(event)
            duty_violations = self.state_mgr.process_event(event, triggered)
            all_violations.extend(duty_violations)

            # 3. Instantaneous violation detection (Vperm / Vproh)
            #    For actions subject to permission/prohibition rules
            if event.action in ("read", "read_phi", "use",
                                "sell", "disclose", "useForMarketing"):
                inst_violations = ConflictResolver.resolve(event, self.policy, store)
                all_violations.extend(inst_violations)

        # 4. Terminal sweep for remaining active duties
        if t_end is None and events_sorted:
            t_end = events_sorted[-1].timestamp
        if t_end:
            all_violations.extend(self.state_mgr.terminal_sweep(t_end))

        return all_violations
