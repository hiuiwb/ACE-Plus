"""
NormativeStateManager — Definition 4-5.
Tracks active duty instances (normative state N_tau) and handles
the compliance transition step: timeout → fulfillment → instantiation.

Optimized: maintains indexed active-duty sets for O(1) fulfillment
lookup and efficient timeout scanning, avoiding O(n) full-list scans.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from sortedcontainers import SortedList

from models.event import SystemEvent
from models.policy import NormativeStatement
from models.duty import DutyInstance
from models.violation import ViolationInstance


class NormativeStateManager:
    """Manages the normative state N_tau = set of all active DutyInstances."""

    def __init__(self):
        self.duties: list[DutyInstance] = []  # all duties (for reporting)
        self._duty_counter = 0

        # ── Indexes over active duties only ─────────────────────────
        # Fulfillment index: (principal, action, resource) → {id(d): d}
        self._fulfill_idx: dict[tuple[str, str, str], dict[int, DutyInstance]] = defaultdict(dict)
        # Deadline-sorted list of active duties for efficient timeout scanning
        self._by_deadline: SortedList[tuple[datetime, int]] = SortedList()
        self._duty_by_id: dict[int, DutyInstance] = {}

    def _next_did(self) -> str:
        self._duty_counter += 1
        return f"duty_{self._duty_counter}"

    def _index_duty(self, d: DutyInstance):
        """Add an active duty to all indexes."""
        did = id(d)
        key = (d.principal, d.ob_action, d.resource)
        self._fulfill_idx[key][did] = d
        self._by_deadline.add((d.tau_due, did))
        self._duty_by_id[did] = d

    def _unindex_duty(self, d: DutyInstance):
        """Remove a resolved duty from all indexes."""
        did = id(d)
        key = (d.principal, d.ob_action, d.resource)
        bucket = self._fulfill_idx.get(key)
        if bucket:
            bucket.pop(did, None)
            if not bucket:
                del self._fulfill_idx[key]
        try:
            self._by_deadline.remove((d.tau_due, did))
        except ValueError:
            pass
        self._duty_by_id.pop(did, None)

    # ── Definition 5: Compliance Transition Step ────────────────────────

    def process_event(self, event: SystemEvent,
                      triggered_statements: list[NormativeStatement]) -> list[ViolationInstance]:
        """
        Execute the three-phase transition for a single log event:
          (i)   Timeout check  — expired duties → Vduty
          (ii)  Fulfillment    — matching duties → fulfilled
          (iii) Instantiation  — new duty instances from triggered statements
        Returns any Vduty violations detected.
        """
        violations = []

        # ── Phase (i): Violation Check (Timeout) ──
        # Scan deadline queue from earliest; stop when we hit a non-expired duty
        expired = []
        for tau_due, did in self._by_deadline:
            if tau_due >= event.timestamp:
                break
            d = self._duty_by_id.get(did)
            if d and d.status == "active":
                d.status = "violated"
                expired.append(d)
                violations.append(ViolationInstance(
                    event_id=event.log_id, vtype="Vduty", sids=[d.sid],
                    principal=d.principal, resource=d.resource,
                    timestamp=event.timestamp, criticality=d.criticality,
                    detail=(f"Duty {d.did} ({d.ob_action}) missed deadline "
                            f"{d.tau_due.isoformat()}"),
                ))
        for d in expired:
            self._unindex_duty(d)

        # ── Phase (ii): Fulfillment (Discharge) ──
        key = (event.actor, event.action, event.target)
        bucket = self._fulfill_idx.get(key)
        if bucket:
            for d in list(bucket.values()):
                if d.status == "active":
                    d.status = "fulfilled"
                    self._unindex_duty(d)

        # ── Phase (iii): Instantiation (Triggering) ──
        for s in triggered_statements:
            for tmpl in s.duties:
                obligated = tmpl.obligated_principal if tmpl.obligated_principal else event.actor
                new_duty = DutyInstance(
                    did=self._next_did(),
                    sid=s.sid,
                    principal=obligated,
                    resource=event.target,
                    ob_action=tmpl.ob_action,
                    ob_target=tmpl.ob_target,
                    tau_init=event.timestamp,
                    tau_due=tmpl.deadline(event.timestamp),
                    criticality=tmpl.criticality,
                )
                self.duties.append(new_duty)
                self._index_duty(new_duty)

        return violations

    def terminal_sweep(self, t_end: datetime) -> list[ViolationInstance]:
        """At the end of auditing, resolve all remaining active duties past deadline."""
        violations = []
        expired = []
        for tau_due, did in self._by_deadline:
            d = self._duty_by_id.get(did)
            if d and d.status == "active" and t_end > d.tau_due:
                d.status = "violated"
                expired.append(d)
                violations.append(ViolationInstance(
                    event_id="terminal_sweep", vtype="Vduty", sids=[d.sid],
                    principal=d.principal, resource=d.resource,
                    timestamp=t_end, criticality=d.criticality,
                    detail=f"Duty {d.did} ({d.ob_action}) unresolved at audit end",
                ))
        for d in expired:
            self._unindex_duty(d)
        return violations

    @property
    def active_count(self) -> int:
        return len(self._by_deadline)
