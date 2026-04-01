"""
Conflict Resolver — Equation 10.
Implements the Prohibition-Over-Permission override principle.
"""
from __future__ import annotations

from models.policy import NormativeStatement
from models.violation import ViolationInstance
from models.event import SystemEvent
from pyoxigraph import Store
from auditing.detector import ViolationDetector


class ConflictResolver:
    """
    Resolve(Pi, e, tau):
        If any prohibition applies  → evaluate only prohibitions
        Otherwise                   → evaluate permissions
    """

    @staticmethod
    def resolve(event: SystemEvent, statements: list[NormativeStatement],
                store: Store) -> list[ViolationInstance]:
        """
        Process a single event against all structurally-matching statements.
        Returns a list of ViolationInstance (may be empty for compliant events).
        """
        # Partition matching statements by modality
        matching_proh = []
        matching_perm = []
        for s in statements:
            if not s.structural_match(event):
                continue
            if s.modality == "proh":
                matching_proh.append(s)
            elif s.modality == "perm" and s.constraint_id != "duty_trigger":
                matching_perm.append(s)

        violations = []
        attrs = event.attrs

        # ── Step 1: Evaluate prohibitions first ──
        proh_applies = False
        for s in matching_proh:
            triggered = ViolationDetector.evaluate_constraint(
                s.constraint_id, store, event.actor, event.target, attrs)
            if triggered:  # prohibition condition met → Vproh
                proh_applies = True
                violations.append(ViolationInstance(
                    event_id=event.log_id, vtype="Vproh", sids=[s.sid],
                    principal=event.actor, resource=event.target,
                    timestamp=event.timestamp, criticality=s.criticality,
                    detail=f"Prohibition {s.sid} triggered",
                ))

        if proh_applies:
            return violations  # Prohibition-Over-Permission: skip permissions

        # ── Step 2: Evaluate permission constraints ──
        for s in matching_perm:
            satisfied = ViolationDetector.evaluate_constraint(
                s.constraint_id, store, event.actor, event.target, attrs)
            if not satisfied:  # constraint failed → Vperm
                violations.append(ViolationInstance(
                    event_id=event.log_id, vtype="Vperm", sids=[s.sid],
                    principal=event.actor, resource=event.target,
                    timestamp=event.timestamp, criticality=s.criticality,
                    detail=f"Permission constraint {s.sid} failed",
                ))

        return violations
