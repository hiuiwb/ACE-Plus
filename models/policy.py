"""
NormativeStatement — Definition 2: s = (sid, mod, S, A, T, Gamma, Delta, C)
DutyTemplate     — Definition 3: delta = (obAct, obTgt, Gamma^delta, ddl, C^delta)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
import re


def parse_iso_duration(duration_str: str) -> timedelta:
    """Parse ISO 8601 duration like 'P3D', 'P1M', 'P1Y' into a timedelta."""
    m = re.match(r"P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)D)?$", duration_str)
    if m and any(m.groups()):
        years = int(m.group(1) or 0)
        months = int(m.group(2) or 0)
        days = int(m.group(3) or 0)
        return timedelta(days=days + months * 30 + years * 365)
    raise ValueError(f"Unsupported duration format: {duration_str}")


@dataclass
class DutyTemplate:
    """Definition 3: duty template delta."""
    uid: str
    ob_action: str                  # obAct — required action
    ob_target: str                  # obTgt — required target type
    deadline_duration: str          # ISO duration string, e.g. "P30D"
    criticality: float              # C^delta in [0,1]
    obligated_principal: str = ""   # if set, duty is assigned to this principal instead of event actor

    def deadline(self, trigger_time):
        """ddl(tau) = tau + duration"""
        return trigger_time + parse_iso_duration(self.deadline_duration)


@dataclass
class NormativeStatement:
    """Definition 2: normative statement s."""
    sid: str
    modality: str                           # 'perm' or 'proh'
    assignee_scope: str                     # S — actor scope pattern
    action_scope: str                       # A — action scope
    target_scope: str                       # T — target scope
    criticality: float                      # C in [0,1]
    constraint_id: str = ""                 # identifies which SPARQL check to use
    duties: list = field(default_factory=list)  # list of DutyTemplate

    def structural_match(self, event) -> bool:
        """
        Equation 8: Match(e, s) iff pi_act(e) in A and pi_tgt(e) in T.
        Assignee matching is checked via constraints on the RDF graph.

        Target-type matching is coarse: policy targets are type-level
        (e.g. hospital:PersonalData) while event targets are instance-level
        (e.g. phi_rec_123). Fine-grained type checks are delegated to
        SPARQL constraint evaluation on the RDF graph.
        """
        if self.action_scope != "Any" and self.action_scope != event.action:
            return False
        return True
