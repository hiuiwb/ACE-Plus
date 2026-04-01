"""
ODRL Policy Parser.
Reads the ODRL JSON-LD policy and instantiates NormativeStatement / DutyTemplate objects.
"""
from __future__ import annotations

import json
from models.policy import NormativeStatement, DutyTemplate


def load_policy(filepath: str) -> list[NormativeStatement]:
    with open(filepath) as f:
        data = json.load(f)

    statements = []

    for perm in data.get("permission", []):
        duties = []
        for d in perm.get("duty", []):
            duties.append(DutyTemplate(
                uid=d["uid"],
                ob_action=d["action"],
                ob_target=d.get("target", "hospital:PHI_Record"),
                deadline_duration=d.get("ace:deadlineFunction", "P0D"),
                criticality=d.get("ace:dutyCriticality", 0.0),
                obligated_principal=d.get("ace:obligatedPrincipal", "system"),
            ))
        statements.append(NormativeStatement(
            sid=perm["uid"],
            modality=perm.get("ace:modality", "perm"),
            assignee_scope=perm.get("assignee", "Any"),
            action_scope=perm.get("action", "Any"),
            target_scope=perm.get("target", "Any"),
            criticality=perm.get("ace:criticality", 0.0),
            constraint_id=perm.get("ace:constraintId", ""),
            duties=duties,
        ))

    for proh in data.get("prohibition", []):
        statements.append(NormativeStatement(
            sid=proh["uid"],
            modality="proh",
            assignee_scope=proh.get("assignee", "Any"),
            action_scope=proh.get("action", "Any"),
            target_scope=proh.get("target", "Any"),
            criticality=proh.get("ace:criticality", 1.0),
            constraint_id=proh.get("ace:constraintId", ""),
            duties=[],
        ))

    return statements
