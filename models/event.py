"""
SystemEvent — Equation 3 of the ACE paper.
e = (actor, action, target, attrs)
Each event is timestamped when placed in the log L.
"""
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class SystemEvent:
    log_id: str
    actor: str          # principal p in P
    action: str         # action a in A
    target: str         # resource r in R
    timestamp: datetime
    attrs: dict = field(default_factory=dict)   # attribute name-value pairs
    label: str = ""     # ground-truth label (for evaluation only)

    def __post_init__(self):
        if isinstance(self.timestamp, str):
            self.timestamp = datetime.fromisoformat(self.timestamp)
