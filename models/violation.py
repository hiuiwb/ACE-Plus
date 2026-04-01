"""
ViolationInstance — Definition 7.
v = (e, type, sids, p, r, tau, chi)
"""
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class ViolationInstance:
    event_id: str                       # triggering log event id
    vtype: str                          # 'Vperm', 'Vproh', or 'Vduty'
    sids: list                          # policy statement ids involved
    principal: str                      # p — responsible principal
    resource: str                       # r — affected resource
    timestamp: datetime                 # tau — detection time
    criticality: float                  # chi in [0,1]
    detail: str = ""                    # human-readable description
