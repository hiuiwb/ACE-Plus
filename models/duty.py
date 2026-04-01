"""
DutyInstance — Definition 4.
d = (did, sid, p, r, obAct, obTgt, Gamma^delta, tau_init, tau_due, C^delta, sigma)
"""
from dataclasses import dataclass
from datetime import datetime


@dataclass
class DutyInstance:
    did: str                    # unique identifier
    sid: str                    # parent statement id
    principal: str              # p — obligated principal
    resource: str               # r — target resource
    ob_action: str              # required action
    ob_target: str              # required target type
    tau_init: datetime          # start of validity interval
    tau_due: datetime           # deadline
    criticality: float          # C^delta
    status: str = "active"      # sigma in {active, fulfilled, violated}

    def is_expired(self, tau: datetime) -> bool:
        return self.status == "active" and tau > self.tau_due

    def try_fulfill(self, event) -> bool:
        """
        Equation 13: Check if an event fulfills this duty.
        pi_subj(e) == d.p AND pi_act(e) == d.obAct AND pi_tgt(e) == d.obTgt
        """
        if self.status != "active":
            return False
        if (event.actor == self.principal
                and event.action == self.ob_action
                and event.target == self.resource):
            self.status = "fulfilled"
            return True
        return False
