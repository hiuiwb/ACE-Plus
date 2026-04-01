"""
Compliance Quantification — Section V of the ACE paper.

Pipeline:
  1. Sliding-window violation metrics  (Eq 18-21)
  2. Normalized severity              (Eq 22)
  3. Weighted geometric mean magnitude (Eq 23)
  4. Criticality-weighted impact       (Eq 24)
  5. Time-decaying cumulative penalty  (Eq 25-27)

Uses incremental sliding-window aggregates: each violation enters and
leaves the window exactly once, giving O(1) amortised per violation
for metric computation instead of O(k) per window scan.
"""
from __future__ import annotations
import math
from collections import Counter, deque
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from models.violation import ViolationInstance
from kb.kb_manager import KnowledgeBaseManager


@dataclass
class ScoringConfig:
    """All tuneable parameters for the scoring model."""
    window_days: float = 90.0                   # W  — sliding window width (days)
    decay_lambda: float = 0.01                  # lambda — exponential decay rate (per day)
    alpha_volume: float = 15.0                  # alpha_V — volume normalisation scale
    alpha_duration: float = 45.0                # alpha_T — duration normalisation scale (days)
    alpha_breadth: float = 10.0                 # alpha_B — breadth normalisation scale
    weight_volume: float = 0.4                  # w_V
    weight_duration: float = 0.3                # w_T
    weight_breadth: float = 0.3                 # w_B


def _days_between(a: datetime, b: datetime) -> float:
    return abs((b - a).total_seconds()) / 86400.0


class _WindowAggregates:
    """
    Incremental sliding-window aggregates for a single (principal, sid) pair.

    Maintains a deque of violations plus running counters so that
    M_V, M_T, M_B can be read in O(1) after an O(1) amortised update.
    Each violation enters the deque once and leaves once → O(N) total.
    """
    __slots__ = ("_deque", "_resource_ctr", "_attr_ctr",
                 "_attr_cache", "_kb")

    def __init__(self, kb: KnowledgeBaseManager | None,
                 attr_cache: dict[str, set[str]]):
        self._deque: deque[ViolationInstance] = deque()
        self._resource_ctr: Counter[str] = Counter()   # resource → count
        self._attr_ctr: Counter[str] = Counter()        # attribute → count
        self._kb = kb
        self._attr_cache = attr_cache  # shared across all windows

    def _attrs_for(self, resource: str) -> set[str]:
        """Lookup (cached) attributes for a resource."""
        if resource not in self._attr_cache:
            if self._kb is not None:
                self._attr_cache[resource] = self._kb.get_resource_attributes(resource)
            else:
                self._attr_cache[resource] = set()
        return self._attr_cache[resource]

    def _add(self, v: ViolationInstance):
        self._deque.append(v)
        self._resource_ctr[v.resource] += 1
        for attr in self._attrs_for(v.resource):
            self._attr_ctr[attr] += 1

    def _expire(self, cutoff: datetime):
        """Remove violations with timestamp <= cutoff from the front."""
        while self._deque and self._deque[0].timestamp <= cutoff:
            old = self._deque.popleft()
            self._resource_ctr[old.resource] -= 1
            if self._resource_ctr[old.resource] == 0:
                del self._resource_ctr[old.resource]
            for attr in self._attrs_for(old.resource):
                self._attr_ctr[attr] -= 1
                if self._attr_ctr[attr] == 0:
                    del self._attr_ctr[attr]

    def update(self, v: ViolationInstance, window_days: float):
        """Add a violation and expire entries outside the window. O(1) amortised."""
        cutoff = v.timestamp - timedelta(days=window_days)
        self._expire(cutoff)
        self._add(v)

    # ── O(1) metric reads ───────────────────────────────────────────────

    @property
    def volume(self) -> float:
        """Eq 19: M_V = number of unique resources in window."""
        return float(len(self._resource_ctr))

    @property
    def duration(self) -> float:
        """Eq 20: M_T = time span (days) from earliest to latest in window."""
        if len(self._deque) <= 1:
            return 0.0
        return _days_between(self._deque[0].timestamp, self._deque[-1].timestamp)

    @property
    def breadth(self) -> float:
        """Eq 21: M_B = distinct data attributes across window resources."""
        if self._kb is None:
            return self.volume  # fallback
        return float(len(self._attr_ctr))

    @property
    def empty(self) -> bool:
        return len(self._deque) == 0


class ComplianceScorer:
    """
    Computes a dynamic compliance score Comp(p, tau) in (0, 1].
    Maintains per-principal incremental penalty state for O(1) updates
    and per-(principal, sid) sliding-window aggregates for O(1) metrics.
    """

    def __init__(self, cfg: ScoringConfig, kb: KnowledgeBaseManager | None = None):
        self.cfg = cfg
        self.kb = kb
        # Per-principal state: { principal: (last_penalty, last_timestamp) }
        self._penalty_state: dict[str, tuple[float, datetime]] = {}
        # Per-(principal, sid) incremental window aggregates
        self._windows: dict[tuple[str, str], _WindowAggregates] = {}
        # Shared attribute cache across all windows
        self._attr_cache: dict[str, set[str]] = {}

    def _get_window(self, principal: str, sid: str) -> _WindowAggregates:
        key = (principal, sid)
        if key not in self._windows:
            self._windows[key] = _WindowAggregates(self.kb, self._attr_cache)
        return self._windows[key]

    # ── Normalised severity (Eq 22) ─────────────────────────────────────

    @staticmethod
    def _normalize(M: float, alpha: float) -> float:
        """S(M) = 1 - exp(-(M / alpha))"""
        if alpha <= 0 or M <= 0:
            return 0.0
        return 1.0 - math.exp(-(M / alpha))

    # ── Violation magnitude (Eq 23) ─────────────────────────────────────

    def _magnitude(self, sv: float, st: float, sb: float) -> float:
        """M_{i,p}(tau) = S_V^{w_V} * S_T^{w_T} * S_B^{w_B}  (weighted geometric mean)."""
        wv, wt, wb = self.cfg.weight_volume, self.cfg.weight_duration, self.cfg.weight_breadth
        # Guard: if any component is zero, magnitude is zero (geometric mean property)
        if sv <= 0 or st <= 0 or sb <= 0:
            # Special case: isolated incident (duration=0 → st=0).
            # Use only non-zero components, redistributing weights.
            components = []
            weights = []
            if sv > 0:
                components.append(sv); weights.append(wv)
            if st > 0:
                components.append(st); weights.append(wt)
            if sb > 0:
                components.append(sb); weights.append(wb)
            if not components:
                return 0.0
            total_w = sum(weights)
            mag = 1.0
            for c, w in zip(components, weights):
                mag *= c ** (w / total_w)
            return mag

        return sv ** wv * st ** wt * sb ** wb

    # ── Impact (Eq 24) ──────────────────────────────────────────────────

    def compute_impact(self, violation: ViolationInstance, tau: datetime) -> float:
        """Impact_{i,p}(tau) = chi_i * M_{i,p}(tau)."""
        max_impact = 0.0
        for sid in violation.sids:
            win = self._get_window(violation.principal, sid)
            # Metrics are already up-to-date from the update() call
            mv = win.volume
            mt = win.duration
            mb = win.breadth
            if win.empty:
                mv, mb = 1.0, 1.0  # single-violation floor
            sv = self._normalize(mv, self.cfg.alpha_volume)
            st = self._normalize(mt, self.cfg.alpha_duration)
            sb = self._normalize(mb, self.cfg.alpha_breadth)
            mag = self._magnitude(sv, st, sb)
            impact = violation.criticality * mag
            max_impact = max(max_impact, impact)
        return max_impact

    # ── Cumulative penalty with time decay (Eq 25-27) ───────────────────

    def record_violation(self, violation: ViolationInstance) -> float:
        """
        Record a new violation and return the updated compliance score.
        Uses the incremental update form (Eq 26):
          Penalty(p, tau_j) = Penalty(p, tau_{j-1}) * exp(-lambda * dt) + Impact_j

        O(1) amortised: window update is O(1) amortised, impact read is O(1).
        """
        # Update incremental window aggregates for each (principal, sid)
        for sid in violation.sids:
            win = self._get_window(violation.principal, sid)
            win.update(violation, self.cfg.window_days)

        p = violation.principal
        tau = violation.timestamp
        impact = self.compute_impact(violation, tau)

        if p in self._penalty_state:
            prev_penalty, prev_tau = self._penalty_state[p]
            dt = _days_between(prev_tau, tau)
            decayed = prev_penalty * math.exp(-self.cfg.decay_lambda * dt)
            new_penalty = decayed + impact
        else:
            new_penalty = impact

        self._penalty_state[p] = (new_penalty, tau)
        return self._compliance_score(new_penalty)

    def query_score(self, principal: str, tau: datetime) -> float:
        """
        Query the compliance score at an arbitrary time (Eq 27).
        Comp(p, tau) = 1 - tanh(Penalty(p, tau))
        """
        if principal not in self._penalty_state:
            return 1.0  # no violations → perfect compliance
        prev_penalty, prev_tau = self._penalty_state[principal]
        dt = _days_between(prev_tau, tau)
        decayed = prev_penalty * math.exp(-self.cfg.decay_lambda * dt)
        return self._compliance_score(decayed)

    @staticmethod
    def _compliance_score(penalty: float) -> float:
        """Eq 27: Comp(p, tau) = 1 - tanh(Penalty(p, tau))."""
        return 1.0 - math.tanh(penalty)

    # ── Batch helpers ───────────────────────────────────────────────────

    def score_all(self, violations: list[ViolationInstance]) -> dict[str, float]:
        """Process a full list of violations (in chronological order) and return
        the final score for each principal."""
        violations_sorted = sorted(violations, key=lambda v: v.timestamp)
        for v in violations_sorted:
            self.record_violation(v)
        # Query final scores at the latest timestamp
        if not violations_sorted:
            return {}
        t_final = violations_sorted[-1].timestamp
        principals = {v.principal for v in violations_sorted}
        return {p: self.query_score(p, t_final) for p in principals}

    def score_timeline(self, violations: list[ViolationInstance],
                       principal: str,
                       time_points: list[datetime]) -> list[float]:
        """Compute scores at specific time points for a given principal."""
        violations_sorted = sorted(violations, key=lambda v: v.timestamp)
        for v in violations_sorted:
            self.record_violation(v)
        return [self.query_score(principal, t) for t in time_points]

    def reset(self):
        """Clear all state for a fresh scoring run."""
        self._penalty_state.clear()
        self._windows.clear()
        self._attr_cache.clear()
