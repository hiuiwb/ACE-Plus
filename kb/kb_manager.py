"""
KnowledgeBaseManager — Equations 1-6.
Represents the Timestamped Knowledge Base K, provides induced world state G_tau,
and supports incremental delta updates (Equations 3-6) for efficient auditing.
"""
from __future__ import annotations

import bisect
from datetime import datetime

import pandas as pd


class KnowledgeBaseManager:
    def __init__(self, source):
        """Load from a CSV path or an existing DataFrame."""
        if isinstance(source, pd.DataFrame):
            self.kb_df = source.copy()
        else:
            self.kb_df = pd.read_csv(source, dtype={"arg3": str})
        self.kb_df["start_date"] = pd.to_datetime(self.kb_df["start_date"])
        self.kb_df["end_date"] = pd.to_datetime(self.kb_df["end_date"])

        # Build sorted indexes for incremental delta computation
        self._build_indexes()

        # Track last queried timestamp for incremental updates
        self._last_tau: datetime | None = None

    def _build_indexes(self):
        """
        Pre-sort facts by start_date and end_date for efficient
        binary-search-based delta computation (Equations 3-4).
        """
        records = self.kb_df.to_dict("records")
        # Index sorted by start_date (for Δ+ lookups)
        self._by_start = sorted(records, key=lambda r: r["start_date"])
        self._start_keys = [r["start_date"] for r in self._by_start]
        # Index sorted by end_date (for Δ- lookups)
        self._by_end = sorted(records, key=lambda r: r["end_date"])
        self._end_keys = [r["end_date"] for r in self._by_end]

    # ── Equation 2: Full world-state projection ────────────────────────

    def get_active_facts(self, timestamp) -> pd.DataFrame:
        """
        Equation 2: G_tau = { phi | (phi, [tau_s, tau_e]) in K and tau_s <= tau <= tau_e }
        """
        tau = pd.to_datetime(timestamp)
        return self.kb_df[
            (self.kb_df["start_date"] <= tau) & (self.kb_df["end_date"] >= tau)
        ]

    # ── Equations 3-4: Incremental delta computation ───────────────────

    def get_delta(self, tau_prev: datetime, tau_next: datetime):
        """
        Compute the incremental delta sets between two timestamps.

        Equation 3 (Δ+): facts whose start_date is in (tau_prev, tau_next]
        Equation 4 (Δ-): facts whose end_date is in [tau_prev, tau_next)

        Returns:
            (delta_add, delta_remove) — lists of fact dicts
        """
        tp = pd.to_datetime(tau_prev)
        tn = pd.to_datetime(tau_next)

        # Δ+: tau_prev < start_date <= tau_next
        lo = bisect.bisect_right(self._start_keys, tp)
        hi = bisect.bisect_right(self._start_keys, tn)
        delta_add = self._by_start[lo:hi]

        # Δ-: tau_prev <= end_date < tau_next
        lo = bisect.bisect_left(self._end_keys, tp)
        hi = bisect.bisect_left(self._end_keys, tn)
        delta_remove = self._by_end[lo:hi]

        return delta_add, delta_remove

    def advance_to(self, tau_next: datetime):
        """
        Advance the internal clock and return delta sets.
        On first call, returns the full initial state as Δ+.

        Returns:
            (delta_add, delta_remove, is_initial)
        """
        tn = pd.to_datetime(tau_next)
        if self._last_tau is None:
            # First call — build initial G_tau from scratch
            active = self.get_active_facts(tn)
            self._last_tau = tn
            return active.to_dict("records"), [], True

        delta_add, delta_remove = self.get_delta(self._last_tau, tn)
        self._last_tau = tn
        return delta_add, delta_remove, False

    def reset(self):
        """Reset the incremental state for a new audit pass."""
        self._last_tau = None

    # ── Utility ────────────────────────────────────────────────────────

    def get_resource_attributes(self, resource_id: str) -> set:
        """Return the set of attribute names associated with a resource (for Breadth M_B)."""
        rows = self.kb_df[
            (self.kb_df["fact_name"] == "has_attribute") & (self.kb_df["arg1"] == resource_id)
        ]
        return set(rows["arg2"].dropna())
