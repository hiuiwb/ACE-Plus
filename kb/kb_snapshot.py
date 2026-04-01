"""
SnapshotGenerator — Equations 2, 5-6.
Maintains a live Oxigraph RDF Store as the world state G_tau.
Supports both full rebuild and incremental delta updates.
"""
from __future__ import annotations

import pandas as pd
from pyoxigraph import Store, Quad, NamedNode, Literal, DefaultGraph

HOSPITAL_NS = "http://example.com/ns/hospital#"
_DEFAULT_GRAPH = DefaultGraph()


def _hospital(local: str) -> NamedNode:
    """Create a NamedNode in the hospital namespace."""
    return NamedNode(f"{HOSPITAL_NS}{local}")


def _fact_to_quad(row) -> Quad:
    """Convert a KB fact (dict or Series) to an RDF Quad."""
    arg1 = str(row["arg1"]) if pd.notna(row.get("arg1")) else ""
    fact = str(row["fact_name"]) if pd.notna(row.get("fact_name")) else ""
    arg2 = row.get("arg2")

    subject = _hospital(arg1)
    predicate = _hospital(fact)
    if pd.notna(arg2):
        obj = _hospital(str(arg2))
    else:
        obj = Literal("true", datatype=NamedNode("http://www.w3.org/2001/XMLSchema#boolean"))

    return Quad(subject, predicate, obj, _DEFAULT_GRAPH)


class SnapshotGenerator:
    """
    Manages the live world-state graph G_tau using Oxigraph.
    Supports incremental updates via apply_delta().

    Uses reference counting so that overlapping KB fact-intervals
    producing the same RDF triple are handled correctly: a triple
    is only removed from the store when ALL contributing intervals
    have expired.
    """

    def __init__(self):
        self.store = Store()
        self._refcount: dict[tuple, int] = {}  # (s, p, o) -> active interval count

    @staticmethod
    def _quad_key(quad: Quad) -> tuple:
        return (str(quad.subject), str(quad.predicate), str(quad.object))

    def build_g_tau(self, active_facts_df: pd.DataFrame) -> Store:
        """
        Equation 2: Build G_tau from scratch.
        Clears the store and inserts all active facts.
        """
        # Clear existing state
        for quad in self.store.quads_for_pattern(None, None, None, _DEFAULT_GRAPH):
            self.store.remove(quad)
        self._refcount.clear()

        # Insert all active facts (with reference counting)
        for row in active_facts_df.to_dict("records"):
            quad = _fact_to_quad(row)
            key = self._quad_key(quad)
            self._refcount[key] = self._refcount.get(key, 0) + 1
            if self._refcount[key] == 1:
                self.store.add(quad)

        return self.store

    def apply_delta(self, delta_add: list[dict], delta_remove: list[dict]) -> Store:
        """
        Equations 5-6: Incremental world-state update.
        G_{tau_{k+1}} = (G_{tau_k} \\ Δ-) ∪ Δ+

        Reference-counted: a triple is only removed from the store
        when its last contributing fact-interval expires.
        """
        # Remove expired facts (Δ-)
        for row in delta_remove:
            quad = _fact_to_quad(row)
            key = self._quad_key(quad)
            count = self._refcount.get(key, 1) - 1
            if count <= 0:
                self.store.remove(quad)
                self._refcount.pop(key, None)
            else:
                self._refcount[key] = count

        # Add newly active facts (Δ+)
        for row in delta_add:
            quad = _fact_to_quad(row)
            key = self._quad_key(quad)
            self._refcount[key] = self._refcount.get(key, 0) + 1
            if self._refcount[key] == 1:
                self.store.add(quad)

        return self.store

    def query(self, sparql: str):
        """Execute a SPARQL query against the current world state."""
        return self.store.query(sparql)

    @property
    def size(self) -> int:
        """Number of triples in the current world state."""
        return len(self.store)
