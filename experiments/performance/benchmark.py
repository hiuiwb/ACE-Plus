#!/usr/bin/env python3
"""
System Performance Benchmark.

Measures end-to-end auditing throughput at varying log sizes with
component-level timing breakdown:
  - KB delta computation + Oxigraph update
  - Violation detection (SPARQL constraint evaluation)
  - Compliance scoring

Outputs:
  output/throughput.csv          — per-scale throughput results
  output/component_breakdown.csv — time breakdown by component per scale
"""
from __future__ import annotations

import gc
import json
import os
import sys
import threading
import time

import pandas as pd
import psutil

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)

from models.event import SystemEvent
from kb.kb_manager import KnowledgeBaseManager
from kb.kb_snapshot import SnapshotGenerator
from auditing.resolver import ConflictResolver
from auditing.state_manager import NormativeStateManager
from policy.parser import load_policy
from scoring.scorer import ComplianceScorer, ScoringConfig


# ── Fast event loader ────────────────────────────────────────────────────

def load_events_fast(csv_path: str) -> list[SystemEvent]:
    """Vectorized CSV → SystemEvent list (avoids iterrows)."""
    df = pd.read_csv(csv_path)
    # Pre-parse attrs column in bulk
    attrs_list = [
        json.loads(a) if pd.notna(a) else {}
        for a in df["attrs"].values
    ]
    labels = df["label"].fillna("").values
    log_ids = df["log_id"].values
    actors = df["actor"].values
    actions = df["action"].values
    targets = df["target"].values
    timestamps = df["timestamp"].values

    return [
        SystemEvent(
            log_id=str(log_ids[i]),
            actor=str(actors[i]),
            action=str(actions[i]),
            target=str(targets[i]),
            timestamp=str(timestamps[i]),
            attrs=attrs_list[i],
            label=str(labels[i]),
        )
        for i in range(len(df))
    ]


def sample_events(staff: list[SystemEvent], requests: list[SystemEvent],
                  n: int) -> list[SystemEvent]:
    """
    Build a log of size n by mixing staff and request events.
    Keeps the natural staff:request ratio (~70:30).
    """
    n_staff = min(int(n * 0.70), len(staff))
    n_req = min(n - n_staff, len(requests))
    n_staff = min(n - n_req, len(staff))
    combined = staff[:n_staff] + requests[:n_req]
    combined.sort(key=lambda e: e.timestamp)
    return combined


# ── Instrumented audit loop ──────────────────────────────────────────────

INSTANT_ACTIONS = frozenset(("read", "read_phi", "use",
                             "sell", "disclose", "useForMarketing"))


def instrumented_audit(events: list[SystemEvent],
                       kb_df: pd.DataFrame,
                       policy, scorer: ComplianceScorer):
    """
    Run the full pipeline with per-component timing.
    Accepts kb_df (DataFrame) to avoid re-reading CSV each run.
    Returns (violations, timing_dict).
    """
    events_sorted = sorted(events, key=lambda e: e.timestamp)
    snapshot = SnapshotGenerator()
    state_mgr = NormativeStateManager()
    kb = KnowledgeBaseManager(kb_df)  # from DataFrame, no CSV I/O
    scorer.kb = kb  # point scorer at this run's KB

    t_kb_init = 0.0
    t_kb_incr = 0.0
    t_detect = 0.0
    t_score = 0.0
    all_violations = []
    terminal_viols = []

    t_loop_start = time.perf_counter()
    for event in events_sorted:
        # ── KB update ────────────────────────────────────────────────
        t0 = time.perf_counter()
        delta_add, delta_remove, is_initial = kb.advance_to(event.timestamp)
        if is_initial:
            snapshot.build_g_tau(pd.DataFrame(delta_add))
            t_kb_init += time.perf_counter() - t0
        else:
            snapshot.apply_delta(delta_add, delta_remove)
            t_kb_incr += time.perf_counter() - t0

        store = snapshot.store

        # ── Violation detection ──────────────────────────────────────
        t0 = time.perf_counter()

        triggered = []
        for s in policy:
            if s.constraint_id == "duty_trigger" and s.duties:
                if s.structural_match(event):
                    triggered.append(s)
        duty_violations = state_mgr.process_event(event, triggered)
        all_violations.extend(duty_violations)

        inst_violations = []
        if event.action in INSTANT_ACTIONS:
            inst_violations = ConflictResolver.resolve(event, policy, store)
            all_violations.extend(inst_violations)
        t_detect += time.perf_counter() - t0

        # ── Scoring ──────────────────────────────────────────────────
        t0 = time.perf_counter()
        for v in duty_violations:
            scorer.record_violation(v)
        for v in inst_violations:
            scorer.record_violation(v)
        t_score += time.perf_counter() - t0

    # Terminal sweep
    t0 = time.perf_counter()
    if events_sorted:
        terminal_viols = state_mgr.terminal_sweep(events_sorted[-1].timestamp)
        all_violations.extend(terminal_viols)
    t_detect += time.perf_counter() - t0

    t0 = time.perf_counter()
    for v in terminal_viols:
        scorer.record_violation(v)
    t_score += time.perf_counter() - t0

    t_runtime = time.perf_counter() - t_loop_start - t_kb_init

    return all_violations, {
        "kb_init": t_kb_init, "runtime": t_runtime,
        "kb_incr": t_kb_incr, "detection": t_detect, "scoring": t_score,
    }


# ── Main benchmark ───────────────────────────────────────────────────────

class PeakRSSTracker:
    """Sample process RSS in a background thread to find the peak."""

    def __init__(self, interval: float = 0.05):
        self._process = psutil.Process()
        self._interval = interval
        self._peak = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def __enter__(self):
        self._baseline = self._process.memory_info().rss
        self._peak = self._baseline
        self._stop.clear()
        self._thread = threading.Thread(target=self._poll, daemon=True)
        self._thread.start()
        return self

    def _poll(self):
        while not self._stop.is_set():
            rss = self._process.memory_info().rss
            if rss > self._peak:
                self._peak = rss
            self._stop.wait(self._interval)

    def __exit__(self, *_):
        self._stop.set()
        self._thread.join()
        rss = self._process.memory_info().rss
        if rss > self._peak:
            self._peak = rss

    @property
    def peak_mb(self) -> float:
        """Peak RSS increase above baseline, in MB."""
        return (self._peak - self._baseline) / (1024 * 1024)


SCALES = [1_000, 2_500, 5_000, 7_500, 10_000, 25_000, 50_000, 100_000]
N_WARMUP = 1
N_RUNS = 3


def main():
    data_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
    os.makedirs(out_dir, exist_ok=True)

    kb_path = os.path.join(data_dir, "knowledge_base.csv")
    policy_path = os.path.join(PROJECT_ROOT, "policy", "policy.json")
    staff_path = os.path.join(data_dir, "staff_events.csv")
    req_path = os.path.join(data_dir, "request_events.csv")

    # ── Load everything once ─────────────────────────────────────────
    print("Loading data...", flush=True)
    t_load = time.perf_counter()
    kb_df = pd.read_csv(kb_path, dtype={"arg3": str})
    staff_events = load_events_fast(staff_path)
    req_events = load_events_fast(req_path)
    policy = load_policy(policy_path)
    t_load = time.perf_counter() - t_load
    print(f"  Loaded in {t_load:.1f}s  "
          f"(staff={len(staff_events):,}, requests={len(req_events):,}, "
          f"KB={len(kb_df):,} facts)", flush=True)

    throughput_rows = []
    breakdown_rows = []

    for n in SCALES:
        if n > len(staff_events) + len(req_events):
            print(f"\nSkipping n={n:,} (pool too small)", flush=True)
            continue

        events = sample_events(staff_events, req_events, n)
        actual_n = len(events)
        print(f"\n{'='*60}", flush=True)
        print(f"Scale: {actual_n:,} events", flush=True)
        print(f"{'='*60}", flush=True)

        run_times = []
        run_breakdowns = []
        run_peak_mbs = []

        for run_idx in range(N_WARMUP + N_RUNS):
            scorer = ComplianceScorer(ScoringConfig())
            gc.collect()

            with PeakRSSTracker() as tracker:
                t_wall_start = time.perf_counter()
                violations, timings = instrumented_audit(
                    events, kb_df, policy, scorer)
                t_wall = time.perf_counter() - t_wall_start
            peak_mb = tracker.peak_mb

            if run_idx < N_WARMUP:
                label = "warmup"
            else:
                label = f"run {run_idx - N_WARMUP + 1}"
                run_times.append(t_wall)
                run_breakdowns.append(timings)
                run_peak_mbs.append(peak_mb)

            print(f"  {label}: {t_wall:.3f}s  "
                  f"({actual_n/t_wall:,.0f} ev/s)  "
                  f"violations={len(violations)}  "
                  f"peak={peak_mb:.1f}MB", flush=True)

        avg_wall = sum(run_times) / len(run_times)
        avg_kb_init = sum(b["kb_init"] for b in run_breakdowns) / len(run_breakdowns)
        avg_runtime = sum(b["runtime"] for b in run_breakdowns) / len(run_breakdowns)
        avg_kb_incr = sum(b["kb_incr"] for b in run_breakdowns) / len(run_breakdowns)
        avg_det = sum(b["detection"] for b in run_breakdowns) / len(run_breakdowns)
        avg_sco = sum(b["scoring"] for b in run_breakdowns) / len(run_breakdowns)
        avg_peak_mb = sum(run_peak_mbs) / len(run_peak_mbs)

        throughput_rows.append({
            "events": actual_n,
            "kb_init_sec": round(avg_kb_init, 3),
            "runtime_sec": round(avg_runtime, 3),
            "wall_sec": round(avg_wall, 3),
            "events_per_sec": round(actual_n / avg_runtime, 1),
            "ms_per_event": round(1000 * avg_runtime / actual_n, 3),
            "peak_mb": round(avg_peak_mb, 1),
            "violations": len(violations),
        })

        breakdown_rows.append({
            "events": actual_n,
            "kb_init_sec": round(avg_kb_init, 3),
            "kb_incr_sec": round(avg_kb_incr, 3),
            "detection_sec": round(avg_det, 3),
            "scoring_sec": round(avg_sco, 3),
            "kb_incr_pct": round(100 * avg_kb_incr / avg_runtime, 1),
            "detection_pct": round(100 * avg_det / avg_runtime, 1),
            "scoring_pct": round(100 * avg_sco / avg_runtime, 1),
        })

    # ── Save results ─────────────────────────────────────────────────
    tp_df = pd.DataFrame(throughput_rows)
    tp_path = os.path.join(out_dir, "throughput.csv")
    tp_df.to_csv(tp_path, index=False)
    print(f"\nSaved: {tp_path}", flush=True)

    bd_df = pd.DataFrame(breakdown_rows)
    bd_path = os.path.join(out_dir, "component_breakdown.csv")
    bd_df.to_csv(bd_path, index=False)
    print(f"Saved: {bd_path}", flush=True)

    # ── Print summary tables ─────────────────────────────────────────
    print("\n" + "=" * 70)
    print("THROUGHPUT RESULTS")
    print("=" * 70)
    print(tp_df.to_string(index=False))

    print("\n" + "=" * 70)
    print("COMPONENT BREAKDOWN")
    print("=" * 70)
    print(bd_df.to_string(index=False))



if __name__ == "__main__":
    main()
