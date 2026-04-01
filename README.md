# ACE+ : Automated Compliance Engine

ACE+ is a real-time compliance auditing and scoring system for data-sharing environments. It combines ODRL-based policy enforcement with a multi-dimensional compliance scoring model that captures the volume, duration, and breadth of violations through time-decaying penalties.

## Architecture

```
Layer 1: Data Sharing       SystemEvent log (append-only)
            |
Layer 2: Automated Auditing  KB + ODRL Policy + SPARQL constraint evaluation
            |                 -> ViolationInstances (Vperm, Vproh, Vduty)
            |
Layer 3: Quantification      Sliding-window metrics -> Normalized severity
                              -> Weighted geometric mean -> Time-decaying penalty
                              -> Compliance Score in (0, 1]
```

## Project Structure

```
ACE-Plus/
  models/             Data models
    event.py            SystemEvent
    policy.py           NormativeStatement, DutyTemplate
    duty.py             DutyInstance (lifecycle tracking)
    violation.py        ViolationInstance (Vperm/Vproh/Vduty)
  kb/                 Knowledge base management
    kb_generator.py     Generate synthetic KB (doctors, patients, consents)
    kb_manager.py       Incremental delta computation (Eq. 1-6)
    kb_snapshot.py      Oxigraph RDF store maintenance
  policy/             Compliance policy
    policy.json         ODRL policy (21 statements, HIPAA + GDPR)
    parser.py           JSON-LD -> NormativeStatement objects
  auditing/           Automated auditing pipeline
    auditor.py          Main orchestrator (Definition 5 transition)
    detector.py         SPARQL constraint evaluation
    resolver.py         Prohibition-over-permission conflict resolution
    state_manager.py    Indexed duty lifecycle management
  scoring/            Compliance quantification
    scorer.py           ComplianceScorer (Eq. 18-27)
  log/                Synthetic data generation
    staff_generator.py  Staff activity events (configurable violation rates)
    request_generator.py GDPR request-response sequences
  experiments/        Evaluation
    performance/        System throughput benchmarks (1K-100K events)
    comparison/         Scoring model comparison (3 violation patterns)
    ablation/           Dimension ablation study
    adversarial/        Adversarial pattern detection
    calibration/        Parameter sensitivity analysis
  latex/              Paper source
```

## Quick Start

### Prerequisites

```bash
pip install pandas pyoxigraph sortedcontainers seaborn psutil
```

### Generate Data and Run Pipeline

```bash
# Generate knowledge base and event logs
python3 kb/kb_generator.py
python3 log/staff_generator.py
python3 log/request_generator.py

# Run full pipeline demo
python3 experiments/demo/run_pipeline.py
```

### Run Experiments

Each experiment folder is self-contained with `generate_data.py`, experiment script, and `plot.py`:

```bash
# System performance benchmark
python3 experiments/performance/generate_data.py
python3 experiments/performance/benchmark.py
python3 experiments/performance/plot.py

# Scoring model comparison
python3 experiments/comparison/generate_data.py
python3 experiments/comparison/baselines.py
python3 experiments/comparison/plot.py

# Ablation study
python3 experiments/ablation/ablation.py
python3 experiments/ablation/plot.py

# Adversarial pattern detection
python3 experiments/adversarial/adversarial.py
python3 experiments/adversarial/plot.py

# Parameter sensitivity
python3 experiments/calibration/calibration.py
python3 experiments/calibration/plot.py
```

## Scoring Parameters

| Symbol | Parameter | Default | Description |
|--------|-----------|---------|-------------|
| W | Window | 90 days | Sliding observation window |
| lambda | Decay rate | 0.01 | Exponential penalty decay (half-life ~69 days) |
| alpha_V | Volume scale | 15 | Normalization scale for unique resources |
| alpha_T | Duration scale | 45 days | Normalization scale for violation time span |
| alpha_B | Breadth scale | 10 | Normalization scale for data attributes |
| w_V | Volume weight | 0.4 | Weight in geometric mean |
| w_T | Duration weight | 0.3 | Weight in geometric mean |
| w_B | Breadth weight | 0.3 | Weight in geometric mean |

## Compliance Policy

The policy encodes 21 ODRL normative statements covering:
- **HIPAA**: PHI access authorization, minimum necessary standard, psychotherapy notes, marketing/sale restrictions
- **GDPR**: Art. 15 (subject access), Art. 17 (erasure), Art. 18 (restriction of processing)

Criticality values range from 0.10 (procedural) to 1.00 (critical), assigned by regulatory severity tier.
