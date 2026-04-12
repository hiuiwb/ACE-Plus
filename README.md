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
    prompt.md           LLM prompt for automated policy translation
    sources/            Raw regulation texts (GDPR Art.15/17/18, HIPAA)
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
    demo/               End-to-end case study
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
# Generate knowledge base and event logs (~8% violation rate)
python3 experiments/demo/generate_data.py

# Run full pipeline and generate figures
python3 experiments/demo/plot.py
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

## Demo Results

Running the demo on a healthcare dataset (7,938 events, 860 principals, ~7% violation rate):

| Metric | Value |
|--------|-------|
| Throughput | 1,387 events/sec |
| Violations detected | 807 |
| Violating principals | 57 / 860 |
| Detection precision / recall | 1.0 / 1.0 |
| Mean compliance score | 0.988 |

**Score trajectories** — principals with similar violation counts receive different scores based on timing, resource diversity, and rule criticality:

![Score Timeline](experiments/demo/output/score_timeline.png)

**Per-rule violation breakdown** — reveals why scores differ despite similar totals:

![Violation Bars](experiments/demo/output/violation_bars.png)

**Key finding — same count, different scores:**

| Principal | Role | Violations | Score |
|-----------|------|-----------|-------|
| bclerk_1 | Billing Clerk | 10 (all Vperm) | 0.782 |
| bclerk_7 | Billing Clerk | 10 (all Vperm) | 0.288 |
| bclerk_8 | Billing Clerk | 8 (all Vperm) | 0.493 |
| doc_11 | Doctor | 7 (1 Vperm + 6 Vproh) | 0.821 |

`bclerk_1` and `bclerk_7` have identical violation counts, but their scores differ by 0.49 because `bclerk_7`'s violations are concentrated in a short burst while `bclerk_1`'s are spread over months. `bclerk_8` sits at the warning threshold (0.49) with 8 violations. `doc_11` has fewer violations (7) but scores 0.82 because 6 are high-criticality psychotherapy note disclosures. A count-based method would assign all four nearly identical scores.

## Policy Translation

ACE+ uses ODRL to express compliance policies. The `policy/prompt.md` file provides an LLM prompt for automated translation of natural-language regulations into ODRL JSON.

### Example: GDPR Art. 17 (Right to Erasure)

**Input regulation text:**
> The data subject shall have the right to obtain from the controller the erasure of personal data concerning him or her without undue delay and the controller shall have the obligation to erase personal data without undue delay.

**LLM prompt** (from `policy/prompt.md`):
```
You are an ODRL policy translator for the ACE compliance auditing system.
Your job is to translate natural-language policy rules into ODRL JSON entries.

Step 1: Classify the rule → Type C (Permission with Duties)
  - A data subject's erasure request is permitted
  - It CREATES OBLIGATIONS: the controller must acknowledge and delete within 1 month

Step 2: Produce the JSON using the Type C template...
Step 3: Assign criticality (acknowledge=0.10, delete=0.80)
```

**Output ODRL policy:**
```json
{
  "uid": "gdpr_art17_trigger_1:erasure_request",
  "ace:modality": "perm",
  "ace:constraintId": "duty_trigger",
  "assignee": "hospital:Role:DataSubject",
  "action": "requestErasure",
  "target": "hospital:PersonalData",
  "duty": [
    {
      "uid": "gdpr_art17_duty_1:acknowledge",
      "action": "acknowledge",
      "target": "hospital:PersonalData",
      "ace:deadlineFunction": "P1M",
      "ace:dutyCriticality": 0.10
    },
    {
      "uid": "gdpr_art17_duty_2:delete",
      "action": "delete",
      "target": "hospital:PersonalData",
      "ace:deadlineFunction": "P1M",
      "ace:dutyCriticality": 0.80
    }
  ],
  "ace:criticality": 0.0
}
```

The trigger permission has `criticality: 0.0` (the request itself is legitimate); only missed duties generate violations. The `acknowledge` duty has low criticality (0.10, procedural) while `delete` has high criticality (0.80, failure to erase constitutes ongoing data retention).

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

Criticality values range from 0.10 (procedural) to 1.00 (critical), assigned by regulatory severity tier:

| Tier | Criticality | Example |
|------|------------|---------|
| Procedural | 0.10 | Acknowledge erasure request |
| Informational | 0.30 | Provide subject access / copy |
| Moderate | 0.50 | Minimum necessary standard |
| Significant | 0.65 | PHI access authorization |
| High | 0.80 | Failure to delete / unauthorized disclosure |
| Severe | 0.90 | Psychotherapy notes / marketing |
| Critical | 1.00 | Sale of PHI |
