# Milestone 6 Implementation Plan: Supervised False-Positive Classifier & Posture Drift Analytics

> **Status**: Active Implementation  
> **Milestone**: 6 (Phase 8 of the AI Advisory Layer Roadmap)  
> **Target Package**: `ai_advisory/analytics/`, `api/server.py`, `cli.py`, `static/`  
> **Guiding Principle**: *Empirical analyst feedback improves future triage efficiency without surrendering verdict control. The supervised classifier surfaces calibrated false-positive signals and feature rationale for human review, while deterministic snapshot deltas quantify release-over-release risk reduction and MTTR.*

---

## 1. Objectives & Scope

1. **Supervised False-Positive Classifier (`SupervisedFPClassifier`)**:
   - Learns continuously from Milestone 5 `SignoffRecord` outcomes (`APPROVED` / `DISPATCHED` as confirmed actionable findings `y=0`; `REJECTED` with `FALSE_POSITIVE`, `DUPLICATE_REPORT`, `COMPENSATING_CONTROL_ACTIVE`, or `OUT_OF_SCOPE` as suppressible noise `y=1`).
   - Uses pure-Python L2-regularized Logistic Regression over deterministic normalized risk, threat-intel, environment, evidence, and categorical scanner/category features — avoiding external C-extension fragility while maintaining full weight inspection and atomic JSON persistence (`logs/fp_model.json`).
   - Provides a transparent cold-start security-prior fallback (`used_cold_start_prior=True`) when insufficient labeled human feedback exists yet.

2. **Posture Drift & MTTR Analytics (`PostureDriftTracker`)**:
   - Captures immutable timestamped `DriftSnapshot` records (`logs/posture_snapshots.json`) summarizing total findings, severity breakdown, `Priority` (`P0`–`P3`) counts, composite risk statistics, KEV counts, and cluster deduplication metrics.
   - Computes set-based deltas across scan cycles (`newly_introduced_ids`, `resolved_ids`, `recurring_ids`, `mean_risk_delta`, `drift_direction`).
   - Computes Mean-Time-to-Remediate (MTTR) overall and segmented by `Priority` from finding discovery and Milestone 5 approval/dispatch timestamps, alongside noise-suppression savings.

---

## 2. Architecture & Data Contracts

```text
SignoffRecords + EnrichedFindings
        │
        ├──► SupervisedFPClassifier ──► FalsePositivePrediction (prob, label, top_reasons)
        │         (L2 Logistic Regression / Cold-Start Priors)
        │
        └──► PostureDriftTracker    ──► PostureDriftReport (deltas, MTTR by Priority, hours saved)
                  (Timestamped Snapshots + Signoff Latency)
```

### Advisory Safety Boundary
- `FalsePositivePrediction` **never** deletes, hides, or auto-rejects findings from the active queue. High-confidence predictions (`>= 0.75`) emit `SUGGEST_SUPPRESSION_REVIEW` so an analyst confirms suppression via Milestone 5 `SignoffRecord` transitions.

---

## 3. REST API & CLI Interfaces

### REST API (`api/server.py`, authenticated via `API_AUTH_TOKEN`)
| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/analytics/fp-classifier/status` | Retrieve model version, cold-start flag, evaluation metrics, and top weights |
| `POST` | `/api/analytics/fp-classifier/train` | Train classifier from Milestone 5 sign-off history (and optional labeled examples) |
| `POST` | `/api/analytics/fp-classifier/predict` | Score active findings for false-positive likelihood & feature drivers |
| `POST` | `/api/analytics/posture-drift/snapshot` | Capture timestamped finding inventory snapshot |
| `GET` | `/api/analytics/posture-drift/snapshots` | List stored release snapshots chronologically |
| `GET` | `/api/analytics/posture-drift` | Compute drift report (deltas, MTTR by Priority, noise suppression & hours saved) |

### CLI (`cli.py`)
- `python cli.py fp-predict [--train]`
- `python cli.py posture-drift [--snapshot] [--label <name>] [--baseline <id>] [--current <id>]`
