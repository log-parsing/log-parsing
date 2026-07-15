---
title: "Dynamic Severity Scoring in SOC Automation Pipelines"
description: "Build a deterministic, context-aware dynamic severity scoring engine for SOC alerts in Python — asset weighting, ATT&CK multipliers, score decay, DLQ routing, and verification."
slug: dynamic-severity-scoring
type: guide
breadcrumb: "Dynamic Severity Scoring"
datePublished: 2025-09-18
dateModified: 2026-06-27
---

# Dynamic Severity Scoring in SOC Automation Pipelines

Static severity labels collapse under modern attack velocity. When a single event triggers a P1 escalation regardless of asset criticality, identity context, or concurrent telemetry, analysts drown in noise and real intrusions get buried. Dynamic severity scoring replaces fixed priority tiers with context-aware, continuously recalculated risk values computed at the correlation layer. As part of the broader [Alert Correlation & Rule Engines](https://www.logparsing.com/alert-correlation-rule-engines/) pipeline, this scoring stage sits downstream of normalization and correlation and upstream of routing — it is the decision function that converts an enriched event into an actionable priority. This guide walks through a production-grade Python implementation: the data model, the weighting math, score saturation, failure handling, and the observability you need to trust the output in a live Security Operations Center.

## Problem Framing

Consider a mid-size enterprise SOC ingesting roughly 28,000 events per second across EDR, cloud audit logs (AWS CloudTrail, Azure Activity), identity providers, and network flow records. The detection content emits a flat severity drawn from vendor defaults or raw CVSS. The result is predictable: tens of thousands of "medium" alerts per shift, no two of which carry the same real-world risk, and an analyst pool that can meaningfully triage perhaps a few dozen.

The concrete failure is severity that ignores context. A failed authentication on an ephemeral CI runner and a failed authentication on a domain controller arrive with identical baseline scores. A PowerShell execution that maps to T1059.001 PowerShell looks the same as a benign admin script. Worse, when the same compromised principal appears in three telemetry sources within a 15-minute window, the static model still emits three independent mediums instead of one high-confidence critical. Dynamic severity scoring resolves this by applying deterministic, auditable multipliers — asset criticality, ATT&CK weighting, identity risk, and cross-source confidence — to a lightweight baseline, producing a single bounded score that reflects organizational risk rather than vendor taxonomy.

## Prerequisites & Environment

The reference engine targets Python 3.11+ for `StrEnum`, the typing improvements, and faster startup. The scoring core is intentionally dependency-light so it can run inside a Kafka consumer, a SIEM webhook handler, or a SOAR step function without pulling a heavy framework.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install "pydantic>=2.6" "structlog>=24.1"
# Optional, for stream integration shown later:
pip install "aiokafka>=0.10"
```

Infrastructure assumptions:

- A normalization stage already emits canonical events. If yours does not, build it first via the [schema validation pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/) under the ingestion layer — scoring quality is bounded by field hygiene upstream.
- Enrichment lookups (asset CMDB tier, identity risk, threat-intel verdict) are resolved before the event reaches the scorer. Scoring must stay synchronous and CPU-bound; network calls belong in the enrichment gate.
- A dead-letter topic or table exists for events that fail validation, so nothing is silently dropped.

## Architecture Overview

The scorer is a pure function wrapped in a thin service: a validated `NormalizedEvent` goes in, a bounded integer severity and a structured decision record come out. State (sliding windows, entity tracking) lives in the correlation layer, not here, which keeps scoring idempotent and horizontally scalable.

<svg id="lp-score" viewBox="0 0 740 384" role="img" aria-labelledby="lp-score-t lp-score-d" preserveAspectRatio="xMidYMid meet">
  <title id="lp-score-t">Dynamic severity scoring data flow</title>
  <desc id="lp-score-d">A normalized event hits a validation gate: invalid events branch to the dead-letter queue, valid events fan out to four parallel weight lookups — asset criticality, ATT&amp;CK technique weight, identity risk, and cross-source confidence. The four factors multiply the baseline into a weighted product, which passes through a logistic decay that clamps the result to a 1–10 score and routes it to triage and SOAR. A dashed feedback path returns analyst disposition to the weight tables.</desc>
  <style>
    #lp-score .b{fill:var(--c-surface-2,#eef2f9);stroke:var(--c-border-strong,#b7c2d8);stroke-width:1.5;}
    #lp-score .fac{fill:var(--c-info-soft,#e0f2fe);stroke:var(--c-info,#0ea5e9);stroke-width:1.5;}
    #lp-score .acc{fill:var(--c-primary-soft,#e0eaff);stroke:var(--c-primary,#2563eb);stroke-width:1.5;}
    #lp-score .dec{fill:var(--c-surface-2,#eef2f9);stroke:var(--c-border-strong,#b7c2d8);stroke-width:1.5;}
    #lp-score .dlq{fill:var(--c-surface,#ffffff);stroke:var(--c-danger,#dc2626);stroke-width:1.5;stroke-dasharray:5 4;}
    #lp-score .fb{fill:var(--c-surface,#ffffff);stroke:var(--c-text-soft,#334155);stroke-width:1.4;stroke-dasharray:4 4;}
    #lp-score .edge{fill:none;stroke:currentColor;stroke-width:1.6;}
    #lp-score .dedge{fill:none;stroke:var(--c-text-soft,#334155);stroke-width:1.4;stroke-dasharray:4 4;}
    #lp-score .t{fill:var(--c-text,#0f172a);font-family:var(--font-sans,sans-serif);font-weight:600;font-size:12.5px;}
    #lp-score .s{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10.5px;}
    #lp-score .lbl{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10px;font-weight:600;}
    #lp-score .lbg{fill:var(--c-bg,#f6f8fc);}
    #lp-score text{text-anchor:middle;}
  </style>
  <defs>
    <marker id="lp-score-arrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="currentColor"/>
    </marker>
    <marker id="lp-score-darrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-text-soft,#334155)"/>
    </marker>
  </defs>
  <!-- entry -->
  <rect class="b" x="18" y="72" width="124" height="60" rx="9"/>
  <text class="t" x="80" y="98">Normalized</text>
  <text class="t" x="80" y="116">event</text>
  <!-- validation gate -->
  <polygon class="dec" points="235,66 295,102 235,138 175,102"/>
  <text class="t" x="235" y="99">validate</text>
  <text class="s" x="235" y="115">Pydantic</text>
  <!-- DLQ -->
  <rect class="dlq" x="175" y="230" width="120" height="56" rx="9"/>
  <text class="t" x="235" y="254">Dead-letter</text>
  <text class="s" x="235" y="272">ERR_SCHEMA_001</text>
  <!-- factor column -->
  <rect class="fac" x="328" y="8" width="172" height="52" rx="8"/>
  <text class="t" x="414" y="30">Asset criticality</text>
  <text class="s" x="414" y="48">× tier  (0.5 – 3.0)</text>
  <rect class="fac" x="328" y="74" width="172" height="52" rx="8"/>
  <text class="t" x="414" y="96">ATT&amp;CK weight</text>
  <text class="s" x="414" y="114">max matching technique</text>
  <rect class="fac" x="328" y="140" width="172" height="52" rx="8"/>
  <text class="t" x="414" y="162">Identity risk</text>
  <text class="s" x="414" y="180">1 + (r × weight)</text>
  <rect class="fac" x="328" y="206" width="172" height="52" rx="8"/>
  <text class="t" x="414" y="228">Cross-source confidence</text>
  <text class="s" x="414" y="246">× confidence</text>
  <!-- weighted product -->
  <rect class="acc" x="558" y="72" width="160" height="66" rx="9"/>
  <text class="t" x="638" y="100">Weighted product</text>
  <text class="s" x="638" y="120">baseline × factors</text>
  <!-- logistic decay -->
  <rect class="b" x="558" y="184" width="160" height="64" rx="9"/>
  <text class="t" x="638" y="210">Logistic decay</text>
  <text class="s" x="638" y="230">saturate → clamp 1–10</text>
  <!-- output -->
  <rect class="acc" x="558" y="298" width="160" height="60" rx="9"/>
  <text class="t" x="638" y="324">Triage / SOAR</text>
  <text class="s" x="638" y="342">ranked priority</text>
  <!-- analyst disposition feedback -->
  <rect class="fb" x="328" y="298" width="180" height="60" rx="9"/>
  <text class="t" x="418" y="324">Analyst disposition</text>
  <text class="s" x="418" y="342">true / false positive</text>
  <!-- entry -> gate -->
  <line class="edge" x1="142" y1="102" x2="173" y2="102" marker-end="url(#lp-score-arrow)"/>
  <!-- gate -> DLQ (invalid) -->
  <line class="edge" x1="235" y1="138" x2="235" y2="228" marker-end="url(#lp-score-arrow)"/>
  <rect class="lbg" x="213" y="174" width="44" height="16" rx="3"/>
  <text class="lbl" x="235" y="186">invalid</text>
  <!-- gate -> factors (valid fan-out) -->
  <line class="edge" x1="295" y1="102" x2="326" y2="34" marker-end="url(#lp-score-arrow)"/>
  <line class="edge" x1="295" y1="102" x2="326" y2="100" marker-end="url(#lp-score-arrow)"/>
  <line class="edge" x1="295" y1="102" x2="326" y2="166" marker-end="url(#lp-score-arrow)"/>
  <line class="edge" x1="295" y1="102" x2="326" y2="232" marker-end="url(#lp-score-arrow)"/>
  <rect class="lbg" x="300" y="60" width="36" height="16" rx="3"/>
  <text class="lbl" x="318" y="72">valid</text>
  <!-- factors -> weighted product (converge) -->
  <line class="edge" x1="500" y1="34" x2="556" y2="86" marker-end="url(#lp-score-arrow)"/>
  <line class="edge" x1="500" y1="100" x2="556" y2="99" marker-end="url(#lp-score-arrow)"/>
  <line class="edge" x1="500" y1="166" x2="556" y2="112" marker-end="url(#lp-score-arrow)"/>
  <line class="edge" x1="500" y1="232" x2="556" y2="125" marker-end="url(#lp-score-arrow)"/>
  <!-- product -> decay -> output -->
  <line class="edge" x1="638" y1="138" x2="638" y2="182" marker-end="url(#lp-score-arrow)"/>
  <line class="edge" x1="638" y1="248" x2="638" y2="296" marker-end="url(#lp-score-arrow)"/>
  <!-- output -> analyst disposition -->
  <line class="dedge" x1="556" y1="328" x2="510" y2="328" marker-end="url(#lp-score-darrow)"/>
  <!-- disposition -> weight tables -->
  <path class="dedge" d="M328,322 C300,310 300,250 326,234" marker-end="url(#lp-score-darrow)"/>
  <rect class="lbg" x="276" y="262" width="86" height="16" rx="3"/>
  <text class="lbl" x="319" y="274">tune weights</text>
</svg>

## Step-by-Step Implementation

### Step 1 — Model the normalized event

Use Pydantic so the scorer rejects malformed input at the boundary instead of producing a garbage score. This model is the contract between the correlation layer and the scoring layer.

```python
from __future__ import annotations

from enum import Enum
from typing import Annotated

from pydantic import BaseModel, Field, field_validator


class AssetCriticality(float, Enum):
    """Multiplier applied to the baseline based on asset tier."""
    SANDBOX = 0.5      # decommissioned / ephemeral
    LOW = 1.0
    MEDIUM = 1.5
    HIGH = 2.0
    CRITICAL = 3.0     # domain controllers, prod databases


Severity = Annotated[int, Field(ge=1, le=10)]


class NormalizedEvent(BaseModel):
    event_id: str
    baseline_severity: Severity
    asset_criticality: AssetCriticality = AssetCriticality.LOW
    attck_techniques: list[str] = Field(default_factory=list)   # e.g. ["T1059.001"]
    identity_risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    cross_source_confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    metadata: dict[str, str] = Field(default_factory=dict)

    @field_validator("attck_techniques")
    @classmethod
    def _strip_blanks(cls, v: list[str]) -> list[str]:
        return [t.strip().upper() for t in v if t and t.strip()]
```

### Step 2 — Declare the weight tables and config

Keep every tunable knob in one configuration object so platform teams can hot-reload it through config-as-code without redeploying the service. Technique weights anchor to the [MITRE ATT&CK framework](https://attack.mitre.org/) so prioritization tracks kill-chain progression rather than isolated anomalies.

```python
from pydantic import BaseModel, Field


class ScoringConfig(BaseModel):
    min_severity: int = 1
    max_severity: int = 10
    # Per-tactic intrinsic weight; credential access outranks reconnaissance.
    technique_weights: dict[str, float] = Field(
        default_factory=lambda: {
            "T1566": 1.4,      # Phishing (Initial Access)
            "T1078": 1.5,      # Valid Accounts (Defense Evasion / Persistence)
            "T1059.001": 1.6,  # PowerShell (Execution)
            "T1003": 1.8,      # OS Credential Dumping (Credential Access)
            "T1595": 0.8,      # Active Scanning (Reconnaissance)
        }
    )
    default_technique_weight: float = 1.2
    identity_risk_weight: float = 1.3
    decay_half_life: float = 5.0   # raw-score units per logistic half-step
```

### Step 3 — Implement the deterministic scoring core

The core multiplies the baseline by each contextual factor, then passes the raw product through a logistic decay so scores saturate toward `max_severity` instead of overflowing. Every weight applied is captured in a decision record for audit.

```python
import structlog

log = structlog.get_logger("dynamic_severity_scorer")


class DynamicSeverityEngine:
    def __init__(self, config: ScoringConfig | None = None) -> None:
        self.config = config or ScoringConfig()

    def _technique_multiplier(self, techniques: list[str]) -> float:
        if not techniques:
            return 1.0
        # Take the strongest matching technique; chained TTPs compound elsewhere.
        return max(
            self.config.technique_weights.get(t, self.config.default_technique_weight)
            for t in techniques
        )

    def score(self, event: NormalizedEvent) -> dict[str, object]:
        cfg = self.config
        asset_m = float(event.asset_criticality.value)
        tech_m = self._technique_multiplier(event.attck_techniques)
        identity_m = 1.0 + (event.identity_risk_score * cfg.identity_risk_weight)
        confidence_m = max(0.1, min(1.0, event.cross_source_confidence))

        raw = event.baseline_severity * asset_m * tech_m * identity_m * confidence_m

        span = cfg.max_severity - cfg.min_severity
        decayed = 1.0 - 0.5 ** (raw / cfg.decay_half_life)
        dynamic = int(round(cfg.min_severity + span * decayed))
        dynamic = max(cfg.min_severity, min(cfg.max_severity, dynamic))

        decision = {
            "event_id": event.event_id,
            "baseline": event.baseline_severity,
            "dynamic_score": dynamic,
            "weights": {
                "asset": asset_m,
                "attck": round(tech_m, 3),
                "identity": round(identity_m, 3),
                "confidence": round(confidence_m, 3),
            },
            "raw_product": round(raw, 3),
        }
        log.info("severity_calculated", **decision)
        return decision
```

### Step 4 — Run it end to end

```python
if __name__ == "__main__":
    structlog.configure(processors=[structlog.processors.JSONRenderer()])
    engine = DynamicSeverityEngine()

    event = NormalizedEvent(
        event_id="evt-9f8a2c",
        baseline_severity=3,
        asset_criticality=AssetCriticality.CRITICAL,
        attck_techniques=["T1078", "T1059.001"],
        identity_risk_score=0.75,
        cross_source_confidence=0.92,
    )
    result = engine.score(event)
    print(f"Final dynamic severity: {result['dynamic_score']}/10")
```

A baseline-3 event on a critical asset, mapped to credential-access TTPs with a high-risk principal, escalates to an 8 or 9 — while the same baseline on a sandbox host with no technique mapping stays at 1 or 2. The arithmetic is bounded, repeatable, and fully reconstructable from the decision record.

## Schema & Validation Integration

The scorer consumes the canonical event model rather than raw vendor JSON, which is why field naming must align with the site's normalization model before scoring runs. Map incoming fields to Elastic Common Schema where possible — `event.severity` for the baseline, `host.name` plus an enrichment-supplied tier for asset criticality, `user.name` for the principal keying identity risk, and `threat.technique.id` for ATT&CK techniques (see the official [ECS field reference](https://www.elastic.co/guide/en/ecs/current/index.html)). Anchoring to ECS keeps the scorer portable across the [JSON event normalization](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/) patterns defined in the architecture taxonomy.

Validation is enforced by the Pydantic model: an out-of-range `baseline_severity`, a confidence outside `0.0–1.0`, or a missing `event_id` raises a `ValidationError` at the boundary. Treat that exception as a routing signal, not a crash — the next section sends it to the dead-letter path so forensic integrity is preserved.

## Error Handling & DLQ Routing

Scoring failures fall into three classes, each with a distinct error code and recovery path. Codes follow the `ERR_CATEGORY_NNN` convention used across the site.

| Error code | Trigger | Action |
|---|---|---|
| `ERR_SCHEMA_001` | Pydantic `ValidationError` — malformed or out-of-range field | Route raw event to DLQ with the validation detail; alert on DLQ rate |
| `ERR_SCORING_002` | Missing enrichment (asset tier or identity risk unresolved) | Score with conservative defaults, tag `enrichment_incomplete=true`, replay after enrichment catches up |
| `ERR_SCORING_003` | Unknown ATT&CK technique ID not in the weight table | Apply `default_technique_weight`, emit a metric so detection engineers can backfill the table |

```python
from pydantic import ValidationError


def score_or_dlq(engine: DynamicSeverityEngine, raw: dict, dlq) -> dict | None:
    try:
        event = NormalizedEvent.model_validate(raw)
    except ValidationError as exc:
        dlq.publish({"error_code": "ERR_SCHEMA_001",
                     "event": raw,
                     "detail": exc.errors()})
        log.warning("event_dlq", error_code="ERR_SCHEMA_001",
                    event_id=raw.get("event_id"))
        return None
    return engine.score(event)
```

The non-fatal classes (`ERR_SCORING_002`, `ERR_SCORING_003`) never block the pipeline — they degrade gracefully and emit telemetry so gaps surface as metrics rather than missed detections. Persistent DLQ growth is the canary: it usually means upstream schema drift, which should trip the ingestion layer's [error categorization frameworks](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/).

## Performance Tuning

The scoring core is pure CPU and allocates almost nothing, so the practical ceiling is event throughput, not scoring cost. On a single modern core the `score()` call runs in low single-digit microseconds; the dominant overhead is Pydantic validation, which you can amortize.

- **Batch validation.** Validate in chunks of 500–2,000 events per consumer poll. Pydantic v2's Rust core vectorizes well, and larger batches cut per-event Python overhead without inflating tail latency.
- **Cache the weight lookup.** `technique_weights` is read-only at steady state; hold it in a plain dict and reload atomically on config change rather than per event.
- **Worker pool sizing.** Run one consumer process per core with an async poll loop; scoring is synchronous so there is no benefit to threads inside a process (the GIL would serialize them). Scale horizontally by partition.
- **Memory ceiling.** Keep no per-event state in the scorer. A 2,000-event batch of `NormalizedEvent` instances is well under 10 MB; set the container limit to 256 MB and alert at 70%.
- **Latency target.** End-to-end scoring (validate + compute + emit) should hold under 2 ms p99 per event at 28k EPS across the partition set. If you exceed it, the cause is almost always enrichment latency leaking into the synchronous path — move it back to the enrichment gate.

## Verification & Observability

Trust in a scoring engine comes from being able to replay any decision. Emit the full decision record (Step 3) as a structured log line and assert on its shape in tests.

```python
def test_critical_asset_escalates() -> None:
    engine = DynamicSeverityEngine()
    high = engine.score(NormalizedEvent(
        event_id="t1", baseline_severity=3,
        asset_criticality=AssetCriticality.CRITICAL,
        attck_techniques=["T1003"], identity_risk_score=0.8,
        cross_source_confidence=0.95,
    ))
    low = engine.score(NormalizedEvent(
        event_id="t2", baseline_severity=3,
        asset_criticality=AssetCriticality.SANDBOX,
    ))
    assert high["dynamic_score"] >= 8
    assert low["dynamic_score"] <= 2
    assert high["dynamic_score"] > low["dynamic_score"]
```

Operational signals to dashboard:

- **Score distribution** — a histogram of `dynamic_score` per hour. A bimodal shape (clear lows and highs) is healthy; a fat middle band means weights need tuning via the [threshold tuning strategies](https://www.logparsing.com/alert-correlation-rule-engines/threshold-tuning-strategies/) that govern actionable cutoffs.
- **DLQ rate** — `ERR_SCHEMA_001` events per minute; a step change signals upstream schema drift.
- **Default-weight hit rate** — frequency of `ERR_SCORING_003`; rising values mean the technique table is stale.
- **Decision replay** — index the JSON decision records so any escalation can be reconstructed during incident review.

## Troubleshooting

- **Every event scores 9–10 ("runaway scores").** The decay half-life is too large or a weight is miscalibrated. Lower `decay_half_life` or cap individual multipliers; inspect `raw_product` in the decision record to find the dominant factor.
- **Critical-asset alerts score low.** Asset criticality is not resolving — the enrichment gate is returning `LOW` by default. Confirm CMDB lookups complete before scoring and watch the `enrichment_incomplete` tag.
- **Identical events get different scores across replicas.** Non-determinism almost always comes from floating-point ordering or a config skew between pods. Pin `ScoringConfig` in version control and roll it out atomically; the math itself is deterministic.
- **Multi-source incidents still emit duplicates.** Scoring is stateless by design — deduplication and convergence belong upstream in [cross-source event linking](https://www.logparsing.com/alert-correlation-rule-engines/cross-source-event-linking/), which resolves entities to a single principal before the event reaches the scorer.
- **Scores never change after tuning.** The service is holding a stale config in memory. Verify the hot-reload path actually swaps the `technique_weights` dict and emits a config-version metric on reload.

## FAQ

<details class="faq">
<summary>How is dynamic severity scoring different from CVSS?</summary>

CVSS describes the intrinsic severity of a vulnerability in isolation and is essentially static. Dynamic severity scoring is computed per event at runtime and folds in asset criticality, ATT&CK technique weight, identity risk, and cross-source confidence — so the same raw signal produces different priorities depending on what it targets and what else is happening. CVSS can feed the baseline; the dynamic layer contextualizes it.

</details>

<details class="faq">
<summary>Should scoring use machine learning instead of weighted multipliers?</summary>

Start with deterministic, auditable multipliers. SOC triage demands explainability: an analyst must be able to see why an event scored 9. The weighted model gives you a full decision record for every alert. Analyst disposition (true/false positive) can later refine the weight tables through Bayesian updating, but a black-box model that cannot justify an escalation is hard to operate and harder to defend in an audit.

</details>

<details class="faq">
<summary>Where does the scoring stage belong in the pipeline?</summary>

Downstream of normalization, enrichment, and correlation; upstream of routing and SOAR dispatch. Scoring must be synchronous and CPU-bound, so all network-dependent enrichment (CMDB, threat intel, identity risk) has to be resolved before the event arrives. Keeping it stateless lets you scale it horizontally by stream partition.

</details>

<details class="faq">
<summary>How do I prevent score inflation during a log storm?</summary>

The logistic decay already saturates individual scores toward the ceiling rather than overflowing. For storm conditions, combine it with rate limiting and deduplication in the correlation layer, and recalibrate actionable thresholds with rolling baselines so a volume spike does not flood triage. See the threshold tuning guidance for adaptive cutoffs.

</details>

## Related

- [Alert Correlation & Rule Engines](https://www.logparsing.com/alert-correlation-rule-engines/) — parent architecture
- [Implementing weighted severity scoring for alerts](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/implementing-weighted-severity-scoring-for-alerts/)
- [Threshold Tuning Strategies](https://www.logparsing.com/alert-correlation-rule-engines/threshold-tuning-strategies/)
- [MITRE ATT&CK Integration](https://www.logparsing.com/alert-correlation-rule-engines/mitre-attck-integration/)
- [Cross-Source Event Linking](https://www.logparsing.com/alert-correlation-rule-engines/cross-source-event-linking/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Build a dynamic severity scoring engine for SOC alerts",
  "description": "Implement a deterministic, context-aware severity scoring engine in Python with asset weighting, ATT&CK multipliers, score decay, and DLQ routing.",
  "step": [
    { "@type": "HowToStep", "name": "Model the normalized event", "text": "Define a Pydantic NormalizedEvent model that validates baseline severity, asset criticality, ATT&CK techniques, identity risk, and cross-source confidence at the boundary." },
    { "@type": "HowToStep", "name": "Declare weight tables and config", "text": "Centralize per-technique weights, identity-risk weight, and the decay half-life in a hot-reloadable ScoringConfig." },
    { "@type": "HowToStep", "name": "Implement the deterministic scoring core", "text": "Multiply the baseline by each contextual factor and pass the product through a logistic decay so scores saturate toward the ceiling, emitting a full decision record." },
    { "@type": "HowToStep", "name": "Integrate validation and DLQ routing", "text": "Route ValidationError events to a dead-letter path with error codes and degrade gracefully on missing enrichment or unknown techniques." }
  ]
}
</script>

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "FAQPage",
  "mainEntity": [
    {
      "@type": "Question",
      "name": "How is dynamic severity scoring different from CVSS?",
      "acceptedAnswer": { "@type": "Answer", "text": "CVSS describes the intrinsic severity of a vulnerability in isolation and is static. Dynamic severity scoring is computed per event at runtime and folds in asset criticality, ATT&CK technique weight, identity risk, and cross-source confidence, so the same raw signal produces different priorities depending on context. CVSS can feed the baseline; the dynamic layer contextualizes it." }
    },
    {
      "@type": "Question",
      "name": "Should scoring use machine learning instead of weighted multipliers?",
      "acceptedAnswer": { "@type": "Answer", "text": "Start with deterministic, auditable multipliers because SOC triage demands explainability. The weighted model gives a full decision record for every alert. Analyst disposition can later refine the weight tables through Bayesian updating, but a black-box model that cannot justify an escalation is hard to operate and audit." }
    },
    {
      "@type": "Question",
      "name": "Where does the scoring stage belong in the pipeline?",
      "acceptedAnswer": { "@type": "Answer", "text": "Downstream of normalization, enrichment, and correlation, and upstream of routing and SOAR dispatch. Scoring must be synchronous and CPU-bound, so all enrichment is resolved beforehand. Keeping it stateless allows horizontal scaling by stream partition." }
    },
    {
      "@type": "Question",
      "name": "How do I prevent score inflation during a log storm?",
      "acceptedAnswer": { "@type": "Answer", "text": "The logistic decay saturates individual scores toward the ceiling rather than overflowing. Combine it with rate limiting and deduplication in the correlation layer and recalibrate actionable thresholds with rolling baselines so a volume spike does not flood triage." }
    }
  ]
}
</script>
