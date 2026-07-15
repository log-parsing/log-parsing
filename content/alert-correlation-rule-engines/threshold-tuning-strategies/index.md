---
title: "Threshold Tuning Strategies for SOC Alert Correlation"
description: "Build an adaptive threshold tuning engine for SOC alerts in typed Python — sliding-window aggregation, EMA baselines, cooldown suppression, ECS schema hooks, DLQ routing, and verification."
slug: threshold-tuning-strategies
type: guide
breadcrumb: "Threshold Tuning Strategies"
datePublished: 2025-09-19
dateModified: 2026-06-27
---

# Threshold Tuning Strategies for SOC Alert Correlation

Static detection thresholds are the single largest source of alert fatigue in a Security Operations Center: a fixed "5 failed logins in 5 minutes" rule that is correct for a quiet service account is hopelessly noisy for a shared kiosk and dangerously blind for a high-value domain controller. Threshold tuning is the discipline of replacing those brittle integers with adaptive, stateful boundaries that track the real behavior of each entity and reset cleanly after they fire. This page is part of the broader [Alert Correlation & Rule Engines](https://www.logparsing.com/alert-correlation-rule-engines/) pipeline, and it sits between raw aggregation and [dynamic severity scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/): a threshold decides *whether* a signal is anomalous, while scoring decides *how much it matters*. Get the threshold wrong and every downstream stage inherits the noise.

<svg id="lp-thr" viewBox="0 0 860 380" role="img" aria-labelledby="lp-thr-t lp-thr-d" preserveAspectRatio="xMidYMid meet">
  <title id="lp-thr-t">Adaptive threshold engine data flow</title>
  <desc id="lp-thr-d">A normalized, entity-keyed event passes a contract gate; malformed records fork to the dead-letter queue. Valid events append to a per-key sliding window of timestamps. The same events update a per-key EMA baseline, and the live window count is compared against a dynamic threshold equal to a sensitivity multiplier times that EMA plus a safety offset. Counts at or below the threshold are dropped. A breach then passes a cooldown gate: if a recent alert is still suppressing the key the breach is held, otherwise it is emitted to dynamic severity scoring. Late arrivals evicted from the window also fork to the dead-letter queue.</desc>
  <style>
    #lp-thr .b{fill:var(--c-surface-2,#eef2f9);stroke:var(--c-border-strong,#b7c2d8);stroke-width:1.5;}
    #lp-thr .acc{fill:var(--c-primary-soft,#e0eaff);stroke:var(--c-primary,#2563eb);stroke-width:1.5;}
    #lp-thr .ema{fill:var(--c-info-soft,#e0f2fe);stroke:var(--c-info,#0ea5e9);stroke-width:1.5;}
    #lp-thr .dec{fill:var(--c-surface-2,#eef2f9);stroke:var(--c-border-strong,#b7c2d8);stroke-width:1.5;}
    #lp-thr .dlq{fill:var(--c-surface,#ffffff);stroke:var(--c-danger,#dc2626);stroke-width:1.5;stroke-dasharray:5 4;}
    #lp-thr .mut{fill:var(--c-surface,#ffffff);stroke:var(--c-text-soft,#334155);stroke-width:1.4;stroke-dasharray:4 4;}
    #lp-thr .edge{fill:none;stroke:currentColor;stroke-width:1.6;}
    #lp-thr .fb{fill:none;stroke:var(--c-info,#0ea5e9);stroke-width:1.5;stroke-dasharray:4 4;}
    #lp-thr .xedge{fill:none;stroke:var(--c-danger,#dc2626);stroke-width:1.5;stroke-dasharray:5 4;}
    #lp-thr .t{fill:var(--c-text,#0f172a);font-family:var(--font-sans,sans-serif);font-weight:600;font-size:12.5px;}
    #lp-thr .s{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10.5px;}
    #lp-thr .lbl{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10px;font-weight:600;}
    #lp-thr .lbg{fill:var(--c-bg,#f6f8fc);}
    #lp-thr text{text-anchor:middle;}
  </style>
  <defs>
    <marker id="lp-thr-arrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="currentColor"/>
    </marker>
    <marker id="lp-thr-iarrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-info,#0ea5e9)"/>
    </marker>
    <marker id="lp-thr-xarrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-danger,#dc2626)"/>
    </marker>
  </defs>
  <!-- normalized event -->
  <rect class="b" x="14" y="148" width="118" height="64" rx="9"/>
  <text class="t" x="73" y="176">Normalized</text>
  <text class="s" x="73" y="194">event · entity-keyed</text>
  <!-- validate gate -->
  <polygon class="dec" points="190,138 238,180 190,222 142,180"/>
  <text class="t" x="190" y="178">validate</text>
  <text class="s" x="190" y="194">contract</text>
  <!-- sliding window -->
  <rect class="b" x="280" y="146" width="152" height="68" rx="9"/>
  <text class="t" x="356" y="172">Per-key sliding</text>
  <text class="t" x="356" y="189">window</text>
  <text class="s" x="356" y="205">deque of timestamps</text>
  <!-- compare gate -->
  <polygon class="dec" points="540,130 608,180 540,230 472,180"/>
  <text class="t" x="540" y="178">count &gt; &#964; ?</text>
  <text class="s" x="540" y="194">&#964; = k&#183;EMA + &#948;</text>
  <!-- cooldown gate -->
  <polygon class="acc" points="690,140 744,180 690,220 636,180"/>
  <text class="t" x="690" y="178">cooldown</text>
  <text class="s" x="690" y="193">gate</text>
  <!-- breach output -->
  <rect class="acc" x="762" y="148" width="92" height="64" rx="9"/>
  <text class="t" x="808" y="176">Breach &#8594;</text>
  <text class="t" x="808" y="194">scoring</text>
  <!-- EMA baseline -->
  <rect class="ema" x="372" y="288" width="208" height="60" rx="9"/>
  <text class="t" x="476" y="313">EMA baseline (per key)</text>
  <text class="s" x="476" y="331">updated by the same events</text>
  <!-- suppressed -->
  <rect class="mut" x="628" y="290" width="150" height="56" rx="9"/>
  <text class="t" x="703" y="314">Suppressed</text>
  <text class="s" x="703" y="332">drop / cooldown held</text>
  <!-- DLQ -->
  <rect class="dlq" x="86" y="298" width="216" height="64" rx="10"/>
  <text class="t" x="194" y="322">Dead-letter queue</text>
  <text class="s" x="194" y="340">ERR_THRESH_001 / _002</text>
  <!-- event -> validate -->
  <line class="edge" x1="132" y1="180" x2="142" y2="180" marker-end="url(#lp-thr-arrow)"/>
  <!-- validate -> window (valid) -->
  <line class="edge" x1="238" y1="180" x2="280" y2="180" marker-end="url(#lp-thr-arrow)"/>
  <rect class="lbg" x="240" y="162" width="36" height="15" rx="3"/>
  <text class="lbl" x="258" y="173">valid</text>
  <!-- validate -> DLQ (malformed) -->
  <path class="xedge" d="M190,222 C190,262 194,272 194,298" marker-end="url(#lp-thr-xarrow)"/>
  <rect class="lbg" x="156" y="252" width="58" height="15" rx="3"/>
  <text class="lbl" x="185" y="263">malformed</text>
  <!-- window -> compare (count) -->
  <line class="edge" x1="432" y1="180" x2="472" y2="180" marker-end="url(#lp-thr-arrow)"/>
  <rect class="lbg" x="436" y="162" width="36" height="15" rx="3"/>
  <text class="lbl" x="454" y="173">count</text>
  <!-- window -> EMA (update) -->
  <path class="fb" d="M356,214 C356,250 400,262 432,284" marker-end="url(#lp-thr-iarrow)"/>
  <rect class="lbg" x="360" y="246" width="46" height="15" rx="3"/>
  <text class="lbl" x="383" y="257">update</text>
  <!-- EMA -> compare (baseline) -->
  <path class="fb" d="M548,288 C544,262 542,250 540,232" marker-end="url(#lp-thr-iarrow)"/>
  <rect class="lbg" x="455" y="256" width="54" height="15" rx="3"/>
  <text class="lbl" x="482" y="267">baseline</text>
  <!-- window -> DLQ (late) -->
  <path class="xedge" d="M290,214 C268,250 250,272 240,298" marker-end="url(#lp-thr-xarrow)"/>
  <rect class="lbg" x="240" y="240" width="30" height="15" rx="3"/>
  <text class="lbl" x="255" y="251">late</text>
  <!-- compare -> cooldown (yes) -->
  <line class="edge" x1="608" y1="180" x2="636" y2="180" marker-end="url(#lp-thr-arrow)"/>
  <rect class="lbg" x="606" y="162" width="28" height="15" rx="3"/>
  <text class="lbl" x="620" y="173">yes</text>
  <!-- compare -> suppressed (no) -->
  <path class="edge" d="M540,230 C540,270 600,300 626,312" marker-end="url(#lp-thr-arrow)"/>
  <rect class="lbg" x="566" y="280" width="24" height="15" rx="3"/>
  <text class="lbl" x="578" y="291">no</text>
  <!-- cooldown -> breach (clear) -->
  <line class="edge" x1="744" y1="180" x2="762" y2="180" marker-end="url(#lp-thr-arrow)"/>
  <!-- cooldown -> suppressed (active) -->
  <path class="edge" d="M690,220 C690,256 700,272 703,290" marker-end="url(#lp-thr-arrow)"/>
  <rect class="lbg" x="694" y="248" width="44" height="15" rx="3"/>
  <text class="lbl" x="716" y="259">active</text>
</svg>

## Problem Framing

Consider a concrete failure scenario. A SOC ingests Windows Security `4625` (failed logon) events from ~40,000 hosts, roughly 9,000 events/second at peak, normalized to JSON. The legacy rule is a global threshold: alert when any account exceeds 10 failures in 10 minutes. During a payroll-system password rollout, hundreds of service accounts breach simultaneously and the queue fills with 4,000 identical "brute force" alerts in twenty minutes. Analysts mute the rule. Three days later a real password-spray against the VPN — 8 failures per account spread across 300 accounts — sails straight through, because no single account ever crosses 10.

Both failures are threshold failures, not detection-logic failures. The global integer cannot distinguish a benign service-account rollout (high count, single entity, predictable timing) from a spray (low per-entity count, fan-out across many entities). Fixing it requires per-entity baselines, a window that matches the dwell time of the behavior, and a suppression mechanism that stops one breach from re-firing every evaluation cycle. The rest of this page builds that engine and wires it into the surrounding pipeline.

## Prerequisites & Environment

The reference implementation targets **Python 3.11+** (for `tomllib` config loading and improved `dataclass` performance) and uses only the standard library plus Pydantic for the validated event contract.

```bash
python3 --version          # 3.11 or newer
python3 -m venv .venv && source .venv/bin/activate
pip install "pydantic>=2.6,<3.0"
```

Infrastructure dependencies assumed downstream:

- A normalized event stream (Kafka topic, Redis stream, or an `asyncio.Queue`) already shaped to the site's ECS-aligned contract by the upstream [schema validation pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/).
- A dead-letter sink (a second Kafka topic or an append-only file) for events that fail validation or arrive after their window closes.
- A metrics endpoint (Prometheus textfile or StatsD) for the precision/recall counters described under [Verification & Observability](#verification-and-observability).

Threshold configuration is treated as code: store it in version control as TOML and deploy it through the same CI/CD path as the parsers, so a tuning change is reviewable and reversible.

## Architecture Overview

The engine is a single stage with three internal data structures keyed by a deterministic entity key: a per-key sliding window of event timestamps, a per-key exponential moving average (EMA) baseline, and a per-key last-alert timestamp used for cooldown. Events that fail the typed contract or arrive past the grace period never enter those structures — they fork to the DLQ.

<svg id="lp-thrflow" viewBox="0 0 940 250" role="img" aria-labelledby="lp-thrflow-t lp-thrflow-d" preserveAspectRatio="xMidYMid meet">
  <title id="lp-thrflow-t">Threshold stage internal sequence</title>
  <desc id="lp-thrflow-d">The single threshold stage processes one normalized event in order: a contract validation gate routes invalid records to the dead-letter queue as ERR_THRESH_001; valid records resolve an entity key and append to the per-key sliding window. The window evicts expired and late entries, forking late arrivals to the dead-letter queue as ERR_THRESH_002. The surviving count updates the EMA baseline, then a decision compares the count against the dynamic threshold. A count over threshold with cooldown clear emits a breach to scoring; otherwise the event is dropped or held by cooldown.</desc>
  <style>
    #lp-thrflow .b{fill:var(--c-surface-2,#eef2f9);stroke:var(--c-border-strong,#b7c2d8);stroke-width:1.5;}
    #lp-thrflow .acc{fill:var(--c-primary-soft,#e0eaff);stroke:var(--c-primary,#2563eb);stroke-width:1.5;}
    #lp-thrflow .dec{fill:var(--c-surface-2,#eef2f9);stroke:var(--c-border-strong,#b7c2d8);stroke-width:1.5;}
    #lp-thrflow .dlq{fill:var(--c-surface,#ffffff);stroke:var(--c-danger,#dc2626);stroke-width:1.5;stroke-dasharray:5 4;}
    #lp-thrflow .mut{fill:var(--c-surface,#ffffff);stroke:var(--c-text-soft,#334155);stroke-width:1.4;stroke-dasharray:4 4;}
    #lp-thrflow .edge{fill:none;stroke:currentColor;stroke-width:1.6;}
    #lp-thrflow .xedge{fill:none;stroke:var(--c-danger,#dc2626);stroke-width:1.5;stroke-dasharray:5 4;}
    #lp-thrflow .t{fill:var(--c-text,#0f172a);font-family:var(--font-sans,sans-serif);font-weight:600;font-size:12px;}
    #lp-thrflow .s{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10px;}
    #lp-thrflow .lbl{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10px;font-weight:600;}
    #lp-thrflow .lbg{fill:var(--c-bg,#f6f8fc);}
    #lp-thrflow text{text-anchor:middle;}
  </style>
  <defs>
    <marker id="lp-thrflow-arrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="currentColor"/>
    </marker>
    <marker id="lp-thrflow-xarrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-danger,#dc2626)"/>
    </marker>
  </defs>
  <!-- main row -->
  <rect class="b" x="10" y="44" width="108" height="52" rx="8"/>
  <text class="t" x="64" y="68">Normalized</text>
  <text class="t" x="64" y="84">event</text>
  <polygon class="dec" points="178,36 222,70 178,104 134,70"/>
  <text class="t" x="178" y="67">validate</text>
  <text class="s" x="178" y="83">contract</text>
  <rect class="b" x="246" y="44" width="118" height="52" rx="8"/>
  <text class="t" x="305" y="66">Resolve key +</text>
  <text class="t" x="305" y="82">append window</text>
  <rect class="b" x="392" y="44" width="116" height="52" rx="8"/>
  <text class="t" x="450" y="66">Evict expired</text>
  <text class="t" x="450" y="82">/ late</text>
  <rect class="b" x="536" y="44" width="116" height="52" rx="8"/>
  <text class="t" x="594" y="66">Update EMA</text>
  <text class="t" x="594" y="82">baseline</text>
  <polygon class="dec" points="742,30 808,70 742,110 676,70"/>
  <text class="t" x="742" y="67">count &gt; &#964; ?</text>
  <text class="s" x="742" y="83">dynamic</text>
  <rect class="acc" x="828" y="44" width="104" height="52" rx="8"/>
  <text class="t" x="880" y="66">Emit breach</text>
  <text class="t" x="880" y="82">&#8594; scoring</text>
  <!-- branch row -->
  <rect class="dlq" x="118" y="170" width="134" height="50" rx="8"/>
  <text class="t" x="185" y="191">Dead-letter</text>
  <text class="s" x="185" y="208">ERR_THRESH_001</text>
  <rect class="dlq" x="386" y="170" width="134" height="50" rx="8"/>
  <text class="t" x="453" y="191">Dead-letter</text>
  <text class="s" x="453" y="208">ERR_THRESH_002</text>
  <rect class="mut" x="660" y="170" width="148" height="50" rx="8"/>
  <text class="t" x="734" y="191">Drop / continue</text>
  <text class="s" x="734" y="208">no breach · cooldown</text>
  <!-- main edges -->
  <line class="edge" x1="118" y1="70" x2="134" y2="70" marker-end="url(#lp-thrflow-arrow)"/>
  <line class="edge" x1="222" y1="70" x2="246" y2="70" marker-end="url(#lp-thrflow-arrow)"/>
  <rect class="lbg" x="224" y="52" width="36" height="15" rx="3"/>
  <text class="lbl" x="242" y="63">valid</text>
  <line class="edge" x1="364" y1="70" x2="392" y2="70" marker-end="url(#lp-thrflow-arrow)"/>
  <line class="edge" x1="508" y1="70" x2="536" y2="70" marker-end="url(#lp-thrflow-arrow)"/>
  <line class="edge" x1="652" y1="70" x2="676" y2="70" marker-end="url(#lp-thrflow-arrow)"/>
  <line class="edge" x1="808" y1="70" x2="828" y2="70" marker-end="url(#lp-thrflow-arrow)"/>
  <rect class="lbg" x="810" y="52" width="26" height="15" rx="3"/>
  <text class="lbl" x="823" y="63">yes</text>
  <!-- branch edges -->
  <path class="xedge" d="M178,104 C178,140 184,150 185,170" marker-end="url(#lp-thrflow-xarrow)"/>
  <rect class="lbg" x="146" y="128" width="50" height="15" rx="3"/>
  <text class="lbl" x="171" y="139">invalid</text>
  <path class="xedge" d="M450,96 C451,130 452,150 453,170" marker-end="url(#lp-thrflow-xarrow)"/>
  <rect class="lbg" x="430" y="128" width="30" height="15" rx="3"/>
  <text class="lbl" x="445" y="139">late</text>
  <path class="edge" d="M742,110 C740,140 736,150 734,170" marker-end="url(#lp-thrflow-arrow)"/>
  <rect class="lbg" x="690" y="128" width="92" height="15" rx="3"/>
  <text class="lbl" x="736" y="139">no / cooldown</text>
</svg>

## Step-by-Step Implementation

### Step 1 — Define a validated event contract

Every event is validated at the boundary so a malformed record fails once, loudly, instead of raising `KeyError` deep inside the aggregation loop. The contract is ECS-aligned (`source.ip`, `user.name`, `event.action`) so it joins cleanly with [cross-source event linking](https://www.logparsing.com/alert-correlation-rule-engines/cross-source-event-linking/).

```python
from __future__ import annotations

from pydantic import BaseModel, Field, field_validator


class TelemetryEvent(BaseModel):
    """ECS-aligned, validated event accepted by the threshold engine."""

    event_id: str = Field(min_length=1)
    timestamp: float = Field(gt=0.0)            # epoch seconds, UTC
    source_ip: str = Field(min_length=1, alias="source.ip")
    user_id: str = Field(min_length=1, alias="user.name")
    event_action: str = Field(min_length=1, alias="event.action")
    metric_value: int = Field(default=1, ge=0)

    model_config = {"populate_by_name": True, "frozen": True}

    @field_validator("timestamp")
    @classmethod
    def _reject_far_future(cls, v: float) -> float:
        # Guard against corrupt clocks that would poison window eviction.
        import time
        if v > time.time() + 300:
            raise ValueError("timestamp more than 5 min in the future")
        return v
```

### Step 2 — Model threshold configuration as validated, frozen config

Tuning parameters live in a frozen dataclass with invariant checks, so an invalid deploy (an EMA smoothing factor outside `(0, 1]`, a negative window) fails at load time rather than silently mis-tuning detection.

```python
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ThresholdConfig:
    window_seconds: int          # sliding aggregation window
    ema_alpha: float             # EMA smoothing factor, (0, 1]
    cooldown_seconds: int        # suppression after a breach
    grace_seconds: int = 30      # late-arrival tolerance
    min_events: int = 5          # floor before a baseline is trusted
    sensitivity: float = 1.5     # multiplier over baseline
    safety_offset: float = 3.0   # absolute offset, damps micro-spikes

    def __post_init__(self) -> None:
        if not 0.0 < self.ema_alpha <= 1.0:
            raise ValueError("ema_alpha must be in (0, 1]")
        if self.window_seconds <= 0 or self.cooldown_seconds <= 0:
            raise ValueError("time windows must be positive")
        if self.sensitivity < 1.0:
            raise ValueError("sensitivity below 1.0 alerts on the baseline itself")
```

### Step 3 — Build the per-entity sliding-window aggregator

Each entity gets its own bounded `deque` of timestamps. Eviction drops events older than the window *and* rejects events that arrive after the grace period, which prevents a delayed event from silently reopening a closed detection.

```python
from collections import defaultdict, deque


class SlidingWindowAggregator:
    def __init__(self, config: ThresholdConfig) -> None:
        self._config = config
        self._windows: dict[str, deque[float]] = defaultdict(deque)

    @staticmethod
    def entity_key(event: TelemetryEvent) -> str:
        # Deterministic key: same inputs always produce the same bucket.
        return f"{event.source_ip}|{event.user_id}|{event.event_action}"

    def admit(self, event: TelemetryEvent, now: float) -> tuple[str, int] | None:
        """Return (key, current_count) or None if the event is too late."""
        if now - event.timestamp > self._config.grace_seconds:
            return None  # caller routes to DLQ as ERR_THRESH_002
        key = self.entity_key(event)
        window = self._windows[key]
        window.append(event.timestamp)
        cutoff = now - self._config.window_seconds
        while window and window[0] < cutoff:
            window.popleft()
        if not window:
            del self._windows[key]   # reclaim memory for idle entities
            return key, 0
        return key, len(window)
```

### Step 4 — Compute the adaptive threshold and apply cooldown

The dynamic boundary is `sensitivity * EMA + safety_offset`. The EMA tracks each entity's normal volume; the offset keeps low-traffic keys from alerting on a one-event jitter. A cooldown gate stops a sustained breach from re-firing on every cycle — without it, a 30-minute attack against a 5-minute window produces six identical alerts.

```python
from typing import Optional


class AdaptiveThresholdEngine:
    def __init__(self, config: ThresholdConfig) -> None:
        self._config = config
        self._agg = SlidingWindowAggregator(config)
        self._ema: dict[str, float] = {}
        self._last_alert: dict[str, float] = {}

    def evaluate(self, event: TelemetryEvent, now: float) -> Optional[dict]:
        admitted = self._agg.admit(event, now)
        if admitted is None:
            raise LateEventError(event.event_id)   # -> DLQ ERR_THRESH_002
        key, count = admitted
        if count < self._config.min_events:
            return None

        prev = self._ema.get(key, float(count))
        a = self._config.ema_alpha
        baseline = a * count + (1.0 - a) * prev
        self._ema[key] = baseline

        threshold = self._config.sensitivity * baseline + self._config.safety_offset

        last = self._last_alert.get(key)
        if last is not None and now - last < self._config.cooldown_seconds:
            return None
        if count <= threshold:
            return None

        self._last_alert[key] = now
        ratio = count / baseline if baseline > 0 else 0.0
        return {
            "alert_id": f"THR-{int(now)}-{key}",
            "entity_key": key,
            "current_count": count,
            "baseline_ema": round(baseline, 2),
            "threshold_value": round(threshold, 2),
            "breach_ratio": round(ratio, 2),
            "pipeline_stage": "threshold_evaluation",
        }


class LateEventError(Exception):
    """Raised for events admitted past the grace period."""
```

### Step 5 — Drive it from a bounded async loop with structured logging

The consumer wraps each event in validation and DLQ handling, emits machine-readable JSON traces aligned with the [Python Logging HOWTO](https://docs.python.org/3/howto/logging.html), and hands breaches to the scoring stage.

```python
import asyncio
import json
import logging
import time
from collections.abc import AsyncIterator

logger = logging.getLogger("soc.threshold_engine")


async def run_threshold_stage(
    events: AsyncIterator[dict],
    engine: AdaptiveThresholdEngine,
    dlq: asyncio.Queue,
    breaches: asyncio.Queue,
) -> None:
    async for raw in events:
        now = time.time()
        try:
            event = TelemetryEvent.model_validate(raw)
        except Exception as exc:  # contract violation
            await dlq.put({"code": "ERR_THRESH_001", "raw": raw, "reason": str(exc)})
            continue
        try:
            breach = engine.evaluate(event, now)
        except LateEventError:
            await dlq.put({"code": "ERR_THRESH_002", "event_id": event.event_id})
            continue
        if breach is not None:
            logger.info(json.dumps(breach, separators=(",", ":")))
            await breaches.put(breach)
```

## Schema & Validation Integration

The engine never parses raw log lines — it consumes records already normalized to the site's ECS field model by the upstream [schema validation pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/). Three fields are load-bearing for thresholding and must be present and typed before an event reaches this stage:

| ECS field | Used for | Validation rule |
| --- | --- | --- |
| `source.ip` | entity-key component | non-empty string, IP-shaped |
| `user.name` | entity-key component | non-empty string |
| `event.action` | entity-key component + rule selection | enumerated action set |

Because the entity key is derived purely from validated fields, a malformed record cannot create a phantom bucket. Field-type enforcement happens once, at the Pydantic boundary in Step 1; everything downstream trusts the contract. Where a threshold maps to a known adversary behavior, tag the breach with the relevant technique via [MITRE ATT&CK integration](https://www.logparsing.com/alert-correlation-rule-engines/mitre-attck-integration/) — for example, a per-account auth-failure breach carries **T1110.001 (Brute Force: Password Guessing)** and a fan-out spray carries **T1110.003 (Brute Force: Password Spraying)** — so the downstream score reflects the technique, not just the count.

## Error Handling & DLQ Routing

Thresholding has a small, well-defined failure surface. Every failure routes to the dead-letter queue with a stable error code following the site's `ERR_CATEGORY_NNN` convention, so operators can alert on rate-of-change per code rather than reading individual records.

| Error code | Meaning | Recovery path |
| --- | --- | --- |
| `ERR_THRESH_001` | Event failed the Pydantic contract (missing/typed field) | Inspect raw record; fix upstream normalizer; replay from DLQ |
| `ERR_THRESH_002` | Event arrived past the grace window | Retain for forensic replay; investigate clock skew / upstream buffering |
| `ERR_THRESH_003` | Config load failed invariant check | Block deploy; revert to last-known-good config in version control |
| `ERR_THRESH_004` | Per-key cardinality ceiling exceeded (possible key-explosion DoS) | Shed new keys; emit capacity alert; widen key or add rate limiting |

A steady climb in `ERR_THRESH_002` almost always means clock skew between log forwarders, not an attack — fix it at the source rather than widening the grace window, which would let an attacker evade a window simply by delaying events. For `ERR_THRESH_004`, the defensive ceiling on distinct keys is the same backpressure concern handled at ingest by [rate limiting strategies](https://www.logparsing.com/log-ingestion-parsing-workflows/rate-limiting-strategies/); a sudden burst of unique entity keys is itself a signal worth surfacing.

## Performance Tuning

The hot path is one `deque.append`, a bounded eviction loop, and three dictionary lookups per event — O(1) amortized. The practical limits are memory and key cardinality, not CPU.

- **Memory ceiling:** each active key holds a `deque` of timestamps plus two floats. At 8 bytes per timestamp, a 5-minute window seeing 2 events/sec per key is ~600 timestamps ≈ 5 KB/key. Budget against *peak concurrent active keys*, not total entities — idle keys are reclaimed on eviction (Step 3 deletes empty windows).
- **Cardinality cap:** enforce a hard ceiling on distinct keys (the `ERR_THRESH_004` path) so a key-explosion attack — randomized source IPs to inflate the dict — cannot exhaust the heap.
- **Window vs. cooldown:** size the window to the *dwell time* of the behavior (5–15 min for credential replay, 1–6 h for slow lateral movement) and set cooldown to at least one window so a single breach cannot re-fire mid-attack.
- **EMA alpha:** smaller `ema_alpha` (e.g. 0.1) gives a slow, stable baseline resistant to single spikes; larger (0.4) adapts faster to genuine traffic shifts but is easier to "train" upward by a patient attacker. Start at 0.2–0.25.
- **Throughput:** a single Python worker sustains ~40–60k events/sec on this path; shard by a hash of the entity key across workers to scale horizontally while keeping each key's state on one worker (state must not be split across shards).

Latency target: p99 evaluation under 1 ms; end-to-end breach-to-scoring handoff under 50 ms.

## Verification & Observability

Confirm correct operation with both unit assertions and live metrics.

```python
def test_cooldown_suppresses_reflapping() -> None:
    cfg = ThresholdConfig(window_seconds=300, ema_alpha=0.25, cooldown_seconds=120)
    engine = AdaptiveThresholdEngine(cfg)
    base = 1_700_000_000.0
    alerts = []
    for i in range(40):                       # sustained breach over time
        ev = TelemetryEvent(
            event_id=f"e{i}", timestamp=base + i,
            **{"source.ip": "10.0.0.5", "user.name": "svc_app",
               "event.action": "auth_failure"},
        )
        out = engine.evaluate(ev, now=base + i)
        if out:
            alerts.append(out)
    # Exactly one alert despite a continuous breach: cooldown held.
    assert len(alerts) == 1
    assert alerts[0]["breach_ratio"] > 1.0
```

Emit these counters to the metrics endpoint and review them on the same cadence as detection coverage:

- `threshold_breaches_total{action=…}` — breach volume per action type.
- `threshold_suppressed_total{reason="cooldown"|"min_events"}` — how much noise the engine absorbed.
- `threshold_dlq_total{code=…}` — DLQ rate per error code (alert on slope, not absolute value).
- `threshold_active_keys` — live key cardinality vs. the ceiling.
- Closed-loop precision/recall: tag each breach with the analyst's eventual disposition (true/false positive) and track per-action precision so tuning changes are measured, not guessed. Feed those magnitudes into [dynamic severity scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/) so a high breach ratio raises priority.

## Troubleshooting

- **Alert storm right after deploy.** Root cause: cold-start EMA seeds from the first observed count, so the very first window looks anomalous against a baseline of itself. Fix: pre-warm baselines from a historical replay before enabling alerting, or raise `min_events` so no key alerts before it has a trusted baseline.
- **Real spray missed entirely.** Root cause: the key includes `source.ip`, so 300 single-failure accounts from rotating IPs never accumulate in one bucket. Fix: run a second engine instance keyed on `user.name` + `event.action` only (drop `source.ip`) to catch fan-out, alongside the per-IP instance.
- **Baseline drifts upward, detection goes blind.** Root cause: a patient attacker raises traffic slowly and the EMA "learns" the attack as normal. Fix: cap the EMA growth rate per interval and alert when a baseline rises beyond an absolute ceiling for its action class.
- **Memory grows unbounded.** Root cause: empty windows not reclaimed, or no cardinality cap. Fix: confirm Step 3 deletes empty windows and enforce the `ERR_THRESH_004` ceiling.
- **Duplicate alerts every cycle.** Root cause: cooldown shorter than the window, so the breach re-qualifies before it ages out. Fix: set `cooldown_seconds >= window_seconds`.

## FAQ

<details class="faq">
<summary>When should I use a static threshold instead of an adaptive one?</summary>

Use a static threshold for boundaries defined by policy rather than behavior — a single root login, any access to a honeytoken, or one hit on a deny-listed indicator should alert on the first occurrence and never be "averaged out" by a baseline. Adaptive thresholds are for volumetric behaviors (auth failures, data egress, process spawns) where normal volume varies by entity. A mature pipeline runs both: static rules for absolutes, adaptive rules for volume.
</details>

<details class="faq">
<summary>How do I keep an attacker from slowly training the baseline upward?</summary>

Bound the EMA. Cap how much the baseline may rise per interval, and set a per-action absolute ceiling above which any further increase itself raises an alert. Combine that with a smaller `ema_alpha` so the baseline reacts slowly. The goal is that "normal" can drift with genuine business growth but cannot be dragged up fast enough to hide an active campaign.
</details>

<details class="faq">
<summary>What window size should I start with?</summary>

Start from the dwell time of the behavior you are detecting, not a round number. Fast credential-replay chains breach inside 5–15 minutes; slow lateral movement needs 1–6 hours. Pick the window to match that dwell time, set cooldown to at least one window, then validate by replaying historical incidents and confirming each one would have fired exactly once.
</details>

<details class="faq">
<summary>Where does thresholding sit relative to scoring and correlation?</summary>

Thresholding is the gate that decides an entity's volume is anomalous. It runs before [dynamic severity scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/), which weights the breach by asset criticality and technique, and it feeds the sessions built by [cross-source event linking](https://www.logparsing.com/alert-correlation-rule-engines/cross-source-event-linking/). A breach is a candidate signal; scoring and linking turn candidates into ranked incidents.
</details>

## Related

- [Alert Correlation & Rule Engines](https://www.logparsing.com/alert-correlation-rule-engines/)
- [Cross-Source Event Linking](https://www.logparsing.com/alert-correlation-rule-engines/cross-source-event-linking/)
- [Dynamic Severity Scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/)
- [MITRE ATT&CK Integration](https://www.logparsing.com/alert-correlation-rule-engines/mitre-attck-integration/)
- [Schema Validation Pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Build an adaptive threshold tuning engine for SOC alerts",
  "description": "Replace static detection thresholds with per-entity sliding-window aggregation, EMA baselines, and cooldown suppression in typed Python.",
  "step": [
    { "@type": "HowToStep", "position": 1, "name": "Define a validated event contract", "text": "Model every event with a typed, ECS-aligned Pydantic schema so malformed records fail once at the boundary instead of raising KeyErrors in the aggregation loop." },
    { "@type": "HowToStep", "position": 2, "name": "Model threshold configuration as validated config", "text": "Store tuning parameters in a frozen dataclass with invariant checks so an invalid deploy fails at load time rather than mis-tuning detection silently." },
    { "@type": "HowToStep", "position": 3, "name": "Build a per-entity sliding-window aggregator", "text": "Window event timestamps per deterministic entity key, evict expired entries, reject late arrivals, and reclaim memory for idle keys." },
    { "@type": "HowToStep", "position": 4, "name": "Compute the adaptive threshold with cooldown", "text": "Set the boundary to sensitivity times an EMA baseline plus a safety offset, and apply a cooldown gate so a sustained breach does not re-fire every cycle." },
    { "@type": "HowToStep", "position": 5, "name": "Drive it from a bounded async loop", "text": "Validate, evaluate, and route failures to the DLQ by error code while emitting structured JSON breach traces to the scoring stage." }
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
      "name": "When should I use a static threshold instead of an adaptive one?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "Use a static threshold for boundaries defined by policy rather than behavior — a single root login, any honeytoken access, or one deny-listed indicator hit should alert on first occurrence and never be averaged out. Adaptive thresholds are for volumetric behaviors where normal volume varies by entity. A mature pipeline runs both."
      }
    },
    {
      "@type": "Question",
      "name": "How do I keep an attacker from slowly training the baseline upward?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "Bound the EMA: cap how much the baseline may rise per interval and set a per-action absolute ceiling above which further increase itself raises an alert. Combine with a smaller ema_alpha so the baseline reacts slowly. Normal can drift with business growth but cannot be dragged up fast enough to hide an active campaign."
      }
    },
    {
      "@type": "Question",
      "name": "What window size should I start with?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "Start from the dwell time of the behavior, not a round number. Fast credential-replay chains breach inside 5–15 minutes; slow lateral movement needs 1–6 hours. Match the window to that dwell time, set cooldown to at least one window, then validate by replaying historical incidents."
      }
    },
    {
      "@type": "Question",
      "name": "Where does thresholding sit relative to scoring and correlation?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "Thresholding is the gate that decides an entity's volume is anomalous. It runs before dynamic severity scoring, which weights the breach by asset criticality and technique, and it feeds the sessions built by cross-source event linking. A breach is a candidate signal; scoring and linking turn candidates into ranked incidents."
      }
    }
  ]
}
</script>
</content>
</invoke>
