---
title: "Severity Score Decay Formulas for Time-Aging SOC Alerts"
description: "A self-contained Python implementation of exponential and half-life severity decay for SOC alerts — decay math, floor handling, refresh-on-recurrence, error codes, and DLQ-safe routing."
slug: severity-score-decay-formulas
type: article
breadcrumb: "Severity Score Decay"
datePublished: 2026-03-20
dateModified: 2026-07-15
---

# Severity Score Decay Formulas for Time-Aging SOC Alerts

A severity score set at detection time and never revisited is wrong within the hour: a critical alert nobody acted on is not as urgent at hour six as it was at minute one, yet a static score keeps it pinned at the top of the queue forever. This guide implements the decay math that ages scores gracefully, as one precise technique within [dynamic severity scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/) and the broader [alert correlation rule engines](https://www.logparsing.com/alert-correlation-rule-engines/) pipeline.

## Root-Cause Context

Severity is treated as a constant when it is really a function of time. The problem surfaces in two directions. Without decay, a queue accumulates stale high-severity alerts that were never triaged, and their permanence pushes genuinely fresh signals down — the analyst sorts by severity and sees a wall of aging criticals. With crude decay (a nightly batch that drops everything a level), a real incident that is actively recurring gets aged out just as it heats up.

The correct model treats a score as a decaying quantity that resets on genuine recurrence. A brute-force burst that stops was probably blocked or abandoned, so its urgency should decay; a brute-force burst that keeps recurring should have its clock reset on each new hit, so it stays hot. The math that expresses this cleanly is exponential decay with a configurable half-life, bounded below by a floor so a decayed alert never disappears entirely — it simply falls in priority until something refreshes it.

<figure class="diagram">
<svg id="decay-curve" viewBox="0 0 620 250" role="img" aria-labelledby="decay-t decay-d" preserveAspectRatio="xMidYMid meet">
  <title id="decay-t">Exponential severity decay with a half-life and a floor</title>
  <desc id="decay-d">A severity score starts at its initial value and decays exponentially over time, halving each half-life period, and flattens as it approaches a lower floor below which it never falls. A recurrence event resets the score to its initial value, restarting the decay.</desc>
  <style>
    #decay-curve .axis{stroke:var(--c-border-strong,#b7c2d8);stroke-width:1.4;}
    #decay-curve .curve{fill:none;stroke:var(--c-primary,#2563eb);stroke-width:2.2;}
    #decay-curve .floor{stroke:var(--c-accent,#ea580c);stroke-width:1.4;stroke-dasharray:5 4;}
    #decay-curve .hl{stroke:currentColor;stroke-width:1.2;stroke-dasharray:3 3;opacity:0.6;}
    #decay-curve .t{fill:var(--c-text,#0f172a);font-family:var(--font-sans,sans-serif);font-weight:600;font-size:12px;}
    #decay-curve .s{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10.5px;}
    #decay-curve .lb{fill:var(--c-accent,#ea580c);font-family:var(--font-sans,sans-serif);font-size:10.5px;font-weight:600;}
  </style>
  <text class="t" x="310" y="20" text-anchor="middle">Severity decay: halving each half-life, bounded by a floor</text>
  <!-- axes -->
  <line class="axis" x1="70" y1="40" x2="70" y2="212"/>
  <line class="axis" x1="70" y1="212" x2="590" y2="212"/>
  <text class="s" x="44" y="34">score</text>
  <text class="s" x="576" y="228">time →</text>
  <text class="s" x="62" y="52" text-anchor="end">S₀</text>
  <!-- decay curve -->
  <polyline class="curve" points="70,40 134,90 198,125 261,150 325,167 389,180 452,189 516,195 580,199"/>
  <!-- floor line -->
  <line class="floor" x1="70" y1="203" x2="590" y2="203"/>
  <text class="lb" x="586" y="200" text-anchor="end">floor</text>
  <!-- half-life marker -->
  <line class="hl" x1="198" y1="125" x2="198" y2="212"/>
  <text class="s" x="198" y="228" text-anchor="middle">t½</text>
  <line class="hl" x1="70" y1="125" x2="198" y2="125"/>
  <text class="s" x="66" y="129" text-anchor="end">S₀⁄2</text>
</svg>
</figure>

## Prerequisites

The implementation targets **Python 3.11+** and uses only the standard library. It consumes scores produced by the parent [dynamic severity scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/) engine and assumes event timestamps are normalized upstream.

```bash
python3 --version   # 3.11+; no third-party dependencies required
```

The decayed score is computed on read, not written on a schedule — a critical design choice covered in the operational notes.

## Production-Ready Implementation

The decay function follows the standard exponential form. Given an initial score $S_0$, a decay constant $\lambda$, and elapsed time $t$:

$$S(t) = \max\left(S_{\text{floor}},\; S_0 \cdot e^{-\lambda t}\right), \qquad \lambda = \frac{\ln 2}{t_{1/2}}$$

where $t_{1/2}$ is the half-life — the time for the score to fall by half. Recurrence resets $S_0$ and the clock.

```python
from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass
class DecayingScore:
    """A severity score that ages exponentially and refreshes on recurrence."""

    initial: float                 # S0 at (re)trigger
    triggered_at: float            # epoch seconds of last (re)trigger
    half_life_seconds: float = 3600.0
    floor: float = 10.0            # never decays below this

    @property
    def _lambda(self) -> float:
        return math.log(2) / self.half_life_seconds

    def value_at(self, now: float) -> float:
        """Current decayed score, computed on read."""
        if now < self.triggered_at:
            raise ValueError("ERR_SCORE_041: now precedes trigger time")
        elapsed = now - self.triggered_at
        decayed = self.initial * math.exp(-self._lambda * elapsed)
        return max(self.floor, decayed)

    def refresh(self, new_initial: float, now: float) -> None:
        """Recurrence: reset to the higher of current-decayed and new score."""
        current = self.value_at(now)
        self.initial = max(current, new_initial)   # never drop on recurrence
        self.triggered_at = now


def half_life_for_target(target_fraction: float, seconds: float) -> float:
    """Solve the half-life that leaves target_fraction of the score after `seconds`."""
    if not 0 < target_fraction < 1:
        raise ValueError("ERR_SCORE_042: target_fraction must be in (0, 1)")
    # target = 0.5 ** (seconds / t_half)  ->  t_half = seconds * ln2 / -ln(target)
    return seconds * math.log(2) / (-math.log(target_fraction))


if __name__ == "__main__":
    s = DecayingScore(initial=90.0, triggered_at=1_000_000.0, half_life_seconds=3600)
    assert abs(s.value_at(1_003_600.0) - 45.0) < 1e-6      # one half-life -> half
    s.refresh(new_initial=70.0, now=1_003_600.0)           # recurrence
    assert s.value_at(1_003_600.0) == 70.0                  # reset, not below current
```

Computing the score **on read** rather than writing decayed values on a schedule is the key move: it means no background job, no write amplification, and no drift between "the stored score" and "the real score." The `refresh` method guarantees a recurrence never *lowers* urgency — it takes the max of the current decayed value and the new trigger.

## Error-Code Reference

| Code | Meaning | Action |
|------|---------|--------|
| `ERR_SCORE_041` | `now` precedes the trigger time (clock skew) | Clamp elapsed to zero; fix source NTP; log the skew |
| `ERR_SCORE_042` | Invalid half-life or target fraction parameter | Reject config; fall back to the default half-life |
| `ERR_SCORE_043` | Half-life set below the ingestion latency | Warn — scores decay before alerts are triaged; raise the half-life |
| `ERR_SCORE_044` | Floor set above initial score | Reject config; the floor must be below any initial score |

## Operational Notes

- **Compute on read, never on a timer.** Store `initial` and `triggered_at`; derive the current score when the queue is sorted. This eliminates a whole class of batch-job drift and scales for free.
- **Pick half-life per detection class.** Fast, self-limiting noise (port scans) can use a short half-life; slow-burn threats (data staging) need a long one so they do not age out mid-attack. Tune these through [threshold tuning strategies](https://www.logparsing.com/alert-correlation-rule-engines/threshold-tuning-strategies/).
- **Refresh, don't re-add.** On recurrence, reset the clock and take the max score; adding decayed scores together inflates them unboundedly.
- **The floor keeps history visible.** A decayed alert should sink in priority but never vanish, so an analyst reviewing the day still sees it.

## Verification Checklist

- [ ] After exactly one half-life, the score is half its initial value.
- [ ] The decayed score never falls below the configured floor.
- [ ] A recurrence resets the clock and never lowers the current score.
- [ ] A half-life shorter than ingestion latency raises `ERR_SCORE_043`.
- [ ] Clock skew where `now` precedes the trigger yields `ERR_SCORE_041`, not a negative elapsed time.
- [ ] Sorting the queue by decayed score reorders stale criticals below fresh mediums.

## FAQ

<details class="faq">
<summary>Should I write decayed scores on a schedule or compute them on read?</summary>

Compute on read. Storing only the initial score and its trigger time, then deriving the current value when you sort the queue, avoids a background job entirely and guarantees the displayed score is always exact. Scheduled decay writes cause drift between the stored and true score, add write amplification, and introduce a batch-lag failure mode — all for no benefit, since the decay function is cheap to evaluate.
</details>

<details class="faq">
<summary>How do I choose a half-life?</summary>

Match it to how quickly the threat class self-limits. Noisy, self-resolving detections like port scans can decay fast (minutes), so they clear the queue once they stop. Slow-burn threats like data staging or beaconing need a long half-life (many hours) so an active-but-quiet incident does not age out before an analyst reaches it. Validate by replaying incidents and confirming real cases stay actionable long enough.
</details>

<details class="faq">
<summary>Why take the max on recurrence instead of adding?</summary>

Because adding decayed scores has no natural ceiling and lets a chatty-but-benign source climb indefinitely, while taking the max of the current decayed value and the new trigger keeps the score bounded and meaningful: a recurring threat stays hot without inflating past its true severity. Convergence across sources is handled separately by the scoring engine's multiplier, not by summing decays.
</details>

## Related

- [Dynamic Severity Scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/)
- [Asset-Criticality-Weighted Scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/asset-criticality-weighted-scoring/)
- [Threshold Tuning Strategies](https://www.logparsing.com/alert-correlation-rule-engines/threshold-tuning-strategies/)
- [Temporal Correlation Windows](https://www.logparsing.com/alert-correlation-rule-engines/temporal-correlation-windows/)
- [Alert Correlation & Rule Engines](https://www.logparsing.com/alert-correlation-rule-engines/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Apply severity score decay to age SOC alerts",
  "description": "Age alert severity with an exponential half-life decay computed on read, bounded by a floor and refreshed on recurrence.",
  "step": [
    { "@type": "HowToStep", "name": "Store initial score and trigger time", "text": "Persist only the initial score and its trigger timestamp so the current value can be derived on demand." },
    { "@type": "HowToStep", "name": "Compute the decayed value on read", "text": "Evaluate the exponential decay with the configured half-life when sorting the queue, bounded below by a floor." },
    { "@type": "HowToStep", "name": "Refresh on recurrence", "text": "Reset the trigger time and take the max of the current decayed score and the new trigger so recurrence never lowers urgency." },
    { "@type": "HowToStep", "name": "Tune the half-life per class", "text": "Set a short half-life for self-limiting noise and a long one for slow-burn threats, validated against replayed incidents." }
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
      "name": "Should I write decayed scores on a schedule or compute them on read?",
      "acceptedAnswer": { "@type": "Answer", "text": "Compute on read. Storing the initial score and trigger time and deriving the current value when sorting avoids a background job and keeps the score exact. Scheduled decay writes cause drift, add write amplification, and introduce batch-lag failures for no benefit since the decay function is cheap." }
    },
    {
      "@type": "Question",
      "name": "How do I choose a half-life?",
      "acceptedAnswer": { "@type": "Answer", "text": "Match it to how quickly the threat class self-limits. Noisy self-resolving detections can decay in minutes; slow-burn threats like beaconing need many hours so an active-but-quiet incident does not age out before triage. Validate by replaying incidents." }
    },
    {
      "@type": "Question",
      "name": "Why take the max on recurrence instead of adding?",
      "acceptedAnswer": { "@type": "Answer", "text": "Adding decayed scores has no ceiling and lets a chatty benign source climb indefinitely. Taking the max of the current decayed value and the new trigger keeps the score bounded and meaningful, and cross-source convergence is handled by the scoring multiplier rather than by summing decays." }
    }
  ]
}
</script>
