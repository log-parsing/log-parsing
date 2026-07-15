---
title: "Asset-Criticality-Weighted Severity Scoring for SOC Alerts"
description: "A self-contained Python engine that weights alert severity by asset criticality tier — versioned tier multipliers, business-context lookup, error codes, and DLQ-safe routing for SOC triage."
slug: asset-criticality-weighted-scoring
type: article
breadcrumb: "Asset-Criticality Weighting"
datePublished: 2026-03-24
dateModified: 2026-07-15
---

# Asset-Criticality-Weighted Severity Scoring for SOC Alerts

The same detection on a test VM and on a domain controller are not the same incident, yet a vendor severity tag treats them identically. This guide implements the asset-tier multiplier that injects business context into the score, as one precise technique within [dynamic severity scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/) and the broader [alert correlation rule engines](https://www.logparsing.com/alert-correlation-rule-engines/) pipeline.

## Root-Cause Context

Detection content assigns severity based on the *signature*, before it knows anything about the *asset*. A signature-based "medium" for suspicious PowerShell is a medium whether it fires on an ephemeral CI runner or on the tier-0 identity infrastructure that would let an attacker forge tickets for the whole domain. The business impact — the thing triage actually cares about — lives in an asset inventory that the detection engine never consulted.

The failure this produces is subtle but corrosive: analysts learn that "high" does not reliably mean "important," because a flood of highs on disposable infrastructure trains them to distrust the label. Injecting asset criticality as a multiplier restores the correlation between score and consequence. The multiplier must come from an authoritative, version-controlled tier mapping — not a hard-coded list — so that reclassifying an asset (a test box promoted to production) immediately changes how its alerts are scored, with a full audit trail.

<figure class="diagram">
<svg id="tier-mult" viewBox="0 0 620 250" role="img" aria-labelledby="tier-t tier-d" preserveAspectRatio="xMidYMid meet">
  <title id="tier-t">Asset criticality tiers mapping to severity multipliers</title>
  <desc id="tier-d">Four asset tiers — sandbox, standard, sensitive, and crown-jewel — map to increasing severity multipliers from 0.5 to 2.0. The same base detection severity is multiplied by the tier factor so identical signatures diverge in triage priority according to the business criticality of the affected asset.</desc>
  <style>
    #tier-mult .row{fill:var(--c-surface-2,#eef2f9);stroke:var(--c-border-strong,#b7c2d8);stroke-width:1.4;}
    #tier-mult .crown{fill:var(--c-accent-soft,#fff0e6);stroke:var(--c-accent,#ea580c);stroke-width:1.6;}
    #tier-mult .t{fill:var(--c-text,#0f172a);font-family:var(--font-sans,sans-serif);font-weight:600;font-size:12.5px;}
    #tier-mult .s{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10.5px;}
    #tier-mult .m{fill:var(--c-primary,#2563eb);font-family:var(--font-mono,monospace);font-weight:600;font-size:14px;}
    #tier-mult text{text-anchor:middle;}
  </style>
  <text class="t" x="310" y="22">score = base severity × tier multiplier</text>
  <!-- rows -->
  <rect class="row" x="60" y="40" width="500" height="42" rx="8"/>
  <text class="t" x="150" y="66" text-anchor="start">Sandbox / ephemeral</text>
  <text class="s" x="400" y="66">CI runners · scratch VMs</text>
  <text class="m" x="530" y="67">×0.5</text>
  <rect class="row" x="60" y="90" width="500" height="42" rx="8"/>
  <text class="t" x="150" y="116" text-anchor="start">Standard workload</text>
  <text class="s" x="400" y="116">general endpoints</text>
  <text class="m" x="530" y="117">×1.0</text>
  <rect class="row" x="60" y="140" width="500" height="42" rx="8"/>
  <text class="t" x="150" y="166" text-anchor="start">Sensitive</text>
  <text class="s" x="400" y="166">databases · app servers</text>
  <text class="m" x="530" y="167">×1.5</text>
  <rect class="crown" x="60" y="190" width="500" height="42" rx="8"/>
  <text class="t" x="150" y="216" text-anchor="start">Crown jewel</text>
  <text class="s" x="400" y="216">domain controllers · PKI</text>
  <text class="m" x="530" y="217">×2.0</text>
</svg>
</figure>

## Prerequisites

The implementation targets **Python 3.11+** and uses only the standard library plus `pydantic`. It assumes an authoritative asset inventory keyed by the ECS `host.id`, normalized upstream by [JSON event normalization](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/), and feeds its weighted score to the parent [dynamic severity scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/) engine.

```bash
pip install "pydantic>=2.6,<3.0"
```

## Production-Ready Implementation

The multiplier is looked up from a versioned tier map; an unknown asset defaults to a conservative standard tier and is flagged for inventory reconciliation rather than silently under- or over-scored.

```python
from __future__ import annotations

import logging
from dataclasses import dataclass

from pydantic import BaseModel, Field

logger = logging.getLogger("soc.scoring.asset")

# Versioned tier -> multiplier map (loaded from config in production).
TIER_MULTIPLIERS: dict[str, float] = {
    "sandbox": 0.5,
    "standard": 1.0,
    "sensitive": 1.5,
    "crown_jewel": 2.0,
}
DEFAULT_TIER = "standard"


class ScoredAlert(BaseModel):
    alert_id: str = Field(min_length=1)
    host_id: str = Field(min_length=1)
    base_severity: float = Field(ge=0, le=100)


@dataclass(frozen=True)
class AssetRecord:
    host_id: str
    tier: str


class AssetWeighter:
    def __init__(self, inventory: dict[str, AssetRecord], ceiling: float = 100.0) -> None:
        self._inv = inventory
        self._ceiling = ceiling

    def multiplier_for(self, host_id: str) -> tuple[float, str]:
        record = self._inv.get(host_id)
        if record is None:
            logger.warning("ERR_SCORE_051 unknown asset host=%s -> default", host_id)
            return TIER_MULTIPLIERS[DEFAULT_TIER], DEFAULT_TIER
        mult = TIER_MULTIPLIERS.get(record.tier)
        if mult is None:
            logger.warning("ERR_SCORE_052 unknown tier=%s host=%s", record.tier, host_id)
            return TIER_MULTIPLIERS[DEFAULT_TIER], DEFAULT_TIER
        return mult, record.tier

    def weight(self, alert: ScoredAlert) -> dict:
        mult, tier = self.multiplier_for(alert.host_id)
        weighted = min(self._ceiling, alert.base_severity * mult)
        return {
            "alert_id": alert.alert_id,
            "host_id": alert.host_id,
            "base_severity": alert.base_severity,
            "asset_tier": tier,
            "multiplier": mult,
            "weighted_severity": round(weighted, 2),
        }


if __name__ == "__main__":
    inv = {
        "DC-1": AssetRecord("DC-1", "crown_jewel"),
        "CI-7": AssetRecord("CI-7", "sandbox"),
    }
    w = AssetWeighter(inv)
    dc = w.weight(ScoredAlert(alert_id="a1", host_id="DC-1", base_severity=50))
    ci = w.weight(ScoredAlert(alert_id="a2", host_id="CI-7", base_severity=50))
    assert dc["weighted_severity"] == 100.0   # 50 * 2.0, clamped at ceiling
    assert ci["weighted_severity"] == 25.0    # 50 * 0.5
```

The clamp at the ceiling keeps a crown-jewel multiplier from producing an out-of-range score, and the default-tier fallback ensures an asset missing from inventory is scored conservatively (never silently at zero) while its absence is surfaced as `ERR_SCORE_051` for reconciliation.

## Error-Code Reference

| Code | Meaning | Action |
|------|---------|--------|
| `ERR_SCORE_051` | Asset not found in inventory | Apply default tier; emit metric; reconcile the CMDB |
| `ERR_SCORE_052` | Asset has an unknown tier value | Apply default tier; fix the tier taxonomy |
| `ERR_SCORE_053` | Tier multiplier config failed to load | Fall back to all-1.0 (identity) weighting; alert loudly |
| `ERR_SCORE_054` | Weighted score exceeds ceiling before clamp | Clamp to ceiling; expected for high base × high tier |

## Operational Notes

- **Tiers are config, not code.** Store the tier map and the inventory in version control so reclassifying an asset is a reviewed, audited change that immediately affects scoring.
- **Default conservatively.** An unknown asset should score at the standard tier, never zero — under-scoring an unclassified crown jewel is the dangerous direction.
- **Compose, don't collide.** The asset multiplier is one factor; combine it multiplicatively with the ATT&CK and convergence multipliers in the parent engine, then clamp once, so factors reinforce rather than one dominating.
- **Reconcile drift.** Track the `ERR_SCORE_051` rate; a rising unknown-asset rate means inventory coverage is decaying and scores are increasingly defaulted.

## Verification Checklist

- [ ] Identical base severity on a crown-jewel vs sandbox asset produces clearly separated weighted scores.
- [ ] A crown-jewel multiplier that would exceed the ceiling is clamped, not overflowed.
- [ ] An asset missing from inventory scores at the default tier and emits `ERR_SCORE_051`.
- [ ] An unknown tier value falls back to default and emits `ERR_SCORE_052`.
- [ ] Reclassifying an asset in config changes its scoring on the next alert without a code change.
- [ ] A failed config load falls back to identity weighting rather than crashing the scorer.

## FAQ

<details class="faq">
<summary>Should asset criticality add to or multiply the score?</summary>

Multiply. A multiplier makes asset context compound with the other risk factors the way real risk does — a dangerous technique on a critical asset reinforces — whereas adding a fixed asset bonus lets that term dominate low-severity signals and flattens high-severity ones. Multiplicative weighting, followed by a single clamp to the ceiling, keeps the factors composable and bounded.
</details>

<details class="faq">
<summary>What multiplier should a crown-jewel asset get?</summary>

Enough to reliably float a medium-severity detection on a tier-0 asset above a high-severity detection on a disposable one, but not so much that every crown-jewel alert pins at the ceiling and loses resolution. A ×2.0 top tier against a ×0.5 bottom tier gives a 4× spread, which is usually sufficient; validate by replaying real alerts and confirming the resulting queue order matches analyst intuition.
</details>

## Related

- [Dynamic Severity Scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/)
- [Severity Score Decay Formulas](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/severity-score-decay-formulas/)
- [Threshold Tuning Strategies](https://www.logparsing.com/alert-correlation-rule-engines/threshold-tuning-strategies/)
- [Alert Routing Workflows](https://www.logparsing.com/soar-playbook-automation/alert-routing-workflows/)
- [Alert Correlation & Rule Engines](https://www.logparsing.com/alert-correlation-rule-engines/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Weight SOC alert severity by asset criticality",
  "description": "Inject business context into alert scoring with a versioned asset-tier multiplier applied to base detection severity and clamped to a ceiling.",
  "step": [
    { "@type": "HowToStep", "name": "Maintain a versioned tier map", "text": "Store asset-tier-to-multiplier mappings and the asset inventory in version control so reclassification is reviewed and audited." },
    { "@type": "HowToStep", "name": "Resolve the asset tier", "text": "Look up the affected asset's tier from inventory, defaulting conservatively to standard when unknown and emitting a reconciliation metric." },
    { "@type": "HowToStep", "name": "Apply and clamp the multiplier", "text": "Multiply base severity by the tier factor and clamp to the ceiling so crown-jewel alerts float above disposable-asset alerts without overflowing." },
    { "@type": "HowToStep", "name": "Compose with other factors", "text": "Combine the asset multiplier multiplicatively with technique and convergence factors, clamping once at the end." }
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
      "name": "Should asset criticality add to or multiply the score?",
      "acceptedAnswer": { "@type": "Answer", "text": "Multiply. A multiplier makes asset context compound with other risk factors the way real risk does, whereas a fixed additive bonus dominates low-severity signals and flattens high-severity ones. Multiplicative weighting followed by a single clamp keeps factors composable and bounded." }
    },
    {
      "@type": "Question",
      "name": "What multiplier should a crown-jewel asset get?",
      "acceptedAnswer": { "@type": "Answer", "text": "Enough to float a medium detection on a tier-0 asset above a high detection on a disposable one, without pinning every crown-jewel alert at the ceiling. A ×2.0 top against a ×0.5 bottom gives a 4× spread; validate by replaying real alerts and checking queue order against analyst intuition." }
    }
  ]
}
</script>
