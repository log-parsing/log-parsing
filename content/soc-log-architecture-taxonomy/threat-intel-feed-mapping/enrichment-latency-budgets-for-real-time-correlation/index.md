---
title: "Enrichment Latency Budgets for Real-Time Correlation"
description: "A self-contained Python pattern for bounding threat-intel enrichment latency in real-time SOC correlation — tiered caches, per-lookup deadlines, budget accounting, error codes, and fail-open routing."
slug: enrichment-latency-budgets-for-real-time-correlation
type: article
breadcrumb: "Enrichment Latency Budgets"
datePublished: 2026-04-29
dateModified: 2026-07-15
---

# Enrichment Latency Budgets for Real-Time Correlation

Real-time correlation lives or dies on a latency budget, and threat-intel enrichment is the step most likely to blow it — a single slow feed lookup can add hundreds of milliseconds to every event. This guide builds an enrichment path with an explicit latency budget, as one precise technique within [threat intel feed mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/) and the broader [SOC log architecture & taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/) discipline.

## Root-Cause Context

Correlation that must fire within, say, 500 ms of an event cannot afford to spend 300 ms of that budget waiting on a threat-intel API. Yet the naive enrichment path does exactly that: it calls the feed synchronously per event, with no deadline, so p99 latency is hostage to the slowest external dependency. Under an incident storm — precisely when correlation matters most — the feed's own latency climbs, and enrichment stalls the entire correlation loop behind it.

The fix is to treat latency as a *budget* that is spent and accounted for. Enrichment is served from a tiered cache — an in-process LRU first, a shared Redis cache second, the authoritative feed last — and each tier has a deadline, with the total bounded so enrichment can never consume more than its allotted slice. Crucially, the path is fail-open: if the budget is exhausted before the feed answers, correlation proceeds on whatever was cached, because a decision made 100 ms late on full context is worse than one made on time with partial context.

<figure class="diagram">
<svg id="lat-budget" viewBox="0 0 620 240" role="img" aria-labelledby="lat-t lat-d" preserveAspectRatio="xMidYMid meet">
  <title id="lat-t">Tiered enrichment lookup within a latency budget</title>
  <desc id="lat-d">An event's enrichment lookup consults three tiers in order under a total latency budget: an in-process LRU cache answering in under one millisecond, a shared Redis cache answering in a few milliseconds, and the authoritative threat-intel feed taking tens to hundreds of milliseconds. Each tier has a deadline, and if the budget is exhausted the path fails open and correlation proceeds on the best cached answer.</desc>
  <style>
    #lat-budget .t1{fill:var(--c-accent-soft,#dcfce7);stroke:#16a34a;stroke-width:1.4;}
    #lat-budget .t2{fill:var(--c-primary-soft,#e0eaff);stroke:var(--c-primary,#2563eb);stroke-width:1.4;}
    #lat-budget .t3{fill:var(--c-surface,#fff7ed);stroke:var(--c-accent,#ea580c);stroke-width:1.4;}
    #lat-budget .edge{fill:none;stroke:currentColor;stroke-width:1.6;}
    #lat-budget .t{fill:var(--c-text,#0f172a);font-family:var(--font-sans,sans-serif);font-weight:600;font-size:12.5px;}
    #lat-budget .s{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10.5px;}
    #lat-budget .lbl{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10.5px;font-weight:600;}
    #lat-budget .lbg{fill:var(--c-bg,#f6f8fc);}
    #lat-budget text{text-anchor:middle;}
  </style>
  <defs>
    <marker id="lb-a" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="currentColor"/>
    </marker>
  </defs>
  <text class="t" x="310" y="24">Total budget ≈ 50 ms · fail open on exhaustion</text>
  <!-- tiers -->
  <rect class="t1" x="30" y="70" width="160" height="70" rx="9"/>
  <text class="t" x="110" y="98">L1 · in-process LRU</text>
  <text class="s" x="110" y="116">&lt; 1 ms</text>
  <text class="s" x="110" y="131">hottest indicators</text>
  <rect class="t2" x="230" y="70" width="160" height="70" rx="9"/>
  <text class="t" x="310" y="98">L2 · Redis cache</text>
  <text class="s" x="310" y="116">2–5 ms</text>
  <text class="s" x="310" y="131">shared across workers</text>
  <rect class="t3" x="430" y="70" width="160" height="70" rx="9"/>
  <text class="t" x="510" y="98">L3 · feed API</text>
  <text class="s" x="510" y="116">20–200 ms</text>
  <text class="s" x="510" y="131">authoritative · deadline</text>
  <!-- miss arrows -->
  <line class="edge" x1="190" y1="105" x2="228" y2="105" marker-end="url(#lb-a)"/>
  <line class="edge" x1="390" y1="105" x2="428" y2="105" marker-end="url(#lb-a)"/>
  <rect class="lbg" x="192" y="86" width="36" height="15"/>
  <text class="lbl" x="210" y="98">miss</text>
  <rect class="lbg" x="392" y="86" width="36" height="15"/>
  <text class="lbl" x="410" y="98">miss</text>
  <!-- fail open -->
  <text class="s" x="310" y="180" fill="#ea580c">budget exhausted → proceed on best cached answer (fail open)</text>
  <text class="s" x="310" y="206">populate L1/L2 asynchronously after a feed hit</text>
</svg>
</figure>

## Prerequisites

The pattern targets **Python 3.11+** with async caching. It uses `redis` for the shared tier and the standard library elsewhere, and plugs into the parent [threat intel feed mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/) guides.

```bash
pip install "redis>=5.0,<6.0"
```

## Production-Ready Implementation

The lookup walks the tiers under a shared deadline, returning the best answer available when the budget is spent and back-filling the faster tiers asynchronously after a feed hit.

```python
from __future__ import annotations

import asyncio
import logging
import time
from collections import OrderedDict
from typing import Awaitable, Callable, Optional

logger = logging.getLogger("soc.intel.latency")


class LruCache:
    def __init__(self, capacity: int = 100_000) -> None:
        self._d: OrderedDict[str, dict] = OrderedDict()
        self._cap = capacity

    def get(self, key: str) -> Optional[dict]:
        if key not in self._d:
            return None
        self._d.move_to_end(key)
        return self._d[key]

    def put(self, key: str, value: dict) -> None:
        self._d[key] = value
        self._d.move_to_end(key)
        if len(self._d) > self._cap:
            self._d.popitem(last=False)


class BudgetedEnricher:
    def __init__(
        self, l1: LruCache,
        l2_get: Callable[[str], Awaitable[Optional[dict]]],
        feed_get: Callable[[str], Awaitable[Optional[dict]]],
        budget_ms: float = 50.0,
    ) -> None:
        self._l1 = l1
        self._l2_get = l2_get
        self._feed_get = feed_get
        self._budget = budget_ms / 1000.0

    async def enrich(self, indicator: str) -> tuple[Optional[dict], str]:
        """Return (verdict, tier). Fail open when the budget is exhausted."""
        start = time.perf_counter()

        hit = self._l1.get(indicator)
        if hit is not None:
            return hit, "L1"

        remaining = self._budget - (time.perf_counter() - start)
        try:
            hit = await asyncio.wait_for(self._l2_get(indicator), max(remaining, 0.001))
        except asyncio.TimeoutError:
            hit = None
        if hit is not None:
            self._l1.put(indicator, hit)
            return hit, "L2"

        remaining = self._budget - (time.perf_counter() - start)
        if remaining <= 0:
            logger.info("ERR_INTEL_411 budget exhausted indicator=%s", indicator)
            return None, "budget_exhausted"        # fail open, no verdict
        try:
            verdict = await asyncio.wait_for(self._feed_get(indicator), remaining)
        except asyncio.TimeoutError:
            logger.info("ERR_INTEL_412 feed deadline indicator=%s", indicator)
            return None, "feed_timeout"            # fail open
        if verdict is not None:
            self._l1.put(indicator, verdict)       # back-fill fast tier
        return verdict, "L3"


async def _demo() -> None:
    l1 = LruCache()
    async def l2(_k: str) -> Optional[dict]:
        return None
    async def feed(_k: str) -> Optional[dict]:
        await asyncio.sleep(0.01)
        return {"verdict": "malicious"}
    enricher = BudgetedEnricher(l1, l2, feed, budget_ms=50)
    verdict, tier = await enricher.enrich("203.0.113.9")
    assert verdict["verdict"] == "malicious" and tier == "L3"
    verdict2, tier2 = await enricher.enrich("203.0.113.9")
    assert tier2 == "L1"                            # back-filled, now instant


if __name__ == "__main__":
    asyncio.run(_demo())
```

The budget is measured once and decremented across tiers, so the feed lookup only gets whatever time remains after the caches — it can never blow the total. A feed hit back-fills L1 immediately, so the second lookup of a hot indicator is sub-millisecond, which is what keeps steady-state enrichment far under budget.

## Error-Code Reference

| Code | Meaning | Action |
|------|---------|--------|
| `ERR_INTEL_411` | Latency budget exhausted before the feed tier | Fail open; proceed on cached context; alert if the rate is high |
| `ERR_INTEL_412` | Feed lookup exceeded its remaining deadline | Fail open; the feed is slow — check its health |
| `ERR_INTEL_413` | L2 (Redis) cache unreachable | Skip L2; go straight to feed within remaining budget; alert |
| `ERR_INTEL_414` | Feed circuit breaker open | Serve cache-only until the breaker closes |

## Operational Notes

- **Spend the budget, do not exceed it.** Decrement one total budget across tiers so the slow feed only ever gets the time left after the caches.
- **Fail open on exhaustion.** A correlation decision made on time with partial context beats a late decision with full context; never let enrichment stall the loop.
- **Back-fill the fast tiers asynchronously.** After a feed hit, populate L1 and L2 so the next lookup of that indicator is instant — this is what keeps steady-state latency low.
- **Circuit-break a slow feed.** When the feed's latency or error rate crosses a threshold, open a breaker and serve cache-only, so one degraded feed cannot drag every event's enrichment.

## Verification Checklist

- [ ] A cold indicator resolves via the feed within the total budget.
- [ ] The same indicator resolves from L1 on the next lookup (back-fill works).
- [ ] Budget exhaustion returns no verdict and fails open (`ERR_INTEL_411`), never blocks.
- [ ] A slow feed hits its remaining-time deadline and fails open (`ERR_INTEL_412`).
- [ ] An L2 outage falls through to the feed without exceeding the budget.
- [ ] Steady-state p99 enrichment latency stays well under the budget.

## FAQ

<details class="faq">
<summary>What happens to correlation when the intel feed is slow?</summary>

Correlation proceeds anyway. The enrichment path is budgeted and fail-open: if the caches miss and the feed cannot answer within the remaining budget, the lookup returns no verdict and correlation fires on the base signal plus whatever context was cached. A slow feed degrades enrichment *coverage* for the affected events but never stalls the real-time loop, which is the only acceptable behavior when latency has a hard deadline.
</details>

<details class="faq">
<summary>How big should the enrichment latency budget be?</summary>

Size it as a fraction of the correlation deadline — commonly 10–20% — so enrichment cannot dominate the end-to-end latency. If correlation must fire within 500 ms, a 50 ms enrichment budget leaves ample room for the rest of the pipeline. Then size the tier deadlines within it: near-instant for L1, single-digit milliseconds for L2, and the remainder for the feed. Measure steady-state p99 and adjust so cache hits keep you comfortably under budget.
</details>

## Related

- [Threat Intel Feed Mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/)
- [Mapping MISP Feeds to ECS](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/mapping-misp-feeds-to-ecs/)
- [Case Enrichment Pipelines](https://www.logparsing.com/soar-playbook-automation/case-enrichment-pipelines/)
- [Async Log Batching](https://www.logparsing.com/log-ingestion-parsing-workflows/async-log-batching/)
- [SOC Log Architecture & Taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Bound threat-intel enrichment with a latency budget",
  "description": "Serve real-time enrichment from tiered caches under a total latency budget that fails open when exhausted so correlation never stalls.",
  "step": [
    { "@type": "HowToStep", "name": "Tier the enrichment lookup", "text": "Consult an in-process LRU, then a shared cache, then the authoritative feed, in increasing latency order." },
    { "@type": "HowToStep", "name": "Spend a single total budget", "text": "Measure and decrement one latency budget across the tiers so the slow feed only gets the time remaining after caches." },
    { "@type": "HowToStep", "name": "Fail open on exhaustion", "text": "Return the best cached answer and let correlation proceed when the budget or feed deadline is hit." },
    { "@type": "HowToStep", "name": "Back-fill and circuit-break", "text": "Populate the fast tiers after a feed hit and open a circuit breaker when the feed degrades to serve cache-only." }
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
      "name": "What happens to correlation when the intel feed is slow?",
      "acceptedAnswer": { "@type": "Answer", "text": "Correlation proceeds anyway. The budgeted, fail-open path returns no verdict when the caches miss and the feed cannot answer in the remaining budget, so correlation fires on the base signal plus cached context. A slow feed degrades enrichment coverage but never stalls the real-time loop." }
    },
    {
      "@type": "Question",
      "name": "How big should the enrichment latency budget be?",
      "acceptedAnswer": { "@type": "Answer", "text": "Size it as roughly 10–20% of the correlation deadline so enrichment cannot dominate latency. For a 500 ms correlation deadline, a 50 ms enrichment budget is ample. Then size tier deadlines within it — near-instant L1, single-digit-ms L2, the remainder for the feed — and tune against steady-state p99." }
    }
  ]
}
</script>
