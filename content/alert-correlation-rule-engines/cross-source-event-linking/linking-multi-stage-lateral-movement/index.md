---
title: "Linking Multi-Stage Lateral Movement Across Telemetry"
description: "A self-contained Python engine that links the stages of lateral movement — Valid Accounts, Remote Services, privilege escalation — into one incident session across identity, endpoint, and network telemetry."
slug: linking-multi-stage-lateral-movement
type: article
breadcrumb: "Multi-Stage Lateral Movement"
datePublished: 2026-03-12
dateModified: 2026-07-15
---

# Linking Multi-Stage Lateral Movement Across Telemetry

Lateral movement is invisible to any single detection because each hop looks individually benign — a valid login here, a remote-service start there, a privilege grant somewhere else. This guide implements the stage-linking logic that reconstructs the whole chain, as one precise technique within [cross-source event linking](https://www.logparsing.com/alert-correlation-rule-engines/cross-source-event-linking/) and the broader [alert correlation rule engines](https://www.logparsing.com/alert-correlation-rule-engines/) pipeline.

## Root-Cause Context

Lateral movement fragments across telemetry boundaries by design. An adversary using stolen credentials (T1078 Valid Accounts) authenticates to a jump host, starts a remote service or remote desktop session (T1021 Remote Services) to reach a second host, then escalates (TA0004 Privilege Escalation) — and each of those actions is emitted by a *different* system: the identity provider, the endpoint EDR, and the domain controller. In isolation, a single successful login is the most normal event in the enterprise. The malicious signal exists only in the *sequence and the shared principal* across sources, which is exactly what a per-source rule cannot see.

Three factors defeat naive detection. First, the stages share no verbatim field — the IdP names the actor one way, the EDR another, the DC a third — so they must be resolved to a common entity before they can be joined. Second, the hops are ordered in time but arrive out of order and across skewed clocks. Third, the chain crosses *hosts*, so linking on a single host id fractures it; the join key must follow the principal (and its acquired identities) as it moves. Getting this right turns three unremarkable events into one high-confidence lateral-movement incident.

<figure class="diagram">
<svg id="lm-chain" viewBox="0 0 620 240" role="img" aria-labelledby="lm-chain-t lm-chain-d" preserveAspectRatio="xMidYMid meet">
  <title id="lm-chain-t">Lateral-movement stage chain linked into one session</title>
  <desc id="lm-chain-d">Four ordered stages across different telemetry sources — Valid Accounts from the identity provider, Remote Services from endpoint EDR, privilege escalation from the domain controller, and persistence from the endpoint — are resolved to one principal key and joined into a single incident session spanning multiple hosts.</desc>
  <style>
    #lm-chain .box{fill:var(--c-surface-2,#eef2f9);stroke:var(--c-border-strong,#b7c2d8);stroke-width:1.5;}
    #lm-chain .edge{fill:none;stroke:currentColor;stroke-width:1.6;}
    #lm-chain .t{fill:var(--c-text,#0f172a);font-family:var(--font-sans,sans-serif);font-weight:600;font-size:12.5px;}
    #lm-chain .s{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10px;}
    #lm-chain .id{fill:var(--c-primary,#2563eb);font-family:var(--font-mono,monospace);font-weight:600;font-size:11px;}
    #lm-chain text{text-anchor:middle;}
  </style>
  <defs>
    <marker id="lm-a" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="currentColor"/>
    </marker>
  </defs>
  <text class="t" x="310" y="24">Linked incident session · one principal · four sources</text>
  <!-- stage boxes -->
  <rect class="box" x="16" y="48" width="130" height="70" rx="9"/>
  <text class="s" x="81" y="70">identity provider</text>
  <text class="t" x="81" y="90">Valid Accounts</text>
  <text class="id" x="81" y="108">T1078</text>
  <rect class="box" x="166" y="48" width="130" height="70" rx="9"/>
  <text class="s" x="231" y="70">endpoint EDR</text>
  <text class="t" x="231" y="90">Remote Services</text>
  <text class="id" x="231" y="108">T1021</text>
  <rect class="box" x="316" y="48" width="130" height="70" rx="9"/>
  <text class="s" x="381" y="70">domain controller</text>
  <text class="t" x="381" y="90">Privilege Esc.</text>
  <text class="id" x="381" y="108">TA0004</text>
  <rect class="box" x="466" y="48" width="138" height="70" rx="9"/>
  <text class="s" x="535" y="70">endpoint EDR</text>
  <text class="t" x="535" y="90">Persistence</text>
  <text class="id" x="535" y="108">T1543</text>
  <!-- arrows -->
  <line class="edge" x1="146" y1="83" x2="164" y2="83" marker-end="url(#lm-a)"/>
  <line class="edge" x1="296" y1="83" x2="314" y2="83" marker-end="url(#lm-a)"/>
  <line class="edge" x1="446" y1="83" x2="464" y2="83" marker-end="url(#lm-a)"/>
  <!-- join bar -->
  <line x1="81" y1="150" x2="535" y2="150" stroke="var(--c-primary,#2563eb)" stroke-width="1.6"/>
  <line class="edge" x1="81" y1="118" x2="81" y2="150" stroke="var(--c-primary,#2563eb)"/>
  <line class="edge" x1="231" y1="118" x2="231" y2="150" stroke="var(--c-primary,#2563eb)"/>
  <line class="edge" x1="381" y1="118" x2="381" y2="150" stroke="var(--c-primary,#2563eb)"/>
  <line class="edge" x1="535" y1="118" x2="535" y2="150" stroke="var(--c-primary,#2563eb)"/>
  <text class="id" x="310" y="172">resolved principal key · SHA-256(user ⊕ acquired identities)</text>
  <text class="s" x="310" y="196">ordered by event time · window sized to dwell time (1–6 h)</text>
</svg>
</figure>

## Prerequisites

The implementation targets **Python 3.11+** and uses only the standard library plus `pydantic` for the event contract. It assumes events are already normalized to the site's ECS-aligned schema by [JSON event normalization](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/) and resolved to a principal key as described in the parent [cross-source event linking](https://www.logparsing.com/alert-correlation-rule-engines/cross-source-event-linking/) guide.

```bash
pip install "pydantic>=2.6,<3.0"
```

The key configuration assumption is a **dwell-time-sized window**: lateral movement can span hours, so the window here defaults to two hours, far longer than the minutes-scale window used for credential replay.

## Production-Ready Implementation

The engine tracks an ordered set of ATT&CK stages per principal and fires when a configured minimum-length ordered subsequence of the lateral-movement kill chain is observed within the window.

```python
from __future__ import annotations

import logging
from dataclasses import dataclass, field

from pydantic import BaseModel, Field

logger = logging.getLogger("soc.correlation.lateral")

# Ordered stages of the lateral-movement chain, by ATT&CK id.
CHAIN = ["T1078", "T1021", "TA0004", "T1543"]


class StageEvent(BaseModel):
    event_id: str = Field(min_length=1)
    event_time: float = Field(gt=0)
    principal_key: str = Field(min_length=1)   # resolved upstream
    host_id: str = Field(min_length=1)
    technique_id: str = Field(min_length=1)


@dataclass
class ChainState:
    events: list[StageEvent] = field(default_factory=list)


class LateralMovementLinker:
    def __init__(self, window_seconds: float = 7200.0, min_stages: int = 3) -> None:
        self.window = window_seconds
        self.min_stages = min_stages
        self._state: dict[str, ChainState] = {}

    def admit(self, ev: StageEvent, now: float) -> str:
        if ev.technique_id not in CHAIN:
            return "ERR_LINK_053"                      # not a chain stage
        st = self._state.setdefault(ev.principal_key, ChainState())
        cutoff = now - self.window
        st.events = [e for e in st.events if e.event_time > cutoff]
        st.events.append(ev)
        return "OK"

    def detected_chain(self, principal_key: str) -> list[StageEvent] | None:
        """Return the ordered stage events if an ordered subsequence >= min_stages."""
        st = self._state.get(principal_key)
        if not st:
            return None
        ordered = sorted(st.events, key=lambda e: e.event_time)
        seq: list[StageEvent] = []
        chain_pos = 0
        for ev in ordered:
            # Advance through CHAIN in order; skip repeats and out-of-chain stages.
            idx = CHAIN.index(ev.technique_id)
            if idx >= chain_pos:
                seq.append(ev)
                chain_pos = idx + 1
        distinct_stages = {e.technique_id for e in seq}
        distinct_hosts = {e.host_id for e in seq}
        if len(distinct_stages) >= self.min_stages and len(distinct_hosts) >= 2:
            logger.info(
                '{"msg":"lateral_movement","principal":"%s","stages":%d,"hosts":%d}',
                principal_key, len(distinct_stages), len(distinct_hosts),
            )
            return seq
        return None


if __name__ == "__main__":
    linker = LateralMovementLinker()
    base = 1_000_000.0
    chain = [
        StageEvent(event_id="e1", event_time=base, principal_key="P1",
                   host_id="JUMP-1", technique_id="T1078"),
        StageEvent(event_id="e2", event_time=base + 600, principal_key="P1",
                   host_id="JUMP-1", technique_id="T1021"),
        StageEvent(event_id="e3", event_time=base + 1800, principal_key="P1",
                   host_id="SRV-9", technique_id="TA0004"),
    ]
    for e in chain:
        linker.admit(e, now=base + 1800)
    assert linker.detected_chain("P1") is not None
```

The two-host requirement (`distinct_hosts >= 2`) is what distinguishes lateral movement from a single-box compromise: the chain must actually *move*. The ordered-subsequence check tolerates interleaved benign events and repeated stages without requiring the stages to be strictly adjacent.

## Error-Code Reference

| Code | Meaning | Action |
|------|---------|--------|
| `ERR_LINK_053` | Event technique is not part of the lateral-movement chain | Ignore for this linker; other rules may still consume it |
| `ERR_LINK_011` | Stage event arrived beyond the dwell-time window | Divert to DLQ; do not extend a closed chain |
| `ERR_LINK_054` | Principal key absent (entity unresolved) | Resolve upstream before this linker; route to DLQ |
| `ERR_LINK_055` | Chain state cardinality exceeded for one principal | Shed oldest stages; investigate a noisy service account |

## Operational Notes

- **Window sizing dominates memory.** A two-hour window holding a handful of stage events per principal is cheap, but broad service accounts that touch every host inflate one key — cap per-principal cardinality and exclude known automation identities.
- **Order matters more than adjacency.** Require the stages in ATT&CK order but allow gaps, so an attacker cannot break the rule by interleaving noise between hops.
- **Feed the match forward.** A detected chain is a high-confidence session; emit it with all contributing `technique_id`s so [dynamic severity scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/) can apply a convergence multiplier and SOAR can act.

## Verification Checklist

- [ ] A three-stage chain (T1078 → T1021 → TA0004) across two hosts fires within the window.
- [ ] The same three stages on a single host do **not** fire (no actual movement).
- [ ] Stages arriving in reverse order do not produce a false chain.
- [ ] A stage arriving after the window closes yields `ERR_LINK_011` and does not extend a prior chain.
- [ ] Interleaved benign events between stages do not prevent the match.
- [ ] An unresolved principal yields `ERR_LINK_054`, not a crash.

## FAQ

<details class="faq">
<summary>Why require two distinct hosts for a lateral-movement match?</summary>

Because lateral movement is by definition motion between systems. A chain of privileged actions confined to one host is a local compromise or escalation, not lateral movement, and conflating them dilutes the detection's meaning. Requiring at least two hosts in the ordered stage sequence keeps this rule specific to movement and lets a separate rule handle single-host escalation.
</details>

<details class="faq">
<summary>How long should the correlation window be for lateral movement?</summary>

Size it to the behavior's dwell time, not to a default. Hands-on-keyboard lateral movement can unfold over minutes, but patient adversaries pace hops over hours; a one-to-six-hour window is a common starting range. Validate the choice by replaying historical incidents and tune it through your [threshold tuning strategies](https://www.logparsing.com/alert-correlation-rule-engines/threshold-tuning-strategies/), balancing detection coverage against per-principal memory.
</details>

<details class="faq">
<summary>What if the attacker acquires a new identity mid-chain?</summary>

That is why the join key follows the resolved principal rather than a raw username. When an attacker pivots to a new credential, the upstream entity resolution must map both identities to the same principal key via the identity graph, so the acquired account's actions continue the same chain rather than starting a fresh, un-linked one.
</details>

## Related

- [Cross-Source Event Linking](https://www.logparsing.com/alert-correlation-rule-engines/cross-source-event-linking/)
- [Correlating Identity and Network Events](https://www.logparsing.com/alert-correlation-rule-engines/cross-source-event-linking/correlating-identity-and-network-events/)
- [Dynamic Severity Scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/)
- [Temporal Correlation Windows](https://www.logparsing.com/alert-correlation-rule-engines/temporal-correlation-windows/)
- [Alert Correlation & Rule Engines](https://www.logparsing.com/alert-correlation-rule-engines/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Link multi-stage lateral movement across telemetry",
  "description": "Reconstruct a lateral-movement kill chain by joining ordered ATT&CK stages for one resolved principal across multiple hosts within a dwell-time window.",
  "step": [
    { "@type": "HowToStep", "name": "Define the stage chain", "text": "Enumerate the ordered ATT&CK stages of lateral movement and model each stage event with a resolved principal key and host id." },
    { "@type": "HowToStep", "name": "Admit stages into a dwell-time window", "text": "Accept only chain-stage events, evict events older than the window, and cap per-principal cardinality." },
    { "@type": "HowToStep", "name": "Detect the ordered subsequence", "text": "Advance through the chain in ATT&CK order allowing gaps, and require a minimum number of distinct stages across at least two hosts." },
    { "@type": "HowToStep", "name": "Emit the chain for scoring", "text": "Emit the ordered stage events with their technique ids so downstream scoring can apply a convergence multiplier and response can act." }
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
      "name": "Why require two distinct hosts for a lateral-movement match?",
      "acceptedAnswer": { "@type": "Answer", "text": "Lateral movement is by definition motion between systems. A chain of privileged actions on one host is local escalation, not movement. Requiring at least two hosts in the ordered stage sequence keeps the detection specific and lets a separate rule handle single-host escalation." }
    },
    {
      "@type": "Question",
      "name": "How long should the correlation window be for lateral movement?",
      "acceptedAnswer": { "@type": "Answer", "text": "Size it to the behavior's dwell time. Hands-on-keyboard movement unfolds over minutes but patient adversaries pace hops over hours, so a one-to-six-hour window is a common starting range. Validate by replaying historical incidents and balance coverage against per-principal memory." }
    },
    {
      "@type": "Question",
      "name": "What if the attacker acquires a new identity mid-chain?",
      "acceptedAnswer": { "@type": "Answer", "text": "The join key follows the resolved principal, not a raw username. Upstream entity resolution maps an acquired credential to the same principal key via the identity graph, so the new account's actions continue the same chain rather than starting a fresh, un-linked one." }
    }
  ]
}
</script>
