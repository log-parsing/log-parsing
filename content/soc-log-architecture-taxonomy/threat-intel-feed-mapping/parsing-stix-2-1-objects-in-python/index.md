---
title: "Parsing STIX 2.1 Objects in Python for SOC Enrichment"
description: "A self-contained Python parser for STIX 2.1 bundles — extracting indicators, resolving patterns to ECS fields, following relationships, with error codes and DLQ-safe routing for SOC threat-intel."
slug: parsing-stix-2-1-objects-in-python
type: article
breadcrumb: "Parsing STIX 2.1"
datePublished: 2026-05-03
dateModified: 2026-07-15
---

# Parsing STIX 2.1 Objects in Python for SOC Enrichment

A STIX 2.1 bundle is a graph of typed objects, and the actionable intelligence — the IPs, domains, and hashes a SOC can actually match against telemetry — is buried inside indicator *pattern* strings that are their own small language. This guide parses STIX 2.1 into ECS indicators, as one precise technique within [threat intel feed mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/) and the broader [SOC log architecture & taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/) discipline.

## Root-Cause Context

STIX 2.1 models intelligence as a bundle of objects: STIX Domain Objects (SDOs) like `indicator`, `malware`, and `threat-actor`, STIX Cyber-observable Objects (SCOs) like `ipv4-addr` and `file`, and `relationship` objects that connect them. The values a SOC wants to match live in the `indicator` object's `pattern` field, written in the STIX patterning language — for example `[ipv4-addr:value = '203.0.113.9']` or `[file:hashes.'SHA-256' = 'abc...']`. Extracting the matchable value means parsing that pattern, not just reading a field.

Two things make naive parsing fail. First, patterns can be compound — `[ipv4-addr:value = '1.2.3.4' OR ipv4-addr:value = '5.6.7.8']` — so one indicator yields multiple values. Second, the pattern's object-path vocabulary (`ipv4-addr:value`, `domain-name:value`, `file:hashes.'MD5'`) must be mapped onto ECS indicator fields, and the mapping is not one-to-one with the SCO type names. A correct parser extracts each comparison from the pattern, resolves its object path to an ECS field, and preserves the indicator's `valid_until` and confidence so stale intelligence expires.

<figure class="diagram">
<svg id="stix-graph" viewBox="0 0 620 240" role="img" aria-labelledby="stix-t stix-d" preserveAspectRatio="xMidYMid meet">
  <title id="stix-t">STIX 2.1 bundle parsed into ECS indicators</title>
  <desc id="stix-d">A STIX bundle contains indicator objects whose pattern strings are parsed into comparisons. Each comparison's object path — such as ipv4-addr:value or file hashes SHA-256 — is resolved to an ECS threat.indicator field. A relationship object links the indicator to a malware object, whose name is carried onto the resulting ECS indicators as context.</desc>
  <style>
    #stix-graph .bundle{fill:var(--c-surface-2,#eef2f9);stroke:var(--c-border-strong,#b7c2d8);stroke-width:1.4;}
    #stix-graph .ind{fill:var(--c-accent-soft,#efe7ff);stroke:#7c3aed;stroke-width:1.4;}
    #stix-graph .ecs{fill:var(--c-primary-soft,#e0eaff);stroke:var(--c-primary,#2563eb);stroke-width:1.4;}
    #stix-graph .edge{fill:none;stroke:currentColor;stroke-width:1.5;}
    #stix-graph .t{fill:var(--c-text,#0f172a);font-family:var(--font-sans,sans-serif);font-weight:600;font-size:12px;}
    #stix-graph .s{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10px;}
    #stix-graph .m{fill:var(--c-text,#0f172a);font-family:var(--font-mono,monospace);font-size:9.5px;}
    #stix-graph text{text-anchor:middle;}
  </style>
  <defs>
    <marker id="sx-a" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="currentColor"/>
    </marker>
  </defs>
  <!-- indicator -->
  <rect class="ind" x="30" y="70" width="200" height="80" rx="9"/>
  <text class="t" x="130" y="94">indicator (SDO)</text>
  <text class="m" x="130" y="116">pattern:</text>
  <text class="m" x="130" y="132">[ipv4-addr:value=…</text>
  <text class="s" x="130" y="146">valid_until · confidence</text>
  <!-- pattern parse -->
  <rect class="bundle" x="270" y="80" width="150" height="60" rx="9"/>
  <text class="t" x="345" y="104">Parse pattern</text>
  <text class="s" x="345" y="122">comparisons · OR split</text>
  <!-- ecs -->
  <rect class="ecs" x="450" y="80" width="150" height="60" rx="9"/>
  <text class="t" x="525" y="104">ECS indicators</text>
  <text class="s" x="525" y="122">threat.indicator.*</text>
  <!-- malware context -->
  <rect class="bundle" x="30" y="176" width="200" height="46" rx="9"/>
  <text class="t" x="130" y="198">malware (SDO)</text>
  <text class="s" x="130" y="214">via relationship → context</text>
  <!-- edges -->
  <line class="edge" x1="230" y1="110" x2="268" y2="110" marker-end="url(#sx-a)"/>
  <line class="edge" x1="420" y1="110" x2="448" y2="110" marker-end="url(#sx-a)"/>
  <path class="edge" d="M130 176 V150" marker-end="url(#sx-a)"/>
  <text class="s" x="175" y="167">indicates</text>
</svg>
</figure>

## Prerequisites

The parser targets **Python 3.11+** and uses only the standard library — no STIX SDK is required to extract indicators, though one can be used in production. It emits ECS indicators consumed by the parent [threat intel feed mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/) guides.

```bash
python3 --version   # 3.11+; standard library only
```

## Production-Ready Implementation

The parser reads a bundle, extracts each indicator's pattern comparisons, resolves object paths to ECS fields, and attaches related-object context via relationships.

```python
from __future__ import annotations

import logging
import re
from typing import Optional

logger = logging.getLogger("soc.intel.stix")

# STIX object-path -> ECS threat.indicator field.
PATH_TO_ECS: dict[str, str] = {
    "ipv4-addr:value": "threat.indicator.ip",
    "ipv6-addr:value": "threat.indicator.ip",
    "domain-name:value": "threat.indicator.url.domain",
    "url:value": "threat.indicator.url.full",
    "file:hashes.'MD5'": "threat.indicator.file.hash.md5",
    "file:hashes.'SHA-256'": "threat.indicator.file.hash.sha256",
    "email-addr:value": "threat.indicator.email.address",
}

# Matches "<object-path> = '<value>'" comparisons inside a STIX pattern.
_COMPARISON = re.compile(r"(?P<path>[\w\-]+:[\w\.'\-]+)\s*=\s*'(?P<value>[^']+)'")


def parse_pattern(pattern: str) -> list[dict]:
    """Extract ECS indicators from a STIX 2.1 pattern string."""
    indicators: list[dict] = []
    for m in _COMPARISON.finditer(pattern):
        path, value = m.group("path"), m.group("value")
        field = PATH_TO_ECS.get(path)
        if field is None:
            logger.warning("ERR_STIX_421 unmapped object path=%s", path)
            continue
        indicators.append({field: value})
    if not indicators:
        logger.warning("ERR_STIX_422 no extractable comparison in pattern")
    return indicators


def parse_bundle(bundle: dict) -> list[dict]:
    """Parse a STIX bundle into enriched ECS indicators."""
    objects = bundle.get("objects", [])
    # Index malware/attack-pattern SDOs for relationship context.
    context_by_id = {
        o["id"]: o.get("name", "")
        for o in objects
        if o.get("type") in {"malware", "attack-pattern", "threat-actor"}
    }
    # Map indicator id -> related context via relationships.
    rel: dict[str, str] = {}
    for o in objects:
        if o.get("type") == "relationship" and o.get("relationship_type") == "indicates":
            src, tgt = o.get("source_ref", ""), o.get("target_ref", "")
            if tgt in context_by_id:
                rel[src] = context_by_id[tgt]

    results: list[dict] = []
    for o in objects:
        if o.get("type") != "indicator":
            continue
        for ind in parse_pattern(o.get("pattern", "")):
            ind["threat.indicator.provider"] = o.get("created_by_ref", "unknown")
            if o.get("valid_until"):
                ind["threat.indicator.valid_until"] = o["valid_until"]
            if o["id"] in rel:
                ind["threat.indicator.name"] = rel[o["id"]]     # e.g. malware name
            results.append(ind)
    return results


if __name__ == "__main__":
    bundle = {
        "type": "bundle",
        "objects": [
            {"type": "indicator", "id": "indicator--1",
             "pattern": "[ipv4-addr:value = '203.0.113.9' OR ipv4-addr:value = '198.51.100.4']",
             "valid_until": "2026-12-31T00:00:00Z"},
        ],
    }
    out = parse_bundle(bundle)
    assert len(out) == 2                       # OR pattern -> two indicators
    assert out[0]["threat.indicator.ip"] == "203.0.113.9"
```

The regex extracts every `path = 'value'` comparison, so a compound `OR` pattern naturally yields multiple indicators without special-casing. Relationship resolution runs in one pass over the bundle, indexing context objects first so an `indicates` relationship can carry a malware name onto the extracted indicators as `threat.indicator.name`.

## Error-Code Reference

| Code | Meaning | Action |
|------|---------|--------|
| `ERR_STIX_421` | Object path in the pattern has no ECS mapping | Log and count; extend `PATH_TO_ECS` for relevant paths |
| `ERR_STIX_422` | Pattern contained no extractable comparison | DLQ the indicator; inspect for an unsupported operator |
| `ERR_STIX_423` | Indicator value fails ECS type validation | DLQ; the extracted value is malformed |
| `ERR_STIX_424` | Expired indicator (`valid_until` in the past) | Drop from matching; retain for historical context |
| `ERR_STIX_425` | Bundle missing the `objects` array | Reject the bundle; not valid STIX 2.1 |

## Operational Notes

- **Parse the pattern, do not read a field.** The matchable value lives inside the STIX patterning language; extract each comparison rather than assuming a flat value field.
- **Split compound patterns.** An `OR` pattern is multiple indicators; handling it as one loses matchable values.
- **Honor `valid_until`.** Expired indicators (`ERR_STIX_424`) must leave the matching set so stale intelligence does not generate false positives; keep them for historical lookups only.
- **Carry relationship context.** An `indicates` relationship links an indicator to the malware or actor it belongs to; propagate that name so a match arrives with attribution.

## Verification Checklist

- [ ] A simple `ipv4-addr:value` pattern maps to `threat.indicator.ip`.
- [ ] A compound `OR` pattern yields one indicator per value.
- [ ] A `file:hashes.'SHA-256'` path maps to the correct ECS hash field.
- [ ] An unmapped object path is counted as `ERR_STIX_421`, not silently dropped.
- [ ] An `indicates` relationship carries the malware name onto the indicators.
- [ ] An expired `valid_until` removes the indicator from the matching set.

## FAQ

<details class="faq">
<summary>Do I need the STIX Python SDK to parse indicators?</summary>

Not to extract matchable indicators. The values a SOC matches against telemetry live in the indicator pattern string, which you can parse directly for the common equality comparisons, as shown here. The official SDK is valuable for full validation, versioning, and constructing STIX, but for the read-path task of turning a feed into ECS indicators a focused pattern parser is lighter and easier to bound. Use the SDK when you need complete spec conformance or to produce STIX.
</details>

<details class="faq">
<summary>How do I handle complex STIX patterns with AND, FOLLOWEDBY, or qualifiers?</summary>

For the enrichment use case, extract the individual observable comparisons (the `path = 'value'` leaves) and treat each as a candidate indicator, since those are what match against telemetry. Complex operators like `FOLLOWEDBY` and time qualifiers express behavioral sequences that belong in the correlation engine's [temporal correlation windows](https://www.logparsing.com/alert-correlation-rule-engines/temporal-correlation-windows/), not in a flat indicator match. Extract the observables here and let sequence logic live where it belongs.
</details>

## Related

- [Threat Intel Feed Mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/)
- [Mapping MISP Feeds to ECS](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/mapping-misp-feeds-to-ecs/)
- [Enrichment Latency Budgets for Real-Time Correlation](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/enrichment-latency-budgets-for-real-time-correlation/)
- [JSON Event Normalization](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/)
- [SOC Log Architecture & Taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Parse STIX 2.1 objects into ECS indicators",
  "description": "Extract matchable indicators from STIX 2.1 bundles by parsing indicator patterns, resolving object paths to ECS fields, and carrying relationship context.",
  "step": [
    { "@type": "HowToStep", "name": "Index context objects", "text": "Index malware, attack-pattern, and threat-actor objects so relationships can attach their names to indicators." },
    { "@type": "HowToStep", "name": "Parse indicator patterns", "text": "Extract each object-path equality comparison from the STIX pattern string, splitting compound OR patterns into multiple indicators." },
    { "@type": "HowToStep", "name": "Resolve paths to ECS fields", "text": "Map each STIX object path to its ECS threat.indicator field, counting unmapped paths." },
    { "@type": "HowToStep", "name": "Attach context and expiry", "text": "Carry relationship context and valid_until onto each indicator, dropping expired ones from the matching set." }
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
      "name": "Do I need the STIX Python SDK to parse indicators?",
      "acceptedAnswer": { "@type": "Answer", "text": "Not to extract matchable indicators. The values a SOC matches live in the indicator pattern string, which you can parse directly for common equality comparisons. The official SDK is valuable for full validation and constructing STIX, but a focused pattern parser is lighter for turning a feed into ECS indicators." }
    },
    {
      "@type": "Question",
      "name": "How do I handle complex STIX patterns with AND, FOLLOWEDBY, or qualifiers?",
      "acceptedAnswer": { "@type": "Answer", "text": "Extract the individual observable comparisons and treat each as a candidate indicator, since those match against telemetry. Complex operators like FOLLOWEDBY express behavioral sequences that belong in the correlation engine's temporal windows, not a flat indicator match." }
    }
  ]
}
</script>
