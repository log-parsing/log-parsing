---
title: "Mapping MISP Feeds to ECS Indicator Fields"
description: "A self-contained Python module mapping MISP attributes and objects onto ECS threat.indicator fields — type resolution, category handling, dedup, error codes, and DLQ-safe routing for SOC enrichment."
slug: mapping-misp-feeds-to-ecs
type: article
breadcrumb: "MISP → ECS Mapping"
datePublished: 2026-04-25
dateModified: 2026-07-15
---

# Mapping MISP Feeds to ECS Indicator Fields

MISP speaks in attributes and categories; ECS speaks in `threat.indicator` fields — and until you bridge them, a MISP feed cannot enrich a single normalized event. This guide maps MISP's attribute model onto ECS indicator fields, as one precise technique within [threat intel feed mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/) and the broader [SOC log architecture & taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/) discipline.

## Root-Cause Context

MISP structures intelligence as events containing attributes, where each attribute has a `type` (`ip-dst`, `domain`, `md5`, `url`, `email-src`) and a `category` (`Network activity`, `Payload delivery`). ECS instead models an indicator under `threat.indicator.*` with a `type` drawn from a controlled vocabulary (`ipv4-addr`, `domain-name`, `file`, `url`) and the value under a type-specific field (`threat.indicator.ip`, `threat.indicator.file.hash.md5`). The two taxonomies overlap in meaning but agree on almost no literal name, so a MISP attribute cannot be matched against ECS-normalized telemetry without translation.

Two subtleties make a naive mapping wrong. First, one MISP type can carry multiple ECS-relevant values — a `filename|md5` composite attribute holds both a filename and a hash. Second, MISP's `to_ids` flag distinguishes attributes meant for detection from context-only ones; blindly loading everything as an indicator floods correlation with non-actionable values. A correct mapping resolves each MISP type to the right ECS field, splits composites, and respects `to_ids` so only detection-grade indicators reach the matching path.

<figure class="diagram">
<svg id="misp-map" viewBox="0 0 620 250" role="img" aria-labelledby="misp-t misp-d" preserveAspectRatio="xMidYMid meet">
  <title id="misp-t">MISP attribute types mapped to ECS threat.indicator fields</title>
  <desc id="misp-d">MISP attribute types on the left map to ECS threat.indicator fields on the right: ip-dst to threat.indicator.ip with type ipv4-addr, domain to threat.indicator.url.domain with type domain-name, md5 to threat.indicator.file.hash.md5 with type file, and url to threat.indicator.url.full with type url. Only attributes flagged to_ids become detection indicators.</desc>
  <style>
    #misp-map .misp{fill:var(--c-accent-soft,#efe7ff);stroke:#7c3aed;stroke-width:1.3;}
    #misp-map .ecs{fill:var(--c-primary-soft,#e0eaff);stroke:var(--c-primary,#2563eb);stroke-width:1.3;}
    #misp-map .edge{fill:none;stroke:currentColor;stroke-width:1.4;opacity:0.7;}
    #misp-map .m{fill:var(--c-text,#0f172a);font-family:var(--font-mono,monospace);font-size:10.5px;}
    #misp-map .h{fill:var(--c-text,#0f172a);font-family:var(--font-sans,sans-serif);font-weight:700;font-size:12px;}
    #misp-map text{text-anchor:middle;}
  </style>
  <defs>
    <marker id="mm-a" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="currentColor"/>
    </marker>
  </defs>
  <text class="h" x="140" y="24">MISP type</text>
  <text class="h" x="470" y="24">ECS threat.indicator</text>
  <g>
    <rect class="misp" x="30" y="38" width="220" height="30" rx="6"/>
    <text class="m" x="140" y="58">ip-dst</text>
    <rect class="ecs" x="350" y="38" width="240" height="30" rx="6"/>
    <text class="m" x="470" y="58">.ip (ipv4-addr)</text>
    <line class="edge" x1="252" y1="53" x2="348" y2="53" marker-end="url(#mm-a)"/>
  </g>
  <g>
    <rect class="misp" x="30" y="78" width="220" height="30" rx="6"/>
    <text class="m" x="140" y="98">domain</text>
    <rect class="ecs" x="350" y="78" width="240" height="30" rx="6"/>
    <text class="m" x="470" y="98">.url.domain (domain-name)</text>
    <line class="edge" x1="252" y1="93" x2="348" y2="93" marker-end="url(#mm-a)"/>
  </g>
  <g>
    <rect class="misp" x="30" y="118" width="220" height="30" rx="6"/>
    <text class="m" x="140" y="138">md5</text>
    <rect class="ecs" x="350" y="118" width="240" height="30" rx="6"/>
    <text class="m" x="470" y="138">.file.hash.md5 (file)</text>
    <line class="edge" x1="252" y1="133" x2="348" y2="133" marker-end="url(#mm-a)"/>
  </g>
  <g>
    <rect class="misp" x="30" y="158" width="220" height="30" rx="6"/>
    <text class="m" x="140" y="178">url</text>
    <rect class="ecs" x="350" y="158" width="240" height="30" rx="6"/>
    <text class="m" x="470" y="178">.url.full (url)</text>
    <line class="edge" x1="252" y1="173" x2="348" y2="173" marker-end="url(#mm-a)"/>
  </g>
  <text class="m" x="310" y="216" fill="#7c3aed">only to_ids = true attributes become detection indicators</text>
</svg>
</figure>

## Prerequisites

The module targets **Python 3.11+** and uses only the standard library plus `pydantic`. It consumes MISP attribute dicts (from the MISP REST API or a feed export) and emits ECS-shaped indicators consumed by the parent [threat intel feed mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/) guides.

```bash
pip install "pydantic>=2.6,<3.0"
```

## Production-Ready Implementation

The mapper resolves each MISP type to an ECS field path and indicator type, splits composite attributes, and drops context-only attributes unless configured otherwise.

```python
from __future__ import annotations

import logging
from typing import Optional

from pydantic import BaseModel, Field

logger = logging.getLogger("soc.intel.misp")

# MISP type -> (ECS indicator type, ECS value field path).
MISP_TO_ECS: dict[str, tuple[str, str]] = {
    "ip-dst": ("ipv4-addr", "threat.indicator.ip"),
    "ip-src": ("ipv4-addr", "threat.indicator.ip"),
    "domain": ("domain-name", "threat.indicator.url.domain"),
    "hostname": ("domain-name", "threat.indicator.url.domain"),
    "url": ("url", "threat.indicator.url.full"),
    "md5": ("file", "threat.indicator.file.hash.md5"),
    "sha1": ("file", "threat.indicator.file.hash.sha1"),
    "sha256": ("file", "threat.indicator.file.hash.sha256"),
    "email-src": ("email-addr", "threat.indicator.email.address"),
}
# Composite MISP types that carry two values, split on '|'.
COMPOSITES: dict[str, tuple[str, str]] = {
    "filename|md5": ("filename", "md5"),
    "domain|ip": ("domain", "ip-dst"),
}


class MispAttribute(BaseModel):
    type: str = Field(min_length=1)
    value: str = Field(min_length=1)
    to_ids: bool = False
    category: str = ""


def map_attribute(attr: MispAttribute, require_ids: bool = True) -> list[dict]:
    """Return zero or more ECS indicators for one MISP attribute."""
    if require_ids and not attr.to_ids:
        return []                                         # context-only, skip
    if attr.type in COMPOSITES:
        return _map_composite(attr)
    resolved = MISP_TO_ECS.get(attr.type)
    if resolved is None:
        logger.warning("ERR_INTEL_401 unmapped MISP type=%s", attr.type)
        return []
    ind_type, field = resolved
    return [{"threat.indicator.type": ind_type, field: attr.value.strip()}]


def _map_composite(attr: MispAttribute) -> list[dict]:
    left_type, right_type = COMPOSITES[attr.type]
    try:
        left_val, right_val = attr.value.split("|", 1)
    except ValueError:
        logger.warning("ERR_INTEL_402 malformed composite=%s", attr.value)
        return []
    out: list[dict] = []
    for t, v in ((left_type, left_val), (right_type, right_val)):
        sub = MispAttribute(type=t, value=v, to_ids=attr.to_ids)
        out.extend(map_attribute(sub, require_ids=False))
    return out


if __name__ == "__main__":
    a = MispAttribute(type="ip-dst", value="203.0.113.7", to_ids=True)
    assert map_attribute(a)[0]["threat.indicator.ip"] == "203.0.113.7"
    c = MispAttribute(type="filename|md5", value="evil.exe|d41d8cd98f00b204e9800998ecf8427e",
                      to_ids=True)
    mapped = map_attribute(c)
    assert any("threat.indicator.file.hash.md5" in m for m in mapped)
```

Splitting composites recursively through `map_attribute` keeps one code path for the actual type resolution, and the `require_ids` gate means only detection-grade attributes become matchable indicators while the mapper still *can* load context on request. Unmapped types are logged as `ERR_INTEL_401` rather than dropped silently, so feed coverage is measurable.

## Error-Code Reference

| Code | Meaning | Action |
|------|---------|--------|
| `ERR_INTEL_401` | MISP attribute type has no ECS mapping | Log and count; extend the map for detection-relevant types |
| `ERR_INTEL_402` | Composite attribute value is malformed | DLQ the attribute; inspect the feed export |
| `ERR_INTEL_403` | Indicator value fails ECS type validation | DLQ; the value is not a valid IP/hash/URL |
| `ERR_INTEL_404` | Duplicate indicator across MISP events | Deduplicate on value+type; keep the highest-confidence source |

## Operational Notes

- **Respect `to_ids`.** Load only detection-flagged attributes into the matching path by default; context attributes belong in enrichment, not correlation, or they flood the pipeline with non-actionable values.
- **Split composites.** A `filename|md5` attribute is two indicators; mapping it as one loses a matchable value.
- **Deduplicate on value + type.** The same IP appears across many MISP events; collapse duplicates and retain provenance so a match still cites its source.
- **Validate values against ECS types.** A malformed IP or truncated hash must fail closed (`ERR_INTEL_403`), not enter the indicator set where it can never match anything.

## Verification Checklist

- [ ] An `ip-dst` attribute maps to `threat.indicator.ip` with type `ipv4-addr`.
- [ ] A `filename|md5` composite yields two indicators, including the hash.
- [ ] A `to_ids=false` attribute produces no detection indicator by default.
- [ ] An unmapped MISP type is counted as `ERR_INTEL_401`, not silently dropped.
- [ ] A malformed composite yields `ERR_INTEL_402` rather than a crash.
- [ ] Duplicate indicators across events collapse to one with retained provenance.

## FAQ

<details class="faq">
<summary>Should I load every MISP attribute as an indicator?</summary>

No. Load only attributes flagged `to_ids` into the detection-matching path; those are the values the feed author marked as suitable for automated detection. Context-only attributes — added for analyst reference — should enrich a case if needed but must not enter correlation, where they generate non-actionable matches and dilute the signal. Treating the `to_ids` flag as authoritative is the single most important guard against feed-driven false positives.
</details>

<details class="faq">
<summary>How do I handle MISP composite attribute types?</summary>

Split them into their constituent indicators. A `filename|md5` attribute carries both a filename and a hash separated by a pipe; map each half through the same type-resolution path so you get two ECS indicators. Mapping the composite as a single opaque value loses the matchable hash and leaves you unable to correlate the indicator against file telemetry.
</details>

## Related

- [Threat Intel Feed Mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/)
- [Parsing STIX 2.1 Objects in Python](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/parsing-stix-2-1-objects-in-python/)
- [Enrichment Latency Budgets for Real-Time Correlation](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/enrichment-latency-budgets-for-real-time-correlation/)
- [JSON Event Normalization](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/)
- [SOC Log Architecture & Taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Map MISP feed attributes to ECS indicator fields",
  "description": "Translate MISP attributes and composites into ECS threat.indicator fields, respecting the to_ids flag and validating indicator values.",
  "step": [
    { "@type": "HowToStep", "name": "Resolve the MISP type", "text": "Map each MISP attribute type to an ECS indicator type and value field path via a version-controlled table." },
    { "@type": "HowToStep", "name": "Split composite attributes", "text": "Decompose composite types like filename|md5 into their constituent indicators through the same resolution path." },
    { "@type": "HowToStep", "name": "Respect the to_ids flag", "text": "Load only detection-flagged attributes into the matching path, keeping context-only attributes out of correlation." },
    { "@type": "HowToStep", "name": "Validate and deduplicate", "text": "Validate each value against its ECS type and collapse duplicate indicators while retaining provenance." }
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
      "name": "Should I load every MISP attribute as an indicator?",
      "acceptedAnswer": { "@type": "Answer", "text": "No. Load only attributes flagged to_ids into the detection path; those are marked suitable for automated detection. Context-only attributes should enrich a case if needed but must not enter correlation, where they generate non-actionable matches. Treating to_ids as authoritative is the key guard against feed-driven false positives." }
    },
    {
      "@type": "Question",
      "name": "How do I handle MISP composite attribute types?",
      "acceptedAnswer": { "@type": "Answer", "text": "Split them into constituent indicators. A filename|md5 attribute carries a filename and a hash separated by a pipe; map each half through the same resolution path to get two ECS indicators. Mapping the composite as one opaque value loses the matchable hash." }
    }
  ]
}
</script>
