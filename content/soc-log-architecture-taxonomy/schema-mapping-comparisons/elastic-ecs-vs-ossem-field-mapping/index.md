---
title: "Elastic ECS vs OSSEM Field Mapping: A Practitioner Crosswalk"
description: "A self-contained Python crosswalk between Elastic ECS and OSSEM field names — concrete field-by-field mapping, conflict handling, bidirectional projection, error codes, and DLQ-safe routing."
slug: elastic-ecs-vs-ossem-field-mapping
type: article
breadcrumb: "ECS vs OSSEM Crosswalk"
datePublished: 2026-04-21
dateModified: 2026-07-15
---

# Elastic ECS vs OSSEM Field Mapping: A Practitioner Crosswalk

The gap between ECS and OSSEM is not conceptual — both describe the same security events — it is a hundred small naming and typing differences that break a query the moment it crosses from one to the other. This guide is the concrete field-by-field crosswalk and a bidirectional mapping module, as one precise technique within [schema mapping comparisons](https://www.logparsing.com/soc-log-architecture-taxonomy/schema-mapping-comparisons/) and the broader [SOC log architecture & taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/) discipline.

## Root-Cause Context

ECS and OSSEM were designed by different communities for different primary uses, so the same concept lands under different names and, occasionally, different structures. A user's account name is `user.name` in ECS and `SubjectUserName` (or `TargetUserName`, context-dependent) in OSSEM; a source address is `source.ip` versus `SrcIpAddr`; a process command line happens to agree (`process.command_line` vs `CommandLine` in the raw event). Most differences are pure renames, but a few are genuine structural conflicts — where ECS nests a field that OSSEM keeps flat, or where an enumeration's allowed values differ.

The practical failure is a hunt written against OSSEM field names silently returning nothing when run over ECS-normalized data, because `SrcIpAddr` simply does not exist there. A hard-coded, one-directional translation buried in a parser cannot serve both a SIEM and a hunt notebook. The fix is an explicit, versioned crosswalk that both directions consult, with the genuine conflicts handled by named policy rather than by whichever translation happened to run first.

<figure class="diagram">
<svg id="crosswalk" viewBox="0 0 620 250" role="img" aria-labelledby="cw-t cw-d" preserveAspectRatio="xMidYMid meet">
  <title id="cw-t">ECS to OSSEM field-name crosswalk</title>
  <desc id="cw-d">A crosswalk of common fields showing the ECS name on the left and the OSSEM name on the right connected by arrows: source.ip to SrcIpAddr, user.name to SubjectUserName, process.command_line to CommandLine, event.action to EventID, and network.direction to Direction, illustrating that most differences are renames handled by a versioned bidirectional map.</desc>
  <style>
    #crosswalk .ecs{fill:var(--c-primary-soft,#e0eaff);stroke:var(--c-primary,#2563eb);stroke-width:1.3;}
    #crosswalk .oss{fill:var(--c-accent-soft,#efe7ff);stroke:#7c3aed;stroke-width:1.3;}
    #crosswalk .edge{fill:none;stroke:currentColor;stroke-width:1.4;opacity:0.7;}
    #crosswalk .m{fill:var(--c-text,#0f172a);font-family:var(--font-mono,monospace);font-size:11px;}
    #crosswalk .h{fill:var(--c-text,#0f172a);font-family:var(--font-sans,sans-serif);font-weight:700;font-size:12px;}
    #crosswalk text{text-anchor:middle;}
  </style>
  <defs>
    <marker id="cw-a" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="currentColor"/>
    </marker>
  </defs>
  <text class="h" x="150" y="24">ECS</text>
  <text class="h" x="470" y="24">OSSEM</text>
  <!-- rows -->
  <g>
    <rect class="ecs" x="30" y="38" width="240" height="30" rx="6"/>
    <text class="m" x="150" y="58">source.ip</text>
    <rect class="oss" x="350" y="38" width="240" height="30" rx="6"/>
    <text class="m" x="470" y="58">SrcIpAddr</text>
    <line class="edge" x1="272" y1="53" x2="348" y2="53" marker-end="url(#cw-a)"/>
  </g>
  <g>
    <rect class="ecs" x="30" y="78" width="240" height="30" rx="6"/>
    <text class="m" x="150" y="98">user.name</text>
    <rect class="oss" x="350" y="78" width="240" height="30" rx="6"/>
    <text class="m" x="470" y="98">SubjectUserName</text>
    <line class="edge" x1="272" y1="93" x2="348" y2="93" marker-end="url(#cw-a)"/>
  </g>
  <g>
    <rect class="ecs" x="30" y="118" width="240" height="30" rx="6"/>
    <text class="m" x="150" y="138">process.command_line</text>
    <rect class="oss" x="350" y="118" width="240" height="30" rx="6"/>
    <text class="m" x="470" y="138">CommandLine</text>
    <line class="edge" x1="272" y1="133" x2="348" y2="133" marker-end="url(#cw-a)"/>
  </g>
  <g>
    <rect class="ecs" x="30" y="158" width="240" height="30" rx="6"/>
    <text class="m" x="150" y="178">event.action</text>
    <rect class="oss" x="350" y="158" width="240" height="30" rx="6"/>
    <text class="m" x="470" y="178">EventID</text>
    <line class="edge" x1="272" y1="173" x2="348" y2="173" marker-end="url(#cw-a)"/>
  </g>
  <g>
    <rect class="ecs" x="30" y="198" width="240" height="30" rx="6"/>
    <text class="m" x="150" y="218">network.direction</text>
    <rect class="oss" x="350" y="198" width="240" height="30" rx="6"/>
    <text class="m" x="470" y="218">Direction</text>
    <line class="edge" x1="272" y1="213" x2="348" y2="213" marker-end="url(#cw-a)"/>
  </g>
</svg>
</figure>

## Prerequisites

The crosswalk targets **Python 3.11+** and uses only the standard library plus `pydantic`. The map is version-controlled data and plugs into the parent [schema mapping comparisons](https://www.logparsing.com/soc-log-architecture-taxonomy/schema-mapping-comparisons/) layer.

```bash
pip install "pydantic>=2.6,<3.0"
```

## Production-Ready Implementation

The crosswalk is one authoritative map; both directions derive from it, so ECS-to-OSSEM and OSSEM-to-ECS can never disagree. Conflicting enumerations are resolved by an explicit policy.

```python
from __future__ import annotations

import logging
from typing import Optional

logger = logging.getLogger("soc.taxonomy.crosswalk")

# One authoritative ECS -> OSSEM crosswalk (version-controlled).
ECS_TO_OSSEM: dict[str, str] = {
    "@timestamp": "TimeCreated",
    "source.ip": "SrcIpAddr",
    "destination.ip": "DstIpAddr",
    "user.name": "SubjectUserName",
    "process.command_line": "CommandLine",
    "process.pid": "ProcessId",
    "event.action": "EventID",
    "network.direction": "Direction",
    "host.name": "Hostname",
}
# Derived inverse — never hand-maintained, so the two cannot drift.
OSSEM_TO_ECS: dict[str, str] = {v: k for k, v in ECS_TO_OSSEM.items()}

# Enumeration conflict policy: ECS network.direction allowed values.
_ECS_DIRECTION = {"inbound", "outbound", "internal", "external", "unknown"}


def translate(fields: dict, to: str) -> tuple[dict, list[str]]:
    """Translate a field dict between 'ecs' and 'ossem'. Returns (out, unmapped)."""
    table = ECS_TO_OSSEM if to == "ossem" else OSSEM_TO_ECS
    out: dict = {}
    unmapped: list[str] = []
    for key, value in fields.items():
        target = table.get(key)
        if target is None:
            unmapped.append(key)                     # ERR_MAP_201 candidate
            out[key] = value                         # pass through, do not drop
            continue
        out[target] = value
    return out, unmapped


def normalize_direction(value: str) -> str:
    """Resolve a direction value onto the ECS enumeration; never crash."""
    v = value.strip().lower()
    alias = {"in": "inbound", "ingress": "inbound",
             "out": "outbound", "egress": "outbound"}
    resolved = alias.get(v, v)
    if resolved not in _ECS_DIRECTION:
        logger.warning("ERR_MAP_203 unknown direction=%r -> unknown", value)
        return "unknown"
    return resolved


if __name__ == "__main__":
    ecs_event = {"user.name": "jdoe", "source.ip": "10.0.0.9", "event.action": "4624"}
    ossem, unmapped = translate(ecs_event, to="ossem")
    assert ossem["SubjectUserName"] == "jdoe"
    assert ossem["SrcIpAddr"] == "10.0.0.9"
    back, _ = translate(ossem, to="ecs")
    assert back["user.name"] == "jdoe"               # round-trips exactly
```

Deriving `OSSEM_TO_ECS` as the inverse of one map is the crucial move: there is a single authoritative crosswalk, so the two translation directions cannot diverge the way two hand-maintained maps inevitably would. Unmapped fields pass through rather than being dropped, so a field the crosswalk does not yet know about is preserved for review, not lost.

## Error-Code Reference

| Code | Meaning | Action |
|------|---------|--------|
| `ERR_MAP_201` | Field absent from the crosswalk | Pass through and log; extend the crosswalk for required fields |
| `ERR_MAP_203` | Enumeration value outside the ECS set | Default to `unknown` and count; extend the alias policy |
| `ERR_MAP_206` | Round-trip translation lost a field | Investigate a rename collision in the crosswalk |
| `ERR_MAP_207` | One ECS field maps to two OSSEM contexts | Apply the context rule (e.g. Subject vs Target user) explicitly |

## Operational Notes

- **Maintain one authoritative direction; derive the inverse.** Never hand-maintain both ECS-to-OSSEM and OSSEM-to-ECS; invert one map so they cannot drift.
- **Pass unmapped fields through, never drop them.** A field the crosswalk lacks is a coverage gap to fix, not a value to discard — dropping it is a silent detection loss.
- **Handle context-dependent OSSEM names explicitly.** `SubjectUserName` versus `TargetUserName` depends on event semantics; encode that as a rule (`ERR_MAP_207`), not a guess.
- **Normalize enumerations, do not just rename them.** Direction, action, and outcome values differ in allowed sets between the schemas; resolve them onto the canonical enumeration with a policy that defaults unknowns to a counted bucket.

## Verification Checklist

- [ ] An ECS event translated to OSSEM and back round-trips to identical field names and values.
- [ ] `source.ip` and `user.name` map to `SrcIpAddr` and `SubjectUserName` respectively.
- [ ] A field absent from the crosswalk passes through and is counted, not dropped.
- [ ] An unknown direction value resolves to `unknown` and emits `ERR_MAP_203`.
- [ ] The inverse map is derived, not hand-maintained (changing the forward map updates both).
- [ ] Context-dependent user fields resolve by an explicit rule, not by position.

## FAQ

<details class="faq">
<summary>Are ECS and OSSEM differences mostly renames or real conflicts?</summary>

Overwhelmingly renames — the same concept under a different field name, which a crosswalk resolves cleanly. A minority are genuine conflicts: fields ECS nests that OSSEM keeps flat, context-dependent names like subject versus target user, and enumerations with different allowed values. Those few need explicit policy, but the bulk of the mapping is a mechanical, testable rename table that round-trips exactly.
</details>

<details class="faq">
<summary>Why derive the reverse map instead of writing both?</summary>

Because two independently maintained maps drift the instant someone updates one and forgets the other, and the drift is silent until a query returns wrong results. Deriving `OSSEM_TO_ECS` as the inverse of a single authoritative `ECS_TO_OSSEM` guarantees the two directions always agree, and reduces every future change to editing one map. It also makes round-trip tests trivially assert exactness.
</details>

## Related

- [Schema Mapping Comparisons](https://www.logparsing.com/soc-log-architecture-taxonomy/schema-mapping-comparisons/)
- [JSON Event Normalization](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/)
- [Threat Intel Feed Mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/)
- [Schema Validation Pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/)
- [SOC Log Architecture & Taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Build an ECS to OSSEM field crosswalk",
  "description": "Translate SOC events between Elastic ECS and OSSEM field names with one authoritative crosswalk, a derived inverse, and explicit conflict policy.",
  "step": [
    { "@type": "HowToStep", "name": "Define one authoritative crosswalk", "text": "Store a single version-controlled ECS-to-OSSEM field map and derive the inverse so the directions cannot drift." },
    { "@type": "HowToStep", "name": "Translate while preserving unknowns", "text": "Rename mapped fields and pass unmapped fields through untouched, tracking them as coverage gaps rather than dropping them." },
    { "@type": "HowToStep", "name": "Resolve enumeration conflicts", "text": "Normalize divergent enumerations like network direction onto the canonical set, defaulting unknowns to a counted bucket." },
    { "@type": "HowToStep", "name": "Assert round-trip exactness", "text": "Verify an event translated to the other schema and back returns identical field names and values." }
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
      "name": "Are ECS and OSSEM differences mostly renames or real conflicts?",
      "acceptedAnswer": { "@type": "Answer", "text": "Overwhelmingly renames that a crosswalk resolves cleanly. A minority are genuine conflicts — nested versus flat fields, context-dependent names like subject versus target user, and differing enumerations — which need explicit policy, but the bulk is a mechanical, testable rename table that round-trips exactly." }
    },
    {
      "@type": "Question",
      "name": "Why derive the reverse map instead of writing both?",
      "acceptedAnswer": { "@type": "Answer", "text": "Two independently maintained maps drift the instant one is updated and the other forgotten, and the drift is silent until a query returns wrong results. Deriving the inverse of a single authoritative map guarantees the directions agree and reduces every change to editing one map." }
    }
  ]
}
</script>
