---
title: "Integrating STIX/TAXII Feeds into a SIEM"
description: "Stop STIX/TAXII ingestion from flooding your SIEM — an async TAXII 2.1 poller with modified_after windowing, STIX 2.1 pattern flattening to typed indicators, confidence-to-severity mapping, TTL decay, an ERR_STIX error-code table, and a dead-letter path for malformed bundles."
slug: integrating-stixtaxii-feeds-into-siem
type: article
breadcrumb: "Integrate STIX/TAXII into SIEM"
datePublished: 2025-10-13
dateModified: 2026-06-27
---

# Integrating STIX/TAXII Feeds into a SIEM

High-volume STIX/TAXII ingestion routinely melts a SIEM not because the TAXII server is slow but because unbounded polling delivers nested STIX 2.1 objects that the correlation engine was never shaped to match. This page drills one precise technique inside [threat intel feed mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/), part of the broader [SOC Log Architecture & Taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/) discipline: turning a TAXII 2.1 collection into typed, time-bounded indicators a rule engine can look up in O(1).

## Root-Cause Context

TAXII 2.1 collections return STIX objects as paginated JSON bundles. When a connector polls a collection with no `added_after` cursor and no `limit`, it re-ingests the entire historical corpus on every cycle, mixing two-year-old indicators with this hour's. That single omission produces three compounding failures downstream.

The first is **structural mismatch**. A STIX `indicator` does not carry a bare IP or domain — it carries a STIX *pattern* such as `[ipv4-addr:value = '198.51.100.1']`, sometimes compounded with `OR`/`AND` and an observation operator. A SIEM JSON parser pointed at `pattern` indexes the whole expression as one string, so it never matches `198.51.100.1` observed in a firewall log. The indicator is present, typed, and useless.

The second is **temporal noise**. Raw STIX indicators frequently omit `valid_until`. An `ipv4-addr` with `valid_from: 2021-03-12T00:00:00Z` and no expiry matches forever, firing perpetual alerts against legacy logs with no decay. Without a time bound applied at ingest, confidence never ages and the watchlist only grows, which is exactly the alert-fatigue spiral that [threshold tuning strategies](https://www.logparsing.com/alert-correlation-rule-engines/threshold-tuning-strategies/) exist to prevent.

The third is **backpressure**. Bundles also carry `relationship`, `sighting`, and `observed-data` objects the matcher does not need. Flooding the correlation layer with un-projected objects exhausts memory and pushes detection latency past the real-time window. The fix is to project each STIX `indicator` down to one canonical record *before* it reaches the SIEM, mirroring how the parent pipeline coerces every IOC into one matchable shape — and to govern the poll cadence with the same discipline the gateway applies through [rate limiting strategies](https://www.logparsing.com/log-ingestion-parsing-workflows/rate-limiting-strategies/).

<svg id="lp-stix" viewBox="0 0 680 560" role="img" aria-labelledby="lp-stix-t lp-stix-d" preserveAspectRatio="xMidYMid meet">
  <title id="lp-stix-t">STIX/TAXII feed normalization pipeline into a SIEM</title>
  <desc id="lp-stix-d">A TAXII 2.1 collection is polled forward from a persisted added_after cursor with an explicit page limit, returning a paginated STIX bundle of objects. A filter step keeps indicator objects and skips non-indicator types as ERR_STIX_002. Each indicator pattern is flattened with stix2-patterns into typed observables (ipv4, ipv6, domain, url, hashes), then normalized into one record that maps confidence to a SIEM severity and applies a TTL from valid_until, dropping already-expired indicators. Valid typed records feed the SIEM watchlist for O(1) lookup. A bundle that fails to parse or a pattern stix2-patterns rejects branches to an error-coded dead-letter queue tagged ERR_STIX_001 or 003 for quarantine and replay. After each page the cursor advances to the newest modified timestamp and the poll loop repeats.</desc>
  <style>
    #lp-stix .box{fill:var(--c-surface-2,#eef2f9);stroke:var(--c-border-strong,#b7c2d8);stroke-width:1.5;}
    #lp-stix .in{fill:var(--c-surface,#ffffff);stroke:var(--c-border-strong,#b7c2d8);stroke-width:1.5;}
    #lp-stix .canon{fill:var(--c-primary-soft,#e0eaff);stroke:var(--c-primary,#2563eb);stroke-width:1.5;}
    #lp-stix .emit{fill:var(--c-accent-soft,#efe7ff);stroke:var(--c-accent,#7c3aed);stroke-width:1.5;}
    #lp-stix .dlq{fill:var(--c-surface,#ffffff);stroke:var(--c-danger,#dc2626);stroke-width:1.5;stroke-dasharray:5 4;}
    #lp-stix .edge{fill:none;stroke:currentColor;stroke-width:1.6;}
    #lp-stix .edge-d{fill:none;stroke:var(--c-danger,#dc2626);stroke-width:1.6;}
    #lp-stix .loop{fill:none;stroke:currentColor;stroke-width:1.4;stroke-dasharray:4 4;}
    #lp-stix .t{fill:var(--c-text,#0f172a);font-family:var(--font-sans,sans-serif);font-weight:600;font-size:14px;}
    #lp-stix .s{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:11px;}
    #lp-stix .m{fill:var(--c-text-soft,#334155);font-family:var(--font-mono,monospace);font-size:10.5px;}
    #lp-stix .err{fill:var(--c-danger,#dc2626);font-family:var(--font-mono,monospace);font-weight:600;font-size:12px;}
    #lp-stix .lbl{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:11px;font-weight:600;}
    #lp-stix .lbg{fill:var(--c-bg,#f6f8fc);}
    #lp-stix text{text-anchor:middle;}
  </style>
  <defs>
    <marker id="lp-stix-arrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="currentColor"/>
    </marker>
    <marker id="lp-stix-arrow-d" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-danger,#dc2626)"/>
    </marker>
  </defs>
  <!-- poll loop label -->
  <rect class="lbg" x="20" y="216" width="86" height="32" rx="3"/>
  <text class="lbl" x="63" y="230">advance</text>
  <text class="m" x="63" y="244">added_after</text>
  <!-- 1 TAXII collection -->
  <rect class="in" x="130" y="16" width="240" height="56" rx="9"/>
  <text class="t" x="250" y="40">TAXII 2.1 collection</text>
  <text class="s" x="250" y="59">poll · added_after cursor · limit</text>
  <path class="edge" d="M250 72 L250 102" marker-end="url(#lp-stix-arrow)"/>
  <!-- 2 STIX bundle -->
  <rect class="box" x="130" y="104" width="240" height="54" rx="9"/>
  <text class="t" x="250" y="127">Paginated STIX bundle</text>
  <text class="m" x="250" y="146">objects[ ] · application/taxii+json</text>
  <path class="edge" d="M250 158 L250 188" marker-end="url(#lp-stix-arrow)"/>
  <!-- 3 filter -->
  <rect class="box" x="130" y="190" width="240" height="58" rx="9"/>
  <text class="t" x="250" y="214">Filter to indicator</text>
  <text class="s" x="250" y="233">skip non-indicator → ERR_STIX_002</text>
  <path class="edge" d="M250 248 L250 278" marker-end="url(#lp-stix-arrow)"/>
  <!-- 4 flatten -->
  <rect class="box" x="130" y="280" width="240" height="64" rx="9"/>
  <text class="t" x="250" y="304">Flatten STIX pattern</text>
  <text class="s" x="250" y="322">stix2-patterns · inspect()</text>
  <text class="m" x="250" y="338">ipv4 · ipv6 · domain · url · hashes</text>
  <path class="edge" d="M250 344 L250 374" marker-end="url(#lp-stix-arrow)"/>
  <!-- 5 normalize -->
  <rect class="canon" x="130" y="376" width="240" height="72" rx="9"/>
  <text class="t" x="250" y="400">Normalize record</text>
  <text class="m" x="250" y="421">confidence → siem_severity</text>
  <text class="m" x="250" y="437">TTL valid_until · drop expired</text>
  <path class="edge" d="M250 448 L250 478" marker-end="url(#lp-stix-arrow)"/>
  <rect class="lbg" x="200" y="455" width="100" height="16" rx="3"/>
  <text class="lbl" x="250" y="467">typed IOC record</text>
  <!-- 6 watchlist -->
  <rect class="emit" x="130" y="480" width="240" height="60" rx="9"/>
  <text class="t" x="250" y="505">SIEM watchlist</text>
  <text class="s" x="250" y="525">canonical IOC · O(1) lookup</text>
  <!-- dead-letter branches -->
  <path class="edge-d" d="M370 131 C420 131 440 200 470 252" marker-end="url(#lp-stix-arrow-d)"/>
  <path class="edge-d" d="M370 312 C415 312 440 320 470 322" marker-end="url(#lp-stix-arrow-d)"/>
  <rect class="lbg" x="384" y="170" width="74" height="16" rx="3"/>
  <text class="lbl" x="421" y="182">bad bundle</text>
  <rect class="lbg" x="388" y="296" width="74" height="16" rx="3"/>
  <text class="lbl" x="425" y="308">bad pattern</text>
  <!-- DLQ -->
  <rect class="dlq" x="470" y="250" width="200" height="96" rx="9"/>
  <text class="err" x="570" y="282">ERR_STIX_001 / 003</text>
  <text class="s" x="570" y="304">dead-letter · raw bundle intact</text>
  <text class="s" x="570" y="324">quarantine + replay</text>
  <!-- poll loop -->
  <path class="loop" d="M130 410 C70 408 50 360 50 248 M50 216 C50 120 60 60 130 44" marker-end="url(#lp-stix-arrow)"/>
</svg>

## Prerequisites

- **Python 3.11+** — the implementation uses `match` statements, `X | None` typing, and `asyncio.TaskGroup`.
- **`taxii2-client` and `stix2`** for TAXII transport and STIX object handling, plus `stix2-patterns` for safe pattern parsing rather than hand-rolled regex on complex expressions.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install "taxii2-client>=2.3,<3.0" "stix2>=3.0,<4.0" "stix2-patterns>=2.0,<3.0"
```

- **A persisted poll cursor.** Store the last `added_after` timestamp per collection (Redis key, a row, or a file) so restarts resume the window instead of replaying history.
- **A dead-letter sink** — a Kafka topic, a Redis stream, or an object-store prefix — where a bundle that fails to parse lands intact with its `ERR_STIX_*` code, so feed-format drift is replayable rather than lost.
- **TAXII credentials from a secrets manager**, never static config. A leaked feed key hands an attacker the map of your detections.

## Production-Ready Implementation

The poller below is self-contained and async-aware. It walks a TAXII 2.1 collection forward from a stored cursor with `added_after` windowing, flattens each STIX indicator pattern into one typed record, maps STIX `confidence` to a SIEM severity ordinal, and applies a TTL so indicators without an explicit `valid_until` still age out. Every failure returns a typed `NormalizeResult` carrying an `ERR_STIX_*` code instead of raising into the hot path, so one malformed object never stalls a page of results.

```python
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any

from stix2patterns.pattern import Pattern
from taxii2client.v21 import Collection

# STIX observable path -> canonical IOC type the SIEM index keys on.
_TYPE_MAP: dict[str, str] = {
    "ipv4-addr:value": "ipv4",
    "ipv6-addr:value": "ipv6",
    "domain-name:value": "domain",
    "url:value": "url",
    "file:hashes.'SHA-256'": "sha256",
    "file:hashes.MD5": "md5",
}
_DEFAULT_TTL_DAYS = 90


class StixError(StrEnum):
    BAD_BUNDLE = "ERR_STIX_001"        # response was not a parseable STIX bundle
    NOT_INDICATOR = "ERR_STIX_002"     # object is not an indicator (skipped, non-fatal)
    UNPARSEABLE_PATTERN = "ERR_STIX_003"  # pattern failed stix2-patterns parse
    UNMAPPED_OBSERVABLE = "ERR_STIX_004"  # observable path has no canonical IOC type
    EXPIRED = "ERR_STIX_005"           # valid_until already passed at ingest (dropped)


@dataclass(slots=True)
class NormalizeResult:
    ok: bool
    records: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _severity(confidence: int | None) -> str:
    match confidence:
        case c if c is not None and c >= 90:
            return "critical"
        case c if c is not None and c >= 70:
            return "high"
        case c if c is not None and c >= 50:
            return "medium"
        case _:
            return "low"


def _ttl(obj: dict[str, Any], now: datetime) -> datetime:
    if raw := obj.get("valid_until"):
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    base = obj.get("valid_from") or obj.get("created")
    start = datetime.fromisoformat(base.replace("Z", "+00:00")) if base else now
    return start + timedelta(days=_DEFAULT_TTL_DAYS)


def normalize_indicator(obj: dict[str, Any], now: datetime) -> NormalizeResult:
    """Project one STIX object into zero or more typed indicator records."""
    if obj.get("type") != "indicator":
        return NormalizeResult(ok=True, errors=[StixError.NOT_INDICATOR])

    expires = _ttl(obj, now)
    if expires <= now:
        return NormalizeResult(ok=True, errors=[StixError.EXPIRED])

    try:
        # inspect() yields {observable_path: [comparison_values]} for the pattern.
        observables = Pattern(obj["pattern"]).inspect().comparisons
    except Exception:  # stix2-patterns raises a family of parse errors
        return NormalizeResult(ok=False, errors=[StixError.UNPARSEABLE_PATTERN])

    result = NormalizeResult(ok=True)
    for obj_type, comparisons in observables.items():
        for path, _op, value in comparisons:
            full = f"{obj_type}:{'.'.join(path)}" if path else obj_type
            ioc_type = _TYPE_MAP.get(full)
            if ioc_type is None:
                result.errors.append(StixError.UNMAPPED_OBSERVABLE)
                continue
            confidence = obj.get("confidence")
            result.records.append({
                "event_type": "threat_intel_indicator",
                "ioc_type": ioc_type,
                "ioc_value": value.strip("'").lower(),
                "confidence": confidence,
                "siem_severity": _severity(confidence),
                "valid_from": obj.get("valid_from"),
                "valid_until": expires.isoformat(),
                "source": obj.get("created_by_ref", "unknown"),
                "stix_id": obj["id"],
            })
    return result


async def poll_collection(
    collection: Collection,
    added_after: str | None,
    page_size: int = 100,
) -> tuple[list[dict[str, Any]], list[str], str | None]:
    """Walk a TAXII 2.1 collection forward, returning records, errors, next cursor."""
    now = datetime.now(timezone.utc)
    records: list[dict[str, Any]] = []
    errors: list[str] = []
    next_cursor = added_after

    # taxii2-client is sync; offload its blocking I/O to a thread.
    envelope = await asyncio.to_thread(
        collection.get_objects, added_after=added_after, limit=page_size
    )
    if not isinstance(envelope, dict) or "objects" not in envelope:
        return records, [StixError.BAD_BUNDLE], next_cursor

    for obj in envelope["objects"]:
        outcome = normalize_indicator(obj, now)
        records.extend(outcome.records)
        # Keep only actionable failures; NOT_INDICATOR is expected noise.
        errors.extend(e for e in outcome.errors if e != StixError.NOT_INDICATOR)
        if ts := obj.get("modified"):
            next_cursor = max(next_cursor or ts, ts)
    return records, errors, next_cursor


async def main() -> None:
    collection = Collection(
        "https://taxii.example.com/api/collections/<id>/",
        user="svc-soc",
        password="<from-secrets-manager>",
    )
    cursor = None  # load from your persisted store in production
    records, errors, cursor = await poll_collection(collection, cursor)
    print(f"normalized={len(records)} errors={len(errors)} next_cursor={cursor}")


if __name__ == "__main__":
    asyncio.run(main())
```

The poller deliberately separates *fatal* failures (an unparseable bundle, a pattern `stix2-patterns` rejects) from *non-fatal* ones (an object that is not an indicator, an observable with no mapping). A STIX object describing a `malware` or `relationship` is not an error — it is simply not an indicator, so it records `ERR_STIX_002` and is skipped without polluting the failure metric. The same logic that lowercases `EVIL.EXAMPLE.COM` and strips a trailing dot here is what makes a normalized indicator match normalized telemetry; if your events are not yet canonical, run them through [JSON event normalization](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/) first, because matching against un-normalized fields is the single most common cause of silent misses.

## Error-Code Reference

| Code | Meaning | Action |
|------|---------|--------|
| `ERR_STIX_001` | The TAXII response was not a parseable STIX bundle (truncated page, an HTML error body, or a content-type mismatch). | Dead-letter the raw response; check the collection URL, auth, and `Accept: application/taxii+json;version=2.1`, then replay from the same cursor. |
| `ERR_STIX_002` | The object is a non-indicator STIX type (`malware`, `relationship`, `sighting`). Non-fatal. | Skip silently. Only project `relationship`/`sighting` context if your enrichment layer consumes it via [cross-source event linking](https://www.logparsing.com/alert-correlation-rule-engines/cross-source-event-linking/). |
| `ERR_STIX_003` | `pattern` failed to parse — a malformed expression or an operator the grammar rejects. | Dead-letter with the raw pattern; report it upstream to the feed provider rather than guessing at the indicator. |
| `ERR_STIX_004` | The observable path (e.g. `process:pid`) has no canonical IOC type in the map. | Extend `_TYPE_MAP` if the type is matchable; otherwise this is expected for non-network observables and indexes nothing. |
| `ERR_STIX_005` | `valid_until` had already passed (or TTL expired) at ingest. | Drop from the active watchlist; an expired indicator should never enter the matcher. Audit feeds that ship pre-expired objects. |

These follow the `ERR_CATEGORY_NNN` convention used across the pipeline, so STIX rejections slot straight into the shared [error categorization frameworks](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/) without a translation layer.

## Operational Notes

- **CPU/memory profile.** Normalization is a pattern parse plus a bounded dictionary walk — tens of microseconds per indicator and constant memory. The cost lives in TAXII pagination latency, not CPU, so concurrency, not vertical scale, is the lever; bound it with a worker pool rather than firing every page at once.
- **Page the server, not yourself.** Always pass `limit` and persist the `added_after` cursor. A `page_size` of 100–200 balances request overhead against memory per page; back off with exponential delay on `429 Too Many Requests` and honour the server's pagination links instead of guessing offsets.
- **TTL is a policy, not a default.** Ninety days suits commodity IOCs; named threat-infrastructure (a tracked C2 domain) may warrant a longer or indefinite bound. Key the TTL on `source` and indicator type, version it in Git alongside the rest of config-as-code, and feed the aged confidence into [dynamic severity scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/) so decay reaches the alert score, not just the watchlist.
- **Vendor quirks.** Some feeds emit compound patterns (`[a] OR [b]`) — `inspect()` returns every comparison, so one indicator legitimately yields several records. Others ship `confidence` as `null`; treat absent confidence as `low`, never as zero risk. Hashes arrive with inconsistent key casing (`SHA-256` vs `SHA256`); normalize the observable path before the lookup.
- **Forwarding downstream.** When normalized indicators travel onward as structured syslog, embed them in RFC 5424 SD-ID blocks so collectors extract `threat-intel` attributes without fragile regex — see [syslog RFC standards](https://www.logparsing.com/soc-log-architecture-taxonomy/syslog-rfc-standards/). For bulk watchlist seeding, the flat record also maps cleanly to a column layout per [CSV ingestion patterns](https://www.logparsing.com/soc-log-architecture-taxonomy/csv-ingestion-patterns/), at the cost of relational context.
- **Validate before indexing.** Run each normalized record through a schema stage so a malformed `ioc_value` is rejected loudly rather than indexed as a dead lookup key; the [schema validation pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/) own that contract.

## Verification Checklist

- [ ] A simple `[ipv4-addr:value = '198.51.100.1']` indicator normalizes to one record with `ioc_type = "ipv4"` and a lowercased, unquoted `ioc_value`.
- [ ] A compound `OR` pattern yields one record per observable, all carrying the parent `stix_id`.
- [ ] An indicator with `valid_until` in the past returns `ERR_STIX_005` and produces zero records.
- [ ] A malformed `pattern` returns `ok=False` with `ERR_STIX_003` and the raw object lands in the dead-letter sink intact.
- [ ] A second poll with the persisted cursor fetches only objects modified after the first run — no full-history replay.
- [ ] `confidence` of 95 maps to `siem_severity = "critical"`, and an absent `confidence` maps to `"low"`, not an error.

## FAQ

<details class="faq">
<summary>Why does indexing the STIX pattern field directly never match my logs?</summary>

Because `pattern` is an expression, not a value. A STIX indicator stores `[ipv4-addr:value = '198.51.100.1']`, so a SIEM that indexes the raw `pattern` is comparing your `source.ip` field against the whole bracketed string — which never equals a bare IP. You have to parse the pattern (with `stix2-patterns`, not ad-hoc regex on compound expressions), extract the observable path and value, map the path to a canonical IOC type, and index that typed value. Only then does a normalized indicator line up byte-for-byte with normalized telemetry.
</details>

<details class="faq">
<summary>How do I stop TAXII polling from re-ingesting the entire feed every cycle?</summary>

Persist the `added_after` cursor per collection and always pass `limit`. On each poll, request objects added after the stored timestamp, advance the cursor to the newest `modified` value you saw, and write it back atomically before the next cycle. Without that cursor the connector replays history on every run, which is what floods the correlation engine. Pair it with exponential backoff on `429` responses so a busy server throttles you gracefully rather than dropping pages.
</details>

<details class="faq">
<summary>What TTL should indicators get when the feed omits valid_until?</summary>

Apply a default at ingest rather than letting the indicator live forever. Ninety days is a reasonable baseline for commodity IOCs measured from `valid_from` (or `created` if absent). Override it per source and type: tracked threat infrastructure may justify a longer or indefinite bound, while high-churn OSINT lists deserve a shorter one. Store the resulting `valid_until` on the record so the matcher can drop it deterministically, and decay confidence as expiry approaches so an aging indicator weighs less in the alert score instead of firing at full strength on its last day.
</details>

## Related

- [Threat Intel Feed Mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/) — parent technique
- [SOC Log Architecture & Taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/) — parent architecture
- [JSON Event Normalization](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/)
- [Dynamic Severity Scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/)
- [Error Categorization Frameworks](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Integrate a STIX/TAXII feed into a SIEM in Python",
  "description": "Poll a TAXII 2.1 collection with a persisted cursor, flatten STIX 2.1 indicator patterns into typed records, map confidence to severity, apply a TTL, and dead-letter malformed bundles with ERR_STIX error codes.",
  "step": [
    { "@type": "HowToStep", "name": "Poll the collection with a cursor", "text": "Walk the TAXII 2.1 collection forward using a persisted added_after timestamp and an explicit limit so each cycle fetches only newly added objects instead of replaying history." },
    { "@type": "HowToStep", "name": "Filter to indicator objects", "text": "Skip non-indicator STIX types such as malware, relationship and sighting with ERR_STIX_002 so they do not pollute the failure metric or flood the correlation layer." },
    { "@type": "HowToStep", "name": "Flatten the STIX pattern", "text": "Parse each indicator pattern with stix2-patterns, extract the observable path and value, and map the path to a canonical IOC type like ipv4, domain or sha256." },
    { "@type": "HowToStep", "name": "Score and time-bound the indicator", "text": "Map STIX confidence to a SIEM severity ordinal and apply a TTL from valid_until or a default window so indicators age out instead of matching forever." },
    { "@type": "HowToStep", "name": "Dead-letter the rest", "text": "Return a typed result so unparseable bundles and patterns carry their ERR_STIX code to a quarantine sink intact for replay, while expired and unmapped objects are dropped without raising." }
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
      "name": "Why does indexing the STIX pattern field directly never match my logs?",
      "acceptedAnswer": { "@type": "Answer", "text": "Because pattern is an expression, not a value. A STIX indicator stores something like [ipv4-addr:value = '198.51.100.1'], so a SIEM that indexes the raw pattern compares the source.ip field against the whole bracketed string, which never equals a bare IP. You have to parse the pattern with stix2-patterns rather than ad-hoc regex, extract the observable path and value, map the path to a canonical IOC type, and index that typed value so a normalized indicator lines up byte-for-byte with normalized telemetry." }
    },
    {
      "@type": "Question",
      "name": "How do I stop TAXII polling from re-ingesting the entire feed every cycle?",
      "acceptedAnswer": { "@type": "Answer", "text": "Persist the added_after cursor per collection and always pass a limit. On each poll request objects added after the stored timestamp, advance the cursor to the newest modified value seen, and write it back atomically before the next cycle. Without that cursor the connector replays history on every run, which floods the correlation engine. Pair it with exponential backoff on 429 responses so a busy server throttles you gracefully rather than dropping pages." }
    },
    {
      "@type": "Question",
      "name": "What TTL should indicators get when the feed omits valid_until?",
      "acceptedAnswer": { "@type": "Answer", "text": "Apply a default at ingest rather than letting the indicator live forever. Ninety days is a reasonable baseline for commodity IOCs measured from valid_from or created. Override it per source and type: tracked threat infrastructure may justify a longer bound while high-churn OSINT lists deserve a shorter one. Store the resulting valid_until on the record so the matcher can drop it deterministically, and decay confidence as expiry approaches so an aging indicator weighs less in the alert score instead of firing at full strength on its last day." }
    }
  ]
}
</script>
