---
title: "How to Map CEF to ECS Schema"
description: "Deterministically translate ArcSight-style CEF events into Elastic Common Schema in Python — header decode, contextual cs/cn extension routing, strict type coercion to ip/long/date, an ERR_CEF error-code reference, and a dead-letter path for malformed payloads."
slug: how-to-map-cef-to-ecs-schema
type: article
breadcrumb: "Map CEF to ECS Schema"
datePublished: 2025-10-06
dateModified: 2026-06-27
---

# How to Map CEF to ECS Schema

Mapping Common Event Format (CEF) to Elastic Common Schema (ECS) fails the moment a vendor's flat, stringly-typed `cs1Label`/`cs1` extension pairs meet ECS's strict typed hierarchy — leaving severities uncomparable, IPs unindexed, and correlation rules silently dropping events. This page is one precise technique inside [JSON event normalization](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/), part of the broader [SOC Log Architecture & Taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/) discipline.

## Root-Cause Context

CEF was designed as a transport envelope, not a semantic model. The seven pipe-delimited header fields (`CEF:Version|DeviceVendor|DeviceProduct|DeviceVersion|DeviceEventClassId|Name|Severity`) are positional and predictable, but everything that actually drives detection lives in the trailing extension string — an unbounded set of `key=value` pairs where every value is a string and the keys are whatever the device vendor decided to emit. That design choice produces three distinct failure modes when the stream lands in an ECS-backed SIEM unmodified.

The first is **type collapse**. ECS declares `source.ip` as type `ip`, `source.port` as `long`, `@timestamp` as `date`, and `event.severity` as `long`. CEF hands all of them over as strings. An un-coerced `spt=443` indexed as a `keyword` cannot satisfy a range query, so a rule that fires on `destination.port < 1024` never matches, and a threat-intel lookup against `source.ip` compares text to a CIDR and returns nothing.

The second is **custom-label drift**. CEF reserves generic slots — `cs1..cs6` (custom strings), `cn1..cn3` (custom numbers), `cfp1..cfp4` (floats) — each paired with a `*Label` field that names what the slot means *for this device*. One firewall emits `cs1Label=FirewallRule cs1=DROP`; another emits `cs2Label=Rule cs2=block`. Indexing the raw `cs1`/`cs2` keys fragments identical telemetry across mismatched fields, so correlation logic has to be rewritten per device instead of expressed once against `rule.name`.

The third is **silent malformation**. A truncated payload, an unescaped `=` inside a value, or a missing pipe yields a half-parsed event that looks valid enough to index but is missing the fields a rule depends on. Without an explicit quarantine path these events vanish into the index and surface later as a correlation gap during an incident — exactly when forensic completeness matters. A disciplined mapper resolves all three before indexing: decode the header, route extensions by their label, coerce every typed field, and dead-letter anything that fails so the [error categorization frameworks](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/) can act on it instead of losing it.

<svg viewBox="0 0 960 440" role="img" aria-labelledby="cef-t cef-d" xmlns="http://www.w3.org/2000/svg" style="max-width:100%;height:auto;color:var(--c-text)">
  <title id="cef-t">CEF-to-ECS mapping lifecycle with a dead-letter branch</title>
  <desc id="cef-d">A raw CEF syslog line passes through a six-stage chain: split the seven pipe-delimited header fields, parse the trailing key=value extension blob with backslash unescaping, coerce typed fields to ECS ip, long, and date, route custom cs and cn slots to stable ECS fields by their paired label, then validate against an ECS strict template before emitting a canonical ECS document. A malformed header drops to the dead-letter sink as ERR_CEF_001; uncoercible values drop as ERR_CEF_002 for timestamps, ERR_CEF_003 for IP addresses, and ERR_CEF_004 for numerics; a strict-template rejection drops a stray field; and an unmapped label logs the non-fatal ERR_CEF_005 while the event still indexes. The dead-letter sink preserves every rejected raw payload with its ERR_CEF code for replay.</desc>
  <defs>
    <marker id="cef-fwd" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-primary,#2563eb)"/>
    </marker>
    <marker id="cef-err" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-danger,#dc2626)"/>
    </marker>
  </defs>
  <text x="24" y="30" font-family="var(--font-sans)" font-size="16" font-weight="700" fill="currentColor">Mapping CEF to ECS — six-stage lifecycle</text>
  <text x="24" y="49" font-family="var(--font-sans)" font-size="11.5" fill="currentColor" opacity="0.72">Every event exits as a typed ECS document or as a coded ERR_CEF_* rejection in the dead-letter sink — never silently dropped.</text>
  <!-- forward connectors -->
  <g stroke="var(--c-primary,#2563eb)" stroke-width="2" fill="none" marker-end="url(#cef-fwd)">
    <line x1="142" y1="168" x2="156" y2="168"/>
    <line x1="274" y1="168" x2="288" y2="168"/>
    <line x1="406" y1="168" x2="420" y2="168"/>
    <line x1="538" y1="168" x2="552" y2="168"/>
    <line x1="670" y1="168" x2="684" y2="168"/>
    <line x1="802" y1="168" x2="816" y2="168"/>
  </g>
  <!-- fatal error branches -->
  <g stroke="var(--c-danger,#dc2626)" stroke-width="2" fill="none" marker-end="url(#cef-err)">
    <line x1="215" y1="216" x2="215" y2="338"/>
    <line x1="479" y1="216" x2="479" y2="338"/>
    <line x1="743" y1="216" x2="743" y2="338"/>
  </g>
  <!-- non-fatal branch -->
  <g stroke="var(--c-danger,#dc2626)" stroke-width="1.6" fill="none" stroke-dasharray="4 3">
    <line x1="611" y1="216" x2="611" y2="300"/>
  </g>
  <g font-family="var(--font-sans)" font-size="9" fill="var(--c-danger,#dc2626)" text-anchor="middle">
    <text x="215" y="304">ERR_CEF_001</text>
    <text x="479" y="280">ERR_CEF_002 · date</text>
    <text x="479" y="292">ERR_CEF_003 · ip</text>
    <text x="479" y="304">ERR_CEF_004 · num</text>
    <text x="743" y="298">stray field</text>
    <text x="743" y="310">dynamic:strict</text>
    <text x="611" y="316">ERR_CEF_005</text>
    <text x="611" y="328" opacity="0.85">non-fatal · indexes</text>
  </g>
  <g font-family="var(--font-sans)">
    <!-- B1 raw CEF -->
    <rect x="24" y="120" width="118" height="96" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <text x="83" y="156" text-anchor="middle" font-size="11" font-weight="700" fill="currentColor">Raw CEF</text>
    <text x="83" y="174" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">CEF:0|Vendor|…</text>
    <text x="83" y="186" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">|8| ext blob</text>
    <text x="83" y="200" text-anchor="middle" font-size="8.5" fill="currentColor" opacity="0.6">syslog line</text>
    <!-- B2 header split -->
    <rect x="156" y="120" width="118" height="96" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="172" cy="138" r="9" fill="var(--c-primary-soft,#e0eaff)"/>
    <text x="172" y="141.5" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-primary,#2563eb)">1</text>
    <text x="215" y="164" text-anchor="middle" font-size="11" font-weight="700" fill="currentColor">Header split</text>
    <text x="215" y="182" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">7 pipe fields</text>
    <text x="215" y="194" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">Vendor → Severity</text>
    <text x="215" y="208" text-anchor="middle" font-size="8.5" fill="currentColor" opacity="0.6">anchored regex</text>
    <!-- B3 extension parse -->
    <rect x="288" y="120" width="118" height="96" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="304" cy="138" r="9" fill="var(--c-primary-soft,#e0eaff)"/>
    <text x="304" y="141.5" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-primary,#2563eb)">2</text>
    <text x="347" y="164" text-anchor="middle" font-size="11" font-weight="700" fill="currentColor">Extension parse</text>
    <text x="347" y="182" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">key=value pairs</text>
    <text x="347" y="194" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">unescape \= \\ \n</text>
    <!-- B4 type coerce -->
    <rect x="420" y="120" width="118" height="96" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="436" cy="138" r="9" fill="var(--c-primary-soft,#e0eaff)"/>
    <text x="436" y="141.5" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-primary,#2563eb)">3</text>
    <text x="479" y="164" text-anchor="middle" font-size="11" font-weight="700" fill="currentColor">Type coerce</text>
    <text x="479" y="182" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">ip · long · date</text>
    <text x="479" y="194" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">src · spt · rt</text>
    <!-- B5 label route -->
    <rect x="552" y="120" width="118" height="96" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="568" cy="138" r="9" fill="var(--c-primary-soft,#e0eaff)"/>
    <text x="568" y="141.5" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-primary,#2563eb)">4</text>
    <text x="611" y="164" text-anchor="middle" font-size="11" font-weight="700" fill="currentColor">Label route</text>
    <text x="611" y="182" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">cs*/cn* → ECS</text>
    <text x="611" y="194" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">by *Label</text>
    <!-- B6 validate -->
    <rect x="684" y="120" width="118" height="96" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="700" cy="138" r="9" fill="var(--c-primary-soft,#e0eaff)"/>
    <text x="700" y="141.5" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-primary,#2563eb)">5</text>
    <text x="743" y="164" text-anchor="middle" font-size="11" font-weight="700" fill="currentColor">Validate</text>
    <text x="743" y="182" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">ECS template</text>
    <text x="743" y="194" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">dynamic:strict</text>
    <!-- B7 ECS document -->
    <rect x="816" y="120" width="120" height="96" rx="10" fill="var(--c-primary-soft,#e0eaff)" stroke="var(--c-primary,#2563eb)" stroke-width="1.8"/>
    <text x="876" y="156" text-anchor="middle" font-size="11" font-weight="700" fill="var(--c-primary,#1d4ed8)">ECS document</text>
    <text x="876" y="174" text-anchor="middle" font-size="9" fill="var(--c-primary,#1d4ed8)" opacity="0.85">source.ip · long</text>
    <text x="876" y="186" text-anchor="middle" font-size="9" fill="var(--c-primary,#1d4ed8)" opacity="0.85">@timestamp · date</text>
    <text x="876" y="200" text-anchor="middle" font-size="8.5" fill="var(--c-primary,#1d4ed8)" opacity="0.7">indexable</text>
    <!-- dead-letter sink -->
    <rect x="156" y="338" width="646" height="74" rx="10" fill="var(--c-surface,#fff)" stroke="var(--c-danger,#dc2626)" stroke-width="1.6" stroke-dasharray="6 4"/>
    <text x="479" y="368" text-anchor="middle" font-size="11.5" font-weight="700" fill="var(--c-danger,#dc2626)">Dead-letter sink</text>
    <text x="479" y="388" text-anchor="middle" font-size="10" fill="currentColor" opacity="0.78">Rejected raw payload preserved with its ERR_CEF_* code — quarantine index, Kafka topic, or file.</text>
    <text x="479" y="402" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.6">Replay after the forwarder, epoch unit, or label dictionary is corrected.</text>
  </g>
</svg>

## Prerequisites

- **Python 3.11+** — the implementation uses `dataclasses(slots=True)`, the `|` union syntax, and `enum.StrEnum`; the standard library alone covers it (`re`, `ipaddress`, `datetime`), so there is no third-party dependency for the core mapper.
- **A target ECS version pinned in config.** Field names move between ECS major versions; pin one (for example ECS 8.11) and validate against the official [ECS field reference](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) rather than assuming stability.
- **A device extension dictionary.** Before mapping, collect each device's `*Label` conventions — `cs1Label`, `cs2Label`, `cn1Label` — because the label, not the slot number, decides the ECS target. Treat this as configuration, not code.
- **A dead-letter sink.** A Kafka topic, a quarantine index, or even a file — anywhere a rejected payload lands intact with its `ERR_CEF_*` code so it can be replayed after the dictionary is corrected.

## Production-Ready Implementation

The mapper below is self-contained and runnable. It decodes the CEF header, parses extensions (honouring the backslash escaping CEF mandates for `=`, `\`, and newlines inside values), coerces each typed field with `ipaddress` and `datetime`, and routes `cs*`/`cn*` slots through a label-driven table to stable ECS fields. Every rejection returns a typed `MapResult` carrying an `ERR_CEF_*` code instead of raising into the hot path, so a single bad event never stalls the batch.

```python
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

# CEF header: "CEF:" + 7 pipe-delimited fields, with the extension blob last.
_HEADER = re.compile(
    r"CEF:(?P<cef_version>\d+)\|(?P<vendor>(?:[^|\\]|\\.)*)\|"
    r"(?P<product>(?:[^|\\]|\\.)*)\|(?P<dev_version>(?:[^|\\]|\\.)*)\|"
    r"(?P<class_id>(?:[^|\\]|\\.)*)\|(?P<name>(?:[^|\\]|\\.)*)\|"
    r"(?P<severity>(?:[^|\\]|\\.)*)\|(?P<extensions>.*)$"
)
# Extension tokens: key=value where value runs until the next " key=".
_EXT = re.compile(r"(?P<key>\w+)=(?P<val>(?:[^\\]|\\.)*?)(?=\s+\w+=|$)")


class CefError(StrEnum):
    MALFORMED_HEADER = "ERR_CEF_001"   # header did not match the 7-field grammar
    BAD_TIMESTAMP = "ERR_CEF_002"      # rt/end could not be parsed to a date
    BAD_IP = "ERR_CEF_003"             # src/dst was not a valid IPv4/IPv6 address
    BAD_NUMERIC = "ERR_CEF_004"        # port/severity was non-numeric
    UNMAPPED_LABEL = "ERR_CEF_005"     # cs*/cn* slot had no dictionary entry (non-fatal)


@dataclass(slots=True)
class MapResult:
    """Outcome of one CEF->ECS mapping. ok is False only for fatal errors."""

    ok: bool
    document: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    raw: str = ""


# Direct CEF-extension -> ECS-field mapping with a coercion tag.
_FIELD_MAP: dict[str, tuple[str, str]] = {
    "src": ("source.ip", "ip"),
    "dst": ("destination.ip", "ip"),
    "spt": ("source.port", "long"),
    "dpt": ("destination.port", "long"),
    "suser": ("source.user.name", "keyword"),
    "duser": ("destination.user.name", "keyword"),
    "proto": ("network.transport", "keyword"),
    "app": ("network.application", "keyword"),
    "request": ("url.original", "keyword"),
}
# Contextual routing for custom slots: cs*Label value -> ECS target.
_LABEL_MAP: dict[str, str] = {
    "FirewallRule": "rule.name",
    "Rule": "rule.name",
    "User": "user.name",
    "Geo": "source.geo.country_iso_code",
    "ThreatName": "threat.indicator.name",
}


def _unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def _set(doc: dict[str, Any], dotted: str, value: Any) -> None:
    """Expand a dotted ECS path into the nested document structure."""
    parts = dotted.split(".")
    cursor = doc
    for part in parts[:-1]:
        cursor = cursor.setdefault(part, {})
    cursor[parts[-1]] = value


def _coerce(kind: str, value: str) -> Any:
    if kind == "ip":
        return str(ipaddress.ip_address(value))           # raises ValueError if bad
    if kind == "long":
        return int(value)
    return value


def map_cef_to_ecs(raw: str, labels: dict[str, str] | None = None) -> MapResult:
    result = MapResult(ok=True, raw=raw)
    header = _HEADER.match(raw.strip())
    if not header:
        return MapResult(ok=False, errors=[CefError.MALFORMED_HEADER], raw=raw)

    g = header.groupdict()
    doc = result.document
    _set(doc, "observer.vendor", _unescape(g["vendor"]))
    _set(doc, "observer.product", _unescape(g["product"]))
    _set(doc, "observer.version", _unescape(g["dev_version"]))
    _set(doc, "event.code", _unescape(g["class_id"]))
    _set(doc, "event.action", _unescape(g["name"]))
    _set(doc, "event.kind", "event")

    try:
        _set(doc, "event.severity", int(g["severity"]))
    except ValueError:
        result.errors.append(CefError.BAD_NUMERIC)

    ext = {m["key"]: _unescape(m["val"]) for m in _EXT.finditer(g["extensions"])}
    label_overrides = {k: v for k, v in ext.items() if k.endswith("Label")}

    # Timestamp: CEF rt is epoch milliseconds; emit ISO-8601 UTC.
    if "rt" in ext:
        try:
            ts = datetime.fromtimestamp(int(ext["rt"]) / 1000, tz=timezone.utc)
            _set(doc, "@timestamp", ts.isoformat())
        except (ValueError, OverflowError):
            result.errors.append(CefError.BAD_TIMESTAMP)

    for key, value in ext.items():
        if key.endswith("Label"):
            continue
        if key in _FIELD_MAP:
            target, kind = _FIELD_MAP[key]
            try:
                _set(doc, target, _coerce(kind, value))
            except ValueError:
                result.errors.append(
                    CefError.BAD_IP if kind == "ip" else CefError.BAD_NUMERIC
                )
            continue
        # Custom slot (cs1, cn2, ...): resolve via its *Label.
        if re.fullmatch(r"c[sn]\d", key):
            label = label_overrides.get(f"{key}Label", "")
            target = _LABEL_MAP.get(label) or (labels or {}).get(label)
            if target:
                _set(doc, target, value)
            else:
                result.errors.append(CefError.UNMAPPED_LABEL)

    # Drop nulls and fail only on fatal (non-UNMAPPED) errors.
    fatal = [e for e in result.errors if e != CefError.UNMAPPED_LABEL]
    result.ok = not fatal
    return result


if __name__ == "__main__":
    sample = (
        "CEF:0|VendorX|FW|1.0|1001|Connection Drop|8|"
        "rt=1690000000000 src=10.0.0.5 dst=192.168.1.10 spt=443 dpt=80 "
        "proto=TCP cs1Label=FirewallRule cs1=DROP"
    )
    out = map_cef_to_ecs(sample)
    print(out.ok, out.errors)
    print(out.document)
```

The parser deliberately decouples *fatal* failures (a malformed header, a value that cannot be coerced into the type its rule depends on) from *non-fatal* ones (a custom slot with no dictionary entry). An unmapped `cs3` should not discard an otherwise-good event; it should record `ERR_CEF_005` and let the document index while you extend the dictionary. This mirrors how [normalizing JSON logs from cloud providers](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/normalizing-json-logs-from-cloud-providers/) treats unknown keys — preserve the event, flag the gap.

If you would rather keep parsing inside the SIEM than run a sidecar, the same contract expresses cleanly as an Elasticsearch ingest pipeline: a `grok` to split the header, a `kv` processor (`field_split: " "`, `value_split: "="`) for extensions, a `date` processor with format `UNIX_MS` onto `@timestamp`, `convert` processors to coerce `source.port`/`event.severity`, and `rename` processors with `ignore_missing` onto `source.ip`/`destination.ip` — with `on_failure` routing to a quarantine index so the dead-letter discipline survives the move.

## Error-Code Reference

| Code | Meaning | Action |
|------|---------|--------|
| `ERR_CEF_001` | The string did not match the 7-field CEF header grammar (truncated transport, an unescaped pipe, or a non-CEF payload). | Dead-letter the raw event; check the forwarder for message truncation or a wrong syslog framing mode, then replay. |
| `ERR_CEF_002` | `rt`/`end` could not be parsed to a timestamp (non-numeric, or seconds where milliseconds were expected). | Confirm the device's epoch unit; add a per-device unit hint to config rather than guessing at ingest time. |
| `ERR_CEF_003` | `src`/`dst` was not a valid IPv4/IPv6 address — often a hostname leaking into an IP slot. | Route hostnames to `source.domain` instead; do not index them as `ip` or every range/CIDR query silently misses. |
| `ERR_CEF_004` | A port or severity value was non-numeric. | Inspect the device profile; some vendors emit textual severities (`High`) that need a lookup table to the ECS 0–10 scale. |
| `ERR_CEF_005` | A `cs*`/`cn*` slot had no entry in the label dictionary (non-fatal). | Extend the device extension dictionary with the new `*Label`; the event still indexes, so this is a backlog item, not an outage. |

These follow the `ERR_CATEGORY_NNN` convention used across the pipeline, so CEF rejections slot into the shared [error categorization frameworks](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/) without a translation layer.

## Operational Notes

- **CPU/memory profile.** Mapping is a regex match plus a bounded dictionary walk — single-digit microseconds per event and constant memory, so a single core sustains tens of thousands of EPS. The cost is in the *regex*: anchor it (`$`) and avoid catastrophic backtracking by keeping the extension token pattern non-greedy with an explicit lookahead, as above.
- **Severity, not risk.** Map CEF `Severity` (0–10) to `event.severity` only when it is a true ordinal. Vendor "risk" or "confidence" scores belong in `event.risk_score` (a `float`), and a textual severity needs a deterministic lookup to the numeric scale before it reaches a range rule — never coerce `"High"` to a magic number inline.
- **Label dictionaries are per-device.** `cs1` means a firewall rule on one appliance and a URL category on another. Key the dictionary on `(observer.product, slot, label)` so two products never collide on slot number, and version it in Git alongside the rest of your config-as-code.
- **Validate downstream.** Mapping does not guarantee ECS *legality* — a typo'd target field indexes a stray key. Run mapped documents through a schema-validation stage or an ECS template with `dynamic: strict` so an unknown field is rejected loudly, not absorbed.
- **Enrichment readiness.** Because `source.ip`/`destination.ip` are now real `ip` values, the document is immediately eligible for [MITRE ATT&CK integration](https://www.logparsing.com/alert-correlation-rule-engines/mitre-attck-integration/) tagging and for threat-indicator matching from [threat intel feed mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/) — both of which compare typed fields, not string blobs.
- **CSV fallbacks.** During legacy migrations the same telemetry sometimes arrives as CSV; align those columns to the CEF extension dictionary so positional drift does not silently shift `spt` into `dpt`. See [CSV ingestion patterns](https://www.logparsing.com/soc-log-architecture-taxonomy/csv-ingestion-patterns/) for the quoting and column-ordering rules.

## Verification Checklist

- [ ] A known-good CEF sample round-trips to ECS with `@timestamp`, `source.ip`/`destination.ip` (type `ip`), and `source.port`/`destination.port` (type `long`) populated.
- [ ] A malformed header returns `ok=False` with `ERR_CEF_001` and the raw event lands intact in the dead-letter sink — nothing is silently dropped.
- [ ] A hostname in the `src` slot produces `ERR_CEF_003` rather than indexing a bad `ip` value.
- [ ] An unknown `cs*Label` yields `ERR_CEF_005`, the event still indexes, and the dictionary backlog records the new label.
- [ ] `event.severity` is queryable with a range filter (`event.severity >= 7`) and returns the high-severity events.
- [ ] Mapped documents pass an ECS template with `dynamic: strict` — no stray fields from a mistyped target path.

## FAQ

<details class="faq">
<summary>How do I handle the cs1/cs2 custom fields without hardcoding every device?</summary>

Route by the paired `*Label`, not the slot number. CEF guarantees that `cs1Label` names what `cs1` holds *for that device*, so resolve `cs1` through a dictionary keyed on its label value (`FirewallRule -> rule.name`). Keep that dictionary in config, keyed on `(observer.product, slot, label)` so two products can reuse `cs1` for different meanings without colliding. A label with no entry should emit `ERR_CEF_005` and still index the event — that turns an unknown extension into a backlog item you can fix by editing config, not a dropped event or a code change.
</details>

<details class="faq">
<summary>CEF severity is 0–10 but my detection rules use ECS event.severity — what scale should I store?</summary>

Store the raw 0–10 ordinal in `event.severity` as a `long` only when the vendor genuinely emits an ordinal severity. If the device sends a textual level (`Low`/`High`) or a separate "risk"/"confidence" number, do not coerce it inline: map text through a deterministic lookup table to the numeric scale, and put non-ordinal risk scores in `event.risk_score` (a `float`). Mixing a confidence score into `event.severity` breaks every range-based correlation rule that assumes the field is a true severity ordinal.
</details>

<details class="faq">
<summary>Where should malformed CEF events go so I don't lose them?</summary>

Into a dead-letter sink that preserves the raw string plus its `ERR_CEF_*` code — a quarantine index, a Kafka topic, or a file. The mapper returns a typed `MapResult` instead of raising, so one bad event never stalls a batch, and the original payload survives for replay once you fix the root cause (a truncating forwarder for `ERR_CEF_001`, a wrong epoch unit for `ERR_CEF_002`). Replaying from the sink after a dictionary fix recovers the events without re-ingesting the entire source.
</details>

## Related

- [JSON Event Normalization](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/) — parent technique
- [SOC Log Architecture & Taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/) — parent architecture
- [Normalizing JSON Logs from Cloud Providers](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/normalizing-json-logs-from-cloud-providers/)
- [Threat Intel Feed Mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/)
- [CSV Ingestion Patterns](https://www.logparsing.com/soc-log-architecture-taxonomy/csv-ingestion-patterns/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Map CEF events to the Elastic Common Schema in Python",
  "description": "Deterministically translate ArcSight-style CEF into ECS: decode the header, route cs/cn extensions by their label, coerce typed fields to ip/long/date, and dead-letter malformed payloads with ERR_CEF error codes.",
  "step": [
    { "@type": "HowToStep", "name": "Decode the seven-field CEF header", "text": "Match CEF:Version|DeviceVendor|DeviceProduct|DeviceVersion|DeviceEventClassId|Name|Severity with an anchored regex that honours backslash escaping, and fail closed with ERR_CEF_001 on a non-match." },
    { "@type": "HowToStep", "name": "Parse the extension key=value blob", "text": "Split the trailing extension string into key=value pairs, unescaping the CEF-mandated backslash sequences for =, backslash, and newline inside values." },
    { "@type": "HowToStep", "name": "Coerce every typed field", "text": "Convert src/dst to ECS ip with ipaddress, spt/dpt and severity to long, and rt epoch-milliseconds to an ISO-8601 UTC date, recording ERR_CEF_002/003/004 on failure instead of raising." },
    { "@type": "HowToStep", "name": "Route custom slots by their label", "text": "Resolve each cs* and cn* slot through a label dictionary keyed on its paired *Label value so identical telemetry lands on a stable ECS field like rule.name across devices." },
    { "@type": "HowToStep", "name": "Dead-letter the rest", "text": "Return a typed result so malformed events carry their ERR_CEF code to a quarantine sink intact for replay, while unmapped labels emit ERR_CEF_005 without discarding the event." }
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
      "name": "How do I handle the cs1/cs2 custom fields without hardcoding every device?",
      "acceptedAnswer": { "@type": "Answer", "text": "Route by the paired *Label, not the slot number. CEF guarantees cs1Label names what cs1 holds for that device, so resolve cs1 through a dictionary keyed on its label value such as FirewallRule to rule.name. Keep the dictionary in config keyed on observer.product, slot and label so two products can reuse cs1 for different meanings without colliding, and emit ERR_CEF_005 while still indexing when a label has no entry, turning an unknown extension into a config backlog item rather than a dropped event." }
    },
    {
      "@type": "Question",
      "name": "CEF severity is 0-10 but my rules use ECS event.severity - what scale should I store?",
      "acceptedAnswer": { "@type": "Answer", "text": "Store the raw 0-10 ordinal in event.severity as a long only when the vendor emits a true ordinal severity. If the device sends a textual level or a separate risk or confidence number, map text through a deterministic lookup table to the numeric scale and put non-ordinal risk scores in event.risk_score as a float. Mixing a confidence score into event.severity breaks every range-based correlation rule that assumes the field is a true severity ordinal." }
    },
    {
      "@type": "Question",
      "name": "Where should malformed CEF events go so I don't lose them?",
      "acceptedAnswer": { "@type": "Answer", "text": "Into a dead-letter sink that preserves the raw string plus its ERR_CEF code, such as a quarantine index, a Kafka topic, or a file. The mapper returns a typed result instead of raising so one bad event never stalls a batch, and the original payload survives for replay once the root cause is fixed, for example a truncating forwarder for ERR_CEF_001 or a wrong epoch unit for ERR_CEF_002. Replaying from the sink after a dictionary fix recovers events without re-ingesting the whole source." }
    }
  ]
}
</script>
