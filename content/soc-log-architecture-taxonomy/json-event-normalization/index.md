---
title: "JSON Event Normalization for SOC Pipelines"
description: "Deterministic JSON event normalization for SOC pipelines: nested flattening, ECS field mapping, Pydantic validation gates, DLQ routing, and correlation-ready output."
slug: json-event-normalization
type: guide
breadcrumb: "JSON Event Normalization"
datePublished: 2025-10-03
dateModified: 2026-06-27
---

# JSON Event Normalization for SOC Pipelines

JSON event normalization is the deterministic transformation layer that converts heterogeneous, vendor-specific telemetry into a single query-ready schema. It is the stage that decides whether your detection rules fire reliably or fragment across a dozen vendor field names. This page is part of the broader [SOC Log Architecture & Taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/) pipeline, and it focuses on one technique: taking arbitrary JSON payloads from EDR agents, cloud control planes, and network sensors and emitting Elastic Common Schema (ECS) records that the correlation engine can trust. Without strict normalization, raw JSON introduces parsing drift, false-positive inflation, and silent detection gaps the moment a vendor renames a key or nests a field one level deeper.

## Problem Framing

Consider a SOC ingesting roughly 40,000 events per second across three sources: a CrowdStrike-style EDR emitting deeply nested JSON, AWS CloudTrail records wrapped in an outer `Records[]` array, and an identity provider streaming flat sign-in events. Each source uses a different key for the same concept — `LocalIP`, `sourceIPAddress`, and `ipAddress` all mean `source.ip`. Three concrete failures follow:

1. **Field-name fragmentation.** A correlation rule that joins endpoint and identity events on `source.ip` matches nothing, because each source spells the field differently. The rule reports zero hits and the gap is invisible until an incident is missed in review.
2. **Nested-structure mismatch.** CloudTrail nests the actor under `userIdentity.arn`; the EDR nests it under `actor.user.name`. A flat detection query referencing `user.name` silently returns null, dropping the event out of behavioral baselines.
3. **Type drift.** One source emits `source.port` as the string `"443"`, another as the integer `443`. Range comparisons and aggregations break, and the SIEM either rejects the document or coerces it inconsistently across shards.

The fix is a normalization stage that flattens nested objects, unwinds arrays, maps every vendor key onto a canonical ECS field, and enforces types at a validation gate before anything reaches the correlation layer. Everything below builds that stage.

## Prerequisites & Environment

- **Python 3.11+** — pattern matching and faster `json` parsing help on hot paths.
- **`pydantic` v2** (`pip install "pydantic>=2.6"`) — typed validation and coercion at the parser boundary.
- **`orjson`** (`pip install orjson`) — optional, 2–5x faster JSON decode for high-volume streams.
- A canonical schema definition aligned to [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html). This is the same field contract enforced by the site's [schema validation pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/), so normalization output and validation gate agree by construction.
- A dead-letter sink (Kafka topic, SQS queue, or an append-only file) for rejected payloads.

Treat the field-mapping table itself as infrastructure-as-code: version it, review it, and ship it through CI so a schema change can never be applied out of band.

## Architecture Overview

<svg viewBox="0 0 980 430" role="img" aria-labelledby="jne-t jne-d" xmlns="http://www.w3.org/2000/svg" style="max-width:100%;height:auto;color:var(--c-text)">
  <title id="jne-t">JSON event normalization data flow with dead-letter branches</title>
  <desc id="jne-d">Raw vendor JSON from EDR, CloudTrail, and identity sources enters a five-gate chain: orjson decode, array unwind that fans out CloudTrail Records arrays, recursive flatten into dotted keys, a vendor-to-ECS field map, and a Pydantic validate-and-coerce gate. The decode gate routes truncated or oversized payloads to a dead-letter sink as ERR_PARSE_001 or ERR_SIZE_004; the map gate routes missing required targets as ERR_MAP_003; the validation gate routes uncoercible records as ERR_SCHEMA_002. Surviving events get a deterministic correlation_id stamped and a canonical ECS document published to the message bus for enrichment and correlation, while rejection-rate and field-coverage metrics stream to a time-series database.</desc>
  <defs>
    <marker id="jne-fwd" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-primary,#2563eb)"/>
    </marker>
    <marker id="jne-err" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-danger,#dc2626)"/>
    </marker>
  </defs>
  <text x="28" y="28" font-family="var(--font-sans)" font-size="16" font-weight="700" fill="currentColor">JSON event normalization — five-gate data flow</text>
  <text x="28" y="47" font-family="var(--font-sans)" font-size="11.5" fill="currentColor" opacity="0.72">Every event exits as a canonical ECS document or a coded rejection in the dead-letter sink — never silently dropped.</text>
  <!-- forward connectors -->
  <g stroke="var(--c-primary,#2563eb)" stroke-width="2" fill="none" marker-end="url(#jne-fwd)">
    <line x1="146" y1="188" x2="160" y2="188"/>
    <line x1="278" y1="188" x2="292" y2="188"/>
    <line x1="410" y1="188" x2="424" y2="188"/>
    <line x1="542" y1="188" x2="556" y2="188"/>
    <line x1="674" y1="188" x2="688" y2="188"/>
    <line x1="806" y1="188" x2="820" y2="188"/>
  </g>
  <!-- error branches -->
  <g stroke="var(--c-danger,#dc2626)" stroke-width="2" fill="none" marker-end="url(#jne-err)">
    <line x1="219" y1="236" x2="219" y2="328"/>
    <line x1="615" y1="236" x2="615" y2="328"/>
    <line x1="747" y1="236" x2="747" y2="328"/>
  </g>
  <g font-family="var(--font-sans)" font-size="9" fill="var(--c-danger,#dc2626)" text-anchor="middle">
    <text x="219" y="292">ERR_PARSE_001</text>
    <text x="219" y="304">ERR_SIZE_004</text>
    <text x="615" y="298">ERR_MAP_003</text>
    <text x="747" y="298">ERR_SCHEMA_002</text>
  </g>
  <g font-family="var(--font-sans)">
    <!-- source -->
    <rect x="28" y="140" width="118" height="96" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <text x="87" y="172" text-anchor="middle" font-size="11" font-weight="700" fill="currentColor">Raw JSON</text>
    <text x="87" y="190" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">EDR · CloudTrail</text>
    <text x="87" y="202" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">· IdP feeds</text>
    <text x="87" y="220" text-anchor="middle" font-size="8.5" fill="currentColor" opacity="0.6">~40k EPS</text>
    <!-- gate 1 decode -->
    <rect x="160" y="140" width="118" height="96" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="176" cy="158" r="9" fill="var(--c-primary-soft,#e0eaff)"/>
    <text x="176" y="161.5" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-primary,#2563eb)">1</text>
    <text x="219" y="184" text-anchor="middle" font-size="11" font-weight="700" fill="currentColor">orjson decode</text>
    <text x="219" y="202" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">+ size guard</text>
    <text x="219" y="214" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">bytes → object</text>
    <!-- gate 2 unwind -->
    <rect x="292" y="140" width="118" height="96" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="308" cy="158" r="9" fill="var(--c-primary-soft,#e0eaff)"/>
    <text x="308" y="161.5" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-primary,#2563eb)">2</text>
    <text x="351" y="184" text-anchor="middle" font-size="11" font-weight="700" fill="currentColor">array unwind</text>
    <text x="351" y="202" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">Records[]</text>
    <text x="351" y="214" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">fan-out</text>
    <!-- gate 3 flatten -->
    <rect x="424" y="140" width="118" height="96" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="440" cy="158" r="9" fill="var(--c-primary-soft,#e0eaff)"/>
    <text x="440" y="161.5" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-primary,#2563eb)">3</text>
    <text x="483" y="184" text-anchor="middle" font-size="11" font-weight="700" fill="currentColor">flatten</text>
    <text x="483" y="202" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">nested →</text>
    <text x="483" y="214" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">dotted keys</text>
    <!-- gate 4 map -->
    <rect x="556" y="140" width="118" height="96" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="572" cy="158" r="9" fill="var(--c-primary-soft,#e0eaff)"/>
    <text x="572" y="161.5" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-primary,#2563eb)">4</text>
    <text x="615" y="184" text-anchor="middle" font-size="11" font-weight="700" fill="currentColor">vendor → ECS</text>
    <text x="615" y="202" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">candidate map</text>
    <text x="615" y="214" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">first present wins</text>
    <!-- gate 5 validate -->
    <rect x="688" y="140" width="118" height="96" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="704" cy="158" r="9" fill="var(--c-primary-soft,#e0eaff)"/>
    <text x="704" y="161.5" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-primary,#2563eb)">5</text>
    <text x="747" y="184" text-anchor="middle" font-size="11" font-weight="700" fill="currentColor">Pydantic gate</text>
    <text x="747" y="202" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">validate +</text>
    <text x="747" y="214" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">coerce types</text>
    <!-- output -->
    <rect x="820" y="140" width="132" height="96" rx="10" fill="var(--c-primary-soft,#e0eaff)" stroke="var(--c-primary,#2563eb)" stroke-opacity="0.55" stroke-width="1.5"/>
    <text x="886" y="170" text-anchor="middle" font-size="11" font-weight="700" fill="var(--c-primary,#2563eb)">ECS document</text>
    <text x="886" y="188" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.8">stamp correlation_id</text>
    <text x="886" y="200" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.8">→ message bus</text>
    <text x="886" y="218" text-anchor="middle" font-size="8.5" fill="currentColor" opacity="0.62">enrich · correlate</text>
    <!-- DLQ -->
    <rect x="160" y="328" width="646" height="62" rx="10" fill="var(--c-danger-soft,#fdeaea)" stroke="var(--c-danger,#dc2626)" stroke-opacity="0.55" stroke-width="1.5"/>
    <text x="483" y="354" text-anchor="middle" font-size="11.5" font-weight="700" fill="var(--c-danger,#dc2626)">Forensic dead-letter sink</text>
    <text x="483" y="372" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.75">retains raw payload + typed ERR_* code — queryable, replay-safe after a map fix</text>
    <text x="483" y="384" text-anchor="middle" font-size="8.5" fill="currentColor" opacity="0.6">rejection-rate &amp; field-coverage counters stream to TSDB</text>
  </g>
</svg>

The flow is a chain of gates: decode, unwind arrays into discrete events, flatten nested objects into dotted keys, apply the vendor-to-ECS map, then validate and coerce. An event either clears the validation gate and advances to enrichment and correlation, or it is diverted to the dead-letter path with a typed error code. The state of any event is always knowable from the last gate it cleared.

## Step-by-Step Implementation

### Step 1 — Decode and unwind array envelopes

Cloud audit feeds wrap many events in an outer array (`Records[]` for CloudTrail). Unwind it deterministically so each element becomes one normalized event, and decode defensively.

```python
import orjson
from typing import Any, Iterator


def decode_and_unwind(raw: bytes) -> Iterator[dict[str, Any]]:
    """Decode a raw payload and yield one event dict per logical event.

    Handles both single-object payloads and array envelopes such as
    CloudTrail's {"Records": [...]} without loading the stream twice.
    """
    payload = orjson.loads(raw)

    if isinstance(payload, dict) and isinstance(payload.get("Records"), list):
        yield from (rec for rec in payload["Records"] if isinstance(rec, dict))
    elif isinstance(payload, list):
        yield from (rec for rec in payload if isinstance(rec, dict))
    elif isinstance(payload, dict):
        yield payload
    else:
        raise ValueError(f"unsupported top-level JSON type: {type(payload).__name__}")
```

### Step 2 — Flatten nested objects to dotted keys

Recursive flattening turns `{"userIdentity": {"arn": "..."}}` into `{"userIdentity.arn": "..."}`, with deterministic prefixing so deeply nested keys never collide. Arrays of scalars are preserved; arrays of objects are left for explicit handling in the map step.

```python
from typing import Any


def flatten(obj: dict[str, Any], parent: str = "", sep: str = ".") -> dict[str, Any]:
    """Flatten a nested JSON object into single-level dotted keys.

    Scalar arrays are kept intact; nested dicts are recursed with a
    stable prefix so identical leaf names under different parents do
    not overwrite one another.
    """
    flat: dict[str, Any] = {}
    for key, value in obj.items():
        compound = f"{parent}{sep}{key}" if parent else key
        if isinstance(value, dict):
            flat.update(flatten(value, compound, sep))
        else:
            flat[compound] = value
    return flat
```

### Step 3 — Map vendor keys onto canonical ECS fields

The mapping table is the heart of normalization. Each source declares an ordered list of candidate source keys per ECS target; the first present, non-null value wins. Keeping the table data-driven means adding a vendor is a config change, not a code change.

```python
from typing import Any

# Ordered candidates: first present value wins. Drives all sources.
ECS_FIELD_MAP: dict[str, tuple[str, ...]] = {
    "event.id":        ("eventID", "id", "event_id"),
    "event.action":    ("eventName", "action", "event_type"),
    "@timestamp":      ("eventTime", "timestamp", "@timestamp"),
    "source.ip":       ("sourceIPAddress", "LocalIP", "src_ip", "source.address"),
    "source.port":     ("sourcePort", "src_port", "source.port"),
    "user.name":       ("userIdentity.userName", "actor.user.name", "user", "identity.username"),
    "cloud.provider":  ("eventSource", "cloud.provider"),
    "process.name":    ("process.name", "executable.name", "process"),
}


def map_to_ecs(flat: dict[str, Any]) -> dict[str, Any]:
    """Project a flattened event onto canonical ECS field names."""
    out: dict[str, Any] = {}
    for ecs_field, candidates in ECS_FIELD_MAP.items():
        for candidate in candidates:
            value = flat.get(candidate)
            if value not in (None, ""):
                out[ecs_field] = value
                break
    return out
```

### Step 4 — Validate, coerce, and emit at the gate

A Pydantic model is the final gate. It coerces types (string ports to integers, raw strings to `IPvAnyAddress`), rejects malformed records, and stamps a deterministic `correlation_id` so replays are idempotent.

```python
import hashlib
import logging
import sys
from typing import Any, Iterator

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, ValidationError

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("soc_normalizer")


class NormalizedEvent(BaseModel):
    """Canonical ECS-aligned event emitted to the correlation engine."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    event_id: str = Field(alias="event.id")
    event_action: str = Field(alias="event.action")
    timestamp_utc: str = Field(alias="@timestamp")
    source_ip: IPvAnyAddress | None = Field(default=None, alias="source.ip")
    source_port: int | None = Field(default=None, alias="source.port")
    user_name: str | None = Field(default=None, alias="user.name")
    cloud_provider: str | None = Field(default=None, alias="cloud.provider")
    process_name: str | None = Field(default=None, alias="process.name")
    correlation_id: str | None = None


def normalize(raw: bytes) -> Iterator[dict[str, Any]]:
    """End-to-end: decode → unwind → flatten → map → validate → emit."""
    for event in decode_and_unwind(raw):
        mapped = map_to_ecs(flatten(event))
        try:
            validated = NormalizedEvent.model_validate(mapped)
        except ValidationError as exc:
            logger.warning(
                "ERR_SCHEMA_002 normalization rejected event",
                extra={"errors": exc.errors(include_url=False)},
            )
            yield {"status": "rejected", "code": "ERR_SCHEMA_002", "raw": mapped}
            continue

        seed = f"{validated.event_id}|{validated.timestamp_utc}".encode()
        validated.correlation_id = hashlib.sha256(seed).hexdigest()[:32]
        logger.info("event normalized", extra={"event_id": validated.event_id})
        yield validated.model_dump(by_alias=True, mode="json")
```

The pipeline rejects malformed payloads before they contaminate correlation, and because `correlation_id` is derived only from stable input fields, reprocessing the same raw payload yields byte-identical output.

## Schema & Validation Integration

Normalization does not own the schema — it conforms to it. The `NormalizedEvent` model here is the same ECS contract enforced downstream by [schema validation pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/), so a field that normalizes cleanly here will not be rejected later. Two integration rules keep the two stages aligned:

- **Single source of truth for field names.** `ECS_FIELD_MAP` keys and the model aliases must reference identical ECS targets. Drift between them is the most common cause of "normalized but rejected" events.
- **Coercion belongs at this gate, not downstream.** Convert `"443"` to `443` and a raw string to a validated IP here. Once an event passes, every consumer can assume types are correct, which is what makes cross-source joins on `source.ip` and `user.name` reliable.

When a vendor introduces an array of objects — for example `process.children[]` — decide explicitly whether to unwind it into discrete events or aggregate it into a canonical list field. Leaving array handling implicit is how correlation rules break silently under a new integration.

## Error Handling & DLQ Routing

Every rejection carries a typed error code so the dead-letter queue is queryable and the failure mode is unambiguous. These codes feed the same [error categorization framework](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/) used across the ingestion stack.

| Error code | Trigger | Recovery path |
| --- | --- | --- |
| `ERR_PARSE_001` | `orjson.loads` fails — truncated or non-JSON payload | DLQ with raw bytes; replay after transport fix |
| `ERR_SCHEMA_002` | Pydantic validation fails — missing required field or uncoercible type | DLQ with mapped dict; patch `ECS_FIELD_MAP` and replay |
| `ERR_MAP_003` | Required ECS target had no candidate present | DLQ; add the vendor's key to the map's candidate list |
| `ERR_SIZE_004` | Payload exceeds the configured byte ceiling | Reject without parsing to protect memory |

Route rejects to a forensic dead-letter sink that retains the raw payload alongside the code — never auto-correct critical-feed events in place. Because normalization is idempotent, replaying a DLQ batch after a map fix is safe and produces no duplicates downstream.

```python
MAX_PAYLOAD_BYTES = 1_048_576  # 1 MiB ceiling per event


def guard_size(raw: bytes) -> None:
    """Reject oversized payloads before any parse work is done."""
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise ValueError("ERR_SIZE_004 payload exceeds 1 MiB ceiling")
```

## Performance Tuning

Normalization sits on the hot path, so its cost is paid on every event. Practical levers:

- **Decode with `orjson`.** On nested cloud audit records, `orjson.loads` typically runs 2–5x faster than the standard library and is the single biggest win on JSON-heavy feeds.
- **Batch, don't trickle.** Normalize in batches of 500–1,000 events per worker invocation to amortize logging and bus-publish overhead. Larger batches raise tail latency without improving throughput once the CPU is saturated.
- **Cap concurrency to cores.** A worker pool of `min(32, os.cpu_count() * 2)` saturates CPU-bound normalization without thrashing the scheduler. JSON parsing and Pydantic validation are CPU-bound, so oversubscribing yields no gain.
- **Hold a memory ceiling.** With the 1 MiB per-event guard and streaming (generator-based) normalization, resident memory stays bounded regardless of file size — the pipeline never materializes a whole stream.
- **Target sub-millisecond per event.** A flat IdP event should normalize in well under 1 ms; a deeply nested CloudTrail record in 1–3 ms. Sustained times above that point to an oversized map or redundant flattening.

## Verification & Observability

Confirm correct operation with concrete signals, not vibes:

- **Round-trip assertion.** For a known fixture, assert that `normalize()` output contains the expected `source.ip` as a validated IP and that `correlation_id` is stable across two runs.
- **Rejection-rate metric.** Emit a counter per error code to your TSDB. A sudden rise in `ERR_MAP_003` means a vendor changed a key — an early warning of schema drift.
- **Field-coverage gauge.** Track the percentage of events populating each optional ECS field. A drop to zero on `user.name` for one source flags a broken nested path before detections degrade.
- **Structured log lines.** Every accept logs `event normalized` with `event_id`; every reject logs the code and Pydantic error list, so the DLQ is fully explainable from logs alone.

```python
def assert_normalizes(raw: bytes, expected_ip: str) -> None:
    """Minimal verification harness for a known-good fixture."""
    results = list(normalize(raw))
    assert results and results[0].get("status") != "rejected", "event was rejected"
    first = results[0]
    assert first["source.ip"] == expected_ip, first["source.ip"]
    assert first["correlation_id"] == list(normalize(raw))[0]["correlation_id"]
```

## Troubleshooting

- **All events land in the DLQ with `ERR_SCHEMA_002`.** A required field alias does not match any `ECS_FIELD_MAP` target. Confirm `event.id`, `event.action`, and `@timestamp` resolve a candidate for this source; required fields with no mapping reject every record.
- **`source.ip` is always null.** The vendor nests the address (`source.address`, `userIdentity.ipAddress`) and the flat candidate list misses it. Inspect `flatten()` output and add the dotted key to the candidate tuple.
- **Type errors on `source.port`.** The source emits the port as a string the validator cannot coerce (e.g. `"N/A"`). Add a sentinel-stripping step in the map, or widen the candidate list to the numeric field.
- **Duplicate events downstream after a replay.** `correlation_id` is being seeded from a volatile field (ingest time) instead of stable input. Seed only from `event.id` and the source timestamp so replays stay idempotent.
- **CloudTrail records arrive as one giant event.** The `Records[]` envelope was not unwound. Confirm `decode_and_unwind` runs before `flatten`, or the array is flattened into indexed keys instead of fanned out.

## FAQ

<details class="faq">
<summary>Should I normalize to ECS or OCSF?</summary>

Pick one canonical schema and enforce it everywhere; mixing them reintroduces the field fragmentation you are trying to remove. This site standardizes on Elastic Common Schema because most SIEM correlation content assumes ECS field names, but the same `ECS_FIELD_MAP` pattern works unchanged for OCSF — only the target keys change. What matters is that normalization output and the downstream validation contract reference the identical names.

</details>

<details class="faq">
<summary>How do I handle a vendor that nests the same field at different depths across event types?</summary>

List every known path as an ordered candidate for that ECS target. Because `map_to_ecs` takes the first present, non-null value, `("userIdentity.userName", "actor.user.name", "user")` resolves correctly whether the source put the username two levels deep or at the root. When a genuinely new path appears it surfaces as `ERR_MAP_003`, which tells you exactly which candidate list to extend.

</details>

<details class="faq">
<summary>Where should enrichment happen — before or after normalization?</summary>

Always after. Threat-intel lookups, geo-IP, and asset tagging must operate on canonical field names, not vendor aliases, or you maintain a separate enrichment rule per source. Normalize first so `source.ip` is consistent, then feed the clean event into [threat intel feed mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/) and append matches as nested objects such as `threat.indicator.matched`.

</details>

<details class="faq">
<summary>Is it safe to log the raw payload when an event is rejected?</summary>

Only into the forensic DLQ, never into general application logs. Raw payloads routinely contain credentials, tokens, and PII. The rejection logger here emits the Pydantic error list and the mapped (not raw) dict; the raw bytes go only to the access-controlled dead-letter sink, where redaction and retention policy apply.

</details>

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Normalize heterogeneous JSON events into a canonical ECS schema for SOC correlation",
  "description": "A five-gate normalization pipeline: decode, unwind array envelopes, flatten nested objects, map vendor keys to ECS fields, then validate and coerce at a Pydantic gate with DLQ routing for rejects.",
  "step": [
    { "@type": "HowToStep", "name": "Decode and unwind array envelopes", "text": "Decode the raw payload with orjson and yield one event per element of CloudTrail-style Records[] arrays." },
    { "@type": "HowToStep", "name": "Flatten nested objects to dotted keys", "text": "Recursively flatten nested JSON into single-level dotted keys with stable prefixing to avoid leaf-name collisions." },
    { "@type": "HowToStep", "name": "Map vendor keys onto canonical ECS fields", "text": "Use an ordered candidate list per ECS target so the first present non-null value wins, keeping vendor onboarding a config change." },
    { "@type": "HowToStep", "name": "Validate, coerce, and emit at the gate", "text": "Validate with a Pydantic model that coerces types and stamps a deterministic correlation_id, routing rejects to the DLQ with a typed error code." }
  ]
}
</script>

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "FAQPage",
  "mainEntity": [
    { "@type": "Question", "name": "Should I normalize to ECS or OCSF?", "acceptedAnswer": { "@type": "Answer", "text": "Pick one canonical schema and enforce it everywhere. This site standardizes on Elastic Common Schema, but the same candidate-map pattern works for OCSF by changing only the target keys. Normalization output and the downstream validation contract must reference identical names." } },
    { "@type": "Question", "name": "How do I handle a vendor that nests the same field at different depths?", "acceptedAnswer": { "@type": "Answer", "text": "List every known path as an ordered candidate for that ECS target. The mapper takes the first present non-null value, so a username two levels deep or at the root resolves correctly. A new path surfaces as ERR_MAP_003, indicating which candidate list to extend." } },
    { "@type": "Question", "name": "Where should enrichment happen, before or after normalization?", "acceptedAnswer": { "@type": "Answer", "text": "Always after. Threat-intel, geo-IP, and asset tagging must operate on canonical field names, not vendor aliases. Normalize first so source.ip is consistent, then enrich and append matches as nested objects such as threat.indicator.matched." } },
    { "@type": "Question", "name": "Is it safe to log the raw payload when an event is rejected?", "acceptedAnswer": { "@type": "Answer", "text": "Only into the access-controlled forensic DLQ, never general logs. Raw payloads contain credentials and PII. Log the Pydantic error list and the mapped dict instead, and route raw bytes only to the dead-letter sink under redaction and retention policy." } }
  ]
}
</script>

## Related

- [SOC Log Architecture & Taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/) — parent overview
- [CSV Ingestion Patterns](https://www.logparsing.com/soc-log-architecture-taxonomy/csv-ingestion-patterns/)
- [Syslog RFC Standards](https://www.logparsing.com/soc-log-architecture-taxonomy/syslog-rfc-standards/)
- [Threat Intel Feed Mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/)
- [How to Map CEF to ECS Schema](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/how-to-map-cef-to-ecs-schema/)
- [Normalizing JSON Logs from Cloud Providers](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/normalizing-json-logs-from-cloud-providers/)
