---
title: "Validating JSON Logs Against JSON Schema in Python"
description: "Field-level validation of JSON security logs with the Python jsonschema Draft 2020-12 validator — FormatChecker for ipv4/date-time, best_match error extraction, dotted-key handling, and ERR_JSONSCHEMA_NNN routing."
slug: validating-json-logs-against-json-schema
type: article
breadcrumb: "Validating JSON Logs Against JSON Schema"
datePublished: 2025-09-22
dateModified: 2026-06-27
---

# Validating JSON Logs Against JSON Schema in Python

Generic `try/except json.loads()` confirms a log is *parseable* but never proves the decoded object carries the typed fields a correlation rule depends on, so malformed-but-valid JSON slips straight through to detection logic. This page drills the single technique of asserting a decoded record against a formal JSON Schema document with Python's `jsonschema` library — the deep field-level check that runs inside a [schema validation pipeline](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/), itself one stage of the broader [Log Ingestion & Parsing Workflows](https://www.logparsing.com/log-ingestion-parsing-workflows/) pipeline. The focus here is narrow and practical: choosing the right draft, turning on format assertion, and extracting one precise, actionable error per failing record instead of a wall of nested validator output.

## Root-Cause Context

JSON looks self-describing, which lulls teams into trusting it structurally. In a SOC the opposite is true: every vendor emits a different shape and changes it without notice. A decoded object is syntactically valid JSON yet still wrong for detection in three recurring ways.

First, **type drift**. An agent serializes `event.severity` as the string `"8"` after a library upgrade. `json.loads()` accepts it; a correlation rule keyed on `severity >= 7` does an integer comparison against a string and either raises or silently never matches. Second, **format violations that pass type checks**. `source.ip` arrives as `"not-an-ip"` or an IPv6 literal where the mapping assumes IPv4 — a perfectly good string, a useless network indicator. Third, **the dotted-key trap unique to ECS-style logs**. [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html) field names like `event.id` are commonly emitted as flat top-level keys with literal dots (`{"event.id": "..."}`), not as a nested `{"event": {"id": "..."}}` object. A schema written against the wrong representation rejects every record. JSON Schema is the only mechanism that catches all three deterministically, before the record reaches normalization or [alert severity scoring](https://www.logparsing.com/alert-correlation-rule-engines/dynamic-severity-scoring/), where a mis-typed field corrupts the score rather than failing loudly.

## Prerequisites

The reference uses the interpreted `jsonschema` library specifically because it exposes rich, walkable error objects (`best_match`, `iter_errors`, JSON paths) that a compiled validator hides — exactly what you need for per-field diagnosis. Target Python 3.11+ for `StrEnum`.

```bash
python3 -m venv .venv
source .venv/bin/activate
# fqdn/rfc3339-validator back the "format" assertions for ipv4 and date-time
pip install "jsonschema>=4.21" "rfc3339-validator>=0.1.4" "fqdn>=1.5"
```

Assumptions: transport has already decoded bytes to a Python `dict` (the ingestion stage handles the `orjson` decode guard and the async batching); this stage receives an object and proves its fields. Validation is pure CPU and stateless, so it parallelizes cleanly behind [async log batching](https://www.logparsing.com/log-ingestion-parsing-workflows/async-log-batching/).

## Production-Ready Implementation

The key decisions: pin `Draft202012Validator` so behavior is reproducible across `jsonschema` upgrades; attach a `FormatChecker` so `"format": "ipv4"` and `"date-time"` are *asserted* rather than treated as documentation (format is annotation-only by default); and collapse the validator's error tree to a single `best_match` so each record yields one stable `ERR_JSONSCHEMA_NNN` code.

<svg viewBox="0 0 940 384" role="img" aria-labelledby="vj-t vj-d" xmlns="http://www.w3.org/2000/svg" style="max-width:100%;height:auto;color:var(--c-text)">
  <title id="vj-t">From a decoded record to one stable JSON Schema error code</title>
  <desc id="vj-d">A decoded record first passes a structural guard: if it is not a dict it routes to ERR_JSONSCHEMA_001 NOT_OBJECT. A dict is run through iter_errors, whose full tree of failures is collapsed by best_match to a single most-relevant ValidationError; when best_match returns None the record passes as (True, None, "ok"). Otherwise the error's validator keyword is mapped to a stable code: required to ERR_JSONSCHEMA_002 MISSING_FIELD, type to ERR_JSONSCHEMA_003 TYPE_MISMATCH, format to ERR_JSONSCHEMA_004 FORMAT, and any other keyword such as enum or bounds to ERR_JSONSCHEMA_005 CONSTRAINT.</desc>
  <defs>
    <marker id="vj-fwd" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-primary,#2563eb)"/>
    </marker>
    <marker id="vj-err" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-danger,#dc2626)"/>
    </marker>
    <marker id="vj-ok" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-success,#16a34a)"/>
    </marker>
  </defs>
  <text x="24" y="26" font-family="var(--font-sans)" font-size="16" font-weight="700" fill="currentColor">One record &#8594; one error code</text>
  <text x="24" y="46" font-family="var(--font-sans)" font-size="11.5" fill="currentColor" opacity="0.72">best_match collapses the whole error tree to one ValidationError; its validator keyword names the code.</text>
  <!-- forward spine arrows -->
  <g stroke="var(--c-primary,#2563eb)" stroke-width="2" fill="none" marker-end="url(#vj-fwd)">
    <line x1="174" y1="135" x2="206" y2="135"/>
    <line x1="364" y1="135" x2="396" y2="135"/>
    <line x1="572" y1="135" x2="636" y2="135"/>
  </g>
  <text x="380" y="127" text-anchor="middle" font-family="var(--font-sans)" font-size="9" fill="currentColor" opacity="0.7">dict</text>
  <text x="604" y="127" text-anchor="middle" font-family="var(--font-sans)" font-size="9" fill="currentColor" opacity="0.7">error</text>
  <g font-family="var(--font-sans)">
    <!-- N1 decoded record -->
    <rect x="24" y="96" width="150" height="78" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <text x="99" y="129" text-anchor="middle" font-size="12.5" font-weight="700" fill="currentColor">Decoded record</text>
    <text x="99" y="147" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">object from transport</text>
    <!-- N2 structural guard -->
    <rect x="206" y="96" width="158" height="78" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <text x="285" y="129" text-anchor="middle" font-size="12.5" font-weight="700" fill="currentColor">Structural guard</text>
    <text x="285" y="147" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">isinstance(record, dict)</text>
    <!-- N3 best_match collapse -->
    <rect x="396" y="96" width="176" height="78" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <text x="484" y="124" text-anchor="middle" font-size="12.5" font-weight="700" fill="currentColor">Collapse error tree</text>
    <text x="484" y="140" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">iter_errors(record)</text>
    <text x="484" y="153" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">&#8594; best_match &#8594; 1 error</text>
    <!-- N4 keyword switch -->
    <rect x="636" y="96" width="150" height="78" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <text x="711" y="129" text-anchor="middle" font-size="12.5" font-weight="700" fill="currentColor">Map the keyword</text>
    <text x="711" y="147" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">match error.validator</text>
    <!-- branch: not a dict -> ERR_001 -->
    <line x1="285" y1="174" x2="285" y2="300" stroke="var(--c-danger,#dc2626)" stroke-width="2" fill="none" marker-end="url(#vj-err)"/>
    <text x="293" y="240" font-size="9" fill="var(--c-danger,#dc2626)">not a dict</text>
    <rect x="206" y="300" width="158" height="64" rx="10" fill="var(--c-surface,#fff)" stroke="var(--c-danger,#dc2626)" stroke-opacity="0.55" stroke-width="1.5"/>
    <text x="285" y="326" text-anchor="middle" font-size="11" font-weight="700" fill="var(--c-danger,#dc2626)">ERR_JSONSCHEMA_001</text>
    <text x="285" y="344" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.78">NOT_OBJECT</text>
    <text x="285" y="356" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.62">array / scalar / null</text>
    <!-- branch: best_match None -> pass -->
    <line x1="484" y1="174" x2="484" y2="300" stroke="var(--c-success,#16a34a)" stroke-width="2" fill="none" marker-end="url(#vj-ok)"/>
    <text x="492" y="240" font-size="9" font-weight="700" fill="var(--c-success-strong,#15803d)">None</text>
    <rect x="396" y="300" width="176" height="64" rx="10" fill="var(--c-surface,#fff)" stroke="var(--c-success,#16a34a)" stroke-opacity="0.55" stroke-width="1.5"/>
    <text x="484" y="328" text-anchor="middle" font-size="11.5" font-weight="700" fill="var(--c-success-strong,#15803d)">PASS</text>
    <text x="484" y="347" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.78">(True, None, "ok")</text>
    <!-- bus from N4 to the four coded outputs -->
    <g stroke="var(--c-danger,#dc2626)" stroke-width="2" fill="none">
      <line x1="786" y1="135" x2="800" y2="135"/>
      <line x1="800" y1="56" x2="800" y2="296"/>
      <line x1="800" y1="56" x2="816" y2="56" marker-end="url(#vj-err)"/>
      <line x1="800" y1="136" x2="816" y2="136" marker-end="url(#vj-err)"/>
      <line x1="800" y1="216" x2="816" y2="216" marker-end="url(#vj-err)"/>
      <line x1="800" y1="296" x2="816" y2="296" marker-end="url(#vj-err)"/>
    </g>
    <!-- coded outputs -->
    <rect x="818" y="32" width="118" height="48" rx="9" fill="var(--c-surface,#fff)" stroke="var(--c-danger,#dc2626)" stroke-opacity="0.5" stroke-width="1.3"/>
    <text x="877" y="50" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.68">required</text>
    <text x="877" y="66" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-danger,#dc2626)">ERR_..._002</text>
    <rect x="818" y="112" width="118" height="48" rx="9" fill="var(--c-surface,#fff)" stroke="var(--c-danger,#dc2626)" stroke-opacity="0.5" stroke-width="1.3"/>
    <text x="877" y="130" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.68">type</text>
    <text x="877" y="146" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-danger,#dc2626)">ERR_..._003</text>
    <rect x="818" y="192" width="118" height="48" rx="9" fill="var(--c-surface,#fff)" stroke="var(--c-danger,#dc2626)" stroke-opacity="0.5" stroke-width="1.3"/>
    <text x="877" y="210" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.68">format</text>
    <text x="877" y="226" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-danger,#dc2626)">ERR_..._004</text>
    <rect x="818" y="272" width="118" height="48" rx="9" fill="var(--c-surface,#fff)" stroke="var(--c-danger,#dc2626)" stroke-opacity="0.5" stroke-width="1.3"/>
    <text x="877" y="290" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.68">_  (enum / bounds)</text>
    <text x="877" y="306" text-anchor="middle" font-size="10" font-weight="700" fill="var(--c-danger,#dc2626)">ERR_..._005</text>
  </g>
</svg>

```python
from __future__ import annotations

from enum import StrEnum
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import ValidationError, best_match

# ECS dotted keys are flat top-level fields, NOT a nested object — match the wire shape.
LOG_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["event.id", "@timestamp", "source.ip", "event.severity"],
    "properties": {
        "event.id": {"type": "string", "minLength": 1},
        "@timestamp": {"type": "string", "format": "date-time"},
        "source.ip": {"type": "string", "format": "ipv4"},
        "event.severity": {"type": "integer", "minimum": 0, "maximum": 10},
        "event.category": {
            "type": "string",
            "enum": ["authentication", "network", "endpoint", "cloud", "iam"],
        },
    },
    "additionalProperties": True,  # keep vendor extras for downstream normalization
}


class JsonSchemaError(StrEnum):
    NOT_OBJECT = "ERR_JSONSCHEMA_001"     # payload is not a JSON object
    MISSING_FIELD = "ERR_JSONSCHEMA_002"  # a required field is absent
    TYPE_MISMATCH = "ERR_JSONSCHEMA_003"  # field present, wrong JSON type
    FORMAT = "ERR_JSONSCHEMA_004"         # ipv4 / date-time format assertion failed
    CONSTRAINT = "ERR_JSONSCHEMA_005"     # enum / bounds / minLength violation


# Built once at import: format assertion turns "format" keywords into hard checks.
_VALIDATOR = Draft202012Validator(LOG_SCHEMA, format_checker=FormatChecker())


def _code_for(error: ValidationError) -> JsonSchemaError:
    """Map the single most-relevant ValidationError to a stable error code."""
    match error.validator:
        case "required":
            return JsonSchemaError.MISSING_FIELD
        case "type":
            return JsonSchemaError.TYPE_MISMATCH
        case "format":
            return JsonSchemaError.FORMAT
        case _:  # enum, minimum, maximum, minLength, ...
            return JsonSchemaError.CONSTRAINT


def validate_record(record: object) -> tuple[bool, JsonSchemaError | None, str]:
    """Validate one decoded JSON log. Returns (ok, error_code, human_detail)."""
    if not isinstance(record, dict):
        return False, JsonSchemaError.NOT_OBJECT, "top-level payload is not an object"

    # best_match collapses the whole error tree to the single most useful failure,
    # so a record with several problems still yields one deterministic code.
    error = best_match(_VALIDATOR.iter_errors(record))
    if error is None:
        return True, None, "ok"

    field = ".".join(str(p) for p in error.absolute_path) or "<root>"
    code = _code_for(error)
    return False, code, f"{field}: {error.message}"


if __name__ == "__main__":
    samples: list[object] = [
        {"event.id": "evt_1", "@timestamp": "2026-06-27T10:00:00Z",
         "source.ip": "203.0.113.7", "event.severity": 8, "event.category": "authentication"},
        {"event.id": "evt_2", "source.ip": "10.0.0.5", "event.severity": 5},        # missing @timestamp
        {"event.id": "evt_3", "@timestamp": "2026-06-27T10:00:00Z",
         "source.ip": "10.0.0.6", "event.severity": "high"},                         # severity is a string
        {"event.id": "evt_4", "@timestamp": "2026-06-27T10:00:00Z",
         "source.ip": "not-an-ip", "event.severity": 3},                             # bad ipv4 format
        {"event.id": "evt_5", "@timestamp": "2026-06-27T10:00:00Z",
         "source.ip": "10.0.0.8", "event.severity": 99},                            # out of bounds
        ["not", "an", "object"],                                                      # wrong top-level type
    ]
    for rec in samples:
        ok, err, detail = validate_record(rec)
        print(f"{'PASS' if ok else err:<20} {detail}")
```

Running it prints one line per record: the valid event passes; the others resolve to `ERR_JSONSCHEMA_002` (missing `@timestamp`), `003` (string severity), `004` (`source.ip` is not a valid IPv4), `005` (severity out of bounds), and `001` (top-level array). Because `best_match` ranks errors by relevance, a record with multiple defects still produces the single most actionable message rather than a tangle of nested validator output.

## Error-Code Reference

| Error code | Meaning | Action |
|---|---|---|
| `ERR_JSONSCHEMA_001` | Decoded payload is not a JSON object (array, scalar, or `null`) | Quarantine raw bytes; almost always a wrapped envelope or a batch-framing bug upstream |
| `ERR_JSONSCHEMA_002` | A `required` field is absent | Quarantine with the field name; a rising rate signals agent config drift or a vendor field rename |
| `ERR_JSONSCHEMA_003` | Field present but wrong JSON type (e.g. string `"8"` for integer) | Route to a coercion worker, or quarantine if coercion is ambiguous; usually an upstream serializer bug |
| `ERR_JSONSCHEMA_004` | `format` assertion failed — `source.ip` not IPv4, `@timestamp` not RFC 3339 | Quarantine; check for IPv6 sources or a non-UTC timestamp format the producer started emitting |
| `ERR_JSONSCHEMA_005` | Constraint failure — `enum`, `minimum`/`maximum`, `minLength` | Quarantine for review; a new enum value means the schema needs an additive update |

Codes follow the `ERR_CATEGORY_NNN` convention used across the site, so dashboards and dead-letter routing branch on the code without parsing free text. Structural rejection here is distinct from the security-meaning classification done later by the [error categorization framework](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/), which assumes the fields already exist and are well-typed.

## Operational Notes

- **Format is annotation-only by default.** Without `format_checker=FormatChecker()`, a schema with `"format": "ipv4"` validates `"not-an-ip"` as *passing*. This is the single most common silent gap — the schema looks strict but never enforces the format keywords. Always attach the checker and install the format backends (`rfc3339-validator`, `fqdn`) so `date-time`, `ipv4`, and `hostname` actually assert.
- **Match the wire shape, not the ECS model.** If records arrive with flat dotted keys (`"event.id"`), the schema's `properties` keys must be the literal dotted strings, as above. If a source emits genuinely nested objects, write nested `properties`. Mixing the two is the cause of "everything is rejected as `ERR_JSONSCHEMA_002`."
- **Build the validator once.** `Draft202012Validator(LOG_SCHEMA, ...)` lives at module scope. Re-instantiating it per record re-parses the schema and is the dominant throughput regression for the interpreted library.
- **Performance profile.** The interpreted `jsonschema` validator runs roughly 5–20x slower than a compiled `fastjsonschema` check — single-digit *milliseconds* not microseconds for a schema this size. Use it where rich error paths matter (quarantine triage, schema authoring, replay) and the compiled path in the highest-throughput hot loop; both can share the same schema document.
- **Memory and batch sizing.** Validation holds only the record under inspection, so a 1,000–2,000 record batch validated in place stays well under 10 MB. Pair it with gateway [rate limiting strategies](https://www.logparsing.com/log-ingestion-parsing-workflows/rate-limiting-strategies/) so spike overflow is shed before it reaches the validator rather than thrashing the interpreter.
- **Vendor quirk.** Some cloud sources emit `event.severity` as a float (`8.0`). JSON Schema `"type": "integer"` accepts `8.0` (a number with zero fractional part is an integer per the spec) but rejects `8.5` — decide deliberately whether to add `"multipleOf": 1` or coerce.

## Verification Checklist

- [ ] A well-formed event returns `(True, None, "ok")` and every malformed sample returns the expected `ERR_JSONSCHEMA_NNN` code.
- [ ] Removing `format_checker=FormatChecker()` makes the `"not-an-ip"` sample *pass* — confirming format assertion is actually active in your build.
- [ ] `pip show rfc3339-validator fqdn` lists both backends, so `date-time` and `ipv4`/`hostname` formats are enforced rather than skipped.
- [ ] The schema's `properties` keys match the literal field names on the wire (dotted vs nested) — verified against a real captured payload, not a doc example.
- [ ] `best_match` returns one error for a record with multiple defects (e.g. missing field *and* bad format), giving a single deterministic code.
- [ ] The validator is instantiated once at module load; no `Draft202012Validator(...)` call appears inside the per-record path.

## FAQ

<details class="faq">
<summary>Why does my schema have a "format": "ipv4" rule but invalid IPs still pass?</summary>

Because `format` is an *annotation* by default in JSON Schema, not an assertion. The validator records the format keyword but does not check it unless you pass a `FormatChecker`. Construct the validator as `Draft202012Validator(schema, format_checker=FormatChecker())` and install the optional backends (`rfc3339-validator` for `date-time`, `fqdn` for `hostname`). Without those, the format keyword is silently inert and malformed IPs and timestamps validate as correct.

</details>

<details class="faq">
<summary>How do I get one clear error per record instead of the full nested error tree?</summary>

Use `jsonschema.exceptions.best_match(validator.iter_errors(record))`. `iter_errors` yields every failure including deeply nested ones; `best_match` ranks them and returns the single most relevant `ValidationError`. Read `error.validator` to map to a stable code and `error.absolute_path` to name the offending field. This turns an unbounded error tree into one deterministic `ERR_JSONSCHEMA_NNN` label per record — far easier to dashboard and route than raw validator output.

</details>

<details class="faq">
<summary>My ECS logs have keys like "event.id" — should the schema be nested or flat?</summary>

Match whatever is on the wire. If the producer emits flat top-level keys with literal dots (`{"event.id": "..."}`), your schema's `properties` must use those exact dotted strings as keys, as shown above. If the producer emits a nested object (`{"event": {"id": "..."}}`), write nested `properties` and a nested `required`. A schema written for the wrong representation rejects every record as missing its required fields, which presents as a flood of `ERR_JSONSCHEMA_002`.

</details>

## Related

- [Schema Validation Pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/) — parent guide
- [Error Categorization Frameworks](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/)
- [Async Log Batching](https://www.logparsing.com/log-ingestion-parsing-workflows/async-log-batching/)
- [Rate Limiting Strategies](https://www.logparsing.com/log-ingestion-parsing-workflows/rate-limiting-strategies/)
- [Log Ingestion & Parsing Workflows](https://www.logparsing.com/log-ingestion-parsing-workflows/) — parent architecture

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "Article",
  "headline": "Validating JSON Logs Against JSON Schema in Python",
  "description": "Field-level validation of JSON security logs with the Python jsonschema Draft 2020-12 validator — FormatChecker for ipv4/date-time, best_match error extraction, dotted-key handling, and ERR_JSONSCHEMA_NNN routing.",
  "datePublished": "2025-09-22",
  "dateModified": "2026-06-27",
  "articleSection": "Log Ingestion & Parsing Workflows",
  "about": [
    { "@type": "Thing", "name": "JSON Schema validation" },
    { "@type": "Thing", "name": "SOC log ingestion" }
  ]
}
</script>

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "BreadcrumbList",
  "itemListElement": [
    { "@type": "ListItem", "position": 1, "name": "Log Ingestion & Parsing Workflows", "item": "https://logparsing.com/log-ingestion-parsing-workflows/" },
    { "@type": "ListItem", "position": 2, "name": "Schema Validation Pipelines", "item": "https://logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/" },
    { "@type": "ListItem", "position": 3, "name": "Validating JSON Logs Against JSON Schema", "item": "https://logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/validating-json-logs-against-json-schema/" }
  ]
}
</script>

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Validate JSON logs against a JSON Schema in Python",
  "description": "Assert decoded JSON security logs against a Draft 2020-12 schema with format checking and single-error extraction.",
  "step": [
    { "@type": "HowToStep", "name": "Define the schema to match the wire shape", "text": "Write a Draft 2020-12 JSON Schema whose property keys match the literal field names on the wire (flat dotted keys for ECS-style logs), with required fields, types, formats, and enums." },
    { "@type": "HowToStep", "name": "Build the validator with a FormatChecker", "text": "Instantiate Draft202012Validator once at module load with format_checker=FormatChecker() so ipv4 and date-time format keywords are asserted, not just annotated." },
    { "@type": "HowToStep", "name": "Extract one error per record", "text": "Run iter_errors and collapse the result with best_match to map each failing record to a single stable ERR_JSONSCHEMA_NNN code and the offending field path." },
    { "@type": "HowToStep", "name": "Route failures by code", "text": "Quarantine rejected records with their error code and detail so they can be replayed after a schema fix, distinct from downstream security categorization." }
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
      "name": "Why does my schema have a format ipv4 rule but invalid IPs still pass?",
      "acceptedAnswer": { "@type": "Answer", "text": "Because format is an annotation by default in JSON Schema, not an assertion. The validator records the format keyword but does not check it unless you pass a FormatChecker. Construct the validator as Draft202012Validator(schema, format_checker=FormatChecker()) and install the optional backends such as rfc3339-validator for date-time and fqdn for hostname. Without those, the format keyword is silently inert and malformed IPs and timestamps validate as correct." }
    },
    {
      "@type": "Question",
      "name": "How do I get one clear error per record instead of the full nested error tree?",
      "acceptedAnswer": { "@type": "Answer", "text": "Use jsonschema.exceptions.best_match over validator.iter_errors(record). iter_errors yields every failure including deeply nested ones; best_match ranks them and returns the single most relevant ValidationError. Read error.validator to map to a stable code and error.absolute_path to name the offending field, turning an unbounded error tree into one deterministic ERR_JSONSCHEMA_NNN label per record." }
    },
    {
      "@type": "Question",
      "name": "My ECS logs have keys like event.id — should the schema be nested or flat?",
      "acceptedAnswer": { "@type": "Answer", "text": "Match whatever is on the wire. If the producer emits flat top-level keys with literal dots, the schema properties must use those exact dotted strings as keys. If the producer emits a nested object, write nested properties and a nested required list. A schema written for the wrong representation rejects every record as missing its required fields, presenting as a flood of ERR_JSONSCHEMA_002." }
    }
  ]
}
</script>
</content>
</invoke>
