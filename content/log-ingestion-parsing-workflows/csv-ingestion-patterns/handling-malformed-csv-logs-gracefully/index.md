---
title: "Handling Malformed CSV Logs Gracefully"
description: "Quarantine malformed CSV security telemetry without halting ingestion — memory-safe streaming, BOM and encoding-drift detection, structural and type validation, error-coded DLQ routing, and adaptive backpressure for SOC pipelines."
slug: handling-malformed-csv-logs-gracefully
type: article
breadcrumb: "Handling Malformed CSV Logs"
datePublished: 2025-09-18
dateModified: 2026-06-27
---

# Handling Malformed CSV Logs Gracefully

A single unescaped delimiter or truncated row in a CSV export should quarantine one event, not crash the worker that is parsing a million of them. This page builds a fault-tolerant CSV reader that isolates corruption while keeping throughput flat, as one technique within [CSV Ingestion Patterns](https://www.logparsing.com/soc-log-architecture-taxonomy/csv-ingestion-patterns/) and the broader [Log Ingestion & Parsing Workflows](https://www.logparsing.com/log-ingestion-parsing-workflows/) pipeline.

## Root-Cause Context

CSV stays ubiquitous in security telemetry — EDR exports, firewall deny logs, legacy SIEM dumps, DHCP lease tables — precisely because it has no schema to enforce, and that same absence is why it corrupts in transit so reliably. The failures are not exotic. A multi-threaded log writer without a mutex interleaves two rows into one physical line. A bulk export interrupted by a network reset truncates the final record mid-quote. A vendor flips its console export from UTF-8 to UTF-8-with-BOM after a patch, and every first column now carries a leading `﻿`. An analyst pastes a comment containing a comma into a free-text `payload` field that was never quoted, and the column count silently shifts by one for that row only.

The reason these are dangerous is not the bad row itself but the failure mode of the naive reader around it. An unhandled `csv.Error` or `UnicodeDecodeError` raised mid-stream aborts the entire batch, so 4,999 valid events die alongside one malformed one. Worse, a row whose column count drifts by one parses *successfully* — it just maps `dst_ip` into the `port` field — and that silently mistyped event poisons the correlation graph downstream, producing a false negative on the detection that should have fired. Graceful handling means treating malformed data as an expected operational state: decouple raw receipt from semantic validation, so a structural anomaly is isolated and labeled before it can either halt the stream or contaminate detection logic.

<svg viewBox="0 0 980 452" role="img" aria-labelledby="csv-t csv-d" xmlns="http://www.w3.org/2000/svg" style="max-width:100%;height:auto;color:var(--c-text)">
  <title id="csv-t">Fault-tolerant CSV reader data flow with clean and dead-letter branches</title>
  <desc id="csv-d">A CSV export carrying BOM, CRLF, and unquoted-delimiter corruption is streamed by iter_rows() one record at a time with a one-row lookahead and never fully loaded; each row passes validate_row() for encoding, structure, and type checks; valid rows route to a bounded clean queue feeding the correlation engine, while faults route to an error-coded dead-letter queue tagged ERR_CATEGORY_NNN for triage and replay; a feedback path applies adaptive backpressure that throttles the reader when the dead-letter error rate exceeds five percent.</desc>
  <defs>
    <marker id="csv-fwd" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-primary,#2563eb)"/>
    </marker>
    <marker id="csv-err" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-danger,#dc2626)"/>
    </marker>
  </defs>
  <text x="24" y="30" font-family="var(--font-sans)" font-size="16" font-weight="700" fill="currentColor">Fault-tolerant CSV reader — data flow</text>
  <text x="24" y="49" font-family="var(--font-sans)" font-size="11.5" fill="currentColor" opacity="0.72">One malformed row is isolated and coded; the stream and every clean event keep flowing.</text>
  <!-- legend -->
  <g font-family="var(--font-sans)" font-size="10">
    <line x1="694" y1="26" x2="724" y2="26" stroke="var(--c-primary,#2563eb)" stroke-width="2.5"/>
    <text x="730" y="29" fill="currentColor" opacity="0.78">clean path</text>
    <line x1="694" y1="44" x2="724" y2="44" stroke="var(--c-danger,#dc2626)" stroke-width="2.5" stroke-dasharray="5 3"/>
    <text x="730" y="47" fill="currentColor" opacity="0.78">fault / backpressure</text>
  </g>
  <!-- forward connectors -->
  <g stroke="var(--c-primary,#2563eb)" stroke-width="2" fill="none" marker-end="url(#csv-fwd)">
    <line x1="176" y1="158" x2="214" y2="158"/>
    <line x1="392" y1="158" x2="430" y2="158"/>
    <path d="M614 146 L656 146 L656 108 L686 108"/>
  </g>
  <text x="640" y="128" font-family="var(--font-sans)" font-size="9.5" fill="currentColor" opacity="0.7">valid</text>
  <!-- fault branch -->
  <path d="M614 172 L640 172 L640 296 L686 296" stroke="var(--c-danger,#dc2626)" stroke-width="2" fill="none" marker-end="url(#csv-err)"/>
  <text x="648" y="220" font-family="var(--font-sans)" font-size="9.5" fill="var(--c-danger,#dc2626)">fault → code</text>
  <!-- adaptive backpressure feedback -->
  <path d="M758 342 L758 414 L304 414 L304 206" stroke="var(--c-danger,#dc2626)" stroke-width="2" fill="none" stroke-dasharray="6 4" marker-end="url(#csv-err)"/>
  <text x="531" y="408" text-anchor="middle" font-family="var(--font-sans)" font-size="10" fill="var(--c-danger,#dc2626)">adaptive backpressure — DLQ error-rate &gt; 5% throttles the reader</text>
  <g font-family="var(--font-sans)">
    <!-- 1: CSV source -->
    <rect x="24" y="112" width="152" height="92" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <text x="100" y="150" text-anchor="middle" font-size="13" font-weight="600" fill="currentColor">CSV export</text>
    <text x="100" y="169" text-anchor="middle" font-size="10" fill="currentColor" opacity="0.72">EDR · firewall · SIEM</text>
    <text x="100" y="184" text-anchor="middle" font-size="10" fill="var(--c-danger,#dc2626)" opacity="0.9">BOM · CRLF · unquoted ,</text>
    <!-- 2: streaming reader -->
    <rect x="214" y="112" width="178" height="92" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <text x="303" y="148" text-anchor="middle" font-size="12.5" font-weight="600" font-family="var(--font-mono,monospace)" fill="currentColor">iter_rows()</text>
    <text x="303" y="167" text-anchor="middle" font-size="10" fill="currentColor" opacity="0.72">one-row lookahead</text>
    <text x="303" y="182" text-anchor="middle" font-size="10" fill="currentColor" opacity="0.72">streamed, never loaded</text>
    <!-- 3: validator -->
    <rect x="430" y="112" width="184" height="92" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <text x="522" y="148" text-anchor="middle" font-size="12.5" font-weight="600" font-family="var(--font-mono,monospace)" fill="currentColor">validate_row()</text>
    <text x="522" y="167" text-anchor="middle" font-size="10" fill="currentColor" opacity="0.72">encoding · structure</text>
    <text x="522" y="182" text-anchor="middle" font-size="10" fill="currentColor" opacity="0.72">type checks</text>
    <!-- 4: clean queue -->
    <rect x="686" y="72" width="186" height="72" rx="10" fill="var(--c-primary-soft,#e0eaff)" stroke="var(--c-primary,#2563eb)" stroke-opacity="0.55" stroke-width="1.5"/>
    <text x="779" y="103" text-anchor="middle" font-size="12.5" font-weight="600" fill="currentColor">clean queue</text>
    <text x="779" y="122" text-anchor="middle" font-size="10" fill="currentColor" opacity="0.78">→ correlation engine</text>
    <!-- 5: DLQ -->
    <rect x="686" y="250" width="186" height="92" rx="10" fill="var(--c-surface,#fff)" stroke="var(--c-danger,#dc2626)" stroke-opacity="0.6" stroke-width="1.5"/>
    <text x="779" y="284" text-anchor="middle" font-size="12.5" font-weight="600" fill="currentColor">error-coded DLQ</text>
    <text x="779" y="303" text-anchor="middle" font-size="10.5" font-family="var(--font-mono,monospace)" fill="var(--c-danger,#dc2626)">ERR_CATEGORY_NNN</text>
    <text x="779" y="321" text-anchor="middle" font-size="10" fill="currentColor" opacity="0.72">triage · replay</text>
  </g>
</svg>

## Prerequisites

This technique needs nothing beyond the standard library — `csv`, `asyncio`, `re`, and `dataclasses` — which matters operationally because the ingestion edge should carry as few dependencies as possible.

- **Python 3.11+** for `dataclasses(slots=True)` and modern `asyncio` semantics.
- Open files with `newline=""` so the `csv` module owns newline handling (embedded newlines inside quoted fields stay intact) and with `encoding="utf-8-sig"` so a byte-order mark is stripped transparently rather than surfacing as a phantom first column.
- A bounded dead-letter sink — an on-disk spool, a Kafka topic, or an object-store prefix — to receive quarantined rows with their error codes for later triage and replay.
- A known column contract. The example below assumes a six-field flow record (`timestamp, src_ip, dst_ip, port, action, payload`); adapt `EXPECTED_COLUMNS` and the type checks to your source schema.

## Production-Ready Implementation

The module below streams the file one row at a time — never materializing it — using a one-row lookahead so the physical last record can be distinguished from a mid-file short row (premature EOF versus a schema mismatch). Undecodable bytes become `U+FFFD` via `errors="replace"` and are caught as an encoding fault instead of killing the stream; `csv.Error` from an unterminated quote is caught and labeled rather than propagated. Clean events flow to a bounded queue (which supplies natural backpressure), failures are dead-lettered with an `ERR_CATEGORY_NNN` code, and the reader self-throttles when the error rate crosses a threshold.

```python
from __future__ import annotations

import asyncio
import csv
import logging
import re
from dataclasses import dataclass, field
from typing import Iterator, Optional

logger = logging.getLogger("soc.csv_ingest")

EXPECTED_COLUMNS = 6
COLUMN_NAMES = ("timestamp", "src_ip", "dst_ip", "port", "action", "payload")
IPV4 = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$")
ISO_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
REPLACEMENT = "�"  # U+FFFD: a byte that failed to decode under errors="replace"


@dataclass(slots=True)
class LogEvent:
    raw_row: list[str]
    parsed: dict[str, str] = field(default_factory=dict)
    error_code: Optional[str] = None


@dataclass(slots=True)
class IngestionMetrics:
    processed: int = 0
    quarantined: int = 0
    error_distribution: dict[str, int] = field(default_factory=dict)

    def record(self, code: str) -> None:
        self.quarantined += 1
        self.error_distribution[code] = self.error_distribution.get(code, 0) + 1

    @property
    def error_rate(self) -> float:
        return self.quarantined / self.processed if self.processed else 0.0


def iter_rows(path: str) -> Iterator[tuple[list[str], bool, Optional[str]]]:
    """Yield (row, is_final, parse_error) one row at a time without loading the file.

    utf-8-sig strips any BOM; errors='replace' turns undecodable bytes into U+FFFD
    (flagged later as ERR_ENC_002); csv.Error (unterminated quote / truncation) is
    caught as ERR_QUOTE_005 so a single bad row never aborts the whole stream.
    """
    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        prev: Optional[list[str]] = None
        while True:
            try:
                row = next(reader)
            except StopIteration:
                if prev is not None:
                    yield prev, True, None  # buffered row was the physical last
                return
            except csv.Error as exc:
                logger.warning("ERR_QUOTE_005 csv parse error: %s", exc)
                yield [], False, "ERR_QUOTE_005"
                continue
            if prev is not None:
                yield prev, False, None
            prev = row


def validate_row(row: list[str], is_final: bool, parse_error: Optional[str]) -> LogEvent:
    """Structural and semantic validation with deterministic error categorization."""
    if parse_error:
        return LogEvent(raw_row=row, error_code=parse_error)
    if any(REPLACEMENT in cell for cell in row):
        return LogEvent(raw_row=row, error_code="ERR_ENC_002")
    if len(row) != EXPECTED_COLUMNS:
        # a short row at physical EOF is a truncated payload, not a schema mismatch
        short_at_eof = is_final and len(row) < EXPECTED_COLUMNS
        return LogEvent(raw_row=row, error_code="ERR_TRUNC_004" if short_at_eof else "ERR_STRUCT_001")

    timestamp, src_ip, dst_ip, port, _action, _payload = row
    if not ISO_TS.match(timestamp):
        return LogEvent(raw_row=row, error_code="ERR_TYPE_003")
    if not (IPV4.match(src_ip) and IPV4.match(dst_ip)):
        return LogEvent(raw_row=row, error_code="ERR_TYPE_003")
    if not port.isdigit() or not (0 <= int(port) <= 65535):
        return LogEvent(raw_row=row, error_code="ERR_TYPE_003")
    return LogEvent(raw_row=row, parsed=dict(zip(COLUMN_NAMES, row)))


async def ingest_csv(
    path: str,
    clean: asyncio.Queue[LogEvent],
    dlq: asyncio.Queue[LogEvent],
    *,
    yield_every: int = 5_000,
    max_error_rate: float = 0.05,
) -> IngestionMetrics:
    """Stream, validate, categorize, and route — with adaptive backpressure."""
    metrics = IngestionMetrics()
    for row, is_final, parse_error in iter_rows(path):
        event = validate_row(row, is_final, parse_error)
        metrics.processed += 1
        if event.error_code:
            metrics.record(event.error_code)
            await dlq.put(event)            # blocks on a full bounded queue = backpressure
        else:
            await clean.put(event)
        if metrics.processed % yield_every == 0:
            await asyncio.sleep(0)          # cooperative yield to drain consumers
            if metrics.error_rate > max_error_rate:
                logger.error(
                    "adaptive backpressure: error_rate=%.3f > %.3f (source likely corrupt)",
                    metrics.error_rate, max_error_rate,
                )
                await asyncio.sleep(0.5)    # throttle the reader, let the DLQ catch up
    return metrics


async def _drain(q: asyncio.Queue[LogEvent], sink: list[LogEvent]) -> None:
    while True:
        sink.append(await q.get())
        q.task_done()


async def main(path: str) -> tuple[IngestionMetrics, list[LogEvent], list[LogEvent]]:
    clean: asyncio.Queue[LogEvent] = asyncio.Queue(maxsize=10_000)
    dlq: asyncio.Queue[LogEvent] = asyncio.Queue(maxsize=10_000)
    clean_sink: list[LogEvent] = []
    dlq_sink: list[LogEvent] = []
    drains = [asyncio.create_task(_drain(clean, clean_sink)),
              asyncio.create_task(_drain(dlq, dlq_sink))]
    metrics = await ingest_csv(path, clean, dlq)
    await clean.join()
    await dlq.join()
    for d in drains:
        d.cancel()
    return metrics, clean_sink, dlq_sink


if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO)
    m, _ok, _bad = asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "telemetry_export.csv"))
    logger.info("processed=%d quarantined=%d distribution=%s",
                m.processed, m.quarantined, m.error_distribution)
```

Clean events are exactly the records that have passed structural and type checks, which is the boundary where the [schema validation pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/) model expects type-enforced input; routing this reader's output through a bounded queue is the same memory-safe pattern used by [async log batching](https://www.logparsing.com/log-ingestion-parsing-workflows/async-log-batching/) for higher-volume sources.

## Error-Code Reference

Codes follow the `ERR_CATEGORY_NNN` convention so the dead-letter sink is triageable by category, and each maps to a recoverable-versus-fatal disposition handled by the downstream [error categorization frameworks](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/).

| Code | Meaning | Action |
|------|---------|--------|
| `ERR_STRUCT_001` | Row length mismatch — expected `N` columns, got `M` (mid-file) | Quarantine; check for an unquoted delimiter injected into a free-text field, or a header change from a vendor export update |
| `ERR_ENC_002` | Invalid byte sequence (`U+FFFD` present) or encoding/BOM drift | Re-decode the source with the correct charset; if BOM is the only issue, `utf-8-sig` already absorbs it — alert on a sustained rate |
| `ERR_TYPE_003` | Type/format failure — bad timestamp, non-IPv4 address, or out-of-range port | Route to a normalization worker for coercion; if persistent, the column order or source schema has shifted |
| `ERR_TRUNC_004` | Short row at physical EOF — premature/truncated export | Re-pull the export; treat as a transient transfer fault and replay rather than discard |
| `ERR_QUOTE_005` | Unterminated quote or unescaped delimiter raising `csv.Error` | Quarantine the offending row; if frequent, mandate RFC 4180-compliant quoting at the source (`https://www.rfc-editor.org/rfc/rfc4180`) |

Categorizing this way enables disposition routing rather than blanket dropping: `ERR_TRUNC_004` and `ERR_QUOTE_005` are transient and should be replayed after a re-pull, `ERR_TYPE_003` is a candidate for auto-coercion, and a spike in `ERR_STRUCT_001` is the signature of an upstream vendor format change worth paging on.

## Operational Notes

- **Memory profile.** The reader holds exactly one buffered row (the lookahead) plus whatever sits in the two bounded queues; resident memory is `queue_max × 2 × avg_row_size`, flat regardless of file size. A 40 GB export streams through the same footprint as a 40 MB one.
- **Throughput.** `csv.reader` is C-accelerated and will saturate a single core at roughly hundreds of thousands of rows per second; the per-row regex checks dominate cost, so pre-compiled patterns (as above) matter. If validation becomes the bottleneck, shard files across a process pool rather than threading — the GIL gates the regex work.
- **Strict vs lenient mode.** High-fidelity sources (EDR, firewall deny) should fail fast and quarantine. Low-priority telemetry (DHCP, proxy access) can run a lenient pass that attempts field-shift repair on `ERR_STRUCT_001` before quarantining, trading precision for retention.
- **Backpressure under a flood.** A misconfigured or compromised source can emit millions of malformed rows in seconds; the `max_error_rate` throttle here is a local safety valve, but the durable fix is enforcing [rate limiting strategies](https://www.logparsing.com/log-ingestion-parsing-workflows/rate-limiting-strategies/) at the ingestion gateway so a single bad feed cannot starve the others.
- **Vendor quirks.** Some appliances emit `"N/A"`, `"-"`, or `"null"` literals in numeric fields and CRLF line endings on a Unix host; `newline=""` neutralizes the line-ending issue, but the type checks must explicitly reject sentinel strings or they will silently coerce to garbage.

## Verification Checklist

- [ ] A file seeded with one unterminated-quote row still emits every other row — the stream does not abort on `ERR_QUOTE_005`.
- [ ] `metrics.processed` equals clean events plus quarantined events (conservation holds; no row is silently lost).
- [ ] A BOM-prefixed UTF-8 file produces zero `ERR_ENC_002` (the BOM is absorbed), while a Latin-1 file with high bytes produces `ERR_ENC_002` rather than a crash.
- [ ] A file truncated mid-final-row yields `ERR_TRUNC_004` on that row, not `ERR_STRUCT_001`.
- [ ] Resident memory stays flat between a 40 MB and a 40 GB input under the same `maxsize`.
- [ ] Every DLQ entry carries a populated `error_code`, and each code resolves to a row in the reference table.

## FAQ

<details class="faq">
<summary>Why not just wrap the whole parse in try/except and skip bad files?</summary>

Because a file-level `try/except` is all-or-nothing: one malformed row anywhere in a 5,000-row export discards the other 4,999 valid security events, creating correlation gaps that look like quiet periods rather than failures. Catching errors at the row level — `csv.Error` per `next()` call, `U+FFFD` per field, column count per row — quarantines only the genuinely broken record and lets every clean event reach the correlation engine with a deterministic, labeled audit trail of what was dropped and why.
</details>

<details class="faq">
<summary>How do I tell a truncated export apart from a row that is just missing fields?</summary>

Position. A short row anywhere except the physical end of the file is a structural defect — almost always an unquoted delimiter shifting the column count — and is labeled `ERR_STRUCT_001`. A short row that *is* the last record in the file is the signature of a transfer that was cut off mid-write, so it is labeled `ERR_TRUNC_004`. The one-row lookahead in `iter_rows` exists precisely to make that distinction, because the two faults have opposite remediations: re-pull the export for truncation, investigate the source format for a structural mismatch.
</details>

## Related

- [CSV Ingestion Patterns](https://www.logparsing.com/soc-log-architecture-taxonomy/csv-ingestion-patterns/) — parent topic
- [Log Ingestion & Parsing Workflows](https://www.logparsing.com/log-ingestion-parsing-workflows/) — parent architecture
- [Schema Validation Pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/)
- [Error Categorization Frameworks](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/)
- [Rate Limiting Strategies](https://www.logparsing.com/log-ingestion-parsing-workflows/rate-limiting-strategies/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Handle malformed CSV logs gracefully in a SOC ingestion pipeline",
  "description": "Stream CSV security telemetry row by row, detect encoding, structural, type, truncation, and quoting faults, route failures to an error-coded dead-letter queue, and apply adaptive backpressure without halting ingestion.",
  "step": [
    { "@type": "HowToStep", "name": "Stream rows without loading the file", "text": "Open with utf-8-sig and newline='' and read one row at a time with a one-row lookahead so memory stays flat and the physical last row is distinguishable from a mid-file short row." },
    { "@type": "HowToStep", "name": "Catch parse and encoding faults inline", "text": "Use errors='replace' to turn undecodable bytes into U+FFFD flagged as ERR_ENC_002, and catch csv.Error as ERR_QUOTE_005 so a single bad row never aborts the stream." },
    { "@type": "HowToStep", "name": "Validate structure and types", "text": "Reject wrong column counts as ERR_STRUCT_001 (or ERR_TRUNC_004 at EOF) and enforce timestamp, IPv4, and port checks, emitting ERR_TYPE_003 on failure." },
    { "@type": "HowToStep", "name": "Route clean and failed events", "text": "Push validated events to a bounded clean queue feeding correlation, and dead-letter failures with their ERR_CATEGORY_NNN code for triage and replay." },
    { "@type": "HowToStep", "name": "Apply adaptive backpressure", "text": "Yield cooperatively every few thousand rows and throttle the reader when the quarantine rate exceeds a threshold so a corrupt source cannot starve healthy feeds." }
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
      "name": "Why not just wrap the whole CSV parse in try/except and skip bad files?",
      "acceptedAnswer": { "@type": "Answer", "text": "A file-level try/except is all-or-nothing: one malformed row in a 5,000-row export discards the other 4,999 valid security events, creating correlation gaps that look like quiet periods rather than failures. Catching errors at the row level quarantines only the genuinely broken record and lets every clean event reach correlation with a deterministic, labeled audit trail of what was dropped and why." }
    },
    {
      "@type": "Question",
      "name": "How do I tell a truncated CSV export apart from a row that is just missing fields?",
      "acceptedAnswer": { "@type": "Answer", "text": "Position. A short row anywhere except the physical end of the file is a structural defect, usually an unquoted delimiter shifting the column count, labeled ERR_STRUCT_001. A short row that is the last record is the signature of a transfer cut off mid-write, labeled ERR_TRUNC_004. A one-row lookahead makes that distinction because the two faults have opposite remediations: re-pull for truncation, investigate the source format for a structural mismatch." }
    }
  ]
}
</script>
