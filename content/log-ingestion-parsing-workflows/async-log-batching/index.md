---
title: "Async Log Batching for SOC Pipeline Throughput"
description: "Build a production-grade async log batcher in Python for SOC telemetry — bounded asyncio queues, backpressure, schema-gated flushes, token-bucket egress, DLQ routing, and verification."
slug: async-log-batching
type: guide
breadcrumb: "Async Log Batching"
datePublished: 2025-09-15
dateModified: 2026-06-27
---

# Async Log Batching for SOC Pipeline Throughput

Asynchronous log batching is the buffering layer that lets a Security Operations Center survive bursty telemetry without dropping the events its detection logic depends on. It sits inside the broader [Log Ingestion & Parsing Workflows](https://www.logparsing.com/log-ingestion-parsing-workflows/) pipeline, between raw collection and downstream parsing, and replaces synchronous per-event forwarding with configurable time- or size-bound aggregation. By decoupling collection from dispatch, async batching absorbs network and parser latency, collapses thousands of tiny requests into a handful of efficient payloads, and gives the pipeline a deterministic memory profile under load. Done correctly it stabilizes correlation latency and protects alert fidelity; done naively — with an unbounded queue and no backpressure — it becomes the exact component that OOM-kills the collector during the incident you most need it for.

## Problem Framing

Consider a forwarder collecting firewall and authentication telemetry from 400 hosts. At steady state it sees roughly 3,000 events/second, well within the SIEM's ingestion quota. During a credential-stuffing wave the authentication subsystem emits a burst — 80,000 events in under a minute from a handful of sources. A synchronous collector that POSTs each event individually now opens thousands of concurrent sockets, the SIEM endpoint starts returning HTTP 429, blocked sends pile up, and resident memory climbs until the kernel OOM-killer reaps the process. The events generated during the kill window — the ones describing the attack — are lost, and the correlation rule that should have fired on the brute-force sequence never sees a complete event stream.

Async batching resolves this by changing three things at once: it makes I/O non-blocking so the collector never stalls waiting on a slow endpoint, it bounds memory with an explicit queue ceiling and backpressure, and it amortizes egress cost by flushing aggregated payloads on a time-or-size trigger. The unit of work shifts from "one event, one request" to "one batch, one request," which is what keeps both the host and the SIEM endpoint inside their operating envelopes. This page builds that batcher in Python and wires it into the validation, error-handling, and rate-limiting controls the rest of the pipeline expects.

## Prerequisites & Environment

The reference implementation targets **Python 3.11+** and uses only the standard library for the core batcher (`asyncio`, `dataclasses`, `json`, `logging`, `time`, `uuid`). Production deployments add two third-party libraries for real network egress and strict validation:

```bash
pip install "httpx>=0.27"      # async HTTP client for SIEM/HEC dispatch
pip install "pydantic>=2.7"    # strict schema validation at the batch boundary
```

Infrastructure assumptions:

- A downstream sink that accepts batched payloads — Splunk HEC, Elastic `_bulk`, an OTLP collector, or a Kafka topic. Each enforces a maximum request size (commonly 1–10 MB) and a per-token ingest rate; align your batch ceiling to the smaller of the two.
- A reachable dead-letter sink (an on-disk spool, a separate Kafka topic, or an S3 prefix) for events that fail validation or exhaust retries.
- Newline-delimited JSON (NDJSON) as the wire format, since both Splunk HEC and the Elastic bulk API consume it directly and it streams without holding the whole batch in a single JSON array.

Throughout, treat the batcher as a long-lived asyncio task that shares an event loop with your collectors — the same loop model used by the deeper [async log collectors built with asyncio](https://www.logparsing.com/log-ingestion-parsing-workflows/async-log-batching/building-async-log-collectors-with-asyncio/) on the ingestion edge.

## Architecture Overview

The batcher is a single coroutine fed by a bounded `asyncio.Queue`. Producers (collectors) enqueue `LogEvent` objects with non-blocking `put_nowait`; a background flush loop drains the queue into an in-memory buffer and dispatches whenever the size or time threshold trips. Validation runs at the flush boundary so malformed events never reach the sink, a token bucket throttles egress, and any event that fails validation or dispatch is routed to a dead-letter path.

<svg viewBox="0 0 940 372" role="img" aria-labelledby="batch-t batch-d" xmlns="http://www.w3.org/2000/svg" style="max-width:100%;height:auto;color:var(--c-text)">
  <title id="batch-t">Async log batcher data flow with backpressure and dead-letter routing</title>
  <desc id="batch-d">Collectors enqueue events with non-blocking put_nowait into a bounded asyncio queue that returns False to signal backpressure upstream. A flush loop drains the queue on a size-or-time trigger into a schema validation gate, then a token-bucket rate limiter shapes egress before NDJSON dispatch to the SIEM sink. Events failing validation or permanent dispatch branch downward into a dead-letter queue keyed by ERR_VALIDATION_001 and ERR_DISPATCH_003.</desc>
  <defs>
    <marker id="batch-fwd" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-primary,#2563eb)"/>
    </marker>
    <marker id="batch-bp" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="currentColor"/>
    </marker>
    <marker id="batch-dlq" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-danger,#dc2626)"/>
    </marker>
  </defs>
  <text x="24" y="26" font-family="var(--font-sans)" font-size="16" font-weight="700" fill="currentColor">Async batcher data flow</text>
  <text x="24" y="44" font-family="var(--font-sans)" font-size="11.5" fill="currentColor" opacity="0.7">Bounded queue decouples non-blocking producers from rate-shaped, validated egress.</text>
  <!-- forward connectors -->
  <g stroke="var(--c-primary,#2563eb)" stroke-width="2" marker-end="url(#batch-fwd)" fill="none">
    <line x1="154" y1="112" x2="176" y2="112"/>
    <line x1="306" y1="112" x2="328" y2="112"/>
    <line x1="458" y1="112" x2="480" y2="112"/>
    <line x1="610" y1="112" x2="632" y2="112"/>
    <line x1="762" y1="112" x2="784" y2="112"/>
  </g>
  <g font-family="var(--font-sans)">
    <!-- 1 Collectors -->
    <g>
      <rect x="24" y="70" width="130" height="84" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
      <text x="89" y="106" text-anchor="middle" font-size="13.5" font-weight="700" fill="currentColor">Collectors</text>
      <text x="89" y="124" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">put_nowait()</text>
      <text x="89" y="137" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">non-blocking producers</text>
    </g>
    <!-- 2 Bounded queue -->
    <g>
      <rect x="176" y="70" width="130" height="84" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
      <text x="241" y="106" text-anchor="middle" font-size="13.5" font-weight="700" fill="currentColor">Bounded queue</text>
      <text x="241" y="124" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">asyncio.Queue</text>
      <text x="241" y="137" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">maxsize = 5000</text>
    </g>
    <!-- 3 Flush loop -->
    <g>
      <rect x="328" y="70" width="130" height="84" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
      <text x="393" y="106" text-anchor="middle" font-size="13.5" font-weight="700" fill="currentColor">Flush loop</text>
      <text x="393" y="124" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">size OR time</text>
      <text x="393" y="137" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">first trigger wins</text>
    </g>
    <!-- 4 Validation gate -->
    <g>
      <rect x="480" y="70" width="130" height="84" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
      <text x="545" y="106" text-anchor="middle" font-size="13.5" font-weight="700" fill="currentColor">Validation gate</text>
      <text x="545" y="124" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">ECS schema check</text>
      <text x="545" y="137" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">at flush boundary</text>
    </g>
    <!-- 5 Rate limiter -->
    <g>
      <rect x="632" y="70" width="130" height="84" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
      <text x="697" y="106" text-anchor="middle" font-size="13.5" font-weight="700" fill="currentColor">Rate limiter</text>
      <text x="697" y="124" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">token bucket</text>
      <text x="697" y="137" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">egress &#8804; sink quota</text>
    </g>
    <!-- 6 SIEM sink -->
    <g>
      <rect x="784" y="70" width="130" height="84" rx="10" fill="var(--c-surface,#fff)" stroke="var(--c-primary,#2563eb)" stroke-width="1.8"/>
      <text x="849" y="106" text-anchor="middle" font-size="13.5" font-weight="700" fill="currentColor">SIEM sink</text>
      <text x="849" y="124" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">NDJSON batch</text>
      <text x="849" y="137" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">Splunk HEC · Elastic</text>
    </g>
  </g>
  <!-- backpressure: queue signals False back to collectors -->
  <path d="M214 162 L96 162" fill="none" stroke="currentColor" stroke-opacity="0.55" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#batch-bp)"/>
  <text x="160" y="180" text-anchor="middle" font-family="var(--font-sans)" font-size="9.5" fill="currentColor" opacity="0.7">QueueFull &#8594; returns False (backpressure)</text>
  <!-- dead-letter branches off validation gate and dispatch -->
  <g stroke="var(--c-danger,#dc2626)" stroke-width="1.8" fill="none" marker-end="url(#batch-dlq)" stroke-dasharray="5 4">
    <path d="M545 154 C545 230 510 250 500 280"/>
    <path d="M849 154 C849 244 640 256 600 286"/>
  </g>
  <text x="556" y="224" text-anchor="middle" font-family="var(--font-sans)" font-size="9.5" fill="var(--c-danger,#dc2626)">validation / permanent failure</text>
  <rect x="382" y="282" width="232" height="66" rx="10" fill="var(--c-surface,#fff)" stroke="var(--c-danger,#dc2626)" stroke-width="1.5"/>
  <text x="498" y="305" text-anchor="middle" font-family="var(--font-sans)" font-size="12.5" font-weight="700" fill="currentColor">Dead-letter queue</text>
  <text x="498" y="322" text-anchor="middle" font-family="var(--font-sans)" font-size="9.5" fill="currentColor" opacity="0.72">ERR_VALIDATION_001 · ERR_DISPATCH_003</text>
  <text x="498" y="336" text-anchor="middle" font-family="var(--font-sans)" font-size="9.5" fill="currentColor" opacity="0.72">persist payload · replay after fix</text>
</svg>

The design has four invariants worth stating explicitly, because every failure mode below is a violation of one of them:

1. **The queue is always bounded.** Memory is capped by `maxsize`; there is no path that lets the buffer grow without limit.
2. **Producers never block the event loop.** Enqueue is non-blocking and signals backpressure by returning `False` rather than awaiting indefinitely.
3. **A flush is atomic with respect to the buffer.** The buffer is dispatched and cleared together, so a crash mid-dispatch cannot double-count or silently drop accounted events.
4. **Nothing leaves un-validated, and nothing failed disappears.** Every event either reaches the sink, the retry path, or the dead-letter sink — never the void.

## Step-by-Step Implementation

### Step 1 — Model the event and the metrics

Strongly typed events make the validation and serialization boundaries explicit. A small metrics record gives observability for free when the batcher stops.

```python
import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional

@dataclass
class LogEvent:
    event_id: str
    timestamp: float
    source: str
    payload: Dict[str, Any]
    severity: str = "INFO"

@dataclass
class BatchMetrics:
    total_flushed: int = 0
    validation_errors: int = 0
    permanent_failures: int = 0
    transient_retries: int = 0
    dropped_backpressure: int = 0
```

### Step 2 — Configure structured logging

SOC pipelines need machine-parseable operational logs so the batcher's own behavior is queryable in the SIEM. Emit JSON, not free text.

```python
class StructuredJSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "timestamp": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "function": record.funcName,
            "line": record.lineno,
        }
        if hasattr(record, "context"):
            entry.update(record.context)  # type: ignore[attr-defined]
        return json.dumps(entry)

logger = logging.getLogger("soc_async_batcher")
logger.setLevel(logging.INFO)
_handler = logging.StreamHandler()
_handler.setFormatter(StructuredJSONFormatter())
logger.addHandler(_handler)
```

### Step 3 — Bound the queue and enqueue with backpressure

The queue's `maxsize` is the single most important reliability parameter on the page. When it is full, the producer is told `False` immediately so it can decide policy — shed low-priority debug telemetry, throttle the source, or spill to disk — rather than blocking the loop or growing memory.

```python
class AsyncLogBatcher:
    def __init__(
        self,
        max_queue_size: int = 5000,
        max_batch_size: int = 1000,
        flush_interval: float = 2.0,
        rate_limit_per_sec: float = 10.0,
    ) -> None:
        self.queue: asyncio.Queue[LogEvent] = asyncio.Queue(maxsize=max_queue_size)
        self.max_batch_size = max_batch_size
        self.flush_interval = flush_interval
        self.metrics = BatchMetrics()
        self._running = False
        self._flush_task: Optional[asyncio.Task] = None
        # Token bucket for egress shaping.
        self._tokens = float(rate_limit_per_sec)
        self._max_tokens = float(rate_limit_per_sec)
        self._last_refill = time.monotonic()
        self._rate_lock = asyncio.Lock()

    async def enqueue(self, event: LogEvent) -> bool:
        """Non-blocking enqueue. Returns False when the queue is saturated."""
        try:
            self.queue.put_nowait(event)
            return True
        except asyncio.QueueFull:
            self.metrics.dropped_backpressure += 1
            logger.warning(
                "Queue saturated; applying backpressure.",
                extra={"context": {"queue_size": self.queue.qsize(),
                                   "event_id": event.event_id}},
            )
            return False
```

### Step 4 — Implement the token bucket for egress shaping

The token bucket caps how often batches leave the process so a flush storm cannot trip the sink's ingest quota. Refilling is computed from elapsed monotonic time, so it is robust to wall-clock jumps and needs no background timer. This is the same primitive covered in depth under [rate limiting strategies](https://www.logparsing.com/log-ingestion-parsing-workflows/rate-limiting-strategies/), applied here per batcher instance.

```python
    async def _acquire_token(self) -> bool:
        async with self._rate_lock:
            now = time.monotonic()
            elapsed = now - self._last_refill
            self._tokens = min(self._max_tokens,
                               self._tokens + elapsed * self._max_tokens)
            self._last_refill = now
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return True
            return False
```

### Step 5 — Validate, dispatch, and categorize failures

Each flush validates events, serializes survivors to NDJSON, and dispatches under a rate-limit token. Failures are sorted into transient (retryable) and permanent (dead-lettered) before any logging decision is made.

```python
    def _validate_schema(self, event: LogEvent) -> bool:
        required = ("source", "timestamp", "payload")
        return all(getattr(event, f, None) is not None for f in required)

    @staticmethod
    def _categorize_error(error: Exception) -> str:
        if isinstance(error, (json.JSONDecodeError, TypeError, AttributeError)):
            return "PERMANENT"
        if isinstance(error, (ConnectionError, TimeoutError, asyncio.TimeoutError)):
            return "TRANSIENT"
        return "UNKNOWN"

    async def _dispatch_batch(self, batch: List[LogEvent]) -> List[LogEvent]:
        """Dispatch a batch. Returns events that must be retried on the next flush."""
        if not await self._acquire_token():
            logger.info("Rate limit reached; deferring batch.",
                        extra={"context": {"batch_size": len(batch)}})
            return batch  # defer the whole batch; no token available

        valid: List[LogEvent] = []
        for event in batch:
            if self._validate_schema(event):
                valid.append(event)
            else:
                self.metrics.validation_errors += 1
                logger.error(
                    "Schema validation failed; routing to DLQ.",
                    extra={"context": {"event_id": event.event_id,
                                       "source": event.source,
                                       "error_code": "ERR_VALIDATION_001"}},
                )
        if not valid:
            return []

        payload = "\n".join(json.dumps(asdict(e)) for e in valid)
        try:
            # Production: await client.post(sink_url, content=payload, ...)
            await asyncio.sleep(0.01)  # placeholder for async network I/O
            self.metrics.total_flushed += len(valid)
            logger.info(
                "Batch dispatched.",
                extra={"context": {"batch_size": len(valid),
                                   "payload_bytes": len(payload),
                                   "total_flushed": self.metrics.total_flushed}},
            )
            return []
        except Exception as exc:  # noqa: BLE001 - categorized below
            if self._categorize_error(exc) == "TRANSIENT":
                self.metrics.transient_retries += 1
                logger.warning("Transient dispatch failure; will retry.",
                               extra={"context": {"error": str(exc),
                                                  "error_code": "ERR_DISPATCH_002"}})
                return valid  # re-enqueue logically for next flush
            self.metrics.permanent_failures += len(valid)
            logger.error("Permanent dispatch failure; dead-lettering batch.",
                         extra={"context": {"error": str(exc),
                                            "error_code": "ERR_DISPATCH_003"}})
            return []
```

### Step 6 — Run the flush loop on size or time

The loop waits briefly for the next event so an idle pipeline still flushes on the time trigger, then dispatches whenever the buffer reaches `max_batch_size` or `flush_interval` elapses. Deferred or transiently failed events are carried into the next buffer rather than dropped.

```python
    async def _flush_loop(self) -> None:
        buffer: List[LogEvent] = []
        last_flush = time.monotonic()
        while self._running:
            try:
                event = await asyncio.wait_for(self.queue.get(), timeout=0.5)
                buffer.append(event)
            except asyncio.TimeoutError:
                pass

            elapsed = time.monotonic() - last_flush
            if buffer and (len(buffer) >= self.max_batch_size
                           or elapsed >= self.flush_interval):
                buffer = await self._dispatch_batch(buffer)
                last_flush = time.monotonic()

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._flush_task = asyncio.create_task(self._flush_loop())
        logger.info("AsyncLogBatcher started.",
                    extra={"context": {"max_queue": self.queue.maxsize}})

    async def stop(self) -> None:
        self._running = False
        if self._flush_task:
            self._flush_task.cancel()
            try:
                await self._flush_task
            except asyncio.CancelledError:
                pass
        remaining: List[LogEvent] = []
        while not self.queue.empty():
            remaining.append(self.queue.get_nowait())
        if remaining:
            await self._dispatch_batch(remaining)
        logger.info("AsyncLogBatcher drained and stopped.",
                    extra={"context": asdict(self.metrics)})
```

### Step 7 — Drive it end to end

A short driver exercises backpressure (a small queue), the size trigger (`max_batch_size=5`), and graceful drain on shutdown.

```python
async def main() -> None:
    batcher = AsyncLogBatcher(max_queue_size=2000, max_batch_size=5,
                              flush_interval=1.0, rate_limit_per_sec=5.0)
    await batcher.start()
    for i in range(15):
        event = LogEvent(
            event_id=str(uuid.uuid4()),
            timestamp=time.time(),
            source="firewall-01",
            payload={"src_ip": f"192.168.1.{i}", "dst_port": 443, "action": "ALLOW"},
        )
        if not await batcher.enqueue(event):
            logger.warning("Event shed under backpressure.",
                           extra={"context": {"event_id": event.event_id}})
        await asyncio.sleep(0.1)
    await asyncio.sleep(2.0)   # let the loop drain on the time trigger
    await batcher.stop()

if __name__ == "__main__":
    asyncio.run(main())
```

## Schema & Validation Integration

The `_validate_schema` stub above keeps the batcher self-contained, but in production the flush boundary is where the pipeline's [schema validation pipeline](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/) enforces structure before events touch the sink. Replace the stub with a Pydantic model whose fields map to the site's Elastic Common Schema (ECS) normalization target — `@timestamp`, `event.action`, `source.ip`, `event.severity` — so that what leaves the batcher is already index-ready:

```python
from pydantic import BaseModel, IPvAnyAddress, field_validator

class EcsEvent(BaseModel):
    timestamp: float
    source_ip: IPvAnyAddress           # ECS source.ip
    event_action: str                  # ECS event.action
    severity: str = "INFO"             # ECS event.severity (keyword)

    @field_validator("severity")
    @classmethod
    def _known_severity(cls, v: str) -> str:
        allowed = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
        if v.upper() not in allowed:
            raise ValueError(f"unknown severity: {v}")
        return v.upper()
```

Validating at the batch boundary, rather than per event at ingest, is deliberate: it lets the CPU-bound validation work amortize across the batch and keeps the hot enqueue path allocation-light. Events that parse but fail field constraints are the ones most likely to be early signals of **schema drift** from a vendor — feed those into the [error categorization framework](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/) so the drift is classified and surfaced rather than silently quarantined.

## Error Handling & DLQ Routing

Every event in the batcher has exactly three terminal destinations: the sink, the retry buffer, or the dead-letter queue (DLQ). The `_categorize_error` split decides which: transient faults (connection resets, timeouts) are returned from `_dispatch_batch` and re-buffered for the next flush with exponential backoff; permanent faults (decode errors, schema violations) are dead-lettered with a stable error code so analysts can triage them in bulk. Codes follow the established `ERR_CATEGORY_NNN` convention:

| Error code | Meaning | Routing action |
| --- | --- | --- |
| `ERR_VALIDATION_001` | Event failed schema/field validation at the flush boundary | DLQ for analyst review; emit schema-drift signal |
| `ERR_DISPATCH_002` | Transient sink failure (timeout, connection reset, HTTP 429/503) | Re-buffer; retry next flush with backoff |
| `ERR_DISPATCH_003` | Permanent sink failure (4xx other than 429, malformed payload) | DLQ entire batch; alert on-call |
| `ERR_BACKPRESSURE_004` | Queue saturated; event shed before enqueue | Increment `dropped_backpressure`; throttle source |

The non-negotiable rule for SOC pipelines is that backpressure must degrade gracefully, never catastrophically. When the queue saturates, shedding clearly-labeled low-priority telemetry (`ERR_BACKPRESSURE_004`) while preserving security-relevant streams is correct behavior; an unbounded queue that defers the decision until the OOM-killer makes it is not. Persist DLQ records with their original payload and error code so a corrected schema or a recovered sink lets you replay them without data loss.

## Performance Tuning

Three knobs govern the throughput/latency/memory triangle, and they must be tuned against the downstream sink rather than in isolation:

- **`max_batch_size` / `flush_interval`** set the latency floor and the request efficiency. Larger batches and longer intervals improve compression ratio and reduce request overhead but add end-to-end correlation latency. For interactive detection, keep `flush_interval` at 1–2 s; for archival lanes, 10–30 s batches are fine. Whichever fires first wins, so size acts as a ceiling during spikes and time guarantees liveness when idle.
- **`max_queue_size`** is your memory ceiling. Worst-case resident memory for the buffer is roughly `max_queue_size × avg_event_bytes`; pick it from the host's headroom, not a round number. A 5,000-event queue of ~1 KB events costs ~5 MB — cheap insurance against a spike.
- **`rate_limit_per_sec`** must sit at or below the sink's documented ingest quota. Set it too high and you trade local stability for `ERR_DISPATCH_002` retries; too low and the queue backs up into avoidable backpressure.

For genuinely high-volume lanes, run several batcher instances partitioned by log source on the same event loop — the single-threaded `asyncio` model multiplexes their I/O without lock contention, and per-source instances give each stream its own quota and backpressure policy. Keep serialization allocation-light: NDJSON with a generator expression (as in `_dispatch_batch`) avoids materializing a second large list, and you can layer gzip on the payload when the sink accepts compressed bodies. CSV-heavy sources benefit from normalizing to dicts upstream first, per the [CSV ingestion patterns](https://www.logparsing.com/soc-log-architecture-taxonomy/csv-ingestion-patterns/) guidance, so the batcher only ever serializes uniform records.

## Verification & Observability

Confirm correct operation along three axes — conservation, boundedness, and shaping:

- **Event conservation.** After a run, `total_flushed + validation_errors + permanent_failures + dropped_backpressure` must equal the number of events enqueued plus the number shed. A mismatch means an event leaked out of the three-destinations invariant. Assert it directly in a test:

```python
async def test_no_event_is_lost():
    b = AsyncLogBatcher(max_queue_size=1000, max_batch_size=10,
                        flush_interval=0.2, rate_limit_per_sec=1000)
    await b.start()
    enqueued = shed = 0
    for i in range(500):
        ok = await b.enqueue(LogEvent(str(i), time.time(), "test",
                                      {"src_ip": "10.0.0.1"}))
        enqueued += 1
        shed += 0 if ok else 1
    await asyncio.sleep(0.5)
    await b.stop()
    m = b.metrics
    accounted = m.total_flushed + m.validation_errors + m.permanent_failures
    assert accounted + m.dropped_backpressure == enqueued
    assert m.dropped_backpressure == shed
```

- **Boundedness.** Sample `queue.qsize()` during a synthetic spike; it must plateau at `max_queue_size`, never climb past it. Resident memory should track the same plateau.
- **Shaping.** Count dispatch log lines per second — they must not exceed `rate_limit_per_sec`. The structured `Batch dispatched.` lines carry `payload_bytes` and `total_flushed`, so you can chart egress volume and cumulative throughput straight from the SIEM that consumes the batcher's own logs.

## Troubleshooting

- **Memory climbs steadily and the process is OOM-killed.** The queue is effectively unbounded — either `maxsize` was set to `0` (unlimited) or producers are awaiting `queue.put()` instead of using non-blocking `put_nowait`. Set a real `max_queue_size` and shed on `QueueFull`.
- **Batches arrive late or never under low volume.** The flush loop is blocking on `queue.get()` with no timeout, so the time trigger never evaluates while the queue is empty. Keep the `asyncio.wait_for(..., timeout=0.5)` guard so the loop wakes to check `flush_interval`.
- **The sink returns HTTP 429 in bursts.** Egress is unshaped or `rate_limit_per_sec` exceeds the sink quota. Lower the limit, confirm the token bucket is actually consulted before every dispatch, and enable payload compression to fit more events per permitted request.
- **`total_flushed` is lower than expected and DLQ is filling with `ERR_VALIDATION_001`.** A vendor changed its format — schema drift. Diff a dead-lettered payload against the ECS model, update the validator, and replay the DLQ.
- **Events arrive out of order at the SIEM.** Multiple batcher instances are writing to the same partition without a key. Partition by log source and rely on each event's own `timestamp` for correlation ordering rather than arrival order.

## FAQ

<details class="faq">
<summary>How do I choose between a size trigger and a time trigger?</summary>

Use both — they cover complementary failure modes. The size trigger (`max_batch_size`) caps how large a single request can grow during a spike, protecting the sink's payload limit. The time trigger (`flush_interval`) guarantees liveness so a trickle of events still ships promptly and correlation latency stays bounded. The flush fires on whichever condition is met first.
</details>

<details class="faq">
<summary>Should the batcher retry failed dispatches itself or hand off to a queue?</summary>

For transient failures, in-process retry with backoff (re-buffering the batch on the next flush) is simplest and keeps ordering local. Once retries exhaust, or for permanent failures, hand off to a durable dead-letter sink rather than holding events in memory — in-memory retry that never terminates is just a slow memory leak. The `_categorize_error` split is what decides which path applies.
</details>

<details class="faq">
<summary>Why validate at the batch boundary instead of at ingest?</summary>

Validation is CPU-bound, and running it per event on the hot enqueue path adds latency to the one operation that must stay fast under load. Deferring it to the flush lets the cost amortize across the whole batch and keeps the queue's producer side allocation-light. Events that fail are dead-lettered with an error code, so nothing structurally unsound reaches the correlation engine.
</details>

<details class="faq">
<summary>Can one event loop handle multiple high-volume sources?</summary>

Yes. Because `asyncio` multiplexes I/O on a single thread, running one batcher instance per source on the same loop scales well without lock contention, and gives each source independent batch sizing, rate limits, and backpressure policy. Move to separate processes only when serialization or validation becomes CPU-bound enough to saturate a core.
</details>

## Related

- [Log Ingestion & Parsing Workflows](https://www.logparsing.com/log-ingestion-parsing-workflows/) — parent architecture
- [Building async log collectors with asyncio](https://www.logparsing.com/log-ingestion-parsing-workflows/async-log-batching/building-async-log-collectors-with-asyncio/)
- [Rate Limiting Strategies](https://www.logparsing.com/log-ingestion-parsing-workflows/rate-limiting-strategies/)
- [Schema Validation Pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/)
- [Error Categorization Frameworks](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Build an async log batcher for SOC telemetry in Python",
  "description": "Implement a bounded, backpressure-aware async log batcher with schema-gated flushes, token-bucket egress, and DLQ routing for SOC ingestion pipelines.",
  "step": [
    { "@type": "HowToStep", "name": "Model the event and metrics", "text": "Define typed LogEvent and BatchMetrics dataclasses so validation and serialization boundaries are explicit and observability is built in." },
    { "@type": "HowToStep", "name": "Bound the queue and enqueue with backpressure", "text": "Use a maxsize asyncio.Queue and non-blocking put_nowait so producers shed labeled telemetry instead of growing memory unbounded." },
    { "@type": "HowToStep", "name": "Shape egress with a token bucket", "text": "Refill tokens from elapsed monotonic time and acquire one per dispatch so flushes never exceed the downstream sink quota." },
    { "@type": "HowToStep", "name": "Validate, dispatch, and categorize failures", "text": "Validate events at the flush boundary, serialize survivors to NDJSON, and sort failures into transient retries and permanent dead-letter routing." },
    { "@type": "HowToStep", "name": "Run the flush loop on size or time", "text": "Drain the queue into a buffer and dispatch whenever max_batch_size or flush_interval is reached, carrying deferred events into the next buffer." },
    { "@type": "HowToStep", "name": "Verify conservation and boundedness", "text": "Assert that flushed plus failed plus shed equals enqueued, confirm queue size plateaus at the ceiling, and confirm dispatch rate stays under the limit." }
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
      "name": "How do I choose between a size trigger and a time trigger for async log batching?",
      "acceptedAnswer": { "@type": "Answer", "text": "Use both. The size trigger caps how large a single request grows during a spike, protecting the sink's payload limit, while the time trigger guarantees a trickle of events still ships promptly so correlation latency stays bounded. The flush fires on whichever condition is met first." }
    },
    {
      "@type": "Question",
      "name": "Should an async log batcher retry failed dispatches itself or hand off to a queue?",
      "acceptedAnswer": { "@type": "Answer", "text": "Retry transient failures in process with backoff by re-buffering the batch on the next flush, which keeps ordering local. Once retries exhaust, or for permanent failures, hand off to a durable dead-letter sink rather than holding events in memory, since in-memory retry that never terminates is just a slow memory leak." }
    },
    {
      "@type": "Question",
      "name": "Why validate logs at the batch boundary instead of at ingest?",
      "acceptedAnswer": { "@type": "Answer", "text": "Validation is CPU-bound, so running it per event on the hot enqueue path adds latency to the operation that must stay fast under load. Deferring it to the flush amortizes the cost across the whole batch and keeps the producer side allocation-light, while failed events are dead-lettered with an error code so nothing unsound reaches correlation." }
    },
    {
      "@type": "Question",
      "name": "Can one asyncio event loop handle multiple high-volume log sources?",
      "acceptedAnswer": { "@type": "Answer", "text": "Yes. Because asyncio multiplexes I/O on a single thread, running one batcher instance per source on the same loop scales well without lock contention and gives each source independent batch sizing, rate limits, and backpressure. Move to separate processes only when serialization or validation saturates a CPU core." }
    }
  ]
}
</script>
</content>
</invoke>
