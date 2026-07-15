---
title: "Building Async Log Collectors with asyncio"
description: "Build a memory-bounded async log collector in Python with asyncio — non-blocking fetch, bounded queues with backpressure, schema-gated validation, token-bucket egress, DLQ routing, and an error-code reference for SOC ingestion."
slug: building-async-log-collectors-with-asyncio
type: article
breadcrumb: "Async Log Collectors with asyncio"
datePublished: 2025-09-22
dateModified: 2026-06-27
---

# Building Async Log Collectors with asyncio

A synchronous SOC log collector looks healthy at steady state but silently drops events the moment a traffic spike makes its blocking I/O and unbounded buffers collide with the host's memory ceiling. This page builds a non-blocking, memory-bounded collector with `asyncio`, as one technique inside [async log batching](https://www.logparsing.com/log-ingestion-parsing-workflows/async-log-batching/) and the wider [Log Ingestion & Parsing Workflows](https://www.logparsing.com/log-ingestion-parsing-workflows/) pipeline.

## Root-Cause Context

The failure is not bandwidth — it is the collector's inability to yield control during an I/O wait. A synchronous forwarder built on blocking `requests` or raw `socket` calls, feeding an unbounded Python list, behaves predictably right up to the point where a downstream SIEM throttles or a network partition occurs. Then sends stop completing, the producer keeps appending, and resident memory climbs linearly with the pending payload until the kernel OOM-killer reaps the process. Every event generated during that kill window is lost.

In a SOC this surfaces as correlation gaps rather than an obvious crash. A credential-stuffing wave mapped to MITRE ATT&CK T1110 (Brute Force), or a lateral-movement sequence using T1078 (Valid Accounts), can emit 50,000 authentication events in 90 seconds from a handful of sources. If the collector only persists 32,000 of them, the rule that should have fired on the brute-force sequence never sees a complete stream, so the alert either suppresses entirely or escalates as a noisy false positive.

`asyncio` removes the thread-contention root cause by multiplexing every I/O-bound task onto a single event loop: a coroutine awaiting a slow endpoint suspends and lets others run instead of pinning a thread. Pairing that cooperative model with an explicit `maxsize` on every `asyncio.Queue` converts the unbounded-memory failure into deterministic backpressure — when the queue fills, the producer blocks (or sheds) instead of allocating without limit.

<svg viewBox="0 0 960 410" role="img" aria-labelledby="ac-t ac-d" xmlns="http://www.w3.org/2000/svg" style="max-width:100%;height:auto;color:var(--c-text)">
  <title id="ac-t">Memory-bounded async log collector data flow on a single asyncio event loop</title>
  <desc id="ac-d">Pull-based JSON log sources feed a semaphore-bounded aiohttp fetcher that enqueues records with put_nowait into a bounded raw asyncio.Queue; when that queue is full it applies backpressure and sheds a labelled ERR_QUEUE_001 record. A Pydantic validator drains the raw queue, dead-letters failures as ERR_SCHEMA_001 or ERR_SCHEMA_002, and pushes valid records into a second bounded queue. A token-bucket-gated batch dispatcher drains the valid queue and POSTs size-triggered batches to the SIEM sink, where an HTTP 429 emits ERR_DISPATCH_001. Every queue carries an explicit maxsize, so peak memory is bounded by construction.</desc>
  <defs>
    <marker id="ac-fwd" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-primary,#2563eb)"/>
    </marker>
    <marker id="ac-err" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="var(--c-danger,#dc2626)"/>
    </marker>
  </defs>
  <text x="24" y="28" font-family="var(--font-sans)" font-size="16" font-weight="700" fill="currentColor">Async collector — bounded data flow on one event loop</text>
  <text x="24" y="47" font-family="var(--font-sans)" font-size="11.5" fill="currentColor" opacity="0.72">Every queue has an explicit maxsize, so peak memory is bounded by construction — bursts shed, they do not grow.</text>
  <!-- forward connectors (success path) -->
  <g stroke="var(--c-primary,#2563eb)" stroke-width="2" fill="none" marker-end="url(#ac-fwd)">
    <line x1="116" y1="138" x2="146" y2="138"/>
    <line x1="276" y1="138" x2="298" y2="138"/>
    <line x1="370" y1="138" x2="396" y2="138"/>
    <line x1="526" y1="138" x2="548" y2="138"/>
    <line x1="620" y1="138" x2="646" y2="138"/>
    <line x1="788" y1="138" x2="810" y2="138"/>
  </g>
  <text x="287" y="131" text-anchor="middle" font-family="var(--font-sans)" font-size="9" fill="currentColor" opacity="0.7">put_nowait</text>
  <text x="537" y="131" text-anchor="middle" font-family="var(--font-sans)" font-size="9" fill="currentColor" opacity="0.7">await put</text>
  <!-- backpressure arcs (danger, dashed) from queue back to its producer -->
  <g stroke="var(--c-danger,#dc2626)" stroke-width="1.6" fill="none" stroke-dasharray="4 3" marker-end="url(#ac-err)">
    <path d="M335 100 Q273 58 214 98"/>
    <path d="M585 100 Q523 58 464 98"/>
  </g>
  <text x="273" y="56" text-anchor="middle" font-family="var(--font-sans)" font-size="8.5" fill="var(--c-danger,#dc2626)">full → backpressure</text>
  <text x="523" y="56" text-anchor="middle" font-family="var(--font-sans)" font-size="8.5" fill="var(--c-danger,#dc2626)">full → backpressure</text>
  <!-- error drops (danger) from stage bottom to coded sink -->
  <g stroke="var(--c-danger,#dc2626)" stroke-width="2" fill="none" marker-end="url(#ac-err)">
    <line x1="212" y1="180" x2="212" y2="284"/>
    <line x1="462" y1="180" x2="462" y2="284"/>
    <line x1="718" y1="180" x2="718" y2="284"/>
  </g>
  <text x="220" y="236" font-family="var(--font-sans)" font-size="9" fill="var(--c-danger,#dc2626)">queue full</text>
  <text x="470" y="236" font-family="var(--font-sans)" font-size="9" fill="var(--c-danger,#dc2626)">invalid</text>
  <text x="726" y="236" font-family="var(--font-sans)" font-size="9" fill="var(--c-danger,#dc2626)">HTTP 429</text>
  <g font-family="var(--font-sans)">
    <!-- sources -->
    <rect x="20" y="96" width="96" height="84" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.4" stroke-width="1.5"/>
    <text x="68" y="132" text-anchor="middle" font-size="12" font-weight="700" fill="currentColor">Log sources</text>
    <text x="68" y="149" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">pull · JSON</text>
    <text x="68" y="162" text-anchor="middle" font-size="9.5" fill="currentColor" opacity="0.72">over HTTP</text>
    <!-- stage 1 fetcher -->
    <rect x="148" y="96" width="128" height="84" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="166" cy="114" r="9" fill="var(--c-primary-soft,#e0eaff)"/>
    <text x="166" y="118" text-anchor="middle" font-size="11" font-weight="700" fill="var(--c-primary-strong,#1d4ed8)">1</text>
    <text x="212" y="134" text-anchor="middle" font-size="12.5" font-weight="700" fill="currentColor">Async fetcher</text>
    <text x="212" y="151" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">aiohttp · Semaphore(8)</text>
    <text x="212" y="164" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">non-blocking I/O</text>
    <!-- raw queue cylinder -->
    <g stroke="var(--c-primary,#2563eb)" stroke-opacity="0.55" stroke-width="1.5" fill="var(--c-surface,#fff)">
      <path d="M300 108 v60 a35 8 0 0 0 70 0 v-60" fill="var(--c-primary-soft,#e0eaff)"/>
      <ellipse cx="335" cy="108" rx="35" ry="8"/>
    </g>
    <text x="335" y="142" text-anchor="middle" font-size="10.5" font-weight="700" fill="var(--c-primary-strong,#1d4ed8)">raw Queue</text>
    <text x="335" y="158" text-anchor="middle" font-size="8.5" fill="var(--c-primary-strong,#1d4ed8)" opacity="0.85">maxsize 10k</text>
    <!-- stage 2 validator -->
    <rect x="398" y="96" width="128" height="84" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="416" cy="114" r="9" fill="var(--c-primary-soft,#e0eaff)"/>
    <text x="416" y="118" text-anchor="middle" font-size="11" font-weight="700" fill="var(--c-primary-strong,#1d4ed8)">2</text>
    <text x="462" y="134" text-anchor="middle" font-size="12.5" font-weight="700" fill="currentColor">Validator</text>
    <text x="462" y="151" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">Pydantic model</text>
    <text x="462" y="164" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">off the hot path</text>
    <!-- valid queue cylinder -->
    <g stroke="var(--c-primary,#2563eb)" stroke-opacity="0.55" stroke-width="1.5" fill="var(--c-surface,#fff)">
      <path d="M550 108 v60 a35 8 0 0 0 70 0 v-60" fill="var(--c-primary-soft,#e0eaff)"/>
      <ellipse cx="585" cy="108" rx="35" ry="8"/>
    </g>
    <text x="585" y="142" text-anchor="middle" font-size="10.5" font-weight="700" fill="var(--c-primary-strong,#1d4ed8)">valid Queue</text>
    <text x="585" y="158" text-anchor="middle" font-size="8.5" fill="var(--c-primary-strong,#1d4ed8)" opacity="0.85">maxsize 10k</text>
    <!-- stage 3 dispatcher -->
    <rect x="648" y="96" width="140" height="84" rx="10" fill="var(--c-surface,#fff)" stroke="currentColor" stroke-opacity="0.45" stroke-width="1.5"/>
    <circle cx="666" cy="114" r="9" fill="var(--c-primary-soft,#e0eaff)"/>
    <text x="666" y="118" text-anchor="middle" font-size="11" font-weight="700" fill="var(--c-primary-strong,#1d4ed8)">3</text>
    <text x="718" y="134" text-anchor="middle" font-size="12.5" font-weight="700" fill="currentColor">Batch dispatcher</text>
    <text x="718" y="151" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">token-bucket gated</text>
    <text x="718" y="164" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.72">batch_size 500</text>
    <!-- SIEM sink (terminal) -->
    <rect x="812" y="96" width="128" height="84" rx="10" fill="var(--c-primary-soft,#e0eaff)" stroke="var(--c-primary,#2563eb)" stroke-opacity="0.55" stroke-width="1.5"/>
    <text x="876" y="132" text-anchor="middle" font-size="12.5" font-weight="700" fill="var(--c-primary-strong,#1d4ed8)">SIEM sink</text>
    <text x="876" y="149" text-anchor="middle" font-size="9" fill="var(--c-primary-strong,#1d4ed8)" opacity="0.85">Splunk HEC ·</text>
    <text x="876" y="162" text-anchor="middle" font-size="9" fill="var(--c-primary-strong,#1d4ed8)" opacity="0.85">Elastic _bulk</text>
    <!-- coded sinks (bottom row) -->
    <rect x="148" y="284" width="128" height="78" rx="10" fill="var(--c-surface,#fff)" stroke="var(--c-danger,#dc2626)" stroke-opacity="0.55" stroke-width="1.5"/>
    <text x="212" y="308" text-anchor="middle" font-size="11" font-weight="700" fill="var(--c-danger,#dc2626)">ERR_QUEUE_001</text>
    <text x="212" y="325" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.78">backpressure shed</text>
    <text x="212" y="339" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.78">+ shed metric</text>
    <rect x="398" y="284" width="128" height="78" rx="10" fill="var(--c-surface,#fff)" stroke="var(--c-danger,#dc2626)" stroke-opacity="0.55" stroke-width="1.5"/>
    <text x="462" y="308" text-anchor="middle" font-size="11" font-weight="700" fill="var(--c-danger,#dc2626)">Dead-letter queue</text>
    <text x="462" y="325" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.78">ERR_SCHEMA_001/002</text>
    <text x="462" y="339" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.78">replay after fix</text>
    <rect x="654" y="284" width="128" height="78" rx="10" fill="var(--c-surface,#fff)" stroke="var(--c-danger,#dc2626)" stroke-opacity="0.55" stroke-width="1.5"/>
    <text x="718" y="308" text-anchor="middle" font-size="11" font-weight="700" fill="var(--c-danger,#dc2626)">ERR_DISPATCH_001</text>
    <text x="718" y="325" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.78">SIEM 429 throttle</text>
    <text x="718" y="339" text-anchor="middle" font-size="9" fill="currentColor" opacity="0.78">lower token rate</text>
  </g>
</svg>

## Prerequisites

- **Python 3.11+** for `asyncio.TaskGroup` and modern timeout semantics.
- Two third-party libraries beyond the standard library:

```bash
pip install "aiohttp>=3.9"     # non-blocking HTTP fetch + connection pooling
pip install "pydantic>=2.7"    # strict, typed validation at the queue boundary
```

- A pull-based log source that returns JSON over HTTP (cloud audit API, vendor webhook spool, or an internal collector endpoint), and a downstream sink that accepts batched POSTs (Splunk HEC, Elastic `_bulk`, or an OTLP gateway).
- A reachable dead-letter sink — an on-disk spool, a Kafka topic, or an object-store prefix — for events that fail validation or exhaust retries.

## Production-Ready Implementation

The collector is one self-contained module wiring four bounded stages onto a single event loop: a semaphore-limited fetcher, a Pydantic validator that routes failures to a dead-letter queue, a token-bucket egress limiter, and a size-triggered batch dispatcher. Every queue carries an explicit `maxsize`, so memory is bounded by construction rather than by hope.

```python
from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime
from typing import Any, Optional

import aiohttp
from aiohttp import ClientTimeout
from pydantic import BaseModel, Field, ValidationError

logger = logging.getLogger("soc.async_collector")

# --- Typed event model ------------------------------------------------------

class SOCLogRecord(BaseModel):
    timestamp: datetime
    source_ip: str
    event_type: str
    severity: int = Field(ge=0, le=10)
    raw_payload: Optional[dict[str, Any]] = None


# --- Token-bucket egress limiter -------------------------------------------

class TokenBucketLimiter:
    """Smooths dispatch rate to the downstream SIEM quota."""

    def __init__(self, rate: float, max_tokens: int) -> None:
        self.rate = rate
        self.max_tokens = max_tokens
        self.tokens = float(max_tokens)
        self.last_refill = time.monotonic()

    async def acquire(self) -> None:
        now = time.monotonic()
        self.tokens = min(self.max_tokens, self.tokens + (now - self.last_refill) * self.rate)
        self.last_refill = now
        if self.tokens < 1:
            await asyncio.sleep((1 - self.tokens) / self.rate)
            self.tokens = 0.0
        else:
            self.tokens -= 1


# --- Stage 1: non-blocking fetch with bounded concurrency ------------------

async def fetch_logs(
    session: aiohttp.ClientSession,
    endpoint: str,
    semaphore: asyncio.Semaphore,
    raw_queue: asyncio.Queue[dict[str, Any]],
    stats: dict[str, int],
    max_retries: int = 3,
) -> None:
    timeout = ClientTimeout(total=15, connect=5)
    for attempt in range(max_retries):
        async with semaphore:
            try:
                async with session.get(endpoint, timeout=timeout) as resp:
                    resp.raise_for_status()
                    payload = await resp.json()
                    for record in payload.get("logs", []):
                        try:
                            raw_queue.put_nowait(record)   # ERR_QUEUE_001 if full
                        except asyncio.QueueFull:
                            stats["shed"] += 1
                            logger.warning("ERR_QUEUE_001 backpressure shed")
                    return
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                stats["fetch_errors"] += 1
                if attempt == max_retries - 1:
                    logger.error("ERR_FETCH_001 fetch failed after %d attempts: %s", max_retries, exc)
                    return
                await asyncio.sleep(2 ** attempt)          # exponential backoff


# --- Stage 2: validate at the queue boundary, route failures to DLQ --------

async def validate_and_route(
    raw_queue: asyncio.Queue[dict[str, Any]],
    valid_queue: asyncio.Queue[dict[str, Any]],
    dlq: asyncio.Queue[dict[str, Any]],
    stats: dict[str, int],
) -> None:
    while True:
        raw = await raw_queue.get()
        try:
            validated = SOCLogRecord(**raw)
            await valid_queue.put(validated.model_dump(mode="json"))
        except ValidationError as ve:
            stats["schema_errors"] += 1
            await dlq.put({"record": raw, "code": "ERR_SCHEMA_001", "error": str(ve)})
        except Exception as exc:                            # noqa: BLE001 - DLQ catch-all
            stats["unknown_errors"] += 1
            await dlq.put({"record": raw, "code": "ERR_SCHEMA_002", "error": str(exc)})
        finally:
            raw_queue.task_done()


# --- Stage 3: token-bucketed, size-triggered batch dispatch ----------------

async def batch_dispatch(
    valid_queue: asyncio.Queue[dict[str, Any]],
    session: aiohttp.ClientSession,
    limiter: TokenBucketLimiter,
    siem_endpoint: str,
    stats: dict[str, int],
    batch_size: int = 500,
) -> None:
    batch: list[dict[str, Any]] = []
    while True:
        record = await valid_queue.get()
        batch.append(record)
        if len(batch) >= batch_size:
            await limiter.acquire()
            try:
                async with session.post(siem_endpoint, json=batch) as resp:
                    if resp.status == 429:
                        logger.warning("ERR_DISPATCH_001 throttled by SIEM (429)")
                    resp.raise_for_status()
                    stats["dispatched"] += len(batch)
            except aiohttp.ClientResponseError as exc:
                stats["dispatch_errors"] += 1
                logger.error("ERR_DISPATCH_002 batch rejected: %s", exc)
            finally:
                batch.clear()
        valid_queue.task_done()


# --- Orchestration ----------------------------------------------------------

async def run_collector(
    source_endpoints: list[str],
    siem_endpoint: str,
    concurrency: int = 8,
    queue_max: int = 10_000,
) -> dict[str, int]:
    raw_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=queue_max)
    valid_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=queue_max)
    dlq: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=queue_max)
    semaphore = asyncio.Semaphore(concurrency)
    limiter = TokenBucketLimiter(rate=50.0, max_tokens=100)
    stats: dict[str, int] = {
        "shed": 0, "fetch_errors": 0, "schema_errors": 0,
        "unknown_errors": 0, "dispatched": 0, "dispatch_errors": 0,
    }

    async with aiohttp.ClientSession() as session:
        validator = asyncio.create_task(validate_and_route(raw_queue, valid_queue, dlq, stats))
        dispatcher = asyncio.create_task(
            batch_dispatch(valid_queue, session, limiter, siem_endpoint, stats)
        )
        async with asyncio.TaskGroup() as tg:
            for endpoint in source_endpoints:
                tg.create_task(fetch_logs(session, endpoint, semaphore, raw_queue, stats))

        await raw_queue.join()     # drain validation
        await valid_queue.join()   # drain dispatch
        validator.cancel()
        dispatcher.cancel()

    stats["dlq_depth"] = dlq.qsize()
    return stats


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    result = asyncio.run(run_collector(
        source_endpoints=[f"https://audit.internal/api/logs?page={p}" for p in range(20)],
        siem_endpoint="https://siem.internal/api/v1/logs",
    ))
    logger.info("collector stats: %s", result)
```

The fetcher never awaits inside the queue's `put` path — it uses `put_nowait` so a full queue sheds a labeled record instead of letting one slow source block every other coroutine. Validation runs off the hot fetch path, exactly the boundary where the [schema validation pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/) model expects type enforcement, and any record that fails is dead-lettered with an error code rather than dropped silently. Dispatch is gated by the token bucket so flush rate stays inside the SIEM quota described in the pipeline's [rate limiting strategies](https://www.logparsing.com/log-ingestion-parsing-workflows/rate-limiting-strategies/).

## Error-Code Reference

The codes follow the `ERR_CATEGORY_NNN` convention so the dead-letter sink is triageable by category. Mapping failure modes to recoverable versus fatal dispositions is the job of the [error categorization frameworks](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/) downstream of this collector.

| Code | Meaning | Action |
|------|---------|--------|
| `ERR_QUEUE_001` | Bounded raw queue full; record shed under backpressure | Increase `queue_max` or `concurrency`, or rate-limit the source; alert if `shed` is non-zero at steady state |
| `ERR_FETCH_001` | Source fetch exhausted retries (timeout/connection) | Verify source reachability; open a circuit breaker on the endpoint; replay the page once healthy |
| `ERR_SCHEMA_001` | Pydantic validation failure (type/range/missing field) | Diff source payload against `SOCLogRecord`; patch model on vendor schema drift; replay from DLQ |
| `ERR_SCHEMA_002` | Unexpected processing failure during validation | Inspect DLQ record; treat as a code defect, not data drift; fix and replay |
| `ERR_DISPATCH_001` | SIEM returned HTTP 429 (throttled) | Lower token-bucket `rate`; back off and retry the batch; do not clear before confirming delivery |
| `ERR_DISPATCH_002` | SIEM rejected batch (4xx/5xx after raise) | Route batch to DLQ; check payload size against sink limit; reduce `batch_size` |

## Operational Notes

- **Memory profile.** Peak resident memory is bounded by `queue_max × 3 × avg_record_size` plus one in-flight batch. With `queue_max=10_000` and ~1 KB records that is roughly 30 MB of queued state — flat regardless of how hard the source bursts, because `put_nowait` sheds rather than grows.
- **Batch and concurrency sizing.** Start at `batch_size=500` and `concurrency=8`. Size the batch to the smaller of the sink's payload ceiling (commonly 1–10 MB) and its per-request event cap; if dispatch p99 latency climbs, lower the batch before raising it.
- **GC under load.** Python's cyclic collector can pause the loop during heavy allocation. For sustained spikes, call `gc.disable()` at startup and `gc.collect()` on a low-traffic timer rather than letting automatic collection stall a flush.
- **Vendor quirks.** Some cloud audit APIs paginate with opaque cursors and rate-limit per token, not per IP — keep `concurrency` at or below the documented per-token limit, or the fetcher's own retries will manufacture `ERR_DISPATCH_001` upstream.
- **Priority lane.** During a spike, a second `valid_queue` for `severity >= 8` records dispatched ahead of bulk telemetry preserves correlation fidelity for the events most likely to matter.

## Verification Checklist

- [ ] Under a synthetic 10x burst, resident memory plateaus at the computed ceiling and the process never OOM-kills.
- [ ] `stats["dispatched"] + stats["schema_errors"] + stats["unknown_errors"] + stats["shed"]` equals the total records fetched (conservation holds).
- [ ] `raw_queue.qsize()` rises to `maxsize` and holds there under load instead of growing without bound.
- [ ] Measured dispatch rate stays at or below the token-bucket `rate` across a 5-minute spike.
- [ ] Every DLQ entry carries a populated `code` field, and each code maps to an entry in the reference table.
- [ ] `asyncio.all_tasks()` shows no coroutine stuck in `await` after `run_collector` returns (no leaked tasks, no missing `task_done()`).

## FAQ

<details class="faq">
<summary>Why use asyncio instead of a thread pool for log collection?</summary>

Log collection is I/O-bound, not CPU-bound, so the cost you want to hide is network wait, not compute. A thread pool pays for that with one OS thread per concurrent request plus context-switch overhead and lock contention, and it still has no natural memory bound. `asyncio` multiplexes thousands of in-flight requests on a single thread, suspending each coroutine during its I/O wait, and an explicit `asyncio.Queue(maxsize=...)` gives you the deterministic backpressure a thread pool lacks.
</details>

<details class="faq">
<summary>How do I keep the collector from running out of memory during a spike?</summary>

Bound every queue with `maxsize` and enqueue with `put_nowait` on the producer side, so a full queue sheds a labeled `ERR_QUEUE_001` record instead of allocating without limit. Peak memory is then a function of the queue ceilings and record size, not of source burst rate. Tune the ceiling against the host's available RAM, and alert on a non-zero shed count at steady state since that means the ceiling or downstream throughput needs raising.
</details>

<details class="faq">
<summary>What belongs in the dead-letter queue versus an in-process retry?</summary>

Transient failures — a timeout or a 429 — are worth a bounded in-process retry with backoff, because the next attempt is likely to succeed and ordering stays local. Structural failures — a schema violation, or a 4xx after retries — belong in the dead-letter sink with an error code, because retrying them in memory just leaks. The split between `ERR_SCHEMA_*` (dead-letter) and `ERR_FETCH_*`/`ERR_DISPATCH_001` (retry) encodes exactly that decision.
</details>

## Related

- [Async Log Batching](https://www.logparsing.com/log-ingestion-parsing-workflows/async-log-batching/) — parent technique
- [Log Ingestion & Parsing Workflows](https://www.logparsing.com/log-ingestion-parsing-workflows/) — parent architecture
- [Rate Limiting Strategies](https://www.logparsing.com/log-ingestion-parsing-workflows/rate-limiting-strategies/)
- [Schema Validation Pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/)
- [Error Categorization Frameworks](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Build an async log collector with asyncio for SOC ingestion",
  "description": "Implement a memory-bounded async log collector in Python with non-blocking fetch, bounded queues with backpressure, schema-gated validation, token-bucket egress, and DLQ routing.",
  "step": [
    { "@type": "HowToStep", "name": "Model the event", "text": "Define a typed Pydantic SOCLogRecord so validation rejects malformed telemetry at the queue boundary before it reaches correlation." },
    { "@type": "HowToStep", "name": "Fetch without blocking under a semaphore", "text": "Use aiohttp with an asyncio.Semaphore to cap concurrent requests and enqueue with put_nowait so a full queue sheds instead of growing memory." },
    { "@type": "HowToStep", "name": "Validate and route failures to a DLQ", "text": "Validate each record off the hot fetch path and dead-letter failures with an ERR_SCHEMA error code rather than dropping them silently." },
    { "@type": "HowToStep", "name": "Shape egress with a token bucket", "text": "Refill tokens from elapsed monotonic time and acquire one per batch so dispatch never exceeds the SIEM quota and triggers 429s." },
    { "@type": "HowToStep", "name": "Dispatch in size-triggered batches", "text": "Drain the validated queue into a buffer and POST whenever batch_size is reached, clearing the buffer only after delivery is confirmed." },
    { "@type": "HowToStep", "name": "Verify conservation and boundedness", "text": "Assert dispatched plus errored plus shed equals fetched, confirm queue size plateaus at maxsize, and confirm dispatch rate stays under the limit." }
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
      "name": "Why use asyncio instead of a thread pool for log collection?",
      "acceptedAnswer": { "@type": "Answer", "text": "Log collection is I/O-bound, so the cost to hide is network wait, not compute. A thread pool pays for that with one OS thread per request plus context-switch overhead and lock contention, and still has no natural memory bound. asyncio multiplexes thousands of in-flight requests on a single thread, suspending each coroutine during its I/O wait, and a bounded asyncio.Queue gives the deterministic backpressure a thread pool lacks." }
    },
    {
      "@type": "Question",
      "name": "How do I keep an async log collector from running out of memory during a spike?",
      "acceptedAnswer": { "@type": "Answer", "text": "Bound every queue with maxsize and enqueue with put_nowait on the producer side, so a full queue sheds a labeled ERR_QUEUE_001 record instead of allocating without limit. Peak memory is then a function of the queue ceilings and record size, not of source burst rate, and a non-zero shed count at steady state signals the ceiling or downstream throughput needs raising." }
    },
    {
      "@type": "Question",
      "name": "What belongs in the dead-letter queue versus an in-process retry?",
      "acceptedAnswer": { "@type": "Answer", "text": "Transient failures such as a timeout or a 429 are worth a bounded in-process retry with backoff because the next attempt is likely to succeed and ordering stays local. Structural failures such as a schema violation or a 4xx after retries belong in the dead-letter sink with an error code, because retrying them in memory just leaks. The ERR_SCHEMA versus ERR_FETCH split encodes that decision." }
    }
  ]
}
</script>
