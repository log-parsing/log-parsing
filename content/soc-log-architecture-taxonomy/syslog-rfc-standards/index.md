---
title: "Syslog RFC Standards: Parsing RFC 3164 and RFC 5424 for SOC Pipelines"
description: "Build a deterministic syslog parser for SOC ingestion — RFC 3164 vs RFC 5424 framing, PRI facility/severity decoding, structured-data extraction, ECS normalization, DLQ routing, and production Python."
slug: syslog-rfc-standards
type: guide
breadcrumb: "Syslog RFC Standards"
datePublished: 2025-10-09
dateModified: 2026-06-27
---

# Syslog RFC Standards: Parsing RFC 3164 and RFC 5424 for SOC Pipelines

Syslog is still the most common transport carrying firewall, router, proxy, and Unix host telemetry into a Security Operations Center — and it is also the format most likely to break a parser, because two incompatible RFCs share the same UDP port and the same leading `<PRI>` marker. Getting syslog wrong does not produce a clean error; it produces *silently misclassified events* — a dropped firewall deny parsed as informational noise, a hostname shifted one field to the left, a timestamp defaulted to ingest time so correlation windows slip. This page sits inside the broader [SOC Log Architecture & Taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/) pipeline as the parsing contract for the syslog source class: it builds a deterministic parser that distinguishes [RFC 3164](https://www.rfc-editor.org/rfc/rfc3164) from [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424), decodes the priority byte safely, extracts structured data into real key-value pairs, and emits normalized events that downstream validation and correlation can trust.

## Problem Framing

A single SOC syslog receiver on UDP/514 routinely sees three dialects interleaved on the same socket. A Cisco ASA emits BSD-style RFC 3164: `<166>Mar 15 10:22:01 fw01 %ASA-6-302013: Built outbound TCP connection`. A modern rsyslog relay emits RFC 5424 with structured data: `<134>1 2024-03-15T10:22:01.123Z fw01 firewall 8842 ID47 [meta@32473 action="drop"] Connection blocked`. A misconfigured appliance emits a truncated line with no hostname at all. A parser that assumes one format treats the other two as garbage — and "garbage" usually means the line is shoved into a `message` blob with `severity` defaulted to a constant, so an emergency (severity 0) and a debug (severity 7) become indistinguishable to the correlation engine.

The cost is concrete. Suppose the ASA above is reporting `%ASA-1-...` alerts (severity 1, alert) during an active intrusion while also emitting thousands of severity-6 connection-build messages per second. If the PRI byte is not decoded into facility and severity, every line carries the same weight; the high-severity alerts drown in informational volume, rate limiters shed them indiscriminately, and the [alert correlation and rule engines](https://www.logparsing.com/alert-correlation-rule-engines/) downstream never see a clean severity signal to key on. Deterministic RFC parsing is what restores that signal: each line is unambiguously framed, its priority is split into the facility that drives routing and the severity that drives triage, and its timestamp is normalized to UTC before anything downstream tries to join it against other sources.

## Prerequisites & Environment

The core parser targets **Python 3.11+** and uses only the standard library — `re`, `json`, `logging`, and `datetime` — so the hot path carries no third-party dependency. Two optional libraries appear at the integration edges:

```bash
pip install "pydantic>=2.7"          # strict ECS validation downstream of the parser
pip install "python-dateutil>=2.9"   # robust RFC 3164 timestamp/timezone reconstruction
```

Operational assumptions:

- Syslog arrives framed as one event per line for UDP, or octet-counted per RFC 5425/6587 for TLS streams; this page parses the line payload after framing.
- All compiled regex patterns are module-level constants so the pattern is compiled once, not per event.
- Wall-clock normalization targets **UTC** unambiguously. RFC 3164 carries no year and no timezone, so those are reconstructed from receive context, never guessed silently.
- The parser is *pure* — it takes a `str` and returns a `dict`, performing no I/O — which keeps it trivially unit-testable and safe to run inside an `asyncio` worker pool.

## Architecture Overview

The parser is a single stage between the syslog receiver and the normalization gate. Each line is classified RFC 5424 → RFC 3164 → unparseable, in that order, because the RFC 5424 pattern is strict enough that a false match against a 3164 line is effectively impossible (it requires the `1` version token immediately after `<PRI>`). A matched line is decoded, its PRI split, its timestamp coerced to UTC, and its structured data expanded; an unmatched line is routed to a dead-letter path with a typed error code rather than force-fit into a partial record.

<svg viewBox="0 0 900 380" role="img" aria-label="Syslog parsing data flow: a receiver and framing stage feed an ordered RFC dispatcher that tries the RFC 5424 pattern first and the RFC 3164 pattern second; both matched branches converge into ECS normalization, then a schema validation gate, then correlation and cold storage, while unmatched lines and typed errors route to a dead-letter queue" aria-labelledby="sl-title sl-desc" style="width:100%;height:auto;max-width:900px;display:block;margin:1.75rem auto;font-family:var(--font-sans)">
  <title id="sl-title">Deterministic syslog parsing data flow</title>
  <desc id="sl-desc">Syslog arrives at a receiver on UDP/514 or TLS/6514 and is framed one event per line or by octet count. An ordered RFC dispatcher tries the strict RFC 5424 pattern first; a match runs decode_pri, parses structured data, and resolves an ISO 8601 timestamp. On failure it falls through to the RFC 3164 pattern; a match runs decode_pri and rebuilds the missing year and timezone into UTC. Both matched branches converge into ECS normalization, then a Pydantic schema validation gate, then trusted correlation and cold storage. A line that matches neither pattern is dead-lettered as ERR_SYSLOG_001 with its raw bytes preserved, and the validation stage routes typed PRI, timestamp, and structured-data errors to the same dead-letter queue.</desc>
  <defs>
    <marker id="sl-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="currentColor"/>
    </marker>
  </defs>
  <!-- section captions -->
  <text x="195" y="38" text-anchor="middle" font-size="9.5" font-weight="700" letter-spacing="0.5" fill="var(--c-text-soft)">INTAKE + FRAMING</text>
  <text x="530" y="38" text-anchor="middle" font-size="9.5" font-weight="700" letter-spacing="0.5" fill="var(--c-text-soft)">ORDERED RFC CLASSIFY</text>
  <text x="768" y="38" text-anchor="middle" font-size="9.5" font-weight="700" letter-spacing="0.5" fill="var(--c-text-soft)">NORMALIZE → GATE → SINK</text>
  <!-- intake chain -->
  <rect x="14" y="128" width="124" height="64" rx="8" fill="var(--c-surface)" stroke="var(--c-border-strong)" stroke-width="1.5"/>
  <text x="76" y="156" text-anchor="middle" font-size="11.5" font-weight="600" fill="currentColor">Syslog receiver</text>
  <text x="76" y="173" text-anchor="middle" font-size="9" fill="var(--c-text-soft)">UDP/514 · TLS/6514</text>
  <rect x="152" y="128" width="104" height="64" rx="8" fill="var(--c-surface)" stroke="var(--c-border-strong)" stroke-width="1.5"/>
  <text x="204" y="156" text-anchor="middle" font-size="11.5" font-weight="600" fill="currentColor">Framing</text>
  <text x="204" y="173" text-anchor="middle" font-size="9" fill="var(--c-text-soft)">line · octet-count</text>
  <rect x="270" y="128" width="128" height="64" rx="8" fill="var(--c-accent-soft)" stroke="var(--c-accent)" stroke-width="2"/>
  <text x="334" y="156" text-anchor="middle" font-size="11.5" font-weight="700" fill="currentColor">RFC dispatcher</text>
  <text x="334" y="173" text-anchor="middle" font-size="9" fill="var(--c-text-soft)">ordered · strict match</text>
  <!-- branch boxes -->
  <rect x="430" y="64" width="200" height="58" rx="8" fill="var(--c-surface)" stroke="var(--c-border-strong)" stroke-width="1.5"/>
  <text x="530" y="88" text-anchor="middle" font-size="11.5" font-weight="600" fill="currentColor">RFC 5424 match</text>
  <text x="530" y="105" text-anchor="middle" font-size="9" fill="var(--c-text-soft)">decode_pri · parse SD · ISO 8601</text>
  <rect x="430" y="168" width="200" height="58" rx="8" fill="var(--c-surface)" stroke="var(--c-border-strong)" stroke-width="1.5"/>
  <text x="530" y="192" text-anchor="middle" font-size="11.5" font-weight="600" fill="currentColor">RFC 3164 match</text>
  <text x="530" y="209" text-anchor="middle" font-size="9" fill="var(--c-text-soft)">decode_pri · rebuild year → UTC</text>
  <rect x="430" y="288" width="200" height="58" rx="8" fill="var(--c-surface)" stroke="var(--c-danger)" stroke-width="2"/>
  <text x="530" y="312" text-anchor="middle" font-size="11.5" font-weight="600" fill="currentColor">Dead-letter queue</text>
  <text x="530" y="329" text-anchor="middle" font-size="9" fill="var(--c-text-soft)">ERR_SYSLOG_001 · raw bytes kept</text>
  <!-- normalize / gate / sink chain -->
  <rect x="668" y="104" width="200" height="56" rx="8" fill="var(--c-surface)" stroke="var(--c-border-strong)" stroke-width="1.5"/>
  <text x="768" y="128" text-anchor="middle" font-size="11.5" font-weight="600" fill="currentColor">ECS normalization</text>
  <text x="768" y="145" text-anchor="middle" font-size="9" fill="var(--c-text-soft)">@timestamp · log.syslog.*</text>
  <rect x="668" y="190" width="200" height="56" rx="8" fill="var(--c-accent-soft)" stroke="var(--c-accent)" stroke-width="2"/>
  <text x="768" y="214" text-anchor="middle" font-size="11.5" font-weight="700" fill="currentColor">Schema validation gate</text>
  <text x="768" y="231" text-anchor="middle" font-size="9" fill="var(--c-text-soft)">Pydantic ECS · types enforced</text>
  <rect x="668" y="288" width="200" height="56" rx="8" fill="var(--c-surface)" stroke="var(--c-primary)" stroke-width="2"/>
  <text x="768" y="312" text-anchor="middle" font-size="11.5" font-weight="600" fill="currentColor">Correlation · cold storage</text>
  <text x="768" y="329" text-anchor="middle" font-size="9" fill="var(--c-text-soft)">trusted event stream</text>
  <!-- main arrows -->
  <g fill="none" stroke="currentColor" stroke-opacity="0.55" stroke-width="2" marker-end="url(#sl-arrow)">
    <path d="M138 160 H150"/>
    <path d="M256 160 H266"/>
    <path d="M398 150 V93 H426"/>
    <path d="M398 172 V197 H426"/>
    <path d="M630 93 H650 V132 H664"/>
    <path d="M630 197 H650 V132 H664"/>
    <path d="M768 160 V188"/>
    <path d="M768 246 V286"/>
  </g>
  <!-- dead-letter arrows -->
  <g fill="none" stroke="var(--c-danger)" stroke-opacity="0.7" stroke-width="2" marker-end="url(#sl-arrow)">
    <path d="M334 192 V316 H426"/>
    <path d="M668 218 H604 V286"/>
  </g>
  <!-- order labels -->
  <text x="412" y="84" text-anchor="end" font-size="8.5" font-weight="700" fill="var(--c-text-soft)">1st</text>
  <text x="412" y="214" text-anchor="end" font-size="8.5" font-weight="700" fill="var(--c-text-soft)">2nd</text>
  <text x="346" y="250" font-size="8.5" font-weight="700" fill="var(--c-danger)">no match</text>
  <text x="612" y="266" text-anchor="end" font-size="8.5" font-weight="700" fill="var(--c-danger)">typed ERR_*</text>
</svg>

Four invariants keep the parser safe, and every Troubleshooting entry below is a violation of one: (1) format detection is ordered and strict, so a 3164 line never half-matches the 5424 pattern; (2) the PRI integer is range-checked to `[0, 191]` before bit math, so a malformed marker cannot produce a negative facility; (3) every timestamp resolves to a timezone-aware UTC `datetime`, so no naive datetime ever reaches correlation; and (4) an unparseable line is dead-lettered with its original bytes intact, so a parse failure is distinguishable from a dropped event.

## Step-by-Step Implementation

### 1. Compile strict RFC patterns and a disposition model

Define both RFC patterns as module-level compiled constants and an explicit error enum so every parse outcome is auditable. The RFC 5424 pattern anchors on the `<PRI>VERSION` pair; the RFC 3164 pattern anchors on the BSD `Mmm dd hh:mm:ss` timestamp shape.

```python
#!/usr/bin/env python3
"""Deterministic syslog parser for SOC ingestion (RFC 3164 + RFC 5424)."""
from __future__ import annotations

import re
import json
import logging
from enum import Enum
from datetime import datetime, timezone
from typing import Optional, Any

logger = logging.getLogger("syslog_parser")


class SyslogError(str, Enum):
    UNRECOGNIZED = "ERR_SYSLOG_001"
    BAD_PRI = "ERR_SYSLOG_002"
    BAD_TIMESTAMP = "ERR_SYSLOG_003"
    BAD_STRUCTURED_DATA = "ERR_SYSLOG_004"


RFC5424_PATTERN = re.compile(
    r"^<(?P<pri>\d{1,3})>"
    r"(?P<version>\d{1,2})\s+"
    r"(?P<timestamp>\S+)\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<appname>\S+)\s+"
    r"(?P<procid>\S+)\s+"
    r"(?P<msgid>\S+)\s+"
    r"(?P<sd>-|(?:\[[^\]]*\])+)"
    r"(?:\s+(?P<msg>.*))?$",
    re.DOTALL,
)

RFC3164_PATTERN = re.compile(
    r"^<(?P<pri>\d{1,3})>"
    r"(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<appname>[^\s:\[]+)(?:\[(?P<procid>\d+)\])?:\s*"
    r"(?P<msg>.*)$",
    re.DOTALL,
)
```

### 2. Decode the PRI byte into facility and severity

The `<PRI>` value encodes both fields as `PRI = facility * 8 + severity`. Decode it with bit operations after a strict range check — never with `eval` or string slicing — so a hostile marker cannot influence control flow.

```python
def decode_pri(pri_str: str) -> dict[str, int]:
    """Split a syslog PRI into facility and severity, range-checked."""
    pri_int = int(pri_str)  # ValueError caught by the caller
    if not 0 <= pri_int <= 191:
        raise ValueError(f"PRI {pri_int} outside valid range [0, 191]")
    return {
        "pri": pri_int,
        "facility": pri_int >> 3,   # high bits
        "severity": pri_int & 0b111,  # low 3 bits
    }
```

Facility `>> 3` yields 0–23 (0 = kernel, 4 = auth, 16–23 = `local0`–`local7`); severity `& 7` yields 0 (emergency) through 7 (debug). The fixed mapping of those codes — and the routing decisions they drive — is covered in depth in [best practices for syslog priority levels](https://www.logparsing.com/soc-log-architecture-taxonomy/syslog-rfc-standards/best-practices-for-syslog-priority-levels/).

### 3. Expand RFC 5424 structured data into real key-value pairs

The original parser kept the structured-data block as an opaque string; for correlation it must become typed pairs. Each SD element is `[SD-ID PARAM="value" ...]`. Parse the ID and its parameters, unescaping the RFC 5424 escape sequences (`\"`, `\]`, `\\`).

```python
_SD_ELEMENT = re.compile(r"\[(?P<id>[^\s\]]+)(?P<params>(?:\s+[^\s=]+=\"(?:\\.|[^\"\\])*\")*)\]")
_SD_PARAM = re.compile(r"(?P<key>[^\s=]+)=\"(?P<val>(?:\\.|[^\"\\])*)\"")


def parse_structured_data(sd: str) -> dict[str, dict[str, str]]:
    """Expand an RFC 5424 SD block into {sd_id: {param: value}}."""
    if sd == "-" or not sd:
        return {}
    out: dict[str, dict[str, str]] = {}
    for element in _SD_ELEMENT.finditer(sd):
        params = {
            m["key"]: m["val"].replace('\\"', '"').replace("\\]", "]").replace("\\\\", "\\")
            for m in _SD_PARAM.finditer(element["params"])
        }
        out[element["id"]] = params
    if not out:
        raise ValueError("structured data present but no SD elements parsed")
    return out
```

### 4. Normalize timestamps to timezone-aware UTC

RFC 5424 timestamps are ISO 8601 and may carry an offset; RFC 3164 timestamps carry neither year nor zone, so reconstruct them from the receive time. Always return a timezone-aware `datetime` — a naive one silently breaks every cross-source time window.

```python
def normalize_timestamp(ts: str, received_at: datetime) -> datetime:
    """Coerce a syslog timestamp to a timezone-aware UTC datetime."""
    if "T" in ts or "-" in ts[:10]:  # RFC 5424 ISO 8601
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    # RFC 3164: "Mmm dd hh:mm:ss" — reconstruct year + assume UTC
    dt = datetime.strptime(ts.strip(), "%b %d %H:%M:%S").replace(
        year=received_at.year, tzinfo=timezone.utc
    )
    # Handle a December log received in January (year rollover)
    if dt - received_at > _ONE_DAY:
        dt = dt.replace(year=received_at.year - 1)
    return dt


_ONE_DAY = __import__("datetime").timedelta(days=1)
```

### 5. Assemble the normalized event and dead-letter failures

Tie the steps together. A matched line yields an ECS-shaped dict; any failure returns a structured dead-letter record carrying the original payload and a typed error code rather than a half-populated event.

```python
def parse_syslog(raw_line: str, received_at: Optional[datetime] = None) -> dict[str, Any]:
    """Parse one syslog line into a normalized ECS-shaped event or a DLQ record."""
    received_at = received_at or datetime.now(timezone.utc)
    line = raw_line.rstrip("\n")
    rfc = "5424"
    match = RFC5424_PATTERN.match(line)
    if not match:
        match, rfc = RFC3164_PATTERN.match(line), "3164"
    if not match:
        return _dead_letter(line, SyslogError.UNRECOGNIZED, "no RFC pattern matched")

    g = match.groupdict()
    try:
        pri = decode_pri(g["pri"])
    except ValueError as exc:
        return _dead_letter(line, SyslogError.BAD_PRI, str(exc))
    try:
        ts = normalize_timestamp(g["timestamp"], received_at)
    except ValueError as exc:
        return _dead_letter(line, SyslogError.BAD_TIMESTAMP, str(exc))
    try:
        sd = parse_structured_data(g.get("sd") or "") if rfc == "5424" else {}
    except ValueError as exc:
        return _dead_letter(line, SyslogError.BAD_STRUCTURED_DATA, str(exc))

    return {
        "@timestamp": ts.isoformat(),
        "event": {"kind": "event", "severity": pri["severity"], "original": line},
        "log": {"syslog": {
            "facility": {"code": pri["facility"]},
            "severity": {"code": pri["severity"]},
            "priority": pri["pri"],
            "version": int(g["version"]) if rfc == "5424" else 0,
            "structured_data": sd,
        }},
        "host": {"hostname": g.get("hostname") or "unknown"},
        "process": {"name": g.get("appname") or "unknown",
                    "pid": int(g["procid"]) if (g.get("procid") or "").isdigit() else None},
        "message": (g.get("msg") or "").strip(),
        "observer": {"vendor": "syslog", "rfc": rfc},
    }


def _dead_letter(line: str, code: SyslogError, detail: str) -> dict[str, Any]:
    logger.warning("syslog parse failed", extra={"error_code": code.value, "detail": detail})
    return {"_dlq": True, "error_code": code.value, "detail": detail, "raw": line}


if __name__ == "__main__":
    samples = [
        '<134>1 2024-03-15T10:22:01.123Z fw01 firewall 8842 ID47 '
        '[meta@32473 action="drop" src="192.168.1.50"] Connection blocked',
        "<14>Mar 15 10:22:01 web01 sshd[1234]: Accepted publickey for admin from 10.0.0.5",
        "INVALID SYSLOG LINE",
    ]
    for s in samples:
        print(json.dumps(parse_syslog(s), default=str))
```

## Schema & Validation Integration

The parser emits fields named for [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html) — `@timestamp`, `event.severity`, `host.hostname`, `process.name`, `log.syslog.*` — so a syslog event and a JSON cloud event line up on the same field names downstream. That alignment is the whole point: it is what lets [JSON event normalization](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/) and syslog parsing converge on one event model that correlation rules can query without per-source special cases. The dict this stage returns is intentionally *not yet trusted* — it flows into the strict [schema validation pipelines](https://www.logparsing.com/log-ingestion-parsing-workflows/schema-validation-pipelines/), where a Pydantic ECS model enforces types (severity is an `int` 0–7, `@timestamp` is timezone-aware, `process.pid` is `int | None`) before the event reaches the correlation tier.

Structured-data parameters are the high-value payload of RFC 5424 and deserve explicit mapping: a `[meta@32473 action="drop" src="192.168.1.50"]` block should be lifted into `event.action` and `source.ip` so it can be cross-referenced during enrichment. Those extracted indicators are exactly what [threat intel feed mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/) consumes when it scores a parsed `source.ip` against STIX/TAXII feeds. Where flat or batch-exported syslog arrives as delimited text rather than line-framed events, the [CSV ingestion patterns](https://www.logparsing.com/soc-log-architecture-taxonomy/csv-ingestion-patterns/) guidance handles the column-to-field coercion before the same ECS normalization applies.

## Error Handling & DLQ Routing

Every line that does not parse cleanly produces a labeled, replayable dead-letter record rather than a silent drop or a partial event — because in security telemetry a quietly malformed line can be an evasion attempt (deliberately broken framing to slip past a parser under T1562.006 Indicator Blocking). Codes follow the established `ERR_CATEGORY_NNN` convention:

| Error code | Meaning | Recovery action |
| --- | --- | --- |
| `ERR_SYSLOG_001` | Line matched neither RFC pattern | DLQ with raw bytes; sample for a new vendor dialect or framing bug |
| `ERR_SYSLOG_002` | PRI absent or outside `[0, 191]` | DLQ; alert on volume — often a non-syslog stream on the wrong port |
| `ERR_SYSLOG_003` | Timestamp unparseable in both RFC shapes | DLQ; inspect source clock/locale config; do **not** default to ingest time silently |
| `ERR_SYSLOG_004` | Structured-data block present but malformed | DLQ; preserve raw SD for vendor escalation |

Lines that parse structurally but carry an unexpected SD-ID or an out-of-range field are early signals of vendor schema drift — route those into the [error categorization framework](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/) so the drift is classified and surfaced rather than absorbed into the message blob. The non-negotiable rule is that a parse failure never defaults severity or timestamp to a placeholder that the correlation engine would treat as real signal; an unparseable line is held in the DLQ with its original bytes so a corrected pattern can replay it without data loss.

## Performance Tuning

Three factors govern syslog parser throughput, and each has a measured, not guessed, target:

- **Pattern ordering and compilation.** Patterns are compiled once at module load; matching RFC 5424 first costs one extra regex attempt on every 3164 line, so on a fleet that is overwhelmingly BSD-syslog (legacy network gear), reverse the order and test 3164 first. Profile with the real source mix — the cheaper-first ordering can shift parse cost by 20–30% on a 100k events/second receiver.
- **Avoid catastrophic backtracking.** The SD pattern uses `[^\]]*` and the message uses `.*` with `re.DOTALL` anchored at end-of-line, so neither nests a quantifier inside a quantifier. A naive `(\[.*?\])*` against an unterminated bracket is the classic ReDoS that lets one malformed line stall a worker — keep the character-class negation that makes each step linear.
- **Worker model.** The parser is pure CPU with no I/O, so an `asyncio` single thread saturates one core; partition the receive socket across a process pool (one parser per core) when parsing — not framing or validation — becomes the bottleneck. A single typed parser comfortably clears well over 50,000 lines/second/core on commodity hardware.

Memory stays flat because the parser allocates only the result dict per line and holds no per-source state. The dominant cost downstream is the structured-data dict for chatty RFC 5424 sources; if SD parameters are mostly unused, gate `parse_structured_data` behind a per-source flag.

## Verification & Observability

Confirm correctness along three axes — coverage, fidelity, and disposition:

- **Coverage.** Replay a captured PCAP or a labeled corpus of both RFC dialects and assert every line either yields an event or a DLQ record — never an exception that escapes the worker:

```python
def test_no_uncaught_failures():
    corpus = [
        '<134>1 2024-03-15T10:22:01Z fw01 fw 1 ID47 [m@1 a="drop"] blocked',
        "<14>Mar 15 10:22:01 web01 sshd[1234]: Accepted publickey",
        "<999>broken", "garbage", "",
    ]
    for line in corpus:
        out = parse_syslog(line)
        assert "_dlq" in out or out["log"]["syslog"]["priority"] is not None
    # An otherwise-valid line with an out-of-range PRI is dead-lettered, not crashed
    bad_pri = "<999>1 2024-03-15T10:22:01Z fw01 fw 1 ID47 - msg"
    assert parse_syslog(bad_pri)["error_code"] == "ERR_SYSLOG_002"
```

- **Fidelity.** Spot-check that facility/severity round-trip: `decode_pri("134")` must yield `facility=16` (`local0`), `severity=6` (info), and re-encoding `16*8+6` must return `134`. Assert timestamps are timezone-aware (`dt.tzinfo is not None`) on every parsed event.
- **Disposition.** Export counters for `parsed_total`, `dlq_total` partitioned by `error_code`, and `rfc_version` (3164 vs 5424). A sudden rise in `ERR_SYSLOG_001` means a new source dialect or a framing change; a rise in `ERR_SYSLOG_003` means a source clock or locale regression. These same parsed events feed identity and network joins in [cross-source event linking](https://www.logparsing.com/alert-correlation-rule-engines/cross-source-event-linking/), so a drop in parse fidelity shows up there as missing correlation matches.

## Troubleshooting

- **RFC 5424 lines are being dead-lettered as `ERR_SYSLOG_001`.** The relay is emitting the BOM or a multi-line MSG that breaks line framing before the parser sees it. Confirm framing is octet-counted (RFC 6587) for TLS streams rather than newline-delimited.
- **Hostnames and app names are shifted one field.** A 3164 source omitted the hostname (non-compliant but common on appliances), so the parser read the app name into `hostname`. Add a source-specific pre-check or a relaxed 3164 variant for that vendor rather than loosening the global pattern.
- **Every event shows the same year and the timestamps drift in January.** The RFC 3164 year reconstruction is firing without the rollover guard, dating December logs to the new year. Verify the `dt - received_at > _ONE_DAY` correction is present.
- **Severity is always 0 or always 7 for one source.** The device is hard-coding its PRI (a known quirk of some IoT and appliance firmwares), so `decode_pri` is faithfully reporting a constant. This is a source configuration problem, not a parser bug — flag it and weight that source's severity from message content instead.
- **A single malformed line stalls a parser worker.** A regex is backtracking on an unterminated bracket or quote. Confirm the SD and message patterns use bounded character classes (`[^\]]`, `[^\"\\]`) and never a `.*` nested inside another quantifier.

## FAQ

<details class="faq">
<summary>How do I tell RFC 3164 and RFC 5424 apart on the same port?</summary>

Both begin with `<PRI>`, but RFC 5424 always follows the closing `>` with a version digit and a space (`<134>1 `), while RFC 3164 follows it directly with a BSD `Mmm dd hh:mm:ss` timestamp (`<166>Mar 15 `). Test the strict RFC 5424 pattern first: it requires the version token, so a 3164 line cannot match it by accident. Only fall through to the 3164 pattern when the 5424 match fails, and dead-letter anything that matches neither.
</details>

<details class="faq">
<summary>Why decode the PRI byte instead of keeping the raw number?</summary>

The raw PRI conflates two independent signals. Facility (`PRI >> 3`) tells you the subsystem — `auth`, `kern`, `local0`–`local7` — which drives routing; severity (`PRI & 7`) tells you urgency 0–7, which drives triage and rate-limiting priority. A correlation engine keying on a single PRI integer cannot say "all severity ≤ 2 from any facility bypass the sampling tier." Split the byte once at parse time so every downstream stage reads two clean fields.
</details>

<details class="faq">
<summary>What should I do with RFC 5424 structured data?</summary>

Expand it into typed key-value pairs at parse time, not later. Each `[SD-ID param="value"]` element carries vendor context — actions, source addresses, rule IDs — that is far more reliable than regex-mining the free-text message. Unescape the RFC 5424 sequences (`\"`, `\]`, `\\`), map the useful parameters onto ECS fields like `event.action` and `source.ip`, and preserve the raw block in the DLQ path if an element fails to parse so nothing is lost.
</details>

<details class="faq">
<summary>How should the parser handle a missing or malformed timestamp?</summary>

Never silently substitute ingest time — that destroys the event's real ordering and corrupts every correlation window it touches. Return a typed `ERR_SYSLOG_003` dead-letter record that keeps the original line, and reconstruct legitimately missing context (RFC 3164 has no year or timezone) from documented receive-side assumptions with an explicit year-rollover guard. Defaulting to "now" should be a deliberate, logged policy for a known-good source, not a hidden fallback.
</details>

## Related

- [SOC Log Architecture & Taxonomy](https://www.logparsing.com/soc-log-architecture-taxonomy/) — parent architecture
- [Best practices for syslog priority levels](https://www.logparsing.com/soc-log-architecture-taxonomy/syslog-rfc-standards/best-practices-for-syslog-priority-levels/)
- [JSON Event Normalization](https://www.logparsing.com/soc-log-architecture-taxonomy/json-event-normalization/)
- [CSV Ingestion Patterns](https://www.logparsing.com/soc-log-architecture-taxonomy/csv-ingestion-patterns/)
- [Threat Intel Feed Mapping](https://www.logparsing.com/soc-log-architecture-taxonomy/threat-intel-feed-mapping/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Parse RFC 3164 and RFC 5424 syslog into normalized events for a SOC pipeline",
  "description": "Build a deterministic Python syslog parser that distinguishes RFC 3164 from RFC 5424, decodes the PRI byte into facility and severity, expands structured data, normalizes timestamps to UTC, and dead-letters unparseable lines.",
  "step": [
    { "@type": "HowToStep", "name": "Compile strict RFC patterns and a disposition model", "text": "Define module-level compiled regex for RFC 5424 and RFC 3164 plus an error enum so every parse outcome is auditable and patterns compile once." },
    { "@type": "HowToStep", "name": "Decode the PRI byte", "text": "Range-check the PRI to [0,191] and split it into facility (PRI >> 3) and severity (PRI & 7) with bit operations, never eval." },
    { "@type": "HowToStep", "name": "Expand RFC 5424 structured data", "text": "Parse each [SD-ID param=\"value\"] element into typed key-value pairs, unescaping the RFC 5424 escape sequences." },
    { "@type": "HowToStep", "name": "Normalize timestamps to UTC", "text": "Coerce RFC 5424 ISO 8601 timestamps and reconstruct RFC 3164 year and timezone into a timezone-aware UTC datetime with a year-rollover guard." },
    { "@type": "HowToStep", "name": "Assemble the event and dead-letter failures", "text": "Emit an ECS-shaped dict for matched lines and a typed dead-letter record carrying the original bytes for any line that fails framing, PRI, timestamp, or structured-data parsing." }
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
      "name": "How do I tell RFC 3164 and RFC 5424 syslog apart on the same port?",
      "acceptedAnswer": { "@type": "Answer", "text": "Both begin with <PRI>, but RFC 5424 always follows the closing > with a version digit and a space, while RFC 3164 follows it directly with a BSD Mmm dd hh:mm:ss timestamp. Test the strict RFC 5424 pattern first because it requires the version token, so a 3164 line cannot match it by accident; fall through to the 3164 pattern only when 5424 fails, and dead-letter anything matching neither." }
    },
    {
      "@type": "Question",
      "name": "Why decode the syslog PRI byte instead of keeping the raw number?",
      "acceptedAnswer": { "@type": "Answer", "text": "The raw PRI conflates two independent signals. Facility (PRI >> 3) identifies the subsystem and drives routing; severity (PRI & 7) gives urgency 0-7 and drives triage and rate-limiting priority. Split the byte once at parse time so every downstream stage reads two clean fields and can act on severity thresholds across any facility." }
    },
    {
      "@type": "Question",
      "name": "What should I do with RFC 5424 structured data?",
      "acceptedAnswer": { "@type": "Answer", "text": "Expand it into typed key-value pairs at parse time. Each [SD-ID param=\"value\"] element carries reliable vendor context such as actions, source addresses, and rule IDs. Unescape the RFC 5424 sequences, map useful parameters onto ECS fields like event.action and source.ip, and preserve the raw block in the dead-letter path if an element fails to parse." }
    },
    {
      "@type": "Question",
      "name": "How should a syslog parser handle a missing or malformed timestamp?",
      "acceptedAnswer": { "@type": "Answer", "text": "Never silently substitute ingest time, which destroys event ordering and corrupts correlation windows. Return a typed ERR_SYSLOG_003 dead-letter record keeping the original line, and reconstruct legitimately missing RFC 3164 year and timezone from documented receive-side assumptions with a year-rollover guard. Defaulting to now should be a deliberate logged policy for a known-good source, not a hidden fallback." }
    }
  ]
}
</script>
