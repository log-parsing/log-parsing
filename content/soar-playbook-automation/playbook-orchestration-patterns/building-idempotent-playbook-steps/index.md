---
title: "Building Idempotent Playbook Steps for SOAR Actions"
description: "A self-contained Python pattern for idempotent SOAR playbook steps — deterministic idempotency keys, a durable dedup store, natural vs enforced idempotency, error codes, and DLQ-safe routing."
slug: building-idempotent-playbook-steps
type: article
breadcrumb: "Idempotent Playbook Steps"
datePublished: 2026-05-07
dateModified: 2026-07-15
---

# Building Idempotent Playbook Steps for SOAR Actions

A retry is only safe if the step it retries is idempotent, and in response automation "not idempotent" means the second attempt disables an account twice, opens two tickets, or pages the on-call again. This guide builds the idempotency-key pattern that makes any step safe to retry, as one precise technique within [playbook orchestration patterns](https://www.logparsing.com/soar-playbook-automation/playbook-orchestration-patterns/) and the broader [SOAR playbook & response automation](https://www.logparsing.com/soar-playbook-automation/) discipline.

## Root-Cause Context

Response automation retries constantly — a network blip, a timeout, a redelivered message from the queue — and every retry re-invokes the step. If the step has a real-world side effect and no idempotency guard, each retry repeats that side effect: three firewall blocks where one was intended, three EDR isolate calls tripping the vendor's abuse throttle, three notifications training the on-call to ignore the pager. The correct number of times to apply a containment action is exactly once, regardless of how many times the case is processed.

There are two routes to idempotency, and mixing them up causes subtle bugs. Some actions are *naturally* idempotent — "set account state to disabled" is the same whether run once or five times. Others are not — "append a comment", "increment a counter", "create a ticket" — and must be made idempotent with a deterministic key plus a durable record of which keys have been applied. The discipline is to identify which kind each step is, prefer natural idempotency where the vendor API offers it, and enforce it with a dedup store everywhere else.

<figure class="diagram">
<svg id="idem-flow" viewBox="0 0 620 240" role="img" aria-labelledby="idem-t idem-d" preserveAspectRatio="xMidYMid meet">
  <title id="idem-t">Idempotency-key guard around a side-effecting step</title>
  <desc id="idem-d">A step derives a deterministic idempotency key from the case, action, and target. The key is checked against a durable dedup store; if already present the step returns success without re-applying the side effect, and if absent the side effect runs and the key is recorded atomically so any later retry becomes a no-op.</desc>
  <style>
    #idem-flow .box{fill:var(--c-surface-2,#eef2f9);stroke:var(--c-border-strong,#b7c2d8);stroke-width:1.5;}
    #idem-flow .dec{fill:var(--c-primary-soft,#e0eaff);stroke:var(--c-primary,#2563eb);stroke-width:1.5;}
    #idem-flow .act{fill:var(--c-accent-soft,#fff0e6);stroke:var(--c-accent,#ea580c);stroke-width:1.5;}
    #idem-flow .good{fill:var(--c-accent-soft,#dcfce7);stroke:#16a34a;stroke-width:1.5;}
    #idem-flow .edge{fill:none;stroke:currentColor;stroke-width:1.6;}
    #idem-flow .t{fill:var(--c-text,#0f172a);font-family:var(--font-sans,sans-serif);font-weight:600;font-size:12.5px;}
    #idem-flow .s{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10.5px;}
    #idem-flow .lbl{fill:var(--c-text-soft,#334155);font-family:var(--font-sans,sans-serif);font-size:10.5px;font-weight:600;}
    #idem-flow .lbg{fill:var(--c-bg,#f6f8fc);}
    #idem-flow text{text-anchor:middle;}
  </style>
  <defs>
    <marker id="id-a" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="currentColor"/>
    </marker>
  </defs>
  <rect class="box" x="20" y="94" width="150" height="52" rx="9"/>
  <text class="t" x="95" y="116">Derive key</text>
  <text class="s" x="95" y="134">case ⊕ action ⊕ target</text>
  <polygon class="dec" points="290,120 370,80 450,120 370,160"/>
  <text class="t" x="370" y="116">Key seen?</text>
  <text class="s" x="370" y="133">durable store</text>
  <rect class="good" x="500" y="40" width="100" height="52" rx="9"/>
  <text class="t" x="550" y="64">Return OK</text>
  <text class="s" x="550" y="82">no-op</text>
  <rect class="act" x="500" y="150" width="100" height="52" rx="9"/>
  <text class="t" x="550" y="174">Apply + record</text>
  <text class="s" x="550" y="192">atomic</text>
  <line class="edge" x1="170" y1="120" x2="288" y2="120" marker-end="url(#id-a)"/>
  <path class="edge" d="M410 100 L500 72" marker-end="url(#id-a)"/>
  <path class="edge" d="M410 140 L500 168" marker-end="url(#id-a)"/>
  <rect class="lbg" x="430" y="78" width="34" height="15"/>
  <text class="lbl" x="447" y="90">yes</text>
  <rect class="lbg" x="430" y="150" width="30" height="15"/>
  <text class="lbl" x="445" y="162">no</text>
</svg>
</figure>

## Prerequisites

The pattern targets **Python 3.11+** and uses `redis` for the durable dedup store. It plugs into the parent [playbook orchestration patterns](https://www.logparsing.com/soar-playbook-automation/playbook-orchestration-patterns/) engine.

```bash
pip install "redis>=5.0,<6.0"
```

## Production-Ready Implementation

A decorator wraps any side-effecting coroutine, derives a deterministic key, and applies the action only if the key is new — recording it atomically so a retry short-circuits.

```python
from __future__ import annotations

import functools
import hashlib
import logging
from typing import Awaitable, Callable

logger = logging.getLogger("soc.soar.idempotent")


def idempotency_key(case_id: str, action: str, target: str) -> str:
    raw = f"{case_id}|{action}|{target}"
    return "idem:" + hashlib.sha256(raw.encode()).hexdigest()[:32]


class DedupStore:
    def __init__(self, client, ttl_seconds: int = 7 * 24 * 3600) -> None:
        self._r = client                      # redis.asyncio.Redis
        self._ttl = ttl_seconds

    async def claim(self, key: str) -> bool:
        """Return True if this call claimed the key (first time); False if seen."""
        # SET NX is atomic: exactly one caller wins the claim.
        won = await self._r.set(key, "1", nx=True, ex=self._ttl)
        return bool(won)


def idempotent(action_name: str):
    """Wrap a coroutine (case_id, target, ...) -> None with an idempotency guard."""
    def deco(fn: Callable[..., Awaitable[None]]):
        @functools.wraps(fn)
        async def wrapper(store: DedupStore, case_id: str, target: str, *a, **kw):
            key = idempotency_key(case_id, action_name, target)
            if not await store.claim(key):
                logger.info("idempotent no-op action=%s target=%s", action_name, target)
                return
            try:
                await fn(store, case_id, target, *a, **kw)
            except Exception:
                # Release the claim so a genuine retry can re-attempt.
                await store._r.delete(key)     # ERR_ACTION_071 path
                raise
        return wrapper
    return deco


@idempotent("isolate_host")
async def isolate_host(store: DedupStore, case_id: str, target: str) -> None:
    # ... call the EDR isolate API here; runs at most once per (case, target).
    logger.info("isolating host=%s for case=%s", target, case_id)


async def _demo() -> None:
    import redis.asyncio as redis
    store = DedupStore(redis.Redis(decode_responses=True))
    await isolate_host(store, "C-1", "HOST-9")
    await isolate_host(store, "C-1", "HOST-9")   # second call is a no-op


if __name__ == "__main__":
    import asyncio
    asyncio.run(_demo())
```

The `SET NX` claim is the crux: it is atomic, so even two workers racing on the same case both call `claim` but only one wins and runs the side effect. Releasing the key on failure is deliberate — a step that *failed* has not really been applied, so a genuine retry must be allowed to re-attempt rather than being permanently short-circuited by a claimed-but-unapplied key.

## Error-Code Reference

| Code | Meaning | Action |
|------|---------|--------|
| `ERR_ACTION_071` | Step failed after claiming the key | Release the claim so a retry can re-attempt; log the failure |
| `ERR_ACTION_072` | Dedup store unreachable | Do not run the side effect; an unguarded action risks duplication |
| `ERR_ACTION_073` | Key claimed but no completion record within SLA | Investigate a crashed worker; reconcile the target's real state |
| `ERR_ACTION_074` | Idempotency key derived from a mutable field | Fix the key inputs; keys must be stable across retries |

## Operational Notes

- **Prefer natural idempotency.** If the vendor API offers a set-state or client-supplied-request-id operation, use it — it is simpler and needs no dedup store.
- **Derive keys from stable fields only.** Case id, action name, and target; never a timestamp, attempt count, or anything that changes between retries, or every retry looks new.
- **Release on failure, keep on success.** A failed step must be retryable, so delete the claim on exception; a succeeded step must not repeat, so keep the key.
- **Do not run unguarded when the store is down.** If the dedup store is unreachable (`ERR_ACTION_072`), pause rather than risk a duplicate side effect.

## Verification Checklist

- [ ] Calling the step twice with the same inputs runs the side effect once.
- [ ] Two concurrent workers on the same key result in exactly one application.
- [ ] A step that raises releases its key so a retry re-attempts.
- [ ] The idempotency key is derived only from stable fields.
- [ ] With the dedup store unreachable, the side effect does not run unguarded.
- [ ] A natural-idempotent API path skips the dedup store entirely.

## FAQ

<details class="faq">
<summary>What is the difference between natural and enforced idempotency?</summary>

Natural idempotency is a property of the action itself: "set account state to disabled" produces the same result no matter how many times it runs, so no guard is needed. Enforced idempotency is added around actions that are not naturally repeatable — create, append, increment — using a deterministic key and a durable record of applied keys so retries short-circuit. Prefer natural idempotency where the API supports it, and enforce it everywhere else.
</details>

<details class="faq">
<summary>Why release the idempotency key when a step fails?</summary>

Because a failed step has not actually applied its side effect, so it must remain retryable. If you kept the key after a failure, a genuine retry would see the key as claimed and short-circuit, leaving the action permanently unapplied — the case would look remediated when it is not. Releasing the claim on exception lets the next attempt run, while keeping it on success prevents duplication.
</details>

## Related

- [Playbook Orchestration Patterns](https://www.logparsing.com/soar-playbook-automation/playbook-orchestration-patterns/)
- [Alert Routing Workflows](https://www.logparsing.com/soar-playbook-automation/alert-routing-workflows/)
- [Automated Ticket Creation](https://www.logparsing.com/soar-playbook-automation/automated-ticket-creation/)
- [SOAR Playbook & Response Automation](https://www.logparsing.com/soar-playbook-automation/)
- [Error Categorization Frameworks](https://www.logparsing.com/log-ingestion-parsing-workflows/error-categorization-frameworks/)

<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "HowTo",
  "name": "Build idempotent SOAR playbook steps",
  "description": "Make any side-effecting response step safe to retry with a deterministic idempotency key and an atomic durable dedup claim.",
  "step": [
    { "@type": "HowToStep", "name": "Derive a deterministic key", "text": "Compute the idempotency key from stable fields — case id, action, and target — never from mutable values." },
    { "@type": "HowToStep", "name": "Claim the key atomically", "text": "Use an atomic set-if-absent against a durable store so exactly one caller runs the side effect." },
    { "@type": "HowToStep", "name": "Apply once and record", "text": "Run the side effect only on a successful claim and keep the key so retries become no-ops." },
    { "@type": "HowToStep", "name": "Release on failure", "text": "Delete the claim when the step fails so a genuine retry can re-attempt, while keeping it on success." }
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
      "name": "What is the difference between natural and enforced idempotency?",
      "acceptedAnswer": { "@type": "Answer", "text": "Natural idempotency is a property of the action — set-state operations produce the same result however many times they run, needing no guard. Enforced idempotency is added around create, append, or increment actions using a deterministic key and a durable record of applied keys. Prefer natural where the API supports it and enforce it everywhere else." }
    },
    {
      "@type": "Question",
      "name": "Why release the idempotency key when a step fails?",
      "acceptedAnswer": { "@type": "Answer", "text": "Because a failed step has not applied its side effect and must remain retryable. Keeping the key after failure would make a genuine retry short-circuit, leaving the action permanently unapplied while the case looks remediated. Releasing on exception lets the next attempt run; keeping it on success prevents duplication." }
    }
  ]
}
</script>
