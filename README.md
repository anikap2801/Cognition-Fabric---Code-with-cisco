# Cognition State Protocol (CSP) — Phase 1 Prototype

A lightweight, programmatic **semantic-handshake** layer that lets two
autonomous agents with *opposing* optimization targets discover each other,
negotiate constraints, and converge on a single **machine-readable shared intent
state** — with no central human-in-the-loop coordinator.

Reference scenario: **Agent 1 = Maximize Throughput** vs **Agent 2 = Maximum
Security Inspection**.

## Core idea

Intent is represented as a **fixed-schema state vector** over a shared, versioned
dimension space (`NET_V1 = [inspection_depth, encryption, batching, sampling]`),
*not* as natural-language prompt history. Agents therefore align by exchanging a
handful of `float32`s plus a hash, instead of token-heavy text. In the demo this
is a **~91% payload reduction** (292 B across 7 messages) vs an illustrative
prompt-history exchange.

| Concern | Mechanism |
| --- | --- |
| Payload overhead (Q1) | compact `float32` state vector on a shared dim space (see `csp.proto`) |
| Conflict resolution (Q2) | priority-weighted contraction toward the lagging agent + hard `MAX_ROUNDS` cap + deterministic **maximin** tie-break |
| Minimum disclosure (Q3) | only coarse **buckets/ranges** + a `SHA-256` **commitment** to the private model cross the wire; ideal point, weights, thresholds stay local |

## Files

- `csp/csp.proto` — canonical wire schema (Protocol Buffers).
- `csp/protocol.py` — runtime: private `IntentModel`, public `PublicProfile`,
  and the bounded/deterministic `NegotiationEngine`.
- `csp/simulate.py` — Agent 1 vs Agent 2 handshake; prints the full transcript,
  the minimum-disclosure wire view, and the payload comparison.

## Run

```bash
python -m csp.simulate
```

Pure standard library (no third-party runtime deps). `csp.proto` is the design
of record; the Python runtime mirrors it so the prototype runs without `protoc`.

## Why it terminates

Each round moves the operating point a fixed fraction toward whichever agent is
currently least satisfied — a contraction on a convex feasible box, so the
sequence converges. A hard round cap guarantees termination regardless; if the
cap is hit, the engine deterministically selects the point that maximizes the
minimum normalized utility (maximin), breaking ties by `agent_id`. There is no
free-form text on the wire, so there are no hallucinated boundaries or endless
renegotiation loops.

---

# Cognition Fabric — Phase 2 Prototype

Phase 1 lets agents *align*; Phase 2 lets the network *remember*. The **Cognition
Fabric** is a compact, pure-stdlib collective-memory mesh that captures a
validated negotiation outcome as a reusable **insight**, verifies and guards it,
propagates it across nodes, and lets any node reuse it later — the **ratchet
effect** (solve an edge case once, never re-solve it).

An **insight = a validated CSP shared-intent vector for an incident context**.
The first time a context appears, agents negotiate (reusing the Phase 1
`NegotiationEngine`); the result is verified + guarded + committed to the ledger;
every later occurrence — on any node — is reused in **0 rounds**.

## Core mechanisms

| Requirement | Mechanism |
| --- | --- |
| Dynamic incident flow | `fabric/incident.py` — contexts (`ddos_spike`, `latency_breach`, `compliance_audit`, `normal_ops`) each map to opposing `IntentModel`s + a compliance policy |
| Fabric layer | `fabric/ledger.py` — append-only **hash-linked ledger** + `REVOKE` blocks + a **scoped materialized cache** + replica re-sync |
| Accelerator | `fabric/accelerator.py` — commit a verified insight and replicate it to every online node |
| Autonomous Guardrail | `fabric/guardrail.py` — structure + provenance (HMAC) + **compliance floors** checked *before* acceptance |
| Innovation vs hallucination | `fabric/verifier.py` — **independent re-scoring** + **M-of-N quorum** + reputation weighting |
| Ratchet / reuse | `fabric/node.py` — cache hit returns the stored intent instantly |
| Chaos injector (bonus) | `fabric/chaos.py` — partition/re-sync, hallucination, poisoning, ledger tamper |

## Files

- `fabric/incident.py`, `fabric/insight.py`, `fabric/ledger.py`,
  `fabric/guardrail.py`, `fabric/verifier.py`, `fabric/node.py`,
  `fabric/accelerator.py`, `fabric/chaos.py`, `fabric/demo.py`.
- `Phase2_Design_Defence.docx` — architecture + the three judged design dilemmas.

## Run

```bash
python -m fabric.demo
```

The narrated demo shows first-solve vs reuse (with ratchet savings), scoped
memory (no split-brain), poisoning blocked at the guardrail, a hallucination
rejected by quorum, and the chaos injector (partition, tamper, revoke). It ends
with self-test asserts, so a clean run is also a passing test.

## Design dilemmas (defended in `Phase2_Design_Defence.docx`)

- **Innovation vs hallucination** — never trust the claim; validators
  independently re-derive the real utility and must reach quorum. A confident
  wrong claim (e.g. claimed `0.99`, re-derives to `0.85`) is rejected.
- **Drift & poisoning without reset** — policy-violating updates are blocked at
  the gate; anything bad that slips in is pruned via a `REVOKE` block and cache
  rebuild, so only the bad delta disappears (memory is never zeroed).
- **Consistency at scale** — **scoped consistency + eventual convergence**:
  context-specific fixes coexist under different scope keys (no split-brain);
  nodes converge by replaying the append-only log (monotonic ratchet).
