# Cognition State Protocol (CSP) + Cognition Fabric
### Team: Failover Force

A lightweight, programmatic **semantic-handshake layer** (Phase 1) that feeds into a
**tamper-evident collective-memory mesh** (Phase 2). Two autonomous agents with opposing
optimization targets discover each other, negotiate constraints, converge on a shared intent,
and then never have to re-solve the same incident class again — the **ratchet effect**.

---

## Quick Start

```bash
# Install dependencies
python -m pip install protobuf==5.29.5 pytest>=7.4

# Run Phase 1 handshake demo
python -m csp.simulate

# Run Phase 2 Cognition Fabric demo (narrated end-to-end + self-test)
python -m fabric.demo

# Scale/latency benchmark + write an HTML metrics dashboard (G15)
python -m fabric.dashboard

# Live interactive web demo (opens a browser; offline, zero JS deps)
python -m webapp

# Run the full test suite (60+ tests, all green)
python -m pytest tests/ -v
```

### Live demo (`python -m webapp`)

A self-contained web UI (stdlib HTTP server + vanilla-JS SPA, no build step, no
CDN) that drives the **real engine** so the protocol becomes watchable:

- Mesh graph with per-node reputation, online/offline, and tamper/blocklist state.
- Incident feed showing first-solve **negotiation** vs **ratchet reuse** (exact + approximate).
- Hash-linked ledger timeline, live scopes, and a semantic-similarity heatmap.
- One-click **Poison** / **Hallucinate** attacks, **Partition/Heal**, **Tamper/Repair**,
  **Revoke**, and **Drift (G9)** — plus Step / Auto-play / Reset.

It is a pure presentation layer (`webapp/`) over the existing public APIs and
changes no engine code. Options: `python -m webapp --port 8000 --no-browser`.

---

## Architecture

```
Phase 1 — Semantic Handshake (csp/)
  IntentModel (private)  →  PublicProfile (ranges + commitment)
         ↓ advertise_msg (protobuf, 77-87 B each)
  NegotiationEngine: ADVERTISE → PROPOSE/COUNTER* → COMMIT
         ↓ hooks seam
  SecurityHooks (protocol.py, default no-op)
         ↓ subclassed by Member B
  SessionSecurityHooks (security.py): nonce + session + auth_token + mTLS + ABAC

Phase 2 — Cognition Fabric (fabric/)
  Incident → Node.solve() → [cache hit? reuse : negotiate]
           → Insight (signed)
           → Guardrail  (structure + provenance + compliance)
           → Verifier   (rescore + M-of-N quorum + reputation)
           → Ledger     (append-only hash-linked block)
           → broadcast  (InMemoryTransport → all online nodes)
           → SemanticCache (G8: approximate reuse by cosine similarity)
```

---

## Phase 1 — Cognition State Protocol (Q1–Q4)

### What it does

| Concern | Mechanism | Code |
|---------|-----------|------|
| **Q1** Payload overhead | Fixed-schema `float32` state vector; **354 B** for a full 7-message handshake vs **3269 B** naive JSON → **89.2% reduction** | `csp/protocol.py`, `csp/csp.proto` |
| **Q2** Conflict resolution | Priority-weighted contraction toward the lagging agent; hard `MAX_ROUNDS=8` cap; deterministic **maximin** tie-break by agent_id | `NegotiationEngine.run()` |
| **Q3** Minimum disclosure | Only coarse bucket-quantised **ranges** + a `SHA-256` **commitment** to the private model cross the wire; ideal point, weights, thresholds stay local | `IntentModel.public_profile()` |
| **Q4** Discovery | `Registry.register()` / `discover(dim_space)` — incompatible peers are never surfaced to the engine (first line of dim_space defence) | `csp/registry.py` |

### Wire numbers (authoritative — run `python -m csp.simulate`)

| Metric | Value |
|--------|-------|
| ADVERTISE frame (A1/throughput) | 77 B |
| ADVERTISE frame (A2/security) | 87 B |
| Full 7-message handshake | **354 B** |
| Naive JSON prompt-history | 3 269 B |
| **Reduction** | **89.2%** |

### Files

| File | Role |
|------|------|
| `csp/csp.proto` | Canonical protobuf wire schema (G13) |
| `csp/csp_pb2.py` | Generated stub (checked in; regenerate with `grpc_tools.protoc`) |
| `csp/protocol.py` | `IntentModel`, `PublicProfile`, `NegotiationEngine`, `SecurityHooks` |
| `csp/registry.py` | Discovery registry + capability exchange (G16) |
| `csp/security.py` | `SessionSecurityHooks`: mTLS, nonce/session anti-replay, ABAC, Ed25519-iface (G5/G18/G19/G4) |
| `csp/simulate.py` | Narrated handshake demo + payload comparison |

---

## Phase 2 — Cognition Fabric (Design Dilemmas)

### Core mechanisms

| Requirement | Mechanism | Code |
|-------------|-----------|------|
| Dynamic incident flow | 4 context types with opposing `IntentModel`s + compliance policy | `fabric/incident.py` |
| **Telemetry-driven incidents (G11)** | `telemetry_stream()` maps live signals (packet_loss, latency_ms, audit_flag) to context keys | `fabric/incident.py` |
| Fabric shared memory | Append-only hash-linked ledger + `REVOKE` blocks + scoped materialized cache | `fabric/ledger.py` + `fabric/store.py` |
| Accelerator + transport | Commit pipeline + `InMemoryTransport` gossip (G1/G2) | `fabric/accelerator.py` + `fabric/transport.py` |
| Guardrail | Structure + provenance (HMAC/Ed25519) + compliance floors + `SignedTrustRoot` (G6) | `fabric/guardrail.py` |
| Verifier | Independent rescore + M-of-N quorum + BFT mode (G7) + drift feedback (G9) | `fabric/verifier.py` |
| **Semantic / approximate reuse (G8)** | `SemanticCache` — cosine similarity over intent vectors; reuse across similar contexts without exact key match | `fabric/semantic_cache.py` |
| Chaos injector (bonus) | partition/heal, hallucination, poisoning, ledger tamper | `fabric/chaos.py` |

### Design Dilemma 1 — Innovation vs Hallucination

The Fabric **never trusts the author's claimed score**. Every validator node independently
re-derives the true utility (`verifier.rescore`) from the public context model. An insight
is accepted only if it is: feasible, genuinely good (score ≥ 0.70), an actual improvement,
honestly advertised (claimed score within ±0.05 of re-derived), AND endorsed by an M-of-N
quorum. A confident wrong claim (e.g. claimed `0.99`, re-derives to `0.85`) is rejected.

### Design Dilemma 2 — Drift & Poisoning Without Reset

Defence in depth: the Guardrail blocks policy-violating updates at the gate (compliance
floors per context); every rejection costs the author reputation; when reputation collapses
the node is blocklisted. Bad insights that slip through are pruned with a `REVOKE` block
— the ledger is append-only so memory is **pruned, never zeroed**. The scoped cache
rebuilds from the surviving log; unrelated insights remain intact.

### Design Dilemma 3 — Consistency at Scale

**Scoped consistency + eventual convergence**: insights are namespaced by `context_key`
so different-scope fixes coexist without split-brain. Within a scope the winner is chosen
deterministically by `(verified_score, earliest_index)` — every converged node agrees.
Across nodes, anti-entropy merge (CRDT G-Set linearization) means a partitioned node
catches up by replaying the canonical event set after rejoining.

---

## Test Suite (G14)

All claims in Q1–Q4 are backed by running, asserting tests.

```bash
python -m pytest tests/ -v
```

| Test file | Covers |
|-----------|--------|
| `tests/test_csp_protocol.py` | Mutual-accept, maximin cap (G20), ABORT, identical-goals round-1, dim_space mismatch, wire byte count (≤400 B, ≥80% reduction), commitment integrity, registry discovery, tie-break ordering (G20) |
| `tests/test_csp_security.py` | Session hooks round-trip, nonce replay (G5), auth token tamper, ABAC redaction (G19), commitment audit-open (G18), mTLS cert verify (G5), Ed25519 sign/verify (G4) |
| `tests/test_fabric_pipeline.py` | Ratchet reuse, poisoning blocked (Guardrail), hallucination rejected (Verifier), reputation decay + blocklist, ledger tamper detection, repair from canonical, revoke prunes exactly one scope, partition/resync, scoped no-split-brain, SignedTrustRoot (G6) |
| `tests/test_fabric_verifier.py` | rescore feasible/infeasible, BFT quorum sizes (G7), CollisionDetector (G7), unanimous quorum for low-rep author |
| `tests/test_semantic_cache.py` | Cosine similarity helpers, exact hit (sim=1.0), empty ledger, high/low similarity, `all_similarities()` sorted output, invalid threshold raises, `Node.solve` re-validate-before-reuse gate (G8) |
| `tests/test_webapp.py` | Live-demo `DemoSession`: JSON-clean snapshot, step grows ledger + reuse, poison blocked, partition/heal, tamper/repair, revoke prunes scope, drift auto-revoke (G9), reset (G15) |

### Claim → Code Mapping (G14 audit)

| Q1-Q4 claim | File | Evidence |
|-------------|------|----------|
| "354 B for a 7-message handshake" | `csp/simulate.py` → `python -m csp.simulate` | `wire_total` in `NegotiationEngine`, `payload_comparison()` |
| "89.2% reduction vs naive JSON" | `csp/simulate.py`, `tests/test_csp_protocol.py::test_wire_byte_count` | `reduction >= 0.80` assertion |
| "SHA-256 commitment; ideal/weights NOT sent" | `csp/protocol.py L79-97` | `IntentModel.commitment()`, `public_profile()` only sends ranges |
| "discovery + capability exchange" | `csp/registry.py`, `csp/simulate.py L75-86` | `Registry.register/discover`, `Capability.from_agent` |
| "dim_space mismatch → ABORT" | `csp/protocol.py L263-274`, `tests/test_csp_protocol.py::test_dim_space_mismatch_abort` | ABORT in transcript |
| "maximin tie-break, agent_id ordered" | `csp/protocol.py L291-319`, `tests/test_csp_protocol.py::test_maximin_tiebreak_ordering` | `low_first = m1.agent_id <= m2.agent_id` |
| "poisoned update blocked by guardrail" | `fabric/guardrail.py`, `tests/test_fabric_pipeline.py::test_poisoning_blocked_by_guardrail` | `stage == "guardrail"` |
| "hallucination rejected by verifier" | `fabric/verifier.py L242-283`, `tests/test_fabric_pipeline.py::test_hallucination_blocked_by_verifier` | `claimed_score - recomputed > CLAIM_TOL` |
| "revoke prunes exactly one scope" | `fabric/ledger.py L120-138`, `tests/test_fabric_pipeline.py::test_revoke_prunes_exactly_one_scope` | `rebuild_cache()` excludes revoked hashes |
| "partitioned node re-syncs" | `fabric/accelerator.py L76-110`, `tests/test_fabric_pipeline.py::test_partition_resync` | `chaos.heal()` → `mesh.resync()` |
| "mTLS + nonce + session anti-replay" | `csp/security.py L422-603`, `tests/test_csp_security.py` | `SessionSecurityHooks.on_send/on_recv` |
| "approximate reuse (G8)" | `fabric/semantic_cache.py`, `tests/test_semantic_cache.py` | `SemanticCache.lookup()` via cosine similarity |
| "telemetry-driven incidents (G11)" | `fabric/incident.py::telemetry_stream`, `fabric/demo.py Section 6` | Priority-ordered signal → context mapping |

---

## Member Split (file ownership)

| Member | Sole writer of | Phase |
|--------|---------------|-------|
| **A** — Protocol Core | `csp/protocol.py`, `csp/csp.proto`, `csp/simulate.py`, `csp/registry.py`, `fabric/ledger.py`, `fabric/accelerator.py`, `fabric/transport.py`, `fabric/store.py` | 1 + 2 |
| **B** — Security & Verification | `csp/security.py`, `fabric/guardrail.py`, `fabric/verifier.py` | 1 + 2 |
| **C** — Tests, Demo, Docs, Semantics | `tests/*`, `fabric/demo.py`, `fabric/incident.py`, `fabric/semantic_cache.py`, `fabric/dashboard.py`, `webapp/*`, `README.md` | 1 + 2 |

---

## AI Usage Disclosure

AI tools were used to help reason about architecture, scaffold pure-Python modules, and
refine this document. All design decisions — the insight model, guardrail/verifier logic,
scoped-consistency choice, chaos scenarios, semantic cache design — were reviewed and
validated by the team by running the prototype and confirming every reported number. No
confidential or proprietary data was shared with any AI tool.
