# CSP Frozen Interfaces (Member A -> B, C)

These contracts are frozen at the end of Sprint 1. Members B (security) and C
(tests/docs) build against them and must not edit `csp/protocol.py` or
`csp/csp.proto` directly. Changes go through a reviewed PR to Member A.

Owner: Member A (Protocol Core, Wire & Distributed Systems).

---

## 1. Message envelope (wire format)

The envelope is the `CSPMessage` protobuf in [csp/csp.proto](csp/csp.proto),
serialized with real Protocol Buffers (G13). One `CSPMessage` is one frame.

| Field | # | Owner | Purpose |
|-------|---|-------|---------|
| `type` | 1 | A | `ADVERTISE / PROPOSE / COUNTER / COMMIT / ABORT` |
| `advertise` | 2 | A | `Advertise{agent_id, dim_space, ranges[], commitment, priority, attestation}` |
| `proposal` | 3 | A | `Proposal{agent_id, point[], utility, round}` |
| `commit` | 4 | A | `Commit{point[], u_agent1, u_agent2, transcript_hash, salt_open_*}` |
| `nonce` | 5 | B | anti-replay; unique per message (empty until B fills it) |
| `session_id` | 6 | B | binds a frame to a negotiation session |
| `auth_token` | 7 | B | signed capability token / challenge-response |

Rules:
- The core (A) leaves fields 5-7 empty, producing a valid unsecured handshake.
- Fields 5-7 are opaque to the core; only B reads/writes them.
- Regenerate the stub after any `.proto` change (see section 5).

## 2. Security hooks (how B plugs in without editing the engine)

`SecurityHooks` in [csp/protocol.py](csp/protocol.py) is the seam:

```python
class SecurityHooks:
    def on_send(self, msg):  # csp_pb2.CSPMessage -> csp_pb2.CSPMessage
        return msg
    def on_recv(self, msg):
        return msg
```

- `NegotiationEngine(m1, m2, hooks=<yours>)` routes every outbound frame through
  `on_send()` before serialization; a receiver routes inbound frames through
  `on_recv()`.
- B subclasses this in `csp/security.py` to set/verify `nonce`, `session_id`,
  and `auth_token` (mTLS/nonce/session/capability-token, G5). No engine edits.
- Wire accounting already includes whatever the hook adds (verified: no-hook
  handshake = 354 B, with a demo nonce+session hook = 515 B).

## 3. Discovery / registry API

[csp/registry.py](csp/registry.py). Transport-agnostic (in-process now; a
network backend later is A's Phase-2 G1) so callers do not change.

```python
Capability(agent_id, dim_space, protocol_version="csp/1.0", role="", endpoint=None)
Capability.from_agent(model, role="", endpoint=None)   # duck-types .agent_id/.dim_space

Registry.register(capability) -> Capability
Registry.discover(dim_space, exclude=None, protocol_version="csp/1.0") -> list[Capability]
Registry.get(agent_id) / deregister(agent_id) / all()
```

- `discover()` returns only peers whose `dim_space` matches, is in
  `KNOWN_DIM_SPACES`, and whose `protocol_version` matches. Incompatible peers
  are never returned (first line of the dim_space defence, G16).

## 4. dim_space contract (G17)

- `DIM_SPACE_ID = "NET_V1"`, `KNOWN_DIM_SPACES = {"NET_V1"}`, mapped to the
  `DimSpace` protobuf enum in `csp/protocol.py`.
- `NegotiationEngine.run()` emits both `ADVERTISE` frames, then ABORTs
  deterministically if either `dim_space` is unknown or the two differ (defence
  in depth behind discovery). Verified: mismatch/unknown -> `None` + `ABORT`.

## 5. Coordination notes for Member C

### 5a. Wire numbers changed (update Q1/Q4 answer text, G14)
Real protobuf replaces the old struct mirror, so the byte counts in the
submission must be refreshed:

| Metric | Old (struct mirror) | New (real protobuf) |
|--------|--------------------|---------------------|
| ADVERTISE frame | 68 B | ~77-87 B (proto3 omits zero-valued fields, so it varies) |
| PROPOSE/COUNTER | 25 B | ~19-24 B |
| Full 7-message handshake | 292 B | 354 B |
| Reduction vs naive JSON (3269 B) | ~91% | ~89% |

Run `python -m csp.simulate` for the current authoritative totals.

### 5b. Dependencies / packaging (G14)
- Runtime: `protobuf==5.29.5` (added to `requirements.txt`).
- Codegen only: `grpcio-tools==1.71.0`; regenerate with:
  `python -m grpc_tools.protoc -I. --python_out=. csp/csp.proto`
- Do NOT upgrade to protobuf 7.x: it breaks other packages in this environment
  and the generated `csp_pb2.py` must match the installed runtime.
- `csp/csp_pb2.py` is generated and checked in; regenerate it (not hand-edit)
  whenever `csp.proto` changes.
