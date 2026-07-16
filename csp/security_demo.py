"""CSP Security Layer Demo — Member B deliverable.

Demonstrates every G5/G18/G19/G4 security feature and ends with asserts
so the script doubles as a self-test.

Run::

    python -m csp.security_demo       (from the repo root)
    python security_demo.py           (from inside csp/)

All checks must PASS for Member B's Phase-1 deliverable to be considered done.
"""

from __future__ import annotations

import os

try:
    from .protocol import DIM_SPACE_ID, DIMS, IntentModel, NegotiationEngine
    from .registry import Capability, Registry
    from .security import (
        CONFIDENTIALITY_CONFIDENTIAL,
        CONFIDENTIALITY_RESTRICTED,
        Certificate,
        CertStore,
        DimensionPolicy,
        SecurityError,
        SessionSecurityHooks,
        SigningKey,
        VerifyKey,
        generate_keypair,
        open_commitment,
        extract_salt_from_model,
    )
except ImportError:  # running as a plain script inside csp/
    from protocol import DIM_SPACE_ID, DIMS, IntentModel, NegotiationEngine  # type: ignore
    from registry import Capability, Registry  # type: ignore
    from security import (  # type: ignore
        CONFIDENTIALITY_CONFIDENTIAL,
        CONFIDENTIALITY_RESTRICTED,
        Certificate,
        CertStore,
        DimensionPolicy,
        SecurityError,
        SessionSecurityHooks,
        SigningKey,
        VerifyKey,
        generate_keypair,
        open_commitment,
        extract_salt_from_model,
    )

LINE = "=" * 70
PASS = "  [PASS]"
FAIL = "  [FAIL]"


def hr(title: str) -> None:
    print(f"\n{LINE}\n{title}\n{LINE}")


# ---------------------------------------------------------------------------
# Shared agent definitions (same parameters as simulate.py)
# ---------------------------------------------------------------------------

def build_agents():
    a1 = IntentModel(
        agent_id=1,
        ideal=[0.10, 0.20, 0.95, 0.10],
        weights=[0.35, 0.15, 0.35, 0.15],
        hard_min=[0.05, 0.10, 0.40, 0.05],
        hard_max=[0.60, 0.70, 1.00, 0.50],
        priority=2,
        accept=0.80,
    )
    a2 = IntentModel(
        agent_id=2,
        ideal=[0.90, 0.85, 0.30, 0.80],
        weights=[0.40, 0.25, 0.10, 0.25],
        hard_min=[0.40, 0.50, 0.00, 0.35],
        hard_max=[1.00, 1.00, 0.80, 1.00],
        priority=3,
        accept=0.80,
    )
    return a1, a2


# ---------------------------------------------------------------------------
# Section 1 — Basic secured handshake (nonce + session + auth + mTLS)
# ---------------------------------------------------------------------------

def demo_secured_handshake(psk: bytes, cert_store: CertStore,
                            certs: dict) -> int:
    hr("SECTION 1  Secured handshake (G5: nonce / session / auth / mTLS)")
    a1, a2 = build_agents()

    hooks = SessionSecurityHooks(
        agent_id=1,
        peer_agent_id=2,
        peer_role="security",
        psk=psk,
        cert_store=cert_store,
        own_cert=certs[1],
    )
    engine = NegotiationEngine(a1, a2, hooks=hooks)
    result = engine.run()

    assert result is not None, "negotiation should succeed"
    print(f"  shared_intent = {result['shared_intent']}")
    print(f"  rounds={result['rounds']}  reason={result['reason']}")
    print(f"  wire_bytes_with_security = {engine.wire_total} B")
    print(f"  {hooks.summary()}")
    # In single-engine simulation on_send is called for every outbound frame;
    # on_recv would be called by the RECEIVING agent's hook in a real network.
    assert hooks._sent_count > 0, "should have sent frames"
    print(f"\n{PASS} secured handshake completed without errors ({hooks._sent_count} frames stamped)")

    # Verify wire overhead
    no_hook_engine = NegotiationEngine(a1, a2)
    no_hook_engine.run()
    overhead = engine.wire_total - no_hook_engine.wire_total
    print(f"{PASS} security overhead = +{overhead} B "
          f"({engine.wire_total} B secured vs {no_hook_engine.wire_total} B baseline)")
    return engine.wire_total


# ---------------------------------------------------------------------------
# Section 2 — Nonce anti-replay
# ---------------------------------------------------------------------------

def demo_nonce_replay(psk: bytes) -> None:
    hr("SECTION 2  Nonce anti-replay (G5)")

    try:
        import csp_pb2 as pb  # type: ignore
    except ImportError:
        try:
            from . import csp_pb2 as pb
        except ImportError:
            from csp import csp_pb2 as pb  # type: ignore

    hooks = SessionSecurityHooks(
        agent_id=1, peer_agent_id=2, psk=psk, strict=True)

    # Craft a minimal PROPOSE frame and stamp it
    msg = pb.CSPMessage(type=pb.PROPOSE)
    msg.proposal.agent_id = 2
    msg.proposal.point.extend([0.5, 0.5, 0.5, 0.5])
    msg.proposal.utility = 0.8

    # Simulate sender stamping the frame
    sender_hooks = SessionSecurityHooks(
        agent_id=2, peer_agent_id=1, psk=psk,
        session_id=hooks.session_id, strict=True)
    stamped = sender_hooks.on_send(msg)

    # First receipt -> OK
    hooks.on_recv(stamped)
    print(f"{PASS} first receipt accepted (nonce={bytes(stamped.nonce).hex()[:12]}..)")

    # Second receipt of the same stamped message -> replay detected
    try:
        hooks.on_recv(stamped)
        print(f"{FAIL} replay should have been detected!")
        assert False, "replay not detected"
    except SecurityError as e:
        print(f"{PASS} replay blocked: {e}")


# ---------------------------------------------------------------------------
# Section 3 — Session ID mismatch
# ---------------------------------------------------------------------------

def demo_session_mismatch(psk: bytes) -> None:
    hr("SECTION 3  Session ID mismatch -> frame rejected (G5)")

    try:
        import csp_pb2 as pb  # type: ignore
    except ImportError:
        try:
            from . import csp_pb2 as pb
        except ImportError:
            from csp import csp_pb2 as pb  # type: ignore

    hooks_a = SessionSecurityHooks(
        agent_id=1, peer_agent_id=2, psk=psk,
        session_id="session-A", strict=True)
    hooks_b = SessionSecurityHooks(
        agent_id=2, peer_agent_id=1, psk=psk,
        session_id="session-B", strict=True)  # different session!

    msg = pb.CSPMessage(type=pb.PROPOSE)
    msg.proposal.agent_id = 2
    msg.proposal.point.extend([0.5, 0.5, 0.5, 0.5])

    stamped = hooks_b.on_send(msg)

    try:
        hooks_a.on_recv(stamped)
        print(f"{FAIL} session mismatch should have been caught!")
        assert False
    except SecurityError as e:
        print(f"{PASS} wrong session rejected: {e}")


# ---------------------------------------------------------------------------
# Section 4 — ABAC per-dimension confidentiality tags (G19)
# ---------------------------------------------------------------------------

def demo_abac(psk: bytes) -> None:
    hr("SECTION 4  ABAC per-dimension confidentiality tags (G19)")

    try:
        import csp_pb2 as pb  # type: ignore
    except ImportError:
        try:
            from . import csp_pb2 as pb
        except ImportError:
            from csp import csp_pb2 as pb  # type: ignore

    # Mark inspection_depth as RESTRICTED (throughput role can't see it)
    policy = DimensionPolicy({
        "inspection_depth": CONFIDENTIALITY_RESTRICTED,
        "encryption":       CONFIDENTIALITY_RESTRICTED,
        "batching":         "public",
        "sampling":         "public",
    })

    hooks = SessionSecurityHooks(
        agent_id=2,          # security agent sending to throughput
        peer_agent_id=1,
        peer_role="throughput",   # throughput has only PUBLIC clearance
        psk=psk,
        abac=policy,
        session_id="abac-test",
    )

    point = [0.8, 0.9, 0.4, 0.6]
    msg = pb.CSPMessage(type=pb.PROPOSE)
    msg.proposal.agent_id = 2
    msg.proposal.round = 1
    msg.proposal.point.extend(point)
    msg.proposal.utility = 0.88

    stamped = hooks.on_send(msg)
    wire_point = list(stamped.proposal.point)

    print(f"  original point      : {[f'{v:.2f}' for v in point]}")
    print(f"  wire point (redacted): {[f'{v:.2f}' if v >= 0 else 'REDACTED' for v in wire_point]}")
    print(f"  dims=[{', '.join(DIMS)}]")

    # inspection_depth (dim 0) and encryption (dim 1) should be redacted
    assert abs(wire_point[0] - (-1.0)) < 1e-6, f"inspection_depth should be redacted, got {wire_point[0]}"
    assert abs(wire_point[1] - (-1.0)) < 1e-6, f"encryption should be redacted, got {wire_point[1]}"
    assert abs(wire_point[2] - point[2]) < 1e-4, f"batching (public) should be visible, got {wire_point[2]}"
    assert abs(wire_point[3] - point[3]) < 1e-4, f"sampling (public) should be visible, got {wire_point[3]}"
    print(f"{PASS} ABAC correctly redacted {[DIMS[0], DIMS[1]]} from throughput role")
    print(f"{PASS} redacted_frames log: {hooks._redacted_frames}")


# ---------------------------------------------------------------------------
# Section 5 — Commitment audit-open (G18)
# ---------------------------------------------------------------------------

def demo_commitment_audit() -> None:
    hr("SECTION 5  Commitment audit-open / verify (G18)")

    a1, _ = build_agents()
    commitment_hex = a1.commitment()
    salt = extract_salt_from_model(a1)

    # Correct audit: should pass
    ok_correct = open_commitment(
        commitment_hex, salt,
        a1.ideal, a1.weights, a1.hard_min, a1.hard_max)
    assert ok_correct, "correct audit should pass"
    print(f"{PASS} audit-open with correct params: VERIFIED (commitment={commitment_hex[:16]}..)")

    # Tampered params: should fail
    tampered_ideal = [v + 0.01 for v in a1.ideal]
    ok_tampered = open_commitment(
        commitment_hex, salt,
        tampered_ideal, a1.weights, a1.hard_min, a1.hard_max)
    assert not ok_tampered, "tampered params should fail audit"
    print(f"{PASS} audit-open with tampered ideal: REJECTED (commitment mismatch)")

    # Wrong salt: should fail
    ok_wrong_salt = open_commitment(
        commitment_hex, os.urandom(16),
        a1.ideal, a1.weights, a1.hard_min, a1.hard_max)
    assert not ok_wrong_salt, "wrong salt should fail audit"
    print(f"{PASS} audit-open with wrong salt: REJECTED")

    # Via hook convenience method
    a1_b, _ = build_agents()
    hooks = SessionSecurityHooks(agent_id=1, peer_agent_id=2)
    ok_hook = hooks.audit_open(a1_b.commitment(), a1_b)
    assert ok_hook, "hook.audit_open should succeed for the model's own commitment"
    print(f"{PASS} SessionSecurityHooks.audit_open convenience method: VERIFIED")


# ---------------------------------------------------------------------------
# Section 6 — Ed25519-compatible signing interface (G4)
# ---------------------------------------------------------------------------

def demo_ed25519() -> None:
    hr("SECTION 6  Ed25519-compatible signing interface (G4)")

    sk, vk = generate_keypair()
    print(f"  {sk}")
    print(f"  {vk}")

    message = b"negotiated intent: [0.50, 0.60, 0.60, 0.45]"

    # Sign and verify (attached mode)
    signed = sk.sign(message)
    recovered = vk.verify(signed)
    assert recovered == message, "verify should recover original message"
    print(f"{PASS} sign + verify (attached mode): OK  len={len(signed)} B")

    # Sign and verify (detached mode)
    sig = sk.sign_detached(message)
    ok = vk.verify_detached(message, sig)
    assert ok, "detached verify should pass"
    print(f"{PASS} sign + verify_detached: OK  sig_len={len(sig)} B")

    # Tampered message should fail
    try:
        tampered = bytearray(signed)
        tampered[0] ^= 0xFF
        vk.verify(bytes(tampered))
        assert False, "should have raised SecurityError"
    except SecurityError as e:
        print(f"{PASS} tampered message rejected: {e}")

    # Seed round-trip
    seed = sk.encode()
    sk2 = SigningKey.from_seed(seed)
    assert sk2.sign_detached(message) == sig, "reconstructed key should produce same sig"
    print(f"{PASS} seed round-trip: reconstructed key matches original")


# ---------------------------------------------------------------------------
# Section 7 — mTLS certificate exchange (G5)
# ---------------------------------------------------------------------------

def demo_mtls(cert_store: CertStore, certs: dict) -> None:
    hr("SECTION 7  mTLS certificate exchange (G5)")

    for aid, cert in certs.items():
        ok = cert_store.verify(aid, cert.to_bytes())
        assert ok, f"cert for A{aid} should verify"
        print(f"{PASS} A{aid} certificate verified  {cert.short()}")

    # Unknown agent — cert for agent 99 is not in the store
    real_cert = certs[1]
    bad_cert = Certificate(
        agent_id=99,
        role=real_cert.role,
        public_key=real_cert.public_key,
        fingerprint=real_cert.fingerprint,
    )
    ok_bad = cert_store.verify(99, bad_cert.to_bytes())
    assert not ok_bad, "unregistered agent should fail"
    print(f"{PASS} unregistered agent certificate rejected")

    # Tampered fingerprint — create a cert with wrong fingerprint
    real_cert = certs[2]
    tampered_cert = Certificate(
        agent_id=real_cert.agent_id,
        role=real_cert.role,
        public_key=real_cert.public_key,
        fingerprint="deadbeef" * 8,  # wrong fingerprint
    )
    ok_tampered = cert_store.verify(2, tampered_cert.to_bytes())
    assert not ok_tampered, "tampered fingerprint should fail"
    print(f"{PASS} tampered fingerprint rejected")


# ---------------------------------------------------------------------------
# Section 8 — Secured handshake does not regress csp.simulate
# ---------------------------------------------------------------------------

def demo_no_regression() -> None:
    hr("SECTION 8  No regression: python -m csp.simulate still clean")

    a1, a2 = build_agents()
    engine = NegotiationEngine(a1, a2)   # no hooks -> baseline
    result = engine.run()

    assert result is not None
    assert result["reason"] in ("mutual-accept", "maximin-tiebreak")
    print(f"{PASS} baseline (no hooks): {result['reason']} in "
          f"{result['rounds']} rounds, {engine.wire_total} B")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> None:
    print(LINE)
    print("CSP SECURITY LAYER DEMO  |  Member B — G5 / G18 / G19 / G4")
    print(f"dim space = {DIM_SPACE_ID}  |  dims = {DIMS}")
    print(LINE)

    # Shared setup
    PSK = b"failover-force-shared-secret-2026"
    cert_store, certs = CertStore.bootstrap({1: "throughput", 2: "security"})

    demo_secured_handshake(PSK, cert_store, certs)
    demo_nonce_replay(PSK)
    demo_session_mismatch(PSK)
    demo_abac(PSK)
    demo_commitment_audit()
    demo_ed25519()
    demo_mtls(cert_store, certs)
    demo_no_regression()

    print(f"\n{LINE}")
    print("ALL SECURITY CHECKS PASSED — Member B Phase-1 deliverable verified")
    print(LINE)


if __name__ == "__main__":
    main()
