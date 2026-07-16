"""Phase 1 CSP security tests — Member C (G5 / G18 / G19 / G4).

Tests for csp/security.py (Member B's code). Member C tests it; never edits it.

Covers:
  * SessionSecurityHooks on_send/on_recv round-trip
  * Nonce anti-replay detection
  * Auth token tampering
  * ABAC dimension redaction (G19)
  * Commitment audit-open / verify (G18)
  * mTLS certificate verification (G5)
  * Ed25519-compatible sign / verify (G4)

Run from the repo root:
    pytest tests/test_csp_security.py -v
"""

from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from csp import csp_pb2
from csp.protocol import DIMS, DIM_SPACE_ID, IntentModel, NegotiationEngine
from csp.security import (
    CONFIDENTIALITY_PUBLIC,
    CONFIDENTIALITY_RESTRICTED,
    CertStore,
    Certificate,
    DimensionPolicy,
    SecurityError,
    SessionSecurityHooks,
    SigningKey,
    VerifyKey,
    extract_salt_from_model,
    open_commitment,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def psk() -> bytes:
    return b"test-psk-for-member-c-tests"


@pytest.fixture()
def cert_store_and_certs():
    cs, certs = CertStore.bootstrap({1: "throughput", 2: "security"})
    return cs, certs


@pytest.fixture()
def hooks_pair(psk, cert_store_and_certs):
    """Returns (hooks_for_agent1, hooks_for_agent2) sharing the same session."""
    cs, certs = cert_store_and_certs
    sid = "test-session-id-shared"
    h1 = SessionSecurityHooks(
        agent_id=1, peer_agent_id=2, peer_role="security",
        psk=psk, cert_store=cs, own_cert=certs[1],
        session_id=sid, strict=True,
    )
    h2 = SessionSecurityHooks(
        agent_id=2, peer_agent_id=1, peer_role="throughput",
        psk=psk, cert_store=cs, own_cert=certs[2],
        session_id=sid, strict=True,
    )
    return h1, h2


def _make_advertise_proto(agent_id: int, dim_space: str = DIM_SPACE_ID):
    """Build a minimal valid ADVERTISE protobuf message."""
    from csp.protocol import IntentModel, advertise_msg
    m = IntentModel(agent_id,
                    ideal=[0.5]*4, weights=[0.25]*4,
                    hard_min=[0.0]*4, hard_max=[1.0]*4,
                    priority=2)
    return advertise_msg(m.public_profile())


# ---------------------------------------------------------------------------
# Test 1 — session hooks round-trip (on_send → on_recv)
# ---------------------------------------------------------------------------

def test_session_hooks_round_trip(hooks_pair):
    """on_send stamps security fields; on_recv verifies them without error."""
    h1, h2 = hooks_pair
    msg = _make_advertise_proto(1)
    stamped = h1.on_send(msg)
    # h2 receives what h1 sent
    h2.on_recv(stamped)  # should not raise


# ---------------------------------------------------------------------------
# Test 2 — nonce anti-replay
# ---------------------------------------------------------------------------

def test_nonce_replay_detected(hooks_pair):
    """Re-using a nonce that h2 already saw raises SecurityError."""
    h1, h2 = hooks_pair
    msg = _make_advertise_proto(1)
    stamped = h1.on_send(msg)
    h2.on_recv(stamped)  # first time: OK

    # Second on_recv of the same stamped message → replay
    with pytest.raises(SecurityError, match="nonce replay"):
        h2.on_recv(stamped)


# ---------------------------------------------------------------------------
# Test 3 — auth token tamper
# ---------------------------------------------------------------------------

def test_auth_token_tamper(hooks_pair):
    """Corrupting the auth_token bytes makes on_recv raise SecurityError."""
    h1, h2 = hooks_pair
    msg = _make_advertise_proto(1)
    stamped = h1.on_send(msg)
    # Corrupt the token: flip the last byte
    bad_token = bytes(stamped.auth_token)[:-1] + bytes([stamped.auth_token[-1] ^ 0xFF])
    stamped.auth_token = bad_token

    with pytest.raises(SecurityError, match="auth_token"):
        h2.on_recv(stamped)


# ---------------------------------------------------------------------------
# Test 4 — ABAC dimension redaction (G19)
# ---------------------------------------------------------------------------

def test_abac_redaction():
    """Dimensions tagged RESTRICTED must be redacted (sentinel -1.0) for a
    peer whose role is 'throughput' (which has only PUBLIC clearance)."""
    policy = DimensionPolicy({
        "inspection_depth": CONFIDENTIALITY_RESTRICTED,
        "encryption":       CONFIDENTIALITY_PUBLIC,
        "batching":         CONFIDENTIALITY_PUBLIC,
        "sampling":         CONFIDENTIALITY_PUBLIC,
    })
    point = [0.60, 0.50, 0.80, 0.30]
    redacted_pt, redacted_names = policy.redact(point, peer_role="throughput")

    dim_idx = list(DIMS).index("inspection_depth")
    assert redacted_pt[dim_idx] == -1.0, (
        "inspection_depth should be redacted for throughput peer")
    assert "inspection_depth" in redacted_names

    # Non-restricted dims should pass through unchanged
    for name, orig, red in zip(DIMS, point, redacted_pt):
        if name != "inspection_depth":
            assert red == orig, f"{name} should NOT be redacted"


# ---------------------------------------------------------------------------
# Test 5 — commitment audit-open / verify (G18)
# ---------------------------------------------------------------------------

def test_commitment_audit_open():
    """open_commitment() returns True for the correct private model params
    and False when any param is tampered."""
    from csp.protocol import IntentModel
    model = IntentModel(
        agent_id=1,
        ideal=[0.10, 0.20, 0.95, 0.10],
        weights=[0.35, 0.15, 0.35, 0.15],
        hard_min=[0.05, 0.10, 0.40, 0.05],
        hard_max=[0.60, 0.70, 1.00, 0.50],
        priority=2,
    )
    commitment = model.commitment()
    salt = extract_salt_from_model(model)

    # Correct params → True
    assert open_commitment(
        commitment, salt,
        model.ideal, model.weights, model.hard_min, model.hard_max
    ) is True

    # Tampered ideal → False
    tampered_ideal = list(model.ideal)
    tampered_ideal[0] += 0.01
    assert open_commitment(
        commitment, salt,
        tampered_ideal, model.weights, model.hard_min, model.hard_max
    ) is False

    # Wrong salt → False
    wrong_salt = os.urandom(16)
    assert open_commitment(
        commitment, wrong_salt,
        model.ideal, model.weights, model.hard_min, model.hard_max
    ) is False


# ---------------------------------------------------------------------------
# Test 6 — mTLS certificate verification (G5)
# ---------------------------------------------------------------------------

def test_mtls_cert_verification():
    """CertStore.verify() passes for the registered cert and fails for a
    cert from a different agent."""
    cs, certs = CertStore.bootstrap({1: "throughput", 2: "security"})

    # Correct: A1's cert bytes verify as A1
    assert cs.verify(1, certs[1].to_bytes()) is True

    # Wrong: A2's cert bytes presented as A1
    assert cs.verify(1, certs[2].to_bytes()) is False

    # Unknown agent: A99
    assert cs.verify(99, certs[1].to_bytes()) is False

    # Corrupt bytes
    assert cs.verify(1, b"not-a-cert") is False


# ---------------------------------------------------------------------------
# Test 7 — Ed25519-compatible sign / verify (G4)
# ---------------------------------------------------------------------------

def test_ed25519_sign_verify():
    """SigningKey → sign_detached → VerifyKey.verify_detached round-trips
    correctly; flipping one message byte makes verification fail."""
    sk = SigningKey.generate()
    vk = sk.verify_key

    message = b"the shared intent is [0.60, 0.70, 0.50, 0.65]"
    sig = sk.sign_detached(message)

    # Correct: verify_detached returns True
    assert vk.verify_detached(message, sig) is True

    # Tampered message: flip the last byte
    tampered = message[:-1] + bytes([message[-1] ^ 0xFF])
    assert vk.verify_detached(tampered, sig) is False

    # Tampered signature
    bad_sig = sig[:-1] + bytes([sig[-1] ^ 0xFF])
    assert vk.verify_detached(message, bad_sig) is False

    # Combined sign / verify (prefixed form)
    signed = sk.sign(message)
    recovered = vk.verify(signed)
    assert recovered == message

    # Wrong-length sig → False
    assert vk.verify_detached(message, b"\x00" * 16) is False
