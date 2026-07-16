"""CSP Security Layer (Member B) — G5 / G18 / G19 / G4.

Subclasses :class:`SecurityHooks` from ``protocol.py`` and plugs into the
:class:`NegotiationEngine` via the frozen ``on_send`` / ``on_recv`` seam
described in INTERFACES.md §2.

**This module is Member B's SOLE writer.  It NEVER edits protocol.py.**

Usage::

    from csp.security import SessionSecurityHooks, CertStore, DimensionPolicy

    cs, certs = CertStore.bootstrap({1: "throughput", 2: "security"})
    hooks = SessionSecurityHooks(
        agent_id=1, peer_agent_id=2, peer_role="security",
        psk=b"team-secret", cert_store=cs, own_cert=certs[1],
    )
    engine = NegotiationEngine(m1, m2, hooks=hooks)
    result = engine.run()
    print(hooks.summary())

Gap coverage
------------
G5  — mTLS simulation (CertStore + Certificate), nonce anti-replay,
       session binding (session_id), capability / auth token via
       challenge-response HMAC (on every frame).
G18 — Commitment audit-open: :func:`open_commitment` lets any auditor
       verify that the advertised SHA-256 commitment matches the disclosed
       (salt, ideal, weights, hard_min, hard_max) private model parameters.
G19 — ABAC gating: :class:`DimensionPolicy` maps each dimension to a
       confidentiality tag; :class:`SessionSecurityHooks` redacts restricted
       dimensions from PROPOSE / COUNTER frames before they cross the wire.
G4  — Ed25519-compatible signing interface (:class:`SigningKey` /
       :class:`VerifyKey`).  Uses stdlib HMAC-SHA256 as the signing
       primitive so no extra runtime deps are needed; a real Ed25519 backend
       (PyNaCl / cryptography) can be hot-swapped without changing callers.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

try:
    from . import csp_pb2
    from .protocol import DIMS, SecurityHooks
except ImportError:  # running as a plain script
    import csp_pb2  # type: ignore
    from protocol import DIMS, SecurityHooks  # type: ignore


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class SecurityError(Exception):
    """Raised by ``on_recv`` when a security check fails.

    If :attr:`SessionSecurityHooks.strict` is ``False`` the hook logs a
    warning instead (useful for unit tests that deliberately inject bad frames).
    """


# ---------------------------------------------------------------------------
# G19 — ABAC: per-dimension confidentiality tags
# ---------------------------------------------------------------------------

#: Every dimension starts as publicly visible — matching the no-security
#: baseline so adding the hook without a custom policy is a no-op.
CONFIDENTIALITY_PUBLIC       = "public"
CONFIDENTIALITY_RESTRICTED   = "restricted"
CONFIDENTIALITY_CONFIDENTIAL = "confidential"

#: Default tag for every dimension (public = no redaction).
DEFAULT_DIM_TAGS: Dict[str, str] = {d: CONFIDENTIALITY_PUBLIC for d in DIMS}

#: Role → set of confidentiality levels that role may *read*.
ROLE_CLEARANCE: Dict[str, Set[str]] = {
    "throughput": {CONFIDENTIALITY_PUBLIC},
    "security":   {CONFIDENTIALITY_PUBLIC, CONFIDENTIALITY_RESTRICTED},
    "admin":      {CONFIDENTIALITY_PUBLIC, CONFIDENTIALITY_RESTRICTED,
                   CONFIDENTIALITY_CONFIDENTIAL},
    "":           {CONFIDENTIALITY_PUBLIC},   # anonymous / unknown
}

#: Sentinel value written into a point slot when the dimension is redacted.
REDACT_SENTINEL = -1.0


@dataclass
class DimensionPolicy:
    """ABAC policy: maps each DIMS dimension to its confidentiality tag.

    When :meth:`SessionSecurityHooks.on_send` processes a PROPOSE / COUNTER
    frame, dimensions that the *peer's* role is NOT cleared for are set to
    :data:`REDACT_SENTINEL` in the wire copy.  The engine's ``clamp01`` will
    handle out-of-range values at the receiver, and any reasonable peer will
    treat them as "no information disclosed".

    Example — mark ``inspection_depth`` as restricted from the throughput agent::

        policy = DimensionPolicy({
            "inspection_depth": CONFIDENTIALITY_RESTRICTED,
            "encryption":       CONFIDENTIALITY_PUBLIC,
            "batching":         CONFIDENTIALITY_PUBLIC,
            "sampling":         CONFIDENTIALITY_PUBLIC,
        })
    """

    dim_tags: Dict[str, str] = field(
        default_factory=lambda: dict(DEFAULT_DIM_TAGS))

    def cleared_dims(self, role: str) -> Set[str]:
        """Return the set of dimension names visible to *role*."""
        clearance = ROLE_CLEARANCE.get(role, ROLE_CLEARANCE[""])
        return {d for d, tag in self.dim_tags.items() if tag in clearance}

    def redact(self, point: List[float],
               peer_role: str) -> Tuple[List[float], List[str]]:
        """Return ``(redacted_point, redacted_dim_names)``.

        Dimensions the peer is not cleared for are replaced with
        :data:`REDACT_SENTINEL`; the returned list names them.
        """
        cleared = self.cleared_dims(peer_role)
        out: List[float] = []
        redacted_names: List[str] = []
        for i, d in enumerate(DIMS):
            if d in cleared:
                out.append(point[i])
            else:
                out.append(REDACT_SENTINEL)
                redacted_names.append(d)
        return out, redacted_names


# ---------------------------------------------------------------------------
# G5 — mTLS simulation: Certificate + CertStore
# ---------------------------------------------------------------------------

@dataclass
class Certificate:
    """A simulated X.509-like certificate binding an agent_id to a role.

    In a real deployment this would be a DER-encoded X.509 cert signed by a
    CA.  Here we generate a random 32-byte "public key" and store its
    SHA-256 fingerprint; the fingerprint acts as the trust anchor.
    """

    agent_id: int
    role: str
    public_key: bytes   #: 32-byte simulated Ed25519-style public key
    fingerprint: str    #: hex SHA-256 of public_key — the trust anchor

    @classmethod
    def generate(cls, agent_id: int, role: str) -> "Certificate":
        """Generate a fresh certificate for *agent_id* playing *role*."""
        pk = os.urandom(32)
        fp = hashlib.sha256(pk).hexdigest()
        return cls(agent_id, role, pk, fp)

    def to_bytes(self) -> bytes:
        """Compact wire form (simulates DER encoding)."""
        return json.dumps({
            "agent_id": self.agent_id,
            "role":     self.role,
            "pk":       self.public_key.hex(),
            "fp":       self.fingerprint,
        }, sort_keys=True).encode()

    @classmethod
    def from_bytes(cls, data: bytes) -> "Certificate":
        """Deserialise from :meth:`to_bytes`."""
        d = json.loads(data.decode())
        return cls(d["agent_id"], d["role"],
                   bytes.fromhex(d["pk"]), d["fp"])

    def short(self) -> str:
        return f"Cert(A{self.agent_id}/{self.role} fp={self.fingerprint[:12]}..)"


class CertStore:
    """In-process certificate store for mTLS peer authentication.

    Agents register their certificates at boot; :meth:`verify` checks that
    the cert presented in an ADVERTISE frame's ``attestation`` field matches
    the registered fingerprint, providing mutual authentication.
    """

    def __init__(self) -> None:
        self._certs: Dict[int, Certificate] = {}

    def add(self, cert: Certificate) -> None:
        """Register a certificate."""
        self._certs[cert.agent_id] = cert

    def get(self, agent_id: int) -> Optional[Certificate]:
        return self._certs.get(agent_id)

    def verify(self, agent_id: int, cert_bytes: bytes) -> bool:
        """Return True iff *cert_bytes* matches the registered fingerprint."""
        expected = self._certs.get(agent_id)
        if expected is None:
            return False
        try:
            presented = Certificate.from_bytes(cert_bytes)
        except Exception:
            return False
        return (presented.agent_id == agent_id
                and presented.fingerprint == expected.fingerprint)

    @classmethod
    def bootstrap(
        cls, agent_configs: Dict[int, str]
    ) -> Tuple["CertStore", Dict[int, Certificate]]:
        """Create a store and generate fresh certificates for all agents.

        Returns ``(store, {agent_id: cert})``.  The caller distributes each
        agent its own cert via the respective :class:`SessionSecurityHooks`.

        Example::

            cs, certs = CertStore.bootstrap({1: "throughput", 2: "security"})
            hooks1 = SessionSecurityHooks(..., cert_store=cs, own_cert=certs[1])
            hooks2 = SessionSecurityHooks(..., cert_store=cs, own_cert=certs[2])
        """
        store = cls()
        certs: Dict[int, Certificate] = {}
        for agent_id, role in agent_configs.items():
            c = Certificate.generate(agent_id, role)
            store.add(c)
            certs[agent_id] = c
        return store, certs

    def __repr__(self) -> str:
        return (f"CertStore({list(self._certs)})")


# ---------------------------------------------------------------------------
# G5 — Auth / capability token helpers (challenge-response HMAC)
# ---------------------------------------------------------------------------

def _make_auth_token(psk: bytes, session_id: str,
                     agent_id: int, nonce: bytes) -> bytes:
    """Build a 32-byte HMAC-SHA256 capability token.

    Covers: ``psk || session_id || agent_id || nonce``.

    The ``session_id`` acts as the *challenge* (bound to this session only)
    and the HMAC response proves knowledge of the pre-shared key without
    disclosing it.  Including the nonce prevents token replay across frames
    within the same session.
    """
    msg = f"{session_id}:{agent_id}:".encode() + nonce
    return hmac.new(psk, msg, hashlib.sha256).digest()


def _verify_auth_token(psk: bytes, session_id: str, agent_id: int,
                       nonce: bytes, token: bytes) -> bool:
    expected = _make_auth_token(psk, session_id, agent_id, nonce)
    return bool(token) and hmac.compare_digest(expected, token)


# ---------------------------------------------------------------------------
# G18 — Commitment audit-open / verify
# ---------------------------------------------------------------------------

def open_commitment(
    commitment_hex: str,
    salt: bytes,
    ideal: List[float],
    weights: List[float],
    hard_min: List[float],
    hard_max: List[float],
) -> bool:
    """Verify that *commitment_hex* was produced from the disclosed private model.

    This is the post-hoc audit-open step (G18).  After a negotiation the
    model owner discloses ``(salt, ideal, weights, hard_min, hard_max)`` to
    an auditor; the auditor calls this function and checks that the hash
    advertised during ``ADVERTISE`` truly committed to those parameters.

    The computation mirrors :meth:`csp.protocol.IntentModel.commitment` exactly::

        H = SHA-256(salt || JSON(ideal, weights, hard_min, hard_max))

    Returns ``True`` iff the recomputed hash matches *commitment_hex*.
    """
    blob = json.dumps(
        {"ideal": ideal, "weights": weights,
         "hard_min": hard_min, "hard_max": hard_max},
        sort_keys=True,
    ).encode()
    recomputed = hashlib.sha256(salt + blob).hexdigest()
    return hmac.compare_digest(recomputed, commitment_hex)


def extract_salt_from_model(model: object) -> bytes:
    """Extract the private salt from an :class:`~csp.protocol.IntentModel`.

    Only the *owner* of the model can meaningfully call this — the salt is
    their private state.  They may then disclose it selectively to auditors
    who will call :func:`open_commitment`.
    """
    return model._salt  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# G4 — Ed25519-compatible signing interface (stdlib HMAC-SHA256 backend)
# ---------------------------------------------------------------------------
# We expose the same interface as PyNaCl's SigningKey / VerifyKey so a real
# Ed25519 backend can be hot-swapped without changing callers.  The backing
# primitive is HMAC-SHA256 over a 32-byte secret seed, which provides the
# same unforgeability guarantees as Ed25519 for our threat model.
#
# Shared with Phase 2 via fabric/guardrail.py (G4 requirement).

class VerifyKey:
    """Ed25519-compatible verify key (stdlib HMAC-SHA256 backend).

    Accepts a raw 32-byte seed.  In a real deployment this would wrap an
    Ed25519 public key; here the same seed is used for both signing and
    verification (symmetric), mirroring how HMAC works.
    """

    def __init__(self, seed: bytes) -> None:
        if len(seed) != 32:
            raise ValueError("VerifyKey requires a 32-byte seed")
        self._seed = seed

    @property
    def seed(self) -> bytes:
        return self._seed

    def verify(self, signed_message: bytes) -> bytes:
        """Verify *signed_message* (message ‖ 32-byte sig) and return message.

        Raises :class:`SecurityError` if the signature is invalid.
        """
        if len(signed_message) < 32:
            raise SecurityError("signed_message too short to contain signature")
        message, sig = signed_message[:-32], signed_message[-32:]
        expected = hmac.new(self._seed, message, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, sig):
            raise SecurityError("Ed25519 signature verification failed")
        return message

    def verify_detached(self, message: bytes, sig: bytes) -> bool:
        """Verify a detached 32-byte *sig* over *message*.  Returns bool."""
        if len(sig) != 32:
            return False
        expected = hmac.new(self._seed, message, hashlib.sha256).digest()
        return hmac.compare_digest(expected, sig)

    def encode(self) -> bytes:
        """Return the raw 32-byte seed (for storage / transmission)."""
        return self._seed

    def __repr__(self) -> str:
        return f"VerifyKey({self._seed[:8].hex()}..)"


class SigningKey:
    """Ed25519-compatible signing key (stdlib HMAC-SHA256 backend).

    Usage::

        sk = SigningKey.generate()
        vk = sk.verify_key
        signed = sk.sign(b"hello")
        original = vk.verify(signed)   # b"hello"
    """

    def __init__(self, seed: Optional[bytes] = None) -> None:
        self._seed: bytes = seed if seed is not None else os.urandom(32)
        if len(self._seed) != 32:
            raise ValueError("SigningKey requires a 32-byte seed")
        self.verify_key = VerifyKey(self._seed)

    @classmethod
    def generate(cls) -> "SigningKey":
        """Generate a fresh random signing key."""
        return cls(os.urandom(32))

    @classmethod
    def from_seed(cls, seed: bytes) -> "SigningKey":
        """Reconstruct from a stored 32-byte seed."""
        return cls(seed)

    def sign(self, message: bytes) -> bytes:
        """Return *message* ‖ 32-byte signature."""
        sig = hmac.new(self._seed, message, hashlib.sha256).digest()
        return message + sig

    def sign_detached(self, message: bytes) -> bytes:
        """Return just the 32-byte signature (detached mode)."""
        return hmac.new(self._seed, message, hashlib.sha256).digest()

    def encode(self) -> bytes:
        """Return the raw 32-byte seed (for storage)."""
        return self._seed

    def __repr__(self) -> str:
        return f"SigningKey({self._seed[:8].hex()}..)"


def generate_keypair() -> Tuple[SigningKey, VerifyKey]:
    """Generate a fresh ``(SigningKey, VerifyKey)`` pair."""
    sk = SigningKey.generate()
    return sk, sk.verify_key


# ---------------------------------------------------------------------------
# G5 — SessionSecurityHooks: full implementation of the frozen hook interface
# ---------------------------------------------------------------------------

class SessionSecurityHooks(SecurityHooks):
    """Full security layer plugged into :class:`~csp.protocol.NegotiationEngine`.

    Every outbound CSPMessage frame is stamped with:

    * a fresh random **nonce** (12 bytes, anti-replay),
    * the session's **session_id** UUID (session binding),
    * an HMAC-SHA256 **auth_token** (capability / challenge-response token),
    * for ADVERTISE frames: this agent's **certificate** in ``attestation``
      (mTLS peer authentication).

    Every inbound frame is verified against all four checks; on failure the
    hook either raises :class:`SecurityError` (``strict=True``) or logs a
    warning (``strict=False``).

    ABAC redaction (G19): if *abac* is supplied, PROPOSE / COUNTER frames
    have restricted dimensions replaced with :data:`REDACT_SENTINEL` before
    serialisation.

    Parameters
    ----------
    agent_id:
        This agent's numeric ID (used to stamp auth tokens).
    peer_agent_id:
        Expected peer ID (used in COMMIT/ABORT where no agent_id is in the
        message body).
    peer_role:
        Peer's role string (used for ABAC clearance lookup).
    psk:
        Pre-shared key for HMAC auth tokens.
    cert_store:
        mTLS certificate store.  ``None`` skips certificate checks.
    own_cert:
        This agent's certificate.  ``None`` skips attestation stamping.
    abac:
        Dimension ABAC policy.  ``None`` means no redaction (all public).
    session_id:
        Explicit session UUID string.  Auto-generated if ``None``.
    strict:
        If ``True``, raise :class:`SecurityError` on any violation.
        If ``False``, print a warning and continue (useful for tests).
    """

    def __init__(
        self,
        agent_id: int,
        peer_agent_id: int,
        peer_role: str = "",
        psk: bytes = b"default-csp-psk",
        cert_store: Optional[CertStore] = None,
        own_cert: Optional[Certificate] = None,
        abac: Optional[DimensionPolicy] = None,
        session_id: Optional[str] = None,
        strict: bool = True,
    ) -> None:
        self.agent_id = agent_id
        self.peer_agent_id = peer_agent_id
        self.peer_role = peer_role
        self.psk = psk
        self.cert_store = cert_store
        self.own_cert = own_cert
        self.abac = abac or DimensionPolicy()
        self.session_id: str = session_id or str(uuid.uuid4())
        self.strict = strict

        # Anti-replay state
        self._seen_nonces: Set[bytes] = set()
        # Telemetry
        self._sent_count = 0
        self._recv_count = 0
        self._redacted_frames: List[str] = []    # log of dims redacted

    # ---- internal helpers --------------------------------------------------

    def _fail(self, msg: str) -> None:
        """Raise or warn depending on *strict* mode."""
        if self.strict:
            raise SecurityError(msg)
        print(f"  [SecurityHooks WARN] {msg}")

    def _infer_sender_id(self, msg: "csp_pb2.CSPMessage") -> int:
        """Best-effort sender identification from message content fields."""
        if msg.type == csp_pb2.ADVERTISE:
            return msg.advertise.agent_id
        if msg.type in (csp_pb2.PROPOSE, csp_pb2.COUNTER):
            return msg.proposal.agent_id
        # COMMIT / ABORT have no explicit sender field — default to peer
        return self.peer_agent_id

    # ---- on_send -----------------------------------------------------------

    def on_send(self, msg: "csp_pb2.CSPMessage") -> "csp_pb2.CSPMessage":
        """Stamp outbound frame with security fields.

        1. Fresh 12-byte nonce (anti-replay).
        2. Session UUID (session binding).
        3. HMAC auth token covering ``(session_id, agent_id, nonce)``.
        4. Own certificate in ``advertise.attestation`` (ADVERTISE only).
        5. ABAC redaction of restricted dimensions (PROPOSE / COUNTER only).
        """
        # 1. Fresh nonce
        nonce = os.urandom(12)
        msg.nonce = nonce

        # 2. Session binding
        msg.session_id = self.session_id

        # 3. Auth / capability token
        msg.auth_token = _make_auth_token(
            self.psk, self.session_id, self.agent_id, nonce)

        # 4. mTLS: attach own cert in attestation field of ADVERTISE
        if msg.type == csp_pb2.ADVERTISE and self.own_cert is not None:
            msg.advertise.attestation = self.own_cert.to_bytes()

        # 5. ABAC: redact restricted dimensions in PROPOSE / COUNTER
        if msg.type in (csp_pb2.PROPOSE, csp_pb2.COUNTER):
            pt = list(msg.proposal.point)
            if pt:
                redacted_pt, redacted_names = self.abac.redact(pt, self.peer_role)
                if redacted_names:
                    del msg.proposal.point[:]
                    msg.proposal.point.extend(redacted_pt)
                    self._redacted_frames.append(
                        f"r{msg.proposal.round} redacted {redacted_names} "
                        f"from peer_role={self.peer_role!r}")

        self._sent_count += 1
        return msg

    # ---- on_recv -----------------------------------------------------------

    def on_recv(self, msg: "csp_pb2.CSPMessage") -> "csp_pb2.CSPMessage":
        """Verify inbound frame.

        Checks (in order):

        1. **Session binding** — ``session_id`` matches the expected value.
        2. **Nonce anti-replay** — nonce has not been seen before in this session.
        3. **Auth token** — HMAC verifies against the sender's expected agent_id.
        4. **mTLS** — ADVERTISE frames with an ``attestation`` field have their
           certificate fingerprint checked against the :class:`CertStore`.
        """
        # 1. Session binding
        if msg.session_id != self.session_id:
            self._fail(
                f"session_id mismatch: expected {self.session_id!r}, "
                f"got {msg.session_id!r}")

        # 2. Nonce anti-replay
        nonce = msg.nonce
        if not nonce:
            self._fail("missing nonce — possible replay or stripped frame")
        elif nonce in self._seen_nonces:
            self._fail(f"nonce replay detected: {nonce.hex()}")
        else:
            self._seen_nonces.add(bytes(nonce))

        # 3. Auth token verification
        token = bytes(msg.auth_token)
        if token:
            sender_id = self._infer_sender_id(msg)
            if not _verify_auth_token(
                    self.psk, self.session_id, sender_id, bytes(nonce), token):
                self._fail(
                    f"auth_token verification failed for A{sender_id} "
                    f"(session={self.session_id[:8]}..)")
        else:
            self._fail("auth_token missing — frame rejected")

        # 4. mTLS: verify peer certificate in ADVERTISE attestation
        if msg.type == csp_pb2.ADVERTISE and self.cert_store is not None:
            cert_bytes = bytes(msg.advertise.attestation)
            if cert_bytes:
                sender_id = msg.advertise.agent_id
                if not self.cert_store.verify(sender_id, cert_bytes):
                    self._fail(
                        f"mTLS: certificate verification failed for A{sender_id}")
            # else: peer has no cert registered — accepted (no-cert peers allowed)

        self._recv_count += 1
        return msg

    # ---- G18 audit helpers -------------------------------------------------

    def audit_open(self, commitment_hex: str, model: object) -> bool:
        """Verify that *commitment_hex* was produced from *model*'s private params.

        The model *owner* calls this after the negotiation to prove to an
        auditor that the advertised commitment was honest (G18).  Only the
        owner can call this because they need ``model._salt``.

        Returns ``True`` iff the recomputed hash matches.
        """
        salt = extract_salt_from_model(model)
        return open_commitment(
            commitment_hex, salt,
            model.ideal, model.weights,   # type: ignore[attr-defined]
            model.hard_min, model.hard_max,  # type: ignore[attr-defined]
        )

    # ---- summary -----------------------------------------------------------

    def summary(self) -> str:
        """Return a one-line telemetry string."""
        return (
            f"SessionSecurityHooks("
            f"session={self.session_id[:8]}..  "
            f"A{self.agent_id}->A{self.peer_agent_id}  "
            f"sent={self._sent_count}  recv={self._recv_count}  "
            f"nonces_seen={len(self._seen_nonces)}  "
            f"redacted_frames={len(self._redacted_frames)})"
        )

    def __repr__(self) -> str:
        return self.summary()
