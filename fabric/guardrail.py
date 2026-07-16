"""Autonomous Guardrail.

Every candidate insight passes the guardrail *before* it can reach the ledger.
The guardrail is deterministic and content-only (it never trusts the author's
claimed score); it enforces:

  1. Structural validity - correct dimensionality, every value in [0,1].
  2. Provenance         - a valid author signature (integrity + authenticity)
                          and the author is not on the blocklist.
  3. Compliance/policy  - the committed intent honours the context's hard
                          security floors (e.g. minimum encryption / inspection).

This is the first line of defence against both hallucinated and poisoned
updates: a proposal that would weaken security below policy is rejected at the
gate, regardless of how good the author claims it is.

Phase-2 additions (Member B):
  G4  — Ed25519-compatible verify-key interface for insight signatures.
          Accepts either HMAC-SHA256 (existing) or an Ed25519 VerifyKey from
          csp/security.py.  Controlled by the keyring type.
  G6  — SignedTrustRoot: a signed, authoritative spec of each context's
          policy_min floors, replacing the hardcoded import.  The guardrail
          checks compliance against this root instead of trusting the local
          import directly.
  G10 — Reputation soft-block: authors below a soft threshold are not
          hard-blocked but their submissions are escalated to unanimous quorum
          (enforced at the Verifier level; the Guardrail records the flag).
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from csp.protocol import DIMS
except ImportError:  # pragma: no cover
    from ..csp.protocol import DIMS

from .incident import policy_min
from .insight import Insight


# ---------------------------------------------------------------------------
# G4 — Ed25519-compatible verify-key interface
# ---------------------------------------------------------------------------
# The existing keyring is {author_id: bytes} where bytes is the HMAC key.
# G4 extends this to also accept a VerifyKey from csp.security (the Ed25519-
# interface object).  Callers can mix both: legacy agents use raw bytes; new
# agents provide VerifyKey instances.
#
# The _verify_signature helper abstracts over both backends.

def _verify_signature(insight: Insight, key_or_bytes: Any) -> bool:
    """Verify *insight*'s signature against *key_or_bytes*.

    Accepts:
    * ``bytes``    — the legacy HMAC-SHA256 pre-shared key (existing behaviour).
    * ``VerifyKey`` — the Ed25519-interface key from csp.security (G4 upgrade).

    Returns True iff the signature is valid.
    """
    if isinstance(key_or_bytes, bytes):
        # Original HMAC path (unchanged)
        return insight.verify_sig(key_or_bytes)
    # Duck-typed VerifyKey path (G4)
    try:
        sig = bytes.fromhex(insight.signature) if insight.signature else b""
        return key_or_bytes.verify_detached(insight.payload(), sig)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# G6 — Signed trust root
# ---------------------------------------------------------------------------

@dataclass
class SignedTrustRoot:
    """A signed, authoritative specification of each context's compliance floors.

    The trust root is signed by a designated authority (e.g. the platform team)
    so that individual nodes cannot be convinced to adopt a weakened policy by
    a rogue peer.  On each guardrail check the compliance floors are read from
    this signed root rather than trusting the local import blindly.

    Signing uses HMAC-SHA256 (the same backend as the Ed25519-interface).
    A real deployment would use a proper PKI certificate chain.

    Example::

        root = SignedTrustRoot.create(
            authority_key=b"platform-authority-key",
            specs={
                "ddos_spike":      {"inspection_depth": 0.50, "encryption": 0.45},
                "compliance_audit": {"encryption": 0.55, "inspection_depth": 0.35},
            }
        )
        guardrail = Guardrail(keyring, trust_root=root)
    """

    specs: Dict[str, Dict[str, float]]
    signature: str          #: hex HMAC-SHA256 of the canonical spec JSON
    authority_hint: str     #: human label for the signing authority

    def _canonical(self) -> bytes:
        return json.dumps(self.specs, sort_keys=True).encode()

    @classmethod
    def create(cls, authority_key: bytes,
               specs: Dict[str, Dict[str, float]],
               authority_hint: str = "platform-authority") -> "SignedTrustRoot":
        """Create and sign a trust root."""
        blob = json.dumps(specs, sort_keys=True).encode()
        sig = hmac.new(authority_key, blob, hashlib.sha256).hexdigest()
        return cls(specs=dict(specs), signature=sig,
                   authority_hint=authority_hint)

    def verify(self, authority_key: bytes) -> bool:
        """Return True iff the root's signature is valid under *authority_key*."""
        expected = hmac.new(authority_key, self._canonical(),
                            hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, self.signature)

    def policy_min(self, context_key: str) -> Dict[str, float]:
        """Return the signed compliance floors for *context_key*.

        Falls back to the local ``incident.policy_min`` if the context is not
        in the signed spec (forward-compatible: new contexts auto-discovered).
        """
        if context_key in self.specs:
            return dict(self.specs[context_key])
        # Graceful fallback to the live import
        return policy_min(context_key)

    @classmethod
    def from_local_policy(cls, authority_key: bytes) -> "SignedTrustRoot":
        """Build and sign a trust root from the current incident.py policy_min
        values.  Call this once at platform boot to bootstrap the trust root."""
        try:
            from .incident import CONTEXTS
        except ImportError:
            from incident import CONTEXTS  # type: ignore
        specs = {k: dict(v.policy_min) for k, v in CONTEXTS.items()}
        return cls.create(authority_key, specs, "bootstrap-from-incident.py")


# ---------------------------------------------------------------------------
# G10 — Reputation soft-block
# ---------------------------------------------------------------------------

SOFT_BLOCK_THRESHOLD = 0.25   #: below this → soft-block (log + escalate)
HARD_BLOCK_THRESHOLD = 0.10   #: below this → hard-block (reject immediately)


@dataclass
class ReputationStore:
    """A lightweight reputation registry for Sybil resistance (G10).

    The Guardrail uses this to:
    * hard-block authors whose reputation has collapsed (< HARD_BLOCK_THRESHOLD)
      even if they are not yet on the blocklist.
    * soft-block authors in the grey zone (HARD_BLOCK_THRESHOLD <= rep <
      SOFT_BLOCK_THRESHOLD) — the Guardrail flags the submission but passes
      it to the Verifier, which must then require unanimous quorum.

    In the Fabric demo, Mesh.by_id[n].reputation is the live value.
    Pass a reference or snapshot dict here.
    """

    reputations: Dict[int, float] = field(default_factory=dict)
    decay_rate: float = 0.0   #: per-check decay (0 = no passive decay)

    def get(self, author_id: int, default: float = 1.0) -> float:
        return self.reputations.get(author_id, default)

    def is_hard_blocked(self, author_id: int) -> bool:
        return self.get(author_id) < HARD_BLOCK_THRESHOLD

    def is_soft_blocked(self, author_id: int) -> bool:
        rep = self.get(author_id)
        return HARD_BLOCK_THRESHOLD <= rep < SOFT_BLOCK_THRESHOLD

    def apply_decay(self, author_id: int) -> float:
        """Apply passive reputation decay and return new value."""
        if self.decay_rate > 0:
            rep = max(0.0, self.get(author_id) - self.decay_rate)
            self.reputations[author_id] = round(rep, 4)
        return self.get(author_id)


# ---------------------------------------------------------------------------
# Core verdict type
# ---------------------------------------------------------------------------

@dataclass
class Verdict:
    ok: bool
    reason: str
    checks: List[Tuple[str, bool, str]] = field(default_factory=list)
    soft_blocked: bool = False   #: G10: True if author is in grey zone

    def trace(self) -> str:
        lines = [f"    [{'PASS' if ok else 'FAIL'}] {name}: {detail}"
                 for name, ok, detail in self.checks]
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Guardrail
# ---------------------------------------------------------------------------

class Guardrail:
    """Stateless policy gate.  Every insight must pass before reaching the ledger.

    Parameters
    ----------
    keyring:
        ``{author_id: key}`` where key is either ``bytes`` (HMAC) or a
        ``VerifyKey`` from ``csp.security`` (Ed25519-interface, G4).
    blocklist:
        Hard-blocked author IDs — submissions from these are rejected immediately.
    trust_root:
        Optional :class:`SignedTrustRoot` (G6).  If provided, compliance floors
        are read from the signed root; otherwise ``incident.policy_min`` is used.
    reputation_store:
        Optional :class:`ReputationStore` (G10).  Enables soft-blocking of
        authors in the grey zone without full blocklisting.
    """

    def __init__(
        self,
        keyring: Dict[int, Any],
        blocklist: Optional[Set[int]] = None,
        trust_root: Optional[SignedTrustRoot] = None,
        reputation_store: Optional[ReputationStore] = None,
    ) -> None:
        self.keyring = keyring
        self.blocklist: Set[int] = set(blocklist or [])
        self.trust_root = trust_root
        self.reputation_store = reputation_store

    def _get_floors(self, context_key: str) -> Dict[str, float]:
        """Return compliance floors from the signed trust root or local policy."""
        if self.trust_root is not None:
            return self.trust_root.policy_min(context_key)
        return policy_min(context_key)

    def check(self, insight: Insight) -> Verdict:
        checks: List[Tuple[str, bool, str]] = []
        soft_blocked = False

        # 1. Structural validity ------------------------------------------
        structural_ok = (
            len(insight.intent) == len(DIMS)
            and all(isinstance(v, (int, float)) and 0.0 <= v <= 1.0
                    for v in insight.intent)
        )
        checks.append(("structural", structural_ok,
                       "intent is well-formed and in [0,1]" if structural_ok
                       else "malformed intent vector"))

        # 2. Provenance ----------------------------------------------------
        key = self.keyring.get(insight.author_id)
        sig_ok = key is not None and _verify_signature(insight, key)
        checks.append(("signature", sig_ok,
                       f"valid HMAC from A{insight.author_id}" if sig_ok
                       else "missing/invalid author signature"))

        not_blocked = insight.author_id not in self.blocklist
        checks.append(("blocklist", not_blocked,
                       "author in good standing" if not_blocked
                       else f"author A{insight.author_id} is blocklisted"))

        # G10: reputation checks -----------------------------------------
        if self.reputation_store is not None:
            rep = self.reputation_store.get(insight.author_id)
            hard_ok = not self.reputation_store.is_hard_blocked(insight.author_id)
            if not hard_ok:
                checks.append(("reputation_hard", False,
                                f"A{insight.author_id} rep={rep:.2f} below hard-block "
                                f"floor ({HARD_BLOCK_THRESHOLD})"))
            else:
                soft_blocked = self.reputation_store.is_soft_blocked(insight.author_id)
                rep_label = (
                    f"A{insight.author_id} rep={rep:.2f} "
                    + ("(soft-block: escalate to unanimous quorum)" if soft_blocked
                       else "(ok)")
                )
                checks.append(("reputation", True, rep_label))
            not_blocked = not_blocked and hard_ok

        # 3. Compliance / policy floors -----------------------------------
        floors = self._get_floors(insight.context_key)
        as_dict = insight.as_dict()
        violations = [f"{d}={as_dict[d]:.2f}<{mn:.2f}"
                      for d, mn in floors.items() if as_dict.get(d, 0.0) < mn - 1e-9]
        compliance_ok = not violations
        checks.append(("compliance", compliance_ok,
                       f"meets floors {floors}" if compliance_ok
                       else "policy floor breach: " + ", ".join(violations)))

        ok = structural_ok and sig_ok and not_blocked and compliance_ok
        if ok:
            reason = "guardrail passed"
            if soft_blocked:
                reason += " (soft-blocked: requires unanimous quorum)"
        else:
            failed = [name for name, passed, _ in checks if not passed]
            reason = "guardrail blocked: " + ", ".join(failed)
        return Verdict(ok, reason, checks, soft_blocked=soft_blocked)
