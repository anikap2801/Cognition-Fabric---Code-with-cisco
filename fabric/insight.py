"""Insight records - the unit of collective memory.

An Insight is a *validated CSP shared-intent vector for a given incident
context*: "when you see context X, operate at point P." Insights are the only
thing written to the Fabric ledger. Each one is content-hashed and HMAC-signed
by its author so provenance and integrity are verifiable by any node.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Dict, List

try:
    from csp.protocol import DIMS
except ImportError:  # pragma: no cover
    from ..csp.protocol import DIMS


@dataclass
class Insight:
    context_key: str          # scope this insight applies to
    intent: List[float]       # operating point over DIMS, each in [0,1]
    claimed_score: float      # author's claimed min-utility for this context
    author_id: int            # who proposed it
    nonce: str                # anti-replay / uniqueness
    signature: str = ""       # HMAC-SHA256 over the canonical payload

    # ---- canonical form / integrity ------------------------------------
    def payload(self) -> bytes:
        """Deterministic byte form of everything except the signature."""
        return json.dumps(
            {"context_key": self.context_key,
             "intent": [round(v, 6) for v in self.intent],
             "claimed_score": round(self.claimed_score, 6),
             "author_id": self.author_id,
             "nonce": self.nonce},
            sort_keys=True,
        ).encode()

    def content_hash(self) -> str:
        return hashlib.sha256(self.payload()).hexdigest()

    # ---- provenance (author signing) -----------------------------------
    def sign(self, secret: bytes) -> "Insight":
        self.signature = hmac.new(secret, self.payload(), hashlib.sha256).hexdigest()
        return self

    def verify_sig(self, secret: bytes) -> bool:
        expected = hmac.new(secret, self.payload(), hashlib.sha256).hexdigest()
        return bool(self.signature) and hmac.compare_digest(expected, self.signature)

    # ---- convenience ----------------------------------------------------
    def as_dict(self) -> Dict[str, float]:
        return {DIMS[i]: self.intent[i] for i in range(len(DIMS))}

    def short(self) -> str:
        pt = "[" + ", ".join(f"{v:.2f}" for v in self.intent) + "]"
        return (f"Insight(ctx={self.context_key} pt={pt} "
                f"score={self.claimed_score:.3f} by=A{self.author_id} "
                f"h={self.content_hash()[:8]})")
