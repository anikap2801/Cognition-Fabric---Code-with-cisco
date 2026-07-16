"""A mesh node.

Each node participates in the Fabric: it can *solve* an incident (reusing the
Phase 1 negotiation engine), *propose* the validated outcome as an insight, hold
a replica of the ledger, and act as a *validator* for other nodes' proposals.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Optional, Tuple

try:
    from csp.protocol import NDIM, NegotiationEngine, feasible_box
except ImportError:  # pragma: no cover
    from ..csp.protocol import NDIM, NegotiationEngine, feasible_box

from .incident import Incident, build_models
from .insight import Insight
from .ledger import Ledger
from .verifier import THRESHOLD as REUSE_THRESHOLD
from .verifier import Validator

if TYPE_CHECKING:  # avoid a hard import cycle; only used for typing
    from .semantic_cache import SemanticCache


@dataclass
class SolveResult:
    reused: bool
    intent: list
    score: float
    rounds: int
    wire_bytes: int
    source: str        # "negotiated" | "fabric-reuse" | "fabric-reuse-approx" | "aborted"


class Node:
    def __init__(self, node_id: int, secret: bytes,
                 honest: bool = True, reputation: float = 0.70):
        self.id = node_id
        self.secret = secret
        self.honest = honest
        self.reputation = reputation
        self.online = True
        self.ledger = Ledger()

    # ---- solving incidents ---------------------------------------------
    def solve(self, incident: Incident,
              semantic_cache: "Optional[SemanticCache]" = None) -> SolveResult:
        """Decide the operating point for an incident, cheapest path first:

        1. **Exact fabric hit** - the Fabric already holds a validated insight
           for *this* context: reuse it in 0 rounds (the ratchet effect).
        2. **Approximate reuse (G8)** - if a ``semantic_cache`` is supplied and
           there is no exact hit, borrow the intent of a *semantically similar*
           solved context as a warm start. We never trust it blindly: the
           borrowed point is independently **re-derived for THIS context**
           (:meth:`_revalidate`) and only reused if it is feasible and still
           scores at or above the reuse threshold. Otherwise we fall through.
        3. **Full negotiation** - run the Phase 1 engine from scratch.
        """
        cached = self.ledger.lookup(incident.context_key)
        if cached is not None:
            return SolveResult(True, list(cached.intent), cached.claimed_score,
                               0, 0, "fabric-reuse")

        # G8: approximate reuse with a re-validate-before-reuse gate.
        if semantic_cache is not None:
            approx = semantic_cache.lookup(incident.context_key)
            if approx is not None:
                matched_key, ins, sim = approx
                if matched_key != incident.context_key:
                    score = self._revalidate(incident.context_key, ins.intent)
                    if score is not None:
                        return SolveResult(
                            True, list(ins.intent), score, 0, 0,
                            f"fabric-reuse-approx({matched_key}~{sim:.2f})")
                    # failed re-validation -> do NOT reuse a stale/unsafe point

        a, b = build_models(incident.context_key)
        eng = NegotiationEngine(a, b)
        res = eng.run()
        if res is None:  # no overlapping feasible region
            return SolveResult(False, [], 0.0, 0, eng.wire_total, "aborted")
        score = round(min(res["u_agent1"], res["u_agent2"]), 4)
        return SolveResult(False, res["point"], score, res["rounds"],
                           res["wire_bytes"], "negotiated")

    # ---- G8: re-validate a borrowed intent for a target context ---------
    def _revalidate(self, context_key: str,
                    intent: list) -> Optional[float]:
        """Independently re-derive *intent*'s min-utility for *context_key*.

        This mirrors the Verifier's ground-truth re-score but for an intent
        borrowed from a *different* (similar) context, so approximate reuse
        can never smuggle in an infeasible or low-value point. Returns the
        re-derived min-utility if the point is feasible and clears the reuse
        threshold, else ``None`` (meaning: don't reuse, negotiate fresh)."""
        if not intent or len(intent) != NDIM:
            return None
        a, b = build_models(context_key)
        lo, hi, ok = feasible_box(a.public_profile(), b.public_profile())
        if not ok:
            return None
        eps = 1e-6
        if not all(lo[i] - eps <= intent[i] <= hi[i] + eps for i in range(NDIM)):
            return None
        score = round(min(a.utility(intent), b.utility(intent)), 4)
        return score if score >= REUSE_THRESHOLD else None

    # ---- proposing an insight ------------------------------------------
    def make_insight(self, context_key: str, intent: list, score: float,
                     nonce: str) -> Insight:
        ins = Insight(context_key, [round(v, 4) for v in intent], round(score, 4),
                      self.id, nonce)
        return ins.sign(self.secret)

    # ---- acting as a validator -----------------------------------------
    def as_validator(self) -> Validator:
        return Validator(self.id, honest=self.honest)
