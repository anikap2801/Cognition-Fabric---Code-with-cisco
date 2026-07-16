"""A mesh node.

Each node participates in the Fabric: it can *solve* an incident (reusing the
Phase 1 negotiation engine), *propose* the validated outcome as an insight, hold
a replica of the ledger, and act as a *validator* for other nodes' proposals.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Tuple

try:
    from csp.protocol import NegotiationEngine
except ImportError:  # pragma: no cover
    from ..csp.protocol import NegotiationEngine

from .incident import Incident, build_models
from .insight import Insight
from .ledger import Ledger
from .verifier import Validator


@dataclass
class SolveResult:
    reused: bool
    intent: list
    score: float
    rounds: int
    wire_bytes: int
    source: str        # "negotiated" or "fabric-reuse"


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
    def solve(self, incident: Incident) -> SolveResult:
        """Reuse a cached insight if the Fabric already knows this context;
        otherwise run the full Phase 1 negotiation."""
        cached = self.ledger.lookup(incident.context_key)
        if cached is not None:
            return SolveResult(True, list(cached.intent), cached.claimed_score,
                               0, 0, "fabric-reuse")
        a, b = build_models(incident.context_key)
        eng = NegotiationEngine(a, b)
        res = eng.run()
        if res is None:  # no overlapping feasible region
            return SolveResult(False, [], 0.0, 0, eng.wire_total, "aborted")
        score = round(min(res["u_agent1"], res["u_agent2"]), 4)
        return SolveResult(False, res["point"], score, res["rounds"],
                           res["wire_bytes"], "negotiated")

    # ---- proposing an insight ------------------------------------------
    def make_insight(self, context_key: str, intent: list, score: float,
                     nonce: str) -> Insight:
        ins = Insight(context_key, [round(v, 4) for v in intent], round(score, 4),
                      self.id, nonce)
        return ins.sign(self.secret)

    # ---- acting as a validator -----------------------------------------
    def as_validator(self) -> Validator:
        return Validator(self.id, honest=self.honest)
