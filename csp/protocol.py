"""Cognition State Protocol (CSP) - runtime.

A lightweight semantic-handshake layer. Intent is a fixed-schema *state vector*
over a shared dimension space, so two agents with opposing optimization targets
align by exchanging a few floats + hashes instead of token-heavy prompt history.

This module is dependency-free (pure stdlib) so the prototype runs anywhere; the
canonical wire schema is csp.proto. It provides:
  * IntentModel  - an agent's PRIVATE utility (ideal point + weights + hard mins)
  * PublicProfile - the MINIMUM-DISCLOSURE view put on the wire (ranges + commit)
  * NegotiationEngine - bounded, deterministic conflict resolution
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from dataclasses import dataclass, field
from typing import List, Tuple

# Shared, versioned dimension space (DIM_SPACE_NET_V1). Order is part of the
# contract; higher value = "more of that property".
DIMS: Tuple[str, ...] = ("inspection_depth", "encryption", "batching", "sampling")
DIM_SPACE_ID = "NET_V1"
NDIM = len(DIMS)

MAX_ROUNDS = 8          # hard cap => negotiation always terminates
EPS = 1e-3              # convergence tolerance on the operating point
BUCKET = 0.1            # coarse quantization for publicly disclosed ranges


def clamp01(x: float) -> float:
    return max(0.0, min(1.0, x))


def quantize(x: float, step: float = BUCKET) -> float:
    """Snap to a coarse bucket so public ranges never leak exact thresholds."""
    return round(round(x / step) * step, 3)


# ---------------------------------------------------------------------------
# Private model (never leaves the agent) and its public, minimum-disclosure view
# ---------------------------------------------------------------------------
@dataclass
class IntentModel:
    """PRIVATE. Encodes an agent's true optimization target.

    utility(x) = 1 - sum_i w_i * (x_i - ideal_i)^2   (weighted quadratic),
    renormalized so a perfect match == 1.0 and worst-in-box ~ 0.0.
    """
    agent_id: int
    ideal: List[float]          # private ideal operating point
    weights: List[float]        # private per-dimension importance (sums ~1)
    hard_min: List[float]       # private hard floors (feasibility)
    hard_max: List[float]       # private hard ceilings (feasibility)
    priority: int               # authority for bounded arbitration
    accept: float = 0.72        # private acceptance threshold on self-utility
    _salt: bytes = field(default_factory=lambda: os.urandom(16), repr=False)

    def utility(self, x: List[float]) -> float:
        num = sum(w * (xi - ii) ** 2 for w, xi, ii in zip(self.weights, x, self.ideal))
        denom = sum(self.weights) * 1.0  # worst case per-dim squared error <= 1
        return round(clamp01(1.0 - num / denom), 4)

    # ---- minimum-disclosure boundary -----------------------------------
    def commitment(self) -> str:
        """Hash-commit to the private model; opened only for post-hoc audit."""
        blob = json.dumps(
            {"ideal": self.ideal, "weights": self.weights,
             "hard_min": self.hard_min, "hard_max": self.hard_max},
            sort_keys=True,
        ).encode()
        return hashlib.sha256(self._salt + blob).hexdigest()

    def public_profile(self) -> "PublicProfile":
        """Reveal only coarse acceptable BANDS (buckets) + a commitment hash.

        The band is widened outward to the nearest bucket so the exact hard
        limit is never recoverable from the disclosed range.
        """
        lo = [quantize(max(0.0, mn - BUCKET / 2)) for mn in self.hard_min]
        hi = [quantize(min(1.0, mx + BUCKET / 2)) for mx in self.hard_max]
        return PublicProfile(self.agent_id, lo, hi, self.commitment(), self.priority)


@dataclass
class PublicProfile:
    """PUBLIC. The only structural state that crosses the wire at ADVERTISE."""
    agent_id: int
    lo: List[float]
    hi: List[float]
    commitment: str
    priority: int

    # Compact binary wire form: agent_id(H) + priority(H) + 2*NDIM float32.
    # Commitment (32B) travels separately. Demonstrates payload minimalism.
    def to_wire(self) -> bytes:
        return struct.pack(f"<HH{2 * NDIM}f", self.agent_id, self.priority,
                           *self.lo, *self.hi)


def feasible_box(a: PublicProfile, b: PublicProfile):
    """Intersection of the two public bands = jointly feasible region."""
    lo = [max(a.lo[i], b.lo[i]) for i in range(NDIM)]
    hi = [min(a.hi[i], b.hi[i]) for i in range(NDIM)]
    ok = all(lo[i] <= hi[i] + 1e-9 for i in range(NDIM))
    return lo, hi, ok


# ---------------------------------------------------------------------------
# Bounded, deterministic conflict resolution
# ---------------------------------------------------------------------------
@dataclass
class Msg:
    type: str
    agent_id: int
    round: int = 0
    point: List[float] = field(default_factory=list)
    utility: float = 0.0
    note: str = ""

    def wire_bytes(self) -> int:
        """Honest per-message wire size, by type.

        ADVERTISE : agent_id+priority (4B) + lo/hi ranges (2*NDIM*4B)
                    + SHA-256 commitment (32B)
        PROPOSE/  : type+agent_id+round (5B) + point (NDIM*4B) + utility (4B)
        COUNTER
        COMMIT    : point (NDIM*4B) + two utilities (8B) + transcript hash (32B)
        ABORT     : type + reason code (8B)
        """
        if self.type == "ADVERTISE":
            return 4 + (2 * NDIM * 4) + 32
        if self.type in ("PROPOSE", "COUNTER"):
            return 5 + (NDIM * 4) + 4
        if self.type == "COMMIT":
            return (NDIM * 4) + 8 + 32
        if self.type == "ABORT":
            return 8
        return 0


class NegotiationEngine:
    """Drives ADVERTISE -> PROPOSE/COUNTER* -> COMMIT within MAX_ROUNDS.

    Convergence: each agent proposes its *constrained optimum* inside the shared
    feasible box; the running operating point is the priority-weighted midpoint
    of the two constrained optima and is pulled a fixed fraction toward the
    lagging party each round. That update is a contraction on a convex box, so
    the sequence converges; the hard round cap guarantees termination even if
    it does not. On cap, a deterministic MAXIMIN tie-break selects the final
    point (maximize the minimum normalized utility; ties broken by agent_id).
    """

    def __init__(self, m1: IntentModel, m2: IntentModel):
        self.m1, self.m2 = m1, m2
        self.transcript: List[Msg] = []
        self.wire_total = 0

    def _log(self, msg: Msg):
        self.transcript.append(msg)
        self.wire_total += msg.wire_bytes()

    def _constrained_optimum(self, m: IntentModel, lo, hi) -> List[float]:
        return [clamp01(min(hi[i], max(lo[i], m.ideal[i]))) for i in range(NDIM)]

    def _weighted_point(self, p1, p2) -> List[float]:
        w1, w2 = self.m1.priority, self.m2.priority
        tot = w1 + w2
        return [round((w1 * p1[i] + w2 * p2[i]) / tot, 4) for i in range(NDIM)]

    def run(self):
        p1 = self.m1.public_profile()
        p2 = self.m2.public_profile()
        self._log(Msg("ADVERTISE", 1, 0, note=f"commit={p1.commitment[:12]}.."))
        self._log(Msg("ADVERTISE", 2, 0, note=f"commit={p2.commitment[:12]}.."))

        lo, hi, ok = feasible_box(p1, p2)
        if not ok:
            self._log(Msg("ABORT", 0, 0, note="no overlapping feasible region"))
            return None

        opt1 = self._constrained_optimum(self.m1, lo, hi)
        opt2 = self._constrained_optimum(self.m2, lo, hi)
        # Initiator (Agent 1) opens at its own constrained optimum; the loop then
        # contracts toward whichever agent is currently least satisfied.
        x = list(opt1)

        best = None  # (min_utility, -tiebreak, point, u1, u2) for maximin fallback
        for r in range(1, MAX_ROUNDS + 1):
            u1, u2 = self.m1.utility(x), self.m2.utility(x)
            self._log(Msg("PROPOSE" if r == 1 else "COUNTER", 1, r, list(x), u1))
            self._log(Msg("PROPOSE" if r == 1 else "COUNTER", 2, r, list(x), u2))

            score = (round(min(u1, u2), 4), -min(self.m1.agent_id, self.m2.agent_id))
            if best is None or score > best[0]:
                best = (score, list(x), u1, u2)

            if u1 >= self.m1.accept and u2 >= self.m2.accept:
                return self._commit(x, u1, u2, r, "mutual-accept")

            # Pull the point a fixed fraction toward the lagging agent's optimum
            # (contraction). Lagging = lower self-utility.
            target = opt1 if u1 < u2 else opt2
            nx = [round(x[i] + 0.5 * (target[i] - x[i]), 4) for i in range(NDIM)]
            if max(abs(nx[i] - x[i]) for i in range(NDIM)) < EPS:
                break  # converged without crossing both thresholds
            x = nx

        # Hard-cap / convergence fallback: deterministic maximin selection.
        _, xb, u1, u2 = best
        return self._commit(xb, u1, u2, MAX_ROUNDS, "maximin-tiebreak")

    def _commit(self, x, u1, u2, r, reason) -> dict:
        th = hashlib.sha256(
            json.dumps([[m.type, m.agent_id, m.round, m.point]
                        for m in self.transcript], sort_keys=True).encode()
        ).hexdigest()
        self._log(Msg("COMMIT", 0, r, list(x), round(min(u1, u2), 4), reason))
        return {
            "shared_intent": {DIMS[i]: x[i] for i in range(NDIM)},
            "point": x, "u_agent1": u1, "u_agent2": u2,
            "rounds": r, "reason": reason,
            "transcript_hash": th[:16], "wire_bytes": self.wire_total,
        }
