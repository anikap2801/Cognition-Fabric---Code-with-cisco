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
from dataclasses import dataclass, field
from typing import List, Tuple

try:  # normal package import
    from . import csp_pb2
except ImportError:  # running as a plain script from inside csp/
    import csp_pb2  # type: ignore

# Shared, versioned dimension space (DIM_SPACE_NET_V1). Order is part of the
# contract; higher value = "more of that property".
DIMS: Tuple[str, ...] = ("inspection_depth", "encryption", "batching", "sampling")
DIM_SPACE_ID = "NET_V1"
NDIM = len(DIMS)

# Map the human-readable dim-space id <-> the protobuf enum, and the set of
# dim spaces this build understands (used to reject mismatched schemas, G17).
DIM_SPACE_TO_ENUM = {"NET_V1": csp_pb2.DIM_SPACE_NET_V1}
ENUM_TO_DIM_SPACE = {v: k for k, v in DIM_SPACE_TO_ENUM.items()}
KNOWN_DIM_SPACES = set(DIM_SPACE_TO_ENUM)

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
    dim_space: str = DIM_SPACE_ID  # which shared dimension space this agent speaks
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
        return PublicProfile(self.agent_id, lo, hi, self.commitment(),
                             self.priority, self.dim_space)


@dataclass
class PublicProfile:
    """PUBLIC. The only structural state that crosses the wire at ADVERTISE."""
    agent_id: int
    lo: List[float]
    hi: List[float]
    commitment: str
    priority: int
    dim_space: str = DIM_SPACE_ID

    def dim_space_enum(self) -> int:
        return DIM_SPACE_TO_ENUM.get(self.dim_space, csp_pb2.DIM_SPACE_UNSPECIFIED)

    # Real Protocol Buffers wire form (G13). The ADVERTISE frame is a CSPMessage
    # carrying an Advertise{agent_id, dim_space, ranges[], commitment, priority}.
    # The 32-byte commitment travels inside the same frame.
    def to_wire(self) -> bytes:
        return advertise_msg(self).SerializeToString()

    @classmethod
    def from_wire(cls, data: bytes) -> "PublicProfile":
        m = csp_pb2.CSPMessage.FromString(data)
        adv = m.advertise
        lo = [r.lo for r in adv.ranges]
        hi = [r.hi for r in adv.ranges]
        return cls(adv.agent_id, lo, hi, adv.commitment.hex(), adv.priority,
                   ENUM_TO_DIM_SPACE.get(adv.dim_space, "UNKNOWN"))


# ---------------------------------------------------------------------------
# Protobuf message builders (the canonical wire encoder for every CSP frame).
# wire size is measured as the real serialized length of these messages.
# ---------------------------------------------------------------------------
def advertise_msg(profile: "PublicProfile") -> "csp_pb2.CSPMessage":
    adv = csp_pb2.Advertise(
        agent_id=profile.agent_id,
        dim_space=profile.dim_space_enum(),
        commitment=bytes.fromhex(profile.commitment) if profile.commitment else b"",
        priority=profile.priority,
    )
    for i in range(len(profile.lo)):
        adv.ranges.add(lo=profile.lo[i], hi=profile.hi[i])
    return csp_pb2.CSPMessage(type=csp_pb2.ADVERTISE, advertise=adv)


def proposal_msg(agent_id: int, rnd: int, point: List[float], utility: float,
                 counter: bool) -> "csp_pb2.CSPMessage":
    prop = csp_pb2.Proposal(agent_id=agent_id, utility=utility, round=rnd)
    prop.point.extend(point)
    mtype = csp_pb2.COUNTER if counter else csp_pb2.PROPOSE
    return csp_pb2.CSPMessage(type=mtype, proposal=prop)


def commit_msg(point: List[float], u1: float, u2: float,
               transcript_hash: str) -> "csp_pb2.CSPMessage":
    com = csp_pb2.Commit(u_agent1=u1, u_agent2=u2,
                         transcript_hash=bytes.fromhex(transcript_hash))
    com.point.extend(point)
    return csp_pb2.CSPMessage(type=csp_pb2.COMMIT, commit=com)


def abort_msg() -> "csp_pb2.CSPMessage":
    return csp_pb2.CSPMessage(type=csp_pb2.ABORT)


# ---------------------------------------------------------------------------
# Envelope security hooks (FROZEN INTERFACE for Member B / csp/security.py).
#
# The CSPMessage protobuf IS the envelope; fields 5-7 (nonce, session_id,
# auth_token) are reserved for security and left empty by the core. Rather than
# splice crypto into the engine, the engine routes every outbound frame through
# on_send() and (a receiver would route inbound frames through) on_recv().
#
# The default hooks are no-ops, so the core produces a valid unsecured handshake
# on its own. Member B subclasses SecurityHooks in csp/security.py to populate
# and verify the security fields (mTLS/nonce/session/capability-token) and
# passes an instance to NegotiationEngine(..., hooks=...). This keeps security a
# layer over a stable envelope, never an edit to protocol.py.
# ---------------------------------------------------------------------------
class SecurityHooks:
    """No-op envelope hooks. Override on_send/on_recv in csp/security.py."""

    def on_send(self, msg: "csp_pb2.CSPMessage") -> "csp_pb2.CSPMessage":
        return msg

    def on_recv(self, msg: "csp_pb2.CSPMessage") -> "csp_pb2.CSPMessage":
        return msg


DEFAULT_HOOKS = SecurityHooks()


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
    wire: int = 0   # real serialized protobuf size, set when emitted

    def wire_bytes(self) -> int:
        """Real serialized protobuf size of this frame (set at emit time)."""
        return self.wire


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

    def __init__(self, m1: IntentModel, m2: IntentModel,
                 hooks: "SecurityHooks" = DEFAULT_HOOKS):
        self.m1, self.m2 = m1, m2
        self.hooks = hooks
        self.transcript: List[Msg] = []
        self.wire_total = 0

    def _emit(self, msg: Msg, proto: "csp_pb2.CSPMessage"):
        """Route the frame through the security hooks, then log it and account
        its REAL serialized protobuf size (security fields included)."""
        proto = self.hooks.on_send(proto)
        msg.wire = len(proto.SerializeToString())
        self.transcript.append(msg)
        self.wire_total += msg.wire

    def _constrained_optimum(self, m: IntentModel, lo, hi) -> List[float]:
        return [clamp01(min(hi[i], max(lo[i], m.ideal[i]))) for i in range(NDIM)]

    def _weighted_point(self, p1, p2) -> List[float]:
        w1, w2 = self.m1.priority, self.m2.priority
        tot = w1 + w2
        return [round((w1 * p1[i] + w2 * p2[i]) / tot, 4) for i in range(NDIM)]

    def run(self):
        p1 = self.m1.public_profile()
        p2 = self.m2.public_profile()
        self._emit(Msg("ADVERTISE", 1, 0,
                       note=f"commit={p1.commitment[:12]}.. dim={p1.dim_space}"),
                   advertise_msg(p1))
        self._emit(Msg("ADVERTISE", 2, 0,
                       note=f"commit={p2.commitment[:12]}.. dim={p2.dim_space}"),
                   advertise_msg(p2))

        # G17: both agents must speak a known, matching dimension space, else the
        # vectors are not comparable. Reject before any negotiation begins.
        if p1.dim_space not in KNOWN_DIM_SPACES or p2.dim_space not in KNOWN_DIM_SPACES:
            self._emit(Msg("ABORT", 0, 0,
                           note=f"unknown dim_space ({p1.dim_space}/{p2.dim_space})"),
                       abort_msg())
            return None
        if p1.dim_space != p2.dim_space:
            self._emit(Msg("ABORT", 0, 0,
                           note=f"dim_space mismatch: {p1.dim_space} vs {p2.dim_space}"),
                       abort_msg())
            return None

        lo, hi, ok = feasible_box(p1, p2)
        if not ok:
            self._emit(Msg("ABORT", 0, 0, note="no overlapping feasible region"),
                       abort_msg())
            return None

        opt1 = self._constrained_optimum(self.m1, lo, hi)
        opt2 = self._constrained_optimum(self.m2, lo, hi)
        # Initiator (Agent 1) opens at its own constrained optimum; the loop then
        # contracts toward whichever agent is currently least satisfied.
        x = list(opt1)

        # Maximin fallback state. The tie-break is genuinely agent-id ordered:
        # among points with equal min-utility we favour the LOWER-id agent's
        # utility, so ties resolve deterministically toward that agent (G20).
        low_first = self.m1.agent_id <= self.m2.agent_id
        best = None  # (score_tuple, point, u1, u2)
        for r in range(1, MAX_ROUNDS + 1):
            u1, u2 = self.m1.utility(x), self.m2.utility(x)
            counter = r != 1
            self._emit(Msg("PROPOSE" if not counter else "COUNTER", 1, r, list(x), u1),
                       proposal_msg(1, r, x, u1, counter))
            self._emit(Msg("PROPOSE" if not counter else "COUNTER", 2, r, list(x), u2),
                       proposal_msg(2, r, x, u2, counter))

            u_low = u1 if low_first else u2
            score = (round(min(u1, u2), 4), round(u_low, 4))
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
        self._emit(Msg("COMMIT", 0, r, list(x), round(min(u1, u2), 4), reason),
                   commit_msg(x, u1, u2, th))
        return {
            "shared_intent": {DIMS[i]: x[i] for i in range(NDIM)},
            "point": x, "u_agent1": u1, "u_agent2": u2,
            "rounds": r, "reason": reason,
            "transcript_hash": th[:16], "wire_bytes": self.wire_total,
        }
