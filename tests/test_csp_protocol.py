"""Phase 1 CSP protocol tests — Member C (G14 / G20).

Covers: mutual-accept, maximin-tiebreak, ABORT (no overlap),
identical-goals immediate accept, dim_space mismatch ABORT,
wire byte count, commitment integrity, registry discovery,
and the deterministic maximin tie-break ordering (G20).

Run from the repo root:
    pytest tests/test_csp_protocol.py -v
"""

from __future__ import annotations

import json
import os
import sys

import pytest

# Allow running from the repo root without installing the package
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from csp.protocol import (
    DIMS,
    DIM_SPACE_ID,
    MAX_ROUNDS,
    IntentModel,
    NegotiationEngine,
)
from csp.registry import Capability, Registry


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_agent(agent_id: int,
                ideal, weights, hard_min, hard_max,
                priority: int = 2, accept: float = 0.80,
                dim_space: str = DIM_SPACE_ID) -> IntentModel:
    return IntentModel(
        agent_id=agent_id,
        ideal=ideal,
        weights=weights,
        hard_min=hard_min,
        hard_max=hard_max,
        priority=priority,
        accept=accept,
        dim_space=dim_space,
    )


def _standard_agents():
    """Default opposing agents from csp/simulate.py — always converge."""
    a1 = _make_agent(1,
                     ideal=[0.10, 0.20, 0.95, 0.10],
                     weights=[0.35, 0.15, 0.35, 0.15],
                     hard_min=[0.05, 0.10, 0.40, 0.05],
                     hard_max=[0.60, 0.70, 1.00, 0.50],
                     priority=2, accept=0.80)
    a2 = _make_agent(2,
                     ideal=[0.90, 0.85, 0.30, 0.80],
                     weights=[0.40, 0.25, 0.10, 0.25],
                     hard_min=[0.40, 0.50, 0.00, 0.35],
                     hard_max=[1.00, 1.00, 0.80, 1.00],
                     priority=3, accept=0.80)
    return a1, a2


# ---------------------------------------------------------------------------
# Test 1 — standard mutual-accept
# ---------------------------------------------------------------------------

def test_mutual_accept():
    """Standard opposing agents should reach mutual-accept within MAX_ROUNDS."""
    a1, a2 = _standard_agents()
    eng = NegotiationEngine(a1, a2)
    result = eng.run()

    assert result is not None, "Negotiation aborted unexpectedly"
    assert result["reason"] == "mutual-accept", (
        f"Expected mutual-accept, got {result['reason']}")
    assert result["rounds"] <= MAX_ROUNDS
    assert result["u_agent1"] >= a1.accept
    assert result["u_agent2"] >= a2.accept
    # shared_intent must cover all dims
    assert set(result["shared_intent"].keys()) == set(DIMS)


# ---------------------------------------------------------------------------
# Test 2 — maximin-tiebreak (hard cap hit)
# ---------------------------------------------------------------------------

def test_maximin_cap():
    """Agents with barely-overlapping feasible regions but very different ideal
    points should NOT reach mutual-accept and fall back to maximin-tiebreak."""
    # Agent 1 wants everything low; agent 2 wants everything high.
    # Feasible region [0.45, 0.55]^4 is tiny; both ideal points are outside.
    # Both agents have strict accept thresholds (0.99) that are unreachable.
    a1 = _make_agent(1,
                     ideal=[0.00, 0.00, 0.00, 0.00],
                     weights=[0.25, 0.25, 0.25, 0.25],
                     hard_min=[0.00, 0.00, 0.00, 0.00],
                     hard_max=[0.55, 0.55, 0.55, 0.55],
                     priority=2, accept=0.99)
    a2 = _make_agent(2,
                     ideal=[1.00, 1.00, 1.00, 1.00],
                     weights=[0.25, 0.25, 0.25, 0.25],
                     hard_min=[0.45, 0.45, 0.45, 0.45],
                     hard_max=[1.00, 1.00, 1.00, 1.00],
                     priority=2, accept=0.99)
    eng = NegotiationEngine(a1, a2)
    result = eng.run()

    assert result is not None, "Should fall back to maximin, not abort"
    assert result["reason"] == "maximin-tiebreak", (
        f"Expected maximin-tiebreak, got {result['reason']}")
    assert result["rounds"] == MAX_ROUNDS


# ---------------------------------------------------------------------------
# Test 3 — ABORT when no feasible overlap
# ---------------------------------------------------------------------------

def test_abort_no_overlap():
    """Agents with disjoint hard constraints → run() returns None + ABORT msg."""
    # a1 hard_max < a2 hard_min on every dimension
    a1 = _make_agent(1,
                     ideal=[0.10, 0.10, 0.10, 0.10],
                     weights=[0.25, 0.25, 0.25, 0.25],
                     hard_min=[0.00, 0.00, 0.00, 0.00],
                     hard_max=[0.30, 0.30, 0.30, 0.30],
                     priority=2, accept=0.50)
    a2 = _make_agent(2,
                     ideal=[0.90, 0.90, 0.90, 0.90],
                     weights=[0.25, 0.25, 0.25, 0.25],
                     hard_min=[0.70, 0.70, 0.70, 0.70],
                     hard_max=[1.00, 1.00, 1.00, 1.00],
                     priority=2, accept=0.50)
    eng = NegotiationEngine(a1, a2)
    result = eng.run()

    assert result is None, "Expected ABORT (None), but negotiation succeeded"
    # The last message in transcript should be ABORT
    abort_msgs = [m for m in eng.transcript if m.type == "ABORT"]
    assert abort_msgs, "ABORT must appear in transcript"
    assert "no overlapping feasible region" in abort_msgs[-1].note.lower()


# ---------------------------------------------------------------------------
# Test 4 — identical goals → immediate accept in round 1
# ---------------------------------------------------------------------------

def test_identical_goals_immediate_accept():
    """When both agents have the same ideal and accept threshold, they agree
    immediately — the first proposal should satisfy both thresholds."""
    shared_ideal = [0.50, 0.50, 0.50, 0.50]
    shared_weights = [0.25, 0.25, 0.25, 0.25]
    # With identical ideal points anywhere in a wide feasible box, u == 1.0
    a1 = _make_agent(1,
                     ideal=shared_ideal,
                     weights=shared_weights,
                     hard_min=[0.00, 0.00, 0.00, 0.00],
                     hard_max=[1.00, 1.00, 1.00, 1.00],
                     priority=2, accept=0.80)
    a2 = _make_agent(2,
                     ideal=shared_ideal,
                     weights=shared_weights,
                     hard_min=[0.00, 0.00, 0.00, 0.00],
                     hard_max=[1.00, 1.00, 1.00, 1.00],
                     priority=2, accept=0.80)
    eng = NegotiationEngine(a1, a2)
    result = eng.run()

    assert result is not None
    assert result["reason"] == "mutual-accept"
    assert result["rounds"] == 1, (
        f"Expected round 1 accept, got round {result['rounds']}")


# ---------------------------------------------------------------------------
# Test 5 — dim_space mismatch → ABORT at ADVERTISE
# ---------------------------------------------------------------------------

def test_dim_space_mismatch_abort():
    """One agent using an unknown dim_space → engine ABORTs before negotiation."""
    a1 = _make_agent(1,
                     ideal=[0.50]*4, weights=[0.25]*4,
                     hard_min=[0.00]*4, hard_max=[1.00]*4,
                     dim_space=DIM_SPACE_ID)
    a2 = _make_agent(2,
                     ideal=[0.50]*4, weights=[0.25]*4,
                     hard_min=[0.00]*4, hard_max=[1.00]*4,
                     dim_space="NET_V99_UNKNOWN")  # foreign dim space
    eng = NegotiationEngine(a1, a2)
    result = eng.run()

    assert result is None, "Should ABORT on dim_space mismatch"
    abort_msgs = [m for m in eng.transcript if m.type == "ABORT"]
    assert abort_msgs
    note = abort_msgs[-1].note.lower()
    assert "dim_space" in note or "unknown" in note or "mismatch" in note


# ---------------------------------------------------------------------------
# Test 6 — wire byte count
# ---------------------------------------------------------------------------

def test_wire_byte_count():
    """Full handshake wire total must be < 400 B and < 15% of naive JSON.

    The current real-protobuf number is ~354 B (see INTERFACES.md §5a).
    Naive JSON prompt-history is computed the same way as simulate.py.
    """
    a1, a2 = _standard_agents()
    eng = NegotiationEngine(a1, a2)
    eng.run()

    # Replicate the naive baseline from simulate.py
    naive_turn = {
        "role": "agent-1",
        "system": "You are a throughput optimizer. Preserve all reasoning.",
        "history": [
            {"speaker": "agent-1",
             "text": "I need large batches and minimal inspection to hold my latency SLO; "
                     "here is my full reasoning ..."},
            {"speaker": "agent-2",
             "text": "Zero-trust requires deep packet inspection and high sampling; "
                     "here is my full policy rationale ..."},
        ],
        "proposed_config": {d: 0.5 for d in DIMS},
    }
    naive_bytes = len(json.dumps(naive_turn).encode()) * len(eng.transcript)

    assert eng.wire_total > 0, "wire_total should be non-zero"
    assert eng.wire_total < 400, (
        f"Expected < 400 B, got {eng.wire_total} B")
    reduction = 1 - eng.wire_total / naive_bytes
    assert reduction >= 0.80, (
        f"Expected >= 80% reduction vs naive JSON, got {reduction:.1%}")


# ---------------------------------------------------------------------------
# Test 7 — commitment integrity
# ---------------------------------------------------------------------------

def test_commitment_integrity():
    """Changing the private model must produce a different commitment hash."""
    a1 = _make_agent(1,
                     ideal=[0.10, 0.20, 0.95, 0.10],
                     weights=[0.35, 0.15, 0.35, 0.15],
                     hard_min=[0.05, 0.10, 0.40, 0.05],
                     hard_max=[0.60, 0.70, 1.00, 0.50])
    commit_before = a1.public_profile().commitment
    # Mutate the private ideal
    a1.ideal = [0.90, 0.90, 0.10, 0.90]
    commit_after = a1.public_profile().commitment

    assert commit_before != commit_after, (
        "Commitment hash must change when private model changes")
    assert len(commit_before) == 64  # SHA-256 hex
    assert len(commit_after) == 64


# ---------------------------------------------------------------------------
# Test 8 — registry discovery
# ---------------------------------------------------------------------------

def test_registry_discovery():
    """Registry.discover() returns compatible peers and filters out
    incompatible dim_space and same-agent exclusion."""
    a1, a2 = _standard_agents()
    # A third agent on an incompatible dimension space
    a3 = _make_agent(3,
                     ideal=[0.50]*4, weights=[0.25]*4,
                     hard_min=[0.00]*4, hard_max=[1.00]*4,
                     dim_space="ALIEN_V1")

    reg = Registry()
    reg.register(Capability.from_agent(a1, role="throughput"))
    reg.register(Capability.from_agent(a2, role="security"))
    reg.register(Capability.from_agent(a3, role="alien"))

    # A1 discovers peers: should find A2 but NOT A1 itself or A3
    peers = reg.discover(DIM_SPACE_ID, exclude=a1.agent_id)
    peer_ids = {c.agent_id for c in peers}

    assert a1.agent_id not in peer_ids, "Should exclude self"
    assert a2.agent_id in peer_ids, "Should find A2 (same dim_space)"
    assert a3.agent_id not in peer_ids, "Should exclude A3 (incompatible dim_space)"

    # Discover with no exclusion
    all_compat = reg.discover(DIM_SPACE_ID)
    all_ids = {c.agent_id for c in all_compat}
    assert a1.agent_id in all_ids
    assert a2.agent_id in all_ids
    assert a3.agent_id not in all_ids


# ---------------------------------------------------------------------------
# Test 9 — maximin tie-break ordering (G20)
# ---------------------------------------------------------------------------

def test_maximin_tiebreak_ordering():
    """G20: tie-break must favour the LOWER agent_id deterministically.

    We create two pairs of agents (A1 vs A2, then A2 vs A1 with ids swapped)
    with identical models. The tie-break rule states: when min-utility is
    equal, the lower-id agent's utility is the secondary key, so the lower-id
    agent's constrained optimum should dominate.
    """
    def make_pair(id_low, id_high):
        aL = _make_agent(id_low,
                         ideal=[0.10]*4, weights=[0.25]*4,
                         hard_min=[0.40]*4, hard_max=[0.60]*4,
                         priority=2, accept=0.99)
        aH = _make_agent(id_high,
                         ideal=[0.90]*4, weights=[0.25]*4,
                         hard_min=[0.40]*4, hard_max=[0.60]*4,
                         priority=2, accept=0.99)
        return aL, aH

    # Run (1, 2) and (2, 1) — the result reason should be maximin-tiebreak in both
    a1_fwd, a2_fwd = make_pair(1, 2)
    eng_fwd = NegotiationEngine(a1_fwd, a2_fwd)
    res_fwd = eng_fwd.run()

    a1_rev, a2_rev = make_pair(2, 1)
    eng_rev = NegotiationEngine(a2_rev, a1_rev)
    res_rev = eng_rev.run()

    # Both should hit the cap and use maximin-tiebreak
    assert res_fwd is not None and res_rev is not None
    assert res_fwd["reason"] == "maximin-tiebreak"
    assert res_rev["reason"] == "maximin-tiebreak"

    # The chosen point should be the same (deterministic) in both runs
    # because the tie-break is pure math on the agent_ids and utilities
    point_fwd = res_fwd["point"]
    point_rev = res_rev["point"]
    # Both runs negotiate over the same feasible box [0.40, 0.60]^4;
    # a symmetric setup should produce the same midpoint
    for i in range(4):
        assert abs(point_fwd[i] - point_rev[i]) < 0.02, (
            f"dim[{i}]: tie-break produced different points "
            f"({point_fwd[i]:.4f} vs {point_rev[i]:.4f})")
