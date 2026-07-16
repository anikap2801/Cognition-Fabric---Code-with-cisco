"""Fabric Verifier unit tests — Member C (G14 / G7 / G9).

Tests for fabric/verifier.py (Member B's Phase-2 additions).
Member C tests these; never edits verifier.py.

Covers:
  * rescore() feasibility and scoring for a known-good intent
  * rescore() returns 0.0 / infeasible for an out-of-bounds intent
  * bft_quorum() size table (n=1,3,4,6,7)
  * CollisionDetector flags an always-agreeing validator pair
  * Verifier requires unanimous quorum for a low-reputation author

Run from the repo root:
    pytest tests/test_fabric_verifier.py -v
"""

from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fabric.incident import build_models, scripted_stream
from fabric.insight import Insight
from fabric.node import Node
from fabric.verifier import (
    LOW_REP,
    THRESHOLD,
    CollisionDetector,
    Validator,
    Verifier,
    bft_quorum,
    rescore,
)


# ---------------------------------------------------------------------------
# Helper: build a real insight from a negotiated outcome
# ---------------------------------------------------------------------------

def _real_insight(context_key: str, author_id: int = 1) -> Insight:
    """Negotiate a real outcome and wrap it as an Insight."""
    from csp.protocol import NegotiationEngine

    a, b = build_models(context_key, a_id=1, b_id=2)
    eng = NegotiationEngine(a, b)
    result = eng.run()
    assert result is not None, f"Negotiation failed for {context_key}"

    score = round(min(result["u_agent1"], result["u_agent2"]), 4)
    secret = os.urandom(16)
    ins = Insight(context_key, result["point"], score, author_id, "test-nonce")
    return ins.sign(secret)


# ---------------------------------------------------------------------------
# Test 1 — rescore feasible intent
# ---------------------------------------------------------------------------

def test_rescore_feasible():
    """A legitimately negotiated intent must rescore as feasible with
    min-utility >= THRESHOLD (0.70)."""
    ins = _real_insight("ddos_spike")
    score, u_a, u_b, feasible = rescore(ins)

    assert feasible is True, "Negotiated intent should be inside feasible region"
    assert score >= THRESHOLD, (
        f"Real negotiation result should score >= {THRESHOLD}, got {score:.4f}")
    assert 0.0 < u_a <= 1.0
    assert 0.0 < u_b <= 1.0


# ---------------------------------------------------------------------------
# Test 2 — rescore infeasible (all-zeros intent)
# ---------------------------------------------------------------------------

def test_rescore_infeasible():
    """An all-zeros intent is outside every context's feasible region;
    rescore() must return (0.0, _, _, False)."""
    ins = _real_insight("ddos_spike")
    # Override with an out-of-range point
    ins.intent = [0.0, 0.0, 0.0, 0.0]

    score, u_a, u_b, feasible = rescore(ins)

    assert feasible is False, "All-zeros intent should be infeasible"
    assert score == 0.0, "Infeasible intent should score 0.0"


# ---------------------------------------------------------------------------
# Test 3 — bft_quorum sizes
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("n,expected", [
    (1, 1),   # f=0, 2*0+1=1
    (2, 1),   # f=0, 2*0+1=1
    (3, 3),   # f=1, 2*1+1=3
    (4, 3),   # f=1, 2*1+1=3
    (6, 5),   # f=2, 2*2+1=5
    (7, 5),   # f=2, 2*2+1=5
    (9, 7),   # f=3, 2*3+1=7
])
def test_bft_quorum_sizes(n, expected):
    """bft_quorum(n) must return the correct BFT threshold."""
    assert bft_quorum(n) == expected, (
        f"bft_quorum({n}) = {bft_quorum(n)}, expected {expected}")


# ---------------------------------------------------------------------------
# Test 4 — CollisionDetector flags always-agreeing validators
# ---------------------------------------------------------------------------

def test_collision_detector_flags_cluster():
    """Two validators that always vote YES on every insight are flagged
    as a suspicious cluster."""
    detector = CollisionDetector(collusion_threshold=1.0)
    ins1 = _real_insight("ddos_spike", author_id=99)
    ins2 = _real_insight("latency_breach", author_id=99)

    # V1 and V2 always vote YES together
    detector.record(1, ins1, voted_yes=True)
    detector.record(2, ins1, voted_yes=True)
    detector.record(1, ins2, voted_yes=True)
    detector.record(2, ins2, voted_yes=True)

    # V3 disagrees on ins2 (not always agreeing with V1/V2)
    detector.record(3, ins2, voted_yes=False)

    clusters = detector.suspicious_clusters()
    cluster_ids = [ids for ids, _ in clusters]
    assert any({1, 2} == ids for ids in cluster_ids), (
        f"V1+V2 should be flagged as suspicious cluster; got {clusters}")

    # V1 and V3 should NOT be flagged (they disagree on ins2)
    assert not any({1, 3} == ids for ids in cluster_ids)


# ---------------------------------------------------------------------------
# Test 5 — Unanimous quorum for low-reputation author
# ---------------------------------------------------------------------------

def test_unanimous_for_low_rep():
    """An author with reputation below LOW_REP (0.40) requires ALL
    validators to vote yes; a simple majority is not enough."""
    # Build a real insight that honest validators will approve
    ins = _real_insight("normal_ops")
    current_best = 0.0  # no prior cached score

    # 3 honest validators: all will vote yes (real score > threshold)
    validators = [
        Validator(node_id=10, honest=True),
        Validator(node_id=11, honest=True),
        Validator(node_id=12, honest=True),
    ]
    verifier = Verifier()

    # High reputation: simple majority (≥2/3) required
    high_rep = 0.80  # above LOW_REP
    result_high = verifier.validate(ins, current_best, high_rep, validators)
    # With 3 honest validators and a real score, should be accepted
    assert result_high.ok, (
        f"High-rep author should be accepted; got: {result_high.reason}")
    # Quorum needed = 3//2+1 = 2
    assert result_high.quorum_needed == 2

    # Low reputation: needs ALL validators (unanimous)
    low_rep = LOW_REP - 0.01  # just below threshold
    result_low = verifier.validate(ins, current_best, low_rep, validators)
    # Quorum needed must be n (unanimous) = 3
    assert result_low.quorum_needed == len(validators), (
        f"Low-rep author should need {len(validators)} votes, "
        f"got quorum_needed={result_low.quorum_needed}")
