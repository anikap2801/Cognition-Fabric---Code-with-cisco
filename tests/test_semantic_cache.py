"""Semantic cache tests — Member C (G8).

Tests for fabric/semantic_cache.py.

Covers:
  * Exact context key → similarity 1.0 and correct insight returned
  * Empty ledger → None
  * High-similarity contexts → match returned above threshold
  * Low-similarity contexts (below threshold) → None
  * all_similarities() returns sorted results

Run from the repo root:
    pytest tests/test_semantic_cache.py -v
"""

from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fabric.accelerator import Mesh
from fabric.incident import scripted_stream
from fabric.ledger import Ledger
from fabric.node import Node
from fabric.semantic_cache import SemanticCache, cosine_similarity


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fresh_mesh(*context_keys: str) -> Mesh:
    """Create a 3-node mesh and commit one insight per given context_key."""
    nodes = [
        Node(1, os.urandom(16), honest=True, reputation=0.70),
        Node(2, os.urandom(16), honest=True, reputation=0.70),
        Node(3, os.urandom(16), honest=True, reputation=0.70),
    ]
    mesh = Mesh(nodes)
    for i, key in enumerate(context_keys):
        node = nodes[i % len(nodes)]
        inc = scripted_stream([key])[0]
        sr = node.solve(inc)
        ins = node.make_insight(key, sr.intent, sr.score, nonce=f"sc-test-{i}")
        pr = mesh.submit(ins)
        assert pr.accepted, f"Failed to commit {key}: {pr.reason}"
    return mesh


# ---------------------------------------------------------------------------
# Test cosine_similarity helper
# ---------------------------------------------------------------------------

def test_cosine_similarity_identical():
    assert cosine_similarity([1.0, 0.0], [1.0, 0.0]) == pytest.approx(1.0)


def test_cosine_similarity_orthogonal():
    assert cosine_similarity([1.0, 0.0], [0.0, 1.0]) == pytest.approx(0.0)


def test_cosine_similarity_zero_vector():
    """Zero vector should return 0.0 (undefined cosine)."""
    assert cosine_similarity([0.0, 0.0], [1.0, 1.0]) == pytest.approx(0.0)


# ---------------------------------------------------------------------------
# Test 1 — Exact context key → returns insight with similarity 1.0
# ---------------------------------------------------------------------------

def test_exact_key_returns_insight():
    """lookup() for a key that IS in the cache returns (key, insight, 1.0)."""
    mesh = _fresh_mesh("ddos_spike")
    sc = SemanticCache(mesh.log, threshold=0.90)

    result = sc.lookup("ddos_spike")
    assert result is not None, "Exact key should always hit"
    matched_key, insight, sim = result
    assert matched_key == "ddos_spike"
    assert sim == pytest.approx(1.0)
    assert insight.context_key == "ddos_spike"


# ---------------------------------------------------------------------------
# Test 2 — Empty ledger → None
# ---------------------------------------------------------------------------

def test_empty_ledger_returns_none():
    """With no committed insights, any lookup returns None."""
    empty_ledger = Ledger()
    sc = SemanticCache(empty_ledger, threshold=0.90)

    result = sc.lookup("ddos_spike")
    assert result is None


# ---------------------------------------------------------------------------
# Test 3 — High-similarity match returned
# ---------------------------------------------------------------------------

def test_high_similarity_match():
    """When two contexts share very similar negotiated intents (close
    operating points), the approximate match should be returned.

    We commit 'ddos_spike' and then look up 'ddos_spike' — it should
    always return itself as exact hit (sim=1.0 via exact key path).
    We also verify that with a very low threshold, any cached context
    returns *something* rather than None."""
    mesh = _fresh_mesh("ddos_spike", "latency_breach")
    sc_loose = SemanticCache(mesh.log, threshold=0.01)  # near-zero, accepts almost anything

    # 'ddos_spike' is in cache → exact match
    result = sc_loose.lookup("ddos_spike")
    assert result is not None
    assert result[0] == "ddos_spike"
    assert result[2] == pytest.approx(1.0)

    # 'latency_breach' is also in cache → exact match
    result2 = sc_loose.lookup("latency_breach")
    assert result2 is not None
    assert result2[0] == "latency_breach"

    # 'compliance_audit' not in cache → with loose threshold should find best approx
    result3 = sc_loose.lookup("compliance_audit")
    assert result3 is not None, (
        "With threshold=0.01, an approximate match should always be found "
        "as long as at least one context is cached")


# ---------------------------------------------------------------------------
# Test 4 — Below-threshold match → None
# ---------------------------------------------------------------------------

def test_below_threshold_returns_none():
    """With a threshold of 1.0 (exact-only), a key not in the cache
    returns None even if similar entries exist."""
    mesh = _fresh_mesh("ddos_spike")
    sc = SemanticCache(mesh.log, threshold=1.0)

    # 'compliance_audit' is not in the cache
    result = sc.lookup("compliance_audit")
    # With threshold=1.0, only an exact key match (sim==1.0) is accepted;
    # since compliance_audit is not cached, result must be None.
    assert result is None


# ---------------------------------------------------------------------------
# Test 5 — all_similarities() returns sorted list
# ---------------------------------------------------------------------------

def test_all_similarities_sorted():
    """all_similarities() returns all cached entries sorted by similarity
    (descending), and the exact-key entry has the highest similarity.

    Note: similarities are against the QUERY VECTOR (midpoint of the two
    agents' ideal points), not against the stored intent.  So the exact-key
    entry may not score exactly 1.0, but it should always be first (highest).
    """
    mesh = _fresh_mesh("ddos_spike", "latency_breach", "compliance_audit")
    sc = SemanticCache(mesh.log, threshold=0.80)

    sims = sc.all_similarities("ddos_spike")
    assert len(sims) == 3

    # Sorted descending
    for i in range(len(sims) - 1):
        assert sims[i][1] >= sims[i + 1][1], "Results should be sorted descending"

    # The 'ddos_spike' entry should have the highest similarity to itself
    assert sims[0][0] == "ddos_spike", (
        f"ddos_spike should rank first (most similar to its own query vector), "
        f"got {sims[0][0]} instead")
    # Similarity to itself should be very high (cosine of stored intent vs ideal midpoint)
    assert sims[0][1] >= 0.90, (
        f"ddos_spike's self-similarity should be >= 0.90, got {sims[0][1]:.4f}")


# ---------------------------------------------------------------------------
# Test 6 — Invalid threshold raises ValueError
# ---------------------------------------------------------------------------

def test_invalid_threshold_raises():
    ledger = Ledger()
    with pytest.raises(ValueError, match="threshold"):
        SemanticCache(ledger, threshold=0.0)
    with pytest.raises(ValueError, match="threshold"):
        SemanticCache(ledger, threshold=1.5)


# ---------------------------------------------------------------------------
# G8 — Node.solve() semantic reuse + re-validate-before-reuse gate
# ---------------------------------------------------------------------------

def test_revalidate_accepts_feasible_intent():
    """A genuinely negotiated intent re-validates for its own context."""
    node = Node(1, os.urandom(16))
    inc = scripted_stream(["ddos_spike"])[0]
    sr = node.solve(inc)                    # fresh negotiation, no cache
    assert not sr.reused
    score = node._revalidate("ddos_spike", sr.intent)
    assert score is not None and score >= 0.70


def test_revalidate_rejects_bad_intent():
    """Infeasible / malformed intents are rejected by the re-validate gate."""
    node = Node(1, os.urandom(16))
    assert node._revalidate("ddos_spike", [0.0, 0.0, 0.0, 0.0]) is None  # out of band
    assert node._revalidate("ddos_spike", [0.5]) is None                 # wrong NDIM
    assert node._revalidate("ddos_spike", []) is None


def test_solve_with_cache_exact_hit_unchanged():
    """Passing a semantic_cache must not change exact-reuse behaviour."""
    mesh = _fresh_mesh("ddos_spike")
    sc = SemanticCache(mesh.log, threshold=0.90)
    node = mesh.nodes[0]
    node.ledger.sync_from(mesh.log)
    inc = scripted_stream(["ddos_spike"])[0]
    sr = node.solve(inc, semantic_cache=sc)
    assert sr.reused is True and sr.source == "fabric-reuse"


def test_solve_approx_reuse_is_always_revalidated():
    """The semantic path never returns an unvalidated point: an approximate
    reuse is only taken when the borrowed intent clears the re-validate gate
    (score >= threshold); otherwise we fall back to a fresh solve."""
    mesh = _fresh_mesh("ddos_spike", "latency_breach", "compliance_audit")
    sc = SemanticCache(mesh.log, threshold=0.01)   # loose -> force the approx attempt
    fresh_node = Node(9, os.urandom(16))           # empty local ledger -> exact miss
    inc = scripted_stream(["normal_ops"])[0]       # not committed anywhere
    sr = fresh_node.solve(inc, semantic_cache=sc)
    if sr.source.startswith("fabric-reuse-approx"):
        assert sr.reused is True and sr.score >= 0.70
    else:
        assert sr.source in ("negotiated", "aborted")
