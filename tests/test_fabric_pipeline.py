"""Phase 2 Fabric pipeline integration tests — Member C (G14).

Exercises the full Guardrail → Verifier → Ledger pipeline end-to-end
using the existing fabric/ modules. Member C tests them; never edits them.

Covers:
  * Ratchet reuse (fabric cache hit)
  * Poisoning blocked by Guardrail
  * Hallucination rejected by Verifier
  * Reputation decay after repeated rejections + blocklisting
  * Ledger tamper detection
  * Repair from canonical chain
  * Revoke prunes exactly one scope
  * Partition + re-sync (chaos scenario)
  * Scoped no-split-brain (two context_keys coexist)
  * SignedTrustRoot creation and verification (G6)

Run from the repo root:
    pytest tests/test_fabric_pipeline.py -v
"""

from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fabric import chaos
from fabric.accelerator import Mesh
from fabric.guardrail import Guardrail, SignedTrustRoot
from fabric.incident import CONTEXTS, scripted_stream
from fabric.node import Node


# ---------------------------------------------------------------------------
# Fixture: a fresh 4-node mesh for each test
# ---------------------------------------------------------------------------

@pytest.fixture()
def mesh() -> Mesh:
    """Fresh 4-node mesh: A1-A3 honest, A4 rogue."""
    nodes = [
        Node(1, os.urandom(16), honest=True, reputation=0.70),
        Node(2, os.urandom(16), honest=True, reputation=0.70),
        Node(3, os.urandom(16), honest=True, reputation=0.70),
        Node(4, os.urandom(16), honest=False, reputation=0.50),
    ]
    return Mesh(nodes)


@pytest.fixture()
def honest_nodes(mesh):
    return [n for n in mesh.nodes if n.honest]


# ---------------------------------------------------------------------------
# Helper: commit one real insight through the full pipeline
# ---------------------------------------------------------------------------

def _commit_first(mesh: Mesh, context_key: str, node: Node):
    """Solve context_key on node and submit the resulting insight to mesh.
    Returns (solve_result, propagation_result)."""
    inc = scripted_stream([context_key])[0]
    sr = node.solve(inc)
    assert not sr.reused, "Expected a fresh solve (no cache hit yet)"
    ins = node.make_insight(context_key, sr.intent, sr.score, nonce=f"fixture-{context_key}")
    pr = mesh.submit(ins)
    return sr, pr


# ---------------------------------------------------------------------------
# Test 1 — Ratchet reuse
# ---------------------------------------------------------------------------

def test_ratchet_reuse(mesh, honest_nodes):
    """After one accepted insight, subsequent solves on the same context reuse
    the cache (0 negotiation rounds)."""
    node = honest_nodes[0]
    sr_first, pr_first = _commit_first(mesh, "ddos_spike", node)
    assert pr_first.accepted, f"First commit should succeed: {pr_first.reason}"

    # Now solve on a different node — should get a cache hit
    other_node = honest_nodes[1]
    # Sync its replica
    other_node.ledger.sync_from(mesh.log)
    inc = scripted_stream(["ddos_spike"])[0]
    sr_reuse = other_node.solve(inc)

    assert sr_reuse.reused is True, "Expected fabric-reuse hit after first commit"
    assert sr_reuse.rounds == 0


# ---------------------------------------------------------------------------
# Test 2 — Poisoning blocked by Guardrail
# ---------------------------------------------------------------------------

def test_poisoning_blocked_by_guardrail(mesh):
    """A policy-violating insight (encryption disabled) is blocked at the
    Guardrail stage before reaching the Verifier."""
    rogue = mesh.by_id[4]
    poison = chaos.poisoned_insight(rogue, "ddos_spike", nonce="poison-test")
    pr = mesh.submit(poison)

    assert not pr.accepted
    assert pr.stage == "guardrail", (
        f"Expected guardrail block, got stage={pr.stage}")
    assert pr.guardrail is not None
    assert not pr.guardrail.ok


# ---------------------------------------------------------------------------
# Test 3 — Hallucination rejected by Verifier
# ---------------------------------------------------------------------------

def test_hallucination_blocked_by_verifier(mesh, honest_nodes):
    """An inflated-score insight passes the Guardrail but is rejected by
    the Verifier (claimed score far above the re-derived truth)."""
    # First commit a real insight so we have a known good intent to inflate
    node = honest_nodes[0]
    _commit_first(mesh, "ddos_spike", node)

    rogue = mesh.by_id[4]
    ddos_cached = mesh.log.lookup("ddos_spike")
    assert ddos_cached is not None

    halluc = chaos.hallucinated_insight(
        rogue, "ddos_spike", ddos_cached.intent, nonce="halluc-test"
    )
    pr = mesh.submit(halluc)

    assert not pr.accepted
    assert pr.stage == "verifier", (
        f"Expected verifier rejection, got stage={pr.stage}")


# ---------------------------------------------------------------------------
# Test 4 — Reputation decay and blocklisting
# ---------------------------------------------------------------------------

def test_reputation_decay_after_rejection(mesh):
    """Repeated guardrail rejections should push the rogue node's reputation
    to or below BLOCKLIST_AT (0.10) and add it to the blocklist."""
    from fabric.accelerator import BLOCKLIST_AT, PENALTY

    rogue = mesh.by_id[4]
    initial_rep = rogue.reputation

    # How many bad submissions until we hit the blocklist?
    needed = int((initial_rep - BLOCKLIST_AT) / PENALTY) + 2

    for i in range(needed):
        poison = chaos.poisoned_insight(rogue, "ddos_spike", nonce=f"rep-test-{i}")
        mesh.submit(poison)

    assert rogue.reputation <= BLOCKLIST_AT or rogue.id in mesh.guardrail.blocklist, (
        f"Rogue node rep={rogue.reputation:.3f} should be <= {BLOCKLIST_AT} "
        f"or blocklisted (blocklist={mesh.guardrail.blocklist})")


# ---------------------------------------------------------------------------
# Test 5 — Ledger tamper detection
# ---------------------------------------------------------------------------

def test_ledger_tamper_detected(mesh, honest_nodes):
    """chaos.tamper_replica() mutates a block in-place; verify_chain() on
    that replica must return (False, bad_index, reason)."""
    node = honest_nodes[0]
    _commit_first(mesh, "latency_breach", node)

    target = mesh.by_id[3]  # A3 has a replica with that block
    tamper_msg = chaos.tamper_replica(target, block_index=1)
    assert "tampered" in tamper_msg.lower()

    ok, bad_idx, reason = target.ledger.verify_chain()
    assert not ok, "Tampered replica should fail verify_chain()"
    assert bad_idx is not None
    assert "mismatch" in reason.lower() or "tampered" in reason.lower()


# ---------------------------------------------------------------------------
# Test 6 — Repair from canonical chain
# ---------------------------------------------------------------------------

def test_repair_from_canonical(mesh, honest_nodes):
    """mesh.repair(node) restores a tampered replica from the canonical chain."""
    node = honest_nodes[0]
    _commit_first(mesh, "latency_breach", node)

    target = mesh.by_id[3]
    chaos.tamper_replica(target, block_index=1)
    ok_before, _, _ = target.ledger.verify_chain()
    assert not ok_before

    repaired = mesh.repair(target)
    ok_after, _, _ = target.ledger.verify_chain()

    assert repaired is True
    assert ok_after is True


# ---------------------------------------------------------------------------
# Test 7 — Revoke prunes exactly one scope
# ---------------------------------------------------------------------------

def test_revoke_prunes_exactly_one_scope(mesh, honest_nodes):
    """Revoking one insight's hash removes only that scope from the
    materialized cache; all other scopes survive."""
    node = honest_nodes[0]

    # Commit two different contexts
    _commit_first(mesh, "ddos_spike", node)
    _commit_first(mesh, "latency_breach", honest_nodes[1])

    before_cache = mesh.log.rebuild_cache()
    assert "ddos_spike" in before_cache
    assert "latency_breach" in before_cache
    before_count = len(before_cache)

    ddos_hash = mesh.log.lookup("ddos_spike").content_hash()
    mesh.revoke(ddos_hash, reason="test revocation")

    after_cache = mesh.log.rebuild_cache()
    assert len(after_cache) == before_count - 1, (
        "Revocation should prune exactly one scope")
    assert "ddos_spike" not in after_cache, "ddos_spike scope should be gone"
    assert "latency_breach" in after_cache, "latency_breach scope must survive"


# ---------------------------------------------------------------------------
# Test 8 — Partition + re-sync
# ---------------------------------------------------------------------------

def test_partition_resync(mesh, honest_nodes):
    """A partitioned node misses a committed insight; after heal it catches up."""
    victim = mesh.by_id[2]
    chaos.partition(victim)

    # A1 commits while A2 is offline
    solver = mesh.by_id[1]
    _commit_first(mesh, "normal_ops", solver)

    stale_h = victim.ledger.height()
    canon_h = mesh.log.height()
    assert stale_h < canon_h, "Victim should be stale while partitioned"

    # Heal and re-sync
    msg, gained = chaos.heal(mesh, victim)
    assert gained >= 1, "Victim should gain at least one block on re-sync"
    assert victim.ledger.height() == mesh.log.height(), (
        "After resync victim height should match canonical")


# ---------------------------------------------------------------------------
# Test 9 — Scoped no-split-brain
# ---------------------------------------------------------------------------

def test_scoped_no_split_brain(mesh, honest_nodes):
    """Two different context_keys produce independent cache entries that
    never overwrite each other (no split-brain across scopes)."""
    node = honest_nodes[0]
    _commit_first(mesh, "ddos_spike", node)
    _commit_first(mesh, "compliance_audit", honest_nodes[1])

    cache = mesh.log.rebuild_cache()
    assert "ddos_spike" in cache
    assert "compliance_audit" in cache

    # The intents for the two scopes must differ (they're from different models)
    ddos_intent = cache["ddos_spike"].intent
    comp_intent = cache["compliance_audit"].intent
    # Different contexts have different negotiation outcomes
    assert ddos_intent != comp_intent, (
        "Two different contexts must produce different intents")


# ---------------------------------------------------------------------------
# Test 10 — SignedTrustRoot (G6)
# ---------------------------------------------------------------------------

def test_signed_trust_root():
    """SignedTrustRoot.create() produces a verifiable root; tampering with
    the specs breaks verify()."""
    authority_key = b"member-c-test-authority-key-1234"
    specs = {
        "ddos_spike": {"inspection_depth": 0.50, "encryption": 0.45},
        "compliance_audit": {"encryption": 0.55, "inspection_depth": 0.35},
    }
    root = SignedTrustRoot.create(authority_key, specs)

    # Correct key → verify
    assert root.verify(authority_key) is True

    # Wrong key → fail
    assert root.verify(b"wrong-key") is False

    # policy_min() returns the signed floor for known context
    floors = root.policy_min("ddos_spike")
    assert floors["inspection_depth"] == 0.50
    assert floors["encryption"] == 0.45

    # Tamper with the spec in-place: verify should now fail
    root.specs["ddos_spike"]["encryption"] = 0.00
    assert root.verify(authority_key) is False

    # Bootstrap from local policy
    root2 = SignedTrustRoot.from_local_policy(authority_key)
    assert root2.verify(authority_key) is True
    for ctx_key in CONTEXTS:
        floors2 = root2.policy_min(ctx_key)
        for dim, val in CONTEXTS[ctx_key].policy_min.items():
            assert abs(floors2[dim] - val) < 1e-9


# ---------------------------------------------------------------------------
# Test 11 — G9 drift feedback on reuse: auto-REVOKE stale memory
# ---------------------------------------------------------------------------

def test_review_reuse_revokes_stale_insight(mesh, honest_nodes):
    """A measured reuse outcome far below the verified score auto-revokes the
    insight (so it stops being reused) and down-weights its author."""
    node = honest_nodes[0]
    _commit_first(mesh, "ddos_spike", node)
    author = mesh.by_id[node.id]
    rep_before = author.reputation
    assert mesh.log.lookup("ddos_spike") is not None

    blk = mesh.review_reuse("ddos_spike", observed_score=0.0)
    assert blk is not None, "a drifted (0.0) reuse outcome must auto-revoke"
    assert mesh.log.lookup("ddos_spike") is None, "revoked scope must not be reusable"
    assert author.reputation < rep_before, "stale author should be down-weighted"


def test_review_reuse_keeps_healthy_insight(mesh, honest_nodes):
    """A reuse outcome matching the verified score keeps the insight."""
    node = honest_nodes[0]
    _commit_first(mesh, "latency_breach", node)
    verified = mesh.current_best("latency_breach")

    blk = mesh.review_reuse("latency_breach", observed_score=verified)
    assert blk is None, "a healthy reuse outcome must not revoke"
    assert mesh.log.lookup("latency_breach") is not None


def test_review_reuse_unknown_context_is_noop(mesh):
    assert mesh.review_reuse("nonexistent_ctx", observed_score=0.0) is None


def test_accept_records_drift_meta(mesh, honest_nodes):
    """Accepted blocks record the verifier's drift signal for later audit (G9)."""
    node = honest_nodes[0]
    _, pr = _commit_first(mesh, "ddos_spike", node)
    assert pr.accepted and pr.block is not None
    assert "drift" in pr.block.meta
