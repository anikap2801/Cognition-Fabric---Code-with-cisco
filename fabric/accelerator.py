"""The Accelerator + the Mesh.

The Accelerator is the propagation pipeline that turns a locally-validated
insight into shared collective memory. A candidate must clear, in order:

    Guardrail  ->  Verifier (quorum)  ->  Ledger commit  ->  broadcast

Only after all gates pass does the insight enter the canonical log and get
replicated to every online node. Rejections adjust the author's reputation and,
if it collapses, blocklist the node - so drift/poisoning is contained without
ever resetting the collective memory.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .guardrail import Guardrail, Verdict
from .insight import Insight
from .ledger import Block, Ledger
from .node import Node
from .transport import InMemoryTransport, Transport
from .verifier import Verifier, VerifyResult

REWARD = 0.05          # reputation gained on an accepted insight
PENALTY = 0.20         # reputation lost on a blocked/rejected insight
BLOCKLIST_AT = 0.10    # reputation floor that triggers blocklisting


@dataclass
class PropagationResult:
    accepted: bool
    stage: str                       # where it ended: "guardrail"/"verifier"/"committed"
    reason: str
    guardrail: Optional[Verdict] = None
    verify: Optional[VerifyResult] = None
    block: Optional[Block] = None


class Mesh:
    """Holds the nodes, the canonical ledger, and the shared guardrail/verifier."""

    def __init__(self, nodes: List[Node], path: Optional[str] = None,
                 transport: Optional[Transport] = None):
        self.nodes = nodes
        self.by_id: Dict[int, Node] = {n.id: n for n in nodes}
        self.log = Ledger(path)                   # canonical chain (durable if path)
        self.keyring = {n.id: n.secret for n in nodes}
        self.guardrail = Guardrail(self.keyring, blocklist=set())
        self.verifier = Verifier()
        # transport seam (G1): in-process by default, swappable for real sockets
        self.transport = transport or InMemoryTransport(nodes)
        # advisory per-scope locks (G12): coordinate concurrent same-scope work
        self._scope_locks: Dict[str, int] = {}
        # bring every node's replica in sync with the (possibly reloaded) chain
        self._propagate()

    # ---- reputation -----------------------------------------------------
    def _reward(self, node: Node):
        node.reputation = min(1.0, round(node.reputation + REWARD, 3))

    def _penalize(self, node: Node):
        node.reputation = max(0.0, round(node.reputation - PENALTY, 3))
        if node.reputation <= BLOCKLIST_AT:
            self.guardrail.blocklist.add(node.id)

    # ---- replication ----------------------------------------------------
    def _propagate(self) -> int:
        total = 0
        for n in self.nodes:
            if n.online:
                total += n.ledger.sync_from(self.log)
        return total

    def resync(self, node: Node) -> int:
        """Bring one (re-joined) node up to date from the canonical chain."""
        return node.ledger.sync_from(self.log)

    def gossip_round(self) -> int:
        """One round of peer-to-peer anti-entropy (G2) over the transport (G1).
        Each node merges events from every reachable peer - no central log
        required. Returns the total events propagated this round; call until it
        returns 0 to converge. Unreachable (partitioned/offline) peers are
        skipped by the transport; corrupt peers (failing verify_chain) are
        skipped so tampering does not spread."""
        total = 0
        for n in self.nodes:
            for peer_id in self.transport.peers_of(n.id):
                peer_ledger = self.transport.fetch_ledger(n.id, peer_id)
                if peer_ledger is None:
                    continue
                ok, _, _ = peer_ledger.verify_chain()
                if ok:
                    total += n.ledger.merge(peer_ledger)
        return total

    def partition(self, node: Node) -> str:
        """Simulate a network split: mark the node offline and unreachable."""
        node.online = False
        if isinstance(self.transport, InMemoryTransport):
            self.transport.partition(node.id)
        return f"network fault: node A{node.id} partitioned (unreachable)"

    def heal_partition(self, node: Node) -> int:
        """Reverse partition() and reconcile the node via anti-entropy."""
        node.online = True
        if isinstance(self.transport, InMemoryTransport):
            self.transport.heal(node.id)
        return self.resync(node)

    def converge(self, max_rounds: int = 8) -> int:
        """Gossip until no node gains a new event (or max_rounds). Returns rounds used."""
        for r in range(1, max_rounds + 1):
            if self.gossip_round() == 0:
                return r
        return max_rounds

    def repair(self, node: Node) -> bool:
        """Restore a corrupted replica from the canonical chain. Returns True if a
        repair was performed."""
        ok, _, _ = node.ledger.verify_chain()
        if ok:
            return False
        node.ledger.adopt(self.log)
        return True

    def current_best(self, context_key: str) -> float:
        cached = self.log.lookup(context_key)
        if cached is None:
            return 0.0
        # use the verified score recorded at commit time when available
        for b in reversed(self.log.blocks):
            if (b.btype == "ACCEPT" and b.insight is not None
                    and b.insight.content_hash() == cached.content_hash()):
                return float(b.meta.get("verified_score", cached.claimed_score))
        return cached.claimed_score

    # ---- the pipeline ---------------------------------------------------
    def submit(self, insight: Insight) -> PropagationResult:
        author = self.by_id.get(insight.author_id)

        # Gate 1: guardrail (policy / security / structure / provenance)
        gv = self.guardrail.check(insight)
        if not gv.ok:
            if author:
                self._penalize(author)
            return PropagationResult(False, "guardrail", gv.reason, guardrail=gv)

        # Gate 2: verifier (independent re-score + quorum)
        validators = [n.as_validator() for n in self.nodes
                      if n.online and n.id != insight.author_id]
        best = self.current_best(insight.context_key)
        author_rep = author.reputation if author else 0.0
        vr = self.verifier.validate(insight, best, author_rep, validators)
        if not vr.ok:
            if author:
                self._penalize(author)
            return PropagationResult(False, "verifier", vr.reason,
                                     guardrail=gv, verify=vr)

        # Gate 3: commit to the canonical ledger + broadcast
        block = self.log.append_accept(
            insight, meta={"verified_score": vr.recomputed_score,
                           "votes": f"{vr.votes_yes}/{vr.votes_total}"})
        if author:
            self._reward(author)
        self._propagate()
        return PropagationResult(True, "committed",
                                 f"accepted -> block #{block.index}, replicated to mesh",
                                 guardrail=gv, verify=vr, block=block)

    # ---- integrity helpers ---------------------------------------------
    def revoke(self, target_hash: str, reason: str) -> Block:
        b = self.log.append_revoke(target_hash, reason)
        self._propagate()
        return b

    def integrity(self) -> Dict[int, tuple]:
        """verify_chain() for every node replica."""
        return {n.id: n.ledger.verify_chain() for n in self.nodes}

    # ---- advisory per-scope locking (G12) ------------------------------
    def acquire_scope(self, context_key: str, node_id: int) -> bool:
        """Advisory lock so only one node does the expensive first-solve for a
        scope at a time. Advisory only: even without it, concurrent commits to
        the same scope still converge deterministically via the CRDT merge - the
        lock just avoids duplicated negotiation effort."""
        owner = self._scope_locks.get(context_key)
        if owner is None or owner == node_id:
            self._scope_locks[context_key] = node_id
            return True
        return False

    def release_scope(self, context_key: str, node_id: int) -> bool:
        if self._scope_locks.get(context_key) == node_id:
            del self._scope_locks[context_key]
            return True
        return False

    def scope_owner(self, context_key: str) -> Optional[int]:
        return self._scope_locks.get(context_key)

    def scope_conflicts(self) -> Dict[str, int]:
        """Scopes on the canonical log with more than one live insight."""
        return self.log.scope_conflicts()
