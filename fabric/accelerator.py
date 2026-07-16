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

    def __init__(self, nodes: List[Node]):
        self.nodes = nodes
        self.by_id: Dict[int, Node] = {n.id: n for n in nodes}
        self.log = Ledger()                       # canonical chain
        self.keyring = {n.id: n.secret for n in nodes}
        self.guardrail = Guardrail(self.keyring, blocklist=set())
        self.verifier = Verifier()
        # keep every node's replica in sync with genesis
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
