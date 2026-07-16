"""The Fabric layer: an append-only, hash-linked ledger plus a scoped,
materialized cache.

Design choices (defended in the write-up):
  * Append-only + hash chain  -> tamper-evident audit trail; nothing is ever
    mutated in place, so integrity is verifiable by replay.
  * REVOKE blocks             -> poisoned/obsolete insights are pruned by
    *appending* a revocation, never by wiping memory. The cache is rebuilt from
    the surviving log, so only the bad delta disappears (no reset to zero).
  * Scoped materialized cache -> insights are namespaced by ``context_key``.
    Fixes valid in different contexts coexist under different scopes (no
    split-brain); within one scope a deterministic (score, index) rule wins.
  * Eventual consistency      -> a node that missed blocks re-syncs by replaying
    the longer valid chain; convergence is monotonic (the ratchet only improves).
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .insight import Insight

GENESIS = "GENESIS"
ACCEPT = "ACCEPT"
REVOKE = "REVOKE"


@dataclass
class Block:
    index: int
    prev_hash: str
    btype: str
    insight: Optional[Insight] = None      # for ACCEPT
    target_hash: str = ""                   # for REVOKE: content_hash to prune
    reason: str = ""
    meta: dict = field(default_factory=dict)  # verified_score, validators, ...
    hash: str = ""

    def _body(self) -> dict:
        body = {"index": self.index, "prev_hash": self.prev_hash,
                "btype": self.btype, "target_hash": self.target_hash,
                "reason": self.reason, "meta": self.meta}
        if self.insight is not None:
            body["insight"] = self.insight.payload().decode()
            body["insight_sig"] = self.insight.signature
        return body

    def compute_hash(self) -> str:
        return hashlib.sha256(
            json.dumps(self._body(), sort_keys=True).encode()).hexdigest()

    def seal(self) -> "Block":
        self.hash = self.compute_hash()
        return self


class Ledger:
    """A single node's replica of the Fabric log."""

    def __init__(self):
        g = Block(0, "0" * 64, GENESIS).seal()
        self.blocks: List[Block] = [g]

    # ---- head / append --------------------------------------------------
    @property
    def head(self) -> Block:
        return self.blocks[-1]

    def append_accept(self, insight: Insight, meta: Optional[dict] = None) -> Block:
        b = Block(len(self.blocks), self.head.hash, ACCEPT,
                  insight=insight, meta=meta or {}).seal()
        self.blocks.append(b)
        return b

    def append_revoke(self, target_hash: str, reason: str) -> Block:
        b = Block(len(self.blocks), self.head.hash, REVOKE,
                  target_hash=target_hash, reason=reason).seal()
        self.blocks.append(b)
        return b

    # ---- integrity ------------------------------------------------------
    def verify_chain(self) -> Tuple[bool, Optional[int], str]:
        """Return (ok, first_bad_index, reason). Detects link breaks, rehash
        mismatches, and ACCEPT blocks whose insight body was tampered."""
        for i, b in enumerate(self.blocks):
            if b.hash != b.compute_hash():
                return False, i, "block hash mismatch (tampered contents)"
            if i == 0:
                if b.btype != GENESIS:
                    return False, i, "missing genesis"
                continue
            if b.prev_hash != self.blocks[i - 1].hash:
                return False, i, "broken prev_hash link"
            if b.btype == ACCEPT and b.insight is not None:
                if not b.insight.signature:
                    return False, i, "unsigned insight"
        return True, None, "chain valid"

    # ---- materialized, scoped cache ------------------------------------
    def revoked_hashes(self) -> set:
        return {b.target_hash for b in self.blocks if b.btype == REVOKE}

    def rebuild_cache(self) -> Dict[str, Insight]:
        """context_key -> best surviving insight. Best = highest verified score,
        ties broken by earliest ledger index (deterministic)."""
        revoked = self.revoked_hashes()
        best: Dict[str, Tuple[float, int, Insight]] = {}
        for b in self.blocks:
            if b.btype != ACCEPT or b.insight is None:
                continue
            if b.insight.content_hash() in revoked:
                continue
            score = float(b.meta.get("verified_score", b.insight.claimed_score))
            key = b.insight.context_key
            cand = (score, -b.index, b.insight)
            if key not in best or cand[:2] > best[key][:2]:
                best[key] = cand
        return {k: v[2] for k, v in best.items()}

    def lookup(self, context_key: str) -> Optional[Insight]:
        return self.rebuild_cache().get(context_key)

    # ---- replication / eventual consistency ----------------------------
    def height(self) -> int:
        return len(self.blocks)

    def _copy_from(self, other: "Ledger"):
        """Rebuild this block list from another replica so they stay independent.
        Insights are deep-copied so a tamper on one replica cannot corrupt another
        (or the canonical chain)."""
        self.blocks = [
            Block(b.index, b.prev_hash, b.btype,
                  copy.deepcopy(b.insight) if b.insight is not None else None,
                  b.target_hash, b.reason, dict(b.meta), b.hash)
            for b in other.blocks
        ]

    def sync_from(self, other: "Ledger") -> int:
        """Adopt the other replica's chain if it is longer and valid. Returns the
        number of blocks gained (0 if nothing changed). This is how a partitioned
        node catches up after rejoining - convergence by replay."""
        ok, _, _ = other.verify_chain()
        if ok and other.height() > self.height():
            gained = other.height() - self.height()
            self._copy_from(other)
            return gained
        return 0

    def adopt(self, other: "Ledger"):
        """Unconditionally replace this chain with a known-good replica. Used to
        REPAIR a corrupted/tampered replica from a valid one."""
        self._copy_from(other)

    def counts(self) -> Dict[str, int]:
        acc = sum(1 for b in self.blocks if b.btype == ACCEPT)
        rev = sum(1 for b in self.blocks if b.btype == REVOKE)
        return {"height": self.height(), "accepted": acc, "revoked": rev,
                "live_insights": len(self.rebuild_cache())}
