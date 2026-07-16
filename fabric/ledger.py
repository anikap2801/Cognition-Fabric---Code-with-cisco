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
from .store import LedgerStore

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
    """A single node's replica of the Fabric log.

    If ``path`` is given, the chain is durable: it is loaded from the SQLite
    store on boot (so memory survives a restart) and every appended block is
    persisted. Without a path the ledger is purely in-memory (used by node
    replicas that reconstruct their state via replication)."""

    def __init__(self, path: Optional[str] = None):
        self.store: Optional[LedgerStore] = LedgerStore(path) if path else None
        if self.store is not None and not self.store.is_empty():
            self.blocks: List[Block] = self.store.load()
        else:
            g = Block(0, "0" * 64, GENESIS).seal()
            self.blocks = [g]
            if self.store is not None:
                self.store.append(g)

    # ---- head / append --------------------------------------------------
    @property
    def head(self) -> Block:
        return self.blocks[-1]

    def append_accept(self, insight: Insight, meta: Optional[dict] = None) -> Block:
        b = Block(len(self.blocks), self.head.hash, ACCEPT,
                  insight=insight, meta=meta or {}).seal()
        self.blocks.append(b)
        if self.store is not None:
            self.store.append(b)
        return b

    def append_revoke(self, target_hash: str, reason: str) -> Block:
        b = Block(len(self.blocks), self.head.hash, REVOKE,
                  target_hash=target_hash, reason=reason).seal()
        self.blocks.append(b)
        if self.store is not None:
            self.store.append(b)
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

    # ---- per-scope consistency (G12) -----------------------------------
    def live_insights_by_scope(self) -> Dict[str, List[Insight]]:
        """All non-revoked insights grouped by context_key."""
        revoked = self.revoked_hashes()
        out: Dict[str, List[Insight]] = {}
        for b in self.blocks:
            if b.btype != ACCEPT or b.insight is None:
                continue
            if b.insight.content_hash() in revoked:
                continue
            out.setdefault(b.insight.context_key, []).append(b.insight)
        return out

    def scope_view(self, context_key: str) -> dict:
        """Deterministic resolution for one scope: the winning insight plus any
        shadowed (superseded) ones. Winner = highest verified score, ties broken
        by content hash - identical on every converged replica, so divergent
        same-scope fixes never split-brain; the losers are simply shadowed."""
        winner = self.lookup(context_key)
        live = self.live_insights_by_scope().get(context_key, [])
        wh = winner.content_hash() if winner is not None else None
        shadowed = [i for i in live if i.content_hash() != wh]
        return {"winner": winner, "shadowed": shadowed, "count": len(live)}

    def scope_conflicts(self) -> Dict[str, int]:
        """Scopes currently holding more than one live insight (divergent fixes
        that the deterministic policy is resolving)."""
        return {k: len(v) for k, v in self.live_insights_by_scope().items()
                if len(v) > 1}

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

    # ---- event set + deterministic linearization (G2) ------------------
    def _events(self) -> Dict[str, dict]:
        """The ledger content as a grow-only set of events (a CRDT G-Set),
        keyed by content so it is order-independent. ACCEPTs key on the
        insight content hash; REVOKEs on their target+reason. Two replicas that
        have observed the same events have identical event sets."""
        ev: Dict[str, dict] = {}
        for b in self.blocks:
            if b.btype == ACCEPT and b.insight is not None:
                ev[b.insight.content_hash()] = {
                    "kind": ACCEPT, "insight": b.insight, "meta": dict(b.meta)}
            elif b.btype == REVOKE:
                ev[f"revoke:{b.target_hash}:{b.reason}"] = {
                    "kind": REVOKE, "target_hash": b.target_hash, "reason": b.reason}
        return ev

    @staticmethod
    def _order_key(item: Tuple[str, dict]):
        """Deterministic total order over events: ACCEPTs (by content hash)
        first, then REVOKEs. Any replica with the same event set therefore
        rebuilds a byte-identical chain - this IS the fork-choice rule."""
        _, e = item
        if e["kind"] == ACCEPT:
            return (0, e["insight"].content_hash())
        return (1, e["target_hash"], e["reason"])

    def _canonical_blocks(self, events: Dict[str, dict]) -> List[Block]:
        blocks: List[Block] = [Block(0, "0" * 64, GENESIS).seal()]
        for _, e in sorted(events.items(), key=self._order_key):
            prev = blocks[-1].hash
            if e["kind"] == ACCEPT:
                b = Block(len(blocks), prev, ACCEPT,
                          insight=copy.deepcopy(e["insight"]), meta=dict(e["meta"]))
            else:
                b = Block(len(blocks), prev, REVOKE,
                          target_hash=e["target_hash"], reason=e["reason"])
            blocks.append(b.seal())
        return blocks

    def merge(self, other: "Ledger") -> int:
        """Anti-entropy merge: union this replica's events with the other's and
        re-linearize deterministically. Returns the number of NEW events gained.

        Because the result depends only on the event SET (not arrival order),
        repeated/one-off merges converge - concurrent writes on different nodes,
        equal-length forks, and out-of-order delivery all resolve to the same
        chain. Replaces the old 'longest valid chain wins' heuristic."""
        combined = self._events()
        gained = 0
        for k, v in other._events().items():
            if k not in combined:
                combined[k] = v
                gained += 1
        # Always (re)linearize so any two merged replicas are byte-identical.
        self.blocks = self._canonical_blocks(combined)
        if self.store is not None:
            self.store.reset(self.blocks)
        return gained

    def sync_from(self, other: "Ledger") -> int:
        """Catch up from another (valid) replica by anti-entropy merge. Returns
        the number of new events gained (0 if already up to date). This is how a
        partitioned node reconciles after rejoining - convergence by event set,
        not by chain length."""
        ok, _, _ = other.verify_chain()
        if not ok:
            return 0
        return self.merge(other)

    def adopt(self, other: "Ledger"):
        """Unconditionally replace this chain with a known-good replica. Used to
        REPAIR a corrupted/tampered replica from a valid one."""
        self._copy_from(other)

    def counts(self) -> Dict[str, int]:
        acc = sum(1 for b in self.blocks if b.btype == ACCEPT)
        rev = sum(1 for b in self.blocks if b.btype == REVOKE)
        return {"height": self.height(), "accepted": acc, "revoked": rev,
                "live_insights": len(self.rebuild_cache())}
