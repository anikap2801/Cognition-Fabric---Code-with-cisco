"""Durable ledger storage (G3).

The Fabric ledger is the collective memory; if it only lives in RAM it vanishes
when the process dies. LedgerStore persists every block to a stdlib SQLite file
(no external dependency) and reloads it on boot, so validated insights - and the
whole ratchet - survive a dropped session or restart.

Persistence is append-only, mirroring the ledger itself: one row per block,
keyed by its index. Reload rebuilds the exact Block objects (including the
stored hash, so verify_chain() can still detect any on-disk tampering) and the
Insight objects (reconstructed via their public constructor - no coupling to
insight.py internals).
"""

from __future__ import annotations

import json
import sqlite3
from typing import List

_SCHEMA = """
CREATE TABLE IF NOT EXISTS blocks (
    idx             INTEGER PRIMARY KEY,
    prev_hash       TEXT NOT NULL,
    btype           TEXT NOT NULL,
    insight_payload TEXT,
    insight_sig     TEXT,
    target_hash     TEXT NOT NULL DEFAULT '',
    reason          TEXT NOT NULL DEFAULT '',
    meta_json       TEXT NOT NULL DEFAULT '{}',
    hash            TEXT NOT NULL
);
"""


class LedgerStore:
    """SQLite-backed append-only store for ledger blocks."""

    def __init__(self, path: str):
        self.path = path
        # check_same_thread=False so a gossip/transport thread can persist too.
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute(_SCHEMA)
        self._conn.commit()

    # ---- write ----------------------------------------------------------
    def append(self, block) -> None:
        """Persist one block (idempotent by index). Duck-typed: reads the same
        attributes a Block exposes, so no import of Block is required here."""
        payload = block.insight.payload().decode() if block.insight is not None else None
        sig = block.insight.signature if block.insight is not None else None
        self._conn.execute(
            "INSERT OR REPLACE INTO blocks "
            "(idx, prev_hash, btype, insight_payload, insight_sig, target_hash, "
            " reason, meta_json, hash) VALUES (?,?,?,?,?,?,?,?,?)",
            (block.index, block.prev_hash, block.btype, payload, sig,
             block.target_hash, block.reason, json.dumps(block.meta, sort_keys=True),
             block.hash),
        )
        self._conn.commit()

    def append_all(self, blocks) -> None:
        for b in blocks:
            self.append(b)

    def reset(self, blocks) -> None:
        """Replace all persisted blocks (used after a deterministic re-linearize)."""
        self._conn.execute("DELETE FROM blocks")
        self._conn.commit()
        self.append_all(blocks)

    # ---- read -----------------------------------------------------------
    def is_empty(self) -> bool:
        cur = self._conn.execute("SELECT COUNT(*) FROM blocks")
        return cur.fetchone()[0] == 0

    def load(self) -> List:
        """Rebuild the ordered list of Block objects. Imports are deferred to
        avoid a circular import with ledger.py at module-load time."""
        from .insight import Insight
        from .ledger import Block

        rows = self._conn.execute(
            "SELECT idx, prev_hash, btype, insight_payload, insight_sig, "
            "target_hash, reason, meta_json, hash FROM blocks ORDER BY idx ASC"
        ).fetchall()

        blocks: List[Block] = []
        for (idx, prev_hash, btype, payload, sig, target_hash,
             reason, meta_json, h) in rows:
            insight = None
            if payload is not None:
                d = json.loads(payload)
                insight = Insight(
                    context_key=d["context_key"],
                    intent=list(d["intent"]),
                    claimed_score=d["claimed_score"],
                    author_id=d["author_id"],
                    nonce=d["nonce"],
                    signature=sig or "",
                )
            blocks.append(Block(idx, prev_hash, btype, insight, target_hash,
                                reason, json.loads(meta_json), h))
        return blocks

    def close(self) -> None:
        self._conn.close()
