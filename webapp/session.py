"""DemoSession - the live, server-side state behind the web frontend.

Wraps a real :class:`fabric.accelerator.Mesh` and drives it exactly like
``fabric/demo.py`` does, but incrementally and under user control. The web
layer never touches the engine directly; it only calls :meth:`step`,
:meth:`action`, :meth:`reset`, and :meth:`snapshot` here. Every mutation is
guarded by a lock because the HTTP server is multi-threaded.

Nothing in the engine is modified - this module is a pure *consumer* of the
existing public APIs (Mesh, Node.solve, SemanticCache, chaos.*).
"""

from __future__ import annotations

import os
import threading
from typing import Dict, List, Optional

try:
    from fabric import chaos
    from fabric.accelerator import Mesh
    from fabric.incident import CONTEXTS, scripted_stream
    from fabric.node import Node
    from fabric.semantic_cache import SemanticCache
except ImportError:  # pragma: no cover - allow running from repo root
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from fabric import chaos
    from fabric.accelerator import Mesh
    from fabric.incident import CONTEXTS, scripted_stream
    from fabric.node import Node
    from fabric.semantic_cache import SemanticCache

#: Incident script that shows the ratchet: contexts repeat so reuse dominates.
DEFAULT_SCRIPT = [
    "ddos_spike", "latency_breach", "ddos_spike", "compliance_audit",
    "latency_breach", "ddos_spike", "compliance_audit", "normal_ops",
    "latency_breach", "normal_ops",
]

MAX_EVENTS = 60          # rolling event-log window kept for the UI
SEMANTIC_THRESHOLD = 0.80


class DemoSession:
    """A single interactive Fabric demo, safe to share across HTTP threads."""

    def __init__(self, script: Optional[List[str]] = None) -> None:
        self._lock = threading.RLock()
        self.script = list(script) if script else list(DEFAULT_SCRIPT)
        self._boot()

    # ---- lifecycle ------------------------------------------------------
    def _boot(self) -> None:
        self.mesh = Mesh([
            Node(1, os.urandom(16), honest=True, reputation=0.70),
            Node(2, os.urandom(16), honest=True, reputation=0.70),
            Node(3, os.urandom(16), honest=True, reputation=0.70),
            Node(4, os.urandom(16), honest=False, reputation=0.50),  # rogue
        ])
        self.sc = SemanticCache(self.mesh.log, threshold=SEMANTIC_THRESHOLD)
        self.rogue_id = next(n.id for n in self.mesh.nodes if not n.honest)

        self._cursor = 0
        self._incidents = 0
        self._action_seq = 0
        self._events: List[dict] = []

        # efficiency tallies (mirror fabric/demo.py)
        self.fresh = self.reuse = self.approx = 0
        self.saved_rounds = self.saved_bytes = self.wire_negotiated = 0
        self._baseline: Dict[str, tuple] = {}  # context -> (rounds, bytes) first solve

        self._log("system", "BOOT",
                  "4-node mesh booted (A1-A3 honest, A4 rogue)", node=None)

    def reset(self) -> dict:
        with self._lock:
            self._boot()
            return self._snapshot()

    # ---- event log helper ----------------------------------------------
    def _log(self, kind: str, badge: str, text: str,
             node: Optional[int] = None, context: str = "",
             detail: Optional[dict] = None) -> None:
        self._events.append({
            "id": len(self._events) + 1,
            "kind": kind, "badge": badge, "text": text,
            "node": node, "context": context, "detail": detail or {},
        })
        if len(self._events) > MAX_EVENTS:
            self._events = self._events[-MAX_EVENTS:]

    # ---- stepping the incident stream ----------------------------------
    def _next_incident(self):
        key = self.script[self._cursor % len(self.script)]
        self._cursor += 1
        self._incidents += 1
        inc = scripted_stream([key])[0]
        inc.seq = self._incidents
        return inc

    def _online_honest(self) -> List[Node]:
        return [n for n in self.mesh.nodes if n.honest and n.online]

    def step(self, n: int = 1) -> dict:
        """Advance the incident stream by *n* incidents."""
        with self._lock:
            n = max(1, min(int(n), 50))
            for _ in range(n):
                self._step_one()
            return self._snapshot()

    def _step_one(self) -> None:
        inc = self._next_incident()
        pool = self._online_honest() or [n for n in self.mesh.nodes if n.honest]
        node = pool[(self._incidents - 1) % len(pool)]
        if node.online:
            node.ledger.sync_from(self.mesh.log)

        sr = node.solve(inc, semantic_cache=self.sc)

        if sr.reused and sr.source.startswith("fabric-reuse-approx"):
            self.approx += 1
            r, b = self._baseline.get(inc.context_key, (0, 0))
            self.saved_rounds += r
            self.saved_bytes += b
            self._log("incident", "APPROX",
                      f"A{node.id} reused a similar context for '{inc.context_key}' "
                      f"(0 rounds, re-validated)", node=node.id, context=inc.context_key,
                      detail={"intent": [round(v, 2) for v in sr.intent],
                              "score": sr.score, "source": sr.source})
            return
        if sr.reused:
            self.reuse += 1
            r, b = self._baseline.get(inc.context_key, (0, 0))
            self.saved_rounds += r
            self.saved_bytes += b
            self._log("incident", "REUSE",
                      f"A{node.id} reused cached fix for '{inc.context_key}' "
                      f"(0 rounds, saved ~{r}r/{b}B)", node=node.id,
                      context=inc.context_key,
                      detail={"intent": [round(v, 2) for v in sr.intent],
                              "score": sr.score})
            return

        # fresh negotiation -> submit through the pipeline
        self.wire_negotiated += sr.wire_bytes
        ins = node.make_insight(inc.context_key, sr.intent, sr.score,
                                nonce=f"web-{inc.seq}-{node.id}")
        pr = self.mesh.submit(ins)
        if pr.accepted:
            self.fresh += 1
            self._baseline[inc.context_key] = (sr.rounds, sr.wire_bytes)
            self._log("incident", "FRESH",
                      f"A{node.id} negotiated '{inc.context_key}' in {sr.rounds} rounds "
                      f"({sr.wire_bytes}B) -> committed block #{pr.block.index}",
                      node=node.id, context=inc.context_key,
                      detail={"intent": [round(v, 2) for v in sr.intent],
                              "score": sr.score, "rounds": sr.rounds,
                              "wire_bytes": sr.wire_bytes})
        else:
            self._log("incident", f"BLOCKED-{pr.stage}",
                      f"A{node.id} '{inc.context_key}' rejected at {pr.stage}: {pr.reason}",
                      node=node.id, context=inc.context_key)

    # ---- interactive actions -------------------------------------------
    def action(self, kind: str, **kw) -> dict:
        with self._lock:
            handler = getattr(self, f"_act_{kind}", None)
            if handler is None:
                raise ValueError(f"unknown action: {kind}")
            handler(**kw)
            return self._snapshot()

    def _rogue(self) -> Node:
        return self.mesh.by_id[self.rogue_id]

    def _nonce(self, tag: str) -> str:
        self._action_seq += 1
        return f"{tag}-{self._action_seq}"

    def _ensure_committed(self, context: str) -> None:
        """Make sure a context has a committed insight (for hallucinate/revoke)."""
        if self.mesh.log.lookup(context) is not None:
            return
        node = (self._online_honest() or
                [n for n in self.mesh.nodes if n.honest])[0]
        node.ledger.sync_from(self.mesh.log)
        inc = scripted_stream([context])[0]
        sr = node.solve(inc)
        if not sr.reused and sr.intent:
            ins = node.make_insight(context, sr.intent, sr.score,
                                    nonce=self._nonce("seed"))
            self.mesh.submit(ins)

    def _act_poison(self, context: str = "ddos_spike", **_) -> None:
        rogue = self._rogue()
        rep_before = rogue.reputation
        ins = chaos.poisoned_insight(rogue, context, nonce=self._nonce("poison"))
        pr = self.mesh.submit(ins)
        bl = " (BLOCKLISTED)" if self.rogue_id in self.mesh.guardrail.blocklist else ""
        self._log("attack", f"BLOCKED-{pr.stage}",
                  f"A{rogue.id} poisoned '{context}' (encryption disabled) -> "
                  f"{pr.stage}: {pr.reason}. rep {rep_before:.2f}->{rogue.reputation:.2f}{bl}",
                  node=rogue.id, context=context)

    def _act_hallucinate(self, context: str = "ddos_spike", **_) -> None:
        self._ensure_committed(context)
        cached = self.mesh.log.lookup(context)
        if cached is None:
            self._log("attack", "NOOP", f"no committed '{context}' to inflate",
                      context=context)
            return
        rogue = self._rogue()
        rep_before = rogue.reputation
        ins = chaos.hallucinated_insight(rogue, context, cached.intent,
                                         nonce=self._nonce("halluc"))
        pr = self.mesh.submit(ins)
        bl = " (BLOCKLISTED)" if self.rogue_id in self.mesh.guardrail.blocklist else ""
        self._log("attack", f"BLOCKED-{pr.stage}",
                  f"A{rogue.id} hallucinated '{context}' (inflated score) -> "
                  f"{pr.stage}: {pr.reason}. rep {rep_before:.2f}->{rogue.reputation:.2f}{bl}",
                  node=rogue.id, context=context)

    def _act_partition(self, node_id: int = 2, **_) -> None:
        node = self.mesh.by_id.get(int(node_id))
        if node is None:
            return
        msg = self.mesh.partition(node)
        self._log("chaos", "PARTITION", msg, node=node.id)

    def _act_heal(self, node_id: int = 2, **_) -> None:
        node = self.mesh.by_id.get(int(node_id))
        if node is None:
            return
        gained = self.mesh.heal_partition(node)
        self._log("chaos", "HEAL",
                  f"A{node.id} rejoined and re-synced (+{gained} block(s))",
                  node=node.id)

    def _act_tamper(self, node_id: int = 3, block_index: int = 1, **_) -> None:
        node = self.mesh.by_id.get(int(node_id))
        if node is None:
            return
        idx = int(block_index)
        if idx >= node.ledger.height():
            idx = max(1, node.ledger.height() - 1)
        msg = chaos.tamper_replica(node, idx)
        self._log("chaos", "TAMPER", msg, node=node.id)

    def _act_repair(self, node_id: int = 3, **_) -> None:
        node = self.mesh.by_id.get(int(node_id))
        if node is None:
            return
        repaired = self.mesh.repair(node)
        ok, _, _ = node.ledger.verify_chain()
        self._log("chaos", "REPAIR",
                  f"A{node.id} repaired from canonical chain "
                  f"(repaired={repaired}, valid_now={ok})", node=node.id)

    def _act_revoke(self, context: str = "ddos_spike", **_) -> None:
        self._ensure_committed(context)
        cached = self.mesh.log.lookup(context)
        if cached is None:
            self._log("chaos", "NOOP", f"no live '{context}' to revoke", context=context)
            return
        blk = self.mesh.revoke(cached.content_hash(),
                               reason=f"manual revoke of '{context}' via UI")
        self._log("chaos", "REVOKE",
                  f"revoked '{context}' insight {cached.content_hash()[:8]} "
                  f"-> block #{blk.index}; memory pruned, not reset", context=context)

    def _act_drift(self, context: str = "compliance_audit", **_) -> None:
        """G9: simulate a measured reuse outcome that has drifted low."""
        self._ensure_committed(context)
        cached = self.mesh.log.lookup(context)
        if cached is None:
            self._log("chaos", "NOOP", f"no live '{context}' to review", context=context)
            return
        author = self.mesh.by_id.get(cached.author_id)
        rep_before = author.reputation if author else 0.0
        verified = self.mesh.current_best(context)
        observed = round(min(verified - 0.30, 0.40), 3)
        blk = self.mesh.review_reuse(context, observed_score=observed)
        rep_after = author.reputation if author else 0.0
        if blk is not None:
            self._log("chaos", "REVOKE",
                      f"drift on reuse: '{context}' measured {observed:.2f} vs verified "
                      f"{verified:.2f} -> auto-REVOKED block #{blk.index}; "
                      f"A{cached.author_id} rep {rep_before:.2f}->{rep_after:.2f}",
                      node=cached.author_id, context=context)
        else:
            self._log("chaos", "KEEP",
                      f"'{context}' still healthy on reuse (measured {observed:.2f})",
                      context=context)

    # ---- serialization --------------------------------------------------
    def snapshot(self) -> dict:
        with self._lock:
            return self._snapshot()

    def _snapshot(self) -> dict:
        integ = self.mesh.integrity()
        blocklist = set(self.mesh.guardrail.blocklist)
        nodes = []
        for n in self.mesh.nodes:
            ok, bad_idx, reason = integ.get(n.id, (True, None, ""))
            nodes.append({
                "id": n.id, "honest": n.honest, "online": n.online,
                "reputation": round(n.reputation, 3),
                "blocklisted": n.id in blocklist,
                "integrity_ok": ok, "integrity_reason": "" if ok else reason,
                "role": ("rogue" if not n.honest else "honest"),
            })

        # transport edges among reachable nodes (undirected, deduped)
        seen = set()
        edges = []
        for n in self.mesh.nodes:
            for peer in self.mesh.transport.peers_of(n.id):
                key = tuple(sorted((n.id, peer)))
                if key not in seen:
                    seen.add(key)
                    edges.append(list(key))

        blocks = []
        for b in self.mesh.log.blocks:
            entry = {"index": b.index, "btype": b.btype,
                     "hash": b.hash[:10], "reason": b.reason}
            if b.insight is not None:
                entry.update({
                    "context": b.insight.context_key,
                    "author": b.insight.author_id,
                    "score": round(b.insight.claimed_score, 3),
                    "drift": b.meta.get("drift"),
                    "verified": b.meta.get("verified_score"),
                })
            if b.btype == "REVOKE":
                entry["target"] = b.target_hash[:10]
            blocks.append(entry)

        cache = self.mesh.log.rebuild_cache()
        scopes = [{
            "context": k,
            "intent": [round(v, 3) for v in ins.intent],
            "author": ins.author_id,
            "hash": ins.content_hash()[:8],
        } for k, ins in sorted(cache.items())]

        keys = list(CONTEXTS)
        similarity = {row: dict(self.sc.all_similarities(row)) for row in keys}

        total = self.fresh + self.reuse + self.approx
        reuse_total = self.reuse + self.approx
        metrics = {
            "incidents": self._incidents,
            "fresh": self.fresh, "reuse": self.reuse, "approx": self.approx,
            "reuse_rate": round(100.0 * reuse_total / total, 1) if total else 0.0,
            "saved_rounds": self.saved_rounds, "saved_bytes": self.saved_bytes,
            "wire_negotiated": self.wire_negotiated,
        }

        return {
            "nodes": nodes, "edges": edges, "blocks": blocks, "scopes": scopes,
            "conflicts": self.mesh.log.scope_conflicts(),
            "counts": self.mesh.log.counts(),
            "similarity": similarity, "contexts": keys,
            "metrics": metrics, "events": list(reversed(self._events)),
            "rogue_id": self.rogue_id, "blocklist": sorted(blocklist),
        }
