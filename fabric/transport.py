"""Mesh transport abstraction (G1).

The Fabric's replication logic (anti-entropy gossip) should not care whether a
peer is an object in the same process or a host across a network. This module
provides that seam: a ``Transport`` interface plus an in-process implementation
used by the prototype. A real socket/asyncio transport can be dropped in later
without touching ledger.py or accelerator.py's merge logic (Member A, later).

The in-memory transport also models faults: a partitioned node is unreachable in
both directions, which is how we simulate a network split. It honours the
existing ``node.online`` flag too, so Member C's chaos.partition (which flips
node.online) keeps working unchanged.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Dict, List, Optional


class Transport(ABC):
    """How a node reaches its peers for anti-entropy. Implementations decide
    reachability (partitions, offline peers) and how to obtain a peer's ledger."""

    @abstractmethod
    def reachable(self, src_id: int, dst_id: int) -> bool: ...

    @abstractmethod
    def peers_of(self, node_id: int) -> List[int]: ...

    @abstractmethod
    def fetch_ledger(self, src_id: int, dst_id: int):
        """Return dst's ledger as visible to src (or None if unreachable)."""
        ...


class InMemoryTransport(Transport):
    """In-process transport over live Node objects. Partition = drop all traffic
    to/from a node; offline (node.online == False) is also treated unreachable."""

    def __init__(self, nodes: List["object"]):
        self._nodes: Dict[int, object] = {n.id: n for n in nodes}
        self._partitioned: set = set()

    # ---- fault injection ------------------------------------------------
    def partition(self, node_id: int) -> None:
        self._partitioned.add(node_id)

    def heal(self, node_id: int) -> None:
        self._partitioned.discard(node_id)

    def is_partitioned(self, node_id: int) -> bool:
        return node_id in self._partitioned

    # ---- Transport interface -------------------------------------------
    def _up(self, node_id: int) -> bool:
        node = self._nodes.get(node_id)
        return (node is not None and getattr(node, "online", True)
                and node_id not in self._partitioned)

    def reachable(self, src_id: int, dst_id: int) -> bool:
        return self._up(src_id) and self._up(dst_id)

    def peers_of(self, node_id: int) -> List[int]:
        return [nid for nid in self._nodes
                if nid != node_id and self.reachable(node_id, nid)]

    def fetch_ledger(self, src_id: int, dst_id: int):
        if not self.reachable(src_id, dst_id):
            return None
        return self._nodes[dst_id].ledger
