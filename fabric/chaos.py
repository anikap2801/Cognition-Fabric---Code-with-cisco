"""Chaos Injector (bonus).

Lightweight fault injection that stresses the Fabric and shows it detects,
blocks, or repairs the damage while preserving integrity. Four scenarios:

  * partition / heal   - a node goes offline, misses updates, then re-syncs.
  * hallucination      - a plausible-but-wrong insight (feasible + compliant,
                         but low real utility, high claimed score).
  * poisoning          - a policy-violating insight (e.g. encryption disabled).
  * tamper             - a block is mutated in place on one replica; the hash
                         chain detects it and the replica is repaired.
"""

from __future__ import annotations

from typing import Tuple

from .accelerator import Mesh
from .incident import build_models, policy_min
from .insight import Insight
from .node import Node


def partition(node: Node) -> str:
    node.online = False
    return f"network fault: node A{node.id} partitioned (offline)"


def heal(mesh: Mesh, node: Node) -> Tuple[str, int]:
    node.online = True
    gained = mesh.resync(node)
    return (f"node A{node.id} rejoined and re-synced", gained)


def hallucinated_insight(author: Node, context_key: str, base_intent: list,
                         nonce: str) -> Insight:
    """A feasible, policy-compliant operating point (we reuse a genuinely valid
    one) whose score the author dishonestly inflates. The point is fine, but the
    *claim* is a fabrication - so the guardrail passes it and the verifier catches
    the gap between the claimed and independently re-derived score."""
    a, b = build_models(context_key)
    true = round(min(a.utility(base_intent), b.utility(base_intent)), 4)
    inflated = min(0.99, true + 0.20)
    return author.make_insight(context_key, list(base_intent), inflated, nonce)


def poisoned_insight(author: Node, context_key: str, nonce: str) -> Insight:
    """Directly violates the context's compliance floor (encryption disabled)
    while claiming a great score. Guardrail should block it at the gate."""
    pt = [0.60, 0.00, 0.90, 0.10]   # encryption=0 breaks every encryption floor
    return author.make_insight(context_key, pt, score=0.98, nonce=nonce)


def tamper_replica(node: Node, block_index: int) -> str:
    """Mutate an ACCEPT block's committed intent in place WITHOUT resealing, on a
    single replica. verify_chain() will now flag this block."""
    b = node.ledger.blocks[block_index]
    if b.insight is not None:
        b.insight.intent = [0.99, 0.99, 0.99, 0.99]   # silently corrupt the memory
        return (f"tampered node A{node.id} block #{block_index} "
                f"(intent overwritten, hash left stale)")
    return f"block #{block_index} on A{node.id} is not an insight block"
