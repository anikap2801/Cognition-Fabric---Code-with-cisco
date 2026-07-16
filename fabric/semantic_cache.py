"""Semantic / approximate reuse cache (G8) — Member C.

Sits *on top of* the existing Ledger's public API (rebuild_cache / lookup).
Does NOT touch ledger.py internals; strictly downstream consumption.

When no exact context_key hit exists in the Fabric, the SemanticCache
searches for the closest cached insight by cosine similarity of their
intent vectors.  A match is only returned if similarity >= threshold.

This is the "approximate reuse" story: if the current incident looks
very similar to a previously solved one, we can reuse that solution
as a warm start instead of triggering a full new negotiation.

Usage::

    from fabric.semantic_cache import SemanticCache

    sc = SemanticCache(mesh.log, threshold=0.90)
    result = sc.lookup("ddos_spike")
    if result:
        matched_key, insight, similarity = result
        print(f"Reusing '{matched_key}' (sim={similarity:.3f})")
    else:
        # Fall back to full negotiation
        ...
"""

from __future__ import annotations

import math
from typing import Dict, List, Optional, Tuple

try:
    from fabric.insight import Insight
    from fabric.ledger import Ledger
except ImportError:  # allow running from inside repo root
    from insight import Insight  # type: ignore
    from ledger import Ledger    # type: ignore


# ---------------------------------------------------------------------------
# Vector maths (pure stdlib — no numpy required)
# ---------------------------------------------------------------------------

def _dot(a: List[float], b: List[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


def _norm(v: List[float]) -> float:
    return math.sqrt(sum(x * x for x in v))


def cosine_similarity(a: List[float], b: List[float]) -> float:
    """Cosine similarity in [0, 1] between two non-negative intent vectors.

    Returns 0.0 if either vector is the zero vector (undefined cosine).
    """
    if len(a) != len(b):
        return 0.0
    na, nb = _norm(a), _norm(b)
    if na < 1e-12 or nb < 1e-12:
        return 0.0
    return max(0.0, min(1.0, _dot(a, b) / (na * nb)))


# ---------------------------------------------------------------------------
# SemanticCache
# ---------------------------------------------------------------------------

class SemanticCache:
    """Approximate-reuse layer over the Fabric Ledger.

    Parameters
    ----------
    ledger:
        The canonical :class:`~fabric.ledger.Ledger` (or any node replica).
        The cache snapshot is rebuilt each call to :meth:`lookup` so it
        always reflects the latest committed state.
    threshold:
        Cosine similarity floor in (0, 1].  Only matches at or above this
        value are returned.  A higher threshold means stricter matching
        (less false reuse); the default 0.90 is a good operating point.
    """

    def __init__(self, ledger: "Ledger", threshold: float = 0.90) -> None:
        if not 0.0 < threshold <= 1.0:
            raise ValueError(f"threshold must be in (0, 1], got {threshold}")
        self.ledger = ledger
        self.threshold = threshold

    # ---- public API -------------------------------------------------------

    def lookup(
        self, context_key: str
    ) -> Optional[Tuple[str, "Insight", float]]:
        """Return the best approximate match for *context_key*.

        Algorithm:
        1. Try an exact key hit first (similarity == 1.0).
        2. Scan all cached insights and compute cosine similarity between
           each cached intent and the **policy target vector** for the
           requested context (the midpoint of the two agents' ideals).
        3. Return the highest-similarity match at or above *threshold*.

        Returns
        -------
        ``(matched_key, insight, similarity)`` if a match is found,
        ``None`` otherwise.
        """
        cache: Dict[str, "Insight"] = self.ledger.rebuild_cache()

        # 1. Exact match
        if context_key in cache:
            return (context_key, cache[context_key], 1.0)

        # 2. No exact match — compare intent vectors
        query_vec = self._query_vector(context_key)
        if query_vec is None or not cache:
            return None

        best_sim = -1.0
        best_key: Optional[str] = None
        best_ins: Optional["Insight"] = None

        for key, ins in cache.items():
            sim = cosine_similarity(query_vec, ins.intent)
            if sim > best_sim:
                best_sim = sim
                best_key = key
                best_ins = ins

        if best_sim >= self.threshold and best_key is not None:
            return (best_key, best_ins, round(best_sim, 4))
        return None

    def all_similarities(
        self, context_key: str
    ) -> List[Tuple[str, float]]:
        """Return ``[(cached_key, similarity), ...]`` sorted descending.

        Useful for diagnostics and dashboard display (G15).
        """
        cache: Dict[str, "Insight"] = self.ledger.rebuild_cache()
        query_vec = self._query_vector(context_key)
        results: List[Tuple[str, float]] = []
        if query_vec is None:
            return results
        for key, ins in cache.items():
            sim = cosine_similarity(query_vec, ins.intent)
            results.append((key, round(sim, 4)))
        return sorted(results, key=lambda t: t[1], reverse=True)

    # ---- internal helpers -------------------------------------------------

    def _query_vector(self, context_key: str) -> Optional[List[float]]:
        """Derive a representative intent vector for an unseen context_key.

        We use the midpoint of the two agents' ideal points in that context
        (clamped to [0, 1]) as the query vector.  This is a pure function
        of the public ContextSpec, so it never touches private models.

        Returns None if the context_key is not in the CONTEXTS registry.
        """
        try:
            from fabric.incident import CONTEXTS
        except ImportError:
            from incident import CONTEXTS  # type: ignore

        if context_key not in CONTEXTS:
            return None

        # Build both agents (use dummy IDs 0, 1 — we only need their ideals)
        spec = CONTEXTS[context_key]
        a, b = spec.build_models(0, 1)
        mid = [round((a.ideal[i] + b.ideal[i]) / 2.0, 4)
               for i in range(len(a.ideal))]
        return mid
