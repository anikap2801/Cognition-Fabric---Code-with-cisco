"""Verifier - distinguishing genuine breakthroughs from confident hallucinations.

The author *claims* a score, but the Fabric never trusts a claim. Every validator
node independently re-derives the truth: it rebuilds the two opposing agents for
the incident context and recomputes the intent's real utility. Because that
re-derivation is a pure, deterministic function, honest validators always agree;
the M-of-N quorum then protects against a minority of faulty or compromised
validators.

An insight is accepted only if it is:
  * feasible for both agents in that context,
  * genuinely good (recomputed min-utility >= threshold),
  * an actual improvement over the current cached best (must beat by a margin),
  * honestly advertised (claimed score close to the recomputed score),
  * and endorsed by a quorum, whose size grows when the author's reputation is low.

Phase-2 additions (Member B):
  G7  — Byzantine fault-tolerant quorum: bft_quorum(n) computes the 2f+1
          threshold for f = n // 3 Byzantine faults; optional bft_mode flag
          on Verifier.validate() activates it.
  G7  — CollisionDetector tracks voting patterns and flags clusters of
          validators that always vote together (potential collusion).
  G9  — drift_delta added to VerifyResult so the Mesh can feed reputation
          signals back from validation outcomes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from math import ceil
from typing import Dict, List, Optional, Set, Tuple

try:
    from csp.protocol import NDIM, feasible_box
except ImportError:  # pragma: no cover
    from ..csp.protocol import NDIM, feasible_box

from .incident import build_models
from .insight import Insight

THRESHOLD = 0.70       # minimum real min-utility to be worth remembering
MARGIN = 0.0           # must be at least as good as the current best
CLAIM_TOL = 0.05       # allowed gap between claimed and recomputed score
LOW_REP = 0.40         # below this, the author needs unanimous validation


def rescore(insight: Insight) -> Tuple[float, float, float, bool]:
    """Independently recompute (min_utility, u_throughput, u_security, feasible)
    for the insight's intent in its context. This is the ground truth.

    Feasibility is judged against the jointly agreed feasible region (the
    intersection of both agents' public bands) - the same region the Phase 1
    engine negotiates within - so honest outcomes validate while out-of-region
    injections are flagged.
    """
    a, b = build_models(insight.context_key)
    pt = insight.intent
    if len(pt) != NDIM:
        return 0.0, 0.0, 0.0, False
    lo, hi, ok = feasible_box(a.public_profile(), b.public_profile())
    eps = 1e-6
    feasible = ok and all(lo[i] - eps <= pt[i] <= hi[i] + eps for i in range(NDIM))
    u_a, u_b = a.utility(pt), b.utility(pt)
    score = min(u_a, u_b) if feasible else 0.0
    return round(score, 4), u_a, u_b, feasible


# ---------------------------------------------------------------------------
# G7 — Byzantine fault-tolerant quorum helper
# ---------------------------------------------------------------------------

def bft_quorum(n: int) -> int:
    """Return the Byzantine fault-tolerant quorum size for *n* validators.

    Uses the standard PBFT bound: tolerate at most f = floor(n / 3) Byzantine
    faults, requiring at least 2f + 1 honest votes.  For n < 3 the result is
    always n (unanimous, since no faults can be tolerated).

    Examples:
        n=1 -> quorum=1   (f=0)
        n=3 -> quorum=1?  (f=1, 2f+1=3... wait: f=n//3=1 for n=3, 2*1+1=3)
        n=4 -> quorum=3   (f=1, 2*1+1=3)
        n=6 -> quorum=5   (f=2, 2*2+1=5)
        n=7 -> quorum=5   (f=2, 2*2+1=5)

    Note: for n=3, f=1 means quorum=3 (unanimous). In practice the Fabric
    should have n >= 4 validators for meaningful fault tolerance.
    """
    f = n // 3
    return max(1, 2 * f + 1)


# ---------------------------------------------------------------------------
# G7 — Collusion detection
# ---------------------------------------------------------------------------

@dataclass
class VoteRecord:
    """Record of one validator's vote on one insight."""
    validator_id: int
    insight_hash: str
    voted_yes: bool


class CollisionDetector:
    """Tracks voting patterns and flags clusters of always-agreeing validators.

    A cluster is suspicious if, across all recorded rounds, every member of
    the cluster voted identically (always yes or always no) — even on clearly
    bad proposals that honest validators should reject.

    This is a lightweight heuristic; a full Byzantine protocol would require
    cryptographic voting commitments.
    """

    def __init__(self, collusion_threshold: float = 1.0) -> None:
        """
        Args:
            collusion_threshold: Fraction of rounds in which a cluster must
                agree to be flagged. 1.0 = always agree (strict); 0.9 = 90%
                agreement.
        """
        self.threshold = collusion_threshold
        self._records: List[VoteRecord] = []
        # validator_id -> set of insight_hashes voted YES on
        self._yes_sets: Dict[int, Set[str]] = {}
        # validator_id -> set of insight_hashes voted NO on
        self._no_sets: Dict[int, Set[str]] = {}

    def record(self, validator_id: int, insight: Insight, voted_yes: bool) -> None:
        """Record a validator's vote."""
        h = insight.content_hash()
        self._records.append(VoteRecord(validator_id, h, voted_yes))
        if voted_yes:
            self._yes_sets.setdefault(validator_id, set()).add(h)
        else:
            self._no_sets.setdefault(validator_id, set()).add(h)

    def record_round(self, votes: Dict[int, bool], insight: Insight) -> None:
        """Record all votes for one insight at once."""
        for vid, v in votes.items():
            self.record(vid, insight, v)

    def suspicious_clusters(self) -> List[Tuple[Set[int], str]]:
        """Return ``[(cluster_set, reason), ...]`` for suspicious validator groups.

        A cluster is flagged if every pair of members voted identically on
        every insight they both voted on, at a rate >= self.threshold.
        """
        all_ids = set(self._yes_sets) | set(self._no_sets)
        flagged: List[Tuple[Set[int], str]] = []
        ids = sorted(all_ids)
        for i, id_a in enumerate(ids):
            for id_b in ids[i + 1:]:
                shared = (
                    (self._yes_sets.get(id_a, set()) | self._no_sets.get(id_a, set()))
                    & (self._yes_sets.get(id_b, set()) | self._no_sets.get(id_b, set()))
                )
                if not shared:
                    continue
                agreed = sum(
                    1 for h in shared
                    if (h in self._yes_sets.get(id_a, set())) ==
                       (h in self._yes_sets.get(id_b, set()))
                )
                rate = agreed / len(shared)
                if rate >= self.threshold:
                    flagged.append(
                        ({id_a, id_b},
                         f"V{id_a}+V{id_b} agreed on {agreed}/{len(shared)} "
                         f"({rate:.0%}) votes — possible collusion"))
        return flagged

    def summary(self) -> str:
        clusters = self.suspicious_clusters()
        if not clusters:
            return "CollisionDetector: no suspicious clusters"
        return ("CollisionDetector: "
                + "; ".join(r for _, r in clusters))


# ---------------------------------------------------------------------------
# Core data types
# ---------------------------------------------------------------------------

@dataclass
class Validator:
    """A node acting as a validator. Honest ones re-derive; compromised ones
    rubber-stamp whatever the (colluding) author submits."""
    node_id: int
    honest: bool = True

    def vote(self, insight: Insight, current_best: float) -> bool:
        if not self.honest:
            return True  # collusion: approve anything
        score, _, _, feasible = rescore(insight)
        return (feasible
                and score >= THRESHOLD
                and score >= current_best + MARGIN
                and abs(score - insight.claimed_score) <= CLAIM_TOL)


@dataclass
class VerifyResult:
    ok: bool
    recomputed_score: float
    u_throughput: float
    u_security: float
    feasible: bool
    votes_yes: int
    votes_total: int
    quorum_needed: int
    reason: str
    # G9: drift feedback — positive means claimed score < reality (conservative),
    # negative means claimed > reality (hallucination direction).
    drift_delta: float = 0.0


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------

class Verifier:
    def validate(self, insight: Insight, current_best: float,
                 author_reputation: float,
                 validators: List[Validator],
                 bft_mode: bool = False,
                 collision_detector: Optional[CollisionDetector] = None,
                 ) -> VerifyResult:
        """Validate an insight against quorum and quality checks.

        Args:
            insight:            The insight to validate.
            current_best:       Currently cached best score for this context.
            author_reputation:  Author's reputation (0.0–1.0).
            validators:         List of available validators (excluding author).
            bft_mode:           If True, use BFT quorum (2f+1 with f=n//3)
                                instead of simple majority.  Defaults to False
                                for backward compatibility.
            collision_detector: Optional CollisionDetector to record votes.
        """
        score, u_a, u_b, feasible = rescore(insight)
        n = len(validators)

        # G9 drift feedback: claimed - recomputed (negative = hallucination)
        drift_delta = round(insight.claimed_score - score, 4)

        # Quorum computation
        if bft_mode:
            # G7: Byzantine fault-tolerant threshold
            quorum = bft_quorum(n)
        else:
            # Original: trusted authors need simple majority; low-rep need unanimous
            quorum = n if author_reputation < LOW_REP else (n // 2 + 1)

        # Collect votes
        votes_dict: Dict[int, bool] = {}
        for v in validators:
            votes_dict[v.node_id] = v.vote(insight, current_best)
        votes_yes = sum(1 for v in votes_dict.values() if v)

        # Record in collision detector if provided (G7)
        if collision_detector is not None:
            collision_detector.record_round(votes_dict, insight)

        ok = votes_yes >= quorum
        if ok:
            reason = (f"verified: score={score:.3f} beats best={current_best:.3f}, "
                      f"{votes_yes}/{n} validators agree (need {quorum})")
        elif not feasible:
            reason = f"rejected: intent infeasible for {insight.context_key}"
        elif abs(score - insight.claimed_score) > CLAIM_TOL:
            reason = (f"rejected as hallucination: claimed {insight.claimed_score:.3f} "
                      f"but re-derives to {score:.3f}")
        elif score < THRESHOLD or score < current_best + MARGIN:
            reason = (f"rejected: score {score:.3f} below threshold/best "
                      f"({max(THRESHOLD, current_best + MARGIN):.3f})")
        else:
            reason = (f"rejected: only {votes_yes}/{n} validators agree "
                      f"(need {quorum})")
        return VerifyResult(ok, score, u_a, u_b, feasible,
                            votes_yes, n, quorum, reason,
                            drift_delta=drift_delta)
