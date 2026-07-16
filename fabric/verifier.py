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
"""

from __future__ import annotations

from dataclasses import dataclass, field
from math import ceil
from typing import List, Optional, Tuple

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


class Verifier:
    def validate(self, insight: Insight, current_best: float,
                 author_reputation: float,
                 validators: List[Validator]) -> VerifyResult:
        score, u_a, u_b, feasible = rescore(insight)
        n = len(validators)
        # Reputation-weighted quorum: trusted authors need a simple majority;
        # low-reputation authors must clear unanimous independent validation.
        quorum = n if author_reputation < LOW_REP else (n // 2 + 1)
        votes_yes = sum(1 for v in validators if v.vote(insight, current_best))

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
                            votes_yes, n, quorum, reason)
