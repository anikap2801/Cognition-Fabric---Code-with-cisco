"""Autonomous Guardrail.

Every candidate insight passes the guardrail *before* it can reach the ledger.
The guardrail is deterministic and content-only (it never trusts the author's
claimed score); it enforces:

  1. Structural validity - correct dimensionality, every value in [0,1].
  2. Provenance         - a valid author signature (integrity + authenticity)
                          and the author is not on the blocklist.
  3. Compliance/policy  - the committed intent honours the context's hard
                          security floors (e.g. minimum encryption / inspection).

This is the first line of defence against both hallucinated and poisoned
updates: a proposal that would weaken security below policy is rejected at the
gate, regardless of how good the author claims it is.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

try:
    from csp.protocol import DIMS
except ImportError:  # pragma: no cover
    from ..csp.protocol import DIMS

from .incident import policy_min
from .insight import Insight


@dataclass
class Verdict:
    ok: bool
    reason: str
    checks: List[Tuple[str, bool, str]] = field(default_factory=list)

    def trace(self) -> str:
        lines = [f"    [{'PASS' if ok else 'FAIL'}] {name}: {detail}"
                 for name, ok, detail in self.checks]
        return "\n".join(lines)


class Guardrail:
    def __init__(self, keyring: Dict[int, bytes], blocklist=None):
        self.keyring = keyring
        self.blocklist = set(blocklist or [])

    def check(self, insight: Insight) -> Verdict:
        checks: List[Tuple[str, bool, str]] = []

        # 1. Structural validity ------------------------------------------
        structural_ok = (
            len(insight.intent) == len(DIMS)
            and all(isinstance(v, (int, float)) and 0.0 <= v <= 1.0
                    for v in insight.intent)
        )
        checks.append(("structural", structural_ok,
                       "intent is well-formed and in [0,1]" if structural_ok
                       else "malformed intent vector"))

        # 2. Provenance ----------------------------------------------------
        secret = self.keyring.get(insight.author_id)
        sig_ok = secret is not None and insight.verify_sig(secret)
        checks.append(("signature", sig_ok,
                       f"valid HMAC from A{insight.author_id}" if sig_ok
                       else "missing/invalid author signature"))

        not_blocked = insight.author_id not in self.blocklist
        checks.append(("blocklist", not_blocked,
                       "author in good standing" if not_blocked
                       else f"author A{insight.author_id} is blocklisted"))

        # 3. Compliance / policy floors -----------------------------------
        floors = policy_min(insight.context_key)
        as_dict = insight.as_dict()
        violations = [f"{d}={as_dict[d]:.2f}<{mn:.2f}"
                      for d, mn in floors.items() if as_dict.get(d, 0.0) < mn - 1e-9]
        compliance_ok = not violations
        checks.append(("compliance", compliance_ok,
                       f"meets floors {floors}" if compliance_ok
                       else "policy floor breach: " + ", ".join(violations)))

        ok = structural_ok and sig_ok and not_blocked and compliance_ok
        if ok:
            reason = "guardrail passed"
        else:
            failed = [name for name, passed, _ in checks if not passed]
            reason = "guardrail blocked: " + ", ".join(failed)
        return Verdict(ok, reason, checks)
