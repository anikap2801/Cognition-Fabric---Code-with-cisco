"""Dynamic enterprise-incident stream.

Each incident carries a ``context_key`` that maps to a concrete pair of Phase 1
``IntentModel``s (a throughput agent vs a security agent) plus the compliance
policy that applies in that context. The same context recurring later is what
lets the Fabric demonstrate reuse (the ratchet effect); different contexts push
the feasible region in different directions, so the agents must genuinely
re-decide when a new kind of incident arrives.

The stream is deterministic given a seed so demos are reproducible.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Tuple

try:
    from csp.protocol import DIMS, IntentModel
except ImportError:  # pragma: no cover - allow running from inside repo root
    from ..csp.protocol import DIMS, IntentModel

# DIMS = ("inspection_depth", "encryption", "batching", "sampling")


@dataclass
class ContextSpec:
    """A recurring class of incident and everything needed to solve/guard it."""
    key: str
    description: str
    # Builds the (throughput_agent, security_agent) IntentModels for this context.
    build_models: Callable[[int, int], Tuple[IntentModel, IntentModel]]
    # Compliance floors the Fabric guardrail enforces for this context.
    # dim name -> minimum acceptable value in the committed intent.
    policy_min: Dict[str, float]


@dataclass
class Incident:
    seq: int
    context_key: str
    severity: str          # "low" | "medium" | "high"
    description: str


# ---------------------------------------------------------------------------
# Context registry: each key builds two opposing agents + its compliance policy
# ---------------------------------------------------------------------------
def _ddos(a_id: int, b_id: int):
    # Active volumetric attack: security must inspect hard; throughput yields but
    # still fights for batching. Security has the higher priority here.
    a = IntentModel(a_id, ideal=[0.10, 0.20, 0.95, 0.10],
                    weights=[0.35, 0.15, 0.35, 0.15],
                    hard_min=[0.05, 0.10, 0.40, 0.05],
                    hard_max=[0.70, 0.80, 1.00, 0.90],
                    priority=2, accept=0.85)
    b = IntentModel(b_id, ideal=[0.95, 0.90, 0.20, 0.90],
                    weights=[0.40, 0.20, 0.05, 0.35],
                    hard_min=[0.60, 0.50, 0.00, 0.50],
                    hard_max=[1.00, 1.00, 0.70, 1.00],
                    priority=3, accept=0.85)
    return a, b


def _compliance(a_id: int, b_id: int):
    # Regulatory audit window: encryption must be strong, inspection solid;
    # batching largely irrelevant. Security-led.
    a = IntentModel(a_id, ideal=[0.20, 0.30, 0.90, 0.20],
                    weights=[0.25, 0.20, 0.40, 0.15],
                    hard_min=[0.10, 0.30, 0.30, 0.10],
                    hard_max=[0.80, 1.00, 1.00, 0.90],
                    priority=2, accept=0.85)
    b = IntentModel(b_id, ideal=[0.70, 0.95, 0.30, 0.60],
                    weights=[0.30, 0.40, 0.10, 0.20],
                    hard_min=[0.50, 0.70, 0.00, 0.30],
                    hard_max=[1.00, 1.00, 0.80, 1.00],
                    priority=3, accept=0.85)
    return a, b


def _latency(a_id: int, b_id: int):
    # SLA breach: throughput dominates; security relaxes to a compliance floor.
    a = IntentModel(a_id, ideal=[0.05, 0.15, 0.98, 0.05],
                    weights=[0.30, 0.15, 0.45, 0.10],
                    hard_min=[0.05, 0.10, 0.50, 0.05],
                    hard_max=[0.50, 0.70, 1.00, 0.50],
                    priority=3, accept=0.85)
    b = IntentModel(b_id, ideal=[0.60, 0.60, 0.50, 0.50],
                    weights=[0.35, 0.25, 0.15, 0.25],
                    hard_min=[0.20, 0.40, 0.00, 0.20],
                    hard_max=[0.90, 1.00, 1.00, 0.90],
                    priority=2, accept=0.85)
    return a, b


def _normal(a_id: int, b_id: int):
    # Steady state: balanced goals, wide feasible region.
    a = IntentModel(a_id, ideal=[0.20, 0.30, 0.85, 0.20],
                    weights=[0.30, 0.20, 0.30, 0.20],
                    hard_min=[0.10, 0.20, 0.30, 0.10],
                    hard_max=[0.70, 0.90, 1.00, 0.80],
                    priority=2, accept=0.82)
    b = IntentModel(b_id, ideal=[0.65, 0.70, 0.40, 0.55],
                    weights=[0.30, 0.30, 0.15, 0.25],
                    hard_min=[0.30, 0.40, 0.00, 0.25],
                    hard_max=[1.00, 1.00, 0.90, 1.00],
                    priority=2, accept=0.82)
    return a, b


CONTEXTS: Dict[str, ContextSpec] = {
    "ddos_spike": ContextSpec(
        "ddos_spike", "Volumetric DDoS attack in progress", _ddos,
        policy_min={"inspection_depth": 0.50, "encryption": 0.45}),
    "compliance_audit": ContextSpec(
        "compliance_audit", "Regulatory audit window (data-in-transit)", _compliance,
        policy_min={"encryption": 0.55, "inspection_depth": 0.35}),
    "latency_breach": ContextSpec(
        "latency_breach", "Customer-facing SLA latency breach", _latency,
        policy_min={"encryption": 0.35, "inspection_depth": 0.15}),
    "normal_ops": ContextSpec(
        "normal_ops", "Steady-state background traffic", _normal,
        policy_min={"encryption": 0.35, "inspection_depth": 0.15}),
}


def build_models(context_key: str, a_id: int = 1, b_id: int = 2):
    """Return the (throughput_agent, security_agent) pair for a context."""
    return CONTEXTS[context_key].build_models(a_id, b_id)


def policy_min(context_key: str) -> Dict[str, float]:
    return dict(CONTEXTS[context_key].policy_min)


# ---------------------------------------------------------------------------
# Incident stream
# ---------------------------------------------------------------------------
_SEVERITY = {"ddos_spike": "high", "compliance_audit": "medium",
             "latency_breach": "high", "normal_ops": "low"}


def scripted_stream(script: List[str]) -> List[Incident]:
    """Turn an explicit list of context keys into a numbered incident stream."""
    out: List[Incident] = []
    for i, key in enumerate(script, start=1):
        spec = CONTEXTS[key]
        out.append(Incident(i, key, _SEVERITY.get(key, "medium"), spec.description))
    return out


def random_stream(n: int, seed: int = 7) -> List[Incident]:
    """A reproducible random stream over the known contexts."""
    rng = random.Random(seed)
    keys = list(CONTEXTS)
    return scripted_stream([rng.choice(keys) for _ in range(n)])


# ---------------------------------------------------------------------------
# G11 — Telemetry-driven incident stream
# ---------------------------------------------------------------------------

def telemetry_stream(telemetry: dict, n: int = 10, seed: int = 42) -> List[Incident]:
    """Generate an incident stream driven by live telemetry signals (G11).

    Maps monitoring signals to context keys using priority-ordered thresholds:
      1. ``packet_loss``  > 0.50  → "ddos_spike"    (highest threat)
      2. ``audit_flag``   == True → "compliance_audit"
      3. ``latency_ms``   > 200   → "latency_breach"
      4. (default)                → "normal_ops"

    Parameters
    ----------
    telemetry:
        A dict with any subset of the keys::

            {
                "packet_loss": float,   # 0.0–1.0 fraction of dropped packets
                "latency_ms":  float,   # observed P99 latency in milliseconds
                "audit_flag":  bool,    # regulatory audit window active
                "baseline":    bool,    # force normal_ops regardless
            }

        Missing keys default to non-triggering values (0.0 / False).

    n:
        Number of incidents to generate.  Each incident is sampled with
        small jitter around the dominant context determined by the telemetry,
        so the stream reflects realistic "mostly X with occasional Y" patterns.

    seed:
        RNG seed for reproducibility.

    Returns
    -------
    A list of :class:`Incident` objects, identical in shape to
    :func:`scripted_stream` output.

    Example::

        # During a DDoS event:
        stream = telemetry_stream({"packet_loss": 0.72}, n=8)
        # Produces mostly "ddos_spike" incidents
    """
    rng = random.Random(seed)

    packet_loss = float(telemetry.get("packet_loss", 0.0))
    latency_ms  = float(telemetry.get("latency_ms", 0.0))
    audit_flag  = bool(telemetry.get("audit_flag", False))
    baseline    = bool(telemetry.get("baseline", False))

    # Determine dominant context from telemetry signals (priority order)
    if baseline:
        dominant = "normal_ops"
    elif packet_loss > 0.50:
        dominant = "ddos_spike"
    elif audit_flag:
        dominant = "compliance_audit"
    elif latency_ms > 200.0:
        dominant = "latency_breach"
    else:
        dominant = "normal_ops"

    # Build a weighted distribution: dominant context gets 70% of incidents,
    # the rest are spread across the remaining contexts (realistic jitter).
    others = [k for k in CONTEXTS if k != dominant]
    script: List[str] = []
    for _ in range(n):
        if rng.random() < 0.70:
            script.append(dominant)
        else:
            script.append(rng.choice(others))

    return scripted_stream(script)
