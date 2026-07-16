"""CSP handshake simulation: Agent 1 (Maximize Throughput) vs Agent 2 (Maximum
Security Inspection). Prints the full ADVERTISE -> PROPOSE/COUNTER -> COMMIT
trace, the minimum-disclosure wire view, and a payload-overhead comparison vs a
naive prompt-history exchange.

Run:  python -m csp.simulate      (from the repo root)
  or: python simulate.py          (from inside the csp/ folder)
"""

from __future__ import annotations

import json

try:
    from .protocol import DIM_SPACE_ID, DIMS, IntentModel, NegotiationEngine
    from .registry import Capability, Registry
except ImportError:  # allow running as a plain script
    from protocol import DIM_SPACE_ID, DIMS, IntentModel, NegotiationEngine
    from registry import Capability, Registry


def build_agents():
    # Dimensions: [inspection_depth, encryption, batching, sampling]
    # Agent 1 - throughput: wants low inspection/encryption, high batching,
    # low sampling. Cares most about batching + inspection cost.
    a1 = IntentModel(
        agent_id=1,
        ideal=[0.10, 0.20, 0.95, 0.10],
        weights=[0.35, 0.15, 0.35, 0.15],
        hard_min=[0.05, 0.10, 0.40, 0.05],
        hard_max=[0.60, 0.70, 1.00, 0.50],
        priority=2,
        accept=0.80,
    )
    # Agent 2 - security: wants deep inspection, strong encryption, high
    # sampling; batching is mildly undesirable. Cares most about inspection.
    a2 = IntentModel(
        agent_id=2,
        ideal=[0.90, 0.85, 0.30, 0.80],
        weights=[0.40, 0.25, 0.10, 0.25],
        hard_min=[0.40, 0.50, 0.00, 0.35],
        hard_max=[1.00, 1.00, 0.80, 1.00],
        priority=3,
        accept=0.80,
    )
    return a1, a2


def payload_comparison(engine: NegotiationEngine):
    """Contrast CSP wire bytes with a naive JSON prompt-history exchange."""
    naive_turn = {
        "role": "agent-1",
        "system": "You are a throughput optimizer. Preserve all reasoning.",
        "history": [
            {"speaker": "agent-1", "text": "I need large batches and minimal "
             "inspection to hold my latency SLO; here is my full reasoning ..."},
            {"speaker": "agent-2", "text": "Zero-trust requires deep packet "
             "inspection and high sampling; here is my full policy rationale ..."},
        ],
        "proposed_config": {d: 0.5 for d in DIMS},
    }
    naive_bytes = len(json.dumps(naive_turn).encode()) * engine.transcript.__len__()
    return engine.wire_total, naive_bytes


def main():
    a1, a2 = build_agents()

    print("=" * 68)
    print("CSP SEMANTIC HANDSHAKE  |  dim space =", DIM_SPACE_ID)
    print("dims =", DIMS)
    print("=" * 68)

    # -- STAGE 1: DISCOVERY + CAPABILITY EXCHANGE (before any negotiation) --
    reg = Registry()
    reg.register(Capability.from_agent(a1, role="throughput"))
    reg.register(Capability.from_agent(a2, role="security"))
    print("\n-- DISCOVERY + CAPABILITY EXCHANGE --")
    peers = reg.discover(a1.dim_space, exclude=a1.agent_id)
    for c in peers:
        print(f"  A{a1.agent_id}/throughput discovered A{c.agent_id}/{c.role} "
              f"on dim_space={c.dim_space} [{c.protocol_version}]")
    if not peers:
        print("  no compatible peer discovered; abort.")
        return
    partner = peers[0].endpoint

    engine = NegotiationEngine(a1, partner)
    result = engine.run()

    print("\n-- MINIMUM-DISCLOSURE WIRE VIEW (what each agent actually sends) --")
    for m, name in ((a1, "Agent1/throughput"), (a2, "Agent2/security")):
        pp = m.public_profile()
        print(f"  {name}: ranges lo={pp.lo} hi={pp.hi}")
        print(f"    commitment={pp.commitment[:24]}..  wire={len(pp.to_wire())}B "
              f"(private ideal/weights NOT sent)")

    print("\n-- NEGOTIATION TRANSCRIPT --")
    for m in engine.transcript:
        pt = "[" + ", ".join(f"{v:.2f}" for v in m.point) + "]" if m.point else ""
        util = f" u={m.utility:.3f}" if m.type in ("PROPOSE", "COUNTER", "COMMIT") else ""
        extra = f"  {m.note}" if m.note else ""
        who = f"A{m.agent_id}" if m.agent_id else "--"
        print(f"  r{m.round} {m.type:9s} {who:3s} {pt}{util}{extra}")

    print("\n-- FINAL SHARED INTENT STATE --")
    if result is None:
        print("  ABORTED: no overlapping feasible region.")
        return
    print("  " + json.dumps(result["shared_intent"], indent=2).replace("\n", "\n  "))
    print(f"  u_agent1={result['u_agent1']:.3f}  u_agent2={result['u_agent2']:.3f}"
          f"  rounds={result['rounds']}  reason={result['reason']}")
    print(f"  transcript_hash={result['transcript_hash']}")

    csp_bytes, naive_bytes = payload_comparison(engine)
    print("\n-- PAYLOAD OVERHEAD --")
    print(f"  CSP total wire      : {csp_bytes} B")
    print(f"  naive prompt-history: {naive_bytes} B")
    print(f"  reduction           : {100 * (1 - csp_bytes / naive_bytes):.1f}%")


if __name__ == "__main__":
    main()
