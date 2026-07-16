"""Cognition Fabric - end-to-end demonstration.

Run:  python -m fabric.demo    (from the repo root)

Tells one continuous story:
  1. A mesh of nodes handles a stream of enterprise incidents.
  2. The first time a context appears, agents negotiate (Phase 1) and the
     validated outcome is captured in the Fabric.
  3. When the same context recurs - even on a different node - it is reused
     instantly (the ratchet effect), and we tally the compute saved.
  4. A rogue node's poisoned and hallucinated updates are blocked without
     resetting memory.
  5. The Chaos Injector partitions, tampers, and revokes; the Fabric detects,
     repairs, and preserves integrity throughout.

The demo ends with asserts, so it doubles as a self-test.
"""

from __future__ import annotations

import os

try:
    from fabric import chaos
    from fabric.accelerator import Mesh
    from fabric.incident import CONTEXTS, scripted_stream
    from fabric.node import Node
except ImportError:  # pragma: no cover
    import chaos
    from accelerator import Mesh
    from incident import CONTEXTS, scripted_stream
    from node import Node

LINE = "=" * 72


def hr(title: str):
    print("\n" + LINE)
    print(title)
    print(LINE)


def build_mesh() -> Mesh:
    nodes = [
        Node(1, os.urandom(16), honest=True, reputation=0.70),
        Node(2, os.urandom(16), honest=True, reputation=0.70),
        Node(3, os.urandom(16), honest=True, reputation=0.70),
        Node(4, os.urandom(16), honest=False, reputation=0.50),  # rogue / compromised
    ]
    return Mesh(nodes)


def show_pipeline(pr):
    if pr.guardrail is not None:
        print(pr.guardrail.trace())
    if pr.verify is not None:
        v = pr.verify
        print(f"    verifier: re-derived score={v.recomputed_score:.3f} "
              f"(uT={v.u_throughput:.3f}, uS={v.u_security:.3f}), "
              f"votes {v.votes_yes}/{v.votes_total} need {v.quorum_needed}")
    print(f"    -> {pr.stage.upper()}: {pr.reason}")


def main():
    mesh = build_mesh()
    honest = [n for n in mesh.nodes if n.honest]

    hr("BOOT: 4-node Cognition Fabric mesh (shared genesis ledger)")
    for n in mesh.nodes:
        role = "rogue" if not n.honest else "honest"
        print(f"  node A{n.id}: {role}, reputation={n.reputation:.2f}")

    # --- Section 1: incident stream + ratchet -----------------------------
    hr("SECTION 1  Incident stream: first-solve vs reuse (the ratchet)")
    script = ["ddos_spike", "latency_breach", "ddos_spike", "compliance_audit",
              "latency_breach", "ddos_spike", "compliance_audit", "latency_breach"]
    stream = scripted_stream(script)

    baseline = {}            # context -> (rounds, wire_bytes) of its first solve
    fresh = reuses = 0
    saved_rounds = saved_bytes = 0
    spent_rounds = 0

    for i, inc in enumerate(stream):
        node = honest[i % len(honest)]
        print(f"\n  Incident #{inc.seq} [{inc.context_key}/{inc.severity}] -> node A{node.id}")
        sr = node.solve(inc)
        if sr.reused:
            reuses += 1
            r, b = baseline.get(inc.context_key, (0, 0))
            saved_rounds += r
            saved_bytes += b
            print(f"    FABRIC HIT: reused cached intent {[f'{v:.2f}' for v in sr.intent]} "
                  f"in 0 rounds (saved ~{r} rounds / {b} B of negotiation)")
            continue
        print(f"    cache miss -> negotiating... {sr.rounds} rounds, "
              f"{sr.wire_bytes} B, min-utility={sr.score:.3f}")
        spent_rounds += sr.rounds
        ins = node.make_insight(inc.context_key, sr.intent, sr.score,
                                nonce=f"{inc.seq}:{node.id}")
        pr = mesh.submit(ins)
        show_pipeline(pr)
        if pr.accepted:
            fresh += 1
            baseline[inc.context_key] = (sr.rounds, sr.wire_bytes)

    print(f"\n  Ratchet summary: {fresh} fresh solves, {reuses} reuses.")
    print(f"  Negotiation rounds actually spent: {spent_rounds}; "
          f"rounds saved by reuse: {saved_rounds}; bytes saved: {saved_bytes}.")

    # --- Section 2: scoped consistency ------------------------------------
    hr("SECTION 2  Scoped memory: context-specific fixes coexist (no split-brain)")
    cache = mesh.log.rebuild_cache()
    for key, ins in sorted(cache.items()):
        print(f"  scope[{key:16s}] -> {[f'{v:.2f}' for v in ins.intent]} "
              f"(by A{ins.author_id}, h={ins.content_hash()[:8]})")

    # --- Section 3: poisoning blocked -------------------------------------
    hr("SECTION 3  Drift & poisoning: rogue A4 attacks the Fabric")
    rogue = mesh.by_id[4]

    print("\n  (a) Poisoned update: A4 proposes ddos_spike with encryption DISABLED")
    poison = chaos.poisoned_insight(rogue, "ddos_spike", nonce="poison-1")
    pr_poison = mesh.submit(poison)
    show_pipeline(pr_poison)
    print(f"    A4 reputation now {rogue.reputation:.2f}")

    print("\n  (b) Hallucinated update: A4 reuses a valid point but inflates the score")
    ddos_cached = mesh.log.lookup("ddos_spike")
    halluc = chaos.hallucinated_insight(rogue, "ddos_spike", ddos_cached.intent,
                                        nonce="halluc-1")
    pr_halluc = mesh.submit(halluc)
    show_pipeline(pr_halluc)
    print(f"    A4 reputation now {rogue.reputation:.2f}"
          + (" (BLOCKLISTED)" if 4 in mesh.guardrail.blocklist else ""))

    ddos_after = mesh.log.lookup("ddos_spike")
    print(f"    collective memory intact: ddos_spike still "
          f"{[f'{v:.2f}' for v in ddos_after.intent]} (unchanged)")

    # --- Section 4: chaos injector ----------------------------------------
    hr("SECTION 4  Chaos Injector")

    print("\n  (a) NETWORK PARTITION + RE-SYNC")
    victim = mesh.by_id[2]
    print("   " + chaos.partition(victim))
    new_inc = scripted_stream(["normal_ops"])[0]
    solver = mesh.by_id[1]
    sr = solver.solve(new_inc)
    print(f"    while A2 is offline, A1 solves '{new_inc.context_key}' "
          f"({sr.rounds} rounds) and commits it")
    ins = solver.make_insight(new_inc.context_key, sr.intent, sr.score, nonce="chaos-normal")
    mesh.submit(ins)
    stale_h = victim.ledger.height()
    canon_h = mesh.log.height()
    print(f"    A2 replica height={stale_h} vs canonical={canon_h} (A2 is stale)")
    msg, gained = chaos.heal(mesh, victim)
    print(f"    {msg}: gained {gained} block(s), height now {victim.ledger.height()}")

    print("\n  (b) LEDGER TAMPER + REPAIR")
    target = mesh.by_id[3]
    print("   " + chaos.tamper_replica(target, block_index=1))
    integ = mesh.integrity()
    for nid, (ok, idx, reason) in sorted(integ.items()):
        flag = "OK  " if ok else "BAD "
        detail = "chain valid" if ok else f"broken at #{idx}: {reason}"
        print(f"    A{nid}: {flag}{detail}")
    repaired = mesh.repair(target)
    ok3, _, _ = target.ledger.verify_chain()
    print(f"    repaired A3 from canonical chain: {repaired}; A3 valid now: {ok3}")

    print("\n  (c) REVOKE (prune a bad insight without resetting memory)")
    before = mesh.log.counts()["live_insights"]
    ddos_hash = mesh.log.lookup("ddos_spike").content_hash()
    mesh.revoke(ddos_hash, reason="post-hoc: regression found in ddos fix")
    after_cache = mesh.log.rebuild_cache()
    after = len(after_cache)
    print(f"    revoked ddos_spike insight ({ddos_hash[:8]}); "
          f"live insights {before} -> {after}")
    print(f"    surviving scopes: {sorted(after_cache)} (memory pruned, not reset)")

    # --- Final summary ----------------------------------------------------
    hr("FINAL STATE")
    c = mesh.log.counts()
    print(f"  ledger: height={c['height']} accepted={c['accepted']} "
          f"revoked={c['revoked']} live_insights={c['live_insights']}")
    print("  reputations: " + ", ".join(f"A{n.id}={n.reputation:.2f}"
                                         + ("*" if n.id in mesh.guardrail.blocklist else "")
                                         for n in mesh.nodes))
    print("  (* = blocklisted)")

    # --- Self-test asserts ------------------------------------------------
    assert reuses > 0 and saved_rounds > 0, "ratchet effect not demonstrated"
    assert not pr_poison.accepted and pr_poison.stage == "guardrail", \
        "poisoned update should be blocked by the guardrail"
    assert not pr_halluc.accepted and pr_halluc.stage == "verifier", \
        "hallucinated update should be rejected by the verifier"
    assert ddos_after.intent == ddos_cached.intent, "memory must stay intact after attacks"
    assert gained >= 1, "partitioned node should catch up on re-sync"
    assert any(not ok for ok, _, _ in [integ[3]]), "tamper should be detected"
    assert ok3, "replica should be valid after repair"
    assert after == before - 1, "revoke should prune exactly one scope"
    assert "latency_breach" in after_cache and "compliance_audit" in after_cache, \
        "revocation must not reset unrelated memory"

    hr("ALL CHECKS PASSED - Cognition Fabric ratchet + guardrails verified")


if __name__ == "__main__":
    main()
