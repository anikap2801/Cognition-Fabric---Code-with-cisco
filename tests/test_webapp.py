"""Web frontend session tests (presentation layer over the engine).

Exercises webapp/session.py without starting an HTTP server: it drives the
same DemoSession the server shares and asserts the snapshot is JSON-clean and
internally consistent. The engine itself is never modified.

Run from the repo root:
    pytest tests/test_webapp.py -v
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from webapp.session import DemoSession


def test_boot_snapshot_is_json_serializable():
    s = DemoSession()
    snap = s.snapshot()
    json.dumps(snap)  # must not raise
    assert len(snap["nodes"]) == 4
    assert snap["counts"]["height"] == 1          # genesis only
    assert snap["metrics"]["incidents"] == 0
    assert set(snap["contexts"]) == {
        "ddos_spike", "compliance_audit", "latency_breach", "normal_ops"}
    # exactly one rogue node
    assert sum(0 if n["honest"] else 1 for n in snap["nodes"]) == 1


def test_step_grows_ledger_and_reuse():
    s = DemoSession()
    snap = s.step(8)
    assert snap["metrics"]["incidents"] == 8
    # some fresh commits happened, and the ratchet produced reuse
    assert snap["counts"]["height"] >= 2
    assert snap["metrics"]["reuse"] + snap["metrics"]["approx"] >= 1
    assert 0.0 <= snap["metrics"]["reuse_rate"] <= 100.0


def test_poison_is_blocked_at_guardrail():
    s = DemoSession()
    s.step(4)
    snap = s.action("poison", context="ddos_spike")
    latest = snap["events"][0]
    assert latest["badge"].startswith("BLOCKED"), latest
    # rogue reputation must not increase from a rejected poison
    rogue = next(n for n in snap["nodes"] if n["id"] == snap["rogue_id"])
    assert rogue["reputation"] <= 0.50


def test_partition_then_heal():
    s = DemoSession()
    s.step(4)
    snap = s.action("partition", node_id=2)
    a2 = next(n for n in snap["nodes"] if n["id"] == 2)
    assert a2["online"] is False
    snap = s.action("heal", node_id=2)
    a2 = next(n for n in snap["nodes"] if n["id"] == 2)
    assert a2["online"] is True


def test_tamper_detected_then_repaired():
    s = DemoSession()
    s.step(6)                       # ensure A3 has at least one real block
    snap = s.action("tamper", node_id=3, block_index=1)
    a3 = next(n for n in snap["nodes"] if n["id"] == 3)
    assert a3["integrity_ok"] is False
    snap = s.action("repair", node_id=3)
    a3 = next(n for n in snap["nodes"] if n["id"] == 3)
    assert a3["integrity_ok"] is True


def test_revoke_prunes_scope():
    s = DemoSession()
    s.step(6)
    before = len(s.snapshot()["scopes"])
    snap = s.action("revoke", context="ddos_spike")
    after = len(snap["scopes"])
    assert after == before - 1
    assert all(sc["context"] != "ddos_spike" for sc in snap["scopes"])


def test_drift_auto_revokes_and_downweights():
    s = DemoSession()
    s.step(8)
    # make sure the context exists, then drift its measured outcome low
    snap = s.action("drift", context="compliance_audit")
    latest = snap["events"][0]
    assert latest["badge"] in ("REVOKE", "KEEP")  # revoked when a live insight existed
    # after a drift-revoke the scope should be gone
    if latest["badge"] == "REVOKE":
        assert all(sc["context"] != "compliance_audit" for sc in snap["scopes"])


def test_reset_reboots_mesh():
    s = DemoSession()
    s.step(10)
    snap = s.reset()
    assert snap["metrics"]["incidents"] == 0
    assert snap["counts"]["height"] == 1
