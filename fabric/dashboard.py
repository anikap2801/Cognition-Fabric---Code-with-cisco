"""Cognition Fabric - metrics dashboard + scale/latency benchmark (G15).

A dependency-free (stdlib-only) reporting layer that sits *on top of* the
Fabric's public APIs. It answers the two questions a live demo always gets:

    "Does it actually scale?"   -> :func:`benchmark` runs a large incident
                                    stream and captures latency / throughput
                                    and the compute saved by reuse.
    "Show me the state."        -> :func:`collect_metrics` + :func:`render_html`
                                    render ledger, reputation, scope and
                                    similarity metrics as a self-contained
                                    HTML page (no server, no JS deps).

Run:
    python -m fabric.dashboard              # benchmark + write fabric_dashboard.html
    python -m fabric.dashboard --no-html    # benchmark + print only (used by CI)
    python -m fabric.dashboard --n 500      # heavier scale run
"""

from __future__ import annotations

import argparse
import html
import os
import sys
import time
from dataclasses import dataclass, field
from statistics import mean
from typing import Dict, List, Optional, Tuple

try:
    from fabric.accelerator import Mesh
    from fabric.incident import CONTEXTS, scripted_stream
    from fabric.node import Node
    from fabric.semantic_cache import SemanticCache
except ImportError:  # pragma: no cover - allow running from inside fabric/
    from accelerator import Mesh
    from incident import CONTEXTS, scripted_stream
    from node import Node
    from semantic_cache import SemanticCache


# ---------------------------------------------------------------------------
# Scale / latency benchmark
# ---------------------------------------------------------------------------

@dataclass
class BenchmarkResult:
    incidents: int
    fresh: int
    exact_reuse: int
    approx_reuse: int
    total_rounds: int
    wire_bytes_negotiated: int
    wire_bytes_saved: int
    fresh_latency_ms: List[float] = field(default_factory=list)
    reuse_latency_ms: List[float] = field(default_factory=list)
    wall_seconds: float = 0.0

    # ---- derived numbers ----
    @property
    def reuse_total(self) -> int:
        return self.exact_reuse + self.approx_reuse

    @property
    def reuse_rate(self) -> float:
        return 100.0 * self.reuse_total / self.incidents if self.incidents else 0.0

    @property
    def throughput(self) -> float:
        return self.incidents / self.wall_seconds if self.wall_seconds else 0.0

    @property
    def avg_fresh_ms(self) -> float:
        return mean(self.fresh_latency_ms) if self.fresh_latency_ms else 0.0

    @property
    def avg_reuse_ms(self) -> float:
        return mean(self.reuse_latency_ms) if self.reuse_latency_ms else 0.0

    @staticmethod
    def _pctl(values: List[float], q: float) -> float:
        if not values:
            return 0.0
        s = sorted(values)
        k = min(len(s) - 1, int(round((len(s) - 1) * q)))
        return s[k]

    @property
    def p95_fresh_ms(self) -> float:
        return self._pctl(self.fresh_latency_ms, 0.95)

    @property
    def speedup(self) -> float:
        """Projected wall-time WITHOUT reuse / actual wall-time WITH reuse.

        Without reuse every incident would pay the average fresh-solve cost;
        with reuse the repeats are ~free. This is the ratchet's scale payoff."""
        if self.avg_reuse_ms <= 0 or not self.reuse_total:
            return 1.0
        projected = self.incidents * self.avg_fresh_ms
        actual = (self.fresh * self.avg_fresh_ms
                  + self.reuse_total * self.avg_reuse_ms)
        return projected / actual if actual else 1.0


def _build_honest_mesh(n_nodes: int = 3) -> Mesh:
    nodes = [Node(i + 1, os.urandom(16), honest=True, reputation=0.70)
             for i in range(n_nodes)]
    return Mesh(nodes)


def benchmark(n_incidents: int = 200, seed: int = 7,
              semantic_threshold: float = 0.90) -> Tuple[Mesh, BenchmarkResult]:
    """Run a scale stream over the known contexts and capture timing metrics.

    Returns ``(mesh, BenchmarkResult)`` so the caller can also render the
    final Fabric state. The stream deliberately repeats contexts so the
    ratchet (exact + approximate reuse) dominates as it warms up."""
    import random

    mesh = _build_honest_mesh()
    sc = SemanticCache(mesh.log, threshold=semantic_threshold)
    keys = list(CONTEXTS)
    rng = random.Random(seed)
    script = [rng.choice(keys) for _ in range(n_incidents)]
    stream = scripted_stream(script)

    res = BenchmarkResult(
        incidents=n_incidents, fresh=0, exact_reuse=0, approx_reuse=0,
        total_rounds=0, wire_bytes_negotiated=0, wire_bytes_saved=0)
    baseline: Dict[str, Tuple[int, int]] = {}  # context -> (rounds, bytes) first solve

    t0 = time.perf_counter()
    for i, inc in enumerate(stream):
        node = mesh.nodes[i % len(mesh.nodes)]
        node.ledger.sync_from(mesh.log)          # keep replica warm
        s = time.perf_counter()
        sr = node.solve(inc, semantic_cache=sc)
        dt_ms = (time.perf_counter() - s) * 1000.0

        if sr.reused:
            res.reuse_latency_ms.append(dt_ms)
            r, b = baseline.get(inc.context_key, (0, 0))
            res.wire_bytes_saved += b
            if sr.source.startswith("fabric-reuse-approx"):
                res.approx_reuse += 1
            else:
                res.exact_reuse += 1
            continue

        res.fresh_latency_ms.append(dt_ms)
        res.fresh += 1
        res.total_rounds += sr.rounds
        res.wire_bytes_negotiated += sr.wire_bytes
        ins = node.make_insight(inc.context_key, sr.intent, sr.score,
                                nonce=f"bench-{i}")
        pr = mesh.submit(ins)
        if pr.accepted:
            baseline[inc.context_key] = (sr.rounds, sr.wire_bytes)
    res.wall_seconds = time.perf_counter() - t0
    return mesh, res


# ---------------------------------------------------------------------------
# State metrics
# ---------------------------------------------------------------------------

def collect_metrics(mesh: Mesh,
                    semantic_threshold: float = 0.90) -> Dict[str, object]:
    """Snapshot the Fabric's live state for the dashboard."""
    counts = mesh.log.counts()
    cache = mesh.log.rebuild_cache()
    sc = SemanticCache(mesh.log, threshold=semantic_threshold)

    similarity_matrix: Dict[str, List[Tuple[str, float]]] = {}
    for key in CONTEXTS:
        similarity_matrix[key] = sc.all_similarities(key)

    return {
        "counts": counts,
        "scopes": {k: [round(v, 3) for v in ins.intent]
                   for k, ins in sorted(cache.items())},
        "scope_conflicts": mesh.log.scope_conflicts(),
        "nodes": [
            {"id": n.id, "honest": n.honest, "online": n.online,
             "reputation": round(n.reputation, 3),
             "blocklisted": n.id in mesh.guardrail.blocklist}
            for n in mesh.nodes
        ],
        "similarity_matrix": similarity_matrix,
    }


# ---------------------------------------------------------------------------
# HTML rendering (self-contained, no external assets)
# ---------------------------------------------------------------------------

_CSS = """
:root { --bg:#0e1116; --card:#171b22; --ink:#e6edf3; --mut:#9aa7b4;
        --acc:#4da3ff; --ok:#3fb950; --bad:#f85149; --warn:#d29922; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--ink);
       font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif; }
.wrap { max-width:1080px; margin:0 auto; padding:32px 20px 64px; }
h1 { font-size:24px; margin:0 0 4px; }
.sub { color:var(--mut); margin:0 0 24px; }
.grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:14px; }
.card { background:var(--card); border:1px solid #262c36; border-radius:12px; padding:16px; }
.card h3 { margin:0 0 10px; font-size:13px; color:var(--mut); text-transform:uppercase;
           letter-spacing:.05em; font-weight:600; }
.kpi { font-size:28px; font-weight:700; }
.kpi small { font-size:13px; color:var(--mut); font-weight:400; }
table { width:100%; border-collapse:collapse; margin-top:8px; }
th,td { text-align:left; padding:7px 10px; border-bottom:1px solid #262c36; }
th { color:var(--mut); font-weight:600; font-size:12px; text-transform:uppercase; }
td.mono, .mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
.tag { display:inline-block; padding:1px 8px; border-radius:999px; font-size:12px; }
.tag.ok { background:rgba(63,185,80,.15); color:var(--ok); }
.tag.bad { background:rgba(248,81,73,.15); color:var(--bad); }
.tag.warn { background:rgba(210,153,34,.15); color:var(--warn); }
.section { margin-top:32px; }
.bar { height:8px; border-radius:6px; background:#22303f; overflow:hidden; }
.bar > span { display:block; height:100%; background:var(--acc); }
.foot { margin-top:36px; color:var(--mut); font-size:12px; }
"""


def _kpi(label: str, value: str, sub: str = "") -> str:
    subhtml = f" <small>{html.escape(sub)}</small>" if sub else ""
    return (f'<div class="card"><h3>{html.escape(label)}</h3>'
            f'<div class="kpi">{html.escape(value)}{subhtml}</div></div>')


def render_html(mesh: Mesh, res: BenchmarkResult,
                metrics: Dict[str, object]) -> str:
    counts = metrics["counts"]  # type: ignore[index]

    kpis = "".join([
        _kpi("Incidents handled", str(res.incidents)),
        _kpi("Reuse rate", f"{res.reuse_rate:.1f}%",
             f"{res.exact_reuse} exact / {res.approx_reuse} approx"),
        _kpi("Throughput", f"{res.throughput:,.0f}", "incidents/sec"),
        _kpi("Reuse speedup", f"{res.speedup:.1f}x", "vs no-reuse"),
        _kpi("Avg fresh solve", f"{res.avg_fresh_ms:.2f} ms",
             f"p95 {res.p95_fresh_ms:.2f} ms"),
        _kpi("Avg reuse", f"{res.avg_reuse_ms:.3f} ms"),
        _kpi("Wire bytes saved", f"{res.wire_bytes_saved:,} B"),
        _kpi("Ledger height", f"{counts['height']}",  # type: ignore[index]
             f"{counts['live_insights']} live insights"),  # type: ignore[index]
    ])

    # Node table
    node_rows = ""
    for n in metrics["nodes"]:  # type: ignore[index]
        if n["blocklisted"]:
            status = '<span class="tag bad">blocklisted</span>'
        elif not n["honest"]:
            status = '<span class="tag warn">rogue</span>'
        elif n["online"]:
            status = '<span class="tag ok">online</span>'
        else:
            status = '<span class="tag warn">offline</span>'
        pct = int(n["reputation"] * 100)
        node_rows += (
            f"<tr><td class='mono'>A{n['id']}</td><td>{status}</td>"
            f"<td class='mono'>{n['reputation']:.2f}</td>"
            f"<td><div class='bar'><span style='width:{pct}%'></span></div></td></tr>")

    # Scopes
    scope_rows = ""
    conflicts = metrics["scope_conflicts"]  # type: ignore[index]
    for key, intent in metrics["scopes"].items():  # type: ignore[index]
        conf = (f'<span class="tag warn">{conflicts[key]} live</span>'
                if key in conflicts else '<span class="tag ok">1</span>')
        scope_rows += (f"<tr><td class='mono'>{html.escape(key)}</td>"
                       f"<td class='mono'>{intent}</td><td>{conf}</td></tr>")

    # Similarity matrix
    keys = list(CONTEXTS)
    matrix = metrics["similarity_matrix"]  # type: ignore[index]
    head = "".join(f"<th>{html.escape(k)}</th>" for k in keys)
    sim_rows = ""
    for row_key in keys:
        sims = dict(matrix[row_key])  # type: ignore[index]
        cells = ""
        for col_key in keys:
            v = sims.get(col_key)
            if v is None:
                cells += "<td class='mono'>-</td>"
            else:
                strong = " style='color:var(--acc);font-weight:700'" if v >= 0.90 else ""
                cells += f"<td class='mono'{strong}>{v:.3f}</td>"
        sim_rows += f"<tr><th>{html.escape(row_key)}</th>{cells}</tr>"

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cognition Fabric - Metrics Dashboard</title>
<style>{_CSS}</style></head>
<body><div class="wrap">
<h1>Cognition Fabric &mdash; Metrics Dashboard</h1>
<p class="sub">Scale run over {res.incidents} incidents &middot; {len(mesh.nodes)}-node mesh &middot; wall {res.wall_seconds*1000:.0f} ms</p>

<div class="grid">{kpis}</div>

<div class="section"><h3>Mesh nodes</h3>
<table><thead><tr><th>Node</th><th>Status</th><th>Reputation</th><th></th></tr></thead>
<tbody>{node_rows}</tbody></table></div>

<div class="section"><h3>Live scopes (materialized cache)</h3>
<table><thead><tr><th>Context</th><th>Operating point</th><th>Live insights</th></tr></thead>
<tbody>{scope_rows}</tbody></table></div>

<div class="section"><h3>Semantic similarity matrix (cosine of query vectors)</h3>
<table><thead><tr><th></th>{head}</tr></thead>
<tbody>{sim_rows}</tbody></table></div>

<p class="foot">Generated by <span class="mono">python -m fabric.dashboard</span> &middot;
Cognition Fabric G15. Cells &ge; 0.90 (blue) are approximate-reuse candidates.</p>
</div></body></html>"""


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _print_summary(res: BenchmarkResult) -> None:
    line = "=" * 64
    print(line)
    print("COGNITION FABRIC - SCALE / LATENCY BENCHMARK")
    print(line)
    print(f"  incidents handled     : {res.incidents}")
    print(f"  fresh negotiations    : {res.fresh}")
    print(f"  exact reuses          : {res.exact_reuse}")
    print(f"  approx reuses (G8)     : {res.approx_reuse}")
    print(f"  reuse rate            : {res.reuse_rate:.1f}%")
    print(f"  wall time             : {res.wall_seconds*1000:.1f} ms")
    print(f"  throughput            : {res.throughput:,.0f} incidents/sec")
    print(f"  avg fresh solve       : {res.avg_fresh_ms:.3f} ms "
          f"(p95 {res.p95_fresh_ms:.3f} ms)")
    print(f"  avg reuse             : {res.avg_reuse_ms:.4f} ms")
    print(f"  reuse speedup         : {res.speedup:.1f}x vs no-reuse")
    print(f"  wire bytes negotiated : {res.wire_bytes_negotiated:,} B")
    print(f"  wire bytes saved      : {res.wire_bytes_saved:,} B")
    print(line)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Cognition Fabric metrics dashboard (G15)")
    ap.add_argument("--n", type=int, default=200,
                    help="number of incidents in the scale run (default 200)")
    ap.add_argument("--seed", type=int, default=7, help="incident stream seed")
    ap.add_argument("--threshold", type=float, default=0.90,
                    help="semantic reuse similarity threshold (0,1]")
    ap.add_argument("--out", default="fabric_dashboard.html",
                    help="HTML output path")
    ap.add_argument("--no-html", action="store_true",
                    help="print metrics only; do not write the HTML file")
    args = ap.parse_args(argv)

    mesh, res = benchmark(args.n, seed=args.seed,
                          semantic_threshold=args.threshold)
    _print_summary(res)

    if not args.no_html:
        metrics = collect_metrics(mesh, semantic_threshold=args.threshold)
        page = render_html(mesh, res, metrics)
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(page)
        print(f"  dashboard written -> {os.path.abspath(args.out)}")

    # Self-test asserts so the dashboard doubles as a CI smoke test.
    assert res.incidents == args.n
    assert res.reuse_total > 0, "scale run should demonstrate reuse"
    return 0


if __name__ == "__main__":
    sys.exit(main())
