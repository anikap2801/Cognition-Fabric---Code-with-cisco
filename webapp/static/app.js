"use strict";

// ---- tiny fetch helpers ---------------------------------------------------
async function getState() {
  const r = await fetch("/api/state", { cache: "no-store" });
  return r.json();
}
async function post(path, body) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  return r.json();
}

let STATE = null;
let AUTO = null;
let selectsReady = false;

function el(id) { return document.getElementById(id); }

// ---- render: KPIs ---------------------------------------------------------
function renderKpis(s) {
  const m = s.metrics, c = s.counts;
  const reps = s.nodes.map(n =>
    `A${n.id}=${n.reputation.toFixed(2)}${n.blocklisted ? "*" : ""}`).join("  ");
  const cards = [
    ["Incidents", `${m.incidents}`, ""],
    ["Reuse rate", `${m.reuse_rate}%`, `${m.reuse} exact / ${m.approx} approx`],
    ["Rounds saved", `${m.saved_rounds}`, `${m.saved_bytes} B wire saved`],
    ["Ledger height", `${c.height}`, `${c.live_insights} live &middot; ${c.revoked} revoked`],
    ["Reputations", `<span style="font-size:14px" class="mono">${reps}</span>`, "* = blocklisted"],
  ];
  el("kpis").innerHTML = cards.map(([t, k, sub]) =>
    `<div class="kpi"><div class="t">${t}</div><div class="k">${k}` +
    `${sub ? ` <small>${sub}</small>` : ""}</div></div>`).join("");
}

// ---- render: mesh graph (inline SVG) --------------------------------------
function nodeColor(n) {
  if (n.blocklisted) return "var(--bad)";
  if (!n.integrity_ok) return "var(--bad)";
  if (!n.online) return "var(--mut)";
  if (!n.honest) return "var(--warn)";
  return "var(--acc)";
}
function renderMesh(s) {
  const W = 420, H = 360, cx = W / 2, cy = H / 2 - 8, R = 118;
  const nodes = s.nodes, N = nodes.length;
  const pos = {};
  nodes.forEach((n, i) => {
    const a = -Math.PI / 2 + (2 * Math.PI * i) / N;
    pos[n.id] = { x: cx + R * Math.cos(a), y: cy + R * Math.sin(a) };
  });

  let svg = "";
  // edges
  s.edges.forEach(([a, b]) => {
    const p = pos[a], q = pos[b];
    if (p && q) svg += `<line x1="${p.x}" y1="${p.y}" x2="${q.x}" y2="${q.y}"
      stroke="var(--line)" stroke-width="2"/>`;
  });
  // nodes
  nodes.forEach(n => {
    const p = pos[n.id], col = nodeColor(n);
    const repW = Math.max(4, Math.round(46 * n.reputation));
    const badge = n.blocklisted ? "BLOCKED"
      : (!n.integrity_ok ? "TAMPER"
        : (!n.online ? "OFFLINE" : (n.honest ? "honest" : "rogue")));
    svg += `<g>
      <circle cx="${p.x}" cy="${p.y}" r="26" fill="var(--card2)"
        stroke="${col}" stroke-width="3" ${n.online ? "" : 'stroke-dasharray="4 3"'}/>
      <text x="${p.x}" y="${p.y - 2}" text-anchor="middle" fill="var(--ink)"
        font-size="15" font-weight="700">A${n.id}</text>
      <text x="${p.x}" y="${p.y + 12}" text-anchor="middle" fill="var(--mut)"
        font-size="8">${badge}</text>
      <rect x="${p.x - 23}" y="${p.y + 30}" width="46" height="6" rx="3"
        fill="var(--line)"/>
      <rect x="${p.x - 23}" y="${p.y + 30}" width="${repW}" height="6" rx="3"
        fill="${col}"/>
      <text x="${p.x}" y="${p.y + 50}" text-anchor="middle" fill="var(--mut)"
        font-size="9">rep ${n.reputation.toFixed(2)}</text>
    </g>`;
  });
  el("mesh-svg").innerHTML = svg;
  el("mesh-legend").innerHTML =
    `<span><i style="background:var(--acc)"></i>honest</span>
     <span><i style="background:var(--warn)"></i>rogue</span>
     <span><i style="background:var(--mut)"></i>offline (dashed)</span>
     <span><i style="background:var(--bad)"></i>tampered / blocklisted</span>
     <span>edges = reachable peers</span>`;
}

// ---- render: event feed ---------------------------------------------------
function badgeClass(b) {
  if (b.startsWith("FRESH")) return "b-fresh";
  if (b.startsWith("REUSE")) return "b-reuse";
  if (b.startsWith("APPROX")) return "b-approx";
  if (b.startsWith("BLOCKED")) return "b-blocked";
  if (b === "REVOKE") return "b-revoke";
  if (b === "PARTITION" || b === "TAMPER") return "b-warn";
  if (b === "HEAL" || b === "REPAIR" || b === "KEEP") return "b-ok";
  return "b-mut";
}
function esc(t) {
  return String(t).replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
}
function renderEvents(s) {
  el("event-list").innerHTML = s.events.map(e => {
    const who = e.node ? `A${e.node}` : "system";
    return `<li><span class="badge ${badgeClass(e.badge)}">${esc(e.badge)}</span>
      <span class="ev-txt">${esc(e.text)}<br><span class="who">${who}` +
      `${e.context ? " &middot; " + esc(e.context) : ""}</span></span></li>`;
  }).join("");
}

// ---- render: ledger -------------------------------------------------------
function renderLedger(s) {
  el("ledger").innerHTML = s.blocks.map(b => {
    let cls = "genesis", label = "GENESIS", sub = b.hash;
    if (b.btype === "ACCEPT") {
      cls = "accept"; label = `#${b.index} ${esc(b.context)}`;
      sub = `A${b.author} &middot; ${b.hash}`;
    } else if (b.btype === "REVOKE") {
      cls = "revoke"; label = `#${b.index} REVOKE`;
      sub = `&rarr;${esc(b.target || "")}`;
    }
    return `<div class="blk ${cls}"><div>${label}</div>
      <div class="bh mono">${sub}</div></div>`;
  }).join("");
}

// ---- render: scopes -------------------------------------------------------
function renderScopes(s) {
  if (!s.scopes.length) { el("scopes").innerHTML = `<span class="pt">(empty)</span>`; return; }
  el("scopes").innerHTML = s.scopes.map(sc => {
    const conf = s.conflicts[sc.context];
    const pill = conf ? `<span class="pill warn">${conf} live</span>`
      : `<span class="pill ok">1</span>`;
    return `<div class="scope"><span class="ctx">${esc(sc.context)}</span>
      <span class="pt mono">[${sc.intent.join(", ")}]</span>${pill}</div>`;
  }).join("");
}

// ---- render: similarity heatmap ------------------------------------------
function heat(v) {
  // map 0..1 -> transparent..accent
  const a = Math.max(0, Math.min(1, v));
  return `background:rgba(77,163,255,${(a * a * 0.75).toFixed(3)})`;
}
function renderSim(s) {
  const keys = s.contexts;
  let html = `<table><thead><tr><th></th>` +
    keys.map(k => `<th>${esc(k.slice(0, 6))}</th>`).join("") + `</tr></thead><tbody>`;
  keys.forEach(row => {
    html += `<tr><th>${esc(row.slice(0, 8))}</th>`;
    keys.forEach(col => {
      const v = (s.similarity[row] || {})[col];
      html += (v === undefined)
        ? `<td class="mono">-</td>`
        : `<td class="mono" style="${heat(v)}">${v.toFixed(2)}</td>`;
    });
    html += `</tr>`;
  });
  el("sim").innerHTML = html + `</tbody></table>`;
}

// ---- populate selects once ------------------------------------------------
function fillSelects(s) {
  if (selectsReady) return;
  el("sel-node").innerHTML = s.nodes.map(n =>
    `<option value="${n.id}">A${n.id} (${n.role})</option>`).join("");
  el("sel-ctx").innerHTML = s.contexts.map(c =>
    `<option value="${c}">${c}</option>`).join("");
  // sensible defaults: partition A2, target scope ddos_spike
  if (s.nodes.some(n => n.id === 2)) el("sel-node").value = "2";
  selectsReady = true;
}

// ---- master render --------------------------------------------------------
function render(s) {
  STATE = s;
  fillSelects(s);
  renderKpis(s);
  renderMesh(s);
  renderEvents(s);
  renderLedger(s);
  renderScopes(s);
  renderSim(s);
}

// ---- controls -------------------------------------------------------------
const nodeId = () => parseInt(el("sel-node").value || "2", 10);
const ctx = () => el("sel-ctx").value || "ddos_spike";

function wire() {
  el("btn-step").onclick = async () => render(await post("/api/step", { n: 1 }));
  el("btn-step5").onclick = async () => render(await post("/api/step", { n: 5 }));
  el("btn-reset").onclick = async () => { stopAuto(); render(await post("/api/reset", {})); };

  el("btn-poison").onclick = async () => render(await post("/api/action", { type: "poison", context: ctx() }));
  el("btn-halluc").onclick = async () => render(await post("/api/action", { type: "hallucinate", context: ctx() }));

  el("btn-partition").onclick = async () => render(await post("/api/action", { type: "partition", node_id: nodeId() }));
  el("btn-heal").onclick = async () => render(await post("/api/action", { type: "heal", node_id: nodeId() }));
  el("btn-tamper").onclick = async () => render(await post("/api/action", { type: "tamper", node_id: nodeId() }));
  el("btn-repair").onclick = async () => render(await post("/api/action", { type: "repair", node_id: nodeId() }));

  el("btn-revoke").onclick = async () => render(await post("/api/action", { type: "revoke", context: ctx() }));
  el("btn-drift").onclick = async () => render(await post("/api/action", { type: "drift", context: ctx() }));

  el("btn-auto").onclick = toggleAuto;
}

function toggleAuto() {
  const b = el("btn-auto");
  if (AUTO) { stopAuto(); return; }
  b.classList.add("active"); b.textContent = "Stop";
  AUTO = setInterval(async () => render(await post("/api/step", { n: 1 })), 1100);
}
function stopAuto() {
  if (AUTO) { clearInterval(AUTO); AUTO = null; }
  const b = el("btn-auto"); b.classList.remove("active"); b.textContent = "Auto-play";
}

// ---- boot -----------------------------------------------------------------
(async function () {
  wire();
  render(await getState());
})();
