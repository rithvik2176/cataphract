/* Cataphract unified attack graph. All server-derived strings are escaped. */
(() => {
  "use strict";
  const S = () => window.Cataphract;
  const COLS = [["Assets", ["website", "api", "ai_app"]], ["Weaknesses", ["finding"]], ["Cloud", ["cloud_account", "ec2_instance"]], ["Attack paths", ["attack_path"]]];
  const SEVC = { critical: "var(--critical)", high: "var(--high)", medium: "var(--medium)", low: "var(--low)" };

  function svg(g) {
    const { esc } = S();
    const W = 1000, colW = W / COLS.length, rowH = 30, pos = {};
    const cols = COLS.map(([title, kinds]) => g.nodes.filter((n) => kinds.includes(n.kind)).slice(0, 18));
    const H = Math.max(160, 50 + rowH * Math.max(...cols.map((c) => c.length), 1));
    cols.forEach((c, i) => c.forEach((n, j) => { pos[n.id] = { x: i * colW + 12, y: 44 + j * rowH }; }));
    const lines = g.edges.filter((e) => pos[e.from] && pos[e.to]).map((e) => {
      const a = pos[e.from], b = pos[e.to];
      const cross = ["hosted_on", "same_host", "credential_for"].includes(e.kind);
      return `<line x1="${a.x + colW - 30}" y1="${a.y + 9}" x2="${b.x}" y2="${b.y + 9}" stroke="${cross ? "var(--seal)" : "var(--line-2)"}"
        stroke-width="${cross ? 2 : 1}" ${e.inferred ? 'stroke-dasharray="5 4"' : ""}><title>${esc(e.kind)}${e.inferred ? " (inferred)" : ""}</title></line>`;
    }).join("");
    const boxes = cols.map((c) => c.map((n) => {
      const p = pos[n.id];
      const col = SEVC[n.severity] || (n.risk >= 75 ? "var(--critical)" : n.risk >= 50 ? "var(--high)" : "var(--intaglio)");
      return `<g><rect x="${p.x}" y="${p.y}" width="${colW - 42}" height="20" rx="3" fill="var(--panel)" stroke="${col}"/>
        <text x="${p.x + 8}" y="${p.y + 14}" font-size="11" fill="var(--fg)">${esc((n.label || "").slice(0, 27) + ((n.label || "").length > 27 ? "…" : ""))}${n.risk != null ? ` · ${n.risk}` : ""}</text>
        <title>${esc(n.kind)}: ${esc(n.label)}</title></g>`;
    }).join("")).join("");
    const heads = COLS.map(([t], i) => `<text x="${i * colW + 12}" y="22" font-size="11" font-weight="700" letter-spacing=".08em" fill="var(--muted)">${t.toUpperCase()}</text>`).join("");
    return `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Attack graph">${heads}${lines}${boxes}</svg>`;
  }

  async function viewGraph() {
    const { api, esc, crumbs, sev } = S();
    crumbs("<b>Attack graph</b>");
    const view = document.getElementById("view");
    const g = await api("/api/graph");
    view.innerHTML = `
      <div style="margin-bottom:18px"><h1 class="page">Attack graph</h1>
        <div class="sub">Your web, API, cloud and AI results in one graph. Links between divisions are drawn only on hard facts (a scanned host resolving to an EC2 instance's public IP, shared host names); dashed links are inferred and say why.</div></div>
      ${g.cross_domain_enabled ? "" : '<div class="hint" style="margin-bottom:12px">Cross-domain attack paths are part of Professional. Per-division paths are shown below.</div>'}
      ${g.nodes.length ? `<div class="card"><div class="card-b" style="overflow-x:auto">${svg(g)}</div></div>` : '<div class="empty">Run a scan or a cloud assessment to build the graph.</div>'}
      <h2 style="margin:18px 0 10px">Attack paths <span class="small muted">${g.paths.length}${g.cross_domain_paths ? ` · ${g.cross_domain_paths} cross-domain` : ""}</span></h2>
      ${g.paths.map((p) => `<div class="card ap-path" style="margin-bottom:12px"><div class="card-h">${sev(p.severity)}
          <span class="ap-status ${p.status === "proven" ? "proven" : "inferred"}">${esc(p.status)}</span><h2>${esc(p.title)}</h2><div class="grow"></div>
          <span class="small mono muted">${esc((p.domains || []).join(" → "))}</span></div>
        <div class="card-b"><ol class="ap-steps">${(p.steps || []).map((s) => `<li class="ap-step ${s.proven ? "ok" : "skip"}"><span class="ap-dot">${s.proven ? "✓" : "?"}</span>
          <div><b>${esc(s.label || "")}</b>${s.domain ? ` <span class="small dim">${esc(s.domain)}</span>` : ""}${s.inferred ? ' <span class="ap-status inferred">inferred</span>' : ""}
          ${s.evidence && Object.keys(s.evidence).length ? `<details><summary class="small">Evidence</summary><pre class="code">${esc(JSON.stringify(s.evidence, null, 2))}</pre></details>` : ""}</div></li>`).join("")}</ol>
          ${p.fix_first ? `<div class="small"><b>Fix first:</b> ${esc(p.fix_first)}</div>` : ""}</div></div>`).join("") || '<div class="empty">No attack paths yet.</div>'}`;
  }

  window.CataphractGraph = { viewGraph };
})();
