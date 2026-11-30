/* Cataphract security posture. All server-derived strings are escaped. */
(() => {
  "use strict";
  const S = () => window.Cataphract;
  const LENS = { web: "Web", api: "API", cloud: "Cloud", ai: "AI", identity: "Identity & access" };
  const band = (v) => v == null ? "" : v >= 85 ? "good" : v >= 60 ? "fair" : "poor";

  function spark(trend) {
    const pts = trend.filter((t) => t.overall != null);
    if (pts.length < 2) return '<div class="small dim">The trend appears after scores are recorded on two or more days.</div>';
    const W = 600, H = 90;
    const xy = pts.map((t, i) => `${(i / (pts.length - 1)) * (W - 10) + 5},${H - 5 - (t.overall / 100) * (H - 10)}`).join(" ");
    return `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Posture trend"><polyline points="${xy}" fill="none" stroke="var(--intaglio)" stroke-width="2"/>
      <text x="5" y="${H - 2}" font-size="10" fill="var(--muted)">${S().esc(pts[0].day)}</text>
      <text x="${W - 5}" y="${H - 2}" font-size="10" fill="var(--muted)" text-anchor="end">${S().esc(pts[pts.length - 1].day)}</text></svg>`;
  }

  async function viewPosture() {
    const { api, esc, crumbs } = S();
    crumbs("<b>Security posture</b>");
    const view = document.getElementById("view");
    const p = await api("/api/posture");
    const num = (v) => v == null ? "—" : Math.round(v);
    view.innerHTML = `
      <div class="row" style="margin-bottom:4px"><div class="grow"></div><a class="btn" href="/api/reports/executive?fmt=html" title="Professional and Enterprise">Download executive summary</a></div>
      <div style="margin-bottom:18px"><h1 class="page">Security posture</h1>
        <div class="sub">Computed from the latest assessment of every asset. Re-running scans does not change it; fixing (and verifying) issues does.</div></div>
      <div class="kpis" style="grid-template-columns:1.4fr repeat(5,1fr)">
        <div class="card kpi"><div class="l">Overall</div><div class="v posture ${band(p.overall)}" style="font-size:40px">${num(p.overall)}</div></div>
        ${Object.entries(LENS).map(([k, l]) => `<div class="card kpi" title="${p.assets_counted[k]} asset(s)"><div class="l">${esc(l)}</div>
          <div class="v posture ${band(p.lenses[k])}">${num(p.lenses[k])}</div><div class="small dim">${p.assets_counted[k] ? `${p.assets_counted[k]} asset(s)` : "not assessed"}</div></div>`).join("")}
      </div>
      <div class="grid g-2" style="align-items:start;margin-top:4px">
        <div class="card"><div class="card-h"><h2>Trend</h2><span class="small muted">last 90 days</span></div><div class="card-b">${spark(p.trend || [])}</div></div>
        <div class="card"><div class="card-h"><h2>Now</h2></div><div class="card-b" style="display:grid;gap:8px">
          <div class="row"><span class="grow">Critical issues unresolved</span><b>${p.critical_unresolved}</b></div>
          <div class="row"><span class="grow">New in monitoring (7 days)</span><b>${p.new_last_7d}</b></div>
          <div class="row"><span class="grow">Fixed in monitoring (30 days)</span><b>${p.fixed_last_30d}</b></div>
          <div class="row"><span class="grow">Fixes verified on the live target</span><b>${p.verified_fixed}</b></div></div></div>
      </div>
      <details class="card" style="margin-top:16px"><summary class="card-b small"><b>How the score is calculated</b></summary><div class="card-b small" style="padding-top:0">
        <p>For each open finding in the latest assessment of each asset: risk = severity weight × exploitability × confidence × exposure
        (severity ${Object.entries(p.weights.severity).map(([k, v]) => `${esc(k)} ${v}`).join(", ")}; threat-intel tier ${Object.entries(p.weights.tier).map(([k, v]) => `${esc(k)} ×${v}`).join(", ")};
        ×${p.weights.proven_path} when re-exploited in a proven attack path; confirmed ×1, indicator ×${p.weights.confidence.potential}; public cloud resource ×${p.weights.public_exposure}).
        Findings verified as fixed or risk-accepted are excluded.</p>
        <p>Asset score = 100 × e<sup>−Σrisk / ${p.weights.k}</sup>, so one confirmed critical gives about 78 and five give about 29. Lens scores average assets weighted by business importance
        (${Object.entries(p.weights.importance).map(([k, v]) => `${esc(k)} ${v}`).join(", ")}); you can set importance per asset.</p></div></details>`;
  }

  window.CataphractPosture = { viewPosture };
})();
