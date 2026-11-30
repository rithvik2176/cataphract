/* Cataphract compliance evidence center. All server-derived strings are escaped. */
(() => {
  "use strict";
  const S = () => window.Cataphract;
  const LABEL = { issues_found: ["Issues found", "sev high"], tested_no_open_issues: ["Tested: no open issues", "tag cls-ok"], not_assessed: ["Not assessed", "tag"] };
  let fw = "soc2";

  async function viewCompliance(which) {
    const { api, esc, crumbs, sev } = S();
    if (which) fw = which;
    crumbs("<b>Compliance evidence</b>");
    const view = document.getElementById("view");
    let r;
    try { r = await api(`/api/compliance/${fw}`); }
    catch (e) { view.innerHTML = `<h1 class="page">Compliance evidence</h1><div class="empty" style="margin-top:16px">${esc(e.message)}</div>`; return; }
    view.innerHTML = `
      <div style="margin-bottom:14px"><h1 class="page">Compliance evidence</h1>
        <div class="sub">${esc(r.disclaimer)}</div></div>
      <div class="segs" style="margin-bottom:14px">${Object.entries(r.frameworks).map(([k, t]) => `<button class="${k === fw ? "on" : ""}" data-fw="${esc(k)}">${esc(t)}</button>`).join("")}</div>
      <div class="kpis" style="grid-template-columns:repeat(4,1fr)">
        <div class="card kpi"><div class="l">Issues found</div><div class="v">${r.summary.issues_found}</div></div>
        <div class="card kpi"><div class="l">Tested, no open issues</div><div class="v">${r.summary.tested_no_open_issues}</div></div>
        <div class="card kpi"><div class="l">Not assessed</div><div class="v">${r.summary.not_assessed}</div></div>
        <div class="card kpi"><div class="l">Fixes verified live</div><div class="v">${r.remediation_records.fixes_verified_on_live_target}</div></div></div>
      <div class="card"><div class="card-h"><h2>${esc(r.title)}</h2><div class="grow"></div>
        <a class="btn" href="/api/compliance/${esc(fw)}?fmt=html">Download evidence report</a></div>
        <table class="tbl"><thead><tr><th>Control</th><th>Status</th><th>Open issues</th><th>Examples</th></tr></thead><tbody>
        ${r.controls.map((c) => `<tr><td><b class="mono">${esc(c.control)}</b><div class="small">${esc(c.name)}</div></td>
          <td><span class="${LABEL[c.status][1]}">${esc(LABEL[c.status][0])}</span></td>
          <td class="mono">${c.open_issues}</td>
          <td class="small cmp-ex">${c.examples.map((x) => `${sev(x.severity)} ${esc(x.title)}`).join("<br>") || (c.status === "not_assessed" ? '<span class="dim">No assessment covered this control yet.</span>' : "")}</td></tr>`).join("")}
        </tbody></table></div>`;
    view.onclick = (e) => { const b = e.target.closest("[data-fw]"); if (b) viewCompliance(b.dataset.fw); };
  }

  window.CataphractCompliance = { viewCompliance };
})();
