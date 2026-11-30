/* Cataphract agency mode: client organizations and white-label branding. All server-derived strings are escaped. */
(() => {
  "use strict";
  const S = () => window.Cataphract;

  async function addNav() {
    let caps = [];
    try { caps = (await S().api("/api/org/billing")).capabilities || []; } catch (e) { return; }
    if (!caps.includes("platform.agency") || document.querySelector('.nav a[data-nav="agency"]')) return;
    const after = document.querySelector('.nav a[data-nav="compliance"]') || document.querySelector('.nav a[data-nav="settings"]');
    if (!after) return;
    const a = document.createElement("a");
    a.href = "#/agency";
    a.dataset.nav = "agency";
    a.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/></svg>Clients';
    after.after(a);
  }

  async function viewAgency() {
    const { api, esc, crumbs, toast, fmtTime } = S();
    crumbs("<b>Clients</b>");
    const view = document.getElementById("view");
    let clients, brand;
    try { [clients, brand] = await Promise.all([api("/api/agency/clients"), api("/api/org/branding")]); }
    catch (e) { view.innerHTML = `<h1 class="page">Clients</h1><div class="empty" style="margin-top:16px">${esc(e.message)}</div>`; return; }
    const b = brand.own || {};
    const score = (v) => v == null ? '<span class="dim">—</span>' : `<b class="posture ${v >= 85 ? "good" : v >= 60 ? "fair" : "poor"}">${Math.round(v)}</b>`;
    view.innerHTML = `
      <div style="margin-bottom:18px"><h1 class="page">Clients</h1><div class="sub">Each client is a separate organization with its own assets, history, members and billing. Switch into a client to work on it.</div></div>
      <div class="card"><div class="card-h"><h2>Client organizations</h2><div class="grow"></div><span class="small muted">${clients.length}</span></div>
        ${clients.length ? `<table class="tbl"><thead><tr><th>Client</th><th>Posture</th><th>Critical open</th><th>Assets</th><th>Plan</th><th>Last scan</th><th></th></tr></thead><tbody>
        ${clients.map((c) => `<tr><td><b>${esc(c.name)}</b></td><td>${score(c.posture)}</td><td class="mono">${c.critical_unresolved}</td><td class="mono">${c.assets}</td>
          <td class="small">${esc(c.plan)}</td><td class="small dim">${c.last_scan ? esc(fmtTime(c.last_scan)) : "never"}</td>
          <td>${c.your_role ? `<button class="btn" data-switch="${esc(c.id)}">Open</button>` : '<span class="small dim">no access</span>'}</td></tr>`).join("")}</tbody></table>`
          : '<div class="empty">No clients yet.</div>'}
        <form class="row card-b" id="client-form" style="border-top:1px solid var(--line)"><input class="inp" name="name" required maxlength="120" placeholder="Client name" style="flex:1"><button class="btn primary">Add client</button></form></div>
      <form class="card" id="brand-form" style="margin-top:16px"><div class="card-h"><h2>White-label branding</h2></div><div class="card-b" style="display:grid;gap:10px">
        <div class="hint" style="margin:0">Shown on scan reports and executive summaries for this organization and every client organization.</div>
        <div class="grid g-2"><label class="lbl">Brand name<input class="inp" name="name" required maxlength="80" value="${esc(b.name || "")}"></label>
          <label class="lbl">Accent colour<input class="inp" name="color" type="color" value="${esc(b.color || "#0f3b33")}"></label></div>
        <label class="lbl">Report footer<input class="inp" name="footer" maxlength="300" value="${esc(b.footer || "")}" placeholder="e.g. Prepared by Acme Security · security@acme.example"></label>
        <div><button class="btn">Save branding</button></div></div></form>`;
    view.onclick = async (e) => {
      const s = e.target.closest("[data-switch]");
      if (!s) return;
      try { await api("/api/auth/switch-org", { method: "POST", body: JSON.stringify({ org_id: s.dataset.switch }) }); location.hash = "#/posture"; location.reload(); }
      catch (err) { toast(err.message); }
    };
    document.getElementById("client-form").onsubmit = async (e) => {
      e.preventDefault();
      try { await api("/api/agency/clients", { method: "POST", body: JSON.stringify({ name: new FormData(e.target).get("name") }) }); toast("Client created"); viewAgency(); }
      catch (err) { toast(err.message); }
    };
    document.getElementById("brand-form").onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try { await api("/api/org/branding", { method: "PUT", body: JSON.stringify({ name: fd.get("name"), color: fd.get("color"), footer: fd.get("footer") }) }); toast("Branding saved"); }
      catch (err) { toast(err.message); }
    };
  }

  window.CataphractAgency = { viewAgency, addNav };
})();
