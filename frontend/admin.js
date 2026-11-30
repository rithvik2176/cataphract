/* Cataphract platform administration (operators only; the API answers 404 to everyone else). All strings escaped. */
(() => {
  "use strict";
  const S = () => window.Cataphract;
  let isAdmin = null;

  async function check() {
    if (isAdmin !== null) return isAdmin;
    try { await S().api("/api/admin/whoami"); isAdmin = true; } catch (e) { isAdmin = false; }
    return isAdmin;
  }

  async function addNav() {
    if (!(await check()) || document.querySelector('.nav a[data-nav="admin"]')) return;
    const settings = document.querySelector('.nav a[data-nav="settings"]');
    if (!settings) return;
    const a = document.createElement("a");
    a.href = "#/admin";
    a.dataset.nav = "admin";
    a.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3l8 4v5c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V7l8-4z"/><path d="M9 12l2 2 4-4"/></svg>Platform admin';
    settings.after(a);
  }

  const kv = (o) => Object.entries(o || {}).map(([k, v]) => `<span class="tag">${S().esc(k)} ${S().esc(v)}</span>`).join(" ") || '<span class="dim small">none</span>';

  async function viewAdmin(orgId) {
    const { api, esc, crumbs, toast, fmtTime } = S();
    const view = document.getElementById("view");
    if (!(await check())) { view.innerHTML = '<div class="empty">Not found.</div>'; return; }
    if (orgId) return viewOrg(orgId);
    crumbs("<b>Platform admin</b>");
    const [ov, orgs, jobs, events, contacts, catDoc] = await Promise.all([api("/api/admin/overview"), api("/api/admin/orgs"),
      api("/api/admin/jobs?status=failed"), api("/api/admin/billing-events?limit=30"), api("/api/admin/contact-requests?limit=30"), api("/api/admin/catalog")]);
    const integ = ov.integrations;
    view.innerHTML = `
      <div style="margin-bottom:18px"><h1 class="page">Platform admin</h1><div class="sub">Operators only. Every change here is written to the affected organization's audit log.</div></div>
      <div class="kpis" style="grid-template-columns:repeat(5,1fr)">
        <div class="card kpi"><div class="l">Organizations</div><div class="v">${ov.orgs}</div></div>
        <div class="card kpi"><div class="l">Users</div><div class="v">${ov.users}</div></div>
        <div class="card kpi"><div class="l">Credits used (month)</div><div class="v">${ov.credits_used_this_month}</div></div>
        <div class="card kpi"><div class="l">Scans failed (24 h)</div><div class="v">${(ov.scans || {}).failed || 0}</div></div>
        <div class="card kpi"><div class="l">Catalog version</div><div class="v">${ov.catalog_version}</div></div></div>
      <div class="grid g-2" style="align-items:start">
        <div class="card"><div class="card-h"><h2>Subscriptions</h2></div><div class="card-b">${kv(ov.subscriptions)}</div></div>
        <div class="card"><div class="card-h"><h2>Integrations</h2></div><div class="card-b small" style="display:grid;gap:4px">
          ${Object.entries(integ).map(([k, v]) => `<div class="row"><span class="grow">${esc(k.replace(/_/g, " "))}</span><b>${Array.isArray(v) ? esc(v.join(", ") || "—") : v ? "configured" : "off"}</b></div>`).join("")}</div></div>
      </div>
      <div class="card" style="margin-top:16px"><div class="card-h"><h2>Organizations</h2><div class="grow"></div><input class="inp" id="org-q" placeholder="Search name or id" style="max-width:240px"></div>
        <table class="tbl"><thead><tr><th>Organization</th><th>Plan</th><th>Status</th><th>Members</th><th>Credits</th><th>Created</th></tr></thead><tbody id="org-rows">
        ${rows(orgs)}</tbody></table></div>
      <div class="grid g-2" style="align-items:start;margin-top:16px">
        <div class="card"><div class="card-h"><h2>Failed work</h2></div>
          ${jobs.tasks.length + jobs.scans.length ? `<table class="tbl"><tbody>${[...jobs.tasks.map((t) => `<tr><td class="small">${esc(t.kind)}</td><td class="small mono">${esc(t.ref_id)}</td><td class="small dim">${esc((t.error || "").slice(0, 80))}</td></tr>`),
            ...jobs.scans.map((s) => `<tr><td class="small">scan</td><td class="small mono">${esc(s.target)}</td><td class="small dim">${esc(fmtTime(s.created))}</td></tr>`)].join("")}</tbody></table>` : '<div class="empty">Nothing failed.</div>'}</div>
        <div class="card"><div class="card-h"><h2>Payment events</h2></div>
          ${events.length ? `<table class="tbl"><tbody>${events.map((e) => `<tr><td class="small">${esc(e.provider || "")}</td><td class="small mono">${esc(e.type)}</td><td class="small">${esc(e.outcome || "")}</td><td class="small dim">${esc(fmtTime(e.received))}</td></tr>`).join("")}</tbody></table>` : '<div class="empty">No events yet.</div>'}</div>
      </div>
      <div class="card" style="margin-top:16px"><div class="card-h"><h2>Contact requests</h2></div>
        ${contacts.length ? `<table class="tbl"><tbody>${contacts.map((c) => `<tr><td class="small"><b>${esc(c.name)}</b><div class="dim">${esc(c.email)}${c.company ? " · " + esc(c.company) : ""}</div></td><td class="small">${esc(c.topic)}</td><td class="small" style="white-space:normal">${esc(c.message.slice(0, 300))}</td><td class="small dim">${esc(fmtTime(c.created))}</td></tr>`).join("")}</tbody></table>` : '<div class="empty">No messages.</div>'}</div>
      <form class="card" id="cat-form" style="margin-top:16px"><div class="card-h"><h2>Product catalog</h2><div class="grow"></div><span class="small muted">version ${catDoc.version} · validated on save</span></div>
        <div class="card-b"><div class="hint" style="margin:0 0 8px">Prices, tier contents, limits, credit weights, bundles, trial and add-ons. Capabilities' "implemented" status is fixed in code. Invalid documents are rejected with the reason.</div>
          <textarea class="inp mono" name="doc" spellcheck="false" style="width:100%;min-height:340px;font-size:12px">${esc(JSON.stringify(catDoc.current, null, 2))}</textarea>
          <div class="row" style="margin-top:10px"><input class="inp" name="note" placeholder="Change note (required)" required maxlength="200" style="flex:1"><button class="btn primary">Save new version</button></div>
          ${catDoc.history.length ? `<div class="small dim" style="margin-top:10px">History: ${catDoc.history.slice(0, 8).map((h) => `v${h.version} ${esc(fmtTime(h.saved))} ${esc(h.note || "")}`).join(" · ")}</div>` : ""}</div></form>`;
    view.onclick = (e) => { const tr = e.target.closest("tr[data-org]"); if (tr) location.hash = `#/admin/${tr.dataset.org}`; };
    let t = null;
    document.getElementById("org-q").oninput = (e) => {
      clearTimeout(t);
      t = setTimeout(async () => { document.getElementById("org-rows").innerHTML = rows(await api(`/api/admin/orgs?q=${encodeURIComponent(e.target.value)}`)); }, 250);
    };
    document.getElementById("cat-form").onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      let doc;
      try { doc = JSON.parse(fd.get("doc")); } catch (err) { toast("The catalog is not valid JSON"); return; }
      if (!confirm("Save this catalog? It changes plans and prices for every organization immediately.")) return;
      try { const r = await api("/api/admin/catalog", { method: "PUT", body: JSON.stringify({ doc, note: fd.get("note") }) }); toast(`Saved version ${r.version}`); viewAdmin(); }
      catch (err) { toast(err.message); }
    };
  }

  function rows(orgs) {
    const { esc, fmtTime } = S();
    return orgs.map((o) => `<tr class="click" data-org="${esc(o.id)}"><td><b>${esc(o.name)}</b><div class="mono small dim">${esc(o.id)}</div></td>
      <td class="small">${esc(o.plan)}</td><td class="small">${esc(o.status)}</td><td class="small">${o.members}</td>
      <td class="small mono">${o.credits.metered ? `${o.credits.used}/${o.credits.allowance + o.credits.bonus}` : "unmetered"}</td><td class="small dim">${esc(fmtTime(o.created))}</td></tr>`).join("")
      || '<tr><td colspan="6" class="dim">No organizations match.</td></tr>';
  }

  async function viewOrg(id) {
    const { api, esc, crumbs, toast, fmtTime } = S();
    const view = document.getElementById("view");
    const [o, cat] = await Promise.all([api(`/api/admin/orgs/${encodeURIComponent(id)}`), api("/api/catalog")]);
    crumbs(`<a href="#/admin">Platform admin</a> / <b>${esc(o.name)}</b>`);
    const b = o.billing;
    const plans = ["free", ...Object.keys(cat.bundles), ...Object.keys(cat.divisions).flatMap((d) => ["essential", "professional", "enterprise"].map((t) => `${d}:${t}`))];
    view.innerHTML = `
      <h1 class="page">${esc(o.name)}</h1><div class="sub mono">${esc(o.id)} · created ${esc(fmtTime(o.created))}</div>
      <div class="grid g-2" style="align-items:start;margin-top:16px">
        <div class="card"><div class="card-h"><h2>Plan</h2><div class="grow"></div><span class="tag">${esc(b.plan_name)}</span><span class="small muted">${esc(b.status)}</span></div>
          <div class="card-b small" style="display:grid;gap:6px">${Object.entries(b.divisions).map(([d, v]) => `<div class="row"><span class="grow">${esc(d)}</span><b>${esc(v.tier)}</b></div>`).join("")}
            <div class="row"><span class="grow">Credits</span><b class="mono">${b.credits.metered ? `${b.credits.used} / ${b.credits.allowance + b.credits.bonus}` : "unmetered"}</b></div></div></div>
        <div class="card"><div class="card-h"><h2>Members</h2></div><div class="card-b small">${o.members.map((m) => `<div class="row"><span class="grow">${esc(m.email)}</span><span class="tag">${esc(m.role)}</span></div>`).join("")}</div></div>
      </div>
      <div class="grid g-2" style="align-items:start;margin-top:16px">
        <form class="card" id="sub-form"><div class="card-h"><h2>Set subscription (manual / contract)</h2></div><div class="card-b" style="display:grid;gap:10px">
          <div class="hint" style="margin:0">For invoiced or enterprise contracts. Provider-managed subscriptions normally change through Razorpay or Stripe.</div>
          <label class="lbl">Plan<select class="inp" name="plan">${plans.map((k) => `<option value="${esc(k)}" ${k === b.plan ? "selected" : ""}>${esc(k)}</option>`).join("")}</select></label>
          <label class="lbl">Status<select class="inp" name="status">${["active", "past_due", "canceled", "free"].map((s) => `<option>${s}</option>`).join("")}</select></label>
          <label class="lbl">Seats override<input class="inp" name="seats" type="number" min="1" placeholder="plan default"></label>
          <label class="lbl">Note<input class="inp" name="note" required maxlength="200" placeholder="Contract or ticket reference"></label>
          <div><button class="btn primary">Apply</button></div></div></form>
        <form class="card" id="credit-form"><div class="card-h"><h2>Grant credits</h2></div><div class="card-b" style="display:grid;gap:10px">
          <label class="lbl">Amount<input class="inp" name="amount" type="number" min="1" max="1000000" required></label>
          <label class="lbl">Reason<input class="inp" name="reason" required maxlength="120"></label>
          <div><button class="btn">Grant</button></div></div></form>
      </div>
      ${o.failed_scans.length ? `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Failed scans</h2></div><table class="tbl"><tbody>${o.failed_scans.map((s) => `<tr><td class="small mono">${esc(s.target)}</td><td class="small dim">${esc(fmtTime(s.created))}</td></tr>`).join("")}</tbody></table></div>` : ""}
      <div class="card" style="margin-top:16px"><div class="card-h"><h2>Credit ledger</h2></div>${o.ledger.length ? `<table class="tbl"><tbody>${o.ledger.map((l) => `<tr><td class="small">${esc(l.op)}</td><td class="small mono">${l.delta > 0 ? "+" : ""}${l.delta}</td><td class="small dim">${esc(l.ref || "")}</td><td class="small dim">${esc(fmtTime(l.ts))}</td></tr>`).join("")}</tbody></table>` : '<div class="empty">No credit movements.</div>'}</div>`;
    document.getElementById("sub-form").onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      if (!confirm(`Set ${o.name} to ${fd.get("plan")} (${fd.get("status")})?`)) return;
      try { await api(`/api/admin/orgs/${encodeURIComponent(id)}/subscription`, { method: "PUT", body: JSON.stringify({ plan: fd.get("plan"), status: fd.get("status"),
        seats: fd.get("seats") ? Number(fd.get("seats")) : null, note: fd.get("note") }) }); toast("Subscription updated"); viewOrg(id); }
      catch (err) { toast(err.message); }
    };
    document.getElementById("credit-form").onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try { await api(`/api/admin/orgs/${encodeURIComponent(id)}/credits`, { method: "POST", body: JSON.stringify({ amount: Number(fd.get("amount")), reason: fd.get("reason") }) }); toast("Credits granted"); viewOrg(id); }
      catch (err) { toast(err.message); }
    };
  }

  window.CataphractAdmin = { viewAdmin, addNav };
})();
