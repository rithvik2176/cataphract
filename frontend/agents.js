/* Cataphract autonomous assessments (agent runs). All server-derived strings are escaped. */
(() => {
  "use strict";
  const S = () => window.Cataphract;
  let poll = null;
  const stop = () => { if (poll) { clearTimeout(poll); poll = null; } };
  const ROLES = ["viewer", "member", "admin", "owner"];
  const can = (r) => ROLES.indexOf(window.CataphractViews.role?.() || "viewer") >= ROLES.indexOf(r);
  const ACTIVE = ["queued", "running", "awaiting_approval"];
  const CONF = { validated: "Validated", high: "Confirmed", medium: "Indicator", low: "Signature match" };

  async function viewAgents() {
    stop();
    const { api, esc, crumbs, toast, ago } = S();
    crumbs("<b>Autonomous assessments</b>");
    const view = document.getElementById("view");
    const [runs, agents, bill] = await Promise.all([api("/api/agent-runs"), api("/api/agents"), api("/api/org/billing")]);
    const caps = new Set(bill.capabilities || []);
    const included = caps.has("web.autonomous_pentest");
    const cost = (bill.credits || {}).metered ? (bill.credit_costs || {}).autonomous_pentest : 0;
    view.innerHTML = `
      <div style="margin-bottom:18px"><h1 class="page">Autonomous assessments</h1>
        <div class="sub">Nine specialised agents work from one shared map of your application: they plan, test, validate what they find by re-exploiting it, and report what was and was not tested. Every action is traced; writes and high-impact steps wait for an admin's approval.</div></div>
      <div class="card"><div class="card-h"><h2>Runs</h2></div>
        ${runs.length ? `<table class="tbl"><thead><tr><th>Target</th><th>Status</th><th>Result</th><th>Started</th></tr></thead><tbody>
          ${runs.map((r) => `<tr class="click" data-href="#/agents/${esc(r.id)}"><td class="mono small">${esc(r.target)}</td>
            <td><span class="pill ${esc(r.status)}"><span class="d"></span>${esc(r.status.replace("_", " "))}</span></td>
            <td class="small">${esc((r.report || {}).headline || "")}</td><td class="small dim">${esc(ago(r.created))}</td></tr>`).join("")}
          </tbody></table>` : '<div class="empty">No autonomous assessments yet.</div>'}</div>
      <div class="grid g-2" style="align-items:start;margin-top:16px">
        ${can("member") ? `<form class="card" id="agent-start"><div class="card-h"><h2>Start an assessment</h2></div><div class="card-b" style="display:grid;gap:10px">
          ${included ? "" : '<div class="hint">Autonomous assessments are part of Professional. See Settings → Plan &amp; usage.</div>'}
          <div><label class="lbl">Target URL</label><input class="inp mono" name="target" required placeholder="https://app.example.com/"></div>
          <div class="grid g-2"><div><label class="lbl">Test session header <span class="dim">(optional)</span></label><input class="inp mono" name="hname" placeholder="Cookie"></div>
            <div><label class="lbl">Value</label><input class="inp mono" name="hval" type="password" autocomplete="off" placeholder="session=…"></div></div>
          <div class="grid g-2"><div><label class="lbl">Time budget (minutes)</label><input class="inp" name="max_minutes" type="number" min="5" max="120" value="20"></div>
            <div><label class="lbl">Request budget</label><input class="inp" name="max_requests" type="number" min="200" max="10000" value="3000"></div></div>
          <label class="small row" style="gap:8px"><input type="checkbox" name="allow_writes"> Allow write tests (form submission, inert upload files). An admin must approve before they run.</label>
          <label class="small row" style="gap:8px"><input type="checkbox" name="authorized" required> I own this application or am authorized to test it.</label>
          <div><button class="btn primary" ${included ? "" : "disabled"}>Start${cost ? ` · ${esc(cost)} credits` : ""}</button></div></div></form>` : "<div></div>"}
        <div class="card"><div class="card-h"><h2>The agents</h2></div><div class="card-b" style="display:grid;gap:8px">
          ${agents.map((a, i) => `<div class="small"><b>${i + 1}. ${esc(a.name)}</b><div class="dim">${esc(a.description)}</div></div>`).join("")}</div></div>
      </div>`;
    view.onclick = (e) => { const tr = e.target.closest("tr[data-href]"); if (tr) location.hash = tr.dataset.href; };
    const form = document.getElementById("agent-start");
    if (form) form.onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(form);
      const headers = fd.get("hname") && fd.get("hval") ? { [fd.get("hname")]: fd.get("hval") } : {};
      const btn = form.querySelector("button");
      btn.disabled = true;
      try {
        const r = await api("/api/agent-runs", { method: "POST", body: JSON.stringify({ target: fd.get("target"), authorized: !!fd.get("authorized"),
          headers, allow_writes: !!fd.get("allow_writes"), max_minutes: Number(fd.get("max_minutes")), max_requests: Number(fd.get("max_requests")) }) });
        location.hash = `#/agents/${r.id}`;
      } catch (err) { toast(err.message); btn.disabled = false; }
    };
  }

  async function viewRun(id) {
    stop();
    const { api, esc, crumbs, toast, sev, fmtTime } = S();
    const view = document.getElementById("view");
    const r = await api(`/api/agent-runs/${id}`);
    crumbs(`<a href="#/agents">Autonomous assessments</a> / <b class="mono">${esc(r.target)}</b>`);
    const active = ACTIVE.includes(r.status);
    const rep = r.report || {};
    const pend = (r.approvals || []).filter((a) => a.status === "pending");
    const dur = (s) => s.finished ? `${Math.max(0, s.finished - s.started).toFixed(1)}s` : "…";
    view.innerHTML = `
      <div class="row" style="margin-bottom:14px"><h1 class="page" style="margin:0">${esc(r.target)}</h1>
        <span class="pill ${esc(r.status)}"><span class="d"></span>${esc(r.status.replace("_", " "))}</span><div class="grow"></div>
        ${active && can("member") ? '<button class="btn" id="run-cancel">Cancel run</button>' : ""}</div>
      ${r.error ? `<div class="hint err" style="margin-bottom:12px">${esc(r.error)}</div>` : ""}
      ${pend.length ? `<div class="card" style="margin-bottom:16px"><div class="card-h"><h2>Waiting for approval</h2></div><div class="card-b" style="display:grid;gap:10px">
        ${pend.map((a) => `<div class="row"><div class="grow"><b>${esc(a.action.replace(/_/g, " "))}</b><div class="small dim">${esc(a.detail)}</div></div>
          ${can("admin") ? `<button class="btn primary" data-approve="${esc(a.id)}">Approve</button><button class="btn" data-reject="${esc(a.id)}">Reject</button>` : '<span class="small dim">An admin must decide</span>'}</div>`).join("")}
        <div class="hint">Unapproved steps are skipped after one hour; the rest of the assessment continues.</div></div></div>` : ""}
      ${rep.headline ? `<div class="card" style="margin-bottom:16px"><div class="card-b"><div class="ftitle" style="font-size:16px">${esc(rep.headline)}</div>
        <div class="row small" style="margin-top:8px;gap:8px 14px;flex-wrap:wrap">${["critical", "high", "medium", "low"].map((k) => `<span>${sev(k)} ${rep.counts[k] || 0}</span>`).join("")}
          <span>${rep.counts.validated || 0} validated</span><span>${rep.counts.attack_paths || 0} attack path(s)</span></div></div></div>` : ""}
      <div class="grid g-2" style="align-items:start">
        <div class="card"><div class="card-h"><h2>Execution trace</h2><div class="grow"></div><span class="small muted">${(r.steps || []).length} steps</span></div>
          <table class="tbl"><thead><tr><th>#</th><th>Agent</th><th>Action</th><th>Result</th><th>Time</th></tr></thead><tbody>
          ${(r.steps || []).map((s) => `<tr><td class="mono small">${s.seq}</td><td class="small">${esc(s.agent)}</td>
            <td class="small"><b>${esc(s.tool)}</b><div class="dim ellipsis" style="max-width:260px">${esc(s.input || "")}</div></td>
            <td class="small"><span class="tag ${s.status === "completed" ? "cls-ok" : ""}">${esc(s.status)}</span>${s.attempts > 1 ? ` <span class="dim">${s.attempts} tries</span>` : ""}
              <div class="dim mono" style="max-width:280px;white-space:normal;word-break:break-word">${esc(JSON.stringify(s.output || {}).slice(0, 180))}</div></td>
            <td class="mono small">${dur(s)}</td></tr>`).join("") || '<tr><td colspan="5" class="dim">Starting…</td></tr>'}</tbody></table></div>
        <div>
          <div class="card"><div class="card-h"><h2>Plan</h2></div><div class="card-b" style="display:grid;gap:6px">
            ${(Array.isArray(r.plan) ? r.plan : []).map((p) => `<div class="small"><span class="tag ${p.run ? "cls-ok" : ""}">${p.run ? "run" : "skipped"}</span> <b>${esc(p.name)}</b><div class="dim">${esc(p.why)}</div></div>`).join("") || '<div class="dim small">Planning after reconnaissance…</div>'}</div></div>
          ${(rep.not_tested || []).length ? `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Not tested</h2></div><div class="card-b"><ul class="reasons">${rep.not_tested.map((n) => `<li>${esc(n)}</li>`).join("")}</ul></div></div>` : ""}
        </div>
      </div>
      ${(rep.top || []).length ? `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Findings by evidence</h2><div class="grow"></div>
        ${r.report.scans && r.report.scans.web ? `<a class="btn" href="#/scan/${esc(r.report.scans.web)}/findings">Open full web results</a>` : ""}</div>
        <table class="tbl"><thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>Found by</th></tr></thead><tbody>
        ${rep.top.map((f) => `<tr><td>${sev(f.severity)}</td><td><div class="ftitle">${esc(f.title)}</div><div class="furl ellipsis">${esc(f.url || "")}${f.parameter ? " · " + esc(f.parameter) : ""}</div></td>
          <td class="small"><span class="tag ${f.confidence === "validated" || f.confidence === "high" ? "cls-ok" : ""}" title="${esc((rep.confidence_legend || {})[f.confidence] || "")}">${esc(CONF[f.confidence] || f.confidence)}</span></td>
          <td class="small mono">${esc(f.sources.join(", "))}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${(rep.attack_paths || []).length ? `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Attack paths</h2><div class="grow"></div>
        ${r.report.scans && r.report.scans.web ? `<a class="btn" href="#/scan/${esc(r.report.scans.web)}/paths">Open with evidence</a>` : ""}</div><div class="card-b" style="display:grid;gap:8px">
        ${rep.attack_paths.map((p) => `<div class="row small">${sev(p.severity)}<span class="ap-status ${esc(p.status)}">${esc(p.status)}</span><b>${esc(p.title)}</b></div>`).join("")}</div></div>` : ""}
      <div class="small dim" style="margin-top:10px">Started ${esc(fmtTime(r.started || r.created))}${r.finished ? " · finished " + esc(fmtTime(r.finished)) : ""} · ${r.credits || 0} credits</div>`;
    view.onclick = async (e) => {
      const ap = e.target.closest("[data-approve],[data-reject]");
      if (ap) {
        const approve = !!ap.dataset.approve;
        if (approve && !confirm("Approve this step? It will run against the target.")) return;
        try { await api(`/api/agent-runs/${id}/approvals/${ap.dataset.approve || ap.dataset.reject}`, { method: "POST", body: JSON.stringify({ approve }) }); viewRun(id); }
        catch (err) { toast(err.message); }
        return;
      }
      if (e.target.closest("#run-cancel")) {
        if (!confirm("Cancel this run? Child scans are stopped.")) return;
        try { await api(`/api/agent-runs/${id}/cancel`, { method: "POST" }); toast("Cancelling"); viewRun(id); } catch (err) { toast(err.message); }
      }
    };
    if (active) poll = setTimeout(() => { if (location.hash === `#/agents/${id}`) viewRun(id); }, 3000);
  }

  window.CataphractAgents = { viewAgents, viewRun, stop };
})();
