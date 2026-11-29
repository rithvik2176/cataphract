/* Cataphract Cloud Security (AWS) views. All server-derived strings are escaped. */
(() => {
  "use strict";
  const S = () => window.Cataphract;
  let poll = null;
  const stop = () => { if (poll) { clearTimeout(poll); poll = null; } };
  const ROLES = ["viewer", "member", "admin", "owner"];
  const can = (r) => ROLES.indexOf(window.CataphractViews.role?.() || "viewer") >= ROLES.indexOf(r);
  const SEVS = ["critical", "high", "medium", "low", "info"];
  const CAT = { posture: "Configuration", iam: "IAM analysis", attack_paths: "Attack paths" };

  function pre(obj) {
    const { esc } = S();
    return `<pre class="code" style="max-height:260px;overflow:auto">${esc(JSON.stringify(obj, null, 2))}</pre>`;
  }

  async function viewCloud() {
    stop();
    const { api, esc, crumbs, toast, ago } = S();
    crumbs("<b>Cloud security</b>");
    const view = document.getElementById("view");
    const [setup, accounts, bill, chans] = await Promise.all([api("/api/cloud/setup"), api("/api/cloud/accounts"), api("/api/org/billing"),
      api("/api/monitoring/channels").catch(() => [])]);
    const INTERVALS = [[0, "Off"], [1440, "Daily"], [720, "Every 12 h"], [360, "Every 6 h"], [60, "Hourly"]];
    const schedOk = (bill.capabilities || []).includes("cloud.scheduled_monitoring");
    const schedSel = (a) => {
      const cur = ((a.meta || {}).schedule || {}).interval_minutes || 0;
      if (!can("admin")) return `<span class="small dim">${esc((INTERVALS.find(([v]) => v === cur) || [0, cur + " min"])[1])}</span>`;
      return `<select class="inp" data-sched="${esc(a.id)}" ${schedOk ? "" : "disabled title=\"Scheduled cloud monitoring is part of Cloud Professional\""}>
        ${INTERVALS.map(([v, l]) => `<option value="${v}" ${v === cur ? "selected" : ""}>${l}</option>`).join("")}</select>`;
    };
    const caps = new Set(bill.capabilities || []);
    const included = caps.has("cloud.posture_basic");
    const metered = !!(bill.credits || {}).metered;
    const cost = metered ? (bill.credit_costs || {}).cloud_assessment : 0;
    const statusTag = (a) => a ? `<span class="pill ${esc(a.status)}"><span class="d"></span>${esc(a.status)}</span>` : '<span class="dim small">never assessed</span>';
    view.innerHTML = `
      <div style="margin-bottom:18px"><h1 class="page">Cloud security</h1>
        <div class="sub">Read-only AWS assessments: configuration weaknesses, IAM privilege analysis and the attack paths they combine into. Cataphract never changes your infrastructure: every fix is a proposal for you to review.</div></div>
      <div class="card"><div class="card-h"><h2>Connected AWS accounts</h2><div class="grow"></div>
        <span class="small muted">Depth on your plan: ${["posture", "iam", "attack_paths"].filter((c) => caps.has({ posture: "cloud.posture_basic", iam: "cloud.iam_analysis", attack_paths: "cloud.attack_paths" }[c])).map((c) => CAT[c]).join(" · ") || "not included"}</span></div>
        ${accounts.length ? `<table class="tbl"><thead><tr><th>Account</th><th>Regions</th><th>Last assessment</th><th>Findings</th><th>Attack paths</th><th>Schedule</th><th></th></tr></thead><tbody>
          ${accounts.map((a) => { const l = a.last_assessment; const s = (l && l.summary) || {};
            return `<tr><td><div class="ftitle">${esc(a.name)}</div><div class="furl mono">${esc(a.meta.account_id || "")}</div></td>
              <td class="small mono">${esc((a.meta.regions || []).join(", "))}</td>
              <td>${statusTag(l)} ${l && l.finished ? `<span class="dim small">${esc(ago(l.finished))}</span>` : ""}</td>
              <td class="small">${l && l.status === "completed" ? SEVS.slice(0, 4).map((k) => `<span class="sev ${k}" title="${k}">${(s.severity_counts || {})[k] || 0}</span>`).join(" ") : "—"}</td>
              <td class="small">${l && l.status === "completed" ? `${s.attack_paths || 0}${s.critical_paths ? ` <span class="sev critical">${s.critical_paths} critical</span>` : ""}` : "—"}</td>
              <td>${schedSel(a)}</td>
              <td style="white-space:nowrap">${l ? `<a class="btn" href="#/cloud/assessment/${esc(l.id)}">Open</a>` : ""}
                ${can("member") ? `<button class="btn accent" data-assess="${esc(a.id)}" title="${cost ? `Costs ${esc(cost)} credits` : "Run a read-only assessment"}">Assess now</button>` : ""}</td></tr>`; }).join("")}
          </tbody></table>` : '<div class="empty">No AWS account connected yet.</div>'}
      </div>
      ${can("admin") ? `<div class="grid g-2" style="align-items:start;margin-top:16px">
        <div class="card"><div class="card-h"><h2>1 · Create the read-only role</h2></div><div class="card-b">
          ${setup.configured ? "" : '<div class="hint err" style="margin-bottom:10px">This instance has no AWS principal configured (CATAPHRACT_AWS_PRINCIPAL_ARN), so roles cannot be assumed yet.</div>'}
          <p class="small" style="margin-top:0">Deploy this CloudFormation template (or create the role by hand) in the account to assess. It grants the AWS-managed <span class="mono">SecurityAudit</span> and <span class="mono">ViewOnlyAccess</span> policies, and only Cataphract presenting your organization's external ID can assume it.</p>
          <div class="small">External ID <span class="mono" style="user-select:all">${esc(setup.external_id)}</span></div>
          <details style="margin-top:8px"><summary class="small">CloudFormation template</summary>${pre(setup.cloudformation)}</details>
          <details><summary class="small">Trust policy only</summary>${pre(setup.trust_policy)}</details>
          <div class="hint">${esc(setup.read_only)}</div></div></div>
        <form class="card" id="cloud-connect"><div class="card-h"><h2>2 · Connect the account</h2></div><div class="card-b" style="display:grid;gap:10px">
          ${included ? "" : '<div class="hint">Cloud assessments are not included in your plan. See Settings → Plan &amp; usage.</div>'}
          <div><label class="lbl">Name</label><input class="inp" name="name" maxlength="120" placeholder="Production"></div>
          <div><label class="lbl">Role ARN</label><input class="inp mono" name="role_arn" required placeholder="arn:aws:iam::123456789012:role/CataphractAudit"></div>
          <div><label class="lbl">Regions</label><input class="inp mono" name="regions" value="us-east-1" placeholder="us-east-1, ap-south-1"></div>
          <label class="small row" style="gap:8px"><input type="checkbox" name="authorized" required> I own this AWS account or am authorized to assess it.</label>
          <div><button class="btn primary" ${included ? "" : "disabled"}>Verify and connect</button></div></div></form>
      </div>` : ""}`;
    view.onchange = async (e) => {
      const sel = e.target.closest("[data-sched]");
      if (!sel) return;
      const v = Number(sel.value) || null;
      try {
        await api(`/api/cloud/accounts/${sel.dataset.sched}/schedule`, { method: "PUT", body: JSON.stringify({
          interval_minutes: v, channel_ids: (chans || []).filter((c) => c.enabled).map((c) => c.id), min_severity: "high" }) });
        toast(v ? `Scheduled; new high and critical findings alert ${(chans || []).length} channel(s)` : "Schedule turned off");
      } catch (err) { toast(err.message); viewCloud(); }
    };
    view.onclick = async (e) => {
      const b = e.target.closest("[data-assess]");
      if (!b) return;
      if (cost && !confirm(`Run a read-only assessment of this account? It uses ${cost} usage credits.`)) return;
      b.disabled = true;
      try { const r = await api(`/api/cloud/accounts/${b.dataset.assess}/assess`, { method: "POST" }); location.hash = `#/cloud/assessment/${r.id}`; }
      catch (err) { toast(err.message); b.disabled = false; }
    };
    const form = document.getElementById("cloud-connect");
    if (form) form.onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(form);
      const btn = form.querySelector("button");
      btn.disabled = true; btn.textContent = "Verifying…";
      try {
        await api("/api/cloud/accounts", { method: "POST", body: JSON.stringify({ name: fd.get("name"), role_arn: fd.get("role_arn"),
          regions: String(fd.get("regions") || "").split(/[\s,]+/).filter(Boolean), authorized: !!fd.get("authorized") }) });
        toast("Account connected"); viewCloud();
      } catch (err) { toast(err.message); btn.disabled = false; btn.textContent = "Verify and connect"; }
    };
  }

  function stepHtml(s) {
    const { esc } = S();
    return `<li class="ap-step ${s.inferred ? "skip" : "ok"}"><span class="ap-dot">${s.inferred ? "?" : "✓"}</span>
      <div><div><b>${esc(s.label)}</b> ${s.inferred ? '<span class="ap-status inferred">inferred</span>' : ""}</div>
        ${s.evidence && Object.keys(s.evidence).length ? `<details><summary class="small">Evidence</summary>${pre(s.evidence)}</details>` : ""}</div></li>`;
  }

  async function viewAssessment(aid) {
    stop();
    const { api, esc, crumbs, sev, fmtTime } = S();
    const view = document.getElementById("view");
    const a = await api(`/api/cloud/assessments/${aid}`);
    const accts = await api("/api/cloud/accounts");
    const acct = accts.find((x) => x.id === a.asset_id) || { name: a.asset_id, meta: {} };
    crumbs(`<a href="#/cloud">Cloud security</a> / <b>${esc(acct.name)}</b>`);
    if (a.status === "queued" || a.status === "running") {
      view.innerHTML = `<h1 class="page">${esc(acct.name)}</h1><div class="card" style="margin-top:16px"><div class="card-b">
        <div class="row"><span class="pill running"><span class="d"></span>${esc(a.status)}</span><span class="small muted">Reading the account with the read-only role…</span></div>
        ${(a.doc.log || []).length ? `<pre class="code" style="margin-top:10px">${esc(a.doc.log.join("\n"))}</pre>` : ""}</div></div>`;
      poll = setTimeout(() => { if (location.hash === `#/cloud/assessment/${aid}`) viewAssessment(aid); }, 2500);
      return;
    }
    if (a.status === "failed") {
      view.innerHTML = `<h1 class="page">${esc(acct.name)}</h1><div class="card" style="margin-top:16px"><div class="card-b"><div class="hint err">${esc(a.error || "Assessment failed")}</div></div></div>`;
      return;
    }
    const d = a.doc, s = a.summary;
    const findings = d.findings || [];
    const gaps = Object.entries(d.coverage_gaps || {});
    view.innerHTML = `
      <div style="margin-bottom:18px"><h1 class="page">${esc(acct.name)} <span class="mono small muted">${esc(d.account_id || "")}</span></h1>
        <div class="sub">Assessed ${esc(fmtTime(a.finished))} · ${esc((s.regions || []).join(", "))} · ${(a.categories || []).map((c) => esc(CAT[c] || c)).join(" · ")}</div></div>
      <div class="kpis" style="grid-template-columns:repeat(5,1fr)">
        ${SEVS.slice(0, 4).map((k) => `<div class="card kpi"><div class="l"><i class="sw" style="background:var(--${k})"></i>${k}</div><div class="v">${s.severity_counts[k] || 0}</div></div>`).join("")}
        <div class="card kpi"><div class="l">Attack paths</div><div class="v">${s.attack_paths}</div></div>
      </div>
      <div class="row" style="margin-bottom:12px"><a class="btn" href="/api/cloud/assessments/${esc(aid)}/changeset.sh">Download proposed changes (review script)</a>
        <span class="small muted">Every command is commented out; Cataphract never changes your infrastructure.</span></div>
      ${s.changes ? `<div class="hint" style="margin-bottom:12px">Since the previous assessment: ${s.changes.new} new, ${s.changes.fixed} fixed.</div>` : ""}
      ${gaps.length ? `<div class="hint err" style="margin-bottom:12px">Not assessed (the role could not read): ${gaps.map(([k, v]) => `<span class="mono">${esc(k)}</span> (${esc(v)})`).join(", ")}. These areas are unknown, not secure.</div>` : ""}
      ${(d.paths || []).length ? `<h2 style="margin:18px 0 10px">Attack paths</h2>${d.paths.map((p) => `<div class="card ap-path" style="margin-bottom:14px"><div class="card-h">${sev(p.severity)}<h2>${esc(p.title)}</h2></div>
          <div class="card-b"><p style="margin:0 0 12px">${esc(p.impact)}</p><ol class="ap-steps">${p.steps.map(stepHtml).join("")}</ol>
          <div class="small"><b>Fix first:</b> ${esc(p.fix_first)}</div></div></div>`).join("")}`
        : (a.categories || []).includes("attack_paths") ? '<div class="empty">No attack paths found from the internet or other AWS accounts to your data.</div>' : '<div class="hint">Attack-path analysis is part of Cloud Professional.</div>'}
      <div class="card" style="margin-top:16px"><div class="card-h"><h2>Findings</h2><div class="grow"></div><span class="small muted">${findings.length}</span></div>
        ${findings.length ? `<table class="tbl"><thead><tr><th>Severity</th><th>Finding</th><th>Area</th><th>Region</th></tr></thead><tbody>
          ${findings.map((f, i) => `<tr class="click" data-i="${i}"><td>${sev(f.severity)}</td><td><div class="ftitle">${esc(f.title)}</div><div class="furl ellipsis mono">${esc(f.resource || "")}</div></td>
            <td class="small">${esc(f.service)} · ${esc(CAT[f.category] || f.category)}</td><td class="small mono">${esc(f.region || "global")}</td></tr>
            <tr class="cloud-detail" data-d="${i}" hidden><td colspan="4"><div style="padding:6px 2px 10px">
              <p style="margin:0 0 6px">${esc(f.description)}</p><p style="margin:0 0 6px"><b>Fix:</b> ${esc(f.remediation)}</p>
              ${f.fix && f.fix.cli ? `<div class="small">Proposed command (review before running; Cataphract never runs it):</div><pre class="code">${esc(f.fix.cli)}</pre>` : ""}
              ${f.fix && f.fix.policy ? `<div class="small">Proposed policy:</div>${pre(f.fix.policy)}` : ""}
              ${(f.compliance || []).length ? `<div class="small muted">${f.compliance.map(esc).join(" · ")}</div>` : ""}
              <details><summary class="small">Evidence</summary>${pre(f.evidence)}</details></div></td></tr>`).join("")}
          </tbody></table>` : '<div class="empty">No findings.</div>'}</div>`;
    view.onclick = (e) => {
      const r = e.target.closest("tr[data-i]");
      if (!r) return;
      const det = view.querySelector(`tr[data-d="${r.dataset.i}"]`);
      det.hidden = !det.hidden;
    };
  }

  window.CataphractCloud = { viewCloud, viewAssessment, stop };
})();
