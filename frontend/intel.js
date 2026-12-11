/* Cataphract vulnerability intelligence views. All server-derived strings are escaped. */
(() => {
  "use strict";
  const S = () => window.Cataphract;
  let poll = null;
  const stop = () => { if (poll) { clearTimeout(poll); poll = null; } };
  const can = (r) => ["viewer", "member", "admin", "owner"].indexOf(window.CataphractViews.role?.() || "viewer") >= ["viewer", "member", "admin", "owner"].indexOf(r);
  const TIER_BAND = { P1: "≥ 70 · KEV", P2: "55–69", P3: "30–54", P4: "< 30" };
  const TIER_LABEL = { P1: "Fix now", P2: "Fix soon", P3: "Plan", P4: "Backlog" };

  function tierBadge(i) {
    const { esc } = S();
    if (!i || !i.tier) return '<span class="dim small">—</span>';
    return `<span class="tier ${esc(i.tier)}" title="${esc(TIER_LABEL[i.tier] || "")} · score ${esc(i.score)}">${esc(i.tier)}<b>${Math.round(i.score)}</b></span>`;
  }
  function threatChips(i) {
    const { esc } = S();
    if (!i) return "";
    const out = [];
    if ((i.kev || []).length) out.push(`<span class="tchip kev" title="CISA Known Exploited Vulnerabilities">KEV${i.kev.some((k) => k.ransomware) ? " · ransomware" : ""}</span>`);
    if (i.epss) out.push(`<span class="tchip" title="EPSS: probability of exploitation in 30 days">EPSS ${(i.epss.epss * 100).toFixed(1)}%</span>`);
    if (i.reachable === false) out.push('<span class="tchip dim" title="No import of this package found in the code">not imported</span>');
    if (i.reachable === true) out.push('<span class="tchip" title="Package is imported by the code">imported</span>');
    return out.join("");
  }

  /** Drawer section for a finding (used by the scan findings drawer). */
  function priorityBlock(f) {
    const { esc } = S();
    const i = f.intel || {};
    if (!i.reasons) return "";
    const kev = (i.kev || []).map((k) => `<div class="kev-box"><b>${esc(k.cve)}</b> is actively exploited (CISA KEV)${k.ransomware ? " and used in ransomware campaigns" : ""}.
        <div class="small muted">Added ${esc(k.date_added)} · federal remediation due ${esc(k.due_date)}${k.action ? ` · ${esc(k.action)}` : ""}</div></div>`).join("");
    return `<div class="sec"><h3>Priority</h3><div class="row" style="gap:10px;margin-bottom:8px">${tierBadge(i)}<span class="small muted">${esc(TIER_LABEL[i.tier] || "Not actionable")}</span>${threatChips(i)}</div>
      ${kev}<ul class="reasons">${i.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
      ${(i.cves || []).length ? `<div class="small" style="margin-top:6px">CVEs: ${i.cves.map((c) => `<a href="#/intel/cve/${esc(c)}" class="mono">${esc(c)}</a>`).join(" ")}</div>` : ""}</div>`;
  }

  function feedLine(name, label, f) {
    const { esc, ago } = S();
    const state = f.ok == null ? '<span class="dim">not fetched yet</span>' : f.ok ? '<span style="color:var(--ok)">ok</span>' : `<span style="color:var(--err)" title="${esc(f.error || "")}">error</span>`;
    return `<div class="row small" style="justify-content:space-between"><span>${label}</span><span>${state} · ${f.cached_records ?? 0} cached${f.updated ? " · " + ago(f.updated) : ""}</span></div>`;
  }

  async function viewIntel() {
    stop();
    const { api, esc, crumbs, toast } = S();
    crumbs("<b>Threat intelligence</b>");
    const view = document.getElementById("view");
    const ov = await api("/api/intel/overview?limit=200");
    const fd = ov.feeds;
    view.innerHTML = `
      <div style="margin-bottom:18px"><h1 class="page">Threat intelligence</h1>
        <div class="sub">Every open finding across your latest scans and repository dependency scans, ranked by what Cataphract proved and what attackers are exploiting right now (CISA KEV, EPSS).</div></div>
      <div class="kpis" style="grid-template-columns:repeat(5,1fr)">
        ${["P1", "P2", "P3", "P4"].map((t) => `<div class="card kpi"><span class="sn" title="Priority score band">${TIER_BAND[t]}</span><div class="l"><span class="tier ${t}" style="padding:0 6px">${t}</span>${TIER_LABEL[t]}</div><div class="v">${ov.tiers[t]}</div></div>`).join("")}
        <div class="card kpi" title="Source: CISA Known Exploited Vulnerabilities catalog"><div class="l"><span class="tchip kev">KEV</span>Exploited</div><div class="v">${ov.kev_count}</div></div>
      </div>
      <div class="grid g-2 intel-grid" style="align-items:start">
        <div class="card"><div class="card-h"><h2>Prioritized findings</h2><div class="grow"></div><span class="small muted">${ov.sources.scans} targets · ${ov.sources.repositories} repositories</span></div>
          ${ov.items.length ? `<table class="tbl"><thead><tr><th>Evidence no.</th><th>Priority</th><th>Finding</th><th>Verification</th><th>Source</th><th>Threat</th></tr></thead><tbody>
          ${ov.items.map((it) => { const f = it.finding, s = it.source;
            const href = s.kind === "scan" ? `#/scan/${esc(s.id)}/findings` : `#/intel/deps/${esc(s.scan_id)}`;
            return `<tr class="click" data-href="${href}"><td class="serial">${S().serial("F", f.id)}</td><td>${tierBadge(f.intel)}</td><td><div class="ftitle">${esc(f.title)}</div><div class="furl ellipsis">${esc(f.url || "")}${f.parameter ? " · " + esc(f.parameter) : ""}</div></td>
              <td>${S().verified(f)}</td>
              <td class="small src"><div class="ellipsis mono">${esc(s.name.replace(/^https?:\/\//, ""))}</div><div class="dim">${s.kind === "scan" ? "web target" : "repository"}</div></td><td class="threat">${threatChips(f.intel)}</td></tr>`; }).join("")}
          </tbody></table>` : `<div class="empty">No prioritized findings yet. Run a scan, or scan a repository's dependencies from <a href="#/repos">Repositories</a>.</div>`}</div>
        <div>
          <div class="card"><div class="card-h"><h2>Feeds</h2><div class="grow"></div>${can("admin") ? '<button class="btn" id="intel-refresh">Refresh now</button>' : ""}</div>
            <div class="card-b" style="display:grid;gap:8px">${fd.enabled ? "" : '<div class="hint">Threat intelligence is disabled on this instance (CATAPHRACT_INTEL=0).</div>'}
              ${feedLine("kev", "CISA KEV catalog", fd.kev)}${feedLine("epss", "FIRST EPSS scores", fd.epss)}${feedLine("osv", "OSV advisories", fd.osv)}
              <div class="hint">KEV refreshes automatically. When a CVE that affects you is added, channels subscribed to <b>exploited</b> are alerted.</div></div></div>
          <form class="card" id="cve-form" style="margin-top:16px"><div class="card-h"><h2>CVE lookup</h2></div><div class="card-b">
            <div class="row"><input class="inp mono" name="cve" placeholder="CVE-2021-44228" required pattern="[Cc][Vv][Ee]-\\d{4}-\\d{4,7}" style="flex:1"><button class="btn primary">Look up</button></div>
            <div class="hint">Shows KEV status, EPSS and which of your targets and repositories are affected.</div></div></form>
        </div>
      </div>`;
    view.onclick = (e) => { const tr = e.target.closest("tr[data-href]"); if (tr) location.hash = tr.dataset.href; };
    document.getElementById("cve-form").addEventListener("submit", (e) => { e.preventDefault(); location.hash = `#/intel/cve/${new FormData(e.target).get("cve").trim().toUpperCase()}`; });
    document.getElementById("intel-refresh")?.addEventListener("click", async (e) => {
      e.target.disabled = true;
      try { const r = await api("/api/intel/refresh", { method: "POST" }); toast(r.result.ok ? `KEV refreshed · ${r.result.added} new` : `Refresh failed: ${r.result.error}`); viewIntel(); }
      catch (err) { toast(err.message); e.target.disabled = false; }
    });
  }

  async function viewCve(id) {
    stop();
    const { api, esc, crumbs, ago } = S();
    crumbs(`<a href="#/intel">Threat intelligence</a> / <b class="mono">${esc(id)}</b>`);
    const view = document.getElementById("view");
    let c;
    try { c = await api(`/api/intel/cve/${encodeURIComponent(id)}`); } catch (e) { view.innerHTML = `<div class="empty" style="color:var(--err)">${esc(e.message)}</div>`; return; }
    view.innerHTML = `<div style="margin-bottom:18px"><h1 class="page mono">${esc(c.cve)}</h1>
        <div class="sub"><a href="${esc(c.links.nvd)}" target="_blank" rel="noopener noreferrer">NVD</a> · <a href="${esc(c.links.osv)}" target="_blank" rel="noopener noreferrer">OSV</a></div></div>
      <div class="grid g-2">
        <div class="card"><div class="card-h"><h2>Exploitation</h2></div><div class="card-b">
          ${c.kev ? `<div class="kev-box"><b>Actively exploited</b>: listed in CISA KEV as “${esc(c.kev.name)}” (${esc(c.kev.vendor)} ${esc(c.kev.product)}).
              <div class="small muted">Added ${esc(c.kev.date_added)} · federal due date ${esc(c.kev.due_date)}${c.kev.ransomware ? " · known ransomware use" : ""}</div>
              ${c.kev.action ? `<div class="small" style="margin-top:6px">${esc(c.kev.action)}</div>` : ""}</div>` : '<div class="small">Not in the CISA KEV catalog (no confirmed in-the-wild exploitation listed).</div>'}
          <div style="margin-top:12px">${c.epss ? `<div class="l small muted">EPSS (30-day exploitation probability)</div><div style="font-size:24px;font-weight:650">${(c.epss.epss * 100).toFixed(2)}%</div>
              <div class="small muted">higher than ${(c.epss.percentile * 100).toFixed(0)}% of all CVEs · ${esc(c.epss.day || "")}</div>` : '<div class="small muted">No EPSS score available.</div>'}</div>
        </div></div>
        <div class="card"><div class="card-h"><h2>Your exposure</h2></div>
          ${c.exposures.length ? `<table class="tbl"><tbody>${c.exposures.map((e) => `<tr><td><span class="tag">${e.source_kind === "target" ? "target" : "repo"}</span></td>
              <td><div class="ftitle">${esc(e.title)}</div><div class="furl">${esc(e.source_id)} · seen ${ago(e.updated)}</div></td>
              <td>${e.source_kind === "target" ? `<a class="btn" href="#/scan/${esc(e.ref)}/findings">Open</a>` : `<a class="btn" href="#/intel/deps/${esc(e.ref)}">Open</a>`}</td></tr>`).join("")}</tbody></table>`
            : '<div class="empty">None of your latest scans or dependency scans reference this CVE.</div>'}</div>
      </div>`;
  }

  function depRows(findings, image) {
    const { esc } = S();
    return findings.map((f, n) => { const e = f.evidence, i = f.intel || {};
      return `<tr class="click" data-dep="${n}"><td>${tierBadge(i)}</td><td>${S().sev(f.severity)}</td>
        <td><div class="ftitle mono">${esc(f.parameter)}</div><div class="furl">${esc(e.ecosystem)} · ${image ? "installed" : e.direct ? "direct" : "transitive"} · ${e.advisories.length} advisor${e.advisories.length === 1 ? "y" : "ies"}</div></td>
        <td class="mono small">${esc(e.file)}${e.line ? ":" + esc(e.line) : ""}</td><td class="mono small">${e.fixed_version ? esc(e.fixed_version) : '<span class="dim">no fix</span>'}</td>
        <td>${threatChips(i)}</td></tr>
        <tr class="dep-x" id="dep-x-${n}" hidden><td colspan="6"><div class="grid g-2"><div>${priorityBlock(f)}</div><div class="sec"><h3>Advisories</h3>
          ${e.advisories.map((a) => `<div class="small" style="margin-bottom:8px"><a href="${esc(a.url)}" target="_blank" rel="noopener noreferrer" class="mono">${esc(a.id)}</a>
            ${a.cves.map((c) => `<a href="#/intel/cve/${esc(c)}" class="mono">${esc(c)}</a>`).join(" ")} · CVSS ${esc(a.cvss)}${a.fixed.length ? ` · fixed in ${esc(a.fixed.join(", "))}` : ""}
            <div class="muted">${esc(a.summary)}</div></div>`).join("")}</div></div></td></tr>`; }).join("");
  }

  async function viewDeps(sid) {
    stop();
    const { api, esc, crumbs, ago, pill } = S();
    const view = document.getElementById("view");
    const d = await api(`/api/intel/dependency-scans/${encodeURIComponent(sid)}`);
    crumbs(`<a href="#/repos">Repositories</a> / <a href="#/repos/${esc(d.repo_id)}">${esc(d.repo_name || d.repo_id)}</a> / <b>Dependencies</b>`);
    if (["queued", "running"].includes(d.status)) {
      view.innerHTML = `<div class="empty">${pill(d.status)} Scanning lockfiles and matching advisories…</div>`;
      poll = setTimeout(() => viewDeps(sid), 1500);
      return;
    }
    if (d.status !== "completed") { view.innerHTML = `<div class="empty"><div style="color:var(--err)">Dependency scan failed: ${esc(d.error || "unknown error")}</div></div>`; return; }
    const s = d.summary, fs = d.doc.findings || [];
    view.innerHTML = `<div class="row" style="margin-bottom:18px"><div><h1 class="page">Dependency scan</h1>
        <div class="sub">${esc(d.branch)} @ <span class="mono">${esc((d.commit_sha || "").slice(0, 10))}</span> · ${ago(d.finished)} · ${esc((s.ecosystems || []).join(", ") || "no ecosystems")}</div></div>
        <div class="grow"></div><a class="btn" href="/api/intel/dependency-scans/${esc(sid)}/sbom.json">Download CycloneDX</a></div>
      ${S().notCompleted(d.doc.incomplete)}
      <div class="kpis" style="grid-template-columns:repeat(6,1fr)">
        <div class="card kpi"><div class="l">Packages</div><div class="v">${s.packages}</div></div>
        <div class="card kpi"><div class="l">Vulnerable</div><div class="v">${s.vulnerable_packages}</div></div>
        ${["P1", "P2", "P3"].map((t) => `<div class="card kpi"><div class="l"><span class="tier ${t}" style="padding:0 6px">${t}</span>${TIER_LABEL[t]}</div><div class="v">${s.priority?.tiers?.[t] ?? 0}</div></div>`).join("")}
        <div class="card kpi"><div class="l"><span class="tchip kev">KEV</span>Exploited</div><div class="v">${s.priority?.kev_findings ?? 0}</div></div>
      </div>
      <div class="card">${fs.length ? `<table class="tbl" id="dep-tbl"><thead><tr><th>Priority</th><th>Severity</th><th>Package</th><th>Declared at</th><th>Fixed in</th><th>Threat</th></tr></thead>
        <tbody>${depRows(fs)}</tbody></table>` : '<div class="empty">No known-vulnerable package versions found.</div>'}</div>
      ${licenceCard(d.doc.licenses)}
      ${(d.doc.unpinned || []).length ? `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Unpinned requirements</h2><span class="small muted">versions can't be matched exactly; pin them to scan precisely</span></div>
        <table class="tbl"><tbody>${d.doc.unpinned.map((u) => `<tr><td class="mono">${esc(u.name)}</td><td class="mono small">${esc(u.file)}:${esc(u.line)}</td><td class="mono small muted">${esc(u.spec)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      <div class="small muted" style="margin-top:12px">Manifests: ${(d.doc.manifests || []).map((m) => `<span class="mono">${esc(m)}</span>`).join(", ") || "none found"}${d.doc.truncated ? " · results truncated" : ""}</div>`;
    view.onclick = (e) => { const tr = e.target.closest("tr[data-dep]"); if (tr) { const x = document.getElementById(`dep-x-${tr.dataset.dep}`); x.hidden = !x.hidden; } };
  }

  const LIC_LABEL = { network_copyleft: "Network copyleft", non_commercial: "Non-commercial", strong_copyleft: "Strong copyleft",
    weak_copyleft: "Weak copyleft", unknown: "Unknown", permissive: "Permissive", public_domain: "Public domain" };
  const LIC_SEV = { network_copyleft: "high", non_commercial: "high", strong_copyleft: "medium", unknown: "low", weak_copyleft: "info",
    permissive: "info", public_domain: "info" };

  /** Licence risk for every package in a dependency scan (scans made before licence checks have none). */
  function licenceCard(lic) {
    const { esc, sev } = S();
    if (!lic) return "";
    const counts = Object.entries(lic.counts || {}).filter(([, n]) => n);
    const issues = lic.issues || [];
    return `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Licences</h2>
        <span class="small muted">${lic.packages.length} package${lic.packages.length === 1 ? "" : "s"} · ${lic.needs_review} need${lic.needs_review === 1 ? "s" : ""} a decision</span></div>
      <div class="card-b" style="display:flex;flex-wrap:wrap;gap:6px;padding-bottom:4px">${counts.map(([c, n]) =>
        `<span class="tchip${["permissive", "public_domain"].includes(c) ? " dim" : ""}">${esc(LIC_LABEL[c] || c)} <b style="margin-left:5px">${n}</b></span>`).join("")}</div>
      ${issues.length ? `<table class="tbl"><thead><tr><th>Risk</th><th>Package</th><th>Licence</th><th>What it means</th><th>Declared at</th></tr></thead><tbody>
        ${issues.map((i) => `<tr><td>${sev(i.severity)}</td>
          <td><b class="mono">${esc(i.name)}</b><span class="mono dim">@${esc(i.version)}</span><div class="small dim">${i.direct ? "direct" : "transitive"} · ${esc(i.ecosystem)}</div></td>
          <td class="small">${esc(i.license || "none declared")}<div class="dim">${esc(i.risk)}</div></td>
          <td class="small" style="max-width:420px">${esc(i.why)}</td>
          <td class="mono small">${esc(i.file || "")}${i.line ? ":" + esc(i.line) : ""}</td></tr>`).join("")}</tbody></table>`
        : '<div class="card-b small dim" style="padding-top:8px">Every package uses a permissive or public-domain licence.</div>'}</div>`;
  }

  /** Dependency card on the repository detail panel. */
  async function repoCard(el, repo) {
    const { api, esc, ago, toast, pill } = S();
    const load = async () => {
      let list = [];
      try { list = await api(`/api/repos/${repo.id}/dependencies`); } catch { /* ignore */ }
      const busy = list.some((x) => ["queued", "running"].includes(x.status));
      el.innerHTML = `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Dependencies</h2><span class="small muted">lockfiles matched against OSV, ranked by KEV/EPSS</span><div class="grow"></div>
          ${can("member") ? `<button class="btn" id="dep-start" ${busy ? "disabled" : ""}>${busy ? "Scanning…" : "Scan dependencies"}</button>` : ""}</div>
        ${list.length ? `<table class="tbl"><tbody>${list.slice(0, 5).map((x) => `<tr class="click" data-href="#/intel/deps/${esc(x.id)}"><td>${pill(x.status)}</td>
            <td class="small">${x.status === "completed" ? `${x.summary.vulnerable_packages} vulnerable of ${x.summary.packages} packages · P1 ${x.summary.priority?.tiers?.P1 ?? 0} · KEV ${x.summary.priority?.kev_findings ?? 0}${x.summary.license_review ? ` · ${x.summary.license_review} licence${x.summary.license_review === 1 ? "" : "s"} to review` : ""}` : esc(x.error || "")}</td>
            <td class="small muted">${esc(x.branch || "")} ${ago(x.created)}</td></tr>`).join("")}</tbody></table>` : '<div class="card-b dim small">No dependency scans yet.</div>'}</div>`;
      el.onclick = (e) => { const tr = e.target.closest("tr[data-href]"); if (tr) location.hash = tr.dataset.href; };
      document.getElementById("dep-start")?.addEventListener("click", async () => {
        try { await api(`/api/repos/${repo.id}/dependencies`, { method: "POST" }); toast("Dependency scan started"); load(); } catch (err) { toast(err.message); }
      });
      if (busy) poll = setTimeout(load, 2000);
    };
    stop();
    load();
  }

  /** Container images: scan a public image, list past scans. */
  async function viewImages() {
    stop();
    const { api, esc, crumbs, ago, pill, toast } = S();
    const view = document.getElementById("view");
    crumbs("<b>Container images</b>");
    let list = [];
    try { list = await api("/api/intel/image-scans"); } catch (err) { view.innerHTML = `<div class="empty">${esc(err.message)}</div>`; return; }
    const busy = list.some((x) => ["queued", "running"].includes(x.status));
    view.innerHTML = `<div class="row" style="margin-bottom:18px"><div><h1 class="page">Container images</h1>
        <div class="sub">Public images pulled layer by layer from their registry. Debian, Ubuntu and Alpine packages, plus Python and npm packages inside the image, are matched against OSV and ranked by KEV and EPSS. Nothing in the image is run.</div></div></div>
      ${can("member") ? `<div class="card" style="margin-bottom:16px"><form id="img-form" class="card-b row" style="gap:10px;flex-wrap:wrap">
          <input id="img-ref" class="inp mono" style="flex:1;min-width:240px;width:auto" placeholder="nginx:1.25 · ghcr.io/owner/app:v1.2" maxlength="300" required aria-label="Image reference">
          <button class="btn primary" type="submit">Scan image</button></form>
        <div class="card-b small dim" style="padding-top:0">Docker Hub, GitHub Container Registry and other registries that allow anonymous pulls. Private images aren't supported yet.</div></div>` : ""}
      <div class="card">${list.length ? `<table class="tbl"><thead><tr><th>Status</th><th>Image</th><th>Result</th><th>When</th></tr></thead><tbody>
        ${list.map((x) => `<tr class="click" data-href="#/images/${esc(x.id)}"><td>${pill(x.status)}</td><td class="mono">${esc(x.image)}</td>
          <td class="small">${x.status === "completed" ? `${x.summary.vulnerable_packages} vulnerable of ${x.summary.packages} packages${x.summary.os ? ` · ${esc(x.summary.os)}` : ""}` : esc(x.error || "")}</td>
          <td class="small muted">${ago(x.created)}</td></tr>`).join("")}</tbody></table>` : '<div class="empty">No images scanned yet.</div>'}</div>`;
    view.onclick = (e) => { const tr = e.target.closest("tr[data-href]"); if (tr) location.hash = tr.dataset.href; };
    document.getElementById("img-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = e.target.querySelector("button");
      btn.disabled = true;
      try {
        const r = await api("/api/intel/image-scans", { method: "POST", body: JSON.stringify({ image: document.getElementById("img-ref").value }) });
        toast(`Scanning ${r.image}`); location.hash = `#/images/${r.id}`;
      } catch (err) { toast(err.message); btn.disabled = false; }
    });
    if (busy) poll = setTimeout(viewImages, 3000);
  }

  async function viewImage(sid) {
    stop();
    const { api, esc, crumbs, ago, pill } = S();
    const view = document.getElementById("view");
    const d = await api(`/api/intel/image-scans/${encodeURIComponent(sid)}`);
    crumbs(`<a href="#/images">Container images</a> / <b class="mono">${esc(d.image)}</b>`);
    if (["queued", "running"].includes(d.status)) {
      view.innerHTML = `<div class="empty">${pill(d.status)} Pulling layers and reading package databases…</div>`;
      poll = setTimeout(() => viewImage(sid), 2000);
      return;
    }
    if (d.status !== "completed") { view.innerHTML = `<div class="empty"><div style="color:var(--err)">Image scan failed: ${esc(d.error || "unknown error")}</div></div>`; return; }
    const s = d.summary, fs = d.doc.findings || [];
    const ecos = Object.entries(s.ecosystems || {}).map(([k, n]) => `${esc(k)} ${n}`).join(" · ");
    view.innerHTML = `<div class="row" style="margin-bottom:18px"><div><h1 class="page mono" style="font-size:24px">${esc(d.image)}</h1>
        <div class="sub">${esc(s.os || "Unknown OS")} · ${s.layers} layer${s.layers === 1 ? "" : "s"} · ${Math.round((s.size_bytes || 0) / 1e6)} MB · ${ago(d.finished)}${d.digest ? ` · <span class="mono">${esc(d.digest.slice(0, 19))}</span>` : ""}</div></div></div>
      ${S().notCompleted(d.doc.incomplete)}
      <div class="kpis" style="grid-template-columns:repeat(6,1fr)">
        <div class="card kpi"><div class="l">Packages</div><div class="v">${s.packages}</div></div>
        <div class="card kpi"><div class="l">Vulnerable</div><div class="v">${s.vulnerable_packages}</div></div>
        ${["P1", "P2", "P3"].map((t) => `<div class="card kpi"><div class="l"><span class="tier ${t}" style="padding:0 6px">${t}</span>${TIER_LABEL[t]}</div><div class="v">${s.priority?.tiers?.[t] ?? 0}</div></div>`).join("")}
        <div class="card kpi"><div class="l"><span class="tchip kev">KEV</span>Exploited</div><div class="v">${s.priority?.kev_findings ?? 0}</div></div>
      </div>
      ${d.doc.os_note ? `<div class="card" style="margin-bottom:16px"><div class="card-b small" style="color:var(--warn)">${esc(d.doc.os_note)}</div></div>` : ""}
      <div class="card">${fs.length ? `<table class="tbl"><thead><tr><th>Priority</th><th>Severity</th><th>Package</th><th>Found at</th><th>Fixed in</th><th>Threat</th></tr></thead>
        <tbody>${depRows(fs, true)}</tbody></table>` : '<div class="empty">No known-vulnerable package versions found.</div>'}</div>
      <div class="small muted" style="margin-top:12px">Packages by source: ${ecos || "none found"}${d.doc.truncated ? " · results truncated" : ""}</div>`;
    view.onclick = (e) => { const tr = e.target.closest("tr[data-dep]"); if (tr) { const x = document.getElementById(`dep-x-${tr.dataset.dep}`); x.hidden = !x.hidden; } };
  }

  window.CataphractIntel = { viewIntel, viewCve, viewDeps, viewImages, viewImage, repoCard, priorityBlock, tierBadge, threatChips, stop };
})();
