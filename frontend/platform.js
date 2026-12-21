/* Cataphract platform views: auth, repositories, remediation jobs, settings.
   All server/repository-derived strings are HTML-escaped via S.esc. */
(() => {
  "use strict";
  const S = () => window.Cataphract;
  const TERMINAL = ["ready", "approved", "published", "rejected", "no_fix", "failed", "discarded", "rolled_back", "investigated", "recommendation_only"];
  const CLASS_INFO = {
    confirmed_source: ["Confirmed in source", "Runtime finding traced to a concrete source location with a data-flow path.", "ok"],
    static_potential: ["Potential (static)", "Static analysis found matching code, but it is not proven to be this runtime finding.", "warn"],
    runtime_only: ["Runtime only", "Observed at runtime; no corresponding source-level evidence was found.", "muted"],
    unmappable: ["Not mappable", "This finding type cannot be attributed to application source code.", "muted"],
  };
  let me = null;
  let jobPoll = null;
  const stopPoll = () => { if (jobPoll) { clearTimeout(jobPoll); jobPoll = null; } };
  const role = () => me?.org?.role || "viewer";
  const can = (r) => ["viewer", "member", "admin", "owner"].indexOf(role()) >= ["viewer", "member", "admin", "owner"].indexOf(r);

  // ============================================================ auth
  async function boot() {
    const st = await fetch("/api/auth/state", { credentials: "same-origin" }).then((r) => r.json()).catch(() => ({ authenticated: false }));
    if (location.pathname.startsWith("/integrations/github/callback") && st.authenticated) {
      me = st;
      renderFoot();
      await githubCallback();
      return false;
    }
    if (!st.authenticated) { showAuth(st.signup_open, st.password_reset_email); return false; }
    me = st;
    renderFoot();
    refreshJobCount();
    return true;
  }

  function renderFoot() {
    const { esc } = S();
    const orgs = me.orgs || [];
    document.getElementById("side-foot").innerHTML = `
      <div class="who"><div class="avatar">${esc((me.user.email || "?")[0].toUpperCase())}</div>
        <div class="grow"><div class="ellipsis who-name">${esc(me.user.email)}</div>
        ${orgs.length > 1 ? `<select class="inp org-switch" id="org-switch">${orgs.map((o) => `<option value="${esc(o.id)}" ${o.id === me.org.id ? "selected" : ""}>${esc(o.name)}</option>`).join("")}</select>`
          : `<div class="dim ellipsis">${esc(me.org.name)} · ${esc(me.org.role)}</div>`}</div>
        <button class="btn ghost" id="logout" title="Sign out" aria-label="Sign out"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M15 3h4a2 2 0 012 2v14a2 2 0 01-2 2h-4M10 17l5-5-5-5M15 12H3"/></svg></button></div>
      <button class="btn ghost theme-toggle" id="theme-toggle">${window.CataphractTheme?.get() === "light" ? "Dark theme" : "Light theme"}</button>`;
    const tt = document.getElementById("theme-toggle");
    tt.onclick = () => { const v = window.CataphractTheme.get() === "light" ? "dark" : "light"; window.CataphractTheme.set(v); tt.textContent = v === "light" ? "Dark theme" : "Light theme"; };
    document.getElementById("logout").onclick = async () => { await S().api("/api/auth/logout", { method: "POST" }).catch(() => {}); location.hash = ""; location.reload(); };
    const sw = document.getElementById("org-switch");
    if (sw) sw.onchange = async () => { await S().api("/api/auth/switch-org", { method: "POST", body: JSON.stringify({ org_id: sw.value }) }); location.hash = ""; location.reload(); };
  }

  function showAuth(signupOpen, resetByEmail) {
    const el = document.getElementById("auth-screen");
    if (!el.hidden) return;
    el.hidden = false;
    const qs = new URLSearchParams(location.search);
    let mode = qs.has("login") ? "login" : qs.has("signup") && signupOpen ? "register" : signupOpen ? "register" : "login";
    const ssoErr = qs.get("sso_error");
    if (ssoErr) { mode = "sso"; history.replaceState(null, "", "/"); }
    const resetToken = qs.get("reset");
    if (resetToken) { mode = "reset"; history.replaceState(null, "", "/"); }  // keep the token out of history and Referer
    const verifyToken = qs.get("verify");
    if (verifyToken) { mode = "login"; history.replaceState(null, "", "/"); }
    if (resetByEmail === undefined) {  // shown after a session expired: the caller did not have the server state
      fetch("/api/auth/state", { credentials: "same-origin" }).then((r) => r.json())
        .then((st) => { resetByEmail = !!st.password_reset_email; if (mode === "forgot") draw(); }).catch(() => {});
    }
    let pending = null;  // e-mail and password held while the authenticator code is asked for
    let notice = "", problem = "";
    let unverified = "";  // address waiting for its confirmation link
    const brand = `<div class="brand"><img class="mark" src="/static/brand/mark.svg" alt=""><div><b>CATAPHRACT</b><span>Security intelligence &amp; remediation</span></div></div>`;
    const fld = (id, label, input) => `<label class="lbl" for="${id}">${label}</label>${input.replace("<input ", `<input id="${id}" `)}`;
    const btn = (text) => `<button class="btn accent" style="width:100%;justify-content:center;height:38px;margin-top:8px">${text}</button>`;
    const link = (id, text, top = 12) => `<div class="small muted" style="margin-top:${top}px;text-align:center"><a href="#" id="${id}">${text}</a></div>`;
    const post = async (path, data) => {
      const r = await fetch(path, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-Cataphract-CSRF": "1" }, body: JSON.stringify(data) });
      return { r, b: await r.json().catch(() => ({})) };
    };
    const fail = (b, fallback) => { const d = b.detail; document.getElementById("auth-err").textContent = typeof d === "string" ? d : d?.message || fallback; };
    const go = (m) => { mode = m; notice = ""; problem = ""; draw(); };
    const draw = () => {
      if (mode === "sso") {
        el.innerHTML = `<div class="auth-card">${brand}<h2>Sign in with SSO</h2>
          <form id="sso-form">${fld("auth-email", "Work e-mail", `<input class="inp" type="email" name="email" autocomplete="username" required>`)}
            <div class="auth-err" id="auth-err" role="alert"></div>${btn("Continue")}</form>
          ${link("to-pw", "Sign in with a password instead", 14)}</div>`;
        if (ssoErr) document.getElementById("auth-err").textContent = ssoErr;
        document.getElementById("to-pw").addEventListener("click", (e) => { e.preventDefault(); go("login"); });
        document.getElementById("sso-form").addEventListener("submit", async (e) => {
          e.preventDefault();
          const { r, b } = await post("/api/auth/sso/start", { email: new FormData(e.target).get("email") });
          if (r.ok && b.url) location.href = b.url;
          else fail(b, "Single sign-on is unavailable");
        });
        el.querySelector("input")?.focus();
        return;
      }
      if (mode === "forgot") {
        el.innerHTML = `<div class="auth-card">${brand}<h2>Reset your password</h2>
          ${resetByEmail ? `<form id="forgot-form">${fld("auth-email", "Email", `<input class="inp" type="email" name="email" autocomplete="username" required>`)}
            <div class="hint">We will e-mail a link that sets a new password. It works once, for one hour.</div>
            <div class="auth-err" id="auth-err" role="alert"></div><div class="auth-ok small" id="auth-ok" role="status"></div>${btn("Send reset link")}</form>`
            : `<p class="small muted" style="text-wrap:pretty">This server does not send e-mail, so ask an administrator of your organization for a reset link. Admins create one in Settings → Members, next to your name.</p>`}
          ${link("to-login", "Back to sign in", 14)}</div>`;
        document.getElementById("to-login").addEventListener("click", (e) => { e.preventDefault(); go("login"); });
        document.getElementById("forgot-form")?.addEventListener("submit", async (e) => {
          e.preventDefault();
          document.getElementById("auth-err").textContent = "";
          const { r, b } = await post("/api/auth/password-reset/request", { email: new FormData(e.target).get("email") });
          if (r.ok) { document.getElementById("auth-ok").textContent = b.message; e.target.querySelector("button").disabled = true; }
          else fail(b, "Could not send a reset link");
        });
        el.querySelector("input")?.focus();
        return;
      }
      if (mode === "reset") {
        el.innerHTML = `<div class="auth-card">${brand}<h2>Choose a new password</h2>
          <form id="reset-form">${fld("auth-newpw", "New password", `<input class="inp" type="password" name="new_password" autocomplete="new-password" required minlength="12">`)}
            <div class="hint">At least 12 characters. Every session of this account is signed out.</div>
            <div class="auth-err" id="auth-err" role="alert"></div>${btn("Set password")}</form>
          ${link("to-login", "Back to sign in", 14)}</div>`;
        document.getElementById("to-login").addEventListener("click", (e) => { e.preventDefault(); go("login"); });
        document.getElementById("reset-form").addEventListener("submit", async (e) => {
          e.preventDefault();
          const { r, b } = await post("/api/auth/password-reset/confirm", { token: resetToken, new_password: new FormData(e.target).get("new_password") });
          if (r.ok) { mode = "login"; notice = "Password changed. Sign in with the new password."; draw(); }
          else fail(b, "Could not reset the password");
        });
        el.querySelector("input")?.focus();
        return;
      }
      if (mode === "verify-sent") {
        el.innerHTML = `<div class="auth-card">${brand}<h2>Confirm your e-mail address</h2>
          <p class="small muted" style="text-wrap:pretty">${notice || "We sent a confirmation link. Open it to finish setting up your account, then sign in."}</p>
          <div class="auth-err" id="auth-err" role="alert"></div><div class="auth-ok small" id="auth-ok" role="status"></div>
          ${unverified ? `<button class="btn ghost" id="resend" style="width:100%;justify-content:center;height:38px;margin-top:8px">Send the link again</button>` : ""}
          ${link("to-login", "Back to sign in", 14)}</div>`;
        document.getElementById("to-login").addEventListener("click", (e) => { e.preventDefault(); go("login"); });
        document.getElementById("resend")?.addEventListener("click", async (e) => {
          const { r, b } = await post("/api/auth/verify-email/resend", { email: unverified });
          if (r.ok) { document.getElementById("auth-ok").textContent = b.message; e.target.disabled = true; }
          else fail(b, "Could not send the link");
        });
        return;
      }
      if (mode === "mfa") {
        el.innerHTML = `<div class="auth-card">${brand}<h2>Two-step sign-in</h2>
          <form id="mfa-form">${fld("auth-otp", "Authentication code", `<input class="inp mono" name="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" required>`)}
            <div class="hint">The 6-digit code your authenticator app shows for Cataphract.</div>
            <div class="auth-err" id="auth-err" role="alert"></div>${btn("Verify")}</form>
          ${link("to-login", "Use a different account", 14)}</div>`;
        document.getElementById("to-login").addEventListener("click", (e) => { e.preventDefault(); pending = null; go("login"); });
        document.getElementById("mfa-form").addEventListener("submit", async (e) => {
          e.preventDefault();
          const { r, b } = await post("/api/auth/login", { ...pending, otp: new FormData(e.target).get("otp") });
          if (r.ok) { location.reload(); return; }
          if (!b.detail?.mfa_required) { pending = null; mode = "login"; draw(); }
          fail(b, "Could not sign in");
        });
        el.querySelector("input")?.focus();
        return;
      }
      const reg = mode === "register";
      el.innerHTML = `<div class="auth-card">${brand}
        <h2>${reg ? "Create your organization" : "Sign in"}</h2>
        ${notice ? `<div class="auth-ok small" role="status">${notice}</div>` : ""}
        <form id="auth-form" autocomplete="on">
          ${reg ? fld("auth-org", "Organization", `<input class="inp" name="org_name" autocomplete="organization" required maxlength="120">`)
            + fld("auth-name", "Your name", `<input class="inp" name="name" autocomplete="name" maxlength="120">`) : ""}
          ${fld("auth-email", "Email", `<input class="inp" type="email" name="email" autocomplete="username" required>`)}
          ${fld("auth-pw", "Password", `<input class="inp" type="password" name="password" autocomplete="${reg ? "new-password" : "current-password"}" required minlength="${reg ? 12 : 1}">`)}
          ${reg ? `<div class="hint">At least 12 characters.</div>` : ""}
          <div class="auth-err" id="auth-err" role="alert"></div>
          ${btn(reg ? "Create account" : "Sign in")}
        </form>
        ${!reg ? `<div class="small muted" style="margin-top:12px;display:flex;justify-content:center;gap:16px"><a href="#" id="to-forgot">Forgot password?</a><a href="#" id="to-sso">Sign in with SSO</a></div>` : ""}
        ${signupOpen ? `<div class="small muted" style="margin-top:14px;text-align:center">${reg ? "Already have an account?" : "New to Cataphract?"} <a href="#" id="auth-toggle">${reg ? "Sign in" : "Create an organization"}</a></div>`
          : `<div class="small muted" style="margin-top:14px;text-align:center;text-wrap:balance">New accounts are created by an admin of your organization. Sign-up is closed on this server${location.hostname === "127.0.0.1" || location.hostname === "localhost" ? " (its operator can open it with CATAPHRACT_OPEN_SIGNUP=1)" : ""}.</div>`}
      </div>`;
      if (problem) document.getElementById("auth-err").textContent = problem;
      document.getElementById("to-sso")?.addEventListener("click", (e) => { e.preventDefault(); go("sso"); });
      document.getElementById("to-forgot")?.addEventListener("click", (e) => { e.preventDefault(); go("forgot"); });
      document.getElementById("auth-toggle")?.addEventListener("click", (e) => { e.preventDefault(); go(mode === "login" ? "register" : "login"); });
      document.getElementById("auth-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        const data = Object.fromEntries(new FormData(e.target).entries());
        const { r, b } = await post(`/api/auth/${mode}`, data);
        if (r.ok && b.verification_required) { unverified = data.email; go("verify-sent"); notice = b.message; draw(); return; }
        if (r.ok) { location.reload(); return; }
        if (b.detail?.mfa_required) { pending = { email: data.email, password: data.password }; go("mfa"); return; }
        if (b.detail?.email_unverified) { unverified = data.email; go("verify-sent"); return; }
        fail(b, "Please check the form");
      });
      el.querySelector("input")?.focus();
    };
    draw();
    if (verifyToken) {
      post("/api/auth/verify-email/confirm", { token: verifyToken }).then(({ r, b }) => {
        if (mode !== "login") return;
        if (r.ok) notice = "E-mail address confirmed. Sign in to continue.";
        else problem = typeof b.detail === "string" ? b.detail : "This confirmation link did not work.";
        draw();
      });
    }
  }

  async function refreshJobCount() {
    try {
      const jobs = await S().api("/api/remediation/jobs");
      const active = jobs.filter((j) => !TERMINAL.includes(j.status)).length;
      const ready = jobs.filter((j) => j.status === "ready").length;
      document.getElementById("job-count").textContent = active ? `${active}…` : ready ? `${ready} ready` : (jobs.length || "");
    } catch { /* ignore */ }
  }

  // ============================================================ repositories
  async function viewRepos(focusId) {
    const { api, esc, crumbs, ago } = S();
    crumbs("<b>Repositories</b>");
    const [repos, integ] = await Promise.all([api("/api/repos"), api("/api/integrations")]);
    const admin = can("admin");
    document.getElementById("top-actions").innerHTML = admin ? `<button class="btn primary" id="btn-connect">Connect repository</button>` : "";
    const view = document.getElementById("view");
    view.innerHTML = `
      <div class="row" style="margin-bottom:18px"><div class="grow"><h1 class="page">Repositories</h1>
        <div class="sub">Connect source code so Cataphract can trace findings to their root cause and propose verified fixes.</div></div></div>
      <div id="connect-panel"></div>
      <div class="card">${repos.length ? `<table class="tbl"><thead><tr><th>Repository</th><th>Provider</th><th>Branch</th><th>Associated targets</th><th>Intelligence</th><th></th></tr></thead><tbody>
        ${repos.map((r) => `<tr class="click" data-repo="${esc(r.id)}"><td><div style="font-weight:500">${esc(r.full_name)}</div><div class="furl">${r.web_url ? esc(r.web_url) : "local"}</div></td>
          <td>${providerBadge(r.provider)}</td><td class="mono small">${esc(r.branch)}</td>
          <td class="small">${(r.targets || []).map((t) => `<span class="tag">${esc(t)}</span>`).join(" ") || '<span class="dim">none</span>'}</td>
          <td class="small">${r.intel ? `${esc((r.intel.frameworks || []).join(", ") || "—")} · ${r.intel.routes?.length || 0} routes · analysed ${ago(r.intel.analyzed_at)}` : '<span class="dim">not analysed</span>'}</td>
          <td style="text-align:right">›</td></tr>`).join("")}</tbody></table>`
        : `<div class="empty">No repositories connected yet.${admin ? ` <div style="margin-top:12px"><button class="btn accent" id="btn-connect2">Connect a repository</button></div>` : ""}</div>`}</div>
      <div id="repo-detail"></div>`;
    const open = () => connectPanel(integ);
    document.getElementById("btn-connect")?.addEventListener("click", open);
    document.getElementById("btn-connect2")?.addEventListener("click", open);
    view.onclick = (e) => { const tr = e.target.closest("tr[data-repo]"); if (tr) repoDetail(repos.find((r) => r.id === tr.dataset.repo)); };
    if (focusId) { const r = repos.find((x) => x.id === focusId); if (r) repoDetail(r); }
  }

  function providerBadge(p) {
    return `<span class="tag">${{ github: "GitHub", gitlab: "GitLab", local: "Local git" }[p] || S().esc(p)}</span>`;
  }

  function connectPanel(integ) {
    const { esc, api, toast } = S();
    const el = document.getElementById("connect-panel");
    const gh = integ.github;
    const installs = integ.installations.filter((i) => i.provider === "github");
    el.innerHTML = `<div class="card" style="margin-bottom:16px"><div class="card-h"><h2>Connect a repository</h2><div class="grow"></div><button class="btn ghost" id="cp-close">${S().I.x}</button></div>
      <div class="card-b grid g-3">
        <div class="conn"><h3>GitHub App</h3>
          <p class="small muted">Least privilege: <span class="mono">contents</span> and <span class="mono">pull_requests</span> write, <span class="mono">metadata</span> read, only on repositories you select. Cataphract uses 1-hour installation tokens scoped to a single repository per job.</p>
          ${gh.configured ? `<button class="btn accent" id="gh-install">Install / configure GitHub App</button>
            ${installs.length ? `<div style="margin-top:12px">${installs.map((i) => `<div class="row small" style="margin-top:6px"><span class="grow">${esc(i.account)} <span class="dim">· ${esc(i.meta.repository_selection || "")}</span></span>
              <button class="btn" data-gh-list="${esc(i.id)}">Choose repos</button><button class="btn ghost danger" data-int-del="${esc(i.id)}">Disconnect</button></div>`).join("")}</div>` : ""}
            <div id="gh-repos"></div>`
          : `<div class="hint">Not configured on this instance. Set <span class="mono">CATAPHRACT_GITHUB_APP_ID</span>, <span class="mono">_SLUG</span> and <span class="mono">_PRIVATE_KEY_PATH</span> (see README).</div>`}
        </div>
        <form class="conn" id="gl-form"><h3>GitLab</h3>
          <p class="small muted">Use a <b>project access token</b> (role ${esc(integ.gitlab.required_role)}, scopes ${integ.gitlab.required_scopes.map((s) => `<span class="mono">${esc(s)}</span>`).join(", ")}) with an expiry date. It is encrypted at rest and never shown again.</p>
          <input class="inp" name="base_url" placeholder="https://gitlab.com" value="https://gitlab.com" required>
          <input class="inp" name="project" placeholder="group/project" required style="margin-top:6px">
          <input class="inp" name="token" type="password" placeholder="glpat-…" autocomplete="off" required style="margin-top:6px">
          <input class="inp" name="targets" placeholder="Associated scan targets (comma separated)" style="margin-top:6px">
          <button class="btn" style="margin-top:8px">Connect GitLab project</button></form>
        <form class="conn" id="lc-form"><h3>Local git repository</h3>
          ${integ.local.allowed ? `<p class="small muted">Self-hosted mode. Cataphract clones the repository; fixes are pushed back as a branch.${integ.local.root ? ` Must be inside <span class="mono">${esc(integ.local.root)}</span>.` : ""}</p>
            <input class="inp" name="path" placeholder="/path/to/repo" required>
            <input class="inp" name="targets" placeholder="Associated scan targets (comma separated)" style="margin-top:6px">
            <button class="btn" style="margin-top:8px">Connect local repository</button>`
          : `<p class="small muted">Disabled. Enable with <span class="mono">CATAPHRACT_ALLOW_LOCAL_REPOS=1</span> on self-hosted deployments only.</p>`}</form>
      </div></div>`;
    document.getElementById("cp-close").onclick = () => (el.innerHTML = "");
    document.getElementById("gh-install")?.addEventListener("click", async () => {
      const r = await api("/api/integrations/github/start", { method: "POST" }).catch((e) => toast(e.message));
      if (r?.url) location.href = r.url;
    });
    el.onclick = async (e) => {
      const l = e.target.closest("[data-gh-list]");
      if (l) return ghRepoPicker(l.dataset.ghList);
      const d = e.target.closest("[data-int-del]");
      if (d && confirm("Disconnect this GitHub installation and all of its repositories from Cataphract?")) {
        const r = await api(`/api/integrations/${d.dataset.intDel}`, { method: "DELETE" }).catch((err) => toast(err.message));
        if (r) { toast(r.note || "Disconnected"); viewRepos(); }
      }
    };
    const submit = (id, provider) => document.getElementById(id)?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const d = Object.fromEntries(new FormData(e.target).entries());
      d.provider = provider;
      d.targets = (d.targets || "").split(",").map((t) => t.trim()).filter(Boolean);
      try { const r = await api("/api/repos", { method: "POST", body: JSON.stringify(d) }); toast(`Connected ${r.full_name}`); viewRepos(r.id); }
      catch (err) { toast(err.message); }
    });
    submit("gl-form", "gitlab");
    submit("lc-form", "local");
  }

  async function ghRepoPicker(integrationId) {
    const { api, esc, toast } = S();
    const box = document.getElementById("gh-repos");
    box.innerHTML = `<div class="small muted" style="margin-top:10px">Loading repositories the app can access…</div>`;
    try {
      const list = await api(`/api/integrations/${integrationId}/repos`);
      box.innerHTML = `<div style="margin-top:10px;max-height:240px;overflow:auto">${list.map((r) => `<div class="row small" style="padding:4px 0"><span class="grow mono">${esc(r.full_name)}${r.private ? ' <span class="tag">private</span>' : ""}</span>
        <button class="btn" data-add="${esc(r.full_name)}">Add</button></div>`).join("") || '<div class="dim small">No repositories granted to the app.</div>'}</div>`;
      box.onclick = async (e) => {
        const b = e.target.closest("[data-add]");
        if (!b) return;
        try { const r = await api("/api/repos", { method: "POST", body: JSON.stringify({ provider: "github", integration_id: integrationId, full_name: b.dataset.add }) }); toast(`Connected ${r.full_name}`); viewRepos(r.id); }
        catch (err) { toast(err.message); }
      };
    } catch (e) { box.innerHTML = `<div class="small" style="color:var(--err)">${esc(e.message)}</div>`; }
  }

  async function githubCallback() {
    const { api, esc } = S();
    const q = new URLSearchParams(location.search);
    const view = document.getElementById("view");
    view.innerHTML = `<div class="empty">Completing GitHub connection…</div>`;
    try {
      await api("/api/integrations/github/complete", { method: "POST", body: JSON.stringify({ installation_id: Number(q.get("installation_id")), state: q.get("state") || "", code: q.get("code") || null }) });
      history.replaceState(null, "", "/#/repos");
      location.reload();
    } catch (e) {
      view.innerHTML = `<div class="empty"><div style="color:var(--err)">${esc(e.message)}</div><div style="margin-top:10px"><a href="/#/repos">Back to repositories</a></div></div>`;
    }
  }

  async function accessCard(el, r) {
    const { api, esc, toast } = S();
    el.innerHTML = '<div class="card" style="margin-top:16px"><div class="card-b small muted">Loading access and policy…</div></div>';
    let d;
    try { d = await api(`/api/repos/${r.id}/access`); } catch (e) { el.innerHTML = ""; return; }
    const a = d.access, pol = d.policy, admin = can("admin");
    const perms = Object.entries(a.granted || {}).map(([k, v]) => `<span class="tag ${(a.excess || []).includes(k) ? "cls-warn" : ""}">${esc(k)}${v === true ? "" : ": " + esc(v)}</span>`).join(" ");
    const req = Object.entries(a.requested || {}).map(([op, v]) => `<div><span class="dim">${esc(op)}:</span> <span class="mono">${esc(Array.isArray(v) ? v.join(", ") : Object.entries(v).map(([k, x]) => k + ":" + x).join(", "))}</span></div>`).join("");
    const sel = (name, value, opts) => `<select class="inp" name="${name}" ${admin ? "" : "disabled"}>${opts.map(([v, l]) => `<option value="${v}" ${v === value ? "selected" : ""}>${l}</option>`).join("")}</select>`;
    el.innerHTML = `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Access &amp; policy</h2><span class="small muted">what the credential can do, and what agents are allowed to do</span></div>
      <div class="card-b grid g-2">
        <div class="small">
          <label class="lbl">Granted by ${esc(a.provider)}</label>
          ${a.error ? `<div style="color:var(--err)">${esc(a.error)}</div>` : `<div>${esc(a.credential || "")}</div>
          <div style="margin-top:8px;display:flex;flex-wrap:wrap;gap:4px">${perms || '<span class="dim">no provider permissions (local repository)</span>'}</div>
          ${(a.excess || []).length ? `<div class="hint" style="color:var(--warn)">More access than Cataphract needs: ${a.excess.map(esc).join(", ")}. Remove it at the provider.</div>` : ""}
          ${a.repository_selection ? `<div class="dim" style="margin-top:6px">Repository selection: ${esc(a.repository_selection)}${a.account ? " · " + esc(a.account) : ""}</div>` : ""}
          ${a.expires_at ? `<div class="dim" style="margin-top:6px">Token expires ${esc(a.expires_at)}</div>` : ""}
          ${req ? `<label class="lbl" style="margin-top:12px">Cataphract requests per operation</label>${req}` : ""}
          ${a.manage_url ? `<div style="margin-top:10px"><a href="${esc(a.manage_url)}" target="_blank" rel="noopener noreferrer">Manage at ${esc(a.provider)} →</a></div>` : ""}`}
        </div>
        <form id="pol-form" class="small">
          <div class="grid g-2">
            <div><label class="lbl">Who can start fixes</label>${sel("run_min_role", pol.run_min_role, [["member", "Members and above"], ["admin", "Admins and owners"], ["owner", "Owners only"]])}</div>
            <div><label class="lbl">Who can approve fixes</label>${sel("approve_min_role", pol.approve_min_role, [["admin", "Admins and owners"], ["owner", "Owners only"]])}</div>
            <div><label class="lbl">Delivery after approval</label>${sel("delivery", pol.delivery, [["pull_request", "Open a pull request"], ["branch_only", "Push a branch only"], ["patch_only", "Patch file only (no push)"]])}</div>
            <div><label class="lbl">Remediation mode</label>${sel("mode", pol.mode || "assisted", [["suggestion", "Suggestion: guidance only"], ["assisted", "Assisted: a human approves each fix"], ["autonomous", "Autonomous: draft PR when the fix is proven (Enterprise)"]])}</div>
            <div><label class="lbl">LLM agents</label>${sel("allow_llm", String(pol.allow_llm), [["true", "Allowed (org opt-in still required)"], ["false", "Never for this repository"]])}</div>
          </div>
          <label class="lbl" style="margin-top:10px">Protected paths (agents may never modify)</label>
          <textarea class="inp mono" name="protected_paths" rows="3" ${admin ? "" : "disabled"}>${esc((pol.protected_paths || []).join("\n"))}</textarea>
          ${admin ? '<div class="row" style="margin-top:10px"><button class="btn">Save policy</button></div>' : ""}
        </form>
      </div></div>`;
    document.getElementById("pol-form").onsubmit = async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      const body = { run_min_role: f.get("run_min_role"), approve_min_role: f.get("approve_min_role"), delivery: f.get("delivery"), mode: f.get("mode"),
        allow_llm: f.get("allow_llm") === "true", protected_paths: (f.get("protected_paths") || "").split(/\n+/).map((x) => x.trim()).filter(Boolean) };
      try { await api(`/api/repos/${r.id}/policy`, { method: "PUT", body: JSON.stringify(body) }); toast("Policy saved"); } catch (err) { toast(err.message); }
    };
  }

  async function repoDetail(r) {
    const { api, esc, toast, ago } = S();
    const el = document.getElementById("repo-detail");
    const admin = can("admin");
    el.innerHTML = `<div class="card" style="margin-top:16px"><div class="card-h"><h2>${esc(r.full_name)}</h2>${providerBadge(r.provider)}<div class="grow"></div>
      ${can("member") ? `<button class="btn" id="rd-analyze">Analyze codebase</button>` : ""}${admin ? `<button class="btn ghost danger" id="rd-del">Disconnect</button>` : ""}</div>
      <div class="card-b grid g-2">
        <div><label class="lbl">Branch used for analysis and as PR base</label><div class="row"><select class="inp" id="rd-branch" ${admin ? "" : "disabled"}><option>${esc(r.branch)}</option></select></div>
          <label class="lbl" style="margin-top:12px">Associated scan targets (hosts)</label>
          <div class="row"><input class="inp" id="rd-targets" value="${esc((r.targets || []).join(", "))}" ${admin ? "" : "disabled"}>${admin ? `<button class="btn" id="rd-save">Save</button>` : ""}</div>
          <div class="hint">Findings on these hosts pre-select this repository for remediation.</div></div>
        <div id="rd-intel">${r.intel ? intelHtml(r.intel) : '<div class="dim small">Run “Analyze codebase” to build the code-intelligence map.</div>'}</div>
      </div></div><div id="rd-code"></div><div id="rd-iac">${r.intel ? iacHtml(r.intel.iac) : ""}</div><div id="rd-access"></div><div id="rd-deps"></div>`;
    window.CataphractCode?.card(document.getElementById("rd-code"), r.id);
    accessCard(document.getElementById("rd-access"), r);
    window.CataphractIntel?.repoCard(document.getElementById("rd-deps"), r);
    el.scrollIntoView({ behavior: "smooth", block: "start" });
    api(`/api/repos/${r.id}/branches`).then((bs) => {
      const sel = document.getElementById("rd-branch");
      if (sel) sel.innerHTML = bs.map((b) => `<option ${b === r.branch ? "selected" : ""}>${esc(b)}</option>`).join("");
    }).catch(() => {});
    document.getElementById("rd-save")?.addEventListener("click", async () => {
      try {
        await api(`/api/repos/${r.id}`, { method: "PUT", body: JSON.stringify({ branch: document.getElementById("rd-branch").value,
          targets: document.getElementById("rd-targets").value.split(",").map((t) => t.trim()).filter(Boolean) }) });
        toast("Saved"); viewRepos(r.id);
      } catch (e) { toast(e.message); }
    });
    document.getElementById("rd-del")?.addEventListener("click", async () => {
      if (!confirm(`Disconnect ${r.full_name}? Cataphract deletes its clone${r.provider === "gitlab" ? " and the stored GitLab token" : ""}.`)) return;
      try { await api(`/api/repos/${r.id}`, { method: "DELETE" }); toast("Disconnected"); viewRepos(); } catch (e) { toast(e.message); }
    });
    document.getElementById("rd-analyze")?.addEventListener("click", async (e) => {
      e.target.disabled = true; e.target.textContent = "Analyzing…";
      try { const intel = await api(`/api/repos/${r.id}/analyze`, { method: "POST" }); document.getElementById("rd-intel").innerHTML = intelHtml(intel); document.getElementById("rd-iac").innerHTML = iacHtml(intel.iac); window.CataphractCode?.card(document.getElementById("rd-code"), r.id); toast(`Analyzed in ${intel.duration_s}s`); }
      catch (err) { toast(err.message); }
      e.target.disabled = false; e.target.textContent = "Analyze codebase";
    });
  }

  function intelHtml(i) {
    const { esc, ago } = S();
    const cats = i.catalogs || {};
    const catLine = (k, label) => `<dt>${label}</dt><dd>${(cats[k] || []).map((e) => `${esc(e.label)} <span class="dim">×${e.count}</span>`).join(", ") || '<span class="dim">none detected</span>'}</dd>`;
    return `<dl class="kv">
      <dt>Commit</dt><dd>${esc((i.commit || "").slice(0, 10))} · ${esc(i.branch || "")} · ${ago(i.analyzed_at)}</dd>
      <dt>Languages</dt><dd>${(i.languages || []).map((l) => `${esc(l.name)} <span class="dim">${l.loc} loc</span>`).join(", ") || "—"}</dd>
      <dt>Frameworks</dt><dd>${esc((i.frameworks || []).join(", ") || "—")}</dd>
      <dt>Routes</dt><dd>${(i.routes || []).length}</dd>
      <dt>Dependencies</dt><dd>${(i.dependencies || []).length} from ${(i.manifests || []).map((m) => esc(m.path)).join(", ") || "no manifests"}</dd>
      ${catLine("authentication", "Auth")}${catLine("database", "Database")}${catLine("input_validation", "Validation")}${catLine("security_middleware", "Middleware")}
      <dt>Taint paths</dt><dd>${i.taint.request_bound} request-bound / ${i.taint.total} total ${Object.entries(i.taint.by_class || {}).map(([k, v]) => `<span class="tag">${esc(k)} ${v}</span>`).join(" ")}</dd>
      <dt>Semgrep</dt><dd>${i.semgrep.available ? `${i.semgrep.count} result(s)` : "not installed"} · Tree-sitter ${i.treesitter ? "on" : "off"}</dd>
      <dt>Infrastructure</dt><dd>${i.iac && i.iac.files ? `${i.iac.files} file${i.iac.files === 1 ? "" : "s"} (${Object.entries(i.iac.by_kind).map(([k, n]) => `${esc(k)} ${n}`).join(", ")}) · ${(i.iac.findings || []).length} issue${(i.iac.findings || []).length === 1 ? "" : "s"}` : '<span class="dim">no Terraform, CloudFormation, Kubernetes, Dockerfile or compose files</span>'}</dd>
      ${i.dependency_graph ? `<dt>Module graph</dt><dd>${i.dependency_graph.files} files · ${i.dependency_graph.edges} import${i.dependency_graph.edges === 1 ? "" : "s"}${(i.dependency_graph.cycles || []).length ? ` · <span style="color:var(--warn)">${i.dependency_graph.cycles.length} import cycle(s)</span>` : ""}
        ${(i.dependency_graph.most_depended_on || []).slice(0, 3).map((m) => `<div class="dim mono">${esc(m.file)} ← ${m.dependents}</div>`).join("")}</dd>` : ""}
    </dl>`;
  }

  /** Infrastructure-as-code findings from the latest analysis; the fix shows under each row. */
  function iacHtml(iac) {
    const { esc, sev } = S();
    const fs = (iac && iac.findings) || [];
    if (!fs.length) return "";
    const c = (iac && iac.counts) || {};
    return `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Infrastructure as code</h2>
        <span class="small muted">${["high", "medium", "low"].filter((k) => c[k]).map((k) => `${c[k]} ${k}`).join(" · ")} · ${iac.files} file${iac.files === 1 ? "" : "s"}</span></div>
      <table class="tbl"><thead><tr><th>Severity</th><th>Issue</th><th>Resource</th><th>Where</th></tr></thead><tbody>
      ${fs.slice(0, 50).map((f) => `<tr><td>${sev(f.severity)}</td>
        <td><b>${esc(f.title)}</b><div class="small muted" style="max-width:520px">${esc(f.description)}</div><div class="small" style="margin-top:3px"><span class="dim">Fix:</span> ${esc(f.remediation)}</div></td>
        <td class="mono small">${esc(f.resource)}</td><td class="mono small">${esc(f.file)}:${esc(f.line)}<div class="dim">${esc(f.kind)}</div></td></tr>`).join("")}
      </tbody></table>${fs.length > 50 ? `<div class="card-b small dim">${fs.length - 50} more not shown</div>` : ""}</div>`;
  }

  // ============================================================ remediate from a finding
  async function remediatePanel(slot, scan, f) {
    const { api, esc, toast } = S();
    if (!slot) return;
    slot.innerHTML = `<h3>Autonomous remediation</h3><div class="small dim">Loading repositories…</div>`;
    let repos = [];
    try { repos = (await api(`/api/remediation/suggest?url=${encodeURIComponent(f.url || scan.target)}`)).repos; } catch { /* viewer */ }
    const h = S().host(f.url || scan.target).split(":")[0];
    if (!repos.length) {
      slot.innerHTML = `<h3>Autonomous remediation</h3><div class="rem-box small muted">Connect the repository that serves this application to let Cataphract trace the root cause and prepare a verified fix. <a href="#/repos">Connect a repository →</a></div>`;
      return;
    }
    const suggested = repos.filter((r) => (r.targets || []).includes(h));
    slot.innerHTML = `<h3>Autonomous remediation</h3><div class="rem-box">
      <div class="row"><select class="inp" id="rem-repo" style="flex:1">${repos.map((r) => `<option value="${esc(r.id)}" data-branch="${esc(r.branch)}">${esc(r.full_name)}${suggested.includes(r) ? " (associated with this target)" : ""}</option>`).join("")}</select>
        <input class="inp mono" id="rem-branch" style="width:150px" value="${esc(repos[0].branch)}" aria-label="Base branch">
        <button class="btn accent" id="rem-start" ${can("member") ? "" : "disabled"}>Investigate &amp; fix</button></div>
      <div class="hint">Runs in an isolated worktree. Nothing is pushed until an admin approves the verified patch.</div></div>`;
    const sel = document.getElementById("rem-repo");
    sel.onchange = () => (document.getElementById("rem-branch").value = sel.selectedOptions[0].dataset.branch);
    document.getElementById("rem-start").onclick = async (e) => {
      e.target.disabled = true;
      try {
        const j = await api("/api/remediation/jobs", { method: "POST", body: JSON.stringify({ scan_id: scan.id, finding_id: f.id, repo_id: sel.value, branch: document.getElementById("rem-branch").value }) });
        S().closeDrawer();
        location.hash = `#/remediation/${j.id}`;
      } catch (err) { toast(err.message); e.target.disabled = false; }
    };
  }

  // ============================================================ jobs
  async function viewJobs() {
    const { api, esc, crumbs, ago, sev } = S();
    crumbs("<b>Remediation</b>");
    const jobs = await api("/api/remediation/jobs");
    const view = document.getElementById("view");
    view.innerHTML = `<div class="row" style="margin-bottom:18px"><div class="grow"><h1 class="page">Remediation</h1>
        <div class="sub">Open a finding and choose <b>Investigate &amp; fix</b> to start a job.</div></div></div>
      <div class="card">${jobs.length ? `<table class="tbl"><thead><tr><th>Finding</th><th>Repository</th><th>Root cause</th><th>Status</th><th>Started</th></tr></thead><tbody>
        ${jobs.map((j) => `<tr class="click" data-job="${esc(j.id)}"><td>${sev(j.finding?.severity || "info")} <span style="font-weight:500">${esc(j.finding?.title || "")}</span><div class="furl">${esc(j.finding?.url || "")}</div></td>
          <td class="mono small">${esc(j.repo_name || "")}</td><td>${classTag(j.classification)}</td><td>${statusPill(j.status)}</td><td class="small muted">${ago(j.created)} · ${esc(j.created_by_email || "")}</td></tr>`).join("")}</tbody></table>`
        : `<div class="empty">No remediation jobs yet.</div>`}</div>`;
    view.onclick = (e) => { const tr = e.target.closest("tr[data-job]"); if (tr) location.hash = `#/remediation/${tr.dataset.job}`; };
    refreshJobCount();
  }

  const STATUS_CLS = { ready: "completed", approved: "completed", published: "completed", rejected: "failed", failed: "failed", rolled_back: "cancelled", no_fix: "pending", discarded: "skipped", investigated: "completed", recommendation_only: "pending" };
  // The risk tier decides whether a human may approve at all (server-side, PHASE4_CLI_DESIGN.md 9): high = guidance only.
  const approvable = (j) => (j.tier || {}).tier !== "high" && j.decision !== "recommend";
  const statusPill = (s) => `<span class="pill ${STATUS_CLS[s] || (TERMINAL.includes(s) ? "" : "running")}"><span class="d"></span>${S().esc((s || "").replace("_", " "))}</span>`;
  const classTag = (c) => (c ? `<span class="tag cls-${CLASS_INFO[c]?.[2] || "muted"}">${S().esc(CLASS_INFO[c]?.[0] || c)}</span>` : '<span class="dim small">—</span>');

  async function viewJob(id) {
    const { api, esc, crumbs, toast } = S();
    let j;
    try { j = await api(`/api/remediation/jobs/${id}`); } catch (e) { document.getElementById("view").innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
    crumbs(`<a href="#/remediation">Remediation</a> <span class="dim">/</span> <b>${esc(j.finding.title)}</b>`);
    const running = !TERMINAL.includes(j.status);
    const actions = document.getElementById("top-actions");
    const delivery = (j.policy || {}).delivery || "pull_request";
    const approveLabel = delivery === "patch_only" ? "Approve (patch only)" : delivery === "branch_only" ? "Approve &amp; push branch"
      : `Approve &amp; open ${j.provider === "gitlab" ? "MR" : j.provider === "local" ? "branch" : "PR"}`;
    const patchLink = ["ready", "published"].includes(j.status) && j.patch?.diff ? `<a class="btn" href="/api/remediation/jobs/${esc(j.id)}/patch.diff">Download patch</a>` : "";
    actions.innerHTML = j.status === "ready" && !approvable(j) ? `<span class="small muted">Recommendation only: no patch can be approved</span>`
      : j.status === "ready" ? `${patchLink}${can("member") ? `<button class="btn" id="job-discard">Discard</button>` : ""}
      ${can("admin") ? `${delivery === "pull_request" ? `<label class="check small" style="align-items:center"><input type="checkbox" id="job-draft" checked> Draft</label>` : ""}<button class="btn accent" id="job-approve">${approveLabel}</button>` : `<span class="small muted">Awaiting approval</span>`}`
      : j.pr_url ? (j.pr_url.startsWith("http") ? `<a class="btn primary" href="${esc(j.pr_url)}" target="_blank" rel="noopener noreferrer">View pull request ↗</a>` : `<span class="small mono">${esc(j.pr_url)}</span>`)
      : j.status === "published" ? `${patchLink}<span class="small muted">${(j.pr || {}).kind === "branch" ? `Branch ${esc(j.branch)} pushed` : "Approved: patch only, nothing pushed"}</span>` : "";
    document.getElementById("job-approve")?.addEventListener("click", async (e) => {
      const draft = document.getElementById("job-draft")?.checked ?? true;
      const what = delivery === "patch_only" ? `Approve the verified patch for ${j.repo_name}? Nothing will be pushed.`
        : delivery === "branch_only" ? `Commit the verified patch and push branch ${j.branch} to ${j.repo_name}?`
        : `Commit the verified patch, push branch ${j.branch} and open a ${draft ? "draft " : ""}change request on ${j.repo_name}?`;
      if (!confirm(what)) return;
      e.target.disabled = true;
      try { await api(`/api/remediation/jobs/${id}/approve`, { method: "POST", body: JSON.stringify({ draft }) }); toast("Approved"); }
      catch (err) { toast(err.message); }
      viewJob(id);
    });
    document.getElementById("job-discard")?.addEventListener("click", async () => {
      if (!confirm("Discard this patch? The worktree and branch are deleted.")) return;
      try { await api(`/api/remediation/jobs/${id}/discard`, { method: "POST" }); } catch (err) { toast(err.message); }
      viewJob(id);
    });
    document.getElementById("view").innerHTML = jobHtml(j);
    document.getElementById("view").onclick = (e) => {
      const cp = e.target.closest("[data-copy]");
      if (cp) navigator.clipboard?.writeText(cp.nextElementSibling.textContent).then(() => toast("Copied"));
    };
    const log = document.querySelector(".console");
    if (log) log.scrollTop = log.scrollHeight;
    stopPoll();
    if (running) jobPoll = setTimeout(() => { if (location.hash.includes(id)) viewJob(id); }, 1500);
    else refreshJobCount();
  }

  function jobHtml(j) {
    const { esc, sev, fmtTime, dur } = S();
    const an = j.analysis || {};
    const ci = CLASS_INFO[an.classification];
    const order = ["explorer", "analyst", "engineer", "tests", "reviewer", "regression"];
    const names = { explorer: "Codebase Explorer", analyst: "Vulnerability Analyst", engineer: "Remediation Engineer", tests: "Test Engineer", reviewer: "Security Reviewer", regression: "Regression Analyst" };
    const prim = an.primary;
    const t = j.tests || {};
    const rv = j.review || {};
    const rg = j.regression || {};
    const ok = (b) => (b ? '<span class="okc">✓</span>' : '<span class="badc">✕</span>');
    return `
      <div class="scan-head"><div class="grow"><div class="row">${sev(j.finding.severity)}<h1 class="page ellipsis">${esc(j.finding.title)}</h1>${statusPill(j.status)}</div>
        <div class="sub mono ellipsis">${esc(j.finding.url || "")}${j.finding.parameter ? " · " + esc(j.finding.parameter) : ""} → ${esc(j.repo_name)}@${esc(j.base_branch)} · ${esc(j.branch)}</div>
        ${j.tier ? `<div class="sub small">Risk tier <b>${esc(j.tier.tier)}</b>${j.decision ? ` · ${esc({ auto: "automatic under the autonomous policy", approval: "needs approval", recommend: "recommendation only" }[j.decision] || j.decision)}` : ""} · ${esc((j.tier.reasons || []).join("; "))}</div>` : ""}
        <div class="sub small">Started ${fmtTime(j.created)} by ${esc(j.created_by_email || "")} · ${dur(j.created, j.finished)}${j.use_llm ? ` · LLM agents on (${(j.llm_usage?.input_tokens || 0) + (j.llm_usage?.output_tokens || 0)} tokens)` : " · deterministic agents (LLM off)"}</div></div></div>
      ${j.outcome || j.error ? `<div class="card outcome ${j.status}"><div class="card-b">${esc(j.error || j.outcome)}</div></div>` : ""}
      <div class="pipeline">${order.map((k, i) => { const a = (j.agents || {})[k] || {}; return `<div class="agent ${esc(a.status || "pending")}">
        <div class="an"><span class="num">${i + 1}</span>${names[k]}</div><div class="as">${esc(a.status || "pending")}</div><div class="asum">${esc((a.summary || "").slice(0, 160))}</div></div>`; }).join("")}</div>
      <div class="grid g-main" style="margin-top:16px">
        <div class="grid" style="align-content:start">
          <div class="card"><div class="card-h"><h2>Root cause analysis</h2><div class="grow"></div>${classTag(an.classification)}</div><div class="card-b">
            ${an.classification ? `<div class="small muted" style="margin-bottom:10px">${esc(ci?.[1] || "")}</div><p style="margin:0 0 12px">${esc(an.explanation || "")}</p>` : '<div class="dim">Analysis pending…</div>'}
            ${(an.investigation || []).length ? `<ol class="inv">${an.investigation.map((s) => `<li>${esc(s.replace(/^\d+\.\s*/, ""))}</li>`).join("")}</ol>` : ""}
            ${prim && (prim.steps || []).length ? `<h3 class="h4">Data flow</h3><div class="flow">${prim.steps.map((s) => `<div class="fs"><span class="loc mono">${esc(s.file)}:${s.line}</span><span class="note">${esc(s.note)}</span><code>${esc(s.code)}</code></div>`).join("")}</div>` : ""}
            ${prim?.context ? `<h3 class="h4">Vulnerable code</h3>${code(prim.context, String(prim.line))}` : ""}
            ${an.llm ? `<h3 class="h4">LLM analyst</h3><p class="small">${esc(an.llm.root_cause || "")}</p>${an.llm.rejected_citations?.length ? `<div class="small" style="color:var(--warn)">${an.llm.rejected_citations.length} citation(s) rejected because they could not be verified against the repository.</div>` : ""}` : ""}
            ${(an.config_candidates || []).length ? `<h3 class="h4">Configuration candidates</h3>${an.config_candidates.map((c) => `<div class="small mono">${esc(c.file)}:${c.line} <span class="dim">${esc(c.label)}</span></div>`).join("")}` : ""}
          </div></div>
          ${j.status === "published" && j.scan_id ? '<div class="card"><div class="card-b" id="job-verify"></div></div>' : ""}
          ${j.patch?.diff ? `<div class="card"><div class="card-h"><h2>Proposed patch</h2><span class="tag">${esc(j.patch.strategy)}${j.patch.playbook ? " · " + esc(j.patch.playbook) : ""}</span><div class="grow"></div><span class="small muted mono">${esc((j.patch.diffstat || "").trim().split("\n").pop() || "")}</span></div>
            <div class="card-b"><p class="small" style="margin:0 0 10px">${esc(j.patch.notes || "")}</p>${diffHtml(j.patch.diff)}</div></div>` : j.patch ? `<div class="card"><div class="card-h"><h2>Patch</h2></div><div class="card-b small muted">${esc(j.patch.notes || "No patch produced.")}</div></div>` : ""}
          ${(an.related || []).length ? `<div class="card"><div class="card-h"><h2>Same weakness elsewhere</h2><span class="muted small">${an.related.length} · not modified</span></div><div class="card-b">
            ${an.related.map((r) => `<div class="rel"><span class="mono small">${esc(r.file)}:${r.line}</span> <span class="tag cls-warn">potential</span> <span class="small muted">${esc(r.reason || "")}</span><code>${esc(r.code || "")}</code></div>`).join("")}</div></div>` : ""}
        </div>
        <div class="grid" style="align-content:start">
          ${t.discovery ? `<div class="card"><div class="card-h"><h2>Verification</h2><div class="grow"></div>${t.fix_verified === true ? '<span class="tag cls-ok">fix proven by test</span>' : t.fix_verified === false ? '<span class="tag cls-bad">not proven</span>' : ""}</div><div class="card-b small">
            <dl class="kv"><dt>Frameworks</dt><dd>${esc((t.discovery.frameworks || []).join(", ") || "none")}</dd><dt>Sandbox</dt><dd>${esc(t.discovery.sandbox)}</dd>
            ${t.generated ? `<dt>Regression test</dt><dd>${esc(t.generated.path)}</dd><dt>Before fix</dt><dd>${t.generated_before?.ran ? (t.generated_before.ok ? "passed (unexpected)" : "failed as expected") : esc(t.generated_before?.reason || "—")}</dd><dt>After fix</dt><dd>${t.generated_after?.ran ? (t.generated_after.ok ? "passed" : "FAILED") : "—"}</dd>` : ""}
            <dt>Suite before</dt><dd>${esc(t.baseline?.summary || t.baseline?.reason || "—")}</dd><dt>Suite after</dt><dd>${esc(t.post?.summary || t.post?.reason || "—")}</dd></dl>
            ${(t.static || []).map((s) => `<div class="chk">${ok(s.ok)} ${esc(s.check)} <span class="dim mono">${esc(s.file)}</span></div>`).join("")}
            ${(t.quality || []).map((q) => `<div class="chk">${ok(q.ok)} ${esc(q.check)} <span class="dim">${q.ok ? `no new issues (${q.baseline_issues} pre-existing)` : `${q.introduced.length} introduced by the patch${q.severity === "advisory" ? " (style)" : ""}`}</span>${q.ok ? "" : `<div class="dim mono small">${esc(q.detail)}</div>`}</div>`).join("")}
            ${t.suites ? `<div class="dim">${t.suites.unit} unit · ${t.suites.integration} integration test case(s)</div>` : ""}</div></div>` : ""}
          ${rv.deterministic ? `<div class="card"><div class="card-h"><h2>Security review</h2><div class="grow"></div><span class="tag ${rv.verdict === "approve" ? "cls-ok" : "cls-bad"}">${esc(rv.verdict)}</span></div><div class="card-b small">
            ${rv.deterministic.checks.map((c) => `<div class="chk">${ok(c.ok)} ${esc(c.check)}<div class="dim">${esc(c.detail || "")}</div></div>`).join("")}
            ${rv.llm ? `<div class="chk" style="margin-top:8px"><b>Independent LLM reviewer:</b> ${esc(rv.llm.verdict)}${(rv.llm.reasons || []).map((r) => `<div class="dim">${esc(r)}</div>`).join("")}</div>` : ""}</div></div>` : ""}
          ${rg.verdict ? `<div class="card"><div class="card-h"><h2>Regression analysis</h2><div class="grow"></div><span class="tag ${rg.verdict === "pass" ? "cls-ok" : "cls-bad"}">${esc(rg.verdict)}</span></div><div class="card-b small">
            ${(rg.issues || []).map((i) => `<div class="chk">${ok(false)} ${esc(i)}</div>`).join("")}${(rg.notes || []).map((n) => `<div class="dim">${esc(n)}</div>`).join("")}</div></div>` : ""}
          <div class="card"><div class="card-h"><h2>Agent activity</h2></div><div class="console job-log" style="height:360px;border:0;border-radius:0 0 10px 10px">${(j.events || []).map((e) => `<div class="ln ${esc(e.level)}"><span class="t">${new Date(e.t * 1000).toLocaleTimeString()}</span><span class="m">${esc(e.agent)}</span><span class="x">${esc(e.msg)}</span></div>`).join("")}</div></div>
        </div>
      </div>`;
    const jv = document.getElementById("job-verify");
    if (jv) S().verifyPanel(jv, j.scan_id, "web", { ...j.finding, id: j.finding.id || j.finding_id }, j.id);
  }

  function code(text, hlLine) {
    const { esc } = S();
    const lines = String(text).split("\n").map((l) => {
      const m = l.match(/^\s*(\d+)\s{2}/);
      return `<span class="${m && m[1] === hlLine ? "hl" : ""}">${esc(l)}</span>`;
    });
    return `<div class="code"><button class="btn ghost cp" data-copy>Copy</button><pre>${lines.join("\n")}</pre></div>`;
  }

  function diffHtml(diff) {
    const { esc } = S();
    const out = String(diff).split("\n").map((l) => {
      const cls = l.startsWith("+++") || l.startsWith("---") || l.startsWith("diff ") || l.startsWith("index ") || l.startsWith("new file") ? "dh"
        : l.startsWith("@@") ? "dhunk" : l.startsWith("+") ? "dadd" : l.startsWith("-") ? "ddel" : "";
      return `<span class="${cls}">${esc(l) || " "}</span>`;
    });
    return `<div class="code diff"><button class="btn ghost cp" data-copy>Copy</button><pre>${out.join("\n")}</pre></div>`;
  }

  // ============================================================ settings
  async function viewSettings() {
    const { api, esc, crumbs, toast, fmtTime } = S();
    crumbs("<b>Settings</b>");
    const admin = can("admin");
    const [members, cat, auditLog] = await Promise.all([api("/api/org/members"), api("/api/remediation/agents"), admin ? api("/api/org/audit") : Promise.resolve([])]);
    const st = me.settings || {};
    const view = document.getElementById("view");
    view.innerHTML = `<div style="margin-bottom:18px"><h1 class="page">${esc(me.org.name)}</h1><div class="sub">Organization settings · your role: ${esc(me.org.role)}</div></div>
      <div class="grid g-2">
        <div class="card"><div class="card-h"><h2>AI remediation</h2></div><div class="card-b">
          <label class="check"><input type="checkbox" id="llm-toggle" ${cat.llm.org_enabled ? "checked" : ""} ${admin ? "" : "disabled"}>
            <div><div>Allow LLM-assisted agents (${esc(cat.llm.model)})</div><div class="hint">When enabled, the Analyst, Engineer and Reviewer may send <b>retrieved code snippets</b> (never the whole repository) to ${esc(cat.llm.recipient)}.${st.llm_enabled && !cat.llm.org_enabled ? " <b>This server now uses a different AI provider, so this needs to be allowed again.</b>" : ""}
            Deterministic tracing, playbooks, tests and review always run locally. ${cat.llm.credentials ? "API credentials detected." : "<span style='color:var(--warn)'>No AI credentials configured on the server.</span>"}</div></div></label>
          <h3 class="h4">Tooling</h3><dl class="kv"><dt>Semgrep</dt><dd>${cat.tooling.semgrep ? "available" : "not installed"}</dd><dt>Tree-sitter</dt><dd>${cat.tooling.treesitter ? "available" : "not installed"}</dd>
          <dt>Test sandbox</dt><dd>${esc(cat.tooling.test_sandbox)}${cat.tooling.test_sandbox === "disabled" ? " — repository tests are not executed" : cat.tooling.test_sandbox === "unsandboxed" ? " — tests run on the host (operator opt-in)" : ""}</dd></dl>
        </div></div>
        <div class="card"><div class="card-h"><h2>Members</h2></div><div class="card-b">
          ${members.map((m) => `<div class="row" style="padding:5px 0"><span class="grow">${esc(m.email)}</span>
            ${admin && m.id !== me.user.id ? `<select class="inp" style="width:110px;height:30px" data-role="${esc(m.id)}" aria-label="Role of ${esc(m.email)}">${["viewer", "member", "admin", "owner"].map((r) => `<option ${r === m.role ? "selected" : ""}>${r}</option>`).join("")}</select>
            ${m.managed ? `<button class="btn ghost" data-reset="${esc(m.id)}" title="Create a single-use link that sets a new password">Reset link</button>` : ""}
            <button class="btn ghost danger" data-rm="${esc(m.id)}">Remove</button>` : `<span class="tag">${esc(m.role)}</span>`}</div>`).join("")}
          ${admin ? `<form id="add-member" class="row" style="margin-top:12px;flex-wrap:wrap"><input class="inp" name="email" type="email" placeholder="email" aria-label="New member's email" required style="flex:1 1 220px;min-width:0">
            <select class="inp" name="role" style="width:110px" aria-label="New member's role"><option>member</option><option>viewer</option><option>admin</option></select>
            <input class="inp" name="password" type="password" placeholder="initial password (new users)" aria-label="Initial password, for new users" autocomplete="new-password" style="flex:1 1 220px;min-width:0"><button class="btn">Add</button></form>` : ""}
        </div></div>
      </div>
      <div class="card" style="margin-top:16px"><div class="card-h"><h2>Your account</h2><span class="small muted">${esc(me.user.email)}</span></div><div class="card-b">
        <form id="change-pw" class="row" style="flex-wrap:wrap"><input class="inp" name="current_password" type="password" placeholder="current password" aria-label="Current password" autocomplete="current-password" required style="flex:1 1 200px;min-width:0">
          <input class="inp" name="new_password" type="password" placeholder="new password (12+ characters)" aria-label="New password" autocomplete="new-password" minlength="12" required style="flex:1 1 200px;min-width:0"><button class="btn">Change password</button></form>
        <div class="hint">Changing your password signs out your other sessions.</div>
        <div id="mfa-box" style="margin-top:16px;padding-top:14px;border-top:1px solid var(--line)"></div></div></div>
      <div class="card" style="margin-top:16px" id="billing-card"><div class="card-h"><h2>Plan &amp; usage</h2></div><div class="card-b small muted">Loading…</div></div>
      <div class="card" style="margin-top:16px" id="trust-card"><div class="card-h"><h2>Trust page &amp; badge</h2></div><div class="card-b small muted">Loading…</div></div>
      ${admin ? '<div class="card" style="margin-top:16px" id="tickets-card"><div class="card-h"><h2>Ticketing</h2></div><div class="card-b small muted">Loading…</div></div>' : ""}
      <div class="card" style="margin-top:16px" id="cli-card"><div class="card-h"><h2>CLI devices</h2></div><div class="card-b small muted">Loading…</div></div>
      ${admin ? '<div class="card" style="margin-top:16px" id="keys-card"><div class="card-h"><h2>API keys &amp; CI/CD</h2></div><div class="card-b small muted">Loading…</div></div>' : ""}
      ${admin ? `<div class="card" style="margin-top:16px" id="sso-card"><div class="card-h"><h2>Single sign-on (OIDC)</h2></div><div class="card-b small muted">Loading…</div></div>` : ""}
      <div class="card" style="margin-top:16px"><div class="card-h"><h2>Remediation agents</h2><span class="small muted">responsibilities, permissions and limits</span></div><div class="card-b agents-cat">
        ${cat.agents.map((a) => `<div class="ag"><div class="row"><b>${esc(a.name)}</b><span class="tag">${a.llm_mode === "none" ? "deterministic" : "deterministic + optional LLM"}</span></div>
          <ul>${a.responsibilities.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
          <div class="small"><span class="dim">Permissions:</span> ${a.permissions.map(esc).join(", ")}</div>
          <div class="small"><span class="dim">Tools:</span> ${a.tools.map(esc).join(", ")}</div>
          <div class="small"><span class="dim">In → out:</span> ${a.inputs.map(esc).join(", ")} → ${a.outputs.map(esc).join(", ")}${a.max_steps ? ` · max ${a.max_steps} LLM steps` : ""}</div></div>`).join("")}
      </div></div>
      ${admin ? `<div class="card" style="margin-top:16px"><div class="card-h"><h2>Audit log</h2></div><div style="max-height:360px;overflow:auto"><table class="tbl"><thead><tr><th>Time</th><th>User</th><th>Action</th><th>Target</th><th>IP</th></tr></thead><tbody>
        ${auditLog.map((a) => `<tr><td class="small muted">${fmtTime(a.ts)}</td><td class="small">${esc(a.email || "—")}</td><td class="mono small">${esc(a.action)}</td><td class="small">${esc(a.target || "")}</td><td class="mono small dim">${esc(a.ip || "")}</td></tr>`).join("")}</tbody></table></div></div>` : ""}`;
    window.CataphractCli?.cliCard(admin);
    if (admin) { ssoCard(); keysCard(); ticketsCard(); }
    billingCard();
    trustCard();
    mfaBox(me);
    document.getElementById("llm-toggle")?.addEventListener("change", async (e) => {
      try { me.settings = await api("/api/org/settings", { method: "PUT", body: JSON.stringify({ llm_enabled: e.target.checked }) }); toast(e.target.checked ? "LLM agents enabled" : "LLM agents disabled"); }
      catch (err) { toast(err.message); e.target.checked = !e.target.checked; }
    });
    document.getElementById("change-pw")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try { await api("/api/auth/password", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(e.target).entries())) }); e.target.reset(); toast("Password changed"); }
      catch (err) { toast(err.message); }
    });
    document.getElementById("add-member")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try { await api("/api/org/members", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(e.target).entries())) }); toast("Member added"); viewSettings(); }
      catch (err) { toast(err.message); }
    });
    view.onchange = async (e) => {
      const s = e.target.closest("[data-role]");
      if (!s) return;
      try { await api(`/api/org/members/${s.dataset.role}`, { method: "PUT", body: JSON.stringify({ role: s.value }) }); toast("Role updated"); } catch (err) { toast(err.message); viewSettings(); }
    };
    view.onclick = async (e) => {
      const rs = e.target.closest("[data-reset]");
      if (rs) {
        try {
          const r = await api(`/api/org/members/${rs.dataset.reset}/reset-link`, { method: "POST" });
          const row = rs.closest(".row");
          row.insertAdjacentHTML("afterend", `<div class="small" style="padding:4px 0 8px"><span class="muted">Single-use link, valid for one hour. Send it to the member privately:</span>
            <input class="inp mono" readonly value="${esc(r.url)}" aria-label="Password reset link" style="width:100%;margin-top:4px"></div>`);
          row.nextElementSibling.querySelector("input").select();
        } catch (err) { toast(err.message); }
        return;
      }
      const b = e.target.closest("[data-rm]");
      if (!b || !confirm("Remove this member from the organization?")) return;
      try { await api(`/api/org/members/${b.dataset.rm}`, { method: "DELETE" }); toast("Removed"); viewSettings(); } catch (err) { toast(err.message); }
    };
  }

  /** Two-step sign-in with an authenticator app (TOTP). */
  function mfaBox(me) {
    const { api, esc, toast } = S();
    const box = document.getElementById("mfa-box");
    if (!box) return;
    const on = !!me.user.mfa_enabled;
    box.innerHTML = `<div class="row"><b class="grow">Two-step sign-in</b><span class="tag">${on ? "on" : "off"}</span></div>
      <p class="small muted" style="margin:6px 0 10px;text-wrap:pretty">${on ? "Signing in with a password also asks for a code from your authenticator app." : "Ask for a code from an authenticator app (1Password, Google Authenticator, Authy…) after the password. Single sign-on is not affected."}</p>
      <form id="mfa-form" class="row" style="flex-wrap:wrap">
        <input class="inp" name="password" type="password" placeholder="current password" aria-label="Current password" autocomplete="current-password" required style="flex:1 1 200px;min-width:0">
        ${on ? `<input class="inp mono" name="code" placeholder="6-digit code" aria-label="Authentication code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required style="flex:0 1 140px;min-width:0">` : ""}
        <button class="btn">${on ? "Turn off" : "Set up"}</button></form>`;
    box.querySelector("#mfa-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const data = Object.fromEntries(new FormData(e.target).entries());
      try {
        if (on) { await api("/api/auth/mfa/disable", { method: "POST", body: JSON.stringify(data) }); me.user.mfa_enabled = false; toast("Two-step sign-in is off"); mfaBox(me); return; }
        const r = await api("/api/auth/mfa/setup", { method: "POST", body: JSON.stringify(data) });
        box.innerHTML = `<b>Set up two-step sign-in</b>
          <ol class="small" style="margin:8px 0 10px;padding-left:18px;line-height:1.6">
            <li>In your authenticator app, add an account by key (or open the <a href="${esc(r.otpauth_uri)}">setup link</a> on this device).</li>
            <li>Key: <code class="mono" style="user-select:all;word-break:break-all">${esc(r.secret.replace(/(.{4})/g, "$1 ").trim())}</code></li>
            <li>Enter the code the app shows to confirm.</li></ol>
          <form id="mfa-confirm" class="row" style="flex-wrap:wrap"><input class="inp mono" name="code" placeholder="6-digit code" aria-label="Authentication code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required style="flex:0 1 160px;min-width:0">
            <button class="btn accent">Turn on</button><button class="btn ghost" type="button" id="mfa-cancel">Cancel</button></form>`;
        box.querySelector("#mfa-cancel").onclick = () => mfaBox(me);
        box.querySelector("#mfa-confirm").addEventListener("submit", async (ev) => {
          ev.preventDefault();
          try { await api("/api/auth/mfa/enable", { method: "POST", body: JSON.stringify({ code: new FormData(ev.target).get("code") }) }); me.user.mfa_enabled = true; toast("Two-step sign-in is on. Other sessions were signed out."); mfaBox(me); }
          catch (err) { toast(err.message); }
        });
        box.querySelector("input").focus();
      } catch (err) { toast(err.message); }
    });
  }

  /** Public trust page and embeddable badge per website/API asset (opt-in, admins only). */
  async function trustCard() {
    const { api, esc, toast } = S();
    const box = document.getElementById("trust-card");
    let list;
    try { list = (await api("/api/assets")).filter((a) => a.division === "web"); }
    catch (e) { box.querySelector(".card-b").textContent = e.message; return; }
    const rows = await Promise.all(list.map(async (a) => ({ a, t: await api(`/api/assets/${a.id}/trust`).catch(() => null) })));
    if (!box.isConnected) return;
    const REASON = { verified: "verified", not_tested: "not tested yet", stale: "last test too old", incomplete: "last test didn't complete",
      open_issues: "critical/high issues open" };
    const admin = can("admin");
    box.innerHTML = `<div class="card-h"><h2>Trust page &amp; badge</h2><span class="small muted">show customers your site is tested; no findings are ever shown publicly</span></div>
      <div class="card-b small">${rows.length ? rows.map(({ a, t }) => `<div style="padding:10px 0;border-top:1px solid var(--line)">
        <div class="row" style="flex-wrap:wrap;gap:8px"><b class="mono">${esc(a.origin)}</b>
          ${t ? `<span class="tag ${t.status.verified ? "cls-ok" : ""}">${esc(REASON[t.status.reason] || t.status.reason)}</span>` : ""}<div class="grow"></div>
          ${admin && t ? `<label class="check" style="margin:0"><input type="checkbox" data-trust="${esc(a.id)}" ${t.enabled ? "checked" : ""}><span>Published</span></label>` : ""}</div>
        ${t && t.enabled ? `<div style="margin-top:8px"><a href="${esc(t.page_url)}" target="_blank" rel="noopener noreferrer">${esc(t.page_url)}</a>
          <div style="margin-top:6px"><img src="${esc(t.badge_url)}" alt="Cataphract security badge" height="20"></div>
          <div class="dim" style="margin-top:6px">Embed:</div><code class="mono" style="display:block;white-space:pre-wrap;word-break:break-all;background:var(--panel-2,transparent);padding:6px 0">${esc(`<a href="${t.page_url}"><img src="${t.badge_url}" alt="Security tested by Cataphract" height="20"></a>`)}</code></div>` : ""}
      </div>`).join("") : '<span class="dim">Scan a website or API first; each one can then have its own public page.</span>'}
      <div class="dim" style="margin-top:8px">"Verified" means the latest full test finished within ${rows[0]?.t?.verified_days ?? 30} days and left no critical or high issue open, confirmed or suspected. Unpublishing breaks the old link.</div></div>`;
    box.onchange = async (e) => {
      const c = e.target.closest("[data-trust]");
      if (!c) return;
      try { await api(`/api/assets/${c.dataset.trust}/trust`, { method: "PUT", body: JSON.stringify({ enabled: c.checked }) }); toast(c.checked ? "Trust page published" : "Trust page unpublished"); trustCard(); }
      catch (err) { toast(err.message); c.checked = !c.checked; }
    };
  }

  async function billingCard() {
    const { api, esc, toast } = S();
    const box = document.getElementById("billing-card");
    let b, cat;
    try { [b, cat] = await Promise.all([api("/api/org/billing"), api("/api/catalog")]); }
    catch (e) { box.querySelector(".card-b").textContent = e.message; return; }
    if (!box.isConnected) return;  // the user left Settings while this card was loading
    const owner = window.CataphractViews.role() === "owner";
    const DIV = { web: "Web security", cloud: "Cloud security", ai: "AI security" };
    const cap = (k) => (cat.capabilities[k] || {});
    const fmtInr = (v) => v == null ? "custom" : "₹" + Number(v).toLocaleString("en-IN");
    const bar = (used, limit) => limit == null ? `<span class="dim">${used} · unlimited</span>`
      : `<div class="bar" style="margin-top:4px"><i style="width:${Math.min(100, limit ? (used / limit) * 100 : 100)}%;${used >= limit ? "background:var(--err)" : ""}"></i></div><span class="dim">${used} / ${limit}</span>`;
    const cr = b.credits || {};
    const status = { trialing: "trial", active: "active", past_due: "payment due", canceled: "cancels at period end", free: "free" }[b.status] || b.status;
    const divRows = Object.entries(b.divisions).map(([d, v]) => {
      const caps = v.capabilities.filter((k) => cap(k).implemented);
      const soon = d === "cloud" && !caps.length;
      return `<div class="small" style="padding:10px 0;border-top:1px solid var(--line)">
        <div class="row"><b>${esc(DIV[d])}</b><span class="tag">${esc(v.tier)}</span>${soon ? '<span class="dim">not available yet</span>' : ""}<div class="grow"></div>
          ${b.self_hosted ? "" : `<span class="dim">scans this month ${b.usage[d].scans_this_month} / ${v.limits.scans_per_month ?? "∞"}</span>`}</div>
        ${caps.length ? `<div style="margin-top:6px">${caps.map((k) => `<span class="tag cls-ok" title="${esc(cap(k).detail)}">✓ ${esc(cap(k).label)}</span>`).join(" ")}</div>` : ""}
      </div>`;
    }).join("");
    const plans = (b.checkout_plans || []).filter((k) => k !== b.plan).map((k) => {
      const bundle = cat.bundles[k];
      const [d, t] = k.split(":");
      const name = bundle ? bundle.name : `${DIV[d] || d} ${t ? t[0].toUpperCase() + t.slice(1) : ""}`;
      const price = bundle ? bundle.price_inr_monthly : (cat.divisions[d] || {})[t]?.price_inr_monthly;
      return `<button class="btn accent" data-plan="${esc(k)}">Upgrade to ${esc(name)} · ${esc(fmtInr(price))}/mo</button>`;
    }).join("");
    box.innerHTML = `<div class="card-h"><h2>Plan &amp; usage</h2><div class="grow"></div><span class="tag cls-ok">${esc(b.plan_name)}</span><span class="small muted">${esc(status)}</span></div>
      <div class="card-b">
        ${b.billing_enabled ? "" : '<div class="hint" style="margin-bottom:10px">Self-hosted instance: billing is disabled, every implemented capability is included and nothing is metered.</div>'}
        ${(b.notices || []).map((n) => `<div class="hint ${n.level === "err" ? "err" : ""}" style="margin-bottom:8px">${esc(n.text)}</div>`).join("")}
        ${b.trial ? `<div class="hint" style="margin-bottom:10px">Professional trial: <b>${b.trial.days_left} day(s)</b> left. When it ends the organization moves to Free and keeps all assets, scans and reports.</div>` : ""}
        ${cr.metered ? `<div class="small" style="margin-bottom:10px"><div>Usage credits (${esc(String(cr.period).startsWith("trial") ? "trial allowance" : "period " + cr.period)})</div>${bar(cr.used, cr.allowance + cr.bonus)}
          <span class="dim"> · ${cr.remaining} remaining${cr.bonus ? ` · includes ${cr.bonus} bonus` : ""}</span></div>` : ""}
        ${divRows}
        ${b.billing_enabled && owner && b.trial_available ? '<div class="row" style="margin-top:14px"><button class="btn accent" data-trial="1">Start 14-day Professional trial · no card required</button></div>' : ""}
        ${b.billing_enabled && b.checkout_available && owner && plans ? `<div class="row" style="margin-top:14px;flex-wrap:wrap">${plans}</div>` : ""}
        ${b.billing_enabled && b.portal_available && owner ? '<div class="row" style="margin-top:10px"><button class="btn" data-portal="1">Manage subscription, invoices &amp; payment method</button></div>' : ""}
        ${b.billing_enabled && b.razorpay_available && owner ? `<div class="row" style="margin-top:14px;flex-wrap:wrap">${(b.razorpay_plans || []).filter((k) => k !== b.plan).map((k) => {
          const bundle = cat.bundles[k]; const [d, t] = k.split(":");
          const name = bundle ? bundle.name : `${DIV[d] || d} ${t ? t[0].toUpperCase() + t.slice(1) : ""}`;
          const price = bundle ? bundle.price_inr_monthly : (cat.divisions[d] || {})[t]?.price_inr_monthly;
          return `<button class="btn accent" data-rzp="${esc(k)}">${esc(name)} · ${esc(fmtInr(price))}/mo (Razorpay)</button>`; }).join("")}</div>` : ""}
        ${b.billing_enabled && b.addons_available && owner && cr.metered ? `<div class="row small" style="margin-top:10px;flex-wrap:wrap">${Object.entries(cat.addons || {})
          .filter(([, a]) => a.credits && a.billing === "one_time" && a.price_inr_min && a.price_inr_min === a.price_inr_max)
          .map(([k, a]) => `<button class="btn" data-addon="${esc(k)}">Buy ${esc(a.name)} · ${esc(fmtInr(a.price_inr_min))}</button>`).join("")}</div>` : ""}
        ${b.billing_enabled && owner && ["active", "past_due"].includes(b.status) && ["razorpay", "stripe"].includes(b.provider) ? '<div class="row" style="margin-top:10px"><button class="btn ghost" data-cancel="1">Cancel subscription</button><span class="small dim">Ends at the close of the paid period; your data is kept.</span></div>' : ""}
        ${b.billing_enabled && window.CataphractViews.role() !== "member" && window.CataphractViews.role() !== "viewer" ? '<div id="pay-history" style="margin-top:14px"></div>' : ""}
      </div>`;
    const ph = document.getElementById("pay-history");
    if (ph) api("/api/org/billing/payments").then((rows) => {
      if (!rows.length) return;
      const money = (r) => `${r.amount < 0 ? "−" : ""}${esc(r.currency === "INR" ? "₹" : r.currency + " ")}${(Math.abs(r.amount) / 100).toLocaleString("en-IN")}`;
      ph.innerHTML = `<h3 style="margin:0 0 6px">Payment history</h3><table class="tbl"><tbody>${rows.map((r) => `<tr><td class="small">${esc(S().fmtTime(r.created))}</td>
        <td class="small">${esc(r.description || r.kind)}</td><td class="small mono">${money(r)}</td><td><span class="tag ${r.status === "captured" ? "cls-ok" : ""}">${esc(r.status)}</span></td>
        <td class="small">${r.invoice_url ? `<a href="${esc(r.invoice_url)}" target="_blank" rel="noopener noreferrer">Invoice ↗</a>` : esc(r.provider)}</td></tr>`).join("")}</tbody></table>`;
    }).catch(() => {});
    box.onclick = async (e) => {
      if (e.target.closest("[data-trial]")) {
        try { await api("/api/org/billing/trial", { method: "POST" }); toast("Professional trial started"); billingCard(); } catch (err) { toast(err.message); }
        return;
      }
      const rz = e.target.closest("[data-rzp]"), ad = e.target.closest("[data-addon]");
      if (rz || ad) {
        try {
          const r = rz ? await api("/api/org/billing/razorpay/subscribe", { method: "POST", body: JSON.stringify({ plan: rz.dataset.rzp }) })
            : await api(`/api/org/billing/addons/${ad.dataset.addon}/buy`, { method: "POST" });
          location.href = r.url;  // Razorpay-hosted page; the plan or credits change only when Razorpay's signed webhook arrives
        } catch (err) { toast(err.message); }
        return;
      }
      if (e.target.closest("[data-cancel]")) {
        if (!confirm("Cancel the subscription? It stays active until the end of the paid period and all data is kept.")) return;
        try { const r = await api("/api/org/billing/cancel", { method: "POST" }); if (r.url) location.href = r.url; else { toast("Cancellation requested"); billingCard(); } }
        catch (err) { toast(err.message); }
        return;
      }
      if (e.target.closest("[data-portal]")) {
        try { const r = await api("/api/org/billing/portal", { method: "POST" }); location.href = r.url; } catch (err) { toast(err.message); }
        return;
      }
      const btn = e.target.closest("[data-plan]");
      if (!btn) return;
      try { const r = await api("/api/org/billing/checkout", { method: "POST", body: JSON.stringify({ plan: btn.dataset.plan }) }); location.href = r.url; }
      catch (err) { toast(err.message); }
    };
  }

  async function ticketsCard() {
    const { api, esc, toast } = S();
    const box = document.getElementById("tickets-card");
    if (!box) return;
    let list = [];
    try { list = await api("/api/ticketing/integrations"); } catch (e) { box.querySelector(".card-b").textContent = e.message; return; }
    if (!box.isConnected) return;  // the user left Settings while this card was loading
    const FIELDS = { github: [["repo", "Repository (owner/name)"]], jira: [["base_url", "Jira site (https://…atlassian.net)"], ["project", "Project key"], ["email", "Account e-mail"]],
      linear: [["team_id", "Team ID"]] };
    const TOKEN = { github: "Fine-grained token with Issues: read & write", jira: "Atlassian API token", linear: "Linear API key" };
    box.innerHTML = `<div class="card-h"><h2>Ticketing</h2></div><div class="card-b">
      <p class="small muted" style="margin:0 0 10px">Create GitHub Issues, Jira or Linear tickets from findings; their status is synced back every 15 minutes. Tokens are encrypted and never shown again.</p>
      ${list.map((i) => `<div class="row small" style="margin-bottom:6px"><b>${esc(i.name)}</b><span class="tag">${esc(i.provider)}</span>
        <span class="dim mono">${esc(Object.values(i.config).filter((v) => !String(v).includes("@")).join(" · "))}</span><div class="grow"></div><button class="btn ghost" data-disc="${esc(i.id)}">Disconnect</button></div>`).join("")}
      <form id="tkt-form" style="display:grid;gap:8px;margin-top:10px">
        <div class="row"><select class="inp" name="provider" style="max-width:180px"><option value="github">GitHub Issues</option><option value="jira">Jira Cloud</option><option value="linear">Linear</option></select>
          <input class="inp" name="name" placeholder="Name" maxlength="80" style="flex:1"></div>
        <div id="tkt-fields" style="display:grid;gap:8px"></div>
        <div><button class="btn">Connect</button></div></form></div>`;
    const form = document.getElementById("tkt-form");
    const fields = () => {
      const p = form.provider.value;
      document.getElementById("tkt-fields").innerHTML = FIELDS[p].map(([k, l]) => `<input class="inp" name="cfg_${k}" placeholder="${esc(l)}" required maxlength="200">`).join("")
        + `<input class="inp" name="token" type="password" autocomplete="off" required placeholder="${esc(TOKEN[p])}">`;
    };
    form.provider.onchange = fields;
    fields();
    form.onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(form);
      const cfg = {};
      for (const [k, v] of fd.entries()) if (k.startsWith("cfg_")) cfg[k.slice(4)] = v;
      try { await api("/api/ticketing/integrations", { method: "POST", body: JSON.stringify({ provider: fd.get("provider"), name: fd.get("name"), config: cfg, token: fd.get("token") }) });
        toast("Connected"); ticketsCard(); } catch (err) { toast(err.message); }
    };
    box.onclick = async (e) => {
      const d = e.target.closest("[data-disc]");
      if (!d || !confirm("Disconnect this tracker? Existing tickets stay in the tracker.")) return;
      try { await api(`/api/ticketing/integrations/${d.dataset.disc}`, { method: "DELETE" }); ticketsCard(); } catch (err) { toast(err.message); }
    };
  }

  async function keysCard() {
    const { api, esc, toast, fmtTime } = S();
    const box = document.getElementById("keys-card");
    if (!box) return;
    let keys = [];
    try { keys = await api("/api/org/api-keys"); } catch (e) { box.querySelector(".card-b").textContent = e.message; return; }
    if (!box.isConnected) return;  // the user left Settings while this card was loading
    const active = keys.filter((k) => !k.revoked);
    box.innerHTML = `<div class="card-h"><h2>API keys &amp; CI/CD</h2></div><div class="card-b">
      <p class="small muted" style="margin:0 0 10px">Keys let CI pipelines start scans and evaluate a severity gate (GitHub Action in <span class="mono">integrations/github-action</span>, GitLab template in <span class="mono">integrations/gitlab</span>). A key can only start scans, read scans and reports, and call the gate. Enterprise plans.</p>
      ${active.length ? `<table class="tbl"><tbody>${active.map((k) => `<tr><td><b>${esc(k.name)}</b><div class="mono small dim">ctph_${esc(k.id)}_…</div></td>
        <td class="small dim">created ${esc(fmtTime(k.created))}</td><td class="small dim">${k.last_used ? "used " + esc(fmtTime(k.last_used)) : "never used"}</td>
        <td><button class="btn ghost" data-revoke="${esc(k.id)}">Revoke</button></td></tr>`).join("")}</tbody></table>` : ""}
      <form class="row" id="key-form" style="margin-top:10px"><input class="inp" name="name" placeholder="Key name, e.g. github-production" required maxlength="60" style="flex:1"><button class="btn">Create key</button></form>
      <div id="key-new"></div></div>`;
    box.onclick = async (e) => {
      const r = e.target.closest("[data-revoke]");
      if (!r || !confirm("Revoke this key? Pipelines using it stop working immediately.")) return;
      try { await api(`/api/org/api-keys/${r.dataset.revoke}`, { method: "DELETE" }); toast("Key revoked"); keysCard(); } catch (err) { toast(err.message); }
    };
    document.getElementById("key-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const k = await api("/api/org/api-keys", { method: "POST", body: JSON.stringify({ name: new FormData(e.target).get("name") }) });
        await keysCard();
        document.getElementById("key-new").innerHTML = `<div class="hint" style="margin-top:10px">Copy this key now; it is not shown again. Store it as a CI secret.</div>
          <div class="mono small" style="user-select:all;word-break:break-all;padding:8px;border:1px solid var(--line-2);background:var(--panel-2)">${esc(k.key)}</div>`;
      } catch (err) { toast(err.message); }
    };
  }

  async function ssoCard() {
    const { api, esc, toast } = S();
    const box = document.getElementById("sso-card");
    let c;
    try { c = await api("/api/org/sso"); } catch (e) { box.querySelector(".card-b").textContent = e.message; return; }
    if (!box || !box.isConnected) return;  // the user left Settings while this card was loading
    box.innerHTML = `<div class="card-h"><h2>Single sign-on (OIDC)</h2><div class="grow"></div>${c.enabled ? `<span class="tag cls-ok">enabled${c.enforce ? " · enforced" : ""}</span>` : '<span class="tag">disabled</span>'}</div>
      <form class="card-b" id="sso-cfg">
        <div class="hint" style="margin-bottom:10px">Register Cataphract in your identity provider (Okta, Entra ID, Google, Auth0, Keycloak…) as a confidential web client with redirect URI
          <span class="mono">${esc(c.callback_url)}</span> and scopes <span class="mono">openid email profile</span>.</div>
        <div class="adv-grid" style="grid-template-columns:1fr 1fr">
          <div><label class="lbl">Issuer URL</label><input class="inp mono" name="issuer" value="${esc(c.issuer || "")}" placeholder="https://login.example.com"></div>
          <div><label class="lbl">Client ID</label><input class="inp mono" name="client_id" value="${esc(c.client_id || "")}"></div>
          <div><label class="lbl">Client secret ${c.has_secret ? '<span class="dim">(stored – leave blank to keep)</span>' : ""}</label><input class="inp" type="password" name="client_secret" autocomplete="off"></div>
          <div><label class="lbl">Role for new users</label><select class="inp" name="default_role">${["viewer", "member"].map((r) => `<option ${c.default_role === r ? "selected" : ""}>${r}</option>`).join("")}</select></div>
        </div>
        <label class="lbl" style="margin-top:10px">E-mail domains (must be verified under Attack surface)</label><input class="inp mono" name="domains" value="${esc((c.domains || []).join(", "))}" placeholder="example.com">
        <label class="check" style="margin-top:10px"><input type="checkbox" name="enabled" ${c.enabled ? "checked" : ""}><div>Enable SSO</div></label>
        <label class="check" style="margin-top:6px"><input type="checkbox" name="enforce" ${c.enforce ? "checked" : ""}><div>Require SSO for this organization <span class="hint">(password sessions stop working for everyone except owners, who keep break-glass access)</span></div></label>
        <div class="auth-err" id="sso-err"></div><button class="btn">Save SSO settings</button></form>`;
    document.getElementById("sso-cfg").onsubmit = async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      try {
        await api("/api/org/sso", { method: "PUT", body: JSON.stringify({ issuer: f.get("issuer"), client_id: f.get("client_id"), client_secret: f.get("client_secret") || null,
          default_role: f.get("default_role"), domains: String(f.get("domains") || "").split(",").map((d) => d.trim()).filter(Boolean),
          enabled: !!f.get("enabled"), enforce: !!f.get("enforce") }) });
        toast("SSO settings saved"); ssoCard();
      } catch (err) { document.getElementById("sso-err").textContent = err.message; }
    };
  }

  window.CataphractViews = { boot, showAuth, viewRepos, viewJobs, viewJob, viewSettings, remediatePanel, stopPoll, role };
})();
