/* Cataphract CLI: approve a `cataphract auth login` request (#/device) and manage signed-in CLI devices (Settings).
   All server-derived strings are escaped. */
(() => {
  "use strict";
  const S = () => window.Cataphract;
  const SCOPE_INFO = {
    read: ["Read", "Projects, findings and reports. Always granted."],
    scan: ["Scan", "Upload code you choose to scan and start analyses."],
    remediate: ["Remediate", "Start investigations, fix jobs and verifications."],
    approve: ["Approve fixes", "Approve fixes that need a human decision. Only grant this on a machine you trust."],
  };
  const DEFAULT_ON = new Set(["read", "scan", "remediate"]);

  function codeFromHash() {
    const q = location.hash.split("?")[1] || "";
    return (new URLSearchParams(q).get("code") || "").toUpperCase().slice(0, 12);
  }

  async function viewDevice() {
    const { api, esc, crumbs, fmtTime } = S();
    crumbs("<b>Sign in to the CLI</b>");
    const view = document.getElementById("view");
    const code = codeFromHash();
    const head = `<div style="margin-bottom:18px"><h1 class="page">Sign in to the Cataphract CLI</h1>
      <div class="sub">Approve this only if you just ran <span class="mono">cataphract auth login</span> yourself.</div></div>`;
    if (!code) {
      view.innerHTML = `${head}<form class="card" id="dev-code" style="max-width:520px"><div class="card-b" style="display:grid;gap:10px">
        <label class="lbl">Code shown in your terminal<input class="inp mono" name="code" required maxlength="9" placeholder="XXXX-XXXX" autocomplete="off" autocapitalize="characters" spellcheck="false" style="font-size:20px;letter-spacing:.12em"></label>
        <div class="row"><button class="btn primary">Continue</button></div></div></form>`;
      document.getElementById("dev-code").onsubmit = (e) => {
        e.preventDefault();
        location.hash = `#/device?code=${encodeURIComponent(new FormData(e.target).get("code").trim().toUpperCase())}`;
      };
      return;
    }
    let d;
    try { d = await api(`/api/v1/auth/device/${encodeURIComponent(code)}`); }
    catch (e) {
      view.innerHTML = `${head}<div class="card" style="max-width:620px"><div class="card-b"><p style="margin:0 0 10px">${esc(e.message)}</p><a class="btn" href="#/device">Enter a code</a></div></div>`;
      return;
    }
    view.innerHTML = `${head}
      <div class="card" style="max-width:620px"><div class="card-h"><h2>Is this your terminal?</h2></div><div class="card-b" style="display:grid;gap:14px">
        <div><div class="small muted">Code</div><div class="mono" style="font-size:26px;letter-spacing:.14em">${esc(d.user_code)}</div>
          <div class="hint" style="margin:4px 0 0">It must match the code in your terminal exactly. If someone sent you this link or code, deny it.</div></div>
        <dl class="kv"><dt>Signs in as</dt><dd>${esc(d.user)} · ${esc(d.org.name)} (${esc(d.role)})</dd>
          <dt>Computer</dt><dd>${esc(d.hostname || "unnamed")}${d.os ? ` · ${esc(d.os)}` : ""}</dd>
          <dt>Requested from</dt><dd class="mono">${esc(d.ip || "unknown")}</dd>
          <dt>Requested</dt><dd>${esc(fmtTime(d.requested))} · <span class="dim">${esc(d.client)}</span></dd></dl>
        <fieldset style="border:0;margin:0;padding:0;display:grid;gap:8px"><legend class="small muted" style="margin-bottom:6px">Allow this device to</legend>
          ${d.available_scopes.map((s) => `<label class="check"><input type="checkbox" name="scope" value="${esc(s)}" ${DEFAULT_ON.has(s) ? "checked" : ""} ${s === "read" ? "disabled" : ""}>
            <div><div>${esc(SCOPE_INFO[s]?.[0] || s)}</div><div class="hint">${esc(SCOPE_INFO[s]?.[1] || "")}</div></div></label>`).join("")}
          ${d.available_scopes.length < 4 ? `<div class="hint">Your role (${esc(d.role)}) limits what this device can be allowed to do.</div>` : ""}</fieldset>
        <div class="row"><button class="btn primary" id="dev-approve">Approve sign-in</button><button class="btn ghost danger" id="dev-deny">Deny</button></div>
        <div class="hint" style="margin:0">You can sign this device out at any time from Settings → CLI devices.</div>
      </div></div>`;
    const done = (ok, msg) => {
      view.innerHTML = `${head}<div class="card" style="max-width:620px"><div class="card-b"><h2 style="margin:0 0 6px">${ok ? "Device approved" : "Request denied"}</h2>
        <p class="muted" style="margin:0">${esc(msg)}</p></div></div>`;
    };
    document.getElementById("dev-approve").onclick = async (e) => {
      e.target.disabled = true;
      const scopes = [...view.querySelectorAll('input[name="scope"]:checked')].map((i) => i.value);
      try {
        const r = await api(`/api/v1/auth/device/${encodeURIComponent(d.user_code)}/approve`, { method: "POST", body: JSON.stringify({ scopes }) });
        done(true, `The CLI on ${d.hostname || "this computer"} is signed in with: ${r.scopes.join(", ")}. You can close this tab and return to your terminal.`);
      } catch (err) { e.target.disabled = false; S().toast(err.message); }
    };
    document.getElementById("dev-deny").onclick = async () => {
      try { await api(`/api/v1/auth/device/${encodeURIComponent(d.user_code)}/deny`, { method: "POST" }); } catch (err) { /* already expired: denied either way */ }
      done(false, "Nothing was signed in. If you did not start this request, someone may be trying to get access to your account: tell your administrator.");
    };
  }

  async function cliCard(admin) {
    const { api, esc, toast, fmtTime } = S();
    const box = document.getElementById("cli-card");
    if (!box) return;
    let mine = [], all = [];
    try { [mine, all] = await Promise.all([api("/api/me/cli-devices"), admin ? api("/api/org/cli-devices") : Promise.resolve([])]); }
    catch (e) { box.querySelector(".card-b").textContent = e.message; return; }
    if (!box.isConnected) return;
    const live = (rows) => rows.filter((r) => !r.revoked);
    const others = live(all).filter((r) => !mine.some((m) => m.id === r.id));
    const row = (r, who) => `<tr><td><b>${esc(r.name)}</b>${r.os ? `<div class="small dim">${esc(r.os)}</div>` : ""}</td>
      ${who ? `<td class="small">${esc(r.email)}</td>` : ""}<td class="small">${r.scopes.map(esc).join(", ")}</td>
      <td class="small dim">${r.last_used ? "used " + esc(fmtTime(r.last_used)) : "signed in " + esc(fmtTime(r.created))}</td>
      <td><button class="btn ghost" data-cli-revoke="${esc(r.id)}" data-scope="${who ? "org" : "me"}">Sign out</button></td></tr>`;
    box.innerHTML = `<div class="card-h"><h2>CLI devices</h2></div><div class="card-b">
      <p class="small muted" style="margin:0 0 10px">Computers signed in with <span class="mono">cataphract auth login</span>. Each acts as its user with that user's current role, limited to the permissions approved for it.</p>
      ${live(mine).length ? `<table class="tbl"><tbody>${live(mine).map((r) => row(r, false)).join("")}</tbody></table>` : '<div class="small dim">You have no signed-in CLI devices.</div>'}
      ${admin && others.length ? `<h3 class="h4" style="margin-top:14px">Other members' devices</h3><table class="tbl"><tbody>${others.map((r) => row(r, true)).join("")}</tbody></table>` : ""}</div>`;
    box.onclick = async (e) => {
      const b = e.target.closest("[data-cli-revoke]");
      if (!b || !confirm("Sign this device out? The CLI on it will need to log in again.")) return;
      const url = b.dataset.scope === "org" ? `/api/org/cli-devices/${b.dataset.cliRevoke}` : `/api/me/cli-devices/${b.dataset.cliRevoke}`;
      try { await api(url, { method: "DELETE" }); toast("Device signed out"); cliCard(admin); } catch (err) { toast(err.message); }
    };
  }

  window.CataphractCli = { viewDevice, cliCard };
})();
