// Vercel serverless function: POST /api/waitlist
// Saves a waitlist sign-up to Supabase, then sends the visitor to /thanks.html.
//
// Environment variables (Vercel -> Project -> Settings -> Environment Variables):
//   SUPABASE_URL               e.g. https://abcd1234.supabase.co
//   SUPABASE_SERVICE_ROLE_KEY  Supabase -> Project Settings -> API keys -> service_role (secret; server only)
//
// Works two ways:
//   - plain HTML form post (no JavaScript): answers 303 -> /thanks.html, or back to /?error=1#join
//   - fetch from the page's script (Accept: application/json): answers JSON { ok, redirect } or { ok:false, error }

const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

function clip(v, n) {
  return typeof v === "string" ? v.trim().slice(0, n) : null;
}

function reply(req, res, status, body) {
  const wantsJson = String(req.headers["accept"] || "").includes("application/json");
  if (wantsJson) {
    res.status(status).setHeader("Cache-Control", "no-store");
    return res.json(body);
  }
  res.setHeader("Location", body.ok ? "/thanks.html" : "/?error=1#join");
  return res.status(303).end();
}

async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  // Names set by hand, or by the Supabase <-> Vercel integration (which may use the newer "secret key").
  // The integration can add a custom prefix (e.g. STORAGE_SUPABASE_URL), so match on the name's ending too.
  const env = process.env;
  const find = (...ends) => {
    for (const e of ends) if (env[e]) return env[e];
    const name = Object.keys(env).find((k) => ends.some((e) => k.endsWith("_" + e)) && env[k]);
    return name ? env[name] : undefined;
  };
  const url = find("SUPABASE_URL", "NEXT_PUBLIC_SUPABASE_URL");
  const key = find("SUPABASE_SERVICE_ROLE_KEY", "SUPABASE_SECRET_KEY");
  if (!url || !key) {
    const seen = Object.keys(env).filter((k) => k.includes("SUPABASE")).join(", ") || "none";
    console.error(`waitlist: no Supabase URL/secret key found. Supabase variables present: ${seen}`);
    return reply(req, res, 500, { ok: false, error: "The waitlist isn't configured yet." });
  }

  // Vercel parses both form-encoded and JSON bodies into req.body.
  let body = req.body || {};
  if (typeof body === "string") {
    try { body = Object.fromEntries(new URLSearchParams(body)); } catch { body = {}; }
  }

  // Honeypot: real people never see or fill this field. Pretend success so bots learn nothing.
  if (body.company) return reply(req, res, 200, { ok: true, redirect: "/thanks.html" });

  const email = clip(body.email, 254)?.toLowerCase() || "";
  if (!EMAIL.test(email)) {
    return reply(req, res, 400, { ok: false, error: "Please enter a valid email address." });
  }
  const placement = ["hero", "footer"].includes(body.placement) ? body.placement : null;

  const r = await fetch(`${url.replace(/\/+$/, "")}/rest/v1/waitlist_signups`, {
    method: "POST",
    headers: {
      apikey: key,
      // Legacy service_role keys are JWTs and also go in Authorization; new sb_secret_ keys go in apikey only.
      ...(key.startsWith("eyJ") ? { Authorization: `Bearer ${key}` } : {}),
      "Content-Type": "application/json",
      Prefer: "return=minimal",
    },
    body: JSON.stringify({
      email,
      placement,
      referrer: clip(req.headers["referer"], 500),
      user_agent: clip(req.headers["user-agent"], 500),
    }),
  }).catch((e) => ({ ok: false, status: 0, text: async () => String(e) }));

  // 201 = saved. 409 = this address is already on the list, which is fine: show the same thank-you.
  if (r.ok || r.status === 409) {
    return reply(req, res, 200, { ok: true, redirect: "/thanks.html" });
  }
  console.error("waitlist: Supabase insert failed", r.status, (await r.text()).slice(0, 300));
  return reply(req, res, 502, { ok: false, error: "That didn't go through. Please try again in a moment." });
}

module.exports = handler;
