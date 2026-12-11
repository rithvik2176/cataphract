"""Server-side entitlements: subscription state, capability checks, plan limits, usage credits and the trial.

Every gate in the API calls into this module; the frontend only *displays* what `summary()` returns. Plan contents
come from the effective catalog (catalog.py), so changing a plan never needs a code change.

Self-hosted instances (CATAPHRACT_BILLING unset) get every implemented capability with no limits and no credit
metering, exactly as before Phase 3.

Subscription states
  free      no paid plan (also the state after a trial expires or a cancellation takes effect)
  trialing  14-day Professional trial: trial tiers until trial_ends, fixed credit allowance for the whole trial
  active    paid and current
  past_due  a renewal payment failed; entitlements kept until period_end + GRACE_DAYS, then free
  canceled  cancellation requested; entitlements kept until period_end, then free
Downgrades never delete data: assets, scans and reports stay; only new work is gated.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import HTTPException

from . import catalog, config, db, store

GRACE_DAYS = 3
SCHEMA = """
CREATE TABLE IF NOT EXISTS subscriptions (
  org_id TEXT PRIMARY KEY, plan TEXT NOT NULL, status TEXT NOT NULL, tiers TEXT NOT NULL,
  trial_started {FLOAT}, trial_ends {FLOAT}, period_end {FLOAT}, cancel_at_period_end INTEGER NOT NULL DEFAULT 0,
  provider TEXT, provider_ref TEXT, customer_ref TEXT, meta TEXT NOT NULL DEFAULT '{}', updated {FLOAT} NOT NULL);
CREATE TABLE IF NOT EXISTS trial_claims (
  claim TEXT PRIMARY KEY, org_id TEXT NOT NULL, kind TEXT NOT NULL, ts {FLOAT} NOT NULL);
CREATE TABLE IF NOT EXISTS credit_usage (
  org_id TEXT NOT NULL, period TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0, bonus INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (org_id, period));
CREATE TABLE IF NOT EXISTS credit_ledger (
  id {ID_PK}, org_id TEXT NOT NULL, period TEXT NOT NULL, delta INTEGER NOT NULL, op TEXT NOT NULL,
  ref TEXT, user_id TEXT, ts {FLOAT} NOT NULL);
CREATE INDEX IF NOT EXISTS ix_ledger_org ON credit_ledger(org_id, ts)
"""


def init():
    from . import db
    db.database().script(SCHEMA)


def self_hosted() -> bool:
    return not config.BILLING


# ------------------------------------------------------------------ subscription state
def _row(org_id: str) -> Optional[Dict]:
    return store.q("SELECT * FROM subscriptions WHERE org_id=?", (org_id,), one=True)


def subscription(org_id: str, now: Optional[float] = None) -> Dict[str, Any]:
    """The org's subscription with its *effective* state at `now` (expired trials and lapsed periods are free)."""
    now = now or time.time()
    r = _row(org_id)
    if not r:
        legacy = store.org_settings(org_id).get("plan")  # pre-Phase-3 orgs: settings.plan = team|enterprise
        mapped = {"team": "business", "enterprise": "enterprise_unified"}.get(legacy or "")
        if mapped:
            return {"plan": mapped, "status": "active", "tiers": catalog.plan_tiers(mapped), "trial_started": None,
                    "trial_ends": None, "period_end": None, "cancel_at_period_end": False, "provider": "legacy", "meta": {}}
        return {"plan": "free", "status": "free", "tiers": {d: "free" for d in catalog.DIVISIONS}, "trial_started": None,
                "trial_ends": None, "period_end": None, "cancel_at_period_end": False, "provider": None, "meta": {}}
    s = {**r, "tiers": store.jload(r["tiers"], {}), "meta": store.jload(r["meta"], {}),
         "cancel_at_period_end": bool(r["cancel_at_period_end"])}
    lapsed = (s["status"] == "trialing" and (s["trial_ends"] or 0) <= now) or \
             (s["status"] == "canceled" and (s["period_end"] or 0) <= now) or \
             (s["status"] == "past_due" and (s["period_end"] or 0) + GRACE_DAYS * 86400 <= now) or \
             (s["status"] == "active" and s["period_end"] and s["period_end"] + GRACE_DAYS * 86400 <= now and s["provider"] != "manual")
    if lapsed:
        s.update(effective_status="expired" if s["status"] == "trialing" else "lapsed", status_was=s["status"],
                 status="free", plan="free", tiers={d: "free" for d in catalog.DIVISIONS})
    return s


def set_subscription(org_id: str, plan: str, status: str, *, tiers: Optional[Dict[str, str]] = None,
                     period_end: Optional[float] = None, provider: Optional[str] = None, provider_ref: Optional[str] = None,
                     customer_ref: Optional[str] = None, cancel_at_period_end: bool = False, meta: Optional[Dict] = None,
                     trial_started: Optional[float] = None, trial_ends: Optional[float] = None):
    if status not in ("free", "trialing", "active", "past_due", "canceled"):
        raise ValueError(f"bad status {status}")
    tiers = tiers or catalog.plan_tiers(plan) or {d: "free" for d in catalog.DIVISIONS}
    prev = _row(org_id) or {}
    store.x("""INSERT INTO subscriptions (org_id, plan, status, tiers, trial_started, trial_ends, period_end, cancel_at_period_end,
                 provider, provider_ref, customer_ref, meta, updated) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT (org_id) DO UPDATE SET plan=excluded.plan, status=excluded.status, tiers=excluded.tiers,
                 trial_started=excluded.trial_started, trial_ends=excluded.trial_ends, period_end=excluded.period_end,
                 cancel_at_period_end=excluded.cancel_at_period_end, provider=excluded.provider, provider_ref=excluded.provider_ref,
                 customer_ref=excluded.customer_ref, meta=excluded.meta, updated=excluded.updated""",
            (org_id, plan, status, json.dumps(tiers), trial_started if trial_started is not None else prev.get("trial_started"),
             trial_ends if trial_ends is not None else prev.get("trial_ends"), period_end, int(cancel_at_period_end), provider,
             provider_ref or prev.get("provider_ref"), customer_ref or prev.get("customer_ref"),
             json.dumps(meta if meta is not None else store.jload(prev.get("meta"), {})), time.time()))


# ------------------------------------------------------------------ resolution
_RANK = {t: i for i, t in enumerate(catalog.TIERS)}


def entitlements(org_id: str, now: Optional[float] = None) -> Dict[str, Any]:
    cat = catalog.current()
    if self_hosted():
        caps = sorted(k for k, v in catalog.CAPABILITIES.items() if v["implemented"])
        return {"self_hosted": True, "plan": "unlimited", "plan_name": "Self-hosted", "status": "active",
                "divisions": {d: {"tier": "enterprise", "capabilities": [c for c in caps if c.startswith(d + ".")],
                                  "limits": {k: None for k in catalog.LIMITS}} for d in catalog.DIVISIONS},
                "platform": [c for c in caps if c.startswith("platform.")], "seats": None, "capabilities": caps}
    s = subscription(org_id, now)
    meta = s.get("meta") or {}
    bundle = cat["bundles"].get(s["plan"]) or {}
    divisions = {}
    for d in catalog.DIVISIONS:
        tier = s["tiers"].get(d, "free")
        spec = cat["divisions"][d][tier]
        limits = {k: spec["limits"].get(k) for k in catalog.LIMITS}
        limits.update((bundle.get("overrides") or {}).get(d) or {})
        limits.update((meta.get("limit_overrides") or {}).get(d) or {})   # custom (Enterprise Unified) limits, admin-set
        divisions[d] = {"tier": tier, "capabilities": list(spec["capabilities"]), "limits": limits}
    top = max((divisions[d]["tier"] for d in catalog.DIVISIONS), key=lambda t: _RANK[t])
    platform = list(cat["platform"][top]) + list(meta.get("extra_capabilities") or [])
    caps = sorted({c for d in divisions.values() for c in d["capabilities"]} | set(platform))
    return {"self_hosted": False, "plan": s["plan"], "plan_name": catalog.plan_name(s["plan"], cat), "status": s["status"],
            "effective_status": s.get("effective_status"), "divisions": divisions, "platform": platform,
            "seats": meta.get("seats") or cat["seats"][top], "capabilities": caps, "top_tier": top}


def has(org_id: str, capability: str) -> bool:
    return capability in entitlements(org_id)["capabilities"]


def cheapest_tier_with(capability: str) -> Optional[str]:
    cat = catalog.current()
    div = catalog.CAPABILITIES.get(capability, {}).get("division")
    if div == "platform":
        return next((t for t in catalog.TIERS if capability in cat["platform"][t]), None)
    if div:
        return next((t for t in catalog.TIERS if capability in cat["divisions"][div][t]["capabilities"]), None)
    return None


def require(org_id: str, capability: str):
    """402 unless the org's plan includes `capability` (and the capability is implemented)."""
    meta = catalog.CAPABILITIES.get(capability)
    if meta is None:
        raise HTTPException(500, "Unknown capability")
    if not meta["implemented"]:
        raise HTTPException(501, f"{meta['label']} is not available yet.")
    if has(org_id, capability):
        return
    tier = cheapest_tier_with(capability)
    where = f" It is included from the {tier.capitalize()} tier." if tier else ""
    raise HTTPException(402, f"{meta['label']} is not included in your plan.{where} See Settings → Plan & usage.")


def limit(org_id: str, division: str, key: str) -> Optional[float]:
    return entitlements(org_id)["divisions"][division]["limits"].get(key)


def history_cutoff(org_id: str, division: Optional[str]) -> Optional[float]:
    """Oldest creation time the plan lets this org *see* for a division (None = unlimited).

    History is a visibility window, not deletion: older results stay stored and reappear on upgrade.
    """
    div = division if division in catalog.DIVISIONS else "web"
    days = limit(org_id, div, "history_days")
    return None if days is None else time.time() - float(days) * 86400


def check_history(org_id: str, division: Optional[str], created: Optional[float]):
    cutoff = history_cutoff(org_id, division)
    if cutoff is not None and (created or 0) < cutoff:
        days = int(limit(org_id, division if division in catalog.DIVISIONS else "web", "history_days"))
        raise HTTPException(402, f"This result is older than your plan's {days}-day history. It is kept, and upgrading "
                                 "in Settings → Plan & usage makes it visible again.")


def check_limit(org_id: str, division: str, key: str, used: int, adding: int = 1):
    lim = limit(org_id, division, key)
    if lim is None:
        return
    if used + adding > lim:
        raise HTTPException(402, f"Plan limit reached: {catalog.LIMITS[key].lower()} ({used}/{int(lim)}). "
                                 "Upgrade in Settings → Plan & usage.")


# ------------------------------------------------------------------ monthly scan counters (reuses billing.usage)
def month(ts: Optional[float] = None) -> str:
    return datetime.fromtimestamp(ts or time.time(), tz=timezone.utc).strftime("%Y-%m")


def scans_this_month(org_id: str, division: str) -> int:
    r = store.q("SELECT count FROM usage WHERE org_id=? AND metric=? AND period=?", (org_id, f"scans.{division}", month()), one=True)
    return r["count"] if r else 0


def check_scan_quota(org_id: str, division: str):
    check_limit(org_id, division, "scans_per_month", scans_this_month(org_id, division))


def count_scan(org_id: str, division: str):
    store.x("""INSERT INTO usage (org_id, metric, period, count) VALUES (?,?,?,1)
               ON CONFLICT (org_id, metric, period) DO UPDATE SET count = usage.count + 1""", (org_id, f"scans.{division}", month()))


# ------------------------------------------------------------------ usage credits
def credit_period(org_id: str, now: Optional[float] = None) -> str:
    s = subscription(org_id, now)
    if s["status"] == "trialing" and s.get("trial_started"):
        return f"trial-{int(s['trial_started'])}"  # the trial allowance is fixed for the whole trial, not per month
    return month(now)


def allowance(org_id: str, now: Optional[float] = None) -> Optional[int]:
    if self_hosted():
        return None
    s = subscription(org_id, now)
    if s["status"] == "trialing":
        return int(catalog.current()["trial"]["credits"])
    ent = entitlements(org_id, now)
    return int(sum((ent["divisions"][d]["limits"].get("credits_monthly") or 0) for d in catalog.DIVISIONS))


def credits(org_id: str) -> Dict[str, Any]:
    if self_hosted():
        return {"metered": False, "allowance": None, "bonus": 0, "used": 0, "remaining": None, "period": month()}
    period = credit_period(org_id)
    r = store.q("SELECT used, bonus FROM credit_usage WHERE org_id=? AND period=?", (org_id, period), one=True) or {"used": 0, "bonus": 0}
    allow = allowance(org_id) or 0
    return {"metered": True, "allowance": allow, "bonus": r["bonus"], "used": r["used"],
            "remaining": max(0, allow + r["bonus"] - r["used"]), "period": period}


def cost(op: str) -> int:
    return int(catalog.current()["credit_costs"][op])


def spend(org_id: str, op: str, ref: str = "", user_id: Optional[str] = None) -> int:
    """Atomically consume the credits for `op`, or raise 402. Returns the credits charged (0 when unmetered).

    The guard is a single conditional UPDATE (`used + cost <= allowance + bonus`), so concurrent requests can never
    overdraw the balance, on SQLite or PostgreSQL alike."""
    if op not in catalog.OPERATIONS:
        raise HTTPException(500, "Unknown metered operation")
    if self_hosted():
        return 0
    c = cost(op)
    if c <= 0:
        return 0
    period = credit_period(org_id)
    allow = allowance(org_id) or 0
    store.x("INSERT INTO credit_usage (org_id, period, used, bonus) VALUES (?,?,0,0) ON CONFLICT (org_id, period) DO NOTHING",
            (org_id, period))
    n = store.x("UPDATE credit_usage SET used = used + ? WHERE org_id=? AND period=? AND used + ? <= ? + bonus",
                (c, org_id, period, c, allow))
    if not n:
        bal = credits(org_id)
        raise HTTPException(402, f"Not enough usage credits: {catalog.OPERATIONS[op].lower()} costs {c}, "
                                 f"{bal['remaining']} remaining this period. Credits reset monthly; packs are available "
                                 "in Settings → Plan & usage.")
    store.x("INSERT INTO credit_ledger (org_id, period, delta, op, ref, user_id, ts) VALUES (?,?,?,?,?,?,?)",
            (org_id, period, -c, op, (ref or "")[:120], user_id, time.time()))
    return c


def refund(org_id: str, op: str, charged: int, ref: str = "", reason: str = "refund"):
    """Return credits for an operation that could not start, or that we lost (refund_lost); never for one that ran."""
    if self_hosted() or charged <= 0:
        return
    period = credit_period(org_id)
    store.x("UPDATE credit_usage SET used = CASE WHEN used >= ? THEN used - ? ELSE 0 END WHERE org_id=? AND period=?",
            (charged, charged, org_id, period))
    store.x("INSERT INTO credit_ledger (org_id, period, delta, op, ref, user_id, ts) VALUES (?,?,?,?,?,?,?)",
            (org_id, period, charged, f"{reason}:{op}", (ref or "")[:120], None, time.time()))


def refund_lost(org_id: str, refs: List[str], created: float) -> int:
    """Return what a job was charged when its worker died before finishing it. The charge is the newest one recorded for
    `refs` (what spend() was given) up to the moment the job was created. Callers claim the job first (jobs.py), so a job
    is refunded once."""
    if self_hosted():
        return 0
    marks = ",".join("?" * len(refs))
    r = store.q(f"SELECT op, ref, delta FROM credit_ledger WHERE org_id=? AND ref IN ({marks}) AND delta < 0 AND ts <= ? AND ts > ? "
                "ORDER BY ts DESC LIMIT 1", (org_id, *[x[:120] for x in refs], created, created - 300), one=True)
    if not r:
        return 0
    refund(org_id, r["op"], -int(r["delta"]), ref=r["ref"], reason="worker_lost")
    return -int(r["delta"])


def grant(org_id: str, amount: int, reason: str, user_id: Optional[str] = None, ref: str = "") -> bool:
    """Add bonus credits to the current period (credit pack purchase or an admin grant). A purchase (`credit_pack`) is
    granted once per payment reference, whatever the provider sends again (ux_ledger_pack); False when it already was."""
    if amount <= 0 or amount > 1_000_000:
        raise HTTPException(400, "Grant must be between 1 and 1,000,000 credits")
    period = credit_period(org_id)
    with db.database().transaction():
        if not store.x("INSERT INTO credit_ledger (org_id, period, delta, op, ref, user_id, ts) VALUES (?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
                       (org_id, period, amount, reason[:40], ref[:120], user_id, time.time())):
            return False
        store.x("""INSERT INTO credit_usage (org_id, period, used, bonus) VALUES (?,?,0,?)
                   ON CONFLICT (org_id, period) DO UPDATE SET bonus = credit_usage.bonus + excluded.bonus""", (org_id, period, amount))
    return True


def ledger(org_id: str, limit_rows: int = 100) -> List[Dict]:
    return store.q("SELECT period, delta, op, ref, ts FROM credit_ledger WHERE org_id=? ORDER BY ts DESC LIMIT ?", (org_id, limit_rows))


# ------------------------------------------------------------------ trial
def normalize_email(email: str) -> str:
    """Collapse address variants that reach the same mailbox (case, +tags; dots for Gmail)."""
    email = (email or "").strip().lower()
    if "@" not in email:
        return email
    local, domain = email.rsplit("@", 1)
    local = local.split("+", 1)[0]
    if domain in ("gmail.com", "googlemail.com"):
        local, domain = local.replace(".", ""), "gmail.com"
    return f"{local}@{domain}"


def _claim_keys(org_id: str, email: str, ip: str) -> List[tuple]:
    h = lambda v: hashlib.sha256(v.encode()).hexdigest()[:40]  # noqa: E731 - claims store hashes, never raw emails or IPs
    keys = [(f"org:{org_id}", "org"), (f"email:{h(normalize_email(email))}", "email")]
    if ip:
        keys.append((f"ip:{h(ip)}:{month()}", "ip"))
    return keys


def trial_eligibility(org_id: str, email: str, ip: str = "") -> Optional[str]:
    """None if the org may start a trial, else the reason it may not."""
    if self_hosted():
        return "Billing is disabled on this instance"
    tr = catalog.current()["trial"]
    if not tr["enabled"]:
        return "Trials are not available right now"
    s = subscription(org_id)
    if s["status"] in ("active", "past_due", "trialing"):
        return "This organization already has a plan or trial"
    for key, kind in _claim_keys(org_id, email, ip):
        if kind == "ip":  # a shared office network may start a few trials a month, not unlimited ones
            if store.q("SELECT COUNT(*) AS n FROM trial_claims WHERE claim LIKE ?", (key + ":%",), one=True)["n"] >= 3:
                return "Too many trials were started from this network recently"
        elif store.q("SELECT 1 AS x FROM trial_claims WHERE claim=?", (key,), one=True):
            return "A trial was already used by this organization or account"
    return None


def start_trial(org_id: str, user_id: str, email: str, ip: str = "") -> Dict:
    reason = trial_eligibility(org_id, email, ip)
    if reason:
        raise HTTPException(409, reason)
    tr = catalog.current()["trial"]
    now = time.time()
    for key, kind in _claim_keys(org_id, email, ip):
        store.x("INSERT INTO trial_claims (claim, org_id, kind, ts) VALUES (?,?,?,?) ON CONFLICT (claim) DO NOTHING",
                (key + (f":{secrets.token_hex(3)}" if kind == "ip" else ""), org_id, kind, now))
    set_subscription(org_id, "trial", "trialing", tiers={d: tr["tier"] for d in catalog.DIVISIONS},
                     trial_started=now, trial_ends=now + tr["days"] * 86400, provider="trial")
    store.audit(org_id, user_id, "billing.trial_started", f"{tr['days']} days", {"tier": tr["tier"], "credits": tr["credits"]}, ip)
    return summary(org_id)


def expire_trials(now: Optional[float] = None) -> int:
    """Persist the downgrade of expired trials and lapsed subscriptions (entitlements already treat them as free;
    this records it, audits it and leaves every asset, scan and report in place)."""
    now = now or time.time()
    n = 0
    for r in store.q("SELECT org_id, status FROM subscriptions WHERE status IN ('trialing','canceled','past_due','active')"):
        s = subscription(r["org_id"], now)
        if s.get("effective_status"):
            set_subscription(r["org_id"], "free", "free", tiers={d: "free" for d in catalog.DIVISIONS},
                             meta={**(s.get("meta") or {}), "downgraded_from": s.get("status_was"), "downgraded_at": now})
            store.audit(r["org_id"], None, "billing.downgraded_to_free", s["effective_status"], {"was": s.get("status_was")})
            n += 1
    return n


# ------------------------------------------------------------------ summary for the dashboard
def notices(org_id: str, now: Optional[float] = None) -> List[Dict]:
    now = now or time.time()
    if self_hosted():
        return []
    s = subscription(org_id, now)
    out = []
    if s["status"] == "trialing":
        left = (s["trial_ends"] - now) / 86400
        if left <= 3:
            out.append({"level": "warn", "text": f"Your Professional trial ends in {max(0, int(left + 0.999))} day(s). "
                                                 "Choose a plan to keep advanced testing; your data stays either way."})
    if s.get("effective_status") == "expired":
        out.append({"level": "info", "text": "Your trial has ended and the organization is on the Free plan. "
                                             "All assets, scans and reports are kept."})
    if s["status"] == "past_due":
        out.append({"level": "err", "text": "The last payment failed. Update the payment method to keep your plan."})
    if s["status"] == "canceled" and s.get("period_end"):
        out.append({"level": "info", "text": "Your plan is cancelled and ends at the close of the current billing period."})
    bal = credits(org_id)
    if bal["metered"] and bal["allowance"] and bal["remaining"] <= max(5, bal["allowance"] * 0.1):
        out.append({"level": "warn", "text": f"{bal['remaining']} usage credits left this period."})
    return out


def summary(org_id: str) -> Dict[str, Any]:
    ent = entitlements(org_id)
    s = subscription(org_id) if not ent["self_hosted"] else {}
    now = time.time()
    trial = None
    if s.get("status") == "trialing":
        trial = {"ends": s["trial_ends"], "days_left": max(0, int((s["trial_ends"] - now) / 86400 + 0.999))}
    usage = {d: {"scans_this_month": scans_this_month(org_id, d)} for d in catalog.DIVISIONS}
    return {**ent, "subscription": {k: s.get(k) for k in ("status", "period_end", "cancel_at_period_end", "provider")},
            "trial": trial, "trial_available": (not ent["self_hosted"]) and trial is None and
            trial_eligibility(org_id, "", "") is None, "credits": credits(org_id), "credit_costs": catalog.current()["credit_costs"],
            "usage": usage, "notices": notices(org_id), "catalog_version": catalog.version()}

