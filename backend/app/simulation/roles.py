"""Role matrix: which role can open which route, and whether that matches what the operator declared.

Black-box, "a manager can open this page" is neither right nor wrong. Access rules (ScanConfig.role_rules) say which
roles a path is for; with a rule, a role that opens the page anyway is proof (probes.probe_role_rule). Without one, the
matrix only shows what happened."""
from __future__ import annotations

from typing import Dict, List, Optional, Set

from .model import ApplicationModel, template_of

ANONYMOUS = "anonymous"      # in a rule: nobody needs to sign in
ANYONE = "*"                 # in a rule: every signed-in role


def _path_matches(pattern: str, path: str) -> bool:
    """/reports/* covers /reports and everything below it; {x}, :x or * in the middle stands for one segment."""
    want, have = pattern.strip("/").split("/"), path.strip("/").split("/")
    if want[-1] in ("*", "**"):
        want = want[:-1]
        if not want or want == [""]:
            return True
        have = have[:len(want)]
    return len(want) == len(have) and all(
        w == h or w == "*" or w.startswith((":", "{")) or (h == "{id}" and template_of(w) == h) for w, h in zip(want, have))


def rule_for(rules: List, path: str):
    """The first rule that covers the path: put exceptions above the general rule."""
    return next((r for r in rules or [] if _path_matches(r.path, path)), None)


def allows(rule, role: str) -> bool:
    if ANONYMOUS in rule.roles:
        return True
    return role != ANONYMOUS and (ANYONE in rule.roles or role.lower() in rule.roles)


def seeds(model: ApplicationModel, rules: List) -> List[str]:
    """Declared paths that name one page: load them even when nobody is linked to them."""
    return [model.origin + r.path for r in rules or [] if not any(c in r.path for c in "*{:")]


def matrix(model: ApplicationModel, rules: List) -> Dict:
    """{"roles": [...], "rows": [{route, shown, access: {role: all|some|none|unknown}, refused, rule, violations}]}.
    Rows are the routes the identities did not see alike, plus every route a rule covers."""
    by_role: Dict[str, Set[str]] = {}
    for i in model.non_anon_identities():
        by_role.setdefault(i.role.lower(), set()).add(i.name)
    uneven = model.uneven_access()
    rows = []
    for t, a in sorted(model.access.items()):
        rule = rule_for(rules, t)
        if t not in uneven and rule is None:
            continue
        access = {}
        for role, names in by_role.items():
            told = names & a.answered
            got = names & a.opened
            access[role] = "unknown" if not told else "none" if not got else "all" if got == told else "some"
        rows.append({"route": t, "shown": sorted(a.shown), "opened": sorted(a.opened), "refused": dict(sorted(a.refused.items())),
                     "access": access, "rule": list(rule.roles) if rule else None,
                     "outside_rule": sorted(r for r, v in access.items() if rule and v in ("all", "some") and not allows(rule, r))})
    rows.sort(key=lambda r: (not r["outside_rule"], r["rule"] is None, r["route"]))
    return {"roles": list(by_role), "rows": rows[:150], "omitted": max(0, len(rows) - 150)}


def unused_rules(model: ApplicationModel, rules: List) -> List[str]:
    """Rules that covered no page anyone loaded: their paths were not tested."""
    used = {id(rule_for(rules, t)) for t, a in model.access.items() if a.answered}
    return [r.path for r in rules or [] if id(r) not in used]


def unknown_roles(model: ApplicationModel, rules: List) -> List[str]:
    have = {i.role.lower() for i in model.non_anon_identities()} | {ANONYMOUS, ANYONE}
    return sorted({role for r in rules or [] for role in r.roles if role not in have})


def first_with(model: ApplicationModel, names: Set[str], rule, allowed: bool) -> Optional[object]:
    return next((i for i in model.non_anon_identities() if i.name in names and allows(rule, i.role) is allowed), None)
