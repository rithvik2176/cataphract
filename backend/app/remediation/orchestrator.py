"""Remediation workflow orchestrator.

finding → isolated worktree → Explorer → Analyst → (Test baseline) → Engineer →
Test Engineer → Security Reviewer → Regression Analyst → READY (human approval) →
commit + push branch + open PR/MR.  Rejected or regressing patches are rolled back.
"""
from __future__ import annotations

import asyncio
import re
import shutil
import time
import traceback
from typing import Dict, Optional

from .. import background, config, store
from ..repos import gitops, providers
from ..repos import policy as repo_policy
from . import agents, autonomy, llm

# ready/approved: a patch exists and waits for a decision or for its delivery. investigated / recommendation_only: no patch
# by design (investigation mode, or a high-tier finding or patch).
TERMINAL = {"ready", "approved", "published", "rejected", "no_fix", "failed", "discarded", "rolled_back", "investigated",
            "recommendation_only"}
FINDING_KEYS = ("id", "check_id", "owasp", "title", "severity", "status", "confidence", "url", "parameter", "cwe", "cvss_score",
                "fingerprint", "description", "source", "engine", "engines", "vclass", "rule", "file", "line", "end_line", "code",
                "trace", "route", "remediation", "secure_example", "secret", "evidence", "kind", "index_id")
PHASES = ["preparing", "exploring", "analyzing", "patching", "testing", "reviewing", "regression"]


class JobManager:
    def __init__(self):
        self.sem = asyncio.Semaphore(config.MAX_CONCURRENT_JOBS)
        self.running: Dict[str, Dict] = {}

    def recover(self):
        if config.ROLE != "all":
            return  # distributed: lost jobs are handled by the task reaper, not by web-node restarts
        for r in store.q("SELECT id, org_id FROM jobs WHERE status NOT IN (%s)" % ",".join("?" * len(TERMINAL)), tuple(TERMINAL)):
            d = store.get_job(r["org_id"], r["id"])
            if d:
                d["status"], d["error"] = "failed", "Interrupted by server restart"
                store.save_job(d)

    def create(self, org_id: str, user, repo: Dict, scan_id: Optional[str], finding: Dict, base_branch: str, use_llm: bool,
               mode: str = "fix", source: Optional[Dict] = None) -> Dict:
        """mode: fix (the full pipeline) or investigate (Explorer and Analyst only). source: {"kind": "clone"} (the
        repository's server-side clone) or {"kind": "snapshot", "snapshot_id": ...} (an uploaded CLI snapshot, full scope)."""
        jid = store.new_id("job")
        # Branch names are built from finding data: keep only characters git accepts everywhere (fingerprints of
        # dependency findings contain "|", check IDs can contain anything a scanner chose).
        fp = re.sub(r"[^a-z0-9]+", "", (finding.get("fingerprint") or finding["id"]).lower())[:10] or "x"
        check = re.sub(r"[^a-z0-9]+", "-", (finding.get("check_id") or "vuln").lower()).strip("-")[:40] or "vuln"
        doc = {
            "id": jid, "org_id": org_id, "repo_id": repo["id"], "repo_name": repo["full_name"], "provider": repo["provider"],
            "scan_id": scan_id, "finding_id": finding["id"],
            "finding": {k: finding.get(k) for k in FINDING_KEYS},
            "mode": mode, "source": source or {"kind": "clone"},
            "status": "queued", "phase": "queued", "created": time.time(), "created_by": user.user_id,
            "created_by_email": user.email, "base_branch": base_branch, "branch": f"cataphract/fix-{check}-{fp}-{jid[-4:]}",
            "use_llm": use_llm, "agents": {k: {"status": "pending"} for k in agents.SPECS}, "events": [],
            "policy": repo_policy.get(repo),
        }
        store.save_job(doc)
        if config.ROLE == "api":
            from .. import taskqueue
            taskqueue.enqueue("remediation", org_id, jid, {})
            return doc
        self.running[jid] = doc
        background.spawn(self._run(doc))
        return doc

    async def run_task(self, org_id: str, job_id: str):
        """Worker entry point for a queued remediation job."""
        doc = store.get_job(org_id, job_id)
        if doc:
            self.running[job_id] = doc
            await self._run(doc)

    async def _run(self, doc):
        async with self.sem:
            await asyncio.to_thread(self._pipeline, doc)
        self.running.pop(doc["id"], None)

    # ------------------------------------------------------------------ helpers
    def _save(self, doc):
        store.save_job(doc)

    def _log(self, doc, agent, msg, level="info"):
        doc["events"].append({"t": time.time(), "agent": agent, "msg": msg[:800], "level": level})
        doc["events"] = doc["events"][-500:]
        self._save(doc)

    def _phase(self, doc, phase, agent=None):
        doc["phase"] = doc["status"] = phase
        if agent:
            doc["agents"][agent] = {"status": "running", "started": time.time()}
        self._save(doc)

    def _done(self, doc, agent, summary, status="completed"):
        a = doc["agents"][agent]
        a.update(status=status, finished=time.time(), summary=summary)
        self._save(doc)

    @staticmethod
    def paths(doc):
        return config.REPO_DIR / doc["org_id"] / doc["repo_id"], config.WORK_DIR / doc["org_id"] / doc["id"]

    # ------------------------------------------------------------------ pipeline
    def _pipeline(self, doc):
        budget = llm.Budget(config.LLM_MAX_TOKENS_PER_JOB)
        clone, wt = self.paths(doc)
        try:
            repo = providers.load_repo(doc["org_id"], doc["repo_id"])
            if not repo:
                raise RuntimeError("Repository was disconnected")
            self._phase(doc, "preparing")
            if self._snapshot(doc):
                self._prepare_snapshot(doc, wt)
            else:
                self._log(doc, "orchestrator", f"Fetching {repo['full_name']} and creating isolated worktree on {doc['branch']} from {doc['base_branch']}.")
                auth = providers.git_auth(repo)
                gitops.ensure_clone(repo, auth)
                gitops.add_worktree(clone, wt, doc["branch"], doc["base_branch"])
                doc["base_commit"] = gitops.head_sha(wt)
            ctx = agents.Ctx(doc, wt, lambda a, m: self._log(doc, a, m), doc["use_llm"], budget)
            finding = doc["finding"]

            self._phase(doc, "exploring", "explorer")
            explore = agents.Explorer().run(ctx, finding)
            doc["exploration"] = {k: v for k, v in explore.items() if k != "pre_analysis"}
            self._done(doc, "explorer", f"{explore['summary']['file_count']} files, {len(explore['routes'])} routes, {len(explore['context'])} context snippets")

            self._phase(doc, "analyzing", "analyst")
            analysis = agents.Analyst().run(ctx, finding, explore)
            doc["analysis"] = analysis
            self._done(doc, "analyst", f"{analysis['classification']}: {analysis.get('explanation', '')[:200]}")
            pre = autonomy.pre_patch(finding, analysis, (doc.get("policy") or {}).get("protected_paths"))
            doc["tier"] = {**pre, "stage": "pre_patch"}
            self._log(doc, "orchestrator", f"Risk tier before patching: {pre['tier']} ({'; '.join(pre['reasons'])}).")

            if doc.get("mode") == "investigate" or pre["tier"] == "high":
                for a in ("engineer", "tests", "reviewer", "regression"):
                    doc["agents"][a] = {"status": "skipped", "summary": "Investigation only." if doc.get("mode") == "investigate"
                                        else "High-risk finding: investigation and recommendation only, no patch."}
                doc["status"] = doc["phase"] = "investigated" if doc.get("mode") == "investigate" else "recommendation_only"
                doc["recommendation"] = analysis.get("recommendation") or finding.get("remediation") or analysis.get("explanation")
                doc["outcome"] = analysis.get("explanation")
                self._cleanup(doc, keep_branch=False)
                return

            if analysis["classification"] not in ("confirmed_source", "static_potential", "dependency"):
                for a in ("engineer", "tests", "reviewer", "regression"):
                    doc["agents"][a] = {"status": "skipped", "summary": "No source-level root cause to fix."}
                doc["status"] = doc["phase"] = "no_fix"
                doc["outcome"] = analysis.get("explanation")
                self._cleanup(doc, keep_branch=False)
                return

            self._phase(doc, "testing", "tests")
            before_run = gitops.untracked(wt)
            base_tests = agents.TestEngineer().baseline(ctx, finding, analysis, explore)
            self._drop_test_output(doc, wt, before_run)

            self._phase(doc, "patching", "engineer")
            patch = agents.Engineer().run(ctx, finding, analysis)
            changed = gitops.changed_files(wt)
            if not changed:
                doc["patch"] = patch
                self._done(doc, "engineer", patch.get("notes", "No change produced"), "completed")
                for a in ("tests", "reviewer", "regression"):
                    doc["agents"][a] = {"status": "skipped", "summary": "No patch to test."}
                doc["status"] = doc["phase"] = "no_fix"
                doc["outcome"] = patch.get("notes")
                self._cleanup(doc, keep_branch=False)
                return
            blocked = repo_policy.protected_hits(doc.get("policy") or {}, changed)
            if blocked:
                doc["patch"] = {**patch, "files": changed}
                self._done(doc, "engineer", "Patch touched paths protected by the repository policy: " + ", ".join(blocked), "failed")
                for a in ("tests", "reviewer", "regression"):
                    doc["agents"][a] = {"status": "skipped", "summary": "Patch blocked by repository policy."}
                doc["status"] = doc["phase"] = "rejected"
                doc["outcome"] = "The patch modified protected paths (" + ", ".join(blocked) + ") and was discarded."
                self._cleanup(doc, keep_branch=False)
                return
            patch["files"] = changed
            doc["patch"] = patch
            self._done(doc, "engineer", f"{patch['strategy']}: changed {', '.join(changed)}")

            self._phase(doc, "testing")
            doc["agents"]["tests"]["status"] = "running"
            before_run = gitops.untracked(wt)
            after = agents.TestEngineer().after(ctx, base_tests, changed)
            gen = (base_tests.get("generated") or {}).get("path")
            self._drop_test_output(doc, wt, before_run, {gen} if gen else set())
            base_tests.pop("_gen_content", None)
            doc["tests"] = {**{k: v for k, v in base_tests.items()}, **after}
            doc["patch"]["diff"] = gitops.diff(wt)
            doc["patch"]["diffstat"] = gitops.diff_stat(wt)
            self._done(doc, "tests", self._test_summary(doc["tests"]))

            self._phase(doc, "reviewing", "reviewer")
            src_changed = [f for f in gitops.changed_files(wt)]
            review = agents.Reviewer().run(ctx, finding, analysis, patch, doc["patch"]["diff"], src_changed)
            post_intel = review.pop("post_intel")
            doc["review"] = review
            self._done(doc, "reviewer", f"{review['verdict']}")

            self._phase(doc, "regression", "regression")
            reg = agents.RegressionAnalyst().run(ctx, base_tests, after, explore["routes"], post_intel, doc["patch"]["diff"])
            doc["regression"] = reg
            self._done(doc, "regression", reg["verdict"])

            doc["llm_usage"] = budget.to_dict()
            if review["verdict"] != "approve":
                doc["status"] = doc["phase"] = "rejected"
                doc["outcome"] = "Security review rejected the patch; it was rolled back."
                self._cleanup(doc, keep_branch=False)
            elif reg["rollback_recommended"]:
                doc["status"] = doc["phase"] = "rolled_back"
                doc["outcome"] = "Regression analysis found problems; the patch was rolled back: " + "; ".join(reg["issues"])
                self._cleanup(doc, keep_branch=False)
            elif self._final_tier(doc, pre)["tier"] == "high":
                doc["status"] = doc["phase"] = "recommendation_only"
                doc["recommendation"] = analysis.get("recommendation") or finding.get("remediation") or analysis.get("explanation")
                doc["outcome"] = "The patch was discarded: " + "; ".join(doc["tier"]["reasons"])
                doc["patch"] = {"discarded": True, "files": (doc.get("patch") or {}).get("files"), "strategy": (doc.get("patch") or {}).get("strategy")}
                self._cleanup(doc, keep_branch=False)
            else:
                doc["status"] = doc["phase"] = "ready"
                doc["decision"] = autonomy.decide((doc.get("policy") or {}).get("mode", "assisted"), doc["tier"]["tier"])
                if self._snapshot(doc):
                    doc["outcome"] = ("Patch verified. " + ("Eligible for automatic application (low risk, autonomous policy)."
                                      if doc["decision"] == "auto" else "Awaiting approval before it can be applied."))
                    self._log(doc, "orchestrator", doc["outcome"])
                    self._cleanup(doc, keep_branch=False)  # the reviewed diff is kept on the job; the copy is not needed
                    return
                doc["outcome"] = "Patch verified. Awaiting human approval to " + {
                    "patch_only": "release the patch (repository policy: nothing is pushed).",
                    "branch_only": "push the fix branch (repository policy: no pull request).",
                }.get((doc.get("policy") or {}).get("delivery"), "open a pull request.")
                self._log(doc, "orchestrator", doc["outcome"])
                self._maybe_autopublish(doc)
        except Exception as e:
            doc["status"] = doc["phase"] = "failed"
            doc["error"] = f"{type(e).__name__}: {e}"
            for a in doc["agents"].values():
                if a.get("status") == "running":
                    a["status"] = "failed"
            self._log(doc, "orchestrator", "Job failed: " + traceback.format_exc()[-1200:], "error")
            self._cleanup(doc, keep_branch=False)
        finally:
            doc["llm_usage"] = budget.to_dict()
            doc["finished"] = time.time()
            self._save(doc)
            self._after(doc)

    def _test_summary(self, t):
        parts = []
        if t.get("generated"):
            parts.append(f"generated {t['generated']['path']}")
        if "fix_verified" in t:
            parts.append("fix verified by regression test" if t["fix_verified"] else "regression test did NOT verify the fix")
        post = t.get("post") or {}
        parts.append(post.get("summary") or post.get("reason") or "")
        return "; ".join(p for p in parts if p)

    def _drop_test_output(self, doc, wt, before: set, keep: Optional[set] = None):
        """Running a project's tests creates files (SQLite databases, reports, caches). They are not part of the fix and
        must never reach the patch, the review or the commit."""
        gone = gitops.remove_new_files(wt, before, keep)
        if gone:
            self._log(doc, "tests", f"Removed {len(gone)} file(s) the test run created: {', '.join(gone[:5])}"
                                    + (" ..." if len(gone) > 5 else ""))

    @staticmethod
    def _snapshot(doc) -> bool:
        return (doc.get("source") or {}).get("kind") == "snapshot"

    def _prepare_snapshot(self, doc, wt):
        from .. import snapshots
        snap = snapshots.load(doc["org_id"], doc["source"]["snapshot_id"])
        if not snap or snap["deleted"]:
            raise RuntimeError("The uploaded code is no longer available (snapshots are kept for 7 days); run the fix again")
        shutil.rmtree(wt, ignore_errors=True)
        snapshots.extract(snap, wt)
        gitops.init_snapshot_repo(wt, doc["branch"])
        doc["base_commit"] = snap["head_commit"]  # the developer's commit; the CLI applies only on top of it
        doc["base_branch"] = snap["branch"] or doc["base_branch"]
        self._log(doc, "orchestrator", f"Prepared an isolated copy of the uploaded code ({snap['files']} files at "
                                       f"{(snap['head_commit'] or 'unknown commit')[:10]}).")

    def _final_tier(self, doc, pre) -> Dict:
        post = autonomy.post_patch(pre, doc)
        final = autonomy.higher(pre["tier"], post["tier"])
        doc["tier"] = {"tier": final, "reasons": post["reasons"] if post["tier"] == final else pre["reasons"],
                       "pre_patch": pre, "post_patch": post, "stage": "post_patch"}
        self._log(doc, "orchestrator", f"Risk tier after patching: {final} ({'; '.join(doc['tier']['reasons'])}).")
        return doc["tier"]

    def _after(self, doc):
        """Snapshot jobs delete their upload once the pipeline ends; the finding index records the tier."""
        if self._snapshot(doc):
            from .. import snapshots
            snap = snapshots.load(doc["org_id"], doc["source"].get("snapshot_id"))
            if snap and not snap["deleted"]:
                snapshots.delete(snap, "remediation job finished")
        idx = (doc.get("finding") or {}).get("index_id")
        if idx and doc.get("tier"):
            import json as _json
            store.x("UPDATE findings SET tier=?, tier_reasons=? WHERE id=? AND org_id=?",
                    (doc["tier"]["tier"], _json.dumps(doc["tier"]["reasons"]), idx, doc["org_id"]))

    def _cleanup(self, doc, keep_branch: bool):
        clone, wt = self.paths(doc)
        if self._snapshot(doc):  # a standalone repository, not a worktree of a clone
            shutil.rmtree(wt, ignore_errors=True)
            return
        try:
            gitops.remove_worktree(clone, wt, None if keep_branch else doc["branch"])
        except Exception:
            shutil.rmtree(wt, ignore_errors=True)

    # ------------------------------------------------------------------ approval
    def _maybe_autopublish(self, doc: Dict):
        """Autonomous mode: open a DRAFT pull request only when the fix is proven (regression test fails before and passes
        after) and the security review approved, the policy is still autonomous and the plan still includes it."""
        from .. import entitlements
        repo = providers.load_repo(doc["org_id"], doc["repo_id"])
        pol = repo_policy.get(repo) if repo else {}
        if pol.get("mode") != "autonomous" or pol.get("delivery") != "pull_request":
            return
        if doc.get("decision") != "auto":  # only low-tier fixes publish themselves (fixes P6: tiers, not just fix_verified)
            self._log(doc, "orchestrator", f"Autonomous mode: this fix is {(doc.get('tier') or {}).get('tier')} risk, so a human must approve.")
            return
        if not entitlements.has(doc["org_id"], "web.remediation_autonomous"):
            self._log(doc, "orchestrator", "Autonomous mode is no longer in the plan; waiting for human approval.")
            return
        try:
            self.publish(doc, draft=True)
            doc["outcome"] = "Fix proven by its regression test and approved by the security review: draft pull request opened " \
                             "automatically (repository policy: autonomous). It will not be merged by Cataphract."
            store.audit(doc["org_id"], None, "remediation.auto_published", doc.get("pr_url") or "", {"job": doc["id"]})
        except Exception as e:  # stays "ready" for a human
            self._log(doc, "orchestrator", f"Automatic pull request failed ({type(e).__name__}); waiting for human approval.", "warn")

    def publish(self, doc: Dict, draft: bool = True) -> Dict:
        if self._snapshot(doc):
            raise RuntimeError("Fixes for uploaded code are applied by the CLI after approval; there is no branch to publish")
        repo = providers.load_repo(doc["org_id"], doc["repo_id"])
        if not repo:
            raise RuntimeError("Repository was disconnected")
        clone, wt = self.paths(doc)
        if not wt.exists():
            raise RuntimeError("Worktree no longer exists; re-run the remediation")
        f = doc["finding"]
        an = doc.get("analysis", {})
        gitops.commit(wt, f"fix(security): {an.get('vclass_label', 'vulnerability')} in {(an.get('primary') or {}).get('file', 'application')}\n\n"
                          f"Remediates Cataphract finding {f.get('check_id')} ({f.get('title')}).\nCataphract job: {doc['id']}")
        delivery = repo_policy.get(repo)["delivery"]
        if delivery == "patch_only":
            doc["pr"] = {"kind": "patch", "url": None}
            doc["status"] = doc["phase"] = "published"
            self._log(doc, "orchestrator", "Approved. Repository policy is patch-only: nothing was pushed; download the patch from the job.")
            self._cleanup(doc, keep_branch=False)
            return doc
        auth = providers.git_auth(repo, write=True)
        gitops.push(wt, doc["branch"], auth, allow_file=repo["provider"] == "local")
        if delivery == "branch_only":
            doc["pr"] = {"kind": "branch", "url": None, "branch": doc["branch"]}
            doc["status"] = doc["phase"] = "published"
            self._log(doc, "orchestrator", f"Pushed branch {doc['branch']} (repository policy: branch only, no pull request).")
            self._cleanup(doc, keep_branch=True)
            return doc
        pr = providers.open_change_request(repo, doc["branch"], doc["base_branch"], f"[Cataphract] Fix {an.get('vclass_label', 'vulnerability')}: {f.get('title')}",
                                           pr_body(doc), draft=draft)
        doc["pr"] = pr
        doc["pr_url"] = pr["url"]
        doc["status"] = doc["phase"] = "published"
        self._log(doc, "orchestrator", f"Published {pr['kind'].replace('_', ' ')}: {pr['url']}")
        self._cleanup(doc, keep_branch=True)
        return doc

    def discard(self, doc: Dict):
        self._cleanup(doc, keep_branch=False)
        doc["status"] = doc["phase"] = "discarded"
        self._log(doc, "orchestrator", "Patch discarded by user; worktree and branch removed.")


def pr_body(doc: Dict) -> str:
    f, an, t, rv, rg = doc["finding"], doc.get("analysis", {}), doc.get("tests", {}), doc.get("review", {}), doc.get("regression", {})
    prim = an.get("primary") or {}
    lines = [f"## Cataphract security remediation", "",
             f"**Finding:** {f.get('title')} (`{f.get('check_id')}`, {f.get('severity')}, CVSS {f.get('cvss_score')})",
             f"**Endpoint:** `{f.get('url')}` parameter `{f.get('parameter') or '-'}`",
             f"**Classification:** `{an.get('classification')}`", "", "### Root cause", an.get("explanation", ""), ""]
    if prim.get("steps"):
        lines += ["### Data flow", *[f"{i + 1}. `{s['file']}:{s['line']}` — {s['note']}" for i, s in enumerate(prim["steps"])], ""]
    lines += ["### Fix", doc.get("patch", {}).get("notes", ""), f"Strategy: `{doc.get('patch', {}).get('strategy')}`", "", "### Verification"]
    if t.get("generated"):
        lines.append(f"- Regression test `{t['generated']['path']}`: " + ("fails before, passes after ✅" if t.get("fix_verified") else "see job report"))
    for s in t.get("static", []):
        lines.append(f"- {s['check']}: {'✅' if s['ok'] else '❌'}")
    if (t.get("post") or {}).get("ran"):
        lines.append(f"- Test suite: {t['post'].get('summary')}")
    for ch in (rv.get("deterministic") or {}).get("checks", []):
        lines.append(f"- Review — {ch['check']}: {'✅' if ch['ok'] else '❌'} {ch.get('detail', '')}")
    if rv.get("llm"):
        lines.append(f"- Independent LLM review: {rv['llm'].get('verdict')}")
    lines.append(f"- Regression analysis: {rg.get('verdict')}")
    if an.get("related"):
        lines += ["", f"### Same weakness elsewhere ({len(an['related'])}, not changed in this PR)",
                  *[f"- `{r['file']}:{r['line']}` {r.get('sink', '')} — {r.get('reason', '')}" for r in an["related"][:15]]]
    lines += ["", "_Generated by Cataphract. Review carefully before merging._"]
    return "\n".join(lines)


_jobs: Optional[JobManager] = None


def get_jobs() -> JobManager:
    global _jobs
    if _jobs is None:
        _jobs = JobManager()
    return _jobs
