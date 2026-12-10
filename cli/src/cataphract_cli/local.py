"""`scan --local`: the shared engine on this machine. No server, no sign-in, no network; nothing leaves the machine.

The selected files (the same selection and filters as an upload) are written to a private temporary directory and
scanned there by cataphract_engine.local, so staged scans see exactly what `git commit` would record. The engine is the
optional `local` extra: `pipx install 'cataphract[local]'` (from a checkout: `pip install ./packages/engine ./cli`).
"""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

from .exitcodes import USAGE, CliError
from .git import scope as git_scope
from .git import snapshot as git_snapshot

INSTALL_HINT = ("The local engine is not installed. Install it with `pipx install 'cataphract[local]'` "
                "(from a source checkout: `pip install ./packages/engine ./cli`).")


def engine():
    try:
        import cataphract_engine
        from cataphract_engine import local
    except ImportError:
        raise CliError(INSTALL_HINT, USAGE)
    return cataphract_engine, local


def run(root: Path, mode: str, base: Optional[str], exclude: Optional[List[str]], extensions: Optional[Dict] = None) -> Dict:
    """extensions: the organization's accepted sanitizers ({language: {class: [function]}}), applied like the server's."""
    eng, local = engine()
    if extensions:
        try:
            from cataphract_engine import model_ext
        except ImportError:
            raise CliError("This engine is too old to apply accepted sanitizers; upgrade 'cataphract[local]'.", USAGE)
    else:
        model_ext = None
    # Local scans read only the files in scope: nothing is uploaded, so consent does not apply.
    sel = git_scope.select(root, mode, "changed" if mode != "full" else "full", base, exclude)
    tmp = Path(tempfile.mkdtemp(prefix="cataphract-local-"))
    try:
        written = []
        for path, data in git_snapshot.contents(sel):
            dest = tmp.joinpath(*path.split("/"))
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            written.append(path)
        if model_ext:
            with model_ext.use(extensions):
                result = local.scan(tmp, only=sel.report if sel.report is not None else None, complete=mode == "full")
                result["model_extensions"] = model_ext.active()
        else:
            result = local.scan(tmp, only=sel.report if sel.report is not None else None, complete=mode == "full")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    result.update({"scope": mode, "files_scanned": len(written), "engine_version": eng.ENGINE_VERSION, "local": True,
                   "skipped": {k: len(v) for k, v in sel.skipped.items()}, "untracked": sel.untracked})
    result["_selection"] = sel
    return result
