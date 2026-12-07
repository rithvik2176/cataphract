"""Cataphract backend.

The static-analysis engine (rule SAST, secrets, IaC, merge and fingerprints, secret signatures) lives in
packages/engine as `cataphract_engine`, shared with the CLI's local mode. The server always uses the copy in this
repository, so server and repository never disagree: it is put first on sys.path here, before anything imports it.
The Docker image copies packages/engine/src to the same relative place.
"""
import sys as _sys
from pathlib import Path as _Path

_ENGINE_SRC = _Path(__file__).resolve().parents[2] / "packages" / "engine" / "src"
if _ENGINE_SRC.is_dir() and str(_ENGINE_SRC) not in _sys.path:
    _sys.path.insert(0, str(_ENGINE_SRC))
