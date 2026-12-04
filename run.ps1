# Starts Cataphract on http://127.0.0.1:8000
# Usage:
#   .\run.ps1                      production-like defaults (public targets only, no local repos)
#   .\run.ps1 -Dev                 local lab mode: private targets, local git repos under .\testrepos,
#                                  and repository tests executed on the host (unsandboxed, opt-in)
#   .\run.ps1 -DataDir .\data-local  keep this instance's database and keys in another folder (a fresh folder
#                                  starts empty, so the first account you create becomes the owner)
param([switch]$Dev, [int]$Port = 8000, [string]$DataDir = "")
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
if ($DataDir) { $env:CATAPHRACT_DATA_DIR = (New-Item -ItemType Directory -Force $DataDir).FullName }
if (-not (Test-Path "$root\.venv")) {
    python -m venv "$root\.venv"
    & "$root\.venv\Scripts\python.exe" -m pip install -r "$root\requirements-dev.txt"
}
if (-not (Test-Path "$root\.venv-tools")) {
    python -m venv "$root\.venv-tools"
    & "$root\.venv-tools\Scripts\python.exe" -m pip install semgrep ruff
}
if ($Dev) {
    $env:CATAPHRACT_ALLOW_PRIVATE = "1"
    $env:CATAPHRACT_ALLOW_LOCAL_REPOS = "1"
    $env:CATAPHRACT_LOCAL_REPO_ROOT = "$root\testrepos"
    $env:CATAPHRACT_TEST_SANDBOX = "none"
    $env:CATAPHRACT_ALLOW_UNSANDBOXED_TESTS = "1"
}
Set-Location "$root\backend"
& "$root\.venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port $Port
