# Bootstraps the dfir agent environment on Windows: venv, pinned pip install, then doctor --fix.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Test-Python312 {
    # Native-command stderr must not become a terminating error under 'Stop'
    # (Windows PowerShell 5.1 does that for `2>$null` redirects), so relax it locally.
    if (-not (Get-Command py -ErrorAction SilentlyContinue)) { return $false }
    $ErrorActionPreference = 'Continue'
    try {
        & py -3.12 --version *> $null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

if (-not (Test-Python312)) {
    winget install --id Python.Python.3.12 -e --accept-source-agreements --accept-package-agreements
    if (-not (Test-Python312)) { throw 'Python 3.12 not available after winget install (open a new shell and re-run)' }
}

if (-not (Test-Path .venv)) {
    py -3.12 -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw 'venv creation failed' }
}
$py = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
& $py -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw 'pip upgrade failed' }

if (Test-Path requirements.lock) {
    # Reproducible install: exact versions from the lock, then the package itself without resolving.
    & $py -m pip install -r requirements.lock
    if ($LASTEXITCODE -ne 0) { throw 'pip install -r requirements.lock failed' }
    & $py -m pip install -e . --no-deps
    if ($LASTEXITCODE -ne 0) { throw 'pip install -e . failed' }
} else {
    # First install only: resolve within the pyproject bounds, then record the lock.
    & $py -m pip install -e '.[dev]'
    if ($LASTEXITCODE -ne 0) { throw 'pip install failed' }
    & $py -m pip freeze --exclude-editable | Out-File -Encoding ascii requirements.lock
    if ($LASTEXITCODE -ne 0) { throw 'pip freeze failed' }
}

# Tool downloads (pinned Hayabusa release + rules) and any other missing dependency are handled by the doctor.
& $py -m dfir.doctor --fix
exit $LASTEXITCODE
