# Bootstraps the dfir agent environment on Windows: venv, pip install, then doctor --fix.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

if (-not (Get-Command py -ErrorAction SilentlyContinue) -or -not (py -3.12 --version 2>$null)) {
    winget install --id Python.Python.3.12 -e --accept-source-agreements --accept-package-agreements
}

if (-not (Test-Path .venv)) { py -3.12 -m venv .venv }
$py = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
& $py -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw 'pip upgrade failed' }
& $py -m pip install -e '.[dev]'
if ($LASTEXITCODE -ne 0) { throw 'pip install failed' }
& $py -m pip freeze --exclude-editable | Out-File -Encoding ascii requirements.lock
if ($LASTEXITCODE -ne 0) { throw 'pip freeze failed' }

# Tool downloads (Hayabusa + rules) and any other missing dependency are handled by the doctor.
& $py -m dfir.doctor --fix
exit $LASTEXITCODE
