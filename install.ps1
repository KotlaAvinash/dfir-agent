# Bootstraps the dfir agent environment on Windows: venv, pinned pip install, then doctor --fix
# (pinned Hayabusa + rules, every analysis tool of the tool registry, recorded in tools/tools-lock.json).
#
#   .\install.ps1                               online install
#   .\install.ps1 -Offline 'F:\dfir agent\tools'  tool archives (PECmd.zip, ...) from that folder
#   .\install.ps1 -Offline D:\dfir-bundle.zip     a bundle from `dfir tools bundle` (archives + wheels)
#
# -EzToolsZipDir is an older name for -Offline.
param([string]$Offline = '', [string]$EzToolsZipDir = '')
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

if (-not $Offline -and $EzToolsZipDir) { $Offline = $EzToolsZipDir }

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

function Get-DotnetRuntimes {
    # Read-only: lists the installed shared .NET runtimes; never installs one.
    if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { return @() }
    $ErrorActionPreference = 'Continue'
    try {
        return @(& dotnet --list-runtimes 2> $null)
    } catch {
        return @()
    }
}

if ($Offline) {
    if (-not (Test-Path -LiteralPath $Offline)) { throw "offline folder or bundle not found: $Offline" }
    $Offline = (Resolve-Path -LiteralPath $Offline).Path
    if ((Test-Path -LiteralPath $Offline -PathType Leaf) -and ([IO.Path]::GetExtension($Offline) -ieq '.zip')) {
        # a bundle zip: expand it under tools\ (not tracked by git) and use the folder
        $stamp = Get-Date -Format 'yyyyMMddTHHmmss'
        $dest = Join-Path $PSScriptRoot "tools\.bundle-$stamp"
        New-Item -ItemType Directory -Force -Path $dest | Out-Null
        Expand-Archive -LiteralPath $Offline -DestinationPath $dest
        $Offline = $dest
    }
    if (-not (Test-Path -LiteralPath $Offline -PathType Container)) { throw "-Offline must be a folder or a .zip bundle: $Offline" }
    Write-Host "Offline install from $Offline"
}
$wheels = ''
if ($Offline -and (Test-Path -LiteralPath (Join-Path $Offline 'wheels') -PathType Container)) {
    $wheels = Join-Path $Offline 'wheels'
}

if (-not (Test-Python312)) {
    if ($wheels) { throw 'Python 3.12 is required for an offline install: install it first (py -3.12 must work)' }
    winget install --id Python.Python.3.12 -e --accept-source-agreements --accept-package-agreements
    if (-not (Test-Python312)) { throw 'Python 3.12 not available after winget install (open a new shell and re-run)' }
}

if (-not (Test-Path .venv)) {
    py -3.12 -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw 'venv creation failed' }
}
$py = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'

if ($wheels) {
    # Offline: exact versions from the lock, only from the bundle's wheels (no index, no network).
    & $py -m pip install --no-index --find-links $wheels -r requirements.lock
    if ($LASTEXITCODE -ne 0) { throw 'pip install --no-index -r requirements.lock failed' }
    & $py -m pip install --no-index --find-links $wheels -e . --no-deps
    if ($LASTEXITCODE -ne 0) { throw 'pip install -e . failed' }
} else {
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
}

# .NET: some Eric Zimmerman tools are framework-dependent builds. Never installed from here.
$runtimes = Get-DotnetRuntimes
if ($runtimes.Count -gt 0) {
    Write-Host 'Installed .NET runtimes:'
    $runtimes | ForEach-Object { Write-Host "  $_" }
} else {
    Write-Host '.NET (dotnet) was not found.'
}
Write-Host 'Some Eric Zimmerman tools need a shared .NET runtime (AmcacheParser, SQLECmd and WxTCmd need .NET 10).'
Write-Host 'dfir does not install it: the doctor below names each missing runtime. To add .NET 10, run:'
Write-Host '  winget install Microsoft.DotNet.Runtime.10'

# Tool downloads (pinned Hayabusa release + rules, every registry tool) and any other missing
# dependency are handled by the doctor; with -Offline the tool archives come from that folder.
$doctorArgs = @('-m', 'dfir.doctor', '--fix')
if ($Offline) { $doctorArgs += @('--offline', $Offline) }
& $py @doctorArgs
exit $LASTEXITCODE
