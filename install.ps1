# Bootstraps the dfir agent environment on Windows: venv, pinned pip install (recorded in the tools
# lockfile), then doctor --fix (pinned Hayabusa + rules, every analysis tool of the tool registry,
# recorded in tools/tools-lock.json).
#
#   .\install.ps1                               online install
#   .\install.ps1 -Offline 'F:\dfir agent\tools'  tool archives (PECmd.zip, ...) from that folder
#   .\install.ps1 -Offline D:\dfir-bundle.zip     a bundle from `dfir tools bundle` (archives,
#                                               Hayabusa + rules, wheels): no network at all
#
# -EzToolsZipDir is an older name for -Offline. A relative -Offline is taken from the current folder.
param([string]$Offline = '', [string]$EzToolsZipDir = '')
$ErrorActionPreference = 'Stop'
$CallerDir = $PWD.ProviderPath
Set-Location $PSScriptRoot

if (-not $Offline -and $EzToolsZipDir) { $Offline = $EzToolsZipDir }

function Get-TrimmedPath([string]$Path) {
    # Drop trailing \ or / (Windows PowerShell 5.1 would pass "C:\a b\" to a program as
    # C:\a b" - the backslash escapes the closing quote), but keep a drive root such as C:\.
    $t = $Path.TrimEnd('\', '/')
    if ($t -match '^[A-Za-z]:$') { return "$t\" }
    if (-not $t) { return $Path }
    return $t
}

function Resolve-OfflinePath([string]$Path, [string]$BaseDir) {
    if (-not [IO.Path]::IsPathRooted($Path)) { $Path = Join-Path $BaseDir $Path }
    if (-not (Test-Path -LiteralPath $Path)) { throw "offline folder or bundle not found: $Path" }
    return Get-TrimmedPath (Resolve-Path -LiteralPath $Path).ProviderPath
}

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

function Invoke-DfirModule([string[]]$ModuleArgs) {
    # Run a dfir module from src\ before (or regardless of) the editable install.
    $old = $env:PYTHONPATH
    $env:PYTHONPATH = Join-Path $PSScriptRoot 'src'
    try {
        & $py @ModuleArgs | Out-Host   # keep its output off this function's return value
        return $LASTEXITCODE
    } finally {
        $env:PYTHONPATH = $old
    }
}

if ($Offline) {
    $Offline = Resolve-OfflinePath $Offline $CallerDir
    if ((Test-Path -LiteralPath $Offline -PathType Leaf) -and ([IO.Path]::GetExtension($Offline) -ieq '.zip')) {
        # a bundle zip: expand it under tools\ (not tracked by git) and use the folder
        $stamp = Get-Date -Format 'yyyyMMddTHHmmss'
        $dest = Join-Path $PSScriptRoot "tools\.bundle-$stamp"
        New-Item -ItemType Directory -Force -Path $dest | Out-Null
        Expand-Archive -LiteralPath $Offline -DestinationPath $dest
        $Offline = Get-TrimmedPath $dest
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

$pipFolder = ''
if ($wheels) {
    # Offline: every wheel must match the bundle manifest (sha256; unlisted files refused) before
    # pip sees it, then exact versions from the lock, only from that folder (no index, no network).
    $rc = Invoke-DfirModule @('-m', 'dfir.toolreg.bundle', 'verify', $Offline)
    if ($rc -ne 0) { throw "bundle verification failed for $Offline (see above): nothing was installed" }
    $pipFolder = $wheels
} elseif (Test-Path requirements.lock) {
    # Online: download the exact versions into the tools cache first (kept, so they are recorded in
    # the tools lockfile and reused by `dfir tools bundle`), then install only from there.
    & $py -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw 'pip upgrade failed' }
    $pipFolder = Join-Path $PSScriptRoot 'tools\.cache\pip'
    New-Item -ItemType Directory -Force -Path $pipFolder | Out-Null
    & $py -m pip download -r requirements.lock 'setuptools>=68' --only-binary ':all:' -d $pipFolder
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'Some locked packages have no wheel: downloading their source archives instead.'
        & $py -m pip download -r requirements.lock 'setuptools>=68' --prefer-binary -d $pipFolder
        if ($LASTEXITCODE -ne 0) { throw 'pip download -r requirements.lock failed' }
    }
}

if ($pipFolder) {
    & $py -m pip install --no-index --find-links $pipFolder -r requirements.lock
    if ($LASTEXITCODE -ne 0) { throw 'pip install --no-index -r requirements.lock failed' }
    & $py -m pip install --no-index --find-links $pipFolder -e . --no-deps
    if ($LASTEXITCODE -ne 0) { throw 'pip install -e . failed' }
    # version, file, sha256 and md5 of every installed package -> tools-lock.json (pip section)
    & $py -m dfir.toolreg.install --record-pip $pipFolder
    if ($LASTEXITCODE -ne 0) { Write-Warning 'could not record every Python package in tools-lock.json (see above)' }
} else {
    # First install only (no requirements.lock): resolve within the pyproject bounds, then record the lock.
    & $py -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw 'pip upgrade failed' }
    & $py -m pip install -e '.[dev]'
    if ($LASTEXITCODE -ne 0) { throw 'pip install failed' }
    & $py -m pip freeze --exclude-editable | Out-File -Encoding ascii requirements.lock
    if ($LASTEXITCODE -ne 0) { throw 'pip freeze failed' }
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

# Tool installs (pinned Hayabusa release + rules, every registry tool) and any other missing
# dependency are handled by the doctor; with -Offline everything comes from that folder.
$doctorArgs = @('-m', 'dfir.doctor', '--fix')
if ($Offline) { $doctorArgs += @('--offline', $Offline) }
& $py @doctorArgs
exit $LASTEXITCODE
