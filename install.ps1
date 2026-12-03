# Installs the dfir agent environment on Windows: venv, deps, Hayabusa, doctor.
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

$hayDir = Join-Path $PSScriptRoot 'tools\hayabusa'
$hayExe = Join-Path $hayDir 'hayabusa.exe'
if (-not (Test-Path $hayExe)) {
    New-Item -ItemType Directory -Force $hayDir | Out-Null
    $rel = Invoke-RestMethod 'https://api.github.com/repos/Yamato-Security/hayabusa/releases/latest' -Headers @{ 'User-Agent' = 'dfir-install' }
    $asset = $rel.assets | Where-Object { $_.name -match 'win-x64\.zip$' } | Select-Object -First 1
    if (-not $asset) { throw 'No Hayabusa win-x64 zip asset found in latest release' }
    $zip = Join-Path $env:TEMP $asset.name
    Invoke-WebRequest $asset.browser_download_url -OutFile $zip
    Expand-Archive $zip -DestinationPath $hayDir -Force
    Remove-Item $zip
    # Normalise the versioned exe name (hayabusa-x.y.z-win-x64.exe) to hayabusa.exe
    $found = Get-ChildItem $hayDir -Filter 'hayabusa-*-win-x64.exe' | Select-Object -First 1
    if (-not $found) { throw 'Hayabusa exe not found after extraction' }
    Move-Item $found.FullName $hayExe -Force
}

Push-Location $hayDir
& $hayExe update-rules
$rc = $LASTEXITCODE
Pop-Location
if ($rc -ne 0) { throw "hayabusa update-rules failed (exit $rc)" }

& $py -m dfir.doctor
exit $LASTEXITCODE
