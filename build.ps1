# Builds HolySys.exe and holy.exe into the folder dist.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (-not (Test-Path venv)) { python -m venv venv }
venv\Scripts\python -m pip install -q -r requirements.txt
foreach ($part in 'gui', 'cli') {
    $env:TEIL = $part
    venv\Scripts\python -m PyInstaller --noconfirm --distpath dist --workpath "build\$part" holysys.spec
    if ($LASTEXITCODE) { throw "PyInstaller: $part" }
}
