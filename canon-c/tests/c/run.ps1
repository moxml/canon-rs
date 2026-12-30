# Build libcanon (vendored engines), compile the C smoke test against
# include\canon.h with MSVC, link canon.dll.lib, and run it.
# Run from a Visual Studio developer command prompt (or after
# ilammy/msvc-dev-cmd): pwsh canon-c\tests\c\run.ps1
$ErrorActionPreference = "Stop"

$crateDir = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $crateDir

cargo build --release --features vendored
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$libDir = Join-Path $crateDir "target\release"
$outDir = Join-Path $crateDir "target\c-smoke"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
Copy-Item (Join-Path $libDir "canon.dll") $outDir -Force

Push-Location $outDir
try {
  cl /nologo /std:c11 /W4 /WX `
    /I (Join-Path $crateDir "include") `
    (Join-Path $crateDir "tests\c\smoke.c") `
    (Join-Path $libDir "canon.dll.lib") `
    /Fe:smoke.exe
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
  Pop-Location
}

& (Join-Path $outDir "smoke.exe")
exit $LASTEXITCODE
