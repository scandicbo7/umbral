# build-loader.ps1 - builds loader\bin\UmbralLoader.exe
#
# Requires: Visual Studio 18 (MSVC 14.51) + Windows Kits 10.0.26100.0
# Nothing outside loader\bin and loader\obj is written.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\build-loader.ps1

[CmdletBinding()]
param([switch]$Clean, [switch]$Run)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

$msvcRoots = @(
    'C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC',
    'C:\Program Files\Microsoft Visual Studio\18\BuildTools\VC\Tools\MSVC'
)

$msvc = $null
foreach ($candidate in $msvcRoots) {
    if (Test-Path $candidate) {
        $msvc = Get-ChildItem $candidate -Directory |
                Sort-Object { [version]$_.Name } -Descending |
                Select-Object -First 1
        if ($msvc) { break }
    }
}
if (-not $msvc) { throw 'MSVC toolset not found under Visual Studio 18.' }

$kits = 'C:\Program Files (x86)\Windows Kits\10'
$inc  = Join-Path $kits 'Include\10.0.26100.0'
$lib  = Join-Path $kits 'Lib\10.0.26100.0'

foreach ($p in @((Join-Path $inc 'um\windows.h'), (Join-Path $lib 'um\x64\kernel32.lib'))) {
    if (-not (Test-Path $p)) { throw "WDK path not found: $p" }
}

$binDir = Join-Path $root 'bin'
$objDir = Join-Path $root 'obj'
$exe    = Join-Path $binDir 'Umbral.exe'
$obj    = Join-Path $objDir 'Umbral.obj'
$exe2   = Join-Path $binDir 'UmbralHost.exe'
$obj2   = Join-Path $objDir 'UmbralHost.obj'

if ($Clean) {
    Remove-Item $objDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $exe -Force -ErrorAction SilentlyContinue
    Remove-Item $exe2 -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force -Path $binDir, $objDir | Out-Null

$env:LIB = @(
    (Join-Path $msvc.FullName 'lib\x64'),
    (Join-Path $lib 'ucrt\x64'),
    (Join-Path $lib 'um\x64')
) -join ';'

$cl = Join-Path $msvc.FullName 'bin\Hostx64\x64\cl.exe'

$flags = @(
    '/nologo', '/O2', '/W3', '/GS-', '/utf-8',
    "/I$(Join-Path $msvc.FullName 'include')",
    "/I$(Join-Path $inc 'ucrt')",
    "/I$(Join-Path $inc 'shared')",
    "/I$(Join-Path $inc 'um')",
    (Join-Path $root 'src\Umbral.c'),
    "/Fe:$exe",
    "/Fo:$obj",
    '/link', '/SUBSYSTEM:CONSOLE', 'advapi32.lib', 'shell32.lib'
)

& $cl @flags
if ($LASTEXITCODE -ne 0) { throw "compile/link failed (cl exit $LASTEXITCODE)" }

$flags2 = @(
    '/nologo', '/O2', '/W3', '/GS-', '/utf-8',
    "/I$(Join-Path $msvc.FullName 'include')",
    "/I$(Join-Path $inc 'ucrt')",
    "/I$(Join-Path $inc 'shared')",
    "/I$(Join-Path $inc 'um')",
    (Join-Path $root 'src\UmbralHost.c'),
    "/Fe:$exe2",
    "/Fo:$obj2",
    '/link', '/SUBSYSTEM:CONSOLE'
)

& $cl @flags2
if ($LASTEXITCODE -ne 0) { throw "host build failed (cl exit $LASTEXITCODE)" }

foreach ($built in @($exe, $exe2)) {
    $item = Get-Item $built
    $hash = (Get-FileHash $built -Algorithm SHA256).Hash

    Write-Host ''
    Write-Host ('[+] built: {0}' -f $item.FullName) -ForegroundColor Green
    Write-Host ('    size : {0} bytes (0x{0:X})' -f $item.Length)
    Write-Host ('    sha256: {0}' -f $hash)
}

if ($Run) {
    Write-Host ''
    & $exe --probe
    if ($LASTEXITCODE -ne 0) { throw "probe failed (exit $LASTEXITCODE)" }
}

# --- additional tools -------------------------------------------------------
$extra = @(
      @{ src = 'UmbralMap.c';   exe = 'UmbralMap.exe' },
      @{ src = 'UmbralMap.c';   exe = 'UmbralProbeMap.exe'; def = '/DUMBRAL_PROBE' }
)

foreach ($tool in $extra) {
    $srcPath = Join-Path $root ('src\' + $tool.src)
    $exePath = Join-Path $binDir $tool.exe
    $objPath = Join-Path $objDir ($tool.exe -replace '\.exe$', '.obj')

    $toolFlags = @(
        '/nologo', '/O2', '/W3', '/GS-', '/utf-8',
        "/I$(Join-Path $msvc.FullName 'include')",
        "/I$(Join-Path $inc 'ucrt')",
        "/I$(Join-Path $inc 'shared')",
        "/I$(Join-Path $inc 'um')"
    )
    # a per-target define, so one source can produce two differently embedded
    # loaders instead of two files that drift apart
    if ($tool.def) { $toolFlags += $tool.def }
    $toolFlags += @(
        $srcPath,
        "/Fe:$exePath",
        "/Fo:$objPath",
        '/link', '/SUBSYSTEM:CONSOLE', 'advapi32.lib', 'shell32.lib'
    )

    & $cl @toolFlags
    if ($LASTEXITCODE -ne 0) { throw ("build failed: " + $tool.src) }

    $item = Get-Item $exePath
    $hash = (Get-FileHash $exePath -Algorithm SHA256).Hash
    Write-Host ('[+] built: {0}  ({1} bytes)  sha256 {2}' -f $item.Name, $item.Length, $hash.Substring(0,16)) -ForegroundColor Green
}