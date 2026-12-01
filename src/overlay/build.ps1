# build.ps1 - build overlay\bin\Overlay.exe
#
# One file, no dependencies beyond the Windows SDK: user32 for the window and the
# layered present, gdi32 for the DIB, dwmapi for the composition timing. Same
# compiler and switch style as the driver, so the whole project builds the same way.

$ErrorActionPreference = 'Stop'

$root   = Split-Path -Parent $PSScriptRoot
$src    = Join-Path $PSScriptRoot 'Overlay.c'
$binDir = Join-Path $PSScriptRoot 'bin'
$objDir = Join-Path $PSScriptRoot 'obj'
$exe    = Join-Path $binDir 'Overlay.exe'
$obj    = Join-Path $objDir 'Overlay.obj'

New-Item -ItemType Directory -Force -Path $binDir, $objDir | Out-Null

# MSVC 14.51 (VS 2026) and the Windows 11 26H1 SDK, same as the driver build.
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$msvcRoot = 'C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.51.36231'
if (-not (Test-Path $msvcRoot)) {
    $msvcRoot = (Get-ChildItem 'C:\Program Files\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*' -Directory |
                 Sort-Object Name -Descending | Select-Object -First 1).FullName
}
$sdkInc = 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0'
$sdkLib = 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0'

$cl = Join-Path $msvcRoot 'bin\Hostx64\x64\cl.exe'
if (-not (Test-Path $cl)) { throw "cl.exe not found under $msvcRoot" }

$flags = @(
    '/nologo', '/O2', '/W4', '/permissive-', '/utf-8', '/GS-', 
    "/I$msvcRoot\include",
    "/I$sdkInc\ucrt", "/I$sdkInc\shared", "/I$sdkInc\um",
    $src,
    "/Fo:$obj",
    "/Fe:$exe",
    '/link',
    '/SUBSYSTEM:CONSOLE',
    "/LIBPATH:$msvcRoot\lib\x64",
    "/LIBPATH:$sdkLib\ucrt\x64",
    "/LIBPATH:$sdkLib\um\x64",
    'user32.lib', 'gdi32.lib', 'dwmapi.lib', 'shell32.lib'
)

& $cl @flags
if ($LASTEXITCODE -ne 0) { throw "compile/link failed (cl exit $LASTEXITCODE)" }

Write-Host ''
$item = Get-Item $exe
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash
Write-Host ('[+] built: {0}  ({1} bytes)' -f $item.FullName, $item.Length) -ForegroundColor Green
Write-Host ('    sha256: {0}' -f $hash)
