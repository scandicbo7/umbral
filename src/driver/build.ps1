# =============================================================================
#  build.ps1 - build NocturneCore.sys (x64, native subsystem, /ENTRY:DriverEntry)
#
#  Nothing outside this folder is touched: sources and .sys are written here.
#  Requires Visual Studio 18 MSVC + Windows Kits 10.0.26100.0 (km headers).
#
#  Usage:
#      powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
#      powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1 -Clean
#      powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1 -CheckCs
# =============================================================================
[CmdletBinding()]
param(
    [switch]$Clean,
    [switch]$NoVerify,
    [switch]$CheckCs
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

# ---------------------------------------------------------------------------
# Toolchain discovery
# ---------------------------------------------------------------------------

$msvcRoots = @(
    'C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC',
    'C:\Program Files\Microsoft Visual Studio\18\BuildTools\VC\Tools\MSVC',
    'C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Tools\MSVC',
    'C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC'
)

$msvc = $null
foreach ($candidate in $msvcRoots) {
    if (Test-Path $candidate) {
        $msvc = Get-ChildItem $candidate -Directory |
                Sort-Object { [version]($_.Name) } -Descending |
                Select-Object -First 1
        if ($msvc) { break }
    }
}

if (-not $msvc) { throw 'MSVC toolset not found under Visual Studio 18.' }

$binDir = Join-Path $msvc.FullName 'bin\Hostx64\x64'
$cl     = Join-Path $binDir 'cl.exe'
$link   = Join-Path $binDir 'link.exe'
$dumpbin = Join-Path $binDir 'dumpbin.exe'

foreach ($tool in @($cl, $link, $dumpbin)) {
    if (-not (Test-Path $tool)) { throw "tool not found: $tool" }
}

$wdkInclude = 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0'
$wdkLib     = 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0'

foreach ($p in @((Join-Path $wdkInclude 'km'), (Join-Path $wdkInclude 'shared'),
                 (Join-Path $wdkLib 'km\x64\ntoskrnl.lib'))) {
    if (-not (Test-Path $p)) { throw "WDK path not found: $p" }
}

$msvcInclude = Join-Path $msvc.FullName 'include'
if (-not (Test-Path $msvcInclude)) { throw "MSVC include dir not found: $msvcInclude" }

$objDir = Join-Path $root 'obj'
$obj    = Join-Path $objDir 'NocturneCore.obj'
$pdb    = Join-Path $objDir 'NocturneCore.pdb'
$sys    = Join-Path $root 'NocturneCore.sys'

if ($Clean) {
    Remove-Item $objDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $sys -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force -Path $objDir | Out-Null

# ---------------------------------------------------------------------------
# Compile
# ---------------------------------------------------------------------------

$cFlags = @(
    '/nologo', '/c', '/O2', '/Oi', '/GS-', '/Zl',
    '/W3', '/WX-', '/utf-8',
    '/D_AMD64_', '/DAMD64', '/D_WIN64', '/D_WIN32=100',
    '/D_WIN32_WINNT=0x0A00', '/DNT=1', '/DWIN32_LEAN_AND_MEAN',
    "/I$msvcInclude",
    "/I$(Join-Path $wdkInclude 'km')",
    "/I$(Join-Path $wdkInclude 'shared')",
    "/I$(Join-Path $wdkInclude 'ucrt')",
    "/Fo$obj",
    "/Fd$pdb"
)

Write-Host '[*] cl.exe:' $cl
Write-Host '[*] include:', (Join-Path $wdkInclude 'km')

& $cl @cFlags (Join-Path $root 'NocturneCore.c')
if ($LASTEXITCODE -ne 0) { throw "compile failed (cl exit $LASTEXITCODE)" }

# ---------------------------------------------------------------------------
# Link
# ---------------------------------------------------------------------------

# /DYNAMICBASE emits the relocation table; /FIXED:NO stops the linker from
# stripping it. Together they are what makes the image loadable at any base the
# pool hands out instead of only at 0x140000000.
$mapPath = Join-Path $root 'obj\NocturneCore.map'
$lFlags = @(
    '/nologo',
    '/DRIVER',
    ("/MAP:" + $mapPath),
    '/SUBSYSTEM:NATIVE',
    '/ENTRY:DriverEntry',
    '/MACHINE:X64',
    '/NODEFAULTLIB',
    '/OPT:REF', '/OPT:ICF',
    '/DYNAMICBASE',
    '/FIXED:NO',
    '/RELEASE',
    '/PDB:NONE',
    '/MANIFEST:NO',
    '/VERSION:1.0',
    "/OUT:$sys",
    $obj,
    (Join-Path $wdkLib 'km\x64\ntoskrnl.lib'),
    (Join-Path $wdkLib 'km\x64\BufferOverflowK.lib')
)

& $link @lFlags
if ($LASTEXITCODE -ne 0) { throw "link failed (link exit $LASTEXITCODE)" }

$item = Get-Item $sys
Write-Host ''
Write-Host ('[+] built: {0}  ({1} bytes / 0x{1:X})' -f $item.FullName, $item.Length) -ForegroundColor Green

# ---------------------------------------------------------------------------
# Static checks
# ---------------------------------------------------------------------------

if (-not $NoVerify) {
    & (Join-Path $root 'verify.ps1') -Sys $sys
}

# ---------------------------------------------------------------------------
# Optional: compile the C# contract wrapper the way the client would
# ---------------------------------------------------------------------------

if ($CheckCs) {
    $csProject = Join-Path $root 'cscheck\WhDevice5.Check.csproj'

    if (-not (Test-Path $csProject)) { throw "C# check project not found: $csProject" }

    $dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
    if (-not $dotnet) { throw 'dotnet SDK not found: cannot run -CheckCs' }

    Write-Host ''
    Write-Host '[*] dotnet build WhDevice5.cs (net8.0-windows, nullable, implicit usings)'
    & $dotnet.Source build $csProject -nologo -v:m
    if ($LASTEXITCODE -ne 0) { throw "C# wrapper build failed (dotnet exit $LASTEXITCODE)" }
}
