# build.ps1 - build the IL2CPP tools
#
#   il2cpdump.exe   talks to the engine through its exports (CALL)
#   il2cpscan.exe   reads memory only, executes nothing in the target
#
# Same compiler and switch style as the driver and the overlay.

$ErrorActionPreference = 'Stop'

$binDir = Join-Path $PSScriptRoot 'bin'
$objDir = Join-Path $PSScriptRoot 'obj'
New-Item -ItemType Directory -Force -Path $binDir, $objDir | Out-Null

$msvcRoot = 'C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.51.36231'
if (-not (Test-Path $msvcRoot)) {
    $msvcRoot = (Get-ChildItem 'C:\Program Files\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*' -Directory |
                 Sort-Object Name -Descending | Select-Object -First 1).FullName
}
$sdkInc = 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0'
$sdkLib = 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0'
$cl = Join-Path $msvcRoot 'bin\Hostx64\x64\cl.exe'
if (-not (Test-Path $cl)) { throw "cl.exe not found under $msvcRoot" }

$targets = @(
    @{ src = 'il2cpdump.c'; exe = 'il2cpdump.exe' },
    @{ src = 'il2cpscan.c'; exe = 'il2cpscan.exe' }
)

foreach ($t in $targets)
{
    $src = Join-Path $PSScriptRoot $t.src
    $exe = Join-Path $binDir $t.exe
    $obj = Join-Path $objDir ($t.exe -replace '\.exe$', '.obj')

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
        'user32.lib'
    )

    & $cl @flags
    if ($LASTEXITCODE -ne 0) { throw "compile/link failed: $($t.src) (cl exit $LASTEXITCODE)" }

    $item = Get-Item $exe
    Write-Host ('[+] built: {0}  ({1} bytes)  sha256 {2}' -f $item.Name, $item.Length,
                (Get-FileHash $exe -Algorithm SHA256).Hash.Substring(0, 16)) -ForegroundColor Green
}
