# =============================================================================
#  verify.ps1 - static checks on a built NocturneCore.sys
#
#  Called by build.ps1 (unless -NoVerify). Checks, with dumpbin only, that the
#  binary is what a manual mapper / the kernel expects:
#
#    * PE32+ x64, native subsystem,
#    * non-zero entry point that sits inside the first executable section,
#    * no section is marked "Paged" (nothing in a driver that is not pageable
#      must be pageable),
#    * every kernel import the driver relies on is present (including the
#      APCCALL set: KeInitializeApc / KeInsertQueueApc / PsLookupThreadByThreadId
#      / PsGetThreadProcess / PsGetProcessId / PsIsThreadTerminating /
#      ZwQuerySystemInformation).
#
#  Usage:
#      powershell -NoProfile -ExecutionPolicy Bypass -File verify.ps1 -Sys .\NocturneCore.sys
#
#  Exit: 0 = all checks passed, 1 = at least one check failed.
# =============================================================================
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Sys,

    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

function Find-Dumpbin {
    $roots = @(
        'C:\Program Files\Microsoft Visual Studio\18',
        'C:\Program Files (x86)\Microsoft Visual Studio\18',
        'C:\Program Files\Microsoft Visual Studio\17',
        'C:\Program Files (x86)\Microsoft Visual Studio\17'
    )

    foreach ($root in $roots) {
        if (-not (Test-Path $root)) { continue }

        $candidate = Get-ChildItem $root -Recurse -Filter dumpbin.exe -ErrorAction SilentlyContinue |
                     Select-Object -First 1 -ExpandProperty FullName

        if ($candidate) { return $candidate }
    }

    return $null
}

# Imports the driver cannot work without. Kept in one place so a refactor that
# silently drops a call shows up here instead of at runtime as a BSOD.
$requiredImports = @(
    'RtlInitUnicodeString',
    'MmGetSystemRoutineAddress',
    'KeGetCurrentIrql',
    'KeInitializeEvent',
    'KeSetEvent',
    'KeWaitForSingleObject',
    'ExAllocatePoolWithTag',
    'ExFreePoolWithTag',
    'ProbeForRead',
    'ProbeForWrite',
    'MmProbeAndLockPages',
    'MmUnlockPages',
    'IoAllocateMdl',
    'IoFreeMdl',
    'IoCreateDevice',
    'IoCreateSymbolicLink',
    'IoDeleteDevice',
    'IoDeleteSymbolicLink',
    'IoCreateDriver',
    'IoAllocateWorkItem',
    'IoQueueWorkItem',
    'IoFreeWorkItem',
    'MmCopyMemory',
    'PsGetCurrentThreadId',
    'KeStackAttachProcess',
    'KeUnstackDetachProcess',
    'PsLookupProcessByProcessId',
    'PsGetProcessSectionBaseAddress',
    'ZwAllocateVirtualMemory',
    'ZwFreeVirtualMemory',
    'ZwQueryVirtualMemory',
    'ZwProtectVirtualMemory',
    'MmHighestUserAddress',
    # CALL 0x22A870: the execution engine. RtlCreateUserThread must be a static
    # import (the kernel-mode export, resolved by the import table); the handle
    # plumbing and the synchronous wait are imports as well. If a refactor
    # silently drops the CALL path, the build fails here.
    'RtlCreateUserThread',
    'PsProcessType',
    'ObOpenObjectByPointer',
    'ObReferenceObjectByPointer',
    'ZwWaitForSingleObject',
    'PsGetProcessExitStatus',
    # APCCALL 0x22A878: user-mode APC into an existing thread. Every one of
    # these is a static import resolved by the import table, so a wrong name or
    # a dropped call fails the build here instead of jumping to NULL in the
    # mapped image. KeInitializeApc / KeInsertQueueApc are not declared by the
    # 10.0.26100 km headers, so their prototypes are hand-written in
    # NocturneCore.c and their real argument layout is checked by
    # static_check_call.py against ntoskrnl.exe.
    'KeInitializeApc',
    'KeInsertQueueApc',
    'PsLookupThreadByThreadId',
    'PsGetThreadProcess',
    'PsGetProcessId',
    'PsIsThreadTerminating',
    'ZwQuerySystemInformation',
    # Fifth revision: the process filter and the APC wake-up. All three are
    # static ntoskrnl imports; KeAlertThread is not declared by the 10.0.26100
    # km headers and its prototype is hand-written in NocturneCore.c, so a
    # wrong name or arity has to fail the build here, not at mapping time.
    'KeAlertThread',
    'ObRegisterCallbacks',
    'ObUnRegisterCallbacks',
    # Fifth revision: the driver-side trace cleanup.
    'ObQueryNameString',
    'ZwOpenKey',
    'ZwDeleteKey',
    # Fifth revision: the session key that guards the execution record.
    'PsGetProcessCreateTimeQuadPart',
    # Sixth revision: the registry walk that deletes the loader's service key.
    'ZwEnumerateKey',
    'ZwQueryValueKey'
)

$failures = New-Object System.Collections.Generic.List[string]

if (-not (Test-Path $Sys)) {
    throw "verify: file not found: $Sys"
}

$item = Get-Item $Sys
if (-not $Quiet) {
    Write-Host ''
    Write-Host ('[verify] ' + $item.FullName)
    Write-Host ('[verify] size: {0} bytes (0x{0:X})' -f $item.Length)
}

$dumpbin = Find-Dumpbin
if (-not $dumpbin) {
    throw 'verify: dumpbin.exe not found under Visual Studio 18/17.'
}

$headers = (& $dumpbin /nologo /headers $Sys 2>&1) -join "`n"
$imports = (& $dumpbin /nologo /imports $Sys 2>&1) -join "`n"

# dumpbin prints a per-section "Summary" after the import list; its lines look
# like "1000 INIT" and would otherwise be parsed as an import called INIT.
$importsTable = ($imports -split '(?m)^\s*Summary\s*$')[0]

# --- machine / subsystem -----------------------------------------------------

if ($headers -match '8664 machine \(x64\)') {
    if (-not $Quiet) { Write-Host '[ok]   machine: x64' }
} else {
    $failures.Add('machine is not x64')
}

if ($headers -match 'subsystem \(Native\)') {
    if (-not $Quiet) { Write-Host '[ok]   subsystem: Native' }
} else {
    $failures.Add('subsystem is not Native')
}

# --- sections ----------------------------------------------------------------

$sections = @()
$chunks = $headers -split 'SECTION HEADER #'

for ($i = 1; $i -lt $chunks.Count; $i++) {
    $chunk = $chunks[$i]

    $nameMatch = [regex]::Match($chunk, '(?m)^\s*([\w\.]+)\s+name\s*$')
    $vaMatch   = [regex]::Match($chunk, '(?m)^\s*[0-9A-F]+\s+virtual address \(([0-9A-F]+) to ([0-9A-F]+)\)')
    $sizeMatch = [regex]::Match($chunk, '(?m)^\s*([0-9A-F]+)\s+virtual size')

    if (-not $nameMatch.Success -or -not $vaMatch.Success) { continue }

    $sections += [pscustomobject]@{
        Name    = $nameMatch.Groups[1].Value
        Start   = [Convert]::ToUInt64($vaMatch.Groups[1].Value, 16)
        End     = [Convert]::ToUInt64($vaMatch.Groups[2].Value, 16)
        VSize   = [Convert]::ToUInt64($sizeMatch.Groups[1].Value, 16)
        Paged   = [regex]::IsMatch($chunk, '(?m)^\s+Paged\s*$')
        Chunk   = $chunk
    }
}

if ($sections.Count -eq 0) {
    $failures.Add('no section headers parsed')
}

foreach ($section in $sections) {
    if ($section.Paged) {
        $failures.Add("section $($section.Name) is marked Paged")
    }
    if (-not $Quiet) {
        Write-Host ('[ok]   section {0,-7} {1:X}-{2:X} ({3} bytes){4}' -f
            $section.Name, $section.Start, $section.End, $section.VSize,
            $(if ($section.Paged) { ' PAGED' } else { '' }))
    }
}

# --- entry point -------------------------------------------------------------

$entryMatch = [regex]::Match($headers, 'entry point \(([0-9A-F]+)\)')

if (-not $entryMatch.Success) {
    $failures.Add('no entry point in the headers')
} else {
    $entry = [Convert]::ToUInt64($entryMatch.Groups[1].Value, 16)

    if ($entry -eq 0) {
        $failures.Add('entry point is 0')
    } else {
        $owner = $sections | Where-Object { $entry -ge $_.Start -and $entry -lt $_.End } |
                 Select-Object -First 1

        if (-not $owner) {
            $failures.Add(('entry point 0x{0:X} is outside every section' -f $entry))
        } elseif ($owner.Name -ne '.text') {
            $failures.Add(("entry point 0x{0:X} is inside {1}, expected .text" -f $entry, $owner.Name))
        } elseif (-not $Quiet) {
            Write-Host ('[ok]   entry point 0x{0:X} inside {1} (DriverEntry via /ENTRY)' -f $entry, $owner.Name)
        }
    }
}

# --- base relocations ---------------------------------------------------------
# The mapped image has never carried relocations (the working NocturneLegacy file has
# none either) and zxmapper maps it at the preferred base. A non-empty .reloc
# directory is the visible symptom of an accidental pull-in of ntoskrnl.lib's
# memset.obj (the "load-time function select" thunk section fothk + DIR64
# entries), which changes the section layout the mapper sees. The 0x22A870 CALL
# work hit exactly that once; this check keeps it from coming back silently.

if ($headers -match '0 \[\s+0\] RVA \[size\] of Base Relocation Directory') {
    if (-not $Quiet) { Write-Host '[ok]   no base relocations (mapper loads at the preferred base)' }
} else {
    $failures.Add('image has base relocations: check for a memset/fothk pull-in (section layout changed)')
}

# --- imports -----------------------------------------------------------------

$present = New-Object System.Collections.Generic.HashSet[string]

foreach ($line in ($importsTable -split "`n")) {
    $m = [regex]::Match($line, '^\s+[0-9A-F]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*$')

    if ($m.Success) {
        [void]$present.Add($m.Groups[1].Value)
    }
}

if ($present.Count -eq 0) {
    $failures.Add('no imports parsed - the import table is broken')
}

$missing = @($requiredImports | Where-Object { -not $present.Contains($_) })

if ($missing.Count -gt 0) {
    $failures.Add('missing imports: ' + ($missing -join ', '))
} elseif (-not $Quiet) {
    Write-Host ('[ok]   imports: {0} ntoskrnl symbols, all required ones present' -f $present.Count)
}

if (-not $Quiet) {
    Write-Host '[ok]   key imports:'
    foreach ($name in @('MmCopyMemory', 'KeStackAttachProcess', 'PsLookupProcessByProcessId',
                        'ZwProtectVirtualMemory', 'ZwAllocateVirtualMemory', 'ZwFreeVirtualMemory',
                        'ZwQueryVirtualMemory', 'IoAllocateWorkItem', 'IoQueueWorkItem',
                        'RtlCreateUserThread', 'PsProcessType', 'ZwWaitForSingleObject',
                        'PsGetProcessExitStatus', 'KeInitializeApc', 'KeInsertQueueApc',
                        'PsLookupThreadByThreadId', 'PsGetThreadProcess', 'PsGetProcessId',
                        'PsIsThreadTerminating', 'ZwQuerySystemInformation')) {
        Write-Host ('         ' + $name)
    }
}

# --- dangerous dynamic calls -------------------------------------------------
# The 0x1E bug check (nt!IoCreateDeviceSecure+0x44, write AV to 0x240022) came
# from calling that export through a hand-written prototype that was missing
# the BOOLEAN Exclusive argument. The driver must not resolve it at all any
# more, so the name must not exist in the image: a future edit that brings the
# call back fails the build here instead of at the next mapping.
#
# PsGetProcessPeb is the opposite check: it is resolved lazily and must stay in
# the image, otherwise MODULE silently lost its only way to read the PEB.

$imageBytes = [System.IO.File]::ReadAllBytes($Sys)

function Test-Utf16Literal {
    param(
        [Parameter(Mandatory = $true)][byte[]]$Data,
        [Parameter(Mandatory = $true)][string]$Text
    )

    $needle = [System.Text.Encoding]::Unicode.GetBytes($Text)
    $limit  = $Data.Length - $needle.Length

    for ($i = 0; $i -le $limit; $i++) {
        if ($Data[$i] -ne $needle[0]) { continue }

        $match = $true
        for ($j = 1; $j -lt $needle.Length; $j++) {
            if ($Data[$i + $j] -ne $needle[$j]) { $match = $false; break }
        }
        if ($match) { return $true }
    }

    return $false
}

foreach ($banned in @('IoCreateDeviceSecure')) {
    if (Test-Utf16Literal -Data $imageBytes -Text $banned) {
        $failures.Add("image contains the literal '$banned': that dynamic call is what bug checked the box")
    } elseif (-not $Quiet) {
        Write-Host ("[ok]   no '{0}' literal: the crashed call path is gone" -f $banned)
    }
}

if (-not (Test-Utf16Literal -Data $imageBytes -Text 'PsGetProcessPeb')) {
    $failures.Add("'PsGetProcessPeb' literal missing - lazy PEB resolution was dropped")
} elseif (-not $Quiet) {
    Write-Host "[ok]   'PsGetProcessPeb' literal present (lazy, resolved on first MODULE)"
}

# --- result ------------------------------------------------------------------

if ($failures.Count -gt 0) {
    Write-Host ''
    foreach ($failure in $failures) {
        Write-Host ('[FAIL] ' + $failure) -ForegroundColor Red
    }
    Write-Host ''
    throw ('verify: {0} check(s) failed' -f $failures.Count)
}

if (-not $Quiet) {
    Write-Host '[verify] all static checks passed' -ForegroundColor Green
}

exit 0
