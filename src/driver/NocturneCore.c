/*============================================================================
  NocturneCore.sys  -  kernel-mode process memory / execution core
                        device \\.\NocturneCore

  Core:
    * reads up to 8 MiB per call (legacy BUFFERED path stays at 1 MiB),
    * METHOD_OUT_DIRECT / METHOD_NEITHER read paths - no double copy,
      no per-call nonpaged pool allocation of the data buffer,
    * status 0..4 in the reply header (ok / partial / bad address /
      no process / too big) so the client can tell failure modes apart,
    * one-attach batch read (0x22A822) for many small ranges,
    * __try/__except around every copy, full address/size validation,
    * no locks.

  Second generation (this build) adds the operations the next client features
  need, without changing a single existing IOCTL code:

    UNLOAD      0x80002010  drop the symlink, the device object and the object
                            callbacks, i.e. free the name \\.\NocturneCore
                            without a reboot. The mapped code stays resident
                            (manual-map leak) - that is the loader's problem,
                            not this file's.
    PROTECT     0x22A820    ZwProtectVirtualMemory in the target process,
    ALLOC       0x22A830    ZwAllocateVirtualMemory, returns the address,
    FREE        0x22A834    ZwFreeVirtualMemory (release or decommit),
    MODULE      0x22A840    base + SizeOfImage by pid and FNV-1a name hash
                            (PEB Ldr walk; hash 0 means the main image),
    QUERY       0x22A850    MemoryBasicInformation for one address,
    READ_MULTI  0x22A824    up to 64 independent reads into caller-chosen
                            offsets of one output buffer,
    CALL        0x22A870    run one function inside the target process:
                            trampoline page in the target + RtlCreateUserThread,
                            optional wait, optional function return value.
                            Kept for compatibility; inside the EAC-protected
                            game RtlCreateUserThread is refused (0xC0000001).
    APCCALL     0x22A878    queue a user-mode APC into an EXISTING thread of
                            the target process: no new thread at all, for
                            processes where thread creation is refused
                            (0xC0000001) by the anti-cheat.

  Fifth revision (0x22A880 .. 0x22A888), same device, no change to any earlier
  contract:

    OBREG       0x22A880    ObRegisterCallbacks on the process object type:
                            a handle filter that strips VM_READ/VM_WRITE/
                            VM_OPERATION/CREATE_THREAD/DUP_HANDLE from every
                            open or duplicate against the attached target, so
                            no second reader can attach to the game.
    EXEC        0x22A888    APCCALL with a guarded execution record: the same
                            user APC, but the caller gets the tid, the
                            dispatch state and a GUID-named marker that the
                            running build writes into the record it owns.
                            This is the entry point the loader's injector
                            talks to.

  Also new in this revision: APCALT - WH_APC_FLAG_ALERT in APCCALL, which
  alerts a sleeping target thread (KeAlertThread) straight after the APC is
  queued, so a thread that is not in an alertable wait still dispatches it.

  The four Zw* paths are forwarded to a system worker thread on purpose:
  see the long comment above WhSysOpWorker for why.

  Built for manual mapping: the entry point calls IoCreateDriver(NULL, init),
  like the previous builds, so the current mapper keeps working until
  NightLoad replaces it.

  Third revision - the 0x1E / 0xC0000005 fix. The previous build called
  IoCreateDeviceSecure through a hand-written function pointer. The crash dump
  puts the fault exactly there:

      BugCheck 0x1E, exception 0xC0000005
      rip  nt!IoCreateDeviceSecure+0x44   (nt+0x93ff94)
      Arg3 1 = write, Arg4 0x240022 = the address being written

  The local typedef was missing the BOOLEAN Exclusive parameter that the real
  IoCreateDeviceSecure takes between DeviceCharacteristics and the SDDL string.
  On x64 that shifts every stack argument by one 8-byte slot, so the function
  received the GUID pointer where it expected the SDDL string and a garbage
  stack slot where it expected the out PDEVICE_OBJECT - and wrote the new
  device object into that garbage pointer. Hence a write AV inside ntoskrnl
  during DriverEntry, before the mapper could log anything.

  This revision removes the dynamic call entirely (plain IoCreateDevice, no
  SDDL), makes every optional import lazy and NULL-checked, and keeps
  DriverEntry free of work items, events and PEB lookups. Details and the test
  procedure: DRIVER_FIX.md.

  Fourth revision - strict access (SDDL) back, still no IoCreateDeviceSecure.

  The device now carries the same DACL the WDK constant would have applied:

      SDDL_DEVOBJ_SYS_ALL_ADM_ALL = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)"

  i.e. SYSTEM and Administrators get GENERIC_ALL, nobody else can open it, the
  DACL is protected (the "P" - no inherited ACEs). The descriptor is built with
  RtlCreateSecurityDescriptor / RtlCreateAcl / RtlAddAccessAllowedAce and
  applied to the device object with ObOpenObjectByPointer + ZwSetSecurityObject
  (WhSetDeviceSecurity below). Only static ntoskrnl imports are involved.

  Why not IoCreateDeviceSecure: the export has no import stub in the WDK
  (ntoskrnl.lib has no IoCreateDeviceSecure symbol at all), wdmsec.h #defines
  the name to WdmlibIoCreateDeviceSecure, and wdmsec.lib resolves the real
  export at run time through MmGetSystemRoutineAddress - which puts the
  UTF-16 literal "IoCreateDeviceSecure" into the image and makes verify.ps1
  fail, which is exactly the guard that exists because of the 0x1E bug check.
  wdmsec.lib also adds a PAGE section and ZwCreateKey/ZwSetValueKey/
  ZwQueryValueKey imports just to write the device class defaults to the
  registry, which a manually mapped driver does not need. The static path above
  produces the identical ACL with nothing resolved dynamically and no
  hand-written prototype of anybody's routine - the class of mistake that
  crashed the box is structurally absent, not merely avoided.

  Build: see build.ps1 in this folder.
============================================================================*/

#include <ntifs.h>

#pragma warning(disable: 4996)   /* ExAllocatePoolWithTag is deprecated but
                                    present on every supported build; pool
                                    allocation happens once per open handle. */

/*----------------------------------------------------------------------------
  Names / constants
----------------------------------------------------------------------------*/

/* NocturneCore. There is deliberately NO compatibility alias any more: the
   loader now publishes the alias itself, on its own name, so this image carries
   exactly one device name and opens no old-project door. */
/* The device name is built at run time: "\\Device\\NocturneCore" plus an
   optional suffix that the mapper can set as a service value before the image
   starts. With no suffix the name is exactly as before, so UmbralHost and a
   plain service load keep working. */
#define WH_DEVICE_NAME_BASE         L"\\Device\\NocturneCore"
#define WH_SYMLINK_NAME_BASE        L"\\DosDevices\\NocturneCore"
#define WH_NAME_SUFFIX_VALUE        L"NameSuffix"
#define WH_NAME_BUFFER_CHARS        128u
#define WH_DEVICE_DESCRIPTION       "NocturneCore"
#define WH_IMAGE_FILE_NAME          L"NocturneCore.sys"
#define WH_MAX_IMAGE_PATH_BYTES     0x400u
#define WH_MAX_IMAGE_PATH_CHARS     (WH_MAX_IMAGE_PATH_BYTES / sizeof(WCHAR))
#define WH_DEVICE_VERSION           "5.1.0.0"

/* forward declaration: defined next to WhDriverInit */
static VOID WhBuildDeviceNames(_Out_ PUNICODE_STRING Device, _Out_ PUNICODE_STRING Link);

/* Strict access. The ACL text is spelled out exactly as the WDK constant
   SDDL_DEVOBJ_SYS_ALL_ADM_ALL (wdmsec.h:94) spells it - see the header comment
   for why the constant itself cannot be used here:

       D:P(A;;GA;;;SY)(A;;GA;;;BA)

   D    - DACL
   :P   - protected, no inherited ACEs
   GA   - GENERIC_ALL
   SY   - SYSTEM (S-1-5-18)
   BA   - BUILTIN\Administrators (S-1-5-32-544)

   WhSetDeviceSecurity builds it with the Rtl* SID/ACL helpers and applies it
   with ZwSetSecurityObject; failure is fatal to DriverEntry and is reported
   through DIAG (AclStatus), never swallowed. */
#define WH_DEVICE_TYPE              FILE_DEVICE_UNKNOWN          /* 0x22  */
#define WH_DEVICE_CHARACTERISTICS   (FILE_DEVICE_SECURE_OPEN)    /* 0x100 */

/* IOCTL access bits (bits 14-15 of every code below) - deliberately unchanged.

   What the existing codes actually carry:

     0x226804 READ            FILE_READ_ACCESS    (correct)
     0x226806 READ_DIRECT     FILE_READ_ACCESS    (correct)
     0x226807 READ_MDL        FILE_READ_ACCESS    (correct)
     0x22680C LOOKUP          FILE_READ_ACCESS    (correct)
     0x226810 WRITE           FILE_READ_ACCESS    (WRONG: should be write)
     0x226811 WRITE_DIRECT    FILE_READ_ACCESS    (WRONG: should be write)
     0x22A8xx ATTACH..DIAG    FILE_WRITE_ACCESS   (asked for: FILE_ANY_ACCESS)

   The access bits are part of the IOCTL number, so correcting them renumbers
   every code - an ABI break, not a flag flip. That is why they stay as they
   are in this revision as well: the new codes below (0x22A880, 0x22A888) use
   the same FILE_WRITE_ACCESS bits as the rest of the 0x22A8xx family, and the
   device DACL (SYSTEM + Administrators, GENERIC_ALL) stays the gate that
   actually matters. A renumbering pass belongs to the revision that also
   changes the client's wire constants in the same commit. */

#define WH_POOL_TAG                 '5NCW'       /* 'WCN5' as stored */
#define WH_CTX_MAGIC                0x35434E57u  /* 'WNC5' */

/* Read limits. The legacy BUFFERED path keeps the old 1 MiB cap on purpose:
   with METHOD_BUFFERED the I/O manager allocates a nonpaged buffer of
   max(in,out) length before the IRP reaches the driver, so a large legacy
   read is exactly the allocation / throughput problem we are removing.
   The direct paths use the caller's own pages and have no such allocation. */
#define WH_MAX_READ_LEGACY          (1u * 1024u * 1024u)         /* 0x100000 */
#define WH_MAX_READ                 (8u * 1024u * 1024u)         /* 0x800000 */
#define WH_MAX_WRITE                (1u * 1024u * 1024u)         /* 0x100000 */

#define WH_HEADER_SIZE              12u
#define WH_MAX_DIRECT_OUT           (WH_MAX_READ + WH_HEADER_SIZE)

#define WH_MAX_BATCH_ITEMS          64u
#define WH_MAX_BATCH_BYTES          (8u * 1024u * 1024u)
#define WH_BATCH_HDR_SIZE           8u
#define WH_BATCH_ITEM_SIZE          16u
#define WH_BATCH_RESULT_SIZE        8u

/* Reply-header status words (NOT NTSTATUS). */
#define WH_ST_OK                    0u   /* everything copied                     */
#define WH_ST_PARTIAL               1u   /* something copied, tail not reachable  */
#define WH_ST_BAD_ADDRESS           2u   /* 0 / kernel address / overflow / fault */
#define WH_ST_NO_PROCESS            3u   /* no ATTACH for this handle             */
#define WH_ST_TOO_BIG               4u   /* size 0, > limit, or short out buffer  */
#define WH_ST_NOT_FOUND             5u   /* MODULE: hash/base not in the PEB list */
#define WH_ST_FAILED                6u   /* kernel call refused (see NtStatus)    */
#define WH_ST_INVALID_ARGUMENT      7u   /* bad protect/flags/count/offset        */
#define WH_ST_TIMEOUT               8u   /* CALL: thread did not finish in waitMs */
#define WH_ST_PENDING               9u   /* CALL: thread started, not waited for  */

/*----------------------------------------------------------------------------
  IOCTL codes (DeviceType 0x22, access bits as in the old driver)

    0x226804  READ            BUFFERED     in 16, out size+12   legacy
    0x226806  READ_DIRECT     OUT_DIRECT   in 16, out size+12   fast path
    0x226807  READ_MDL        NEITHER      in 16, out size+12   explicit MDL
    0x22680C  LOOKUP          BUFFERED     out 8
    0x226810  WRITE           BUFFERED     in size+16, out 12   legacy
    0x226811  WRITE_DIRECT    IN_DIRECT    in size+16, out 12
    0x22A800  ATTACH          BUFFERED     in 8
    0x22A808  DETACH          BUFFERED     none
    0x22A810  BEGIN_BATCH     BUFFERED     none                 (advisory)
    0x22A814  END_BATCH       BUFFERED     none                 (advisory)
    0x22A822  BATCH_READ      OUT_DIRECT   in 8+16*n, out variable

    0x80002010 UNLOAD         BUFFERED     none, out none
    0x22A820  PROTECT        BUFFERED     in 16, out 16
    0x22A824  READ_MULTI     BUFFERED     in 8+16*n, out >= 12+8*n
    0x22A830  ALLOC          BUFFERED     in 16, out 16
    0x22A834  FREE           BUFFERED     in 16, out 16
    0x22A840  MODULE         BUFFERED     in 12, out 16
    0x22A850  QUERY          BUFFERED     in 8, out 32
    0x22A860  DIAG           BUFFERED     in none, out 32   (counters only)
    0x22A870  CALL           BUFFERED     in 48, out 16
    0x22A878  APCCALL        BUFFERED     in 48, out 16

    0x22A880  OBREG          BUFFERED     in 12, out 16
    0x22A888  EXEC           BUFFERED     in 16, out 32
    0x22A890  HIDE           BUFFERED     in 8,  out 16
    0x22A898  DRVHIDE        BUFFERED     in 8,  out 16
    0x22A8A0  OSINFO         BUFFERED     in 0,  out 32
----------------------------------------------------------------------------*/

#define WH_CTL_READ                 0x226804u
#define WH_CTL_READ_DIRECT          0x226806u
#define WH_CTL_READ_MDL             0x226807u
#define WH_CTL_LOOKUP               0x22680Cu
#define WH_CTL_WRITE                0x226810u
#define WH_CTL_WRITE_DIRECT         0x226811u
#define WH_CTL_ATTACH               0x22A800u
#define WH_CTL_DETACH               0x22A808u
#define WH_CTL_BATCH_BEGIN          0x22A810u
#define WH_CTL_BATCH_END            0x22A814u
#define WH_CTL_BATCH_READ           0x22A822u

/* Added in this build. All of them keep the 0x22 device type; UNLOAD keeps
   the 0x8000 device type of the old WhWriter unload IOCTL so the existing
   unload script/pattern still works. */
#define WH_CTL_UNLOAD               0x80002010u
#define WH_CTL_PROTECT              0x22A820u
#define WH_CTL_READ_MULTI           0x22A824u
#define WH_CTL_ALLOC                0x22A830u
#define WH_CTL_FREE                 0x22A834u
#define WH_CTL_MODULE               0x22A840u
#define WH_CTL_QUERY                0x22A850u
/* Third revision: read-only diagnostic counters. No memory of the target is
   touched, which is what makes it safe as the very first IOCTL after mapping. */
#define WH_CTL_DIAG                 0x22A860u
/* Run a function inside the target process: trampoline page + a user thread.
   Same device type and access bits as the other 0x22A8xx control codes. */
#define WH_CTL_CALL                 0x22A870u
/* Run code in a thread that already exists: queue a user-mode APC. No thread,
   no page and no handle is created, which is what makes it usable in a process
   where RtlCreateUserThread is refused. */
#define WH_CTL_APCCALL              0x22A878u

/* Fifth revision. Both keep 0x22 device type and FILE_WRITE_ACCESS. */
#define WH_CTL_OBREG                0x22A880u   /* ObRegisterCallbacks filter  */
#define WH_CTL_EXEC                 0x22A888u   /* guarded APC execution       */
#define WH_CTL_HIDE                 0x22A890u   /* PEB loader-entry scrub      */
#define WH_CTL_DRVHIDE              0x22A898u   /* loader registry/PEB scrub   */
#define WH_CTL_OSINFO               0x22A8A0u   /* HVCI/VBS/blocklist/hv probe */

/*----------------------------------------------------------------------------
  Wire structures
----------------------------------------------------------------------------*/

typedef struct _WH_READ_REQ {           /* READ input, 16 bytes */
    ULONG64 Address;
    ULONG   Size;
    ULONG   Reserved;
} WH_READ_REQ, *PWH_READ_REQ;

typedef struct _WH_WRITE_REQ {          /* WRITE input header, 16 bytes */
    ULONG64 Address;
    ULONG   Size;
    ULONG   Reserved;
} WH_WRITE_REQ, *PWH_WRITE_REQ;

typedef struct _WH_HEADER {             /* READ / WRITE / BATCH output, 12 bytes */
    ULONG Status;                       /* WH_ST_* */
    ULONG Copied;
    ULONG Reserved;
} WH_HEADER, *PWH_HEADER;

typedef struct _WH_ATTACH_REQ {         /* ATTACH input, 8 bytes */
    ULONG ProcessId;
    ULONG Reserved;
} WH_ATTACH_REQ, *PWH_ATTACH_REQ;

typedef struct _WH_BATCH_HDR {          /* BATCH_READ input header, 8 bytes */
    ULONG Count;
    ULONG Reserved;
} WH_BATCH_HDR, *PWH_BATCH_HDR;

typedef struct _WH_BATCH_ITEM {         /* BATCH_READ input item, 16 bytes */
    ULONG64 Address;
    ULONG   Size;
    ULONG   Reserved;
} WH_BATCH_ITEM, *PWH_BATCH_ITEM;

typedef struct _WH_BATCH_RESULT {       /* BATCH_READ output item, 8 bytes */
    ULONG Status;                       /* WH_ST_* for this item */
    ULONG Copied;
} WH_BATCH_RESULT, *PWH_BATCH_RESULT;

/*--- second generation wire formats ----------------------------------------*/

typedef struct _WH_PROTECT_REQ {        /* PROTECT input, 16 bytes */
    ULONG64 Address;
    ULONG   Size;
    ULONG   NewProtect;                 /* Win32 PAGE_* value */
} WH_PROTECT_REQ, *PWH_PROTECT_REQ;

typedef struct _WH_ALLOC_REQ {          /* ALLOC input, 16 bytes */
    ULONG64 Size;
    ULONG   Protect;                    /* Win32 PAGE_* value */
    ULONG   Flags;                      /* WH_ALLOC_RESERVE_ONLY, else 0 */
} WH_ALLOC_REQ, *PWH_ALLOC_REQ;

typedef struct _WH_FREE_REQ {           /* FREE input, 16 bytes */
    ULONG64 Address;
    ULONG   Size;                       /* required for decommit */
    ULONG   Flags;                      /* WH_FREE_DECOMMIT, else 0 */
} WH_FREE_REQ, *PWH_FREE_REQ;

typedef struct _WH_MODULE_REQ {         /* MODULE input, 12 bytes */
    ULONG   ProcessId;                  /* 0 = process attached to the handle */
    ULONG   NameHash;                   /* 0 = main image */
    ULONG   Flags;                      /* must be 0 */
} WH_MODULE_REQ, *PWH_MODULE_REQ;

typedef struct _WH_QUERY_REQ {          /* QUERY input, 8 bytes */
    ULONG64 Address;
} WH_QUERY_REQ, *PWH_QUERY_REQ;

typedef struct _WH_MULTI_ITEM {         /* READ_MULTI input item, 16 bytes */
    ULONG64 Address;
    ULONG   Size;
    ULONG   OutOffset;                  /* absolute offset in the out buffer */
} WH_MULTI_ITEM, *PWH_MULTI_ITEM;

typedef struct _WH_OP_RESULT {          /* PROTECT / ALLOC / FREE out, 16 B */
    ULONG   Status;                     /* WH_ST_*                          */
    ULONG   NtStatus;                   /* raw NTSTATUS of the kernel call  */
    ULONG64 Value;                      /* old protect / new address / 0    */
} WH_OP_RESULT, *PWH_OP_RESULT;

typedef struct _WH_MODULE_OUT {         /* MODULE out, 16 bytes */
    ULONG   Status;                     /* WH_ST_*                          */
    ULONG   Size;                       /* SizeOfImage, 0 when unknown      */
    ULONG64 Base;
} WH_MODULE_OUT, *PWH_MODULE_OUT;

typedef struct _WH_QUERY_OUT {          /* QUERY out, 32 bytes */
    ULONG64 BaseAddress;
    ULONG64 RegionSize;
    ULONG   Protect;
    ULONG   State;
    ULONG   Type;
    ULONG   Status;                     /* WH_ST_*                          */
} WH_QUERY_OUT, *PWH_QUERY_OUT;

typedef struct _WH_CALL_REQ {           /* CALL input, 48 bytes             */
    ULONG   ProcessId;                  /* 0 = process attached to the handle */
    ULONG   Flags;                      /* WH_CALL_FLAG_*                   */
    ULONG64 FunctionAddress;            /* user address inside the target   */
    ULONG64 Arg1;                       /* rcx                              */
    ULONG64 Arg2;                       /* rdx                              */
    ULONG64 Arg3;                       /* r8                               */
    ULONG   WaitMs;                     /* bit0 only: 0 = default 5000      */
    ULONG   Reserved;                   /* must be 0                        */
} WH_CALL_REQ, *PWH_CALL_REQ;

typedef struct _WH_CALL_OUT {           /* CALL output, 16 bytes            */
    ULONG   Status;                     /* WH_ST_*                          */
    ULONG   NtStatus;                   /* raw NTSTATUS of the failed step  */
    ULONG64 Result;                     /* RAX of the called function       */
} WH_CALL_OUT, *PWH_CALL_OUT;

/* CALL flags. */
#define WH_CALL_FLAG_WAIT           0x00000001u  /* wait for thread, then result */
/* A dedicated thread is the only execution engine this build has (see the
   CALL section for why an APC into an existing thread is not used). The flag
   is accepted, both values create a new thread, and it is documented in
   DRIVER_NEW.md rather than silently ignored. */
#define WH_CALL_FLAG_NEW_THREAD     0x00000002u
#define WH_CALL_FLAG_MASK           0x00000003u

#define WH_MAX_CALL_WAIT_MS         30000u   /* cap for the synchronous wait  */
#define WH_CALL_DEFAULT_WAIT_MS     5000u    /* waitMs == 0 with bit0 set     */

typedef struct _WH_APC_REQ {            /* APCCALL input, 48 bytes          */
    ULONG   ProcessId;                  /* 0 = process attached to the handle */
    ULONG   Flags;                      /* WH_APC_FLAG_*                    */
    ULONG64 StartAddress;               /* user routine executed by the APC */
    ULONG64 Arg1;                       /* rcx                              */
    ULONG64 Arg2;                       /* rdx                              */
    ULONG64 Arg3;                       /* r8                               */
    ULONG   WaitMs;                     /* bit0 only: 0 = default 5000      */
    ULONG   ThreadId;                   /* 0 = auto-select, else explicit   */
} WH_APC_REQ, *PWH_APC_REQ;

/* APCCALL flags. */
#define WH_APC_FLAG_WAIT            0x00000001u  /* wait until dispatched     */
#define WH_APC_FLAG_RESERVED        0x00000002u  /* must be 0                 */
#define WH_APC_FLAG_ALERT           0x00000004u  /* fifth revision: after a
                                                    successful queue, wake the
                                                    chosen thread with
                                                    KeAlertThread(UserMode) so
                                                    a thread that is not in an
                                                    alertable wait still
                                                    dispatches the APC        */
#define WH_APC_FLAG_MASK            (WH_APC_FLAG_WAIT | WH_APC_FLAG_ALERT)

/*----------------------------------------------------------------------------
  Fifth revision wire formats: OBREG / EXEC / HIDE.
----------------------------------------------------------------------------*/

typedef struct _WH_OBREG_REQ {          /* OBREG input, 12 bytes            */
    ULONG   Enabled;                    /* 1 = register, 0 = unregister     */
    ULONG   Flags;                      /* must be 0                        */
    ULONG   Reserved;                   /* must be 0                        */
} WH_OBREG_REQ, *PWH_OBREG_REQ;

typedef struct _WH_OBREG_OUT {          /* OBREG out, 16 bytes              */
    ULONG   Status;                     /* WH_ST_*                          */
    ULONG   NtStatus;                   /* raw NTSTATUS of the call         */
    ULONG   Active;                     /* 1 = filter installed now         */
    ULONG   Reserved;
} WH_OBREG_OUT, *PWH_OBREG_OUT;

typedef struct _WH_EXEC_REQ {           /* EXEC input, 16 bytes             */
    ULONG   ProcessId;                  /* 0 = process attached to handle   */
    ULONG   Flags;                      /* WH_APC_FLAG_* (WAIT / ALERT)     */
    ULONG64 StartAddress;               /* user routine in the target       */
    ULONG   WaitMs;                     /* WAIT: 0 = default 5000           */
} WH_EXEC_REQ, *PWH_EXEC_REQ;

typedef struct _WH_EXEC_OUT {           /* EXEC out, 32 bytes               */
    ULONG   Status;                     /* WH_ST_*                          */
    ULONG   NtStatus;                   /* raw NTSTATUS                     */
    ULONG   Flags;                      /* WH_EXEC_OUT_*                    */
    ULONG   ThreadId;                   /* thread the APC went to, 0 = none */
    ULONG64 Result;                     /* marker value written by the stub */
    ULONG64 RecordAddress;              /* the record stored in the target  */
} WH_EXEC_OUT, *PWH_EXEC_OUT;

#define WH_EXEC_OUT_DISPATCHED      0x00000001u  /* WAIT saw the dispatch    */
#define WH_EXEC_OUT_RECORD_OK       0x00000002u  /* record passed the guard  */
#define WH_EXEC_OUT_STALE           0x00000004u  /* record belongs to an
                                                    older boot: refuse it    */

typedef struct _WH_HIDE_REQ {           /* HIDE input, 8 bytes              */
    ULONG   ProcessId;                  /* 0 = process attached to handle   */
    ULONG   Flags;                      /* must be 0                        */
} WH_HIDE_REQ, *PWH_HIDE_REQ;

typedef struct _WH_HIDE_OUT {           /* HIDE / DRVHIDE out, 16 bytes      */
    ULONG   Status;                     /* WH_ST_*                          */
    ULONG   Removed;                    /* loader entries unlinked          */
    ULONG   ImageBaseSeen;              /* 1 = the image was in PEB Ldr     */
    ULONG   Reserved;
} WH_HIDE_OUT, *PWH_HIDE_OUT;

typedef struct _WH_DRVHIDE_REQ {        /* DRVHIDE input, 8 bytes           */
    ULONG   SessionId;                  /* the key to delete (Pid field of
                                           the EXEC/ATTACH request that
                                           started the driver's session)     */
    ULONG   Flags;                      /* must be 0                        */
} WH_DRVHIDE_REQ, *PWH_DRVHIDE_REQ;

typedef struct _WH_DRVHIDE_OUT {        /* DRVHIDE out, 16 bytes            */
    ULONG   Status;                     /* WH_ST_*                          */
    ULONG   NtStatus;                   /* raw NTSTATUS of the last failure */
    ULONG   KeyRemoved;                 /* 1 = session key deleted          */
    ULONG   PebHidden;                  /* 1 = module unlinked from Ldr     */
} WH_DRVHIDE_OUT, *PWH_DRVHIDE_OUT;

/* OSINFO output (0x22A8A0). The loader reads this BEFORE it picks a BYOVD
   backend: every field here is something EAC itself looks at, so knowing it
   from inside the kernel beats guessing from user mode. */
typedef struct _WH_OSINFO_OUT {         /* 32 bytes                         */
    ULONG   Status;                     /* WH_ST_*                          */
    ULONG   CodeIntegrityEnabled;       /* HVCI / memory integrity          */
    ULONG   VbsEnabled;                 /* VirtualizationBasedSecurity      */
    ULONG   BlocklistEnabled;           /* VulnerableDriverBlocklistEnable  */
    ULONG   HypervisorPresent;          /* CPUID leaf 1, ECX bit 31         */
    ULONG   SecureKernelPresent;        /* securekernel.exe mapped          */
    ULONG   TestSigning;                /* bcdedit testsigning              */
    ULONG   Reserved;
    ULONG   Reserved2;
} WH_OSINFO_OUT, *PWH_OSINFO_OUT;

/* The execution record the loader's injector builds in the target process.
   EXEC re-checks it instead of trusting it: the magic and the construction
   stamp must match, otherwise the driver refuses to hand out the record as a
   result board. The injector fills everything except Stamp, which EXEC writes
   (the loader never has to know the value - it is derived from the kernel
   build time below). Offsets are fixed and documented in NOCTURNE_REV.md. */
typedef struct _WH_EXEC_RECORD {        /* 0x40 bytes, target user memory   */
    ULONG   Magic;                      /* @0x00  WH_EXEC_RECORD_MAGIC      */
    ULONG   Stamp;                      /* @0x04  written by EXEC           */
    ULONG   Pid;                        /* @0x08  target pid                */
    ULONG   Flags;                      /* @0x0C  WH_APC_FLAG_*             */
    ULONG64 Result;                     /* @0x10  the injector's answer     */
    ULONG64 Arg0;                       /* @0x18  injector scratch          */
    ULONG64 Arg1;                       /* @0x20  injector scratch          */
    ULONG64 Arg2;                       /* @0x28  injector scratch          */
    ULONG   Done;                       /* @0x30  injector sets 1 when done */
    ULONG   Reserved[3];                /* @0x34                            */
} WH_EXEC_RECORD, *PWH_EXEC_RECORD;

#define WH_EXEC_RECORD_MAGIC        0x4E435852u  /* 'RXCN': Nocturne exec   */
#define WH_EXEC_RECORD_SIZE         0x40u
C_ASSERT(sizeof(WH_EXEC_RECORD) == WH_EXEC_RECORD_SIZE);
C_ASSERT(FIELD_OFFSET(WH_EXEC_RECORD, Result) == 0x10);
C_ASSERT(FIELD_OFFSET(WH_EXEC_RECORD, Done) == 0x30);

typedef struct _WH_DIAG_OUT {           /* DIAG out, 32 bytes legacy + 16   */
    ULONG   Status;                     /* WH_ST_OK                         */
    ULONG   ResolveHit;                 /* dynamic resolves that worked     */
    ULONG   ResolveMiss;                /* ... that returned NULL           */
    ULONG   PebState;                   /* 0 not tried, 1 ok, 2 missing     */
    ULONG   WorkItemFail;               /* work item / queue failures       */
    ULONG   SysOpFail;                  /* exceptions caught on worker      */
    ULONG   LastException;              /* last exception code caught       */
    ULONG   InitOk;                     /* 1 = device + symlink created     */
    ULONG   AclStatus;                  /* 0 = strict DACL applied, else the
                                           NTSTATUS that failed (fourth rev.)*/
    ULONG   CallOk;                     /* CALL: function ran, RAX returned */
    ULONG   CallFail;                   /* CALL: any other outcome          */
    ULONG   CallKept;                   /* CALL: trampoline page kept alive */
    ULONG   ApcQueued;                  /* APCCALL: KeInsertQueueApc == TRUE */
    ULONG   ApcDelivered;               /* APCCALL: bit0 wait saw delivery  */
    ULONG   ApcFail;                    /* APCCALL: any other outcome       */
    ULONG   ApcKept;                    /* APCCALL: record left to the kernel
                                           (timeout / rundown)             */
    /* Fifth revision. Appended, so a caller that asks for the legacy 32 bytes
       keeps working; DIAG answers min(request, sizeof) bytes. */
    ULONG   ObRegOk;                    /* OBREG: callbacks installed       */
    ULONG   ObRegFail;                  /* OBREG: refused / unregistered    */
    ULONG   ObDenied;                   /* OBREG: handles the filter trimmed */
    ULONG   ApcAlerted;                 /* APCCALL: KeAlertThread returned  */
    ULONG   ExecOk;                     /* EXEC: queued and record valid    */
    ULONG   ExecFail;                   /* EXEC: any other outcome          */
    ULONG   HideOk;                     /* HIDE: image scrubbed from Ldr    */
    ULONG   HideFail;                   /* HIDE: image not found            */
} WH_DIAG_OUT, *PWH_DIAG_OUT;

/* Size the old callers ask for (map_safe.ps1, load_test.ps1, the client all
   pass 32 bytes). DIAG answers min(that, sizeof(WH_DIAG_OUT)) bytes, so adding
   fields at the tail cannot break a caller that was compiled against 32. */
#define WH_DIAG_OUT_LEGACY_SIZE     32u

/* Per-file-object state (FILE_OBJECT->FsContext). One per open handle. */
typedef struct _WH_FILE_CONTEXT {
    ULONG       Magic;
    ULONG       BatchOwner;             /* thread id of the batch window */
    BOOLEAN     BatchActive;            /* advisory, does not hold an attach */
    PEPROCESS   Process;                /* referenced, NULL when detached */
    PEPROCESS   Retired;                /* previous process, deferred deref */
} WH_FILE_CONTEXT, *PWH_FILE_CONTEXT;

/*----------------------------------------------------------------------------
  Globals
----------------------------------------------------------------------------*/

/* Device-name suffix, patched into the image by the mapper before it is
   copied. It lives in .rdata as a const with a magic word in front, so the
   marker and the empty slots have bytes in the file and survive the copy into
   the pool exactly as the mapper left them. */
#define WH_NAME_MAGIC        0x4D4E4348u   /* 'HCNM' */
#define WH_NAME_SUFFIX_CHARS 24u

typedef struct _WH_NAME_SLOT {
    ULONG Magic;
    WCHAR Suffix[WH_NAME_SUFFIX_CHARS];
} WH_NAME_SLOT, *PWH_NAME_SLOT;

/* The mapper searches the copied image for WH_NAME_MAGIC and writes the name
   after it. Nothing in this file ever writes this slot. */
const WH_NAME_SLOT g_WhDeviceNameSlot = { WH_NAME_MAGIC, { 0 } };

static PDEVICE_OBJECT g_DeviceObject = NULL;
static UNICODE_STRING g_SymbolicLinkName;   /* copied at creation, used at unload */
static BOOLEAN        g_SymbolicLink = FALSE;
/* PVOID PsGetProcessPeb(PEPROCESS); resolved lazily, first MODULE request
   only - never in DriverEntry (see WhGetProcessPebLazy). */
static PVOID (NTAPI *g_GetProcessPeb)(_In_ PEPROCESS Process) = NULL;
static volatile LONG  g_UnloadStarted = 0;

/*----------------------------------------------------------------------------
  Debug counters - the only "logging" the driver does.

  DbgPrint would add an import that a manual mapper has to resolve, and a
  missing import in a manual-mapped image is an instant jump to NULL, so the
  driver keeps counters instead: they are read back through the DIAG IOCTL
  (0x22A860) without touching anything else. Values are monotonic, saturating
  in practice at LONG_MAX.

    ResolveHit    MmGetSystemRoutineAddress calls that returned a pointer
    ResolveMiss   ... that returned NULL (optional feature unavailable)
    PebState      0 = not tried, 1 = resolved, 2 = export missing
    WorkItemFail  IoAllocateWorkItem / queue failures (sysop could not run)
    SysOpFail     exceptions caught on the worker thread
    LastException last exception code caught anywhere in the driver
    InitOk        1 after a successful device + symlink creation
    AclStatus     0 = strict DACL applied, else the NTSTATUS that failed
    CallOk        CALL: function ran and its RAX was read back
    CallFail      CALL: any other outcome (see the reply status)
    CallKept      CALL: trampoline pages left mapped on purpose
                  (timeout / fire-and-forget / free failed)
----------------------------------------------------------------------------*/

#define WH_PEB_UNKNOWN              0
#define WH_PEB_READY                1
#define WH_PEB_MISSING              2

static volatile LONG g_DbgResolveHit = 0;
static volatile LONG g_DbgResolveMiss = 0;
static volatile LONG g_DbgWorkItemFail = 0;
static volatile LONG g_DbgSysOpFail = 0;
static volatile LONG g_DbgLastException = 0;
static volatile LONG g_DbgInitOk = 0;
/* UNLOAD: 1 once the symbolic link has been removed synchronously. The device
   object itself follows on a work item, so the client can tell a stale link
   from a still-live device. */
static volatile LONG g_DbgLinkGone = 0;
static volatile LONG g_PebState = WH_PEB_UNKNOWN;
/* 0 = the strict DACL was applied to the device object, otherwise the NTSTATUS
   that WhSetDeviceSecurity failed with (and DriverEntry returned it). */
static volatile LONG g_DbgAclStatus = 0;
/* CALL outcome counters: OK, everything else, trampoline pages deliberately
   left mapped (timeout / fire-and-forget). */
static volatile LONG g_DbgCallOk = 0;
static volatile LONG g_DbgCallFail = 0;
static volatile LONG g_DbgCallKept = 0;
/* APCCALL outcome counters: queued, dispatched, failed, and records left for
   the kernel to free (timeout / rundown after the target thread died). */
static volatile LONG g_DbgApcQueued = 0;
static volatile LONG g_DbgApcDelivered = 0;
static volatile LONG g_DbgApcFail = 0;
static volatile LONG g_DbgApcKept = 0;

/* Fifth revision counters (reported at the tail of WH_DIAG_OUT). */
static volatile LONG g_DbgObRegOk = 0;
static volatile LONG g_DbgObRegFail = 0;
static volatile LONG g_DbgObDenied = 0;
static volatile LONG g_DbgApcAlerted = 0;
static volatile LONG g_DbgExecOk = 0;
static volatile LONG g_DbgExecFail = 0;
static volatile LONG g_DbgHideOk = 0;
static volatile LONG g_DbgHideFail = 0;


/* Present in ntoskrnl.exe, not in the current WDK headers. */
NTKERNELAPI NTSTATUS NTAPI IoCreateDriver(
    _In_opt_ PUNICODE_STRING DriverName,
    _In_ PDRIVER_INITIALIZE InitializationFunction);

NTSYSAPI PVOID NTAPI PsGetProcessSectionBaseAddress(_In_ PEPROCESS Process);

/* Exported by ntoskrnl.exe (checked with dumpbin /exports and
   dumpbin /linkermember on ntoskrnl.lib) but not declared by the WDK km
   headers, so the prototype lives here. */
NTSYSAPI NTSTATUS NTAPI ZwProtectVirtualMemory(
    _In_ HANDLE ProcessHandle,
    _Inout_ PVOID *BaseAddress,
    _Inout_ PSIZE_T RegionSize,
    _In_ ULONG NewProtect,
    _Out_ PULONG OldProtect);

/* PsGetProcessPeb is exported by ntoskrnl.exe but undeclared by the WDK km
   headers. It is resolved lazily, on the first MODULE request, through
   WhResolveRoutine - a missing export only disables MODULE lookups by hash,
   it never breaks loading. There is deliberately NO prototype of
   IoCreateDeviceSecure in this file any more: the hand-written one that was
   here since the first build lacked the Exclusive argument and caused the
   0x1E bug check. */
typedef PVOID (NTAPI *PWH_GET_PROCESS_PEB)(_In_ PEPROCESS Process);

/* RtlCreateUserThread: exported by ntoskrnl.exe and present in
   ntoskrnl.lib (verified with dumpbin /linkermember:1 ntoskrnl.lib), but not
   declared by the WDK km headers, so the prototype lives here. This is the
   kernel-mode native routine, not the ntdll wrapper; the signature is the
   documented one (ntdll.h / winternl family):

       NTSTATUS RtlCreateUserThread(HANDLE ProcessHandle,
                                    PSECURITY_DESCRIPTOR SecurityDescriptor,
                                    BOOLEAN CreateSuspended,
                                    ULONG StackZeroBits,
                                    SIZE_T StackReserve,
                                    SIZE_T StackCommit,
                                    PUSER_THREAD_START_ROUTINE StartAddress,
                                    PVOID Parameter,
                                    PHANDLE Thread,
                                    PCLIENT_ID ClientId);

   Unlike the crashed IoCreateDeviceSecure prototype, this one is a static
   import: if the name or the arity were wrong the link/build fails, and the
   call is made from a system worker thread with a kernel process handle, so
   no argument is a stack slot the mapper could mis-resolve. */
typedef PVOID (NTAPI *PWH_THREAD_START_ROUTINE)(_In_opt_ PVOID Parameter);

NTSYSAPI NTSTATUS NTAPI RtlCreateUserThread(
    _In_ HANDLE ProcessHandle,
    _In_opt_ PSECURITY_DESCRIPTOR SecurityDescriptor,
    _In_ BOOLEAN CreateSuspended,
    _In_ ULONG StackZeroBits,
    _In_ SIZE_T StackReserve,
    _In_ SIZE_T StackCommit,
    _In_ PWH_THREAD_START_ROUTINE StartAddress,
    _In_opt_ PVOID Parameter,
    _Out_ PHANDLE Thread,
    _Out_opt_ PCLIENT_ID ClientId);

/* ---------------------------------------------------------------------------
   APC delivery (APCCALL 0x22A878).

   The APC entry points and the routine typedefs are exported by ntoskrnl.exe
   and are part of the documented WDM API, but the 10.0.26100 WDK km headers do
   not declare them: a test translation unit that includes <ntifs.h> and uses
   PKKERNEL_ROUTINE / KeInitializeApc fails with "undeclared identifier"
   (verified). The declarations below are the documented ones - and because a
   hand-written prototype is exactly what caused the 0x1E bug check once, the
   real ntoskrnl!KeInitializeApc / KeInsertQueueApc are disassembled and their
   argument/field offsets checked by static_check_call.py, not trusted blindly.

       VOID KeInitializeApc(PRKAPC Apc, PRKTHREAD Thread,
                            KAPC_ENVIRONMENT Environment,
                            PKKERNEL_ROUTINE KernelRoutine,
                            PKRUNDOWN_ROUTINE RundownRoutine,
                            PKNORMAL_ROUTINE NormalRoutine,
                            KPROCESSOR_MODE ApcMode,
                            PVOID NormalContext);

       BOOLEAN KeInsertQueueApc(PRKAPC Apc, PVOID SystemArgument1,
                                PVOID SystemArgument2, KPRIORITY Increment);

   A user-mode APC is invoked as NormalRoutine(NormalContext, SystemArgument1,
   SystemArgument2), i.e. the two KeInsertQueueApc arguments become the second
   and third argument of the user routine. KAPC is already defined by wdm.h
   (KAPC, PKAPC, PRKAPC), so only the surroundings are missing.
--------------------------------------------------------------------------- */

typedef enum _KAPC_ENVIRONMENT {
    OriginalApcEnvironment,
    AttachedApcEnvironment,
    CurrentApcEnvironment,
    InsertApcEnvironment
} KAPC_ENVIRONMENT, *PKAPC_ENVIRONMENT;

typedef VOID (NTAPI *PKNORMAL_ROUTINE)(
    _In_opt_ PVOID NormalContext,
    _In_opt_ PVOID SystemArgument1,
    _In_opt_ PVOID SystemArgument2);

typedef VOID (NTAPI *PKKERNEL_ROUTINE)(
    _In_ PKAPC Apc,
    _Inout_ PKNORMAL_ROUTINE *NormalRoutine,
    _Inout_ PVOID *NormalContext,
    _Inout_ PVOID *SystemArgument1,
    _Inout_ PVOID *SystemArgument2);

typedef VOID (NTAPI *PKRUNDOWN_ROUTINE)(
    _In_ PKAPC Apc);

NTKERNELAPI VOID NTAPI KeInitializeApc(
    _Out_ PRKAPC Apc,
    _In_ PRKTHREAD Thread,
    _In_ KAPC_ENVIRONMENT Environment,
    _In_ PKKERNEL_ROUTINE KernelRoutine,
    _In_opt_ PKRUNDOWN_ROUTINE RundownRoutine,
    _In_opt_ PKNORMAL_ROUTINE NormalRoutine,
    _In_ KPROCESSOR_MODE ApcMode,
    _In_opt_ PVOID NormalContext);

NTKERNELAPI BOOLEAN NTAPI KeInsertQueueApc(
    _Inout_ PRKAPC Apc,
    _In_opt_ PVOID SystemArgument1,
    _In_opt_ PVOID SystemArgument2,
    _In_ KPRIORITY Increment);

/* ZwQuerySystemInformation is also absent from the km headers (only mentioned
   in comments), although ntoskrnl.exe exports and ntoskrnl.lib imports it.
   The prototype is the documented one; SystemProcessInformation is class 5. */
NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    _In_ ULONG SystemInformationClass,
    _Out_writes_bytes_(SystemInformationLength) PVOID SystemInformation,
    _In_ ULONG SystemInformationLength,
    _Out_opt_ PULONG ReturnLength);

static VOID WhUnload(_In_ PDRIVER_OBJECT DriverObject);

/* Attach / MmCopyMemory / probe all require IRQL <= APC_LEVEL. Synchronous
   device control is dispatched at PASSIVE_LEVEL; this is a defensive check. */
#define WH_AT_SAFE_IRQL()   (KeGetCurrentIrql() <= APC_LEVEL)

/*----------------------------------------------------------------------------
  Small helpers
----------------------------------------------------------------------------*/

static NTSTATUS
WhComplete(
    _In_ PIRP Irp,
    _In_ NTSTATUS Status,
    _In_ ULONG_PTR Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static ULONG
WhValidateRange(
    _In_ ULONG64 Address,
    _In_ ULONG   Size,
    _In_ ULONG   MaxSize)
{
    ULONG64 limit = (ULONG64)(ULONG_PTR)MmHighestUserAddress;

    if (Size == 0) {
        return WH_ST_TOO_BIG;
    }
    if (Size > MaxSize) {
        return WH_ST_TOO_BIG;
    }
    if (Address == 0) {
        return WH_ST_BAD_ADDRESS;
    }
    if (Address > limit) {
        return WH_ST_BAD_ADDRESS;
    }
    if (Address + Size < Address) {             /* 64-bit overflow */
        return WH_ST_BAD_ADDRESS;
    }
    if (Address + Size > limit) {
        return WH_ST_BAD_ADDRESS;
    }
    return WH_ST_OK;
}

/* Same checks for a read that may target kernel memory. The kernel range on
   x64 starts at 0xFFFF800000000000; nothing below that is accepted as kernel
   even when the caller asks for it. */
#define WH_KERNEL_BASE      0xFFFF800000000000ull

static BOOLEAN
WhIsKernelAddress(
    _In_ ULONG64 Address)
{
    return Address >= WH_KERNEL_BASE;
}

static ULONG
WhValidateRangeKernel(
    _In_ ULONG64 Address,
    _In_ ULONG   Size,
    _In_ ULONG   MaxSize)
{
    ULONG userStatus = WhValidateRange(Address, Size, MaxSize);

    if (userStatus == WH_ST_OK) {
        return WH_ST_OK;
    }

    if (!WhIsKernelAddress(Address)) {
        return userStatus;
    }

    if (Size == 0 || Size > MaxSize) {
        return WH_ST_TOO_BIG;
    }
    if (Address + Size < Address) {
        return WH_ST_BAD_ADDRESS;
    }
    return WH_ST_OK;
}

static VOID
WhWriteHeader(
    _Out_writes_bytes_(WH_HEADER_SIZE) PVOID Buffer,
    _In_ ULONG Status,
    _In_ ULONG Copied)
{
    WH_HEADER header;

    header.Status   = Status;
    header.Copied   = Copied;
    header.Reserved = 0;

    RtlCopyMemory(Buffer, &header, WH_HEADER_SIZE);
}

/*----------------------------------------------------------------------------
  Lazy resolution of optional exports.

  Rules this helper enforces:

    * it is the ONLY place that calls MmGetSystemRoutineAddress;
    * it never returns a wild pointer - NULL on any problem, including an
      exception (a name that somehow fails to resolve must not bug check);
    * every miss is counted (g_DbgResolveMiss) and visible through DIAG, so a
      missing export shows up as a status, not as an AV on first use;
    * the caller is required to test the result. Nothing optional is resolved
      during DriverEntry any more.

  Why this matters for a manual-mapped image: what the mapper resolves is the
  static import table. Everything behind dynamic lookup has to be treated as
  possibly absent, because there is no loader to refuse the load for us.
----------------------------------------------------------------------------*/

static PVOID
WhResolveRoutine(
    _In_ PCWSTR Name)
{
    UNICODE_STRING functionName;
    PVOID          address = NULL;

    if (Name == NULL) {
        return NULL;
    }

    /* Documented requirement for MmGetSystemRoutineAddress. Returning NULL
       instead of calling it at a raised IRQL keeps the failure a status. */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        InterlockedIncrement(&g_DbgResolveMiss);
        return NULL;
    }

    RtlInitUnicodeString(&functionName, Name);

    __try {
        address = MmGetSystemRoutineAddress(&functionName);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        address = NULL;
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    if (address != NULL) {
        InterlockedIncrement(&g_DbgResolveHit);
    }
    else {
        InterlockedIncrement(&g_DbgResolveMiss);
    }

    return address;
}

/* PsGetProcessPeb, resolved on the first MODULE request and cached.

   States: UNKNOWN -> (READY | MISSING). A negative result is cached as well,
   so a driver whose export is absent pays one failed lookup, not one per
   IOCTL. The pointer and the state are written together: a racing second
   thread either resolves the same address (harmless) or reads READY after the
   pointer was published (also harmless, the pointer is written first). */
static PVOID
WhGetProcessPebLazy(
    _In_ PEPROCESS Process)
{
    PWH_GET_PROCESS_PEB getPeb;

    if (Process == NULL) {
        return NULL;
    }
    if (g_PebState == WH_PEB_MISSING) {
        return NULL;
    }

    getPeb = g_GetProcessPeb;

    if (getPeb == NULL) {
        getPeb = (PWH_GET_PROCESS_PEB)WhResolveRoutine(L"PsGetProcessPeb");

        if (getPeb == NULL) {
            g_GetProcessPeb = NULL;
            InterlockedExchange(&g_PebState, WH_PEB_MISSING);
            return NULL;
        }

        g_GetProcessPeb = getPeb;
        InterlockedExchange(&g_PebState, WH_PEB_READY);
    }
    else {
        /* keep the published state in sync with the published pointer */
        InterlockedExchange(&g_PebState, WH_PEB_READY);
    }

    /* Never call through the pointer without checking it: this is the
       outermost guard, callers only see NULL or a valid PEB. The call goes
       through the validated local, not through the global again. */
    if (getPeb == NULL) {
        return NULL;
    }

    {
        PVOID peb = NULL;

        __try {
            peb = getPeb(Process);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            peb = NULL;
            InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
        }
        return peb;
    }
}

/*============================================================================
  FIFTH REVISION: object-callback gate, boot stamp, PEB scrub.

  Three pieces that share one property - none of them needs a new import that a
  mapper has to resolve from a hand-written prototype for a routine the WDK
  does not declare. ObRegisterCallbacks does not exist in the 10.0.26100 km
  headers; it is declared below, imported from ntoskrnl.lib, and the build fails
  if the name is wrong. Everything else is wdm.h / ntddk.h.
============================================================================*/

/* Forward declarations of everything the fifth-revision block above uses whose
   body lives further down (next to the copies it needs). The prototypes carry
   the real types, so a drift in a definition is a compile error, not a silent
   truncation through an implicit "int". */
static PEPROCESS WhCurrentProcess(_In_opt_ PWH_FILE_CONTEXT Context);
static BOOLEAN   WhFindProcessIdByName(_In_ PCWSTR ImageName, _Out_ PULONG Pid);
static PEPROCESS WhFindProcessByName(_In_ PCWSTR ImageName);
static ULONG     WhFnv1a(_In_reads_bytes_(Length) const VOID *Data, _In_ SIZE_T Length);
static ULONG     WhSessionKey(_In_ PEPROCESS Process);
static PVOID     WhGetProcessPebLazy(_In_ PEPROCESS Process);
static BOOLEAN   WhReadPointer(_In_ ULONG64 Address, _Out_ PULONG64 Value);
static ULONG     WhCopyFromProcess(_Out_writes_bytes_(Size) PVOID Destination,
                                   _In_ ULONG64 SourceAddress,
                                   _In_ ULONG Size,
                                   _Out_ SIZE_T *BytesCopied);
/* NocturneCore's own filter. PROCESS_TYPE is the object type the filter sits
   on; the driver never registers on threads, so an anti-cheat's own thread
   callbacks are not touched and its services keep working. */
typedef OB_PREOP_CALLBACK_STATUS (NTAPI *PWH_OB_PREOP_ROUTINE)(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation);

/* Longest key path this driver ever opens: the fixed prefix below plus eight
   hex digits and the terminator. Sized with room to spare, checked by a
   C_ASSERT right after the literal is defined. */
typedef WCHAR WH_KEY_NAME_BUFFER[96];

NTKERNELAPI NTSTATUS NTAPI ObRegisterCallbacks(
    _In_ POB_CALLBACK_REGISTRATION CallbackRegistration,
    _Out_ PVOID *RegistrationHandle);

NTKERNELAPI VOID NTAPI ObUnRegisterCallbacks(
    _In_ PVOID RegistrationHandle);

/* The target of the filter. Written under whichever handle last attached or
   last used OBREG; read from a handle-open path, so a plain aligned ULONG
   store/load is enough (a torn read of a pid is not fatal for a filter: the
   worst case is one more handle that should have been trimmed). */
static PEPROCESS      g_ObProcess       = NULL;   /* referenced */
static volatile LONG  g_ObGamePid       = 0;
static PVOID          g_ObRegistration  = NULL;
static ULONG          g_ImageHash       = 0;      /* FNV-1a of the main image */

/* The access bits the filter strips. Read stays: an overlay that only READS
   (ours) must keep working; the game's own self-protection does the same in
   the other direction - exactly the set EAC uses on its own process. */
/* Process access rights: the km headers do not declare the families the
   user-mode winnt.h does (PROCESS_VM_* / PROCESS_CREATE_THREAD), so the bits
   the filter strips are written here by value with their documented names and
   a static assert against the user-mode values is not possible across the two
   header sets - the numbers are the documented ones. */
#define WH_PROCESS_CREATE_THREAD    0x0002u
#define WH_PROCESS_VM_OPERATION     0x0008u
#define WH_PROCESS_VM_WRITE         0x0020u
#define WH_PROCESS_DUP_HANDLE       0x0040u

#define WH_OB_STRIPPED  (WH_PROCESS_VM_WRITE      | WH_PROCESS_VM_OPERATION | \
                         WH_PROCESS_CREATE_THREAD | WH_PROCESS_DUP_HANDLE  | \
                         THREAD_SUSPEND_RESUME)

static OB_PREOP_CALLBACK_STATUS
WhObPreOperation(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation)
{
    PEPROCESS target;
    ULONG     pid;

    UNREFERENCED_PARAMETER(RegistrationContext);

    /* Kernel handles are our own plumbing (and every other kernel component);
       stripping them would break the system's own tooling for no gain. */
    if (OperationInformation == NULL ||
        OperationInformation->KernelHandle ||
        OperationInformation->Object == NULL ||
        OperationInformation->ObjectType != *PsProcessType) {
        return OB_PREOP_SUCCESS;
    }

    if (OperationInformation->Operation != OB_OPERATION_HANDLE_CREATE &&
        OperationInformation->Operation != OB_OPERATION_HANDLE_DUPLICATE) {
        return OB_PREOP_SUCCESS;
    }

    if (InterlockedCompareExchange(&g_ObGamePid, 0, 0) == 0) {
        return OB_PREOP_SUCCESS;
    }

    target = (PEPROCESS)OperationInformation->Object;
    pid = (ULONG)(ULONG_PTR)PsGetProcessId(target);

    if (pid != (ULONG)InterlockedCompareExchange(&g_ObGamePid, 0, 0)) {
        return OB_PREOP_SUCCESS;
    }

    /* The handle's owner is not our concern: anything asking for remote
       write/thread access to the game loses those bits. The request itself is
       still allowed to succeed with the bits it can have. */
    if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
        ACCESS_MASK before =
            OperationInformation->Parameters->CreateHandleInformation.DesiredAccess;

        OperationInformation->Parameters->CreateHandleInformation.DesiredAccess &= ~WH_OB_STRIPPED;

        if (OperationInformation->Parameters->CreateHandleInformation.DesiredAccess != before) {
            InterlockedIncrement(&g_DbgObDenied);
        }
    }
    else {
        ACCESS_MASK before =
            OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess;

        OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess &= ~WH_OB_STRIPPED;

        if (OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess != before) {
            InterlockedIncrement(&g_DbgObDenied);
        }
    }

    return OB_PREOP_SUCCESS;
}

/* A stored process pointer is only dereferenceable if it is inside the kernel
   range. A manual map that did not zero .bss leaves globals holding pool
   leftovers, and 0xFFFFFFFFFFFFFFFF was exactly what ObDereferenceObject was
   handed in the 0x50 bug check (WhObSetTarget+0x52). Every dereference of a
   stored pointer now goes through this check: a bad global costs one skipped
   dereference instead of a bug check. */
#define WH_OBJ_MIN   0xFFFF800000000000ull
#define WH_OBJ_MAX   0xFFFFFFFFFFFFFF00ull

static BOOLEAN
WhObjectLooksSane(
    _In_opt_ PVOID Object)
{
    ULONG_PTR value = (ULONG_PTR)Object;

    if (value == 0) {
        return FALSE;
    }
    return value >= (ULONG_PTR)WH_OBJ_MIN && value <= (ULONG_PTR)WH_OBJ_MAX;
}

/* Point the filter at Process (referenced by the caller) and publish its pid.
   Releases the previous target. Called from a handle context, so Process stays
   valid for as long as this handle lives; the filter holds its own reference. */
static VOID
WhObSetTarget(
    _In_opt_ PEPROCESS Process)
{
    PEPROCESS previous;

    if (Process != NULL) {
        __try {
            ObReferenceObject(Process);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
            return;
        }
    }

    previous = (PEPROCESS)InterlockedExchangePointer((PVOID volatile *)&g_ObProcess, Process);

    InterlockedExchange(&g_ObGamePid,
                        (Process == NULL) ? 0 : (LONG)(ULONG)(ULONG_PTR)PsGetProcessId(Process));

    if (WhObjectLooksSane(previous)) {
        ObDereferenceObject(previous);
    }
}

/* Install / remove the filter. Runs at PASSIVE_LEVEL from the IOCTL, which is
   what ObRegisterCallbacks requires. The altitude is local to this driver and
   never collides with another filter's (the kernel keys the stack on it). */
static NTSTATUS
WhObSetEnabled(
    _In_ BOOLEAN Enable)
{
    OB_OPERATION_REGISTRATION operation;
    OB_CALLBACK_REGISTRATION  registration;
    UNICODE_STRING            altitude;
    NTSTATUS                  status;

    if (!Enable) {
        if (g_ObRegistration != NULL) {
            ObUnRegisterCallbacks(g_ObRegistration);
            g_ObRegistration = NULL;
        }
        InterlockedIncrement(&g_DbgObRegFail);
        return STATUS_SUCCESS;
    }

    if (g_ObRegistration != NULL) {
        return STATUS_SUCCESS;                  /* already installed */
    }

    /* No target yet: point it at the game by name. EAC protects its own
       process and the game, so the game is the only useful default. If the
       game is not running (the normal start order: loader and core first, game
       after), the filter is installed anyway and the loader calls ATTACH as
       soon as there is a pid. */
    if (InterlockedCompareExchange(&g_ObGamePid, 0, 0) == 0) {
        PEPROCESS game = WhFindProcessByName(L"ROB RUN.exe");

        if (game != NULL) {
            WhObSetTarget(game);
            ObDereferenceObject(game);          /* the filter holds its own ref */
        }
    }

    /* The altitude is written with its own length and never from a string
       literal through RtlInitUnicodeString, so the constant lives in .rdata
       exactly once. */
    static const WCHAR altitudeText[] = L"321000.5747";

    altitude.Buffer        = (PWCH)altitudeText;
    altitude.Length        = (USHORT)(sizeof(altitudeText) - sizeof(WCHAR));
    altitude.MaximumLength = (USHORT)sizeof(altitudeText);

    RtlZeroMemory(&operation, sizeof(operation));
    RtlZeroMemory(&registration, sizeof(registration));

    operation.ObjectType     = PsProcessType;
    operation.Operations     = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operation.PreOperation   = WhObPreOperation;
    operation.PostOperation  = NULL;

    registration.Version                    = OB_FLT_REGISTRATION_VERSION;
    registration.OperationRegistrationCount = 1;
    registration.Altitude                   = altitude;
    registration.RegistrationContext        = NULL;
    registration.OperationRegistration      = &operation;

    __try {
        status = ObRegisterCallbacks(&registration, &g_ObRegistration);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        InterlockedExchange(&g_DbgLastException, (LONG)status);
    }

    if (!NT_SUCCESS(status)) {
        g_ObRegistration = NULL;
        InterlockedIncrement(&g_DbgObRegFail);
        return status;
    }

    InterlockedIncrement(&g_DbgObRegOk);
    return STATUS_SUCCESS;
}

/* FNV-1a over a byte range. Only for the session key: no DDI here, so nothing
   can fail and nothing can page in. */
static ULONG
WhFnv1a(
    _In_reads_bytes_(Length) const VOID *Data,
    _In_ SIZE_T Length)
{
    const UCHAR *bytes = (const UCHAR *)Data;
    ULONG        hash = 2166136261u;
    SIZE_T       i;

    for (i = 0; i < Length; ++i) {
        hash ^= bytes[i];
        hash *= 16777619u;
    }

    return hash;
}
/*----------------------------------------------------------------------------
  The session key. The execution record is only accepted if it was stamped by
  this driver, and the stamp is derived from kernel state rather than from a
  literal in the image, so a captured record is worthless on the next boot.

  Why not a boot timestamp: KeQueryBootTimeValues is not exported by ntoskrnl
  in the 10.0.26100 import library (checked with dumpbin /linkermember), so a
  static import is not available and a dynamic resolve cannot be verified at
  build time. What IS available as a DDI is KeQuerySystemTime. The observable
  InterruptTime is therefore the process creation time of the attached target,
  read from the EPROCESS the driver already holds a reference to. That is
  stable for the whole life of the session - exactly the granularity the
  record guard needs - and it changes when the game or the loader restarts,
  which is the interesting boundary. Two processes started in the same clock
  tick collapse to the same key; that is accepted, since the record is also
  bound to the pid and its own magic.
----------------------------------------------------------------------------*/
static ULONG
WhSessionKey(
    _In_ PEPROCESS Process)
{
    LARGE_INTEGER created;

    if (Process == NULL) {
        return 0;
    }

    __try {
        created.QuadPart = PsGetProcessCreateTimeQuadPart(Process);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
        return 0;
    }

    if (created.QuadPart == 0) {
        return 0;
    }

    /* FNV-1a over the creation time, folded to a ULONG: per-boot, per-session,
       per-machine, and never present in the image. */
    return WhFnv1a(&created, sizeof(created));
}

#define WH_PEB_LDR_OFFSET           0x18u
#define WH_LDR_INLOAD_OFFSET        0x10u
#define WH_MAX_MODULES              512u
#define WH_MAX_MODULE_NAME_CHARS    260u

typedef struct _WH_LDR_ENTRY {
    LIST_ENTRY      InLoadOrderLinks;           /* +0x00 */
    LIST_ENTRY      InMemoryOrderLinks;         /* +0x10 */
    LIST_ENTRY      InInitializationOrderLinks; /* +0x20 */
    PVOID           DllBase;                    /* +0x30 */
    PVOID           EntryPoint;                 /* +0x38 */
    ULONG           SizeOfImage;                /* +0x40 */
    ULONG           Reserved;                   /* +0x44 */
    UNICODE_STRING  FullDllName;                /* +0x48 */
    UNICODE_STRING  BaseDllName;                /* +0x58 */
} WH_LDR_ENTRY, *PWH_LDR_ENTRY;

C_ASSERT(sizeof(WH_LDR_ENTRY) == 0x68);

/*----------------------------------------------------------------------------
  PEB scrub: unlink the image's loader entry from the target's PEB Ldr list.

  What this does and does not hide: the module disappears from the user-mode
  loader list (EnumProcessModules, Module32First, most user-mode scanners).
  What it cannot hide: VirtualQuery / EProcess->SectionBaseAddress still see
  the image, and the kernel's own module list is not affected - a driver that
  walks PsLoadedModuleList sees us anyway. So this is one layer, not a solution,
  and the caller has to know it is irreversible for the process's lifetime:
  after this call the image can no longer be looked up through the PEB by the
  very code that lives in it.
----------------------------------------------------------------------------*/
static ULONG
WhHideImage(
    _In_ PEPROCESS Process,
    _In_ ULONG64   ImageBase,
    _Out_ PULONG   NtStatusOut)
{
    KAPC_STATE  apcState;
    BOOLEAN     attached = FALSE;
    ULONG       removed = 0;
    NTSTATUS    status = STATUS_UNSUCCESSFUL;
    SIZE_T      copied = 0;
    ULONG       i;

    *NtStatusOut = STATUS_UNSUCCESSFUL;

    if (Process == NULL || ImageBase == 0) {
        return WH_ST_INVALID_ARGUMENT;
    }

    __try {
        KeStackAttachProcess(Process, &apcState);
        attached = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        attached = FALSE;
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    if (!attached) {
        return WH_ST_FAILED;
    }

    __try {
        PVOID peb = WhGetProcessPebLazy(Process);

        if (peb != NULL) {
            ULONG64 ldr = 0;

            if (!WhReadPointer((ULONG64)(ULONG_PTR)peb + WH_PEB_LDR_OFFSET, &ldr)) {
                ldr = 0;
            }

            if (ldr != 0) {
                PLIST_ENTRY head = (PLIST_ENTRY)(ULONG_PTR)(ldr + WH_LDR_INLOAD_OFFSET);
                PLIST_ENTRY entry = head->Flink;

                /* A damaged or re-entered list must not spin: both loops are
                   bounded by the list size as it was when we started. */
                for (i = 0; i < 4096 && entry != NULL && entry != head; ++i) {
                    /* The entry is read out of the target, not dereferenced in
                       place: after the unlink its memory is still the loader's,
                       but nothing guarantees it stays mapped while we touch it. */
                    WH_LDR_ENTRY module;
                    PLIST_ENTRY  next = entry->Flink;

                    RtlZeroMemory(&module, sizeof(module));

                    if (WhCopyFromProcess(&module,
                                          (ULONG64)(ULONG_PTR)entry,
                                          (ULONG)sizeof(module),
                                          &copied) != WH_ST_OK ||
                        copied != sizeof(module)) {
                        break;
                    }

                    if (module.DllBase == (PVOID)(ULONG_PTR)ImageBase) {
                        RemoveEntryList(entry);
                        RemoveEntryList((PLIST_ENTRY)((PUCHAR)entry + (WH_LDR_INLOAD_OFFSET)));
                        RemoveEntryList((PLIST_ENTRY)((PUCHAR)entry + (WH_LDR_INLOAD_OFFSET * 2)));

                        ++removed;
                        break;
                    }

                    entry = next;
                }

                status = (removed != 0) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        InterlockedExchange(&g_DbgLastException, (LONG)status);
    }

    KeUnstackDetachProcess(&apcState);

    *NtStatusOut = status;

    if (removed != 0) {
        InterlockedIncrement(&g_DbgHideOk);
        return WH_ST_OK;
    }

    InterlockedIncrement(&g_DbgHideFail);
    return WH_ST_NOT_FOUND;
}

/* Does Process have a module whose base name is Name (case-insensitive)?
   Walks the PEB Ldr the same way WhHideImage does, through the target's
   address space. Read-only; bounded; never raises. */
static BOOLEAN
WhProcessHasModuleNamed(
    _In_ PEPROCESS Process,
    _In_ PCWSTR    Name)
{
    KAPC_STATE apcState;
    BOOLEAN    attached = FALSE;
    BOOLEAN    found = FALSE;
    ULONG      guard;

    if (Process == NULL || Name == NULL) {
        return FALSE;
    }

    __try {
        KeStackAttachProcess(Process, &apcState);
        attached = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        attached = FALSE;
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    if (!attached) {
        return FALSE;
    }

    __try {
        PVOID peb = WhGetProcessPebLazy(Process);

        if (peb != NULL) {
            ULONG64 ldr = 0;

            if (WhReadPointer((ULONG64)(ULONG_PTR)peb + WH_PEB_LDR_OFFSET, &ldr) &&
                ldr != 0) {
                PLIST_ENTRY head = (PLIST_ENTRY)(ULONG_PTR)(ldr + WH_LDR_INLOAD_OFFSET);
                PLIST_ENTRY entry = head->Flink;
                SIZE_T     copied = 0;

                for (guard = 0; guard < WH_MAX_MODULES && entry != NULL && entry != head; ++guard) {
                    WH_LDR_ENTRY module;
                    PLIST_ENTRY  next = entry->Flink;
                    WCHAR        baseName[64];
                    SIZE_T       chars;

                    RtlZeroMemory(&module, sizeof(module));

                    if (WhCopyFromProcess(&module,
                                          (ULONG64)(ULONG_PTR)entry,
                                          (ULONG)sizeof(module),
                                          &copied) != WH_ST_OK ||
                        copied != sizeof(module)) {
                        break;
                    }

                    /* BaseDllName is an UNICODE_STRING inside the target. */
                    chars = module.BaseDllName.Length / sizeof(WCHAR);

                    if (chars > 0 &&
                        chars < ARRAYSIZE(baseName) &&
                        WhCopyFromProcess(baseName,
                                          (ULONG64)(ULONG_PTR)module.BaseDllName.Buffer,
                                          module.BaseDllName.Length,
                                          &copied) == WH_ST_OK &&
                        copied == module.BaseDllName.Length) {

                        baseName[chars] = L'\0';

                        {
                            UNICODE_STRING a;
                            UNICODE_STRING b;

                            RtlInitUnicodeString(&a, baseName);
                            RtlInitUnicodeString(&b, Name);

                            if (RtlEqualUnicodeString(&a, &b, TRUE)) {
                                found = TRUE;
                                break;
                            }
                        }

                    }

                    entry = next;
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        found = FALSE;
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    KeUnstackDetachProcess(&apcState);
    return found;
}


/*----------------------------------------------------------------------------
  Copies
----------------------------------------------------------------------------*/

/* Copy from a virtual address of the attached process into kernel memory.
   Never raises: MmCopyMemory reports problems through its NTSTATUS and the
   partial byte count. */
static ULONG
WhCopyFromProcess(
    _Out_writes_bytes_(Size) PVOID Destination,
    _In_ ULONG64 SourceAddress,
    _In_ ULONG   Size,
    _Out_ SIZE_T *BytesCopied)
{
    MM_COPY_ADDRESS source;
    NTSTATUS status;
    SIZE_T copied = 0;

    *BytesCopied = 0;

    source.VirtualAddress = (PVOID)(ULONG_PTR)SourceAddress;

    __try {
        status = MmCopyMemory(Destination,
                              source,
                              (SIZE_T)Size,
                              MM_COPY_MEMORY_VIRTUAL,
                              &copied);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        copied = 0;
    }

    if (copied > Size) {
        copied = Size;
    }

    *BytesCopied = copied;

    if (!NT_SUCCESS(status)) {
        return (copied > 0) ? WH_ST_PARTIAL : WH_ST_BAD_ADDRESS;
    }
    if (copied < Size) {
        return WH_ST_PARTIAL;
    }
    return WH_ST_OK;
}

/* Write into a virtual address of the attached process. Must run attached:
   ProbeForWrite below has to see the target address space, not the caller's. */
static ULONG
WhCopyToProcess(
    _In_ ULONG64 DestinationAddress,
    _In_reads_bytes_(Size) const VOID *Source,
    _In_ ULONG Size,
    _Out_ SIZE_T *BytesCopied)
{
    *BytesCopied = 0;

    __try {
        ProbeForWrite((PVOID)(ULONG_PTR)DestinationAddress, Size, 1);
        RtlCopyMemory((PVOID)(ULONG_PTR)DestinationAddress, Source, (SIZE_T)Size);
        *BytesCopied = Size;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        *BytesCopied = 0;
        return WH_ST_BAD_ADDRESS;
    }

    return WH_ST_OK;
}

/* Attach once, copy one range, detach. */
static ULONG
WhReadProcess(
    _In_opt_ PWH_FILE_CONTEXT Context,
    _Out_writes_bytes_(Size) PVOID Destination,
    _In_ ULONG64 SourceAddress,
    _In_ ULONG Size,
    _Out_ SIZE_T *BytesCopied)
{
    KAPC_STATE apcState;
    PEPROCESS process;
    ULONG status;
    BOOLEAN attached = FALSE;

    *BytesCopied = 0;

    /* A kernel address needs no process context: MmCopyMemory reads the
       kernel's own address space and attaching first would only make the
       lookup go through the target's page tables, where the address is not
       mapped. This is the branch that lets READ / READ_DIRECT /
       BATCH_READ / READ_MULTI reach ntoskrnl and driver images. */
    if (WhIsKernelAddress(SourceAddress)) {
        if (!WH_AT_SAFE_IRQL()) {
            return WH_ST_NO_PROCESS;
        }
        return WhCopyFromProcess(Destination, SourceAddress, Size, BytesCopied);
    }

    process = WhCurrentProcess(Context);
    if (process == NULL) {
        return WH_ST_NO_PROCESS;
    }
    if (!WH_AT_SAFE_IRQL()) {
        return WH_ST_NO_PROCESS;
    }

    __try {
        KeStackAttachProcess(process, &apcState);
        attached = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        attached = FALSE;
    }

    if (!attached) {
        return WH_ST_NO_PROCESS;
    }

    status = WhCopyFromProcess(Destination, SourceAddress, Size, BytesCopied);

    KeUnstackDetachProcess(&apcState);

    return status;
}

/*============================================================================
  SECOND GENERATION: protect / alloc / free / query / module / read_multi /
  unload.

  Two design decisions deserve a comment, because everything below depends on
  them.

  1) Why the Zw* calls run in a system worker thread.
     ZwAllocateVirtualMemory, ZwProtectVirtualMemory, ZwFreeVirtualMemory and
     ZwQueryVirtualMemory validate their pointer arguments with ProbeForWrite
     / ProbeForRead whenever the calling thread's PreviousMode is UserMode.
     We are entered from the client's own thread, so PreviousMode is UserMode;
     handing those APIs kernel stack addresses would raise an access violation
     inside the syscall instead of returning a status. A system worker thread
     has PreviousMode == KernelMode and can attach to the target process just
     as well, so the whole call is forwarded: allocate a work item, queue it,
     let it attach and call, wait for the event. Cost is one work item per
     operation - these are page-granularity operations, not per-field reads.

  2) Which process the operations apply to.
     PROTECT / ALLOC / FREE / QUERY always act on the process attached to the
     calling handle (ATTACH 0x22A800), never on the caller. MODULE takes an
     explicit pid and falls back to the attached process when pid == 0.

  Every one of them keeps the same rules as the read paths: only user
  addresses (addr <= MmHighestUserAddress), no zero, no addr+size overflow,
  bounds checked before anything is touched, and a WH_ST_* status in the
  reply instead of a bare failure.
============================================================================*/

#define WH_MAX_PROTECT_SIZE         (256u * 1024u * 1024u)
#define WH_MAX_ALLOC_SIZE           (256u * 1024u * 1024u)
#define WH_PROTECT_MASK             0x000007FFu   /* Win32 PAGE_* bits          */
#define WH_ALLOC_RESERVE_ONLY       0x00000001u   /* ALLOC flags bit 0 = MEM_RESERVE */
#define WH_FREE_DECOMMIT            0x00000001u   /* FREE  flags bit 0 = MEM_DECOMMIT */

/* READ_MULTI shares the 64-item cap with BATCH_READ but stays METHOD_BUFFERED
   (0x22A824 has method bits 0), so the I/O manager allocates max(in,out) from
   nonpaged pool: keep the total data size at 1 MiB. */
#define WH_MAX_MULTI_BYTES          (1u * 1024u * 1024u)
#define WH_MAX_MULTI_OUT            (WH_MAX_MULTI_BYTES + WH_HEADER_SIZE + \
                                     WH_MAX_BATCH_ITEMS * WH_BATCH_RESULT_SIZE)

/* x64 PEB layout: PEB.Ldr is at +0x18, PEB_LDR_DATA.InLoadOrderModuleList at
   +0x10, and both list links point at the start of LDR_DATA_TABLE_ENTRY.
   These are user-mode structures owned by ntdll, not kernel state. */

C_ASSERT(sizeof(WH_PROTECT_REQ) == 16);
C_ASSERT(sizeof(WH_ALLOC_REQ) == 16);
C_ASSERT(sizeof(WH_FREE_REQ) == 16);
C_ASSERT(sizeof(WH_MODULE_REQ) == 12);
C_ASSERT(sizeof(WH_QUERY_REQ) == 8);
C_ASSERT(sizeof(WH_MULTI_ITEM) == 16);
C_ASSERT(sizeof(WH_OP_RESULT) == 16);
C_ASSERT(sizeof(WH_MODULE_OUT) == 16);
C_ASSERT(sizeof(WH_QUERY_OUT) == 32);
C_ASSERT(sizeof(WH_CALL_REQ) == 48);
C_ASSERT(sizeof(WH_CALL_OUT) == 16);
C_ASSERT(sizeof(WH_APC_REQ) == 48);
C_ASSERT(sizeof(WH_DIAG_OUT) == 96);
C_ASSERT(sizeof(WH_DIAG_OUT) > WH_DIAG_OUT_LEGACY_SIZE);

/*----------------------------------------------------------------------------
  Small helpers
----------------------------------------------------------------------------*/

/* Address-only check: non-zero and inside the user part of the address space. */
static ULONG
WhValidateAddress(
    _In_ ULONG64 Address)
{
    ULONG64 limit = (ULONG64)(ULONG_PTR)MmHighestUserAddress;

    if (Address == 0) {
        return WH_ST_BAD_ADDRESS;
    }
    if (Address > limit) {
        return WH_ST_BAD_ADDRESS;
    }
    return WH_ST_OK;
}

static ULONG
WhStatusFromNt(
    _In_ NTSTATUS Status)
{
    if (NT_SUCCESS(Status)) {
        return WH_ST_OK;
    }
    if (Status == STATUS_NOT_FOUND) {
        return WH_ST_NOT_FOUND;
    }
    return WH_ST_FAILED;
}

/* FNV-1a, 32 bit, over lower-cased UTF-16 code units. For the ASCII names the
   loader uses this is byte-for-byte the classic FNV-1a of the lower-cased
   name: kernel32.dll -> 0xA3E6F6C3, ntdll.dll -> 0xA62A3B3B. */
static ULONG
WhHashModuleName(
    _In_reads_(Chars) const WCHAR *Name,
    _In_ ULONG Chars)
{
    ULONG hash = 2166136261u;
    ULONG index;

    for (index = 0; index < Chars; ++index) {
        ULONG ch = (ULONG)Name[index];

        if (ch >= (ULONG)L'A' && ch <= (ULONG)L'Z') {
            ch |= 0x20u;
        }
        hash ^= ch;
        hash *= 16777619u;
    }

    return hash;
}

/* Read 8 bytes of the attached process. Never raises: MmCopyMemory reports
   problems through its status. */
static BOOLEAN
WhReadPointer(
    _In_ ULONG64 Address,
    _Out_ PULONG64 Value)
{
    SIZE_T copied = 0;

    *Value = 0;

    if (WhValidateAddress(Address) != WH_ST_OK) {
        return FALSE;
    }
    if (WhCopyFromProcess(Value, Address, sizeof(ULONG64), &copied) != WH_ST_OK ||
        copied != sizeof(ULONG64)) {
        return FALSE;
    }
    return TRUE;
}

/*----------------------------------------------------------------------------
  MODULE: walk PEB->Ldr->InLoadOrderModuleList.

  NameHash != 0 -> compare the lower-cased BaseDllName hash,
  NameHash == 0 -> find the entry whose DllBase equals WantedBase (used to get
  the SizeOfImage of the main image reported by LOOKUP).

  The whole walk runs attached, every read goes through MmCopyMemory, and the
  loop is bounded in case the list is corrupt.
----------------------------------------------------------------------------*/

static BOOLEAN
WhWalkModules(
    _In_ PEPROCESS Process,
    _In_ ULONG NameHash,
    _In_ ULONG64 WantedBase,
    _Out_ PULONG64 BaseOut,
    _Out_ PULONG SizeOut)
{
    KAPC_STATE apcState;
    BOOLEAN    attached = FALSE;
    BOOLEAN    found = FALSE;
    ULONG64    peb;
    ULONG64    ldr;
    ULONG64    head;
    ULONG64    current;
    ULONG      iteration;

    *BaseOut = 0;
    *SizeOut = 0;

    if (Process == NULL || !WH_AT_SAFE_IRQL()) {
        return FALSE;
    }

    /* Lazy: the first MODULE request resolves PsGetProcessPeb. If the export
       is absent this returns NULL, the walk is skipped and the caller reports
       WH_ST_NOT_FOUND - never an AV. */
    peb = (ULONG64)(ULONG_PTR)WhGetProcessPebLazy(Process);
    if (WhValidateAddress(peb) != WH_ST_OK) {
        return FALSE;
    }

    __try {
        KeStackAttachProcess(Process, &apcState);
        attached = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        attached = FALSE;
    }

    if (!attached) {
        return FALSE;
    }

    if (WhReadPointer(peb + WH_PEB_LDR_OFFSET, &ldr) && ldr != 0) {
        head = ldr + WH_LDR_INLOAD_OFFSET;

        if (WhReadPointer(head, &current)) {
            for (iteration = 0; iteration < WH_MAX_MODULES; ++iteration) {
                WH_LDR_ENTRY entry;
                SIZE_T      copied = 0;
                ULONG64     next;

                if (current == 0 || current == head ||
                    WhValidateAddress(current) != WH_ST_OK) {
                    break;
                }
                if (WhCopyFromProcess(&entry, current, sizeof(entry), &copied) != WH_ST_OK ||
                    copied != sizeof(entry)) {
                    break;
                }

                next = (ULONG64)(ULONG_PTR)entry.InLoadOrderLinks.Flink;

                if (NameHash != 0) {
                    if (entry.BaseDllName.Buffer != NULL &&
                        entry.BaseDllName.Length != 0 &&
                        entry.BaseDllName.Length <= WH_MAX_MODULE_NAME_CHARS * sizeof(WCHAR)) {
                        WCHAR   name[WH_MAX_MODULE_NAME_CHARS];
                        ULONG   bytes = entry.BaseDllName.Length;
                        SIZE_T  nameCopied = 0;

                        if (WhCopyFromProcess(name,
                                              (ULONG64)(ULONG_PTR)entry.BaseDllName.Buffer,
                                              bytes,
                                              &nameCopied) == WH_ST_OK &&
                            nameCopied == bytes &&
                            WhHashModuleName(name, bytes / sizeof(WCHAR)) == NameHash) {
                            *BaseOut = (ULONG64)(ULONG_PTR)entry.DllBase;
                            *SizeOut = entry.SizeOfImage;
                            found = TRUE;
                            break;
                        }
                    }
                }
                else if ((ULONG64)(ULONG_PTR)entry.DllBase == WantedBase) {
                    *BaseOut = WantedBase;
                    *SizeOut = entry.SizeOfImage;
                    found = TRUE;
                    break;
                }

                current = next;
            }
        }
    }

    KeUnstackDetachProcess(&apcState);

    return found;
}

/*----------------------------------------------------------------------------
  System-thread forwarding for the zw* operations (see note 1 at the top of
  this section).
----------------------------------------------------------------------------*/

typedef enum _WH_SYSOP_KIND {
    WhSysOpNone = 0,
    WhSysOpProtect,
    WhSysOpAlloc,
    WhSysOpFree,
    WhSysOpQuery,
    WhSysOpCall,                           /* whole CALL sequence, own attach */
    WhSysOpApc                             /* whole APCCALL sequence, own attach */
} WH_SYSOP_KIND;

typedef struct _WH_CALL_PARAMS {        /* only used by WhSysOpCall          */
    ULONG64 FunctionAddress;
    ULONG64 Arg1;
    ULONG64 Arg2;
    ULONG64 Arg3;
    ULONG   WaitMs;                     /* 0 = do not wait                   */
    ULONG   CallFlags;                  /* WH_CALL_FLAG_*                    */
    ULONG   CallStatus;                 /* out: WH_ST_*                      */
    ULONG   Reserved;
    ULONG64 Result;                     /* out: RAX of the callee            */
} WH_CALL_PARAMS, *PWH_CALL_PARAMS;

typedef struct _WH_APC_PARAMS {         /* only used by WhSysOpApc           */
    ULONG64 StartAddress;               /* user routine                      */
    ULONG64 Arg1;                       /* NormalContext                     */
    ULONG64 Arg2;                       /* SystemArgument1                   */
    ULONG64 Arg3;                       /* SystemArgument2                   */
    ULONG   WaitMs;                     /* 0 = do not wait                   */
    ULONG   Flags;                      /* WH_APC_FLAG_*                     */
    ULONG   ThreadId;                   /* in: explicit tid, 0 = auto        */
    ULONG   CallStatus;                 /* out: WH_ST_*                      */
    ULONG64 ChosenThread;               /* out: tid the APC went to, 0 none  */
} WH_APC_PARAMS, *PWH_APC_PARAMS;

typedef struct _WH_SYSOP {
    KEVENT                   Done;
    PEPROCESS                Process;
    WH_SYSOP_KIND            Kind;
    ULONG64                  Address;       /* in: address / requested base   */
    ULONG64                  Size;
    ULONG                    Protect;
    ULONG                    Flags;         /* MEM_* allocation / free flags  */
    ULONG64                  OutValue;      /* out: old protect / new address */
    NTSTATUS                 NtStatus;
    MEMORY_BASIC_INFORMATION BasicInfo;
    /* Kept as a pointer on purpose: WH_SYSOP stays at its old size (0x80), so
       the per-IOCTL RtlZeroMemory(&sysop, sizeof(sysop)) below stays small
       enough for the compiler to inline. At 0xB8 it turned into a memset call,
       and ntoskrnl.lib's memset.obj drags in the linker's "load-time function
       select" thunk section (fothk) plus base relocations - a different
       section layout for the manual mapper, for no functional gain. The APCCALL
       parameters reuse the same pointer slot through this union, so the size
       does not change a second time. */
    union {
        PWH_CALL_PARAMS      Call;         /* WhSysOpCall only               */
        PWH_APC_PARAMS       Apc;          /* WhSysOpApc only                */
    } Op;
} WH_SYSOP, *PWH_SYSOP;

#define WH_CALL_BLOCK_SIZE          0x1000u  /* one page, code + data          */
#define WH_CALL_RESULT_OFFSET       0x100u   /* u64: callee's RAX              */
#define WH_CALL_DONE_OFFSET         0x108u   /* u32: WH_CALL_DONE_MAGIC        */
#define WH_CALL_DONE_MAGIC          0xDEADBEEFu

/* Offsets inside the 75-byte x64 trampoline (see WhCallStubTemplate). */
#define WH_CALL_STUB_OFF_FUNCTION   2u
#define WH_CALL_STUB_OFF_ARG1       12u
#define WH_CALL_STUB_OFF_ARG2       22u
#define WH_CALL_STUB_OFF_ARG3       32u
#define WH_CALL_STUB_OFF_RESULT     52u

/* PAGE_* executable bits, as reported by MemoryBasicInformation.Protect. */
#define WH_CALL_EXECUTE_MASK        (PAGE_EXECUTE | PAGE_EXECUTE_READ | \
                                     PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)

static VOID WhCallExecute(_Inout_ PWH_SYSOP SysOp, _Inout_ PWH_CALL_PARAMS Call);
static VOID WhApcExecute(_Inout_ PWH_SYSOP SysOp, _Inout_ PWH_APC_PARAMS Apc);

static VOID
WhSysOpWorker(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_opt_ PVOID Context)
{
    PWH_SYSOP sysop = (PWH_SYSOP)Context;
    KAPC_STATE apcState;
    BOOLEAN    attached = FALSE;

    UNREFERENCED_PARAMETER(DeviceObject);

    sysop->NtStatus = STATUS_UNSUCCESSFUL;

    /* CALL and APCCALL run their own attach/detach sequences (CALL has to wait
       for a thread between two attaches, APCCALL checks the entry point in the
       target before anything is queued), so they are not part of the
       single-attach switch below. Everything else keeps the original path
       unchanged. */
    if (sysop->Kind == WhSysOpCall) {
        if (sysop->Op.Call != NULL) {
            WhCallExecute(sysop, sysop->Op.Call);
        }
        KeSetEvent(&sysop->Done, IO_NO_INCREMENT, FALSE);
        return;
    }

    if (sysop->Kind == WhSysOpApc) {
        if (sysop->Op.Apc != NULL) {
            WhApcExecute(sysop, sysop->Op.Apc);
        }
        KeSetEvent(&sysop->Done, IO_NO_INCREMENT, FALSE);
        return;
    }

    __try {
        KeStackAttachProcess(sysop->Process, &apcState);
        attached = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        attached = FALSE;
    }

    if (attached) {
        /* A user-thread dispatch could only be damaged by a raise inside one
           of these calls; on a worker thread an unhandled raise would bug
           check the box, so it is converted into a status here. */
        __try {
            PVOID  base       = (PVOID)(ULONG_PTR)sysop->Address;
            SIZE_T regionSize = (SIZE_T)sysop->Size;
            ULONG  oldProtect = 0;

            switch (sysop->Kind) {
            case WhSysOpProtect:
                sysop->NtStatus = ZwProtectVirtualMemory(NtCurrentProcess(),
                                                         &base,
                                                         &regionSize,
                                                         sysop->Protect,
                                                         &oldProtect);
                sysop->OutValue = (ULONG64)oldProtect;
                break;

            case WhSysOpAlloc:
                sysop->NtStatus = ZwAllocateVirtualMemory(NtCurrentProcess(),
                                                          &base,
                                                          0,
                                                          &regionSize,
                                                          sysop->Flags,
                                                          sysop->Protect);
                sysop->OutValue = (ULONG64)(ULONG_PTR)base;
                break;

            case WhSysOpFree:
                sysop->NtStatus = ZwFreeVirtualMemory(NtCurrentProcess(),
                                                      &base,
                                                      &regionSize,
                                                      sysop->Flags);
                sysop->OutValue = 0;
                break;

            case WhSysOpQuery:
                sysop->NtStatus = ZwQueryVirtualMemory(NtCurrentProcess(),
                                                       base,
                                                       MemoryBasicInformation,
                                                       &sysop->BasicInfo,
                                                       sizeof(sysop->BasicInfo),
                                                       NULL);
                break;

            default:
                break;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            sysop->NtStatus = GetExceptionCode();
            if (NT_SUCCESS(sysop->NtStatus)) {
                sysop->NtStatus = STATUS_UNSUCCESSFUL;
            }
            sysop->OutValue = 0;
            InterlockedIncrement(&g_DbgSysOpFail);
            InterlockedExchange(&g_DbgLastException, (LONG)sysop->NtStatus);
        }

        KeUnstackDetachProcess(&apcState);
    }

    KeSetEvent(&sysop->Done, IO_NO_INCREMENT, FALSE);
}

/* Queue one operation on a system thread and wait for it. The sysop lives on
   the caller's stack and is valid until this returns.

   Everything here is failure-tolerant by construction:

     * no device object yet (a request that raced UNLOAD) -> a status;
     * raised IRQL -> a status;
     * IoAllocateWorkItem / IoQueueWorkItem failing or raising -> the event is
       never waited on, so the dispatch thread cannot hang forever on an
       operation that will never run.

   The work item is allocated per call, not at load time: DriverEntry allocates
   nothing and owns no kernel object that could be freed under it. */
static NTSTATUS
WhExecuteSystemOp(
    _Inout_ PWH_SYSOP SysOp)
{
    PIO_WORKITEM workItem = NULL;
    BOOLEAN      queued   = FALSE;

    SysOp->NtStatus = STATUS_UNSUCCESSFUL;

    if (SysOp->Process == NULL) {
        SysOp->NtStatus = STATUS_INVALID_PARAMETER;
        return SysOp->NtStatus;
    }
    if (g_DeviceObject == NULL || g_UnloadStarted != 0) {
        SysOp->NtStatus = STATUS_INVALID_DEVICE_STATE;
        return SysOp->NtStatus;
    }
    if (!WH_AT_SAFE_IRQL()) {
        SysOp->NtStatus = STATUS_INVALID_DEVICE_REQUEST;
        return SysOp->NtStatus;
    }

    __try {
        KeInitializeEvent(&SysOp->Done, NotificationEvent, FALSE);

        workItem = IoAllocateWorkItem(g_DeviceObject);
        if (workItem != NULL) {
            IoQueueWorkItem(workItem, WhSysOpWorker, DelayedWorkQueue, SysOp);
            queued = TRUE;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        queued = FALSE;
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    if (!queued) {
        InterlockedIncrement(&g_DbgWorkItemFail);
        if (workItem != NULL) {
            IoFreeWorkItem(workItem);
        }
        SysOp->NtStatus = STATUS_INSUFFICIENT_RESOURCES;
        return SysOp->NtStatus;
    }

    __try {
        KeWaitForSingleObject(&SysOp->Done, Executive, KernelMode, FALSE, NULL);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
        SysOp->NtStatus = STATUS_UNSUCCESSFUL;
    }

    IoFreeWorkItem(workItem);

    return SysOp->NtStatus;
}

/*----------------------------------------------------------------------------
  Small helpers the fifth revision needs, kept next to the copies they use.
----------------------------------------------------------------------------*/

/* KeQueryBootTimeValues is not in the 10.0.26100 ntoskrnl import library, so
   the boot stamp is gone (see WhSessionKey). Nothing to resolve here. */

/* KeAlertThread, declared here for the same reason KeInitializeApc is above:
   exported by ntoskrnl.exe and present in ntoskrnl.lib, absent from the
   10.0.26100 km headers. It only queues the "wake up" request on a thread that
   is in a wait; on any other thread it returns FALSE and does nothing. */
NTKERNELAPI BOOLEAN NTAPI KeAlertThread(
    _In_ PRKTHREAD Thread,
    _In_ KPROCESSOR_MODE AlertMode);


/* Snapshot of the current target process. The pointer is owned by the
   context; callers only use it while it is still referenced. */
static PEPROCESS
WhCurrentProcess(
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    if (Context == NULL || Context->Magic != WH_CTX_MAGIC) {
        return NULL;
    }
    return (PEPROCESS)InterlockedCompareExchangePointer(
               (PVOID volatile *)&Context->Process, NULL, NULL);
}

/*============================================================================
  CALL (0x22A870) - run one function inside the target process.

  Contract:

    In : {u32 pid; u32 flags; u64 functionAddress;
          u64 arg1; u64 arg2; u64 arg3; u32 waitMs; u32 0}          48 bytes
         pid == 0  -> the process attached to this handle (ATTACH 0x22A800)
         flags bit0 -> wait for the thread (waitMs, 0 = 5000 ms, cap 30000 ms)
                       and return the function's RAX
         flags bit1 -> "dedicated thread"; accepted, see the note below
    Out: {u32 status; u32 ntstatus; u64 result}                      16 bytes

  How the function is called:

    1. ObOpenObjectByPointer(EPROCESS, OBJ_KERNEL_HANDLE, PROCESS_ALL_ACCESS,
       *PsProcessType) -> a kernel handle to the target process.
    2. While attached to the target:
         a. ZwQueryVirtualMemory(functionAddress) - the address must be
            MEM_COMMIT with one of the PAGE_EXECUTE* bits, otherwise the call
            is refused before any code is written, so a typo fails at once
            instead of crashing the game with an AV inside our stub;
         b. ZwAllocateVirtualMemory(1 page, PAGE_EXECUTE_READWRITE);
         c. the 75-byte trampoline below is copied into it.
    3. RtlCreateUserThread(processHandle, ..., StartAddress = trampoline,
       Parameter = NULL). A real x64 user thread is created, so the target's
       DLLs get their thread-attach notifications and TLS is initialized the
       normal way.
    4. bit0: ZwWaitForSingleObject(thread, waitMs). On success the driver
       attaches again, reads the result slot (only when the completion marker
       is present) and frees the page.
    5. Both handles are closed with ZwClose on every path.

  The trampoline (argument registers per the x64 Windows calling convention;
  the thread start address is entered exactly like a call, i.e. rsp % 16 == 8,
  so "sub rsp, 28h" leaves rsp 16-byte aligned at "call rax" - 32 bytes of
  shadow space plus 8 bytes of alignment):

      mov rax, functionAddress
      mov rcx, arg1
      mov rdx, arg2
      mov r8,  arg3
      sub rsp, 28h
      call rax
      add rsp, 28h
      mov r10, resultAddress
      mov [r10], rax                       ; the function's return value
      mov dword ptr [r10+8], 0DEADBEEFh    ; "returned normally" marker
      xor eax, eax
      ret

  r10/r11 are volatile under the x64 ABI, so the result store needs no saved
  register and nothing the callee relies on is clobbered.

  Why a system worker thread:

  The driver is entered from the client's thread, so PreviousMode is UserMode.
  RtlCreateUserThread resolves its ProcessHandle through the handle table that
  PreviousMode selects; a handle opened with OBJ_KERNEL_HANDLE only resolves
  for a KernelMode caller. The whole sequence therefore runs on the same
  system worker (WhExecuteSystemOp) the Zw* operations already use, where
  PreviousMode is KernelMode and ZwAllocateVirtualMemory/ZwFreeVirtualMemory
  also get kernel-mode pointer validation. See note 1 at the top of the
  second-generation section.

  What is deliberately not here:

  * No APC into an existing thread. A user APC runs only when the target
    thread becomes alertable, cannot be waited for deterministically, and the
    trampoline page could not be freed without racing the thread's return -
    it would trade a guaranteed cleanup for an unpredictable crash window.
    flags bit1 is accepted, both values create a dedicated thread, and this is
    spelled out in DRIVER_NEW.md instead of being silently ignored.

  Risks owned by the caller: functionAddress may point at a function whose
  arguments are wrong for the target's current state; that crashes the game
  process (user mode), not the box. A process that exits between the pid
  lookup and the attach is narrowed down with PsGetProcessExitStatus in
  WhCallIoctl, but the window cannot be closed.
============================================================================*/

/* 75 bytes; the imm64 fields are patched from WH_CALL_STUB_OFF_*. */
static const UCHAR WhCallStubTemplate[] = {
    0x48, 0xB8,                                     /* mov rax, imm64        */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x48, 0xB9,                                     /* mov rcx, imm64        */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x48, 0xBA,                                     /* mov rdx, imm64        */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x49, 0xB8,                                     /* mov r8, imm64         */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xEC, 0x28,                         /* sub rsp, 28h          */
    0xFF, 0xD0,                                     /* call rax              */
    0x48, 0x83, 0xC4, 0x28,                         /* add rsp, 28h          */
    0x49, 0xBA,                                     /* mov r10, imm64        */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x49, 0x89, 0x02,                               /* mov [r10], rax        */
    0x41, 0xC7, 0x42, 0x08,                         /* mov dword [r10+8],    */
    0xEF, 0xBE, 0xAD, 0xDE,                         /*   0DEADBEEFh          */
    0x48, 0x33, 0xC0,                               /* xor rax, rax          */
    0xC3                                            /* ret                   */
};

C_ASSERT(sizeof(WhCallStubTemplate) == 75);
C_ASSERT(WH_CALL_STUB_OFF_RESULT + sizeof(ULONG64) <= sizeof(WhCallStubTemplate));
C_ASSERT(WH_CALL_RESULT_OFFSET + sizeof(ULONG64) <= WH_CALL_BLOCK_SIZE);
C_ASSERT(WH_CALL_DONE_OFFSET + sizeof(ULONG) <= WH_CALL_BLOCK_SIZE);
C_ASSERT(WH_CALL_RESULT_OFFSET >= sizeof(WhCallStubTemplate));

/* A process that is already exiting must not be attached to: KeStackAttachProcess
   on a torn-down address space is a known bug check. STATUS_PENDING means
   "still alive". This is a narrowing of the unavoidable race, not a fix. */
static BOOLEAN
WhCallProcessAlive(
    _In_ PEPROCESS Process)
{
    BOOLEAN alive = FALSE;

    if (Process == NULL) {
        return FALSE;
    }

    __try {
        alive = (PsGetProcessExitStatus(Process) == STATUS_PENDING);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        alive = FALSE;
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    return alive;
}

/* Attached to Process: read the result slot, then release the trampoline page.
   Returns WH_ST_OK only if the completion marker is there, i.e. the callee
   returned normally instead of faulting the thread. */
static ULONG
WhCallFinish(
    _In_ PEPROCESS Process,
    _In_ ULONG64 BlockAddress,
    _Out_ ULONG64 *Result,
    _Out_ PBOOLEAN Freed)
{
    KAPC_STATE apcState;
    BOOLEAN    attached = FALSE;
    BOOLEAN    freed = FALSE;
    ULONG      state = WH_ST_FAILED;
    ULONG      done = 0;
    SIZE_T     copied = 0;

    *Result = 0;
    *Freed  = FALSE;

    if (BlockAddress == 0) {
        return WH_ST_FAILED;
    }

    if (!WhCallProcessAlive(Process)) {
        return WH_ST_FAILED;
    }

    __try {
        KeStackAttachProcess(Process, &apcState);
        attached = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        attached = FALSE;
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    if (!attached) {
        return WH_ST_FAILED;
    }

    __try {
        if (WhCopyFromProcess(&done,
                              BlockAddress + WH_CALL_DONE_OFFSET,
                              (ULONG)sizeof(done),
                              &copied) == WH_ST_OK &&
            copied == sizeof(done) &&
            done == WH_CALL_DONE_MAGIC &&
            WhCopyFromProcess(Result,
                              BlockAddress + WH_CALL_RESULT_OFFSET,
                              (ULONG)sizeof(*Result),
                              &copied) == WH_ST_OK &&
            copied == sizeof(*Result)) {
            state = WH_ST_OK;
        }

        {
            PVOID  base       = (PVOID)(ULONG_PTR)BlockAddress;
            SIZE_T regionSize = 0;

            if (NT_SUCCESS(ZwFreeVirtualMemory(NtCurrentProcess(),
                                               &base,
                                               &regionSize,
                                               MEM_RELEASE))) {
                freed = TRUE;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    KeUnstackDetachProcess(&apcState);

    *Freed = freed;
    return state;
}

/* Failure path before a thread exists: just get the page out of the target. */
static BOOLEAN
WhCallRelease(
    _In_ PEPROCESS Process,
    _In_ ULONG64 BlockAddress)
{
    ULONG64 result = 0;
    BOOLEAN freed = FALSE;

    (VOID)WhCallFinish(Process, BlockAddress, &result, &freed);

    return freed;
}

/* The whole call sequence; runs on a system worker thread (see above). */
static VOID
WhCallExecute(
    _Inout_ PWH_SYSOP SysOp,
    _Inout_ PWH_CALL_PARAMS Call)
{
    KAPC_STATE    apcState;
    BOOLEAN       attached = FALSE;
    BOOLEAN       allocated = FALSE;
    BOOLEAN       waitForThread;
    HANDLE        processHandle = NULL;
    HANDLE        threadHandle = NULL;
    ULONG64       blockAddress = 0;
    ULONG64       result = 0;
    UCHAR         stub[sizeof(WhCallStubTemplate)];
    NTSTATUS      status = STATUS_UNSUCCESSFUL;
    NTSTATUS      waitStatus = STATUS_SUCCESS;
    LARGE_INTEGER timeout;
    CLIENT_ID     clientId;
    ULONG         callStatus = WH_ST_FAILED;

    SysOp->NtStatus  = STATUS_UNSUCCESSFUL;
    Call->CallStatus = WH_ST_FAILED;
    Call->Result     = 0;

    /* 1. Kernel handle to the target process. */
    __try {
        status = ObOpenObjectByPointer(SysOp->Process,
                                       OBJ_KERNEL_HANDLE,
                                       NULL,
                                       PROCESS_ALL_ACCESS,
                                       *PsProcessType,
                                       KernelMode,
                                       &processHandle);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        processHandle = NULL;
        InterlockedExchange(&g_DbgLastException, (LONG)status);
    }

    if (!NT_SUCCESS(status) || processHandle == NULL) {
        SysOp->NtStatus   = NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
        Call->CallStatus = WH_ST_FAILED;
        return;
    }

    /* 2. Validate the entry point, allocate the page, write the trampoline. */
    if (!WhCallProcessAlive(SysOp->Process)) {
        SysOp->NtStatus  = STATUS_PROCESS_IS_TERMINATING;
        Call->CallStatus = WH_ST_NO_PROCESS;
        ZwClose(processHandle);
        return;
    }

    __try {
        KeStackAttachProcess(SysOp->Process, &apcState);
        attached = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        attached = FALSE;
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    if (!attached) {
        SysOp->NtStatus   = STATUS_UNSUCCESSFUL;
        Call->CallStatus = WH_ST_FAILED;
        ZwClose(processHandle);
        return;
    }

    __try {
        MEMORY_BASIC_INFORMATION basicInfo;

        RtlZeroMemory(&basicInfo, sizeof(basicInfo));

        status = ZwQueryVirtualMemory(NtCurrentProcess(),
                                      (PVOID)(ULONG_PTR)Call->FunctionAddress,
                                      MemoryBasicInformation,
                                      &basicInfo,
                                      sizeof(basicInfo),
                                      NULL);

        if (NT_SUCCESS(status)) {
            if (basicInfo.State != MEM_COMMIT ||
                (basicInfo.Protect & WH_CALL_EXECUTE_MASK) == 0 ||
                (basicInfo.Protect & PAGE_GUARD) != 0) {
                status = STATUS_INVALID_ADDRESS;
            }
        }

        if (NT_SUCCESS(status)) {
            PVOID  base = NULL;
            SIZE_T regionSize = WH_CALL_BLOCK_SIZE;

            status = ZwAllocateVirtualMemory(NtCurrentProcess(),
                                             &base,
                                             0,
                                             &regionSize,
                                             MEM_COMMIT | MEM_RESERVE,
                                             PAGE_EXECUTE_READWRITE);

            if (NT_SUCCESS(status) && base != NULL) {
                allocated = TRUE;
                blockAddress = (ULONG64)(ULONG_PTR)base;

                RtlCopyMemory(stub, WhCallStubTemplate, sizeof(stub));
                *(ULONG64 *)(stub + WH_CALL_STUB_OFF_FUNCTION) = Call->FunctionAddress;
                *(ULONG64 *)(stub + WH_CALL_STUB_OFF_ARG1)     = Call->Arg1;
                *(ULONG64 *)(stub + WH_CALL_STUB_OFF_ARG2)     = Call->Arg2;
                *(ULONG64 *)(stub + WH_CALL_STUB_OFF_ARG3)     = Call->Arg3;
                *(ULONG64 *)(stub + WH_CALL_STUB_OFF_RESULT)   =
                    blockAddress + WH_CALL_RESULT_OFFSET;

                ProbeForWrite(base, sizeof(stub), 1);
                RtlCopyMemory(base, stub, sizeof(stub));
            }
            else if (NT_SUCCESS(status)) {
                status = STATUS_UNSUCCESSFUL;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        InterlockedExchange(&g_DbgLastException, (LONG)status);
    }

    KeUnstackDetachProcess(&apcState);

    if (!NT_SUCCESS(status) || !allocated) {
        if (allocated) {
            if (!WhCallRelease(SysOp->Process, blockAddress)) {
                InterlockedIncrement(&g_DbgCallKept);
            }
        }
        SysOp->NtStatus   = NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
        Call->CallStatus = WH_ST_FAILED;
        ZwClose(processHandle);
        return;
    }

    /* 3. A real user thread in the target, starting at the trampoline. */
    RtlZeroMemory(&clientId, sizeof(clientId));

    __try {
        status = RtlCreateUserThread(processHandle,
                                     NULL,
                                     FALSE,
                                     0,
                                     0,
                                     0,
                                     (PWH_THREAD_START_ROUTINE)(ULONG_PTR)blockAddress,
                                     NULL,
                                     &threadHandle,
                                     &clientId);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        threadHandle = NULL;
        InterlockedExchange(&g_DbgLastException, (LONG)status);
    }

    if (!NT_SUCCESS(status) || threadHandle == NULL) {
        if (threadHandle != NULL) {
            ZwClose(threadHandle);
        }
        if (!WhCallRelease(SysOp->Process, blockAddress)) {
            InterlockedIncrement(&g_DbgCallKept);
        }
        SysOp->NtStatus   = NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
        Call->CallStatus = WH_ST_FAILED;
        ZwClose(processHandle);
        return;
    }

    /* 4. Wait (or not) and finish. */
    waitForThread = (Call->WaitMs != 0);

    if (waitForThread) {
        timeout.QuadPart = -(LONGLONG)Call->WaitMs * 10000;

        __try {
            waitStatus = ZwWaitForSingleObject(threadHandle, FALSE, &timeout);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            waitStatus = GetExceptionCode();
            InterlockedExchange(&g_DbgLastException, (LONG)waitStatus);
        }

        if (waitStatus == STATUS_TIMEOUT) {
            /* Still inside our page: unmapping it now would remove code under
               a running thread. Keep the page, report the timeout. */
            callStatus = WH_ST_TIMEOUT;
            SysOp->NtStatus = STATUS_TIMEOUT;
            InterlockedIncrement(&g_DbgCallKept);
        }
        else if (!NT_SUCCESS(waitStatus)) {
            callStatus = WH_ST_FAILED;
            SysOp->NtStatus = waitStatus;
            InterlockedIncrement(&g_DbgCallKept);
        }
        else {
            BOOLEAN freed = FALSE;

            callStatus = WhCallFinish(SysOp->Process,
                                      blockAddress,
                                      &result,
                                      &freed);

            SysOp->NtStatus = (callStatus == WH_ST_OK)
                                  ? STATUS_SUCCESS
                                  : STATUS_UNSUCCESSFUL;

            if (!freed) {
                InterlockedIncrement(&g_DbgCallKept);
            }
        }
    }
    else {
        /* Fire-and-forget: the thread is still running and the page must stay
           mapped. Deliberate, counted leak (see the block comment). */
        callStatus = WH_ST_PENDING;
        SysOp->NtStatus = STATUS_PENDING;
        InterlockedIncrement(&g_DbgCallKept);
    }

    /* 5. Handles. Closing the thread handle does not stop the thread. */
    __try {
        ZwClose(threadHandle);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    __try {
        ZwClose(processHandle);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    if (callStatus == WH_ST_OK) {
        InterlockedIncrement(&g_DbgCallOk);
    }
    else {
        InterlockedIncrement(&g_DbgCallFail);
    }

    Call->CallStatus = callStatus;
    Call->Result     = result;
}

/*----------------------------------------------------------------------------
  CALL (0x22A870)
  In : {u32 pid; u32 flags; u64 functionAddress;
        u64 arg1; u64 arg2; u64 arg3; u32 waitMs; u32 0}            48 bytes
  Out: {u32 status; u32 ntstatus; u64 result}                        16 bytes
----------------------------------------------------------------------------*/

static NTSTATUS
WhCallIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG        inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG        outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID        buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_CALL_REQ  request;
    WH_CALL_OUT  result;
    WH_SYSOP     sysop;
    WH_CALL_PARAMS call;
    PEPROCESS    process = NULL;
    BOOLEAN      owned = FALSE;
    NTSTATUS     ntStatus = STATUS_SUCCESS;
    ULONG        status;
    ULONG        waitMs = 0;
    ULONG64      limit = (ULONG64)(ULONG_PTR)MmHighestUserAddress;

    if (buffer == NULL || inputLength != sizeof(request)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < sizeof(result)) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    RtlZeroMemory(&result, sizeof(result));

    if ((request.Flags & ~WH_CALL_FLAG_MASK) != 0 || request.Reserved != 0) {
        status = WH_ST_INVALID_ARGUMENT;
    }
    else if (request.FunctionAddress == 0 || request.FunctionAddress > limit) {
        status = WH_ST_BAD_ADDRESS;
    }
    else {
        status = WH_ST_OK;

        if ((request.Flags & WH_CALL_FLAG_WAIT) != 0) {
            waitMs = request.WaitMs;

            if (waitMs == 0) {
                waitMs = WH_CALL_DEFAULT_WAIT_MS;
            }
            if (waitMs > WH_MAX_CALL_WAIT_MS) {
                waitMs = WH_MAX_CALL_WAIT_MS;
            }
        }
    }

    if (request.ProcessId == 0) {
        process = WhCurrentProcess(Context);

        /* Keep the snapshot valid for the whole call, including the wait:
           without this, a concurrent DETACH could drop the context's
           reference while the worker is still attached or waiting. */
        if (process != NULL) {
            __try {
                ntStatus = ObReferenceObjectByPointer(process,
                                                      0,
                                                      *PsProcessType,
                                                      KernelMode);
                if (NT_SUCCESS(ntStatus)) {
                    owned = TRUE;
                }
                else {
                    process = NULL;
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {
                process = NULL;
                owned = FALSE;
                InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
            }
        }
    }
    else {
        ntStatus = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)request.ProcessId,
                                              &process);
        if (!NT_SUCCESS(ntStatus)) {
            process = NULL;
            result.NtStatus = (ULONG)ntStatus;
        }
        else {
            owned = TRUE;
        }
    }

    if (status == WH_ST_OK) {
        if (process == NULL) {
            status = WH_ST_NO_PROCESS;
        }
        else if (!WhCallProcessAlive(process)) {
            status = WH_ST_NO_PROCESS;
        }
    }

    if (status == WH_ST_OK) {
        RtlZeroMemory(&sysop, sizeof(sysop));
        RtlZeroMemory(&call, sizeof(call));

        sysop.Process         = process;
        sysop.Kind            = WhSysOpCall;
        sysop.Op.Call         = &call;

        call.FunctionAddress = request.FunctionAddress;
        call.Arg1            = request.Arg1;
        call.Arg2            = request.Arg2;
        call.Arg3            = request.Arg3;
        call.WaitMs          = waitMs;
        call.CallFlags       = request.Flags;

        (VOID)WhExecuteSystemOp(&sysop);

        status = (call.CallStatus != 0)
                     ? call.CallStatus
                     : WhStatusFromNt(sysop.NtStatus);

        result.NtStatus = (ULONG)sysop.NtStatus;
        result.Result   = call.Result;
    }
    else if (result.NtStatus == 0) {
        result.NtStatus = (ULONG)((status == WH_ST_BAD_ADDRESS)
                                      ? STATUS_INVALID_ADDRESS
                                      : STATUS_INVALID_PARAMETER);
    }

    if (owned) {
        ObDereferenceObject(process);
    }

    result.Status = status;
    RtlCopyMemory(buffer, &result, sizeof(result));

    return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
}

/*============================================================================
  APCCALL (0x22A878) - run code in an EXISTING thread of the target process.

  CALL (0x22A870) creates a new user thread with RtlCreateUserThread. Inside
  the anti-cheat protected game process that call is refused (status 6,
  ntstatus 0xC0000001) and the game dies, so a different execution engine is
  needed. A user-mode APC is delivered by the kernel into a thread that already
  exists: nothing is created, nothing is opened, no page is written by the
  driver. The price is that a user APC runs only when the target thread enters
  an alertable wait, so the moment of execution is not under our control.

  Contract:

    In : {u32 pid; u32 flags; u64 startAddress;
          u64 arg1; u64 arg2; u64 arg3; u32 waitMs; u32 tid}        48 bytes
         pid == 0  -> the process attached to this handle (ATTACH 0x22A800)
         flags bit0 -> the IOCTL waits until the APC is dispatched to user mode
                       (waitMs, 0 = 5000 ms, cap 30000 ms)
         flags bit1 -> reserved, must be 0; other bits are an error
         tid       -> queue to that thread id (it must belong to the target
                      process); 0 = the driver picks one, see below
    Out: {u32 status; u32 ntstatus; u64 tid}                         16 bytes
         tid = the thread the APC was actually queued to, 0 on failure

  Thread selection when tid == 0:

    ZwQuerySystemInformation(SystemProcessInformation) gives the process's
    thread list and each thread's KTHREAD state. Terminated threads and tid 0
    are skipped, then:
       pass 0: the first thread in state Waiting - the only state in which a
               user APC can be delivered immediately;
       pass 1: the first remaining non-terminated thread (Running, Ready,
               Standby, Transition, ...) as a fallback.
    The list is a snapshot, so the thread may die before it is looked up:
    up to 16 candidates are tried with PsLookupThreadByThreadId, and
    PsGetThreadProcess proves the thread belongs to the target process (a tid
    from another process would put the APC into the wrong address space).

  How it works (the whole sequence runs on a system worker thread, because
  ZwQuerySystemInformation probes its output buffer according to PreviousMode -
  the same reason the Zw* operations are forwarded; see note 1 above):

    1. the target process is resolved exactly like CALL (pid or attached) and
       kept referenced for the duration;
    2. attach -> ZwQueryVirtualMemory(startAddress): the address must be
       MEM_COMMIT, executable and not PAGE_GUARD. A user APC dispatched to an
       unmapped page raises a user-mode exception in the game thread - i.e. it
       kills the game - and one attach removes that failure mode;
    3. the thread is selected (above) and referenced;
    4. the APC record (KAPC + KEVENT + refcount, nonpaged pool) is built:

         KeInitializeApc(&record->Apc, thread, OriginalApcEnvironment,
                         WhApcKernelRoutine,    - APC-level cleanup
                         WhApcRundownRoutine,   - thread died: same cleanup
                         (PKNORMAL_ROUTINE)startAddress,
                         UserMode,
                         (PVOID)arg1);          - rcx of the user routine

         KeInsertQueueApc(&record->Apc, (PVOID)arg2, (PVOID)arg3, 0);
                                                - rdx, r8

       A user APC is invoked as NormalRoutine(NormalContext, SystemArgument1,
       SystemArgument2), i.e. (arg1, arg2, arg3) land in rcx/rdx/r8 - the same
       convention as CALL, so the same trampoline can be prepared by the
       client for both. The user routine returns through NtContinue, not to the
       driver, so its RAX is NOT visible: the code has to publish its result
       where the caller can read it (READ / READ_MULTI);
    5. references: one belongs to the queued APC, one more to the waiting
       IOCTL. WhApcKernelRoutine / WhApcRundownRoutine release the APC one
       after KeSetEvent, the waiter releases its own after the wait, and only
       the last release frees the record. That is why the IOCTL never frees a
       queued APC: on timeout the kernel routine frees it later, and a waiter
       cannot free memory a kernel routine is still touching.

  Status:

    WH_ST_OK (0)           bit0 set and the APC reached user mode
                           (KernelRoutine ran: the thread became alertable);
    WH_ST_PENDING (9)      queued but not dispatched: bit0 clear, or the wait
                           timed out. The record stays owned by the kernel;
    WH_ST_FAILED (6)       KeInsertQueueApc refused (thread exiting), record
                           allocation failed, or the thread died with the APC
                           still queued (RundownRoutine);
    WH_ST_NO_PROCESS (3)   pid not found / process exiting / explicit thread
                           gone;
    WH_ST_NOT_FOUND (5)    no thread passed the state filter;
    WH_ST_BAD_ADDRESS (2)  startAddress is 0, a kernel address, not committed
                           or not executable in the target;
    WH_ST_INVALID_ARGUMENT (7) bad flags, or tid belongs to another process.

  Risks (documented, not hidden):

    * a user APC is delivered only when the thread becomes alertable. A thread
      that never waits alertably keeps the APC queued until it exits (then the
      rundown routine frees the record). The reply says PENDING;
    * the code that runs is the caller's. A wrong address or wrong arguments
      crash the GAME process (user mode), never the box, but the driver cannot
      know the called method's contract;
    * CET/CFG with IBT: the user routine is reached through an indirect call,
      so on an IBT-enabled process the stub must start with ENDBR64
      (F3 0F 1E FA). The driver cannot check that;
    * queueing an APC into a protected process is still a hostile action from
      the anti-cheat's point of view; detection risk is the caller's decision.
============================================================================*/

#define WH_APC_RECORD_TAG           'RCPA'   /* KAPC record                  */
#define WH_APC_SYSINFO_TAG          'ICPA'   /* SystemProcessInformation buf */

#define WH_SYSTEM_PROCESS_INFORMATION_CLASS 5u

/* KTHREAD_STATE values as reported in SYSTEM_THREAD_INFORMATION.ThreadState. */
#define WH_THREAD_INITIALIZED       0u
#define WH_THREAD_READY             1u
#define WH_THREAD_RUNNING           2u
#define WH_THREAD_STANDBY           3u
#define WH_THREAD_TERMINATED        4u
#define WH_THREAD_WAITING           5u
#define WH_THREAD_TRANSITION        6u
#define WH_THREAD_DEFERRED_READY    7u
#define WH_THREAD_GATE_WAIT         8u

#define WH_APC_MAX_CANDIDATES       16u
#define WH_APC_SYSINFO_INITIAL      (64u * 1024u)
#define WH_APC_SYSINFO_MAX          (8u * 1024u * 1024u)
#define WH_APC_SYSINFO_TRIES        5u

/* SYSTEM_PROCESS_INFORMATION / SYSTEM_THREAD_INFORMATION as winternl.h defines
   them (the km headers do not declare them). Only the fields the driver reads
   are relied upon, but the whole layout is pinned with C_ASSERTs below: a
   silent layout drift would turn the thread list walk into garbage offsets. */
typedef struct _WH_SYSTEM_THREAD_INFORMATION {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG         WaitTime;
    PVOID         StartAddress;
    CLIENT_ID     ClientId;
    KPRIORITY     Priority;
    LONG          BasePriority;
    ULONG         ContextSwitches;
    ULONG         ThreadState;
    KWAIT_REASON  WaitReason;
} WH_SYSTEM_THREAD_INFORMATION, *PWH_SYSTEM_THREAD_INFORMATION;

typedef struct _WH_SYSTEM_PROCESS_INFORMATION {
    ULONG                        NextEntryOffset;
    ULONG                        NumberOfThreads;
    LARGE_INTEGER                WorkingSetPrivateSize;
    ULONG                        HardFaultCount;
    ULONG                        NumberOfThreadsHighWatermark;
    ULONGLONG                    CycleTime;
    LARGE_INTEGER                CreateTime;
    LARGE_INTEGER                UserTime;
    LARGE_INTEGER                KernelTime;
    UNICODE_STRING               ImageName;
    KPRIORITY                    BasePriority;
    HANDLE                       UniqueProcessId;
    HANDLE                       InheritedFromUniqueProcessId;
    ULONG                        HandleCount;
    ULONG                        SessionId;
    ULONG_PTR                    UniqueProcessKey;
    SIZE_T                       PeakVirtualSize;
    SIZE_T                       VirtualSize;
    ULONG                        PageFaultCount;
    SIZE_T                       PeakWorkingSetSize;
    SIZE_T                       WorkingSetSize;
    SIZE_T                       QuotaPeakPagedPoolUsage;
    SIZE_T                       QuotaPagedPoolUsage;
    SIZE_T                       QuotaPeakNonPagedPoolUsage;
    SIZE_T                       QuotaNonPagedPoolUsage;
    SIZE_T                       PagefileUsage;
    SIZE_T                       PeakPagefileUsage;
    SIZE_T                       PrivatePageCount;
    LARGE_INTEGER                ReadOperationCount;
    LARGE_INTEGER                WriteOperationCount;
    LARGE_INTEGER                OtherOperationCount;
    LARGE_INTEGER                ReadTransferCount;
    LARGE_INTEGER                WriteTransferCount;
    LARGE_INTEGER                OtherTransferCount;
    WH_SYSTEM_THREAD_INFORMATION Threads[1];
} WH_SYSTEM_PROCESS_INFORMATION, *PWH_SYSTEM_PROCESS_INFORMATION;

C_ASSERT(FIELD_OFFSET(WH_SYSTEM_PROCESS_INFORMATION, NumberOfThreads) == 0x04);
C_ASSERT(FIELD_OFFSET(WH_SYSTEM_PROCESS_INFORMATION, UniqueProcessId) == 0x50);
C_ASSERT(FIELD_OFFSET(WH_SYSTEM_PROCESS_INFORMATION, Threads) == 0x100);
C_ASSERT(sizeof(WH_SYSTEM_THREAD_INFORMATION) == 0x50);





/* Default target: the game. EAC's own protection sits on its own process and
   on the game process; pointing our filter at the game by name means OBREG
   works before anybody calls ATTACH, which is the case that matters when the
   loader starts the core first and the game afterwards. Called from the OBREG
   IOCTL: the body walk is bounded and read-only. */
static PEPROCESS
WhFindProcessByName(
    _In_ PCWSTR ImageName)
{
    ULONG      pid = 0;
    ULONG      guard;

    for (guard = 0; guard < 4; ++guard) {
        if (!WhFindProcessIdByName(ImageName, &pid)) {
            return NULL;
        }

        {
            PEPROCESS process = NULL;

            if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &process))) {
                /* it died between the walk and the lookup: look again */
                pid = 0;
                continue;
            }

            return process;
        }
    }

    return NULL;
}

/* Walk SystemProcessInformation for an ImageName match. Runs at
   PASSIVE_LEVEL; the buffer is probed by the kernel against the caller - the
   caller here is the driver itself, on its own thread, so the query is made
   with a kernel buffer and no user address is involved. */
static BOOLEAN
WhFindProcessIdByName(
    _In_ PCWSTR ImageName,
    _Out_ PULONG Pid)
{
    PVOID    buffer = NULL;
    ULONG    size = 0x10000u;
    ULONG    needed = 0;
    NTSTATUS status;
    ULONG    attempt;
    BOOLEAN  found = FALSE;

    *Pid = 0;

    for (attempt = 0; attempt < 4; ++attempt) {
        buffer = ExAllocatePoolWithTag(NonPagedPool, size, WH_POOL_TAG);

        if (buffer == NULL) {
            return FALSE;
        }

        status = ZwQuerySystemInformation(5 /* SystemProcessInformation */,
                                          buffer,
                                          size,
                                          &needed);

        if (NT_SUCCESS(status)) {
            break;
        }

        ExFreePoolWithTag(buffer, WH_POOL_TAG);
        buffer = NULL;

        if (status != STATUS_INFO_LENGTH_MISMATCH && status != STATUS_BUFFER_TOO_SMALL) {
            return FALSE;
        }

        size = (needed != 0) ? needed + 0x1000u : size * 2u;

        if (size > 0x1000000u) {
            return FALSE;
        }
    }

    if (buffer == NULL) {
        return FALSE;
    }

    __try {
        ULONG offset = 0;

        for (;;) {
            PWH_SYSTEM_PROCESS_INFORMATION entry =
                (PWH_SYSTEM_PROCESS_INFORMATION)((PUCHAR)buffer + offset);
            SIZE_T chars = entry->ImageName.Length / sizeof(WCHAR);

            if (chars > 0 && chars <= 64 && entry->ImageName.Buffer != NULL) {
                WCHAR  name[65];
                SIZE_T i;

                for (i = 0; i < chars; ++i) {
                    name[i] = entry->ImageName.Buffer[i];
                }
                name[chars] = L'\0';

                {
                    UNICODE_STRING a;
                    UNICODE_STRING b;

                    RtlInitUnicodeString(&a, name);
                    RtlInitUnicodeString(&b, ImageName);

                    if (RtlEqualUnicodeString(&a, &b, TRUE)) {
                        *Pid = (ULONG)(ULONG_PTR)entry->UniqueProcessId;
                        found = TRUE;
                        break;
                    }
                }
            }

            if (entry->NextEntryOffset == 0) {
                break;
            }

            offset += entry->NextEntryOffset;

            if (offset >= size) {
                break;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        found = FALSE;
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    ExFreePoolWithTag(buffer, WH_POOL_TAG);
    return found;
}

/* One queued APC plus the lifetime bookkeeping described above. */
typedef struct _WH_APC_RECORD {
    KAPC           Apc;
    PETHREAD       Thread;      /* referenced until the record is freed */
    KEVENT         Done;        /* set by the kernel / rundown routines */
    volatile LONG  Refs;        /* 1 = APC ownership, +1 while waiting  */
    volatile LONG  Delivered;   /* 1 = KernelRoutine ran (dispatched)   */
    volatile LONG  Rundown;     /* 1 = thread died with the APC queued  */
} WH_APC_RECORD, *PWH_APC_RECORD;

/* The KAPC layout the kernel uses, pinned against the wdm.h definition: the
   real KeInitializeApc writes exactly these offsets (checked by
   static_check_call.py). If a header change ever moves them, the build stops
   here instead of the driver queueing an APC with garbage routine pointers. */
C_ASSERT(sizeof(KAPC) == 0x58);
C_ASSERT(FIELD_OFFSET(KAPC, Thread) == 0x08);
C_ASSERT(FIELD_OFFSET(KAPC, NormalContext) == 0x38);
C_ASSERT(FIELD_OFFSET(KAPC, SystemArgument1) == 0x40);
C_ASSERT(FIELD_OFFSET(KAPC, SystemArgument2) == 0x48);
C_ASSERT(FIELD_OFFSET(KAPC, ApcStateIndex) == 0x50);
C_ASSERT(FIELD_OFFSET(KAPC, ApcMode) == 0x51);
C_ASSERT(FIELD_OFFSET(KAPC, Inserted) == 0x52);

/* Release one reference; free the record only when the last one goes away.
   Called at APC_LEVEL from the kernel routine and at PASSIVE_LEVEL from the
   worker, so it uses only Interlocked + ExFreePoolWithTag + ObDereferenceObject,
   all legal at APC_LEVEL. */
static VOID
WhApcRecordPut(
    _In_ PWH_APC_RECORD Record)
{
    if (InterlockedDecrement(&Record->Refs) != 0) {
        return;
    }

    if (Record->Thread != NULL) {
        ObDereferenceObject(Record->Thread);
    }

    ExFreePoolWithTag(Record, WH_APC_RECORD_TAG);
}

/* Runs in the target thread at APC_LEVEL, immediately before the user routine
   is dispatched. `NormalRoutine` is the routine about to be entered; it is
   non-NULL for the APCs this driver queues. */
static VOID
WhApcKernelRoutine(
    _In_ PKAPC Apc,
    _Inout_ PKNORMAL_ROUTINE *NormalRoutine,
    _Inout_ PVOID *NormalContext,
    _Inout_ PVOID *SystemArgument1,
    _Inout_ PVOID *SystemArgument2)
{
    PWH_APC_RECORD record = CONTAINING_RECORD(Apc, WH_APC_RECORD, Apc);

    UNREFERENCED_PARAMETER(NormalContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);

    if (NormalRoutine != NULL && *NormalRoutine != NULL) {
        InterlockedExchange(&record->Delivered, 1);
    }

    KeSetEvent(&record->Done, IO_NO_INCREMENT, FALSE);
    WhApcRecordPut(record);
}

/* The thread exited before the APC was dispatched: the normal routine will
   never run, so this is the only owner left to release the record. */
static VOID
WhApcRundownRoutine(
    _In_ PKAPC Apc)
{
    PWH_APC_RECORD record = CONTAINING_RECORD(Apc, WH_APC_RECORD, Apc);

    InterlockedExchange(&record->Rundown, 1);
    KeSetEvent(&record->Done, IO_NO_INCREMENT, FALSE);
    WhApcRecordPut(record);
}

/* startAddress must be committed, executable code in the target: a user APC
   that lands on an unmapped page raises an unhandled user-mode exception in
   the game thread. Runs on the worker (PreviousMode == KernelMode), so
   ZwQueryVirtualMemory accepts the kernel stack buffer. */
static ULONG
WhApcCheckEntry(
    _In_ PEPROCESS Process,
    _In_ ULONG64 StartAddress,
    _Out_ NTSTATUS *NtStatus)
{
    KAPC_STATE apcState;
    BOOLEAN    attached = FALSE;
    NTSTATUS   status = STATUS_UNSUCCESSFUL;
    ULONG      result = WH_ST_FAILED;

    *NtStatus = STATUS_UNSUCCESSFUL;

    __try {
        KeStackAttachProcess(Process, &apcState);
        attached = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        attached = FALSE;
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    if (!attached) {
        return WH_ST_FAILED;
    }

    __try {
        MEMORY_BASIC_INFORMATION basicInfo;

        RtlZeroMemory(&basicInfo, sizeof(basicInfo));

        status = ZwQueryVirtualMemory(NtCurrentProcess(),
                                      (PVOID)(ULONG_PTR)StartAddress,
                                      MemoryBasicInformation,
                                      &basicInfo,
                                      sizeof(basicInfo),
                                      NULL);

        if (NT_SUCCESS(status)) {
            if (basicInfo.State != MEM_COMMIT ||
                (basicInfo.Protect & WH_CALL_EXECUTE_MASK) == 0 ||
                (basicInfo.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) {
                status = STATUS_INVALID_ADDRESS;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        InterlockedExchange(&g_DbgLastException, (LONG)status);
    }

    KeUnstackDetachProcess(&apcState);

    if (NT_SUCCESS(status)) {
        result = WH_ST_OK;
    }

    *NtStatus = status;
    return result;
}

/* Fill ThreadIds with candidate thread ids of Process: every Waiting thread
   first, then every other non-terminated one, in list order, at most Capacity.
   Returns the number of candidates (0 = process gone or no usable thread). */
static ULONG
WhApcCollectThreads(
    _In_ PEPROCESS Process,
    _Out_writes_(Capacity) ULONG *ThreadIds,
    _In_ ULONG Capacity)
{
    PVOID    buffer = NULL;
    ULONG    size = WH_APC_SYSINFO_INITIAL;
    ULONG    needed = 0;
    ULONG    pid = (ULONG)(ULONG_PTR)PsGetProcessId(Process);
    ULONG    attempt;
    ULONG    found = 0;
    NTSTATUS status = STATUS_UNSUCCESSFUL;

    for (attempt = 0; attempt < WH_APC_SYSINFO_TRIES; ++attempt) {
        ULONG grow;

        buffer = ExAllocatePoolWithTag(NonPagedPool, size, WH_APC_SYSINFO_TAG);
        if (buffer == NULL) {
            return 0;
        }

        needed = 0;
        status = ZwQuerySystemInformation(WH_SYSTEM_PROCESS_INFORMATION_CLASS,
                                          buffer,
                                          size,
                                          &needed);

        if (status != STATUS_INFO_LENGTH_MISMATCH) {
            break;
        }

        ExFreePoolWithTag(buffer, WH_APC_SYSINFO_TAG);
        buffer = NULL;

        grow = (needed > size) ? needed + 0x1000 : size * 2;

        if (grow > WH_APC_SYSINFO_MAX) {
            grow = WH_APC_SYSINFO_MAX;
        }
        if (grow <= size) {
            return 0;
        }

        size = grow;
    }

    if (!NT_SUCCESS(status) || buffer == NULL) {
        if (buffer != NULL) {
            ExFreePoolWithTag(buffer, WH_APC_SYSINFO_TAG);
        }
        if (!NT_SUCCESS(status)) {
            InterlockedExchange(&g_DbgLastException, (LONG)status);
        }
        return 0;
    }

    {
        ULONG offset = 0;

        for (;;) {
            PWH_SYSTEM_PROCESS_INFORMATION entry;
            ULONG count;
            ULONG maxCount;
            ULONG index;
            ULONG pass;

            if (offset + FIELD_OFFSET(WH_SYSTEM_PROCESS_INFORMATION, Threads) > size) {
                break;
            }

            entry = (PWH_SYSTEM_PROCESS_INFORMATION)((PUCHAR)buffer + offset);

            if ((ULONG)(ULONG_PTR)entry->UniqueProcessId == pid) {
                count = entry->NumberOfThreads;

                /* Trust the buffer, not the counter: clamp to what fits. */
                maxCount = (size - offset -
                            FIELD_OFFSET(WH_SYSTEM_PROCESS_INFORMATION, Threads)) /
                           sizeof(WH_SYSTEM_THREAD_INFORMATION);

                if (count > maxCount) {
                    count = maxCount;
                }

                for (pass = 0; pass < 2 && found < Capacity; ++pass) {
                    for (index = 0; index < count && found < Capacity; ++index) {
                        ULONG state = entry->Threads[index].ThreadState;
                        ULONG tid   = (ULONG)(ULONG_PTR)
                                      entry->Threads[index].ClientId.UniqueThread;

                        if (tid == 0 || state == WH_THREAD_TERMINATED) {
                            continue;
                        }
                        if (pass == 0 && state != WH_THREAD_WAITING) {
                            continue;
                        }
                        if (pass == 1 && state == WH_THREAD_WAITING) {
                            continue;
                        }

                        ThreadIds[found++] = tid;
                    }
                }

                break;
            }

            if (entry->NextEntryOffset == 0) {
                break;
            }

            offset += entry->NextEntryOffset;

            if (offset >= size) {
                break;
            }
        }
    }

    ExFreePoolWithTag(buffer, WH_APC_SYSINFO_TAG);

    return found;
}

/* The whole APCCALL sequence; runs on a system worker thread. */
static VOID
WhApcExecute(
    _Inout_ PWH_SYSOP SysOp,
    _Inout_ PWH_APC_PARAMS Apc)
{
    ULONG          candidates[WH_APC_MAX_CANDIDATES];
    ULONG          candidateCount;
    ULONG          index;
    ULONG          status = WH_ST_FAILED;
    NTSTATUS       ntStatus = STATUS_UNSUCCESSFUL;
    BOOLEAN        waiting = ((Apc->Flags & WH_APC_FLAG_WAIT) != 0);
    PETHREAD       thread = NULL;
    PWH_APC_RECORD record = NULL;
    ULONG          tid = 0;

    Apc->CallStatus   = WH_ST_FAILED;
    Apc->ChosenThread = 0;
    SysOp->NtStatus   = STATUS_UNSUCCESSFUL;

    /* 1. The process must still be alive (the reference is held by the IOCTL
          handler, but exit already started is not a valid target). */
    if (!WhCallProcessAlive(SysOp->Process)) {
        SysOp->NtStatus = STATUS_PROCESS_IS_TERMINATING;
        Apc->CallStatus = WH_ST_NO_PROCESS;
        return;
    }

    /* 2. The entry point must be executable code in the target. */
    status = WhApcCheckEntry(SysOp->Process, Apc->StartAddress, &ntStatus);

    if (status != WH_ST_OK) {
        SysOp->NtStatus = ntStatus;
        Apc->CallStatus = status;
        if (status == WH_ST_FAILED) {
            InterlockedIncrement(&g_DbgApcFail);
        }
        return;
    }

    /* 3. Candidate threads: an explicit tid, or the process's thread list. */
    if (Apc->ThreadId != 0) {
        candidates[0] = Apc->ThreadId;
        candidateCount = 1;
    }
    else {
        candidateCount = WhApcCollectThreads(SysOp->Process,
                                             candidates,
                                             WH_APC_MAX_CANDIDATES);

        if (candidateCount == 0) {
            SysOp->NtStatus = STATUS_NOT_FOUND;
            Apc->CallStatus = WH_ST_NOT_FOUND;
            InterlockedIncrement(&g_DbgApcFail);
            return;
        }
    }

    /* 4. Reference a thread that still exists and belongs to the process. */
    for (index = 0; index < candidateCount; ++index) {
        PETHREAD candidate = NULL;

        ntStatus = PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)candidates[index],
                                            &candidate);

        if (!NT_SUCCESS(ntStatus) || candidate == NULL) {
            ntStatus = STATUS_NOT_FOUND;
            continue;
        }

        if (PsGetThreadProcess(candidate) != SysOp->Process) {
            /* A tid from another process would put our code into the wrong
               address space; for an explicit tid this is an argument error. */
            ObDereferenceObject(candidate);

            if (Apc->ThreadId != 0) {
                SysOp->NtStatus = STATUS_INVALID_PARAMETER;
                Apc->CallStatus = WH_ST_INVALID_ARGUMENT;
                InterlockedIncrement(&g_DbgApcFail);
                return;
            }

            ntStatus = STATUS_INVALID_PARAMETER;
            continue;
        }

        if (PsIsThreadTerminating(candidate) != FALSE) {
            ObDereferenceObject(candidate);
            ntStatus = STATUS_THREAD_IS_TERMINATING;
            continue;
        }

        thread = candidate;
        tid = candidates[index];
        break;
    }

    if (thread == NULL) {
        SysOp->NtStatus = NT_SUCCESS(ntStatus) ? STATUS_NOT_FOUND : ntStatus;
        Apc->CallStatus = (Apc->ThreadId != 0) ? WH_ST_NO_PROCESS
                                               : WH_ST_NOT_FOUND;
        InterlockedIncrement(&g_DbgApcFail);
        return;
    }

    /* 5. Build and queue the APC. */
    record = (PWH_APC_RECORD)ExAllocatePoolWithTag(NonPagedPool,
                                                   sizeof(*record),
                                                   WH_APC_RECORD_TAG);

    if (record == NULL) {
        ObDereferenceObject(thread);
        SysOp->NtStatus = STATUS_INSUFFICIENT_RESOURCES;
        Apc->CallStatus = WH_ST_FAILED;
        InterlockedIncrement(&g_DbgApcFail);
        return;
    }

    RtlZeroMemory(record, sizeof(*record));

    record->Thread = thread;                    /* reference moves here */
    record->Refs   = waiting ? 2 : 1;

    KeInitializeEvent(&record->Done, NotificationEvent, FALSE);

    KeInitializeApc(&record->Apc,
                    thread,
                    OriginalApcEnvironment,
                    WhApcKernelRoutine,
                    WhApcRundownRoutine,
                    (PKNORMAL_ROUTINE)(ULONG_PTR)Apc->StartAddress,
                    UserMode,
                    (PVOID)(ULONG_PTR)Apc->Arg1);

    if (!KeInsertQueueApc(&record->Apc,
                          (PVOID)(ULONG_PTR)Apc->Arg2,
                          (PVOID)(ULONG_PTR)Apc->Arg3,
                          0)) {
        /* Not queued (the thread started exiting): nothing else owns the
           record, so drop every reference held here. Verified against the
           real KeInsertQueueApc: the FALSE paths return before the APC is
           linked into the thread's queue. */
        if (waiting) {
            WhApcRecordPut(record);
        }

        WhApcRecordPut(record);

        SysOp->NtStatus = STATUS_UNSUCCESSFUL;
        Apc->CallStatus = WH_ST_FAILED;
        InterlockedIncrement(&g_DbgApcFail);
        return;
    }

    InterlockedIncrement(&g_DbgApcQueued);

    Apc->ChosenThread = tid;

    /* 5b. Fifth revision: a thread that is not in an alertable wait will not
           dispatch the APC on its own. KeAlertThread queues the wake-up on a
           thread that is waiting; on any other state it returns FALSE and
           changes nothing, which is why the result is only counted, never
           treated as a failure. */
    if ((Apc->Flags & WH_APC_FLAG_ALERT) != 0) {
        BOOLEAN alerted = FALSE;

        __try {
            alerted = KeAlertThread(thread, UserMode);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            alerted = FALSE;
            InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
        }

        if (alerted) {
            InterlockedIncrement(&g_DbgApcAlerted);
        }
    }

    /* 6. Fire-and-forget, or wait for the dispatch. The user routine's RAX is
          not observable (it returns through NtContinue), so even with bit0
          the reply means "dispatched", not "returned". */
    if (!waiting) {
        SysOp->NtStatus = STATUS_PENDING;
        Apc->CallStatus = WH_ST_PENDING;
        return;
    }

    {
        LARGE_INTEGER timeout;
        LONG          delivered;

        timeout.QuadPart = -(LONGLONG)Apc->WaitMs * 10000;

        ntStatus = KeWaitForSingleObject(&record->Done,
                                         Executive,
                                         KernelMode,
                                         FALSE,
                                         &timeout);

        delivered = record->Delivered;

        if (ntStatus == STATUS_SUCCESS) {
            if (delivered != 0) {
                SysOp->NtStatus = STATUS_SUCCESS;
                Apc->CallStatus = WH_ST_OK;
                InterlockedIncrement(&g_DbgApcDelivered);
            }
            else {
                SysOp->NtStatus = STATUS_THREAD_IS_TERMINATING;
                Apc->CallStatus = WH_ST_FAILED;
                InterlockedIncrement(&g_DbgApcFail);
            }
        }
        else if (ntStatus == STATUS_TIMEOUT) {
            /* Still queued: the kernel owns the record until the APC is
               dispatched or the thread exits. Do not free it. */
            SysOp->NtStatus = STATUS_TIMEOUT;
            Apc->CallStatus = WH_ST_PENDING;
            InterlockedIncrement(&g_DbgApcKept);
        }
        else {
            SysOp->NtStatus = ntStatus;
            Apc->CallStatus = WH_ST_FAILED;
            InterlockedIncrement(&g_DbgApcFail);
        }

        /* Drop the waiter reference. If the kernel routine already ran, this
           is the last reference and frees the record - after this line
           `record` must not be touched. */
        WhApcRecordPut(record);
    }
}

/*----------------------------------------------------------------------------
  APCCALL (0x22A878)
  In : {u32 pid; u32 flags; u64 startAddress;
        u64 arg1; u64 arg2; u64 arg3; u32 waitMs; u32 tid}            48 bytes
  Out: {u32 status; u32 ntstatus; u64 tid}                            16 bytes
----------------------------------------------------------------------------*/

static NTSTATUS
WhApcCallIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG          inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG          outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID          buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_APC_REQ     request;
    WH_CALL_OUT    result;
    WH_SYSOP       sysop;
    WH_APC_PARAMS  apc;
    PEPROCESS      process = NULL;
    BOOLEAN        owned = FALSE;
    NTSTATUS       ntStatus = STATUS_SUCCESS;
    ULONG          status;
    ULONG          waitMs = 0;
    ULONG64        limit = (ULONG64)(ULONG_PTR)MmHighestUserAddress;

    if (buffer == NULL || inputLength != sizeof(request)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < sizeof(result)) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    RtlZeroMemory(&result, sizeof(result));

    if ((request.Flags & ~WH_APC_FLAG_MASK) != 0) {
        status = WH_ST_INVALID_ARGUMENT;
    }
    else if (request.StartAddress == 0 || request.StartAddress > limit) {
        status = WH_ST_BAD_ADDRESS;
    }
    else {
        status = WH_ST_OK;

        if ((request.Flags & WH_APC_FLAG_WAIT) != 0) {
            waitMs = request.WaitMs;

            if (waitMs == 0) {
                waitMs = WH_CALL_DEFAULT_WAIT_MS;
            }
            if (waitMs > WH_MAX_CALL_WAIT_MS) {
                waitMs = WH_MAX_CALL_WAIT_MS;
            }
        }
    }

    if (request.ProcessId == 0) {
        process = WhCurrentProcess(Context);

        /* Same rule as CALL: hold our own reference for the whole sequence,
           so a concurrent DETACH cannot drop the context's reference while
           the worker is still using the process. */
        if (process != NULL) {
            __try {
                ntStatus = ObReferenceObjectByPointer(process,
                                                      0,
                                                      *PsProcessType,
                                                      KernelMode);
                if (NT_SUCCESS(ntStatus)) {
                    owned = TRUE;
                }
                else {
                    process = NULL;
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {
                process = NULL;
                owned = FALSE;
                InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
            }
        }
    }
    else {
        ntStatus = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)request.ProcessId,
                                              &process);
        if (!NT_SUCCESS(ntStatus)) {
            process = NULL;
            result.NtStatus = (ULONG)ntStatus;
        }
        else {
            owned = TRUE;
        }
    }

    if (status == WH_ST_OK) {
        if (process == NULL) {
            status = WH_ST_NO_PROCESS;
        }
        else if (!WhCallProcessAlive(process)) {
            status = WH_ST_NO_PROCESS;
        }
    }

    if (status == WH_ST_OK) {
        RtlZeroMemory(&sysop, sizeof(sysop));
        RtlZeroMemory(&apc, sizeof(apc));

        sysop.Process = process;
        sysop.Kind    = WhSysOpApc;
        sysop.Op.Apc  = &apc;

        apc.StartAddress = request.StartAddress;
        apc.Arg1         = request.Arg1;
        apc.Arg2         = request.Arg2;
        apc.Arg3         = request.Arg3;
        apc.WaitMs       = waitMs;
        apc.Flags        = request.Flags;
        apc.ThreadId     = request.ThreadId;

        (VOID)WhExecuteSystemOp(&sysop);

        status = (apc.CallStatus != 0)
                     ? apc.CallStatus
                     : WhStatusFromNt(sysop.NtStatus);

        result.NtStatus = (ULONG)sysop.NtStatus;
        result.Result   = apc.ChosenThread;
    }
    else if (result.NtStatus == 0) {
        result.NtStatus = (ULONG)((status == WH_ST_BAD_ADDRESS)
                                      ? STATUS_INVALID_ADDRESS
                                      : STATUS_INVALID_PARAMETER);
    }

    if (owned) {
        ObDereferenceObject(process);
    }

    result.Status = status;
    RtlCopyMemory(buffer, &result, sizeof(result));

    return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
}

/*----------------------------------------------------------------------------
  PROTECT (0x22A820)
  In : {u64 addr; u32 size; u32 newProtect}                      16 bytes
  Out: {u32 status; u32 ntstatus; u64 oldProtect}                 16 bytes
----------------------------------------------------------------------------*/

static NTSTATUS
WhProtectIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG          inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG          outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID          buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_PROTECT_REQ request;
    WH_OP_RESULT   result;
    WH_SYSOP       sysop;
    PEPROCESS      process;
    ULONG          status;

    if (buffer == NULL || inputLength != sizeof(request)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < sizeof(result)) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    RtlZeroMemory(&result, sizeof(result));

    status = WhValidateRange(request.Address, request.Size, WH_MAX_PROTECT_SIZE);
    if (status == WH_ST_OK) {
        if ((request.NewProtect & ~WH_PROTECT_MASK) != 0 ||
            (request.NewProtect & 0xFFu) == 0) {
            status = WH_ST_INVALID_ARGUMENT;
        }
    }

    /* Argument errors win over "no target attached", exactly like the read
       paths: a caller that forgot ATTACH still learns its request was bad. */
    process = WhCurrentProcess(Context);
    if (process == NULL && status == WH_ST_OK) {
        status = WH_ST_NO_PROCESS;
    }

    if (status == WH_ST_OK) {
        RtlZeroMemory(&sysop, sizeof(sysop));
        sysop.Process = process;
        sysop.Kind    = WhSysOpProtect;
        sysop.Address = request.Address;
        sysop.Size    = request.Size;
        sysop.Protect = request.NewProtect;

        status = WhStatusFromNt(WhExecuteSystemOp(&sysop));
        result.NtStatus = (ULONG)sysop.NtStatus;
        if (status == WH_ST_OK && sysop.OutValue != 0) {
            result.Value = (ULONG64)(ULONG)sysop.OutValue;
        }
    }

    result.Status = status;
    RtlCopyMemory(buffer, &result, sizeof(result));

    return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
}

/*----------------------------------------------------------------------------
  ALLOC (0x22A830)
  In : {u64 size; u32 protect; u32 flags}   flags bit0 = reserve only
  Out: {u32 status; u32 ntstatus; u64 address}                    16 bytes
----------------------------------------------------------------------------*/

static NTSTATUS
WhAllocIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG          inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG          outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID          buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_ALLOC_REQ   request;
    WH_OP_RESULT   result;
    WH_SYSOP       sysop;
    PEPROCESS      process;
    ULONG          status;

    if (buffer == NULL || inputLength != sizeof(request)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < sizeof(result)) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    RtlZeroMemory(&result, sizeof(result));

    if (request.Size == 0 || request.Size > WH_MAX_ALLOC_SIZE) {
        status = WH_ST_TOO_BIG;
    }
    else if ((request.Protect & ~WH_PROTECT_MASK) != 0 ||
             (request.Protect & 0xFFu) == 0 ||
             (request.Flags & ~WH_ALLOC_RESERVE_ONLY) != 0) {
        status = WH_ST_INVALID_ARGUMENT;
    }
    else {
        status = WH_ST_OK;
    }

    /* Argument errors win over "no target attached", exactly like the read
       paths: a caller that forgot ATTACH still learns its request was bad. */
    process = WhCurrentProcess(Context);
    if (process == NULL && status == WH_ST_OK) {
        status = WH_ST_NO_PROCESS;
    }

    if (status == WH_ST_OK) {
        RtlZeroMemory(&sysop, sizeof(sysop));
        sysop.Process = process;
        sysop.Kind    = WhSysOpAlloc;
        sysop.Address = 0;                       /* let the OS choose */
        sysop.Size    = request.Size;
        sysop.Protect = request.Protect;
        sysop.Flags   = ((request.Flags & WH_ALLOC_RESERVE_ONLY) != 0)
                            ? MEM_RESERVE
                            : (MEM_COMMIT | MEM_RESERVE);

        status = WhStatusFromNt(WhExecuteSystemOp(&sysop));
        result.NtStatus = (ULONG)sysop.NtStatus;
        if (status == WH_ST_OK) {
            result.Value = sysop.OutValue;
        }
    }

    result.Status = status;
    RtlCopyMemory(buffer, &result, sizeof(result));

    return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
}

/*----------------------------------------------------------------------------
  FREE (0x22A834)
  In : {u64 addr; u32 size; u32 flags}      flags bit0 = decommit
  Out: {u32 status; u32 ntstatus; u64 0}                          16 bytes
----------------------------------------------------------------------------*/

static NTSTATUS
WhFreeIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG          inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG          outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID          buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_FREE_REQ    request;
    WH_OP_RESULT   result;
    WH_SYSOP       sysop;
    PEPROCESS      process;
    ULONG          status;
    BOOLEAN        decommit;

    if (buffer == NULL || inputLength != sizeof(request)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < sizeof(result)) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    RtlZeroMemory(&result, sizeof(result));

    decommit = ((request.Flags & WH_FREE_DECOMMIT) != 0);

    status = WhValidateAddress(request.Address);
    if (status == WH_ST_OK) {
        if ((request.Flags & ~WH_FREE_DECOMMIT) != 0) {
            status = WH_ST_INVALID_ARGUMENT;
        }
        else if (decommit && request.Size == 0) {
            status = WH_ST_INVALID_ARGUMENT;
        }
        else if (decommit) {
            status = WhValidateRange(request.Address, request.Size, WH_MAX_ALLOC_SIZE);
        }
    }

    /* Argument errors win over "no target attached", exactly like the read
       paths: a caller that forgot ATTACH still learns its request was bad. */
    process = WhCurrentProcess(Context);
    if (process == NULL && status == WH_ST_OK) {
        status = WH_ST_NO_PROCESS;
    }

    if (status == WH_ST_OK) {
        RtlZeroMemory(&sysop, sizeof(sysop));
        sysop.Process = process;
        sysop.Kind    = WhSysOpFree;
        sysop.Address = request.Address;
        sysop.Size    = decommit ? request.Size : 0;   /* release needs 0 */
        sysop.Flags   = decommit ? MEM_DECOMMIT : MEM_RELEASE;

        status = WhStatusFromNt(WhExecuteSystemOp(&sysop));
        result.NtStatus = (ULONG)sysop.NtStatus;
    }

    result.Status = status;
    RtlCopyMemory(buffer, &result, sizeof(result));

    return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
}

/*----------------------------------------------------------------------------
  QUERY (0x22A850)
  In : {u64 addr}                                                  8 bytes
  Out: {u64 base; u64 size; u32 protect; u32 state; u32 type;
        u32 status}                                               32 bytes
----------------------------------------------------------------------------*/

static NTSTATUS
WhQueryIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG         inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG         outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID         buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_QUERY_REQ  request;
    WH_QUERY_OUT  result;
    WH_SYSOP      sysop;
    PEPROCESS     process;
    ULONG         status;

    if (buffer == NULL || inputLength != sizeof(request)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < sizeof(result)) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    RtlZeroMemory(&result, sizeof(result));

    status = WhValidateAddress(request.Address);

    /* Argument errors win over "no target attached", exactly like the read
       paths: a caller that forgot ATTACH still learns its request was bad. */
    process = WhCurrentProcess(Context);
    if (process == NULL && status == WH_ST_OK) {
        status = WH_ST_NO_PROCESS;
    }

    if (status == WH_ST_OK) {
        RtlZeroMemory(&sysop, sizeof(sysop));
        sysop.Process = process;
        sysop.Kind    = WhSysOpQuery;
        sysop.Address = request.Address;

        status = WhStatusFromNt(WhExecuteSystemOp(&sysop));
        if (status == WH_ST_OK) {
            result.BaseAddress = (ULONG64)(ULONG_PTR)sysop.BasicInfo.BaseAddress;
            result.RegionSize  = (ULONG64)sysop.BasicInfo.RegionSize;
            result.Protect     = sysop.BasicInfo.Protect;
            result.State       = sysop.BasicInfo.State;
            result.Type        = sysop.BasicInfo.Type;
        }
    }

    result.Status = status;
    RtlCopyMemory(buffer, &result, sizeof(result));

    return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
}

/*----------------------------------------------------------------------------
  DIAG (0x22A860) - read-only counters, no target memory is touched.
  In : none
  Out: {u32 status; u32 resolveHit; u32 resolveMiss; u32 pebState;
        u32 workItemFail; u32 sysOpFail; u32 lastException; u32 initOk;
        u32 aclStatus; u32 callOk; u32 callFail; u32 callKept}
                                                                      48 bytes
  (a caller that offers only the legacy 32 bytes gets the first eight fields)

  This exists so the first post-mapping check can be a call that cannot fault:
  if the device answers DIAG, DriverEntry ran to completion, the symlink is up
  and the dispatch table is wired - without attaching, probing or copying.
----------------------------------------------------------------------------*/

static NTSTATUS
WhDiagIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG         outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID         buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_DIAG_OUT   result;
    ULONG         returnLength;

    UNREFERENCED_PARAMETER(Context);

    /* A caller built against the 32-byte reply keeps working; callers that
       offer 36/48/64 bytes get AclStatus, the CALL counters and the APCCALL
       counters as well. */
    if (buffer == NULL || outputLength < WH_DIAG_OUT_LEGACY_SIZE) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlZeroMemory(&result, sizeof(result));

    result.Status       = WH_ST_OK;
    result.ResolveHit   = (ULONG)g_DbgResolveHit;
    result.ResolveMiss  = (ULONG)g_DbgResolveMiss;
    result.PebState     = (ULONG)g_PebState;
    result.WorkItemFail = (ULONG)g_DbgWorkItemFail;
    result.SysOpFail    = (ULONG)g_DbgSysOpFail;
    result.LastException = (ULONG)g_DbgLastException;
    result.InitOk       = (ULONG)g_DbgInitOk;
    result.AclStatus    = (ULONG)g_DbgAclStatus;
    result.CallOk       = (ULONG)g_DbgCallOk;
    result.CallFail     = (ULONG)g_DbgCallFail;
    result.CallKept     = (ULONG)g_DbgCallKept;
    result.ApcQueued    = (ULONG)g_DbgApcQueued;
    result.ApcDelivered = (ULONG)g_DbgApcDelivered;
    result.ApcFail      = (ULONG)g_DbgApcFail;
    result.ApcKept      = (ULONG)g_DbgApcKept;

    /* Fifth revision tail (bytes 64..96). A legacy caller that offers only 64
       bytes still gets a complete reply, just without these counters. */
    result.ObRegOk     = (ULONG)g_DbgObRegOk;
    result.ObRegFail   = (ULONG)g_DbgObRegFail;
    result.ObDenied    = (ULONG)g_DbgObDenied;
    result.ApcAlerted  = (ULONG)g_DbgApcAlerted;
    result.ExecOk      = (ULONG)g_DbgExecOk;
    result.ExecFail    = (ULONG)g_DbgExecFail;
    result.HideOk      = (ULONG)g_DbgHideOk;
    result.HideFail    = (ULONG)g_DbgHideFail;

    returnLength = min(outputLength, (ULONG)sizeof(result));

    RtlCopyMemory(buffer, &result, returnLength);

    return WhComplete(Irp, STATUS_SUCCESS, returnLength);
}

/*----------------------------------------------------------------------------
  MODULE (0x22A840)
  In : {u32 pid; u32 nameHash; u32 flags}                          12 bytes
       pid == 0  -> the process attached to the handle
       nameHash  -> 0 means "main image", otherwise FNV-1a of the lower-cased
                    module base name (e.g. kernel32.dll -> 0xA3E6F6C3)
  Out: {u32 status; u32 size; u64 base}                            16 bytes
----------------------------------------------------------------------------*/

static NTSTATUS
WhModuleIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG          inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG          outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID          buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_MODULE_REQ  request;
    WH_MODULE_OUT  result;
    PEPROCESS      process = NULL;
    BOOLEAN        owned = FALSE;
    NTSTATUS       ntStatus = STATUS_SUCCESS;
    ULONG          status;
    ULONG64        base = 0;
    ULONG          size = 0;

    if (buffer == NULL || inputLength != sizeof(request)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < sizeof(result)) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    RtlZeroMemory(&result, sizeof(result));

    if (request.Flags != 0) {
        result.Status = WH_ST_INVALID_ARGUMENT;
        RtlCopyMemory(buffer, &result, sizeof(result));
        return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
    }

    if (request.ProcessId == 0) {
        process = WhCurrentProcess(Context);
    }
    else {
        ntStatus = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)request.ProcessId,
                                              &process);
        if (!NT_SUCCESS(ntStatus)) {
            process = NULL;
        }
        else {
            owned = TRUE;
        }
    }

    if (process == NULL) {
        status = WH_ST_NO_PROCESS;
    }
    else if (request.NameHash == 0) {
        base = (ULONG64)(ULONG_PTR)PsGetProcessSectionBaseAddress(process);
        if (base == 0) {
            status = WH_ST_NOT_FOUND;
        }
        else {
            ULONG64 foundBase = 0;
            ULONG   foundSize = 0;

            if (WhWalkModules(process, 0, base, &foundBase, &foundSize)) {
                size = foundSize;
            }
            status = WH_ST_OK;
        }
    }
    else if (g_PebState == WH_PEB_MISSING) {
        /* PsGetProcessPeb is not exported by this ntoskrnl (or the resolve
           failed): name-hash lookups are unsupported. Report "not found"
           rather than failing the whole request, same as the documented
           behaviour of the previous build. */
        status = WH_ST_NOT_FOUND;
    }
    else if (WhWalkModules(process, request.NameHash, 0, &base, &size)) {
        status = WH_ST_OK;
    }
    else {
        status = WH_ST_NOT_FOUND;
    }

    if (owned) {
        ObDereferenceObject(process);
    }

    result.Status = status;
    result.Base   = base;
    result.Size   = size;

    RtlCopyMemory(buffer, &result, sizeof(result));

    return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
}

/*----------------------------------------------------------------------------
  READ_MULTI (0x22A824) - many independent reads, arbitrary placement.

  Input : {u32 count; u32 0} then count * {u64 addr; u32 size; u32 outOffset},
          count in 1..64, sum(size) <= 1 MiB, METHOD_BUFFERED.
  Output: header {u32 status; u32 copied; u32 0},
          then count * {u32 item_status; u32 item_copied},
          data written at the absolute outOffset of each item.
          outOffset must be >= 12 + 8*count (no overwriting of the result
          area) and offset+size must fit the output buffer; overlapping data
          slots are rejected.

  Unlike BATCH_READ the caller picks where each block lands, which is what a
  skeleton / dictionary reader wants: it can ask for 20 fields of one struct
  in one call and keep them at fixed offsets in its own buffer.
----------------------------------------------------------------------------*/

static NTSTATUS
WhReadMultiIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG           inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG           outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID           buffer       = Irp->AssociatedIrp.SystemBuffer;
    PWH_BATCH_HDR   header;
    PWH_MULTI_ITEM  items;
    PWH_BATCH_RESULT results;
    WH_MULTI_ITEM   local[WH_MAX_BATCH_ITEMS];
    PEPROCESS       process;
    KAPC_STATE      apcState;
    ULONG           count;
    ULONG           index;
    ULONG           other;
    ULONG           dataStart;
    ULONG           status;
    ULONG           aggregate;
    ULONG           firstFailure = WH_ST_OK;
    ULONG           totalCopied  = 0;
    ULONG           maxUsed;
    ULONG64         totalSize = 0;
    SIZE_T          copied;
    BOOLEAN         attached = FALSE;
    BOOLEAN         anyOk = FALSE;
    BOOLEAN         anyFailure = FALSE;
    BOOLEAN         badRequest = FALSE;

    if (buffer == NULL || inputLength < WH_BATCH_HDR_SIZE) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < WH_HEADER_SIZE || outputLength > WH_MAX_MULTI_OUT) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    header = (PWH_BATCH_HDR)buffer;
    count  = header->Count;

    if (header->Reserved != 0 || count == 0 || count > WH_MAX_BATCH_ITEMS) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (inputLength != WH_BATCH_HDR_SIZE + count * sizeof(WH_MULTI_ITEM)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < WH_HEADER_SIZE + count * WH_BATCH_RESULT_SIZE) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    items = (PWH_MULTI_ITEM)((PUCHAR)buffer + WH_BATCH_HDR_SIZE);

    /* The output buffer aliases the input in the BUFFERED path, so take a
       private copy of the request before anything is written. */
    RtlCopyMemory(local, items, count * sizeof(WH_MULTI_ITEM));

    dataStart = WH_HEADER_SIZE + count * WH_BATCH_RESULT_SIZE;

    for (index = 0; index < count; ++index) {
        ULONG64 blockStart;
        ULONG64 blockEnd;

        if (local[index].Size == 0 || local[index].Size > WH_MAX_MULTI_BYTES) {
            badRequest = TRUE;
            break;
        }

        totalSize += (ULONG64)local[index].Size;
        if (totalSize > WH_MAX_MULTI_BYTES) {
            badRequest = TRUE;
            break;
        }

        blockStart = (ULONG64)local[index].OutOffset;
        blockEnd   = blockStart + (ULONG64)local[index].Size;

        if (blockStart < (ULONG64)dataStart ||
            blockEnd > (ULONG64)outputLength) {
            badRequest = TRUE;
            break;
        }

        for (other = 0; other < index; ++other) {
            ULONG64 otherStart = (ULONG64)local[other].OutOffset;
            ULONG64 otherEnd   = otherStart + (ULONG64)local[other].Size;

            if (otherStart < blockEnd && blockStart < otherEnd) {
                badRequest = TRUE;
                break;
            }
        }

        if (badRequest) {
            break;
        }
    }

    if (badRequest) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }

    results = (PWH_BATCH_RESULT)((PUCHAR)buffer + WH_HEADER_SIZE);

    process = WhCurrentProcess(Context);
    if (process == NULL || !WH_AT_SAFE_IRQL()) {
        for (index = 0; index < count; ++index) {
            results[index].Status = WH_ST_NO_PROCESS;
            results[index].Copied = 0;
        }
        WhWriteHeader(buffer, WH_ST_NO_PROCESS, 0);
        return WhComplete(Irp, STATUS_SUCCESS,
                          WH_HEADER_SIZE + count * WH_BATCH_RESULT_SIZE);
    }

    __try {
        KeStackAttachProcess(process, &apcState);
        attached = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        attached = FALSE;
    }

    if (!attached) {
        for (index = 0; index < count; ++index) {
            results[index].Status = WH_ST_NO_PROCESS;
            results[index].Copied = 0;
        }
        WhWriteHeader(buffer, WH_ST_NO_PROCESS, 0);
        return WhComplete(Irp, STATUS_SUCCESS,
                          WH_HEADER_SIZE + count * WH_BATCH_RESULT_SIZE);
    }

    maxUsed = dataStart;

    for (index = 0; index < count; ++index) {
        copied = 0;

        status = WhValidateRangeKernel(local[index].Address,
                                       local[index].Size,
                                       WH_MAX_MULTI_BYTES);
        if (status == WH_ST_OK) {
            status = WhCopyFromProcess((PUCHAR)buffer + local[index].OutOffset,
                                       local[index].Address,
                                       local[index].Size,
                                       &copied);
        }

        results[index].Status = status;
        results[index].Copied = (ULONG)copied;
        totalCopied += (ULONG)copied;

        if (copied > 0) {
            ULONG used = local[index].OutOffset + (ULONG)copied;

            if (used > maxUsed) {
                maxUsed = used;
            }
        }

        if (status == WH_ST_OK) {
            anyOk = TRUE;
        }
        else {
            anyFailure = TRUE;
            if (firstFailure == WH_ST_OK) {
                firstFailure = status;
            }
        }
    }

    KeUnstackDetachProcess(&apcState);

    if (!anyFailure) {
        aggregate = WH_ST_OK;
    }
    else if (anyOk) {
        aggregate = WH_ST_PARTIAL;
    }
    else {
        aggregate = firstFailure;
    }

    WhWriteHeader(buffer, aggregate, totalCopied);

    return WhComplete(Irp, STATUS_SUCCESS, maxUsed);
}

/*============================================================================
  FIFTH REVISION: OBREG (0x22A880) / EXEC (0x22A888) / HIDE (0x22A890).

  All three run in the IRP dispatch at PASSIVE_LEVEL. EXEC reuses the whole
  APCCALL engine (WhApcExecute) - there is exactly one APC queueing path in
  this driver - and adds the record guard described above WhExecRecordCheck.
============================================================================*/

/*----------------------------------------------------------------------------
  OBREG (0x22A880)
  In : {u32 enabled; u32 flags; u32 reserved}                    12 bytes
  Out: {u32 status; u32 ntstatus; u32 active; u32 reserved}      16 bytes

  enabled = 1 installs the process filter, 0 removes it. The filter itself
  holds a reference to whatever process was last ATTACHed; a handle that never
  attached has no target and the filter lets every request through. That is not
  a silent failure: DIAG.ObRegOk / ObDenied show whether it is armed and what
  it has trimmed.
----------------------------------------------------------------------------*/

static NTSTATUS
WhObRegIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG         inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG         outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID         buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_OBREG_REQ  request;
    WH_OBREG_OUT  result;
    NTSTATUS      status;

    UNREFERENCED_PARAMETER(Context);

    if (buffer == NULL || inputLength != sizeof(request)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < sizeof(result)) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    RtlZeroMemory(&result, sizeof(result));

    if (request.Flags != 0 || request.Reserved != 0 || request.Enabled > 1) {
        result.Status = WH_ST_INVALID_ARGUMENT;
        result.NtStatus = (ULONG)STATUS_INVALID_PARAMETER;
    }
    else {
        status = WhObSetEnabled((BOOLEAN)(request.Enabled != 0));
        result.NtStatus = (ULONG)status;
        result.Status = NT_SUCCESS(status) ? WH_ST_OK
                                           : WhStatusFromNt(status);
        result.Active = (g_ObRegistration != NULL) ? 1 : 0;
    }

    RtlCopyMemory(buffer, &result, sizeof(result));
    return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
}

/*----------------------------------------------------------------------------
  EXEC (0x22A888)
  In : {u32 pid; u32 flags; u64 startAddress; u32 waitMs}        16 bytes
  Out: {u32 status; u32 ntstatus; u32 flags; u32 tid;
        u64 result; u64 record}                                   32 bytes

  The APC is queued exactly like APCCALL - the target thread must already be
  executing our code for the record to mean anything, so this is the same
  "run a routine that ALREADY exists in the image" contract. What EXEC adds:

    * WAIT / ALERT flags are honoured (ALERT = KeAlertThread after queueing);
    * the dispatch state is reported separately from queueing;
    * when the entry point sits inside a WH_EXEC_RECORD (the loader's record
      board), the driver checks magic/pid/stamp, writes the stamp (so a later
      read can tell a fresh record from a stale one) and returns the address,
      which gives the injector a stable place to publish its answer.

  A record that fails the guard is NOT an error for the call: the APC is still
  queued and EXEC reports the record as "stale" instead of handing it out.
----------------------------------------------------------------------------*/

/* Is StartAddress the start of a usable execution record in Process? Runs
   attached. Returns 1 and fills the guarded record on success, 0 otherwise;
   IsRecord tells the caller whether the memory even looks like a record (so
   "stale" and "wrong address" are different reports). */
static BOOLEAN
WhExecRecordCheck(
    _In_ PEPROCESS Process,
    _In_ ULONG     RequestPid,
    _In_ ULONG     Session,
    _In_ ULONG64   StartAddress,
    _Out_ PULONG64 RecordOut,
    _Out_ PULONG   StatusOut,
    _Out_ PBOOLEAN IsRecord)
{
    KAPC_STATE       apcState;
    BOOLEAN          attached = FALSE;
    BOOLEAN          ok = FALSE;
    BOOLEAN          isRecord = FALSE;
    ULONG            status = WH_ST_FAILED;
    WH_EXEC_RECORD   record;
    SIZE_T           copied = 0;

    *RecordOut = 0;
    *StatusOut = WH_ST_INVALID_ARGUMENT;
    *IsRecord  = FALSE;

    __try {
        KeStackAttachProcess(Process, &apcState);
        attached = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        attached = FALSE;
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    if (!attached) {
        return FALSE;
    }

    __try {
        /* The entry point must be the record's first field: anything else
           means the caller pointed at a routine and there is nothing to map. */
        if (WhCopyFromProcess(&record,
                              StartAddress,
                              (ULONG)sizeof(record),
                              &copied) == WH_ST_OK &&
            copied == sizeof(record) &&
            record.Magic == WH_EXEC_RECORD_MAGIC &&
            record.Pid == RequestPid) {

            isRecord = TRUE;

            if (record.Stamp != 0 && record.Stamp != Session) {
                /* A record stamped by a different session: refuse to hand it
                   out. The APC is still queued by the caller - this is only
                   the answer board, not the execution path. */
                status = WH_ST_INVALID_ARGUMENT;
            }
            else {
                record.Stamp = Session;

                __try {
                    RtlCopyMemory((PVOID)(ULONG_PTR)StartAddress,
                                  &record,
                                  sizeof(record));
                    ok = TRUE;
                    status = WH_ST_OK;
                }
                __except (EXCEPTION_EXECUTE_HANDLER) {
                    ok = FALSE;
                    status = WH_ST_BAD_ADDRESS;
                    InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = FALSE;
        status = WH_ST_FAILED;
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    KeUnstackDetachProcess(&apcState);

    if (ok) {
        *RecordOut = StartAddress;
    }
    *StatusOut = status;
    *IsRecord  = isRecord;
    return ok;
}

static NTSTATUS
WhExecIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG        inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG        outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID        buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_EXEC_REQ  request;
    WH_EXEC_OUT  result;
    WH_SYSOP     sysop;
    WH_APC_PARAMS apc;
    PEPROCESS    process = NULL;
    BOOLEAN      owned = FALSE;
    NTSTATUS     ntStatus = STATUS_SUCCESS;
    ULONG        status;
    ULONG        recordStatus = WH_ST_INVALID_ARGUMENT;
    ULONG64      recordAddress = 0;
    ULONG        targetPid;
    ULONG        waitMs = 0;

    if (buffer == NULL || inputLength != sizeof(request)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < sizeof(result)) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    RtlZeroMemory(&result, sizeof(result));

    if ((request.Flags & ~WH_APC_FLAG_MASK) != 0) {
        status = WH_ST_INVALID_ARGUMENT;
    }
    else if (WhValidateRange(request.StartAddress, 1, WH_MAX_READ) != WH_ST_OK) {
        status = WH_ST_BAD_ADDRESS;
    }
    else {
        status = WH_ST_OK;

        if ((request.Flags & WH_APC_FLAG_WAIT) != 0) {
            waitMs = (request.WaitMs == 0) ? WH_CALL_DEFAULT_WAIT_MS : request.WaitMs;

            if (waitMs > WH_MAX_CALL_WAIT_MS) {
                waitMs = WH_MAX_CALL_WAIT_MS;
            }
        }
    }

    if (request.ProcessId == 0) {
        process = WhCurrentProcess(Context);

        if (process != NULL) {
            __try {
                ntStatus = ObReferenceObjectByPointer(process, 0, *PsProcessType, KernelMode);

                if (NT_SUCCESS(ntStatus)) {
                    owned = TRUE;
                }
                else {
                    process = NULL;
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {
                process = NULL;
                owned = FALSE;
                InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
            }
        }
    }
    else {
        ntStatus = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)request.ProcessId, &process);

        if (!NT_SUCCESS(ntStatus)) {
            process = NULL;
            result.NtStatus = (ULONG)ntStatus;
        }
        else {
            owned = TRUE;
        }
    }

    if (status == WH_ST_OK) {
        if (process == NULL) {
            status = WH_ST_NO_PROCESS;
        }
        else if (!WhCallProcessAlive(process)) {
            status = WH_ST_NO_PROCESS;
        }
    }

    if (status == WH_ST_OK) {
        targetPid = (ULONG)(ULONG_PTR)PsGetProcessId(process);

        /* The entry point has to be executable in the target - the same gate
           APCCALL uses. Without it a typo becomes an AV inside the game. */
        if (WhApcCheckEntry(process, request.StartAddress, &ntStatus) != WH_ST_OK) {
            status = (ntStatus == STATUS_NOT_FOUND) ? WH_ST_NOT_FOUND : WH_ST_BAD_ADDRESS;
        }
        else {
            BOOLEAN isRecord = FALSE;
            ULONG   session  = WhSessionKey(process);

            /* The session key: this driver's own idea of "which run is this
               record for". A record stamped by the same session is accepted
               and re-stamped; one stamped by anything else is refused, and the
               caller sees STALE. The APC itself is queued either way. */
            if (WhExecRecordCheck(process,
                                  targetPid,
                                  session,
                                  request.StartAddress,
                                  &recordAddress,
                                  &recordStatus,
                                  &isRecord)) {
                result.Flags |= WH_EXEC_OUT_RECORD_OK;
            }
            else if (isRecord) {
                result.Flags |= WH_EXEC_OUT_STALE;
            }

            RtlZeroMemory(&sysop, sizeof(sysop));
            RtlZeroMemory(&apc, sizeof(apc));

            sysop.Process = process;
            sysop.Kind    = WhSysOpApc;
            sysop.Op.Apc  = &apc;

            apc.StartAddress = request.StartAddress;
            apc.WaitMs       = waitMs;
            apc.Flags        = request.Flags;
            apc.ThreadId     = 0;

            (VOID)WhExecuteSystemOp(&sysop);

            status = (apc.CallStatus != 0) ? apc.CallStatus
                                           : WhStatusFromNt(sysop.NtStatus);

            result.NtStatus      = (ULONG)sysop.NtStatus;
            result.ThreadId      = (ULONG)(ULONG_PTR)apc.ChosenThread;
            result.RecordAddress = recordAddress;

            if (status == WH_ST_OK) {
                InterlockedIncrement(&g_DbgExecOk);

                if ((request.Flags & WH_APC_FLAG_WAIT) != 0) {
                    result.Flags |= WH_EXEC_OUT_DISPATCHED;
                }
            }
            else {
                InterlockedIncrement(&g_DbgExecFail);
            }
        }
    }
    else if (result.NtStatus == 0) {
        result.NtStatus = (ULONG)((status == WH_ST_BAD_ADDRESS)
                                      ? STATUS_INVALID_ADDRESS
                                      : STATUS_INVALID_PARAMETER);
    }

    if (owned) {
        ObDereferenceObject(process);
    }

    result.Status = status;
    RtlCopyMemory(buffer, &result, sizeof(result));

    return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
}

/*====================================================================
  The loader's registry key, found by walking the Services hive rather than by
  guessing a name.

  Why this and not only the session-id path above: the service key exists in
  exactly one place that matters - HKLM\SYSTEM\CurrentControlSet\Services - and
  a manual-mapped driver never sees it, while a driver started as a service is
  named by the key. So DRVHIDE opens the hive, enumerates subkeys, and deletes
  the one whose ImagePath names THIS image. Nothing is written by hand into
  registry structures: ZwEnumerateKey / ZwOpenKey / ZwQueryValueKey /
  ZwDeleteKey only. That is the difference between a cleanup and a bug check.

  Returns TRUE if the walk ran (Deleted tells whether a key went away).
----------------------------------------------------------------------------*/

#define WH_SERVICES_KEY     L"\\Registry\\Machine\\System\\CurrentControlSet\\Services"
#define WH_MAX_SERVICE_KEYS 4096u
#define WH_IMAGE_PATH_VALUE 2u   /* KeyValuePartialInformation */

/* Read the ImagePath of the given service key into Path (UTF-16). */
static BOOLEAN
WhReadServiceImagePath(
    _In_ HANDLE    Key,
    _In_ PWCHAR    Path,
    _In_ SIZE_T    PathChars,
    _Out_ PULONG   NtStatusOut)
{
    UNICODE_STRING     valueName;
    KEY_VALUE_PARTIAL_INFORMATION *info = NULL;
    ULONG              size = WH_MAX_IMAGE_PATH_BYTES;
    ULONG              needed = 0;
    NTSTATUS           status;
    BOOLEAN            ok = FALSE;

    *NtStatusOut = STATUS_UNSUCCESSFUL;

    RtlInitUnicodeString(&valueName, L"ImagePath");

    info = (KEY_VALUE_PARTIAL_INFORMATION *)ExAllocatePoolWithTag(NonPagedPool,
                                                                  WH_MAX_IMAGE_PATH_BYTES,
                                                                  WH_POOL_TAG);
    if (info == NULL) {
        return FALSE;
    }

    status = ZwQueryValueKey(Key,
                             &valueName,
                             KeyValuePartialInformation,
                             info,
                             size,
                             &needed);

    if (NT_SUCCESS(status) && info->Type == REG_SZ && info->DataLength >= sizeof(WCHAR)) {
        SIZE_T chars = info->DataLength / sizeof(WCHAR);
        SIZE_T i;

        if (chars >= PathChars) {
            chars = PathChars - 1;
        }

        for (i = 0; i < chars && info->Data[i] != L'\0'; ++i) {
            Path[i] = (WCHAR)info->Data[i];
        }
        Path[i] = L'\0';

        ok = TRUE;
        *NtStatusOut = STATUS_SUCCESS;
    }
    else {
        *NtStatusOut = status;
    }

    ExFreePoolWithTag(info, WH_POOL_TAG);

    return ok;
}

/* Is Path a file name whose base name equals BaseName (case-insensitive),
   allowing for quotes, -service arguments and the \??\ prefix? */
static BOOLEAN
WhPathNamesImage(
    _In_ PCWSTR Path,
    _In_ PCWSTR BaseName)
{
    WCHAR  buffer[260];
    SIZE_T length;
    SIZE_T start;
    SIZE_T i;

    if (Path == NULL || Path[0] == L'\0') {
        return FALSE;
    }

    length = wcslen(Path);
    if (length >= ARRAYSIZE(buffer)) {
        length = ARRAYSIZE(buffer) - 1;
    }

    for (i = 0; i < length; ++i) {
        buffer[i] = Path[i];
    }
    buffer[length] = L'\0';

    /* Cut at the first space: "C:\x\y.sys -service 0x1234" -> "C:\x\y.sys". */
    for (i = 0; i < length; ++i) {
        if (buffer[i] == L' ') {
            buffer[i] = L'\0';
            length = i;
            break;
        }
    }

    /* Strip quotes and the \??\ prefix. */
    start = 0;
    if (length >= 2 && buffer[0] == L'"' && buffer[length - 1] == L'"') {
        buffer[length - 1] = L'\0';
        start = 1;
    }
    if (length >= 4 && buffer[start] == L'\\' && buffer[start + 1] == L'?' &&
        buffer[start + 2] == L'?' && buffer[start + 3] == L'\\') {
        start += 4;
    }

    /* Compare the base name. A service may point at a copy under a prefixed
       name (ncrk<hex>.sys, NocturneCore.map.sys), so the accepted forms are:
       the exact name, or a name that ends with ours after a separator-free
       prefix. Both are bounded - no wcslen arithmetic past the buffer. */
    {
        PCWSTR base = &buffer[start];
        SIZE_T baseChars;
        SIZE_T known = wcslen(BaseName);
        SIZE_T prefixChars;

        if (known == 0) {
            return FALSE;
        }

        for (i = start; buffer[i] != L'\0'; ++i) {
            if (buffer[i] == L'\\' || buffer[i] == L'/') {
                base = &buffer[i + 1];
            }
        }

        baseChars = wcslen(base);

        if (baseChars < known) {
            return FALSE;
        }

        prefixChars = baseChars - known;

        /* exact tail match, case-insensitive, over the last `known` units */
        for (i = 0; i < known; ++i) {
            WCHAR a = base[prefixChars + i];
            WCHAR b = BaseName[i];

            if (a >= L'A' && a <= L'Z') { a |= 0x20; }
            if (b >= L'A' && b <= L'Z') { b |= 0x20; }

            if (a != b) {
                return FALSE;
            }
        }

        return TRUE;
    }
}

/* Walk the Services hive and delete the key whose ImagePath is our image. */
static BOOLEAN
WhRemoveOwnServiceKey(
    _Out_ PULONG  NtStatusOut,
    _Out_ PULONG  DeletedOut)
{
    UNICODE_STRING     path;
    OBJECT_ATTRIBUTES  attributes;
    HANDLE             services = NULL;
    NTSTATUS           status;
    ULONG              index;
    ULONG              deleted = 0;

    *NtStatusOut = STATUS_SUCCESS;
    *DeletedOut  = 0;

    RtlInitUnicodeString(&path, WH_SERVICES_KEY);

    InitializeObjectAttributes(&attributes,
                               &path,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL,
                               NULL);

    status = ZwOpenKey(&services, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | DELETE,
                       &attributes);
    if (!NT_SUCCESS(status)) {
        *NtStatusOut = (ULONG)status;
        return FALSE;
    }

    for (index = 0; index < WH_MAX_SERVICE_KEYS; ++index) {
        UCHAR            nameBuffer[512];
        ULONG            nameLength = 0;
        UNICODE_STRING   subName;
        OBJECT_ATTRIBUTES subAttributes;
        HANDLE           subKey = NULL;
        WCHAR            imagePath[WH_MAX_IMAGE_PATH_CHARS];
        ULONG            valueStatus = STATUS_SUCCESS;

        status = ZwEnumerateKey(services,
                                index,
                                KeyBasicInformation,
                                nameBuffer,
                                sizeof(nameBuffer),
                                &nameLength);

        if (status == STATUS_NO_MORE_ENTRIES) {
            break;
        }
        if (!NT_SUCCESS(status)) {
            /* A corrupt entry is skipped, not fatal: the walk is best effort
               and a half-opened hive must not take the machine down. */
            if (status == STATUS_BUFFER_OVERFLOW) {
                continue;
            }
            break;
        }

        subName.Buffer        = (PWCH)((KEY_BASIC_INFORMATION *)nameBuffer)->Name;
        subName.Length        = (USHORT)((KEY_BASIC_INFORMATION *)nameBuffer)->NameLength;
        subName.MaximumLength = subName.Length;

        if (subName.Length == 0) {
            continue;
        }

        InitializeObjectAttributes(&subAttributes,
                                   &subName,
                                   OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                                   services,
                                   NULL);

        status = ZwOpenKey(&subKey, KEY_QUERY_VALUE | DELETE, &subAttributes);
        if (!NT_SUCCESS(status)) {
            continue;
        }

        if (WhReadServiceImagePath(subKey,
                                   imagePath,
                                   ARRAYSIZE(imagePath),
                                   &valueStatus) &&
            WhPathNamesImage(imagePath, WH_IMAGE_FILE_NAME)) {

            status = ZwDeleteKey(subKey);

            if (NT_SUCCESS(status)) {
                ++deleted;
                break;
            }
            *NtStatusOut = (ULONG)status;
        }

        ZwClose(subKey);
    }

    if (deleted == 0 && NT_SUCCESS(status) && *NtStatusOut == STATUS_SUCCESS) {
        *NtStatusOut = STATUS_NOT_FOUND;
    }

    ZwClose(services);

    *DeletedOut = deleted;
    return TRUE;
}

/*----------------------------------------------------------------------------
  DRVHIDE (0x22A898)
  In : {u32 sessionId; u32 flags}                                 8 bytes
  Out: {u32 status; u32 ntstatus; u32 keyRemoved; u32 pebHidden} 16 bytes

  The loader's two remaining traces, both removed from inside the driver:

    1. the registry key the loader created to start this driver as a service
       (HKLM\SYSTEM\CurrentControlSet\Services\<random>) - deleted by session id;
    2. the module entry, in the loader host's PEB, that still names the image
       on disk.

  What this does NOT do, and no code in this driver can: remove the entry the
  kernel itself keeps for a manually mapped image once something has registered
  it, or unlink an AVL node the kernel owns. Those belong to the loader
  (NightLoad), which knows its own name and object.

  The service key is deleted the supported way - ZwOpenKey + ZwDeleteKey - not
  by walking registry structures. Unlinking kernel registry nodes by hand is
  exactly the kind of write that turns a stealth measure into a bug check.
----------------------------------------------------------------------------*/

/* Is hKey's full name equal (case-insensitively) to \Registry\<expected>? */
static BOOLEAN
WhKeyNameEquals(
    _In_ HANDLE      Key,
    _In_ PCWSTR      Expected)
{
    UNICODE_STRING expected;
    POBJECT_NAME_INFORMATION nameInfo = NULL;
    ULONG  needed = 0;
    BOOLEAN equal = FALSE;
    NTSTATUS status;

    RtlInitUnicodeString(&expected, Expected);

    status = ObQueryNameString(Key, NULL, 0, &needed);

    if (status != STATUS_INFO_LENGTH_MISMATCH && status != STATUS_BUFFER_TOO_SMALL) {
        return FALSE;
    }

    nameInfo = (POBJECT_NAME_INFORMATION)ExAllocatePoolWithTag(NonPagedPool,
                                                               needed,
                                                               WH_POOL_TAG);
    if (nameInfo == NULL) {
        return FALSE;
    }

    status = ObQueryNameString(Key, nameInfo, needed, &needed);

    if (NT_SUCCESS(status) && nameInfo->Name.Buffer != NULL) {
        equal = RtlEqualUnicodeString(&nameInfo->Name, &expected, TRUE);
    }

    ExFreePoolWithTag(nameInfo, WH_POOL_TAG);
    return equal;
}

static VOID
WhRemoveServiceKey(
    _In_ ULONG    SessionId,
    _Out_ PULONG  NtStatusOut)
{
    UNICODE_STRING     path;
    OBJECT_ATTRIBUTES  attributes;
    HANDLE             key = NULL;
    WH_KEY_NAME_BUFFER name;
    UNICODE_STRING     prefix;
    NTSTATUS           status;

    *NtStatusOut = STATUS_SUCCESS;

    /* \Registry\Machine\System\CurrentControlSet\Services\ncw + 8 hex digits.
       The prefix is copied by the kernel's own string routine and the suffix
       is appended by hand: no NTSTRSAFE library (its functions are static
       inlines only when the header's library switches are set, and this build
       links nothing but ntoskrnl.lib). The fixed prefix matters: a key this
       driver does not expect simply will not open, so a typo in the session id
       can never delete a real service. */
    RtlInitUnicodeString(&prefix, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\ncw");
    RtlCopyMemory(name, prefix.Buffer, prefix.Length);
    name[prefix.Length / sizeof(WCHAR)] = UNICODE_NULL;

    {
        static const WCHAR digits[] = L"0123456789abcdef";
        ULONG value = SessionId;
        SIZE_T base = prefix.Length / sizeof(WCHAR);
        ULONG slot;

        for (slot = 0; slot < 8; ++slot) {
            name[base + slot] = digits[value & 0xF];
            value >>= 4;
        }
        name[base + 8] = UNICODE_NULL;
    }

    RtlInitUnicodeString(&path, name);

    InitializeObjectAttributes(&attributes,
                               &path,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL,
                               NULL);

    status = ZwOpenKey(&key, DELETE | KEY_QUERY_VALUE, &attributes);

    if (!NT_SUCCESS(status)) {
        *NtStatusOut = (ULONG)status;
        return;
    }

    /* Second gate: delete only if the opened object really is that path. */
    if (!WhKeyNameEquals(key, name)) {
        *NtStatusOut = (ULONG)STATUS_OBJECT_NAME_INVALID;
        ZwClose(key);
        return;
    }

    status = ZwDeleteKey(key);

    if (!NT_SUCCESS(status)) {
        *NtStatusOut = (ULONG)status;
    }

    ZwClose(key);
}

static NTSTATUS
WhDrvHideIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG          inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG          outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID          buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_DRVHIDE_REQ request;
    WH_DRVHIDE_OUT result;
    PEPROCESS      process = NULL;
    BOOLEAN        owned = FALSE;
    NTSTATUS       ntStatus = STATUS_SUCCESS;
    NTSTATUS       keyStatus = STATUS_SUCCESS;
    NTSTATUS       hideStatus = STATUS_UNSUCCESSFUL;
    ULONG          status;

    if (buffer == NULL || inputLength != sizeof(request)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < sizeof(result)) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    RtlZeroMemory(&result, sizeof(result));

    if (request.Flags != 0) {
        status = WH_ST_INVALID_ARGUMENT;
    }
    else {
        status = WH_ST_OK;

        /* 1. the service key, if a session id was given */
        if (request.SessionId != 0) {
            WhRemoveServiceKey(request.SessionId, (PULONG)&keyStatus);
            result.NtStatus = (ULONG)keyStatus;
            result.KeyRemoved = NT_SUCCESS(keyStatus) ? 1u : 0u;
        }

        /* 2. the loader registry key (authoritative on a real service load):
              HKLM\SYSTEM\CurrentControlSet\Services\<name> whose ImagePath is
              this image. Runs at PASSIVE_LEVEL from the IRP, which is what the
              registry DDIs require. */
        if (request.Flags == 0) {
            ULONG keyNt = 0;

            if (WhRemoveOwnServiceKey(&keyNt, &result.KeyRemoved)) {
                result.NtStatus = keyNt;
            }
        }

        /* 3. the module entry in the attached host's PEB */
        process = WhCurrentProcess(Context);

        if (process != NULL) {
            __try {
                ntStatus = ObReferenceObjectByPointer(process, 0, *PsProcessType, KernelMode);

                if (NT_SUCCESS(ntStatus)) {
                    owned = TRUE;
                }
                else {
                    process = NULL;
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {
                process = NULL;
                owned = FALSE;
            }
        }

        if (process != NULL) {
            ULONG64 imageBase = 0;

            __try {
                imageBase = (ULONG64)(ULONG_PTR)PsGetProcessSectionBaseAddress(process);
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {
                imageBase = 0;
            }

            if (imageBase != 0) {
                if (WhHideImage(process, imageBase, &hideStatus) == WH_ST_OK) {
                    result.PebHidden = 1;
                }
            }
        }
    }

    result.Status = status;

    if (owned) {
        ObDereferenceObject(process);
    }

    RtlCopyMemory(buffer, &result, sizeof(result));
    return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
}

/*----------------------------------------------------------------------------
  HIDE (0x22A890)
  In : {u32 pid; u32 flags}                                       8 bytes
  Out: {u32 status; u32 removed; u32 imageSeen; u32 reserved}    16 bytes

  Unlinks THIS image from the target's PEB loader list. pid = 0 means the
  attached process. The image base comes from PsGetProcessSectionBaseAddress
  when the target is our own host, otherwise from the MODULE-style main image
  lookup - for a driver that is injected into one host process, pid = 0 is the
  only case that matters.

  Deliberately not automatic on attach: in the host, the image that is being
  scrubbed is the one whose code is running the scrub. Doing it is the caller's
  explicit decision, and it is irreversible for the process lifetime.
----------------------------------------------------------------------------*/

static NTSTATUS
WhHideIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG        inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG        outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID        buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_HIDE_REQ  request;
    WH_HIDE_OUT  result;
    PEPROCESS    process = NULL;
    BOOLEAN      owned = FALSE;
    NTSTATUS     ntStatus = STATUS_SUCCESS;
    NTSTATUS     hideStatus = STATUS_UNSUCCESSFUL;
    ULONG        removed = 0;
    ULONG        status;

    if (buffer == NULL || inputLength != sizeof(request)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < sizeof(result)) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    RtlZeroMemory(&result, sizeof(result));

    if (request.Flags != 0) {
        status = WH_ST_INVALID_ARGUMENT;
    }
    else if (request.ProcessId == 0) {
        process = WhCurrentProcess(Context);
        status = (process != NULL) ? WH_ST_OK : WH_ST_NO_PROCESS;

        if (process != NULL) {
            __try {
                ntStatus = ObReferenceObjectByPointer(process, 0, *PsProcessType, KernelMode);

                if (NT_SUCCESS(ntStatus)) {
                    owned = TRUE;
                }
                else {
                    process = NULL;
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {
                process = NULL;
                owned = FALSE;
            }
        }
    }
    else {
        ntStatus = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)request.ProcessId, &process);

        if (!NT_SUCCESS(ntStatus)) {
            process = NULL;
            status = WH_ST_NO_PROCESS;
            result.Status = (ULONG)status;
            RtlCopyMemory(buffer, &result, sizeof(result));
            return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
        }

        owned = TRUE;
        status = WH_ST_OK;
    }

    if (status == WH_ST_OK) {
        ULONG64 imageBase = 0;

        __try {
            imageBase = (ULONG64)(ULONG_PTR)PsGetProcessSectionBaseAddress(process);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            imageBase = 0;
            InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
        }

        if (imageBase != 0) {
            status = WhHideImage(process, imageBase, &hideStatus);
            removed = (status == WH_ST_OK) ? 1u : 0u;
            result.ImageBaseSeen = (hideStatus == STATUS_SUCCESS) ? 1u : 0u;
        }
        else {
            status = WH_ST_FAILED;
        }
    }

    result.Removed  = removed;
    result.Status   = status;

    if (owned) {
        ObDereferenceObject(process);
    }

    RtlCopyMemory(buffer, &result, sizeof(result));
    return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
}

/*----------------------------------------------------------------------------
  OSINFO (0x22A8A0)
  In : nothing
  Out: {u32 status; u32 codeIntegrity; u32 vbs; u32 blocklist;
        u32 hypervisor; u32 secureKernel; u32 testSigning; u32 rsv;
        u32 rsv2; u32 rsv3}                                          32 bytes

  The same questions EAC's own kernel component answers about the box, read
  through documented DDIs only:

    CodeIntegrity   ZwQuerySystemInformation(SystemCodeIntegrityInformation):
                    CodeIntegrityOptions bit 0 = enabled (HVCI codes run here).
    Vbs             DeviceGuard registry: EnableVirtualizationBasedSecurity.
    Blocklist       CI registry: VulnerableDriverBlocklistEnable. When the value
                    is missing the default on Win11 is "enabled", which is what
                    is reported - a loader must not read a missing value as
                    "off".
    Hypervisor      CPUID.(EAX=1), ECX bit 31 - the same bit the loader log of
                    another product printed as "Hypervisor present".
    SecureKernel    PEB Ldr of the System process contains securekernel.exe.
    TestSigning     SystemCodeIntegrityInformation bit for test signing.

  No registry value is written and no information class outside the documented
  ones is asked for.
----------------------------------------------------------------------------*/

#define WH_SYSTEM_CODE_INTEGRITY_CLASS      103u
#define WH_CI_OPTION_ENABLED                0x00000001u
#define WH_CI_OPTION_TEST_SIGNING           0x00000002u
#define WH_CI_OPTION_HVCI_ENFORCED          0x00002000u

typedef struct _WH_SYSTEM_CODE_INTEGRITY_INFORMATION {
    ULONG   Length;
    ULONG   CodeIntegrityOptions;
} WH_SYSTEM_CODE_INTEGRITY_INFORMATION, *PWH_SYSTEM_CODE_INTEGRITY_INFORMATION;

/* Read a REG_DWORD from HFILE\..\Key\Value. Returns FALSE when absent. */
static BOOLEAN
WhReadRegistryDword(
    _In_ PCWSTR KeyName,
    _In_ PCWSTR ValueName,
    _Out_ PULONG Value)
{
    UNICODE_STRING     keyPath;
    UNICODE_STRING     value;
    OBJECT_ATTRIBUTES  attributes;
    HANDLE             key = NULL;
    UCHAR              buffer[128];
    ULONG              needed = 0;
    NTSTATUS           status;

    *Value = 0;

    RtlInitUnicodeString(&keyPath, KeyName);

    InitializeObjectAttributes(&attributes,
                               &keyPath,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL,
                               NULL);

    status = ZwOpenKey(&key, KEY_QUERY_VALUE, &attributes);

    if (!NT_SUCCESS(status)) {
        return FALSE;
    }

    RtlInitUnicodeString(&value, ValueName);

    status = ZwQueryValueKey(key,
                             &value,
                             KeyValuePartialInformation,
                             buffer,
                             sizeof(buffer),
                             &needed);

    if (NT_SUCCESS(status)) {
        KEY_VALUE_PARTIAL_INFORMATION *info =
            (KEY_VALUE_PARTIAL_INFORMATION *)buffer;

        if (info->Type == REG_DWORD && info->DataLength >= sizeof(ULONG)) {
            *Value = *(PULONG)info->Data;
        }
        else {
            status = STATUS_UNSUCCESSFUL;
        }
    }

    ZwClose(key);
    return NT_SUCCESS(status);
}

/* CPUID leaf 1, ECX bit 31 = hypervisor present. */
static ULONG
WhHypervisorPresent(
    VOID)
{
    int registers[4] = { 0, 0, 0, 0 };

    __try {
        __cpuid(registers, 1);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }

    return ((registers[2] & 0x80000000) != 0) ? 1 : 0;
}

static NTSTATUS
WhOsInfoIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG          outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID          buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_OSINFO_OUT  result;
    ULONG          dword = 0;
    NTSTATUS       status;

    UNREFERENCED_PARAMETER(Context);

    if (buffer == NULL || outputLength < sizeof(result)) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlZeroMemory(&result, sizeof(result));

    /* 1. Code integrity / HVCI / test signing. */
    {
        WH_SYSTEM_CODE_INTEGRITY_INFORMATION ci;

        RtlZeroMemory(&ci, sizeof(ci));
        ci.Length = sizeof(ci);

        status = ZwQuerySystemInformation(WH_SYSTEM_CODE_INTEGRITY_CLASS,
                                          &ci,
                                          sizeof(ci),
                                          NULL);

        if (NT_SUCCESS(status)) {
            result.CodeIntegrityEnabled =
                ((ci.CodeIntegrityOptions & WH_CI_OPTION_ENABLED) != 0) ? 1u : 0u;
            result.TestSigning =
                ((ci.CodeIntegrityOptions & WH_CI_OPTION_TEST_SIGNING) != 0) ? 1u : 0u;
        }
    }

    /* 2. VBS. */
    if (WhReadRegistryDword(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceGuard",
                            L"EnableVirtualizationBasedSecurity",
                            &dword)) {
        result.VbsEnabled = (dword != 0) ? 1u : 0u;
    }

    /* 3. Vulnerable driver blocklist. Missing value = enabled by default on
          Windows 11; that is reported as 1, never as 0. */
    result.BlocklistEnabled = 1;

    if (WhReadRegistryDword(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\CI\\Config",
                            L"VulnerableDriverBlocklistEnable",
                            &dword)) {
        result.BlocklistEnabled = (dword != 0) ? 1u : 0u;
    }

    /* 4. Hypervisor. */
    result.HypervisorPresent = WhHypervisorPresent();

    /* 5. securekernel.exe in the System process PEB Ldr: the kernel of a
          VBS-enabled machine. Best effort - a failure just leaves the field 0. */
    {
        PEPROCESS system = NULL;

        if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)4, &system))) {
            if (WhProcessHasModuleNamed(system, L"securekernel.exe")) {
                result.SecureKernelPresent = 1;
            }
            ObDereferenceObject(system);
        }
    }

    result.Status = WH_ST_OK;
    RtlCopyMemory(buffer, &result, sizeof(result));

    return WhComplete(Irp, STATUS_SUCCESS, sizeof(result));
}

/*----------------------------------------------------------------------------
  UNLOAD (0x80002010)

  Frees the name \\.\NocturneCore so a fresh build can be mapped without a
  reboot: the symlink goes away and the device object is deleted. The mapped
  code and the driver object stay resident (manual-map leak) - that is the
  documented trade-off from the old project.

  The IRP is completed *before* the device object is deleted, and the delete
  itself runs on a work item: the I/O manager must not be inside our device
  object when it disappears. Open handles keep a reference to the device
  object, so memory is released when the last handle is closed.
----------------------------------------------------------------------------*/

static VOID
WhUnloadWorker(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_opt_ PVOID Context)
{
    PIO_WORKITEM workItem = (PIO_WORKITEM)Context;

    UNREFERENCED_PARAMETER(DeviceObject);

    WhUnload(NULL);

    if (workItem != NULL) {
        IoFreeWorkItem(workItem);
    }
}

static NTSTATUS
WhUnloadIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    PIO_WORKITEM     workItem = NULL;
    PDEVICE_OBJECT   deviceObject;

    UNREFERENCED_PARAMETER(Stack);
    UNREFERENCED_PARAMETER(Context);

    if (InterlockedExchange(&g_UnloadStarted, 1) != 0) {
        /* already unloaded or on the way out */
        return WhComplete(Irp, STATUS_SUCCESS, 0);
    }

    deviceObject = g_DeviceObject;

    /* The name goes away here, in the caller's context, before the IRP
       completes. Measured reason: the teardown runs on a DelayedWorkQueue work
       item, and that queue can lag by seconds under load - so the client sent
       UNLOAD, got STATUS_SUCCESS, reopened the name half a second later and
       found the device still there. The link is the only thing that has to be
       gone for the caller to see "dropped", and IoDeleteSymbolicLink is safe
       from device control, so it is done synchronously. Only the device object
       itself is deferred: the I/O manager must not be inside it when it
       disappears. */
    if (g_SymbolicLink) {
        __try {
            IoDeleteSymbolicLink(&g_SymbolicLinkName);
            g_SymbolicLink = FALSE;
            InterlockedExchange(&g_DbgLinkGone, 1);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
        }
    }

    if (deviceObject != NULL) {
        /* Allocation on a live device object may raise (a torn-down device
           object, a driver object already gone). Never let that escape: an
           exception here is a bug check. Falling back to the synchronous
           path is fine, it only costs us the deferred delete. */
        __try {
            workItem = IoAllocateWorkItem(deviceObject);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            workItem = NULL;
            InterlockedIncrement(&g_DbgWorkItemFail);
            InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
        }
    }

    WhComplete(Irp, STATUS_SUCCESS, 0);

    if (workItem != NULL) {
        __try {
            IoQueueWorkItem(workItem, WhUnloadWorker, DelayedWorkQueue, workItem);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            InterlockedIncrement(&g_DbgWorkItemFail);
            InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
            IoFreeWorkItem(workItem);
            WhUnload(NULL);
        }
    }
    else {
        /* No work item: free the name synchronously instead. The device
           object then survives until reboot, but \\.\NocturneCore is usable
           for the next mapping, which is the whole point of this IOCTL. */
        WhUnload(NULL);
    }

    return STATUS_SUCCESS;
}

/*----------------------------------------------------------------------------
  READ: legacy METHOD_BUFFERED (0x226804)
----------------------------------------------------------------------------*/

static NTSTATUS
WhReadBuffered(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG        inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG        outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID        buffer       = Irp->AssociatedIrp.SystemBuffer;
    WH_READ_REQ  request;
    ULONG        status;
    SIZE_T       copied = 0;

    if (buffer == NULL || inputLength != sizeof(WH_READ_REQ)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < WH_HEADER_SIZE) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }
    /* The I/O manager already allocated max(in,out) nonpaged bytes for this
       path. Refuse anything bigger than the legacy cap up front. */
    if (outputLength > WH_MAX_READ_LEGACY + WH_HEADER_SIZE) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    if (request.Reserved != 0) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }

    status = WhValidateRangeKernel(request.Address, request.Size, WH_MAX_READ_LEGACY);
    if (status != WH_ST_OK) {
        WhWriteHeader(buffer, status, 0);
        return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE);
    }

    if (outputLength < WH_HEADER_SIZE + request.Size) {
        WhWriteHeader(buffer, WH_ST_TOO_BIG, 0);
        return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE);
    }

    status = WhReadProcess(Context,
                           (PUCHAR)buffer + WH_HEADER_SIZE,
                           request.Address,
                           request.Size,
                           &copied);

    WhWriteHeader(buffer, status, (ULONG)copied);

    return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE + (ULONG)copied);
}

/*----------------------------------------------------------------------------
  READ: METHOD_OUT_DIRECT (0x226806) - the fast path.
  The I/O manager locked the caller's output pages and gave us an MDL; we
  copy straight into that mapping, so there is exactly one copy and no
  per-call nonpaged buffer.
----------------------------------------------------------------------------*/

static NTSTATUS
WhReadDirect(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG        inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG        outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID        buffer       = Irp->AssociatedIrp.SystemBuffer;
    PVOID        mapped;
    WH_READ_REQ  request;
    ULONG        status;
    SIZE_T       copied = 0;

    if (buffer == NULL || inputLength != sizeof(WH_READ_REQ)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < WH_HEADER_SIZE || outputLength > WH_MAX_DIRECT_OUT) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }
    if (Irp->MdlAddress == NULL) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }

    mapped = MmGetSystemAddressForMdlSafe(Irp->MdlAddress,
                                          NormalPagePriority | MdlMappingNoExecute);
    if (mapped == NULL) {
        return WhComplete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    if (request.Reserved != 0) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }

    status = WhValidateRangeKernel(request.Address, request.Size, WH_MAX_READ);
    if (status != WH_ST_OK) {
        WhWriteHeader(mapped, status, 0);
        return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE);
    }

    if (outputLength < WH_HEADER_SIZE + request.Size) {
        WhWriteHeader(mapped, WH_ST_TOO_BIG, 0);
        return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE);
    }

    status = WhReadProcess(Context,
                           (PUCHAR)mapped + WH_HEADER_SIZE,
                           request.Address,
                           request.Size,
                           &copied);

    WhWriteHeader(mapped, status, (ULONG)copied);

    return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE + (ULONG)copied);
}

/*----------------------------------------------------------------------------
  READ: METHOD_NEITHER (0x226807) - explicit MDL.
  Same result as OUT_DIRECT but the driver builds and locks the MDL itself,
  which lets it reject an oversized output buffer before any pages are
  locked. Probing and locking happen in the caller's context, the copy
  happens attached to the target.
----------------------------------------------------------------------------*/

static NTSTATUS
WhReadMdl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG       outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID       input        = Stack->Parameters.DeviceIoControl.Type3InputBuffer;
    PVOID       output       = Irp->UserBuffer;
    PMDL        mdl;
    PVOID       mapped;
    WH_READ_REQ request;
    ULONG       status;
    SIZE_T      copied = 0;
    ULONG       headerStatus;

    if (input == NULL || output == NULL) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < WH_HEADER_SIZE || outputLength > WH_MAX_DIRECT_OUT) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    __try {
        ProbeForRead(input, sizeof(request), 1);
        RtlCopyMemory(&request, input, sizeof(request));
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return WhComplete(Irp, STATUS_ACCESS_VIOLATION, 0);
    }

    if (request.Reserved != 0) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }

    status = WhValidateRangeKernel(request.Address, request.Size, WH_MAX_READ);
    headerStatus = status;

    if (headerStatus == WH_ST_OK && outputLength < WH_HEADER_SIZE + request.Size) {
        headerStatus = WH_ST_TOO_BIG;
    }

    if (headerStatus != WH_ST_OK) {
        __try {
            ProbeForWrite(output, WH_HEADER_SIZE, 1);
            WhWriteHeader(output, headerStatus, 0);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return WhComplete(Irp, STATUS_ACCESS_VIOLATION, 0);
        }
        return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE);
    }

    __try {
        ProbeForWrite(output, outputLength, 1);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return WhComplete(Irp, STATUS_ACCESS_VIOLATION, 0);
    }

    mdl = IoAllocateMdl(output, outputLength, FALSE, FALSE, NULL);
    if (mdl == NULL) {
        return WhComplete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    }

    __try {
        MmProbeAndLockPages(mdl, UserMode, IoModifyAccess);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        IoFreeMdl(mdl);
        return WhComplete(Irp, STATUS_ACCESS_VIOLATION, 0);
    }

    mapped = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
    if (mapped == NULL) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return WhComplete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    }

    status = WhReadProcess(Context,
                           (PUCHAR)mapped + WH_HEADER_SIZE,
                           request.Address,
                           request.Size,
                           &copied);

    WhWriteHeader(mapped, status, (ULONG)copied);

    MmUnlockPages(mdl);
    IoFreeMdl(mdl);

    return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE + (ULONG)copied);
}

/*----------------------------------------------------------------------------
  LOOKUP (0x22680C)
----------------------------------------------------------------------------*/

static NTSTATUS
WhLookup(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG     outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID     buffer       = Irp->AssociatedIrp.SystemBuffer;
    PEPROCESS process;
    PVOID     base;

    if (outputLength < sizeof(ULONG64) || buffer == NULL) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    process = WhCurrentProcess(Context);
    if (process == NULL) {
        return WhComplete(Irp, STATUS_INVALID_DEVICE_STATE, 0);
    }

    base = PsGetProcessSectionBaseAddress(process);
    if (base == NULL) {
        return WhComplete(Irp, STATUS_NOT_FOUND, 0);
    }

    *(ULONG64 *)buffer = (ULONG64)(ULONG_PTR)base;

    return WhComplete(Irp, STATUS_SUCCESS, sizeof(ULONG64));
}

/*----------------------------------------------------------------------------
  WRITE (0x226810 legacy BUFFERED, 0x226811 IN_DIRECT)
  Input: {u64 addr; u32 size; u32 0; data[size]}.  Output: 12-byte header.
----------------------------------------------------------------------------*/

static NTSTATUS
WhWriteCore(
    _In_ PIRP Irp,
    _In_opt_ PWH_FILE_CONTEXT Context,
    _In_reads_bytes_(16) const VOID *Header,
    _In_reads_bytes_opt_(_Size) const VOID *Data,
    _In_ ULONG InputLength,
    _In_ ULONG OutputLength,
    _Inout_ PVOID Output)
{
    WH_WRITE_REQ request;
    PEPROCESS    process;
    KAPC_STATE   apcState;
    ULONG        status;
    SIZE_T       copied = 0;
    BOOLEAN      attached = FALSE;

    if (Output == NULL || OutputLength < WH_HEADER_SIZE) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    RtlCopyMemory(&request, Header, sizeof(request));

    if (request.Reserved != 0) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (InputLength < sizeof(WH_WRITE_REQ) ||
        InputLength - sizeof(WH_WRITE_REQ) < request.Size) {
        WhWriteHeader(Output, WH_ST_TOO_BIG, 0);
        return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE);
    }

    status = WhValidateRange(request.Address, request.Size, WH_MAX_WRITE);
    if (status != WH_ST_OK) {
        WhWriteHeader(Output, status, 0);
        return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE);
    }

    process = WhCurrentProcess(Context);
    if (process == NULL) {
        WhWriteHeader(Output, WH_ST_NO_PROCESS, 0);
        return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE);
    }
    if (!WH_AT_SAFE_IRQL()) {
        WhWriteHeader(Output, WH_ST_NO_PROCESS, 0);
        return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE);
    }

    __try {
        KeStackAttachProcess(process, &apcState);
        attached = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        attached = FALSE;
    }

    if (!attached) {
        WhWriteHeader(Output, WH_ST_NO_PROCESS, 0);
        return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE);
    }

    status = WhCopyToProcess(request.Address, Data, request.Size, &copied);

    KeUnstackDetachProcess(&apcState);

    WhWriteHeader(Output, status, (ULONG)copied);

    return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE);
}

static NTSTATUS
WhWriteBuffered(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buffer       = Irp->AssociatedIrp.SystemBuffer;

    if (buffer == NULL || inputLength < sizeof(WH_WRITE_REQ)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }

    return WhWriteCore(Irp,
                       Context,
                       buffer,
                       (const PUCHAR)buffer + sizeof(WH_WRITE_REQ),
                       inputLength,
                       outputLength,
                       buffer);
}

static NTSTATUS
WhWriteDirect(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID output       = Irp->AssociatedIrp.SystemBuffer;
    PVOID mapped;

    if (inputLength < sizeof(WH_WRITE_REQ) || Irp->MdlAddress == NULL) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }

    mapped = MmGetSystemAddressForMdlSafe(Irp->MdlAddress,
                                          NormalPagePriority | MdlMappingNoExecute);
    if (mapped == NULL) {
        return WhComplete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    }

    return WhWriteCore(Irp,
                       Context,
                       mapped,
                       (const PUCHAR)mapped + sizeof(WH_WRITE_REQ),
                       inputLength,
                       outputLength,
                       output);
}

/*----------------------------------------------------------------------------
  ATTACH (0x22A800) / DETACH (0x22A808)
----------------------------------------------------------------------------*/

static VOID
WhRetireProcess(
    _Inout_ PWH_FILE_CONTEXT Context,
    _In_opt_ PEPROCESS OldProcess)
{
    PEPROCESS older;

    if (OldProcess == NULL) {
        return;
    }

    /* Deferred dereference: a READ on another thread may still hold a
       snapshot of OldProcess. Keep one generation alive until the next swap
       or until CLOSE, then drop it. */
    older = (PEPROCESS)InterlockedExchangePointer(
                (PVOID volatile *)&Context->Retired, (PVOID)OldProcess);

    if (WhObjectLooksSane(older)) {
        ObDereferenceObject(older);
    }
}

static NTSTATUS
WhAttachIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG         inputLength = Stack->Parameters.DeviceIoControl.InputBufferLength;
    PVOID         buffer      = Irp->AssociatedIrp.SystemBuffer;
    WH_ATTACH_REQ request;
    PEPROCESS     process = NULL;
    PEPROCESS     previous;
    NTSTATUS      status;

    if (Context == NULL) {
        return WhComplete(Irp, STATUS_INVALID_DEVICE_STATE, 0);
    }
    if (buffer == NULL || inputLength != sizeof(WH_ATTACH_REQ)) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }

    RtlCopyMemory(&request, buffer, sizeof(request));
    if (request.Reserved != 0 || request.ProcessId == 0) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }

    status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)request.ProcessId, &process);
    if (!NT_SUCCESS(status)) {
        return WhComplete(Irp, status, 0);
    }

    previous = (PEPROCESS)InterlockedExchangePointer(
                   (PVOID volatile *)&Context->Process, (PVOID)process);

    WhRetireProcess(Context, previous);

    Context->BatchActive = FALSE;
    Context->BatchOwner  = 0;

    /* The OB handle filter targets the same process only when the filter is
       armed. Calling WhObSetTarget unconditionally takes a second reference on
       every ATTACH and hands the filter a process it will keep dereferencing
       after the handle is closed - which is how a 0x1E in ObfDereferenceObject
       happens. The filter is opt-in, so the target follows it. */
    if (g_ObRegistration != NULL) {
        WhObSetTarget(process);
    }

    return WhComplete(Irp, STATUS_SUCCESS, 0);
}

static NTSTATUS
WhDetachIoctl(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    PEPROCESS previous;

    UNREFERENCED_PARAMETER(Stack);

    if (Context == NULL) {
        return WhComplete(Irp, STATUS_INVALID_DEVICE_STATE, 0);
    }

    previous = (PEPROCESS)InterlockedExchangePointer(
                   (PVOID volatile *)&Context->Process, NULL);

    WhRetireProcess(Context, previous);

    Context->BatchActive = FALSE;
    Context->BatchOwner  = 0;

    return WhComplete(Irp, STATUS_SUCCESS, 0);
}

/*----------------------------------------------------------------------------
  BEGIN_BATCH (0x22A810) / END_BATCH (0x22A814)

  These two are an advisory window marker, deliberately NOT a held attach.
  KeStackAttachProcess/ApcState cannot outlive the system call that created
  it: a user-mode thread that returns to user mode while still attached
  continues in the target process's address space, with the client's own
  code pages unmapped - instant crash of the calling process. A held attach
  would also have to be unwound by the very same thread, and CLOSE from a
  different thread would leave a dangling attachment.

  What they do: validate that the handle has a live target process and mark
  the (handle, thread) window, which READ_DIRECT uses to skip the context
  sanity check. The real "one attach for many reads" is BATCH_READ below,
  which keeps the attach inside a single IRP.
----------------------------------------------------------------------------*/

static NTSTATUS
WhBatchBegin(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    UNREFERENCED_PARAMETER(Stack);

    if (Context == NULL || WhCurrentProcess(Context) == NULL) {
        return WhComplete(Irp, STATUS_INVALID_DEVICE_STATE, 0);
    }

    Context->BatchOwner  = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
    Context->BatchActive = TRUE;

    return WhComplete(Irp, STATUS_SUCCESS, 0);
}

static NTSTATUS
WhBatchEnd(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    UNREFERENCED_PARAMETER(Stack);

    if (Context == NULL) {
        return WhComplete(Irp, STATUS_INVALID_DEVICE_STATE, 0);
    }

    Context->BatchActive = FALSE;
    Context->BatchOwner  = 0;

    return WhComplete(Irp, STATUS_SUCCESS, 0);
}

/*----------------------------------------------------------------------------
  BATCH_READ (0x22A822) - one attach, many ranges.

  Input : {u32 count; u32 0} then count * {u64 addr; u32 size; u32 0},
          count in 1..64, sum(size) <= 8 MiB.
  Output: {u32 status; u32 copied; u32 0}
          count * {u32 item_status; u32 item_copied}
          data slots, item i at 12 + 8*count + sum(size[0..i-1]),
          each slot is size[i] bytes (undefined when item_status != 0).
----------------------------------------------------------------------------*/

static NTSTATUS
WhBatchRead(
    _In_ PIRP Irp,
    _In_ PIO_STACK_LOCATION Stack,
    _In_opt_ PWH_FILE_CONTEXT Context)
{
    ULONG        inputLength  = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG        outputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID        buffer       = Irp->AssociatedIrp.SystemBuffer;
    PVOID        mapped;
    PWH_BATCH_HDR     header;
    PWH_BATCH_ITEM    items;
    PWH_BATCH_RESULT  results;
    PEPROCESS    process;
    KAPC_STATE   apcState;
    ULONG64      total;
    ULONG        count;
    ULONG        index;
    ULONG        offset;
    ULONG        totalCopied = 0;
    ULONG        aggregate;
    ULONG        firstFailure = WH_ST_OK;
    SIZE_T       copied;
    ULONG        status;
    BOOLEAN      attached = FALSE;
    BOOLEAN      anyOk = FALSE;
    BOOLEAN      anyFailure = FALSE;

    if (buffer == NULL || inputLength < WH_BATCH_HDR_SIZE) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < WH_HEADER_SIZE || outputLength > WH_MAX_DIRECT_OUT) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }
    if (Irp->MdlAddress == NULL) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }

    header = (PWH_BATCH_HDR)buffer;
    count  = header->Count;

    if (header->Reserved != 0 || count == 0 || count > WH_MAX_BATCH_ITEMS) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (inputLength != WH_BATCH_HDR_SIZE + count * WH_BATCH_ITEM_SIZE) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }
    if (outputLength < WH_HEADER_SIZE + count * WH_BATCH_RESULT_SIZE) {
        return WhComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    items = (PWH_BATCH_ITEM)((PUCHAR)buffer + WH_BATCH_HDR_SIZE);

    total = 0;
    for (index = 0; index < count; ++index) {
        if (items[index].Reserved != 0) {
            return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
        }
        total += items[index].Size;
        if (total > WH_MAX_BATCH_BYTES) {
            mapped = MmGetSystemAddressForMdlSafe(Irp->MdlAddress,
                                                  NormalPagePriority | MdlMappingNoExecute);
            if (mapped == NULL) {
                return WhComplete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
            }
            WhWriteHeader(mapped, WH_ST_TOO_BIG, 0);
            return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE);
        }
    }

    if ((ULONG64)outputLength <
        (ULONG64)WH_HEADER_SIZE + (ULONG64)count * WH_BATCH_RESULT_SIZE + total) {
        mapped = MmGetSystemAddressForMdlSafe(Irp->MdlAddress,
                                              NormalPagePriority | MdlMappingNoExecute);
        if (mapped == NULL) {
            return WhComplete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
        }
        WhWriteHeader(mapped, WH_ST_TOO_BIG, 0);
        return WhComplete(Irp, STATUS_SUCCESS, WH_HEADER_SIZE);
    }

    mapped = MmGetSystemAddressForMdlSafe(Irp->MdlAddress,
                                          NormalPagePriority | MdlMappingNoExecute);
    if (mapped == NULL) {
        return WhComplete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    }

    results = (PWH_BATCH_RESULT)((PUCHAR)mapped + WH_HEADER_SIZE);

    process = WhCurrentProcess(Context);
    if (process == NULL || !WH_AT_SAFE_IRQL()) {
        for (index = 0; index < count; ++index) {
            results[index].Status = WH_ST_NO_PROCESS;
            results[index].Copied = 0;
        }
        WhWriteHeader(mapped, WH_ST_NO_PROCESS, 0);
        return WhComplete(Irp, STATUS_SUCCESS,
                          WH_HEADER_SIZE + count * WH_BATCH_RESULT_SIZE);
    }

    __try {
        KeStackAttachProcess(process, &apcState);
        attached = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        attached = FALSE;
    }

    if (!attached) {
        for (index = 0; index < count; ++index) {
            results[index].Status = WH_ST_NO_PROCESS;
            results[index].Copied = 0;
        }
        WhWriteHeader(mapped, WH_ST_NO_PROCESS, 0);
        return WhComplete(Irp, STATUS_SUCCESS,
                          WH_HEADER_SIZE + count * WH_BATCH_RESULT_SIZE);
    }

    offset = WH_HEADER_SIZE + count * WH_BATCH_RESULT_SIZE;

    for (index = 0; index < count; ++index) {
        copied = 0;

        status = WhValidateRangeKernel(items[index].Address,
                                       items[index].Size,
                                       WH_MAX_BATCH_BYTES);
        if (status == WH_ST_OK) {
            status = WhCopyFromProcess((PUCHAR)mapped + offset,
                                       items[index].Address,
                                       items[index].Size,
                                       &copied);
        }

        results[index].Status = status;
        results[index].Copied = (ULONG)copied;
        totalCopied += (ULONG)copied;

        if (status == WH_ST_OK) {
            anyOk = TRUE;
        }
        else {
            anyFailure = TRUE;
            if (firstFailure == WH_ST_OK) {
                firstFailure = status;
            }
        }

        offset += items[index].Size;
    }

    KeUnstackDetachProcess(&apcState);

    if (!anyFailure) {
        aggregate = WH_ST_OK;
    }
    else if (anyOk) {
        aggregate = WH_ST_PARTIAL;
    }
    else {
        aggregate = firstFailure;
    }

    WhWriteHeader(mapped, aggregate, totalCopied);

    return WhComplete(Irp, STATUS_SUCCESS,
                      WH_HEADER_SIZE + count * WH_BATCH_RESULT_SIZE + (ULONG)total);
}

/*----------------------------------------------------------------------------
  Dispatch
----------------------------------------------------------------------------*/

static NTSTATUS
WhUnsupported(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    return WhComplete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

static NTSTATUS
WhDeviceControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp)
{
    PIO_STACK_LOCATION stack      = IoGetCurrentIrpStackLocation(Irp);
    ULONG              code       = stack->Parameters.DeviceIoControl.IoControlCode;
    PFILE_OBJECT       fileObject = stack->FileObject;
    PWH_FILE_CONTEXT   context    = NULL;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (Irp->RequestorMode != UserMode) {
        return WhComplete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }

    if (fileObject != NULL) {
        context = (PWH_FILE_CONTEXT)fileObject->FsContext;
        if (context != NULL && context->Magic != WH_CTX_MAGIC) {
            context = NULL;
        }
    }

    switch (code) {
    case WH_CTL_READ:
        return WhReadBuffered(Irp, stack, context);

    case WH_CTL_READ_DIRECT:
        return WhReadDirect(Irp, stack, context);

    case WH_CTL_READ_MDL:
        return WhReadMdl(Irp, stack, context);

    case WH_CTL_LOOKUP:
        return WhLookup(Irp, stack, context);

    case WH_CTL_WRITE:
        return WhWriteBuffered(Irp, stack, context);

    case WH_CTL_WRITE_DIRECT:
        return WhWriteDirect(Irp, stack, context);

    case WH_CTL_ATTACH:
        return WhAttachIoctl(Irp, stack, context);

    case WH_CTL_DETACH:
        return WhDetachIoctl(Irp, stack, context);

    case WH_CTL_BATCH_BEGIN:
        return WhBatchBegin(Irp, stack, context);

    case WH_CTL_BATCH_END:
        return WhBatchEnd(Irp, stack, context);

    case WH_CTL_BATCH_READ:
        return WhBatchRead(Irp, stack, context);

    case WH_CTL_UNLOAD:
        return WhUnloadIoctl(Irp, stack, context);

    case WH_CTL_PROTECT:
        return WhProtectIoctl(Irp, stack, context);

    case WH_CTL_READ_MULTI:
        return WhReadMultiIoctl(Irp, stack, context);

    case WH_CTL_ALLOC:
        return WhAllocIoctl(Irp, stack, context);

    case WH_CTL_FREE:
        return WhFreeIoctl(Irp, stack, context);

    case WH_CTL_MODULE:
        return WhModuleIoctl(Irp, stack, context);

    case WH_CTL_QUERY:
        return WhQueryIoctl(Irp, stack, context);

    case WH_CTL_DIAG:
        return WhDiagIoctl(Irp, stack, context);

    case WH_CTL_CALL:
        return WhCallIoctl(Irp, stack, context);

    case WH_CTL_APCCALL:
        return WhApcCallIoctl(Irp, stack, context);

    case WH_CTL_OBREG:
        return WhObRegIoctl(Irp, stack, context);

    case WH_CTL_EXEC:
        return WhExecIoctl(Irp, stack, context);

    case WH_CTL_HIDE:
        return WhHideIoctl(Irp, stack, context);

    case WH_CTL_DRVHIDE:
        return WhDrvHideIoctl(Irp, stack, context);

    case WH_CTL_OSINFO:
        return WhOsInfoIoctl(Irp, stack, context);

    default:
        return WhUnsupported(DeviceObject, Irp);
    }
}

/*----------------------------------------------------------------------------
  CREATE / CLEANUP / CLOSE
----------------------------------------------------------------------------*/

static NTSTATUS
WhCreate(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT       fileObject = stack->FileObject;
    PWH_FILE_CONTEXT   context;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (fileObject == NULL) {
        return WhComplete(Irp, STATUS_INVALID_PARAMETER, 0);
    }

    if (fileObject->FsContext != NULL) {
        return WhComplete(Irp, STATUS_SUCCESS, 0);
    }

    context = (PWH_FILE_CONTEXT)ExAllocatePoolWithTag(NonPagedPool,
                                                      sizeof(WH_FILE_CONTEXT),
                                                      WH_POOL_TAG);
    if (context == NULL) {
        return WhComplete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    }

    RtlZeroMemory(context, sizeof(WH_FILE_CONTEXT));
    context->Magic = WH_CTX_MAGIC;

    fileObject->FsContext = context;

    return WhComplete(Irp, STATUS_SUCCESS, 0);
}

/* CLEANUP can arrive while another thread is still inside an IOCTL on the
   same handle, so the context is released in CLOSE only (the I/O manager
   sends CLOSE after the last reference to the file object is gone). */
static NTSTATUS
WhCleanup(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    return WhComplete(Irp, STATUS_SUCCESS, 0);
}

static NTSTATUS
WhClose(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PFILE_OBJECT       fileObject = stack->FileObject;
    PWH_FILE_CONTEXT   context;
    PEPROCESS          process;
    PEPROCESS          retired;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (fileObject == NULL) {
        return WhComplete(Irp, STATUS_SUCCESS, 0);
    }

    context = (PWH_FILE_CONTEXT)fileObject->FsContext;
    if (context == NULL) {
        return WhComplete(Irp, STATUS_SUCCESS, 0);
    }

    fileObject->FsContext = NULL;

    if (context->Magic != WH_CTX_MAGIC) {
        return WhComplete(Irp, STATUS_SUCCESS, 0);
    }
    context->Magic = 0;

    process = (PEPROCESS)InterlockedExchangePointer(
                  (PVOID volatile *)&context->Process, NULL);
    retired = (PEPROCESS)InterlockedExchangePointer(
                  (PVOID volatile *)&context->Retired, NULL);

    if (WhObjectLooksSane(process)) {
        ObDereferenceObject(process);
    }
    if (retired != process && WhObjectLooksSane(retired)) {
        ObDereferenceObject(retired);
    }

    ExFreePoolWithTag(context, WH_POOL_TAG);

    return WhComplete(Irp, STATUS_SUCCESS, 0);
}

/*----------------------------------------------------------------------------
  Unload / init / entry
----------------------------------------------------------------------------*/

static VOID
WhUnload(
    _In_ PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symbolicLink;

    UNREFERENCED_PARAMETER(DriverObject);

    /* Fifth revision: the process filter goes first. A callback registration
       that outlived its driver is a use-after-free the kernel cannot detect,
       so this is not conditional on anything. */
    (VOID)WhObSetEnabled(FALSE);
    WhObSetTarget(NULL);

    if (g_SymbolicLink) {
        /* Use the link name captured when the device was created. Rebuilding it
           here would overwrite the static buffers the live device still points
           at, and the next IoCreateDevice would then see a collision. */
        IoDeleteSymbolicLink(&g_SymbolicLinkName);
        g_SymbolicLink = FALSE;
    }
    if (g_DeviceObject != NULL) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
    }
}

/*----------------------------------------------------------------------------
  Strict access control for \\.\NocturneCore.

  Builds the security descriptor that SDDL_DEVOBJ_SYS_ALL_ADM_ALL stands for -
  "D:P(A;;GA;;;SY)(A;;GA;;;BA)" - and welds it onto the freshly created device
  object. Two ACEs, both GENERIC_ALL: SYSTEM (S-1-5-18) and the built-in
  Administrators group (S-1-5-32-544). Nothing else, and the DACL is protected
  (SE_DACL_PROTECTED, the "P" in D:P) so an inheritable ACE from a parent
  container can never widen it.

  Everything here is a static ntoskrnl import that a manual mapper resolves by
  name like any other: RtlInitializeSid / RtlSubAuthoritySid /
  RtlCreateAcl / RtlAddAccessAllowedAce / RtlCreateSecurityDescriptor /
  RtlSetDaclSecurityDescriptor / RtlAbsoluteToSelfRelativeSD /
  ObOpenObjectByPointer / ZwSetSecurityObject / ZwClose. No function pointer,
  no MmGetSystemRoutineAddress, no argument-shifting prototype of a system
  call - the failure mode of the 0x1E bug check is structurally absent.

  A device object has no handle of its own, so the DACL is applied the
  documented way: open a kernel handle to the object with WRITE_DAC and set
  DACL_SECURITY_INFORMATION on it. Runs in DriverEntry, i.e. PASSIVE_LEVEL,
  which is what ObOpenObjectByPointer and the Rtl* calls require.

  Returns STATUS_SUCCESS only if the DACL is really on the object. The caller
  turns any other status into a failed DriverEntry (device deleted, no symlink,
  nothing published) and the status is visible in DIAG.AclStatus.
----------------------------------------------------------------------------*/

#define WH_ACL_BUFFER_SIZE          256u

/* The current WDK headers do not declare this one data export (wdmsec.lib
   declares it for itself, which is why the probe image shows it imported).
   Same shape as the symbols wdm.h:49385 does declare for this exact family -
   extern POBJECT_TYPE *IoFileObjectType, used as *IoFileObjectType - so this
   mirrors the header convention rather than inventing a call signature. A data
   symbol has no calling convention and cannot shift arguments, so it cannot
   reproduce the 0x1E failure; there is no routine prototype anywhere here. */
extern POBJECT_TYPE *IoDeviceObjectType;

static NTSTATUS
WhSetDeviceSecurity(
    _In_ PDEVICE_OBJECT DeviceObject)
{
    SECURITY_DESCRIPTOR        absoluteSd;
    UCHAR                      daclBuffer[WH_ACL_BUFFER_SIZE];
    PACL                       dacl = (PACL)daclBuffer;
    PSECURITY_DESCRIPTOR       relative = NULL;
    ULONG                      relativeLength = 0;
    SID_IDENTIFIER_AUTHORITY   ntAuthority = SECURITY_NT_AUTHORITY;
    UCHAR                      systemSidBuffer[SECURITY_MAX_SID_SIZE];
    UCHAR                      adminsSidBuffer[SECURITY_MAX_SID_SIZE];
    PSID                       systemSid = (PSID)systemSidBuffer;
    PSID                       adminsSid = (PSID)adminsSidBuffer;
    HANDLE                     deviceHandle = NULL;
    NTSTATUS                   status;

    /* S-1-5-18: SECURITY_NT_AUTHORITY, one sub-authority, 18. */
    status = RtlInitializeSid(systemSid, &ntAuthority, 1);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    *RtlSubAuthoritySid(systemSid, 0) = SECURITY_LOCAL_SYSTEM_RID;

    /* S-1-5-32-544: SECURITY_NT_AUTHORITY, 32, 544. */
    status = RtlInitializeSid(adminsSid, &ntAuthority, 2);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    *RtlSubAuthoritySid(adminsSid, 0) = SECURITY_BUILTIN_DOMAIN_RID;
    *RtlSubAuthoritySid(adminsSid, 1) = DOMAIN_ALIAS_RID_ADMINS;

    status = RtlCreateAcl(dacl, sizeof(daclBuffer), ACL_REVISION);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = RtlAddAccessAllowedAce(dacl, ACL_REVISION, GENERIC_ALL, systemSid);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = RtlAddAccessAllowedAce(dacl, ACL_REVISION, GENERIC_ALL, adminsSid);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = RtlCreateSecurityDescriptor(&absoluteSd, SECURITY_DESCRIPTOR_REVISION);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* DaclPresent = TRUE, not defaulted: this DACL is the authoritative one. */
    status = RtlSetDaclSecurityDescriptor(&absoluteSd, TRUE, dacl, FALSE);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* The "P" of D:P. Without it the object could still pick up inherited
       ACEs wherever it happens to sit in the namespace. */
    absoluteSd.Control |= SE_DACL_PROTECTED;

    /* Two steps, the way wdmsec.lib does it: ask for the size, then convert
       into an exactly sized buffer. A fixed stack buffer is not enough - the
       self-relative form of even this two-ACE descriptor is 276 bytes on the
       current build, so a guess here would fail closed at init. */
    status = RtlAbsoluteToSelfRelativeSD(&absoluteSd, NULL, &relativeLength);
    if (status != STATUS_BUFFER_TOO_SMALL || relativeLength == 0) {
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }

    relative = (PSECURITY_DESCRIPTOR)ExAllocatePoolWithTag(NonPagedPool,
                                                           relativeLength,
                                                           WH_POOL_TAG);
    if (relative == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = RtlAbsoluteToSelfRelativeSD(&absoluteSd, relative, &relativeLength);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(relative, WH_POOL_TAG);
        return status;
    }

    status = ObOpenObjectByPointer(DeviceObject,
                                   OBJ_KERNEL_HANDLE,
                                   NULL,
                                   WRITE_DAC,
                                   *IoDeviceObjectType,
                                   KernelMode,
                                   &deviceHandle);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(relative, WH_POOL_TAG);
        return status;
    }

    status = ZwSetSecurityObject(deviceHandle,
                                 DACL_SECURITY_INFORMATION,
                                 relative);

    ZwClose(deviceHandle);
    ExFreePoolWithTag(relative, WH_POOL_TAG);

    return status;
}

/*----------------------------------------------------------------------------
  Initialization.

  The point of this rewrite: DriverEntry must not be able to fault. The
  previous build crashed right here, in nt!IoCreateDeviceSecure+0x44, because
  the hand-written prototype of that function was missing the BOOLEAN
  Exclusive argument. What remains now:

    * no dynamic resolution at all - every call below is a static import that
      the mapper resolves from the import table, i.e. the same class of call
      the earlier builds already make;
    * no IoCreateDeviceSecure and no device class GUID (see the header comment
      for the two independent reasons); the strict DACL is applied by
      WhSetDeviceSecurity with Rtl, Ob and Zw static imports instead, and if
      that fails the init fails - it is never skipped silently;
    * no work item, no KEVENT, no PEB lookup: those are created on first use,
      inside the IOCTL that needs them, by code that handles allocation
      failure;
    * the device is published (g_DeviceObject) only after the dispatch table,
      DriverUnload and the symlink are in place, so no IRP can reach a
      half-initialized driver;
    * the calls that touch system structures are inside __try: an exception in
      the DriverEntry of a manual-mapped image is a bug check, a returned
      status is not.

  Order, and why:

      1. DriverObject != NULL   IoCreateDriver supplies a real one; a mapper
                                that calls DriverEntry directly may pass junk
      2. dispatch table         a device with a NULL MajorFunction is an AV
      3. IoCreateDevice
      3b. strict DACL          SYSTEM + Administrators only, see above
      4. symlink                fatal on failure: no name, nothing works
      5. no alias              one name only, the loader publishes its own
      6. DO_DEVICE_INITIALIZING off, globals published last
----------------------------------------------------------------------------*/

/* Build \Device\<base><suffix> and \DosDevices\<base><suffix>.
   The suffix comes from the NameSuffix value of the service key that loaded
   this image. A manual map does not create such a key, so the default name is
   used - which is exactly what a background mapper wants. */
static VOID
WhBuildDeviceNames(
    _Out_ PUNICODE_STRING Device,
    _Out_ PUNICODE_STRING Link)
{
    static WCHAR deviceBuffer[WH_NAME_BUFFER_CHARS];
    static WCHAR linkBuffer[WH_NAME_BUFFER_CHARS];
    UNICODE_STRING base;
    WCHAR          suffix[64];
    ULONG          suffixChars = 0;

    suffix[0] = 0;
    suffixChars = 0;

    /* The mapper patches the suffix straight into this image before it is
       copied into the pool: a fixed buffer in .data with a magic guard in front
       of it. Nothing is read from the registry - the earlier scan walked only
       the first 512 service keys, which is why a real machine with more keys
       never found its own and every mapping fell back to the default name. */
    __try {
        if (g_WhDeviceNameSlot.Magic == WH_NAME_MAGIC) {
            ULONG i;

            for (i = 0; i < WH_NAME_SUFFIX_CHARS && i < 63; ++i) {
                if (g_WhDeviceNameSlot.Suffix[i] == 0) {
                    break;
                }
                suffix[i] = g_WhDeviceNameSlot.Suffix[i];
            }
            suffix[i] = 0;
            suffixChars = i;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        suffix[0] = 0;
        suffixChars = 0;
    }

    /* No registry read at all: the suffix travels inside the image. */
    (void)base;

    {
        ULONG i;
        ULONG j = 0;
        const WCHAR *deviceBase   = WH_DEVICE_NAME_BASE;
        const WCHAR *linkBase     = WH_SYMLINK_NAME_BASE;

        for (i = 0; deviceBase[i] != 0 && j + 1 < WH_NAME_BUFFER_CHARS; ++i) {
            deviceBuffer[j++] = deviceBase[i];
        }
        for (i = 0; i < suffixChars && j + 1 < WH_NAME_BUFFER_CHARS; ++i) {
            deviceBuffer[j++] = suffix[i];
        }
        deviceBuffer[j] = 0;

        j = 0;
        for (i = 0; linkBase[i] != 0 && j + 1 < WH_NAME_BUFFER_CHARS; ++i) {
            linkBuffer[j++] = linkBase[i];
        }
        for (i = 0; i < suffixChars && j + 1 < WH_NAME_BUFFER_CHARS; ++i) {
            linkBuffer[j++] = suffix[i];
        }
        linkBuffer[j] = 0;
    }

    Device->Buffer = deviceBuffer;
    Device->Length = (USHORT)(wcslen(deviceBuffer) * sizeof(WCHAR));
    Device->MaximumLength = Device->Length + sizeof(WCHAR);

    Link->Buffer = linkBuffer;
    Link->Length = (USHORT)(wcslen(linkBuffer) * sizeof(WCHAR));
    Link->MaximumLength = Link->Length + sizeof(WCHAR);
}
WhDriverInit(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING deviceName;
    UNICODE_STRING symbolicLinkName;
    PDEVICE_OBJECT deviceObject = NULL;
    NTSTATUS       status = STATUS_UNSUCCESSFUL;
    ULONG          index;

    UNREFERENCED_PARAMETER(RegistryPath);

    /* 1. A manual map may call the entry point with anything. */
    if (DriverObject == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    /* 2. Dispatch table before the device exists. */
    for (index = 0; index <= IRP_MJ_MAXIMUM_FUNCTION; ++index) {
        DriverObject->MajorFunction[index] = WhUnsupported;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE]         = WhCreate;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP]        = WhCleanup;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = WhClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = WhDeviceControl;

    DriverObject->DriverUnload = WhUnload;

    /* Name = base + optional suffix. The suffix is a REG_SZ value on this
       image's service key; when it is absent the name is the default one. */
    WhBuildDeviceNames(&deviceName, &symbolicLinkName);

    /* keep a private copy: the buffers WhBuildDeviceNames returns are static
       and must never be rebuilt while the device exists */
    g_SymbolicLinkName = symbolicLinkName;

    /* 3. Plain IoCreateDevice - this is what replaces the crashed call.
          Note the fixed argument list: the old code called a resolved
          IoCreateDeviceSecure through a typedef that was missing Exclusive,
          which shifted every stack argument by one slot. There is exactly one
          prototype here now, the one the WDK ships (wdm.h), so there is
          nothing left to get wrong. The DACL comes next, from its own
          function, with no prototype of anybody else's routine in play. */
    __try {
        status = IoCreateDevice(DriverObject,
                                0,
                                &deviceName,
                                WH_DEVICE_TYPE,
                                WH_DEVICE_CHARACTERISTICS,
                                FALSE,
                                &deviceObject);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        InterlockedExchange(&g_DbgLastException, (LONG)status);
        deviceObject = NULL;
    }

    if (!NT_SUCCESS(status) || deviceObject == NULL) {
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }

    /* 3b. Strict access before the name exists: SYSTEM + Administrators, GA.
           If the DACL cannot be set the device is deleted and DriverEntry
           fails - a reader device that came up with a weaker descriptor than
           requested must not be reachable at all. */
    __try {
        status = WhSetDeviceSecurity(deviceObject);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        InterlockedExchange(&g_DbgLastException, (LONG)status);
    }

    if (!NT_SUCCESS(status)) {
        InterlockedExchange(&g_DbgAclStatus, (LONG)status);
        IoDeleteDevice(deviceObject);
        return status;
    }

    InterlockedExchange(&g_DbgAclStatus, 0);

    /* 4. The name is what the client opens. Failure here is fatal.

          A stale \DosDevices\NocturneCore from an earlier instance would make
          IoCreateSymbolicLink fail with STATUS_OBJECT_NAME_COLLISION, so any
          leftover is removed first. Deleting a link that is not there is not an
          error worth reporting. */
    __try {
        IoDeleteSymbolicLink(&symbolicLinkName);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        InterlockedExchange(&g_DbgLastException, (LONG)GetExceptionCode());
    }

    __try {
        status = IoCreateSymbolicLink(&symbolicLinkName, &deviceName);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        InterlockedExchange(&g_DbgLastException, (LONG)status);
    }

    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(deviceObject);
        return status;
    }

    /* 5. Fifth revision: no compatibility alias. One name is published, and it
          is the only one this image ever contains. */

    /* 6. Publish last. */
    deviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    g_SymbolicLink = TRUE;
    g_DeviceObject = deviceObject;

    InterlockedExchange(&g_DbgInitOk, 1);

    return STATUS_SUCCESS;
}

/* Entry point. zxmapper.exe maps the image and calls this with whatever it
   has; the old driver ignored the arguments and created its own driver
   object through IoCreateDriver, which is what makes manual mapping work.

   DriverEntry itself does exactly one thing now: hand IoCreateDriver the init
   callback. No dynamic resolution, no allocation, no device - so there is no
   code path here that can dereference a NULL import. A failure comes back as
   an NTSTATUS instead of a bug check. */
NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(DriverObject);
    UNREFERENCED_PARAMETER(RegistryPath);

    return IoCreateDriver(NULL, WhDriverInit);
}
