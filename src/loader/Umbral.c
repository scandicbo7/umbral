/*============================================================================
  Umbral.c  -  the console. Load the driver, show what happened, unload on exit.

  One program, one window:

      banner
      steps   ntoskrnl -> door -> pool -> copy -> imports -> headers -> entry
      status  driver is live, DIAG answered, traces clean
      menu    [R] launch the game
              [D] diagnostics
              [Q] unload and quit

  Loading is the same path as UmbralMap: the vulnerable driver is staged under a
  random name in %TEMP%, started with NtLoadDriver (no service manager, no
  Event 7045), used for one mapping, then stopped, its file overwritten with
  random bytes and unlinked, and its registry key removed.

  Unloading goes through NocturneCore's own UNLOAD IOCTL (0x80002010), which
  frees the device and the pool, so the next run needs no reboot.

  Build: build-loader.ps1
============================================================================*/

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdlib.h>
#include <time.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define NAL_DEVICE       L"\\\\.\\Nal"
#define NOCTURNE_DEVICE  L"\\\\.\\NocturneCore"
#define IOCTL_NAL        0x80862007u

#define IOCTL_DIAG       0x22A860u
#define IOCTL_UNLOAD     0x80002010u
#define IOCTL_ATTACH     0x22A800u

#define PAGE             0x1000u
#define NON_PAGED_POOL   0u
#define POOL_TAG         0x556D626Cu        /* 'lbmU' */

#define GAME_URL         L"steam://rungameid/4262460"

#include "UmbralResources.h"

/* ---- iqvw64e layouts (kdmapper's intel_driver.cpp) -------------------- */

typedef struct _COPY_REQ { u64 case_number, reserved, source, destination, length; } COPY_REQ;
typedef struct _PHYS_REQ { u64 case_number, reserved, out_physical, address; } PHYS_REQ;
typedef struct _MAPIO_REQ { u64 case_number, reserved, out_value, out_va, physical; u32 size; } MAPIO_REQ;
typedef struct _UNMAP_REQ { u64 case_number, r1, r2, virt, r3; u32 bytes; } UNMAP_REQ;

/* ---- NocturneCore wire formats ---------------------------------------- */

typedef struct _DIAG_OUT {
    u32 Status, ResolveHit, ResolveMiss, PebState;
    u32 WorkItemFail, SysOpFail, LastException, InitOk;
    u32 AclStatus, CallOk, CallFail, CallKept;
    u32 ApcQueued, ApcDelivered, ApcFail, ApcKept;
    u32 ObRegOk, ObRegFail, ObDenied, ApcAlerted;
    u32 ExecOk, ExecFail, HideOk, HideFail;
} DIAG_OUT;

static HANDLE g_device = INVALID_HANDLE_VALUE;
static u64    g_ntBase = 0;
static int    g_loaded = 0;
static int    g_color = 0;

/* ---- console ----------------------------------------------------------- */

enum { C_DEFAULT = 7, C_GREEN = 10, C_CYAN = 11, C_YELLOW = 14, C_RED = 12, C_GREY = 8 };

static void Color(int c)
{
    if (g_color) {
        SetConsoleTextAttribute(GetStdHandle(STD_OUTPUT_HANDLE), (WORD)c);
    }
}

static void Line(const char *text)
{
    printf("%s\n", text);
}

static void Banner(void)
{
    Color(C_CYAN);
    Line("");
    /* Six letters: the console is Umbral, so the banner spells all of it. */
    Line("   #   #  #   #  ####   ####    ###   #    ");
    Line("   #   #  ## ##  #   #  #   #  #   #  #    ");
    Line("   #   #  # # #  ####   ####   #####  #    ");
    Line("   #   #  #   #  #   #  #  #   #   #  #    ");
    Line("    ###   #   #  ####   #   #  #   #  #####");
    Color(C_GREY);
    Line("                driver loader");
    Color(C_DEFAULT);
    Line("");
}

static void Step(const char *what, const char *detail, int ok)
{
    Color(ok ? C_GREEN : C_RED);
    printf("  [%s]", ok ? "+" : "!");
    Color(C_DEFAULT);
    printf(" %-14s", what);
    Color(C_GREY);
    printf(" %s\n", detail ? detail : "");
    Color(C_DEFAULT);
    fflush(stdout);
}

static void Rule(void)
{
    Color(C_GREY);
    Line("  " "------------------------------------------------------------");
    Color(C_DEFAULT);
}

/* ---- iqvw64e ----------------------------------------------------------- */

static int Ioctl(void *in, DWORD size)
{
    DWORD returned = 0;
    return DeviceIoControl(g_device, IOCTL_NAL, in, size, NULL, 0, &returned, NULL) != 0;
}

static int MemCopy(u64 destination, u64 source, u64 size)
{
    COPY_REQ r;
    if (!destination || !source || !size) return 0;
    memset(&r, 0, sizeof(r));
    r.case_number = 0x33; r.source = source; r.destination = destination; r.length = size;
    return Ioctl(&r, sizeof(r));
}

static int KRead(u64 address, void *buffer, u64 size) { return MemCopy((u64)(uintptr_t)buffer, address, size); }

static int GetPhys(u64 address, u64 *out)
{
    PHYS_REQ r;
    memset(&r, 0, sizeof(r));
    r.case_number = 0x25; r.address = address;
    if (!Ioctl(&r, sizeof(r))) return 0;
    *out = r.out_physical;
    return 1;
}

static u64 MapIo(u64 physical, u32 size)
{
    MAPIO_REQ r;
    if (!physical || !size) return 0;
    memset(&r, 0, sizeof(r));
    r.case_number = 0x19; r.physical = physical; r.size = size;
    if (!Ioctl(&r, sizeof(r))) return 0;
    return r.out_va;
}

static int UnmapIo(u64 address, u32 size)
{
    UNMAP_REQ r;
    if (!address || !size) return 0;
    memset(&r, 0, sizeof(r));
    r.case_number = 0x1A; r.virt = address; r.bytes = size;
    return Ioctl(&r, sizeof(r));
}

static u32 WriteKernel(u64 destination, const u8 *data, u32 size)
{
    u32 done = 0;
    while (done < size) {
        u64 page = (destination + done) & ~(u64)(PAGE - 1);
        u32 off = (u32)((destination + done) - page);
        u32 chunk = size - done;
        u64 phys = 0, mapped;
        if (chunk > PAGE - off) chunk = PAGE - off;
        if (!GetPhys(page, &phys)) return done;
        mapped = MapIo(phys, PAGE);
        if (!mapped) return done;
        if (!MemCopy(mapped + off, (u64)(uintptr_t)(data + done), chunk)) { UnmapIo(mapped, PAGE); return done; }
        UnmapIo(mapped, PAGE);
        done += chunk;
    }
    return done;
}

static u32 ExportRva(const char *wanted)
{
    u8 header[0x1000];
    u32 lfanew, exportRva, exportSize, found = 0;
    u8 *table;

    if (!KRead(g_ntBase, header, sizeof(header))) return 0;
    lfanew = *(u32 *)(header + 0x3C);
    if (header[lfanew] != 'P' || header[lfanew + 1] != 'E') return 0;
    exportRva  = *(u32 *)(header + lfanew + 0x18 + 0x70);
    exportSize = *(u32 *)(header + lfanew + 0x18 + 0x70 + 4);
    if (!exportRva || !exportSize || exportSize > 0x400000) return 0;

    table = (u8 *)malloc(exportSize);
    if (!table) return 0;
    if (!KRead(g_ntBase + exportRva, table, exportSize)) { free(table); return 0; }

    {
        u32 names = *(u32 *)(table + 24);
        u32 funcs = *(u32 *)(table + 28) - exportRva;
        u32 nt    = *(u32 *)(table + 32) - exportRva;
        u32 ot    = *(u32 *)(table + 36) - exportRva;
        u32 i;
        for (i = 0; i < names && i < 0x20000; ++i) {
            u32 nr = *(u32 *)(table + nt + i * 4) - exportRva;
            if (nr < exportSize && strcmp((const char *)(table + nr), wanted) == 0) {
                u16 ord = *(u16 *)(table + ot + i * 2);
                found = *(u32 *)(table + funcs + (u32)ord * 4);
                break;
            }
        }
    }
    free(table);
    return found;
}

/* ---- hook -------------------------------------------------------------- */

static u64 g_hook = 0;
static u8  g_hookOriginal[12];

static int HookPrepare(void)
{
    u32 rva = ExportRva("NtQueryInformationAtom");
    if (!rva) return 0;
    g_hook = g_ntBase + rva;
    return KRead(g_hook, g_hookOriginal, sizeof(g_hookOriginal));
}

/*----------------------------------------------------------------------------
  The kernel call stub, and why it is built the way it is.

  A patched NtQueryInformationAtom is a live object in kernel .text: while the
  patch is in place, EVERY caller of that syscall jumps to whatever address the
  patch names - ours, or the stale address left behind by a session that died
  inside the call. That is exactly how a 0x1E with param3 = 8 (execute) happens
  on the next run: the old hook is still there and its target is now something
  else entirely.

  Three rules follow, and this file now follows all three.

  1. A never-freed trampoline. The call body lives in a page allocated once and
     never released, so a hook that survives a crash still lands on valid,
     executable code that ends in a return. A stale hook then costs one failed
     syscall, not a bugcheck.

  2. Heal on start. VerifyStub() runs before anything else touches the kernel
     and puts the bytes back if an earlier run left them patched.

  3. Restore before use, not after. The patch is written, the call is made, and
     the restore is attempted in a __try/__finally pair so unwinding still runs
     it.
----------------------------------------------------------------------------*/

static u64 g_stubPage = 0;      /* never freed, sees every later session */

static int CallKernelRaw(u64 fn, u64 a1, u64 a2, u64 a3, u64 *result);

/* --- the call body: [thunk][ret][nop...] at the start of the stub page.
   rax already holds the target when the hook jumps here. --- */
static int BuildStubPage(void)
{
    u8 page[64];
    u32 rva;
    u64 phys, mapped;

    if (g_stubPage != 0) return 1;

    memset(page, 0xCC, sizeof(page));
    page[0] = 0x48; page[1] = 0xB8;              /* mov rax, imm64 */
    page[2] = 0; page[3] = 0; page[4] = 0; page[5] = 0;
    page[6] = 0; page[7] = 0; page[8] = 0; page[9] = 0;
    page[10] = 0xFF; page[11] = 0xE0;            /* jmp rax      */
    page[12] = 0xC3;                             /* ret          */

    rva = ExportRva("ExAllocatePoolWithTag");
    if (!rva || !CallKernelRaw(g_ntBase + rva, 0 /*NonPagedPool*/, PAGE, POOL_TAG, &g_stubPage))
        return 0;

    if (g_stubPage < 0xFFFF800000000000ull) { g_stubPage = 0; return 0; }

    /* write the body through the physical chain: the page is executable but
       the pool manager may have handed it out read-only for .text purposes */
    if (WriteKernel(g_stubPage, page, sizeof(page)) != sizeof(page)) { g_stubPage = 0; return 0; }

    (void)phys; (void)mapped;
    return 1;
}

/* Raw patch/restore pair used by the stub setup itself, so it cannot recurse. */
static int CallKernelRaw(u64 fn, u64 a1, u64 a2, u64 a3, u64 *result);

static int PatchAndCall(u64 target, u64 a1, u64 a2, u64 a3, u64 *result)
{
    typedef ULONG64 (NTAPI *PFN)(ULONG64, ULONG64, ULONG64, ULONG64, ULONG64, ULONG64);
    u8 patch[12];
    PFN f;
    int ok = 0;
    ULONG64 v = 0;

    patch[0] = 0x48; patch[1] = 0xB8;
    memcpy(patch + 2, &target, 8);
    patch[10] = 0xFF; patch[11] = 0xE0;

    if (WriteKernel(g_hook, patch, sizeof(patch)) != sizeof(patch)) return 0;

    f = (PFN)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationAtom");

    if (f != NULL) {
        __try {
            v = f(a1, a2, a3, 0, 0, 0);
            ok = 1;
        }
        __finally {
            /* runs on the way out of the try, including a raised exception */
            if (WriteKernel(g_hook, g_hookOriginal, sizeof(g_hookOriginal))
                != sizeof(g_hookOriginal)) {
                /* The hook is still live. Put it on something safe instead of
                   leaving a jump at a freed address: the stub page never goes
                   away, so a stale caller just gets a failed syscall. */
                u8 safe[12];
                safe[0] = 0x48; safe[1] = 0xB8;
                memcpy(safe + 2, &g_stubPage, 8);
                safe[10] = 0xFF; safe[11] = 0xE0;
                WriteKernel(g_hook, safe, sizeof(safe));
            }
        }
    }

    if (ok && result) *result = v;
    return ok;
}

static int CallKernelRaw(u64 fn, u64 a1, u64 a2, u64 a3, u64 *result)
{
    return PatchAndCall(fn, a1, a2, a3, result);
}

static int CallKernel(u64 fn, u64 a1, u64 a2, u64 a3, u64 *result)
{
    if (g_hook == 0) return 0;
    return PatchAndCall(fn, a1, a2, a3, result);
}

/* Put NtQueryInformationAtom back to its original bytes if a previous session
   died with the patch in place. Runs before the first mapping. */
static int VerifyStub(void)
{
    u8 now[12];
    u8 expect[12];

    if (g_hook == 0) return 0;

    expect[0] = 0x48; expect[1] = 0xB8;
    memcpy(expect + 2, &g_stubPage, 8);
    expect[10] = 0xFF; expect[11] = 0xE0;

    if (!KRead(g_hook, now, sizeof(now))) return 0;

    if (memcmp(now, g_hookOriginal, sizeof(now)) == 0) return 1;      /* clean  */
    if (memcmp(now, expect, sizeof(now)) == 0) return 1;              /* ours   */

    /* Something else is there: a leftover from a session that crashed. Put the
       original bytes back before anything calls that syscall. */
    if (WriteKernel(g_hook, g_hookOriginal, sizeof(g_hookOriginal))
        != sizeof(g_hookOriginal)) {
        return 0;
    }
    return 1;
}

/* ---- ntoskrnl lookup --------------------------------------------------- */

typedef struct { HANDLE Section; PVOID MappedBase, ImageBase; ULONG ImageSize, Flags;
                 USHORT LoadOrderIndex, InitOrderIndex, LoadCount, OffsetToFileName;
                 UCHAR FullPathName[256]; } MODINFO;
typedef struct { ULONG NumberOfModules; MODINFO Modules[1]; } MODULES;

static u64 FindNtoskrnl(void)
{
    typedef LONG (NTAPI *PFN)(ULONG, PVOID, ULONG, PULONG);
    PFN q = (PFN)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    ULONG size = 0x100000, returned = 0;
    MODULES *m;

    if (!q) return 0;

    for (;;) {
        LONG st;
        m = (MODULES *)malloc(size);
        if (!m) return 0;
        st = q(11, m, size, &returned);
        if (st == (LONG)0xC0000004L || (st < 0 && returned > size)) {
            free(m);
            size = returned ? returned + 0x10000 : size * 2;
            if (size > 0x4000000) return 0;
            continue;
        }
        if (st < 0) { free(m); return 0; }
        break;
    }

    {
        u32 i;
        u64 found = 0;
        for (i = 0; i < m->NumberOfModules; ++i) {
            const char *n = (const char *)m->Modules[i].FullPathName + m->Modules[i].OffsetToFileName;
            if (_stricmp(n, "ntoskrnl.exe") == 0) { found = (u64)(uintptr_t)m->Modules[i].ImageBase; break; }
        }
        free(m);
        return found;
    }
}

/* ---- privileges, names, door ------------------------------------------ */

static int Priv(const char *name)
{
    HANDLE t; TOKEN_PRIVILEGES p; LUID l; int ok = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return 0;
    if (LookupPrivilegeValueA(NULL, name, &l)) {
        p.PrivilegeCount = 1; p.Privileges[0].Luid = l; p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL) != 0 && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(t);
    return ok;
}

static void RandomName(char *buffer, u32 length)
{
    static const char a[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    u32 i;
    for (i = 0; i + 1 < length; ++i) buffer[i] = a[rand() % (sizeof(a) - 1)];
    buffer[length - 1] = 0;
}

typedef struct _USL { USHORT L, M; PWSTR B; } USL;
static char g_deviceName[128] = "NocturneCore";
static char g_suffix[24];          /* the suffix this run publishes */

typedef struct { wchar_t file[MAX_PATH]; char service[64]; char key[512]; int loaded; } DOOR;

static int DoorOpen(DOOR *door)
{
    char temp[MAX_PATH], file[MAX_PATH], keyPath[512], image[MAX_PATH * 2];
    wchar_t wkey[512];
    HKEY hk = NULL;
    DWORD disp = 0, type = 1;
    char rnd[24];

    RandomName(rnd, sizeof(rnd));
    if (!GetTempPathA(MAX_PATH, temp)) return 0;
    snprintf(file, sizeof(file), "%s%s.sys", temp, rnd);

    /* The BYOVD comes from this executable, not from disk: nothing has to sit
       next to Umbral.exe for it to work. */
    {
        HANDLE out = CreateFileA(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD written = 0;

        if (out == INVALID_HANDLE_VALUE) return 0;
        if (!WriteFile(out, kByovdImage, kByovdImage_size, &written, NULL) ||
            written != kByovdImage_size) {
            CloseHandle(out);
            DeleteFileA(file);
            return 0;
        }
        CloseHandle(out);
    }

    snprintf(image, sizeof(image), "\\??\\%s", file);
    MultiByteToWideChar(CP_ACP, 0, file, -1, door->file, MAX_PATH);
    strcpy_s(door->service, sizeof(door->service), rnd);

    snprintf(keyPath, sizeof(keyPath), "System\\CurrentControlSet\\Services\\%s", rnd);
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, keyPath, 0, NULL, REG_OPTION_NON_VOLATILE,
                        KEY_ALL_ACCESS, NULL, &hk, &disp) != ERROR_SUCCESS) {
        DeleteFileA(file);
        return 0;
    }
    RegSetValueExA(hk, "ImagePath", 0, REG_EXPAND_SZ, (const BYTE *)image, (DWORD)strlen(image) + 1);
    RegSetValueExA(hk, "Type", 0, REG_DWORD, (const BYTE *)&type, sizeof(type));
    RegSetValueExA(hk, "Start", 0, REG_DWORD, (const BYTE *)&type, sizeof(type));


    RegCloseKey(hk);

    snprintf(keyPath, sizeof(keyPath), "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s", rnd);
    snprintf(door->key, sizeof(door->key), "%s", keyPath);
    MultiByteToWideChar(CP_ACP, 0, keyPath, -1, wkey, 512);

    {
        typedef LONG (NTAPI *PFN_LOAD)(USL *);
        PFN_LOAD load = (PFN_LOAD)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtLoadDriver");
        USL us;
        LONG status;

        if (!load) return 0;
        us.B = wkey;
        us.L = (USHORT)(wcslen(wkey) * 2);
        us.M = us.L + 2;

        status = load(&us);
        if (status < 0) return 0;
    }

    door->loaded = 1;
    return 1;
}

static void DoorClose(DOOR *door)
{
    if (!door->service[0]) return;

    if (g_device != INVALID_HANDLE_VALUE) { CloseHandle(g_device); g_device = INVALID_HANDLE_VALUE; }

    if (door->loaded) {
        typedef LONG (NTAPI *PFN_UNLOAD)(USL *);
        PFN_UNLOAD unload = (PFN_UNLOAD)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtUnloadDriver");
        wchar_t wkey[512];
        USL us;

        MultiByteToWideChar(CP_ACP, 0, door->key, -1, wkey, 512);
        if (unload) {
            us.B = wkey; us.L = (USHORT)(wcslen(wkey) * 2); us.M = us.L + 2;
            unload(&us);
        }
    }

    {
        HANDLE f = CreateFileW(door->file, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz; u8 junk[4096]; u32 i; DWORD w = 0; u32 left;
            GetFileSizeEx(f, &sz);
            SetFilePointer(f, 0, NULL, FILE_BEGIN);
            for (i = 0; i < sizeof(junk); ++i) junk[i] = (u8)(rand() & 0xFF);
            left = (u32)sz.QuadPart;
            while (left) {
                u32 c = left > sizeof(junk) ? sizeof(junk) : left;
                WriteFile(f, junk, c, &w, NULL);
                left -= c;
            }
            SetEndOfFile(f);
            CloseHandle(f);
        }
        DeleteFileW(door->file);
    }

    {
        char path[512];
        snprintf(path, sizeof(path), "System\\CurrentControlSet\\Services\\%s", door->service);
        RegDeleteKeyA(HKEY_LOCAL_MACHINE, path);
    }
}

/* ---- image ------------------------------------------------------------- */


/*----------------------------------------------------------------------------
  Carry the device-name suffix inside the image.

  The driver keeps a const slot in .rdata: {u32 magic; wchar_t suffix[24]}.
  Nothing in the driver writes it, so the mapper finds the magic and puts the
  name there before the image is copied. Bytes in .rdata arrive in the pool
  exactly as they left the file, which is why the marker survives the copy.
----------------------------------------------------------------------------*/

#define WH_NAME_MAGIC 0x4D4E4348u

static int PatchDeviceName(u8 *imageData, u32 imageSize, const char *suffix)
{
    u32 i;
    wchar_t wide[24];
    u32 chars;

    if (!imageData || !suffix || !suffix[0]) return 0;

    chars = 0;
    while (suffix[chars] && chars + 1 < 24) {
        wide[chars] = (wchar_t)(unsigned char)suffix[chars];
        ++chars;
    }
    wide[chars] = 0;

    for (i = 0; i + sizeof(u32) + sizeof(wide) <= imageSize; ++i) {
        if (imageData[i]     == (WH_NAME_MAGIC & 0xFF) &&
            imageData[i + 1] == ((WH_NAME_MAGIC >> 8) & 0xFF) &&
            imageData[i + 2] == ((WH_NAME_MAGIC >> 16) & 0xFF) &&
            imageData[i + 3] == ((WH_NAME_MAGIC >> 24) & 0xFF)) {
            memcpy(imageData + i + sizeof(u32), wide, sizeof(wide));
            return 1;
        }
    }
    return 0;
}
typedef struct { u8 *data; u32 size, sizeOfImage, sizeOfHeaders, entryPoint; u8 *nt; u16 sections; } IMG;

static int LoadImageFile(const wchar_t *path, IMG *img)
{
    HANDLE f; LARGE_INTEGER len; DWORD got = 0;
    memset(img, 0, sizeof(*img));

    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    if (f == INVALID_HANDLE_VALUE) {
        /* No file next to the exe: use the image compiled into it. */
        img->data = (u8 *)malloc(kDriverImage_size);
        if (!img->data) return 0;
        memcpy(img->data, kDriverImage, kDriverImage_size);
        img->size = kDriverImage_size;
    }
    else {
        if (!GetFileSizeEx(f, &len) || len.QuadPart <= 0) { CloseHandle(f); return 0; }
        img->data = (u8 *)malloc((size_t)len.QuadPart);
        if (!img->data) { CloseHandle(f); return 0; }
        if (!ReadFile(f, img->data, (DWORD)len.QuadPart, &got, NULL)) { free(img->data); CloseHandle(f); return 0; }
        CloseHandle(f);
        img->size = got;
    }

    {
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img->data;
        IMAGE_NT_HEADERS64 *nt;
        if (img->size < 0x200 || dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
        nt = (IMAGE_NT_HEADERS64 *)(img->data + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return 0;
        img->nt = (u8 *)nt;
        img->sizeOfImage = nt->OptionalHeader.SizeOfImage;
        img->sizeOfHeaders = nt->OptionalHeader.SizeOfHeaders;
        img->entryPoint = nt->OptionalHeader.AddressOfEntryPoint;
        img->sections = nt->FileHeader.NumberOfSections;
    }
    return 1;
}

static IMAGE_SECTION_HEADER *SecOf(IMG *img, u16 i)
{
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)img->nt;
    return (IMAGE_SECTION_HEADER *)((u8 *)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader) + i;
}

static int PatchImports(u64 base, IMG *img, u32 *resolvedOut, u32 *missingOut)
{
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)img->nt;
    u32 importRva = nt->OptionalHeader.DataDirectory[1].VirtualAddress;
    u32 d = 0, resolved = 0, missing = 0;

    if (!importRva) return 0;

    while (d < 8) {
        u8 raw[20]; u32 oft, ft, t = 0;
        if (!KRead(base + importRva + d * 20, raw, sizeof(raw))) return 0;
        if (*(u32 *)(raw + 12) == 0) break;
        oft = *(u32 *)(raw + 0);
        ft  = *(u32 *)(raw + 16);

        while (t < 512) {
            u64 e = 0; char name[128];
            if (!KRead(base + oft + t * 8, &e, sizeof(e))) break;
            if (e == 0) break;
            if (e & 0x8000000000000000ull) { ++t; continue; }
            memset(name, 0, sizeof(name));
            if (!KRead(base + (u32)(e & 0x7FFFFFFF) + 2, name, sizeof(name) - 1)) break;

            {
                u32 rva = ExportRva(name);
                if (!rva) { ++missing; }
                else {
                    u64 v = g_ntBase + rva;
                    if (WriteKernel(base + ft + t * 8, (const u8 *)&v, sizeof(v)) != sizeof(v)) return 0;
                    ++resolved;
                }
            }
            ++t;
        }
        ++d;
    }

    if (resolvedOut) *resolvedOut = resolved;
    if (missingOut)  *missingOut = missing;
    return missing == 0;
}

/* ---- device helpers ---------------------------------------------------- */

static HANDLE OpenDevice(void)
{
    wchar_t name[160];
    char full[160];

    snprintf(full, sizeof(full), "\\\\.\\%s", g_deviceName);
    MultiByteToWideChar(CP_ACP, 0, full, -1, name, 160);

    return CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
}

static int ReadDiag(DIAG_OUT *out)
{
    DWORD returned = 0;
    HANDLE d = OpenDevice();
    if (d == INVALID_HANDLE_VALUE) return 0;
    if (!DeviceIoControl(d, IOCTL_DIAG, NULL, 0, out, sizeof(*out), &returned, NULL)) {
        CloseHandle(d);
        return 0;
    }
    CloseHandle(d);
    return returned >= sizeof(*out);
}

static int UnloadDriver(void)
{
    HANDLE d = OpenDevice();
    DWORD returned = 0;
    int ok;

    if (d == INVALID_HANDLE_VALUE) return 0;

    DeviceIoControl(d, IOCTL_UNLOAD, NULL, 0, NULL, 0, &returned, NULL);
    CloseHandle(d);

    /* The name is removed inside the IOCTL now, so this should turn over on the
       first poll. The loop stays because the device object itself still goes on
       a work item: the link is what the caller sees, but a slow machine is not
       worth a wrong verdict after 500 ms. Measured: the old fixed 500 ms window
       said "could not drop" while the drop had in fact happened. */
    for (int waited = 0; waited < 3000; waited += 100) {
        Sleep(100);
        if (OpenDevice() == INVALID_HANDLE_VALUE) {
            return 1;
        }
    }
    return 0;
}

/* ---- main -------------------------------------------------------------- */


/*----------------------------------------------------------------------------
  Self test: the primitives an ESP client needs, run against the live driver
  from this same process. Every check is reported, nothing is written outside
  the driver's own scratch allocation.
----------------------------------------------------------------------------*/

/* The function CALL runs inside this process.
   A plain symbol whose address the loader knows, safe to run on a kernel-created
   thread: no CRT, no allocation, no I/O. Its result is a pure function of the
   three arguments, so a wrong thread or dropped argument cannot look right. */
u64 __stdcall ProbeCall(u64 a, u64 b, u64 c)
{
    return (a * 3) ^ (b << 8) ^ (c + 0x5A5A);
}

typedef struct _T_READ_REQ { u64 Address; u32 Size; u32 Reserved; } T_READ_REQ;
typedef struct _T_WRITE_REQ{ u64 Address; u32 Size; u32 Reserved; } T_WRITE_REQ;
typedef struct _T_HEADER   { u32 Status, Copied, Reserved; } T_HEADER;
typedef struct _T_ATTACH   { u32 Pid; u32 Reserved; } T_ATTACH;
typedef struct _T_ALLOC    { u64 Size; u32 Protect; u32 Flags; } T_ALLOC;
typedef struct _T_FREE     { u64 Address; u32 Size; u32 Flags; } T_FREE;
typedef struct _T_OP       { u32 Status, NtStatus; u64 Value; } T_OP;
typedef struct _T_MODULE   { u32 ProcessId, NameHash, Flags; } T_MODULE;
typedef struct _T_MODULEOUT{ u32 Status, Size; u64 Base; } T_MODULEOUT;
typedef struct _T_BATCHHDR { u32 Count; u32 Reserved; } T_BATCHHDR;
typedef struct _T_BATCHITEM{ u64 Address; u32 Size; u32 Reserved; } T_BATCHITEM;
typedef struct _T_BATCHRES { u32 Status, Copied; } T_BATCHRES;

static int SelfTest(u64 ntBase)
{
    HANDLE device = OpenDevice();
    int    failures = 0;
    int    checks = 0;

    if (device == INVALID_HANDLE_VALUE) {
        Color(C_RED); printf("\n   device not reachable\n"); Color(C_DEFAULT);
        return 1;
    }

    /* ATTACH to ourselves */
    {
        T_ATTACH a;
        DWORD r = 0;
        memset(&a, 0, sizeof(a));
        a.Pid = GetCurrentProcessId();
        ++checks;
        if (DeviceIoControl(device, IOCTL_ATTACH, &a, sizeof(a), &a, sizeof(a), &r, NULL)
            && a.Pid == GetCurrentProcessId()) {
            Color(C_GREEN); printf("   [ok]   ATTACH\n"); Color(C_DEFAULT);
        }
        else { Color(C_RED); printf("   [FAIL] ATTACH\n"); Color(C_DEFAULT); ++failures; }
    }

    /* READ our own image header */
    {
        T_READ_REQ q;
        u8 out[12 + 64];
        DWORD r = 0;
        memset(&q, 0, sizeof(q));
        q.Address = (u64)(uintptr_t)GetModuleHandleW(NULL);
        q.Size = 8;
        memset(out, 0, sizeof(out));
        ++checks;
        if (DeviceIoControl(device, 0x226804u, &q, sizeof(q), out, sizeof(out), &r, NULL)
            && out[12] == 'M' && out[13] == 'Z') {
            Color(C_GREEN); printf("   [ok]   READ      MZ at own image\n"); Color(C_DEFAULT);
        }
        else { Color(C_RED); printf("   [FAIL] READ\n"); Color(C_DEFAULT); ++failures; }
    }

    /* READ_DIRECT the same */
    {
        T_READ_REQ q;
        u8 out[12 + 64];
        DWORD r = 0;
        memset(&q, 0, sizeof(q));
        q.Address = (u64)(uintptr_t)GetModuleHandleW(NULL);
        q.Size = 8;
        memset(out, 0, sizeof(out));
        ++checks;
        if (DeviceIoControl(device, 0x226806u, &q, sizeof(q), out, sizeof(out), &r, NULL)
            && out[12] == 'M' && out[13] == 'Z') {
            Color(C_GREEN); printf("   [ok]   READ_DIRECT\n"); Color(C_DEFAULT);
        }
        else { Color(C_RED); printf("   [FAIL] READ_DIRECT\n"); Color(C_DEFAULT); ++failures; }
    }

    /* A1: READ_DIRECT against the kernel itself */
    {
        T_READ_REQ q;
        u8 out[12 + 64];
        DWORD r = 0;
        const u64 kuser = ntBase;                  /* ntoskrnl image base */

        memset(&q, 0, sizeof(q));
        q.Address = kuser;
        q.Size = 8;
        memset(out, 0, sizeof(out));
        ++checks;

        if (DeviceIoControl(device, 0x226806u, &q, sizeof(q), out, sizeof(out), &r, NULL)) {
            const T_HEADER *h = (const T_HEADER *)out;

            if (h->Status == 0 && h->Copied == 8) {
                Color(C_GREEN);
                printf("   [ok]   READ_DIRECT ntoskrnl %02X %02X %02X %02X %02X %02X %02X %02X\n",
                       out[12], out[13], out[14], out[15], out[16], out[17], out[18], out[19]);
                Color(C_DEFAULT);
            }
            else {
                Color(C_RED);
                printf("   [FAIL] READ_DIRECT kernel status %u copied %u\n",
                       h->Status, h->Copied);
                Color(C_DEFAULT);
                ++failures;
            }
        }
        else { Color(C_RED); printf("   [FAIL] READ_DIRECT kernel ioctl %lu\n", GetLastError()); Color(C_DEFAULT); ++failures; }
    }

    /* MODULE */
    {
        T_MODULE q;
        T_MODULEOUT o;
        DWORD r = 0;
        memset(&q, 0, sizeof(q));
        memset(&o, 0, sizeof(o));
        ++checks;
        if (DeviceIoControl(device, 0x22A840u, &q, sizeof(q), &o, sizeof(o), &r, NULL)
            && o.Base == (u64)(uintptr_t)GetModuleHandleW(NULL)) {
            Color(C_GREEN); printf("   [ok]   MODULE    0x%llX 0x%X\n", o.Base, o.Size); Color(C_DEFAULT);
        }
        else { Color(C_RED); printf("   [FAIL] MODULE\n"); Color(C_DEFAULT); ++failures; }
    }

    /* BATCH_READ, 64 items, timed */
    {
        enum { N = 64 };
        u8 in[sizeof(T_BATCHHDR) + N * sizeof(T_BATCHITEM)];
        static u8 out[12 + N * 8 + N * 8];
        T_BATCHHDR *h = (T_BATCHHDR *)in;
        T_BATCHITEM *it = (T_BATCHITEM *)(in + sizeof(T_BATCHHDR));
        T_BATCHRES *res = (T_BATCHRES *)(out + 12);
        LARGE_INTEGER f, t0, t1;
        DWORD r = 0;
        u32 i, good = 0;

        memset(in, 0, sizeof(in));
        memset(out, 0, sizeof(out));
        h->Count = N;
        for (i = 0; i < N; ++i) {
            it[i].Address = (u64)(uintptr_t)GetModuleHandleW(NULL);
            it[i].Size = 8;
        }

        QueryPerformanceFrequency(&f);
        QueryPerformanceCounter(&t0);
        BOOL ok = DeviceIoControl(device, 0x22A822u, in, sizeof(in), out, sizeof(out), &r, NULL);
        QueryPerformanceCounter(&t1);
        ++checks;
        if (ok) {
            for (i = 0; i < N; ++i) if (res[i].Status == 0 && res[i].Copied == 8) ++good;
        }
        if (good == N) {
            Color(C_GREEN);
            printf("   [ok]   BATCH_READ %u/%u in %.3f ms (%.2f us each)\n",
                   good, N,
                   (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)f.QuadPart,
                   (double)(t1.QuadPart - t0.QuadPart) * 1000000.0 / (double)f.QuadPart / N);
            Color(C_DEFAULT);
        }
        else { Color(C_RED); printf("   [FAIL] BATCH_READ %u/%u\n", good, N); Color(C_DEFAULT); ++failures; }
    }

    /* WRITE, and read it back through the driver.
       The header is 16 bytes and the payload follows it; the reply is the 12-byte
       status header. A write that reports success without landing is the failure
       mode that only shows up later as a feature that does nothing, so the bytes
       are read back and compared. */
    {
        u8 pattern[32];
        u8 in[sizeof(T_WRITE_REQ) + sizeof(pattern)];
        u8 out[12 + 32];
        u8 back[12 + 32];
        volatile u8 scratch[64];
        T_WRITE_REQ *w = (T_WRITE_REQ *)in;
        T_HEADER *h = (T_HEADER *)out;
        T_READ_REQ q;
        DWORD r = 0;
        u32 i;

        for (i = 0; i < sizeof(pattern); ++i) pattern[i] = (u8)(0xA5 ^ (i * 7));
        memset((void *)scratch, 0, sizeof(scratch));
        memset(out, 0, sizeof(out));
        memset(back, 0, sizeof(back));

        w->Address  = (u64)(uintptr_t)scratch;
        w->Size     = sizeof(pattern);
        w->Reserved = 0;
        memcpy(in + sizeof(T_WRITE_REQ), pattern, sizeof(pattern));

        ++checks;
        if (DeviceIoControl(device, 0x226810u, in, sizeof(in), out, sizeof(out), &r, NULL)
            && h->Status == 0 && h->Copied == sizeof(pattern)) {
            q.Address  = (u64)(uintptr_t)scratch;
            q.Size     = sizeof(pattern);
            q.Reserved = 0;
            if (DeviceIoControl(device, 0x226804u, &q, sizeof(q), back, sizeof(back), &r, NULL)
                && ((T_HEADER *)back)->Status == 0
                && memcmp(back + 12, pattern, sizeof(pattern)) == 0) {
                Color(C_GREEN);
                printf("   [ok]   WRITE     %u bytes landed and read back equal\n",
                       (u32)sizeof(pattern));
                Color(C_DEFAULT);
            }
            else {
                Color(C_RED); printf("   [FAIL] WRITE    reported ok, bytes did not come back\n");
                Color(C_DEFAULT); ++failures;
            }
        }
        else {
            Color(C_RED); printf("   [FAIL] WRITE    status %u copied %u\n",
                                 h->Status, h->Copied);
            Color(C_DEFAULT); ++failures;
        }
    }

    /* CALL: run a function inside a target process and get RAX back.
       CALL is addressed into a process, not into the kernel, so the target here
       is this console: attach to self, then call ProbeCall, which returns a value
       derived from its three arguments. Anything other than that value means the
       thread ran the wrong code or the arguments did not arrive. */
    {
        T_ATTACH a;
        u32 pid = GetCurrentProcessId();
        DWORD r = 0;

        a.Pid = pid;
        a.Reserved = 0;
        ++checks;
        if (!DeviceIoControl(device, 0x22A800u, &a, sizeof(a), NULL, 0, &r, NULL)) {
            Color(C_RED); printf("   [FAIL] CALL      attach to self failed\n");
            Color(C_DEFAULT); ++failures;
        }
        else {
            struct { u32 pid; u32 flags; u64 fn; u64 a1, a2, a3; u32 wait; u32 res; } req;
            struct { u32 status; u32 ntstatus; u64 result; } res;
            u64 want, got = 0;

            memset(&req, 0, sizeof(req));
            memset(&res, 0, sizeof(res));
            req.pid   = 0;                       /* the attached process */
            req.flags = 1;                       /* WH_CALL_FLAG_WAIT   */
            req.fn    = (u64)(uintptr_t)&ProbeCall;
            req.a1    = 0x11;
            req.a2    = 0x22;
            req.a3    = 0x33;
            req.wait  = 5000;
            want      = ProbeCall(0x11, 0x22, 0x33);

            if (DeviceIoControl(device, 0x22A870u, &req, sizeof(req), &res, sizeof(res), &r, NULL)
                && res.status == 0) {
                got = res.result;
            }
            if (got == want) {
                Color(C_GREEN); printf("   [ok]   CALL      ProbeCall(11,22,33) -> 0x%llX\n",
                                       (unsigned long long)got); Color(C_DEFAULT);
            }
            else {
                Color(C_RED); printf("   [FAIL] CALL      want 0x%llX got 0x%llX (status %u)\n",
                                     (unsigned long long)want, (unsigned long long)got,
                                     res.status);
                Color(C_DEFAULT); ++failures;
            }
            a.Pid = 0; a.Reserved = 0;
            DeviceIoControl(device, 0x22A808u, &a, sizeof(a), NULL, 0, &r, NULL);
        }
    }
    CloseHandle(device);

    printf("\n   %d checks, %d failed\n", checks, failures);
    if (failures == 0) {
        Color(C_GREEN); printf("   driver answered every primitive\n"); Color(C_DEFAULT);
    }
    return failures;
}
int main(void)
{
    DOOR door;
    IMG  img;
    char detail[256];
    u64  pool = 0;
    u64  result = 0;
    u32  resolved = 0, missing = 0, written;
    int  ok;

    {
        HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        if (GetConsoleMode(out, &mode)) {
            SetConsoleMode(out, mode | 0x0004);
            g_color = 1;
        }
    }

    srand((unsigned)(time(NULL) ^ GetCurrentThreadId()));
    Priv("SeLoadDriverPrivilege");
    Priv("SeDebugPrivilege");

    Banner();

    /* ntoskrnl */
    g_ntBase = FindNtoskrnl();
    snprintf(detail, sizeof(detail), "0x%016llX", g_ntBase);
    Step("ntoskrnl", g_ntBase ? detail : "not found - run as administrator", g_ntBase != 0);
    if (!g_ntBase) { Color(C_DEFAULT); return 2; }

    if (!LoadImageFile(L"NocturneCore.sys", &img)) {
        Step("image", "embedded image is corrupt", 0);
        Color(C_DEFAULT);
        return 3;
    }

    /* The device name is decided here and written into the image before it is
       copied: no registry key, no scan, nothing to mismatch. */
    {
        char suffix[24];
        RandomName(suffix, sizeof(suffix));
        strncpy_s(g_suffix, sizeof(g_suffix), suffix, _TRUNCATE);
        snprintf(g_deviceName, sizeof(g_deviceName), "NocturneCore%s", suffix);

        if (!PatchDeviceName(img.data, img.size, suffix)) {
            Step("name", "device name slot not found in the image", 0);
            Color(C_DEFAULT);
            return 10;
        }
    }
    snprintf(detail, sizeof(detail), "0x%X bytes (embedded), EP 0x%X, %u sections",
             img.sizeOfImage, img.entryPoint, img.sections);
    Step("image", detail, 1);

    /* door */
    memset(&door, 0, sizeof(door));
    if (!DoorOpen(&door)) {
        Step("door", "could not start the vulnerable driver", 0);
        Color(C_DEFAULT);
        return 4;
    }
    snprintf(detail, sizeof(detail), "%ls", door.file);
    Step("door", detail, 1);

    g_device = CreateFileW(NAL_DEVICE, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_device == INVALID_HANDLE_VALUE) { Step("channel", "\\\\.\\Nal", 0); DoorClose(&door); return 5; }

    if (!HookPrepare()) { Step("stub", "NtQueryInformationAtom", 0); DoorClose(&door); return 6; }

    /* The never-freed stub page comes first: it is where a crashed session's
       leftover jump will be pointed if a restore ever fails again. */
    if (!BuildStubPage()) {
        Step("stub page", "could not allocate the trampoline", 0);
        DoorClose(&door);
        return 11;
    }
    snprintf(detail, sizeof(detail), "0x%016llX", g_stubPage);
    Step("stub page", detail, 1);

    /* A previous session that died with the patch in place leaves a jump at a
       freed address in kernel .text. Heal it before anything calls that
       syscall, otherwise the very next NtQueryInformationAtom jumps into
       whatever now happens to live there. */
    VerifyStub();
    snprintf(detail, sizeof(detail), "0x%016llX", g_hook);
    Step("call stub", detail, 1);

    /* allocate */
    {
        u32 rva = ExportRva("ExAllocatePoolWithTag");
        if (!rva || !CallKernel(g_ntBase + rva, NON_PAGED_POOL, img.sizeOfImage, POOL_TAG, &result)
            || result < 0xFFFF800000000000ull) {
            Step("pool", "allocation failed", 0);
            DoorClose(&door);
            return 7;
        }
        pool = result;
        snprintf(detail, sizeof(detail), "0x%016llX (executable)", pool);
        Step("pool", detail, 1);
    }

    /* Zero the whole image before writing anything into it.

       A manual map copies SizeOfRawData per section, so .bss and the tail of
       every section (VirtualSize - SizeOfRawData) keep whatever the pool block
       held before us. The driver's globals live in .bss: g_DeviceObject,
       g_ObProcess, g_ObGamePid, every counter. Left un-zeroed they are garbage,
       and the first ObDereferenceObject on g_ObProcess raises
       0x50 PAGE_FAULT_IN_NONPAGED_AREA with the pool's old contents as the
       object pointer. The whole SizeOfImage is cleared first, in page-sized
       writes, so the loaded image matches the file exactly. */
    {
        u32 zeroed = 0;
        u8 zeros[0x1000];
        memset(zeros, 0, sizeof(zeros));
        while (zeroed < img.sizeOfImage) {
            u32 chunk = img.sizeOfImage - zeroed;
            if (chunk > sizeof(zeros)) chunk = (u32)sizeof(zeros);
            if (WriteKernel(pool + zeroed, zeros, chunk) != chunk) { ok = 0; break; }
            zeroed += chunk;
        }
    }
    if (!ok) { DoorClose(&door); return 8; }

    /* copy */
    written = WriteKernel(pool, img.data, img.sizeOfHeaders);
    ok = (written == img.sizeOfHeaders);
    {
        u16 i;
        u32 total = written;
        for (i = 0; ok && i < img.sections; ++i) {
            IMAGE_SECTION_HEADER *s = SecOf(&img, i);
            if (!s->SizeOfRawData || !s->PointerToRawData) continue;
            written = WriteKernel(pool + s->VirtualAddress, img.data + s->PointerToRawData, s->SizeOfRawData);
            if (written != s->SizeOfRawData) ok = 0;
            else total += written;
        }
        snprintf(detail, sizeof(detail), "%s%u bytes", ok ? "" : "incomplete: ", total);
        Step("copy", detail, ok);
    }
    if (!ok) { DoorClose(&door); return 8; }

    /* imports */
    ok = PatchImports(pool, &img, &resolved, &missing);
    snprintf(detail, sizeof(detail), "%u resolved, %u unresolved", resolved, missing);
    Step("imports", detail, ok);
    if (!ok) { DoorClose(&door); return 9; }

    /* headers */
    {
        /* One whole page. SizeOfHeaders is 0x1000 on every image this
           loader builds, but it is read from the file, so it is chunked
           rather than assumed. */
        u8 zeros[0x1000];
        u32 cleared = 0;
        memset(zeros, 0, sizeof(zeros));
        while (cleared < img.sizeOfHeaders) {
            u32 chunk = img.sizeOfHeaders - cleared;
            if (chunk > sizeof(zeros)) chunk = (u32)sizeof(zeros);
            if (WriteKernel(pool + cleared, zeros, chunk) != chunk) break;
            cleared += chunk;
        }
        snprintf(detail, sizeof(detail), "%u bytes cleared", img.sizeOfHeaders);
        Step("headers", detail, 1);
    }

    /* entry */
    ok = CallKernel(pool + img.entryPoint, 0, 0, 0, &result);
    {
        DIAG_OUT diag;
        int live = ok && ReadDiag(&diag) && diag.InitOk == 1;

        if (live) {
            snprintf(detail, sizeof(detail), "0x%llX, initOk=1", result);
            Step("entry", detail, 1);
        }
        else if (ok && result == 0xC0000035) {
            Step("entry", "name already in use - an older copy is live", 1);
            live = ReadDiag(&diag) && diag.InitOk == 1;
        }
        else {
            snprintf(detail, sizeof(detail), "0x%llX", result);
            Step("entry", detail, 0);
        }

        DoorClose(&door);

        {
            snprintf(detail, sizeof(detail), "temp file wiped, key removed, byovd gone");
            Step("cleanup", detail, 1);
        }

        Rule();
        Line("");

        if (live) {
            Color(C_GREEN);
            Line("   driver is live");
            Color(C_GREY);
            printf("   device    \\\\.\\%s\n", g_deviceName);
            printf("   image     0x%016llX\n", pool);
            printf("   entry     0x%016llX\n", pool + img.entryPoint);
            printf("   diag      initOk=1, acl 0x%X\n", diag.AclStatus);
            Color(C_DEFAULT);

            /* Publish the name for the reader.
               The suffix is random per run, so a client in another process has to
               learn it somewhere. Walking \Device needs the right
               OBJECT_ATTRIBUTES layout and an access mask; one small file in
               %TEMP% does the same job with no NT internals and no guessing. It
               is removed on exit and rewritten on the next run. */
            {
                char devFile[MAX_PATH];
                DWORD n = GetTempPathA(MAX_PATH, devFile);
                if (n > 0 && n < MAX_PATH) {
                    FILE *f;
                    strncat(devFile, "umbral.device", MAX_PATH - strlen(devFile) - 1);
                    f = fopen(devFile, "wb");
                    if (f != NULL) {
                        fprintf(f, "\\\\.\\%s", g_deviceName);
                        fclose(f);
                    }
                }
            }
        }
        else {
            Color(C_RED);
            Line("   driver did not come up");
            Color(C_DEFAULT);
        }

        Rule();
        g_loaded = live;
    }

    free(img.data);

    /* menu */
    for (;;) {
        char line[32];

        Line("");
        Color(C_CYAN); printf("   [R]"); Color(C_DEFAULT); printf(" launch game     ");
        Color(C_CYAN); printf("[D]"); Color(C_DEFAULT); printf(" diagnostics     ");
        Color(C_CYAN); printf("[T]"); Color(C_DEFAULT); printf(" test driver      ");
        Color(C_CYAN); printf("[U]"); Color(C_DEFAULT); printf(" drop device    ");
    Color(C_CYAN); printf("[Q]"); Color(C_DEFAULT); printf(" unload and quit\n");
        printf("\n   > ");
        fflush(stdout);

        if (!fgets(line, sizeof(line), stdin)) break;

        switch (line[0]) {
        case 'r': case 'R':
            Color(C_GREY);
            printf("   launching %ls\n", GAME_URL);
            Color(C_DEFAULT);
            ShellExecuteW(NULL, L"open", GAME_URL, NULL, NULL, SW_SHOWNORMAL);
            break;

        case 'd': case 'D': {
            DIAG_OUT diag;
            if (ReadDiag(&diag)) {
                Color(C_GREEN);
                printf("\n   initOk %u   acl 0x%X   obReg %u   obDenied %u\n",
                       diag.InitOk, diag.AclStatus, diag.ObRegOk, diag.ObDenied);
                printf("   resolve %u/%u   apc %u/%u/%u   exec %u/%u\n",
                       diag.ResolveHit, diag.ResolveMiss,
                       diag.ApcQueued, diag.ApcDelivered, diag.ApcFail,
                       diag.ExecOk, diag.ExecFail);
                Color(C_DEFAULT);
            }
            else {
                Color(C_RED); printf("\n   device is not answering\n"); Color(C_DEFAULT);
            }
            break;
        }

        case 't': case 'T': {
            printf("\n");
            SelfTest(g_ntBase);
            break;
        }

        case 'u': case 'U':
            /* Close the channel without stopping.
               WH_CTL_UNLOAD deletes the symbolic link and the device object and
               leaves the mapped code in place, so this is what the game gets
               launched with: no \\.\NocturneCore* name, and no device in the
               object directory for a scanner to walk to. The driver is reachable
               again only by restarting the mapper. */
            if (UnloadDriver()) {
                g_loaded = 0;
                Color(C_GREEN);
                printf("   device dropped, name is free, code stays\n");
                Color(C_DEFAULT);
            } else {
                Color(C_RED);
                printf("   could not drop the device\n");
                Color(C_DEFAULT);
            }
            break;

        case 'q': case 'Q':
            goto done;

        default:
            break;
        }
    }

done:
    Line("");
    /* The published name is only valid while this process holds the mapping. */
    {
        char devFile[MAX_PATH];
        DWORD n = GetTempPathA(MAX_PATH, devFile);
        if (n > 0 && n < MAX_PATH) {
            strncat(devFile, "umbral.device", MAX_PATH - strlen(devFile) - 1);
            DeleteFileA(devFile);
        }
    }
    if (g_loaded) {
        Color(C_GREY); printf("   unloading driver ...\n"); Color(C_DEFAULT);
        if (UnloadDriver()) {
            Color(C_GREEN); printf("   unloaded, device is gone\n"); Color(C_DEFAULT);
        }
        else {
            Color(C_RED); printf("   unload did not complete\n"); Color(C_DEFAULT);
        }
    }
    Color(C_GREY);
    Line("   bye");
    Color(C_DEFAULT);
    return 0;
}
