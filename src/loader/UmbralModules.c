/*============================================================================
  UmbralModules.c  -  kernel module bases without touching any driver.

  NtQuerySystemInformation(SystemModuleInformation) is a documented query: it
  returns every loaded kernel module with its image base and size. It needs
  SeDebugPrivilege, which an elevated console already holds, so this tool runs
  as a plain user-mode process and never opens \\.\Nal.

  Why this exists: UmbralKdbg needs --ntbase, and the only safe way to get one
  is from the OS itself. The sidt route produced two 0x50 bug checks and is
  gone; this is the replacement.

  Output: ntoskrnl base, mssmbios base+size (the mapping receiver), and the
  BYOVD's own base so a pool-loaded driver is caught before any IOCTL.

  Build: build-loader.ps1
============================================================================*/

#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define STATUS_INFO_LENGTH_MISMATCH  ((NTSTATUS)0xC0000004L)
#define SUCCESS(code)                 ((code) >= 0)
#define SystemModuleInformation      11

typedef struct _RTL_PROCESS_MODULE_INFORMATION {
    HANDLE Section;
    PVOID  MappedBase;
    PVOID  ImageBase;
    ULONG  ImageSize;
    ULONG  Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR  FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES;

typedef NTSTATUS (NTAPI *PFN_NtQuerySystemInformation)(
    ULONG  SystemInformationClass,
    PVOID  SystemInformation,
    ULONG  SystemInformationLength,
    PULONG ReturnLength);

/* Enable SeDebugPrivilege in the current process token. Returns 1 on success. */
static int EnableDebugPrivilege(void)
{
    HANDLE token = NULL;
    TOKEN_PRIVILEGES privileges;
    LUID luid;
    int ok = 0;

    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return 0;
    }

    if (LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &luid)) {
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Luid = luid;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

        ok = AdjustTokenPrivileges(token, FALSE, &privileges, 0, NULL, NULL) != 0 &&
             GetLastError() == ERROR_SUCCESS;
    }

    CloseHandle(token);
    return ok;
}

static void PrintModule(const RTL_PROCESS_MODULE_INFORMATION *module)
{
    const char *name = (const char *)module->FullPathName + module->OffsetToFileName;

    printf("  0x%016llX  size 0x%-8X  %s\n",
           (u64)(uintptr_t)module->ImageBase, module->ImageSize, name);
}

static int FindModule(const RTL_PROCESS_MODULES *modules, const char *name,
                      u64 *imageBase, u32 *imageSize)
{
    ULONG i;

    for (i = 0; i < modules->NumberOfModules; ++i) {
        const char *candidate =
            (const char *)modules->Modules[i].FullPathName +
            modules->Modules[i].OffsetToFileName;

        if (_stricmp(candidate, name) == 0) {
            *imageBase = (u64)(uintptr_t)modules->Modules[i].ImageBase;
            *imageSize = modules->Modules[i].ImageSize;
            return 1;
        }
    }
    return 0;
}

int main(void)
{
    HMODULE ntdll;
    PFN_NtQuerySystemInformation query;
    NTSTATUS status;
    ULONG    size = 0x100000;
    ULONG    returned = 0;
    RTL_PROCESS_MODULES *modules;
    int privilege;

    printf("UmbralModules 1.0 - kernel module bases from NtQuerySystemInformation\n\n");

    privilege = EnableDebugPrivilege();
    printf("[*] SeDebugPrivilege: %s\n", privilege ? "enabled" : "NOT available (run elevated)");

    ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == NULL) {
        printf("[!] ntdll not found\n");
        return 2;
    }

    query = (PFN_NtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    if (query == NULL) {
        printf("[!] NtQuerySystemInformation not exported\n");
        return 3;
    }

    for (;;) {
        modules = (RTL_PROCESS_MODULES *)malloc(size);
        if (modules == NULL) {
            printf("[!] allocation failed\n");
            return 4;
        }

        status = query(SystemModuleInformation, modules, size, &returned);

        if (status == STATUS_INFO_LENGTH_MISMATCH || (SUCCESS(status) == 0 && returned > size)) {
            size = returned ? returned + 0x10000 : size * 2;
            free(modules);
            if (size > 0x4000000) {
                printf("[!] module list too large\n");
                return 5;
            }
            continue;
        }
        break;
    }

    if (SUCCESS(status) == 0) {
        printf("[!] NtQuerySystemInformation failed: 0x%08X\n", (unsigned)status);
        free(modules);
        return 6;
    }

    printf("[*] %u kernel modules\n\n", modules->NumberOfModules);

    {
        struct { const char *name; const char *label; } wanted[] = {
            { "ntoskrnl.exe",  "ntoskrnl  (arg for --ntbase)" },
            { "mssmbios.sys",  "mssmbios  (mapping receiver)  " },
            { "iqvw64e.sys",   "iqvw64e   (the BYOVD)         " },
            { "RTCore64.sys",  "RTCore64  (fallback BYOVD)    " },
        };
        u32 i;

        for (i = 0; i < sizeof(wanted) / sizeof(wanted[0]); ++i) {
            u64 base = 0;
            u32 sizeOfImage = 0;

            if (FindModule(modules, wanted[i].name, &base, &sizeOfImage)) {
                printf("[+] %s  0x%016llX  size 0x%X\n",
                       wanted[i].label, base, sizeOfImage);
            }
            else {
                printf("[-] %s  not loaded\n", wanted[i].label);
            }
        }
    }

    printf("\n[*] first 12 modules:\n");
    {
        u32 i;
        u32 limit = modules->NumberOfModules < 12 ? modules->NumberOfModules : 12;

        for (i = 0; i < limit; ++i) {
            PrintModule(&modules->Modules[i]);
        }
    }

    {
        u64 ntBase = 0;
        u32 ntSize = 0;

        if (FindModule(modules, "ntoskrnl.exe", &ntBase, &ntSize)) {
            printf("\nnext command:\n");
            printf("  UmbralKdbg.exe --execute --ntbase 0x%016llX --module mssmbios.sys\n", ntBase);
        }
    }

    free(modules);
    return 0;
}
