/*============================================================================
  UmbralHost.c  -  the process NocturneCore lives in.

  Why a separate host at all: a mapped driver needs a user-mode process that
  holds the \\.\NocturneCore handle and the attached target. Putting that into
  the game (which EAC watches) is the one place it does not belong;
  putting it into svchost is impossible to kill cleanly. A dedicated process
  gives one-shot rollback: kill it and the handle dies with it.

  What it does:
      1. waits for \\.\NocturneCore to appear (the loader mapped it);
      2. opens it, reads DIAG (0x22A860) and prints InitOk / AclStatus;
      3. with --game: waits for ROB RUN.exe, ATTACHes (0x22A800) and turns the
         process filter on (OBREG 0x22A880 = 1), then reports;
      4. holds the handle until killed, and closes everything on exit.

  It never touches the game with its own handle: everything goes through the
  driver. That keeps the "pid is preventing EAC from starting" surface down
  to zero OpenProcess calls from this process.

  Build: build-loader.ps1 (same command as UmbralLoader).
============================================================================*/

#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef uint32_t u32;
typedef uint64_t u64;

#define UMBRALHOST_VERSION      "1.0"

#define NOCTURNE_DEVICE         L"\\\\.\\NocturneCore"

static wchar_t g_deviceName[256] = L"\\\\.\\NocturneCore";

#define IOCTL_DIAG              0x22A860u
#define IOCTL_OSTINFO           0x22A8A0u
#define IOCTL_ATTACH            0x22A800u
#define IOCTL_OBREG             0x22A880u
#define IOCTL_DRVHIDE           0x22A898u

typedef struct _DIAG_OUT {
    u32 Status, ResolveHit, ResolveMiss, PebState;
    u32 WorkItemFail, SysOpFail, LastException, InitOk;
    u32 AclStatus, CallOk, CallFail, CallKept;
    u32 ApcQueued, ApcDelivered, ApcFail, ApcKept;
    u32 ObRegOk, ObRegFail, ObDenied, ApcAlerted;
    u32 ExecOk, ExecFail, HideOk, HideFail;
} DIAG_OUT;

typedef struct _ATTACH_REQ { u32 Pid; u32 Reserved; } ATTACH_REQ;
typedef struct _OBREG_REQ  { u32 Enabled; u32 Flags; u32 Reserved; } OBREG_REQ;
typedef struct _OBREG_OUT  { u32 Status, NtStatus, Active, Reserved; } OBREG_OUT;

static int g_verbose = 0;

#define INFO(...) do { fprintf(stdout, __VA_ARGS__); fflush(stdout); } while (0)
#define ERR(...)  do { fprintf(stderr, "[!] "); fprintf(stderr, __VA_ARGS__); fflush(stderr); } while (0)
#define LOG(...)  do { if (g_verbose) { fprintf(stdout, __VA_ARGS__); fflush(stdout); } } while (0)

static DWORD FindProcess(const wchar_t *name)
{
    HANDLE         snap;
    PROCESSENTRY32W entry;
    DWORD          pid = 0;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return 0;
    }

    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, name) == 0) {
                pid = entry.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &entry));
    }

    CloseHandle(snap);
    return pid;
}

static HANDLE WaitForDeviceName(const wchar_t *name, int seconds)
{
    int i;

    for (i = 0; i < seconds * 10; ++i) {
        HANDLE device = CreateFileW(name,
                                    GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

        if (device != INVALID_HANDLE_VALUE) {
            return device;
        }

        Sleep(100);
    }

    return INVALID_HANDLE_VALUE;
}

static int ReadDiag(HANDLE device, DIAG_OUT *diag)
{
    DWORD returned = 0;

    memset(diag, 0, sizeof(*diag));

    if (!DeviceIoControl(device, IOCTL_DIAG, NULL, 0, diag, sizeof(*diag), &returned, NULL)) {
        ERR("DIAG failed: %lu\n", GetLastError());
        return 0;
    }

    if (returned < 32) {
        ERR("DIAG returned %lu bytes - older build?\n", returned);
        return 0;
    }

    INFO("[*] DIAG: initOk=%u aclStatus=0x%X obRegOk=%u obDenied=%u\n",
         diag->InitOk, diag->AclStatus, diag->ObRegOk, diag->ObDenied);
    return diag->InitOk == 1;
}

static int AttachTo(HANDLE device, u32 pid)
{
    ATTACH_REQ request;
    DWORD      returned = 0;

    memset(&request, 0, sizeof(request));
    request.Pid = pid;

    if (!DeviceIoControl(device, IOCTL_ATTACH, &request, sizeof(request),
                         NULL, 0, &returned, NULL)) {
        ERR("ATTACH(%lu) failed: %lu\n", pid, GetLastError());
        return 0;
    }

    INFO("[+] attached to pid %lu\n", pid);
    return 1;
}

static int SetObreg(HANDLE device, u32 enabled)
{
    OBREG_REQ request;
    OBREG_OUT result;
    DWORD     returned = 0;

    memset(&request, 0, sizeof(request));
    request.Enabled = enabled;

    if (!DeviceIoControl(device, IOCTL_OBREG, &request, sizeof(request),
                         &result, sizeof(result), &returned, NULL)) {
        ERR("OBREG failed: %lu\n", GetLastError());
        return 0;
    }

    INFO("[+] OBREG enabled=%u -> status=%u ntstatus=0x%X active=%u\n",
         enabled, result.Status, result.NtStatus, result.Active);
    return result.Status == 0;
}

static void Usage(void)
{
    INFO("UmbralHost " UMBRALHOST_VERSION " - host for NocturneCore\n"
         "  UmbralHost --diag          open the device, print DIAG, exit\n"
         "  UmbralHost --game          wait for ROB RUN.exe, attach, OBREG on\n"
         "  UmbralHost --hold <secs>   keep the handle open (0 = until killed)\n"
         "  --device <suffix>          device name suffix from the mapper\n");
}

int main(int argc, char **argv)
{
    int         mode = 0;              /* 1 diag, 2 game, 3 hold */
    int         holdSeconds = 0;
    HANDLE      device;
    int         i;

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--verbose") == 0)      { g_verbose = 1; }
        else if (strcmp(argv[i], "--diag") == 0)    { mode = 1; }
        else if (strcmp(argv[i], "--game") == 0)    { mode = 2; }
        else if (strcmp(argv[i], "--device") == 0 && i + 1 < argc) {
            wchar_t suffix[200];
            MultiByteToWideChar(CP_ACP, 0, argv[++i], -1, suffix, 200);
            wcscat_s(g_deviceName, 256, suffix);
        }
        else if (strcmp(argv[i], "--hold") == 0) {
            mode = 3;
            if (i + 1 < argc) {
                holdSeconds = atoi(argv[++i]);
            }
        }
    }

    if (mode == 0) {
        Usage();
        return 2;
    }

    INFO("UmbralHost " UMBRALHOST_VERSION "\n");

    device = WaitForDeviceName(g_deviceName, 20);
    if (device == INVALID_HANDLE_VALUE) {
        ERR("NocturneCore is not loaded (waited 20s): run UmbralLoader first\n");
        return 3;
    }

    {
        DIAG_OUT diag;

        if (!ReadDiag(device, &diag)) {
            CloseHandle(device);
            return 4;
        }
    }

    if (mode == 1) {
        CloseHandle(device);
        return 0;
    }

    /* The game side is the reason this host exists: attach, then arm the
       filter, then stay quiet. No OpenProcess from this process at all. */
    {
        u32 pid = 0;
        int waited = 0;

        while (pid == 0 && waited < 120) {
            pid = FindProcess(L"ROB RUN.exe");
            if (pid == 0) {
                Sleep(1000);
                ++waited;
            }
        }

        if (pid == 0) {
            ERR("ROB RUN.exe did not appear in 120s\n");
            CloseHandle(device);
            return 5;
        }

        if (!AttachTo(device, pid)) {
            CloseHandle(device);
            return 6;
        }

        if (!SetObreg(device, 1)) {
            CloseHandle(device);
            return 7;
        }
    }

    if (mode == 2) {
        CloseHandle(device);
        return 0;
    }

    INFO("[*] holding the handle for %d seconds (0 = until killed)\n", holdSeconds);

    if (holdSeconds > 0) {
        Sleep((DWORD)holdSeconds * 1000);
    }
    else {
        for (;;) {
            DIAG_OUT diag;

            Sleep(5000);
            if (!ReadDiag(device, &diag)) {
                break;
            }
        }
    }

    CloseHandle(device);
    INFO("[*] handle closed\n");
    return 0;
}
