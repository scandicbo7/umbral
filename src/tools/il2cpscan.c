/*============================================================================
  il2cpscan.c - find IL2CPP classes by reading memory only. No CALL.

  Two live attempts at calling il2cpp_domain_get through the driver's CALL path
  ended in a game crash: the driver runs the function on a thread it creates, and
  IL2CPP refuses that thread (WH_ST_FAILED, NtStatus 0xC0000001) and takes the
  process down with it. So this tool never executes anything in the target. It
  reads.

  How a class is found without the engine's help:

    The metadata string pool lives in GameAssembly's image, so the address of the
    string "World" is imageBase + rva. Every Il2CppClass carries a pointer to its
    name in that pool, so a scan of the process for a pointer equal to that address
    finds the class objects - the pointer sits at a fixed offset inside the struct.

    This tool scans the process writable regions for that pointer, then prints the
    candidate struct base and the qwords around it, so the real Il2CppClass layout
    is read off the game instead of assumed.

  Usage:
    il2cpscan --names World,Camera,Player          # default list
    il2cpscan --names RobRun.World --max-hits 5
    il2cpscan --image <GameAssembly.dll> --device <path> --process "ROB RUN.exe"
    il2cpscan --file-only                          # offline: only RVA lookup

  Build: build.ps1 (same as il2cpdump)
============================================================================*/

#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WH_CTL_READ      0x226804u
#define WH_CTL_ATTACH    0x22A800u
#define WH_CTL_DETACH    0x22A808u
#define WH_CTL_MODULE    0x22A840u
#define WH_CTL_QUERY     0x22A850u

typedef struct { unsigned long long Address; unsigned Size; unsigned Reserved; } READ_REQ;
typedef struct { unsigned Pid; unsigned Reserved; } ATTACH_REQ;
typedef struct { unsigned ProcessId; unsigned NameHash; unsigned Flags; } MODULE_REQ;
typedef struct { unsigned Status; unsigned Size; unsigned long long Base; } MODULE_OUT;
typedef struct { unsigned Status; unsigned Copied; unsigned Reserved; } HEADER;
typedef struct {
    unsigned long long BaseAddress;
    unsigned long long RegionSize;
    unsigned Protect;
    unsigned State;
    unsigned Type;
    unsigned Reserved;
} QUERY_OUT;

static HANDLE g_dev = INVALID_HANDLE_VALUE;

static int DevIo(DWORD code, void *in, DWORD inLen, void *out, DWORD outLen)
{
    DWORD returned = 0;
    return DeviceIoControl(g_dev, code, in, inLen, out, outLen, &returned, NULL) ? 1 : 0;
}

static int ReadMem(unsigned long long addr, void *dst, unsigned size)
{
    READ_REQ req;
    unsigned char *buf;
    HEADER *h;
    DWORD returned = 0;
    int ok;

    req.Address = addr;
    req.Size = size;
    req.Reserved = 0;

    buf = (unsigned char *)malloc((size_t)size + 12);
    if (!buf) return 0;
    ok = DeviceIoControl(g_dev, WH_CTL_READ, &req, sizeof(req), buf, size + 12, &returned, NULL);
    if (ok && returned >= 12)
    {
        h = (HEADER *)buf;
        if (h->Status == 0 && h->Copied >= size)
        {
            memcpy(dst, buf + 12, size);
            free(buf);
            return 1;
        }
    }
    free(buf);
    return 0;
}

static int QueryRegion(unsigned long long addr, QUERY_OUT *out)
{
    unsigned long long req = addr;
    memset(out, 0, sizeof(*out));
    return DevIo(WH_CTL_QUERY, &req, sizeof(req), out, sizeof(*out)) && out->RegionSize != 0;
}

static unsigned Fnv1a(const char *s)
{
    unsigned h = 2166136261u;
    while (*s)
    {
        unsigned c = (unsigned)(unsigned char)*s++;
        if (c >= 'A' && c <= 'Z') c |= 0x20;
        h ^= c;
        h *= 16777619u;
    }
    return h;
}

static unsigned long long FindProcess(const char *name)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe;
    unsigned long long pid = 0;

    if (snap == INVALID_HANDLE_VALUE) return 0;
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe))
    {
        do
        {
            if (_stricmp(pe.szExeFile, name) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

/*----------------------------------------------------------------------------
  Offline: where the name strings sit inside the image
--------------------------------------------------------------------------*/

typedef struct
{
    char  name[64];
    unsigned rva;          /* 0 = not found */
} NAME_RVA;

static unsigned char *LoadFile(const char *path, long *sizeOut)
{
    FILE *f = fopen(path, "rb");
    long size;
    unsigned char *img;

    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    fseek(f, 0, SEEK_SET);
    img = (unsigned char *)malloc((size_t)size);
    if (!img) { fclose(f); return NULL; }
    if (fread(img, 1, (size_t)size, f) != (size_t)size) { fclose(f); free(img); return NULL; }
    fclose(f);
    *sizeOut = size;
    return img;
}

/* Find a NUL-terminated ASCII string inside one section and return its RVA. */
static unsigned FindStringInSection(const unsigned char *img, const IMAGE_SECTION_HEADER *sec,
                                    const char *needle)
{
    DWORD start = sec->PointerToRawData;
    DWORD size = sec->SizeOfRawData;
    DWORD i;
    size_t len = strlen(needle);

    if (start + size > (DWORD)0x7FFFFFFF) return 0;

    for (i = 0; i + len < size; ++i)
    {
        if (img[start + i] != (unsigned char)needle[0]) continue;
        if (memcmp(img + start + i, needle, len) != 0) continue;
        /* must be a standalone string: previous byte is NUL or non-printable */
        if (i > 0)
        {
            unsigned char prev = img[start + i - 1];
            if (prev >= 0x20 && prev < 0x7F) continue;
        }
        return sec->VirtualAddress + i;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *imagePath = "D:\\Steam\\steamapps\\common\\Rob Run\\GameAssembly.dll";
    const char *process = "ROB RUN.exe";
    const char *device = NULL;
    const char *namesArg = "World,Camera,Player,EntityView";
    char deviceBuf[MAX_PATH] = { 0 };
    int fileOnly = 0, maxHits = 3;
    NAME_RVA names[32];
    int nameCount = 0;
    unsigned char *img;
    long imgSize = 0;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS64 *nt;
    IMAGE_SECTION_HEADER *sec;
    unsigned long long pid = 0, gaBase = 0, gaSize = 0;
    ATTACH_REQ areq;
    MODULE_REQ mreq;
    MODULE_OUT mout;
    int i;

    for (i = 1; i < argc; ++i)
    {
        if (strcmp(argv[i], "--file-only") == 0) fileOnly = 1;
        else if (strcmp(argv[i], "--image") == 0 && i + 1 < argc) imagePath = argv[++i];
        else if (strcmp(argv[i], "--process") == 0 && i + 1 < argc) process = argv[++i];
        else if (strcmp(argv[i], "--device") == 0 && i + 1 < argc) device = argv[++i];
        else if (strcmp(argv[i], "--names") == 0 && i + 1 < argc) namesArg = argv[++i];
        else if (strcmp(argv[i], "--max-hits") == 0 && i + 1 < argc) maxHits = atoi(argv[++i]);
    }

    img = LoadFile(imagePath, &imgSize);
    if (!img) { printf("[!] cannot read %s\n", imagePath); return 1; }
    dos = (IMAGE_DOS_HEADER *)img;
    nt = (IMAGE_NT_HEADERS64 *)(img + dos->e_lfanew);
    sec = IMAGE_FIRST_SECTION(nt);
    printf("[i] %s  %ld bytes  %u sections\n", imagePath, imgSize, nt->FileHeader.NumberOfSections);

    {
        char list[512];
        char *tok, *ctx = NULL;
        strncpy(list, namesArg, sizeof(list) - 1);
        list[sizeof(list) - 1] = 0;
        tok = strtok_s(list, ",", &ctx);
        while (tok && nameCount < 32)
        {
            unsigned rva = 0;
            WORD s;

            for (s = 0; s < nt->FileHeader.NumberOfSections && rva == 0; ++s)
                rva = FindStringInSection(img, &sec[s], tok);

            strncpy(names[nameCount].name, tok, sizeof(names[nameCount].name) - 1);
            names[nameCount].rva = rva;
            printf("    %-24s %s", tok, rva ? "" : "(not found in the image)\n");
            if (rva) printf("rva 0x%X\n", rva);
            nameCount++;
            tok = strtok_s(NULL, ",", &ctx);
        }
    }

    if (fileOnly) { free(img); return 0; }

    if (!device)
    {
        char tmp[MAX_PATH];
        DWORD n = GetTempPathA(MAX_PATH, tmp);
        if (n > 0 && n < MAX_PATH)
        {
            FILE *f;
            strcat(tmp, "umbral.device");
            f = fopen(tmp, "r");
            if (f && fgets(deviceBuf, sizeof(deviceBuf), f))
            {
                size_t len = strlen(deviceBuf);
                while (len && (deviceBuf[len - 1] == '\n' || deviceBuf[len - 1] == '\r')) deviceBuf[--len] = 0;
            }
            if (f) fclose(f);
        }
        if (deviceBuf[0]) device = deviceBuf;
    }
    if (!device) { printf("[!] no device\n"); free(img); return 1; }

    pid = FindProcess(process);
    if (!pid) { printf("[!] %s is not running\n", process); free(img); return 1; }
    printf("[i] %s pid %llu\n", process, pid);

    g_dev = CreateFileA(device, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (g_dev == INVALID_HANDLE_VALUE) { printf("[!] cannot open %s: %lu\n", device, GetLastError()); free(img); return 1; }

    memset(&areq, 0, sizeof(areq));
    areq.Pid = (unsigned)pid;
    if (!DevIo(WH_CTL_ATTACH, &areq, sizeof(areq), NULL, 0)) { printf("[!] attach failed\n"); return 1; }

    memset(&mreq, 0, sizeof(mreq));
    memset(&mout, 0, sizeof(mout));
    mreq.NameHash = Fnv1a("GameAssembly.dll");
    if (!DevIo(WH_CTL_MODULE, &mreq, sizeof(mreq), &mout, sizeof(mout)) || mout.Base == 0)
    {
        printf("[!] GameAssembly not found\n");
        return 1;
    }
    gaBase = mout.Base;
    gaSize = mout.Size;
    printf("[i] GameAssembly 0x%llX size 0x%llX\n", gaBase, gaSize);
    printf("[i] no CALL is made: this run only reads\n");

    /* Walk committed regions and look for a pointer equal to each name address. */
    {
        unsigned long long addr = 0x10000;
        unsigned long long nameVa[32];
        int scanned = 0, regions = 0;

        for (i = 0; i < nameCount; ++i)
            nameVa[i] = names[i].rva ? gaBase + names[i].rva : 0;

        while (addr < 0x7FFF00000000ull && regions < 200000)
        {
            QUERY_OUT q;

            if (!QueryRegion(addr, &q) || q.RegionSize == 0)
            {
                addr += 0x1000;
                continue;
            }
            regions++;

            /* Only committed, readable, non-guard regions. */
            if (q.State == MEM_COMMIT && (q.Protect & 0xFF) != PAGE_NOACCESS && !(q.Protect & PAGE_GUARD))
            {
                unsigned long long base = q.BaseAddress;
                unsigned long long size = q.RegionSize;
                const unsigned long long CHUNK = 0x10000;
                unsigned long long off = 0;

                if (size > 0x4000000ull) size = 0x4000000ull;   /* 64 MB per region cap */

                while (off < size)
                {
                    unsigned chunk = (unsigned)((size - off < CHUNK) ? (size - off) : CHUNK);
                    unsigned char *buf = (unsigned char *)malloc(chunk);
                    if (!buf) break;
                    if (ReadMem(base + off, buf, chunk))
                    {
                        unsigned k;
                        for (k = 0; k + 8 <= chunk; k += 8)
                        {
                            unsigned long long val;
                            int n;

                            memcpy(&val, buf + k, 8);
                            if (val < gaBase || val >= gaBase + gaSize) continue;

                            for (n = 0; n < nameCount; ++n)
                            {
                                if (nameVa[n] == 0 || val != nameVa[n]) continue;
                                printf("[+] %-20s name ptr at 0x%llX -> class base candidates:\n",
                                       names[n].name, base + off + k);
                                {
                                    int back;
                                    for (back = 1; back <= 6; ++back)
                                    {
                                        unsigned long long cand = base + off + k - (unsigned long long)back * 8;
                                        unsigned long long q0 = 0;
                                        int okRead = ReadMem(cand, &q0, 8);
                                        printf("      -0x%02X => 0x%llX  first qword %s0x%llX\n",
                                               back * 8, cand, okRead ? "" : "(unreadable) ", q0);
                                    }
                                }
                                if (--maxHits <= 0) goto done;
                            }
                        }
                    }
                    free(buf);
                    off += chunk;
                    scanned++;
                }
            }
            if (q.RegionSize > 0) addr = q.BaseAddress + q.RegionSize;
            else addr += 0x1000;
        }
done:
        printf("[i] regions walked %d, chunks read %d\n", regions, scanned);
    }

    memset(&areq, 0, sizeof(areq));
    areq.Pid = (unsigned)pid;
    DevIo(WH_CTL_DETACH, &areq, sizeof(areq), NULL, 0);
    CloseHandle(g_dev);
    free(img);
    printf("[i] done (read-only)\n");
    return 0;
}
