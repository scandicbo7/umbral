/*============================================================================
  il2cpdump.c - read the game's IL2CPP type system through the driver.

  Why not parse global-metadata.dat v39 offline: measured, the file does not
  follow the documented header layout. Its first section starts at 380, the
  offset/size pairs after it overlap (127688+31922 lands past 128068), and no
  candidate struct size produced a consistent table for more than 80 percent of
  the pairs. Guessing further would be building on a wrong assumption.

  What is not a guess: GameAssembly.dll exports **241 il2cpp_* functions**,
  including domain_get, domain_get_assemblies, assembly_get_image,
  image_get_class_count, image_get_class, class_get_name, class_get_fields,
  field_get_name, field_get_offset, field_get_type, type_get_name,
  class_get_static_field_data. The engine already knows its own type system, so
  the tool asks it instead of reconstructing it from a file format that changes
  between Unity versions.

  Everything below goes through NocturneCore: ATTACH, MODULE (find
  GameAssembly), CALL (invoke the export inside the game), READ (pull strings and
  iterators out), ALLOC/FREE (scratch memory in the target).

  Build: build.ps1
  Usage:
    il2cpdump.exe --list                     images and class counts
    il2cpdump.exe --find world               classes whose full name contains it
    il2cpdump.exe --dump RobRun.World        fields of one class, with offsets
    il2cpdump.exe --dump RobRun.World --methods
  Options:
    --device <path>     default: %TEMP%\umbral.device
    --process <name>    default: ROB RUN.exe
    --image <path>      default: D:\Steam\steamapps\common\Rob Run\GameAssembly.dll
    --limit <n>         default: 40 results for --find
============================================================================*/

#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*----------------------------------------------------------------------------
  Driver contract, from driver\NocturneCore.c
--------------------------------------------------------------------------*/

#define WH_CTL_READ          0x226804u
#define WH_CTL_WRITE         0x226810u
#define WH_CTL_ALLOC         0x22A830u
#define WH_CTL_FREE          0x22A834u
#define WH_CTL_ATTACH        0x22A800u
#define WH_CTL_DETACH        0x22A808u
#define WH_CTL_MODULE        0x22A840u
#define WH_CTL_CALL          0x22A870u

#define WH_CALL_FLAG_WAIT    0x00000001u

typedef struct { unsigned long long Address; unsigned Size; unsigned Reserved; } READ_REQ;
typedef struct { unsigned long long Size; unsigned Protect; unsigned Flags; } ALLOC_REQ;
typedef struct { unsigned long long Address; unsigned Size; unsigned Flags; } FREE_REQ;
typedef struct { unsigned Pid; unsigned Reserved; } ATTACH_REQ;
typedef struct { unsigned ProcessId; unsigned NameHash; unsigned Flags; } MODULE_REQ;
typedef struct { unsigned Status; unsigned Size; unsigned long long Base; } MODULE_OUT;
typedef struct { unsigned Status; unsigned NtStatus; unsigned long long Value; } OP_OUT;
typedef struct {
    unsigned ProcessId;
    unsigned Flags;
    unsigned long long FunctionAddress;
    unsigned long long Arg1;
    unsigned long long Arg2;
    unsigned long long Arg3;
    unsigned WaitMs;
    unsigned Reserved;
} CALL_REQ;
typedef struct { unsigned Status; unsigned NtStatus; unsigned long long Result; } CALL_OUT;
typedef struct { unsigned Status; unsigned Copied; unsigned Reserved; } HEADER;

static HANDLE g_dev = INVALID_HANDLE_VALUE;

static int DevIo(HANDLE d, DWORD code, void *in, DWORD inLen, void *out, DWORD outLen, DWORD *ret)
{
    DWORD returned = 0;
    BOOL ok = DeviceIoControl(d, code, in, inLen, out, outLen, &returned, NULL);
    if (ret) *ret = returned;
    return ok ? 1 : 0;
}

/* Write into the target. The driver's WRITE takes a 16-byte header followed by
   the payload and answers with the 12-byte status header. Needed for one thing:
   `il2cpp_class_get_fields(klass, &iter)` keeps the iterator in caller memory, so
   the slot has to be zeroed before the walk and read back after each step. */
static int WriteMem(unsigned long long addr, const void *src, unsigned size)
{
    READ_REQ *req;
    unsigned char *buf;
    HEADER *h;
    DWORD ret = 0;
    int ok;

    buf = (unsigned char *)malloc(16 + size + 12);
    if (!buf) return 0;
    req = (READ_REQ *)buf;
    req->Address = addr;
    req->Size = size;
    req->Reserved = 0;
    memcpy(buf + 16, src, size);

    ok = DevIo(g_dev, WH_CTL_WRITE, buf, 16 + size, buf, 16 + size, &ret);
    if (ok && ret >= 12)
    {
        h = (HEADER *)buf;
        if (h->Status == 0 && h->Copied == size)
        {
            free(buf);
            return 1;
        }
    }
    free(buf);
    return 0;
}

static int ReadMem(unsigned long long addr, void *dst, unsigned size)
{
    READ_REQ req;
    unsigned char *buf;
    HEADER *h;
    DWORD ret = 0;
    int ok;

    req.Address = addr;
    req.Size = (unsigned)size;
    req.Reserved = 0;

    buf = (unsigned char *)malloc((size_t)size + 12);
    if (!buf) return 0;
    ok = DevIo(g_dev, WH_CTL_READ, &req, sizeof(req), buf, size + 12, &ret);
    if (ok && ret >= 12)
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

static unsigned long long ReadPtr(unsigned long long addr)
{
    unsigned long long v = 0;
    if (!ReadMem(addr, &v, 8)) return 0;
    return v;
}

static int ReadCString(unsigned long long addr, char *dst, int dstSize)
{
    unsigned char chunk[64];
    int done = 0;

    dst[0] = 0;
    if (addr == 0 || dstSize < 2) return 0;

    while (done < dstSize - 1)
    {
        int take = dstSize - 1 - done;
        int i;
        if (take > (int)sizeof(chunk)) take = (int)sizeof(chunk);
        if (!ReadMem(addr + done, chunk, take))
        {
            if (done == 0) return 0;
            break;
        }
        for (i = 0; i < take; ++i)
        {
            if (chunk[i] == 0)
            {
                dst[done + i] = 0;
                return 1;
            }
            dst[done + i] = (char)chunk[i];
        }
        done += take;
    }
    dst[dstSize - 1] = 0;
    return 1;
}

static unsigned long long AllocInTarget(unsigned long long size)
{
    ALLOC_REQ req;
    OP_OUT out;
    memset(&req, 0, sizeof(req));
    memset(&out, 0, sizeof(out));
    req.Size = size;
    req.Protect = PAGE_READWRITE;
    if (!DevIo(g_dev, WH_CTL_ALLOC, &req, sizeof(req), &out, sizeof(out), NULL)) return 0;
    if (out.Status != 0) return 0;
    return out.Value;
}

static void FreeInTarget(unsigned long long addr, unsigned long long size)
{
    FREE_REQ req;
    OP_OUT out;
    memset(&req, 0, sizeof(req));
    memset(&out, 0, sizeof(out));
    req.Address = addr;
    req.Size = (unsigned)size;
    DevIo(g_dev, WH_CTL_FREE, &req, sizeof(req), &out, sizeof(out), NULL);
}

static unsigned long long CallInTarget(unsigned long long fn,
                                       unsigned long long a1,
                                       unsigned long long a2,
                                       unsigned long long a3)
{
    CALL_REQ req;
    CALL_OUT out;

    memset(&req, 0, sizeof(req));
    memset(&out, 0, sizeof(out));
    req.ProcessId = 0;                  /* the attached process */
    req.Flags = WH_CALL_FLAG_WAIT;
    req.FunctionAddress = fn;
    req.Arg1 = a1;
    req.Arg2 = a2;
    req.Arg3 = a3;
    req.WaitMs = 5000;

    if (!DevIo(g_dev, WH_CTL_CALL, &req, sizeof(req), &out, sizeof(out), NULL))
    {
        static int said = 0;
        if (!said) { said = 1; printf("[!] CALL ioctl failed: %lu\n", GetLastError()); }
        return 0;
    }
    if (out.Status != 0)
    {
        /* Name the failure once. An earlier build passed the zero result of a
           failed call straight into il2cpp_domain_get_assemblies(NULL, ...), which
           is what took the game down - so this stays loud. */
        static int said = 0;
        if (!said)
        {
            said = 1;
            printf("[!] CALL refused: status %u ntstatus 0x%08X at fn 0x%llX\n",
                   out.Status, out.NtStatus, fn);
        }
        return 0;
    }
    return out.Result;
}

/*----------------------------------------------------------------------------
  Export table of GameAssembly.dll, read from the file on disk.
  Only names are needed: address = image base + RVA.
--------------------------------------------------------------------------*/

typedef struct
{
    char             name[128];
    unsigned         rva;
} EXPORT_ENTRY;

static EXPORT_ENTRY *g_exports = NULL;
static int           g_exportCount = 0;

/* RVA -> file offset through the section table. */
static DWORD RvaToOff(const unsigned char *img, const IMAGE_NT_HEADERS64 *nt, DWORD rva)
{
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    WORD i;

    (void)img;
    for (i = 0; i < nt->FileHeader.NumberOfSections; ++i)
    {
        DWORD va = sec[i].VirtualAddress;
        DWORD vs = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;

        if (rva >= va && rva < va + vs)
            return rva - va + sec[i].PointerToRawData;
    }
    return rva;
}

static int LoadExports(const char *path)
{
    FILE *f;
    long  size;
    unsigned char *img;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS64 *nt;
    IMAGE_EXPORT_DIRECTORY *dir;
    DWORD *names, *funcs;
    WORD  *ords;
    DWORD  i;

    f = fopen(path, "rb");
    if (!f) { printf("[!] cannot open %s\n", path); return 0; }
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    fseek(f, 0, SEEK_SET);
    img = (unsigned char *)malloc((size_t)size);
    if (!img) { fclose(f); return 0; }
    if (fread(img, 1, (size_t)size, f) != (size_t)size) { fclose(f); free(img); return 0; }
    fclose(f);

    dos = (IMAGE_DOS_HEADER *)img;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { free(img); return 0; }
    nt = (IMAGE_NT_HEADERS64 *)(img + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) { free(img); return 0; }

    /* RVAs are not file offsets. Convert every directory pointer through the
       section table, or the export table is read from the wrong place and its
       count comes back as garbage. */
    {
        DWORD dirOff = RvaToOff(img, nt, nt->OptionalHeader.DataDirectory[0].VirtualAddress);

        dir = (IMAGE_EXPORT_DIRECTORY *)(img + dirOff);
        names = (DWORD *)(img + RvaToOff(img, nt, dir->AddressOfNames));
        funcs = (DWORD *)(img + RvaToOff(img, nt, dir->AddressOfFunctions));
        ords = (WORD *)(img + RvaToOff(img, nt, dir->AddressOfNameOrdinals));
    }

    g_exports = (EXPORT_ENTRY *)calloc(dir->NumberOfNames, sizeof(EXPORT_ENTRY));
    if (!g_exports) { free(img); return 0; }

    for (i = 0; i < dir->NumberOfNames; ++i)
    {
        const char *n = (const char *)(img + RvaToOff(img, nt, names[i]));
        strncpy(g_exports[i].name, n, sizeof(g_exports[i].name) - 1);
        g_exports[i].rva = (unsigned)funcs[ords[i]];
        g_exportCount++;
    }
    free(img);
    return 1;
}

static unsigned long long ExportVa(const char *name, unsigned long long imageBase)
{
    int i;
    for (i = 0; i < g_exportCount; ++i)
        if (strcmp(g_exports[i].name, name) == 0)
            return imageBase + g_exports[i].rva;
    return 0;
}

/*----------------------------------------------------------------------------
  IL2CPP traversal. Every call goes through the driver; every pointer that comes
  back is read out of the target and never dereferenced here.
--------------------------------------------------------------------------*/

static unsigned long long g_gaBase = 0;      /* GameAssembly image base */
static unsigned long long g_scratch = 0;     /* 64 KB in the target */
static unsigned long long g_domain = 0;

static unsigned long long Api(const char *name)
{
    return ExportVa(name, g_gaBase);
}

static int ApiCall(const char *name, unsigned long long a1, unsigned long long a2,
                   unsigned long long a3, unsigned long long *result)
{
    unsigned long long fn = Api(name);
    unsigned long long r;

    if (!fn) { printf("[!] missing export %s\n", name); return 0; }
    r = CallInTarget(fn, a1, a2, a3);

    if (result) *result = r;
    return 1;
}

/* Read a string the engine returned a pointer to. */
static int ApiString(const char *name, unsigned long long arg, char *dst, int dstSize)
{
    unsigned long long p = 0;
    if (!ApiCall(name, arg, 0, 0, &p)) return 0;
    return ReadCString(p, dst, dstSize);
}

static unsigned long long FindProcess(const char *exeName)
{
    HANDLE snap;
    PROCESSENTRY32 pe;
    unsigned long long pid = 0;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe))
    {
        do
        {
            if (_stricmp(pe.szExeFile, exeName) == 0)
            {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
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

/*----------------------------------------------------------------------------
  Commands
--------------------------------------------------------------------------*/

static void PrintField(unsigned long long klass, unsigned long long field,
                       unsigned long long statics)
{
    char  typeName[256];
    char  fieldName[256];
    unsigned long long type = 0;
    int offset = 0;
    unsigned long long typeFn;
    unsigned long long nameP;
    int isStatic;

    ApiCall("il2cpp_field_get_name", field, 0, 0, &nameP);
    if (!ReadCString(nameP, fieldName, sizeof(fieldName))) strcpy(fieldName, "?");

    ApiCall("il2cpp_field_get_offset", field, 0, 0, (unsigned long long *)&offset);
    typeFn = Api("il2cpp_field_get_type");
    if (typeFn) type = CallInTarget(typeFn, field, 0, 0);
    if (!ApiString("il2cpp_type_get_name", type, typeName, sizeof(typeName))) strcpy(typeName, "?");

    {
        unsigned long long typeAttrs = 0;
        ApiCall("il2cpp_type_is_static", type, 0, 0, &typeAttrs);
        isStatic = (int)typeAttrs;
    }

    (void)klass;
    (void)statics;
    printf("    %+5d  %-42s %s\n", offset, typeName, fieldName);
    if (isStatic) printf("           (static)\n");
}

static void ClassFullName(unsigned long long klass, char *dst, int dstSize)
{
    char name[192] = { 0 }, ns[192] = { 0 };
    unsigned long long p = 0;

    ApiCall("il2cpp_class_get_name", klass, 0, 0, &p);
    ReadCString(p, name, sizeof(name));
    p = 0;
    ApiCall("il2cpp_class_get_namespace", klass, 0, 0, &p);
    ReadCString(p, ns, sizeof(ns));

    if (ns[0]) snprintf(dst, (size_t)dstSize, "%s.%s", ns, name);
    else snprintf(dst, (size_t)dstSize, "%s", name);
}

/* Fields of a class, with the offsets the runtime assigned. The iterator lives in
   the target's scratch: zeroed before the walk, updated by the engine after every
   step, read back here. */
static void DumpClass(unsigned long long klass, int withMethods)
{
    char full[384] = { 0 }, asmName[192] = { 0 };
    unsigned long long p = 0, iterAddr;
    unsigned count = 0;
    unsigned printed = 0;

    ClassFullName(klass, full, sizeof(full));
    p = 0;
    ApiCall("il2cpp_class_get_assemblyname", klass, 0, 0, &p);
    ReadCString(p, asmName, sizeof(asmName));
    ApiCall("il2cpp_class_num_fields", klass, 0, 0, (unsigned long long *)&count);

    printf("\n%s  [%s]  fields %u\n", full, asmName, count);
    printf("    %-6s %-44s %s\n", "off", "type", "name");

    iterAddr = g_scratch;                 /* 8 bytes reserved for the iterator */
    {
        unsigned long long zero = 0;
        WriteMem(iterAddr, &zero, 8);
    }

    while (printed < count)
    {
        unsigned long long field = CallInTarget(Api("il2cpp_class_get_fields"), klass, iterAddr, 0);
        char fieldName[192] = { 0 }, typeName[256] = { 0 };
        unsigned long long type = 0;
        int offset = 0;
        unsigned long long isStatic = 0;

        if (!field) break;

        ApiCall("il2cpp_field_get_name", field, 0, 0, &p);
        ReadCString(p, fieldName, sizeof(fieldName));
        ApiCall("il2cpp_field_get_offset", field, 0, 0, (unsigned long long *)&offset);
        type = CallInTarget(Api("il2cpp_field_get_type"), field, 0, 0);
        if (!ApiString("il2cpp_type_get_name", type, typeName, sizeof(typeName)))
            strcpy(typeName, "?");
        ApiCall("il2cpp_type_is_static", type, 0, 0, &isStatic);

        printf("    %+5d  %-44s %s%s\n", offset, typeName, fieldName,
               isStatic ? "   (static)" : "");
        printed++;
    }

    if (withMethods)
    {
        unsigned long long mit = g_scratch + 8, zero = 0;
        unsigned m = 0;

        WriteMem(mit, &zero, 8);
        printf("    methods:\n");
        for (;;)
        {
            unsigned long long method = CallInTarget(Api("il2cpp_class_get_methods"), klass, mit, 0);
            char mname[192] = { 0 };

            if (!method) break;
            p = 0;
            ApiCall("il2cpp_method_get_name", method, 0, 0, &p);
            ReadCString(p, mname, sizeof(mname));
            printf("      %s\n", mname);
            if (++m > 200) break;
        }
    }
}

static int EnsureDomain(void);

/* Walk every class in every image and print the ones whose full name contains the
   needle. il2cpp_image_get_class(image, index) is used rather than the loader
   iterator: it needs no writable state in the target. */
static void FindClasses(const char *needle, int limit)
{
    unsigned long long countAddr = g_scratch, assemblies, count = 0;
    unsigned long long image, asmPtr, nameP;
    unsigned i, found = 0;
    char name[256];

    if (!EnsureDomain()) return;
    assemblies = CallInTarget(Api("il2cpp_domain_get_assemblies"), g_domain, countAddr, 0);
    if (!assemblies || !ReadMem(countAddr, &count, 8)) { printf("[!] no assemblies\n"); return; }

    for (i = 0; i < count && i < 64 && found < (unsigned)limit; ++i)
    {
        unsigned long long classCount = 0, c;

        asmPtr = ReadPtr(assemblies + (unsigned long long)i * 8);
        if (!asmPtr) continue;
        image = CallInTarget(Api("il2cpp_assembly_get_image"), asmPtr, 0, 0);
        nameP = CallInTarget(Api("il2cpp_image_get_name"), image, 0, 0);
        if (!ReadCString(nameP, name, sizeof(name))) strcpy(name, "?");
        classCount = CallInTarget(Api("il2cpp_image_get_class_count"), image, 0, 0);

        for (c = 0; c < classCount && found < (unsigned)limit; ++c)
        {
            unsigned long long klass = CallInTarget(Api("il2cpp_image_get_class"), image, c, 0);
            char full[384] = { 0 };

            if (!klass) continue;
            ClassFullName(klass, full, sizeof(full));
            if (strstr(full, needle) == NULL) continue;
            printf("  %-52s %-28s 0x%llX\n", full, name, klass);
            found++;
        }
    }
    printf("[i] %u match(es)\n", found);
}
/* Exact class lookup by "Namespace.Name" (or bare name). Walks the same way as
   FindClasses but stops on the first exact match. */
static unsigned long long FindClassByName(const char *wanted)
{
    unsigned long long countAddr = g_scratch, assemblies, count = 0;
    unsigned long long image, asmPtr;
    unsigned i;
    int hasDot = strchr(wanted, '.') != NULL;

    if (!EnsureDomain()) return 0;
    assemblies = CallInTarget(Api("il2cpp_domain_get_assemblies"), g_domain, countAddr, 0);
    if (!assemblies || !ReadMem(countAddr, &count, 8)) return 0;

    for (i = 0; i < count && i < 64; ++i)
    {
        unsigned long long classCount = 0, c;

        asmPtr = ReadPtr(assemblies + (unsigned long long)i * 8);
        if (!asmPtr) continue;
        image = CallInTarget(Api("il2cpp_assembly_get_image"), asmPtr, 0, 0);
        classCount = CallInTarget(Api("il2cpp_image_get_class_count"), image, 0, 0);

        for (c = 0; c < classCount; ++c)
        {
            unsigned long long klass = CallInTarget(Api("il2cpp_image_get_class"), image, c, 0);
            char full[384] = { 0 }, name[192] = { 0 };
            unsigned long long p = 0;

            if (!klass) continue;
            ClassFullName(klass, full, sizeof(full));
            if (hasDot)
            {
                if (strcmp(full, wanted) == 0) return klass;
            }
            else
            {
                ApiCall("il2cpp_class_get_name", klass, 0, 0, &p);
                ReadCString(p, name, sizeof(name));
                if (strcmp(name, wanted) == 0) return klass;
            }
        }
    }
    return 0;
}

/* Get the domain and attach the calling thread to the runtime.

   il2cpp requires every foreign thread to be attached before it touches the type
   system: an unattached thread has no ThreadContext and the first API call walks a
   null. That is the failure that took the game down on the first live run - a
   failed domain_get returned 0, and 0 was passed on to
   il2cpp_domain_get_assemblies(NULL, ...). Both mistakes are now refused here:
   no domain, no further calls. */
static int EnsureDomain(void)
{
    unsigned long long attachFn;

    if (g_domain) return 1;

    if (!ApiCall("il2cpp_domain_get", 0, 0, 0, &g_domain) || g_domain == 0)
    {
        printf("[!] il2cpp_domain_get returned 0 - the runtime is not initialised yet\n");
        g_domain = 0;
        return 0;
    }

    attachFn = Api("il2cpp_thread_attach");
    if (attachFn)
    {
        unsigned long long thread = CallInTarget(attachFn, g_domain, 0, 0);
        if (thread == 0)
        {
            printf("[!] il2cpp_thread_attach failed; refusing to call the type system\n");
            return 0;
        }
        printf("[i] thread attached to the runtime (0x%llX)\n", thread);
    }
    printf("[i] domain 0x%llX\n", g_domain);
    return 1;
}
static void ListImages(void)
{
    unsigned long long countAddr = 0, assemblies = 0, count = 0;
    unsigned long long image, asmPtr, nameP;
    unsigned i;
    char name[256];

    if (!EnsureDomain()) return;

    countAddr = g_scratch;
    assemblies = CallInTarget(Api("il2cpp_domain_get_assemblies"), g_domain, countAddr, 0);
    if (!ReadMem(countAddr, &count, 8)) { printf("[!] assembly count read failed\n"); return; }
    printf("[i] assemblies %llu\n", count);

    for (i = 0; i < count && i < 64; ++i)
    {
        unsigned long long classCount = 0;
        asmPtr = ReadPtr(assemblies + (unsigned long long)i * 8);
        if (!asmPtr) continue;

        image = CallInTarget(Api("il2cpp_assembly_get_image"), asmPtr, 0, 0);
        nameP = CallInTarget(Api("il2cpp_image_get_name"), image, 0, 0);
        if (!ReadCString(nameP, name, sizeof(name))) strcpy(name, "?");
        classCount = CallInTarget(Api("il2cpp_image_get_class_count"), image, 0, 0);

        printf("  [%2u] %-40s classes %llu  image 0x%llX\n", i, name, classCount, image);
    }
}

int main(int argc, char **argv)
{
    const char *device = NULL, *process = "ROB RUN.exe";
    const char *imagePath = "D:\\Steam\\steamapps\\common\\Rob Run\\GameAssembly.dll";
    const char *find = NULL, *dump = NULL;
    char deviceBuf[MAX_PATH] = { 0 };
    int list = 0, limit = 40, withMethods = 0, exportsOnly = 0;
    unsigned long long pid = 0, gaSize = 0;
    MODULE_REQ mreq;
    MODULE_OUT mout;
    ATTACH_REQ areq;
    int i;

    for (i = 1; i < argc; ++i)
    {
        if (strcmp(argv[i], "--list") == 0) list = 1;
        else if (strcmp(argv[i], "--device") == 0 && i + 1 < argc) device = argv[++i];
        else if (strcmp(argv[i], "--process") == 0 && i + 1 < argc) process = argv[++i];
        else if (strcmp(argv[i], "--image") == 0 && i + 1 < argc) imagePath = argv[++i];
        else if (strcmp(argv[i], "--find") == 0 && i + 1 < argc) find = argv[++i];
        else if (strcmp(argv[i], "--dump") == 0 && i + 1 < argc) dump = argv[++i];
        else if (strcmp(argv[i], "--limit") == 0 && i + 1 < argc) limit = atoi(argv[++i]);
        else if (strcmp(argv[i], "--methods") == 0) withMethods = 1;
        else if (strcmp(argv[i], "--exports-only") == 0) exportsOnly = 1;
    }

    if (!device)
    {
        char tmp[MAX_PATH];
        DWORD n = GetTempPathA(MAX_PATH, tmp);
        if (n > 0 && n < MAX_PATH)
        {
            FILE *f;
            strcat(tmp, "umbral.device");
            f = fopen(tmp, "r");
            if (f)
            {
                if (fgets(deviceBuf, sizeof(deviceBuf), f))
                {
                    size_t len = strlen(deviceBuf);
                    while (len && (deviceBuf[len - 1] == '\n' || deviceBuf[len - 1] == '\r'))
                        deviceBuf[--len] = 0;
                }
                fclose(f);
            }
        }
        if (deviceBuf[0]) device = deviceBuf;
    }
    /* Exports come from the file on disk, so this half works without the game. */
    if (!LoadExports(imagePath))
    {
        printf("[!] cannot read exports from %s\n", imagePath);
        return 1;
    }
    printf("[i] exports loaded: %d\n", g_exportCount);

    if (exportsOnly)
    {
        int k, shown = 0;
        for (k = 0; k < g_exportCount; ++k)
        {
            if (g_exports[k].name[0] == 0) continue;
            if (strncmp(g_exports[k].name, "il2cpp_", 7) != 0) continue;
            if (shown < 12) printf("    %-40s RVA 0x%X\n", g_exports[k].name, g_exports[k].rva);
            shown++;
        }
        printf("[i] il2cpp_* exports: %d\n", shown);
        printf("[i] image base is added at run time: va = base + rva\n");
        return 0;
    }

    if (!device) { printf("[!] no device; start Umbral.exe or pass --device\n"); return 1; }

    pid = FindProcess(process);
    if (!pid) { printf("[!] %s is not running\n", process); return 1; }
    printf("[i] %s pid %llu\n", process, pid);

    g_dev = CreateFileA(device, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_dev == INVALID_HANDLE_VALUE)
    {
        printf("[!] cannot open %s: %lu\n", device, GetLastError());
        return 1;
    }
    printf("[i] device open\n");

    memset(&areq, 0, sizeof(areq));
    areq.Pid = (unsigned)pid;
    if (!DevIo(g_dev, WH_CTL_ATTACH, &areq, sizeof(areq), NULL, 0, NULL))
    {
        printf("[!] attach failed: %lu\n", GetLastError());
        return 1;
    }
    printf("[i] attached\n");

    memset(&mreq, 0, sizeof(mreq));
    memset(&mout, 0, sizeof(mout));
    mreq.ProcessId = 0;
    mreq.NameHash = Fnv1a("GameAssembly.dll");
    if (!DevIo(g_dev, WH_CTL_MODULE, &mreq, sizeof(mreq), &mout, sizeof(mout), NULL)
        || mout.Status != 0 || mout.Base == 0)
    {
        printf("[!] GameAssembly not found (status %u)\n", mout.Status);
        return 1;
    }
    g_gaBase = mout.Base;
    gaSize = mout.Size;
    printf("[i] GameAssembly 0x%llX size 0x%llX\n", g_gaBase, gaSize);

    g_scratch = AllocInTarget(0x10000);
    if (!g_scratch) { printf("[!] scratch allocation failed\n"); return 1; }
    printf("[i] scratch 0x%llX\n", g_scratch);

    if (list) ListImages();
    if (find) FindClasses(find, limit);
    if (dump)
    {
        unsigned long long klass = FindClassByName(dump);
        if (!klass) printf("[!] class '%s' not found\n", dump);
        else DumpClass(klass, withMethods);
    }
    if (!list && !find && !dump) printf("[i] nothing to do; try --list\n");

    FreeInTarget(g_scratch, 0x10000);
    memset(&areq, 0, sizeof(areq));
    areq.Pid = (unsigned)pid;
    DevIo(g_dev, WH_CTL_DETACH, &areq, sizeof(areq), NULL, 0, NULL);
    CloseHandle(g_dev);
    printf("[i] detached\n");
    return 0;
}
