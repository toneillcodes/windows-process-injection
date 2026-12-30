/*
*  cl.exe /MD fls-callback-demo.c
*/
#include <windows.h>
#include <winternl.h>
#include <intrin.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

// Modeled after Windows 10 19H1+ / Windows 11 layouts (ntdoc / System Informer)
#define FLS_MAXIMUM_AVAILABLE 4096
#define RTLP_FLS_CHUNK_COUNT  8

typedef struct _RTLP_FLS_CALLBACK_ENTRY {
    union {
        struct {
            ULONGLONG AllocationSize;
            ULONGLONG Flags;
        };
        LIST_ENTRY ListEntry; // 0x10 bytes
    };
    PFLS_CALLBACK_FUNCTION Callback; // +0x10 (entry total = 0x18 bytes)
} RTLP_FLS_CALLBACK_ENTRY, *PRTLP_FLS_CALLBACK_ENTRY;

typedef struct _RTLP_FLS_CONTEXT {
    SRWLOCK FlsCallbackLock;                              // +0x00
    PRTLP_FLS_CALLBACK_ENTRY FlsCallbackChunks[RTLP_FLS_CHUNK_COUNT]; // +0x08
    LIST_ENTRY FlsListHead;                               // +0x48
    ULONG FlsHighIndex;                                   // +0x58
    ULONG Padding;
    // Followed by RTL_BITMAP FlsBitmap / lock structures on newer builds
} RTLP_FLS_CONTEXT, *PRTLP_FLS_CONTEXT;

static DWORD  g_flsIndex  = FLS_OUT_OF_INDEXES;
static LPVOID g_mainFiber = NULL;

static BOOL GetSectionBounds(HMODULE hMod, const char* sectionName,
                             BYTE** outStart, BYTE** outEnd) {
    if (!hMod || !sectionName || !outStart || !outEnd) return FALSE;

    BYTE* base = (BYTE*)hMod;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;

    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return FALSE;

    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (strncmp((const char*)sec->Name, sectionName, IMAGE_SIZEOF_SHORT_NAME) == 0) {
            *outStart = base + sec->VirtualAddress;
            *outEnd   = *outStart + sec->Misc.VirtualSize;
            return TRUE;
        }
    }
    return FALSE;
}

static void* FindGlobalInFunction(BYTE* funcStart, SIZE_T scanLen,
                                  BYTE* dataStart, BYTE* dataEnd) {
    for (SIZE_T i = 0; i + 7 <= scanLen; ++i) {
        BYTE rex   = funcStart[i];
        BYTE op    = funcStart[i + 1];
        BYTE modrm = funcStart[i + 2];

        if ((rex == 0x48 || rex == 0x4C) &&
            (op == 0x8D || op == 0x8B) &&
            ((modrm & 0xC7) == 0x05)) {

            INT32 disp32 = *(INT32*)(funcStart + i + 3);
            BYTE* target = (funcStart + i + 7) + disp32;

            if (target >= dataStart && target < dataEnd) {
                return (void*)target;
            }
        }
    }
    return NULL;
}

static PRTLP_FLS_CONTEXT LocateRtlpFlsContext(void) {
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) return NULL;

    BYTE* dataStart = NULL;
    BYTE* dataEnd   = NULL;
    if (!GetSectionBounds(hNtdll, ".data", &dataStart, &dataEnd)) return NULL;

    BYTE* pFunc = (BYTE*)GetProcAddress(hNtdll, "RtlProcessFlsData");
    if (!pFunc) return NULL;

    return (PRTLP_FLS_CONTEXT)FindGlobalInFunction(pFunc, 0x100, dataStart, dataEnd);
}

// Resolves an FLS index to its RTLP_FLS_CALLBACK_ENTRY using ntdll's chunk math
static PRTLP_FLS_CALLBACK_ENTRY GetFlsCallbackEntry(PRTLP_FLS_CONTEXT ctx, ULONG flsIndex) {
    if (!ctx || flsIndex == 0 || flsIndex >= FLS_MAXIMUM_AVAILABLE) return NULL;

    // ntdll maps FLS indices into exponentially growing chunks starting at size 16:
    //   shifted    = flsIndex + 16
    //   chunkIndex = bsr(shifted) - 4
    //   entryIndex = shifted ^ (1 << (chunkIndex + 4))
    unsigned long msb = 0;
    ULONG shifted = flsIndex + 16;
    if (!_BitScanReverse(&msb, shifted)) return NULL;

    ULONG chunkIndex = msb - 4;
    if (chunkIndex >= RTLP_FLS_CHUNK_COUNT) return NULL;

    PRTLP_FLS_CALLBACK_ENTRY chunk = ctx->FlsCallbackChunks[chunkIndex];
    if (!chunk) return NULL;

    ULONG entryIndex = shifted ^ (1UL << msb);
    return &chunk[entryIndex];
}

static void PrintCallbackOwner_v1(PVOID callback) {
    HMODULE hMod = NULL;
    char modPath[MAX_PATH] = { 0 };

    if (GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCSTR)callback,
            &hMod) &&
        GetModuleFileNameA(hMod, modPath, MAX_PATH)) {
        printf("  Module:                   %s\n", modPath);
    }*
}

static void PrintCallbackOwner(PVOID callback) {
    HMODULE hMod = NULL;
    char modPath[MAX_PATH] = { 0 };

    if (!GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCSTR)callback,
            &hMod)) {
        printf("  Module:                   <lookup failed: %lu>\n", GetLastError());
        return;
    }

    if (GetModuleFileNameA(hMod, modPath, MAX_PATH)) {
        printf("  Module:                   %s (base: 0x%llx)\n",
               modPath, (unsigned long long)(uintptr_t)hMod);
    }
}

void NTAPI SampleFlsCallback(PVOID lpFlsData) {
    printf("[Callback] SampleFlsCallback triggered! Received FLS data: \"%s\"\n",
           (const char*)lpFlsData);
}

VOID WINAPI WorkerFiberProc(LPVOID lpParam) {
    (void)lpParam;
    printf("[WorkerFiber] Running. Setting FLS value...\n");

    const char* fiberMessage = "Hello from WorkerFiber's FLS slot!";
    FlsSetValue(g_flsIndex, (PVOID)fiberMessage);

    printf("[WorkerFiber] Switching back to MainFiber.\n");
    SwitchToFiber(g_mainFiber);
}

int main(void) {
    g_flsIndex = FlsAlloc(SampleFlsCallback);
    if (g_flsIndex == FLS_OUT_OF_INDEXES) {
        fprintf(stderr, "FlsAlloc failed.\n");
        return 1;
    }

    printf("Registered SampleFlsCallback: 0x%llx (FLS Index: %lu)\n\n",
           (unsigned long long)(uintptr_t)&SampleFlsCallback, g_flsIndex);

    PRTLP_FLS_CONTEXT flsCtx = LocateRtlpFlsContext();
    if (!flsCtx) {
        fprintf(stderr, "Failed to locate ntdll!RtlpFlsContext.\n");
        FlsFree(g_flsIndex);
        return 1;
    }

    printf("ntdll!RtlpFlsContext:       0x%llx\n", (unsigned long long)(uintptr_t)flsCtx);

    PRTLP_FLS_CALLBACK_ENTRY entry;
    ULONG i = 1; // Slot 0 is reserved

    while (i <= flsCtx->FlsHighIndex && (entry = GetFlsCallbackEntry(flsCtx, i)) != NULL) {
        if (entry->Callback != NULL && (uintptr_t)entry->Callback != (uintptr_t)-1) {
            printf("FLS Index [%lu]\n", i);
            printf("  Callback entry address:   0x%llx\n", (unsigned long long)(uintptr_t)entry);
            printf("  Entry->Callback:          0x%llx\n", (unsigned long long)(uintptr_t)entry->Callback);
            PrintCallbackOwner((PVOID)entry->Callback);
        }
        i++;
    }

    g_mainFiber = ConvertThreadToFiber(NULL);
    if (!g_mainFiber) {
        fprintf(stderr, "ConvertThreadToFiber failed (error %lu).\n", GetLastError());
        FlsFree(g_flsIndex);
        return 1;
    }

    LPVOID workerFiber = CreateFiber(0, WorkerFiberProc, NULL);
    if (!workerFiber) {
        fprintf(stderr, "CreateFiber failed (error %lu).\n", GetLastError());
        ConvertFiberToThread();
        FlsFree(g_flsIndex);
        return 1;
    }

    printf("[MainFiber] Switching to WorkerFiber...\n");
    SwitchToFiber(workerFiber);

    printf("[MainFiber] Calling DeleteFiber(workerFiber)...\n");
    DeleteFiber(workerFiber);
    printf("[MainFiber] DeleteFiber finished.\n");

    ConvertFiberToThread();
    FlsFree(g_flsIndex);
    return 0;
}