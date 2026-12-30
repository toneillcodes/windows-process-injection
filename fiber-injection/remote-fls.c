/*
*  cl /nologo /W4 /O2 remote-fls.c
*  remote-fls.exe <target_pid>
*/
#include <windows.h>
#include <stdio.h>
#include <stdint.h>

#define FLS_MAX_CHUNKS 8

// Windows 10 19H1+ / Windows 11 x64 _RTLP_FLS_CALLBACK_ENTRY
typedef struct _RTLP_FLS_CALLBACK_ENTRY {
    ULONG_PTR Flags;
    PVOID     Callback;
} RTLP_FLS_CALLBACK_ENTRY, *PRTLP_FLS_CALLBACK_ENTRY;

// Partial layout of _RTLP_FLS_CONTEXT (leading fields are stable on Win11 x64)
typedef struct _RTLP_FLS_CONTEXT_HEAD {
    RTL_SRWLOCK Lock;                                       // +0x000
    LIST_ENTRY  FlsListHead;                                // +0x008
    PVOID       FlsCallbackChunks[FLS_MAX_CHUNKS];          // +0x018
} RTLP_FLS_CONTEXT_HEAD, *PRTLP_FLS_CONTEXT_HEAD;

// Scan the start of ntdll!RtlFlsAlloc for `lea rcx, [rip + disp32]` (48 8D 0D xx xx xx xx)
static PVOID FindLocalRtlpFlsContext(void) {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return NULL;

    PBYTE fn = (PBYTE)GetProcAddress(hNtdll, "RtlFlsAlloc");
    if (!fn) return NULL;

    for (SIZE_T i = 0; i < 64; i++) {
        // Check for: lea rcx, [rip + disp32]  (48 8D 0D ...)
        // or:        lea rdx, [rip + disp32]  (48 8D 15 ...)
        // or:        lea r8,  [rip + disp32]  (4C 8D 05 ...)
        if ((fn[i] == 0x48 && fn[i + 1] == 0x8D && (fn[i + 2] == 0x0D || fn[i + 2] == 0x15)) ||
            (fn[i] == 0x4C && fn[i + 1] == 0x8D && fn[i + 2] == 0x05)) {
            int32_t disp = *(int32_t*)(fn + i + 3);
            return (PVOID)(fn + i + 7 + disp);
        }
    }
    return NULL;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printf("Usage: %s <PID>\n", argv[0]);
        return 1;
    }

    DWORD pid = (DWORD)strtoul(argv[1], NULL, 10);

    // 1. Resolve RtlpFlsContext address locally
    PVOID pRtlpFlsContext = FindLocalRtlpFlsContext();
    if (!pRtlpFlsContext) {
        printf("[-] Failed to locate ntdll!RtlpFlsContext via pattern scan.\n");
        return 1;
    }
    printf("[+] Local ntdll!RtlpFlsContext: %p\n", pRtlpFlsContext);

    // 2. Open the remote process for reading
    HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProc) {
        printf("[-] OpenProcess(%lu) failed: %lu\n", pid, GetLastError());
        return 1;
    }

    // 3. Read the header of _RTLP_FLS_CONTEXT from the remote process
    RTLP_FLS_CONTEXT_HEAD ctx = { 0 };
    SIZE_T bytesRead = 0;
    if (!ReadProcessMemory(hProc, pRtlpFlsContext, &ctx, sizeof(ctx), &bytesRead)) {
        printf("[-] ReadProcessMemory(_RTLP_FLS_CONTEXT) failed: %lu\n", GetLastError());
        CloseHandle(hProc);
        return 1;
    }

    // 4. Walk each allocated chunk in FlsCallbackChunks[0..7]
    ULONG globalIndex = 0;
    for (ULONG c = 0; c < FLS_MAX_CHUNKS; c++) {
        ULONG capacity = 16U << c; // 16, 32, 64, ...
        PVOID pRemoteChunk = ctx.FlsCallbackChunks[c];

        if (!pRemoteChunk) {
            globalIndex += capacity;
            continue;
        }

        SIZE_T chunkBytes = capacity * sizeof(RTLP_FLS_CALLBACK_ENTRY);
        PRTLP_FLS_CALLBACK_ENTRY pLocalChunk = (PRTLP_FLS_CALLBACK_ENTRY)HeapAlloc(
            GetProcessHeap(), HEAP_ZERO_MEMORY, chunkBytes);
        if (!pLocalChunk) break;

        if (ReadProcessMemory(hProc, pRemoteChunk, pLocalChunk, chunkBytes, &bytesRead)) {
            printf("\n[*] Chunk %lu (%p) - %lu slots\n", c, pRemoteChunk, capacity);
            for (ULONG e = 0; e < capacity; e++) {
                // Slot 0 in Chunk 0 is reserved by ntdll
                if (c == 0 && e == 0) continue;

                PVOID cb = pLocalChunk[e].Callback;
                if (cb) {
                    printf("    [FlsIndex %3lu | c=%lu e=%2lu] Callback = %p (Flags = 0x%llx)\n",
                           globalIndex + e, c, e, cb, (unsigned long long)pLocalChunk[e].Flags);
                }
            }
        } else {
            printf("[-] Failed reading Chunk %lu at %p: %lu\n", c, pRemoteChunk, GetLastError());
        }

        HeapFree(GetProcessHeap(), 0, pLocalChunk);
        globalIndex += capacity;
    }

    CloseHandle(hProc);
    return 0;
}