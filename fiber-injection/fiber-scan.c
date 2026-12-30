/*
*  cl.exe /W4 /O2 fiber-scan.c /Fe:fiber-scan.exe
*/
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>

// Undocumented NT types & definitions
#define ThreadBasicInformation 0

typedef LONG NTSTATUS;
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)

typedef struct _CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CLIENT_ID;

typedef struct _THREAD_BASIC_INFORMATION {
    NTSTATUS  ExitStatus;
    PVOID     TebBaseAddress;
    CLIENT_ID ClientId;
    KAFFINITY AffinityMask;
    LONG      Priority;
    LONG      BasePriority;
} THREAD_BASIC_INFORMATION;

typedef NTSTATUS (NTAPI *pfnNtGetNextThread)(
    HANDLE      ProcessHandle,
    HANDLE      ThreadHandle,
    ACCESS_MASK DesiredAccess,
    ULONG       HandleAttributes,
    ULONG       Flags,
    PHANDLE     NewThreadHandle
);

typedef NTSTATUS (NTAPI *pfnNtQueryInformationThread)(
    HANDLE ThreadHandle,
    ULONG  ThreadInformationClass,
    PVOID  ThreadInformation,
    ULONG  ThreadInformationLength,
    PULONG ReturnLength
);

// x64 TEB offsets on Windows 11
#define TEB_OFFSET_FIBER_DATA     0x0020  // NT_TIB.FiberData (PVOID)
#define TEB_OFFSET_SAME_TEB_FLAGS 0x17EE  // SameTebFlags (USHORT)
#define SAME_TEB_HAS_FIBER_DATA   0x0004  // Bit 2: HasFiberData

// Approximate x64 _FIBER layout offsets (Windows 11)
typedef struct _REMOTE_FIBER_PARTIAL {
    PVOID   FiberData;              // +0x000 (user lpParameter)
    PVOID   ExceptionList;          // +0x008
    PVOID   StackBase;              // +0x010
    PVOID   StackLimit;             // +0x018
    PVOID   DeallocationStack;      // +0x020
    CONTEXT FiberContext;           // +0x028 (sizeof(CONTEXT) == 0x4D0 on x64)
    ULONG   GuaranteedStackBytes;   // +0x4F8
    ULONG   Padding;                // +0x4FC
    PVOID   FlsData;                // +0x500
} REMOTE_FIBER_PARTIAL;

static pfnNtGetNextThread          g_NtGetNextThread = NULL;
static pfnNtQueryInformationThread g_NtQueryInformationThread = NULL;

static BOOL InitNtFunctions(void) {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return FALSE;

    g_NtGetNextThread = (pfnNtGetNextThread)GetProcAddress(hNtdll, "NtGetNextThread");
    g_NtQueryInformationThread = (pfnNtQueryInformationThread)GetProcAddress(hNtdll, "NtQueryInformationThread");

    return (g_NtGetNextThread != NULL && g_NtQueryInformationThread != NULL);
}

static void DumpRemoteFiber(HANDLE hProc, PVOID remoteFiberAddr) {
    REMOTE_FIBER_PARTIAL fiber = { 0 };
    SIZE_T bytesRead = 0;

    if (!ReadProcessMemory(hProc, remoteFiberAddr, &fiber, sizeof(fiber), &bytesRead) ||
        bytesRead < offsetof(REMOTE_FIBER_PARTIAL, FlsData) + sizeof(PVOID))
    {
        wprintf(L"    [!] Failed to read _FIBER at 0x%p (err: %lu, read: %llu bytes)\n",
                remoteFiberAddr, GetLastError(), (unsigned long long)bytesRead);
        return;
    }

    wprintf(L"    |- User FiberData      : 0x%p\n", fiber.FiberData);
    wprintf(L"    |- StackBase           : 0x%p\n", fiber.StackBase);
    wprintf(L"    |- StackLimit          : 0x%p\n", fiber.StackLimit);
    wprintf(L"    |- DeallocationStack   : 0x%p\n", fiber.DeallocationStack);
    wprintf(L"    |- FlsData             : 0x%p\n", fiber.FlsData);
    wprintf(L"    |- GuaranteedStackBytes: %lu\n",  fiber.GuaranteedStackBytes);
    wprintf(L"    |- Context.Rip         : 0x%016llX\n", (unsigned long long)fiber.FiberContext.Rip);
    wprintf(L"    |- Context.Rsp         : 0x%016llX\n", (unsigned long long)fiber.FiberContext.Rsp);
    wprintf(L"    |- Context.Rcx         : 0x%016llX\n", (unsigned long long)fiber.FiberContext.Rcx);
    wprintf(L"    |- ContextFlags        : 0x%08lX\n",   fiber.FiberContext.ContextFlags);
}

static void InspectProcessThreads(DWORD pid, const WCHAR *exeName) {
    HANDLE hProc = OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
        FALSE,
        pid
    );
    if (!hProc) {
        return; // Expected for PPL, System, or higher-privilege processes
    }

    HANDLE hThread = NULL;
    HANDLE hNextThread = NULL;

    while (NT_SUCCESS(g_NtGetNextThread(
        hProc,
        hThread,
        THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION,
        0,
        0,
        &hNextThread)))
    {
        if (hThread) {
            CloseHandle(hThread);
        }
        hThread = hNextThread;

        THREAD_BASIC_INFORMATION tbi = { 0 };
        ULONG retLen = 0;
        NTSTATUS status = g_NtQueryInformationThread(
            hThread,
            ThreadBasicInformation,
            &tbi,
            sizeof(tbi),
            &retLen
        );

        if (!NT_SUCCESS(status) || !tbi.TebBaseAddress) {
            continue;
        }

        BYTE *teb = (BYTE *)tbi.TebBaseAddress;
        USHORT sameTebFlags = 0;
        PVOID fiberData = NULL;
        SIZE_T bytesRead = 0;

        if (!ReadProcessMemory(hProc, teb + TEB_OFFSET_SAME_TEB_FLAGS, &sameTebFlags, sizeof(sameTebFlags), &bytesRead) ||
            bytesRead != sizeof(sameTebFlags))
        {
            continue;
        }

        if (sameTebFlags & SAME_TEB_HAS_FIBER_DATA) {
            if (ReadProcessMemory(hProc, teb + TEB_OFFSET_FIBER_DATA, &fiberData, sizeof(fiberData), &bytesRead) &&
                bytesRead == sizeof(fiberData) &&
                fiberData != NULL)
            {
                DWORD tid = GetThreadId(hThread);
                wprintf(
                    L"[+] PID %5lu (%s) | TID %5lu | TEB: 0x%p | SameTebFlags: 0x%04X | _FIBER: 0x%p\n",
                    pid,
                    exeName,
                    tid,
                    teb,
                    sameTebFlags,
                    fiberData
                );
                DumpRemoteFiber(hProc, fiberData);
            }
        }
    }

    if (hThread) {
        CloseHandle(hThread);
    }
    CloseHandle(hProc);
}

int main(void) {
    if (!InitNtFunctions()) {
        fprintf(stderr, "[-] Failed to resolve ntdll functions.\n");
        return 1;
    }

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[-] CreateToolhelp32Snapshot failed: %lu\n", GetLastError());
        return 1;
    }

    PROCESSENTRY32W pe = { 0 };
    pe.dwSize = sizeof(pe);

    wprintf(L"[*] Scanning accessible processes for active fibers...\n\n");

    if (Process32FirstW(hSnap, &pe)) {
        do {
            if (pe.th32ProcessID == 0 || pe.th32ProcessID == 4) {
                continue;
            }
            InspectProcessThreads(pe.th32ProcessID, pe.szExeFile);
        } while (Process32NextW(hSnap, &pe));
    }

    CloseHandle(hSnap);
    wprintf(L"\n[*] Scan complete.\n");
    return 0;
}
