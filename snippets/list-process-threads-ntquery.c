#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif

#define SystemProcessInformation 5

// Thread entry layout that follows each process header in memory
typedef struct _MY_SYSTEM_THREAD_INFORMATION {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG WaitTime;
    PVOID StartAddress;
    CLIENT_ID ClientId;
    LONG Priority;
    LONG BasePriority;
    ULONG ContextSwitches;
    ULONG ThreadState;
    ULONG WaitReason;
} MY_SYSTEM_THREAD_INFORMATION;

// Process header layout (x64-safe alignment)
typedef struct _MY_SYSTEM_PROCESS_INFORMATION {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    BYTE Reserved1[48];
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    PVOID Reserved2;
    ULONG HandleCount;
    ULONG SessionId;
    PVOID Reserved3;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG Reserved4;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    PVOID Reserved5;
    SIZE_T QuotaPagedPoolUsage;
    PVOID Reserved6;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER Reserved7[6];
} MY_SYSTEM_PROCESS_INFORMATION;

typedef NTSTATUS (NTAPI *pNtQuerySystemInformation)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

BOOL ListProcessThreadsNtQuery(DWORD targetPID) {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) {
        fprintf(stderr, "Failed to get handle to ntdll.dll\n");
        return FALSE;
    }

    pNtQuerySystemInformation NtQuerySystemInformation =
        (pNtQuerySystemInformation)GetProcAddress(hNtdll, "NtQuerySystemInformation");

    if (!NtQuerySystemInformation) {
        fprintf(stderr, "Failed to resolve NtQuerySystemInformation\n");
        return FALSE;
    }

    ULONG bufferSize = 64 * 1024; // Start with 64 KB
    ULONG returnLength = 0;
    PVOID buffer = NULL;
    NTSTATUS status;

    while (TRUE) {
        buffer = malloc(bufferSize);
        if (!buffer) {
            fprintf(stderr, "Memory allocation failed (%lu bytes)\n", bufferSize);
            return FALSE;
        }

        status = NtQuerySystemInformation(
            SystemProcessInformation,
            buffer,
            bufferSize,
            &returnLength
        );

        if (status == STATUS_SUCCESS) {
            break;
        }

        free(buffer);
        buffer = NULL;

        if (status == STATUS_INFO_LENGTH_MISMATCH) {
            // Reallocate with the required size plus a safety margin for new threads
            bufferSize = returnLength + (16 * 1024);
        } else {
            fprintf(stderr, "NtQuerySystemInformation failed (NTSTATUS: 0x%08lX)\n", status);
            return FALSE;
        }
    }

    MY_SYSTEM_PROCESS_INFORMATION *proc = (MY_SYSTEM_PROCESS_INFORMATION *)buffer;
    BOOL found = FALSE;

    while (TRUE) {
        if ((DWORD)(ULONG_PTR)proc->UniqueProcessId == targetPID) {
            found = TRUE;
            printf("Threads for Process ID %lu (Image: %wZ):\n",
                   targetPID,
                   &proc->ImageName);
            printf("------------------------------------------------------------\n");

            // The thread array sits immediately after the process header struct
            MY_SYSTEM_THREAD_INFORMATION *threads =
                (MY_SYSTEM_THREAD_INFORMATION *)((BYTE *)proc + sizeof(MY_SYSTEM_PROCESS_INFORMATION));

            for (ULONG i = 0; i < proc->NumberOfThreads; i++) {
                printf("  TID: %-6lu | StartAddr: 0x%p | BasePri: %-2ld | State: %lu | WaitReason: %lu\n",
                       (DWORD)(ULONG_PTR)threads[i].ClientId.UniqueThread,
                       threads[i].StartAddress,
                       threads[i].BasePriority,
                       threads[i].ThreadState,
                       threads[i].WaitReason);
            }

            printf("------------------------------------------------------------\n");
            printf("Total threads found: %lu\n", proc->NumberOfThreads);
            break;
        }

        // NextEntryOffset == 0 marks the end of the linked list
        if (proc->NextEntryOffset == 0) {
            break;
        }

        proc = (MY_SYSTEM_PROCESS_INFORMATION *)((BYTE *)proc + proc->NextEntryOffset);
    }

    if (!found) {
        printf("Process ID %lu not found.\n", targetPID);
    }

    free(buffer);
    return found;
}

int main(int argc, char *argv[]) {
    DWORD targetPID;

    if (argc == 2) {
        targetPID = (DWORD)strtoul(argv[1], NULL, 10);
    } else {
        targetPID = GetCurrentProcessId();
        printf("No PID supplied. Defaulting to current process (%lu).\n\n", targetPID);
    }

    if (!ListProcessThreadsNtQuery(targetPID)) {
        return 1;
    }

    return 0;
}