#include <windows.h>
#include <stdio.h>
#include <tlhelp32.h>
#include <wchar.h>

typedef NTSTATUS (NTAPI *pNtGetNextThread)(
    HANDLE ProcessHandle,
    HANDLE ThreadHandle,
    ACCESS_MASK DesiredAccess,
    ULONG HandleAttributes,
    ULONG Flags,
    PHANDLE NewThreadHandle
);

#ifndef STATUS_NO_MORE_ENTRIES
#define STATUS_NO_MORE_ENTRIES ((NTSTATUS)0x8000001AL)
#endif

// Adapted from Pavel Yosifovich's Enumerate Processes (part 1): https://www.youtube.com/watch?v=IZULG6I4z5U
DWORD FindPidByName(const wchar_t* processName) {
    DWORD pid = 0;
    // Force the Wide-character version of the struct
    PROCESSENTRY32W entry; 
    entry.dwSize = sizeof(PROCESSENTRY32W);

    // Create a snapshot of the system processes
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

    if (snapshot != INVALID_HANDLE_VALUE) {
        // Force the Wide-character version of the API
        if (Process32FirstW(snapshot, &entry)) {
            do {
                // Now both sides are Wide strings, so _wcsicmp works!
                //if (_wcsicmp(processName, entry.szExeFile) == 0) {
                if (lstrcmpiW(processName, entry.szExeFile) == 0) {
                    pid = entry.th32ProcessID;
                    break;
                }
            } while (Process32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
    }
    return pid;
}

int main(void) {
    const wchar_t* processName = L"notepad.exe";
    DWORD pid = FindPidByName(processName);

    if (pid == 0) {
        fprintf(stderr, "[ERROR] Failed to obtain process ID!\n");
        return 1;
    }

    printf("PID found: %lu\n", pid);

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) {
        return 1;
    }

    pNtGetNextThread NtGetNextThread =
        (pNtGetNextThread)GetProcAddress(hNtdll, "NtGetNextThread");

    if (!NtGetNextThread) {
        printf("NtGetNextThread not found.\n");
        return 1;
    }

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProcess) {
        printf("OpenProcess failed (error %lu)\n", GetLastError());
        return 1;
    }

    HANDLE hThread = NULL;
    HANDLE hNextThread = NULL;
    NTSTATUS status;

    printf("Threads for PID %lu:\n", pid);
    while (TRUE) {
        status = NtGetNextThread(
            hProcess,
            hThread,
            THREAD_QUERY_LIMITED_INFORMATION,
            0,
            0,
            &hNextThread
        );

        if (hThread) {
            CloseHandle(hThread);
        }

        if (status == STATUS_NO_MORE_ENTRIES || status != 0) {
            break;
        }

        hThread = hNextThread;
        printf("  Thread ID: %lu\n", GetThreadId(hThread));
    }

    CloseHandle(hProcess);
    return 0;
}