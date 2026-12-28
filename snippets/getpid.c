/*
* cl.exe getpid.c
*/

#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <wchar.h>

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
    return 0;
}
