/*
*
* cl.exe getpid.cpp /EHsc
*
*/
#include <windows.h>
#include <tlhelp32.h>
#include <cwchar>
#include <iostream>
#include <memory>
#include <string>

struct HandleDeleter {
    void operator()(HANDLE h) const noexcept {
        if (h != nullptr && h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
        }
    }
};

using UniqueHandle = std::unique_ptr<void, HandleDeleter>;

// Adapted from Pavel Yosifovich's Enumerate Processes (part 1): https://www.youtube.com/watch?v=IZULG6I4z5U
DWORD FindPidByName(const std::wstring& processName) {
    UniqueHandle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snapshot || snapshot.get() == INVALID_HANDLE_VALUE) {
        return 0;
    }

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);

    if (Process32FirstW(snapshot.get(), &pe)) {
        do {
            if (_wcsicmp(processName.data(), pe.szExeFile) == 0) {
                return pe.th32ProcessID;
            }
        } while (Process32NextW(snapshot.get(), &pe));
    }

    return 0;
}

int main() {
    const std::wstring processName = L"notepad.exe";
    const DWORD pid = FindPidByName(processName);

    if (pid == 0) {
        std::cerr << "[ERROR] Failed to obtain process ID!\n";
        return 1;
    }

    std::cout << "PID found: " << pid << '\n';
    return 0;
}