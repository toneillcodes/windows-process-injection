/*
*  cl.exe stalled-fibers.c
*/
#include <windows.h>
#include <stdio.h>

static VOID NTAPI SampleFlsCallback(PVOID lpFlsData) {
    printf("[+] SampleFlsCallback fired with data: %p\n", lpFlsData);
}

static DWORD WINAPI FiberWorkerThread(LPVOID lpParam) {
    (void)lpParam;

    // 1. Convert this worker thread into a fiber
    LPVOID pMainFiber = ConvertThreadToFiber(NULL);
    if (!pMainFiber) {
        printf("[-] ConvertThreadToFiber failed: %lu\n", GetLastError());
        return 1;
    }

    // 2. Optional: register an FLS callback and assign a value so this thread's
    //    TEB->FlsData and ntdll!RtlpFlsContext both have an obvious entry.
    DWORD flsIndex = FlsAlloc(SampleFlsCallback);
    if (flsIndex != FLS_OUT_OF_INDEXES) {
        FlsSetValue(flsIndex, (PVOID)0xDEADBEEF);
        printf("[+] Allocated FLS index %lu with callback at %p\n",
               flsIndex, (PVOID)SampleFlsCallback);
    }

    printf("[+] Worker thread ID: %lu (PID: %lu)\n",
           GetCurrentThreadId(), GetCurrentProcessId());
    printf("[+] Fiber address: %p\n", pMainFiber);
    printf("[*] Stalling in getchar(). Press Enter to clean up and exit...\n");
    fflush(stdout);

    // 3. Pause here so the thread remains alive with HasFiberData set
    getchar();

    if (flsIndex != FLS_OUT_OF_INDEXES) {
        FlsFree(flsIndex);
    }
    ConvertFiberToThread();
    return 0;
}

int main(void) {
    printf("[*] Main thread ID: %lu (PID: %lu)\n",
           GetCurrentThreadId(), GetCurrentProcessId());

    HANDLE hThread = CreateThread(NULL, 0, FiberWorkerThread, NULL, 0, NULL);
    if (!hThread) {
        printf("[-] CreateThread failed: %lu\n", GetLastError());
        return 1;
    }

    WaitForSingleObject(hThread, INFINITE);
    CloseHandle(hThread);
    return 0;
}