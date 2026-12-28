# APC Injection

## Summary
Asynchronous Procedure Call (APC) injection utilizes the QueueUserAPC and QueueUserAPC2 functions to attach a callback to a thread.  
This approach avoids calling CreateRemoteThread to directly kick off execution.

## Examples
* [apc-queueuserapc.c](apc-queueuserapc.c)
* [apc-queueuserapc2.c](apc-queueuserapc2.c)
* [apc-earlybird.c](apc-earlybird.c)

## Primitives
### QueueUserAPC
`QueueUserAPC` was added in **Windows NT 4.0** (released in July 1996) and has been supported on every major Windows client and server release since (Windows 2000, XP, Vista, 7, 8, 10, 11, and Windows Server 2003 through current).

It is declared in `processthreadsapi.h` (included via `<windows.h>`) and exported by `kernel32.dll` (forwarding to `kernelbase.dll` on modern Windows).

```c
DWORD QueueUserAPC(
    PAPCFUNC  pfnAPC,
    HANDLE    hThread,
    ULONG_PTR dwData
);
```
Source: [QueueUserAPC Function, Microsoft](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-queueuserapc)

#### Key Characteristics

* **Requires an alertable state:** Unlike `QueueUserAPC2` with `QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC`, standard user-mode APCs queued by `QueueUserAPC` sit in the target thread's APC queue until the thread explicitly enters an **alertable wait state** (via `SleepEx`, `WaitForSingleObjectEx`, `WaitForMultipleObjectsEx`, `SignalObjectAndWait`, or `MsgWaitForMultipleObjectsEx`).
* **Works on suspended threads on resume:** If you queue an APC to a newly created suspended thread before calling `ResumeThread`, the APC will execute early during thread initialization before the thread's entry point runs—the basis for classic Early Bird injection.
* **Return value:** Returns a **non-zero** value on success and **`0`** on failure (note: `QueueUserAPC` does not always set a meaningful value for `GetLastError()` on all failures, which is a common Win32 quirk).
* **Cross-process caveats:** When targeting a thread in another process, `hThread` needs `THREAD_SET_CONTEXT`, and the callback address (`pfnAPC`) must be valid in the target process's address space. In 64-bit processes queuing to 32-bit (WOW64) processes, additional thunking restrictions apply.

### QueueUserAPC2
`QueueUserAPC2` was added in **Windows 11, version 21H2** (Build **22000**), released in October 2021, and is also available on **Windows Server 2022** and newer.

It is declared in `processthreadsapi.h` (included via `<windows.h>`) and exported by `kernelbase.dll` (and forwarded/exposed via `kernel32.dll`).

#### Key Difference from `QueueUserAPC`

The original `QueueUserAPC` only allows queuing a standard **user-mode APC**, which won't execute until the target thread enters an *alertable* wait state (e.g., via `SleepEx`, `WaitForSingleObjectEx`, etc.).

`QueueUserAPC2` adds a `QUEUE_USER_APC_FLAGS` parameter:

```c
BOOL QueueUserAPC2(
    PAPCFUNC             ApcRoutine,
    HANDLE               Thread,
    ULONG_PTR            Data,
    QUEUE_USER_APC_FLAGS Flags
);
```
Source: [QueueUserAPC2 Function, Microsoft](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-queueuserapc2)

By passing **`QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC`**, you can queue a **Special User APC** that interrupts the target thread the next time it transitions from kernel mode back to user mode—without requiring the thread to be in an alertable wait state.

## References
* [QueueUserAPC function, Microsoft](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-queueuserapc)
* [DLL Injection with QueueUserAPC, Pavel Yosifovich](https://www.youtube.com/watch?v=RBCR9Gvp5BM)
* [QueueUserAPC2 function, Microsoft](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-queueuserapc2)
* [DLL Injection with APC (2nd edition), Pavel Yosifovich](https://www.youtube.com/watch?v=hfzkfkCyL1M)