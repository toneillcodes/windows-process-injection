# Fiber Injection

## Summary
Executing a payload with a fiber instead of a thread.  
This technique utilizes `ConvertThreadToFiber`, `CreateFiber`, and `SwitchToFiber` in place of other execution primitives. 

## Injection Examples
* [fiber-basic-injection.c](fiber-basic-injection.c): Baisc fiber injection from `Fiber.c` in @Udayveer17's `windows-injection` repository.
* [fiber-callback-injection.c](fiber-callback-injection.c): Fiber callback injection from `callback-fiber.c` in @Udayveer17's `windows-injection` repository.  
Source: [fiber-injection, Udayveer17](https://github.com/Udayveer17/windows-injections/tree/main/fiber-injection)

## Fiber Examples
* [fls-callback-demo.c](fls-callback-demo.c): Dynamically resolving the FLS callback array, parsing and printing FLS callback data structures.
* [fiber-scan.c](fiber-scan.c): Parse through processes and inspect the TEB for FlsData indicating whether there is an active fiber.
* [stalled-fibers.c](stalled-fibers.c): Spawns a worker thread, converts that thread into a fiber with ConvertThreadToFiber, allocates an FLS slot, and parks itself inside getchar().
* [remote-fls.c](remote-fls.c): Resolves `ntdll!RtlpFlsContext` locally and then walks the FLS callback array for a given process ID. 

### Shellcode Execution through Fibers, ired.team
Basic example with corrected comments and the shellcode buffer swapped for a stub.
```c
#include <Windows.h>

int main()
{
	//convert main thread to fiber
	PVOID mainFiber = ConvertThreadToFiber(NULL);

 	unsigned char shellcode[] = "\xcc\xcc\xcc";

	PVOID shellcodeLocation = VirtualAlloc(0, sizeof shellcode, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
	memcpy(shellcodeLocation, shellcode, sizeof shellcode);

	//	create a fiber that will execute the shellcode
	PVOID shellcodeFiber = CreateFiber(NULL, (LPFIBER_START_ROUTINE)shellcodeLocation, NULL);
	
	// manually schedule the fiber that will execute our shellcode
	SwitchToFiber(shellcodeFiber);

	return 0;
}
```
Source: [Shellcode Execution through Fibers, ired.team](https://www.ired.team/offensive-security/code-injection-process-injection/executing-shellcode-with-createfiber)

## Methods
### Basic Fiber Injection
Using `SwitchToFiber` for the invoke phase of process injection.

### FLS Callback Injection
FLS callback injection mirrors the TLS callback injection methods defined in [MITRE T1055.005 - Process Injection: Thread Local Storage](https://attack.mitre.org/techniques/T1055/005/).
The approach involves registering a FLS callback function, and relying on DeleteFiber cleanup process to execute the callback function.  
#### FLS Callback Location
* Older Windows (Vista through Windows 10 1809): The PEB held FlsCallback (offset +0x320 on x64), FlsListHead, FlsBitmap, FlsBitmapBits, and FlsHighIndex.
* Windows 10 19H1+ and Windows 11: Microsoft refactored FLS and moved those fields out of the PEB into an internal, non-exported global variable inside ntdll.dll called RtlpFlsContext (of type _RTLP_FLS_CONTEXT).
* Thread-level data: Individual thread/fiber FLS data slots are still pointed to by the FlsData field in the TEB, while the global callback table and list management live in ntdll!RtlpFlsContext.

## FIber Tools
1. Create a fiber and pause execution with `stalled-fibers.c`
```cmd
D:\dev\windows-process-injection\fiber-injection>.\stalled-fibers.exe
[*] Main thread ID: 28756 (PID: 29100)
[+] Allocated FLS index 3 with callback at 00007FF6630B1000
[+] Worker thread ID: 22952 (PID: 29100)
[+] Fiber address: 000002D0313BB510
[*] Stalling in getchar(). Press Enter to clean up and exit...
```

2. In another terminal, use `fiber-scan.c` to find the fiber
```cmd
D:\dev\windows-process-injection\fiber-injection>.\fiber-scan.exe
[*] Scanning accessible processes for active fibers...

[+] PID 29100 (stalled-fibers.exe) | TID 22952 | TEB: 0x000000EBF6519000 | SameTebFlags: 0x0004 | _FIBER: 0x000002D0313BB510
    |- User FiberData      : 0x0000000000000000
    |- StackBase           : 0x000000EBF6700000
    |- StackLimit          : 0x000000EBF66FE000
    |- DeallocationStack   : 0x000000EBF6600000
    |- FlsData             : 0x000000EBF6519290
    |- GuaranteedStackBytes: 0
    |- Context.Rip         : 0x00730065006C0069
    |- Context.Rsp         : 0x00740053006C0061
    |- Context.Rcx         : 0x00370033002E0032
    |- ContextFlags        : 0x0010000B

[*] Scan complete.

D:\dev\windows-process-injection\fiber-injection>
```

3. In the first terminal, press any key to complete execution and exit.
```cmd
<Press Enter>
[+] SampleFlsCallback fired with data: 00000000DEADBEEF

D:\dev\windows-process-injection\fiber-injection>
```

## References
* [Shellcode Execution through Fibers, ired.team](https://www.ired.team/offensive-security/code-injection-process-injection/executing-shellcode-with-createfiber)
* [Fibers Shellcode Execution, infiltr8](https://infiltr8.io/redbook/redteam/weapon/code-and-process-injection/fibers-shellcode-execution/)
* [Fiber.c, Udayveer17](https://github.com/Udayveer17/windows-injections/blob/main/fiber-injection/Fiber.c)
* [callback-fiber.c, Udayveer17](https://github.com/Udayveer17/windows-injections/blob/main/fiber-injection/callback-fiber.c)
* [ImmoralFiber, JanielDary](https://github.com/JanielDary/ImmoralFiber)
* [T1055.005 - Process Injection: Thread Local Storage, MITRE](https://attack.mitre.org/techniques/T1055/005/)