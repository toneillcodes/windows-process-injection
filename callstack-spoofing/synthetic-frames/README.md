# Synthetic Frames

## Summary

## VulcanRaven
VulcanRaven is an open-source proof-of-concept (PoC) tool developed by WithSecure Labs that demonstrates active call stack spoofing during sensitive Windows API calls and process injection. Rather than being a standalone process injection method itself, it is an evasion technique designed to hide the true origin of a thread—such as shellcode running in unbacked memory—when an Endpoint Detection and Response (EDR) agent inspects the call stack.

* [VulcanRaven, WithSecureLabs](https://github.com/WithSecureLabs/CallStackSpoofer)

### Why It Is Used in Process Injection

When an injected payload (e.g., a Beacon or shellcode) calls sensitive Windows APIs like NtOpenProcess, NtAllocateVirtualMemory, or QueueUserApc, modern EDRs frequently trigger kernel-mode callbacks to unwind and inspect the thread's call stack.
• The Detection Problem: If the call stack traces back to unbacked memory (memory regions not associated with a legitimate signed DLL or executable on disk), the EDR flags the activity as malicious.
• The VulcanRaven Solution: VulcanRaven offloads the sensitive API call to a newly created thread whose stack frames have been artificially constructed to mimic a legitimate Windows process (such as svchost.exe, WMI, or RPC).

### How VulcanRaven Works

VulcanRaven crafts a synthetic call stack that survives Windows x64 stack unwinding validation (RtlVirtualUnwind):
1. Unwind Metadata Parsing: It inspects the .pdata section and UNWIND_INFO structures of legitimate signed modules (like kernel32.dll, ntdll.dll, or rpcrt4.dll) to calculate the exact stack frame sizes required by each target function.
2. Thread Creation & Suspension: It creates a new thread in a suspended state with sufficient stack space. 
3. Fake Frame Construction: Using GetThreadContext and SetThreadContext, it modifies the suspended thread's instruction pointer (RIP) and stack pointer (RSP), writing fake return addresses and proper stack offsets onto the thread's stack to replicate a benign call chain. 
4. Execution & Recovery: When the thread resumes, it executes the desired syscall (e.g., opening a handle to lsass.exe or allocating memory) while presenting a clean, legitimate-looking call stack to any inspecting security telemetry. 
(Note: A separate open-source testing framework called Vulcan by Praetorian also exists specifically for simulating standard process injection techniques like DLL injection and process hollowing to test EDR coverage.)

### Detection Strategies

Blue teams and EDRs detect VulcanRaven-style spoofing using several methods:
• Hardware Shadow Stacks (Intel CET): Control-flow Enforcement Technology maintains a hardware-protected shadow stack of return addresses; any mismatch between the normal stack and shadow stack causes an immediate exception.
• Thread Creation & Context Telemetry: Monitoring for threads created in a suspended state (CreateRemoteThread / NtCreateThreadEx) followed immediately by NtSetContextThread modifying RSP and RIP before resumption.
• Anomalous Behavioral Context: Cross-referencing the spoofed call stack against the host process—for example, flagging an svchost-style RPC call stack originating from an unrelated user application.

## UnwindRaven
UnwindRaven is a Windows x64 offensive research framework that constructs fully synthetic call stacks at thread startup time, making a newly created thread appear — to stack-walking debuggers, EDR sensors, and kernel callbacks — as though it was legitimately invoked by a chain of known, trusted system frames.

UnwindRaven stands on the shoulders of two pieces of foundational x64 call-stack manipulation research.

WithSecure Labs' VulcanRaven — documented in their Spoofing Call Stacks to Confuse EDRs blog post — established the foundational primitive set that UnwindRaven's core directly descends from: parse a target function's UNWIND_INFO record at runtime via CalculateFunctionStackSize(), use the decoded frame size to place the correct amount of stack space, push synthetic return addresses into that allocation via PushToStack, and install a Vectored Exception Handler to absorb the terminal access violation when the fake chain is exhausted. The three call-chain profiles (--wmi, --rpc, --svchost) were harvested from live SysMon process-access events targeting lsass handle operations. That hardcoding was a deliberate PoC constraint: each profile embeds version-specific offsets validated only against Windows 10 21H2 (build 19044.1706), meaning any change in target OS build requires recompilation and re-measurement.

[klezVirus' BYOUD — Bring Your Own Unwind Data](../byoud/README.md) approaches the problem from the opposite direction. Rather than constructing a synthetic stack that looks correct to a stack walker, BYOUD manipulates the PE exception-directory metadata that the stack walker consults — rewriting the ground truth rather than faking the evidence. Its seven techniques span the full spectrum of metadata subversion: in-place UNWIND_INFO tampering (UNWIND_DATA_TAMPER), donor-frame UnwindData RVA substitution (UNWIND_DATA_HIJACK), .pdata entry hijacking to cover a shellcode address range (RT_FUNCTION_HIJACK), appending entirely new RUNTIME_FUNCTION and UNWIND_INFO records to the exception directory (RT_FUNCTION_INJECT), and three variants of dynamic registration via RtlAddFunctionTable with differing debugger and EDR visibility characteristics. The central insight — that UNWIND_INFO is not a read-only compiler artifact but a live data structure that can be authored, substituted, or extended at runtime — is what the "Bring Your Own" framing captures.

### References
* [UnwindRaven, toneillcodes](https://github.com/toneillcodes/UnwindRaven)