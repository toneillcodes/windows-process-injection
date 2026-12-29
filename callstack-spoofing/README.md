# Call Stack Spoofing
## Summary
Call stack spoofing involves manipulating the callstack or the ability of tools to process, or 'unwind', the call stack.

## Techniques
* [Synthetic Frames](synthetic-frames/README.md) - Building fake call stack frames and manipulating the process context.
* [BYOUD](byoud/README.md) - Bring Your Own Unwind Data technique and framework to tamper with the unwind data in multiple ways.
* BYOUD-Gap - BYOUD using DLL Gaps (NOPs) or gadgets.
* [LACUNA Chain](lacuna-chain/README.md) - Six-layer call-stack spoofing via .pdata lacunae — defeats ETW-Ti, kernel callbacks, CET shadow stack, and return-address validation in a single composite chain.