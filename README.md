# cr3_Guard

[中文版](./README_CN.md)

Windows 10 x64 kernel PoC for process CR3 (`EPROCESS.DirectoryTableBase`) scrambling.

## Principle

DMA devices and physical memory drivers typically read `EPROCESS + 0x28` (`DirectoryTableBase`) to obtain the target process's CR3 and walk its page tables.

This PoC replaces `DirectoryTableBase` with a scrambled value:
- External reads of `EPROCESS` only observe an invalid fake CR3.
- When the OS switches into the target process and loads the fake CR3, it triggers a `#GP` exception, which the IDT hook intercepts to transparently load the real CR3 so the process keeps running normally.

## Verification (Win10 x64 VM)

Driver init and `notepad.exe` CR3 scrambling (`RealCR3: 0x109ce000` -> `FakeCr3: 0x21169d3b4000`):

![Init and Scramble](./1.png)

WinDbg `!process 0 0 notepad.exe` shows the fake `DirBase` while Notepad continues running normally:

![WinDbg DirBase](./2.png)

Clean restore and unload after `55,181` `#GP` trap hits (`NonNtoskrnl: 0`):

![Stats and Unload](./3.png)

## Notes

- For Windows 10 x64 VM kernel-debugging research and concurrency study only.
- Production implementations typically rely on hardware virtualization rather than raw IDT hooking.
