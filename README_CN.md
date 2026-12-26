# cr3_Guard

[English](./README.md)

Windows 10 x64 内核 PoC，用于演示反作弊中的进程CR3混淆。

## 基本原理

DMA或者物理内存读写驱动，通常先从目标进程的 `EPROCESS + 0x28`（`DirectoryTableBase`）拿到页表基址CR3，再手动走页表转换物理地址。

本项目将目标进程的 `DirectoryTableBase` 替换为一个混淆后的假值：
- 外部读取 `EPROCESS` 只能拿到无效的假 CR3；
- 系统切入该进程操作假CR3触发 #GP 异常，通过Hook IDT拦截并写入真 CR3，保证目标进程正常运行。

## 测试效果（Win10 x64 虚拟机）

驱动加载初始化，捕获 `notepad.exe` 并混淆 CR3（`RealCR3: 0x109ce000` -> `FakeCr3: 0x21169d3b4000`）：

![驱动初始化与CR3混淆](./1.png)

WinDbg 中 `!process 0 0 notepad.exe` 查看到的 `DirBase` 已为假值，同时记事本可正常操作：

![WinDbg查看DirBase](./2.png)

累计拦截恢复 `55,181` 次 `#GP`（`NonNtoskrnl: 0`），退出/卸载时干净恢复无蓝屏：

![统计与安全卸载](./3.png)

## 说明

- 仅用于 Win10 x64 虚拟机内核调试环境下的原理验证与并发学习。
- 真实生产环境通常需要基于硬件虚拟化实现。
