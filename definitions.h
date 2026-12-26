#pragma once
#include <ntifs.h>
#include <ntimage.h>
#include <intrin.h>

#define POOL_TAG_CR3 'cr3G'

#define VECTOR_GP 13
#define MAX_NTOS_EXEC_SEC_NUM 16
#define TARGET_PROCESS_NAME L"\\notepad.exe"
#define EPROCESS_DTB_OFFSET 0x28

#define CR3_STATE_FREE 0
#define CR3_STATE_INIT 1
#define CR3_STATE_ACTIVE 2
#define CR3_STATE_DRAINING 3

#define MAX_INSN_BYTES 15

#pragma pack(push, 1)

typedef struct _IDTR_64 {
    UINT16 Limit;
    UINT64 Base;
} IDTR_64, * PIDTR_64;

typedef struct _IDT_ENTRY_64 {
    UINT16 OffsetLow;
    UINT16 Selector;
    UINT8  IstIndex : 3;
    UINT8  Reserved0 : 5;
    UINT8  Type : 4;
    UINT8  Zero : 1;
    UINT8  Dpl : 2;
    UINT8  Present : 1;
    UINT16 OffsetMiddle;
    UINT32 OffsetHigh;
    UINT32 Reserved1;
} IDT_ENTRY_64, * PIDT_ENTRY_64;

#pragma pack(pop)

typedef struct _CORE_IDT {
    IDT_ENTRY_64  OriginalEntry;    // Restore when uninstall.
    PIDT_ENTRY_64 WritableEntry;
    PMDL          Mdl;              // FreeMdl when uninstall.
    BOOLEAN       Prepared;
} CORE_IDT, * PCORE_IDT;

typedef struct _EXEC_RANGE {
    UINT64 Start;
    UINT64 End;
} EXEC_RANGE;

typedef struct _GP_TRAP_FRAME {
    // From gp_handler.asm manually pushed
    UINT64 AlignmentPadding; // +0x00
    UINT64 Rax;              // +0x08
    UINT64 Rcx;              // +0x10
    UINT64 Rdx;              // +0x18
    UINT64 Rbx;              // +0x20
    UINT64 Rbp;              // +0x28
    UINT64 Rsi;              // +0x30
    UINT64 Rdi;              // +0x38
    UINT64 R8;               // +0x40
    UINT64 R9;               // +0x48
    UINT64 R10;              // +0x50
    UINT64 R11;              // +0x58
    UINT64 R12;              // +0x60
    UINT64 R13;              // +0x68
    UINT64 R14;              // +0x70
    UINT64 R15;              // +0x78
    // CPU #GP exception auto push
    UINT64 ErrorCode;        // +0x80
    UINT64 Rip;              // +0x88
    UINT64 Cs;               // +0x90
    UINT64 Rflags;           // +0x98
    UINT64 Rsp;              // +0xA0
    UINT64 Ss;               // +0xA8
} GP_TRAP_FRAME, * PGP_TRAP_FRAME;

typedef struct _PROC_CR3_STATE {
    PEPROCESS volatile Process;
    volatile ULONG64 RealCr3;
    volatile ULONG64 FakeCr3;
    volatile LONG State; // 0=Free, 1=Init, 2=Active, 3=Draining
} PROC_CR3_STATE, *PPROC_CR3_STATE;

NTSYSAPI PVOID NTAPI RtlPcToFileHeader(
    _In_  PVOID  PcValue,
    _Out_ PVOID* BaseOfImage
);

NTSTATUS InitCr3Guard(void);
VOID UninitCr3Guard(void);