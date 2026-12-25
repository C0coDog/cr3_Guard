#pragma once
#include <ntifs.h>
#include <ntimage.h>
#include <intrin.h>

#define POOL_TAG_CR3 'cr3G'

#define VECTOR_GP 13 // no changed.
#define MAX_NTOS_EXEC_SEC_NUM 16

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

NTSYSAPI PVOID NTAPI RtlPcToFileHeader(
    _In_  PVOID  PcValue,
    _Out_ PVOID* BaseOfImage
);

NTSTATUS InitCr3Guard();
VOID UninitCr3Guard();