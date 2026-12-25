#include "definitions.h"

ULONG64 g_orgGpHandler = 0;
volatile LONG64 g_gpInFlightCoresNum = 0; // Current gp_handler.asm flighting CPU cores number.

static UCHAR g_maxPhyAddr = 0;
static ULONG64 g_reservedCr3Bit = 0;
static ULONG64 g_validPfnMask = 0;
static ULONG64 g_allReservedMask = 0;

static ULONG g_cpuCoresNum = 0;
static PCORE_IDT g_coresIdt = NULL;

static ULONG g_ntosExecSecNum = 0;
static EXEC_RANGE g_ntosExecSecRanges[MAX_NTOS_EXEC_SEC_NUM];

static NTSTATUS InitNtosExecWhitelist(ULONG64 orgGpHandler)
{
    PVOID ntosBase = NULL;
    // Use original GP handler(in ntoskrnl.exe) to find ntos basic address. 
    if (RtlPcToFileHeader((PVOID)orgGpHandler, &ntosBase) == NULL || ntosBase == NULL) {
        return STATUS_NOT_FOUND;
    }

    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)ntosBase;
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    PIMAGE_NT_HEADERS64 ntHeader = (PIMAGE_NT_HEADERS64)((PUCHAR)ntosBase + dosHeader->e_lfanew);
    if (ntHeader->Signature != IMAGE_NT_SIGNATURE) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    PIMAGE_SECTION_HEADER secHeader = IMAGE_FIRST_SECTION(ntHeader);
    
    for (USHORT i = 0; i < ntHeader->FileHeader.NumberOfSections; i++) {
        ULONG ch = secHeader[i].Characteristics;
        if ((ch & IMAGE_SCN_MEM_EXECUTE) == 0 || (ch & IMAGE_SCN_MEM_DISCARDABLE) != 0) {
            continue;
        }

        if (RtlCompareMemory(secHeader[i].Name, "PAGE", 4) == 4 || RtlCompareMemory(secHeader[i].Name, "INIT", 4) == 4) {
            continue;
        }

        ULONG secSize = secHeader[i].Misc.VirtualSize ? secHeader[i].Misc.VirtualSize : secHeader[i].SizeOfRawData;
        if (secSize == 0 || g_ntosExecSecNum >= MAX_NTOS_EXEC_SEC_NUM) {
            continue;
        }

        ULONG64 start = (ULONG64)ntosBase + secHeader[i].VirtualAddress;
        g_ntosExecSecRanges[i].Start = start;
        g_ntosExecSecRanges[i].End = start + secSize;
        g_ntosExecSecNum++;
    }

    DbgPrintEx(0, 0, "[cr3Guard]: ntoskrnl address: 0x%llx, Whitelist executable section number: %u.\n", (ULONG64)ntosBase, g_ntosExecSecNum);

    return (g_ntosExecSecNum > 0) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

// Manualy put together.
static ULONG64 GetIdtEntryAddress(const IDT_ENTRY_64* entry)
{
    return  ((ULONG64)(entry->OffsetLow) |
            ((ULONG64)entry->OffsetMiddle << 16) |
            ((ULONG64)entry->OffsetHigh << 32));
}

static VOID CleanupIdtMappingForCores(void)
{
    if (g_coresIdt == NULL) {
        return;
    }

    for (ULONG i = 0; i < g_cpuCoresNum; i++) {
        if (g_coresIdt[i].Mdl) {
            if (g_coresIdt[i].WritableEntry) {
                MmUnmapLockedPages(g_coresIdt[i].WritableEntry, g_coresIdt[i].Mdl);
                g_coresIdt[i].WritableEntry = NULL;
            }
            IoFreeMdl(g_coresIdt[i].Mdl);
            g_coresIdt[i].Mdl = NULL;
        }
    }

    ExFreePoolWithTag(g_coresIdt, POOL_TAG_CR3);
    g_coresIdt = NULL;
    g_cpuCoresNum = 0;
}

#pragma warning(push)
#pragma warning(disable:4996)

// Some IDT is readonly, Use MDL mapping to get a virtual address safely write.
static NTSTATUS MappingIdtForCores(void)
{
    ULONG cpuCoresNum = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    if (cpuCoresNum == 0) {
        return STATUS_UNSUCCESSFUL;
    }
    g_cpuCoresNum = cpuCoresNum;

    g_coresIdt = (PCORE_IDT)ExAllocatePoolWithTag(NonPagedPoolNx, cpuCoresNum * sizeof(CORE_IDT), POOL_TAG_CR3);
    if (g_coresIdt == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(g_coresIdt, cpuCoresNum * sizeof(CORE_IDT));

    for (ULONG i = 0; i < cpuCoresNum; i++) {
        // Turn index i to processor number.
        PROCESSOR_NUMBER procNum;
        NTSTATUS status = KeGetProcessorNumberFromIndex(i, &procNum);
        if (!NT_SUCCESS(status)) {
            CleanupIdtMappingForCores();
            return status;
        }

        // Bind curren thread to index i CPU core, And backup original affinity.
        GROUP_AFFINITY affinity = { 0 };
        GROUP_AFFINITY prevAffinity = { 0 };
        affinity.Group = procNum.Group;
        affinity.Mask = (KAFFINITY)1ULL << procNum.Number;
        KeSetSystemGroupAffinityThread(&affinity, &prevAffinity);

        // Read index i core idtr.
        IDTR_64 idtr = { 0 };
        __sidt(&idtr);

        KeRevertToUserGroupAffinityThread(&prevAffinity);

        // IDTR valied and length check.
        if (idtr.Base == 0 || idtr.Limit < (VECTOR_GP + 1) * sizeof(IDT_ENTRY_64) - 1) {
            CleanupIdtMappingForCores();
            return STATUS_UNSUCCESSFUL;
        }

        // Valiable and interrupt gate check.
        PIDT_ENTRY_64 gpEntry = &((PIDT_ENTRY_64)idtr.Base)[VECTOR_GP];
        if (gpEntry->Present != 1 || gpEntry->Type != 0xE) {
            CleanupIdtMappingForCores();
            return STATUS_NOT_SUPPORTED;
        }

        // Check if original handler changed.
        ULONG64 orgAddr = GetIdtEntryAddress(gpEntry);
        if (g_orgGpHandler == 0) {
            g_orgGpHandler = orgAddr;
        }
        else if (g_orgGpHandler != orgAddr) { // Already has been hooked by Rootkit/PC guard .
            CleanupIdtMappingForCores();
            return STATUS_CONFLICTING_ADDRESSES;
        }
        DbgPrintEx(0, 0, "[cr3Guard]: Original GP handler: 0x%llx.\n", orgAddr);

        PMDL mdl = IoAllocateMdl(gpEntry, sizeof(IDT_ENTRY_64), FALSE, FALSE, NULL);
        if (mdl == NULL) {
            CleanupIdtMappingForCores();
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        MmBuildMdlForNonPagedPool(mdl);

        PIDT_ENTRY_64 writable = (PIDT_ENTRY_64)MmMapLockedPagesSpecifyCache(mdl, KernelMode, MmCached, NULL, FALSE, NormalPagePriority);
        if (writable == NULL) {
            IoFreeMdl(mdl);
            CleanupIdtMappingForCores();
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        g_coresIdt[i].OriginalEntry = *gpEntry;
        g_coresIdt[i].Mdl = mdl;
        g_coresIdt[i].WritableEntry = writable;
        g_coresIdt[i].Prepared = TRUE;
    }

    return STATUS_SUCCESS;
}

#pragma warning(pop)

// Find physical address reserved flag.
static NTSTATUS InitCpuCr3Mask(void)
{
    int cpuInfo[4] = { 0 };

    // Check if not support 0x80000008 query.
    __cpuid(cpuInfo, 0x80000000);
    if ((ULONG32)cpuInfo[0] < 0x80000008) {
        return STATUS_NOT_SUPPORTED;
    }

    __cpuid(cpuInfo, 0x80000008);
    UCHAR maxPhy = (UCHAR)(cpuInfo[0] & 0xFF);
    if (maxPhy < 32 || maxPhy >= 63) {
        return STATUS_NOT_SUPPORTED;
    }
    g_maxPhyAddr = maxPhy;

    ULONG64 cr4 = __readcr4();
    BOOLEAN pcideEnabled = (cr4 & (1ULL << 17)) != 0;

    g_validPfnMask = ((1ULL << maxPhy) - 1) & ~0xFFFULL; // 0x0000007FFFFFF000
    g_allReservedMask = ((1ULL << 63) - 1ULL) & ~((1ULL << maxPhy) - 1ULL); // bit62 maxPhy
    g_reservedCr3Bit = (1ULL << maxPhy);

    DbgPrintEx(0, 0, "[cr3Guard]: CPU MAXPHYADDR=%u, CR4.PCIDE=%u, USEBIT=0x%llx.\n", maxPhy, pcideEnabled, g_reservedCr3Bit);

    return STATUS_SUCCESS;
}

VOID UninitCr3Guard(void)
{
    CleanupIdtMappingForCores();

    DbgPrintEx(0, 0, "[cr3Guard]: Driver unloaded.\n");
}

NTSTATUS InitCr3Guard(void)
{
    NTSTATUS status = InitCpuCr3Mask();
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(0, 0, "[cr3Guard]: CPU Reserve bit init failed, Error: 0x%x.\n", status);
        return status;
    }

    status = MappingIdtForCores();
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(0, 0, "[cr3Guard]: Mapping IDT for cores failed, Error: 0x%x.\n", status);
        return status;
    }

    status = InitNtosExecWhitelist(g_orgGpHandler);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(0, 0, "[cr3Guard]: Get ntoskrnl whitelist failed, Error: 0x%x.\n", status);
        return status;
    }

    return STATUS_SUCCESS;
}