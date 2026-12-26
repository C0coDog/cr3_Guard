#include "definitions.h"

ULONG64 g_orgGpHandler = 0;
volatile LONG64 g_gpInFlightCoresNum = 0; // Current gp_handler.asm flight CPU cores number.

static UCHAR g_maxPhyAddr = 0;
static ULONG64 g_reservedCr3Bit = 0;
static ULONG64 g_validPfnMask = 0;
static ULONG64 g_allReservedMask = 0;

static ULONG g_cpuCoresNum = 0;
static PCORE_IDT g_coresIdt = NULL;

static ULONG g_ntosExecSecNum = 0;
static EXEC_RANGE g_ntosExecSecRanges[MAX_NTOS_EXEC_SEC_NUM];

static BOOLEAN g_idtHooked = FALSE;

static BOOLEAN g_processCbInstalled = FALSE;
static PROC_CR3_STATE g_processCr3;

static volatile LONG64 g_gpCountByNonNtos = 0;
static volatile LONG64 g_gpCountByTrapHit = 0;

extern void GpHandlerAsm(void); // gp_handler.asm function.

static ULONG_PTR IpiBarrierCallback(ULONG_PTR ctx)
{
    UNREFERENCED_PARAMETER(ctx);
    return 0;
}

static VOID RestoreProcess(PEPROCESS eprocOrNull)
{
    if (eprocOrNull != NULL && eprocOrNull != g_processCr3.Process) {
        return;
    }

    if (InterlockedCompareExchange(&g_processCr3.State, CR3_STATE_DRAINING, CR3_STATE_ACTIVE) == CR3_STATE_ACTIVE) {
        PEPROCESS eproc = g_processCr3.Process;
        *(volatile ULONG64*)((PUCHAR)eproc + EPROCESS_DTB_OFFSET) = g_processCr3.RealCr3;
        KeIpiGenericCall(IpiBarrierCallback, 0);
        KeFlushQueuedDpcs(); // DISPATCH_LEVEL
        g_processCr3.RealCr3 = 0;
        g_processCr3.FakeCr3 = 0;
        g_processCr3.Process = NULL;
        ObDereferenceObject(eproc);
        InterlockedExchange(&g_processCr3.State, CR3_STATE_FREE);

        DbgPrintEx(0, 0, "[cr3Guard]: Restore target process, Gp handle count by Trap: %lld, by NonNtoskrnl: %lld.\n", g_gpCountByTrapHit, g_gpCountByNonNtos);
    }
}

static BOOLEAN IsProcessNameMatchByFullPath(PCUNICODE_STRING fullPath, const PCWSTR procNameStr)
{
    if (fullPath == NULL || fullPath->Buffer == NULL || fullPath->Length == 0) {
        return FALSE;
    }

    UNICODE_STRING procName;
    RtlInitUnicodeString(&procName, procNameStr);
    if (fullPath->Length < procName.Length) {
        return FALSE;
    }

    // Get process image name part from full path.
    UNICODE_STRING tail;
    tail.Length = procName.Length;
    tail.MaximumLength = procName.Length;
    tail.Buffer = (PWCH)((PUCHAR)fullPath->Buffer + (fullPath->Length - procName.Length));

    return RtlEqualUnicodeString(&tail, &procName, TRUE); // Case insensitive!
}

static VOID ProcessNotifyCallback(PEPROCESS eproc, HANDLE procId, PPS_CREATE_NOTIFY_INFO createInfo)
{
    if (createInfo != NULL) {
        // PsGetProcessImageFileName will truncate at 14 characters
        if (!IsProcessNameMatchByFullPath(createInfo->ImageFileName, TARGET_PROCESS_NAME)) {
            return;
        }

        ULONG64 realCr3 = *(volatile ULONG64*)((PUCHAR)eproc + EPROCESS_DTB_OFFSET);
        // valid, 4KB alignment, high reserved bit
        if (realCr3 != 0 && (realCr3 & 0xFFFULL) == 0 && (realCr3 & g_allReservedMask) == 0) {
            ULONG64 mask = (__rdtsc() & g_validPfnMask);
            if (mask == 0) { // What if?
                mask = 0x12345000ULL & g_validPfnMask;
            }
            ULONG64 fakeCr3 = ((realCr3 ^ mask) & g_validPfnMask) | g_reservedCr3Bit;

            if (InterlockedCompareExchange(&g_processCr3.State, CR3_STATE_INIT, CR3_STATE_FREE) == CR3_STATE_FREE) {
                g_processCr3.Process = eproc;
                g_processCr3.RealCr3 = realCr3;
                g_processCr3.FakeCr3 = fakeCr3;
                ObReferenceObject(eproc); // Reference count +1, prevent unload driver and target process exit at the same time.
                InterlockedExchange(&g_processCr3.State, CR3_STATE_ACTIVE);
                *(volatile ULONG64*)((PUCHAR)eproc + EPROCESS_DTB_OFFSET) = fakeCr3;

                DbgPrintEx(0, 0, "[cr3Guard]: Target process PID: %llu, EPROCESS: 0x%p, RealCR3: 0x%llx, FakeCr3: 0x%llx.\n", (ULONG64)procId, eproc, realCr3, fakeCr3);
            }
            else {
                return;
            }
        }
    }
    else {
        RestoreProcess(eproc);
    }
}

static UINT64 ReadRegFromFrame(const GP_TRAP_FRAME* frame, UCHAR regIdx)
{
    switch (regIdx) {
    case 0:  return frame->Rax;
    case 1:  return frame->Rcx;
    case 2:  return frame->Rdx;
    case 3:  return frame->Rbx;
    case 4:  return frame->Rsp;
    case 5:  return frame->Rbp;
    case 6:  return frame->Rsi;
    case 7:  return frame->Rdi;
    case 8:  return frame->R8;
    case 9:  return frame->R9;
    case 10: return frame->R10;
    case 11: return frame->R11;
    case 12: return frame->R12;
    case 13: return frame->R13;
    case 14: return frame->R14;
    case 15: return frame->R15;
    default: return 0;
    }
}

// Called from gp_handler.asm, return FALSE=goto oringinal
BOOLEAN HookedGpHandler(PGP_TRAP_FRAME frame)
{
    ULONG64 rip = frame->Rip;
    BOOLEAN isInNtos = FALSE;

    // kernel address, overflow
    if (rip < 0xFFFF800000000000ULL || (rip + MAX_INSN_BYTES) < rip) {
        return FALSE;
    }

    // 1. Check [rip, rip+4] in nonpaged executable ntoskrnl.exe whitelist.
    for (ULONG i = 0; i < g_ntosExecSecNum; i++) {
        if (rip >= g_ntosExecSecRanges[i].Start && (rip + 4) <= g_ntosExecSecRanges[i].End) {
            isInNtos = TRUE;
            break;
        }
    }
    if (!isInNtos) {
        InterlockedIncrement64(&g_gpCountByNonNtos);
        return FALSE;
    }

    // 2. Check RIP bytes, Make sure is mov cr3, r64.
    const UCHAR* code = (const UCHAR*)rip;
    UCHAR rex = 0;
    UCHAR insnLen = 3;
    if (code[0] >= 0x40 && code[0] <= 0x4F) {
        if (code[0] & 0x4) { // REX. R=1 is CR8-CR15, not CR3.
            return FALSE;
        }
        rex = code[0];
        code++;
        insnLen = 4;
    }
    if (code[0] != 0x0F || code[1] != 0x22 || (code[2] & 0xF8) != 0xD8) {
        return FALSE;
    }

    // 3. Check CR3 from exception stack frame is it our scrambled CR3.
    UCHAR regIdx = (code[2] & 0x07) | ((rex & 0x01) << 3);
    ULONG64 attemptedCr3 = ReadRegFromFrame(frame, regIdx);

    LONG state = g_processCr3.State;
    ULONG64 realCr3 = g_processCr3.RealCr3;
    ULONG64 maskBits = g_validPfnMask | g_allReservedMask;
    if ((state == CR3_STATE_ACTIVE || state == CR3_STATE_DRAINING) &&
        realCr3 != 0 && (attemptedCr3 & maskBits) == g_processCr3.FakeCr3)
    {
        __writecr3(realCr3 | (attemptedCr3 & ~maskBits)); // Save PCIDE NOFLUSH and PCID bits.
        frame->Rip += insnLen;
        InterlockedIncrement64(&g_gpCountByTrapHit);
        return TRUE;
    }

    return FALSE;
}

// Use lock cmpxchg16b replace 16byte IDT descriptor at once.
// Regular memcpy maybe would write twice 8byte.
static VOID AtomicWriteIdtEntry(IDT_ENTRY_64* target, IDT_ENTRY_64* newEntry)
{
    __int64 comparand[2];
    const __int64* newWords = (const __int64*)newEntry;
    volatile __int64* dst = (volatile __int64*)target;

    comparand[0] = dst[0];
    comparand[1] = dst[1];

    while (!_InterlockedCompareExchange128(dst, newWords[1], newWords[0], comparand)) {
        _mm_pause();
    }
}

// Manually split virtual address.
static VOID SetIdtEntryAddress(IDT_ENTRY_64* entry, ULONG64 handlerAddr)
{
    entry->OffsetLow = (USHORT)(handlerAddr & 0xFFFF);
    entry->OffsetMiddle = (USHORT)((handlerAddr >> 16) & 0xFFFF);
    entry->OffsetHigh = (ULONG)((handlerAddr >> 32) & 0xFFFFFFFF);
}

static ULONG_PTR IpiUninstallIdtHook(ULONG_PTR ctx)
{
    UNREFERENCED_PARAMETER(ctx);
    
    ULONG cpuIdx = KeGetCurrentProcessorNumberEx(NULL);
    if (cpuIdx < g_cpuCoresNum && g_coresIdt[cpuIdx].Prepared) {
        AtomicWriteIdtEntry(g_coresIdt[cpuIdx].WritableEntry, &g_coresIdt[cpuIdx].OriginalEntry);
    }
    return 0;
}

// IPI All cores broadcast callback, At same time in IPI_LEVEL atomic install GP hook.
static ULONG_PTR IpiInstallIdtHook(ULONG_PTR ctx)
{
    UNREFERENCED_PARAMETER(ctx);

    // Get current core number.
    ULONG cpuIdx = KeGetCurrentProcessorNumberEx(NULL);
    if (cpuIdx < g_cpuCoresNum && g_coresIdt[cpuIdx].Prepared) {
        IDT_ENTRY_64 newEntry = g_coresIdt[cpuIdx].OriginalEntry;
        SetIdtEntryAddress(&newEntry, (ULONG64)&GpHandlerAsm);
        AtomicWriteIdtEntry(g_coresIdt[cpuIdx].WritableEntry, &newEntry);
    }
    return 0;
}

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
        g_ntosExecSecRanges[g_ntosExecSecNum].Start = start;
        g_ntosExecSecRanges[g_ntosExecSecNum].End = start + secSize;
        g_ntosExecSecNum++;
    }

    DbgPrintEx(0, 0, "[cr3Guard]: ntoskrnl address: 0x%llx, Whitelist executable section number: %u.\n", (ULONG64)ntosBase, g_ntosExecSecNum);

    return (g_ntosExecSecNum > 0) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

// Manually put together.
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

        // Bind current thread to index i CPU core, And backup original affinity.
        GROUP_AFFINITY affinity = { 0 };
        GROUP_AFFINITY prevAffinity = { 0 };
        affinity.Group = procNum.Group;
        affinity.Mask = (KAFFINITY)1ULL << procNum.Number;
        KeSetSystemGroupAffinityThread(&affinity, &prevAffinity);

        // Read index i core idtr.
        IDTR_64 idtr = { 0 };
        __sidt(&idtr);

        KeRevertToUserGroupAffinityThread(&prevAffinity);

        // IDTR valid and length check.
        if (idtr.Base == 0 || idtr.Limit < (VECTOR_GP + 1) * sizeof(IDT_ENTRY_64) - 1) {
            CleanupIdtMappingForCores();
            return STATUS_UNSUCCESSFUL;
        }

        // Valid and interrupt gate check.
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
        else if (g_orgGpHandler != orgAddr) { // Already has been hooked by Rootkit/other driver.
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
    if (g_processCbInstalled) {
        PsSetCreateProcessNotifyRoutineEx(ProcessNotifyCallback, TRUE);
        g_processCbInstalled = FALSE;
    }

    RestoreProcess(NULL);

    if (g_idtHooked) {
        KeIpiGenericCall(IpiUninstallIdtHook, 0);
        g_idtHooked = FALSE;

        // Waiting for all in flight core exit hook.
        while (InterlockedCompareExchange64(&g_gpInFlightCoresNum, 0, 0)) {
            _mm_pause();
        }
        // For sure all cores exit.
        KeIpiGenericCall(IpiBarrierCallback, 0);
    }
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
        CleanupIdtMappingForCores();
        return status;
    }

    KeIpiGenericCall(IpiInstallIdtHook, 0);
    g_idtHooked = TRUE;

    status = PsSetCreateProcessNotifyRoutineEx(ProcessNotifyCallback, FALSE);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(0, 0, "[cr3Guard]: PsSetCreateProcessNotifyRoutine failed, Error: 0x%x.\n", status);
        UninitCr3Guard();
        return status;
    }
    g_processCbInstalled = TRUE;

    DbgPrintEx(0, 0, "[cr3Guard]: Ready.\n");

    return STATUS_SUCCESS;
}