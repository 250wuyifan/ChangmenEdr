#include "Offsets.h"


typedef struct _OFFSETS_ROW {
    ULONG BuildMin;
    ULONG BuildMax;
    BOOLEAN VadInspectSupported;
    ULONG VadFlagsOffset;
    ULONG VadStartVpnOffset;
    ULONG VadEndVpnOffset;
} OFFSETS_ROW;

static CHANGMEN_OFFSETS_INFO g_offsets;
static BOOLEAN g_offsetsInit = FALSE;

// Windows 10-only table for now. Windows 11 builds are intentionally unsupported.
static const OFFSETS_ROW kRows[] = {
    // Win10 1909
    { 18363, 18363, TRUE, 0x31, 0x18, 0x20 },
    // Win10 20H1-22H2
    { 19041, 19045, TRUE, 0x31, 0x18, 0x20 },
};

static ULONG QueryNtBuildNumber() {
    ULONG major = 0;
    ULONG minor = 0;
    ULONG build = 0;
    PsGetVersion(&major, &minor, &build, NULL);
    UNREFERENCED_PARAMETER(major);
    UNREFERENCED_PARAMETER(minor);
    return build;
}

NTSTATUS InitOffsetsFramework() {
    ULONG build = QueryNtBuildNumber();
    RtlZeroMemory(&g_offsets, sizeof(g_offsets));
    g_offsets.BuildNumber = build;
    g_offsets.VadInspectSupported = FALSE;

    for (ULONG i = 0; i < RTL_NUMBER_OF(kRows); ++i) {
        if (build >= kRows[i].BuildMin && build <= kRows[i].BuildMax) {
            g_offsets.VadInspectSupported = kRows[i].VadInspectSupported;
            g_offsets.VadFlagsOffset = kRows[i].VadFlagsOffset;
            g_offsets.VadStartVpnOffset = kRows[i].VadStartVpnOffset;
            g_offsets.VadEndVpnOffset = kRows[i].VadEndVpnOffset;
            break;
        }
    }

    // Build-specific VAD tree offsets.
    // Win10 1909 (18363): verified with WinDbg dt nt!_EPROCESS VadRoot and Vergilius.
    if (build == 18363) {
        g_offsets.EprocessVadRootOffset = 0x658;
        g_offsets.MmvadCoreOffset = 0x000;
        g_offsets.MmvadShortStartVpnOffset = 0x018;
        g_offsets.MmvadShortEndVpnOffset = 0x01C;
        g_offsets.MmvadShortStartVpnHighOffset = 0x020;
        g_offsets.MmvadShortEndVpnHighOffset = 0x021;
        g_offsets.MmvadSubsectionOffset = 0x048;
        g_offsets.SubsectionControlAreaOffset = 0x000;
        g_offsets.ControlAreaFilePointerOffset = 0x040;
    } else if (build >= 19041 && build <= 19045) {
        // Win10 2004/20H2/21H1/21H2/22H2:
        // _EPROCESS.VadRoot = 0x7d8 (verified by user via WinDbg/Vergilius).
        g_offsets.EprocessVadRootOffset = 0x7D8;
        g_offsets.MmvadCoreOffset = 0x000;
        g_offsets.MmvadShortStartVpnOffset = 0x018;
        g_offsets.MmvadShortEndVpnOffset = 0x01C;
        g_offsets.MmvadShortStartVpnHighOffset = 0x020;
        g_offsets.MmvadShortEndVpnHighOffset = 0x021;
        g_offsets.MmvadSubsectionOffset = 0x048;
        g_offsets.SubsectionControlAreaOffset = 0x000;
        g_offsets.ControlAreaFilePointerOffset = 0x040;
    }

    if (!g_offsets.VadInspectSupported) {
        if (build >= 22000) {
            DbgPrint("[CHANGMEN][OFFSETS] Windows 11 build=%lu currently unsupported (Win10-only mode)\n", build);
        } else {
            DbgPrint("[CHANGMEN][OFFSETS] Unsupported Win10 build=%lu for VAD offsets\n", build);
        }
    }

    g_offsetsInit = TRUE;
    DbgPrint(
        "[CHANGMEN][OFFSETS] build=%lu vadSupported=%d flagsOff=0x%lx startOff=0x%lx endOff=0x%lx vadRootOff=0x%lx\n",
        g_offsets.BuildNumber,
        g_offsets.VadInspectSupported ? 1 : 0,
        g_offsets.VadFlagsOffset,
        g_offsets.VadStartVpnOffset,
        g_offsets.VadEndVpnOffset,
        g_offsets.EprocessVadRootOffset);
    return STATUS_SUCCESS;
}

VOID UninitOffsetsFramework() {
    g_offsetsInit = FALSE;
    RtlZeroMemory(&g_offsets, sizeof(g_offsets));
}

const CHANGMEN_OFFSETS_INFO* GetOffsetsForCurrentBuild() {
    return g_offsetsInit ? &g_offsets : NULL;
}

BOOLEAN IsVadInspectSupportedForCurrentBuild() {
    return g_offsetsInit && g_offsets.VadInspectSupported;
}

