#ifndef CHANGMEN_OFFSETS_H
#define CHANGMEN_OFFSETS_H

#include "DriverHeader.h"

typedef struct _CHANGMEN_OFFSETS_INFO {
    ULONG BuildNumber;
    BOOLEAN VadInspectSupported;
    ULONG VadFlagsOffset;
    ULONG VadStartVpnOffset;
    ULONG VadEndVpnOffset;

    // VAD Tree traversal offsets (Win10-only; per-build)
    ULONG EprocessVadRootOffset;        // _EPROCESS.VadRoot (RTL_AVL_TREE / RTL_AVL_TREE*)
    ULONG MmvadSubsectionOffset;        // _MMVAD.Subsection
    ULONG SubsectionControlAreaOffset;  // _SUBSECTION.ControlArea
    ULONG ControlAreaFilePointerOffset; // _CONTROL_AREA.FilePointer (EX_FAST_REF)
    ULONG MmvadCoreOffset;              // _MMVAD.Core (_MMVAD_SHORT), often 0
    ULONG MmvadShortStartVpnOffset;     // _MMVAD_SHORT.StartingVpn
    ULONG MmvadShortEndVpnOffset;       // _MMVAD_SHORT.EndingVpn
    ULONG MmvadShortStartVpnHighOffset; // _MMVAD_SHORT.StartingVpnHigh
    ULONG MmvadShortEndVpnHighOffset;   // _MMVAD_SHORT.EndingVpnHigh
} CHANGMEN_OFFSETS_INFO;

NTSTATUS InitOffsetsFramework();
VOID UninitOffsetsFramework();
const CHANGMEN_OFFSETS_INFO* GetOffsetsForCurrentBuild();
BOOLEAN IsVadInspectSupportedForCurrentBuild();

#endif

