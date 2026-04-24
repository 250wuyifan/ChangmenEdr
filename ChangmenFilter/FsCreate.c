/*
 * FsCreate.c -- handles every file open/create on the system.
 *
 * Split into two stages:
 *   Pre-op  - quick check: is the agent online? is this our own PID?
 *             If it looks worth tracking, grab the file name and hand
 *             it off to post-op.
 *   Post-op - runs after the file system finishes the open. We only
 *             care if it actually succeeded. Tells the agent what
 *             happened: new file dropped, existing file opened, etc.
 */

#include "FsFilter.h"
#include <ntimage.h>

static BOOLEAN SuffixUnicodeI(_In_ PCUNICODE_STRING s, _In_ PCWSTR suffix) {
    UNICODE_STRING usSuffix;
    if (!s || !s->Buffer || s->Length == 0 || !suffix) {
        return FALSE;
    }
    RtlInitUnicodeString(&usSuffix, suffix);
    return RtlSuffixUnicodeString(&usSuffix, (PUNICODE_STRING)s, TRUE);
}

static BOOLEAN IsKnownHijackDllName(_In_ PCUNICODE_STRING s) {
    static const UNICODE_STRING kNames[] = {
        RTL_CONSTANT_STRING(L"\\version.dll"),
        RTL_CONSTANT_STRING(L"\\wininet.dll"),
        RTL_CONSTANT_STRING(L"\\winhttp.dll"),
        RTL_CONSTANT_STRING(L"\\dbghelp.dll"),
        RTL_CONSTANT_STRING(L"\\cryptsp.dll"),
    };
    ULONG i;
    if (!s || !s->Buffer || s->Length == 0) {
        return FALSE;
    }
    for (i = 0; i < RTL_NUMBER_OF(kNames); ++i) {
        if (RtlSuffixUnicodeString((PUNICODE_STRING)&kNames[i], (PUNICODE_STRING)s, TRUE)) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN IsExpectedDllPath(_In_ PCUNICODE_STRING s) {
    static const UNICODE_STRING kAllowed[] = {
        RTL_CONSTANT_STRING(L"\\Device\\*\\Windows\\System32\\*"),
        RTL_CONSTANT_STRING(L"\\Device\\*\\Windows\\SysWOW64\\*"),
        RTL_CONSTANT_STRING(L"\\Device\\*\\Windows\\WinSxS\\*"),
    };
    ULONG i;
    if (!s || !s->Buffer || s->Length == 0) {
        return FALSE;
    }
    for (i = 0; i < RTL_NUMBER_OF(kAllowed); ++i) {
        if (FsRtlIsNameInExpression((PUNICODE_STRING)&kAllowed[i], (PUNICODE_STRING)s, TRUE, NULL)) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN HasPeExportTable(_In_ PFLT_INSTANCE Instance, _In_ PFILE_OBJECT FileObject) {
    NTSTATUS status;
    UCHAR buf[2048];
    LARGE_INTEGER off;
    ULONG bytesRead = 0;
    PIMAGE_DOS_HEADER dos;
    PIMAGE_NT_HEADERS64 nt64;
    ULONG peOff;
    ULONG optMagic;
    ULONG exportRva = 0;
    ULONG exportSize = 0;

    if (Instance == NULL || FileObject == NULL) {
        return TRUE;
    }
    RtlZeroMemory(buf, sizeof(buf));
    off.QuadPart = 0;
    status = FltReadFile(Instance, FileObject, &off, sizeof(buf), buf,
        FLTFL_IO_OPERATION_NON_CACHED | FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
        &bytesRead, NULL, NULL);
    if (!NT_SUCCESS(status) || bytesRead < sizeof(IMAGE_DOS_HEADER)) {
        return TRUE;
    }
    dos = (PIMAGE_DOS_HEADER)buf;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return TRUE;
    }
    peOff = (ULONG)dos->e_lfanew;
    if (peOff + sizeof(ULONG) + sizeof(IMAGE_FILE_HEADER) + sizeof(USHORT) >= bytesRead) {
        return TRUE;
    }
    nt64 = (PIMAGE_NT_HEADERS64)(buf + peOff);
    if (nt64->Signature != IMAGE_NT_SIGNATURE) {
        return TRUE;
    }
    optMagic = nt64->OptionalHeader.Magic;
    if (optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        if (nt64->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
            exportRva = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
            exportSize = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
        }
    } else if (optMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        PIMAGE_NT_HEADERS32 nt32 = (PIMAGE_NT_HEADERS32)(buf + peOff);
        if (nt32->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
            exportRva = nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
            exportSize = nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
        }
    }
    return (exportRva != 0 && exportSize != 0);
}

static VOID FillDllDetection(
    _In_ PCUNICODE_STRING filePath,
    _In_opt_ PFLT_INSTANCE instance,
    _In_opt_ PFILE_OBJECT fileObject,
    _Inout_ EDR_FILE_EVENT* event,
    _In_ ULONG stageBit
) {
    BOOLEAN unexpected;
    BOOLEAN knownName;
    BOOLEAN hasExport = TRUE;
    ULONG score = 0;

    if (event == NULL || filePath == NULL) {
        return;
    }
    if (!SuffixUnicodeI(filePath, L".dll")) {
        return;
    }
    unexpected = !IsExpectedDllPath(filePath);
    knownName = IsKnownHijackDllName(filePath);
    if (instance != NULL && fileObject != NULL) {
        hasExport = HasPeExportTable(instance, fileObject);
    }
    event->DetectionFlags |= 0x1;
    if (unexpected) {
        event->DetectionFlags |= 0x2;
        score += 40;
    }
    if (knownName) {
        event->DetectionFlags |= 0x4;
        score += 35;
        if (unexpected) {
            event->DetectionReason |= 0x1;
        }
    }
    if (!hasExport) {
        event->DetectionFlags |= 0x8;
        score += 30;
        if (unexpected) {
            event->DetectionReason |= 0x2;
        }
    }
    event->DetectionReason |= stageBit;
    event->DetectionScore = score > 100 ? 100 : score;
}

/*
 * Pre-op: decide if this create is worth watching.
 *
 * If yes, hold onto the file name info and ask the filter manager
 * to call our post-op when the I/O completes. If no, bail early.
 */
FLT_PREOP_CALLBACK_STATUS FSCreatePreCallback(
    PFLT_CALLBACK_DATA CallbackData,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext
) {

    UNREFERENCED_PARAMETER(FltObjects);

    *CompletionContext = NULL;

    PFLT_FILE_NAME_INFORMATION fileNameInfo;
    NTSTATUS status = FltGetFileNameInformation(
        CallbackData,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &fileNameInfo
    );

    if (NT_SUCCESS(status)) {
        status = FltParseFileNameInformation(fileNameInfo);

        if (NT_SUCCESS(status) && !ShouldExcludePath(fileNameInfo)) {
            /* Bump the ref count so it survives until post-op */
            FltReferenceFileNameInformation(fileNameInfo);
            *CompletionContext = fileNameInfo;
        }

        FltReleaseFileNameInformation(fileNameInfo);
    }

    /* Only ask for post-op if we have something to report */
    return (*CompletionContext != NULL)
        ? FLT_PREOP_SUCCESS_WITH_CALLBACK
        : FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/*
 * Post-op: the file system finished the open -- did it work?
 *
 * If the open failed (access denied, not found, etc.) we drop it.
 * If it succeeded, we send the event with the disposition:
 *   0 = file was replaced  (FILE_SUPERSEDED)
 *   1 = existing file opened  (FILE_OPENED)
 *   2 = brand new file created  (FILE_CREATED)
 *   3 = existing file overwritten  (FILE_OVERWRITTEN)
 */
FLT_POSTOP_CALLBACK_STATUS FSCreatePostCallback(
    PFLT_CALLBACK_DATA CallbackData,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID CompletionContext,
    FLT_POST_OPERATION_FLAGS PostOpFlags
)
{
    UNREFERENCED_PARAMETER(FltObjects);

    PFLT_FILE_NAME_INFORMATION fileNameInfo = (PFLT_FILE_NAME_INFORMATION)CompletionContext;

    /* Filter is shutting down -- just free and get out */
    if (PostOpFlags & FLTFL_POST_OPERATION_DRAINING) {
        if (fileNameInfo) FltReleaseFileNameInformation(fileNameInfo);
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    /* Only report opens that actually succeeded */
    if (fileNameInfo && NT_SUCCESS(CallbackData->IoStatus.Status)) {

        EDR_FILE_EVENT event = { 0 };
        event.Header.EventType = EdrEventFileCreate;
        event.Header.SequenceNumber = (ULONG)InterlockedIncrement(&g_FilterSequence);
        KeQuerySystemTimePrecise(&event.Header.Timestamp);
        event.Header.ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        event.Header.ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
        event.Header.EventSize = sizeof(EDR_FILE_EVENT);

        if (fileNameInfo->Name.Length > 0 && fileNameInfo->Name.Buffer) {
            RtlStringCbCopyUnicodeString(event.FilePath, sizeof(event.FilePath), &fileNameInfo->Name);
        }

        event.FileAttributes = CallbackData->Iopb->Parameters.Create.FileAttributes;
        event.CreateDisposition = (ULONG)CallbackData->IoStatus.Information;
        event.DesiredAccess = CallbackData->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
        event.ShareAccess = CallbackData->Iopb->Parameters.Create.ShareAccess;
        event.CreateOptions = CallbackData->Iopb->Parameters.Create.Options;

        FillDllDetection(&fileNameInfo->Name, FltObjects->Instance, CallbackData->Iopb->TargetFileObject, &event, 0x4);

        if (event.CreateDisposition == FILE_CREATED &&
            ShouldLogDebugPath(&fileNameInfo->Name)) {
            KdPrint(("[ Filter ][CREATE] pid=%lu path=%ws\n",
                event.Header.ProcessId,
                event.FilePath));
        }

        if (IsAgentConnected()) {
            SendFileEventToAgent(&event);
        }
    }

    if (fileNameInfo) FltReleaseFileNameInformation(fileNameInfo);

    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_PREOP_CALLBACK_STATUS FSSectionSyncPreCallback(
    PFLT_CALLBACK_DATA CallbackData,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext
) {
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION fileNameInfo = NULL;
    EDR_FILE_EVENT event;

    UNREFERENCED_PARAMETER(CompletionContext);
    if (CallbackData == NULL || FltObjects == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(
        CallbackData,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &fileNameInfo
    );
    if (!NT_SUCCESS(status) || fileNameInfo == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    status = FltParseFileNameInformation(fileNameInfo);
    if (!NT_SUCCESS(status) || ShouldExcludePath(fileNameInfo)) {
        FltReleaseFileNameInformation(fileNameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    RtlZeroMemory(&event, sizeof(event));
    event.Header.EventType = EdrEventFileCreate;
    event.Header.SequenceNumber = (ULONG)InterlockedIncrement(&g_FilterSequence);
    KeQuerySystemTimePrecise(&event.Header.Timestamp);
    event.Header.ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    event.Header.ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
    event.Header.EventSize = sizeof(EDR_FILE_EVENT);
    if (fileNameInfo->Name.Length > 0 && fileNameInfo->Name.Buffer) {
        RtlStringCbCopyUnicodeString(event.FilePath, sizeof(event.FilePath), &fileNameInfo->Name);
    }
    FillDllDetection(&fileNameInfo->Name, FltObjects->Instance, CallbackData->Iopb->TargetFileObject, &event, 0x8);
    if ((event.DetectionFlags & 0x1) != 0 && IsAgentConnected()) {
        SendFileEventToAgent(&event);
    }
    FltReleaseFileNameInformation(fileNameInfo);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}