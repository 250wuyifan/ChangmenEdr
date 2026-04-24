#include "CallBackImage.h"
#include "EdrEvents.h"
#include "EventBuffer.h"
#include "VadInspect.h"

static BOOLEAN IsUnicodeSuffixI(_In_ PCUNICODE_STRING s, _In_ PCWSTR suffix) {
    UNICODE_STRING usSuffix;
    if (s == NULL || s->Buffer == NULL || s->Length == 0 || suffix == NULL) {
        return FALSE;
    }
    RtlInitUnicodeString(&usSuffix, suffix);
    return RtlSuffixUnicodeString(&usSuffix, (PUNICODE_STRING)s, TRUE);
}

static BOOLEAN IsDllPath(_In_ PCUNICODE_STRING imagePath) {
    return IsUnicodeSuffixI(imagePath, L".dll");
}

static BOOLEAN IsPathExpectedForSystemDll(_In_ PCUNICODE_STRING imagePath) {
    static const UNICODE_STRING kAllowedPatterns[] = {
        RTL_CONSTANT_STRING(L"\\Device\\*\\Windows\\System32\\*"),
        RTL_CONSTANT_STRING(L"\\Device\\*\\Windows\\SysWOW64\\*"),
        RTL_CONSTANT_STRING(L"\\Device\\*\\Windows\\WinSxS\\*"),
        RTL_CONSTANT_STRING(L"\\SystemRoot\\System32\\*"),
        RTL_CONSTANT_STRING(L"\\SystemRoot\\SysWOW64\\*"),
        RTL_CONSTANT_STRING(L"\\SystemRoot\\WinSxS\\*"),
        RTL_CONSTANT_STRING(L"*\\KnownDlls\\*"),
        RTL_CONSTANT_STRING(L"*\\KnownDlls32\\*"),
    };
    ULONG i;
    if (imagePath == NULL || imagePath->Buffer == NULL || imagePath->Length == 0) {
        return FALSE;
    }
    for (i = 0; i < RTL_NUMBER_OF(kAllowedPatterns); ++i) {
        if (FsRtlIsNameInExpression((PUNICODE_STRING)&kAllowedPatterns[i], (PUNICODE_STRING)imagePath, TRUE, NULL)) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN IsKnownHijackTargetName(_In_ PCUNICODE_STRING imagePath, _Out_opt_ PUNICODE_STRING baseNameOut) {
    static const UNICODE_STRING kKnownDllNames[] = {
        RTL_CONSTANT_STRING(L"\\version.dll"),
        RTL_CONSTANT_STRING(L"\\wininet.dll"),
        RTL_CONSTANT_STRING(L"\\winhttp.dll"),
        RTL_CONSTANT_STRING(L"\\dbghelp.dll"),
        RTL_CONSTANT_STRING(L"\\cryptsp.dll"),
        RTL_CONSTANT_STRING(L"\\wtsapi32.dll"),
        RTL_CONSTANT_STRING(L"\\uxtheme.dll"),
    };
    ULONG i;
    if (baseNameOut != NULL) {
        baseNameOut->Buffer = NULL;
        baseNameOut->Length = 0;
        baseNameOut->MaximumLength = 0;
    }
    if (imagePath == NULL || imagePath->Buffer == NULL || imagePath->Length == 0) {
        return FALSE;
    }
    for (i = 0; i < RTL_NUMBER_OF(kKnownDllNames); ++i) {
        if (RtlSuffixUnicodeString((PUNICODE_STRING)&kKnownDllNames[i], (PUNICODE_STRING)imagePath, TRUE)) {
            if (baseNameOut != NULL) {
                USHORT chars = kKnownDllNames[i].Length / sizeof(WCHAR);
                baseNameOut->Buffer = kKnownDllNames[i].Buffer + 1; /* skip leading slash */
                baseNameOut->Length = (chars > 0 ? (chars - 1) : 0) * sizeof(WCHAR);
                baseNameOut->MaximumLength = baseNameOut->Length;
            }
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN IsTrustedLoaderProcess(_In_ HANDLE processId, _Out_writes_(loaderChars) WCHAR* loaderBuf, _In_ ULONG loaderChars, _Out_ PULONG writtenChars) {
    PEPROCESS process = NULL;
    PUNICODE_STRING imagePath = NULL;
    BOOLEAN trusted = FALSE;
    NTSTATUS status;
    ULONG nChars = 0;

    if (writtenChars != NULL) {
        *writtenChars = 0;
    }
    if (loaderBuf != NULL && loaderChars > 0) {
        loaderBuf[0] = L'\0';
    }
    if (processId == 0 || processId == (HANDLE)4) {
        return TRUE;
    }
    status = PsLookupProcessByProcessId(processId, &process);
    if (!NT_SUCCESS(status) || process == NULL) {
        return FALSE;
    }
    status = SeLocateProcessImageName(process, &imagePath);
    ObDereferenceObject(process);
    if (!NT_SUCCESS(status) || imagePath == NULL || imagePath->Buffer == NULL || imagePath->Length == 0) {
        if (imagePath != NULL) {
            ExFreePool(imagePath);
        }
        return FALSE;
    }
    if (loaderBuf != NULL && loaderChars > 0) {
        nChars = imagePath->Length / sizeof(WCHAR);
        if (nChars > loaderChars) {
            nChars = loaderChars;
        }
        if (nChars > 0) {
            RtlCopyMemory(loaderBuf, imagePath->Buffer, nChars * sizeof(WCHAR));
            if (writtenChars != NULL) {
                *writtenChars = nChars;
            }
        }
    }
    {
        static const UNICODE_STRING kTrustedPatterns[] = {
            RTL_CONSTANT_STRING(L"\\Device\\*\\Windows\\System32\\*"),
            RTL_CONSTANT_STRING(L"\\Device\\*\\Program Files\\*"),
            RTL_CONSTANT_STRING(L"\\SystemRoot\\System32\\*"),
        };
        ULONG i;
        for (i = 0; i < RTL_NUMBER_OF(kTrustedPatterns); ++i) {
            if (FsRtlIsNameInExpression((PUNICODE_STRING)&kTrustedPatterns[i], imagePath, TRUE, NULL)) {
                trusted = TRUE;
                break;
            }
        }
    }
    ExFreePool(imagePath);
    return trusted;
}

static ULONG ComputeDllHijackScore(_In_ BOOLEAN trustedLoader, _In_ BOOLEAN unexpectedPath, _In_ BOOLEAN knownName, _In_ BOOLEAN lowTrustSig) {
    ULONG score = 0;
    if (unexpectedPath) {
        score += 40;
    }
    if (knownName) {
        score += 35;
    }
    if (lowTrustSig) {
        score += 30;
    }
    if (trustedLoader) {
        score += 20;
    }
    if (score > 100) {
        score = 100;
    }
    return score;
}

VOID EdrLoadImageNotifyRoutine(
    _In_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_ PIMAGE_INFO ImageInfo
) {
    EDR_IMAGE_LOAD_TELEMETRY tel;
    EDR_DLL_HIJACK_TELEMETRY dllTel;
    BOOLEAN isDll = FALSE;
    BOOLEAN unexpectedPath = FALSE;
    BOOLEAN knownName = FALSE;
    BOOLEAN trustedLoader = FALSE;
    BOOLEAN lowTrustSig = FALSE;
    ULONG loaderChars = 0;
    UNICODE_STRING baseName;
    ULONG signatureLevel = 0;
    ULONG signatureType = 0;

    RtlZeroMemory(&tel, sizeof(tel));
    tel.Source = 3; /* image */
    tel.Action = 1; /* load */
    tel.ProcessId = (ULONG64)(ULONG_PTR)ProcessId;
    tel.RelatedId = 0;
    tel.CreatorProcessId = 0;
    if (FullImageName != NULL && FullImageName->Buffer != NULL &&
        FullImageName->Length > 0 &&
        (FullImageName->Length & (sizeof(WCHAR) - 1)) == 0) {
        ULONG maxChars = sizeof(tel.ImagePath) / sizeof(WCHAR);
        ULONG nChars = FullImageName->Length / sizeof(WCHAR);
        if (nChars > maxChars) {
            nChars = maxChars;
        }
        RtlCopyMemory(tel.ImagePath, FullImageName->Buffer, nChars * sizeof(WCHAR));
        tel.ImagePathChars = nChars;
        tel.Flags |= 1;
    }
    PushEvent(&tel, sizeof(tel));

    if (FullImageName != NULL && FullImageName->Buffer != NULL && FullImageName->Length > 0) {
        isDll = IsDllPath(FullImageName);
    }
    if (isDll) {
        RtlZeroMemory(&dllTel, sizeof(dllTel));
        dllTel.Source = 8; /* dll hijack */
        dllTel.Action = 1; /* load */
        dllTel.ProcessId = (ULONG64)(ULONG_PTR)ProcessId;
        if (tel.ImagePathChars > 0) {
            ULONG copyChars = tel.ImagePathChars;
            if (copyChars > RTL_NUMBER_OF(dllTel.ImagePath)) {
                copyChars = RTL_NUMBER_OF(dllTel.ImagePath);
            }
            RtlCopyMemory(dllTel.ImagePath, tel.ImagePath, copyChars * sizeof(WCHAR));
            dllTel.ImagePathChars = copyChars;
            dllTel.Flags |= 0x1;
        }

        unexpectedPath = !IsPathExpectedForSystemDll(FullImageName);
        knownName = IsKnownHijackTargetName(FullImageName, &baseName);
        trustedLoader = IsTrustedLoaderProcess(ProcessId, dllTel.LoaderPath, RTL_NUMBER_OF(dllTel.LoaderPath), &loaderChars);
        signatureLevel = (ImageInfo != NULL) ? (ULONG)ImageInfo->ImageSignatureLevel : 0;
        signatureType = (ImageInfo != NULL) ? (ULONG)ImageInfo->ImageSignatureType : 0;
        lowTrustSig = (signatureLevel == 0 || signatureLevel < 8);

        dllTel.SignatureLevel = signatureLevel;
        dllTel.SignatureType = signatureType;
        dllTel.LoaderPathChars = loaderChars;

        if (knownName && baseName.Buffer != NULL && baseName.Length > 0) {
            ULONG bnChars = baseName.Length / sizeof(WCHAR);
            if (bnChars > RTL_NUMBER_OF(dllTel.BaseName)) {
                bnChars = RTL_NUMBER_OF(dllTel.BaseName);
            }
            RtlCopyMemory(dllTel.BaseName, baseName.Buffer, bnChars * sizeof(WCHAR));
            dllTel.BaseNameChars = bnChars;
            dllTel.Flags |= 0x2;
        }
        if (trustedLoader) {
            dllTel.Flags |= 0x4;
        }
        if (unexpectedPath) {
            dllTel.Flags |= 0x8;
        }
        if (knownName) {
            dllTel.Flags |= 0x10;
        }
        if (lowTrustSig) {
            dllTel.Flags |= 0x20;
        }

        if (unexpectedPath && knownName) {
            dllTel.ReasonBits |= 0x1;
        }
        if (unexpectedPath && lowTrustSig) {
            dllTel.ReasonBits |= 0x2;
        }
        dllTel.ConfidenceScore = ComputeDllHijackScore(trustedLoader, unexpectedPath, knownName, lowTrustSig);
        PushEvent(&dllTel, sizeof(dllTel));
    }

    VadInspectOnImageLoad(FullImageName, ProcessId, ImageInfo);

    DbgPrint(
        "[CHANGMEN][IMG][ZH] load: pid=%llu image=%wZ\n",
        (ULONG64)(ULONG_PTR)ProcessId,
        FullImageName
    );

}

NTSTATUS RegisterImageNotifyRoutine() {

    return PsSetLoadImageNotifyRoutine(EdrLoadImageNotifyRoutine);

}

NTSTATUS UnregisterImageNotifyRoutine() {

    return PsRemoveLoadImageNotifyRoutine(EdrLoadImageNotifyRoutine);

}