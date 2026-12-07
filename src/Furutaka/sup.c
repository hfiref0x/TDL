/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2016 - 2026
*
*  TITLE:       SUP.C
*
*  VERSION:     2.00
*
*  DATE:        06 Dec 2026
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/
#include "global.h"

#define MAX_NTSUP_BUFFER_SIZE (512* 1024* 1024) //512MB
#define MAX_NTSUP_WRITE_CHUNK 0x7FFFFFFF

/*
* supGetSystemInfo
*
* Purpose:
*
* Wrapper for NtQuerySystemInformation.
*
*/
PVOID supGetSystemInfo(
    _In_ SYSTEM_INFORMATION_CLASS SystemInformationClass,
    _Out_opt_ PULONG ReturnLength
)
{
    PVOID       buffer = NULL;
    ULONG       bufferSize = PAGE_SIZE;
    NTSTATUS    ntStatus;
    ULONG       returnedLength = 0;

    if (ReturnLength)
        *ReturnLength = 0;

    buffer = supHeapAlloc((SIZE_T)bufferSize);
    if (buffer == NULL)
        return NULL;

    while ((ntStatus = NtQuerySystemInformation(
        SystemInformationClass,
        buffer,
        bufferSize,
        &returnedLength)) == STATUS_INFO_LENGTH_MISMATCH)
    {
        supHeapFree(buffer);
        bufferSize <<= 1;

        if (bufferSize > MAX_NTSUP_BUFFER_SIZE)
            return NULL;

        buffer = supHeapAlloc((SIZE_T)bufferSize);
        if (buffer == NULL)
            return NULL;
    }

    if (ReturnLength)
        *ReturnLength = returnedLength;

    if (NT_SUCCESS(ntStatus)) {
        return buffer;
    }

    supHeapFree(buffer);
    return NULL;
}

/*
* supGetNtOsBase
*
* Purpose:
*
* Return ntoskrnl base address.
*
*/
ULONG_PTR supGetNtOsBase(
    VOID
)
{
    PRTL_PROCESS_MODULES   miSpace;
    ULONG_PTR              NtOsBase = 0;

    miSpace = (PRTL_PROCESS_MODULES)supGetSystemInfo(SystemModuleInformation, NULL);
    if (miSpace) {
        NtOsBase = (ULONG_PTR)miSpace->Modules[0].ImageBase;
        supHeapFree(miSpace);
    }
    return NtOsBase;
}

/*
* supQueryResourceData
*
* Purpose:
*
* Load resource by given id (win32 FindResource, SizeofResource, LockResource).
*
*/
PBYTE supQueryResourceData(
    _In_ ULONG_PTR ResourceId,
    _In_ PVOID DllHandle,
    _In_ PULONG DataSize
)
{
    NTSTATUS                    status;
    ULONG_PTR                   IdPath[3];
    IMAGE_RESOURCE_DATA_ENTRY* DataEntry;
    PBYTE                       Data = NULL;
    ULONG                       SizeOfData = 0;

    if (DllHandle != NULL) {

        IdPath[0] = (ULONG_PTR)RT_RCDATA; //type
        IdPath[1] = ResourceId;           //id
        IdPath[2] = 0;                    //lang

        status = LdrFindResource_U(DllHandle, (ULONG_PTR*)&IdPath, 3, &DataEntry);
        if (NT_SUCCESS(status)) {
            status = LdrAccessResource(DllHandle, DataEntry, (PVOID*)&Data, &SizeOfData);
            if (NT_SUCCESS(status)) {
                if (DataSize) {
                    *DataSize = SizeOfData;
                }
            }
        }
    }
    return Data;
}

/*
* supReadFileToBuffer
*
* Purpose:
*
* Read a whole file into a heap allocated buffer (NT style IO, mirrors
* supWriteBufferToFile). Caller owns the buffer and must release it with
* supHeapFree.
*
*/
PBYTE supReadFileToBuffer(
    _In_ LPWSTR lpFileName,
    _In_ PULONG DataSize
)
{
    NTSTATUS                   Status;
    HANDLE                     hFile = NULL;
    OBJECT_ATTRIBUTES          attr;
    UNICODE_STRING             NtFileName;
    IO_STATUS_BLOCK            IoStatus;
    FILE_STANDARD_INFORMATION  fsi;
    PBYTE                      Buffer = NULL;
    SIZE_T                     Size;

    if (DataSize)
        *DataSize = 0;

    if (RtlDosPathNameToNtPathName_U(lpFileName, &NtFileName, NULL, NULL) == FALSE)
        return NULL;

    InitializeObjectAttributes(&attr, &NtFileName, OBJ_CASE_INSENSITIVE, 0, NULL);

    __try {
        Status = NtCreateFile(&hFile,
            FILE_READ_ACCESS | SYNCHRONIZE,
            &attr, &IoStatus, NULL,
            FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);

        if (!NT_SUCCESS(Status))
            __leave;

        RtlSecureZeroMemory(&fsi, sizeof(fsi));
        Status = NtQueryInformationFile(hFile, &IoStatus, &fsi,
            sizeof(fsi), FileStandardInformation);

        if (!NT_SUCCESS(Status))
            __leave;

        // 128 MB sanity cap
        if (fsi.EndOfFile.QuadPart == 0 || fsi.EndOfFile.QuadPart > 0x8000000)
            __leave;

        Size = (SIZE_T)fsi.EndOfFile.QuadPart;
        Buffer = (PBYTE)supHeapAlloc(Size);

        if (Buffer == NULL)
            __leave;

        Status = NtReadFile(hFile, 0, NULL, NULL, &IoStatus,
            Buffer, (ULONG)Size, NULL, NULL);

        if (!NT_SUCCESS(Status) || IoStatus.Information == 0) {
            supHeapFree(Buffer);
            Buffer = NULL;
            __leave;
        }

        if (DataSize)
            *DataSize = (ULONG)IoStatus.Information;

    }
    __finally {
        if (hFile != NULL)
            NtClose(hFile);
        RtlFreeUnicodeString(&NtFileName);
    }
    return Buffer;
}

/*
* supBackupVBoxDrv
*
* Purpose:
*
* Backup virtualbox driver file if it already installed.
*
*/
BOOL supBackupVBoxDrv(
    _In_ BOOL bRestore
)
{
    BOOL  bResult = FALSE;
    WCHAR szOldDriverName[MAX_PATH * 2];
    WCHAR szNewDriverName[MAX_PATH * 2];
    WCHAR szDriverDirName[MAX_PATH * 2];

    if (!GetSystemDirectory(szDriverDirName, MAX_PATH)) {
        return FALSE;
    }

    _strcat(szDriverDirName, TEXT("\\drivers\\"));

    if (bRestore) {
        _strcpy(szOldDriverName, szDriverDirName);
        _strcat(szOldDriverName, TEXT("VBoxDrv.backup"));
        if (PathFileExists(szOldDriverName)) {
            _strcpy(szNewDriverName, szDriverDirName);
            _strcat(szNewDriverName, TEXT("VBoxDrv.sys"));
            bResult = MoveFileEx(szOldDriverName, szNewDriverName,
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        }
    }
    else {
        _strcpy(szOldDriverName, szDriverDirName);
        _strcat(szOldDriverName, TEXT("VBoxDrv.sys"));
        _strcpy(szNewDriverName, szDriverDirName);
        _strcat(szNewDriverName, TEXT("VBoxDrv.backup"));
        bResult = MoveFileEx(szOldDriverName, szNewDriverName,
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    }
    return bResult;
}

/*
* supWriteBufferToFile
*
* Purpose:
*
* Create new file (or open existing) and write buffer to it.
*
*/
SIZE_T NTAPI supWriteBufferToFile(
    _In_ PCWSTR FileName,
    _In_ PVOID Buffer,
    _In_ SIZE_T Size,
    _In_ BOOL Flush,
    _In_ BOOL Append,
    _Out_opt_ NTSTATUS* Result
)
{
    NTSTATUS           ntStatus = STATUS_UNSUCCESSFUL;
    ACCESS_MASK        desiredAccess = FILE_WRITE_DATA | SYNCHRONIZE;
    DWORD              dwFlag = FILE_OVERWRITE_IF;
    ULONG              blockSize, remainingSize;
    HANDLE             hFile = NULL;
    ULONG_PTR          nBlocks, blockIndex;
    SIZE_T             bytesWritten = 0;
    PBYTE              ptr = (PBYTE)Buffer;
    LARGE_INTEGER      filePosition;
    PLARGE_INTEGER     pPosition = NULL;
    OBJECT_ATTRIBUTES  attr;
    UNICODE_STRING     ntFileName;
    IO_STATUS_BLOCK    ioStatus;

    if (Result)
        *Result = STATUS_UNSUCCESSFUL;

    if (FileName == NULL) {
        if (Result)
            *Result = STATUS_INVALID_PARAMETER_1;
        return 0;
    }

    if (Buffer == NULL && Size != 0) {
        if (Result)
            *Result = STATUS_INVALID_PARAMETER_2;
        return 0;
    }

    if (RtlDosPathNameToNtPathName_U(FileName, &ntFileName, NULL, NULL) == FALSE) {
        if (Result)
            *Result = STATUS_INVALID_PARAMETER_1;
        return 0;
    }

    if (Append) {
        desiredAccess |= FILE_READ_DATA | FILE_APPEND_DATA;
        dwFlag = FILE_OPEN_IF;
    }

    InitializeObjectAttributes(&attr, &ntFileName, OBJ_CASE_INSENSITIVE, 0, NULL);

    __try {
        ntStatus = NtCreateFile(&hFile, desiredAccess, &attr,
            &ioStatus, NULL, FILE_ATTRIBUTE_NORMAL, 0, dwFlag,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);

        if (!NT_SUCCESS(ntStatus))
            __leave;

        if (Append) {
            filePosition.LowPart = FILE_WRITE_TO_END_OF_FILE;
            filePosition.HighPart = -1;
            pPosition = &filePosition;
        }

        if (Size < 0x80000000) {
            blockSize = (ULONG)Size;
            ntStatus = NtWriteFile(hFile, 0, NULL, NULL, &ioStatus, ptr, blockSize, pPosition, NULL);
            if (!NT_SUCCESS(ntStatus))
                __leave;

            bytesWritten += ioStatus.Information;
            if (Append)
                pPosition = NULL;
        }
        else {
            blockSize = MAX_NTSUP_WRITE_CHUNK;
            nBlocks = (Size / blockSize);
            for (blockIndex = 0; blockIndex < nBlocks; blockIndex++) {

                ntStatus = NtWriteFile(hFile, 0, NULL, NULL, &ioStatus, ptr, blockSize, pPosition, NULL);
                if (!NT_SUCCESS(ntStatus))
                    __leave;

                ptr += blockSize;
                bytesWritten += ioStatus.Information;
                if (Append && blockIndex == 0)
                    pPosition = NULL;
            }
            remainingSize = (ULONG)(Size % blockSize);
            if (remainingSize) {
                ntStatus = NtWriteFile(hFile, 0, NULL, NULL, &ioStatus, ptr, remainingSize, pPosition, NULL);
                if (!NT_SUCCESS(ntStatus))
                    __leave;
                bytesWritten += ioStatus.Information;
            }
        }
    }
    __finally {
        if (hFile) {

            if (Flush)
                NtFlushBuffersFile(hFile, &ioStatus);

            NtClose(hFile);
        }
        RtlFreeUnicodeString(&ntFileName);
        if (Result)*Result = ntStatus;
    }
    return bytesWritten;
}

/*
* supDetectObjectCallback
*
* Purpose:
*
* Comparer callback routine used in objects enumeration.
*
*/
NTSTATUS NTAPI supDetectObjectCallback(
    _In_ POBJECT_DIRECTORY_INFORMATION Entry,
    _In_ PVOID CallbackParam
)
{
    POBJSCANPARAM Param = (POBJSCANPARAM)CallbackParam;

    if (Entry == NULL) {
        return STATUS_INVALID_PARAMETER_1;
    }

    if (CallbackParam == NULL) {
        return STATUS_INVALID_PARAMETER_2;
    }

    if (Param->Buffer == NULL || Param->BufferSize == 0) {
        return STATUS_MEMORY_NOT_ALLOCATED;
    }

    if (Entry->Name.Buffer) {
        if (_strcmpi_w(Entry->Name.Buffer, Param->Buffer) == 0) {
            return STATUS_SUCCESS;
        }
    }
    return STATUS_UNSUCCESSFUL;
}

/*
* supEnumSystemObjects
*
* Purpose:
*
* Lookup object by name in given directory.
*
*/
NTSTATUS NTAPI supEnumSystemObjects(
    _In_opt_ LPCWSTR RootDirectory,
    _In_opt_ HANDLE RootDirectoryHandle,
    _In_ PENUMOBJECTSCALLBACK CallbackProc,
    _In_opt_ PVOID CallbackParam
)
{
    BOOLEAN             mustCloseDirectory = FALSE;
    ULONG               ctx, rlen;
    HANDLE              directoryHandle = NULL;
    NTSTATUS            status;
    NTSTATUS            callbackStatus;
    OBJECT_ATTRIBUTES   objectAttributes;
    UNICODE_STRING      usRootDirectory;

    POBJECT_DIRECTORY_INFORMATION    objinf;

    if (CallbackProc == NULL) {
        return STATUS_INVALID_PARAMETER_4;
    }

    status = STATUS_UNSUCCESSFUL;

    // We can use root directory.
    if (RootDirectory != NULL) {
        RtlInitEmptyUnicodeString(&usRootDirectory, NULL, 0);
        RtlInitUnicodeString(&usRootDirectory, RootDirectory);
        InitializeObjectAttributes(&objectAttributes, &usRootDirectory, OBJ_CASE_INSENSITIVE, NULL, NULL);
        status = NtOpenDirectoryObject(&directoryHandle, DIRECTORY_QUERY, &objectAttributes);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        mustCloseDirectory = TRUE;
    }
    else {
        if (RootDirectoryHandle == NULL) {
            return STATUS_INVALID_PARAMETER_2;
        }
        directoryHandle = RootDirectoryHandle;
    }

    // Enumerate objects in directory.
    ctx = 0;
    do {

        rlen = 0;
        status = NtQueryDirectoryObject(directoryHandle, NULL, 0, TRUE, FALSE, &ctx, &rlen);
        if (status != STATUS_BUFFER_TOO_SMALL)
            break;

        objinf = (POBJECT_DIRECTORY_INFORMATION)supHeapAlloc(rlen);
        if (objinf == NULL)
            break;

        status = NtQueryDirectoryObject(directoryHandle, objinf, rlen, TRUE, FALSE, &ctx, &rlen);
        if (!NT_SUCCESS(status)) {
            supHeapFree(objinf);
            break;
        }

        callbackStatus = CallbackProc(objinf, CallbackParam);

        supHeapFree(objinf);

        if (NT_SUCCESS(callbackStatus)) {
            status = STATUS_SUCCESS;
            break;
        }

    } while (TRUE);

    if (mustCloseDirectory && directoryHandle != NULL) {
        NtClose(directoryHandle);
    }

    return status;
}

/*
* supIsObjectExists
*
* Purpose:
*
* Return TRUE if the given object exists, FALSE otherwise.
*
*/
BOOLEAN supIsObjectExists(
    _In_ LPCWSTR RootDirectory,
    _In_ LPCWSTR ObjectName
)
{
    OBJSCANPARAM Param;

    Param.Buffer = ObjectName;
    Param.BufferSize = (ULONG)_strlen(ObjectName);

    return NT_SUCCESS(supEnumSystemObjects(RootDirectory, NULL, supDetectObjectCallback, &Param));
}

/*
* supxStopServiceShowError
*
* Purpose:
*
* Display Function + LastError message for SCM part, Function limited to MAX_PATH.
*
*/
VOID supxStopServiceShowError(
    _In_ LPWSTR Function,
    _In_ DWORD ErrorCode)
{
    WCHAR szMessage[300];

    _strcpy(szMessage, TEXT("SCM: "));
    _strcat(szMessage, Function);
    _strcat(szMessage, TEXT(" failed ("));
    ultostr(ErrorCode, _strend(szMessage));
    _strcat(szMessage, TEXT(")"));
    cuiPrintText(szMessage, TRUE);
}

/*
* supStopVBoxService
*
* Purpose:
*
* Stop given VirtualBox service (unload kernel driver).
*
*/

BOOLEAN supStopVBoxService(
    _In_ SC_HANDLE schSCManager,
    _In_ LPWSTR szSvcName //MAX_PATH limit
)
{
    BOOLEAN bResult = FALSE;

    DWORD dwBytesNeeded;
    DWORD dwTimeout = 30000; //30 seconds timeout for this proc.
    DWORD dwWaitTime;
    DWORD dwLastError;

    SC_HANDLE schService = NULL;
    SERVICE_STATUS_PROCESS ssp;
    ULONGLONG dwStartTime = GetTickCount64();

    WCHAR szMessage[MAX_PATH * 2];

    _strcpy(szMessage, TEXT("SCM: Attempt to stop "));
    _strcat(szMessage, szSvcName);
    cuiPrintText(szMessage, TRUE);

    do {

        //
        // Open service, if service does not exist consider this as success and leave.
        //
        schService = OpenService(
            schSCManager,
            szSvcName,
            SERVICE_STOP |
            SERVICE_QUERY_STATUS);

        if (schService == NULL) {

            dwLastError = GetLastError();

            if (dwLastError == ERROR_SERVICE_DOES_NOT_EXIST ||
                dwLastError == ERROR_SERVICE_MARKED_FOR_DELETE)
            {
                cuiPrintText(TEXT("SCM: Service does not exist or is marked for deletion, skip"), TRUE);
                bResult = TRUE;
                break;
            }
            else {
                supxStopServiceShowError(TEXT("OpenService"), dwLastError);
                break;
            }
        }

        //
        // Query service status.
        //
        if (!QueryServiceStatusEx(
            schService,
            SC_STATUS_PROCESS_INFO,
            (LPBYTE)&ssp,
            sizeof(SERVICE_STATUS_PROCESS),
            &dwBytesNeeded))
        {
            dwLastError = GetLastError();
            supxStopServiceShowError(TEXT("QueryServiceStatusEx"), dwLastError);
            break;
        }

        if (ssp.dwCurrentState == SERVICE_STOPPED) {
            cuiPrintText(TEXT("SCM: Service is already stopped"), TRUE);
            bResult = TRUE;
            break;
        }

        //
        // If service already in stop pending state, wait a little.
        //
        while (ssp.dwCurrentState == SERVICE_STOP_PENDING)
        {
            cuiPrintText(TEXT("SCM: Service stop pending..."), TRUE);

            //
            // 30 seconds execution timeout reached.
            //
            if (GetTickCount64() - dwStartTime > dwTimeout) {
                cuiPrintText(TEXT("SCM: Service stop timed out.\n"), TRUE);
                break;
            }

            dwWaitTime = ssp.dwWaitHint / 10;

            if (dwWaitTime < 1000)
                dwWaitTime = 1000;
            else if (dwWaitTime > 10000)
                dwWaitTime = 10000;

            //
            // Do not sleep longer than the remaining timeout.
            //
            if (dwWaitTime > dwTimeout - (GetTickCount64() - dwStartTime))
                dwWaitTime = (DWORD)(dwTimeout - (GetTickCount64() - dwStartTime));

            Sleep(dwWaitTime);

            if (!QueryServiceStatusEx(
                schService,
                SC_STATUS_PROCESS_INFO,
                (LPBYTE)&ssp,
                sizeof(SERVICE_STATUS_PROCESS),
                &dwBytesNeeded))
            {
                dwLastError = GetLastError();
                supxStopServiceShowError(TEXT("QueryServiceStatusEx"), dwLastError);
                break;
            }

            if (ssp.dwCurrentState == SERVICE_STOPPED)
            {
                cuiPrintText(TEXT("SCM: Service stopped successfully"), TRUE);
                bResult = TRUE;
                break;
            }

            if (ssp.dwCurrentState != SERVICE_STOP_PENDING)
                break;
        }

        if (bResult)
            break;

        if (ssp.dwCurrentState == SERVICE_STOP_PENDING)
            break;

        //
        // Stop service.
        //
        if (ssp.dwCurrentState != SERVICE_STOPPED) {

            if (ssp.dwCurrentState == SERVICE_START_PENDING ||
                ssp.dwCurrentState == SERVICE_CONTINUE_PENDING)
            {
                cuiPrintText(TEXT("SCM: Service is in a pending state, cannot stop"), TRUE);
                break;
            }

            if (ssp.dwCurrentState != SERVICE_RUNNING &&
                ssp.dwCurrentState != SERVICE_PAUSED)
            {
                cuiPrintText(TEXT("SCM: Service is in an unexpected state"), TRUE);
                break;
            }

            if (!ControlService(
                schService,
                SERVICE_CONTROL_STOP,
                (LPSERVICE_STATUS)&ssp))
            {
                dwLastError = GetLastError();

                //
                // Service might have stopped between the status query and ControlService.
                // Query its state again before reporting failure.
                //
                if (dwLastError == ERROR_SERVICE_NOT_ACTIVE) {

                    if (!QueryServiceStatusEx(
                        schService,
                        SC_STATUS_PROCESS_INFO,
                        (LPBYTE)&ssp,
                        sizeof(SERVICE_STATUS_PROCESS),
                        &dwBytesNeeded))
                    {
                        dwLastError = GetLastError();
                        supxStopServiceShowError(TEXT("QueryServiceStatusEx"), dwLastError);
                        break;
                    }

                    if (ssp.dwCurrentState == SERVICE_STOPPED) {
                        cuiPrintText(TEXT("SCM: Service is already stopped"), TRUE);
                        bResult = TRUE;
                        break;
                    }
                }

                supxStopServiceShowError(TEXT("ControlService"), dwLastError);
                break;
            }
        }

        //
        // Check whatever we need to wait for service stop.
        //
        while (ssp.dwCurrentState != SERVICE_STOPPED)
        {
            //
            // 30 seconds execution timeout reached.
            //
            if (GetTickCount64() - dwStartTime > dwTimeout) {
                cuiPrintText(TEXT("SCM: Wait timed out"), TRUE);
                break;
            }

            dwWaitTime = ssp.dwWaitHint;

            if (dwWaitTime < 1000)
                dwWaitTime = 1000;
            else if (dwWaitTime > 10000)
                dwWaitTime = 10000;

            //
            // Do not sleep longer than the remaining timeout.
            //
            if (dwWaitTime > dwTimeout - (GetTickCount64() - dwStartTime))
                dwWaitTime = (DWORD)(dwTimeout - (GetTickCount64() - dwStartTime));

            Sleep(dwWaitTime);

            if (!QueryServiceStatusEx(
                schService,
                SC_STATUS_PROCESS_INFO,
                (LPBYTE)&ssp,
                sizeof(SERVICE_STATUS_PROCESS),
                &dwBytesNeeded))
            {
                dwLastError = GetLastError();
                supxStopServiceShowError(TEXT("QueryServiceStatusEx"), dwLastError);
                break;
            }

            if (ssp.dwCurrentState == SERVICE_STOPPED)
                break;

            if (ssp.dwCurrentState != SERVICE_STOP_PENDING) {
                cuiPrintText(TEXT("SCM: Service entered an unexpected state while stopping"), TRUE);
                break;
            }
        }

        if (ssp.dwCurrentState == SERVICE_STOPPED) {
            cuiPrintText(TEXT("SCM: Service stopped successfully"), TRUE);
            bResult = TRUE;
        }

    } while (FALSE);

    //
    // Cleanup.
    //
    if (schService)
        CloseServiceHandle(schService);

    return bResult;
}

/*
* supFastAnsiToWide
*
* Purpose:
*
* ANSI to wide conversion for diagnostic output.
*
*/
VOID supFastAnsiToWide(
    _In_ LPCSTR AnsiText,
    _Out_writes_(cchWideText) LPWSTR WideText,
    _In_ ULONG cchWideText
)
{
    ULONG i;

    if (cchWideText == 0)
        return;

    for (i = 0; (i + 1 < cchWideText) && (AnsiText[i] != 0); i++)
        WideText[i] = (WCHAR)(UCHAR)AnsiText[i];

    WideText[i] = 0;
}

/*
* supVBoxInstalled
*
* Purpose:
*
* Check VirtualBox software installation state.
*
*/
BOOL supVBoxInstalled(
    VOID
)
{
    BOOL     bPresent = FALSE;
    LRESULT  lRet;
    HKEY     hKey = NULL;

    lRet = RegOpenKeyEx(HKEY_LOCAL_MACHINE, TEXT("Software\\Oracle\\VirtualBox"),
        0, KEY_READ, &hKey);

    bPresent = (hKey != NULL);

    if (hKey) {
        RegCloseKey(hKey);
    }

    return bPresent;
}

/*
* supGetProcAddress
*
* Purpose:
*
* Get NtOskrnl procedure address.
*
*/
ULONG_PTR supGetProcAddress(
    _In_ ULONG_PTR KernelBase,
    _In_ ULONG_PTR KernelImage,
    _In_ LPCSTR FunctionName
)
{
    ANSI_STRING    cStr;
    ULONG_PTR      pfn = 0;

    RtlInitString(&cStr, FunctionName);
    if (!NT_SUCCESS(LdrGetProcedureAddress((PVOID)KernelImage, &cStr, 0, (PVOID*)&pfn)))
        return 0;

    return KernelBase + (pfn - KernelImage);
}

/*
* supResolveKernelImport
*
* Purpose:
*
* Resolve import (ntoskrnl only).
*
*/
BOOL supResolveKernelImport(
    _In_ ULONG_PTR Image,
    _In_ ULONG_PTR KernelImage,
    _In_ ULONG_PTR KernelBase
)
{
    ULONG  i, j, cDescriptors;
    ULONG_PTR ITableVA, * nextthunk;
    PIMAGE_OPTIONAL_HEADER popth;
    PIMAGE_IMPORT_DESCRIPTOR ITable;
    PIMAGE_THUNK_DATA pthunk;
    PIMAGE_IMPORT_BY_NAME pname;
    WCHAR text[256];

    popth = &RtlImageNtHeader((PVOID)Image)->OptionalHeader;

    if (popth->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_IMPORT)
        return TRUE;

    ITableVA = popth->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (ITableVA == 0)
        return TRUE;

    ITable = (PIMAGE_IMPORT_DESCRIPTOR)(Image + ITableVA);
    cDescriptors = popth->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);

    for (i = 0; i < cDescriptors; i++, ITable++) {

        if ((ITable->Name == 0) && (ITable->FirstThunk == 0))
            break;

        if (ITable->OriginalFirstThunk == 0)
            pthunk = (PIMAGE_THUNK_DATA)(Image + ITable->FirstThunk);
        else
            pthunk = (PIMAGE_THUNK_DATA)(Image + ITable->OriginalFirstThunk);

        nextthunk = (PULONG_PTR)(Image + ITable->FirstThunk);

        for (j = 0; pthunk[j].u1.Function != 0; j++) {

            if ((pthunk[j].u1.Ordinal & IMAGE_ORDINAL_FLAG) == 0) {

                pname = (PIMAGE_IMPORT_BY_NAME)((PCHAR)Image + pthunk[j].u1.AddressOfData);
                nextthunk[j] = supGetProcAddress(KernelBase, KernelImage, pname->Name);

                if (nextthunk[j] == 0) {
                    _strcpy(text, TEXT("Ldr: Import \""));
                    supFastAnsiToWide((LPCSTR)pname->Name, _strend(text), 64);
                    _strcat(text, TEXT("\" not exported by ntoskrnl.exe, load aborted"));
                    cuiPrintText(text, TRUE);
                    return FALSE;
                }
            }
            else {
                _strcpy(text, TEXT("Ldr: Import by ordinal is not supported by the kernel import resolver, load aborted"));
                cuiPrintText(text, TRUE);
                return FALSE;
            }
        }
    }

    return TRUE;
}

/*
* supValidateImageLayout
*
* Purpose:
*
* Validate the payload PE before it is mapped into the shellcode buffer.
*
* Returns FALSE when the image is not a valid x64 PE32+ image with a safe section table,
* TRUE otherwise and SizeOfImage as output parameter.
*
*/
BOOL supValidateImageLayout(
    _In_ PBYTE RawFile,
    _In_ ULONG DataSize,
    _Out_ PULONG SizeOfImage
)
{
    LONG e_lfanew;
    ULONG isz, i, secTableOff, secTableSize;
    PIMAGE_NT_HEADERS FileHeader;
    PIMAGE_SECTION_HEADER pSection;

    if (SizeOfImage)
        *SizeOfImage = 0;

    if (DataSize < 0x40 || RawFile[0] != 'M' || RawFile[1] != 'Z') {
        cuiPrintText(TEXT("Ldr: Input driver file is not a valid PE image"), TRUE);
        return FALSE;
    }

    e_lfanew = *(PLONG)&RawFile[0x3c];
    if (e_lfanew < 0 || (ULONG)e_lfanew >= DataSize ||
        (ULONG)e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > DataSize)
    {
        cuiPrintText(TEXT("Ldr: Input driver file is not a valid PE image"), TRUE);
        return FALSE;
    }

    FileHeader = RtlImageNtHeader((PVOID)RawFile);
    if (FileHeader == NULL) {
        cuiPrintText(TEXT("Ldr: Input driver file is not a valid PE image"), TRUE);
        return FALSE;
    }

    if (FileHeader->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        FileHeader->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        cuiPrintText(TEXT("Ldr: Input driver is not an x64 PE32+ image"), TRUE);
        return FALSE;
    }

    isz = FileHeader->OptionalHeader.SizeOfImage;

    //
    // 128 MB sanity cap, supReadFileToBuffer alike.
    //
    if (isz == 0 || isz > 0x8000000) {
        cuiPrintText(TEXT("Ldr: Input driver SizeOfImage is out of bounds"), TRUE);
        return FALSE;
    }

    secTableOff = (ULONG)((PBYTE)IMAGE_FIRST_SECTION(FileHeader) - RawFile);
    secTableSize = (ULONG)FileHeader->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);

    if (FileHeader->FileHeader.NumberOfSections > 96 ||
        secTableOff + secTableSize > DataSize ||
        FileHeader->OptionalHeader.SizeOfHeaders > DataSize ||
        FileHeader->OptionalHeader.SizeOfHeaders > isz)
    {
        cuiPrintText(TEXT("Ldr: Malformed section table in input driver file"), TRUE);
        return FALSE;
    }

    pSection = IMAGE_FIRST_SECTION(FileHeader);
    for (i = 0; i < FileHeader->FileHeader.NumberOfSections; i++) {

        if (pSection[i].SizeOfRawData == 0)
            continue;

        if (pSection[i].PointerToRawData >= DataSize ||
            pSection[i].SizeOfRawData > DataSize ||
            pSection[i].PointerToRawData + pSection[i].SizeOfRawData > DataSize ||
            pSection[i].VirtualAddress >= isz ||
            pSection[i].SizeOfRawData > isz ||
            pSection[i].VirtualAddress + pSection[i].SizeOfRawData > isz)
        {
            cuiPrintText(TEXT("Ldr: Malformed section table in input driver file"), TRUE);
            return FALSE;
        }
    }

    if (SizeOfImage)
        *SizeOfImage = isz;

    return TRUE;
}
