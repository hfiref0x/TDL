/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2016 - 2026
*
*  TITLE:       SUP.H
*
*  VERSION:     2.00
*
*  DATE:        06 Dec 2026
*
*  Common header file for the program support routines.
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/
#pragma once

typedef NTSTATUS(NTAPI *PENUMOBJECTSCALLBACK)(POBJECT_DIRECTORY_INFORMATION Entry, PVOID CallbackParam);

typedef struct _OBJSCANPARAM {
    PCWSTR Buffer;
    ULONG BufferSize;
} OBJSCANPARAM, * POBJSCANPARAM;

/*
 * supHeapAlloc
 *
 * Purpose:
 *
 * Wrapper for RtlAllocateHeap with ucmHeap.
 *
*/
#define supHeapAlloc(Size) \
    RtlAllocateHeap(NtCurrentPeb()->ProcessHeap, HEAP_ZERO_MEMORY, (Size))

/*
 * supHeapFree
 *
 * Purpose:
 *
 * Wrapper for RtlFreeHeap with ucmHeap.
 *
*/
#define supHeapFree(Memory) \
    RtlFreeHeap(NtCurrentPeb()->ProcessHeap, 0, (Memory))

ULONG_PTR supGetNtOsBase(
    VOID);

PVOID supGetSystemInfo(
    _In_ SYSTEM_INFORMATION_CLASS SystemInformationClass,
    _Out_opt_ PULONG ReturnLength);

PBYTE supQueryResourceData(
    _In_ ULONG_PTR ResourceId,
    _In_ PVOID DllHandle,
    _In_ PULONG DataSize);

BOOL supBackupVBoxDrv(
    _In_ BOOL bRestore);

SIZE_T NTAPI supWriteBufferToFile(
    _In_ PCWSTR FileName,
    _In_ PVOID Buffer,
    _In_ SIZE_T Size,
    _In_ BOOL Flush,
    _In_ BOOL Append,
    _Out_opt_ NTSTATUS* Result);

BOOLEAN supIsObjectExists(
    _In_ LPCWSTR RootDirectory,
    _In_ LPCWSTR ObjectName);

BOOLEAN supStopVBoxService(
    _In_ SC_HANDLE schSCManager,
    _In_ LPWSTR szSvcName);

PBYTE supReadFileToBuffer(
    _In_ LPWSTR lpFileName,
    _In_ PULONG DataSize);

BOOL supResolveKernelImport(
    _In_ ULONG_PTR Image,
    _In_ ULONG_PTR KernelImage,
    _In_ ULONG_PTR KernelBase);

ULONG_PTR supGetProcAddress(
    _In_ ULONG_PTR KernelBase,
    _In_ ULONG_PTR KernelImage,
    _In_ LPCSTR FunctionName);

BOOL supVBoxInstalled(
    VOID);

BOOL supValidateImageLayout(
    _In_ PBYTE RawFile,
    _In_ ULONG DataSize,
    _Out_ PULONG SizeOfImage);

VOID supFastAnsiToWide(
    _In_ LPCSTR AnsiText,
    _Out_writes_(cchWideText) LPWSTR WideText,
    _In_ ULONG cchWideText);

#define PathFileExists(lpszPath) (GetFileAttributes(lpszPath) != (DWORD)-1)
