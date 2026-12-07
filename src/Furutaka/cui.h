/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2016 - 2026
*
*  TITLE:       CUI.H
*
*  VERSION:     2.00
*
*  DATE:        06 Dec 2026
*
*  Common header file for console ui.
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/
#pragma once

VOID cuiInitialize(
    _In_ BOOL InitInput,
    _Out_opt_ PBOOL IsConsoleOutput);

#ifdef _UNICODE
#define cuiPrintText cuiPrintTextW
#define cuiPrintTextLastError cuiPrintTextLastErrorW
#else
#define cuiPrintText cuiPrintTextA
#define cuiPrintTextLastError cuiPrintTextLastErrorA
#endif

VOID cuiPrintTextA(
    _In_ LPCSTR lpText,
    _In_ BOOL UseReturn);

VOID cuiPrintTextW(
    _In_ LPCWSTR lpText,
    _In_ BOOL UseReturn);

VOID cuiPrintTextLastErrorA(
    _In_ BOOL UseReturn);

VOID cuiPrintTextLastErrorW(
    _In_ BOOL UseReturn);

VOID cuiClrScr(
    VOID);
