/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2016 - 2026
*
*  TITLE:       CUI.C
*
*  VERSION:     2.00
*
*  DATE:        06 Dec 2026
*
*  Console output for TDL.
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/
#include "global.h"

static HANDLE g_ConOut = NULL, g_ConIn = NULL;
static BOOL   g_ConsoleOutput = FALSE;
static WCHAR  g_BE = 0xFEFF;

/*
* cuixWriteText
*
* Purpose:
*
* Single output.
*
*/
static VOID cuixWriteText(
    _In_opt_ HANDLE hOut,
    _In_ BOOL ConsoleOutput,
    _In_reads_bytes_(cbText) LPCVOID lpText,
    _In_ SIZE_T cbText,
    _In_ BOOL WideChars
)
{
    DWORD cbIO;

    if ((hOut == NULL) || (lpText == NULL) || (cbText == 0) ||
        (cbText > (SIZE_T)0x7fffffff))
    {
        return;
    }

    if (ConsoleOutput != FALSE) {
        if (WideChars != FALSE)
            WriteConsoleW(hOut, lpText, (DWORD)(cbText / sizeof(WCHAR)), &cbIO, NULL);
        else
            WriteConsoleA(hOut, lpText, (DWORD)cbText, &cbIO, NULL);
    }
    else {
        WriteFile(hOut, lpText, (DWORD)cbText, &cbIO, NULL);
    }
}

/*
* cuiInitialize
*
* Purpose:
*
* Initialize console input/output.
*
*/
VOID cuiInitialize(
    _In_ BOOL InitInput,
    _Out_opt_ PBOOL IsConsoleOutput
)
{
    ULONG dummy;

    g_ConOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (g_ConOut == INVALID_HANDLE_VALUE)
        g_ConOut = NULL;

    if (InitInput != FALSE) {
        g_ConIn = GetStdHandle(STD_INPUT_HANDLE);
        if (g_ConIn == INVALID_HANDLE_VALUE)
            g_ConIn = NULL;
    }

    g_ConsoleOutput = FALSE;

    if (g_ConOut != NULL) {

        //processed output is the only mode flag meaningful for an output
        //handle, the result is not checked as output still works without it
        SetConsoleMode(g_ConOut, ENABLE_PROCESSED_OUTPUT);

        if (GetConsoleMode(g_ConOut, &dummy)) {
            g_ConsoleOutput = TRUE;
        }
        else {
            //redirected output, prepend UTF-16 BOM
            WriteFile(g_ConOut, &g_BE, sizeof(WCHAR), &dummy, NULL);
        }

    }

    if (IsConsoleOutput)
        *IsConsoleOutput = g_ConsoleOutput;
}

/*
* cuiPrintTextA
*
* Purpose:
*
* Output ANSI text to the console or redirected output.
*
*/
VOID cuiPrintTextA(
    _In_ LPCSTR lpText,
    _In_ BOOL UseReturn
)
{
    SIZE_T consoleIO;

    if (lpText == NULL)
        return;

    consoleIO = _strlen_a(lpText);
    if (consoleIO == 0)
        return;

    cuixWriteText(g_ConOut, g_ConsoleOutput, lpText, consoleIO, FALSE);

    if (UseReturn != FALSE)
        cuixWriteText(g_ConOut, g_ConsoleOutput, "\r\n", 2, FALSE);
}

/*
* cuiPrintTextW
*
* Purpose:
*
* Output wide text to the console or redirected output.
*
*/
VOID cuiPrintTextW(
    _In_ LPCWSTR lpText,
    _In_ BOOL UseReturn
)
{
    SIZE_T consoleIO;

    if (lpText == NULL)
        return;

    consoleIO = _strlen_w(lpText);
    if (consoleIO == 0)
        return;

    cuixWriteText(g_ConOut, g_ConsoleOutput, lpText, consoleIO * sizeof(WCHAR), TRUE);

    if (UseReturn != FALSE)
        cuixWriteText(g_ConOut, g_ConsoleOutput, L"\r\n", 2 * sizeof(WCHAR), TRUE);
}

/*
* cuiPrintTextLastErrorA
*
* Purpose:
*
* Output the last Win32 error to the console or redirected output.
*
*/
VOID cuiPrintTextLastErrorA(
    _In_ BOOL UseReturn
)
{
    CHAR szTextBuffer[512];
    CHAR szCode[64];
    DWORD dwLastError = GetLastError();
    DWORD cch = 0;

    RtlSecureZeroMemory(szTextBuffer, sizeof(szTextBuffer));

    if (dwLastError != ERROR_SUCCESS) {
        cch = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            NULL, dwLastError, LANG_USER_DEFAULT,
            szTextBuffer, (ULONG)(sizeof(szTextBuffer) / sizeof(CHAR)), NULL);

        //FormatMessage terminates its text with an EOL of its own
        while (cch > 0) {
            CHAR ch = szTextBuffer[cch - 1];
            if (ch != '\r' && ch != '\n' && ch != ' ')
                break;
            szTextBuffer[--cch] = 0;
        }
    }

    if (cch != 0)
        cuiPrintTextA(szTextBuffer, FALSE);

    if (cch != 0)
        _strcpy_a(szCode, " (Win32 error ");
    else
        _strcpy_a(szCode, "(Win32 error ");

    ultostr_a(dwLastError, _strend_a(szCode));
    _strcat_a(szCode, ")");

    cuiPrintTextA(szCode, UseReturn);
}

/*
* cuiPrintTextLastErrorW
*
* Purpose:
*
* Output the last Win32 error to the console or redirected output, wide
* version, see cuiPrintTextLastErrorA.
*
*/
VOID cuiPrintTextLastErrorW(
    _In_ BOOL UseReturn
)
{
    WCHAR szTextBuffer[512];
    WCHAR szCode[64];
    DWORD dwLastError = GetLastError();
    DWORD cch = 0;

    RtlSecureZeroMemory(szTextBuffer, sizeof(szTextBuffer));

    if (dwLastError != ERROR_SUCCESS) {
        cch = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            NULL, dwLastError, LANG_USER_DEFAULT,
            szTextBuffer, (ULONG)(sizeof(szTextBuffer) / sizeof(WCHAR)), NULL);

        while (cch > 0) {
            WCHAR ch = szTextBuffer[cch - 1];
            if (ch != L'\r' && ch != L'\n' && ch != L' ')
                break;
            szTextBuffer[--cch] = 0;
        }
    }

    if (cch != 0)
        cuiPrintTextW(szTextBuffer, FALSE);

    if (cch != 0)
        _strcpy_w(szCode, L" (Win32 error ");
    else
        _strcpy_w(szCode, L"(Win32 error ");

    ultostr_w(dwLastError, _strend_w(szCode));
    _strcat_w(szCode, L")");

    cuiPrintTextW(szCode, UseReturn);
}

/*
* cuiClrScr
*
* Purpose:
*
* Clear screen.
*
*/
VOID cuiClrScr(
    VOID
)
{
    COORD coordScreen;
    DWORD cCharsWritten;
    DWORD dwConSize;
    CONSOLE_SCREEN_BUFFER_INFO csbi;

    if (g_ConOut == NULL)
        return;

    coordScreen.X = 0;
    coordScreen.Y = 0;

    if (!GetConsoleScreenBufferInfo(g_ConOut, &csbi))
        return;

    dwConSize = csbi.dwSize.X * csbi.dwSize.Y;

    if (!FillConsoleOutputCharacter(g_ConOut, TEXT(' '),
        dwConSize, coordScreen, &cCharsWritten))
        return;

    if (!GetConsoleScreenBufferInfo(g_ConOut, &csbi))
        return;

    if (!FillConsoleOutputAttribute(g_ConOut, csbi.wAttributes,
        dwConSize, coordScreen, &cCharsWritten))
        return;

    SetConsoleCursorPosition(g_ConOut, coordScreen);
}
