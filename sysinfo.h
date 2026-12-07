#ifndef CE_SYSINFO_H
#define CE_SYSINFO_H
#define WIN32_LEAN_AND_MEAN
#define __USE_MINGW_ANSI_STDIO 0
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <wchar.h>

enum { CAT_SUMMARY, CAT_OS, CAT_CPU, CAT_MEMORY, CAT_POWER, CAT_DISPLAY,
       CAT_STORAGE, CAT_LOCALE, CAT_AUDIO, CAT_NETWORK, CAT_PROCESSES,
       CAT_MODULES, CAT_DEVICES, CAT_COUNT };
extern LPCWSTR const CategoryNames[CAT_COUNT];
extern HMODULE CoreModule;
extern FARPROC WINAPI GetProcAddressW(HMODULE, LPCWSTR);
/* All optional exports are resolved using the CE wide-name GetProcAddress ABI.
 * A missing export is a report entry, never a startup dependency. */
FARPROC Lookup(HMODULE module, LPCWSTR name);
FARPROC Optional(int category, HMODULE module, LPCWSTR name);
void Report(int category, LPCWSTR format, ...);
void Failure(int category, LPCWSTR api, DWORD error);
void ReportBytes(int category, LPCWSTR label, ULONGLONG bytes);
void ReportNumber(int category, LPCWSTR label, ULONGLONG value, LPCWSTR unit);
void CollectCore(void);
void CollectExtras(void);
void CollectProcesses(void);
#define CORE_FN(type, name, cat) type name = (type)Optional(cat, CoreModule, L## #name)
#endif
