#include "sysinfo.h"

/* CE tlhelp32.h: Unicode names and CE-only trailing fields. Never use the
 * desktop PROCESSENTRY32/MODULEENTRY32 definitions from the host headers. */
typedef struct {
    DWORD size, usage, pid, heap, module, threads, parent;
    LONG priority; DWORD flags; WCHAR exe[MAX_PATH]; DWORD memoryBase, accessKey;
} CE_PROCESS;
typedef struct {
    DWORD size, id, pid, globalUsage, processUsage;
    BYTE *base; DWORD bytes; HMODULE module; WCHAR name[MAX_PATH], path[MAX_PATH]; DWORD flags;
} CE_MODULE;
typedef char AssertProcess[sizeof(CE_PROCESS)==564 ? 1 : -1];
typedef char AssertModule[sizeof(CE_MODULE)==1076 ? 1 : -1];

void CollectProcesses(void)
{
    typedef HANDLE (WINAPI *Snapshot)(DWORD,DWORD);
    typedef BOOL (WINAPI *ProcessEnum)(HANDLE,CE_PROCESS*);
    typedef BOOL (WINAPI *ModuleEnum)(HANDLE,CE_MODULE*);
    typedef BOOL (WINAPI *Close)(HANDLE);
    HMODULE lib=LoadLibraryW(L"toolhelp.dll");
    if(!lib) {
        DWORD e=GetLastError(); Failure(CAT_PROCESSES,L"LoadLibrary(toolhelp.dll)",e); Failure(CAT_MODULES,L"LoadLibrary(toolhelp.dll)",e); return;
    }
    Snapshot snapshot=(Snapshot)Optional(CAT_PROCESSES,lib,L"CreateToolhelp32Snapshot");
    ProcessEnum first=(ProcessEnum)Optional(CAT_PROCESSES,lib,L"Process32First");
    ProcessEnum next=(ProcessEnum)Optional(CAT_PROCESSES,lib,L"Process32Next");
    ModuleEnum modFirst=(ModuleEnum)Optional(CAT_MODULES,lib,L"Module32First");
    ModuleEnum modNext=(ModuleEnum)Optional(CAT_MODULES,lib,L"Module32Next");
    Close close=(Close)Optional(CAT_PROCESSES,lib,L"CloseToolhelp32Snapshot");
    /* CE snapshots must be released by Toolhelp, not by CloseHandle. */
    if(!close) {
        Report(CAT_MODULES,L"[unavailable] CloseToolhelp32Snapshot: export not present");
        FreeLibrary(lib); return;
    }
    if(snapshot && first && next) {
        HANDLE h=snapshot(2,0); /* TH32CS_SNAPPROCESS */
        if(h==INVALID_HANDLE_VALUE || !h) Failure(CAT_PROCESSES,L"CreateToolhelp32Snapshot(PROCESS)",GetLastError());
        else {
            CE_PROCESS p; memset(&p,0,sizeof(p)); p.size=sizeof(p);
            BOOL more=first(h,&p); unsigned count=0;
            if(!more && GetLastError()!=ERROR_NO_MORE_FILES) Failure(CAT_PROCESSES,L"Process32First",GetLastError());
            while(more) {
                p.exe[MAX_PATH-1]=0;
                Report(CAT_PROCESSES,L"%s\r\n  PID=0x%08lx; parent=0x%08lx; threads=%lu; priority=%ld\r\n  memory base=0x%08lx; access key=0x%08lx; flags=0x%08lx",
                    p.exe,p.pid,p.parent,p.threads,p.priority,p.memoryBase,p.accessKey,p.flags);
                if(++count==512) { Report(CAT_PROCESSES,L"Enumeration stopped at 512 processes."); break; }
                p.size=sizeof(p); more=next(h,&p);
                if(!more && GetLastError()!=ERROR_NO_MORE_FILES) Failure(CAT_PROCESSES,L"Process32Next",GetLastError());
            }
            if(!close(h)) Failure(CAT_PROCESSES,L"CloseToolhelp32Snapshot",GetLastError());
            Report(CAT_PROCESSES,L"Processes listed: %u",count);
            Report(CAT_SUMMARY,L"Processes listed: %u",count);
        }
    }
    if(snapshot && modFirst && modNext) {
        HANDLE h=snapshot(8,0); /* TH32CS_SNAPMODULE, current process */
        if(h==INVALID_HANDLE_VALUE || !h) Failure(CAT_MODULES,L"CreateToolhelp32Snapshot(MODULE)",GetLastError());
        else {
            CE_MODULE m; memset(&m,0,sizeof(m)); m.size=sizeof(m);
            BOOL more=modFirst(h,&m); unsigned count=0;
            Report(CAT_MODULES,L"Modules loaded by the current Windows CE process (snapshot PID=0).");
            if(!more && GetLastError()!=ERROR_NO_MORE_FILES) Failure(CAT_MODULES,L"Module32First",GetLastError());
            while(more) {
                m.name[MAX_PATH-1]=m.path[MAX_PATH-1]=0;
                Report(CAT_MODULES,L"%s\r\n  %s\r\n  base=0x%08lx; size=%lu bytes; PID=0x%08lx; flags=0x%08lx",
                    m.name,m.path,(DWORD)(ULONG_PTR)m.base,m.bytes,m.pid,m.flags);
                if(++count==512) { Report(CAT_MODULES,L"Enumeration stopped at 512 modules."); break; }
                m.size=sizeof(m); more=modNext(h,&m);
                if(!more && GetLastError()!=ERROR_NO_MORE_FILES) Failure(CAT_MODULES,L"Module32Next",GetLastError());
            }
            if(!close(h)) Failure(CAT_MODULES,L"CloseToolhelp32Snapshot",GetLastError());
            Report(CAT_MODULES,L"Modules listed: %u",count);
        }
    }
    FreeLibrary(lib);
}
