#include "sysinfo.h"
#include <stddef.h>

typedef struct {
    WORD version; WCHAR core[40]; WORD coreRevision; WCHAR name[40];
    WORD revision; WCHAR catalog[100], vendor[100]; DWORD instructionSet, clock;
} CE_PROCESSOR_INFO;
typedef struct {
    BYTE ac, flags, percent, reserved1;
    DWORD life, fullLife;
    BYTE reserved2, backupFlags, backupPercent, reserved3;
    DWORD backupLife, backupFullLife;
} CE_POWER;
typedef struct {
    CE_POWER base;
    DWORD voltage, current, averageCurrent, averageInterval, consumed, temperature;
    DWORD backupVoltage; BYTE chemistry;
} CE_POWER2;
typedef struct { DWORD total, free; } CE_STORE;
typedef struct {
    DWORD attributes; FILETIME created, accessed, written;
    DWORD sizeHigh, sizeLow, oid; WCHAR name[MAX_PATH];
} CE_FIND;
typedef char AssertCPU[sizeof(CE_PROCESSOR_INFO)==576 ? 1 : -1];
typedef char AssertPower[sizeof(CE_POWER)==24 ? 1 : -1];
typedef char AssertPower2[sizeof(CE_POWER2)==56 ? 1 : -1];
typedef char AssertFind[sizeof(CE_FIND)==560 && offsetof(CE_FIND,name)==40 ? 1 : -1];
typedef char AssertMemory[sizeof(MEMORYSTATUS)==32 ? 1 : -1];
typedef char AssertSystem[sizeof(SYSTEM_INFO)==36 ? 1 : -1];

static LPCWSTR Architecture(WORD arch)
{
    switch(arch) {
    case 0: return L"x86"; case 1: return L"MIPS"; case 4: return L"SH";
    case 5: return L"ARM"; case 9: return L"AMD64"; case 12: return L"ARM64";
    default: return L"unknown";
    }
}

static void TimeLine(int category, LPCWSTR name, const SYSTEMTIME *t)
{
    Report(category,L"%s: %04u-%02u-%02u %02u:%02u:%02u.%03u",name,
        t->wYear,t->wMonth,t->wDay,t->wHour,t->wMinute,t->wSecond,t->wMilliseconds);
}

static void OS(void)
{
    typedef BOOL (WINAPI *Version)(OSVERSIONINFOW*);
    typedef BOOL (WINAPI *SPI)(UINT,UINT,PVOID,UINT);
    CORE_FN(Version,GetVersionExW,CAT_OS);
    CORE_FN(SPI,SystemParametersInfoW,CAT_OS);
    OSVERSIONINFOW v; SYSTEMTIME t; WCHAR text[512];
    memset(&v,0,sizeof(v)); v.dwOSVersionInfoSize=sizeof(v);
    if(GetVersionExW) {
        if(GetVersionExW(&v)) {
            v.szCSDVersion[127]=0;
            Report(CAT_OS,L"GetVersionExW: %lu.%lu.%lu; platform=%lu; %.127s",
                v.dwMajorVersion,v.dwMinorVersion,v.dwBuildNumber,v.dwPlatformId,v.szCSDVersion);
            Report(CAT_SUMMARY,L"OS: %lu.%lu.%lu (platform %lu)",v.dwMajorVersion,v.dwMinorVersion,v.dwBuildNumber,v.dwPlatformId);
        } else Failure(CAT_OS,L"GetVersionExW",GetLastError());
    }
    if(SystemParametersInfoW) {
        static const UINT actions[]={257,258,260,262};
        static LPCWSTR const names[]={L"Platform type",L"OEM information",L"Platform name",L"Platform manufacturer"};
        for(unsigned i=0;i<ARRAYSIZE(actions);++i) {
            memset(text,0,sizeof(text));
            /* CE SPI_GETOEMINFO/GETPLATFORMTYPE take a byte count. */
            if(SystemParametersInfoW(actions[i],sizeof(text),text,0)) {
                text[ARRAYSIZE(text)-1]=0; Report(CAT_OS,L"%s (SPI %u): %.511s",names[i],actions[i],text);
                if(i<2) Report(CAT_SUMMARY,L"%s: %.511s",names[i],text);
            } else Failure(CAT_OS,names[i],GetLastError());
        }
    }
    GetLocalTime(&t); TimeLine(CAT_OS,L"Local time",&t);
    GetSystemTime(&t); TimeLine(CAT_OS,L"UTC time",&t);
    DWORD ticks=GetTickCount();
    Report(CAT_OS,L"GetTickCount: %lu ms (%lu days %lu hours; wraps after ~49.7 days)",ticks,ticks/86400000,(ticks/3600000)%24);
    Report(CAT_OS,L"Command line: %.1000s",GetCommandLineW());
    if(GetModuleFileNameW(NULL,text,ARRAYSIZE(text))) { text[ARRAYSIZE(text)-1]=0; Report(CAT_OS,L"Executable: %s",text); }
    else Failure(CAT_OS,L"GetModuleFileNameW",GetLastError());
    DWORD n=GetTempPathW(ARRAYSIZE(text),text);
    if(n && n<ARRAYSIZE(text)) Report(CAT_OS,L"Temporary path: %s",text);
    else Failure(CAT_OS,L"GetTempPathW",GetLastError());
    LARGE_INTEGER freq;
    if(QueryPerformanceFrequency(&freq)) {
        ReportNumber(CAT_OS,L"Performance counter frequency",(ULONGLONG)freq.QuadPart,L"Hz");
    } else Failure(CAT_OS,L"QueryPerformanceFrequency",GetLastError());
}

static void Hex(int category,LPCWSTR label,const BYTE *bytes,DWORD count)
{
    WCHAR line[513]; static const WCHAR digits[]=L"0123456789ABCDEF";
    DWORD n=count>256?256:count;
    for(DWORD i=0;i<n;++i) { line[i*2]=digits[bytes[i]>>4]; line[i*2+1]=digits[bytes[i]&15]; }
    line[n*2]=0; Report(category,L"%s (%lu bytes): %s%s",label,count,line,count>n?L" [first 256 bytes]":L"");
}

static void CPU(void)
{
    typedef void (WINAPI *Info)(SYSTEM_INFO*);
    typedef BOOL (WINAPI *KIO)(DWORD,LPVOID,DWORD,LPVOID,DWORD,LPDWORD);
    typedef BOOL (WINAPI *Feature)(DWORD);
    CORE_FN(Info,GetSystemInfo,CAT_CPU);
    CORE_FN(KIO,KernelIoControl,CAT_CPU);
    CORE_FN(Feature,IsProcessorFeaturePresent,CAT_CPU);
    if(GetSystemInfo) {
        SYSTEM_INFO si; memset(&si,0,sizeof(si)); GetSystemInfo(&si);
        Report(CAT_CPU,L"GetSystemInfo: architecture=%s (%u); processor type=%lu; level=%u; revision=0x%04x",
            Architecture(si.wProcessorArchitecture),si.wProcessorArchitecture,si.dwProcessorType,si.wProcessorLevel,si.wProcessorRevision);
        Report(CAT_CPU,L"Processors: %lu; active mask=0x%08lx; page size=%lu; allocation granularity=%lu",
            si.dwNumberOfProcessors,(DWORD)si.dwActiveProcessorMask,si.dwPageSize,si.dwAllocationGranularity);
        Report(CAT_CPU,L"Application address range: 0x%08lx - 0x%08lx",(DWORD)(ULONG_PTR)si.lpMinimumApplicationAddress,(DWORD)(ULONG_PTR)si.lpMaximumApplicationAddress);
        Report(CAT_SUMMARY,L"CPU: %s; type %lu; %lu processor(s)",Architecture(si.wProcessorArchitecture),si.dwProcessorType,si.dwNumberOfProcessors);
    }
    if(KernelIoControl) {
        CE_PROCESSOR_INFO p; DWORD returned=0; memset(&p,0,sizeof(p)); p.version=1;
        if(KernelIoControl(0x01010064,NULL,0,&p,sizeof(p),&returned)) {
            p.core[39]=p.name[39]=p.catalog[99]=p.vendor[99]=0;
            Report(CAT_CPU,L"IOCTL_PROCESSOR_INFORMATION: version=%u; returned=%lu",p.version,returned);
            Report(CAT_CPU,L"Core: %s; revision=0x%04x",p.core,p.coreRevision);
            Report(CAT_CPU,L"Processor: %s; revision=0x%04x",p.name,p.revision);
            Report(CAT_CPU,L"Vendor: %s; catalog: %s",p.vendor,p.catalog);
            Report(CAT_CPU,L"Clock speed: %lu Hz (%lu.%03lu MHz); instruction set: 0x%08lx",p.clock,p.clock/1000000,(p.clock%1000000)/1000,p.instructionSet);
            Report(CAT_SUMMARY,L"Processor: %s / %s; %lu.%03lu MHz",p.vendor,p.name,p.clock/1000000,(p.clock%1000000)/1000);
        } else Failure(CAT_CPU,L"IOCTL_PROCESSOR_INFORMATION",GetLastError());
        BYTE uuid[16]={0}; returned=0;
        if(KernelIoControl(0x01010034,NULL,0,uuid,sizeof(uuid),&returned)) Hex(CAT_CPU,L"HAL UUID (raw byte order)",uuid,returned<=16?returned:16);
        else Failure(CAT_CPU,L"IOCTL_HAL_GET_UUID",GetLastError());
        DWORD cap=4096; BYTE *buffer=calloc(1,cap);
        if(!buffer) { Failure(CAT_CPU,L"Device ID allocation",ERROR_NOT_ENOUGH_MEMORY); return; }
        *(DWORD*)buffer=cap; returned=0;
        BOOL ok=KernelIoControl(0x01010054,NULL,0,buffer,cap,&returned);
        if(!ok && GetLastError()==ERROR_INSUFFICIENT_BUFFER) {
            DWORD needed=*(DWORD*)buffer;
            if(needed>cap && needed<=131072) {
                free(buffer); cap=needed; buffer=calloc(1,cap);
                if(!buffer) { Failure(CAT_CPU,L"Device ID allocation",ERROR_NOT_ENOUGH_MEMORY); return; }
                *(DWORD*)buffer=cap;
                ok=KernelIoControl(0x01010054,NULL,0,buffer,cap,&returned);
            }
        }
        if(ok) {
            DWORD *h=(DWORD*)buffer; DWORD length=h[0];
            if(length>=20 && length<=cap && h[1]<=length && h[2]<=length-h[1] && h[3]<=length && h[4]<=length-h[3]) {
                Hex(CAT_CPU,L"Device ID preset",buffer+h[1],h[2]);
                Hex(CAT_CPU,L"Device ID platform",buffer+h[3],h[4]);
            } else Report(CAT_CPU,L"IOCTL_HAL_GET_DEVICEID: unrecognized DEVICE_ID header (size=%lu, returned=%lu)",length,returned);
        } else Failure(CAT_CPU,L"IOCTL_HAL_GET_DEVICEID",GetLastError());
        free(buffer);
    }
    if(IsProcessorFeaturePresent) {
        static LPCWSTR const names[]={L"ARM v4",L"ARM v5",L"ARM v6",L"ARM v7",L"Thumb",L"Jazelle",
            L"DSP",L"MOVE coprocessor",L"VFP10",L"MPU",L"Write buffer",L"MBX",L"L2 cache",
            L"Physically tagged cache",L"VFP single precision",L"VFP double precision",L"ITCM",L"DTCM",
            L"Unified cache",L"Write-back cache",L"Cache lockdown",L"Memory-mapped L2",L"Coprocessor L2",
            L"Thumb-2",L"ThumbEE",L"VFPv3",L"NEON",L"Unaligned access"};
        Report(CAT_CPU,L"IsProcessorFeaturePresent: CE ARM feature IDs. False can also mean OEM detection is unsupported.");
        for(unsigned i=0;i<ARRAYSIZE(names);++i) {
            DWORD id=0x80000001u+i;
            Report(CAT_CPU,L"  %s (0x%08lx): %s",names[i],id,IsProcessorFeaturePresent(id)?L"present":L"not reported");
        }
    }
}

static void Memory(void)
{
    typedef void (WINAPI *MemoryStatus)(MEMORYSTATUS*);
    typedef BOOL (WINAPI *Division)(LPDWORD,LPDWORD,LPDWORD);
    CORE_FN(MemoryStatus,GlobalMemoryStatus,CAT_MEMORY);
    CORE_FN(Division,GetSystemMemoryDivision,CAT_MEMORY);
    if(GlobalMemoryStatus) {
        MEMORYSTATUS m; memset(&m,0,sizeof(m)); m.dwLength=sizeof(m); GlobalMemoryStatus(&m);
        Report(CAT_MEMORY,L"GlobalMemoryStatus: memory load=%lu%%",m.dwMemoryLoad);
        ReportBytes(CAT_MEMORY,L"Physical total",m.dwTotalPhys); ReportBytes(CAT_MEMORY,L"Physical available",m.dwAvailPhys);
        ReportBytes(CAT_MEMORY,L"Page file total",m.dwTotalPageFile); ReportBytes(CAT_MEMORY,L"Page file available",m.dwAvailPageFile);
        ReportBytes(CAT_MEMORY,L"Virtual total",m.dwTotalVirtual); ReportBytes(CAT_MEMORY,L"Virtual available",m.dwAvailVirtual);
        ReportBytes(CAT_SUMMARY,L"Physical memory",m.dwTotalPhys); ReportBytes(CAT_SUMMARY,L"Available memory",m.dwAvailPhys);
    }
    if(GetSystemMemoryDivision) {
        DWORD store=0,ram=0,page=0;
        if(GetSystemMemoryDivision(&store,&ram,&page)) {
            Report(CAT_MEMORY,L"GetSystemMemoryDivision: store=%lu pages; program=%lu pages; page=%lu bytes",store,ram,page);
            ReportBytes(CAT_MEMORY,L"Object store allocation",(ULONGLONG)store*page);
            ReportBytes(CAT_MEMORY,L"Program RAM allocation",(ULONGLONG)ram*page);
        } else Failure(CAT_MEMORY,L"GetSystemMemoryDivision",GetLastError());
    }
}

static void BatteryValue(LPCWSTR label,DWORD value,DWORD unknown,LPCWSTR unit)
{
    if(value==unknown) Report(CAT_POWER,L"%s: unknown",label);
    else Report(CAT_POWER,L"%s: %lu %s",label,value,unit);
}
static void Power(void)
{
    typedef BOOL (WINAPI *PowerEx)(CE_POWER*,BOOL);
    typedef DWORD (WINAPI *PowerEx2)(CE_POWER2*,DWORD,BOOL);
    typedef DWORD (WINAPI *PowerState)(LPWSTR,DWORD,LPDWORD);
    CORE_FN(PowerEx,GetSystemPowerStatusEx,CAT_POWER);
    CORE_FN(PowerEx2,GetSystemPowerStatusEx2,CAT_POWER);
    CORE_FN(PowerState,GetSystemPowerState,CAT_POWER);
    CE_POWER2 p; BOOL have=FALSE; memset(&p,0,sizeof(p));
    if(GetSystemPowerStatusEx2) {
        DWORD n=GetSystemPowerStatusEx2(&p,sizeof(p),FALSE);
        if(n>=sizeof(CE_POWER)) { have=TRUE; Report(CAT_POWER,L"GetSystemPowerStatusEx2: %lu bytes (cached)",n);
            if(n>=sizeof(p)) {
                BatteryValue(L"Battery voltage",p.voltage,0xffffffff,L"mV");
                Report(CAT_POWER,L"Current: %ld mA; average=%ld mA; averaging interval=%lu ms",(LONG)p.current,(LONG)p.averageCurrent,p.averageInterval);
                Report(CAT_POWER,L"Consumed: %ld mAh; temperature=%ld (0.1 Celsius); chemistry=%u",(LONG)p.consumed,(LONG)p.temperature,p.chemistry);
                BatteryValue(L"Backup voltage",p.backupVoltage,0xffffffff,L"mV");
            }
        } else Failure(CAT_POWER,L"GetSystemPowerStatusEx2",GetLastError());
    }
    /* Exercise both independent status APIs; retain Ex2 data if Ex fails. */
    if(GetSystemPowerStatusEx) {
        CE_POWER basic; memset(&basic,0,sizeof(basic));
        if(GetSystemPowerStatusEx(&basic,FALSE)) { if(!have) p.base=basic; have=TRUE; Report(CAT_POWER,L"GetSystemPowerStatusEx: OK (cached)"); }
        else Failure(CAT_POWER,L"GetSystemPowerStatusEx",GetLastError());
    }
    if(have) {
        Report(CAT_POWER,L"AC line: %s (%u)",p.base.ac==0?L"offline":p.base.ac==1?L"online":p.base.ac==2?L"backup":L"unknown",p.base.ac);
        Report(CAT_POWER,L"Battery flags: 0x%02x; backup flags: 0x%02x (0x80=no battery, 0xFF=unknown)",p.base.flags,p.base.backupFlags);
        BatteryValue(L"Battery charge",p.base.percent,255,L"%"); BatteryValue(L"Battery remaining",p.base.life,0xffffffff,L"seconds");
        BatteryValue(L"Battery full lifetime",p.base.fullLife,0xffffffff,L"seconds");
        BatteryValue(L"Backup charge",p.base.backupPercent,255,L"%"); BatteryValue(L"Backup remaining",p.base.backupLife,0xffffffff,L"seconds");
        BatteryValue(L"Backup full lifetime",p.base.backupFullLife,0xffffffff,L"seconds");
    }
    if(GetSystemPowerState) {
        WCHAR name[256]={0}; DWORD flags=0; DWORD e=GetSystemPowerState(name,ARRAYSIZE(name),&flags);
        name[255]=0;
        if(e==ERROR_SUCCESS) Report(CAT_POWER,L"Power state: %s; flags=0x%08lx",name,flags);
        else Failure(CAT_POWER,L"GetSystemPowerState",e);
    }
}

static void Disk(LPCWSTR path)
{
    typedef BOOL (WINAPI *Space)(LPCWSTR,PULARGE_INTEGER,PULARGE_INTEGER,PULARGE_INTEGER);
    Space fn=(Space)Lookup(CoreModule,L"GetDiskFreeSpaceExW");
    if(!fn) return;
    ULARGE_INTEGER available,total,free;
    if(fn(path,&available,&total,&free)) {
        Report(CAT_STORAGE,L"Volume/path: %s",path);
        ReportBytes(CAT_STORAGE,L"  Total",total.QuadPart); ReportBytes(CAT_STORAGE,L"  Free",free.QuadPart);
        ReportBytes(CAT_STORAGE,L"  Available to caller",available.QuadPart);
    } else Failure(CAT_STORAGE,path,GetLastError());
}

static void Storage(void)
{
    typedef BOOL (WINAPI *Store)(CE_STORE*);
    typedef HANDLE (WINAPI *First)(LPCWSTR,CE_FIND*);
    typedef BOOL (WINAPI *Next)(HANDLE,CE_FIND*);
    typedef BOOL (WINAPI *Close)(HANDLE);
    CORE_FN(Store,GetStoreInformation,CAT_STORAGE);
    CORE_FN(First,FindFirstFileW,CAT_STORAGE); CORE_FN(Next,FindNextFileW,CAT_STORAGE); CORE_FN(Close,FindClose,CAT_STORAGE);
    if(GetStoreInformation) {
        CE_STORE s={0};
        if(GetStoreInformation(&s)) { ReportBytes(CAT_STORAGE,L"Object store total",s.total); ReportBytes(CAT_STORAGE,L"Object store free",s.free); }
        else Failure(CAT_STORAGE,L"GetStoreInformation",GetLastError());
    }
    if(!Optional(CAT_STORAGE,CoreModule,L"GetDiskFreeSpaceExW")) return;
    Disk(L"\\");
    Report(CAT_STORAGE,L"Root directories (volume/path queries may refer to the same underlying store):");
    if(FindFirstFileW && FindNextFileW && FindClose) {
        CE_FIND f; memset(&f,0,sizeof(f)); HANDLE h=FindFirstFileW(L"\\*",&f);
        if(h==INVALID_HANDLE_VALUE) { Failure(CAT_STORAGE,L"FindFirstFileW",GetLastError()); return; }
        unsigned count=0; BOOL more=TRUE;
        do {
            f.name[MAX_PATH-1]=0;
            if((f.attributes&FILE_ATTRIBUTE_DIRECTORY) && wcscmp(f.name,L".") && wcscmp(f.name,L"..")) {
                WCHAR path[MAX_PATH+2]; path[0]=L'\\'; wcscpy(path+1,f.name); Disk(path);
            }
            if(++count==128) { Report(CAT_STORAGE,L"Enumeration stopped at 128 root entries."); break; }
            more=FindNextFileW(h,&f);
        } while(more);
        DWORD e=GetLastError(); FindClose(h);
        if(!more && e!=ERROR_NO_MORE_FILES) Failure(CAT_STORAGE,L"FindNextFileW",e);
    }
}

void CollectCore(void) { OS(); CPU(); Memory(); Power(); Storage(); }
