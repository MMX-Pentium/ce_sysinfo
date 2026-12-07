/* Linux/QEMU harness for the actual A32 reporting/export/argument routines.
 * Mock only OS services; this is not a WinCE device execution test. */
#include "main.c"

static BYTE arena[2*1024*1024];
static unsigned arenaUsed, outputUsed, checks, failures;
static BYTE output[4096];
static DWORD lastError;
static int writeMode, closeFails;
static unsigned ordinalCalls;

void *memcpy(void *dst,const void *src,size_t n) { BYTE *d=dst; const BYTE *s=src; while(n--) *d++=*s++; return dst; }
void *memset(void *dst,int c,size_t n) { BYTE *d=dst; while(n--) *d++=(BYTE)c; return dst; }
size_t wcslen(const wchar_t *s) { size_t n=0; while(s[n]) ++n; return n; }
wchar_t *wcscpy(wchar_t *dst,const wchar_t *src) { wchar_t *d=dst; while((*d++=*src++)) {} return dst; }
int wcscmp(const wchar_t *a,const wchar_t *b) { while(*a && *a==*b) { ++a; ++b; } return (int)*a-(int)*b; }
void *malloc(size_t n) { n=(n+7)&~7u; if(n>sizeof(arena)-arenaUsed) return NULL; void *p=arena+arenaUsed; arenaUsed+=n; return p; }
void free(void *p) { (void)p; }
int _vsnwprintf(wchar_t *out,size_t cap,const wchar_t *format,va_list ap)
{
    (void)ap; size_t n=wcslen(format),copy=n<cap?n:cap;
    memcpy(out,format,copy*sizeof(WCHAR)); if(n<cap) out[n]=0; return n<cap?(int)n:-1;
}
DWORD WINAPI GetLastError(void) { return lastError; }
void WINAPI SetLastError(DWORD error) { lastError=error; }
FARPROC WINAPI GetProcAddressW(HMODULE module,LPCWSTR name)
{
    (void)module;
    if((ULONG_PTR)name<=65535) { ++ordinalCalls; return (ULONG_PTR)name==542?(FARPROC)(ULONG_PTR)0x1234:NULL; }
    return NULL;
}
HANDLE WINAPI CreateFileW(LPCWSTR path,DWORD access,DWORD share,LPSECURITY_ATTRIBUTES security,DWORD creation,DWORD attr,HANDLE template)
{
    (void)access;(void)share;(void)security;(void)creation;(void)attr;(void)template;
    if(!path[0]) { SetLastError(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    outputUsed=0; return (HANDLE)1;
}
BOOL WINAPI WriteFile(HANDLE f,LPCVOID data,DWORD bytes,LPDWORD written,LPOVERLAPPED overlapped)
{
    (void)f; (void)overlapped;
    if(writeMode==1) { SetLastError(ERROR_DISK_FULL); return FALSE; }
    if(writeMode==2) { *written=0; return TRUE; }
    DWORD n=bytes>7?7:bytes;
    if(n>sizeof(output)-outputUsed) { SetLastError(ERROR_DISK_FULL); return FALSE; }
    memcpy(output+outputUsed,data,n); outputUsed+=n; *written=n; return TRUE;
}
BOOL WINAPI CloseHandle(HANDLE f) { (void)f; if(closeFails) SetLastError(ERROR_WRITE_FAULT); return !closeFails; }
int WINAPI WideCharToMultiByte(UINT cp,DWORD flags,LPCWCH src,int chars,LPSTR dst,int cap,LPCCH def,LPBOOL usedDefault)
{
    (void)cp;(void)flags;(void)def;(void)usedDefault;
    int n=0;
    for(int i=0;i<chars;++i) {
        DWORD c=src[i];
        if(c>=0xd800 && c<=0xdbff && i+1<chars) { c=0x10000+((c-0xd800)<<10)+(src[++i]-0xdc00); }
        unsigned bytes=c<128?1:c<2048?2:c<65536?3:4;
        if(dst && n+(int)bytes>cap) return 0;
        if(dst) {
            if(bytes==1) dst[n]=(char)c;
            else { for(unsigned k=1;k<bytes;++k) dst[n+bytes-k]=(char)(128|((c>>(6*(k-1)))&63));
                dst[n]=(char)((bytes==2?0xc0:bytes==3?0xe0:0xf0)|(c>>(6*(bytes-1)))); }
        }
        n+=bytes;
    }
    return n;
}

static void Check(BOOL ok) { ++checks; if(!ok) ++failures; }
static void Test(void)
{
    WCHAR text[64];
    Decimal64(0,text); Check(!wcscmp(text,L"0"));
    Decimal64(4294967295ULL,text); Check(!wcscmp(text,L"4294967295"));
    Decimal64(18446744073709551615ULL,text); Check(!wcscmp(text,L"18446744073709551615"));
    LPCWSTR cursor=L"  --report \"\\Storage Card\\info.txt\" --no-ui";
    Check(NextToken(&cursor,text,64)==1 && !wcscmp(text,L"--report"));
    Check(NextToken(&cursor,text,64)==1 && !wcscmp(text,L"\\Storage Card\\info.txt"));
    Check(NextToken(&cursor,text,64)==1 && !wcscmp(text,L"--no-ui"));
    Check(NextToken(&cursor,text,64)==0);
    cursor=L"\"unterminated"; Check(NextToken(&cursor,text,64)==-1);
    cursor=L"longtoken"; Check(NextToken(&cursor,text,4)==-1);
    CoreModule=(HMODULE)1;
    Check(Lookup(CoreModule,L"GetSystemInfo")== (FARPROC)(ULONG_PTR)0x1234 && ordinalCalls==1);
    Check(!Lookup(NULL,L"GetSystemInfo"));
    reports[0]=malloc(TEXT_CAP*sizeof(WCHAR)); reports[0][0]=0;
    Report(0,L"hello"); Check(used[0]==7 && !wcscmp(reports[0],L"hello\r\n"));
    static WCHAR huge[3000]; for(unsigned i=0;i<ARRAYSIZE(huge)-1;++i) huge[i]=L'X';
    used[0]=0; Report(0,huge); Check(used[0]==2047 && reports[0][2045]==L'\r' && reports[0][2047]==0);
    used[0]=TEXT_CAP-81; Report(0,L"hello"); Check(truncated[0] && used[0]<TEXT_CAP && reports[0][used[0]]==0);
    DWORD previous=used[0]; Report(0,L"ignored"); Check(used[0]==previous);
    truncated[0]=FALSE; used[0]=0;
    Report(0,L"ASCII / \x65e5\x672c / \xd83d\xde00");
    Check(Save(L"report.txt"));
    static const BYTE expected[]={0xef,0xbb,0xbf,'A','S','C','I','I',' ','/',' ',0xe6,0x97,0xa5,0xe6,0x9c,0xac,' ','/',' ',0xf0,0x9f,0x98,0x80,13,10,13,10};
    BOOL same=outputUsed==sizeof(expected);
    for(unsigned i=0;i<sizeof(expected) && same;++i) same=output[i]==expected[i];
    Check(same); /* BOM, Japanese, surrogate pair and short-write continuation */
    writeMode=1; Check(!Save(L"report.txt") && GetLastError()==ERROR_DISK_FULL);
    writeMode=2; Check(!Save(L"report.txt") && GetLastError()==ERROR_WRITE_FAULT);
    writeMode=0; closeFails=1; Check(!Save(L"report.txt") && GetLastError()==ERROR_WRITE_FAULT);
    closeFails=0; Check(!Save(L"") && GetLastError()==ERROR_PATH_NOT_FOUND);
    allocationFailed=TRUE; Check(!Save(L"report.txt") && GetLastError()==ERROR_NOT_ENOUGH_MEMORY);
}
__attribute__((noreturn)) void _start(void)
{
    Test();
    if(checks!=22) ++failures;
    const char *message=failures?"A32 smoke tests FAILED\n":"A32 smoke tests: 22 PASS / 0 FAIL\n";
    unsigned n=0; while(message[n]) ++n;
    register unsigned r0 __asm__("r0")=1;
    register const char *r1 __asm__("r1")=message;
    register unsigned r2 __asm__("r2")=n;
    register unsigned r7 __asm__("r7")=4;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1),"r"(r2),"r"(r7) : "memory");
    r0=failures?1:0; r7=1;
    __asm__ volatile("svc #0" : : "r"(r0),"r"(r7) : "memory");
    __builtin_unreachable();
}
