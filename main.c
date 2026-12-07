#include "sysinfo.h"
#include "optional_ordinals.h"

#define TEXT_CAP 65536u
#define ID_CATEGORIES 101
#define ID_REFRESH 102
#define ID_SAVE 103
#define ID_FIND 104
#define ID_SEARCH 105
#define ID_PATH 106
#define ID_COMBO 107
#define ID_TEXT 108
/* The host headers use desktop color indices; CE requires this flag. */
#define CE_COLOR_BTNFACE (0x40000000u | COLOR_BTNFACE)
LPCWSTR const CategoryNames[CAT_COUNT]={L"System Summary",L"Operating System",L"CPU / HAL / Identity",
    L"Memory",L"Power / Battery",L"Display / Input",L"Storage",L"Locale / Time Zone",
    L"Audio",L"Network",L"Processes",L"Modules",L"Devices / Registry"};
HMODULE CoreModule;
static WCHAR *reports[CAT_COUNT];
static DWORD used[CAT_COUNT];
static BOOL truncated[CAT_COUNT], allocationFailed;
static HWND categories,combo,display,refreshButton,saveButton,searchEdit,findButton,pathEdit,status;
static int selected;
static WCHAR reportPath[MAX_PATH];

FARPROC Lookup(HMODULE module,LPCWSTR name)
{
    FARPROC p=module?GetProcAddressW(module,name):NULL;
    if(!p && module && module==CoreModule) {
        for(unsigned i=0;i<ARRAYSIZE(CoreOrdinals);++i)
            if(!wcscmp(name,CoreOrdinals[i].name))
                return GetProcAddressW(module,(LPCWSTR)(ULONG_PTR)CoreOrdinals[i].ordinal);
    }
    return p;
}
FARPROC Optional(int category,HMODULE module,LPCWSTR name)
{
    FARPROC p=Lookup(module,name);
    if(!p) Report(category,L"[unavailable] %s: export not present",name);
    return p;
}
void Failure(int category,LPCWSTR api,DWORD error) { Report(category,L"[unavailable] %s: error %lu (0x%08lx)",api,error,error); }

void Report(int category,LPCWSTR format,...)
{
    WCHAR line[2048]; va_list ap; int n;
    if(category<0 || category>=CAT_COUNT || !reports[category] || truncated[category]) return;
    va_start(ap,format); n=_vsnwprintf(line,ARRAYSIZE(line)-3,format,ap); va_end(ap);
    if(n<0 || n>(int)ARRAYSIZE(line)-3) n=ARRAYSIZE(line)-3;
    line[n++]=L'\r'; line[n++]=L'\n'; line[n]=0;
    if(used[category]+n+80>=TEXT_CAP) {
        static const WCHAR warning[]=L"\r\n[Report truncated: category exceeded 65536 characters.]\r\n";
        wcscpy(reports[category]+used[category],warning); used[category]+=(DWORD)wcslen(warning); truncated[category]=TRUE;
        return;
    }
    memcpy(reports[category]+used[category],line,(n+1)*sizeof(WCHAR)); used[category]+=n;
}

static void Decimal64(ULONGLONG value,WCHAR *out)
{
    DWORD parts[4]={(DWORD)(value>>48)&65535,(DWORD)(value>>32)&65535,(DWORD)(value>>16)&65535,(DWORD)value&65535};
    WCHAR reverse[21]; unsigned n=0;
    do {
        DWORD remainder=0;
        for(unsigned i=0;i<4;++i) { DWORD v=(remainder<<16)|parts[i]; parts[i]=v/10; remainder=v%10; }
        reverse[n++]=(WCHAR)(L'0'+remainder);
    } while(parts[0]|parts[1]|parts[2]|parts[3]);
    for(unsigned i=0;i<n;++i) out[i]=reverse[n-i-1];
    out[n]=0;
}
void ReportBytes(int category,LPCWSTR label,ULONGLONG bytes)
{
    WCHAR raw[21],kib[21]; Decimal64(bytes,raw); Decimal64(bytes>>10,kib);
    Report(category,L"%s: %s bytes (%s KiB)",label,raw,kib);
}
void ReportNumber(int category,LPCWSTR label,ULONGLONG value,LPCWSTR unit)
{
    WCHAR text[21]; Decimal64(value,text); Report(category,L"%s: %s %s",label,text,unit);
}

static void Collect(void)
{
    allocationFailed=FALSE;
    for(int i=0;i<CAT_COUNT;++i) {
        if(!reports[i]) reports[i]=malloc(TEXT_CAP*sizeof(WCHAR));
        used[i]=0; truncated[i]=FALSE;
        if(reports[i]) { reports[i][0]=0; Report(i,L"CE System Information - %s",CategoryNames[i]); Report(i,L"--------------------------------------------------"); }
        else allocationFailed=TRUE;
    }
    Report(CAT_SUMMARY,L"Read-only snapshot. Values are reported by the running OS / compatibility layer.");
    Report(CAT_SUMMARY,L"Unsupported APIs are listed as unavailable; hardware identity may be sensitive.");
    if(Lookup(CoreModule,L"WceclInitAudioSession")) {
        Report(CAT_SUMMARY,L"WCECL detected: some API values are compatibility settings or capped host values.");
        Report(CAT_CPU,L"WCECL: GetSystemInfo describes the host API view; HAL information may differ.");
        Report(CAT_MEMORY,L"WCECL: memory values may be capped; RAM/store division is a compatibility setting.");
        Report(CAT_POWER,L"WCECL: GetSystemPowerStatusEx backup-battery fields are compatibility defaults, not a physical backup-battery measurement.");
        Report(CAT_STORAGE,L"WCECL: GetStoreInformation reports host filesystem capacity through the CE Object Store API.");
        Report(CAT_DISPLAY,L"WCECL: display color depth can be capped for CE compatibility.");
    }
    SYSTEMTIME t; GetLocalTime(&t);
    Report(CAT_SUMMARY,L"Captured: %04u-%02u-%02u %02u:%02u:%02u",t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond);
    CollectCore(); CollectExtras(); CollectProcesses();
    if(allocationFailed) Report(CAT_SUMMARY,L"[Warning] Not enough memory to allocate every category.");
}

static BOOL WriteAll(HANDLE file,const void *data,DWORD bytes)
{
    const BYTE *p=data;
    while(bytes) { DWORD n=0; if(!WriteFile(file,p,bytes,&n,NULL)) return FALSE;
        if(!n) { SetLastError(ERROR_WRITE_FAULT); return FALSE; } p+=n; bytes-=n; }
    return TRUE;
}
static BOOL Save(LPCWSTR path)
{
    if(allocationFailed) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    HANDLE f=CreateFileW(path,GENERIC_WRITE,FILE_SHARE_READ,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(f==INVALID_HANDLE_VALUE) return FALSE;
    BOOL ok=WriteAll(f,"\xEF\xBB\xBF",3); DWORD error=ok?0:GetLastError();
    for(int i=0;ok && i<CAT_COUNT;++i) {
        if(!reports[i]) continue;
        /* Convert whole categories so UTF-16 surrogate pairs are never split. */
        int bytes=WideCharToMultiByte(CP_UTF8,0,reports[i],used[i],NULL,0,NULL,NULL);
        if(!bytes && used[i]) { ok=FALSE; error=GetLastError(); break; }
        char *utf8=malloc(bytes?bytes:1);
        if(!utf8) { ok=FALSE; error=ERROR_NOT_ENOUGH_MEMORY; break; }
        int n=WideCharToMultiByte(CP_UTF8,0,reports[i],used[i],utf8,bytes,NULL,NULL);
        if(n!=bytes) { ok=FALSE; error=GetLastError(); }
        else { ok=WriteAll(f,utf8,bytes) && WriteAll(f,"\r\n",2); if(!ok) error=GetLastError(); }
        free(utf8);
    }
    if(!CloseHandle(f) && ok) { ok=FALSE; error=GetLastError(); }
    if(!ok) SetLastError(error);
    return ok;
}

static void Select(int category)
{
    if(category<0 || category>=CAT_COUNT) return;
    selected=category; SendMessageW(categories,LB_SETCURSEL,category,0); SendMessageW(combo,CB_SETCURSEL,category,0);
    SetWindowTextW(display,reports[category]?reports[category]:L"Not enough memory to collect this category.");
    SetWindowTextW(status,CategoryNames[category]);
}
static void Layout(HWND w)
{
    RECT r; GetClientRect(w,&r); int width=r.right,height=r.bottom;
    int narrow=width<500,side=narrow?0:170,top=narrow?64:34;
    ShowWindow(categories,narrow?SW_HIDE:SW_SHOW); ShowWindow(combo,narrow?SW_SHOW:SW_HIDE);
    MoveWindow(refreshButton,4,4,68,26,TRUE); MoveWindow(saveButton,76,4,68,26,TRUE);
    int searchWidth=width-216; if(searchWidth<20) searchWidth=20;
    MoveWindow(searchEdit,148,4,searchWidth,26,TRUE); MoveWindow(findButton,width-64,4,60,26,TRUE);
    MoveWindow(combo,4,34,width-8,240,TRUE);
    MoveWindow(categories,4,top,side-8>0?side-8:1,height-top-62>1?height-top-62:1,TRUE);
    MoveWindow(display,side+4,top,width-side-8>1?width-side-8:1,height-top-62>1?height-top-62:1,TRUE);
    MoveWindow(pathEdit,4,height-54,width-8,26,TRUE); MoveWindow(status,4,height-24,width-8,22,TRUE);
    InvalidateRect(w,NULL,TRUE);
}
static void Find(void)
{
    WCHAR query[128]; GetWindowTextW(searchEdit,query,ARRAYSIZE(query));
    if(!query[0]) { SetFocus(searchEdit); return; }
    DWORD start=0,end=0; SendMessageW(display,EM_GETSEL,(WPARAM)&start,(LPARAM)&end);
    size_t len=wcslen(query);
    /* Search current category after the selection, then other categories,
     * finally wrap to the beginning of the current category. */
    for(int step=0;step<=CAT_COUNT;++step) {
        int cat=(selected+step)%CAT_COUNT; LPCWSTR text=reports[cat]; if(!text) continue;
        DWORD offset=step==0?end:0; if(offset>used[cat]) offset=used[cat];
        for(DWORD pos=offset;pos+len<=used[cat];++pos) {
            size_t j=0;
            while(j<len) { WCHAR a=text[pos+j],b=query[j];
                if(a>=L'A' && a<=L'Z') a+=L'a'-L'A'; if(b>=L'A' && b<=L'Z') b+=L'a'-L'A';
                if(a!=b) break; ++j; }
            if(j==len) { Select(cat); SetFocus(display); SendMessageW(display,EM_SETSEL,pos,pos+len); SendMessageW(display,EM_SCROLLCARET,0,0); return; }
        }
    }
    SetWindowTextW(status,L"Text not found (ASCII case-insensitive search).");
}

static HWND Control(HWND parent,HINSTANCE inst,LPCWSTR cls,LPCWSTR title,DWORD style,int id)
{
    HWND h=CreateWindowExW(0,cls,title,WS_CHILD|WS_VISIBLE|style,0,0,1,1,parent,(HMENU)(INT_PTR)id,inst,NULL);
    if(h) SendMessageW(h,WM_SETFONT,(WPARAM)GetStockObject(SYSTEM_FONT),FALSE);
    return h;
}
static LRESULT CALLBACK WindowProc(HWND w,UINT message,WPARAM wp,LPARAM lp)
{
    switch(message) {
    case WM_ERASEBKGND: {
        RECT rect;
        HBRUSH brush=GetSysColorBrush(CE_COLOR_BTNFACE);
        if(wp && brush && GetClientRect(w,&rect) && FillRect((HDC)wp,&rect,brush)) return 1;
        break;
    }
    case WM_SIZE: Layout(w); return 0;
    case WM_COMMAND:
        switch(LOWORD(wp)) {
        case ID_CATEGORIES: if(HIWORD(wp)==LBN_SELCHANGE) Select((int)SendMessageW(categories,LB_GETCURSEL,0,0)); return 0;
        case ID_COMBO: if(HIWORD(wp)==CBN_SELCHANGE) Select((int)SendMessageW(combo,CB_GETCURSEL,0,0)); return 0;
        case ID_REFRESH:
            EnableWindow(refreshButton,FALSE); SetWindowTextW(status,L"Collecting system information..."); UpdateWindow(w);
            Collect(); Select(selected); EnableWindow(refreshButton,TRUE); return 0;
        case ID_FIND: Find(); return 0;
        case ID_SAVE: {
            WCHAR path[MAX_PATH],message[384]; GetWindowTextW(pathEdit,path,ARRAYSIZE(path));
            if(Save(path)) SetWindowTextW(status,L"Saved all categories as UTF-8 text.");
            else { wsprintfW(message,L"Could not save report. Error %lu.\r\nChoose a writable path in the bottom field.",GetLastError()); MessageBoxW(w,message,L"Save report",MB_OK|MB_ICONERROR); }
            return 0;
        }
        } break;
    case WM_CLOSE: DestroyWindow(w); return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(w,message,wp,lp);
}

static int NextToken(LPCWSTR *cursor,WCHAR *token,unsigned cap)
{
    LPCWSTR p=*cursor; unsigned n=0; BOOL quoted=FALSE,overflow=FALSE;
    while(*p==L' ' || *p==L'\t') ++p;
    if(!*p) { *cursor=p; return 0; }
    while(*p && (quoted || (*p!=L' ' && *p!=L'\t'))) {
        if(*p==L'"') { quoted=!quoted; ++p; continue; }
        if(n+1<cap) token[n++]=*p; else overflow=TRUE; ++p;
    }
    token[n]=0; *cursor=p; return overflow || quoted?-1:1;
}
int WINAPI WceWinMain(HINSTANCE inst,HINSTANCE previous,LPWSTR command,int show)
{
    (void)previous; (void)show; BOOL quiet=FALSE,saveRequested=FALSE,help=FALSE; WCHAR token[MAX_PATH]; int result=0;
    CoreModule=LoadLibraryW(L"coredll.dll"); if(!CoreModule) return 3;
    DWORD n=GetModuleFileNameW(NULL,reportPath,ARRAYSIZE(reportPath));
    if(!n || n>=ARRAYSIZE(reportPath)) wcscpy(reportPath,L"\\ce_sysinfo_report.txt");
    else {
        WCHAR *slash=wcsrchr(reportPath,L'\\');
        if(slash && (size_t)(slash-reportPath)+23<ARRAYSIZE(reportPath)) wcscpy(slash+1,L"ce_sysinfo_report.txt");
        else wcscpy(reportPath,L"\\ce_sysinfo_report.txt");
    }
    LPCWSTR cursor=command?command:L""; int tok;
    while((tok=NextToken(&cursor,token,ARRAYSIZE(token)))!=0) {
        if(tok<0) { result=2; goto done; }
        if(!wcscmp(token,L"--no-ui")) quiet=TRUE;
        else if(!wcscmp(token,L"--help") || !wcscmp(token,L"-h")) help=TRUE;
        else if(!wcscmp(token,L"--report")) {
            if(NextToken(&cursor,reportPath,ARRAYSIZE(reportPath))!=1 || !reportPath[0]) { result=2; goto done; }
            saveRequested=TRUE;
        } else { result=2; goto done; }
    }
    if(help) {
        LPCWSTR usage=L"ce_sysinfo.exe [--report \"path.txt\"] [--no-ui]\r\n\r\nRefresh / F5: capture all categories\r\nSave: export all categories to the path at the bottom\r\nFind / Enter in search field: search across all categories";
        if(!quiet) MessageBoxW(NULL,usage,L"CE System Information",MB_OK);
        else OutputDebugStringW(usage);
        goto done;
    }
    Collect();
    if(saveRequested || quiet) { if(!Save(reportPath)) { result=1; if(!quiet) MessageBoxW(NULL,L"Could not save the requested report.",L"CE System Information",MB_OK|MB_ICONERROR); } }
    if(quiet) goto done;
    WNDCLASSW cls; memset(&cls,0,sizeof(cls)); cls.lpfnWndProc=WindowProc; cls.hInstance=inst;
    cls.style=CS_HREDRAW|CS_VREDRAW;
    cls.lpszClassName=L"CE_SysInfo_Window"; cls.hbrBackground=GetSysColorBrush(CE_COLOR_BTNFACE);
    if(!RegisterClassW(&cls)) { result=3; goto done; }
    int width=GetSystemMetrics(SM_CXSCREEN),height=GetSystemMetrics(SM_CYSCREEN);
    if(width>900) width=900; if(height>650) height=650;
    HWND w=CreateWindowExW(0,cls.lpszClassName,L"CE System Information",WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_THICKFRAME|WS_CLIPCHILDREN,
        0,0,width,height,NULL,NULL,inst,NULL);
    if(!w) { result=3; goto done; }
    categories=Control(w,inst,L"LISTBOX",L"",LBS_NOTIFY|WS_VSCROLL|WS_BORDER|WS_TABSTOP,ID_CATEGORIES);
    combo=Control(w,inst,L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_VSCROLL|WS_TABSTOP,ID_COMBO);
    display=Control(w,inst,L"EDIT",L"",ES_MULTILINE|ES_READONLY|ES_AUTOHSCROLL|ES_AUTOVSCROLL|WS_HSCROLL|WS_VSCROLL|WS_BORDER|WS_TABSTOP,ID_TEXT);
    refreshButton=Control(w,inst,L"BUTTON",L"Refresh",BS_PUSHBUTTON|WS_TABSTOP,ID_REFRESH);
    saveButton=Control(w,inst,L"BUTTON",L"Save",BS_PUSHBUTTON|WS_TABSTOP,ID_SAVE);
    searchEdit=Control(w,inst,L"EDIT",L"",ES_AUTOHSCROLL|WS_BORDER|WS_TABSTOP,ID_SEARCH);
    findButton=Control(w,inst,L"BUTTON",L"Find",BS_PUSHBUTTON|WS_TABSTOP,ID_FIND);
    pathEdit=Control(w,inst,L"EDIT",reportPath,ES_AUTOHSCROLL|WS_BORDER|WS_TABSTOP,ID_PATH);
    status=Control(w,inst,L"STATIC",L"",SS_LEFT,0);
    if(!(categories&&combo&&display&&refreshButton&&saveButton&&searchEdit&&findButton&&pathEdit&&status)) { DestroyWindow(w); result=3; goto done; }
    SendMessageW(display,EM_LIMITTEXT,TEXT_CAP,0); SendMessageW(searchEdit,EM_LIMITTEXT,127,0); SendMessageW(pathEdit,EM_LIMITTEXT,MAX_PATH-1,0);
    for(int i=0;i<CAT_COUNT;++i) { SendMessageW(categories,LB_ADDSTRING,0,(LPARAM)CategoryNames[i]); SendMessageW(combo,CB_ADDSTRING,0,(LPARAM)CategoryNames[i]); }
    Select(0); Layout(w); ShowWindow(w,SW_SHOW); UpdateWindow(w);
    MSG msg; int got;
    while((got=GetMessageW(&msg,NULL,0,0))>0) {
        if(msg.message==WM_KEYDOWN && msg.wParam==VK_RETURN && msg.hwnd==searchEdit) { Find(); continue; }
        if(msg.message==WM_KEYDOWN && msg.wParam==VK_F5) { SendMessageW(w,WM_COMMAND,ID_REFRESH,0); continue; }
        if(!IsDialogMessageW(w,&msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    }
    if(got<0) result=3;
done:
    for(int i=0;i<CAT_COUNT;++i) free(reports[i]);
    FreeLibrary(CoreModule); return result;
}
