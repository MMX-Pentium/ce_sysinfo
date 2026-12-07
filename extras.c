/*
 * ce_sysinfo extras: display, locale, audio, network and device registry.
 *
 * Every informational API is resolved at run time through Optional()/Lookup()
 * so a missing export is a report entry rather than a load-time dependency.
 * All probes are independent: one failure never stops the remaining ones.
 *
 * WinCE specifics honoured here:
 *   - GetProcAddressW takes a wide export name.
 *   - waveOut/waveIn exports are un-suffixed (waveOutGetDevCaps, ...).
 *   - IP_ADAPTER_INFO uses the 32-bit ABI (640 bytes, time32_t leases).
 *   - GetDC() must be paired with ReleaseDC(NULL, hdc).
 */

#include "sysinfo.h"
#include <mmsystem.h>
#include <winsock.h>
#include <iphlpapi.h>
#include <stddef.h>
typedef char AssertAdapter[sizeof(IP_ADAPTER_INFO)==640 && offsetof(IP_ADAPTER_INFO,LeaseObtained)==632 ? 1 : -1];
typedef char AssertWaveOut[sizeof(WAVEOUTCAPSW)==84 ? 1 : -1];
typedef char AssertWaveIn[sizeof(WAVEINCAPSW)==80 ? 1 : -1];

/* Resolve a reportable optional export. */
#define RESOLVE(type, cat, module, name) \
    ((type)(ULONG_PTR)Optional((cat), (module), (name)))
/* Resolve a fallback name without emitting a second "missing" entry. */
#define RESOLVE_QUIET(type, module, name) \
    ((type)(ULONG_PTR)Lookup((module), (name)))

#define MAX_ADAPTERS 128
#define MAX_ADAPTER_TABLE (128 * 1024)
#define MAX_AUDIO_DEVICES 16
#define MAX_REG_ENTRIES 128
#define MAX_REG_DATA 2048
#define MAX_REG_DISPLAY 1024

static const WCHAR kHexDigits[] = L"0123456789ABCDEF";

/* ------------------------------------------------------------------------- */
/* Small bounded helpers (no CRT string or sprintf dependency).               */
/* ------------------------------------------------------------------------- */

static void CopyWide(const WCHAR *src, int srcMax, WCHAR *dst, int dstCch)
{
    int i = 0;

    if (dstCch <= 0)
        return;
    if (src != NULL) {
        while (i < dstCch - 1 && i < srcMax && src[i] != 0) {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = 0;
}

/* Copy a NUL-terminated ASCII field with an explicit source bound. */
static void WidenText(const char *src, int srcMax, WCHAR *dst, int dstCch)
{
    int i = 0;

    if (dstCch <= 0)
        return;
    if (src != NULL) {
        typedef int (WINAPI *Convert)(UINT,DWORD,LPCCH,int,LPWSTR,int);
        Convert convert=(Convert)Lookup(CoreModule,L"MultiByteToWideChar");
        int bytes=0;
        while(bytes<srcMax && src[bytes]) ++bytes;
        if(convert && bytes) {
            int n=convert(CP_ACP,0,src,bytes,dst,dstCch-1);
            if(n>0) { dst[n]=0; return; }
        }
    }
    if (src != NULL) {
        while (i < dstCch - 1 && i < srcMax && src[i] != 0) {
            dst[i] = (WCHAR)(unsigned char)src[i];
            ++i;
        }
    }
    dst[i] = 0;
}

static void FormatMac(const BYTE *address, UINT length, WCHAR *out, int cch)
{
    int pos = 0;
    UINT i;

    if (cch <= 0)
        return;
    out[0] = 0;
    if (length > MAX_ADAPTER_ADDRESS_LENGTH)
        length = MAX_ADAPTER_ADDRESS_LENGTH;
    for (i = 0; i < length && pos + 3 < cch; ++i) {
        if (i != 0)
            out[pos++] = L'-';
        out[pos++] = kHexDigits[(address[i] >> 4) & 0x0F];
        out[pos++] = kHexDigits[address[i] & 0x0F];
    }
    out[pos] = 0;
}

/* Convert a signed 32-bit Unix time to "YYYY-MM-DD HH:MM:SSZ" without CRT. */
static void FormatTime32(long value, WCHAR *out, int cch)
{
    unsigned long secs, days, rem, z, era, doe, yoe, year, doy, mp, day, mon;
    unsigned long hour, minute, second;
    int n = 0;

    if (cch <= 0)
        return;
    if (cch < 21 || value <= 0) {
        CopyWide(L"n/a", 4, out, cch);
        return;
    }

    secs = (unsigned long)value;
    days = secs / 86400UL;
    rem = secs % 86400UL;
    hour = rem / 3600UL;
    minute = (rem / 60UL) % 60UL;
    second = rem % 60UL;

    /* Howard Hinnant's civil-from-days algorithm, 1970..2038 range. */
    z = days + 719468UL;
    era = z / 146097UL;
    doe = z - era * 146097UL;
    yoe = (doe - doe / 1460UL + doe / 36524UL - doe / 146096UL) / 365UL;
    year = yoe + era * 400UL;
    doy = doe - (365UL * yoe + yoe / 4UL - yoe / 100UL);
    mp = (5UL * doy + 2UL) / 153UL;
    day = doy - (153UL * mp + 2UL) / 5UL + 1UL;
    mon = (mp < 10UL) ? mp + 3UL : mp - 9UL;
    if (mon <= 2UL)
        ++year;

    out[n++] = (WCHAR)(L'0' + (year / 1000UL) % 10UL);
    out[n++] = (WCHAR)(L'0' + (year / 100UL) % 10UL);
    out[n++] = (WCHAR)(L'0' + (year / 10UL) % 10UL);
    out[n++] = (WCHAR)(L'0' + year % 10UL);
    out[n++] = L'-';
    out[n++] = (WCHAR)(L'0' + (mon / 10UL) % 10UL);
    out[n++] = (WCHAR)(L'0' + mon % 10UL);
    out[n++] = L'-';
    out[n++] = (WCHAR)(L'0' + (day / 10UL) % 10UL);
    out[n++] = (WCHAR)(L'0' + day % 10UL);
    out[n++] = L' ';
    out[n++] = (WCHAR)(L'0' + (hour / 10UL) % 10UL);
    out[n++] = (WCHAR)(L'0' + hour % 10UL);
    out[n++] = L':';
    out[n++] = (WCHAR)(L'0' + (minute / 10UL) % 10UL);
    out[n++] = (WCHAR)(L'0' + minute % 10UL);
    out[n++] = L':';
    out[n++] = (WCHAR)(L'0' + (second / 10UL) % 10UL);
    out[n++] = (WCHAR)(L'0' + second % 10UL);
    out[n++] = L'Z';
    out[n] = 0;
}

/* ------------------------------------------------------------------------- */
/* CAT_DISPLAY                                                                */
/* ------------------------------------------------------------------------- */

typedef int (WINAPI *PFN_GETDEVICECAPS)(HDC, int);
typedef HDC (WINAPI *PFN_GETDC)(HWND);
typedef int (WINAPI *PFN_RELEASEDC)(HWND, HDC);
typedef int (WINAPI *PFN_GETSYSTEMMETRICS)(int);
typedef int (WINAPI *PFN_GETKEYBOARDTYPE)(int);
typedef HKL (WINAPI *PFN_GETKEYBOARDLAYOUT)(DWORD);
typedef BOOL (WINAPI *PFN_GETKEYBOARDLAYOUTNAME)(LPWSTR);

struct DisplayMetric {
    int index;
    LPCWSTR name;
};

struct DisplayCap {
    int index;
    LPCWSTR name;
};

static void CollectDisplay(void)
{
    PFN_GETDEVICECAPS getCaps = RESOLVE(PFN_GETDEVICECAPS, CAT_DISPLAY,
                                        CoreModule, L"GetDeviceCaps");
    PFN_GETDC getDc = RESOLVE(PFN_GETDC, CAT_DISPLAY, CoreModule, L"GetDC");
    PFN_RELEASEDC releaseDc = RESOLVE(PFN_RELEASEDC, CAT_DISPLAY,
                                      CoreModule, L"ReleaseDC");
    PFN_GETSYSTEMMETRICS getMetric = RESOLVE(PFN_GETSYSTEMMETRICS, CAT_DISPLAY,
                                             CoreModule, L"GetSystemMetrics");
    PFN_GETKEYBOARDTYPE getKeyboardType = RESOLVE(PFN_GETKEYBOARDTYPE,
                                                  CAT_DISPLAY, CoreModule,
                                                  L"GetKeyboardType");
    PFN_GETKEYBOARDLAYOUT getKeyboardLayout = RESOLVE(PFN_GETKEYBOARDLAYOUT,
                                                      CAT_DISPLAY, CoreModule,
                                                      L"GetKeyboardLayout");
    PFN_GETKEYBOARDLAYOUTNAME getKeyboardLayoutName =
        RESOLVE(PFN_GETKEYBOARDLAYOUTNAME, CAT_DISPLAY, CoreModule,
                L"GetKeyboardLayoutNameW");

    static const struct DisplayCap caps[] = {
        { TECHNOLOGY, L"TECHNOLOGY" },
        { HORZRES, L"HORZRES" },
        { VERTRES, L"VERTRES" },
        { BITSPIXEL, L"BITSPIXEL" },
        { PLANES, L"PLANES" },
        { NUMCOLORS, L"NUMCOLORS" },
        { LOGPIXELSX, L"LOGPIXELSX" },
        { LOGPIXELSY, L"LOGPIXELSY" },
        { RASTERCAPS, L"RASTERCAPS" }
    };
    static const struct DisplayMetric metrics[] = {
        { SM_CXSCREEN, L"SM_CXSCREEN" },
        { SM_CYSCREEN, L"SM_CYSCREEN" },
        { SM_CXVSCROLL, L"SM_CXVSCROLL" },
        { SM_CYHSCROLL, L"SM_CYHSCROLL" },
        { SM_CYCAPTION, L"SM_CYCAPTION" },
        { SM_CXBORDER, L"SM_CXBORDER" },
        { SM_CYBORDER, L"SM_CYBORDER" },
        { SM_CXICON, L"SM_CXICON" },
        { SM_CYICON, L"SM_CYICON" },
        { SM_CXCURSOR, L"SM_CXCURSOR" },
        { SM_CYCURSOR, L"SM_CYCURSOR" },
        { SM_CXSMICON, L"SM_CXSMICON" },
        { SM_CYSMICON, L"SM_CYSMICON" },
        { SM_MOUSEPRESENT, L"SM_MOUSEPRESENT" },
        { SM_CMOUSEBUTTONS, L"SM_CMOUSEBUTTONS" },
        { SM_MOUSEWHEELPRESENT, L"SM_MOUSEWHEELPRESENT" },
        { SM_CMONITORS, L"SM_CMONITORS" }
    };
    unsigned i;
    HDC hdc;

    if (getCaps != NULL && getDc != NULL && releaseDc != NULL) {
        hdc = getDc(NULL);
        if (hdc != NULL) {
            for (i = 0; i < ARRAYSIZE(caps); ++i)
                Report(CAT_DISPLAY, L"GetDeviceCaps(%s): %d",
                       caps[i].name, getCaps(hdc, caps[i].index));
            /* The screen DC must always be released. */
            releaseDc(NULL, hdc);
        } else {
            Report(CAT_DISPLAY, L"GetDC(NULL): returned NULL");
        }
    } else if (getCaps != NULL) {
        Report(CAT_DISPLAY, L"GetDeviceCaps: no usable screen DC API");
    }

    if (getMetric != NULL) {
        for (i = 0; i < ARRAYSIZE(metrics); ++i)
            Report(CAT_DISPLAY, L"GetSystemMetrics(%s): %d",
                   metrics[i].name, getMetric(metrics[i].index));
    }

    if (getKeyboardType != NULL) {
        int kt = getKeyboardType(0);
        int kst = getKeyboardType(1);
        int kfn = getKeyboardType(2);
        Report(CAT_DISPLAY, L"GetKeyboardType: type=%d subtype=%d functionKeys=%d",
               kt, kst, kfn);
    }
    if (getKeyboardLayout != NULL) {
        HKL hkl = getKeyboardLayout(0);
        Report(CAT_DISPLAY, L"GetKeyboardLayout(0): 0x%08lX",
               (unsigned long)(ULONG_PTR)hkl);
    }
    if (getKeyboardLayoutName != NULL) {
        WCHAR name[KL_NAMELENGTH];
        name[0] = 0;
        if (getKeyboardLayoutName(name)) {
            name[ARRAYSIZE(name) - 1] = 0;
            Report(CAT_DISPLAY, L"GetKeyboardLayoutNameW: %s", name);
        } else {
            Report(CAT_DISPLAY, L"GetKeyboardLayoutNameW: failed (error %lu)",
                   (unsigned long)GetLastError());
        }
    }
}

/* ------------------------------------------------------------------------- */
/* CAT_LOCALE                                                                 */
/* ------------------------------------------------------------------------- */

typedef LCID (WINAPI *PFN_GETSYSTEMDEFAULTLCID)(void);
typedef LCID (WINAPI *PFN_GETUSERDEFAULTLCID)(void);
typedef LANGID (WINAPI *PFN_GETSYSTEMDEFAULTLANGID)(void);
typedef LANGID (WINAPI *PFN_GETUSERDEFAULTLANGID)(void);
typedef UINT (WINAPI *PFN_GETACP)(void);
typedef UINT (WINAPI *PFN_GETOEMCP)(void);
typedef BOOL (WINAPI *PFN_GETCPINFO)(UINT, LPCPINFO);
typedef int (WINAPI *PFN_GETLOCALEINFOW)(LCID, LCTYPE, LPWSTR, int);
typedef DWORD (WINAPI *PFN_GETTIMEZONEINFORMATION)(LPTIME_ZONE_INFORMATION);

struct LocaleItem {
    LCTYPE type;
    LPCWSTR name;
};

static void ReportCodePage(LPCWSTR label, UINT codePage,
                           PFN_GETCPINFO getCpInfo)
{
    CPINFO info;
    int i;
    int ranges = 0;

    Report(CAT_LOCALE, L"%s: %u", label, (unsigned)codePage);
    if (getCpInfo == NULL)
        return;

    memset(&info, 0, sizeof(info));
    if (!getCpInfo(codePage, &info)) {
        Report(CAT_LOCALE, L"%s GetCPInfo failed: %lu", label,
               (unsigned long)GetLastError());
        return;
    }

    Report(CAT_LOCALE, L"%s MaxCharSize: %u", label, (unsigned)info.MaxCharSize);
    for (i = 0; i + 1 < MAX_LEADBYTES; i += 2) {
        if (info.LeadByte[i] == 0 && info.LeadByte[i + 1] == 0)
            break;
        Report(CAT_LOCALE, L"%s LeadByte[%d]: 0x%02X-0x%02X", label,
               ranges, (unsigned)info.LeadByte[i],
               (unsigned)info.LeadByte[i + 1]);
        ++ranges;
    }
    if (ranges == 0)
        Report(CAT_LOCALE, L"%s LeadByte: none", label);
}

static void CollectLocale(void)
{
    PFN_GETSYSTEMDEFAULTLCID getSystemLcid = RESOLVE(PFN_GETSYSTEMDEFAULTLCID,
                                                     CAT_LOCALE, CoreModule,
                                                     L"GetSystemDefaultLCID");
    PFN_GETUSERDEFAULTLCID getUserLcid = RESOLVE(PFN_GETUSERDEFAULTLCID,
                                                 CAT_LOCALE, CoreModule,
                                                 L"GetUserDefaultLCID");
    PFN_GETSYSTEMDEFAULTLANGID getSystemLang = RESOLVE(PFN_GETSYSTEMDEFAULTLANGID,
                                                       CAT_LOCALE, CoreModule,
                                                       L"GetSystemDefaultLangID");
    PFN_GETUSERDEFAULTLANGID getUserLang = RESOLVE(PFN_GETUSERDEFAULTLANGID,
                                                   CAT_LOCALE, CoreModule,
                                                   L"GetUserDefaultLangID");
    PFN_GETACP getAcp = RESOLVE(PFN_GETACP, CAT_LOCALE, CoreModule, L"GetACP");
    PFN_GETOEMCP getOemCp = RESOLVE(PFN_GETOEMCP, CAT_LOCALE, CoreModule,
                                    L"GetOEMCP");
    PFN_GETCPINFO getCpInfo = RESOLVE(PFN_GETCPINFO, CAT_LOCALE, CoreModule,
                                      L"GetCPInfo");
    PFN_GETLOCALEINFOW getLocaleInfo = RESOLVE(PFN_GETLOCALEINFOW, CAT_LOCALE,
                                               CoreModule, L"GetLocaleInfoW");
    PFN_GETTIMEZONEINFORMATION getTimeZone = RESOLVE(PFN_GETTIMEZONEINFORMATION,
                                                     CAT_LOCALE, CoreModule,
                                                     L"GetTimeZoneInformation");

    static const struct LocaleItem items[] = {
        { LOCALE_SISO639LANGNAME, L"ISO639LANGNAME" },
        { LOCALE_SISO3166CTRYNAME, L"ISO3166CTRYNAME" },
        { LOCALE_SLOCALIZEDDISPLAYNAME, L"LOCALIZEDDISPLAYNAME" },
        { LOCALE_SENGCOUNTRY, L"ENGCOUNTRY" },
        { LOCALE_IDEFAULTANSICODEPAGE, L"DEFAULTANSICODEPAGE" },
        { LOCALE_IDEFAULTCODEPAGE, L"DEFAULTCODEPAGE" },
        { LOCALE_ICALENDARTYPE, L"CALENDARTYPE" },
        { LOCALE_IMEASURE, L"MEASURE" },
        { LOCALE_SDECIMAL, L"DECIMAL" },
        { LOCALE_STHOUSAND, L"THOUSAND" },
        { LOCALE_SSHORTDATE, L"SHORTDATE" },
        { LOCALE_SLONGDATE, L"LONGDATE" },
        { LOCALE_STIMEFORMAT, L"TIMEFORMAT" },
        { LOCALE_S1159, L"AM" },
        { LOCALE_S2359, L"PM" }
    };
    LCID lcid = LOCALE_SYSTEM_DEFAULT;
    unsigned i;

    if (getSystemLcid != NULL) {
        LCID value = getSystemLcid();
        Report(CAT_LOCALE, L"SystemDefaultLCID: 0x%04lX",
               (unsigned long)value);
        lcid = value;
    }
    if (getUserLcid != NULL) {
        Report(CAT_LOCALE, L"UserDefaultLCID: 0x%04lX",
               (unsigned long)getUserLcid());
    }
    if (getSystemLang != NULL) {
        Report(CAT_LOCALE, L"SystemDefaultLangID: 0x%04X",
               (unsigned)getSystemLang());
    }
    if (getUserLang != NULL) {
        Report(CAT_LOCALE, L"UserDefaultLangID: 0x%04X",
               (unsigned)getUserLang());
    }

    if (getLocaleInfo != NULL) {
        for (i = 0; i < ARRAYSIZE(items); ++i) {
            WCHAR text[128];
            int count;

            text[0] = 0;
            count = getLocaleInfo(lcid, items[i].type, text,
                                  (int)ARRAYSIZE(text));
            if (count > 0) {
                text[ARRAYSIZE(text) - 1] = 0;
                Report(CAT_LOCALE, L"LocaleInfo(%s): %s",
                       items[i].name, text);
            } else {
                Report(CAT_LOCALE, L"LocaleInfo(%s): unavailable (error %lu)",
                       items[i].name, (unsigned long)GetLastError());
            }
        }
    }

    if (getAcp != NULL)
        ReportCodePage(L"ACP", getAcp(), getCpInfo);
    if (getOemCp != NULL)
        ReportCodePage(L"OEMCP", getOemCp(), getCpInfo);

    if (getTimeZone != NULL) {
        TIME_ZONE_INFORMATION tz;
        DWORD id;

        memset(&tz, 0, sizeof(tz));
        id = getTimeZone(&tz);
        if (id == TIME_ZONE_ID_INVALID) {
            Report(CAT_LOCALE, L"GetTimeZoneInformation: failed (error %lu)",
                   (unsigned long)GetLastError());
        } else {
            WCHAR standard[33];
            WCHAR daylight[33];
            LPCWSTR idName = L"unknown";

            if (id == TIME_ZONE_ID_STANDARD)
                idName = L"standard";
            else if (id == TIME_ZONE_ID_DAYLIGHT)
                idName = L"daylight";
            CopyWide(tz.StandardName, 32, standard, ARRAYSIZE(standard));
            CopyWide(tz.DaylightName, 32, daylight, ARRAYSIZE(daylight));
            Report(CAT_LOCALE, L"TimeZone: id=%s bias=%ld minutes (UTC=local+bias)",
                   idName, (long)tz.Bias);
            Report(CAT_LOCALE,
                   L"TimeZone standard: name=\"%s\" bias=%ld rule(year/month/day-or-week)=%u/%u/%u %02u:%02u",
                   standard, (long)tz.StandardBias,
                   (unsigned)tz.StandardDate.wYear,
                   (unsigned)tz.StandardDate.wMonth,
                   (unsigned)tz.StandardDate.wDay,
                   (unsigned)tz.StandardDate.wHour,
                   (unsigned)tz.StandardDate.wMinute);
            Report(CAT_LOCALE,
                   L"TimeZone daylight: name=\"%s\" bias=%ld rule(year/month/day-or-week)=%u/%u/%u %02u:%02u",
                   daylight, (long)tz.DaylightBias,
                   (unsigned)tz.DaylightDate.wYear,
                   (unsigned)tz.DaylightDate.wMonth,
                   (unsigned)tz.DaylightDate.wDay,
                   (unsigned)tz.DaylightDate.wHour,
                   (unsigned)tz.DaylightDate.wMinute);
        }
    }
}

/* ------------------------------------------------------------------------- */
/* CAT_AUDIO                                                                  */
/* ------------------------------------------------------------------------- */

typedef UINT (WINAPI *PFN_WAVEOUTGETNUMDEVS)(void);
typedef UINT (WINAPI *PFN_WAVEINGETNUMDEVS)(void);
typedef MMRESULT (WINAPI *PFN_WAVEOUTGETDEVCAPS)(UINT_PTR, LPWAVEOUTCAPSW,
                                                 UINT);
typedef MMRESULT (WINAPI *PFN_WAVEINGETDEVCAPS)(UINT_PTR, LPWAVEINCAPSW, UINT);

static void CollectAudio(void)
{
    PFN_WAVEOUTGETNUMDEVS outCount = RESOLVE(PFN_WAVEOUTGETNUMDEVS, CAT_AUDIO,
                                             CoreModule, L"waveOutGetNumDevs");
    PFN_WAVEINGETNUMDEVS inCount = RESOLVE(PFN_WAVEINGETNUMDEVS, CAT_AUDIO,
                                           CoreModule, L"waveInGetNumDevs");
    PFN_WAVEOUTGETDEVCAPS outCaps = RESOLVE(PFN_WAVEOUTGETDEVCAPS, CAT_AUDIO,
                                            CoreModule, L"waveOutGetDevCaps");
    PFN_WAVEINGETDEVCAPS inCaps = RESOLVE(PFN_WAVEINGETDEVCAPS, CAT_AUDIO,
                                          CoreModule, L"waveInGetDevCaps");

    if (outCaps == NULL)
        outCaps = RESOLVE_QUIET(PFN_WAVEOUTGETDEVCAPS, CoreModule,
                                L"waveOutGetDevCapsW");
    if (inCaps == NULL)
        inCaps = RESOLVE_QUIET(PFN_WAVEINGETDEVCAPS, CoreModule,
                               L"waveInGetDevCapsW");

    if (outCount != NULL) {
        UINT count = outCount();
        UINT i;

        Report(CAT_AUDIO, L"waveOutGetNumDevs: %u", (unsigned)count);
        if (outCaps != NULL) {
            if (count > MAX_AUDIO_DEVICES)
                count = MAX_AUDIO_DEVICES;
            for (i = 0; i < count; ++i) {
                WAVEOUTCAPSW caps;
                MMRESULT mr;

                memset(&caps, 0, sizeof(caps));
                mr = outCaps((UINT_PTR)i, &caps, (UINT)sizeof(caps));
                if (mr != MMSYSERR_NOERROR) {
                    Report(CAT_AUDIO, L"waveOut[%u]: GetDevCaps failed rc=%u",
                           (unsigned)i, (unsigned)mr);
                    continue;
                }
                caps.szPname[ARRAYSIZE(caps.szPname) - 1] = 0;
                Report(CAT_AUDIO,
                       L"waveOut[%u]: name=\"%s\" mid=%u pid=%u version=0x%08lX formats=0x%08lX channels=%u support=0x%08lX",
                       (unsigned)i, caps.szPname,
                       (unsigned)caps.wMid, (unsigned)caps.wPid,
                       (unsigned long)caps.vDriverVersion,
                       (unsigned long)caps.dwFormats,
                       (unsigned)caps.wChannels,
                       (unsigned long)caps.dwSupport);
            }
        }
    }

    if (inCount != NULL) {
        UINT count = inCount();
        UINT i;

        Report(CAT_AUDIO, L"waveInGetNumDevs: %u", (unsigned)count);
        if (inCaps != NULL) {
            if (count > MAX_AUDIO_DEVICES)
                count = MAX_AUDIO_DEVICES;
            for (i = 0; i < count; ++i) {
                WAVEINCAPSW caps;
                MMRESULT mr;

                memset(&caps, 0, sizeof(caps));
                mr = inCaps((UINT_PTR)i, &caps, (UINT)sizeof(caps));
                if (mr != MMSYSERR_NOERROR) {
                    Report(CAT_AUDIO, L"waveIn[%u]: GetDevCaps failed rc=%u",
                           (unsigned)i, (unsigned)mr);
                    continue;
                }
                caps.szPname[ARRAYSIZE(caps.szPname) - 1] = 0;
                Report(CAT_AUDIO,
                       L"waveIn[%u]: name=\"%s\" mid=%u pid=%u version=0x%08lX formats=0x%08lX channels=%u",
                       (unsigned)i, caps.szPname,
                       (unsigned)caps.wMid, (unsigned)caps.wPid,
                       (unsigned long)caps.vDriverVersion,
                       (unsigned long)caps.dwFormats,
                       (unsigned)caps.wChannels);
            }
        }
    }
}

/* ------------------------------------------------------------------------- */
/* CAT_NETWORK                                                                */
/* ------------------------------------------------------------------------- */

typedef DWORD (WINAPI *PFN_GETADAPTERSINFO)(PIP_ADAPTER_INFO, PULONG);
typedef int (WINAPI *PFN_WSASTARTUP)(WORD, LPWSADATA);
typedef int (WINAPI *PFN_WSACLEANUP)(void);
typedef int (WINAPI *PFN_GETHOSTNAME)(char *, int);
typedef int (WINAPI *PFN_WSAGETLASTERROR)(void);

static BYTE s_adapterTable[MAX_ADAPTER_TABLE] __attribute__((aligned(8)));

static int PointerInBuffer(const void *pointer, ULONG_PTR base, ULONG used,
                           ULONG size)
{
    ULONG_PTR value = (ULONG_PTR)pointer;
    ULONG offset;

    if (value < base)
        return 0;
    if (value - base > used)
        return 0;
    offset = (ULONG)(value - base);
    return used - offset >= size;
}

static LPCWSTR AdapterTypeName(UINT type)
{
    switch (type) {
    case 6:  return L"ethernet";
    case 9:  return L"token-ring";
    case 15: return L"fddi";
    case 23: return L"ppp";
    case 24: return L"loopback";
    case 28: return L"slip";
    default: return L"other";
    }
}

static int ReportAddressList(LPCWSTR label, const IP_ADDR_STRING *first,
                             ULONG_PTR base, ULONG used)
{
    const IP_ADDR_STRING *node = first;
    int i;
    int shown = 0;

    for (i = 0; i < 8 && node != NULL; ++i) {
        WCHAR ip[sizeof(node->IpAddress.String)];
        WCHAR mask[sizeof(node->IpMask.String)];

        if (!PointerInBuffer(node, base, used, (ULONG)sizeof(*node)))
            break;
        WidenText(node->IpAddress.String,
                  (int)sizeof(node->IpAddress.String),
                  ip, (int)ARRAYSIZE(ip));
        WidenText(node->IpMask.String, (int)sizeof(node->IpMask.String),
                  mask, (int)ARRAYSIZE(mask));
        if (ip[0] != 0 || mask[0] != 0) {
            Report(CAT_NETWORK, L"  %s[%d]: address=%s mask=%s",
                   label, i, ip, mask);
            ++shown;
        }
        if (node->Next == NULL)
            break;
        if (!PointerInBuffer(node->Next, base, used,
                             (ULONG)sizeof(IP_ADDR_STRING)))
            break;
        node = node->Next;
    }
    return shown;
}

static void ReportAdapters(PFN_GETADAPTERSINFO getAdapters)
{
    ULONG size = 16 * 1024;
    ULONG used = 0;
    DWORD result = ERROR_GEN_FAILURE;
    int attempt;

    for (attempt = 0; attempt < 4; ++attempt) {
        ULONG capacity;

        if (size > MAX_ADAPTER_TABLE)
            size = MAX_ADAPTER_TABLE;
        capacity = size;
        result = getAdapters((PIP_ADAPTER_INFO)(void *)s_adapterTable, &size);
        if (result == ERROR_SUCCESS) {
            used = size;
            if (used > MAX_ADAPTER_TABLE)
                used = MAX_ADAPTER_TABLE;
            break;
        }
        if (result != ERROR_BUFFER_OVERFLOW)
            break;
        if (size <= capacity)
            size = capacity * 2;
        if (size > MAX_ADAPTER_TABLE && capacity == MAX_ADAPTER_TABLE)
            break;
        if (size > MAX_ADAPTER_TABLE)
            size = MAX_ADAPTER_TABLE;
        if (size == capacity)
            break;
    }

    if (result != ERROR_SUCCESS) {
        if (result == ERROR_BUFFER_OVERFLOW)
            Report(CAT_NETWORK,
                   L"GetAdaptersInfo: buffer overflow, required %lu bytes (limit %lu)",
                   (unsigned long)size, (unsigned long)MAX_ADAPTER_TABLE);
        else
            Report(CAT_NETWORK, L"GetAdaptersInfo: failed rc=%lu",
                   (unsigned long)result);
        return;
    }

    ReportBytes(CAT_NETWORK, L"Adapter table", (ULONGLONG)used);

    {
        ULONG_PTR base = (ULONG_PTR)(void *)s_adapterTable;
        ULONG_PTR offset = 0;
        DWORD index = 0;

        while (index < MAX_ADAPTERS &&
               offset + sizeof(IP_ADAPTER_INFO) <= used) {
            PIP_ADAPTER_INFO adapter =
                (PIP_ADAPTER_INFO)(void *)(base + offset);
            WCHAR name[sizeof(adapter->AdapterName)];
            WCHAR description[sizeof(adapter->Description)];
            WCHAR mac[3 * MAX_ADAPTER_ADDRESS_LENGTH];
            WCHAR lease[32];
            UINT addressLength;

            WidenText(adapter->AdapterName, (int)sizeof(adapter->AdapterName),
                      name, (int)ARRAYSIZE(name));
            WidenText(adapter->Description, (int)sizeof(adapter->Description),
                      description, (int)ARRAYSIZE(description));
            addressLength = adapter->AddressLength;
            if (addressLength > MAX_ADAPTER_ADDRESS_LENGTH)
                addressLength = MAX_ADAPTER_ADDRESS_LENGTH;
            FormatMac(adapter->Address, addressLength, mac,
                      (int)ARRAYSIZE(mac));

            Report(CAT_NETWORK,
                   L"Adapter[%lu]: name=\"%s\" description=\"%s\"",
                   (unsigned long)index, name, description);
            Report(CAT_NETWORK,
                   L"  type=%u (%s) index=%lu combo=%lu dhcp=%u mac(%u)=%s",
                   (unsigned)adapter->Type,
                   AdapterTypeName(adapter->Type),
                   (unsigned long)adapter->Index,
                   (unsigned long)adapter->ComboIndex,
                   (unsigned)adapter->DhcpEnabled,
                   (unsigned)addressLength, mac);

            if (adapter->CurrentIpAddress != NULL &&
                PointerInBuffer(adapter->CurrentIpAddress, base, used,
                                (ULONG)sizeof(IP_ADDR_STRING))) {
                WCHAR current[sizeof(adapter->CurrentIpAddress->IpAddress.String)];

                WidenText(adapter->CurrentIpAddress->IpAddress.String,
                          (int)sizeof(adapter->CurrentIpAddress->IpAddress.String),
                          current, (int)ARRAYSIZE(current));
                Report(CAT_NETWORK, L"  current address: %s", current);
            }

            if (ReportAddressList(L"IP", &adapter->IpAddressList, base,
                                  used) == 0)
                Report(CAT_NETWORK, L"  IP: none");
            if (ReportAddressList(L"gateway", &adapter->GatewayList, base,
                                  used) == 0)
                Report(CAT_NETWORK, L"  gateway: none");
            if (ReportAddressList(L"dhcp-server", &adapter->DhcpServer, base,
                                  used) == 0)
                Report(CAT_NETWORK, L"  dhcp-server: none");
            if (adapter->HaveWins) {
                if (ReportAddressList(L"wins-primary",
                                      &adapter->PrimaryWinsServer, base,
                                      used) == 0)
                    Report(CAT_NETWORK, L"  wins-primary: none");
                if (ReportAddressList(L"wins-secondary",
                                      &adapter->SecondaryWinsServer, base,
                                      used) == 0)
                    Report(CAT_NETWORK, L"  wins-secondary: none");
            }

            FormatTime32((long)adapter->LeaseObtained, lease,
                         (int)ARRAYSIZE(lease));
            Report(CAT_NETWORK, L"  lease obtained: %s (%ld)", lease,
                   (long)adapter->LeaseObtained);
            FormatTime32((long)adapter->LeaseExpires, lease,
                         (int)ARRAYSIZE(lease));
            Report(CAT_NETWORK, L"  lease expires: %s (%ld)", lease,
                   (long)adapter->LeaseExpires);

            ++index;
            if (index == MAX_ADAPTERS && adapter->Next != NULL) {
                Report(CAT_NETWORK, L"Adapter table: limit %d reached",
                       MAX_ADAPTERS);
                break;
            }
            if (adapter->Next == NULL)
                break;
            {
                ULONG_PTR next = (ULONG_PTR)(void *)adapter->Next;
                ULONG_PTR nextOffset;

                if (next < base)
                    break;
                nextOffset = next - base;
                if (nextOffset == offset || nextOffset > used)
                    break;
                offset = nextOffset;
            }
        }

        if (index == 0)
            Report(CAT_NETWORK, L"GetAdaptersInfo: no adapters");
    }
}

static void ReportSocketAddresses(HMODULE module, PFN_WSAGETLASTERROR getError)
{
    typedef SOCKET (WINAPI *NewSocket)(int,int,int);
    typedef int (WINAPI *CloseSocket)(SOCKET);
    typedef int (WINAPI *Ioctl)(SOCKET,DWORD,LPVOID,DWORD,LPVOID,DWORD,LPDWORD,LPVOID,LPVOID);
    typedef struct { struct sockaddr *address; int length; } Address;
    NewSocket create=(NewSocket)Optional(CAT_NETWORK,module,L"socket");
    CloseSocket close=(CloseSocket)Optional(CAT_NETWORK,module,L"closesocket");
    Ioctl query=(Ioctl)Optional(CAT_NETWORK,module,L"WSAIoctl");
    if(!create || !close || !query) return;
    SOCKET sock=create(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    if(sock==INVALID_SOCKET) {
        Report(CAT_NETWORK,L"socket: error %d",getError?getError():0); return;
    }
    DWORD bytes=0;
    /* SIO_ADDRESS_LIST_QUERY retrieves local addresses without network traffic.
     * Reuse the completed adapter report's buffer; collectors run sequentially. */
    memset(s_adapterTable,0,sizeof(s_adapterTable));
    int result=query(sock,0x48000016u,NULL,0,s_adapterTable,sizeof(s_adapterTable),&bytes,NULL,NULL);
    if(result==0 && bytes>=sizeof(int) && bytes<=sizeof(s_adapterTable)) {
        int count=*(int*)s_adapterTable;
        Address *list=(Address*)(s_adapterTable+sizeof(int));
        DWORD available=(bytes-sizeof(int))/sizeof(Address);
        Report(CAT_NETWORK,L"SIO_ADDRESS_LIST_QUERY: %d local addresses",count);
        for(int i=0;i<count && i<MAX_ADAPTERS && (DWORD)i<available;++i) {
            if(list[i].length<(int)sizeof(struct sockaddr_in) ||
               !PointerInBuffer(list[i].address,(ULONG_PTR)s_adapterTable,bytes,sizeof(struct sockaddr_in))) continue;
            const struct sockaddr_in *address=(const struct sockaddr_in*)list[i].address;
            if(address->sin_family==AF_INET) {
                const BYTE *ip=(const BYTE*)&address->sin_addr;
                Report(CAT_NETWORK,L"  IPv4[%d]: %u.%u.%u.%u",i,ip[0],ip[1],ip[2],ip[3]);
            }
        }
    } else Report(CAT_NETWORK,L"SIO_ADDRESS_LIST_QUERY: unavailable (rc=%d error=%d)",result,getError?getError():0);
    close(sock);
}

static void CollectWinsock(void)
{
    HMODULE module;
    LPCWSTR moduleName = L"ws2.dll";

    module = LoadLibraryW(L"ws2.dll");
    if (module == NULL) {
        moduleName = L"winsock.dll";
        module = LoadLibraryW(L"winsock.dll");
    }
    if (module == NULL) {
        Failure(CAT_NETWORK, L"LoadLibraryW(ws2.dll/winsock.dll)",
                GetLastError());
        return;
    }

    Report(CAT_NETWORK, L"Winsock module: %s", moduleName);

    {
        PFN_WSASTARTUP start = RESOLVE(PFN_WSASTARTUP, CAT_NETWORK, module,
                                       L"WSAStartup");
        PFN_WSACLEANUP cleanup = RESOLVE(PFN_WSACLEANUP, CAT_NETWORK, module,
                                         L"WSACleanup");
        PFN_GETHOSTNAME getHostName = RESOLVE(PFN_GETHOSTNAME, CAT_NETWORK,
                                              module, L"gethostname");
        PFN_WSAGETLASTERROR getLastError = RESOLVE_QUIET(PFN_WSAGETLASTERROR,
                                                         module,
                                                         L"WSAGetLastError");
        WSADATA data;
        WORD requested = MAKEWORD(2, 2);
        int result = SOCKET_ERROR;
        int started = 0;

        if (start != NULL && cleanup != NULL) {
            memset(&data, 0, sizeof(data));
            result = start(requested, &data);
            if (result != 0) {
                requested = MAKEWORD(1, 1);
                memset(&data, 0, sizeof(data));
                result = start(requested, &data);
            }
            started = (result == 0);
            Report(CAT_NETWORK,
                   L"WSAStartup: request=0x%04X rc=%d version=0x%04X",
                   (unsigned)requested, result, (unsigned)data.wVersion);
        }

        if (started) {
            ReportSocketAddresses(module,getLastError);
            if (getHostName != NULL) {
                char hostName[256];

                memset(hostName, 0, sizeof(hostName));
                result = getHostName(hostName, (int)sizeof(hostName));
                if (result == 0) {
                    WCHAR text[ARRAYSIZE(hostName)];

                    hostName[ARRAYSIZE(hostName) - 1] = 0;
                    WidenText(hostName, (int)sizeof(hostName), text,
                              (int)ARRAYSIZE(text));
                    Report(CAT_NETWORK, L"gethostname: %s", text);
                } else {
                    int error = (getLastError != NULL) ? getLastError() : 0;

                    Report(CAT_NETWORK, L"gethostname: failed rc=%d error=%d",
                           result, error);
                }
            }
            if (cleanup != NULL)
                cleanup();
        }
    }

    FreeLibrary(module);
}

static void CollectNetwork(void)
{
    HMODULE module = LoadLibraryW(L"iphlpapi.dll");

    if (module == NULL) {
        Failure(CAT_NETWORK, L"LoadLibraryW(iphlpapi.dll)", GetLastError());
    } else {
        PFN_GETADAPTERSINFO getAdapters = RESOLVE(PFN_GETADAPTERSINFO,
                                                  CAT_NETWORK, module,
                                                  L"GetAdaptersInfo");

        if (getAdapters == NULL)
            getAdapters = RESOLVE_QUIET(PFN_GETADAPTERSINFO, module,
                                        L"GetAdaptersInfo@8");
        if (getAdapters != NULL)
            ReportAdapters(getAdapters);
        FreeLibrary(module);
    }

    CollectWinsock();
}

/* ------------------------------------------------------------------------- */
/* CAT_DEVICES                                                                */
/* ------------------------------------------------------------------------- */

typedef LONG (WINAPI *PFN_REGOPENKEYEXW)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LONG (WINAPI *PFN_REGCLOSEKEY)(HKEY);
typedef LONG (WINAPI *PFN_REGENUMKEYEXW)(HKEY, DWORD, LPWSTR, LPDWORD,
                                         LPDWORD, LPWSTR, LPDWORD, PFILETIME);
typedef LONG (WINAPI *PFN_REGENUMVALUEW)(HKEY, DWORD, LPWSTR, LPDWORD,
                                         LPDWORD, LPDWORD, LPBYTE, LPDWORD);

static WCHAR s_regName[256];
static WCHAR s_regValueName[256];
static BYTE s_regData[MAX_REG_DATA + sizeof(WCHAR)]
    __attribute__((aligned(8)));

static LPCWSTR RegTypeName(DWORD type)
{
    switch (type) {
    case REG_NONE:        return L"REG_NONE";
    case REG_SZ:          return L"REG_SZ";
    case REG_EXPAND_SZ:   return L"REG_EXPAND_SZ";
    case REG_BINARY:      return L"REG_BINARY";
    case REG_DWORD:       return L"REG_DWORD";
    case REG_MULTI_SZ:    return L"REG_MULTI_SZ";
    default:              return L"other";
    }
}

static void ReportRegString(const BYTE *data)
{
    WCHAR *text = (WCHAR *)data;

    text[MAX_REG_DISPLAY] = 0;
    Report(CAT_DEVICES, L"    \"%s\"", text);
}

static void ReportRegMultiString(const BYTE *data, DWORD byteCount)
{
    const WCHAR *text = (const WCHAR *)data;
    DWORD count = byteCount / sizeof(WCHAR);
    DWORD offset = 0;
    int item = 0;

    while (offset < count && item < 16) {
        DWORD length = 0;
        WCHAR entry[129];
        DWORD copy;
        DWORD i;

        while (offset + length < count && text[offset + length] != 0)
            ++length;
        if (length == 0)
            break;
        copy = (length > 128) ? 128 : length;
        for (i = 0; i < copy; ++i)
            entry[i] = text[offset + i];
        entry[copy] = 0;
        Report(CAT_DEVICES, L"    [%d] %s%s", item, entry,
               (length > 128) ? L"..." : L"");
        offset += length + 1;
        ++item;
    }
    if (item == 0)
        Report(CAT_DEVICES, L"    (empty)");
}

static void ReportRegBinary(const BYTE *data, DWORD byteCount)
{
    WCHAR hex[2 * 64 + 1];
    DWORD shown = (byteCount > 64) ? 64 : byteCount;
    DWORD i;
    int pos = 0;

    for (i = 0; i < shown; ++i) {
        hex[pos++] = kHexDigits[(data[i] >> 4) & 0x0F];
        hex[pos++] = kHexDigits[data[i] & 0x0F];
    }
    hex[pos] = 0;
    Report(CAT_DEVICES, L"    %s%s", hex,
           (byteCount > 64) ? L"..." : L"");
}

static void ReportRegValue(DWORD type, const BYTE *data, DWORD byteCount)
{
    switch (type) {
    case REG_SZ:
    case REG_EXPAND_SZ:
        if (byteCount >= sizeof(WCHAR)) {
            DWORD chars = byteCount / sizeof(WCHAR);
            WCHAR *text = (WCHAR *)data;

            if (chars > MAX_REG_DISPLAY)
                chars = MAX_REG_DISPLAY;
            text[chars] = 0;
            ReportRegString(data);
        } else {
            Report(CAT_DEVICES, L"    (empty)");
        }
        break;

    case REG_DWORD:
        if (byteCount >= sizeof(DWORD)) {
            DWORD value = (DWORD)data[0] |
                          ((DWORD)data[1] << 8) |
                          ((DWORD)data[2] << 16) |
                          ((DWORD)data[3] << 24);

            Report(CAT_DEVICES, L"    0x%08lX (%lu)",
                   (unsigned long)value, (unsigned long)value);
        } else {
            Report(CAT_DEVICES, L"    (short DWORD, %lu bytes)",
                   (unsigned long)byteCount);
        }
        break;

    case REG_MULTI_SZ:
        ReportRegMultiString(data, byteCount);
        break;

    case REG_BINARY:
        ReportRegBinary(data, byteCount);
        break;

    default:
        Report(CAT_DEVICES, L"    (unformatted, %lu bytes)",
               (unsigned long)byteCount);
        break;
    }
}

static void ReportRegistryValues(HKEY key, PFN_REGENUMVALUEW enumerate)
{
    if (!enumerate) return;
    DWORD index;
    for (index = 0; index < MAX_REG_ENTRIES; ++index) {
        DWORD nameChars = ARRAYSIZE(s_regValueName), dataBytes = MAX_REG_DATA, type = REG_NONE;
        memset(s_regValueName, 0, sizeof(s_regValueName));
        memset(s_regData, 0, sizeof(s_regData));
        LONG result = enumerate(key, index, s_regValueName, &nameChars, NULL,
                                &type, s_regData, &dataBytes);
        s_regValueName[ARRAYSIZE(s_regValueName)-1] = 0;
        if (result == ERROR_NO_MORE_ITEMS) break;
        if (result == ERROR_MORE_DATA) {
            Report(CAT_DEVICES, L"  value[%lu] %.255s: omitted (name=%lu chars, data=%lu bytes)",
                   index, s_regValueName, nameChars, dataBytes);
            continue;
        }
        if (result != ERROR_SUCCESS) {
            Failure(CAT_DEVICES, L"RegEnumValueW", result); break;
        }
        Report(CAT_DEVICES, L"  %s (%s, %lu bytes):", s_regValueName[0] ? s_regValueName : L"(Default)", RegTypeName(type), dataBytes);
        if (dataBytes > MAX_REG_DATA) dataBytes = MAX_REG_DATA;
        ReportRegValue(type, s_regData, dataBytes);
    }
    if (!index) Report(CAT_DEVICES, L"  values: none");
    if (index == MAX_REG_ENTRIES) Report(CAT_DEVICES, L"  values: limit %d reached", MAX_REG_ENTRIES);
}

static void CollectDevices(void)
{
    PFN_REGOPENKEYEXW regOpen = RESOLVE(PFN_REGOPENKEYEXW, CAT_DEVICES, CoreModule, L"RegOpenKeyExW");
    PFN_REGCLOSEKEY regClose = RESOLVE(PFN_REGCLOSEKEY, CAT_DEVICES, CoreModule, L"RegCloseKey");
    PFN_REGENUMKEYEXW regEnumKey = RESOLVE(PFN_REGENUMKEYEXW, CAT_DEVICES, CoreModule, L"RegEnumKeyExW");
    PFN_REGENUMVALUEW regEnumValue = RESOLVE(PFN_REGENUMVALUEW, CAT_DEVICES, CoreModule, L"RegEnumValueW");
    static LPCWSTR const keys[] = { L"Ident", L"Platform", L"System\\Versions", L"Drivers\\Active", L"Init" };
    if (!regOpen || !regClose) return;
    for (unsigned k = 0; k < ARRAYSIZE(keys); ++k) {
        HKEY key = NULL;
        Report(CAT_DEVICES, L"HKLM\\%s:", keys[k]);
        LONG result = regOpen(HKEY_LOCAL_MACHINE, keys[k], 0, KEY_READ, &key);
        if (result != ERROR_SUCCESS) { Failure(CAT_DEVICES, keys[k], result); continue; }
        ReportRegistryValues(key, regEnumValue);
        if (regEnumKey) {
            DWORD index;
            for (index = 0; index < MAX_REG_ENTRIES; ++index) {
                DWORD nameChars = ARRAYSIZE(s_regName);
                memset(s_regName, 0, sizeof(s_regName));
                result = regEnumKey(key, index, s_regName, &nameChars, NULL, NULL, NULL, NULL);
                s_regName[ARRAYSIZE(s_regName)-1] = 0;
                if (result == ERROR_NO_MORE_ITEMS) break;
                if (result != ERROR_SUCCESS) {
                    Failure(CAT_DEVICES, L"RegEnumKeyExW", result);
                    if (result == ERROR_MORE_DATA) continue;
                    break;
                }
                Report(CAT_DEVICES, L"  subkey[%lu]: %s", index, s_regName);
                if (k == 3 && regEnumValue) { /* Read each active driver's Name/Key/etc. */
                    HKEY child = NULL;
                    result = regOpen(key, s_regName, 0, KEY_READ, &child);
                    if (result == ERROR_SUCCESS) { ReportRegistryValues(child, regEnumValue); regClose(child); }
                    else Failure(CAT_DEVICES, s_regName, result);
                }
            }
            if (index == MAX_REG_ENTRIES) Report(CAT_DEVICES, L"  subkeys: limit %d reached", MAX_REG_ENTRIES);
        }
        regClose(key);
    }
}

/* ------------------------------------------------------------------------- */
/* Entry point                                                                */
/* ------------------------------------------------------------------------- */

void CollectExtras(void)
{
    CollectDisplay();
    CollectLocale();
    CollectAudio();
    CollectNetwork();
    CollectDevices();
}
