/*
 * Shared by NT4Style.exe (nt4style.c) and PreBoot-2000-XP.exe (nt4patch.c): minimal Win32
 * declarations (no SDK/CRT), console and file helpers, Windows File Protection handling
 * and boot.ini editing. Everything is static; include once per program.
 */
typedef unsigned char  BYTE;
typedef unsigned short WORD;
typedef unsigned long  DWORD;
typedef int            BOOL;
typedef void          *HANDLE;
typedef char           CHAR;
#define WINAPI __stdcall
#define TRUE  1
#define FALSE 0
#define INVALID_HANDLE_VALUE ((HANDLE)(long)-1)
#define INVALID_FILE_ATTRIBUTES ((DWORD)-1)
#define STD_INPUT_HANDLE  ((DWORD)-10)
#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define GENERIC_READ  0x80000000
#define GENERIC_WRITE 0x40000000
#define FILE_SHARE_READ   1
#define FILE_SHARE_WRITE  2
#define FILE_SHARE_DELETE 4
#define CREATE_ALWAYS 2
#define OPEN_EXISTING 3
#define FILE_ATTRIBUTE_NORMAL    0x80
#define FILE_ATTRIBUTE_DIRECTORY 0x10
#define MOVEFILE_REPLACE_EXISTING   1
#define MOVEFILE_DELAY_UNTIL_REBOOT 4
#define MEM_COMMIT  0x1000
#define MEM_RESERVE 0x2000
#define PAGE_READWRITE 4

typedef struct {
    DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId;
    CHAR  szCSDVersion[128];
} OSVERSIONINFOA;

#define IMP __declspec(dllimport)
IMP BOOL   WINAPI CloseHandle(HANDLE);
IMP BOOL   WINAPI CopyFileA(const CHAR *, const CHAR *, BOOL);
IMP BOOL   WINAPI CreateDirectoryA(const CHAR *, void *);
IMP HANDLE WINAPI CreateFileA(const CHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
IMP BOOL   WINAPI DeleteFileA(const CHAR *);
IMP void   WINAPI ExitProcess(DWORD);
IMP CHAR  *WINAPI GetCommandLineA(void);
IMP DWORD  WINAPI GetEnvironmentVariableA(const CHAR *, CHAR *, DWORD);
IMP DWORD  WINAPI GetFileAttributesA(const CHAR *);
IMP DWORD  WINAPI GetFileSize(HANDLE, DWORD *);
IMP DWORD  WINAPI GetLastError(void);
IMP HANDLE WINAPI GetStdHandle(DWORD);
IMP BOOL   WINAPI GetVersionExA(OSVERSIONINFOA *);
IMP DWORD  WINAPI GetWindowsDirectoryA(CHAR *, DWORD);
IMP void  *WINAPI GetProcAddress(HANDLE, const CHAR *);
IMP HANDLE WINAPI LoadLibraryA(const CHAR *);
IMP BOOL   WINAPI MoveFileExA(const CHAR *, const CHAR *, DWORD);
IMP BOOL   WINAPI ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
IMP BOOL   WINAPI SetFileAttributesA(const CHAR *, DWORD);
#ifdef _WIN64
IMP void  *WINAPI VirtualAlloc(void *, unsigned long long, DWORD, DWORD);
#else
IMP void  *WINAPI VirtualAlloc(void *, DWORD, DWORD, DWORD);
#endif
IMP BOOL   WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);

void *memset(void *d, int c, unsigned n) { BYTE *p = d; while (n--) *p++ = (BYTE)c; return d; }
void *memcpy(void *d, const void *s, unsigned n) { BYTE *p = d; const BYTE *q = s; while (n--) *p++ = *q++; return d; }

/* ------------------------------------------------------------------ helpers */

static BOOL Interactive, AssumeYes, Force;
static CHAR WinDir[260], SysDir[300], CacheDir[300], BackupDir[300], BootIni[300];
static BOOL HaveCache;

static unsigned Len(const CHAR *s) { unsigned n = 0; while (s[n]) n++; return n; }
static CHAR Lower(CHAR c) { return (c >= 'A' && c <= 'Z') ? (CHAR)(c + 32) : c; }
static BOOL StartsWithI(const CHAR *s, const CHAR *p) { while (*p) if (Lower(*s++) != Lower(*p++)) return FALSE; return TRUE; }
static BOOL EqualNI(const CHAR *a, const CHAR *b, unsigned n) { while (n--) if (Lower(*a++) != Lower(*b++)) return FALSE; return TRUE; }
static void Cat(CHAR *d, const CHAR *s) { d += Len(d); while ((*d++ = *s++)) ; }
static void Path(CHAR *d, const CHAR *a, const CHAR *b) { d[0] = 0; Cat(d, a); Cat(d, "\\"); Cat(d, b); }

static void Print(const CHAR *s)
{
    DWORD w;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, Len(s), &w, 0);
}

static void PrintHex(DWORD v)
{
    CHAR b[11]; int i;
    b[0] = '0'; b[1] = 'x'; b[10] = 0;
    for (i = 9; i >= 2; i--, v >>= 4) b[i] = "0123456789ABCDEF"[v & 15];
    Print(b);
}

static CHAR ReadKey(void)
{
    CHAR b[64]; DWORD r = 0;
    if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), b, sizeof(b), &r, 0) || !r) return 0;
    return Lower(b[0]);
}

/* TRUE if the user types the word YES (any case) and presses Enter. */
static BOOL TypedYes(void)
{
    CHAR b[64]; DWORD r = 0, i = 0, n;
    if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), b, sizeof(b) - 1, &r, 0)) return FALSE;
    while (i < r && (b[i] == ' ' || b[i] == '\t')) i++;
    n = r;
    while (n > i && (b[n - 1] == '\r' || b[n - 1] == '\n' || b[n - 1] == ' ' || b[n - 1] == '\t')) n--;
    return n - i == 3 && EqualNI(b + i, "yes", 3);
}

static DWORD Crc32(const BYTE *p, DWORD n)
{
    DWORD c = 0xFFFFFFFF; int k;
    while (n--) { c ^= *p++; for (k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320 & (0 - (c & 1))); }
    return ~c;
}

static void *Alloc(DWORD n) { return VirtualAlloc(0, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); }

static BYTE *ReadAll(const CHAR *path, DWORD *size)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0, OPEN_EXISTING, 0, 0);
    BYTE *buf; DWORD r;
    if (h == INVALID_HANDLE_VALUE) return 0;
    *size = GetFileSize(h, 0);
    buf = Alloc(*size + 1024);
    if (!buf || !ReadFile(h, buf, *size, &r, 0) || r != *size) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return buf;
}

static BOOL WriteAll(const CHAR *path, const void *data, DWORD size)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD w; BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ok = WriteFile(h, data, size, &w, 0) && w == size;
    CloseHandle(h);
    return ok;
}

static BOOL Exists(const CHAR *p) { return GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES; }

static void Fail(const CHAR *what, const CHAR *path)
{
    Print("  ERROR: "); Print(what); Print(" "); Print(path);
    Print(" (error "); PrintHex(GetLastError()); Print(")\r\n");
}

/*
 * ntoskrnl.exe and bootvid.dll are loaded by ntldr, so they must already be on disk at the
 * next boot: a delayed rename (applied later in that boot) would only take effect one
 * restart after. So change them now, asking Windows File Protection to ignore each file
 * for a minute via sfc_os.dll ordinal 5 (SfcFileException), and only fall back to a
 * delayed rename if that is not possible.
 */
typedef DWORD (WINAPI *SFC_FILE_EXCEPTION)(DWORD, const WORD *, DWORD);
static SFC_FILE_EXCEPTION SfcFileException;
static BOOL NeedSecondRestart;

static void InitSfc(void)
{
    HANDLE h = LoadLibraryA("sfc_os.dll");          /* XP */
    if (!h) h = LoadLibraryA("sfc.dll");            /* Windows 2000: same function, same ordinal */
    if (h) SfcFileException = (SFC_FILE_EXCEPTION)GetProcAddress(h, (const CHAR *)5);
}

static BOOL SuspendWfp(const CHAR *path)
{
    WORD w[300]; unsigned i;
    if (!SfcFileException) return FALSE;
    for (i = 0; path[i] && i < 299; i++) w[i] = (BYTE)path[i];
    w[i] = 0;
    return SfcFileException(0, w, (DWORD)-1) == 0;
}

/* Write <data> as <dir>\<name> (via a staged <name>.nt4 next to it). */
static BOOL StageReplace(const CHAR *dir, const CHAR *name, const void *data, DWORD size)
{
    CHAR target[300], staged[300];
    Path(target, dir, name);
    Path(staged, dir, name); staged[Len(staged) - 3] = 0; Cat(staged, "nt4");   /* foo.exe -> foo.nt4 */
    if (!WriteAll(staged, data, size)) { Fail("could not write", staged); return FALSE; }
    /* WFP only guards system32 itself; its dllcache needs no exception. */
    if ((dir == CacheDir || SuspendWfp(target)) && MoveFileExA(staged, target, MOVEFILE_REPLACE_EXISTING)) {
        Print("  replaced "); Print(target); Print("\r\n");
        return TRUE;
    }
    if (!MoveFileExA(staged, target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT)) {
        Fail("could not schedule replacement of", target); return FALSE;
    }
    Print("  "); Print(target); Print(" will be replaced during the next restart\r\n");
    if (dir == SysDir) NeedSecondRestart = TRUE;   /* only what ntldr loads matters at boot */
    return TRUE;
}

static void PrintRestart(const CHAR *what)
{
    Print("\r\nDone. Restart Windows to finish "); Print(what); Print(".\r\n");
    if (NeedSecondRestart)
        Print("Some files could only be scheduled, so restart a second time for every change to show.\r\n");
}

/* ------------------------------------------------------------------ paths */

static void InitPaths(void)
{
    CHAR drive[16];
    GetWindowsDirectoryA(WinDir, sizeof(WinDir));
    Path(SysDir, WinDir, "system32");
    Path(CacheDir, SysDir, "dllcache");
    Path(BackupDir, WinDir, "NT4Style");
    { DWORD a = GetFileAttributesA(CacheDir); HaveCache = a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); }
    if (!GetEnvironmentVariableA("SystemDrive", drive, sizeof(drive))) { drive[0] = 'C'; drive[1] = ':'; drive[2] = 0; }
    Path(BootIni, drive, "boot.ini");
}

/* ------------------------------------------------------------------ boot.ini */

static void TrimSpaces(const CHAR **s, const CHAR *e) { while (*s < e && (**s == ' ' || **s == '\t')) (*s)++; }

static const CHAR *NextLine(const CHAR *p, const CHAR *end)
{
    while (p < end && *p != '\n') p++;
    return p < end ? p + 1 : p;
}

/*
 * Edit the default [operating systems] entry: always add /sos (the NT boot banner); with
 * forceNonPae also force the non-PAE kernel (ntoskrnl.exe) by replacing /noexecute=...
 * and /PAE with /execute, otherwise ntldr may load ntkrnlpa.exe instead.
 */
static BOOL EditBootIni(BOOL forceNonPae)
{
    DWORD size, attr;
    BYTE *in = ReadAll(BootIni, &size);
    CHAR *out, def[260] = {0};
    const CHAR *p, *end, *line, *eol;
    DWORD o = 0;
    BOOL inLoader = FALSE, inOs = FALSE, done = FALSE;

    if (!in) { Fail("could not read", BootIni); return FALSE; }
    out = Alloc(size + 512);
    end = (const CHAR *)in + size;

    /* pass 1: default= */
    for (p = (const CHAR *)in; p < end; p = eol) {
        const CHAR *s;
        line = p; eol = NextLine(p, end);
        s = line; TrimSpaces(&s, eol);
        if (*s == '[') inLoader = StartsWithI(s, "[boot loader]");
        else if (inLoader && StartsWithI(s, "default=")) {
            const CHAR *v = s + 8; unsigned n = 0;
            while (v < eol && *v != '\r' && *v != '\n' && n < sizeof(def) - 1) def[n++] = *v++;
            while (n && (def[n - 1] == ' ' || def[n - 1] == '\t')) n--;
            def[n] = 0;
        }
    }
    if (!def[0]) { Print("  ERROR: no default= entry in boot.ini\r\n"); return FALSE; }

    /* pass 2: rewrite the first [operating systems] line whose key is the default */
    for (p = (const CHAR *)in; p < end; p = eol) {
        const CHAR *s, *eq, *body, *lineEnd;
        line = p; eol = NextLine(p, end);
        s = line; TrimSpaces(&s, eol);
        if (*s == '[') inOs = StartsWithI(s, "[operating systems]");
        for (eq = s; eq < eol && *eq != '='; eq++) ;
        if (!done && inOs && *s != '[' && eq < eol && (DWORD)(eq - s) == Len(def) && EqualNI(s, def, Len(def))) {
            const CHAR *q1, *q2, *t;
            for (lineEnd = eol; lineEnd > line && (lineEnd[-1] == '\r' || lineEnd[-1] == '\n'); lineEnd--) ;
            /* keep "key="description"" as is */
            body = eq + 1;
            for (q1 = body; q1 < lineEnd && *q1 != '"'; q1++) ;
            q2 = q1 < lineEnd ? q1 + 1 : lineEnd;
            while (q2 < lineEnd && *q2 != '"') q2++;
            if (q2 < lineEnd) q2++;
            memcpy(out + o, line, (unsigned)(q2 - line)); o += (DWORD)(q2 - line);
            /* switches */
            for (t = q2; t < lineEnd; ) {
                const CHAR *ts, *te; BOOL drop = FALSE;
                while (t < lineEnd && (*t == ' ' || *t == '\t')) t++;
                ts = t; while (t < lineEnd && *t != ' ' && *t != '\t') t++; te = t;
                if (ts == te) break;
                if (StartsWithI(ts, "/sos") && te - ts == 4) drop = TRUE;
                if (forceNonPae && (StartsWithI(ts, "/noexecute") || (StartsWithI(ts, "/execute") && te - ts == 8) ||
                                    (StartsWithI(ts, "/pae") && te - ts == 4))) drop = TRUE;
                if (!drop) { out[o++] = ' '; memcpy(out + o, ts, (unsigned)(te - ts)); o += (DWORD)(te - ts); }
            }
            memcpy(out + o, " /sos", 5); o += 5;
            if (forceNonPae) { memcpy(out + o, " /execute", 9); o += 9; }
            memcpy(out + o, lineEnd, (unsigned)(eol - lineEnd)); o += (DWORD)(eol - lineEnd);
            done = TRUE;
            continue;
        }
        memcpy(out + o, line, (unsigned)(eol - line)); o += (DWORD)(eol - line);
    }
    if (!done) { Print("  ERROR: default boot entry not found under [operating systems]\r\n"); return FALSE; }

    attr = GetFileAttributesA(BootIni);
    SetFileAttributesA(BootIni, FILE_ATTRIBUTE_NORMAL);
    if (!WriteAll(BootIni, out, o)) { Fail("could not write", BootIni); SetFileAttributesA(BootIni, attr); return FALSE; }
    SetFileAttributesA(BootIni, attr);
    Print("  "); Print(BootIni); Print(": default entry now uses /sos");
    if (forceNonPae) Print(" /execute");
    Print("\r\n");
    return TRUE;
}

static BOOL RestoreBootIni(void)
{
    CHAR bak[300]; DWORD size, attr; BYTE *d;
    Path(bak, BackupDir, "boot.ini");
    if (!(d = ReadAll(bak, &size))) { Print("  (no boot.ini backup, left as is)\r\n"); return TRUE; }
    attr = GetFileAttributesA(BootIni);
    SetFileAttributesA(BootIni, FILE_ATTRIBUTE_NORMAL);
    if (!WriteAll(BootIni, d, size)) { Fail("could not write", BootIni); SetFileAttributesA(BootIni, attr); return FALSE; }
    SetFileAttributesA(BootIni, attr);
    Print("  "); Print(BootIni); Print(" restored\r\n");
    return TRUE;
}

/* Copy src to %windir%\NT4Style\<name>, keeping the first (original) copy. */
static void Backup(const CHAR *src, const CHAR *name)
{
    CHAR dst[300];
    Path(dst, BackupDir, name);
    if (Exists(dst)) return;
    if (CopyFileA(src, dst, TRUE)) { Print("  backed up "); Print(src); Print("\r\n"); }
    else Fail("could not back up", src);
}

static BOOL HasArg(const CHAR *cmd, const CHAR *arg)
{
    unsigned n = Len(arg);
    for (; *cmd; cmd++) if ((*cmd == '/' || *cmd == '-') && EqualNI(cmd + 1, arg, n) &&
                            (cmd[n + 1] == 0 || cmd[n + 1] == ' ')) return TRUE;
    return FALSE;
}

/* Which patcher this Windows needs, and its name (0 if unknown). Asks ntdll first, because
 * GetVersionEx calls Windows 8.1 and later "6.2". */
#define FAMILY_OTHER   0
#define FAMILY_2000XP  1        /* PreBoot-2000-XP.exe */
#define FAMILY_VISTA7  2        /* PreBoot-Vista-10-x86.exe */
#define FAMILY_8TO11   3        /* PreBoot-Vista-10-x86.exe, once it supports them */

static DWORD WindowsBuild;      /* set by WindowsFamily */

static int WindowsFamily(const CHAR **name)
{
    DWORD (WINAPI *get)(void *) = (DWORD (WINAPI *)(void *))GetProcAddress(LoadLibraryA("ntdll.dll"), "RtlGetVersion");
    struct { DWORD size, major, minor, build, platform; WORD sp[128]; } n;
    DWORD major, minor, build = 0;
    memset(&n, 0, sizeof(n)); n.size = sizeof(n);
    if (get && get(&n) == 0) { major = n.major; minor = n.minor; build = n.build; }
    else {
        OSVERSIONINFOA v;
        memset(&v, 0, sizeof(v)); v.dwOSVersionInfoSize = sizeof(v);
        GetVersionExA(&v);
        if (v.dwPlatformId != 2) { *name = 0; return FAMILY_OTHER; }
        major = v.dwMajorVersion; minor = v.dwMinorVersion;
    }
    WindowsBuild = build;
    *name = 0;
    if (major == 5 && minor <= 1) { *name = minor ? "Windows XP" : "Windows 2000"; return FAMILY_2000XP; }
    if (major == 6 && minor <= 1) { *name = minor ? "Windows 7" : "Windows Vista"; return FAMILY_VISTA7; }
    if (major == 6) { *name = minor == 2 ? "Windows 8" : "Windows 8.1"; return FAMILY_8TO11; }
    if (major > 6) { *name = build >= 22000 ? "Windows 11" : "Windows 10"; return FAMILY_8TO11; }
    return FAMILY_OTHER;
}

/* Windows 2000 (5.0) or XP (5.1) */
static BOOL IsWindows2000OrXP(void)
{
    OSVERSIONINFOA v;
    memset(&v, 0, sizeof(v)); v.dwOSVersionInfoSize = sizeof(v);
    GetVersionExA(&v);
    return v.dwPlatformId == 2 && v.dwMajorVersion == 5 && v.dwMinorVersion <= 1;
}

static BOOL IsWindowsXP(void)
{
    OSVERSIONINFOA v;
    memset(&v, 0, sizeof(v)); v.dwOSVersionInfoSize = sizeof(v);
    GetVersionExA(&v);
    return v.dwMajorVersion == 5 && v.dwMinorVersion == 1;
}
