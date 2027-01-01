/*
 * nsh: a tiny native shell to test text output before Windows starts. Uses ntdll.dll only.
 * Put it in System32 and add "nsh" as a line of its own to
 * HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute. "exit" goes on with the start of Windows.
 */
typedef unsigned char UCHAR; typedef unsigned short WCH; typedef unsigned int ULONG; typedef int LONG;
typedef __SIZE_TYPE__ SIZE; typedef void *HANDLE; typedef long long I64;
#define NTAPI __stdcall
#define IMP __declspec(dllimport)
typedef struct { WCH Length, MaximumLength; WCH *Buffer; } USTR;
typedef struct { WCH Length, MaximumLength; char *Buffer; } ASTR;
typedef struct { ULONG Length; HANDLE Root; USTR *Name; ULONG Attributes; void *Sd, *Qos; } OBJ;
typedef struct { SIZE Status, Information; } IOSB;
typedef struct { WCH Unit, Make, Flags, Reserved; ULONG Extra; } KEY;
IMP LONG NTAPI NtDisplayString(USTR *);
IMP LONG NTAPI NtCreateFile(HANDLE *, ULONG, OBJ *, IOSB *, I64 *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
IMP LONG NTAPI NtReadFile(HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, I64 *, ULONG *);
IMP LONG NTAPI NtQueryDirectoryFile(HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, ULONG, UCHAR, USTR *, UCHAR);
IMP LONG NTAPI NtCreateEvent(HANDLE *, ULONG, void *, ULONG, UCHAR);
IMP LONG NTAPI NtWaitForSingleObject(HANDLE, UCHAR, I64 *);
IMP LONG NTAPI NtDelayExecution(UCHAR, I64 *);
IMP LONG NTAPI NtClose(HANDLE);
IMP LONG NTAPI NtTerminateProcess(HANDLE, LONG);
IMP LONG NTAPI RtlGetVersion(ULONG *);
IMP LONG NTAPI RtlAdjustPrivilege(ULONG, UCHAR, UCHAR, UCHAR *);
IMP LONG NTAPI LdrGetDllHandle(const WCH *, ULONG *, USTR *, HANDLE *);
IMP LONG NTAPI LdrGetProcedureAddress(HANDLE, ASTR *, ULONG, void **);

static LONG (NTAPI *Draw)(USTR *);
static HANDLE Kbd, Event;
static USTR Str(const WCH *s) { USTR u; ULONG n = 0; while (s[n]) n++; u.Length = 2 * n; u.MaximumLength = 2 * n + 2; u.Buffer = (WCH *)s; return u; }
static void Print(const WCH *s) { USTR u = Str(s); NtDisplayString(&u); }
static void Num(WCH *out, ULONG v) { WCH t[12]; int n = 0; do t[n++] = '0' + v % 10; while (v /= 10); while (n) *out++ = t[--n]; *out = 0; }
static void PrintNum(ULONG v) { WCH t[12]; Num(t, v); Print(t); }
static void Sleep(int ms) { I64 t = -(I64)ms * 10000; NtDelayExecution(0, &t); }
static LONG Open(HANDLE *h, const WCH *name, ULONG access, ULONG options)
{
    USTR u = Str(name); IOSB io; OBJ o = { sizeof(o), 0, &u, 0x40, 0, 0 }; I64 z = 0; (void)z;
    return NtCreateFile(h, access, &o, &io, 0, 0x80, 7, 1, options, 0, 0);
}

static WCH Key(void)
{
    static const char lo[] = "\0\0331234567890-=\b\tqwertyuiop[]\r\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
    static const char up[] = "\0\033!@#$%^&*()_+\b\tQWERTYUIOP{}\r\0ASDFGHJKL:\"~\0|ZXCVBNM<>?\0*\0 ";
    static int shift;
    for (;;) {
        KEY k; IOSB io; I64 off = 0; LONG s = NtReadFile(Kbd, Event, 0, 0, &io, &k, sizeof(k), &off, 0);
        if (s == 0x103) { NtWaitForSingleObject(Event, 0, 0); s = (LONG)io.Status; }
        if (s < 0) { Sleep(100); continue; }
        if (k.Make == 0x2A || k.Make == 0x36) { shift = !(k.Flags & 1); continue; }
        if (k.Flags || k.Make >= sizeof(lo) - 1 || !lo[k.Make]) continue;
        return (UCHAR)(shift ? up : lo)[k.Make];
    }
}

static void Line(const WCH *prompt, WCH *buf, int max)
{
    int n = 0; WCH c, t[2] = { 0, 0 };
    Print(prompt);
    while ((c = Key()) != '\r') {
        if (c == '\b') { if (n) { buf[--n] = 0; Print(L"\r"); Print(prompt); if (n) Print(buf); } continue; }
        if (c < 32 || n >= max - 1) continue;
        buf[n++] = t[0] = c; buf[n] = 0; Print(t);
    }
    buf[n] = 0; Print(L"\n");
}

static int Is(const WCH *s, const char *w) { while (*w && *s == (UCHAR)*w) s++, w++; return !*w && (!*s || *s == ' '); }
static const WCH *Arg(const WCH *s) { while (*s && *s != ' ') s++; while (*s == ' ') s++; return s; }

static void Dir(const WCH *path)
{
    static UCHAR buf[4096]; WCH full[300] = L"\\??\\", name[80]; HANDLE h; IOSB io; ULONG n = 4, files = 0, col = 0, first = 1; LONG s;
    if (!*path) path = L"C:\\";
    while (*path && n < 298) full[n++] = *path++;
    full[n] = 0;
    if ((s = Open(&h, full, 0x100001, 0x21)) < 0) { Print(L"Cannot open the folder.\n"); return; }
    while (NtQueryDirectoryFile(h, 0, 0, 0, &io, buf, sizeof(buf), 1, 0, 0, first) >= 0) {
        UCHAR *e = buf; first = 0;
        for (;; e += *(ULONG *)e) {                         /* FILE_DIRECTORY_INFORMATION */
            ULONG l = *(ULONG *)(e + 60) / 2, i; const WCH *w = (const WCH *)(e + 64);
            for (i = 0; i < 25; i++) name[i] = i < l ? w[i] : ' ';
            name[25] = ' '; name[26] = 0; Print(name); files++;
            if (++col == 3) { Print(L"\n"); col = 0; }
            if (!*(ULONG *)e) break;
        }
    }
    if (col) Print(L"\n");
    PrintNum(files); Print(L" entries\n"); NtClose(h);
}

/* A progress line that is too long for one row, like the one of autochk on a large disk */
static void Long(int cr)
{
    static const WCH a[] = L"Fixing (C:) Stage 2: ", b[] = L"% (", c[] = L" of 1048576000); Total: ", d[] = L"%; ETA:   0:00:03 ...";
    WCH t[120]; int i, k, n; const WCH *s;
    if (!Draw) return;
    for (i = 0; i <= 100; i += 5) {
        k = 0;
        for (s = a; *s; ) t[k++] = *s++;
        Num(t + k, i); while (t[k]) k++;
        for (s = b; *s; ) t[k++] = *s++;
        Num(t + k, i * 10485760); while (t[k]) k++;
        for (s = c; *s; ) t[k++] = *s++;
        Num(t + k, i); while (t[k]) k++;
        for (n = 0; n < 19 + i / 5 % 3; n++) t[k++] = d[n];
        if (cr) t[k++] = '\r';
        if (cr == 2) t[k++] = '\n';
        t[k] = 0;
        { USTR u = Str(t); u.Length += 2; Draw(&u); }
        Sleep(100);
    }
    Print(L"\n");
}

/* The same count with either service: NtDrawText replaces its text, NtDisplayString goes back with \r */
static void Count(int draw)
{
    WCH t[60]; int i, k;
    if (draw && !Draw) { Print(L"This Windows has no NtDrawText.\n"); return; }
    for (i = 0; i <= 100; i += 5) {
        static const WCH a[] = L"Counting with NtDrawText: ", b[] = L"\rCounting with NtDisplayString: "; const WCH *s = draw ? a : b;
        for (k = 0; s[k]; k++) t[k] = s[k];
        Num(t + k, i); while (t[k]) k++; t[k++] = '%'; t[k] = 0;
        if (draw) { USTR u = Str(t); u.Length += 2; LONG r = Draw(&u); if (r < 0) { Print(L"NtDrawText failed\n"); return; } } else Print(t);
        Sleep(100);
    }
    if (draw) { USTR u = Str(L"NtDrawText is done."); u.Length += 2; Draw(&u); }
    Print(L"\n");
}

void NTAPI NtProcessStartup(void *peb)
{
    ULONG v[71]; UCHAR old; HANDLE dll; USTR n = Str(L"ntdll.dll"); ASTR f = { 10, 11, "NtDrawText" }; WCH cmd[200]; LONG s; int i;
    (void)peb;
    RtlAdjustPrivilege(7, 1, 0, &old);                      /* SeTcbPrivilege, which both text services ask for */
    if (LdrGetDllHandle(0, 0, &n, &dll) >= 0) LdrGetProcedureAddress(dll, &f, 0, (void **)&Draw);
    v[0] = sizeof(v); RtlGetVersion(v);
    Print(L"\nnsh native shell, Windows "); PrintNum(v[1]); Print(L"."); PrintNum(v[2]); Print(L" build "); PrintNum(v[3]);
    Print(L"\nType help for the commands.\n\n");
    NtCreateEvent(&Event, 0x1F0003, 0, 1, 0);
    for (i = 0; (s = Open(&Kbd, L"\\Device\\KeyboardClass0", 0x80100080, 1)) < 0 && i < 100; i++) Sleep(100);
    if (s < 0) { Print(L"No keyboard.\n"); Sleep(5000); NtTerminateProcess((HANDLE)(SIZE)-1, 1); }
    for (;;) {
        Line(L"nsh> ", cmd, 200);
        if (Is(cmd, "help")) Print(L"dir [folder]  echo text  count (NtDisplayString)  draw, long (NtDrawText)  ver  exit\n");
        else if (Is(cmd, "ver")) { Print(L"Windows "); PrintNum(v[1]); Print(L"."); PrintNum(v[2]); Print(L" build "); PrintNum(v[3]); Print(L"\n"); }
        else if (Is(cmd, "echo")) { Print(Arg(cmd)); Print(L"\n"); }
        else if (Is(cmd, "dir")) Dir(Arg(cmd));
        else if (Is(cmd, "count")) Count(0);
        else if (Is(cmd, "draw")) Count(1);
        else if (Is(cmd, "long")) { Long(0); Long(1); Long(2); }
        else if (Is(cmd, "exit")) break;
        else if (*cmd) Print(L"Unknown command.\n");
    }
    NtClose(Kbd);
    NtTerminateProcess((HANDLE)(SIZE)-1, 0);
}
