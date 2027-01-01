/*
 * NT 4 / NT 5.0-1773 style STOP, shutdown and hibernation screens for the Windows Vista and 7 kernels
 * (x86: ntoskrnl.exe and ntkrnlpa.exe; x64: ntoskrnl.exe). Based on ..\..\xp\ntbsod.c; see that file for the layout.
 *
 * Linked flat into the .ntbsod section. Built -fPIC with hidden symbols so every reference is
 * PC-relative: no base relocations. Kernel addresses come from NtKSym[], filled by the patcher.
 */
#pragma GCC visibility push(hidden)
#include "ntbsod6-syms.h"
#include "bugnames.h"

typedef unsigned char  UCHAR;
typedef unsigned short USHORT;
#ifdef __x86_64__
typedef unsigned int   ULONG;
typedef int            LONG;
#define NTAPI  __attribute__((ms_abi))
#define NTCAPI __attribute__((ms_abi))
#else
typedef unsigned long  ULONG;
typedef long           LONG;
#define NTAPI  __attribute__((stdcall))
#define NTCAPI
#endif
typedef unsigned long  ULONG_PTR;

typedef struct _LIST_ENTRY { struct _LIST_ENTRY *Flink, *Blink; } LIST_ENTRY;
typedef struct { USHORT Length, MaximumLength; USHORT *Buffer; } UNICODE_STRING;
typedef struct {
    LIST_ENTRY     InLoadOrderLinks;    /* 0x00     (x64: 0x00) */
    ULONG_PTR      Reserved[4];         /* 0x08          0x10  */
    UCHAR         *DllBase;             /* 0x18          0x30  */
    void          *EntryPoint;          /* 0x1c          0x38  */
    ULONG          SizeOfImage;         /* 0x20          0x40  */
    UNICODE_STRING FullDllName;         /* 0x24          0x48  */
    UNICODE_STRING BaseDllName;         /* 0x2c          0x58  */
} KLDR_ENTRY;

/* Filled by the patcher (NtKSym[i] = RVA(symbol) - RVA(NtKSym)); volatile so the
 * placeholder values are never folded in at compile time. */
volatile LONG NtKSym[K_COUNT] = { 1 };
#define KADDR(i) ((void *)((char *)NtKSym + NtKSym[i]))

#define InbvDisplayString(s)          ((void  (NTAPI *)(const char *))KADDR(K_InbvDisplayString))(s)
#define InbvSetTextColor(c)           ((ULONG (NTAPI *)(ULONG))KADDR(K_InbvSetTextColor))(c)
#define InbvEnableDisplayString(e)    ((UCHAR (NTAPI *)(UCHAR))KADDR(K_InbvEnableDisplayString))(e)
#define InbvAcquireDisplayOwnership() ((void  (NTAPI *)(void))KADDR(K_InbvAcquireDisplayOwnership))()
#define InbvResetDisplay()            ((UCHAR (NTAPI *)(void))KADDR(K_InbvResetDisplay))()
#define InbvSolidColorFill(a,b,c,d,e) ((void  (NTAPI *)(ULONG, ULONG, ULONG, ULONG, ULONG))KADDR(K_InbvSolidColorFill))(a,b,c,d,e)
#define KeSprintf                     ((int (NTCAPI *)(char *, const char *, ...))KADDR(K_Sprintf))
#define MmIsAddressValid(p)           ((UCHAR (NTAPI *)(const void *))KADDR(K_MmIsAddressValid))(p)
#define IatKeGetCurrentIrql           (*(UCHAR (NTAPI **)(void))KADDR(K_IatKeGetCurrentIrql))   /* HAL import slot */
#define NtBuildNumber                 (*(volatile ULONG *)KADDR(K_NtBuildNumber))
#define KeLoaderBlock                 (*(UCHAR * volatile *)KADDR(K_KeLoaderBlock))             /* the real one, not the unused export */
#define InitializationPhase           (*(volatile ULONG *)KADDR(K_InitializationPhase))
#define PsLoadedModuleList            (*(LIST_ENTRY *)KADDR(K_PsLoadedModuleList))
#define IopDumpControlBlock           (NtKSym[K_IopDumpControlBlock] ? *(UCHAR * volatile *)KADDR(K_IopDumpControlBlock) : (UCHAR *)0)
#define KiBugCheckData                ((volatile ULONG_PTR *)KADDR(K_KiBugCheckData))

#define DRIVER_ROWS 17
#define STACK_ROWS  15     /* leaves room for the crash dump lines */

#ifdef __x86_64__
static ULONG CurrentIrql(void) { ULONG_PTR i; __asm__ volatile ("movq %%cr8, %0" : "=r"(i)); return (ULONG)i; }
#else
#define CurrentIrql() IatKeGetCurrentIrql()
#endif

static int Valid(const void *p) { return MmIsAddressValid(p); }

static LIST_ENTRY *ModuleList(void)
{
    UCHAR *lb = KeLoaderBlock;
    return (InitializationPhase < 2 && lb) ? (LIST_ENTRY *)(lb + NtKSym[K_LoaderListOffset]) : &PsLoadedModuleList;
}

static int EntryValid(const LIST_ENTRY *e) { return Valid(e) && Valid((const UCHAR *)e + sizeof(KLDR_ENTRY) - 1); }

static KLDR_ENTRY *FindModule(ULONG_PTR va)
{
    LIST_ENTRY *head = ModuleList(), *e;
    int n = 0;
    if (!Valid(head)) return 0;
    for (e = head->Flink; e != head && n < 512; e = e->Flink, n++) {
        KLDR_ENTRY *m = (KLDR_ENTRY *)e;
        if (!EntryValid(e)) return 0;
        if (va >= (ULONG_PTR)m->DllBase && va < (ULONG_PTR)m->DllBase + m->SizeOfImage) return m;
    }
    return 0;
}

static void ModuleName(const KLDR_ENTRY *m, char *out, int max)
{
    int i = 0, n = m->BaseDllName.Length / 2;
    const USHORT *s = m->BaseDllName.Buffer;
    if (n > max - 1) n = max - 1;
    if (s && Valid(s) && Valid(s + n))
        for (; i < n; i++) out[i] = (char)s[i];
    out[i] = 0;
}

static ULONG TimeDateStamp(const KLDR_ENTRY *m)
{
    const UCHAR *b = m->DllBase;
    ULONG lfanew;
    if (!Valid(b) || !Valid(b + 0x3c)) return 0;
    lfanew = *(const ULONG *)(b + 0x3c);
    if (lfanew > 0x1000 || !Valid(b + lfanew + 8)) return 0;
    return *(const ULONG *)(b + lfanew + 8);
}

static void DriverTable(void)
{
    char buf[64], name[32];
    LIST_ENTRY *head = ModuleList(), *e;
    int col = 0, rows = 0, n = 0;

#ifdef __x86_64__
    InbvDisplayString("Dll Base         DateStmp Name         Dll Base         DateStmp Name\n");
#else
    InbvDisplayString("Dll Base DateStmp - Name               Dll Base DateStmp - Name\n");
#endif
    if (!Valid(head)) return;
    for (e = head->Flink; e != head && rows < DRIVER_ROWS && n < 512; e = e->Flink, n++) {
        KLDR_ENTRY *m = (KLDR_ENTRY *)e;
        if (!EntryValid(e)) break;
        ModuleName(m, name, sizeof(name));
#ifdef __x86_64__
        KeSprintf(buf, "%016I64x %08lx %-12.12s ", (ULONG_PTR)m->DllBase, TimeDateStamp(m), name);
#else
        KeSprintf(buf, "%08lx %08lx - %-18.18s ", (ULONG)m->DllBase, TimeDateStamp(m), name);
#endif
        InbvDisplayString(buf);
        if (++col == 2) { InbvDisplayString("\n"); col = 0; rows++; }
    }
    if (col) InbvDisplayString("\n");
}

#ifdef __x86_64__
static void StackDump(ULONG_PTR *sp)
{
    char buf[96], name[32];
    ULONG_PTR *p, *top = sp + 0x800, thread, initial;
    int rows = 0, i;

    __asm__ volatile ("movq %%gs:0x188, %0" : "=r"(thread));
    if (Valid((void *)(thread + 0x28))) {
#ifdef NT8
        initial = *(ULONG_PTR *)(thread + (ULONG)NtKSym[K_InitialStack]);
#else
        initial = *(ULONG_PTR *)(thread + 0x28);           /* KTHREAD.InitialStack (6.0 and 6.1) */
#endif
        if (initial > (ULONG_PTR)sp && initial - (ULONG_PTR)sp < 0x10000) top = (ULONG_PTR *)initial;
    }

    KeSprintf(buf, "\nAddress          qword dump   Build [%ld] %25s Name\n", NtBuildNumber & 0xFFFF, "");
    InbvDisplayString(buf);
    for (p = sp; p < top && rows < STACK_ROWS; p++) {
        KLDR_ENTRY *m;
        if (!Valid(p)) break;
        if (!(m = FindModule(*p))) continue;
        KeSprintf(buf, "%016I64x %016I64x ", (ULONG_PTR)p, *p);
        InbvDisplayString(buf);
        for (i = 1; i < 3; i++) {
            if (Valid(p + i)) { KeSprintf(buf, "%016I64x ", p[i]); InbvDisplayString(buf); }
            else InbvDisplayString("                 ");
        }
        ModuleName(m, name, sizeof(name));
        KeSprintf(buf, "%-11.11s\n", name);
        InbvDisplayString(buf);
        rows++;
    }
}
#else
static void StackDump(ULONG *sp)
{
    char buf[96], name[32];
    ULONG *p, *top = sp + 0x800;
    ULONG thread, initial;
    int rows = 0, i;

    __asm__ volatile ("movl %%fs:0x124, %0" : "=r"(thread));
    if (Valid((void *)(thread + 0x28))) {
#ifdef NT8
        initial = *(ULONG *)(thread + NtKSym[K_InitialStack]);
#else
        initial = *(ULONG *)(thread + 0x28);               /* KTHREAD.InitialStack (6.0 and 6.1) */
#endif
        if (initial > (ULONG)sp && initial - (ULONG)sp < 0x10000) top = (ULONG *)initial;
    }

    KeSprintf(buf, "\nAddress  dword dump   Build [%ld] %25s - Name\n", NtBuildNumber & 0xFFFF, "");
    InbvDisplayString(buf);
    for (p = sp; p < top && rows < STACK_ROWS; p++) {
        KLDR_ENTRY *m;
        if (!Valid(p)) break;
        if (!(m = FindModule(*p))) continue;
        KeSprintf(buf, "%08lx %08lx ", (ULONG)p, *p);
        InbvDisplayString(buf);
        for (i = 1; i < 6; i++) {
            if (Valid(p + i)) { KeSprintf(buf, "%08lx ", p[i]); InbvDisplayString(buf); }
            else InbvDisplayString("         ");
        }
        ModuleName(m, name, sizeof(name));
        KeSprintf(buf, "- %-14.14s\n", name);
        InbvDisplayString(buf);
        rows++;
    }
}

#endif

/* Print the crash's NT name, like NT 4 does. Vista's own message table holds a sentence instead of
 * the name for about one code in eight, so the names are carried here. Unknown codes print nothing. */
static void BugCheckName(ULONG code)
{
    const char *p;
    for (p = BugNames; p[2]; ) {
        if (code == (((ULONG)(UCHAR)p[1] << 8) | (UCHAR)p[0])) {
            InbvDisplayString(p + 2);
            InbvDisplayString("\n");
            return;
        }
        for (p += 2; *p; p++) ;
        p++;
    }
}
/* Returns where KeBugCheck2 resumes (its callbacks / crash dump). */
void * NTCAPI NtBsodDisplay(ULONG_PTR *sp)
{
    char buf[96];
    ULONG v[4], sig, a, b, c, d;

#ifdef __x86_64__
    KeSprintf(buf, "\n*** STOP: 0x%08lX (0x%016I64X,0x%016I64X,\n", (ULONG)KiBugCheckData[0], KiBugCheckData[1], KiBugCheckData[2]);
    InbvDisplayString(buf);
    KeSprintf(buf, "%22s0x%016I64X,0x%016I64X)\n", "", KiBugCheckData[3], KiBugCheckData[4]);
#else
    KeSprintf(buf, "\n*** STOP: 0x%08lX (0x%08lX,0x%08lX,0x%08lX,0x%08lX)\n",
              KiBugCheckData[0], KiBugCheckData[1], KiBugCheckData[2], KiBugCheckData[3], KiBugCheckData[4]);
#endif
    InbvDisplayString(buf);
    BugCheckName(KiBugCheckData[0] & 0xEFFFFFFF);          /* bit 28 = driver fault already analysed */

    __asm__ volatile ("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0));
    v[0] = b; v[1] = d; v[2] = c; v[3] = 0;
    __asm__ volatile ("cpuid" : "=a"(sig), "=b"(b), "=c"(c), "=d"(d) : "a"(1));
    KeSprintf(buf, "\nCPUID:%.12s %x.%x.%x irql:%x SYSVER 0x%08lx\n\n", (char *)v,
              (sig >> 8) & 0xF, (sig >> 4) & 0xF, sig & 0xF, CurrentIrql(), NtBuildNumber);
    InbvDisplayString(buf);

    DriverTable();
    StackDump(sp);                                         /* the kernel adds an empty line before the dump text */

    /* NT shows the footer only when no crash dump is going to be written. */
    if (!IopDumpControlBlock)
        InbvDisplayString("\nRestart and set the recovery options in the system control panel\n"
                          "or the /CRASHDEBUG system start option. If this message reappears,\n"
                          "contact your system administrator or technical support group.\n");
    return KADDR(K_BugCheckDisplayDone);
}

/* 1773's shutdown screen, in place of XP's "It's now safe to turn off" bitmaps.
 * The display is already owned and cleared when we get here. Returns XP's idle loop. */
void * NTCAPI NtShutdownScreen(void)
{
    InbvSetTextColor(15);
    InbvDisplayString("\n\nTemporary shutdown screen\n\n\n"
                      "The system may be powered off now\n");
    return KADDR(K_PopShutdownIdle);
}

/* 1773's hibernation screen, in place of Vista's "Hibernating..." bitmap and progress bar.
 * Vista normally skips that screen (HiberContext byte 5, bit 3, always set); the patcher
 * removes the three tests of that bit. */
void * NTCAPI NtHiberStart(void)
{
    InbvEnableDisplayString(1);
    InbvAcquireDisplayOwnership();
    InbvResetDisplay();
    InbvSolidColorFill(0, 0, 639, 479, 4);
    InbvSetTextColor(15);
    InbvDisplayString("Temporary hiber status\n");
    return KADDR(K_PopHiberDisplayDone);
}

/* Replaces the function that moved the progress bar; called each time the percentage changes. */
void NTAPI NtHiberProgress(ULONG percent)
{
    char buf[32];
    KeSprintf(buf, "PopSave: %ld%%\r", percent);
    InbvDisplayString(buf);
}

#ifdef __x86_64__
/* The x64 function also gets the hibernation context */
void NTAPI NtHiberProgress64(void *ctx, ULONG percent) { (void)ctx; NtHiberProgress(percent); }
#endif

/* Windows 7 has no hibernation screen and no percentage at all, so the pages are counted here.
 * (The section is writable on Windows 7 for these three.) */
static ULONG HiberPages, HiberTotal, HiberLast;

void * NTCAPI NtHiberStart7(void)
{
    HiberPages = HiberTotal = 0;
    HiberLast = (ULONG)~0UL;
    return NtHiberStart();
}

/* The pages PopWriteHiberImage is going to walk: the ranges in the list at ctx+18h (x64: 28h), then
 * the clear bits of the bitmap at ctx+8. */
static ULONG CountHiberPages(const UCHAR *ctx)
{
    const LIST_ENTRY *head = (const LIST_ENTRY *)(ctx + 8 + 4 * sizeof(void *)), *e;
    ULONG size = *(const ULONG *)(ctx + 8), i, w, n = 0;
    const ULONG *bits = *(const ULONG * const *)(ctx + 8 + sizeof(void *));
    for (e = head->Flink; e != head; e = e->Flink) n += (ULONG)(((const ULONG_PTR *)e)[4] - ((const ULONG_PTR *)e)[3]);
    for (i = 0; i < size; i += 32) {
        w = ~bits[i / 32];
        if (size - i < 32) w &= ((ULONG)1 << (size - i)) - 1;
        for (; w; w &= w - 1) n++;
    }
    return n;
}

/* x86: called for every block of up to 16 pages that has been compressed. x64: for every run of pages, before it is written */
void * NTCAPI NtHiberPages(ULONG pages, const UCHAR *ctx)
{
    ULONG p;
    if (!HiberTotal) HiberTotal = CountHiberPages(ctx);
    HiberPages += pages;
    p = HiberTotal ? HiberPages * 100 / HiberTotal : 0;
    if (p > 100) p = 100;
    if (p != HiberLast) NtHiberProgress(HiberLast = p);
    return KADDR(K_PopHiberPagesDone);
}

#ifdef NT8
/* Windows 8.0, 8.1 and 10 draw their own STOP screen with a single call, report the crash dump as a percentage,
 * and have no hibernation screen. They still have the boot video driver, which is used for all of it. */
#define InbvInstallDisplayStringFilter(f) ((void (NTAPI *)(void *))KADDR(K_InbvInstallDisplayStringFilter))(f)
static ULONG DumpState;     /* 0: not started, 1: writing, 2: done */
static ULONG HiberRound0, HiberRound1;                     /* pages to save in each round */

/* WDDM drivers: the graphics system (dxgkrnl.sys) registers a function that makes the driver let go of the screen, which
 * Windows calls before its own STOP screen. The kernel forgets that function while it has no graphics start up screen,
 * and then a text screen would stay hidden behind the driver's picture. So it is remembered here. */
typedef LONG (NTAPI *DISPLAY_OWNER)(UCHAR crash, void *mode, void **reset);
static DISPLAY_OWNER DisplayOwner;

/* In place of InbvNotifyDisplayOwnershipChange, which only calls the third function of the current table */
LONG NTAPI NtOwnershipChange(UCHAR take, DISPLAY_OWNER owner)
{
    void **table = *(void ** volatile *)KADDR(K_InbvDriverTable);
    if (!take && owner) DisplayOwner = owner;
    if (!table || !table[2]) return (LONG)0xC0000002;
    return ((LONG (NTAPI *)(UCHAR, DISPLAY_OWNER))table[2])(take, owner);
}

/* "crash" = 1: works at any IRQL and takes no locks. The answer (the mode the driver leaves) is not needed */
static void ReleaseDisplay(void)
{
    ULONG_PTR mode[16];
    void *reset = 0;
    int i;
    if (!DisplayOwner) return;
    for (i = 0; i < 16; i++) ((volatile ULONG_PTR *)mode)[i] = 0;
    DisplayOwner(1, mode, &reset);
}

/* Native programs (autochk, for example). Since Windows 8 both of their text services, NtDisplayString and NtDrawText,
 * print on a console that belongs to the graphics start up screen, and show nothing without it. These two take the
 * place of the calls that hand it the text: a zero terminated copy in kernel memory, at PASSIVE_LEVEL. */
#ifdef __x86_64__
#define TEXTAPI NTAPI
#else
#define TEXTAPI __attribute__((fastcall))
#endif
static USHORT Drawn[80];            /* the last text from NtDrawText, if the cursor is still behind it */
static UCHAR LineOpen = 1;          /* the cursor may be in the middle of a line */

static void PrintUnicode(const USHORT *s)
{
    char buf[84];
    ULONG n, len;
    while (*s) {
        for (n = 0; n < 40 && s[n]; n++) ;
        if (((LONG (NTAPI *)(char *, ULONG, ULONG *, const USHORT *, ULONG))KADDR(K_RtlUnicodeToOemN))(buf, sizeof(buf) - 1, &len, s, 2 * n) < 0) return;
        buf[len] = 0;
        InbvDisplayString(buf);
        s += n;
        LineOpen = s[-1] != '\n' && s[-1] != '\r';
    }
}

/* From NtDisplayString: like on older versions, the program does its own line ends. AL: shown */
UCHAR TEXTAPI NtDisplayText8(const USHORT *s)
{
    if (Drawn[0] && LineOpen) InbvDisplayString("\n");
    Drawn[0] = 0;
    PrintUnicode(s);
    return 1;
}

/* What may differ between two states of the same progress line */
static int Moves(USHORT c) { return (c >= '0' && c <= '9') || c == ' ' || c == '.'; }

static int LineEnd(USHORT c) { return c == '\n' || c == '\r'; }

/* From NtDrawText, where every text takes the place of the one before, whatever it ends with (autochk: \r in Windows 10,
 * a line end in 8.1). Here only a line in which nothing but the numbers has changed does that, or one that follows a
 * single \r; any other text gets a new line. */
LONG TEXTAPI NtDrawText8(const USHORT *s)
{
    USHORT row[84];
    ULONG i, j, n, percent = 0;
    if (!*s) {
        if (Drawn[0]) { InbvDisplayString("\r \r"); LineOpen = 0; }
        Drawn[0] = 0;
        return 0;
    }
    while (LineEnd(*s)) s++;
    if (!*s) return 0;
    for (n = 0; s[n] && !LineEnd(s[n]); n++) if (s[n] == '%') percent = 1;
    for (i = n; LineEnd(s[i]); i++) ;
    if (s[i] || (n > 79 && !percent)) {                 /* several lines, or a long one */
        if (LineOpen) InbvDisplayString("\n");
        Drawn[0] = 0;
        PrintUnicode(s);
        return 0;
    }
    /* progress has to stay on one row, or it could not be written over: single spaces, and at most 79 characters */
    for (i = j = 0; i < n && j < 79; i++) if (!percent || s[i] != ' ' || s[i + 1] != ' ') row[j++] = s[i];
    row[j] = 0;
    n = s[n] == '\r' && !s[n + 1];
    for (i = j = 0; ; i++, j++) {
        while (Moves(Drawn[i])) i++;
        while (Moves(row[j])) j++;
        if (Drawn[i] != row[j] || !row[j]) break;
    }
    if (Drawn[0] && Drawn[i] == row[j]) InbvDisplayString("\r");
    else if (LineOpen) InbvDisplayString("\n");
    for (i = 0; (Drawn[i] = row[i]) != 0; i++) ;
    if (n) { row[i++] = '\r'; row[i] = 0; }
    PrintUnicode(row);
    return 0;
}

static void OwnDisplay8(void)
{
    ReleaseDisplay();
    InbvInstallDisplayStringFilter(0);
    InbvEnableDisplayString(1);
    InbvAcquireDisplayOwnership();
    InbvResetDisplay();
    InbvSolidColorFill(0, 0, 639, 479, 4);
    InbvSetTextColor(15);
}

/* In place of KiDisplayBlueScreen. sp = KeBugCheck2's stack */
void NTCAPI NtBsodDisplay8(ULONG_PTR *sp)
{
    OwnDisplay8();
    DumpState = 0;
    NtBsodDisplay(sp);
}

/* In place of the kernel's function that shows how much of the dump is written */
ULONG NTAPI NtDumpProgress8(ULONG percent)
{
    char buf[64];
    if (!IopDumpControlBlock || DumpState == 2) return 0;
    if (!DumpState) { InbvDisplayString("\nBeginning dump of physical memory.\n"); DumpState = 1; }
    KeSprintf(buf, "Dumping physical memory to disk:  %ld\r", percent);
    InbvDisplayString(buf);
    if (percent >= 100) {
        DumpState = 2;
        InbvDisplayString("\nPhysical memory dump complete.\n"
                          "Contact your system admin or technical support group for further assistance.\n");
    }
    return 0;
}

#ifdef NT11
/* In place of the call that writes the dump. Windows 11's dump driver only reports steps of 5 percent or more, so it
 * usually stops short of 100 (8.1 and 10 always end with it). Nonzero (AL) = the dump was written */
ULONG_PTR NTAPI NtWriteDump11(void *args)
{
    ULONG_PTR done = ((ULONG_PTR (NTAPI *)(void *))KADDR(K_WriteCrashDump))(args);
    if ((UCHAR)done && DumpState == 1) NtDumpProgress8(100);
    return done;
}
#endif

void * NTCAPI NtShutdownScreen8(void)
{
    OwnDisplay8();
    return NtShutdownScreen();
}

/* While memory is being saved, these kernels unmap every page that nobody asked to keep. The kernel, the HAL and
 * the dump drivers ask for theirs; the boot video driver does not, because Windows draws nothing here itself. */
static void KeepBootVideo(void)
{
    const UCHAR *at = *(const UCHAR * const *)KADDR(K_IatVidDisplayString), *base = (const UCHAR *)((ULONG_PTR)at & ~0xFFFUL);
    ULONG i, pe = 0, size;
    for (i = 0; i < 64; i++, base -= 0x1000)
        if (MmIsAddressValid(base) && *(const USHORT *)base == 0x5A4D && (pe = *(const ULONG *)(base + 0x3C)) < 0x800 &&
            *(const ULONG *)(base + pe) == 0x4550) break;
    if (i == 64) return;
    size = *(const ULONG *)(base + pe + 0x50);             /* SizeOfImage */
    for (i = 0; i < size; i += 0x1000)                     /* its start up code may be gone already */
        if (MmIsAddressValid(base + i))
            ((void (NTAPI *)(void *, ULONG, const void *, ULONG_PTR, ULONG))KADDR(K_PoSetHiberRange))(0, 0x10000, base + i, 0x1000, 0x4456544E);
}

void * NTCAPI NtHiberStart8(void)
{
    KeepBootVideo();
    HiberLast = (ULONG)~0UL;
    HiberRound0 = HiberRound1 = 0;
    OwnDisplay8();
    InbvDisplayString("Temporary hiber status\n");
    return KADDR(K_HiberDumpInit);
}

/* On the first processor, on every turn of the two loops that save memory: round 0 has all processors compress,
 * round 1 writes the pages needed to start again and uses this processor only. Each processor has its own page
 * counter at +28h of its 70h byte entry (x64: +38h, 80h; A8h in Windows 11), set to 0 between the rounds; the array's address follows the count. */
#ifdef __x86_64__
#ifdef NT11
#define CPU_SIZE   0xA8
#else
#define CPU_SIZE   0x80
#endif
#define CPU_PAGES  0x38
#define INFO_TOTAL 0x10
#define CPU_ARRAY(count) (((count) + 4 + sizeof(void *) - 1) & ~(sizeof(void *) - 1))    /* aligned: FCh -> 100h in 8.0 and 8.1, 100h -> 108h in 10, 108h -> 110h in 10240 */
#else
#define CPU_SIZE   0x70
#define CPU_PAGES  0x28
#define INFO_TOTAL 8
#define CPU_ARRAY(count) ((count) + 4)
#endif
void * NTCAPI NtHiberPages8(const UCHAR *ctx, ULONG round)
{
    const UCHAR *cpu = *(const UCHAR * const *)(ctx + CPU_ARRAY(NtKSym[K_HiberCpus])), *info = *(const UCHAR * const *)KADDR(K_HiberInfo);
    ULONG i, n = *(const ULONG *)(ctx + NtKSym[K_HiberCpus]), done = 0, p;
    ULONG total = (*(const ULONG *)(info + INFO_TOTAL) >> 12) | (*(const ULONG *)(info + INFO_TOTAL + 4) << 20);
    for (i = 0; i < n; i++) done += *(const volatile ULONG *)(cpu + CPU_SIZE * i + CPU_PAGES);
    if (!round) {
        if (HiberLast == (ULONG)~0UL) HiberRound1 = ((ULONG (NTAPI *)(const void *))KADDR(K_NumberOfClearBits))(ctx + NtKSym[K_HiberBootMap]);
        HiberRound0 = total;
        total += HiberRound1;
    } else {
        done += HiberRound0;
        total += HiberRound0;
    }
    p = total ? (done < 0x2000000 ? done * 100 / total : done / (total / 100)) : 0;
    if (p > 100) p = 100;
    if (HiberLast == (ULONG)~0UL || p > HiberLast) NtHiberProgress(HiberLast = p);   /* round 1 can turn out larger */
    return KADDR(K_HiberPoll);
}
#ifdef __x86_64__
__asm__(
    ".section .text.entry,\"ax\",@progbits\n"
    ".globl NtBsodEntry8\n"             /* called instead of KiDisplayBlueScreen(ecx) */
    "NtBsodEntry8:\n"
    "    leaq  8(%rsp), %rcx\n"
    "    subq  $0x28, %rsp\n"
    "    call  NtBsodDisplay8\n"
    "    addq  $0x28, %rsp\n"
    "    ret\n"
    ".globl NtShutdownEntry8\n"         /* jumped to in the middle of a function */
    "NtShutdownEntry8:\n"
    "    call  NtShutdownScreen8\n"
    "    jmp   *%rax\n"
    ".globl NtHiberEntry8\n"            /* called instead of the function that starts the dump driver, which gets rcx */
    "NtHiberEntry8:\n"
    "    subq  $0x28, %rsp\n"
    "    movq  %rcx, 0x20(%rsp)\n"
    "    call  NtHiberStart8\n"
    "    movq  0x20(%rsp), %rcx\n"
    "    addq  $0x28, %rsp\n"
    "    jmp   *%rax\n"
    /* called instead of the poll function in the loop, which is the same for both rounds: context in rsi and
     * "first round" in r15b (8.0, 8.1, 10240), or r14 and r12b (10) */
    ".globl NtHiberPollEntry81\n"
    "NtHiberPollEntry81:\n"
    "    movq  %rsi, %rcx\n"
    "    xorl  %edx, %edx\n"
    "    testb %r15b, %r15b\n"
    "    jmp   1f\n"
    ".globl NtHiberPollEntry10\n"
    "NtHiberPollEntry10:\n"
    "    movq  %r14, %rcx\n"
    "    xorl  %edx, %edx\n"
    "    testb %r12b, %r12b\n"
    "1:  sete  %dl\n"
    "    subq  $0x28, %rsp\n"
    "    call  NtHiberPages8\n"
    "    addq  $0x28, %rsp\n"
    "    jmp   *%rax\n"
    ".text\n");
#else
__asm__(
    ".section .text.entry,\"ax\",@progbits\n"
    ".globl NtBsodEntry8\n"             /* called instead of KiDisplayBlueScreen(ecx) */
    "NtBsodEntry8:\n"
    "    leal  4(%esp), %eax\n"
    "    pushl %eax\n"
    "    call  NtBsodDisplay8\n"
    "    addl  $4, %esp\n"
    "    ret\n"
    ".globl NtShutdownEntry8\n"
    "NtShutdownEntry8:\n"
    "    call  NtShutdownScreen8\n"
    "    jmp   *%eax\n"
    ".globl NtHiberEntry8\n"            /* called instead of the function that starts the dump driver, which gets ecx */
    "NtHiberEntry8:\n"
    "    pushl %ecx\n"
    "    call  NtHiberStart8\n"
    "    popl  %ecx\n"
    "    jmp   *%eax\n"
    /* called instead of the poll function in the two loops, with the context in edi and ebx (8.1, 10240) or esi (10) */
    ".globl NtHiberPollEntry81\n"
    "NtHiberPollEntry81:\n"
    "    pushl $0\n"
    "    pushl %edi\n"
    "    jmp   1f\n"
    ".globl NtHiberPollEntry81B\n"
    "NtHiberPollEntry81B:\n"
    "    pushl $1\n"
    "    pushl %ebx\n"
    "    jmp   1f\n"
    ".globl NtHiberPollEntry10\n"
    "NtHiberPollEntry10:\n"
    "    pushl $0\n"
    "    pushl %esi\n"
    "    jmp   1f\n"
    ".globl NtHiberPollEntry10B\n"
    "NtHiberPollEntry10B:\n"
    "    pushl $1\n"
    "    pushl %esi\n"
    "1:  call  NtHiberPages8\n"
    "    addl  $8, %esp\n"
    "    jmp   *%eax\n"
    /* 8.0 has one loop for both rounds: the context in edi, and the function's own argument is 1 in the first round.
     * It is linked last, so that nothing moved for the other versions when it was added. */
    ".section .tail,\"ax\",@progbits\n"
    ".globl NtHiberPollEntry80\n"
    "NtHiberPollEntry80:\n"
    "    xorl  %eax, %eax\n"
    "    cmpb  $0, 8(%ebp)\n"
    "    sete  %al\n"
    "    pushl %eax\n"
    "    pushl %edi\n"
    "    call  NtHiberPages8\n"
    "    addl  $8, %esp\n"
    "    jmp   *%eax\n"
    ".text\n");
#endif
#endif

/*
 * NtBsodEntry: jumped to from KeBugCheck2 at the first instruction of its normal message
 * block (right after the "alternate display" flag test); runs the NT screen, then
 * resumes at the join point with every register as it was.
 * NtShutdownEntry: from the shutdown screen's bitmap lookup; ends in XP's idle loop.
 * NtHiberEntry: from the hibernation screen's bitmap lookup; resumes after its progress bar setup.
 */
#ifdef __x86_64__
/* Every hook is in the middle of a function (stack aligned, 32 bytes of home space at rsp), except
 * NtHiberPagesEntry, which is at the start of one. */
__asm__(
    ".section .text.entry,\"ax\",@progbits\n"
    ".globl NtBsodEntry\n"
    "NtBsodEntry:\n"                    /* nothing but rsp is used after the resume address */
    "    movq  %rsp, %rcx\n"
    "    call  NtBsodDisplay\n"
    "    jmp   *%rax\n"
    ".globl NtShutdownEntry\n"
    "NtShutdownEntry:\n"
    "    call  NtShutdownScreen\n"
    "    jmp   *%rax\n"
    ".globl NtHiberEntry\n"
    "NtHiberEntry:\n"
    "    call  NtHiberStart\n"
    "    jmp   *%rax\n"
    ".globl NtHiberEntry7\n"            /* replaces: rdtsc / mov rcx,[rbp+80h] */
    "NtHiberEntry7:\n"
    "    call  NtHiberStart7\n"
    "    movq  %rax, %r8\n"
    "    rdtsc\n"
    "    movq  0x80(%rbp), %rcx\n"
    "    jmp   *%r8\n"
    ".globl NtHiberPagesEntry\n"        /* replaces: mov [rsp+18h],rbx. rcx = context, r9 = pages */
    "NtHiberPagesEntry:\n"
    "    movq  %rbx, 0x18(%rsp)\n"
    "    pushq %rcx\n"
    "    pushq %rdx\n"
    "    pushq %r8\n"
    "    pushq %r9\n"
    "    subq  $0x28, %rsp\n"
    "    movq  %rcx, %rdx\n"
    "    movq  %r9, %rcx\n"
    "    call  NtHiberPages\n"
    "    addq  $0x28, %rsp\n"
    "    popq  %r9\n"
    "    popq  %r8\n"
    "    popq  %rdx\n"
    "    popq  %rcx\n"
    "    jmp   *%rax\n"
    ".text\n");
#else
__asm__(
    ".section .text.entry,\"ax\",@progbits\n"
    ".globl NtBsodEntry\n"
    "NtBsodEntry:\n"
    "    pushl $0\n"                     /* slot for the resume address */
    "    pushal\n"
    "    leal  36(%esp), %eax\n"         /* KeBugCheck2's esp */
    "    pushl %eax\n"
    "    call  NtBsodDisplay\n"
    "    addl  $4, %esp\n"
    "    movl  %eax, 32(%esp)\n"
    "    popal\n"
    "    ret\n"
    ".globl NtShutdownEntry\n"
    "NtShutdownEntry:\n"
    "    call  NtShutdownScreen\n"
    "    jmp   *%eax\n"
    ".globl NtHiberEntry\n"
    "NtHiberEntry:\n"
    "    call  NtHiberStart\n"
    "    jmp   *%eax\n"
    ".globl NtHiberEntry7\n"            /* replaces: push [edi+4Ch] / rdtsc */
    "NtHiberEntry7:\n"
    "    call  NtHiberStart7\n"
    "    movl  %eax, %ecx\n"
    "    pushl 0x4c(%edi)\n"
    "    rdtsc\n"
    "    jmp   *%ecx\n"
    ".globl NtHiberPagesEntry\n"        /* replaces: mov eax,[ebp+10h] / shl eax,12 */
    "NtHiberPagesEntry:\n"
    "    pushl %ebx\n"
    "    pushl 0x10(%ebp)\n"
    "    call  NtHiberPages\n"
    "    addl  $8, %esp\n"
    "    movl  %eax, %ecx\n"
    "    movl  0x10(%ebp), %eax\n"
    "    shll  $12, %eax\n"
    "    jmp   *%ecx\n"
    ".text\n");
#endif
