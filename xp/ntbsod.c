/*
 * NT 4 / NT 5.0-1773 style bugcheck screen for XP SP3 x86 ntoskrnl.
 * Replaces KeBugCheck2's display block (0x45C2C8..0x45C427) with the NT layout:
 *
 *   *** STOP: 0x000000D1 (0x...,0x...,0x...,0x...)
 *   DRIVER_IRQL_NOT_LESS_OR_EQUAL
 *
 *   CPUID:GenuineIntel 6.7.1 irql:1f SYSVER 0xf0000a28
 *
 *   Dll Base DateStmp - Name               Dll Base DateStmp - Name
 *   ...
 *   Address  dword dump   Build [2600]                           - Name
 *   ...
 *
 * Linked flat into the .ntbsod section. Built -fPIC with hidden symbols so every
 * reference is PC-relative: no base relocations. Kernel addresses are not linked in:
 * they come from NtKSym[], which the patcher fills for whichever XP kernel it patches,
 * so the same code works in ntoskrnl/ntkrnlpa/ntkrnlmp/ntkrpamp and other builds.
 */
#pragma GCC visibility push(hidden)
#include "ntbsod-syms.h"
#include "bugnames.h"     /* in vista\kernel, shared with the Vista to 11 version */

typedef unsigned char  UCHAR;
typedef unsigned short USHORT;
typedef unsigned long  ULONG;

#define NTAPI __attribute__((stdcall))

typedef struct _LIST_ENTRY { struct _LIST_ENTRY *Flink, *Blink; } LIST_ENTRY;
typedef struct { USHORT Length, MaximumLength; USHORT *Buffer; } UNICODE_STRING;
typedef struct {
    LIST_ENTRY     InLoadOrderLinks;    /* 0x00 */
    ULONG          Reserved[4];         /* 0x08 */
    UCHAR         *DllBase;             /* 0x18 */
    void          *EntryPoint;          /* 0x1c */
    ULONG          SizeOfImage;         /* 0x20 */
    UNICODE_STRING FullDllName;         /* 0x24 */
    UNICODE_STRING BaseDllName;         /* 0x2c */
} KLDR_ENTRY;

/* Filled by the patcher (NtKSym[i] = RVA(symbol) - RVA(NtKSym)); volatile so the
 * placeholder values are never folded in at compile time. */
volatile long NtKSym[K_COUNT] = { 1 };
#define KADDR(i) ((void *)((char *)NtKSym + NtKSym[i]))

#define InbvDisplayString(s)          ((void  (NTAPI *)(const char *))KADDR(K_InbvDisplayString))(s)
#define InbvSetTextColor(c)           ((ULONG (NTAPI *)(ULONG))KADDR(K_InbvSetTextColor))(c)
#define InbvEnableDisplayString(e)    ((UCHAR (NTAPI *)(UCHAR))KADDR(K_InbvEnableDisplayString))(e)
#define InbvAcquireDisplayOwnership() ((void  (NTAPI *)(void))KADDR(K_InbvAcquireDisplayOwnership))()
#define InbvResetDisplay()            ((UCHAR (NTAPI *)(void))KADDR(K_InbvResetDisplay))()
#define InbvSolidColorFill(a,b,c,d,e) ((void  (NTAPI *)(ULONG, ULONG, ULONG, ULONG, ULONG))KADDR(K_InbvSolidColorFill))(a,b,c,d,e)
#define KeSprintf                     ((int (*)(char *, const char *, ...))KADDR(K_Sprintf))
#define MmIsAddressValid(p)           ((UCHAR (NTAPI *)(const void *))KADDR(K_MmIsAddressValid))(p)
#define IatKeGetCurrentIrql           (*(UCHAR (NTAPI **)(void))KADDR(K_IatKeGetCurrentIrql))   /* HAL import slot */
#define NtBuildNumber                 (*(volatile ULONG *)KADDR(K_NtBuildNumber))
#define KeLoaderBlock                 (*(LIST_ENTRY * volatile *)KADDR(K_KeLoaderBlock))        /* LoadOrderListHead first */
#define PsLoadedModuleList            (*(LIST_ENTRY *)KADDR(K_PsLoadedModuleList))
#define IopDumpControlBlock           (NtKSym[K_IopDumpControlBlock] ? *(UCHAR * volatile *)KADDR(K_IopDumpControlBlock) : (UCHAR *)0)
#define KiBugCheckData                ((volatile ULONG *)KADDR(K_KiBugCheckData))

#define DRIVER_ROWS 17
#define STACK_ROWS  15     /* XP's crash-dump output adds trailing lines; more rows would scroll */

static int Valid(const void *p) { return MmIsAddressValid(p); }

static LIST_ENTRY *ModuleList(void) { return KeLoaderBlock ? KeLoaderBlock : &PsLoadedModuleList; }

static int EntryValid(const LIST_ENTRY *e) { return Valid(e) && Valid((const UCHAR *)e + sizeof(KLDR_ENTRY) - 1); }

static KLDR_ENTRY *FindModule(ULONG va)
{
    LIST_ENTRY *head = ModuleList(), *e;
    int n = 0;
    if (!Valid(head)) return 0;
    for (e = head->Flink; e != head && n < 512; e = e->Flink, n++) {
        KLDR_ENTRY *m = (KLDR_ENTRY *)e;
        if (!EntryValid(e)) return 0;
        if (va >= (ULONG)m->DllBase && va < (ULONG)m->DllBase + m->SizeOfImage) return m;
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

    InbvDisplayString("Dll Base DateStmp - Name               Dll Base DateStmp - Name\n");
    if (!Valid(head)) return;
    for (e = head->Flink; e != head && rows < DRIVER_ROWS && n < 512; e = e->Flink, n++) {
        KLDR_ENTRY *m = (KLDR_ENTRY *)e;
        if (!EntryValid(e)) break;
        ModuleName(m, name, sizeof(name));
        KeSprintf(buf, "%08lx %08lx - %-18.18s ", (ULONG)m->DllBase, TimeDateStamp(m), name);
        InbvDisplayString(buf);
        if (++col == 2) { InbvDisplayString("\n"); col = 0; rows++; }
    }
    if (col) InbvDisplayString("\n");
}

static void StackDump(ULONG *sp)
{
    char buf[96], name[32];
    ULONG *p, *top = sp + 0x800;
    ULONG thread, initial;
    int rows = 0, i;

    __asm__ volatile ("movl %%fs:0x124, %0" : "=r"(thread));
    if (Valid((void *)(thread + 0x18))) {
        initial = *(ULONG *)(thread + 0x18);               /* KTHREAD.InitialStack */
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

/* The NT name of the STOP code. The kernel's own text is a sentence for some codes ("The end-user manually
 * generated the crashdump."), which NT 4 never showed. Leaves the cursor on the line. */
static void BugName(ULONG code)
{
    const char *p;
    for (p = BugNames; p[2]; ) {
        if (code == (((ULONG)(UCHAR)p[1] << 8) | (UCHAR)p[0])) { InbvDisplayString(p + 2); return; }
        for (p += 2; *p; p++) ;
        p++;
    }
}

/* Returns where KeBugCheck2 resumes (its callbacks / crash dump). */
void *NtBsodDisplay(ULONG *sp)
{
    char buf[96];
    ULONG v[4], sig, a, b, c, d;
    const UCHAR *dcb;

    KeSprintf(buf, "\n*** STOP: 0x%08lX (0x%08lX,0x%08lX,0x%08lX,0x%08lX)\n",
              KiBugCheckData[0], KiBugCheckData[1], KiBugCheckData[2], KiBugCheckData[3], KiBugCheckData[4]);
    InbvDisplayString(buf);
    BugName(KiBugCheckData[0] & 0xEFFFFFFF);               /* bit 28 = driver fault already analysed */

    __asm__ volatile ("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0));
    v[0] = b; v[1] = d; v[2] = c; v[3] = 0;
    __asm__ volatile ("cpuid" : "=a"(sig), "=b"(b), "=c"(c), "=d"(d) : "a"(1));
    KeSprintf(buf, "\n\nCPUID:%.12s %x.%x.%x irql:%x SYSVER 0x%08lx\n\n", (char *)v,
              (sig >> 8) & 0xF, (sig >> 4) & 0xF, sig & 0xF, IatKeGetCurrentIrql(), NtBuildNumber);
    InbvDisplayString(buf);

    DriverTable();
    StackDump(sp);
    InbvDisplayString("\n");

    /* NT shows the footer only when no crash dump is going to be written. */
    dcb = IopDumpControlBlock;
    if (!dcb || !Valid(dcb + 1) || !(dcb[1] & 3))
        InbvDisplayString("Restart and set the recovery options in the system control panel\n"
                          "or the /CRASHDEBUG system start option. If this message reappears,\n"
                          "contact your system administrator or technical support group.\n");
    return KADDR(K_BugCheckDisplayDone);
}

/* 1773's shutdown screen, in place of XP's "It's now safe to turn off" bitmaps.
 * The display is already owned and cleared when we get here. Returns XP's idle loop. */
void *NtShutdownScreen(void)
{
    InbvSetTextColor(15);
    InbvDisplayString("\n\nTemporary shutdown screen\n\n\n"
                      "The system may be powered off now\n");
    return KADDR(K_PopShutdownIdle);
}

/* 1773's hibernation screen header, in place of XP's "Hibernating" bitmaps + progress
 * bar. The live "PopSave: N%\r" line under it comes from XP's own (1773-derived)
 * PopUpdateHiberProgress text path, which the patch script forces on. */
void *NtHiberStart(void)
{
    InbvEnableDisplayString(1);
    InbvAcquireDisplayOwnership();
    InbvResetDisplay();
    InbvSolidColorFill(0, 0, 639, 479, 4);
    InbvSetTextColor(15);
    InbvDisplayString("Temporary hiber status\n");
    return KADDR(K_PopHiberDisplayDone);
}

/*
 * NtBsodEntry: jumped to from KeBugCheck2 at the first instruction of its normal message
 * block (right after the "alternate display" flag test); runs the NT screen, then
 * resumes at the join point with every register as it was.
 * NtShutdownEntry: from the shutdown screen's bitmap lookup; ends in XP's idle loop.
 * NtHiberEntry: from the start of the hibernation display setup.
 */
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
    ".text\n");
