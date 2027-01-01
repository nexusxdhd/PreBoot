/*
 * PreBoot-2000-XP.exe - NT 4 / NT 5.0-1773 style boot, STOP, shutdown and hibernate screens for
 * Windows 2000 and XP, patching the PC's own kernels instead of shipping one.
 *
 * Install: for ntoskrnl.exe and ntkrnlpa.exe (whichever exist; on multiprocessor PCs these
 * are the MP kernels under the same names) the original is renamed to *_original.exe and
 * a patched copy takes its name. bootvid.dll is renamed to bootvid_original.dll and the
 * text-mode bootvid for that Windows version takes its place (2000's and XP's are not
 * interchangeable: VidResetDisplay takes no argument on 2000 and one on XP). boot.ini's
 * default entry gets /sos.
 * Uninstall renames the originals back.
 *
 *   PreBoot-2000-XP.exe                      interactive menu
 *   PreBoot-2000-XP.exe /install [/y]        install (/y: if a kernel cannot be patched, install
 *                                     only the text-mode boot screen without asking)
 *   PreBoot-2000-XP.exe /uninstall           put the original files back
 *   PreBoot-2000-XP.exe /patchfile IN OUT    patch the kernel file IN into OUT (changes nothing else)
 */
#include "common.h"
#include "ntpatch.h"

extern const BYTE BootvidXp[], BootvidXpEnd[], Bootvid2k[], Bootvid2kEnd[];

static const CHAR *Kernels[] = { "ntoskrnl.exe", "ntkrnlpa.exe" };
#define NKERNELS 2

/* "ntoskrnl.exe" -> "ntoskrnl_original.exe" */
static void OriginalName(CHAR *d, const CHAR *name)
{
    unsigned n = Len(name), dot = n;
    while (dot && name[dot - 1] != '.') dot--;
    memcpy(d, name, dot - 1); d[dot - 1] = 0;
    Cat(d, "_original"); Cat(d, name + dot - 1);
}

/* Rename sys\name to sys\name_original (once) so the patched copy can take its place. */
static BOOL KeepOriginal(const CHAR *name)
{
    CHAR cur[300], org[300], on[64];
    OriginalName(on, name);
    Path(cur, SysDir, name); Path(org, SysDir, on);
    if (Exists(org)) return TRUE;
    SuspendWfp(cur);
    if (!MoveFileExA(cur, org, 0)) { Fail("could not rename", cur); return FALSE; }
    Print("  renamed "); Print(name); Print(" to "); Print(on); Print("\r\n");
    return TRUE;
}

/* Put sys\name_original back as sys\name (and dllcache\name). */
static BOOL PutBackOriginal(const CHAR *name)
{
    CHAR cur[300], org[300], on[64]; DWORD size; BYTE *d;
    OriginalName(on, name);
    Path(cur, SysDir, name); Path(org, SysDir, on);
    if (!Exists(org)) return TRUE;
    if (!(d = ReadAll(org, &size))) { Fail("could not read", org); return FALSE; }
    if (HaveCache && !StageReplace(CacheDir, name, d, size)) return FALSE;
    if (SuspendWfp(cur) && MoveFileExA(org, cur, MOVEFILE_REPLACE_EXISTING)) {
        Print("  restored "); Print(name); Print(" from "); Print(on); Print("\r\n");
        return TRUE;
    }
    if (!MoveFileExA(org, cur, MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT)) { Fail("could not restore", cur); return FALSE; }
    Print("  "); Print(name); Print(" will be restored during the next restart\r\n");
    NeedSecondRestart = TRUE;
    return TRUE;
}

static void PrintSites(const NTSITES *S)
{
    Print("    STOP hook "); PrintHex(S->BsodSite);
    Print("  shutdown "); PrintHex(S->ShutdownSite);
    Print("  hibernate "); PrintHex(S->HiberSite); Print("/"); PrintHex(S->ProgressSite); Print("\r\n");
}

static int Install(void)
{
    BYTE *patched[NKERNELS] = { 0 };
    DWORD psize[NKERNELS] = { 0 }, i;
    BOOL present[NKERNELS] = { 0 }, failed = FALSE, kernels = TRUE, ok = TRUE;
    const BYTE *bootvid; DWORD bsize, build = 0;

    Print("\r\nInstalling NT 4 style screens...\r\n");

    /* 1. patch every kernel in memory first; change nothing unless all of them work */
    for (i = 0; i < NKERNELS; i++) {
        CHAR cur[300], org[300], on[64]; const CHAR *src; DWORD size; BYTE *in; NTSITES S;
        OriginalName(on, Kernels[i]);
        Path(cur, SysDir, Kernels[i]); Path(org, SysDir, on);
        if (!Exists(cur) && !Exists(org)) continue;
        present[i] = TRUE;
        src = Exists(org) ? org : cur;          /* re-install: always patch from the original */
        Print("  "); Print(Kernels[i]); Print(": ");
        if (!(in = ReadAll(src, &size))) { Print("cannot read "); Print(src); Print("\r\n"); failed = TRUE; continue; }
        if (!build) build = KernelBuild(in, size);
        PatchError = 0;
        if (!(patched[i] = PatchKernel(in, size, &psize[i], &S))) {
            Print("cannot be patched ("); Print(PatchError); Print(")\r\n"); failed = TRUE; continue;
        }
        Print("patched in memory\r\n"); PrintSites(&S);
    }
    if (!present[0]) { Print("  ERROR: "); Print(SysDir); Print("\\ntoskrnl.exe not found\r\n"); return 1; }

    /* the bootvid must match the kernel, whatever version Windows reports to this program */
    if (build == 2195)      { bootvid = Bootvid2k; bsize = (DWORD)(Bootvid2kEnd - Bootvid2k); Print("  Windows 2000 boot screen\r\n"); }
    else if (build >= 2600) { bootvid = BootvidXp; bsize = (DWORD)(BootvidXpEnd - BootvidXp); Print("  Windows XP boot screen\r\n"); }
    else { Print("  ERROR: unknown kernel build. Nothing was changed.\r\n"); return 1; }

    if (failed) {
        CHAR c = 0;
        Print("\r\n  Not every kernel on this PC could be patched, so none will be changed.\r\n"
              "  The text-mode boot screen can still be installed on its own.\r\n");
        if (AssumeYes) c = '1';
        else if (Interactive) {
            Print("\r\n  1  Install only the NT 4 text-mode boot screen\r\n  Q  Cancel\r\n\r\n  Choice: ");
            c = ReadKey();
        } else Print("  Run with /y to install only the boot screen.\r\n");
        if (c != '1') { Print("  Cancelled. Nothing was changed.\r\n"); return 1; }
        kernels = FALSE;
    }

    CreateDirectoryA(BackupDir, 0);
    Backup(BootIni, "boot.ini");

    /* 2. kernels: original -> *_original.exe, patched copy under the real name */
    if (kernels)
        for (i = 0; i < NKERNELS; i++) {
            if (!patched[i]) continue;
            if (!KeepOriginal(Kernels[i])) { ok = FALSE; break; }
            if (HaveCache) ok &= StageReplace(CacheDir, Kernels[i], patched[i], psize[i]);
            ok &= StageReplace(SysDir, Kernels[i], patched[i], psize[i]);
        }

    /* 3. text-mode bootvid */
    if (ok && KeepOriginal("bootvid.dll")) {
        if (HaveCache) ok &= StageReplace(CacheDir, "bootvid.dll", bootvid, bsize);
        ok &= StageReplace(SysDir, "bootvid.dll", bootvid, bsize);
    } else ok = FALSE;

    ok = ok && EditBootIni(FALSE);
    if (!ok) { Print("\r\nInstall did not complete; see the errors above. Run /uninstall to undo.\r\n"); return 1; }
    PrintRestart("installing");
    return 0;
}

static int Uninstall(void)
{
    BOOL ok = TRUE; DWORD i;
    Print("\r\nRestoring the original Windows files...\r\n");
    for (i = 0; i < NKERNELS; i++) ok &= PutBackOriginal(Kernels[i]);
    ok &= PutBackOriginal("bootvid.dll");
    ok &= RestoreBootIni();
    if (!ok) { Print("\r\nUninstall did not complete; see the errors above.\r\n"); return 1; }
    PrintRestart("uninstalling");
    return 0;
}

/* /patchfile IN OUT */
static int PatchFile(const CHAR *cmd)
{
    CHAR in[300], out[300]; CHAR *d; DWORD size, osize; BYTE *b, *r; NTSITES S; int k;
    while (*cmd && !(StartsWithI(cmd, "/patchfile") || StartsWithI(cmd, "-patchfile"))) cmd++;
    cmd += 10;
    for (k = 0; k < 2; k++) {
        while (*cmd == ' ') cmd++;
        d = k ? out : in;
        if (*cmd == '"') { cmd++; while (*cmd && *cmd != '"') *d++ = *cmd++; if (*cmd) cmd++; }
        else while (*cmd && *cmd != ' ') *d++ = *cmd++;
        *d = 0;
    }
    if (!in[0] || !out[0]) { Print("usage: PreBoot-2000-XP.exe /patchfile IN OUT\r\n"); return 1; }
    if (!(b = ReadAll(in, &size))) { Fail("could not read", in); return 1; }
    if (!(r = PatchKernel(b, size, &osize, &S))) { Print("cannot patch "); Print(in); Print(": "); Print(PatchError); Print("\r\n"); return 1; }
    if (!WriteAll(out, r, osize)) { Fail("could not write", out); return 1; }
    Print("patched "); Print(in); Print(" -> "); Print(out); Print("\r\n"); PrintSites(&S);
    return 0;
}

void WINAPI Entry(void)
{
    const CHAR *cmd = GetCommandLineA();
    const CHAR *name;
    int rc = 1, family;
    CHAR choice;

    Print("PreBoot for 32-bit Windows 2000 and XP\r\n"
          "NT 4 / NT 5.0 build 1773 boot, STOP, shutdown and hibernate screens\r\n\r\n");
    family = WindowsFamily(&name);
    if (family == FAMILY_VISTA7 || family == FAMILY_8TO11 || !IsWindows2000OrXP()) {
        if (family == FAMILY_VISTA7 || family == FAMILY_8TO11) {
            Print("This PC runs "); Print(name); Print(". This patcher is only for Windows 2000 and XP.\r\n"
                  "Please run the correct version instead:\r\n"
                  "  32-bit Windows: PreBoot-Vista-10-x86.exe\r\n"
                  "  64-bit Windows: PreBoot-Vista-11-x64.exe\r\n"
                  "Nothing was changed.\r\n");
        } else Print("This installer is for Windows 2000 and XP (32-bit) only. Nothing was changed.\r\n");
        /* started by double-click: keep the window open */
        if (!HasArg(cmd, "install") && !HasArg(cmd, "uninstall") && !HasArg(cmd, "patchfile") && !HasArg(cmd, "?") && !HasArg(cmd, "help")) {
            Print("\r\nPress Enter to exit.");
            ReadKey();
        }
        ExitProcess(1);
    }
    InitPaths();
    InitSfc();
    AssumeYes = HasArg(cmd, "y");

    if (HasArg(cmd, "?") || HasArg(cmd, "help")) {
        Print("Usage: PreBoot-2000-XP.exe [/install [/y] | /uninstall | /patchfile IN OUT]\r\n"
              "  (no options)       menu\r\n"
              "  /install           patch this PC's kernels and install the boot screen\r\n"
              "  /y                 if a kernel cannot be patched, install only the boot screen\r\n"
              "  /uninstall         put the original files back\r\n"
              "  /patchfile IN OUT  patch one kernel file into another, nothing else\r\n");
        ExitProcess(0);
    }

    if (HasArg(cmd, "patchfile")) rc = PatchFile(cmd);
    else if (HasArg(cmd, "install")) rc = Install();
    else if (HasArg(cmd, "uninstall")) rc = Uninstall();
    else {
        Interactive = TRUE;
        Print("  1  Install (patch this PC's kernels)\r\n  2  Uninstall (restore original files)\r\n  Q  Quit\r\n\r\nChoice: ");
        choice = ReadKey();
        if (choice == '1') rc = Install();
        else if (choice == '2') rc = Uninstall();
        else rc = 0;
        Print("\r\nPress Enter to exit.");
        ReadKey();
    }
    ExitProcess((DWORD)rc);
}
