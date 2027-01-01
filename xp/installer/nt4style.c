/*
 * NT4Style.exe - installs the NT 4 / NT 5.0-1773 style boot, bugcheck, shutdown and
 * hibernate screens on Windows XP SP3 (x86). Single file: the patched ntoskrnl.exe and
 * the text-mode bootvid.dll are embedded (payload.s). Only for PCs whose ntoskrnl.exe is
 * the exact XP SP3 5.1.2600.5512 uniprocessor kernel (PreBoot-2000-XP.exe patches any kernel).
 *
 *   NT4Style.exe              interactive menu
 *   NT4Style.exe /install     install   (unsupported kernel: /y = boot screen only,
 *                                         /force = install the patched kernel anyway)
 *   NT4Style.exe /uninstall   restore the original files
 *
 * Originals go to %windir%\NT4Style.
 */
#include "common.h"

extern const BYTE KernelData[], KernelDataEnd[], BootvidData[], BootvidDataEnd[];

/* The untouched kernel the patch was made from: XP SP3 5.1.2600.5512, uniprocessor. */
#ifndef ORIG_KERNEL_SIZE
#error ORIG_KERNEL_SIZE/ORIG_KERNEL_CRC come from build-installer.ps1
#endif

static int Install(void)
{
    CHAR krnl[300], bv[300];
    DWORD ksize = (DWORD)(KernelDataEnd - KernelData), bsize = (DWORD)(BootvidDataEnd - BootvidData);
    DWORD size, crc;
    BYTE *cur;
    BOOL kernel = TRUE, ok = TRUE;

    Print("\r\nInstalling NT 4 style screens...\r\n");
    Path(krnl, SysDir, "ntoskrnl.exe");
    Path(bv, SysDir, "bootvid.dll");

    if (!(cur = ReadAll(krnl, &size))) { Fail("could not read", krnl); return 1; }
    crc = Crc32(cur, size);
    if (size == ksize && crc == Crc32(KernelData, ksize)) {
        Print("  kernel: already patched\r\n");
    } else if (size == ORIG_KERNEL_SIZE && crc == ORIG_KERNEL_CRC) {
        Print("  kernel: XP SP3 5.1.2600.5512 (supported)\r\n");
    } else {
        int mode = 0;   /* 0 cancel, 1 boot screen only, 2 override */
        Print("  kernel: this ntoskrnl.exe is not the XP SP3 5.1.2600.5512 uniprocessor\r\n"
              "          kernel (size "); PrintHex(size); Print(", crc "); PrintHex(crc); Print(").\r\n"
              "          It may be another service pack, a hotfixed kernel or a\r\n"
              "          multiprocessor kernel. PreBoot-2000-XP.exe can patch it instead.\r\n");
        if (Force) mode = 2;
        else if (AssumeYes) mode = 1;
        else if (Interactive) {
            CHAR c;
            Print("\r\n  1  Install only the NT 4 text-mode boot screen (safe; keeps the XP\r\n"
                  "     STOP, shutdown and hibernate screens)\r\n"
                  "  2  OVERRIDE: install the patched SP3 kernel anyway (risky)\r\n"
                  "  Q  Cancel\r\n\r\n  Choice: ");
            c = ReadKey();
            mode = c == '1' ? 1 : c == '2' ? 2 : 0;
        } else {
            Print("  Run with /y to install only the boot screen, or /force to override (risky).\r\n");
        }
        if (mode == 0) { Print("  Cancelled. Nothing was changed.\r\n"); return 1; }
        if (mode == 1) kernel = FALSE;
        else {
            Print("\r\n  ****************************** RISK NOTICE ******************************\r\n"
                  "  The built-in kernel was made from Windows XP SP3 5.1.2600.5512\r\n"
                  "  (uniprocessor) and was only tested with that exact file. Yours is\r\n"
                  "  different. Forcing it can:\r\n"
                  "   - stop Windows from starting (STOP error or endless reboot), even in\r\n"
                  "     Safe Mode, because every boot entry uses this kernel;\r\n"
                  "   - break drivers, hotfixes or service packs that expect your kernel;\r\n"
                  "   - fail on multiprocessor/multi-core PCs, which use another kernel.\r\n"
                  "  Your current kernel will be backed up to:\r\n"
                  "     "); Print(BackupDir); Print("\\ntoskrnl.exe\r\n"
                  "  If Windows no longer starts, boot the XP CD's Recovery Console and run:\r\n"
                  "     copy "); Print(BackupDir); Print("\\ntoskrnl.exe\r\n"
                  "          "); Print(SysDir); Print("\\ntoskrnl.exe\r\n"
                  "  (one command, on one line). You use this override at your own risk.\r\n"
                  "  *************************************************************************\r\n\r\n");
            if (Interactive) {
                Print("  Type YES and press Enter to install anyway (anything else cancels): ");
                if (!TypedYes()) { Print("  Cancelled. Nothing was changed.\r\n"); return 1; }
            } else Print("  /force given: installing the patched kernel anyway.\r\n");
            Print("\r\n");
        }
    }

    CreateDirectoryA(BackupDir, 0);
    /* back up whatever kernel is there now (original or not), unless it is already ours */
    if (kernel && !(size == ksize && crc == Crc32(KernelData, ksize))) Backup(krnl, "ntoskrnl.exe");
    { DWORD s2; BYTE *b = ReadAll(bv, &s2);
      if (b && !(s2 == bsize && Crc32(b, s2) == Crc32(BootvidData, bsize))) Backup(bv, "bootvid.dll"); }
    Backup(BootIni, "boot.ini");

    /* dllcache first: it is where WFP would restore a system32 copy from */
    if (kernel) {
        if (HaveCache) ok &= StageReplace(CacheDir, "ntoskrnl.exe", KernelData, ksize);
        ok &= StageReplace(SysDir, "ntoskrnl.exe", KernelData, ksize);
    }
    if (HaveCache) ok &= StageReplace(CacheDir, "bootvid.dll", BootvidData, bsize);
    ok &= StageReplace(SysDir, "bootvid.dll", BootvidData, bsize);
    ok &= EditBootIni(kernel);

    if (!ok) { Print("\r\nInstall did not complete; see the errors above. Run /uninstall to undo.\r\n"); return 1; }
    PrintRestart("installing");
    return 0;
}

static BOOL RestoreFile(const CHAR *name)
{
    CHAR bak[300]; DWORD size; BYTE *d; BOOL ok = TRUE;
    Path(bak, BackupDir, name);
    if (!(d = ReadAll(bak, &size))) { Print("  (no backup of "); Print(name); Print(", left as is)\r\n"); return TRUE; }
    if (HaveCache) ok &= StageReplace(CacheDir, name, d, size);
    ok &= StageReplace(SysDir, name, d, size);
    return ok;
}

static int Uninstall(void)
{
    BOOL ok = TRUE;
    Print("\r\nRestoring the original Windows XP files...\r\n");
    if (!Exists(BackupDir)) { Print("  Nothing to restore: "); Print(BackupDir); Print(" not found.\r\n"); return 1; }
    ok &= RestoreFile("ntoskrnl.exe");
    ok &= RestoreFile("bootvid.dll");
    ok &= RestoreBootIni();
    if (!ok) { Print("\r\nUninstall did not complete; see the errors above.\r\n"); return 1; }
    PrintRestart("uninstalling");
    return 0;
}

void WINAPI Entry(void)
{
    const CHAR *cmd = GetCommandLineA();
    int rc = 1;
    CHAR choice;

    Print("NT 4 Style for Windows XP - NT 4 / NT 5.0 build 1773 boot, STOP, shutdown and hibernate screens\r\n\r\n");
    if (!IsWindowsXP()) { Print("This installer is for Windows XP (32-bit) only.\r\n"); ExitProcess(1); }
    InitPaths();
    InitSfc();
    AssumeYes = HasArg(cmd, "y");
    Force = HasArg(cmd, "force");

    if (HasArg(cmd, "?") || HasArg(cmd, "help")) {
        Print("Usage: NT4Style.exe [/install | /uninstall] [/y] [/force]\r\n"
              "  (no options)  menu\r\n"
              "  /install      install\r\n"
              "  /uninstall    restore the original files\r\n"
              "  /y            on an unsupported kernel, install only the boot screen\r\n"
              "  /force        on an unsupported kernel, install the patched SP3 kernel anyway (RISKY)\r\n");
        ExitProcess(0);
    }

    if (HasArg(cmd, "install")) rc = Install();
    else if (HasArg(cmd, "uninstall")) rc = Uninstall();
    else {
        Interactive = TRUE;
        Print("  1  Install\r\n  2  Uninstall (restore original files)\r\n  Q  Quit\r\n\r\nChoice: ");
        choice = ReadKey();
        if (choice == '1') rc = Install();
        else if (choice == '2') rc = Uninstall();
        else rc = 0;
        Print("\r\nPress Enter to exit.");
        ReadKey();
    }
    ExitProcess((DWORD)rc);
}
