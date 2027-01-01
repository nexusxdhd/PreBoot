/*
 * PreBoot-Vista-10-x86.exe (32-bit) and PreBoot-Vista-11-x64.exe (64-bit) - NT 4 / NT 5.0-1773 style boot, STOP, shutdown and
 * hibernation screens for Windows Vista, 7, 8, 8.1, 10 and 11. Patches the PC's own kernels. 32-bit: ntoskrnl.exe and
 * ntkrnlpa.exe, and installs a text-mode boot video driver. 64-bit (built with NT4_X64): ntoskrnl.exe, which on
 * Vista and 7 gets the video driver built in, and on 8 and later the driver file; a 64-bit program, so it cannot start on 32-bit Windows. PreBoot-Vista-10-x86.exe does
 * start on 64-bit Windows, and says to use the other one. The originals stay next to them as *_nt4orig.* (a name of our own, so that a *_original file from another mod is never touched)
 *
 *   PreBoot-Vista-10-x86.exe                      menu
 *   PreBoot-Vista-10-x86.exe /install [/y]        install (/y: do not ask)
 *   PreBoot-Vista-10-x86.exe /uninstall           put the original files back
 *   PreBoot-Vista-10-x86.exe /patchfile IN OUT    patch the kernel file IN into OUT (changes nothing else)
 *
 * The patched files are not signed by Microsoft. This program does not touch the boot
 * loader; a PC whose boot loader still checks signatures only starts with them through F8,
 * "Disable Driver Signature Enforcement".
 */
#include "common.h"
#include "ntpatch6.h"

#ifdef NT4_X64
#define EXE "PreBoot-Vista-11-x64.exe"
#else
#define EXE "PreBoot-Vista-10-x86.exe"
#endif
extern const BYTE BootvidData[], BootvidDataEnd[];

IMP BOOL WINAPI FlushFileBuffers(HANDLE);
IMP BOOL WINAPI OpenProcessToken(HANDLE, DWORD, HANDLE *);
IMP BOOL WINAPI LookupPrivilegeValueA(const CHAR *, const CHAR *, void *);
IMP BOOL WINAPI AdjustTokenPrivileges(HANDLE, BOOL, void *, DWORD, void *, DWORD *);
IMP BOOL WINAPI GetFileSecurityA(const CHAR *, DWORD, void *, DWORD, DWORD *);
IMP BOOL WINAPI SetFileSecurityA(const CHAR *, DWORD, void *);
IMP BOOL WINAPI ConvertStringSecurityDescriptorToSecurityDescriptorA(const CHAR *, DWORD, void **, DWORD *);

#define OWNER 1
#define GROUP 2
#define DACL  4

#ifdef NT4_X64
static const CHAR *Files[] = { "ntoskrnl.exe", "bootvid.dll" };
#define NFILES   2
#define BOOTVID  1              /* 8 and later only: Vista's and 7's x64 kernels never load bootvid.dll */
#else
static const CHAR *Files[] = { "ntoskrnl.exe", "ntkrnlpa.exe", "bootvid.dll" };
#define NFILES   3
#define BOOTVID  2
#endif

typedef struct { DWORD sd[256]; BOOL ok; } SECURITY;

#ifndef NT4_X64
static BOOL Is64;               /* 64-bit Windows */
#endif

static void EnablePrivilege(const CHAR *name)
{
    HANDLE t; struct { DWORD n, luid[2], attr; } tp;
    if (!OpenProcessToken((HANDLE)(long)-1, 0x28, &t)) return;
    tp.n = 1; tp.attr = 2;
    if (LookupPrivilegeValueA(0, name, tp.luid)) AdjustTokenPrivileges(t, FALSE, &tp, 0, 0, 0);
    CloseHandle(t);
}

/* Vista's system files belong to TrustedInstaller. Remember the file's owner and permissions,
 * then let administrators change it; GiveBack() undoes that. */
static BOOL TakeFile(const CHAR *path, SECURITY *s)
{
    void *own, *acl; DWORD n;
    s->ok = GetFileSecurityA(path, OWNER | GROUP | DACL, s->sd, sizeof(s->sd), &n);
    if (!s->ok) return FALSE;
    /* SE_DACL_AUTO_INHERITED is only kept when SE_DACL_AUTO_INHERIT_REQ is set as well */
    if (((WORD *)s->sd)[1] & 0x400) ((WORD *)s->sd)[1] |= 0x100;
    return ConvertStringSecurityDescriptorToSecurityDescriptorA("O:BA", 1, &own, 0) &&
           ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;BU)", 1, &acl, 0) &&
           SetFileSecurityA(path, OWNER, own) && SetFileSecurityA(path, DACL, acl);
}

static void GiveBack(const CHAR *path, SECURITY *s)
{
    if (s->ok && !SetFileSecurityA(path, OWNER | GROUP | DACL, s->sd)) Fail("could not restore the permissions of", path);
}

/* Get everything written so far onto the disk, so that a power cut right after
 * installing cannot leave Windows without a kernel. */
static void FlushDisk(void)
{
    CHAR v[8] = "\\\\.\\C:"; HANDLE h;
    v[4] = WinDir[0];
    h = CreateFileA(v, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);
    if (h == INVALID_HANDLE_VALUE || !FlushFileBuffers(h)) Print("  (could not flush the disk; restart Windows normally, do not cut the power)\r\n");
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

/* "ntoskrnl.exe" -> "ntoskrnl_nt4orig.exe" */
static void OriginalName(CHAR *d, const CHAR *name)
{
    unsigned dot = Len(name) - 4;
    memcpy(d, name, dot); d[dot] = 0;
    Cat(d, "_nt4orig"); Cat(d, name + dot);
}

/* Is this file one of ours? Kernels carry a .ntbsod section; the driver names itself. */
static BOOL IsOurs(DWORD i, BYTE *b, DWORD size)
{
    static const WORD tag[] = { 'N', 'T', ' ', '4', ' ', 'S', 't', 'y', 'l', 'e' };
    DWORD o, k;
    if (i != BOOTVID) return KernelIsPatched(b, size);
    for (o = 0; o + sizeof(tag) <= size; o += 2) {
        for (k = 0; k < 10 && *(const WORD *)(b + o + 2 * k) == tag[k]; k++) ;
        if (k == 10) return TRUE;
    }
    return FALSE;
}

static BOOL SameFile(const CHAR *path, const BYTE *data, DWORD size)
{
    DWORD n, i; BYTE *b = ReadAll(path, &n);
    if (!b || n != size) return FALSE;
    for (i = 0; i < n; i++) if (b[i] != data[i]) return FALSE;
    return TRUE;
}

/* cur becomes org (unless cur is already ours), data becomes cur. Undoes itself on failure. */
static BOOL Swap(const CHAR *name, const CHAR *cur, const CHAR *org, const BYTE *data, DWORD size, BOOL ours)
{
    CHAR staged[300]; SECURITY sec, old; BOOL ok;
    Path(staged, SysDir, name); staged[Len(staged) - 3] = 0; Cat(staged, "nt4");
    if (!WriteAll(staged, data, size) || !SameFile(staged, data, size)) { Fail("could not write", staged); DeleteFileA(staged); return FALSE; }
    if (!TakeFile(cur, &sec)) { Fail("could not get access to", cur); GiveBack(cur, &sec); DeleteFileA(staged); return FALSE; }
    if (ours) ok = MoveFileExA(staged, cur, MOVEFILE_REPLACE_EXISTING);
    else {
        if (Exists(org)) TakeFile(org, &old);       /* left from before a Windows update replaced our file */
        ok = MoveFileExA(cur, org, MOVEFILE_REPLACE_EXISTING);
        if (ok) {
            GiveBack(org, &sec);
            ok = MoveFileExA(staged, cur, 0);
            if (!ok) { TakeFile(org, &old); MoveFileExA(org, cur, 0); }
        }
    }
    if (!ok) { Fail("could not replace", cur); DeleteFileA(staged); }
    GiveBack(cur, &sec);
    if (ok) { Print("  replaced "); Print(name); Print("\r\n"); }
    return ok;
}

static BOOL PutBack(DWORD i)
{
    CHAR cur[300], org[300], on[64]; SECURITY a, b; BYTE *d; DWORD size; BOOL ok;
    OriginalName(on, Files[i]); Path(cur, SysDir, Files[i]); Path(org, SysDir, on);
    if (!Exists(org)) return TRUE;
    if (Exists(cur)) {
        if (!(d = ReadAll(cur, &size))) { Fail("could not read", cur); return FALSE; }
        if (!IsOurs(i, d, size)) {
            if (SameFile(org, d, size)) {           /* Windows repaired itself; only our copy is left over */
                TakeFile(org, &b);
                if (!DeleteFileA(org)) { Fail("could not delete", org); GiveBack(org, &b); return FALSE; }
                Print("  "); Print(Files[i]); Print(" was already the original\r\n");
                return TRUE;
            }
            Print("  "); Print(Files[i]); Print(" is not a patched file (Windows may have updated it), so it was left as is\r\n");
            return TRUE;
        }
        if (!TakeFile(cur, &a)) { Fail("could not get access to", cur); GiveBack(cur, &a); return FALSE; }
    } else a.ok = FALSE;
    if (!TakeFile(org, &b)) { Fail("could not get access to", org); GiveBack(org, &b); GiveBack(cur, &a); return FALSE; }
    ok = MoveFileExA(org, cur, MOVEFILE_REPLACE_EXISTING);
    if (!ok) { Fail("could not restore", cur); GiveBack(org, &b); GiveBack(cur, &a); return FALSE; }
    GiveBack(cur, &b);
    Print("  restored "); Print(Files[i]); Print("\r\n");
    return TRUE;
}

static int Uninstall(void)
{
    BOOL ok = TRUE; DWORD i;
    Print("\r\nRestoring the original Windows files...\r\n");
    for (i = 0; i < NFILES; i++) ok &= PutBack(i);
    FlushDisk();
    if (!ok) { Print("\r\nUninstall did not complete; see the errors above.\r\n"); return 1; }
    Print("\r\nDone. Restart Windows to finish.\r\n");
    return 0;
}

static int Install(void)
{
    const BYTE *data[NFILES] = { 0 }; DWORD size[NFILES] = { 0 }, i, n;
    BOOL ours[NFILES] = { 0 };
    CHAR cur[300], org[300], on[64];

    Print("\r\nChecking this PC's files...\r\n");
    for (i = 0; i < NFILES; i++) {
        BYTE *b;
#ifdef NT4_X64
        if (i == BOOTVID && !IsNt8(WindowsBuild) && !IsNt11(WindowsBuild)) continue;
#endif
        OriginalName(on, Files[i]); Path(cur, SysDir, Files[i]); Path(org, SysDir, on);
        if (!Exists(cur)) {
            if (i == 1 && i != BOOTVID) continue;   /* ntkrnlpa.exe is optional */
            Print("  ERROR: "); Print(cur); Print(" not found\r\n"); return 1;
        }
        if (!(b = ReadAll(cur, &n))) { Fail("could not read", cur); return 1; }
        ours[i] = IsOurs(i, b, n);
        if (ours[i] && !Exists(org)) { Print("  ERROR: "); Print(Files[i]); Print(" is already patched, but its original is missing\r\n"); return 1; }
        if (i == BOOTVID) { data[i] = BootvidData; size[i] = (DWORD)(BootvidDataEnd - BootvidData); continue; }
        if (ours[i] && !(b = ReadAll(org, &n))) { Fail("could not read", org); return 1; }
        PatchError = 0;
        data[i] = PatchKernel(b, n, &size[i]);
        Print("  "); Print(Files[i]);
        if (!data[i]) { Print(" cannot be patched: "); Print(PatchError); Print(".\r\n  Nothing was changed.\r\n"); return 1; }
        Print(" can be patched\r\n");
    }

    if (IsUntested(WindowsBuild))
        Print("\r\n  NOT TESTED: nobody has started this version of Windows with the patch yet. Only the patching\r\n"
              "  of its files was checked. Have a way to put the original files back.\r\n");
    if (!AssumeYes) {
        if (IsNt8(WindowsBuild) || IsNt11(WindowsBuild))
        Print("\r\n  WARNING: the patched files are not signed by Microsoft. Unless this PC's boot loader\r\n"
              "  has already been changed to accept that, a normal start will fail, and Windows then\r\n"
              "  repairs itself, which puts the original files back. Without such a boot loader:\r\n"
              "  EVERY time, hold Shift, click Restart, then choose Troubleshoot, Advanced options,\r\n"
              "  Startup Settings, Restart, and press 7 (Disable driver signature enforcement).\r\n"
              "  Try this in a virtual machine or on a PC you can restore.\r\n\r\n"
              "  Type YES to install: ");
        else
        Print("\r\n  WARNING: the patched files are not signed by Microsoft. Unless this PC's boot loader\r\n"
              "  has already been changed to accept that, Windows will NOT start normally: press F8\r\n"
              "  at EVERY start and choose \"Disable Driver Signature Enforcement\".\r\n"
              "  Try this in a virtual machine or on a PC you can restore.\r\n\r\n"
              "  Type YES to install: ");
        if (!TypedYes()) { Print("  Cancelled. Nothing was changed.\r\n"); return 1; }
    }

    Print("\r\nInstalling...\r\n");
    for (i = 0; i < NFILES; i++) {
        if (!data[i]) continue;
        OriginalName(on, Files[i]); Path(cur, SysDir, Files[i]); Path(org, SysDir, on);
        if (Swap(Files[i], cur, org, data[i], size[i], ours[i])) continue;
        Print("\r\nInstall failed, so the original files are being put back.\r\n");
        Uninstall();
        return 1;
    }
    FlushDisk();
    Print("\r\nDone. The originals are kept as *_nt4orig files in "); Print(SysDir);
    Print(".\r\nRestart Windows to see the new screens.\r\n");
    return 0;
}

/* /patchfile IN OUT */
static int PatchFile(const CHAR *cmd)
{
    CHAR in[300], out[300]; CHAR *d; DWORD size, osize, k, n; BYTE *b, *r;
    while (*cmd && !(StartsWithI(cmd, "/patchfile") || StartsWithI(cmd, "-patchfile"))) cmd++;
    cmd += 10;
    for (k = 0; k < 2; k++) {
        BOOL q;
        while (*cmd == ' ') cmd++;
        d = k ? out : in; q = *cmd == '"'; if (q) cmd++;
        for (n = 0; *cmd && *cmd != (q ? '"' : ' ') && n < 299; n++) *d++ = *cmd++;
        if (q && *cmd) cmd++;
        *d = 0;
    }
    if (!in[0] || !out[0]) { Print("usage: " EXE " /patchfile IN OUT\r\n"); return 1; }
    if (!(b = ReadAll(in, &size))) { Fail("could not read", in); return 1; }
    if (!(r = PatchKernel(b, size, &osize))) { Print("cannot patch "); Print(in); Print(": "); Print(PatchError); Print("\r\n"); return 1; }
    if (!WriteAll(out, r, osize)) { Fail("could not write", out); return 1; }
    Print("patched "); Print(in); Print(" -> "); Print(out); Print("\r\n");
    return 0;
}

#ifndef NT4_X64
/* Sets Is64. FALSE on Itanium or ARM. */
static BOOL Bits(void)
{
    CHAR t[32]; DWORD n = GetEnvironmentVariableA("PROCESSOR_ARCHITEW6432", t, sizeof(t));      /* set only for 32-bit programs on 64-bit Windows */
    Is64 = n != 0;
    return !Is64 || (n == 5 && StartsWithI(t, "AMD64"));
}
#endif

/* Started by UEFI? Then there is no VGA text mode to draw in. GetFirmwareType exists since Windows 8. */
static BOOL IsUefi(void)
{
    BOOL (WINAPI *get)(DWORD *) = (BOOL (WINAPI *)(DWORD *))GetProcAddress(LoadLibraryA("kernel32.dll"), "GetFirmwareType");
    DWORD type = 0;
    return get && get(&type) && type == 2;
}

/* Windows Vista or 7. PreBoot-Vista-10-x86.exe: sets Is64 on x64. */
static BOOL IsVistaOr7(void)
{
    OSVERSIONINFOA v;
    memset(&v, 0, sizeof(v)); v.dwOSVersionInfoSize = sizeof(v);
    GetVersionExA(&v);
    if (v.dwPlatformId != 2 || v.dwMajorVersion != 6 || v.dwMinorVersion > 1) return FALSE;
#ifndef NT4_X64
    return Bits();
#else
    return TRUE;
#endif
}

void WINAPI Entry(void)
{
    const CHAR *cmd = GetCommandLineA();
    const CHAR *name;
    int rc = 1, family; BOOL supported, Told = FALSE;

#ifdef NT4_X64
    Print("PreBoot for 64-bit Windows Vista, 7, 8, 8.1, 10 and 11"
#else
    Print("PreBoot for 32-bit Windows Vista, 7, 8, 8.1 and 10"
#endif
          "\r\nNT 4 / NT 5.0 build 1773 boot, STOP, shutdown and hibernation screens\r\n"
          "The boot video driver is based on ReactOS (GPL); see its source zip.\r\n\r\n");
    family = WindowsFamily(&name);
    supported = family == FAMILY_VISTA7 && IsVistaOr7();
#ifdef NT4_X64
    if (family == FAMILY_8TO11 && (IsNt8(WindowsBuild) || IsNt11(WindowsBuild))) supported = TRUE;
#else
    if (family == FAMILY_8TO11 && Bits() && (IsNt8(WindowsBuild) || IsNt11(WindowsBuild))) supported = TRUE;
    if (supported && Is64) {
        Print("This PC runs the 64-bit version of "); Print(name); Print(". This patcher is only for the 32-bit version.\r\n"
              "Please run the 64-bit version instead: PreBoot-Vista-11-x64.exe\r\nNothing was changed.\r\n");
        supported = FALSE; Told = TRUE;
    }
#endif
    /* uninstalling and /patchfile stay possible */
    if (supported && family == FAMILY_8TO11 && !HasArg(cmd, "uninstall") && !HasArg(cmd, "patchfile") && IsUefi()) {
        Print("This PC starts "); Print(name); Print(" with UEFI. These screens need the VGA text mode, which only exists\r\n"
              "when Windows is installed and started in legacy BIOS mode. Nothing was changed.\r\n");
        supported = FALSE; Told = TRUE;
    }
    if (!supported && !Told) {
        if (family == FAMILY_8TO11) {
            Print("This PC runs "); Print(name);
            Print(", and this version of it is not supported.\r\n"
                  "Supported are Windows 8 and 8.1, Windows 10 versions 1507 and 2004 to 22H2, and Windows 11 versions\r\n"
                  "24H2 to 26H2.\r\n"
                  "Nothing was changed.\r\n");
        } else if (family == FAMILY_2000XP) {
            Print("This PC runs "); Print(name); Print(". This patcher is only for Windows Vista and later.\r\n"
                  "Please run the correct version instead: PreBoot-2000-XP.exe (2000 and XP).\r\nNothing was changed.\r\n");
        } else Print("This patcher does not support this version of Windows. Nothing was changed.\r\n");
    }
    if (!supported) {
        /* started by double-click: keep the window open */
        if (!HasArg(cmd, "install") && !HasArg(cmd, "uninstall") && !HasArg(cmd, "patchfile") && !HasArg(cmd, "?") && !HasArg(cmd, "help")) {
            Print("\r\nPress Enter to exit.");
            ReadKey();
        }
        ExitProcess(1);
    }
    EnablePrivilege("SeTakeOwnershipPrivilege");
    EnablePrivilege("SeRestorePrivilege");
    InitPaths();
    AssumeYes = HasArg(cmd, "y");

    if (HasArg(cmd, "patchfile")) rc = PatchFile(cmd);
    else if (HasArg(cmd, "install")) rc = Install();
    else if (HasArg(cmd, "uninstall")) rc = Uninstall();
    else if (HasArg(cmd, "?") || HasArg(cmd, "help")) {
        Print("Usage: " EXE " [/install [/y] | /uninstall | /patchfile IN OUT]\r\n"); rc = 0;
    } else {
        CHAR c;
        Print("  1  Install (patch this PC's kernels)\r\n  2  Uninstall (restore original files)\r\n  Q  Quit\r\n\r\nChoice: ");
        c = ReadKey();
        rc = c == '1' ? Install() : c == '2' ? Uninstall() : 0;
        Print("\r\nPress Enter to exit.");
        ReadKey();
    }
    ExitProcess((DWORD)rc);
}
