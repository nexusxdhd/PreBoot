# PreBoot: Vista, 7, 8, 8.1, 10 and 11 version

The whole project (this and the 2000/XP version) is called **PreBoot** (user, 2026-12-31).
Programs renamed 2027-01-01 (user request): NT4Patch -> PreBoot-2000-XP, NT4Vista7 -> PreBoot-Vista-10-x86, NT4Vista7x64 ->
PreBoot-Vista-11-x64. Only names and messages changed, the kernel code is the same. Source file names, the delivery folder
`Desktop\NT4Style` and the `*_nt4orig` backups keep their names (uninstall looks for the backups). After the rename the three
programs were only opened on Windows 11 x64 with UEFI, where each refuses; no VM test (user decision).

NT 4 / NT 5.0-1773 boot, STOP, shutdown and hibernation screens for Vista, 7, 8.1 and 10, 32-bit and x64. Separate installers
(`PreBoot-Vista-10-x86.exe` for 32-bit, `PreBoot-Vista-11-x64.exe` for x64, user decision 2026-12-31) from the 2000/XP
`PreBoot-2000-XP.exe` (user decision). The text is drawn by the **kernel**, as on 2000/XP (user decision);
bootvid only prints characters.

- `kernel\` : `ntbsod6.c` (screens, based on `xp\ntbsod.c`), `bugnames.h` (292 NT STOP names, generated from
  the WDK 7600 `bugcodes.h`), `build-blob.ps1`, `patch-kernel6.ps1 -In X -Out Y`.
- `bootvid\` : ReactOS text-mode boot video driver, adapted for Vista/7 (copied from the user's Desktop folder
  `txtbootvid`). `build.cmd x86`. Partly GPL: credit ReactOS and always ship the source zip with the exe.
- `installer\` : `nt4vista.c`, `ntpatch6.h` (C version of the patcher, byte-identical output),
  `build-installer.ps1` -> `installer\out\PreBoot-Vista-10-x86.exe`, `.iso`, `-bootvid-source.zip`. Delivered to
  `Desktop\NT4Style`.
- `old\` : earlier version with the screens inside bootvid and an unmodified kernel. Not used.

## Kernel patch (builds 6000-6002, all sites found by pattern)
- STOP: hook in KiDisplayBlueScreen at the start of the message block, back at its end.
- Shutdown: hook at the two bitmap lookups in PopShutdownHandler, then the kernel's own idle loop.
- Banner: strstr "SOS" always found, "NOGUIBOOT" never. No BCD change needed.
- Name line: always the NT name (`CRITICAL_OBJECT_TERMINATION`), never Vista's sentence. 36 of Vista's 282
  texts are sentences. One empty line above "*** STOP" (user request).
- The exported KeLoaderBlock is a dummy nobody uses; the real one is taken from KiPcToFileHeader, which
  uses it while InitializationPhase < 2. KTHREAD.InitialStack is at 0x28.
- Footer shows only when IopDumpControlBlock is NULL (no dump configured).
- The signature block is dropped, so the boot loader must already accept unsigned kernels. The installer
  does not touch the boot loader, and warns (type YES).

## Installer
- Originals are kept as `*_nt4orig.*`, not `*_original.*`: the user's Vista VM already has its own
  `bootvid_original.dll` (and `winload_original.exe`).
- Files belong to TrustedInstaller: it takes them, swaps them, and puts owner, group and DACL back exactly.
- Uses renames, never writes in place (system32 files are hard links into WinSxS).
- Flushes the volume at the end: a power cut seconds after an unflushed install destroyed the test copy.

## Tested (Vista SP2 6002 x86, copies of the user's `Vista` VM with their patched bootmgr/winload, no F8)
Final build: install, install over itself, boot, shutdown screen, uninstall; files and permissions identical
afterwards. Same kernel code, earlier installer build: PAE kernel STOP 0xF4 with dump and without
(footer), Vista boots stock after uninstall. Non-PAE kernel: boot with SOS off, STOP 0xF4 with/without dump
(before the NT names were added).
Not tested: Vista SP1, real hardware, hard errors
(c000021a), more than one CPU, the menu, the YES prompt and the UAC prompt.

## Hibernation screen (tested 2026-12-31, SP2 x86, both kernels)
- "Temporary hiber status" and a live "PopSave: N%". Vista still has its own screen code (bitmaps 2 and 5, progress
  bar) but sets bit 3 of [HiberContext+5] every time (`or al,8`, ntkrnlpa 6002 at 0x68CBA2), which skips it.
  The patch removes the three tests of that bit, hooks the bitmap lookups (NtHiberEntry, resumes after the
  progress bar setup) and replaces the progress function (NtHiberProgress). Sites found by pattern. Same three
  tests as the user's "Windows Vista to ME transformation" project.
- Passed: non-PAE via NtInitiatePowerAction, PAE via `shutdown /h`; both powered off, resumed, and then showed
  STOP 0xF4 with dump. The final installer build also passed install twice, boot banner, shutdown screen, uninstall.
- "Resuming Windows..." is winresume.exe, not changed.
- Tell the kernels apart on the STOP screen: hal.dll base minus ntoskrnl.exe base is 3BC000 (PAE) or 3AE000
  (non-PAE). A VM with VirtualBox PAE off, like the user's, runs the non-PAE one.
- VM: extradata `VBoxInternal/Devices/acpi/0/Config/PowerS4Enabled`=1. Vista's activation prompt shows up on the
  second boot of test copies, also seen with the original kernels; focus it with Alt+Tab, close it with Alt+F4.

## Vista RTM 6000 (tested 2026-12-30, both kernels, no code change needed)
Install twice, boot banner, hibernate, resume, STOP 0xF4 after resume, shutdown screen, uninstall: all passed.
Repeated with the combined PreBoot-Vista-10-x86 build (non-PAE kernel). SP2 was not rerun with that build.

## Windows 7 (builds 7600/7601 accepted, 7601 SP1 x86 tested 2026-12-30)
Differences from Vista, all in `patch-kernel6.ps1` and `ntpatch6.h`:
- Loader block's module list head is at +0x10 (K_LoaderListOffset; 0 on Vista).
- The kernel has its own boot animation (PAGEBGFX). Its init call in Phase1 becomes `mov eax,C0000001`, and the
  kernel then falls back to bootvid by itself.
- No hibernation screen code is left. Two hooks: PopSaveHiberContext before `push [edi+4C]; rdtsc`
  (NtHiberEntry7), and the loop that compresses up to 16 pages (NtHiberPagesEntry), which counts pages. Total =
  ranges in the list at ctx+18h plus clear bits of the bitmap at ctx+8. The section is writable on 7 for the counters.
- Passed, both kernels: install, install twice, boot, STOP 0xF4 with dump, hibernate, resume, STOP after resume, shutdown
  screen, uninstall. Non-PAE only: STOP without dump.
- **One unexplained failure**: the very first hibernation on Windows 7 (non-PAE) could not be resumed (winresume
  0xc000000d, "fatal error processing the restoration data"). It never came back: 23 of 23 looped resumes worked (14 non-PAE,
  9 PAE; stock kernel 14 of 14), and a replay of the same
  steps also worked. That same copy had also failed a boot with the ORIGINAL kernel before (0xED, C000009A at 512 MB).
- The STOP screen shows which kernel runs: ntoskrnl.exe stamp 4ce78a06 = non-PAE, 4ce78a09 = PAE.
- The user's win7x86 disk signs in by itself only for about 6 starts; use a fresh copy after that.
- Not tested: 7600 RTM, real hardware, installing over the earlier NT4Vista release.

## x64 (tested 2026-12-31: Windows 7 7601, Vista RTM 6000, Vista SP2 6002)
- The x64 kernels have the boot video driver **built in** and never load bootvid.dll. `bootvid\build.cmd x64` links ours
  without imports (`kernlink.c` has stand-ins), `build-blob.ps1 -Arch x64` appends it to the blob, and the kernel's own Vid*
  functions jump to it (`patch-kernel64.ps1`, C version `ntpatch64.h`, byte-identical). Only ntoskrnl.exe is replaced.
- PreBoot-Vista-11-x64.exe is a native 64-bit program, so it needs no 32-bit check. PreBoot-Vista-10-x86.exe on x64 says to use the other one.
- The installer leaves the boot loader and PatchGuard alone. With a stock boot loader a plain start stops with 0xc0000428
  and F8 > "Disable Driver Signature Enforcement" is needed at every start (tested on 7 and SP2). Resuming needs no F8.
- Passed on all three: install, install again, boot banner, STOP with dump, shutdown screen, hibernate, resume. STOP after a
  resume, uninstall (files and permissions identical). Resume loops: 7 and RTM, 6 of 6 each.
- PatchGuard: no STOP 0x109 in idle runs of 32 minutes (7, final build, 1 CPU) and 44 minutes (Vista RTM, 2 CPUs). SP2 had no long run.
- One idle run of 7 (2 CPUs) froze after 15 minutes: VirtualBox's own emulated RTC had stopped, so Windows had no clock.
- Not tested: Windows 7 7600, Vista SP1, real hardware.
- Fixed here for 32-bit too: the second hibernation in one session had a black top line. The progress text ends in a carriage
  return, which left ClearRow set in the saved image; VidResetDisplay now clears it.

### x64 test tips
- On the emulated SATA controller x64 Windows cannot resume, stock Windows either: use IDE (PIIX4). Vista needs
  intelide/pciide/atapi Start=0 first.
- `C:\VMs\vista-sp2-x64.vhd` does not start: its bootmgr and all .stockbak files are 0 bytes, and with stock boot files it still
  stops at a black screen. SP2 was tested on a clean install from the DVD image.
- `t.exe h` in a cmd loop does nothing (trailing space); use `shutdown /h`.
- A VirtualBox disk speed limit set back to 0 makes the next boot hang; detach and reattach the disk.

## Windows 8.1 and 10, 32-bit (tested 2026-12-31: 9600.17415 and 19041.2965)
In PreBoot-Vista-10-x86.exe, own code path: `ntpatch8.h`, and `ntbsod6.c` compiled with `-DNT8` into a second blob (`kernel\out\nt8`), so
the Vista/7 kernels come out byte-identical to before. Same bootvid-nt6.dll, plus the export VidBitBltEx these kernels import.
- One kernel (ntoskrnl.exe). It uses bootvid only when the loader passes no graphics screen; that test is patched to "none".
- NOGUIBOOT is ignored, and so is BOOTLOGO, which bcdedit `quietboot` also adds: it tells bootvid not to set the mode.
  Windows itself then prints BOOTLOG_ENABLED, because its BOOTLOG test also matches BOOTLOGO.
- Hooks replace whole calls: the only call to KiDisplayBlueScreen, the dump percentage function, the shutdown screen, the start
  of the hibernation dump driver and the poll calls in the two save loops.
- **While saving memory these kernels unmap every page that was not registered.** bootvid is not, so drawing there gave a
  STOP 0xD1. NtHiberStart8 registers bootvid's pages with PoSetHiberRange(0, 0x10000, ...).
- Memory is saved in two rounds (all processors, then one); the percentage counts pages over both.
- Passed on both: install, install again, banner (also quiet boot, 2 CPUs), shutdown, hibernate and resume twice, STOP with
  dump, STOP after a resume, uninstall (files and permissions identical). Vista RTM and 7 rechecked with the new bootvid.
- Accepted builds: 9600 and 19041-19045, plus 9200 and 10240 (untested, see below); an update whose code differs is refused and nothing is changed.
- Fast startup shuts down through hibernation: it shows the hibernation screen, and the next start has no banner.
- Not tested: other updates of 8.1/10, real hardware, UEFI.

## Windows 8.0 and Windows 10 RTM (9200, 10240): patched as files only, NEVER STARTED (2027-01-01)
User: "8.0 should patch but untest same with 10rtm". Both programs accept them and say NOT TESTED before installing (`IsUntested`).
Done from the genuine 6.2.9200.16384 and 10.0.10240.16384 kernels, x86 and x64: every changed place disassembled before and
after, and every address in the blob checked. Later updates of the two may be refused.
- 10240 is mostly 8.1's code with 10's larger hibernation context: processor count at A8h (x86) / 108h (x64), second round's map at
  20h, otherwise 8.1's loops and registers. It has no Pad sections or 2 MB pages, so no Pad5 (19041 and later only).
- 9200 x64 is close to 8.1 (registers swapped in the boot code: bl = 0, dil = 1).
- 9200 x86 differs more, because its internal functions take their arguments on the stack: the STOP call's `push eax` becomes a nop,
  and the two text services' calls load ecx instead. It saves memory in one function with one loop for both rounds, with
  the round in its own argument, hence `NtHiberPollEntry80`. That hook is linked last (`.tail`), so the rest of the blob is
  byte-identical to before.
- The other kernels: Vista, 7, 8.1 x64, 10 x64 and 11 come out byte-identical to before; 8.1 x86 and 10 x86 differ only by that
  unused hook at the end, the section's size in the header, and the checksum.

## Windows 8.1 and 10, 64-bit (tested 2026-12-31: 9600.17415 and 19041.2965)
In PreBoot-Vista-11-x64.exe: `ntpatch8x64.h`, `ntbsod6.c` compiled for x64 with `-DNT8` (`kernel\out\x64nt8`), and a real 64-bit
bootvid (`bootvid\build.cmd x64dll`). These x64 kernels import bootvid.dll again, unlike Vista/7 x64, so the design is the 32-bit one.
- One loop saves both rounds. The processor array's pointer is the next **8-byte aligned** field after the count: FCh -> 100h
  on 8.1, but 100h -> 108h on 10. Reading 104h gave a STOP 0x1E during the save.
- Windows does not draw a STOP that happens during the save: the hibernation screen just stays, looking like a hang.
- **10 maps itself with 2 MB pages** and stops (0x1A, 303020B) if a section with other access rights does not start at a multiple
  of 2 MB. Its own gaps are the sections Pad1-Pad4; the patcher adds a Pad5 (no file data) before `.ntbsod`.
- Genuine boot loader (8.1, tested): a plain start fails and Automatic Repair **puts the original kernel back**. Startup Settings >
  7 (Disable driver signature enforcement) works if chosen before the first start. The installer's warning says so on 8.1/10.
  On 10 only the patched boot loader was tested.
- Uninstall after such a repair just removes the leftover backup.
- Passed on both with the final code: install, install again, banner (also quiet boot, 2 CPUs), shutdown, hibernate with percentage
  and resume, STOP with dump, STOP after a resume, uninstall (files and permissions identical, genuine Windows starts).
- PatchGuard: no STOP 0x109 in 48 minutes (10) and 41 minutes (8.1, after a resume), 1 CPU each. A 2 CPU run of 10 froze after
  5 minutes: VirtualBox's emulated clock had stopped (its RTC timers were overdue in VBox.log), like the earlier run of 7.
- Never mount a test disk on the host while a hibernation is saved on it.
- Not tested: other updates, real hardware, UEFI, Secure Boot.
- 10 x64 with its genuine boot loader and F8 starts fine (tested 2026-12-31).

## Windows 11, 64-bit (tested 2026-12-31: 26H2 build 26300.9457, kernel file 10.0.26100.9457)
In PreBoot-Vista-11-x64.exe: `ntpatch11x64.h`, and `ntbsod6.c` compiled with `-DNT11` (`kernel\out\x64nt11`, names BLOB11_*). bootvid is the
x64dll one of 8.1/10. 24H2, 25H2 and 26H2 (26100, 26200, 26300) share one kernel; older Windows 11 is refused.
- InbvDriverInitialize picks the screen with one call (loader's graphics screen, else bootvid). The call is patched to fail. Then it
  tells the **current** driver to stop using the screen, and that is bootvid already: no mode was set and no text came. That second
  call is patched out too. Found by tracing the calls into a test bootvid and reading a memory dump of the VM.
- The banner says Build 26100 on 26300: that is the kernel's own number at that point. The STOP screen says 26300.
- The dump driver reports only steps of 5 percent or more and never a final 100, so the screen ended at e.g. 96. NtWriteDump11 wraps
  the STOP function's call that writes the dump and prints the end when it succeeded.
- Hibernation as on 10, but the per-processor records are A8h bytes.
- UEFI has no VGA text mode: /install refuses on 8.1/10/11 when Windows was started by UEFI (uninstall and /patchfile stay possible).
  Most Windows 11 PCs are UEFI, so this is for BIOS ("legacy") starts.
- Works with the **genuine** boot loader: F8 > Disable Driver Signature Enforcement, needed for every start. `bcdedit /set {default}
  bootmenupolicy legacy` gives the F8 menu.
- Passed (BIOS, 1 and 2 CPUs, F8 every start): banner (also quiet boot), shutdown, hibernation 13 to 100% and resume twice, STOP with dump,
  STOP after a resume, install, install again, uninstall (the original Windows then starts normally), the 32-bit program's message.
  Started by UEFI: the installer refuses and changes nothing.
- Without F8 the Boot Manager stops with 0xc0000428 for ntoskrnl.exe.
- Not tested: a long run (skipped by the user; one 42-minute try was worthless, VirtualBox's clock had stopped), real hardware.

### Windows 11 test tips
- Setup on BIOS: apply install.wim to a VHD, make the BCD store by hand with `bcdedit /createstore` (bcdboot on the host fails: its own
  store has the same name). The store's `Description` key needs KeyName=BCD00000000, System=1, TreatAsSystem=1, or setup stops with
  "could not configure Windows to run on this computer's hardware".
- Start pressing F8 about 1.7 s after the VM starts; earlier gives "FATAL: Keyboard error:995".
- VirtualBox hung once during a STOP (garbled picture for 39 s, then not even poweroff worked). Two repeats took 0.1 s to show text.

### 8.1/10 test tips
- On VirtualBox SATA stock 8.1 hangs on resume too: use IDE. Install its driver first by starting once from SATA with an
  empty CD drive on an extra PIIX4 controller. Do not change the CPU count while a hibernation is saved.
- The test disks sign in by themselves only for the first starts; a startup task (SYSTEM) made then runs later commands.
- VirtualBox may not refresh the picture during the save with 2 CPUs; pausing the VM shows the real percentage.
- Windows 10 deletes MEMORY.DMP by itself below 25 GB of free space (event 1018); the minidump stays.
- `createvm` needs `--platform-architecture=x86`.

## WDDM display drivers (tested 2026-12-31 with VirtualBox's WDDM driver 7.2.22)
With a WDDM driver active the text did not show on Windows 8.1 and later: the STOP or shutdown ran, the picture stayed frozen.
- Windows 8+ kernel: dxgkrnl hands the kernel a callback through `InbvNotifyDisplayOwnershipChange(take, callback)`. The kernel forgets it
  when there is no graphics start-up screen, which is what the patch causes. The export now jumps to `NtOwnershipChange`, which
  remembers it, and `ReleaseDisplay` calls it (crash=1, any IRQL) before text mode is set. Vista/7 need nothing: dxgkrnl registers a
  reset callback there that InbvAcquireDisplayOwnership calls.
- `txtbootvid.c`, only for the PCI IDs of VirtualBox (80EE:BEEF) and VMware/VMSVGA (15AD:0405): VirtualBox's driver answers "not supported" to
  that callback and makes the card ignore normal mode changes. `LeaveSvgaMode` turns SVGA mode off, `StopVirtualBoxChannel` sends the
  HGSMI message VBVA_ENABLE with DISABLE. Other cards: the driver's own callback, then the video BIOS and the VGA registers.
- **Real PCs:** the user reports that the patch works on an HP TouchSmart 600-1350 with Windows 7 x64, STOP screens included (2026-12-31). Shops list it with Intel HD Graphics (Core i3-370M); DWM was running, so a WDDM driver was active. Shutdown and hibernation screens not reported. Nothing else tested on real hardware. Microsoft warns that WDDM drivers need not support every text mode (KB 926657).
- Results with the driver active (banner, STOP, shutdown and hibernation screen shown):
  - 11 x64: all, plus resume and STOP after resume. 10 x86, 8.1 x86, 8.1 x64: all. 10 x64: all but the shutdown screen, which was not checked.
  - 7 x64 and Vista RTM x86 (Aero on): all, STOP after resume too. 7 x86: the same, but shutdown was only checked without the driver.
  - Vista RTM x64 (Aero on): hibernation screen. Shutdown, resume and STOP with the driver not confirmed.
- Genuine Windows with VirtualBox's driver is no better: 11 shows no blue screen at all (frozen desktop) and a garbled desktop after a
  resume, 7 stays black after a resume (Windows runs on; Ctrl+Scroll still brings PreBoot's STOP text).

### WDDM test tips
- Vista and 7 need `--accelerate-3d on` for the driver, 8+ do not. Vista and 7 use it only after a restart: check for `VBoxMP` in VBox.log.
- Proof that WDDM is active: turn Aero on (7: Personalization; Vista: `control color`, "Windows Aero"; the first time takes over a minute).
- `shutdown /s` on Vista really powers off; `t.exe s` (ExitWindowsEx EWX_SHUTDOWN) shows the shutdown screen. The power button never does.
- 64-bit 7 and 8.1 say the driver's publisher cannot be verified: they do not know its SHA-256 signature.

## Native programs: autochk and others (Windows 8.1, 10, 11)
Since Windows 8 both text services print on a console of the graphics start-up screen (bgfx), which PreBoot turns off, so autochk ran unseen.
- `NtDisplayString` (older programs) and `NtDrawText` (autochk): only the call that hands over the text is redirected, to
  `NtDisplayText8` and `NtDrawText8`. `TextCall` in `ntpatch6.h` finds both, right after their SeSinglePrivilegeCheck. Vista and 7 need nothing.
- Text goes through RtlUnicodeToOemN, so other languages use the OEM code page (only English tested).
- NtDrawText means "replace the text". On the text screen a line in which only numbers change is written over, others get a new line.
  autochk ends its text with \r in 10 and with a line end in 8.1; both work. Lines with a % are cut to one row of 79 characters.
- `test\nsh`: a small native shell for testing (dir, echo, count, draw, long, ver, exit). Needs its own line in BootExecute.
- autochk restarts the PC after repairing drive C. If signature enforcement was only turned off with F8, press F8 again then, or Windows
  goes to Automatic Repair.
- Tested 2026-12-31 on 8.1 and 10 (both 32 and 64-bit) and 11 x64, started with F8: nsh (typing, backspace, dir, all counters) and autochk on
  a volume marked dirty. 10, 11 and 8.1 x86 went to 100% and restarted; 8.1 x64 was watched to 34% only.
  STOP with dump at the nsh prompt: fine on 10 (both), 11 x64 and 8.1 x86.

## Wrong Windows version (user requests 2026-12-31)
`WindowsFamily()` in `xp\installer\common.h` is shared by both patchers (RtlGetVersion, since GetVersionEx hides 8.1+).
- PreBoot-Vista-10-x86 on 2000/XP: "please run PreBoot-2000-XP.exe". On x64 Vista to 11: "run PreBoot-Vista-11-x64.exe" (tested on 11).
  On builds of 10/11 that are not covered: says which versions are supported. Started by UEFI: see Windows 11.
- PreBoot-2000-XP on Vista and later: names both other programs (32-bit, 64-bit); the user asked to name 8/10/11 as if
  they were supported already.
- PreBoot-Vista-10-x86.exe is linked as subsystem 5.00, otherwise 2000/XP refuse to start it and never show the message.
- Tested on copies: 2000, XP, Vista, 7, 8.1 x86, 10 x64; after the 32/64 split again on XP and 8.1 x64 (both programs), and on 11. 8.0 not tested.
- Final exe also patches the SP2 kernels byte-identical to `patch-kernel6.ps1`.
- Rebuilding changes only timestamps in the exe and in bootvid.

## Test tips
- Shutdown screen needs `HKLM\SOFTWARE\Policies\Microsoft\Windows NT` DontPowerOffAfterShutdown=1 (DWORD),
  or the PC powers off first; in VirtualBox also disable VBoxGuest.
- No dump: CrashDumpEnabled=0, LogEvent=0 and SendAlert=0.
- Never power the VM off right after changing files in it; shut it down.

## 2000/XP STOP text (fixed 2027-01-01, user request)
2000/XP printed the kernel's own text on the name line, a sentence for some codes. `xp\ntbsod.c` now uses `bugnames.h` from
here as well (`xp\build-blob.ps1` has the include path). StackDump's `buf[64]`, too small for its 70-byte line, is now 96.
See "STOP name line" in `2k\NOTES.md` for the tests.
