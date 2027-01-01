# Win2000 (NT 5.0) support for the 2000/XP NT4-style mod

Goal: extend the XP mod (`PreBoot\xp`) so the **same patcher works on any kernel from
Windows 2000 RTM through Windows XP SP3, plus pre-reset Longhorn (up to ~build 4093)** —
text-mode bootvid + NT4/1773-style BSOD / shutdown / hibernate.

BOUNDARY: this (file-replacement) version works only on `ntldr`-based builds. **Post-reset
Longhorn / Vista (≈build 5000+) will NOT work — on TWO independent counts:** (1) bootmgr/winload
boot signature checks, and (2) even with signatures bypassed, the display architecture changed —
the kernel drives bootvid into a graphical framebuffer, and the legacy VGA text-mode switch
(SetTextMode) triple-faults (confirmed on Vista). Those belong to the separate Vista/7 version.

## Target binaries (extracted from the `2ktest` VM, Win2000 RTM)
`PreBoot\2k\orig\`: `2k-ntoskrnl.exe` (5.00.2195.1), `2k-ntkrnlpa.exe` (5.00.2195.1),
`2k-bootvid.dll` (5.00.2172.1), `2k-hal.dll` (5.00.2171.1), `2k-ntldr`, `2k-boot.ini.orig`.
Pulled by converting `2ktest.vdi` → VHD, mounting RW
(NTFS log was dirty so RO failed), copying from `\WINNT\system32` + root.

## bootvid.dll — SEPARATE per OS (2k: `2k\bootvid-2k.c`, XP: `xp\bootvid-xp.c`)
Same 11 export names, but NOT the same calling convention: **2000's VidResetDisplay takes no
argument (plain `ret`), XP's takes one (`ret 4`)**. An earlier note here said "identical, ret 4";
that was wrong. With the XP build on 2000, InbvResetDisplay (called by bugcheck, hibernate and
shutdown, not by normal boot) returned to a garbage address just after the screen was cleared, so
every STOP was a blank blue screen. `2k\build-bootvid.ps1` -> `out\bootvid-2k.dll`, and fails the
build if any export pops a different number of bytes than stock 2000.
VidCleanUp must not drop InTextMode: it is also called during boot, and re-setting the mode wipes
the banner. Everything else is the same code as XP. Never ship one OS's bootvid on the other.
## Kernel strings — essentially identical to XP
- Shutdown: `"The system may be powered off now.\n"` — byte-identical to XP.
- Hibernate: `"PopSave: %d%%\r"` — byte-identical to XP.
- STOP fmt: `"\n*** STOP: 0x%08lX (0x%p,0x%p,0x%p,0x%p)\n"` — XP has **two** leading
  `\n`, Win2000 has **one**. The pushed pointer is the string START (at the `\n`),
  so the finder must locate the `push imm32` by targeting a small VA window around
  the `"*** STOP"` text, not by requiring an exact `\n\n` prefix.
- 2k has its own help paragraphs ("If this is the first time you've seen this Stop error screen...",
  seen on the stock 0x7B); the patcher blanks them. User note: "2000's STOP header is already at the top" — its BSOD
  is already NT-like, so the layout transform for 2k is lighter than XP's.

## KeBugCheckEx display block (Win2000 RTM, VA base 0x400000)
```
42c0d5: cmpb $0x0, 0x8(%ebp)        ; display-flag test  (80 7D 08 00)
42c0d9: jne  0x42c42a               ; skip display on nested bugcheck (0F 85 ..)
42c0df: pushl 0x18(%ebp)            ; <-- BsodSite (2k): start of STOP-line draw
        ... build args ...
42c0f2: pushl $0x42bede             ; STOP format ptr
42c0f7: pushl %eax ; call sprintf ; add esp,0x1c
42c100: lea eax,[ebp-0xa4]; push eax; call InbvDisplayString
42c10c: ...                          ; then KeBugCheck(dump) etc.
```
XP finder assumption `b[BsodSite]==0x68 (push imm32)` FAILS here — 2k's block begins
with `push [ebp+18]` (0xFF 0x75 0x18). The display-flag test differs too: XP matches
`cmp byte [ebp+disp32],0xFF; jne` (`80 BD .. .. .. .. FF 0F 85`); 2k is
`cmp byte [ebp+8],0x0; jne` (`80 7D 08 00 0F 85`). Finder must accept both.
2k also calls `InbvInstallDisplayStringFilter` (not in XP) between SetTextColor and
EnableDisplayString.

## Win2000 RTM hook-site map (VA base 0x400000; file offset == RVA for this image)
All 4 sites found; InbvIsBootDriverInstalled (0x41e40b) has exactly 5 callers:
0x42c08b (bsod), 0x487b2d (hiber resume, push3/5), 0x487ed9 (HIBER header, push2),
0x488568 (PROGRESS), 0x489beb (SHUTDOWN).

- **BsodSite = 0x42c0df** — fall-through after `cmp byte[ebp+8],0 (80 7D 08 00); jne (0F 85)`.
  NtBsodEntry replaces the native STOP-line draw (`sprintf("\n*** STOP…"); InbvDisplayString`).
  2k has NO alternate display block (XP's two `cmp[ebp+x],esi; je` pairs) — single path,
  so BugCheckDisplayDone needs a 2k-specific rule (join = after native drawing, ~0x42c10c;
  TBD exactly where the dump code begins).
- **ShutdownSite = 0x489beb** — `call IBDI; test; je skip; call InbvCheckDisplayOwnership;
  jne; call InbvAcquireDisplayOwnership; call InbvResetDisplay; mov edi,0x1df` (screen 479x639).
  PopShutdownIdle (join) = 0x489c73 (`call *0x46b24c; jmp $`). XP's `6A 03 E8` backward-search
  + `FF 15` idle check do NOT apply to 2k (idle loop is indirect-call+self-jmp).
- **HiberSite = 0x487ed9** — `call IBDI; test al,al; je; push 2 (6A 02); call resource(0x41e633)`.
  Matches XP's `E8..84 C0 74 . 6A 02 E8` shape (but trailing call is the resource helper, not
  InbvResetDisplay as in XP) → relax that trailing-call assertion.
- **ProgressSite = 0x488568** — `call IBDI; test; je +0x10 → ProgressText=0x488581`.
  Patch `call` site to `jmp ProgressText` (EB) forces the text `PopSave: %d%%` path. SAME as XP.

Resource/Inbv helpers seen in 2k: InbvInstallDisplayStringFilter (0x41e503, not in XP path),
InbvCheckDisplayOwnership (0x41e6cf), a resource-by-id helper at 0x41e633 (push id; call).

## Confirmed 2k join points (blob resume targets, from ntbsod-syms.h contract)
- K_BugCheckDisplayDone = **0x42c145** (native screen text ends; `call 0x42c653` callbacks/dump begin).
  NtBsodEntry hooked at BsodSite 0x42c0df replaces 0x42c0df..0x42c145 with the NT screen.
- K_PopShutdownIdle     = **0x489c73** (`call *0x46b24c; jmp $`).
- K_PopHiberDisplayDone = **0x488048** (HiberSite je-target 0x488043 = `call InbvResetDisplay`, +5).
- ProgressText          = **0x488581** (text % path).
NOTE: 2k mixes short `je` (74, progress) and near `je` (0F 84, hiber) — finder must accept both.
NOTE: blob's NtShutdownScreen assumes display already owned+cleared; 2k ShutdownSite 0x489beb is
the IBDI gate BEFORE AcquireDisplayOwnership/ResetDisplay, so either hook AFTER the reset
(≈0x489c0b) or have the 2k shutdown blob do its own acquire/reset. TBD at build time.

## Generalization strategy (one finder, 2000RTM→XPSP3+LH4093)
- Exports + strings: stable across range (use as primary anchors).
- STOP push: match push-imm32 targeting VA window [strVA-4, strVA] (abs. \n/\n\n prefix). DONE.
- Display-flag test: accept BOTH `80 BD <disp32> <imm8>` (XP) and `80 7D <disp8> <imm8>` (2k)
  followed by `0F 85 <rel32>`; BsodSite = fall-through, alt = jne target.
- BugCheckDisplayDone: branch by era — XP alt-block vs 2k single-path.
- Hiber/Progress: shared pattern (relax the trailing-call identity).
- Shutdown: anchor on the IBDI-gated shutdown entry + the "powered off" string; derive
  PopShutdownIdle from the self-looping idle block, not XP's `FF 15`.
- Likely need a kernel-era detector (NtBuildNumber / verbose-paragraph presence / cmp encoding)
  to switch the few genuinely divergent rules.

## Symbols for 2k (finder inputs — COMPLETE)
All needed symbols are exports in 2k EXCEPT KeGetBugMessageText (found by code pattern, same
as XP). 2k's name-display routine = **0x42bb38** (SEH prologue; `display-message-by-id`),
called at 0x42c110 as `push esi(0); push ebx(code); call` => f(code,0), i.e. the blob's
`KeGetBugMessageText(KiBugCheckData[0], 0)`. Anchor: target of the first non-InbvDisplayString
`call` after the STOP-line draw. (0xd2/210 at 0x42c128 is a canned-message id via the same fn.)
KiBugCheckData / KeLoaderBlock / NtBuildNumber are exports in 2k (resolve directly).
Still to locate at finder-write time (XP does via pattern): PsLoadedModuleList (off KeLoaderBlock),
IopDumpControlBlock (optional footer gate), IatKeGetCurrentIrql (HAL import slot).

## Finder STATUS — unified find-kernel-sites.ps1 written & passing
`PreBoot\2k\find-kernel-sites.ps1` resolves ALL 10 hook/join sites on all 8 kernels on disk:
- nt50 (build 2195): 2k-ntoskrnl, 2k-ntkrnlpa
- nt51 (build 2600): xp-ntoskrnl, xp-ntkrnlpa, kernels\{ntoskrnl,ntkrnlpa,ntkrnlmp,ntkrpamp}
Profile chosen by NtBuildNumber (>=2600 => nt51, else nt50). nt51 branch is byte-identical logic
to the shipped xp finder (no regression). Compiler-variant tolerances added for nt50:
- display-flag jne: near (0F 85) in base kernel vs SHORT (75) in PAE kernel — accept both.
- hiber/progress je: short (74) vs near (0F 84) — accept both.
- shutdown idle: separate block via jmp (base) vs inline `call*mem;jmp$` (PAE) — handle both.
- SB() helper wraps bytes>127 ([sbyte] throws on 0xCC backward disps).
SCOPE: Server 2003 NOT supported (won't work, per user). Pre-reset Longhorn 4093 = nt51, UNVERIFIED.
Corpus still missing for full validation: 2000 SP4, XP RTM/SP1/SP2, Longhorn 4093.

## INSTALLER: PreBoot-2000-XP.exe is the only one, for 2000 AND XP
`xp\installer\build-installer.ps1` builds PreBoot-2000-XP.exe + .iso. NT4Style is no longer used or built
(`nt4style.c` and `payload.s` are kept for reference only). `ntpatch.h` is the C port of
`find-kernel-sites.ps1` + `patch-ntbsod.ps1`; change both together. PreBoot-2000-XP patches the kernels that
are installed and picks the bootvid from the kernel file's build: 2195 -> bootvid-2k, 2600 and up ->
the XP one, anything else is refused with nothing changed.
- `/patchfile` output is byte-identical to the scripts on 2k-ntoskrnl, 2k-ntkrnlpa, xp-ntoskrnl,
  xp-ntkrnlpa and ntkrnlmp, run on both 2000 and XP.
- Must be linked with subsystem version 5.00 or 2000 refuses to start it.
- 2000 keeps SfcFileException in sfc.dll (ordinal 5); XP keeps it in sfc_os.dll.
- Tested in VMs on 2000 RTM and XP SP3: install, boot, STOP from desktop, shutdown screen,
  uninstall (kernels, bootvid and boot.ini on 2000 come back byte-identical), boot afterwards.
## BOOT TEST 1 (2ktest VM, Win2000 RTM 2195) — KERNEL BOOTS; hooks/bootvid not yet working
Method: cloned 2ktest.vdi -> scratch VHD, mounted RW, replaced ntoskrnl/ntkrnlpa + bootvid, /sos,
booted headless, VBoxManage screenshotpng. (Original VDI untouched; VM config restored after.)

### BREAKTHROUGH — the patched kernel now BOOTS. The PE-surgery design was wrong twice:
NT 5.0/5.1 kernels are **flat, contiguous images**: SectionAlignment == FileAlignment (2k=0x40,
XP=0x80), every section has **PointerToRawData == VirtualAddress**, each section sits immediately
after the previous (VA[i+1] = VA[i] + RawSize[i]), and SizeOfImage == end of last section. The NT
boot loader loads ntoskrnl **near-flat** and rejects anything that breaks this:
  1. my first try SHIFTED section raws (raw += FileAlignment) to make a header slot -> raw != va ->
     ntldr: "ntoskrnl.exe missing or corrupt". WRONG.
  2. second try kept raw==va but placed .ntbsod at RoundUp(end,0x1000) -> a VA/raw GAP after .reloc
     -> still "corrupt" (XP tolerates the gap, 2k's loader does NOT). WRONG.
  3. FIX (works): (a) make the section-header slot by MOVING the PE header block
     (sig+file+optional+section table) UP within the header area into the DOS stub (e_lfanew
     0xC8->0xA8, delta 0x20, 8-aligned), SizeOfHeaders unchanged, raws untouched; (b) place .ntbsod
     CONTIGUOUSLY at RoundUp(end, SectionAlignment) with raw==va (2k: VA=raw=0x190900, right after
     .reloc), absorbing the ~0x50 CodeView debug overlay and clearing the debug data-dir so it
     doesn't dangle; SizeOfImage == new file size. Result: perfectly flat image, ntldr loads it,
     kernel runs (banner "Windows 2000 ... Build 2195" shows, then bugchecks on demand).
patch-ntbsod.ps1 updated accordingly (header-move replaces the shift; secRva uses SA not 0x1000;
debug dir cleared). ntpatch.h uses the same design.

### nt50 BSOD hook — CONFIRMED CORRECT + WORKING (earlier "wrong site" was a FALSE ALARM).
RE of Win2000 KeBugCheckEx (0x42bf14) settled it. The display-suppress test is `cmpb $0,0x8(%ebp);
jne 0x42c42a` @0x42c0d5/d9; its fall-through 0x42c0df is the first instr of the normal message block
(push 0x18(ebp); ... sprintf STOP line; InbvDisplayString; KeGetBugMessageText(code,0); ...). ALL
display paths converge at **0x42c145** (`call 0x42c653` = the bugcheck-callback routine, the first
non-display work). So BsodSite=0x2C0DF and BugCheckDisplayDone=0x2C145 are BOTH correct; the 0x66
"span" only looked small because the display branches outward (0x42c42a, 0x42c188, ...) and loops
back to 0x42c140/0x42c145. esp balances at both points (the normal block cleans every push before
0x2C145), satisfying the blob's esp-preserving ret contract. KeGetBugMessageText=0x2BB38 and all Inbv*
/sprintf symbols verified against the disasm too.
BOOT TEST (2ktest, patched kernel + STOCK bootvid, 0x7B via AHCI swap): rendered OUR NT4/1773 STOP
screen -- the tells are the custom `CPUID:GenuineIntel .. irql:.. SYSVER` line (ntbsod.c:170), the
`Address  dword dump   Build [2195]` stack walk (ntbsod.c:136/StackDump), and the TWO-column
`Dll Base DateStmp Name` module list. Stock 2k's 0x7B (captured as a control) has none of these,
only the STOP line, name and help paragraphs. The earlier session's
"stock BSOD showed" call was a misread of this same screen (it IS ours). No finder/patcher change was
needed. (shot: 2k\...\bsod_t2.png this session.)

### Text bootvid on 2k — FIXED (see the bootvid section above)
The "hang on blank blue" was a 0x7B whose STOP text could not be drawn. With bootvid-2k.dll:
banner, CHKDSK text under it, desktop, and the NT4 STOP screen all verified on 2ktest.
Verified later in scratch clones (screenshots in `2k\shots`): PAE boot (CR4.PAE set), STOP from the
desktop on both kernels, shutdown screen on both kernels, hibernate header + PopSave % and resume
(normal kernel). NOT tested: other 2000 service packs, multiprocessor kernels, real hardware.

### STOP footer gate on 2k: IopDumpControlBlock (fixed)
The finder left it 0 on 2k, so the "Restart and set the recovery options" footer always showed, even
when a dump was written. 2k passes the bugcheck code in ebx, so the XP call pattern missed; there is
now an nt50 pattern (0x75888, PAE 0x75E2C). CrashDumpEnabled=0 alone still writes a dump on 2k;
with LogEvent=0 and SendAlert=0 as well, no dump is written and the footer shows.

### Testing hibernate in VirtualBox
Needs `VBoxInternal/Devices/acpi/0/Config/PowerS4Enabled`=1 AND a PnP display driver (Guest
Additions): with the plain VGA driver NtInitiatePowerAction fails with C00000BB. The PAE kernel
clears S4 itself (KUSER PAE flag check at 0x4C38D1), so 2k cannot hibernate with /PAE at all.
CrashOnCtrlScroll (i8042prt\Parameters) + right Ctrl + ScrollLock twice gives a STOP from the desktop.

### TEST TRAP: 0x7B with parameter 2 = C0000032 (disk corrupt) is caused by the host mount
Mounting a clone whose NTFS was not shut down cleanly on the Windows 11 host makes the next boot
stop with this. The STOCK kernel + STOCK bootvid does it too (control run), so it is not the patch.
Mounting it once more and booting again has worked every time (CHKDSK runs, then the desktop).
### XP test traps in VirtualBox
- Shutdown screen: needs PowerdownAfterShutdown=0 AND the Guest Additions driver VBoxGuest disabled.
  With it running the VM is turned off ("Guest requests the VM to be turned off" in VBox.log) before
  the kernel draws anything.
- Resume from hibernate in the scratch clone gives STOP 0x0A at 0x80661754. The original kernel and
  bootvid do exactly the same there, so it comes from the clone, not the patch.

### FORCE BANNER (user requirement) - DONE on 2000 and XP
The banner must show without /sos and under /noguiboot. In INIT the kernel runs strstr over the
upcased load options. Rule, same for nt50 and nt51: every `push "SOS"` + call to the exported strstr
becomes `mov eax,1`, every `push "NOGUIBOOT"` + strstr becomes `mov eax,0` (finder: StrstrCalls ->
$S.SosForce, $S.NoGuiForce).
- 2000 checks NOGUIBOOT twice and both must be patched: the first one turns the boot driver off, so
  patching only the second leaves the screen black. XP checks it once.
- Call sites (RVA), SOS / NOGUIBOOT: 2k-ntoskrnl 14AD39 / 14AD15,14AD4F; 2k-ntkrnlpa 142253 /
  14222F,142269; xp-ntoskrnl 1CA3DC / 1CA397; xp-ntkrnlpa 1AE70F / 1AE6C4; ntkrnlmp 1D98A1 / 1D985C.
Seen with /noguiboot and no /sos on both 2000 and XP.

## STOP name line (2027-01-01)
Always the NT name from `vista\kernel\bugnames.h`, no longer KeGetBugMessageText (still located by the finder, as an anchor).
Unknown codes print nothing. The blob is 2B98h bytes now.
- 2000 RTM (2ktest copy, clean install) and XP SP3 (copy of `Windows XP`, installed over the earlier version): install, restart,
  STOP 0xE2 from the desktop with dump, normal kernels. Kernels byte-identical to `patch-ntbsod.ps1`.
- The PAE kernels of both and XP's multiprocessor ones were only patched as files. Shutdown, hibernation and uninstall not rerun.
- The `XP Vanilla` VM does not start as a copy, before any patch: use `Windows XP` (it is saved hibernated: choose "Delete
  restoration data" in the copy).

## Not tested / remaining
- Other 2000 service packs, XP RTM/SP1/SP2, multiprocessor kernels, real hardware.
- XP resume from hibernate with the current build (see the trap above).
- Longhorn 4093: PreBoot-2000-XP refuses it for now.