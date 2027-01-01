> [!NOTE]
> **Built with [Claude Code](https://claude.com/claude-code).** The code in this repository was written by
> Claude, Anthropic's AI coding tool, directed and tested along the way by
> [@nexusxdhd](https://github.com/nexusxdhd). Almost all testing was done in VirtualBox.

> [!WARNING]
> PreBoot replaces the Windows kernel file with a patched copy. If something goes wrong, Windows may not
> start. Use it in a virtual machine or on a PC you can afford to reinstall.

# PreBoot: Windows NT 4 style boot screen and BSOD for Windows 2000 to 11

PreBoot is a mod that gives Windows 2000, XP, Vista, 7, 8, 8.1, 10 and 11 the blue text screens of Windows NT 4.0 and
early Windows 2000 builds (NT 5.0 build 1773). It replaces the boot logo with the classic text boot screen, and the
blue screen of death (BSOD) with the old STOP screen. Shutdown and hibernation get their text screens back too.

**[Download the latest release](https://github.com/nexusxdhd/PreBoot/releases/latest)**, and see
[which program to use](#which-program-to-use).

![A Windows 11 STOP screen in the style of NT 4, with driver list and stack dump](docs/win11-stop.png)

## Screenshots

Every Windows version PreBoot was tested on, all from VirtualBox. Click a picture to see it full size.

| Windows | Startup | STOP, 32-bit | STOP, 64-bit |
| --- | --- | --- | --- |
| **2000** | ![Windows 2000 startup text, with a disk check running](docs/win2000-boot.png) | ![Windows 2000 STOP screen](docs/win2000-stop.png) | No 64-bit version |
| **XP SP3** | ![Windows XP startup text](docs/winxp-boot.png) | ![Windows XP STOP screen](docs/winxp-stop.png) | Not supported |
| **Vista** | ![Windows Vista startup text](docs/vista-boot.png) | ![Windows Vista 32-bit STOP screen](docs/vista-stop-x86.png) | ![Windows Vista 64-bit STOP screen, PAGE_FAULT_IN_NONPAGED_AREA](docs/vista-stop-x64.png) |
| **Vista SP2** | ![Windows Vista SP2 startup text](docs/vista-sp2-boot.png) | ![Windows Vista SP2 32-bit STOP screen](docs/vista-sp2-stop-x86.png) | ![Windows Vista SP2 64-bit STOP screen](docs/vista-sp2-stop-x64.png) |
| **7 SP1** | ![Windows 7 startup text](docs/win7-boot.png) | ![Windows 7 32-bit STOP screen](docs/win7-stop-x86.png) | ![Windows 7 64-bit STOP screen](docs/win7-stop-x64.png) |
| **8.1** | ![Windows 8.1 startup text](docs/win81-boot.png) | ![Windows 8.1 32-bit STOP screen](docs/win81-stop-x86.png) | ![Windows 8.1 64-bit STOP screen](docs/win81-stop-x64.png) |
| **10** | ![Windows 10 startup text](docs/win10-boot.png) | ![Windows 10 32-bit STOP screen](docs/win10-stop-x86.png) | ![Windows 10 64-bit STOP screen](docs/win10-stop-x64.png) |
| **11** | ![Windows 11 startup text](docs/win11-boot.png) | No 32-bit version | ![Windows 11 64-bit STOP screen](docs/win11-stop.png) |

The crashes were forced for testing, except the one on 64-bit Vista without a service pack, which happened by itself
in the virtual machine. Windows 10 and 11 can show a lower build number than `winver` does, because the kernel
starts with its own number.

Hibernation and shutdown look the same on every version:

| Hibernation (Windows 7) | Shutdown (Windows 7) | Disk check (Windows 8.1) |
| --- | --- | --- |
| ![Temporary hiber status, PopSave: 95%](docs/win7-hibernate.png) | ![Temporary shutdown screen, the system may be powered off now](docs/win7-shutdown.png) | ![A small test shell, followed by Windows repairing drive C](docs/win81-check-disk.png) |

## What it does

- **Startup:** the version, processor and memory lines in text mode instead of the logo. They always show, with
  no boot options needed.
- **STOP screen:** the code, its NT name such as `MANUALLY_INITIATED_CRASH`, the processor line, the list of loaded
  drivers and a stack dump, as on NT 4. Crash dumps are still written.
- **Hibernation:** "Temporary hiber status" with a live percentage.
- **Shutdown:** "The system may be powered off now". You only see it if the PC doesn't turn itself off.
- **Disk check and other native programs:** on Windows 8 and later their text shows on the same screen.

## Which program to use

| Program | Windows | Tested in VirtualBox |
| --- | --- | --- |
| `PreBoot-2000-XP.exe` | 2000 and XP, 32-bit | 2000 without service pack, XP SP3 |
| `PreBoot-Vista-10-x86.exe` | Vista, 7, 8, 8.1 and 10, 32-bit | Vista without service pack and SP2, 7 SP1, 8.1, 10 version 2004 |
| `PreBoot-Vista-11-x64.exe` | Vista, 7, 8, 8.1, 10 and 11, 64-bit | The same versions, and 11 version 26H2 |

- If you start the wrong one, it changes nothing and, where there is a right one, names it.
- **Windows 10** has to be version 1507 (the first release) or 2004 to 22H2, and **Windows 11** version 24H2 to 26H2.
- **Not tested: Windows 8 and Windows 10 version 1507.** Their original kernel files can be patched, and the result was
  checked, but nobody has started Windows with them yet. The program says so before it installs.
- **Windows 8 and later must start in legacy BIOS mode.** The screens need the VGA text mode, which UEFI
  doesn't have, so the program refuses to install there. Most Windows 11 PCs use UEFI.
- **Not supported:** Server 2003 and Longhorn.
- **Real hardware:** one PC so far, with 64-bit Windows 7. It works there, STOP screens included.

If an update has changed the kernel so that PreBoot doesn't recognise it, the program says so and changes nothing.
On 2000 and XP it then offers to install only the startup screen.

## Installing

Run the program as administrator and choose **1** to install or **2** to uninstall, then restart. From a command
prompt:

```
PreBoot-Vista-11-x64.exe /install [/y]        install (/y: don't ask)
PreBoot-Vista-11-x64.exe /uninstall           put the original files back
PreBoot-Vista-11-x64.exe /patchfile IN OUT    patch a copy of a kernel file, nothing else
```

The original files stay in `System32`, as `*_nt4orig.*` on Vista and later and `*_original.*` on 2000 and XP. On 2000
and XP, PreBoot also adds `/sos` to `boot.ini`, and `/y` means something else: if a kernel can't be patched, install
only the startup screen without asking.

### Vista and later: turn off signature enforcement at every start

A patched kernel no longer has Microsoft's signature, and PreBoot doesn't touch the boot loader. 2000 and XP don't
check this, but later versions do:

- **Vista and 7:** press F8 at **every** start and choose **Disable Driver Signature Enforcement**.
- **8 and later:** hold Shift and click Restart, then choose Troubleshoot, Advanced options, Startup Settings,
  Restart, and press **7**. To get the F8 menu instead, run this once as administrator:

  ```
  bcdedit /set {default} bootmenupolicy legacy
  ```

If you forget it on 8 or later, Automatic Repair may put the original kernel back.

### Good to know

- With **fast startup** on, shutting down Windows 8 or later shows the hibernation screen, and the next start
  has no startup text.
- After a disk check repairs drive C, Windows restarts by itself. Signature enforcement has to be turned off
  again for that start too.
- The "Resuming Windows" screen isn't changed.

## How it works

PreBoot finds the places to change in the PC's own kernel by their code patterns, adds a section with its own
screen code, and redirects the kernel to it. The kernel draws the screens; the boot video driver only puts
characters on the screen in text mode.

| Folder | What it is |
| --- | --- |
| `xp/` | Screen code for 2000 and XP, startup driver for XP, and the installer for both |
| `2k/` | The startup driver for 2000, and the scripts that find the places to patch |
| `vista/kernel/` | Screen code for Vista to 11, and the table of NT names, which 2000 and XP use too |
| `vista/bootvid/` | Text-mode boot video driver for Vista to 11, based on ReactOS |
| `vista/installer/` | The 32-bit and 64-bit installers, with a patcher for each kernel family |
| `vista/test/nsh/` | A small native shell used for testing |
| `vista/old/` | An earlier design, not used |

[`2k/NOTES.md`](2k/NOTES.md) and [`vista/NOTES.md`](vista/NOTES.md) have the details: what was patched and why,
what was tested, and what wasn't.

## Building

You need these on Windows, in the folders the scripts expect:

| What | Where |
| --- | --- |
| LLVM | `C:\Program Files\LLVM` |
| Windows Driver Kit 7.1 (for Vista to 11) | `C:\WinDDK\7600.16385.1` |
| Visual Studio 2026 Build Tools (for Vista to 11) | The default folder; its path is in `vista\bootvid\build.cmd` |
| `bootvid.dll` from your own Windows 2000 (for 2000 and XP) | `2k\orig\2k-bootvid.dll` |

Then run these in PowerShell:

```powershell
.\vista\installer\build-installer.ps1
.\xp\installer\build-installer.ps1
```

The first puts its programs in `vista\installer\out`, the second in `xp\out\installer-out`. Both also make an ISO of each program for virtual
machines. No Microsoft files are included in this repository.

## Credits

The boot video driver in `vista/bootvid` is based on the one from [ReactOS](https://reactos.org/). Parts of it are
under the GPL 2, see [`COPYING-GPL2.txt`](vista/bootvid/COPYING-GPL2.txt). If you pass on the Vista to 11
programs, include its source zip, which the build makes.

PreBoot isn't made or endorsed by Microsoft.
