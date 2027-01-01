# Builds PreBoot-2000-XP.exe (Windows 2000 and XP: patches whatever kernels the PC has, renaming the
# originals) and PreBoot-2000-XP.iso (the same file, for VMs and CDs) into $OutDir.
# Rebuilds the blob and both bootvids first. NT4Style.exe is retired: nt4style.c and payload.s
# are kept for reference only.
param([string]$OutDir = (Join-Path (Split-Path $PSScriptRoot) 'out\installer-out'))
$ErrorActionPreference = 'Stop'
$llvm = 'C:\Program Files\LLVM\bin'
$xp   = Split-Path $PSScriptRoot
$w2k  = Join-Path (Split-Path $xp) '2k'
$obj  = "$xp\out\installer"
New-Item -ItemType Directory -Force $obj, $OutDir | Out-Null

& "$xp\build-blob.ps1"     | Out-Null
& "$xp\build-bootvid.ps1"  | Out-Null
& "$w2k\build-bootvid.ps1" | Out-Null

& "$llvm\llvm-dlltool.exe" -m i386 -k -d "$PSScriptRoot\kernel32.def" -l "$obj\kernel32.lib"
if ($LASTEXITCODE) { throw 'dlltool failed' }
$cf = @('--target=i686-pc-windows-msvc', '-march=i686', '-mno-sse', '-mno-mmx', '-O2', '-ffreestanding',
        '-fno-builtin', '-fno-stack-protector', '-I', $xp, '-I', "$xp\out")
# 5.00: Windows 2000 refuses programs marked 5.01
$lf = @('/nologo', '/subsystem:console,5.00', '/osversion:5.00', '/entry:Entry', '/nodefaultlib', '/machine:x86', '/fixed:no', '/safeseh:no')

& "$llvm\clang.exe" @cf -c "$PSScriptRoot\nt4patch.c" -o "$obj\nt4patch.obj"
if ($LASTEXITCODE) { throw 'compile nt4patch failed' }
& "$llvm\clang.exe" --target=i686-pc-windows-msvc -c "$PSScriptRoot\payload-patch.s" -I "$xp\out" -I "$w2k\out" -o "$obj\payload-patch.obj"
if ($LASTEXITCODE) { throw 'payload-patch assemble failed' }
& "$llvm\lld-link.exe" @lf "/out:$OutDir\PreBoot-2000-XP.exe" "$obj\nt4patch.obj" "$obj\payload-patch.obj" "$obj\kernel32.lib"
if ($LASTEXITCODE) { throw 'link failed' }

# ISO (IMAPI2, built into Windows)
$stage = "$obj\iso"; if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }; New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item "$OutDir\PreBoot-2000-XP.exe" $stage -Force
if (-not ('IsoOut' -as [type])) {
    Add-Type 'using System; using System.IO; using System.Runtime.InteropServices.ComTypes;
public static class IsoOut { public static void Save(object s, string path, int block, int blocks) {
    IStream i = (IStream)s; byte[] b = new byte[block]; using (FileStream o = File.Create(path)) while (blocks-- > 0) { i.Read(b, block, IntPtr.Zero); o.Write(b, 0, block); } } }'
}
$fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$fsi.FileSystemsToCreate = 3; $fsi.VolumeName = 'PREBOOT_XP'        # ISO 9660 + Joliet
$fsi.Root.AddTree($stage, $false)
$img = $fsi.CreateResultImage()
[IsoOut]::Save($img.ImageStream, "$OutDir\PreBoot-2000-XP.iso", $img.BlockSize, $img.TotalBlocks)

Get-ChildItem $OutDir -Filter PreBoot-2000-XP.* | % { "built $($_.FullName) ($($_.Length) bytes)" }
