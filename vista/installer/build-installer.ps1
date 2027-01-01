# Builds PreBoot-Vista-10-x86.exe (32-bit Windows Vista, 7, 8, 8.1 and 10) and PreBoot-Vista-11-x64.exe (64-bit), separate from the 2000/XP
# PreBoot-2000-XP.exe, and an .iso of each, plus the source of the GPL boot video driver that has to go with it.
param([string]$OutDir = "$PSScriptRoot\out")
$ErrorActionPreference = 'Stop'
$llvm  = 'C:\Program Files\LLVM\bin'
$vista = Split-Path $PSScriptRoot
$xpi   = Join-Path (Split-Path $vista) 'xp\installer'
$obj   = "$PSScriptRoot\obj"
New-Item -ItemType Directory -Force $obj, $OutDir | Out-Null

foreach ($a in 'x86', 'x64') {
    & "$vista\kernel\build-blob.ps1" -Arch $a -Nt8 | Out-Null    # Windows 8, 8.1 and 10
    & "$vista\kernel\build-blob.ps1" -Arch $a | Out-Null         # Vista and 7; x64: with the video driver
}
& "$vista\kernel\build-blob.ps1" -Arch x64 -Nt11 | Out-Null       # Windows 11
foreach ($a in 'x86', 'x64dll') { & "$vista\bootvid\build.cmd" $a | Out-Null; if ($LASTEXITCODE) { throw 'bootvid build failed' } }

$utf8 = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText("$obj\advapi32.def", @'
LIBRARY advapi32.dll
EXPORTS
AdjustTokenPrivileges@24
ConvertStringSecurityDescriptorToSecurityDescriptorA@16
GetFileSecurityA@20
LookupPrivilegeValueA@12
OpenProcessToken@12
SetFileSecurityA@12
'@, $utf8)
[IO.File]::WriteAllText("$obj\payload.s", @'
    .section .rdata,"dr"
    .p2align 4
    .globl _BlobData
_BlobData:
    .incbin "ntbsod.bin"
    .globl _BlobDataEnd
_BlobDataEnd:
    .p2align 4
    .globl _Blob8Data
_Blob8Data:
    .incbin "nt8/ntbsod.bin"
    .globl _Blob8DataEnd
_Blob8DataEnd:
    .p2align 4
    .globl _BootvidData
_BootvidData:
    .incbin "bootvid-nt6.dll"
    .globl _BootvidDataEnd
_BootvidDataEnd:
'@, $utf8)
[IO.File]::WriteAllText("$obj\payload64.s", @'
    .section .rdata,"dr"
    .p2align 4
    .globl Blob64Data
Blob64Data:
    .incbin "x64/ntbsod.bin"
    .globl Blob64DataEnd
Blob64DataEnd:
    .p2align 4
    .globl Blob8Data
Blob8Data:
    .incbin "x64nt8/ntbsod.bin"
    .globl Blob8DataEnd
Blob8DataEnd:
    .p2align 4
    .globl Blob11Data
Blob11Data:
    .incbin "x64nt11/ntbsod.bin"
    .globl Blob11DataEnd
Blob11DataEnd:
    .p2align 4
    .globl BootvidData
BootvidData:
    .incbin "../../bootvid/out/x64dll/bootvid-nt6.dll"
    .globl BootvidDataEnd
BootvidDataEnd:
'@, $utf8)
[IO.File]::WriteAllText("$obj\app.manifest", @'
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
    <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
  </requestedPrivileges></security></trustInfo>
</assembly>
'@, $utf8)
[IO.File]::WriteAllText("$obj\app.rc", '1 24 "app.manifest"', $utf8)

[IO.File]::WriteAllText("$obj\kernel32.def", ([IO.File]::ReadAllText("$xpi\kernel32.def").TrimEnd() + "`r`nFlushFileBuffers@4`r`n"), $utf8)
foreach ($d in 'kernel32', 'advapi32') {
    & "$llvm\llvm-dlltool.exe" -m i386 -k -d "$obj\$d.def" -l "$obj\$d.lib"; if ($LASTEXITCODE) { throw 'dlltool failed' }
    [IO.File]::WriteAllText("$obj\${d}64.def", ([IO.File]::ReadAllText("$obj\$d.def") -replace '@\d+', ''), $utf8)
    & "$llvm\llvm-dlltool.exe" -m i386:x86-64 -d "$obj\${d}64.def" -l "$obj\${d}64.lib"; if ($LASTEXITCODE) { throw 'dlltool failed' }
}
Push-Location $obj
try { & "$llvm\llvm-rc.exe" /FO "$obj\app.res" "$obj\app.rc" | Out-Null; if ($LASTEXITCODE) { throw 'rc failed' } } finally { Pop-Location }
# PreBoot-Vista-10-x86.exe is linked for 5.00, so that Windows 2000 and XP start it and show which patcher to use
$common = '-O2', '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-mno-stack-arg-probe', '-Wall', '-Wno-unused-function', '-Wno-unused-variable'
$b32 = @{ Name = 'PreBoot-Vista-10-x86'; Payload = 'payload'; Target = '--target=i686-pc-windows-msvc'; Cc = '-march=i686', '-mno-sse', '-mno-mmx'; Machine = 'x86'; Os = '5.00'; Lib = ''; Link = @('/safeseh:no') }
$b64 = @{ Name = 'PreBoot-Vista-11-x64'; Payload = 'payload64'; Target = '--target=x86_64-pc-windows-msvc'; Cc = @('-DNT4_X64'); Machine = 'x64'; Os = '5.02'; Lib = '64'; Link = @() }
foreach ($e in $b32, $b64) {
    $n = $e.Name; $cc = $e.Cc; $ln = $e.Link
    & "$llvm\clang.exe" $e.Target @cc @common -I $xpi -I "$vista\kernel" -I "$vista\kernel\out" -c "$PSScriptRoot\nt4vista.c" -o "$obj\$n.obj"
    if ($LASTEXITCODE) { throw 'compile failed' }
    & "$llvm\clang.exe" $e.Target -c "$obj\$($e.Payload).s" -I "$vista\kernel\out" -I "$vista\bootvid\out\x86" -o "$obj\$($e.Payload).obj"
    if ($LASTEXITCODE) { throw 'payload failed' }
    & "$llvm\lld-link.exe" /nologo "/subsystem:console,$($e.Os)" "/osversion:$($e.Os)" /entry:Entry /nodefaultlib "/machine:$($e.Machine)" /fixed:no /manifest:no @ln `
        "/out:$OutDir\$n.exe" "$obj\$n.obj" "$obj\$($e.Payload).obj" "$obj\app.res" "$obj\kernel32$($e.Lib).lib" "$obj\advapi32$($e.Lib).lib"
    if ($LASTEXITCODE) { throw 'link failed' }
}

# source of the boot video driver (ReactOS, partly GPL)
$src = "$obj\bootvid-source"
if (Test-Path $src) { Remove-Item $src -Recurse -Force }
New-Item -ItemType Directory $src | Out-Null
Get-ChildItem "$vista\bootvid" | ? Name -ne 'out' | Copy-Item -Destination $src -Recurse
Compress-Archive "$src\*" "$OutDir\PreBoot-bootvid-source.zip" -Force

# ISOs for virtual machines
if (-not ('IsoOut' -as [type])) {
    Add-Type 'using System; using System.IO; using System.Runtime.InteropServices.ComTypes;
public static class IsoOut { public static void Save(object s, string path, int block, int blocks) {
    IStream i = (IStream)s; byte[] b = new byte[block]; using (FileStream o = File.Create(path)) while (blocks-- > 0) { i.Read(b, block, IntPtr.Zero); o.Write(b, 0, block); } } }'
}
foreach ($n in 'PreBoot-Vista-10-x86', 'PreBoot-Vista-11-x64') {
    $stage = "$obj\iso"; if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }; New-Item -ItemType Directory -Force $stage | Out-Null
    Copy-Item "$OutDir\$n.exe", "$OutDir\PreBoot-bootvid-source.zip" $stage -Force
    $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $fsi.FileSystemsToCreate = 3; $fsi.VolumeName = if ($n -match 'x64') { 'PREBOOT_X64' } else { 'PREBOOT_X86' }
    $fsi.Root.AddTree($stage, $false)
    $img = $fsi.CreateResultImage()
    [IsoOut]::Save($img.ImageStream, "$OutDir\$n.iso", $img.BlockSize, $img.TotalBlocks)
}
Get-ChildItem $OutDir | % { "built $($_.FullName) ($($_.Length) bytes)" }
