# Builds out\x86\nsh.exe and out\x64\nsh.exe. Runs before Windows starts only (native subsystem).
$ErrorActionPreference = 'Stop'; $llvm = 'C:\Program Files\LLVM\bin'
$f = @{ NtDisplayString=4; NtCreateFile=44; NtReadFile=36; NtQueryDirectoryFile=44; NtCreateEvent=20; NtWaitForSingleObject=12; NtDelayExecution=8
        NtClose=4; NtTerminateProcess=8; RtlGetVersion=4; RtlAdjustPrivilege=16; LdrGetDllHandle=16; LdrGetProcedureAddress=16 }
foreach ($a in 'x86', 'x64') {
    $o = "$PSScriptRoot\out\$a"; New-Item -ItemType Directory -Force $o | Out-Null; $x = $a -eq 'x64'
    "LIBRARY ntdll.dll`nEXPORTS`n" + (($f.Keys | Sort-Object | ForEach-Object { if ($x) { $_ } else { "$_@$($f[$_])" } }) -join "`n") + "`nmemset" | Set-Content -Encoding ascii "$o\ntdll.def"
    & "$llvm\llvm-dlltool.exe" -k -m $(if ($x) { 'i386:x86-64' } else { 'i386' }) -d "$o\ntdll.def" -l "$o\ntdll.lib"
    & "$llvm\clang.exe" $(if ($x) { '--target=x86_64-pc-windows-msvc' } else { '--target=i686-pc-windows-msvc' }) -O2 -ffreestanding -fno-builtin -fno-stack-protector -mno-stack-arg-probe -fshort-wchar -Wall -Wno-incompatible-pointer-types -c "$PSScriptRoot\nsh.c" -o "$o\nsh.obj"
    if ($LASTEXITCODE) { throw 'compile failed' }
    & "$llvm\lld-link.exe" /nologo /subsystem:native /entry:NtProcessStartup /nodefaultlib /release /manifest:no $(if ($x) { '/machine:x64' } else { '/machine:x86' }) "/out:$o\nsh.exe" "$o\nsh.obj" "$o\ntdll.lib"
    if ($LASTEXITCODE) { throw 'link failed' }
    "$a $((Get-Item "$o\nsh.exe").Length) bytes"
}
