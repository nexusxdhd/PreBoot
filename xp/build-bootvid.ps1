# Builds out\bootvid-text.dll (text-mode bootvid replacement for XP SP3 x86).
# -mno-sse/-mno-mmx are required: bootvid runs before the kernel enables SSE, so any
# SSE instruction (clang's i686-windows default targets pentium4) is an invalid opcode.
$ErrorActionPreference = 'Stop'
$llvm = 'C:\Program Files\LLVM\bin'
$out  = "$PSScriptRoot\out"
New-Item -ItemType Directory -Force $out | Out-Null
& "$llvm\clang.exe" --target=i686-pc-windows-msvc -march=i686 -mno-sse -mno-sse2 -mno-mmx `
    -O2 -ffreestanding -fno-builtin -fno-stack-protector -c "$PSScriptRoot\bootvid-xp.c" -o "$out\bootvid-xp.o"
if ($LASTEXITCODE) { throw 'compile failed' }
& "$llvm\lld-link.exe" /dll /noentry /nodefaultlib /subsystem:native,5.01 /machine:x86 `
    "/def:$PSScriptRoot\bootvid-xp.def" "/out:$out\bootvid-text.dll" "$out\bootvid-xp.o" "$PSScriptRoot\ntoskrnl.lib"
if ($LASTEXITCODE) { throw 'link failed' }
$sse = & "$llvm\llvm-objdump.exe" -d "$out\bootvid-text.dll" | Select-String 'xmm|%mm[0-7]'
if ($sse) { $sse; throw 'SSE/MMX instructions in output' }
"built $out\bootvid-text.dll ($((Get-Item "$out\bootvid-text.dll").Length) bytes, no SSE/MMX)"
