# Builds out\bootvid-2k.dll: the text-mode bootvid for Windows 2000 (NT 5.0 x86) ONLY.
# XP has its own (xp\build-bootvid.ps1). They are not interchangeable: 2000's VidResetDisplay
# takes no argument, XP's takes one. The check below compares every export with stock 2000.
# -mno-sse/-mno-mmx: bootvid runs before the kernel enables SSE (SSE opcode = invalid opcode).
$ErrorActionPreference = 'Stop'
$llvm = 'C:\Program Files\LLVM\bin'
$out  = "$PSScriptRoot\out"
New-Item -ItemType Directory -Force $out | Out-Null
& "$llvm\clang.exe" --target=i686-pc-windows-msvc -march=i686 -mno-sse -mno-sse2 -mno-mmx `
    -O2 -ffreestanding -fno-builtin -fno-stack-protector -Wall -c "$PSScriptRoot\bootvid-2k.c" -o "$out\bootvid-2k.o"
if ($LASTEXITCODE) { throw 'compile failed' }
& "$llvm\lld-link.exe" /dll /noentry /nodefaultlib /subsystem:native,5.00 /machine:x86 `
    "/def:$PSScriptRoot\bootvid-2k.def" "/out:$out\bootvid-2k.dll" "$out\bootvid-2k.o" "$(Split-Path $PSScriptRoot)\xp\ntoskrnl.lib"
if ($LASTEXITCODE) { throw 'link failed' }
$dis = & "$llvm\llvm-objdump.exe" -d --no-show-raw-insn "$out\bootvid-2k.dll"
if ($dis | Select-String 'xmm|%mm[0-7]') { throw 'SSE/MMX instructions in output' }

# bytes popped by each export = what stock 2000 bootvid.dll pops (first ret after the entry)
function Pops($lines) {
    $h = @{}; $fn = $null
    foreach ($l in $lines) {
        if ($l -match '<(Vid\w+)>:$') { $fn = $Matches[1] }
        elseif ($fn -and $l -match '\tretl(?:\s+\$0x([0-9a-f]+))?') {
            $h[$fn] = if ($Matches[1]) { [Convert]::ToInt32($Matches[1], 16) } else { 0 }; $fn = $null
        }
    }
    $h
}
$want = Pops (& "$llvm\llvm-objdump.exe" -d --no-show-raw-insn "$PSScriptRoot\orig\2k-bootvid.dll")
$got  = Pops $dis
if ($want.Count -ne 11) { throw "stock bootvid: expected 11 exports, parsed $($want.Count)" }
foreach ($f in $want.Keys) { if ($got[$f] -ne $want[$f]) { throw "$f pops $($got[$f]) bytes, stock 2000 pops $($want[$f])" } }
"built $out\bootvid-2k.dll ($((Get-Item "$out\bootvid-2k.dll").Length) bytes; 11 exports match stock 2000's stack cleanup)"