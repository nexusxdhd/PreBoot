# NT4-style STOP / shutdown / hibernation screens and forced boot banner for the Vista (build 6000-6002) and Windows 7 (7600-7601) x86 kernels.
#   patch-kernel6.ps1 -In ntoskrnl.exe -Out patched.exe
# Every site is found by pattern; any mismatch stops the patch. The input file is never changed.
# The result is no longer signed by Microsoft (the signature block is removed).
param([Parameter(Mandatory)][string]$In, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$k = "$PSScriptRoot\out"
if (-not (Test-Path "$k\ntbsod.bin")) { & "$PSScriptRoot\build-blob.ps1" | Out-Null }
$blob = [IO.File]::ReadAllBytes("$k\ntbsod.bin")
$lay = @{}; foreach ($l in Get-Content "$k\ntbsod-layout.h") { if ($l -match '^#define (\w+)\s+0x([0-9A-F]+)') { $lay[$Matches[1]] = [Convert]::ToUInt32($Matches[2], 16) } }
$kidx = [ordered]@{}; foreach ($l in Get-Content "$PSScriptRoot\ntbsod6-syms.h") { if ($l -match '^#define K_(\w+)\s+(\d+)') { $kidx[$Matches[1]] = [int]$Matches[2] } }

$b = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $In).ProviderPath)
$enc = [Text.Encoding]::GetEncoding(28591); $t = $enc.GetString($b)
function U16($o) { [BitConverter]::ToUInt16($b, $o) }
function U32($o) { [BitConverter]::ToUInt32($b, $o) }
function I32($o) { [BitConverter]::ToInt32($b, $o) }
function Put32($o, $x) { $x = [int64]$x; if ($x -lt 0) { $x += 4294967296 }; [Array]::Copy([BitConverter]::GetBytes([uint32]$x), 0, $b, $o, 4) }
function CStr($o) { $e = $o; while ($b[$e]) { $e++ }; $enc.GetString($b, $o, $e - $o) }
$nt = I32 0x3c; $opt = $nt + 24; $ns = U16 ($nt + 6); $sh = $opt + (U16 ($nt + 20)); $ib = U32 ($opt + 28)
if ((U16 ($nt + 4)) -ne 0x14c) { throw 'not an x86 kernel' }
$secs = 0..($ns - 1) | % { $o = $sh + $_ * 40; [pscustomobject]@{ Name = $enc.GetString($b, $o, 8).TrimEnd([char]0); VA = U32 ($o + 12); VS = U32 ($o + 8); Raw = U32 ($o + 20); RS = U32 ($o + 16) } }
if ($secs.Name -contains '.ntbsod') { throw 'already patched' }
function R2O($rva) { foreach ($s in $secs) { if ($rva -ge $s.VA -and $rva -lt $s.VA + $s.RS) { return [int]($rva - $s.VA + $s.Raw) } }; throw ('rva {0:X} is not in the file' -f $rva) }
function O2R($off) { foreach ($s in $secs) { if ($off -ge $s.Raw -and $off -lt $s.Raw + $s.RS) { return [int64]($off - $s.Raw + $s.VA) } }; throw ('offset {0:X} is not in a section' -f $off) }
function One($what, $re) { $m = [regex]::Matches($t, $re, 'Singleline'); if ($m.Count -ne 1) { throw "$what : expected 1 match, found $($m.Count)" }; $m[0] }
function Call($off) { if ($b[$off] -ne 0xE8) { throw ('no call at {0:X}' -f $off) }; (O2R $off) + 5 + (I32 ($off + 1)) }

# --- exports and the HAL import ---
$exp = @{}; $ed = R2O (U32 ($opt + 96)); $fn = R2O (U32 ($ed + 28)); $nm = R2O (U32 ($ed + 32)); $od = R2O (U32 ($ed + 36))
for ($i = 0; $i -lt (U32 ($ed + 24)); $i++) { $exp[(CStr (R2O (U32 ($nm + 4 * $i))))] = [int64](U32 ($fn + 4 * (U16 ($od + 2 * $i)))) }
$S = @{}
foreach ($n in 'InbvDisplayString', 'MmIsAddressValid', 'NtBuildNumber', 'KiBugCheckData', 'InbvSetTextColor', 'InbvEnableDisplayString', 'InbvAcquireDisplayOwnership', 'InbvResetDisplay', 'InbvSolidColorFill') {
    if (-not $exp.ContainsKey($n)) { throw "export $n missing" }
    $S[$n] = $exp[$n]
}
$S.Sprintf = $exp['sprintf']
$build = (U32 (R2O $S.NtBuildNumber)) -band 0xFFFF
if ($build -notin 6000, 6001, 6002, 7600, 7601) { throw "build $build is not Vista or Windows 7" }
$w7 = $build -ge 7600
for ($d = R2O (U32 ($opt + 104)); (U32 ($d + 12)); $d += 20) {
    if ((CStr (R2O (U32 ($d + 12)))) -ne 'hal.dll') { continue }
    for ($q = 0; ($x = U32 ((R2O (U32 $d)) + 4 * $q)); $q++) {
        if (-not ($x -shr 31) -and (CStr ((R2O $x) + 2)) -eq 'KeGetCurrentIrql') { $S.IatKeGetCurrentIrql = [int64](U32 ($d + 16)) + 4 * $q }
    }
}
if (-not $S.IatKeGetCurrentIrql) { throw 'KeGetCurrentIrql import not found' }

# --- KiDisplayBlueScreen: cmp [ebp+0Ch],bl / jne alt / push .. <- hook ; alt: ... ; done: mov ecx,[ebp-4] ---
$m = One 'STOP message block' '\x38\x5D\x0C\x0F\x85....\x68....\xE8....\xB9\x7F\x00\x00\x40\xE8....\xBF'
$bsod = $m.Index + 9
if ((Call ($bsod + 5)) -ne $S.InbvDisplayString) { throw 'STOP block does not start with InbvDisplayString' }
$alt = $bsod + (I32 ($m.Index + 5))
$a = [regex]::Match($t.Substring($alt, 0x18), '^\x3B\xF3\x74\x06\x56\xE8....\x39\x5D.\x74\x08\xFF\x75.\xE8', 'Singleline')
if (-not $a.Success -or $b[$alt + 23] -ne 0x8B -or $b[$alt + 24] -ne 0x4D) { throw 'end of the STOP block not recognised' }
$S.BugCheckDisplayDone = O2R ($alt + 23)

# --- KiPcToFileHeader: which module list is in use ---
if ($w7) { $m = One 'module list' '\x83\x3D(....)\x02\x53\x56\x57\x73\x0B\x8B[\x35\x3D](....)\x83[\xC6\xC7]\x10\xEB\x05[\xBE\xBF](....)' }
else { $m = One 'module list' '\x83\x3D(....)\x02\x53\x56(?:\x8B\x35(....)\x57\x72\x05\xBE(....)|\x57\x8B\x3D(....)\x72\x05\xBF(....))' }
$g = @($m.Groups | Select -Skip 1 | ? Success | % { [int64](U32 $_.Index) - $ib })
$S.InitializationPhase = $g[0]; $S.KeLoaderBlock = $g[1]; $S.PsLoadedModuleList = $g[2]; $S.LoaderListOffset = $(if ($w7) { 0x10 } else { 0 })

# --- IoWriteCrashDump returns at once when IopDumpControlBlock is NULL ---
$m = One 'crash dump call' '(?:\xFF\x35....){5}\xE8....\xEB'
$w = R2O (Call ($m.Index + 30))
$x = [regex]::Match($t.Substring($w, 0x40), '\x39\x1D(....)\x0F\x84', 'Singleline')
if (-not $x.Success) { throw 'dump control block not found' }
$S.IopDumpControlBlock = [int64](U32 ($w + $x.Groups[1].Index)) - $ib

# --- PopShutdownHandler: bitmap lookups 3 and 5, then the idle loop ---
$m = One 'shutdown bitmaps' $(if ($w7) { '\x6A\x03\x58\xE8....\x6A\x05\x8B\xC8\x58\xE8....\x8B\xF0\x3B\xCF\x74.' } else { '\x6A\x03\x58\xE8....\x6A\x05\x8B\xC8\x58\xE8....\x3B\xCB\x8B\xF0\x74.' })
$shut = $m.Index; $idle = $shut + $m.Length + $b[$shut + $m.Length - 1]
if ($b[$idle] -ne 0xFF -or $b[$idle + 1] -ne 0x15 -or $b[$idle + 6] -ne 0xEB -or $b[$idle + 7] -ne 0xF8) { throw 'shutdown idle loop not recognised' }
$S.PopShutdownIdle = O2R $idle

# --- hibernation: test [ctx+5],8 / jne skip / InbvIsBootDriverInstalled / je skip / bitmap lookups 2 and 5 <- hook ;
#     the same test guards both calls of the progress function ---
if (-not $w7) {
$m = One 'hibernation screen' '\xF6\x47\x05\x08\x0F\x85....\xE8....\x84\xC0\x74.\x6A\x02\x58\xE8....'
$hibt = $m.Index; $hib = $hibt + 19; $done = $hibt + 10 + (I32 ($hibt + 6))
if ($done -ne $hib + $b[$hibt + 18] -or $b[$done] -ne 0xFF -or $b[$done + 1] -ne 0x77 -or $b[$done + 3] -ne 0x0F -or $b[$done + 4] -ne 0x31) { throw 'end of the hibernation screen setup not recognised' }
$S.PopHiberDisplayDone = O2R $done
$pm = [regex]::Matches($t, '\xF6.\x05\x08\x89\x45.\x75.\x50\xE8....', 'Singleline')
if ($pm.Count -ne 2) { throw "hibernation progress : expected 2 matches, found $($pm.Count)" }
$prog = Call ($pm[0].Index + 10)
if ((Call ($pm[1].Index + 10)) -ne $prog) { throw 'hibernation progress calls differ' }
$prog = R2O $prog
if (-not [regex]::IsMatch($t.Substring($prog, 27), '^\x8B\xFF\x55\x8B\xEC\xE8....\x84\xC0\x74\x0A\x8B\x45\x08\x40\x50\xE8....\x5D\xC2\x04', 'Singleline')) { throw 'hibernation progress function not recognised' }
} else {
# --- Windows 7: no screen left. Hooks: before the dump driver is started (push [edi+4C] / rdtsc), and after each
#     block of up to 16 pages is compressed. The other patterns only check the fields that CountHiberPages reads. ---
$hib = (One 'hibernation start' '\xC7\x03\x01\x00\x00\x00\x80\x3F\x00\x74.\xFF\x77\x4C\x0F\x31\x8B\xD8\x89\x54\x24.\xE8').Index + 11
$S.PopHiberDisplayDone = (O2R $hib) + 5
$hpg = (One 'hibernation page loop' '\x8B\x45\x10\xC1\xE0\x0C\x01\x45\xFC\x8B\x45\xF4\x03\x45\x10\x89\x45\xF4\x3B\x45\x14\x0F\x82').Index
$S.PopHiberPagesDone = (O2R $hpg) + 6
$x = (One 'hibernation page writer' '\x53\x8B\x5D\x08\x89\x45\x08\x8B\x45\x10\x56\x57\x89\x45\xFC\x0F\x86').Index
if ($hpg -lt $x -or $hpg -gt $x + 0x400) { throw 'hibernation page writer not recognised' }
[void](One 'hibernation range list' '\x8B\x46\x24\x8D\x4E\x18\x53\x8B\x5D\x0C\x3B\xC1\x74\x1D\x8B\x08\x89\x4E\x24\x8B\x50\x0C\x8B\x4D\x08\x89\x11\x8B\x48\x10')
[void](One 'hibernation page bitmap' '\x8D\x45\x0C\x50\xFF\x76\x28\x8D\x46\x08\x50\xE8')
# the kernel's own boot animation: when it cannot start, the kernel falls back to the boot video driver
$gfx = (One 'boot animation' '\xE8....\x85\xC0\x7D.\xE8....\x6A\x07\x57\x6A\x01\xE8').Index
if ((Call ($gfx + 9)) -ne $S.InbvAcquireDisplayOwnership) { throw 'boot animation not recognised' }
}

# --- boot banner: strstr(options, "SOS") always finds it, strstr(options, "NOGUIBOOT") never does ---
$sos = (One 'SOS test' '\x68....\x56\xE8....\x85\xC0\x59\x0F\x95\xC0\x59\x88\x44\x24.').Index
$gui = (One 'NOGUIBOOT test' '\x68....\x56\xE8....\x59\x85\xC0\x59\x0F\x95\x44\x24.').Index
foreach ($p in @($sos, 'SOS'), @($gui, 'NOGUIBOOT')) {
    if ((CStr (R2O ((U32 ($p[0] + 1)) - $ib))) -ne $p[1] -or (Call ($p[0] + 6)) -ne $exp['strstr']) { throw "$($p[1]) test not recognised" }
}

# --- drop the signature block (the file changes, so it no longer applies) ---
$cert = [int](U32 ($opt + 128)); $csize = [int](U32 ($opt + 132)); $len = $b.Length
if ($cert) {
    if ($cert + $csize -ne $len) { throw 'signature is not at the end of the file' }
    Put32 ($opt + 128) 0; Put32 ($opt + 132) 0; $len = $cert
}

# --- new section after the last one ---
$sa = U32 ($opt + 32); $fa = U32 ($opt + 36); $hdr = $sh + 40 * $ns
if ($hdr + 40 -gt (U32 ($opt + 60))) { throw 'no room for a section header' }
for ($i = 0; $i -lt 40; $i++) { if ($b[$hdr + $i]) { throw 'section header slot is not empty' } }
$last = $secs[-1]; $rva = [int64]([Math]::Ceiling(($last.VA + $last.VS) / $sa) * $sa)
if ($rva -ne (U32 ($opt + 56))) { throw 'unexpected image size' }
$raw = [int]([Math]::Ceiling($len / $fa) * $fa); $rs = [int]([Math]::Ceiling($blob.Length / $fa) * $fa)
$new = New-Object byte[] ($raw + $rs); [Array]::Copy($b, $new, $len); [Array]::Copy($blob, 0, $new, $raw, $blob.Length); $b = $new
[Array]::Copy([Text.Encoding]::ASCII.GetBytes('.ntbsod'), 0, $b, $hdr, 7)
Put32 ($hdr + 8) $blob.Length; Put32 ($hdr + 12) $rva; Put32 ($hdr + 16) $rs; Put32 ($hdr + 20) $raw
Put32 ($hdr + 36) $(if ($w7) { 0xE8000020L } else { 0x68000020 })     # code, not paged, execute, read (and write on Windows 7)
[Array]::Copy([BitConverter]::GetBytes([uint16]($ns + 1)), 0, $b, $nt + 6, 2)
Put32 ($opt + 56) ([Math]::Ceiling(($rva + $blob.Length) / $sa) * $sa)
$tab = $rva + $lay.BLOB_OFF_KSYM
foreach ($n in $kidx.Keys) {
    if ($n -eq 'COUNT' -or ($n -eq 'PopHiberPagesDone' -and -not $w7)) { continue }
    if ($n -eq 'LoaderListOffset') { Put32 ($raw + $lay.BLOB_OFF_KSYM + 4 * $kidx[$n]) $S[$n]; continue }
    if (-not $S[$n]) { throw "no address for $n" }
    Put32 ($raw + $lay.BLOB_OFF_KSYM + 4 * $kidx[$n]) ($S[$n] - $tab)
}

# --- hooks (a jump over bytes that hold a relocation must drop that relocation) ---
$rel = R2O (U32 ($opt + 136)); $relEnd = $rel + (U32 ($opt + 140))
function NoReloc($r, $n) {
    $p = $rel
    while ($p -lt $relEnd) {
        $page = U32 $p; $size = U32 ($p + 4); if (-not $size) { break }
        if ($page + 0x1000 -gt $r -and $page -lt $r + $n) {
            for ($q = $p + 8; $q -lt $p + $size; $q += 2) {
                $e = U16 $q; $at = $page + ($e -band 0xFFF)
                if (($e -shr 12) -and $at + 4 -gt $r -and $at -lt $r + $n) { $b[$q] = 0; $b[$q + 1] = 0 }
            }
        }
        $p += $size
    }
}
function Jmp($off, $to, $n) {
    $r = O2R $off; $b[$off] = 0xE9; Put32 ($off + 1) ($to - $r - 5)
    for ($i = 5; $i -lt $n; $i++) { $b[$off + $i] = 0x90 }
    NoReloc $r $n
}
Jmp $bsod ($rva + $lay.BLOB_OFF_BSOD_ENTRY) 5
Jmp $shut ($rva + $lay.BLOB_OFF_SHUTDOWN_ENTRY) 8
if ($w7) {
    Jmp $hib ($rva + $lay.BLOB_OFF_HIBER_ENTRY7) 5
    Jmp $hpg ($rva + $lay.BLOB_OFF_HIBER_PAGES) 6
    $b[$gfx] = 0xB8; Put32 ($gfx + 1) 0xC0000001L     # mov eax, STATUS_UNSUCCESSFUL
} else {
Jmp $hib ($rva + $lay.BLOB_OFF_HIBER_ENTRY) 8
Jmp $prog ($rva + $lay.BLOB_OFF_HIBER_PROGRESS) 5
for ($i = 4; $i -lt 10; $i++) { $b[$hibt + $i] = 0x90 }
foreach ($x in $pm) { $b[$x.Index + 7] = 0x90; $b[$x.Index + 8] = 0x90 }
}
$b[$sos + 6] = 0xB8; Put32 ($sos + 7) 1
$b[$gui + 6] = 0xB8; Put32 ($gui + 7) 0

# --- PE checksum ---
$ck = $opt + 64; Put32 $ck 0; [uint64]$c = 0
for ($i = 0; $i -lt $b.Length; $i += 2) { $c += [uint32]$b[$i] + ([uint32]$b[$i + 1] -shl 8); $c = ($c -band 0xffff) + ($c -shr 16) }
Put32 $ck ([int64](($c -band 0xffff) + ($c -shr 16)) + $b.Length)
[IO.File]::WriteAllBytes($Out, $b)
"$(Split-Path $In -Leaf) build $build -> $Out  .ntbsod at {0:X}" -f $rva
($S.GetEnumerator() | Sort Name | % { '{0}={1:X}' -f $_.Name, $_.Value }) -join ' '
