# x64 counterpart of patch-kernel6.ps1: Vista (build 6000-6002) and Windows 7 (7600-7601) x64 kernels.
#   patch-kernel64.ps1 -In ntoskrnl.exe -Out patched.exe
# Every site is found by pattern; any mismatch stops the patch. The input file is never changed.
# The result is no longer signed by Microsoft (the signature block is removed).
param([Parameter(Mandatory)][string]$In, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$k = "$PSScriptRoot\out\x64"
if (-not (Test-Path "$k\ntbsod.bin")) { & "$PSScriptRoot\build-blob.ps1" -Arch x64 | Out-Null }
$blob = [IO.File]::ReadAllBytes("$k\ntbsod.bin")
$lay = @{}; foreach ($l in Get-Content "$k\ntbsod-layout.h") { if ($l -match '^#define BLOB64_(\w+)\s+0x([0-9A-F]+)') { $lay[$Matches[1]] = [Convert]::ToUInt32($Matches[2], 16) } }
$kidx = [ordered]@{}; foreach ($l in Get-Content "$PSScriptRoot\ntbsod6-syms.h") { if ($l -match '^#define K_(\w+)\s+(\d+)') { $kidx[$Matches[1]] = [int]$Matches[2] } }
if (-not ('PeSum' -as [type])) { Add-Type 'public static class PeSum { public static uint Get(byte[] b) { ulong c = 0; for (int i = 0; i < b.Length; i += 2) { c += (uint)(b[i] | b[i + 1] << 8); c = (c & 0xffff) + (c >> 16); } return (uint)((c & 0xffff) + (c >> 16)) + (uint)b.Length; } }' }

$b = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $In).ProviderPath)
$enc = [Text.Encoding]::GetEncoding(28591); $t = $enc.GetString($b)
function U16($o) { [BitConverter]::ToUInt16($b, $o) }
function U32($o) { [BitConverter]::ToUInt32($b, $o) }
function I32($o) { [BitConverter]::ToInt32($b, $o) }
function Put32($o, $x) { $x = [int64]$x; if ($x -lt 0) { $x += 4294967296 }; [Array]::Copy([BitConverter]::GetBytes([uint32]$x), 0, $b, $o, 4) }
function CStr($o) { $e = $o; while ($b[$e]) { $e++ }; $enc.GetString($b, $o, $e - $o) }
$nt = I32 0x3c; $opt = $nt + 24; $ns = U16 ($nt + 6); $sh = $opt + (U16 ($nt + 20))
if ((U16 ($nt + 4)) -ne 0x8664 -or (U16 $opt) -ne 0x20B) { throw 'not an x64 kernel' }
$secs = 0..($ns - 1) | % { $o = $sh + $_ * 40; [pscustomobject]@{ Name = $enc.GetString($b, $o, 8).TrimEnd([char]0); VA = U32 ($o + 12); VS = U32 ($o + 8); Raw = U32 ($o + 20); RS = U32 ($o + 16) } }
if ($secs.Name -contains '.ntbsod') { throw 'already patched' }
function R2O($rva) { foreach ($s in $secs) { if ($rva -ge $s.VA -and $rva -lt $s.VA + $s.RS) { return [int]($rva - $s.VA + $s.Raw) } }; throw ('rva {0:X} is not in the file' -f $rva) }
function O2R($off) { foreach ($s in $secs) { if ($off -ge $s.Raw -and $off -lt $s.Raw + $s.RS) { return [int64]($off - $s.Raw + $s.VA) } }; throw ('offset {0:X} is not in a section' -f $off) }
function All($re) { [regex]::Matches($t, ($re -replace ' ', '' -replace '\?\?', '.' -replace '([0-9A-F]{2})', '\x$1'), 'Singleline') }
function One($what, $re) { $m = All $re; if ($m.Count -ne 1) { throw "$what : expected 1 match, found $($m.Count)" }; $m[0].Index }
function At($what, $off, $re) { $m = [regex]::Match($t.Substring($off, 64), '^' + ($re -replace ' ', '' -replace '\?\?', '.' -replace '([0-9A-F]{2})', '\x$1'), 'Singleline'); if (-not $m.Success) { throw "$what not recognised" } }
# RVA a RIP-relative operand points to: disp32 at file offset $off, $extra bytes of immediate after it
function Rel($off, $extra = 0) { (O2R $off) + 4 + $extra + (I32 $off) }
function Call($off) { if ($b[$off] -ne 0xE8) { throw ('no call at {0:X}' -f $off) }; Rel ($off + 1) }

# --- exports ---
$exp = @{}; $ed = R2O (U32 ($opt + 112)); $fn = R2O (U32 ($ed + 28)); $nm = R2O (U32 ($ed + 32)); $od = R2O (U32 ($ed + 36))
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

# --- KiDisplayBlueScreen: test bpl,bpl / jne alt / lea rcx <- hook ... alt: ... / done: mov rcx,[rsp+B0h] ---
$m = One 'STOP message block' '40 84 ED 0F 85 ?? ?? ?? ?? 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 33 D2 B9 7F 00 00 40 E8'
$bsod = $m + 9
if ((Call ($bsod + 7)) -ne $S.InbvDisplayString) { throw 'STOP block does not start with InbvDisplayString' }
$alt = $bsod + (I32 ($m + 5))
At 'end of the STOP block' $alt '48 85 FF 74 08 48 8B CF E8 ?? ?? ?? ?? 48 85 DB 74 08 48 8B CB E8 ?? ?? ?? ?? 48 8B 8C 24 B0 00 00 00 48 33 CC E8'
$S.BugCheckDisplayDone = O2R ($alt + 26)

# --- KiPcToFileHeader: which module list is in use ---
if ($w7) {
    $m = One 'module list' '83 3D ?? ?? ?? ?? 02 49 8B F9 45 8B E0 48 8B F2 48 8B E9 73 0D 4C 8B 1D ?? ?? ?? ?? 49 83 C3 10 EB 07 4C 8D 1D ?? ?? ?? ??'
    $S.InitializationPhase = Rel ($m + 2) 1; $S.KeLoaderBlock = Rel ($m + 24); $S.PsLoadedModuleList = Rel ($m + 37); $S.LoaderListOffset = 0x10
} else {
    $m = One 'module list' '83 3D ?? ?? ?? ?? 02 48 8D 1D ?? ?? ?? ?? 49 8B F9 48 0F 42 1D ?? ?? ?? ??'
    $S.InitializationPhase = Rel ($m + 2) 1; $S.PsLoadedModuleList = Rel ($m + 10); $S.KeLoaderBlock = Rel ($m + 21); $S.LoaderListOffset = 0
}

# --- IoWriteCrashDump(KiBugCheckData[0..4], ...) returns at once when IopDumpControlBlock is NULL ---
$c = @(All '48 89 44 24 28 48 8B 05 ?? ?? ?? ?? 48 89 44 24 20 E8 ?? ?? ?? ??' | ? { (Rel ($_.Index + 8)) -eq $S.KiBugCheckData + 0x20 })
if ($c.Count -ne 1) { throw "crash dump call : expected 1 match, found $($c.Count)" }
$w = R2O (Call ($c[0].Index + 17))
$x = [regex]::Match($t.Substring($w, 0x60), '\xE8....\x48\x39[\x1D\x3D](....)\x0F\x84', 'Singleline')
if (-not $x.Success) { throw 'dump control block not found' }
$S.IopDumpControlBlock = Rel ($w + $x.Groups[1].Index)

# --- PopShutdownHandler: bitmap lookups 3 and 5, then the idle loop ---
$shut = One 'shutdown bitmaps' ('8D 4A 03 E8 ?? ?? ?? ?? 8D 4A 05 4C 8B C8 E8 ?? ?? ?? ??' + $(if ($w7) { '48 8B D8 4D 85 C9 74 ??' } else { '4D 85 C9 48 8B D8 74 ??' }))
$idle = $shut + 27 + $b[$shut + 26]
At 'shutdown idle loop' $idle 'FF 15 ?? ?? ?? ?? EB F8'
$S.PopShutdownIdle = O2R $idle

if (-not $w7) {
    # --- hibernation: test [ctx+5],8 / jne skip / InbvIsBootDriverInstalled / je skip / bitmap lookups 2 and 5 <- hook ;
    #     the progress function starts with the same test ---
    $hibt = One 'hibernation screen' 'F6 ?? 05 08 0F 85 ?? ?? ?? ?? E8 ?? ?? ?? ?? 84 C0 0F 84 ?? ?? ?? ?? B9 02 00 00 00 E8 ?? ?? ?? ??'
    $hib = $hibt + 23; $done = $hibt + 10 + (I32 ($hibt + 6))
    if ($done -ne $hib + (I32 ($hibt + 19))) { throw 'end of the hibernation screen setup not recognised' }
    At 'end of the hibernation screen setup' $done '0F 31 48 8B ?? ?? 00 00 00 48 C1 E2 20'
    $S.PopHiberDisplayDone = O2R $done
    $prog = One 'hibernation progress function' '48 83 EC 28 F6 41 05 08 75 11 E8 ?? ?? ?? ?? 84 C0 74 08 8D 4A 01 E8 ?? ?? ?? ?? 48 83 C4 28 C3'
} else {
    # --- Windows 7: no screen left. Hooks: before the dump driver is started (rdtsc / mov rcx,[rbp+80h]), and at the start of
    #     the function that writes a run of pages. The other patterns only check the fields that CountHiberPages reads. ---
    $hib = (One 'hibernation start' 'C7 06 01 00 00 00 80 7D 00 00 74 ?? 0F 31 48 8B 8D 80 00 00 00 48 C1 E2 20') + 12
    $S.PopHiberDisplayDone = (O2R $hib) + 9
    $hpg = One 'hibernation page writer' '48 89 5C 24 18 48 89 54 24 10 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 30 4C 8B A9 ?? ?? 00 00 49 8B F1 4D 8B F0'
    $S.PopHiberPagesDone = (O2R $hpg) + 5
    $n = @(All '4C 8B CB 48 8B CF 48 89 44 24 20 E8 ?? ?? ?? ??' | ? { (Call ($_.Index + 11)) -eq (O2R $hpg) }).Count
    if ($n -ne 2) { throw "hibernation page writer calls : expected 2, found $n" }
    [void](One 'hibernation page walker' '4C 8B 51 40 48 8D 41 28 49 8B F9 49 8B F0 48 8B EA 48 8B D9 4C 3B D0 74 21 49 8B 02 48 89 41 40 4D 8B 42 20 49 8B 4A 18 49 8B 42 28')
    [void](One 'hibernation page bitmap' '8B 53 48 4C 8D 44 24 30 48 83 C1 08 E8')
    # the kernel's own boot animation: when it cannot start, the kernel falls back to the boot video driver
    $gfx = One 'boot animation' 'E8 ?? ?? ?? ?? 41 3B C4 7D ?? E8 ?? ?? ?? ?? 41 B8 07 00 00 00'
    if ((Call ($gfx + 10)) -ne $S.InbvAcquireDisplayOwnership) { throw 'boot animation not recognised' }
}

# --- boot banner: strstr(options, "SOS") always finds it, strstr(options, "NOGUIBOOT") never does ---
$opts = @{}
foreach ($n in 'SOS', 'NOGUIBOOT') {
    $c = @(All '48 8D 15 ?? ?? ?? ?? 48 8B ?? E8 ?? ?? ?? ??' | ? { $r = Rel ($_.Index + 3); $o = $null; try { $o = R2O $r } catch {}; $o -and (CStr $o) -ceq $n -and (Call ($_.Index + 10)) -eq $exp['strstr'] })
    if ($c.Count -ne 1) { throw "$n test : expected 1 match, found $($c.Count)" }
    $opts[$n] = $c[0].Index + 10
}

# --- the boot video driver built into x64 kernels: ours takes over its start, reset and text output, and the
#     functions that draw bitmaps and fill rectangles (nothing to do in text mode) return at once ---
$f = R2O $S.InbvDisplayString; $x = [regex]::Match($t.Substring($f, 0x60), '\x48\x8B\x4C\x24\x40\xE8', 'Singleline')
if (-not $x.Success) { throw 'VidDisplayString not found' }
$vstr = R2O (Call ($f + $x.Index + 5))
$f = R2O $S.InbvResetDisplay
At 'InbvResetDisplay' $f '48 83 EC 28 80 3D ?? ?? ?? ?? 00 74 14 83 3D ?? ?? ?? ?? 00 75 0B B1 01 E8'
$vres = R2O (Call ($f + 24))
$f = R2O $S.InbvSolidColorFill; $x = [regex]::Match($t.Substring($f, 0x60), '\x89\x44\x24\x20\xE8', 'Singleline')
if (-not $x.Success) { throw 'VidSolidColorFill not found' }
$vfill = R2O (Call ($f + $x.Index + 4))
$vini = R2O (Call ((One 'VidInitialize' 'EB 02 32 D2 8B CB E8') + 6))
$vblt = R2O (Call ((One 'VidBitBlt' '33 D2 41 B8 E0 01 00 00 E8') + 8))
$vb2s = R2O (Call ((One 'VidBufferToScreenBlt' '8D 14 D5 EB 00 00 00 E8') + 7))
At 'VidBufferToScreenBlt' $vb2s '48 83 EC 48 8B C2 BA 04 00 00 00'
$vs2b = One 'VidScreenToBufferBlt' '48 89 5C 24 10 44 89 4C 24 20 48 89 4C 24 08 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 20 8B FA 8B DA 8D 72 05'
foreach ($n in 'MmMapIoSpace', 'MmUnmapIoSpace', 'HalPrivateDispatchTable') { if (-not $exp[$n]) { throw "export $n missing" } }

# --- drop the signature block (the file changes, so it no longer applies) ---
$cert = [int](U32 ($opt + 144)); $csize = [int](U32 ($opt + 148)); $len = $b.Length
if ($cert) {
    if ($cert + $csize -ne $len) { throw 'signature is not at the end of the file' }
    Put32 ($opt + 144) 0; Put32 ($opt + 148) 0; $len = $cert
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
Put32 ($hdr + 36) 0xE8000020L     # code, not paged, execute, read, write (the video driver has variables)
[Array]::Copy([BitConverter]::GetBytes([uint16]($ns + 1)), 0, $b, $nt + 6, 2)
Put32 ($opt + 56) ([Math]::Ceiling(($rva + $blob.Length) / $sa) * $sa)
$tab = $rva + $lay.OFF_KSYM
foreach ($n in $kidx.Keys) {
    if ($n -in 'COUNT', 'IatKeGetCurrentIrql' -or ($n -eq 'PopHiberPagesDone' -and -not $w7)) { continue }      # x64 reads cr8 itself
    if ($n -eq 'LoaderListOffset') { Put32 ($raw + $lay.OFF_KSYM + 4 * $kidx[$n]) $S[$n]; continue }
    if (-not $S[$n]) { throw "no address for $n" }
    Put32 ($raw + $lay.OFF_KSYM + 4 * $kidx[$n]) ($S[$n] - $tab)
}
Put32 ($raw + $lay.OFF_KSYM + 4 * $kidx['IatKeGetCurrentIrql']) 0

$i = 0; foreach ($n in 'MmMapIoSpace', 'MmUnmapIoSpace', 'HalPrivateDispatchTable') { Put32 ($raw + $lay.OFF_VID_KSYM + 4 * $i++) ($exp[$n] - ($rva + $lay.OFF_VID_KSYM)) }

# --- hooks (x64 code is RIP-relative, so no relocations are involved) ---
function Jmp($off, $to, $n) { $b[$off] = 0xE9; Put32 ($off + 1) ($to - (O2R $off) - 5); for ($i = 5; $i -lt $n; $i++) { $b[$off + $i] = 0x90 } }
Jmp $bsod ($rva + $lay.OFF_BSOD_ENTRY) 7
Jmp $shut ($rva + $lay.OFF_SHUTDOWN_ENTRY) 8
if ($w7) {
    Jmp $hib ($rva + $lay.OFF_HIBER_ENTRY7) 9
    Jmp $hpg ($rva + $lay.OFF_HIBER_PAGES) 5
    $b[$gfx] = 0xB8; Put32 ($gfx + 1) 0xC0000001L     # mov eax, STATUS_UNSUCCESSFUL
} else {
    Jmp $hib ($rva + $lay.OFF_HIBER_ENTRY) 10
    Jmp $prog ($rva + $lay.OFF_HIBER_PROGRESS) 8
    for ($i = 4; $i -lt 10; $i++) { $b[$hibt + $i] = 0x90 }
}
Jmp $vini ($rva + $lay.OFF_VID_INIT) 5
Jmp $vres ($rva + $lay.OFF_VID_RESET) 5
Jmp $vstr ($rva + $lay.OFF_VID_STRING) 5
foreach ($o in $vfill, $vblt, $vb2s, $vs2b) { $b[$o] = 0xC3 }
$b[$opts.SOS] = 0xB8; Put32 ($opts.SOS + 1) 1
$b[$opts.NOGUIBOOT] = 0xB8; Put32 ($opts.NOGUIBOOT + 1) 0

# --- PE checksum ---
Put32 ($opt + 64) 0; Put32 ($opt + 64) ([PeSum]::Get($b))
[IO.File]::WriteAllBytes($Out, $b)
"$(Split-Path $In -Leaf) build $build x64 -> $Out  .ntbsod at {0:X}" -f $rva
($S.GetEnumerator() | Sort Name | % { '{0}={1:X}' -f $_.Name, $_.Value }) -join ' '
