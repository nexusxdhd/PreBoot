# Locates everything the NT 4 style patch needs inside an XP kernel image by structure
# (exports, imports, known strings, code shapes) instead of fixed addresses.
# Prototype/reference for the C patcher in installer\ntpatch.h. Returns RVAs.
param([Parameter(Mandatory)][string]$Kernel)
$ErrorActionPreference = 'Stop'
$b = [IO.File]::ReadAllBytes((Resolve-Path $Kernel))
$enc = [Text.Encoding]::GetEncoding(28591)
$t = $enc.GetString($b)
function U16($o) { [BitConverter]::ToUInt16($b, $o) }
function U32($o) { [BitConverter]::ToUInt32($b, $o) }
function I32($o) { [BitConverter]::ToInt32($b, $o) }
function CStr($o) { $e = $o; while ($b[$e] -ne 0) { $e++ }; $enc.GetString($b, $o, $e - $o) }
$nt = I32 0x3c; $opt = $nt + 24; $ib = U32 ($opt + 28)
$ns = U16 ($nt + 6); $sh = $opt + (U16 ($nt + 20))
$secs = 0..($ns - 1) | % { $o = $sh + $_ * 40; [pscustomobject]@{ Name = $enc.GetString($b, $o, 8).TrimEnd([char]0); VA = U32 ($o + 12); VS = U32 ($o + 8); Raw = U32 ($o + 20); RS = U32 ($o + 16); Ch = U32 ($o + 36) } }
function R2O($rva) { foreach ($s in $secs) { if ($rva -ge $s.VA -and $rva -lt $s.VA + [Math]::Max($s.VS, $s.RS)) { return $rva - $s.VA + $s.Raw } }; throw ("rva 0x{0:X} unmapped" -f $rva) }
function O2R($off) { foreach ($s in $secs) { if ($off -ge $s.Raw -and $off -lt $s.Raw + $s.RS) { return $off - $s.Raw + $s.VA } }; throw ("offset 0x{0:X} unmapped" -f $off) }
function Pat([byte[]]$bytes) { ($bytes | % { '\x{0:X2}' -f $_ }) -join '' }
function LE($v) { [BitConverter]::GetBytes([uint32]$v) }
function Rel32Target($off) { (O2R $off) + 5 + (I32 ($off + 1)) }   # E8/E9 at $off
function FindAll($regex, $from = 0, $to = $b.Length) {
    $r = New-Object Text.RegularExpressions.Regex($regex, 'Singleline')
    $m = $r.Match($t, $from); $out = @()
    while ($m.Success -and $m.Index -lt $to) { $out += $m; $m = $m.NextMatch() }
    , $out
}
function One($what, $list) { if ($list.Count -ne 1) { throw "$what : expected 1 match, found $($list.Count)" }; $list[0] }

# exports / imports
$exp = @{}
$ed = R2O (U32 ($opt + 96)); $nN = U32 ($ed + 24); $fn = R2O (U32 ($ed + 28)); $nm = R2O (U32 ($ed + 32)); $ord = R2O (U32 ($ed + 36))
for ($i = 0; $i -lt $nN; $i++) { $exp[(CStr (R2O (U32 ($nm + 4 * $i))))] = U32 ($fn + 4 * (U16 ($ord + 2 * $i))) }
$iat = $null
$id = R2O (U32 ($opt + 104))
for ($d = $id; (U32 ($d + 12)) -ne 0; $d += 20) {
    if ((CStr (R2O (U32 ($d + 12)))) -notmatch '^hal\.dll$') { continue }
    $oft = U32 $d; $ft = U32 ($d + 16); if (-not $oft) { $oft = $ft }
    for ($k = 0; ($v = U32 ((R2O $oft) + 4 * $k)) -ne 0; $k++) { if (-not ($v -band 0x80000000) -and (CStr ((R2O $v) + 2)) -eq 'KeGetCurrentIrql') { $iat = $ft + 4 * $k } }
}
if (-not $iat) { throw 'HAL!KeGetCurrentIrql import not found' }

$S = [ordered]@{}
foreach ($n in 'InbvDisplayString', 'sprintf', 'MmIsAddressValid', 'NtBuildNumber', 'KeLoaderBlock', 'KiBugCheckData',
              'InbvSetTextColor', 'InbvEnableDisplayString', 'InbvAcquireDisplayOwnership', 'InbvResetDisplay',
              'InbvSolidColorFill', 'InbvIsBootDriverInstalled') {
    if (-not $exp.ContainsKey($n)) { throw "export $n missing" }; $S[$n] = $exp[$n]
}
$S.IatKeGetCurrentIrql = $iat

# --- bugcheck display block ---
$fmt = One 'STOP format' (FindAll ([regex]::Escape("`n`n*** STOP: 0x%08lX (")))
$push = One 'STOP format push' (FindAll ('\x68' + (Pat (LE ($ib + (O2R $fmt.Index))))))
$pushOff = $push.Index
if ((Pat $b[($pushOff - 6)..($pushOff - 1)]) -ne (Pat ([byte[]](0xFF, 0x35) + (LE ($ib + $S.KiBugCheckData))))) { throw 'KiBugCheckData push not before STOP format' }
$jnes = FindAll '\x80\xBD...\xFF\x00\x0F\x85....' ($pushOff - 0x200) $pushOff
if (-not $jnes.Count) { throw 'display flag test not found' }
$jne = $jnes[-1]; $jneOff = $jne.Index + 7
$S.BsodSite = O2R ($jneOff + 6)
if ($b[(R2O $S.BsodSite)] -ne 0x68) { throw 'BSOD site is not a push imm32' }
$alt = (O2R $jneOff) + 6 + (I32 ($jneOff + 2))
# alternate block: two "cmp [ebp+x],esi; je skip; push [ebp+x]; call InbvDisplayString" pairs;
# the second je lands on the join point both display paths share.
$a1 = R2O $alt
if ($b[$a1] -ne 0x39 -or $b[$a1 + 1] -ne 0xB5 -or $b[$a1 + 6] -ne 0x74) { throw 'alternate display block shape unexpected' }
$t1 = $alt + 8 + [sbyte]$b[$a1 + 7]
$a2 = R2O $t1
if ($b[$a2] -ne 0x39 -or $b[$a2 + 1] -ne 0xB5 -or $b[$a2 + 6] -ne 0x74) { throw 'alternate display block shape unexpected (2)' }
$S.BugCheckDisplayDone = $t1 + 8 + [sbyte]$b[$a2 + 7]
$msg = One 'KeGetBugMessageText call' (FindAll '\x68\x7F\x00\x00\x40\xE8' (R2O $S.BsodSite) ((R2O $S.BsodSite) + 0x40))
$S.KeGetBugMessageText = Rel32Target ($msg.Index + 5)

# --- crash dump control block (optional: decides whether NT's footer shows) ---
$wcd = FindAll ('\xFF\x35' + (Pat (LE ($ib + $S.KiBugCheckData))) + '\xE8')
$S.IopDumpControlBlock = 0
foreach ($m in $wcd) {
    $tgt = R2O (Rel32Target ($m.Index + 6))
    $mm = FindAll '\x8B\x35(....)' $tgt ($tgt + 0x60)
    if ($mm.Count) { $S.IopDumpControlBlock = (U32 ($mm[0].Index + 2)) - $ib; break }
}

# --- loaded module list (KiPcToFileHeader: KeLoaderBlock ? its list : &PsLoadedModuleList) ---
$pl = One 'PsLoadedModuleList' (FindAll ('\xA1' + (Pat (LE ($ib + $S.KeLoaderBlock))) + '.{0,16}?\x75\x05\xBF'))
$S.PsLoadedModuleList = (U32 ($pl.Index + $pl.Length)) - $ib

# --- shutdown screen ---
$sd = One 'shutdown string' (FindAll ([regex]::Escape("The system may be powered off now.`n")))
$sdp = One 'shutdown string push' (FindAll ('\x68' + (Pat (LE ($ib + (O2R $sd.Index))))))
if ($b[$sdp.Index + 5] -ne 0xE8 -or $b[$sdp.Index + 10] -ne 0xFF -or $b[$sdp.Index + 11] -ne 0x15) { throw 'shutdown idle loop shape unexpected' }
$S.PopShutdownIdle = O2R ($sdp.Index + 10)
$sds = FindAll '\x6A\x03\xE8' ($sdp.Index - 0x80) $sdp.Index
if (-not $sds.Count) { throw 'shutdown bitmap lookup not found' }
$S.ShutdownSite = O2R ($sds[-1].Index)

# --- hibernate progress ---
$ps = One 'PopSave string' (FindAll ([regex]::Escape("PopSave: %d%%`r")))
$psp = One 'PopSave push' (FindAll ('\x68' + (Pat (LE ($ib + (O2R $ps.Index))))))
$pg = FindAll '\xE8....\x84\xC0\x74.' ($psp.Index - 0x40) $psp.Index
$pg = @($pg | ? { (Rel32Target $_.Index) -eq $S.InbvIsBootDriverInstalled })
$pgm = One 'progress bar branch' $pg
$S.ProgressSite = O2R ($pgm.Index)
$S.ProgressText = $S.ProgressSite + 9 + [sbyte]$b[$pgm.Index + 8]

# --- hibernate header ---
$hh = @(FindAll '\xE8....\x84\xC0\x74.\x6A\x02\xE8' | ? { (Rel32Target $_.Index) -eq $S.InbvIsBootDriverInstalled })
$hm = One 'hiber display setup' $hh
$S.HiberSite = O2R ($hm.Index)
$j = $S.HiberSite + 9 + [sbyte]$b[$hm.Index + 8]
if ($b[(R2O $j)] -ne 0xE8 -or (Rel32Target (R2O $j)) -ne $S.InbvResetDisplay) { throw 'hiber fallback is not InbvResetDisplay' }
$S.PopHiberDisplayDone = $j + 5

$S
