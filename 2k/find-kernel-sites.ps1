# Unified NT4-style hook-site finder for the 2000/XP mod.
# Supported: Windows 2000 RTM..SP4 and XP RTM..SP3. Pre-reset Longhorn (<= ~build 4093) uses the
# nt51 path (UNVERIFIED). Server 2003 is NOT supported (won't work). Returns RVAs in a hashtable
# keys patch-ntbsod.ps1 / installer\ntpatch.h expect.
#
# Two profiles, chosen by build number:
#   nt50  = Windows 2000 (build 2195)        -- derived in PreBoot\2k\NOTES.md
#   nt51  = XP/2003/Longhorn (build >= 2600) -- same logic as PreBoot\xp\find-kernel-sites.ps1
# Shared: PE parse, exports, HAL import, STOP-string location, hiber/progress (era-tolerant).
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
$secs = 0..($ns - 1) | % { $o = $sh + $_ * 40; [pscustomobject]@{ Name = $enc.GetString($b, $o, 8).TrimEnd([char]0); VA = U32 ($o + 12); VS = U32 ($o + 8); Raw = U32 ($o + 20); RS = U32 ($o + 16) } }
function R2O($rva) { foreach ($s in $secs) { if ($rva -ge $s.VA -and $rva -lt $s.VA + [Math]::Max($s.VS, $s.RS)) { return $rva - $s.VA + $s.Raw } }; throw ("rva 0x{0:X} unmapped" -f $rva) }
function O2R($off) { foreach ($s in $secs) { if ($off -ge $s.Raw -and $off -lt $s.Raw + $s.RS) { return $off - $s.Raw + $s.VA } }; throw ("offset 0x{0:X} unmapped" -f $off) }
function Pat([byte[]]$bytes) { ($bytes | % { '\x{0:X2}' -f $_ }) -join '' }
function LE($v) { [BitConverter]::GetBytes([uint32]$v) }
function Rel32Target($off) { (O2R $off) + 5 + (I32 ($off + 1)) }   # E8/E9 at $off (file offset)
function FindAll($regex, $from = 0, $to = $b.Length) {
    $r = New-Object Text.RegularExpressions.Regex($regex, 'Singleline')
    $m = $r.Match($t, $from); $out = @()
    while ($m.Success -and $m.Index -lt $to) { $out += $m; $m = $m.NextMatch() }
    , $out
}
function One($what, $list) { if ($list.Count -ne 1) { throw "$what : expected 1 match, found $($list.Count)" }; $list[0] }
function SB($v) { if ($v -gt 127) { $v - 256 } else { $v } }   # wrap byte -> signed ([sbyte] throws on >127)

# --- exports / imports (shared) ---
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

# --- build number -> profile ---
$build = (U32 (R2O $S.NtBuildNumber)) -band 0xFFFF
$profile = if ($build -ge 2600) { 'nt51' } else { 'nt50' }
Write-Host "build=$build profile=$profile" -ForegroundColor Cyan

# --- STOP format string + its push (shared; VA-window tolerant to \n vs \n\n prefix) ---
$stopStr = One 'STOP format' (FindAll ([regex]::Escape('*** STOP: 0x%08lX (')))
$strVA = $ib + (O2R $stopStr.Index)
$push = $null
for ($w = 0; $w -le 4 -and -not $push; $w++) {
    $cand = FindAll ('\x68' + (Pat (LE ($strVA - $w))))
    if ($cand.Count -eq 1) { $push = $cand[0] }
}
if (-not $push) { throw 'STOP format push not found' }
$pushOff = $push.Index

if ($profile -eq 'nt51') {
    # ===== XP / 2003 / Longhorn (same as PreBoot\xp\find-kernel-sites.ps1) =====
    if ((Pat $b[($pushOff - 6)..($pushOff - 1)]) -ne (Pat ([byte[]](0xFF, 0x35) + (LE ($ib + $S.KiBugCheckData))))) { throw 'KiBugCheckData push not before STOP format' }
    $jnes = FindAll '\x80\xBD...\xFF\x00\x0F\x85....' ($pushOff - 0x200) $pushOff
    if (-not $jnes.Count) { throw 'display flag test not found' }
    $jne = $jnes[-1]; $jneOff = $jne.Index + 7
    $S.BsodSite = O2R ($jneOff + 6)
    if ($b[(R2O $S.BsodSite)] -ne 0x68) { throw 'BSOD site is not a push imm32' }
    $alt = (O2R $jneOff) + 6 + (I32 ($jneOff + 2))
    $a1 = R2O $alt
    if ($b[$a1] -ne 0x39 -or $b[$a1 + 1] -ne 0xB5 -or $b[$a1 + 6] -ne 0x74) { throw 'alternate display block shape unexpected' }
    $t1 = $alt + 8 + (SB $b[$a1 + 7])
    $a2 = R2O $t1
    if ($b[$a2] -ne 0x39 -or $b[$a2 + 1] -ne 0xB5 -or $b[$a2 + 6] -ne 0x74) { throw 'alternate display block shape unexpected (2)' }
    $S.BugCheckDisplayDone = $t1 + 8 + (SB $b[$a2 + 7])
    $msg = One 'KeGetBugMessageText call' (FindAll '\x68\x7F\x00\x00\x40\xE8' (R2O $S.BsodSite) ((R2O $S.BsodSite) + 0x40))
    $S.KeGetBugMessageText = Rel32Target ($msg.Index + 5)
} else {
    # ===== Windows 2000 (nt50) =====
    # display-flag test: cmp byte [ebp+disp],imm8 ; jne   then the display block begins.
    # cmp is `80 7D dd ii` (disp8) or `80 BD dddddddd ii` (disp32); jne is near (0F 85 rel32)
    # OR short (75 rel8) -- the two 2k kernel variants differ. Scan backward from the STOP push
    # and take the closest such cmp+jne. BsodSite = fall-through; Alt = jne target.
    $lo = $pushOff - 0x200; $flag = $null
    for ($o = $pushOff - 2; $o -ge $lo -and -not $flag; $o--) {
        if ($b[$o] -ne 0x80) { continue }
        $cmpLen = if ($b[$o + 1] -eq 0x7D) { 4 } elseif ($b[$o + 1] -eq 0xBD) { 7 } else { continue }
        $jo = $o + $cmpLen
        if ($b[$jo] -eq 0x0F -and $b[$jo + 1] -eq 0x85) { $fall = $jo + 6; $alt = $jo + 6 + (I32 ($jo + 2)) }
        elseif ($b[$jo] -eq 0x75) { $fall = $jo + 2; $alt = $jo + 2 + (SB $b[$jo + 1]) }
        else { continue }
        $flag = [pscustomobject]@{ Fall = $fall; Alt = $alt }
    }
    if (-not $flag) { throw 'display flag test not found (nt50)' }
    $S.BsodSite = O2R $flag.Fall                      # first instr of the display block
    # walk the contiguous display block: InbvDisplayString / sprintf / name-display calls,
    # stopping at the first call to something else (the callbacks/dump) = BugCheckDisplayDone.
    $InbvDS = $S.InbvDisplayString; $Spr = $exp['sprintf']
    $o = R2O $S.BsodSite; $end = $o + 0x120; $kget = 0; $done = 0; $sawDisp = $false
    while ($o -lt $end) {
        if ($b[$o] -eq 0xE8) {
            $tgt = (O2R $o) + 5 + (I32 ($o + 1))
            if ($tgt -eq $InbvDS) { $sawDisp = $true; $o += 5; continue }
            if ($tgt -eq $Spr) { $o += 5; continue }
            # first non-display/sprintf call after we've displayed: name-display then callbacks.
            if ($sawDisp -and -not $kget) {
                # the name-display call (push code; call fn) is the first; record it
            }
            if (-not $kget -and $sawDisp) { $kget = $tgt; $o += 5; continue }
            # the next distinct target after kget is the callbacks/dump -> done
            if ($kget -and $tgt -ne $kget) { $done = O2R $o; break }
            $o += 5; continue
        }
        $o++
    }
    # The 2k native STOP-line is drawn by sprintf+InbvDisplayString; the bugcheck NAME is shown
    # by a display-message-by-id routine called as f(code,0) right after. kget captured its first
    # non-Inbv/sprintf callee; but the STOP-line sprintf precedes InbvDisplayString, so re-derive
    # KeGetBugMessageText as the target of the first call after the STOP-line InbvDisplayString.
    if (-not $kget) { throw 'nt50 KeGetBugMessageText anchor not found' }
    $S.KeGetBugMessageText = $kget
    if (-not $done) { throw 'nt50 BugCheckDisplayDone not found' }
    $S.BugCheckDisplayDone = O2R $done
}

# --- crash dump control block (optional footer gate) — shared ---
$wcd = FindAll ('\xFF\x35' + (Pat (LE ($ib + $S.KiBugCheckData))) + '\xE8')
# nt50 passes the bugcheck code in ebx (rep movsd of the context; push [ebp+x] x3; push ebx; call).
if (-not $wcd.Count) { $wcd = @(FindAll '\xF3\xA5\xFF\x75.\xFF\x75.\xFF\x75.\x53\xE8' | ForEach-Object { [pscustomobject]@{ Index = $_.Index + 6 } }) }
$S.IopDumpControlBlock = 0
foreach ($m in $wcd) {
    $tgt = R2O (Rel32Target ($m.Index + 6))
    $mm = FindAll '\x8B\x35(....)' $tgt ($tgt + 0x60)
    if ($mm.Count) { $S.IopDumpControlBlock = (U32 ($mm[0].Index + 2)) - $ib; break }
}

# --- PsLoadedModuleList (KiPcToFileHeader) — shared XP pattern; fallback for nt50 ---
$pl = FindAll ('\xA1' + (Pat (LE ($ib + $S.KeLoaderBlock))) + '.{0,16}?\x75\x05\xBF')
if ($pl.Count) { $S.PsLoadedModuleList = (U32 ($pl[0].Index + $pl[0].Length)) - $ib }
else {
    # nt50 fallback: find 'mov reg, PsLoadedModuleList' near a KeLoaderBlock read (TBD per build)
    $S.PsLoadedModuleList = 0
}

# --- shutdown screen (UNIFIED: 2k and XP both draw via `6A 03 E8` after display setup) ---
$sd = One 'shutdown string' (FindAll ([regex]::Escape("The system may be powered off now.`n")))
$sdp = One 'shutdown string push' (FindAll ('\x68' + (Pat (LE ($ib + (O2R $sd.Index))))))
if ($b[$sdp.Index + 5] -ne 0xE8) { throw 'shutdown string not followed by InbvDisplayString' }
# PopShutdownIdle: the idle loop right after the last shutdown-text InbvDisplayString, either
# inline (`call *mem; jmp $` = FF 15/25, in XP and 2k-PAE) or via a jmp to a separate block (base 2k).
$after = $sdp.Index + 10
if ($b[$after] -eq 0xEB) { $S.PopShutdownIdle = O2R ($after + 2 + (SB $b[$after + 1])) }       # short jmp
elseif ($b[$after] -eq 0xE9) { $S.PopShutdownIdle = O2R ($after + 5 + (I32 ($after + 1))) }     # near jmp
elseif ($b[$after] -eq 0xFF) { $S.PopShutdownIdle = O2R $after }                                # inline call *mem
else { throw 'shutdown idle loop shape unexpected' }
# ShutdownSite: the first bitmap lookup (`push 3; call` = 6A 03 E8) after the screen is set up
# (owned+reset+filled), within 0x80 before the shutdown string push. 7-byte site (push2 + call5).
$sds = FindAll '\x6A\x03\xE8' ($sdp.Index - 0x80) $sdp.Index
if (-not $sds.Count) { throw 'shutdown bitmap lookup not found' }
$S.ShutdownSite = O2R ($sds[-1].Index)

# --- hibernate progress (shared; short OR near je) ---
$ps = One 'PopSave string' (FindAll ([regex]::Escape("PopSave: %d%%`r")))
$psp = One 'PopSave push' (FindAll ('\x68' + (Pat (LE ($ib + (O2R $ps.Index))))))
$pg = FindAll '\xE8....\x84\xC0(\x74.|\x0F\x84....)' ($psp.Index - 0x60) $psp.Index
$pg = @($pg | ? { (Rel32Target $_.Index) -eq $S.InbvIsBootDriverInstalled })
$pgm = One 'progress bar branch' $pg
$S.ProgressSite = O2R ($pgm.Index)
# ProgressText = je target (short or near)
$jo = $pgm.Index + 7
if ($b[$jo] -eq 0x74) { $S.ProgressText = O2R ($jo + 2 + (SB $b[$jo + 1])) }
else { $S.ProgressText = O2R ($jo + 6 + (I32 ($jo + 2))) }

# --- hibernate header (shared; short OR near je; trailing call need not be InbvResetDisplay) ---
$hh = @(FindAll '\xE8....\x84\xC0(\x74.|\x0F\x84....)\x6A\x02\xE8')
$hh = @($hh | ? { (Rel32Target $_.Index) -eq $S.InbvIsBootDriverInstalled })
$hm = One 'hiber display setup' $hh
$S.HiberSite = O2R ($hm.Index)
$jo = $hm.Index + 7
$jt = if ($b[$jo] -eq 0x74) { $jo + 2 + (SB $b[$jo + 1]) } else { $jo + 6 + (I32 ($jo + 2)) }
# PopHiberDisplayDone = je target, which begins with call InbvResetDisplay
if ($b[$jt] -ne 0xE8 -or (Rel32Target $jt) -ne $S.InbvResetDisplay) { throw 'hiber fallback is not InbvResetDisplay' }
$S.PopHiberDisplayDone = (O2R $jt) + 5

# --- force boot banner: INIT does strstr(options,"SOS") and strstr(options,"NOGUIBOOT") and only shows
# boot text when SOS is found and NOGUIBOOT is not. 2000 looks for NOGUIBOOT twice, XP once.
#   SosForce    : call strstr for "SOS"            -> mov eax,1 (always found)
#   NoGuiForce  : every call strstr for "NOGUIBOOT" -> mov eax,0 (never found)
# A site is a push of the string followed within 9 bytes by a call to the exported strstr. ---
function StrstrCalls($regex, $skip) {
    foreach ($m in (FindAll $regex)) {
        foreach ($p in (FindAll ('\x68' + (Pat (LE ($ib + (O2R ($m.Index + $skip)))))))) {
            for ($j = $p.Index + 5; $j -lt $p.Index + 14; $j++) { if ($b[$j] -eq 0xE8 -and (Rel32Target $j) -eq $exp['strstr']) { O2R $j; break } }
        }
    }
}
$sos = @(StrstrCalls '\x00SOS\x00' 1)
$S.SosForce = if ($sos.Count -eq 1) { $sos[0] } else { 0 }
$S.NoGuiForce = @(StrstrCalls 'NOGUIBOOT\x00' 0)
$S
