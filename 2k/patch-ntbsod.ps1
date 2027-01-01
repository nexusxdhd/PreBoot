# NT4/1773-style STOP / shutdown / hibernate patch for ANY ntldr-based kernel in the supported
# range (Windows 2000 RTM..SP4, XP RTM..SP3; pre-reset Longhorn 4093 unverified). Same design as
# PreBoot\xp\patch-ntbsod.ps1 but uses the UNIFIED finder (PreBoot\2k\find-kernel-sites.ps1, which
# auto-selects the nt50/nt51 profile) and the shared kernel-independent blob (PreBoot\xp build-blob).
#   1. Blank XP's verbose bugcheck paragraphs in .rsrc (no-op on 2k: it has none).
#   2. Append a page-aligned non-paged .ntbsod section with the blob; fill NtKSym for this kernel.
#   3. Hook BsodSite / ShutdownSite / HiberSite -> blob entries; force the hiber text-% path.
param(
    [Parameter(Mandatory)][string]$In,
    [string]$Out = "$PSScriptRoot\out\$([IO.Path]::GetFileNameWithoutExtension($In))-ntbsod.exe"
)
$ErrorActionPreference = 'Stop'
$xp = Join-Path (Split-Path $PSScriptRoot) 'xp'       # shared blob source + symbol list live here
& "$xp\build-blob.ps1" | Out-Null
$S = & "$PSScriptRoot\find-kernel-sites.ps1" -Kernel $In
$blob = [IO.File]::ReadAllBytes("$xp\out\ntbsod.bin")
$lay = @{}; foreach ($l in Get-Content "$xp\out\ntbsod-layout.h") { if ($l -match '^#define (\w+)\s+0x([0-9A-F]+)') { $lay[$Matches[1]] = [Convert]::ToUInt32($Matches[2], 16) } }
$kidx = @{}; foreach ($l in Get-Content "$xp\ntbsod-syms.h") { if ($l -match '^#define K_(\w+)\s+(\d+)') { $kidx[$Matches[1]] = [int]$Matches[2] } }

$b = [IO.File]::ReadAllBytes((Resolve-Path $In))
function U16($o) { [BitConverter]::ToUInt16($b, $o) }
function U32($o) { [BitConverter]::ToUInt32($b, $o) }
function Put32($o, $v) { $v = [int64]$v; if ($v -lt 0) { $v += 4294967296 }; [Array]::Copy([BitConverter]::GetBytes([uint32]$v), 0, $b, $o, 4) }
$nt = [BitConverter]::ToInt32($b, 0x3c); $opt = $nt + 24
$ns = U16 ($nt + 6); $sh = $opt + (U16 ($nt + 20))
$secs = 0..($ns - 1) | % { $o = $sh + $_ * 40; [pscustomobject]@{ Name = [Text.Encoding]::ASCII.GetString($b, $o, 8).TrimEnd([char]0); VA = U32 ($o + 12); VS = U32 ($o + 8); Raw = U32 ($o + 20); RS = U32 ($o + 16) } }
function R2O($rva) { foreach ($s in $secs) { if ($rva -ge $s.VA -and $rva -lt $s.VA + [Math]::Max($s.VS, $s.RS)) { return $rva - $s.VA + $s.Raw } }; throw ("rva 0x{0:X} unmapped" -f $rva) }
if ((U32 ($opt + 96 + 4 * 8 + 4)) -ne 0) { throw 'kernel has an Authenticode directory; refusing' }
function ReadSecs { 0..($ns - 1) | % { $o = $sh + $_ * 40; [pscustomobject]@{ Name = [Text.Encoding]::ASCII.GetString($b, $o, 8).TrimEnd([char]0); VA = U32 ($o + 12); VS = U32 ($o + 8); Raw = U32 ($o + 20); RS = U32 ($o + 16) } } }

# --- PE surgery: make room for one more section header when the header area is full ---
# NT 5.0 kernels have SizeOfHeaders == first-section raw (no spare 40-byte slot) AND ship with
# PointerToRawData == VirtualAddress for every section (flat image). The NT boot loader relies on
# that flat layout, so we must NOT shift section raw data. Instead relocate the PE header block
# (signature + file + optional header + section table) UP within the header area, eating into the
# DOS stub, to open a 40-byte slot after the section table. SizeOfHeaders and all raws stay put.
if ($sh + $ns * 40 + 40 -gt (U32 ($opt + 60))) {
    $soh = U32 ($opt + 60); $tableEnd = $sh + $ns * 40
    $delta = [uint32]([Math]::Ceiling(($tableEnd + 40 - $soh) / 8) * 8)    # 8-byte aligned move
    if ($nt -lt 0x40 + $delta) { throw 'cannot make header room: DOS stub too small' }
    [Array]::Copy($b, $nt, $b, $nt - $delta, $tableEnd - $nt)             # move PE header+table up
    for ($i = $tableEnd - $delta; $i -lt $soh; $i++) { $b[$i] = 0 }        # clear vacated tail
    Put32 0x3c ($nt - $delta)                                             # e_lfanew
    $nt = $nt - $delta; $opt = $nt + 24; $sh = $opt + (U16 ($nt + 20))
    $secs = ReadSecs                                                      # raws unchanged; refresh
    "made header room: moved PE header up 0x$('{0:X}' -f $delta) (e_lfanew -> 0x$('{0:X}' -f $nt), raw==va preserved)"
}

# --- 1. blank the verbose paragraphs (every occurrence, .rsrc only; absent on 2k) ---
$rsrc = $secs | ? Name -eq '.rsrc'
$prefixes = 'A problem has been detected and Windows has been shut down',
            'If this is the first time you''ve seen this Stop error screen',
            'Check to make sure any new hardware or software is properly',
            'If problems continue, disable or remove any newly installed',
            'Disable or remove any newly installed hardware and drivers.',
            'contact your system vendor and report',
            'Technical information:',
            'Contact your system administrator or technical support group'
$nulled = 0
if ($rsrc) {
    $rt = [Text.Encoding]::GetEncoding(28591).GetString($b, $rsrc.Raw, $rsrc.RS)
    foreach ($p in $prefixes) { $i = 0; while (($i = $rt.IndexOf($p, $i, [StringComparison]::Ordinal)) -ge 0) { $b[$rsrc.Raw + $i] = 0; $nulled++; $i++ } }
}

# --- 2. .ntbsod section ---
$sa = U32 ($opt + 32); $fa = U32 ($opt + 36)
$end = ($secs | % { $_.VA + [Math]::Max($_.VS, $_.RS) } | Measure-Object -Maximum).Maximum
$rawEqVa = -not ($secs | ? { $_.Raw -ne $_.VA })
# These kernels are flat, contiguous images (SectionAlignment == FileAlignment, raw == va, and each
# section sits immediately after the previous one). The NT boot loader loads them near-flat and will
# NOT tolerate a VA/raw gap, so place .ntbsod immediately after the last section, SA-aligned, with
# raw == va. Any trailing debug overlay sitting there is absorbed; clear the debug directory so it
# does not dangle into the blob. (A non-flat image would keep the classic page-rounded placement.)
$secRva = [uint32]([Math]::Ceiling($end / $sa) * $sa)
$raw = if ($rawEqVa) { $secRva } else { [uint32]([Math]::Ceiling($b.Length / $fa) * $fa) }
$hdr = $sh + $ns * 40
if ($hdr + 40 -gt (U32 ($opt + 60))) { throw 'no room for another section header' }
foreach ($x in $b[$hdr..($hdr + 39)]) { if ($x) { throw 'section header slot is not empty' } }
$rawSize = [uint32]([Math]::Ceiling($blob.Length / $fa) * $fa)
$new = New-Object byte[] ([Math]::Max([int64]$b.Length, [int64]$raw + $rawSize))
[Array]::Copy($b, $new, $b.Length); [Array]::Copy($blob, 0, $new, $raw, $blob.Length); $b = $new
[Array]::Copy([Text.Encoding]::ASCII.GetBytes('.ntbsod'), 0, $b, $hdr, 7)
Put32 ($hdr + 8) $blob.Length; Put32 ($hdr + 12) $secRva; Put32 ($hdr + 16) $rawSize; Put32 ($hdr + 20) $raw
Put32 ($hdr + 36) 0x68000020                                  # CODE | NOT_PAGED | EXECUTE | READ
[Array]::Copy([BitConverter]::GetBytes([uint16]($ns + 1)), 0, $b, $nt + 6, 2)
Put32 ($opt + 56) ([Math]::Ceiling(($secRva + $blob.Length) / $sa) * $sa)
Put32 ($opt + 96 + 6 * 8) 0; Put32 ($opt + 96 + 6 * 8 + 4) 0   # clear debug dir (overlay absorbed)

# NtKSym table
$tab = $secRva + $lay.BLOB_OFF_KSYM
$names = @{ Sprintf = 'sprintf' }
foreach ($k in $kidx.Keys) {
    if ($k -eq 'COUNT') { continue }
    $key = if ($names[$k]) { $names[$k] } else { $k }
    if (-not $S.Contains($key)) { throw "site finder gave no $key" }
    $v = [int64]$S[$key]
    Put32 ($raw + $lay.BLOB_OFF_KSYM + 4 * $kidx[$k]) $(if ($v) { $v - $tab } else { 0 })
}

# --- 3. hooks ---
$relRva = U32 ($opt + 96 + 5 * 8); $relSize = U32 ($opt + 96 + 5 * 8 + 4)
function Neutralise($rva, $len) {
    $p = R2O $relRva; $e = $p + $relSize
    while ($p -lt $e) {
        $page = U32 $p; $bs = U32 ($p + 4); if (-not $bs) { break }
        for ($q = $p + 8; $q -lt $p + $bs; $q += 2) {
            $en = U16 $q
            if (($en -shr 12) -ne 0 -and ($page + ($en -band 0xFFF)) + 4 -gt $rva -and ($page + ($en -band 0xFFF)) -lt $rva + $len) { $b[$q] = 0; $b[$q + 1] = 0 }
        }
        $p += $bs
    }
}
function Jmp($site, $target, $len) {
    $o = R2O $site
    $b[$o] = 0xE9; Put32 ($o + 1) ([int64]$target - ($site + 5))
    for ($i = 5; $i -lt $len; $i++) { $b[$o + $i] = 0x90 }
    Neutralise $site $len
}
Jmp $S.BsodSite     ($secRva + $lay.BLOB_OFF_BSOD_ENTRY)     5
Jmp $S.ShutdownSite ($secRva + $lay.BLOB_OFF_SHUTDOWN_ENTRY) 7
Jmp $S.HiberSite    ($secRva + $lay.BLOB_OFF_HIBER_ENTRY)    5
# force the hiber "PopSave: %d%%" text path: replace the ProgressSite branch with jmp ProgressText
$o = R2O $S.ProgressSite
$disp = [int64]$S.ProgressText - ($S.ProgressSite + 2)
if ($disp -lt -128 -or $disp -gt 127) { throw "ProgressText out of short-jmp range ($disp)" }
$b[$o] = 0xEB; $b[$o + 1] = [byte]($disp -band 0xFF)
for ($i = 2; $i -lt 9; $i++) { $b[$o + $i] = 0x90 }
Neutralise $S.ProgressSite 9

# --- force boot banner: patch the two option-check strstr calls so the boot-text display is always on.
#   SosForce   -> mov eax,1 (SOS always "found")       => banner even without /sos
#   NoGuiForce -> mov eax,0 (NOGUIBOOT never "found")  => banner even under /noguiboot
# (call rel32 has no base reloc, so nothing to neutralise) ---
if ($S.SosForce) {
    $o = R2O $S.SosForce
    if ($b[$o] -ne 0xE8) { throw "SosForce site is not a call (0x$('{0:X2}' -f $b[$o]))" }
    $b[$o] = 0xB8; $b[$o + 1] = 1; $b[$o + 2] = 0; $b[$o + 3] = 0; $b[$o + 4] = 0
}
foreach ($site in $S.NoGuiForce) {
    $o = R2O $site
    if ($b[$o] -ne 0xE8) { throw "NOGUIBOOT site is not a call (0x$('{0:X2}' -f $b[$o]))" }
    $b[$o] = 0xB8; $b[$o + 1] = 0; $b[$o + 2] = 0; $b[$o + 3] = 0; $b[$o + 4] = 0
}

# --- PE checksum ---
$ck = $opt + 64; [Array]::Clear($b, $ck, 4); [uint64]$s = 0
for ($i = 0; $i -lt $b.Length; $i += 2) { $s += [uint32]$b[$i] + ([uint32]$b[$i + 1] -shl 8); $s = ($s -band 0xffff) + ($s -shr 16) }   # cast first: byte -shl 8 truncates
$s = ($s -band 0xffff) + ($s -shr 16); Put32 $ck ([uint32]$s + [uint32]$b.Length)
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
[IO.File]::WriteAllBytes($Out, $b)
"patched $(Split-Path $In -Leaf) -> $Out ($($b.Length) bytes; .ntbsod at 0x$('{0:X}' -f $secRva); $nulled message lines blanked)"
