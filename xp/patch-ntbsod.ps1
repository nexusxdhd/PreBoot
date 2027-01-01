# NT 4 / NT 5.0-1773 style STOP, shutdown and hibernate screens for any XP kernel
# (ntoskrnl / ntkrnlpa / ntkrnlmp / ntkrpamp). Reference implementation of what
# installer\ntpatch.h does on the target PC; both must produce identical files.
#   1. Blanks XP's verbose bugcheck paragraphs in the message table (.rsrc).
#   2. Appends a page-aligned, non-paged .ntbsod section with the kernel-independent blob
#      (build-blob.ps1) and fills its NtKSym table for this kernel.
#   3. Hooks, all located by find-kernel-sites.ps1:
#        BsodSite      first instruction of KeBugCheck2's message block -> NtBsodEntry
#        ShutdownSite  "safe to turn off" bitmap lookup                 -> NtShutdownEntry
#        HiberSite     hibernation display setup                        -> NtHiberEntry
#        ProgressSite  PopUpdateHiberProgress graphics branch -> always the "PopSave: %d%%" text
#      Base relocations under every overwritten byte are neutralised.
param(
    [string]$In  = "$PSScriptRoot\orig\xp-ntoskrnl.exe",
    [string]$Out = "$PSScriptRoot\out\ntoskrnl-ntbsod.exe"
)
$ErrorActionPreference = 'Stop'
& "$PSScriptRoot\build-blob.ps1" | Out-Null
$S = & "$PSScriptRoot\find-kernel-sites.ps1" -Kernel $In
$blob = [IO.File]::ReadAllBytes("$PSScriptRoot\out\ntbsod.bin")
$lay = @{}; foreach ($l in Get-Content "$PSScriptRoot\out\ntbsod-layout.h") { if ($l -match '^#define (\w+)\s+0x([0-9A-F]+)') { $lay[$Matches[1]] = [Convert]::ToUInt32($Matches[2], 16) } }
$kidx = @{}; foreach ($l in Get-Content "$PSScriptRoot\ntbsod-syms.h") { if ($l -match '^#define K_(\w+)\s+(\d+)') { $kidx[$Matches[1]] = [int]$Matches[2] } }

$b = [IO.File]::ReadAllBytes((Resolve-Path $In))
function U16($o) { [BitConverter]::ToUInt16($b, $o) }
function U32($o) { [BitConverter]::ToUInt32($b, $o) }
function Put32($o, $v) { $v = [int64]$v; if ($v -lt 0) { $v += 4294967296 }; [Array]::Copy([BitConverter]::GetBytes([uint32]$v), 0, $b, $o, 4) }
$nt = [BitConverter]::ToInt32($b, 0x3c); $opt = $nt + 24
$ns = U16 ($nt + 6); $sh = $opt + (U16 ($nt + 20))
$secs = 0..($ns - 1) | % { $o = $sh + $_ * 40; [pscustomobject]@{ Name = [Text.Encoding]::ASCII.GetString($b, $o, 8).TrimEnd([char]0); VA = U32 ($o + 12); VS = U32 ($o + 8); Raw = U32 ($o + 20); RS = U32 ($o + 16) } }
function R2O($rva) { foreach ($s in $secs) { if ($rva -ge $s.VA -and $rva -lt $s.VA + [Math]::Max($s.VS, $s.RS)) { return $rva - $s.VA + $s.Raw } }; throw ("rva 0x{0:X} unmapped" -f $rva) }
if ((U32 ($opt + 96 + 4 * 8 + 4)) -ne 0) { throw 'kernel has an Authenticode directory; refusing' }

# --- 1. blank the verbose paragraphs (every occurrence, .rsrc only) ---
$rsrc = $secs | ? Name -eq '.rsrc'
$prefixes = 'A problem has been detected and Windows has been shut down',
            'If this is the first time you''ve seen this Stop error screen',
            'Check to make sure any new hardware or software is properly',
            'If problems continue, disable or remove any newly installed',
            'Disable or remove any newly installed hardware and drivers.',
            'contact your system vendor and report',
            'Technical information:',
            'Contact your system administrator or technical support group'
$rt = [Text.Encoding]::GetEncoding(28591).GetString($b, $rsrc.Raw, $rsrc.RS)
$nulled = 0
foreach ($p in $prefixes) { $i = 0; while (($i = $rt.IndexOf($p, $i, [StringComparison]::Ordinal)) -ge 0) { $b[$rsrc.Raw + $i] = 0; $nulled++; $i++ } }

# --- 2. .ntbsod section ---
$sa = U32 ($opt + 32); $fa = U32 ($opt + 36)
$end = ($secs | % { $_.VA + [Math]::Max($_.VS, $_.RS) } | Measure-Object -Maximum).Maximum
$secRva = [uint32]([Math]::Ceiling($end / 0x1000) * 0x1000)
$rawEqVa = -not ($secs | ? { $_.Raw -ne $_.VA })
$fileEnd = ($secs | % { $_.Raw + $_.RS } | Measure-Object -Maximum).Maximum
if ($b.Length -ne $fileEnd) { throw 'kernel has data after its last section; refusing' }
$raw = if ($rawEqVa) { $secRva } else { [uint32]([Math]::Ceiling($b.Length / $fa) * $fa) }
$hdr = $sh + $ns * 40
if ($hdr + 40 -gt (U32 ($opt + 60))) { throw 'no room for another section header' }
foreach ($x in $b[$hdr..($hdr + 39)]) { if ($x) { throw 'section header slot is not empty' } }
$rawSize = [uint32]([Math]::Ceiling($blob.Length / $fa) * $fa)
$new = New-Object byte[] ($raw + $rawSize)
[Array]::Copy($b, $new, $b.Length); [Array]::Copy($blob, 0, $new, $raw, $blob.Length); $b = $new
[Array]::Copy([Text.Encoding]::ASCII.GetBytes('.ntbsod'), 0, $b, $hdr, 7)
Put32 ($hdr + 8) $blob.Length; Put32 ($hdr + 12) $secRva; Put32 ($hdr + 16) $rawSize; Put32 ($hdr + 20) $raw
Put32 ($hdr + 36) 0x68000020                                  # CODE | NOT_PAGED | EXECUTE | READ
[Array]::Copy([BitConverter]::GetBytes([uint16]($ns + 1)), 0, $b, $nt + 6, 2)
Put32 ($opt + 56) ([Math]::Ceiling(($secRva + $blob.Length) / $sa) * $sa)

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
$o = R2O $S.ProgressSite
$b[$o] = 0xEB; $b[$o + 1] = [byte](($S.ProgressText - ($S.ProgressSite + 2)) -band 0xFF)
for ($i = 2; $i -lt 9; $i++) { $b[$o + $i] = 0x90 }
Neutralise $S.ProgressSite 9

# --- PE checksum ---
$ck = $opt + 64; [Array]::Clear($b, $ck, 4); [uint64]$s = 0
for ($i = 0; $i -lt $b.Length; $i += 2) { $s += [uint32]$b[$i] + ([uint32]$b[$i + 1] -shl 8); $s = ($s -band 0xffff) + ($s -shr 16) }   # cast first: byte -shl 8 truncates
$s = ($s -band 0xffff) + ($s -shr 16); Put32 $ck ([uint32]$s + [uint32]$b.Length)
[IO.File]::WriteAllBytes($Out, $b)
"patched $(Split-Path $In -Leaf) -> $Out ($($b.Length) bytes; .ntbsod at 0x$('{0:X}' -f $secRva); $nulled message lines blanked)"
