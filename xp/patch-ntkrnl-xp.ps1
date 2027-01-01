# Patches XP SP3 ntoskrnl.exe DisplayBootBitmap to NOT draw the Windows XP logo
# bitmaps (two InbvBitBlt calls at VA 0x590455..0x590475). The blue pixel-0 fill
# from VidResetDisplay + the forced fill remain, and InbvEnableDisplayString(1)
# still runs, so /SOS text shows white on the (now NT-blue via bootvid) background.
param(
    [string]$In  = "$PSScriptRoot\orig\xp-ntoskrnl.exe",
    [string]$Out = "$PSScriptRoot\out\ntoskrnl.exe",
    [int]   $Start = 0x590455,
    [int]   $Len   = 0x21
)
$ErrorActionPreference='Stop'
$b=[IO.File]::ReadAllBytes((Resolve-Path $In))
$nt=[BitConverter]::ToInt32($b,0x3c); $ib=[BitConverter]::ToInt32($b,$nt+0x34)
$ns=[BitConverter]::ToUInt16($b,$nt+6); $sh=$nt+24+[BitConverter]::ToUInt16($b,$nt+20)
function R2F($va){ $rva=$va-$ib; for($i=0;$i -lt $ns;$i++){$o=$sh+$i*40;$sv=[BitConverter]::ToInt32($b,$o+12);$vs=[Math]::Max([BitConverter]::ToInt32($b,$o+8),[BitConverter]::ToInt32($b,$o+16));$pr=[BitConverter]::ToInt32($b,$o+20); if($rva -ge $sv -and $rva -lt $sv+$vs){return $rva-$sv+$pr}} throw 'VA not mapped' }
$fo=R2F $Start
# sanity: first bytes must be the 'push 0x117' blit sequence
if($b[$fo] -ne 0x68 -or $b[$fo+1] -ne 0x17 -or $b[$fo+5] -ne 0x68 -or $b[$fo+0x0d] -ne 0xE8 -or $b[$fo+0x1c] -ne 0xE8){ throw 'logo-blit signature mismatch' }
for($i=0;$i -lt $Len;$i++){ $b[$fo+$i]=0x90 }
"NOPed $Len bytes at VA 0x$('{0:X}' -f $Start) (XP logo bitmap blits)"
# fix PE checksum
$ck=$nt+24+64; [Array]::Clear($b,$ck,4)
[uint64]$s=0; for($i=0;$i -lt $b.Length;$i+=2){ $w=if($i+1 -lt $b.Length){[uint32]($b[$i]-bor($b[$i+1]-shl 8))}else{[uint32]$b[$i]}; $s+=$w; $s=($s-band 0xffff)+($s-shr 16)}; $s=($s-band 0xffff)+($s-shr 16); $r=[uint32]$s+[uint32]$b.Length
[Array]::Copy([BitConverter]::GetBytes($r),0,$b,$ck,4)
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
[IO.File]::WriteAllBytes($Out,$b)
"wrote $Out ($($b.Length) bytes)"
