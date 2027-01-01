# ============================================================================
# NT 4 / NT 5.0-1773 style blue boot screen on Windows XP SP3 (x86)
# Patches bootvid.dll (6.1.2600.0). No other system file is changed.
# Pair with boot.ini option  /sos   (no /noguiboot, non-PAE kernel).
#
# HOW IT WORKS
# ------------
# XP's boot screen runs in 640x480x4 planar VGA (mode 12h). The live DAC
# palette that the screen actually uses is programmed from inside bootvid's
# VidBitBlt export (it loads the XP boot-bitmap's own palette). VidResetDisplay's
# default palette loader does NOT reach the live display in this path.
#
# Pixel->DAC mapping for the /SOS text screen is identity:
#   background pixel -> DAC index 0 ;  text pixel -> DAC index 15.
#
# So VidBitBlt is replaced with a stub that:
#   1. programs all 256 DAC entries: index 15 = white, everything else = NT blue
#      (R=0,G=0,B=0x2A 6-bit = #0000A8, the classic NT/BSOD blue),
#   2. fills the whole screen with pixel 0 (now NT blue),
#   3. returns (ret 0xC) WITHOUT drawing the Windows XP logo bitmap.
# VidBufferToScreenBlt is stubbed to a no-op (ret 0x18) so the progress-bar
# blits don't draw either. Boot /SOS text (InbvDisplayString -> VidDisplayString)
# then renders white (index 15) on the NT-blue background.
#
# bootvid is not integrity-checked by XP's ntldr, so only the PE checksum is
# refreshed. Install to BOTH \WINDOWS\system32\bootvid.dll and
# \WINDOWS\system32\dllcache\bootvid.dll (WFP) on the target.
# ============================================================================
param(
    [string]$In  = "$PSScriptRoot\orig\xp-bootvid.dll",
    [string]$Out = "$PSScriptRoot\out\bootvid.dll"
)
$ErrorActionPreference = 'Stop'
$b = [IO.File]::ReadAllBytes((Resolve-Path $In))

# --- file offsets (image base 0x80010000, .text VA==raw==0x300) ---
$OFF_VidBitBlt           = 0x17d6   # VA 0x800117d6
$OFF_VidBufferToScreenBlt= 0x14cc   # VA 0x800114cc

# sanity: original VidBitBlt begins with 'push ebp' (0x55)
if ($b[$OFF_VidBitBlt] -ne 0x55) { throw "VidBitBlt prologue unexpected (0x$('{0:X2}' -f $b[$OFF_VidBitBlt]))" }

# VidBitBlt replacement:
#   push edi ; xor edi,edi
# loop: cmp edi,0x0F ; jne .blue ; mov eax,0x3F3F3F(white) ; jmp .push
#       .blue: mov eax,0x2A0000 (NT blue, B=0x2A)
#       .push: push eax ; push edi ; call VidpSetOneDacEntry(0x800114f8)
#       inc edi ; cmp edi,0x100 ; jb loop ; pop edi
#   push 0;push 0x1DF;push 0x27F;push 0;push 0; call VidSolidColorFill(0x80010a7c)
#   ret 0xC
# call rel32s: 0x800114f8 and 0x80010a7c, relative to the fixed VidBitBlt layout.
$vidBitBlt = [byte[]](
 0x57,0x33,0xFF,
 0x81,0xFF,0x0F,0x00,0x00,0x00,
 0x75,0x07,
 0xB8,0x3F,0x3F,0x3F,0x00,
 0xEB,0x05,
 0xB8,0x00,0x00,0x2A,0x00,
 0x50,0x57,
 0xE8,0x04,0xFD,0xFF,0xFF,        # call 0x800114f8
 0x47,0x81,0xFF,0x00,0x01,0x00,0x00,0x72,0xDC,0x5F,
 0x6A,0x00,0x68,0xDF,0x01,0x00,0x00,0x68,0x7F,0x02,0x00,0x00,0x6A,0x00,0x6A,0x00,
 0xE8,0x69,0xF2,0xFF,0xFF,        # call 0x80010a7c (VidSolidColorFill)
 0xC2,0x0C,0x00                   # ret 0xC
)
[Array]::Copy($vidBitBlt, 0, $b, $OFF_VidBitBlt, $vidBitBlt.Length)
'VidBitBlt -> NT-blue palette + full blue fill, no logo'

# VidBufferToScreenBlt -> no-op (ret 0x18)
[Array]::Copy([byte[]](0xC2,0x18,0x00), 0, $b, $OFF_VidBufferToScreenBlt, 3)
'VidBufferToScreenBlt -> no-op'

# --- refresh PE checksum ---
$nt = [BitConverter]::ToInt32($b,0x3c); $ck = $nt+24+64
[Array]::Clear($b,$ck,4)
[uint64]$s=0
for($i=0;$i -lt $b.Length;$i+=2){ $w = if($i+1 -lt $b.Length){[uint32]($b[$i] -bor ($b[$i+1] -shl 8))}else{[uint32]$b[$i]}; $s+=$w; $s=($s -band 0xffff)+($s -shr 16) }
$s=($s -band 0xffff)+($s -shr 16); $r=[uint32]$s + [uint32]$b.Length
[Array]::Copy([BitConverter]::GetBytes($r),0,$b,$ck,4)

New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
[IO.File]::WriteAllBytes($Out, $b)
"wrote $Out ($($b.Length) bytes)"
