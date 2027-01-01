@echo off
rem Usage: build.cmd x86|x64|x64dll   -> out\x86\bootvid-nt6.dll, out\x64\txtvid.dll or out\x64dll\bootvid-nt6.dll.
rem txtvid.dll is not a driver to install: the x64 kernels of Vista and 7 have theirs built in, and
rem kernel\build-blob.ps1 takes its code for the patched kernel. Windows 8.1 and 10 x64 use x64dll.
setlocal
set A=%1
if "%A%"=="" set A=x86
set O=out\%A%
if %A%==x64dll (set A=x64& set KERN=0) else set KERN=1
set WDK=C:\WinDDK\7600.16385.1
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" %A% >nul 2>nul
cd /d "%~dp0"
set SRC=src
if not exist %O% mkdir %O%
if %A%==x86 (set L=i386& set DEF=/D_X86_=1 /Di386=1 /arch:IA32 /Gz) else (set L=amd64& set DEF=/D_AMD64_ /D_WIN64)
if %A%%KERN%==x641 set DEF=%DEF% /DBOOTVID_IN_KERNEL
rem Only the driver kit's headers are used, not the ones of Visual Studio
set INCLUDE=%WDK%\inc\ddk;%WDK%\inc\api;%WDK%\inc\crt
rc /nologo /fo %O%\bootvid.res bootvid.rc || exit /b 1
cl /nologo /c /X /utf-8 /W3 /wd4005 /wd4163 /wd4244 /O1 /Oi- /GS- /Zl /GF /Gy /Zc:threadSafeInit- /Zc:wchar_t- %DEF% /D_WIN32_WINNT=0x0600 /DWINVER=0x0600 /DNTDDI_VERSION=0x06000000 /DBOOTVID_NT6_INIT /DTEXT_VGA /DNO_VIDEO_GRAPHICS /DBOOTCHAR_HEIGHT=8 /DVidSetScrollRegion=_Unused_VidSetScrollRegion "/DMODULE_HEADER=\"i386/pc/pc.h\"" /Iinc /I%SRC% /I%SRC%\i386\pc /I%WDK%\inc\ddk /I%WDK%\inc\api /I%WDK%\inc\crt /Fo%O%\ %SRC%\i386\pc\txtbootvid.c %SRC%\i386\pc\txtfont.c %SRC%\console.c || exit /b 1
if %A%%KERN%==x641 goto kern
link /nologo /DLL /DRIVER /NOENTRY /RELEASE /SUBSYSTEM:NATIVE,6.00 /OSVERSION:6.0 /VERSION:6.1 /MACHINE:%A% /NODEFAULTLIB /INCREMENTAL:NO /MANIFEST:NO /OPT:REF /OPT:ICF /FIXED:NO /NXCOMPAT /DEF:bootvid.def /IGNORE:4070 /OUT:%O%\bootvid-nt6.dll %O%\txtbootvid.obj %O%\txtfont.obj %O%\console.obj %O%\bootvid.res %WDK%\lib\wlh\%L%\ntoskrnl.lib %WDK%\lib\wlh\%L%\hal.lib || exit /b 1
dumpbin /nologo /headers /exports /imports %O%\bootvid-nt6.dll > %O%\dump.txt
exit /b %ERRORLEVEL%

:kern
cl /nologo /c /X /utf-8 /W3 /wd4005 /wd4163 /wd4244 /O1 /Oi- /GS- /Zl /GF /Gy /Zc:threadSafeInit- /Zc:wchar_t- %DEF% /D_WIN32_WINNT=0x0600 /DWINVER=0x0600 /DNTDDI_VERSION=0x06000000 /DBOOTVID_NT6_INIT /DTEXT_VGA /DNO_VIDEO_GRAPHICS /DBOOTCHAR_HEIGHT=8 "/DMODULE_HEADER=\"i386/pc/pc.h\"" /Iinc /I%SRC% /I%SRC%\i386\pc /I%WDK%\inc\ddk /I%WDK%\inc\api /I%WDK%\inc\crt /Fo%O%\ %SRC%\kernlink.c || exit /b 1
link /nologo /DLL /DRIVER /NOENTRY /SUBSYSTEM:NATIVE,6.00 /MACHINE:x64 /NODEFAULTLIB /INCREMENTAL:NO /MANIFEST:NO /OPT:REF /OPT:ICF /FIXED:NO /Brepro /MERGE:.rdata=.text /MERGE:.data=.text /SECTION:.text,ERW /EXPORT:VidInitialize /EXPORT:VidResetDisplay /EXPORT:VidDisplayString /IGNORE:4070,4254 /OUT:%O%\txtvid.dll %O%\txtbootvid.obj %O%\txtfont.obj %O%\console.obj %O%\kernlink.obj || exit /b 1
dumpbin /nologo /headers /exports /imports %O%\txtvid.dll > %O%\dump.txt
