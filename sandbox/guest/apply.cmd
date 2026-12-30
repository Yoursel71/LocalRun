@echo off
rem Runs in Windows PE inside the new virtual machine. %1 is the LocalRun disc.
rem Refuses to touch any disk unless this is the LocalRun virtual machine.
rem Windows Setup has no serial port, so the steps go to the screen and to a file that
rem install.ps1 sends out later. The builder also keeps a picture of the screen.
set DISC=%1
set LOG=X:\localrun.log
reg query HKLM\HARDWARE\DESCRIPTION\System\BIOS /v SystemProductName | find "LocalRun Sandbox" >nul || goto :refuse
call :say applying Windows, image @INDEX@
set MEDIA=
for %%d in (C D E F G H I J) do if exist %%d:\sources\install.wim set MEDIA=%%d:
if "%MEDIA%"=="" goto :fail

(
  echo select disk 0
  echo clean
  echo convert gpt
  echo create partition efi size=300
  echo format quick fs=fat32 label=System
  echo assign letter=S
  echo create partition msr size=16
  echo create partition primary
  echo format quick fs=ntfs label=Windows
  echo assign letter=W
) > X:\disk.txt
diskpart /s X:\disk.txt >>%LOG% || goto :fail
dism /apply-image /imagefile:%MEDIA%\sources\install.wim /index:@INDEX@ /applydir:W:\ /checkintegrity || goto :fail
call :say applied
W:\Windows\System32\bcdboot W:\Windows /s S: /f UEFI >>%LOG% || goto :fail
mkdir W:\Windows\Panther
copy /y %DISC%\localrun\unattend.xml W:\Windows\Panther\unattend.xml || goto :fail
xcopy /e /i /y %DISC%\localrun\program "W:\Program Files\LocalRun" || goto :fail
mkdir W:\ProgramData\LocalRun
copy /y %DISC%\localrun\guest.marker W:\ProgramData\LocalRun\guest.marker || goto :fail
call :say copied
copy /y %LOG% W:\ProgramData\LocalRun\setup.log
wpeutil reboot
rem Setup would go on while the restart is being prepared.
ping -n 600 127.0.0.1 >nul
exit /b 0

:refuse
echo This is not the LocalRun virtual machine. Nothing was changed.
pause
exit /b 1

:fail
type %LOG%
echo FAILED, see the messages above. This machine turns itself off in 30 seconds.
ping -n 30 127.0.0.1 >nul
wpeutil shutdown
ping -n 600 127.0.0.1 >nul
exit /b 1

:say
echo LOCALRUN %*
echo LOCALRUN %* >>%LOG%
exit /b 0
