# Runs once in the fresh test VM. These settings apply only there.
$ErrorActionPreference = 'Continue'
$com = New-Object IO.Ports.SerialPort 'COM1'; $com.Open(); $com.WriteLine('SETUP')
bcdedit /set testsigning on
bcdedit /set '{current}' bootstatuspolicy ignoreallfailures
bcdedit /set '{current}' recoveryenabled no
$cc = 'HKLM:\SYSTEM\CurrentControlSet\Control'
Set-ItemProperty "$cc\CrashControl" CrashDumpEnabled 3 -Type DWord
Set-ItemProperty "$cc\CrashControl" AutoReboot 1 -Type DWord
Set-ItemProperty "$cc\CrashControl" AlwaysKeepMemoryDump 1 -Type DWord
New-Item "$cc\CI\Config" -Force | Out-Null
Set-ItemProperty "$cc\CI\Config" VulnerableDriverBlocklistEnable 0 -Type DWord
Add-MpPreference -ExclusionPath 'C:\Windows\Temp','C:\holy','D:\','E:\','F:\','G:\'
powercfg /h off; powercfg /change standby-timeout-ac 0
Set-Service wuauserv -StartupType Disabled
New-Item C:\holy -ItemType Directory -Force | Out-Null
@'
@echo off
for /l %%i in (1,1,60) do (
  for %%d in (D E F G H) do if exist %%d:\agent.exe if exist %%d:\job.txt ( %%d:\agent.exe & exit /b )
  ping -n 2 127.0.0.1 >nul
)
'@ | Set-Content C:\holy\start.cmd -Encoding Ascii
$a = New-ScheduledTaskAction -Execute 'C:\Windows\System32\cmd.exe' -Argument '/c C:\holy\start.cmd'
$t = New-ScheduledTaskTrigger -AtLogOn -User 'holy'
$p = New-ScheduledTaskPrincipal -UserId 'holy' -LogonType Interactive -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries
$ok = Register-ScheduledTask -TaskName HolyAgent -Action $a -Trigger $t -Principal $p -Settings $s -Force
$build = [Environment]::OSVersion.Version.Build
if ($ok) { $com.WriteLine("READY $build") } else { $com.WriteLine('FAILED task') }
$com.Close(); shutdown /s /f /t 5
