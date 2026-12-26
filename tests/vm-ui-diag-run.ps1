# vm-ui-diag-run.ps1 - 把诊断脚本投进 session 1 跑一次
$ErrorActionPreference = 'Stop'
$ps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$task = 'fkSeewo UIDiag'
$arg = '--once --target "' + $ps + '" --target-args "-NoProfile -ExecutionPolicy Bypass -File C:\work\fk3\vm-ui-diag.ps1"'
$action = New-ScheduledTaskAction -Execute 'C:\work\fk3\bin\fkSeewoBoot.exe' -Argument $arg
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $task
Start-Sleep -Seconds 8
Unregister-ScheduledTask -TaskName $task -Confirm:$false
Get-Content 'C:\work\fk3\ui-diag.txt' -ErrorAction SilentlyContinue
