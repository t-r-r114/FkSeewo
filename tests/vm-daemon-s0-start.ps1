# vm-daemon-s0-start.ps1 - 用 SYSTEM 计划任务在 session 0 拉起守护进程（无交互桌面也能测对话框逻辑）
$ErrorActionPreference = 'Stop'
$task = 'fkSeewo Daemon0'
$action = New-ScheduledTaskAction -Execute 'C:\work\fk3\bin\fkSeewoDaemon.exe'
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $task
Start-Sleep -Seconds 6
(Get-ScheduledTask -TaskName $task).State
