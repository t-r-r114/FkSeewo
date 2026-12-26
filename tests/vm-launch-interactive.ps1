# vm-launch-interactive.ps1 - 用 SYSTEM 计划任务跑一次会话桥，把启动器投进 console 会话
# 这样守护进程的父进程是启动器（不是 SSH 会话），不会被 SSH 作业对象连带结束。
$ErrorActionPreference = 'Stop'
$bin = 'C:\work\fk3\bin'
$task = 'fkSeewo TestBoot'
$tr = '"' + $bin + '\fkSeewoBoot.exe" --once --target "' + $bin + '\fkSeewo.exe"'
& schtasks /Create /F /TN $task /SC ONCE /ST 23:59 /RU SYSTEM /RL HIGHEST /TR $tr | Out-String
& schtasks /Run /TN $task | Out-String
Start-Sleep -Seconds 6
& schtasks /Delete /F /TN $task | Out-String
& "$bin\fkSeewoTool.exe" --status
