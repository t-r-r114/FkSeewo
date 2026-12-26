# vm-launch-target.ps1 - 用 SYSTEM 计划任务把测试靶子投进 console 会话（让守护进程能看见窗口）
$ErrorActionPreference = 'Stop'
$bin = 'C:\work\fk3\bin'
$task = 'fkSeewo TestTarget'
$args = '--once --target "' + $bin + '\fkSeewoTest.exe" --target-args "--seewo --stubborn --auto-exit 40000"'
$action = New-ScheduledTaskAction -Execute ($bin + '\fkSeewoBoot.exe') -Argument $args
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $task
Start-Sleep -Seconds 8
Unregister-ScheduledTask -TaskName $task -Confirm:$false
& "$bin\fkSeewoTool.exe" --status
