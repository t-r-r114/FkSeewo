# vm-ui-test-run-s0.ps1 - 以 SYSTEM 身份直接跑 UI 自动化（与 session 0 的守护进程同一窗口站）
$ErrorActionPreference = 'Stop'
$ps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$task = 'fkSeewo UITest'
Remove-Item 'C:\work\fk3\ui-result.txt' -Force -ErrorAction SilentlyContinue

$action = New-ScheduledTaskAction -Execute $ps -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\work\fk3\vm-ui-test.ps1'
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $task
Start-Sleep -Seconds 12
Unregister-ScheduledTask -TaskName $task -Confirm:$false

if (Test-Path 'C:\work\fk3\ui-result.txt') {
    Get-Content 'C:\work\fk3\ui-result.txt'
} else {
    'NO RESULT FILE（SYSTEM 任务没跑起来？）'
}
