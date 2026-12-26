# vm-ui-test-run.ps1 - 从 SSH（session 0）注册一个 SYSTEM 计划任务，
# 让会话桥把 vm-ui-test.ps1 投进 console 会话（session 1）执行，然后回读结果。
$ErrorActionPreference = 'Stop'
$bin = 'C:\work\fk3\bin'
$ps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$task = 'fkSeewo UITest'
Remove-Item 'C:\work\fk3\ui-result.txt' -Force -ErrorAction SilentlyContinue

$args = '--once --target "' + $ps + '" --target-args "-NoProfile -ExecutionPolicy Bypass -File C:\work\fk3\vm-ui-test.ps1"'
$action = New-ScheduledTaskAction -Execute ($bin + '\fkSeewoBoot.exe') -Argument $args
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $task
Start-Sleep -Seconds 10
Unregister-ScheduledTask -TaskName $task -Confirm:$false

if (Test-Path 'C:\work\fk3\ui-result.txt') {
    Get-Content 'C:\work\fk3\ui-result.txt'
} else {
    'NO RESULT FILE （会话桥没投递成功？看 C:\ProgramData\fkSeewo\boot.log）'
}
