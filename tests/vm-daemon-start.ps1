# vm-daemon-start.ps1 - 通过 WMI 创建进程，让守护进程脱离 SSH 会话的作业对象
$exe = 'C:\work\fk3\bin\fkSeewoDaemon.exe'
$cmd = '"' + $exe + '"'
$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd }
"ReturnValue=$($r.ReturnValue) ProcessId=$($r.ProcessId)"
