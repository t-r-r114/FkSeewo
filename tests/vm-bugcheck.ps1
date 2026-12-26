# vm-bugcheck.ps1 - 取最近的 BugCheck 事件（蓝屏证据）
$out = 'C:\work\fk3\bugcheck.txt'
$lines = @()
try {
    $ev = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001 } -MaxEvents 5 -ErrorAction Stop
    foreach ($e in $ev) {
        $lines += ('TIME=' + $e.TimeCreated.ToString('s') + ' PROVIDER=' + $e.ProviderName)
        $lines += ($e.Message -replace "`r?`n", ' | ')
        $lines += ''
    }
} catch {
    $lines += ('NO_EVENT: ' + $_.Exception.Message)
}
# 顺带把 41/6008（意外断电）也列出来
try {
    $ev2 = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 41, 6008 } -MaxEvents 3 -ErrorAction Stop
    foreach ($e in $ev2) { $lines += ('ID=' + $e.Id + ' TIME=' + $e.TimeCreated.ToString('s')) }
} catch { }
$lines | Out-File -FilePath $out -Encoding UTF8
Get-Content $out
