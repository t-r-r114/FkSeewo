# vm-autologon.ps1 - 给测试 VM 打开自动登录（临时账号 fkw），仅用于验证 UI
$k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty -Path $k -Name AutoAdminLogon   -Value '1' -Force
Set-ItemProperty -Path $k -Name DefaultUserName  -Value 'fkw' -Force
Set-ItemProperty -Path $k -Name DefaultPassword  -Value 'FkwTest!2026' -Force
Get-ItemProperty -Path $k | Select-Object AutoAdminLogon, DefaultUserName | Format-List
