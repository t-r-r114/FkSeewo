# smoke-test.ps1 - fkSeewo 3.0 本地端到端自测（只动测试靶子，不碰希沃）
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\smoke-test.ps1
#
# 做的事：
#   1. 自检：内置密文配置 / 加密往返 / 口令校验 / 停止令牌
#   2. 用口令把「定向进程」临时改成测试靶子 fkSeewoTest.exe（加密写回）
#   3. 启动守护进程 → 启动顽固靶子（--seewo --stubborn）
#   4. 断言 status.txt：records>=1、targets>=1、strikes>=6、frozen>=1、protect=1
#   5. --restore <口令> 断言：records=0、frozen=0、auto_paused_left>0
#   6. 口令错 → --stop 被拒绝；口令对 → 守护进程安全退出（不蓝屏）
#   7. 还原测试配置
#
# 注意：守护进程 3.0 起带「结束进程 = 蓝屏」保护，脚本里绝不 taskkill 守护进程。
[CmdletBinding()]
param([int]$WaitSeconds = 8)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if ([string]::IsNullOrEmpty($root)) { $root = (Get-Location).ProviderPath }
$bin = Join-Path $root 'bin'
$data = Join-Path $env:LOCALAPPDATA 'fkSeewo'
$pw = 'FkSeewo!!6767'

function Fail($msg) { Write-Host "[x] $msg" -ForegroundColor Red; exit 1 }
function Ok($msg)   { Write-Host "[+] $msg" -ForegroundColor Green }

# SSH 会话的作业对象会在会话结束时把守护进程一起结束 —— 关键进程被杀 = 蓝屏。
# 所以本脚本只允许在交互式控制台（管理员）里跑；VM 上请用 tests\vm-launch-interactive.ps1。
if ($env:SSH_CONNECTION) {
    Write-Host '[x] 检测到 SSH 会话：守护进程会被作业对象连带结束 → 蓝屏。' -ForegroundColor Red
    Write-Host '    请在 VM 控制台里跑，或用 tests\vm-launch-interactive.ps1 的 SYSTEM 计划任务方式。'
    exit 2
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail '需要管理员权限（守护进程清单是 requireAdministrator）'
}

foreach ($f in 'fkSeewoDaemon.exe', 'fkSeewoTool.exe', 'fkSeewoTest.exe') {
    if (-not (Test-Path (Join-Path $bin $f))) { Fail "缺少 $f，先跑 build.ps1" }
}
New-Item -ItemType Directory -Force $data | Out-Null
$tool = Join-Path $bin 'fkSeewoTool.exe'
$daemonPath = Join-Path $bin 'fkSeewoDaemon.exe'

# ---- 0 自检 ----
& $tool --selftest
if ($LASTEXITCODE -ne 0) { Fail '--selftest 失败' }
Ok '自检通过（内置密文 / 加解密 / 口令 / 令牌）'

# ---- 1 清理上次残留（只按口令安全停止，绝不强杀）----
& $tool --stop $pw | Out-Null
Start-Sleep -Milliseconds 800
Get-Process fkSeewoTest -ErrorAction SilentlyContinue | ForEach-Object { try { $_.Kill() } catch {} }

# ---- 2 测试配置（加密 ADS，无明文文件）----
& $tool --set 'Targets=fkseewotest.exe' --password $pw | Out-Null
if ($LASTEXITCODE -ne 0) { Fail '--set 失败（口令或密文存储有问题）' }
$cfg = (& $tool --config | Out-String)
if ($cfg -notmatch 'Targets=fkseewotest\.exe') { Fail "--config 没读到临时测试配置`n$cfg" }
Ok '配置已用口令密钥加密写回（Targets=fkseewotest.exe）'

# ---- 3 启动守护进程 ----
$daemon = Start-Process -FilePath $daemonPath -WindowStyle Hidden -PassThru
Start-Sleep -Milliseconds 1200
if ($daemon.HasExited) { Fail '守护进程启动即退出，看 %LOCALAPPDATA%\fkSeewo\guard.log' }
Ok "守护进程 pid=$($daemon.Id)"

$status0 = (& $tool --status | Out-String)
if ($status0 -notmatch 'protect=1') { Fail "关键进程保护没生效（status 里 protect!=1）`n$status0" }
Ok '结束进程保护已生效（protect=1）'

# ---- 4 顽固靶子：压制 → 反复抢回 → 冻结 ----
$target = Start-Process -FilePath (Join-Path $bin 'fkSeewoTest.exe') `
    -ArgumentList '--seewo', '--stubborn', '--auto-exit', '25000' -WindowStyle Hidden -PassThru
Start-Sleep -Seconds $WaitSeconds

$status = (& $tool --status | Out-String)
Write-Host $status
if ($status -notmatch 'records=[1-9]') { Fail '没有记录到被压制的窗口（records=0）' }
if ($status -notmatch 'targets=[1-9]') { Fail '定向目标没命中（targets=0）' }
if ($status -notmatch 'strikes=[6-9]|strikes=\d{2,}') { Fail 'strikes 没累加到 6，反压制循环可能没跑' }
if ($status -notmatch 'frozen=[1-9]') { Fail '没有冻结进程（FreezeAfterStrikes 没生效）' }
Ok '压制 → 反复抢回 → 冻结，链路正常'

# ---- 5 还原 ----
& $tool --restore $pw | Out-Null
Start-Sleep -Seconds 2
$status2 = (& $tool --status | Out-String)
Write-Host $status2
if ($status2 -notmatch 'records=0') { Fail '还原后 records 没清零' }
if ($status2 -notmatch 'frozen=0') { Fail '还原后还有冻结的进程' }
if ($status2 -notmatch 'auto_paused_left=[1-9]') { Fail '还原后没有进入自动压制暂停' }
Ok '还原 + 自动压制暂停，正常'

# ---- 6 口令防护 ----
& $tool --stop 'wrong-password' | Out-Null
$rc = $LASTEXITCODE
Start-Sleep -Milliseconds 800
if ($rc -ne 5) { Fail "错口令 --stop 的退出码应为 5，实际 $rc" }
if ($daemon.HasExited) { Fail '错口令竟然把守护进程停掉了' }
Ok '错口令被拒绝，守护进程仍在'

& $tool --stop $pw | Out-Null
Start-Sleep -Seconds 2
$daemon.Refresh()
if (-not $daemon.HasExited) { Fail '正确口令 --stop 后守护进程仍在（会挡住后续测试）' }
Ok '正确口令安全停止，退出无蓝屏'

# ---- 7 还原测试配置 ----
& $tool --set 'Targets=seewoserviceassistant.exe' --password $pw | Out-Null
Get-Process fkSeewoTest -ErrorAction SilentlyContinue | ForEach-Object { try { $_.Kill() } catch {} }
Remove-Item (Join-Path $data 'stop.token') -Force -ErrorAction SilentlyContinue

Ok 'SMOKE TEST PASSED'
