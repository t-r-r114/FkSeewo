# selfguard-verify.ps1 - fkSeewo 自我保护端到端验证（第三版）
#   A 守护进程从 C 盘外启动 -> 投放 C:\Windows 隐蔽目录（PrintIsolationHost.exe）-> 副本接管 + PEB 伪装
#   B 母本被改动 / 删除 -> 关机 / 睡眠 / 注销事件触发还原
#   C 部署形态 1.exe = 启动器 -> --guard-mother 登记母本
#   D 杀死守护进程 -> keeper 立即还原母本并重启副本
#   E 更新器部署：1.exe = 启动器，会话桥 = fkSeewoBoot.exe
#
# 用法： powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\selfguard-verify.ps1
param(
    [string]$TestDir = "G:\fkSeewo-test\1",
    [string]$BinDir = "",
    [string]$EvidenceDir = "",
    [switch]$KeepArtifacts
)

$ErrorActionPreference = "Stop"
$testsDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$proj = Split-Path -Parent $testsDir
$bin = if ($BinDir) { $BinDir } else { Join-Path $proj "bin" }
$testDir = $TestDir
$mother = Join-Path $testDir "fkSeewoDaemon.exe"
$id = "{2F5A8C31-9D4B-4E77-A1C6-3B8E5D2F7A94}"
$roots = @(
    "C:\Windows\System32\WindowsPowerShell\v1.0\Modules\$id",
    "C:\Windows\System32\spool\drivers\x64\3\$id"
)
$dataDir = Join-Path $env:LOCALAPPDATA "fkSeewo"
$guardLog = Join-Path $dataDir "guard.log"
$evidence = if ($EvidenceDir) { $EvidenceDir } else { Join-Path $testsDir "evidence" }

$script:rows = New-Object System.Collections.ArrayList
function Result([string]$name, [bool]$ok, [string]$detail) {
    [void]$script:rows.Add([pscustomobject]@{ Test = $name; OK = $ok; Detail = $detail })
    Write-Host ("[{0}] {1} :: {2}" -f $(if ($ok) { "PASS" } else { "FAIL" }), $name, $detail)
}

function Hash([string]$p) {
    if (-not (Test-Path -LiteralPath $p)) { return "<missing>" }
    return (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower()
}

function Delete-ItemQuiet([string]$p) {
    if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
}

function RuntimeProcs {
    Get-CimInstance Win32_Process -Filter "Name='PrintIsolationHost.exe'" |
        Where-Object { $_.ExecutablePath -and $_.ExecutablePath -like "*$id*" }
}

function DaemonProc {
    RuntimeProcs | Where-Object { $_.CommandLine -notlike "*--keeper*" } | Select-Object -First 1
}

function KeeperProc {
    RuntimeProcs | Where-Object { $_.CommandLine -like "*--keeper*" } | Select-Object -First 1
}

function KillInstances {
    Get-Process -Name fkSeewoDaemon, fkSeewo, fkSeewoBoot -ErrorAction SilentlyContinue | ForEach-Object {
        try { $_.Kill(); $_.WaitForExit(3000) | Out-Null } catch { }
    }
    # 只杀隐蔽目录里的 PrintIsolationHost.exe，绝不碰系统真身
    RuntimeProcs | ForEach-Object {
        try { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } catch { }
    }
    Start-Sleep -Milliseconds 400
}

function RemoveRoots {
    foreach ($r in $roots) {
        if (-not (Test-Path -LiteralPath $r)) { continue }
        Get-ChildItem -LiteralPath $r -Force -ErrorAction SilentlyContinue | ForEach-Object {
            try { $_.Attributes = [IO.FileAttributes]::Normal; Remove-Item -LiteralPath $_.FullName -Force } catch { }
        }
        try { (Get-Item -LiteralPath $r -Force).Attributes = [IO.FileAttributes]::Directory } catch { }
        Remove-Item -LiteralPath $r -Force -Recurse -ErrorAction SilentlyContinue
    }
}

function Send-GuardEvent([string]$kind) {
    $simExe = Join-Path $bin "fkSeewoDaemon.exe"
    $p = Start-Process -FilePath $simExe -ArgumentList @("--guard-simulate", $kind) -PassThru -Wait
    return $p.ExitCode
}

function LogText {
    $all = ""
    foreach ($f in @($guardLog, (Join-Path $dataDir "keeper.log"))) {
        if (Test-Path -LiteralPath $f) { $all += (Get-Content -LiteralPath $f -Raw -Encoding UTF8) }
    }
    return $all
}

# ---------------- 0. 准备 ----------------
Write-Host "== 0. reset =="
KillInstances
RemoveRoots
if (-not (Test-Path -LiteralPath $evidence)) { New-Item -ItemType Directory -Path $evidence | Out-Null }
if (Test-Path -LiteralPath $testDir) { Remove-Item -LiteralPath $testDir -Recurse -Force }
New-Item -ItemType Directory -Path $testDir -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $bin "fkSeewoDaemon.exe") -Destination $mother -Force
$origHash = Hash $mother
Result "prep: 母本位于非系统盘" ($mother.Substring(0,2) -ne "C:") $mother
if (Test-Path -LiteralPath $guardLog) { Remove-Item -LiteralPath $guardLog -Force }

# ---------------- A. 守护进程从 C 盘外启动 ----------------
Write-Host "== A. daemon relocate / masquerade =="
$p = Start-Process -FilePath $mother -PassThru
$null = $p.WaitForExit(20000)
Start-Sleep -Milliseconds 1800

$runtimeRoot = $null
foreach ($r in $roots) { if (Test-Path -LiteralPath (Join-Path $r "PrintIsolationHost.exe")) { $runtimeRoot = $r; break } }
$runtime = if ($runtimeRoot) { Join-Path $runtimeRoot "PrintIsolationHost.exe" } else { Join-Path $roots[0] "PrintIsolationHost.exe" }
Result "runtime copy installed" (Test-Path -LiteralPath $runtime) $runtime
if (Test-Path -LiteralPath $runtime) {
    Result "runtime copy identical" ((Hash $runtime) -eq $origHash) ("hash=" + (Hash $runtime).Substring(0,16))
    $a = (Get-Item -LiteralPath $runtime -Force).Attributes
    Result "runtime copy hidden" (($a -band [IO.FileAttributes]::Hidden) -ne 0) $a.ToString()
    $da = (Get-Item -LiteralPath $runtimeRoot -Force).Attributes
    Result "runtime dir hidden" (($da -band [IO.FileAttributes]::Hidden) -ne 0) $da.ToString()
}
$dp = DaemonProc
Result "进程名伪装为 PrintIsolationHost.exe" ($null -ne $dp -and $dp.Name -eq "PrintIsolationHost.exe") ($(if ($dp) { "pid=" + $dp.ProcessId + " name=" + $dp.Name } else { "none" }))
Result "真实镜像仍在隐蔽目录" ($null -ne $dp -and $dp.ExecutablePath -like "*$id*") ($(if ($dp) { $dp.ExecutablePath } else { "none" }))
Result "PEB 命令行伪装为系统打印组件" ($null -ne $dp -and $dp.CommandLine -eq "C:\Windows\System32\PrintIsolationHost.exe") ($(if ($dp) { $dp.CommandLine } else { "none" }))
Result "父进程已退场" ($p.HasExited) ("exit=" + $p.ExitCode)

# ---------------- B. 事件还原 ----------------
Write-Host "== B. events =="
[IO.File]::AppendAllText($mother, "TAMPER-A")
Result "母本已被改动" ((Hash $mother) -ne $origHash) ("hash=" + (Hash $mother).Substring(0,16))
$code = Send-GuardEvent "queryendsession"
Start-Sleep -Milliseconds 1200
Result "WM_QUERYENDSESSION 已被处理" ($code -eq 0) ("exit=" + $code)
Result "关机事件后母本已还原" ((Hash $mother) -eq $origHash) ("hash=" + (Hash $mother).Substring(0,16))

Remove-Item -LiteralPath $mother -Force
$code = Send-GuardEvent "suspend"
Start-Sleep -Milliseconds 1200
Result "PBT_APMSUSPEND 已被处理" ($code -eq 0) ("exit=" + $code)
Result "睡眠事件后母本已重建" ((Hash $mother) -eq $origHash) ("hash=" + (Hash $mother).Substring(0,16))

[IO.File]::AppendAllText($mother, "TAMPER-B")
$code = Send-GuardEvent "logoff"
Start-Sleep -Milliseconds 1200
Result "WTS_SESSION_LOGOFF 已被处理" ($code -eq 0) ("exit=" + $code)
Result "注销事件后母本已还原" ((Hash $mother) -eq $origHash) ("hash=" + (Hash $mother).Substring(0,16))

# ---------------- C. 部署形态：1.exe = 启动器 ----------------
Write-Host "== C. launcher as 1.exe =="
KillInstances
RemoveRoots
Copy-Item -LiteralPath (Join-Path $bin "fkSeewo.exe") -Destination (Join-Path $testDir "1.exe") -Force
Delete-ItemQuiet (Join-Path $dataDir "stopped.flag")
$lp = Start-Process -FilePath (Join-Path $testDir "1.exe") -PassThru
$null = $lp.WaitForExit(20000)
Start-Sleep -Milliseconds 2500

$dp2 = DaemonProc
Result "1.exe 拉起隐蔽副本" ($null -ne $dp2) ($(if ($dp2) { "pid=" + $dp2.ProcessId } else { "none" }))
$log = LogText
Result "日志登记母本路径" ($log -match [regex]::Escape($mother)) "guard-mother"
Result "日志记录移交副本" ($log -match "已移交运行时副本") "hand-off"

[IO.File]::AppendAllText($mother, "TAMPER-C")
$code = Send-GuardEvent "queryendsession"
Start-Sleep -Milliseconds 1200
Result "启动器路径同样能还原" ((Hash $mother) -eq $origHash) ("hash=" + (Hash $mother).Substring(0,16))

# ---------------- D. 杀进程 -> keeper 还原 + 重启 ----------------
Write-Host "== D. kill -> restore + respawn =="
Start-Sleep -Milliseconds 6000          # 等 keeper 被守护进程拉起
$before = DaemonProc
$kp = KeeperProc
Result "keeper 已就位" ($null -ne $kp) ($(if ($kp) { "pid=" + $kp.ProcessId } else { "none" }))
if ($before) {
    [IO.File]::AppendAllText($mother, "TAMPER-D")
    $oldPid = $before.ProcessId
    Stop-Process -Id $oldPid -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 3000
    $after = DaemonProc
    Result "守护进程已被杀死" (-not (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) ("old=" + $oldPid)
    Result "keeper 已重启副本" ($null -ne $after -and $after.ProcessId -ne $oldPid) ($(if ($after) { "new=" + $after.ProcessId } else { "none" }))
    Result "重启同时还原母本" ((Hash $mother) -eq $origHash) ("hash=" + (Hash $mother).Substring(0,16))
} else {
    Result "守护进程存在（杀进程测试前置）" $false "none"
}

# ---------------- E. 更新器部署命名 ----------------
Write-Host "== E. updater naming =="
KillInstances
$up = Start-Process -FilePath (Join-Path $bin "fkSeewoUpdate.exe") `
    -ArgumentList @("--dir", $testDir, "--no-restart", "--no-task", "--quiet") -PassThru -Wait
Result "更新器执行成功" ($up.ExitCode -eq 0) ("exit=" + $up.ExitCode)
Result "部署的 1.exe = 启动器" ((Hash (Join-Path $testDir "1.exe")) -eq (Hash (Join-Path $bin "fkSeewo.exe"))) ("hash=" + (Hash (Join-Path $testDir "1.exe")).Substring(0,16))
Result "会话桥保留 fkSeewoBoot.exe" ((Hash (Join-Path $testDir "fkSeewoBoot.exe")) -eq (Hash (Join-Path $bin "fkSeewoBoot.exe"))) ("hash=" + (Hash (Join-Path $testDir "fkSeewoBoot.exe")).Substring(0,16))

# ---------------- F. 日志证据 ----------------
Write-Host "== F. log =="
Copy-Item -LiteralPath $guardLog -Destination (Join-Path $evidence "guard-selfguard.log") -Force -ErrorAction SilentlyContinue
Copy-Item -LiteralPath (Join-Path $dataDir "keeper.log") -Destination (Join-Path $evidence "keeper-selfguard.log") -Force -ErrorAction SilentlyContinue
$log = LogText
Result "log: armed" ($log -match "guard: armed mother=") "armed"
Result "log: PEB masquerade" ($log -match "PEB masquerade") "masquerade"
Result "log: queryendsession" ($log -match "guard: WM_QUERYENDSESSION") "event"
Result "log: suspend" ($log -match "guard: PBT_APMSUSPEND") "event"
Result "log: logoff" ($log -match "guard: WTS_SESSION_LOGOFF") "event"
Result "log: 已还原" ($log -match "母本已还原") "restore"
Result "log: keeper 重启" ($log -match "keeper: 守护进程不在了，重新拉起") "respawn"

# ---------------- G. 清理 ----------------
Write-Host "== G. cleanup =="
KillInstances
RemoveRoots
Delete-ItemQuiet (Join-Path $dataDir "stopped.flag")
if (-not $KeepArtifacts) {
    Remove-Item -LiteralPath $testDir -Recurse -Force -ErrorAction SilentlyContinue
    $parentDir = Split-Path -Parent $testDir
    if ((Test-Path -LiteralPath $parentDir) -and ($parentDir -notmatch '^[A-Za-z]:\\?$') -and -not (Get-ChildItem -LiteralPath $parentDir -Force | Select-Object -First 1)) {
        Remove-Item -LiteralPath $parentDir -Force -ErrorAction SilentlyContinue
    }
}

$pass = @($script:rows | Where-Object { $_.OK }).Count
$fail = @($script:rows | Where-Object { -not $_.OK }).Count
Write-Host ""
Write-Host ("RESULT pass={0} fail={1}" -f $pass, $fail)
$script:rows | Format-Table -AutoSize Test, OK, Detail
if ($fail -gt 0) { exit 1 }
exit 0
