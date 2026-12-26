# build-release.ps1 - 静态 Release 构建 + 依赖体检 + 打包（3.0）
#   用法： powershell -ExecutionPolicy Bypass -File .\build-release.ps1
#   产物： dist\fkSeewo-3.0.6-win64-static\ 和 .zip + SHA256SUMS.txt
[CmdletBinding()]
param([string]$Version = '3.0.6')

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if ([string]::IsNullOrEmpty($root)) { $root = (Get-Location).ProviderPath }
Set-Location -LiteralPath $root

$pkgName = "fkSeewo-$Version-win64-static"
$dist    = Join-Path $root 'dist'
$pkg     = Join-Path $dist $pkgName
$objDir  = Join-Path $root 'obj-rel'
$payload = Join-Path $root 'payload-rel'
$binDir  = $pkg

# ---------------------------------------------------------------- 找 MSVC
function Find-VcVars {
    $cands = @(
        'D:\安装文件\MicrosoftVisualStudio\IED\VC\Auxiliary\Build\vcvars64.bat',
        'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat',
        'C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat',
        'C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat',
        'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
    )
    $vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $p = & $vswhere -latest -products * -property installationPath 2>$null
        if ($p) { $cands += (Join-Path $p 'VC\Auxiliary\Build\vcvars64.bat') }
    }
    foreach ($c in $cands) { if ($c -and (Test-Path -LiteralPath $c)) { return $c } }
    return $null
}

$vcvars = Find-VcVars
if (-not $vcvars) { throw '找不到 vcvars64.bat' }
Write-Host "[i] vcvars: $vcvars"

$envDump = cmd /c "call `"$vcvars`" >nul 2>&1 && set"
foreach ($line in $envDump) {
    if ($line -match '^([A-Za-z_][A-Za-z0-9_()]*)=(.*)$') {
        $n = $matches[1]; $v = $matches[2]
        if ($n -notmatch '^(=C:|PSModulePath)$') { Set-Item -Path ("env:" + $n) -Value $v -ErrorAction SilentlyContinue }
    }
}
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) { throw 'cl.exe 未进入 PATH' }

# ---------------------------------------------------------------- 目录
foreach ($d in @($dist, $objDir, $payload)) { Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue }
New-Item -ItemType Directory -Force -Path $dist, $objDir, $payload, $binDir | Out-Null

# ---------------------------------------------------------------- 0 配置密文
Write-Host '[0/8] 生成配置密文' -ForegroundColor Cyan
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\mkcfg.ps1')
if ($LASTEXITCODE -ne 0) { throw "mkcfg.ps1 失败，退出码 $LASTEXITCODE" }

# ---------------------------------------------------------------- 编译开关
$REL = @(
    '/nologo', '/std:c++17', '/EHsc', '/MT',
    '/O2', '/Oi', '/Ot', '/Oy', '/GL',
    '/W3', '/utf-8',
    '/DUNICODE', '/D_UNICODE', '/DNDEBUG', '/DWIN32_LEAN_AND_MEAN', '/D_CRT_SECURE_NO_WARNINGS',
    '/GS', '/Gy', '/guard:cf',
    "/Fo:$objDir\"
)
$LNK = @(
    '/LTCG', '/OPT:REF', '/OPT:ICF', '/RELEASE', '/INCREMENTAL:NO',
    '/DYNAMICBASE', '/NXCOMPAT', '/HIGHENTROPYVA', '/MANIFEST:NO'
)

function Invoke-Tool {
    param([string]$exe, [string[]]$a)
    Write-Host ">>> $exe $($a -join ' ')" -ForegroundColor DarkGray
    & $exe @a
    if ($LASTEXITCODE -ne 0) { throw "$exe 失败，退出码 $LASTEXITCODE" }
}

# ---------------------------------------------------------------- 1 守护进程
Write-Host '[0.5/8] 注入件（32 位 + 64 位两套）' -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path (Join-Path $objDir 'x86'), (Join-Path $objDir 'x64') | Out-Null
$vcvars32 = Join-Path (Split-Path $vcvars -Parent) 'vcvars32.bat'
if (-not (Test-Path -LiteralPath $vcvars32)) { throw "找不到 vcvars32.bat：$vcvars32" }
$cl86 = '/nologo /std:c++17 /EHsc /MT /O2 /W3 /utf-8 /DUNICODE /D_UNICODE /DNDEBUG /DWIN32_LEAN_AND_MEAN /D_CRT_SECURE_NO_WARNINGS'
$cmd86 = "call `"$vcvars32`" >nul 2>&1 && cl $cl86 /Fo:$objDir\x86\ /LD src\cast_hook.cpp /Fe:$binDir\fkSeewoCastHook.dll /link /SUBSYSTEM:WINDOWS ws2_32.lib && cl $cl86 /Fo:$objDir\x86\ src\injector.cpp /Fe:$binDir\fkSeewoInject.exe /link /SUBSYSTEM:CONSOLE advapi32.lib && cl $cl86 /Fo:$objDir\x86\ /LD src\power_hook.cpp /Fe:$binDir\fkSeewoPowerHook.dll /link /SUBSYSTEM:WINDOWS ws2_32.lib"
cmd /c $cmd86
if ($LASTEXITCODE -ne 0) { throw "32 位注入件编译失败，退出码 $LASTEXITCODE" }

$cmd64 = "call `"$vcvars`" >nul 2>&1 && cl $cl86 /Fo:$objDir\x64\ /LD src\cast_hook.cpp /Fe:$binDir\fkSeewoCastHook64.dll /link /SUBSYSTEM:WINDOWS ws2_32.lib && cl $cl86 /Fo:$objDir\x64\ src\injector.cpp /Fe:$binDir\fkSeewoInject64.exe /link /SUBSYSTEM:CONSOLE advapi32.lib && cl $cl86 /Fo:$objDir\x64\ /LD src\power_hook.cpp /Fe:$binDir\fkSeewoPowerHook64.dll /link /SUBSYSTEM:WINDOWS ws2_32.lib && cl $cl86 /Fo:$objDir\x64\ src\power_gate.cpp /Fe:$binDir\fkSeewoPowerGate.exe /link /SUBSYSTEM:CONSOLE advapi32.lib user32.lib"
cmd /c $cmd64
if ($LASTEXITCODE -ne 0) { throw "64 位注入件编译失败，退出码 $LASTEXITCODE" }

Write-Host '[0.6/8] 生成注入件的内嵌头 src\gen_hook.h' -ForegroundColor Cyan
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\mkhook.ps1') `
    -Dll (Join-Path $binDir 'fkSeewoCastHook.dll') -Exe (Join-Path $binDir 'fkSeewoInject.exe') `
    -Dll64 (Join-Path $binDir 'fkSeewoCastHook64.dll') -Exe64 (Join-Path $binDir 'fkSeewoInject64.exe') `
    -Out 'src\gen_hook.h'
if ($LASTEXITCODE -ne 0) { throw "mkhook.ps1 失败，退出码 $LASTEXITCODE" }

Write-Host '[1/8] Release 守护进程' -ForegroundColor Cyan
Invoke-Tool rc @('/nologo', '/fo', "$objDir\res_daemon.res", 'res_daemon.rc')
Invoke-Tool cl ($REL + @(
    'src\common.cpp', 'src\secret.cpp', 'src\config.cpp', 'src\protect.cpp',
    'src\ui.cpp', 'src\cast.cpp', 'src\power.cpp', 'src\embedded.cpp', 'src\selfguard.cpp',
    'src\daemon.cpp', "$objDir\res_daemon.res",
    "/Fe:$binDir\fkSeewoDaemon.exe", '/link'
) + $LNK + @('/SUBSYSTEM:WINDOWS',
    'ws2_32.lib', 'secur32.lib', 'crypt32.lib', 'winhttp.lib'))

# ---------------------------------------------------------------- 2 启动器
Write-Host '[2/8] Release 启动器（内嵌守护进程）' -ForegroundColor Cyan
# res_launcher.rc 里写的是 bin\fkSeewoDaemon.exe（Debug/O2 那份）；
# Release 包要内嵌刚编出来的 Release 守护进程，这里生成一份临时 rc 替换路径。
$rcL = Get-Content 'res_launcher.rc' -Raw
$daemonRel = Join-Path $binDir 'fkSeewoDaemon.exe'
$rcL = $rcL -replace '"bin\\\\fkSeewoDaemon\.exe"', ('"' + $daemonRel + '"')
$rcLauncher = Join-Path $objDir 'res_launcher_rel.rc'
Set-Content -LiteralPath $rcLauncher -Value $rcL -Encoding ASCII
Invoke-Tool rc @('/nologo', '/fo', "$objDir\res_launcher.res", $rcLauncher)
Invoke-Tool cl ($REL + @(
    'src\common.cpp', 'src\selfguard.cpp', 'src\launcher.cpp', "$objDir\res_launcher.res",
    "/Fe:$binDir\fkSeewo.exe", '/link'
) + $LNK + @('/SUBSYSTEM:WINDOWS'))

# ---------------------------------------------------------------- 3 工具
Write-Host '[3/8] Release 排障工具' -ForegroundColor Cyan
Invoke-Tool rc @('/nologo', '/fo', "$objDir\res_tool.res", 'res_tool.rc')
Invoke-Tool cl ($REL + @(
    'src\common.cpp', 'src\secret.cpp', 'src\config.cpp', 'src\protect.cpp',
    'src\tool.cpp', "$objDir\res_tool.res",
    "/Fe:$binDir\fkSeewoTool.exe", '/link'
) + $LNK + @('/SUBSYSTEM:CONSOLE'))

# ---------------------------------------------------------------- 4 测试靶子
Write-Host '[4/8] Release 测试靶子' -ForegroundColor Cyan
Invoke-Tool rc @('/nologo', '/fo', "$objDir\res_test.res", 'res_test.rc')
Invoke-Tool cl ($REL + @(
    'src\common.cpp', 'src\testapp.cpp', "$objDir\res_test.res",
    "/Fe:$binDir\fkSeewoTest.exe", '/link'
) + $LNK + @('/SUBSYSTEM:CONSOLE'))

# ---------------------------------------------------------------- 5 会话桥
Write-Host '[5/8] Release 会话桥 fkSeewoBoot.exe（1.exe 是启动器）' -ForegroundColor Cyan
Invoke-Tool rc @('/nologo', '/fo', "$objDir\res_boot.res", 'res_boot.rc')
Invoke-Tool cl ($REL + @(
    'src\common.cpp', 'src\boot.cpp', "$objDir\res_boot.res",
    "/Fe:$binDir\fkSeewoBoot.exe", '/link'
) + $LNK + @('/SUBSYSTEM:CONSOLE'))

# ---------------------------------------------------------------- 6 载荷
Write-Host '[6/8] 组织更新器载荷' -ForegroundColor Cyan
Copy-Item "$binDir\fkSeewo.exe"       "$payload\1.exe"             -Force
Copy-Item "$binDir\fkSeewoBoot.exe"   "$payload\fkSeewoBoot.exe"   -Force
Copy-Item "$binDir\fkSeewoDaemon.exe" "$payload\fkSeewoDaemon.exe"  -Force
Copy-Item "$binDir\fkSeewoTool.exe"   "$payload\fkSeewoTool.exe"    -Force
Copy-Item "$binDir\fkSeewoTest.exe"   "$payload\fkSeewoTest.exe"    -Force

# ---------------------------------------------------------------- 7 更新器
Write-Host '[7/8] Release 一键更新器' -ForegroundColor Cyan
# res_update.rc 里的路径是 payload\...，这里临时指到 payload-rel
$rcText = Get-Content 'res_update.rc' -Raw
$rcText = $rcText -replace 'payload\\', 'payload-rel\'
$rcRel = Join-Path $objDir 'res_update_rel.rc'
Set-Content -LiteralPath $rcRel -Value $rcText -Encoding ASCII
Invoke-Tool rc @('/nologo', '/fo', "$objDir\res_update.res", $rcRel)
Invoke-Tool cl ($REL + @(
    'src\common.cpp', 'src\selfguard.cpp', 'src\updater.cpp', "$objDir\res_update.res",
    "/Fe:$binDir\fkSeewoUpdate.exe", '/link'
) + $LNK + @('/SUBSYSTEM:CONSOLE'))

# ---------------------------------------------------------------- 8 体检 + 打包
Write-Host '[8/8] 依赖体检 + 打包' -ForegroundColor Cyan

$exes = @('fkSeewo.exe', 'fkSeewoDaemon.exe', 'fkSeewoTool.exe',
          'fkSeewoTest.exe', 'fkSeewoBoot.exe', 'fkSeewoUpdate.exe')
$badPattern = '^(vcruntime|msvcp|concrt|msvcr|ucrtbase|api-ms-win-)'
$report = @()
$fail = 0
foreach ($exe in $exes) {
    $full = Join-Path $binDir $exe
    $deps = & dumpbin /nologo /DEPENDENTS $full 2>$null |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ -match '\.dll$' }
    $crt = $deps | Where-Object { $_ -match $badPattern }
    $report += [pscustomobject]@{
        exe       = $exe
        dlls      = ($deps -join ', ')
        vcRuntime = if ($crt) { "!! $($crt -join ', ')" } else { 'none (静态 CRT)' }
    }
    if ($crt) { $fail++ }
}
$report | Format-Table -AutoSize -Wrap | Out-String | Write-Host
if ($fail -gt 0) { throw "有 $fail 个 exe 仍在依赖 VC 运行库 DLL" }

foreach ($exe in $exes) {
    $full = Join-Path $binDir $exe
    $bytes = [System.IO.File]::ReadAllBytes($full)
    $txt = [System.Text.Encoding]::ASCII.GetString($bytes)
    $bad = @('VCRUNTIME140', 'MSVCP140', 'api-ms-win-crt-runtime') | Where-Object { $txt.Contains($_) }
    $hasMan = $txt.Contains('requireAdministrator') -or $txt.Contains('asInvoker')
    $hasVer = $txt.Contains('fkSeewo')
    Write-Host ("  {0,-22} 运行库导入={1} 清单={2} 版本信息={3}" -f `
        $exe, $(if ($bad) { "!! $($bad -join ',')" } else { 'none' }), $hasMan, $hasVer)
    if ($bad) { throw "$exe 里还留着运行库导入名: $($bad -join ',')" }
    if (-not $hasMan) { throw "$exe 没有嵌入清单" }
    if (-not $hasVer) { throw "$exe 没有版本信息" }
}

# 附带文件（没有 ini：配置是内置密文 + 加密 ADS）
Copy-Item 'README.md' (Join-Path $binDir 'README.md') -Force
Copy-Item (Join-Path $binDir 'fkSeewo.exe') (Join-Path $binDir '1.exe') -Force
New-Item -ItemType Directory -Force -Path (Join-Path $binDir 'docs') | Out-Null
Copy-Item 'docs\部署与更新.md' (Join-Path $binDir 'docs\部署与更新.md') -Force
Copy-Item 'docs\文字广播-真机写失败-排障.md' (Join-Path $binDir 'docs\文字广播-真机写失败-排障.md') -Force
Copy-Item 'docs\关机重启注销拦截.md' (Join-Path $binDir 'docs\关机重启注销拦截.md') -Force
Copy-Item 'docs\停止运行-3.0.6-修复.md' (Join-Path $binDir 'docs\停止运行-3.0.6-修复.md') -Force
New-Item -ItemType Directory -Force -Path (Join-Path $binDir 'tools') | Out-Null
Copy-Item 'tools\clean-traces.ps1' (Join-Path $binDir 'tools\clean-traces.ps1') -Force
if (Test-Path 'docs\images') {
    New-Item -ItemType Directory -Force -Path (Join-Path $binDir 'docs\images') | Out-Null
    Copy-Item 'docs\images\*' (Join-Path $binDir 'docs\images') -Force -ErrorAction SilentlyContinue
}

$quick = @"
fkSeewo $Version  (win64, Release, 静态链接 CRT)

【现场部署】
1. 解压到 D:\1（1.exe 就是启动器；fkSeewo.exe 是同一份文件的本名）
2. 启动脚本指向 D:\1\1.exe --quiet（SYSTEM），或者直接跑一次：
      D:\1\fkSeewoUpdate.exe --dir D:\1
   它会建 SYSTEM 计划任务 "fkSeewo Boot"（跑 1.exe）并立刻跑起来
3. 验收： D:\1\fkSeewoTool.exe --status     （要看到 session=1 / elevated=1 / protect=1）
         D:\1\fkSeewoTool.exe --selftest

【行为】
- 希沃管家锁屏窗口（Chrome_WidgetWin_0 / 「希沃管家」/ 全屏置顶）一出现就被压制：
  最小化 + 挪到 (-32000,-32000) + alpha=0 + 直接摘 WS_VISIBLE，60ms 一轮复核
- 每次首次成功压下锁屏，屏幕上闪一下黑色 "FkSeewo"（3 秒）
- 压不住就升级：strike 累加到 6 冻结进程（可配）
- 还原/暂停/恢复都在托盘「设置」里（要口令），或 fkSeewoTool --restore/--pause/--resume <口令>

【配置】
- 没有明文配置文件：默认配置在构建期用口令派生密钥加密后编进 exe
- 托盘图标右键 → 设置 → 输入口令 → 设置界面（含暂停/恢复/还原）；保存后同样加密写进程序自身的隐藏 ADS
- 旧版的 fkSeewo.ini / fkSeewoBoot.ini 会在启动/更新时被清掉

【希沃管家文字广播（设置 → 文字广播... / 托盘 → 希沃管家文字广播）】
- 自定义正文（+ 标题 / 颜色 / 展示秒数），四条通道：
  顶部滚动字幕(1002) / 全屏消息弹窗(/popupNotice) / 右下常驻通知(/residentNotice) / 全屏喊话(1202)
- 广播时间：按日期时刻（YYYY-MM-DD HH:MM 或 HH:MM，日期过了按天顺延）
            或 按间隔分钟（1-1440，保存后先播一次）
- 广播频率：一直广播 / 指定次数（1-1000）播满后销毁任务（加密配置里也置停用）
- 每播一次自动恢复原状：
  默认「注入方式」——把钩子 DLL 注入管家（x86 / x64 各一套，按目标位数选），
  把 127.0.0.1:<真 Core 端口> 临时改写到本机伪代理，播完取消重定向、管家自己连回真 SeewoCore
  （不改 autoConfiguration.json、不重启管家）；注入失败自动回落到「改配置 + 重启管家」。
  真机排障：fkSeewoTool.exe --cast-diag（管家路径/位数、真 Core 端口、写权限、绑定、日志）
- 「立即广播一次 / 停止并销毁任务 / 还原广播环境」三个按钮；状态行显示已播次数与下次时刻
- 进度：%LOCALAPPDATA%\fkSeewo\cast.state；日志：guard.log 的 cast: 行；
  --status 里多出 cast_enabled / cast_busy / cast_done / cast_next
- 需要管理员（写 Program Files 下的配置 + 结束管家进程）；每次广播管家会重启两次（约 3~6 秒）

【防护（3.0 新增）】
- 结束进程 = 系统蓝屏：守护进程标记为关键进程，taskkill/任务管理器结束它直接 bugcheck
- keeper 兜底：守护进程消失且没有合法停止令牌 → 硬错误关机（蓝屏）
- 唯一安全退出：
     托盘图标右键 → 停止运行并退出 → 输入口令
     D:\1\fkSeewoTool.exe --stop <口令>
  两者都会写 HMAC 停止令牌 + 双份停止标记（%LOCALAPPDATA% 与 %ProgramData%）并解除关键进程标记，不会蓝屏
  3.0.6 起：停止后本次开机内会话桥不再自动拉起；重启机器后恢复自启
  想立刻恢复：再运行一次 1.exe，或 D:\1\fkSeewoTool.exe --start
  停止卡住（3.0.5 的 join 死锁）救援办法见 docs\停止运行-3.0.6-修复.md
- 关机/注销前自动解除保护（WM_QUERYENDSESSION），不会误蓝屏
- 更新器通过 updating.flag + 事件让守护进程体面退出，所以升级不会蓝屏

【更新】
  D:\1\fkSeewoUpdate.exe --dir D:\1
  会先停旧版（体面退出）→ 删除所有旧版（含隐藏运行时副本）→ 释放 1.exe 等 5 个文件 → 拉起
  日志：D:\1\update.log    备份：D:\1\backup\<时间戳>\

详细说明见 README.md、docs\部署与更新.md、docs\文字广播-真机写失败-排障.md
清理实体机痕迹：tools\clean-traces.ps1（默认 dry-run，加 -Apply 执行）
"@
Set-Content -Path (Join-Path $binDir 'QUICKSTART.txt') -Value $quick -Encoding UTF8

$zip = Join-Path $dist "$pkgName.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $binDir -DestinationPath $zip -CompressionLevel Optimal

$sums = Get-ChildItem $binDir -File | ForEach-Object {
    $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    "{0}  {1}" -f $h.ToLower(), $_.Name
}
$sums | Set-Content (Join-Path $dist 'SHA256SUMS.txt') -Encoding ASCII

Write-Host ''
Write-Host '=== 包内容 ===' -ForegroundColor Green
Get-ChildItem $binDir -File | ForEach-Object {
    Write-Host ('  {0,-24} {1,10:N0} bytes' -f $_.Name, $_.Length)
}
Write-Host ''
Write-Host '=== SHA256 ===' -ForegroundColor Green
$sums | ForEach-Object { Write-Host "  $_" }
Write-Host ''
Write-Host ("[ok] 打包完成: {0}  ({1:N0} bytes)" -f $zip, (Get-Item $zip).Length) -ForegroundColor Green
