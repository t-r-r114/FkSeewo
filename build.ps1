# build.ps1 - 编译 fkSeewo 全家桶（3.0，Debug 级优化 / 快速构建）
#   用法： powershell -ExecutionPolicy Bypass -File .\build.ps1
#          powershell -ExecutionPolicy Bypass -File .\build.ps1 -Clean
#
# 第 0 步会跑 tools\mkcfg.ps1：用口令把 config\fkSeewo.cfg 加密成
#   src\gen_secret.h（口令混淆字节 + 盐/迭代数）和 src\gen_cfg.h（配置密文）
# 所以源码树和发版包里都没有明文口令、没有明文配置。
#
# 产物（bin\）：
#   fkSeewoDaemon.exe   守护进程（托盘 + 结束进程保护 + 内置密文配置）
#   fkSeewo.exe         启动器（内嵌守护进程；部署名 1.exe）
#   fkSeewoBoot.exe     会话桥
#   fkSeewoTool.exe     现场排障 / --stop 口令 / --selftest
#   fkSeewoTest.exe     测试靶子
#   fkSeewoUpdate.exe   一键更新器（内嵌上面 5 个载荷）
[CmdletBinding()]
param([switch]$Clean)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if ([string]::IsNullOrEmpty($root)) { $root = (Get-Location).ProviderPath }
Set-Location -LiteralPath $root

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
    foreach ($c in $cands) {
        if ($c -and (Test-Path -LiteralPath $c)) { return $c }
    }
    return $null
}

$vcvars = Find-VcVars
if (-not $vcvars) { throw '找不到 vcvars64.bat，请先安装 Visual Studio 2022 的「使用 C++ 的桌面开发」' }
Write-Host "[i] vcvars: $vcvars"

$envDump = cmd /c "call `"$vcvars`" >nul 2>&1 && set"
foreach ($line in $envDump) {
    if ($line -match '^([A-Za-z_][A-Za-z0-9_()]*)=(.*)$') {
        $n = $matches[1]; $v = $matches[2]
        if ($n -notmatch '^(=C:|PSModulePath)$') {
            Set-Item -Path ("env:" + $n) -Value $v -ErrorAction SilentlyContinue
        }
    }
}
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) { throw 'cl.exe 未进入 PATH' }

# ---------------------------------------------------------------- 目录
New-Item -ItemType Directory -Force -Path bin, obj, payload | Out-Null
if ($Clean) {
    Get-ChildItem obj -File -ErrorAction SilentlyContinue | Remove-Item -Force
    Get-ChildItem bin -File -ErrorAction SilentlyContinue | Remove-Item -Force
    Get-ChildItem payload -File -ErrorAction SilentlyContinue | Remove-Item -Force
    Write-Host '[i] 已清理 bin / obj / payload'
}

# ---------------------------------------------------------------- 0 配置密文
Write-Host '[0/7] 生成配置密文（tools\mkcfg.ps1）' -ForegroundColor Cyan
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\mkcfg.ps1')
if ($LASTEXITCODE -ne 0) { throw "mkcfg.ps1 失败，退出码 $LASTEXITCODE" }
foreach ($h in 'src\gen_secret.h', 'src\gen_cfg.h') {
    if (-not (Test-Path -LiteralPath $h)) { throw "缺少 $h" }
}

$CFLAGS = @(
    '/nologo', '/std:c++17', '/EHsc', '/MT', '/O2', '/W3', '/utf-8',
    '/DUNICODE', '/D_UNICODE', '/DWIN32_LEAN_AND_MEAN', '/D_CRT_SECURE_NO_WARNINGS',
    '/Fo:obj\'
)

function Invoke-Tool {
    param([string]$exe, [string[]]$a)
    Write-Host ">>> $exe $($a -join ' ')" -ForegroundColor DarkGray
    & $exe @a
    if ($LASTEXITCODE -ne 0) { throw "$exe 失败，退出码 $LASTEXITCODE" }
}

# ---------------------------------------------------------------- 1 守护进程
Write-Host '[0.5/7] 注入件（32 位 + 64 位两套）：fkSeewoCastHook*.dll + fkSeewoInject*.exe' -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path obj\x86, obj\x64 | Out-Null
$vcvars32 = Join-Path (Split-Path $vcvars -Parent) 'vcvars32.bat'
if (-not (Test-Path -LiteralPath $vcvars32)) { throw "找不到 vcvars32.bat：$vcvars32" }
$cl86 = '/nologo /std:c++17 /EHsc /MT /O2 /W3 /utf-8 /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /D_CRT_SECURE_NO_WARNINGS'
$cmd86 = "call `"$vcvars32`" >nul 2>&1 && cl $cl86 /Fo:obj\x86\ /LD src\cast_hook.cpp /Fe:bin\fkSeewoCastHook.dll /link /SUBSYSTEM:WINDOWS ws2_32.lib && cl $cl86 /Fo:obj\x86\ src\injector.cpp /Fe:bin\fkSeewoInject.exe /link /SUBSYSTEM:CONSOLE advapi32.lib && cl $cl86 /Fo:obj\x86\ /LD src\power_hook.cpp /Fe:bin\fkSeewoPowerHook.dll /link /SUBSYSTEM:WINDOWS ws2_32.lib"
cmd /c $cmd86
if ($LASTEXITCODE -ne 0) { throw "32 位注入件编译失败，退出码 $LASTEXITCODE" }

# 64 位那一套：真机上的希沃管家可能是 x64，位数不对注入必失败
$cmd64 = "call `"$vcvars`" >nul 2>&1 && cl $cl86 /Fo:obj\x64\ /LD src\cast_hook.cpp /Fe:bin\fkSeewoCastHook64.dll /link /SUBSYSTEM:WINDOWS ws2_32.lib && cl $cl86 /Fo:obj\x64\ src\injector.cpp /Fe:bin\fkSeewoInject64.exe /link /SUBSYSTEM:CONSOLE advapi32.lib && cl $cl86 /Fo:obj\x64\ /LD src\power_hook.cpp /Fe:bin\fkSeewoPowerHook64.dll /link /SUBSYSTEM:WINDOWS ws2_32.lib && cl $cl86 /Fo:obj\x64\ src\power_gate.cpp /Fe:bin\fkSeewoPowerGate.exe /link /SUBSYSTEM:CONSOLE advapi32.lib user32.lib"
cmd /c $cmd64
if ($LASTEXITCODE -ne 0) { throw "64 位注入件编译失败，退出码 $LASTEXITCODE" }

Write-Host '[0.6/7] 生成注入件的内嵌头 src\gen_hook.h' -ForegroundColor Cyan
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\mkhook.ps1')
if ($LASTEXITCODE -ne 0) { throw "mkhook.ps1 失败，退出码 $LASTEXITCODE" }

Write-Host '[1/7] 守护进程 fkSeewoDaemon.exe' -ForegroundColor Cyan
Invoke-Tool rc @('/nologo', '/fo', 'obj\res_daemon.res', 'res_daemon.rc')
Invoke-Tool cl ($CFLAGS + @(
    'src\common.cpp', 'src\secret.cpp', 'src\config.cpp', 'src\protect.cpp',
    'src\ui.cpp', 'src\cast.cpp', 'src\power.cpp', 'src\embedded.cpp', 'src\selfguard.cpp',
    'src\daemon.cpp', 'obj\res_daemon.res',
    '/Fe:bin\fkSeewoDaemon.exe',
    '/link', '/SUBSYSTEM:WINDOWS', '/MANIFEST:NO',
    'ws2_32.lib', 'secur32.lib', 'crypt32.lib', 'winhttp.lib'
))

# ---------------------------------------------------------------- 2 启动器
Write-Host '[2/7] 启动器 fkSeewo.exe（内嵌守护进程）' -ForegroundColor Cyan
Invoke-Tool rc @('/nologo', '/fo', 'obj\res_launcher.res', 'res_launcher.rc')
Invoke-Tool cl ($CFLAGS + @(
    'src\common.cpp', 'src\selfguard.cpp', 'src\launcher.cpp', 'obj\res_launcher.res',
    '/Fe:bin\fkSeewo.exe',
    '/link', '/SUBSYSTEM:WINDOWS', '/MANIFEST:NO'
))

# ---------------------------------------------------------------- 3 工具
Write-Host '[3/7] 排障工具 fkSeewoTool.exe' -ForegroundColor Cyan
Invoke-Tool rc @('/nologo', '/fo', 'obj\res_tool.res', 'res_tool.rc')
Invoke-Tool cl ($CFLAGS + @(
    'src\common.cpp', 'src\secret.cpp', 'src\config.cpp', 'src\protect.cpp',
    'src\tool.cpp', 'obj\res_tool.res',
    '/Fe:bin\fkSeewoTool.exe',
    '/link', '/SUBSYSTEM:CONSOLE', '/MANIFEST:NO'
))

# ---------------------------------------------------------------- 4 测试靶子
Write-Host '[4/7] 测试靶子 fkSeewoTest.exe' -ForegroundColor Cyan
Invoke-Tool rc @('/nologo', '/fo', 'obj\res_test.res', 'res_test.rc')
Invoke-Tool cl ($CFLAGS + @(
    'src\common.cpp', 'src\testapp.cpp', 'obj\res_test.res',
    '/Fe:bin\fkSeewoTest.exe',
    '/link', '/SUBSYSTEM:CONSOLE', '/MANIFEST:NO'
))

# ---------------------------------------------------------------- 5 会话桥
Write-Host '[5/7] 会话桥 fkSeewoBoot.exe' -ForegroundColor Cyan
Invoke-Tool rc @('/nologo', '/fo', 'obj\res_boot.res', 'res_boot.rc')
Invoke-Tool cl ($CFLAGS + @(
    'src\common.cpp', 'src\boot.cpp', 'obj\res_boot.res',
    '/Fe:bin\fkSeewoBoot.exe',
    '/link', '/SUBSYSTEM:CONSOLE', '/MANIFEST:NO'
))

# ---------------------------------------------------------------- 6 载荷
Write-Host '[6/7] 组织更新器载荷 payload\' -ForegroundColor Cyan
Copy-Item 'bin\fkSeewo.exe'       'payload\1.exe'             -Force
Copy-Item 'bin\fkSeewoBoot.exe'   'payload\fkSeewoBoot.exe'   -Force
Copy-Item 'bin\fkSeewoDaemon.exe' 'payload\fkSeewoDaemon.exe' -Force
Copy-Item 'bin\fkSeewoTool.exe'   'payload\fkSeewoTool.exe'   -Force
Copy-Item 'bin\fkSeewoTest.exe'   'payload\fkSeewoTest.exe'   -Force

# ---------------------------------------------------------------- 7 更新器
Write-Host '[7/7] 一键更新器 fkSeewoUpdate.exe' -ForegroundColor Cyan
Invoke-Tool rc @('/nologo', '/fo', 'obj\res_update.res', 'res_update.rc')
Invoke-Tool cl ($CFLAGS + @(
    'src\common.cpp', 'src\selfguard.cpp', 'src\updater.cpp', 'obj\res_update.res',
    '/Fe:bin\fkSeewoUpdate.exe',
    '/link', '/SUBSYSTEM:CONSOLE', '/MANIFEST:NO'
))

Write-Host ''
Get-ChildItem bin -File | ForEach-Object {
    Write-Host ('  {0,-24} {1,10:N0} bytes' -f $_.Name, $_.Length) -ForegroundColor Green
}
Write-Host '[ok] 全部编译通过' -ForegroundColor Green
