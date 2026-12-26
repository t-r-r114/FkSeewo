<#
  clean-traces.ps1 — 清除 fkSeewo 在实体机上的全部部署 / 测试痕迹（3.0.6）

  设计原则
    * 默认只「列出要删什么」，不动物件；真正执行要显式加 -Apply。
    * 绝不强杀进程：守护进程带 RtlSetProcessIsCritical，强杀 = 蓝屏。
      正确顺序：托盘右键「停止运行并退出」（或 fkSeewoTool.exe --stop <口令>），
      确认进程消失后再 -Apply。
    * 只删本程序自己创建的东西：C:\Windows\System32\PrintIsolationHost.exe 是系统文件，
      脚本只删 GUID 子目录里的副本。

  用法（管理员 PowerShell）
    powershell -NoProfile -ExecutionPolicy Bypass -File .\clean-traces.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File .\clean-traces.ps1 -Apply
    powershell -NoProfile -ExecutionPolicy Bypass -File .\clean-traces.ps1 -Apply -PurgeDefender -PurgePrefetch

  参数
    -Apply           真正执行删除（默认 dry-run）
    -Force           进程还在也继续（不推荐：会被占用文件拖成半清理）
    -DeployDir       现场部署目录，默认 D:\1
    -PurgeDefender   移除 Defender 排除项（路径 + 进程）
    -PurgePrefetch   删除 C:\Windows\Prefetch 下 FKSEEWO*.pf
    -Log <path>      把清单/结果写到外部文件（默认不落盘，避免留新痕迹）
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$Force,
    [string]$DeployDir = 'D:\1',
    [switch]$PurgeDefender,
    [switch]$PurgePrefetch,
    [string]$Log
)

$ErrorActionPreference = 'Continue'
$script:items = New-Object System.Collections.ArrayList
$script:lines = New-Object System.Collections.ArrayList

function Say {
    param([string]$Text, [string]$Color = 'Gray')
    Write-Host $Text -ForegroundColor $Color
    [void]$script:lines.Add($Text)
}

function Add-Item {
    param([string]$Kind, [string]$Path, [string]$Name = '')
    [void]$script:items.Add([pscustomobject]@{ Kind = $Kind; Path = $Path; Name = $Name })
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-FkProcesses {
    $out = @()
    try {
        $procs = Get-CimInstance Win32_Process -ErrorAction Stop
    } catch {
        $procs = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue
    }
    foreach ($p in $procs) {
        $name = [string]$p.Name
        $path = [string]$p.ExecutablePath
        # 只按「进程名」和「可执行文件路径」判定；不看命令行——
        # 否则任何命令行里带 fkSeewo 的进程（编辑器、终端）都会被误报。
        $hit = $false
        if ($name -match '^fkSeewo') { $hit = $true }
        if ($path -and ($path -match '\\fkSeewo\\' -or $path -match '\\fkSeewo$' -or
                        $path -match '2F5A8C31-9D4B-4E77-A1C6-3B8E5D2F7A94')) { $hit = $true }
        if ($name -eq 'PrintIsolationHost.exe' -and $path -and
            ($path -match '2F5A8C31-9D4B-4E77-A1C6-3B8E5D2F7A94' -or $path -match '\\fkSeewo\\')) { $hit = $true }
        if ($hit) { $out += $p }
    }
    return $out
}

function Invoke-CleanItem {
    param($Item)

    switch ($Item.Kind) {
        'task' {
            & schtasks.exe /Delete /TN $Item.Path /F 2>$null | Out-Null
            return ($LASTEXITCODE -eq 0)
        }
        'regkey' {
            Remove-Item -LiteralPath $Item.Path -Recurse -Force -ErrorAction SilentlyContinue
            return (-not (Test-Path -LiteralPath $Item.Path))
        }
        'regvalue' {
            Remove-ItemProperty -LiteralPath $Item.Path -Name $Item.Name -Force -ErrorAction SilentlyContinue
            $v = (Get-ItemProperty -LiteralPath $Item.Path -Name $Item.Name -ErrorAction SilentlyContinue)
            return ($null -eq $v)
        }
        'pending' {
            $key = $Item.Path
            $cur = (Get-ItemProperty -LiteralPath $key -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
            if (-not $cur) { return $true }
            $keep = New-Object System.Collections.ArrayList
            for ($i = 0; $i -lt $cur.Count; $i += 2) {
                $a = [string]$cur[$i]
                $b = if ($i + 1 -lt $cur.Count) { [string]$cur[$i + 1] } else { '' }
                if (($a -match 'fkSeewo') -or ($b -match 'fkSeewo')) { continue }
                [void]$keep.Add($a); [void]$keep.Add($b)
            }
            if ($keep.Count -eq 0) {
                Remove-ItemProperty -LiteralPath $key -Name PendingFileRenameOperations -Force -ErrorAction SilentlyContinue
            } else {
                Set-ItemProperty -LiteralPath $key -Name PendingFileRenameOperations -Value ([string[]]$keep) -Type MultiString -Force
            }
            return $true
        }
        'defender' {
            try { Remove-MpPreference -ExclusionPath $Item.Name -ErrorAction SilentlyContinue } catch { }
            try { Remove-MpPreference -ExclusionProcess $Item.Name -ErrorAction SilentlyContinue } catch { }
            Remove-ItemProperty -LiteralPath $Item.Path -Name $Item.Name -Force -ErrorAction SilentlyContinue
            return $true
        }
        'dir' {
            $p = $Item.Path
            try {
                Get-ChildItem -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue |
                    ForEach-Object { try { $_.Attributes = 'Normal' } catch { } }
                Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop
            } catch {
                & cmd.exe /c "rd /s /q `"$p`"" 2>$null | Out-Null
            }
            return (-not (Test-Path -LiteralPath $p))
        }
        'file' {
            $p = $Item.Path
            try { (Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue).Attributes = 'Normal' } catch { }
            Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue
            return (-not (Test-Path -LiteralPath $p))
        }
        default {
            return $false
        }
    }
}

# ---------------------------------------------------------------------------
Say '==== fkSeewo 痕迹清理（3.0.6） ====' 'Cyan'
if ($Apply) { Say '模式：APPLY（会真的删除）' 'Cyan' } else { Say '模式：DRY-RUN（只列清单）' 'Cyan' }
Say ('部署目录：' + $DeployDir)

if ($Apply -and -not (Test-Admin)) {
    Say '[-] 需要管理员：C:\Windows 落点 / 计划任务 / HKLM 都要管理员。请用管理员 PowerShell 重跑。' 'Red'
    exit 10
}

$guid        = '{2F5A8C31-9D4B-4E77-A1C6-3B8E5D2F7A94}'
$localApp    = $env:LOCALAPPDATA
$programData = $env:ProgramData
$windir      = $env:windir
if (-not $windir) { $windir = 'C:\Windows' }

# ---------------------------------------------------------------------------
Say ''
Say '[1] 进程检查（不杀；强杀 = 蓝屏）' 'Yellow'
$procs = Get-FkProcesses
if ($procs.Count -eq 0) {
    Say '    (无)'
} else {
    foreach ($p in $procs) {
        Say ('    pid={0,-6} {1}  {2}' -f $p.ProcessId, $p.Name, $p.ExecutablePath)
    }
    Say '    [!] 进程还在跑：先托盘「停止运行并退出」，或 fkSeewoTool.exe --stop <口令>。' 'Red'
    if ($Apply -and -not $Force) {
        Say '[-] 已中止（可加 -Force 强行继续，但不推荐）。' 'Red'
        exit 11
    }
}

# ---------------------------------------------------------------------------
Say ''
Say '[2] 计划任务' 'Yellow'
$tasks = @()
try {
    $tasks = Get-ScheduledTask -ErrorAction Stop | Where-Object {
        $_.TaskName -like '*fkSeewo*' -or $_.TaskName -like '*WindowGuard*'
    }
} catch {
    $raw = & schtasks.exe /Query /FO CSV /NH 2>$null
    foreach ($line in $raw) {
        if ($line -match 'fkSeewo|WindowGuard') {
            $n = ($line -split '","')[0].Trim('"')
            $tasks += [pscustomobject]@{ TaskName = $n; TaskPath = '' }
        }
    }
}
if (-not $tasks -or $tasks.Count -eq 0) {
    Say '    (无)'
} else {
    foreach ($t in $tasks) {
        $full = ($t.TaskPath + $t.TaskName)
        Add-Item -Kind task -Path $full
        Say ('    删除计划任务：' + $full)
    }
}

# ---------------------------------------------------------------------------
Say ''
Say '[3] 注册表' 'Yellow'

$ifeo = @(
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\shutdown.exe',
    'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\shutdown.exe'
)
foreach ($k in $ifeo) {
    if (Test-Path -LiteralPath $k) {
        $dbg = (Get-ItemProperty -LiteralPath $k -Name Debugger -ErrorAction SilentlyContinue).Debugger
        if ($dbg -and $dbg -match 'fkSeewoPowerGate') {
            Add-Item -Kind regvalue -Path $k -Name 'Debugger'
            Say ('    删除 IFEO Debugger：' + $k)
        }
    }
}

foreach ($k in @('HKLM:\SOFTWARE\fkSeewo', 'HKLM:\SOFTWARE\WOW6432Node\fkSeewo', 'HKCU:\SOFTWARE\fkSeewo')) {
    if (Test-Path -LiteralPath $k) {
        Add-Item -Kind regkey -Path $k
        Say ('    删除注册表键：' + $k)
    }
}

$runKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
)
foreach ($rk in $runKeys) {
    if (-not (Test-Path -LiteralPath $rk)) { continue }
    $props = Get-ItemProperty -LiteralPath $rk -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($pr in $props.PSObject.Properties) {
        if ($pr.Name -like 'PS*') { continue }
        if ([string]$pr.Value -match 'fkSeewo|WindowGuard') {
            Add-Item -Kind regvalue -Path $rk -Name $pr.Name
            Say ('    删除自启项：{0} \ {1} = {2}' -f $rk, $pr.Name, $pr.Value)
        }
    }
}

$pfrKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
$pfr = (Get-ItemProperty -LiteralPath $pfrKey -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
if ($pfr -and (($pfr -join "`n") -match 'fkSeewo')) {
    Add-Item -Kind pending -Path $pfrKey
    Say '    清理 PendingFileRenameOperations 里的 fkSeewo 待删项'
}

# ---------------------------------------------------------------------------
Say ''
Say '[4] 文件与目录' 'Yellow'

$dirs = New-Object System.Collections.ArrayList
if ($localApp)    { [void]$dirs.Add((Join-Path $localApp 'fkSeewo')) }
if ($programData) { [void]$dirs.Add((Join-Path $programData 'fkSeewo')) }
[void]$dirs.Add((Join-Path $windir "System32\WindowsPowerShell\v1.0\Modules\$guid"))
[void]$dirs.Add((Join-Path $windir "System32\spool\drivers\x64\3\$guid"))
[void]$dirs.Add((Join-Path $windir "System32\spool\drivers\W32X86\3\$guid"))

foreach ($d in $dirs) {
    if (Test-Path -LiteralPath $d) {
        Add-Item -Kind dir -Path $d
        Say ('    删除目录：' + $d)
    }
}

if (Test-Path -LiteralPath $DeployDir) {
    foreach ($pat in @('1.exe', 'fkSeewo*.exe', 'fkSeewo*.dll', 'WindowGuard*.exe', '*.ini', 'task.xml')) {
        Get-ChildItem -LiteralPath $DeployDir -Filter $pat -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            Add-Item -Kind file -Path $_.FullName
            Say ('    删除文件：' + $_.FullName)
        }
    }
    $backup = Join-Path $DeployDir 'backup'
    if (Test-Path -LiteralPath $backup) {
        Add-Item -Kind dir -Path $backup
        Say ('    删除目录：' + $backup)
    }
}

if ($env:TEMP) {
    Get-ChildItem -LiteralPath $env:TEMP -Filter 'fkSeewo*' -Force -ErrorAction SilentlyContinue | ForEach-Object {
        Add-Item -Kind file -Path $_.FullName
        Say ('    删除临时件：' + $_.FullName)
    }
}

foreach ($base in @($localApp, $programData, 'C:\Program Files', 'C:\Program Files (x86)', 'D:\')) {
    if (-not $base) { continue }
    $old = Join-Path $base 'WindowGuard'
    if (Test-Path -LiteralPath $old) {
        Add-Item -Kind dir -Path $old
        Say ('    删除旧版目录：' + $old)
    }
}

if ($PurgePrefetch) {
    $pf = Join-Path $windir 'Prefetch'
    if (Test-Path -LiteralPath $pf) {
        Get-ChildItem -LiteralPath $pf -Filter 'FKSEEWO*.pf' -Force -ErrorAction SilentlyContinue | ForEach-Object {
            Add-Item -Kind file -Path $_.FullName
            Say ('    删除 Prefetch：' + $_.FullName)
        }
    }
}

# ---------------------------------------------------------------------------
if ($PurgeDefender) {
    Say ''
    Say '[5] Defender 排除项' 'Yellow'
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths',
                     'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes')) {
        if (-not (Test-Path -LiteralPath $k)) { continue }
        $props = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($pr in $props.PSObject.Properties) {
            if ($pr.Name -like 'PS*') { continue }
            $n = $pr.Name
            $hit = ($n -match 'fkSeewo|WindowGuard|PrintIsolationHost|2F5A8C31-9D4B-4E77-A1C6-3B8E5D2F7A94') -or
                   ($n -match '(^|\\)1\.exe$') -or
                   ($n -match [regex]::Escape($DeployDir))
            if (-not $hit) { continue }
            Add-Item -Kind defender -Path $k -Name $n
            Say ('    移除排除项：' + $n)
        }
    }
}

# ---------------------------------------------------------------------------
Say ''
if (-not $Apply) {
    Say ('[i] DRY-RUN：共 {0} 项待处理。确认后加 -Apply 执行。' -f $script:items.Count) 'Cyan'
    if ($script:items.Count -eq 0) { Say '[i] 没有发现本程序的痕迹。' }
    if ($Log) { [IO.File]::WriteAllLines($Log, $script:lines) }
    exit 0
}

Say '[执行]' 'Yellow'
$okCount = 0; $failCount = 0
foreach ($it in $script:items) {
    try {
        $r = Invoke-CleanItem -Item $it
        if ($r) { $okCount++;  Say ('    [ok]   ' + $it.Kind + ' :: ' + $it.Path + ' ' + $it.Name) 'Green' }
        else    { $failCount++; Say ('    [fail] ' + $it.Kind + ' :: ' + $it.Path + ' ' + $it.Name) 'Red' }
    } catch {
        $failCount++
        Say ('    [fail] ' + $it.Path + '  (' + $_.Exception.Message + ')') 'Red'
    }
}

Say ''
Say ('[完成] 成功 {0} 项，失败 {1} 项。' -f $okCount, $failCount) 'Cyan'
if ($failCount -gt 0) {
    Say '[!] 失败项一般是被占用 / 权限不足：注销或重启后再跑一次 -Apply。' 'Yellow'
}
Say '[i] 建议重启一次，彻底落地句柄、Prefetch 与待删项。'
Say '[i] 重启后确认：%LOCALAPPDATA%\fkSeewo、%ProgramData%\fkSeewo、计划任务 fkSeewo Boot、shutdown.exe 的 IFEO 都不存在。'

if ($Log) { [IO.File]::WriteAllLines($Log, $script:lines) }
exit 0
