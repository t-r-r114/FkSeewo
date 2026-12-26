# mkhook.ps1 - 把注入件 / 关机拦截件生成成 C++ 头文件（src\gen_hook.h）
#   用法： powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\mkhook.ps1
#   缺哪个文件就把对应数组生成长度 0（代码里用 *Size > 0 判断），不会中断整条构建。
param(
    [string]$Dll         = 'bin\fkSeewoCastHook.dll',
    [string]$Exe         = 'bin\fkSeewoInject.exe',
    [string]$Dll64       = 'bin\fkSeewoCastHook64.dll',
    [string]$Exe64       = 'bin\fkSeewoInject64.exe',
    [string]$PowerDll    = 'bin\fkSeewoPowerHook.dll',
    [string]$PowerDll64  = 'bin\fkSeewoPowerHook64.dll',
    [string]$PowerGate   = 'bin\fkSeewoPowerGate.exe',
    [string]$Out         = 'src\gen_hook.h'
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if ([string]::IsNullOrEmpty($root)) { $root = (Get-Location).ProviderPath }
$proj = Split-Path $root -Parent

function Resolve([string]$p) { if ([System.IO.Path]::IsPathRooted($p)) { $p } else { Join-Path $proj $p } }
$outPath = Resolve $Out

foreach ($f in @($Dll, $Exe)) {
    if (-not (Test-Path -LiteralPath (Resolve $f))) { throw "找不到 $f（先编译 32 位注入件）" }
}

function Emit-Array($sb, [string]$name, [byte[]]$bytes) {
    if (-not $bytes -or $bytes.Length -eq 0) {
        [void]$sb.AppendLine("static const unsigned char $name[] = { 0 };")
        [void]$sb.AppendLine("static const unsigned int ${name}Size = 0;")
        return
    }
    [void]$sb.AppendLine("static const unsigned char $name[] = {")
    for ($i = 0; $i -lt $bytes.Length; $i += 16) {
        $n = [Math]::Min(16, $bytes.Length - $i)
        $hex = ($bytes[$i..($i + $n - 1)] | ForEach-Object { '0x{0:x2}' -f $_ }) -join ','
        [void]$sb.AppendLine("    $hex,")
    }
    [void]$sb.AppendLine('};')
    [void]$sb.AppendLine("static const unsigned int ${name}Size = $($bytes.Length);")
}

function Read-Bytes([string]$p) {
    $full = Resolve $p
    if (Test-Path -LiteralPath $full) { return [System.IO.File]::ReadAllBytes($full) }
    return [byte[]]@()
}

$dllBytes      = Read-Bytes $Dll
$exeBytes      = Read-Bytes $Exe
$dll64Bytes    = Read-Bytes $Dll64
$exe64Bytes    = Read-Bytes $Exe64
$powerBytes    = Read-Bytes $PowerDll
$power64Bytes  = Read-Bytes $PowerDll64
$gateBytes     = Read-Bytes $PowerGate

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('// gen_hook.h - 由 tools\mkhook.ps1 生成，不要手改')
[void]$sb.AppendLine('// 内嵌载荷：文字广播钩子/注入器（32+64）、关机拦截钩子（32+64）、shutdown.exe 网关')
[void]$sb.AppendLine('#pragma once')
Emit-Array $sb 'kHookDll' $dllBytes
Emit-Array $sb 'kInjectExe' $exeBytes
Emit-Array $sb 'kHookDll64' $dll64Bytes
Emit-Array $sb 'kInjectExe64' $exe64Bytes
Emit-Array $sb 'kPowerHook' $powerBytes
Emit-Array $sb 'kPowerHook64' $power64Bytes
Emit-Array $sb 'kPowerGate' $gateBytes

[System.IO.File]::WriteAllText($outPath, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
Write-Host ("[ok] cast x86 {0:N0}/{1:N0}  x64 {2:N0}/{3:N0}  power x86 {4:N0} x64 {5:N0} gate {6:N0} -> {7}" -f `
    $dllBytes.Length, $exeBytes.Length, $dll64Bytes.Length, $exe64Bytes.Length, `
    $powerBytes.Length, $power64Bytes.Length, $gateBytes.Length, $outPath) -ForegroundColor Green
