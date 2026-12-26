# mkcfg.ps1 - 把 config\fkSeewo.cfg 用口令派生密钥加密成 C++ 头文件
#
#   在 build.ps1 / build-release.ps1 里第一步自动跑：
#     powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\mkcfg.ps1
#
# 产物（都是密文/混淆字节，源码与发版包里都没有口令明文、没有配置明文）：
#   src\gen_secret.h   口令的混淆字节 + SHA-256 校验值 + PBKDF2 盐/迭代数
#   src\gen_cfg.h      配置密文（AES-256-CBC + HMAC-SHA256，格式与 src\secret.cpp 一致）
#
# 格式（与 C++ 侧逐字节一致）：
#   blob = "FKC" 0x03 0x00 | iv[16] | ctLen(uint32 LE) | ct | hmac[32]
#   hmac = HMAC-SHA256(macKey, blob[0 .. 末尾-32])
#   keyMat = PBKDF2-HMAC-SHA256(utf16le(口令), salt, iters, 64)  -> [0..31]=AES key, [32..63]=HMAC key
[CmdletBinding()]
param(
    [string]$Root,
    [string]$CfgFile,
    [string]$OutDir
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrEmpty($Root)) { $Root = Split-Path -Parent $PSScriptRoot }
if ([string]::IsNullOrEmpty($CfgFile)) { $CfgFile = Join-Path $Root 'config\fkSeewo.cfg' }
if ([string]::IsNullOrEmpty($OutDir)) { $OutDir = Join-Path $Root 'src' }

# ---- 口令（只存在于构建机，不写进任何 exe 明文）---------------------------
$Password = 'FkSeewo!!6767'
# 混淆掩码：与 src\secret.cpp 里的 kPwMask 必须逐字节一致
$PwMask = [byte[]](0x9E, 0x31, 0x7B, 0xC4, 0x2D, 0x88, 0x53, 0xE0,
                   0x6A, 0x0F, 0xB7, 0x42, 0xD9, 0x25, 0x8C, 0x64)
$CfgSalt = [Text.Encoding]::ASCII.GetBytes('fkSeewo|cfg|v3|!')   # 16 字节
$Iterations = 150000

if ($CfgSalt.Length -ne 16) { throw "salt 长度必须 16 字节，实际 $($CfgSalt.Length)" }
if (-not (Test-Path -LiteralPath $CfgFile)) { throw "找不到配置源：$CfgFile" }

function Array-ToCpp {
    param([byte[]]$Bytes, [string]$Name, [string]$Type = 'static const unsigned char')
    $sb = New-Object Text.StringBuilder
    [void]$sb.AppendLine("$Type $Name[] = {")
    for ($i = 0; $i -lt $Bytes.Length; $i += 12) {
        $end = [Math]::Min($i + 11, $Bytes.Length - 1)
        $part = @()
        for ($j = $i; $j -le $end; $j++) { $part += ('0x{0:X2}' -f $Bytes[$j]) }
        $line = '    ' + ($part -join ', ')
        if ($end -lt $Bytes.Length - 1) { $line += ',' }
        [void]$sb.AppendLine($line)
    }
    [void]$sb.AppendLine('};')
    return $sb.ToString()
}

function Derive-KeyMaterial {
    param([byte[]]$PwBytes, [byte[]]$Salt, [int]$Iters)
    $kdf = New-Object Security.Cryptography.Rfc2898DeriveBytes(
        $PwBytes, $Salt, $Iters, [Security.Cryptography.HashAlgorithmName]::SHA256)
    try { return $kdf.GetBytes(64) } finally { $kdf.Dispose() }
}

# ---------------------------------------------------------------- 1 口令混淆
$pwBytes = [Text.Encoding]::Unicode.GetBytes($Password)          # UTF-16LE
$obf = New-Object byte[] $pwBytes.Length
for ($i = 0; $i -lt $pwBytes.Length; $i++) {
    $obf[$i] = $pwBytes[$i] -bxor $PwMask[$i % $PwMask.Length]
}
$sha = [Security.Cryptography.SHA256]::Create()
try { $pwHash = $sha.ComputeHash($pwBytes) } finally { $sha.Dispose() }

# ---------------------------------------------------------------- 2 配置加密
$keyMat = Derive-KeyMaterial -PwBytes $pwBytes -Salt $CfgSalt -Iters $Iterations
$encKey = New-Object byte[] 32
$macKey = New-Object byte[] 32
[Array]::Copy($keyMat, 0, $encKey, 0, 32)
[Array]::Copy($keyMat, 32, $macKey, 0, 32)
[Array]::Clear($keyMat, 0, $keyMat.Length)

$plain = [IO.File]::ReadAllBytes($CfgFile)

$iv = New-Object byte[] 16
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($iv) } finally { $rng.Dispose() }

$aes = [Security.Cryptography.Aes]::Create()
$aes.Mode    = [Security.Cryptography.CipherMode]::CBC
$aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
$aes.KeySize = 256
$aes.Key     = $encKey
$aes.IV      = $iv
try {
    $enc = $aes.CreateEncryptor()
    $ct = $enc.TransformFinalBlock($plain, 0, $plain.Length)
    $enc.Dispose()
} finally { $aes.Dispose() }

$ms = New-Object IO.MemoryStream
$bw = New-Object IO.BinaryWriter($ms)
try {
    $bw.Write([byte[]](0x46, 0x4B, 0x43, 0x03, 0x00))     # "FKC" + version 3
    $bw.Write($iv)
    $bw.Write([uint32]$ct.Length)
    $bw.Write($ct)
    $bw.Flush()
} finally { $bw.Dispose() }
$head = $ms.ToArray()
$ms.Dispose()

$hmac = [Security.Cryptography.HMACSHA256]::new($macKey)
try { $tag = $hmac.ComputeHash($head) } finally { $hmac.Dispose() }

$blob = New-Object byte[] ($head.Length + 32)
[Array]::Copy($head, 0, $blob, 0, $head.Length)
[Array]::Copy($tag, 0, $blob, $head.Length, 32)

# 立刻擦掉内存里的密钥材料
[Array]::Clear($encKey, 0, $encKey.Length)
[Array]::Clear($macKey, 0, $macKey.Length)
[Array]::Clear($pwBytes, 0, $pwBytes.Length)

# ---------------------------------------------------------------- 3 写头文件
$date = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
$cfgSize = (Get-Item -LiteralPath $CfgFile).Length

$pwArrayText = Array-ToCpp -Bytes $obf -Name 'kPwObfuscated'

$secretHeader = @"
// gen_secret.h - 由 tools/mkcfg.ps1 生成（$date），不要手改
// 口令只以混淆字节形式存在；运行期临时重建、PBKDF2 派生完立刻擦除。
#pragma once

$pwArrayText
static const unsigned int  kPwObfuscatedLen = $($obf.Length);
static const unsigned char kPwMask[16] = {
$(($PwMask | ForEach-Object { '0x{0:X2}' -f $_ }) -join ', ')
};
static const unsigned char kPwSha256[32] = {
$(($pwHash | ForEach-Object { '0x{0:X2}' -f $_ }) -join ', ')
};
static const unsigned char kCfgSalt[16] = {
$(($CfgSalt | ForEach-Object { '0x{0:X2}' -f $_ }) -join ', ')
};
static const unsigned int  kCfgIterations = $Iterations;
"@

$cfgHeader = @"
// gen_cfg.h - 由 tools/mkcfg.ps1 生成（$date），不要手改
// 配置密文：AES-256-CBC + HMAC-SHA256，口令派生密钥（见 src\secret.cpp）
// 明文长度 $cfgSize 字节，密文 $($blob.Length) 字节
#pragma once

$(Array-ToCpp -Bytes $blob -Name 'kCfgBlob')
static const unsigned int kCfgBlobSize = $($blob.Length);
"@

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
# 无 BOM，UTF-8（头文件里只有 ASCII）
$utf8 = New-Object Text.UTF8Encoding($false)
[IO.File]::WriteAllText((Join-Path $OutDir 'gen_secret.h'), $secretHeader, $utf8)
[IO.File]::WriteAllText((Join-Path $OutDir 'gen_cfg.h'), $cfgHeader, $utf8)

Write-Host "[mkcfg] 口令混淆 $($obf.Length) 字节 / 配置明文 $cfgSize 字节 -> 密文 $($blob.Length) 字节"
Write-Host "[mkcfg] 已生成 src\gen_secret.h、src\gen_cfg.h"
