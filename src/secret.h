// secret.h - 口令与加密底座（无任何明文口令、无明文配置）
//
// 口令（部署口令，所有加密操作共用）：
//   * 只以「掩码异或后的 UTF-16LE 字节」存在于二进制里（tools/mkcfg.ps1 生成 gen_secret.h）
//   * 校验：SHA-256(UTF-16LE) 常量时间比对
//   * 派生：PBKDF2-HMAC-SHA256(salt, 150000 次) → 64 字节（AES key ‖ HMAC key）
//   * 明文只在派生用的一次性缓冲里存活，用完 SecureWipe 擦掉
#pragma once

#include <string>
#include <vector>

namespace fk {

void SecureWipe(void* p, size_t n);

// 口令校验（大小写/符号逐字节敏感）
bool SecretPasswordOk(const std::wstring& pw);

// 64 字节密钥材料：前 32 = AES-256，后 32 = HMAC-SHA256
std::vector<unsigned char> SecretKeyMaterial();

// AES-256-CBC + HMAC-SHA256 封装（encrypt-then-MAC）
//   blob = "FKC" 03 00 | iv[16] | ctLen(LE32) | ct | hmac[32]
bool SecretSeal(const std::vector<unsigned char>& plain, std::vector<unsigned char>& blob);
bool SecretUnseal(const std::vector<unsigned char>& blob, std::vector<unsigned char>& plain);

// 口令密钥做 HMAC（停止令牌等）
bool SecretSign(const std::vector<unsigned char>& msg, std::vector<unsigned char>& mac);
bool SecretSignValid(const std::vector<unsigned char>& msg,
                     const std::vector<unsigned char>& mac);

std::wstring SecretToHex(const std::vector<unsigned char>& data);
bool         SecretFromHex(const std::wstring& hex, std::vector<unsigned char>& out);

} // namespace fk
