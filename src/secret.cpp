// secret.cpp - PBKDF2 / AES-256-CBC / HMAC-SHA256（全部走 CNG，Win7+）
#include "secret.h"
#include "common.h"
#include "gen_secret.h"

#include <windows.h>
#include <bcrypt.h>

#include <cstring>

#pragma comment(lib, "bcrypt.lib")

namespace fk {
namespace {

const unsigned char kBlobMagic[3] = { 'F', 'K', 'C' };
const unsigned char kBlobVersion = 3;
constexpr size_t kIvLen  = 16;
constexpr size_t kMacLen = 32;
constexpr size_t kHeadLen = 3 + 1 + 1 + kIvLen + 4;   // magic + ver + rsv + iv + ctLen

bool BcOk(LONG st) { return st >= 0; }                // NT_SUCCESS

bool CtEqual(const unsigned char* a, const unsigned char* b, size_t n) {
    unsigned char d = 0;
    for (size_t i = 0; i < n; ++i) d |= (unsigned char)(a[i] ^ b[i]);
    return d == 0;
}

// 口令明文只在这一个缓冲里出现
std::vector<unsigned char> PasswordBytes() {
    std::vector<unsigned char> out(kPwObfuscatedLen);
    for (unsigned int i = 0; i < kPwObfuscatedLen; ++i)
        out[i] = (unsigned char)(kPwObfuscated[i] ^ kPwMask[i % sizeof(kPwMask)]);
    return out;
}

bool Pbkdf2(const std::vector<unsigned char>& pw, const unsigned char* salt, size_t saltLen,
            unsigned int iters, std::vector<unsigned char>& out, size_t want) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!BcOk(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                          BCRYPT_ALG_HANDLE_HMAC_FLAG)))
        return false;
    out.assign(want, 0);
    LONG st = BCryptDeriveKeyPBKDF2(alg, (PUCHAR)pw.data(), (ULONG)pw.size(),
                                    (PUCHAR)salt, (ULONG)saltLen,
                                    (ULONGLONG)iters, out.data(), (ULONG)out.size(), 0);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (!BcOk(st)) {
        SecureWipe(out.data(), out.size());
        out.clear();
        return false;
    }
    return true;
}

bool HmacSha256(const unsigned char* key, size_t keyLen,
                const unsigned char* data, size_t dataLen,
                unsigned char out[32]) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!BcOk(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                          BCRYPT_ALG_HANDLE_HMAC_FLAG)))
        return false;

    DWORD objLen = 0, cb = 0;
    BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cb, 0);
    std::vector<unsigned char> obj(objLen ? objLen : 256);

    BCRYPT_HASH_HANDLE h = nullptr;
    bool ok = false;
    if (BcOk(BCryptCreateHash(alg, &h, obj.data(), (ULONG)obj.size(),
                              (PUCHAR)key, (ULONG)keyLen, 0))) {
        ok = BcOk(BCryptHashData(h, (PUCHAR)data, (ULONG)dataLen, 0)) &&
             BcOk(BCryptFinishHash(h, out, 32, 0));
        BCryptDestroyHash(h);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

bool AesCbc(bool encrypt, const std::vector<unsigned char>& key, const unsigned char iv[16],
            const std::vector<unsigned char>& in, std::vector<unsigned char>& out) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!BcOk(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0)))
        return false;

    bool ok = false;
    if (BcOk(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC,
                               sizeof(BCRYPT_CHAIN_MODE_CBC), 0))) {
        DWORD objLen = 0, cb = 0;
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cb, 0);
        std::vector<unsigned char> keyObj(objLen ? objLen : 512);

        BCRYPT_KEY_HANDLE k = nullptr;
        if (BcOk(BCryptGenerateSymmetricKey(alg, &k, keyObj.data(), (ULONG)keyObj.size(),
                                            (PUCHAR)key.data(), (ULONG)key.size(), 0))) {
            unsigned char ivCopy[16];
            ULONG produced = 0;
            const ULONG flags = BCRYPT_BLOCK_PADDING;
            if (encrypt) {
                // 输出最多 = 输入 + 一个块（PKCS7 补齐）
                out.assign(in.size() + 16, 0);
                memcpy(ivCopy, iv, sizeof(ivCopy));
                LONG st = BCryptEncrypt(k, (PUCHAR)in.data(), (ULONG)in.size(), nullptr,
                                        ivCopy, sizeof(ivCopy), out.data(), (ULONG)out.size(),
                                        &produced, flags);
                ok = BcOk(st);
                if (ok) out.resize(produced);
            } else {
                out.assign(in.size() + 16, 0);
                memcpy(ivCopy, iv, sizeof(ivCopy));
                LONG st = BCryptDecrypt(k, (PUCHAR)in.data(), (ULONG)in.size(), nullptr,
                                        ivCopy, sizeof(ivCopy), out.data(), (ULONG)out.size(),
                                        &produced, flags);
                ok = BcOk(st);
                if (ok) out.resize(produced);
            }
            BCryptDestroyKey(k);
        }
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

bool RandomBytes(unsigned char* out, size_t n) {
    return BcOk(BCryptGenRandom(nullptr, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

} // namespace

void SecureWipe(void* p, size_t n) {
    if (!p || !n) return;
    SecureZeroMemory(p, n);
}

bool SecretPasswordOk(const std::wstring& pw) {
    std::vector<unsigned char> want = PasswordBytes();
    bool ok = false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BcOk(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        DWORD objLen = 0, cb = 0;
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cb, 0);
        std::vector<unsigned char> obj(objLen ? objLen : 256);
        BCRYPT_HASH_HANDLE h = nullptr;
        if (BcOk(BCryptCreateHash(alg, &h, obj.data(), (ULONG)obj.size(), nullptr, 0, 0))) {
            unsigned char dig[32]{};
            LONG st = BCryptHashData(h, (PUCHAR)pw.data(), (ULONG)(pw.size() * sizeof(wchar_t)), 0);
            if (BcOk(st)) {
                st = BCryptFinishHash(h, dig, sizeof(dig), 0);
                if (BcOk(st) && pw.size() * sizeof(wchar_t) == want.size())
                    ok = CtEqual(dig, kPwSha256, 32);
            }
            SecureWipe(dig, sizeof(dig));
            BCryptDestroyHash(h);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    SecureWipe(want.data(), want.size());
    return ok;
}

std::vector<unsigned char> SecretKeyMaterial() {
    std::vector<unsigned char> km;
    std::vector<unsigned char> pw = PasswordBytes();
    Pbkdf2(pw, kCfgSalt, sizeof(kCfgSalt), kCfgIterations, km, 64);
    SecureWipe(pw.data(), pw.size());
    return km;
}

bool SecretSeal(const std::vector<unsigned char>& plain, std::vector<unsigned char>& blob) {
    blob.clear();
    std::vector<unsigned char> km = SecretKeyMaterial();
    if (km.size() != 64) return false;

    std::vector<unsigned char> aesKey(km.begin(), km.begin() + 32);
    unsigned char iv[16]{};
    bool ok = RandomBytes(iv, sizeof(iv));

    std::vector<unsigned char> ct;
    if (ok) ok = AesCbc(true, aesKey, iv, plain, ct);
    if (ok) {
        blob.resize(kHeadLen + ct.size() + kMacLen, 0);
        size_t p = 0;
        memcpy(&blob[p], kBlobMagic, 3); p += 3;
        blob[p++] = kBlobVersion;
        blob[p++] = 0;
        memcpy(&blob[p], iv, sizeof(iv)); p += sizeof(iv);
        uint32_t len = (uint32_t)ct.size();
        memcpy(&blob[p], &len, 4); p += 4;
        memcpy(&blob[p], ct.data(), ct.size()); p += ct.size();
        ok = HmacSha256(&km[32], 32, blob.data(), p, &blob[p]);
        if (!ok) blob.clear();
    }
    SecureWipe(km.data(), km.size());
    SecureWipe(aesKey.data(), aesKey.size());
    return ok;
}

bool SecretUnseal(const std::vector<unsigned char>& blob, std::vector<unsigned char>& plain) {
    plain.clear();
    if (blob.size() < kHeadLen + kMacLen) return false;
    if (memcmp(blob.data(), kBlobMagic, 3) != 0) return false;
    if (blob[3] != kBlobVersion) return false;

    const size_t body = blob.size() - kMacLen;
    uint32_t ctLen = 0;
    memcpy(&ctLen, &blob[3 + 1 + 1 + kIvLen], 4);
    if (kHeadLen + ctLen != body) return false;

    std::vector<unsigned char> km = SecretKeyMaterial();
    if (km.size() != 64) return false;

    unsigned char mac[32]{};
    bool ok = HmacSha256(&km[32], 32, blob.data(), body, mac) &&
              CtEqual(mac, &blob[body], kMacLen);
    if (ok) {
        std::vector<unsigned char> aesKey(km.begin(), km.begin() + 32);
        std::vector<unsigned char> ct(&blob[kHeadLen], &blob[kHeadLen] + ctLen);
        ok = AesCbc(false, aesKey, &blob[3 + 1 + 1], ct, plain);
        SecureWipe(aesKey.data(), aesKey.size());
    }
    SecureWipe(km.data(), km.size());
    if (!ok) {
        SecureWipe(plain.data(), plain.size());
        plain.clear();
    }
    return ok;
}

bool SecretSign(const std::vector<unsigned char>& msg, std::vector<unsigned char>& mac) {
    mac.clear();
    std::vector<unsigned char> km = SecretKeyMaterial();
    if (km.size() != 64) return false;
    mac.assign(32, 0);
    bool ok = HmacSha256(&km[32], 32, msg.data(), msg.size(), mac.data());
    SecureWipe(km.data(), km.size());
    if (!ok) mac.clear();
    return ok;
}

bool SecretSignValid(const std::vector<unsigned char>& msg, const std::vector<unsigned char>& mac) {
    std::vector<unsigned char> want;
    if (!SecretSign(msg, want)) return false;
    bool ok = want.size() == mac.size() && CtEqual(want.data(), mac.data(), mac.size());
    SecureWipe(want.data(), want.size());
    return ok;
}

std::wstring SecretToHex(const std::vector<unsigned char>& data) {
    static const wchar_t* kHex = L"0123456789abcdef";
    std::wstring out;
    out.reserve(data.size() * 2);
    for (unsigned char b : data) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

bool SecretFromHex(const std::wstring& hex, std::vector<unsigned char>& out) {
    out.clear();
    if (hex.size() % 2) return false;
    auto val = [](wchar_t c) -> int {
        if (c >= L'0' && c <= L'9') return c - L'0';
        if (c >= L'a' && c <= L'f') return c - L'a' + 10;
        if (c >= L'A' && c <= L'F') return c - L'A' + 10;
        return -1;
    };
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int a = val(hex[i]), b = val(hex[i + 1]);
        if (a < 0 || b < 0) { out.clear(); return false; }
        out.push_back((unsigned char)((a << 4) | b));
    }
    return true;
}

} // namespace fk
