// cast.cpp - 希沃管家「文字广播」实现（原生 SChannel TLS + 手写 WebSocket + WinHTTP 转发）
//
// 为什么不用外部依赖：守护进程是 /MT 静态的纯 Win32 程序，不引 OpenSSL、不带 .NET。
//   TLS 服务端  = SChannel（自签证书在运行时生成，客户端 rejectUnauthorized:false，证书内容无所谓）
//   WebSocket   = 手写握手（Sec-WebSocket-Accept = base64(sha1(key+GUID))）+ 服务端文本帧
//   HTTP 转发   = WinHTTP 打真 SeewoCore（https://127.0.0.1:50049，忽略证书错误）
//   管家进程    = Toolhelp 快照枚举 + TerminateProcess 强杀，看门狗拉起（10s 没起来就自己拉）
#include <winsock2.h>
#include <ws2tcpip.h>

#include "cast.h"
#include "embedded.h"

#define SECURITY_WIN32
#include <security.h>
#include <schannel.h>

#include <tlhelp32.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <iphlpapi.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "iphlpapi.lib")

namespace fk {
namespace {

constexpr int    kSeewoCorePort = 50049;                  // 真 SeewoCore 的 SeewoProxyHTTP
const wchar_t*   kAssistantExe  = L"SeewoServiceAssistant.exe";
const char*      kWsGuid        = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const wchar_t*   kCertContainer = L"fkSeewoCastTls";

// ---------------------------------------------------------------------------
// 小工具
std::string Base64(const unsigned char* p, size_t n) {
    DWORD len = 0;
    if (!CryptBinaryToStringA(p, (DWORD)n, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &len))
        return {};
    std::string s(len, '\0');
    if (!CryptBinaryToStringA(p, (DWORD)n, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, &s[0], &len))
        return {};
    s.resize(len);
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == '\0')) s.pop_back();
    return s;
}

std::string WsAccept(const std::string& key) {
    std::string out;
    HCRYPTPROV prov = 0;
    if (!CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
        return out;
    HCRYPTHASH hash = 0;
    if (CryptCreateHash(prov, CALG_SHA1, 0, 0, &hash)) {
        std::string data = key + kWsGuid;
        if (CryptHashData(hash, (const BYTE*)data.data(), (DWORD)data.size(), 0)) {
            unsigned char digest[20]{};
            DWORD n = sizeof(digest);
            if (CryptGetHashParam(hash, HP_HASHVAL, digest, &n, 0)) out = Base64(digest, n);
        }
        CryptDestroyHash(hash);
    }
    CryptReleaseContext(prov, 0);
    return out;
}

std::string JsonEsc(const std::wstring& s) {
    std::wstring w;
    w.reserve(s.size());
    for (wchar_t c : s) {
        if (c == L'\r' || c == L'\n' || c == L'\t') w.push_back(L' ');
        else w.push_back(c);
    }
    std::string u = ToUtf8(w);
    std::string o;
    o.reserve(u.size() + 16);
    for (unsigned char c : u) {
        switch (c) {
        case '"':  o += "\\\""; break;
        case '\\': o += "\\\\"; break;
        case '\b': o += "\\b";  break;
        case '\f': o += "\\f";  break;
        default:
            if (c < 0x20) {
                char b[8]{};
                sprintf_s(b, "\\u%04x", (unsigned)c);
                o += b;
            } else {
                o.push_back((char)c);
            }
        }
    }
    return o;
}

std::string NarrowColor(const std::wstring& c) {
    std::wstring v = Trim(c);
    bool ok = v.size() == 7 && v[0] == L'#';
    for (size_t i = 1; ok && i < v.size(); ++i) {
        wchar_t ch = v[i];
        if (!((ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'f') || (ch >= L'A' && ch <= L'F')))
            ok = false;
    }
    return ToUtf8(ok ? v : L"#FFFFFF");
}

bool ReadBackEquals(const std::wstring& path, const std::string& text) {
    std::vector<unsigned char> raw;
    if (!ReadAllBytes(path, raw)) return false;
    return raw.size() == text.size() &&
           (text.empty() || memcmp(raw.data(), text.data(), text.size()) == 0);
}

// 写 resources\autoConfiguration.json —— 真机上最容易"写失败"的一步。
// 失败源：希沃自保护 / 集控策略 / 文件被管家占用 / 只读属性 / ACL 只给 TrustedInstaller。
// 这里按「尽量不动 ACL、只换打开方式」的顺序降级，并把最终的 Win32 码带回日志：
//   1) 覆盖已有文件（全共享），写完回读校验
//   2) 清掉只读属性再来一遍
//   3) CREATE_ALWAYS 重建
//   4) 打开 SeRestore/SeTakeOwnership 再试一遍
// 注意：不做"接管 Program Files 所有权"这种核弹动作——那会把管家自己后续升级写配置也搞坏。
bool WriteConfigFile(const std::wstring& path, const std::string& text, DWORD& lastErr) {
    lastErr = 0;
    const DWORD kAllShare = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    auto writeExisting = [&](DWORD share) -> bool {
        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, share, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            lastErr = GetLastError();
            return false;
        }
        DWORD wrote = 0;
        SetFilePointer(h, 0, nullptr, FILE_BEGIN);
        BOOL ok = WriteFile(h, text.data(), (DWORD)text.size(), &wrote, nullptr);
        if (ok && wrote == text.size()) SetEndOfFile(h);
        FlushFileBuffers(h);
        CloseHandle(h);
        if (!ok) {
            lastErr = GetLastError();
            return false;
        }
        if (wrote != text.size()) {
            lastErr = ERROR_WRITE_FAULT;
            return false;
        }
        if (!ReadBackEquals(path, text)) {
            lastErr = 0xFFFFFFFFu;   // 写成功但内容被改回去（自保护 / 还原层）
            return false;
        }
        return true;
    };

    auto createNew = [&]() -> bool {
        HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, kAllShare, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            lastErr = GetLastError();
            return false;
        }
        DWORD wrote = 0;
        BOOL ok = WriteFile(h, text.data(), (DWORD)text.size(), &wrote, nullptr);
        FlushFileBuffers(h);
        CloseHandle(h);
        if (!ok || wrote != text.size()) {
            lastErr = ok ? ERROR_WRITE_FAULT : GetLastError();
            return false;
        }
        if (!ReadBackEquals(path, text)) {
            lastErr = 0xFFFFFFFFu;
            return false;
        }
        return true;
    };

    // 1) 覆盖 + 回读
    if (writeExisting(kAllShare)) return true;

    // 2) 只读属性
    if (lastErr == ERROR_ACCESS_DENIED) {
        DWORD attr = GetFileAttributesW(path.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY)) {
            SetFileAttributesW(path.c_str(), attr & ~FILE_ATTRIBUTE_READONLY);
            Logf(L"cast: autoConfiguration.json 带只读属性，已清掉后重试");
            if (writeExisting(kAllShare)) return true;
        }
    }

    // 3) 重建
    if (createNew()) return true;

    // 4) 备份/还原类特权再试一次（不改 ACL，只借权限位）
    EnablePrivilege(SE_RESTORE_NAME);
    EnablePrivilege(SE_TAKE_OWNERSHIP_NAME);
    EnablePrivilege(SE_BACKUP_NAME);
    if (writeExisting(kAllShare)) return true;
    if (createNew()) return true;

    return false;
}

// 写失败原因 → 一句话（4294967295 = 写进去又被改回去，这条最容易在真机上出现）
std::wstring WriteFailReason(DWORD e) {
    if (e == 0xFFFFFFFFu) return L"写进去又被改回去了（自保护 / 还原层）";
    return Win32Hint(e);
}

bool SendRaw(SOCKET s, const void* data, size_t len) {
    const char* p = (const char*)data;
    while (len) {
        int n = send(s, p, (int)(len > 65536 ? 65536 : len), 0);
        if (n <= 0) return false;
        p += n;
        len -= (size_t)n;
    }
    return true;
}

bool RecvRaw(SOCKET s, std::string& out) {
    char buf[16384];
    int n = recv(s, buf, sizeof(buf), 0);
    if (n <= 0) return false;
    out.append(buf, (size_t)n);
    return true;
}

// ---------------------------------------------------------------------------
// 自签证书 + SChannel 服务端凭据
HCRYPTPROV  g_prov = 0;
PCCERT_CONTEXT g_cert = nullptr;
CredHandle  g_cred{};
bool        g_credValid = false;

bool CreateCredential(std::wstring& err) {
    HCRYPTPROV prov = 0;
    if (!CryptAcquireContextW(&prov, kCertContainer, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES,
                              CRYPT_MACHINE_KEYSET)) {
        if (GetLastError() != NTE_BAD_KEYSET ||
            !CryptAcquireContextW(&prov, kCertContainer, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES,
                                  CRYPT_MACHINE_KEYSET | CRYPT_NEWKEYSET)) {
            err = L"创建证书密钥容器失败（需要管理员）";
            return false;
        }
    }

    HCRYPTKEY key = 0;
    if (!CryptGenKey(prov, AT_KEYEXCHANGE, (2048 << 16) | CRYPT_EXPORTABLE, &key)) {
        err = L"生成 TLS 密钥失败";
        CryptReleaseContext(prov, 0);
        return false;
    }
    CryptDestroyKey(key);

    CERT_NAME_BLOB name{};
    const wchar_t* dn = L"CN=127.0.0.1";
    if (!CertStrToNameW(X509_ASN_ENCODING, dn, CERT_X500_NAME_STR, nullptr, nullptr,
                        &name.cbData, nullptr)) {
        err = L"构造证书主题失败";
        CryptReleaseContext(prov, 0);
        return false;
    }
    std::vector<BYTE> nameBuf(name.cbData);
    name.pbData = nameBuf.data();
    if (!CertStrToNameW(X509_ASN_ENCODING, dn, CERT_X500_NAME_STR, nullptr, name.pbData,
                        &name.cbData, nullptr)) {
        err = L"构造证书主题失败";
        CryptReleaseContext(prov, 0);
        return false;
    }

    CRYPT_KEY_PROV_INFO kpi{};
    kpi.pwszContainerName = const_cast<LPWSTR>(kCertContainer);
    kpi.pwszProvName      = const_cast<LPWSTR>(MS_ENH_RSA_AES_PROV_W);
    kpi.dwProvType        = PROV_RSA_AES;
    kpi.dwFlags           = CRYPT_MACHINE_KEYSET;
    kpi.dwKeySpec         = AT_KEYEXCHANGE;

    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &name, 0, &kpi, nullptr,
                                                        nullptr, nullptr, nullptr);
    if (!cert) {
        err = L"生成自签证书失败";
        CryptReleaseContext(prov, 0);
        return false;
    }

    SCHANNEL_CRED sc{};
    sc.dwVersion              = SCHANNEL_CRED_VERSION;
    sc.cCreds                 = 1;
    sc.paCred                 = &cert;
    sc.grbitEnabledProtocols  = SP_PROT_TLS1_SERVER | SP_PROT_TLS1_1_SERVER | SP_PROT_TLS1_2_SERVER;
    sc.dwFlags                = SCH_CRED_NO_SYSTEM_MAPPER;

    TimeStamp expiry{};
    SECURITY_STATUS st = AcquireCredentialsHandleW(nullptr, const_cast<LPWSTR>(UNISP_NAME_W),
                                                   SECPKG_CRED_INBOUND, nullptr, &sc, nullptr,
                                                   nullptr, &g_cred, &expiry);
    if (st != SEC_E_OK) {
        CertFreeCertificateContext(cert);
        CryptReleaseContext(prov, 0);
        err = L"AcquireCredentialsHandle 失败（" + std::to_wstring((long)st) + L"）";
        return false;
    }

    g_prov      = prov;
    g_cert      = cert;
    g_credValid = true;
    return true;
}

void FreeCredential() {
    if (g_credValid) {
        FreeCredentialsHandle(&g_cred);
        g_credValid = false;
    }
    if (g_cert) {
        CertFreeCertificateContext(g_cert);
        g_cert = nullptr;
    }
    if (g_prov) {
        CryptReleaseContext(g_prov, 0);
        g_prov = 0;
    }
}

// ---------------------------------------------------------------------------
// 连接
struct Conn {
    SOCKET          s        = INVALID_SOCKET;
    CtxtHandle      ctx{};
    bool            ctxValid = false;
    bool            hugo     = false;
    std::string     enc;      // 还没解密的 TLS 记录
    std::string     app;      // 已解密但还没消费的字节
    std::mutex      io;       // SChannel 上下文同一时刻只给一个方向用
};

std::mutex                        g_connMu;
std::vector<std::shared_ptr<Conn>> g_conns;
std::atomic<int>                  g_live{0};
std::atomic<int>                  g_hugo{0};
std::atomic<bool>                 g_srvStop{false};
SOCKET                            g_listen = INVALID_SOCKET;
int                               g_port   = 0;
// 真 SeewoCore 的 SeewoProxyHTTP 端口：VM 上是 50049，真机（绑了学校、开了端口自搜索）
// 可能是别的值。每次广播前现场探测一次，写死 50049 会出现「注入成功但永远等不到重连」。
std::atomic<int>                  g_corePort{kSeewoCorePort};
std::thread                       g_accept;

bool TlsHandshake(Conn& c, long& statusOut) {
    std::string in;
    for (;;) {
        if (in.empty() && !RecvRaw(c.s, in)) return false;

        SecBuffer     inb[2]{};
        SecBufferDesc ind{SECBUFFER_VERSION, 2, inb};
        inb[0].BufferType = SECBUFFER_TOKEN;
        inb[0].pvBuffer   = &in[0];
        inb[0].cbBuffer   = (unsigned long)in.size();
        inb[1].BufferType = SECBUFFER_EMPTY;
        inb[1].pvBuffer   = nullptr;
        inb[1].cbBuffer   = 0;

        SecBuffer     outb[1]{};
        outb[0].BufferType = SECBUFFER_TOKEN;
        SecBufferDesc outd{SECBUFFER_VERSION, 1, outb};

        ULONG     attrs = 0;
        TimeStamp ts{};
        SECURITY_STATUS st = AcceptSecurityContext(
            &g_cred, c.ctxValid ? &c.ctx : nullptr, &ind,
            ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |
                ASC_REQ_STREAM | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_EXTENDED_ERROR,
            SECURITY_NATIVE_DREP, &c.ctx, &outd, &attrs, &ts);
        c.ctxValid = true;

        bool sent = true;
        if (outb[0].cbBuffer && outb[0].pvBuffer) sent = SendRaw(c.s, outb[0].pvBuffer, outb[0].cbBuffer);
        if (st == SEC_I_COMPLETE_NEEDED || st == SEC_I_COMPLETE_AND_CONTINUE) {
            if (CompleteAuthToken(&c.ctx, &outd) != SEC_E_OK) sent = false;
        }
        if (outb[0].pvBuffer) FreeContextBuffer(outb[0].pvBuffer);
        if (!sent) return false;

        statusOut = (long)st;
        if (st == SEC_E_OK) {
            if (inb[1].BufferType == SECBUFFER_EXTRA && inb[1].cbBuffer)
                c.enc.assign(in, in.size() - inb[1].cbBuffer, inb[1].cbBuffer);
            return true;
        }
        if (st == SEC_E_INCOMPLETE_MESSAGE) {
            std::string more;
            if (!RecvRaw(c.s, more)) return false;
            in += more;
            continue;
        }
        if (st == SEC_I_CONTINUE_NEEDED) {
            if (inb[1].BufferType == SECBUFFER_EXTRA && inb[1].cbBuffer)
                in.erase(0, in.size() - inb[1].cbBuffer);
            else
                in.clear();
            continue;
        }
        if (st == SEC_I_COMPLETE_NEEDED || st == SEC_I_COMPLETE_AND_CONTINUE) {
            if (inb[1].BufferType == SECBUFFER_EXTRA && inb[1].cbBuffer)
                in.erase(0, in.size() - inb[1].cbBuffer);
            else
                in.clear();
            continue;
        }
        return false;
    }
}

bool TlsRecv(Conn& c, std::string& out) {
    for (;;) {
        if (!c.enc.empty()) {
            SecBuffer     b[4]{};
            b[0].BufferType = SECBUFFER_DATA;
            b[0].pvBuffer   = &c.enc[0];
            b[0].cbBuffer   = (unsigned long)c.enc.size();
            b[1].BufferType = SECBUFFER_EMPTY;
            b[2].BufferType = SECBUFFER_EMPTY;
            b[3].BufferType = SECBUFFER_EMPTY;
            SecBufferDesc d{SECBUFFER_VERSION, 4, b};

            ULONG           qop = 0;
            SECURITY_STATUS st;
            {
                std::lock_guard<std::mutex> lk(c.io);
                st = DecryptMessage(&c.ctx, &d, 0, &qop);
            }
            if (st == SEC_E_INCOMPLETE_MESSAGE) {
                std::string more;
                if (!RecvRaw(c.s, more)) return false;
                c.enc += more;
                continue;
            }
            if (st != SEC_E_OK) return false;

            size_t extra = 0;
            for (int i = 0; i < 4; ++i) {
                if (b[i].BufferType == SECBUFFER_DATA && b[i].cbBuffer && b[i].pvBuffer) {
                    out.append((const char*)b[i].pvBuffer, b[i].cbBuffer);
                } else if (b[i].BufferType == SECBUFFER_EXTRA) {
                    extra = b[i].cbBuffer;
                }
            }
            std::string tail;
            if (extra && extra <= c.enc.size()) tail.assign(c.enc, c.enc.size() - extra, extra);
            c.enc.swap(tail);
            return true;
        }
        std::string more;
        if (!RecvRaw(c.s, more)) return false;
        c.enc += more;
    }
}

bool TlsSend(Conn& c, const void* data, size_t len) {
    SecPkgContext_StreamSizes sizes{};
    std::lock_guard<std::mutex> lk(c.io);
    if (QueryContextAttributesW(&c.ctx, SECPKG_ATTR_STREAM_SIZES, &sizes) != SEC_E_OK) return false;

    const char* p = (const char*)data;
    while (len) {
        size_t chunk = len > sizes.cbMaximumMessage ? sizes.cbMaximumMessage : len;
        std::vector<char> buf((size_t)sizes.cbHeader + chunk + (size_t)sizes.cbTrailer);
        memcpy(buf.data() + sizes.cbHeader, p, chunk);

        SecBuffer     b[4]{};
        b[0].BufferType = SECBUFFER_STREAM_HEADER;
        b[0].pvBuffer   = buf.data();
        b[0].cbBuffer   = sizes.cbHeader;
        b[1].BufferType = SECBUFFER_DATA;
        b[1].pvBuffer   = buf.data() + sizes.cbHeader;
        b[1].cbBuffer   = (unsigned long)chunk;
        b[2].BufferType = SECBUFFER_STREAM_TRAILER;
        b[2].pvBuffer   = buf.data() + sizes.cbHeader + chunk;
        b[2].cbBuffer   = sizes.cbTrailer;
        b[3].BufferType = SECBUFFER_EMPTY;
        SecBufferDesc d{SECBUFFER_VERSION, 4, b};

        if (EncryptMessage(&c.ctx, 0, &d, 0) != SEC_E_OK) return false;
        size_t total = (size_t)b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer;
        if (!SendRaw(c.s, buf.data(), total)) return false;
        p += chunk;
        len -= chunk;
    }
    return true;
}

// 读出 HTTP 头（\r\n\r\n 为止），剩下的字节留在 c.app
bool ReadHttpHead(Conn& c, std::string& head) {
    for (;;) {
        size_t pos = c.app.find("\r\n\r\n");
        if (pos != std::string::npos) {
            head.assign(c.app, 0, pos + 4);
            c.app.erase(0, pos + 4);
            return true;
        }
        if (c.app.size() > 65536) return false;
        std::string more;
        if (!TlsRecv(c, more)) return false;
        c.app += more;
    }
}

bool ReadHttpBody(Conn& c, size_t n, std::string& body) {
    while (c.app.size() < n) {
        std::string more;
        if (!TlsRecv(c, more)) return false;
        c.app += more;
    }
    body.assign(c.app, 0, n);
    c.app.erase(0, n);
    return true;
}

std::string Lower(std::string s) {
    for (char& ch : s) {
        if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
    }
    return s;
}

std::vector<char> TextFrame(const std::string& msg) {
    std::vector<char> f;
    f.push_back((char)0x81);
    size_t n = msg.size();
    if (n < 126) {
        f.push_back((char)n);
    } else if (n < 65536) {
        f.push_back((char)126);
        f.push_back((char)((n >> 8) & 0xFF));
        f.push_back((char)(n & 0xFF));
    } else {
        f.push_back((char)127);
        for (int i = 7; i >= 0; --i) f.push_back((char)((n >> (8 * i)) & 0xFF));
    }
    f.insert(f.end(), msg.begin(), msg.end());
    return f;
}

// 非 WebSocket 的 HTTP：原样转发给真 SeewoCore（设备 ID / 密码校验保持真机行为）
std::string ForwardHttp(const std::string& method, const std::string& path, const std::string& body) {
    std::string out;
    HINTERNET ses = WinHttpOpen(L"fkSeewoCast/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!ses) return out;
    WinHttpSetTimeouts(ses, 1500, 1500, 2500, 2500);

    HINTERNET con = WinHttpConnect(ses, L"127.0.0.1", (INTERNET_PORT)g_corePort.load(), 0);
    if (con) {
        std::wstring wpath = FromUtf8(path);
        std::wstring wmethod = FromUtf8(method);
        HINTERNET req = WinHttpOpenRequest(con, wmethod.c_str(), wpath.c_str(), nullptr,
                                           WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                           WINHTTP_FLAG_SECURE);
        if (req) {
            DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                          SECURITY_FLAG_IGNORE_CERT_DATE_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
            WinHttpSetOption(req, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof(flags));

            BOOL sent = WinHttpSendRequest(
                req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                body.empty() ? WINHTTP_NO_REQUEST_DATA : (LPVOID)body.data(),
                (DWORD)body.size(), (DWORD)body.size(), 0);
            if (sent && WinHttpReceiveResponse(req, nullptr)) {
                for (;;) {
                    DWORD avail = 0;
                    if (!WinHttpQueryDataAvailable(req, &avail) || avail == 0) break;
                    std::string chunk(avail, '\0');
                    DWORD got = 0;
                    if (!WinHttpReadData(req, &chunk[0], avail, &got) || got == 0) break;
                    chunk.resize(got);
                    out += chunk;
                    if (out.size() > (1 << 20)) break;
                }
            }
            WinHttpCloseHandle(req);
        }
        WinHttpCloseHandle(con);
    }
    WinHttpCloseHandle(ses);
    return out;
}

void ServeConn(std::shared_ptr<Conn> c) {
    std::string head;
    long tlsStatus = 0;
    bool ok = TlsHandshake(*c, tlsStatus);
    if (!ok) Logf(L"cast: tls 握手失败 st=0x%08lX", (unsigned long)tlsStatus);
    if (ok) ok = ReadHttpHead(*c, head);
    if (!ok) Logf(L"cast: HTTP 头读取失败");

    if (ok) {
        // 第一行：METHOD PATH HTTP/1.1
        std::string method = "GET", path = "/";
        size_t sp1 = head.find(' ');
        size_t sp2 = (sp1 == std::string::npos) ? std::string::npos : head.find(' ', sp1 + 1);
        if (sp1 != std::string::npos && sp2 != std::string::npos) {
            method = head.substr(0, sp1);
            path   = head.substr(sp1 + 1, sp2 - sp1 - 1);
        }
        std::string lowerHead = Lower(head);

        std::string wsKey;
        size_t kp = lowerHead.find("sec-websocket-key:");
        if (kp != std::string::npos) {
            size_t vs = kp + strlen("sec-websocket-key:");
            size_t ve = head.find("\r\n", vs);
            if (ve != std::string::npos)
                wsKey = ToUtf8(Trim(FromUtf8(head.substr(vs, ve - vs))));
        }

        if (!wsKey.empty()) {
            std::string accept = WsAccept(wsKey);
            std::string resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                               "Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n";
            if (TlsSend(*c, resp.data(), resp.size())) {
                c->hugo = Lower(path).find("seewohugoservice") != std::string::npos;
                if (c->hugo) ++g_hugo;
                Logf(L"cast: ws open %s hugo=%d", FromUtf8(path).c_str(), c->hugo ? 1 : 0);
                for (;;) {
                    std::string sink;
                    if (!TlsRecv(*c, sink)) break;
                    if (g_srvStop.load()) break;
                }
            }
        } else {
            int clen = 0;
            size_t cp = lowerHead.find("content-length:");
            if (cp != std::string::npos) clen = atoi(head.c_str() + cp + strlen("content-length:"));
            std::string body;
            if (clen > 0 && clen < (1 << 20)) ReadHttpBody(*c, (size_t)clen, body);

            std::string respBody = ForwardHttp(method, path, body);
            if (respBody.empty()) {
                respBody = path.find("/api/v1/device/id") != std::string::npos
                               ? "{\"code\":\"000000\",\"data\":{\"deviceId\":\"FK-SEEWO-0001\"}}"
                               : "{\"code\":\"000000\",\"data\":{}}";
            }
            char hdr[256]{};
            sprintf_s(hdr, "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n"
                           "Content-Length: %zu\r\nConnection: close\r\n\r\n", respBody.size());
            std::string full = std::string(hdr) + respBody;
            TlsSend(*c, full.data(), full.size());
            Logf(L"cast: http %s %s -> %u bytes", FromUtf8(method).c_str(),
                 FromUtf8(path).c_str(), (unsigned)respBody.size());
        }
    }

    if (c->hugo) --g_hugo;
    if (c->ctxValid) {
        DeleteSecurityContext(&c->ctx);
        c->ctxValid = false;
    }
    shutdown(c->s, SD_BOTH);
    closesocket(c->s);
    c->s = INVALID_SOCKET;
    --g_live;
    {
        std::lock_guard<std::mutex> lk(g_connMu);
        for (auto it = g_conns.begin(); it != g_conns.end(); ++it) {
            if (it->get() == c.get()) { g_conns.erase(it); break; }
        }
    }
}

void AcceptLoop() {
    while (!g_srvStop.load()) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(g_listen, &fds);
        timeval tv{0, 200000};
        int r = select(0, &fds, nullptr, nullptr, &tv);
        if (r <= 0) continue;
        SOCKET s = accept(g_listen, nullptr, nullptr);
        if (s == INVALID_SOCKET) continue;
        static LONG accepts = 0;
        if (InterlockedIncrement(&accepts) <= 20) Logf(L"cast: tcp accept #%ld", accepts);
        auto conn = std::make_shared<Conn>();
        conn->s = s;
        {
            std::lock_guard<std::mutex> lk(g_connMu);
            g_conns.push_back(conn);
        }
        ++g_live;
        std::thread([conn]() { ServeConn(conn); }).detach();
    }
}

bool ServerStart(int wantPort, std::wstring& err) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        err = L"WSAStartup 失败";
        return false;
    }
    if (!CreateCredential(err)) {
        WSACleanup();
        return false;
    }

    SOCKET ls = INVALID_SOCKET;
    int    port = 0;
    for (int p = wantPort; p < wantPort + 12 && p <= 65535; ++p) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) break;
        sockaddr_in a{};
        a.sin_family      = AF_INET;
        a.sin_port        = htons((u_short)p);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        BOOL yes = TRUE;
        setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&yes, sizeof(yes));
        if (bind(s, (sockaddr*)&a, sizeof(a)) == 0 && listen(s, 64) == 0) {
            ls   = s;
            port = p;
            break;
        }
        closesocket(s);
    }
    if (ls == INVALID_SOCKET) {
        err = L"本地伪代理端口绑定失败（" + std::to_wstring(wantPort) + L" 起连续 12 个都占用）";
        FreeCredential();
        WSACleanup();
        return false;
    }

    g_listen  = ls;
    g_port    = port;
    g_srvStop = false;
    g_accept  = std::thread(AcceptLoop);
    Logf(L"cast: 伪代理监听 127.0.0.1:%d", port);
    return true;
}

void ServerStop() {
    g_srvStop = true;
    if (g_listen != INVALID_SOCKET) {
        closesocket(g_listen);
        g_listen = INVALID_SOCKET;
    }
    if (g_accept.joinable()) g_accept.join();

    std::vector<std::shared_ptr<Conn>> list;
    {
        std::lock_guard<std::mutex> lk(g_connMu);
        list = g_conns;
    }
    for (auto& c : list) {
        if (c->s != INVALID_SOCKET) shutdown(c->s, SD_BOTH);
    }
    for (int i = 0; i < 30 && g_live.load() > 0; ++i) Sleep(100);

    FreeCredential();
    WSACleanup();
    Logf(L"cast: 伪代理已关闭");
}

int PushToHugo(const std::string& msg) {
    std::vector<std::shared_ptr<Conn>> list;
    {
        std::lock_guard<std::mutex> lk(g_connMu);
        list = g_conns;
    }
    std::vector<char> frame = TextFrame(msg);
    int n = 0;
    for (auto& c : list) {
        if (!c->hugo) continue;
        if (TlsSend(*c, frame.data(), frame.size())) ++n;
    }
    return n;
}

bool WaitForHugo(int timeoutMs, const std::atomic<bool>& abort) {
    ULONGLONG end = GetTickCount64() + (ULONGLONG)timeoutMs;
    while (GetTickCount64() < end) {
        if (abort.load()) return false;
        if (g_hugo.load() > 0) return true;
        Sleep(100);
    }
    return false;
}

bool WaitFor(DWORD ms, const std::atomic<bool>& abort) {
    ULONGLONG end = GetTickCount64() + ms;
    while (GetTickCount64() < end) {
        if (abort.load()) return false;
        Sleep(100);
    }
    return !abort.load();
}

// ---------------------------------------------------------------------------
// 管家进程
std::vector<DWORD> PidsByName(const wchar_t* name) {
    std::vector<DWORD> pids;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return pids;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0) pids.push_back(pe.th32ProcessID);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pids;
}

void KillByName(const wchar_t* name) {
    // 两轮：第一轮杀现有的，第二轮抓看门狗在第一轮之后立刻拉起的那批（Electron 的 renderer 同名）
    for (int round = 0; round < 2; ++round) {
        for (DWORD pid : PidsByName(name)) {
            HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
            if (!h) continue;
            TerminateProcess(h, 0);
            WaitForSingleObject(h, 2000);
            CloseHandle(h);
        }
        Sleep(150);
    }
}

bool StartAssistant(const std::wstring& exe) {
    size_t slash = exe.find_last_of(L'\\');
    std::wstring dir = (slash == std::wstring::npos) ? ExeDir() : exe.substr(0, slash);
    std::wstring cmd = L"\"" + exe + L"\"";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    bool ok = CreateProcessW(exe.c_str(), buf.data(), nullptr, nullptr, FALSE,
                             CREATE_UNICODE_ENVIRONMENT, nullptr, dir.c_str(), &si, &pi) != FALSE;
    if (ok) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    return ok;
}

bool RestartAssistant(const std::wstring& exe) {
    KillByName(kAssistantExe);
    for (int i = 0; i < 120; ++i) {
        if (!PidsByName(kAssistantExe).empty()) {
            Sleep(700);   // 让 Electron 把 SeewoProxyHTTP 的连接建起来
            return true;
        }
        if (i == 60) StartAssistant(exe);   // 6 秒还没被看门狗拉起，就自己拉
        Sleep(100);
    }
    return false;
}

// ---------------------------------------------------------------------------
// 注入方式：把 connect 重定向到本机伪代理（不改配置、不重启管家）

struct CastHookShared {
    volatile LONG active;      // 1 = 把 targetPort 改写到 port
    volatile LONG port;        // 伪代理端口
    volatile LONG targetPort;  // 真 SeewoCore 端口（不写死 50049）
    volatile LONG magic;       // 'FKC2'（必须和 cast_hook.cpp 完全一致）
};

constexpr LONG   kHookMagic  = 0x464B4332;   // 'FKC2'
const wchar_t*   kHookShmName = L"Global\\fkSeewo.CastHook";

HANDLE          g_hookMap = nullptr;
CastHookShared* g_hookShm = nullptr;

bool EnsureHookShared() {
    if (g_hookShm) return true;

    // NULL DACL：让被注入的用户态进程也能打开这块共享内存
    SECURITY_DESCRIPTOR sd{};
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, nullptr, FALSE);
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = &sd;
    sa.bInheritHandle = FALSE;

    g_hookMap = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0,
                                   sizeof(CastHookShared), kHookShmName);
    if (!g_hookMap) {
        Logf(L"cast: CreateFileMapping 失败 %lu", (unsigned long)GetLastError());
        return false;
    }
    g_hookShm = (CastHookShared*)MapViewOfFile(g_hookMap, FILE_MAP_ALL_ACCESS, 0, 0,
                                               sizeof(CastHookShared));
    if (!g_hookShm) return false;
    g_hookShm->magic      = kHookMagic;
    g_hookShm->active     = 0;
    g_hookShm->port       = 0;
    g_hookShm->targetPort = kSeewoCorePort;
    return true;
}

unsigned Fnv1a(const unsigned char* p, size_t n) {
    unsigned h = 2166136261u;
    for (size_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

// 文件名带内容哈希：DLL 被注入到正在运行的管家后无法覆盖，
// 换名字落盘就永远不会撞上「文件占用」。
std::wstring HashedPath(const wchar_t* prefix, const unsigned char* data, size_t size,
                        const wchar_t* ext) {
    wchar_t name[96]{};
    _snwprintf_s(name, _countof(name), _TRUNCATE, L"%s_%08X%s", prefix, Fnv1a(data, size), ext);
    return JoinPath(JoinPath(MachineDir(), L"cast"), name);   // ProgramData：Users 可读
}

// 32 位 + 64 位两套注入件：真机上的希沃管家不一定是 x86（旧版 1.6.7 是 x86，
// 新版本有 x64 构建）。用错位数注入 = CreateRemoteThread 直接失败，现场看到的就是
// 「注入失败 → 回落写配置 → 写失败」这一串。
struct HookBits {
    std::wstring dll32, exe32, dll64, exe64;
    bool have32 = false;
    bool have64 = false;
};

bool WriteEmbedded(const std::wstring& path, const unsigned char* data, size_t size) {
    std::vector<unsigned char> cur;
    if (ReadAllBytes(path, cur) && cur.size() == size && memcmp(cur.data(), data, size) == 0)
        return true;
    return WriteAllBytes(path, data, size);
}

bool ReleaseHookBits(HookBits& bits, std::wstring& err) {
    if (!EnsureDir(JoinPath(MachineDir(), L"cast"))) {
        err = L"建不了 ProgramData\\fkSeewo\\cast";
        return false;
    }
    bits = HookBits{};
    Embed hook32 = EmbedHookDll(false);
    Embed inj32  = EmbedInjector(false);
    Embed hook64 = EmbedHookDll(true);
    Embed inj64  = EmbedInjector(true);

    if (!hook32.ok() || !inj32.ok()) {
        err = L"守护进程里没有内嵌 32 位注入件";
        return false;
    }
    bits.dll32 = HashedPath(L"fkSeewoCastHook", hook32.data, hook32.size, L".dll");
    bits.exe32 = HashedPath(L"fkSeewoInject", inj32.data, inj32.size, L".exe");
    if (!WriteEmbedded(bits.dll32, hook32.data, hook32.size)) {
        err = L"释放注入 DLL 失败（" + bits.dll32 + L"）";
        return false;
    }
    if (!WriteEmbedded(bits.exe32, inj32.data, inj32.size)) {
        err = L"释放注入器失败（" + bits.exe32 + L"）";
        return false;
    }
    bits.have32 = true;

    if (hook64.ok() && inj64.ok()) {
        bits.dll64 = HashedPath(L"fkSeewoCastHook64", hook64.data, hook64.size, L".dll");
        bits.exe64 = HashedPath(L"fkSeewoInject64", inj64.data, inj64.size, L".exe");
        if (WriteEmbedded(bits.dll64, hook64.data, hook64.size) &&
            WriteEmbedded(bits.exe64, inj64.data, inj64.size)) {
            bits.have64 = true;
        } else {
            // 64 位件释放失败不致命：真机管家是 32 位时本来就用不到
            Logf(L"cast: 64 位注入件释放失败（管家是 x86 时无影响）");
        }
    }
    return true;
}

// 目标进程是不是 64 位（本程序是 x64 编译的，所以 OS 必然是 64 位）
bool TargetIs64(DWORD pid) {
#ifdef _WIN64
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    BOOL wow = TRUE;
    bool is64 = false;
    if (IsWow64Process(h, &wow)) is64 = (wow == FALSE);
    CloseHandle(h);
    return is64;
#else
    (void)pid;
    return false;
#endif
}

bool ModuleLoaded(DWORD pid, const std::wstring& dllPath) {
    size_t slash = dllPath.find_last_of(L'\\');
    std::wstring name = (slash == std::wstring::npos) ? dllPath : dllPath.substr(slash + 1);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    bool found = false;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, name.c_str()) == 0) { found = true; break; }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

bool InjectDll(DWORD pid, const std::wstring& dll, const std::wstring& helper, std::wstring& err) {
    wchar_t cmd[1200]{};
    _snwprintf_s(cmd, _countof(cmd), _TRUNCATE, L"\"%s\" %lu \"%s\"", helper.c_str(),
                 (unsigned long)pid, dll.c_str());
    std::wstring cmdLine(cmd);
    std::vector<wchar_t> buf(cmdLine.begin(), cmdLine.end());
    buf.push_back(0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(helper.c_str(), buf.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, nullptr, DataDir().c_str(),
                        &si, &pi)) {
        err = L"启动注入器失败 " + std::to_wstring(GetLastError());
        return false;
    }
    DWORD wr = WaitForSingleObject(pi.hProcess, 10000);
    DWORD code = 0xFFFFFFFF;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (wr != WAIT_OBJECT_0) {
        err = L"注入器超时";
        return false;
    }
    if (code != 0) {
        err = L"注入器退出码 " + std::to_wstring(code);
        return false;
    }
    return true;
}

// 删掉管家到真 SeewoCore 的现存连接 → ws 自动重连，重连时走我们改过的 connect
int ResetAssistantTcp(const std::vector<DWORD>& pids) {
    const int corePort = g_corePort.load();
    DWORD size = 0;
    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) !=
        ERROR_INSUFFICIENT_BUFFER) {
        return 0;
    }
    std::vector<unsigned char> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) !=
        NO_ERROR) {
        return 0;
    }
    auto* table = (MIB_TCPTABLE_OWNER_PID*)buf.data();
    int n = 0;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        auto& row = table->table[i];
        if (row.dwState != MIB_TCP_STATE_ESTAB) continue;
        if (ntohs((u_short)row.dwRemotePort) != (u_short)corePort) continue;
        bool ours = false;
        for (DWORD pid : pids) {
            if (pid == row.dwOwningPid) { ours = true; break; }
        }
        if (!ours) continue;

        MIB_TCPROW r{};
        r.dwState      = MIB_TCP_STATE_DELETE_TCB;
        r.dwLocalAddr  = row.dwLocalAddr;
        r.dwLocalPort  = row.dwLocalPort;
        r.dwRemoteAddr = row.dwRemoteAddr;
        r.dwRemotePort = row.dwRemotePort;
        if (SetTcpEntry(&r) == NO_ERROR) ++n;
    }
    return n;
}


std::wstring CastDir() { return JoinPath(MachineDir(), L"cast"); }
std::wstring OrigCfgPath() { return JoinPath(CastDir(), L"autoConfiguration.json.orig"); }

std::wstring CfgPathOf(const std::wstring& appExe) {
    size_t slash = appExe.find_last_of(L'\\');
    std::wstring dir = (slash == std::wstring::npos) ? ExeDir() : appExe.substr(0, slash);
    return JoinPath(JoinPath(dir, L"resources"), L"autoConfiguration.json");
}

// ---------------------------------------------------------------------------
// 真 SeewoCore 的 SeewoProxyHTTP 端口探测（真机 ≠ VM 的关键一条）
//   依据可靠性排序：
//     1) 管家进程现在就连着 127.0.0.1:<port>（读 TCP 表，最准，端口自搜索也认）
//     2) resources\autoConfiguration.json 的 ports.SeewoProxyHTTP（管家自己记的端口）
//     3) 默认 50049
//   端口写死 50049 时，真机上会出现「注入成功、DLL 也挂上了，但 30 秒等不到重连」，
//   然后回落到写配置——再撞上写保护，现场就只看到一句「写失败」。
bool IsLoopbackListener(int port) {
    if (port <= 0 || port > 65535) return false;
    DWORD size = 0;
    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) !=
        ERROR_INSUFFICIENT_BUFFER)
        return false;
    std::vector<unsigned char> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR)
        return false;
    auto* table = (MIB_TCPTABLE_OWNER_PID*)buf.data();
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        auto& row = table->table[i];
        if (row.dwState != MIB_TCP_STATE_LISTEN) continue;
        if (ntohl(row.dwLocalAddr) != 0x7F000001) continue;
        if ((int)ntohs((u_short)row.dwLocalPort) == port) return true;
    }
    return false;
}

int PortFromTcp(const std::vector<DWORD>& pids) {
    if (pids.empty()) return 0;
    DWORD size = 0;
    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) !=
        ERROR_INSUFFICIENT_BUFFER)
        return 0;
    std::vector<unsigned char> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR)
        return 0;
    auto* table = (MIB_TCPTABLE_OWNER_PID*)buf.data();
    std::map<int, int> freq;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        auto& row = table->table[i];
        if (row.dwState != MIB_TCP_STATE_ESTAB) continue;
        if (ntohl(row.dwRemoteAddr) != 0x7F000001) continue;
        bool ours = false;
        for (DWORD pid : pids) {
            if (pid == row.dwOwningPid) { ours = true; break; }
        }
        if (!ours) continue;
        int p = (int)ntohs((u_short)row.dwRemotePort);
        if (p > 0) ++freq[p];
    }
    int best = 0, bestN = 0;
    for (auto& kv : freq) {
        if (kv.second > bestN) { bestN = kv.second; best = kv.first; }
    }
    return best;
}

int PortFromJson(const std::wstring& cfgPath, int pseudoPort) {
    std::vector<unsigned char> raw;
    if (!ReadAllBytes(cfgPath, raw) || raw.empty()) return 0;
    std::string s((const char*)raw.data(), raw.size());
    const std::string key = "\"SeewoProxyHTTP\"";
    size_t p = s.find(key);
    if (p == std::string::npos) return 0;
    size_t c = s.find(':', p + key.size());
    if (c == std::string::npos) return 0;
    int v = atoi(s.c_str() + c + 1);
    if (v <= 0 || v > 65535) return 0;
    // 上一轮写进去的伪代理端口不能当真 Core 端口（残留配置没还原时会出现）
    if (v == g_port || (pseudoPort > 0 && v >= pseudoPort && v <= pseudoPort + 12)) return 0;
    if (!IsLoopbackListener(v)) return 0;   // 没人在听 → 不是它
    return v;
}

int DetectCorePort(const std::wstring& appExe, int pseudoPort) {
    int p = PortFromTcp(PidsByName(kAssistantExe));
    if (p > 0) return p;
    p = PortFromJson(CfgPathOf(appExe), pseudoPort);
    if (p > 0) return p;
    return kSeewoCorePort;
}

bool RestoreConfigFromBackup(std::wstring& detail) {
    std::wstring app = CastFindAssistant();
    if (app.empty()) {
        detail = L"没找到希沃管家，无法还原配置";
        return false;
    }
    std::wstring orig = OrigCfgPath();
    if (!FileExists(orig)) {
        detail = L"没有待还原的备份";
        return true;
    }
    std::vector<unsigned char> raw;
    if (!ReadAllBytes(orig, raw)) {
        detail = L"读不出备份：" + orig;
        return false;
    }
    DWORD werr = 0;
    std::string bytes((const char*)raw.data(), raw.size());
    if (!WriteConfigFile(CfgPathOf(app), bytes, werr)) {
        detail = L"写不回 resources\\autoConfiguration.json（" + WriteFailReason(werr) + L"，Win32=" +
                 std::to_wstring(werr) + L"）";
        return false;
    }
    DeleteFileQuiet(orig);
    detail = L"autoConfiguration.json 已还原";
    return true;
}

std::string BuildMessage(const CastPlan& p) {
    char id[64]{};
    sprintf_s(id, "FKCAST-%llu", (unsigned long long)GetTickCount64());
    const std::string text  = JsonEsc(p.text);
    const std::string title = JsonEsc(p.title.empty() ? std::wstring(L"消息通知") : p.title);
    const std::string color = NarrowColor(p.color);
    const std::string secs  = std::to_string(p.seconds > 0 ? p.seconds : 8);

    switch (p.type) {
    case 1:
        return "{\"url\":\"/popupNotice\",\"traceId\":\"" + std::string(id) +
               "\",\"data\":{\"title\":\"" + title + "\",\"content\":\"" + text +
               "\",\"color\":\"#333333\",\"fontWeight\":\"normal\"}}";
    case 2:
        return "{\"url\":\"/residentNotice\",\"traceId\":\"" + std::string(id) +
               "\",\"data\":{\"title\":\"" + title + "\",\"content\":\"" + text +
               "\",\"color\":\"" + color + "\",\"fontWeight\":\"normal\"}}";
    case 3:
        return "{\"messageType\":1202,\"data\":{\"content\":\"" + text + "\",\"loopTimes\":1}}";
    default:
        return "{\"messageType\":1002,\"data\":{\"commandParams\":{\"content\":\"" + text +
               "\",\"color\":\"" + color + "\",\"fontWeight\":\"bold\",\"loopTimes\":1,"
               "\"playDuration\":" + secs + "},\"operationLogId\":\"" + std::string(id) + "\"}}";
    }
}

} // namespace

// ---------------------------------------------------------------------------
const wchar_t* CastTypeName(int type) {
    switch (type) {
    case 1:  return L"全屏消息弹窗";
    case 2:  return L"右下常驻通知";
    case 3:  return L"全屏喊话";
    default: return L"顶部滚动字幕";
    }
}

// 版本目录名比较（SeewoService_1.6.7.4018 vs SeewoService_1.10.2.1）：按数字段比，别按字典序
int CompareVersionDir(const std::wstring& a, const std::wstring& b) {
    size_t pa = 0, pb = 0;
    for (;;) {
        while (pa < a.size() && (a[pa] < L'0' || a[pa] > L'9')) ++pa;
        while (pb < b.size() && (b[pb] < L'0' || b[pb] > L'9')) ++pb;
        if (pa >= a.size() || pb >= b.size()) break;
        long long va = 0, vb = 0;
        while (pa < a.size() && a[pa] >= L'0' && a[pa] <= L'9') va = va * 10 + (a[pa++] - L'0');
        while (pb < b.size() && b[pb] >= L'0' && b[pb] <= L'9') vb = vb * 10 + (b[pb++] - L'0');
        if (va != vb) return va < vb ? -1 : 1;
    }
    return 0;
}

std::wstring CastFindAssistant() {
    // 1) 管家正在跑：直接问进程要路径。真机上安装目录/版本目录都可能跟 VM 不一样，
    //    这个来源永远是对的（也不受多版本并存影响）。
    for (DWORD pid : PidsByName(kAssistantExe)) {
        std::wstring p = ProcessImagePath(pid);
        if (!p.empty() && FileExists(p)) return p;
    }

    // 2) 退回到扫安装目录
    const wchar_t* roots[] = {
        L"C:\\Program Files (x86)\\Seewo\\SeewoService",
        L"C:\\Program Files\\Seewo\\SeewoService",
        L"D:\\Program Files (x86)\\Seewo\\SeewoService",
        L"D:\\Program Files\\Seewo\\SeewoService",
        L"E:\\Program Files (x86)\\Seewo\\SeewoService",
        L"E:\\Program Files\\Seewo\\SeewoService",
    };
    std::wstring bestDir;
    std::wstring bestExe;
    for (const wchar_t* root : roots) {
        std::wstring pattern = std::wstring(root) + L"\\SeewoService_*";
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            std::wstring exe = std::wstring(root) + L"\\" + fd.cFileName +
                               L"\\SeewoServiceAssistant\\" + kAssistantExe;
            if (!FileExists(exe)) continue;
            if (bestDir.empty() || CompareVersionDir(bestDir, fd.cFileName) < 0) {
                bestDir = fd.cFileName;
                bestExe = exe;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return bestExe;
}

bool CastRestoreLeftover(std::wstring& detail) {
    std::wstring app = CastFindAssistant();
    if (app.empty()) {
        detail = L"没找到希沃管家（SeewoServiceAssistant.exe）";
        return false;
    }
    if (!FileExists(OrigCfgPath())) {
        detail = L"没有残留的伪配置，环境本来就是干净的";
        return true;
    }
    std::wstring d;
    bool ok = RestoreConfigFromBackup(d);
    RestartAssistant(app);
    detail = d;
    return ok;
}

bool CastRunOnce(const CastPlan& plan, const std::atomic<bool>& abort, std::wstring& detail) {
    std::wstring app = CastFindAssistant();
    if (app.empty()) {
        detail = L"没找到希沃管家（SeewoServiceAssistant.exe）";
        return false;
    }
    std::wstring cfg = CfgPathOf(app);
    if (!EnsureDir(CastDir())) {
        detail = L"建不了工作目录：" + CastDir();
        return false;
    }

    // 上一次如果有残留，先还原，别把伪配置当成"原始配置"备份下来
    {
        std::wstring d;
        RestoreConfigFromBackup(d);
    }

    // 真 Core 端口先认出来：写配置只是把管家指过来，非 WebSocket 的 HTTP 还要转发给真 Core
    g_corePort.store(DetectCorePort(app, plan.port));
    Logf(L"cast: 真 SeewoCore 端口=%d，管家=%s", g_corePort.load(), app.c_str());

    // 1) 备份原始 autoConfiguration.json
    std::vector<unsigned char> raw;
    if (ReadAllBytes(cfg, raw)) {
        if (!WriteAllBytes(OrigCfgPath(), raw.data(), raw.size())) {
            detail = L"备份 autoConfiguration.json 失败（需要管理员）";
            return false;
        }
    } else {
        const char empty[] = "{}";
        if (!WriteAllBytes(OrigCfgPath(), empty, sizeof(empty) - 1)) {
            detail = L"备份 autoConfiguration.json 失败（需要管理员）";
            return false;
        }
    }

    // 2) 起本地伪 SeewoProxyHTTP
    std::wstring err;
    if (!ServerStart(plan.port, err)) {
        std::wstring d;
        RestoreConfigFromBackup(d);
        DeleteFileQuiet(OrigCfgPath());
        detail = err;
        return false;
    }

    // 3) 把管家指到伪代理（写失败要带 Win32 码：5 拒绝访问 / 32 被占用 / 19 写保护）
    char overrideJson[256]{};
    sprintf_s(overrideJson, "{\"openPortSearching\":false,\"ports\":{\"SeewoProxyHTTP\":%d}}", g_port);
    DWORD werr = 0;
    if (!WriteConfigFile(cfg, overrideJson, werr)) {
        ServerStop();
        std::wstring d;
        RestoreConfigFromBackup(d);
        DeleteFileQuiet(OrigCfgPath());
        detail = L"写不进 resources\\autoConfiguration.json（" + WriteFailReason(werr) + L"，Win32=" +
                 std::to_wstring(werr) + L"）：" + cfg;
        Logf(L"cast: 写配置失败 %s", detail.c_str());
        return false;
    }
    Logf(L"cast: %s，配置改写 -> %s", CastTypeName(plan.type), FromUtf8(overrideJson).c_str());

    bool pushed = false;
    int  conns  = 0;

    // 4) 重启管家，等 Hugo 通道
    if (!RestartAssistant(app)) {
        detail = L"管家被结束后没能重新起来（看门狗也没拉）";
    } else if (!WaitForHugo(25000, abort)) {
        detail = abort.load() ? L"已取消"
                              : L"25 秒内没等到 Hugo 通道（管家没连上伪代理：配置可能被自保护改回去了）";
    } else {
        Sleep(400);
        std::string msg = BuildMessage(plan);
        conns = PushToHugo(msg);
        if (conns <= 0) {
            detail = L"推送失败：Hugo 通道没有可用连接";
        } else {
            pushed = true;
            detail = std::wstring(L"已推送到 ") + std::to_wstring(conns) + L" 条 Hugo 连接";
            Logf(L"cast: push 成功，%d 条连接；展示 %d 秒", conns, plan.seconds);
            WaitFor((DWORD)((plan.seconds > 0 ? plan.seconds : 8) * 1000), abort);
        }
    }

    // 5) 播完一次自动恢复原状：关伪代理 → 还原配置 → 重启管家
    ServerStop();
    {
        std::wstring d;
        RestoreConfigFromBackup(d);
        Logf(L"cast: %s", d.c_str());
    }
    RestartAssistant(app);
    Logf(L"cast: 环境已复原（管家已重启回 %d 正常通道）", g_corePort.load());
    return pushed;
}

bool CastInjectOnce(const CastPlan& plan, const std::atomic<bool>& abort, std::wstring& detail) {
    std::wstring app = CastFindAssistant();
    if (app.empty()) {
        detail = L"没找到希沃管家（SeewoServiceAssistant.exe）";
        return false;
    }

    std::vector<DWORD> pids = PidsByName(kAssistantExe);
    if (pids.empty()) {
        detail = L"管家没在运行（注入方式要求管家已经启动）";
        return false;
    }

    // 先认清真 Core 端口：真机上它不一定是 50049
    g_corePort.store(DetectCorePort(app, plan.port));
    Logf(L"cast: 真 SeewoCore 端口=%d，管家=%s", g_corePort.load(), app.c_str());

    std::wstring err;
    if (!EnsureHookShared()) {
        detail = L"创建注入共享内存失败";
        return false;
    }
    HookBits bits;
    if (!ReleaseHookBits(bits, err)) {
        detail = err;
        return false;
    }

    if (!ServerStart(plan.port, err)) {
        detail = err;
        return false;
    }

    int injected = 0;
    int skipped  = 0;
    for (DWORD pid : pids) {
        bool is64 = TargetIs64(pid);
        const std::wstring& dll    = is64 ? bits.dll64 : bits.dll32;
        const std::wstring& helper = is64 ? bits.exe64 : bits.exe32;
        if (dll.empty() || helper.empty()) {
            ++skipped;
            Logf(L"cast: pid=%lu 是 %s，但没有对应位数的注入件", (unsigned long)pid,
                 is64 ? L"x64" : L"x86");
            continue;
        }
        if (ModuleLoaded(pid, dll)) {
            ++injected;
            continue;
        }
        std::wstring e;
        if (InjectDll(pid, dll, helper, e)) ++injected;
        else Logf(L"cast: 注入 pid=%lu（%s）失败：%s", (unsigned long)pid, is64 ? L"x64" : L"x86",
                  e.c_str());
    }
    if (injected <= 0) {
        ServerStop();
        detail = skipped > 0
                     ? L"注入失败：管家位数没有对应注入件（" + std::to_wstring(skipped) + L" 个进程跳过）"
                     : L"注入失败：没有管家进程接受 DLL（需要管理员 / SeDebugPrivilege）";
        return false;
    }

    InterlockedExchange(&g_hookShm->port, (LONG)g_port);
    InterlockedExchange(&g_hookShm->targetPort, (LONG)g_corePort.load());
    InterlockedExchange(&g_hookShm->active, 1);
    int cut1 = ResetAssistantTcp(pids);
    Logf(L"cast: 注入 %d 个进程，重定向 127.0.0.1:%d -> 127.0.0.1:%d，断开 %d 条连接",
         injected, g_corePort.load(), g_port, cut1);

    bool pushed = false;
    Logf(L"cast: 等待 Hugo 通道重连（注入重定向生效后 30s 上限）");
    bool hugo = WaitForHugo(30000, abort);
    Logf(L"cast: 等待 Hugo 结果=%d（当前 hugo 连接数 %d）", hugo ? 1 : 0, g_hugo.load());
    if (!hugo) {
        detail = abort.load() ? L"已取消" : L"30 秒内没等到 Hugo 通道重连";
    } else {
        Sleep(400);
        int n = PushToHugo(BuildMessage(plan));
        Logf(L"cast: 推送结果 n=%d", n);
        if (n <= 0) {
            detail = L"推送失败：Hugo 通道没有可用连接";
        } else {
            pushed = true;
            detail = std::wstring(L"注入方式已推送到 ") + std::to_wstring(n) + L" 条 Hugo 连接";
            Logf(L"cast: 注入推送成功，%d 条连接；展示 %d 秒", n, plan.seconds);
            WaitFor((DWORD)((plan.seconds > 0 ? plan.seconds : 3) * 1000), abort);
        }
    }

    // 收尾：取消重定向 + 再断一次连接，管家重连时直接回真 SeewoCore
    Logf(L"cast: 收尾开始（取消重定向）");
    InterlockedExchange(&g_hookShm->active, 0);
    pids = PidsByName(kAssistantExe);
    int cut2 = ResetAssistantTcp(pids);
    Logf(L"cast: 收尾断开 %d 条连接，关闭伪代理", cut2);
    ServerStop();
    Logf(L"cast: 注入收尾，取消重定向，断开 %d 条连接（管家自己连回 %d）", cut2, g_corePort.load());
    return pushed;
}

} // namespace fk
