// protect.cpp - 关键进程标记 / 蓝屏 / 停止令牌
#include "protect.h"
#include "secret.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace fk {
namespace {

using RtlSetProcessIsCriticalFn = LONG(NTAPI*)(BOOLEAN, PBOOLEAN, BOOLEAN);
using NtRaiseHardErrorFn = LONG(NTAPI*)(LONG, ULONG, ULONG, PVOID, ULONG, PULONG);

bool g_armed = false;

RtlSetProcessIsCriticalFn SetCriticalFn() {
    static RtlSetProcessIsCriticalFn fn = reinterpret_cast<RtlSetProcessIsCriticalFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlSetProcessIsCritical"));
    return fn;
}

std::vector<unsigned char> Bytes(const char* s) {
    return std::vector<unsigned char>(s, s + strlen(s));
}

std::vector<unsigned char> TokenMessage(unsigned long long tick) {
    char buf[64]{};
    _snprintf_s(buf, _countof(buf), _TRUNCATE, "FKSTOP1|%llu", tick);
    return Bytes(buf);
}

bool ParseToken(const std::string& text, unsigned long long& tick,
                std::vector<unsigned char>& mac) {
    // FKSTOP1|<tick>|<hex>
    if (text.compare(0, 8, "FKSTOP1|") != 0) return false;
    size_t bar = text.find('|', 8);
    if (bar == std::string::npos) return false;
    std::string tickText = text.substr(8, bar - 8);
    std::string hex = text.substr(bar + 1);
    while (!hex.empty() && (hex.back() == '\n' || hex.back() == '\r' || hex.back() == ' '))
        hex.pop_back();

    wchar_t* end = nullptr;
    std::wstring wt(tickText.begin(), tickText.end());
    tick = _wcstoui64(wt.c_str(), &end, 10);
    if (end == wt.c_str()) return false;

    std::wstring wh(hex.begin(), hex.end());
    std::vector<unsigned char> raw;
    if (!SecretFromHex(wh, raw) || raw.size() != 32) return false;
    mac = raw;
    return true;
}

bool ReadTokenFile(const std::wstring& path, std::string& text) {
    std::vector<unsigned char> raw;
    if (!ReadAllBytes(path, raw)) return false;
    text.assign((const char*)raw.data(), raw.size());
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
bool ProtectPasswordOk(const std::wstring& pw) {
    return SecretPasswordOk(pw);
}

bool ProtectArm() {
    RtlSetProcessIsCriticalFn fn = SetCriticalFn();
    if (!fn) {
        Logf(L"protect: 找不到 RtlSetProcessIsCritical");
        return false;
    }
    if (g_armed) return true;
    if (!EnablePrivilege(L"SeDebugPrivilege")) {
        Logf(L"protect: SeDebugPrivilege 拿不到，关键进程标记大概会失败");
    }
    BOOLEAN old = FALSE;
    LONG st = fn(TRUE, &old, FALSE);
    if (st >= 0) {
        g_armed = true;
        Logf(L"protect: 已标记为关键进程 —— 被结束进程 = 系统蓝屏");
        return true;
    }
    Logf(L"protect: RtlSetProcessIsCritical 失败 0x%08lX（需要管理员权限）", (unsigned long)st);
    return false;
}

bool ProtectDisarm() {
    if (!g_armed) return true;
    RtlSetProcessIsCriticalFn fn = SetCriticalFn();
    if (fn) {
        BOOLEAN old = FALSE;
        LONG st = fn(FALSE, &old, FALSE);
        if (st >= 0) {
            g_armed = false;
            Logf(L"protect: 已解除关键进程标记");
            return true;
        }
        Logf(L"protect: 解除关键进程标记失败 0x%08lX", (unsigned long)st);
        return false;
    }
    return false;
}

bool ProtectIsArmed() { return g_armed; }

void ProtectPanic(const wchar_t* why) {
    Logf(L"PANIC: %s —— 触发系统蓝屏", why ? why : L"(no reason)");

    EnablePrivilege(L"SeShutdownPrivilege");
    EnablePrivilege(L"SeDebugPrivilege");

    // 首选：内核硬错误 + 关机响应 = 立即 bugcheck
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (nt) {
        auto raise = reinterpret_cast<NtRaiseHardErrorFn>(
            GetProcAddress(nt, "NtRaiseHardError"));
        if (raise) {
            ULONG response = 0;
            // 0xC000021A (STATUS_SYSTEM_PROCESS_TERMINATED) + OptionShutdownSystem(6)
            raise((LONG)0xC000021A, 0, 0, nullptr, 6, &response);
        }
    }

    // 兜底：关键进程自杀（CRITICAL_PROCESS_DIED）
    if (!ProtectArm()) {
        RtlSetProcessIsCriticalFn fn = SetCriticalFn();
        if (fn) {
            BOOLEAN old = FALSE;
            fn(TRUE, &old, FALSE);
        }
    }
    TerminateProcess(GetCurrentProcess(), (UINT)0xDEAD);
    for (;;) Sleep(1000);   // 绝不返回
}

// ---------------------------------------------------------------------------
std::wstring ProtectStopTokenPath() { return JoinPath(DataDir(), L"stop.token"); }

void ProtectClearStopToken() {
    DeleteFileQuiet(ProtectStopTokenPath());
    DeleteFileQuiet(JoinPath(MachineDir(), L"stop.token"));
}

bool ProtectWriteStopToken(const std::wstring& pw) {
    if (!SecretPasswordOk(pw)) {
        Logf(L"stop: 口令不对，拒绝写停止令牌");
        return false;
    }
    return ProtectWriteStopTokenTrusted();
}

bool ProtectWriteStopTokenTrusted() {
    unsigned long long tick = GetTickCount64();
    std::vector<unsigned char> mac;
    if (!SecretSign(TokenMessage(tick), mac)) {
        Logf(L"stop: 令牌签名失败");
        return false;
    }
    wchar_t buf[256]{};
    _snwprintf_s(buf, _countof(buf), _TRUNCATE, L"FKSTOP1|%llu|%s", tick,
                 SecretToHex(mac).c_str());
    std::string ansi = ToUtf8(buf);

    EnsureDir(DataDir());
    EnsureDir(MachineDir());
    bool a = WriteAllBytes(ProtectStopTokenPath(), ansi.data(), ansi.size());
    bool b = WriteAllBytes(JoinPath(MachineDir(), L"stop.token"), ansi.data(), ansi.size());
    Logf(L"stop: 停止令牌已写入（data=%d machine=%d）", a ? 1 : 0, b ? 1 : 0);
    return a || b;
}

bool ProtectStopTokenValid() {
    static const std::wstring kPaths[] = {
        ProtectStopTokenPath(),
        JoinPath(MachineDir(), L"stop.token")
    };
    for (const auto& p : kPaths) {
        std::string text;
        if (!ReadTokenFile(p, text)) continue;
        unsigned long long tick = 0;
        std::vector<unsigned char> mac;
        if (!ParseToken(text, tick, mac)) continue;
        if (SecretSignValid(TokenMessage(tick), mac)) return true;
        Logf(L"stop: 令牌签名不对：%s", p.c_str());
    }
    return false;
}

} // namespace fk
