// config.cpp - 配置的密文化：内置密文（构建期）+ 运行时加密覆盖（隐藏 ADS）
//
// 硬盘上不存在任何明文配置：
//   1. 默认配置在构建期由 tools/mkcfg.ps1 用口令派生密钥加密，编进 exe（gen_cfg.h）；
//   2. 托盘里改完设置 -> 整份配置再用同一把钥匙加密，写进「程序自己这个文件」的
//      隐藏 NTFS 备用数据流 `:fkw`（Explorer / dir 都看不见）；ADS 不可写时退到
//      %LOCALAPPDATA%\fkSeewo\.fkcfg（隐藏+系统属性，内容同样是密文）。
#include "common.h"
#include "secret.h"

#include <cstdlib>
#include <cstdarg>

namespace fk {
namespace {

#include "gen_cfg.h"

constexpr wchar_t kStoreStream[] = L":fkw";

// 配置密文的落点：**部署形态里的守护进程母本文件**（%LOCALAPPDATA%\fkSeewo\fkSeewoDaemon.exe）
// 的隐藏 NTFS 数据流 `:fkw`。用固定文件而不是「自己这个 exe」，是为了让
// 托盘（守护进程）/ fkSeewoTool --set / 启动器 看到同一份配置。
// 母本不存在（比如直接从 bin 目录跑守护进程）时退到 .fkcfg（隐藏+系统属性，内容同样是密文）。
std::wstring AnchorExe() { return JoinPath(DataDir(), L"fkSeewoDaemon.exe"); }
std::wstring StreamPath() { return AnchorExe() + kStoreStream; }
std::wstring FallbackPath() { return JoinPath(DataDir(), L".fkcfg"); }

bool ReadFileHandle(const std::wstring& path, std::vector<unsigned char>& out) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (GetFileSizeEx(h, &size) && size.QuadPart > 0 && size.QuadPart < (16 << 20)) {
        out.resize((size_t)size.QuadPart);
        DWORD got = 0;
        if (!ReadFile(h, out.data(), (DWORD)out.size(), &got, nullptr) || got != out.size())
            out.clear();
    }
    CloseHandle(h);
    return !out.empty();
}

bool WriteFileHandle(const std::wstring& path, const void* data, size_t size) {
    // 隐藏 / 系统 / 只读文件不能直接 CREATE_ALWAYS（Win32 会回 ERROR_ACCESS_DENIED）。
    // .fkcfg 自己就是 hidden+system：先摘属性，写完把属性还回去。
    const DWORD kMask = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY;
    DWORD attr = GetFileAttributesW(path.c_str());
    bool restore = (attr != INVALID_FILE_ATTRIBUTES) && (attr & kMask) != 0;
    if (restore) SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);

    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (restore) SetFileAttributesW(path.c_str(), attr & kMask);
        return false;
    }
    DWORD wrote = 0;
    bool ok = WriteFile(h, data, (DWORD)size, &wrote, nullptr) != FALSE && wrote == size;
    CloseHandle(h);
    if (restore) SetFileAttributesW(path.c_str(), attr & kMask);
    return ok;
}

Config BuiltinDefaults() {
    Config c;
    c.targetProcesses.push_back(L"seewoserviceassistant.exe");
    return c;
}

bool KeyIs(const std::wstring& key, const wchar_t* name) {
    return ToLower(key) == ToLower(std::wstring(name));
}

int IntVal(const std::wstring& v, int defv) {
    if (v.empty()) return defv;
    wchar_t* end = nullptr;
    long n = wcstol(v.c_str(), &end, 10);
    if (end == v.c_str()) return defv;
    return (int)n;
}

bool BoolVal(const std::wstring& v, bool defv) {
    if (v.empty()) return defv;
    int n = IntVal(v, defv ? 1 : 0);
    return n != 0;
}

// 配置是「一行一项」的文本：把值里不可能出现的换行折成空格，保证能原样读回来
std::wstring OneLine(const std::wstring& s, size_t maxLen = 600) {
    std::wstring out;
    out.reserve(s.size());
    for (wchar_t c : s) {
        if (c == L'\r' || c == L'\n' || c == L'\t') out.push_back(L' ');
        else out.push_back(c);
        if (out.size() >= maxLen) break;
    }
    return Trim(out);
}

} // namespace

// ---------------------------------------------------------------------------
std::vector<std::wstring> SplitList(const std::wstring& s) {
    std::vector<std::wstring> out;
    std::wstring cur;
    for (size_t i = 0; i <= s.size(); ++i) {
        wchar_t c = (i < s.size()) ? s[i] : L'\0';
        if (c == L';' || c == L',' || c == L'|' || c == L'\0') {
            std::wstring t = Trim(cur);
            if (!t.empty()) out.push_back(ToLower(t));
            cur.clear();
            if (c == L'\0') break;
        } else {
            cur.push_back(c);
        }
    }
    return out;
}

std::wstring JoinList(const std::vector<std::wstring>& v) {
    std::wstring out;
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) out += L";";
        out += v[i];
    }
    return out;
}

// ---------------------------------------------------------------------------
void ClampConfig(Config& c) {
    if (c.fightIntervalMs < 20 || c.fightIntervalMs > 2000) c.fightIntervalMs = 60;
    if (c.freezeAfterStrikes < 2 || c.freezeAfterStrikes > 10000) c.freezeAfterStrikes = 6;
    if (c.offscreenAtStrikes < 0 || c.offscreenAtStrikes > 100) c.offscreenAtStrikes = 1;
    if (c.cloakAtStrikes < 0 || c.cloakAtStrikes > 100) c.cloakAtStrikes = 1;
    if (c.alphaAtStrikes < 0 || c.alphaAtStrikes > 100) c.alphaAtStrikes = 1;
    if (c.resumeAutoSeconds < 0 || c.resumeAutoSeconds > 86400) c.resumeAutoSeconds = 30;
    if (c.targetMinCoveragePct < 10 || c.targetMinCoveragePct > 100) c.targetMinCoveragePct = 60;
    if (c.brandFlashMs < 0 || c.brandFlashMs > 5000) c.brandFlashMs = 3000;
    if (c.targetProcesses.empty()) c.targetProcesses.push_back(L"seewoserviceassistant.exe");
    if (c.powerGuardTimeoutSec < 0 || c.powerGuardTimeoutSec > 3600) c.powerGuardTimeoutSec = 0;

    // [cast] 文字广播
    if (c.castType < 0 || c.castType > 3) c.castType = 0;
    if (c.castSeconds < 1 || c.castSeconds > 3600) c.castSeconds = 8;
    if (c.castMode != 0 && c.castMode != 1) c.castMode = 0;
    if (c.castIntervalMin < 1 || c.castIntervalMin > 1440) c.castIntervalMin = 30;
    if (c.castRepeat != 0 && c.castRepeat != 1) c.castRepeat = 0;
    if (c.castMaxCount < 1 || c.castMaxCount > 1000) c.castMaxCount = 1;
    if (c.castPort < 1024 || c.castPort > 65535) c.castPort = 51998;
    c.castText  = OneLine(c.castText, 400);
    c.castTitle = OneLine(c.castTitle, 120);
    c.castColor = OneLine(c.castColor, 16);
    c.castAt    = OneLine(c.castAt, 40);
    if (c.castColor.empty()) c.castColor = L"#FFFFFF";
    if (c.castAt.empty())    c.castAt = L"08:00";
}

Config ParseConfigText(const std::wstring& text, const Config& base) {
    Config c = base;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find(L'\n', pos);
        if (eol == std::wstring::npos) eol = text.size();
        std::wstring line = Trim(text.substr(pos, eol - pos));
        pos = eol + 1;
        if (line.empty() || line[0] == L'#' || line[0] == L';' || line[0] == L'[') continue;

        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring key = Trim(line.substr(0, eq));
        std::wstring val = Trim(line.substr(eq + 1));
        if (key.empty()) continue;

        if      (KeyIs(key, L"AutoEngage"))            c.autoEngage = BoolVal(val, c.autoEngage);
        else if (KeyIs(key, L"SuppressAll"))           c.suppressAll = BoolVal(val, c.suppressAll);
        else if (KeyIs(key, L"TargetFullscreen"))      c.targetFullscreenOnly = BoolVal(val, c.targetFullscreenOnly);
        else if (KeyIs(key, L"MinCoveragePercent"))    c.targetMinCoveragePct = IntVal(val, c.targetMinCoveragePct);
        else if (KeyIs(key, L"Targets")) {
            auto v = SplitList(val);
            if (!v.empty()) c.targetProcesses = v;
        }
        else if (KeyIs(key, L"Classes"))               c.targetClasses = SplitList(val);
        else if (KeyIs(key, L"Titles"))                c.targetTitles = SplitList(val);
        else if (KeyIs(key, L"IntervalMs"))            c.fightIntervalMs = (DWORD)IntVal(val, (int)c.fightIntervalMs);
        else if (KeyIs(key, L"FreezeAfterStrikes"))    c.freezeAfterStrikes = IntVal(val, c.freezeAfterStrikes);
        else if (KeyIs(key, L"Freeze"))                c.freezeEnabled = BoolVal(val, c.freezeEnabled);
        else if (KeyIs(key, L"OffscreenAtStrikes"))    c.offscreenAtStrikes = IntVal(val, c.offscreenAtStrikes);
        else if (KeyIs(key, L"CloakAtStrikes"))        c.cloakAtStrikes = IntVal(val, c.cloakAtStrikes);
        else if (KeyIs(key, L"AlphaAtStrikes"))        c.alphaAtStrikes = IntVal(val, c.alphaAtStrikes);
        else if (KeyIs(key, L"StripVisibleBit"))       c.stripVisibleBit = BoolVal(val, c.stripVisibleBit);
        else if (KeyIs(key, L"KeepTopmostOff"))        c.keepTopmostOff = BoolVal(val, c.keepTopmostOff);
        else if (KeyIs(key, L"ResumeAutoSeconds"))     c.resumeAutoSeconds = IntVal(val, c.resumeAutoSeconds);
        else if (KeyIs(key, L"ExcludeClasses"))        c.excludeClasses = SplitList(val);
        else if (KeyIs(key, L"ExcludeProcesses"))      c.excludeProcesses = SplitList(val);
        else if (KeyIs(key, L"Verbose"))               c.verbose = BoolVal(val, c.verbose);
        else if (KeyIs(key, L"KillProtect"))           c.killProtect = BoolVal(val, c.killProtect);
        else if (KeyIs(key, L"BrandFlash"))            c.brandFlash = BoolVal(val, c.brandFlash);
        else if (KeyIs(key, L"BrandFlashMs"))          c.brandFlashMs = IntVal(val, c.brandFlashMs);
        else if (KeyIs(key, L"Tray"))                  c.trayIcon = BoolVal(val, c.trayIcon);

        // [cast] 文字广播
        else if (KeyIs(key, L"CastEnabled"))           c.castEnabled = BoolVal(val, c.castEnabled);
        else if (KeyIs(key, L"CastType"))              c.castType = IntVal(val, c.castType);
        else if (KeyIs(key, L"CastTitle"))             c.castTitle = val;
        else if (KeyIs(key, L"CastText"))              c.castText = val;
        else if (KeyIs(key, L"CastColor"))             c.castColor = val;
        else if (KeyIs(key, L"CastSeconds"))           c.castSeconds = IntVal(val, c.castSeconds);
        else if (KeyIs(key, L"CastMode"))              c.castMode = IntVal(val, c.castMode);
        else if (KeyIs(key, L"CastAt"))                c.castAt = val;
        else if (KeyIs(key, L"CastIntervalMin"))       c.castIntervalMin = IntVal(val, c.castIntervalMin);
        else if (KeyIs(key, L"CastRepeat"))            c.castRepeat = IntVal(val, c.castRepeat);
        else if (KeyIs(key, L"CastMaxCount"))          c.castMaxCount = IntVal(val, c.castMaxCount);
        else if (KeyIs(key, L"CastPort"))              c.castPort = IntVal(val, c.castPort);
        else if (KeyIs(key, L"CastInject"))            c.castInject = BoolVal(val, c.castInject);
        // [power] 希沃自动关机拦截
        else if (KeyIs(key, L"PowerGuard"))            c.powerGuard = BoolVal(val, c.powerGuard);
        else if (KeyIs(key, L"PowerGuardSeewoOnly"))   c.powerGuardSeewoOnly = BoolVal(val, c.powerGuardSeewoOnly);
        else if (KeyIs(key, L"PowerGuardSecureDesktop")) c.powerGuardSecureDesktop = BoolVal(val, c.powerGuardSecureDesktop);
        else if (KeyIs(key, L"PowerGuardSession"))     c.powerGuardSession = BoolVal(val, c.powerGuardSession);
        else if (KeyIs(key, L"PowerGuardTimeoutSec"))  c.powerGuardTimeoutSec = IntVal(val, c.powerGuardTimeoutSec);
    }
    ClampConfig(c);
    return c;
}

std::wstring ConfigText(const Config& c) {
    std::wstring out;
    out.reserve(2048);
    auto add = [&out](const wchar_t* fmt, ...) {
        wchar_t buf[1400]{};
        va_list ap;
        va_start(ap, fmt);
        _vsnwprintf_s(buf, _countof(buf), _TRUNCATE, fmt, ap);
        va_end(ap);
        out += buf;
    };

    out += L"# fkSeewo 3.0 config (encrypted; never stored as plaintext)\n";
    add(L"AutoEngage=%d\n", c.autoEngage ? 1 : 0);
    add(L"SuppressAll=%d\n", c.suppressAll ? 1 : 0);
    add(L"TargetFullscreen=%d\n", c.targetFullscreenOnly ? 1 : 0);
    add(L"MinCoveragePercent=%d\n", c.targetMinCoveragePct);
    add(L"Targets=%s\n", JoinList(c.targetProcesses).c_str());
    add(L"Classes=%s\n", JoinList(c.targetClasses).c_str());
    add(L"Titles=%s\n", JoinList(c.targetTitles).c_str());
    add(L"IntervalMs=%lu\n", (unsigned long)c.fightIntervalMs);
    add(L"FreezeAfterStrikes=%d\n", c.freezeAfterStrikes);
    add(L"Freeze=%d\n", c.freezeEnabled ? 1 : 0);
    add(L"OffscreenAtStrikes=%d\n", c.offscreenAtStrikes);
    add(L"CloakAtStrikes=%d\n", c.cloakAtStrikes);
    add(L"AlphaAtStrikes=%d\n", c.alphaAtStrikes);
    add(L"StripVisibleBit=%d\n", c.stripVisibleBit ? 1 : 0);
    add(L"KeepTopmostOff=%d\n", c.keepTopmostOff ? 1 : 0);
    add(L"ResumeAutoSeconds=%d\n", c.resumeAutoSeconds);
    add(L"ExcludeClasses=%s\n", JoinList(c.excludeClasses).c_str());
    add(L"ExcludeProcesses=%s\n", JoinList(c.excludeProcesses).c_str());
    add(L"Verbose=%d\n", c.verbose ? 1 : 0);
    add(L"KillProtect=%d\n", c.killProtect ? 1 : 0);
    add(L"BrandFlash=%d\n", c.brandFlash ? 1 : 0);
    add(L"BrandFlashMs=%d\n", c.brandFlashMs);
    add(L"Tray=%d\n", c.trayIcon ? 1 : 0);

    // [cast] 文字广播任务定义（运行进度落在 %LOCALAPPDATA%\fkSeewo\cast.state）
    out += L"[cast]\n";
    add(L"CastEnabled=%d\n", c.castEnabled ? 1 : 0);
    add(L"CastType=%d\n", c.castType);
    add(L"CastTitle=%s\n", OneLine(c.castTitle, 120).c_str());
    add(L"CastText=%s\n", OneLine(c.castText, 400).c_str());
    add(L"CastColor=%s\n", OneLine(c.castColor, 16).c_str());
    add(L"CastSeconds=%d\n", c.castSeconds);
    add(L"CastMode=%d\n", c.castMode);
    add(L"CastAt=%s\n", OneLine(c.castAt, 40).c_str());
    add(L"CastIntervalMin=%d\n", c.castIntervalMin);
    add(L"CastRepeat=%d\n", c.castRepeat);
    add(L"CastMaxCount=%d\n", c.castMaxCount);
    add(L"CastPort=%d\n", c.castPort);
    add(L"CastInject=%d\n", c.castInject ? 1 : 0);

    // [power] 希沃自动关机拦截（默认开）
    out += L"[power]\n";
    add(L"PowerGuard=%d\n", c.powerGuard ? 1 : 0);
    add(L"PowerGuardSeewoOnly=%d\n", c.powerGuardSeewoOnly ? 1 : 0);
    add(L"PowerGuardSecureDesktop=%d\n", c.powerGuardSecureDesktop ? 1 : 0);
    add(L"PowerGuardSession=%d\n", c.powerGuardSession ? 1 : 0);
    add(L"PowerGuardTimeoutSec=%d\n", c.powerGuardTimeoutSec);
    return out;
}

// ---------------------------------------------------------------------------
Config LoadConfig() {
    Config c = BuiltinDefaults();

    // 1) 内置密文
    std::vector<unsigned char> blob(kCfgBlob, kCfgBlob + kCfgBlobSize);
    std::vector<unsigned char> plain;
    if (SecretUnseal(blob, plain)) {
        c = ParseConfigText(FromUtf8((const char*)plain.data(), plain.size()), c);
        Logf(L"config: 内置密文已解密并应用");
    } else {
        Logf(L"config: 内置密文解不开（构建口令不一致？），退回代码默认值");
    }
    SecureWipe(plain.data(), plain.size());

    // 2) 运行时覆盖（母本 exe 的隐藏 ADS；母本不在/ADS 不可写时用隐藏密文文件）
    std::vector<unsigned char> raw;
    bool have = false;
    if (FileExists(AnchorExe())) have = ReadFileHandle(StreamPath(), raw);
    if (!have) have = ReadFileHandle(FallbackPath(), raw);
    if (have) {
        std::vector<unsigned char> over;
        if (SecretUnseal(raw, over)) {
            c = ParseConfigText(FromUtf8((const char*)over.data(), over.size()), c);
            Logf(L"config: 运行时覆盖已解密并应用（%u 字节密文）", (unsigned)raw.size());
        } else {
            Logf(L"config: 运行时覆盖解密失败（%u 字节），忽略", (unsigned)raw.size());
        }
        SecureWipe(over.data(), over.size());
    }
    ClampConfig(c);

    // 闪现（首次压下锁屏时的 FkSeewo 字样）统一到 3 秒、黑色字。
    // 历史默认值 100 / 200 / 1000 都不是刻意设置，读出来时一次性迁移到 3000。
    if (c.brandFlashMs == 100 || c.brandFlashMs == 200 || c.brandFlashMs == 1000)
        c.brandFlashMs = 3000;
    return c;
}

bool SaveConfig(const Config& cfg) {
    std::string text = ToUtf8(ConfigText(cfg));
    std::vector<unsigned char> plain(text.begin(), text.end());
    std::vector<unsigned char> blob;
    bool ok = SecretSeal(plain, blob);
    SecureWipe(plain.data(), plain.size());
    if (!ok) {
        Logf(L"config: 加密失败，配置没保存");
        return false;
    }

    EnsureDir(DataDir());
    bool adsOk = false;
    if (FileExists(AnchorExe())) {
        adsOk = WriteFileHandle(StreamPath(), blob.data(), blob.size());
        if (adsOk)
            Logf(L"config: 已写入加密覆盖（ADS %s，%u 字节）", StreamPath().c_str(),
                 (unsigned)blob.size());
    }

    // 镜像：隐藏+系统属性的密文文件。升级换 exe 会丢掉 ADS，靠它把设置带过去。
    std::wstring fb = FallbackPath();
    bool fileOk = WriteFileHandle(fb, blob.data(), blob.size());
    if (fileOk) {
        SetFileAttributesW(fb.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
        Logf(L"config: 已写入隐藏密文镜像 %s（%u 字节）", fb.c_str(), (unsigned)blob.size());
    }

    if (!adsOk && !fileOk) Logf(L"config: 保存失败（ADS + 镜像都写不进去）");
    return adsOk || fileOk;
}

} // namespace fk
