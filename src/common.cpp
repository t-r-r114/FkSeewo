// common.cpp - fkSeewo 公共实现（路径 / 日志 / 权限 / Defender 白名单）
#include "common.h"

#include <shlobj.h>
#include <shellapi.h>

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

namespace fk {

namespace {

std::wstring g_logPath;
std::mutex   g_logMu;

void WriteUtf8(FILE* f, const std::wstring& s) {
    if (s.empty()) return;
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return;
    std::string utf8((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), &utf8[0], n, nullptr, nullptr);
    fwrite(utf8.data(), 1, utf8.size(), f);
}

bool RunHidden(const std::wstring& cmd, DWORD timeoutMs, DWORD* codeOut) {
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                        nullptr, nullptr, &si, &pi)) {
        return false;
    }
    DWORD w = WaitForSingleObject(pi.hProcess, timeoutMs);
    if (w == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 1);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (codeOut) *codeOut = code;
    return true;
}

std::wstring QuotePs(const std::wstring& s) {
    std::wstring out = s;
    size_t p = 0;
    while ((p = out.find(L'\'', p)) != std::wstring::npos) {
        out.insert(p, 1, L'\'');
        p += 2;
    }
    return out;
}

std::vector<std::wstring> KnownExeNames() {
    return { L"1.exe", L"fkSeewo.exe", L"fkSeewoDaemon.exe", L"fkSeewoBoot.exe",
             L"fkSeewoTool.exe", L"fkSeewoUpdate.exe", L"fkSeewoTest.exe",
             L"PrintIsolationHost.exe" };
}

bool RegAddValues(const wchar_t* subkey, const std::vector<std::wstring>& names) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, nullptr, 0,
                        KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &key, nullptr) != ERROR_SUCCESS)
        return false;
    bool ok = true;
    for (const auto& n : names) {
        DWORD zero = 0;
        if (RegSetValueExW(key, n.c_str(), 0, REG_DWORD,
                           reinterpret_cast<const BYTE*>(&zero), sizeof(zero)) != ERROR_SUCCESS)
            ok = false;
    }
    RegCloseKey(key);
    return ok;
}

} // namespace

// ---------------------------------------------------------------------------
std::wstring ExePath() {
    wchar_t buf[4096]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, (DWORD)(sizeof(buf) / sizeof(buf[0]) - 1));
    return std::wstring(buf, n);
}

std::wstring ExeDir() {
    std::wstring p = ExePath();
    size_t i = p.find_last_of(L"\\/");
    return (i == std::wstring::npos) ? p : p.substr(0, i);
}

std::wstring JoinPath(const std::wstring& a, const std::wstring& b) {
    if (a.empty()) return b;
    if (b.empty()) return a;
    wchar_t last = a[a.size() - 1];
    if (last == L'\\' || last == L'/') return a + b;
    return a + L"\\" + b;
}

std::wstring DataDir() {
    std::wstring base;
    PWSTR p = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &p)) && p) {
        base = p;
        CoTaskMemFree(p);
    }
    if (base.empty()) {
        wchar_t tmp[MAX_PATH]{};
        if (GetTempPathW(MAX_PATH, tmp)) base = tmp;
    }
    return JoinPath(base, kBrand);
}

std::wstring MachineDir() {
    std::wstring base;
    wchar_t pd[MAX_PATH]{};
    if (GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH)) base = pd;
    else base = L"C:\\ProgramData";
    return JoinPath(base, kBrand);
}

bool EnsureDir(const std::wstring& dir) {
    if (dir.empty()) return false;
    int rc = SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
    return rc == ERROR_SUCCESS || rc == ERROR_ALREADY_EXISTS || rc == ERROR_FILE_EXISTS;
}

bool FileExists(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool ReadAllBytes(const std::wstring& path, std::vector<unsigned char>& out) {
    out.clear();
    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) return false;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n > 0) {
        out.resize((size_t)n);
        if (fread(out.data(), 1, out.size(), f) != out.size()) out.clear();
    }
    fclose(f);
    return !out.empty();
}

bool WriteAllBytes(const std::wstring& path, const void* data, size_t size) {
    // Win32 规定：目标已存在且带 HIDDEN / SYSTEM 属性时，CREATE_ALWAYS 直接 ERROR_ACCESS_DENIED。
    // 而本程序自己就会把 cast.state / status.txt / .fkcfg 设成隐藏（WriteAllBytes 之后调用方再设属性），
    // 于是「第二次写」必失败。先摘属性，写完恢复原属性。
    const DWORD kMask = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY;
    DWORD attr = GetFileAttributesW(path.c_str());
    bool restore = (attr != INVALID_FILE_ATTRIBUTES) && (attr & kMask) != 0;
    if (restore) SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);

    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    bool ok = false;
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wrote = 0;
        ok = (size == 0) ||
             (WriteFile(h, data, (DWORD)size, &wrote, nullptr) != FALSE && wrote == size);
        CloseHandle(h);
    }
    if (restore) SetFileAttributesW(path.c_str(), attr & kMask);
    return ok;
}

bool DeleteFileQuiet(const std::wstring& path) {
    if (path.empty()) return true;
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN |
                                                     FILE_ATTRIBUTE_SYSTEM)) != 0)
        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    if (!FileExists(path)) return true;
    return DeleteFileW(path.c_str()) != FALSE;
}

// ---------------------------------------------------------------- 停止标记
std::wstring StopFlagPath() { return JoinPath(DataDir(), L"stopped.flag"); }
std::wstring MachineStopFlagPath() { return JoinPath(MachineDir(), L"stopped.flag"); }

namespace {

// 停止令牌是 HMAC 文本：FKSTOP1|<tick>|<hex>。这里只做前缀探测，不验签——
// 验签是守护进程/keeper 的事；会话桥只需要「有人合法地按下过停止」这个事实。
bool LooksLikeStopToken(const std::wstring& path) {
    std::vector<unsigned char> raw;
    if (!ReadAllBytes(path, raw)) return false;
    static const char kPrefix[] = "FKSTOP1|";
    const size_t n = sizeof(kPrefix) - 1;
    return raw.size() >= n && memcmp(raw.data(), kPrefix, n) == 0;
}

} // namespace

bool StopMarkerExists() {
    if (FileExists(StopFlagPath())) return true;
    if (FileExists(MachineStopFlagPath())) return true;
    if (LooksLikeStopToken(JoinPath(DataDir(), L"stop.token"))) return true;
    if (LooksLikeStopToken(JoinPath(MachineDir(), L"stop.token"))) return true;
    return false;
}

// stopped.flag 的内容：stop|<why>|<GetTickCount64()>
// GetTickCount64 从本次开机开始计数且单调，所以「标记里的 tick > 当前 tick」
// 只可能是上一次开机会话写的。会话桥据此实现：
//   停止 = 本次开机内不再自动拉起；重启机器后恢复自启（想立刻恢复就显式跑 1.exe）。
bool StopMarkerFromPreviousBoot() {
    const std::wstring paths[] = { StopFlagPath(), MachineStopFlagPath() };
    const ULONGLONG now = GetTickCount64();
    for (const auto& p : paths) {
        std::vector<unsigned char> raw;
        if (!ReadAllBytes(p, raw)) continue;
        std::string s((const char*)raw.data(), raw.size());
        size_t bar = s.rfind('|');
        if (bar == std::string::npos) continue;
        unsigned long long tick = _strtoui64(s.c_str() + bar + 1, nullptr, 10);
        if (!tick) continue;
        if (tick > now + 2000) return true;      // 上次开机写的
    }
    return false;
}

void WriteStopMarker(const char* why) {
    EnsureDir(DataDir());
    EnsureDir(MachineDir());
    char buf[160]{};
    _snprintf_s(buf, _countof(buf), _TRUNCATE, "stop|%s|%llu",
                (why && *why) ? why : "user", (unsigned long long)GetTickCount64());
    size_t len = strlen(buf);
    bool a = WriteAllBytes(StopFlagPath(), buf, len);
    bool b = WriteAllBytes(MachineStopFlagPath(), buf, len);
    std::wstring wwhy = (why && *why) ? FromUtf8(why, strlen(why)) : std::wstring(L"user");
    Logf(L"stop: 停止标记已写入（data=%d machine=%d why=%s）", a ? 1 : 0, b ? 1 : 0,
         wwhy.c_str());
}

void ClearStopMarkers() {
    DeleteFileQuiet(StopFlagPath());
    DeleteFileQuiet(MachineStopFlagPath());
}

std::wstring ToLower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) {
        return (c >= L'A' && c <= L'Z') ? (wchar_t)(c - L'A' + L'a') : c;
    });
    return s;
}

std::wstring Trim(const std::wstring& s) {
    size_t b = s.find_first_not_of(L" \t\r\n");
    if (b == std::wstring::npos) return std::wstring();
    size_t e = s.find_last_not_of(L" \t\r\n");
    return s.substr(b, e - b + 1);
}

// Win32 错误码 → 现场能看懂的一句话（写盘失败时直接进日志/状态行）
std::wstring Win32Hint(DWORD e) {
    switch (e) {
    case 0:    return L"成功";
    case 2:    return L"找不到文件/路径";
    case 3:    return L"路径不存在";
    case 5:    return L"拒绝访问（ACL / 自保护 / 只读）";
    case 19:   return L"介质写保护";
    case 32:   return L"文件被占用（共享冲突）";
    case 33:   return L"文件被锁定（独占）";
    case 87:   return L"参数错误";
    case 112:  return L"磁盘空间不足";
    case 1392: return L"文件或目录已损坏";
    default:   return L"Win32 错误";
    }
}

std::string ToUtf8(const std::wstring& s) {
    if (s.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), &out[0], n, nullptr, nullptr);
    return out;
}

std::wstring FromUtf8(const char* p, size_t n) {
    if (!p || !n) return std::wstring();
    int w = MultiByteToWideChar(CP_UTF8, 0, p, (int)n, nullptr, 0);
    if (w <= 0) return std::wstring();
    std::wstring out((size_t)w, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, p, (int)n, &out[0], w);
    return out;
}

// ---------------------------------------------------------------------------
void LogInit(const std::wstring& file) {
    std::lock_guard<std::mutex> lk(g_logMu);
    g_logPath = file;
}

void Logf(const wchar_t* fmt, ...) {
    wchar_t msg[2048]{};
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(msg, _countof(msg), _TRUNCATE, fmt, ap);
    va_end(ap);

    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t line[2400]{};
    _snwprintf_s(line, _countof(line), _TRUNCATE,
                 L"[%04d-%02d-%02d %02d:%02d:%02d.%03d][pid=%lu][tid=%lu] %s\n",
                 st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                 (unsigned long)GetCurrentProcessId(), (unsigned long)GetCurrentThreadId(), msg);

    OutputDebugStringW(line);

    std::lock_guard<std::mutex> lk(g_logMu);
    if (g_logPath.empty()) return;
    FILE* f = nullptr;
    if (_wfopen_s(&f, g_logPath.c_str(), L"ab") == 0 && f) {
        WriteUtf8(f, line);
        fclose(f);
    }
}

// ---------------------------------------------------------------------------
bool IsElevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION te{};
    DWORD cb = sizeof(te);
    bool ok = GetTokenInformation(tok, TokenElevation, &te, cb, &cb) != FALSE && te.TokenIsElevated != 0;
    CloseHandle(tok);
    return ok;
}

bool RelaunchSelfElevated(const wchar_t* extraArgs) {
    std::wstring self = ExePath();
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb = L"runas";
    sei.lpFile = self.c_str();
    sei.lpParameters = extraArgs;
    sei.lpDirectory = ExeDir().c_str();
    sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei)) return false;
    if (sei.hProcess) CloseHandle(sei.hProcess);
    return true;
}

bool EnablePrivilege(const wchar_t* name) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr) != FALSE &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

void SetDpiAwareness() {
    using SetCtxFn = BOOL(WINAPI*)(DPI_AWARENESS_CONTEXT);
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        auto fn = reinterpret_cast<SetCtxFn>(GetProcAddress(user32, "SetProcessDpiAwarenessContext"));
        if (fn && fn(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)) return;
    }
    SetProcessDPIAware();
}

std::wstring ProcessImagePath(DWORD pid) {
    if (pid == 0) return std::wstring();
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return std::wstring();
    wchar_t buf[4096]{};
    DWORD sz = (DWORD)(sizeof(buf) / sizeof(buf[0]));
    std::wstring out;
    if (QueryFullProcessImageNameW(h, 0, buf, &sz)) out.assign(buf, sz);
    CloseHandle(h);
    return out;
}

std::wstring ProcessImageName(DWORD pid) {
    std::wstring out = ProcessImagePath(pid);
    size_t i = out.find_last_of(L"\\/");
    if (i != std::wstring::npos) out = out.substr(i + 1);
    return ToLower(out);
}

DWORD CurrentSessionId() {
    DWORD sid = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &sid);
    return sid;
}

// ---------------------------------------------------------------------------
// Windows Defender 白名单：先 Add-MpPreference（受支持、能穿过篡改保护），
// 失败再退注册表（Exclusions\Paths / Processes，值名就是路径 / 进程名）。
int DefenderExcludeOurPaths(const std::vector<std::wstring>* extraPaths) {
    std::vector<std::wstring> paths;
    paths.push_back(ExeDir());
    paths.push_back(DataDir());
    paths.push_back(MachineDir());
    if (extraPaths) {
        for (const auto& p : *extraPaths)
            if (!p.empty()) paths.push_back(p);
    }

    // 目录里现有的每个 exe 也单独加一份（“所有程序”）
    WIN32_FIND_DATAW fd{};
    std::wstring pattern = JoinPath(ExeDir(), L"*.exe");
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            paths.push_back(JoinPath(ExeDir(), fd.cFileName));
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }

    std::vector<std::wstring> procs = KnownExeNames();

    std::wstring pathList, procList;
    for (size_t i = 0; i < paths.size(); ++i) {
        if (i) pathList += L",";
        pathList += L"'" + QuotePs(paths[i]) + L"'";
    }
    for (size_t i = 0; i < procs.size(); ++i) {
        if (i) procList += L",";
        procList += L"'" + QuotePs(procs[i]) + L"'";
    }

    std::wstring ps =
        L"$ErrorActionPreference='Stop';"
        L"try {"
        L"Add-MpPreference -ExclusionPath @(" + pathList + L") -ErrorAction Stop;"
        L"Add-MpPreference -ExclusionProcess @(" + procList + L") -ErrorAction Stop;"
        L"exit 0"
        L"} catch { exit 2 }";

    std::wstring cmd = L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" +
                       ps + L"\"";
    DWORD code = 1;
    bool ran = RunHidden(cmd, 20000, &code);
    Logf(L"defender: Add-MpPreference ran=%d rc=%lu paths=%d procs=%d",
         ran ? 1 : 0, (unsigned long)code, (int)paths.size(), (int)procs.size());
    if (ran && code == 0) {
        Logf(L"defender: 已把程序与工作目录加入白名单（PowerShell）");
        return (int)paths.size();
    }

    bool a = RegAddValues(L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths", paths);
    bool b = RegAddValues(L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes", procs);
    Logf(L"defender: PowerShell 失败/不可用，注册表兜底 paths=%d procs=%d", a ? 1 : 0, b ? 1 : 0);
    return a ? (int)paths.size() : 0;
}

} // namespace fk
