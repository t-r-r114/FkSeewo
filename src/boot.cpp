// boot.cpp - fkSeewoBoot：开机侧的「会话桥 + 存活巡检」
//
// 部署形态：机器启动脚本（GPO Machine\Scripts\Startup，SYSTEM / session 0）
// 拉起 D:\1\1.exe（就是本程序改名），它等交互会话出现，再把 fkSeewo.exe 投进去跑：
//
//   WTSQueryUserToken(session) → 有 UAC 分裂令牌就取 linked（提权）令牌
//   → DuplicateTokenEx(TokenPrimary) → CreateEnvironmentBlock
//   → CreateProcessAsUser(lpDesktop = "winsta0\default")
//
// 2.0 新增：
//   * 存活巡检：常驻模式下每 5 s 看一次 Global\fkSeewo.Toggle 还在不在；
//     守护进程被杀/崩溃（keeper 也一起没了）时，自动再投一次。
//   * 目标可配置：同目录 fkSeewoBoot.ini 的 [boot] Target=/TargetArgs=，
//     默认同目录 fkSeewo.exe（本程序改名成 1.exe 也不影响）。
//
// 用法：
//   fkSeewoBoot.exe                     常驻：等登录 → 投一次 → 巡检 → 掉了再投
//   fkSeewoBoot.exe --once              只处理当前会话一次（手工验证用）
//   fkSeewoBoot.exe --dry-run           只打印会话与判定，不启动任何东西
//   fkSeewoBoot.exe --session 2         指定会话号（默认自动挑 console）
//   fkSeewoBoot.exe --target X.exe      指定要投的程序
//   fkSeewoBoot.exe --target-args "..." 目标程序的命令行参数
//   fkSeewoBoot.exe --no-watch          只投一次，不做存活巡检
//   fkSeewoBoot.exe --quiet             不往屏幕写（日志照写）
//
// 退出码：0 成功/已处理；2 没有可用的交互会话；3 目标缺失或投递失败。
#include "common.h"

#include <userenv.h>
#include <wtsapi32.h>

#include <cstdarg>
#include <cstdlib>
#include <string>
#include <vector>

#pragma comment(lib, "wtsapi32.lib")
#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "advapi32.lib")

using namespace fk;

namespace {

// ---------------------------------------------------------------------------
bool g_quiet = false;

void Outf(const wchar_t* fmt, ...) {
    wchar_t msg[2048]{};
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(msg, _countof(msg), _TRUNCATE, fmt, ap);
    va_end(ap);

    Logf(L"%s", msg);
    if (g_quiet) return;

    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!h || h == INVALID_HANDLE_VALUE) return;

    std::wstring line = std::wstring(msg) + L"\n";
    DWORD mode = 0;
    if (GetConsoleMode(h, &mode)) {
        DWORD w = 0;
        WriteConsoleW(h, line.c_str(), (DWORD)line.size(), &w, nullptr);
    } else {
        int n = WideCharToMultiByte(CP_UTF8, 0, line.c_str(), (int)line.size(),
                                    nullptr, 0, nullptr, nullptr);
        if (n > 0) {
            std::string u((size_t)n, '\0');
            WideCharToMultiByte(CP_UTF8, 0, line.c_str(), (int)line.size(),
                                &u[0], n, nullptr, nullptr);
            DWORD w2 = 0;
            WriteFile(h, u.data(), (DWORD)u.size(), &w2, nullptr);
        }
    }
}

// ---------------------------------------------------------------------------
struct SessionInfo {
    DWORD                 id       = 0;
    WTS_CONNECTSTATE_CLASS state   = WTSDown;
    DWORD                 protocol = 0xFFFFFFFF;
    std::wstring          name;
    std::wstring          user;
};

std::wstring QueryStr(DWORD sid, WTS_INFO_CLASS cls) {
    LPWSTR p = nullptr;
    DWORD  cb = 0;
    std::wstring out;
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sid, cls, &p, &cb) && p) {
        out.assign(p);
        WTSFreeMemory(p);
    }
    return out;
}

DWORD QueryDword(DWORD sid, WTS_INFO_CLASS cls) {
    LPWSTR p = nullptr;
    DWORD  cb = 0;
    DWORD  out = 0xFFFFFFFF;
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sid, cls, &p, &cb) &&
        p && cb >= sizeof(DWORD)) {
        out = *reinterpret_cast<DWORD*>(p);
        WTSFreeMemory(p);
    }
    return out;
}

std::vector<SessionInfo> EnumSessions() {
    std::vector<SessionInfo> out;
    PWTS_SESSION_INFOW arr = nullptr;
    DWORD n = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &arr, &n)) return out;

    for (DWORD i = 0; i < n; ++i) {
        SessionInfo s;
        s.id       = arr[i].SessionId;
        s.state    = arr[i].State;
        s.name     = arr[i].pWinStationName ? arr[i].pWinStationName : L"";
        s.user     = QueryStr(s.id, WTSUserName);
        s.protocol = QueryDword(s.id, WTSClientProtocolType);
        if (_wcsicmp(s.name.c_str(), L"Console") == 0) s.protocol = 0;
        out.push_back(s);
    }
    WTSFreeMemory(arr);
    return out;
}

const wchar_t* StateName(WTS_CONNECTSTATE_CLASS st) {
    switch (st) {
    case WTSActive:       return L"Active";
    case WTSConnected:    return L"Connected";
    case WTSConnectQuery: return L"ConnectQuery";
    case WTSShadow:       return L"Shadow";
    case WTSDisconnected: return L"Disconnected";
    case WTSIdle:         return L"Idle";
    case WTSListen:       return L"Listen";
    case WTSReset:        return L"Reset";
    case WTSDown:         return L"Down";
    case WTSInit:         return L"Init";
    default:              return L"?";
    }
}

bool PickSession(DWORD want, SessionInfo& out, std::wstring& why) {
    std::vector<SessionInfo> all = EnumSessions();
    if (all.empty()) {
        why = L"WTSEnumerateSessions 没有返回任何会话";
        return false;
    }

    if (want != 0xFFFFFFFF) {
        for (auto& s : all) {
            if (s.id == want) {
                out = s;
                why = L"--session 指定";
                if (s.state != WTSActive) {
                    why += L"，但该会话不是 Active";
                    return false;
                }
                return true;
            }
        }
        why = L"--session 指定的会话不存在";
        return false;
    }

    for (auto& s : all) {
        if (s.id != 0 && s.protocol == 0 && s.state == WTSActive) {
            out = s;
            why = L"console 会话 Active";
            return true;
        }
    }
    for (auto& s : all) {
        if (s.id != 0 && s.state == WTSActive) {
            out = s;
            why = L"任一 Active 交互会话（非 console）";
            return true;
        }
    }
    why = L"没有 Active 的交互会话";
    return false;
}

// ---------------------------------------------------------------------------
DWORD LaunchInSession(const SessionInfo& s, const std::wstring& exe, const std::wstring& extraArgs) {
    std::wstring dir = ExeDir();
    size_t slash = exe.find_last_of(L"\\/");
    if (slash != std::wstring::npos) dir = exe.substr(0, slash);

    std::wstring cmd = L"\"" + exe + L"\"";
    if (!extraArgs.empty()) cmd += L" " + extraArgs;
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);

    STARTUPINFOW si{};
    si.cb        = sizeof(si);
    si.dwFlags   = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};

    if (s.id == CurrentSessionId()) {
        if (!CreateProcessW(exe.c_str(), buf.data(), nullptr, nullptr, FALSE,
                            CREATE_UNICODE_ENVIRONMENT, nullptr, dir.c_str(), &si, &pi)) {
            Outf(L"[x] 同会话 CreateProcess 失败 %lu", GetLastError());
            return 0;
        }
        DWORD pid = pi.dwProcessId;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        Outf(L"[+] 同会话直接启动 pid=%lu", pid);
        return pid;
    }

    HANDLE tok = nullptr;
    if (!WTSQueryUserToken(s.id, &tok)) {
        Outf(L"[x] WTSQueryUserToken(%lu) 失败 %lu —— 需要 SYSTEM 权限（SeTcbPrivilege）",
             s.id, GetLastError());
        return 0;
    }

    HANDLE useTok = tok;
    HANDLE linked = nullptr;
    TOKEN_ELEVATION_TYPE et = TokenElevationTypeDefault;
    DWORD cb = sizeof(et);
    if (GetTokenInformation(tok, TokenElevationType, &et, sizeof(et), &cb) &&
        et == TokenElevationTypeLimited) {
        TOKEN_LINKED_TOKEN lt{};
        DWORD cb2 = sizeof(lt);
        if (GetTokenInformation(tok, TokenLinkedToken, &lt, sizeof(lt), &cb2) && lt.LinkedToken) {
            linked = lt.LinkedToken;
            useTok = linked;
            Outf(L"[.] 会话 %lu 是分裂令牌，改用 linked（提权）令牌", s.id);
        }
    }

    HANDLE primary = nullptr;
    if (!DuplicateTokenEx(useTok, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation,
                          TokenPrimary, &primary)) {
        Outf(L"[x] DuplicateTokenEx 失败 %lu", GetLastError());
        if (linked) CloseHandle(linked);
        CloseHandle(tok);
        return 0;
    }

    TOKEN_ELEVATION teChild{};
    DWORD cbChild = sizeof(teChild);
    bool childElevated = GetTokenInformation(primary, TokenElevation, &teChild,
                                             sizeof(teChild), &cbChild) &&
                         teChild.TokenIsElevated != 0;
    Outf(L"[.] 投递令牌：elevated=%d", childElevated ? 1 : 0);

    LPVOID env = nullptr;
    CreateEnvironmentBlock(&env, primary, FALSE);

    static wchar_t kDesktop[] = L"winsta0\\default";
    si.lpDesktop = kDesktop;

    BOOL ok = CreateProcessAsUserW(primary, exe.c_str(), buf.data(), nullptr, nullptr, FALSE,
                                   CREATE_UNICODE_ENVIRONMENT, env, dir.c_str(), &si, &pi);
    DWORD err = GetLastError();

    if (env) DestroyEnvironmentBlock(env);
    CloseHandle(primary);
    if (linked) CloseHandle(linked);
    CloseHandle(tok);

    if (!ok) {
        Outf(L"[x] CreateProcessAsUser 失败 %lu（会话 %lu）", err, s.id);
        return 0;
    }

    DWORD pid = pi.dwProcessId;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    Outf(L"[+] 已投递到会话 %lu（用户 %s，pid=%lu）", s.id,
         s.user.empty() ? L"?" : s.user.c_str(), pid);
    return pid;
}

// ---------------------------------------------------------------------------
struct Options {
    bool         once     = false;
    bool         dryRun   = false;
    bool         quiet    = false;
    bool         watch    = true;
    bool         force    = false;      // --force / --once：忽略「已停止」标记
    bool         explicitStart = false; // --start：清掉标记并立即投递
    DWORD        session  = 0xFFFFFFFF;
    std::wstring target;
    std::wstring targetArgs;
};

Options g_opt;
DWORD   g_doneSid    = 0;
DWORD   g_attemptSid = 0;
int     g_attempts   = 0;
ULONGLONG g_lastLaunchTick = 0;
bool    g_stopNoted  = false;   // 「已停止」日志只打一次，别每秒刷屏

bool DaemonAlive() {
    HANDLE evt = OpenEventW(EVENT_MODIFY_STATE, FALSE, kEvtAlive);
    if (!evt) return false;
    CloseHandle(evt);
    return true;
}

// 3.0.6：用户从托盘「停止运行」之后，会话桥不能再把守护进程拉起来。
// 停止标记由守护进程/工具双写到 %LOCALAPPDATA% 与 %ProgramData%（见 common.cpp）。
// 会话桥是 SYSTEM，看到的是 %ProgramData% 那份。
bool StoppedByUser() {
    if (g_opt.force) return false;
    // 上次开机留下的标记 → 本次开机恢复自启（用户要的是「退出」，不是「永久禁用」）
    if (StopMarkerFromPreviousBoot()) {
        if (!g_stopNoted) {
            Outf(L"[.] 停止标记来自上一次开机，本次开机恢复自启");
            g_stopNoted = true;
        }
        ClearStopMarkers();
        return false;
    }
    return StopMarkerExists();
}

bool TryLaunchOnce(bool fromWatch) {
    // 先看「有人按过停止」——这是 3.0.5 及以前停止无效的直接原因：
    // 以前只凭 Global\fkSeewo.Alive 判断存活，守护进程一退就重新投递 1.exe。
    if (StoppedByUser()) {
        if (!g_stopNoted) {
            Outf(L"[.] 检测到「已停止」标记（%%ProgramData%%\\fkSeewo\\stopped.flag 等），"
                 L"不再自动拉起；要恢复运行：1.exe 或 fkSeewoBoot.exe --start");
            g_stopNoted = true;
        }
        return true;
    }
    g_stopNoted = false;

    SessionInfo s;
    std::wstring why;
    if (!PickSession(g_opt.session, s, why)) {
        Outf(L"[.] %s —— 等下一次登录事件", why.c_str());
        return false;
    }

    if (fromWatch && DaemonAlive()) {
        if (g_doneSid != s.id) {
            Outf(L"[.] 会话 %lu 里守护进程已在（无需投递）", s.id);
            g_doneSid = s.id;
        }
        return true;
    }

    if (g_doneSid == s.id && !fromWatch) return true;

    if (!FileExists(g_opt.target)) {
        Outf(L"[x] 目标不存在：%s", g_opt.target.c_str());
        g_doneSid = s.id;
        return false;
    }

    if (g_attemptSid != s.id) {
        g_attemptSid = s.id;
        g_attempts   = 0;
    }
    if (g_attempts >= 40) {
        Outf(L"[x] 会话 %lu 已试过 40 次，放弃（等注销/重新登录再试）", s.id);
        g_doneSid = s.id;
        return false;
    }
    ++g_attempts;

    Outf(L"[.] 目标会话 %lu（%s，用户 %s，%s，第 %d 次尝试）", s.id, s.name.c_str(),
         s.user.empty() ? L"?" : s.user.c_str(), why.c_str(), g_attempts);

    DWORD pid = LaunchInSession(s, g_opt.target, g_opt.targetArgs);
    if (!pid) return false;

    g_doneSid = s.id;
    g_lastLaunchTick = GetTickCount64();
    return true;
}

// ---------------------------------------------------------------------------
constexpr UINT WM_FK_CHECK = WM_APP + 1;
constexpr UINT_PTR TIMER_ID = 1;

LRESULT CALLBACK WndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_FK_CHECK:
    case WM_TIMER:
        if (g_opt.watch) TryLaunchOnce(true);
        return 0;
    case WM_WTSSESSION_CHANGE:
        if (wp == WTS_SESSION_LOGON) {
            Outf(L"[.] 会话 %lu 登录", (DWORD)lp);
            g_doneSid = 0;
            TryLaunchOnce(false);
        } else if (wp == WTS_SESSION_LOGOFF) {
            Outf(L"[.] 会话 %lu 注销", (DWORD)lp);
            if (g_doneSid == (DWORD)lp) { g_doneSid = 0; g_attempts = 0; }
        }
        return 0;
    case WM_ENDSESSION:
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(h, msg, wp, lp);
    }
}

int RunResident() {
    WNDCLASSW wc{};
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"fkSeewoBootWnd";
    if (!RegisterClassW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        Outf(L"[x] RegisterClass 失败 %lu", GetLastError());
        return 3;
    }

    HWND h = CreateWindowExW(0, L"fkSeewoBootWnd", kBrand, 0,
                             0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);
    if (!h) {
        Outf(L"[x] CreateWindowEx 失败 %lu", GetLastError());
        return 3;
    }

    if (!WTSRegisterSessionNotification(h, NOTIFY_FOR_ALL_SESSIONS))
        Outf(L"[!] WTSRegisterSessionNotification 失败 %lu（退回轮询）", GetLastError());

    SetTimer(h, TIMER_ID, 1000, nullptr);
    PostMessageW(h, WM_FK_CHECK, 0, 0);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

void PrintSessions() {
    auto all = EnumSessions();
    Outf(L"[.] 本进程：pid=%lu 会话=%lu elevated=%d",
         GetCurrentProcessId(), CurrentSessionId(), IsElevated() ? 1 : 0);
    for (auto& s : all) {
        Outf(L"    会话 %-3lu %-14s state=%-12s proto=%-4lu user=%s",
             s.id, s.name.c_str(), StateName(s.state), s.protocol,
             s.user.empty() ? L"-" : s.user.c_str());
    }
}

void PrintHelp() {
    Outf(L"fkSeewoBoot %s —— 开机侧会话桥 + 存活巡检\n"
         L"  fkSeewoBoot.exe [--once] [--dry-run] [--quiet] [--no-watch]\n"
         L"                  [--start|--force] [--session N] [--target <exe>]\n"
         L"                  [--target-args \"...\"]\n"
         L"  默认常驻：等交互会话登录 → 把 --target（默认同目录 fkSeewo.exe）\n"
         L"  投到该会话里（优先提权令牌），并每 5s 巡检一次、掉了就再投。\n"
         L"  托盘「停止运行」会写停止标记：巡检看到标记就不再拉起，直到\n"
         L"  --start（清标记并立即投递）或显式运行 1.exe。\n"
         L"  机器启动脚本用 SYSTEM 拉起它（部署名通常是 1.exe）。",
         kVersion);
}

// 同目录 1.exe（3.0 起部署名就是启动器）或 fkSeewo.exe
void ResolveDefaultTarget() {
    std::wstring self = ToLower(ExePath());
    std::wstring one = JoinPath(ExeDir(), L"1.exe");
    if (FileExists(one) && ToLower(one) != self) {
        g_opt.target = one;
        return;
    }
    std::wstring exe = JoinPath(ExeDir(), L"fkSeewo.exe");
    if (FileExists(exe) && ToLower(exe) != self) {
        g_opt.target = exe;
        return;
    }
    g_opt.target = one;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    // 部署形态：1.exe = 启动器，会话桥自己叫 fkSeewoBoot.exe。
    // 老形态：fkSeewo.exe = 启动器、1.exe = 本程序改名。两种都能找到要投的目标。
    ResolveDefaultTarget();

    std::wstring argTarget, argArgs;
    bool haveTarget = false, haveArgs = false;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--once")      g_opt.once = true;
        else if (a == L"--dry-run" || a == L"--dryrun") g_opt.dryRun = true;
        else if (a == L"--quiet") g_opt.quiet = true;
        else if (a == L"--no-watch") g_opt.watch = false;
        else if (a == L"--watch")    g_opt.watch = true;
        else if (a == L"--start") { g_opt.force = true; g_opt.explicitStart = true; }
        else if (a == L"--force") g_opt.force = true;
        else if (a == L"--help" || a == L"-h" || a == L"/?") { PrintHelp(); return 0; }
        else if (a == L"--session" && i + 1 < argc) g_opt.session = (DWORD)_wtoi(argv[++i]);
        else if (a == L"--target" && i + 1 < argc)  { argTarget = argv[++i]; haveTarget = true; }
        else if (a == L"--target-args" && i + 1 < argc) { argArgs = argv[++i]; haveArgs = true; }
        else { Outf(L"[!] 忽略未知参数：%s", a.c_str()); }
    }
    g_quiet = g_opt.quiet;

    // 优先级：命令行 > 默认同目录 1.exe / fkSeewo.exe
    if (haveTarget) g_opt.target = argTarget;
    if (haveArgs)   g_opt.targetArgs = argArgs;

    std::wstring dataDir = MachineDir();
    EnsureDir(dataDir);
    LogInit(JoinPath(dataDir, L"boot.log"));

    if (g_opt.explicitStart) {
        ClearStopMarkers();
        Outf(L"[.] --start：已清除「已停止」标记，恢复自动拉起");
    }
    if (g_opt.once) g_opt.force = true;   // 手工 --once 是显式验证：忽略停止标记

    std::wstring priv;
    bool privOk[3];
    privOk[0] = EnablePrivilege(L"SeTcbPrivilege");
    privOk[1] = EnablePrivilege(L"SeAssignPrimaryTokenPrivilege");
    privOk[2] = EnablePrivilege(L"SeIncreaseQuotaPrivilege");
    priv = privOk[0] ? L"SeTcb=on " : L"SeTcb=FAIL ";
    priv += privOk[1] ? L"SeAssignPrimaryToken=on " : L"SeAssignPrimaryToken=FAIL ";
    priv += privOk[2] ? L"SeIncreaseQuota=on " : L"SeIncreaseQuota=FAIL ";

    Outf(L"==== fkSeewoBoot %s 启动 pid=%lu session=%lu elevated=%d / %s",
         kVersion, GetCurrentProcessId(), CurrentSessionId(),
         IsElevated() ? 1 : 0, priv.c_str());
    Outf(L"[.] 目标：%s %s  巡检：%d", g_opt.target.c_str(), g_opt.targetArgs.c_str(),
         g_opt.watch ? 1 : 0);

    if (g_opt.dryRun) {
        PrintSessions();
        SessionInfo s;
        std::wstring why;
        bool ok = PickSession(g_opt.session, s, why);
        if (ok) Outf(L"[.] 判定：会投到会话 %lu", s.id);
        else    Outf(L"[.] 判定：不会投 —— %s", why.c_str());
        return ok ? 0 : 2;
    }

    if (g_opt.once) {
        PrintSessions();
        g_opt.watch = false;
        if (TryLaunchOnce(false)) return 0;
        SessionInfo s;
        std::wstring why;
        return PickSession(g_opt.session, s, why) ? 3 : 2;
    }

    PrintSessions();
    Outf(L"[.] 常驻模式：等登录事件 + 1s 存活巡检（注销/进程被杀才结束）");
    int rc = RunResident();
    Outf(L"==== fkSeewoBoot 退出 rc=%d", rc);
    return rc;
}
