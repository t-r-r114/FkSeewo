// daemon.cpp - fkSeewo 守护进程（3.0）
//
// 3.0 相对 2.0 的变更：
//   * 连点触发 / 通用窗口压制全部退役（不再装 WH_MOUSE_LL、不再数连击）；
//     只做「希沃锁屏一出现就按下去」。
//   * 配置不再读明文 ini：内置密文（构建期） + 口令密钥加密的隐藏 ADS（运行时改设置）。
//   * 系统托盘：右键 → 设置（要口令） / 还原 / 暂停 / 恢复 / 日志 / 停止运行（要口令）。
//   * 结束进程防护：RtlSetProcessIsCritical，被 taskkill/任务管理器结束 → 系统蓝屏；
//     keeper 兜底（无停止令牌 + 守护进程消失 → 硬错误关机）。
//   * 唯一安全出口：--stop <口令> / 托盘「停止运行」（均写 HMAC 停止令牌后解除保护）。
//   * 每次首次成功压下锁屏时，屏幕上闪现黑色 "FkSeewo" 1 秒。
#include "common.h"
#include "selfguard.h"
#include "protect.h"
#include "ui.h"
#include "cast.h"
#include "power.h"
using namespace fk;

#include <dwmapi.h>

#include <atomic>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <aclapi.h>
#include <sddl.h>

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

// ---------------------------------------------------------------------------
constexpr UINT     WM_FK_CMD     = WM_APP + 1;
constexpr UINT_PTR TIMER_SIGNALS = 1;
constexpr UINT_PTR TIMER_STATUS  = 2;
constexpr int      HOTKEY_RESTORE_ID = 0x5EED;

const wchar_t* kCtlClass = L"fkSeewo.Ctl";

enum class Cmd { Restore, Engage, EngageTargets, PauseAuto, ResumeAuto, Stop, UpdateQuit };

struct Rec {
    HWND            hwnd      = nullptr;
    LONG_PTR        style     = 0;
    LONG_PTR        ex        = 0;
    WINDOWPLACEMENT wp{};
    DWORD           pid       = 0;
    std::wstring    cls;
    std::wstring    title;
    int             strikes   = 0;
    bool            suspended = false;
    bool            offscreen = false;
    bool            cloaked   = false;
    bool            alphaZero = false;
    bool            visStripped = false;
    bool            cloakFailed = false;
    bool            generic   = false;   // true = 「压制所有窗口」模式压的（不闪 FkSeewo）
};

Config            g_cfg;
HWND              g_ctl          = nullptr;
std::mutex        g_mu;
std::vector<Rec>  g_recs;
std::atomic<bool> g_stop{false};
std::atomic<bool> g_auto{true};         // 定向自动压制是否开启
std::atomic<ULONGLONG> g_autoPausedUntil{0};
std::thread       g_watch;
HANDLE            g_evtAlive = nullptr, g_evtRestore = nullptr, g_evtPause = nullptr;
HANDLE            g_evtResume = nullptr, g_evtEngage = nullptr, g_evtStop = nullptr;
HANDLE            g_evtUpdate = nullptr;

std::mutex        g_cmdMu;
std::vector<Cmd>  g_cmds;

ULONGLONG g_startTick = 0;
bool      g_uiStarted = false;
// 3.0.6：主线程 id + 用户主动停止标志。
//   * 停止时直接 PostThreadMessage(WM_QUIT) 兜底，不再只依赖 WM_CLOSE→DefWindowProc；
//   * g_userStop 表示「已解除关键进程标记、可以直接硬退」。
DWORD                g_mainTid        = 0;
std::atomic<bool>    g_userStop{false};
std::atomic<bool>    g_stopWatchdog{false};

// ---------------------------------------------------------------------------
// 希沃管家「文字广播」任务（[cast]）
//   任务定义在配置里（类型 / 正文 / 计划 / 频率），进度落在 cast.state；
//   每一次广播都是完整的「装伪代理 → 推送 → 展示 → 还原配置 + 重启管家」。
std::thread             g_cast;
std::mutex              g_castMu;        // 保护 g_castCfg / g_castSig / g_castLast
std::mutex              g_cfgWrite;      // 调度线程回写 castEnabled 时用
Config                  g_castCfg;
std::atomic<bool>       g_castAbort{false};      // 取消正在进行的那一次广播
std::atomic<bool>       g_castNow{false};        // 立即广播一次
std::atomic<bool>       g_castStopTask{false};   // 停止并销毁任务
std::atomic<bool>       g_castRestoreReq{false}; // 还原广播环境
std::atomic<bool>       g_castBusy{false};
std::atomic<int>        g_castDone{0};
std::atomic<ULONGLONG>  g_castNextTick{0};
std::wstring            g_castSig;
std::wstring            g_castLast;

std::wstring FormatCastTicks(ULONGLONG t);   // 定义在下面的「文字广播」段

// ---------------------------------------------------------------------------
void Outf(const wchar_t* fmt, ...) {
    wchar_t msg[2048]{};
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(msg, _countof(msg), _TRUNCATE, fmt, ap);
    va_end(ap);

    Logf(L"%s", msg);

    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE) {
        std::wstring line = msg;
        line += L"\r\n";
        DWORD w = 0;
        if (!WriteConsoleW(h, line.c_str(), (DWORD)line.size(), &w, nullptr)) {
            int n = WideCharToMultiByte(CP_UTF8, 0, line.c_str(), (int)line.size(),
                                        nullptr, 0, nullptr, nullptr);
            if (n > 0) {
                std::string u((size_t)n, '\0');
                WideCharToMultiByte(CP_UTF8, 0, line.c_str(), (int)line.size(),
                                    &u[0], n, nullptr, nullptr);
                WriteFile(h, u.data(), (DWORD)u.size(), &w, nullptr);
            }
        }
    }
}

void PostCmd(Cmd c) {
    std::lock_guard<std::mutex> lk(g_cmdMu);
    g_cmds.push_back(c);
}

// ---------------------------------------------------------------------------
std::wstring ClassOf(HWND h) {
    wchar_t buf[256]{};
    int n = GetClassNameW(h, buf, _countof(buf));
    return std::wstring(buf, (size_t)(n > 0 ? n : 0));
}

std::wstring TitleOf(HWND h) {
    wchar_t buf[512]{};
    buf[0] = 0;
    DWORD_PTR r = 0;
    if (!SendMessageTimeoutW(h, WM_GETTEXT, _countof(buf), (LPARAM)buf,
                             SMTO_ABORTIFHUNG | SMTO_BLOCK, 60, &r))
        return std::wstring();
    return std::wstring(buf, wcsnlen(buf, _countof(buf)));
}

bool IsCloaked(HWND h) {
    DWORD c = 0;
    if (SUCCEEDED(DwmGetWindowAttribute(h, DWMWA_CLOAKED, &c, sizeof(c))))
        return c != 0;
    return false;
}

HRESULT SetCloak(HWND h, bool on) {
    BOOL v = on ? TRUE : FALSE;
    return DwmSetWindowAttribute(h, DWMWA_CLOAK, &v, sizeof(v));
}

bool MonitorRectOf(HWND h, RECT& out) {
    HMONITOR mon = MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (!GetMonitorInfoW(mon, &mi)) return false;
    out = mi.rcMonitor;
    return true;
}

bool IsOnScreen(HWND h) {
    RECT r{};
    if (!GetWindowRect(h, &r)) return false;
    if (r.right - r.left < 16 || r.bottom - r.top < 16) return false;

    RECT v{};
    v.left   = GetSystemMetrics(SM_XVIRTUALSCREEN);
    v.top    = GetSystemMetrics(SM_YVIRTUALSCREEN);
    v.right  = v.left + GetSystemMetrics(SM_CXVIRTUALSCREEN);
    v.bottom = v.top + GetSystemMetrics(SM_CYVIRTUALSCREEN);

    RECT i{};
    if (!IntersectRect(&i, &r, &v)) return false;
    return (i.right - i.left) >= 32 && (i.bottom - i.top) >= 32;
}

// 全屏判定：3 像素容差内盖满所在显示器，且不是「带标题栏的最大化窗口」
bool IsFullscreenLike(HWND h) {
    if (IsIconic(h)) return false;
    RECT fr{};
    if (FAILED(DwmGetWindowAttribute(h, DWMWA_EXTENDED_FRAME_BOUNDS, &fr, sizeof(fr)))) {
        if (!GetWindowRect(h, &fr)) return false;
    }
    if (fr.right - fr.left < 200 || fr.bottom - fr.top < 150) return false;

    RECT mr{};
    if (!MonitorRectOf(h, mr)) return false;

    const int t = 3;
    bool covers = fr.left   <= mr.left   + t &&
                  fr.top    <= mr.top    + t &&
                  fr.right  >= mr.right  - t &&
                  fr.bottom >= mr.bottom - t;
    if (!covers) return false;

    LONG_PTR style = GetWindowLongPtrW(h, GWL_STYLE);
    if (IsZoomed(h) && (style & WS_CAPTION) == WS_CAPTION)
        return false;   // 普通最大化窗口，不算全屏

    return true;
}

// 窗口覆盖了所在显示器的百分之多少（挡掉「置顶的侧栏小窗」）
int MonitorCoveragePct(HWND h) {
    RECT r{};
    if (!GetWindowRect(h, &r)) return 0;
    RECT mr{};
    if (!MonitorRectOf(h, mr)) return 0;
    RECT i{};
    if (!IntersectRect(&i, &r, &mr)) return 0;
    long long ma = (long long)(mr.right - mr.left) * (mr.bottom - mr.top);
    long long ia = (long long)(i.right - i.left) * (i.bottom - i.top);
    if (ma <= 0) return 0;
    return (int)(ia * 100 / ma);
}

bool ListHas(const std::vector<std::wstring>& v, const std::wstring& s) {
    if (v.empty()) return false;
    std::wstring low = ToLower(s);
    for (const auto& x : v)
        if (x == low) return true;
    return false;
}

// 完全不碰的进程（外壳 / 关键系统进程 / 自己）
bool IsDeniedProcess(const std::wstring& img) {
    static const wchar_t* kList[] = {
        L"system", L"smss.exe", L"csrss.exe", L"wininit.exe", L"winlogon.exe",
        L"services.exe", L"lsass.exe", L"svchost.exe", L"dwm.exe", L"explorer.exe",
        L"fontdrvhost.exe", L"lsaiso.exe", L"securityhealthservice.exe",
        L"msmpeng.exe", L"searchhost.exe", L"startmenuexperiencehost.exe",
        L"shellexperiencehost.exe", L"textinputhost.exe",
        L"fkseewodaemon.exe", L"fkseewo.exe", L"fkseewoboot.exe",
        L"fkseewotool.exe", L"fkseewoupdate.exe", L"windowguarddaemon.exe",
        nullptr
    };
    for (int i = 0; kList[i]; ++i)
        if (img == kList[i]) return true;
    return false;
}

// 允许压制、但不允许冻结的进程
bool IsNoFreezeProcess(const std::wstring& img) {
    if (IsDeniedProcess(img)) return true;
    static const wchar_t* kList[] = {
        L"applicationframehost.exe", L"runtimebroker.exe", L"dllhost.exe",
        L"wudfhost.exe", L"sihost.exe", L"taskhostw.exe", L"ctfmon.exe",
        L"audiodg.exe", L"spoolsv.exe", nullptr
    };
    for (int i = 0; kList[i]; ++i)
        if (img == kList[i]) return true;
    return false;
}

// 「压制所有窗口」目标：任何全屏 / 置顶窗口（默认关闭，设置里可开）
bool IsAnyWindow(HWND h) {
    if (!h || !IsWindow(h)) return false;
    if (h == GetShellWindow() || h == GetDesktopWindow()) return false;
    if (!IsWindowVisible(h)) return false;
    if (IsIconic(h)) return false;
    if (IsCloaked(h)) return false;
    if (!IsOnScreen(h)) return false;

    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    if (pid == 0 || pid == GetCurrentProcessId()) return false;

    std::wstring cls = ClassOf(h);
    if (cls.empty()) return false;
    if (cls == L"Progman" || cls == L"WorkerW" || cls == L"Shell_TrayWnd" ||
        cls == L"Shell_SecondaryTrayWnd" || cls == L"ForegroundStaging" ||
        cls == L"TaskListThumbnailWnd" || cls == L"MultitaskingViewFrame" ||
        cls == kCtlClass)
        return false;
    if (ListHas(g_cfg.excludeClasses, cls)) return false;

    RECT r{};
    if (!GetWindowRect(h, &r)) return false;
    if (r.right - r.left < 40 || r.bottom - r.top < 30) return false;

    LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
    bool topmost = (ex & WS_EX_TOPMOST) != 0;
    if (!topmost && !IsFullscreenLike(h)) return false;

    std::wstring img = ProcessImageName(pid);
    if (img.empty()) return false;
    if (IsDeniedProcess(img)) return false;
    if (ListHas(g_cfg.excludeProcesses, img)) return false;
    return true;
}

// 定向目标：希沃管家锁屏这类窗口（连点/通用窗口逻辑已退役）
bool IsLockTarget(HWND h) {
    if (!h || !IsWindow(h)) return false;
    if (!IsWindowVisible(h)) return false;
    if (IsIconic(h)) return false;
    if (!IsOnScreen(h)) return false;

    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    if (pid == 0 || pid == GetCurrentProcessId()) return false;

    std::wstring img = ProcessImageName(pid);
    if (img.empty() || IsDeniedProcess(img)) return false;
    if (ListHas(g_cfg.excludeProcesses, img)) return false;
    if (!g_cfg.targetProcesses.empty()) {
        bool hit = false;
        for (const auto& t : g_cfg.targetProcesses)
            if (t == img) { hit = true; break; }
        if (!hit) return false;
    }

    std::wstring cls = ClassOf(h);
    if (cls.empty()) return false;
    if (!g_cfg.targetClasses.empty() && !ListHas(g_cfg.targetClasses, cls)) return false;
    if (ListHas(g_cfg.excludeClasses, cls)) return false;

    if (!g_cfg.targetTitles.empty()) {
        if (!ListHas(g_cfg.targetTitles, TitleOf(h))) return false;
    }

    if (!g_cfg.targetFullscreenOnly) return true;
    if (IsFullscreenLike(h)) return true;
    // 置顶但没铺满：按「覆盖显示器百分比」判，助手侧栏那种小窗直接被挡在外面
    LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
    if ((ex & WS_EX_TOPMOST) == 0) return false;
    return MonitorCoveragePct(h) >= g_cfg.targetMinCoveragePct;
}

BOOL CALLBACK EnumProc(HWND h, LPARAM lp) {
    auto* v = reinterpret_cast<std::vector<HWND>*>(lp);
    v->push_back(h);
    return TRUE;
}

void EnumWindowsAll(std::vector<HWND>& out) {
    out.clear();
    EnumWindows(EnumProc, (LPARAM)&out);
}

// ---------------------------------------------------------------------------
void MinimizeRobust(HWND h) {
    if (IsIconic(h)) return;
    DWORD_PTR r = 0;
    SendMessageTimeoutW(h, WM_SYSCOMMAND, SC_MINIMIZE, 0,
                        SMTO_ABORTIFHUNG | SMTO_NORMAL, 120, &r);
    if (!IsIconic(h)) ShowWindowAsync(h, SW_MINIMIZE);
    for (int i = 0; i < 6 && !IsIconic(h); ++i) Sleep(10);
}

// 分层窗口 alpha：0 = 完全透明但仍在最上层
bool SetAlpha(HWND h, BYTE a) {
    LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
    if (!(ex & WS_EX_LAYERED)) {
        if (!SetWindowLongPtrW(h, GWL_EXSTYLE, ex | WS_EX_LAYERED)) return false;
    }
    return SetLayeredWindowAttributes(h, 0, a, LWA_ALPHA) != FALSE;
}

// 直接摘 WS_VISIBLE：不经过 ShowWindow，不产生 SWP_HIDEWINDOW，
// 所以希沃 windowHookFfi 的子类化 WndProc 完全看不到这一步。
bool StripVisible(HWND h) {
    LONG_PTR st = GetWindowLongPtrW(h, GWL_STYLE);
    if (!(st & WS_VISIBLE)) return true;
    SetWindowLongPtrW(h, GWL_STYLE, st & ~(LONG_PTR)WS_VISIBLE);
    SetWindowPos(h, nullptr, 0, 0, 0, 0,
                 SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    return true;
}

void PushOffscreen(HWND h) {
    SetWindowPos(h, nullptr, -32000, -32000, 0, 0,
                 SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
}

// ---------------------------------------------------------------------------
using NtProcFn = LONG(NTAPI*)(HANDLE);

NtProcFn NtFn(const char* name) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) return nullptr;
    return reinterpret_cast<NtProcFn>(GetProcAddress(nt, name));
}

bool SuspendProcessOf(DWORD pid) {
    if (pid == 0 || pid == 4 || pid == GetCurrentProcessId()) return false;
    std::wstring img = ProcessImageName(pid);
    if (img.empty() || IsNoFreezeProcess(img)) return false;
    NtProcFn fn = NtFn("NtSuspendProcess");
    if (!fn) return false;
    HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    LONG st = fn(h);
    CloseHandle(h);
    return st >= 0;
}

bool ResumeProcessOf(DWORD pid) {
    if (pid == 0 || pid == 4) return false;
    NtProcFn fn = NtFn("NtResumeProcess");
    if (!fn) return false;
    HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (!h) return false;
    LONG st = fn(h);
    CloseHandle(h);
    return st >= 0;
}

// ---------------------------------------------------------------------------
// hidden.state v3：v2 再加 10 个 WINDOWPLACEMENT 字段，保证重启后能精确还原位置
//   hwnd;ex;style;pid;suspended;cloaked;alphaZero;offscreen;strikes;kind;
//   showCmd;flags;minX;minY;maxX;maxY;normalLeft;normalTop;normalRight;normalBottom
// （kind 字段留给老状态文件兼容，3.0 全按定向目标处理）
std::wstring StateFile() { return JoinPath(DataDir(), L"hidden.state"); }
std::wstring StatusFile() { return JoinPath(DataDir(), L"status.txt"); }
std::wstring UpdateFlag() { return JoinPath(DataDir(), L"updating.flag"); }
std::wstring UpdateFlagMachine() { return JoinPath(MachineDir(), L"updating.flag"); }
// 崩溃脉冲：CrashFilter 在自杀重启前写一个 GetTickCount64 时间戳。
// keeper 看到「最近崩过」就不把「守护进程不在」当成「被结束进程」，避免崩溃 → 蓝屏。
std::wstring CrashPulsePath() { return JoinPath(DataDir(), L"crash.pulse"); }

void WriteCrashPulse() {
    char buf[32]{};
    _snprintf_s(buf, _countof(buf), _TRUNCATE, "%llu", (unsigned long long)GetTickCount64());
    WriteAllBytes(CrashPulsePath(), buf, strlen(buf));
}

bool RecentCrashPulse() {
    std::vector<unsigned char> raw;
    if (!ReadAllBytes(CrashPulsePath(), raw)) return false;
    std::string s((const char*)raw.data(), raw.size());
    unsigned long long tick = _strtoui64(s.c_str(), nullptr, 10);
    if (!tick) return false;
    ULONGLONG now = GetTickCount64();
    if (now < tick) return true;               // 重启过（tick 会归零）：当成最近崩过
    return (now - tick) < 180000;              // 3 分钟内算「最近」
}

bool IsUpdating() { return FileExists(UpdateFlag()) || FileExists(UpdateFlagMachine()); }

void PersistState() {
    std::vector<Rec> snap;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        snap = g_recs;
    }
    std::wstring path = StateFile();
    if (snap.empty()) { DeleteFileQuiet(path); return; }

    std::wstring txt;
    for (const auto& r : snap) {
        wchar_t line[768]{};
        _snwprintf_s(line, _countof(line), _TRUNCATE,
                     L"%llu;%lld;%lld;%lu;%d;%d;%d;%d;%d;%d;%lu;%lu;%ld;%ld;%ld;%ld;%ld;%ld;%ld;%ld\n",
                     (unsigned long long)(uintptr_t)r.hwnd,
                     (long long)r.ex, (long long)r.style,
                     (unsigned long)r.pid,
                     r.suspended ? 1 : 0, r.cloaked ? 1 : 0, r.alphaZero ? 1 : 0,
                     r.offscreen ? 1 : 0, r.strikes, r.generic ? 0 : 1,
                     (unsigned long)r.wp.showCmd, (unsigned long)r.wp.flags,
                     (long)r.wp.ptMinPosition.x, (long)r.wp.ptMinPosition.y,
                     (long)r.wp.ptMaxPosition.x, (long)r.wp.ptMaxPosition.y,
                     (long)r.wp.rcNormalPosition.left,  (long)r.wp.rcNormalPosition.top,
                     (long)r.wp.rcNormalPosition.right, (long)r.wp.rcNormalPosition.bottom);
        txt += line;
    }
    WriteAllBytes(path, txt.c_str(), txt.size() * sizeof(wchar_t));
}

void ClearStateFile() { DeleteFileQuiet(StateFile()); }

void WriteStatus() {
    int n = 0, strikes = 0, frozen = 0, targets = 0;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        n = (int)g_recs.size();
        for (const auto& r : g_recs) {
            strikes += r.strikes;
            if (r.suspended) ++frozen;
            ++targets;
        }
    }
    ULONGLONG now = GetTickCount64();
    ULONGLONG pausedLeft = 0;
    ULONGLONG until = g_autoPausedUntil.load();
    bool autoPaused = until > now;
    if (autoPaused && until != ULLONG_MAX) pausedLeft = (until - now) / 1000;

    wchar_t buf[1200]{};
    _snwprintf_s(buf, _countof(buf), _TRUNCATE,
                 L"brand=%s\nversion=%s\npid=%lu\nsession=%lu\nelevated=%d\n"
                 L"auto=%d\nsuppress_all=%d\nauto_paused=%d\nauto_paused_left=%llu\nengaged=%d\n"
                 L"records=%d\ntargets=%d\n"
                 L"frozen=%d\nstrikes=%d\nuptime_ms=%llu\nprotect=%d\ntray=%d\nui=%d\n",
                 kBrand, kVersion, (unsigned long)GetCurrentProcessId(),
                 (unsigned long)CurrentSessionId(), IsElevated() ? 1 : 0,
                 g_auto.load() ? 1 : 0, g_cfg.suppressAll ? 1 : 0,
                 autoPaused ? 1 : 0,
                 (unsigned long long)pausedLeft,
                 g_auto.load() ? 1 : 0, n, targets, frozen, strikes,
                 (unsigned long long)(now - g_startTick),
                 (ProtectIsArmed() && g_cfg.killProtect) ? 1 : 0,
                 g_cfg.trayIcon ? 1 : 0, g_uiStarted ? 1 : 0);
    std::wstring txt(buf);
    {
        Config cc;
        {
            std::lock_guard<std::mutex> lk(g_castMu);
            cc = g_castCfg;
        }
        txt += L"cast_enabled=" + std::to_wstring(cc.castEnabled ? 1 : 0) + L"\n";
        txt += L"cast_busy=" + std::to_wstring(g_castBusy.load() ? 1 : 0) + L"\n";
        txt += L"cast_done=" + std::to_wstring(g_castDone.load()) + L"\n";
        txt += L"cast_next=" + FormatCastTicks(g_castNextTick.load()) + L"\n";
    }
    txt += L"power_guard=" + std::to_wstring(PowerGuardEnabled() ? 1 : 0) + L"\n";
    txt += L"power_seewo_only=" + std::to_wstring(g_cfg.powerGuardSeewoOnly ? 1 : 0) + L"\n";
    txt += L"power_session=" + std::to_wstring(g_cfg.powerGuardSession ? 1 : 0) + L"\n";
    txt += L"power_seewo=" + std::to_wstring(PowerGuardSeewoInjected() ? 1 : 0) + L"\n";
    txt += L"power_injected=" + std::to_wstring(PowerGuardInjectedCount()) + L"\n";
    // 用 UTF-16 落盘，工具端按宽字符读
    WriteAllBytes(StatusFile(), txt.c_str(), txt.size() * sizeof(wchar_t));
}

void RecoverFromStateFile() {
    std::vector<unsigned char> raw;
    if (!ReadAllBytes(StateFile(), raw) || raw.size() < sizeof(wchar_t) * 8) {
        ClearStateFile();
        return;
    }
    std::wstring txt(reinterpret_cast<const wchar_t*>(raw.data()), raw.size() / sizeof(wchar_t));
    size_t pos = 0;
    int n = 0;
    while (pos < txt.size()) {
        size_t eol = txt.find(L'\n', pos);
        if (eol == std::wstring::npos) eol = txt.size();
        std::wstring line = txt.substr(pos, eol - pos);
        pos = eol + 1;
        if (line.empty()) continue;

        unsigned long long hw = 0;
        long long ex = 0, st = 0;
        unsigned long pid = 0;
        int susp = 0, cloak = 0, alpha = 0, off = 0, strikes = 0, kind = 0;
        unsigned long showCmd = 0, flags = 0;
        long minX = 0, minY = 0, maxX = 0, maxY = 0;
        long nl = 0, nt = 0, nr = 0, nb = 0;
        if (swscanf_s(line.c_str(),
                      L"%llu;%lld;%lld;%lu;%d;%d;%d;%d;%d;%d;%lu;%lu;%ld;%ld;%ld;%ld;%ld;%ld;%ld;%ld",
                      &hw, &ex, &st, &pid, &susp, &cloak, &alpha, &off, &strikes, &kind,
                      &showCmd, &flags, &minX, &minY, &maxX, &maxY,
                      &nl, &nt, &nr, &nb) != 20)
            continue;
        (void)kind; (void)strikes;

        HWND h = reinterpret_cast<HWND>((uintptr_t)hw);
        if (!h || !IsWindow(h)) continue;
        if (susp && pid) ResumeProcessOf((DWORD)pid);
        SetCloak(h, false);
        if (alpha) SetAlpha(h, 255);
        SetWindowLongPtrW(h, GWL_STYLE, (LONG_PTR)st);
        SetWindowLongPtrW(h, GWL_EXSTYLE, (LONG_PTR)ex);

        // 位置也还原，否则窗口会一直停在 (-32000,-32000)，--restore 就“还原不了”
        WINDOWPLACEMENT wp{};
        wp.length = sizeof(wp);
        wp.showCmd = (UINT)showCmd;
        wp.flags = (UINT)flags;
        wp.ptMinPosition.x = minX;
        wp.ptMinPosition.y = minY;
        wp.ptMaxPosition.x = maxX;
        wp.ptMaxPosition.y = maxY;
        wp.rcNormalPosition.left = nl;
        wp.rcNormalPosition.top = nt;
        wp.rcNormalPosition.right = nr;
        wp.rcNormalPosition.bottom = nb;
        if (wp.showCmd == SW_SHOWMINIMIZED || wp.showCmd == SW_MINIMIZE ||
            wp.showCmd == SW_SHOWMINNOACTIVE || wp.showCmd == SW_HIDE)
            wp.showCmd = SW_SHOWNORMAL;
        SetWindowPlacement(h, &wp);
        ShowWindowAsync(h, SW_SHOWNOACTIVATE);
        ++n;
    }
    ClearStateFile();
    Outf(L"recover: 还原了上次残留的 %d 个窗口（下面会按新规则重新判定）", n);
}

// ---------------------------------------------------------------------------
bool IsTracked(HWND h) {
    std::lock_guard<std::mutex> lk(g_mu);
    for (const auto& r : g_recs)
        if (r.hwnd == h) return true;
    return false;
}

void UpdateRec(const Rec& r) {
    std::lock_guard<std::mutex> lk(g_mu);
    for (auto& x : g_recs)
        if (x.hwnd == r.hwnd) { x = r; return; }
}

void DropRec(HWND h) {
    std::lock_guard<std::mutex> lk(g_mu);
    for (auto it = g_recs.begin(); it != g_recs.end(); ++it)
        if (it->hwnd == h) { g_recs.erase(it); return; }
}

// 窗口真的又回到屏幕上了吗（不是最小化、没被斗篷、不在屏幕外）
bool LooksExposed(HWND h) {
    if (!IsWindow(h)) return false;
    if (IsIconic(h)) return false;
    if (IsCloaked(h)) return false;
    if (!IsWindowVisible(h)) return false;
    return IsOnScreen(h);
}

// ---------------------------------------------------------------------------
void Neutralize(Rec& r, const wchar_t* why, bool initial) {
    HWND h = r.hwnd;
    if (!IsWindow(h)) return;

    LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
    bool topmost = (ex & WS_EX_TOPMOST) != 0;

    MinimizeRobust(h);

    // 定向（希沃锁屏）路径：每一步都绕开被 hook 的 ShowWindow
    if (g_cfg.offscreenAtStrikes > 0 && r.strikes >= g_cfg.offscreenAtStrikes && !r.offscreen) {
        PushOffscreen(h);
        r.offscreen = true;
    }
    if (g_cfg.cloakAtStrikes > 0 && r.strikes >= g_cfg.cloakAtStrikes && !r.cloaked) {
        HRESULT hr = SetCloak(h, true);
        if (SUCCEEDED(hr)) r.cloaked = true;
        else if (!r.cloakFailed) {
            r.cloakFailed = true;
            Outf(L"cloak: DWMWA_CLOAK 失败 hr=0x%08lX（不支持的会话靠 alpha + 挪位兜底）",
                 (unsigned long)hr);
        }
    }
    if (g_cfg.alphaAtStrikes > 0 && r.strikes >= g_cfg.alphaAtStrikes && !r.alphaZero) {
        if (SetAlpha(h, 0)) r.alphaZero = true;
    }
    if (g_cfg.stripVisibleBit && !r.visStripped) {
        if (StripVisible(h)) r.visStripped = true;
    }
    if (g_cfg.keepTopmostOff && topmost && r.strikes >= 2) {
        SetWindowPos(h, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    }

    // 冻结：必须确认它已经不在屏幕正中，否则会把锁屏画面冻在屏幕上
    if (g_cfg.freezeEnabled && !r.suspended && r.strikes >= g_cfg.freezeAfterStrikes) {
        bool safe = !LooksExposed(h);
        if (!safe) {
            PushOffscreen(h);
            r.offscreen = true;
            safe = !LooksExposed(h);
        }
        if (safe && SuspendProcessOf(r.pid)) {
            r.suspended = true;
            Outf(L"freeze hwnd=%p pid=%lu strikes=%d class=%s proc=%s",
                 (void*)h, (unsigned long)r.pid, r.strikes, r.cls.c_str(),
                 ProcessImageName(r.pid).c_str());
        }
    }

    PersistState();
    Outf(L"%s [%s] hwnd=%p pid=%lu proc=%s class=%s title=\"%s\" strikes=%d "
         L"min=%d offscreen=%d cloak=%d alpha0=%d visStripped=%d frozen=%d",
         initial ? L"engage" : L"rehide", why, (void*)h, (unsigned long)r.pid,
         ProcessImageName(r.pid).c_str(), r.cls.c_str(), r.title.c_str(), r.strikes,
         IsIconic(h) ? 1 : 0, r.offscreen ? 1 : 0, r.cloaked ? 1 : 0,
         r.alphaZero ? 1 : 0, r.visStripped ? 1 : 0, r.suspended ? 1 : 0);
}

bool HideOne(HWND h, const wchar_t* why, bool generic = false) {
    Rec rec;
    rec.hwnd  = h;
    rec.style = GetWindowLongPtrW(h, GWL_STYLE);
    rec.ex    = GetWindowLongPtrW(h, GWL_EXSTYLE);
    rec.wp.length = sizeof(WINDOWPLACEMENT);
    if (!GetWindowPlacement(h, &rec.wp)) {
        rec.wp.length  = sizeof(WINDOWPLACEMENT);
        rec.wp.showCmd = SW_SHOWNORMAL;
    }
    GetWindowThreadProcessId(h, &rec.pid);
    rec.cls   = ClassOf(h);
    rec.title = TitleOf(h);
    rec.strikes = 1;

    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_recs.push_back(rec);
    }
    Neutralize(rec, why, true);
    UpdateRec(rec);

    // 每次第一次成功压下锁屏 → 屏幕上闪一下 "FkSeewo"
    if (!generic && g_cfg.brandFlash && !LooksExposed(h)) {
        Outf(L"brand: 首次压下锁屏，闪现 FkSeewo %dms", g_cfg.brandFlashMs);
        UiFlashBrand(g_cfg.brandFlashMs);
    }
    return true;
}

// ---------------------------------------------------------------------------
void DoRestore(const wchar_t* why) {
    Outf(L"=== RESTORE begin (%s) ===", why);

    std::vector<Rec> recs;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        recs.swap(g_recs);
    }

    int n = 0;
    for (auto& r : recs) {
        if (!IsWindow(r.hwnd)) continue;
        if (r.suspended) {
            ResumeProcessOf(r.pid);
            Outf(L"resume pid=%lu", (unsigned long)r.pid);
        }
        // 无条件解斗篷：即使当初记录失败，也不能把窗口留在斗篷状态
        SetCloak(r.hwnd, false);
        if (r.alphaZero) SetAlpha(r.hwnd, 255);

        SetWindowLongPtrW(r.hwnd, GWL_STYLE, r.style);
        SetWindowLongPtrW(r.hwnd, GWL_EXSTYLE, r.ex);
        ShowWindowAsync(r.hwnd, SW_SHOWNOACTIVATE);

        WINDOWPLACEMENT wp = r.wp;
        wp.length = sizeof(wp);
        if (wp.showCmd == SW_SHOWMINIMIZED || wp.showCmd == SW_MINIMIZE ||
            wp.showCmd == SW_SHOWMINNOACTIVE || wp.showCmd == SW_HIDE)
            wp.showCmd = SW_SHOWNORMAL;
        SetWindowPlacement(r.hwnd, &wp);

        if (r.ex & WS_EX_TOPMOST)
            SetWindowPos(r.hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);

        Outf(L"restore hwnd=%p class=%s title=\"%s\"", (void*)r.hwnd,
             r.cls.c_str(), r.title.c_str());
        ++n;
    }
    ClearStateFile();

    // 还原之后暂停自动压制一段时间，不然希沃一重铺就又按下去，人根本点不到解锁
    if (g_cfg.resumeAutoSeconds > 0) {
        g_autoPausedUntil.store(GetTickCount64() + (ULONGLONG)g_cfg.resumeAutoSeconds * 1000);
        Outf(L"restored=%d, 自动压制暂停 %d 秒（--resume 可提前恢复）", n, g_cfg.resumeAutoSeconds);
    } else {
        g_autoPausedUntil.store(ULLONG_MAX);
        Outf(L"restored=%d, 自动压制已暂停（--resume 恢复）", n);
    }
    WriteStatus();
}

void DoEngage(const wchar_t* why, bool targetsOnly) {
    Outf(L"=== ENGAGE begin (%s) suppressAll=%d ===", why, g_cfg.suppressAll ? 1 : 0);
    (void)targetsOnly;

    std::vector<HWND> all;
    EnumWindowsAll(all);

    int n = 0;
    for (HWND h : all) {
        if (IsTracked(h)) continue;
        if (IsLockTarget(h)) { HideOne(h, why); ++n; }
        else if (g_cfg.suppressAll && IsAnyWindow(h)) {
            HideOne(h, L"engage-all", true);
            ++n;
        }
    }
    Outf(L"engaged_now=%d", n);
    WriteStatus();
}

void DoPauseAuto() {
    g_autoPausedUntil.store(ULLONG_MAX);
    Outf(L"auto-engage paused");
    WriteStatus();
}

void DoResumeAuto() {
    g_autoPausedUntil.store(0);
    Outf(L"auto-engage resumed");
    WriteStatus();
}

// 有界等待线程退出：超时就把 std::thread 分离（进程马上要退，交给系统回收），
// 避免任何后台线程卡住时「停止运行」被永久拖住。
bool JoinBriefly(std::thread& t, DWORD ms) {
    if (!t.joinable()) return true;
    HANDLE h = (HANDLE)t.native_handle();
    if (h && WaitForSingleObject(h, ms) == WAIT_OBJECT_0) {
        t.join();
        return true;
    }
    Logf(L"stop: 线程 %lums 内未退出，已分离", (unsigned long)ms);
    t.detach();
    return false;
}

// 停止看门狗：正常收尾被某个线程卡住时，保证「停止」一定生效。
// 前提是已经解除关键进程标记 —— 否则退出会被当成「关键进程被结束」触发蓝屏。
void ArmStopWatchdog() {
    if (g_stopWatchdog.exchange(true)) return;
    std::thread([]() {
        Sleep(4000);                    // 给正常收尾（关窗口 / join 线程 / 清 IFEO）留时间
        if (!g_stop.load()) Logf(L"stop: watchdog 触发，进程仍未退出");
        if (ProtectIsArmed()) {
            if (!ProtectDisarm()) {
                Logf(L"stop: watchdog 解除保护失败，放弃硬退（避免蓝屏）");
                return;
            }
        }
        Logf(L"stop: watchdog 兜底退出（保护已解除）");
        TerminateProcess(GetCurrentProcess(), 0);
    }).detach();
}

// 安全停止：写停止标记/令牌 → 解除关键进程标记 → 退场
//   userStop=true  ：托盘「停止运行」/ --stop —— 额外写持久停止标记，
//                    会话桥与 keeper 都按它判定，避免 1 秒后又被 1.exe 拉起来；
//   userStop=false ：关机/注销 —— 只解除保护退场，**不能**留下停止标记，
//                    否则下次开机就不会自启。
void DoStop(const wchar_t* why, bool userStop) {
    Outf(L"stop requested (%s, userStop=%d)", why, userStop ? 1 : 0);

    // 1) 先把「要停」落盘：即使后面的收尾卡住，keeper / 会话桥也不会再重启它
    if (userStop) {
        WriteStopMarker("daemon-stop");
        g_userStop.store(true);
        ArmStopWatchdog();
    }
    ProtectWriteStopTokenTrusted();

    // 2) 解除关键进程标记。失败就保持运行——用蓝屏换「停不下来」不划算。
    if (ProtectIsArmed() && !ProtectDisarm()) {
        Outf(L"stop: 关键进程标记解除失败，保持运行（避免蓝屏）；请重试或重启机器");
        return;
    }

    // 3) 电源守护：PutGuardStop 内部先清 IFEO，避免 shutdown.exe 继续指着网关
    PowerGuardStop();

    // 4) 其它收尾
    g_castAbort.store(true);        // 正在广播的话尽快还原环境
    g_stop.store(true);
    UiAbortModals();
    if (g_mainTid) PostThreadMessageW(g_mainTid, WM_QUIT, 0, 0);
    if (g_ctl) PostMessageW(g_ctl, WM_CLOSE, 0, 0);
}

void DoUpdateQuit(const wchar_t* why) {
    Outf(L"update quit (%s)：解除保护，把文件让给更新器", why);
    ProtectDisarm();
    g_castAbort.store(true);
    g_stop.store(true);
    if (g_ctl) PostMessageW(g_ctl, WM_CLOSE, 0, 0);
}

// ---------------------------------------------------------------------------
// 文字广播：状态、计划、执行
std::wstring CastStatePath() { return JoinPath(DataDir(), L"cast.state"); }

// 任务指纹：内容/类型/计划/频率任何一项变了，就把已播次数和下次时刻重置
std::wstring CastSignature(const Config& c) {
    return std::to_wstring(c.castEnabled ? 1 : 0) + L"|" + std::to_wstring(c.castType) + L"|" +
           c.castText + L"|" + c.castTitle + L"|" + c.castColor + L"|" +
           std::to_wstring(c.castSeconds) + L"|" + std::to_wstring(c.castMode) + L"|" +
           c.castAt + L"|" + std::to_wstring(c.castIntervalMin) + L"|" +
           std::to_wstring(c.castRepeat) + L"|" + std::to_wstring(c.castMaxCount);
}

void CastSaveState() {
    std::wstring sig;
    {
        std::lock_guard<std::mutex> lk(g_castMu);
        sig = g_castSig;
    }
    wchar_t buf[1400]{};
    _snwprintf_s(buf, _countof(buf), _TRUNCATE, L"done=%d\nnext=%llu\nsig=%s\n",
                 g_castDone.load(), (unsigned long long)g_castNextTick.load(), sig.c_str());
    std::wstring text(buf);
    WriteAllBytes(CastStatePath(), text.c_str(), text.size() * sizeof(wchar_t));
    SetFileAttributesW(CastStatePath().c_str(), FILE_ATTRIBUTE_HIDDEN);
}

void CastLoadState(int& done, ULONGLONG& next, std::wstring& sig) {
    done = 0;
    next = 0;
    sig.clear();
    std::vector<unsigned char> raw;
    if (!ReadAllBytes(CastStatePath(), raw) || raw.size() < sizeof(wchar_t)) return;
    std::wstring txt(reinterpret_cast<const wchar_t*>(raw.data()), raw.size() / sizeof(wchar_t));
    size_t pos = 0;
    while (pos < txt.size()) {
        size_t eol = txt.find(L'\n', pos);
        if (eol == std::wstring::npos) eol = txt.size();
        std::wstring line = Trim(txt.substr(pos, eol - pos));
        pos = eol + 1;
        if (line.rfind(L"done=", 0) == 0)      done = _wtoi(line.c_str() + 5);
        else if (line.rfind(L"next=", 0) == 0) next = _wcstoui64(line.c_str() + 5, nullptr, 10);
        else if (line.rfind(L"sig=", 0) == 0)  sig = line.substr(4);
    }
}

ULONGLONG TicksFromSystemTime(const SYSTEMTIME& st) {
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st, &ft)) return 0;
    return ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

ULONGLONG LocalNowTicks() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    return TicksFromSystemTime(st);
}

// 解析广播时刻："YYYY-MM-DD HH:MM[:SS]" 或 "HH:MM[:SS]"
bool ParseCastAt(const std::wstring& s, SYSTEMTIME& out, bool& hasDate) {
    std::vector<int> nums;
    int cur = -1;
    for (wchar_t ch : s) {
        if (ch >= L'0' && ch <= L'9') {
            cur = (cur < 0 ? 0 : cur * 10) + (int)(ch - L'0');
        } else if (cur >= 0) {
            nums.push_back(cur);
            cur = -1;
        }
    }
    if (cur >= 0) nums.push_back(cur);

    SYSTEMTIME now{};
    GetLocalTime(&now);
    out = now;
    out.wMilliseconds = 0;
    out.wSecond = 0;
    hasDate = false;

    if (nums.size() >= 5 && nums[0] > 31) {          // YYYY-MM-DD HH:MM[:SS]
        out.wYear   = (WORD)nums[0];
        out.wMonth  = (WORD)nums[1];
        out.wDay    = (WORD)nums[2];
        out.wHour   = (WORD)nums[3];
        out.wMinute = (WORD)nums[4];
        if (nums.size() >= 6) out.wSecond = (WORD)nums[5];
        hasDate = true;
    } else if (nums.size() == 3) {                    // HH:MM:SS
        out.wHour = (WORD)nums[0];
        out.wMinute = (WORD)nums[1];
        out.wSecond = (WORD)nums[2];
    } else if (nums.size() == 2) {                    // HH:MM
        out.wHour = (WORD)nums[0];
        out.wMinute = (WORD)nums[1];
    } else {
        return false;
    }
    if (out.wMonth < 1 || out.wMonth > 12 || out.wDay < 1 || out.wDay > 31) return false;
    if (out.wHour > 23 || out.wMinute > 59 || out.wSecond > 59) return false;
    return true;
}

// 日期模式的下一次触发：给定日期过了就按天顺延（「一直广播」= 每天同一时刻）
ULONGLONG CastTimedNext(const std::wstring& at, ULONGLONG now) {
    SYSTEMTIME st{};
    bool hasDate = false;
    if (!ParseCastAt(at, st, hasDate)) {
        GetLocalTime(&st);
        st.wHour = 8;
        st.wMinute = 0;
        st.wSecond = 0;
        st.wMilliseconds = 0;
        hasDate = false;
    }
    const ULONGLONG day   = 864000000000ULL;      // 100ns * 86400s
    const ULONGLONG grace = 500ULL * 10000ULL;    // 0.5 秒宽限

    if (hasDate) {
        ULONGLONG t = TicksFromSystemTime(st);
        while (t && t <= now + grace) t += day;
        return t;
    }
    SYSTEMTIME cand = st;
    cand.wMilliseconds = 0;
    ULONGLONG t = TicksFromSystemTime(cand);
    if (t <= now + grace) t += day;
    return t;
}

std::wstring FormatCastTicks(ULONGLONG t) {
    wchar_t buf[64]{};
    if (!t) {
        wcscpy_s(buf, L"—");
        return buf;
    }
    ULARGE_INTEGER u{};
    u.QuadPart = t;
    FILETIME ft{};
    ft.dwLowDateTime  = u.LowPart;
    ft.dwHighDateTime = u.HighPart;
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) {
        wcscpy_s(buf, L"—");
        return buf;
    }
    _snwprintf_s(buf, _countof(buf), _TRUNCATE, L"%02d-%02d %02d:%02d:%02d", st.wMonth, st.wDay,
                 st.wHour, st.wMinute, st.wSecond);
    return buf;
}

bool CastStatusText(std::wstring& out) {
    Config c;
    std::wstring last;
    {
        std::lock_guard<std::mutex> lk(g_castMu);
        c    = g_castCfg;
        last = g_castLast;
    }
    int        done = g_castDone.load();
    bool       busy = g_castBusy.load();
    ULONGLONG  next = g_castNextTick.load();

    if (!c.castEnabled) {
        out = L"未启用（勾选「启用广播任务」并保存后开始）";
    } else {
        out = L"已播 " + std::to_wstring(done);
        if (c.castRepeat == 1) out += L" / " + std::to_wstring(c.castMaxCount);
        out += L" 次";
        if (busy) {
            out += L"，正在广播…";
        } else if (c.castMode == 1) {
            out += L"，每 " + std::to_wstring(c.castIntervalMin) + L" 分钟一次，下次 " +
                   FormatCastTicks(next);
        } else {
            out += L"，每天 " + c.castAt + L"，下次 " + FormatCastTicks(next);
        }
    }
    if (!last.empty()) out += L"；上次：" + last;
    return true;
}

bool CastFire(const Config& c, bool manual) {
    CastPlan p;
    p.type    = c.castType;
    p.text    = c.castText;
    p.title   = c.castTitle;
    p.color   = c.castColor;
    p.seconds = c.castSeconds;
    p.port    = c.castPort;
    if (p.text.empty()) p.text = p.title.empty() ? L"希沃文字广播" : p.title;

    g_castAbort.store(false);
    g_castBusy.store(true);
    Outf(L"cast: 开始广播（%s%s）：%s", CastTypeName(p.type), manual ? L"，手动" : L"",
         p.text.c_str());

    std::wstring detail;
    bool ok = false;
    if (c.castInject) {
        // 注入方式：不改配置、不重启管家；失败再回落到「改配置 + 重启」那条老路
        ok = CastInjectOnce(p, g_castAbort, detail);
        if (!ok && !g_castAbort.load()) {
            Outf(L"cast: 注入方式未成功（%s），回落到改配置重启方式", detail.c_str());
            std::wstring d2;
            ok = CastRunOnce(p, g_castAbort, d2);
            detail = d2;
        }
    } else {
        ok = CastRunOnce(p, g_castAbort, detail);
    }

    g_castBusy.store(false);
    {
        std::lock_guard<std::mutex> lk(g_castMu);
        g_castLast = (ok ? L"成功：" : L"失败：") + detail;
    }
    Outf(L"cast: %s —— %s", ok ? L"完成" : L"未完成", detail.c_str());
    WriteStatus();
    return ok;
}

void CastDisableTask(const wchar_t* why) {
    Config snapshot;
    bool   saved = false;
    {
        // 与设置界面保存串行化：避免两个线程同时 CREATE_ALWAYS 写同一份密文配置
        std::lock_guard<std::mutex> lk(g_cfgWrite);
        g_cfg.castEnabled = false;
        snapshot = g_cfg;
        saved = SaveConfig(g_cfg);
    }
    {
        std::lock_guard<std::mutex> lk(g_castMu);
        g_castCfg = snapshot;
        g_castSig = CastSignature(snapshot);
    }
    g_castNextTick.store(0);
    CastSaveState();
    Outf(L"cast: 广播任务已销毁（%s），保存=%d", why, saved ? 1 : 0);
    WriteStatus();
}

void CastThreadMain() {
    // 上次异常退出（蓝屏 / 强杀 / 断电）可能把伪广播配置留下了：开线程先还原一次
    {
        std::wstring d;
        CastRestoreLeftover(d);
        Logf(L"cast: 启动清理残留 -> %s", d.c_str());
    }

    {
        std::lock_guard<std::mutex> lk(g_castMu);
        g_castCfg = g_cfg;
        g_castSig = CastSignature(g_castCfg);
    }

    int         done = 0;
    ULONGLONG   next = 0;
    std::wstring sig;
    CastLoadState(done, next, sig);
    {
        std::lock_guard<std::mutex> lk(g_castMu);
        if (sig == g_castSig) {
            g_castDone.store(done);
            g_castNextTick.store(next);
        } else {
            g_castDone.store(0);
            g_castNextTick.store(0);
        }
    }
    Outf(L"cast: 调度线程启动（任务=%s，已播=%d）", g_castCfg.castEnabled ? L"启用" : L"未启用",
         g_castDone.load());

    while (!g_stop.load()) {
        if (g_castRestoreReq.exchange(false)) {
            std::wstring d;
            CastRestoreLeftover(d);
            Outf(L"cast: 还原广播环境 -> %s", d.c_str());
        }
        if (g_castStopTask.exchange(false)) {
            g_castAbort.store(true);
            CastDisableTask(L"手动停止");
        }

        bool manual = g_castNow.exchange(false);
        Config c;
        {
            std::lock_guard<std::mutex> lk(g_castMu);
            c = g_castCfg;
        }

        ULONGLONG now = LocalNowTicks();
        bool due = false;
        if (!manual && c.castEnabled) {
            ULONGLONG when = g_castNextTick.load();
            if (when == 0) {
                when = (c.castMode == 1) ? now : CastTimedNext(c.castAt, now);
                g_castNextTick.store(when);
            }
            due = now >= when;
        }

        if (manual || due) {
            bool scheduled = due && !manual;
            CastFire(c, manual);

            if (scheduled) {
                int n = g_castDone.load() + 1;
                g_castDone.store(n);
                ULONGLONG after = LocalNowTicks();
                if (c.castRepeat == 1 && n >= c.castMaxCount) {
                    CastDisableTask(L"达到指定次数");
                } else if (c.castMode == 1) {
                    g_castNextTick.store(after + (ULONGLONG)c.castIntervalMin * 60ULL * 10000000ULL);
                } else {
                    g_castNextTick.store(CastTimedNext(c.castAt, after));
                }
                CastSaveState();
            }
        }

        Sleep(500);
    }
    Outf(L"cast: 调度线程结束");
}

// ---------------------------------------------------------------------------
// 设置界面保存后：整份配置用口令密钥加密写回程序自身，并立即生效
void ApplyConfigFromUi(const Config& c) {
    g_auto.store(c.autoEngage);
    if (c.killProtect) {
        if (!ProtectIsArmed()) ProtectArm();
    } else {
        ProtectDisarm();
    }
    bool saved = false;
    {
        // 与广播线程的「次数用尽、销毁任务」串行化，别同时写配置密文
        std::lock_guard<std::mutex> lk(g_cfgWrite);
        g_cfg = c;
        saved = SaveConfig(c);
    }
    UiRefreshConfig(c);

    // 文字广播：任务定义变了就重置进度与计划（内容/计划/频率的指纹比对）
    std::wstring oldSig;
    {
        std::lock_guard<std::mutex> lk(g_castMu);
        oldSig = CastSignature(g_castCfg);
    }
    bool castChanged = false;
    {
        std::lock_guard<std::mutex> lk(g_castMu);
        g_castCfg = c;
        std::wstring sig = CastSignature(c);
        if (sig != oldSig) {
            g_castSig  = sig;
            g_castDone.store(0);
            g_castNextTick.store(0);
            g_castLast.clear();
            castChanged = true;
        }
    }
    if (castChanged) {
        CastSaveState();
        Outf(L"cast: 任务定义已更新（类型=%s / 计划=%s / 频率=%s），已播次数与下次时刻重置",
             CastTypeName(c.castType), c.castMode == 1 ? L"间隔" : L"日期时刻",
             c.castRepeat == 1 ? L"指定次数" : L"一直广播");
    }

    Outf(L"settings: 已应用（auto=%d interval=%lums freeze=%d/%d killProtect=%d tray=%d "
         L"brand=%dms cast=%d）保存=%d",
         c.autoEngage ? 1 : 0, (unsigned long)c.fightIntervalMs, c.freezeEnabled ? 1 : 0,
         c.freezeAfterStrikes, c.killProtect ? 1 : 0, c.trayIcon ? 1 : 0,
         c.brandFlashMs, c.castEnabled ? 1 : 0, saved ? 1 : 0);
    WriteStatus();
}

// ---------------------------------------------------------------------------
void SpawnKeeper() {
    // 已经在停止流程里就别再补哨兵了（3.0.5 停止时还会多拉一个 keeper）
    if (g_stop.load() || g_userStop.load() || StopMarkerExists()) return;
    HANDLE m = OpenMutexW(SYNCHRONIZE, FALSE, kMutexKeeper);
    if (m) { CloseHandle(m); return; }

    std::wstring self = ExePath();
    std::wstring cmd = L"\"" + self + L"\" --keeper";
    std::wstring payload = GuardCurrentPayloadArg();
    if (!payload.empty()) cmd += L" " + payload;
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    DWORD flags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
    if (CreateProcessW(self.c_str(), buf.data(), nullptr, nullptr, FALSE, flags,
                       nullptr, ExeDir().c_str(), &si, &pi)) {
        Outf(L"keeper spawned pid=%lu", (unsigned long)pi.dwProcessId);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        Outf(L"keeper spawn failed %lu", (unsigned long)GetLastError());
    }
}

int RunKeeper(const std::wstring& args) {
    HANDLE mx = CreateMutexW(nullptr, TRUE, kMutexKeeper);
    if (!mx || GetLastError() == ERROR_ALREADY_EXISTS) {
        if (mx) CloseHandle(mx);
        return 0;
    }
    EnsureDir(DataDir());
    LogInit(JoinPath(DataDir(), L"keeper.log"));
    Logf(L"keeper start pid=%lu", (unsigned long)GetCurrentProcessId());

    Config cfg = LoadConfig();
    if (GuardAdoptState(args)) Logf(L"keeper: guard state adopted");
    Logf(L"keeper: killProtect=%d", cfg.killProtect ? 1 : 0);

    for (;;) {
        if (IsUpdating()) {
            Logf(L"keeper: updating.flag 存在，退出（由更新器接手）");
            break;
        }
        if (StopMarkerExists()) {
            Logf(L"keeper: 合法停止令牌/停标记存在，安静退出");
            break;
        }

        HANDLE dm = OpenMutexW(SYNCHRONIZE, FALSE, kMutexDaemon);
        if (!dm) {
            // 先给「崩溃自启 / 更新」留出足够窗口：8 秒内只要守护进程回来就不算被杀
            bool back = false;
            for (int i = 0; i < 8; ++i) {
                Sleep(1000);
                if (IsUpdating() || StopMarkerExists()) {
                    back = true;
                    break;
                }
                HANDLE h2 = OpenMutexW(SYNCHRONIZE, FALSE, kMutexDaemon);
                if (h2) { CloseHandle(h2); back = true; break; }
            }
            if (back) continue;

            if (IsUpdating() || StopMarkerExists()) break;

            // 设置里可能刚把 KillProtect 关掉；这一刻重新读一次（只读一次，不心疼）
            Config cur = LoadConfig();
            bool crashRestart = RecentCrashPulse();
            if (cur.killProtect && !crashRestart) {
                Logf(L"keeper: 守护进程消失且没有停止令牌/崩溃脉冲 → 蓝屏");
                ProtectPanic(L"keeper: daemon terminated without stop token");
            }
            Logf(L"keeper: 最近崩溃=%d protect=%d → 不蓝屏，重新拉起",
                 crashRestart ? 1 : 0, cur.killProtect ? 1 : 0);

            GuardVerifyNow(L"keeper-respawn");
            std::wstring self = ExePath();
            std::wstring cmd = L"\"" + self + L"\"";
            std::wstring payload = GuardCurrentPayloadArg();
            if (!payload.empty()) cmd += L" " + payload;
            std::vector<wchar_t> buf(cmd.begin(), cmd.end());
            buf.push_back(0);
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_HIDE;
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(self.c_str(), buf.data(), nullptr, nullptr, FALSE,
                               CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                               nullptr, ExeDir().c_str(), &si, &pi)) {
                Logf(L"keeper: respawn pid=%lu", (unsigned long)pi.dwProcessId);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            } else {
                Logf(L"keeper: respawn 失败 %lu", (unsigned long)GetLastError());
            }
            Sleep(1500);
        } else {
            CloseHandle(dm);
        }
        Sleep(800);
    }
    Logf(L"keeper exit");
    return 0;
}

// ---------------------------------------------------------------------------
void WatchLoop() {
    Outf(L"watch: loop start interval=%lums auto=%d freeze=%d/%d protect=%d",
         (unsigned long)g_cfg.fightIntervalMs, g_auto.load() ? 1 : 0,
         g_cfg.freezeEnabled ? 1 : 0, g_cfg.freezeAfterStrikes,
         g_cfg.killProtect ? 1 : 0);

    ULONGLONG lastKeeperCheck = GetTickCount64() - 6000;
    ULONGLONG lastStatus = 0;

    while (!g_stop.load()) {
        // 更新器接管：解除关键进程标记后体面退出（不能算「被结束进程」）
        if (IsUpdating()) {
            DoUpdateQuit(L"updating.flag");
            break;
        }

        // 1. 处理命令（消息线程只入队，重活全在这个线程做）
        std::vector<Cmd> cmds;
        {
            std::lock_guard<std::mutex> lk(g_cmdMu);
            cmds.swap(g_cmds);
        }
        for (Cmd c : cmds) {
            switch (c) {
            case Cmd::Restore:    DoRestore(L"command"); break;
            case Cmd::Engage:     DoEngage(L"command", true); break;
            case Cmd::EngageTargets: DoEngage(L"startup", true); break;
            case Cmd::PauseAuto:  DoPauseAuto(); break;
            case Cmd::ResumeAuto: DoResumeAuto(); break;
            case Cmd::Stop:       DoStop(L"command", true); break;
            case Cmd::UpdateQuit: DoUpdateQuit(L"command"); break;
            }
        }

        ULONGLONG now = GetTickCount64();
        bool autoActive = g_auto.load() && (g_autoPausedUntil.load() <= now);

        // 2. 定向：新冒出来的希沃锁屏窗口；开了 SuppressAll 才顺手压其它全屏/置顶
        if (autoActive) {
            std::vector<HWND> all;
            EnumWindowsAll(all);
            for (HWND h : all) {
                if (IsTracked(h)) continue;
                if (IsLockTarget(h)) HideOne(h, L"auto");
                else if (g_cfg.suppressAll && IsAnyWindow(h)) HideOne(h, L"auto-all", true);
            }
        }

        // 3. 已经压过的窗口又爬上来了
        std::vector<Rec> snap;
        {
            std::lock_guard<std::mutex> lk(g_mu);
            snap = g_recs;
        }
        for (auto& r : snap) {
            if (!IsWindow(r.hwnd)) {
                if (g_cfg.verbose) Outf(L"drop: hwnd=%p 已经不在了", (void*)r.hwnd);
                DropRec(r.hwnd);
                continue;
            }
            if (!autoActive) continue;   // 自动压制暂停时不去打扰还原
            if (LooksExposed(r.hwnd)) {
                r.strikes++;
                if (g_cfg.verbose)
                    Outf(L"fight: hwnd=%p 又回到屏幕上了，第 %d 次按压", (void*)r.hwnd, r.strikes);
                Neutralize(r, L"rehide", false);
                UpdateRec(r);
            }
        }

        // 4. keeper 存活巡检
        if (now - lastKeeperCheck > 5000) {
            lastKeeperCheck = now;
            if (!IsUpdating() && !g_stop.load() && !g_userStop.load() && !StopMarkerExists())
                SpawnKeeper();
        }

        // 5. 状态文件
        if (now - lastStatus > 1000) {
            lastStatus = now;
            WriteStatus();
        }

        Sleep(g_cfg.fightIntervalMs);
    }
    Outf(L"watch: loop end");
}

// ---------------------------------------------------------------------------
LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_FK_CMD:
        return 0;
    case WM_HOTKEY:
        if ((int)wParam == HOTKEY_RESTORE_ID) {
            Outf(L"hotkey Ctrl+Alt+Shift+H");
            PostCmd(Cmd::Restore);
        }
        return 0;
    case WM_TIMER:
        if (wParam == TIMER_SIGNALS) {
            if (g_evtRestore && WaitForSingleObject(g_evtRestore, 0) == WAIT_OBJECT_0) {
                Outf(L"signal: restore"); PostCmd(Cmd::Restore);
            }
            if (g_evtPause && WaitForSingleObject(g_evtPause, 0) == WAIT_OBJECT_0) {
                Outf(L"signal: pause"); PostCmd(Cmd::PauseAuto);
            }
            if (g_evtResume && WaitForSingleObject(g_evtResume, 0) == WAIT_OBJECT_0) {
                Outf(L"signal: resume"); PostCmd(Cmd::ResumeAuto);
            }
            if (g_evtEngage && WaitForSingleObject(g_evtEngage, 0) == WAIT_OBJECT_0) {
                Outf(L"signal: engage"); PostCmd(Cmd::Engage);
            }
            if (g_evtStop && WaitForSingleObject(g_evtStop, 0) == WAIT_OBJECT_0) {
                Outf(L"signal: stop"); PostCmd(Cmd::Stop);
            }
            if (g_evtUpdate && WaitForSingleObject(g_evtUpdate, 0) == WAIT_OBJECT_0) {
                Outf(L"signal: update-quit"); PostCmd(Cmd::UpdateQuit);
            }
        }
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// ---------------------------------------------------------------------------
void PrintDryRun() {
    std::vector<HWND> all;
    EnumWindowsAll(all);
    Outf(L"---- dry-run: 定向目标（suppressAll=%d）----", g_cfg.suppressAll ? 1 : 0);
    int idx = 0;
    for (HWND h : all) {
        bool lock = IsLockTarget(h);
        bool gen  = g_cfg.suppressAll && IsAnyWindow(h);
        if (!lock && !gen) continue;
        DWORD pid = 0;
        GetWindowThreadProcessId(h, &pid);
        RECT r{};
        GetWindowRect(h, &r);
        Outf(L"  #%d %s hwnd=%p pid=%lu proc=%s class=%s topmost=%d fullscreen=%d "
             L"cloaked=%d rect=(%ld,%ld)-(%ld,%ld) title=\"%s\"",
             ++idx, lock ? L"[LOCK]" : L"[ALL] ", (void*)h, (unsigned long)pid,
             ProcessImageName(pid).c_str(), ClassOf(h).c_str(),
             (GetWindowLongPtrW(h, GWL_EXSTYLE) & WS_EX_TOPMOST) ? 1 : 0,
             IsFullscreenLike(h) ? 1 : 0, IsCloaked(h) ? 1 : 0,
             (long)r.left, (long)r.top, (long)r.right, (long)r.bottom,
             TitleOf(h).c_str());
    }
    Outf(L"---- dry-run end ----");
}

// 异常兜底：先把日志写下去，解除关键进程标记，再拉起一份新的
// （自己崩了不算「被结束进程」，不能因此蓝屏）
LONG WINAPI CrashFilter(EXCEPTION_POINTERS* ep) {
    Logf(L"FATAL: unhandled exception code=0x%08lX addr=%p",
         ep && ep->ExceptionRecord ? (unsigned long)ep->ExceptionRecord->ExceptionCode : 0UL,
         ep && ep->ExceptionRecord ? ep->ExceptionRecord->ExceptionAddress : nullptr);
    WriteCrashPulse();
    ProtectDisarm();

    std::wstring self = ExePath();
    std::wstring cmd = L"\"" + self + L"\"";
    std::wstring payload = GuardCurrentPayloadArg();
    if (!payload.empty()) cmd += L" " + payload;
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    CreateProcessW(self.c_str(), buf.data(), nullptr, nullptr, FALSE,
                   CREATE_NO_WINDOW, nullptr, ExeDir().c_str(), &si, &pi);
    if (pi.hProcess) CloseHandle(pi.hProcess);
    if (pi.hThread) CloseHandle(pi.hThread);
    return EXCEPTION_EXECUTE_HANDLER;
}

// ---------------------------------------------------------------------------
// 事件 DACL：普通信号（还原/暂停/恢复/立刻压）对 Everyone 开放，方便排障；
// 停止/更新这两个会「解除保护」的事件只给 Administrators + SYSTEM，
// 否则普通用户直接 SetEvent 就能绕过口令停掉守护进程。
HANDLE MakeEvent(const wchar_t* name, bool adminOnly) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    PSECURITY_DESCRIPTOR sd = nullptr;
    const wchar_t* sddl = adminOnly ? L"D:(A;;GA;;;BA)(A;;GA;;;SY)"
                                    : L"D:(A;;GA;;;WD)";
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) {
        sa.lpSecurityDescriptor = sd;
    }
    HANDLE h = CreateEventW(sa.lpSecurityDescriptor ? &sa : nullptr, FALSE, FALSE, name);
    if (sd) LocalFree(sd);
    if (!h) Logf(L"warn: CreateEvent(%s) failed %lu", name, (unsigned long)GetLastError());
    return h;
}

bool SignalExisting(const wchar_t* name) {
    HANDLE evt = OpenEventW(EVENT_MODIFY_STATE, FALSE, name);
    if (!evt) return false;
    SetEvent(evt);
    CloseHandle(evt);
    return true;
}

// 取 "--name value" 里紧跟的 value（支持引号）
std::wstring ArgAfter(const std::wstring& args, const wchar_t* name) {
    size_t p = args.find(name);
    if (p == std::wstring::npos) return std::wstring();
    p += wcslen(name);
    while (p < args.size() && (args[p] == L' ' || args[p] == L'\t')) ++p;
    if (p >= args.size()) return std::wstring();
    if (args[p] == L'"') {
        ++p;
        size_t e = args.find(L'"', p);
        return args.substr(p, e == std::wstring::npos ? std::wstring::npos : e - p);
    }
    size_t e = p;
    while (e < args.size() && args[e] != L' ' && args[e] != L'\t') ++e;
    return args.substr(p, e - p);
}

int Run(HINSTANCE hinst, const std::wstring& args) {
    std::wstring dataDir = DataDir();
    EnsureDir(dataDir);
    LogInit(JoinPath(dataDir, L"guard.log"));

    bool dryRun = args.find(L"--dry-run") != std::wstring::npos;
    bool keeper = args.find(L"--keeper") != std::wstring::npos;

    g_cfg = LoadConfig();

    // 自检（不常驻、不保护、不拉 keeper）：真实口令框 + 设置界面走一遍
    if (args.find(L"--ui-selfcheck") != std::wstring::npos) {
        SetDpiAwareness();
        UiHooks hooks{};
        hooks.onRestore = []() {};
        hooks.onPause   = []() {};
        hooks.onResume  = []() {};
        hooks.isAutoPaused = []() { return false; };
        hooks.onStop    = []() {};
        hooks.applyConfig = [](const Config&) {};
        if (!UiStart(hinst, nullptr, hooks, g_cfg)) {
            Outf(L"ui-selfcheck: UiStart 失败");
            return 1;
        }
        std::wstring why;
        bool ok = UiSelfCheckDialog(ArgAfter(args, L"--ui-selfcheck"), why);
        UiStop();
        Outf(L"[%s] ui-selfcheck：%s", ok ? L"ok" : L"fail",
             ok ? L"口令通过，设置界面已打开" : why.c_str());
        return ok ? 0 : 9;
    }

    if (keeper) return RunKeeper(args);

    // ---- UI 按钮自检：不装保护、不进托盘常驻，逐个按钮点一遍 ----
    //   fkSeewoDaemon.exe --ui-buttontest <口令>
    if (args.find(L"--ui-buttontest") != std::wstring::npos) {
        std::wstring pw = ArgAfter(args, L"--ui-buttontest");
        SetDpiAwareness();

        UiHooks hooks{};
        hooks.onRestore = []() { Outf(L"buttontest: restore(hook)"); };
        hooks.onPause   = []() { DoPauseAuto(); };
        hooks.onResume  = []() { DoResumeAuto(); };
        hooks.isAutoPaused = []() { return g_autoPausedUntil.load() > GetTickCount64(); };
        hooks.onLog     = nullptr;
        hooks.onStop    = []() { Outf(L"buttontest: stop(hook)"); };
        hooks.onSessionEnd = []() {};
        hooks.applyConfig = [](const Config& c) {
            g_cfg = c;
            {
                std::lock_guard<std::mutex> lk(g_castMu);
                g_castCfg = c;
            }
            bool saved = SaveConfig(c);
            Outf(L"buttontest: applyConfig 保存=%d castEnabled=%d", saved ? 1 : 0,
                 c.castEnabled ? 1 : 0);
            WriteStatus();
        };
        hooks.onCastNow     = []() { g_castNow.store(true); };
        hooks.onCastStop    = []() { g_castAbort.store(true); g_castStopTask.store(true); };
        hooks.onCastRestore = []() { g_castAbort.store(true); g_castRestoreReq.store(true); };
        hooks.castStatus    = CastStatusText;

        if (!UiStart(hinst, nullptr, hooks, g_cfg)) {
            Outf(L"buttontest: UiStart 失败");
            return 9;
        }
        g_uiStarted = true;
        {
            std::lock_guard<std::mutex> lk(g_castMu);
            g_castCfg = g_cfg;
        }
        g_cast = std::thread(CastThreadMain);   // 「立即广播」要真播

        DWORD mainTid = GetCurrentThreadId();
        std::wstring report;
        std::thread driver([&report, &pw, mainTid]() {
            UiButtonTestDrive(pw, report);
            PostThreadMessageW(mainTid, WM_QUIT, 0, 0);
        });

        MSG m2{};
        while (GetMessageW(&m2, nullptr, 0, 0) > 0) {
            TranslateMessage(&m2);
            DispatchMessageW(&m2);
        }
        g_stop.store(true);
        g_castAbort.store(true);
        if (g_cast.joinable()) g_cast.join();
        driver.join();
        UiStop();

        EnsureDir(MachineDir());
        std::wstring path = JoinPath(MachineDir(), L"ui_buttontest.txt");
        std::wstring text = report;
        WriteAllBytes(path, text.c_str(), text.size() * sizeof(wchar_t));
        Outf(L"buttontest: 报告写入 %s", path.c_str());
        return 0;
    }

    // 安全停止：--stop <口令>（守护进程自己也能当命令行工具用）
    if (args.find(L"--stop") != std::wstring::npos) {
        std::wstring pw = ArgAfter(args, L"--stop");
        if (!ProtectPasswordOk(pw)) {
            Outf(L"--stop: 口令不对，拒绝停止（进程保护继续生效）");
            return 5;
        }
        if (!ProtectWriteStopToken(pw)) return 5;
        WriteStopMarker("cli-stop");     // 会话桥按它判定，别再自动拉起来
        bool ok = SignalExisting(kEvtStop);
        Outf(L"--stop: 口令通过，停止标记/令牌已写，信号=%d", ok ? 1 : 0);
        return ok ? 0 : 6;
    }

    // 信号型参数：只跟已在跑的守护进程说话
    //   --restore / --engage：只做「放开」，不需要口令
    //   --pause / --resume  ：等于暂停压制，必须带口令（跟托盘设置里的暂停/恢复一致）
    struct Sig { const wchar_t* arg; const wchar_t* evt; bool needPw; };
    static const Sig kSigs[] = {
        { L"--restore", kEvtRestore, true }, { L"--engage", kEvtEngage, false },
        { L"--pause", kEvtPause, true }, { L"--resume", kEvtResume, true },
    };
    for (const auto& s : kSigs) {
        if (args.find(s.arg) != std::wstring::npos) {
            if (s.needPw) {
                std::wstring pw = ArgAfter(args, s.arg);
                if (!ProtectPasswordOk(pw)) {
                    Outf(L"%s: 口令不对，拒绝执行", s.arg);
                    return 5;
                }
            }
            bool ok = SignalExisting(s.evt);
            Outf(L"%s: 已投递信号=%d", s.arg, ok ? 1 : 0);
            return 0;
        }
    }

    if (dryRun) {
        PrintDryRun();
        return 0;
    }

    // ---- 关机拦截自检（不装结束进程保护、不进托盘）----
    //   --power-prompt-selftest        只弹一次询问窗口，打印返回值（0 取消 / 1..N 按钮）
    //   --power-guard-test [--auto-deny|--auto-allow] [--seconds N]
    //       真起电源守护（管道 + 会话注入 + IFEO 网关 + 兜底窗口），常用于虚拟机验证，
    //       到点自动停并把 IFEO 清干净。
    if (args.find(L"--power-prompt-selftest") != std::wstring::npos) {
        Config c = LoadConfig();
        PowerGuardStart(c);
        int r = PowerGuardTestPrompt();
        Outf(L"power-prompt-selftest: 返回值=%d（0 取消 / 1 关机 / 2 重启 / 3 注销）", r);
        PowerGuardStop();
        return r == 0 ? 0 : 0;   // 自检只报告，不当失败
    }
    if (args.find(L"--power-guard-test") != std::wstring::npos) {
        Config c = LoadConfig();
        c.powerGuard = true;
        if (args.find(L"--auto-deny") != std::wstring::npos) PowerGuardSetTestAnswer(1);
        if (args.find(L"--auto-allow") != std::wstring::npos) PowerGuardSetTestAnswer(2);
        int secs = _wtoi(ArgAfter(args, L"--seconds").c_str());
        if (secs <= 0) secs = 60;
        if (!PowerGuardStart(c)) {
            Outf(L"power-guard-test: 启动失败（看 guard.log 的 power: 行）");
            return 1;
        }
        Outf(L"power-guard-test: 已启动（%d 秒后自动停止；IFEO 会在此期间生效）", secs);
        std::wstring outPath = JoinPath(MachineDir(), L"power_selftest.txt");
        std::wstring txt = L"guard-test started, seconds=" + std::to_wstring(secs) + L"\r\n";
        WriteAllBytes(outPath, txt.c_str(), txt.size() * sizeof(wchar_t));
        for (int i = 0; i < secs * 10; ++i) Sleep(100);
        PowerGuardStop();
        Outf(L"power-guard-test: 已停止（IFEO 已清理）");
        return 0;
    }

    // ---- 文字广播自检（不装保护、不进托盘，跑完就退）----
    //   fkSeewoDaemon.exe --cast-selftest "要播的文字" [--cast-type N] [--cast-seconds N]
    //   用 SYSTEM 计划任务跑（注入需要管理员/SeDebugPrivilege），验证注入链路是否通。
    if (args.find(L"--cast-selftest") != std::wstring::npos) {
        CastPlan p;
        p.text = ArgAfter(args, L"--cast-selftest");
        if (p.text.empty()) p.text = L"fkSeewo 注入广播自检";
        int type = _wtoi(ArgAfter(args, L"--cast-type").c_str());
        if (type >= 0 && type <= 3) p.type = type;
        int secs = _wtoi(ArgAfter(args, L"--cast-seconds").c_str());
        p.seconds = (secs > 0 && secs <= 3600) ? secs : 3;
        p.color = L"#00FF00";
        std::atomic<bool> abort{false};
        std::wstring d;
        bool ok = CastInjectOnce(p, abort, d);
        Outf(L"cast-selftest: %s —— %s", ok ? L"OK" : L"FAIL", d.c_str());
        // 结果落一份到 ProgramData，方便从别的会话/远程核对
        std::wstring outPath = JoinPath(MachineDir(), L"cast_selftest.txt");
        std::wstring txt = (ok ? L"OK " : L"FAIL ") + d + L"\r\n";
        WriteAllBytes(outPath, txt.c_str(), txt.size() * sizeof(wchar_t));
        return ok ? 0 : 1;
    }

    // ---- 自我保护 -------------------------------------------------------
    // 测试钩子：向守护窗口投递真实的关机/睡眠/注销消息
    std::wstring simKind = GuardArgValue(args, L"--guard-simulate");
    if (!simKind.empty()) return GuardSimulate(simKind);

    if (GuardStartFromCommandLine(args)) {
        // 已武装：守护线程负责关机/睡眠/注销前校验并还原母本
    } else if (GuardRelocateIfNeeded(args, GuardArgValue(args, L"--guard-mother"))) {
        // 已把自身投放到 C:\Windows 隐藏目录并拉起副本，本进程退场
        return 0;
    }
    // --------------------------------------------------------------------

    HANDLE mx = CreateMutexW(nullptr, TRUE, kMutexDaemon);
    if (!mx || GetLastError() == ERROR_ALREADY_EXISTS) {
        if (mx) CloseHandle(mx);
        Outf(L"daemon already running, exit");
        return 0;
    }

    SetDpiAwareness();
    SetUnhandledExceptionFilter(CrashFilter);

    // 正常启动时清掉「已停止」标记和上一次的停止令牌
    // 正常启动时清掉「已停止」标记和上一次的停止令牌。
    // 双写标记要一起清：%ProgramData% 那份是会话桥（SYSTEM）看的。
    ClearStopMarkers();
    ProtectClearStopToken();

    RecoverFromStateFile();

    g_mainTid = GetCurrentThreadId();
    g_startTick = GetTickCount64();
    Outf(L"==== fkSeewo daemon %s start pid=%lu session=%lu elevated=%d",
         kVersion, (unsigned long)GetCurrentProcessId(),
         (unsigned long)CurrentSessionId(), IsElevated() ? 1 : 0);
    std::wstring tlist;
    for (const auto& t : g_cfg.targetProcesses) { if (!tlist.empty()) tlist += L";"; tlist += t; }
    Outf(L"config: auto=%d suppressAll=%d targets=%s interval=%lums freeze=%d/%d "
         L"cloak=%d alpha=%d strip=%d resume=%ds coverage>=%d%% protect=%d tray=%d brand=%dms",
         g_cfg.autoEngage ? 1 : 0, g_cfg.suppressAll ? 1 : 0,
         tlist.empty() ? L"(empty)" : tlist.c_str(),
         (unsigned long)g_cfg.fightIntervalMs, g_cfg.freezeEnabled ? 1 : 0,
         g_cfg.freezeAfterStrikes, g_cfg.cloakAtStrikes, g_cfg.alphaAtStrikes,
         g_cfg.stripVisibleBit ? 1 : 0, g_cfg.resumeAutoSeconds, g_cfg.targetMinCoveragePct,
         g_cfg.killProtect ? 1 : 0, g_cfg.trayIcon ? 1 : 0, g_cfg.brandFlashMs);

    g_auto.store(g_cfg.autoEngage);

    g_evtAlive   = MakeEvent(kEvtAlive, false);
    g_evtRestore = MakeEvent(kEvtRestore, false);
    g_evtPause   = MakeEvent(kEvtPause, false);
    g_evtResume  = MakeEvent(kEvtResume, false);
    g_evtEngage  = MakeEvent(kEvtEngage, false);
    g_evtStop    = MakeEvent(kEvtStop, true);
    g_evtUpdate  = MakeEvent(kEvtUpdate, true);

    // 结束进程防护：无论后面出什么事，先把「被结束 = 蓝屏」挂上
    if (g_cfg.killProtect) {
        if (ProtectArm()) Outf(L"protect: killProtect=1（唯一安全出口 --stop 口令 / 托盘停止）");
        else Outf(L"protect: killProtect 要求生效但标记失败，见日志");
    } else {
        Outf(L"protect: killProtect=0（不蓝屏；仍建议用 --stop 口令退出）");
    }

    WNDCLASSEXW wc{};
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = hinst;
    wc.lpszClassName = kCtlClass;
    if (!RegisterClassExW(&wc)) {
        Outf(L"fatal: RegisterClassEx failed %lu", (unsigned long)GetLastError());
        ProtectDisarm();
        return 1;
    }
    g_ctl = CreateWindowExW(0, kCtlClass, kBrand, 0, 0, 0, 0, 0,
                            HWND_MESSAGE, nullptr, hinst, nullptr);
    if (!g_ctl) {
        Outf(L"fatal: CreateWindowEx failed %lu", (unsigned long)GetLastError());
        ProtectDisarm();
        return 1;
    }
    SetTimer(g_ctl, TIMER_SIGNALS, 100, nullptr);


    // 关机/注销：guard 的顶层窗口先解除保护再放行，绝不因为系统关会话而蓝屏
    GuardSetSessionEndHook([]() { DoStop(L"session-end", false); });

    // 托盘 + 设置界面（右键 → 设置，要口令）
    UiHooks hooks{};
    hooks.onRestore = []() { PostCmd(Cmd::Restore); };
    // 暂停/恢复只从设置界面（口令之后）进来：直接改原子状态，界面能立刻刷新
    hooks.onPause   = []() { DoPauseAuto(); };
    hooks.onResume  = []() { DoResumeAuto(); };
    hooks.isAutoPaused = []() {
        ULONGLONG until = g_autoPausedUntil.load();
        return until > GetTickCount64();
    };
    hooks.onLog     = nullptr;
    // 托盘「停止运行」：口令已经验过。这里先把停止标记落盘，再进命令队列——
    // 这样即使工作线程正在做长活（注入/广播/网关收尾），会话桥也不会在 1 秒后把它拉回来。
    hooks.onStop    = []() {
        WriteStopMarker("tray");
        UiNotifyStopping();
        PostCmd(Cmd::Stop);
    };
    hooks.onSessionEnd = []() { DoStop(L"session-end", false); };
    hooks.applyConfig = ApplyConfigFromUi;

    // 希沃管家文字广播
    hooks.onCastNow     = []() { g_castNow.store(true); };
    hooks.onCastStop    = []() { g_castAbort.store(true); g_castStopTask.store(true); };
    hooks.onCastRestore = []() { g_castAbort.store(true); g_castRestoreReq.store(true); };
    hooks.castStatus    = CastStatusText;

    g_uiStarted = UiStart(hinst, g_ctl, hooks, g_cfg);
    Outf(L"ui: tray=%s（右键设置 / 停止）", g_uiStarted ? (g_cfg.trayIcon ? L"on" : L"off") : L"FAILED");

    // 关机 / 重启 / 注销 拦截（默认开）：管道 + 会话注入 + shutdown.exe 网关 + 会话层兜底
    if (g_cfg.powerGuard) {
        if (PowerGuardStart(g_cfg))
            Outf(L"power: 关机/重启/注销 拦截已启用（会话兜底=%d，超时=%ds）",
                 g_cfg.powerGuardSession ? 1 : 0, g_cfg.powerGuardTimeoutSec);
        else
            Outf(L"power: 启动失败，详见 guard.log 的 power: 行");
    } else {
        Outf(L"power: PowerGuard=0，不拦关机/重启/注销");
    }

    // 先把「已经存在的」锁屏窗口按一遍，不用等下一轮
    g_watch = std::thread(WatchLoop);
    g_cast  = std::thread(CastThreadMain);   // 文字广播调度（任务未启用时只空转）
    PostCmd(Cmd::EngageTargets);
    WriteStatus();

    // Defender 白名单：PowerShell 每次要几秒，放后台做，别挡「开机就位」
    std::thread([]() {
        std::vector<std::wstring> extra{ GuardRuntimeRoot() };
        DefenderExcludeOurPaths(&extra);
    }).detach();

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    g_stop.store(true);
    g_castAbort.store(true);
    PowerGuardStop();
    ProtectDisarm();
    // 3.0.6：等线程时带超时。以前无界 join，「停止运行」会被卡住的线程永久拖住。
    JoinBriefly(g_watch, 3000);
    JoinBriefly(g_cast, 3000);
    UiStop();
    Outf(L"==== fkSeewo daemon exit ====");
    if (g_userStop.load() && !ProtectIsArmed()) {
        // 用户主动停止：保护已解除，直接退。任何残留线程都不该让「停止」看起来没发生。
        Outf(L"stop: 用户停止，进程立即退出");
        TerminateProcess(GetCurrentProcess(), 0);
    }
    return 0;
}

} // namespace

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, LPWSTR lpCmdLine, int) {
    std::wstring args = lpCmdLine ? lpCmdLine : L"";
    return Run(hinst, args);
}
