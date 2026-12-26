// power.cpp - 关机 / 重启 / 注销 拦截确认（实现见 power.h）
#include "power.h"
#include "protect.h"
#include "embedded.h"

#include <tlhelp32.h>
#include <winreg.h>
#include <wtsapi32.h>
#include <cstring>

#include <atomic>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "wtsapi32.lib")

#ifndef SHUTDOWN_RESTART
#define SHUTDOWN_RESTART   0x00000001
#define SHUTDOWN_POWEROFF  0x00000002
#endif
#ifndef SHTDN_REASON_FLAG_PLANNED
#define SHTDN_REASON_FLAG_PLANNED 0x80000000
#define SHTDN_REASON_MAJOR_POWER  0x00000006
#endif

namespace fk {
namespace {

const wchar_t* kPipeName    = L"\\\\.\\pipe\\fkSeewo.PowerGuard";
const wchar_t* kPromptClass = L"fkSeewo.PowerPrompt";
const wchar_t* kGuardClass  = L"fkSeewo.PowerGuardWnd";

Config            g_cfg;
std::atomic<bool> g_run{false};
std::atomic<bool> g_promptOpen{false};
std::atomic<bool> g_allowOnce{false};
std::atomic<int>  g_testAnswer{0};   // 自检：0 真弹窗 / 1 自动拒绝 / 2 自动允许
bool              g_started = false;

std::thread g_pipeLoop;
std::thread g_injectLoop;
std::thread g_wndLoop;
HWND        g_guardWnd = nullptr;
DWORD       g_wndTid   = 0;

std::wstring PowerDir() { return JoinPath(MachineDir(), L"power"); }

// ---------------------------------------------------------------------------
// 询问窗口（自绘的顶层置顶窗口；返回值 0=取消/超时，1..N=第 N 个按钮）
struct PromptCtx {
    int  result = 0;
    bool done   = false;
    HFONT fontTitle = nullptr;
    HFONT fontBody  = nullptr;
    std::vector<std::wstring> labels;
    std::vector<HWND>         btns;
    std::wstring body;
};

LRESULT CALLBACK PromptProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    auto* c = reinterpret_cast<PromptCtx*>(GetWindowLongPtrW(h, GWLP_USERDATA));
    switch (m) {
    case WM_NCCREATE: {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
        SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)cs->lpCreateParams);
        return TRUE;
    }
    case WM_CREATE: {
        auto* c2 = reinterpret_cast<PromptCtx*>(GetWindowLongPtrW(h, GWLP_USERDATA));
        if (!c2) return -1;
        HDC dc = GetDC(h);
        int dpi = GetDeviceCaps(dc, LOGPIXELSY);
        ReleaseDC(h, dc);
        c2->fontTitle = CreateFontW(-MulDiv(16, dpi, 72), 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                    DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                    CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei");
        c2->fontBody = CreateFontW(-MulDiv(12, dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                   DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                   CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei");

        HWND t = CreateWindowExW(0, L"STATIC", L"fkSeewo 电源保护", WS_CHILD | WS_VISIBLE | SS_LEFT,
                                 20, 14, 510, 26, h, nullptr, nullptr, nullptr);
        SendMessageW(t, WM_SETFONT, (WPARAM)c2->fontTitle, TRUE);
        HWND b = CreateWindowExW(0, L"STATIC", c2->body.c_str(),
                                 WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX, 20, 48, 510, 120,
                                 h, nullptr, nullptr, nullptr);
        SendMessageW(b, WM_SETFONT, (WPARAM)c2->fontBody, TRUE);

        int n = (int)c2->labels.size();
        int bw = 96, bh = 32, gap = 10;
        int total = n * bw + (n > 0 ? (n - 1) * gap : 0);
        int x = (540 - total) / 2;
        if (x < 10) x = 10;
        for (int i = 0; i < n; ++i) {
            HWND btn = CreateWindowExW(0, L"BUTTON", c2->labels[(size_t)i].c_str(),
                                       WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                       x + i * (bw + gap), 180, bw, bh, h,
                                       (HMENU)(INT_PTR)(i + 1), nullptr, nullptr);
            SendMessageW(btn, WM_SETFONT, (WPARAM)c2->fontBody, TRUE);
            c2->btns.push_back(btn);
        }
        return 0;
    }
    case WM_COMMAND: {
        if (!c) return 0;
        int id = LOWORD(wp);
        if (id >= 1 && id <= (int)c->labels.size()) {
            c->result = id;
            c->done   = true;
            DestroyWindow(h);
        }
        return 0;
    }
    case WM_TIMER:
        if (c) { c->result = 0; c->done = true; }
        DestroyWindow(h);
        return 0;
    case WM_CLOSE:
        if (c) { c->result = 0; c->done = true; }
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        if (c) c->done = true;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

int ShowPrompt(const std::wstring& title, const std::wstring& body,
               const std::vector<std::wstring>& buttons, int timeoutSec) {
    if (g_testAnswer.load() != 0) {
        Sleep(600);
        return g_testAnswer.load() == 2 ? 1 : 0;
    }
    bool expected = false;
    if (!g_promptOpen.compare_exchange_strong(expected, true)) return 0;   // 已有窗口在问 → 拒绝

    static std::once_flag classOnce;
    std::call_once(classOnce, []() {
        WNDCLASSEXW wc{};
        wc.cbSize        = sizeof(wc);
        wc.lpfnWndProc   = PromptProc;
        wc.hInstance     = GetModuleHandleW(nullptr);
        wc.hCursor       = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
        wc.lpszClassName = kPromptClass;
        RegisterClassExW(&wc);
    });

    PromptCtx ctx;
    ctx.labels = buttons;
    ctx.body   = body;

    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    int w = 560, h = 260;
    HWND hwnd = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, kPromptClass, title.c_str(),
                                WS_POPUP | WS_CAPTION | WS_SYSMENU, (sw - w) / 2, (sh - h) / 2, w,
                                h, nullptr, nullptr, GetModuleHandleW(nullptr), &ctx);
    if (!hwnd) {
        g_promptOpen = false;
        return 0;
    }
    if (timeoutSec > 0) SetTimer(hwnd, 1, (UINT)timeoutSec * 1000, nullptr);
    ShowWindow(hwnd, SW_SHOW);
    SetForegroundWindow(hwnd);
    if (!ctx.btns.empty()) SetFocus(ctx.btns.back());   // 默认焦点落在最后一个（取消/拒绝）

    MSG msg{};
    while (!ctx.done && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (IsWindow(hwnd)) DestroyWindow(hwnd);
    if (ctx.fontTitle) DeleteObject(ctx.fontTitle);
    if (ctx.fontBody) DeleteObject(ctx.fontBody);
    g_promptOpen = false;
    return ctx.result;
}
// ---------------------------------------------------------------------------
// 权限
void EnableShutdownPrivileges() {
    EnablePrivilege(SE_SHUTDOWN_NAME);
    EnablePrivilege(SE_DEBUG_NAME);
}

// ---------------------------------------------------------------------------
// 管道：{FKPG1, action, pid, exe, detail}
struct PowerReq {
    std::wstring action;
    std::wstring exe;
    std::wstring source;   // detail 段：希沃进程名（网关判定出来的），注入钩子发来的通常为空
};

bool ParseRequest(const char* buf, DWORD len, PowerReq& out) {
    std::string s(buf, len);
    std::vector<std::string> parts;
    size_t pos = 0;
    while (pos <= s.size()) {
        size_t tab = s.find('\t', pos);
        if (tab == std::string::npos) { parts.push_back(s.substr(pos)); break; }
        parts.push_back(s.substr(pos, tab - pos));
        pos = tab + 1;
    }
    if (parts.size() < 2 || parts[0] != "FKPG1") return false;
    out.action = FromUtf8(parts[1]);
    if (parts.size() >= 4) out.exe = FromUtf8(parts[3]);
    if (parts.size() >= 5) out.source = FromUtf8(parts[4]);
    return true;
}

std::wstring ActionLabel(const std::wstring& action) {
    if (action == L"restart") return L"重启";
    if (action == L"logoff") return L"注销";
    if (action == L"poweroff") return L"关机";
    return L"关机";
}

// 控制台会话现在是不是「锁屏 / 登录界面」。
// 用 WTS 的会话状态判断（不依赖调用方在哪个会话），比 OpenInputDesktop 可靠：
//   - daemon 在 session 1（正常部署）：OpenInputDesktop 看的是用户桌面 ✅
//   - daemon 在 session 0（服务方式）：OpenInputDesktop 只看到 Services 桌面，会永远误判为锁屏 ❌
bool IsSecureDesktop() {
    DWORD sid = WTSGetActiveConsoleSessionId();
    if (sid != 0xFFFFFFFF) {
        PWTSINFOEX info = nullptr;
        DWORD bytes = 0;
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sid, WTSSessionInfoEx,
                                        (LPWSTR*)&info, &bytes) &&
            info) {
            bool locked = false;
            if (info->Level == 1) {
                // 注意：WTS 这里 0 = 已锁屏（WTS_SESSIONSTATE_LOCK），1 = 未锁屏
                locked = (info->Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_LOCK);
            }
            WTSFreeMemory(info);
            return locked;
        }
    }
    // 兜底：看输入桌面的名字（Default = 正常桌面，Winlogon = 安全桌面）
    HDESK d = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS | DESKTOP_SWITCHDESKTOP);
    if (!d) return true;
    wchar_t nm[128]{};
    DWORD need = 0;
    bool secure = true;
    if (GetUserObjectInformationW(d, UOI_NAME, nm, sizeof(nm), &need)) {
        secure = (_wcsicmp(nm, L"Default") != 0);
    }
    CloseDesktop(d);
    return secure;
}

// 锁屏上没法显示我们自己的窗口，用系统消息（WTSSendMessage）在锁屏界面弹一条，
// 让用户知道"不是点了没反应，是被拦了"。8 秒自动消失，不需要交互。
void NotifyOnSecureDesktop(const wchar_t* who, const wchar_t* act) {
    DWORD sid = WTSGetActiveConsoleSessionId();
    if (sid == 0xFFFFFFFF) return;
    std::wstring title = L"fkSeewo 已拦截希沃自动关机";
    std::wstring text  = std::wstring(L"希沃管家（") + who + L"）请求" + act + L"本机。\n\n"
                         L"这是学校按学校代码下发的定时" + act + L"，本次已被拦截，设备保持开机。";
    DWORD resp = 0;
    WTSSendMessageW(WTS_CURRENT_SERVER_HANDLE, sid, (LPWSTR)title.c_str(),
                    (DWORD)(title.size() * sizeof(wchar_t)), (LPWSTR)text.c_str(),
                    (DWORD)(text.size() * sizeof(wchar_t)), MB_OK | MB_ICONWARNING, 8, &resp, FALSE);
}

bool AskUserForAction(const PowerReq& req) {
    std::wstring who = req.source;
    if (who.empty()) who = req.exe;
    size_t slash = who.find_last_of(L'\\');
    if (slash != std::wstring::npos) who = who.substr(slash + 1);

    const std::wstring act = ActionLabel(req.action);
    const wchar_t* whoText = who.empty() ? L"希沃进程" : who.c_str();

    // 3.0.6：安全桌面上不弹窗（弹了也看不见，3.0.5 现场表现就是"锁屏界面的关机点了没反应"，
    // 因为超时=0 时 daemon 会一直等）。直接拒绝 + 在锁屏上弹系统消息说明原因。
    if (g_cfg.powerGuardSecureDesktop && IsSecureDesktop()) {
        Logf(L"power: 安全桌面/锁屏上收到 %s 请求（来自希沃 %s），不弹窗、按拒绝处理",
             req.action.c_str(), whoText);
        NotifyOnSecureDesktop(whoText, act.c_str());
        return false;
    }

    wchar_t body[900]{};
    if (g_cfg.powerGuardSeewoOnly) {
        _snwprintf_s(body, _countof(body), _TRUNCATE,
                     L"来源：%s\n\n"
                     L"希沃管家请求%s本机，这通常是学校按学校代码下发的定时%s。\n\n"
                     L"是否允许本次操作？\n\n"
                     L"（选「拒绝」或超时都保持开机；手动关机、重启和其他软件的关机不受影响）",
                     whoText, act.c_str(), act.c_str());
    } else {
        _snwprintf_s(body, _countof(body), _TRUNCATE,
                     L"来源：%s\n\n检测到%s请求。\n\n是否允许本次操作？\n\n"
                     L"（选「拒绝」或超时都会保持开机）",
                     whoText, act.c_str());
    }
    int r = ShowPrompt(g_cfg.powerGuardSeewoOnly ? L"fkSeewo 希沃自动关机拦截" : L"fkSeewo 电源保护",
                       body, {L"允许", L"拒绝"}, g_cfg.powerGuardTimeoutSec);
    bool allow = (r == 1);
    Logf(L"power: 询问 %s（来自希沃 %s）-> %s", req.action.c_str(), who.c_str(),
         allow ? L"允许" : L"拒绝");
    return allow;
}

void HandleClient(HANDLE h) {
    char buf[4096]{};
    DWORD got = 0;
    bool allow = false;
    if (ReadFile(h, buf, sizeof(buf) - 1, &got, nullptr) && got > 0) {
        PowerReq req;
        if (ParseRequest(buf, got, req)) {
            allow = AskUserForAction(req);
        } else {
            Logf(L"power: 管道请求格式不对，拒绝");
            allow = false;
        }
    }
    char reply = allow ? '1' : '0';
    DWORD wrote = 0;
    WriteFile(h, &reply, 1, &wrote, nullptr);
    FlushFileBuffers(h);
    DisconnectNamedPipe(h);
    CloseHandle(h);
}

void PipeLoop() {
    SECURITY_DESCRIPTOR sd{};
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, nullptr, FALSE);
    SECURITY_ATTRIBUTES sa{};
    sa.nLength        = sizeof(sa);
    sa.lpSecurityDescriptor = &sd;

    Logf(L"power: 管道服务启动 %s", kPipeName);
    while (g_run.load()) {
        HANDLE h = CreateNamedPipeW(kPipeName, PIPE_ACCESS_DUPLEX,
                                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                    PIPE_UNLIMITED_INSTANCES, 8192, 1024, 0, &sa);
        if (h == INVALID_HANDLE_VALUE) {
            Logf(L"power: CreateNamedPipe 失败 %lu", (unsigned long)GetLastError());
            Sleep(500);
            continue;
        }
        BOOL ok = ConnectNamedPipe(h, nullptr);
        if (!ok) {
            DWORD e = GetLastError();
            if (e != ERROR_PIPE_CONNECTED) {
                CloseHandle(h);
                if (!g_run.load()) break;
                Sleep(100);
                continue;
            }
        }
        std::thread(HandleClient, h).detach();
    }
    Logf(L"power: 管道服务退出");
}

void WakePipe() {
    HANDLE h = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0,
                           nullptr);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

// ---------------------------------------------------------------------------
// 会话层兜底：WM_QUERYENDSESSION 返回 FALSE
void DoChosenAction(int choice, bool wasArmed, HWND wnd) {
    ShutdownBlockReasonDestroy(wnd);
    if (choice >= 1 && choice <= 3) {
        EnableShutdownPrivileges();
        g_allowOnce.store(true);
        BOOL ok = FALSE;
        if (choice == 1) {
            ok = InitiateShutdownW(nullptr, nullptr, 0, 0,
                                   SHTDN_REASON_MAJOR_POWER | SHTDN_REASON_FLAG_PLANNED) ==
                 ERROR_SUCCESS;
        } else if (choice == 2) {
            ok = InitiateShutdownW(nullptr, nullptr, 0, SHUTDOWN_RESTART,
                                   SHTDN_REASON_MAJOR_POWER | SHTDN_REASON_FLAG_PLANNED) ==
                 ERROR_SUCCESS;
        } else {
            ok = ExitWindowsEx(EWX_LOGOFF | EWX_FORCEIFHUNG, 0) != FALSE;
        }
        if (!ok) {
            g_allowOnce.store(false);
            if (wasArmed) ProtectArm();
            Logf(L"power: 放行动作失败 %lu，已恢复拦截", (unsigned long)GetLastError());
        } else {
            Logf(L"power: 用户确认，已放行（choice=%d）", choice);
        }
        return;
    }
    if (wasArmed) ProtectArm();
    Logf(L"power: 用户取消，保持开机（保护已恢复=%d）", wasArmed ? 1 : 0);
}

void SessionPromptThread(HWND wnd, bool wasArmed) {
    wchar_t body[900]{};
    _snwprintf_s(body, _countof(body), _TRUNCATE,
                 L"系统收到关机 / 重启 / 注销请求。\n\n请选择要执行的动作；选「取消」则保持开机。\n"
                 L"（Ctrl+Alt+Del 电源菜单与电源键走这条兜底）");
    int r = ShowPrompt(L"fkSeewo 电源保护", body,
                       {L"关机", L"重启", L"注销", L"取消"}, g_cfg.powerGuardTimeoutSec);
    DoChosenAction(r, wasArmed, wnd);
}

LRESULT CALLBACK GuardWndProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_QUERYENDSESSION: {
        if (!g_run.load() || !g_cfg.powerGuard || !g_cfg.powerGuardSession) return TRUE;
        if (g_allowOnce.load()) {
            Logf(L"power: WM_QUERYENDSESSION 放行（用户已确认）");
            return TRUE;
        }
        Logf(L"power: WM_QUERYENDSESSION flags=0x%llX -> 拦截并询问",
             (unsigned long long)lp);
        bool armed = ProtectIsArmed();
        if (armed) ProtectDisarm();     // 期间若被"仍然关机"强杀，不能蓝屏
        ShutdownBlockReasonCreate(h, L"fkSeewo：等待确认关机 / 重启 / 注销");
        if (!g_promptOpen.load()) {
            std::thread([h, armed]() { SessionPromptThread(h, armed); }).detach();
        }
        return FALSE;
    }
    case WM_ENDSESSION:
        ShutdownBlockReasonDestroy(h);
        return 0;
    case WM_CLOSE:
        // 必须是真销毁：以前这里 return 0，PowerGuardStop 里的 join 会永久卡住，
        // 于是托盘「停止运行」输完口令就再也退不出去（3.0.5 的现场问题）。
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

void GuardWindowLoop() {
    WNDCLASSEXW wc{};
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = GuardWndProc;
    wc.hInstance     = GetModuleHandleW(nullptr);
    wc.lpszClassName = kGuardClass;
    if (!RegisterClassExW(&wc)) {
        Logf(L"power: 兜底窗口类注册失败 %lu", (unsigned long)GetLastError());
        return;
    }
    g_wndTid = GetCurrentThreadId();
    g_guardWnd = CreateWindowExW(WS_EX_TOOLWINDOW, kGuardClass, L"fkSeewo.Power", WS_POPUP, 0, 0,
                                 0, 0, nullptr, nullptr, wc.hInstance, nullptr);
    if (!g_guardWnd) {
        Logf(L"power: 兜底窗口创建失败 %lu", (unsigned long)GetLastError());
        return;
    }
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    g_guardWnd = nullptr;
}

// ---------------------------------------------------------------------------
// 会话注入
std::wstring HashedName(const wchar_t* prefix, const unsigned char* data, size_t size,
                        const wchar_t* ext) {
    unsigned h = 2166136261u;
    for (size_t i = 0; i < size; ++i) {
        h ^= data[i];
        h *= 16777619u;
    }
    wchar_t name[96]{};
    _snwprintf_s(name, _countof(name), _TRUNCATE, L"%s_%08X%s", prefix, h, ext);
    return JoinPath(PowerDir(), name);
}

std::wstring g_hookPath[2];     // [0]=x86 [1]=x64
std::wstring g_injectPath[2];
std::wstring g_gatePath;

bool ReleaseOne(const std::wstring& path, const unsigned char* data, size_t size) {
    if (!data || !size) return false;
    std::vector<unsigned char> cur;
    if (ReadAllBytes(path, cur) && cur.size() == size && memcmp(cur.data(), data, size) == 0)
        return true;
    return WriteAllBytes(path, data, size);
}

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

std::wstring BaseName(const std::wstring& p) {
    size_t s = p.find_last_of(L"\\/");
    return s == std::wstring::npos ? p : p.substr(s + 1);
}

bool ModuleLoaded(DWORD pid, const std::wstring& dllPath) {
    std::wstring name = BaseName(dllPath);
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

std::atomic<LONG> g_lastInjectError{0};  // 最近一次注入失败的注入器退出码
std::map<DWORD, ULONGLONG> g_retryAt;    // 受保护宿主的重试时刻（60 秒一次，别刷日志）

bool InjectOne(DWORD pid, bool x64) {
    const std::wstring& dll = g_hookPath[x64 ? 1 : 0];
    const std::wstring& helper = g_injectPath[x64 ? 1 : 0];
    if (dll.empty() || helper.empty()) return false;
    if (ModuleLoaded(pid, dll)) return true;

    wchar_t cmd[1200]{};
    _snwprintf_s(cmd, _countof(cmd), _TRUNCATE, L"\"%s\" %lu \"%s\"", helper.c_str(),
                 (unsigned long)pid, dll.c_str());
    std::wstring line(cmd);
    std::vector<wchar_t> buf(line.begin(), line.end());
    buf.push_back(0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(helper.c_str(), buf.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, nullptr, nullptr, &si, &pi)) {
        return false;
    }
    DWORD wr = WaitForSingleObject(pi.hProcess, 8000);
    DWORD code = 0xFFFFFFFF;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (wr != WAIT_OBJECT_0 || code != 0) {
        g_lastInjectError.store((LONG)code);   // 交给调用方决定要不要记日志
        return false;
    }
    return true;
}

bool IsBlockedProcess(const std::wstring& name) {
    static const wchar_t* blocked[] = {
        L"system", L"smss.exe", L"csrss.exe", L"wininit.exe", L"winlogon.exe", L"services.exe",
        L"lsass.exe", L"svchost.exe", L"fontdrvhost.exe", L"dwm.exe", L"audiodg.exe",
        L"registry", L"memcompression", L"msmpeng.exe", L"securityhealthservice.exe",
        L"wmiprvse.exe", L"taskhostw.exe", L"runtimebroker.exe", L"searchui.exe",
        L"fkseewodaemon.exe", L"fkseewo.exe", L"1.exe", L"fkseewotool.exe",
    };
    for (const wchar_t* b : blocked) {
        if (_wcsicmp(name.c_str(), b) == 0) return true;
    }
    return false;
}

// 3.0.5：只认希沃那一族。口径与 power_gate.cpp 的 LooksSeewo 保持一致：
// 文件名含 "seewo"、且不是我们自己的 fkSeewo* 进程。
// 3.0.6 补：希沃的**关机执行体** `CoverShutdown.exe` 名字里没有 "seewo"
//   （装在 ...\Seewo\SeewoService\...\SeewoFreeze\ 下，导入 ExitWindowsEx，
//    strings 里是 "waiting for shutdown ..." / "ShutDownPc after second:"），
//   只按名字匹配会漏掉它，所以单独列出来。
bool LooksSeewoProcess(const std::wstring& name) {
    if (name.empty()) return false;
    std::wstring low = name;
    for (auto& ch : low) ch = (wchar_t)towlower(ch);
    if (low.rfind(L"fkseewo", 0) == 0) return false;
    if (low.find(L"seewo") != std::wstring::npos) return true;
    if (low == L"covershutdown.exe") return true;
    return false;
}

// 希沃进程漏注入 → 它若改用 API 直调关机就没人挡了（exec 那条路还有 shutdown.exe
// 的 IFEO 网关兜底）。所以失败也要隔一段时间重试，不能一次失败就拉黑。
bool IsRetryHost(const std::wstring& name) { return LooksSeewoProcess(name); }

// 3.0.5：注入范围收窄到「希沃进程族」。
//   3.0.1~3.0.4 为了抓任务栏关机，把 explorer / StartMenuExperienceHost / ShellExperienceHost
//   也一起注入，真机上炸过（explorer 反复崩溃 + 取消后黑屏）。现在目标改成希沃的
//   自动关机，那些 shell 宿主一个都不需要碰，稳定性直接回到基线。
bool IsInterestingProcess(const std::wstring& name, bool hasWindow) {
    (void)hasWindow;
    return LooksSeewoProcess(name);
}

std::map<DWORD, ULONGLONG> g_injected;   // pid -> 进程启动时刻（注入成功，防 PID 复用）
std::atomic<bool> g_seewoOk{false};      // 希沃进程注入成功过（自动关机的 API 入口靠它）
std::map<DWORD, ULONGLONG> g_failed;     // 注入失败记录（例如受保护进程，别每轮重试刷日志）

ULONGLONG ProcStart(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    FILETIME c, e, k, u;
    ULONGLONG t = 0;
    if (GetProcessTimes(h, &c, &e, &k, &u)) t = ((ULONGLONG)c.dwHighDateTime << 32) | c.dwLowDateTime;
    CloseHandle(h);
    return t;
}

void ScanAndInject() {
    // 3.0.6：**不再限制会话**。
    //   3.0.5 只注入 console session（session 1），而希沃真正发关机的
    //   `SeewoFreezeUpdateAssist.exe`（SeewoFreezeUpdateAssist 服务）跑在 **session 0**，
    //   它以 SYSTEM 身份直接调 `ExitWindowsEx`（dumpbin /imports 已确认），
    //   所以定时关机照样能关 —— 这就是现场"到点还是关机"的原因。
    //   现在的过滤条件只剩「是不是希沃家族」，session 0/1 都注入。
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        Logf(L"power: 诊断：CreateToolhelp32Snapshot 失败 %lu", (unsigned long)GetLastError());
        return;
    }
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    std::map<DWORD, ULONGLONG> alive;
    int total = 0, hits = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            ++total;
            DWORD pid = pe.th32ProcessID;
            if (pid <= 8 || pid == GetCurrentProcessId()) continue;
            std::wstring name = pe.szExeFile;
            if (IsBlockedProcess(name)) continue;
            if (!IsInterestingProcess(name, false)) continue;
            ++hits;

            ULONGLONG start = ProcStart(pid);
            if (!start) {
                // 诊断（3.0.6 临时）：session 0 的 daemon 打不开 session 1 的希沃进程时，
                // 这里会静默跳过，日志上看不出任何东西。限流记一条。
                static std::atomic<ULONGLONG> s_lastDiag{0};
                ULONGLONG now = GetTickCount64();
                ULONGLONG prev = s_lastDiag.load();
                if (now - prev > 20000 && s_lastDiag.compare_exchange_strong(prev, now)) {
                    DWORD sid2 = 0;
                    ProcessIdToSessionId(pid, &sid2);
                    Logf(L"power: 诊断：ProcStart 失败 %s pid=%lu sess=%lu err=%lu", name.c_str(),
                         (unsigned long)pid, (unsigned long)sid2, (unsigned long)GetLastError());
                }
                continue;
            }
            alive[pid] = start;
            const bool retryHost = IsRetryHost(name);
            if (retryHost) {
                auto ra = g_retryAt.find(pid);
                if (ra != g_retryAt.end() && GetTickCount64() - ra->second < 60000) continue;
            }
            auto it = g_injected.find(pid);
            if (it != g_injected.end() && it->second == start) continue;   // 已注入过
            auto ft = g_failed.find(pid);
            if (ft != g_failed.end() && ft->second == start && !IsRetryHost(name)) continue;

            bool x64 = TargetIs64(pid);
            if (InjectOne(pid, x64)) {
                g_injected[pid] = start;
                g_seewoOk.store(true);
                Logf(L"power: 已注入 pid=%lu %s（%s）", (unsigned long)pid, name.c_str(),
                     x64 ? L"x64" : L"x86");
            } else {
                g_failed[pid] = start;
                LONG code = g_lastInjectError.load();
                if (retryHost) {
                    g_retryAt[pid] = GetTickCount64();
                    Logf(L"power: ！注入 %s 失败（pid=%lu，注入器退出码=%ld，受保护/AppContainer）"
                         L"——这条入口暂时拦不住，60 秒后重试",
                         name.c_str(), (unsigned long)pid, code);
                } else {
                    Logf(L"power: 注入 pid=%lu %s 失败（注入器退出码=%ld），不再重试",
                         (unsigned long)pid, name.c_str(), code);
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    {
        // 只打印第一次扫描的覆盖率，之后不再刷（每 1.5 秒一条会把日志撑爆）
        static std::atomic<bool> s_firstScanDone{false};
        bool expected = false;
        if (s_firstScanDone.compare_exchange_strong(expected, true)) {
            Logf(L"power: 首次扫描 total=%d seewo=%d injected=%d", total, hits,
                 (int)g_injected.size());
        }
    }

    // 清掉已退出的 pid 记录
    for (auto it = g_injected.begin(); it != g_injected.end();) {
        if (alive.find(it->first) == alive.end()) it = g_injected.erase(it);
        else ++it;
    }
    for (auto it = g_retryAt.begin(); it != g_retryAt.end();) {
        if (ProcStart(it->first) == 0) it = g_retryAt.erase(it);
        else ++it;
    }
    for (auto it = g_failed.begin(); it != g_failed.end();) {
        if (alive.find(it->first) == alive.end() && ProcStart(it->first) == 0)
            it = g_failed.erase(it);
        else ++it;
    }
}

void InjectLoop() {
    while (g_run.load()) {
        ScanAndInject();
        for (int i = 0; i < 15 && g_run.load(); ++i) Sleep(100);
    }
}

// ---------------------------------------------------------------------------
// IFEO：shutdown.exe -> 网关
bool SetIfeo(bool install) {
    const wchar_t* sub = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution "
                         L"Options\\shutdown.exe";
    const wchar_t* sub32 = L"SOFTWARE\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File "
                           L"Execution Options\\shutdown.exe";
    bool ok = true;
    for (const wchar_t* path : {sub, sub32}) {
        if (install) {
            HKEY k = nullptr;
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, nullptr, 0, KEY_WRITE, nullptr, &k,
                                nullptr) != ERROR_SUCCESS) {
                ok = false;
                continue;
            }
            std::wstring val = L"\"" + g_gatePath + L"\"";
            if (RegSetValueExW(k, L"Debugger", 0, REG_SZ, (const BYTE*)val.c_str(),
                               (DWORD)((val.size() + 1) * sizeof(wchar_t))) != ERROR_SUCCESS)
                ok = false;
            RegCloseKey(k);
        } else {
            HKEY k = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ | KEY_WRITE, &k) ==
                ERROR_SUCCESS) {
                wchar_t cur[MAX_PATH * 2]{};
                DWORD cb = sizeof(cur), type = 0;
                if (RegQueryValueExW(k, L"Debugger", nullptr, &type, (BYTE*)cur, &cb) ==
                        ERROR_SUCCESS &&
                    wcsstr(cur, L"fkSeewoPowerGate")) {
                    RegDeleteValueW(k, L"Debugger");
                }
                RegCloseKey(k);
            }
        }
    }
    Logf(L"power: IFEO 网关 %s -> %s", install ? L"已安装" : L"已移除", g_gatePath.c_str());
    return ok;
}

} // namespace

// 有界等待：超时就把线程分离（进程马上要退，交给系统回收），
// 保证 PowerGuardStop 永远能走完，不会把「停止运行」拖死。
namespace {
void JoinWithTimeout(std::thread& t, DWORD ms, const wchar_t* name) {
    if (!t.joinable()) return;
    HANDLE h = (HANDLE)t.native_handle();
    if (h && WaitForSingleObject(h, ms) == WAIT_OBJECT_0) { t.join(); return; }
    Logf(L"power: %s 线程 %lums 内未退出，已分离", name, (unsigned long)ms);
    t.detach();
}
} // namespace

// ---------------------------------------------------------------------------
bool PowerGuardEnabled() { return g_started && g_cfg.powerGuard; }
bool PowerSessionGuardActive() { return g_started && g_cfg.powerGuard && g_cfg.powerGuardSession; }
bool PowerGuardSeewoInjected() { return g_seewoOk.load(); }
int  PowerGuardInjectedCount() { return (int)g_injected.size(); }

bool PowerGuardStart(const Config& cfg) {
    g_cfg = cfg;
    if (!cfg.powerGuard) {
        Logf(L"power: PowerGuard=0，关机拦截关闭");
        return false;
    }
    if (g_started) return true;

    if (!EnsureDir(PowerDir())) {
        Logf(L"power: 建不了工作目录 %s", PowerDir().c_str());
        return false;
    }
    EnableShutdownPrivileges();

    Embed hook32 = EmbedPowerHook(false), hook64 = EmbedPowerHook(true);
    Embed inj32 = EmbedInjector(false), inj64 = EmbedInjector(true);
    Embed gate = EmbedPowerGate();
    if (!hook32.ok() || !hook64.ok()) {
        Logf(L"power: 守护进程里没有内嵌关机拦截钩子（先跑 tools\\mkhook.ps1）");
        return false;
    }

    g_hookPath[0] = HashedName(L"fkSeewoPowerHook", hook32.data, hook32.size, L".dll");
    g_hookPath[1] = HashedName(L"fkSeewoPowerHook64", hook64.data, hook64.size, L".dll");
    if (!ReleaseOne(g_hookPath[0], hook32.data, hook32.size) ||
        !ReleaseOne(g_hookPath[1], hook64.data, hook64.size)) {
        Logf(L"power: 释放钩子 DLL 失败");
        return false;
    }
    if (inj32.ok()) {
        g_injectPath[0] = HashedName(L"fkSeewoInject", inj32.data, inj32.size, L".exe");
        ReleaseOne(g_injectPath[0], inj32.data, inj32.size);
    }
    if (inj64.ok()) {
        g_injectPath[1] = HashedName(L"fkSeewoInject64", inj64.data, inj64.size, L".exe");
        ReleaseOne(g_injectPath[1], inj64.data, inj64.size);
    }
    if (gate.ok()) {
        // 带内容哈希的文件名：升级时不会撞上「旧版网关进程还活着、文件被锁写不进去」，
        // 那会让 IFEO 继续指向旧网关（3.0.5 调试时踩过一次：新逻辑没生效，参数错位，
        // 真 shutdown 打印帮助并以 1 退出）。
        g_gatePath = HashedName(L"fkSeewoPowerGate", gate.data, gate.size, L".exe");
        if (!ReleaseOne(g_gatePath, gate.data, gate.size)) {
            Logf(L"power: 释放网关失败 %s（错误 %lu）", g_gatePath.c_str(),
                 (unsigned long)GetLastError());
        }
        // 顺手清掉旧版残留的固定名 / 旧哈希网关（除当前这个以外）
        WIN32_FIND_DATAW fd{};
        HANDLE find = FindFirstFileW((PowerDir() + L"\\fkSeewoPowerGate*.exe").c_str(), &fd);
        if (find != INVALID_HANDLE_VALUE) {
            do {
                std::wstring p = JoinPath(PowerDir(), fd.cFileName);
                if (_wcsicmp(p.c_str(), g_gatePath.c_str()) != 0) DeleteFileQuiet(p);
            } while (FindNextFileW(find, &fd));
            FindClose(find);
        }
    }

    // shutdown.exe 网关（短命进程靠它；注入抢不到）
    if (!g_gatePath.empty() && FileExists(g_gatePath)) {
        SetIfeo(true);
    } else {
        Logf(L"power: 没有内嵌网关，shutdown.exe 这条路不拦");
    }

    // 把「只拦希沃 / 全拦」的选择落到注册表，网关自己读（网关是独立短命进程，拿不到配置）
    {
        HKEY k = nullptr;
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\fkSeewo", 0, nullptr,
                            REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &k, nullptr) ==
            ERROR_SUCCESS) {
            DWORD all = cfg.powerGuardSeewoOnly ? 0 : 1;
            RegSetValueExW(k, L"PowerAll", 0, REG_DWORD, (const BYTE*)&all, sizeof(all));
            RegCloseKey(k);
        }
    }

    g_run.store(true);
    g_started = true;
    g_pipeLoop = std::thread(PipeLoop);
    g_injectLoop = std::thread(InjectLoop);
    if (cfg.powerGuardSession) {
        if (CurrentSessionId() == 0) {
            Logf(L"power: 守护进程在会话 0，会话层兜底不可见，已跳过"
                 L"（API 钩子与 shutdown.exe 网关仍然生效）");
        } else {
            g_wndLoop = std::thread(GuardWindowLoop);
        }
    }

    Logf(L"power: 已启动（只拦希沃=%d，session兜底=%d，超时=%ds，钩子=%s）",
         cfg.powerGuardSeewoOnly ? 1 : 0, cfg.powerGuardSession ? 1 : 0,
         cfg.powerGuardTimeoutSec, g_hookPath[1].c_str());
    return true;
}

void PowerGuardStop() {
    if (!g_started) return;
    g_started = false;
    g_run.store(false);
    g_allowOnce.store(false);

    // IFEO 必须先清：即使某个线程收尾卡住，也不能让 shutdown.exe 继续指向网关。
    if (!g_gatePath.empty()) SetIfeo(false);

    WakePipe();
    if (g_guardWnd) PostMessageW(g_guardWnd, WM_CLOSE, 0, 0);
    if (g_wndTid) PostThreadMessageW(g_wndTid, WM_QUIT, 0, 0);

    // 有界等待：3.0.5 用无界 join，只要有一个线程不退出，DoStop 就永远走不到下一步。
    JoinWithTimeout(g_pipeLoop, 2000, L"pipe");
    JoinWithTimeout(g_injectLoop, 2500, L"inject");
    JoinWithTimeout(g_wndLoop, 2000, L"session-guard");

    g_injected.clear();
    g_seewoOk.store(false);
    Logf(L"power: 已停止（IFEO 已清理）");
}

void PowerGuardSetTestAnswer(int answer) { g_testAnswer.store(answer); }

int PowerGuardTestPrompt() {
    EnableShutdownPrivileges();
    int r = ShowPrompt(L"fkSeewo 电源保护（自检）",
                       L"这是自检弹窗：选择动作只会返回选择结果，不会真的关机。",
                       {L"关机", L"重启", L"注销", L"取消"}, g_cfg.powerGuardTimeoutSec);
    Logf(L"power: 自检弹窗返回 %d", r);
    return r;
}

} // namespace fk
