// ui.cpp - 系统托盘 / 口令框 / 设置界面 / FkSeewo 闪现
//
// 托盘菜单（右键）：
//   设置...         → 口令（FkSeewo!!6767）→ 设置界面（保存后密文写回程序自身）
//   还原锁屏窗口 / 暂停自动压制 / 恢复自动压制 / 打开日志
//   停止运行并退出  → 口令 → 解除关键进程标记 → 写停止令牌 → 退出
#include "ui.h"
#include "protect.h"
#include "secret.h"
#include "power.h"

#include <shellapi.h>

#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <atomic>
#include <mutex>
#include <thread>
#include <string>
#include <vector>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")

namespace fk {
namespace {

constexpr UINT WM_TRAYMSG = WM_APP + 30;

enum : int {
    ID_SETTINGS = 40001,
    ID_RESTORE  = 40002,
    ID_LOG      = 40005,
    ID_STOP     = 40006,
    ID_CAST     = 40007,   // 托盘：希沃管家文字广播
    // 设置界面内部按钮（暂停/恢复只在口令闸门之后可用）
    ID_SET_PAUSE   = 50001,
    ID_SET_RESUME  = 50002,
    ID_SET_RESTORE = 50003,
    ID_SET_CAST    = 50004,
    // 文字广播界面内部按钮
    ID_CAST_NOW     = 51001,
    ID_CAST_STOP    = 51002,
    ID_CAST_RESTORE = 51003,
};

const wchar_t* kTrayClass  = L"fkSeewo.Tray";
const wchar_t* kPassClass  = L"fkSeewo.Pass";
const wchar_t* kSetClass   = L"fkSeewo.Settings";
const wchar_t* kCastClass  = L"fkSeewo.Cast";
const wchar_t* kFlashClass = L"fkSeewo.Flash";

HINSTANCE g_inst  = nullptr;
HWND      g_owner = nullptr;
HWND      g_tray  = nullptr;
UiHooks   g_hooks{};
Config    g_cfg;
HFONT     g_font  = nullptr;
UINT      g_taskbarCreated = 0;
bool      g_trayAdded = false;

// ---------------------------------------------------------------------------
// 模态状态：用一个线程内的状态栈，支持「设置」里再开「文字广播」这种嵌套模态
struct ModalState {
    HWND wnd  = nullptr;
    bool done = false;
    bool ok   = false;
};
thread_local ModalState* t_modal = nullptr;
std::mutex               g_modalMu;
std::vector<HWND>        g_modalWins;

HWND CurrentModalWnd() {
    if (t_modal && t_modal->wnd && IsWindow(t_modal->wnd)) return t_modal->wnd;
    return nullptr;
}

void ModalFinish(HWND h, bool ok) {
    if (t_modal) {
        t_modal->ok   = ok;
        t_modal->done = true;
    }
    DestroyWindow(h);
}

// ---------------------------------------------------------------------------
HFONT MakeFont(int px, bool bold) {
    return CreateFontW(-px, 0, 0, 0, bold ? FW_SEMIBOLD : FW_NORMAL, 0, 0, 0,
                       DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");
}

BOOL CALLBACK SetFontProc(HWND h, LPARAM lp) {
    SendMessageW(h, WM_SETFONT, (WPARAM)lp, TRUE);
    return TRUE;
}

std::wstring Txt(HWND h) {
    wchar_t buf[4096]{};
    GetWindowTextW(h, buf, _countof(buf));
    return Trim(buf);
}

bool Checked(HWND h) { return SendMessageW(h, BM_GETCHECK, 0, 0) == BST_CHECKED; }

HWND MkLabel(HWND p, const wchar_t* t, int x, int y, int w, int h) {
    HWND c = CreateWindowExW(0, L"STATIC", t, WS_CHILD | WS_VISIBLE, x, y, w, h,
                             p, nullptr, g_inst, nullptr);
    if (c) SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
    return c;
}

HWND MkEdit(HWND p, int x, int y, int w, int h, const std::wstring& v, DWORD extra = 0) {
    HWND c = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", v.c_str(),
                             WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | extra,
                             x, y, w, h, p, nullptr, g_inst, nullptr);
    if (c) SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
    return c;
}

HWND MkCheck(HWND p, const wchar_t* t, int x, int y, int w, int h, bool on) {
    HWND c = CreateWindowExW(0, L"BUTTON", t,
                             WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                             x, y, w, h, p, nullptr, g_inst, nullptr);
    if (c) {
        SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
        SendMessageW(c, BM_SETCHECK, on ? BST_CHECKED : BST_UNCHECKED, 0);
    }
    return c;
}

HWND MkButton(HWND p, const wchar_t* t, int x, int y, int w, int h, int id, bool def) {
    HWND c = CreateWindowExW(0, L"BUTTON", t,
                             WS_CHILD | WS_VISIBLE | WS_TABSTOP |
                             (def ? BS_DEFPUSHBUTTON : BS_PUSHBUTTON),
                             x, y, w, h, p, (HMENU)(INT_PTR)id, g_inst, nullptr);
    if (c) SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
    return c;
}

HWND MkCombo(HWND p, int x, int y, int w, int h, const wchar_t* const* items, int n, int sel) {
    HWND c = CreateWindowExW(WS_EX_CLIENTEDGE, L"COMBOBOX", L"",
                             WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
                             x, y, w, h, p, nullptr, g_inst, nullptr);
    if (!c) return nullptr;
    SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
    for (int i = 0; i < n; ++i) SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)items[i]);
    SendMessageW(c, CB_SETCURSEL, (WPARAM)(sel < 0 ? 0 : sel), 0);
    return c;
}

HWND MkRadio(HWND p, const wchar_t* t, int x, int y, int w, int h, bool on, bool groupStart) {
    DWORD style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTORADIOBUTTON;
    if (groupStart) style |= WS_GROUP;
    HWND c = CreateWindowExW(0, L"BUTTON", t, style, x, y, w, h, p, nullptr, g_inst, nullptr);
    if (c) {
        SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
        SendMessageW(c, BM_SETCHECK, on ? BST_CHECKED : BST_UNCHECKED, 0);
    }
    return c;
}

HWND MkGroupBox(HWND p, const wchar_t* t, int x, int y, int w, int h) {
    HWND c = CreateWindowExW(0, L"BUTTON", t, WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                             x, y, w, h, p, nullptr, g_inst, nullptr);
    if (c) SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
    return c;
}

void CenterWindow(HWND w, HWND owner) {
    RECT r{};
    GetWindowRect(w, &r);
    int ww = r.right - r.left, wh = r.bottom - r.top;
    RECT o{};
    bool haveOwner = owner && IsWindow(owner) && GetWindowRect(owner, &o) &&
                     (o.right - o.left) > 200;
    if (!haveOwner) {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &o, 0);
    }
    int x = o.left + ((o.right - o.left) - ww) / 2;
    int y = o.top + ((o.bottom - o.top) - wh) / 2;
    SetWindowPos(w, nullptr, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
}

HWND CreateModalWindow(const wchar_t* cls, const wchar_t* title, int cw, int ch, HWND owner) {
    RECT rc{0, 0, cw, ch};
    DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU;
    AdjustWindowRectEx(&rc, style, FALSE, WS_EX_DLGMODALFRAME);
    HWND w = CreateWindowExW(WS_EX_DLGMODALFRAME | WS_EX_TOPMOST, cls, title, style,
                             CW_USEDEFAULT, CW_USEDEFAULT,
                             rc.right - rc.left, rc.bottom - rc.top,
                             owner, nullptr, g_inst, nullptr);
    return w;
}

bool RunModal(HWND w, HWND owner, HWND focus) {
    ModalState  st;
    st.wnd = w;
    ModalState* prev = t_modal;
    t_modal = &st;
    {
        std::lock_guard<std::mutex> lk(g_modalMu);
        g_modalWins.push_back(w);
    }

    if (owner) EnableWindow(owner, FALSE);
    ShowWindow(w, SW_SHOW);
    SetForegroundWindow(w);
    if (focus && IsWindow(focus)) SetFocus(focus);

    MSG msg{};
    while (!st.done) {
        BOOL got = GetMessageW(&msg, nullptr, 0, 0);
        if (got == 0) {
            // 线程收到了 WM_QUIT：说明守护进程要退出了。重新投一次给外层循环，别把它吃掉。
            PostQuitMessage(0);
            break;
        }
        if (got == -1) break;
        if (msg.message == WM_KEYDOWN && (msg.wParam == VK_RETURN || msg.wParam == VK_ESCAPE)) {
            SendMessageW(w, WM_COMMAND, msg.wParam == VK_RETURN ? IDOK : IDCANCEL, 0);
            continue;
        }
        if (msg.message == WM_SYSKEYDOWN) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            continue;
        }
        if (!IsDialogMessageW(w, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (owner) {
        EnableWindow(owner, TRUE);
        SetForegroundWindow(owner);
    }
    {
        std::lock_guard<std::mutex> lk(g_modalMu);
        for (auto it = g_modalWins.begin(); it != g_modalWins.end(); ++it) {
            if (*it == w) { g_modalWins.erase(it); break; }
        }
    }
    t_modal = prev;
    return st.ok;
}

// ---------------------------------------------------------------------------
// 口令框
struct PassUi {
    HWND edit = nullptr;
    HWND err  = nullptr;
    int  attempts = 0;
};
PassUi g_pu;

LRESULT CALLBACK PassProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_CREATE:
        MkLabel(h, L"需要口令才能继续：", 18, 16, 320, 22);
        g_pu.edit = MkEdit(h, 18, 42, 324, 26, L"", ES_PASSWORD);
        SendMessageW(g_pu.edit, EM_SETLIMITTEXT, 64, 0);
        g_pu.err = MkLabel(h, L"", 18, 74, 324, 22);
        MkButton(h, L"确定", 180, 104, 76, 28, IDOK, true);
        MkButton(h, L"取消", 264, 104, 76, 28, IDCANCEL, false);
        SetFocus(g_pu.edit);
        return 0;

    case WM_COMMAND:
        if (LOWORD(wp) == IDOK) {
            wchar_t buf[128]{};
            GetWindowTextW(g_pu.edit, buf, _countof(buf));
            bool ok = ProtectPasswordOk(buf);
            SecureWipe(buf, sizeof(buf));
            if (ok) {
                ModalFinish(h, true);
            } else {
                ++g_pu.attempts;
                if (g_pu.attempts >= 5) {
                    SetWindowTextW(g_pu.err, L"口令错误次数过多");
                    ModalFinish(h, false);
                } else {
                    SetWindowTextW(g_pu.err, L"口令不正确");
                    SetWindowTextW(g_pu.edit, L"");
                    SetFocus(g_pu.edit);
                }
            }
            return 0;
        }
        if (LOWORD(wp) == IDCANCEL) {
            ModalFinish(h, false);
            return 0;
        }
        return 0;

    case WM_CLOSE:
        ModalFinish(h, false);
        return 0;

    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        SetBkMode(dc, TRANSPARENT);
        return (LRESULT)GetSysColorBrush(COLOR_BTNFACE);
    }
    }
    return DefWindowProcW(h, m, wp, lp);
}

bool PromptPassword(const wchar_t* what) {
    g_pu = PassUi{};   // 必须在 CreateWindow 之前清：WM_CREATE 里才会填句柄
    std::wstring title = std::wstring(L"fkSeewo - ") + what;
    HWND w = CreateModalWindow(kPassClass, title.c_str(), 360, 152, g_tray);
    if (!w) return false;
    CenterWindow(w, g_tray);
    bool ok = RunModal(w, g_tray, g_pu.edit);
    if (IsWindow(w)) DestroyWindow(w);
    return ok;
}

// ---------------------------------------------------------------------------
// 设置界面
struct SetUi {
    HWND autoEngage = nullptr, autoState = nullptr, suppressAll = nullptr;
    HWND fullscreen = nullptr;
    HWND coverage = nullptr, interval = nullptr, freezeAfter = nullptr, freeze = nullptr;
    HWND off = nullptr, cloak = nullptr, alpha = nullptr;
    HWND strip = nullptr, topmost = nullptr, resume = nullptr;
    HWND targets = nullptr, classes = nullptr, titles = nullptr;
    HWND exProc = nullptr, exCls = nullptr;
    HWND killProtect = nullptr, brandFlash = nullptr, tray = nullptr, verbose = nullptr;
    HWND powerGuard = nullptr, powerSession = nullptr, powerTimeout = nullptr;
};
SetUi g_su;

void ShowCastSettings();   // 设置界面里的「文字广播」二级对话框

void UpdateAutoState() {
    bool paused = g_hooks.isAutoPaused ? g_hooks.isAutoPaused() : false;
    if (g_su.autoState)
        SetWindowTextW(g_su.autoState, paused ? L"自动压制：已暂停" : L"自动压制：运行中");
}

void SettingsSave(HWND h) {
    Config c = g_cfg;
    c.autoEngage = Checked(g_su.autoEngage);
    c.suppressAll = Checked(g_su.suppressAll);
    c.targetFullscreenOnly = Checked(g_su.fullscreen);
    c.targetMinCoveragePct = _wtoi(Txt(g_su.coverage).c_str());
    c.fightIntervalMs = (DWORD)_wtoi(Txt(g_su.interval).c_str());
    c.freezeAfterStrikes = _wtoi(Txt(g_su.freezeAfter).c_str());
    c.freezeEnabled = Checked(g_su.freeze);
    c.offscreenAtStrikes = _wtoi(Txt(g_su.off).c_str());
    c.cloakAtStrikes = _wtoi(Txt(g_su.cloak).c_str());
    c.alphaAtStrikes = _wtoi(Txt(g_su.alpha).c_str());
    c.stripVisibleBit = Checked(g_su.strip);
    c.keepTopmostOff = Checked(g_su.topmost);
    c.resumeAutoSeconds = _wtoi(Txt(g_su.resume).c_str());
    c.targetProcesses = SplitList(Txt(g_su.targets));
    c.targetClasses = SplitList(Txt(g_su.classes));
    c.targetTitles = SplitList(Txt(g_su.titles));
    c.excludeProcesses = SplitList(Txt(g_su.exProc));
    c.excludeClasses = SplitList(Txt(g_su.exCls));
    c.killProtect = Checked(g_su.killProtect);
    c.brandFlash = Checked(g_su.brandFlash);
    c.trayIcon = Checked(g_su.tray);
    c.verbose = Checked(g_su.verbose);
    c.powerGuard = Checked(g_su.powerGuard);
    c.powerGuardSession = Checked(g_su.powerSession);
    c.powerGuardTimeoutSec = _wtoi(Txt(g_su.powerTimeout).c_str());
    ClampConfig(c);

    g_cfg = c;
    if (g_hooks.applyConfig) g_hooks.applyConfig(c);

    ModalFinish(h, true);
}

LRESULT CALLBACK SettingsProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_CREATE: {
        const Config& c = g_cfg;
        auto num = [](int v) { return std::to_wstring(v); };
        auto numl = [](unsigned long v) { return std::to_wstring(v); };

        int y = 10;
        g_su.autoEngage = MkCheck(h, L"锁屏窗口一出现就压制", 16, y, 240, 22, c.autoEngage);
        MkButton(h, L"暂停", 272, y - 2, 64, 26, ID_SET_PAUSE, false);
        MkButton(h, L"恢复", 342, y - 2, 64, 26, ID_SET_RESUME, false);
        MkButton(h, L"还原", 412, y - 2, 64, 26, ID_SET_RESTORE, false);
        y += 26;
        g_su.autoState = MkLabel(h, L"自动压制：", 16, y, 210, 22);
        g_su.suppressAll = MkCheck(h, L"同时压制所有全屏/置顶窗口（默认关）", 236, y - 2, 300, 22,
                                   c.suppressAll);
        UpdateAutoState();
        y += 28;

        g_su.fullscreen = MkCheck(h, L"定向窗口必须真的铺满屏幕（挡掉助手侧栏小窗）", 16, y, 500, 22,
                                  c.targetFullscreenOnly);
        y += 28;

        MkLabel(h, L"最小覆盖 %", 16, y + 3, 100, 22);
        g_su.coverage = MkEdit(h, 120, y, 64, 25, num(c.targetMinCoveragePct), ES_NUMBER);
        y += 28;
        MkLabel(h, L"压制间隔 ms", 16, y + 3, 100, 22);
        g_su.interval = MkEdit(h, 120, y, 64, 25, numl(c.fightIntervalMs), ES_NUMBER);
        y += 28;
        MkLabel(h, L"抢回次数→冻结", 16, y + 3, 106, 22);
        g_su.freezeAfter = MkEdit(h, 130, y, 64, 25, num(c.freezeAfterStrikes), ES_NUMBER);
        g_su.freeze = MkCheck(h, L"冻结进程（终极手段）", 300, y + 2, 220, 22, c.freezeEnabled);
        y += 28;
        MkLabel(h, L"起始次数：挪屏 / 斗篷 / 透明", 16, y + 3, 210, 22);
        g_su.off   = MkEdit(h, 236, y, 48, 25, num(c.offscreenAtStrikes), ES_NUMBER);
        g_su.cloak = MkEdit(h, 292, y, 48, 25, num(c.cloakAtStrikes), ES_NUMBER);
        g_su.alpha = MkEdit(h, 348, y, 48, 25, num(c.alphaAtStrikes), ES_NUMBER);
        y += 28;
        g_su.strip   = MkCheck(h, L"直接摘 WS_VISIBLE（绕开希沃钩子）", 16, y, 280, 22, c.stripVisibleBit);
        g_su.topmost = MkCheck(h, L"反复清置顶", 300, y, 200, 22, c.keepTopmostOff);
        y += 28;
        MkLabel(h, L"还原后暂停秒数", 16, y + 3, 120, 22);
        g_su.resume = MkEdit(h, 140, y, 64, 25, num(c.resumeAutoSeconds), ES_NUMBER);
        y += 30;

        MkLabel(h, L"定向进程（; 分隔，默认 seewoserviceassistant.exe）", 16, y, 500, 22);
        g_su.targets = MkEdit(h, 16, y + 22, 508, 26, JoinList(c.targetProcesses));
        y += 52;
        MkLabel(h, L"定向类名（空 = 不限）", 16, y, 500, 22);
        g_su.classes = MkEdit(h, 16, y + 22, 508, 26, JoinList(c.targetClasses));
        y += 52;
        MkLabel(h, L"定向标题（空 = 不限）", 16, y, 500, 22);
        g_su.titles = MkEdit(h, 16, y + 22, 508, 26, JoinList(c.targetTitles));
        y += 52;
        MkLabel(h, L"排除进程（; 分隔）", 16, y, 500, 22);
        g_su.exProc = MkEdit(h, 16, y + 22, 508, 26, JoinList(c.excludeProcesses));
        y += 52;
        MkLabel(h, L"排除类名（; 分隔）", 16, y, 500, 22);
        g_su.exCls = MkEdit(h, 16, y + 22, 508, 26, JoinList(c.excludeClasses));
        y += 52;

        g_su.killProtect = MkCheck(h, L"结束进程 → 系统蓝屏（唯一安全出口：--stop 口令 / 托盘停止）",
                                   16, y, 500, 22, c.killProtect);
        y += 26;
        g_su.brandFlash = MkCheck(h, L"每次首次压下锁屏时闪现 FkSeewo（黑色，3 秒）", 16, y, 500, 22,
                                  c.brandFlash);
        y += 26;
        g_su.tray = MkCheck(h, L"显示系统托盘图标", 16, y, 240, 22, c.trayIcon);
        g_su.verbose = MkCheck(h, L"详细日志", 300, y, 200, 22, c.verbose);
        y += 28;
        g_su.powerGuard = MkCheck(h, L"拦截希沃自动关机（学校定时关机，默认开，重启用生效）", 16, y, 340,
                                  22, c.powerGuard);
        g_su.powerSession = MkCheck(h, L"会话层兜底（不建议：会盖住弹窗）", 360, y, 250, 22,
                                    c.powerGuardSession);
        y += 28;
        MkLabel(h, L"询问超时秒（0 = 一直等）", 16, y + 3, 170, 22);
        g_su.powerTimeout = MkEdit(h, 190, y, 64, 25, num(c.powerGuardTimeoutSec), ES_NUMBER);

        MkButton(h, L"文字广播...", 16, y + 40, 140, 30, ID_SET_CAST, false);
        MkButton(h, L"保存", 330, y + 40, 90, 30, IDOK, true);
        MkButton(h, L"取消", 430, y + 40, 90, 30, IDCANCEL, false);
        return 0;
    }

    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDOK:
            SettingsSave(h);
            return 0;
        case ID_SET_CAST:
            ShowCastSettings();
            return 0;
        case IDCANCEL:
            ModalFinish(h, false);
            return 0;
        case ID_SET_PAUSE:
            if (g_hooks.onPause) g_hooks.onPause();
            UpdateAutoState();
            return 0;
        case ID_SET_RESUME:
            if (g_hooks.onResume) g_hooks.onResume();
            UpdateAutoState();
            return 0;
        case ID_SET_RESTORE:
            if (g_hooks.onRestore) g_hooks.onRestore();
            Sleep(200);   // 让 watch 线程跑完 DoRestore，再刷新状态
            UpdateAutoState();
            return 0;
        }
        return 0;

    case WM_CLOSE:
        ModalFinish(h, false);
        return 0;

    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        SetBkMode(dc, TRANSPARENT);
        return (LRESULT)GetSysColorBrush(COLOR_BTNFACE);
    }
    }
    return DefWindowProcW(h, m, wp, lp);
}

// ---------------------------------------------------------------------------
// 希沃管家「文字广播」界面（设置 → 文字广播 / 托盘 → 文字广播）
struct CastUi {
    HWND enable = nullptr, type = nullptr, title = nullptr, text = nullptr;
    HWND color = nullptr, seconds = nullptr;
    HWND modeAt = nullptr, at = nullptr, modeInterval = nullptr, interval = nullptr;
    HWND repeatAlways = nullptr, repeatCount = nullptr, maxCount = nullptr;
    HWND status = nullptr;
};
CastUi g_cu;

void UpdateCastStatusText() {
    if (!g_cu.status || !IsWindow(g_cu.status)) return;
    std::wstring s;
    if (g_hooks.castStatus) g_hooks.castStatus(s);
    if (s.empty()) s = L"任务状态：未知";
    else s = L"任务状态：" + s;
    SetWindowTextW(g_cu.status, s.c_str());
}

// 把界面上的值写回配置并交给守护进程（保存 + 立即生效）
void CastSave(HWND h, bool closeAfter) {
    Config c = g_cfg;
    c.castEnabled = Checked(g_cu.enable);
    int sel = (int)SendMessageW(g_cu.type, CB_GETCURSEL, 0, 0);
    c.castType = (sel >= 0 && sel <= 3) ? sel : 0;
    c.castTitle = Txt(g_cu.title);
    c.castText = Txt(g_cu.text);
    c.castColor = Txt(g_cu.color);
    c.castSeconds = _wtoi(Txt(g_cu.seconds).c_str());
    c.castMode = Checked(g_cu.modeAt) ? 0 : 1;
    c.castAt = Txt(g_cu.at);
    c.castIntervalMin = _wtoi(Txt(g_cu.interval).c_str());
    c.castRepeat = Checked(g_cu.repeatAlways) ? 0 : 1;
    c.castMaxCount = _wtoi(Txt(g_cu.maxCount).c_str());
    ClampConfig(c);

    // 把规格化后的值回填界面，用户看得见实际生效的是哪一档
    SendMessageW(g_cu.type, CB_SETCURSEL, (WPARAM)c.castType, 0);
    SetWindowTextW(g_cu.color, c.castColor.c_str());
    wchar_t buf[32]{};
    _snwprintf_s(buf, _countof(buf), _TRUNCATE, L"%d", c.castSeconds);
    SetWindowTextW(g_cu.seconds, buf);
    _snwprintf_s(buf, _countof(buf), _TRUNCATE, L"%d", c.castIntervalMin);
    SetWindowTextW(g_cu.interval, buf);
    _snwprintf_s(buf, _countof(buf), _TRUNCATE, L"%d", c.castMaxCount);
    SetWindowTextW(g_cu.maxCount, buf);
    SetWindowTextW(g_cu.at, c.castAt.c_str());
    SetWindowTextW(g_cu.title, c.castTitle.c_str());
    SetWindowTextW(g_cu.text, c.castText.c_str());

    g_cfg = c;
    if (g_hooks.applyConfig) g_hooks.applyConfig(c);
    if (closeAfter) ModalFinish(h, true);
    else UpdateCastStatusText();
}

LRESULT CALLBACK CastProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_CREATE: {
        const Config& c = g_cfg;
        auto num = [](int v) { return std::to_wstring(v); };

        g_cu.enable = MkCheck(h, L"启用广播任务（保存后按下面的计划自动广播）", 16, 12, 520, 22,
                              c.castEnabled);

        MkLabel(h, L"广播类型", 16, 47, 80, 22);
        static const wchar_t* kTypes[] = {
            L"顶部滚动字幕（messageType 1002）",
            L"全屏消息弹窗（/popupNotice）",
            L"右下常驻通知（/residentNotice）",
            L"全屏喊话（messageType 1202）",
        };
        g_cu.type = MkCombo(h, 100, 43, 436, 220, kTypes, 4, c.castType);

        MkLabel(h, L"标题", 16, 79, 80, 22);
        g_cu.title = MkEdit(h, 100, 75, 436, 25, c.castTitle);

        MkLabel(h, L"正文", 16, 111, 80, 22);
        g_cu.text = MkEdit(h, 100, 107, 436, 56, c.castText, ES_MULTILINE | WS_VSCROLL);

        MkLabel(h, L"颜色", 16, 175, 40, 22);
        g_cu.color = MkEdit(h, 60, 171, 86, 25, c.castColor);
        MkLabel(h, L"展示秒数", 170, 175, 76, 22);
        g_cu.seconds = MkEdit(h, 250, 171, 60, 25, num(c.castSeconds), ES_NUMBER);

        MkGroupBox(h, L"广播时间", 12, 204, 528, 96);
        g_cu.modeAt = MkRadio(h, L"按日期时刻", 28, 226, 110, 22, c.castMode == 0, true);
        g_cu.at = MkEdit(h, 146, 224, 200, 25, c.castAt);
        MkLabel(h, L"YYYY-MM-DD HH:MM", 354, 228, 180, 22);
        g_cu.modeInterval = MkRadio(h, L"按间隔分钟", 28, 258, 110, 22, c.castMode == 1, false);
        g_cu.interval = MkEdit(h, 146, 256, 60, 25, num(c.castIntervalMin), ES_NUMBER);
        MkLabel(h, L"分钟一次（保存后先播一次）", 214, 260, 300, 22);

        MkGroupBox(h, L"广播频率", 12, 304, 528, 60);
        g_cu.repeatAlways = MkRadio(h, L"一直广播", 28, 326, 100, 22, c.castRepeat == 0, true);
        g_cu.repeatCount = MkRadio(h, L"指定次数", 150, 326, 100, 22, c.castRepeat == 1, false);
        g_cu.maxCount = MkEdit(h, 254, 324, 54, 25, num(c.castMaxCount), ES_NUMBER);
        MkLabel(h, L"次后销毁任务（每次播完自动还原）", 314, 328, 226, 22);

        g_cu.status = MkLabel(h, L"任务状态：", 16, 374, 528, 22);

        MkButton(h, L"立即广播一次", 16, 400, 130, 30, ID_CAST_NOW, false);
        MkButton(h, L"停止并销毁任务", 156, 400, 130, 30, ID_CAST_STOP, false);
        MkButton(h, L"还原广播环境", 296, 400, 130, 30, ID_CAST_RESTORE, false);
        MkButton(h, L"保存", 300, 442, 110, 32, IDOK, true);
        MkButton(h, L"取消", 420, 442, 110, 32, IDCANCEL, false);

        SetTimer(h, 1, 500, nullptr);
        UpdateCastStatusText();
        return 0;
    }

    case WM_TIMER:
        UpdateCastStatusText();
        return 0;

    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDOK:
            CastSave(h, true);
            return 0;
        case IDCANCEL:
            KillTimer(h, 1);
            ModalFinish(h, false);
            return 0;
        case ID_CAST_NOW:
            CastSave(h, false);
            if (g_hooks.onCastNow) g_hooks.onCastNow();
            SetWindowTextW(g_cu.status, L"任务状态：正在准备广播（管家会被重启，约 3~6 秒）…");
            return 0;
        case ID_CAST_STOP:
            g_cfg.castEnabled = false;
            SendMessageW(g_cu.enable, BM_SETCHECK, BST_UNCHECKED, 0);
            if (g_hooks.onCastStop) g_hooks.onCastStop();
            UpdateCastStatusText();
            return 0;
        case ID_CAST_RESTORE:
            if (g_hooks.onCastRestore) g_hooks.onCastRestore();
            MessageBoxW(h, L"已请求还原：伪配置会被恢复、管家重启回正常通道。\n详情见 guard.log 的 cast: 行。",
                        L"fkSeewo 文字广播", MB_ICONINFORMATION | MB_OK);
            UpdateCastStatusText();
            return 0;
        }
        return 0;

    case WM_CLOSE:
        KillTimer(h, 1);
        ModalFinish(h, false);
        return 0;

    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        SetBkMode(dc, TRANSPARENT);
        return (LRESULT)GetSysColorBrush(COLOR_BTNFACE);
    }
    }
    return DefWindowProcW(h, m, wp, lp);
}

void ShowCastSettings() {
    g_cu = CastUi{};
    HWND owner = CurrentModalWnd();
    if (!owner) owner = g_tray;
    HWND w = CreateModalWindow(kCastClass, L"fkSeewo - 希沃管家文字广播", 560, 500, owner);
    if (!w) return;
    CenterWindow(w, owner);
    RunModal(w, owner, g_cu.enable);
    if (IsWindow(w)) DestroyWindow(w);
}

void ShowSettings() {
    g_su = SetUi{};   // 必须在 CreateWindow 之前清：WM_CREATE 里才会填句柄
    HWND w = CreateModalWindow(kSetClass, L"fkSeewo 设置", 540, 740, g_tray);
    if (!w) return;
    CenterWindow(w, g_tray);
    bool saved = RunModal(w, g_tray, g_su.autoEngage);
    if (IsWindow(w)) DestroyWindow(w);
    if (saved)
        MessageBoxW(nullptr, L"设置已保存（口令密钥加密，写进程序自身的隐藏数据流）。",
                    L"fkSeewo", MB_ICONINFORMATION | MB_OK | MB_TOPMOST);
}

// ---------------------------------------------------------------------------
// 托盘
bool AddTrayIcon() {
    if (!g_tray || !g_cfg.trayIcon) return false;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd   = g_tray;
    nid.uID    = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAYMSG;
    nid.hIcon = LoadIconW(nullptr, IDI_SHIELD);
    if (!nid.hIcon) nid.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wcscpy_s(nid.szTip, L"fkSeewo 锁屏压制中（右键设置 / 停止）");
    g_trayAdded = Shell_NotifyIconW(NIM_ADD, &nid) != FALSE;
    if (!g_trayAdded) {
        nid.uFlags = NIF_MESSAGE | NIF_TIP;
        g_trayAdded = Shell_NotifyIconW(NIM_ADD, &nid) != FALSE;
    }
    return g_trayAdded;
}

void RemoveTrayIcon() {
    if (!g_tray || !g_trayAdded) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd   = g_tray;
    nid.uID    = 1;
    Shell_NotifyIconW(NIM_DELETE, &nid);
    g_trayAdded = false;
}

void ShowLog() {
    std::wstring log = JoinPath(DataDir(), L"guard.log");
    if (!FileExists(log)) {
        MessageBoxW(nullptr, L"还没有日志。", L"fkSeewo", MB_ICONINFORMATION | MB_OK);
        return;
    }
    ShellExecuteW(nullptr, L"open", L"notepad.exe", (L"\"" + log + L"\"").c_str(),
                  nullptr, SW_SHOWNORMAL);
}

void HandleMenuItem(int id) {
    switch (id) {
    case ID_SETTINGS:
        if (PromptPassword(L"设置")) ShowSettings();
        break;
    case ID_CAST:
        if (PromptPassword(L"文字广播")) ShowCastSettings();
        break;
    case ID_LOG:
        ShowLog();
        break;
    case ID_STOP:
        if (PromptPassword(L"停止运行")) {
            if (g_hooks.onStop) g_hooks.onStop();
        }
        break;
    default:
        break;
    }
}

void ShowTrayMenu() {
    HMENU m = CreatePopupMenu();
    if (!m) return;
    AppendMenuW(m, MF_STRING, ID_SETTINGS, L"设置(&S)...");
    AppendMenuW(m, MF_STRING, ID_CAST, L"希沃管家文字广播(&B)...");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING, ID_LOG, L"打开日志(&L)");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING, ID_STOP, L"停止运行并退出(&Q)");

    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(g_tray);
    int cmd = (int)TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                                  pt.x, pt.y, 0, g_tray, nullptr);
    DestroyMenu(m);
    PostMessageW(g_tray, WM_NULL, 0, 0);
    if (cmd) HandleMenuItem(cmd);
}

LRESULT CALLBACK TrayProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    if (g_taskbarCreated && m == g_taskbarCreated) {
        g_trayAdded = false;
        AddTrayIcon();
        return 0;
    }
    switch (m) {
    case WM_TRAYMSG:
        if (LOWORD(lp) == WM_RBUTTONUP || LOWORD(lp) == WM_CONTEXTMENU) ShowTrayMenu();
        else if (LOWORD(lp) == WM_LBUTTONDBLCLK) HandleMenuItem(ID_SETTINGS);
        return 0;
    case WM_COMMAND:
        // 菜单命令也可以直接投递（自动化/排障用）；口令闸门仍在 HandleMenuItem 里
        if (HIWORD(wp) == 0) HandleMenuItem(LOWORD(wp));
        return 0;
    case WM_APP + 31:   // 自检：直接在 UI 线程打开设置界面（跳过口令框）
        ShowSettings();
        return 0;
    case WM_APP + 32:   // 自检：直接在 UI 线程打开文字广播界面
        ShowCastSettings();
        return 0;
    case WM_APP + 33:   // 停止运行：先给反馈（气泡 + 移除图标），再去收尾
        if (g_trayAdded) {
            NOTIFYICONDATAW nid{};
            nid.cbSize = sizeof(nid);
            nid.hWnd   = g_tray;
            nid.uID    = 1;
            nid.uFlags = NIF_INFO;
            wcscpy_s(nid.szInfoTitle, L"fkSeewo");
            wcscpy_s(nid.szInfo, L"正在停止运行…");
            nid.dwInfoFlags = NIIF_INFO;
            Shell_NotifyIconW(NIM_MODIFY, &nid);
            RemoveTrayIcon();
        }
        return 0;
    case WM_QUERYENDSESSION:
        // 注销/关机不是「被结束进程」：先解除关键进程标记。
        // 但电源守护接管时不能在这里 DoStop —— 它只是"询问"，用户可能拒绝；
        // 真正的拦截/放行由 PowerGuard 的兜底窗口（返回 FALSE/TRUE）决定。
        if (!PowerSessionGuardActive() && g_hooks.onSessionEnd) g_hooks.onSessionEnd();
        return TRUE;
    case WM_ENDSESSION:
        if (wp && g_hooks.onSessionEnd) g_hooks.onSessionEnd();
        return 0;
    case WM_CLOSE:
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

// ---------------------------------------------------------------------------
// 首次压下锁屏时闪 "FkSeewo"
LRESULT CALLBACK FlashProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    return DefWindowProcW(h, m, wp, lp);
}

} // namespace

// ---------------------------------------------------------------------------
bool UiStart(HINSTANCE inst, HWND owner, const UiHooks& hooks, const Config& cfg) {
    g_inst  = inst ? inst : GetModuleHandleW(nullptr);
    g_owner = owner;
    g_hooks = hooks;
    g_cfg   = cfg;
    g_font  = MakeFont(14, false);
    if (!g_font) g_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

    WNDCLASSEXW wc{};
    wc.cbSize        = sizeof(wc);
    wc.hInstance     = g_inst;
    wc.hCursor       = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);

    wc.lpfnWndProc   = TrayProc;
    wc.lpszClassName = kTrayClass;
    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;

    wc.lpfnWndProc   = PassProc;
    wc.lpszClassName = kPassClass;
    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;

    wc.lpfnWndProc   = SettingsProc;
    wc.lpszClassName = kSetClass;
    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;

    wc.lpfnWndProc   = CastProc;
    wc.lpszClassName = kCastClass;
    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;

    wc.lpfnWndProc   = FlashProc;
    wc.lpszClassName = kFlashClass;
    wc.hbrBackground = nullptr;
    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;

    g_taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");

    g_tray = CreateWindowExW(WS_EX_TOOLWINDOW, kTrayClass, L"fkSeewo tray", WS_POPUP,
                             0, 0, 0, 0, nullptr, nullptr, g_inst, nullptr);
    if (!g_tray) return false;

    AddTrayIcon();
    return true;
}

void UiStop() {
    RemoveTrayIcon();
    if (g_tray && IsWindow(g_tray)) DestroyWindow(g_tray);
    g_tray = nullptr;
    if (g_font) {
        DeleteObject(g_font);
        g_font = nullptr;
    }
}

void UiAbortModals() {
    std::vector<HWND> wins;
    {
        std::lock_guard<std::mutex> lk(g_modalMu);
        wins = g_modalWins;
    }
    for (HWND w : wins) {
        if (w && IsWindow(w)) PostMessageW(w, WM_CLOSE, 0, 0);
    }
}

void UiNotifyStopping() {
    if (!g_tray || !IsWindow(g_tray)) return;
    PostMessageW(g_tray, WM_APP + 33, 0, 0);
}

void UiRefreshConfig(const Config& cfg) {
    bool was = g_cfg.trayIcon;
    g_cfg = cfg;
    if (cfg.trayIcon && !was) AddTrayIcon();
    if (!cfg.trayIcon && was) RemoveTrayIcon();
}

bool UiSelfCheckDialog(const std::wstring& pw, std::wstring& why) {
    if (!g_tray || !IsWindow(g_tray)) { why = L"托盘窗口不存在（UiStart 未成功）"; return false; }

    HWND dlg = CreateModalWindow(kPassClass, L"fkSeewo - 自检", 360, 152, g_tray);
    if (!dlg) { why = L"口令框创建失败"; return false; }
    HWND edit = FindWindowExW(dlg, nullptr, L"EDIT", nullptr);
    HWND ok   = FindWindowExW(dlg, nullptr, L"BUTTON", L"确定");
    if (!edit || !ok) { DestroyWindow(dlg); why = L"口令框控件缺失"; return false; }

    SetWindowTextW(edit, pw.c_str());
    SendMessageW(ok, BM_CLICK, 0, 0);      // 口令通过会自己 DestroyWindow

    bool passOk = !IsWindow(dlg);
    if (IsWindow(dlg)) DestroyWindow(dlg);
    if (!passOk) { why = L"口令被拒绝"; return false; }

    std::atomic<int> found{0};
    std::thread watcher([&found]() {
        for (int i = 0; i < 60; ++i) {
            Sleep(100);
            HWND s = FindWindowW(kSetClass, nullptr);
            if (s) { found.store(1); PostMessageW(s, WM_CLOSE, 0, 0); return; }
        }
    });
    ShowSettings();                        // 阻塞到 watcher 关掉设置窗口
    watcher.join();

    if (found.load() == 1) return true;
    why = L"设置界面没有出现";
    return false;
}
bool UiButtonTestDrive(const std::wstring& pw, std::wstring& report) {
    auto add = [&report](const wchar_t* fmt, ...) {
        wchar_t buf[1024]{};
        va_list ap;
        va_start(ap, fmt);
        _vsnwprintf_s(buf, _countof(buf), _TRUNCATE, fmt, ap);
        va_end(ap);
        report += buf;
        report += L"\r\n";
    };

    auto waitClass = [](const wchar_t* cls, DWORD ms) -> HWND {
        ULONGLONG end = GetTickCount64() + ms;
        while (GetTickCount64() < end) {
            HWND h = FindWindowW(cls, nullptr);
            if (h) return h;
            Sleep(80);
        }
        return nullptr;
    };

    auto buttonByText = [](HWND parent, const wchar_t* text) -> HWND {
        HWND c = nullptr;
        while ((c = FindWindowExW(parent, c, L"BUTTON", nullptr)) != nullptr) {
            wchar_t buf[256]{};
            GetWindowTextW(c, buf, _countof(buf));
            if (wcscmp(buf, text) == 0) return c;
        }
        return nullptr;
    };

    auto click = [&buttonByText](HWND parent, const wchar_t* text, bool async) {
        HWND b = buttonByText(parent, text);
        if (!b) return false;
        if (async) PostMessageW(b, BM_CLICK, 0, 0);
        else SendMessageW(b, BM_CLICK, 0, 0);
        return true;
    };

    auto staticText = [](HWND parent, const wchar_t* prefix) -> std::wstring {
        HWND c = nullptr;
        size_t n = wcslen(prefix);
        while ((c = FindWindowExW(parent, c, L"STATIC", nullptr)) != nullptr) {
            wchar_t buf[512]{};
            GetWindowTextW(c, buf, _countof(buf));
            if (wcsncmp(buf, prefix, n) == 0) return buf;
        }
        return L"";
    };

    auto fillPassword = [&waitClass, &pw]() {
        HWND dlg = waitClass(kPassClass, 5000);
        if (!dlg) return false;
        HWND edit = FindWindowExW(dlg, nullptr, L"EDIT", nullptr);
        HWND ok = FindWindowExW(dlg, nullptr, L"BUTTON", L"确定");
        if (!edit || !ok) return false;
        SetWindowTextW(edit, pw.c_str());
        SendMessageW(ok, BM_CLICK, 0, 0);
        return true;
    };

    auto closeMsgBox = [](DWORD ms) {
        ULONGLONG end = GetTickCount64() + ms;
        while (GetTickCount64() < end) {
            HWND mb = FindWindowW(L"#32770", nullptr);
            if (mb) {
                PostMessageW(mb, WM_COMMAND, IDOK, 0);
                PostMessageW(mb, WM_CLOSE, 0, 0);
                return true;
            }
            Sleep(80);
        }
        return false;
    };

    HWND tray = waitClass(kTrayClass, 5000);
    if (!tray) {
        add(L"[tray] 托盘窗口 缺失");
        return false;
    }
    add(L"[tray] 托盘窗口 OK");

    // 1) 打开设置（口令闸门由 --ui-selfcheck 单独覆盖；这里直接进 UI 线程）
    PostMessageW(tray, WM_APP + 31, 0, 0);
    HWND set = waitClass(kSetClass, 8000);
    add(L"[设置] 界面出现 %s", set ? L"OK" : L"FAIL");
    if (!set) return false;

    // 2) 暂停 / 恢复 / 还原
    add(L"[设置] 暂停按钮 %s", click(set, L"暂停", false) ? L"OK" : L"FAIL");
    Sleep(300);
    add(L"[设置] 暂停后 %s", staticText(set, L"自动压制：").c_str());
    add(L"[设置] 恢复按钮 %s", click(set, L"恢复", false) ? L"OK" : L"FAIL");
    Sleep(300);
    add(L"[设置] 恢复后 %s", staticText(set, L"自动压制：").c_str());
    add(L"[设置] 还原按钮 %s", click(set, L"还原", false) ? L"OK" : L"FAIL");
    Sleep(300);

    // 3) 文字广播界面（嵌套模态）
    add(L"[设置] 文字广播入口 %s", click(set, L"文字广播...", true) ? L"OK" : L"FAIL");
    HWND cast = waitClass(kCastClass, 8000);
    add(L"[广播] 界面出现 %s", cast ? L"OK" : L"FAIL");
    if (cast) {
        add(L"[广播] 初始状态 %s", staticText(cast, L"任务状态：").c_str());
        // 单选按钮分组回归：点「按间隔分钟」后「按日期时刻」必须自动取消
        HWND rAt = buttonByText(cast, L"按日期时刻");
        HWND rInt = buttonByText(cast, L"按间隔分钟");
        auto chk = [](HWND r) { return r ? (int)SendMessageW(r, BM_GETCHECK, 0, 0) : -1; };
        add(L"[广播] 单选初始 日期=%d 间隔=%d", chk(rAt), chk(rInt));
        add(L"[广播] 点按间隔分钟 %s", click(cast, L"按间隔分钟", false) ? L"OK" : L"FAIL");
        Sleep(200);
        add(L"[广播] 点击后 日期=%d 间隔=%d", chk(rAt), chk(rInt));
        add(L"[广播] 点回按日期时刻 %s", click(cast, L"按日期时刻", false) ? L"OK" : L"FAIL");
        Sleep(200);
        add(L"[广播] 回点后 日期=%d 间隔=%d", chk(rAt), chk(rInt));
        add(L"[广播] 立即广播一次 %s", click(cast, L"立即广播一次", true) ? L"OK" : L"FAIL");
        Sleep(7000);
        add(L"[广播] 广播后状态 %s", staticText(cast, L"任务状态：").c_str());
        add(L"[广播] 停止并销毁 %s", click(cast, L"停止并销毁任务", true) ? L"OK" : L"FAIL");
        Sleep(500);
        add(L"[广播] 还原广播环境 %s", click(cast, L"还原广播环境", true) ? L"OK" : L"FAIL");
        Sleep(800);
        add(L"[广播] 关闭提示框 %s", closeMsgBox(3000) ? L"OK" : L"(无)");
        add(L"[广播] 取消（关闭） %s", click(cast, L"取消", true) ? L"OK" : L"FAIL");
        Sleep(600);
        add(L"[广播] 界面已关闭 %s", IsWindow(cast) ? L"FAIL(仍在)" : L"OK");
    }

    // 4) 设置保存
    add(L"[设置] 保存 %s", click(set, L"保存", true) ? L"OK" : L"FAIL");
    Sleep(800);
    add(L"[设置] 关闭保存提示 %s", closeMsgBox(4000) ? L"OK" : L"(无)");
    Sleep(400);
    add(L"[设置] 界面已关闭 %s", IsWindow(set) ? L"FAIL(仍在)" : L"OK");

    // 5) 托盘 → 文字广播（同样直接进 UI 线程）
    PostMessageW(tray, WM_APP + 32, 0, 0);
    HWND cast2 = waitClass(kCastClass, 8000);
    add(L"[托盘] 广播界面出现 %s", cast2 ? L"OK" : L"FAIL");
    if (cast2) {
        add(L"[托盘] 取消 %s", click(cast2, L"取消", true) ? L"OK" : L"FAIL");
        Sleep(500);
        add(L"[托盘] 界面已关闭 %s", IsWindow(cast2) ? L"FAIL" : L"OK");
    }

    add(L"DONE");
    return true;
}

void UiFlashBrand(int ms) {
    if (ms <= 0) ms = 100;
    if (ms > 3000) ms = 3000;

    const int w = 460, h = 150;
    int x = (GetSystemMetrics(SM_CXSCREEN) - w) / 2;
    int y = (GetSystemMetrics(SM_CYSCREEN) - h) / 2 - 140;

    HDC screen = GetDC(nullptr);
    if (!screen) return;
    HDC mem = CreateCompatibleDC(screen);
    if (!mem) { ReleaseDC(nullptr, screen); return; }

    BITMAPINFO bi{};
    bi.bmiHeader.biSize        = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth       = w;
    bi.bmiHeader.biHeight      = -h;
    bi.bmiHeader.biPlanes      = 1;
    bi.bmiHeader.biBitCount    = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    HBITMAP bmp = CreateDIBSection(mem, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!bmp || !bits) {
        DeleteDC(mem);
        ReleaseDC(nullptr, screen);
        return;
    }
    HGDIOBJ oldBmp = SelectObject(mem, bmp);
    memset(bits, 0, (size_t)w * h * 4);

    SetBkMode(mem, TRANSPARENT);
    SetTextColor(mem, RGB(255, 255, 255));   // 白字只当遮罩：取完抗锯齿 alpha 再涂黑
    HFONT font = CreateFontW(-62, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET,
                             OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY,
                             DEFAULT_PITCH, L"Segoe UI");
    HGDIOBJ oldFont = SelectObject(mem, font ? (HGDIOBJ)font : GetStockObject(DEFAULT_GUI_FONT));
    RECT rc{0, 0, w, h};
    DrawTextW(mem, L"FkSeewo", -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    // 黑字：RGB 固定 0（预乘 alpha 下黑就是 0），alpha 取白字遮罩的覆盖度，
    // 这样 ClearType 的抗锯齿边缘还在，只是字从白变成纯黑。
    auto* px = reinterpret_cast<unsigned char*>(bits);
    for (int i = 0; i < w * h; ++i) {
        unsigned char b = px[i * 4 + 0];
        unsigned char g = px[i * 4 + 1];
        unsigned char r = px[i * 4 + 2];
        unsigned char a = b > g ? b : g;
        if (r > a) a = r;
        px[i * 4 + 0] = 0;
        px[i * 4 + 1] = 0;
        px[i * 4 + 2] = 0;
        px[i * 4 + 3] = a;
    }

    HWND flash = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT,
        kFlashClass, L"", WS_POPUP, x, y, w, h, nullptr, nullptr, g_inst, nullptr);
    if (flash) {
        POINT dst{x, y};
        SIZE  size{w, h};
        POINT src{0, 0};
        BLENDFUNCTION blend{};
        blend.BlendOp             = AC_SRC_OVER;
        blend.SourceConstantAlpha = 255;
        blend.AlphaFormat         = AC_SRC_ALPHA;
        if (UpdateLayeredWindow(flash, screen, &dst, &size, mem, &src, 0, &blend, ULW_ALPHA))
            ShowWindow(flash, SW_SHOWNOACTIVATE);
        Sleep((DWORD)ms);
        DestroyWindow(flash);
    }

    SelectObject(mem, oldFont);
    if (font) DeleteObject(font);
    SelectObject(mem, oldBmp);
    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(nullptr, screen);
}

} // namespace fk
