// testapp.cpp - fkSeewo 测试靶子
//
// 造一个「置顶 + 全屏 + 纯黑」的窗口，用来验证 fkSeewo：
//   --stubborn（默认）  每 15ms 抢回置顶/全屏，并把自己从最小化、隐藏中拽回来
//   --polite            只在启动时置顶一次，被按下去就老老实实躺着
//   --windowed          不开全屏，只开一个带标题栏的小窗口（只测置顶路径）
//   --seewo             尽量模仿希沃锁屏：类名 Chrome_WidgetWin_0、标题「希沃管家」、
//                       WS_EX_TOPMOST|TOOLWINDOW|LAYERED、无 WS_POPUP
//   --class <name>      自定义窗口类名
//   --title <text>      自定义窗口标题
//   --auto-exit <ms>    自动退出，方便脚本化验收
//   Esc                 退出
#include "common.h"
using namespace fk;

#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")

#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <io.h>

namespace {

HWND  g_hwnd      = nullptr;
bool  g_stubborn  = true;
bool  g_topmost   = true;
bool  g_windowed  = false;
bool  g_seewo     = false;
RECT  g_target{};
int   g_lastState = -1;
std::wstring g_class = L"fkSeewoTestWnd";
std::wstring g_title = L"fkSeewo Test - topmost fullscreen";

void PrintState(int state) {
    const wchar_t* vis = (state & 1) ? L"可见" : L"已隐藏";
    const wchar_t* ico = (state & 2) ? L"已最小化" : L"正常尺寸";
    const wchar_t* tb  = (state & 4) ? L"无任务栏按钮" : L"在任务栏";
    wprintf(L"[状态] %s / %s / %s\n", vis, ico, tb);
    fflush(stdout);
}

void ApplyGeometry() {
    UINT flags = SWP_NOACTIVATE;
    HWND after = nullptr;
    if (g_topmost) {
        after = HWND_TOPMOST;
        flags |= SWP_SHOWWINDOW;
    } else {
        flags |= SWP_NOZORDER | SWP_SHOWWINDOW;
    }
    SetWindowPos(g_hwnd, after,
                 g_target.left, g_target.top,
                 g_target.right - g_target.left,
                 g_target.bottom - g_target.top,
                 flags);
}

void Tick() {
    if (!g_hwnd) return;

    if (g_stubborn) {
        LONG_PTR ex = GetWindowLongPtrW(g_hwnd, GWL_EXSTYLE);
        LONG_PTR want = ex;
        if (g_topmost) want |= WS_EX_TOPMOST;
        if (g_seewo) want |= (WS_EX_TOOLWINDOW | WS_EX_LAYERED);
        else         want &= ~(LONG_PTR)WS_EX_TOOLWINDOW;
        want &= ~(LONG_PTR)WS_EX_NOACTIVATE;
        if (want != ex) SetWindowLongPtrW(g_hwnd, GWL_EXSTYLE, want);

        if (IsIconic(g_hwnd)) ShowWindow(g_hwnd, SW_RESTORE);
        if (!IsWindowVisible(g_hwnd)) ShowWindow(g_hwnd, SW_SHOWNOACTIVATE);
    }

    ApplyGeometry();

    LONG_PTR ex = GetWindowLongPtrW(g_hwnd, GWL_EXSTYLE);
    int state = (IsWindowVisible(g_hwnd) ? 1 : 0) |
                (IsIconic(g_hwnd) ? 2 : 0) |
                ((ex & WS_EX_TOOLWINDOW) ? 4 : 0);
    if (state != g_lastState) {
        g_lastState = state;
        PrintState(state);
    }
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_ERASEBKGND: {
        HDC dc = (HDC)wParam;
        RECT rc{};
        GetClientRect(hwnd, &rc);
        FillRect(dc, &rc, (HBRUSH)GetStockObject(BLACK_BRUSH));
        return 1;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps{};
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc{};
        GetClientRect(hwnd, &rc);
        FillRect(dc, &rc, (HBRUSH)GetStockObject(BLACK_BRUSH));
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_TIMER:
        if (wParam == 1) { Tick(); return 0; }
        if (wParam == 2) {
            wprintf(L"[自动退出]\n");
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    case WM_KEYDOWN:
        if (wParam == VK_ESCAPE) {
            wprintf(L"[Esc] 退出\n");
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

BOOL CALLBACK MonProc(HMONITOR mon, HDC, LPRECT, LPARAM lp) {
    auto* v = reinterpret_cast<std::vector<HMONITOR>*>(lp);
    v->push_back(mon);
    return TRUE;
}

bool PickMonitor(int index, MONITORINFO& mi) {
    std::vector<HMONITOR> mons;
    EnumDisplayMonitors(nullptr, nullptr, MonProc, (LPARAM)&mons);
    if (mons.empty()) return false;
    if (index < 0 || index >= (int)mons.size()) index = 0;
    mi = MONITORINFO{};
    mi.cbSize = sizeof(mi);
    return GetMonitorInfoW(mons[(size_t)index], &mi) != FALSE;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    int monitor  = 0;
    int autoExit = 0;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--polite")        g_stubborn = false;
        else if (a == L"--stubborn") g_stubborn = true;
        else if (a == L"--windowed") g_windowed = true;
        else if (a == L"--no-topmost") g_topmost = false;
        else if (a == L"--seewo") {
            g_seewo = true;
            g_class = L"Chrome_WidgetWin_0";
            g_title = L"希沃管家";
        } else if (a == L"--class" && i + 1 < argc) g_class = argv[++i];
        else if (a == L"--title" && i + 1 < argc) g_title = argv[++i];
        else if (a == L"--monitor" && i + 1 < argc) monitor = _wtoi(argv[++i]);
        else if (a == L"--auto-exit" && i + 1 < argc) autoExit = _wtoi(argv[++i]);
        else if (a == L"--help" || a == L"-h") {
            wprintf(L"fkSeewoTest [--stubborn|--polite] [--windowed] [--seewo] "
                    L"[--no-topmost] [--class NAME] [--title TEXT] "
                    L"[--monitor N] [--auto-exit ms]\n");
            return 0;
        }
    }

    _setmode(_fileno(stdout), _O_U16TEXT);
    SetDpiAwareness();

    MONITORINFO mi{};
    if (!PickMonitor(monitor, mi)) {
        wprintf(L"取显示器信息失败\n");
        return 1;
    }

    g_target = g_windowed ? RECT{ 120, 120, 120 + 900, 120 + 600 } : mi.rcMonitor;

    HINSTANCE inst = GetModuleHandleW(nullptr);
    WNDCLASSEXW wc{};
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = inst;
    wc.hCursor       = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = g_class.c_str();
    wc.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);
    if (!RegisterClassExW(&wc)) {
        wprintf(L"RegisterClassEx 失败 %lu\n", (unsigned long)GetLastError());
        return 1;
    }

    DWORD style = WS_VISIBLE | WS_CLIPCHILDREN;
    if (g_windowed) style |= (WS_CAPTION | WS_SYSMENU | WS_THICKFRAME);
    else if (!g_seewo) style |= WS_POPUP;           // 希沃锁屏没有 WS_POPUP
    else style |= WS_THICKFRAME;                     // 0x14030000 那套

    DWORD exStyle = g_topmost ? WS_EX_TOPMOST : 0;
    if (g_seewo) exStyle |= (WS_EX_TOOLWINDOW | WS_EX_LAYERED);

    g_hwnd = CreateWindowExW(exStyle, wc.lpszClassName, g_title.c_str(), style,
                             g_target.left, g_target.top,
                             g_target.right - g_target.left, g_target.bottom - g_target.top,
                             nullptr, nullptr, inst, nullptr);
    if (!g_hwnd) {
        wprintf(L"CreateWindowEx 失败 %lu\n", (unsigned long)GetLastError());
        return 1;
    }

    wprintf(L"=== fkSeewo 测试靶子 ===\n");
    wprintf(L"模式：%s / %s / %s / %s\n",
            g_stubborn ? L"顽固（每 15ms 抢回置顶与全屏）" : L"老实（被按下就算）",
            g_topmost ? L"置顶" : L"不置顶",
            g_windowed ? L"窗口模式" : L"全屏纯黑",
            g_seewo ? L"模仿希沃锁屏" : L"普通靶子");
    wprintf(L"类名：%s  标题：%s\n", g_class.c_str(), g_title.c_str());
    wprintf(L"Esc 退出。\n\n");

    ShowWindow(g_hwnd, g_windowed ? SW_SHOWNORMAL : SW_SHOW);
    SetForegroundWindow(g_hwnd);
    ApplyGeometry();

    SetTimer(g_hwnd, 1, 15, nullptr);
    if (autoExit > 0) SetTimer(g_hwnd, 2, (UINT)autoExit, nullptr);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
