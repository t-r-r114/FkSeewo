// tool.cpp - fkSeewoTool：现场排障 + 安全停止（普通权限即可，--shot 需要交互桌面）
//
//   fkSeewoTool.exe --probe                 列出所有「会被压制」的窗口及属性
//   fkSeewoTool.exe --status                读 %LOCALAPPDATA%\fkSeewo\status.txt
//   fkSeewoTool.exe --log [N]               打印 guard.log 最后 N 行（默认 30）
//   fkSeewoTool.exe --restore <口令>        还原全部 + 暂停自动压制（要口令）
//   fkSeewoTool.exe --engage                立刻按压一遍
//   fkSeewoTool.exe --pause <口令>          暂停自动压制（要口令；也可交互输入）
//   fkSeewoTool.exe --resume <口令>         恢复自动压制（要口令）
//   fkSeewoTool.exe --stop <口令>           唯一安全停止方式（口令错误则拒绝；不写令牌杀掉会蓝屏）
//   fkSeewoTool.exe --config                打印解密后的当前配置（排障用）
//   fkSeewoTool.exe --set Key=Value [--password <口令>]   改一项配置并加密保存
//   fkSeewoTool.exe --selftest              自检：内置密文 / 加密往返 / 令牌签名
//   fkSeewoTool.exe --shot out.png          截屏（必须在交互会话里跑）
#include "common.h"
#include "protect.h"
#include "secret.h"
using namespace fk;

#include <dwmapi.h>
#include <objidl.h>
#include <gdiplus.h>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <winsvc.h>
#include <winver.h>
#include <aclapi.h>
#include <sddl.h>
#include <tlhelp32.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "version.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ws2_32.lib")

using namespace Gdiplus;

namespace {

const wchar_t* kCtlClass = L"fkSeewo.Ctl";

void Say(const wchar_t* fmt, ...) {
    wchar_t msg[2048]{};
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(msg, _countof(msg), _TRUNCATE, fmt, ap);
    va_end(ap);

    std::wstring line = std::wstring(msg) + L"\r\n";
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE) {
        DWORD mode = 0, w = 0;
        if (GetConsoleMode(h, &mode)) {
            WriteConsoleW(h, line.c_str(), (DWORD)line.size(), &w, nullptr);
            return;
        }
        int n = WideCharToMultiByte(CP_UTF8, 0, line.c_str(), (int)line.size(),
                                    nullptr, 0, nullptr, nullptr);
        if (n > 0) {
            std::string u((size_t)n, '\0');
            WideCharToMultiByte(CP_UTF8, 0, line.c_str(), (int)line.size(), &u[0], n, nullptr, nullptr);
            WriteFile(h, u.data(), (DWORD)u.size(), &w, nullptr);
        }
    }
}

bool IsCloaked(HWND h) {
    DWORD c = 0;
    if (SUCCEEDED(DwmGetWindowAttribute(h, DWMWA_CLOAKED, &c, sizeof(c)))) return c != 0;
    return false;
}

bool IsOnScreen(HWND h) {
    RECT r{};
    if (!GetWindowRect(h, &r)) return false;
    RECT v{};
    v.left   = GetSystemMetrics(SM_XVIRTUALSCREEN);
    v.top    = GetSystemMetrics(SM_YVIRTUALSCREEN);
    v.right  = v.left + GetSystemMetrics(SM_CXVIRTUALSCREEN);
    v.bottom = v.top + GetSystemMetrics(SM_CYVIRTUALSCREEN);
    RECT i{};
    if (!IntersectRect(&i, &r, &v)) return false;
    return (i.right - i.left) >= 32 && (i.bottom - i.top) >= 32;
}

std::wstring ClassOf(HWND h) {
    wchar_t buf[256]{};
    int n = GetClassNameW(h, buf, _countof(buf));
    return std::wstring(buf, (size_t)(n > 0 ? n : 0));
}

std::wstring TitleOf(HWND h) {
    wchar_t buf[512]{};
    DWORD_PTR r = 0;
    if (!SendMessageTimeoutW(h, WM_GETTEXT, _countof(buf), (LPARAM)buf,
                             SMTO_ABORTIFHUNG | SMTO_BLOCK, 60, &r))
        return std::wstring();
    return std::wstring(buf, wcsnlen(buf, _countof(buf)));
}

BOOL CALLBACK EnumProc(HWND h, LPARAM lp) {
    reinterpret_cast<std::vector<HWND>*>(lp)->push_back(h);
    return TRUE;
}

bool Signal(const wchar_t* evt) {
    HANDLE e = OpenEventW(EVENT_MODIFY_STATE, FALSE, evt);
    if (!e) {
        Say(L"[-] 守护进程没在跑（打不开 %s，错误 %lu）", evt, GetLastError());
        return false;
    }
    SetEvent(e);
    CloseHandle(e);
    Say(L"[+] 信号已投递：%s", evt);
    return true;
}

bool DaemonAlive() {
    HANDLE e = OpenEventW(EVENT_MODIFY_STATE, FALSE, kEvtAlive);
    if (!e) return false;
    CloseHandle(e);
    return true;
}

// ---------------------------------------------------------------------------
std::wstring PromptPasswordConsole() {
    Say(L"请输入口令：");
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    bool console = in && in != INVALID_HANDLE_VALUE && GetConsoleMode(in, &mode);
    if (console) SetConsoleMode(in, mode & ~(DWORD)ENABLE_ECHO_INPUT);

    std::wstring out;
    wchar_t buf[256]{};
    DWORD got = 0;
    if (console) {
        if (ReadConsoleW(in, buf, _countof(buf) - 1, &got, nullptr)) out.assign(buf, got);
        SetConsoleMode(in, mode);
        Say(L"");
    } else {
        char abuf[256]{};
        if (fgets(abuf, sizeof(abuf), stdin)) {
            out = FromUtf8(abuf, strlen(abuf));
        }
    }
    while (!out.empty() && (out.back() == L'\r' || out.back() == L'\n' || out.back() == L' '))
        out.pop_back();
    SecureWipe(buf, sizeof(buf));
    return out;
}

int SignalWithPassword(const wchar_t* evt, const std::wstring& pwArg) {
    std::wstring pw = pwArg;
    if (pw.empty()) pw = PromptPasswordConsole();
    if (!ProtectPasswordOk(pw)) {
        Say(L"[-] 口令不对：拒绝执行该操作");
        SecureWipe((void*)pw.data(), pw.size() * sizeof(wchar_t));
        return 5;
    }
    SecureWipe((void*)pw.data(), pw.size() * sizeof(wchar_t));
    return Signal(evt) ? 0 : 1;
}

int DoStop(const std::wstring& pwArg) {
    std::wstring pw = pwArg;
    if (pw.empty()) pw = PromptPasswordConsole();
    if (!ProtectPasswordOk(pw)) {
        Say(L"[-] 口令不对：拒绝停止（守护进程仍在保护中）");
        SecureWipe((void*)pw.data(), pw.size() * sizeof(wchar_t));
        return 5;
    }
    bool token = ProtectWriteStopToken(pw);
    SecureWipe((void*)pw.data(), pw.size() * sizeof(wchar_t));
    if (!token) {
        Say(L"[-] 停止令牌写入失败");
        return 5;
    }
    // 写 stopped.flag（双份），保证 keeper 和会话桥都一起退出/不再拉起
    WriteStopMarker("tool-stop");

    bool ok = Signal(kEvtStop);
    if (ok) Say(L"[+] 安全停止已发出（关键进程标记已由守护进程解除）");
    return ok ? 0 : 6;
}

// ---------------------------------------------------------------------------
int SelfTest() {
    int bad = 0;

    Config c = LoadConfig();
    if (c.targetProcesses.empty()) { Say(L"[-] 配置解析失败：定向进程为空"); ++bad; }
    else Say(L"[+] 配置解密/解析 OK：auto=%d interval=%lums targets=%s",
             c.autoEngage ? 1 : 0, (unsigned long)c.fightIntervalMs,
             JoinList(c.targetProcesses).c_str());

    // 口令校验：错口令必须拒绝
    if (ProtectPasswordOk(L"definitely-not-the-password")) {
        Say(L"[-] 口令校验把错口令当成了对的"); ++bad;
    } else {
        Say(L"[+] 口令校验：错口令被拒绝");
    }

    // 加密往返
    std::string text = ToUtf8(ConfigText(c));
    std::vector<unsigned char> plain(text.begin(), text.end()), blob, back;
    if (!SecretSeal(plain, blob)) { Say(L"[-] SecretSeal 失败"); ++bad; }
    else if (!SecretUnseal(blob, back)) { Say(L"[-] SecretUnseal 失败"); ++bad; }
    else if (back != plain) { Say(L"[-] 加解密内容不一致"); ++bad; }
    else Say(L"[+] 加密往返 OK（明文 %u / 密文 %u 字节）",
             (unsigned)plain.size(), (unsigned)blob.size());

    // 篡改检测
    if (!blob.empty()) {
        blob[blob.size() / 2] ^= 0x5A;
        std::vector<unsigned char> x;
        if (SecretUnseal(blob, x)) { Say(L"[-] 篡改过的密文竟然解开了"); ++bad; }
        else Say(L"[+] 篡改检测 OK（HMAC 拒绝）");
    }

    // 停止令牌签名
    std::vector<unsigned char> mac;
    std::vector<unsigned char> msg{ 'F','K','T','E','S','T' };
    if (!SecretSign(msg, mac) || !SecretSignValid(msg, mac)) {
        Say(L"[-] 停止令牌签名/验签失败"); ++bad;
    } else {
        mac[0] ^= 1;
        if (SecretSignValid(msg, mac)) { Say(L"[-] 坏签名竟然验过了"); ++bad; }
        else Say(L"[+] 停止令牌签名/验签 OK");
    }

    // 运行时覆盖是否存在（有就说明密文 ADS 能读）
    Config saved = c;
    saved.verbose = !c.verbose;
    bool okSave = SaveConfig(saved);
    Config re = LoadConfig();
    bool okReload = (re.verbose == saved.verbose);
    SaveConfig(c);   // 恢复原状
    if (!okSave || !okReload) { Say(L"[-] 配置密文写回/重读失败"); ++bad; }
    else Say(L"[+] 配置密文写回/重读 OK（隐藏 ADS）");

    Say(bad ? L"[x] SELFTEST FAILED (%d)" : L"[ok] SELFTEST PASSED", bad);
    return bad ? 1 : 0;
}

// ---------------------------------------------------------------------------
void PrintConfig() {
    Config c = LoadConfig();
    Say(L"%s", ConfigText(c).c_str());
}

int SetConfig(const std::wstring& kv, const std::wstring& pwArg) {
    size_t eq = kv.find(L'=');
    if (eq == std::wstring::npos) {
        Say(L"[-] --set 需要 Key=Value，例如 --set IntervalMs=50");
        return 2;
    }
    std::wstring pw = pwArg;
    if (pw.empty()) pw = PromptPasswordConsole();
    if (!ProtectPasswordOk(pw)) {
        Say(L"[-] 口令不对：拒绝修改配置");
        return 5;
    }

    Config c = LoadConfig();
    Config n = ParseConfigText(kv, c);
    if (!SaveConfig(n)) { Say(L"[-] 保存失败"); return 3; }
    Say(L"[+] 已加密保存：%s（守护进程重启后全量生效；部分项即时生效需在托盘设置里改）",
        kv.c_str());
    return 0;
}

// ---------------------------------------------------------------------------
int GetEncoderClsid(const wchar_t* mime, CLSID* out) {
    UINT num = 0, size = 0;
    GetImageEncodersSize(&num, &size);
    if (size == 0) return -1;
    std::vector<BYTE> buf(size);
    auto* codecs = reinterpret_cast<ImageCodecInfo*>(buf.data());
    if (GetImageEncoders(num, size, codecs) != Ok) return -1;
    for (UINT i = 0; i < num; ++i) {
        if (wcscmp(codecs[i].MimeType, mime) == 0) { *out = codecs[i].Clsid; return (int)i; }
    }
    return -1;
}

int Shot(const std::wstring& path) {
    int x = GetSystemMetrics(SM_XVIRTUALSCREEN);
    int y = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    int h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (w <= 0 || h <= 0) { Say(L"[-] 屏幕尺寸异常 %dx%d", w, h); return 1; }

    HDC screen = GetDC(nullptr);
    HDC mem = CreateCompatibleDC(screen);
    HBITMAP bmp = CreateCompatibleBitmap(screen, w, h);
    HGDIOBJ old = SelectObject(mem, bmp);
    BitBlt(mem, 0, 0, w, h, screen, x, y, SRCCOPY);

    GdiplusStartupInput gsi;
    ULONG_PTR token = 0;
    int rc = 1;
    if (GdiplusStartup(&token, &gsi, nullptr) == Ok) {
        CLSID png{};
        if (GetEncoderClsid(L"image/png", &png) >= 0) {
            Bitmap img(bmp, nullptr);
            rc = (img.Save(path.c_str(), &png, nullptr) == Ok) ? 0 : 1;
        }
        GdiplusShutdown(token);
    }

    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(nullptr, screen);

    if (rc == 0) Say(L"[+] 截图 -> %s  (%dx%d @ %d,%d)", path.c_str(), w, h, x, y);
    else         Say(L"[-] 截图失败（当前桌面不可见？session=%lu）", CurrentSessionId());
    return rc;
}

void Probe() {
    const wchar_t* cls = kCtlClass;
    std::vector<HWND> all;
    EnumWindows(EnumProc, (LPARAM)&all);
    Say(L"---- fkSeewoTool --probe  session=%lu  windows=%d ----",
        CurrentSessionId(), (int)all.size());
    int n = 0;
    for (HWND h : all) {
        DWORD pid = 0;
        GetWindowThreadProcessId(h, &pid);
        std::wstring klass = ClassOf(h);
        if (klass == cls || klass.empty()) continue;

        LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
        bool topmost = (ex & WS_EX_TOPMOST) != 0;
        bool visible = IsWindowVisible(h) != FALSE;
        if (!visible && !topmost) continue;

        std::wstring img = ProcessImageName(pid);
        if (img == L"fkseewotool.exe" || img == L"fkseewodaemon.exe") continue;

        RECT r{};
        GetWindowRect(h, &r);
        RECT mr{};
        HMONITOR mon = MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST);
        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        if (GetMonitorInfoW(mon, &mi)) mr = mi.rcMonitor;
        LONG_PTR st = GetWindowLongPtrW(h, GWL_STYLE);

        bool fullscreen = (st & WS_CAPTION) != WS_CAPTION &&
                          r.left <= mr.left + 3 && r.top <= mr.top + 3 &&
                          r.right >= mr.right - 3 && r.bottom >= mr.bottom - 3;

        Say(L"#%d hwnd=%p pid=%lu proc=%s", ++n, (void*)h, (unsigned long)pid, img.c_str());
        Say(L"    class=%s title=\"%s\"", klass.c_str(), TitleOf(h).c_str());
        Say(L"    visible=%d iconic=%d cloaked=%d onscreen=%d topmost=%d fullscreen=%d "
            L"style=0x%08llX ex=0x%08llX",
            visible ? 1 : 0, IsIconic(h) ? 1 : 0, IsCloaked(h) ? 1 : 0, IsOnScreen(h) ? 1 : 0,
            topmost ? 1 : 0, fullscreen ? 1 : 0,
            (unsigned long long)st, (unsigned long long)ex);
        Say(L"    rect=(%ld,%ld)-(%ld,%ld)", (long)r.left, (long)r.top,
            (long)r.right, (long)r.bottom);
    }
    Say(L"---- probe end（%d 个可见/置顶窗口）----", n);
}

void PrintStatus() {
    std::vector<unsigned char> raw;
    std::wstring path = JoinPath(DataDir(), L"status.txt");
    if (!ReadAllBytes(path, raw)) {
        Say(L"[-] 没有状态文件（守护进程没跑过）：%s", path.c_str());
        return;
    }
    std::wstring txt(reinterpret_cast<const wchar_t*>(raw.data()), raw.size() / sizeof(wchar_t));
    size_t z = txt.find(L'\0');
    if (z != std::wstring::npos) txt.resize(z);
    Say(L"%s", txt.c_str());
    Say(L"daemon_alive=%d  stop_marker=%d  stop_marker_prev_boot=%d",
        DaemonAlive() ? 1 : 0, StopMarkerExists() ? 1 : 0,
        StopMarkerFromPreviousBoot() ? 1 : 0);
}

void PrintLog(int lines) {
    std::wstring path = JoinPath(DataDir(), L"guard.log");
    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) {
        Say(L"[-] 打不开日志：%s", path.c_str());
        return;
    }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    long start = size > 64 * 1024 ? size - 64 * 1024 : 0;
    fseek(f, start, SEEK_SET);
    std::string data;
    data.resize((size_t)(size - start));
    size_t rd = fread(&data[0], 1, data.size(), f);
    data.resize(rd);
    fclose(f);

    int wlen = MultiByteToWideChar(CP_UTF8, 0, data.data(), (int)data.size(), nullptr, 0);
    std::wstring wide((size_t)wlen, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, data.data(), (int)data.size(), &wide[0], wlen);

    std::vector<std::wstring> all;
    size_t pos = 0;
    while (pos < wide.size()) {
        size_t eol = wide.find(L'\n', pos);
        if (eol == std::wstring::npos) eol = wide.size();
        all.push_back(wide.substr(pos, eol - pos));
        pos = eol + 1;
    }
    int from = (int)all.size() - lines;
    if (from < 0) from = 0;
    for (int i = from; i < (int)all.size(); ++i) Say(L"%s", all[(size_t)i].c_str());
}

// ---------------------------------------------------------------------------
// --cast-diag：文字广播「真机上写失败 / 等不到 Hugo 通道」现场体检
//
//   VM 与真机的差别就三件事：管家装在哪个路径、真 SeewoCore 用哪个端口、
//   Program Files 下的配置让不让写。这条命令把三件事一次全打出来，
//   顺便把 ACL、占用情况、绑定状态、希沃服务和驱动列清楚。
// ---------------------------------------------------------------------------
std::vector<DWORD> PidsOf(const wchar_t* name) {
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

int CompareVersionDirs(const std::wstring& a, const std::wstring& b) {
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

std::wstring FindAssistantForDiag() {
    for (DWORD pid : PidsOf(L"SeewoServiceAssistant.exe")) {
        std::wstring p = ProcessImagePath(pid);
        if (!p.empty() && FileExists(p)) return p;
    }
    const wchar_t* roots[] = {
        L"C:\\Program Files (x86)\\Seewo\\SeewoService",
        L"C:\\Program Files\\Seewo\\SeewoService",
        L"D:\\Program Files (x86)\\Seewo\\SeewoService",
        L"D:\\Program Files\\Seewo\\SeewoService",
    };
    std::wstring bestDir, bestExe;
    for (const wchar_t* root : roots) {
        std::wstring pattern = std::wstring(root) + L"\\SeewoService_*";
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            std::wstring exe = std::wstring(root) + L"\\" + fd.cFileName +
                               L"\\SeewoServiceAssistant\\SeewoServiceAssistant.exe";
            if (!FileExists(exe)) continue;
            if (bestDir.empty() || CompareVersionDirs(bestDir, fd.cFileName) < 0) {
                bestDir = fd.cFileName;
                bestExe = exe;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return bestExe;
}

std::wstring PeMachineText(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"打不开";
    IMAGE_DOS_HEADER dos{};
    DWORD got = 0;
    std::wstring out = L"未知";
    if (ReadFile(h, &dos, sizeof(dos), &got, nullptr) && dos.e_magic == IMAGE_DOS_SIGNATURE) {
        LONG off = dos.e_lfanew;
        SetFilePointer(h, off, nullptr, FILE_BEGIN);
        DWORD sig = 0;
        WORD machine = 0;
        if (ReadFile(h, &sig, sizeof(sig), &got, nullptr) && sig == IMAGE_NT_SIGNATURE &&
            ReadFile(h, &machine, sizeof(machine), &got, nullptr)) {
            switch (machine) {
            case IMAGE_FILE_MACHINE_I386:  out = L"x86 (32 位)"; break;
            case IMAGE_FILE_MACHINE_AMD64: out = L"x64 (64 位)"; break;
            case IMAGE_FILE_MACHINE_ARM64: out = L"ARM64"; break;
            default: out = L"machine=0x" + std::to_wstring(machine); break;
            }
        }
    }
    CloseHandle(h);
    return out;
}

std::wstring FileVersionText(const std::wstring& path) {
    DWORD dummy = 0;
    DWORD size = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (!size) return L"(无版本资源)";
    std::vector<unsigned char> buf(size);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, buf.data())) return L"(读版本失败)";
    VS_FIXEDFILEINFO* ffi = nullptr;
    UINT len = 0;
    if (!VerQueryValueW(buf.data(), L"\\", (LPVOID*)&ffi, &len) || !ffi) return L"(无固定版本块)";
    wchar_t txt[64]{};
    _snwprintf_s(txt, _countof(txt), _TRUNCATE, L"%u.%u.%u.%u",
                 HIWORD(ffi->dwFileVersionMS), LOWORD(ffi->dwFileVersionMS),
                 HIWORD(ffi->dwFileVersionLS), LOWORD(ffi->dwFileVersionLS));
    return txt;
}

std::wstring ProcessNameOf(DWORD pid) {
    if (!pid) return L"System";
    std::wstring n = ProcessImageName(pid);
    return n.empty() ? L"(已退出)" : n;
}

void DumpLoopbackPorts() {
    DWORD size = 0;
    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) !=
        ERROR_INSUFFICIENT_BUFFER) {
        Say(L"    (GetExtendedTcpTable 失败 %lu)", GetLastError());
        return;
    }
    std::vector<unsigned char> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) {
        Say(L"    (GetExtendedTcpTable 失败 %lu)", GetLastError());
        return;
    }
    auto* table = (MIB_TCPTABLE_OWNER_PID*)buf.data();
    int listen = 0, est = 0;
    Say(L"    本机回环端口（只列 127.0.0.1）：");
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        auto& r = table->table[i];
        bool loopLocal  = ntohl(r.dwLocalAddr) == 0x7F000001;
        bool loopRemote = ntohl(r.dwRemoteAddr) == 0x7F000001;
        if (r.dwState == MIB_TCP_STATE_LISTEN && loopLocal) {
            Say(L"      LISTEN 127.0.0.1:%-6u pid=%-6lu %s", ntohs((u_short)r.dwLocalPort),
                (unsigned long)r.dwOwningPid, ProcessNameOf(r.dwOwningPid).c_str());
            ++listen;
        } else if (r.dwState == MIB_TCP_STATE_ESTAB && loopRemote) {
            Say(L"      ESTAB  127.0.0.1:%-6u -> 127.0.0.1:%-6u pid=%-6lu %s",
                ntohs((u_short)r.dwLocalPort), ntohs((u_short)r.dwRemotePort),
                (unsigned long)r.dwOwningPid, ProcessNameOf(r.dwOwningPid).c_str());
            ++est;
        }
    }
    if (!listen && !est) Say(L"      (没有回环连接/监听)");
}

void DumpAcl(const std::wstring& path) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    PSID owner = nullptr;
    PACL dacl = nullptr;
    DWORD rc = GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                                     OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
                                     nullptr, &dacl, nullptr, &sd);
    if (rc != ERROR_SUCCESS) {
        Say(L"    [ACL] 读不出来（Win32=%lu）%s", rc, Win32Hint(rc).c_str());
        return;
    }
    LPWSTR sddl = nullptr;
    if (ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &sddl,
            nullptr)) {
        std::wstring s(sddl);
        if (s.size() > 700) s = s.substr(0, 700) + L"...";
        Say(L"    [ACL] %s", s.c_str());
        LocalFree(sddl);
    }
    if (owner) {
        wchar_t name[256]{}, dom[256]{};
        DWORD nl = _countof(name), dl = _countof(dom);
        SID_NAME_USE use{};
        if (LookupAccountSidW(nullptr, owner, name, &nl, dom, &dl, &use)) {
            Say(L"    [属主] %s\\%s", dom, name);
        }
    }
    LocalFree(sd);
}

// 写探测：不改内容（读出来原样写回），只看各种打开方式能不能成
void DumpWriteProbe(const std::wstring& path) {
    std::vector<unsigned char> orig;
    bool haveOrig = ReadAllBytes(path, orig);
    Say(L"    原文件大小：%s", haveOrig ? (std::to_wstring(orig.size()) + L" 字节").c_str()
                                       : L"(读不到)");
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        Say(L"    [属性] 取不到（Win32=%lu）", GetLastError());
    } else {
        Say(L"    [属性] %s%s%s", (attr & FILE_ATTRIBUTE_READONLY) ? L"只读 " : L"可写 ",
            (attr & FILE_ATTRIBUTE_HIDDEN) ? L"隐藏 " : L"", (attr & FILE_ATTRIBUTE_SYSTEM) ? L"系统" : L"");
    }

    struct Mode { const wchar_t* name; DWORD share; DWORD access; };
    const Mode modes[] = {
        {L"全共享 + 读写（本程序实际用的方式）", FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
         GENERIC_READ | GENERIC_WRITE},
        {L"只共享读（旧的写死方式）", FILE_SHARE_READ, GENERIC_READ | GENERIC_WRITE},
        {L"独占（看有没有别的进程占着）", 0, GENERIC_READ | GENERIC_WRITE},
        {L"申请 DELETE 权限（能不能改名替换）", FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
         DELETE | READ_CONTROL},
    };
    for (const auto& m : modes) {
        HANDLE h = CreateFileW(path.c_str(), m.access, m.share, nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            Say(L"    [打开] %-34s → 失败 Win32=%lu（%s）", m.name, e, Win32Hint(e).c_str());
            continue;
        }
        if ((m.access & GENERIC_WRITE) && haveOrig) {
            DWORD wrote = 0;
            SetFilePointer(h, 0, nullptr, FILE_BEGIN);
            BOOL ok = WriteFile(h, orig.data(), (DWORD)orig.size(), &wrote, nullptr);
            DWORD e = ok ? 0 : GetLastError();
            if (ok) FlushFileBuffers(h);
            Say(L"    [打开] %-34s → 可以写（%u/%u 字节，Win32=%lu）", m.name, wrote,
                (unsigned)orig.size(), e);
        } else {
            Say(L"    [打开] %-34s → 可以打开（不试写）", m.name);
        }
        CloseHandle(h);
    }
}

void DumpSeewoBind() {
    const wchar_t* cands[] = {
        L"C:\\Program Files (x86)\\Seewo\\SeewoCore\\SeewoCore.ini",
        L"C:\\Program Files\\Seewo\\SeewoCore\\SeewoCore.ini",
        L"C:\\ProgramData\\Seewo\\SeewoCore.ini",
        L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Seewo\\SeewoCore.ini",
    };
    bool found = false;
    for (const wchar_t* p : cands) {
        std::vector<unsigned char> raw;
        if (!ReadAllBytes(p, raw)) continue;
        found = true;
        std::wstring txt = FromUtf8(std::string((const char*)raw.data(), raw.size()));
        size_t k = txt.find(L"school-code=");
        std::wstring code;
        if (k != std::wstring::npos) {
            size_t e = txt.find_first_of(L"\r\n", k);
            code = Trim(txt.substr(k + 12, (e == std::wstring::npos ? txt.size() : e) - k - 12));
        }
        Say(L"    %s", p);
        Say(L"      绑定状态：%s", code.empty() ? L"未绑学校（school-code 空）"
                                              : (L"已绑学校 school-code=" + code).c_str());
    }
    if (!found) Say(L"    (没找到 SeewoCore.ini，跳过)");
}

void DumpSeewoServices() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) {
        Say(L"    (OpenSCManager 失败 %lu)", GetLastError());
        return;
    }
    DWORD need = 0, count = 0, resume = 0;
    DWORD types = SERVICE_WIN32 | SERVICE_DRIVER;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, types, SERVICE_STATE_ALL, nullptr, 0, &need,
                          &count, &resume, nullptr);
    std::vector<unsigned char> buf(need + 4096);
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, types, SERVICE_STATE_ALL, buf.data(),
                              (DWORD)buf.size(), &need, &count, &resume, nullptr)) {
        auto* arr = (ENUM_SERVICE_STATUS_PROCESSW*)buf.data();
        int n = 0;
        for (DWORD i = 0; i < count; ++i) {
            std::wstring nm = arr[i].lpServiceName ? arr[i].lpServiceName : L"";
            std::wstring dn = arr[i].lpDisplayName ? arr[i].lpDisplayName : L"";
            std::wstring low = ToLower(nm + L" " + dn);
            if (low.find(L"seewo") == std::wstring::npos && low.find(L"freeze") == std::wstring::npos &&
                low.find(L"restore") == std::wstring::npos)
                continue;
            const wchar_t* st = L"?";
            switch (arr[i].ServiceStatusProcess.dwCurrentState) {
            case SERVICE_RUNNING: st = L"RUNNING"; break;
            case SERVICE_STOPPED: st = L"STOPPED"; break;
            case SERVICE_START_PENDING: st = L"START_PENDING"; break;
            case SERVICE_STOP_PENDING: st = L"STOP_PENDING"; break;
            }
            Say(L"    %-32s %-14s %s", nm.c_str(), st, dn.c_str());
            ++n;
        }
        if (!n) Say(L"    (没有名字里带 seewo/freeze/restore 的服务或驱动)");
    }
    CloseServiceHandle(scm);
}

void DumpLogTail(const std::wstring& path, const wchar_t* filter, int want) {
    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) {
        Say(L"    (打不开 %s)", path.c_str());
        return;
    }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    long start = size > 96 * 1024 ? size - 96 * 1024 : 0;
    fseek(f, start, SEEK_SET);
    std::string data((size_t)(size - start), '\0');
    size_t rd = fread(&data[0], 1, data.size(), f);
    data.resize(rd);
    fclose(f);

    int wlen = MultiByteToWideChar(CP_UTF8, 0, data.data(), (int)data.size(), nullptr, 0);
    std::wstring wide((size_t)wlen, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, data.data(), (int)data.size(), &wide[0], wlen);

    std::vector<std::wstring> hits;
    size_t pos = 0;
    while (pos < wide.size()) {
        size_t eol = wide.find(L'\n', pos);
        if (eol == std::wstring::npos) eol = wide.size();
        std::wstring line = wide.substr(pos, eol - pos);
        pos = eol + 1;
        if (filter && *filter && line.find(filter) == std::wstring::npos) continue;
        hits.push_back(line);
    }
    int from = (int)hits.size() - want;
    if (from < 0) from = 0;
    if (hits.empty()) {
        Say(L"    (没有匹配 %s 的行)", filter ? filter : L"");
        return;
    }
    for (int i = from; i < (int)hits.size(); ++i) Say(L"    %s", hits[(size_t)i].c_str());
}

int CastDiag() {
    Say(L"==== fkSeewoTool --cast-diag  %s ====", kVersion);
    Say(L"本机：%s  session=%lu  管理员=%d", ProcessImageName(GetCurrentProcessId()).c_str(),
        CurrentSessionId(), IsElevated() ? 1 : 0);

    // 1) 管家
    std::wstring app = FindAssistantForDiag();
    Say(L"");
    Say(L"[1] 希沃管家");
    if (app.empty()) {
        Say(L"    没找到 SeewoServiceAssistant.exe（既没在跑，C/D 盘的 Seewo\\SeewoService 下也没有）");
    } else {
        Say(L"    路径：%s", app.c_str());
        Say(L"    版本：%s   位数：%s", FileVersionText(app).c_str(), PeMachineText(app).c_str());
    }
    std::vector<DWORD> pids = PidsOf(L"SeewoServiceAssistant.exe");
    if (pids.empty()) {
        Say(L"    进程：没在运行（注入方式要求管家已启动）");
    } else {
        for (DWORD pid : pids) {
            Say(L"    进程：pid=%-6lu %s", (unsigned long)pid, ProcessImagePath(pid).c_str());
        }
    }

    // 2) 配置与写权限
    Say(L"");
    Say(L"[2] resources\\autoConfiguration.json（写失败就看这一段）");
    if (app.empty()) {
        Say(L"    (没有管家路径，跳过)");
    } else {
        size_t slash = app.find_last_of(L'\\');
        std::wstring dir = (slash == std::wstring::npos) ? L"" : app.substr(0, slash);
        std::wstring cfg = dir + L"\\resources\\autoConfiguration.json";
        Say(L"    路径：%s", cfg.c_str());
        std::vector<unsigned char> raw;
        if (ReadAllBytes(cfg, raw)) {
            std::string s((const char*)raw.data(), raw.size());
            if (s.size() > 400) s = s.substr(0, 400) + "...";
            Say(L"    内容：%s", FromUtf8(s).c_str());
        } else {
            Say(L"    内容：(读不到)");
        }
        DumpAcl(cfg);
        DumpWriteProbe(cfg);
    }

    // 3) 端口
    Say(L"");
    Say(L"[3] 端口（真 SeewoCore 的 SeewoProxyHTTP 不一定是 50049）");
    DumpLoopbackPorts();

    // 4) 绑定状态
    Say(L"");
    Say(L"[4] 学校绑定");
    DumpSeewoBind();

    // 5) 希沃服务 / 过滤驱动
    Say(L"");
    Say(L"[5] 希沃相关服务与驱动");
    DumpSeewoServices();

    // 6) 日志
    Say(L"");
    Say(L"[6] guard.log 里的 cast: 行（最近 15 条）");
    DumpLogTail(JoinPath(DataDir(), L"guard.log"), L"cast:", 15);
    Say(L"");
    Say(L"[7] 注入钩子日志（%%TEMP%%\\fkSeewoHook.log 最近 10 行）");
    wchar_t tmp[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tmp)) {
        DumpLogTail(std::wstring(tmp) + L"fkSeewoHook.log", L"", 10);
    }
    Say(L"");
    Say(L"==== cast-diag 结束：把整段输出回传即可定位 ====");
    return 0;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        Say(L"fkSeewoTool %s\n"
            L"  --probe | --status | --log [N] | --shot <png>\n"
            L"  --restore <口令> | --engage | --pause <口令> | --resume <口令>\n"
            L"  --stop <口令>            唯一安全停止方式（口令错 = 拒绝，强杀 = 蓝屏）\n"
            L"  --start                  清除「已停止」标记，恢复自启（会话桥下一次巡检就会拉起）\n"
            L"  --config                 打印解密后的配置\n"
            L"  --set Key=Value [--password <口令>]\n"
            L"  --cast-diag              文字广播真机体检（管家路径/位数/端口/写权限/绑定/日志）\n"
            L"  --selftest", kVersion);
        return 0;
    }

    std::wstring a = argv[1];
    if (a == L"--probe")   { Probe(); return 0; }
    if (a == L"--status")  { PrintStatus(); return 0; }
    if (a == L"--log")     { int n = argc > 2 ? _wtoi(argv[2]) : 30; PrintLog(n); return 0; }
    if (a == L"--shot")    { return argc > 2 ? Shot(argv[2]) : 1; }
    if (a == L"--restore") { return SignalWithPassword(kEvtRestore, argc > 2 ? argv[2] : L""); }
    if (a == L"--engage")  { return Signal(kEvtEngage) ? 0 : 1; }
    if (a == L"--pause")   { return SignalWithPassword(kEvtPause, argc > 2 ? argv[2] : L""); }
    if (a == L"--resume")  { return SignalWithPassword(kEvtResume, argc > 2 ? argv[2] : L""); }
    if (a == L"--config")  { PrintConfig(); return 0; }
    if (a == L"--cast-diag") { return CastDiag(); }
    if (a == L"--selftest") { return SelfTest(); }

    if (a == L"--stop") {
        std::wstring pw = argc > 2 ? argv[2] : L"";
        return DoStop(pw);
    }
    if (a == L"--start") {
        bool had = StopMarkerExists();
        ClearStopMarkers();
        DeleteFileQuiet(JoinPath(DataDir(), L"stop.token"));
        DeleteFileQuiet(JoinPath(MachineDir(), L"stop.token"));
        Say(L"[+] 已清除停止标记%s；会话桥下一次巡检（≤5s）会重新拉起，"
            L"也可以直接运行 1.exe", had ? L"" : L"（本来就没有）");
        return 0;
    }
    if (a == L"--set" && argc >= 3) {
        std::wstring kv = argv[2];
        std::wstring pw;
        for (int i = 3; i < argc; ++i) {
            std::wstring t = argv[i];
            if (t == L"--password" && i + 1 < argc) { pw = argv[++i]; }
        }
        return SetConfig(kv, pw);
    }

    Say(L"[-] 不认识的参数：%s（--help 里没写，但你可以直接看源码）", a.c_str());
    return 1;
}
