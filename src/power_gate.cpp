// power_gate.cpp —— shutdown.exe 的 IFEO 网关（x64）—— 3.0.5 起只在希沃发起时询问
//
// 背景：现场（教室机）真正要拦的不是老师手动关机，而是**希沃管家按学校代码下发的定时关机**。
// 逆向结论（G:\Seweosw\03-逆向\main.pretty.js）：
//   云端/管理端走 Hugo 通道下发 url = "/powerOff/confirm"
//     → 主进程弹「设备将于10秒后自动关机」倒计时窗
//     → 到点 child_process.exec("shutdown -s -f -t 0")
//   即：希沃的自动关机**只有一个执行点**：shutdown.exe（重启是 -r，见同一文件）。
//   希沃自身的 windowsApiFfi.dll 里没有 ExitWindowsEx / InitiateSystemShutdown 之类的导出。
//
// 所以网关的做法是：
//   1) 用 IFEO 把所有 shutdown.exe 的调用引到这里（任何人都会经过）；
//   2) **只向上遍历父进程链**，判断这次调用是不是希沃进程族发起的
//      （Electron 的 exec 会多一层 cmd.exe：SeewoServiceAssistant.exe → cmd.exe → shutdown.exe）；
//   3) 是希沃 → 问守护进程（命名管道），用户点「允许」才放行；
//      不是希沃 → **原样放行**，不弹窗、不打扰、不改行为；
//   4) 放行时把 %SystemRoot%\System32\shutdown.exe 复制成另一个文件名再执行 ——
//      不能直接执行原名，否则又会命中 IFEO，自己调自己无限递归。
//
// 守护进程不在（管道打不开）→ 直接放行，绝不把机器卡成关不了机。
#include <windows.h>
#include <tlhelp32.h>
#include <shellapi.h>

#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace {

const wchar_t* kPipeName = L"\\\\.\\pipe\\fkSeewo.PowerGuard";

std::wstring TempLogPath() {
    wchar_t tmp[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, tmp)) return L"";
    return std::wstring(tmp) + L"fkSeewoPowerGate.log";
}

void Log(const wchar_t* fmt, ...) {
    std::wstring path = TempLogPath();
    if (path.empty()) return;
    wchar_t buf[1200]{};
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(buf, _countof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"a") != 0 || !f) return;
    fwprintf(f, L"[%lu] %s\n", (unsigned long)GetCurrentProcessId(), buf);
    fclose(f);
}

std::wstring Lower(std::wstring s) {
    for (auto& ch : s) ch = (wchar_t)towlower(ch);
    return s;
}

// ---------------------------------------------------------------- 来源判定
// 一次快照建两张表，省得每层都开一次快照。
struct ProcTable {
    std::map<DWORD, DWORD>       parent;   // pid -> ppid
    std::map<DWORD, std::wstring> name;   // pid -> exe 文件名（小写）
};

ProcTable Snapshot() {
    ProcTable t;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return t;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            t.parent[pe.th32ProcessID] = pe.th32ParentProcessID;
            t.name[pe.th32ProcessID]   = Lower(pe.szExeFile);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return t;
}

// 名字是不是「希沃那一族」。用子串匹配，覆盖 SeewoServiceAssistant.exe /
// SeewoCore.exe / SeewoClient.exe / SeewoService.exe / SeewoFreezeUpdateAssist.exe 等；
// 排除我们自己的 fkSeewo*。
// 额外补一个名字里没有 "seewo" 的：希沃的关机执行体 `CoverShutdown.exe`
// （在 ...\Seewo\SeewoService\...\SeewoFreeze\ 下，导入 ExitWindowsEx）。
bool LooksSeewo(const std::wstring& lowerName) {
    if (lowerName.empty()) return false;
    if (lowerName.rfind(L"fkseewo", 0) == 0) return false;   // fkSeewoDaemon / fkSeewoPowerGate ...
    if (lowerName.find(L"seewo") != std::wstring::npos) return true;
    if (lowerName == L"covershutdown.exe") return true;
    return false;
}

// 从当前进程向上找，返回第一个命中的希沃进程名；没命中返回空。
std::wstring SeewoAncestor(const ProcTable& t) {
    DWORD pid = GetCurrentProcessId();
    for (int depth = 0; depth < 10; ++depth) {
        auto p = t.parent.find(pid);
        if (p == t.parent.end()) break;
        DWORD ppid = p->second;
        if (ppid == 0 || ppid == pid || ppid <= 4) break;
        auto n = t.name.find(ppid);
        if (n != t.name.end() && LooksSeewo(n->second)) return n->second;
        pid = ppid;
    }
    return L"";
}

// 命令行里有没有直接的希沃痕迹（万一进程链被切断，比如被服务宿主拉起来）。
std::wstring SeewoCmdLineHit() {
    LPWSTR cl = GetCommandLineW();
    if (!cl) return L"";
    std::wstring low = Lower(cl);
    if (low.find(L"seewo") == std::wstring::npos) return L"";
    if (low.find(L"fkseewo") != std::wstring::npos) return L"";
    return L"cmdline";
}

// 「全拦」开关：守护进程启动时按配置 PowerGuardSeewoOnly 写 HKLM\SOFTWARE\fkSeewo\PowerAll。
// 不写 / 读不到 = 只拦希沃（默认）。
bool AllSourcesRequested() {
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\fkSeewo", 0, KEY_READ, &k) != ERROR_SUCCESS)
        return false;
    DWORD v = 0, sz = sizeof(v), type = 0;
    bool all = RegQueryValueExW(k, L"PowerAll", nullptr, &type, (LPBYTE)&v, &sz) == ERROR_SUCCESS &&
               type == REG_DWORD && v != 0;
    RegCloseKey(k);
    return all;
}

// ---------------------------------------------------------------- 守护进程询问
// 管道可能正处在「上一实例刚断开、下一实例还没建好」的空档（守护进程重启/重建实例时
// 会短暂 ERROR_FILE_NOT_FOUND）。fail-open 在这里代价太大——那等于希沃的关机被放行，
// 所以先短促重试几次再认输。
HANDLE OpenGuardPipe() {
    for (int i = 0; i < 6; ++i) {
        HANDLE h = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                               0, nullptr);
        if (h != INVALID_HANDLE_VALUE) return h;
        DWORD e = GetLastError();
        if (e == ERROR_PIPE_BUSY) {
            WaitNamedPipeW(kPipeName, 800);
        } else if (e == ERROR_FILE_NOT_FOUND) {
            Sleep(120);
        } else {
            return INVALID_HANDLE_VALUE;
        }
    }
    return INVALID_HANDLE_VALUE;
}

bool AskDaemon(const wchar_t* action, const wchar_t* detail) {
    HANDLE h = OpenGuardPipe();
    if (h == INVALID_HANDLE_VALUE) {
        Log(L"pipe open failed %lu, allow", (unsigned long)GetLastError());
        return true;
    }

    wchar_t exe[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exe, _countof(exe));
    wchar_t req[1400]{};
    _snwprintf_s(req, _countof(req), _TRUNCATE, L"FKPG1\t%s\t%lu\t%s\t%s\n", action,
                 (unsigned long)GetCurrentProcessId(), exe, detail ? detail : L"");
    int n = WideCharToMultiByte(CP_UTF8, 0, req, -1, nullptr, 0, nullptr, nullptr);
    std::string out((size_t)(n > 0 ? n - 1 : 0), '\0');
    if (n > 1) WideCharToMultiByte(CP_UTF8, 0, req, -1, &out[0], n, nullptr, nullptr);

    DWORD wrote = 0, got = 0;
    bool allow = true;
    char reply = 0;
    if (WriteFile(h, out.data(), (DWORD)out.size(), &wrote, nullptr) &&
        ReadFile(h, &reply, 1, &got, nullptr) && got == 1) {
        allow = (reply == '1');
    }
    CloseHandle(h);
    Log(L"ask action=%ls allow=%d", action, allow ? 1 : 0);
    return allow;
}

std::wstring WindowsDir() {
    wchar_t win[MAX_PATH]{};
    GetWindowsDirectoryW(win, _countof(win));
    return win;
}

// 复制一份 System32\shutdown.exe 再执行，绕开 IFEO（按文件名匹配）自己调自己
bool RunRealShutdown(const std::vector<std::wstring>& args) {
    wchar_t tmp[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, tmp)) return false;
    wchar_t copy[MAX_PATH]{};
    _snwprintf_s(copy, _countof(copy), _TRUNCATE, L"%sfkShutdown_%lu.exe", tmp,
                 (unsigned long)GetCurrentProcessId());

    std::wstring src = WindowsDir() + L"\\System32\\shutdown.exe";
    DeleteFileW(copy);
    if (!CopyFileW(src.c_str(), copy, FALSE)) {
        Log(L"copy %ls failed %lu", src.c_str(), (unsigned long)GetLastError());
        return false;
    }

    std::wstring cmd = L"\"" + std::wstring(copy) + L"\"";
    for (const auto& a : args) cmd += L" " + a;

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    BOOL ok = CreateProcessW(copy, buf.data(), nullptr, nullptr, TRUE, CREATE_UNICODE_ENVIRONMENT,
                             nullptr, nullptr, &si, &pi);
    DWORD code = 1;
    if (ok) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        Log(L"CreateProcess failed %lu", (unsigned long)GetLastError());
    }
    DeleteFileW(copy);
    return ok && code == 0;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    std::vector<std::wstring> args;
    for (int i = 1; i < argc; ++i) args.push_back(argv[i]);

    // IFEO 把原始命令行整条接在 Debugger 后面，argv[1] 是「被拦截的那个程序」，
    // 不是 shutdown 的参数，必须丢掉，否则会把 `shutdown` / 路径 当成参数传给真 shutdown
    // （现场表现：真 shutdown 打印帮助并以 1 退出，关机/取消全部失效）。
    // 注意它可能是全路径、也可能是裸 `shutdown`（cmd 用短名调起时），所以判据是
    // 「不以 / 或 - 开头」而不是死比 `shutdown.exe`。
    if (!args.empty() && (args[0].empty() || (args[0][0] != L'/' && args[0][0] != L'-'))) {
        Log(L"strip argv[1]=%ls", args[0].c_str());
        args.erase(args.begin());
    }

    const wchar_t* action = L"shutdown";
    bool powerAction = false;   // 只有明确的 /s /r /l 才算电源动作
    for (const auto& a : args) {
        std::wstring low = Lower(a);
        if (low == L"/s" || low == L"-s") { action = L"shutdown"; powerAction = true; }
        else if (low == L"/r" || low == L"-r") { action = L"restart"; powerAction = true; }
        else if (low == L"/l" || low == L"-l") { action = L"logoff"; powerAction = true; }
        else if (low == L"/a" || low == L"-a") { powerAction = false; }              // 取消挂起的关机
        else if (low == L"/h" || low == L"-h") { powerAction = false; }              // 休眠不是关机
        else if (low.rfind(L"/hybrid", 0) == 0) { powerAction = false; }
        else if (low == L"/?" || low == L"-?") { powerAction = false; }
    }

    // ---- 来源判定：默认只认希沃；PowerAll=1 时退回「全拦」 ----
    ProcTable table = Snapshot();
    std::wstring seewo = SeewoAncestor(table);
    if (seewo.empty()) seewo = SeewoCmdLineHit();
    const bool fromSeewo = !seewo.empty();
    const bool allSources = AllSourcesRequested();
    const bool needAsk    = powerAction && (fromSeewo || allSources);

    Log(L"gate argc=%d action=%ls seewo=%ls all=%d ask=%d", argc, action,
        fromSeewo ? seewo.c_str() : L"-", allSources ? 1 : 0, needAsk ? 1 : 0);

    if (needAsk && !AskDaemon(action, fromSeewo ? seewo.c_str() : L"其他来源")) {
        Log(L"denied by daemon (seewo %ls)", fromSeewo ? seewo.c_str() : L"-");
        return 1;
    }
    return RunRealShutdown(args) ? 0 : 1;
}
