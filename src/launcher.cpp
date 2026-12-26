// launcher.cpp - fkSeewo 启动器（部署名 1.exe）
//
// 双击运行（UAC 里点是）后：
//   1. 把自己提到管理员（清单 requireAdministrator，拿不到就 runas 重开）
//   2. 把「所有程序 + 程序工作目录 + 隐藏运行时目录」加进 Windows Defender 白名单
//   3. 清掉旧版的明文配置（fkSeewo.ini / fkSeewoBoot.ini / guard.ini）
//   4. 从自身资源里「释放」守护进程到 %LOCALAPPDATA%\fkSeewo\ 并隐藏启动
//   5. 启动器本身立刻退场，不占窗口、不留控制台
//
// 3.0：配置改为内置密文（托盘设置改），连点触发退役，守护进程带托盘与结束进程保护。
#include "common.h"
#include "selfguard.h"
using namespace fk;

#include <tlhelp32.h>
#include <vector>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")

namespace {

constexpr int IDR_DAEMON = 101;

std::wstring DaemonPath() { return JoinPath(DataDir(), L"fkSeewoDaemon.exe"); }

// 把内嵌的守护进程释放到磁盘；内容一致就不动（避免覆盖正在运行的 exe）
bool ReleaseDaemon(const std::wstring& dst) {
    HRSRC res = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_DAEMON), RT_RCDATA);
    if (!res) {
        Logf(L"release: no embedded daemon resource");
        return false;
    }
    DWORD size = SizeofResource(nullptr, res);
    HGLOBAL glob = LoadResource(nullptr, res);
    if (!glob || size == 0) return false;
    const void* data = LockResource(glob);
    if (!data) return false;

    std::vector<unsigned char> cur;
    if (ReadAllBytes(dst, cur) && cur.size() == (size_t)size &&
        memcmp(cur.data(), data, size) == 0) {
        Logf(L"release: up-to-date (%u bytes)", size);
        return true;
    }

    std::wstring tmp = dst + L".new";
    if (!WriteAllBytes(tmp, data, size)) {
        Logf(L"release: write temp failed (%lu)", (unsigned long)GetLastError());
        return false;
    }
    if (MoveFileExW(tmp.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        Logf(L"release: written %u bytes -> %s", size, dst.c_str());
        return true;
    }
    std::wstring old = dst + L".old";
    MoveFileExW(dst.c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING);
    if (MoveFileExW(tmp.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        Logf(L"release: replaced -> %s", dst.c_str());
        return true;
    }
    Logf(L"release: move failed (%lu)", (unsigned long)GetLastError());
    return false;
}

// 没有内嵌资源时（比如只拷了 exe 没编译资源）退回同目录拷贝
bool ReleaseFromSibling(const std::wstring& dst) {
    std::wstring src = JoinPath(ExeDir(), L"fkSeewoDaemon.exe");
    if (!FileExists(src)) return false;
    if (ToLower(src) == ToLower(dst)) return true;
    if (!CopyFileW(src.c_str(), dst.c_str(), FALSE)) return false;
    Logf(L"release: copied sibling %s", src.c_str());
    return true;
}

bool DaemonAlive() {
    HANDLE evt = OpenEventW(EVENT_MODIFY_STATE, FALSE, kEvtAlive);
    if (!evt) return false;
    CloseHandle(evt);
    return true;
}

// 1.x 的守护进程用的是 WindowGuard.* 命名对象，不处理会让新版“看起来已在运行”
void KillLegacyDaemon() {
    static const wchar_t* kNames[] = { L"windowguarddaemon.exe", nullptr };
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD self = GetCurrentProcessId();
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == self || pe.th32ProcessID == 0) continue;
            std::wstring img = ToLower(pe.szExeFile);
            bool hit = false;
            for (int i = 0; kNames[i]; ++i)
                if (img == kNames[i]) { hit = true; break; }
            if (!hit) continue;

            std::wstring path = ToLower(ProcessImagePath(pe.th32ProcessID));
            bool ours = path.find(L"\\windowguard\\") != std::wstring::npos ||
                        path.find(L"\\fkseewo\\") != std::wstring::npos;
            if (!ours) continue;

            HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
            if (h) {
                TerminateProcess(h, 0);
                CloseHandle(h);
                Logf(L"launcher: killed legacy daemon pid=%lu", (unsigned long)pe.th32ProcessID);
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

// 3.0 起配置不再落明文：升级时把老版本的 ini 全清掉
void PurgePlaintextConfig() {
    static const wchar_t* kNames[] = {
        L"fkSeewo.ini", L"fkSeewoBoot.ini", L"guard.ini", L"WindowGuard.ini", nullptr
    };
    int n = 0;
    for (int i = 0; kNames[i]; ++i) {
        if (DeleteFileQuiet(JoinPath(DataDir(), kNames[i]))) ++n;
        if (DeleteFileQuiet(JoinPath(ExeDir(), kNames[i]))) ++n;
        if (DeleteFileQuiet(JoinPath(MachineDir(), kNames[i]))) ++n;
    }
    if (n) Logf(L"launcher: 清掉 %d 个旧明文配置文件", n);
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR lpCmdLine, int) {
    std::wstring args = lpCmdLine ? lpCmdLine : L"";

    std::wstring dataDir = DataDir();
    EnsureDir(dataDir);
    LogInit(JoinPath(dataDir, L"guard.log"));
    Logf(L"launcher start elevated=%d args=\"%s\"", IsElevated() ? 1 : 0, args.c_str());

    // ---- 0. 单实例 ----
    // 机器启动脚本 + GPO + 计划任务可能同时拉起两个 1.exe；两个启动器抢着
    // 「释放/替换守护进程」时，后来者会遇到正在运行的 exe 被占用，从而误报
    // 「找不到守护进程本体」。用一个全局互斥量把并发拉平。
    HANDLE instMx = CreateMutexW(nullptr, TRUE, L"Global\\fkSeewo.Launcher");
    bool instOwner = instMx && GetLastError() != ERROR_ALREADY_EXISTS;
    if (!instOwner) {
        Logf(L"launcher: 另一个启动器正在处理，直接退出");
        if (instMx) CloseHandle(instMx);
        return 0;
    }
    struct InstGuard {
        HANDLE h;
        ~InstGuard() { if (h) CloseHandle(h); }
    } instGuard{instMx};

    // ---- 1. 管理员权限 ----
    if (!IsElevated()) {
        Logf(L"launcher: not elevated, relaunching with runas");
        if (RelaunchSelfElevated(args.empty() ? nullptr : args.c_str())) return 0;
        MessageBoxW(nullptr, L"需要管理员权限才能压制希沃锁屏窗口并保护进程。",
                    L"fkSeewo", MB_ICONERROR | MB_OK);
        return 2;
    }

    EnablePrivilege(L"SeDebugPrivilege");

    // ---- 1.5 部署形态 1.exe = 启动器：SYSTEM / session 0 下先交给会话桥 ----
    DWORD sid = CurrentSessionId();
    if (sid == 0) {
        std::wstring bridge = JoinPath(ExeDir(), L"fkSeewoBoot.exe");
        if (FileExists(bridge) && ToLower(bridge) != ToLower(ExePath())) {
            Logf(L"launcher: session 0 -> delegate to bridge %s", bridge.c_str());
            std::wstring bcmd = L"\"" + bridge + L"\" --quiet";
            std::vector<wchar_t> bbuf(bcmd.begin(), bcmd.end());
            bbuf.push_back(0);
            STARTUPINFOW bsi{};
            bsi.cb = sizeof(bsi);
            bsi.dwFlags = STARTF_USESHOWWINDOW;
            bsi.wShowWindow = SW_HIDE;
            PROCESS_INFORMATION bpi{};
            BOOL ok = CreateProcessW(bridge.c_str(), bbuf.data(), nullptr, nullptr, FALSE,
                                     CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, nullptr,
                                     ExeDir().c_str(), &bsi, &bpi);
            if (ok) {
                CloseHandle(bpi.hThread);
                CloseHandle(bpi.hProcess);
                return 0;
            }
            Logf(L"launcher: bridge start failed %lu", (unsigned long)GetLastError());
        } else {
            Logf(L"launcher: session 0 但没有 fkSeewoBoot.exe，无法投递到交互会话");
        }
    }

    // ---- 2. Defender 白名单挪到守护进程里异步做（PowerShell 每次要几秒，
    //         放在这里会把「开机到开始压制」整体拖慢 5~15 秒）----

    // ---- 3. 清掉旧明文配置 ----
    PurgePlaintextConfig();

    // ---- 4. 已有守护进程在跑：直接收工 ----
    // 正在运行的 exe 无法被替换，旧版启动器会在这里误报「找不到守护进程本体」。
    if (DaemonAlive()) {
        Logf(L"launcher: daemon already running, skip release/start");
        return 0;
    }

    // ---- 5. 释放守护进程 ----
    std::wstring daemon = DaemonPath();
    bool released = ReleaseDaemon(daemon);
    if (!released) released = ReleaseFromSibling(daemon);
    if (!released) {
        if (DaemonAlive()) {
            Logf(L"launcher: 释放失败，但守护进程已在运行（继续）");
            return 0;
        }
        Logf(L"launcher: daemon unavailable (resource + sibling both failed)");
        MessageBoxW(nullptr,
                    L"找不到守护进程本体。\n\n"
                    L"1) 1.exe 里应该内嵌 fkSeewoDaemon.exe（资源缺失说明这个 1.exe 不完整）；\n"
                    L"2) 同目录也应有 fkSeewoDaemon.exe。\n\n"
                    L"日志：%LOCALAPPDATA%\\fkSeewo\\guard.log",
                    L"fkSeewo", MB_ICONERROR | MB_OK);
        return 3;
    }
    if (!FileExists(daemon)) {
        Logf(L"launcher: daemon file still missing: %s", daemon.c_str());
        return 3;
    }

    // ---- 6. 清场 + 隐藏启动守护进程，自己退场 ----
    KillLegacyDaemon();
    // 显式启动 = 恢复运行：把「已停止」标记和上一次的停止令牌清干净。
    // 3.0.6：标记是双写的（%LOCALAPPDATA% + %ProgramData%），两份都要清，
    // 否则会话桥（SYSTEM）会一直认为用户按过停止、拒绝投递。
    ClearStopMarkers();
    DeleteFileQuiet(JoinPath(DataDir(), L"stop.token"));
    DeleteFileQuiet(JoinPath(MachineDir(), L"stop.token"));
    Logf(L"launcher: 已清除停止标记（显式启动 → 恢复运行）");

    // 自我保护：启动器本身在 C 盘外时，把同目录的守护进程备份登记为「母本」，
    // 由守护进程投放到 C:\Windows 隐蔽目录并从副本运行，关机/睡眠/注销前校验还原母本。
    std::wstring childArgs;
    std::wstring sibling = JoinPath(ExeDir(), L"fkSeewoDaemon.exe");
    if (!GuardIsOnSystemDrive(ExePath()) && FileExists(sibling) &&
        ToLower(sibling) != ToLower(daemon)) {
        childArgs = L" --guard-mother \"" + sibling + L"\"";
        Logf(L"launcher: guard mother = %s", sibling.c_str());
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};

    std::wstring cmd = L"\"" + daemon + L"\"" + childArgs;
    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(0);

    DWORD flags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
    if (!CreateProcessW(daemon.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE,
                        flags, nullptr, dataDir.c_str(), &si, &pi)) {
        Logf(L"launcher: CreateProcess failed %lu", (unsigned long)GetLastError());
        return 4;
    }
    CloseHandle(pi.hThread);

    DWORD wait = WaitForSingleObject(pi.hProcess, 300);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);

    bool ok = DaemonAlive();
    Logf(L"launcher: spawned daemon wait_state=%lu active=%d alive=%d",
         (unsigned long)wait, code == STILL_ACTIVE ? 1 : 0, ok ? 1 : 0);

    if (args.find(L"--notify") != std::wstring::npos) {
        if (ok)
            MessageBoxW(nullptr,
                        L"守护进程已在后台运行。\n\n"
                        L"• 锁屏窗口一出现就被按下去\n"
                        L"• 托盘图标右键：设置 / 停止运行（要口令）、还原 / 暂停\n"
                        L"• 安全退出：托盘「停止运行」或 fkSeewoTool.exe --stop <口令>\n"
                        L"• 强杀进程 = 系统蓝屏（这是故意的）\n\n"
                        L"日志：%LOCALAPPDATA%\\fkSeewo\\guard.log",
                        L"fkSeewo", MB_ICONINFORMATION | MB_OK);
        else
            MessageBoxW(nullptr, L"守护进程启动后立刻退出了，请看 "
                                  L"%LOCALAPPDATA%\\fkSeewo\\guard.log。",
                        L"fkSeewo", MB_ICONWARNING | MB_OK);
    }
    return ok ? 0 : 5;
}
