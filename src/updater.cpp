// updater.cpp - fkSeewoUpdate：一键更新器（放在 D:\1 里直接双击/命令行跑）
//
// 3.0 的更新语义：
//   1. 打 updating.flag + 投 kEvtUpdate → 新版的守护进程会自己解除关键进程标记并退出
//      （不会触发蓝屏），keeper 也跟着退；旧版没这机制，直接结束也不会有保护。
//   1.5 3.0.6 预救援：旧版如果正卡在「停止运行」里（DoStop 阻塞在 PowerGuardStop），
//      updating.flag 不会被处理，直接强杀就是关键进程 → 蓝屏。这里先写停止标记
//      （keeper 安静退出）再给 fkSeewo.PowerGuardWnd 的消息线程投 WM_QUIT，
//      让卡住的 join 返回，旧版自己走完解除保护再退出。
//   2. 等旧进程退干净（最多 ~8s），再按老办法 force kill 剩下的。
//   3. 删除所有旧版：目标目录里的 fkSeewo*/WindowGuard*/*.ini/*.old-*、隐藏运行时副本
//      （C:\Windows\...\PrintIsolationHost.exe）、%LOCALAPPDATA% 下释放的守护进程。
//   4. 释放新版 5 个文件（启动器仍然叫 1.exe，不再部署 fkSeewo.exe）。
//   5. 清 updating.flag / stopped.flag / stop.token（两端），建 SYSTEM 开机任务 /
//      直接拉起 1.exe --quiet。
//
// 载荷：资源 201..205（1.exe / fkSeewoBoot.exe / fkSeewoDaemon.exe / fkSeewoTool.exe /
//       fkSeewoTest.exe），没有内嵌资源时退回同目录 payload\ 下的同名文件。
//
// 用法：
//   fkSeewoUpdate.exe                     更新当前目录（默认就是 D:\1）
//   fkSeewoUpdate.exe --dir D:\1          指定目录
//   fkSeewoUpdate.exe --dry-run           只看计划，不动任何东西
//   fkSeewoUpdate.exe --no-restart        只换文件，不拉起
//   fkSeewoUpdate.exe --no-task           不建计划任务（有现成启动脚本时用）
//   fkSeewoUpdate.exe --keep-backup       保留 backup\ 里的旧文件
//   fkSeewoUpdate.exe --quiet             少说话（日志照写）
//
// 退出码：0 成功；10 需要管理员；11 载荷缺失；12 目录不对；13 旧进程杀不掉；
//         14 写入/校验失败；15 重启失败。
#include "common.h"
#include "selfguard.h"
using namespace fk;

#include <bcrypt.h>
#include <tlhelp32.h>
#include <shlwapi.h>

#include <cstdio>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "shlwapi.lib")

namespace {

// ---------------------------------------------------------------------------
// 载荷清单：资源 ID / 目标文件名 / 是否总是覆盖
struct Payload {
    int            id;
    const wchar_t* name;
    bool           overwrite;
};

const Payload kPayload[] = {
    // 部署形态：1.exe = 启动器（fkSeewo.exe 的内容）；会话桥保留自己的名字
    { 201, L"1.exe",             true },
    { 202, L"fkSeewoBoot.exe",   true },
    { 203, L"fkSeewoDaemon.exe", true },
    { 204, L"fkSeewoTool.exe",   true },
    { 205, L"fkSeewoTest.exe",   true },
};

bool g_quiet = false;

void Say(const wchar_t* fmt, ...) {
    wchar_t msg[2048]{};
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(msg, _countof(msg), _TRUNCATE, fmt, ap);
    va_end(ap);
    Logf(L"%s", msg);
    if (!g_quiet) wprintf(L"%s\n", msg);
}

// ---------------------------------------------------------------------------
bool ReadPayload(int id, const wchar_t* name, std::vector<unsigned char>& out) {
    out.clear();
    HRSRC res = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (res) {
        DWORD size = SizeofResource(nullptr, res);
        HGLOBAL glob = LoadResource(nullptr, res);
        if (glob && size) {
            const void* data = LockResource(glob);
            if (data) {
                out.assign((const unsigned char*)data, (const unsigned char*)data + size);
                return !out.empty();
            }
        }
    }
    // 退回同目录 payload\ 下的文件
    std::wstring alt = JoinPath(JoinPath(ExeDir(), L"payload"), name);
    return ReadAllBytes(alt, out);
}

std::wstring Sha256(const void* data, size_t size) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    std::wstring hex;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)))
        return hex;

    DWORD objLen = 0, cb = 0;
    BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cb, 0);
    std::vector<unsigned char> obj(objLen ? objLen : 256);
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, obj.data(), (ULONG)obj.size(), nullptr, 0, 0))) {
        BCryptHashData(hash, (PUCHAR)data, (ULONG)size, 0);
        unsigned char digest[32]{};
        if (BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof(digest), 0))) {
            wchar_t buf[3]{};
            for (int i = 0; i < 32; ++i) {
                _snwprintf_s(buf, _countof(buf), _TRUNCATE, L"%02x", digest[i]);
                hex += buf;
            }
        }
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return hex;
}

std::wstring Sha256File(const std::wstring& path) {
    std::vector<unsigned char> raw;
    if (!ReadAllBytes(path, raw)) return std::wstring();
    return Sha256(raw.data(), raw.size());
}

// ---------------------------------------------------------------------------
bool IsSystemAccount() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    BYTE buf[256]{};
    DWORD cb = 0;
    bool ok = false;
    if (GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &cb)) {
        auto* tu = reinterpret_cast<TOKEN_USER*>(buf);
        BYTE sys[SECURITY_MAX_SID_SIZE]{};
        DWORD sz = sizeof(sys);
        if (CreateWellKnownSid(WinLocalSystemSid, nullptr, sys, &sz))
            ok = EqualSid(tu->User.Sid, sys) != FALSE;
    }
    CloseHandle(tok);
    return ok;
}

struct ProcHit {
    DWORD        pid;
    std::wstring name;
    std::wstring path;
};

// 找旧的/正在跑的那几个进程：
//   * <dir>\1.exe（旧的会话桥/启动器）
//   * 任何 \fkSeewo\ 或 \WindowGuard\ 目录下的同名 exe（启动器 / 守护进程 / 释放出来的副本）
//   * 隐藏运行时副本（GuardIsRuntimePath）
std::vector<ProcHit> FindTargets(const std::wstring& dir) {
    std::vector<ProcHit> hits;
    DWORD self = GetCurrentProcessId();
    DWORD parent = 0;
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do {
                    if (pe.th32ProcessID == self) { parent = pe.th32ParentProcessID; break; }
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
    }

    std::wstring dirLow = ToLower(dir);
    if (!dirLow.empty() && dirLow.back() != L'\\') dirLow += L'\\';

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return hits;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            DWORD pid = pe.th32ProcessID;
            if (pid == 0 || pid == 4 || pid == self || pid == parent) continue;

            std::wstring img = ToLower(pe.szExeFile);
            std::wstring path = ToLower(ProcessImagePath(pid));

            bool hit = false;
            if (GuardIsRuntimePath(path)) {
                hit = true;                                            // 隐蔽副本也要能停
            } else if (img == L"1.exe" && !path.empty()) {
                hit = path.rfind(dirLow, 0) == 0;                      // 只认目标目录里的 1.exe
            } else if (img == L"fkseewo.exe" || img == L"fkseewodaemon.exe" ||
                       img == L"fkseewoboot.exe" || img == L"windowguard.exe" ||
                       img == L"windowguarddaemon.exe" || img == L"windowguardboot.exe") {
                hit = path.empty() ||
                      path.find(L"\\fkseewo\\") != std::wstring::npos ||
                      path.find(L"\\windowguard\\") != std::wstring::npos ||
                      path.rfind(dirLow, 0) == 0;
            }

            if (hit) hits.push_back({ pid, pe.szExeFile, path });
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return hits;
}

bool KillOne(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                           FALSE, pid);
    if (!h) return false;
    BOOL ok = TerminateProcess(h, 0);
    if (ok) WaitForSingleObject(h, 2000);
    CloseHandle(h);
    return ok != FALSE;
}

// 3.0.6 预救援：3.0.5 的 DoStop 可能卡在 PowerGuardStop（GuardWndProc 的 WM_CLOSE
// 不销毁窗口 → g_wndLoop.join() 永久阻塞），这时 updating.flag / kEvtUpdate 都没用
// （工作线程已经卡死）。先写双份停止标记让 keeper 安静退出，再给电源守护窗口的
// 消息线程投 WM_QUIT，让卡住的 join 返回；旧版会继续走完 DoStop（解除保护 → 退出），
// 于是后面的 KillAll 等到的就是「自己退干净」，而不是「强杀关键进程 → 蓝屏」。
void RescueStuckStop() {
    EnsureDir(DataDir());
    EnsureDir(MachineDir());
    const char kStop[] = "stop|update-rescue|0";
    WriteAllBytes(JoinPath(DataDir(), L"stopped.flag"), kStop, sizeof(kStop) - 1);
    WriteAllBytes(JoinPath(MachineDir(), L"stopped.flag"), kStop, sizeof(kStop) - 1);

    HWND h = FindWindowW(L"fkSeewo.PowerGuardWnd", L"fkSeewo.Power");
    if (!h) return;
    DWORD pid = 0, tid = GetWindowThreadProcessId(h, &pid);
    if (!tid) return;
    if (PostThreadMessageW(tid, WM_QUIT, 0, 0)) {
        Say(L"[i] 预救援：旧版电源守护窗口还在（pid=%lu tid=%lu），已投递 WM_QUIT，"
            L"让卡住的收尾继续走", (unsigned long)pid, (unsigned long)tid);
    }
}

// 先等它们自己体面退出（新版看到 updating.flag 会解除保护再退），再强杀
int KillAll(const std::wstring& dir) {
    int killed = 0;

    for (int i = 0; i < 20; ++i) {
        auto hits = FindTargets(dir);
        if (hits.empty()) {
            if (i > 0) Say(L"[i] 旧进程已全部退出（等待 %d 轮）", i);
            return killed;
        }
        Sleep(400);
    }

    for (int round = 0; round < 12; ++round) {
        auto hits = FindTargets(dir);
        if (hits.empty()) {
            if (round > 0) Say(L"[i] 旧进程已全部退出（共 %d 个）", killed);
            return killed;
        }
        for (auto& h : hits) {
            bool ok = KillOne(h.pid);
            Say(L"[%s] kill pid=%lu %s  %s", ok ? L"+" : L"-", (unsigned long)h.pid,
                h.name.c_str(), h.path.c_str());
            if (ok) ++killed;
        }
        Sleep(300);
    }
    auto left = FindTargets(dir);
    if (!left.empty()) {
        Say(L"[x] 还有 %d 个旧进程杀不掉", (int)left.size());
        for (auto& h : left)
            Say(L"    pid=%lu %s %s", (unsigned long)h.pid, h.name.c_str(), h.path.c_str());
        return -1;
    }
    return killed;
}

// ---------------------------------------------------------------------------
std::wstring Stamp() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t buf[64]{};
    _snwprintf_s(buf, _countof(buf), _TRUNCATE, L"%04d%02d%02d-%02d%02d%02d",
                 st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::wstring BackupDir(const std::wstring& dir) {
    return JoinPath(JoinPath(dir, L"backup"), Stamp());
}

std::wstring OldSuffix() { return L".old-" + Stamp(); }

int BackupDir(const std::wstring& dir, const std::wstring& dst) {
    EnsureDir(dst);
    static const wchar_t* kNames[] = {
        L"1.exe", L"fkSeewo.exe", L"fkSeewoDaemon.exe", L"fkSeewoBoot.exe",
        L"fkSeewoTool.exe", L"fkSeewoTest.exe", L"fkSeewo.ini", L"fkSeewoBoot.ini",
        L"WindowGuard.exe", L"WindowGuardDaemon.exe", L"WindowGuardBoot.exe",
        nullptr
    };
    int n = 0;
    for (int i = 0; kNames[i]; ++i) {
        std::wstring src = JoinPath(dir, kNames[i]);
        if (!FileExists(src)) continue;
        if (CopyFileW(src.c_str(), JoinPath(dst, kNames[i]).c_str(), FALSE)) ++n;
    }
    Say(L"[i] 旧文件已备份 %d 个 -> %s", n, dst.c_str());
    return n;
}

bool WriteFileWithRetry(const std::wstring& dst, const std::vector<unsigned char>& data,
                        std::wstring& err) {
    std::wstring tmp = dst + L".new";
    DeleteFileQuiet(tmp);
    if (!WriteAllBytes(tmp, data.data(), data.size())) {
        err = L"写临时文件失败";
        return false;
    }

    std::wstring want = Sha256(data.data(), data.size());
    std::wstring got  = Sha256File(tmp);
    if (want.empty() || want != got) {
        err = L"临时文件哈希不一致";
        DeleteFileQuiet(tmp);
        return false;
    }

    for (int i = 0; i < 12; ++i) {
        if (MoveFileExW(tmp.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING)) return true;
        DWORD e = GetLastError();
        if (e != ERROR_ACCESS_DENIED && e != ERROR_SHARING_VIOLATION && e != ERROR_USER_MAPPED_FILE) {
            break;
        }
        if (i == 3) {
            std::wstring old = dst + OldSuffix();
            MoveFileExW(dst.c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING);
        }
        Sleep(250);
    }

    if (MoveFileExW(tmp.c_str(), dst.c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT)) {
        Say(L"[!] %s 被占用，已登记重启后替换", dst.c_str());
        return true;
    }

    wchar_t buf[128]{};
    _snwprintf_s(buf, _countof(buf), _TRUNCATE, L"替换失败（%lu）", GetLastError());
    err = buf;
    return false;
}

// ---------------------------------------------------------------------------
int InstallTask(const std::wstring& dir) {
    std::wstring exe = JoinPath(dir, L"1.exe");
    std::wstring xmlPath = JoinPath(JoinPath(dir, L"backup"), L"task.xml");
    EnsureDir(JoinPath(dir, L"backup"));

    std::wstring xml;
    xml += L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n";
    xml += L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n";
    xml += L"  <RegistrationInfo><Description>fkSeewo boot bridge (1.exe)</Description>"
           L"</RegistrationInfo>\n";
    xml += L"  <Triggers><BootTrigger><Enabled>true</Enabled><Delay>PT5S</Delay>"
           L"</BootTrigger></Triggers>\n";
    xml += L"  <Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId>"
           L"<RunLevel>HighestAvailable</RunLevel></Principal></Principals>\n";
    xml += L"  <Settings>\n";
    xml += L"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n";
    xml += L"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n";
    xml += L"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n";
    xml += L"    <AllowHardTerminate>true</AllowHardTerminate>\n";
    xml += L"    <StartWhenAvailable>true</StartWhenAvailable>\n";
    xml += L"    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n";
    xml += L"    <AllowStartOnDemand>true</AllowStartOnDemand>\n";
    xml += L"    <Enabled>true</Enabled>\n";
    xml += L"    <Hidden>true</Hidden>\n";
    xml += L"    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n";
    xml += L"    <WakeToRun>false</WakeToRun>\n";
    xml += L"    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n";
    xml += L"    <Priority>7</Priority>\n";
    xml += L"  </Settings>\n";
    xml += L"  <Actions Context=\"Author\"><Exec><Command>";
    xml += exe;
    xml += L"</Command><Arguments>--quiet</Arguments></Exec></Actions>\n";
    xml += L"</Task>\n";

    // schtasks 要求 XML 为 UTF-16 带 BOM
    {
        std::wstring body = L"\xFEFF" + xml;
        if (!WriteAllBytes(xmlPath, body.c_str(), body.size() * sizeof(wchar_t))) {
            Say(L"[x] 写任务 XML 失败：%s", xmlPath.c_str());
            return -1;
        }
    }

    std::wstring cmd = L"schtasks.exe /Create /F /TN \"fkSeewo Boot\" /XML \"" + xmlPath + L"\"";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, dir.c_str(), &si, &pi)) {
        Say(L"[x] 调 schtasks 失败 %lu", GetLastError());
        return -1;
    }
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    Say(L"[%s] 计划任务 \"fkSeewo Boot\"（SYSTEM/开机）创建 rc=%lu",
        code == 0 ? L"+" : L"-", (unsigned long)code);
    if (code != 0) return -1;

    // 立刻跑一次
    std::wstring run = L"schtasks.exe /Run /TN \"fkSeewo Boot\"";
    std::vector<wchar_t> rbuf(run.begin(), run.end());
    rbuf.push_back(0);
    PROCESS_INFORMATION rpi{};
    if (CreateProcessW(nullptr, rbuf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                       nullptr, dir.c_str(), &si, &rpi)) {
        WaitForSingleObject(rpi.hProcess, 15000);
        GetExitCodeProcess(rpi.hProcess, &code);
        CloseHandle(rpi.hThread);
        CloseHandle(rpi.hProcess);
        Say(L"[%s] 立即运行任务 rc=%lu", code == 0 ? L"+" : L"-", (unsigned long)code);
        return code == 0 ? 0 : -1;
    }
    return -1;
}

bool StartDirect(const std::wstring& dir) {
    std::wstring exe = JoinPath(dir, L"1.exe");
    std::wstring cmd = L"\"" + exe + L"\" --quiet";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.c_str(), buf.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW | DETACHED_PROCESS, nullptr, dir.c_str(), &si, &pi)) {
        Say(L"[x] 直接拉起 1.exe 失败 %lu", GetLastError());
        return false;
    }
    Say(L"[+] 已直接拉起 1.exe pid=%lu（当前会话；开机自启仍需启动脚本/计划任务）",
        (unsigned long)pi.dwProcessId);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

// ---------------------------------------------------------------------------
// 删除旧版：目标目录残留、隐藏运行时副本、%LOCALAPPDATA% 释放出来的守护进程
void DeleteTree(const std::wstring& path) {
    if (!FileExists(path) && !PathIsDirectoryW(path.c_str())) return;
    std::wstring cmd = L"cmd.exe /c rmdir /s /q \"" + path + L"\"";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                       nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int CleanOldVersions(const std::wstring& dir) {
    int removed = 0;
    static const wchar_t* kStale[] = {
        L"fkSeewo.exe", L"WindowGuard.exe", L"WindowGuardDaemon.exe", L"WindowGuardBoot.exe",
        L"WindowGuardTest.exe", L"guard.ini", L"fkSeewo.ini", L"fkSeewoBoot.ini",
        nullptr
    };
    for (int i = 0; kStale[i]; ++i) {
        std::wstring p = JoinPath(dir, kStale[i]);
        if (FileExists(p) && DeleteFileW(p.c_str())) {
            Say(L"[+] 删除旧版 %s", kStale[i]);
            ++removed;
        }
    }

    // 目标目录里 *.old-* / *.new 残留
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(JoinPath(dir, L"*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            std::wstring name = fd.cFileName;
            std::wstring low = ToLower(name);
            if (low.find(L".old-") != std::wstring::npos || low.size() > 4 &&
                low.substr(low.size() - 4) == L".new") {
                if (DeleteFileW(JoinPath(dir, name).c_str())) {
                    Say(L"[+] 删除残留 %s", name.c_str());
                    ++removed;
                }
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }

    // 隐藏运行时副本（所有候选落点）
    for (const auto& root : GuardAllRuntimeRoots()) {
        if (!PathIsDirectoryW(root.c_str())) continue;
        WIN32_FIND_DATAW rfd{};
        HANDLE rh = FindFirstFileW(JoinPath(root, L"*").c_str(), &rfd);
        if (rh != INVALID_HANDLE_VALUE) {
            do {
                if (rfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                std::wstring p = JoinPath(root, rfd.cFileName);
                SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL);
                if (DeleteFileW(p.c_str())) {
                    Say(L"[+] 删除运行时副本 %s", p.c_str());
                    ++removed;
                }
            } while (FindNextFileW(rh, &rfd));
            FindClose(rh);
        }
        RemoveDirectoryW(root.c_str());
    }

    // %LOCALAPPDATA%\fkSeewo 里释放出来的守护进程
    static const wchar_t* kLocal[] = {
        L"fkSeewoDaemon.exe", L"fkSeewoDaemon.exe.new", L"fkSeewoDaemon.exe.old", nullptr
    };
    for (int i = 0; kLocal[i]; ++i) {
        std::wstring p = JoinPath(DataDir(), kLocal[i]);
        if (FileExists(p) && DeleteFileW(p.c_str())) {
            Say(L"[+] 删除旧守护进程 %s", p.c_str());
            ++removed;
        }
    }
    return removed;
}

// ---------------------------------------------------------------------------
void PrintUsage() {
    Say(L"fkSeewoUpdate %s —— 把旧版 fkSeewo / WindowGuard 换成 3.0（启动器 1.exe）\n"
        L"  fkSeewoUpdate.exe [--dir <目录>] [--dry-run] [--no-restart]\n"
        L"                    [--no-task] [--keep-backup] [--quiet]", kVersion);
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring dir;
    bool dryRun = false, noRestart = false, noTask = false, keepBackup = false;
    std::wstring argLine;

    for (int i = 1; i < argc; ++i) {
        argLine += L"\"" + std::wstring(argv[i]) + L"\" ";
        std::wstring a = argv[i];
        if (a == L"--dir" && i + 1 < argc) {
            dir = argv[++i];
            argLine += L"\"" + std::wstring(argv[i]) + L"\" ";
        }
        else if (a == L"--dry-run") dryRun = true;
        else if (a == L"--no-restart") noRestart = true;
        else if (a == L"--no-task") noTask = true;
        else if (a == L"--keep-backup") keepBackup = true;
        else if (a == L"--quiet") g_quiet = true;
        else if (a == L"--help" || a == L"-h" || a == L"/?") { PrintUsage(); return 0; }
        else Say(L"[!] 忽略未知参数：%s", a.c_str());
    }
    if (dir.empty()) dir = ExeDir();
    while (dir.size() > 3 && (dir.back() == L'\\' || dir.back() == L'/')) dir.pop_back();

    EnsureDir(dir);
    LogInit(JoinPath(dir, L"update.log"));

    Say(L"==== fkSeewoUpdate %s  %s", kVersion, dryRun ? L"[dry-run]" : L"");
    Say(L"[i] 目标目录：%s", dir.c_str());
    Say(L"[i] 当前账户：%s（SYSTEM=%d elevated=%d）",
        IsSystemAccount() ? L"SYSTEM" : L"普通/管理员", IsSystemAccount() ? 1 : 0,
        IsElevated() ? 1 : 0);

    if (!IsElevated()) {
        Say(L"[.] 需要管理员，正在提权重来");
        std::wstring args = Trim(argLine);
        if (RelaunchSelfElevated(args.empty() ? nullptr : args.c_str()))
            return 0;
        Say(L"[x] 提权失败");
        return 10;
    }

    EnablePrivilege(L"SeDebugPrivilege");
    EnablePrivilege(L"SeRestorePrivilege");
    EnablePrivilege(L"SeTakeOwnershipPrivilege");

    // 载荷预读，缺一个就整体不干活
    struct Item {
        const Payload*        p;
        std::vector<unsigned char> data;
        std::wstring          sha;
    };
    std::vector<Item> items;
    int missing = 0;
    for (const auto& p : kPayload) {
        Item it;
        it.p = &p;
        if (!ReadPayload(p.id, p.name, it.data)) {
            Say(L"[x] 载荷缺失：%s（资源 %d）", p.name, p.id);
            ++missing;
            continue;
        }
        it.sha = Sha256(it.data.data(), it.data.size());
        items.push_back(it);
    }
    if (missing) {
        Say(L"[x] 缺 %d 个载荷，放弃（请用完整打包的 fkSeewoUpdate.exe）", missing);
        return 11;
    }
    Say(L"[i] 载荷就绪：%d 个文件", (int)items.size());
    for (auto& it : items)
        Say(L"    %-20s %8d bytes  sha256=%s", it.p->name, (int)it.data.size(),
            it.sha.substr(0, 16).c_str());

    if (!FileExists(JoinPath(dir, L"1.exe")) && !FileExists(JoinPath(dir, L"WindowGuard.exe"))) {
        Say(L"[!] 目录里既没有 1.exe 也没有 WindowGuard.exe —— 仍然继续（可能是首次部署）");
    }
    for (auto& it : items) {
        std::wstring dst = JoinPath(dir, it.p->name);
        std::wstring cur = Sha256File(dst);
        Say(L"[i] %-20s 现状：%s", it.p->name,
            cur.empty() ? L"(缺失)" : (cur == it.sha ? L"已是最新" : L"需要更新"));
    }

    if (dryRun) {
        Say(L"[dry-run] 计划：打更新标记 → 等旧进程体面退出 → 删除所有旧版 → 写 %d 个文件 → %s",
            (int)items.size(), noRestart ? L"不重启" : (noTask ? L"直接拉起" : L"建 SYSTEM 计划任务并拉起"));
        return 0;
    }

    // 1) 打标：守护进程看到会解除关键进程标记再退出（不会蓝屏），keeper 也会退
    EnsureDir(DataDir());
    EnsureDir(MachineDir());
    {
        const char* txt = "updating";
        WriteAllBytes(JoinPath(DataDir(), L"updating.flag"), txt, 8);
        WriteAllBytes(JoinPath(MachineDir(), L"updating.flag"), txt, 8);
    }
    {
        HANDLE evt = OpenEventW(EVENT_MODIFY_STATE, FALSE, kEvtUpdate);
        if (evt) {
            SetEvent(evt);
            CloseHandle(evt);
            Say(L"[i] 已通知守护进程：解除保护、体面退出");
        }
    }

    // 2) 停旧的（先给 8s 自己退，再强杀）
    Say(L"---- 1/5 停止正在运行的旧版本 ----");
    RescueStuckStop();          // 3.0.5 卡在 DoStop 的实例：先解锁，别让强杀撞上关键进程
    int killed = KillAll(dir);
    if (killed < 0) {
        Say(L"[x] 旧进程还在，先手动结束再重试");
        DeleteFileQuiet(JoinPath(DataDir(), L"updating.flag"));
        DeleteFileQuiet(JoinPath(MachineDir(), L"updating.flag"));
        DeleteFileQuiet(JoinPath(DataDir(), L"stopped.flag"));
        DeleteFileQuiet(JoinPath(MachineDir(), L"stopped.flag"));
        return 13;
    }

    // 3) 备份
    Say(L"---- 2/5 备份 ----");
    std::wstring bk = BackupDir(dir);
    BackupDir(dir, bk);

    // 4) 删除所有旧版
    Say(L"---- 3/5 删除所有旧版 ----");
    int removed = CleanOldVersions(dir);
    Say(L"[i] 共删除 %d 个旧文件", removed);

    // 5) 写新文件
    Say(L"---- 4/5 写入新版本 ----");
    int bad = 0;
    for (auto& it : items) {
        std::wstring dst = JoinPath(dir, it.p->name);
        if (!it.p->overwrite && FileExists(dst)) {
            Say(L"[i] %s 已存在，保留现场配置不覆盖", it.p->name);
            continue;
        }
        std::wstring err;
        if (!WriteFileWithRetry(dst, it.data, err)) {
            Say(L"[x] %s 写入失败：%s", it.p->name, err.c_str());
            ++bad;
            continue;
        }
        std::wstring now = Sha256File(dst);
        bool ok = (now == it.sha);
        Say(L"[%s] %-20s -> %s", ok ? L"+" : L"-", it.p->name,
            now.empty() ? L"(读不回来)" : now.substr(0, 16).c_str());
        if (!ok) ++bad;
    }
    if (bad) {
        Say(L"[x] %d 个文件没写好，已保留 updating.flag，建议重跑或重启后再跑", bad);
        return 14;
    }

    // 6) 放行 + 重启
    DeleteFileQuiet(JoinPath(DataDir(), L"updating.flag"));
    DeleteFileQuiet(JoinPath(MachineDir(), L"updating.flag"));
    DeleteFileQuiet(JoinPath(DataDir(), L"stopped.flag"));
    DeleteFileQuiet(JoinPath(MachineDir(), L"stopped.flag"));
    // 3.0.6：停止令牌也算「已停止」标记（会话桥巡检会看它）。
    // 更新完必须一起清掉，否则会话桥会拒绝投递，表现为「更新后不自启」。
    DeleteFileQuiet(JoinPath(DataDir(), L"stop.token"));
    DeleteFileQuiet(JoinPath(MachineDir(), L"stop.token"));
    // 旧版明文的配置也别留着
    DeleteFileQuiet(JoinPath(DataDir(), L"fkSeewo.ini"));
    DeleteFileQuiet(JoinPath(DataDir(), L"fkSeewoBoot.ini"));
    DeleteFileQuiet(JoinPath(dir, L"fkSeewo.ini"));
    DeleteFileQuiet(JoinPath(dir, L"fkSeewoBoot.ini"));

    int rc = 0;
    Say(L"---- 5/5 拉起新版本（1.exe）----");
    if (noRestart) {
        Say(L"[i] --no-restart：没有拉起。手工跑 %s", JoinPath(dir, L"1.exe").c_str());
    } else if (IsSystemAccount()) {
        StartDirect(dir) ? (void)0 : (rc = 15);
    } else if (!noTask) {
        if (InstallTask(dir) != 0) {
            Say(L"[!] 计划任务没建起来，退回直接拉起（重启后仍需启动脚本）");
            if (!StartDirect(dir)) rc = 15;
        }
    } else {
        if (!StartDirect(dir)) rc = 15;
    }

    // 等 3 s 看看守护进程有没有起来
    Sleep(3000);
    bool alive = false;
    {
        HANDLE evt = OpenEventW(EVENT_MODIFY_STATE, FALSE, kEvtAlive);
        if (evt) { alive = true; CloseHandle(evt); }
    }
    Say(L"[%s] 守护进程存活：%s", alive ? L"+" : L"-", alive ? L"是" : L"否（看 guard.log）");

    // 备份清理：默认只留最新这一份，--keep-backup 才把历史都留着
    if (!keepBackup) {
        std::wstring root = JoinPath(dir, L"backup");
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW(JoinPath(root, L"*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                std::wstring leaf = fd.cFileName;
                if (leaf == L"." || leaf == L"..") continue;
                std::wstring full = JoinPath(root, leaf);
                if (ToLower(full) == ToLower(bk)) continue;
                DeleteTree(full);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    Say(L"[i] 本次备份：%s", bk.c_str());

    Say(L"==== 更新完成 rc=%d ====", rc);
    if (!g_quiet && !IsSystemAccount()) {
        Say(L"[i] 提示：日志 %s / %s", JoinPath(dir, L"update.log").c_str(),
            JoinPath(DataDir(), L"guard.log").c_str());
        Say(L"[i] 退出方式：托盘「停止运行」或 fkSeewoTool.exe --stop <口令>；强杀 = 蓝屏");
    }
    return rc;
}
