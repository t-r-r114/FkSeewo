// selfguard.cpp - fkSeewo 自我保护实现
#include "selfguard.h"

#include <bcrypt.h>
#include <wincrypt.h>
#include <wtsapi32.h>
#include <winternl.h>

#include <cstdlib>
#include <cwctype>
#include <intrin.h>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "wtsapi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

namespace fk {
namespace {

constexpr wchar_t kGuardClass[] = L"fkSeewo.GuardHost";
constexpr wchar_t kGuardTitle[] = L"fkSeewoGuardHost";
// 运行时副本伪装成打印栈里的真实组件 PrintIsolationHost.exe（spool 目录下不突兀）
constexpr wchar_t kRuntimeExe[] = L"PrintIsolationHost.exe";
constexpr wchar_t kStateMagic[] = L"FKG1";
constexpr wchar_t kSep = L'\x1f';
constexpr UINT_PTR kTimerVerify = 1;
constexpr UINT kVerifyIntervalMs = 15000;

// PEB 里展示给 wmic / Process Explorer「命令行」列的样子
constexpr wchar_t kFakeImage[] = L"C:\\Windows\\System32\\PrintIsolationHost.exe";
constexpr wchar_t kFakeCmd[]   = L"C:\\Windows\\System32\\PrintIsolationHost.exe";

// 与宿主进程同寿的密文状态；明文只在每次校验的调用栈里短暂存在
std::vector<BYTE> g_sealed;
std::wstring      g_payloadArg;
HANDLE            g_thread = nullptr;
HWND              g_wnd    = nullptr;

const wchar_t* kEntropyText = L"fkSeewo|selfguard|v1|9f2c41d7";
const wchar_t* kRootId      = L"{2F5A8C31-9D4B-4E77-A1C6-3B8E5D2F7A94}";

struct State {
    std::wstring       mother;
    std::wstring       sha;    // 运行时副本哈希 = 还原后的期望值
    std::wstring       root;
    unsigned long long size  = 0;
    unsigned long long mtime = 0;
    unsigned long long ctime = 0;
};

// ---------------------------------------------------------------- 小工具
bool IEquals(const std::wstring& a, const std::wstring& b) {
    return _wcsicmp(a.c_str(), b.c_str()) == 0;
}

bool HasPrefixI(const std::wstring& s, const std::wstring& prefix) {
    if (s.size() < prefix.size()) return false;
    return _wcsnicmp(s.c_str(), prefix.c_str(), prefix.size()) == 0;
}

std::wstring DirName(const std::wstring& path) {
    size_t i = path.find_last_of(L"\\/");
    return (i == std::wstring::npos) ? std::wstring() : path.substr(0, i);
}

bool DirectoryExists(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

unsigned long long FtToUll(const FILETIME& ft) {
    return ((unsigned long long)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

FILETIME UllToFt(unsigned long long v) {
    FILETIME ft{};
    ft.dwLowDateTime  = (DWORD)(v & 0xFFFFFFFFull);
    ft.dwHighDateTime = (DWORD)(v >> 32);
    return ft;
}

bool SetFileTimesRaw(const std::wstring& path, unsigned long long ctime,
                     unsigned long long mtime, bool directory) {
    DWORD flags = directory ? FILE_FLAG_BACKUP_SEMANTICS : 0;
    HANDLE h = CreateFileW(path.c_str(), FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, flags, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    FILETIME ftC = UllToFt(ctime), ftM = UllToFt(mtime), ftA = ftM;
    BOOL ok = SetFileTime(h, &ftC, &ftA, &ftM);
    CloseHandle(h);
    return ok != FALSE;
}

// ---------------------------------------------------------------- SHA-256（CNG）
std::wstring Sha256Bytes(const void* data, size_t size) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::wstring out;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)))
        return out;

    DWORD objLen = 0, cb = 0;
    BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cb, 0);
    std::vector<BYTE> obj(objLen ? objLen : 1);

    if (BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, obj.data(), (ULONG)obj.size(), nullptr, 0, 0))) {
        if (BCRYPT_SUCCESS(BCryptHashData(hash, (PUCHAR)data, (ULONG)size, 0))) {
            BYTE digest[32]{};
            if (BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof(digest), 0))) {
                static const wchar_t* kHex = L"0123456789abcdef";
                out.resize(64);
                for (int i = 0; i < 32; ++i) {
                    out[i * 2]     = kHex[digest[i] >> 4];
                    out[i * 2 + 1] = kHex[digest[i] & 0xF];
                }
            }
        }
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return out;
}

std::wstring Sha256File(const std::wstring& path) {
    std::vector<unsigned char> raw;
    if (!ReadAllBytes(path, raw)) return std::wstring();
    return Sha256Bytes(raw.data(), raw.size());
}

// ---------------------------------------------------------------- DPAPI 密封
bool Seal(const std::wstring& text, std::vector<BYTE>& out) {
    DATA_BLOB in{};
    in.pbData = (BYTE*)text.data();
    in.cbData = (DWORD)(text.size() * sizeof(wchar_t));
    DATA_BLOB entropy{};
    entropy.pbData = (BYTE*)kEntropyText;
    entropy.cbData = (DWORD)(wcslen(kEntropyText) * sizeof(wchar_t));
    DATA_BLOB blob{};
    if (!CryptProtectData(&in, L"fkSeewo", &entropy, nullptr, nullptr,
                          CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &blob))
        return false;
    out.assign(blob.pbData, blob.pbData + blob.cbData);
    LocalFree(blob.pbData);
    return true;
}

bool Unseal(const std::vector<BYTE>& sealed, std::wstring& text) {
    if (sealed.empty()) return false;
    DATA_BLOB in{};
    in.pbData = (BYTE*)sealed.data();
    in.cbData = (DWORD)sealed.size();
    DATA_BLOB entropy{};
    entropy.pbData = (BYTE*)kEntropyText;
    entropy.cbData = (DWORD)(wcslen(kEntropyText) * sizeof(wchar_t));
    DATA_BLOB blob{};
    if (!CryptUnprotectData(&in, nullptr, &entropy, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &blob))
        return false;
    text.assign((const wchar_t*)blob.pbData, blob.cbData / sizeof(wchar_t));
    SecureZeroMemory(blob.pbData, blob.cbData);
    LocalFree(blob.pbData);
    return true;
}

// ---------------------------------------------------------------- Base64
std::wstring ToBase64(const std::vector<BYTE>& data) {
    DWORD len = 0;
    if (!CryptBinaryToStringW(data.data(), (DWORD)data.size(),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &len))
        return std::wstring();
    std::wstring out(len, L'\0');
    if (!CryptBinaryToStringW(data.data(), (DWORD)data.size(),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, &out[0], &len))
        return std::wstring();
    out.resize(wcslen(out.c_str()));
    return out;
}

bool FromBase64(const std::wstring& text, std::vector<BYTE>& out) {
    DWORD len = 0;
    if (!CryptStringToBinaryW(text.c_str(), 0, CRYPT_STRING_BASE64, nullptr, &len, nullptr, nullptr))
        return false;
    out.resize(len);
    if (!CryptStringToBinaryW(text.c_str(), 0, CRYPT_STRING_BASE64, out.data(), &len, nullptr, nullptr)) {
        out.clear();
        return false;
    }
    out.resize(len);
    return true;
}

// ---------------------------------------------------------------- 状态串
std::wstring Serialize(const State& st) {
    std::wstring s;
    s += kStateMagic; s += kSep;
    s += st.mother;   s += kSep;
    s += st.sha;      s += kSep;
    s += std::to_wstring(st.size);  s += kSep;
    s += std::to_wstring(st.mtime); s += kSep;
    s += std::to_wstring(st.ctime); s += kSep;
    s += st.root;
    return s;
}

bool Parse(const std::wstring& text, State& st) {
    std::vector<std::wstring> f;
    std::wstring cur;
    for (wchar_t c : text) {
        if (c == kSep) { f.push_back(cur); cur.clear(); }
        else cur.push_back(c);
    }
    f.push_back(cur);
    if (f.size() < 7 || f[0] != kStateMagic) return false;
    st.mother = f[1];
    st.sha    = f[2];
    st.size   = _wcstoui64(f[3].c_str(), nullptr, 10);
    st.mtime  = _wcstoui64(f[4].c_str(), nullptr, 10);
    st.ctime  = _wcstoui64(f[5].c_str(), nullptr, 10);
    st.root   = f[6];
    return !st.mother.empty() && !st.sha.empty();
}

bool LoadState(State& st) {
    std::wstring text;
    if (!Unseal(g_sealed, text)) return false;
    bool ok = Parse(text, st);
    if (!text.empty()) SecureZeroMemory(&text[0], text.size() * sizeof(wchar_t));
    return ok;
}

// ---------------------------------------------------------------- 进程名伪装
void ReplaceUnicodeString(UNICODE_STRING& us, const wchar_t* text) {
    if (!text) return;
    SIZE_T bytes = (wcslen(text) + 1) * sizeof(wchar_t);
    if (bytes > 0xFFFF) return;
    wchar_t* buf = (wchar_t*)HeapAlloc(GetProcessHeap(), 0, bytes);
    if (!buf) return;
    memcpy(buf, text, bytes);
    us.Buffer = buf;
    us.Length = (USHORT)(bytes - sizeof(wchar_t));
    us.MaximumLength = (USHORT)bytes;
}

void ApplyPebMasquerade() {
#if defined(_M_X64)
    PEB* peb = (PEB*)__readgsqword(0x60);
#else
    PEB* peb = (PEB*)__readfsdword(0x30);
#endif
    if (!peb || !peb->ProcessParameters) return;
    // 只改「对外展示」的两个字符串：wmic / Process Explorer 的命令行列会读这里，
    // 而 GetModuleFileNameW / 模块链表仍是真实路径，keeper 与还原逻辑不受影响。
    ReplaceUnicodeString(peb->ProcessParameters->ImagePathName, kFakeImage);
    ReplaceUnicodeString(peb->ProcessParameters->CommandLine, kFakeCmd);
    Logf(L"guard: PEB masquerade -> %s", kFakeCmd);
}

// ---------------------------------------------------------------- 落点
std::wstring WindowsDir() {
    wchar_t buf[MAX_PATH]{};
    UINT n = GetWindowsDirectoryW(buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L"C:\\Windows";
    return std::wstring(buf, n);
}

std::vector<std::wstring> Roots() {
    std::vector<std::wstring> v;
    std::wstring win = WindowsDir();
    std::wstring sys32 = JoinPath(win, L"System32");

    // 主落点：PowerShell 模块目录下的 GUID 子项（实测不被 Defender 路径签名命中）
    v.push_back(JoinPath(JoinPath(JoinPath(JoinPath(sys32, L"WindowsPowerShell"), L"v1.0"), L"Modules"), kRootId));
    // 备选 1：打印驱动包目录（spool\drivers\x64\3 下本来就有各种 exe/dll）
    v.push_back(JoinPath(JoinPath(JoinPath(JoinPath(sys32, L"spool"), L"drivers"), L"x64"), JoinPath(L"3", kRootId)));
    // 备选 2/3：拿不到 C:\Windows 写权限时退到 ProgramData / LocalAppData
    v.push_back(JoinPath(JoinPath(MachineDir(), L"Caches"), kRootId));
    v.push_back(JoinPath(JoinPath(DataDir(), L"Caches"), kRootId));
    return v;
}

bool HardenDir(const std::wstring& dir) {
    if (!EnsureDir(dir)) return false;
    // 只保留隐藏属性：SYSTEM 属性 + 系统目录 + 可执行文件是 HIPS 的高敏组合
    SetFileAttributesW(dir.c_str(), FILE_ATTRIBUTE_HIDDEN);
    return true;
}

bool InstallOne(const std::wstring& root, const std::wstring& selfSha, std::wstring& target) {
    target = JoinPath(root, kRuntimeExe);
    Logf(L"guard: install dir begin");
    if (!HardenDir(root)) { Logf(L"guard: harden dir failed"); return false; }
    Logf(L"guard: install dir ok, target=%s", target.c_str());

    bool needCopy = true;
    if (FileExists(target)) needCopy = !IEquals(Sha256File(target), selfSha);

    Logf(L"guard: needcopy=%d", needCopy ? 1 : 0);
    if (needCopy) {
        std::wstring self = ExePath();
        std::wstring tmp = target + L".new";
        DeleteFileQuiet(tmp);
        if (!CopyFileW(self.c_str(), tmp.c_str(), FALSE)) { Logf(L"guard: copy failed %lu", (unsigned long)GetLastError()); return false; }
        Logf(L"guard: copy ok");
        SetFileAttributesW(tmp.c_str(), FILE_ATTRIBUTE_NORMAL);

        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (GetFileAttributesExW(self.c_str(), GetFileExInfoStandard, &fad))
            SetFileTimesRaw(tmp, FtToUll(fad.ftCreationTime), FtToUll(fad.ftLastWriteTime), false);

        if (!MoveFileExW(tmp.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            Logf(L"guard: move failed %lu", (unsigned long)GetLastError());
            DeleteFileQuiet(tmp);
            return false;
        }
        Logf(L"guard: move ok");
    }

    SetFileAttributesW(target.c_str(), FILE_ATTRIBUTE_HIDDEN);
    Logf(L"guard: install verify begin");
    std::wstring got = Sha256File(target);
    Logf(L"guard: install verify hash=%s", got.c_str());
    return IEquals(got, selfSha);
}

bool SpawnRuntime(const std::wstring& target, const State& st, DWORD* pidOut) {
    Logf(L"guard: spawn begin target=%s", target.c_str());
    std::vector<BYTE> sealed;
    if (!Seal(Serialize(st), sealed)) return false;
    std::wstring b64 = ToBase64(sealed);
    if (b64.empty()) return false;

    std::wstring cmd = L"\"" + target + L"\" --guard " + b64;
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::wstring workDir = DirName(target);

    if (!CreateProcessW(target.c_str(), buf.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                        nullptr, workDir.c_str(), &si, &pi)) {
        Logf(L"guard: spawn failed err=%lu target=%s", (unsigned long)GetLastError(), target.c_str());
        return false;
    }
    CloseHandle(pi.hThread);

    // 起不来的副本会立刻退出；活着的守护进程会一直运行
    DWORD wait = WaitForSingleObject(pi.hProcess, 900);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);

    bool ok = (wait == WAIT_TIMEOUT) || (code == 0);
    if (pidOut) *pidOut = pi.dwProcessId;
    if (!ok) Logf(L"guard: runtime exited early code=%lu at %s", (unsigned long)code, target.c_str());
    return ok;
}

// ---------------------------------------------------------------- 校验 / 还原
bool UpdatingOrStopped() {
    return FileExists(JoinPath(DataDir(), L"updating.flag")) ||
           FileExists(JoinPath(MachineDir(), L"updating.flag")) ||
           FileExists(JoinPath(DataDir(), L"stopped.flag"));
}

bool MotherIntact(const State& st, std::wstring& reason) {
    if (!FileExists(st.mother)) { reason = L"missing"; return false; }
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(st.mother.c_str(), GetFileExInfoStandard, &fad)) {
        reason = L"unreadable";
        return false;
    }
    unsigned long long size = ((unsigned long long)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
    if (size != st.size) { reason = L"size-changed"; return false; }
    std::wstring sha = Sha256File(st.mother);
    if (sha.empty() || !IEquals(sha, st.sha)) { reason = L"hash-changed"; return false; }
    reason = L"ok";
    return true;
}

bool RestoreMother(const State& st, const std::wstring& reason, const wchar_t* trigger) {
    std::wstring dir = DirName(st.mother);
    if (dir.empty() || !DirectoryExists(dir)) {
        Logf(L"guard: %s -> %s，母本目录不可用，挂起", trigger, reason.c_str());
        return false;
    }

    std::wstring selfSha = Sha256File(ExePath());
    if (!IEquals(selfSha, st.sha)) {
        Logf(L"guard: 副本自身哈希与记录不一致，拒绝写回（self=%s want=%s）",
             selfSha.c_str(), st.sha.c_str());
        return false;
    }

    for (int attempt = 1; attempt <= 3; ++attempt) {
        std::wstring tmp = st.mother + L".guard.tmp";
        DeleteFileQuiet(tmp);
        if (!CopyFileW(ExePath().c_str(), tmp.c_str(), FALSE)) {
            Logf(L"guard: restore copy failed err=%lu", (unsigned long)GetLastError());
            Sleep(120);
            continue;
        }
        SetFileAttributesW(tmp.c_str(), FILE_ATTRIBUTE_NORMAL);
        SetFileTimesRaw(tmp, st.ctime, st.mtime, false);

        bool moved = false;
        if (FileExists(st.mother)) {
            SetFileAttributesW(st.mother.c_str(), FILE_ATTRIBUTE_NORMAL);
            moved = ReplaceFileW(st.mother.c_str(), tmp.c_str(), nullptr,
                                 REPLACEFILE_IGNORE_MERGE_ERRORS, nullptr, nullptr) != FALSE;
            if (!moved)
                moved = MoveFileExW(tmp.c_str(), st.mother.c_str(), MOVEFILE_REPLACE_EXISTING) != FALSE;
        } else {
            moved = MoveFileExW(tmp.c_str(), st.mother.c_str(), MOVEFILE_REPLACE_EXISTING) != FALSE;
        }

        if (!moved) {
            Logf(L"guard: restore move failed err=%lu attempt=%d", (unsigned long)GetLastError(), attempt);
            DeleteFileQuiet(tmp);
            Sleep(120);
            continue;
        }

        SetFileAttributesW(st.mother.c_str(), FILE_ATTRIBUTE_NORMAL);
        std::wstring got = Sha256File(st.mother);
        if (IEquals(got, st.sha)) {
            Logf(L"guard: %s -> 母本已还原（%s，第 %d 次尝试）%s",
                 trigger, reason.c_str(), attempt, st.mother.c_str());
            return true;
        }
        Logf(L"guard: restore verify failed want=%s got=%s attempt=%d",
             st.sha.c_str(), got.c_str(), attempt);
        Sleep(120);
    }

    Logf(L"guard: %s -> 还原失败（%s）", trigger, reason.c_str());
    return false;
}

void GuardCheck(const wchar_t* trigger) {
    State st;
    if (!LoadState(st)) {
        Logf(L"guard: %s -> 状态解密失败", trigger);
        return;
    }
    if (IEquals(st.mother, ExePath())) return;      // 自身就是母本，无需回写
    if (UpdatingOrStopped()) {
        Logf(L"guard: %s -> 更新/停止标记存在，跳过校验", trigger);
        return;
    }

    std::wstring reason;
    if (MotherIntact(st, reason)) return;
    Logf(L"guard: %s -> 母本异常（%s）%s", trigger, reason.c_str(), st.mother.c_str());
    RestoreMother(st, reason, trigger);
}

// ---------------------------------------------------------------- 守护窗口
void (*g_sessionEndHook)() = nullptr;

LRESULT CALLBACK GuardWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_QUERYENDSESSION:
        Logf(L"guard: WM_QUERYENDSESSION");
        // 这里不再直接 DoStop：电源守护接管时这只是"有人在请求关机"，用户可能拒绝。
        // 真正结束会话时 WM_ENDSESSION(wParam=TRUE) 会把守护停掉。
        GuardCheck(L"wm_queryendsession");
        return TRUE;                                  // 先还原母本，放行与否交给电源守护窗口
    case WM_ENDSESSION:
        if (wParam) {
            if (g_sessionEndHook) g_sessionEndHook();
            GuardCheck(L"wm_endsession");
        }
        return 0;
    case WM_POWERBROADCAST:
        if (wParam == PBT_APMSUSPEND) {
            Logf(L"guard: PBT_APMSUSPEND");
            GuardCheck(L"wm_pbt_apmsuspend");
        } else if (wParam == PBT_APMRESUMEAUTOMATIC || wParam == PBT_APMRESUMESUSPEND) {
            GuardCheck(L"wm_pbt_resume");
        }
        return TRUE;
    case WM_WTSSESSION_CHANGE:
        if (wParam == WTS_SESSION_LOGOFF) {
            Logf(L"guard: WTS_SESSION_LOGOFF");
            GuardCheck(L"wm_wts_logoff");
        } else if (wParam == WTS_SESSION_LOCK) {
            GuardCheck(L"wm_wts_lock");
        }
        return 0;
    case WM_DEVICECHANGE:
        GuardCheck(L"wm_devicechange");
        return 0;
    case WM_TIMER:
        if (wParam == kTimerVerify) GuardCheck(L"timer");
        return 0;
    case WM_CLOSE:
        return 0;                                     // 守护窗口不允许被外部关掉
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

DWORD WINAPI GuardThreadProc(LPVOID) {
    WNDCLASSEXW wc{};
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = GuardWndProc;
    wc.hInstance     = GetModuleHandleW(nullptr);
    wc.lpszClassName = kGuardClass;
    if (!RegisterClassExW(&wc)) {
        Logf(L"guard: RegisterClassEx failed %lu", (unsigned long)GetLastError());
        return 1;
    }

    // 必须是顶层窗口（HWND_MESSAGE 收不到广播的关机/睡眠消息），但永不显示
    g_wnd = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, kGuardClass, kGuardTitle,
                            WS_POPUP, 0, 0, 0, 0, nullptr, nullptr,
                            wc.hInstance, nullptr);
    if (!g_wnd) {
        Logf(L"guard: CreateWindowEx failed %lu", (unsigned long)GetLastError());
        return 1;
    }
    WTSRegisterSessionNotification(g_wnd, NOTIFY_FOR_THIS_SESSION);
    SetTimer(g_wnd, kTimerVerify, kVerifyIntervalMs, nullptr);

    // 启动即校验一次：副本起来之前母本就被动过也能立刻补回
    GuardCheck(L"startup");

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

} // namespace

// ---------------------------------------------------------------- 公共 API
std::wstring GuardRuntimeRoot() { return Roots().front(); }
std::vector<std::wstring> GuardAllRuntimeRoots() { return Roots(); }

std::wstring GuardRuntimeExePath() { return JoinPath(GuardRuntimeRoot(), kRuntimeExe); }

bool GuardIsRuntimePath(const std::wstring& path) {
    std::wstring p = path;
    for (auto& r : Roots()) {
        std::wstring root = r;
        if (!root.empty() && root.back() != L'\\') root += L'\\';
        if (HasPrefixI(p, root)) return true;
    }
    return false;
}

bool GuardIsOnSystemDrive(const std::wstring& path) {
    wchar_t sys[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"SystemDrive", sys, MAX_PATH);
    if (n == 0) return true;
    if (path.size() < 2 || path[1] != L':') return true;
    return towlower(path[0]) == towlower(sys[0]);
}

std::wstring GuardArgValue(const std::wstring& args, const wchar_t* name) {
    std::wstring key = name;
    size_t pos = 0;
    while ((pos = args.find(key, pos)) != std::wstring::npos) {
        size_t after = pos + key.size();
        bool boundary = (pos == 0) || iswspace(args[pos - 1]);
        if (boundary && after < args.size() && args[after] == L'=') {
            size_t b = after + 1;
            size_t e = b;
            while (e < args.size() && !iswspace(args[e])) ++e;
            return args.substr(b, e - b);
        }
        if (boundary && after < args.size() && iswspace(args[after])) {
            size_t b = after;
            while (b < args.size() && iswspace(args[b])) ++b;
            if (b >= args.size()) return std::wstring();
            if (args[b] == L'"') {
                size_t e = args.find(L'"', b + 1);
                if (e == std::wstring::npos) return args.substr(b + 1);
                return args.substr(b + 1, e - b - 1);
            }
            size_t e = b;
            while (e < args.size() && !iswspace(args[e])) ++e;
            return args.substr(b, e - b);
        }
        pos = after;
    }
    return std::wstring();
}

static bool ParseGuardPayload(const std::wstring& args, State& st) {
    std::wstring b64 = GuardArgValue(args, L"--guard");
    if (b64.empty()) return false;
    std::vector<BYTE> sealed;
    if (!FromBase64(b64, sealed) || sealed.empty()) return false;
    std::wstring text;
    if (!Unseal(sealed, text) || !Parse(text, st)) return false;
    if (!text.empty()) SecureZeroMemory(&text[0], text.size() * sizeof(wchar_t));
    g_sealed = sealed;
    g_payloadArg = L"--guard " + b64;
    return true;
}

bool GuardAdoptState(const std::wstring& args) {
    State st;
    if (!ParseGuardPayload(args, st)) return false;
    Logf(L"guard: state adopted mother=%s sha=%s", st.mother.c_str(), st.sha.c_str());
    return true;
}

bool GuardStartFromCommandLine(const std::wstring& args) {
    std::wstring b64 = GuardArgValue(args, L"--guard");
    if (b64.empty()) return false;

    State st;
    if (!ParseGuardPayload(args, st)) {
        Logf(L"guard: --guard 载荷解码/解密失败");
        return false;
    }

    if (!GuardIsRuntimePath(ExePath()))
        Logf(L"guard: 注意：当前进程不在隐蔽落点运行：%s", ExePath().c_str());

    // keeper 是哨兵，不参与外观伪装（它的命令行要保留 --keeper 便于排障/更新器识别）
    if (args.find(L"--keeper") == std::wstring::npos) ApplyPebMasquerade();

    g_thread = CreateThread(nullptr, 0, GuardThreadProc, nullptr, 0, nullptr);
    Logf(L"guard: armed mother=%s sha=%s root=%s thread=%p",
         st.mother.c_str(), st.sha.c_str(), st.root.c_str(), (void*)g_thread);
    return true;
}

bool GuardRelocateIfNeeded(const std::wstring& args, const std::wstring& motherPath) {
    std::wstring self = ExePath();
    Logf(L"guard: relocate check self=%s motherArg=%s", self.c_str(), motherPath.c_str());
    if (GuardIsRuntimePath(self)) return false;
    if (args.find(L"--keeper") != std::wstring::npos) return false;

    std::wstring mother = motherPath;
    bool nonSystem = !GuardIsOnSystemDrive(self);
    if (mother.empty() && !nonSystem) return false;
    if (!mother.empty() && !FileExists(mother)) {
        Logf(L"guard: 指定母本不存在（%s），改用自身", mother.c_str());
        mother.clear();
        if (!nonSystem) return false;
    }
    if (mother.empty()) mother = self;

    State st;
    st.mother = mother;
    st.sha    = Sha256File(self);
    st.size   = 0;
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(self.c_str(), GetFileExInfoStandard, &fad)) {
        st.size  = ((unsigned long long)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
        st.mtime = FtToUll(fad.ftLastWriteTime);
        st.ctime = FtToUll(fad.ftCreationTime);
    }
    if (st.sha.empty()) return false;

    for (auto& root : Roots()) {
        std::wstring target;
        Logf(L"guard: install try root=%s", root.c_str());
        if (!InstallOne(root, st.sha, target)) {
            Logf(L"guard: 落点不可用 %s", root.c_str());
            continue;
        }
        st.root = root;
        DWORD pid = 0;
        if (SpawnRuntime(target, st, &pid)) {
            Logf(L"guard: 已移交运行时副本 pid=%lu mother=%s root=%s",
                 (unsigned long)pid, mother.c_str(), root.c_str());
            return true;
        }
    }
    Logf(L"guard: 所有落点都失败，留在原地运行（无守护）");
    return false;
}

std::wstring GuardCurrentPayloadArg() { return g_payloadArg; }

void GuardVerifyNow(const wchar_t* trigger) {
    GuardCheck(trigger ? trigger : L"manual");
}

void GuardMasqueradeSelf() { ApplyPebMasquerade(); }

void GuardSetSessionEndHook(void (*fn)()) { g_sessionEndHook = fn; }

int GuardSimulate(const std::wstring& kind) {
    HWND h = FindWindowW(kGuardClass, kGuardTitle);
    if (!h) return 2;
    if (kind == L"queryendsession")      SendMessageW(h, WM_QUERYENDSESSION, 0, 0);
    else if (kind == L"endsession")      SendMessageW(h, WM_ENDSESSION, 1, 0);
    else if (kind == L"suspend")         SendMessageW(h, WM_POWERBROADCAST, PBT_APMSUSPEND, 0);
    else if (kind == L"logoff")          SendMessageW(h, WM_WTSSESSION_CHANGE, WTS_SESSION_LOGOFF, 0);
    else return 3;
    return 0;
}

} // namespace fk
