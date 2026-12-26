// power_hook.cpp —— 关机 / 重启 / 注销 拦截钩子（注入到会话内的用户进程）
//
// 为什么不用 WM_QUERYENDSESSION 就完事：那条路是「系统已经开始关机了，问应用同不同意」，
// Windows 会弹自己的"被阻止"界面，而且拿不到"这次到底是关机还是重启"。这里在**调用源头**
// 拦截，请求根本到不了系统，再弹我们自己的窗口问，用户确认后才按原样放行。
//
// 挂哪些函数（按已解析地址匹配 IAT，再补 GetProcAddress 与内存里的缓存指针）：
//   user32!ExitWindowsEx                         ← 开始菜单 / 第三方程序 / 注销
//   advapi32!InitiateSystemShutdownW / ExW / A / ExA
//   advapi32!InitiateShutdownW / A
//   ntdll!NtShutdownSystem                       ← 直接调 Native API 的
// 放行时调原函数；拒绝时返回 FALSE + ERROR_CANCELLED（NTSTATUS 版本返回 STATUS_CANCELLED）。
//
// 与守护进程的 IPC：命名管道 \\.\pipe\fkSeewo.PowerGuard
//   请求： FKPG1\t<action>\t<pid>\t<exe>\t<detail>\n
//   应答： '1' 放行 / '0' 拒绝
//   管道打不开（守护进程没跑 / 正在退出）→ **放行**。宁可少拦一次，也不能把机器关不了机。
//
// 编译：cl /LD /MT /O2 power_hook.cpp /Fe:fkSeewoPowerHook.dll（x86 与 x64 各一份）
#include <windows.h>
#include <tlhelp32.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace {

const wchar_t* kPipeName = L"\\\\.\\pipe\\fkSeewo.PowerGuard";

// 嵌套调用保护：InitiateSystemShutdownEx 内部会走 ExitWindowsEx，
// 外层已经问过就不许再问一次（thread_local：每个线程各一份）。
thread_local bool g_bypass = false;

void HookLog(const char* fmt, ...) {
    wchar_t tmp[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, tmp)) return;
    std::wstring path = std::wstring(tmp) + L"fkSeewoPowerHook.log";
    std::string u8;
    {
        char buf[1024]{};
        va_list ap;
        va_start(ap, fmt);
        _vsnprintf_s(buf, _countof(buf), _TRUNCATE, fmt, ap);
        va_end(ap);
        u8 = buf;
    }
    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"a") != 0 || !f) return;
    fprintf(f, "[%lu] %s\n", (unsigned long)GetCurrentProcessId(), u8.c_str());
    fclose(f);
}

bool AskDaemon(const wchar_t* action, const wchar_t* detail) {
    HANDLE h = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_PIPE_BUSY) {
            if (!WaitNamedPipeW(kPipeName, 800)) {
                HookLog("pipe busy, allow");
                return true;
            }
            h = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED,
                            nullptr);
        }
        if (h == INVALID_HANDLE_VALUE) {
            HookLog("pipe open failed %lu, allow", (unsigned long)GetLastError());
            return true;
        }
    }

    wchar_t exe[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exe, _countof(exe));
    wchar_t req[1200]{};
    _snwprintf_s(req, _countof(req), _TRUNCATE, L"FKPG1\t%s\t%lu\t%s\t%s\n", action,
                 (unsigned long)GetCurrentProcessId(), exe, detail ? detail : L"");

    int n = WideCharToMultiByte(CP_UTF8, 0, req, -1, nullptr, 0, nullptr, nullptr);
    std::string out((size_t)(n > 0 ? n - 1 : 0), '\0');
    if (n > 1) WideCharToMultiByte(CP_UTF8, 0, req, -1, &out[0], n, nullptr, nullptr);

    DWORD wrote = 0, got = 0;
    bool allow = true;
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) {
        CloseHandle(h);
        return true;
    }
    ResetEvent(ov.hEvent);
    if (!WriteFile(h, out.data(), (DWORD)out.size(), &wrote, &ov)) {
        if (GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(h, &ov, &wrote, TRUE);
    }
    bool writeOk = (wrote == out.size());
    if (!writeOk) HookLog("pipe write short, allow");

    bool deny = false;
    if (writeOk) {
        char reply = 0;
        ResetEvent(ov.hEvent);
        if (!ReadFile(h, &reply, 1, &got, &ov)) {
            if (GetLastError() == ERROR_IO_PENDING) {
                DWORD wr = WaitForSingleObject(ov.hEvent, 120000);   // 最多等 2 分钟
                if (wr == WAIT_OBJECT_0) GetOverlappedResult(h, &ov, &got, FALSE);
                else {
                    CancelIoEx(h, &ov);
                    HookLog("pipe wait timeout -> deny");
                    deny = true;
                }
            }
        }
        if (!deny) {
            if (got == 1) allow = (reply == '1');
            else { HookLog("pipe read failed -> allow"); allow = true; }
        }
    }
    CloseHandle(ov.hEvent);
    CloseHandle(h);
    if (deny) return false;
    HookLog("ask action=%ls allow=%d", action, allow ? 1 : 0);
    return allow;
}

// ---------------------------------------------------------------------------
// 真函数指针
using ExitWindowsExFn = BOOL(WINAPI*)(UINT, DWORD);
using InitShutdownFn  = BOOL(WINAPI*)(LPWSTR, LPWSTR, DWORD, BOOL, BOOL, DWORD);   // InitiateSystemShutdownExW
using InitShutdownAFn = BOOL(WINAPI*)(LPSTR, LPSTR, DWORD, BOOL, BOOL, DWORD);      // InitiateSystemShutdownExA
using InitShutdown5Fn  = BOOL(WINAPI*)(LPWSTR, LPWSTR, DWORD, BOOL, BOOL);          // InitiateSystemShutdownW
using InitShutdown5AFn = BOOL(WINAPI*)(LPSTR, LPSTR, DWORD, BOOL, BOOL);            // InitiateSystemShutdownA

#ifndef SHUTDOWN_RESTART
#define SHUTDOWN_RESTART   0x00000001
#define SHUTDOWN_POWEROFF  0x00000002
#endif
using InitiateShutdownWFn = DWORD(WINAPI*)(LPWSTR, LPWSTR, DWORD, DWORD, DWORD);
using InitiateShutdownAFn = DWORD(WINAPI*)(LPSTR, LPSTR, DWORD, DWORD, DWORD);
using NtShutdownFn = LONG(NTAPI*)(ULONG);
// NtInitiatePowerAction(ACTION, MIN_STATE, FLAGS, ASYNC) / NtSetSystemPowerState(ACTION, MIN_STATE, FLAGS)
// POWER_ACTION：4=关机 5=重启 6=断电；2=睡眠 3=休眠（不能拦）
using GetProcAddressFn = FARPROC(WINAPI*)(HMODULE, LPCSTR);
using NtInitiatePowerFn = LONG(NTAPI*)(ULONG, ULONG, ULONG, BOOLEAN);
using NtSetPowerStateFn = LONG(NTAPI*)(ULONG, ULONG, ULONG);

ExitWindowsExFn     g_exitWindows       = nullptr;
InitShutdownFn      g_initShutdownExW   = nullptr;
InitShutdownAFn     g_initShutdownExA   = nullptr;
InitShutdown5Fn     g_initShutdownW     = nullptr;
InitShutdown5AFn    g_initShutdownA     = nullptr;
InitiateShutdownWFn g_initiateW         = nullptr;
InitiateShutdownAFn g_initiateA         = nullptr;
NtShutdownFn        g_ntShutdown        = nullptr;
NtInitiatePowerFn   g_ntInitiatePower   = nullptr;
GetProcAddressFn    g_realGetProcAddress = nullptr;
NtSetPowerStateFn   g_ntSetPowerState   = nullptr;

// ---------------------------------------------------------------------------
// 钩子实现
BOOL WINAPI HookExitWindowsEx(UINT flags, DWORD reason) {
    if (!g_exitWindows) return FALSE;
    if (g_bypass) return g_exitWindows(flags, reason);

    const wchar_t* action = (flags & EWX_REBOOT)      ? L"restart"
                            : (flags & EWX_SHUTDOWN)   ? L"shutdown"
                            : (flags & EWX_POWEROFF)   ? L"poweroff"
                            : (flags & EWX_LOGOFF)     ? L"logoff"
                                                       : L"shutdown";
    g_bypass = true;
    bool allow = AskDaemon(action, L"希沃进程内 ExitWindowsEx");
    g_bypass = false;
    if (!allow) {
        SetLastError(ERROR_CANCELLED);
        return FALSE;
    }
    return g_exitWindows(flags, reason);
}

BOOL WINAPI HookInitiateSystemShutdownExW(LPWSTR machine, LPWSTR msg, DWORD timeout,
                                          BOOL force, BOOL reboot, DWORD reason) {
    if (!g_initShutdownExW) return FALSE;
    if (g_bypass) return g_initShutdownExW(machine, msg, timeout, force, reboot, reason);
    g_bypass = true;
    bool allow = AskDaemon(reboot ? L"restart" : L"shutdown", L"希沃进程内 InitiateSystemShutdownExW");
    g_bypass = false;
    if (!allow) {
        SetLastError(ERROR_CANCELLED);
        return FALSE;
    }
    return g_initShutdownExW(machine, msg, timeout, force, reboot, reason);
}

BOOL WINAPI HookInitiateSystemShutdownExA(LPSTR machine, LPSTR msg, DWORD timeout, BOOL force,
                                          BOOL reboot, DWORD reason) {
    if (!g_initShutdownExA) return FALSE;
    if (g_bypass) return g_initShutdownExA(machine, msg, timeout, force, reboot, reason);
    g_bypass = true;
    bool allow = AskDaemon(reboot ? L"restart" : L"shutdown", L"希沃进程内 InitiateSystemShutdownExA");
    g_bypass = false;
    if (!allow) {
        SetLastError(ERROR_CANCELLED);
        return FALSE;
    }
    return g_initShutdownExA(machine, msg, timeout, force, reboot, reason);
}

BOOL WINAPI HookInitiateSystemShutdownW(LPWSTR machine, LPWSTR msg, DWORD timeout, BOOL force,
                                        BOOL reboot) {
    if (!g_initShutdownW) return FALSE;
    if (g_bypass) return g_initShutdownW(machine, msg, timeout, force, reboot);
    g_bypass = true;
    bool allow = AskDaemon(reboot ? L"restart" : L"shutdown", L"希沃进程内 InitiateSystemShutdownW");
    g_bypass = false;
    if (!allow) {
        SetLastError(ERROR_CANCELLED);
        return FALSE;
    }
    return g_initShutdownW(machine, msg, timeout, force, reboot);
}

BOOL WINAPI HookInitiateSystemShutdownA(LPSTR machine, LPSTR msg, DWORD timeout, BOOL force,
                                        BOOL reboot) {
    if (!g_initShutdownA) return FALSE;
    if (g_bypass) return g_initShutdownA(machine, msg, timeout, force, reboot);
    g_bypass = true;
    bool allow = AskDaemon(reboot ? L"restart" : L"shutdown", L"希沃进程内 InitiateSystemShutdownA");
    g_bypass = false;
    if (!allow) {
        SetLastError(ERROR_CANCELLED);
        return FALSE;
    }
    return g_initShutdownA(machine, msg, timeout, force, reboot);
}

DWORD WINAPI HookInitiateShutdownW(LPWSTR machine, LPWSTR msg, DWORD grace, DWORD flags,
                                   DWORD reason) {
    if (!g_initiateW) return ERROR_CALL_NOT_IMPLEMENTED;
    if (g_bypass) return g_initiateW(machine, msg, grace, flags, reason);
    const wchar_t* action = (flags & SHUTDOWN_RESTART)  ? L"restart"
                            : (flags & SHUTDOWN_POWEROFF) ? L"shutdown"
                                                          : L"shutdown";
    g_bypass = true;
    bool allow = AskDaemon(action, L"希沃进程内 InitiateShutdownW");
    g_bypass = false;
    if (!allow) return ERROR_CANCELLED;
    return g_initiateW(machine, msg, grace, flags, reason);
}

DWORD WINAPI HookInitiateShutdownA(LPSTR machine, LPSTR msg, DWORD grace, DWORD flags,
                                   DWORD reason) {
    if (!g_initiateA) return ERROR_CALL_NOT_IMPLEMENTED;
    if (g_bypass) return g_initiateA(machine, msg, grace, flags, reason);
    const wchar_t* action = (flags & SHUTDOWN_RESTART)  ? L"restart"
                            : (flags & SHUTDOWN_POWEROFF) ? L"shutdown"
                                                          : L"shutdown";
    g_bypass = true;
    bool allow = AskDaemon(action, L"希沃进程内 InitiateShutdownA");
    g_bypass = false;
    if (!allow) return ERROR_CANCELLED;
    return g_initiateA(machine, msg, grace, flags, reason);
}

// kernel32/advapi32 的关机最终都会落到这两条 Native API：
// 就算调用方用 GetProcAddress 动态取了 ExitWindowsEx，内部这一跳仍在我们的 IAT 补丁上。
// 运行期 GetProcAddress 取地址的调用方：把取到的指针换成我们的
LONG NTAPI HookNtShutdownSystem(ULONG action);          // 前置声明（下面才定义）
LONG NTAPI HookNtInitiatePowerAction(ULONG, ULONG, ULONG, BOOLEAN);
LONG NTAPI HookNtSetSystemPowerState(ULONG, ULONG, ULONG);
FARPROC WINAPI HookGetProcAddress(HMODULE mod, LPCSTR name) {
    if (!g_realGetProcAddress) return nullptr;
    FARPROC real = g_realGetProcAddress(mod, name);
    if (!name || !real) return real;
    struct Map { const char* fn; void* hook; void* real; };
    const Map maps[] = {
        {"ExitWindowsEx", (void*)HookExitWindowsEx, (void*)g_exitWindows},
        {"InitiateSystemShutdownExW", (void*)HookInitiateSystemShutdownExW, (void*)g_initShutdownExW},
        {"InitiateSystemShutdownExA", (void*)HookInitiateSystemShutdownExA, (void*)g_initShutdownExA},
        {"InitiateSystemShutdownW", (void*)HookInitiateSystemShutdownW, (void*)g_initShutdownW},
        {"InitiateSystemShutdownA", (void*)HookInitiateSystemShutdownA, (void*)g_initShutdownA},
        {"InitiateShutdownW", (void*)HookInitiateShutdownW, (void*)g_initiateW},
        {"InitiateShutdownA", (void*)HookInitiateShutdownA, (void*)g_initiateA},
        {"NtShutdownSystem", (void*)HookNtShutdownSystem, (void*)g_ntShutdown},
        {"NtInitiatePowerAction", (void*)HookNtInitiatePowerAction, (void*)g_ntInitiatePower},
        {"NtSetSystemPowerState", (void*)HookNtSetSystemPowerState, (void*)g_ntSetPowerState},
    };
    for (const auto& m : maps) {
        if (!m.real || strcmp(name, m.fn) != 0) continue;
        if ((void*)real != m.real) continue;
        HookLog("GetProcAddress(%s) -> hook", name);
        return (FARPROC)m.hook;
    }
    return real;
}

LONG NTAPI HookNtInitiatePowerAction(ULONG action, ULONG minState, ULONG flags, BOOLEAN async) {
    if (!g_ntInitiatePower) return (LONG)0xC0000001L;
    if (g_bypass) return g_ntInitiatePower(action, minState, flags, async);
    if (action < 4 || action > 6) return g_ntInitiatePower(action, minState, flags, async);  // 睡/休眠放行
    g_bypass = true;
    bool allow = AskDaemon(action == 5 ? L"restart" : L"shutdown", L"希沃进程内 NtInitiatePowerAction");
    g_bypass = false;
    if (!allow) return (LONG)0xC0000022L;
    return g_ntInitiatePower(action, minState, flags, async);
}

LONG NTAPI HookNtSetSystemPowerState(ULONG action, ULONG minState, ULONG flags) {
    if (!g_ntSetPowerState) return (LONG)0xC0000001L;
    if (g_bypass) return g_ntSetPowerState(action, minState, flags);
    if (action < 4 || action > 6) return g_ntSetPowerState(action, minState, flags);
    g_bypass = true;
    bool allow = AskDaemon(action == 5 ? L"restart" : L"shutdown", L"希沃进程内 NtSetSystemPowerState");
    g_bypass = false;
    if (!allow) return (LONG)0xC0000022L;
    return g_ntSetPowerState(action, minState, flags);
}

LONG NTAPI HookNtShutdownSystem(ULONG action) {
    if (!g_ntShutdown) return (LONG)0xC0000001L;   // STATUS_UNSUCCESSFUL
    if (g_bypass) return g_ntShutdown(action);
    g_bypass = true;
    bool allow = AskDaemon(action == 1 ? L"restart" : L"shutdown", L"希沃进程内 NtShutdownSystem");
    g_bypass = false;
    if (!allow) return (LONG)0xC0000022L;          // STATUS_ACCESS_DENIED
    return g_ntShutdown(action);
}

// ---------------------------------------------------------------------------
// IAT 按地址替换（序号导入也能命中）+ 缓存指针一次扫描
int PatchIatByAddress(BYTE* base, const std::vector<std::pair<void*, void*>>& map) {
    if (!base || map.empty()) return 0;
    auto dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    auto nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress || dir.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR)) return 0;
    auto imp = (IMAGE_IMPORT_DESCRIPTOR*)(base + dir.VirtualAddress);

    int n = 0;
    for (; imp->Name; ++imp) {
        if (!imp->FirstThunk) continue;
        auto ft = (IMAGE_THUNK_DATA*)(base + imp->FirstThunk);
        for (; ft->u1.Function; ++ft) {
            void* cur = (void*)ft->u1.Function;
            for (const auto& kv : map) {
                if (!kv.first || cur != kv.first) continue;
                DWORD oldProtect = 0;
                if (VirtualProtect(&ft->u1.Function, sizeof(void*), PAGE_READWRITE, &oldProtect)) {
                    ft->u1.Function = (ULONG_PTR)kv.second;
                    VirtualProtect(&ft->u1.Function, sizeof(void*), oldProtect, &oldProtect);
                    ++n;
                }
                break;
            }
        }
    }
    return n;
}

int PatchCachedPointers(const std::vector<std::pair<void*, void*>>& map) {
    if (map.empty()) return 0;
    int patched = 0;
    BYTE* addr = nullptr;
    MEMORY_BASIC_INFORMATION mbi{};
    HMODULE self = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCWSTR)&PatchCachedPointers, &self);

    while (VirtualQuery(addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        DWORD prot = mbi.Protect & 0xFF;
        bool writable = mbi.State == MEM_COMMIT &&
                        (prot == PAGE_READWRITE || prot == PAGE_WRITECOPY ||
                         prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY);
        if (writable && mbi.RegionSize && mbi.RegionSize < (128u << 20)) {
            bool mine = self && (BYTE*)mbi.BaseAddress >= (BYTE*)self &&
                        (BYTE*)mbi.BaseAddress < (BYTE*)self + 0x4000000;
            if (!mine) {
                DWORD old = 0;
                if (VirtualProtect(mbi.BaseAddress, mbi.RegionSize, PAGE_READWRITE, &old)) {
                    BYTE* p = (BYTE*)mbi.BaseAddress;
                    for (SIZE_T i = 0; i + sizeof(void*) <= mbi.RegionSize; i += sizeof(void*)) {
                        void* cur = *(void**)(p + i);
                        for (const auto& kv : map) {
                            if (kv.first && cur == kv.first) {
                                *(void**)(p + i) = kv.second;
                                ++patched;
                                break;
                            }
                        }
                    }
                    VirtualProtect(mbi.BaseAddress, mbi.RegionSize, old, &old);
                }
            }
        }
        BYTE* next = (BYTE*)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }
    return patched;
}

void Attach() {
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    HMODULE a32 = GetModuleHandleW(L"advapi32.dll");
    HMODULE ntd = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");

    if (u32) g_exitWindows = (ExitWindowsExFn)GetProcAddress(u32, "ExitWindowsEx");
    if (a32) {
        g_initShutdownExW = (InitShutdownFn)GetProcAddress(a32, "InitiateSystemShutdownExW");
        g_initShutdownExA = (InitShutdownAFn)GetProcAddress(a32, "InitiateSystemShutdownExA");
        g_initShutdownW   = (InitShutdown5Fn)GetProcAddress(a32, "InitiateSystemShutdownW");
        g_initShutdownA   = (InitShutdown5AFn)GetProcAddress(a32, "InitiateSystemShutdownA");
        g_initiateW       = (InitiateShutdownWFn)GetProcAddress(a32, "InitiateShutdownW");
        g_initiateA       = (InitiateShutdownAFn)GetProcAddress(a32, "InitiateShutdownA");
    }
    if (k32) g_realGetProcAddress = (GetProcAddressFn)GetProcAddress(k32, "GetProcAddress");
    if (ntd) {
        g_ntShutdown = (NtShutdownFn)GetProcAddress(ntd, "NtShutdownSystem");
        g_ntInitiatePower = (NtInitiatePowerFn)GetProcAddress(ntd, "NtInitiatePowerAction");
        g_ntSetPowerState = (NtSetPowerStateFn)GetProcAddress(ntd, "NtSetSystemPowerState");
    }

    std::vector<std::pair<void*, void*>> map;
    if (g_exitWindows) map.push_back({(void*)g_exitWindows, (void*)HookExitWindowsEx});
    if (g_initShutdownExW) map.push_back({(void*)g_initShutdownExW, (void*)HookInitiateSystemShutdownExW});
    if (g_initShutdownExA) map.push_back({(void*)g_initShutdownExA, (void*)HookInitiateSystemShutdownExA});
    if (g_initShutdownW) map.push_back({(void*)g_initShutdownW, (void*)HookInitiateSystemShutdownW});
    if (g_initShutdownA) map.push_back({(void*)g_initShutdownA, (void*)HookInitiateSystemShutdownA});
    if (g_initiateW) map.push_back({(void*)g_initiateW, (void*)HookInitiateShutdownW});
    if (g_initiateA) map.push_back({(void*)g_initiateA, (void*)HookInitiateShutdownA});
    if (g_ntShutdown) map.push_back({(void*)g_ntShutdown, (void*)HookNtShutdownSystem});
    if (g_ntInitiatePower) map.push_back({(void*)g_ntInitiatePower, (void*)HookNtInitiatePowerAction});
    if (g_ntSetPowerState) map.push_back({(void*)g_ntSetPowerState, (void*)HookNtSetSystemPowerState});


    // 经验（VM 实测）：把 GetProcAddress 挂进 explorer 的几百个模块 IAT 会让它反复崩溃；
    // 运行期取地址的调用方靠下面的"缓存指针扫描"兜住即可（程序通常把地址存在全局变量/结构体里）。
    int modules = 0, hits = 0;
    HMODULE self = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCWSTR)&Attach, &self);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                                           GetCurrentProcessId());
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                ++modules;
                if (self && me.modBaseAddr == (BYTE*)self) continue;
                hits += PatchIatByAddress((BYTE*)me.modBaseAddr, map);
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }

    // 补一遍"已经缓存下来的函数指针"：程序在**注入之前**就用 GetProcAddress 取好地址、
    // 存在全局变量里，IAT 与 GetProcAddress 钩子都碰不到；只能扫一遍可写内存，
    // 把值恰好等于关机 API 地址的槽位换掉（只扫这几个地址，不扫 GetProcAddress）。
    int cached = PatchCachedPointers(map);

    HookLog("attach bits=%d modules=%d iat=%d cached=%d exitwe=%d init=%d nt=%d",
            (int)(sizeof(void*) * 8), modules, hits, cached, g_exitWindows ? 1 : 0,
            g_initShutdownExW ? 1 : 0, g_ntShutdown ? 1 : 0);
    HookLog("attach native npower=%d nset=%d", g_ntInitiatePower ? 1 : 0, g_ntSetPowerState ? 1 : 0);
}

} // namespace

DWORD WINAPI AttachThread(LPVOID) {
    // 绝不能在 DllMain 里做 Toolhelp 快照 / 改内存保护：那时还持有加载器锁，
    // 复杂进程（explorer / 浏览器）很容易在关机或卸载 DLL 时崩掉。
    Attach();
    return 0;
}

BOOL APIENTRY DllMain(HMODULE mod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(mod);
        HANDLE th = CreateThread(nullptr, 0, AttachThread, nullptr, 0, nullptr);
        if (th) CloseHandle(th);
    }
    return TRUE;
}
