// cast_hook.cpp —— 注入到 SeewoServiceAssistant.exe 的「文字广播」重定向钩子
//
// 目标：不修改 resources\autoConfiguration.json、不重启管家，也能把 Hugo 通道
//       临时接到本机伪 SeewoProxyHTTP 上。
//
// 做法（v3.0.1 起）：
//   1. 守护进程先建好命名共享内存 Global\fkSeewo.CastHook 并注入本 DLL；
//      shm 里带两个端口：targetPort = 真 SeewoCore 的 SeewoProxyHTTP 端口（可能是 50049，
//      也可能被 openPortSearching 改过），port = 本机伪代理端口。
//      **不再假定 50049**：真机（已绑学校）上这个端口会变，写死就永远重定向不上。
//   2. DLL 在**本进程所有模块**的导入表里挂 ws2_32!connect / WSAConnect / WSAIoctl 和
//      mswsock!ConnectEx（旧版只挂主模块；Electron 的 node 代码在 node.dll / exe 里都可能走
//      ws2_32，挂漏一个就断不了链），再把内存里已经缓存下来的函数指针一次性全换掉；
//      只有 active=1 且目标端口 == targetPort 时才改成伪代理端口；
//   3. 守护进程用 SetTcpEntry 删掉现存连接，ws 自动重连 → 落到伪代理；
//   4. 播完把 active 清 0，再删一次连接 → 管家自己连回真 SeewoCore。
//
// 编译：cl /LD /MT /O2 cast_hook.cpp /Fe:fkSeewoCastHook.dll ws2_32.lib（x86 与 x64 各编一份）
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

namespace {

struct CastHookShared {
    volatile LONG active;      // 1 = 把 targetPort 改写成本机伪代理
    volatile LONG port;        // 伪代理端口
    volatile LONG targetPort;  // 真 SeewoCore 的 SeewoProxyHTTP 端口
    volatile LONG magic;       // 'FKC2'
};

constexpr LONG  kMagic       = 0x464B4332;   // 'FKC2'（v2 布局：带 targetPort）
constexpr DWORD kDefaultPort = 50049;

const wchar_t* kShmName = L"Global\\fkSeewo.CastHook";

HANDLE          g_map  = nullptr;
CastHookShared* g_shm  = nullptr;

using ConnectFn    = int (WSAAPI*)(SOCKET, const struct sockaddr*, int);
using WSAConnectFn = int (WSAAPI*)(SOCKET, const struct sockaddr*, int,
                                   LPWSABUF, LPWSABUF, LPQOS, LPQOS);
using ConnectExFn  = BOOL (PASCAL*)(SOCKET, const struct sockaddr*, int, PVOID, DWORD,
                                    LPDWORD, LPOVERLAPPED);
using WSAIoctlFn   = int (WSAAPI*)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD,
                                   LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);

ConnectFn    g_realConnect    = nullptr;
WSAConnectFn g_realWSAConnect = nullptr;
ConnectExFn  g_realConnectEx  = nullptr;
WSAIoctlFn   g_realWSAIoctl   = nullptr;

// WSAID_CONNECTEX（和 mswsock.h 里的定义一致）
const GUID kWsaIdConnectEx = {0x25a207b9, 0xddf3, 0x4660,
                              {0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e}};

void HookLog(const char* fmt, ...) {
    wchar_t tmp[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, tmp)) return;
    std::wstring path = std::wstring(tmp) + L"fkSeewoHook.log";
    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"a") != 0 || !f) return;
    fprintf(f, "[%lu] ", (unsigned long)GetCurrentProcessId());
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

// 真 SeewoCore 端口：shm 里没写就退回默认 50049
u_short TargetPort() {
    if (!g_shm || g_shm->magic != kMagic) return (u_short)kDefaultPort;
    LONG p = g_shm->targetPort;
    if (p <= 0 || p > 65535) return (u_short)kDefaultPort;
    return (u_short)p;
}

// 懒连接共享内存：产品流程里守护进程先建再注入，但「DLL 已在进程里、守护进程后起」
// 或者伪代理重启过的情况也会出现，所以每次 Redirect 前补一次（限速，别每次系统调用）。
void EnsureShm() {
    if (g_shm) return;
    static volatile ULONGLONG lastTry = 0;
    ULONGLONG now = GetTickCount64();
    ULONGLONG prev = lastTry;
    if (now - prev < 200) return;   // 200ms 一次，连接风暴下也不至于每次系统调用
    lastTry = now;
    HANDLE m = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, kShmName);
    if (!m) return;
    auto* p = (CastHookShared*)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(CastHookShared));
    if (p && p->magic == kMagic) {
        g_shm = p;
        g_map = m;
        HookLog("late map ok, target=%u", (unsigned)TargetPort());
    } else {
        if (p) UnmapViewOfFile(p);
        CloseHandle(m);
    }
}

bool IsSeewoCoreTarget(const struct sockaddr* a) {
    if (!a) return false;
    u_short want = TargetPort();
    if (a->sa_family == AF_INET) {
        const sockaddr_in* in = (const sockaddr_in*)a;
        return ntohl(in->sin_addr.s_addr) == 0x7F000001 && ntohs(in->sin_port) == want;
    }
    if (a->sa_family == AF_INET6) {
        const sockaddr_in6* in6 = (const sockaddr_in6*)a;
        static const unsigned char kLoop6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        static const unsigned char kV4Map[12] = {0,0,0,0,0,0,0,0,0,0,0xFF,0xFF};
        bool loop = memcmp(&in6->sin6_addr, kLoop6, 16) == 0 ||
                    (memcmp(&in6->sin6_addr, kV4Map, 12) == 0 && in6->sin6_addr.u.Byte[12] == 127);
        return loop && ntohs(in6->sin6_port) == want;
    }
    return false;
}

// 诊断：把每次 connect 的目标都记下来（只记前 16 次，避免刷日志）
void TraceConnect(const char* api, const struct sockaddr* a) {
    static LONG calls = 0;
    if (InterlockedIncrement(&calls) > 16) return;
    if (!a) {
        HookLog("%s target=null", api);
        return;
    }
    if (a->sa_family == AF_INET) {
        const sockaddr_in* in = (const sockaddr_in*)a;
        HookLog("%s target=inet %u.%u.%u.%u:%u", api, in->sin_addr.S_un.S_un_b.s_b1,
                in->sin_addr.S_un.S_un_b.s_b2, in->sin_addr.S_un.S_un_b.s_b3,
                in->sin_addr.S_un.S_un_b.s_b4, ntohs(in->sin_port));
    } else if (a->sa_family == AF_INET6) {
        const sockaddr_in6* in6 = (const sockaddr_in6*)a;
        HookLog("%s target=inet6 port=%u", api, ntohs(in6->sin6_port));
    } else {
        HookLog("%s target=family %d", api, a->sa_family);
    }
}

bool Redirect(const struct sockaddr*& name, int namelen, sockaddr_storage& storage) {
    EnsureShm();   // 共享内存可能在本 DLL 注入之后才建（重跑/重启场景），懒补一次
    if (!g_shm || g_shm->magic != kMagic || !g_shm->active || !name) return false;
    if (namelen <= 0 || namelen > (int)sizeof(storage)) return false;
    if (g_shm->port <= 0 || g_shm->port > 65535) return false;
    if (!IsSeewoCoreTarget(name)) return false;

    memcpy(&storage, name, (size_t)namelen);
    if (storage.ss_family == AF_INET) {
        ((sockaddr_in*)&storage)->sin_port = htons((u_short)g_shm->port);
    } else {
        ((sockaddr_in6*)&storage)->sin6_port = htons((u_short)g_shm->port);
    }
    name = (const struct sockaddr*)&storage;
    return true;
}

int WSAAPI HookConnect(SOCKET s, const struct sockaddr* name, int namelen) {
    sockaddr_storage storage{};
    TraceConnect("connect", name);
    if (Redirect(name, namelen, storage)) {
        static LONG once = 0;
        if (InterlockedExchange(&once, 1) == 0)
            HookLog("connect -> redirected %u -> %ld", (unsigned)TargetPort(), g_shm->port);
    }
    if (!g_realConnect) return SOCKET_ERROR;
    return g_realConnect(s, name, namelen);
}

int WSAAPI HookWSAConnect(SOCKET s, const struct sockaddr* name, int namelen,
                          LPWSABUF callerData, LPWSABUF calleeData, LPQOS sqos, LPQOS gqos) {
    sockaddr_storage storage{};
    TraceConnect("WSAConnect", name);
    Redirect(name, namelen, storage);
    if (!g_realWSAConnect) return SOCKET_ERROR;
    return g_realWSAConnect(s, name, namelen, callerData, calleeData, sqos, gqos);
}

BOOL PASCAL HookConnectEx(SOCKET s, const struct sockaddr* name, int namelen, PVOID sendBuf,
                          DWORD sendLen, LPDWORD sent, LPOVERLAPPED ov) {
    sockaddr_storage storage{};
    TraceConnect("ConnectEx", name);
    if (Redirect(name, namelen, storage)) {
        static LONG once = 0;
        if (InterlockedExchange(&once, 1) == 0) HookLog("ConnectEx -> redirected port=%ld", g_shm->port);
    }
    if (!g_realConnectEx) return FALSE;
    return g_realConnectEx(s, name, namelen, sendBuf, sendLen, sent, ov);
}

// libuv 通过 WSAIoctl 取 ConnectEx 指针：直接把它要的指针换成我们的
int WSAAPI HookWSAIoctl(SOCKET s, DWORD code, LPVOID inBuf, DWORD inLen, LPVOID outBuf,
                        DWORD outLen, LPDWORD bytesRet, LPWSAOVERLAPPED ov,
                        LPWSAOVERLAPPED_COMPLETION_ROUTINE cr) {
    if (code == SIO_GET_EXTENSION_FUNCTION_POINTER && inBuf && inLen >= sizeof(GUID) &&
        outBuf && outLen >= sizeof(void*) && memcmp(inBuf, &kWsaIdConnectEx, sizeof(GUID)) == 0) {
        *(void**)outBuf = (void*)HookConnectEx;
        if (bytesRet) *bytesRet = sizeof(void*);
        static LONG once = 0;
        if (InterlockedExchange(&once, 1) == 0) HookLog("WSAIoctl: handed out ConnectEx hook");
        return 0;
    }
    if (!g_realWSAIoctl) return SOCKET_ERROR;
    return g_realWSAIoctl(s, code, inBuf, inLen, outBuf, outLen, bytesRet, ov, cr);
}

// 把已经缓存下来的函数指针换成我们的（扫描本进程可写内存，一次遍历处理多个目标）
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
            // 跳过自己的镜像，避免改到自己的常量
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

// 在模块的导入表里，按「已解析出来的函数地址」匹配并替换。
//
// 为什么不再按模块名/函数名匹配：MSVC 的 ws2_32.lib 对 Winsock 1.1 的函数用的是
// **序号导入**（connect = ordinal 4），导入名压根不存在；Node/Electron 静态链 CRT 时
// 也可能走序号。按名字找等于把 connect 全漏掉——VM 上碰巧按名字导入才没事，真机就哑了。
// 按地址匹配：IAT 里现在指向 ws2_32!connect 的槽位，一律换成我们的 HookConnect。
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

// 遍历本进程所有模块（主 exe + node.dll + electron 的 dll），每个都按地址挂一遍。
// 旧实现只挂主模块、只按名字匹配：真机上 Electron 把 ws 调用放在别的模块里、
// 而且常常是序号导入，钩子就等于没装。
int PatchAllModules(int& modulesSeen, bool verbose,
                    const std::vector<std::pair<void*, void*>>& map) {
    modulesSeen = 0;
    int hits = 0;
    HMODULE self = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCWSTR)&PatchAllModules, &self);

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                                           GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) {
        modulesSeen = 1;
        return PatchIatByAddress((BYTE*)GetModuleHandleW(nullptr), map);
    }

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            ++modulesSeen;
            if (self && me.modBaseAddr == (BYTE*)self) continue;   // 不挂自己
            int n = PatchIatByAddress((BYTE*)me.modBaseAddr, map);
            if (n > 0) {
                hits += n;
                if (verbose) HookLog("  iat %ls: %d 处", me.szModule, n);
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return hits;
}

void Attach() {
    g_map = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, kShmName);
    if (g_map) {
        g_shm = (CastHookShared*)MapViewOfFile(g_map, FILE_MAP_ALL_ACCESS, 0, 0,
                                               sizeof(CastHookShared));
    }
    if (g_shm && g_shm->magic != kMagic) g_shm = nullptr;   // 旧版共享内存：别用

    HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
    if (!ws2) ws2 = LoadLibraryW(L"ws2_32.dll");
    if (ws2) {
        g_realConnect = (ConnectFn)GetProcAddress(ws2, "connect");
        g_realWSAConnect = (WSAConnectFn)GetProcAddress(ws2, "WSAConnect");
        g_realWSAIoctl = (WSAIoctlFn)GetProcAddress(ws2, "WSAIoctl");
    }

    // ConnectEx 不是按名字导出的：必须用 WSAIoctl 取（libuv 也是这么拿的）
    if (g_realWSAIoctl) {
        SOCKET probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (probe != INVALID_SOCKET) {
            void* fn = nullptr;
            DWORD bytes = 0;
            GUID guid = kWsaIdConnectEx;
            if (g_realWSAIoctl(probe, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof(guid),
                               &fn, sizeof(fn), &bytes, nullptr, nullptr) == 0) {
                g_realConnectEx = (ConnectExFn)fn;
            }
            closesocket(probe);
        }
    }
    if (!g_realConnectEx) {
        HMODULE msw = LoadLibraryW(L"mswsock.dll");
        if (msw) g_realConnectEx = (ConnectExFn)GetProcAddress(msw, "ConnectEx");
    }

    // 真函数 → 我们的钩子（IAT 按地址匹配 + 内存里缓存指针替换，都用这一张表）
    std::vector<std::pair<void*, void*>> map;
    if (g_realConnect) map.push_back({(void*)g_realConnect, (void*)HookConnect});
    if (g_realWSAConnect) map.push_back({(void*)g_realWSAConnect, (void*)HookWSAConnect});
    if (g_realConnectEx) map.push_back({(void*)g_realConnectEx, (void*)HookConnectEx});
    if (g_realWSAIoctl) map.push_back({(void*)g_realWSAIoctl, (void*)HookWSAIoctl});

    int modules = 0;
    int hits = PatchAllModules(modules, true, map);
    int patched = PatchCachedPointers(map);

    HookLog("attach pid=%lu bits=%d map=%d magic=%d target=%u modules=%d iat=%d cached=%d",
            (unsigned long)GetCurrentProcessId(), (int)(sizeof(void*) * 8),
            g_shm ? 1 : 0, g_shm ? (int)g_shm->magic : 0, (unsigned)TargetPort(), modules, hits,
            patched);
}

} // namespace

BOOL APIENTRY DllMain(HMODULE mod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(mod);
        Attach();
    }
    return TRUE;
}
