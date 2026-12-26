// injector.cpp - 注入器（x86 / x64 两个版本编同一份源码）
//
//   fkSeewoInject.exe / fkSeewoInject64.exe <pid> <dll 路径>
//   退出码：0 成功 / 2 参数错 / 3 OpenProcess 失败 / 4 分配失败 / 5 注入失败
//
// 为什么必须按目标位数各编一份：64 位进程里的 kernel32!LoadLibraryW 地址不能拿去做
// 32 位目标进程的远程线程入口（反过来也一样），必须由同位数进程完成注入。
// 真机上的希沃管家有 x86（1.6.7）也有 x64 构建，cast.cpp 会按 TargetIs64(pid) 选。   
#include <windows.h>

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cwchar>

namespace {

const char* kLog = "C:\\ProgramData\\fkSeewo\\cast_inject.log";

void Logf(const char* fmt, ...) {
    FILE* f = nullptr;
    if (fopen_s(&f, kLog, "a") != 0 || !f) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

void EnableDebugPrivilege() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid)) {
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    }
    CloseHandle(tok);
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) return 2;

    DWORD pid = (DWORD)_wtoi(argv[1]);
    const wchar_t* dll = argv[2];
    if (!pid || !dll || !*dll) return 2;

    EnableDebugPrivilege();

    HANDLE proc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                  PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                              FALSE, pid);
    if (!proc) {
        Logf("pid=%lu open=%lu", (unsigned long)pid, (unsigned long)GetLastError());
        return 3;
    }

    SIZE_T bytes = (wcslen(dll) + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(proc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        Logf("pid=%lu alloc=%lu", (unsigned long)pid, (unsigned long)GetLastError());
        CloseHandle(proc);
        return 4;
    }

    bool ok = WriteProcessMemory(proc, remote, dll, bytes, nullptr) != FALSE;
    DWORD lastErr = ok ? 0 : GetLastError();
    DWORD threadRet = 0;
    if (ok) {
        auto loadLib = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),
                                                              "LoadLibraryW");
        HANDLE th = loadLib ? CreateRemoteThread(proc, nullptr, 0, loadLib, remote, 0, nullptr)
                            : nullptr;
        if (th) {
            WaitForSingleObject(th, 5000);
            GetExitCodeThread(th, &threadRet);
            ok = (threadRet != 0);
            CloseHandle(th);
        } else {
            lastErr = GetLastError();
            ok = false;
        }
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
    }

    if (!ok) {
        Logf("pid=%lu write/thread=%lu ret=%lu path=%ls", (unsigned long)pid,
             (unsigned long)lastErr, (unsigned long)threadRet, dll);
    }
    CloseHandle(proc);
    return ok ? 0 : 5;
}
