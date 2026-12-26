// embedded.h - 内嵌载荷的访问层
//
// 所有二进制载荷（注入 DLL / 注入器 / 关机拦截钩子 / shutdown.exe 网关）都由
// tools\mkhook.ps1 生成到 src\gen_hook.h，只有 embedded.cpp 一个 TU 去 include 它，
// 其余模块通过这里的 accessor 拿指针 —— 否则 cast.cpp 与 power.cpp 各 include 一次，
// 守护进程里会白躺两份 1 MB 的数组。
#pragma once

#include <cstddef>

namespace fk {

struct Embed {
    const unsigned char* data = nullptr;
    unsigned int         size = 0;
    bool ok() const { return data != nullptr && size > 0; }
};

Embed EmbedHookDll(bool x64);      // 文字广播：connect 重定向钩子
Embed EmbedInjector(bool x64);     // 注入器（位数必须与目标一致）
Embed EmbedPowerHook(bool x64);    // 关机/重启/注销 拦截钩子
Embed EmbedPowerGate();            // shutdown.exe 的 IFEO 网关（x64）

} // namespace fk
