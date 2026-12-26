// power.h - 希沃自动关机拦截确认（3.0.5 起只拦希沃，默认开）
//
// 现场真正要拦的不是老师手动关机，而是**希沃管家按学校代码下发的定时关机**
// （逆向见 docs\关机重启注销拦截.md：云端 url=/powerOff/confirm → 10 秒倒计时 →
//  child_process.exec("shutdown -s -f -t 0")）。
//
// 两层，都只针对希沃：
//   1) 进程内 API 钩子（power_hook.dll，只注入希沃进程族）+ shutdown.exe 的 IFEO 网关
//      （网关按父进程链判定来源，非希沃一律原样放行）。请求在调用源头就被截住，
//      弹我们自己的窗口问，确认后才按原样放行。
//   2) 会话层兜底（WM_QUERYENDSESSION 返回 FALSE，powerGuardSession）—— **默认关**，
//      因为它拦不住希沃（希沃走的是 shutdown.exe，不是会话结束），而且会在真机上
//      触发系统"被阻止"界面盖住我们的弹窗、取消后 shell 被拆掉（黑屏）。
//
// 底线：来自希沃的关机**默认拒绝**。超时、关窗、按 Esc 都算拒绝；只有明确点"允许"才放行。
// 其他来源（老师点开始菜单、Ctrl+Alt+Del、其他软件、Windows 更新）全部不受影响。
#pragma once

#include "common.h"

namespace fk {

// 启动电源守护（管道服务 + 希沃进程注入 + IFEO 网关）；cfg.powerGuard=0 时什么都不做
bool PowerGuardStart(const Config& cfg);
void PowerGuardStop();            // 停止并**移除 IFEO**（否则 shutdown.exe 会指着一个不存在的网关）

bool PowerGuardEnabled();         // 配置里 powerGuard 且已启动
bool PowerSessionGuardActive();   // powerGuard && powerGuardSession（决定 ui/guard 窗口要不要在 WM_QUERYENDSESSION 时停守护）
bool PowerGuardSeewoInjected();   // 希沃进程族里是否已注入成功（API 入口靠它）
int  PowerGuardInjectedCount();   // 当前会话内已注入的进程数

// 自检：直接弹一次"关机/重启/注销"询问，返回 0 取消 / 1 关机 / 2 重启 / 3 注销
int  PowerGuardTestPrompt();

// 自检用：0 = 真弹窗；1 = 自动拒绝；2 = 自动允许（不弹窗，等 600ms 返回）
void PowerGuardSetTestAnswer(int answer);

} // namespace fk
