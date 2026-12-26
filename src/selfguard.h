// selfguard.h - fkSeewo 自我保护（母本 + C:\Windows 隐蔽运行时副本 + 关机/睡眠/注销还原）
//
// 设计要点：
//   1. 母本侧（在 C 盘外被启动时）：把自身路径 / 哈希 / 大小 / 时间戳封进 DPAPI 密文，
//      blob 只以密文形态留在内存，随命令行传给副本（命令行上同样只有密文）。
//   2. 运行时副本：投放到 C:\Windows 下的隐藏目录，隐藏 + 系统属性，
//      进程从副本跑，母本路径只在每次校验时临时解封。
//   3. 副本内起一条守护线程，隐藏顶层窗口接收 WM_QUERYENDSESSION / WM_ENDSESSION /
//      WM_POWERBROADCAST / WM_WTSSESSION_CHANGE，并配 15s 定时器；
//      任一事件到来先校验母本（存在性 + SHA-256），被改/被删就用副本写回，然后放行系统操作。
//   4. 更新/停止期间（updating.flag / stopped.flag）不做还原，避免和更新器互相打架。
#pragma once

#include "common.h"

namespace fk {

// 隐蔽运行目录（主落点 + 备选），以及副本文件名
std::wstring GuardRuntimeRoot();
std::vector<std::wstring> GuardAllRuntimeRoots();   // 所有候选落点（更新器清场用）
std::wstring GuardRuntimeExePath();
bool         GuardIsRuntimePath(const std::wstring& path);
bool         GuardIsOnSystemDrive(const std::wstring& path);

// 从命令行取 "--name value" / "--name=value"
std::wstring GuardArgValue(const std::wstring& args, const wchar_t* name);

// 运行时副本入口：解析 --guard <密文>，武装守护窗口并起守护线程；成功返回 true
bool GuardStartFromCommandLine(const std::wstring& args);

// keeper 用：只解析并接管密文状态，不建守护窗口（事件窗口只留守护进程一个）
bool GuardAdoptState(const std::wstring& args);

// 母本侧入口：需要时投放副本并拉起；返回 true 表示副本已接管，本进程应退出
//   motherPath 为空 = 以自身为母本（C 盘外直接启动守护进程的场景）
bool GuardRelocateIfNeeded(const std::wstring& args, const std::wstring& motherPath);

// 崩溃自启时把密文载荷原样捎上（保证重启后仍在守护）
std::wstring GuardCurrentPayloadArg();

// keeper 等旁路进程用：立刻按密文状态校一次母本（必要时还原）
void GuardVerifyNow(const wchar_t* trigger);

// 进程名伪装：把本进程 PEB 里的 ImagePathName / CommandLine 改成系统进程的样子
// （文件本身也已经叫 svchost.exe，落在隐蔽目录里）
void GuardMasqueradeSelf();

// 测试钩子：向守护窗口投递真实的关机/睡眠/注销消息
int GuardSimulate(const std::wstring& kind);

// 关机/注销前的回调（守护进程用来先解除关键进程标记，避免误蓝屏）
void GuardSetSessionEndHook(void (*fn)());

} // namespace fk
