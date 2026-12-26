// protect.h - 结束进程防护（关键进程 + 蓝屏）、安全停止令牌
//
// 规则：
//   * 守护进程启动后把自己标记为「关键进程」（RtlSetProcessIsCritical）。
//     任何人用任务管理器 / taskkill / TerminateProcess 结束它，内核直接 bugcheck
//     （CRITICAL_PROCESS_DIED 蓝屏）。
//   * keeper 哨兵发现守护进程消失且没有合法停止令牌，也会主动触发硬错误关机（蓝屏）。
//   * 唯一安全出口：`fkSeewoTool.exe --stop <口令>`（或守护进程自身 --stop <口令>），
//     以及托盘 → 停止运行（要口令）。两者都会先写 HMAC 令牌、解除关键进程标记再退出。
//   * 更新器走 updating.flag + kEvtUpdate：守护进程看到就解除保护并体面退出，不算被杀。
#pragma once

#include "common.h"

namespace fk {

bool ProtectPasswordOk(const std::wstring& pw);

bool ProtectArm();        // 标记关键进程（需要管理员 + SeDebugPrivilege）
bool ProtectDisarm();     // 解除标记（安全退出前必须调）
bool ProtectIsArmed();

// 蓝屏：先 NtRaiseHardError(OptionShutdown)，不成就 critical + 自杀兜底。不返回。
void ProtectPanic(const wchar_t* why);

// 停止令牌：ASCII "FKSTOP1|<tick>|<hex hmac>"
bool ProtectWriteStopToken(const std::wstring& pw);   // 验口令再写（命令行 --stop）
bool ProtectWriteStopTokenTrusted();                  // 已验过直接写（托盘 / 守护进程内部）
bool ProtectStopTokenValid();
void ProtectClearStopToken();
std::wstring ProtectStopTokenPath();

} // namespace fk
