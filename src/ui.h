// ui.h - 系统托盘 + 口令框 + 设置界面 + FkSeewo 闪现
#pragma once

#include "common.h"

namespace fk {

struct UiHooks {
    void (*onRestore)();                 // 托盘：还原锁屏窗口
    void (*onPause)();                   // 设置界面：暂停自动压制
    void (*onResume)();                  // 设置界面：恢复自动压制
    bool (*isAutoPaused)();              // 设置界面：显示当前暂停状态
    void (*onLog)();                     // 打开日志
    void (*onStop)();                    // 已验过口令：安全停止
    void (*onSessionEnd)();              // 关机/注销：解除保护后再退出，别蓝屏
    void (*applyConfig)(const Config&);  // 保存设置（由守护进程落密文 + 生效）

    // 希沃管家文字广播
    void (*onCastNow)();                             // 立即广播一次（用当前编辑的内容）
    void (*onCastStop)();                            // 停止并销毁广播任务
    void (*onCastRestore)();                         // 还原广播环境（配置 + 重启管家）
    bool (*castStatus)(std::wstring& out);           // 任务状态文本（给界面显示）
};

bool UiStart(HINSTANCE inst, HWND owner, const UiHooks& hooks, const Config& cfg);
void UiStop();
void UiRefreshConfig(const Config& cfg);

// 守护进程要退出了：把还开着的模态窗口关掉（否则 WM_QUIT 会被模态循环吞掉）
void UiAbortModals();

// 「停止运行」已验过口令：立刻给用户确定的反馈（提示 + 移除托盘图标），
// 避免收尾阶段看起来「点了没反应」
void UiNotifyStopping();

// 自检（--ui-selfcheck）：走真实的口令框 + 设置界面流程，验证口令能被接受
bool UiSelfCheckDialog(const std::wstring& pw, std::wstring& why);

// 按钮自检（--ui-buttontest）：进程内依次点托盘/设置/广播界面的每个按钮，返回逐项报告
bool UiButtonTestDrive(const std::wstring& pw, std::wstring& report);

// 托盘/双击触发的入口（内部用，守护进程无需调用）
void UiFlashBrand(int ms);

} // namespace fk
