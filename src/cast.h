// cast.h - 希沃管家「文字广播」（Hugo 推送通道 → 本地伪 SeewoProxyHTTP）
//
// 原理（见 G:\Seweosw\07-广播逆向\希沃管家-文字广播-逆向与复现.md）：
//   希沃管家的 Hugo 通道是一条没有签名/鉴权的明文 JSON 流，客户端按 messageType / url 分派：
//     1002              → 顶部滚动字幕 noticeSlider
//     /popupNotice      → 全屏消息弹窗 popupNotification
//     /residentNotice   → 右下常驻通知 desktopNotification
//     1202              → 全屏喊话 globalWarning
//   把 resources\autoConfiguration.json 的 SeewoProxyHTTP 指到本机端口，自己当 TLS/WSS 伪服务，
//   往 /forward/SeewoHugoHttp/SeewoHugoService 这条连接推一帧，屏幕上就出现对应窗口。
//
// 一次广播的生命周期（CastRunOnce）：
//   备份 autoConfiguration.json → 起 TLS/WSS 伪代理 → 改写配置 → 重启管家
//   → 等 Hugo 通道 → 推帧 → 展示 N 秒 → 还原配置 + 重启管家 → 关伪代理
//   「播完一次自动恢复原状」= 每次调用结束都把配置还原、把管家重启回正常通道。
#pragma once

#include "common.h"

#include <atomic>

namespace fk {

struct CastPlan {
    int          type    = 0;          // 0=顶部滚动字幕 1=全屏弹窗 2=右下常驻通知 3=全屏喊话
    std::wstring text;                 // 正文
    std::wstring title;                // 标题（弹窗 / 常驻通知）
    std::wstring color   = L"#FFFFFF"; // 颜色 #RRGGBB
    int          seconds = 8;          // 展示秒数
    int          port    = 51998;      // 伪代理起始端口（占用则自动往后试）
};

// 执行一次完整广播（同步；abort 置位会尽快放弃并还原环境）
bool CastRunOnce(const CastPlan& plan, const std::atomic<bool>& abort, std::wstring& detail);

// 注入方式：不改 autoConfiguration.json、不重启管家
//   把 fkSeewoCastHook.dll 注入 SeewoServiceAssistant.exe，改 connect 目标到本机伪代理，
//   用 SetTcpEntry 断开现存连接逼 ws 重连；推完把重定向取消、再断一次回真 SeewoCore。
bool CastInjectOnce(const CastPlan& plan, const std::atomic<bool>& abort, std::wstring& detail);

// 还原上一次广播残留的 autoConfiguration.json（并重启管家）
bool CastRestoreLeftover(std::wstring& detail);

// 定位希沃管家主程序（取版本号最大的 SeewoService_*）
std::wstring CastFindAssistant();

// 类型名（日志 / 界面用）
const wchar_t* CastTypeName(int type);

} // namespace fk
