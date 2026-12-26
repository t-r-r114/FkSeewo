// common.h - fkSeewo 公共层：品牌常量、路径、日志、配置
//
// fkSeewo = 「反希沃」锁屏压制器
//   目标：希沃管家（SeewoServiceAssistant.exe）的锁屏窗口（Chrome_WidgetWin_0 / 「希沃管家」）
//         一出现就按下去，且按得住（它有子类化 WndProc + 置顶看门狗 + 显示变化重铺）。
//
// 3.0 起：连点触发/通用窗口压制全部退役；配置不再落明文 ini（构建期密文嵌入 + 运行时加密 ADS）；
//         托盘 + 口令设置；被结束进程 → 系统蓝屏（唯一安全出口：--stop 口令 / 托盘停止）。
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include <string>
#include <vector>

namespace fk {

// ---------------------------------------------------------------- 身份
inline const wchar_t* kBrand   = L"fkSeewo";
inline const wchar_t* kVersion = L"3.0.6";

// 命名对象：Global\ 前缀保证跨会话可见（session 0 的会话桥要能看见 session 1 的守护进程）
inline const wchar_t* kMutexDaemon = L"Global\\fkSeewo.Daemon";
inline const wchar_t* kMutexKeeper = L"Global\\fkSeewo.Keeper";
inline const wchar_t* kEvtAlive    = L"Global\\fkSeewo.Alive";      // 存活探针（只读也意味着在跑）
inline const wchar_t* kEvtRestore  = L"Global\\fkSeewo.Restore";    // 还原全部
inline const wchar_t* kEvtPause    = L"Global\\fkSeewo.PauseAuto";  // 暂停定向自动压制
inline const wchar_t* kEvtResume   = L"Global\\fkSeewo.ResumeAuto"; // 恢复定向自动压制
inline const wchar_t* kEvtEngage   = L"Global\\fkSeewo.Engage";     // 立刻按压一遍
inline const wchar_t* kEvtStop     = L"Global\\fkSeewo.Stop";       // 安全停止（必须已写令牌）
inline const wchar_t* kEvtUpdate   = L"Global\\fkSeewo.UpdateQuit"; // 更新器：解除保护、体面退出

// ---------------------------------------------------------------- 路径与文件
std::wstring ExePath();
std::wstring ExeDir();
std::wstring JoinPath(const std::wstring& a, const std::wstring& b);
std::wstring DataDir();      // %LOCALAPPDATA%\fkSeewo
std::wstring MachineDir();   // %ProgramData%\fkSeewo

bool EnsureDir(const std::wstring& dir);
bool FileExists(const std::wstring& path);
bool ReadAllBytes(const std::wstring& path, std::vector<unsigned char>& out);
bool WriteAllBytes(const std::wstring& path, const void* data, size_t size);
bool DeleteFileQuiet(const std::wstring& path);
std::wstring ToLower(std::wstring s);
std::wstring Trim(const std::wstring& s);
std::wstring Win32Hint(DWORD code);   // 错误码 → 人话（写盘失败诊断用）

std::string  ToUtf8(const std::wstring& s);
std::wstring FromUtf8(const char* p, size_t n);
inline std::wstring FromUtf8(const std::string& s) { return FromUtf8(s.data(), s.size()); }

// ---------------------------------------------------------------- 停止标记
// 3.0.6：用户「停止运行」后必须真的停住。
// 以前的停止标记只写在 %LOCALAPPDATA%，而会话桥（SYSTEM / session 0）看到的是
// systemprofile 下的另一个路径 —— 它只靠 Global\fkSeewo.Alive 事件判断存活，
// 守护进程一退就 1 秒内把 1.exe 重新投进来，于是「停止运行」看起来完全无效。
// 现在标记双写（用户目录 + %ProgramData%），会话桥 / keeper / 启动器都按它判定：
//   * 有标记 = 用户要求停止 → 会话桥不再自动拉起，只等显式启动（1.exe / --start）
//   * 启动器（1.exe）启动时清标记 = 显式恢复运行
std::wstring StopFlagPath();          // %LOCALAPPDATA%\fkSeewo\stopped.flag
std::wstring MachineStopFlagPath();   // %ProgramData%\fkSeewo\stopped.flag
bool StopMarkerExists();              // 两处 stopped.flag，或任一合法前缀的 stop.token
bool StopMarkerFromPreviousBoot();    // 标记里的 tick 大于本次开机 tick = 上次开机写的
void WriteStopMarker(const char* why); // 双写 stopped.flag（带原因与时间戳）
void ClearStopMarkers();              // 删掉两处 stopped.flag

// ---------------------------------------------------------------- 日志
void LogInit(const std::wstring& file);
void Logf(const wchar_t* fmt, ...);

// ---------------------------------------------------------------- 进程 / 权限
bool   IsElevated();
bool   RelaunchSelfElevated(const wchar_t* extraArgs);
bool   EnablePrivilege(const wchar_t* name);
void   SetDpiAwareness();
std::wstring ProcessImageName(DWORD pid);
std::wstring ProcessImagePath(DWORD pid);
DWORD  CurrentSessionId();

// ---------------------------------------------------------------- 配置
// 配置项：命令行/托盘改的都是它；持久化走「口令密钥加密的隐藏 ADS」，没有明文文件。
struct Config {
    // [target] 定向压制：只认这些进程 / 类名 / 标题
    bool autoEngage  = true;                       // 锁屏窗口出现即压制（默认开）
    bool suppressAll = false;                      // 同时压制所有全屏/置顶窗口（默认关）
    bool targetFullscreenOnly = true;              // 定向窗口必须真的铺满屏幕
    int  targetMinCoveragePct = 60;                // 置顶但没铺满时，覆盖显示器多少百分比才算
    std::vector<std::wstring> targetProcesses;     // 默认 seewoserviceassistant.exe
    std::vector<std::wstring> targetClasses;       // 空 = 不限
    std::vector<std::wstring> targetTitles;        // 空 = 不限

    // [fight] 压制循环
    DWORD fightIntervalMs    = 60;
    int   freezeAfterStrikes = 6;
    bool  freezeEnabled      = true;
    int   offscreenAtStrikes = 1;
    int   cloakAtStrikes     = 1;
    int   alphaAtStrikes     = 1;
    bool  stripVisibleBit    = true;
    bool  keepTopmostOff     = true;
    int   resumeAutoSeconds  = 30;

    // [exclude]
    std::vector<std::wstring> excludeClasses;
    std::vector<std::wstring> excludeProcesses;

    // [log] / [ui] / [protect]
    bool verbose     = false;
    bool killProtect = true;    // 被结束进程 → 系统蓝屏
    bool brandFlash  = true;    // 每次首次压下锁屏时闪现 FkSeewo（黑色）
    int  brandFlashMs = 3000;   // 闪现时长（毫秒）
    bool trayIcon    = true;    // 系统托盘图标

    // [cast] 希沃管家文字广播（设置 → 文字广播）
    //   走 Hugo 推送通道的四条纯文字通道，由守护进程起本地伪 SeewoProxyHTTP 投递：
    //     类型 0 = 顶部滚动字幕（messageType 1002）
    //     类型 1 = 全屏消息弹窗（url /popupNotice）
    //     类型 2 = 右下常驻通知（url /residentNotice）
    //     类型 3 = 全屏喊话（messageType 1202）
    //   每次播完都会把 resources\autoConfiguration.json 还原并重启管家（即「播完一次自动恢复原状」）。
    bool         castEnabled       = false;        // 广播任务是否启用
    int          castType          = 0;            // 广播类型 0..3
    std::wstring castTitle;                        // 标题（弹窗 / 常驻通知用）
    std::wstring castText;                         // 正文
    std::wstring castColor         = L"#FFFFFF";   // 颜色（#RRGGBB）
    int          castSeconds       = 3;            // 单次展示秒数（也是滚动字幕 playDuration）
    int          castMode          = 0;            // 广播时间 0=按日期时刻 1=按间隔分钟
    std::wstring castAt            = L"08:00";     // 日期时刻（YYYY-MM-DD HH:MM 或 HH:MM）
    int          castIntervalMin   = 30;           // 间隔分钟（1..1440）
    int          castRepeat        = 0;            // 广播频率 0=一直广播 1=指定次数后销毁任务
    int          castMaxCount      = 1;            // 指定次数（1..1000）
    int          castPort          = 51998;        // 本地伪代理端口（1024..65535）
    bool         castInject        = true;         // 优先用注入方式（不改配置、不重启管家）

    // [power] 希沃自动关机拦截确认（3.0.5，默认开）
    //   现场要拦的不是老师手动关机，而是希沃管家按学校代码下发的定时关机：
    //   云端 url="/powerOff/confirm" → 10 秒倒计时 → exec("shutdown -s -f -t 0")。
    //   两层，都只在「来源 = 希沃进程族」时生效：
    //     1) 希沃进程内的 API 钩子（ExitWindowsEx / InitiateSystemShutdown* / InitiateShutdown）
    //        + shutdown.exe 的 IFEO 网关（按父进程链判定来源）；
    //     2) 会话层兜底（WM_QUERYENDSESSION 返回 FALSE）—— 默认关，见 docs 的说明。
    //   其他来源（开始菜单、Ctrl+Alt+Del、别的软件、Windows 更新）一律不受影响。
    bool powerGuard          = true;    // 总开关
    bool powerGuardSeewoOnly = true;    // 只拦希沃来源（默认开）；关掉=退回 3.0.4 的"全拦"行为
    bool powerGuardSecureDesktop = true; // 锁屏/安全桌面上不弹窗，直接拒绝 + 锁屏系统消息
    bool powerGuardSession   = false;   // 会话层兜底：默认关，见 docs 的说明
    int  powerGuardTimeoutSec = 0;      // 询问超时秒数（0 = 一直等，超时按"拒绝"）
};

// 内置默认值（代码里的兜底）→ 内置密文 → 运行时加密覆盖，逐层叠加
Config LoadConfig();
bool   SaveConfig(const Config& cfg);
std::wstring ConfigText(const Config& cfg);
Config ParseConfigText(const std::wstring& text, const Config& base);
void   ClampConfig(Config& c);

std::vector<std::wstring> SplitList(const std::wstring& s);
std::wstring JoinList(const std::vector<std::wstring>& v);

// ---------------------------------------------------------------- Windows Defender 白名单
// 把程序自身目录 / 数据目录 / 隐藏运行时目录 + 所有程序名加入排除项
// （Add-MpPreference 为主，注册表 Exclusions 为兜底）
int DefenderExcludeOurPaths(const std::vector<std::wstring>* extraPaths = nullptr);

} // namespace fk
