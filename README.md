# fkSeewo —— 希沃管家锁屏压制器（3.0.6）

> 现场部署形态：启动脚本以 **SYSTEM / session 0** 拉起 `D:\1\1.exe`（= 启动器 `fkSeewo.exe` 的部署名），
> 由它把 `fkSeewo.exe` 投进交互会话（session 1）；启动器提权、释放并隐藏启动守护进程 `fkSeewoDaemon.exe`。
> 守护进程投放到 `C:\Windows` 隐蔽目录运行，带**系统托盘**、**口令设置**、**结束进程 = 蓝屏**保护。
> 更新用 `D:\1\fkSeewoUpdate.exe` 一键完成：删光旧版 → 释放 5 个新文件（启动器仍叫 `1.exe`）→ 拉起。

---

## 0.1 3.0.6 修复：托盘「停止运行」输完口令却停不下来

现场现象：托盘右键 → **停止运行并退出** → 输入口令 → 对话框关了，但**进程还在、托盘图标还在、锁屏照样被压**。

真机日志（3.0.5，power_session=1）能直接看到卡点：

```text
[00:22:07.820] stop requested (command)
[00:22:07.821] power: 管道服务退出
                 ← 之后没有任何日志（stopped.flag / 令牌 / 解除保护全都没执行）
```

两个独立根因，都已修：

| # | 根因 | 后果 | 3.0.6 修法 |
|---|---|---|---|
| 1 | `power.cpp` 的 `GuardWndProc` 把 `WM_CLOSE` 直接 `return 0`，窗口永不销毁；`PowerGuardStop()` 却对 `g_wndLoop` 做**无界 join** | `DoStop` 第一步 `PowerGuardStop()` 永久阻塞：停止标记、停令牌、`ProtectDisarm`、退出消息全都不执行 → 口令通过了但什么都没发生 | `WM_CLOSE` → `DestroyWindow` + `WM_DESTROY` → `PostQuitMessage`；`PowerGuardStop` 先清 IFEO，再用**带超时**的 `JoinWithTimeout`（pipe 2s / inject 2.5s / 窗口 2s），另加 `PostThreadMessage(WM_QUIT)` |
| 2 | 会话桥 `fkSeewoBoot.exe` 的存活巡检只看 `Global\fkSeewo.Alive` 事件，且停止标记只写 `%LOCALAPPDATA%`（SYSTEM 看到的是 systemprofile，另一个路径） | 就算守护进程真退了，会话桥 **1 秒内**又把 `1.exe` 投进来 → 守护进程重生，看起来就是「停止无效」 | 停止标记**双写** `%LOCALAPPDATA%\fkSeewo\stopped.flag` + `%ProgramData%\fkSeewo\stopped.flag`；会话桥巡检先看标记（有标记就不投递），`--start` / 显式运行 `1.exe` 才恢复 |

另外三处配套加固：

- `DoStop` 顺序改成「**先落停止标记 → 再解除关键进程标记 → 再停电源守护 → 最后退出**」，
  并起 4 秒看门狗：收尾被任何线程拖住时，在保护已解除的前提下直接 `TerminateProcess`，
  「停不下来」不会再发生（解除失败则保持运行，绝不拿蓝屏换退出）。
- 停止时立刻移除托盘图标并提示「正在停止运行…」（`WM_APP+33`），不再出现「点完像没反应」。
- 停止不再额外拉起 keeper（3.0.5 停止流程里会多 spawn 一个 `--keeper`）。

停止语义（3.0.6）：

| 动作 | 行为 |
|---|---|
| 托盘「停止运行并退出」/ `--stop <口令>` | 本次开机内不再自动拉起（标记带 `GetTickCount64` 时间戳）；重启机器后恢复自启 |
| 想立刻恢复 | 运行部署目录的 `1.exe`，或 `fkSeewoTool.exe --start`（清标记，会话桥 ≤5 s 内投递） |
| 关机 / 注销 | 只解除保护并退出，**不写**停止标记，下次开机能正常自启 |

真机清理：`tools\clean-traces.ps1`（默认 dry-run，`-Apply` 才删；覆盖两端数据目录、`C:\Windows` 落点、
IFEO、`HKLM\SOFTWARE\fkSeewo`、计划任务、Defender 排除项、Prefetch、部署目录与临时件）。
详见 `docs\停止运行-3.0.6-修复.md`。

---

## 0. 3.0 变更总览

| 项目 | 2.0 | 3.0 |
|---|---|---|
| 连点触发 / 通用窗口压制 | 同一位置连点 7 下 = 开关 | **退役**：不再装鼠标钩子、不再数连击，只做定向压制 |
| 配置 | `%LOCALAPPDATA%\fkSeewo\fkSeewo.ini` 明文 | **没有明文文件**：默认配置构建期用口令派生密钥加密后编进 exe；运行时改动写进程序自身的隐藏 NTFS ADS（同样加密） |
| 设置入口 | 改 ini 后重启 | **系统托盘右键 → 设置**，先输口令，再出设置界面；保存即加密落盘 |
| 口令 | 无 | `FkSeewo!!6767`（不落明文：掩码异或字节 + SHA-256 校验 + PBKDF2 派生） |
| 结束进程 | 被杀就重启 | **被结束 = 系统蓝屏**（关键进程）；唯一安全出口 `--stop <口令>` / 托盘「停止运行」 |
| 更新 | 覆盖 5 个 exe + 2 个 ini | 删除所有旧版（含隐藏运行时副本）→ 释放 5 个 exe（无 ini）→ 拉起 `1.exe` |
| 视觉反馈 | 无 | 每次首次成功压下锁屏，屏幕中央闪黑色 `FkSeewo` 1s |

---

## 1. 一句话

希沃管家的锁屏窗口（`Chrome_WidgetWin_0` / 标题「希沃管家」/ 全屏 / 置顶 / 分层）
一出现在屏幕上，60 ms 内被最小化 + 甩到 `(-32000,-32000)` + alpha 归零 + 直接摘 `WS_VISIBLE`；
对方用子类化 WndProc 吃掉 `SW_HIDE`、300 ms 抢回置顶、显示变化重新 `show()`，都被对应的反制吃掉。
压不住就升级：累加 strike → 冻结进程（默认第 6 次）。还原走托盘 → 设置（要口令），或 `fkSeewoTool --restore <口令>`。

---

## 2. 为什么不是「最小化一下就完了」

| 希沃的反制 | 现象 | fkSeewo 的应对 |
|---|---|---|
| `windowHookFfi.dll` 子类化 WndProc，`WM_WINDOWPOSCHANGING` 里清 `SWP_HIDEWINDOW` | `ShowWindow(SW_HIDE)` 无效 | **不走 ShowWindow**：`SetWindowLongPtr(GWL_STYLE, style & ~WS_VISIBLE)` 直接摘位，产生的是 `SWP_FRAMECHANGED`，钩子看不到 |
| 置顶看门狗：300 ms 内抢回 | 剥夺置顶无效 | 60 ms 一轮循环反复清；真正让它闭嘴的是冻结 |
| `display-metrics-changed` → `reSetLockWindow()` → `win.show()` | 按下去又被拉回全屏 | 每轮扫「窗口是否又出现在任何显示器上」，是就再按一次并记 strike |

> 「隐藏」是四层叠加的：最小化 → 挪出屏 → alpha 0 → 摘 `WS_VISIBLE`；任何一层被对方破掉，另外三层还在，下一轮再补。

---

## 3. 编译

```bat
build.bat
:: 或
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Clean
```

第 0 步会自动跑 `tools\mkcfg.ps1`：

- 读 `config\fkSeewo.cfg`（唯一的配置源，**不进发版包**）
- 用口令派生密钥（PBKDF2-HMAC-SHA256，150000 次）加密成 `src\gen_cfg.h`
- 口令以掩码异或后的 UTF-16LE 字节写进 `src\gen_secret.h`（配 SHA-256 校验值）

产物（`bin\`）：

| 文件 | 说明 |
|---|---|
| `fkSeewoDaemon.exe` | 守护进程：定向判定 / 四层隐藏 / 升级 / keeper / 托盘 / 进程保护 |
| `fkSeewo.exe` | 启动器（部署名 `1.exe`）：提权 → Defender 白名单 → 清旧明文配置 → 释放守护进程 |
| `fkSeewoBoot.exe` | 会话桥：SYSTEM/session 0 等登录、投递、每 5 s 存活巡检 |
| `fkSeewoTool.exe` | 现场排障：`--probe / --status / --log / --shot / --cast-diag`、`--stop <口令>`、`--config / --set / --selftest` |
| `fkSeewoCastHook.dll` / `fkSeewoInject.exe` | 32 位注入件（编译产物，随后内嵌进守护进程） |
| `fkSeewoCastHook64.dll` / `fkSeewoInject64.exe` | 64 位注入件（同上；真机管家是 x64 时用这套） |
| `fkSeewoTest.exe` | 测试靶子：`--seewo` 模仿锁屏 |
| `fkSeewoUpdate.exe` | 一键更新器（内嵌上面 5 个载荷） |

发版打包：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build-release.ps1
# -> dist\fkSeewo-3.0.6-win64-static\ 和 .zip + SHA256SUMS.txt
```

---

## 4. 部署到现场（D:\1）

```text
D:\1\
├─ 1.exe               ← 启动器（fkSeewo.exe 的部署名；启动脚本拉的就是它）
├─ fkSeewoBoot.exe     ← 会话桥
├─ fkSeewoDaemon.exe   ← 守护进程母本备份（实际跑的是 C:\Windows 隐蔽副本）
├─ fkSeewoTool.exe     ← 排障 / 安全停止
└─ fkSeewoUpdate.exe   ← 一键更新器
```

首次部署：把包内容拷进 `D:\1`，启动脚本（GPO 启动脚本或计划任务）指向 `D:\1\1.exe --quiet`。
不想自己搞启动项：直接跑一次 `fkSeewoUpdate.exe --dir D:\1`，它会建 **SYSTEM / 开机** 计划任务
`fkSeewo Boot`（XML 方式，`UserId=S-1-5-18`，`ExecutionTimeLimit=PT0S`）并立刻运行。

运行期文件：

```text
%LOCALAPPDATA%\fkSeewo\
├─ fkSeewoDaemon.exe   启动器释放的本体（随后自投放到 C:\Windows 隐蔽目录）
├─ guard.log           守护进程日志
├─ keeper.log          keeper 日志
├─ status.txt          实时状态（protect= / tray= / ui= / strikes= / frozen= ...）
├─ stop.token          安全停止令牌（HMAC，一次性；启动时清掉）
├─ hidden.state        防呆记录（还原后自动删）
├─ stopped.flag        停止标记
└─ updating.flag       更新标记

%ProgramData%\fkSeewo\
├─ boot.log            会话桥日志
├─ updating.flag       跨会话更新标记
└─ stop.token         安全停止令牌（备一份）
```

**没有** `fkSeewo.ini` / `fkSeewoBoot.ini`：配置只有两份形态——exe 里的密文、exe 自身 ADS `:fkw` 里的密文。

---

## 5. 用法

```text
1. 启动脚本拉起 D:\1\1.exe --quiet（SYSTEM / session 0）
2. 1.exe（启动器）发现自己在 session 0 → 转交同目录 fkSeewoBoot.exe --quiet
3. fkSeewoBoot.exe 等 console 会话 → WTSQueryUserToken → linked（提权）令牌
   → CreateProcessAsUser("winsta0\default") 把 1.exe 投进交互会话
4. 1.exe（session 1）提权 → Defender 白名单 → 释放 fkSeewoDaemon.exe 并带 --guard-mother
5. 守护进程投放到 C:\Windows 隐蔽目录 → 隐藏副本接管，父进程退出；托盘图标出现
6. 希沃锁屏一出现 → 60ms 内按下去；每次首次成功压制 → 屏幕闪黑色 "FkSeewo" 1s
7. 想让它回来：托盘 → 设置（口令）→ 还原；或 fkSeewoTool --restore <口令>
```

### 托盘（右键）

| 菜单项 | 行为 |
|---|---|
| 设置(&S)... | **先输口令**，再出设置界面：压制参数 / **暂停、恢复、还原锁屏窗口** / 结束进程保护 / 闪现 / 托盘；保存后加密写回 |
| 打开日志(&L) | 记事本打开 `guard.log` |
| **停止运行并退出(&Q)** | **先输口令** → 写停止标记（双份）+ 停止令牌 → 立刻移除托盘图标 → 解除保护 → 清 IFEO → 退出（不蓝屏）。本次开机内会话桥不再自动拉起 |

### 命令行

```text
fkSeewoDaemon.exe                常驻
  --dry-run                      只列「现在会被压制哪些窗口」，不动手
  --engage                       立刻按压一遍
  --restore <口令>               还原全部 + 暂停自动压制
  --pause <口令> / --resume <口令> 暂停 / 恢复定向自动压制
  --stop <口令>                  安全退出（口令错 = 拒绝）
  --keeper                       内部用（被守护进程拉起）

fkSeewoTool.exe                  现场排障（普通权限即可）
  --probe / --status / --log [N] / --shot out.png / --cast-diag
  --restore <口令> / --engage / --pause <口令> / --resume <口令>
  --stop <口令>                  唯一安全停止方式（也可交互输入口令）
  --config                       打印解密后的配置
  --set Key=Value --password <口令>   改一项配置（加密保存，重启全量生效）
  --selftest                     自检：内置密文 / 加解密 / 口令 / 令牌 / 密文写回
```

---

## 6. 配置与密钥

- 配置源：`config\fkSeewo.cfg`（构建期加密进 exe，发版包里没有）
- 运行期改：托盘 → 设置 → 口令 → 界面；保存后 AES-256-CBC + HMAC-SHA256 写进
  **部署形态里的守护进程母本文件的隐藏 ADS**（`dir /r` 才能看到 `%LOCALAPPDATA%\fkSeewo\fkSeewoDaemon.exe:fkw:$DATA`），
  同时镜像一份到 `%LOCALAPPDATA%\fkSeewo\.fkcfg`（隐藏+系统属性，内容同样是密文）——
  升级换 exe 会丢掉 ADS，靠镜像把设置带过去；ADS/镜像都不可写才算保存失败。
  3.0.1 修掉一条老 bug：`.fkcfg` / `cast.state` 写完会被设成隐藏+系统，而 Win32 对 hidden/system
  文件禁止 `CREATE_ALWAYS`，所以以前「第二次保存」必失败（设置改不动、广播进度不落盘）；现在写入前先摘属性、写完恢复。
- 密钥：口令 `FkSeewo!!6767` 经 PBKDF2-HMAC-SHA256（16 字节盐、150000 次）派生 64 字节
  （前 32 = AES-256，后 32 = HMAC-SHA256）；口令本身只以掩码异或字节存在，校验用 SHA-256 常量时间比对，
  明文只在派生用的一次性缓冲里出现，用完 `SecureWipe`
- 密文格式：`"FKC" 03 00 | iv[16] | ctLen(LE32) | ct | hmac[32]`（encrypt-then-MAC，篡改会被拒）

配置项（`--set` 用的键名）：

| 键 | 默认 | 说明 |
|---|---|---|
| `AutoEngage` | 1 | 锁屏窗口出现即压制（默认开） |
| `SuppressAll` | 0 | 同时压制所有全屏/置顶窗口（默认**关**；设置里可开） |
| `TargetFullscreen` | 1 | 定向窗口必须真的铺满屏幕 |
| `MinCoveragePercent` | 60 | 置顶但没铺满时，覆盖显示器 ≥ 该百分比才算 |
| `Targets` | `seewoserviceassistant.exe` | 定向进程名单，`;` 分隔 |
| `Classes` / `Titles` | 空 | 定向类名 / 标题，空 = 不限 |
| `IntervalMs` | 60 | 压制循环间隔（20–2000） |
| `FreezeAfterStrikes` / `Freeze` | 6 / 1 | 第几次抢回后冻结 / 冻结总开关 |
| `OffscreenAtStrikes` / `CloakAtStrikes` / `AlphaAtStrikes` | 1 / 1 / 1 | 第几次起挪屏 / 斗篷 / alpha=0 |
| `StripVisibleBit` / `KeepTopmostOff` | 1 / 1 | 摘 `WS_VISIBLE` / 反复清置顶 |
| `ResumeAutoSeconds` | 30 | 还原后暂停多少秒（0 = 停到 `--resume`） |
| `ExcludeClasses` / `ExcludeProcesses` | 空 | 黑名单 |
| `Verbose` | 0 | 详细日志 |
| `KillProtect` | 1 | **结束进程 → 系统蓝屏** |
| `BrandFlash` / `BrandFlashMs` | 1 / 3000 | 首次压制闪现黑色 FkSeewo（时长 ms，0–5000） |
| `Tray` | 1 | 显示托盘图标 |

---

## 6.5 希沃管家文字广播（设置 → 「文字广播...」/ 托盘 → 「希沃管家文字广播」）

给现场加的一条「反向输出」：不是把希沃的窗口按下去，而是让希沃管家自己把一条自定义文字广播出来。

原理（逆向见 `G:\Seweosw\07-广播逆向\希沃管家-文字广播-逆向与复现.md`）：Hugo 推送通道是无签名 / 无鉴权的明文 JSON 流，
客户端按 `messageType` / `url` 分派。`cast.cpp` 起一个本机 SChannel 伪 `SeewoProxyHTTP`，
在 `/forward/SeewoHugoHttp/SeewoHugoService` 连接上推一帧即可：

| 广播类型 | 报文 | 屏幕效果 |
|---|---|---|
| 顶部滚动字幕 | `messageType 1002` | 屏幕顶部 128px 滚动条，「消息提醒：」+ 正文 |
| 全屏消息弹窗 | `url /popupNotice` | 全屏弹窗，标题 + 正文，右上角 × |
| 右下常驻通知 | `url /residentNotice` | 右下 480×200 常驻卡片 |
| 全屏喊话 | `messageType 1202` | 全屏喊话（希沃吉祥物 + 正文） |

投递方式（`CastInject=1` 默认，VM 实测）：

- **注入方式（默认）**：把 `fkSeewoCastHook.dll` 注入 `SeewoServiceAssistant.exe`，
  钩 `WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER)` 交出我们的 `ConnectEx`，并替换进程里已缓存的
  `ConnectEx` 指针，把 `127.0.0.1:<真 Core 端口>` 改写到本机伪代理；`SetTcpEntry` 断开现存连接逼 ws 重连。
  **不改 `autoConfiguration.json`、不重启管家**；播完取消重定向、再断一次，管家自己连回真 SeewoCore。
- **x86 / x64 两套注入件**：`fkSeewoCastHook.dll` + `fkSeewoInject.exe`（x86）与
  `fkSeewoCastHook64.dll` + `fkSeewoInject64.exe`（x64）；运行时按目标进程位数选。
  真机上的管家不一定是 1.6.7 那个 x86 版本。
- **钩所有模块、按地址匹配**：遍历进程内全部模块的导入表，IAT 里指向 `connect` / `WSAConnect` /
  `ConnectEx` / `WSAIoctl` 的槽位一律替换。MSVC 的 `ws2_32.lib` 对 `connect` 用的是**序号导入**
  （ordinal 4），按名字匹配会全部漏掉——这正是真机上「注入成功但等不到重连」的常见原因。
- **端口不写死**：先读管家进程现连的 `127.0.0.1:<port>`，再读 `autoConfiguration.json` 的
  `ports.SeewoProxyHTTP`，最后才退回 50049（真机开了 `openPortSearching` 时端口会变）。
- 注入失败自动回落到「改配置 + 重启管家」的旧方式（`CastInject=0` 可强制用旧方式）。
  回落时写 `resources\autoConfiguration.json` 会分四种打开方式重试，并把 Win32 码写进状态行：
  `5` 拒绝访问 / `32` 被占用 / `4294967295` 写完被改回去（自保护或还原层）。
- 32/64 位注入器都是必需的：注入器位数必须和目标进程一致，否则 `CreateRemoteThread` 直接失败。
- **真机排障先跑**：`fkSeewoTool.exe --cast-diag`（管家路径/位数、真 Core 端口、配置写权限与 ACL、
  学校绑定、希沃服务驱动、最近 cast 日志），详见 `docs/文字广播-真机写失败-排障.md`。

设置项（全部加密落盘，`--set` 也能改）：

| 键 | 默认 | 说明 |
|---|---|---|
| `CastEnabled` | 0 | 是否启用广播任务 |
| `CastType` | 0 | 0 滚动字幕 / 1 全屏弹窗 / 2 右下常驻 / 3 全屏喊话 |
| `CastTitle` / `CastText` / `CastColor` | 空 / 空 / #FFFFFF | 标题（弹窗、常驻用）、正文、颜色 |
| `CastSeconds` | 8 | 单次展示秒数（滚动字幕的 `playDuration`，也是还原前的等待时间） |
| `CastMode` | 0 | 广播时间：0 按日期时刻 / 1 按间隔分钟 |
| `CastAt` | 08:00 | `YYYY-MM-DD HH:MM` 或 `HH:MM`（日期过了按天顺延 = 每天同一时刻） |
| `CastIntervalMin` | 30 | 间隔分钟（1–1440），保存后先播一次 |
| `CastRepeat` | 0 | 广播频率：0 一直广播 / 1 指定次数后销毁任务 |
| `CastMaxCount` | 1 | 指定次数（1–1000） |
| `CastPort` | 51998 | 本地伪代理起始端口（占用自动往后试 12 个） |
| `CastInject` | 1 | 1 = 优先注入（不改文件、不重启）；0 = 强制改配置重启 |

行为要点：

- **每播一次都自动恢复原状**：注入方式下是「取消重定向 + 断链」，管家直接连回真 SeewoCore；
  回落方式下是「还原 `autoConfiguration.json` + 重启管家」。两种都不会留下伪通道。
- **一直广播 / 指定次数**：`CastRepeat=0` 在日期模式是「每天该时刻一次」、间隔模式是「每 N 分钟一次」；
  `CastRepeat=1` 播满 `CastMaxCount` 次后把任务标记为停用并保存（任务销毁，重启也不会再播）。
- 进度（已播次数、下次时刻）落在 `%LOCALAPPDATA%\fkSeewo\cast.state`，改任务内容/计划/频率后自动清零。
- 非 WebSocket 的 HTTP 请求（`/api/v1/device/id`、`lockfeedback`、密码校验…）原样转发给真 `SeewoCore`，
  设备 ID 与管理员密码仍是真机那一套。
- 需要管理员（注入需要 SeDebugPrivilege；回落方式还要写 `Program Files` 下的配置）。
- 广播窗口的关闭语义：字幕到时自己消失；弹窗要用户点 ×，但 `CastSeconds` 到点也会被收掉；
  常驻通知同样随收尾消失。

---

## 6.6 希沃自动关机拦截（3.0.6，默认开启）

现场要拦的不是老师手动关机，而是**希沃管家按学校代码下发的定时关机**。它有**两条**路径，
3.0.6 都盖住了：

| 路径 | 现象 | 怎么拦 |
|---|---|---|
| Electron 主进程 `exec("shutdown -s -f -t 0")` | 锁屏界面点关机没反应（弹窗被锁屏挡住） | IFEO 网关（`shutdown.exe`） |
| **session 0 的服务 `SeewoFreezeUpdateAssist.exe` 直接调 `ExitWindowsEx`** | **到点照样关机** | 注入钩子（**不再限制会话**） |

> 3.0.5 只注入 console session（session 1），而服务在 session 0，所以定时关机一直没拦住。
> 3.0.6 去掉会话过滤，只保留「是不是希沃家族」，并按 `WTSQuerySessionInformation` 判断锁屏。

| 层 | 机制 | 覆盖 |
|---|---|---|
| B | IFEO 网关 `fkSeewoPowerGate_<hash>.exe`（`HKLM\...\Windows NT\CurrentVersion\Image File Execution Options\shutdown.exe`） | `shutdown.exe /s /r /l`；上下 10 层父进程链里出现 `*seewo*` 或 `covershutdown.exe` 才询问 |
| A | 注入 `fkSeewoPowerHook.dll`（x86/x64）到**希沃家族进程，不限会话** | `ExitWindowsEx` / `InitiateSystemShutdown*` / `InitiateShutdown` / `NtShutdownSystem` / `NtInitiatePowerAction` / `NtSetSystemPowerState` |
| C | `WM_QUERYENDSESSION` 返回 FALSE | **默认关**——拦不住希沃，还会盖住弹窗（见 docs §6.5） |

- **老师手动关机 / Ctrl+Alt+Del / 其他软件 / Windows 更新 全部不受影响**：网关仍然会被调一次，
  判定不是希沃后立即原样执行 `shutdown.exe`（不弹窗、不改参数、不改退出码）。
- **锁屏时不弹窗**：`PowerGuardSecureDesktop=1`（默认）下，锁屏收到的请求直接拒绝，
  并用 `WTSSendMessageW` 在锁屏上弹一条「已拦截」的系统消息，不再"点了没反应"。
- 逆向依据：`SeewoFreezeUpdateAssist.exe` 里有 `/api/v1/excute_reboot`（本地 6082）、
  `PowerOffViaSeewoCore`、`hook_shutdown`；`CoverShutdown.exe` 有自己的 `ExitWindowsEx`。

VM 实测（2026-12-04，testenvironment-seewo）：

| 用例 | 证据 | 结果 |
|---|---|---|
| 注入覆盖 | `首次扫描 total=188 seewo=9 injected=8` | session 0 的 `SeewoCore` / `SeewoFreezeUpdateAssist` 都进去了 |
| 钩子挂钩 | `[3780] attach bits=32 iat=4 cached=46 exitwe=1 init=1 nt=1` | 六大关机 API 全挂上 |
| **真实链路** `curl 127.0.0.1:6082/api/v1/excute_reboot` | `[3780] ask action=restart allow=0` | **机器没重启** |
| 锁屏分支 | `power: 安全桌面/锁屏上收到 restart 请求（来自希沃 …）` | 不弹窗、直接拒 |
| 网关 | `gate … seewo=seewoserviceassistant.exe ask=1` → `denied` | 拦住 |

- 配置项（`--set` 或托盘设置，**重启守护进程生效**）：

| 键 | 默认 | 说明 |
|---|---|---|
| `PowerGuard` | 1 | 总开关 |
| `PowerGuardSeewoOnly` | **1** | 只拦希沃来源；设 0 = 退回「谁调都问」（网关读 `HKLM\SOFTWARE\fkSeewo\PowerAll`） |
| `PowerGuardSecureDesktop` | **1** | 锁屏时不弹窗、直接拒绝 + 锁屏系统消息 |
| `PowerGuardSession` | 0 | C 层兜底，默认关 |
| `PowerGuardTimeoutSec` | 0 | 询问超时秒，0 = 一直等；超时按拒绝 |

- 自检：

```text
fkSeewoDaemon.exe --power-prompt-selftest                          只看弹窗
fkSeewoDaemon.exe --power-guard-test --auto-deny --seconds 90      起守护并自动拒绝（无人值守验证）
curl http://127.0.0.1:6082/api/v1/excute_reboot                     真实链路（应被拒，机器不重启）
```

- 判据：`guard.log` 的 `power:` 行；`C:\Windows\Temp\fkSeewoPowerHook.log`（session 0 的 hook 日志在这里）；
  `%TEMP%\fkSeewoPowerGate.log`；`--status` 的 `power_seewo_only` / `power_seewo` / `power_injected`。

---
## 7. 结束进程防护（3.0 核心）

- 守护进程启动后调用 `RtlSetProcessIsCritical(TRUE)`（需要管理员 + SeDebugPrivilege）。
  任何人用任务管理器 / `taskkill /f` / `TerminateProcess` 结束它 → 内核直接 bugcheck
  （`CRITICAL_PROCESS_DIED` 蓝屏）。
- keeper 哨兵兜底：守护进程消失、且**没有合法停止令牌**、也不在更新中 → `NtRaiseHardError(..., OptionShutdownSystem)`，
  失败再退「关键进程自杀」→ 同样蓝屏。
- **唯一安全出口**：
  1. 托盘 → 停止运行并退出 → 口令（写停止标记，本次开机内不再自动拉起）
  2. `fkSeewoTool.exe --stop <口令>`（或 `fkSeewoDaemon.exe --stop <口令>`）
  两者都写 HMAC 停止令牌（`FKSTOP1|<tick>|<hex>`）→ 解除关键进程标记 → 退场，keeper 看到令牌安静退出。
- 不误伤的场景：
  - **关机 / 注销**：托盘窗口收 `WM_QUERYENDSESSION` 就先解除保护再退（不会蓝屏）
  - **自己崩溃**：`CrashFilter` 先解除保护再重启（不算「被结束进程」）
  - **更新**：`updating.flag` + `Global\fkSeewo.UpdateQuit` 事件 → 解除保护、体面退出
- 口令错了：`--stop` 返回 5，守护进程继续受保护；**不要尝试强杀验证**。

---

## 8. Windows Defender 白名单

启动器每次启动都会（守护进程启动时再补一次）：

1. `Add-MpPreference -ExclusionPath <程序目录、数据目录、MachineDir、C:\Windows 隐蔽运行时目录、目录下所有 exe>`
2. `Add-MpPreference -ExclusionProcess <1.exe, fkSeewo*.exe, PrintIsolationHost.exe, ...>`
3. PowerShell 不可用 / 被策略挡住 → 退注册表 `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\{Paths,Processes}`

日志里能看到 `defender: Add-MpPreference ran=… rc=… paths=… procs=…`。开启了篡改保护时注册表兜底会失败，属正常。

---

## 9. 一键更新器 `fkSeewoUpdate.exe`

放在 `D:\1` 里双击（UAC 点是），或命令行 `D:\1\fkSeewoUpdate.exe --dir D:\1`。

1. **提权** + `SeDebugPrivilege / SeRestorePrivilege / SeTakeOwnershipPrivilege`
2. **自检载荷**：5 个文件从内嵌 RCDATA 读出并算 SHA-256，缺一个就整体不动（退出码 11）
3. **打标**：写 `%LOCALAPPDATA%\fkSeewo\updating.flag` 和 `%ProgramData%\fkSeewo\updating.flag`，
   并投 `Global\fkSeewo.UpdateQuit` → 新版守护进程解除保护、体面退出（不蓝屏）
4. **停旧版**：先等 8s 让它自己退，再最多 12 轮强杀（旧版没有保护，强杀也安全）
5. **备份** 到 `D:\1\backup\<时间戳>\`
6. **删除所有旧版**：`fkSeewo.exe` / `WindowGuard*.exe` / `*.ini` / `*.old-*` / `*.new`、
   所有隐藏运行时副本（`C:\Windows\...\PrintIsolationHost.exe` + 备选落点）、
   `%LOCALAPPDATA%\fkSeewo\fkSeewoDaemon.exe`
7. **写新版 5 个文件**（每个都校验 SHA-256，失败重试 + 重启后替换兜底）
8. **拉起**：优先建 SYSTEM 计划任务 `fkSeewo Boot` 并立即运行；失败退回直接拉起 `1.exe --quiet`
9. 退出码：0 成功；10 需管理员；11 载荷缺失；13 旧进程杀不掉；14 写入失败；15 拉起失败

---

## 10. 排障

```text
fkSeewoTool.exe --status                 # protect / tray / ui / records / strikes / frozen
fkSeewoTool.exe --log 80                 # 最近 80 行 guard.log
fkSeewoTool.exe --selftest               # 配置密文 / 口令 / 令牌自检
fkSeewoDaemon.exe --ui-selfcheck <口令>  # 进程内自检：真口令框 → 设置界面（成功 exit 0）
fkSeewoTool.exe --config                 # 打印解密后的配置
type %LOCALAPPDATA%\fkSeewo\keeper.log
type C:\ProgramData\fkSeewo\boot.log
```

常见现象：

| 现象 | 看什么 |
|---|---|
| 守护进程没起来 | `guard.log` 里 `fatal:` / `protect:` 行；`--stop` 口令对不对；**3.0.6 起先看是不是停止标记还在**（`fkSeewoTool --status` 的 `stop_marker=`，要恢复跑 `--start`） |
| 托盘没图标 | `--status` 的 `tray=` 与 `ui=`；explorer 重启后图标会自动补回 |
| 设置保存失败 | 日志 `config: 已写入加密覆盖` 还是 `保存失败`；exe 是否只读；3.0.1 之前 `.fkcfg` 已存在时必失败（隐藏属性 + CREATE_ALWAYS），先升级 |
| 文字广播没出现 | 先跑 `fkSeewoTool.exe --cast-diag`；再看 `guard.log` 的 `cast:`：真 Core 端口、注入条数、`ws open …/SeewoHugoService`、`tls 握手失败`（客户端在校验证书）、`写不进 …（Win32=N）`。判据见 `docs/文字广播-真机写失败-排障.md` |
| 托盘「停止运行」输完口令没反应 | 3.0.5 的 `PowerGuardStop` 无界 join 死锁（见 §0.1），3.0.6 已修。`guard.log` 里如果只有 `stop requested` + `power: 管道服务退出` 就再无下文，就是这条 |
| 停止后 1 秒又起来了 | 会话桥把 1.exe 又投了一次（3.0.5 只看 Alive 事件）。3.0.6 起巡检先看停止标记；`fkSeewoTool --status` 的 `stop_marker=` 应为 1，`--start` 可恢复 |
| 蓝屏了 | bugcheck 是 `CRITICAL_PROCESS_DIED`（被强杀）或 `0xC000021A`（keeper 兜底）——都是设计行为 |

---

## 11. 测试（Windows 虚拟机）

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\smoke-test.ps1
```

覆盖：自检 → 加密改配置 → 启动守护进程 → 顽固靶子（strikes/frozen）→ 还原 → 错口令拒绝 →
正确口令安全停止 → 还原配置。**脚本不会强杀守护进程**（会蓝屏，这是设计）。

> **不要在 SSH 会话里直接跑**：Win32-OpenSSH 会给会话建作业对象，SSH 断开时会把守护进程
> 一起结束 → 关键进程 bugcheck。脚本检测到 `$env:SSH_CONNECTION` 会直接退出；
> VM 上要用 `tests\vm-launch-interactive.ps1`（SYSTEM 计划任务 → 会话桥 → 启动器 → 守护进程）
> 和 `tests\vm-launch-target.ps1`（把测试靶子投进 console 会话）。

蓝屏分支要单独验：开保护后 `taskkill /f /pid <daemon>`，VM 会 bugcheck；
重启后 `Get-WinEvent -FilterHashtable @{LogName='System'; Id=1001}` 能看到 BugCheck 代码。
2026-11-24 在 Win10 1909 VM 实测结果为 `0x000000ef (CRITICAL_PROCESS_DIED)`（证据见 `tests\evidence\vm-bugcheck.txt`）。
