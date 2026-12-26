# vm-ui-test.ps1 - 在 console 会话（session 1）里跑：托盘 → 设置 → 口令 → 设置界面 → 暂停/恢复
# 由 vm-ui-test-run.ps1 通过 SYSTEM 计划任务 + 会话桥投进来
$ErrorActionPreference = 'Stop'
$bin = 'C:\work\fk3\bin'
$out = 'C:\work\fk3\ui-result.txt'

Add-Type @"
using System;
using System.Runtime.InteropServices;
public class U {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowW(string cls, string title);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern bool SetWindowText(IntPtr h, string text);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageStr(IntPtr h, uint msg, IntPtr w, string l);
    [DllImport("user32.dll")] public static extern IntPtr SetFocus(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowTextLengthW(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageGetText(IntPtr h, uint msg, IntPtr w, System.Text.StringBuilder l);
    [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);

    // C# 里传真正的 NULL，避免 PowerShell 把 $null 变成空字符串
    public static IntPtr FindByClass(string cls) { return FindWindowW(cls, null); }
    public static IntPtr ChildByClass(IntPtr parent, string cls) { return FindWindowExW(parent, IntPtr.Zero, cls, null); }
    public static IntPtr ChildByText(IntPtr parent, string cls, string text) { return FindWindowExW(parent, IntPtr.Zero, cls, text); }

    public delegate bool EnumChildProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, EnumChildProc cb, IntPtr l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr h, System.Text.StringBuilder sb, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr h, System.Text.StringBuilder sb, int n);
    public static string[] Children(IntPtr parent) {
        var res = new System.Collections.Generic.List<string>();
        EnumChildWindows(parent, (h, l) => {
            var c = new System.Text.StringBuilder(128); GetClassNameW(h, c, 128);
            var t = new System.Text.StringBuilder(256); GetWindowTextW(h, t, 256);
            res.Add(c.ToString() + "=" + t.ToString());
            return true;
        }, IntPtr.Zero);
        return res.ToArray();
    }
}
"@

$WM_COMMAND = 0x0111
$BM_CLICK   = 0x00F5

function Note($s) { $s | Out-File -FilePath $out -Append -Encoding UTF8 }
"== fkSeewo UI test $(Get-Date -Format 's') ==" | Out-File -FilePath $out -Encoding UTF8

$tray = [U]::FindByClass('fkSeewo.Tray')
Note "tray=$tray"
if ($tray -eq [IntPtr]::Zero) { Note 'STOP: tray window not found'; Get-Content $out; exit 1 }

# 1. 模拟托盘菜单「设置...」
[void][U]::PostMessage($tray, $WM_COMMAND, [IntPtr]40001, [IntPtr]::Zero)
Start-Sleep -Milliseconds 900

# 2. 口令框
$pass = [U]::FindByClass('fkSeewo.Pass')
Note "passDlg=$pass"
if ($pass -eq [IntPtr]::Zero) { Note 'STOP: password dialog not found'; Get-Content $out; exit 2 }

$edit = [U]::ChildByClass($pass, 'EDIT')
$okBtn = [U]::ChildByText($pass, 'BUTTON', '确定')
Note "edit=$edit okBtn=$okBtn"
if ($edit -eq [IntPtr]::Zero -or $okBtn -eq [IntPtr]::Zero) { Note 'STOP: controls missing'; Get-Content $out; exit 3 }

$il = (& whoami /groups | Out-String)
Note ("il=" + (($il -split "`n" | Where-Object { $_ -match 'S-1-16-' }) -join ' '))
$r1 = [U]::SetWindowText($edit, '')
[void][U]::SetFocus($edit)
foreach ($ch in 'FkSeewo!!6767'.ToCharArray()) {
    [void][U]::SendMessage($edit, 0x0102, [IntPtr][int]$ch, [IntPtr]::Zero)
}
Start-Sleep -Milliseconds 300
$sb = New-Object System.Text.StringBuilder 256
$n = [U]::SendMessageGetText($edit, 0x000D, [IntPtr]256, $sb)
Note ("wmgettext n=$n text=" + $sb.ToString())
[void][U]::SendMessage($okBtn, $BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero)
Start-Sleep -Milliseconds 2000

# 3. 设置界面
$set = [U]::FindByClass('fkSeewo.Settings')
Note "settings=$set"
if ($set -eq [IntPtr]::Zero) { Note ("passStillOpen=" + [U]::FindByClass('fkSeewo.Pass')); $p2=[U]::FindByClass('fkSeewo.Pass'); if ($p2 -ne [IntPtr]::Zero) { Note ("children=" + ([U]::Children($p2) -join ' | ')) }; Note 'FAIL: settings window did not appear'; Get-Content $out; exit 4 }
Note 'OK: password accepted, settings window opened'

$pauseBtn  = [U]::ChildByText($set, 'BUTTON', '暂停')
$resumeBtn = [U]::ChildByText($set, 'BUTTON', '恢复')
$cancelBtn = [U]::ChildByText($set, 'BUTTON', '取消')
Note "pauseBtn=$pauseBtn resumeBtn=$resumeBtn cancelBtn=$cancelBtn"

function AutoPaused {
    $st = & "$bin\fkSeewoTool.exe" --status | Out-String
    $m = [regex]::Match($st, 'auto_paused=(\d)')
    if ($m.Success) { return $m.Groups[1].Value } else { return '?' }
}

if ($pauseBtn -ne [IntPtr]::Zero) {
    [void][U]::SendMessage($pauseBtn, $BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero)
    Start-Sleep -Milliseconds 800
    Note ("after-pause auto_paused=" + (AutoPaused))
}

if ($resumeBtn -ne [IntPtr]::Zero) {
    [void][U]::SendMessage($resumeBtn, $BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero)
    Start-Sleep -Milliseconds 800
    Note ("after-resume auto_paused=" + (AutoPaused))
}

if ($cancelBtn -ne [IntPtr]::Zero) {
    [void][U]::SendMessage($cancelBtn, $BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero)
    Start-Sleep -Milliseconds 600
    Note ("settings-after-cancel=" + [U]::FindByClass('fkSeewo.Settings'))
}

Note 'DONE'
Get-Content $out
