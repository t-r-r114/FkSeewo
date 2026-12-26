# vm-ui-diag.ps1 - 诊断：session / 窗口站 / 桌面 / 能否枚举到 fkSeewo 窗口
$out = 'C:\work\fk3\ui-diag.txt'
Add-Type @"
using System;
using System.Collections.Generic;
using System.Text;
using System.Runtime.InteropServices;
public class D {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder sb, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder sb, int n);
    [DllImport("user32.dll")] public static extern IntPtr GetProcessWindowStation();
    [DllImport("user32.dll")] public static extern IntPtr GetThreadDesktop(uint tid);
    [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern bool GetUserObjectInformation(IntPtr h, int idx, StringBuilder buf, int len, out int needed);
    public static string ObjName(IntPtr h) {
        var sb = new StringBuilder(256); int need;
        return GetUserObjectInformation(h, 2, sb, 512, out need) ? sb.ToString() : "?";
    }
    public static List<string> ListWindows() {
        var res = new List<string>();
        EnumWindows((h, l) => {
            uint pid; GetWindowThreadProcessId(h, out pid);
            var c = new StringBuilder(256); GetClassName(h, c, 256);
            var t = new StringBuilder(256); GetWindowText(h, t, 256);
            res.Add(pid.ToString() + "|" + c.ToString() + "|" + t.ToString());
            return true;
        }, IntPtr.Zero);
        return res;
    }
}
"@
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("time=" + (Get-Date -Format s))
$lines.Add("session=" + [Diagnostics.Process]::GetCurrentProcess().SessionId)
$lines.Add("station=" + [D]::ObjName([D]::GetProcessWindowStation()))
$lines.Add("desktop=" + [D]::ObjName([D]::GetThreadDesktop([D]::GetCurrentThreadId())))
$all = [D]::ListWindows()
$lines.Add("windows=" + $all.Count)
foreach ($w in $all) {
    if ($w -match 'fkSeewo|fkseewo' -or $w -match '\|EDIT\||\|BUTTON\|') { $lines.Add('  ' + $w) }
}
$lines | Out-File -FilePath $out -Encoding UTF8
Get-Content $out
