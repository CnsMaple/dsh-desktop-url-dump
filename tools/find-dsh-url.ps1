#!/usr/bin/env powershell
# find-dsh-url.ps1 — 适配「官方 DeepSeek Harness 桌面版」的 URL 探测
#
# 官方桌面版（DeepSeek Harness.exe / dsh-desktop-host）把 Web 服务跑在
# 127.0.0.1:<随机端口>，鉴权用的 launch token 由 randomBytes(32) 每进程随机生成，
# 只存在于内存（WeakMap），不落盘、不写日志。旧版 tauri 的日志抓取方式因此失效。
#
# 本脚本：
#   1) 找到正在运行的「DeepSeek Harness.exe」主进程/host 进程（排除 --type= 子进程）
#   2) 取它们在本机回环地址上的监听端口（Web 服务端口，如 13422，重启后会变）
#   3) 只读扫描这些进程的内存，定位 "?token=<token>" 形式的地址，抽取候选 token
#   4) 逐个 HTTP 校验（正确 token 返回 303 / 已认证 200），输出第一条可用地址：
#        http://127.0.0.1:<port>/?token=<token>
#
# stdout：第一行即干净的 URL（可直接复制/管道）。诊断信息走 stderr。
# 退出码：0=找到；1=没找到（桌面端未启动 / token 还没生成）。
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ProgressPreference = 'SilentlyContinue'

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Collections.Generic;
public static class MemScanOfficial {
    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_BASIC_INFORMATION {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MEMORY_BASIC_INFORMATION mbi, IntPtr len);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    static bool Readable(uint p) {
        if ((p & 0x01) != 0) return false;
        if ((p & 0x100) != 0) return false;
        uint b = p & 0xff;
        return b==0x02||b==0x04||b==0x08||b==0x20||b==0x40||b==0x80;
    }
    public static List<string> Scan(int pid, string needle, int maxTok) {
        var found = new List<string>();
        var seen = new HashSet<string>();
        IntPtr h = OpenProcess(0x0410, false, pid);
        if (h == IntPtr.Zero) return found;
        try {
            byte[] nb = Encoding.ASCII.GetBytes(needle);
            long addr = 0; long maxAddr = 0x7FFFFFFF0000L;
            MEMORY_BASIC_INFORMATION mbi;
            while (addr < maxAddr) {
                IntPtr q = VirtualQueryEx(h, new IntPtr(addr), out mbi, new IntPtr(Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION))));
                if (q == IntPtr.Zero) break;
                long baseA = mbi.BaseAddress.ToInt64();
                long size = mbi.RegionSize.ToInt64();
                if (size <= 0) break;
                if (mbi.State == 0x1000 && Readable(mbi.Protect) && size <= 0x40000000L) {
                    int chunk = 4*1024*1024; long off = 0;
                    while (off < size) {
                        int toRead = (int)Math.Min((long)chunk, size - off);
                        byte[] buf = new byte[toRead];
                        IntPtr got;
                        if (ReadProcessMemory(h, new IntPtr(baseA+off), buf, new IntPtr(toRead), out got) && (long)got > 0) {
                            int gl = (int)(long)got; int i = 0;
                            while (i <= gl - nb.Length) {
                                bool m = true;
                                for (int k=0;k<nb.Length;k++){ if (buf[i+k]!=nb[k]){ m=false; break; } }
                                if (m) {
                                    int p = i + nb.Length; var sb = new StringBuilder();
                                    while (p < gl && sb.Length < maxTok) {
                                        byte b = buf[p];
                                        if ((b>='A'&&b<='Z')||(b>='a'&&b<='z')||(b>='0'&&b<='9')||b=='-'||b=='_'||b=='.') { sb.Append((char)b); p++; } else break;
                                    }
                                    string t = sb.ToString();
                                    if (t.Length >= 20 && seen.Add(t)) found.Add(t);
                                    i = p;
                                } else i++;
                            }
                        }
                        off += toRead;
                    }
                }
                long next = baseA + size; if (next <= addr) break; addr = next;
            }
        } finally { CloseHandle(h); }
        return found;
    }
}
"@

function Test-Token([string]$url) {
    try {
        $r = Invoke-WebRequest -Uri $url -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 5 -ErrorAction Stop
        if ($r.StatusCode -eq 200 -or $r.StatusCode -eq 303) { return $true }
    } catch {
        $resp = $_.Exception.Response
        if ($resp) { $c = [int]$resp.StatusCode; if ($c -eq 303 -or $c -eq 200) { return $true } }
    }
    return $false
}

# 1) main/host 进程
$procs = Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'DeepSeek Harness.exe' -and ($_.CommandLine -notmatch '--type=') }
if (-not $procs) { [Console]::Error.WriteLine('no DeepSeek Harness main process'); exit 1 }
$pids = @($procs | Select-Object -ExpandProperty ProcessId)
[Console]::Error.WriteLine('pids=' + ($pids -join ','))

# 2) 回环监听端口
$ports = New-Object System.Collections.Generic.List[int]
foreach ($procId in $pids) {
    try {
        Get-NetTCPConnection -State Listen -OwningProcess $procId -ErrorAction SilentlyContinue |
            Where-Object { $_.LocalAddress -eq '127.0.0.1' -or $_.LocalAddress -eq '::1' } |
            ForEach-Object { if (-not $ports.Contains([int]$_.LocalPort)) { $ports.Add([int]$_.LocalPort) } }
    } catch {}
}
if ($ports.Count -eq 0) { $ports.Add(13422) }
[Console]::Error.WriteLine('ports=' + ($ports -join ','))

# 3) 内存扫描取候选 token
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$cands = New-Object System.Collections.Generic.List[string]
foreach ($procId in $pids) {
    $r = [MemScanOfficial]::Scan([int]$procId, '?token=', 64)
    foreach ($t in $r) { if (-not $cands.Contains($t)) { $cands.Add($t) } }
}
$sw.Stop()
[Console]::Error.WriteLine('scan_ms=' + $sw.ElapsedMilliseconds + ' raw=' + $cands.Count)

# 4) 逐个校验
foreach ($t in $cands) {
    $variants = @($t)
    if ($t.Length -gt 43) { $variants += $t.Substring(0,43) }
    foreach ($v in $variants) {
        foreach ($p in $ports) {
            $url = "http://127.0.0.1:$p/?token=$v"
            if (Test-Token $url) { Write-Output $url; exit 0 }
        }
    }
}
[Console]::Error.WriteLine('no valid token found')
exit 1
