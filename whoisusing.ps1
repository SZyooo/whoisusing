<#
.SYNOPSIS
    Find which processes are using a specified file or drive.

.DESCRIPTION
    whoisusing is a PowerShell tool that identifies all processes currently holding
    an open handle to a target file or drive. It uses the Windows Restart Manager
    API (rstrtmgr.dll) internally, so no external dependencies are needed.

    For USB drives, simply pass the drive root path (e.g. D:\) and the tool will
    scan all files on the drive to find locking processes.

.PARAMETER Path
    Path to the file or drive to inspect. Supports absolute paths, relative paths,
    and drive letters (e.g. D:\, E:\).

.PARAMETER Kill
    Kill all found processes after displaying results. Use with caution.

.PARAMETER PassThru
    Output results as objects instead of formatted text (useful for piping).

.EXAMPLE
    .\whoisusing.ps1 C:\Users\me\document.docx
    .\whoisusing.ps1 D:\
    .\whoisusing.ps1 D:\ -Kill
    .\whoisusing.ps1 "C:\Program Files\SomeApp\config.ini" -PassThru | Export-Csv locks.csv
#>

param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string]$Path,

    [switch]$Kill,

    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

# ── Admin check ───────────────────────────────────────────────────────────────
$currentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning "Not running as Administrator – some processes may not be detected.`nRestart PowerShell with 'Run as Administrator' for full results.`n"
}

# ── Path resolution ───────────────────────────────────────────────────────────
try {
    $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    $targetPaths = @($resolved.Path)
} catch {
    # Maybe it's a drive root
    if ($Path -match '^[A-Za-z]:\\?$') {
        $driveLetter = $Path[0]
        $root = "$driveLetter`:\"
        if (-not (Test-Path $root)) {
            Write-Error "Drive '$root' not found."
            exit 1
        }
        Write-Host "Scanning all files on drive $root ..." -ForegroundColor Cyan
        $targetPaths = Get-ChildItem $root -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }
        if ($targetPaths.Count -eq 0) {
            Write-Host "No files found on drive $root." -ForegroundColor Yellow
            exit 0
        }
        Write-Host "Found $($targetPaths.Count) files to check." -ForegroundColor Cyan
    } else {
        Write-Error "Path not found: $Path"
        exit 1
    }
}

# ── Embedded C# (Restart Manager API) ─────────────────────────────────────────
$csharpCode = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;

public class FileUsageFinder
{
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RmStartSession(
        out uint pSessionHandle,
        int dwSessionFlags,
        [MarshalAs(UnmanagedType.LPWStr)] string strSessionKey);

    [DllImport("rstrtmgr.dll", ExactSpelling = true)]
    private static extern int RmEndSession(uint pSessionHandle);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RmRegisterResources(
        uint dwSession,
        uint nFiles,
        [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)]
        string[] rgsFilenames,
        uint nApplications,
        IntPtr rgApplications,
        uint nServices,
        [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)]
        string[] rgsServiceNames);

    [DllImport("rstrtmgr.dll", ExactSpelling = true)]
    private static extern int RmGetList(
        uint dwSession,
        out uint pnProcInfoNeeded,
        ref uint pnProcInfo,
        [In, Out, MarshalAs(UnmanagedType.LPArray)]
        RM_PROCESS_INFO[] rgAffectedApps,
        out uint lpdwRebootReasons);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string strServiceShortName;
        public RM_APP_TYPE ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bRestartable;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public long ProcessStartTime;
    }

    public enum RM_APP_TYPE : uint
    {
        RmUnknownApp = 0,
        RmMainWindow = 1,
        RmOtherWindow = 2,
        RmService = 3,
        RmExplorer = 4,
        RmConsole = 5,
        RmCritical = 1000
    }

    public class ProcessInfo
    {
        public int ProcessId { get; set; }
        public string ProcessName { get; set; }
        public string AppName { get; set; }
        public string ApplicationType { get; set; }
        public int SessionId { get; set; }
        public bool Restartable { get; set; }
    }

    public static List<ProcessInfo> FindProcesses(string filePath)
    {
        var result = new List<ProcessInfo>();
        uint sessionHandle;
        string sessionKey = Guid.NewGuid().ToString();
        const int ERROR_MORE_DATA = 234;
        const int ERROR_ACCESS_DENIED = 5;

        int ret = RmStartSession(out sessionHandle, 0, sessionKey);
        if (ret != 0)
        {
            if (ret == ERROR_ACCESS_DENIED)
                throw new UnauthorizedAccessException(
                    "Administrator privileges required. Run PowerShell as Administrator.");
            return result;
        }

        try
        {
            ret = RmRegisterResources(sessionHandle, 1, new[] { filePath },
                0, IntPtr.Zero, 0, null);

            if (ret == ERROR_ACCESS_DENIED)
                throw new UnauthorizedAccessException(
                    "Administrator privileges required. Run PowerShell as Administrator.");

            if (ret != 0) return result;

            uint pnProcInfoNeeded = 0;
            uint pnProcInfo = 0;
            uint rebootReasons;

            ret = RmGetList(sessionHandle, out pnProcInfoNeeded,
                ref pnProcInfo, null, out rebootReasons);

            if (pnProcInfoNeeded == 0) return result;

            var processInfos = new RM_PROCESS_INFO[pnProcInfoNeeded];
            pnProcInfo = pnProcInfoNeeded;
            ret = RmGetList(sessionHandle, out pnProcInfoNeeded,
                ref pnProcInfo, processInfos, out rebootReasons);

            if (ret != 0) return result;

            for (int i = 0; i < pnProcInfo; i++)
            {
                string procName;
                try
                {
                    var proc = Process.GetProcessById(processInfos[i].Process.dwProcessId);
                    procName = proc.ProcessName;
                }
                catch
                {
                    procName = "Unknown";
                }

                result.Add(new ProcessInfo
                {
                    ProcessId = processInfos[i].Process.dwProcessId,
                    ProcessName = procName,
                    AppName = processInfos[i].strAppName ?? "",
                    ApplicationType = processInfos[i].ApplicationType.ToString(),
                    SessionId = (int)processInfos[i].TSSessionId,
                    Restartable = processInfos[i].bRestartable
                });
            }
        }
        finally
        {
            RmEndSession(sessionHandle);
        }

        return result;
    }
}
'@

# ── Compile C# ────────────────────────────────────────────────────────────────
try {
    Add-Type -TypeDefinition $csharpCode -ErrorAction Stop
} catch {
    Write-Error "Failed to compile native helper: $_"
    exit 1
}

# ── Scan ──────────────────────────────────────────────────────────────────────
$allResults = @()
$count = $targetPaths.Count
$processed = 0

foreach ($fp in $targetPaths) {
    $processed++
    if ($count -gt 50) {
        $pct = [math]::Round($processed * 100.0 / $count, 0)
        Write-Progress -Activity "Scanning files" -Status "$pct% ($processed/$count)" -PercentComplete $pct
    }

    try {
        $procs = [FileUsageFinder]::FindProcesses($fp)
        foreach ($p in $procs) {
            $allResults += [PSCustomObject]@{
                File          = $fp
                ProcessId     = $p.ProcessId
                ProcessName   = $p.ProcessName
                AppName       = $p.AppName
                ApplicationType = $p.ApplicationType
                SessionId     = $p.SessionId
                Restartable   = $p.Restartable
            }
        }
    } catch [UnauthorizedAccessException] {
        Write-Error $_.Exception.Message
        exit 1
    } catch {
        # skip files that can't be inspected
    }
}

# ── Deduplicate ───────────────────────────────────────────────────────────────
$uniqueResults = $allResults | Sort-Object ProcessId -Unique

# ── Output ────────────────────────────────────────────────────────────────────
if ($PassThru) {
    $uniqueResults
    exit
}

$uniqueResults = $uniqueResults | Sort-Object ProcessName

Write-Host ""
if ($uniqueResults.Count -eq 0) {
    Write-Host "No process is currently using the specified path." -ForegroundColor Green
    exit 0
}

Write-Host "Found $($uniqueResults.Count) process(es) with open handles:" -ForegroundColor Yellow
Write-Host ""

$uniqueResults | ForEach-Object {
    $pidStr    = "PID: $($_.ProcessId)".PadRight(15)
    $nameStr   = "Name: $($_.ProcessName)".PadRight(28)
    $typeStr   = "Type: $($_.ApplicationType)"
    Write-Host $pidStr -ForegroundColor Red -NoNewline
    Write-Host $nameStr -ForegroundColor White -NoNewline
    Write-Host $typeStr -ForegroundColor Gray

    if ($_.AppName) {
        Write-Host "     App: $($_.AppName)" -ForegroundColor DarkGray
    }
    if ($_.SessionId -gt 0) {
        Write-Host "     Session: $($_.SessionId)" -ForegroundColor DarkGray
    }
}

Write-Host ""

# ── Kill mode ─────────────────────────────────────────────────────────────────
if ($Kill) {
    Write-Host "Attempting to terminate processes ..." -ForegroundColor Magenta
    foreach ($p in $uniqueResults) {
        try {
            $proc = Get-Process -Id $p.ProcessId -ErrorAction Stop
            $proc.Kill()
            Write-Host "  Killed $($p.ProcessName) (PID: $($p.ProcessId))" -ForegroundColor Red
        } catch {
            Write-Warning "  Failed to kill $($p.ProcessName) (PID: $($p.ProcessId)): $_"
        }
    }
}
