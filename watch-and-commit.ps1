<#
.SYNOPSIS
    Watches the repo directory and auto-commits any file changes.

.DESCRIPTION
    Uses a FileSystemWatcher to detect creates, edits, deletes, and renames,
    then stages and commits them with a descriptive message. Runs until you
    press Ctrl+C.

.NOTES
    Requires the git remote to be configured (set via git remote add origin ...).
    Does NOT automatically push — run 'git push' manually when ready.
#>

$watcher = New-Object System.IO.FileSystemWatcher
$watcher.Path = Split-Path -Parent $MyInvocation.MyCommand.Path
$watcher.IncludeSubdirectories = $true
$watcher.EnableRaisingEvents = $true

$ignorePatterns = @('\.git\', '\.gitignore')

function Should-Ignore($path) {
    foreach ($pattern in $ignorePatterns) {
        if ($path -match [regex]::Escape($pattern)) { return $true }
    }
    return $false
}

$action = {
    $path = $Event.SourceEventArgs.FullPath
    $changeType = $Event.SourceEventArgs.ChangeType
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

    if (Should-Ignore $path) { return }

    $relPath = [System.IO.Path]::GetRelativePath($watcher.Path, $path)

    Write-Host "[$timestamp] $changeType : $relPath" -ForegroundColor Cyan

    try {
        Push-Location $watcher.Path
        git add -A 2>&1 | Out-Null
        $msg = "auto: $changeType $relPath"
        git commit -m $msg --allow-empty 2>&1 | Out-Null
    } catch {
        # ignore commit failures (e.g. no changes)
    } finally {
        Pop-Location
    }
}

Register-ObjectEvent $watcher "Created" -Action $action | Out-Null
Register-ObjectEvent $watcher "Changed" -Action $action | Out-Null
Register-ObjectEvent $watcher "Deleted" -Action $action | Out-Null
Register-ObjectEvent $watcher "Renamed" -Action $action | Out-Null

Write-Host "Auto-commit watcher is running in: $($watcher.Path)" -ForegroundColor Green
Write-Host "Press Ctrl+C to stop." -ForegroundColor Yellow

# Keep the script running
while ($true) {
    Start-Sleep -Seconds 1
}
