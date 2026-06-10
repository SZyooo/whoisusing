# Build whoisusing GUI application
# Compiles whoisusing.cs into whoisusing.exe

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$src = Join-Path $PSScriptRoot "whoisusing.cs"
$out = Join-Path $PSScriptRoot "whoisusing.exe"

Write-Host "Compiling $src ..." -ForegroundColor Cyan

& $csc /target:winexe /out:$out /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Core.dll $src 2>&1

if ($LASTEXITCODE -eq 0) {
    Write-Host "Build successful: $out" -ForegroundColor Green
    Write-Host ""
    Write-Host "You can now run: .\whoisusing.exe" -ForegroundColor Yellow
} else {
    Write-Host "Build failed." -ForegroundColor Red
}
