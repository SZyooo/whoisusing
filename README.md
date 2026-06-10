# whoisusing

**whoisusing** is a lightweight Windows tool that finds which processes are holding open handles to a specific file or USB drive. No external dependencies required — it uses the Windows Restart Manager API internally.

## Usage

```powershell
# Check a specific file
.\whoisusing.ps1 C:\path\to\file.txt

# Check an entire USB drive
.\whoisusing.ps1 D:\

# Kill the locking processes
.\whoisusing.ps1 D:\ -Kill

# Output as objects for further processing
.\whoisusing.ps1 D:\ -PassThru | Export-Csv locks.csv
```

## How it works

The script embeds C# code that calls `rstrtmgr.dll` (Windows Restart Manager API) — the same API Windows uses when it tells you "this file is in use." When you specify a drive, it scans all files on the drive.

## Requirements

- Windows 7 / Windows Server 2008 R2 or later
- PowerShell 5.1 or later (or PowerShell 7+)
- **Administrator privileges** are recommended for detecting processes from other users/system accounts

## Installation

```powershell
git clone https://github.com/SZyooo/whoisusing.git
cd whoisusing
Set-ExecutionPolicy -Scope Process RemoteSigned  # if needed
.\whoisusing.ps1 D:\
```

## License

MIT
