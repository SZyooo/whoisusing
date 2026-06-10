# whoisusing

**whoisusing** 是一个轻量级 Windows 工具，用于查找哪些进程正在占用某个文件或 U 盘。内置图形界面（WinForms），双击即用，无需外部依赖。

## 使用方式

### 图形界面（推荐）

双击 `whoisusing.exe`：

1. 输入文件路径或驱动器号（或点击「浏览」选择），支持拖拽文件到窗口
2. 点击「扫描」查看占用进程
3. 选中进程后点击「结束选中」或「结束全部」

- 扫描 U 盘（如 `D:\`）时，管理员模式下会使用句柄枚举快速扫描
- 非管理员模式则逐文件扫描（较慢但无需提权）

### 命令行

```powershell
# 检查某个文件
.\whoisusing.ps1 C:\path\to\file.txt

# 检查整个 U 盘
.\whoisusing.ps1 D:\

# 结束占用进程
.\whoisusing.ps1 D:\ -Kill

# 输出对象供管道处理
.\whoisusing.ps1 D:\ -PassThru | Export-Csv locks.csv
```

## 如何编译

```powershell
.\build.ps1
```

或手动：

```powershell
csc.exe /target:winexe /out:whoisusing.exe /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Core.dll whoisusing.cs
```

## 工作原理

- **单文件扫描**：调用 Windows Restart Manager API（`rstrtmgr.dll`），和系统弹出「文件正在使用」时底层用的是同一 API
- **驱动器扫描**（管理员模式）：使用 `NtQuerySystemInformation` 枚举系统句柄表，快速找出所有文件句柄
- **驱动器扫描**（非管理员）：逐文件调用 Restart Manager API

## 系统要求

- Windows 7 / Windows Server 2008 R2 或更高
- .NET Framework 4.5+
- **管理员权限** 推荐（可检测其他用户/系统进程的占用）

## 安装

```powershell
git clone https://github.com/SZyooo/whoisusing.git
cd whoisusing
.\build.ps1
.\whoisusing.exe
```

## License

MIT
