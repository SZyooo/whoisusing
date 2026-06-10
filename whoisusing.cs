using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace WhoIsUsing
{
    static class Program
    {
        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }

    // ────────────────────────────────────────────────────────────────
    //  Restart Manager API  (rstrtmgr.dll)
    // ────────────────────────────────────────────────────────────────
    internal static class RestartManager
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
        private struct RM_PROCESS_INFO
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
        private struct RM_UNIQUE_PROCESS
        {
            public int dwProcessId;
            public long ProcessStartTime;
        }

        private enum RM_APP_TYPE : uint
        {
            RmUnknownApp = 0,
            RmMainWindow = 1,
            RmOtherWindow = 2,
            RmService = 3,
            RmExplorer = 4,
            RmConsole = 5,
            RmCritical = 1000
        }

        public static List<ProcessEntry> FindProcesses(string filePath)
        {
            var result = new List<ProcessEntry>();
            uint sessionHandle;
            string sessionKey = Guid.NewGuid().ToString();
            int ret = RmStartSession(out sessionHandle, 0, sessionKey);
            if (ret != 0)
                return result;

            try
            {
                ret = RmRegisterResources(sessionHandle, 1,
                    new[] { filePath }, 0, IntPtr.Zero, 0, null);

                if (ret != 0)
                    return result;

                uint pnProcInfoNeeded = 0;
                uint pnProcInfo = 0;
                uint rebootReasons;

                ret = RmGetList(sessionHandle, out pnProcInfoNeeded,
                    ref pnProcInfo, null, out rebootReasons);

                if (pnProcInfoNeeded == 0)
                    return result;

                var processInfos = new RM_PROCESS_INFO[pnProcInfoNeeded];
                pnProcInfo = pnProcInfoNeeded;
                ret = RmGetList(sessionHandle, out pnProcInfoNeeded,
                    ref pnProcInfo, processInfos, out rebootReasons);

                if (ret != 0)
                    return result;

                for (int i = 0; i < pnProcInfo; i++)
                {
                    string procName;
                    try
                    {
                        var proc = Process.GetProcessById(
                            processInfos[i].Process.dwProcessId);
                        procName = proc.ProcessName;
                    }
                    catch
                    {
                        procName = "Unknown";
                    }

                    result.Add(new ProcessEntry
                    {
                        PID = processInfos[i].Process.dwProcessId,
                        ProcessName = procName,
                        AppName = processInfos[i].strAppName ?? "",
                        Type = processInfos[i].ApplicationType.ToString(),
                        FilePath = filePath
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

    // ────────────────────────────────────────────────────────────────
    //  Native handle enumeration  (ntdll.dll)  — for drive scanning
    // ────────────────────────────────────────────────────────────────
    internal static class HandleEnumerator
    {
        [DllImport("ntdll.dll")]
        private static extern int NtQuerySystemInformation(
            int SystemInformationClass,
            IntPtr SystemInformation,
            int SystemInformationLength,
            out int ReturnLength);

        [DllImport("ntdll.dll")]
        private static extern int NtQueryObject(
            IntPtr Handle,
            int ObjectInformationClass,
            IntPtr ObjectInformation,
            int ObjectInformationLength,
            out int ReturnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(
            int dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DuplicateHandle(
            IntPtr hSourceProcessHandle,
            IntPtr hSourceHandle,
            IntPtr hTargetProcessHandle,
            out IntPtr lpTargetHandle,
            int dwDesiredAccess,
            bool bInheritHandle,
            int dwOptions);

        [DllImport("kernel32.dll", CharSet = CharSet.Auto)]
        private static extern uint QueryDosDevice(
            string lpDeviceName,
            System.Text.StringBuilder lpTargetPath,
            int ucchMax);

        [StructLayout(LayoutKind.Sequential)]
        private struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
        {
            public IntPtr Object;
            public IntPtr UniqueProcessId;
            public IntPtr HandleValue;
            public uint GrantedAccess;
            public ushort CreatorBackTraceIndex;
            public ushort ObjectTypeIndex;
            public uint HandleAttributes;
            public uint Reserved;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct UNICODE_STRING
        {
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }

        private const int PROCESS_DUP_HANDLE = 0x0040;
        private const int PROCESS_QUERY_INFORMATION = 0x0400;
        private const int DUPLICATE_SAME_ACCESS = 0x0002;
        private const int SystemExtendedHandleInformation = 64;
        private const int ObjectNameInformation = 1;
        private const int STATUS_INFO_LENGTH_MISMATCH = -1073741820;
        private const int STATUS_SUCCESS = 0;

        private static Dictionary<string, string> _driveMap;

        public static List<ProcessEntry> FindProcessesOnDrive(string driveRoot)
        {
            var result = new List<ProcessEntry>();
            string drivePrefix;

            if (driveRoot.EndsWith(":\\"))
                drivePrefix = driveRoot.ToUpper();
            else if (driveRoot.EndsWith(":"))
                drivePrefix = driveRoot.ToUpper() + "\\";
            else
                drivePrefix = driveRoot.ToUpper();

            BuildDriveMap();
            var processedPids = new HashSet<int>();

            byte fileTypeIndex = GetFileObjectTypeIndex();
            if (fileTypeIndex == 0)
                return result;

            int bufferSize = 0x200000;
            IntPtr buffer = IntPtr.Zero;

            try
            {
                buffer = Marshal.AllocHGlobal(bufferSize);
                int returnLength;

                int status = NtQuerySystemInformation(
                    SystemExtendedHandleInformation,
                    buffer, bufferSize, out returnLength);

                if (status == STATUS_INFO_LENGTH_MISMATCH)
                {
                    Marshal.FreeHGlobal(buffer);
                    bufferSize = returnLength;
                    buffer = Marshal.AllocHGlobal(bufferSize);
                    status = NtQuerySystemInformation(
                        SystemExtendedHandleInformation,
                        buffer, bufferSize, out returnLength);
                }

                if (status != STATUS_SUCCESS)
                    return result;

                long handleCount = Marshal.ReadInt64(buffer);
                int offset = 16;
                int entrySize = Marshal.SizeOf(
                    typeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX));

                for (long i = 0; i < handleCount; i++)
                {
                    var entry = (SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX)
                        Marshal.PtrToStructure(
                            new IntPtr(buffer.ToInt64() + offset),
                            typeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX));

                    offset += entrySize;

                    if (entry.ObjectTypeIndex != fileTypeIndex)
                        continue;

                    int pid = entry.UniqueProcessId.ToInt32();
                    if (pid <= 0)
                        continue;

                    IntPtr hProcess = OpenProcess(
                        PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION,
                        false, pid);

                    if (hProcess == IntPtr.Zero)
                        continue;

                    try
                    {
                        IntPtr hDup;
                        if (!DuplicateHandle(hProcess, entry.HandleValue,
                            Process.GetCurrentProcess().Handle,
                            out hDup, 0, false, DUPLICATE_SAME_ACCESS))
                            continue;

                        try
                        {
                            string filePath = GetObjectName(hDup);
                            if (string.IsNullOrEmpty(filePath))
                                continue;

                            string dosPath = ConvertDevicePath(filePath);
                            if (dosPath == null) continue;

                            if (!dosPath.StartsWith(drivePrefix,
                                StringComparison.OrdinalIgnoreCase))
                                continue;

                            if (!processedPids.Contains(pid))
                            {
                                processedPids.Add(pid);
                                string procName = "Unknown";
                                try
                                {
                                    var proc = Process.GetProcessById(pid);
                                    procName = proc.ProcessName;
                                }
                                catch { }

                                result.Add(new ProcessEntry
                                {
                                    PID = pid,
                                    ProcessName = procName,
                                    AppName = "",
                                    Type = GetHandleAccessType(
                                        entry.GrantedAccess),
                                    FilePath = dosPath
                                });
                            }
                        }
                        finally
                        {
                            CloseHandle(hDup);
                        }
                    }
                    finally
                    {
                        CloseHandle(hProcess);
                    }
                }
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                    Marshal.FreeHGlobal(buffer);
            }

            return result;
        }

        private static void BuildDriveMap()
        {
            if (_driveMap != null) return;

            _driveMap = new Dictionary<string, string>(
                StringComparer.OrdinalIgnoreCase);

            for (char c = 'A'; c <= 'Z'; c++)
            {
                string drive = c + ":";
                var sb = new System.Text.StringBuilder(256);
                uint len = QueryDosDevice(drive, sb, sb.Capacity);
                if (len > 0)
                {
                    string devPath = sb.ToString();
                    if (!_driveMap.ContainsKey(devPath))
                        _driveMap.Add(devPath, drive + "\\");
                }
            }
        }

        private static string ConvertDevicePath(string path)
        {
            if (path.StartsWith(@"\GLOBAL??\", StringComparison.OrdinalIgnoreCase))
                path = path.Substring(9);

            if (path.Length >= 2 && path[1] == ':')
                return path;

            foreach (var kv in _driveMap)
            {
                if (path.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase))
                    return path.Replace(kv.Key, kv.Value);
            }

            return null;
        }

        private static string GetObjectName(IntPtr handle)
        {
            int bufferSize = 0x2000;
            IntPtr buffer = IntPtr.Zero;

            try
            {
                buffer = Marshal.AllocHGlobal(bufferSize);
                int returnLength;

                int status = NtQueryObject(handle, ObjectNameInformation,
                    buffer, bufferSize, out returnLength);

                if (status == STATUS_INFO_LENGTH_MISMATCH)
                {
                    Marshal.FreeHGlobal(buffer);
                    bufferSize = returnLength;
                    buffer = Marshal.AllocHGlobal(bufferSize);
                    status = NtQueryObject(handle, ObjectNameInformation,
                        buffer, bufferSize, out returnLength);
                }

                if (status != STATUS_SUCCESS)
                    return null;

                var uni = (UNICODE_STRING)
                    Marshal.PtrToStructure(buffer,
                        typeof(UNICODE_STRING));

                if (uni.Length == 0 || uni.Buffer == IntPtr.Zero)
                    return null;

                return Marshal.PtrToStringUni(
                    uni.Buffer, uni.Length / 2);
            }
            catch
            {
                return null;
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                    Marshal.FreeHGlobal(buffer);
            }
        }

        private static byte GetFileObjectTypeIndex()
        {
            byte[] candidates = { 37, 28, 30, 40 };
            int selfPid = Process.GetCurrentProcess().Id;

            int bufSize = 0x10000;
            IntPtr buf = IntPtr.Zero;

            try
            {
                buf = Marshal.AllocHGlobal(bufSize);
                int retLen;
                int status = NtQuerySystemInformation(
                    SystemExtendedHandleInformation,
                    buf, bufSize, out retLen);

                if (status == STATUS_INFO_LENGTH_MISMATCH)
                {
                    Marshal.FreeHGlobal(buf);
                    bufSize = retLen;
                    buf = Marshal.AllocHGlobal(bufSize);
                    status = NtQuerySystemInformation(
                        SystemExtendedHandleInformation,
                        buf, bufSize, out retLen);
                }

                if (status != STATUS_SUCCESS)
                    return 37;

                long count = Marshal.ReadInt64(buf);
                int off = 16;
                int es = Marshal.SizeOf(
                    typeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX));

                for (long i = 0; i < count && i < 10000; i++)
                {
                    var entry = (SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX)
                        Marshal.PtrToStructure(
                            new IntPtr(buf.ToInt64() + off),
                            typeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX));
                    off += es;

                    if (entry.UniqueProcessId.ToInt32() != selfPid)
                        continue;

                    string name = null;
                    IntPtr hProc = OpenProcess(
                        PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION,
                        false, selfPid);

                    if (hProc == IntPtr.Zero) continue;
                    try
                    {
                        IntPtr hDup;
                        if (DuplicateHandle(hProc, entry.HandleValue,
                            Process.GetCurrentProcess().Handle,
                            out hDup, 0, false, DUPLICATE_SAME_ACCESS))
                        {
                            name = GetObjectName(hDup);
                            CloseHandle(hDup);
                        }
                    }
                    finally { CloseHandle(hProc); }

                    if (!string.IsNullOrEmpty(name) && (
                        name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                        name.Contains(":\\") ||
                        name.StartsWith(@"\Device\HarddiskVolume")))
                    {
                        return (byte)entry.ObjectTypeIndex;
                    }
                }
            }
            finally
            {
                if (buf != IntPtr.Zero)
                    Marshal.FreeHGlobal(buf);
            }

            return 37;
        }

        private static string GetHandleAccessType(uint access)
        {
            if ((access & 0x0012019F) != 0)
                return "Read/Write";
            if ((access & 0x00120089) != 0)
                return "Read";
            if ((access & 0x001201A0) != 0)
                return "Write";
            return "Handle";
        }
    }

    // ────────────────────────────────────────────────────────────────
    //  Data model
    // ────────────────────────────────────────────────────────────────
    public class ProcessEntry
    {
        public int PID { get; set; }
        public string ProcessName { get; set; }
        public string AppName { get; set; }
        public string Type { get; set; }
        public string FilePath { get; set; }
    }

    // ────────────────────────────────────────────────────────────────
    //  Main form
    // ────────────────────────────────────────────────────────────────
    public class MainForm : Form
    {
        private TextBox txtPath;
        private Button btnBrowse;
        private Button btnScan;
        private DataGridView dgvResults;
        private Button btnKillSelected;
        private Button btnKillAll;
        private Label lblStatus;
        private ToolStripProgressBar toolStripProgressBar;
        private BackgroundWorker worker;

        private readonly List<ProcessEntry> results =
            new List<ProcessEntry>();

        public MainForm()
        {
            InitializeComponent();
        }

        private void InitializeComponent()
        {
            this.Text = "whoisusing - 文件/驱动占用查询";
            this.Size = new Size(900, 600);
            this.MinimumSize = new Size(600, 400);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.Font = new Font("Segoe UI", 9.75f);

            // ── TableLayoutPanel (root) ──────────────────────────
            var mainPanel = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 1,
                RowCount = 4,
                Padding = new Padding(10),
            };
            mainPanel.RowStyles.Add(
                new RowStyle(SizeType.Absolute, 80F));
            mainPanel.RowStyles.Add(
                new RowStyle(SizeType.Absolute, 30F));
            mainPanel.RowStyles.Add(
                new RowStyle(SizeType.Percent, 100F));
            mainPanel.RowStyles.Add(
                new RowStyle(SizeType.Absolute, 40F));

            // ── Row 0: Path input ────────────────────────────────
            var topPanel = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 4,
                RowCount = 2,
                Padding = new Padding(0, 5, 0, 5),
            };
            topPanel.ColumnStyles.Add(
                new ColumnStyle(SizeType.Absolute, 50F));
            topPanel.ColumnStyles.Add(
                new ColumnStyle(SizeType.Percent, 100F));
            topPanel.ColumnStyles.Add(
                new ColumnStyle(SizeType.Absolute, 80F));
            topPanel.ColumnStyles.Add(
                new ColumnStyle(SizeType.Absolute, 100F));

            var lblPath = new Label
            {
                Text = "路径:",
                TextAlign = ContentAlignment.MiddleRight,
                Dock = DockStyle.Fill,
            };
            topPanel.Controls.Add(lblPath, 0, 0);
            topPanel.SetColumnSpan(lblPath, 1);
            topPanel.SetRowSpan(lblPath, 2);

            this.txtPath = new TextBox
            {
                Dock = DockStyle.Fill,
                Font = new Font("Consolas", 10),
            };
            txtPath.KeyDown += TxtPath_KeyDown;
            topPanel.Controls.Add(txtPath, 1, 0);
            topPanel.SetColumnSpan(txtPath, 2);

            this.btnBrowse = new Button
            {
                Text = "浏览...",
                Dock = DockStyle.Fill,
                UseVisualStyleBackColor = true,
            };
            btnBrowse.Click += BtnBrowse_Click;
            topPanel.Controls.Add(btnBrowse, 3, 0);

            this.btnScan = new Button
            {
                Text = "扫描",
                Dock = DockStyle.Fill,
                Height = 35,
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.DodgerBlue,
                ForeColor = Color.White,
                Font = new Font("Segoe UI", 10, FontStyle.Bold),
            };
            btnScan.Click += BtnScan_Click;
            topPanel.Controls.Add(btnScan, 1, 1);
            topPanel.SetColumnSpan(btnScan, 3);

            mainPanel.Controls.Add(topPanel, 0, 0);

            // ── Row 1: progress bar ──────────────────────────────
            this.toolStripProgressBar = new ToolStripProgressBar
            {
                Style = ProgressBarStyle.Marquee,
                Visible = false,
            };
            var progressHolder = new StatusStrip();
            progressHolder.Items.Add(toolStripProgressBar);
            mainPanel.Controls.Add(progressHolder, 0, 1);

            // ── Row 2: results grid ──────────────────────────────
            this.dgvResults = new DataGridView
            {
                Dock = DockStyle.Fill,
                AllowUserToAddRows = false,
                AllowUserToDeleteRows = false,
                ReadOnly = true,
                AutoSizeColumnsMode =
                    DataGridViewAutoSizeColumnsMode.Fill,
                SelectionMode =
                    DataGridViewSelectionMode.FullRowSelect,
                MultiSelect = true,
                RowHeadersVisible = false,
                BackgroundColor = Color.White,
                BorderStyle = BorderStyle.Fixed3D,
            };

            dgvResults.Columns.Add("PID", "PID");
            dgvResults.Columns.Add("ProcessName", "进程名");
            dgvResults.Columns.Add("AppName", "应用名");
            dgvResults.Columns.Add("Type", "类型");
            dgvResults.Columns.Add("FilePath", "文件路径");

            dgvResults.Columns["PID"].Width = 60;
            dgvResults.Columns["ProcessName"].Width = 130;
            dgvResults.Columns["AppName"].Width = 160;
            dgvResults.Columns["Type"].Width = 90;
            dgvResults.Columns["FilePath"].AutoSizeMode =
                DataGridViewAutoSizeColumnMode.Fill;

            dgvResults.SelectionChanged += (s, e) =>
            {
                btnKillSelected.Enabled =
                    dgvResults.SelectedRows.Count > 0;
            };

            mainPanel.Controls.Add(dgvResults, 0, 2);

            // ── Row 3: bottom bar ────────────────────────────────
            var bottomPanel = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 3,
                RowCount = 1,
            };
            bottomPanel.ColumnStyles.Add(
                new ColumnStyle(SizeType.Percent, 100F));
            bottomPanel.ColumnStyles.Add(
                new ColumnStyle(SizeType.Absolute, 110F));
            bottomPanel.ColumnStyles.Add(
                new ColumnStyle(SizeType.Absolute, 110F));

            this.lblStatus = new Label
            {
                Text = "就绪",
                TextAlign = ContentAlignment.MiddleLeft,
                Dock = DockStyle.Fill,
            };
            bottomPanel.Controls.Add(lblStatus, 0, 0);

            this.btnKillSelected = new Button
            {
                Text = "结束选中",
                Dock = DockStyle.Fill,
                Enabled = false,
                BackColor = Color.IndianRed,
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
            };
            btnKillSelected.Click += BtnKillSelected_Click;
            bottomPanel.Controls.Add(btnKillSelected, 1, 0);

            this.btnKillAll = new Button
            {
                Text = "结束全部",
                Dock = DockStyle.Fill,
                Enabled = false,
                BackColor = Color.DarkRed,
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
            };
            btnKillAll.Click += BtnKillAll_Click;
            bottomPanel.Controls.Add(btnKillAll, 2, 0);

            mainPanel.Controls.Add(bottomPanel, 0, 3);

            this.Controls.Add(mainPanel);

            // ── Drag & drop ──────────────────────────────────────
            this.AllowDrop = true;
            this.DragEnter += (s, e) =>
            {
                if (e.Data.GetDataPresent(DataFormats.FileDrop))
                    e.Effect = DragDropEffects.Copy;
            };
            this.DragDrop += (s, e) =>
            {
                var files = e.Data.GetData(DataFormats.FileDrop)
                    as string[];
                if (files != null && files.Length > 0)
                    txtPath.Text = files[0];
            };
        }

        // ─────────────────────────────────────────────────────────
        //  Event handlers
        // ─────────────────────────────────────────────────────────

        private void TxtPath_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Enter)
            {
                e.SuppressKeyPress = true;
                StartScan();
            }
        }

        private void BtnBrowse_Click(object sender, EventArgs e)
        {
            using (var dlg = new OpenFileDialog())
            {
                dlg.Title = "选择要检查的文件";
                dlg.CheckFileExists = true;
                if (dlg.ShowDialog() == DialogResult.OK)
                    txtPath.Text = dlg.FileName;
            }
        }

        private void BtnScan_Click(object sender, EventArgs e)
        {
            StartScan();
        }

        private void StartScan()
        {
            string rawPath = txtPath.Text.Trim();
            if (string.IsNullOrEmpty(rawPath))
            {
                MessageBox.Show("请输入文件路径或驱动器号。",
                    "提示", MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
                return;
            }

            // Resolve
            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(rawPath);
            }
            catch
            {
                fullPath = rawPath;
            }

            btnScan.Enabled = false;
            btnBrowse.Enabled = false;
            results.Clear();
            dgvResults.DataSource = null;
            dgvResults.Rows.Clear();
            btnKillSelected.Enabled = false;
            btnKillAll.Enabled = false;
            lblStatus.Text = "正在扫描...";
            toolStripProgressBar.Visible = true;

            worker = new BackgroundWorker();
            worker.WorkerSupportsCancellation = true;
            worker.DoWork += Worker_DoWork;
            worker.RunWorkerCompleted += Worker_RunWorkerCompleted;

            worker.RunWorkerAsync(fullPath);
        }

        private void Worker_DoWork(object sender, DoWorkEventArgs e)
        {
            string path = e.Argument as string;

            if (IsDrivePath(path))
            {
                // Drive mode
                var driveInfo = new DriveInfo(path);
                if (!driveInfo.IsReady)
                {
                    e.Result = new ScanResult
                    {
                        Error = string.Format("驱动器 {0} 未就绪。", path)
                    };
                    return;
                }

                var entries = new List<ProcessEntry>();

                // First try handle enumeration for speed
                var isAdmin = IsAdministrator();
                if (isAdmin)
                {
                    try
                    {
                        entries = HandleEnumerator
                            .FindProcessesOnDrive(path);
                    }
                    catch
                    {
                        entries = new List<ProcessEntry>();
                    }
                }

                // If handle enumeration found nothing or we're not
                // admin, fall back to file-by-file scan
                if (entries.Count == 0)
                {
                    lblStatus.BeginInvoke(new Action(() =>
                    {
                        lblStatus.Text = isAdmin
                            ? "句柄枚举未找到结果，逐文件扫描中..."
                            : "非管理员模式，逐文件扫描中...";
                    }));

                    entries = ScanDriveFileByFile(path, worker);
                }

                e.Result = new ScanResult { Entries = entries };
            }
            else
            {
                // Single file mode
                var entries = RestartManager.FindProcesses(path);
                if (entries.Count == 0 && File.Exists(path))
                {
                    // Try handle enumeration as admin fallback
                    if (IsAdministrator())
                    {
                        try
                        {
                            entries = HandleEnumerator
                                .FindProcessesOnDrive(
                                    Path.GetPathRoot(path));
                            entries = entries
                                .Where(en => string.Equals(
                                    en.FilePath, path,
                                    StringComparison
                                        .OrdinalIgnoreCase))
                                .ToList();
                        }
                        catch { }
                    }
                }

                e.Result = new ScanResult { Entries = entries };
            }
        }

        private void Worker_RunWorkerCompleted(object sender,
            RunWorkerCompletedEventArgs e)
        {
            toolStripProgressBar.Visible = false;
            btnScan.Enabled = true;
            btnBrowse.Enabled = true;

            var result = e.Result as ScanResult;
            if (result == null)
            {
                lblStatus.Text = "扫描被取消。";
                return;
            }

            if (!string.IsNullOrEmpty(result.Error))
            {
                lblStatus.Text = "错误";
                MessageBox.Show(result.Error, "错误",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            // Deduplicate by PID
            var unique = result.Entries
                .GroupBy(en => en.PID)
                .Select(g => g.First())
                .OrderBy(en => en.ProcessName)
                .ToList();

            if (unique.Count == 0)
            {
                lblStatus.Text = "未找到占用该路径的进程。";
                return;
            }

            results.Clear();
            dgvResults.Rows.Clear();

            foreach (var entry in unique)
            {
                results.Add(entry);
                dgvResults.Rows.Add(
                    entry.PID,
                    entry.ProcessName,
                    entry.AppName,
                    entry.Type,
                    entry.FilePath);
            }

            lblStatus.Text = string.Format(
                "找到 {0} 个进程占用该路径。", unique.Count);

            btnKillAll.Enabled = true;
            if (dgvResults.Rows.Count > 0)
            {
                dgvResults.Rows[0].Selected = true;
                btnKillSelected.Enabled = true;
            }
        }

        private void BtnKillSelected_Click(object sender, EventArgs e)
        {
            if (dgvResults.SelectedRows.Count == 0) return;

            var selected = new List<ProcessEntry>();
            foreach (DataGridViewRow row in dgvResults.SelectedRows)
            {
                int idx = row.Index;
                if (idx >= 0 && idx < results.Count)
                    selected.Add(results[idx]);
            }

            KillProcesses(selected);
        }

        private void BtnKillAll_Click(object sender, EventArgs e)
        {
            if (results.Count == 0) return;

            var confirm = MessageBox.Show(
                string.Format("确定要结束全部 {0} 个进程吗？",
                    results.Count),
                "确认结束",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);

            if (confirm == DialogResult.Yes)
                KillProcesses(results.ToList());
        }

        // ─────────────────────────────────────────────────────────
        //  Helpers
        // ─────────────────────────────────────────────────────────

        private static bool IsDrivePath(string path)
        {
            path = path.ToUpper();
            if (path.Length >= 2 && path[1] == ':')
            {
                if (path.Length == 2 ||
                    (path.Length == 3 && path[2] == '\\'))
                    return true;
            }
            return false;
        }

        private static bool IsAdministrator()
        {
            var principal = new System.Security.Principal
                .WindowsPrincipal(
                    System.Security.Principal
                        .WindowsIdentity.GetCurrent());
            return principal.IsInRole(
                System.Security.Principal
                    .WindowsBuiltInRole.Administrator);
        }

        private static List<ProcessEntry> ScanDriveFileByFile(
            string driveRoot, BackgroundWorker worker)
        {
            var result = new List<ProcessEntry>();
            var processedPids = new HashSet<int>();
            int fileCount = 0;

            try
            {
                var files = Directory.EnumerateFiles(
                    driveRoot, "*",
                    SearchOption.AllDirectories);

                foreach (string file in files)
                {
                    if (worker.CancellationPending)
                        break;

                    fileCount++;
                    if (fileCount % 100 == 0)
                    {
                        worker.ReportProgress(0,
                            string.Format("已扫描 {0} 个文件...",
                                fileCount));
                    }

                    try
                    {
                        var procs =
                            RestartManager.FindProcesses(file);
                        foreach (var p in procs)
                        {
                            if (!processedPids.Contains(p.PID))
                            {
                                processedPids.Add(p.PID);
                                result.Add(p);
                            }
                        }
                    }
                    catch
                    {
                        // skip inaccessible files
                    }
                }
            }
            catch (UnauthorizedAccessException) { }
            catch (DirectoryNotFoundException) { }

            return result;
        }

        private void KillProcesses(List<ProcessEntry> targets)
        {
            int success = 0;
            int fail = 0;

            foreach (var entry in targets)
            {
                try
                {
                    var proc = Process.GetProcessById(entry.PID);
                    proc.Kill();
                    success++;
                }
                catch (Exception ex)
                {
                    fail++;
                    Debug.WriteLine(string.Format(
                        "Failed to kill PID {0}: {1}",
                        entry.PID, ex.Message));
                }
            }

            // Refresh
            if (success > 0)
            {
                var msg = string.Format(
                    "成功结束 {0} 个进程。", success);
                if (fail > 0)
                    msg += string.Format(
                        " {0} 个失败（无权限或已退出）。", fail);

                MessageBox.Show(msg, "操作完成",
                    MessageBoxButtons.OK,
                    fail > 0
                        ? MessageBoxIcon.Warning
                        : MessageBoxIcon.Information);

                // Re-scan
                StartScan();
            }
            else
            {
                MessageBox.Show("未能结束任何进程，请以管理员身份运行。",
                    "失败",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
            }
        }

        private class ScanResult
        {
            public List<ProcessEntry> Entries { get; set; }
            public string Error { get; set; }
        }
    }
}
