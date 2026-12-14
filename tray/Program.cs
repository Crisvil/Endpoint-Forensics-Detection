using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace EFD.Tray;

// ============================================================================
//  EFD_Tray: the EFD icon in the Windows notification area (system tray).
//  Starts at logon for every user (HKLM Run entry written by EFD_Setup) and keeps
//  running when the EFD Dashboard window is closed. It shows the EFD Agent
//  service state and opens the Dashboard (which asks for elevation) on demand.
//  It runs as the signed-in user and never changes anything by itself.
//  Plain Win32 (Shell_NotifyIcon + a hidden window) to stay small.
// ============================================================================
static unsafe partial class Program
{
    const string MutexName = @"Local\EFD_Tray";
    const string HintEventName = @"Local\EFD_Tray_Hint";

    const uint WM_DESTROY = 0x0002, WM_COMMAND = 0x0111, WM_TIMER = 0x0113, WM_CONTEXTMENU = 0x007B, WM_NULL = 0, WM_APP = 0x8000;
    const uint WM_TRAY = WM_APP + 1, WM_HINT = WM_APP + 2;
    const uint NIN_SELECT = 0x0400, NIN_KEYSELECT = 0x0401;
    const uint NIM_ADD = 0, NIM_MODIFY = 1, NIM_DELETE = 2, NIM_SETVERSION = 4;
    const uint NIF_MESSAGE = 1, NIF_ICON = 2, NIF_TIP = 4, NIF_INFO = 0x10, NIF_SHOWTIP = 0x80;
    const uint NIIF_INFO = 1;
    const int CMD_OPEN = 1, CMD_SCAN = 2, CMD_STATUS = 3, CMD_CASES = 4, CMD_EXIT = 9;

    static IntPtr _hwnd, _hicon;
    static uint _taskbarCreated;
    static readonly string Dir = AppContext.BaseDirectory;
    static string Dashboard => Path.Combine(Dir, "EFD Dashboard.exe");
    static string Tool => Path.Combine(Dir, "scripts", "EFD_Tool.exe");
    static string AgentExe => Path.Combine(Dir, "agent", "EFD_Agent.exe");

    [STAThread]
    static int Main(string[] args)
    {
        // Started elevated by ConfirmExit() only to prove administrator consent: nothing else to do.
        if (args.Any(a => a.Equals("--elevation-check", StringComparison.OrdinalIgnoreCase))) return 0;
        bool hint = args.Any(a => a.Equals("--closed-hint", StringComparison.OrdinalIgnoreCase));
        using var mutex = new Mutex(true, MutexName, out bool first);
        if (!first)
        {
            // Already running: optionally ask the running copy to show its "still running" balloon.
            if (hint && EventWaitHandle.TryOpenExisting(HintEventName, out var ev)) { ev.Set(); ev.Dispose(); }
            return 0;
        }

        IntPtr hinst = N.GetModuleHandleW(null);
        fixed (char* cls = "EFD_TrayWindow")
        {
            var wc = new N.WNDCLASSEXW { cbSize = (uint)sizeof(N.WNDCLASSEXW), lpfnWndProc = &WndProc, hInstance = hinst, lpszClassName = cls };
            if (N.RegisterClassExW(&wc) == 0) return 1;
            fixed (char* name = "EFD Tray")
                _hwnd = N.CreateWindowExW(0, cls, name, 0, 0, 0, 0, 0, IntPtr.Zero, IntPtr.Zero, hinst, IntPtr.Zero);
        }
        if (_hwnd == IntPtr.Zero) return 1;
        _taskbarCreated = N.RegisterWindowMessageW("TaskbarCreated");
        _hicon = LoadIcon();
        AddIcon();
        N.SetTimer(_hwnd, (IntPtr)1, 30_000, IntPtr.Zero);
        // Notifications from the EFD Agent (USB scans, isolation): newest file in ProgramData\EFD\notify.
        _lastNote = NewestNote() ?? "";
        _lastBlock = NewestBlock() ?? "";
        N.SetTimer(_hwnd, (IntPtr)2, 1_000, IntPtr.Zero);

        // The Dashboard signals this event when its window closes, so the user sees EFD is still here.
        using var hintEvent = new EventWaitHandle(false, EventResetMode.AutoReset, HintEventName);
        var waiter = new Thread(() => { while (hintEvent.WaitOne()) N.PostMessageW(_hwnd, WM_HINT, IntPtr.Zero, IntPtr.Zero); }) { IsBackground = true };
        waiter.Start();
        if (hint) ShowStillRunning();

        N.MSG msg;
        while (N.GetMessageW(&msg, IntPtr.Zero, 0, 0) > 0)
        {
            N.TranslateMessage(&msg);
            N.DispatchMessageW(&msg);
        }
        GC.KeepAlive(mutex);
        return 0;
    }

    [UnmanagedCallersOnly]
    static IntPtr WndProc(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        try
        {
            if (msg == WM_TRAY)
            {
                uint ev = (uint)((long)lParam & 0xFFFF);
                if (ev == NIN_SELECT || ev == NIN_KEYSELECT) OpenDashboard();
                else if (ev == WM_CONTEXTMENU) ShowMenu();
                return IntPtr.Zero;
            }
            if (msg == WM_HINT) { ShowStillRunning(); return IntPtr.Zero; }
            if (msg == WM_TIMER) { if ((long)wParam == 2) { CheckNotes(); CheckBlocks(); } else UpdateTip(); return IntPtr.Zero; }
            if (msg == _taskbarCreated && _taskbarCreated != 0) { AddIcon(); return IntPtr.Zero; } // Explorer restarted
            if (msg == WM_DESTROY) { RemoveIcon(); N.PostQuitMessage(0); return IntPtr.Zero; }
        }
        catch { }
        return N.DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    // ------------------------------------------------------------------ icon

    static IntPtr LoadIcon()
    {
        int cx = N.GetSystemMetrics(49 /* SM_CXSMICON */), cy = N.GetSystemMetrics(50);
        // The program's own icon (ApplicationIcon), else assets\efd.ico next to it.
        IntPtr small;
        if (N.ExtractIconExW(Environment.ProcessPath, 0, null, &small, 1) > 0 && small != IntPtr.Zero) return small;
        string ico = Path.Combine(Dir, "assets", "efd.ico");
        IntPtr h = N.LoadImageW(IntPtr.Zero, ico, 1 /* IMAGE_ICON */, cx, cy, 0x10 /* LR_LOADFROMFILE */);
        return h != IntPtr.Zero ? h : N.LoadIconW(IntPtr.Zero, new IntPtr(32512));
    }

    static N.NOTIFYICONDATAW Data(uint flags)
    {
        var d = new N.NOTIFYICONDATAW { cbSize = (uint)sizeof(N.NOTIFYICONDATAW), hWnd = _hwnd, uID = 1, uFlags = flags };
        return d;
    }

    static void AddIcon()
    {
        var d = Data(NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP);
        d.uCallbackMessage = WM_TRAY;
        d.hIcon = _hicon;
        Copy(TipText(), d.szTip, 128);
        N.Shell_NotifyIconW(NIM_ADD, &d);
        d.uVersionOrTimeout = 4; // NOTIFYICON_VERSION_4
        N.Shell_NotifyIconW(NIM_SETVERSION, &d);
    }

    static void RemoveIcon()
    {
        var d = Data(0);
        N.Shell_NotifyIconW(NIM_DELETE, &d);
    }

    static void UpdateTip()
    {
        var d = Data(NIF_TIP | NIF_SHOWTIP);
        Copy(TipText(), d.szTip, 128);
        N.Shell_NotifyIconW(NIM_MODIFY, &d);
    }

    static string _lastNote;
    static string NoteDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD", "notify");

    static string NewestNote()
    {
        try { return Directory.Exists(NoteDir) ? Directory.GetFiles(NoteDir, "*.txt").OrderByDescending(f => f, StringComparer.Ordinal).FirstOrDefault() : null; }
        catch { return null; }
    }

    static void CheckNotes()
    {
        string f = NewestNote();
        if (f == null || string.CompareOrdinal(f, _lastNote) <= 0) return;
        _lastNote = f;
        try
        {
            var lines = File.ReadAllText(f).Split('\n', 2);
            var d = Data(NIF_INFO);
            Copy(lines[0].Trim(), d.szInfoTitle, 64);
            Copy(lines.Length > 1 ? lines[1].Trim() : "", d.szInfo, 256);
            d.dwInfoFlags = lines[0].Contains("threat", StringComparison.OrdinalIgnoreCase) || lines[0].Contains("isolated", StringComparison.OrdinalIgnoreCase) ? 2u /* NIIF_WARNING */ : NIIF_INFO;
            N.Shell_NotifyIconW(NIM_MODIFY, &d);
        }
        catch { }
    }

    static void ShowStillRunning()
    {
        var d = Data(NIF_INFO);
        Copy("EFD is still running", d.szInfoTitle, 64);
        Copy("The Dashboard is closed. EFD stays here in the notification area" +
             (AgentState() == "Running" ? " and the EFD Agent keeps reporting to the Admin Console." : ".") +
             " Click the icon to open the Dashboard again.", d.szInfo, 256);
        d.dwInfoFlags = NIIF_INFO;
        N.Shell_NotifyIconW(NIM_MODIFY, &d);
    }

    static string TipText()
    {
        string s = AgentState();
        return "EFD 3.6.0 - " + (s == null ? "Agent not installed" : "Agent " + s.ToLowerInvariant());
    }

    static void Copy(string s, char* dst, int max)
    {
        int n = Math.Min(s.Length, max - 1);
        for (int i = 0; i < n; i++) dst[i] = s[i];
        dst[n] = '\0';
    }

    // ------------------------------------------------------------------ menu

    static void ShowMenu()
    {
        string state = AgentState();
        IntPtr m = N.CreatePopupMenu();
        N.AppendMenuW(m, 0, CMD_OPEN, "Open EFD Dashboard");
        N.AppendMenuW(m, File.Exists(Tool) ? 0u : 1u /* MF_GRAYED */, CMD_SCAN, "Run quick triage scan");
        N.AppendMenuW(m, 0x800 /* MF_SEPARATOR */, 0, null);
        N.AppendMenuW(m, 0, CMD_STATUS, state == null ? "EFD Agent: not installed" : state == "Running" ? "EFD Agent: running (reporting to the Admin Console)" : "EFD Agent: " + state.ToLowerInvariant());
        N.AppendMenuW(m, 0, CMD_CASES, "Open evidence folder (C:\\EFD_Cases)");
        N.AppendMenuW(m, 0x800, 0, null);
        N.AppendMenuW(m, 0, CMD_EXIT, "Exit EFD tray icon (administrator password)");
        N.SetMenuDefaultItem(m, CMD_OPEN, 0);
        N.GetCursorPos(out var pt);
        N.SetForegroundWindow(_hwnd);
        int cmd = N.TrackPopupMenuEx(m, 0x0100 /* TPM_RETURNCMD */ | 0x0002 /* TPM_RIGHTBUTTON */ | 0x0080 /* TPM_NONOTIFY */, pt.X, pt.Y, _hwnd, IntPtr.Zero);
        N.PostMessageW(_hwnd, WM_NULL, IntPtr.Zero, IntPtr.Zero);
        N.DestroyMenu(m);
        switch (cmd)
        {
            case CMD_OPEN: OpenDashboard(); break;
            case CMD_SCAN: RunScan(); break;
            case CMD_STATUS: ShowAgentStatus(state); break;
            case CMD_CASES: OpenCases(); break;
            case CMD_EXIT: if (ConfirmExit()) N.DestroyWindow(_hwnd); break;
        }
    }

    static int Box(string text, string caption, uint flags) => N.MessageBoxW(IntPtr.Zero, text, caption, flags | 0x00010000 /* MB_SETFOREGROUND */);

    static void OpenDashboard()
    {
        // If a Dashboard is already open, bring it forward instead of starting a second copy.
        foreach (var p in Process.GetProcessesByName("EFD Dashboard"))
        {
            try { if (p.MainWindowHandle != IntPtr.Zero) { N.ShowWindow(p.MainWindowHandle, 9 /* SW_RESTORE */); N.SetForegroundWindow(p.MainWindowHandle); return; } }
            catch { }
        }
        Start(Dashboard, null, false, "The EFD Dashboard was not found in " + Dir);
    }

    static void RunScan()
    {
        if (Box("Run an EFD quick triage collection now?\n\nIt runs EFD_Tool.exe --mode basic as administrator in a console window and writes the case to C:\\EFD_Cases.",
                "EFD", 0x4 /* MB_YESNO */ | 0x20 /* MB_ICONQUESTION */) != 6 /* IDYES */) return;
        Start(Tool, "--mode basic", true, "EFD_Tool.exe is not installed (pick \"Command-line launcher\" in EFD Setup).");
    }

    static void ShowAgentStatus(string state)
    {
        if (state == null)
        {
            Box("The EFD Agent is not installed on this computer, so it does not report to an EFD Admin Console.\n\n" +
                "To connect it, run EFD Setup again (download it from the Admin Console page \"Endpoint installer\") and tick \"EFD Agent\".",
                "EFD Agent", 0x40 /* MB_ICONINFORMATION */);
            return;
        }
        if (Box("EFD Agent service: " + state + "\n\nShow the full agent status (server, enrollment and connection test)? This opens an administrator console.",
                "EFD Agent", 0x4 | 0x40) == 6)
            Start(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/k \"\"" + AgentExe + "\" status\"", true, null);
    }

    static void OpenCases()
    {
        const string cases = @"C:\EFD_Cases";
        try { Process.Start(new ProcessStartInfo(Directory.Exists(cases) ? cases : @"C:\") { UseShellExecute = true }); }
        catch { }
    }

    static void Start(string file, string args, bool elevate, string missing)
    {
        if (missing != null && !File.Exists(file)) { Box(missing, "EFD", 0x30 /* MB_ICONWARNING */); return; }
        try
        {
            var psi = new ProcessStartInfo(file) { UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(file) ?? "" };
            if (args != null) psi.Arguments = args;
            if (elevate) psi.Verb = "runas";
            Process.Start(psi);
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223) { } // the user cancelled the UAC prompt
        catch (Exception e) { Box(e.Message, "EFD", 0x30); }
    }

    // State of the EFDAgent Windows service, or null when it is not installed.
    static string AgentState()
    {
        IntPtr scm = N.OpenSCManagerW(null, null, 0x0001 /* SC_MANAGER_CONNECT */);
        if (scm == IntPtr.Zero) return "unknown";
        try
        {
            IntPtr svc = N.OpenServiceW(scm, "EFDAgent", 0x0004 /* SERVICE_QUERY_STATUS */);
            if (svc == IntPtr.Zero) return Marshal.GetLastWin32Error() == 1060 ? null : "unknown";
            try
            {
                if (!N.QueryServiceStatus(svc, out var st)) return "unknown";
                return st.dwCurrentState switch
                {
                    1 => "Stopped", 2 => "Starting", 3 => "Stopping", 4 => "Running",
                    5 => "Resuming", 6 => "Pausing", 7 => "Paused", _ => "unknown",
                };
            }
            finally { N.CloseServiceHandle(svc); }
        }
        finally { N.CloseServiceHandle(scm); }
    }
}

static unsafe partial class N
{
    [StructLayout(LayoutKind.Sequential)]
    public struct WNDCLASSEXW
    {
        public uint cbSize, style;
        public delegate* unmanaged<IntPtr, uint, IntPtr, IntPtr, IntPtr> lpfnWndProc;
        public int cbClsExtra, cbWndExtra;
        public IntPtr hInstance, hIcon, hCursor, hbrBackground;
        public char* lpszMenuName, lpszClassName;
        public IntPtr hIconSm;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct POINT { public int X, Y; }

    [StructLayout(LayoutKind.Sequential)]
    public struct MSG { public IntPtr hwnd; public uint message; public IntPtr wParam, lParam; public uint time; public POINT pt; public uint lPrivate; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct NOTIFYICONDATAW
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID, uFlags, uCallbackMessage;
        public IntPtr hIcon;
        public fixed char szTip[128];
        public uint dwState, dwStateMask;
        public fixed char szInfo[256];
        public uint uVersionOrTimeout;
        public fixed char szInfoTitle[64];
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SERVICE_STATUS { public int dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode, dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr GetModuleHandleW(string name);
    [DllImport("user32.dll", SetLastError = true)] public static extern ushort RegisterClassExW(WNDCLASSEXW* wc);
    [DllImport("user32.dll", SetLastError = true)] public static extern IntPtr CreateWindowExW(uint exStyle, char* cls, char* name, uint style, int x, int y, int w, int h, IntPtr parent, IntPtr menu, IntPtr inst, IntPtr param);
    [DllImport("user32.dll")] public static extern IntPtr DefWindowProcW(IntPtr hwnd, uint msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool DestroyWindow(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern int GetMessageW(MSG* msg, IntPtr hwnd, uint min, uint max);
    [DllImport("user32.dll")] public static extern bool TranslateMessage(MSG* msg);
    [DllImport("user32.dll")] public static extern IntPtr DispatchMessageW(MSG* msg);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr hwnd, uint msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern void PostQuitMessage(int code);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern uint RegisterWindowMessageW(string name);
    [DllImport("user32.dll")] public static extern IntPtr SetTimer(IntPtr hwnd, IntPtr id, uint ms, IntPtr fn);
    [DllImport("user32.dll")] public static extern int GetSystemMetrics(int i);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr LoadImageW(IntPtr inst, string name, uint type, int cx, int cy, uint flags);
    [DllImport("user32.dll")] public static extern IntPtr LoadIconW(IntPtr inst, IntPtr name);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] public static extern uint ExtractIconExW(string file, int index, IntPtr* large, IntPtr* small, uint n);
    [DllImport("shell32.dll")] public static extern bool Shell_NotifyIconW(uint msg, NOTIFYICONDATAW* data);
    [DllImport("user32.dll")] public static extern IntPtr CreatePopupMenu();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern bool AppendMenuW(IntPtr menu, uint flags, nint id, string text);
    [DllImport("user32.dll")] public static extern bool SetMenuDefaultItem(IntPtr menu, uint item, uint byPos);
    [DllImport("user32.dll")] public static extern int TrackPopupMenuEx(IntPtr menu, uint flags, int x, int y, IntPtr hwnd, IntPtr tpm);
    [DllImport("user32.dll")] public static extern bool DestroyMenu(IntPtr menu);
    [DllImport("user32.dll")] public static extern bool GetCursorPos(out POINT pt);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hwnd, int cmd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int MessageBoxW(IntPtr hwnd, string text, string caption, uint type);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr OpenSCManagerW(string machine, string db, uint access);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr OpenServiceW(IntPtr scm, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)] public static extern bool QueryServiceStatus(IntPtr svc, out SERVICE_STATUS st);
    [DllImport("advapi32.dll")] public static extern bool CloseServiceHandle(IntPtr h);
}
