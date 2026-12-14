using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace EFD.Tray;

// ============================================================================
//  1. Exit protection: "Exit EFD tray icon" asks for the EFD administrator password
//     (the same password that locks the EFD Dashboard). The password is checked by
//     the EFD Agent (SYSTEM) over a local named pipe, because the hash file is only
//     readable by SYSTEM and Administrators. Without the agent, the elevated EFD
//     Dashboard checks it (Windows asks for administrator approval first).
//  2. Block notice: when the EFD Agent blocks a website, VPN client, download or
//     program it writes ProgramData\EFD\notify\*.block. This shows the EFD notice
//     window (logo, message, what was blocked, time and incident ID).
// ============================================================================
static unsafe partial class Program
{
    const string VerifyPipe = "EFD_Agent_Verify";
    const uint WS_POPUP = 0x80000000, WS_CAPTION = 0x00C00000, WS_SYSMENU = 0x00080000, WS_VISIBLE = 0x10000000, WS_CHILD = 0x40000000,
               WS_TABSTOP = 0x00010000, WS_BORDER = 0x00800000, ES_PASSWORD = 0x0020, ES_AUTOHSCROLL = 0x0080, BS_DEFPUSHBUTTON = 1,
               WS_EX_TOPMOST = 0x8, WS_EX_DLGMODALFRAME = 0x1, WS_EX_CLIENTEDGE = 0x200;
    const uint WM_CLOSE = 0x0010, WM_PAINT = 0x000F, WM_SETFONT = 0x0030, WM_SETICON = 0x0080, WM_CTLCOLORSTATIC = 0x0138, WM_KEYDOWN = 0x0100,
               WM_ERASEBKGND = 0x0014;

    // ------------------------------------------------------------------ exit protection

    /// <summary>"STATUS" -> "SET" / "NONE"; "VERIFY base64" -> "OK" / "NO" / "WAIT". Null when the agent is not reachable.</summary>
    static string AskAgent(string request)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(".", VerifyPipe, PipeDirection.InOut);
            pipe.Connect(1500);
            var b = Encoding.UTF8.GetBytes(request + "\n");
            pipe.Write(b, 0, b.Length);
            pipe.Flush();
            var buf = new byte[64];
            int n = pipe.Read(buf, 0, buf.Length);
            return Encoding.UTF8.GetString(buf, 0, n).Trim();
        }
        catch { return null; }
    }

    static bool ConfirmExit()
    {
        string st = AskAgent("STATUS");
        if (st == "SET")
        {
            string err = "";
            while (true)
            {
                string pw = PasswordDialog("EFD - administrator password",
                    "Closing the EFD tray icon needs the EFD administrator password.\n" +
                    "Protection by the EFD Agent continues in the background either way.", err);
                if (pw == null) return false;
                string r = AskAgent("VERIFY " + Convert.ToBase64String(Encoding.UTF8.GetBytes(pw)));
                if (r == "OK") return true;
                err = r == "WAIT" ? "Too many wrong passwords. Wait 30 seconds and try again." : r == null ? "The EFD Agent did not answer. Try again." : "Wrong password.";
            }
        }
        if (st == "NONE")
        {
            // No EFD password set yet: Windows administrator approval is the check.
            if (Box("Exit the EFD tray icon?\n\nNo EFD administrator password is set on this computer, so Windows asks for administrator approval instead. " +
                    "Set a password in the EFD Dashboard (Administrator badge) or from the EFD Admin Console.",
                    "EFD", 0x4 | 0x30) != 6) return false;
            return Elevated(Environment.ProcessPath, "--elevation-check");
        }
        // EFD Agent not installed or not running: the elevated Dashboard checks the password.
        if (!File.Exists(Dashboard)) return Elevated(Environment.ProcessPath, "--elevation-check");
        try
        {
            var psi = new ProcessStartInfo(Dashboard, "--verify-exit") { UseShellExecute = true, Verb = "runas", WorkingDirectory = Dir };
            using var p = Process.Start(psi);
            p.WaitForExit();
            return p.ExitCode == 0;
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223) { return false; }
        catch (Exception e) { Box(e.Message, "EFD", 0x30); return false; }
    }

    static bool Elevated(string exe, string args)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = true, Verb = "runas" });
            p.WaitForExit();
            return p.ExitCode == 0;
        }
        catch { return false; }
    }

    // A small native password window (no desktop framework in the tray program).
    static IntPtr _pwWnd, _pwEdit, _pwErr;
    static bool _pwDone, _pwOk;
    static string _pwText;
    static IntPtr _font, _fontBold, _fontBig, _fontMono;

    static void Fonts()
    {
        if (_font != IntPtr.Zero) return;
        _font = N.CreateFontW(-15, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI");
        _fontBold = N.CreateFontW(-16, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI");
        _fontBig = N.CreateFontW(-22, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI");
        _fontMono = N.CreateFontW(-14, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, "Consolas");
    }

    static bool _pwClass, _blkClass;

    static string PasswordDialog(string title, string text, string error)
    {
        Fonts();
        IntPtr hinst = N.GetModuleHandleW(null);
        if (!_pwClass)
        {
            fixed (char* cls = "EFD_PwDlg")
            {
                var wc = new N.WNDCLASSEXW { cbSize = (uint)sizeof(N.WNDCLASSEXW), lpfnWndProc = &PwProc, hInstance = hinst, lpszClassName = cls, hbrBackground = (IntPtr)(15 + 1) /* COLOR_BTNFACE */, hCursor = N.LoadCursorW(IntPtr.Zero, (IntPtr)32512) };
                N.RegisterClassExW(&wc);
            }
            _pwClass = true;
        }
        int w = 460, h = 250;
        int x = (N.GetSystemMetrics(0) - w) / 2, y = (N.GetSystemMetrics(1) - h) / 2;
        fixed (char* cls = "EFD_PwDlg") fixed (char* t = title)
            _pwWnd = N.CreateWindowExW(WS_EX_TOPMOST | WS_EX_DLGMODALFRAME, cls, t, WS_POPUP | WS_CAPTION | WS_SYSMENU, x, y, w, h, IntPtr.Zero, IntPtr.Zero, hinst, IntPtr.Zero);
        N.SendMessageW(_pwWnd, WM_SETICON, (IntPtr)1, _hicon); N.SendMessageW(_pwWnd, WM_SETICON, IntPtr.Zero, _hicon);
        IntPtr Child(string cls, string txt, uint style, int cx, int cy, int cw, int ch, int id, IntPtr font, uint ex = 0)
        {
            IntPtr c;
            fixed (char* k = cls) fixed (char* s = txt) c = N.CreateWindowExW(ex, k, s, WS_CHILD | WS_VISIBLE | style, cx, cy, cw, ch, _pwWnd, (IntPtr)id, hinst, IntPtr.Zero);
            N.SendMessageW(c, WM_SETFONT, font, (IntPtr)1);
            return c;
        }
        Child("STATIC", "\U0001F512  " + title.Replace("EFD - ", "EFD "), 0, 18, 14, 410, 24, 10, _fontBold);
        Child("STATIC", text, 0, 18, 44, 410, 58, 11, _font);
        _pwEdit = Child("EDIT", "", WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL, 18, 108, 410, 28, 12, _font, WS_EX_CLIENTEDGE);
        _pwErr = Child("STATIC", error ?? "", 0, 18, 142, 410, 22, 13, _font);
        Child("BUTTON", "Cancel", WS_TABSTOP, 222, 172, 100, 30, 2, _font);
        Child("BUTTON", "Exit EFD tray", WS_TABSTOP | BS_DEFPUSHBUTTON, 328, 172, 100, 30, 1, _font);
        _pwDone = false; _pwOk = false; _pwText = null;
        N.ShowWindow(_pwWnd, 5); N.SetForegroundWindow(_pwWnd); N.SetFocus(_pwEdit);
        N.MSG msg;
        while (!_pwDone && N.GetMessageW(&msg, IntPtr.Zero, 0, 0) > 0)
        {
            if (msg.message == WM_KEYDOWN && (long)msg.wParam == 0x0D && msg.hwnd == _pwEdit) { Submit(); continue; }   // Enter
            if (msg.message == WM_KEYDOWN && (long)msg.wParam == 0x1B) { _pwDone = true; continue; }                     // Esc
            if (N.IsDialogMessageW(_pwWnd, &msg)) continue;
            N.TranslateMessage(&msg); N.DispatchMessageW(&msg);
        }
        if (_pwWnd != IntPtr.Zero) { N.DestroyWindow(_pwWnd); _pwWnd = IntPtr.Zero; }
        return _pwOk ? _pwText : null;
    }

    static void Submit()
    {
        int len = N.GetWindowTextLengthW(_pwEdit);
        var buf = new char[len + 1];
        fixed (char* b = buf) N.GetWindowTextW(_pwEdit, b, len + 1);
        _pwText = new string(buf, 0, len);
        Array.Clear(buf);
        _pwOk = true; _pwDone = true;
    }

    [UnmanagedCallersOnly]
    static IntPtr PwProc(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        try
        {
            if (msg == WM_COMMAND)
            {
                int id = (int)((long)wParam & 0xFFFF);
                if (id == 1) { Submit(); return IntPtr.Zero; }
                if (id == 2) { _pwDone = true; return IntPtr.Zero; }
            }
            if (msg == WM_CTLCOLORSTATIC && lParam == _pwErr)
            {
                N.SetTextColor(wParam, 0x002020C8); N.SetBkMode(wParam, 1);
                return N.GetSysColorBrush(15);
            }
            if (msg == WM_CLOSE) { _pwDone = true; return IntPtr.Zero; }
        }
        catch { }
        return N.DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    // ------------------------------------------------------------------ block notice

    static string _lastBlock;

    static string NewestBlock()
    {
        try { return Directory.Exists(NoteDir) ? Directory.GetFiles(NoteDir, "*.block").OrderByDescending(f => f, StringComparer.Ordinal).FirstOrDefault() : null; }
        catch { return null; }
    }

    static void CheckBlocks()
    {
        string f = NewestBlock();
        if (f == null || string.CompareOrdinal(f, _lastBlock) <= 0) return;
        _lastBlock = f;
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(f));
            var r = doc.RootElement;
            string S(string k) => r.TryGetProperty(k, out var v) ? v.ToString() : "";
            ShowBlock(S("title"), S("message"), S("target"), S("verdict"), S("time"), S("incident"), S("computer"));
        }
        catch { }
    }

    static IntPtr _blkWnd, _blkBg, _logo;
    static string[] _blk = new string[7];
    static ulong _gdip;

    static void ShowBlock(string title, string message, string target, string verdict, string time, string incident, string computer)
    {
        Fonts();
        if (_blkWnd != IntPtr.Zero) { N.DestroyWindow(_blkWnd); _blkWnd = IntPtr.Zero; }
        _blk = new[] { string.IsNullOrEmpty(title) ? "Access blocked" : title,
            string.IsNullOrEmpty(message) ? "Be aware: you can't access or view this site. Contact your IT Administrator for any concern." : message,
            target, verdict, time, incident, computer };
        IntPtr hinst = N.GetModuleHandleW(null);
        if (!_blkClass)
        {
            _blkBg = N.CreateSolidBrush(0x00261A16);   // #161A26 (BGR)
            fixed (char* cls = "EFD_BlockWnd")
            {
                var wc = new N.WNDCLASSEXW { cbSize = (uint)sizeof(N.WNDCLASSEXW), lpfnWndProc = &BlockProc, hInstance = hinst, lpszClassName = cls, hbrBackground = _blkBg, hCursor = N.LoadCursorW(IntPtr.Zero, (IntPtr)32512) };
                N.RegisterClassExW(&wc);
            }
            _blkClass = true;
            LoadLogo();
        }
        int w = 600, h = 480;
        int x = (N.GetSystemMetrics(0) - w) / 2, y = (N.GetSystemMetrics(1) - h) / 2;
        fixed (char* cls = "EFD_BlockWnd") fixed (char* t = "EFD - Endpoint Forensics & Detection")
            _blkWnd = N.CreateWindowExW(WS_EX_TOPMOST, cls, t, WS_POPUP | WS_CAPTION | WS_SYSMENU, x, y, w, h, IntPtr.Zero, IntPtr.Zero, hinst, IntPtr.Zero);
        N.SendMessageW(_blkWnd, WM_SETICON, (IntPtr)1, _hicon); N.SendMessageW(_blkWnd, WM_SETICON, IntPtr.Zero, _hicon);
        IntPtr Btn(string txt, int bx, int id, uint style)
        {
            IntPtr c;
            fixed (char* k = "BUTTON") fixed (char* s = txt) c = N.CreateWindowExW(0, k, s, WS_CHILD | WS_VISIBLE | WS_TABSTOP | style, bx, h - 88, 130, 32, _blkWnd, (IntPtr)id, hinst, IntPtr.Zero);
            N.SendMessageW(c, WM_SETFONT, _font, (IntPtr)1);
            return c;
        }
        Btn("Copy details", w - 300, 21, 0);
        Btn("OK", w - 160, 20, BS_DEFPUSHBUTTON);
        N.ShowWindow(_blkWnd, 5);
        N.SetForegroundWindow(_blkWnd);
    }

    static void LoadLogo()
    {
        try
        {
            var input = new N.GdiplusStartupInput { GdiplusVersion = 1 };
            if (N.GdiplusStartup(out _gdip, ref input, IntPtr.Zero) != 0) return;
            foreach (var f in new[] { Path.Combine(Dir, "assets", "efd-logo-owner-dark.png"), Path.Combine(Dir, "assets", "efd-icon-256.png") })
                if (File.Exists(f) && N.GdipCreateBitmapFromFile(f, out _logo) == 0) return;
        }
        catch { }
    }

    static void PaintBlock(IntPtr hwnd)
    {
        var ps = new N.PAINTSTRUCT();
        IntPtr dc = N.BeginPaint(hwnd, ref ps);
        N.GetClientRect(hwnd, out var rc);
        int top = 14;
        if (_logo != IntPtr.Zero && N.GdipCreateFromHDC(dc, out var g) == 0)
        {
            N.GdipGetImageWidth(_logo, out uint iw); N.GdipGetImageHeight(_logo, out uint ih);
            int lh = 90, lw = (int)(iw * lh / Math.Max(1u, ih));
            if (lw > rc.right - 60) { lw = rc.right - 60; lh = (int)(ih * lw / Math.Max(1u, iw)); }
            N.GdipSetInterpolationMode(g, 7);
            N.GdipDrawImageRectI(g, _logo, (rc.right - lw) / 2, top, lw, lh);
            N.GdipDeleteGraphics(g);
            top += lh + 8;
        }
        // accent line (dark gray-purple)
        var line = N.CreateSolidBrush(0x00D87B8B);
        var lr = new N.RECT { left = 24, top = top, right = rc.right - 24, bottom = top + 2 };
        N.FillRect(dc, ref lr, line); N.DeleteObject(line);
        top += 12;
        N.SetBkMode(dc, 1);
        void Text(string s, IntPtr font, uint color, int height, uint flags = 0x10 /* DT_WORDBREAK */)
        {
            N.SelectObject(dc, font); N.SetTextColor(dc, color);
            var r = new N.RECT { left = 28, top = top, right = rc.right - 28, bottom = top + height };
            N.DrawTextW(dc, s, -1, ref r, flags | 0x0800 /* DT_NOPREFIX */);
            top += height;
        }
        Text("⛔  " + _blk[0], _fontBig, 0x007171F8, 34);                     // #F87171
        Text(_blk[1], _fontBold, 0x00EBE7E5, 66);
        string details = $"Blocked:      {_blk[2]}\nReason:       {_blk[3]}\nTime:         {_blk[4]}\nComputer:     {_blk[6]}\nIncident ID:  {_blk[5]}";
        Text(details, _fontMono, 0x00C4B5B4, 100, 0x10 | 0x8000 /* DT_END_ELLIPSIS */);
        Text("Give the incident ID to your IT Administrator. Your administrator has already been notified.", _font, 0x00AFA39C, 24);
        N.EndPaint(hwnd, ref ps);
    }

    [UnmanagedCallersOnly]
    static IntPtr BlockProc(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        try
        {
            if (msg == WM_PAINT) { PaintBlock(hwnd); return IntPtr.Zero; }
            if (msg == WM_COMMAND)
            {
                int id = (int)((long)wParam & 0xFFFF);
                if (id == 20) { N.DestroyWindow(hwnd); _blkWnd = IntPtr.Zero; return IntPtr.Zero; }
                if (id == 21) { SetClipboard($"EFD block notice\r\nBlocked: {_blk[2]}\r\nReason: {_blk[3]}\r\nTime: {_blk[4]}\r\nComputer: {_blk[6]}\r\nIncident ID: {_blk[5]}"); return IntPtr.Zero; }
            }
            if (msg == WM_CLOSE) { N.DestroyWindow(hwnd); _blkWnd = IntPtr.Zero; return IntPtr.Zero; }
        }
        catch { }
        return N.DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    static void SetClipboard(string s)
    {
        if (!N.OpenClipboard(_blkWnd)) return;
        try
        {
            N.EmptyClipboard();
            IntPtr mem = N.GlobalAlloc(0x0002 /* GMEM_MOVEABLE */, (UIntPtr)((s.Length + 1) * 2));
            IntPtr p = N.GlobalLock(mem);
            fixed (char* src = s) Buffer.MemoryCopy(src, (void*)p, (s.Length + 1) * 2, s.Length * 2);
            ((char*)p)[s.Length] = '\0';
            N.GlobalUnlock(mem);
            N.SetClipboardData(13 /* CF_UNICODETEXT */, mem);
        }
        finally { N.CloseClipboard(); }
    }
}

static unsafe partial class N
{
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int left, top, right, bottom; }
    [StructLayout(LayoutKind.Sequential)]
    public struct PAINTSTRUCT { public IntPtr hdc; public int fErase; public RECT rcPaint; public int fRestore, fIncUpdate; public fixed byte rgbReserved[32]; }
    [StructLayout(LayoutKind.Sequential)]
    public struct GdiplusStartupInput { public uint GdiplusVersion; public IntPtr DebugEventCallback; public int SuppressBackgroundThread, SuppressExternalCodecs; }

    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr hwnd, uint msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern IntPtr SetFocus(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool IsDialogMessageW(IntPtr hwnd, MSG* msg);
    [DllImport("user32.dll")] public static extern int GetWindowTextLengthW(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern int GetWindowTextW(IntPtr hwnd, char* buf, int max);
    [DllImport("user32.dll")] public static extern IntPtr LoadCursorW(IntPtr inst, IntPtr name);
    [DllImport("user32.dll")] public static extern IntPtr GetSysColorBrush(int i);
    [DllImport("user32.dll")] public static extern IntPtr BeginPaint(IntPtr hwnd, ref PAINTSTRUCT ps);
    [DllImport("user32.dll")] public static extern bool EndPaint(IntPtr hwnd, ref PAINTSTRUCT ps);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hwnd, out RECT r);
    [DllImport("user32.dll")] public static extern int FillRect(IntPtr dc, ref RECT r, IntPtr brush);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int DrawTextW(IntPtr dc, string s, int n, ref RECT r, uint flags);
    [DllImport("user32.dll")] public static extern bool OpenClipboard(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool EmptyClipboard();
    [DllImport("user32.dll")] public static extern bool CloseClipboard();
    [DllImport("user32.dll")] public static extern IntPtr SetClipboardData(uint fmt, IntPtr mem);
    [DllImport("kernel32.dll")] public static extern IntPtr GlobalAlloc(uint flags, UIntPtr bytes);
    [DllImport("kernel32.dll")] public static extern IntPtr GlobalLock(IntPtr mem);
    [DllImport("kernel32.dll")] public static extern bool GlobalUnlock(IntPtr mem);
    [DllImport("gdi32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr CreateFontW(int h, int w, int esc, int orient, int weight, uint italic, uint underline, uint strike, uint charset, uint outPrec, uint clipPrec, uint quality, uint pitch, string face);
    [DllImport("gdi32.dll")] public static extern IntPtr CreateSolidBrush(uint color);
    [DllImport("gdi32.dll")] public static extern bool DeleteObject(IntPtr o);
    [DllImport("gdi32.dll")] public static extern IntPtr SelectObject(IntPtr dc, IntPtr o);
    [DllImport("gdi32.dll")] public static extern uint SetTextColor(IntPtr dc, uint color);
    [DllImport("gdi32.dll")] public static extern int SetBkMode(IntPtr dc, int mode);
    [DllImport("gdiplus.dll")] public static extern int GdiplusStartup(out ulong token, ref GdiplusStartupInput input, IntPtr output);
    [DllImport("gdiplus.dll", CharSet = CharSet.Unicode)] public static extern int GdipCreateBitmapFromFile(string file, out IntPtr bitmap);
    [DllImport("gdiplus.dll")] public static extern int GdipCreateFromHDC(IntPtr dc, out IntPtr graphics);
    [DllImport("gdiplus.dll")] public static extern int GdipDrawImageRectI(IntPtr g, IntPtr image, int x, int y, int w, int h);
    [DllImport("gdiplus.dll")] public static extern int GdipGetImageWidth(IntPtr image, out uint w);
    [DllImport("gdiplus.dll")] public static extern int GdipGetImageHeight(IntPtr image, out uint h);
    [DllImport("gdiplus.dll")] public static extern int GdipSetInterpolationMode(IntPtr g, int mode);
    [DllImport("gdiplus.dll")] public static extern int GdipDeleteGraphics(IntPtr g);
}
