// The program the VM tests talk to inside Windows. It has two roles:
//   VmAgent system          runs as SYSTEM; reads one JSON request per line from COM1 (the host's end is a socket), handles it
//                           or hands it to a session agent, and answers with one JSON line.
//   VmAgent session <name>  runs in a user's session; drives windows with real mouse and keyboard input.
// COM1 is used instead of the network because the tests are about the network being blocked.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.IO.Ports;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Automation;
using System.Windows.Forms;

namespace VmTests
{
    using Json = Dictionary<string, object>;

    static class Program
    {
        internal static readonly JavaScriptSerializer Serializer = new JavaScriptSerializer { MaxJsonLength = int.MaxValue, RecursionLimit = 200 };

        [STAThread]
        static int Main(string[] args)
        {
            if (args.Length == 1 && args[0] == "system") return SystemAgent.Run();
            if (args.Length == 2 && args[0] == "session") return SessionAgent.Run(args[1]);
            return 1;
        }

        internal static Json Handle(string agent, Json request)
        {
            try
            {
                return new Json { ["ok"] = true, ["result"] = Operations.Run(request) };
            }
            catch (Exception e)
            {
                return new Json { ["ok"] = false, ["error"] = $"{agent}: {e.GetType().Name}: {e.Message}" };
            }
        }
    }

    static class SystemAgent
    {
        internal static int Run()
        {
            using var port = new SerialPort("COM1", 115200, Parity.None, 8, StopBits.One)
            {
                Encoding = Encoding.ASCII,
                NewLine = "\n",
                ReadBufferSize = 1 << 20,
                WriteBufferSize = 1 << 16,
                Handshake = Handshake.None,
                DtrEnable = true,
                RtsEnable = true,
            };
            port.Open();
            Console.WriteLine("COM1 is open");
            var write = new object();
            void Reply(Json answer)
            {
                // JavaScriptSerializer leaves non-ASCII characters as they are; the serial line is ASCII.
                string text = Program.Serializer.Serialize(answer);
                var ascii = new StringBuilder(text.Length);
                foreach (char c in text)
                    if (c < 128) ascii.Append(c); else ascii.Append("\\u").Append(((int)c).ToString("x4"));
                lock (write) port.Write(ascii.Append('\n').ToString());
            }

            // Requests by number, with the answer once there is one: the other end repeats a request whose answer got lost.
            var answers = new Dictionary<int, Json>();
            Reply(new Json { ["hello"] = Environment.OSVersion.VersionString });
            Console.WriteLine("said hello");
            bool heard = false;
            while (true)
            {
                string line = port.ReadLine().Trim('\r', '\0', ' ');
                if (!heard) Console.WriteLine("heard " + line);
                heard = true;
                if (line.Length == 0) continue;
                Json request;
                try { request = Program.Serializer.Deserialize<Json>(line); }
                catch { continue; }     // the rest of a request from before a restart

                int number = (int)request["req"];
                Json known;
                bool repeated;
                lock (answers)
                {
                    repeated = answers.TryGetValue(number, out known);
                    if (!repeated) answers[number] = null;
                }
                if (repeated)
                {
                    if (known != null) Reply(known);
                    continue;
                }

                new Thread(() =>
                {
                    string to = (string)request["to"];
                    Json answer;
                    try { answer = to == "system" ? Program.Handle(to, request) : Forward(to, line); }
                    catch (Exception e) { answer = new Json { ["ok"] = false, ["error"] = $"{to}: no agent: {e.Message}" }; }
                    answer["req"] = number;
                    lock (answers)
                    {
                        answers[number] = answer;
                        answers.Remove(number - 50);
                    }
                    Reply(answer);
                }) { IsBackground = true }.Start();
            }
        }

        static Json Forward(string to, string line)
        {
            using var pipe = new NamedPipeClientStream(".", "vmagent-" + to, PipeDirection.InOut);
            pipe.Connect(2000);
            var writer = new StreamWriter(pipe) { AutoFlush = true };
            writer.WriteLine(line);
            string answer = new StreamReader(pipe).ReadLine() ?? throw new IOException("the session agent went away");
            return Program.Serializer.Deserialize<Json>(answer);
        }
    }

    static class SessionAgent
    {
        internal static int Run(string name)
        {
            var security = new PipeSecurity();
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User, PipeAccessRights.FullControl, AccessControlType.Allow));
            while (true)
            {
                var pipe = new NamedPipeServerStream("vmagent-" + name, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte, PipeOptions.None, 65536, 65536, security);
                pipe.WaitForConnection();
                new Thread(() =>
                {
                    try
                    {
                        using (pipe)
                        {
                            string line = new StreamReader(pipe).ReadLine();
                            Json answer = Program.Handle(name, Program.Serializer.Deserialize<Json>(line));
                            var writer = new StreamWriter(pipe) { AutoFlush = true };
                            writer.WriteLine(Program.Serializer.Serialize(answer));
                            pipe.WaitForPipeDrain();
                        }
                    }
                    catch (Exception e) when (e is IOException or ArgumentException) { }   // the caller went away
                }) { IsBackground = true }.Start();
            }
        }
    }

    static class Operations
    {
        static string Str(Json r, string key, string fallback = null) => r.TryGetValue(key, out object v) && v != null ? Convert.ToString(v) : fallback;
        static int Int(Json r, string key, int fallback) => r.TryGetValue(key, out object v) && v != null ? Convert.ToInt32(v) : fallback;
        static bool Bool(Json r, string key) => r.TryGetValue(key, out object v) && v is bool b && b;

        internal static object Run(Json r)
        {
            int timeout = Int(r, "timeout", 15);
            switch (Str(r, "op"))
            {
                case "ping": return WindowsIdentity.GetCurrent().Name;
                case "ps": return PowerShell(Str(r, "script"), timeout);
                case "start": return Start(Str(r, "file"), Str(r, "args", ""), Str(r, "dir"), Bool(r, "hidden"), Bool(r, "shell"));
                case "windows": return Ui.Windows(Str(r, "proc")).Select(Ui.Describe).ToList();
                case "find": return Ui.Describe(Ui.Find(r, timeout));
                case "all": return Ui.FindAll(r, timeout).Select(Ui.Describe).ToList();
                case "gone": return Ui.WaitGone(r, timeout);
                case "click": Ui.Click(Ui.Find(r, timeout), Bool(r, "double"), Bool(r, "right"), Bool(r, "mouse")); return null;
                case "clickat": Ui.ClickAt(Int(r, "x", 0), Int(r, "y", 0)); return null;
                case "type": return Ui.SetText(Ui.Find(r, timeout), Str(r, "text"));
                case "keys": Keyboard.Press(Str(r, "text")); return null;
                case "focus": Ui.Activate(Ui.Find(r, timeout)); return null;
                case "tree": return Ui.Tree(Ui.Find(r, timeout), Int(r, "depth", 6));
                case "tray": Ui.OpenTrayMenu(Str(r, "proc", "Eclusa"), timeout); return null;
                case "notify": Ui.NotifyIconMessage(Str(r, "proc", "Eclusa"), Int(r, "message", 0), timeout); return null;
                case "foreground": return Ui.Describe(AutomationElement.FromHandle(Native.GetForegroundWindow()));
                case "lock": return Native.LockWorkStation();
                case "dump": return Ui.Windows(null).Where(w => w.Current.ClassName is not ("Progman" or "Shell_TrayWnd" or "WorkerW")).Select(w => Ui.Tree(w, 6)).ToList();
                case "rows": return Ui.Rows(Ui.Find(r, timeout));
                case "processes": return Processes(Str(r, "proc"));
                case "desk": return Desk.Start();
                default: throw new ArgumentException("unknown op " + Str(r, "op"));
            }
        }

        static Json PowerShell(string script, int timeout)
        {
            string file = Path.Combine(Path.GetTempPath(), "vm-" + Guid.NewGuid().ToString("N") + ".ps1");
            File.WriteAllText(file, "$ProgressPreference='SilentlyContinue'\r\n[Console]::OutputEncoding=[Text.Encoding]::UTF8\r\n" + script, new UTF8Encoding(true));
            var info = new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{file}\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                WorkingDirectory = @"C:\",
            };
            using var p = Process.Start(info);
            var output = new StringBuilder();
            var error = new StringBuilder();
            p.OutputDataReceived += (_, e) => { if (e.Data != null) lock (output) output.Append(e.Data).Append('\n'); };
            p.ErrorDataReceived += (_, e) => { if (e.Data != null) lock (error) error.Append(e.Data).Append('\n'); };
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            bool done = p.WaitForExit(timeout * 1000);
            if (done) p.WaitForExit(2000); else try { p.Kill(); } catch { }
            try { File.Delete(file); } catch { }
            lock (output) lock (error)
                return new Json { ["code"] = done ? p.ExitCode : -1, ["timedout"] = !done, ["out"] = output.ToString(), ["err"] = error.ToString() };
        }

        static List<Json> Processes(string name)
        {
            return Process.GetProcessesByName(name).Select(p => new Json { ["pid"] = p.Id, ["session"] = p.SessionId, ["elevated"] = Native.IsElevated(p.Id) }).ToList();
        }

        static int Start(string file, string args, string dir, bool hidden, bool shell)
        {
            var info = new ProcessStartInfo(file, args) { UseShellExecute = shell, CreateNoWindow = hidden, WorkingDirectory = dir ?? @"C:\" };
            if (hidden) info.WindowStyle = ProcessWindowStyle.Hidden;
            return Process.Start(info)?.Id ?? 0;
        }
    }

    static class Ui
    {
        // The visible top-level windows, topmost first, owned dialogs included (UI Automation's own tree hides those under
        // their owners).
        internal static List<AutomationElement> Windows(string proc)
        {
            HashSet<int> pids = null;
            if (proc != null)
                pids = new HashSet<int>(Process.GetProcessesByName(proc).Select(p => p.Id));

            var handles = new List<IntPtr>();
            // EnumWindows leaves out the windows of Windows' own interface, balloons among them.
            for (IntPtr h = IntPtr.Zero; (h = Native.FindWindowEx(IntPtr.Zero, h, "Windows.UI.Core.CoreWindow", null)) != IntPtr.Zero;)
                if (Native.IsWindowVisible(h) && !Native.IsCloaked(h)) handles.Add(h);
            Native.EnumWindows((h, _) => { if (Native.IsWindowVisible(h) && !handles.Contains(h)) handles.Add(h); return true; }, IntPtr.Zero);
            var windows = new List<AutomationElement>();
            foreach (IntPtr h in handles)
            {
                Native.GetWindowThreadProcessId(h, out int pid);
                if (pids != null && !pids.Contains(pid)) continue;
                try { windows.Add(AutomationElement.FromHandle(h)); } catch (ElementNotAvailableException) { }
            }
            return windows;
        }

        static string Str(Json r, string key) => r.TryGetValue(key, out object v) && v != null ? Convert.ToString(v) : null;
        static bool Match(string value, string pattern) => pattern == null || Regex.IsMatch(value ?? "", pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        // proc: process name; win: regex on the window's id, title or class; id: automation id; name: regex; type: control type.
        internal static List<AutomationElement> FindNow(Json r)
        {
            string win = Str(r, "win"), id = Str(r, "id"), name = Str(r, "name"), type = Str(r, "type");
            var found = new List<AutomationElement>();
            foreach (AutomationElement window in Windows(Str(r, "proc")))
            {
                try
                {
                    var w = window.Current;
                    if (win != null && !Match(w.AutomationId, "^(" + win + ")$") && !Match(w.Name, "^(" + win + ")$") && !Match(w.ClassName, "^(" + win + ")$"))
                        continue;
                    if (id == null && name == null && type == null)
                    {
                        found.Add(window);
                        continue;
                    }
                    Condition condition = id != null ? new PropertyCondition(AutomationElement.AutomationIdProperty, id) : Condition.TrueCondition;
                    foreach (AutomationElement e in window.FindAll(TreeScope.Subtree, condition))
                    {
                        var c = e.Current;
                        if (Match(c.Name, name) && (type == null || TypeName(c.ControlType) == type))
                            found.Add(e);
                    }
                }
                catch (ElementNotAvailableException) { }
                catch (COMException) { }
            }
            return found;
        }

        internal static List<AutomationElement> FindAll(Json r, int timeout)
        {
            var clock = Stopwatch.StartNew();
            while (true)
            {
                var found = FindNow(r);
                if (found.Count > 0 || clock.Elapsed.TotalSeconds > timeout) return found;
                Thread.Sleep(150);
            }
        }

        internal static AutomationElement Find(Json r, int timeout)
        {
            var found = FindAll(r, timeout);
            int index = r.TryGetValue("index", out object i) && i != null ? Convert.ToInt32(i) : 0;
            if (found.Count <= index)
            {
                string open = string.Join("; ", Windows(Str(r, "proc")).Take(12).Select(w => { try { return $"[{w.Current.AutomationId}] '{w.Current.Name}' ({w.Current.ClassName})"; } catch { return "?"; } }));
                throw new Exception($"not found in {timeout} s: win={Str(r, "win")} id={Str(r, "id")} name={Str(r, "name")} type={Str(r, "type")}. Open windows: {open}");
            }
            return found[index];
        }

        // The rows of a list view, each as the texts of its columns.
        internal static List<List<string>> Rows(AutomationElement list)
        {
            var rows = new List<List<string>>();
            var isRow = new OrCondition(new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.DataItem), new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.ListItem));
            foreach (AutomationElement row in list.FindAll(TreeScope.Children, isRow))
            {
                var cells = new List<string>();
                foreach (AutomationElement cell in row.FindAll(TreeScope.Children, Condition.TrueCondition)) cells.Add(cell.Current.Name);
                if (cells.Count == 0) cells.Add(row.Current.Name);
                rows.Add(cells);
            }
            return rows;
        }

        internal static bool WaitGone(Json r, int timeout)
        {
            var clock = Stopwatch.StartNew();
            while (FindNow(r).Count > 0)
            {
                if (clock.Elapsed.TotalSeconds > timeout) return false;
                Thread.Sleep(150);
            }
            return true;
        }

        static string TypeName(ControlType type) => type == null ? "" : type.ProgrammaticName.Replace("ControlType.", "");

        internal static Json Describe(AutomationElement e)
        {
            try
            {
                var c = e.Current;
                var d = new Json { ["id"] = c.AutomationId, ["name"] = c.Name, ["type"] = TypeName(c.ControlType), ["class"] = c.ClassName, ["enabled"] = c.IsEnabled, ["offscreen"] = c.IsOffscreen, ["focused"] = c.HasKeyboardFocus, ["pid"] = c.ProcessId, ["hwnd"] = c.NativeWindowHandle };
                if (!c.BoundingRectangle.IsEmpty)
                    d["rect"] = new[] { (int)c.BoundingRectangle.X, (int)c.BoundingRectangle.Y, (int)c.BoundingRectangle.Width, (int)c.BoundingRectangle.Height };
                if (e.TryGetCurrentPattern(ValuePattern.Pattern, out object value)) try { d["value"] = ((ValuePattern)value).Current.Value; } catch { d["value"] = null; }
                if (e.TryGetCurrentPattern(TogglePattern.Pattern, out object toggle)) d["checked"] = ((TogglePattern)toggle).Current.ToggleState == ToggleState.On;
                if (e.TryGetCurrentPattern(SelectionItemPattern.Pattern, out object item)) d["selected"] = ((SelectionItemPattern)item).Current.IsSelected;
                return d;
            }
            catch (ElementNotAvailableException) { return new Json { ["gone"] = true }; }
        }

        internal static Json Tree(AutomationElement e, int depth)
        {
            Json d = Describe(e);
            if (depth > 0)
            {
                var children = new List<Json>();
                for (var c = TreeWalker.ControlViewWalker.GetFirstChild(e); c != null; c = TreeWalker.ControlViewWalker.GetNextSibling(c))
                    children.Add(Tree(c, depth - 1));
                if (children.Count > 0) d["children"] = children;
            }
            return d;
        }

        static IntPtr TopLevel(AutomationElement e)
        {
            for (; e != null; e = TreeWalker.ControlViewWalker.GetParent(e))
                if (e.Current.NativeWindowHandle != 0)
                    return Native.GetAncestor(new IntPtr(e.Current.NativeWindowHandle), 2 /* GA_ROOT */);
            return IntPtr.Zero;
        }

        // Windows lets a background program raise a window only right after input of its own.
        internal static void Activate(AutomationElement e)
        {
            IntPtr top = TopLevel(e);
            if (top == IntPtr.Zero || Native.GetForegroundWindow() == top) return;
            Native.keybd_event(0x12, 0, 0, UIntPtr.Zero);
            Native.SetForegroundWindow(top);
            Native.keybd_event(0x12, 0, 2, UIntPtr.Zero);
            Thread.Sleep(150);
        }

        /// <param name="mouse">Only move the mouse and click, like a person: the window is not brought to the front first, and
        /// something in the way is an error at once instead of being waited for.</param>
        internal static void Click(AutomationElement e, bool twice, bool right, bool mouse = false)
        {
            if (!mouse && TypeName(e.Current.ControlType) != "MenuItem") Activate(e);
            if (e.TryGetCurrentPattern(ScrollItemPattern.Pattern, out object scroll)) try { ((ScrollItemPattern)scroll).ScrollIntoView(); Thread.Sleep(100); } catch (InvalidOperationException) { }
            var box = e.Current.BoundingRectangle;
            if (box.IsEmpty) throw new Exception("the element has no place on screen: " + e.Current.Name);
            // Near the left edge of wide elements: the middle of a check box or list row may be empty space.
            int x = (int)(TypeName(e.Current.ControlType) is "CheckBox" or "RadioButton" ? box.Left + 8 : box.Left + Math.Min(box.Width / 2, 60));
            int y = (int)(box.Top + box.Height / 2);
            // A balloon on top, or a menu that closed meanwhile, would send the click to something else.
            string covering = Covering(e, x, y);
            for (int i = 0; !mouse && covering != null && i < 20 && TypeName(e.Current.ControlType) != "MenuItem"; ++i)
            {
                Thread.Sleep(500);
                covering = Covering(e, x, y);
            }
            if (covering != null) throw new Exception($"'{e.Current.Name}' is covered by {covering}");
            ClickAt(x, y, right);
            if (twice) { Thread.Sleep(60); ClickAt(x, y, right); }
        }

        /// <summary>What a click at this point would hit instead of the element, or null if it would hit the element.</summary>
        static string Covering(AutomationElement e, int x, int y)
        {
            Native.SetCursorPos(x, y);
            Thread.Sleep(60);
            Native.GetWindowThreadProcessId(Native.WindowFromPoint(new System.Drawing.Point(x, y)), out int pid);
            bool menu = TypeName(e.Current.ControlType) == "MenuItem";
            if (pid == e.Current.ProcessId && !menu) return null;
            AutomationElement hit = AutomationElement.FromPoint(new System.Windows.Point(x, y));
            // At a menu item, Windows answers with the item or with the menu it is in.
            bool sameMenu = TypeName(hit.Current.ControlType) is "ToolBar" or "Menu" && hit.Current.BoundingRectangle.Contains(e.Current.BoundingRectangle);
            if (pid == e.Current.ProcessId && (sameMenu || Automation.Compare(hit, e))) return null;
            return $"{TypeName(hit.Current.ControlType)} '{hit.Current.Name}' of process {pid}";
        }

        internal static void ClickAt(int x, int y, bool right = false)
        {
            Native.SetCursorPos(x, y);
            Thread.Sleep(60);
            Native.mouse_event(right ? 0x0008u : 0x0002u, 0, 0, 0, UIntPtr.Zero);
            Thread.Sleep(40);
            Native.mouse_event(right ? 0x0010u : 0x0004u, 0, 0, 0, UIntPtr.Zero);
            Thread.Sleep(120);
        }

        /// <summary>Types the text into the element and says where the keyboard was meanwhile: the keys go wherever it is.
        /// The window in front and the one with the focus are noted before and after the click and after any character
        /// that changed them; at the end, how many characters the box holds and where its caret is.</summary>
        internal static string SetText(AutomationElement e, string text)
        {
            var trace = new StringBuilder();
            IntPtr box = new IntPtr(e.Current.NativeWindowHandle);
            void Note(string what) => trace.Append(DateTime.Now.ToString("HH:mm:ss.fff")).Append(' ').Append(what).Append("; ");
            Note("before the click: " + Native.KeyboardAt(box, false));
            Click(e, false, false);
            Note("after the click: " + Native.KeyboardAt(box, false) + Native.KeysHeld());
            Keyboard.Press("^a{DEL}");
            string last = Native.KeyboardAt(box, false);
            Note("emptied: " + last);
            // One character at a time, 5 ms apart, with a look at the keyboard after each.
            for (int i = 0; i < text.Length; ++i)
            {
                Native.SendKey(0, text[i], 4 /* KEYEVENTF_UNICODE */);
                Native.SendKey(0, text[i], 4 | 2);
                Thread.Sleep(5);
                string now = Native.KeyboardAt(box, false);
                if (now != last) { Note($"after character {i + 1}: {now}"); last = now; }
            }
            Thread.Sleep(80);
            Note($"the box holds {Native.TextLength(box)} of {text.Length} characters; {Native.KeyboardAt(box, true)}");
            return trace.ToString();
        }

        // Windows 11 hides new icons in an overflow area, so the click on the icon is replaced by the message Windows would
        // send for it. Everything after that is the program's own code.
        internal static void NotifyIconMessage(string proc, int message, int timeout)
        {
            // A program that has just started may not have its icon yet.
            for (var clock = Stopwatch.StartNew(); !TryNotifyIconMessage(proc, message); Thread.Sleep(300))
                if (clock.Elapsed.TotalSeconds > timeout) throw new Exception("no notification icon window of " + proc);
        }

        static bool TryNotifyIconMessage(string proc, int message)
        {
            var pids = new HashSet<int>(Process.GetProcessesByName(proc).Where(p => p.SessionId == Process.GetCurrentProcess().SessionId).Select(p => p.Id));
            int sent = 0;
            Native.EnumWindows((h, _) =>
            {
                Native.GetWindowThreadProcessId(h, out int pid);
                var name = new StringBuilder(256);
                Native.GetClassName(h, name, name.Capacity);
                if (pids.Contains(pid) && name.ToString().StartsWith("WindowsForms10.Window.0.") && Native.PostMessage(h, 0x800 /* NotifyIcon's callback message */, IntPtr.Zero, new IntPtr(message)))
                    ++sent;
                return true;
            }, IntPtr.Zero);
            return sent > 0;
        }

        internal static void OpenTrayMenu(string proc, int timeout)
        {
            // Away from the corner where balloons, which stay on top, would cover the menu.
            var area = Screen.PrimaryScreen.WorkingArea;
            Native.SetCursorPos(area.Left + area.Width / 3, area.Bottom - 20);
            NotifyIconMessage(proc, 0x0205 /* WM_RBUTTONUP */, timeout);
        }
    }

    // SendKeys needs a message loop, which this program does not have.
    static class Keyboard
    {
        static readonly Dictionary<string, byte> Named = new Dictionary<string, byte> { ["ENTER"] = 0x0D, ["ESC"] = 0x1B, ["DEL"] = 0x2E, ["TAB"] = 0x09, ["F4"] = 0x73, ["DOWN"] = 0x28 };

        // SendKeys' notation: ^ Ctrl, + Shift, % Alt before a key; {NAME} for keys without a character.
        internal static void Press(string keys)
        {
            var held = new List<byte>();
            for (int i = 0; i < keys.Length; ++i)
            {
                char c = keys[i];
                if (c is '^' or '+' or '%') { held.Add((byte)(c == '^' ? 0x11 : c == '+' ? 0x10 : 0x12)); continue; }
                byte key;
                if (c == '{') { int end = keys.IndexOf('}', i); key = Named[keys.Substring(i + 1, end - i - 1)]; i = end; }
                else key = (byte)Native.VkKeyScan(c);
                foreach (byte h in held) Native.SendKey(h, '\0', 0);
                Native.SendKey(key, '\0', 0);
                Thread.Sleep(20);
                Native.SendKey(key, '\0', 2 /* KEYEVENTF_KEYUP */);
                held.Reverse();
                foreach (byte h in held) Native.SendKey(h, '\0', 2);
                held.Clear();
                Thread.Sleep(80);
            }
        }
    }

    // Starts a session agent as SYSTEM on the desktop of the user at the screen. It can drive every window there, elevated or
    // not and whoever runs it, which no program of the user could.
    static class Desk
    {
        internal static string Start()
        {
            uint session = Native.WTSGetActiveConsoleSessionId();
            string name = "desk" + session;
            try
            {
                using var pipe = new NamedPipeClientStream(".", "vmagent-" + name, PipeDirection.InOut);
                pipe.Connect(300);
                return name;    // it already runs; it drops this empty connection
            }
            catch (TimeoutException) { }

            IntPtr token = IntPtr.Zero, copy = IntPtr.Zero;
            try
            {
                Check(Native.OpenProcessToken(Process.GetCurrentProcess().Handle, 0xF01FF, out token));
                Check(Native.DuplicateTokenEx(token, 0x2000000, IntPtr.Zero, 2, 1, out copy));
                Check(Native.SetTokenInformation(copy, 12 /* TokenSessionId */, ref session, 4));
                var startup = new Native.STARTUPINFO { cb = Marshal.SizeOf(typeof(Native.STARTUPINFO)), lpDesktop = @"winsta0\default" };
                Check(Native.CreateProcessAsUser(copy, null, new StringBuilder($"\"{System.Windows.Forms.Application.ExecutablePath}\" session {name}"),
                    IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, @"C:\vmtest", ref startup, out var process));
                Native.CloseHandle(process.hProcess);
                Native.CloseHandle(process.hThread);
            }
            finally
            {
                Native.CloseHandle(token);
                Native.CloseHandle(copy);
            }
            Thread.Sleep(1500);
            return name;
        }

        static void Check(bool ok) { if (!ok) throw new System.ComponentModel.Win32Exception(); }
    }

    static class Native
    {
        [StructLayout(LayoutKind.Sequential)] struct INPUT { public int type; public KEYBDINPUT key; }
        // The padding makes room for MOUSEINPUT, the largest member of the union this struct stands for.
        [StructLayout(LayoutKind.Sequential)] struct KEYBDINPUT { public ushort vk, scan; public uint flags, time; public IntPtr extra; readonly int pad1, pad2; }
        [DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(uint count, INPUT[] inputs, int size);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] internal static extern short VkKeyScan(char c);
        [DllImport("user32.dll")] static extern uint MapVirtualKey(uint code, uint type);

        internal static void SendKey(byte vk, char unicode, uint flags)
        {
            if (vk == 0x2E || vk == 0x28) flags |= 1;    // extended keys
            var input = new INPUT { type = 1, key = new KEYBDINPUT { vk = vk, scan = vk == 0 ? unicode : (ushort)MapVirtualKey(vk, 0), flags = flags } };
            if (SendInput(1, new[] { input }, Marshal.SizeOf(typeof(INPUT))) != 1)
                throw new System.ComponentModel.Win32Exception();
        }

        [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr window, int attribute, out int value, int size);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] internal static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string className, string title);
        // Closed parts of Windows' interface (Start, Search) keep a window that says it is visible but is not drawn.
        internal static bool IsCloaked(IntPtr window) => DwmGetWindowAttribute(window, 14 /* DWMWA_CLOAKED */, out int cloaked, 4) == 0 && cloaked != 0;

        internal static bool? IsElevated(int pid)
        {
            IntPtr process = OpenProcess(0x1000, false, pid), token = IntPtr.Zero;
            try
            {
                if (process == IntPtr.Zero || !OpenProcessToken(process, 8, out token)) return null;
                return GetTokenInformation(token, 20 /* TokenElevation */, out int elevated, 4, out _) ? elevated != 0 : (bool?)null;
            }
            finally { CloseHandle(token); CloseHandle(process); }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct STARTUPINFO
        {
            public int cb; public string lpReserved, lpDesktop, lpTitle; public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }
        [StructLayout(LayoutKind.Sequential)] internal struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

        [DllImport("kernel32.dll")] internal static extern uint WTSGetActiveConsoleSessionId();
        [DllImport("kernel32.dll", SetLastError = true)] internal static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")] internal static extern bool CloseHandle(IntPtr handle);
        [DllImport("advapi32.dll", SetLastError = true)] internal static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)] internal static extern bool GetTokenInformation(IntPtr token, int what, out int value, int size, out int needed);
        [DllImport("advapi32.dll", SetLastError = true)] internal static extern bool SetTokenInformation(IntPtr token, int what, ref uint value, int size);
        [DllImport("advapi32.dll", SetLastError = true)] internal static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int level, int type, out IntPtr copy);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool CreateProcessAsUser(IntPtr token, string application, StringBuilder commandLine, IntPtr processAttributes, IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string directory, ref STARTUPINFO startup, out PROCESS_INFORMATION process);

        internal delegate bool EnumProc(IntPtr hwnd, IntPtr param);
        [DllImport("user32.dll")] internal static extern bool EnumWindows(EnumProc callback, IntPtr param);
        [DllImport("user32.dll")] internal static extern bool IsWindowVisible(IntPtr hwnd);
        [DllImport("user32.dll")] internal static extern int GetWindowThreadProcessId(IntPtr hwnd, out int pid);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] internal static extern int GetClassName(IntPtr hwnd, StringBuilder name, int size);
        [DllImport("user32.dll", SetLastError = true)] internal static extern bool PostMessage(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);
        [DllImport("user32.dll")] internal static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] internal static extern bool SetForegroundWindow(IntPtr hwnd);
        [DllImport("user32.dll")] internal static extern IntPtr GetAncestor(IntPtr hwnd, uint flags);
        [DllImport("user32.dll")] internal static extern bool SetCursorPos(int x, int y);
        [DllImport("user32.dll")] internal static extern IntPtr WindowFromPoint(System.Drawing.Point point);
        [DllImport("user32.dll")] internal static extern void mouse_event(uint flags, int dx, int dy, uint data, UIntPtr extra);
        [DllImport("user32.dll")] internal static extern void keybd_event(byte key, byte scan, uint flags, UIntPtr extra);
        [DllImport("user32.dll", SetLastError = true)] internal static extern bool LockWorkStation();

        [StructLayout(LayoutKind.Sequential)] internal struct RECT { public int Left, Top, Right, Bottom; }
        [StructLayout(LayoutKind.Sequential)]
        internal struct GUITHREADINFO { public int cbSize, flags; public IntPtr hwndActive, hwndFocus, hwndCapture, hwndMenuOwner, hwndMoveSize, hwndCaret; public RECT rcCaret; }
        [DllImport("user32.dll")] static extern bool GetGUIThreadInfo(uint thread, ref GUITHREADINFO info);
        [DllImport("user32.dll")] static extern short GetAsyncKeyState(int key);
        [DllImport("user32.dll")] static extern IntPtr SendMessageTimeout(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam, uint flags, uint timeout, out IntPtr result);

        static string ClassOf(IntPtr hwnd)
        {
            if (hwnd == IntPtr.Zero) return "none";
            var name = new StringBuilder(256);
            GetClassName(hwnd, name, name.Capacity);
            // WindowsForms10.EDIT.app.0.xxxx: only the kind of window says something.
            string[] parts = name.ToString().Split('.');
            return parts.Length > 2 && parts[0] == "WindowsForms10" ? "WinForms " + parts[1] : name.ToString();
        }

        /// <summary>The window in front (class, process) and the one with the focus in its thread ("the box" when it is
        /// the given one); with the caret's position when it is in the box.</summary>
        internal static string KeyboardAt(IntPtr box, bool caret)
        {
            IntPtr front = GetForegroundWindow();
            GetWindowThreadProcessId(front, out int pid);
            var info = new GUITHREADINFO { cbSize = Marshal.SizeOf(typeof(GUITHREADINFO)) };
            string focus = !GetGUIThreadInfo(0, ref info) ? "unknown" : (box != IntPtr.Zero && info.hwndFocus == box) ? "the box" : ClassOf(info.hwndFocus);
            string at = caret && box != IntPtr.Zero && info.hwndCaret == box ? $", caret at x {info.rcCaret.Left}" : "";
            return $"front {ClassOf(front)} of {pid}, focus {focus}{at}";
        }

        internal static string KeysHeld()
        {
            var held = new[] { (0x10, "Shift"), (0x11, "Ctrl"), (0x12, "Alt"), (0x5B, "Win"), (0x5C, "Win") }
                .Where(k => (GetAsyncKeyState(k.Item1) & 0x8000) != 0).Select(k => k.Item2).Distinct().ToList();
            return held.Count == 0 ? "" : ", keys held: " + string.Join(" ", held);
        }

        /// <summary>WM_GETTEXTLENGTH; -1 if the window did not answer.</summary>
        internal static int TextLength(IntPtr box)
        {
            if (box == IntPtr.Zero) return -1;
            return SendMessageTimeout(box, 0x000E /* WM_GETTEXTLENGTH */, IntPtr.Zero, IntPtr.Zero, 0x0002 /* SMTO_ABORTIFHUNG */, 1000, out IntPtr length) == IntPtr.Zero
                ? -1 : length.ToInt32();
        }
    }
}
