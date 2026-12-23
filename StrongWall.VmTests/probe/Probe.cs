// The programs the VM tests allow and block. Unsigned, unknown to StrongWall, and with no code but this.
//   <name> connect <host> <port> <result file>   tries one TCP connection and writes "ok", "denied" (refused by the firewall
//                                                on this computer) or "failed <reason>"
//   <name> watch <log file> <address> <port>     tries about ten times a second until it is killed; one line per try
//   <name> listen <port>                         accepts connections and greets each one
//   <name> events <log file>                     writes a line for each connection Windows reports as blocked
//   <name> window                                shows a window
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

static class Probe
{
    [STAThread]
    static int Main(string[] args)
    {
        switch (args.Length > 0 ? args[0] : "")
        {
            case "connect":
                string result = Try(args[1], int.Parse(args[2]), 6000);
                File.WriteAllText(args[3], result);
                return result == "ok" ? 0 : 1;

            case "watch":
                using (var log = new StreamWriter(args[1], true) { AutoFlush = true })
                    while (true)
                    {
                        log.WriteLine(DateTime.UtcNow.ToString("HH:mm:ss.fff") + " " + Try(args[2], int.Parse(args[3]), 1000));
                        Thread.Sleep(100);
                    }

            case "listen":
                var listener = new TcpListener(IPAddress.Any, int.Parse(args[1]));
                listener.Start();
                while (true)
                    using (TcpClient client = listener.AcceptTcpClient())
                    {
                        byte[] hello = Encoding.ASCII.GetBytes("hello from " + AppDomain.CurrentDomain.FriendlyName + "\n");
                        client.GetStream().Write(hello, 0, hello.Length);
                    }

            case "events":
                Events.Log(args[1]);
                return 0;

            case "window":
                string name = Path.GetFileNameWithoutExtension(AppDomain.CurrentDomain.FriendlyName);
                Application.Run(new Form { Text = name + " window", Width = 320, Height = 220, StartPosition = FormStartPosition.Manual, Location = new System.Drawing.Point(40, 40), TopMost = true });
                return 0;

            default:
                return 2;
        }
    }

    static string Try(string host, int port, int timeout)
    {
        try
        {
            IPAddress address = IPAddress.TryParse(host, out var parsed) ? parsed : Array.Find(Dns.GetHostAddresses(host), a => a.AddressFamily == AddressFamily.InterNetwork);
            if (address == null) return "failed no address";
            using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                IAsyncResult pending = socket.BeginConnect(address, port, null, null);
                if (!pending.AsyncWaitHandle.WaitOne(timeout)) return "failed timeout";
                socket.EndConnect(pending);
                return "ok";
            }
        }
        catch (SocketException e) { return e.SocketErrorCode == SocketError.AccessDenied ? "denied" : "failed " + e.SocketErrorCode; }
        catch (Exception e) { return "failed " + e.GetType().Name; }
    }
}

// Subscribes to Windows' own list of blocked connections, as StrongWall's service does.
static class Events
{
    [StructLayout(LayoutKind.Sequential)]
    struct Subscription { public IntPtr Template; public uint Flags; public Guid Session; }

    delegate void Callback(IntPtr context, IntPtr netEvent);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    static extern uint FwpmEngineOpen0(string server, uint authentication, IntPtr identity, IntPtr session, out IntPtr engine);

    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmNetEventSubscribe1(IntPtr engine, ref Subscription subscription, Callback callback, IntPtr context, out IntPtr handle);

    static readonly object Gate = new object();
    static Callback _keep;

    public static void Log(string file)
    {
        var log = new StreamWriter(new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.ReadWrite)) { AutoFlush = true };
        uint error = FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out IntPtr engine);
        _keep = (context, e) =>
        {
            // FWPM_NET_EVENT_HEADER2 on x64: time at 0, flags at 8, size and address of the program's path at 64 and 72.
            string app = "-";
            if ((Marshal.ReadInt32(e, 8) & 0x20) != 0)
                app = Path.GetFileName(Marshal.PtrToStringUni(Marshal.ReadIntPtr(e, 72), Marshal.ReadInt32(e, 64) / 2).TrimEnd('\0'));
            lock (Gate)
                log.WriteLine(DateTime.Now.ToString("HH:mm:ss.fff") + " " + DateTime.FromFileTime(Marshal.ReadInt64(e, 0)).ToString("HH:mm:ss.fff") + " " + app);
        };
        var subscription = new Subscription();
        if (error == 0)
            error = FwpmNetEventSubscribe1(engine, ref subscription, _keep, IntPtr.Zero, out IntPtr _);
        log.WriteLine(DateTime.Now.ToString("HH:mm:ss.fff") + " subscribed: " + error);
        Thread.Sleep(Timeout.Infinite);
    }
}
