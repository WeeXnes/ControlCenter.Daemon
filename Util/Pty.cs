using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace ControlCenter.Daemon.Util;

/// <summary>
/// A pseudo terminal backed by libc. The child is started through `setsid -c` so it gets the
/// pty as its controlling terminal; job control, Ctrl+C and full-screen programs all work.
/// </summary>
public sealed class Pty : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    private struct WinSize { public ushort Rows, Cols, X, Y; }

    [DllImport("libc", SetLastError = true)] private static extern int posix_openpt(int flags);
    [DllImport("libc", SetLastError = true)] private static extern int grantpt(int fd);
    [DllImport("libc", SetLastError = true)] private static extern int unlockpt(int fd);
    [DllImport("libc", SetLastError = true)] private static extern int ptsname_r(int fd, byte[] buf, nint len);
    [DllImport("libc", SetLastError = true)] private static extern int ioctl(int fd, nuint request, ref WinSize ws);
    [DllImport("libc", SetLastError = true)] private static extern nint read(int fd, byte[] buf, nint count);
    [DllImport("libc", SetLastError = true)] private static extern nint write(int fd, byte[] buf, nint count);
    [DllImport("libc", SetLastError = true)] private static extern int close(int fd);
    [DllImport("libc", SetLastError = true)] private static extern int kill(int pid, int sig);

    private const int O_RDWR = 0x2, O_NOCTTY = 0x100, O_CLOEXEC = 0x80000;
    private const nuint TIOCSWINSZ = 0x5414;
    private const int SIGHUP = 1, SIGKILL = 9;

    private int _fd = -1;
    private readonly Process _proc;
    private readonly object _writeLock = new();
    private int _disposed;

    public int Pid => _proc.Id;
    public event Action<byte[], int>? Output;
    public event Action<int>? Exited;

    private Pty(int fd, Process proc)
    {
        _fd = fd;
        _proc = proc;
    }

    public static Pty Start(IReadOnlyList<string> argv, int cols, int rows, IDictionary<string, string>? env = null, string? cwd = null)
    {
        if (argv.Count == 0) throw new DaemonException("Empty command");
        if (!OperatingSystem.IsLinux()) throw new DaemonException("Terminals are only supported on Linux");
        var setsid = Cmd.Which("setsid") ?? throw new DaemonException("setsid (util-linux) is required for terminals");

        int fd = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (fd < 0) throw new DaemonException($"posix_openpt failed ({Marshal.GetLastWin32Error()})");
        if (grantpt(fd) != 0 || unlockpt(fd) != 0)
        {
            close(fd);
            throw new DaemonException("Could not unlock pty");
        }
        var nameBuf = new byte[128];
        if (ptsname_r(fd, nameBuf, nameBuf.Length) != 0)
        {
            close(fd);
            throw new DaemonException("ptsname failed");
        }
        string ptsPath = Encoding.ASCII.GetString(nameBuf, 0, Array.IndexOf(nameBuf, (byte)0));

        var ws = new WinSize { Cols = (ushort)Math.Clamp(cols, 10, 1000), Rows = (ushort)Math.Clamp(rows, 4, 500) };
        ioctl(fd, TIOCSWINSZ, ref ws);

        // sh opens the slave as fd 0/1/2, then execs setsid which makes it the controlling tty.
        var psi = new ProcessStartInfo("/bin/sh")
        {
            UseShellExecute = false,
            RedirectStandardInput = false,
            RedirectStandardOutput = false,
            RedirectStandardError = false,
            WorkingDirectory = cwd ?? "/",
        };
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("exec \"$CC_SETSID\" -c \"$@\" <>\"$CC_PTS\" >&0 2>&0");
        psi.ArgumentList.Add("cc-pty");
        foreach (var a in argv) psi.ArgumentList.Add(a);
        psi.Environment["CC_PTS"] = ptsPath;
        psi.Environment["CC_SETSID"] = setsid;
        psi.Environment["TERM"] = "xterm-256color";
        psi.Environment["COLORTERM"] = "truecolor";
        psi.Environment["LANG"] = Environment.GetEnvironmentVariable("LANG") ?? "C.UTF-8";
        if (env != null) foreach (var kv in env) psi.Environment[kv.Key] = kv.Value;

        Process proc;
        try { proc = Process.Start(psi)!; }
        catch (Exception ex)
        {
            close(fd);
            throw new DaemonException($"Could not start terminal: {ex.Message}");
        }
        proc.EnableRaisingEvents = true;
        var pty = new Pty(fd, proc);
        proc.Exited += (_, _) =>
        {
            int code = 0;
            try { code = proc.ExitCode; } catch { }
            // Give the reader a moment to flush the final output.
            Task.Delay(150).ContinueWith(_ => pty.Exited?.Invoke(code));
        };
        return pty;
    }

    public void BeginRead()
    {
        var t = new Thread(() =>
        {
            var buf = new byte[16384];
            while (Volatile.Read(ref _disposed) == 0)
            {
                nint n = read(_fd, buf, buf.Length);
                if (n <= 0)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (n < 0 && err == 4) continue; // EINTR
                    break; // EIO when the child side closes
                }
                try { Output?.Invoke(buf, (int)n); } catch { }
            }
        })
        { IsBackground = true, Name = "pty-reader" };
        t.Start();
    }

    public void Write(ReadOnlySpan<byte> data)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        var arr = data.ToArray();
        lock (_writeLock)
        {
            int off = 0;
            while (off < arr.Length)
            {
                var chunk = off == 0 ? arr : arr[off..];
                nint n = write(_fd, chunk, chunk.Length);
                if (n <= 0)
                {
                    if (Marshal.GetLastWin32Error() == 4) continue;
                    return;
                }
                off += (int)n;
            }
        }
    }

    public void Resize(int cols, int rows)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        var ws = new WinSize { Cols = (ushort)Math.Clamp(cols, 10, 1000), Rows = (ushort)Math.Clamp(rows, 4, 500) };
        ioctl(_fd, TIOCSWINSZ, ref ws);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try
        {
            if (!_proc.HasExited)
            {
                kill(-_proc.Id, SIGHUP);
                kill(_proc.Id, SIGHUP);
                var pid = _proc.Id;
                Task.Delay(2000).ContinueWith(_ =>
                {
                    try { if (!_proc.HasExited) { kill(-pid, SIGKILL); kill(pid, SIGKILL); } } catch { }
                });
            }
        }
        catch { }
        int fd = Interlocked.Exchange(ref _fd, -1);
        if (fd >= 0) close(fd);
    }
}
