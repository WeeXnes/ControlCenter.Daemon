using System.Diagnostics;
using System.Text;
using System.Text.Json;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>Interactive shells over the tunnel, replacing SSH key provisioning.</summary>
public static class Terminal
{
    public static void Register()
    {
        Registry.Stream("pty", (tunnel, sid, p) =>
        {
            string? user = p.Str("user");
            var argv = new List<string>();
            if (!string.IsNullOrEmpty(user) && user != Environment.UserName)
            {
                Guard.User(user);
                var runuser = Cmd.Which("runuser") ?? Cmd.Which("su") ?? throw new DaemonException("runuser is required to open a shell as another user");
                argv.AddRange(Path.GetFileName(runuser) == "runuser" ? [runuser, "-l", user] : [runuser, "-l", user]);
            }
            else
            {
                argv.Add(LoginShell());
                argv.Add("-l");
            }
            var env = new Dictionary<string, string> { ["HOME"] = HomeOf(Environment.UserName) };
            var pty = Pty.Start(argv, p.Int("cols") ?? 80, p.Int("rows") ?? 24, env, HomeOf(user ?? Environment.UserName));
            return Task.FromResult<IStreamHandler>(Attach(tunnel, sid, pty));
        });

        Registry.Stream("exec", (tunnel, sid, p) =>
        {
            // Container shells: docker/podman exec -it <id> <shell>
            string engine = p.Str("engine") == "podman" ? "podman" : "docker";
            string id = Guard.Name(p.Req("container"), "container");
            string shell = p.Str("shell") ?? "/bin/sh";
            if (shell is not ("/bin/sh" or "/bin/bash" or "/bin/ash" or "/bin/zsh")) throw new DaemonException("Unsupported shell");
            var exe = Cmd.Which(engine) ?? throw new DaemonException($"{engine} is not installed");
            var pty = Pty.Start([exe, "exec", "-it", id, shell], p.Int("cols") ?? 80, p.Int("rows") ?? 24);
            return Task.FromResult<IStreamHandler>(Attach(tunnel, sid, pty));
        });
    }

    private static string LoginShell()
    {
        try
        {
            foreach (var line in File.ReadLines("/etc/passwd"))
            {
                var f = line.Split(':');
                if (f.Length >= 7 && f[0] == Environment.UserName && File.Exists(f[6]) && !f[6].EndsWith("nologin") && !f[6].EndsWith("false")) return f[6];
            }
        }
        catch { }
        return File.Exists("/bin/bash") ? "/bin/bash" : "/bin/sh";
    }

    private static string HomeOf(string user)
    {
        try
        {
            foreach (var line in File.ReadLines("/etc/passwd"))
            {
                var f = line.Split(':');
                if (f.Length >= 6 && f[0] == user && Directory.Exists(f[5])) return f[5];
            }
        }
        catch { }
        return "/";
    }

    private sealed class PtyHandler(Tunnel tunnel, uint sid, Pty pty) : IStreamHandler
    {
        public Task OnData(ReadOnlyMemory<byte> data)
        {
            pty.Write(data.Span);
            return Task.CompletedTask;
        }

        public void OnControl(string type, JsonElement msg)
        {
            if (type == "resize") pty.Resize(msg.Int("cols") ?? 80, msg.Int("rows") ?? 24);
        }

        public void Close() => pty.Dispose();
    }

    public static IStreamHandler Attach(Tunnel tunnel, uint sid, Pty pty)
    {
        // Output is coalesced for a few ms so a burst (e.g. `cat` of a big file) becomes few frames.
        var pending = new MemoryStream();
        var gate = new object();
        var signal = new SemaphoreSlim(0);
        bool exited = false; int exitCode = 0;

        pty.Output += (buf, n) =>
        {
            lock (gate) pending.Write(buf, 0, n);
            signal.Release();
        };
        pty.Exited += code => { exitCode = code; exited = true; signal.Release(); };

        _ = Task.Run(async () =>
        {
            try
            {
                while (tunnel.IsOpen)
                {
                    await signal.WaitAsync(tunnel.Token);
                    await Task.Delay(4);
                    byte[] chunk;
                    lock (gate) { chunk = pending.ToArray(); pending.SetLength(0); }
                    if (chunk.Length > 0) await tunnel.SendBinary(sid, chunk);
                    if (exited)
                    {
                        lock (gate) { chunk = pending.ToArray(); pending.SetLength(0); }
                        if (chunk.Length > 0) await tunnel.SendBinary(sid, chunk);
                        await tunnel.CloseStream(sid, null, exitCode);
                        pty.Dispose();
                        return;
                    }
                }
            }
            catch { pty.Dispose(); }
        });
        pty.BeginRead();
        return new PtyHandler(tunnel, sid, pty);
    }
}

/// <summary>Long-running commands (package updates, pulls) whose output is streamed line by line.</summary>
public static class Jobs
{
    public sealed class JobHandler(Process proc) : IStreamHandler
    {
        public Task OnData(ReadOnlyMemory<byte> data) => Task.CompletedTask;
        public void Close()
        {
            try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
        }
    }

    public static IStreamHandler Start(Tunnel tunnel, uint sid, string file, IEnumerable<string> args, IDictionary<string, string>? env = null)
    {
        var exe = Cmd.Which(file) ?? (File.Exists(file) ? file : throw new DaemonException($"{file} is not installed"));
        var psi = new ProcessStartInfo(exe)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        psi.Environment["LC_ALL"] = "C.UTF-8";
        psi.Environment["DEBIAN_FRONTEND"] = "noninteractive";
        if (env != null) foreach (var kv in env) psi.Environment[kv.Key] = kv.Value;
        var proc = Process.Start(psi) ?? throw new DaemonException("Could not start job");
        proc.StandardInput.Close();

        async Task Pump(StreamReader r)
        {
            var buf = new char[4096];
            int n;
            while ((n = await r.ReadAsync(buf, 0, buf.Length)) > 0)
            {
                var bytes = Encoding.UTF8.GetBytes(buf, 0, n);
                try { await tunnel.SendBinary(sid, bytes); } catch { return; }
            }
        }

        _ = Task.Run(async () =>
        {
            await Task.WhenAll(Pump(proc.StandardOutput), Pump(proc.StandardError));
            await proc.WaitForExitAsync();
            try { await tunnel.CloseStream(sid, proc.ExitCode == 0 ? null : $"Exited with code {proc.ExitCode}", proc.ExitCode); } catch { }
            proc.Dispose();
        });
        return new JobHandler(proc);
    }
}
