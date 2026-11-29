using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace ControlCenter.Daemon.Util;

public sealed record CmdResult(int Code, string Out, string Err)
{
    public bool Ok => Code == 0;

    public CmdResult EnsureOk(string what)
    {
        if (!Ok)
        {
            string msg = (Err.Trim().Length > 0 ? Err.Trim() : Out.Trim());
            if (msg.Length > 600) msg = msg[..600];
            throw new DaemonException($"{what} failed (exit {Code}): {msg}");
        }
        return this;
    }
}

/// <summary>An error whose message is safe to show in the panel.</summary>
public sealed class DaemonException(string message) : Exception(message);

/// <summary>
/// Runs external programs without a shell. Every argument goes through ArgumentList, so
/// nothing a caller passes is ever interpreted by /bin/sh.
/// </summary>
public static class Cmd
{
    private const int MaxOutput = 8 * 1024 * 1024;
    // Found paths are cached; misses expire after 30 s so newly installed tools
    // (e.g. libvirt) are picked up without restarting the daemon.
    private static readonly Dictionary<string, (string? path, long at)> WhichCache = new();

    public static string? Which(string name)
    {
        lock (WhichCache)
        {
            if (WhichCache.TryGetValue(name, out var cached) && (cached.path != null || Environment.TickCount64 - cached.at < 30_000))
                return cached.path;
            string? found = null;
            var path = Environment.GetEnvironmentVariable("PATH") ?? "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
            foreach (var dir in path.Split(':').Concat(["/usr/sbin", "/usr/bin", "/sbin", "/bin"]))
            {
                if (string.IsNullOrEmpty(dir)) continue;
                var candidate = Path.Combine(dir, name);
                if (File.Exists(candidate)) { found = candidate; break; }
            }
            WhichCache[name] = (found, Environment.TickCount64);
            return found;
        }
    }

    public static bool Has(string name) => Which(name) != null;

    public static async Task<CmdResult> Run(string file, IEnumerable<string> args, int timeoutMs = 30_000, string? stdin = null, IDictionary<string, string>? env = null, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo(file)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdin != null,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        psi.Environment["LC_ALL"] = "C.UTF-8";
        psi.Environment["LANG"] = "C.UTF-8";
        psi.Environment["SYSTEMD_COLORS"] = "0";
        psi.Environment["SYSTEMD_PAGER"] = "";
        if (env != null) foreach (var kv in env) psi.Environment[kv.Key] = kv.Value;

        using var proc = new Process { StartInfo = psi };
        try { proc.Start(); }
        catch (Exception ex) { throw new DaemonException($"Could not start {Path.GetFileName(file)}: {ex.Message}"); }

        var outSb = new StringBuilder();
        var errSb = new StringBuilder();
        var outTask = Pump(proc.StandardOutput, outSb);
        var errTask = Pump(proc.StandardError, errSb);

        if (stdin != null)
        {
            try
            {
                await proc.StandardInput.WriteAsync(stdin);
                proc.StandardInput.Close();
            }
            catch { }
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(timeoutMs);
        try
        {
            await proc.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            throw new DaemonException($"{Path.GetFileName(file)} timed out after {timeoutMs / 1000}s");
        }
        await Task.WhenAll(outTask, errTask);
        return new CmdResult(proc.ExitCode, outSb.ToString(), errSb.ToString());
    }

    public static Task<CmdResult> Run(string file, params string[] args) => Run(file, (IEnumerable<string>)args);

    private static async Task Pump(StreamReader reader, StringBuilder sb)
    {
        var buf = new char[8192];
        int n;
        while ((n = await reader.ReadAsync(buf, 0, buf.Length)) > 0)
        {
            if (sb.Length < MaxOutput) sb.Append(buf, 0, Math.Min(n, MaxOutput - sb.Length));
        }
    }
}

/// <summary>Argument validators. Names that start with '-' are refused so they can't become options.</summary>
public static partial class Guard
{
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._+\-@:]{0,127}$")]
    private static partial Regex NameRx();

    [GeneratedRegex(@"^[a-z_][a-z0-9_\-]{0,31}\$?$")]
    private static partial Regex UserRx();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._@:\\\-]{0,254}$")]
    private static partial Regex UnitRx();

    public static string Name(string? v, string what = "name")
    {
        if (string.IsNullOrWhiteSpace(v) || !NameRx().IsMatch(v)) throw new DaemonException($"Invalid {what}: '{v}'");
        return v;
    }

    public static string User(string? v)
    {
        if (string.IsNullOrWhiteSpace(v) || !UserRx().IsMatch(v)) throw new DaemonException($"Invalid user name: '{v}'");
        return v;
    }

    public static string Unit(string? v)
    {
        if (string.IsNullOrWhiteSpace(v) || !UnitRx().IsMatch(v)) throw new DaemonException($"Invalid unit name: '{v}'");
        return v;
    }

    public static string AbsPath(string? v, string what = "path")
    {
        if (string.IsNullOrWhiteSpace(v) || !v.StartsWith('/') || v.Contains('\0') || v.Split('/').Contains(".."))
            throw new DaemonException($"Invalid {what}: '{v}'");
        return v;
    }

    public static string Uuid(string? v)
    {
        if (string.IsNullOrWhiteSpace(v) || !Guid.TryParse(v, out _)) throw new DaemonException($"Invalid UUID: '{v}'");
        return v.ToLowerInvariant();
    }

    public static string NoDash(string? v, string what)
    {
        if (string.IsNullOrWhiteSpace(v) || v.StartsWith('-') || v.Contains('\0') || v.Contains('\n'))
            throw new DaemonException($"Invalid {what}: '{v}'");
        return v;
    }
}
