using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>
/// Caddy management. The Caddyfile stays the single source of truth and is edited as text (the panel
/// parses it). Every save is validated with `caddy validate`, backed up, reloaded, and rolled back
/// if the reload fails.
/// </summary>
public static partial class Caddy
{
    private const string LogDir = "/var/log/caddy";
    private static string BackupDir => Path.Combine(Paths.StateDir, "caddy-backups");

    public static void Register()
    {
        Registry.Add("caddy.status", async _ => await Status());
        Registry.Add("caddy.config", async _ => await ReadConfig());
        Registry.Add("caddy.validate", async p => await Validate(p.Req("text")));
        Registry.Add("caddy.fmt", async p => await Format(p.Req("text")));
        Registry.Add("caddy.save", async p => await Save(p.Req("text"), p.Str("expectedHash"), p.Bool("reload", true)));
        Registry.Add("caddy.backups", _ => Task.FromResult<object?>(Backups()));
        Registry.Add("caddy.restore", async p =>
        {
            var name = p.Req("name");
            if (!BackupNameRx().IsMatch(name)) throw new DaemonException("Invalid backup name");
            var text = await File.ReadAllTextAsync(Path.Combine(BackupDir, name));
            return await Save(text, null, true);
        });
        Registry.Add("caddy.service", async p =>
        {
            var action = p.Req("action");
            if (action is not ("reload" or "restart" or "start" or "stop")) throw new DaemonException("Unknown action");
            var inst = await Detect();
            if (action == "reload") (await Reload(inst, inst.ConfigPath, force: true)).EnsureOk("reload");
            else (await Cmd.Run("systemctl", [action, inst.Unit], 60_000)).EnsureOk($"systemctl {action} {inst.Unit}");
            return null;
        });
        Registry.Add("caddy.logs", _ => Task.FromResult<object?>(LogFiles()));
        Registry.Add("caddy.logTail", async p => await Tail(LogPath(p.Req("file")), Math.Clamp(p.Int("lines") ?? 500, 1, 20000)));
        Registry.Stream("caddy.log.follow", (tunnel, sid, p) =>
            Task.FromResult(Jobs.Start(tunnel, sid, "tail", ["-n", "0", "-F", LogPath(p.Req("file"))])));
    }

    [GeneratedRegex(@"^Caddyfile\.\d{8}-\d{6}(-\w+)?$")]
    private static partial Regex BackupNameRx();

    public sealed record Instance(int Pid, string Exe, string Unit, string ConfigPath, bool Running);

    /// <summary>
    /// Finds the Caddy that is actually running: its binary (custom builds with plugins like
    /// caddy-l4 often live outside PATH), its systemd unit (not always "caddy.service") and the
    /// --config it was started with. Falls back to the caddy unit and binary on PATH.
    /// </summary>
    public static async Task<Instance> Detect()
    {
        foreach (var dir in Directory.EnumerateDirectories("/proc"))
        {
            if (!int.TryParse(Path.GetFileName(dir), out var pid)) continue;
            string comm;
            try { comm = File.ReadAllText(Path.Combine(dir, "comm")).Trim(); } catch { continue; }
            if (!comm.StartsWith("caddy")) continue;
            string exe;
            try { exe = new FileInfo(Path.Combine(dir, "exe")).LinkTarget ?? ""; } catch { continue; }
            if (exe.EndsWith(" (deleted)")) exe = exe[..^10];
            if (!Path.GetFileName(exe).StartsWith("caddy")) continue;
            string[] argv;
            try { argv = File.ReadAllText(Path.Combine(dir, "cmdline")).Split('\0', StringSplitOptions.RemoveEmptyEntries); } catch { continue; }
            if (!argv.Contains("run") && !argv.Contains("start")) continue; // skip `caddy validate` etc.
            string? cfg = null;
            for (int i = 0; i < argv.Length - 1; i++) if (argv[i] == "--config") cfg = argv[i + 1];
            foreach (var a in argv) if (a.StartsWith("--config=")) cfg = a[9..];
            if (cfg != null && !cfg.StartsWith('/'))
            {
                try { cfg = Path.Combine(new FileInfo(Path.Combine(dir, "cwd")).LinkTarget ?? "/", cfg); } catch { }
            }
            string unit = "";
            try
            {
                foreach (var line in File.ReadLines(Path.Combine(dir, "cgroup")))
                {
                    var seg = line.Split('/').LastOrDefault() ?? "";
                    if (seg.EndsWith(".service")) { unit = seg; break; }
                }
            }
            catch { }
            if (cfg == null && unit != "")
            {
                var r = await Cmd.Run("systemctl", ["show", unit, "-p", "ExecStart", "--value"], 10_000);
                var m = Regex.Match(r.Out, @"--config[ =](\S+)");
                if (m.Success) cfg = m.Groups[1].Value.Trim(';');
            }
            return new Instance(pid, exe, unit == "" ? "caddy.service" : unit, cfg ?? "/etc/caddy/Caddyfile", true);
        }
        var show = await Cmd.Run("systemctl", ["show", "caddy", "-p", "ExecStart", "--value"], 10_000);
        var mm = Regex.Match(show.Out, @"path=(\S+)");
        var cm = Regex.Match(show.Out, @"--config[ =](\S+)");
        var exePath = mm.Success && File.Exists(mm.Groups[1].Value) ? mm.Groups[1].Value : Cmd.Which("caddy") ?? "caddy";
        return new Instance(0, exePath, "caddy.service", cm.Success ? cm.Groups[1].Value.Trim(';') : "/etc/caddy/Caddyfile", false);
    }

    /// <summary>Reloads the running Caddy (used after certificate deploys). No-op when Caddy isn't running.</summary>
    public static async Task ReloadRunning()
    {
        var inst = await Detect();
        if (!inst.Running) return;
        (await Reload(inst, inst.ConfigPath, force: true)).EnsureOk("caddy reload");
    }

    public static async Task<string> ConfigPath() => (await Detect()).ConfigPath;

    /// <summary>
    /// Reloads Caddy. With force, the admin API is tried first with --force: reloading an unchanged
    /// Caddyfile is otherwise a no-op, and renewed certificate files would not be re-read.
    /// </summary>
    private static async Task<CmdResult> Reload(Instance inst, string configPath, bool force = false)
    {
        if (force)
        {
            var forced = await Cmd.Run(inst.Exe, ["reload", "--config", configPath, "--adapter", "caddyfile", "--force"], 90_000);
            if (forced.Ok) return forced;
        }
        var r = await Cmd.Run("systemctl", ["reload", inst.Unit], 90_000);
        if (r.Ok) return r;
        var api = await Cmd.Run(inst.Exe, ["reload", "--config", configPath, "--adapter", "caddyfile", "--force"], 90_000);
        return api.Ok ? api : new CmdResult(api.Code, api.Out, r.Err + "\n" + api.Err);
    }

    private static string Hash(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..32].ToLowerInvariant();

    private static async Task<object?> Status()
    {
        var inst = await Detect();
        var o = new JsonObject { ["installed"] = inst.Running || File.Exists(inst.Exe) || Cmd.Has("caddy") };
        if (!o["installed"]!.GetValue<bool>()) return o;
        var unitState = (await Cmd.Run("systemctl", ["is-active", inst.Unit], 10_000)).Out.Trim();
        o["active"] = inst.Running ? "active" : unitState;
        o["running"] = inst.Running;
        o["pid"] = inst.Pid;
        o["unit"] = inst.Unit;
        o["unitState"] = unitState;
        o["enabled"] = (await Cmd.Run("systemctl", ["is-enabled", inst.Unit], 10_000)).Out.Trim();
        o["binary"] = inst.Exe;
        o["version"] = (await Cmd.Run(inst.Exe, ["version"], 10_000)).Out.Trim();
        o["configPath"] = inst.ConfigPath;
        var mods = await Cmd.Run(inst.Exe, ["list-modules"], 15_000);
        o["layer4"] = mods.Out.Contains("layer4");
        return o;
    }

    private static async Task<object?> ReadConfig()
    {
        var path = await ConfigPath();
        if (!File.Exists(path)) throw new DaemonException($"{path} not found");
        var text = await File.ReadAllTextAsync(path);
        return new JsonObject { ["path"] = path, ["text"] = text, ["hash"] = Hash(text), ["mtime"] = new DateTimeOffset(File.GetLastWriteTimeUtc(path)).ToUnixTimeMilliseconds() };
    }

    /// <summary>Writes to a temp file next to the real one so relative imports resolve the same way.</summary>
    private static async Task<(bool ok, string output)> ValidateText(string text)
    {
        var inst = await Detect();
        var path = inst.ConfigPath;
        var tmp = Path.Combine(Path.GetDirectoryName(path)!, $".Caddyfile.cc-validate-{Guid.NewGuid():N}");
        try
        {
            await File.WriteAllTextAsync(tmp, text);
            var r = await Cmd.Run(inst.Exe, ["validate", "--config", tmp, "--adapter", "caddyfile"], 60_000);
            var output = (r.Err + r.Out).Replace(tmp, Path.GetFileName(path));
            return (r.Ok, output.Trim());
        }
        finally { try { File.Delete(tmp); } catch { } }
    }

    private static async Task<object?> Validate(string text)
    {
        if (text.Length > 2_000_000) throw new DaemonException("Config too large");
        var (ok, output) = await ValidateText(text);
        return new JsonObject { ["ok"] = ok, ["output"] = Tidy(output) };
    }

    private static async Task<object?> Format(string text)
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"cc-caddyfmt-{Guid.NewGuid():N}");
        try
        {
            await File.WriteAllTextAsync(tmp, text);
            var r = await Cmd.Run((await Detect()).Exe, ["fmt", tmp], 20_000);
            r.EnsureOk("caddy fmt");
            return r.Out;
        }
        finally { try { File.Delete(tmp); } catch { } }
    }

    private static string Tidy(string output)
    {
        // Keep the useful lines; caddy validate prints a lot of info-level JSON.
        var lines = output.Split('\n').Where(l => !l.Contains("\"level\":\"info\"") && !l.Contains("\"level\":\"debug\"")).ToList();
        var s = string.Join('\n', lines).Trim();
        return s.Length > 6000 ? s[..6000] : s;
    }

    private static async Task<object?> Save(string text, string? expectedHash, bool reload)
    {
        if (text.Length > 2_000_000) throw new DaemonException("Config too large");
        var inst = await Detect();
        var path = inst.ConfigPath;
        var current = File.Exists(path) ? await File.ReadAllTextAsync(path) : "";
        if (!string.IsNullOrEmpty(expectedHash) && Hash(current) != expectedHash)
            throw new DaemonException("The Caddyfile changed on the server since you opened it. Reload it and apply your change again.");

        var (ok, output) = await ValidateText(text);
        if (!ok) throw new DaemonException("caddy validate failed:\n" + Tidy(output));

        Paths.EnsurePrivateDir(BackupDir);
        var backup = Path.Combine(BackupDir, $"Caddyfile.{DateTime.Now:yyyyMMdd-HHmmss}");
        await File.WriteAllTextAsync(backup, current);
        foreach (var old in Directory.GetFiles(BackupDir, "Caddyfile.*").OrderByDescending(f => f).Skip(30)) File.Delete(old);

        await WriteKeepingOwner(path, text);
        string reloadOutput = "";
        if (reload)
        {
            var r = await Reload(inst, path);
            if (!r.Ok)
            {
                // Roll back so a bad reload never leaves the server without a working config.
                await WriteKeepingOwner(path, current);
                await Reload(inst, path);
                var journal = await Cmd.Run("journalctl", ["-u", inst.Unit, "-n", "15", "--no-pager", "-o", "cat"], 10_000);
                throw new DaemonException("Reload failed, the previous config was restored:\n" + Tidy(r.Err + "\n" + journal.Out));
            }
            reloadOutput = r.Out.Trim();
        }
        return new JsonObject { ["hash"] = Hash(text), ["backup"] = Path.GetFileName(backup), ["validate"] = Tidy(output), ["reload"] = reloadOutput };
    }

    private static async Task WriteKeepingOwner(string path, string text)
    {
        var tmp = path + ".cc-tmp";
        await File.WriteAllTextAsync(tmp, text);
        if (File.Exists(path))
        {
            try { File.SetUnixFileMode(tmp, File.GetUnixFileMode(path)); } catch { }
            await Cmd.Run("chown", "--reference=" + path, tmp);
        }
        File.Move(tmp, path, overwrite: true);
    }

    private static JsonArray Backups()
    {
        var arr = new JsonArray();
        if (!Directory.Exists(BackupDir)) return arr;
        foreach (var f in Directory.GetFiles(BackupDir, "Caddyfile.*").OrderByDescending(f => f))
        {
            var fi = new FileInfo(f);
            arr.Add(new JsonObject { ["name"] = fi.Name, ["size"] = fi.Length, ["mtime"] = new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeMilliseconds() });
        }
        return arr;
    }

    /// <summary>Only plain file names inside /var/log/caddy are accepted.</summary>
    private static string LogPath(string file)
    {
        if (string.IsNullOrEmpty(file) || file.Contains('/') || file.Contains('\0') || file.StartsWith('.'))
            throw new DaemonException("Only files in /var/log/caddy can be read here");
        var full = Path.Combine(LogDir, file);
        if (!File.Exists(full)) throw new DaemonException($"{full} not found");
        return full;
    }

    private static JsonArray LogFiles()
    {
        var arr = new JsonArray();
        if (!Directory.Exists(LogDir)) return arr;
        foreach (var f in Directory.GetFiles(LogDir).OrderBy(f => f))
        {
            var fi = new FileInfo(f);
            arr.Add(new JsonObject { ["name"] = fi.Name, ["size"] = fi.Length, ["mtime"] = new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeMilliseconds() });
        }
        return arr;
    }

    /// <summary>Last N lines, reading only the end of the file.</summary>
    private static async Task<object?> Tail(string path, int lines)
    {
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        long size = fs.Length;
        int chunk = 64 * 1024;
        var buf = new List<byte>();
        long pos = size;
        int found = 0;
        while (pos > 0 && found <= lines && buf.Count < 32 * 1024 * 1024)
        {
            int n = (int)Math.Min(chunk, pos);
            pos -= n;
            var b = new byte[n];
            fs.Position = pos;
            await fs.ReadExactlyAsync(b);
            found += b.Count(x => x == (byte)'\n');
            buf.InsertRange(0, b);
        }
        var text = Encoding.UTF8.GetString(buf.ToArray());
        var all = text.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        return new JsonObject { ["size"] = size, ["lines"] = new JsonArray(all.Skip(Math.Max(0, all.Length - lines)).Select(l => (JsonNode?)l).ToArray()) };
    }
}
