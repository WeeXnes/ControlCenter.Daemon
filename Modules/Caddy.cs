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
            (await Cmd.Run("systemctl", [action, "caddy"], 60_000)).EnsureOk($"systemctl {action} caddy");
            return null;
        });
        Registry.Add("caddy.logs", _ => Task.FromResult<object?>(LogFiles()));
        Registry.Add("caddy.logTail", async p => await Tail(LogPath(p.Req("file")), Math.Clamp(p.Int("lines") ?? 500, 1, 20000)));
        Registry.Stream("caddy.log.follow", (tunnel, sid, p) =>
            Task.FromResult(Jobs.Start(tunnel, sid, "tail", ["-n", "0", "-F", LogPath(p.Req("file"))])));
    }

    [GeneratedRegex(@"^Caddyfile\.\d{8}-\d{6}(-\w+)?$")]
    private static partial Regex BackupNameRx();

    /// <summary>The config path from the caddy unit's ExecStart (--config), default /etc/caddy/Caddyfile.</summary>
    public static async Task<string> ConfigPath()
    {
        var r = await Cmd.Run("systemctl", ["show", "caddy", "-p", "ExecStart", "--value"], 10_000);
        var m = Regex.Match(r.Out, @"--config\s+(\S+)");
        return m.Success ? m.Groups[1].Value.Trim(';') : "/etc/caddy/Caddyfile";
    }

    private static string Hash(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..32].ToLowerInvariant();

    private static async Task<object?> Status()
    {
        var o = new JsonObject { ["installed"] = Cmd.Has("caddy") };
        if (!Cmd.Has("caddy")) return o;
        o["version"] = (await Cmd.Run("caddy", ["version"], 10_000)).Out.Trim();
        o["active"] = (await Cmd.Run("systemctl", ["is-active", "caddy"], 10_000)).Out.Trim();
        o["enabled"] = (await Cmd.Run("systemctl", ["is-enabled", "caddy"], 10_000)).Out.Trim();
        o["configPath"] = await ConfigPath();
        var mods = await Cmd.Run("caddy", ["list-modules"], 15_000);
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
        var path = await ConfigPath();
        var tmp = Path.Combine(Path.GetDirectoryName(path)!, $".Caddyfile.cc-validate-{Guid.NewGuid():N}");
        try
        {
            await File.WriteAllTextAsync(tmp, text);
            var r = await Cmd.Run("caddy", ["validate", "--config", tmp, "--adapter", "caddyfile"], 60_000);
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
            var r = await Cmd.Run("caddy", ["fmt", tmp], 20_000);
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
        var path = await ConfigPath();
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
            var r = await Cmd.Run("systemctl", ["reload", "caddy"], 90_000);
            if (!r.Ok)
            {
                // Roll back so a bad reload never leaves the server without a working config.
                await WriteKeepingOwner(path, current);
                await Cmd.Run("systemctl", ["reload", "caddy"], 90_000);
                var journal = await Cmd.Run("journalctl", ["-u", "caddy", "-n", "15", "--no-pager", "-o", "cat"], 10_000);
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
