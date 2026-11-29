using System.Text.Json;
using System.Text.Json.Nodes;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>Local user accounts, groups and SSH authorized keys.</summary>
public static class Accounts
{
    public static void Register()
    {
        Registry.Add("users.list", async _ => await List());
        Registry.Add("users.create", async p =>
        {
            var user = Guard.User(p.Req("name"));
            var args = new List<string> { "-m", "-s", Shell(p.Str("shell")) };
            if (p.Str("fullName") is { Length: > 0 } gecos) { args.Add("-c"); args.Add(Gecos(gecos)); }
            var groups = p.Strs("groups").Select(Guard.User).ToList();
            if (groups.Count > 0) { args.Add("-G"); args.Add(string.Join(",", groups)); }
            args.Add(user);
            (await Cmd.Run("useradd", args)).EnsureOk("useradd");
            if (p.Str("password") is { Length: > 0 } pw) await SetPassword(user, pw);
            return null;
        });
        Registry.Add("users.delete", async p =>
        {
            var user = Guard.User(p.Req("name"));
            if (user == "root") throw new DaemonException("Refusing to delete root");
            var args = new List<string>();
            if (p.Bool("removeHome")) args.Add("-r");
            args.Add(user);
            (await Cmd.Run("userdel", args)).EnsureOk("userdel");
            return null;
        });
        Registry.Add("users.update", async p =>
        {
            var user = Guard.User(p.Req("name"));
            if (p.Str("password") is { Length: > 0 } pw) await SetPassword(user, pw);
            if (p.ValueKind == JsonValueKind.Object && p.TryGetProperty("locked", out _))
                (await Cmd.Run("usermod", p.Bool("locked") ? "-L" : "-U", user)).EnsureOk("usermod");
            if (p.Str("shell") is { Length: > 0 } sh) (await Cmd.Run("usermod", "-s", Shell(sh), user)).EnsureOk("usermod");
            if (p.Str("fullName") is string gecos) (await Cmd.Run("usermod", "-c", Gecos(gecos), user)).EnsureOk("usermod");
            if (p.ValueKind == JsonValueKind.Object && p.TryGetProperty("groups", out _))
            {
                var groups = p.Strs("groups").Select(Guard.User).ToList();
                (await Cmd.Run("usermod", "-G", string.Join(",", groups), user)).EnsureOk("usermod");
            }
            if (p.Bool("expirePassword")) (await Cmd.Run("passwd", "-e", user)).EnsureOk("passwd -e");
            return null;
        });
        Registry.Add("users.keys", async p => await Task.FromResult<object?>(ReadKeys(Guard.User(p.Req("name")))));
        Registry.Add("users.keys.add", async p =>
        {
            var user = Guard.User(p.Req("name"));
            var key = p.Req("key").Trim();
            if (key.Contains('\n') || !System.Text.RegularExpressions.Regex.IsMatch(key, @"^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) [A-Za-z0-9+/=]+( .*)?$"))
                throw new DaemonException("That doesn't look like an SSH public key");
            await WriteKeys(user, ReadKeyLines(user).Append(key).Distinct().ToList());
            return null;
        });
        Registry.Add("users.keys.remove", async p =>
        {
            var user = Guard.User(p.Req("name"));
            var fp = p.Req("key").Trim();
            await WriteKeys(user, ReadKeyLines(user).Where(k => k.Trim() != fp).ToList());
            return null;
        });
        Registry.Add("users.sessions", async _ =>
        {
            var r = await Cmd.Run("loginctl", ["list-sessions", "-o", "json", "--no-pager"], 10_000);
            try { return JsonNode.Parse(r.Out); } catch { return new JsonArray(); }
        });
    }

    private static string Shell(string? sh)
    {
        sh ??= File.Exists("/bin/bash") ? "/bin/bash" : "/bin/sh";
        var allowed = Telemetry.ReadTrim("/etc/shells").Split('\n').Select(x => x.Trim()).Where(x => x.StartsWith('/')).ToHashSet();
        allowed.UnionWith(["/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin", "/bin/false"]);
        if (!allowed.Contains(sh)) throw new DaemonException($"{sh} is not listed in /etc/shells");
        return sh;
    }

    private static string Gecos(string s)
    {
        if (s.Contains(':') || s.Contains('\n') || s.Length > 200) throw new DaemonException("Invalid full name");
        return s;
    }

    private static async Task SetPassword(string user, string pw)
    {
        if (pw.Contains('\n') || pw.Contains(':') || pw.Length > 512) throw new DaemonException("Password contains unsupported characters");
        // The password goes over stdin, never onto a command line where `ps` could see it.
        (await Cmd.Run("chpasswd", Array.Empty<string>(), stdin: $"{user}:{pw}\n")).EnsureOk("chpasswd");
    }

    private static async Task<object?> List()
    {
        var shadow = new Dictionary<string, (bool locked, string lastChange)>();
        try
        {
            foreach (var line in File.ReadLines("/etc/shadow"))
            {
                var f = line.Split(':');
                if (f.Length > 2) shadow[f[0]] = (f[1].StartsWith('!') || f[1].StartsWith('*'), f[2]);
            }
        }
        catch { }
        var groups = new Dictionary<string, List<string>>();
        var groupList = new JsonArray();
        var primaryGroup = new Dictionary<string, string>();
        try
        {
            foreach (var line in File.ReadLines("/etc/group"))
            {
                var f = line.Split(':');
                if (f.Length < 4) continue;
                primaryGroup[f[2]] = f[0];
                var members = f[3].Split(',', StringSplitOptions.RemoveEmptyEntries).ToList();
                groupList.Add(new JsonObject { ["name"] = f[0], ["gid"] = int.TryParse(f[2], out var g) ? g : -1, ["members"] = new JsonArray(members.Select(m => (JsonNode?)m).ToArray()) });
                foreach (var m in members)
                {
                    if (!groups.TryGetValue(m, out var l)) groups[m] = l = new List<string>();
                    l.Add(f[0]);
                }
            }
        }
        catch { }
        var lastLogins = new Dictionary<string, string>();
        if (Cmd.Has("lastlog2") || Cmd.Has("lastlog"))
        {
            var r = await Cmd.Run(Cmd.Has("lastlog2") ? "lastlog2" : "lastlog", Array.Empty<string>(), 10_000);
            foreach (var line in r.Out.Split('\n').Skip(1))
            {
                var name = line.Split(' ', 2)[0];
                if (name.Length > 0 && !line.Contains("Never logged in") && !line.Contains("**Never")) lastLogins[name] = line[name.Length..].Trim();
            }
        }
        var users = new JsonArray();
        foreach (var line in File.ReadLines("/etc/passwd"))
        {
            var f = line.Split(':');
            if (f.Length < 7) continue;
            int uid = int.TryParse(f[2], out var u) ? u : -1;
            shadow.TryGetValue(f[0], out var sh);
            users.Add(new JsonObject
            {
                ["name"] = f[0],
                ["uid"] = uid,
                ["gid"] = int.TryParse(f[3], out var gid) ? gid : -1,
                ["primaryGroup"] = primaryGroup.GetValueOrDefault(f[3]),
                ["fullName"] = f[4].Split(',')[0],
                ["home"] = f[5],
                ["shell"] = f[6],
                ["system"] = uid is > 0 and < 1000 || uid == 65534,
                ["locked"] = sh.locked,
                ["canLogin"] = !f[6].EndsWith("nologin") && !f[6].EndsWith("false"),
                ["groups"] = new JsonArray((groups.GetValueOrDefault(f[0]) ?? []).Select(g => (JsonNode?)g).ToArray()),
                ["lastLogin"] = lastLogins.GetValueOrDefault(f[0]),
                ["keyCount"] = uid == 0 || uid >= 1000 ? ReadKeyLines(f[0]).Count : 0,
            });
        }
        return new JsonObject { ["users"] = users, ["groups"] = groupList, ["shells"] = new JsonArray(Telemetry.ReadTrim("/etc/shells").Split('\n').Where(s => s.StartsWith('/')).Select(s => (JsonNode?)s.Trim()).ToArray()) };
    }

    private static string? HomeOf(string user)
    {
        foreach (var line in File.ReadLines("/etc/passwd"))
        {
            var f = line.Split(':');
            if (f.Length >= 6 && f[0] == user) return f[5];
        }
        return null;
    }

    private static List<string> ReadKeyLines(string user)
    {
        var home = HomeOf(user);
        if (home == null) return [];
        var file = Path.Combine(home, ".ssh", "authorized_keys");
        try { return File.Exists(file) ? File.ReadAllLines(file).Where(l => l.Trim().Length > 0 && !l.TrimStart().StartsWith('#')).ToList() : []; }
        catch { return []; }
    }

    private static object ReadKeys(string user)
    {
        var arr = new JsonArray();
        foreach (var k in ReadKeyLines(user))
        {
            var parts = k.Split(' ', 3);
            arr.Add(new JsonObject { ["line"] = k, ["type"] = parts.ElementAtOrDefault(0), ["comment"] = parts.ElementAtOrDefault(2) ?? "", ["fingerprint"] = Fp(parts.ElementAtOrDefault(1)) });
        }
        return arr;
    }

    private static string Fp(string? b64)
    {
        try { return "SHA256:" + Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(Convert.FromBase64String(b64 ?? ""))).TrimEnd('='); }
        catch { return ""; }
    }

    private static async Task WriteKeys(string user, List<string> keys)
    {
        var home = HomeOf(user) ?? throw new DaemonException("User not found");
        var dir = Path.Combine(home, ".ssh");
        var file = Path.Combine(dir, "authorized_keys");
        Directory.CreateDirectory(dir);
        await File.WriteAllTextAsync(file, string.Join('\n', keys) + (keys.Count > 0 ? "\n" : ""));
        File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        if (Paths.IsRoot && user != "root") await Cmd.Run("chown", "-R", $"{user}:", dir);
    }
}
