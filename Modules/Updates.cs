using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>Package updates for pacman, apt, dnf and zypper.</summary>
public static partial class Updates
{
    public static string? DetectManager()
    {
        if (Cmd.Has("pacman")) return "pacman";
        if (Cmd.Has("apt-get")) return "apt";
        if (Cmd.Has("dnf")) return "dnf";
        if (Cmd.Has("zypper")) return "zypper";
        return null;
    }

    public static void Register()
    {
        Registry.Add("updates.check", async _ => await Check());
        Registry.Stream("updates.apply", (tunnel, sid, p) =>
        {
            var pm = DetectManager() ?? throw new DaemonException("No supported package manager found");
            var only = p.Strs("packages");
            foreach (var pkg in only) if (!PkgRx().IsMatch(pkg)) throw new DaemonException($"Invalid package name {pkg}");
            return Task.FromResult(pm switch
            {
                "pacman" => Jobs.Start(tunnel, sid, "pacman", only.Count > 0 ? new[] { "-S", "--noconfirm", "--needed" }.Concat(only) : ["-Syu", "--noconfirm"]),
                "apt" => Jobs.Start(tunnel, sid, "apt-get", only.Count > 0 ? new[] { "install", "-y", "--only-upgrade" }.Concat(only) : ["-y", "-o", "Dpkg::Options::=--force-confold", "full-upgrade"]),
                "dnf" => Jobs.Start(tunnel, sid, "dnf", new[] { "-y", "upgrade" }.Concat(only)),
                "zypper" => Jobs.Start(tunnel, sid, "zypper", new[] { "--non-interactive", "update" }.Concat(only)),
                _ => throw new DaemonException("Unsupported package manager"),
            });
        });
    }

    [GeneratedRegex(@"^[a-zA-Z0-9@._+\-:]{1,200}$")]
    private static partial Regex PkgRx();

    private static async Task<object?> Check()
    {
        var pm = DetectManager() ?? throw new DaemonException("No supported package manager found");
        var list = new JsonArray();
        string? error = null;
        switch (pm)
        {
            case "pacman":
            {
                // checkupdates uses a private db copy so it never leaves the system partially upgraded.
                CmdResult r = Cmd.Has("checkupdates")
                    ? await Cmd.Run("checkupdates", Array.Empty<string>(), 180_000)
                    : await Cmd.Run("pacman", ["-Qu"], 60_000);
                if (r.Code is not (0 or 2 or 1)) error = r.Err.Trim();
                foreach (var line in r.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                {
                    var m = Regex.Match(line, @"^(\S+) (\S+) -> (\S+)");
                    if (m.Success) list.Add(new JsonObject { ["name"] = m.Groups[1].Value, ["current"] = m.Groups[2].Value, ["available"] = m.Groups[3].Value });
                }
                break;
            }
            case "apt":
            {
                var upd = await Cmd.Run("apt-get", ["update", "-qq"], 300_000);
                if (!upd.Ok) error = upd.Err.Trim();
                var r = await Cmd.Run("apt", ["list", "--upgradable"], 60_000);
                foreach (var line in r.Out.Split('\n'))
                {
                    var m = Regex.Match(line, @"^([^/\s]+)/(\S+) (\S+) \S+ \[upgradable from: ([^\]]+)\]");
                    if (m.Success) list.Add(new JsonObject { ["name"] = m.Groups[1].Value, ["repo"] = m.Groups[2].Value, ["available"] = m.Groups[3].Value, ["current"] = m.Groups[4].Value, ["security"] = m.Groups[2].Value.Contains("security") });
                }
                break;
            }
            case "dnf":
            {
                var r = await Cmd.Run("dnf", ["-q", "check-update"], 300_000);
                if (r.Code is not (0 or 100)) error = r.Err.Trim();
                foreach (var line in r.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                {
                    var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (f.Length == 3 && f[0].Contains('.')) list.Add(new JsonObject { ["name"] = f[0], ["available"] = f[1], ["repo"] = f[2] });
                }
                break;
            }
            case "zypper":
            {
                var r = await Cmd.Run("zypper", ["--non-interactive", "list-updates"], 300_000);
                foreach (var line in r.Out.Split('\n'))
                {
                    var f = line.Split('|').Select(x => x.Trim()).ToArray();
                    if (f.Length >= 6 && f[0] == "v") list.Add(new JsonObject { ["name"] = f[2], ["current"] = f[3], ["available"] = f[4], ["repo"] = f[1] });
                }
                break;
            }
        }
        return new JsonObject
        {
            ["manager"] = pm,
            ["updates"] = list,
            ["error"] = string.IsNullOrWhiteSpace(error) ? null : error,
            ["rebootRequired"] = RebootRequired(),
            ["checkedAt"] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
        };
    }

    private static bool RebootRequired()
    {
        if (File.Exists("/var/run/reboot-required") || File.Exists("/run/reboot-required")) return true;
        // On rolling distros the running kernel's modules vanish after an upgrade.
        var kernel = Telemetry.ReadTrim("/proc/sys/kernel/osrelease");
        return kernel.Length > 0 && Directory.Exists("/usr/lib/modules") && !Directory.Exists($"/usr/lib/modules/{kernel}") && !Directory.Exists($"/lib/modules/{kernel}");
    }
}
