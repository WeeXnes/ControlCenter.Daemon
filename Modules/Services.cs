using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>systemd units and the journal.</summary>
public static class Services
{
    private static readonly HashSet<string> UnitTypes = ["service", "timer", "socket", "target", "mount", "path", "slice", "scope", "automount", "swap", "device"];

    public static void Register()
    {
        Registry.Add("svc.list", async p => await List(p.Str("type") ?? "service"));
        Registry.Add("svc.get", async p => await Get(Guard.Unit(p.Req("unit"))));
        Registry.Add("svc.action", async p => { await Action(Guard.Unit(p.Req("unit")), p.Req("action")); return null; });
        Registry.Add("journal.query", async p => await Query(p));
        Registry.Add("journal.boots", async _ => await Boots());
        Registry.Add("power.action", async p => { await Power(p.Req("action")); return null; });
        Registry.Add("host.setHostname", async p =>
        {
            var name = p.Req("hostname");
            if (!System.Text.RegularExpressions.Regex.IsMatch(name, "^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")) throw new DaemonException("Invalid hostname");
            (await Cmd.Run("hostnamectl", "set-hostname", name)).EnsureOk("hostnamectl");
            return null;
        });
        Registry.Stream("journal.follow", OpenFollow);
    }

    private static async Task<object?> List(string type)
    {
        if (!UnitTypes.Contains(type)) throw new DaemonException("Unknown unit type");
        var units = await Cmd.Run("systemctl", ["list-units", "--all", $"--type={type}", "--output=json", "--no-pager", "--plain"], 20_000);
        units.EnsureOk("systemctl list-units");
        var files = await Cmd.Run("systemctl", ["list-unit-files", $"--type={type}", "--output=json", "--no-pager"], 20_000);
        var state = new Dictionary<string, (string state, string preset)>();
        if (files.Ok && JsonNode.Parse(files.Out) is JsonArray fa)
            foreach (var f in fa)
                state[f?["unit_file"]?.GetValue<string>() ?? ""] = (f?["state"]?.GetValue<string>() ?? "", f?["preset"]?.GetValue<string>() ?? "");

        var arr = new JsonArray();
        var seen = new HashSet<string>();
        if (JsonNode.Parse(units.Out) is JsonArray ua)
            foreach (var u in ua)
            {
                var name = u?["unit"]?.GetValue<string>() ?? "";
                seen.Add(name);
                state.TryGetValue(name, out var st);
                arr.Add(new JsonObject
                {
                    ["unit"] = name,
                    ["load"] = u?["load"]?.GetValue<string>(),
                    ["active"] = u?["active"]?.GetValue<string>(),
                    ["sub"] = u?["sub"]?.GetValue<string>(),
                    ["description"] = u?["description"]?.GetValue<string>(),
                    ["enabled"] = st.state,
                    ["preset"] = st.preset,
                });
            }
        // Installed but never loaded units (disabled ones) still belong in the list.
        foreach (var (unit, st) in state)
        {
            if (seen.Contains(unit) || unit.Contains("@.")) continue;
            arr.Add(new JsonObject { ["unit"] = unit, ["load"] = "not-loaded", ["active"] = "inactive", ["sub"] = "dead", ["description"] = "", ["enabled"] = st.state, ["preset"] = st.preset });
        }
        return arr;
    }

    private static readonly string[] ShowProps =
    [
        "Id", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState", "FragmentPath", "MainPID", "ExecMainStartTimestamp",
        "ActiveEnterTimestamp", "MemoryCurrent", "CPUUsageNSec", "TasksCurrent", "Restart", "User", "Requires", "Wants", "After", "WantedBy",
        "NRestarts", "Result", "Type", "TriggeredBy", "Triggers", "NextElapseUSecRealtime", "LastTriggerUSec", "Documentation", "IOReadBytes", "IOWriteBytes",
    ];

    private static async Task<object?> Get(string unit)
    {
        var r = await Cmd.Run("systemctl", ["show", unit, "--no-pager", "-p", string.Join(",", ShowProps)], 10_000);
        r.EnsureOk("systemctl show");
        var o = new JsonObject();
        foreach (var line in r.Out.Split('\n'))
        {
            int i = line.IndexOf('=');
            if (i > 0) o[line[..i]] = line[(i + 1)..];
        }
        var cat = await Cmd.Run("systemctl", ["cat", unit, "--no-pager"], 10_000);
        o["UnitFile"] = cat.Ok ? cat.Out : null;
        return o;
    }

    private static async Task Action(string unit, string action)
    {
        string[] args = action switch
        {
            "start" or "stop" or "restart" or "reload" or "enable" or "disable" or "mask" or "unmask" or "reset-failed" => [action, unit],
            "enable-now" => ["enable", "--now", unit],
            "disable-now" => ["disable", "--now", unit],
            "try-restart" => ["try-restart", unit],
            _ => throw new DaemonException($"Unknown action '{action}'"),
        };
        if (unit.StartsWith("controlcenter-daemon") && action is "stop" or "disable-now" or "mask")
            throw new DaemonException("Stopping the daemon from the panel would cut its own connection");
        (await Cmd.Run("systemctl", args, 90_000)).EnsureOk($"systemctl {action}");
    }

    private static List<string> JournalArgs(JsonElement p)
    {
        var args = new List<string> { "--no-pager", "-o", "json", "--output-fields=MESSAGE,PRIORITY,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,_PID,_HOSTNAME,__REALTIME_TIMESTAMP,_COMM,_TRANSPORT,__CURSOR" };
        foreach (var u in p.Strs("units")) { args.Add("-u"); args.Add(Guard.Unit(u)); }
        if (p.Str("unit") is { Length: > 0 } unit) { args.Add("-u"); args.Add(Guard.Unit(unit)); }
        if (p.Str("identifier") is { Length: > 0 } ident) { args.Add("-t"); args.Add(Guard.Name(ident, "identifier")); }
        if (p.Int("priority") is int prio && prio is >= 0 and <= 7) { args.Add("-p"); args.Add($"0..{prio}"); }
        if (p.Str("since") is { Length: > 0 } since) { args.Add("--since"); args.Add(Guard.NoDash(since, "since")); }
        if (p.Str("until") is { Length: > 0 } until) { args.Add("--until"); args.Add(Guard.NoDash(until, "until")); }
        if (p.Str("boot") is { Length: > 0 } boot) { args.Add("-b"); args.Add(Guard.NoDash(boot, "boot")); }
        if (p.Str("grep") is { Length: > 0 } grep) { args.Add("-g"); args.Add(grep.Length > 200 ? grep[..200] : grep); args.Add("--case-sensitive=false"); }
        if (p.Bool("kernel")) args.Add("-k");
        return args;
    }

    private static JsonObject? ParseEntry(string line)
    {
        try
        {
            var e = JsonNode.Parse(line) as JsonObject;
            if (e == null) return null;
            string msg = e["MESSAGE"] switch
            {
                JsonValue v => v.ToString(),
                JsonArray bytes => Encoding.UTF8.GetString(bytes.Select(b => (byte)(b?.GetValue<int>() ?? 0)).ToArray()),
                _ => "",
            };
            return new JsonObject
            {
                ["ts"] = long.TryParse(e["__REALTIME_TIMESTAMP"]?.ToString(), out var us) ? us / 1000 : 0,
                ["prio"] = int.TryParse(e["PRIORITY"]?.ToString(), out var pr) ? pr : 6,
                ["unit"] = e["_SYSTEMD_UNIT"]?.ToString(),
                ["ident"] = e["SYSLOG_IDENTIFIER"]?.ToString() ?? e["_COMM"]?.ToString(),
                ["pid"] = e["_PID"]?.ToString(),
                ["msg"] = msg.Length > 8000 ? msg[..8000] : msg,
                ["cursor"] = e["__CURSOR"]?.ToString(),
            };
        }
        catch { return null; }
    }

    private static async Task<object?> Query(JsonElement p)
    {
        var args = JournalArgs(p);
        int lines = Math.Clamp(p.Int("lines") ?? 300, 1, 5000);
        args.Add("-n"); args.Add(lines.ToString());
        if (p.Str("before") is { Length: > 0 } cursor) { args.Add("--cursor"); args.Add(cursor); args.Add("-r"); }
        var r = await Cmd.Run("journalctl", args, 30_000);
        var arr = new JsonArray();
        foreach (var line in r.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            if (ParseEntry(line) is { } e) arr.Add(e);
        return arr;
    }

    private static async Task<object?> Boots()
    {
        var r = await Cmd.Run("journalctl", ["--list-boots", "-o", "json", "--no-pager"], 15_000);
        try { return JsonNode.Parse(r.Out); } catch { return new JsonArray(); }
    }

    private sealed class FollowHandler(Process proc) : IStreamHandler
    {
        public Task OnData(ReadOnlyMemory<byte> data) => Task.CompletedTask;
        public void Close() { try { if (!proc.HasExited) proc.Kill(); } catch { } }
    }

    private static Task<IStreamHandler> OpenFollow(Tunnel tunnel, uint sid, JsonElement p)
    {
        var args = JournalArgs(p);
        args.AddRange(["-f", "-n", Math.Clamp(p.Int("lines") ?? 100, 0, 2000).ToString()]);
        var psi = new ProcessStartInfo(Cmd.Which("journalctl") ?? throw new DaemonException("journalctl not found"))
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        var proc = Process.Start(psi)!;
        var batch = new JsonArray();
        var gate = new object();
        bool ended = false;
        async Task Flush()
        {
            JsonArray out_;
            lock (gate) { if (batch.Count == 0) return; out_ = batch; batch = new JsonArray(); }
            await tunnel.SendBinary(sid, Encoding.UTF8.GetBytes(out_.ToJsonString()));
        }
        _ = Task.Run(async () =>
        {
            // Entries are batched into JSON arrays and flushed every 250 ms.
            while (!ended && tunnel.IsOpen)
            {
                await Task.Delay(250);
                try { await Flush(); } catch { break; }
            }
        });
        _ = Task.Run(async () =>
        {
            try
            {
                while (await proc.StandardOutput.ReadLineAsync(tunnel.Token) is { } line)
                    if (ParseEntry(line) is { } e) lock (gate) batch.Add(e);
            }
            catch { }
            ended = true;
            try { await Flush(); await tunnel.CloseStream(sid); } catch { }
        });
        return Task.FromResult<IStreamHandler>(new FollowHandler(proc));
    }

    private static async Task Power(string action)
    {
        string[] args = action switch
        {
            "reboot" => ["reboot"],
            "poweroff" => ["poweroff"],
            "suspend" => ["suspend"],
            _ => throw new DaemonException($"Unknown power action '{action}'"),
        };
        // Delay so the RPC reply reaches the panel before the network goes away.
        _ = Task.Run(async () =>
        {
            await Task.Delay(1500);
            await Cmd.Run(Cmd.Has("systemctl") ? "systemctl" : "shutdown", Cmd.Has("systemctl") ? args : action == "reboot" ? ["-r", "now"] : ["-h", "now"]);
        });
        await Task.CompletedTask;
    }
}
