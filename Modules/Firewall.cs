using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>firewalld and ufw management; raw nftables rulesets are shown read-only.</summary>
public static partial class Firewall
{
    public static string? DetectBackend()
    {
        if (Cmd.Has("firewall-cmd")) return "firewalld";
        if (Cmd.Has("ufw")) return "ufw";
        if (Cmd.Has("nft")) return "nftables";
        if (Cmd.Has("iptables")) return "iptables";
        return null;
    }

    [GeneratedRegex(@"^\d{1,5}(-\d{1,5})?/(tcp|udp|sctp|dccp)$")]
    private static partial Regex PortRx();

    [GeneratedRegex(@"^[a-zA-Z0-9][a-zA-Z0-9_\-]{0,63}$")]
    private static partial Regex IdentRx();

    private static string Port(string? v) => v != null && PortRx().IsMatch(v) ? v : throw new DaemonException("Port must look like 8080/tcp or 6000-6010/udp");
    private static string Ident(string? v, string what) => v != null && IdentRx().IsMatch(v) ? v : throw new DaemonException($"Invalid {what}");

    public static void Register()
    {
        Registry.Add("fw.status", async _ => await Status());
        Registry.Add("fw.firewalld", async p => { await Firewalld(p); return null; });
        Registry.Add("fw.ufw", async p => { await Ufw(p); return null; });
        Registry.Add("ufw.status", async _ => await UfwStatus());
    }

    private static async Task<object?> Status()
    {
        var backend = DetectBackend();
        var o = new JsonObject { ["backend"] = backend };
        switch (backend)
        {
            case "firewalld":
            {
                var state = await Cmd.Run("firewall-cmd", "--state");
                o["running"] = state.Out.Trim() == "running";
                if (state.Out.Trim() != "running") break;
                var zones = new JsonArray();
                var active = (await Cmd.Run("firewall-cmd", "--get-active-zones")).Out;
                var activeNames = active.Split('\n').Where(l => l.Length > 0 && !l.StartsWith(' ') && !l.StartsWith('\t')).Select(l => l.Trim()).ToHashSet();
                foreach (var zone in (await Cmd.Run("firewall-cmd", "--get-zones")).Out.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var info = (await Cmd.Run("firewall-cmd", "--zone", zone, "--list-all")).Out;
                    var z = new JsonObject { ["name"] = zone, ["active"] = activeNames.Contains(zone) };
                    foreach (var line in info.Split('\n').Skip(1))
                    {
                        int i = line.IndexOf(':');
                        if (i > 0) z[line[..i].Trim()] = line[(i + 1)..].Trim();
                    }
                    zones.Add(z);
                }
                o["zones"] = zones;
                o["defaultZone"] = (await Cmd.Run("firewall-cmd", "--get-default-zone")).Out.Trim();
                o["services"] = new JsonArray((await Cmd.Run("firewall-cmd", "--get-services")).Out.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(s => (JsonNode?)s).ToArray());
                break;
            }
            case "ufw":
            {
                var r = await Cmd.Run("ufw", "status", "numbered");
                o["running"] = r.Out.Contains("Status: active");
                var rules = new JsonArray();
                foreach (var line in r.Out.Split('\n'))
                {
                    var m = Regex.Match(line, @"^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)( IN| OUT| FWD)?\s+(.+)$");
                    if (m.Success) rules.Add(new JsonObject { ["num"] = int.Parse(m.Groups[1].Value), ["to"] = m.Groups[2].Value.Trim(), ["action"] = m.Groups[3].Value, ["direction"] = m.Groups[4].Value.Trim(), ["from"] = m.Groups[5].Value.Trim() });
                }
                o["rules"] = rules;
                o["raw"] = r.Out;
                break;
            }
            case "nftables":
            {
                var r = await Cmd.Run("nft", "list", "ruleset");
                o["running"] = r.Ok && r.Out.Trim().Length > 0;
                o["raw"] = r.Out;
                break;
            }
            case "iptables":
            {
                var r = await Cmd.Run("iptables", "-S");
                o["running"] = r.Ok;
                o["raw"] = r.Out;
                break;
            }
        }
        return o;
    }

    private static async Task Firewalld(JsonElement p)
    {
        string action = p.Req("action");
        string zone = Ident(p.Str("zone") ?? (await Cmd.Run("firewall-cmd", "--get-default-zone")).Out.Trim(), "zone");
        string[] args = action switch
        {
            "add-service" => ["--zone", zone, "--add-service", Ident(p.Str("service"), "service")],
            "remove-service" => ["--zone", zone, "--remove-service", Ident(p.Str("service"), "service")],
            "add-port" => ["--zone", zone, "--add-port", Port(p.Str("port"))],
            "remove-port" => ["--zone", zone, "--remove-port", Port(p.Str("port"))],
            "set-default-zone" => ["--set-default-zone", zone],
            "reload" => ["--reload"],
            _ => throw new DaemonException("Unknown firewalld action"),
        };
        if (action is "reload" or "set-default-zone")
        {
            (await Cmd.Run("firewall-cmd", args)).EnsureOk("firewall-cmd");
            return;
        }
        // Apply both at runtime and permanently so the change survives a reload.
        (await Cmd.Run("firewall-cmd", args)).EnsureOk("firewall-cmd");
        (await Cmd.Run("firewall-cmd", new[] { "--permanent" }.Concat(args))).EnsureOk("firewall-cmd --permanent");
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9 ._\-+()]{0,63}$")]
    private static partial Regex AppRx();

    private static string Addr(string? v, string what)
    {
        v = v?.Trim();
        if (string.IsNullOrEmpty(v) || v == "any") return "any";
        if (System.Net.IPAddress.TryParse(v, out _) || System.Net.IPNetwork.TryParse(v, out _)) return v;
        throw new DaemonException($"Invalid {what} address: {v}");
    }

    private static string? PortSpec(string? v)
    {
        v = v?.Replace(" ", "");
        if (string.IsNullOrEmpty(v)) return null;
        if (!Regex.IsMatch(v, @"^\d{1,5}([:-]\d{1,5})?(,\d{1,5}([:-]\d{1,5})?)*$")) throw new DaemonException($"Invalid port: {v}");
        return v.Replace('-', ':');
    }

    /// <summary>Builds the argument list of a ufw rule from structured fields.</summary>
    private static List<string> UfwRule(JsonElement r)
    {
        var a = new List<string>();
        string action = r.Str("action") ?? "allow";
        if (action is not ("allow" or "deny" or "reject" or "limit")) throw new DaemonException("Unknown rule action");
        bool route = r.Bool("route");
        if (route) a.Add("route");
        a.Add(action);
        string dir = r.Str("direction") ?? "in";
        if (dir is not ("in" or "out")) throw new DaemonException("Direction must be in or out");
        var iface = r.Str("interface");
        if (!string.IsNullOrEmpty(iface))
        {
            Guard.Name(iface, "interface");
            a.AddRange([dir, "on", iface]);
            if (route && r.Str("interfaceOut") is { Length: > 0 } io) a.AddRange(["out", "on", Guard.Name(io, "interface")]);
        }
        else if (dir == "out" && !route) a.Add("out");

        string proto = r.Str("proto") ?? "any";
        if (proto is not ("any" or "tcp" or "udp" or "ah" or "esp" or "gre" or "ipv6" or "igmp")) throw new DaemonException("Unknown protocol");
        var app = r.Str("app");
        var port = PortSpec(r.Str("port"));
        var fromPort = PortSpec(r.Str("fromPort"));
        if (port != null && (port.Contains(',') || port.Contains(':')) && proto == "any") throw new DaemonException("Port ranges and lists need tcp or udp");
        if (proto != "any" && string.IsNullOrEmpty(app)) a.AddRange(["proto", proto]);

        a.AddRange(["from", Addr(r.Str("from"), "source")]);
        if (fromPort != null) a.AddRange(["port", fromPort]);
        a.AddRange(["to", Addr(r.Str("to"), "destination")]);
        if (!string.IsNullOrEmpty(app))
        {
            if (!AppRx().IsMatch(app)) throw new DaemonException("Invalid app profile");
            a.AddRange(["app", app]);
        }
        else if (port != null) a.AddRange(["port", port]);

        if (r.Str("comment") is { Length: > 0 } c)
        {
            if (c.Length > 120 || c.Contains('\n') || c.Contains('\'')) throw new DaemonException("Comment must be one line without quotes");
            a.AddRange(["comment", c]);
        }
        return a;
    }

    private static async Task Ufw(JsonElement p)
    {
        string action = p.Req("action");
        List<string> args;
        switch (action)
        {
            case "enable": args = ["--force", "enable"]; break;
            case "disable": args = ["disable"]; break;
            case "reload": args = ["reload"]; break;
            case "reset": args = ["--force", "reset"]; break;
            case "default":
            {
                var policy = p.Req("policy");
                var direction = p.Req("direction");
                if (policy is not ("allow" or "deny" or "reject") || direction is not ("incoming" or "outgoing" or "routed")) throw new DaemonException("Invalid default policy");
                args = ["default", policy, direction];
                break;
            }
            case "logging":
            {
                var level = p.Req("level");
                if (level is not ("off" or "on" or "low" or "medium" or "high" or "full")) throw new DaemonException("Invalid logging level");
                args = ["logging", level];
                break;
            }
            case "add":
            {
                args = UfwRule(p.Obj("rule"));
                if (p.Int("position") is int pos && pos > 0) args.InsertRange(0, ["insert", pos.ToString()]);
                break;
            }
            case "delete":
                args = ["--force", "delete", (p.Int("num") ?? throw new DaemonException("Missing rule number")).ToString()];
                break;
            case "replace":
            {
                // Edit = insert the new rule at the old position, then delete the old one (now one further down).
                int num = p.Int("num") ?? throw new DaemonException("Missing rule number");
                var rule = UfwRule(p.Obj("rule"));
                var ins = await Cmd.Run("ufw", new[] { "insert", num.ToString() }.Concat(rule));
                if (!ins.Ok)
                {
                    // Inserting into the IPv6 section isn't possible by number; append instead.
                    ins = await Cmd.Run("ufw", rule);
                    ins.EnsureOk("ufw");
                    (await Cmd.Run("ufw", ["--force", "delete", num.ToString()])).EnsureOk("ufw delete");
                    return;
                }
                (await Cmd.Run("ufw", ["--force", "delete", (num + 1).ToString()])).EnsureOk("ufw delete");
                return;
            }
            // Older simple form used by earlier panels.
            case "allow" or "deny" or "reject" or "limit":
            {
                using var doc = JsonDocument.Parse(JsonSerializer.Serialize(new { action, port = p.Str("port")?.Split('/')[0], proto = p.Str("port")?.Contains('/') == true ? p.Str("port")!.Split('/')[1] : "any", from = p.Str("from") }));
                args = UfwRule(doc.RootElement);
                break;
            }
            default: throw new DaemonException("Unknown ufw action");
        }
        (await Cmd.Run("ufw", args)).EnsureOk("ufw " + string.Join(' ', args.Take(2)));
    }

    private static async Task<object?> UfwStatus()
    {
        if (!Cmd.Has("ufw")) throw new DaemonException("ufw is not installed");
        var verbose = (await Cmd.Run("ufw", "status", "verbose")).Out;
        var numbered = (await Cmd.Run("ufw", "status", "numbered")).Out;
        var o = new JsonObject { ["active"] = verbose.Contains("Status: active") };
        var log = Regex.Match(verbose, @"Logging:\s*(\S+)(?:\s*\((\w+)\))?");
        o["logging"] = log.Success ? (log.Groups[2].Success ? log.Groups[2].Value : log.Groups[1].Value) : "unknown";
        var def = Regex.Match(verbose, @"Default:\s*(\w+)\s*\(incoming\),\s*(\w+)\s*\(outgoing\),\s*(\w+)\s*\(routed\)");
        if (def.Success) o["defaults"] = new JsonObject { ["incoming"] = def.Groups[1].Value, ["outgoing"] = def.Groups[2].Value, ["routed"] = def.Groups[3].Value };
        if (!o["active"]!.GetValue<bool>())
        {
            // `status` prints no defaults while disabled; read them from the config.
            var cfg = Telemetry.ReadTrim("/etc/default/ufw");
            string P(string k) => Regex.Match(cfg, $@"^{k}=""?(\w+)""?", RegexOptions.Multiline).Groups[1].Value.ToLowerInvariant() switch { "accept" => "allow", "drop" => "deny", "reject" => "reject", var x => x };
            o["defaults"] = new JsonObject { ["incoming"] = P("DEFAULT_INPUT_POLICY"), ["outgoing"] = P("DEFAULT_OUTPUT_POLICY"), ["routed"] = P("DEFAULT_FORWARD_POLICY") };
        }
        var rules = new JsonArray();
        foreach (var line in numbered.Split('\n'))
        {
            var m = Regex.Match(line, @"^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT|FWD)?\s*(.*?)(?:\s+#\s*(.*))?$");
            if (!m.Success) continue;
            string to = m.Groups[2].Value.Trim(), from = m.Groups[5].Value.Trim();
            rules.Add(new JsonObject
            {
                ["num"] = int.Parse(m.Groups[1].Value),
                ["to"] = to,
                ["action"] = m.Groups[3].Value.ToLowerInvariant(),
                ["direction"] = m.Groups[4].Value.ToLowerInvariant(),
                ["from"] = from,
                ["comment"] = m.Groups[6].Success ? m.Groups[6].Value.Trim() : null,
                ["v6"] = to.Contains("(v6)") || from.Contains("(v6)"),
            });
        }
        o["rules"] = rules;
        var apps = (await Cmd.Run("ufw", "app", "list")).Out.Split('\n').Skip(1).Select(x => x.Trim()).Where(x => x.Length > 0).Select(x => (JsonNode?)x).ToArray();
        o["apps"] = new JsonArray(apps);
        o["added"] = (await Cmd.Run("ufw", "show", "added")).Out;
        return o;
    }
}
