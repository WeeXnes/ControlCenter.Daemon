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

    private static async Task Ufw(JsonElement p)
    {
        string action = p.Req("action");
        List<string> args;
        switch (action)
        {
            case "enable": args = ["--force", "enable"]; break;
            case "disable": args = ["disable"]; break;
            case "allow":
            case "deny":
            case "reject":
            case "limit":
            {
                args = [action];
                var from = p.Str("from");
                if (!string.IsNullOrEmpty(from))
                {
                    if (!System.Net.IPNetwork.TryParse(from, out _) && !System.Net.IPAddress.TryParse(from, out _)) throw new DaemonException("Invalid source address");
                    var port = Port(p.Str("port")).Split('/');
                    args.AddRange(["from", from, "to", "any", "port", port[0].Replace('-', ':'), "proto", port[1]]);
                }
                else args.Add(Port(p.Str("port")).Replace('-', ':'));
                break;
            }
            case "delete":
                args = ["--force", "delete", (p.Int("num") ?? throw new DaemonException("Missing rule number")).ToString()];
                break;
            default: throw new DaemonException("Unknown ufw action");
        }
        (await Cmd.Run("ufw", args)).EnsureOk("ufw");
    }
}
