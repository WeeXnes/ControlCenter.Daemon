using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>Docker and Podman containers through their CLIs.</summary>
public static class Containers
{
    private static string Engine(JsonElement p)
    {
        var e = p.Str("engine");
        if (e == "podman" && Cmd.Has("podman")) return "podman";
        if (e == "docker" && Cmd.Has("docker")) return "docker";
        if (Cmd.Has("docker")) return "docker";
        if (Cmd.Has("podman")) return "podman";
        throw new DaemonException("Neither docker nor podman is installed");
    }

    private static JsonArray JsonLines(string text)
    {
        var arr = new JsonArray();
        var t = text.Trim();
        if (t.StartsWith('['))
        {
            try { return (JsonArray)JsonNode.Parse(t)!; } catch { }
        }
        foreach (var line in t.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            try { arr.Add(JsonNode.Parse(line)); } catch { }
        }
        return arr;
    }

    public static void Register()
    {
        Registry.Add("ctr.list", async p =>
        {
            var engine = Engine(p);
            var ps = await Cmd.Run(engine, ["ps", "-a", "--no-trunc", "--format", "{{json .}}"], 20_000);
            ps.EnsureOk($"{engine} ps");
            var stats = await Cmd.Run(engine, ["stats", "--no-stream", "--format", "{{json .}}"], 20_000);
            return new JsonObject
            {
                ["engine"] = engine,
                ["containers"] = JsonLines(ps.Out),
                ["stats"] = stats.Ok ? JsonLines(stats.Out) : new JsonArray(),
            };
        });
        Registry.Add("ctr.images", async p =>
        {
            var engine = Engine(p);
            var r = await Cmd.Run(engine, ["images", "--format", "{{json .}}"], 20_000);
            r.EnsureOk($"{engine} images");
            return JsonLines(r.Out);
        });
        Registry.Add("ctr.inspect", async p =>
        {
            var engine = Engine(p);
            var r = await Cmd.Run(engine, ["inspect", Guard.Name(p.Req("id"), "container")], 20_000);
            r.EnsureOk("inspect");
            return JsonNode.Parse(r.Out);
        });
        Registry.Add("ctr.action", async p =>
        {
            var engine = Engine(p);
            var id = Guard.Name(p.Req("id"), "container");
            string[] args = p.Req("action") switch
            {
                "start" => ["start", id],
                "stop" => ["stop", id],
                "restart" => ["restart", id],
                "pause" => ["pause", id],
                "unpause" => ["unpause", id],
                "kill" => ["kill", id],
                "remove" => ["rm", "-f", id],
                _ => throw new DaemonException("Unknown container action"),
            };
            (await Cmd.Run(engine, args, 120_000)).EnsureOk($"{engine} {args[0]}");
            return null;
        });
        Registry.Add("ctr.imageRemove", async p =>
        {
            var engine = Engine(p);
            (await Cmd.Run(engine, ["rmi", Guard.Name(p.Req("id"), "image")], 120_000)).EnsureOk("rmi");
            return null;
        });
        Registry.Add("ctr.prune", async p =>
        {
            var engine = Engine(p);
            var r = await Cmd.Run(engine, ["system", "prune", "-f"], 10 * 60_000);
            return r.EnsureOk("prune").Out;
        });
        Registry.Add("ctr.logs", async p =>
        {
            var engine = Engine(p);
            int tail = Math.Clamp(p.Int("tail") ?? 500, 1, 10000);
            var r = await Cmd.Run(engine, ["logs", "--timestamps", "--tail", tail.ToString(), Guard.Name(p.Req("id"), "container")], 30_000);
            return r.Out + r.Err;
        });
        Registry.Stream("ctr.logs.follow", (tunnel, sid, p) =>
        {
            var engine = Engine(p);
            return Task.FromResult(Jobs.Start(tunnel, sid, engine, ["logs", "-f", "--timestamps", "--tail", "200", Guard.Name(p.Req("id"), "container")]));
        });
        Registry.Stream("ctr.pull", (tunnel, sid, p) =>
        {
            var engine = Engine(p);
            var image = p.Req("image");
            if (!System.Text.RegularExpressions.Regex.IsMatch(image, @"^[a-zA-Z0-9][a-zA-Z0-9._/:@\-]{0,254}$")) throw new DaemonException("Invalid image reference");
            return Task.FromResult(Jobs.Start(tunnel, sid, engine, ["pull", image]));
        });
    }
}
