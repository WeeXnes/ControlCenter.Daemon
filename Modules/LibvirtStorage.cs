using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>Storage pools, volumes and virtual networks.</summary>
public static partial class Libvirt
{
    private static void RegisterStorage()
    {
        Registry.Add("pool.list", async _ => await PoolList());
        Registry.Add("pool.create", async p => { await PoolCreate(p); return null; });
        Registry.Add("pool.action", async p => { await PoolAction(Guard.Name(p.Req("name"), "pool"), p.Req("action")); return null; });
        Registry.Add("vol.list", async p => await VolList(Guard.Name(p.Req("pool"), "pool")));
        Registry.Add("vol.create", async p =>
        {
            string pool = Guard.Name(p.Req("pool"), "pool"), name = Guard.Name(p.Req("name"), "volume");
            long size = Math.Clamp(p.Long("sizeGiB") ?? 10, 1, 64 * 1024);
            string fmt = p.Str("format") == "raw" ? "raw" : "qcow2";
            (await Virsh(10 * 60_000, "vol-create-as", pool, name, $"{size}G", "--format", fmt)).EnsureOk("vol-create-as");
            return null;
        });
        Registry.Add("vol.delete", async p => { await VirshOk("vol-delete", "vol-delete", "--pool", Guard.Name(p.Req("pool"), "pool"), Guard.Name(p.Req("name"), "volume")); return null; });
        Registry.Add("vol.resize", async p =>
        {
            long size = Math.Clamp(p.Long("sizeGiB") ?? 0, 1, 64 * 1024);
            await VirshOk("vol-resize", "vol-resize", "--pool", Guard.Name(p.Req("pool"), "pool"), Guard.Name(p.Req("name"), "volume"), $"{size}G");
            return null;
        });
        Registry.Add("net.list", async _ => await NetList());
        Registry.Add("net.create", async p => { await NetCreate(p); return null; });
        Registry.Add("net.action", async p => { await NetAction(Guard.Name(p.Req("name"), "network"), p.Req("action")); return null; });
        Registry.Add("net.leases", async p => await NetLeases(Guard.Name(p.Req("name"), "network")));
        Registry.Stream("vol.upload", OpenUpload);
        Registry.Stream("vol.download", OpenUrlDownload);
    }

    private static string[] Lines(string s) => s.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static Dictionary<string, string> InfoMap(string text)
    {
        var d = new Dictionary<string, string>();
        foreach (var line in text.Split('\n'))
        {
            int i = line.IndexOf(':');
            if (i > 0) d[line[..i].Trim()] = line[(i + 1)..].Trim();
        }
        return d;
    }

    // ---------------- Pools ----------------

    private static async Task<object?> PoolList()
    {
        var arr = new JsonArray();
        if (!Available) return arr;
        foreach (var name in Lines((await Virsh("pool-list", "--all", "--name")).Out))
        {
            var info = InfoMap((await Virsh("pool-info", name, "--bytes")).Out);
            var xr = await Virsh("pool-dumpxml", name);
            var x = xr.Ok ? XDocument.Parse(xr.Out).Root : null;
            long.TryParse(info.GetValueOrDefault("Capacity"), out var cap);
            long.TryParse(info.GetValueOrDefault("Allocation"), out var alloc);
            long.TryParse(info.GetValueOrDefault("Available"), out var avail);
            arr.Add(new JsonObject
            {
                ["name"] = name,
                ["uuid"] = info.GetValueOrDefault("UUID"),
                ["state"] = info.GetValueOrDefault("State"),
                ["persistent"] = info.GetValueOrDefault("Persistent") == "yes",
                ["autostart"] = info.GetValueOrDefault("Autostart") == "yes",
                ["capacity"] = cap,
                ["allocation"] = alloc,
                ["available"] = avail,
                ["type"] = (string?)x?.Attribute("type"),
                ["path"] = x?.Element("target")?.Element("path")?.Value,
                ["sourceHost"] = (string?)x?.Element("source")?.Element("host")?.Attribute("name"),
                ["sourceDir"] = (string?)x?.Element("source")?.Element("dir")?.Attribute("path"),
            });
        }
        return arr;
    }

    private static async Task PoolCreate(JsonElement p)
    {
        string name = Guard.Name(p.Req("name"), "pool name");
        string type = p.Str("type") ?? "dir";
        var args = new List<string> { "pool-define-as", name, type };
        switch (type)
        {
            case "dir":
                args.AddRange(["--target", Guard.AbsPath(p.Req("target"), "target")]);
                break;
            case "netfs":
                args.AddRange(["--source-host", Guard.NoDash(p.Req("sourceHost"), "host"), "--source-path", Guard.AbsPath(p.Req("sourcePath"), "export"),
                    "--source-format", p.Str("sourceFormat") == "cifs" ? "cifs" : "nfs", "--target", Guard.AbsPath(p.Req("target"), "target")]);
                break;
            case "logical":
                args.AddRange(["--source-name", Guard.Name(p.Req("sourceName"), "volume group"), "--target", "/dev/" + Guard.Name(p.Req("sourceName"), "volume group")]);
                break;
            case "iscsi":
                args.AddRange(["--source-host", Guard.NoDash(p.Req("sourceHost"), "host"), "--source-dev", Guard.NoDash(p.Req("sourceDev"), "IQN"), "--target", "/dev/disk/by-path"]);
                break;
            default:
                throw new DaemonException($"Unsupported pool type '{type}'");
        }
        (await Virsh(args.ToArray())).EnsureOk("pool-define-as");
        if (type is "dir" or "netfs") await Virsh("pool-build", name);
        if (p.Bool("start", true)) (await Virsh(60_000, "pool-start", name)).EnsureOk("pool-start");
        if (p.Bool("autostart", true)) await Virsh("pool-autostart", name);
    }

    private static async Task PoolAction(string name, string action)
    {
        string[] args = action switch
        {
            "start" => ["pool-start", name],
            "stop" => ["pool-destroy", name],
            "refresh" => ["pool-refresh", name],
            "autostart-on" => ["pool-autostart", name],
            "autostart-off" => ["pool-autostart", name, "--disable"],
            "delete" => ["pool-undefine", name],
            _ => throw new DaemonException($"Unknown pool action '{action}'"),
        };
        if (action == "delete") await Virsh("pool-destroy", name);
        (await Virsh(120_000, args)).EnsureOk($"pool {action}");
    }

    private static async Task<object?> VolList(string pool)
    {
        var arr = new JsonArray();
        var r = await Virsh("vol-list", pool);
        r.EnsureOk("vol-list");
        // Columns: Name  Path. With -q there's no header; the path starts at the first " /".
        foreach (var line in r.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            int i = line.IndexOf(" /", StringComparison.Ordinal);
            if (i < 0) continue;
            string name = line[..i].Trim(), path = line[i..].Trim();
            var info = InfoMap((await Virsh(5000, "vol-info", "--bytes", "--pool", pool, name)).Out);
            long.TryParse(info.GetValueOrDefault("Capacity"), out var cap);
            long.TryParse(info.GetValueOrDefault("Allocation"), out var alloc);
            arr.Add(new JsonObject
            {
                ["name"] = name,
                ["path"] = path,
                ["type"] = info.GetValueOrDefault("Type"),
                ["capacity"] = cap,
                ["allocation"] = alloc,
                ["format"] = Path.GetExtension(name).TrimStart('.').ToLowerInvariant(),
            });
            if (arr.Count >= 500) break;
        }
        return arr;
    }

    private static async Task<string> PoolDir(string pool)
    {
        var x = XDocument.Parse(await VirshOk("pool-dumpxml", "pool-dumpxml", pool)).Root!;
        if ((string?)x.Attribute("type") is not ("dir" or "netfs" or "fs")) throw new DaemonException("Uploads are only supported to directory-backed pools");
        return x.Element("target")?.Element("path")?.Value ?? throw new DaemonException("Pool has no target path");
    }

    private static string SafeFileName(string name)
    {
        Guard.Name(name, "file name");
        if (name.Contains('/') || name.StartsWith('.')) throw new DaemonException("Invalid file name");
        return name;
    }

    /// <summary>Receives a file from the browser into a pool directory (e.g. an install ISO).</summary>
    private sealed class UploadHandler(Tunnel tunnel, uint sid, string tmpPath, string finalPath, string pool, long expected) : IStreamHandler
    {
        private readonly FileStream _fs = new(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 20, useAsync: true);
        private long _written;
        private int _done;

        public async Task OnData(ReadOnlyMemory<byte> data)
        {
            _written += data.Length;
            if (expected > 0 && _written > expected) throw new DaemonException("Upload larger than announced");
            await _fs.WriteAsync(data);
        }

        public void OnControl(string type, JsonElement msg)
        {
            if (type != "finish" || Interlocked.Exchange(ref _done, 1) != 0) return;
            _ = Task.Run(async () =>
            {
                try
                {
                    await _fs.FlushAsync();
                    _fs.Dispose();
                    if (expected > 0 && _written != expected) throw new DaemonException($"Upload incomplete ({_written}/{expected} bytes)");
                    File.Move(tmpPath, finalPath, overwrite: false);
                    await Virsh("pool-refresh", pool);
                    await tunnel.CloseStream(sid, null, 0);
                }
                catch (Exception ex)
                {
                    try { File.Delete(tmpPath); } catch { }
                    await tunnel.CloseStream(sid, ex.Message, 1);
                }
            });
        }

        public void Close()
        {
            if (Interlocked.Exchange(ref _done, 1) != 0) return;
            try { _fs.Dispose(); File.Delete(tmpPath); } catch { }
        }
    }

    private static async Task<IStreamHandler> OpenUpload(Tunnel tunnel, uint sid, JsonElement p)
    {
        string pool = Guard.Name(p.Req("pool"), "pool");
        string name = SafeFileName(p.Req("name"));
        long size = p.Long("size") ?? 0;
        var dir = await PoolDir(pool);
        var final = Path.Combine(dir, name);
        if (File.Exists(final)) throw new DaemonException($"{name} already exists in pool {pool}");
        var drive = new DriveInfo(dir);
        if (size > 0 && drive.AvailableFreeSpace < size + 64 * 1024 * 1024) throw new DaemonException("Not enough free space in the pool");
        return new UploadHandler(tunnel, sid, Path.Combine(dir, $".{name}.upload-{sid}"), final, pool, size);
    }

    /// <summary>Downloads an ISO from a URL straight onto the node, streaming progress lines to the panel.</summary>
    private static async Task<IStreamHandler> OpenUrlDownload(Tunnel tunnel, uint sid, JsonElement p)
    {
        string pool = Guard.Name(p.Req("pool"), "pool");
        string url = p.Req("url");
        if (!System.Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme is not ("https" or "http")) throw new DaemonException("Only http(s) URLs are allowed");
        string name = SafeFileName(p.Str("name") is { Length: > 0 } n ? n : Path.GetFileName(u.AbsolutePath));
        var dir = await PoolDir(pool);
        var final = Path.Combine(dir, name);
        if (File.Exists(final)) throw new DaemonException($"{name} already exists");
        var tmp = Path.Combine(dir, $".{name}.download-{sid}");
        var cts = CancellationTokenSource.CreateLinkedTokenSource(tunnel.Token);

        _ = Task.Run(async () =>
        {
            try
            {
                using var http = new HttpClient(new SocketsHttpHandler { AutomaticDecompression = DecompressionMethods.None, AllowAutoRedirect = true, MaxAutomaticRedirections = 10 });
                http.Timeout = Timeout.InfiniteTimeSpan;
                http.DefaultRequestHeaders.UserAgent.ParseAdd($"controlcenter-daemon/{Tunnel.Version}");
                using var resp = await http.GetAsync(u, HttpCompletionOption.ResponseHeadersRead, cts.Token);
                resp.EnsureSuccessStatusCode();
                long total = resp.Content.Headers.ContentLength ?? 0;
                await using (var src = await resp.Content.ReadAsStreamAsync(cts.Token))
                await using (var dst = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 20, true))
                {
                    var buf = new byte[1 << 20];
                    long done = 0; long lastReport = 0;
                    int read;
                    while ((read = await src.ReadAsync(buf, cts.Token)) > 0)
                    {
                        await dst.WriteAsync(buf.AsMemory(0, read), cts.Token);
                        done += read;
                        if (Environment.TickCount64 - lastReport > 500)
                        {
                            lastReport = Environment.TickCount64;
                            await tunnel.SendJson(new { t = "progress", sid, done, total });
                        }
                    }
                    await tunnel.SendJson(new { t = "progress", sid, done, total = total > 0 ? total : done });
                }
                File.Move(tmp, final);
                await Virsh("pool-refresh", pool);
                await tunnel.CloseStream(sid, null, 0);
            }
            catch (Exception ex)
            {
                try { File.Delete(tmp); } catch { }
                try { await tunnel.CloseStream(sid, ex is OperationCanceledException ? "Cancelled" : ex.Message, 1); } catch { }
            }
        });
        return new CancelHandler(cts);
    }

    private sealed class CancelHandler(CancellationTokenSource cts) : IStreamHandler
    {
        public Task OnData(ReadOnlyMemory<byte> data) => Task.CompletedTask;
        public void Close() { try { cts.Cancel(); } catch { } }
    }

    // ---------------- Networks ----------------

    private static async Task<object?> NetList()
    {
        var arr = new JsonArray();
        if (!Available) return arr;
        foreach (var name in Lines((await Virsh("net-list", "--all", "--name")).Out))
        {
            var info = InfoMap((await Virsh("net-info", name)).Out);
            var xr = await Virsh("net-dumpxml", name);
            var x = xr.Ok ? XDocument.Parse(xr.Out).Root : null;
            var ips = new JsonArray();
            foreach (var ip in x?.Elements("ip") ?? [])
            {
                var range = ip.Element("dhcp")?.Element("range");
                ips.Add(new JsonObject
                {
                    ["family"] = (string?)ip.Attribute("family") ?? "ipv4",
                    ["address"] = (string?)ip.Attribute("address"),
                    ["prefix"] = (string?)ip.Attribute("prefix"),
                    ["netmask"] = (string?)ip.Attribute("netmask"),
                    ["dhcpStart"] = (string?)range?.Attribute("start"),
                    ["dhcpEnd"] = (string?)range?.Attribute("end"),
                });
            }
            arr.Add(new JsonObject
            {
                ["name"] = name,
                ["uuid"] = info.GetValueOrDefault("UUID"),
                ["active"] = info.GetValueOrDefault("Active") == "yes",
                ["persistent"] = info.GetValueOrDefault("Persistent") == "yes",
                ["autostart"] = info.GetValueOrDefault("Autostart") == "yes",
                ["bridge"] = info.GetValueOrDefault("Bridge"),
                ["forward"] = (string?)x?.Element("forward")?.Attribute("mode") ?? "isolated",
                ["forwardDev"] = (string?)x?.Element("forward")?.Attribute("dev"),
                ["ips"] = ips,
            });
        }
        return arr;
    }

    private static async Task NetCreate(JsonElement p)
    {
        string name = Guard.Name(p.Req("name"), "network name");
        string mode = p.Str("mode") ?? "nat";
        if (mode is not ("nat" or "route" or "isolated" or "open" or "bridge")) throw new DaemonException("Unsupported forward mode");
        var net = new XElement("network", new XElement("name", name));
        if (mode == "bridge")
        {
            net.Add(new XElement("forward", new XAttribute("mode", "bridge")));
            net.Add(new XElement("bridge", new XAttribute("name", Guard.Name(p.Req("bridge"), "bridge"))));
        }
        else
        {
            if (mode != "isolated")
            {
                var fwd = new XElement("forward", new XAttribute("mode", mode));
                if (p.Str("forwardDev") is { Length: > 0 } dev) fwd.SetAttributeValue("dev", Guard.Name(dev, "device"));
                net.Add(fwd);
            }
            net.Add(new XElement("bridge", new XAttribute("stp", "on"), new XAttribute("delay", "0")));
            if (p.Str("ipv4") is { Length: > 0 } cidr)
            {
                var parts = cidr.Split('/');
                if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var addr) || !int.TryParse(parts[1], out var prefix) || prefix < 8 || prefix > 30)
                    throw new DaemonException("ipv4 must look like 192.168.150.1/24");
                var ip = new XElement("ip", new XAttribute("address", addr.ToString()), new XAttribute("prefix", prefix));
                if (p.Bool("dhcp", true))
                {
                    string start = p.Str("dhcpStart") ?? "", end = p.Str("dhcpEnd") ?? "";
                    if (!IPAddress.TryParse(start, out _) || !IPAddress.TryParse(end, out _))
                    {
                        var b = addr.GetAddressBytes();
                        start = $"{b[0]}.{b[1]}.{b[2]}.100"; end = $"{b[0]}.{b[1]}.{b[2]}.254";
                    }
                    ip.Add(new XElement("dhcp", new XElement("range", new XAttribute("start", start), new XAttribute("end", end))));
                }
                net.Add(ip);
            }
        }
        var tmp = Path.Combine(Path.GetTempPath(), $"cc-net-{Guid.NewGuid():N}.xml");
        try
        {
            await File.WriteAllTextAsync(tmp, net.ToString());
            (await Virsh("net-define", tmp)).EnsureOk("net-define");
        }
        finally { try { File.Delete(tmp); } catch { } }
        if (p.Bool("start", true)) (await Virsh("net-start", name)).EnsureOk("net-start");
        if (p.Bool("autostart", true)) await Virsh("net-autostart", name);
    }

    private static async Task NetAction(string name, string action)
    {
        string[] args = action switch
        {
            "start" => ["net-start", name],
            "stop" => ["net-destroy", name],
            "autostart-on" => ["net-autostart", name],
            "autostart-off" => ["net-autostart", name, "--disable"],
            "delete" => ["net-undefine", name],
            _ => throw new DaemonException($"Unknown network action '{action}'"),
        };
        if (action == "delete") await Virsh("net-destroy", name);
        (await Virsh(args)).EnsureOk($"network {action}");
    }

    private static async Task<object?> NetLeases(string name)
    {
        var arr = new JsonArray();
        var r = await Virsh("net-dhcp-leases", name);
        foreach (var line in r.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (f.Length < 6 || !f[0].Contains('-')) continue;
            arr.Add(new JsonObject
            {
                ["expires"] = $"{f[0]} {f[1]}",
                ["mac"] = f[2],
                ["protocol"] = f[3],
                ["address"] = f[4],
                ["hostname"] = f[5] == "-" ? null : f[5],
            });
        }
        return arr;
    }
}
