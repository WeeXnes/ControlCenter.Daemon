using System.Diagnostics;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>
/// QEMU/KVM management through virsh against qemu:///system, in the spirit of cockpit-machines.
/// Domain configuration is edited as XML and re-defined, the same way virt-manager and Cockpit do it.
/// </summary>
public static partial class Libvirt
{
    public const string Uri = "qemu:///system";

    private static readonly string[] StateNames = ["nostate", "running", "blocked", "paused", "shutdown", "shutoff", "crashed", "pmsuspended"];

    private sealed class Prev { public long CpuTime; public long Rx; public long Tx; public long Rd; public long Wr; public long At; }
    private static readonly Dictionary<string, Prev> _prev = new();
    private static readonly Dictionary<string, (XDocument xml, long at)> _xmlCache = new();
    private static readonly Dictionary<string, (JsonArray ips, long at)> _ipCache = new();

    public static bool Available => Cmd.Has("virsh");

    public static async Task<CmdResult> Virsh(params string[] args) => await Virsh(30_000, args);

    public static async Task<CmdResult> Virsh(int timeoutMs, params string[] args)
    {
        var virsh = Cmd.Which("virsh") ?? throw new DaemonException("libvirt (virsh) is not installed on this node");
        return await Cmd.Run(virsh, new[] { "-c", Uri, "-q" }.Concat(args), timeoutMs);
    }

    public static async Task<string> VirshOk(string what, params string[] args) => (await Virsh(args)).EnsureOk(what).Out;

    public static void Register()
    {
        Registry.Add("vm.list", async _ => await List());
        Registry.Add("vm.get", async p => await Get(p.Req("uuid")));
        Registry.Add("vm.action", async p => { await Action(p.Req("uuid"), p.Req("action")); return null; });
        Registry.Add("vm.delete", async p => { await Delete(p.Req("uuid"), p.Strs("removeStorage")); return null; });
        Registry.Add("vm.create", async p => await Create(p));
        Registry.Add("vm.clone", async p => { await Clone(p.Req("uuid"), Guard.Name(p.Req("name"), "VM name")); return null; });
        Registry.Add("vm.xml", async p => await DumpXml(p.Req("uuid"), inactive: true));
        Registry.Add("vm.defineXml", async p => { await DefineXml(p.Req("uuid"), p.Req("xml")); return null; });
        Registry.Add("vm.update", async p => { await Update(p.Req("uuid"), p); return null; });
        Registry.Add("vm.disk.add", async p => { await DiskAdd(p.Req("uuid"), p); return null; });
        Registry.Add("vm.disk.remove", async p => { await DiskRemove(p.Req("uuid"), p.Req("target"), p.Bool("deleteVolume")); return null; });
        Registry.Add("vm.disk.media", async p => { await ChangeMedia(p.Req("uuid"), p.Req("target"), p.Str("path")); return null; });
        Registry.Add("vm.nic.add", async p => { await NicAdd(p.Req("uuid"), p); return null; });
        Registry.Add("vm.nic.remove", async p => { await NicRemove(p.Req("uuid"), p.Req("mac")); return null; });
        Registry.Add("vm.nic.update", async p => { await NicUpdate(p.Req("uuid"), p); return null; });
        Registry.Add("vm.snapshot.list", async p => await SnapshotList(p.Req("uuid")));
        Registry.Add("vm.snapshot.create", async p => { await SnapshotCreate(p.Req("uuid"), p); return null; });
        Registry.Add("vm.snapshot.revert", async p => { await VirshOk("snapshot-revert", "snapshot-revert", await NameOf(p.Req("uuid")), Guard.Name(p.Req("name"), "snapshot")); Invalidate(); return null; });
        Registry.Add("vm.snapshot.delete", async p => { await VirshOk("snapshot-delete", "snapshot-delete", await NameOf(p.Req("uuid")), Guard.Name(p.Req("name"), "snapshot")); return null; });
        Registry.Add("vm.sendKey", async p => { await SendKey(p.Req("uuid"), p.Strs("keys")); return null; });
        Registry.Add("virt.host", async _ => await HostCaps());
        Registry.Add("virt.osList", async _ => await OsList());
        Registry.Add("virt.isos", async _ => await IsoCandidates());
        RegisterStorage();
        RegisterPinning();

        Registry.Stream("vnc", OpenVnc);
        Registry.Stream("serial", OpenSerial);
    }

    public static void Invalidate(string? name = null)
    {
        lock (_xmlCache)
        {
            if (name == null) _xmlCache.Clear();
            else _xmlCache.Remove(name);
        }
    }

    // ---------------- Listing ----------------

    /// <summary>One cheap call for every domain's live stats plus cached XML for configuration.</summary>
    public static async Task<JsonArray> List()
    {
        var arr = new JsonArray();
        if (!Available) return arr;
        var stats = await Virsh(15_000, "domstats", "--raw", "--state", "--cpu-total", "--balloon", "--vcpu", "--interface", "--block");
        if (!stats.Ok) throw new DaemonException("Could not query libvirt: " + stats.Err.Trim());
        var autostart = (await Virsh("list", "--all", "--autostart", "--name")).Out.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet();
        var persistent = (await Virsh("list", "--all", "--persistent", "--name")).Out.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet();

        foreach (var (name, kv) in ParseDomstats(stats.Out))
        {
            var xml = await CachedXml(name, kv.GetValueOrDefault("state.state") == "1");
            if (xml == null) continue;
            arr.Add(Summarize(name, kv, xml, autostart.Contains(name), persistent.Contains(name)));
        }
        return arr;
    }

    private static List<(string name, Dictionary<string, string> kv)> ParseDomstats(string text)
    {
        var res = new List<(string, Dictionary<string, string>)>();
        Dictionary<string, string>? cur = null;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("Domain: "))
            {
                cur = new Dictionary<string, string>();
                res.Add((line[8..].Trim('\'', ' '), cur));
            }
            else if (cur != null && line.Contains('='))
            {
                int i = line.IndexOf('=');
                cur[line[..i]] = line[(i + 1)..];
            }
        }
        return res;
    }

    private static async Task<XDocument?> CachedXml(string name, bool running)
    {
        lock (_xmlCache)
        {
            // Running domains change port/IP assignments, so they're refreshed more often.
            if (_xmlCache.TryGetValue(name, out var c) && Environment.TickCount64 - c.at < (running ? 15_000 : 60_000)) return c.xml;
        }
        var r = await Virsh("dumpxml", name);
        if (!r.Ok) return null;
        var doc = XDocument.Parse(r.Out);
        lock (_xmlCache) _xmlCache[name] = (doc, Environment.TickCount64);
        return doc;
    }

    private static long L(Dictionary<string, string> kv, string k) => kv.TryGetValue(k, out var v) && long.TryParse(v, out var l) ? l : 0;

    private static JsonObject Summarize(string name, Dictionary<string, string> kv, XDocument xml, bool autostart, bool persistent)
    {
        var d = xml.Root!;
        string uuid = d.Element("uuid")?.Value ?? "";
        int stateCode = (int)L(kv, "state.state");
        string state = stateCode >= 0 && stateCode < StateNames.Length ? StateNames[stateCode] : "unknown";
        int vcpus = (int)(L(kv, "vcpu.current") is long vc and > 0 ? vc : long.TryParse(d.Element("vcpu")?.Value, out var x) ? x : 1);
        long memKiB = KiB(d.Element("currentMemory")) is long cm and > 0 ? cm : KiB(d.Element("memory")) ?? 0;
        long maxMemKiB = KiB(d.Element("memory")) ?? memKiB;

        // Rates from deltas against the previous poll.
        long now = Stopwatch.GetTimestamp();
        long cpuTime = L(kv, "cpu.time");
        long rx = 0, tx = 0, rd = 0, wr = 0;
        for (int i = 0; i < L(kv, "net.count"); i++) { rx += L(kv, $"net.{i}.rx.bytes"); tx += L(kv, $"net.{i}.tx.bytes"); }
        for (int i = 0; i < L(kv, "block.count"); i++) { rd += L(kv, $"block.{i}.rd.bytes"); wr += L(kv, $"block.{i}.wr.bytes"); }
        double cpuPct = 0, rxRate = 0, txRate = 0, rdRate = 0, wrRate = 0;
        lock (_prev)
        {
            if (_prev.TryGetValue(uuid, out var p) && p.At > 0)
            {
                double dt = (now - p.At) / (double)Stopwatch.Frequency;
                if (dt > 0.2)
                {
                    cpuPct = Math.Clamp((cpuTime - p.CpuTime) / (dt * 1e9 * Math.Max(1, vcpus)) * 100.0, 0, 100);
                    rxRate = Math.Max(0, (rx - p.Rx) / dt); txRate = Math.Max(0, (tx - p.Tx) / dt);
                    rdRate = Math.Max(0, (rd - p.Rd) / dt); wrRate = Math.Max(0, (wr - p.Wr) / dt);
                }
            }
            _prev[uuid] = new Prev { CpuTime = cpuTime, Rx = rx, Tx = tx, Rd = rd, Wr = wr, At = now };
        }

        long balloonCur = L(kv, "balloon.current"), balloonUnused = L(kv, "balloon.unused"), balloonAvail = L(kv, "balloon.available");
        long memUsedKiB = balloonAvail > 0 && balloonUnused > 0 ? balloonAvail - balloonUnused : L(kv, "balloon.rss");

        var os = d.Element("os");
        var graphics = d.Element("devices")?.Elements("graphics").Select(g => new JsonObject
        {
            ["type"] = (string?)g.Attribute("type"),
            ["port"] = int.TryParse((string?)g.Attribute("port"), out var gp) ? gp : -1,
            ["listen"] = (string?)g.Attribute("listen") ?? (string?)g.Element("listen")?.Attribute("address"),
        }).ToArray() ?? [];

        var o = new JsonObject
        {
            ["uuid"] = uuid,
            ["name"] = name,
            ["title"] = d.Element("title")?.Value,
            ["description"] = d.Element("description")?.Value,
            ["state"] = state,
            ["autostart"] = autostart,
            ["persistent"] = persistent,
            ["vcpus"] = vcpus,
            ["maxVcpus"] = int.TryParse(d.Element("vcpu")?.Value, out var mv) ? mv : vcpus,
            ["memory"] = memKiB * 1024,
            ["maxMemory"] = maxMemKiB * 1024,
            ["memoryUsed"] = Math.Max(0, memUsedKiB) * 1024,
            ["cpu"] = Math.Round(cpuPct, 1),
            ["rxRate"] = (long)rxRate,
            ["txRate"] = (long)txRate,
            ["diskReadRate"] = (long)rdRate,
            ["diskWriteRate"] = (long)wrRate,
            ["firmware"] = FirmwareOf(os),
            ["machine"] = (string?)os?.Element("type")?.Attribute("machine"),
            ["arch"] = (string?)os?.Element("type")?.Attribute("arch"),
            ["osId"] = OsinfoId(d),
            ["graphics"] = new JsonArray(graphics),
            ["pinning"] = PinningOf(d),
            ["macs"] = new JsonArray(Nics(d).Select(n => (JsonNode?)n["mac"]!.DeepClone()).ToArray()),
            ["ips"] = CachedIps(name, uuid, state == "running"),
        };
        return o;
    }

    private static JsonArray CachedIps(string name, string uuid, bool running)
    {
        if (!running) return new JsonArray();
        lock (_ipCache)
        {
            if (_ipCache.TryGetValue(uuid, out var c) && Environment.TickCount64 - c.at < 30_000) return (JsonArray)c.ips.DeepClone();
            _ipCache[uuid] = (c.ips ?? new JsonArray(), Environment.TickCount64);
        }
        // Refreshed in the background so a slow guest agent never stalls the list.
        _ = Task.Run(async () =>
        {
            var ips = await DomIfAddr(name);
            lock (_ipCache) _ipCache[uuid] = (ips, Environment.TickCount64);
        });
        lock (_ipCache) return (JsonArray)_ipCache[uuid].ips.DeepClone();
    }

    private static async Task<JsonArray> DomIfAddr(string name)
    {
        var arr = new JsonArray();
        foreach (var source in new[] { "lease", "agent", "arp" })
        {
            var r = await Virsh(5000, "domifaddr", name, "--source", source);
            if (!r.Ok) continue;
            foreach (var line in r.Out.Split('\n'))
            {
                var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (f.Length >= 4 && f[3].Contains('/') && !f[3].StartsWith("127.") && !f[3].StartsWith("::1") && !f[3].StartsWith("fe80"))
                    arr.Add(new JsonObject { ["iface"] = f[0], ["mac"] = f[1] == "-" ? null : f[1], ["family"] = f[2], ["addr"] = f[3], ["source"] = source });
            }
            if (arr.Count > 0) break;
        }
        return arr;
    }

    private static long? KiB(XElement? e)
    {
        if (e == null || !long.TryParse(e.Value, out var v)) return null;
        return ((string?)e.Attribute("unit") ?? "KiB") switch
        {
            "b" or "bytes" => v / 1024,
            "KB" => v * 1000 / 1024,
            "MiB" or "M" => v * 1024,
            "MB" => v * 1000 * 1000 / 1024,
            "GiB" or "G" => v * 1024 * 1024,
            "GB" => v * 1000L * 1000 * 1000 / 1024,
            _ => v,
        };
    }

    private static string FirmwareOf(XElement? os)
    {
        if (os == null) return "bios";
        if ((string?)os.Attribute("firmware") == "efi") return "uefi";
        var loader = os.Element("loader");
        if (loader != null && ((string?)loader.Attribute("type") == "pflash" || loader.Value.Contains("OVMF", StringComparison.OrdinalIgnoreCase) || loader.Value.Contains("edk2", StringComparison.OrdinalIgnoreCase))) return "uefi";
        return "bios";
    }

    private static readonly XNamespace OsinfoNs = "http://libosinfo.org/xmlns/libvirt/domain/1.0";

    private static string? OsinfoId(XElement d) => (string?)d.Element("metadata")?.Element(OsinfoNs + "libosinfo")?.Element(OsinfoNs + "os")?.Attribute("id");

    // ---------------- Details ----------------

    public static async Task<string> NameOf(string uuid)
    {
        Guard.Uuid(uuid);
        var r = await Virsh("domname", uuid);
        if (!r.Ok) throw new DaemonException("Virtual machine not found");
        return r.Out.Trim();
    }

    public static async Task<JsonObject> Get(string uuid)
    {
        var name = await NameOf(uuid);
        Invalidate(name);
        var list = await List();
        var summary = list.FirstOrDefault(v => v?["uuid"]?.GetValue<string>() == uuid) as JsonObject
                      ?? throw new DaemonException("Virtual machine not found");
        var live = XDocument.Parse(await VirshOk("dumpxml", "dumpxml", name));
        var inactive = XDocument.Parse(await VirshOk("dumpxml", "dumpxml", "--inactive", name));
        var d = live.Root!;
        var devices = d.Element("devices");
        summary = (JsonObject)summary.DeepClone();
        summary["disks"] = new JsonArray((await Disks(name, d)).ToArray());
        summary["nics"] = new JsonArray(Nics(d).ToArray());
        summary["boot"] = new JsonArray(inactive.Root!.Element("os")?.Elements("boot").Select(b => (JsonNode?)JsonValue.Create((string?)b.Attribute("dev"))).ToArray() ?? []);
        summary["bootMenu"] = (string?)inactive.Root!.Element("os")?.Element("bootmenu")?.Attribute("enable") == "yes";
        summary["cpuMode"] = (string?)inactive.Root!.Element("cpu")?.Attribute("mode") ?? "default";
        summary["hasSerial"] = devices?.Elements("serial").Any() == true || devices?.Elements("console").Any() == true;
        summary["hasVnc"] = devices?.Elements("graphics").Any(g => (string?)g.Attribute("type") == "vnc") == true;
        summary["hasAgent"] = devices?.Elements("channel").Any(c => (string?)c.Element("target")?.Attribute("name") == "org.qemu.guest_agent.0") == true;
        summary["hasTpm"] = devices?.Elements("tpm").Any() == true;
        summary["videoModel"] = (string?)devices?.Element("video")?.Element("model")?.Attribute("type");
        summary["pendingChanges"] = HasPendingChanges(live, inactive);
        summary["ips"] = await DomIfAddr(name);
        return summary;
    }

    private static bool HasPendingChanges(XDocument live, XDocument inactive)
    {
        // Settings saved with --config that only apply after the next boot.
        var a = live.Root!; var b = inactive.Root!;
        return a.Element("vcpu")?.Value != b.Element("vcpu")?.Value
            || KiB(a.Element("memory")) != KiB(b.Element("memory"))
            || a.Element("devices")?.Elements("disk").Count() != b.Element("devices")?.Elements("disk").Count()
            || a.Element("devices")?.Elements("interface").Count() != b.Element("devices")?.Elements("interface").Count();
    }

    private static async Task<List<JsonNode?>> Disks(string name, XElement d)
    {
        var list = new List<JsonNode?>();
        foreach (var disk in d.Element("devices")?.Elements("disk") ?? [])
        {
            var target = (string?)disk.Element("target")?.Attribute("dev") ?? "";
            var src = disk.Element("source");
            string? path = (string?)src?.Attribute("file") ?? (string?)src?.Attribute("dev") ?? (string?)src?.Attribute("name");
            string? pool = (string?)src?.Attribute("pool"), vol = (string?)src?.Attribute("volume");
            long capacity = 0, allocation = 0;
            if (path != null || vol != null)
            {
                var info = await Virsh(5000, "domblkinfo", name, target);
                foreach (var line in info.Out.Split('\n'))
                {
                    var f = line.Split(':', 2, StringSplitOptions.TrimEntries);
                    if (f.Length < 2) continue;
                    if (f[0] == "Capacity") long.TryParse(f[1], out capacity);
                    if (f[0] == "Allocation") long.TryParse(f[1], out allocation);
                }
            }
            list.Add(new JsonObject
            {
                ["target"] = target,
                ["bus"] = (string?)disk.Element("target")?.Attribute("bus"),
                ["device"] = (string?)disk.Attribute("device") ?? "disk",
                ["type"] = (string?)disk.Attribute("type"),
                ["format"] = (string?)disk.Element("driver")?.Attribute("type"),
                ["cache"] = (string?)disk.Element("driver")?.Attribute("cache"),
                ["path"] = path,
                ["pool"] = pool,
                ["volume"] = vol,
                ["readonly"] = disk.Element("readonly") != null,
                ["capacity"] = capacity,
                ["allocation"] = allocation,
            });
        }
        return list;
    }

    private static IEnumerable<JsonObject> Nics(XElement d)
    {
        foreach (var nic in d.Element("devices")?.Elements("interface") ?? [])
        {
            var src = nic.Element("source");
            yield return new JsonObject
            {
                ["type"] = (string?)nic.Attribute("type"),
                ["mac"] = ((string?)nic.Element("mac")?.Attribute("address") ?? "").ToLowerInvariant(),
                ["source"] = (string?)src?.Attribute("network") ?? (string?)src?.Attribute("bridge") ?? (string?)src?.Attribute("dev"),
                ["model"] = (string?)nic.Element("model")?.Attribute("type"),
                ["target"] = (string?)nic.Element("target")?.Attribute("dev"),
                ["link"] = (string?)nic.Element("link")?.Attribute("state") ?? "up",
            };
        }
    }

    // ---------------- Power ----------------

    public static async Task Action(string uuid, string action)
    {
        var name = await NameOf(uuid);
        string[] args = action switch
        {
            "start" => ["start", name],
            "shutdown" => ["shutdown", name],
            "forceoff" => ["destroy", name],
            "reboot" => ["reboot", name],
            "reset" => ["reset", name],
            "pause" => ["suspend", name],
            "resume" => ["resume", name],
            "autostart-on" => ["autostart", name],
            "autostart-off" => ["autostart", "--disable", name],
            "save" => ["managedsave", name],
            _ => throw new DaemonException($"Unknown VM action '{action}'"),
        };
        (await Virsh(120_000, args)).EnsureOk(action);
        Invalidate(name);
    }

    public static async Task Delete(string uuid, List<string> removeStorage)
    {
        var name = await NameOf(uuid);
        var xml = XDocument.Parse(await VirshOk("dumpxml", "dumpxml", "--inactive", name));
        var known = xml.Root!.Element("devices")?.Elements("disk")
            .Select(d => (string?)d.Element("source")?.Attribute("file") ?? (string?)d.Element("source")?.Attribute("dev"))
            .Where(p => p != null).ToHashSet() ?? [];

        var state = (await Virsh("domstate", name)).Out.Trim();
        if (state is "running" or "paused" or "in shutdown") await Virsh("destroy", name);

        var undefine = new List<string> { "undefine", name, "--managed-save", "--snapshots-metadata" };
        if (FirmwareOf(xml.Root!.Element("os")) == "uefi") undefine.Add("--nvram");
        var r = await Virsh(undefine.ToArray());
        if (!r.Ok && undefine.Contains("--nvram"))
        {
            undefine.Remove("--nvram");
            undefine.Add("--keep-nvram");
            r = await Virsh(undefine.ToArray());
        }
        r.EnsureOk("undefine");

        // Only disks that belonged to this VM may be deleted.
        foreach (var path in removeStorage.Where(known.Contains))
        {
            var del = await Virsh("vol-delete", path!);
            if (!del.Ok && File.Exists(path)) File.Delete(path);
        }
        Invalidate(name);
    }

    public static async Task Clone(string uuid, string newName)
    {
        var name = await NameOf(uuid);
        var vc = Cmd.Which("virt-clone") ?? throw new DaemonException("virt-clone (virt-install package) is required to clone");
        (await Cmd.Run(vc, ["--connect", Uri, "--original", name, "--name", newName, "--auto-clone"], 30 * 60_000)).EnsureOk("virt-clone");
    }

    public static async Task SendKey(string uuid, List<string> keys)
    {
        var name = await NameOf(uuid);
        if (keys.Count == 0 || keys.Count > 8 || keys.Any(k => !k.All(c => char.IsLetterOrDigit(c) || c == '_'))) throw new DaemonException("Invalid keys");
        (await Virsh(new[] { "send-key", name, "--codeset", "linux" }.Concat(keys).ToArray())).EnsureOk("send-key");
    }

    // ---------------- Consoles ----------------

    private sealed class SocketRelay(Tunnel tunnel, uint sid, Socket socket) : IStreamHandler
    {
        private readonly NetworkStream _ns = new(socket, ownsSocket: true);
        private int _closed;

        public void Start()
        {
            _ = Task.Run(async () =>
            {
                var buf = new byte[65536];
                try
                {
                    int n;
                    while ((n = await _ns.ReadAsync(buf, tunnel.Token)) > 0)
                        await tunnel.SendBinary(sid, buf.AsMemory(0, n));
                }
                catch { }
                if (Interlocked.Exchange(ref _closed, 1) == 0)
                {
                    try { await tunnel.CloseStream(sid); } catch { }
                    _ns.Dispose();
                }
            });
        }

        public async Task OnData(ReadOnlyMemory<byte> data) => await _ns.WriteAsync(data);

        public void Close()
        {
            if (Interlocked.Exchange(ref _closed, 1) == 0) _ns.Dispose();
        }
    }

    private static async Task<IStreamHandler> OpenVnc(Tunnel tunnel, uint sid, JsonElement p)
    {
        var name = await NameOf(p.Req("uuid"));
        var xml = XDocument.Parse(await VirshOk("dumpxml", "dumpxml", name));
        var g = xml.Root!.Element("devices")?.Elements("graphics").FirstOrDefault(x => (string?)x.Attribute("type") == "vnc")
                ?? throw new DaemonException("This VM has no VNC graphics device");
        Socket socket;
        var sockPath = (string?)g.Attribute("socket") ?? (string?)g.Element("listen")?.Attribute("socket");
        if (!string.IsNullOrEmpty(sockPath))
        {
            socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(sockPath));
        }
        else
        {
            if (!int.TryParse((string?)g.Attribute("port"), out int port) || port <= 0) throw new DaemonException("The VM is not running, so its console isn't available");
            string listen = (string?)g.Attribute("listen") ?? (string?)g.Element("listen")?.Attribute("address") ?? "127.0.0.1";
            if (listen is "0.0.0.0" or "::" or "" ) listen = "127.0.0.1";
            socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            await socket.ConnectAsync(listen, port);
        }
        var relay = new SocketRelay(tunnel, sid, socket);
        relay.Start();
        return relay;
    }

    private static async Task<IStreamHandler> OpenSerial(Tunnel tunnel, uint sid, JsonElement p)
    {
        var name = await NameOf(p.Req("uuid"));
        var virsh = Cmd.Which("virsh")!;
        var pty = Pty.Start([virsh, "-c", Uri, "console", name, "--force"], p.Int("cols") ?? 80, p.Int("rows") ?? 24);
        return Terminal.Attach(tunnel, sid, pty);
    }

    // ---------------- Host / catalog ----------------

    private static async Task<object?> HostCaps()
    {
        var caps = await Virsh("domcapabilities");
        bool efi = false; int maxVcpus = 0;
        var loaders = new JsonArray();
        if (caps.Ok)
        {
            var x = XDocument.Parse(caps.Out).Root!;
            int.TryParse((string?)x.Element("vcpu")?.Attribute("max"), out maxVcpus);
            var fw = x.Element("os")?.Elements("enum").FirstOrDefault(e => (string?)e.Attribute("name") == "firmware");
            efi = fw?.Elements("value").Any(v => v.Value == "efi") == true;
            foreach (var l in x.Element("os")?.Element("loader")?.Elements("value") ?? []) loaders.Add(l.Value);
            if (loaders.Count > 0) efi = true;
        }
        var nodeinfo = await Virsh("nodeinfo");
        var libv = await Virsh("version", "--daemon");
        return new JsonObject
        {
            ["uefi"] = efi,
            ["loaders"] = loaders,
            ["maxVcpus"] = maxVcpus,
            ["nodeinfo"] = nodeinfo.Out.Trim(),
            ["version"] = libv.Out.Trim(),
            ["virtClone"] = Cmd.Has("virt-clone"),
            ["arch"] = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant(),
            ["kvm"] = File.Exists("/dev/kvm"),
        };
    }

    private static JsonArray? _osCache;

    private static async Task<object?> OsList()
    {
        if (_osCache != null) return _osCache;
        var arr = new JsonArray();
        if (Cmd.Has("osinfo-query"))
        {
            var r = await Cmd.Run("osinfo-query", ["os", "--fields=short-id,name,version,family,vendor,release-date,eol-date,id"], 20_000);
            if (r.Ok)
            {
                foreach (var line in r.Out.Split('\n').Skip(2))
                {
                    var f = line.Split('|').Select(s => s.Trim()).ToArray();
                    if (f.Length < 8 || f[0].Length == 0) continue;
                    arr.Add(new JsonObject
                    {
                        ["shortId"] = f[0], ["name"] = f[1], ["version"] = f[2], ["family"] = f[3],
                        ["vendor"] = f[4], ["releaseDate"] = f[5], ["eolDate"] = f[6], ["id"] = f[7],
                    });
                }
            }
        }
        _osCache = arr;
        return arr;
    }

    private static async Task<object?> IsoCandidates()
    {
        // ISOs in every storage pool plus a few common download folders.
        var list = new JsonArray();
        var seen = new HashSet<string>();
        var dirs = new List<string> { "/var/lib/libvirt/images", "/var/lib/libvirt/boot" };
        foreach (var pool in (await Virsh("pool-list", "--all", "--name")).Out.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var xml = await Virsh("pool-dumpxml", pool);
            if (!xml.Ok) continue;
            var path = XDocument.Parse(xml.Out).Root?.Element("target")?.Element("path")?.Value;
            if (!string.IsNullOrEmpty(path)) dirs.Add(path);
        }
        try { dirs.AddRange(Directory.GetDirectories("/home").Select(h => Path.Combine(h, "Downloads"))); } catch { }
        foreach (var dir in dirs.Distinct())
        {
            try
            {
                if (!Directory.Exists(dir)) continue;
                foreach (var f in Directory.EnumerateFiles(dir, "*", new EnumerationOptions { RecurseSubdirectories = false, IgnoreInaccessible = true }))
                {
                    var ext = Path.GetExtension(f).ToLowerInvariant();
                    if (ext is not (".iso" or ".img" or ".qcow2" or ".raw")) continue;
                    if (!seen.Add(f)) continue;
                    var fi = new FileInfo(f);
                    list.Add(new JsonObject { ["path"] = f, ["name"] = fi.Name, ["size"] = fi.Length, ["kind"] = ext == ".iso" ? "iso" : "disk" });
                }
            }
            catch { }
        }
        return list;
    }

    // ---------------- Snapshots ----------------

    private static async Task<object?> SnapshotList(string uuid)
    {
        var name = await NameOf(uuid);
        var arr = new JsonArray();
        var names = (await Virsh("snapshot-list", name, "--name")).Out.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var current = (await Virsh("snapshot-current", name, "--name")).Out.Trim();
        foreach (var s in names.Take(100))
        {
            var x = await Virsh("snapshot-dumpxml", name, s);
            if (!x.Ok) continue;
            var r = XDocument.Parse(x.Out).Root!;
            arr.Add(new JsonObject
            {
                ["name"] = s,
                ["description"] = r.Element("description")?.Value,
                ["state"] = r.Element("state")?.Value,
                ["createdAt"] = long.TryParse(r.Element("creationTime")?.Value, out var ct) ? ct : 0,
                ["parent"] = r.Element("parent")?.Element("name")?.Value,
                ["current"] = s == current,
                ["memory"] = (string?)r.Element("memory")?.Attribute("snapshot") is "internal" or "external",
            });
        }
        return arr;
    }

    private static async Task SnapshotCreate(string uuid, JsonElement p)
    {
        var name = await NameOf(uuid);
        var snap = Guard.Name(p.Str("name") ?? $"snap-{DateTime.UtcNow:yyyyMMdd-HHmmss}", "snapshot name");
        var args = new List<string> { "snapshot-create-as", name, "--name", snap, "--atomic" };
        var desc = p.Str("description");
        if (!string.IsNullOrWhiteSpace(desc)) { args.Add("--description"); args.Add(desc.Length > 500 ? desc[..500] : desc); }
        if (p.Bool("diskOnly")) args.Add("--disk-only");
        (await Virsh(10 * 60_000, args.ToArray())).EnsureOk("snapshot-create");
    }
}
