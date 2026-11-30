using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>Collects live host metrics from /proc and /sys. Rates are computed here from counter deltas.</summary>
public static class Telemetry
{
    private record struct CpuSample(long Idle, long Total);
    private record struct NetSample(long Rx, long Tx, long RxPk, long TxPk);
    private record struct DiskSample(long ReadSectors, long WriteSectors, long IoMs);

    private static CpuSample _cpu;
    private static readonly Dictionary<int, CpuSample> _cores = new();
    private static readonly Dictionary<string, NetSample> _net = new();
    private static readonly Dictionary<string, DiskSample> _disk = new();
    private static readonly Dictionary<int, long> _procTicks = new();
    private static readonly Dictionary<int, double> _procCpu = new();
    private static long _lastSampleTicks;
    private static JsonArray? _linkCache;
    private static long _linkCacheAt;
    private static Dictionary<int, string>? _users;

    public static void Register()
    {
        Registry.Add("host.info", _ => Task.FromResult<object?>(HostInfo()));
        Registry.Add("host.processes", p => Task.FromResult<object?>(Processes(p.Int("limit") ?? 200, true)));
        Registry.Add("host.kill", async p =>
        {
            int pid = p.Int("pid") ?? throw new DaemonException("Missing pid");
            if (pid <= 1) throw new DaemonException("Refusing to signal PID 0/1");
            string sig = p.Str("signal") ?? "TERM";
            if (sig is not ("TERM" or "KILL" or "HUP" or "INT" or "STOP" or "CONT")) throw new DaemonException("Unsupported signal");
            (await Cmd.Run("kill", "-s", sig, pid.ToString())).EnsureOk("kill");
            return null;
        });
        Registry.Add("network.details", async _ => await NetworkDetails());
    }

    public static JsonObject HostInfo()
    {
        var os = ReadOsRelease();
        return new JsonObject
        {
            ["hostname"] = Environment.MachineName,
            ["os"] = os.GetValueOrDefault("PRETTY_NAME") ?? System.Runtime.InteropServices.RuntimeInformation.OSDescription,
            ["osId"] = os.GetValueOrDefault("ID") ?? "",
            ["kernel"] = ReadTrim("/proc/sys/kernel/osrelease"),
            ["arch"] = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant(),
            ["cpuModel"] = CpuModel(),
            ["cpuThreads"] = Environment.ProcessorCount,
            ["bootTime"] = BootTime(),
            ["daemonVersion"] = Tunnel.Version,
            ["identity"] = Identity(),
            ["capabilities"] = Capabilities(),
        };
    }

    public static JsonObject Identity()
    {
        // libvirt sets the guest's SMBIOS system UUID to the domain UUID, so a daemon inside a
        // VM can be matched to the VM on its hypervisor.
        var macs = new JsonArray();
        try
        {
            foreach (var dir in Directory.GetDirectories("/sys/class/net"))
            {
                var name = Path.GetFileName(dir);
                if (name == "lo" || !Directory.Exists(Path.Combine(dir, "device"))) continue;
                var mac = ReadTrim(Path.Combine(dir, "address"));
                if (mac.Length == 17 && mac != "00:00:00:00:00:00") macs.Add(mac.ToLowerInvariant());
            }
        }
        catch { }
        return new JsonObject
        {
            ["productUuid"] = ReadTrim("/sys/class/dmi/id/product_uuid").ToLowerInvariant(),
            ["productName"] = ReadTrim("/sys/class/dmi/id/product_name"),
            ["sysVendor"] = ReadTrim("/sys/class/dmi/id/sys_vendor"),
            ["boardVendor"] = ReadTrim("/sys/class/dmi/id/board_vendor"),
            ["machineId"] = ReadTrim("/etc/machine-id"),
            ["virtualization"] = DetectVirt(),
            ["macs"] = macs,
        };
    }

    private static string? _virt;
    private static string DetectVirt()
    {
        if (_virt != null) return _virt;
        try
        {
            if (Cmd.Has("systemd-detect-virt"))
            {
                var r = Cmd.Run("systemd-detect-virt").GetAwaiter().GetResult();
                _virt = r.Out.Trim();
                return _virt;
            }
        }
        catch { }
        var vendor = ReadTrim("/sys/class/dmi/id/sys_vendor");
        _virt = vendor.Contains("QEMU", StringComparison.OrdinalIgnoreCase) ? "kvm" : "none";
        return _virt;
    }

    public static JsonObject Capabilities() => new()
    {
        ["libvirt"] = Cmd.Has("virsh"),
        ["virtInstall"] = Cmd.Has("virt-install"),
        ["osinfo"] = Cmd.Has("osinfo-query"),
        ["qemuImg"] = Cmd.Has("qemu-img"),
        ["systemd"] = Cmd.Has("systemctl"),
        ["journal"] = Cmd.Has("journalctl"),
        ["docker"] = Cmd.Has("docker"),
        ["podman"] = Cmd.Has("podman"),
        ["lvm"] = Cmd.Has("lvs"),
        ["smart"] = Cmd.Has("smartctl"),
        ["packageManager"] = Updates.DetectManager() ?? "",
        ["firewall"] = Firewall.DetectBackend() ?? "",
        ["ufw"] = Cmd.Has("ufw"),
        ["caddy"] = Cmd.Has("caddy") || Caddy.Detect().GetAwaiter().GetResult().Running,
        ["pty"] = OperatingSystem.IsLinux() && Cmd.Has("setsid"),
        ["root"] = Paths.IsRoot,
    };

    /// <summary>The frequent sample streamed to the panel every couple of seconds.</summary>
    public static JsonObject Sample()
    {
        long now = Stopwatch.GetTimestamp();
        double dt = _lastSampleTicks == 0 ? 0 : (now - _lastSampleTicks) / (double)Stopwatch.Frequency;
        _lastSampleTicks = now;

        var o = new JsonObject
        {
            ["ts"] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            ["uptime"] = Uptime(),
        };
        CpuInto(o);
        MemInto(o);
        o["load"] = LoadAvg();
        o["temps"] = Temperatures();
        o["mounts"] = Mounts();
        o["diskIo"] = DiskIo(dt);
        o["net"] = NetInterfaces(dt);
        var procs = Processes(12, false, dt);
        o["processes"] = procs["top"]!.DeepClone();
        o["processCount"] = procs["count"]!.GetValue<int>();
        return o;
    }

    // ---------- CPU ----------

    private static void CpuInto(JsonObject o)
    {
        var cores = new JsonArray();
        double total = 0;
        try
        {
            foreach (var line in File.ReadLines("/proc/stat"))
            {
                if (!line.StartsWith("cpu")) break;
                var s = ParseCpu(line);
                if (line.StartsWith("cpu "))
                {
                    total = Pct(_cpu, s);
                    _cpu = s;
                }
                else if (int.TryParse(line.AsSpan(3, line.IndexOf(' ') - 3), out int idx))
                {
                    _cores.TryGetValue(idx, out var prev);
                    cores.Add(Math.Round(Pct(prev, s), 1));
                    _cores[idx] = s;
                }
            }
        }
        catch { }
        o["cpu"] = Math.Round(total, 1);
        o["cpuCores"] = cores;
        o["cpuFreqMhz"] = CpuFreq();
    }

    private static double Pct(CpuSample prev, CpuSample cur)
    {
        long dt = cur.Total - prev.Total;
        if (prev.Total == 0 || dt <= 0) return 0;
        return Math.Clamp((1.0 - (double)(cur.Idle - prev.Idle) / dt) * 100.0, 0, 100);
    }

    private static CpuSample ParseCpu(string line)
    {
        var p = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        long V(int i) => p.Length > i && long.TryParse(p[i], out var v) ? v : 0;
        long idle = V(4) + V(5);
        long busy = V(1) + V(2) + V(3) + V(6) + V(7) + V(8);
        return new CpuSample(idle, idle + busy);
    }

    private static double CpuFreq()
    {
        try
        {
            var dirs = Directory.GetDirectories("/sys/devices/system/cpu/cpufreq", "policy*");
            if (dirs.Length == 0) return 0;
            double sum = 0; int n = 0;
            foreach (var d in dirs)
            {
                if (long.TryParse(ReadTrim(Path.Combine(d, "scaling_cur_freq")), out var khz)) { sum += khz / 1000.0; n++; }
            }
            return n > 0 ? Math.Round(sum / n) : 0;
        }
        catch { return 0; }
    }

    private static string CpuModel()
    {
        try
        {
            foreach (var line in File.ReadLines("/proc/cpuinfo"))
                if (line.StartsWith("model name") || line.StartsWith("Model"))
                    return line[(line.IndexOf(':') + 1)..].Trim();
        }
        catch { }
        return System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString();
    }

    private static JsonArray LoadAvg()
    {
        var a = new JsonArray();
        try
        {
            var p = ReadTrim("/proc/loadavg").Split(' ');
            for (int i = 0; i < 3 && i < p.Length; i++) a.Add(double.TryParse(p[i], System.Globalization.CultureInfo.InvariantCulture, out var v) ? v : 0);
        }
        catch { }
        return a;
    }

    // ---------- Memory ----------

    private static void MemInto(JsonObject o)
    {
        var m = new Dictionary<string, long>();
        try
        {
            foreach (var line in File.ReadLines("/proc/meminfo"))
            {
                int c = line.IndexOf(':');
                if (c < 0) continue;
                var parts = line[(c + 1)..].Trim().Split(' ');
                if (long.TryParse(parts[0], out var kb)) m[line[..c]] = kb * 1024;
            }
        }
        catch { }
        long total = m.GetValueOrDefault("MemTotal"), avail = m.GetValueOrDefault("MemAvailable");
        long swapT = m.GetValueOrDefault("SwapTotal"), swapF = m.GetValueOrDefault("SwapFree");
        o["mem"] = new JsonObject
        {
            ["total"] = total,
            ["available"] = avail,
            ["used"] = Math.Max(0, total - avail),
            ["cached"] = m.GetValueOrDefault("Cached") + m.GetValueOrDefault("SReclaimable"),
            ["buffers"] = m.GetValueOrDefault("Buffers"),
            ["swapTotal"] = swapT,
            ["swapUsed"] = Math.Max(0, swapT - swapF),
            ["percent"] = total > 0 ? Math.Round((total - avail) * 100.0 / total, 1) : 0,
        };
    }

    // ---------- Temperatures ----------

    private static JsonArray Temperatures()
    {
        var arr = new JsonArray();
        try
        {
            if (!Directory.Exists("/sys/class/hwmon")) return arr;
            foreach (var hw in Directory.GetDirectories("/sys/class/hwmon"))
            {
                var chip = ReadTrim(Path.Combine(hw, "name"));
                foreach (var input in Directory.GetFiles(hw, "temp*_input"))
                {
                    if (!long.TryParse(ReadTrim(input), out var milli)) continue;
                    var label = ReadTrim(input.Replace("_input", "_label"));
                    arr.Add(new JsonObject
                    {
                        ["chip"] = chip,
                        ["label"] = string.IsNullOrEmpty(label) ? Path.GetFileName(input).Replace("_input", "") : label,
                        ["c"] = Math.Round(milli / 1000.0, 1),
                    });
                    if (arr.Count >= 24) return arr;
                }
            }
        }
        catch { }
        return arr;
    }

    // ---------- Storage ----------

    private static readonly HashSet<string> RealFs = ["ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "reiserfs", "jfs", "bcachefs", "nfs", "nfs4", "cifs", "smb3", "fuse.sshfs", "overlay"];

    private static JsonArray Mounts()
    {
        var arr = new JsonArray();
        var seen = new HashSet<string>();
        try
        {
            foreach (var line in File.ReadLines("/proc/self/mounts"))
            {
                var p = line.Split(' ');
                if (p.Length < 3) continue;
                string dev = p[0], mp = Unescape(p[1]), fs = p[2];
                if (!RealFs.Contains(fs)) continue;
                if (fs == "overlay" && mp.StartsWith("/var/lib/docker")) continue;
                if (mp.StartsWith("/snap/") || mp.StartsWith("/var/lib/containers")) continue;
                // btrfs subvolumes share a device; show each device once at its shortest mount point.
                if (!seen.Add(dev + "|" + fs) && fs == "btrfs") continue;
                try
                {
                    var di = new DriveInfo(mp);
                    long total = di.TotalSize, free = di.AvailableFreeSpace;
                    if (total <= 0) continue;
                    arr.Add(new JsonObject
                    {
                        ["device"] = dev,
                        ["mount"] = mp,
                        ["fs"] = fs,
                        ["total"] = total,
                        ["used"] = total - di.TotalFreeSpace,
                        ["free"] = free,
                        ["percent"] = Math.Round((total - di.TotalFreeSpace) * 100.0 / total, 1),
                    });
                }
                catch { }
            }
        }
        catch { }
        return arr;
    }

    private static string Unescape(string s) => s.Replace("\\040", " ").Replace("\\011", "\t").Replace("\\134", "\\");

    private static JsonArray DiskIo(double dt)
    {
        var arr = new JsonArray();
        try
        {
            foreach (var line in File.ReadLines("/proc/diskstats"))
            {
                var p = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (p.Length < 14) continue;
                string name = p[2];
                if (name.StartsWith("loop") || name.StartsWith("ram") || name.StartsWith("zram") || name.StartsWith("sr")) continue;
                if (!Directory.Exists($"/sys/block/{name}")) continue; // whole disks only
                var s = new DiskSample(long.Parse(p[5]), long.Parse(p[9]), long.Parse(p[12]));
                _disk.TryGetValue(name, out var prev);
                _disk[name] = s;
                if (dt <= 0 || prev.ReadSectors == 0 && prev.WriteSectors == 0) { arr.Add(new JsonObject { ["name"] = name, ["read"] = 0, ["write"] = 0, ["util"] = 0 }); continue; }
                arr.Add(new JsonObject
                {
                    ["name"] = name,
                    ["read"] = Math.Max(0, (long)((s.ReadSectors - prev.ReadSectors) * 512 / dt)),
                    ["write"] = Math.Max(0, (long)((s.WriteSectors - prev.WriteSectors) * 512 / dt)),
                    ["util"] = Math.Round(Math.Clamp((s.IoMs - prev.IoMs) / (dt * 10.0), 0, 100), 1),
                });
            }
        }
        catch { }
        return arr;
    }

    // ---------- Network ----------

    private static JsonArray NetInterfaces(double dt)
    {
        var arr = new JsonArray();
        var links = LinkInfo();
        try
        {
            foreach (var dir in Directory.GetDirectories("/sys/class/net").OrderBy(d => d))
            {
                string name = Path.GetFileName(dir);
                string st = Path.Combine(dir, "statistics");
                long R(string f) => long.TryParse(ReadTrim(Path.Combine(st, f)), out var v) ? v : 0;
                var s = new NetSample(R("rx_bytes"), R("tx_bytes"), R("rx_packets"), R("tx_packets"));
                _net.TryGetValue(name, out var prev);
                _net[name] = s;
                bool havePrev = dt > 0 && (prev.Rx != 0 || prev.Tx != 0);

                var link = links?.FirstOrDefault(l => l?["ifname"]?.GetValue<string>() == name) as JsonObject;
                long.TryParse(ReadTrim(Path.Combine(dir, "speed")), out var speed);
                var o = new JsonObject
                {
                    ["name"] = name,
                    ["kind"] = InterfaceKind(name, dir, link),
                    ["state"] = ReadTrim(Path.Combine(dir, "operstate")),
                    ["mac"] = ReadTrim(Path.Combine(dir, "address")),
                    ["mtu"] = int.TryParse(ReadTrim(Path.Combine(dir, "mtu")), out var mtu) ? mtu : 0,
                    ["speed"] = speed > 0 ? speed : 0,
                    ["master"] = link?["master"]?.GetValue<string>(),
                    ["rxBytes"] = s.Rx,
                    ["txBytes"] = s.Tx,
                    ["rxRate"] = havePrev ? Math.Max(0, (long)((s.Rx - prev.Rx) / dt)) : 0,
                    ["txRate"] = havePrev ? Math.Max(0, (long)((s.Tx - prev.Tx) / dt)) : 0,
                    ["rxPps"] = havePrev ? Math.Max(0, (long)((s.RxPk - prev.RxPk) / dt)) : 0,
                    ["txPps"] = havePrev ? Math.Max(0, (long)((s.TxPk - prev.TxPk) / dt)) : 0,
                    ["rxErrors"] = R("rx_errors"),
                    ["txErrors"] = R("tx_errors"),
                    ["rxDropped"] = R("rx_dropped"),
                    ["txDropped"] = R("tx_dropped"),
                    ["addrs"] = Addresses(link),
                };
                arr.Add(o);
            }
        }
        catch { }
        return arr;
    }

    private static string InterfaceKind(string name, string dir, JsonObject? link)
    {
        if (name == "lo") return "loopback";
        var infoKind = link?["linkinfo"]?["info_kind"]?.GetValue<string>();
        if (!string.IsNullOrEmpty(infoKind)) return infoKind;
        if (Directory.Exists(Path.Combine(dir, "wireless")) || Directory.Exists(Path.Combine(dir, "phy80211"))) return "wifi";
        if (Directory.Exists(Path.Combine(dir, "bridge"))) return "bridge";
        if (File.Exists(Path.Combine(dir, "tun_flags"))) return "tun";
        if (Directory.Exists(Path.Combine(dir, "device"))) return "ethernet";
        return "virtual";
    }

    private static JsonArray Addresses(JsonObject? link)
    {
        var a = new JsonArray();
        if (link?["addr_info"] is JsonArray infos)
            foreach (var i in infos)
            {
                var local = i?["local"]?.GetValue<string>();
                if (local == null) continue;
                a.Add(new JsonObject
                {
                    ["addr"] = local,
                    ["prefix"] = i?["prefixlen"]?.GetValue<int>() ?? 0,
                    ["family"] = i?["family"]?.GetValue<string>() ?? "",
                    ["scope"] = i?["scope"]?.GetValue<string>() ?? "",
                });
            }
        return a;
    }

    /// <summary>`ip -j -d addr` is cached for 10 s; it carries kind, master and addresses.</summary>
    private static JsonArray? LinkInfo()
    {
        if (_linkCache != null && Environment.TickCount64 - _linkCacheAt < 10_000) return _linkCache;
        try
        {
            if (!Cmd.Has("ip")) return null;
            var r = Cmd.Run("ip", ["-j", "-d", "addr", "show"], 5000).GetAwaiter().GetResult();
            if (r.Ok) _linkCache = JsonNode.Parse(r.Out) as JsonArray;
            _linkCacheAt = Environment.TickCount64;
        }
        catch { }
        return _linkCache;
    }

    private static async Task<object?> NetworkDetails()
    {
        JsonNode? routes = null, routes6 = null, neigh = null;
        if (Cmd.Has("ip"))
        {
            var r = await Cmd.Run("ip", ["-j", "route", "show", "table", "main"], 5000);
            if (r.Ok) routes = JsonNode.Parse(r.Out);
            var r6 = await Cmd.Run("ip", ["-j", "-6", "route", "show"], 5000);
            if (r6.Ok) routes6 = JsonNode.Parse(r6.Out);
            var n = await Cmd.Run("ip", ["-j", "neigh", "show"], 5000);
            if (n.Ok) neigh = JsonNode.Parse(n.Out);
        }
        var dns = new JsonArray();
        try
        {
            foreach (var l in File.ReadLines("/etc/resolv.conf"))
                if (l.StartsWith("nameserver")) dns.Add(l[10..].Trim());
        }
        catch { }
        JsonNode? wg = null;
        if (Cmd.Has("wg") && Paths.IsRoot)
        {
            var w = await Cmd.Run("wg", ["show", "all", "dump"], 5000);
            if (w.Ok) wg = ParseWgDump(w.Out);
        }
        return new JsonObject
        {
            ["routes"] = routes,
            ["routes6"] = routes6,
            ["neighbors"] = neigh,
            ["dns"] = dns,
            ["wireguard"] = wg,
            ["interfaces"] = LinkInfo()?.DeepClone(),
        };
    }

    private static JsonArray ParseWgDump(string dump)
    {
        // Interface lines have 5 fields, peer lines 9. Private keys are never sent.
        var peers = new JsonArray();
        foreach (var line in dump.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var f = line.Split('\t');
            if (f.Length < 9) continue;
            peers.Add(new JsonObject
            {
                ["interface"] = f[0],
                ["publicKey"] = f[1],
                ["endpoint"] = f[3] == "(none)" ? null : f[3],
                ["allowedIps"] = f[4],
                ["latestHandshake"] = long.TryParse(f[5], out var hs) ? hs : 0,
                ["rx"] = long.TryParse(f[6], out var rx) ? rx : 0,
                ["tx"] = long.TryParse(f[7], out var tx) ? tx : 0,
            });
        }
        return peers;
    }

    // ---------- Processes ----------

    private static readonly long ClockTicks = 100;
    private static readonly long PageSize = Environment.SystemPageSize;

    public static JsonObject Processes(int limit, bool full, double dt = 0)
    {
        var list = new List<(int pid, string name, string user, double cpu, long rss, char state, long ticks, string cmd)>();
        _users ??= LoadUsers();
        var seen = new HashSet<int>();
        int count = 0;
        try
        {
            foreach (var dir in Directory.EnumerateDirectories("/proc"))
            {
                if (!int.TryParse(Path.GetFileName(dir), out int pid)) continue;
                count++;
                string stat;
                try { stat = File.ReadAllText(Path.Combine(dir, "stat")); } catch { continue; }
                int l = stat.IndexOf('('), r = stat.LastIndexOf(')');
                if (l < 0 || r < 0) continue;
                string name = stat[(l + 1)..r];
                var f = stat[(r + 2)..].Split(' ');
                if (f.Length < 22) continue;
                long ticks = long.Parse(f[11]) + long.Parse(f[12]);
                long rss = long.Parse(f[21]) * PageSize;
                double cpu = 0;
                if (full) cpu = _procCpu.GetValueOrDefault(pid);
                else
                {
                    if (_procTicks.TryGetValue(pid, out var prevTicks) && dt > 0)
                        cpu = (ticks - prevTicks) / (double)ClockTicks / dt * 100.0;
                    _procTicks[pid] = ticks;
                    _procCpu[pid] = cpu;
                }
                seen.Add(pid);
                int uid = -1;
                try
                {
                    foreach (var line in File.ReadLines(Path.Combine(dir, "status")))
                        if (line.StartsWith("Uid:")) { uid = int.Parse(line.Split('\t', StringSplitOptions.RemoveEmptyEntries)[1]); break; }
                }
                catch { }
                string cmd = "";
                if (full)
                {
                    try { cmd = File.ReadAllText(Path.Combine(dir, "cmdline")).Replace('\0', ' ').Trim(); } catch { }
                    if (cmd.Length > 300) cmd = cmd[..300];
                }
                list.Add((pid, name, _users.GetValueOrDefault(uid, uid.ToString()), cpu, rss, f[0][0], ticks, cmd));
            }
        }
        catch { }
        if (!full) foreach (var k in _procTicks.Keys.Where(k => !seen.Contains(k)).ToList()) { _procTicks.Remove(k); _procCpu.Remove(k); }

        var sorted = list.OrderByDescending(x => x.cpu).ThenByDescending(x => x.rss);
        var top = new JsonArray();
        foreach (var p in sorted.Take(limit))
        {
            var o = new JsonObject
            {
                ["pid"] = p.pid,
                ["name"] = p.name,
                ["user"] = p.user,
                ["cpu"] = Math.Round(p.cpu, 1),
                ["rss"] = p.rss,
                ["state"] = p.state.ToString(),
            };
            if (full) o["cmd"] = p.cmd;
            top.Add(o);
        }
        return new JsonObject { ["count"] = count, ["top"] = top };
    }

    private static Dictionary<int, string> LoadUsers()
    {
        var d = new Dictionary<int, string>();
        try
        {
            foreach (var line in File.ReadLines("/etc/passwd"))
            {
                var p = line.Split(':');
                if (p.Length > 2 && int.TryParse(p[2], out var uid)) d[uid] = p[0];
            }
        }
        catch { }
        return d;
    }

    // ---------- Helpers ----------

    public static string ReadTrim(string path)
    {
        try { return File.Exists(path) ? File.ReadAllText(path).Trim() : ""; }
        catch { return ""; }
    }

    private static double Uptime()
    {
        var s = ReadTrim("/proc/uptime").Split(' ');
        return s.Length > 0 && double.TryParse(s[0], System.Globalization.CultureInfo.InvariantCulture, out var v) ? v : Environment.TickCount64 / 1000.0;
    }

    private static long BootTime() => DateTimeOffset.UtcNow.ToUnixTimeSeconds() - (long)Uptime();

    public static Dictionary<string, string> ReadOsRelease()
    {
        var d = new Dictionary<string, string>();
        foreach (var f in new[] { "/etc/os-release", "/usr/lib/os-release" })
        {
            if (!File.Exists(f)) continue;
            foreach (var line in File.ReadLines(f))
            {
                int i = line.IndexOf('=');
                if (i > 0) d[line[..i]] = line[(i + 1)..].Trim('"');
            }
            break;
        }
        return d;
    }
}
