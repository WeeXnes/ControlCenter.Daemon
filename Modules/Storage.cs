using System.Text.Json;
using System.Text.Json.Nodes;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>Block devices, filesystems, LVM, RAID and SMART health.</summary>
public static class Storage
{
    public static void Register()
    {
        Registry.Add("storage.overview", async _ => await Overview());
        Registry.Add("storage.smart", async p => await Smart(p.Req("device")));
        Registry.Add("storage.mount", async p =>
        {
            var dev = Guard.AbsPath(p.Req("device"), "device");
            var mp = Guard.AbsPath(p.Req("mountpoint"), "mount point");
            Directory.CreateDirectory(mp);
            (await Cmd.Run("mount", dev, mp)).EnsureOk("mount");
            return null;
        });
        Registry.Add("storage.unmount", async p =>
        {
            var mp = Guard.AbsPath(p.Req("mountpoint"), "mount point");
            if (mp is "/" or "/boot" or "/usr" or "/var" or "/home" or "/etc") throw new DaemonException("Refusing to unmount a system filesystem");
            (await Cmd.Run("umount", mp)).EnsureOk("umount");
            return null;
        });
    }

    private static async Task<JsonNode?> JsonOf(string file, params string[] args)
    {
        if (!Cmd.Has(file)) return null;
        var r = await Cmd.Run(file, args, 20_000);
        if (!r.Ok && r.Out.Length == 0) return null;
        try { return JsonNode.Parse(r.Out); } catch { return null; }
    }

    private static async Task<object?> Overview()
    {
        var blk = await JsonOf("lsblk", "-J", "-b", "-o", "NAME,PATH,TYPE,SIZE,FSTYPE,FSVER,MOUNTPOINTS,LABEL,UUID,MODEL,SERIAL,ROTA,TRAN,FSUSED,FSAVAIL,FSUSE%,PKNAME,RM,RO,STATE,VENDOR,WWN,PTTYPE,PARTLABEL");
        var pvs = await JsonOf("pvs", "--reportformat", "json", "--units", "b", "--nosuffix");
        var vgs = await JsonOf("vgs", "--reportformat", "json", "--units", "b", "--nosuffix");
        var lvs = await JsonOf("lvs", "--reportformat", "json", "--units", "b", "--nosuffix", "-o", "+lv_path,devices");
        string mdstat = Telemetry.ReadTrim("/proc/mdstat");
        var swaps = new JsonArray();
        try
        {
            foreach (var line in File.ReadLines("/proc/swaps").Skip(1))
            {
                var f = line.Split((char[])[' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                if (f.Length >= 4) swaps.Add(new JsonObject { ["path"] = f[0], ["type"] = f[1], ["size"] = long.Parse(f[2]) * 1024, ["used"] = long.Parse(f[3]) * 1024 });
            }
        }
        catch { }
        JsonNode? zpools = null;
        if (Cmd.Has("zpool"))
        {
            var z = await Cmd.Run("zpool", ["list", "-H", "-p", "-o", "name,size,alloc,free,health,frag,cap"], 10_000);
            if (z.Ok)
            {
                var arr = new JsonArray();
                foreach (var l in z.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                {
                    var f = l.Split('\t');
                    if (f.Length >= 7) arr.Add(new JsonObject { ["name"] = f[0], ["size"] = long.Parse(f[1]), ["alloc"] = long.Parse(f[2]), ["free"] = long.Parse(f[3]), ["health"] = f[4], ["frag"] = f[5], ["cap"] = f[6] });
                }
                zpools = arr;
            }
        }
        return new JsonObject
        {
            ["blockdevices"] = blk?["blockdevices"]?.DeepClone(),
            ["pvs"] = pvs?["report"]?[0]?["pv"]?.DeepClone(),
            ["vgs"] = vgs?["report"]?[0]?["vg"]?.DeepClone(),
            ["lvs"] = lvs?["report"]?[0]?["lv"]?.DeepClone(),
            ["mdstat"] = mdstat,
            ["swaps"] = swaps,
            ["zpools"] = zpools,
            ["fstab"] = Telemetry.ReadTrim("/etc/fstab"),
            ["smartAvailable"] = Cmd.Has("smartctl"),
        };
    }

    private static async Task<object?> Smart(string device)
    {
        Guard.AbsPath(device, "device");
        if (!device.StartsWith("/dev/")) throw new DaemonException("Not a device");
        if (!Cmd.Has("smartctl")) throw new DaemonException("smartmontools is not installed");
        var r = await Cmd.Run("smartctl", ["-j", "-a", device], 30_000);
        try { return JsonNode.Parse(r.Out); } catch { throw new DaemonException("smartctl returned no data"); }
    }
}
