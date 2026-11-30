using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>
/// CPU pinning through libvirt &lt;cputune&gt;: each vCPU can be pinned to host CPUs, and QEMU's
/// emulator threads to a separate set, so guests stop migrating between cores.
/// </summary>
public static partial class Libvirt
{
    [GeneratedRegex(@"^\^?\d{1,4}(-\d{1,4})?(,\^?\d{1,4}(-\d{1,4})?)*$")]
    private static partial Regex CpusetRx();

    private static string Cpuset(string? v, string what)
    {
        v = v?.Replace(" ", "");
        if (string.IsNullOrEmpty(v) || !CpusetRx().IsMatch(v)) throw new DaemonException($"Invalid CPU set for {what}: '{v}'");
        return v;
    }

    private static void RegisterPinning()
    {
        Registry.Add("virt.cpuTopology", _ => Task.FromResult<object?>(CpuTopology()));
        Registry.Add("vm.cpupin", async p => { await SetPinning(p.Req("uuid"), p); return null; });
    }

    /// <summary>Host logical CPUs with their core, socket, NUMA node and hyper-thread siblings.</summary>
    public static JsonArray CpuTopology()
    {
        var arr = new JsonArray();
        try
        {
            var dirs = Directory.GetDirectories("/sys/devices/system/cpu", "cpu*")
                .Select(d => (d, n: int.TryParse(Path.GetFileName(d)[3..], out var n) ? n : -1))
                .Where(x => x.n >= 0).OrderBy(x => x.n);
            foreach (var (dir, n) in dirs)
            {
                string Topo(string f) => Telemetry.ReadTrim(Path.Combine(dir, "topology", f));
                int node = 0;
                try { node = Directory.GetDirectories(dir, "node*").Select(x => int.Parse(Path.GetFileName(x)[4..])).FirstOrDefault(); } catch { }
                arr.Add(new JsonObject
                {
                    ["cpu"] = n,
                    ["core"] = int.TryParse(Topo("core_id"), out var c) ? c : n,
                    ["socket"] = int.TryParse(Topo("physical_package_id"), out var s) ? s : 0,
                    ["siblings"] = Topo("thread_siblings_list"),
                    ["node"] = node,
                    ["online"] = Telemetry.ReadTrim(Path.Combine(dir, "online")) != "0",
                });
            }
        }
        catch { }
        return arr;
    }

    /// <summary>Reads &lt;cputune&gt; from a domain definition.</summary>
    private static JsonObject PinningOf(XElement d)
    {
        var tune = d.Element("cputune");
        var pins = new JsonArray();
        foreach (var v in tune?.Elements("vcpupin") ?? [])
            pins.Add(new JsonObject { ["vcpu"] = int.TryParse((string?)v.Attribute("vcpu"), out var i) ? i : 0, ["cpuset"] = (string?)v.Attribute("cpuset") });
        return new JsonObject
        {
            ["vcpus"] = pins,
            ["emulator"] = (string?)tune?.Element("emulatorpin")?.Attribute("cpuset"),
            ["placement"] = (string?)d.Element("vcpu")?.Attribute("cpuset"),
        };
    }

    private static async Task SetPinning(string uuid, JsonElement p)
    {
        var name = await NameOf(uuid);
        bool running = await IsRunning(name);
        var doc = XDocument.Parse(await VirshOk("dumpxml", "dumpxml", "--inactive", name));
        var d = doc.Root!;
        int maxVcpus = int.TryParse(d.Element("vcpu")?.Value, out var mv) ? mv : 1;

        var tune = d.Element("cputune");
        if (tune == null)
        {
            tune = new XElement("cputune");
            d.Element("vcpu")!.AddAfterSelf(tune);
        }
        tune.Elements("vcpupin").Remove();
        tune.Elements("emulatorpin").Remove();

        var pins = new List<(int vcpu, string cpuset)>();
        if (!p.Bool("clear") && p.Obj("vcpus").ValueKind == JsonValueKind.Array)
        {
            foreach (var x in p.Obj("vcpus").EnumerateArray())
            {
                int vcpu = x.Int("vcpu") ?? -1;
                if (vcpu < 0 || vcpu >= maxVcpus) throw new DaemonException($"vCPU {vcpu} does not exist (VM has {maxVcpus})");
                var set = x.Str("cpuset");
                if (string.IsNullOrWhiteSpace(set)) continue;
                pins.Add((vcpu, Cpuset(set, $"vCPU {vcpu}")));
            }
        }
        string? emulator = p.Bool("clear") ? null : p.Str("emulator");
        if (!string.IsNullOrWhiteSpace(emulator)) emulator = Cpuset(emulator, "emulator threads");

        // libvirt expects vcpupin elements before emulatorpin.
        foreach (var (vcpu, cpuset) in pins.OrderBy(x => x.vcpu))
            tune.Add(new XElement("vcpupin", new XAttribute("vcpu", vcpu), new XAttribute("cpuset", cpuset)));
        if (!string.IsNullOrWhiteSpace(emulator)) tune.Add(new XElement("emulatorpin", new XAttribute("cpuset", emulator)));
        if (!tune.HasElements) tune.Remove();

        await DefineFromDoc(doc);

        if (running)
        {
            // Apply live too, so no restart is needed. Unpinned vCPUs go back to all host CPUs.
            var all = $"0-{Environment.ProcessorCount - 1}";
            for (int v = 0; v < maxVcpus; v++)
            {
                var set = pins.FirstOrDefault(x => x.vcpu == v).cpuset ?? all;
                var r = await Virsh("vcpupin", name, v.ToString(), set, "--live");
                if (!r.Ok && pins.Any(x => x.vcpu == v)) r.EnsureOk($"vcpupin {v}");
            }
            await Virsh("emulatorpin", name, emulator ?? all, "--live");
        }
        Invalidate(name);
    }
}
