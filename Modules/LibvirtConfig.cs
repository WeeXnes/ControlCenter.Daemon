using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>VM creation and configuration editing.</summary>
public static partial class Libvirt
{
    private static async Task DefineFromDoc(XDocument doc)
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"cc-define-{Guid.NewGuid():N}.xml");
        try
        {
            await File.WriteAllTextAsync(tmp, doc.ToString());
            (await Virsh("define", tmp)).EnsureOk("define");
        }
        finally { try { File.Delete(tmp); } catch { } }
    }

    private static async Task AttachDeviceXml(string name, XElement device, bool live)
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"cc-dev-{Guid.NewGuid():N}.xml");
        try
        {
            await File.WriteAllTextAsync(tmp, device.ToString());
            var args = new List<string> { "attach-device", name, tmp, "--config" };
            if (live) args.Add("--live");
            (await Virsh(args.ToArray())).EnsureOk("attach-device");
        }
        finally { try { File.Delete(tmp); } catch { } }
    }

    private static async Task<bool> IsRunning(string name) => (await Virsh("domstate", name)).Out.Trim() is "running" or "paused";

    public static async Task<object?> DumpXml(string uuid, bool inactive)
    {
        var name = await NameOf(uuid);
        return inactive ? await VirshOk("dumpxml", "dumpxml", "--inactive", name) : await VirshOk("dumpxml", "dumpxml", name);
    }

    public static async Task DefineXml(string uuid, string xml)
    {
        var name = await NameOf(uuid);
        XDocument doc;
        try { doc = XDocument.Parse(xml, LoadOptions.None); }
        catch (Exception ex) { throw new DaemonException($"Invalid XML: {ex.Message}"); }
        if (doc.Root?.Name.LocalName != "domain") throw new DaemonException("Root element must be <domain>");
        var newUuid = doc.Root.Element("uuid")?.Value?.Trim().ToLowerInvariant();
        if (newUuid != uuid.ToLowerInvariant()) throw new DaemonException("The <uuid> must not change");
        await DefineFromDoc(doc);
        Invalidate(name);
    }

    // ---------------- Create ----------------

    /// <summary>Builds a modern q35/virtio domain like virt-install would, then defines and optionally starts it.</summary>
    public static async Task<object?> Create(JsonElement p)
    {
        string name = Guard.Name(p.Req("name"), "VM name");
        if ((await Virsh("domuuid", name)).Ok) throw new DaemonException($"A VM named '{name}' already exists");
        long memMiB = Math.Clamp(p.Long("memoryMiB") ?? 2048, 64, 4L * 1024 * 1024);
        int vcpus = Math.Clamp(p.Int("vcpus") ?? 2, 1, 512);
        string family = p.Str("osFamily") ?? "linux"; // linux | windows | other
        bool windows = family == "windows";
        string firmware = p.Str("firmware") ?? "bios";
        bool secureBoot = p.Bool("secureBoot");
        bool tpm = p.Bool("tpm") || (windows && firmware == "uefi");
        string arch = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture == System.Runtime.InteropServices.Architecture.Arm64 ? "aarch64" : "x86_64";
        if (arch == "aarch64") firmware = "uefi";

        var source = p.Obj("source");
        string sourceType = source.Str("type") ?? "iso"; // iso | disk | pxe | none
        var storage = p.Obj("storage");
        string storageType = storage.Str("type") ?? (sourceType == "disk" ? "none" : "new"); // new | existing | none
        var net = p.Obj("network");
        string netType = net.Str("type") ?? "network"; // network | bridge | direct | none
        string netSource = net.Str("source") ?? "default";

        string diskBus = windows ? "sata" : "virtio";
        string nicModel = windows ? "e1000e" : "virtio";
        var devices = new XElement("devices");
        var boot = new List<string>();
        int sataIndex = 0, virtioIndex = 0;
        string NextDev(string bus) => bus == "virtio" ? "vd" + (char)('a' + virtioIndex++) : "sd" + (char)('a' + sataIndex++);

        // Main disk
        string? createdVolume = null;
        string? diskPath = null;
        if (storageType == "new")
        {
            string pool = Guard.Name(storage.Str("pool") ?? "default", "pool");
            long sizeGiB = Math.Clamp(storage.Long("sizeGiB") ?? 20, 1, 64 * 1024);
            string fmt = storage.Str("format") == "raw" ? "raw" : "qcow2";
            string vol = $"{name}.{fmt}";
            (await Virsh(10 * 60_000, "vol-create-as", pool, vol, $"{sizeGiB}G", "--format", fmt)).EnsureOk("vol-create-as");
            diskPath = (await VirshOk("vol-path", "vol-path", "--pool", pool, vol)).Trim();
            createdVolume = diskPath;
        }
        else if (storageType == "existing" || sourceType == "disk")
        {
            diskPath = Guard.AbsPath(storageType == "existing" ? storage.Str("path") : source.Str("path"), "disk path");
            if (!File.Exists(diskPath) && !diskPath.StartsWith("/dev/")) throw new DaemonException($"Disk not found: {diskPath}");
        }
        if (diskPath != null)
        {
            devices.Add(DiskElement(diskPath, NextDev(diskBus), diskBus, "disk", await DetectFormat(diskPath)));
            boot.Add("hd");
        }

        // Install media
        if (sourceType == "iso")
        {
            var iso = Guard.AbsPath(source.Str("path"), "ISO path");
            if (!File.Exists(iso)) throw new DaemonException($"ISO not found: {iso}");
            devices.Add(DiskElement(iso, NextDev("sata"), "sata", "cdrom", "raw"));
            boot.Insert(0, "cdrom");
        }
        else if (sourceType == "pxe")
        {
            boot.Insert(0, "network");
        }
        else if (sourceType == "none")
        {
            devices.Add(new XElement("disk", new XAttribute("type", "file"), new XAttribute("device", "cdrom"),
                new XElement("driver", new XAttribute("name", "qemu"), new XAttribute("type", "raw")),
                new XElement("target", new XAttribute("dev", NextDev("sata")), new XAttribute("bus", "sata")),
                new XElement("readonly")));
        }
        if (boot.Count == 0) boot.Add("hd");

        // Network
        if (netType != "none")
        {
            Guard.Name(netSource, "network source");
            var iface = new XElement("interface", new XAttribute("type", netType),
                netType switch
                {
                    "bridge" => new XElement("source", new XAttribute("bridge", netSource)),
                    "direct" => new XElement("source", new XAttribute("dev", netSource), new XAttribute("mode", "bridge")),
                    _ => new XElement("source", new XAttribute("network", netSource)),
                },
                new XElement("model", new XAttribute("type", nicModel)));
            devices.Add(iface);
        }

        // Free PCIe root ports so disks and NICs can be hot-plugged later.
        if (arch == "x86_64") for (int i = 0; i < 8; i++) devices.Add(new XElement("controller", new XAttribute("type", "pci"), new XAttribute("model", "pcie-root-port")));
        devices.Add(new XElement("controller", new XAttribute("type", "usb"), new XAttribute("model", "qemu-xhci"), new XAttribute("ports", "15")));
        devices.Add(new XElement("controller", new XAttribute("type", "virtio-serial")));
        devices.Add(new XElement("serial", new XAttribute("type", "pty"), new XElement("target", new XAttribute("port", "0"))));
        devices.Add(new XElement("console", new XAttribute("type", "pty"), new XElement("target", new XAttribute("type", "serial"), new XAttribute("port", "0"))));
        devices.Add(new XElement("channel", new XAttribute("type", "unix"),
            new XElement("target", new XAttribute("type", "virtio"), new XAttribute("name", "org.qemu.guest_agent.0"))));
        devices.Add(new XElement("input", new XAttribute("type", "tablet"), new XAttribute("bus", "usb")));
        devices.Add(new XElement("input", new XAttribute("type", "keyboard"), new XAttribute("bus", "usb")));
        // VNC only on loopback: the daemon tunnels it to the panel, nothing is exposed on the network.
        devices.Add(new XElement("graphics", new XAttribute("type", "vnc"), new XAttribute("port", "-1"), new XAttribute("autoport", "yes"), new XAttribute("listen", "127.0.0.1"),
            new XElement("listen", new XAttribute("type", "address"), new XAttribute("address", "127.0.0.1"))));
        devices.Add(new XElement("video", new XElement("model", new XAttribute("type", windows || arch != "x86_64" ? (arch == "x86_64" ? "vga" : "virtio") : "virtio"))));
        devices.Add(new XElement("memballoon", new XAttribute("model", "virtio")));
        devices.Add(new XElement("rng", new XAttribute("model", "virtio"), new XElement("backend", new XAttribute("model", "random"), "/dev/urandom")));
        if (tpm && arch == "x86_64")
            devices.Add(new XElement("tpm", new XAttribute("model", "tpm-crb"), new XElement("backend", new XAttribute("type", "emulator"), new XAttribute("version", "2.0"))));

        var os = new XElement("os", new XElement("type", new XAttribute("arch", arch), new XAttribute("machine", arch == "x86_64" ? "q35" : "virt"), "hvm"));
        if (firmware == "uefi")
        {
            os.SetAttributeValue("firmware", "efi");
            if (secureBoot)
                os.Add(new XElement("firmware",
                    new XElement("feature", new XAttribute("enabled", "yes"), new XAttribute("name", "secure-boot")),
                    new XElement("feature", new XAttribute("enabled", "yes"), new XAttribute("name", "enrolled-keys"))));
        }
        foreach (var b in boot) os.Add(new XElement("boot", new XAttribute("dev", b)));
        os.Add(new XElement("bootmenu", new XAttribute("enable", "yes")));

        var features = new XElement("features", new XElement("acpi"), new XElement("apic"));
        if (windows)
            features.Add(new XElement("hyperv", new XAttribute("mode", "custom"),
                new XElement("relaxed", new XAttribute("state", "on")),
                new XElement("vapic", new XAttribute("state", "on")),
                new XElement("spinlocks", new XAttribute("state", "on"), new XAttribute("retries", "8191")),
                new XElement("vpindex", new XAttribute("state", "on")),
                new XElement("synic", new XAttribute("state", "on")),
                new XElement("stimer", new XAttribute("state", "on"))));
        if (secureBoot) features.Add(new XElement("smm", new XAttribute("state", "on")));
        if (arch == "x86_64") features.Add(new XElement("vmport", new XAttribute("state", "off")));

        var dom = new XElement("domain", new XAttribute("type", File.Exists("/dev/kvm") ? "kvm" : "qemu"),
            new XElement("name", name),
            new XElement("uuid", Guid.NewGuid().ToString()));
        var osId = p.Str("osId");
        if (!string.IsNullOrWhiteSpace(osId) && osId.StartsWith("http"))
            dom.Add(new XElement("metadata", new XElement(OsinfoNs + "libosinfo", new XAttribute(XNamespace.Xmlns + "libosinfo", OsinfoNs.NamespaceName),
                new XElement(OsinfoNs + "os", new XAttribute("id", osId)))));
        var desc = p.Str("description");
        if (!string.IsNullOrWhiteSpace(desc)) dom.Add(new XElement("description", desc));
        dom.Add(
            new XElement("memory", new XAttribute("unit", "MiB"), memMiB),
            new XElement("currentMemory", new XAttribute("unit", "MiB"), memMiB),
            new XElement("vcpu", new XAttribute("placement", "static"), vcpus),
            os, features,
            File.Exists("/dev/kvm")
                ? new XElement("cpu", new XAttribute("mode", "host-passthrough"), new XAttribute("check", "none"), new XAttribute("migratable", "on"))
                : new XElement("cpu", new XAttribute("mode", "custom"), new XElement("model", "qemu64")),
            new XElement("clock", new XAttribute("offset", windows ? "localtime" : "utc"),
                new XElement("timer", new XAttribute("name", "rtc"), new XAttribute("tickpolicy", "catchup")),
                new XElement("timer", new XAttribute("name", "pit"), new XAttribute("tickpolicy", "delay")),
                new XElement("timer", new XAttribute("name", "hpet"), new XAttribute("present", "no"))),
            new XElement("on_poweroff", "destroy"),
            new XElement("on_reboot", "restart"),
            new XElement("on_crash", "destroy"),
            new XElement("pm", new XElement("suspend-to-mem", new XAttribute("enabled", "no")), new XElement("suspend-to-disk", new XAttribute("enabled", "no"))),
            devices);
        if (arch != "x86_64") dom.Element("clock")!.Elements("timer").Remove();

        try
        {
            await DefineFromDoc(new XDocument(dom));
        }
        catch
        {
            if (createdVolume != null) await Virsh("vol-delete", createdVolume);
            throw;
        }
        if (p.Bool("autostart")) await Virsh("autostart", name);
        if (p.Bool("start", true)) (await Virsh(60_000, "start", name)).EnsureOk("start");
        var uuid = (await VirshOk("domuuid", "domuuid", name)).Trim();
        return new JsonObject { ["uuid"] = uuid, ["name"] = name };
    }

    private static XElement DiskElement(string path, string dev, string bus, string device, string format)
    {
        bool block = path.StartsWith("/dev/");
        var e = new XElement("disk", new XAttribute("type", block ? "block" : "file"), new XAttribute("device", device),
            new XElement("driver", new XAttribute("name", "qemu"), new XAttribute("type", format),
                device == "disk" ? new XAttribute("discard", "unmap") : null),
            new XElement("source", new XAttribute(block ? "dev" : "file", path)),
            new XElement("target", new XAttribute("dev", dev), new XAttribute("bus", bus)));
        if (device == "cdrom") e.Add(new XElement("readonly"));
        return e;
    }

    private static async Task<string> DetectFormat(string path)
    {
        if (path.EndsWith(".qcow2", StringComparison.OrdinalIgnoreCase)) return "qcow2";
        if (path.EndsWith(".iso", StringComparison.OrdinalIgnoreCase) || path.StartsWith("/dev/")) return "raw";
        if (Cmd.Has("qemu-img"))
        {
            var r = await Cmd.Run("qemu-img", ["info", "--output=json", "-U", path], 10_000);
            if (r.Ok)
            {
                try { return JsonNode.Parse(r.Out)?["format"]?.GetValue<string>() ?? "raw"; } catch { }
            }
        }
        return "raw";
    }

    // ---------------- Edit ----------------

    public static async Task Update(string uuid, JsonElement p)
    {
        var name = await NameOf(uuid);
        bool running = await IsRunning(name);
        var doc = XDocument.Parse(await VirshOk("dumpxml", "dumpxml", "--inactive", name));
        var d = doc.Root!;
        bool changed = false;

        if (p.Int("vcpus") is int vcpus)
        {
            vcpus = Math.Clamp(vcpus, 1, 512);
            var v = d.Element("vcpu")!;
            v.Value = vcpus.ToString();
            v.Attribute("current")?.Remove();
            var topo = d.Element("cpu")?.Element("topology");
            topo?.Remove();
            changed = true;
        }
        if (p.Long("memoryMiB") is long mem)
        {
            mem = Math.Clamp(mem, 64, 4L * 1024 * 1024);
            d.Element("memory")!.ReplaceWith(new XElement("memory", new XAttribute("unit", "MiB"), mem));
            var cur = d.Element("currentMemory");
            if (cur != null) cur.ReplaceWith(new XElement("currentMemory", new XAttribute("unit", "MiB"), mem));
            else d.Element("memory")!.AddAfterSelf(new XElement("currentMemory", new XAttribute("unit", "MiB"), mem));
            changed = true;
        }
        var bootOrder = p.Strs("boot");
        if (bootOrder.Count > 0)
        {
            if (bootOrder.Any(b => b is not ("hd" or "cdrom" or "network" or "fd"))) throw new DaemonException("Invalid boot device");
            var os = d.Element("os")!;
            os.Elements("boot").Remove();
            // Per-device <boot order> conflicts with <os><boot>, so drop those.
            foreach (var dev in d.Descendants().Where(e => e.Name == "boot" && e.Parent?.Name != "os").ToList()) dev.Remove();
            var insertAfter = os.Elements().LastOrDefault(e => e.Name == "type" || e.Name == "loader" || e.Name == "nvram" || e.Name == "firmware");
            foreach (var b in Enumerable.Reverse(bootOrder))
            {
                var el = new XElement("boot", new XAttribute("dev", b));
                if (insertAfter != null) insertAfter.AddAfterSelf(el); else os.AddFirst(el);
            }
            changed = true;
        }
        if (p.ValueKind == JsonValueKind.Object && p.TryGetProperty("bootMenu", out _))
        {
            var os = d.Element("os")!;
            os.Element("bootmenu")?.Remove();
            os.Add(new XElement("bootmenu", new XAttribute("enable", p.Bool("bootMenu") ? "yes" : "no")));
            changed = true;
        }
        if (p.Str("cpuMode") is string mode)
        {
            if (mode is not ("host-passthrough" or "host-model")) throw new DaemonException("cpuMode must be host-passthrough or host-model");
            d.Element("cpu")?.Remove();
            d.Element("vcpu")!.AddAfterSelf(new XElement("cpu", new XAttribute("mode", mode), new XAttribute("check", "none")));
            changed = true;
        }
        if (p.Str("description") is string desc)
        {
            d.Element("description")?.Remove();
            if (desc.Length > 0) d.Element("name")!.AddAfterSelf(new XElement("description", desc.Length > 2000 ? desc[..2000] : desc));
            changed = true;
        }
        if (p.Str("videoModel") is string video)
        {
            if (video is not ("virtio" or "vga" or "qxl" or "bochs" or "ramfb")) throw new DaemonException("Unsupported video model");
            var dev = d.Element("devices")!;
            dev.Elements("video").Remove();
            dev.Add(new XElement("video", new XElement("model", new XAttribute("type", video))));
            changed = true;
        }
        if (changed)
        {
            await DefineFromDoc(doc);
            if (running)
            {
                // Apply what can be applied live; the rest shows as "pending changes".
                if (p.Int("vcpus") is int lv) await Virsh("setvcpus", name, lv.ToString(), "--live");
                if (p.Long("memoryMiB") is long lm) await Virsh("setmem", name, $"{lm}M", "--live");
            }
        }
        if (p.ValueKind == JsonValueKind.Object && p.TryGetProperty("autostart", out _))
        {
            if (p.Bool("autostart")) await VirshOk("autostart", "autostart", name);
            else await VirshOk("autostart", "autostart", "--disable", name);
        }
        if (p.Str("rename") is string newName && newName != name)
        {
            Guard.Name(newName, "VM name");
            if (running) throw new DaemonException("Shut the VM down before renaming it");
            await VirshOk("domrename", "domrename", name, newName);
        }
        Invalidate();
    }

    public static async Task DiskAdd(string uuid, JsonElement p)
    {
        var name = await NameOf(uuid);
        bool running = await IsRunning(name);
        var doc = XDocument.Parse(await VirshOk("dumpxml", "dumpxml", "--inactive", name));
        var used = doc.Root!.Element("devices")!.Elements("disk").Select(e => (string?)e.Element("target")?.Attribute("dev")).ToHashSet();
        string device = p.Str("device") == "cdrom" ? "cdrom" : "disk";
        string bus = p.Str("bus") ?? (device == "cdrom" ? "sata" : "virtio");
        if (bus is not ("virtio" or "sata" or "scsi" or "usb")) throw new DaemonException("Unsupported bus");
        string prefix = bus == "virtio" ? "vd" : "sd";
        string dev = Enumerable.Range(0, 26).Select(i => prefix + (char)('a' + i)).First(t => !used.Contains(t));

        string? path = p.Str("path");
        if (p.Str("mode") == "new")
        {
            string pool = Guard.Name(p.Str("pool") ?? "default", "pool");
            string vol = Guard.Name(p.Str("volumeName") ?? $"{name}-{dev}.qcow2", "volume name");
            long size = Math.Clamp(p.Long("sizeGiB") ?? 10, 1, 64 * 1024);
            string fmt = p.Str("format") == "raw" ? "raw" : "qcow2";
            (await Virsh(10 * 60_000, "vol-create-as", pool, vol, $"{size}G", "--format", fmt)).EnsureOk("vol-create-as");
            path = (await VirshOk("vol-path", "vol-path", "--pool", pool, vol)).Trim();
        }
        if (device == "cdrom" && string.IsNullOrEmpty(path))
        {
            var empty = new XElement("disk", new XAttribute("type", "file"), new XAttribute("device", "cdrom"),
                new XElement("driver", new XAttribute("name", "qemu"), new XAttribute("type", "raw")),
                new XElement("target", new XAttribute("dev", dev), new XAttribute("bus", bus)), new XElement("readonly"));
            await AttachDeviceXml(name, empty, running && bus != "sata");
        }
        else
        {
            path = Guard.AbsPath(path, "disk path");
            var el = DiskElement(path, dev, bus, device, device == "cdrom" ? "raw" : await DetectFormat(path));
            if (p.Str("cache") is string cache && cache is "none" or "writeback" or "writethrough" or "directsync" or "unsafe")
                el.Element("driver")!.SetAttributeValue("cache", cache);
            // SATA can't be hot-plugged; it lands in the config for the next boot.
            await AttachDeviceXml(name, el, running && bus is "virtio" or "scsi" or "usb");
        }
        Invalidate(name);
    }

    public static async Task DiskRemove(string uuid, string target, bool deleteVolume)
    {
        var name = await NameOf(uuid);
        Guard.Name(target, "disk target");
        bool running = await IsRunning(name);
        var doc = XDocument.Parse(await VirshOk("dumpxml", "dumpxml", "--inactive", name));
        var disk = doc.Root!.Element("devices")!.Elements("disk").FirstOrDefault(e => (string?)e.Element("target")?.Attribute("dev") == target)
                   ?? throw new DaemonException("Disk not found");
        string? path = (string?)disk.Element("source")?.Attribute("file");
        var args = new List<string> { "detach-disk", name, target, "--config" };
        if (running) args.Add("--live");
        var r = await Virsh(args.ToArray());
        if (!r.Ok && running) r = await Virsh("detach-disk", name, target, "--config");
        r.EnsureOk("detach-disk");
        if (deleteVolume && path != null && (string?)disk.Attribute("device") == "disk")
        {
            var del = await Virsh("vol-delete", path);
            if (!del.Ok && File.Exists(path)) File.Delete(path);
        }
        Invalidate(name);
    }

    public static async Task ChangeMedia(string uuid, string target, string? path)
    {
        var name = await NameOf(uuid);
        Guard.Name(target, "disk target");
        bool running = await IsRunning(name);
        var args = new List<string> { "change-media", name, target };
        if (string.IsNullOrEmpty(path)) args.Add("--eject");
        else { args.Add(Guard.AbsPath(path, "ISO path")); args.Add("--insert"); }
        args.Add("--config");
        if (running) args.Add("--live");
        var r = await Virsh(args.ToArray());
        if (!r.Ok && !string.IsNullOrEmpty(path))
        {
            // --insert fails when the tray already holds media; --update swaps it.
            args[args.IndexOf("--insert")] = "--update";
            r = await Virsh(args.ToArray());
        }
        r.EnsureOk("change-media");
        Invalidate(name);
    }

    public static async Task NicAdd(string uuid, JsonElement p)
    {
        var name = await NameOf(uuid);
        bool running = await IsRunning(name);
        string type = p.Str("type") ?? "network";
        if (type is not ("network" or "bridge" or "direct")) throw new DaemonException("Unsupported interface type");
        string source = Guard.Name(p.Req("source"), "interface source");
        string model = p.Str("model") ?? "virtio";
        if (model is not ("virtio" or "e1000e" or "e1000" or "rtl8139")) throw new DaemonException("Unsupported NIC model");
        var el = new XElement("interface", new XAttribute("type", type),
            type switch
            {
                "bridge" => new XElement("source", new XAttribute("bridge", source)),
                "direct" => new XElement("source", new XAttribute("dev", source), new XAttribute("mode", "bridge")),
                _ => new XElement("source", new XAttribute("network", source)),
            },
            new XElement("model", new XAttribute("type", model)));
        if (p.Str("mac") is string mac && mac.Length > 0)
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(mac, "^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")) throw new DaemonException("Invalid MAC");
            el.AddFirst(new XElement("mac", new XAttribute("address", mac.ToLowerInvariant())));
        }
        await AttachDeviceXml(name, el, running);
        Invalidate(name);
    }

    public static async Task NicRemove(string uuid, string mac)
    {
        var name = await NameOf(uuid);
        bool running = await IsRunning(name);
        var doc = XDocument.Parse(await VirshOk("dumpxml", "dumpxml", "--inactive", name));
        var nic = doc.Root!.Element("devices")!.Elements("interface")
            .FirstOrDefault(e => string.Equals((string?)e.Element("mac")?.Attribute("address"), mac, StringComparison.OrdinalIgnoreCase))
            ?? throw new DaemonException("Interface not found");
        var args = new List<string> { "detach-interface", name, (string?)nic.Attribute("type") ?? "network", "--mac", mac, "--config" };
        if (running) args.Add("--live");
        (await Virsh(args.ToArray())).EnsureOk("detach-interface");
        Invalidate(name);
    }

    public static async Task NicUpdate(string uuid, JsonElement p)
    {
        var name = await NameOf(uuid);
        string mac = p.Req("mac");
        bool running = await IsRunning(name);
        if (p.Str("link") is string link)
        {
            if (link is not ("up" or "down")) throw new DaemonException("link must be up or down");
            var args = new List<string> { "domif-setlink", name, mac, link, "--config" };
            (await Virsh(args.ToArray())).EnsureOk("domif-setlink");
            if (running) await Virsh("domif-setlink", name, mac, link);
        }
        if (p.Str("source") is string source)
        {
            var doc = XDocument.Parse(await VirshOk("dumpxml", "dumpxml", "--inactive", name));
            var nic = doc.Root!.Element("devices")!.Elements("interface")
                .FirstOrDefault(e => string.Equals((string?)e.Element("mac")?.Attribute("address"), mac, StringComparison.OrdinalIgnoreCase))
                ?? throw new DaemonException("Interface not found");
            string type = p.Str("type") ?? (string?)nic.Attribute("type") ?? "network";
            Guard.Name(source, "interface source");
            nic.SetAttributeValue("type", type);
            nic.Element("source")?.Remove();
            nic.Element("mac")!.AddAfterSelf(type switch
            {
                "bridge" => new XElement("source", new XAttribute("bridge", source)),
                "direct" => new XElement("source", new XAttribute("dev", source), new XAttribute("mode", "bridge")),
                _ => new XElement("source", new XAttribute("network", source)),
            });
            if (p.Str("model") is string model) { nic.Element("model")?.Remove(); nic.Add(new XElement("model", new XAttribute("type", model))); }
            await DefineFromDoc(doc);
        }
        Invalidate(name);
    }
}
