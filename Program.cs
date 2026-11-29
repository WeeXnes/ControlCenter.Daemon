using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Modules;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        string cmd = args.Length > 0 ? args[0].ToLowerInvariant() : "run";
        var opts = ParseOptions(args.Skip(1).ToArray());
        try
        {
            switch (cmd)
            {
                case "join":
                    return await Join(args.Skip(1).Where(a => !a.StartsWith("--")).ToArray(), opts);
                case "run":
                    return await Run();
                case "status":
                    return Status();
                case "leave":
                    return Leave();
                case "install-service":
                    return ServiceInstaller.Install();
                case "uninstall-service":
                    return ServiceInstaller.Uninstall();
                case "version":
                case "--version":
                    Console.WriteLine(Tunnel.Version);
                    return 0;
                case "help":
                case "--help":
                case "-h":
                    PrintHelp();
                    return 0;
                default:
                    Console.Error.WriteLine($"Unknown command '{args[0]}'.");
                    PrintHelp();
                    return 2;
            }
        }
        catch (DaemonException ex)
        {
            Log.Error(ex.Message);
            return 1;
        }
    }

    private static Dictionary<string, string> ParseOptions(string[] args)
    {
        var d = new Dictionary<string, string>();
        for (int i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--")) continue;
            var key = args[i][2..];
            if (key.Contains('=')) { d[key[..key.IndexOf('=')]] = key[(key.IndexOf('=') + 1)..]; continue; }
            if (i + 1 < args.Length && !args[i + 1].StartsWith("--")) d[key] = args[++i];
            else d[key] = "true";
        }
        return d;
    }

    private static void PrintHelp()
    {
        Console.WriteLine($"""
            controlcenter-daemon {Tunnel.Version}

            Usage:
              controlcenter-daemon join <panel-url> <join-token> --fingerprint <sha256> [--no-service]
                  Enroll this node with a one-time token from the panel (Nodes → Add node).
              controlcenter-daemon run            Connect and serve (what the service runs).
              controlcenter-daemon status         Show the enrollment.
              controlcenter-daemon leave          Forget the enrollment and remove the service.
              controlcenter-daemon install-service | uninstall-service
              controlcenter-daemon version

            The panel URL looks like https://10.0.0.2:4382. The fingerprint pins the panel's TLS
            certificate; without one the certificate must be trusted by the system CA store.
            """);
    }

    // ---------------- Enrollment ----------------

    private static async Task<int> Join(string[] positional, Dictionary<string, string> opts)
    {
        if (positional.Length < 2) throw new DaemonException("Usage: controlcenter-daemon join <panel-url> <join-token> --fingerprint <sha256>");
        if (!Paths.IsRoot) Log.Warn("Not running as root: VM, service, package and account management will not work.");
        string server = positional[0].TrimEnd('/');
        if (!server.StartsWith("http")) server = "https://" + server;
        var uri = new Uri(server);
        if (uri.Scheme != "https" && uri.Host is not ("localhost" or "127.0.0.1" or "::1"))
            throw new DaemonException("The panel URL must use https://");
        string token = positional[1].Trim();
        string pin = Fingerprint.Normalize(opts.GetValueOrDefault("fingerprint"));
        if (pin.Length > 0 && !Fingerprint.IsValid(pin)) throw new DaemonException("The fingerprint must be 64 hex characters (SHA-256)");

        var existing = ConfigStore.Load();
        if (existing != null && !string.IsNullOrEmpty(existing.MachineId) && !opts.ContainsKey("force"))
            throw new DaemonException($"This node is already enrolled as {existing.MachineId} with {existing.Server}. Run `leave` first or pass --force.");

        // A fresh key per enrollment: re-joining never reuses an identity the panel may have revoked.
        // It is only written to disk once the panel accepted it, so a failed join keeps the old one.
        var key = Identity.CreateNew();
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, cert, _, errors) => Fingerprint.Validate(pin, cert, errors),
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"controlcenter-daemon/{Tunnel.Version}");

        Log.Info($"Enrolling with {server} ...");
        var body = new JsonObject
        {
            ["token"] = token,
            ["publicKey"] = Identity.PublicKeyB64(key),
            ["host"] = Telemetry.HostInfo(),
        };
        HttpResponseMessage resp;
        try
        {
            resp = await http.PostAsync($"{server}/api/enroll", new StringContent(body.ToJsonString(), System.Text.Encoding.UTF8, "application/json"));
        }
        catch (HttpRequestException ex)
        {
            throw new DaemonException($"Could not reach the panel: {ex.Message}");
        }
        var text = await resp.Content.ReadAsStringAsync();
        if (!resp.IsSuccessStatusCode)
        {
            string msg = text;
            try { msg = JsonNode.Parse(text)?["message"]?.GetValue<string>() ?? JsonNode.Parse(text)?["statusMessage"]?.GetValue<string>() ?? text; } catch { }
            throw new DaemonException($"Enrollment refused ({(int)resp.StatusCode}): {msg}");
        }
        var result = JsonNode.Parse(text)!;
        var cfg = new DaemonConfig
        {
            Server = server,
            MachineId = result["machineId"]!.GetValue<string>(),
            Fingerprint = pin,
            TelemetryIntervalMs = result["telemetryIntervalMs"]?.GetValue<int>() ?? 2000,
        };
        Identity.Save(key);
        ConfigStore.Save(cfg);
        Log.Ok($"Enrolled as '{result["name"]?.GetValue<string>()}' ({cfg.MachineId}). Config: {Paths.ConfigFile}");

        if (!opts.ContainsKey("no-service") && Paths.IsRoot && Cmd.Has("systemctl"))
            return ServiceInstaller.Install();
        Log.Info("Start it with: controlcenter-daemon run");
        return 0;
    }

    private static int Status()
    {
        var cfg = ConfigStore.Load();
        if (cfg == null) { Console.WriteLine("Not enrolled. Use `controlcenter-daemon join`."); return 1; }
        Console.WriteLine($"Panel:        {cfg.Server}");
        Console.WriteLine($"Machine ID:   {cfg.MachineId}");
        Console.WriteLine($"TLS pin:      {(string.IsNullOrEmpty(cfg.Fingerprint) ? "system CA store" : cfg.Fingerprint)}");
        Console.WriteLine($"Identity key: {(File.Exists(Paths.KeyFile) ? Paths.KeyFile : "missing")}");
        var id = Telemetry.Identity();
        Console.WriteLine($"SMBIOS UUID:  {id["productUuid"]} ({id["virtualization"]})");
        return 0;
    }

    private static int Leave()
    {
        ServiceInstaller.Uninstall();
        foreach (var f in new[] { Paths.ConfigFile, Paths.KeyFile }) if (File.Exists(f)) File.Delete(f);
        Log.Ok("Enrollment removed. Remove the node in the panel as well.");
        return 0;
    }

    // ---------------- Main loop ----------------

    private static async Task<int> Run()
    {
        var cfg = ConfigStore.Load();
        var key = Identity.LoadExisting();
        if (cfg == null || string.IsNullOrEmpty(cfg.MachineId) || key == null)
        {
            Log.Error("This node isn't enrolled. Create a join command in the panel (Nodes → Add node) and run it here.");
            return 1;
        }

        Telemetry.Register();
        Libvirt.Register();
        Terminal.Register();
        Services.Register();
        Storage.Register();
        Containers.Register();
        Accounts.Register();
        Updates.Register();
        Firewall.Register();
        Logs.Register();

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
        AppDomain.CurrentDomain.ProcessExit += (_, _) => cts.Cancel();

        Log.Info($"controlcenter-daemon {Tunnel.Version} → {cfg.Server} as {cfg.MachineId}");
        int backoff = 2;
        var rng = new Random();
        while (!cts.IsCancellationRequested)
        {
            try
            {
                await using var tunnel = await Tunnel.Connect(cfg, key, cts.Token);
                backoff = 2;
                Log.Ok("Connected and authenticated.");
                int interval = tunnel.ServerConfig.ValueKind == JsonValueKind.Object ? tunnel.ServerConfig.Int("telemetryIntervalMs") ?? cfg.TelemetryIntervalMs : cfg.TelemetryIntervalMs;
                var pump = PumpTelemetry(tunnel, Math.Clamp(interval, 1000, 60_000));
                await tunnel.RunAsync();
                await pump;
                Log.Warn("Disconnected.");
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                Log.Warn($"Connection failed: {ex.Message}");
                if (ex.Message.Contains("revoked", StringComparison.OrdinalIgnoreCase) || ex.Message.Contains("unknown node", StringComparison.OrdinalIgnoreCase))
                    backoff = 300;
            }
            if (cts.IsCancellationRequested) break;
            int wait = backoff + rng.Next(0, Math.Max(1, backoff / 2));
            Log.Info($"Reconnecting in {wait}s");
            try { await Task.Delay(TimeSpan.FromSeconds(wait), cts.Token); } catch { break; }
            backoff = Math.Min(60, Math.Max(backoff, backoff * 2));
        }
        return 0;
    }

    private static async Task PumpTelemetry(Tunnel tunnel, int intervalMs)
    {
        try
        {
            await tunnel.SendJson(new { t = "host", d = Telemetry.HostInfo() });
            Telemetry.Sample(); // prime the counters so the first real sample has rates
            long lastVms = 0, lastHost = Environment.TickCount64;
            while (tunnel.IsOpen)
            {
                await Task.Delay(intervalMs, tunnel.Token);
                await tunnel.SendJson(new { t = "telemetry", d = Telemetry.Sample() });
                if (Libvirt.Available && Environment.TickCount64 - lastVms >= 5000)
                {
                    lastVms = Environment.TickCount64;
                    try { await tunnel.SendJson(new { t = "vms", d = await Libvirt.List() }); }
                    catch (DaemonException ex) { await tunnel.SendJson(new { t = "vms", d = new JsonArray(), e = ex.Message }); }
                }
                if (Environment.TickCount64 - lastHost >= 600_000)
                {
                    lastHost = Environment.TickCount64;
                    await tunnel.SendJson(new { t = "host", d = Telemetry.HostInfo() });
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { Log.Warn($"Telemetry stopped: {ex.Message}"); }
    }
}

public static class ServiceInstaller
{
    private const string Unit = "/etc/systemd/system/controlcenter-daemon.service";
    private const string PackagedUnit = "/usr/lib/systemd/system/controlcenter-daemon.service";

    public static int Install()
    {
        if (!Paths.IsRoot) throw new DaemonException("Installing the service requires root");
        if (!Cmd.Has("systemctl")) throw new DaemonException("systemd is required for the service");
        if (File.Exists(PackagedUnit))
        {
            // Installed from a package (AUR): use its unit instead of writing a second one.
            return EnableAndStart();
        }
        string exe = Environment.ProcessPath ?? throw new DaemonException("Cannot determine executable path");
        File.WriteAllText(Unit, $"""
            [Unit]
            Description=ControlCenter node daemon
            Documentation=https://code.weexnes.dev/ControlCenter/ControlCenter.Daemon
            After=network-online.target libvirtd.service virtqemud.service
            Wants=network-online.target

            [Service]
            Type=simple
            ExecStart={exe} run
            Restart=always
            RestartSec=5
            User=root
            LimitNOFILE=65536
            # The daemon manages VMs, packages, users and services, so it can't be sandboxed tightly.
            # These still apply: no kernel module loading, protected kernel tunables and logs.
            ProtectKernelModules=yes
            ProtectKernelLogs=yes
            ProtectClock=yes
            RestrictRealtime=yes
            LockPersonality=yes
            UMask=0077

            [Install]
            WantedBy=multi-user.target
            """);
        return EnableAndStart();
    }

    private static int EnableAndStart()
    {
        Cmd.Run("systemctl", "daemon-reload").GetAwaiter().GetResult();
        var r = Cmd.Run("systemctl", "enable", "--now", "controlcenter-daemon").GetAwaiter().GetResult();
        if (!r.Ok) throw new DaemonException($"systemctl enable failed: {r.Err.Trim()}");
        Cmd.Run("systemctl", "restart", "controlcenter-daemon").GetAwaiter().GetResult();
        Log.Ok("Service installed and started: systemctl status controlcenter-daemon");
        return 0;
    }

    public static int Uninstall()
    {
        if (!File.Exists(Unit) && !File.Exists(PackagedUnit)) return 0;
        if (!Paths.IsRoot) throw new DaemonException("Removing the service requires root");
        Cmd.Run("systemctl", "disable", "--now", "controlcenter-daemon").GetAwaiter().GetResult();
        if (File.Exists(Unit)) File.Delete(Unit);
        Cmd.Run("systemctl", "daemon-reload").GetAwaiter().GetResult();
        Log.Ok("Service removed.");
        return 0;
    }
}
