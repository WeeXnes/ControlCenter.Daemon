using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>
/// TLS certificates: inventory (files on disk, acme.sh, Caddy-managed), acme.sh renew/issue, and
/// "deploys" that copy a renewed acme.sh certificate into place with the right owner and mode and
/// reload Caddy. The daemon is root, so no sudo is needed and renewals by acme.sh's own cron are
/// picked up automatically.
/// </summary>
public static partial class Certs
{
    private static string DeployFile => Path.Combine(Paths.StateDir, "cert-deploys.json");
    private static readonly SemaphoreSlim DeployLock = new(1, 1);

    public static void Register()
    {
        Registry.Add("certs.list", async p => await List(p.Strs("paths")));
        Registry.Add("certs.upload", async p => { await Upload(p); return null; });
        Registry.Add("certs.deploy.save", async p => { await SaveDeploy(p.Obj("deploy")); return null; });
        Registry.Add("certs.deploy.remove", async p => { await RemoveDeploy(p.Req("id")); return null; });
        Registry.Add("certs.deploy.run", async p => await RunDeploy(p.Req("id"), force: true));
        Registry.Stream("certs.acme", OpenAcme);
        Registry.Add("certs.dnsTxt", async p => await DnsTxt(p.Req("name")));
        _ = Task.Run(DeployLoop);
    }

    // ---------------- Inventory ----------------

    public static JsonObject? Inspect(string path, string? keyPath = null)
    {
        try
        {
            var text = File.ReadAllText(path);
            var m = Regex.Match(text, "-----BEGIN CERTIFICATE-----[\\s\\S]+?-----END CERTIFICATE-----");
            if (!m.Success) return null;
            using var cert = X509Certificate2.CreateFromPem(m.Value);
            var sans = new JsonArray();
            foreach (var ext in cert.Extensions)
                if (ext is X509SubjectAlternativeNameExtension san)
                    foreach (var d in san.EnumerateDnsNames()) sans.Add(d);
            int chain = Regex.Matches(text, "BEGIN CERTIFICATE").Count;
            bool? keyOk = null;
            if (keyPath != null && File.Exists(keyPath))
            {
                try { using var pair = X509Certificate2.CreateFromPemFile(path, keyPath); keyOk = pair.HasPrivateKey; }
                catch { keyOk = false; }
            }
            string keyType = cert.GetECDsaPublicKey() is { } ec ? $"EC {ec.KeySize}" : cert.GetRSAPublicKey() is { } rsa ? $"RSA {rsa.KeySize}" : "?";
            return new JsonObject
            {
                ["path"] = path,
                ["keyPath"] = keyPath,
                ["subject"] = cert.GetNameInfo(X509NameType.SimpleName, false),
                ["issuer"] = cert.GetNameInfo(X509NameType.SimpleName, true),
                ["issuerOrg"] = Regex.Match(cert.Issuer, @"O=([^,]+)").Groups[1].Value,
                ["sans"] = sans,
                ["notBefore"] = new DateTimeOffset(cert.NotBefore.ToUniversalTime()).ToUnixTimeMilliseconds(),
                ["notAfter"] = new DateTimeOffset(cert.NotAfter.ToUniversalTime()).ToUnixTimeMilliseconds(),
                ["serial"] = cert.SerialNumber,
                ["fingerprint"] = cert.GetCertHashString(HashAlgorithmName.SHA256),
                ["keyType"] = keyType,
                ["chainLength"] = chain,
                ["keyMatches"] = keyOk,
                ["mtime"] = new DateTimeOffset(File.GetLastWriteTimeUtc(path)).ToUnixTimeMilliseconds(),
                ["selfSigned"] = cert.Subject == cert.Issuer,
            };
        }
        catch { return null; }
    }

    /// <summary>Guesses the key that belongs to a certificate file in the same folder.</summary>
    private static string? KeyFor(string certPath)
    {
        var dir = Path.GetDirectoryName(certPath)!;
        var baseName = Path.GetFileNameWithoutExtension(certPath);
        foreach (var c in new[] { "key.pem", "privkey.pem", baseName + ".key", baseName.Replace("cert", "key") + ".pem", "private.key" })
        {
            var p = Path.Combine(dir, c);
            if (p != certPath && File.Exists(p)) return p;
        }
        return null;
    }

    public static IEnumerable<string> AcmeHomes()
    {
        if (Directory.Exists("/root/.acme.sh")) yield return "/root/.acme.sh";
        string[] homes = [];
        try { homes = Directory.GetDirectories("/home"); } catch { }
        foreach (var h in homes) if (Directory.Exists(Path.Combine(h, ".acme.sh"))) yield return Path.Combine(h, ".acme.sh");
    }

    private static Dictionary<string, string> ReadConf(string file)
    {
        var d = new Dictionary<string, string>();
        foreach (var line in File.ReadLines(file))
        {
            var m = Regex.Match(line, @"^(\w+)='?(.*?)'?$");
            if (m.Success) d[m.Groups[1].Value] = m.Groups[2].Value;
        }
        return d;
    }

    private static JsonArray AcmeCerts()
    {
        var arr = new JsonArray();
        foreach (var home in AcmeHomes())
        {
            foreach (var dir in Directory.GetDirectories(home))
            {
                var name = Path.GetFileName(dir);
                bool ecc = name.EndsWith("_ecc");
                var domain = ecc ? name[..^4] : name;
                var conf = Path.Combine(dir, $"{domain}.conf");
                if (!File.Exists(conf)) continue;
                var c = ReadConf(conf);
                var full = Path.Combine(dir, "fullchain.cer");
                var info = File.Exists(full) ? Inspect(full, Path.Combine(dir, $"{domain}.key")) : null;
                long.TryParse(c.GetValueOrDefault("Le_NextRenewTime"), out var next);
                arr.Add(new JsonObject
                {
                    ["home"] = home,
                    ["owner"] = OwnerOf(home),
                    ["domain"] = domain,
                    ["ecc"] = ecc,
                    ["altNames"] = c.GetValueOrDefault("Le_Alt") is { } alt && alt != "no" ? alt : null,
                    ["mode"] = c.GetValueOrDefault("Le_Webroot") ?? "",
                    ["server"] = c.GetValueOrDefault("Le_API") ?? "",
                    ["keyLength"] = c.GetValueOrDefault("Le_Keylength") ?? "",
                    ["nextRenew"] = next > 0 ? next * 1000 : null,
                    ["installCert"] = c.GetValueOrDefault("Le_RealFullChainPath") ?? c.GetValueOrDefault("Le_RealCertPath"),
                    ["reloadCmd"] = c.GetValueOrDefault("Le_ReloadCmd"),
                    ["cert"] = info,
                    ["dir"] = dir,
                });
            }
        }
        return arr;
    }

    private static JsonArray CaddyManaged()
    {
        var arr = new JsonArray();
        var roots = new List<string> { "/var/lib/caddy/.local/share/caddy/certificates", "/root/.local/share/caddy/certificates" };
        try { roots.AddRange(Directory.GetDirectories("/home").Select(h => Path.Combine(h, ".local/share/caddy/certificates"))); } catch { }
        foreach (var root in roots.Where(Directory.Exists))
        {
            foreach (var crt in Directory.EnumerateFiles(root, "*.crt", SearchOption.AllDirectories))
            {
                var info = Inspect(crt, Path.ChangeExtension(crt, ".key"));
                if (info == null) continue;
                info["ca"] = Path.GetFileName(Path.GetDirectoryName(Path.GetDirectoryName(crt)!));
                arr.Add(info);
            }
        }
        return arr;
    }

    private static async Task<object?> List(List<string> extraPaths)
    {
        // Files the Caddyfile points to (sent by the panel) plus anything under /etc/ssl/<name>/.
        var files = new JsonArray();
        var seen = new HashSet<string>();
        var candidates = new List<(string cert, string? key)>();
        foreach (var pair in extraPaths)
        {
            var parts = pair.Split('|');
            if (parts[0].StartsWith('/')) candidates.Add((parts[0], parts.Length > 1 && parts[1].StartsWith('/') ? parts[1] : null));
        }
        try
        {
            foreach (var dir in Directory.GetDirectories("/etc/ssl"))
            {
                if (Path.GetFileName(dir) is "certs" or "private") continue;
                foreach (var f in Directory.GetFiles(dir))
                    if (Regex.IsMatch(f, @"(cert|fullchain|chain|crt)[^/]*\.(pem|cer|crt)$|\.crt$", RegexOptions.IgnoreCase)) candidates.Add((f, null));
            }
        }
        catch { }
        foreach (var (cert, key) in candidates)
        {
            if (!seen.Add(cert) || !File.Exists(cert)) continue;
            var info = Inspect(cert, key ?? KeyFor(cert));
            if (info != null) files.Add(info);
        }
        await Task.CompletedTask;
        return new JsonObject
        {
            ["files"] = files,
            ["acme"] = AcmeCerts(),
            ["caddy"] = CaddyManaged(),
            ["deploys"] = JsonNode.Parse(JsonSerializer.Serialize(LoadDeploys(), JsonOpts.Web)),
            ["acmeHomes"] = new JsonArray(AcmeHomes().Select(h => (JsonNode?)h).ToArray()),
            ["groups"] = new JsonArray(Groups().Select(g => (JsonNode?)g).ToArray()),
        };
    }

    private static IEnumerable<string> Groups()
    {
        try { return File.ReadLines("/etc/group").Select(l => l.Split(':')[0]).Where(g => g.Length > 0).ToList(); }
        catch { return []; }
    }

    private static string OwnerOf(string path)
    {
        var r = Cmd.Run("stat", "-c", "%U", path).GetAwaiter().GetResult();
        return r.Ok ? r.Out.Trim() : "root";
    }

    // ---------------- Writing certificate files ----------------

    private static string Dest(string? path, string what)
    {
        Guard.AbsPath(path, what);
        if (!path!.StartsWith("/etc/")) throw new DaemonException($"{what} must be under /etc/");
        return path;
    }

    private static async Task WriteFile(string path, byte[] data, string owner, string group, string mode)
    {
        if (!Regex.IsMatch(mode, "^[0-7]{3,4}$")) throw new DaemonException("Invalid mode");
        Guard.User(owner);
        Guard.User(group);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var tmp = path + ".cc-tmp";
        await File.WriteAllBytesAsync(tmp, data);
        (await Cmd.Run("chown", $"{owner}:{group}", tmp)).EnsureOk("chown");
        (await Cmd.Run("chmod", mode, tmp)).EnsureOk("chmod");
        File.Move(tmp, path, overwrite: true);
    }

    private static async Task Upload(JsonElement p)
    {
        var certPem = p.Req("certPem");
        var keyPem = p.Str("keyPem");
        if (!certPem.Contains("BEGIN CERTIFICATE")) throw new DaemonException("That isn't a PEM certificate");
        try { using var c = X509Certificate2.CreateFromPem(certPem); } catch (Exception ex) { throw new DaemonException($"Certificate can't be parsed: {ex.Message}"); }
        if (!string.IsNullOrEmpty(keyPem))
        {
            if (!keyPem.Contains("PRIVATE KEY")) throw new DaemonException("That isn't a PEM private key");
            try { using var pair = X509Certificate2.CreateFromPem(certPem, keyPem); } catch { throw new DaemonException("The key doesn't belong to this certificate"); }
        }
        var certPath = Dest(p.Req("certPath"), "certificate path");
        await WriteFile(certPath, Encoding.UTF8.GetBytes(certPem.Trim() + "\n"), "root", "root", "644");
        if (!string.IsNullOrEmpty(keyPem))
            await WriteFile(Dest(p.Req("keyPath"), "key path"), Encoding.UTF8.GetBytes(keyPem.Trim() + "\n"), "root", p.Str("keyGroup") ?? "root", "640");
        if (p.Bool("reloadCaddy")) await Caddy.ReloadRunning();
    }

    // ---------------- Deploys ----------------

    public sealed class Deploy
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];
        public string Home { get; set; } = "";
        public string Domain { get; set; } = "";
        public bool Ecc { get; set; } = true;
        public string CertPath { get; set; } = "";
        public string KeyPath { get; set; } = "";
        public string CertOwner { get; set; } = "root";
        public string CertGroup { get; set; } = "root";
        public string CertMode { get; set; } = "644";
        public string KeyOwner { get; set; } = "root";
        public string KeyGroup { get; set; } = "ssl-cert";
        public string KeyMode { get; set; } = "640";
        public bool ReloadCaddy { get; set; } = true;
        public long LastRun { get; set; }
        public string? LastResult { get; set; }
        public string? LastFingerprint { get; set; }
    }

    private static List<Deploy> LoadDeploys()
    {
        try { return File.Exists(DeployFile) ? JsonSerializer.Deserialize<List<Deploy>>(File.ReadAllText(DeployFile), JsonOpts.Web) ?? [] : []; }
        catch { return []; }
    }

    private static void SaveDeploys(List<Deploy> list) => Paths.WritePrivateFile(DeployFile, JsonSerializer.Serialize(list, JsonOpts.Web));

    private static string SourceDir(Deploy d) => Path.Combine(d.Home, d.Ecc ? $"{d.Domain}_ecc" : d.Domain);

    private static async Task SaveDeploy(JsonElement p)
    {
        var d = JsonSerializer.Deserialize<Deploy>(p.GetRawText(), JsonOpts.Web) ?? throw new DaemonException("Missing deploy");
        if (!AcmeHomes().Contains(d.Home)) throw new DaemonException("Unknown acme.sh home");
        Guard.Name(d.Domain.Replace("*.", "wild."), "domain");
        if (!Directory.Exists(SourceDir(d))) throw new DaemonException($"{SourceDir(d)} not found");
        Dest(d.CertPath, "certificate path");
        Dest(d.KeyPath, "key path");
        foreach (var x in new[] { d.CertOwner, d.CertGroup, d.KeyOwner, d.KeyGroup }) Guard.User(x);
        await DeployLock.WaitAsync();
        try
        {
            var list = LoadDeploys();
            var i = list.FindIndex(x => x.Id == d.Id);
            if (i >= 0) { d.LastRun = list[i].LastRun; d.LastResult = list[i].LastResult; d.LastFingerprint = list[i].LastFingerprint; list[i] = d; }
            else list.Add(d);
            SaveDeploys(list);
        }
        finally { DeployLock.Release(); }
        await RunDeploy(d.Id, force: false);
    }

    private static async Task RemoveDeploy(string id)
    {
        await DeployLock.WaitAsync();
        try { var list = LoadDeploys(); list.RemoveAll(x => x.Id == id); SaveDeploys(list); }
        finally { DeployLock.Release(); }
    }

    /// <summary>Copies the acme.sh certificate into place when it differs from what is installed.</summary>
    private static async Task<object?> RunDeploy(string id, bool force)
    {
        await DeployLock.WaitAsync();
        try
        {
            var list = LoadDeploys();
            var d = list.FirstOrDefault(x => x.Id == id) ?? throw new DaemonException("Deploy not found");
            var src = SourceDir(d);
            var full = Path.Combine(src, "fullchain.cer");
            var key = Path.Combine(src, $"{d.Domain}.key");
            if (!File.Exists(full) || !File.Exists(key)) throw new DaemonException($"Certificate files missing in {src}");
            var srcFp = Inspect(full)?["fingerprint"]?.GetValue<string>();
            var destFp = File.Exists(d.CertPath) ? Inspect(d.CertPath)?["fingerprint"]?.GetValue<string>() : null;
            bool changed = force || srcFp != destFp || !File.Exists(d.KeyPath);
            string result;
            if (changed)
            {
                using (var pair = X509Certificate2.CreateFromPemFile(full, key)) { if (!pair.HasPrivateKey) throw new DaemonException("acme.sh key doesn't match its certificate"); }
                await WriteFile(d.CertPath, await File.ReadAllBytesAsync(full), d.CertOwner, d.CertGroup, d.CertMode);
                await WriteFile(d.KeyPath, await File.ReadAllBytesAsync(key), d.KeyOwner, d.KeyGroup, d.KeyMode);
                if (d.ReloadCaddy) await Caddy.ReloadRunning();
                result = $"Installed certificate {srcFp?[..16]}…";
                Log.Info($"Deployed {d.Domain} certificate to {d.CertPath}");
            }
            else result = "Up to date";
            d.LastRun = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            d.LastResult = result;
            d.LastFingerprint = srcFp;
            SaveDeploys(list);
            return new JsonObject { ["changed"] = changed, ["result"] = result };
        }
        catch (Exception ex)
        {
            var list = LoadDeploys();
            var d = list.FirstOrDefault(x => x.Id == id);
            if (d != null) { d.LastRun = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(); d.LastResult = "Error: " + ex.Message; SaveDeploys(list); }
            throw;
        }
        finally { DeployLock.Release(); }
    }

    /// <summary>Picks up renewals done by acme.sh's own cron job.</summary>
    private static async Task DeployLoop()
    {
        await Task.Delay(TimeSpan.FromSeconds(30));
        while (true)
        {
            foreach (var d in LoadDeploys())
            {
                try { await RunDeploy(d.Id, force: false); }
                catch (Exception ex) { Log.Warn($"Certificate deploy {d.Domain}: {ex.Message}"); }
            }
            await Task.Delay(TimeSpan.FromMinutes(5));
        }
    }

    // ---------------- acme.sh ----------------

    [GeneratedRegex(@"^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9-]{0,62}\.)+[a-zA-Z]{2,63}$")]
    private static partial Regex DomainRx();

    [GeneratedRegex(@"^dns_[a-z0-9_]{2,40}$")]
    private static partial Regex DnsApiRx();

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_]{0,63}$")]
    private static partial Regex EnvRx();

    private static readonly HttpClient Doh = new() { Timeout = TimeSpan.FromSeconds(8) };

    /// <summary>
    /// TXT records as public resolvers see them (DNS-over-HTTPS at Cloudflare and Google), so a
    /// manual DNS challenge is only submitted once the CA will find the records.
    /// </summary>
    private static async Task<object?> DnsTxt(string name)
    {
        if (!Regex.IsMatch(name, @"^_acme-challenge\.[a-zA-Z0-9.-]{3,250}$")) throw new DaemonException("Only _acme-challenge names can be checked");
        var result = new JsonObject();
        foreach (var (label, url) in new[] { ("cloudflare", "https://cloudflare-dns.com/dns-query"), ("google", "https://dns.google/resolve") })
        {
            var values = new JsonArray();
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, $"{url}?name={Uri.EscapeDataString(name)}&type=TXT");
                req.Headers.Accept.ParseAdd("application/dns-json");
                using var resp = await Doh.SendAsync(req);
                var j = JsonNode.Parse(await resp.Content.ReadAsStringAsync());
                foreach (var a in j?["Answer"]?.AsArray() ?? [])
                    if (a?["type"]?.GetValue<int>() == 16) values.Add(a["data"]!.GetValue<string>().Replace("\"", "").Trim());
            }
            catch (Exception ex) { result[label + "Error"] = ex.Message; }
            result[label] = values;
        }
        return result;
    }

    /// <summary>Optional CA switch, e.g. from ZeroSSL to Let's Encrypt (`--renew --server letsencrypt --force`).</summary>
    private static void AddServer(List<string> args, JsonElement p)
    {
        if (p.Str("server") is "letsencrypt" or "zerossl" or "buypass" or "google") args.AddRange(["--server", p.Str("server")!]);
    }

    /// <summary>Runs acme.sh as the user who owns that acme.sh home, streaming its output.</summary>
    private static Task<IStreamHandler> OpenAcme(Tunnel tunnel, uint sid, JsonElement p)
    {
        var home = p.Req("home");
        if (!AcmeHomes().Contains(home)) throw new DaemonException("Unknown acme.sh home");
        var owner = OwnerOf(home);
        var userHome = Path.GetDirectoryName(home)!;
        var script = Path.Combine(home, "acme.sh");
        if (!File.Exists(script)) throw new DaemonException($"{script} not found");

        var domains = p.Strs("domains");
        if (p.Str("domain") is { Length: > 0 } one) domains.Insert(0, one);
        foreach (var d in domains) if (!DomainRx().IsMatch(d)) throw new DaemonException($"Invalid domain {d}");
        bool ecc = p.Bool("ecc", true);

        var args = new List<string> { "--home", home };
        switch (p.Req("action"))
        {
            case "renew":
            {
                args.AddRange(["--renew", "-d", domains[0]]);
                if (ecc) args.Add("--ecc");
                if (p.Bool("force")) args.Add("--force");
                // Manual DNS certificates refuse to renew without this acknowledgement. Step 1
                // prints the TXT records and exits non-zero on purpose; "finish-manual" verifies.
                var conf = Path.Combine(home, ecc ? $"{domains[0]}_ecc" : domains[0], $"{domains[0]}.conf");
                if (File.Exists(conf) && ReadConf(conf).GetValueOrDefault("Le_Webroot") == "dns")
                    args.Add("--yes-I-know-dns-manual-mode-enough-go-ahead-please");
                AddServer(args, p);
                break;
            }
            case "issue":
            {
                if (domains.Count == 0) throw new DaemonException("Add at least one domain");
                args.Add("--issue");
                foreach (var d in domains) args.AddRange(["-d", d]);
                var mode = p.Req("mode");
                if (mode == "dns-manual") args.AddRange(["--dns", "--yes-I-know-dns-manual-mode-enough-go-ahead-please"]);
                else if (mode == "dns-api")
                {
                    var provider = p.Req("provider");
                    if (!DnsApiRx().IsMatch(provider)) throw new DaemonException("Provider must look like dns_cf");
                    args.AddRange(["--dns", provider]);
                }
                else if (mode == "webroot") args.AddRange(["-w", Guard.AbsPath(p.Req("webroot"), "webroot")]);
                else throw new DaemonException("Unknown challenge mode");
                args.AddRange(["--keylength", p.Str("keyLength") is "2048" or "3072" or "4096" ? p.Str("keyLength")! : "ec-256"]);
                if (p.Str("server") is "letsencrypt" or "zerossl" or "buypass") args.AddRange(["--server", p.Str("server")!]);
                break;
            }
            case "finish-manual":
                // Second step of manual DNS mode, after the TXT records exist. --force is required:
                // step 1 already moved the next-renewal date, so without it acme.sh skips and never
                // verifies. With it, acme.sh reuses the pending authorizations (the same TXT values).
                args.AddRange(["--renew", "-d", domains[0], "--force", "--yes-I-know-dns-manual-mode-enough-go-ahead-please"]);
                if (ecc) args.Add("--ecc");
                AddServer(args, p);
                break;
            default: throw new DaemonException("Unknown acme.sh action");
        }

        var env = new Dictionary<string, string> { ["HOME"] = userHome };
        if (p.Obj("env").ValueKind == JsonValueKind.Object)
            foreach (var kv in p.Obj("env").EnumerateObject())
            {
                if (!EnvRx().IsMatch(kv.Name) || kv.Value.ValueKind != JsonValueKind.String) throw new DaemonException("Invalid environment variable");
                env[kv.Name] = kv.Value.GetString()!;
            }

        // DNS API credentials go through the environment, never the command line (ps would show them).
        if (owner == "root") return Task.FromResult(Jobs.Start(tunnel, sid, script, args, env));
        Guard.User(owner);
        var all = new List<string> { "-p", "-u", owner, "--", script };
        all.AddRange(args);
        return Task.FromResult(Jobs.Start(tunnel, sid, "runuser", all, env));
    }
}
