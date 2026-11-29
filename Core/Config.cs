using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Core;

public sealed class DaemonConfig
{
    /// <summary>Base URL of the panel, e.g. https://10.0.0.2:4382</summary>
    [JsonPropertyName("server")] public string Server { get; set; } = "";
    [JsonPropertyName("machineId")] public string MachineId { get; set; } = "";
    /// <summary>SHA-256 of the panel's TLS certificate (hex, no colons). Empty means the system CA store must validate it.</summary>
    [JsonPropertyName("fingerprint")] public string Fingerprint { get; set; } = "";
    [JsonPropertyName("telemetryIntervalMs")] public int TelemetryIntervalMs { get; set; } = 2000;
}

public static class Paths
{
    public static bool IsRoot => Environment.UserName == "root" || (OperatingSystem.IsLinux() && geteuid() == 0);

    [System.Runtime.InteropServices.DllImport("libc")] private static extern uint geteuid();

    public static string ConfigDir => IsRoot
        ? "/etc/controlcenter"
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config", "controlcenter-daemon");

    public static string StateDir => IsRoot
        ? "/var/lib/controlcenter-daemon"
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "state", "controlcenter-daemon");

    public static string ConfigFile => Path.Combine(ConfigDir, "daemon.json");
    public static string KeyFile => Path.Combine(ConfigDir, "daemon.key");

    public static void EnsurePrivateDir(string dir)
    {
        Directory.CreateDirectory(dir);
        if (OperatingSystem.IsLinux())
        {
            try { File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); } catch { }
        }
    }

    public static void WritePrivateFile(string path, string content)
    {
        EnsurePrivateDir(Path.GetDirectoryName(path)!);
        var tmp = path + ".tmp";
        using (var fs = new FileStream(tmp, new FileStreamOptions
        {
            Mode = FileMode.Create,
            Access = FileAccess.Write,
            UnixCreateMode = OperatingSystem.IsWindows() ? null : UnixFileMode.UserRead | UnixFileMode.UserWrite,
        }))
        using (var w = new StreamWriter(fs))
        {
            w.Write(content);
        }
        File.Move(tmp, path, overwrite: true);
    }
}

public static class ConfigStore
{
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };

    public static DaemonConfig? Load()
    {
        try
        {
            if (!File.Exists(Paths.ConfigFile)) return null;
            return JsonSerializer.Deserialize<DaemonConfig>(File.ReadAllText(Paths.ConfigFile));
        }
        catch (Exception ex)
        {
            Log.Warn($"Could not read {Paths.ConfigFile}: {ex.Message}");
            return null;
        }
    }

    public static void Save(DaemonConfig cfg) => Paths.WritePrivateFile(Paths.ConfigFile, JsonSerializer.Serialize(cfg, Opts));
}

/// <summary>The node's long-lived ECDSA P-256 identity. The private key never leaves this machine.</summary>
public static class Identity
{
    public static ECDsa LoadOrCreate()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        if (File.Exists(Paths.KeyFile))
        {
            key.ImportFromPem(File.ReadAllText(Paths.KeyFile));
            return key;
        }
        Paths.WritePrivateFile(Paths.KeyFile, key.ExportPkcs8PrivateKeyPem());
        return key;
    }

    public static ECDsa? LoadExisting()
    {
        if (!File.Exists(Paths.KeyFile)) return null;
        var key = ECDsa.Create();
        key.ImportFromPem(File.ReadAllText(Paths.KeyFile));
        return key;
    }

    /// <summary>A new key that only exists in memory until <see cref="Save"/> is called.</summary>
    public static ECDsa CreateNew() => ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public static void Save(ECDsa key) => Paths.WritePrivateFile(Paths.KeyFile, key.ExportPkcs8PrivateKeyPem());

    public static string PublicKeyB64(ECDsa key) => Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());

    /// <summary>Signs the server's challenge. The context string stops the signature being reused for anything else.</summary>
    public static string SignChallenge(ECDsa key, string nonce, string machineId)
    {
        var data = System.Text.Encoding.UTF8.GetBytes($"controlcenter-daemon-auth:v2:{nonce}:{machineId}");
        return Convert.ToBase64String(key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }
}

public static class Log
{
    private static readonly object Lock = new();

    private static void Write(string level, string msg, ConsoleColor? color = null)
    {
        lock (Lock)
        {
            if (color.HasValue) Console.ForegroundColor = color.Value;
            Console.WriteLine($"{DateTime.Now:HH:mm:ss} {level} {msg}");
            if (color.HasValue) Console.ResetColor();
        }
    }

    public static void Info(string msg) => Write("info ", msg);
    public static void Ok(string msg) => Write("ok   ", msg, ConsoleColor.Green);
    public static void Warn(string msg) => Write("warn ", msg, ConsoleColor.Yellow);
    public static void Error(string msg) => Write("error", msg, ConsoleColor.Red);
}

public static class Fingerprint
{
    public static string Normalize(string? fp) => (fp ?? "").Replace(":", "").Replace(" ", "").Trim().ToUpperInvariant();

    public static bool IsValid(string fp) => fp.Length == 64 && fp.All(Uri.IsHexDigit);

    /// <summary>TLS validation: an exact pin match when a pin is set, otherwise a fully valid system chain. Never trust-on-first-use.</summary>
    public static bool Validate(string pin, System.Security.Cryptography.X509Certificates.X509Certificate? cert, System.Net.Security.SslPolicyErrors errors)
    {
        if (cert == null) return false;
        if (!string.IsNullOrEmpty(pin))
        {
            var presented = Convert.ToHexString(cert.GetCertHash(HashAlgorithmName.SHA256));
            bool ok = CryptographicOperations.FixedTimeEquals(
                System.Text.Encoding.ASCII.GetBytes(presented), System.Text.Encoding.ASCII.GetBytes(pin));
            if (!ok) Log.Error($"TLS certificate mismatch. Expected {pin}, got {presented}. Refusing to connect.");
            return ok;
        }
        if (errors != System.Net.Security.SslPolicyErrors.None)
        {
            Log.Error($"TLS certificate is not trusted ({errors}) and no fingerprint is pinned. Re-join with --fingerprint.");
            return false;
        }
        return true;
    }
}

public static class JsonOpts
{
    public static readonly JsonSerializerOptions Web = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
    };
}

/// <summary>Small helpers for reading RPC params.</summary>
public static class P
{
    public static string? Str(this JsonElement e, string name)
        => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    public static string Req(this JsonElement e, string name)
        => e.Str(name) ?? throw new DaemonException($"Missing parameter '{name}'");

    public static long? Long(this JsonElement e, string name)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out var v)) return null;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var l)) return l;
        if (v.ValueKind == JsonValueKind.Number) return (long)v.GetDouble();
        if (v.ValueKind == JsonValueKind.String && long.TryParse(v.GetString(), out var s)) return s;
        return null;
    }

    public static int? Int(this JsonElement e, string name) => e.Long(name) is long l ? (int)l : null;

    public static bool Bool(this JsonElement e, string name, bool def = false)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out var v)) return def;
        return v.ValueKind switch { JsonValueKind.True => true, JsonValueKind.False => false, _ => def };
    }

    public static List<string> Strs(this JsonElement e, string name)
    {
        var list = new List<string>();
        if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Array)
            foreach (var x in v.EnumerateArray()) if (x.ValueKind == JsonValueKind.String) list.Add(x.GetString()!);
        return list;
    }

    public static JsonElement Obj(this JsonElement e, string name)
        => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) ? v : default;
}
