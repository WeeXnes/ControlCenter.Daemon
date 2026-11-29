using System.IO.Enumeration;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using ControlCenter.Daemon.Core;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Modules;

/// <summary>
/// Ships log files to the panel. Collection is incremental: the panel says how much of each file it
/// already has (size plus a hash of the first 4 KiB), and only new bytes are sent. A file that was
/// truncated or rotated (different head) is sent again from the start.
/// </summary>
public static class Logs
{
    private const int HeadBytes = 4096;
    private static readonly string[] Forbidden = ["/proc", "/sys", "/dev", "/run/user"];

    public static void Register()
    {
        Registry.AddCtx("logs.collect", Collect);
        Registry.Add("logs.resolve", async p => await Task.FromResult<object?>(new JsonArray(Resolve(p).Take(2000).Select(f =>
        {
            var fi = new FileInfo(f);
            return (JsonNode?)new JsonObject { ["path"] = f, ["size"] = fi.Length, ["mtime"] = new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeMilliseconds() };
        }).ToArray())));
        Registry.Add("fs.list", async p => await Task.FromResult(Browse(p.Str("path") ?? "/")));
    }

    private static bool Allowed(string path) => !Forbidden.Any(f => path == f || path.StartsWith(f + "/"));

    /// <summary>Expands configured paths. Each entry is a file, a directory, or a glob like /home/*/.pm2/logs/*.log.</summary>
    public static IEnumerable<string> Resolve(JsonElement p)
    {
        bool recursive = p.Bool("recursive", true);
        var include = p.Strs("include");
        var exclude = p.Strs("exclude");
        int maxDepth = Math.Clamp(p.Int("maxDepth") ?? 6, 0, 16);
        var seen = new HashSet<string>();

        bool Matches(string file)
        {
            var name = Path.GetFileName(file);
            if (exclude.Any(x => FileSystemName.MatchesSimpleExpression(x, name) || FileSystemName.MatchesSimpleExpression(x, file))) return false;
            return include.Count == 0 || include.Any(x => FileSystemName.MatchesSimpleExpression(x, name));
        }

        foreach (var raw in p.Strs("paths"))
        {
            var path = raw.Trim();
            if (!path.StartsWith('/') || path.Contains("..") || path.Contains('\0')) continue;
            foreach (var expanded in ExpandGlob(path))
            {
                if (!Allowed(expanded)) continue;
                if (File.Exists(expanded))
                {
                    if (seen.Add(expanded) && (Matches(expanded) || !path.Contains('*'))) yield return expanded;
                }
                else if (Directory.Exists(expanded))
                {
                    var opts = new EnumerationOptions
                    {
                        RecurseSubdirectories = recursive,
                        MaxRecursionDepth = maxDepth,
                        IgnoreInaccessible = true,
                        AttributesToSkip = FileAttributes.ReparsePoint, // never follow symlinked directories out of the tree
                        ReturnSpecialDirectories = false,
                    };
                    IEnumerable<string> files;
                    try { files = Directory.EnumerateFiles(expanded, "*", opts).ToList(); }
                    catch { continue; }
                    foreach (var f in files.OrderBy(x => x))
                        if (Allowed(f) && Matches(f) && seen.Add(f)) yield return f;
                }
            }
        }
    }

    private static IEnumerable<string> ExpandGlob(string path)
    {
        if (!path.Contains('*') && !path.Contains('?')) { yield return path; yield break; }
        var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var current = new List<string> { "/" };
        for (int i = 0; i < segments.Length; i++)
        {
            var seg = segments[i];
            bool last = i == segments.Length - 1;
            var next = new List<string>();
            foreach (var dir in current)
            {
                if (seg.Contains('*') || seg.Contains('?'))
                {
                    try
                    {
                        var entries = last ? Directory.EnumerateFileSystemEntries(dir) : Directory.EnumerateDirectories(dir);
                        next.AddRange(entries.Where(e => FileSystemName.MatchesSimpleExpression(seg, Path.GetFileName(e))));
                    }
                    catch { }
                }
                else next.Add(Path.Combine(dir, seg));
            }
            current = next;
            if (current.Count > 5000) break;
        }
        foreach (var c in current) yield return c;
    }

    private static string HeadHash(FileStream fs, long length)
    {
        int n = (int)Math.Min(HeadBytes, length);
        var buf = new byte[n];
        fs.Position = 0;
        int read = 0;
        while (read < n)
        {
            int r = fs.Read(buf, read, n - read);
            if (r <= 0) break;
            read += r;
        }
        return Convert.ToHexString(SHA256.HashData(buf.AsSpan(0, read)))[..32].ToLowerInvariant();
    }

    private static async Task<object?> Collect(RpcContext ctx)
    {
        var p = ctx.P;
        string collectionId = p.Req("collectionId");
        string sourceId = p.Req("sourceId");
        long maxFile = Math.Clamp(p.Long("maxFileBytes") ?? 64L << 20, 1 << 16, 4L << 30);
        long maxTotal = Math.Clamp(p.Long("maxTotalBytes") ?? 1L << 30, 1 << 20, 64L << 30);
        var known = p.Obj("known");

        long totalSent = 0;
        int files = 0, skipped = 0, unchanged = 0;
        var errors = new JsonArray();
        var buffer = new byte[256 * 1024];

        foreach (var path in Resolve(p))
        {
            if (ctx.Ct.IsCancellationRequested) break;
            if (totalSent >= maxTotal) { skipped++; continue; }
            try
            {
                await using var fs = new FileStream(path, new FileStreamOptions
                {
                    Mode = FileMode.Open,
                    Access = FileAccess.Read,
                    Share = FileShare.ReadWrite | FileShare.Delete,
                    Options = FileOptions.SequentialScan,
                });
                long size = fs.Length;
                var mtime = new DateTimeOffset(File.GetLastWriteTimeUtc(path)).ToUnixTimeMilliseconds();

                string mode = "replace";
                long offset = 0;
                if (known.ValueKind == JsonValueKind.Object && known.TryGetProperty(path, out var k))
                {
                    long ks = k.Long("size") ?? -1;
                    string kh = k.Str("head") ?? "";
                    if (ks >= 0 && size >= ks && HeadHash(fs, Math.Min(ks, HeadBytes)) == kh)
                    {
                        if (size == ks) { unchanged++; continue; }
                        mode = "append";
                        offset = ks;
                    }
                }
                long budget = Math.Min(maxFile, maxTotal - totalSent);
                bool truncated = false;
                if (mode == "replace" && size > budget)
                {
                    // A new or rotated file bigger than the budget: keep its tail, which is the recent part.
                    offset = size - budget;
                    truncated = true;
                }
                long end = Math.Min(size, offset + budget);
                string head = HeadHash(fs, Math.Min(size, HeadBytes));

                uint sid = await ctx.Tunnel.OpenOutgoing("logfile", new
                {
                    collectionId, sourceId, path, mode, offset, size = end, fileSize = size, head, mtime, truncated,
                });
                fs.Position = offset;
                long remaining = end - offset;
                while (remaining > 0)
                {
                    int n = await fs.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, remaining)), ctx.Ct);
                    if (n <= 0) break;
                    await ctx.Tunnel.SendBinary(sid, buffer.AsMemory(0, n));
                    remaining -= n;
                    totalSent += n;
                }
                await ctx.Tunnel.CloseStream(sid, null, 0);
                files++;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                if (errors.Count < 50) errors.Add(new JsonObject { ["path"] = path, ["error"] = ex.Message });
            }
        }
        return new JsonObject
        {
            ["files"] = files,
            ["unchanged"] = unchanged,
            ["skipped"] = skipped,
            ["bytes"] = totalSent,
            ["errors"] = errors,
        };
    }

    private static object Browse(string path)
    {
        Guard.AbsPath(path);
        if (!Directory.Exists(path)) throw new DaemonException("Not a directory");
        var arr = new JsonArray();
        var opts = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = 0 };
        foreach (var d in Directory.EnumerateDirectories(path, "*", opts).OrderBy(x => x).Take(1000))
            arr.Add(new JsonObject { ["name"] = Path.GetFileName(d), ["path"] = d, ["dir"] = true });
        foreach (var f in Directory.EnumerateFiles(path, "*", opts).OrderBy(x => x).Take(2000))
        {
            long size = 0;
            try { size = new FileInfo(f).Length; } catch { }
            arr.Add(new JsonObject { ["name"] = Path.GetFileName(f), ["path"] = f, ["dir"] = false, ["size"] = size });
        }
        return new JsonObject { ["path"] = path, ["parent"] = Path.GetDirectoryName(path.TrimEnd('/')) ?? "/", ["entries"] = arr };
    }
}
