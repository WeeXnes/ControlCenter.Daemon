using System.Buffers.Binary;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ControlCenter.Daemon.Util;

namespace ControlCenter.Daemon.Core;

/// <summary>A live bidirectional byte stream multiplexed over the tunnel (terminal, VNC, journal follow, job output, log upload).</summary>
public interface IStreamHandler
{
    /// <summary>Bytes from the panel to this stream.</summary>
    Task OnData(ReadOnlyMemory<byte> data);
    /// <summary>Control messages for this stream, e.g. resize.</summary>
    void OnControl(string type, JsonElement msg) { }
    /// <summary>The panel closed the stream or the tunnel dropped.</summary>
    void Close();
}

public sealed class RpcContext(Tunnel tunnel, JsonElement p, CancellationToken ct)
{
    public Tunnel Tunnel { get; } = tunnel;
    public JsonElement P { get; } = p;
    public CancellationToken Ct { get; } = ct;
}

public delegate Task<object?> RpcHandler(RpcContext ctx);
public delegate Task<IStreamHandler> StreamFactory(Tunnel tunnel, uint sid, JsonElement p);

public static class Registry
{
    public static readonly Dictionary<string, RpcHandler> Rpc = new(StringComparer.Ordinal);
    public static readonly Dictionary<string, StreamFactory> Streams = new(StringComparer.Ordinal);

    public static void AddCtx(string method, RpcHandler h) => Rpc[method] = h;
    public static void Add(string method, Func<JsonElement, Task<object?>> h) => Rpc[method] = ctx => h(ctx.P);
    public static void Stream(string kind, StreamFactory f) => Streams[kind] = f;
}

/// <summary>
/// Frames:
///   text   = JSON control messages {t:...}
///   binary = [uint32 big-endian stream id][payload]
/// Stream ids below 0x80000000 are opened by the panel, ids at or above are opened by the daemon.
/// </summary>
public sealed class Tunnel : IAsyncDisposable
{
    public const string Version = "2.3.0";
    private const int MaxMessageBytes = 64 * 1024 * 1024;

    private readonly ClientWebSocket _ws;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly Dictionary<uint, IStreamHandler> _streams = new();
    private readonly CancellationTokenSource _cts;
    private uint _nextLocalSid = 0x80000000;

    public CancellationToken Token => _cts.Token;
    public bool IsOpen => _ws.State == WebSocketState.Open && !_cts.IsCancellationRequested;
    public JsonElement ServerConfig { get; private set; }

    private Tunnel(ClientWebSocket ws, CancellationToken outer)
    {
        _ws = ws;
        _cts = CancellationTokenSource.CreateLinkedTokenSource(outer);
    }

    public static async Task<Tunnel> Connect(DaemonConfig cfg, ECDsa key, CancellationToken ct)
    {
        var ws = new ClientWebSocket();
        ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
        ws.Options.SetRequestHeader("User-Agent", $"controlcenter-daemon/{Version}");
        string pin = Fingerprint.Normalize(cfg.Fingerprint);
        ws.Options.RemoteCertificateValidationCallback = (_, cert, _, errors) => Fingerprint.Validate(pin, cert, errors);

        var baseUri = new Uri(cfg.Server.TrimEnd('/'));
        var scheme = baseUri.Scheme == "http" ? "ws" : "wss";
        if (scheme == "ws" && !IsLoopback(baseUri.Host))
            throw new DaemonException("Refusing an unencrypted connection to a non-local panel. Use https://");
        var uri = new UriBuilder(baseUri) { Scheme = scheme, Path = "/ws/daemon", Port = baseUri.Port }.Uri;

        await ws.ConnectAsync(uri, ct);
        var tunnel = new Tunnel(ws, ct);

        // Challenge-response: the panel sends a fresh nonce, we sign it with our enrolled key.
        using var hello = await tunnel.ReceiveJson(TimeSpan.FromSeconds(10));
        if (hello.RootElement.Str("t") != "hello") throw new DaemonException("Unexpected greeting from panel");
        string nonce = hello.RootElement.Req("nonce");
        if (nonce.Length < 32) throw new DaemonException("Panel nonce too short");

        await tunnel.SendJson(new
        {
            t = "auth",
            machineId = cfg.MachineId,
            sig = Identity.SignChallenge(key, nonce, cfg.MachineId),
            version = Version,
        });

        using var ready = await tunnel.ReceiveJson(TimeSpan.FromSeconds(10));
        var r = ready.RootElement;
        if (r.Str("t") == "error") throw new DaemonException(r.Str("e") ?? "Rejected by panel");
        if (r.Str("t") != "ready") throw new DaemonException("Unexpected reply from panel");
        tunnel.ServerConfig = r.Obj("config").ValueKind == JsonValueKind.Object ? r.Obj("config").Clone() : default;
        return tunnel;
    }

    private static bool IsLoopback(string host) => host is "localhost" or "127.0.0.1" or "::1" or "[::1]";

    private async Task<JsonDocument> ReceiveJson(TimeSpan timeout)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        cts.CancelAfter(timeout);
        var (type, data) = await ReceiveMessage(cts.Token);
        if (type != WebSocketMessageType.Text) throw new DaemonException("Expected a text frame");
        return JsonDocument.Parse(data);
    }

    private async Task<(WebSocketMessageType, byte[])> ReceiveMessage(CancellationToken ct)
    {
        var buffer = new byte[64 * 1024];
        using var ms = new MemoryStream();
        while (true)
        {
            var res = await _ws.ReceiveAsync(buffer, ct);
            if (res.MessageType == WebSocketMessageType.Close) throw new WebSocketException($"Panel closed the connection: {res.CloseStatusDescription}");
            ms.Write(buffer, 0, res.Count);
            if (ms.Length > MaxMessageBytes) throw new DaemonException("Frame too large");
            if (res.EndOfMessage) return (res.MessageType, ms.ToArray());
        }
    }

    public async Task SendJson(object msg)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(msg, JsonOpts.Web);
        await _sendLock.WaitAsync(_cts.Token);
        try { await _ws.SendAsync(bytes, WebSocketMessageType.Text, true, _cts.Token); }
        finally { _sendLock.Release(); }
    }

    public async Task SendBinary(uint sid, ReadOnlyMemory<byte> data)
    {
        // Large chunks are split so a big upload never starves the terminal or telemetry.
        const int chunk = 256 * 1024;
        for (int off = 0; off < data.Length || (off == 0 && data.Length == 0); off += chunk)
        {
            var part = data.Slice(off, Math.Min(chunk, data.Length - off));
            var frame = new byte[4 + part.Length];
            BinaryPrimitives.WriteUInt32BigEndian(frame, sid);
            part.CopyTo(frame.AsMemory(4));
            await _sendLock.WaitAsync(_cts.Token);
            try { await _ws.SendAsync(frame, WebSocketMessageType.Binary, true, _cts.Token); }
            finally { _sendLock.Release(); }
            if (data.Length == 0) break;
        }
    }

    /// <summary>Opens a daemon-initiated stream (used for log uploads).</summary>
    public async Task<uint> OpenOutgoing(string kind, object p)
    {
        uint sid;
        lock (_streams) sid = _nextLocalSid++;
        await SendJson(new { t = "open", sid, kind, p });
        return sid;
    }

    public Task CloseStream(uint sid, string? error = null, int? code = null)
    {
        IStreamHandler? h;
        lock (_streams) { _streams.Remove(sid, out h); }
        return SendJson(new { t = "close", sid, e = error, code });
    }

    public async Task RunAsync()
    {
        try
        {
            while (IsOpen)
            {
                var (type, data) = await ReceiveMessage(_cts.Token);
                if (type == WebSocketMessageType.Binary)
                {
                    if (data.Length < 4) continue;
                    uint sid = BinaryPrimitives.ReadUInt32BigEndian(data);
                    IStreamHandler? h;
                    lock (_streams) _streams.TryGetValue(sid, out h);
                    if (h != null)
                    {
                        try { await h.OnData(data.AsMemory(4)); }
                        catch (Exception ex) { _ = CloseStream(sid, ex.Message); h.Close(); }
                    }
                    continue;
                }

                JsonDocument doc;
                try { doc = JsonDocument.Parse(data); } catch { continue; }
                _ = Dispatch(doc);
            }
        }
        finally
        {
            List<IStreamHandler> all;
            lock (_streams) { all = _streams.Values.ToList(); _streams.Clear(); }
            foreach (var h in all) { try { h.Close(); } catch { } }
            _cts.Cancel();
        }
    }

    private async Task Dispatch(JsonDocument doc)
    {
        using var _ = doc;
        var m = doc.RootElement;
        string t = m.Str("t") ?? "";
        try
        {
            switch (t)
            {
                case "req":
                    await HandleRpc(m);
                    break;
                case "open":
                    await HandleOpen(m);
                    break;
                case "close":
                {
                    uint sid = (uint)(m.Long("sid") ?? 0);
                    IStreamHandler? h;
                    lock (_streams) _streams.Remove(sid, out h);
                    h?.Close();
                    break;
                }
                case "ping":
                    await SendJson(new { t = "pong", ts = m.Long("ts") });
                    break;
                default:
                    if (m.Long("sid") is long s)
                    {
                        IStreamHandler? h;
                        lock (_streams) _streams.TryGetValue((uint)s, out h);
                        h?.OnControl(t, m);
                    }
                    break;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Log.Warn($"Handling '{t}' failed: {ex.Message}");
        }
    }

    private async Task HandleRpc(JsonElement m)
    {
        var id = m.Long("id") ?? 0;
        var method = m.Str("m") ?? "";
        var p = m.Obj("p");
        if (!Registry.Rpc.TryGetValue(method, out var handler))
        {
            await SendJson(new { t = "res", id, ok = false, e = $"Unknown method '{method}'" });
            return;
        }
        try
        {
            var result = await handler(new RpcContext(this, p, _cts.Token));
            await SendJson(new { t = "res", id, ok = true, r = result });
        }
        catch (DaemonException ex)
        {
            await SendJson(new { t = "res", id, ok = false, e = ex.Message });
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Log.Warn($"{method} failed: {ex}");
            await SendJson(new { t = "res", id, ok = false, e = $"{method} failed: {ex.Message}" });
        }
    }

    private async Task HandleOpen(JsonElement m)
    {
        uint sid = (uint)(m.Long("sid") ?? 0);
        string kind = m.Str("kind") ?? "";
        if (sid >= 0x80000000) return;
        if (!Registry.Streams.TryGetValue(kind, out var factory))
        {
            await SendJson(new { t = "close", sid, e = $"Unknown stream kind '{kind}'" });
            return;
        }
        try
        {
            var handler = await factory(this, sid, m.Obj("p").Clone());
            lock (_streams) _streams[sid] = handler;
            await SendJson(new { t = "opened", sid });
        }
        catch (Exception ex)
        {
            await SendJson(new { t = "close", sid, e = ex is DaemonException ? ex.Message : $"Could not open {kind}: {ex.Message}" });
        }
    }

    public void Forget(uint sid)
    {
        lock (_streams) _streams.Remove(sid);
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try
        {
            if (_ws.State == WebSocketState.Open)
            {
                using var c = new CancellationTokenSource(1000);
                await _ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "bye", c.Token);
            }
        }
        catch { }
        _ws.Dispose();
    }
}
