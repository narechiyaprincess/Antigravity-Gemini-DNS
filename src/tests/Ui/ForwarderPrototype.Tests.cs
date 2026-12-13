using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 // O7-04 lab prototype (TESTS assembly only — this folder is compiled solely into the test stand):
 // a closed in-memory forwarder over a mock lab:// port namespace. No sockets, no NRPT, no host listener.
 internal sealed class ForwarderPrototype {
  public delegate Task<byte[]> UpstreamHandler(byte[] request, CancellationToken ct);
  public sealed class Result { public bool Ok; public byte[] Response; public string Code = ""; }
  sealed class Port { public UpstreamHandler Upstream; }
  static readonly Dictionary<string, Port> Ports = new Dictionary<string, Port>(StringComparer.OrdinalIgnoreCase);
  static readonly object Gate = new object();
  public static int Queries, UpstreamCalls;
  public const int MaxRequestBytes = 4096;

  public static bool TryBind(string id, UpstreamHandler upstream, out string error) {
   error = "";
   if (string.IsNullOrWhiteSpace(id) || !id.StartsWith("lab://", StringComparison.OrdinalIgnoreCase)) { error = "BAD_LAB_ID"; return false; }
   if (upstream == null) { error = "UPSTREAM_MISSING"; return false; }
   lock (Gate) {
    if (Ports.ContainsKey(id)) { error = "PORT_OCCUPIED"; return false; }
    Ports[id] = new Port { Upstream = upstream };
    return true;
   }
  }
  public static void Release(string id) { lock (Gate) { if (id != null) Ports.Remove(id); } }
  public static bool IsBound(string id) { lock (Gate) return id != null && Ports.ContainsKey(id); }

  public static async Task<Result> QueryAsync(string id, byte[] request, TimeSpan timeout, CancellationToken ct) {
   Interlocked.Increment(ref Queries);
   if (string.IsNullOrWhiteSpace(id) || !id.StartsWith("lab://", StringComparison.OrdinalIgnoreCase))
    return new Result { Code = "BAD_LAB_ID" };
   if (request == null || request.Length == 0 || request.Length > MaxRequestBytes)
    return new Result { Code = "MALFORMED_REQUEST" };
   UpstreamHandler upstream;
   lock (Gate) { if (!Ports.TryGetValue(id, out var p)) return new Result { Code = "PORT_NOT_BOUND" }; upstream = p.Upstream; }
   using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
   if (timeout > TimeSpan.Zero) cts.CancelAfter(timeout);
   try {
    Interlocked.Increment(ref UpstreamCalls);
    var task = upstream(request, cts.Token);
    var done = await Task.WhenAny(task, Task.Delay(Timeout.Infinite, cts.Token)).ConfigureAwait(false);
    if (done != task) return new Result { Code = ct.IsCancellationRequested ? "CANCELLED" : "UPSTREAM_TIMEOUT" };
    byte[] response = await task.ConfigureAwait(false);
    if (response == null || response.Length == 0) return new Result { Code = "MALFORMED_RESPONSE" };
    return new Result { Ok = true, Response = response, Code = "OK" };
   } catch (OperationCanceledException) {
    return new Result { Code = ct.IsCancellationRequested ? "CANCELLED" : "UPSTREAM_TIMEOUT" };
   } catch {
    return new Result { Code = "UPSTREAM_UNAVAILABLE" };
   }
  }
 }
}
