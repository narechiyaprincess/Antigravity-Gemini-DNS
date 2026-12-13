using System;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 // O7-04: lab forwarder prototype scenarios (mock transport only; the Stable artifact has no such type).
 public static partial class OfflineTests {
  static void RunForwarderPrototypeTests() {
   string id = "lab://o704-" + Guid.NewGuid().ToString("N").Substring(0, 8);
   byte[] req = Encoding.UTF8.GetBytes("query:example.test");
   try {
    int directCalls = 0;
    ForwarderPrototype.UpstreamHandler echo = (r, ct) => { directCalls++; return Task.FromResult(r); };
    Check(ForwarderPrototype.TryBind(id, echo, out string bindErr) && bindErr == "" && ForwarderPrototype.IsBound(id), "O7-04: lab bind succeeds in the mock namespace");
    Check(!ForwarderPrototype.TryBind(id, echo, out string occErr) && occErr == "PORT_OCCUPIED", "O7-04: occupied lab port refuses a second bind");
    var ok = Sync(() => ForwarderPrototype.QueryAsync(id, req, TimeSpan.FromSeconds(5), CancellationToken.None));
    Check(ok.Ok && ok.Code == "OK" && ok.Response.AsSpan().SequenceEqual(req) && directCalls == 1, "O7-04: query reaches the test upstream exactly once (same fan-out as a direct call)");
    var missing = Sync(() => ForwarderPrototype.QueryAsync("lab://never-bound", req, TimeSpan.FromSeconds(5), CancellationToken.None));
    Check(!missing.Ok && missing.Code == "PORT_NOT_BOUND", "O7-04: unbound lab id is refused without touching any upstream");
    var malformed = Sync(() => ForwarderPrototype.QueryAsync(id, Array.Empty<byte>(), TimeSpan.FromSeconds(5), CancellationToken.None));
    Check(!malformed.Ok && malformed.Code == "MALFORMED_REQUEST" && directCalls == 1, "O7-04: malformed (empty/oversize) request never reaches upstream");
    ForwarderPrototype.Release(id);
    var afterRelease = Sync(() => ForwarderPrototype.QueryAsync(id, req, TimeSpan.FromSeconds(5), CancellationToken.None));
    Check(!afterRelease.Ok && afterRelease.Code == "PORT_NOT_BOUND" && !ForwarderPrototype.IsBound(id), "O7-04: release frees the lab port and the resource is gone");
    Check(ForwarderPrototype.TryBind(id, (r, ct) => Task.FromException<byte[]>(new InvalidOperationException("upstream down")), out _) && ForwarderPrototype.TryBind(id + "-x", (r, ct) => Task.FromResult(Array.Empty<byte>()), out _), "O7-04: port can be re-bound after release");
    var down = Sync(() => ForwarderPrototype.QueryAsync(id, req, TimeSpan.FromSeconds(5), CancellationToken.None));
    Check(!down.Ok && down.Code == "UPSTREAM_UNAVAILABLE", "O7-04: unavailable upstream surfaces as a refusal, not a hang");
    var emptyResp = Sync(() => ForwarderPrototype.QueryAsync(id + "-x", req, TimeSpan.FromSeconds(5), CancellationToken.None));
    Check(!emptyResp.Ok && emptyResp.Code == "MALFORMED_RESPONSE", "O7-04: empty upstream response is malformed, never a success");
    ForwarderPrototype.Release(id + "-x");
    Check(ForwarderPrototype.TryBind(id + "-stall", async (r, ct) => { await Task.Delay(5000, ct); return r; }, out _), "O7-04: stall fixture binds");
    var timed = Sync(() => ForwarderPrototype.QueryAsync(id + "-stall", req, TimeSpan.FromMilliseconds(150), CancellationToken.None));
    Check(!timed.Ok && timed.Code == "UPSTREAM_TIMEOUT", "O7-04: stalled upstream times out inside the budget");
    using var cts = new CancellationTokenSource();
    cts.Cancel();
    var cancelled = Sync(() => ForwarderPrototype.QueryAsync(id + "-stall", req, TimeSpan.FromSeconds(30), cts.Token));
    Check(!cancelled.Ok && cancelled.Code == "CANCELLED", "O7-04: caller cancellation is distinct from timeout");
    ForwarderPrototype.Release(id + "-stall");
    ForwarderPrototype.Release(id);
    Check(!ForwarderPrototype.TryBind("http://127.0.0.1:5353", echo, out string badId) && badId == "BAD_LAB_ID", "O7-04: non-lab bind ids are refused (no real-socket namespace)");
   } finally {
    ForwarderPrototype.Release(id);
    ForwarderPrototype.Release(id + "-x");
    ForwarderPrototype.Release(id + "-stall");
   }
  }
 }
}
