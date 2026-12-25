using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 // Clean-room local loopback HTTP CONNECT proxy (non-MITM, zero CA), loopback UDP DNS relay,
 // per-host loopback :443 forwarder, port-collision/excluded-range diagnostics, forwarded-socket
 // egress attribution, atomic gate.json IPC snapshot, and 64 KiB compact rolling beta log.

 internal enum BetaBindCause { None, Held, Reserved, Denied, Other }

 internal sealed record BetaPortBlocker(string Slot, int Port, string Protocol, BetaBindCause Cause, string Owner, string Hint);

 internal static class BetaPortDiagnostics {
  public static (int Low, int High)[] ParseExcludedRanges(string netshOutput) {
   var list = new List<(int, int)>();
   if (string.IsNullOrWhiteSpace(netshOutput)) return list.ToArray();
   // Locale-independent: every range row starts with two integer port tokens.
   var rx = new Regex(@"^\s*(\d{1,5})\s+(\d{1,5})\b", RegexOptions.Multiline);
   foreach (Match m in rx.Matches(netshOutput)) {
    if (int.TryParse(m.Groups[1].Value, out int lo) && int.TryParse(m.Groups[2].Value, out int hi) &&
        lo >= 1 && hi >= lo && hi <= 65535) {
     list.Add((lo, hi));
    }
   }
   return list.ToArray();
  }

  public static BetaPortBlocker Diagnose(string slot, int port, string protocol, Exception ex, Func<string, string> netshRunner = null) {
   var sockErr = ex is SocketException se ? se.SocketErrorCode : SocketError.Success;
   var holders = LocalPort53.Find(port);
   var protoMatch = holders.Where(h => string.Equals(h.Protocol, protocol, StringComparison.OrdinalIgnoreCase)).ToArray();
   if (protoMatch.Length > 0) {
    string owner = LocalPort53.Describe(protoMatch);
    bool isSvcHost53 = port == 53 && protoMatch.Any(h => string.Equals(h.Process, "svchost.exe", StringComparison.OrdinalIgnoreCase) || h.Pid == 4);
    string hint = isSvcHost53
     ? "Port 53 may be held by Windows ICS (SharedAccess), Hyper-V, or mobile hotspot."
     : "Port is currently held by another process.";
    return new BetaPortBlocker(slot, port, protocol, BetaBindCause.Held, owner, hint);
   }
   if (netshRunner != null) {
    try {
     var outText = netshRunner(protocol.ToLowerInvariant());
     var ranges = ParseExcludedRanges(outText);
     if (ranges.Any(r => port >= r.Low && port <= r.High)) {
      return new BetaPortBlocker(slot, port, protocol, BetaBindCause.Reserved, "Hyper-V / WSL / WinNAT", "Port lies in an OS-excluded range; restart WinNAT or pick a fallback port.");
     }
    } catch { }
   }
   if (sockErr == SocketError.AccessDenied || ex is UnauthorizedAccessException) {
    return new BetaPortBlocker(slot, port, protocol, BetaBindCause.Denied, "", "Bind denied (10013/WSAEACCES): check firewall/security policy or stale WFP filters.");
   }
   return new BetaPortBlocker(slot, port, protocol, BetaBindCause.Other, "", ex?.Message ?? "Bind failed.");
  }

  public static string LocalizeHint(BetaPortBlocker b) {
   if (b == null) return "";
   if (L.En) return b.Hint;
   return b.Cause switch {
    BetaBindCause.Held when b.Port == 53 && (b.Owner ?? "").Contains("svchost", StringComparison.OrdinalIgnoreCase) =>
     "Порт 53 занят системной службой Windows (ICS / общий доступ, Hyper-V или точка доступа).",
    BetaBindCause.Held =>
     "Порт уже занят другим процессом" + (string.IsNullOrEmpty(b.Owner) ? "." : $" ({b.Owner})."),
    BetaBindCause.Reserved =>
     "Порт входит в зарезервированный диапазон Windows (Hyper-V / WSL / WinNAT). Перезапустите WinNAT или выберите другой порт.",
    BetaBindCause.Denied =>
     "Доступ к порту запрещён (10013/WSAEACCES): проверьте брандмауэр, антивирус или устаревшие фильтры WFP.",
    _ => string.IsNullOrEmpty(b.Hint) ? "Не удалось открыть локальный порт." : b.Hint
   };
  }

  public static string RunNetshExcluded(string proto) {
   try {
    using var p = Process.Start(new ProcessStartInfo {
     FileName = "netsh.exe",
     Arguments = "int ipv4 show excludedportrange protocol=" + (proto == "udp" ? "udp" : "tcp"),
     RedirectStandardOutput = true,
     RedirectStandardError = true,
     UseShellExecute = false,
     CreateNoWindow = true
    });
    if (p == null) return "";
    var outTask = p.StandardOutput.ReadToEndAsync();
    var errTask = p.StandardError.ReadToEndAsync();
    if (!p.WaitForExit(4000)) {
     try { p.Kill(entireProcessTree: true); } catch { }
     try { p.WaitForExit(500); } catch { }
     try { Task.WhenAll(outTask, errTask).Wait(500); } catch { }
     return "";
    }
    try { Task.WhenAll(outTask, errTask).Wait(500); } catch { }
    return outTask.IsCompletedSuccessfully ? outTask.Result : "";
   } catch { return ""; }
  }

  // Attributes a set of local outbound source IPs to Physical vs VPN tunnel without disclosing adapter aliases or destination IPs.
  static readonly (string Token, string Product)[] KnownVpnPatterns = {
   ("amnezia", "AmneziaVPN"), ("wireguard", "WireGuard"), ("wg0", "WireGuard"), ("tailscale", "Tailscale"),
   ("zerotier", "ZeroTier"), ("warp", "Cloudflare WARP"), ("cloudflare", "Cloudflare WARP"),
   ("proton", "ProtonVPN"), ("nordlynx", "NordVPN"), ("openvpn", "OpenVPN"), ("happ", "HAPP")
  };

  public static (string Kind, string Product) ClassifyLocalSources(IEnumerable<IPAddress> sourceIps) {
   var ips = (sourceIps ?? Array.Empty<IPAddress>())
    .Select(BetaDnsWire.NormalizeIp)
    .Where(ip => ip != null && !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any))
    .Distinct()
    .ToArray();
   if (ips.Length == 0) return ("unknown", null);
   try {
    var nics = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback).ToArray();
    bool sawPhys = false, sawVpn = false;
    var products = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    foreach (var ip in ips) {
     var owners = nics.Where(n => n.GetIPProperties().UnicastAddresses.Any(u => Equals(BetaDnsWire.NormalizeIp(u.Address), ip))).ToArray();
     if (owners.Length != 1) return ("unknown", null);
     var nic = owners[0];
     string desc = ((nic.Name ?? "") + " " + (nic.Description ?? "")).ToLowerInvariant();
     bool isBridge = desc.Contains("bridge") || desc.Contains("multiplexor");
     bool isTunnel = nic.NetworkInterfaceType == NetworkInterfaceType.Ppp || nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
      desc.Contains("wintun") || desc.Contains("tap-windows") || desc.Contains("tun") || desc.Contains("wireguard") || desc.Contains("vpn");
     if (isTunnel && !isBridge) {
      sawVpn = true;
      var hit = KnownVpnPatterns.Where(p => desc.Contains(p.Token)).Select(p => p.Product).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
      if (hit.Length == 1) products.Add(hit[0]);
      else products.Add("");
     } else {
      sawPhys = true;
     }
    }
    if (sawVpn && !sawPhys) {
     var named = products.Where(p => !string.IsNullOrEmpty(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
     return ("vpn", products.Count == 1 && named.Length == 1 ? named[0] : null);
    }
    if (sawPhys && !sawVpn) return ("physical", null);
    return ("mixed", null);
   } catch { return ("unknown", null); }
  }

  public sealed record BetaEgressSnapshot(int BestIfIndex, bool VpnActive, bool HasGlobalIpv6, string[] ActiveTunnelProducts);

  // Pure .NET read-only Windows egress snapshot (no PowerShell, zero mutations).
  public static BetaEgressSnapshot MeasureWindowsEgress() {
   int bestIf = BetaNetPin.GetBestInterfaceForIpv4(IPAddress.Parse("8.8.8.8"));
   bool vpnActive = false;
   bool hasGlobalV6 = false;
   var products = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   try {
    foreach (var nic in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)) {
     string desc = ((nic.Name ?? "") + " " + (nic.Description ?? "")).ToLowerInvariant();
     bool isBridge = desc.Contains("bridge") || desc.Contains("multiplexor");
     bool isTunnel = nic.NetworkInterfaceType == NetworkInterfaceType.Ppp || nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
      desc.Contains("wintun") || desc.Contains("tap-windows") || desc.Contains("tun") || desc.Contains("wireguard") || desc.Contains("vpn");
     if (isTunnel && !isBridge) {
      var ipProps = nic.GetIPProperties();
      bool hasGw = ipProps.GatewayAddresses.Any(g => {
       var ga = BetaDnsWire.NormalizeIp(g.Address);
       return ga != null && !ga.Equals(IPAddress.Any) && !ga.Equals(IPAddress.IPv6Any);
      });
      bool hasUnicast4 = ipProps.UnicastAddresses.Any(u => {
       var ua4 = BetaDnsWire.NormalizeIp(u.Address);
       return ua4 != null && ua4.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ua4);
      });
      if (hasGw || hasUnicast4) {
       vpnActive = true;
       var hit = KnownVpnPatterns.Where(p => desc.Contains(p.Token)).Select(p => p.Product).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
       if (hit.Length == 1) products.Add(hit[0]);
      }
     }
     foreach (var ua in nic.GetIPProperties().UnicastAddresses) {
      var ua6 = BetaDnsWire.NormalizeIp(ua.Address);
      if (ua6 != null && ua6.AddressFamily == AddressFamily.InterNetworkV6 && !ua6.IsIPv6LinkLocal && !IPAddress.IsLoopback(ua6))
       hasGlobalV6 = true;
     }
    }
   } catch { }
   return new BetaEgressSnapshot(bestIf, vpnActive, hasGlobalV6, products.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray());
  }

  // Maps common Windows Task Scheduler HRESULTs to actionable plain-language causes.
  public static string ExplainTaskSchedulerCode(uint hr) => hr switch {
   0x00000000 => "OK",
   0x80070005 => "Access denied — check elevation or security policy",
   0x80070002 => "File not found — binary may have been moved or quarantined by antivirus",
   0x80070422 => "Task Scheduler service is disabled",
   0x8007052E => "Logon failure — interactive/S4U principal rejected for this account",
   0x800700E1 => "File blocked as potentially unwanted software by antivirus",
   _ => "HRESULT 0x" + hr.ToString("X8")
  };
 }

 // Compact 64 KiB rolling log with 30-second duplicate collapse and automatic secret scrubbing.
 internal sealed class BetaCompactLog {
  readonly object gate = new object();
  readonly List<string> ring = new List<string>();
  string lastLine = "";
  DateTime lastUtc = DateTime.MinValue;
  int repeatCount;
  public const int MaxFileBytes = 64 * 1024;
  public const int MaxRingLines = 400;
  public string FilePath { get; }
  public string LastWriteError { get; private set; }

  public BetaCompactLog(string filePath = null) { FilePath = filePath; }

  public void Append(string level, string message, bool compactFile = true) {
   string clean = BetaLogScrubber.Scrub(message ?? "");
   string formatted = DateTime.Now.ToString("HH:mm:ss") + " [" + (level ?? "INFO") + "] " + clean;
   var now = DateTime.UtcNow;
   lock (gate) {
    if (string.Equals(clean, lastLine, StringComparison.Ordinal) && now - lastUtc <= TimeSpan.FromSeconds(30) && repeatCount < 50) {
     repeatCount++;
     if (ring.Count > 0) ring[ring.Count - 1] = formatted + " (×" + (repeatCount + 1) + ")";
     return;
    }
    lastLine = clean;
    lastUtc = now;
    repeatCount = 0;
    ring.Add(formatted);
    if (ring.Count > MaxRingLines) ring.RemoveRange(0, ring.Count - MaxRingLines);
    if (!string.IsNullOrWhiteSpace(FilePath)) {
     try {
      string fullPath = Path.GetFullPath(FilePath);
      PatcherNativeIo.VerifyNoReparseInPath(fullPath, allowMissingTail: true);
      string dir = Path.GetDirectoryName(fullPath);
      if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
      if (compactFile && File.Exists(fullPath) && new FileInfo(fullPath).Length > MaxFileBytes) {
       File.WriteAllText(fullPath, formatted + Environment.NewLine, new UTF8Encoding(false));
      } else {
       File.AppendAllText(fullPath, formatted + Environment.NewLine, new UTF8Encoding(false));
      }
      LastWriteError = null;
     } catch (Exception ex) {
      // Safe: cannot recurse into log file; in-memory ring retains the entry and error type is exposed without secrets/paths.
      LastWriteError = ex.GetType().Name;
     }
    }
   }
  }

  public string[] Tail(int maxLines = 60) {
   lock (gate) {
    int take = Math.Clamp(maxLines, 1, MaxRingLines);
    return ring.Skip(Math.Max(0, ring.Count - take)).ToArray();
   }
  }
 }

 // Non-MITM loopback HTTP CONNECT proxy (never terminates TLS, never installs Root CA).
 internal sealed class BetaConnectProxy : IDisposable {
  public static readonly int[] CandidatePorts = { 53129, 43129, 44129, 45129, 46129, 47129, 48129 };
  readonly BetaRouteTable routeTable;
  readonly BetaBypassMatcher bypass;
  readonly BetaUpstreamProxy upstream;
  readonly BetaCompactLog log;
  readonly Func<string, int, TimeSpan, CancellationToken, Task<TcpClient>> directDialOverride;
  readonly ConcurrentDictionary<string, IDisposable> activeSockets = new ConcurrentDictionary<string, IDisposable>(StringComparer.Ordinal);
  readonly ConcurrentDictionary<string, Task> activeHandlers = new ConcurrentDictionary<string, Task>(StringComparer.Ordinal);
  readonly object lifecycleLock = new object();
  TcpListener listener;
  CancellationTokenSource cts;
  Task acceptLoop;

  public int BoundPort { get; private set; }
  public BetaPortBlocker LastBlocker { get; private set; }
  public int ActiveConnections => activeSockets.Count;
  public bool IsRunning {
   get {
    var l = listener;
    var c = cts;
    if (l == null || c == null) return false;
    try { return !c.IsCancellationRequested; } catch (ObjectDisposedException) { return false; }
   }
  }
  public HashSet<IPAddress> ActiveLocalEgressIps() {
   var set = new HashSet<IPAddress>();
   foreach (var tc in activeSockets.Values.OfType<TcpClient>()) {
    try { if (tc.Client?.LocalEndPoint is IPEndPoint ep) set.Add(BetaDnsWire.NormalizeIp(ep.Address)); } catch { }
   }
   return set;
  }

  public BetaConnectProxy(BetaRouteTable routeTable, BetaBypassMatcher bypass = null, BetaUpstreamProxy upstream = null, BetaCompactLog log = null, Func<string, int, TimeSpan, CancellationToken, Task<TcpClient>> directDialOverride = null) {
   this.routeTable = routeTable ?? new BetaRouteTable();
   this.bypass = bypass ?? BetaBypassMatcher.Parse("", out _);
   this.upstream = upstream;
   this.log = log;
   this.directDialOverride = directDialOverride;
  }

  public bool Start(int? explicitPort = null) {
   lock (lifecycleLock) {
    StopUnlocked();
    int[] ports = explicitPort.HasValue ? new[] { explicitPort.Value } : CandidatePorts;
    foreach (int port in ports) {
     TcpListener candidate = null;
     try {
      candidate = new TcpListener(IPAddress.Loopback, port);
      candidate.Start(64);
      BoundPort = ((IPEndPoint)candidate.LocalEndpoint).Port;
      listener = candidate;
      LastBlocker = null;
      var localCts = new CancellationTokenSource();
      var token = localCts.Token;
      cts = localCts;
      acceptLoop = Task.Run(() => AcceptLoopAsync(candidate, token));
      log?.Append("OK", "Beta CONNECT proxy listening on 127.0.0.1:" + BoundPort);
      return true;
     } catch (Exception ex) {
      try { candidate?.Stop(); } catch { }
      LastBlocker = BetaPortDiagnostics.Diagnose("proxy", port, "TCP", ex, explicitPort.HasValue ? null : BetaPortDiagnostics.RunNetshExcluded);
      if (LastBlocker.Cause == BetaBindCause.Denied) break; // security block applies to every port
     }
    }
    log?.Append("ERR", "Beta CONNECT proxy failed to bind: " + (LastBlocker?.Hint ?? "unknown"));
    return false;
   }
  }

  async Task AcceptLoopAsync(TcpListener l, CancellationToken token) {
   while (!token.IsCancellationRequested) {
    TcpClient client = null;
    try {
     client = await l.AcceptTcpClientAsync(token).ConfigureAwait(false);
     if (token.IsCancellationRequested || activeSockets.Count >= 256) { client.Dispose(); continue; }
     string connId = Guid.NewGuid().ToString("N").Substring(0, 10);
     activeSockets[connId] = client;
     var startGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
     var task = HandleClientWithGateAsync(connId, client, token, startGate.Task);
     activeHandlers[connId] = task;
     startGate.TrySetResult(true);
    } catch (OperationCanceledException) { break; }
    catch { try { client?.Dispose(); } catch { } }
   }
  }

  async Task HandleClientWithGateAsync(string connId, TcpClient client, CancellationToken token, Task startGate) {
   await startGate.ConfigureAwait(false);
   await HandleClientAsync(connId, client, token).ConfigureAwait(false);
  }

  public static bool TryParseConnectRequest(string rawHeader, out string host, out int port, out string error) {
   host = null; port = 0; error = null;
   if (string.IsNullOrEmpty(rawHeader)) { error = "EMPTY"; return false; }
   int lineEnd = rawHeader.IndexOf('\n');
   string firstLine = (lineEnd >= 0 ? rawHeader.Substring(0, lineEnd) : rawHeader).Trim();
   var parts = firstLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
   if (parts.Length != 3) { error = "BAD_REQUEST_LINE"; return false; }
   if (!string.Equals(parts[0], "CONNECT", StringComparison.Ordinal)) { error = "METHOD_NOT_ALLOWED"; return false; }
   if (parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0") { error = "BAD_HTTP_VERSION"; return false; }
   string authority = parts[1];
   if (authority.Contains('@') || authority.Contains('/')) { error = "BAD_AUTHORITY"; return false; }
   if (authority.StartsWith("[")) {
    int close = authority.IndexOf(']');
    if (close <= 1 || close + 2 > authority.Length || authority[close + 1] != ':') { error = "BAD_IPV6_AUTHORITY"; return false; }
    host = authority.Substring(1, close - 1);
    if (!int.TryParse(authority.Substring(close + 2), out port)) { error = "BAD_PORT"; return false; }
   } else {
    int colon = authority.LastIndexOf(':');
    if (colon <= 0) { error = "MISSING_PORT"; return false; }
    host = authority.Substring(0, colon);
    if (!int.TryParse(authority.Substring(colon + 1), out port)) { error = "BAD_PORT"; return false; }
   }
   if (port < 1 || port > 65535 || string.IsNullOrWhiteSpace(host)) { error = "BAD_PORT_OR_HOST"; return false; }
   return true;
  }

  async Task HandleClientAsync(string connId, TcpClient client, CancellationToken token) {
   BetaTunnelRecord rec = null;
   IDisposable remoteHolder = null;
   try {
    client.NoDelay = true;
    var clientStream = client.GetStream();
    using var hdrCts = CancellationTokenSource.CreateLinkedTokenSource(token);
    hdrCts.CancelAfter(TimeSpan.FromSeconds(120));
    string hdr = await ReadConnectHeaderAsync(clientStream, hdrCts.Token).ConfigureAwait(false);
    if (hdr == null) return; // silent close on 0-byte idle probe
    if (!TryParseConnectRequest(hdr, out string host, out int port, out string err)) {
     string code = err == "METHOD_NOT_ALLOWED" ? "405 Method Not Allowed" : "400 Bad Request";
     var resp = Encoding.ASCII.GetBytes($"HTTP/1.1 {code}\r\nConnection: close\r\n\r\n");
     await clientStream.WriteAsync(resp, token).ConfigureAwait(false);
     return;
    }
    // Loop-breaker: never forward CONNECT requests back to loopback addresses (prevents infinite recursion).
    if (directDialOverride == null && IsLoopbackTarget(host)) {
     var blocked = Encoding.ASCII.GetBytes("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
     await clientStream.WriteAsync(blocked, token).ConfigureAwait(false);
     return;
    }
    bool bypassed = bypass.Matches(host, port);
    Stream remoteStream = null;
    Socket remoteSocket = null;
    IPAddress remoteIp = null;
    BetaRouteKind usedKind = BetaRouteKind.Direct;
    var order = (!bypassed && upstream != null) ? routeTable.Order(DateTime.UtcNow) : new[] { BetaRouteKind.Direct };
    if (order.Length == 0) order = new[] { BetaRouteKind.Direct };
    foreach (var kind in order) {
     if (kind == BetaRouteKind.Own && upstream != null && !bypassed) {
      var sw = Stopwatch.StartNew();
      try {
       var proxied = await upstream.DialConnectAsync(host, port, TimeSpan.FromSeconds(10), token, BoundPort).ConfigureAwait(false);
       remoteHolder = proxied;
       remoteStream = proxied.Stream;
       remoteSocket = proxied.Tcp?.Client;
       usedKind = BetaRouteKind.Own;
       if (proxied.Tcp?.Client?.RemoteEndPoint is IPEndPoint ep) remoteIp = BetaDnsWire.NormalizeIp(ep.Address);
       routeTable.RecordProbe(BetaRouteKind.Own, true, sw.Elapsed.TotalMilliseconds, DateTime.UtcNow);
       break;
      } catch { routeTable.Stumble(BetaRouteKind.Own, DateTime.UtcNow); }
     } else if (kind == BetaRouteKind.Direct || kind == BetaRouteKind.Fallback) {
      var sw = Stopwatch.StartNew();
      try {
       var tcp = await DialDirectAsync(host, port, TimeSpan.FromSeconds(10), token).ConfigureAwait(false);
       remoteHolder = tcp;
       remoteStream = tcp.GetStream();
       remoteSocket = tcp.Client;
       usedKind = kind;
       if (tcp.Client.RemoteEndPoint is IPEndPoint ep) remoteIp = BetaDnsWire.NormalizeIp(ep.Address);
       routeTable.RecordProbe(kind, true, sw.Elapsed.TotalMilliseconds, DateTime.UtcNow);
       break;
      } catch { routeTable.Stumble(kind, DateTime.UtcNow); }
     }
    }
    if (remoteStream == null) {
     var bad = Encoding.ASCII.GetBytes("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
     await clientStream.WriteAsync(bad, token).ConfigureAwait(false);
     return;
    }
    var okResp = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
    await clientStream.WriteAsync(okResp, token).ConfigureAwait(false);
    await clientStream.FlushAsync(token).ConfigureAwait(false);
    void CutBoth() {
     try { client.Dispose(); } catch { }
     try { remoteHolder?.Dispose(); } catch { }
    }
    rec = routeTable.OpenTunnel(usedKind, host, remoteIp, DateTime.UtcNow, CutBoth);
    // Clear pre-request timeouts so idle reasoning streams never drop prematurely.
    client.ReceiveTimeout = 0; client.SendTimeout = 0;
    await SpliceAsync(clientStream, client.Client, remoteStream, remoteSocket, rec, token).ConfigureAwait(false);
    if (rec.ToClientBytes >= 64) BetaNetPin.NoteReached();
   } catch {
   } finally {
    if (rec != null) routeTable.CloseTunnel(rec, DateTime.UtcNow);
    activeSockets.TryRemove(connId, out _);
    activeHandlers.TryRemove(connId, out _);
    try { remoteHolder?.Dispose(); } catch { }
    try { client.Dispose(); } catch { }
   }
  }

  internal static bool IsBlockedDirectIp(IPAddress ip) {
   ip = BetaDnsWire.NormalizeIp(ip);
   return ip == null || IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any);
  }

  async Task<TcpClient> DialDirectAsync(string host, int port, TimeSpan timeout, CancellationToken ct) {
   if (directDialOverride != null) return await directDialOverride(host, port, timeout, ct).ConfigureAwait(false);
   var addrs = IPAddress.TryParse(host, out var lit) ? new[] { lit } : await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
   // G10: reject loopback/unspecified destinations AFTER DNS resolution too (prevents rebinding loops).
   var ip = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IsBlockedDirectIp(a))
    ?? addrs.FirstOrDefault(a => !IsBlockedDirectIp(a));
   if (ip == null) {
    if (addrs.Length > 0 && addrs.All(IsBlockedDirectIp)) throw new IOException("LOOPBACK_DESTINATION_BLOCKED");
    throw new SocketException((int)SocketError.HostNotFound);
   }
   return await BetaNetPin.ConnectTcpAsync(ip, port, timeout, BetaNetPin.PinInterfaceIndex, ct).ConfigureAwait(false);
  }

  static async Task<string> ReadConnectHeaderAsync(Stream stream, CancellationToken ct) {
   var buf = new List<byte>(256);
   var one = new byte[1];
   while (buf.Count < 16384) {
    int n = await stream.ReadAsync(one.AsMemory(0, 1), ct).ConfigureAwait(false);
    if (n <= 0) return buf.Count == 0 ? null : Encoding.ASCII.GetString(buf.ToArray());
    buf.Add(one[0]);
    int c = buf.Count;
    if (c >= 4 && buf[c - 4] == '\r' && buf[c - 3] == '\n' && buf[c - 2] == '\r' && buf[c - 1] == '\n')
     return Encoding.ASCII.GetString(buf.ToArray());
   }
   throw new InvalidDataException("CONNECT_HEADER_LIMIT");
  }

  internal static async Task SpliceAsync(Stream client, Socket clientSocket, Stream remote, Socket remoteSocket, BetaTunnelRecord rec, CancellationToken ct, TimeSpan? halfCloseDrain = null) {
   TimeSpan drain = halfCloseDrain ?? TimeSpan.FromSeconds(5);
   using var drainCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
   async Task Pump(Stream src, Stream dst, Socket dstSock, bool up) {
    var buf = new byte[16384];
    try {
     while (!drainCts.IsCancellationRequested) {
      int n = await src.ReadAsync(buf, drainCts.Token).ConfigureAwait(false);
      if (n <= 0) {
       try { await dst.FlushAsync(drainCts.Token).ConfigureAwait(false); } catch { }
       try { dstSock?.Shutdown(SocketShutdown.Send); } catch { }
       break;
      }
      await dst.WriteAsync(buf.AsMemory(0, n), drainCts.Token).ConfigureAwait(false);
      if (rec != null) { if (up) rec.ToUpstreamBytes += n; else rec.ToClientBytes += n; }
     }
    } catch { }
   }
   var t1 = Pump(client, remote, remoteSocket, true);
   var t2 = Pump(remote, client, clientSocket, false);
   var first = await Task.WhenAny(t1, t2).ConfigureAwait(false);
   var other = first == t1 ? t2 : t1;
   if (!other.IsCompleted) {
    drainCts.CancelAfter(drain);
    await Task.WhenAny(other, Task.Delay(drain, CancellationToken.None)).ConfigureAwait(false);
    try { drainCts.Cancel(); } catch { }
   }
   await Task.WhenAll(t1, t2).ConfigureAwait(false);
  }

  public static bool IsLoopbackTarget(string host) {
   if (string.IsNullOrWhiteSpace(host)) return false;
   string h = host.Trim().Trim('[', ']').TrimEnd('.').ToLowerInvariant();
   if (h == "localhost" || h.EndsWith(".localhost", StringComparison.Ordinal)) return true;
   if (IPAddress.TryParse(h, out var ip)) return IsBlockedDirectIp(ip);
   return false;
  }

  public void Stop() {
   lock (lifecycleLock) StopUnlocked();
  }

  void StopUnlocked() {
   var oldCts = cts; cts = null;
   var oldListener = listener; listener = null;
   var oldLoop = acceptLoop; acceptLoop = null;
   BoundPort = 0;
   try { oldCts?.Cancel(); } catch { }
   try { oldListener?.Stop(); } catch { }
   foreach (var k in activeSockets.Keys.ToArray()) {
    if (activeSockets.TryRemove(k, out var d)) { try { d.Dispose(); } catch { } }
   }
   if (oldLoop != null) { try { oldLoop.Wait(500); } catch { } }
   var handlers = activeHandlers.Values.ToArray();
   if (handlers.Length > 0) { try { Task.WhenAll(handlers).Wait(500); } catch { } }
   activeHandlers.Clear();
   try { oldCts?.Dispose(); } catch { }
  }

  public void Dispose() => Stop();
 }

 // Opt-in loopback UDP DNS relay (127.0.0.53:53 on live opt-in; supports ephemeral port in tests).
 internal sealed class BetaDnsRelay : IDisposable {
  readonly BetaResolverPool pool;
  readonly Func<BetaResolverEntry[]> providersFn;
  readonly Func<BetaResolverEntry[]> referencesFn;
  readonly Func<bool> rotateFn;
  readonly Func<string, IPAddress> syntheticIpv4Fn;
  readonly BetaCompactLog log;
  readonly object lifecycleLock = new object();
  readonly ConcurrentDictionary<long, Task> activeQueries = new ConcurrentDictionary<long, Task>();
  // F20 (G10): bounded handler concurrency — excess UDP load is dropped, never queued unboundedly.
  public const int MaxConcurrentQueries = 64;
  readonly SemaphoreSlim queryGate = new SemaphoreSlim(MaxConcurrentQueries, MaxConcurrentQueries);
  public int ActiveQueryCount => activeQueries.Count;
  long nextQueryId;
  UdpClient udp;
  CancellationTokenSource cts;
  Task receiveLoop;
  public int BoundPort { get; private set; }
  public IPAddress BoundAddress { get; private set; }
  public BetaPortBlocker LastBlocker { get; private set; }
  public bool IsRunning {
   get {
    var u = udp;
    var c = cts;
    if (u == null || c == null) return false;
    try { return !c.IsCancellationRequested; } catch (ObjectDisposedException) { return false; }
   }
  }

  public BetaDnsRelay(BetaResolverPool pool, Func<BetaResolverEntry[]> providersFn, Func<BetaResolverEntry[]> referencesFn = null,
   Func<bool> rotateFn = null, Func<string, IPAddress> syntheticIpv4Fn = null, BetaCompactLog log = null) {
   this.pool = pool ?? new BetaResolverPool();
   this.providersFn = providersFn ?? (() => Array.Empty<BetaResolverEntry>());
   this.referencesFn = referencesFn ?? (() => Array.Empty<BetaResolverEntry>());
   this.rotateFn = rotateFn ?? (() => true);
   this.syntheticIpv4Fn = syntheticIpv4Fn;
   this.log = log;
  }

  public bool Start(IPAddress bindIp = null, int port = 53) {
   lock (lifecycleLock) {
    StopUnlocked();
    bindIp ??= IPAddress.Parse("127.0.0.53");
    UdpClient localUdp = null;
    CancellationTokenSource localCts = null;
    try {
     localUdp = new UdpClient(new IPEndPoint(bindIp, port));
     if (OperatingSystem.IsWindows()) {
      const int SioUdpConnReset = unchecked((int)0x9800000C);
      try { localUdp.Client.IOControl(SioUdpConnReset, new byte[4], null); } catch { }
     }
     var ep = (IPEndPoint)localUdp.Client.LocalEndPoint;
     localCts = new CancellationTokenSource();
     var token = localCts.Token;
     udp = localUdp;
     localUdp = null;
     BoundAddress = ep.Address;
     BoundPort = ep.Port;
     LastBlocker = null;
     cts = localCts;
     var loopCts = localCts;
     localCts = null;
     var loopUdp = udp;
     receiveLoop = Task.Run(() => LoopAsync(loopUdp, loopCts, token));
     log?.Append("OK", $"Beta DNS relay listening on {BoundAddress}:{BoundPort}");
     return true;
    } catch (Exception ex) {
     try { localCts?.Dispose(); } catch { }
     try { localUdp?.Dispose(); } catch { }
     try { cts?.Dispose(); } catch { }
     cts = null;
     try { udp?.Dispose(); } catch { }
     udp = null;
     BoundAddress = null;
     BoundPort = 0;
     LastBlocker = BetaPortDiagnostics.Diagnose("dns", port, "UDP", ex, port == 53 ? BetaPortDiagnostics.RunNetshExcluded : null);
     log?.Append("ERR", "Beta DNS relay failed to bind: " + LastBlocker.Hint);
     return false;
    }
   }
  }

  async Task LoopAsync(UdpClient socket, CancellationTokenSource loopCts, CancellationToken token) {
   int errors = 0;
   while (!token.IsCancellationRequested) {
    try {
     var req = await socket.ReceiveAsync(token).ConfigureAwait(false);
     errors = 0;
     if (token.IsCancellationRequested || req.Buffer.Length < 12 || (req.Buffer[2] & 0x80) != 0) continue;
     if (!queryGate.Wait(0)) continue;
     long qid = Interlocked.Increment(ref nextQueryId);
     var startGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
     var task = HandleQueryWithGateAsync(qid, socket, req.Buffer, req.RemoteEndPoint, token, startGate.Task);
     activeQueries[qid] = task;
     startGate.TrySetResult(true);
    } catch (OperationCanceledException) { break; }
    catch (SocketException se) when (se.SocketErrorCode == SocketError.ConnectionReset) { continue; }
    catch {
     if (++errors >= 64) {
      try { loopCts.Cancel(); } catch { }
      break;
     }
    }
   }
  }

  async Task HandleQueryWithGateAsync(long qid, UdpClient socket, byte[] query, IPEndPoint client, CancellationToken token, Task startGate) {
   await startGate.ConfigureAwait(false);
   await HandleQueryAsync(qid, socket, query, client, token).ConfigureAwait(false);
  }

  async Task HandleQueryAsync(long qid, UdpClient socket, byte[] query, IPEndPoint client, CancellationToken token) {
   try {
    byte[] reply = null;
    bool validQuery = BetaDnsWire.TryReadQuestion(query, out string qname, out ushort qtype, out _, out _);
    if (validQuery && syntheticIpv4Fn != null) {
     var synIp = syntheticIpv4Fn(qname);
     if (synIp != null) {
      // Suppress AAAA / SVCB / HTTPS leaks while serving synthesized loopback/vetted A records.
      reply = (qtype == BetaDnsWire.TypeAaaa || qtype == BetaDnsWire.TypeSvcb || qtype == BetaDnsWire.TypeHttps)
       ? BetaDnsWire.SynthesizeNoData(query)
       : (qtype == BetaDnsWire.TypeA ? BetaDnsWire.SynthesizeAReply(query, synIp, 30) : null);
     }
    }
    if (reply == null) {
     try {
      var res = await pool.ResolveAsync(query, providersFn(), referencesFn(), rotateFn(), BetaNetPin.PinInterfaceIndex, TimeSpan.FromMilliseconds(2500), token).ConfigureAwait(false);
      reply = res.Wire;
     } catch when (!token.IsCancellationRequested && validQuery) {
      reply = BetaDnsWire.SynthesizeServFail(query);
     }
    }
    if (reply != null && !token.IsCancellationRequested) await socket.SendAsync(reply, reply.Length, client).ConfigureAwait(false);
   } catch {
   } finally {
    activeQueries.TryRemove(qid, out _);
    try { queryGate.Release(); } catch { }
   }
  }

  public void Stop() {
   lock (lifecycleLock) StopUnlocked();
  }

  void StopUnlocked() {
   var oldCts = cts; cts = null;
   var oldUdp = udp; udp = null;
   var oldLoop = receiveLoop; receiveLoop = null;
   BoundPort = 0;
   BoundAddress = null;
   try { oldCts?.Cancel(); } catch { }
   try { oldUdp?.Dispose(); } catch { }
   if (oldLoop != null) { try { oldLoop.Wait(500); } catch { } }
   var queries = activeQueries.Values.ToArray();
   if (queries.Length > 0) { try { Task.WhenAll(queries).Wait(500); } catch { } }
   activeQueries.Clear();
   try { oldCts?.Dispose(); } catch { }
  }

  public void Dispose() => Stop();
 }

 // Per-host loopback :443 TCP forwarder (no TLS termination or SNI inspection; loop-breaker capped at 64 opening tunnels).
 internal sealed class BetaLoopbackDoor : IDisposable {
  public const int MaxOpening = 64;
  readonly List<TcpListener> listeners = new List<TcpListener>();
  readonly List<Task> acceptLoops = new List<Task>();
  readonly ConcurrentDictionary<string, IDisposable> activeSockets = new ConcurrentDictionary<string, IDisposable>(StringComparer.Ordinal);
  readonly ConcurrentDictionary<string, Task> activeForwards = new ConcurrentDictionary<string, Task>(StringComparer.Ordinal);
  readonly object lifecycleLock = new object();
  readonly Dictionary<IPAddress, string> ipToHost;
  readonly Func<int> proxyPortFn;
  readonly BetaCompactLog log;
  CancellationTokenSource cts;
  int opening;
  public BetaPortBlocker LastBlocker { get; private set; }
  public int[] BoundPorts { get; private set; } = Array.Empty<int>();
  public bool IsRunning {
   get {
    var c = cts;
    if (c == null || listeners.Count == 0) return false;
    try { return !c.IsCancellationRequested; } catch (ObjectDisposedException) { return false; }
   }
  }

  public BetaLoopbackDoor(Dictionary<IPAddress, string> ipToHost, Func<int> proxyPortFn, BetaCompactLog log = null) {
   this.ipToHost = ipToHost ?? new Dictionary<IPAddress, string>();
   this.proxyPortFn = proxyPortFn ?? (() => 0);
   this.log = log;
  }

  public bool Start(int port = 443) {
   lock (lifecycleLock) {
    StopUnlocked();
    var localCts = new CancellationTokenSource();
    var token = localCts.Token;
    cts = localCts;
    var bound = new List<int>();
    foreach (var kv in ipToHost) {
     TcpListener l = null;
     try {
      l = new TcpListener(kv.Key, port);
      l.Start(32);
      listeners.Add(l);
      bound.Add(((IPEndPoint)l.LocalEndpoint).Port);
      string host = kv.Value;
      var listenerRef = l;
      acceptLoops.Add(Task.Run(() => AcceptLoopAsync(listenerRef, host, token)));
     } catch (Exception ex) {
      try { l?.Stop(); } catch { }
      LastBlocker = BetaPortDiagnostics.Diagnose("door", port, "TCP", ex);
      StopUnlocked();
      return false;
     }
    }
    BoundPorts = bound.ToArray();
    LastBlocker = null;
    log?.Append("OK", $"Beta loopback door bound {listeners.Count} host listener(s)");
    return true;
   }
  }

  async Task AcceptLoopAsync(TcpListener l, string targetHost, CancellationToken token) {
   while (!token.IsCancellationRequested) {
    TcpClient client = null;
    try {
     client = await l.AcceptTcpClientAsync(token).ConfigureAwait(false);
     if (token.IsCancellationRequested) {
      client.Dispose();
      continue;
     }
     if (Interlocked.Increment(ref opening) > MaxOpening) {
      Interlocked.Decrement(ref opening);
      client.Dispose();
      continue;
     }
     string connId = Guid.NewGuid().ToString("N").Substring(0, 10);
     activeSockets[connId] = client;
     var startGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
     var task = ForwardWithGateAsync(connId, client, targetHost, token, startGate.Task);
     activeForwards[connId] = task;
     startGate.TrySetResult(true);
    } catch (OperationCanceledException) { break; }
    catch { try { client?.Dispose(); } catch { } }
   }
  }

  async Task ForwardWithGateAsync(string connId, TcpClient client, string targetHost, CancellationToken token, Task startGate) {
   await startGate.ConfigureAwait(false);
   await ForwardAsync(connId, client, targetHost, token).ConfigureAwait(false);
  }

  async Task ForwardAsync(string connId, TcpClient client, string targetHost, CancellationToken token) {
   bool counted = true;
   TcpClient proxyTcp = null;
   try {
    int pPort = proxyPortFn();
    if (pPort <= 0) return;
    proxyTcp = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
    activeSockets[connId + ":p"] = proxyTcp;
    using var ctsOpen = CancellationTokenSource.CreateLinkedTokenSource(token);
    ctsOpen.CancelAfter(TimeSpan.FromSeconds(5));
    await proxyTcp.ConnectAsync(IPAddress.Loopback, pPort, ctsOpen.Token).ConfigureAwait(false);
    var ps = proxyTcp.GetStream();
    var req = Encoding.ASCII.GetBytes($"CONNECT {targetHost}:443 HTTP/1.1\r\nHost: {targetHost}:443\r\n\r\n");
    await ps.WriteAsync(req, ctsOpen.Token).ConfigureAwait(false);
    var hdr = new List<byte>(128);
    var one = new byte[1];
    while (hdr.Count < 4096) {
     int n = await ps.ReadAsync(one.AsMemory(0, 1), ctsOpen.Token).ConfigureAwait(false);
     if (n <= 0) return;
     hdr.Add(one[0]);
     int c = hdr.Count;
     if (c >= 4 && hdr[c - 4] == '\r' && hdr[c - 3] == '\n' && hdr[c - 2] == '\r' && hdr[c - 1] == '\n') break;
    }
    string rawHdr = Encoding.ASCII.GetString(hdr.ToArray());
    int nl = rawHdr.IndexOfAny(new[] { '\r', '\n' });
    string statusLine = nl >= 0 ? rawHdr.Substring(0, nl) : rawHdr;
    if (!IsConnectOkStatusLine(statusLine)) return;
    Interlocked.Decrement(ref opening); counted = false;
    var cs = client.GetStream();
    await BetaConnectProxy.SpliceAsync(cs, client.Client, ps, proxyTcp.Client, null, token).ConfigureAwait(false);
   } catch {
   } finally {
    if (counted) Interlocked.Decrement(ref opening);
    activeSockets.TryRemove(connId, out _);
    activeSockets.TryRemove(connId + ":p", out _);
    activeForwards.TryRemove(connId, out _);
    try { proxyTcp?.Dispose(); } catch { }
    try { client.Dispose(); } catch { }
   }
  }

  static bool IsConnectOkStatusLine(string statusLine) {
   if (string.IsNullOrEmpty(statusLine)) return false;
   if (!(statusLine.StartsWith("HTTP/1.1 ", StringComparison.Ordinal) || statusLine.StartsWith("HTTP/1.0 ", StringComparison.Ordinal)))
    return false;
   return statusLine.Length >= 12 &&
    statusLine[9] == '2' && statusLine[10] == '0' && statusLine[11] == '0' &&
    (statusLine.Length == 12 || statusLine[12] == ' ');
  }

  public void Stop() {
   lock (lifecycleLock) StopUnlocked();
  }

  void StopUnlocked() {
   var oldCts = cts; cts = null;
   var oldListeners = listeners.ToArray();
   var oldLoops = acceptLoops.ToArray();
   listeners.Clear();
   acceptLoops.Clear();
   BoundPorts = Array.Empty<int>();
   try { oldCts?.Cancel(); } catch { }
   foreach (var l in oldListeners) { try { l.Stop(); } catch { } }
   foreach (var k in activeSockets.Keys.ToArray()) {
    if (activeSockets.TryRemove(k, out var d)) { try { d.Dispose(); } catch { } }
   }
   if (oldLoops.Length > 0) { try { Task.WhenAll(oldLoops).Wait(500); } catch { } }
   var fwds = activeForwards.Values.ToArray();
   if (fwds.Length > 0) { try { Task.WhenAll(fwds).Wait(500); } catch { } }
   activeForwards.Clear();
   try { oldCts?.Dispose(); } catch { }
  }

  public void Dispose() => Stop();
 }

 // Atomic IPC record shared between local beta relay and Beta Center UI (150s staleness window, 4m cut-off detection).
 internal sealed class BetaGateSnapshot {
  public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
  public DateTime StartedUtc { get; set; } = DateTime.UtcNow;
  public DateTime? LastInternetReachedUtc { get; set; }
  public string Version { get; set; } = AppInfo.Version;
  public int ProxyPort { get; set; }
  public int DnsRelayPort { get; set; }
  public bool LoopbackDoorActive { get; set; }
  public string EgressKind { get; set; } = "unknown";
  public string VpnProduct { get; set; }
  public BetaPortBlocker[] Blockers { get; set; } = Array.Empty<BetaPortBlocker>();
  public BetaRouteRow[] Routes { get; set; } = Array.Empty<BetaRouteRow>();

  public bool HasTrafficFailures { get; set; }

  public static bool IsStale(BetaGateSnapshot snap, DateTime nowUtc) =>
   snap == null || snap.TimestampUtc == default || snap.TimestampUtc > nowUtc || nowUtc - snap.TimestampUtc > TimeSpan.FromSeconds(150);

  public static bool IsCutOff(BetaGateSnapshot snap, DateTime nowUtc) {
   // G12: idle silence (no requests sent) is NOT a cut-off; require observed traffic failure evidence.
   if (snap == null || !snap.HasTrafficFailures || nowUtc - snap.StartedUtc < TimeSpan.FromMinutes(4)) return false;
   return !snap.LastInternetReachedUtc.HasValue || nowUtc - snap.LastInternetReachedUtc.Value > TimeSpan.FromMinutes(4);
  }

  public static string DefaultGatePath => Path.Combine(AppSettings.UserDataDir, "beta-gate.json");

  public static BetaGateSnapshot TryRead(string path = null) {
   string p = string.IsNullOrWhiteSpace(path) ? DefaultGatePath : path;
   try {
    if (!File.Exists(p)) return null;
    PatcherNativeIo.VerifyNoReparseInPath(p, allowMissingTail: false);
    if (new FileInfo(p).Length > 256 * 1024) return null;
    return JsonSerializer.Deserialize<BetaGateSnapshot>(File.ReadAllText(p), Program.JsonOptions);
   } catch { return null; }
  }

  public static bool TryWriteAtomic(string path, BetaGateSnapshot snap) => TryWriteAtomic(path, snap, out _);

  public static bool TryWriteAtomic(string path, BetaGateSnapshot snap, out string errorCode) {
   errorCode = null;
   string tmp = null;
   try {
    string fullPath = Path.GetFullPath(path);
    PatcherNativeIo.VerifyNoReparseInPath(fullPath, allowMissingTail: true);
    string dir = Path.GetDirectoryName(fullPath);
    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
    tmp = fullPath + "." + Environment.ProcessId + "." + Guid.NewGuid().ToString("N").Substring(0, 6) + ".tmp";
    PatcherNativeIo.VerifyNoReparseInPath(tmp, allowMissingTail: true);
    string json = JsonSerializer.Serialize(snap, Program.JsonOptions);
    File.WriteAllText(tmp, json, new UTF8Encoding(false));
    File.Move(tmp, fullPath, overwrite: true);
    tmp = null;
    return true;
   } catch (Exception ex) {
    errorCode = ex.GetType().Name;
    if (tmp != null) { try { if (File.Exists(tmp)) File.Delete(tmp); } catch { } }
    return false;
   }
  }
 }

 // Dependency-ordered controller for all opt-in local beta services (DNS -> CONNECT proxy -> Loopback door; stop reversed).
 internal sealed class BetaServiceController : IDisposable {
  public readonly BetaCompactLog Log;
  public readonly BetaRouteTable Routes = new BetaRouteTable();
  public readonly BetaDnsRouteTracker DnsRoutes = new BetaDnsRouteTracker();
  public readonly BetaResolverPool ResolverPool = new BetaResolverPool();
  public readonly BetaBuildWatcher BuildWatcher = new BetaBuildWatcher();
  readonly object lifecycleLock = new object();
  readonly string gatePath;
  bool wroteGate;
  BetaConnectProxy proxy;
  BetaDnsRelay dnsRelay;
  BetaLoopbackDoor door;
  System.Threading.Timer watchTimer;
  int watchBusy;
  volatile bool watchStopped;
  int watchThreadId;
  volatile AppSettings currentSettings;
  string lastDnsFingerprint;
  string lastProxyFingerprint;
  DateTime startedUtc = DateTime.UtcNow;
  DateTime lastCreditedAnswerUtc = DateTime.MinValue;
  DateTime lastBlamedRefusalUtc = DateTime.MinValue;
  DateTime lastEofDropUtc = DateTime.MinValue;
  DateTime lastTrafficFailureUtc = DateTime.MinValue; // F23: observed blame/drop evidence for gate snapshots
  public BetaLogSummary LastLogSummary { get; private set; } = new BetaLogSummary();
  public string[] LastBuildAlerts { get; private set; } = Array.Empty<string>();
  public event Action StateUpdated;

  public bool ProxyRunning => proxy?.IsRunning == true;
  public int ProxyPort => proxy?.BoundPort ?? 0;
  public bool DnsRelayRunning => dnsRelay?.IsRunning == true;
  public int DnsRelayPort => dnsRelay?.BoundPort ?? 0;
  public bool LoopbackDoorRunning => door?.IsRunning == true;
  public BetaPortBlocker LastBlocker => proxy?.LastBlocker ?? dnsRelay?.LastBlocker ?? door?.LastBlocker;

  public BetaServiceController(string logPath = null, string gatePath = null) {
   Log = new BetaCompactLog(logPath);
   this.gatePath = gatePath ?? Path.Combine(AppSettings.UserDataDir, "beta-gate.json");
   Routes.SetUsable(BetaRouteKind.Own, false);
  }

  int lastPinGeneration = -1;
  static string BuildRouteContextKey(AppSettings s) =>
   "pin-" + BetaNetPin.PinInterfaceIndex + "|strict-" + (s?.BetaStrictSystemRouting == true) + "|up-" + (s?.BetaUpstreamProxyProtected ?? "").GetHashCode();

  void RefreshPinContext(AppSettings settings) {
   int gen = BetaNetPin.PinGeneration;
   if (gen == lastPinGeneration) return;
   lastPinGeneration = gen;
   // F21: interface/VPN change voids route confirmations and pooled connections.
   Routes.SetContext(BuildRouteContextKey(settings));
   ResolverPool.InvalidateAll();
  }

  public void Sync(AppSettings settings) {
   lock (lifecycleLock) {
    if (settings == null || !settings.BetaFeaturesEnabled) {
     Routes.SetUsable(BetaRouteKind.Own, false);
     StopAllUnlocked();
     return;
    }
    bool wasAnyRunning = ProxyRunning || DnsRelayRunning || LoopbackDoorRunning;
    currentSettings = settings;
    BetaNetPin.PinInterfaceIndex = settings.BetaStrictSystemRouting ? 0 : BetaNetPin.GetBestInterfaceForIpv4(IPAddress.Parse("8.8.8.8"));
    RefreshPinContext(settings);
    Routes.SetContext(BuildRouteContextKey(settings));
    bool hasConfiguredUpstream = false;
    if (!string.IsNullOrWhiteSpace(settings.BetaUpstreamProxyProtected)) {
     string decCheck = BetaUpstreamProxy.Unprotect(settings.BetaUpstreamProxyProtected);
     hasConfiguredUpstream = !string.IsNullOrWhiteSpace(decCheck) && BetaUpstreamProxy.TryParse(decCheck, out _, out _);
    }
    Routes.SetUsable(BetaRouteKind.Own, hasConfiguredUpstream);

    string dnsFp = $"{settings.BetaCustomDnsPool}|{settings.BetaDnsProviderOrder}|{settings.BetaDisabledDnsProviders}|{settings.BetaDnsRotation}|{settings.BetaLoopbackDoor}|{settings.BetaStrictSystemRouting}";
    string proxyFp = $"{settings.BetaUpstreamProxyProtected}|{settings.BetaDirectBypassRules}|{settings.BetaStrictSystemRouting}";

    if (DnsRelayRunning && !string.Equals(lastDnsFingerprint, dnsFp, StringComparison.Ordinal)) {
     ResolverPool.InvalidateAll();
     try { dnsRelay.Dispose(); } catch { }
     dnsRelay = null;
    }
    if (ProxyRunning && !string.Equals(lastProxyFingerprint, proxyFp, StringComparison.Ordinal)) {
     if (door != null) { try { door.Dispose(); } catch { } door = null; }
     try { proxy.Dispose(); } catch { }
     proxy = null;
    }

    if (settings.BetaLocalDnsRelay) {
     if (!DnsRelayRunning) {
      // G09: zero implicit third-party UDP (1.1.1.1) reference queries; synthetic loopback IP only when door+proxy are actually running.
      dnsRelay = new BetaDnsRelay(ResolverPool, () => BetaResolverPool.BuildPoolFromCatalog(currentSettings ?? settings),
       () => Array.Empty<BetaResolverEntry>(),
       () => (currentSettings ?? settings).BetaDnsRotation,
       host => (LoopbackDoorRunning && ProxyRunning && ProxyPort > 0 && (currentSettings ?? settings).BetaLoopbackDoor) ? LoopbackIpFor(host) : null,
       Log);
      dnsRelay.Start(IPAddress.Parse("127.0.0.53"), 53);
     }
    } else if (dnsRelay != null) { dnsRelay.Dispose(); dnsRelay = null; }

    if (settings.BetaLocalProxy) {
     if (!ProxyRunning) {
      var bypass = BetaBypassMatcher.Parse(settings.BetaDirectBypassRules, out _);
      BetaUpstreamProxy up = null;
      string dec = BetaUpstreamProxy.Unprotect(settings.BetaUpstreamProxyProtected);
      if (!string.IsNullOrWhiteSpace(dec)) BetaUpstreamProxy.TryParse(dec, out up, out _);
      Routes.SetUsable(BetaRouteKind.Own, up != null);
      proxy = new BetaConnectProxy(Routes, bypass, up, Log);
      proxy.Start();
     }
    } else {
     if (door != null) { door.Dispose(); door = null; }
     if (proxy != null) { proxy.Dispose(); proxy = null; }
    }

    if (settings.BetaLoopbackDoor && ProxyRunning) {
     if (!LoopbackDoorRunning) {
      door = new BetaLoopbackDoor(DefaultLoopbackHosts(), () => ProxyPort, Log);
      door.Start(443);
     }
    } else if (door != null) { door.Dispose(); door = null; }

    lastDnsFingerprint = dnsFp;
    lastProxyFingerprint = proxyFp;
    if (!wasAnyRunning && (ProxyRunning || DnsRelayRunning || LoopbackDoorRunning)) startedUtc = DateTime.UtcNow;
    if ((ProxyRunning || DnsRelayRunning) && !string.IsNullOrWhiteSpace(gatePath)) {
     if (BetaGateSnapshot.TryWriteAtomic(gatePath, BuildSnapshot(), out string gateErr)) wroteGate = true;
     else Log.Append("WARN", "beta-gate write failed: " + gateErr, compactFile: settings.BetaKeepLogsCompact);
    } else if (!string.IsNullOrWhiteSpace(gatePath) && File.Exists(gatePath)) {
     // F19: services stopped by this Sync must not leave a stale gate advertising the old port.
     if (BetaGateSnapshot.TryWriteAtomic(gatePath, ZeroGateSnapshot(), out string gateErr)) wroteGate = true;
     else Log.Append("WARN", "beta-gate clear failed: " + gateErr, compactFile: settings.BetaKeepLogsCompact);
    }
    bool needWatch = settings.BetaClientLogDiagnostics || settings.BetaBuildWatcher || ProxyRunning || DnsRelayRunning;
    if (needWatch) StartWatchLoop(); else StopWatchLoop();
   }
  }

  internal void ProcessLogSummary(BetaLogSummary summary) {
   if (summary == null) return;
   if (summary.LastAnswerUtc.HasValue && summary.LastAnswerUtc.Value > lastCreditedAnswerUtc) {
    lastCreditedAnswerUtc = summary.LastAnswerUtc.Value;
    var ansTun = !string.IsNullOrEmpty(summary.LastAnsweredHost)
     ? Routes.Attribute(summary.LastAnsweredHost, summary.LastAnswerUtc.Value)
     : null;
    if (ansTun != null) {
     Routes.MarkAnswered(ansTun, summary.LastAnswerUtc.Value);
     Routes.Credit(ansTun.Kind, summary.LastAnswerUtc.Value);
     lastTrafficFailureUtc = DateTime.MinValue; // a credited answer clears traffic-failure evidence
     if (ansTun.TargetIp != null) DnsRoutes.RecordTrafficFeedback(summary.LastAnsweredHost, ansTun.TargetIp, modelAnswered: true, summary.LastAnswerUtc.Value);
    }
   }
   if (summary.LastRegionRefusalUtc.HasValue && summary.LastRegionRefusalUtc.Value > lastBlamedRefusalUtc &&
       summary.LastRegionRefusalUtc.Value > (summary.LastAnswerUtc ?? DateTime.MinValue)) {
    lastBlamedRefusalUtc = summary.LastRegionRefusalUtc.Value;
    var refTun = !string.IsNullOrEmpty(summary.LastRefusalHost)
     ? Routes.Attribute(summary.LastRefusalHost, summary.LastRegionRefusalUtc.Value)
     : null;
    if (refTun != null) {
     if (Routes.Blame(refTun.Kind, summary.LastRegionRefusalUtc.Value)) Routes.CutRefusedTunnel(refTun.Id);
     lastTrafficFailureUtc = summary.LastRegionRefusalUtc.Value;
     if (refTun.TargetIp != null) DnsRoutes.RecordTrafficFeedback(summary.LastRefusalHost, refTun.TargetIp, modelAnswered: false, summary.LastRegionRefusalUtc.Value);
    }
   }
   if (summary.LastStreamDropUtc.HasValue && summary.LastStreamDropUtc.Value > lastEofDropUtc &&
       summary.LastStreamDropUtc.Value > (summary.LastAnswerUtc ?? DateTime.MinValue)) {
    lastEofDropUtc = summary.LastStreamDropUtc.Value;
    string dropHost = summary.LastAnsweredHost ?? summary.LastRefusalHost ?? ProfileCatalog.BuiltIn.Targets.FirstOrDefault();
    var dropTun = string.IsNullOrEmpty(dropHost) ? null : Routes.Attribute(dropHost, summary.LastStreamDropUtc.Value);
    if (dropTun != null) { Routes.NoteEofDrop(dropTun.Kind, summary.LastStreamDropUtc.Value); lastTrafficFailureUtc = summary.LastStreamDropUtc.Value; }
   }
  }

  void StartWatchLoop() {
   if (watchTimer != null && !watchStopped) return;
   StopWatchLoop();
   watchStopped = false;
   watchTimer = new System.Threading.Timer(_ => {
    if (watchStopped || Interlocked.Exchange(ref watchBusy, 1) != 0) return;
    watchThreadId = Environment.CurrentManagedThreadId;
    bool notify = false;
    try {
     bool entered = false;
     try {
      if (watchStopped || !Monitor.TryEnter(lifecycleLock)) return;
      entered = true;
      var s = currentSettings;
      if (watchStopped || s == null || !s.BetaFeaturesEnabled) return;
      // Refresh interface pin periodically so VPN/network switches don't leave a stale interface index.
      BetaNetPin.PinInterfaceIndex = s.BetaStrictSystemRouting ? 0 : BetaNetPin.GetBestInterfaceForIpv4(IPAddress.Parse("8.8.8.8"));
      RefreshPinContext(s);
      if (s.BetaClientLogDiagnostics) {
       var paths = BetaLogAnalyzer.DiscoverClientLogs();
       LastLogSummary = BetaLogAnalyzer.ScanFiles(paths, DateTime.UtcNow);
       ProcessLogSummary(LastLogSummary);
       if (LastLogSummary.LastRegionRefusalUtc.HasValue && LastLogSummary.LastRegionRefusalUtc.Value > (LastLogSummary.LastAnswerUtc ?? DateTime.MinValue) &&
           DateTime.UtcNow - LastLogSummary.LastRegionRefusalUtc.Value <= TimeSpan.FromMinutes(2)) {
        Log.Append("WARN", "Recent region refusal observed on " + (LastLogSummary.LastRefusalHost ?? "gate host"), compactFile: s.BetaKeepLogsCompact);
       }
      }
      if (s.BetaBuildWatcher) {
       var targets = BetaTargetInspector.DiscoverStandardInstalls(s.BetaManualInstalls);
       var alerts = BuildWatcher.Poll(targets);
       if (alerts.Length > 0) {
        LastBuildAlerts = alerts;
        Log.Append("INFO", "Client build changed (rescan recommended): " + string.Join(", ", alerts), compactFile: s.BetaKeepLogsCompact);
       }
      }
      if (!watchStopped && (ProxyRunning || DnsRelayRunning) && !string.IsNullOrWhiteSpace(gatePath)) {
       if (BetaGateSnapshot.TryWriteAtomic(gatePath, BuildSnapshot(), out string gateErr)) wroteGate = true;
       else Log.Append("WARN", "beta-gate refresh failed: " + gateErr, compactFile: s.BetaKeepLogsCompact);
      }
      notify = !watchStopped;
     } finally {
      if (entered) Monitor.Exit(lifecycleLock);
     }
     if (notify && !watchStopped) StateUpdated?.Invoke();
    } catch { }
    finally {
     watchThreadId = 0;
     Volatile.Write(ref watchBusy, 0);
    }
   }, null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(15));
  }

  void StopWatchLoop() {
   watchStopped = true;
   var t = Interlocked.Exchange(ref watchTimer, null);
   if (t != null) {
    if (Environment.CurrentManagedThreadId == watchThreadId) {
     try { t.Dispose(); } catch { }
    } else {
     using var done = new ManualResetEvent(false);
     try {
      if (t.Dispose(done)) done.WaitOne(1000);
     } catch { }
    }
   }
   if (Environment.CurrentManagedThreadId != watchThreadId) {
    var sw = Stopwatch.StartNew();
    while (Volatile.Read(ref watchBusy) != 0 && sw.ElapsedMilliseconds < 1000) Thread.Sleep(5);
   }
  }

  public static Dictionary<IPAddress, string> DefaultLoopbackHosts() {
   var map = new Dictionary<IPAddress, string>();
   var targets = ProfileCatalog.BuiltIn.Targets ?? Array.Empty<string>();
   int octet = 1;
   foreach (var host in targets) {
    if (string.IsNullOrWhiteSpace(host) || octet > 250) continue;
    map[IPAddress.Parse("127.65.71." + octet)] = host;
    octet++;
   }
   return map;
  }

  static readonly Dictionary<string, IPAddress> LoopbackIpByHost = BuildLoopbackIpByHost();

  static Dictionary<string, IPAddress> BuildLoopbackIpByHost() {
   var map = new Dictionary<string, IPAddress>(StringComparer.OrdinalIgnoreCase);
   foreach (var kv in DefaultLoopbackHosts()) map.TryAdd(kv.Value, kv.Key);
   return map;
  }

  static IPAddress LoopbackIpFor(string host) =>
   !string.IsNullOrWhiteSpace(host) && LoopbackIpByHost.TryGetValue(host, out var ip) ? ip : null;

  static BetaPortBlocker[] CollectBlockers(BetaConnectProxy p, BetaDnsRelay d, BetaLoopbackDoor dr) {
   var blockers = new List<BetaPortBlocker>();
   var pb = p?.LastBlocker; if (pb != null) blockers.Add(pb);
   var db = d?.LastBlocker; if (db != null) blockers.Add(db);
   var drb = dr?.LastBlocker; if (drb != null) blockers.Add(drb);
   return blockers.ToArray();
  }

  public BetaGateSnapshot BuildSnapshot() {
   var p = proxy;
   var d = dnsRelay;
   var dr = door;
   var nowUtc = DateTime.UtcNow;
   var egress = p != null ? BetaPortDiagnostics.ClassifyLocalSources(p.ActiveLocalEgressIps()) : ("unknown", null);
   return new BetaGateSnapshot {
    TimestampUtc = nowUtc,
    StartedUtc = startedUtc,
    LastInternetReachedUtc = BetaNetPin.LastReachedUtc?.UtcDateTime,
    ProxyPort = p?.BoundPort ?? 0,
    DnsRelayPort = d?.BoundPort ?? 0,
    LoopbackDoorActive = dr?.IsRunning == true,
    EgressKind = egress.Kind,
    VpnProduct = egress.Product,
    // F23: derived from observed traffic evidence, never assigned by hand in product paths.
    HasTrafficFailures = lastTrafficFailureUtc != DateTime.MinValue && nowUtc - lastTrafficFailureUtc <= TimeSpan.FromMinutes(10),
    Blockers = CollectBlockers(p, d, dr),
    Routes = Routes.Snapshot(nowUtc)
   };
  }

  BetaGateSnapshot ZeroGateSnapshot() {
   var p = proxy;
   var d = dnsRelay;
   var dr = door;
   var nowUtc = DateTime.UtcNow;
   return new BetaGateSnapshot {
    TimestampUtc = nowUtc,
    StartedUtc = startedUtc,
    LastInternetReachedUtc = BetaNetPin.LastReachedUtc?.UtcDateTime,
    ProxyPort = 0,
    DnsRelayPort = 0,
    LoopbackDoorActive = false,
    EgressKind = "unknown",
    Blockers = CollectBlockers(p, d, dr),
    Routes = Routes.Snapshot(nowUtc)
   };
  }

  // Always stop in reverse dependency order so no client/door points at a dead loopback port.
  public void StopAll() {
   lock (lifecycleLock) StopAllUnlocked();
  }

  void StopAllUnlocked() {
   StopWatchLoop();
   bool keepCompact = currentSettings?.BetaKeepLogsCompact ?? true;
   bool hadActiveService = door != null || proxy != null || dnsRelay != null;
   try { door?.Dispose(); } catch { } door = null;
   try { proxy?.Dispose(); } catch { } proxy = null;
   try { dnsRelay?.Dispose(); } catch { } dnsRelay = null;
   lastDnsFingerprint = null;
   lastProxyFingerprint = null;
   currentSettings = null;
   if ((wroteGate || hadActiveService) && !string.IsNullOrWhiteSpace(gatePath) && File.Exists(gatePath)) {
    if (!BetaGateSnapshot.TryWriteAtomic(gatePath, ZeroGateSnapshot(), out string gateErr)) {
     Log.Append("WARN", "beta-gate stop clear failed: " + gateErr, compactFile: keepCompact);
    }
    wroteGate = false;
   }
  }

  public void Dispose() {
   lock (lifecycleLock) {
    StopAllUnlocked();
    ResolverPool.Dispose();
   }
  }
 }
}
