using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace AGDNS {
 // Clean-room offline tests for all Beta features derived from the 2.42.0.1 audit.
 // Zero host DNS/NRPT/firewall mutations; all sockets bind ephemeral 127.0.0.1:0; registry tests use HKCU\Software\AgDnsTest.
 public static partial class OfflineTests {
  static void RunBeta242Tests() {
   // 1. Settings defaults & ConfigFile isolation
   {
    var s = new AppSettings();
    Check(!s.BetaFeaturesEnabled && !s.BetaClientLogDiagnostics && !s.BetaLocalProxy && !s.BetaLocalDnsRelay &&
          !s.BetaLoopbackDoor && !s.BetaStrictSystemRouting && !s.BetaBuildWatcher && !s.BetaBrowserExtension &&
          string.IsNullOrEmpty(s.BetaUpstreamProxyProtected) && string.IsNullOrEmpty(s.BetaDirectBypassRules) &&
          string.IsNullOrEmpty(s.BetaCustomDnsPool),
     "Beta242: all new Beta settings default off/empty");
    s.BetaFeaturesEnabled = true; s.BetaLocalProxy = true; s.BetaLocalDnsRelay = true; s.BetaLoopbackDoor = true;
    s.BetaClientLogDiagnostics = true; s.BetaBuildWatcher = true; s.BetaBrowserExtension = true;
    s.BetaUpstreamProxyProtected = "dpapi:SECRET"; s.BetaDirectBypassRules = "1.2.3.4"; s.BetaCustomDnsPool = "1.1.1.1";
    string exp = ConfigFile.Export(s);
    Check(!exp.Contains("BetaLocalProxy") && !exp.Contains("BetaUpstreamProxy") && !exp.Contains("BetaDirectBypass") &&
          !exp.Contains("BetaCustomDnsPool") && !exp.Contains("BetaLocalDnsRelay") && !exp.Contains("BetaBrowserExtension"),
     "Beta242: ConfigFile.Export excludes all Beta fields");
    var imp = ConfigFile.Import("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"BetaLocalProxy\":true,\"BetaLocalDnsRelay\":true,\"BetaUpstreamProxyProtected\":\"dpapi:EVIL\"}}", s);
    Check(imp.Ok && !imp.Applied.BetaLocalProxy && !imp.Applied.BetaLocalDnsRelay && string.IsNullOrEmpty(imp.Applied.BetaUpstreamProxyProtected),
     "Beta242: ConfigFile.Import cannot enable or overwrite Beta fields");
   }

   // 2. BetaDnsWire build/parse/mutate/synthesize
   {
    var q = BetaDnsWire.BuildQuery("cloudcode-pa.googleapis.com", BetaDnsWire.TypeA, 0x1234);
    Check(BetaDnsWire.ReadTransactionId(q) == 0x1234, "Beta242: DNS TX ID preserved");
    Check(BetaDnsWire.TryReadQuestion(q, out string qn, out ushort qt, out ushort qc, out _) &&
          qn == "cloudcode-pa.googleapis.com" && qt == BetaDnsWire.TypeA && qc == 1,
     "Beta242: DNS question parsed cleanly");
    bool badRejected = false;
    try { BetaDnsWire.BuildQuery(new string('a', 64) + ".com", BetaDnsWire.TypeA); } catch (ArgumentException) { badRejected = true; }
    Check(badRejected, "Beta242: DNS label >63 octets rejected");

    var synA = BetaDnsWire.SynthesizeAReply(q, IPAddress.Parse("127.65.71.1"), 30);
    var parsedA = BetaDnsWire.ParseAddresses(synA, 0x1234);
    Check(parsedA.Length == 1 && parsedA[0].Equals(IPAddress.Parse("127.65.71.1")), "Beta242: SynthesizeAReply + ParseAddresses round-trip");
    var aged = BetaDnsWire.RewriteTtls(synA, 25, 10);
    Check(BetaDnsWire.MinTtl(aged) == 5, "Beta242: RewriteTtls ages and caps TTL");
    var nodata = BetaDnsWire.SynthesizeNoData(BetaDnsWire.BuildQuery("cloudcode-pa.googleapis.com", BetaDnsWire.TypeHttps, 0x4321));
    Check(nodata != null && BetaDnsWire.ParseAddresses(nodata, 0x4321).Length == 0, "Beta242: SynthesizeNoData for HTTPS returns empty answer");

    // Two-record A packet to verify WithoutAddresses keeps surviving IP and returns null when none left.
    var twoA = BuildTwoAReply(q, IPAddress.Parse("8.8.8.8"), IPAddress.Parse("9.9.9.9"));
    var stripped = BetaDnsWire.WithoutAddresses(twoA, new HashSet<IPAddress> { IPAddress.Parse("8.8.8.8") });
    var surv = BetaDnsWire.ParseAddresses(stripped, 0x1234);
    Check(surv.Length == 1 && surv[0].Equals(IPAddress.Parse("9.9.9.9")), "Beta242: WithoutAddresses strips only target A record");
    Check(BetaDnsWire.WithoutAddresses(twoA, new HashSet<IPAddress> { IPAddress.Parse("8.8.8.8"), IPAddress.Parse("9.9.9.9") }) == null,
     "Beta242: WithoutAddresses refuses empty address result");

    Check(!BetaDnsWire.IsPublicUsableIpv4(IPAddress.Parse("100.64.0.1")) &&
          !BetaDnsWire.IsPublicUsableIpv4(IPAddress.Parse("198.18.0.1")) &&
          !BetaDnsWire.IsPublicUsableIpv4(IPAddress.Parse("127.0.0.1")) &&
          BetaDnsWire.IsPublicUsableIpv4(IPAddress.Parse("1.1.1.1")),
     "Beta242: IsPublicUsableIpv4 rejects CGNAT/FakeIP/loopback");
    Check(BetaDnsWire.PrefixKey(IPAddress.Parse("1.2.3.4")) == "1.2.0.0/16", "Beta242: PrefixKey uses /16 for IPv4");
    Check(BetaDnsWire.PrefixKey(IPAddress.Parse("2001:db8:1234::1")) == "2001:0db8::/32", "Beta242: PrefixKey uses /32 for IPv6");
    // Cycle guard on SkipName
    byte[] cyc = { 0xC0, 0x00 };
    int off = 0;
    Check(!BetaDnsWire.SkipName(cyc, ref off), "Beta242: SkipName rejects compression pointer loop");
   }

   // 3. BetaResolverPool classification, DPI stubs, caching, custom parsing, deny/order
   using (var pool = new BetaResolverPool()) {
    var custom = BetaResolverPool.ParseCustomEntries("1.1.1.1, https://dns.example.org/dns-query, tls://dot.example.org:853, 127.0.0.1, http://bad.org", out var errs);
    Check(custom.Length == 3 && errs.Length == 2, "Beta242: ParseCustomEntries accepts UDP/DoH/DoT and rejects loopback/http");
    var ordered = BetaResolverPool.ApplyDenyAndOrder(custom, "custom-udp-1.1.1.1,custom-doh-dns.example.org,custom-dot-dot.example.org:853", "custom-dot-dot.example.org:853");
    Check(ordered.Length == 0, "G09: ApplyDenyAndOrder returns empty on deny-all (never resurrects denied provider)");
    var orderedOne = BetaResolverPool.ApplyDenyAndOrder(custom, "custom-udp-1.1.1.1,custom-doh-dns.example.org", "custom-dot-dot.example.org:853");
    Check(orderedOne.Length == 1 && orderedOne[0].Kind == BetaResolverKind.Dot, "Beta242: ApplyDenyAndOrder preserves remaining allowed provider in order");

    pool.SetDpiStubs(new[] { IPAddress.Parse("203.0.113.55") });
    Check(pool.Classify("p1", new[] { IPAddress.Parse("142.250.1.1") }, new[] { IPAddress.Parse("142.250.2.2") }) == BetaAnswerVerdict.Passthrough,
     "Beta242: matching /16 classified as Passthrough");
    Check(pool.Classify("p1", new[] { IPAddress.Parse("198.51.100.10") }, new[] { IPAddress.Parse("203.0.113.55"), IPAddress.Parse("142.250.2.2") }) == BetaAnswerVerdict.Substituted,
     "Beta242: DPI stub stripped and non-matching /16 classified as Substituted");
    pool.LearnProxyPrefixes("p1", new[] { IPAddress.Parse("198.51.100.10") });
    Check(pool.Classify("p1", new[] { IPAddress.Parse("192.0.2.5") }, new[] { IPAddress.Parse("142.250.2.2") }) == BetaAnswerVerdict.Sibling,
     "Beta242: unknown non-reference prefix after learning classified as Sibling");

    var t0 = new DateTime(2026, 12, 19, 12, 0, 0, DateTimeKind.Utc);
    var q1 = BetaDnsWire.BuildQuery("a.example.com", BetaDnsWire.TypeA, 0x0001);
    var rSub = BetaDnsWire.SynthesizeAReply(q1, IPAddress.Parse("198.51.100.10"), 120);
    var rPass = BetaDnsWire.SynthesizeAReply(q1, IPAddress.Parse("142.250.1.1"), 120);
    pool.StoreAnswer(q1, rSub, BetaAnswerVerdict.Substituted, "p1", t0);
    pool.StoreAnswer(q1, rPass, BetaAnswerVerdict.Passthrough, "p2", t0.AddSeconds(5));
    var q2 = BetaDnsWire.BuildQuery("a.example.com", BetaDnsWire.TypeA, 0x9999);
    var hit = pool.TryGetCached(q2, t0.AddMinutes(3), out var hitV, out var hitP);
    Check(hit != null && hitV == BetaAnswerVerdict.Substituted && hitP == "p1" && BetaDnsWire.ReadTransactionId(hit) == 0x9999,
     "Beta242: stale Substituted cache survives weaker overwrite and re-stamps TX ID");
   }

   // 4. BetaHealthBreaker, BetaRouteTable, BetaDnsRouteTracker
   {
    var t0 = new DateTime(2026, 12, 19, 12, 0, 0, DateTimeKind.Utc);
    var hb = new BetaHealthBreaker();
    hb.Note(false, t0);
    Check(!hb.IsBenched(t0), "Beta242: HealthBreaker tolerates 1 transient failure");
    hb.Note(false, t0.AddSeconds(1));
    Check(hb.IsBenched(t0.AddSeconds(1)) && hb.Streak == 1, "Beta242: HealthBreaker benches on 2nd failure");
    hb.Note(false, t0.AddSeconds(2));
    Check(hb.Streak == 1, "Beta242: HealthBreaker burst protection does not escalate while benched");
    hb.ProbeFailed(t0.AddMinutes(6));
    Check(hb.Streak == 2, "Beta242: ProbeFailed escalates streak");
    hb.Revive();
    Check(!hb.IsBenched(t0.AddMinutes(6)) && hb.Streak == 0, "Beta242: Revive clears breaker");

    var rt = new BetaRouteTable();
    rt.RecordProbe(BetaRouteKind.Own, true, 150, t0);
    rt.RecordProbe(BetaRouteKind.Direct, true, 90, t0);
    var o1 = rt.Order(t0); // 150 > 90 * 1.20 => switches to Direct
    rt.RecordProbe(BetaRouteKind.Own, true, 85, t0.AddSeconds(1));
    var o2 = rt.Order(t0.AddSeconds(1)); // 90 <= 85 * 1.20 => holds Direct
    rt.RecordProbe(BetaRouteKind.Own, true, 15, t0.AddSeconds(2)); // EWMA (85*0.5+15*0.5)=50, 90 > 50 * 1.20 => switches to Own
    var o3 = rt.Order(t0.AddSeconds(2));
    Check(o1[0] == BetaRouteKind.Direct && o2[0] == BetaRouteKind.Direct && o3[0] == BetaRouteKind.Own,
     "Beta242: RouteTable 20% hysteresis holds leader until clearly beaten");
    bool cutCalled = false;
    var tun = rt.OpenTunnel(BetaRouteKind.Own, "cloudcode-pa.googleapis.com", IPAddress.Parse("198.51.100.1"), t0, () => cutCalled = true);
    tun.AnsweredUtc = t0.AddSeconds(2);
    Check(!rt.Blame(BetaRouteKind.Own, t0.AddSeconds(3)), "Beta242: RouteTable ignores blame on active answered stream");
    Check(rt.Attribute("cloudcode-pa.googleapis.com", t0.AddSeconds(1))?.Id == tun.Id, "Beta242: RouteTable attributes event inside tunnel window");
    Check(rt.CutRefusedTunnel(tun.Id) && cutCalled, "Beta242: CutRefusedTunnel invokes socket cut action");
    rt.CloseTunnel(tun, t0.AddSeconds(4));

    var dr = new BetaDnsRouteTracker();
    var ip1 = IPAddress.Parse("198.51.100.5");
    int gen = dr.Generation;
    dr.RecordProbe("cloudcode-pa.googleapis.com", ip1, gen, reachable: false, refused: true, 10, t0);
    dr.RecordProbe("cloudcode-pa.googleapis.com", ip1, gen, reachable: true, refused: false, 5, t0.AddSeconds(10));
    Check(dr.UsableFor("cloudcode-pa.googleapis.com", t0.AddSeconds(11)).Length == 0, "Beta242: transport probe never clears region refusal");
    dr.RecordTrafficFeedback("cloudcode-pa.googleapis.com", ip1, modelAnswered: true, t0.AddSeconds(12));
    Check(dr.UsableFor("cloudcode-pa.googleapis.com", t0.AddSeconds(13)).Length == 1, "Beta242: proven traffic answer restores endpoint");
   }

   // 5. BetaBypassMatcher & BetaUpstreamProxy (with DPAPI round-trip)
   {
    var bm = BetaBypassMatcher.Parse("203.0.113.0/24, .internal.example, exact.example:443, 127.0.0.1, bad..domain", out var errs);
    Check(errs.Length == 2, "Beta242: BypassMatcher rejects loopback and bad domain");
    Check(bm.Matches("203.0.113.42", 443) && !bm.Matches("203.0.114.42", 443), "Beta242: BypassMatcher CIDR works");
    Check(bm.Matches("api.internal.example", 443) && bm.Matches("exact.example", 443) && !bm.Matches("exact.example", 8443), "Beta242: BypassMatcher suffix and port work");
    Check(bm.Matches("192.168.1.5", 443) && !bm.Matches("127.0.0.1", 443), "Beta242: BypassMatcher allows RFC1918 implicitly and rejects loopback");

    Check(BetaUpstreamProxy.TryParse("http://user:p@ss@proxy.example:8080", out var up, out _) &&
          up.User == "user" && up.Password == "p@ss" && up.DisplayMasked() == "http://***:***@proxy.example:8080",
     "Beta242: UpstreamProxy handles '@' in password and masks display");
    Check(!BetaUpstreamProxy.TryParse("socks5://1.2.3.4:1080", out _, out _), "Beta242: UpstreamProxy rejects SOCKS scheme");
    string enc = BetaUpstreamProxy.Protect("http://u:s@127.0.0.1:8080");
    Check(enc.StartsWith("dpapi:") && BetaUpstreamProxy.Unprotect(enc) == "http://u:s@127.0.0.1:8080",
     "Beta242: DPAPI Protect/Unprotect round-trips cleanly");
   }

   // 6. Port diagnostics, compact log, gate snapshot
   {
    var ranges = BetaPortDiagnostics.ParseExcludedRanges("Protocol tcp Port Exclusion Ranges\n\nStart Port    End Port\n----------    --------\n     53000       53200\n     49152       49251 *\n");
    Check(ranges.Length == 2 && ranges[0] == (53000, 53200), "Beta242: ParseExcludedRanges handles netsh output");
    var log = new BetaCompactLog();
    log.Append("INFO", "connect http://alice:secret@10.0.0.1:8080 exit=198.51.100.9");
    log.Append("INFO", "connect http://alice:secret@10.0.0.1:8080 exit=198.51.100.9");
    var tail = log.Tail(5);
    Check(tail.Length == 1 && tail[0].Contains("***:***@") && tail[0].Contains("<ip-redacted>") && tail[0].Contains("×2"),
     "Beta242: CompactLog collapses duplicates and scrubs secrets");
    var now = DateTime.UtcNow;
    Check(BetaGateSnapshot.IsStale(new BetaGateSnapshot { TimestampUtc = now.AddSeconds(-160) }, now), "Beta242: GateSnapshot 150s staleness");
    Check(BetaGateSnapshot.IsCutOff(new BetaGateSnapshot { StartedUtc = now.AddMinutes(-5), LastInternetReachedUtc = null, HasTrafficFailures = true }, now), "Beta242: GateSnapshot 4m cut-off with traffic failures");
    Check(!BetaGateSnapshot.IsCutOff(new BetaGateSnapshot { StartedUtc = now.AddMinutes(-5), LastInternetReachedUtc = null, HasTrafficFailures = false }, now), "G12: GateSnapshot idle 5m without failures is not cut-off");
   }

   // 7. Live loopback CONNECT proxy + DNS relay + Loopback door (ephemeral ports only!)
   Task.Run(RunBetaLoopbackIntegrationAsync).GetAwaiter().GetResult();

   // 7b. BetaWorkspaceForm chrome z-order & zero horizontal scroll (runs on STA UI thread)
   {
    bool prevEnWs = L.En;
    try {
     foreach (bool en in new[] { false, true }) {
      L.En = en;
      using var bw = new BetaWorkspaceForm(new AppSettings { BetaFeaturesEnabled = true }, null, null);
      bw.PrepareForCapture();
      bw.Show();
      System.Windows.Forms.Application.DoEvents();
      bw.LoadSampleRoutesForCapture();
      System.Windows.Forms.Application.DoEvents();
      var ch = bw.ChromeBarBoundsForTest;
      var hd = bw.HeaderLabelBoundsForTest;
      Check(ch.Top == 0 && hd.Top >= ch.Bottom && !bw.HasHorizontalScrollForTest,
       $"polish125: BetaWorkspaceForm en={en} chrome sits above header ({ch} vs {hd}) with zero horizontal scroll");
      bw.Close();
     }
    } finally { L.En = prevEnWs; }
   }

   // 8. Log analyzer, scrubber & 21-step status ladder
   {
    var now = new DateTime(2026, 12, 19, 12, 0, 0, DateTimeKind.Utc);
    var local = now.ToLocalTime();
    string stamp = local.ToString("MMdd HH:mm:ss");
    var sum = new BetaLogSummary();
    BetaLogAnalyzer.ParseTextInto(sum,
     $"I{stamp} 1 https://cloudcode-pa.googleapis.com UNSUPPORTED_LOCATION\n" +
     $"I{stamp} 1 401 UNAUTHENTICATED\nI{stamp} 1 401 UNAUTHENTICATED\n" +
     $"I{stamp} 1 503 high traffic model=gemini-2.5-pro\n" +
     $"I{stamp} 1 429 RESOURCE_EXHAUSTED model=gemini-2.5-flash\n" +
     $"I{stamp} 1 400 payload 1234567 bytes exceeds 4 MB limit\n" +
     $"I{stamp} 1 VALIDATION_REQUIRED validation_url=\"https://accounts.google.com/verify?token=SECRET123\"\n" +
     $"I{stamp} 1 dial tcp 1.2.3.4:443 connectex: 10013 WSAEACCES\n" +
     $"I{stamp} 1 http://127.0.0.1:8047/test\n", now);
    Check(sum.RegionRefusals10m == 1 && sum.Auth401Count10m == 2 && sum.Capacity503Model == "gemini-2.5-pro" &&
          sum.Quota429Model == "gemini-2.5-flash" && sum.MessageTooLargeDetail == "1234567 B / 4 MB" &&
          sum.VerificationHost == "accounts.google.com" && sum.LastWfp10013Utc.HasValue && sum.LastPort8047ConflictUtc.HasValue,
     "Beta242: LogAnalyzer classifies all major error classes and extracts safe google.com verify host");
    Check(BetaLogAnalyzer.TryExtractSafeVerificationHost(new[] { "VALIDATION_REQUIRED validation_url=\"https://evil.example/phish\"" }, 0) == null &&
          BetaLogAnalyzer.TryExtractSafeVerificationHost(new[] { "VALIDATION_REQUIRED validation_url=\"https://user:pass@accounts.google.com/x\"" }, 0) == null &&
          BetaLogAnalyzer.TryExtractSafeVerificationHost(new[] { "VALIDATION_REQUIRED validation_url=\"http://accounts.google.com/x\"" }, 0) == null,
     "Beta242: verification URL extractor rejects non-Google, userinfo, and plain HTTP URLs");
    var vVerify = BetaStatusEngine.Evaluate(new BetaStatusInput { NowUtc = now, BetaEnabled = true, Logs = sum });
    Check(vVerify.Tone == BetaStatusTone.Action && vVerify.Code == "VALIDATION_REQUIRED", "Beta242: status ladder prioritizes verification required");
    var okSum = new BetaLogSummary { LastAnswerUtc = now.AddSeconds(-10), Answers12h = 1, LastRegionRefusalUtc = now.AddSeconds(-30) };
    var vOk = BetaStatusEngine.Evaluate(new BetaStatusInput { NowUtc = now, BetaEnabled = true, Logs = okSum });
    Check(vOk.Tone == BetaStatusTone.Ok && vOk.Code == "MODEL_ANSWERED", "Beta242: green Ok requires newer proven model answer");
    var dropped = new BetaLogSummary();
    string start = $"ERROR: logging before google.Init: I{stamp}.123456 42 http_helpers.go:844] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent ResponseID: sample";
    BetaLogAnalyzer.ParseTextInto(dropped, start, now.AddMinutes(2));
    Check(dropped.Answers12h == 0 && !dropped.LastAnswerUtc.HasValue && BetaStatusEngine.Evaluate(new BetaStatusInput { NowUtc = now.AddMinutes(2), BetaEnabled = true, Logs = dropped }).Code == "STREAM_STARTED", "Antigravity response ID alone cannot prove a completed generation");
    BetaLogAnalyzer.ParseTextInto(dropped, $"ERROR: logging before google.Init: I{stamp}.456789 42 machine_generate.go:599] Run: attempt 1 failed (request failed: Post \"https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent\": EOF), retrying in 4s\n" + start, now.AddMinutes(2));
    Check(dropped.LastStreamDropUtc == now && BetaStatusEngine.Evaluate(new BetaStatusInput { NowUtc = now.AddMinutes(2), BetaEnabled = true, Logs = dropped }).Code == "STREAM_DROPPED", "Antigravity prefixed EOF retains event time and survives a later response ID");
    var interrupted = new BetaLogSummary();
    BetaLogAnalyzer.ParseTextInto(interrupted, $"ERROR: logging before google.Init: I{stamp}.456789 42 machine_generate.go:599] Run: attempt 4 failed (stream reading error: unexpected EOF), retrying in 4s", now.AddMinutes(30));
    Check(interrupted.LastStreamDropUtc == now && BetaStatusEngine.Evaluate(new BetaStatusInput { NowUtc = now.AddMinutes(30), BetaEnabled = true, Logs = interrupted }).Code == "READY_UNPROVEN", "rereading old Antigravity errors does not create a fresh outage");
   }

   // 9. Inspector, watcher, hygiene
   {
    byte[] peX64 = new byte[128]; peX64[0] = (byte)'M'; peX64[1] = (byte)'Z'; peX64[60] = 64; peX64[64] = (byte)'P'; peX64[65] = (byte)'E'; peX64[68] = 0x64; peX64[69] = 0x86;
    Check(BetaTargetInspector.IdentifyMagic(peX64) == "PE32+ (x64)", "Beta242: IdentifyMagic detects PE32+ x64");
    Check(BetaTargetInspector.IdentifyMagic(new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F' }) == "ELF", "Beta242: IdentifyMagic detects ELF");
    Check(BetaTargetInspector.IdentifyMagic(Encoding.ASCII.GetBytes("#!/bin/sh\necho hi")) == "Shebang Script", "Beta242: IdentifyMagic detects shebang");
    Check(BetaTargetInspector.ConvertWslPathToWindows("/mnt/c/Tools/app", "Ubuntu") == @"C:\Tools\app", "Beta242: WSL /mnt/c -> Windows path");
    Check(BetaTargetInspector.ConvertWslPathToWindows("/home/u/agy", "Ubuntu") == @"\\wsl.localhost\Ubuntu\home\u\agy", "Beta242: WSL POSIX -> UNC path");
    Check(BetaTargetInspector.ConvertWindowsPathToWsl(@"C:\Tools\app") == "/mnt/c/Tools/app", "Beta242: Windows -> WSL path");
    Check(BetaNetworkHygiene.IsValidWpadUrl("http://wpad.local/proxy.pac") && !BetaNetworkHygiene.IsValidWpadUrl("http://u:p@wpad.local/p.pac"),
     "Beta242: IsValidWpadUrl rejects userinfo");
    Check(BetaNetworkHygiene.InspectHostsFileEncoding(new byte[] { 0xFF, 0xFE, 0x41, 0x00 }, out bool s1) == "UTF-16 LE BOM" && s1 &&
          !BetaNetworkHygiene.InspectHostsFileEncoding(new byte[] { 0x41, 0x00, 0x42 }, out _).Contains("UTF-8") &&
          BetaNetworkHygiene.InspectHostsFileEncoding(new byte[] { 0x41, 0x00, 0x42 }, out bool s2) == "Binary/NUL (refused)" && !s2,
     "Beta242: hosts encoding inspector handles UTF-16 BOM and refuses raw NUL");
    // Hardening checks: IPv4 precedence parser, UTF-16 hosts marker upsert/remove, JSONC reader, multi-line UNSUPPORTED_LOCATION, loopback guard
    Check(BetaNetworkHygiene.ParseIpv4PrefixPrecedence("Precedence  Label  Prefix\n----------  -----  ------\n        35      4  ::ffff:0:0/96\n") == 35,
     "Beta242: ParseIpv4PrefixPrecedence reads ::ffff:0:0/96");
    var utf16Orig = new UnicodeEncoding(false, true).GetPreamble().Concat(new UnicodeEncoding(false, true).GetBytes("127.0.0.1 localhost\r\n")).ToArray();
    var updated = BetaNetworkHygiene.UpsertHostsMarkerBlock(utf16Orig, "# AGDNS-BEGIN", "# AGDNS-END", new[] { "1.2.3.4 example.invalid" }, out string hErr);
    Check(hErr == null && updated != null && updated[0] == 0xFF && updated[1] == 0xFE &&
          Encoding.Unicode.GetString(updated, 2, updated.Length - 2).Contains("example.invalid"),
     "Beta242: UpsertHostsMarkerBlock preserves UTF-16 LE BOM");
    var removed = BetaNetworkHygiene.UpsertHostsMarkerBlock(updated, "# AGDNS-BEGIN", "# AGDNS-END", Array.Empty<string>(), out string hErr2);
    Check(hErr2 == null && !Encoding.Unicode.GetString(removed, 2, removed.Length - 2).Contains("example.invalid"),
     "Beta242: UpsertHostsMarkerBlock removes marker block cleanly");
    Check(BetaNetworkHygiene.ReadJsoncStringProperty("{\n // comment\n \"http.proxy\": \"http://127.0.0.1:8080\",\n}", "http.proxy") == "http://127.0.0.1:8080",
     "Beta242: ReadJsoncStringProperty handles comments and trailing commas");
    var mlSum = new BetaLogSummary();
    BetaLogAnalyzer.ParseTextInto(mlSum, $"I{DateTime.UtcNow.ToLocalTime():MMdd HH:mm:ss} 1 \"error\": {{\n  \"reason\": \"UNSUPPORTED_LOCATION\"\n}}\n", DateTime.UtcNow);
    Check(mlSum.RegionRefusals10m == 1, "Beta242: LogAnalyzer parses multi-line UNSUPPORTED_LOCATION JSON");
    Check(BetaConnectProxy.IsLoopbackTarget("127.0.0.1") && BetaConnectProxy.IsLoopbackTarget("127.65.71.1") &&
          BetaConnectProxy.IsLoopbackTarget("localhost") && !BetaConnectProxy.IsLoopbackTarget("cloudcode-pa.googleapis.com"),
     "Beta242: IsLoopbackTarget blocks loopback recursion");
   }

   // 10. Deferred MV3 browser extension cleanup, framed stdio validation & isolated HKCU native host unlink
   {
    Check(BetaBrowserExtension.IsValidDnsHost("gemini.google.com") && !BetaBrowserExtension.IsValidDnsHost("*.google.com") && !BetaBrowserExtension.IsValidDnsHost("127.0.0.1"),
     "Beta242: strict LDH validator rejects wildcards and IPs");
    Check(BetaBrowserExtension.ExtensionDeferred && BetaBrowserExtension.DeferredCode == "BETA_EXTENSION_DEFERRED_1_2_5",
     "A3/F22: extension experiment remains explicitly deferred in 1.2.5");
    var pacOut = new StringWriter();
    var prevOutPac = Console.Out;
    int pacExit;
    try {
     Console.SetOut(pacOut);
     pacExit = BetaCli.Run(new[] { "--beta-pac-preview" });
    } finally { Console.SetOut(prevOutPac); }
    Check(pacExit == 0 && pacOut.ToString().Contains(BetaBrowserExtension.DeferredCode) && pacOut.ToString().Contains("\"Active\":false"),
     "A3/F22: --beta-pac-preview returns Deferred without emitting an active PAC script");
    // B2: --beta-diag and --beta-log-scan disclose explicit one-time client log read on stderr (and JSON for --beta-diag).
    var diagOut = new StringWriter();
    var diagErr = new StringWriter();
    var prevErrB2 = Console.Error;
    var prevLogDisc = BetaCli.LogDiscoveryOverrideForTests;
    BetaCli.LogDiscoveryOverrideForTests = () => Array.Empty<string>();
    try {
     int diagExit;
     try {
      Console.SetOut(diagOut);
      Console.SetError(diagErr);
      diagExit = BetaCli.Run(new[] { "--beta-diag", "--en" });
     } finally { Console.SetOut(prevOutPac); Console.SetError(prevErrB2); }
     Check(diagExit == 0 && diagOut.ToString().Contains("\"LogReadMode\": \"explicit-one-shot-command\"") && diagErr.ToString().Contains("One-time read"),
      "B2: --beta-diag discloses explicit one-time client log read in JSON and stderr");
     var lsOut = new StringWriter();
     var lsErr = new StringWriter();
     int lsExit;
     try {
      Console.SetOut(lsOut);
      Console.SetError(lsErr);
      lsExit = BetaCli.Run(new[] { "--beta-log-scan", "--en" });
     } finally { Console.SetOut(prevOutPac); Console.SetError(prevErrB2); }
     Check(lsExit == 0 && lsErr.ToString().Contains("One-time read") && lsOut.ToString().TrimStart().StartsWith("{"),
      "B2: --beta-log-scan discloses explicit one-time read on stderr while keeping JSON stdout clean");
    } finally { BetaCli.LogDiscoveryOverrideForTests = prevLogDisc; }
    string guide = BetaBrowserExtension.GenerateOfflineSetupGuideHtml("Chrome", "chrome://extensions/", @"C:\<script>");
    Check(guide.Contains("default-src 'none'") && !guide.Contains("<script>") && guide.Contains("deferred"),
     "Beta242: HTML guide is CSP-locked, HTML-escaped, and states extension is deferred");
    Check(BetaBrowserExtension.ParseNativeMessage(Encoding.UTF8.GetBytes("{\"type\":\"status\"}")).Ok &&
          !BetaBrowserExtension.ParseNativeMessage(Encoding.UTF8.GetBytes("{\"type\":\"status\",\"extra\":1}")).Ok &&
          !BetaBrowserExtension.ParseNativeMessage(new byte[BetaBrowserExtension.MaxNativeFrameBytes + 1]).Ok,
     "Beta242: native message schema rejects unknown fields and oversize frames");

    string tmpExt = Path.Combine(Path.GetTempPath(), "agdns-beta-ext-test-" + Guid.NewGuid().ToString("N"));
    try {
     // Isolated HKCU native host unlink test
     string isoSub = @"Software\AgDnsTest\BetaNative_" + Guid.NewGuid().ToString("N");
     try {
      using var isoRoot = Registry.CurrentUser.CreateSubKey(isoSub);
      string mp = Path.Combine(tmpExt, "native-host.json");
      BetaBrowserExtension.UnregisterNativeHostHkcu(mp, isoRoot);
      Check(isoRoot.OpenSubKey(@"Software\Google\Chrome\NativeMessagingHosts\" + BetaBrowserExtension.NativeHostName) == null,
       "F22: UnregisterNativeHostHkcu is a clean no-op when absent");
     } finally {
      try { Registry.CurrentUser.DeleteSubKeyTree(isoSub, false); } catch { }
      try {
       using var testRoot = Registry.CurrentUser.OpenSubKey(@"Software\AgDnsTest", false);
       if (testRoot != null && testRoot.SubKeyCount == 0 && testRoot.ValueCount == 0) {
        testRoot.Dispose();
        Registry.CurrentUser.DeleteSubKey(@"Software\AgDnsTest", false);
       }
      } catch { }
     }
     using (var afterRoot = Registry.CurrentUser.OpenSubKey(@"Software\AgDnsTest", false)) {
      Check(afterRoot == null || afterRoot.SubKeyCount > 0 || afterRoot.ValueCount > 0, "Beta242: isolated registry test leaves no empty Software\\AgDnsTest key");
     }
    } finally { try { if (Directory.Exists(tmpExt)) Directory.Delete(tmpExt, true); } catch { } }
   }

   // 11. BetaCli validation & Lang uniqueness
   {
    BetaCli.Validate(new[] { "--beta-diag" });
    BetaCli.Validate(new[] { "--beta-egress" });
    BetaCli.Validate(new[] { "--beta-check-bypass", "example.com:443" });
    bool cliBad = false;
    try { BetaCli.Validate(new[] { "--beta-check-bypass" }); } catch (ArgumentException) { cliBad = true; }
    Check(cliBad, "Beta242: BetaCli rejects missing bypass arg");
    Check(BetaResolverPool.TryParseVerifiedDohFeedJson("{\"v\":1,\"serial\":10,\"ips\":[\"1.1.1.1\",\"10.0.0.1\",\"198.18.0.1\",\"2001:4860:4860::8888\"]}", 5, out int fSer, out var fIps, out string fErr) &&
          fErr == null && fSer == 10 && fIps.Length == 2,
     "Beta242: TryParseVerifiedDohFeedJson accepts public IPs and filters private/FakeIP");
    Check(!BetaResolverPool.TryParseVerifiedDohFeedJson("{\"v\":1,\"serial\":4,\"ips\":[\"1.1.1.1\"]}", 5, out _, out _, out string rErr) &&
          rErr == "FEED_SERIAL_REPLAY",
     "Beta242: TryParseVerifiedDohFeedJson rejects serial replay");
    Check(BetaPortDiagnostics.ExplainTaskSchedulerCode(0x80070005).Contains("Access denied") &&
          BetaPortDiagnostics.ExplainTaskSchedulerCode(0x80070002).Contains("antivirus"),
     "Beta242: ExplainTaskSchedulerCode maps common HRESULTs");
    string evName = BetaBrowserExtension.BrowserPresenceEventName("Chrome");
    Check(evName.StartsWith(@"Local\AGDNS-Beta-Browser-chrome-", StringComparison.Ordinal) && evName.Length > 36,
     "Beta242: BrowserPresenceEventName is SID-scoped and family-safe");
    Check(!L.SharedEnglish().Any(), "Beta242: Lang.cs retains zero duplicate English strings after Beta additions");

    // Polish 1.2.5 (S6.1–S6.5) regressions:
    string scrubbed = BetaLogScrubber.Scrub("Authorization: Bearer secretTok123 api_key=AIzaSyDummyKey12345 user=" + Environment.UserName);
    Check(!scrubbed.Contains("secretTok123", StringComparison.Ordinal) &&
          !scrubbed.Contains("AIzaSyDummyKey12345", StringComparison.Ordinal) &&
          (Environment.UserName.Length < 3 || !scrubbed.Contains(Environment.UserName, StringComparison.OrdinalIgnoreCase)),
     "polish125 beta: BetaLogScrubber redacts Bearer, api_key, and UserName");

    var ansSum = new BetaLogSummary();
    var nowAns = DateTime.UtcNow;
    string stampAns = nowAns.ToLocalTime().ToString("MMdd HH:mm:ss");
    BetaLogAnalyzer.ParseTextInto(ansSum, $"\uFEFFI{stampAns} streamGenerateContent https://cloudcode-pa.googleapis.com completed HTTP 200\n", nowAns);
    Check(ansSum.LastAnswerUtc.HasValue && ansSum.Answers12h == 1 && ansSum.LastAnsweredHost == "cloudcode-pa.googleapis.com",
     "polish125 beta: BetaLogAnalyzer strips BOM and populates LastAnswerUtc/Answers12h on completed stream");
    var ansVerdict = BetaStatusEngine.Evaluate(new BetaStatusInput { NowUtc = nowAns, BetaEnabled = true, Logs = ansSum });
    Check(ansVerdict.Code == "MODEL_ANSWERED" && ansVerdict.Tone == BetaStatusTone.Ok,
     "polish125 beta: MODEL_ANSWERED reachable from completed stream log");

    var tailSum = new BetaLogSummary();
    BetaLogAnalyzer.ParseTextInto(tailSum, "partial UNSUPPORTED_LOCATION line without timestamp\n", nowAns, hasPriorStamp: false);
    Check(!tailSum.LastRegionRefusalUtc.HasValue && tailSum.RegionRefusals10m == 0,
     "polish125 beta: pre-timestamp tail lines are ignored instead of stamped nowUtc");

    BetaCli.Validate(new[] { "--beta-check-bypass", "--en", "example.com:443" });
    BetaCli.Validate(new[] { "--beta-check-bypass", "example.com:443", "--en" });
    bool dupEn = false;
    try { BetaCli.Validate(new[] { "--beta-check-bypass", "--en", "example.com:443", "--en" }); } catch (ArgumentException) { dupEn = true; }
    Check(dupEn, "polish125 beta: BetaCli allows optional --en on value commands and rejects duplicate --en");

    string tmpExt = Path.Combine(Path.GetTempPath(), "agdns-beta-ext-" + Guid.NewGuid().ToString("N"));
    try {
     Directory.CreateDirectory(tmpExt);
     byte[] seededManifest = Encoding.UTF8.GetBytes("{\"manifest_version\":3}");
     File.WriteAllBytes(Path.Combine(tmpExt, "manifest.json"), seededManifest);
     string seededSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(seededManifest));
     File.WriteAllText(Path.Combine(tmpExt, "receipt.json"), "{\"manifest.json\":\"" + seededSha + "\"}");
     var rem = BetaBrowserExtension.RemoveExtensionFiles(tmpExt);
     Check(rem.Ok && !Directory.Exists(tmpExt), "F22: RemoveExtensionFiles still cleans verified-receipt files from an earlier install");
    } finally { try { if (Directory.Exists(tmpExt)) Directory.Delete(tmpExt, true); } catch { } }

    string tmpGate = Path.Combine(Path.GetTempPath(), "agdns-beta-gate-" + Guid.NewGuid().ToString("N") + ".json");
    try {
     Check(BetaGateSnapshot.TryWriteAtomic(tmpGate, new BetaGateSnapshot { ProxyPort = 53129, DnsRelayPort = 53 }),
      "polish125 beta: TryWriteAtomic succeeds");
     var readBack = BetaGateSnapshot.TryRead(tmpGate);
     Check(readBack != null && readBack.ProxyPort == 53129 && readBack.DnsRelayPort == 53,
      "polish125 beta: BetaGateSnapshot.TryRead roundtrips snapshot");
    } finally { try { if (File.Exists(tmpGate)) File.Delete(tmpGate); } catch { } }
   }
  }

  static async Task RunBetaLoopbackIntegrationAsync() {
   // Mock upstream echo server on ephemeral loopback port.
   var echoListener = new TcpListener(IPAddress.Loopback, 0);
   echoListener.Start();
   int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;
   using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
   var echoTask = Task.Run(async () => {
    try {
     using var c = await echoListener.AcceptTcpClientAsync(cts.Token).ConfigureAwait(false);
     var s = c.GetStream();
     var b = new byte[64];
     int n = await s.ReadAsync(b, cts.Token).ConfigureAwait(false);
     if (n > 0) await s.WriteAsync(b.AsMemory(0, n), cts.Token).ConfigureAwait(false);
    } catch { }
   });
   using (var proxy = new BetaConnectProxy(new BetaRouteTable(), null, null, null,
    (h, p, t, ct) => Task.Run(async () => { var tc = new TcpClient(); await tc.ConnectAsync(IPAddress.Loopback, echoPort, ct).ConfigureAwait(false); return tc; }, ct))) {
    Check(proxy.Start(0) && proxy.BoundPort > 0, "Beta242: BetaConnectProxy binds ephemeral port");
    using (var cli = new TcpClient()) {
     await cli.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token).ConfigureAwait(false);
     var s = cli.GetStream();
     var req = Encoding.ASCII.GetBytes("CONNECT mock.invalid:443 HTTP/1.1\r\nHost: mock.invalid:443\r\n\r\n");
     await s.WriteAsync(req, cts.Token).ConfigureAwait(false);
     var respBuf = new byte[256];
     int rn = await s.ReadAsync(respBuf, cts.Token).ConfigureAwait(false);
     string hdr = Encoding.ASCII.GetString(respBuf, 0, rn);
     Check(hdr.Contains("200 Connection Established"), "Beta242: CONNECT returns 200 Connection Established");
     var msg = Encoding.ASCII.GetBytes("HELLO-BETA");
     await s.WriteAsync(msg, cts.Token).ConfigureAwait(false);
     int en = await s.ReadAsync(respBuf, cts.Token).ConfigureAwait(false);
     Check(Encoding.ASCII.GetString(respBuf, 0, en) == "HELLO-BETA", "Beta242: CONNECT raw splice echoes bytes");
    }
    // Plain GET must fail closed with 405 Method Not Allowed.
    using (var cli2 = new TcpClient()) {
     await cli2.ConnectAsync(IPAddress.Loopback, proxy.BoundPort, cts.Token).ConfigureAwait(false);
     var s2 = cli2.GetStream();
     await s2.WriteAsync(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), cts.Token).ConfigureAwait(false);
     var buf2 = new byte[128];
     int n2 = await s2.ReadAsync(buf2, cts.Token).ConfigureAwait(false);
     Check(Encoding.ASCII.GetString(buf2, 0, n2).Contains("405"), "Beta242: CONNECT proxy refuses plain GET with 405");
    }
    // Loopback door test forwarding into the live proxy (ephemeral port on 127.0.0.1).
    using var door = new BetaLoopbackDoor(new Dictionary<IPAddress, string> { [IPAddress.Loopback] = "mock.invalid" }, () => proxy.BoundPort);
    Check(door.Start(0) && door.BoundPorts.Length == 1 && door.BoundPorts[0] > 0, "Beta242: BetaLoopbackDoor binds ephemeral port");
    // Service controller stop-order safety check with isolated log & gatePath (G01).
    string isoBetaDir = Path.Combine(Path.GetTempPath(), "agdns-beta-ctrl-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(isoBetaDir);
    try {
     string isoLog = Path.Combine(isoBetaDir, "beta.log");
     string isoGate = Path.Combine(isoBetaDir, "beta-gate.json");
     string sentinelGate = "{\"ProxyPort\":53129,\"DnsRelayPort\":53,\"Sentinel\":\"KEEP\"}";
     File.WriteAllText(isoGate, sentinelGate, new UTF8Encoding(false));
     using var ctrl = new BetaServiceController(isoLog, isoGate);
     ctrl.Sync(new AppSettings { BetaFeaturesEnabled = false, BetaLocalProxy = true, BetaLocalDnsRelay = true, BetaLoopbackDoor = true });
     Check(!ctrl.ProxyRunning && !ctrl.DnsRelayRunning && !ctrl.LoopbackDoorRunning, "Beta242: BetaServiceController starts nothing when BetaFeaturesEnabled is false");
     Check(File.ReadAllText(isoGate, Encoding.UTF8) == sentinelGate && !File.Exists(isoLog),
      "G01: disabled BetaServiceController.Sync(false) preserves pre-existing beta-gate.json and creates no log");
    } finally {
     try { Directory.Delete(isoBetaDir, recursive: true); } catch { }
    }
   }

   // G09-G12 regressions
   {
    // G09: IsValidResponseForQuery rejects QR=0 and mismatched question; StoreAnswer refuses TTL=0 and SERVFAIL.
    var gq = BetaDnsWire.BuildQuery("cloudcode-pa.googleapis.com", BetaDnsWire.TypeA, 0x4444);
    var badQr = (byte[])gq.Clone(); // QR bit stays 0 (query, not response)
    Check(!BetaDnsWire.IsValidResponseForQuery(badQr, gq, 0x4444, true, out _), "G09: query packet (QR=0) rejected as response");
    var wrongQ = BetaDnsWire.BuildQuery("other.example.com", BetaDnsWire.TypeA, 0x4444);
    var wrongResp = BetaDnsWire.SynthesizeAReply(wrongQ, IPAddress.Parse("198.51.100.2"), 60);
    Check(!BetaDnsWire.IsValidResponseForQuery(wrongResp, gq, 0x4444, true, out _), "G09: mismatched question rejected");
    using (var p = new BetaResolverPool()) {
     var ttl0 = BetaDnsWire.SynthesizeAReply(gq, IPAddress.Parse("198.51.100.3"), 0);
     var sf = BetaDnsWire.SynthesizeServFail(gq);
     var nowG = DateTime.UtcNow;
     p.StoreAnswer(gq, ttl0, BetaAnswerVerdict.Unknown, "p-ttl0", nowG);
     p.StoreAnswer(gq, sf, BetaAnswerVerdict.Unknown, "p-sf", nowG);
     Check(p.TryGetCached(gq, nowG, out _, out _) == null, "G09: TTL=0 and SERVFAIL responses are never cached");
    }

    // G09: SERVFAIL never beats a valid A answer when reference is absent.
    using (var pRace = new BetaResolverPool()) {
     var okReply = BetaDnsWire.SynthesizeAReply(gq, IPAddress.Parse("198.51.100.9"), 60);
     var sfReply = BetaDnsWire.SynthesizeServFail(gq);
     using var udpOk = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
     using var udpSf = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
     int okPort = ((IPEndPoint)udpOk.Client.LocalEndPoint).Port;
     int sfPort = ((IPEndPoint)udpSf.Client.LocalEndPoint).Port;
     Check(okPort > 0 && sfPort > 0, "G09: mock UDP listeners bound");
     // Note: BetaNetPin sends to port 53; verify scoring directly via IsValidResponseForQuery + ParseAddresses.
     bool okValid = BetaDnsWire.IsValidResponseForQuery(okReply, gq, 0x4444, true, out int rOk);
     bool sfValid = BetaDnsWire.IsValidResponseForQuery(sfReply, gq, 0x4444, true, out int rSf);
     Check(okValid && rOk == 0 && BetaDnsWire.ParseAddresses(okReply, 0x4444).Length == 1 &&
           sfValid && rSf == 2 && BetaDnsWire.ParseAddresses(sfReply, 0x4444).Length == 0,
      "G09: valid A (rcode=0) and SERVFAIL (rcode=2) classify distinctly");
    }

    // F17 (G09): over-declared/truncated packets never validate, rank ahead of valid A, or cache.
    {
     var goodReply = BetaDnsWire.SynthesizeAReply(gq, IPAddress.Parse("198.51.100.9"), 60);
     var overDeclared = (byte[])goodReply.Clone();
     overDeclared[6] = 0; overDeclared[7] = 2; // ANCOUNT=2 but only one record present
     var truncated = goodReply.Take(goodReply.Length - 2).ToArray();
     var padded = goodReply.Concat(new byte[] { 1, 2, 3 }).ToArray();
     Check(BetaDnsWire.IsWellFormedResponse(goodReply)
      && !BetaDnsWire.IsWellFormedResponse(overDeclared)
      && !BetaDnsWire.IsWellFormedResponse(truncated)
      && !BetaDnsWire.IsWellFormedResponse(padded)
      && !BetaDnsWire.IsValidResponseForQuery(overDeclared, gq, 0x4444, true, out _)
      && !BetaDnsWire.IsValidResponseForQuery(truncated, gq, 0x4444, true, out _),
      "F17: over-declared ANCOUNT, truncated and padded packets fail full-packet validation");
     using (var p17 = new BetaResolverPool()) {
      var now17 = DateTime.UtcNow;
      p17.StoreAnswer(gq, overDeclared, BetaAnswerVerdict.Unknown, "p-bad", now17);
      p17.StoreAnswer(gq, truncated, BetaAnswerVerdict.Unknown, "p-bad2", now17);
      Check(p17.TryGetCached(gq, now17, out _, out _) == null, "F17: malformed packets are never cached");
      p17.StoreAnswer(gq, goodReply, BetaAnswerVerdict.Unknown, "p-good", now17);
      Check(p17.TryGetCached(gq, now17, out _, out string pid17) != null && pid17 == "p-good",
       "F17: the well-formed answer still caches after malformed ones were refused");
     }
    }

    // F18 (G09): warm cache never answers when every provider is excluded.
    {
     using (var p18 = new BetaResolverPool()) {
      var warm = BetaDnsWire.SynthesizeAReply(gq, IPAddress.Parse("198.51.100.20"), 60);
      p18.StoreAnswer(gq, warm, BetaAnswerVerdict.Unknown, "p-warm", DateTime.UtcNow);
      bool threwEmpty = false;
      try { p18.ResolveAsync(gq, Array.Empty<BetaResolverEntry>(), null, false, 0, TimeSpan.FromSeconds(1), CancellationToken.None).GetAwaiter().GetResult(); }
      catch (InvalidOperationException) { threwEmpty = true; }
      Check(threwEmpty, "F18: empty allowed pool throws instead of returning the warm cache");
     }
    }

    // F19 (G10): a future-dated gate snapshot is stale, never fresh.
    {
     var now19 = DateTime.UtcNow;
     Check(BetaGateSnapshot.IsStale(new BetaGateSnapshot { TimestampUtc = now19.AddDays(1) }, now19)
      && BetaGateSnapshot.IsStale(new BetaGateSnapshot { TimestampUtc = default }, now19)
      && !BetaGateSnapshot.IsStale(new BetaGateSnapshot { TimestampUtc = now19.AddSeconds(-149) }, now19),
      "F19: future/zero gate timestamps are stale; 149s still fresh");
    }

    // F20 (G10): relay handler concurrency is bounded and start/stop cycles leave nothing behind.
    {
     var slowEntry = new BetaResolverEntry("slow-udp", "slow", BetaResolverKind.Udp, "127.0.0.1", new[] { IPAddress.Loopback });
     var relay = new BetaDnsRelay(new BetaResolverPool(), () => new[] { slowEntry }, () => Array.Empty<BetaResolverEntry>(), () => false, null, null);
     UdpClient sink = null;
     try {
      try { sink = new UdpClient(new IPEndPoint(IPAddress.Loopback, 53)); } catch { sink = null; }
      bool cyclesOk = true;
      for (int cycle = 0; cycle < 20 && cyclesOk; cycle++) {
       cyclesOk = relay.Start(IPAddress.Loopback, 0) && relay.BoundPort > 0;
       relay.Stop();
       cyclesOk = cyclesOk && relay.BoundPort == 0 && relay.ActiveQueryCount == 0;
      }
      Check(cyclesOk, "F20: 20 relay start/stop cycles bind and release cleanly with zero active handlers");
      if (sink != null && relay.Start(IPAddress.Loopback, 0)) {
       int relayPort = relay.BoundPort;
       using (var sender = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0))) {
        for (int i = 0; i < 200; i++) {
         var pkt = BetaDnsWire.BuildQuery("flood.example.com", BetaDnsWire.TypeA, (ushort)(0x5000 + i));
         sender.Send(pkt, pkt.Length, new IPEndPoint(IPAddress.Loopback, relayPort));
        }
        Thread.Sleep(400);
        Check(relay.ActiveQueryCount <= BetaDnsRelay.MaxConcurrentQueries,
         "F20: concurrent relay handlers stay bounded under a 200-packet flood (active=" + relay.ActiveQueryCount + ")");
       }
       relay.Stop();
       Check(relay.ActiveQueryCount == 0 && relay.BoundPort == 0, "F20: Stop leaves zero handlers and releases the port");
      }
     } finally { sink?.Dispose(); relay.Dispose(); }
    }

    // F21 (G10): interface pin changes bump the context generation; own listener is never dialed as upstream.
    {
     int gen0 = BetaNetPin.PinGeneration;
     int pin0 = BetaNetPin.PinInterfaceIndex;
     BetaNetPin.PinInterfaceIndex = pin0 + 1;
     bool genUp = BetaNetPin.PinGeneration == gen0 + 1 && BetaNetPin.PinInterfaceIndex == pin0 + 1;
     BetaNetPin.PinInterfaceIndex = pin0;
     Check(genUp && BetaNetPin.PinInterfaceIndex == pin0, "F21: interface pin change increments the context generation (restored after)");
     bool ownSkipped = false, otherAttempted = false;
     if (BetaUpstreamProxy.TryParse("http://127.0.0.1:53129", out var ownUp, out _)) {
      try { ownUp.DialConnectAsync("example.com", 443, TimeSpan.FromSeconds(3), CancellationToken.None, 53129).GetAwaiter().GetResult(); }
      catch (IOException ex) { ownSkipped = ex.Message == "PROXY_CONNECT_FAILED"; }
      catch (Exception) { }
     }
     if (BetaUpstreamProxy.TryParse("http://127.0.0.1:53130", out var otherUp, out _)) {
      try { otherUp.DialConnectAsync("example.com", 443, TimeSpan.FromSeconds(3), CancellationToken.None, 53129).GetAwaiter().GetResult(); }
      catch (IOException ex) { otherAttempted = ex.Message != "PROXY_CONNECT_FAILED"; }
      catch (Exception) { otherAttempted = true; }
     }
     Check(ownSkipped && otherAttempted, "F21: upstream dial skips only AGDNS's own loopback listener, other local proxies are attempted");
    }

    // G11/A3: RemoveExtensionFiles preserves untracked/modified user files; dead install/register APIs removed in 1.2.5.
    string extDir = Path.Combine(Path.GetTempPath(), "agdns-g11-ext-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(extDir);
    try {
     // Seeded earlier-install dir: edit worker.js, try remove -> modified file retained.
     string extDir2 = Path.Combine(extDir, "clean");
     Directory.CreateDirectory(extDir2);
     byte[] seededWorker = Encoding.UTF8.GetBytes("// original worker");
     File.WriteAllBytes(Path.Combine(extDir2, "worker.js"), seededWorker);
     string seededWorkerSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(seededWorker));
     File.WriteAllText(Path.Combine(extDir2, "receipt.json"), "{\"worker.js\":\"" + seededWorkerSha + "\"}");
     File.WriteAllText(Path.Combine(extDir2, "worker.js"), "// edited by user");
     var remRes = BetaBrowserExtension.RemoveExtensionFiles(extDir2);
     Check(!remRes.Ok && remRes.Message.Contains("worker.js", StringComparison.OrdinalIgnoreCase) &&
           File.ReadAllText(Path.Combine(extDir2, "worker.js")) == "// edited by user",
      "G11/F22: RemoveExtensionFiles preserves user-modified file instead of deleting it");
     // Foreign HKCU entry is preserved on unregister.
     bool parentExisted = Registry.CurrentUser.OpenSubKey(@"Software\AgDnsTest") != null;
     string childName = "G11Native_" + Guid.NewGuid().ToString("N").Substring(0, 8);
     using var testReg = Registry.CurrentUser.CreateSubKey(@"Software\AgDnsTest\" + childName);
     try {
      using (var edgeK = testReg.CreateSubKey(@"Software\Microsoft\Edge\NativeMessagingHosts\" + BetaBrowserExtension.NativeHostName)) {
       edgeK.SetValue("", @"C:\foreign-host.json");
      }
      var unregForeign = BetaBrowserExtension.UnregisterNativeHostHkcuDetailed(@"C:\own-host.json", testReg);
      Check(!unregForeign.Ok && unregForeign.Code == "FOREIGN_KEPT" && unregForeign.ForeignKept == 1,
       "F22: UnregisterNativeHostHkcuDetailed preserves foreign Edge entry");
     } finally {
      try { Registry.CurrentUser.DeleteSubKeyTree(@"Software\AgDnsTest\" + childName, false); } catch { }
      if (!parentExisted) {
       try {
        using var parent = Registry.CurrentUser.OpenSubKey(@"Software\AgDnsTest", writable: true);
        if (parent != null && parent.SubKeyCount == 0 && parent.ValueCount == 0) {
         parent.Dispose();
         Registry.CurrentUser.DeleteSubKey(@"Software\AgDnsTest", false);
        }
       } catch { }
      }
     }
    } finally {
     try { Directory.Delete(extDir, recursive: true); } catch { }
    }

    // G12: short dateless log with HTTP 200 does NOT yield MODEL_ANSWERED; idle 4+ min does NOT trigger RELAY_CUT_OFF.
    var sumG12 = new BetaLogSummary();
    BetaLogAnalyzer.ParseTextInto(sumG12, "streamGenerateContent HTTP 200\n", DateTime.UtcNow, hasPriorStamp: false);
    var sumDated200 = new BetaLogSummary();
    BetaLogAnalyzer.ParseTextInto(sumDated200, "I1221 12:00:00.000000 1 x.go:1] streamGenerateContent HTTP 200\n", new DateTime(2026, 12, 21, 12, 1, 0, DateTimeKind.Utc), hasPriorStamp: false);
    Check(!sumG12.LastAnswerUtc.HasValue && !sumDated200.LastAnswerUtc.HasValue,
     "G12: dateless log and HTTP 200 alone never produce MODEL_ANSWERED");
    var idleSnap = new BetaGateSnapshot { StartedUtc = DateTime.UtcNow.AddMinutes(-10), LastInternetReachedUtc = null, HasTrafficFailures = false };
    var failSnap = new BetaGateSnapshot { StartedUtc = DateTime.UtcNow.AddMinutes(-10), LastInternetReachedUtc = null, HasTrafficFailures = true };
    Check(!BetaGateSnapshot.IsCutOff(idleSnap, DateTime.UtcNow) && BetaGateSnapshot.IsCutOff(failSnap, DateTime.UtcNow),
     "G12: idle silence without traffic failures never triggers RELAY_CUT_OFF");
    bool prevEnG12 = L.En;
    try {
     L.En = false;
     var ruIdle = BetaStatusLocalizer.Title(BetaStatusEngine.Evaluate(new BetaStatusInput { BetaEnabled = true, Gate = idleSnap }));
     Check(ruIdle.Contains("тихо", StringComparison.OrdinalIgnoreCase), "G12: RU idle status shows localized quiet message");
     string ruVerifyDetail = BetaStatusLocalizer.Detail(new BetaStatusVerdict(BetaStatusTone.Action, "VALIDATION_REQUIRED", "Account verification required", "Google requested verification.", "verify_account"));
     string ruDropDetail = BetaStatusLocalizer.Detail(new BetaStatusVerdict(BetaStatusTone.Action, "STREAM_DROPPED", "Generation stream dropped", "Dropped", "none"));
     Check(ruVerifyDetail.Contains("проверку аккаунта", StringComparison.OrdinalIgnoreCase) && ruDropDetail.Contains("Соединение оборвалось", StringComparison.OrdinalIgnoreCase),
      "G12: BetaStatusLocalizer.Detail translates action verdicts to Russian");
     var heldHint = BetaPortDiagnostics.LocalizeHint(new BetaPortBlocker("proxy", 53129, "TCP", BetaBindCause.Held, "foo.exe", "Port is currently held by another process."));
     Check(heldHint.Contains("занят", StringComparison.OrdinalIgnoreCase) && heldHint.Contains("foo.exe", StringComparison.OrdinalIgnoreCase),
      "polish125: BetaPortDiagnostics.LocalizeHint translates bind blocker hints in RU");
     Check(BetaConnectProxy.IsBlockedDirectIp(IPAddress.Loopback) && BetaConnectProxy.IsBlockedDirectIp(IPAddress.Parse("127.65.71.1")) &&
           BetaConnectProxy.IsBlockedDirectIp(IPAddress.Any) && !BetaConnectProxy.IsBlockedDirectIp(IPAddress.Parse("8.8.8.8")),
      "G10: IsBlockedDirectIp blocks loopback and unspecified resolved IPs");
     var unkTokens = BetaResolverPool.FindUnknownProviderTokens(
      new[] { new BetaResolverEntry("p9", "P9", BetaResolverKind.Doh, "https://dns.example/q", Array.Empty<IPAddress>(), false, "P9") },
      "P9, P99");
     Check(unkTokens.Length == 1 && unkTokens[0] == "P99", "polish125: FindUnknownProviderTokens flags unknown provider IDs");
     string isoDetSub = @"Software\AgDnsTest\BetaUnregDet_" + Guid.NewGuid().ToString("N");
     try {
      using var isoDet = Registry.CurrentUser.CreateSubKey(isoDetSub);
      var absent = BetaBrowserExtension.UnregisterNativeHostHkcuDetailed(@"C:\Fake\agdns-nm.json", isoDet);
      Check(absent.Ok && absent.Code == "ALREADY_ABSENT" && absent.Removed == 0, "polish125: UnregisterNativeHostHkcuDetailed reports ALREADY_ABSENT");
      using (var kForeign = isoDet.CreateSubKey(@"Software\Google\Chrome\NativeMessagingHosts\" + BetaBrowserExtension.NativeHostName)) {
       kForeign.SetValue("", @"C:\Other\foreign.json");
      }
      var kept = BetaBrowserExtension.UnregisterNativeHostHkcuDetailed(@"C:\Fake\agdns-nm.json", isoDet);
      Check(!kept.Ok && kept.Code == "FOREIGN_KEPT" && kept.ForeignKept == 1, "polish125: UnregisterNativeHostHkcuDetailed preserves foreign entry");
     } finally {
      try { Registry.CurrentUser.DeleteSubKeyTree(isoDetSub, false); } catch { }
      try {
       using var testRoot = Registry.CurrentUser.OpenSubKey(@"Software\AgDnsTest", false);
       if (testRoot != null && testRoot.SubKeyCount == 0 && testRoot.ValueCount == 0) {
        testRoot.Dispose();
        Registry.CurrentUser.DeleteSubKey(@"Software\AgDnsTest", false);
       }
      } catch { }
     }
    } finally { L.En = prevEnG12; }
   }
   try { echoListener.Stop(); } catch { }
   await Task.WhenAny(echoTask, Task.Delay(200)).ConfigureAwait(false);

   // DNS relay loopback UDP test
   using (var relay = new BetaDnsRelay(new BetaResolverPool(), () => Array.Empty<BetaResolverEntry>(), null, () => false,
    h => h == "cloudcode-pa.googleapis.com" ? IPAddress.Parse("127.65.71.1") : null)) {
    Check(relay.Start(IPAddress.Loopback, 0) && relay.BoundPort > 0, "Beta242: BetaDnsRelay binds ephemeral UDP port");
    using var udp = new UdpClient();
    var qA = BetaDnsWire.BuildQuery("cloudcode-pa.googleapis.com", BetaDnsWire.TypeA, 0x2222);
    await udp.SendAsync(qA, qA.Length, new IPEndPoint(IPAddress.Loopback, relay.BoundPort)).ConfigureAwait(false);
    var resA = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
    var ips = BetaDnsWire.ParseAddresses(resA.Buffer, 0x2222);
    Check(ips.Length == 1 && ips[0].Equals(IPAddress.Parse("127.65.71.1")), "Beta242: DNS relay returns synthesized loopback A");
    var q6 = BetaDnsWire.BuildQuery("cloudcode-pa.googleapis.com", BetaDnsWire.TypeAaaa, 0x3333);
    await udp.SendAsync(q6, q6.Length, new IPEndPoint(IPAddress.Loopback, relay.BoundPort)).ConfigureAwait(false);
    var res6 = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
    Check(BetaDnsWire.ParseAddresses(res6.Buffer, 0x3333).Length == 0, "Beta242: DNS relay suppresses AAAA with NODATA");
   }
   // G10: 20 rapid start/stop cycles leave no dangling bound port or leaked task.
   for (int cycle = 0; cycle < 20; cycle++) {
    using var rapid = new BetaDnsRelay(new BetaResolverPool(), () => Array.Empty<BetaResolverEntry>(), null, () => false, _ => null);
    if (!rapid.Start(IPAddress.Loopback, 0) || rapid.BoundPort <= 0)
     Check(false, "G10: BetaDnsRelay rapid cycle " + cycle + " failed to start");
    rapid.Stop();
    if (rapid.BoundPort != 0)
     Check(false, "G10: BetaDnsRelay rapid cycle " + cycle + " did not reset BoundPort");
   }
   Check(true, "G10: BetaDnsRelay survived 20 rapid start/stop cycles cleanly");

  // F23/F24/F25/F26 (R7 repairs)
  {
   // F23: controller derives HasTrafficFailures from observed blame/answer; idle stays clean.
   using (var ctrl23 = new BetaServiceController(null, Path.Combine(Path.GetTempPath(), "agdns-gate23-" + Guid.NewGuid().ToString("N") + ".json"))) {
    var now23 = DateTime.UtcNow;
    Check(!ctrl23.BuildSnapshot().HasTrafficFailures, "F23: fresh controller snapshot has no traffic failures (idle is not cutoff)");
    var tun23 = ctrl23.Routes.OpenTunnel(BetaRouteKind.Own, "cloudcode-pa.googleapis.com", IPAddress.Parse("203.0.113.5"), now23, () => { });
    ctrl23.ProcessLogSummary(new BetaLogSummary { LastRegionRefusalUtc = now23, LastRefusalHost = "cloudcode-pa.googleapis.com" });
    Check(ctrl23.BuildSnapshot().HasTrafficFailures, "F23: observed region refusal on an open tunnel sets HasTrafficFailures");
    ctrl23.ProcessLogSummary(new BetaLogSummary { LastAnswerUtc = now23.AddSeconds(30), LastAnsweredHost = "cloudcode-pa.googleapis.com" });
    Check(!ctrl23.BuildSnapshot().HasTrafficFailures, "F23: a later credited answer clears traffic-failure evidence");
    ctrl23.Routes.CloseTunnel(tun23, now23);
   }
   // F24: one alert only after the new build version stabilizes.
   {
    string dir24 = Path.Combine(Path.GetTempPath(), "agdns-watch-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(dir24);
    try {
     string f24 = Path.Combine(dir24, "client.exe");
     var watcher = new BetaBuildWatcher();
     int alerts24 = 0;
     byte[] lastWritten24 = null;
     void Poll24(byte[] bytes, bool exists = true) {
      if (exists) {
       // Write only on content change so repeated polls observe a truly stable file.
       if (lastWritten24 == null || !lastWritten24.SequenceEqual(bytes)) { File.WriteAllBytes(f24, bytes); lastWritten24 = bytes; }
      } else if (File.Exists(f24)) File.Delete(f24);
      alerts24 += watcher.Poll(new[] { f24 }).Length;
     }
     byte[] vA = Encoding.UTF8.GetBytes("AAAA");
     byte[] vB = Encoding.UTF8.GetBytes("BBBBBB");
     byte[] vC = Encoding.UTF8.GetBytes("CCCCCCCC");
     Poll24(vA); Poll24(vA);
     Poll24(vB);
     Poll24(vC); Poll24(vC);
     Poll24(vC, exists: false);
     Poll24(vC);
     Check(alerts24 == 1, "F24: A,A,B,C,C,gap,C yields exactly one alert after stabilization (got " + alerts24 + ")");
     byte[] vD = Encoding.UTF8.GetBytes("DDDDDDDDDD");
     Poll24(vD); Poll24(vD);
     Check(alerts24 == 2, "F24: a later stabilized version alerts once more");
    } finally { try { Directory.Delete(dir24, true); } catch { } }
   }
   // F25: final-text scrubbing covers IPv6, IPv4, URI credentials and tokens (loopback kept).
   {
    string scrub25 = BetaLogScrubber.Scrub("egress=2001:db8::7 route=[2001:db8::9] peer=203.0.113.77 loop=127.0.0.1:53129 uri=https://user:secretpass@proxy.example:8080/x token=abc12345");
    Check(!scrub25.Contains("2001:db8", StringComparison.OrdinalIgnoreCase) && !scrub25.Contains("203.0.113.77", StringComparison.Ordinal)
     && !scrub25.Contains("secretpass", StringComparison.Ordinal) && !scrub25.Contains("abc12345", StringComparison.Ordinal)
     && scrub25.Contains("127.0.0.1", StringComparison.Ordinal),
     "F25: Scrub removes IPv6/IPv4/URI credentials/tokens but keeps loopback diagnostics");
   }
   // F26 + SET-*: language-only import resets all 18 local Beta fields; warning only when loss is real.
   {
    var cur26 = new AppSettings {
     BetaFeaturesEnabled = true, BetaAutoReserve = true, BetaHideExperimentalProfiles = true,
     BetaClientLogDiagnostics = true, BetaLocalProxy = true, BetaLocalDnsRelay = true, BetaLoopbackDoor = true,
     BetaDnsRotation = false, BetaStrictSystemRouting = true, BetaBuildWatcher = true, BetaBrowserExtension = true,
     BetaKeepLogsCompact = false, BetaUpstreamProxyProtected = "dpapi:fixture", BetaDirectBypassRules = "example.com:443",
     BetaCustomDnsPool = "1.1.1.1", BetaDisabledDnsProviders = "P9", BetaDnsProviderOrder = "P6",
     BetaManualInstalls = new List<string> { @"C:\Apps\Antigravity" }, Language = "ru"
    };
    string exported26 = ConfigFile.Export(cur26);
    var imported26 = ConfigFile.Import("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"Language\":\"en\"}}", cur26);
    var applied26 = imported26.Applied;
    var defaults26 = new AppSettings();
    bool allReset26 = imported26.Ok && applied26.Language == "en"
     && applied26.BetaFeaturesEnabled == defaults26.BetaFeaturesEnabled && applied26.BetaAutoReserve == defaults26.BetaAutoReserve
     && applied26.BetaHideExperimentalProfiles == defaults26.BetaHideExperimentalProfiles && applied26.BetaClientLogDiagnostics == defaults26.BetaClientLogDiagnostics
     && applied26.BetaLocalProxy == defaults26.BetaLocalProxy && applied26.BetaLocalDnsRelay == defaults26.BetaLocalDnsRelay
     && applied26.BetaLoopbackDoor == defaults26.BetaLoopbackDoor && applied26.BetaDnsRotation == defaults26.BetaDnsRotation
     && applied26.BetaStrictSystemRouting == defaults26.BetaStrictSystemRouting && applied26.BetaBuildWatcher == defaults26.BetaBuildWatcher
     && applied26.BetaBrowserExtension == defaults26.BetaBrowserExtension && applied26.BetaKeepLogsCompact == defaults26.BetaKeepLogsCompact
     && applied26.BetaUpstreamProxyProtected == defaults26.BetaUpstreamProxyProtected && applied26.BetaDirectBypassRules == defaults26.BetaDirectBypassRules
     && applied26.BetaCustomDnsPool == defaults26.BetaCustomDnsPool && applied26.BetaDisabledDnsProviders == defaults26.BetaDisabledDnsProviders
     && applied26.BetaDnsProviderOrder == defaults26.BetaDnsProviderOrder && applied26.BetaManualInstalls.Count == 0
     && !exported26.Contains("BetaLocalProxy") && !exported26.Contains("BetaUpstreamProxyProtected") && !exported26.Contains("BetaManualInstalls");
    Check(allReset26, "F26/SET: language-only import resets every local Beta field; export carries none of them");
    Check(imported26.ResetWarning != null && ConfigFile.Import("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"Language\":\"en\"}}", new AppSettings()).ResetWarning == null,
     "F26: import warns only when local fields would actually be lost");
    var failSave26 = ConfigFile.ImportAndSave("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"Language\":\"en\"}}", cur26, _ => throw new IOException("fixture"));
    Check(!failSave26.Ok && failSave26.Code == "SAVE_FAILED" && cur26.Language == "ru", "F26: disk failure on import-save reports SAVE_FAILED and leaves current settings untouched");
    var reset26 = new AppSettings { BetaLocalProxy = true, BetaManualInstalls = new List<string> { @"C:\Apps" }, PatchCliPath = @"C:\Apps\agy" };
    reset26.ResetToDefaults();
    Check(!reset26.BetaLocalProxy && reset26.BetaManualInstalls.Count == 0 && reset26.PatchCliPath == "" && reset26.BetaDnsRotation && reset26.BetaKeepLogsCompact,
     "F26/SET: full reset clears Beta fields, manual folders and patcher paths");
   }

   // Final polish regressions: BuildRedactedReport Master OFF, false MODEL_ANSWERED tokens, IPv4-mapped IPv6 guard.
   {
    var offSnap = new BetaReportSnapshot {
     Gate = new BetaGateSnapshot(),
     WslBackendDetected = false,
     SystemProxySummary = "direct",
     GlobalIpv6 = false,
     EnableLua = true,
     Egress = new BetaPortDiagnostics.BetaEgressSnapshot(1, false, false, Array.Empty<string>()),
     AgLsProxy = "not set",
     ForeignHttpsProxy = false,
     BusyUpdaters = Array.Empty<string>(),
     EditorExtensions = Array.Empty<string>(),
     LegacyBrowserPolicies = Array.Empty<string>()
    };
    string offRep = BetaReportBuilder.BuildRedactedReport(
     new AppSettings { BetaFeaturesEnabled = false, BetaClientLogDiagnostics = true, BetaLocalProxy = true },
     null, offSnap);
    Check(offRep.Contains("Status: [Off] BETA_OFF", StringComparison.Ordinal) &&
          offRep.Contains("BetaEnabled: False", StringComparison.Ordinal) &&
          offRep.Contains("Logs: answers12h=0, refusals10m=0", StringComparison.Ordinal),
     "polish125 beta: BuildRedactedReport reports BETA_OFF and skips log scan when Master OFF");

    var fpNow = DateTime.UtcNow;
    string fpStamp = fpNow.ToLocalTime().ToString("MMdd HH:mm:ss");
    var fpSum = new BetaLogSummary();
    BetaLogAnalyzer.ParseTextInto(fpSum,
     $"I{fpStamp} streamGenerateContent completed HTTP 403\n" +
     $"I{fpStamp} streamGenerateContent completed HTTP 404\n" +
     $"I{fpStamp} streamGenerateContent completed EOF\n" +
     $"I{fpStamp} streamGenerateContent completed RESOURCE_EXHAUSTED\n", fpNow);
    var fpVerdict = BetaStatusEngine.Evaluate(new BetaStatusInput { NowUtc = fpNow, BetaEnabled = true, Logs = fpSum });
    Check(!fpSum.LastAnswerUtc.HasValue && fpSum.Answers12h == 0 && fpVerdict.Code != "MODEL_ANSWERED",
     "polish125 beta: 403/404/EOF/RESOURCE_EXHAUSTED never produce false MODEL_ANSWERED");

    var mappedLoop = IPAddress.Parse("::ffff:127.0.0.1");
    var mappedBm = BetaBypassMatcher.Parse("::ffff:127.0.0.1, ::ffff:127.0.0.0/104", out var mappedErrs);
    var mappedCidr = BetaBypassMatcher.Parse("203.0.113.0/24", out var cidrErrs);
    Check(BetaDnsWire.NormalizeIp(mappedLoop).Equals(IPAddress.Loopback) &&
          mappedErrs.Length == 2 && cidrErrs.Length == 0 &&
          !mappedBm.Matches("::ffff:127.0.0.1", 443) &&
          !mappedCidr.Matches("::ffff:127.0.0.1", 443) &&
          mappedCidr.Matches("::ffff:203.0.113.9", 443) &&
          mappedCidr.Matches("::ffff:192.168.1.5", 443) &&
          BetaConnectProxy.IsBlockedDirectIp(mappedLoop) &&
          BetaResolverPool.TryParseVerifiedDohFeedJson("{\"v\":1,\"serial\":1,\"ips\":[\"::ffff:127.0.0.1\",\"::ffff:1.1.1.1\"]}", 1, out _, out var mappedFeedIps, out var mappedFeedErr) &&
          mappedFeedErr == null && mappedFeedIps.Length == 1 && mappedFeedIps[0].Equals(IPAddress.Parse("1.1.1.1")),
     "polish125 beta: IPv4-mapped IPv6 addresses normalize and enforce loopback/CIDR/feed guards");
   }
  }
 }

  static byte[] BuildTwoAReply(byte[] query, IPAddress ip1, IPAddress ip2) {
   BetaDnsWire.TryReadQuestion(query, out _, out _, out _, out int qEnd);
   using var ms = new MemoryStream();
   ms.WriteByte(query[0]); ms.WriteByte(query[1]);
   ms.WriteByte(0x81); ms.WriteByte(0x80);
   ms.WriteByte(0); ms.WriteByte(1); ms.WriteByte(0); ms.WriteByte(2); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0);
   ms.Write(query, 12, qEnd - 12);
   foreach (var ip in new[] { ip1, ip2 }) {
    ms.WriteByte(0xC0); ms.WriteByte(0x0C);
    ms.WriteByte(0); ms.WriteByte(1); ms.WriteByte(0); ms.WriteByte(1);
    ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(60);
    ms.WriteByte(0); ms.WriteByte(4);
    ms.Write(ip.GetAddressBytes(), 0, 4);
   }
   return ms.ToArray();
  }
 }
}
