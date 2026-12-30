using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 // Clean-room offline tests for all Beta features derived from the 2.42.0.1 audit.
 // Zero host DNS/NRPT/firewall mutations; all sockets bind ephemeral 127.0.0.1:0; native-host registry tests use an in-memory store only.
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

   // 7c. H01: unreadable saved proxy survives bypass-only save, replacement and explicit clear are distinct.
   {
    bool prevEnWs = L.En;
    try {
     foreach (bool en in new[] { false, true }) {
      L.En = en;
      string corrupt = "dpapi:AAAA-not-a-valid-protected-blob";
      string bypass = "203.0.113.0/24, example.org:443";
      var s = new AppSettings { BetaFeaturesEnabled = true, BetaUpstreamProxyProtected = corrupt, BetaDirectBypassRules = "old.example", NoSave = true };
      using (var bw = new BetaWorkspaceForm(s, null, null)) {
       bw.SuppressBackgroundProbeForTest = true;
       Check(bw.StoredProxyUnreadableForTest && bw.UpstreamFieldForTest == "" && bw.ProxyValidationForTest.Length > 0,
        $"H01 en={en}: unreadable blob is reported without exposing a secret");
       bw.SaveProxyAndBypassForTest("", bypass, null);
       Check(s.BetaUpstreamProxyProtected == corrupt && s.BetaDirectBypassRules == bypass && bw.StoredProxyUnreadableForTest && bw.UpstreamFieldForTest == "",
        $"H01 en={en}: bypass-only save preserves original unreadable bytes");
      }
      using (var bw = new BetaWorkspaceForm(s, null, null)) {
       bw.SuppressBackgroundProbeForTest = true;
       Check(bw.StoredProxyUnreadableForTest && bw.BypassFieldForTest == bypass,
        $"H01 en={en}: reopening keeps the unreadable-secret state and saved bypass");
       bw.SaveProxyAndBypassForTest("http://user:pass@proxy.example:8080", bypass, _ => null);
       Check(s.BetaUpstreamProxyProtected == corrupt && s.BetaDirectBypassRules == bypass,
        $"H01 en={en}: Protect returning empty does not erase stored bytes");
       bw.SaveProxyAndBypassForTest("http://user:pass@proxy.example:8080", bypass, _ => throw new InvalidOperationException("SYNTHETIC_PROTECT_FAILURE"));
       Check(s.BetaUpstreamProxyProtected == corrupt && s.BetaDirectBypassRules == bypass && bw.StoredProxyUnreadableForTest,
        $"H01 en={en}: Protect exception does not erase stored bytes");
       bw.SaveProxyAndBypassForTest("http://user:pass@proxy.example:8080", bypass, null);
       Check(s.BetaUpstreamProxyProtected.StartsWith("dpapi:", StringComparison.Ordinal) && s.BetaUpstreamProxyProtected != corrupt &&
             BetaUpstreamProxy.Unprotect(s.BetaUpstreamProxyProtected) == "http://user:pass@proxy.example:8080" &&
             bw.UpstreamFieldForTest == "http://***:***@proxy.example:8080" && !bw.StoredProxyUnreadableForTest,
        $"H01 en={en}: new valid value replaces unreadable bytes and masks the display");
      }
      using (var bw = new BetaWorkspaceForm(s, null, null)) {
       bw.SuppressBackgroundProbeForTest = true;
       string replaced = s.BetaUpstreamProxyProtected;
       Check(!bw.StoredProxyUnreadableForTest && bw.UpstreamFieldForTest == "http://***:***@proxy.example:8080",
        $"H01 en={en}: reopened form reads the replacement value");
       bw.SaveProxyAndBypassForTest("", bypass, null);
       Check(s.BetaUpstreamProxyProtected == replaced && bw.UpstreamFieldForTest == "http://***:***@proxy.example:8080",
        $"H01 en={en}: empty Save does not clear an existing readable proxy");
       bw.ClearUpstreamForTest();
       Check(s.BetaUpstreamProxyProtected == "" && bw.UpstreamFieldForTest == "" && !bw.StoredProxyUnreadableForTest,
        $"H01 en={en}: explicit Clear removes the saved proxy");
      }
      using (var bw = new BetaWorkspaceForm(s, null, null)) {
       Check(s.BetaUpstreamProxyProtected == "" && bw.UpstreamFieldForTest == "" && !bw.StoredProxyUnreadableForTest,
        $"H01 en={en}: reopened form stays cleared");
      }
     }
    } finally { L.En = prevEnWs; }
   }

   // 7d. H04: report viewing/export is bound to the completed refresh generation.
   {
    bool prevEnWs = L.En;
    var prevClip = MainForm.ClipboardCopyOverride;
    string h04Dir = Path.Combine(Path.GetTempPath(), "agdns-h04-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(h04Dir);
    try {
     foreach (bool en in new[] { false, true }) {
      L.En = en;
      string sentinel = Path.Combine(h04Dir, "sentinel-" + (en ? "en" : "ru") + ".txt");
      File.WriteAllText(sentinel, "SENTINEL_FILE", new UTF8Encoding(false));
      int pickerCalls = 0, clipCalls = 0;
      string clipText = null;
      MainForm.ClipboardCopyOverride = text => { clipCalls++; clipText = text; return true; };
      var pending = new List<TaskCompletionSource<string>>();
      var s = new AppSettings { BetaFeaturesEnabled = true, NoSave = true };
      using var bw = new BetaWorkspaceForm(s, null, null);
      bw.SuppressBackgroundProbeForTest = true;
      bw.ReportSavePathPickerForTest = () => { pickerCalls++; return sentinel; };
      bw.ReportProducerForTest = gen => {
       var tcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
       lock (pending) pending.Add(tcs);
       return tcs.Task;
      };
      void Pump(Func<bool> cond, string label) {
       DateTime until = DateTime.UtcNow.AddSeconds(5);
       while (!cond() && DateTime.UtcNow < until) { System.Windows.Forms.Application.DoEvents(); Thread.Sleep(5); }
       System.Windows.Forms.Application.DoEvents();
       Check(cond(), "H04 pump en=" + en + ": " + label);
      }
      TaskCompletionSource<string> PendingAt(int index) { lock (pending) return pending.Count > index ? pending[index] : null; }
      int PendingCount() { lock (pending) return pending.Count; }
      bw.StartPosition = System.Windows.Forms.FormStartPosition.Manual;
      bw.Location = new System.Drawing.Point(-3000, -3000);
      bw.Show();
      System.Windows.Forms.Application.DoEvents();
      Pump(() => PendingCount() >= 1, "initial report refresh started");
      var readA = PendingAt(0);
      Check(!bw.ReportReadyForTest && !bw.ReportButtonsEnabledForTest && bw.ReportViewForTest == "",
       "H04 en=" + en + ": report is collecting, not exportable, before first completion");
      readA.SetResult("REPORT_A");
      Pump(() => bw.ReportReadyForTest, "A completion applied");
      Check(bw.ReportViewForTest.Contains("REPORT_A") && bw.ReportButtonsEnabledForTest,
       "H04 en=" + en + ": A is visible and exportable only after its generation completes");
      clipCalls = 0; clipText = null;
      bw.CopyReportForTest();
      Check(clipCalls == 1 && clipText != null && clipText.Contains("REPORT_A"),
       "H04 en=" + en + ": copy handler exports the current generation text");

      bw.RefreshForTest();
      Pump(() => PendingCount() >= 2, "second refresh started");
      var readError = PendingAt(1);
      Check(!bw.ReportReadyForTest && !bw.ReportButtonsEnabledForTest && bw.ReportViewForTest == "",
       "H04 en=" + en + ": in-progress refresh withdraws previous report from view/export");
      clipCalls = 0; clipText = null; int pickerBefore = pickerCalls;
      bw.CopyReportForTest();
      bw.SaveReportForTest();
      Check(clipCalls == 0 && pickerCalls == pickerBefore && File.ReadAllText(sentinel, Encoding.UTF8) == "SENTINEL_FILE",
       "H04 en=" + en + ": handlers are inert while refresh is in progress (buffer/file unchanged)");

      readError.SetException(new InvalidOperationException("SYNTHETIC_REPORT_FAILURE"));
      Pump(() => bw.ReportStatusForTest.Contains(en ? "Report refresh failed" : "Не удалось обновить отчёт"), "error state shown");
      Check(!bw.ReportReadyForTest && !bw.ReportButtonsEnabledForTest && bw.ReportViewForTest == "",
       "H04 en=" + en + ": error state leaves report unavailable");
      clipCalls = 0; clipText = null; pickerBefore = pickerCalls;
      bw.CopyReportForTest();
      bw.SaveReportForTest();
      Check(clipCalls == 0 && pickerCalls == pickerBefore && File.ReadAllText(sentinel, Encoding.UTF8) == "SENTINEL_FILE",
       "H04 en=" + en + ": handlers are inert after refresh error (buffer/file unchanged)");

      bw.RefreshForTest();
      Pump(() => PendingCount() >= 3, "B refresh started");
      PendingAt(2).SetResult("REPORT_B");
      Pump(() => bw.ReportReadyForTest && bw.ReportViewForTest.Contains("REPORT_B"), "B completion applied");
      Check(bw.ReportButtonsEnabledForTest, "H04 en=" + en + ": B restores export after success");
      clipCalls = 0; clipText = null;
      bw.CopyReportForTest();
      Check(clipCalls == 1 && clipText != null && clipText.Contains("REPORT_B"),
       "H04 en=" + en + ": copy exports B, not the failed/old report");

      // Late A from an older generation must never replace a newer B.
      bw.RefreshForTest();
      Pump(() => PendingCount() >= 4, "late A refresh started");
      var lateA = PendingAt(3);
      bw.RefreshForTest();
      Pump(() => PendingCount() >= 5, "newer B refresh started");
      PendingAt(4).SetResult("REPORT_B_NEW");
      Pump(() => bw.ReportReadyForTest && bw.ReportViewForTest.Contains("REPORT_B_NEW"), "newer B applied");
      lateA.SetResult("REPORT_LATE_A");
      Thread.Sleep(80);
      System.Windows.Forms.Application.DoEvents();
      Check(bw.ReportReadyForTest && bw.ReportViewForTest.Contains("REPORT_B_NEW") && !bw.ReportViewForTest.Contains("REPORT_LATE_A"),
       "H04 en=" + en + ": late A cannot replace newer B in view");
      clipCalls = 0; clipText = null;
      bw.CopyReportForTest();
      Check(clipText != null && clipText.Contains("REPORT_B_NEW") && !clipText.Contains("REPORT_LATE_A"),
       "H04 en=" + en + ": late A cannot replace newer B on export");
      bw.Close();
     }
    } finally {
     MainForm.ClipboardCopyOverride = prevClip;
     L.En = prevEnWs;
     try { Directory.Delete(h04Dir, recursive: true); } catch { }
    }
   }

   // 7e. H10: final redacted report and both export outputs contain no secrets, while version and diagnostic code remain.
   {
    string h10Dir = Path.Combine(Path.GetTempPath(), "agdns-h10-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(h10Dir);
    var prevClipH10 = MainForm.ClipboardCopyOverride;
    try {
     string h10Uri = "https://alice:FakePass42@bad.example.test:8443/api?token=QUERYSECRET42&x=paramsecret#frag";
     string h10Path = @"C:\Users\Alice Fake\AppData\Local\Antigravity\logs\client.log";
     string h10V4 = "203.0.113.88";
     string h10V6 = "2001:db8:dead:beef::77";
     string h10Hwid = "FAKE-HWID-0123456789ABCDEF";
     string h10Guid = "12345678-1234-5678-9abc-def012345678";
     string h10Foreign = "FOREIGN_LOG_SECRET_MARKER_9911";
     string h10Composite = h10Uri + " path=" + h10Path + " peer=" + h10V4 + " v6=" + h10V6 +
      " HWID=" + h10Hwid + " uuid=" + h10Guid + " foreign_log_marker=" + h10Foreign +
      " Authorization: Bearer " + h10Foreign + " api_key=" + h10Foreign + " nickname_other_log=" + h10Foreign;
     string h10Direct = BetaLogScrubber.Scrub(h10Composite);
     Check(!h10Direct.Contains("alice") && !h10Direct.Contains("FakePass42") && !h10Direct.Contains("QUERYSECRET42") &&
           !h10Direct.Contains("paramsecret") && !h10Direct.Contains("Alice Fake") && !h10Direct.Contains("AppData") &&
           !h10Direct.Contains(h10V4) && !h10Direct.Contains("2001:db8", StringComparison.OrdinalIgnoreCase) &&
           !h10Direct.Contains(h10Hwid) && !h10Direct.Contains(h10Guid) && !h10Direct.Contains(h10Foreign),
      "H10: BetaLogScrubber removes URI credentials/query, profile paths, IPv4/IPv6, HWID and foreign-log markers");

     using var h10Svc = new BetaServiceController(Path.Combine(h10Dir, "beta.log"), Path.Combine(h10Dir, "gate.json"));
     h10Svc.Log.Append("INFO", "connect " + h10Uri + " path=" + h10Path + " peer=" + h10V4 + " v6=" + h10V6 +
      " HWID=" + h10Hwid + " uuid=" + h10Guid + " foreign_log_marker=" + h10Foreign + " bearer_foreign=" + h10Foreign);
     var h10Snap = new BetaReportSnapshot {
      Logs = new BetaLogSummary { LastRefusalHost = h10V4, VerificationHost = h10Uri },
      Gate = new BetaGateSnapshot {
       Routes = new[] { new BetaRouteRow { Label = h10Uri + " " + h10Path, Usable = true, Tier = 0 } }
      },
      WslBackendDetected = false,
      SystemProxySummary = "Proxy=" + h10Uri + " path=" + h10Path,
      GlobalIpv6 = true,
      EnableLua = true,
      Egress = new BetaPortDiagnostics.BetaEgressSnapshot(1, true, true, new[] { h10Uri, h10V4, h10V6 }),
      AgLsProxy = "set: " + h10Uri + " " + h10Path,
      ForeignHttpsProxy = true,
      BusyUpdaters = new[] { h10Path, h10Uri },
      EditorExtensions = new[] { h10Hwid + " " + h10Guid },
      LegacyBrowserPolicies = new[] { h10Foreign + " " + h10Path }
     };
     string h10Report = BetaReportBuilder.BuildRedactedReport(
      new AppSettings { BetaFeaturesEnabled = false, BetaClientLogDiagnostics = true, BetaLocalProxy = true }, h10Svc, h10Snap);
     bool h10Clean(string text) =>
      !text.Contains("alice") && !text.Contains("FakePass42") && !text.Contains("QUERYSECRET42") &&
      !text.Contains("paramsecret") && !text.Contains("Alice Fake") && !text.Contains("AppData") &&
      !text.Contains(h10V4) && !text.Contains("2001:db8", StringComparison.OrdinalIgnoreCase) &&
      !text.Contains(h10Hwid) && !text.Contains(h10Guid) && !text.Contains(h10Foreign) &&
      !text.Contains(h10Uri);
     Check(h10Clean(h10Report) && h10Report.Contains("Version: " + AppInfo.Version) && h10Report.Contains("Status: [Off] BETA_OFF"),
      "H10: BuildRedactedReport output is clean and preserves version + diagnostic code");

     string h10Saved = Path.Combine(h10Dir, "support-report.txt");
     string h10Clip = null;
     MainForm.ClipboardCopyOverride = text => { h10Clip = text; return true; };
     using (var h10Form = new BetaWorkspaceForm(new AppSettings { BetaFeaturesEnabled = true, NoSave = true }, null, null)) {
      h10Form.ReportProducerForTest = _ => Task.FromResult(h10Report);
      h10Form.ReportSavePathPickerForTest = () => h10Saved;
      h10Form.StartPosition = System.Windows.Forms.FormStartPosition.Manual;
      h10Form.Location = new System.Drawing.Point(-3000, -3000);
      h10Form.Show(); System.Windows.Forms.Application.DoEvents();
      DateTime h10Until = DateTime.UtcNow.AddSeconds(5);
      while (!h10Form.ReportReadyForTest && DateTime.UtcNow < h10Until) { System.Windows.Forms.Application.DoEvents(); Thread.Sleep(5); }
      System.Windows.Forms.Application.DoEvents();
      Check(h10Form.ReportReadyForTest, "H10: form report became ready");
      h10Form.CopyReportForTest();
      h10Form.SaveReportForTest();
      h10Form.Close();
     }
     string h10FileText = File.Exists(h10Saved) ? File.ReadAllText(h10Saved, Encoding.UTF8) : "";
     Check(h10Clip != null && h10FileText.Length > 0 && h10Clean(h10Clip) && h10Clean(h10FileText) &&
           h10Clip.Contains("Version: " + AppInfo.Version) && h10FileText.Contains("Version: " + AppInfo.Version) &&
           h10Clip.Contains("BETA_OFF") && h10FileText.Contains("BETA_OFF"),
      "H10: clipboard and saved TXT outputs are redacted and retain version + diagnostic code");
    } finally {
     MainForm.ClipboardCopyOverride = prevClipH10;
     try { Directory.Delete(h10Dir, recursive: true); } catch { }
    }
   }

   // 7f. H13: quick and detailed beta toggles distinguish SaveFailed and SavedSyncFailed for every flag.
   {
    bool prevEn13 = L.En;
    try {
     L.En = false;
     string[] detailedKeys = { "logs", "proxy", "dns", "watcher", "door", "strict", "rotate", "compact" };
     bool GetDet(AppSettings s, string key) => key switch {
      "logs" => s.BetaClientLogDiagnostics, "proxy" => s.BetaLocalProxy, "dns" => s.BetaLocalDnsRelay,
      "watcher" => s.BetaBuildWatcher, "door" => s.BetaLoopbackDoor, "strict" => s.BetaStrictSystemRouting,
      "rotate" => s.BetaDnsRotation, "compact" => s.BetaKeepLogsCompact, _ => throw new ArgumentOutOfRangeException()
     };
     void SetDet(AppSettings s, string key, bool v) {
      switch (key) {
       case "logs": s.BetaClientLogDiagnostics = v; break;
       case "proxy": s.BetaLocalProxy = v; break;
       case "dns": s.BetaLocalDnsRelay = v; break;
       case "watcher": s.BetaBuildWatcher = v; break;
       case "door": s.BetaLoopbackDoor = v; break;
       case "strict": s.BetaStrictSystemRouting = v; break;
       case "rotate": s.BetaDnsRotation = v; break;
       case "compact": s.BetaKeepLogsCompact = v; break;
      }
     }
     foreach (string key in detailedKeys) {
      foreach (bool enable in new[] { true, false }) {
       var s = new AppSettings { BetaFeaturesEnabled = true, NoSave = true };
       bool prev = !enable;
       SetDet(s, key, prev);
       using var bw = new BetaWorkspaceForm(s, null, null);
       bw.SuppressBackgroundProbeForTest = true;
       int syncCalls = 0;
       bw.SyncOverrideForTest = _ => { syncCalls++; throw new IOException("SYNC_SYNTHETIC"); };
       s.SaveOverrideForTest = _ => false;
       var row = bw.ToggleForTest(key);
       bool initial = row.Checked;
       row.Checked = enable;
       bool failStateOk = row.Checked == initial && GetDet(s, key) == prev && syncCalls == 0;
       string title = bw.SyncBannerTitleForTest, detail = bw.SyncBannerDetailForTest;
       bool failMsgOk = title.Contains("не сохранены", StringComparison.OrdinalIgnoreCase) &&
        detail.Contains(enable ? "осталась выключенной" : "осталась включённой", StringComparison.OrdinalIgnoreCase);
       Check(failStateOk && failMsgOk,
        $"H13 detailed {key} enable={enable} SaveFailed keeps previous flag/no sync and explains it (row={row.Checked}/{initial}, value={GetDet(s, key)}/{prev}, sync={syncCalls}, title='{title}', detail='{detail}')");

       s.SaveOverrideForTest = _ => true;
       row.Checked = enable;
       bool syncStateOk = row.Checked == enable && GetDet(s, key) == enable && syncCalls == 1;
       title = bw.SyncBannerTitleForTest; detail = bw.SyncBannerDetailForTest;
       bool syncMsgOk = title.Contains("сохранены", StringComparison.OrdinalIgnoreCase) &&
        detail.Contains("SYNC_SYNTHETIC", StringComparison.Ordinal) && bw.LastSyncFailedAfterSaveForTest;
       Check(syncStateOk && syncMsgOk,
        $"H13 detailed {key} enable={enable} SavedSyncFailed keeps saved flag and shows saved-vs-running error (row={row.Checked}, value={GetDet(s, key)}, sync={syncCalls}, title='{title}', detail='{detail}')");
      }
     }

     string[] quickKeys = { "logs", "proxy", "dns", "watcher", "auto", "hide" };
     bool GetQuick(AppSettings s, string key) => key switch {
      "logs" => s.BetaClientLogDiagnostics, "proxy" => s.BetaLocalProxy, "dns" => s.BetaLocalDnsRelay,
      "watcher" => s.BetaBuildWatcher, "auto" => s.BetaAutoReserve, "hide" => s.BetaHideExperimentalProfiles,
      _ => throw new ArgumentOutOfRangeException()
     };
     ToggleRow RowFor(MainForm f, string key) => key switch {
      "logs" => f.BetaLogsToggleForTest, "proxy" => f.BetaLocalProxyToggleForTest, "dns" => f.BetaDnsRelayToggleForTest,
      "watcher" => f.BetaBuildWatcherToggleForTest, "auto" => f.BetaAutoReserveToggleForTest, "hide" => f.BetaHideExperimentalToggleForTest,
      _ => throw new ArgumentOutOfRangeException()
     };
     foreach (string key in quickKeys) {
      foreach (bool enable in new[] { true, false }) {
       using var form = new MainForm(true);
       form.Show(); System.Windows.Forms.Application.DoEvents();
       var s = form.SettingsForTest;
       int syncCalls = 0;
       s.SaveOverrideForTest = _ => true;
       form.BetaSyncOverrideForTest = _ => { syncCalls++; return true; };
       form.OpenBetaForTest();
       form.BetaFeaturesToggleForTest.Checked = true; System.Windows.Forms.Application.DoEvents();
       var row = RowFor(form, key);
       bool prev = !enable;
       if (GetQuick(s, key) != prev) {
        if (row.Checked != prev) row.Checked = prev;
        else { /* default state already matches prev */ }
       }
       // Reset row to a known state matching prev via a successful toggle if needed.
       if (row.Checked != prev) row.Checked = prev;
       System.Windows.Forms.Application.DoEvents();
       s.SaveOverrideForTest = _ => false;
       syncCalls = 0;
       row.Checked = enable;
       bool failStateOk = row.Checked == prev && GetQuick(s, key) == prev && syncCalls == 0;
       string preview = form.BetaPreviewTextForTest;
       bool failMsgOk = preview.Contains("Не сохранено", StringComparison.OrdinalIgnoreCase) &&
        preview.Contains(enable ? "осталась выключена" : "осталась включена", StringComparison.OrdinalIgnoreCase);
       Check(failStateOk && failMsgOk,
        $"H13 quick {key} enable={enable} SaveFailed keeps previous flag/no sync and shows notice (row={row.Checked}, value={GetQuick(s, key)}, sync={syncCalls}, preview='{preview}')");

       // Save success then sync failure on enabling (row is at prev now).
       s.SaveOverrideForTest = _ => true;
       syncCalls = 0;
       form.BetaSyncOverrideForTest = _ => { syncCalls++; throw new IOException("SYNC_SYNTHETIC"); };
       row.Checked = enable;
       bool syncStateOk = row.Checked == enable && GetQuick(s, key) == enable && syncCalls == 1;
       preview = form.BetaPreviewTextForTest;
       bool syncMsgOk = preview.Contains("сохранены", StringComparison.OrdinalIgnoreCase) &&
        preview.Contains("не обновилась", StringComparison.OrdinalIgnoreCase) && preview.Contains("SYNC_SYNTHETIC", StringComparison.Ordinal);
       Check(syncStateOk && syncMsgOk,
        $"H13 quick {key} enable={enable} SavedSyncFailed keeps saved flag and shows saved-vs-running notice (row={row.Checked}, value={GetQuick(s, key)}, sync={syncCalls}, preview='{preview}')");
       form.Close();
      }
     }
    } finally { L.En = prevEn13; }
   }

   // 7g. H15: separate per-service bind results, retries clear only fixed blockers, old gate snapshot remains readable.
   {
    string h15Dir = Path.Combine(Path.GetTempPath(), "agdns-h15-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(h15Dir);
    BetaConnectProxy h15Proxy = null;
    BetaDnsRelay h15FailDns = null, h15LiveDns = null;
    BetaLoopbackDoor h15FailDoor = null, h15LiveDoor = null;
    try {
     string oldGate = Path.Combine(h15Dir, "old-gate.json");
     string nowIso = DateTime.UtcNow.ToString("o");
     File.WriteAllText(oldGate,
      "{\"TimestampUtc\":\"" + nowIso + "\",\"StartedUtc\":\"" + nowIso + "\",\"Version\":\"1.2.5.1\",\"ProxyPort\":53129,\"DnsRelayPort\":53,\"LoopbackDoorActive\":false,\"EgressKind\":\"physical\",\"HasTrafficFailures\":false}",
      new UTF8Encoding(false));
     var oldSnap = BetaGateSnapshot.TryRead(oldGate);
     Check(oldSnap != null && oldSnap.ProxyPort == 53129 && oldSnap.DnsRelayPort == 53 && oldSnap.Blockers != null && oldSnap.Blockers.Length == 0,
      "H15: old beta-gate snapshot without Blockers reads with defaults");

     using var h15Ctrl = new BetaServiceController(Path.Combine(h15Dir, "beta.log"), Path.Combine(h15Dir, "gate.json"));
     h15Proxy = new BetaConnectProxy(h15Ctrl.Routes);
     Check(h15Proxy.Start(0) && h15Proxy.IsRunning && h15Proxy.BoundPort > 0, "H15: fixture CONNECT proxy bound on ephemeral loopback");
     h15FailDns = new BetaDnsRelay(h15Ctrl.ResolverPool, () => Array.Empty<BetaResolverEntry>());
     h15FailDns.SetBlockerForTest(new BetaPortBlocker("dns", 53, "UDP", BetaBindCause.Held, "fixture-dns", "fixture dns held"));
     h15FailDoor = new BetaLoopbackDoor(new Dictionary<IPAddress, string> { [IPAddress.Loopback] = "mock.invalid" }, () => h15Proxy.BoundPort);
     h15FailDoor.SetBlockerForTest(new BetaPortBlocker("door", 443, "TCP", BetaBindCause.Held, "fixture-door", "fixture door held"));
     h15Ctrl.ProxyForTest = () => h15Proxy; h15Ctrl.StartProxyForTest = _ => true;
     h15Ctrl.DnsForTest = () => h15FailDns; h15Ctrl.StartDnsForTest = _ => false;
     h15Ctrl.DoorForTest = () => h15FailDoor; h15Ctrl.StartDoorForTest = _ => false;
     var h15Settings = new AppSettings { BetaFeaturesEnabled = true, BetaLocalProxy = true, BetaLocalDnsRelay = true, BetaLoopbackDoor = true, BetaKeepLogsCompact = true, NoSave = true };
     h15Ctrl.Sync(h15Settings);
     var h15Blockers1 = h15Ctrl.CurrentBlockers;
     var h15Snap1 = h15Ctrl.BuildSnapshot();
     Check(h15Ctrl.ProxyRunning && !h15Ctrl.DnsRelayRunning && !h15Ctrl.LoopbackDoorRunning &&
           h15Blockers1.Length == 2 && h15Blockers1.Any(b => b.Slot == "dns") && h15Blockers1.Any(b => b.Slot == "door") &&
           h15Snap1.Blockers != null && h15Snap1.Blockers.Length == 2,
      "H15: two simultaneous bind failures are both retained while working CONNECT stays available; snapshot carries both");
     using (var h15Form = new BetaWorkspaceForm(h15Settings, h15Ctrl, null)) {
      string bt = h15Form.StatusBlockerTextForTest;
      Check(bt.Contains("fixture-dns", StringComparison.OrdinalIgnoreCase) && bt.Contains("fixture-door", StringComparison.OrdinalIgnoreCase),
       "H15: workspace displays both independent bind reasons");
     }

     // Fix DNS only: its blocker disappears, door blocker remains, proxy still available.
     h15LiveDns = new BetaDnsRelay(h15Ctrl.ResolverPool, () => Array.Empty<BetaResolverEntry>());
     Check(h15LiveDns.Start(IPAddress.Loopback, 0) && h15LiveDns.IsRunning, "H15: replacement DNS relay bound on ephemeral loopback");
     h15Ctrl.DnsForTest = () => h15LiveDns; h15Ctrl.StartDnsForTest = _ => true;
     h15Ctrl.Sync(h15Settings);
     var h15Blockers2 = h15Ctrl.CurrentBlockers;
     var h15Snap2 = h15Ctrl.BuildSnapshot();
     Check(h15Ctrl.ProxyRunning && h15Ctrl.DnsRelayRunning && !h15Ctrl.LoopbackDoorRunning &&
           h15Blockers2.Length == 1 && h15Blockers2[0].Slot == "door" && h15Snap2.Blockers.Length == 1 && h15Snap2.Blockers[0].Slot == "door",
      "H15: repeating after fixing DNS removes only the DNS blocker and keeps the door blocker");

     // Fix door too: all blockers clear and all three services remain available.
     h15LiveDoor = new BetaLoopbackDoor(new Dictionary<IPAddress, string> { [IPAddress.Loopback] = "mock.invalid" }, () => h15Proxy.BoundPort);
     Check(h15LiveDoor.Start(0) && h15LiveDoor.IsRunning, "H15: replacement loopback door bound on ephemeral loopback");
     h15Ctrl.DoorForTest = () => h15LiveDoor; h15Ctrl.StartDoorForTest = _ => true;
     h15Ctrl.Sync(h15Settings);
     var h15Snap3 = h15Ctrl.BuildSnapshot();
     Check(h15Ctrl.ProxyRunning && h15Ctrl.DnsRelayRunning && h15Ctrl.LoopbackDoorRunning &&
           h15Ctrl.CurrentBlockers.Length == 0 && h15Snap3.Blockers.Length == 0,
      "H15: fixing the remaining service clears its blocker while keeping the other two running");
    } finally {
     try { h15FailDns?.Dispose(); } catch { }
     try { h15FailDoor?.Dispose(); } catch { }
     try { h15LiveDns?.Dispose(); } catch { }
     try { h15LiveDoor?.Dispose(); } catch { }
     try { h15Proxy?.Dispose(); } catch { }
     try { Directory.Delete(h15Dir, recursive: true); } catch { }
    }
   }

   // 7h. H18: one host:port parser for GUI and CLI, with input errors distinct from no-match.
   {
    var h18Cases = new (string Input, bool Ok, string Host, int Port, string Error)[] {
     ("example.com", true, "example.com", 443, null),
     ("example.com:443", true, "example.com", 443, null),
     ("example.com:8443", true, "example.com", 8443, null),
     ("[::1]:443", true, "::1", 443, null),
     ("[::1]", true, "::1", 443, null),
     ("::1", true, "::1", 443, null),
     ("203.0.113.7:8080", true, "203.0.113.7", 8080, null),
     ("[2001:db8::1]:8443", true, "2001:db8::1", 8443, null),
     ("[abc]:443", false, null, 443, "BAD_IPV6"),
     ("abc:def:ghi", false, null, 443, "BAD_HOST"),
     ("example.com:0", false, null, 443, "BAD_PORT"),
     ("example.com:65536", false, null, 443, "BAD_PORT"),
     ("example.com:abc", false, null, 443, "BAD_PORT"),
     (":443", false, null, 443, "BAD_HOST"),
     ("bad..domain", false, null, 443, "BAD_HOST"),
     ("[::1]extra", false, null, 443, "BAD_HOST"),
     ("   ", false, null, 443, "EMPTY")
    };
    foreach (var hc in h18Cases) {
     bool ok4 = BetaBypassMatcher.TryParseHostPort(hc.Input, out string h4, out int p4, out string e4);
     bool ok3 = BetaBypassMatcher.TryParseHostPort(hc.Input, out string h3, out int p3);
     bool same = ok4 == ok3 && ok4 == hc.Ok && p4 == p3 &&
      (hc.Ok ? h4 == hc.Host && p4 == hc.Port : e4 == hc.Error && h4 == null);
     Check(same, "H18: TryParseHostPort '" + hc.Input + "' -> ok=" + ok4 + " host=" + (h4 ?? "null") + " port=" + p4 + " err=" + (e4 ?? "null"));
    }
    using var h18Form = new BetaWorkspaceForm(new AppSettings { BetaFeaturesEnabled = true, NoSave = true }, null, null);
    h18Form.SuppressBackgroundProbeForTest = true;
    h18Form.CheckBypassForTest("[abc]:443");
    string h18BadV6 = h18Form.BypassCheckResultForTest;
    h18Form.CheckBypassForTest("abc:def:ghi");
    string h18BadHost = h18Form.BypassCheckResultForTest;
    h18Form.CheckBypassForTest("example.com:0");
    string h18BadPort = h18Form.BypassCheckResultForTest;
    h18Form.CheckBypassForTest("example.com");
    string h18ValidMiss = h18Form.BypassCheckResultForTest;
    h18Form.CheckBypassForTest("[::1]:443");
    string h18LoopNoMatch = h18Form.BypassCheckResultForTest;
    bool h18NonMatch(string s) => s.Contains("через шлюз", StringComparison.OrdinalIgnoreCase) || s.Contains("via AGDNS", StringComparison.OrdinalIgnoreCase);
    Check((h18BadV6.Contains("IPv6", StringComparison.OrdinalIgnoreCase) || h18BadV6.Contains("IPv6")) &&
          (h18BadHost.Contains("корректный", StringComparison.OrdinalIgnoreCase) || h18BadHost.Contains("valid", StringComparison.OrdinalIgnoreCase)) &&
          (h18BadPort.Contains("Порт", StringComparison.OrdinalIgnoreCase) || h18BadPort.Contains("Port", StringComparison.OrdinalIgnoreCase)) &&
          h18NonMatch(h18ValidMiss) && h18NonMatch(h18LoopNoMatch) && !h18LoopNoMatch.Contains("IPv6", StringComparison.OrdinalIgnoreCase),
     "H18: GUI uses unified parser; invalid input errors differ from valid no-match route text");
   }

   // 7i. H21: rapid toggles keep at most one watcher timer; stop/dispose leave zero and late ticks cannot revive gate.
   {
    string h21Dir = Path.Combine(Path.GetTempPath(), "agdns-h21-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(h21Dir);
    BetaConnectProxy h21Proxy = null;
    try {
     using (var ctrl = new BetaServiceController(Path.Combine(h21Dir, "beta.log"), Path.Combine(h21Dir, "gate.json"))) {
      var s = new AppSettings { BetaFeaturesEnabled = true, BetaClientLogDiagnostics = true, NoSave = true };
      bool cyclesOk = true;
      for (int i = 0; i < 20; i++) {
       s.BetaClientLogDiagnostics = true;
       ctrl.Sync(s);
       if (ctrl.ActiveWatchTimerCountForTest != 1) { cyclesOk = false; break; }
       s.BetaClientLogDiagnostics = false;
       ctrl.Sync(s);
       if (ctrl.ActiveWatchTimerCountForTest != 0) { cyclesOk = false; break; }
      }
      Check(cyclesOk, "H21: 20 rapid enable/disable cycles keep one timer while active and zero after stop");
      s.BetaClientLogDiagnostics = true;
      ctrl.Sync(s);
      Check(ctrl.ActiveWatchTimerCountForTest == 1, "H21: active watcher has one timer");
      s.BetaBuildWatcher = true;
      ctrl.Sync(s);
      s.BetaKeepLogsCompact = false;
      ctrl.Sync(s);
      s.BetaStrictSystemRouting = true;
      ctrl.Sync(s);
      Check(ctrl.ActiveWatchTimerCountForTest == 1, "H21: settings changes and tray hide keep exactly one watcher timer");
      ctrl.StopAll();
      Check(ctrl.ActiveWatchTimerCountForTest == 0, "H21: StopAll leaves zero watcher timers");
     }

     string h21Gate = Path.Combine(h21Dir, "gate-live.json");
     var ctrl2 = new BetaServiceController(Path.Combine(h21Dir, "beta2.log"), h21Gate);
     h21Proxy = new BetaConnectProxy(ctrl2.Routes);
     Check(h21Proxy.Start(0) && h21Proxy.IsRunning, "H21: fixture proxy bound on ephemeral loopback");
     ctrl2.ProxyForTest = () => h21Proxy;
     ctrl2.StartProxyForTest = _ => true;
     var s2 = new AppSettings { BetaFeaturesEnabled = true, BetaLocalProxy = true, NoSave = true };
     ctrl2.Sync(s2);
     Check(ctrl2.ActiveWatchTimerCountForTest == 1 && File.Exists(h21Gate) &&
           BetaGateSnapshot.TryRead(h21Gate)?.ProxyPort == h21Proxy.BoundPort,
      "H21: live watcher sync writes current gate snapshot");
     int oldGen = ctrl2.WatchGenerationForTest;
     ctrl2.StopAll();
     byte[] zeroGate = File.ReadAllBytes(h21Gate);
     int stoppedGen = ctrl2.WatchGenerationForTest;
     Check(ctrl2.ActiveWatchTimerCountForTest == 0 && BetaGateSnapshot.TryRead(h21Gate)?.ProxyPort == 0,
      "H21: StopAll stops watcher and clears gate port");
     ctrl2.InvokeWatchTickForTest(oldGen);
     ctrl2.InvokeWatchTickForTest(stoppedGen);
     Check(ctrl2.ActiveWatchTimerCountForTest == 0 && File.ReadAllBytes(h21Gate).SequenceEqual(zeroGate) &&
           BetaGateSnapshot.TryRead(h21Gate)?.ProxyPort == 0,
      "H21: late callback from stopped generation does not revive or rewrite gate");
     ctrl2.Dispose();
     ctrl2.Sync(s2);
     Check(ctrl2.ActiveWatchTimerCountForTest == 0 && File.ReadAllBytes(h21Gate).SequenceEqual(zeroGate) && !ctrl2.ProxyRunning,
      "H21: Sync after Dispose does not restart watcher, proxy or gate update");
     h21Proxy = null;
    } finally {
     try { h21Proxy?.Dispose(); } catch { }
     try { Directory.Delete(h21Dir, recursive: true); } catch { }
    }
   }

   // 7j. H23: ambiguous second DoH on one host is refused; host-case repeats dedupe; errors never expose query/secret.
   {
    var repeats = BetaResolverPool.ParseCustomEntries(
     "https://dns.example.org/dns-query, https://DNS.EXAMPLE.ORG/dns-query, https://dns.example.org:443/dns-query", out var repeatErrs);
    Check(repeats.Length == 1 && repeatErrs.Length == 0 && repeats[0].Id == "custom-doh-dns.example.org" && repeats[0].Endpoint == "https://dns.example.org/dns-query",
     "H23: repeated host-case/default-port DoH entries dedupe to one host-based ID");
    var diffPort = BetaResolverPool.ParseCustomEntries(
     "https://dns.example.org/dns-query, https://dns.example.org:8443/dns-query", out var diffPortErrs);
    Check(diffPort.Length == 0 && diffPortErrs.Length == 1 && diffPortErrs[0].Contains("AMBIGUOUS_DOH_HOST") && diffPortErrs[0].Contains("dns.example.org"),
     "H23: duplicate DoH on same host with different port removes first entry and refuses both");
    var diffPortTriple = BetaResolverPool.ParseCustomEntries(
     "https://dns.example.org/dns-query, https://dns.example.org:8443/dns-query, https://dns.example.org:9443/dns-query", out var diffPortTripleErrs);
    Check(diffPortTriple.Length == 0 && diffPortTripleErrs.Length == 2 && diffPortTripleErrs.All(e => e.Contains("AMBIGUOUS_DOH_HOST") && e.Contains("dns.example.org")),
     "H23: third DoH on ambiguous host is also refused with zero accepted entries");
    var diffPath = BetaResolverPool.ParseCustomEntries(
     "https://dns.example.org/dns-query, https://dns.example.org/other?token=H23SECRET&x=1", out var diffPathErrs);
    Check(diffPath.Length == 0 && diffPathErrs.Length == 1 && diffPathErrs[0].Contains("AMBIGUOUS_DOH_HOST") && diffPathErrs[0].Contains("dns.example.org") &&
          !diffPathErrs[0].Contains("H23SECRET") && !diffPathErrs[0].Contains("?") && !diffPathErrs[0].Contains("x=1"),
     "H23: duplicate DoH on same host with different path refuses both without query/secret in message");
    var diffQuery = BetaResolverPool.ParseCustomEntries(
     "https://dns.example.org/dns-query?token=H23SECRET_A, https://dns.example.org/dns-query?token=H23SECRET_B", out var diffQueryErrs);
    Check(diffQuery.Length == 0 && diffQueryErrs.Length == 1 && diffQueryErrs[0].Contains("AMBIGUOUS_DOH_HOST") && diffQueryErrs[0].Contains("dns.example.org") &&
          !diffQueryErrs[0].Contains("H23SECRET") && !diffQueryErrs[0].Contains("?"),
     "H23: distinct queries on same host refuse both and never leak secrets or query text");
    var badUrl = BetaResolverPool.ParseCustomEntries("https://user:secretpass@dns.example.org/dns-query?token=H23SECRET", out var badUrlErrs);
    Check(badUrl.Length == 0 && badUrlErrs.Length == 1 && !badUrlErrs[0].Contains("secretpass") && !badUrlErrs[0].Contains("H23SECRET") && !badUrlErrs[0].Contains("?"),
     "H23: rejected URL error strips userinfo and query");
    var differentHosts = BetaResolverPool.ParseCustomEntries(
     "https://a.example.org/dns-query, https://b.example.org/dns-query", out var hostErrs);
    Check(differentHosts.Length == 2 && hostErrs.Length == 0 && differentHosts[0].Id != differentHosts[1].Id,
     "H23: different hosts still accept two distinct DoH IDs");
    var denied = BetaResolverPool.BuildPoolFromCatalog(new AppSettings {
     BetaCustomDnsPool = "https://dns.example.org/dns-query, https://dns.example.org:8443/dns-query",
     BetaDisabledDnsProviders = "custom-doh-dns.example.org"
    });
    Check(!denied.Any(e => e.Id.StartsWith("custom-doh-", StringComparison.OrdinalIgnoreCase)),
     "H23: legacy host-based deny still blocks the accepted host and the refused second entry cannot bypass it");
   }

   // 7k. H27: local DNS pool boundary (P9/P6/P16) and explicit plain-UDP warning before saving.
   {
    var h27Default = BetaResolverPool.BuildPoolFromCatalog(new AppSettings());
    var h27Slots = h27Default.Select(e => e.Slot).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray();
    var h27RetiredIds = ProfileCatalog.BuiltIn.Retired.Select(r => r.Id).ToArray();
    var h27PendingIds = ProfileCatalog.BuiltIn.Pending.Select(p => p.Id).ToArray();
    Check(h27Default.Length == 3 && h27Slots.SequenceEqual(new[] { "P16", "P6", "P9" }) &&
          h27Default.All(e => !e.IsReference && !string.Equals(e.Slot, "P31", StringComparison.OrdinalIgnoreCase)) &&
          !h27Default.Any(e => h27RetiredIds.Contains(e.Id, StringComparer.OrdinalIgnoreCase) || h27PendingIds.Contains(e.Id, StringComparer.OrdinalIgnoreCase)),
     "H27: default local DNS pool is exactly P9/P6/P16 with no P31/retired/pending/reference entries");
    var h27Hidden = BetaResolverPool.BuildPoolFromCatalog(new AppSettings { BetaFeaturesEnabled = true, BetaHideExperimentalProfiles = true });
    Check(h27Hidden.Select(e => e.Slot).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).SequenceEqual(new[] { "P16", "P6", "P9" }),
     "H27: hiding experimental bridge profiles does not alter the local DNS pool boundary");

    var h27Settings = new AppSettings { BetaFeaturesEnabled = true, NoSave = true };
    using var h27Form = new BetaWorkspaceForm(h27Settings, null, null);
    h27Form.SuppressBackgroundProbeForTest = true;
    int h27Confirms = 0;
    h27Form.UdpWarningConfirmForTest = () => { h27Confirms++; return false; };
    h27Form.SaveDnsPoolForTest("1.1.1.1");
    string h27Warn = h27Form.DnsValidationTextForTest;
    Check(h27Confirms == 1 && h27Settings.BetaCustomDnsPool == "" &&
          (h27Warn.Contains("открытым текстом", StringComparison.OrdinalIgnoreCase) || h27Warn.Contains("plaintext", StringComparison.OrdinalIgnoreCase)) &&
          (h27Warn.Contains("Не сохранено", StringComparison.OrdinalIgnoreCase) || h27Warn.Contains("Not saved", StringComparison.OrdinalIgnoreCase)),
     "H27: plain UDP requires explicit confirmation before save; cancel keeps prior pool and shows encryption warning");
    h27Form.UdpWarningConfirmForTest = () => { h27Confirms++; return true; };
    h27Confirms = 0;
    h27Form.SaveDnsPoolForTest("1.1.1.1");
    string h27Summary = h27Form.DnsPoolSummaryTextForTest;
    Check(h27Confirms == 1 && h27Settings.BetaCustomDnsPool == "1.1.1.1" &&
          (h27Summary.Contains("UDP", StringComparison.OrdinalIgnoreCase)) &&
          (h27Summary.Contains("незашифрован", StringComparison.OrdinalIgnoreCase) || h27Summary.Contains("открытым текстом", StringComparison.OrdinalIgnoreCase) || h27Summary.Contains("unencrypted", StringComparison.OrdinalIgnoreCase)) &&
          (h27Summary.Contains("встроенных 3", StringComparison.OrdinalIgnoreCase) || h27Summary.Contains("built-in 3", StringComparison.OrdinalIgnoreCase)) &&
          h27Summary.Contains("free.pereval.top", StringComparison.OrdinalIgnoreCase) && h27Summary.Contains("dns.bezmezhau.com", StringComparison.OrdinalIgnoreCase) &&
          h27Summary.Contains("sync.bezmezhau.com", StringComparison.OrdinalIgnoreCase) && !h27Summary.Contains("ru.magicdns.ru", StringComparison.OrdinalIgnoreCase),
     "H27: confirmed plain UDP saves with explicit unencrypted warning and P9/P6/P16 remain the only built-ins");
    h27Form.UdpWarningConfirmForTest = () => { h27Confirms++; return true; };
    h27Confirms = 0;
    h27Form.SaveDnsPoolForTest("https://dns.example.org/dns-query");
    Check(h27Confirms == 0 && h27Settings.BetaCustomDnsPool == "https://dns.example.org/dns-query",
     "H27: encrypted DoH custom entry saves without the plain-UDP warning dialog");
   }

   // 7l. H33: gate snapshot freshness is checked before blocker/cut-off conclusions; stale values are not current errors.
   {
    var h33Now = new DateTime(2026, 12, 28, 12, 0, 0, DateTimeKind.Utc);
    BetaGateSnapshot H33Snap(int ageSeconds, bool blocker, bool cutoff) => new BetaGateSnapshot {
     TimestampUtc = h33Now.AddSeconds(-ageSeconds),
     StartedUtc = cutoff ? h33Now.AddMinutes(-5) : h33Now.AddMinutes(-1),
     LastInternetReachedUtc = cutoff ? (DateTime?)null : h33Now.AddMinutes(-1),
     HasTrafficFailures = cutoff,
     Blockers = blocker ? new[] { new BetaPortBlocker("proxy", 53129, "TCP", BetaBindCause.Held, "fixture", "fixture held") } : Array.Empty<BetaPortBlocker>()
    };
    BetaStatusVerdict H33Eval(BetaGateSnapshot gate, BetaLogSummary logs = null, bool internet = true) =>
     BetaStatusEngine.Evaluate(new BetaStatusInput { NowUtc = h33Now, BetaEnabled = true, InternetReachableByUi = internet, Logs = logs, Gate = gate });
    var h33B149 = H33Eval(H33Snap(149, true, false));
    var h33B150 = H33Eval(H33Snap(150, true, false));
    var h33B151 = H33Eval(H33Snap(151, true, false));
    var h33BFuture = H33Eval(H33Snap(-1, true, false));
    Check(h33B149.Code == "BIND_HELD" && h33B150.Code == "BIND_HELD" && h33B149.Tone == BetaStatusTone.Action && h33B150.Tone == BetaStatusTone.Action,
     "H33: fresh gate blocker remains actionable at 149s and 150s");
    Check(h33B151.Code == "RELAY_STARTING" && h33BFuture.Code == "RELAY_STARTING" && h33B151.Tone == BetaStatusTone.Wait && h33BFuture.Tone == BetaStatusTone.Wait,
     "H33: 151s-old and future-timestamped blocker snapshots are stale, not current BIND errors");
    var h33C150 = H33Eval(H33Snap(150, false, true));
    var h33C151 = H33Eval(H33Snap(151, false, true));
    var h33C151NoNet = H33Eval(H33Snap(151, false, true), internet: false);
    var h33CFuture = H33Eval(H33Snap(-1, false, true));
    Check(h33C150.Code == "RELAY_CUT_OFF" && h33C150.Tone == BetaStatusTone.Action,
     "H33: fresh 150s cut-off snapshot remains actionable");
    Check(h33C151.Code == "RELAY_STARTING" && h33C151NoNet.Code == "RELAY_STARTING" && h33CFuture.Code == "RELAY_STARTING" &&
          h33C151.Tone == BetaStatusTone.Wait && h33C151NoNet.Tone == BetaStatusTone.Wait && h33CFuture.Tone == BetaStatusTone.Wait,
     "H33: 151s-old and future cut-off snapshots do not become RELAY_CUT_OFF or NO_INTERNET");
    var h33DropLogs = new BetaLogSummary { LastStreamDropUtc = h33Now.AddMinutes(-1) };
    var h33Dropped = H33Eval(H33Snap(151, true, true), h33DropLogs);
    var h33AnswerLogs = new BetaLogSummary { LastAnswerUtc = h33Now.AddSeconds(-10), Answers12h = 1 };
    var h33Answered = H33Eval(H33Snap(151, true, true), h33AnswerLogs);
    Check(h33Dropped.Code == "STREAM_DROPPED" && h33Dropped.Tone == BetaStatusTone.Action,
     "H33: fresh independent stream drop log survives a stale gate snapshot with old blocker and cut-off");
    Check(h33Answered.Code == "MODEL_ANSWERED" && h33Answered.Tone == BetaStatusTone.Ok,
     "H33: fresh independent model answer keeps Ok status despite stale gate blocker and cut-off");
   }

   // 7m. H36: EOF/answer/refusal attribution is scoped by session, source and host; repeated scans are idempotent.
   {
    var h36LocalNow = new DateTime(2026, 12, 28, 12, 0, 0, DateTimeKind.Local);
    var h36Now = h36LocalNow.ToUniversalTime();
    string H36Stamp(DateTime utc) => utc.ToLocalTime().ToString("MMdd HH:mm:ss");
    bool H36RouteEq(BetaRouteRow a, BetaRouteRow b) =>
     a != null && b != null && a.Kind == b.Kind && a.Tier == b.Tier && a.AnswerCount == b.AnswerCount &&
     a.RefusalCount == b.RefusalCount && a.BenchRemainingMinutes == b.BenchRemainingMinutes &&
     a.LastOkUtc == b.LastOkUtc && a.LastRefusalUtc == b.LastRefusalUtc && a.OpenTunnels == b.OpenTunnels;
    string h36Root = Path.Combine(Path.GetTempPath(), "agdns-h36-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(h36Root);
    try {
     string hostA = "cloudcode-pa.googleapis.com";
     string hostB = "daily-cloudcode-pa.googleapis.com";
     string dirA = Path.Combine(h36Root, "session-a"), dirB = Path.Combine(h36Root, "session-b"), dirEof = Path.Combine(h36Root, "session-c");
     Directory.CreateDirectory(dirA); Directory.CreateDirectory(dirB); Directory.CreateDirectory(dirEof);
     string fileA = Path.Combine(dirA, "ls-main.log"), fileB = Path.Combine(dirB, "ls-main.log"), fileEof = Path.Combine(dirEof, "ls-main.log");
     var tAns = h36Now.AddMinutes(-5); var tRef = h36Now.AddSeconds(-30);
     var tEof1 = h36Now.AddSeconds(-15); var tEof2 = h36Now.AddSeconds(-5);
     File.WriteAllText(fileA, $"I{H36Stamp(tAns)} 1 streamGenerateContent https://{hostA} completed HTTP 200\n", new UTF8Encoding(false));
     File.WriteAllText(fileB, $"I{H36Stamp(tRef)} 1 https://{hostB} UNSUPPORTED_LOCATION\n", new UTF8Encoding(false));
     using (var ctrl = new BetaServiceController(null, Path.Combine(h36Root, "gate-a.json"))) {
      var tunA = ctrl.Routes.OpenTunnel(BetaRouteKind.Own, hostA, IPAddress.Parse("203.0.113.10"), tAns.AddSeconds(-2), () => { });
      ctrl.Routes.OpenTunnel(BetaRouteKind.Direct, hostB, IPAddress.Parse("203.0.113.11"), tRef.AddSeconds(-2), () => { });
      var sumAB = BetaLogAnalyzer.ScanFiles(new[] { fileA, fileB }, h36Now);
      Check(sumAB.Events.Any(e => e.Kind == "answer" && e.Host == hostA && e.Session == Path.GetFullPath(dirA) && e.Source == Path.GetFullPath(fileA)) &&
            sumAB.Events.Any(e => e.Kind == "refusal" && e.Host == hostB && e.Session == Path.GetFullPath(dirB) && e.Source == Path.GetFullPath(fileB)),
       "H36: analyzer binds answer A and refusal B events to their own session, source and host");
      ctrl.ProcessLogSummary(sumAB);
      ctrl.Routes.CloseTunnel(tunA, tAns.AddSeconds(5));
      ctrl.ProcessLogSummary(sumAB);
      ctrl.ProcessLogSummary(BetaLogAnalyzer.ScanFiles(new[] { fileA, fileB }, h36Now));
      var baseA = ctrl.Routes.Snapshot(h36Now).First(r => r.Kind == BetaRouteKind.Own);
      var baseB = ctrl.Routes.Snapshot(h36Now).First(r => r.Kind == BetaRouteKind.Direct);
      Check(baseA.AnswerCount == 1 && baseB.RefusalCount == 1,
       "H36: confirmed answer A and refusal B are each counted once across repeated summary and rescan");
      ctrl.Routes.OpenTunnel(BetaRouteKind.Own, hostA, IPAddress.Parse("203.0.113.12"), tEof1.AddSeconds(-2), () => { });
      File.WriteAllText(fileEof, $"I{H36Stamp(tEof1)} 1 machine_generate.go:599] Run: attempt 1 failed (stream reading error: unexpected EOF), retrying in 4s\n", new UTF8Encoding(false));
      var sumAll1 = BetaLogAnalyzer.ScanFiles(new[] { fileA, fileB, fileEof }, h36Now);
      var eofEvents1 = sumAll1.Events.Where(e => e.Kind == "stream_drop").ToArray();
      Check(eofEvents1.Length == 1 && string.IsNullOrEmpty(eofEvents1[0].Host) &&
            eofEvents1[0].Session == Path.GetFullPath(dirEof) && eofEvents1[0].Source == Path.GetFullPath(fileEof) && sumAll1.LastStreamDropUtc.HasValue,
       "H36: hostless EOF in another session/source is recorded without borrowing answer/refusal host");
      var beforeEof = ctrl.Routes.Snapshot(h36Now);
      ctrl.ProcessLogSummary(sumAll1);
      var afterEof1 = ctrl.Routes.Snapshot(h36Now);
      Check(H36RouteEq(beforeEof.First(r => r.Kind == BetaRouteKind.Own), afterEof1.First(r => r.Kind == BetaRouteKind.Own)) &&
            H36RouteEq(beforeEof.First(r => r.Kind == BetaRouteKind.Direct), afterEof1.First(r => r.Kind == BetaRouteKind.Direct)),
       "H36: one hostless EOF in another file does not worsen route A or route B");
      File.AppendAllText(fileEof, $"I{H36Stamp(tEof2)} 1 machine_generate.go:599] Run: attempt 1 failed (stream reading error: unexpected EOF), retrying in 4s\n", new UTF8Encoding(false));
      var sumAll2 = BetaLogAnalyzer.ScanFiles(new[] { fileA, fileB, fileEof }, h36Now);
      var eofEvents2 = sumAll2.Events.Where(e => e.Kind == "stream_drop").ToArray();
      Check(eofEvents2.Length == 2 && eofEvents2.All(e => string.IsNullOrEmpty(e.Host)),
       "H36: both rescanned EOF events stay hostless after appending");
      ctrl.ProcessLogSummary(sumAll2);
      var afterEof2 = ctrl.Routes.Snapshot(h36Now);
      Check(H36RouteEq(beforeEof.First(r => r.Kind == BetaRouteKind.Own), afterEof2.First(r => r.Kind == BetaRouteKind.Own)) &&
            H36RouteEq(beforeEof.First(r => r.Kind == BetaRouteKind.Direct), afterEof2.First(r => r.Kind == BetaRouteKind.Direct)),
       "H36: repeated hostless EOFs in another file never bench or worsen route A or route B");
      ctrl.ProcessLogSummary(BetaLogAnalyzer.ScanFiles(new[] { fileA, fileB, fileEof }, h36Now));
      var afterRepeat = ctrl.Routes.Snapshot(h36Now);
      Check(H36RouteEq(afterEof2.First(r => r.Kind == BetaRouteKind.Own), afterRepeat.First(r => r.Kind == BetaRouteKind.Own)) &&
            H36RouteEq(afterEof2.First(r => r.Kind == BetaRouteKind.Direct), afterRepeat.First(r => r.Kind == BetaRouteKind.Direct)) &&
            afterRepeat.First(r => r.Kind == BetaRouteKind.Own).AnswerCount == 1 && afterRepeat.First(r => r.Kind == BetaRouteKind.Direct).RefusalCount == 1,
       "H36: repeated rescan of the same logs is idempotent for routes and counters");
     }
     // Hostless EOF in another file must not borrow LastRefusalHost either (no answer present in this scenario).
     string dirB2 = Path.Combine(h36Root, "session-b2"), dirEofB = Path.Combine(h36Root, "session-eb");
     Directory.CreateDirectory(dirB2); Directory.CreateDirectory(dirEofB);
     string fileB2 = Path.Combine(dirB2, "language_server.log"), fileEofB = Path.Combine(dirEofB, "language_server.log");
     var tRefB = h36Now.AddMinutes(-5); var tEofB1 = h36Now.AddSeconds(-20); var tEofB2 = h36Now.AddSeconds(-5);
     File.WriteAllText(fileB2, $"I{H36Stamp(tRefB)} 1 https://{hostB} UNSUPPORTED_LOCATION\n", new UTF8Encoding(false));
     using (var ctrlB = new BetaServiceController(null, Path.Combine(h36Root, "gate-b.json"))) {
      var tunB = ctrlB.Routes.OpenTunnel(BetaRouteKind.Direct, hostB, IPAddress.Parse("203.0.113.13"), tRefB.AddSeconds(-2), () => { });
      ctrlB.Routes.MarkAnswered(tunB, tRefB);
      ctrlB.ProcessLogSummary(BetaLogAnalyzer.ScanFiles(new[] { fileB2 }, h36Now));
      ctrlB.Routes.CloseTunnel(tunB, tRefB.AddSeconds(5));
      ctrlB.Routes.OpenTunnel(BetaRouteKind.Direct, hostB, IPAddress.Parse("203.0.113.14"), tEofB1.AddSeconds(-2), () => { });
      var baseBOnly = ctrlB.Routes.Snapshot(h36Now).First(r => r.Kind == BetaRouteKind.Direct);
      File.WriteAllText(fileEofB, $"I{H36Stamp(tEofB1)} 1 machine_generate.go:599] Run: attempt 1 failed (stream reading error: unexpected EOF), retrying in 4s\n", new UTF8Encoding(false));
      ctrlB.ProcessLogSummary(BetaLogAnalyzer.ScanFiles(new[] { fileB2, fileEofB }, h36Now));
      var afterOne = ctrlB.Routes.Snapshot(h36Now).First(r => r.Kind == BetaRouteKind.Direct);
      Check(H36RouteEq(baseBOnly, afterOne) && baseBOnly.RefusalCount == 1,
       "H36: hostless EOF without any answer does not borrow LastRefusalHost B");
      File.AppendAllText(fileEofB, $"I{H36Stamp(tEofB2)} 1 machine_generate.go:599] Run: attempt 1 failed (stream reading error: unexpected EOF), retrying in 4s\n", new UTF8Encoding(false));
      var sumB2 = BetaLogAnalyzer.ScanFiles(new[] { fileB2, fileEofB }, h36Now);
      ctrlB.ProcessLogSummary(sumB2);
      ctrlB.ProcessLogSummary(sumB2);
      var afterTwo = ctrlB.Routes.Snapshot(h36Now).First(r => r.Kind == BetaRouteKind.Direct);
      Check(H36RouteEq(baseBOnly, afterTwo) && afterTwo.RefusalCount == 1,
       "H36: two hostless EOFs in another file never bench route B or duplicate its refusal");
     }
    } finally {
     try { Directory.Delete(h36Root, true); } catch { }
    }
   }

   // 7n. H37: separate stream start, completed answer, refusal/error and retry; no false MODEL_ANSWERED.
   {
    var h37Now = new DateTime(2026, 12, 28, 12, 30, 0, DateTimeKind.Local).ToUniversalTime();
    string H37Stamp(DateTime utc) => utc.ToLocalTime().ToString("MMdd HH:mm:ss");
    BetaLogSummary H37Parse(params string[] lines) {
     var s = new BetaLogSummary();
     BetaLogAnalyzer.ParseTextInto(s, string.Join("\n", lines) + "\n", h37Now);
     return s;
    }
    BetaStatusVerdict H37Eval(BetaLogSummary s) => BetaStatusEngine.Evaluate(new BetaStatusInput { NowUtc = h37Now, BetaEnabled = true, Logs = s });
    string stampH = H37Stamp(h37Now.AddSeconds(-2));
    var h37HeadersOnly = H37Parse($"I{stampH} 1 streamGenerateContent https://daily-cloudcode-pa.googleapis.com/v1internal HTTP 200 Response headers");
    var vHeadersOnly = H37Eval(h37HeadersOnly);
    Check(!h37HeadersOnly.LastAnswerUtc.HasValue && h37HeadersOnly.LastStreamStartUtc.HasValue &&
          vHeadersOnly.Code == "STREAM_STARTED" && vHeadersOnly.Tone == BetaStatusTone.Wait,
     "H37: 200 response headers alone are stream start, not a completed answer");
    var h37HeadersEof = H37Parse(
     $"I{H37Stamp(h37Now.AddSeconds(-3))} 1 streamGenerateContent https://daily-cloudcode-pa.googleapis.com/v1internal HTTP 200 Response headers",
     $"I{H37Stamp(h37Now.AddSeconds(-1))} 1 machine_generate.go:599] Run: attempt 1 failed (stream reading error: unexpected EOF), retrying in 4s");
    var vHeadersEof = H37Eval(h37HeadersEof);
    Check(!h37HeadersEof.LastAnswerUtc.HasValue && h37HeadersEof.LastStreamStartUtc.HasValue && h37HeadersEof.LastStreamDropUtc.HasValue &&
          vHeadersEof.Code == "STREAM_DROPPED" && vHeadersEof.Tone == BetaStatusTone.Action,
     "H37: 200 headers followed by EOF is a dropped stream, never MODEL_ANSWERED");
    var h37E403 = H37Parse($"I{stampH} 1 streamGenerateContent completed HTTP 403");
    var v403 = H37Eval(h37E403);
    Check(!h37E403.LastAnswerUtc.HasValue && h37E403.LastHttp403Utc.HasValue && v403.Code == "HTTP_403_FORBIDDEN" && v403.Tone == BetaStatusTone.Action,
     "H37: HTTP 403 is classified as access denied without a completed answer");
    var h37E404 = H37Parse($"I{stampH} 1 streamGenerateContent completed HTTP 404 NOT_FOUND");
    var v404 = H37Eval(h37E404);
    Check(!h37E404.LastAnswerUtc.HasValue && h37E404.LastRpc404Utc.HasValue && v404.Code == "RPC_404" && v404.Tone == BetaStatusTone.Action,
     "H37: HTTP 404 is classified as RPC_404 without a completed answer");
    var h37E429 = H37Parse($"I{stampH} 1 streamGenerateContent completed HTTP 429 RESOURCE_EXHAUSTED");
    var v429 = H37Eval(h37E429);
    Check(!h37E429.LastAnswerUtc.HasValue && h37E429.LastQuota429Utc.HasValue && v429.Code == "SERVER_429_QUOTA" && v429.Tone == BetaStatusTone.Action,
     "H37: HTTP 429/RESOURCE_EXHAUSTED is quota error without a completed answer");
    var h37ESafety = H37Parse($"I{stampH} 1 streamGenerateContent completed SAFETY PROHIBITED_CONTENT");
    var vSafety = H37Eval(h37ESafety);
    Check(!h37ESafety.LastAnswerUtc.HasValue && h37ESafety.LastSafetyBlockUtc.HasValue && vSafety.Code == "SAFETY_BLOCK" && vSafety.Tone == BetaStatusTone.Action,
     "H37: safety refusal is classified before completion and never counted as answer");
    var h37AnsAfterErr = H37Parse(
     $"I{H37Stamp(h37Now.AddSeconds(-3))} 1 streamGenerateContent completed HTTP 429 RESOURCE_EXHAUSTED",
     $"I{H37Stamp(h37Now.AddSeconds(-1))} 1 streamGenerateContent https://cloudcode-pa.googleapis.com completed HTTP 200");
    var vAnsAfterErr = H37Eval(h37AnsAfterErr);
    Check(h37AnsAfterErr.LastAnswerUtc.HasValue && h37AnsAfterErr.LastQuota429Utc.HasValue && vAnsAfterErr.Code == "MODEL_ANSWERED" && vAnsAfterErr.Tone == BetaStatusTone.Ok,
     "H37: a later completed answer after an earlier error yields MODEL_ANSWERED");
    string sameStamp = H37Stamp(h37Now.AddSeconds(-1));
    var h37SameAnsErr = H37Parse(
     $"I{sameStamp} 1 streamGenerateContent https://cloudcode-pa.googleapis.com completed HTTP 200",
     $"I{sameStamp} 1 streamGenerateContent completed HTTP 429 RESOURCE_EXHAUSTED");
    var vSameAnsErr = H37Eval(h37SameAnsErr);
    Check(vSameAnsErr.Code == "SERVER_429_QUOTA" && vSameAnsErr.Tone == BetaStatusTone.Action,
     "H37: same-timestamp error after answer is not hidden behind MODEL_ANSWERED");
    var h37SameErrAns = H37Parse(
     $"I{sameStamp} 1 streamGenerateContent completed HTTP 429 RESOURCE_EXHAUSTED",
     $"I{sameStamp} 1 streamGenerateContent https://cloudcode-pa.googleapis.com completed HTTP 200");
    var vSameErrAns = H37Eval(h37SameErrAns);
    Check(vSameErrAns.Code == "MODEL_ANSWERED" && vSameErrAns.Tone == BetaStatusTone.Ok,
     "H37: same-timestamp answer after error yields MODEL_ANSWERED");
    var h37SameAnsSafety = H37Parse(
     $"I{sameStamp} 1 streamGenerateContent https://cloudcode-pa.googleapis.com completed HTTP 200",
     $"I{sameStamp} 1 streamGenerateContent completed SAFETY PROHIBITED_CONTENT");
    var vSameAnsSafety = H37Eval(h37SameAnsSafety);
    Check(vSameAnsSafety.Code == "SAFETY_BLOCK" && vSameAnsSafety.Tone == BetaStatusTone.Action,
     "H37: same-timestamp safety event after answer is not hidden");
    var h37SameHeadersEof = H37Parse(
     $"I{sameStamp} 1 streamGenerateContent https://daily-cloudcode-pa.googleapis.com/v1internal HTTP 200 Response headers",
     $"I{sameStamp} 1 machine_generate.go:599] Run: attempt 1 failed (stream reading error: unexpected EOF)");
    var vSameHeadersEof = H37Eval(h37SameHeadersEof);
    Check(vSameHeadersEof.Code == "STREAM_DROPPED" && vSameHeadersEof.Tone == BetaStatusTone.Action && !h37SameHeadersEof.LastAnswerUtc.HasValue,
     "H37: same-timestamp headers followed by EOF is dropped stream without answer");
    var h37Retry = H37Parse($"I{stampH} 1 streamGenerateContent completed failed, retrying in 4s");
    var vRetry = H37Eval(h37Retry);
    Check(!h37Retry.LastAnswerUtc.HasValue && vRetry.Code != "MODEL_ANSWERED",
     "H37: retry/failed line containing completed does not produce MODEL_ANSWERED");
    var h37AnswerAfterSameError = H37Parse(
     $"I{H37Stamp(h37Now.AddSeconds(-2))} 1 streamGenerateContent completed HTTP 404 NOT_FOUND",
     $"I{H37Stamp(h37Now.AddSeconds(-1))} 1 streamGenerateContent https://cloudcode-pa.googleapis.com completed HTTP 200");
    var vAnswerAfterSameError = H37Eval(h37AnswerAfterSameError);
    Check(vAnswerAfterSameError.Code == "MODEL_ANSWERED" && vAnswerAfterSameError.Tone == BetaStatusTone.Ok,
     "H37: answer after earlier 404 restores MODEL_ANSWERED");
    bool prevH37En = L.En;
    try {
     L.En = false;
     var h37Table = new[] {
      (v: vHeadersOnly, code: "STREAM_STARTED", action: "none"),
      (v: vHeadersEof, code: "STREAM_DROPPED", action: "none"),
      (v: v403, code: "HTTP_403_FORBIDDEN", action: "check_account"),
      (v: v404, code: "RPC_404", action: "none"),
      (v: v429, code: "SERVER_429_QUOTA", action: "none"),
      (v: vSafety, code: "SAFETY_BLOCK", action: "none"),
      (v: vAnsAfterErr, code: "MODEL_ANSWERED", action: "none")
     };
     foreach (var row in h37Table) {
      string ruTitle = BetaStatusLocalizer.Title(row.v);
      string ruDetail = BetaStatusLocalizer.Detail(row.v);
      Check(row.v.Code == row.code && row.v.SuggestedAction == row.action &&
            !string.IsNullOrWhiteSpace(ruTitle) && !string.IsNullOrWhiteSpace(ruDetail) &&
            !string.Equals(ruTitle, row.v.Title, StringComparison.Ordinal) && !string.Equals(ruDetail, row.v.Detail, StringComparison.Ordinal),
       "H37: RU title/detail and suggested action agree for " + row.code);
     }
    } finally { L.En = prevH37En; }
   }

   // 7o. H38: BetaCompactLog keeps compact file <=65536 bytes with next-record accounting, valid UTF-8, ring<=400, write error visible.
   {
    string h38Root = Path.Combine(Path.GetTempPath(), "agdns-h38-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(h38Root);
    try {
     var strictUtf8 = new UTF8Encoding(false, true);
     foreach (int initialSize in new[] { 65535, 65536, 65537 }) {
      string path = Path.Combine(h38Root, "boundary-" + initialSize + ".log");
      File.WriteAllBytes(path, Encoding.ASCII.GetBytes(new string('x', initialSize)));
      var log = new BetaCompactLog(path);
      log.Append("INFO", "next-" + initialSize);
      byte[] bytes = File.ReadAllBytes(path);
      string decoded = strictUtf8.GetString(bytes);
      Check(bytes.Length <= BetaCompactLog.MaxFileBytes && bytes.Length > 0 && log.LastWriteError == null &&
            decoded.Contains("next-" + initialSize, StringComparison.Ordinal),
       "H38: compact append accounts for next record at existing " + initialSize + " bytes (final=" + bytes.Length + ")");
     }
     string fitPath = Path.Combine(h38Root, "exact-fit.log");
     string fitMsg = "fit-check";
     int fitPrefix = 8 + 1 + "[INFO]".Length + 1 + Encoding.UTF8.GetByteCount(fitMsg) + Encoding.UTF8.GetByteCount(Environment.NewLine);
     int fitExisting = BetaCompactLog.MaxFileBytes - fitPrefix;
     File.WriteAllBytes(fitPath, Encoding.ASCII.GetBytes(new string('x', fitExisting)));
     var fitLog = new BetaCompactLog(fitPath);
     fitLog.Append("INFO", fitMsg);
     byte[] fitBytes = File.ReadAllBytes(fitPath);
     Check(fitBytes.Length == BetaCompactLog.MaxFileBytes && fitBytes[0] == (byte)'x' && strictUtf8.GetString(fitBytes).Contains(fitMsg, StringComparison.Ordinal),
      "H38: record that exactly fits 65536 bytes is appended without rotating the existing file");
     fitLog.Append("INFO", "overflow-next");
     byte[] overBytes = File.ReadAllBytes(fitPath);
     Check(overBytes.Length <= BetaCompactLog.MaxFileBytes && overBytes[0] != (byte)'x' &&
           strictUtf8.GetString(overBytes).Contains("overflow-next", StringComparison.Ordinal),
      "H38: next record that would exceed 65536 rotates compact file to the new record");

     string cyrDir = Path.Combine(h38Root, "кириллица-папка");
     Directory.CreateDirectory(cyrDir);
     string longPath = Path.Combine(cyrDir, "длинный-журнал.log");
     var longLog = new BetaCompactLog(longPath);
     string longMsg = new string('Ж', 40000);
     longLog.Append("WARN", longMsg);
     byte[] longBytes = File.ReadAllBytes(longPath);
     string longDecoded = strictUtf8.GetString(longBytes);
     Check(longBytes.Length <= BetaCompactLog.MaxFileBytes && longBytes.Length > 60000 && longDecoded.EndsWith(Environment.NewLine, StringComparison.Ordinal) &&
           longDecoded.Contains("\u2026", StringComparison.Ordinal) && longLog.LastWriteError == null,
      "H38: one long Cyrillic line is truncated on disk to valid UTF-8 <=65536 bytes with ellipsis (final=" + longBytes.Length + ")");
     var longTail = longLog.Tail(1);
     Check(longTail.Length == 1 && longTail[0].Contains(longMsg, StringComparison.Ordinal),
      "H38: in-memory ring keeps the long entry while disk copy is bounded");

     string ringPath = Path.Combine(h38Root, "ring.log");
     var ringLog = new BetaCompactLog(ringPath);
     for (int i = 0; i < 405; i++) ringLog.Append("INFO", "ring-line-" + i);
     var ringTail = ringLog.Tail(1000);
     byte[] ringBytes = File.ReadAllBytes(ringPath);
     Check(ringTail.Length == BetaCompactLog.MaxRingLines && ringTail[0].Contains("ring-line-5", StringComparison.Ordinal) &&
           ringTail[ringTail.Length - 1].Contains("ring-line-404", StringComparison.Ordinal) &&
           ringBytes.Length <= BetaCompactLog.MaxFileBytes && ringLog.LastWriteError == null,
      "H38: ring keeps at most 400 entries and compact file stays valid <=65536 bytes");
     strictUtf8.GetString(ringBytes);

     string badPath = Path.Combine(h38Root, "directory-as-log");
     Directory.CreateDirectory(badPath);
     var badLog = new BetaCompactLog(badPath);
     badLog.Append("INFO", "write fails visibly");
     Check(!string.IsNullOrEmpty(badLog.LastWriteError) && badLog.Tail(1).Length == 1 && badLog.Tail(1)[0].Contains("write fails visibly", StringComparison.Ordinal),
      "H38: write failure is exposed through LastWriteError while the in-memory entry is kept");
    } finally {
     try { Directory.Delete(h38Root, true); } catch { }
    }
   }

   // 7p. H40: standard install discovery mirrors PatcherScanner path variants, dedupes manual/standard, ignores foreign dirs.
   {
    string h40Root = Path.Combine(Path.GetTempPath(), "agdns-h40-" + Guid.NewGuid().ToString("N"));
    string installRoot = Path.Combine(h40Root, "Install Root");
    Directory.CreateDirectory(h40Root);
    try {
     var rels = new[] {
      @"resources\bin\language_server_windows_x64.exe",
      @"resources\bin\language_server.exe",
      @"resources\bin\language_server_custom_x64.exe",
      @"resources\app\extensions\antigravity\bin\language_server_windows_x64.exe",
      @"resources\app\out\main.js",
      @"out\main.js",
      @"bin\agy.exe",
      @"resources\bin\agy.exe",
      @"agy.exe",
      @"app-1.2.3\resources\bin\language_server_windows_x64.exe"
     };
     foreach (string rel in rels) {
      string full = Path.Combine(installRoot, rel);
      Directory.CreateDirectory(Path.GetDirectoryName(full));
      File.WriteAllText(full, "fixture-" + rel, new UTF8Encoding(false));
     }
     foreach (string decoyRel in new[] { @"foreign\language_server_windows_x64.exe", @"foreign\bin\agy.exe", @"foreign\out\main.js", @"foreign\resources\bin\language_server_windows_x64.exe" }) {
      string decoy = Path.Combine(installRoot, decoyRel);
      Directory.CreateDirectory(Path.GetDirectoryName(decoy));
      File.WriteAllText(decoy, "foreign", new UTF8Encoding(false));
     }
     string foreignRoot = Path.Combine(h40Root, "Unrelated");
     Directory.CreateDirectory(Path.Combine(foreignRoot, "items"));
     File.WriteAllText(Path.Combine(foreignRoot, "items", "language_server_windows_x64.exe"), "foreign", new UTF8Encoding(false));
     string manualExe = Path.Combine(installRoot, "resources", "bin", "language_server_windows_x64.exe");
     string resolved = BetaTargetInspector.ResolveManualInstallRoot(manualExe);
     Check(!string.IsNullOrEmpty(resolved) && string.Equals(Path.GetFullPath(resolved).TrimEnd('\\'), Path.GetFullPath(installRoot).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) &&
           BetaTargetInspector.ResolveManualInstallRoot(Path.Combine(foreignRoot, "items", "language_server_windows_x64.exe")) == null,
      "H40: manual install root resolves a known exe path and rejects a foreign directory");
     var prevSeam = BetaTargetInspector.StandardInstallRootsForTest;
     try {
      BetaTargetInspector.StandardInstallRootsForTest = new[] { installRoot, installRoot + Path.DirectorySeparatorChar };
      string[] found = BetaTargetInspector.DiscoverStandardInstalls(new[] { manualExe, installRoot, installRoot.ToUpperInvariant(), installRoot + "\\" });
      string[] expected = rels.Select(rel => Path.GetFullPath(Path.Combine(installRoot, rel))).OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray();
      Check(found.Length == expected.Length && found.Distinct(StringComparer.OrdinalIgnoreCase).Count() == found.Length &&
            expected.All(p => found.Contains(p, StringComparer.OrdinalIgnoreCase)),
       "H40: discovery matches PatcherScanner path variants including language_server_windows_x64.exe, out/main.js, bin/agy.exe and legacy paths (found=" + found.Length + ")");
      Check(found.All(p => p.StartsWith(Path.GetFullPath(h40Root), StringComparison.OrdinalIgnoreCase)) &&
            found.All(p => !p.Contains("foreign", StringComparison.OrdinalIgnoreCase)) &&
            found.Count(p => p.EndsWith("language_server_windows_x64.exe", StringComparison.OrdinalIgnoreCase)) == 3,
       "H40: foreign directories are not traversed and each discovered file appears once");
      string manualAgain = BetaTargetInspector.ResolveManualInstallRoot(manualExe);
      string[] deduped = BetaTargetInspector.DiscoverStandardInstalls(new[] { manualAgain, manualAgain, manualExe });
      Check(deduped.Length == found.Length && deduped.All(p => found.Contains(p, StringComparer.OrdinalIgnoreCase)),
       "H40: manual and standard paths to the same file produce one deduplicated entry");
     } finally { BetaTargetInspector.StandardInstallRootsForTest = prevSeam; }
     string[] realDiscovery = BetaTargetInspector.DiscoverStandardInstalls(new[] { foreignRoot });
     Check(realDiscovery.All(p => !p.StartsWith(Path.GetFullPath(h40Root), StringComparison.OrdinalIgnoreCase)),
      "H40: default discovery does not scan unrelated or fixture directories");
    } finally {
     try { Directory.Delete(h40Root, true); } catch { }
    }
   }

   // 7q. H41: build watcher first poll quiet, one settled alert per change, disable/re-enable clears stale alert, TTL, no autopatch.
   {
    string h41Root = Path.Combine(Path.GetTempPath(), "agdns-h41-" + Guid.NewGuid().ToString("N"));
    string installRoot = Path.Combine(h41Root, "install");
    string clientFile = Path.Combine(installRoot, "resources", "bin", "language_server_windows_x64.exe");
    Directory.CreateDirectory(Path.GetDirectoryName(clientFile));
    File.WriteAllText(clientFile, "client-v1", new UTF8Encoding(false));
    var prevSeam = BetaTargetInspector.StandardInstallRootsForTest;
    try {
     var watcher = new BetaBuildWatcher();
     Check(watcher.Poll(new[] { clientFile }).Length == 0 && watcher.Poll(new[] { clientFile }).Length == 0,
      "H41: first poll is a silent baseline");
     File.WriteAllText(clientFile, "client-v2-changed-size", new UTF8Encoding(false));
     File.SetLastWriteTimeUtc(clientFile, DateTime.UtcNow.AddSeconds(5));
     Check(watcher.Poll(new[] { clientFile }).Length == 0, "H41: first observation of a size change is pending");
     var sizeAlerts = watcher.Poll(new[] { clientFile });
     Check(sizeAlerts.Length == 1 && sizeAlerts[0].Contains("language_server_windows_x64.exe", StringComparison.OrdinalIgnoreCase) &&
           watcher.Poll(new[] { clientFile }).Length == 0,
      "H41: size change yields exactly one settled file-change alert");
     Check(File.ReadAllText(clientFile) == "client-v2-changed-size",
      "H41: watcher never patches or rewrites the client file");
     File.SetLastWriteTimeUtc(clientFile, File.GetLastWriteTimeUtc(clientFile).AddSeconds(10));
     Check(watcher.Poll(new[] { clientFile }).Length == 0 && watcher.Poll(new[] { clientFile }).Length == 1 &&
           watcher.Poll(new[] { clientFile }).Length == 0,
      "H41: mtime-only change yields exactly one settled alert");
     watcher.Reset();
     Check(watcher.Poll(new[] { clientFile }).Length == 0 && watcher.Poll(new[] { clientFile }).Length == 0,
      "H41: reset makes the next poll a silent baseline");

     BetaTargetInspector.StandardInstallRootsForTest = new[] { installRoot };
     var settings = new AppSettings { BetaFeaturesEnabled = true, BetaBuildWatcher = true, NoSave = true };
     using (var ctrl = new BetaServiceController(null, Path.Combine(h41Root, "gate.json"))) {
      ctrl.Sync(settings);
      int gen1 = ctrl.WatchGenerationForTest;
      ctrl.InvokeWatchTickForTest(gen1); ctrl.InvokeWatchTickForTest(gen1);
      Check(ctrl.LastBuildAlerts.Length == 0, "H41: controller initial polls remain silent");
      File.WriteAllText(clientFile, "client-v3-changed-again", new UTF8Encoding(false));
      File.SetLastWriteTimeUtc(clientFile, DateTime.UtcNow.AddSeconds(20));
      ctrl.InvokeWatchTickForTest(gen1); ctrl.InvokeWatchTickForTest(gen1);
      Check(ctrl.LastBuildAlerts.Length == 1 && ctrl.Log.Tail(100).Any(l => l.Contains("Client file changed", StringComparison.Ordinal)),
       "H41: controller publishes one honest file-change alert");
      settings.BetaBuildWatcher = false;
      ctrl.Sync(settings);
      Check(ctrl.LastBuildAlerts.Length == 0, "H41: disabling watcher clears stale alert");
      settings.BetaBuildWatcher = true;
      ctrl.Sync(settings);
      int gen2 = ctrl.WatchGenerationForTest;
      ctrl.InvokeWatchTickForTest(gen2); ctrl.InvokeWatchTickForTest(gen2);
      Check(ctrl.LastBuildAlerts.Length == 0, "H41: re-enabling without a new edit shows no stale alert");
      File.WriteAllText(clientFile, "client-v4-new-edit-after-enable", new UTF8Encoding(false));
      File.SetLastWriteTimeUtc(clientFile, DateTime.UtcNow.AddSeconds(40));
      ctrl.InvokeWatchTickForTest(gen2);
      ctrl.InvokeWatchTickForTest(gen2);
      Check(ctrl.LastBuildAlerts.Length == 1 && File.ReadAllText(clientFile) == "client-v4-new-edit-after-enable",
       "H41: a new edit after re-enable alerts once and leaves the file untouched");
      ctrl.SetBuildAlertTimeForTest(DateTime.UtcNow.AddMinutes(-11));
      ctrl.ExpireBuildAlertsForTest(DateTime.UtcNow);
      Check(ctrl.LastBuildAlerts.Length == 0, "H41: published file-change alert expires after its TTL");
     }
    } finally {
     BetaTargetInspector.StandardInstallRootsForTest = prevSeam;
     try { Directory.Delete(h41Root, true); } catch { }
    }
   }

   // 7r. H44: six beta tooltips are concise action+consequence in RU/EN; direct-mode/UAC warnings stay.
   {
    bool prevH44En = L.En;
    try {
     using var h44Form = new MainForm(true);
     h44Form.Show(); System.Windows.Forms.Application.DoEvents();
     h44Form.OpenBetaForTest();
     h44Form.BetaFeaturesToggleForTest.Checked = true; System.Windows.Forms.Application.DoEvents();
     h44Form.ApplyLanguage(false); System.Windows.Forms.Application.DoEvents();
     string[] h44RuTips = {
      h44Form.BetaTooltipForTest(h44Form.BetaHideExperimentalToggleForTest),
      h44Form.BetaTooltipForTest(h44Form.BetaAutoReserveToggleForTest),
      h44Form.BetaTooltipForTest(h44Form.BetaBuildWatcherToggleForTest),
      h44Form.BetaTooltipForTest(h44Form.BetaLogsToggleForTest),
      h44Form.BetaTooltipForTest(h44Form.BetaLocalProxyToggleForTest),
      h44Form.BetaTooltipForTest(h44Form.BetaDnsRelayToggleForTest)
     };
     Check(h44RuTips.SequenceEqual(new[] {
       "Текущий мост останется подключён",
       "До 3 попыток в час. Возможен UAC",
       "Сообщать об изменениях файлов",
       "Читать журналы без изменения файлов",
       "Укажите этот адрес в приложении",
       "DNS Windows останется прежним"
      }), "H44: RU beta tooltips match concise BETA.md dictionary (got: " + string.Join(" | ", h44RuTips) + ")");
     Check(h44Form.BetaAutoReserveToggleForTest.Subtitle.Contains("UAC", StringComparison.Ordinal) &&
           h44Form.BetaProxyDirectVisibleForTest && h44Form.BetaProxyDirectLabelTextForTest.Contains("напрямую", StringComparison.OrdinalIgnoreCase),
      "H44: RU direct-mode and UAC warnings remain visible");
     h44Form.ApplyLanguage(true); System.Windows.Forms.Application.DoEvents();
     string[] h44EnTips = {
      h44Form.BetaTooltipForTest(h44Form.BetaHideExperimentalToggleForTest),
      h44Form.BetaTooltipForTest(h44Form.BetaAutoReserveToggleForTest),
      h44Form.BetaTooltipForTest(h44Form.BetaBuildWatcherToggleForTest),
      h44Form.BetaTooltipForTest(h44Form.BetaLogsToggleForTest),
      h44Form.BetaTooltipForTest(h44Form.BetaLocalProxyToggleForTest),
      h44Form.BetaTooltipForTest(h44Form.BetaDnsRelayToggleForTest)
     };
     Check(h44EnTips.SequenceEqual(new[] {
       "Keeps the current bridge connected",
       "Up to 3 tries per hour. UAC may appear",
       "Notify when app files change",
       "Read app logs without editing files",
       "Set this address in your app",
       "Windows DNS stays unchanged"
      }) && h44EnTips.All(t => t.All(c => c < 128)),
      "H44: EN beta tooltips match concise BETA.md dictionary without Cyrillic (got: " + string.Join(" | ", h44EnTips) + ")");
     Check(h44Form.BetaAutoReserveToggleForTest.Subtitle.Contains("UAC", StringComparison.Ordinal) &&
           h44Form.BetaProxyDirectVisibleForTest && h44Form.BetaProxyDirectLabelTextForTest.Contains("direct", StringComparison.OrdinalIgnoreCase),
      "H44: EN direct-mode and UAC warnings remain visible");
    } finally { L.En = prevH44En; }
   }

   // 7s. H45: input validation errors are localized with field+fix, no raw tokens/secrets/traces, entered text stays editable.
   {
    bool prevH45En = L.En;
    try {
     L.En = false;
     using var h45Form = new BetaWorkspaceForm(new AppSettings { BetaFeaturesEnabled = true, NoSave = true }, null, null);
     h45Form.SuppressBackgroundProbeForTest = true;
     h45Form.UdpWarningConfirmForTest = () => true;
     bool H45Clean(string text) => !string.IsNullOrWhiteSpace(text) && !text.Contains("BAD_") && !text.Contains("INVALID_") &&
      !text.Contains("MAX_") && !text.Contains("NON_PUBLIC") && !text.Contains("UNKNOWN_") && !text.Contains("TopSecret42") &&
      !text.Contains("P99") && !text.Contains("MADEUP");
     string h45SecretProxy = "http://user:TopSecret42@proxy.example:8080";
     h45Form.SaveProxyAndBypassForTest(h45SecretProxy, "", _ => null);
     string h45ProxyCreds = h45Form.ProxyValidationForTest;
     Check(H45Clean(h45ProxyCreds) && h45ProxyCreds.Contains("Прокси", StringComparison.Ordinal) &&
           h45ProxyCreds.Contains("пароль", StringComparison.OrdinalIgnoreCase) &&
           h45ProxyCreds.Contains("Настройки не изменены", StringComparison.Ordinal) && h45Form.UpstreamFieldForTest == h45SecretProxy,
      "H45: RU proxy password protection error names field, hides password/raw code and keeps input editable (got: " + h45ProxyCreds + ")");
     string h45BadPort = "http://user:TopSecret42@proxy.example:99999";
     h45Form.SaveProxyAndBypassForTest(h45BadPort, "");
     string h45ProxyPort = h45Form.ProxyValidationForTest;
     Check(H45Clean(h45ProxyPort) && h45ProxyPort.Contains("Прокси", StringComparison.Ordinal) &&
           h45ProxyPort.Contains("65535", StringComparison.Ordinal) && h45Form.UpstreamFieldForTest == h45BadPort,
      "H45: RU proxy port error names field, gives range and keeps input editable (got: " + h45ProxyPort + ")");
     string h45BadScheme = "ftp://user:TopSecret42@proxy.example:8080";
     h45Form.SaveProxyAndBypassForTest(h45BadScheme, "");
     string h45ProxyScheme = h45Form.ProxyValidationForTest;
     Check(H45Clean(h45ProxyScheme) && h45ProxyScheme.Contains("Прокси", StringComparison.Ordinal) &&
           h45ProxyScheme.Contains("http", StringComparison.OrdinalIgnoreCase) && h45Form.UpstreamFieldForTest == h45BadScheme,
      "H45: RU proxy scheme error names field and fix without raw token/secret (got: " + h45ProxyScheme + ")");
     string h45BadBypass = "203.0.113.0/99, 127.0.0.1, bad..domain";
     h45Form.SaveProxyAndBypassForTest("", h45BadBypass);
     string h45Bypass = h45Form.ProxyValidationForTest;
     Check(H45Clean(h45Bypass) && h45Bypass.Contains("Исключения", StringComparison.Ordinal) &&
           h45Bypass.Contains("CIDR", StringComparison.Ordinal) && h45Bypass.Contains("loopback", StringComparison.OrdinalIgnoreCase) &&
           h45Form.BypassFieldForTest == h45BadBypass,
      "H45: RU bypass errors name field/fixes, omit raw tokens and keep input editable (got: " + h45Bypass + ")");
     h45Form.CheckBypassForTest("example.com:65536");
     string h45TargetPort = h45Form.BypassCheckResultForTest;
     h45Form.CheckBypassForTest("bad..domain");
     string h45TargetHost = h45Form.BypassCheckResultForTest;
     Check(H45Clean(h45TargetPort) && h45TargetPort.Contains("Проверяемое правило", StringComparison.Ordinal) &&
           h45TargetPort.Contains("65535", StringComparison.Ordinal) &&
           H45Clean(h45TargetHost) && h45TargetHost.Contains("Проверяемое правило", StringComparison.Ordinal) &&
           h45TargetHost.Contains("корректный", StringComparison.OrdinalIgnoreCase),
      "H45: RU test-target errors name checked field and fix without raw parse codes");
     string h45Nine = "1.1.1.1, 8.8.8.8, 9.9.9.9, 1.0.0.1, 8.8.4.4, 9.9.9.10, 4.2.2.1, 4.2.2.2, 4.2.2.3";
     h45Form.SaveDnsPoolForTest(h45Nine);
     string h45NineMsg = h45Form.DnsValidationTextForTest;
     Check(H45Clean(h45NineMsg) && h45NineMsg.Contains("DNS-серверы", StringComparison.Ordinal) &&
           h45NineMsg.Contains("8", StringComparison.Ordinal) && h45NineMsg.Contains("удалите", StringComparison.OrdinalIgnoreCase) &&
           h45Form.DnsPoolFieldForTest == h45Nine,
      "H45: RU ninth server error names field, explains 8-server limit and keeps input editable (got: " + h45NineMsg + ")");
     string h45BadPool = "127.0.0.1, not-a-server";
     h45Form.SaveDnsPoolForTest(h45BadPool);
     string h45BadPoolMsg = h45Form.DnsValidationTextForTest;
     Check(H45Clean(h45BadPoolMsg) && h45BadPoolMsg.Contains("DNS-серверы", StringComparison.Ordinal) &&
           h45BadPoolMsg.Contains("публичным", StringComparison.OrdinalIgnoreCase) &&
           h45BadPoolMsg.Contains("проверьте", StringComparison.OrdinalIgnoreCase) &&
           h45Form.DnsPoolFieldForTest == h45BadPool && !h45BadPoolMsg.Contains("not-a-server", StringComparison.Ordinal),
      "H45: RU invalid pool entries name field/fixes without echoing bad token and keep input editable (got: " + h45BadPoolMsg + ")");
     h45Form.SaveDnsPoolForTest("1.1.1.1", order: "P99, P9", disabled: "MADEUP");
     string h45UnknownMsg = h45Form.DnsValidationTextForTest;
     Check(H45Clean(h45UnknownMsg) && h45UnknownMsg.Contains("DNS-серверы", StringComparison.Ordinal) &&
           h45UnknownMsg.Contains("неизвестный код", StringComparison.OrdinalIgnoreCase) &&
           h45UnknownMsg.Contains("Приоритеты", StringComparison.Ordinal) && h45UnknownMsg.Contains("Заблокированные", StringComparison.Ordinal) &&
           h45Form.DnsOrderFieldForTest == "P99, P9" && h45Form.DnsDisabledFieldForTest == "MADEUP",
      "H45: RU unknown provider code names both fields and fix without raw codes, keeping inputs editable (got: " + h45UnknownMsg + ")");

     L.En = true;
     h45Form.SaveProxyAndBypassForTest(h45BadPort, "");
     string h45EnProxy = h45Form.ProxyValidationForTest;
     h45Form.SaveProxyAndBypassForTest("", h45BadBypass);
     string h45EnBypass = h45Form.ProxyValidationForTest;
     h45Form.SaveDnsPoolForTest(h45Nine);
     string h45EnNine = h45Form.DnsValidationTextForTest;
     h45Form.SaveDnsPoolForTest("1.1.1.1", order: "P99", disabled: "");
     string h45EnUnknown = h45Form.DnsValidationTextForTest;
     Check(H45Clean(h45EnProxy) && h45EnProxy.StartsWith("Proxy:", StringComparison.Ordinal) &&
           h45EnProxy.Contains("1 to 65535", StringComparison.Ordinal) && h45Form.UpstreamFieldForTest == h45BadPort &&
           H45Clean(h45EnBypass) && h45EnBypass.StartsWith("Bypass:", StringComparison.Ordinal) &&
           H45Clean(h45EnNine) && h45EnNine.StartsWith("DNS servers:", StringComparison.Ordinal) &&
           h45EnNine.Contains("at most 8", StringComparison.OrdinalIgnoreCase) && h45Form.DnsPoolFieldForTest == h45Nine &&
           H45Clean(h45EnUnknown) && h45EnUnknown.StartsWith("DNS servers:", StringComparison.Ordinal) &&
           h45EnUnknown.Contains("unknown ID", StringComparison.OrdinalIgnoreCase),
      "H45: EN input errors match RU clarity, name fields/fixes and keep entered text editable");
    } finally { L.En = prevH45En; }
   }

   // 7t. H46: focus/tab reachability, section drafts/scroll, error field visible above footer, Esc does not save.
   {
    var h46Settings = new AppSettings { BetaFeaturesEnabled = true, NoSave = true };
    using (var h46Form = new BetaWorkspaceForm(h46Settings, null, null)) {
     h46Form.SuppressBackgroundProbeForTest = true;
     h46Form.PrepareForCapture();
     h46Form.Show(); System.Windows.Forms.Application.DoEvents();
     h46Form.SetDraftFieldsForTest("http://draft-proxy.example:8080", "draft.example:443", "test.example:443",
      "1.1.1.1, https://dns.example.org/dns-query", "P9, P6", "custom-doh-dns.example.org", @"C:\Draft\Antigravity");
     for (int sec = 1; sec <= 5; sec++) {
      h46Form.ToggleSectionForTest(sec); System.Windows.Forms.Application.DoEvents();
     }
     h46Form.ToggleSectionForTest(1); System.Windows.Forms.Application.DoEvents();
     Check(h46Form.UpstreamFieldForTest == "http://draft-proxy.example:8080" && h46Form.BypassFieldForTest == "draft.example:443" &&
           h46Form.DnsPoolFieldForTest == "1.1.1.1, https://dns.example.org/dns-query" &&
           h46Form.DnsOrderFieldForTest == "P9, P6" && h46Form.DnsDisabledFieldForTest == "custom-doh-dns.example.org" &&
           h46Settings.BetaUpstreamProxyProtected == "" && h46Settings.BetaDirectBypassRules == "" &&
           h46Settings.BetaCustomDnsPool == "" && h46Settings.BetaDnsProviderOrder == "" && h46Settings.BetaDisabledDnsProviders == "" &&
           h46Settings.BetaManualInstalls.Count == 0 && !h46Form.Changed,
      "H46: switching all sections preserves draft text in every section and saves nothing");

     // Error field and message stay visible above the footer even after scrolling down.
     h46Form.ToggleSectionForTest(2); System.Windows.Forms.Application.DoEvents();
     h46Form.ScrollBodyToBottomForTest();
     h46Form.SaveDnsPoolForTest("1.1.1.1, 8.8.8.8, 9.9.9.9, 1.0.0.1, 8.8.4.4, 9.9.9.10, 4.2.2.1, 4.2.2.2, 4.2.2.3");
     System.Windows.Forms.Application.DoEvents();
     var h46BodyRect = h46Form.BodyClientRectangleForTest;
     var h46FieldRect = h46Form.ControlBoundsInBodyForTest(h46Form.DnsPoolBoxForTest);
     var h46LabelRect = h46Form.ControlBoundsInBodyForTest(h46Form.DnsValidationLabelForTest);
     Check(h46FieldRect.Top >= 0 && h46FieldRect.Bottom <= h46BodyRect.Height &&
           h46LabelRect.Top >= 0 && h46LabelRect.Bottom <= h46BodyRect.Height &&
           h46Form.FooterBoundsForTest.Top >= 0,
      "H46: after DNS input error the offending field and message scrolled above the bottom panel (field=" + h46FieldRect + ", label=" + h46LabelRect + ", body=" + h46BodyRect + ")");
     Check(h46Form.DnsPoolFieldForTest == "1.1.1.1, 8.8.8.8, 9.9.9.9, 1.0.0.1, 8.8.4.4, 9.9.9.10, 4.2.2.1, 4.2.2.2, 4.2.2.3",
      "H46: error keeps the invalid input text available for correction");

     // Every active button/header is a tab stop and reachable forward/backward.
     var h46All = new List<System.Windows.Forms.Control>();
     void H46Walk(System.Windows.Forms.Control parent) {
      foreach (System.Windows.Forms.Control c in parent.Controls) { h46All.Add(c); if (c.HasChildren) H46Walk(c); }
     }
     H46Walk(h46Form);
     var h46Buttons = h46All.Where(c => c.Visible && c.Enabled && c.TabStop &&
      (c is PillButton || c is LinkRow || c is ToggleRow || c.AccessibleRole == System.Windows.Forms.AccessibleRole.PushButton)).ToList();
     bool h46TabsOkay = h46Buttons.Count >= 6 && h46Buttons.All(b => b.TabStop);
     if (h46TabsOkay && h46Buttons.Count > 0) {
      System.Windows.Forms.Control start = h46Buttons[0];
      h46Form.ActiveControl = start;
      var seenFwd = new HashSet<System.Windows.Forms.Control> { start };
      System.Windows.Forms.Control cur = start;
      for (int guard = 0; guard < h46Buttons.Count * 8 + 20; guard++) {
       if (!h46Form.SelectNextControl(cur, true, true, true, true)) break;
       cur = h46Form.ActiveControl;
       if (cur == null) break;
       seenFwd.Add(cur);
       if (cur == start) break;
      }
      h46Form.ActiveControl = start;
      var seenBack = new HashSet<System.Windows.Forms.Control> { start };
      cur = start;
      for (int guard = 0; guard < h46Buttons.Count * 8 + 20; guard++) {
       if (!h46Form.SelectNextControl(cur, false, true, true, true)) break;
       cur = h46Form.ActiveControl;
       if (cur == null) break;
       seenBack.Add(cur);
       if (cur == start) break;
      }
      h46TabsOkay = h46Buttons.All(b => seenFwd.Contains(b) && seenBack.Contains(b));
     }
     Check(h46TabsOkay, "H46: Tab and Shift+Tab reach every active button and section header (count=" + h46Buttons.Count + ")");
     h46Form.ConfirmDiscardForTest = () => true;
     h46Form.Close();
    }

    // Esc closes without applying drafts.
    var h46EscSettings = new AppSettings { BetaFeaturesEnabled = true, NoSave = true };
    using (var h46Esc = new BetaWorkspaceForm(h46EscSettings, null, null)) {
     h46Esc.SuppressBackgroundProbeForTest = true;
     h46Esc.ConfirmDiscardForTest = () => true;
     h46Esc.PrepareForCapture();
     h46Esc.Show(); System.Windows.Forms.Application.DoEvents();
     h46Esc.ToggleSectionForTest(1); System.Windows.Forms.Application.DoEvents();
     h46Esc.SetDraftFieldsForTest("http://never-save.example:8080", "never-save.example:443", "check.example:443",
      "1.1.1.1", "P9", "P6", @"C:\Never\Save");
     bool handled = h46Esc.DispatchKeyForTest(System.Windows.Forms.Keys.Escape);
     System.Windows.Forms.Application.DoEvents();
     Check(handled && (h46Esc.IsDisposed || !h46Esc.Visible) && !h46Esc.Changed &&
           h46EscSettings.BetaUpstreamProxyProtected == "" && h46EscSettings.BetaDirectBypassRules == "" &&
           h46EscSettings.BetaCustomDnsPool == "" && h46EscSettings.BetaDnsProviderOrder == "" && h46EscSettings.BetaDisabledDnsProviders == "",
      "H46: Esc closes without applying or saving drafted settings");
    }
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
    string h49LegacyPath = "C:\\Пользователи\\Иван Тестов\\AppData\\Local\\AntigravityDnsUnlocker\\beta-web-ext <&>\"quoted\"";
    string h49Browser = "Chrome / Edge / Яндекс <&>\"quoted\"";
    string h49Encoded = "Chrome / Edge / Яндекс &lt;&amp;&gt;&quot;quoted&quot;";
    string h49Ru = BetaBrowserExtension.GenerateOfflineSetupGuideHtmlForFixture("ru", h49Browser, h49LegacyPath);
    string h49En = BetaBrowserExtension.GenerateOfflineSetupGuideHtmlForFixture("en", h49Browser, h49LegacyPath);
    bool H49Safe(string html) =>
     html.StartsWith("<!doctype html>", StringComparison.OrdinalIgnoreCase) &&
     html.Contains("default-src 'none'") && html.Contains("style-src 'unsafe-inline'") &&
     html.Contains("overflow-wrap:anywhere") && html.Contains("@media (max-width:420px)") &&
     !html.Contains("<script", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("<iframe", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("<form", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("<a ", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("href=", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("http://", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("https://", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("chrome://", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("edge://", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("browser://", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("@import", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("url(", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("onclick", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("onload", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("C:\\", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("AppData", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("Иван Тестов", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains("AntigravityDnsUnlocker", StringComparison.OrdinalIgnoreCase) &&
     !html.Contains(h49LegacyPath, StringComparison.Ordinal) &&
     !html.Contains(BetaBrowserExtension.DefaultExtensionDir, StringComparison.OrdinalIgnoreCase) &&
     !html.Contains(h49Browser, StringComparison.Ordinal) &&
     html.Contains(h49Encoded, StringComparison.Ordinal);
    Check(H49Safe(h49Ru) && h49Ru.Contains("<html lang=\"ru\">") &&
          h49Ru.Contains("Снятие прежнего расширения AGDNS") && h49Ru.Contains("Порядок снятия") &&
          h49Ru.Contains("меню браузера") && h49Ru.Contains("Browser Inject") &&
          h49Ru.Contains("Удалить файлы") && h49Ru.Contains("Отвязать расширение") &&
          h49Ru.Contains("Отмена") && h49Ru.Contains("вручную") &&
          !h49Ru.Contains("Removal steps") && !h49Ru.Contains("Установите"),
     "H49: RU guide localizes removal steps, Browser Inject distinction, cancel/manual check, excludes paths and escapes HTML");
    Check(H49Safe(h49En) && h49En.Contains("<html lang=\"en\">") &&
          h49En.Contains("Removing an earlier AGDNS extension") && h49En.Contains("Removal steps") &&
          h49En.Contains("browser menu") && h49En.Contains("Browser Inject") &&
          h49En.Contains("Remove files") && h49En.Contains("Unlink extension") &&
          h49En.Contains("Cancel") && h49En.Contains("manually") &&
          !h49En.Contains("Порядок снятия") && !h49En.Contains("Install the"),
     "H49: EN guide localizes removal steps, Browser Inject distinction, cancel/manual check, excludes paths and escapes HTML");
    Check(BetaBrowserExtension.ParseNativeMessage(Encoding.UTF8.GetBytes("{\"type\":\"status\"}")).Ok &&
          !BetaBrowserExtension.ParseNativeMessage(Encoding.UTF8.GetBytes("{\"type\":\"status\",\"extra\":1}")).Ok &&
          !BetaBrowserExtension.ParseNativeMessage(new byte[BetaBrowserExtension.MaxNativeFrameBytes + 1]).Ok,
     "Beta242: native message schema rejects unknown fields and oversize frames");

    // H48: receipt-verified cleanup, missing/invalid receipts, and fake-registry unlink (no real HKCU).
    {
     string h48Root = Path.Combine(Path.GetTempPath(), "agdns-h48-" + Guid.NewGuid().ToString("N"));
     Directory.CreateDirectory(h48Root);
     try {
      string H48Sha(byte[] b) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(b));
      string H48Json(Dictionary<string, string> m) => System.Text.Json.JsonSerializer.Serialize(m);

      // Exact receipt match removes only verified files, then repeated call is already absent.
      string h48Exact = Path.Combine(h48Root, "exact");
      Directory.CreateDirectory(h48Exact);
      byte[] h48Manifest = Encoding.UTF8.GetBytes("{\"manifest_version\":3}");
      byte[] h48Worker = Encoding.UTF8.GetBytes("// original worker");
      File.WriteAllBytes(Path.Combine(h48Exact, "manifest.json"), h48Manifest);
      File.WriteAllBytes(Path.Combine(h48Exact, "worker.js"), h48Worker);
      File.WriteAllText(Path.Combine(h48Exact, "receipt.json"), H48Json(new Dictionary<string, string> {
       ["manifest.json"] = H48Sha(h48Manifest), ["worker.js"] = H48Sha(h48Worker)
      }));
      var h48RemExact = BetaBrowserExtension.RemoveExtensionFiles(h48Exact);
      Check(h48RemExact.Ok && h48RemExact.Message == "OK" && !Directory.Exists(h48Exact),
       "H48: exact receipt match removes only verified AGDNS files and empty folder");
      var h48RemAgain = BetaBrowserExtension.RemoveExtensionFiles(h48Exact);
      Check(h48RemAgain.Ok && h48RemAgain.Message == "ALREADY_ABSENT",
       "H48: repeated removal after cleanup reports ALREADY_ABSENT");

      // Modified tracked file, foreign receipt key, outside file and untracked file are all preserved.
      string h48Keep = Path.Combine(h48Root, "keep");
      Directory.CreateDirectory(h48Keep);
      string h48Outside = Path.Combine(h48Root, "outside.txt");
      File.WriteAllText(h48Outside, "outside");
      File.WriteAllBytes(Path.Combine(h48Keep, "manifest.json"), h48Manifest);
      File.WriteAllText(Path.Combine(h48Keep, "worker.js"), "edited by user");
      File.WriteAllText(Path.Combine(h48Keep, "notes.txt"), "foreign notes");
      File.WriteAllText(Path.Combine(h48Keep, "receipt.json"), H48Json(new Dictionary<string, string> {
       ["manifest.json"] = H48Sha(h48Manifest),
       ["worker.js"] = H48Sha(h48Worker),
       ["../outside.txt"] = H48Sha(Encoding.UTF8.GetBytes("outside"))
      }));
      var h48RemKeep = BetaBrowserExtension.RemoveExtensionFiles(h48Keep);
      string h48KeepReceipt = File.ReadAllText(Path.Combine(h48Keep, "receipt.json"));
      Check(!h48RemKeep.Ok && h48RemKeep.Message.StartsWith("MODIFIED_FILES_RETAINED:", StringComparison.Ordinal) &&
            h48RemKeep.Message.Contains("worker.js", StringComparison.Ordinal) &&
            !File.Exists(Path.Combine(h48Keep, "manifest.json")) &&
            File.ReadAllText(Path.Combine(h48Keep, "worker.js")) == "edited by user" &&
            File.ReadAllText(Path.Combine(h48Keep, "notes.txt")) == "foreign notes" &&
            File.ReadAllText(h48Outside) == "outside" &&
            h48KeepReceipt.Contains("worker.js", StringComparison.Ordinal) &&
            h48KeepReceipt.Contains("../outside.txt", StringComparison.Ordinal) &&
            !h48KeepReceipt.Contains("manifest.json", StringComparison.Ordinal),
       "H48: modified tracked file, untracked file and foreign receipt key are preserved; only verified file is removed");
      var h48RemKeepAgain = BetaBrowserExtension.RemoveExtensionFiles(h48Keep);
      Check(!h48RemKeepAgain.Ok && h48RemKeepAgain.Message.Contains("worker.js", StringComparison.Ordinal) &&
            File.ReadAllText(Path.Combine(h48Keep, "worker.js")) == "edited by user" &&
            File.ReadAllText(Path.Combine(h48Keep, "notes.txt")) == "foreign notes" &&
            File.ReadAllText(h48Outside) == "outside" &&
            File.ReadAllText(Path.Combine(h48Keep, "receipt.json")) == h48KeepReceipt,
       "H48: repeated removal keeps modified/foreign data and receipt unchanged");

      // Receipt key casing must match the exact generated filename.
      string h48Case = Path.Combine(h48Root, "case");
      Directory.CreateDirectory(h48Case);
      File.WriteAllBytes(Path.Combine(h48Case, "worker.js"), h48Worker);
      File.WriteAllText(Path.Combine(h48Case, "receipt.json"), H48Json(new Dictionary<string, string> {
       ["Worker.js"] = H48Sha(h48Worker)
      }));
      var h48RemCase = BetaBrowserExtension.RemoveExtensionFiles(h48Case);
      Check(!h48RemCase.Ok && h48RemCase.Message.Contains("Worker.js", StringComparison.Ordinal) &&
            File.Exists(Path.Combine(h48Case, "worker.js")) && File.Exists(Path.Combine(h48Case, "receipt.json")),
       "H48: receipt key with non-canonical case does not authorize deletion");

      // Missing receipt must not delete anything.
      string h48NoReceipt = Path.Combine(h48Root, "noreceipt");
      Directory.CreateDirectory(h48NoReceipt);
      File.WriteAllText(Path.Combine(h48NoReceipt, "manifest.json"), "agdn-or-old");
      File.WriteAllText(Path.Combine(h48NoReceipt, "user.txt"), "foreign");
      var h48RemNo = BetaBrowserExtension.RemoveExtensionFiles(h48NoReceipt);
      Check(!h48RemNo.Ok && h48RemNo.Message == "RECEIPT_MISSING" &&
            File.ReadAllText(Path.Combine(h48NoReceipt, "manifest.json")) == "agdn-or-old" &&
            File.ReadAllText(Path.Combine(h48NoReceipt, "user.txt")) == "foreign",
       "H48: missing receipt preserves all files and reports RECEIPT_MISSING");

      // Empty or malformed receipt is invalid and preserves the tracked file and receipt content.
      string h48BadReceipt = Path.Combine(h48Root, "badreceipt");
      Directory.CreateDirectory(h48BadReceipt);
      File.WriteAllText(Path.Combine(h48BadReceipt, "manifest.json"), "agdn-or-old");
      File.WriteAllText(Path.Combine(h48BadReceipt, "receipt.json"), "{}");
      var h48RemBad = BetaBrowserExtension.RemoveExtensionFiles(h48BadReceipt);
      Check(!h48RemBad.Ok && h48RemBad.Message == "RECEIPT_INVALID" &&
            File.ReadAllText(Path.Combine(h48BadReceipt, "manifest.json")) == "agdn-or-old" &&
            File.ReadAllText(Path.Combine(h48BadReceipt, "receipt.json")) == "{}",
       "H48: empty receipt is rejected without deleting files");
      File.WriteAllText(Path.Combine(h48BadReceipt, "receipt.json"), "{");
      var h48RemBad2 = BetaBrowserExtension.RemoveExtensionFiles(h48BadReceipt);
      Check(!h48RemBad2.Ok && h48RemBad2.Message == "RECEIPT_INVALID" &&
            File.ReadAllText(Path.Combine(h48BadReceipt, "manifest.json")) == "agdn-or-old" &&
            File.ReadAllText(Path.Combine(h48BadReceipt, "receipt.json")) == "{",
       "H48: malformed receipt is rejected without deleting files");

      // Native-host unlink uses only an in-memory dictionary, never real HKCU.
      string h48Own = Path.Combine(h48Root, "native-host.json");
      string h48ChromeKey = @"Software\Google\Chrome\NativeMessagingHosts\" + BetaBrowserExtension.NativeHostName;
      string h48EdgeKey = @"Software\Microsoft\Edge\NativeMessagingHosts\" + BetaBrowserExtension.NativeHostName;
      var h48EmptyRegistry = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
      var h48Absent = BetaBrowserExtension.UnregisterNativeHostHkcuDetailedForTest(h48Own, h48EmptyRegistry);
      Check(h48Absent.Ok && h48Absent.Code == "ALREADY_ABSENT" && h48Absent.Removed == 0 &&
            h48Absent.ForeignKept == 0 && h48EmptyRegistry.Count == 0,
       "H48: absent native-host bindings report ALREADY_ABSENT without touching registry");
      var h48OwnRegistry = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {
       [h48ChromeKey] = h48Own.ToUpperInvariant(),
       [h48EdgeKey] = h48Own.ToLowerInvariant()
      };
      var h48RemOwn = BetaBrowserExtension.UnregisterNativeHostHkcuDetailedForTest(h48Own, h48OwnRegistry);
      Check(h48RemOwn.Ok && h48RemOwn.Code == "REMOVED" && h48RemOwn.Removed == 2 &&
            h48RemOwn.ForeignKept == 0 && h48OwnRegistry.Count == 0,
       "H48: unlink removes only own Chrome/Edge bindings by canonical path");
      var h48RemOwnAgain = BetaBrowserExtension.UnregisterNativeHostHkcuDetailedForTest(h48Own, h48OwnRegistry);
      Check(h48RemOwnAgain.Ok && h48RemOwnAgain.Code == "ALREADY_ABSENT" && h48RemOwnAgain.Removed == 0,
       "H48: repeated unlink is idempotent and reports ALREADY_ABSENT");
      var h48ForeignRegistry = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {
       [h48ChromeKey] = @"C:\Other\foreign.json",
       [h48EdgeKey] = h48Own
      };
      var h48Mixed = BetaBrowserExtension.UnregisterNativeHostHkcuDetailedForTest(h48Own, h48ForeignRegistry);
      Check(h48Mixed.Ok && h48Mixed.Code == "REMOVED_WITH_FOREIGN_KEPT" && h48Mixed.Removed == 1 &&
            h48Mixed.ForeignKept == 1 && h48ForeignRegistry.Count == 1 &&
            h48ForeignRegistry[h48ChromeKey] == @"C:\Other\foreign.json",
       "H48: unlink removes own binding while preserving foreign binding");
      var h48MixedAgain = BetaBrowserExtension.UnregisterNativeHostHkcuDetailedForTest(h48Own, h48ForeignRegistry);
      Check(!h48MixedAgain.Ok && h48MixedAgain.Code == "FOREIGN_KEPT" && h48MixedAgain.Removed == 0 &&
            h48MixedAgain.ForeignKept == 1 && h48ForeignRegistry.Count == 1 &&
            h48ForeignRegistry[h48ChromeKey] == @"C:\Other\foreign.json",
       "H48: repeated unlink preserves foreign binding and reports FOREIGN_KEPT");
      var h48EnvRegistry = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {
       [h48ChromeKey] = @"%LOCALAPPDATA%\Beta\native-host.json"
      };
      var h48Env = BetaBrowserExtension.UnregisterNativeHostHkcuDetailedForTest(h48Own, h48EnvRegistry);
      Check(!h48Env.Ok && h48Env.Code == "FOREIGN_KEPT" && h48Env.ForeignKept == 1 &&
            h48EnvRegistry[h48ChromeKey] == @"%LOCALAPPDATA%\Beta\native-host.json",
       "H48: environment-expanded foreign binding is preserved");

      // Native-messaging frames: ping/status stay read-only, proxy mode is refused, legacy args rejected.
      string h48ExtId = new string('a', 32);
      using var h48In = new MemoryStream();
      BetaBrowserExtension.WriteLengthPrefixedFrame(h48In, new { type = "ping" });
      BetaBrowserExtension.WriteLengthPrefixedFrame(h48In, new { type = "status" });
      BetaBrowserExtension.WriteLengthPrefixedFrame(h48In, new { type = "set_mode", mode = "proxy" });
      BetaBrowserExtension.WriteLengthPrefixedFrame(h48In, new { type = "set_mode", mode = "pac" });
      h48In.Position = 0;
      using var h48Out = new MemoryStream();
      int h48LoopExit = BetaBrowserExtension.RunNativeHostLoopOnStreams(h48In, h48Out,
       new[] { "--beta-native-host", "chrome-extension://" + h48ExtId });
      h48Out.Position = 0;
      var h48Replies = new List<string>();
      for (int h48i = 0; h48i < 4; h48i++) {
       byte[] h48Frame = BetaBrowserExtension.ReadLengthPrefixedFrame(h48Out);
       if (h48Frame != null) h48Replies.Add(Encoding.UTF8.GetString(h48Frame));
      }
      Check(h48LoopExit == 0 && h48Replies.Count == 4 &&
            h48Replies[0].Contains("\"pong\"", StringComparison.Ordinal) &&
            h48Replies[1].Contains("\"status\"", StringComparison.Ordinal) &&
            h48Replies[1].Contains("\"mode\": \"off\"", StringComparison.Ordinal) &&
            h48Replies[2].Contains("\"ok\": false", StringComparison.Ordinal) &&
            h48Replies[2].Contains(BetaBrowserExtension.DeferredCode, StringComparison.Ordinal) &&
            h48Replies[3].Contains("INVALID_MODE", StringComparison.Ordinal),
       "H48: native messaging stays read-only, refuses proxy/pac modes and never enables MV3/PAC");
      using var h48BadOut = new MemoryStream();
      int h48FirefoxExit = BetaBrowserExtension.RunNativeHostLoopOnStreams(new MemoryStream(), h48BadOut,
       new[] { "--beta-native-host", "firefox", "chrome-extension://" + h48ExtId });
      int h48NoOriginExit = BetaBrowserExtension.RunNativeHostLoopOnStreams(new MemoryStream(), h48BadOut,
       new[] { "--beta-native-host" });
      Check(h48FirefoxExit == 2 && h48NoOriginExit == 2 && h48BadOut.Length == 0,
       "H48: deprecated firefox native-host flag and missing origin are refused");

      // Old settings flag, removed CLI command, and PAC preview cannot create active MV3/PAC.
      var h48LegacyCfg = ConfigFile.Import(
       "{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"BetaFeaturesEnabled\":true,\"BetaBrowserExtension\":true}}", new AppSettings());
      Check(h48LegacyCfg.Ok && !h48LegacyCfg.Applied.BetaBrowserExtension && !h48LegacyCfg.Applied.BetaFeaturesEnabled,
       "H48: legacy BetaBrowserExtension flag cannot be imported or enabled");
      bool h48LegacyCliRejected = false;
      try { BetaCli.Validate(new[] { "--beta-install-extension" }); } catch (ArgumentException) { h48LegacyCliRejected = true; }
      Check(h48LegacyCliRejected,
       "H48: removed extension installation CLI command is rejected");
      Check(!pacOut.ToString().Contains("FindProxyForURL", StringComparison.Ordinal) &&
            !pacOut.ToString().Contains("proxy.settings", StringComparison.Ordinal),
       "H48: --beta-pac-preview emits no active PAC or proxy.settings payload");
     } finally { try { if (Directory.Exists(h48Root)) Directory.Delete(h48Root, true); } catch { } }
    }
   }

   // 11. BetaCli validation & Lang uniqueness
   {
    BetaCli.Validate(new[] { "--beta-diag" });
    BetaCli.Validate(new[] { "--beta-egress" });
    BetaCli.Validate(new[] { "--beta-check-bypass", "example.com:443" });
    bool cliBad = false;
    try { BetaCli.Validate(new[] { "--beta-check-bypass" }); } catch (ArgumentException) { cliBad = true; }
    Check(cliBad, "Beta242: BetaCli rejects missing bypass arg");
    string nhExtId = new string('a', 32);
    BetaCli.Validate(new[] { "--beta-native-host", "chrome-extension://" + nhExtId });
    BetaCli.Validate(new[] { "--beta-native-host", "chrome-extension://" + nhExtId + "/" });
    BetaCli.Validate(new[] { "--beta-native-host", "chrome-extension://" + nhExtId + "/", "--parent-window=12345" });
    bool nhMissing = false, nhFirefox = false, nhExtra = false, nhBadHwnd = false;
    bool nhEmptySlash = false, nhSpaces = false, nhPathQuery = false;
    try { BetaCli.Validate(new[] { "--beta-native-host" }); } catch (ArgumentException) { nhMissing = true; }
    try { BetaCli.Validate(new[] { "--beta-native-host", "firefox", "chrome-extension://" + nhExtId }); } catch (ArgumentException) { nhFirefox = true; }
    try { BetaCli.Validate(new[] { "--beta-native-host", "chrome-extension://" + nhExtId, "--extra" }); } catch (ArgumentException) { nhExtra = true; }
    try { BetaCli.Validate(new[] { "--beta-native-host", "chrome-extension://" + nhExtId, "--parent-window=abc" }); } catch (ArgumentException) { nhBadHwnd = true; }
    try { BetaCli.Validate(new[] { "--beta-native-host", "chrome-extension:///" }); } catch (ArgumentException) { nhEmptySlash = true; }
    try { BetaCli.Validate(new[] { "--beta-native-host", "chrome-extension://   " }); } catch (ArgumentException) { nhSpaces = true; }
    try { BetaCli.Validate(new[] { "--beta-native-host", "chrome-extension://id/extra?q" }); } catch (ArgumentException) { nhPathQuery = true; }
    Check(nhMissing && nhFirefox && nhExtra && nhBadHwnd && nhEmptySlash && nhSpaces && nhPathQuery,
     "H48: BetaCli validates --beta-native-host origin, optional --parent-window, and rejects firefox/extra/malformed origins");
    Check(BetaNetworkHygiene.LocalizeSystemProxySummary("Direct (no system proxy)", english: false) == "напрямую" &&
          BetaNetworkHygiene.LocalizeSystemProxySummary("Direct (no system proxy)", english: true) == "direct" &&
          BetaNetworkHygiene.LocalizeSystemProxySummary("WinHTTP query unavailable", english: false) == "запрос WinHTTP недоступен" &&
          BetaNetworkHygiene.LocalizeSystemProxySummary("WinHTTP query unavailable", english: true) == "WinHTTP query unavailable" &&
          BetaNetworkHygiene.LocalizeSystemProxySummary("WPAD AutoDetect; PAC=<invalid-pac-url>; Proxy=127.0.0.1:8080", english: false) ==
           "автоопределение WPAD; сценарий PAC: <недопустимый URL>; сервер: 127.0.0.1:8080" &&
          BetaNetworkHygiene.LocalizeSystemProxySummary("WPAD AutoDetect; PAC=http://wpad.local/p.pac; Proxy=127.0.0.1:8080", english: true) ==
           "WPAD AutoDetect; PAC=http://wpad.local/p.pac; Proxy=127.0.0.1:8080",
     "polish1251: LocalizeSystemProxySummary translates RU tokens and preserves EN format");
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

    // H03: provider composition and configuration generation bound cache lifetime; StopAll invalidates.
    {
     string h03Dir = Path.Combine(Path.GetTempPath(), "agdns-h03-" + Guid.NewGuid().ToString("N"));
     Directory.CreateDirectory(h03Dir);
     try {
      var q = BetaDnsWire.BuildQuery("h03-cache.example", BetaDnsWire.TypeA, 0x4343);
      var replyA = BetaDnsWire.SynthesizeAReply(q, IPAddress.Parse("198.51.100.11"), 60);
      var replyB = BetaDnsWire.SynthesizeAReply(q, IPAddress.Parse("198.51.100.22"), 60);
      var entryA = new BetaResolverEntry("provider-a", "A", BetaResolverKind.Udp, "198.51.100.1", new[] { IPAddress.Parse("198.51.100.1") });
      var entryB = new BetaResolverEntry("provider-b", "B", BetaResolverKind.Udp, "198.51.100.2", new[] { IPAddress.Parse("198.51.100.2") });
      using var ctrl = new BetaServiceController(Path.Combine(h03Dir, "beta.log"), Path.Combine(h03Dir, "gate.json"));
      var h03Pool = ctrl.ResolverPool;
      var calls = new List<string>();
      var lateA = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
      var lateStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
      bool delayA = false;
      h03Pool.QueryProviderOverrideForTest = (entry, query, budget, ifIndex, ct) => {
       calls.Add(entry.Id);
       if (delayA && entry.Id == "provider-a") {
        lateStarted.TrySetResult(true);
        return lateA.Task;
       }
       return Task.FromResult(entry.Id == "provider-a" ? replyA : replyB);
      };
      var rA = h03Pool.ResolveAsync(q, new[] { entryA }, null, false, 7, TimeSpan.FromSeconds(2), CancellationToken.None).GetAwaiter().GetResult();
      calls.Clear();
      var rA2 = h03Pool.ResolveAsync(q, new[] { entryA }, null, false, 7, TimeSpan.FromSeconds(2), CancellationToken.None).GetAwaiter().GetResult();
      Check(rA.ProviderId == "provider-a" && rA2.ProviderId == "provider-a" && calls.Count == 0,
       "H03: warm cache serves the cached provider without a new query");
      ctrl.StopAll();
      Check(h03Pool.TryGetCached(q, DateTime.UtcNow, out _, out _) == null,
       "H03: StopAll clears the resolver cache");
      calls.Clear();
      var rBAfterStop = h03Pool.ResolveAsync(q, new[] { entryB }, null, false, 7, TimeSpan.FromSeconds(2), CancellationToken.None).GetAwaiter().GetResult();
      Check(rBAfterStop.ProviderId == "provider-b" && BetaDnsWire.ParseAddresses(rBAfterStop.Wire)[0].Equals(IPAddress.Parse("198.51.100.22")) && calls.SequenceEqual(new[] { "provider-b" }),
       "H03: denied A is not served after StopAll; only B is queried with the same ifIndex");
      // Switch A -> B without StopAll: configuration generation must reject the old cache entry.
      h03Pool.ResolveAsync(q, new[] { entryA }, null, false, 7, TimeSpan.FromSeconds(2), CancellationToken.None).GetAwaiter().GetResult();
      calls.Clear();
      var rBNoStop = h03Pool.ResolveAsync(q, new[] { entryB }, null, false, 7, TimeSpan.FromSeconds(2), CancellationToken.None).GetAwaiter().GetResult();
      Check(rBNoStop.ProviderId == "provider-b" && calls.SequenceEqual(new[] { "provider-b" }),
       "H03: provider set change without StopAll invalidates warm cache");
      bool emptyRejected = false;
      try { h03Pool.ResolveAsync(q, Array.Empty<BetaResolverEntry>(), null, false, 7, TimeSpan.FromSeconds(1), CancellationToken.None).GetAwaiter().GetResult(); }
      catch (InvalidOperationException) { emptyRejected = true; }
      Check(emptyRejected, "H03: empty allowed pool throws despite warm B cache");
      // Late A from the previous configuration must not overwrite B's cache.
      delayA = true;
      var lateTask = h03Pool.ResolveAsync(q, new[] { entryA }, null, false, 7, TimeSpan.FromSeconds(2), CancellationToken.None);
      lateStarted.Task.GetAwaiter().GetResult();
      calls.Clear();
      var rBWhileALate = h03Pool.ResolveAsync(q, new[] { entryB }, null, false, 7, TimeSpan.FromSeconds(2), CancellationToken.None).GetAwaiter().GetResult();
      calls.Clear();
      lateA.TrySetResult(replyA);
      var lateResult = lateTask.GetAwaiter().GetResult();
      var rBAfterLate = h03Pool.ResolveAsync(q, new[] { entryB }, null, false, 7, TimeSpan.FromSeconds(2), CancellationToken.None).GetAwaiter().GetResult();
      Check(rBWhileALate.ProviderId == "provider-b" && lateResult.ProviderId == "provider-a" &&
            rBAfterLate.ProviderId == "provider-b" && calls.Count == 0 &&
            h03Pool.TryGetCached(q, DateTime.UtcNow, out _, out string h03CachedPid) != null && h03CachedPid == "provider-b",
       "H03: late A completion cannot replace the B cache entry");
     } finally {
      try { Directory.Delete(h03Dir, recursive: true); } catch { }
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
     // H48 covers foreign native-host bindings with an in-memory registry store (no real HKCU).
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
     var detRegistry = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
     var absent = BetaBrowserExtension.UnregisterNativeHostHkcuDetailedForTest(@"C:\Fake\agdns-nm.json", detRegistry);
     Check(absent.Ok && absent.Code == "ALREADY_ABSENT" && absent.Removed == 0, "polish125: UnregisterNativeHostHkcuDetailed reports ALREADY_ABSENT");
     detRegistry[@"Software\Google\Chrome\NativeMessagingHosts\" + BetaBrowserExtension.NativeHostName] = @"C:\Other\foreign.json";
     var kept = BetaBrowserExtension.UnregisterNativeHostHkcuDetailedForTest(@"C:\Fake\agdns-nm.json", detRegistry);
     Check(!kept.Ok && kept.Code == "FOREIGN_KEPT" && kept.ForeignKept == 1, "polish125: UnregisterNativeHostHkcuDetailed preserves foreign entry");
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

   // H02: fail-closed proxy, :443 door and synthetic DNS when upstream secret cannot be decoded; empty upstream allows direct.
   {
    string h02Dir = Path.Combine(Path.GetTempPath(), "agdns-h02-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(h02Dir);
    var h02Echo = new TcpListener(IPAddress.Loopback, 0);
    h02Echo.Start();
    int h02EchoPort = ((IPEndPoint)h02Echo.LocalEndpoint).Port;
    using var h02Cts = new CancellationTokenSource(TimeSpan.FromSeconds(6));
    var h02AcceptTask = Task.Run(async () => {
     while (!h02Cts.IsCancellationRequested) {
      try {
       using var c = await h02Echo.AcceptTcpClientAsync(h02Cts.Token).ConfigureAwait(false);
       using var s = c.GetStream();
       var buf = new byte[16];
       await s.ReadAsync(buf, h02Cts.Token).ConfigureAwait(false);
      } catch { break; }
     }
    });
    int directDials = 0, startProxyCalls = 0, startDoorCalls = 0;
    BetaConnectProxy h02Proxy = null;
    BetaLoopbackDoor h02Door = null;
    try {
     using var ctrl = new BetaServiceController(Path.Combine(h02Dir, "beta.log"), Path.Combine(h02Dir, "gate.json"));
     ctrl.ProxyForTest = () => new BetaConnectProxy(ctrl.Routes, null, null, ctrl.Log,
      (h, p, t, ct) => {
       Interlocked.Increment(ref directDials);
       return Task.Run(async () => {
        var tc = new TcpClient();
        await tc.ConnectAsync(IPAddress.Loopback, h02EchoPort, ct).ConfigureAwait(false);
        return tc;
       }, ct);
      });
     ctrl.StartProxyForTest = p => { startProxyCalls++; h02Proxy = p; return p.Start(0); };
     ctrl.DoorForTest = () => new BetaLoopbackDoor(new Dictionary<IPAddress, string> { [IPAddress.Loopback] = "mock.invalid" }, () => ctrl.ProxyPort, ctrl.Log);
     ctrl.StartDoorForTest = d => { startDoorCalls++; h02Door = d; return d.Start(0); };

     // Fail-closed on initial unreadable upstream: neither proxy nor door starts, direct counter stays 0, synthetic DNS returns null.
     var sBadInit = new AppSettings {
      BetaFeaturesEnabled = true, BetaLocalProxy = true, BetaLoopbackDoor = true, BetaLocalDnsRelay = false,
      BetaUpstreamProxyProtected = "dpapi:UNREADABLE_FIXTURE", NoSave = true
     };
     ctrl.Sync(sBadInit);
     bool synOnBadInit = (ctrl.LoopbackDoorRunning && ctrl.ProxyRunning && ctrl.ProxyPort > 0 && sBadInit.BetaLoopbackDoor);
     Check(!ctrl.ProxyRunning && !ctrl.LoopbackDoorRunning && ctrl.UpstreamBlocked && !synOnBadInit &&
           startProxyCalls == 0 && startDoorCalls == 0 && Volatile.Read(ref directDials) == 0 &&
           ctrl.CurrentBlockers.Any(b => b.Slot == "proxy" && b.Owner == "UPSTREAM_UNREADABLE") &&
           ctrl.Log.Tail(20).Any(l => l.Contains("Upstream proxy could not be decrypted or parsed", StringComparison.Ordinal)),
      "H02: unreadable upstream fails closed from startup (0 direct dials, :443 closed, synthetic DNS off)");

     // Explicit empty upstream allows direct mode and opens :443.
     var sDirect = new AppSettings {
      BetaFeaturesEnabled = true, BetaLocalProxy = true, BetaLoopbackDoor = true, BetaLocalDnsRelay = false,
      BetaUpstreamProxyProtected = "", NoSave = true
     };
     ctrl.Sync(sDirect);
     Check(ctrl.ProxyRunning && ctrl.LoopbackDoorRunning && !ctrl.UpstreamBlocked && ctrl.ProxyPort > 0,
      "H02: explicit empty upstream allows direct proxy and loopback :443 door");
     string connectStatus = Task.Run(async () => {
      using var cli = new TcpClient();
      await cli.ConnectAsync(IPAddress.Loopback, ctrl.ProxyPort, h02Cts.Token).ConfigureAwait(false);
      var st = cli.GetStream();
      var req = Encoding.ASCII.GetBytes("CONNECT mock.invalid:443 HTTP/1.1\r\nHost: mock.invalid:443\r\n\r\n");
      await st.WriteAsync(req, h02Cts.Token).ConfigureAwait(false);
      var rb = new byte[128];
      int n = await st.ReadAsync(rb, h02Cts.Token).ConfigureAwait(false);
      return Encoding.ASCII.GetString(rb, 0, n);
     }).GetAwaiter().GetResult();
     Check(connectStatus.Contains("200 Connection Established", StringComparison.Ordinal) && Volatile.Read(ref directDials) == 1,
      "H02: explicit empty upstream completes direct CONNECT once");

     // Transitioning a live proxy to an unreadable upstream stops proxy + door immediately with 0 additional direct dials.
     int dialsBeforeCorrupt = Volatile.Read(ref directDials);
     int startsBeforeCorrupt = startProxyCalls;
     sDirect.BetaUpstreamProxyProtected = "dpapi:CORRUPT_AFTER_LIVE";
     ctrl.Sync(sDirect);
     var snapCorrupt = ctrl.BuildSnapshot();
     bool synAfterCorrupt = ctrl.LoopbackDoorRunning && ctrl.ProxyRunning && ctrl.ProxyPort > 0 && sDirect.BetaLoopbackDoor;
     Check(!ctrl.ProxyRunning && !ctrl.LoopbackDoorRunning && ctrl.UpstreamBlocked && !synAfterCorrupt &&
           snapCorrupt.ProxyPort == 0 && !snapCorrupt.LoopbackDoorActive &&
           startProxyCalls == startsBeforeCorrupt && Volatile.Read(ref directDials) == dialsBeforeCorrupt &&
           ctrl.CurrentBlockers.Any(b => b.Slot == "proxy" && b.Owner == "UPSTREAM_UNREADABLE"),
      "H02: switching to unreadable upstream stops live proxy/:443 and blocks synthetic DNS with zero new direct dials");
     using var dnsFailClosed = new BetaDnsRelay(new BetaResolverPool(), () => Array.Empty<BetaResolverEntry>(), null, () => false,
      h => (ctrl.LoopbackDoorRunning && ctrl.ProxyRunning && ctrl.ProxyPort > 0 && sDirect.BetaLoopbackDoor) ? IPAddress.Parse("127.65.71.1") : null);
     Check(dnsFailClosed.Start(IPAddress.Loopback, 0), "H02: ephemeral DNS relay bound for fail-closed check");
     var qSyn = BetaDnsWire.BuildQuery("cloudcode-pa.googleapis.com", BetaDnsWire.TypeA, 0x2020);
     byte[] dnsReply = Task.Run(async () => {
      using var udp = new UdpClient();
      await udp.SendAsync(qSyn, qSyn.Length, new IPEndPoint(IPAddress.Loopback, dnsFailClosed.BoundPort)).ConfigureAwait(false);
      var r = await udp.ReceiveAsync(h02Cts.Token).ConfigureAwait(false);
      return r.Buffer;
     }).GetAwaiter().GetResult();
     Check(BetaDnsWire.ParseAddresses(dnsReply, 0x2020).Length == 0,
      "H02: DNS relay does not return synthetic loopback IP when proxy/:443 are stopped fail-closed");
    } finally {
     h02Cts.Cancel();
     try { h02Echo.Stop(); } catch { }
     try { h02AcceptTask.Wait(300); } catch { }
     try { h02Door?.Dispose(); } catch { }
     try { h02Proxy?.Dispose(); } catch { }
     try { Directory.Delete(h02Dir, true); } catch { }
    }
   }

   // H11: revoking log permission, turning master off, StopAll or stale watch tick clears LastLogSummary/attribution/seenLogEventKeys.
   {
    string h11Dir = Path.Combine(Path.GetTempPath(), "agdns-h11-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(h11Dir);
    try {
     var t0 = DateTime.UtcNow;
     var s = new AppSettings { BetaFeaturesEnabled = true, BetaClientLogDiagnostics = true, NoSave = true };
     using var ctrl = new BetaServiceController(Path.Combine(h11Dir, "beta.log"), Path.Combine(h11Dir, "gate.json"));
     ctrl.Sync(s);
     int oldGen = ctrl.WatchGenerationForTest;
     var tun1 = ctrl.Routes.OpenTunnel(BetaRouteKind.Direct, "cloudcode-pa.googleapis.com", IPAddress.Parse("203.0.113.10"), t0.AddSeconds(-5), () => { });
     var evAns = new BetaLogEvent { Key = "h11-sess|src|answer|1", Session = "h11-sess", Source = "src", Kind = "answer", Utc = t0, Host = "cloudcode-pa.googleapis.com" };
     var sumAns = new BetaLogSummary { LastAnswerUtc = t0, LastAnsweredHost = evAns.Host, Answers12h = 1, Events = new List<BetaLogEvent> { evAns } };
     ctrl.ProcessLogSummary(sumAns);
     ctrl.ProcessLogSummary(sumAns);
     Check(ctrl.Routes.Snapshot(t0).First(r => r.Kind == BetaRouteKind.Direct).AnswerCount == 1,
      "H11: seenLogEventKeys deduplicates repeated event while log diagnostics enabled");
     ctrl.Routes.CloseTunnel(tun1, t0.AddSeconds(2));
     ctrl.Routes.OpenTunnel(BetaRouteKind.Direct, "cloudcode-pa.googleapis.com", IPAddress.Parse("203.0.113.10"), t0.AddSeconds(-5), () => { });
     ctrl.ProcessLogSummary(new BetaLogSummary {
      Events = new List<BetaLogEvent> { new BetaLogEvent { Key = "h11-sess|src|refusal|1", Session = "h11-sess", Source = "src", Kind = "refusal", Utc = t0.AddSeconds(1), Host = "cloudcode-pa.googleapis.com" } }
     });
     Check(ctrl.BuildSnapshot().HasTrafficFailures, "H11: refusal sets traffic failure evidence before revoke");

     s.BetaClientLogDiagnostics = false;
     ctrl.Sync(s);
     ctrl.InvokeWatchTickForTest(oldGen);
     Check(ctrl.LastLogSummary.LastAnswerUtc == null && ctrl.LastLogSummary.Events.Count == 0 && !ctrl.BuildSnapshot().HasTrafficFailures,
      "H11: revoking BetaClientLogDiagnostics clears summary/traffic failures and rejects stale watch tick");

     // Re-enable and replay the exact same event key: proves seenLogEventKeys was cleared.
     s.BetaClientLogDiagnostics = true;
     ctrl.Sync(s);
     ctrl.Routes.OpenTunnel(BetaRouteKind.Direct, "cloudcode-pa.googleapis.com", IPAddress.Parse("203.0.113.11"), t0.AddSeconds(-5), () => { });
     ctrl.ProcessLogSummary(sumAns);
     Check(ctrl.Routes.Snapshot(t0).First(r => r.Kind == BetaRouteKind.Direct).AnswerCount == 2,
      "H11: replaying same event key after revoke counts again because seenLogEventKeys was cleared");

     int genBeforeStop = ctrl.WatchGenerationForTest;
     ctrl.StopAll();
     ctrl.InvokeWatchTickForTest(genBeforeStop);
     Check(ctrl.LastLogSummary.LastAnswerUtc == null && ctrl.LastLogSummary.Events.Count == 0 && !ctrl.BuildSnapshot().HasTrafficFailures,
      "H11: StopAll clears diagnostics state and late watch tick cannot repopulate it");

     s.BetaClientLogDiagnostics = false;
     string offRep = BetaReportBuilder.BuildRedactedReport(s, ctrl, new BetaReportSnapshot {
      Gate = new BetaGateSnapshot(), WslBackendDetected = false, SystemProxySummary = "direct",
      GlobalIpv6 = false, EnableLua = true, Egress = new BetaPortDiagnostics.BetaEgressSnapshot(1, false, false, Array.Empty<string>()),
      AgLsProxy = "not set", ForeignHttpsProxy = false, BusyUpdaters = Array.Empty<string>(),
      EditorExtensions = Array.Empty<string>(), LegacyBrowserPolicies = Array.Empty<string>()
     });
     Check(offRep.Contains("Logs: answers12h=0, refusals10m=0", StringComparison.Ordinal),
      "H11: revoked BetaClientLogDiagnostics report contains zero log answers/refusals");
     s.BetaFeaturesEnabled = false;
     ctrl.Sync(s);
     Check(ctrl.LastLogSummary.Events.Count == 0 && !ctrl.BuildSnapshot().HasTrafficFailures,
      "H11: turning BetaFeaturesEnabled off clears diagnostics state");
    } finally { try { Directory.Delete(h11Dir, true); } catch { } }
   }

   // H12: BetaAtomicFile preserves existing TXT report on write/replace failure and leaves no leftover temp files.
   {
    string h12Dir = Path.Combine(Path.GetTempPath(), "agdns-h12-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(h12Dir);
    try {
     string target = Path.Combine(h12Dir, "report.txt");
     File.WriteAllText(target, "EXISTING_REPORT_KEEP", new UTF8Encoding(false));
     bool lockThrew = false;
     using (var locker = new FileStream(target, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) {
      try { BetaAtomicFile.WriteUtf8Atomic(target, "OVERWRITE_SHOULD_FAIL", withBom: true); }
      catch (Exception) { lockThrew = true; }
     }
     Check(lockThrew && File.ReadAllText(target, Encoding.UTF8) == "EXISTING_REPORT_KEEP" &&
           Directory.GetFiles(h12Dir, "*.tmp").Length == 0,
      "H12: replace failure on locked target preserves existing TXT report with zero leftover .tmp files");

     string dirTarget = Path.Combine(h12Dir, "dir-target");
     Directory.CreateDirectory(dirTarget);
     bool dirThrew = false;
     try { BetaAtomicFile.WriteUtf8Atomic(dirTarget, "SHOULD_FAIL", withBom: false); }
     catch (Exception) { dirThrew = true; }
     Check(dirThrew && Directory.Exists(dirTarget) && Directory.GetFiles(h12Dir, "*.tmp").Length == 0,
      "H12: directory target fails safely without leftover .tmp files");

     BetaAtomicFile.WriteUtf8Atomic(target, "NEW_REPORT_OK", withBom: true);
     byte[] written = File.ReadAllBytes(target);
     Check(written.Length >= 3 && written[0] == 0xEF && written[1] == 0xBB && written[2] == 0xBF &&
           Encoding.UTF8.GetString(written, 3, written.Length - 3) == "NEW_REPORT_OK" &&
           Directory.GetFiles(h12Dir, "*.tmp").Length == 0,
      "H12: atomic write updates TXT report cleanly with BOM and zero leftover .tmp files");

     // BetaWorkspaceForm SaveReport: cancel creates no file; locked target preserves prior report.
     string cancelPath = Path.Combine(h12Dir, "never-created.txt");
     using var h12Form = new BetaWorkspaceForm(new AppSettings { BetaFeaturesEnabled = true, NoSave = true }, null, null);
     h12Form.SuppressBackgroundProbeForTest = true;
     h12Form.ReportProducerForTest = _ => Task.FromResult("GENERATED_REPORT_H12");
     h12Form.StartPosition = System.Windows.Forms.FormStartPosition.Manual;
     h12Form.Location = new System.Drawing.Point(-3000, -3000);
     h12Form.Show(); System.Windows.Forms.Application.DoEvents();
     DateTime h12Until = DateTime.UtcNow.AddSeconds(5);
     while (!h12Form.ReportReadyForTest && DateTime.UtcNow < h12Until) { System.Windows.Forms.Application.DoEvents(); Thread.Sleep(5); }
     h12Form.ReportSavePathPickerForTest = () => null;
     h12Form.SaveReportForTest();
     Check(!File.Exists(cancelPath), "H12: canceling report save creates no file");
     h12Form.ReportSavePathPickerForTest = () => target;
     using (var locker2 = new FileStream(target, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) {
      h12Form.SaveReportForTest();
     }
     Check(File.ReadAllText(target, Encoding.UTF8) == "NEW_REPORT_OK" && Directory.GetFiles(h12Dir, "*.tmp").Length == 0,
      "H12: SaveReport failure on locked file preserves existing TXT report and leaves no .tmp files");
     h12Form.Close();
    } finally { try { Directory.Delete(h12Dir, true); } catch { } }
   }

   // H14: MainForm StopBetaServices on SaveFailed stops live services, preserves warning & Profile, blocks silent restart until clean stop.
   {
    bool prevEn14 = L.En;
    string h14Dir = Path.Combine(Path.GetTempPath(), "agdns-h14-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(h14Dir);
    BetaConnectProxy h14Proxy = null;
    try {
     L.En = false;
     using var ctrl14 = new BetaServiceController(Path.Combine(h14Dir, "beta.log"), Path.Combine(h14Dir, "gate.json"));
     h14Proxy = new BetaConnectProxy(ctrl14.Routes);
     ctrl14.ProxyForTest = () => h14Proxy;
     ctrl14.StartProxyForTest = p => p.Start(0);
     using var form = new MainForm(true);
     var s = form.SettingsForTest;
     string origProfile = s.Profile;
     int syncCalls = 0;
     s.SaveOverrideForTest = _ => true;
     form.BetaSyncOverrideForTest = _ => { syncCalls++; return true; };
     form.Show(); System.Windows.Forms.Application.DoEvents();
     form.OpenBetaForTest();
     form.BetaFeaturesToggleForTest.Checked = true; System.Windows.Forms.Application.DoEvents();
     form.BetaLocalProxyToggleForTest.Checked = true; System.Windows.Forms.Application.DoEvents();
     ctrl14.Sync(s);
     form.SetBetaServiceForTest(ctrl14);
     Check(ctrl14.ProxyRunning, "H14: fixture proxy started before unsaved stop");
     try {
      s.SaveOverrideForTest = _ => false;
      bool stopSaved = form.StopBetaServicesForTest();
      Check(!stopSaved && form.BetaStoppedUnsavedForTest && !ctrl14.ProxyRunning &&
            s.BetaLocalProxy && s.Profile == origProfile &&
            form.BetaPreviewTextForTest.Contains("Службы остановлены", StringComparison.OrdinalIgnoreCase) &&
            form.BetaPreviewInkForTest == Theme.Amber,
       "H14: SaveFailed stop halts service, keeps saved flag & Profile, and shows amber next-launch warning");

      // Unrelated failed toggle preserves unsaved-stop warning.
      syncCalls = 0;
      form.BetaLogsToggleForTest.Checked = true;
      Check(form.BetaStoppedUnsavedForTest && !ctrl14.ProxyRunning && syncCalls == 0 &&
            form.BetaPreviewTextForTest.Contains("Службы остановлены", StringComparison.OrdinalIgnoreCase),
       "H14: unrelated failed toggle does not mask unsaved-stop warning or restart service");

      // Unrelated successful toggle still keeps stopped services stopped while BetaLocalProxy remains saved true.
      s.SaveOverrideForTest = _ => true;
      syncCalls = 0;
      form.BetaLogsToggleForTest.Checked = true;
      Check(form.BetaStoppedUnsavedForTest && !ctrl14.ProxyRunning && syncCalls == 0 &&
            form.BetaPreviewTextForTest.Contains("Службы остановлены", StringComparison.OrdinalIgnoreCase),
       "H14: unrelated saved toggle does not clear unsaved-stop warning or silently restart stopped service");

      // Clean stop clears StoppedUnsaved and persists BetaLocalProxy=false.
      bool cleanStop = form.StopBetaServicesForTest();
      Check(cleanStop && !form.BetaStoppedUnsavedForTest && !s.BetaLocalProxy && s.Profile == origProfile &&
            !form.BetaPreviewTextForTest.Contains("Службы остановлены", StringComparison.OrdinalIgnoreCase),
       "H14: clean stop persists flags, clears warning and preserves bridge Profile");
     } finally {
      form.SetBetaServiceForTest(null);
     }
     using var bwClean = new BetaWorkspaceForm(new AppSettings { BetaFeaturesEnabled = true, NoSave = true }, null, null);
     Check(!bwClean.StoppedUnsaved, "H14: BetaWorkspaceForm.StoppedUnsaved defaults to false");
     var sBw14 = new AppSettings { BetaFeaturesEnabled = true, BetaLocalProxy = true, NoSave = true };
     sBw14.SaveOverrideForTest = _ => false;
     ctrl14.Sync(sBw14);
     using (var bwStop = new BetaWorkspaceForm(sBw14, ctrl14, null)) {
      bwStop.SuppressBackgroundProbeForTest = true;
      bwStop.SyncOverrideForTest = _ => { };
      Check(ctrl14.ProxyRunning && !bwStop.StoppedUnsaved, "H14: BetaWorkspaceForm fixture proxy running before stop");
      bwStop.StopAllBetaServicesForTest();
      Check(bwStop.StoppedUnsaved && !ctrl14.ProxyRunning && sBw14.BetaLocalProxy &&
            bwStop.SyncBannerTitleForTest.Contains("Службы остановлены", StringComparison.OrdinalIgnoreCase),
       "H14: BetaWorkspaceForm StopAllBetaServices SaveFailed halts service, restores flag and shows warning");
      sBw14.SaveOverrideForTest = _ => true;
      bwStop.StopAllBetaServicesForTest();
      Check(!bwStop.StoppedUnsaved && !sBw14.BetaLocalProxy &&
            !bwStop.SyncBannerTitleForTest.Contains("Службы остановлены", StringComparison.OrdinalIgnoreCase),
       "H14: BetaWorkspaceForm StopAllBetaServices clean stop clears flag and warning");
     }
     form.Close();
    } finally {
     L.En = prevEn14;
     try { h14Proxy?.Dispose(); } catch { }
     try { Directory.Delete(h14Dir, true); } catch { }
    }
   }

   // H16 & H17: :443 door dependency status and unified direct/unreadable proxy status using actual port (never hardcoded 53129).
   {
    bool prevEn16 = L.En;
    string h16Dir = Path.Combine(Path.GetTempPath(), "agdns-h16-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(h16Dir);
    BetaConnectProxy h16Proxy = null;
    BetaLoopbackDoor h16Door = null;
    try {
     foreach (bool en in new[] { false, true }) {
      L.En = en;
      // H16: door requested while proxy is off -> Waiting for proxy.
      var sWait = new AppSettings { BetaFeaturesEnabled = true, BetaLocalProxy = false, BetaLoopbackDoor = true, NoSave = true };
      using (var bwWait = new BetaWorkspaceForm(sWait, null, null)) {
       string sub = bwWait.ToggleForTest("door").Subtitle;
       Check(bwWait.ToggleForTest("door").SubtitleColor == Theme.Amber &&
             sub.Contains(en ? "Waiting for proxy" : "Ожидает включения прокси", StringComparison.OrdinalIgnoreCase),
        $"H16 en={en}: :443 door shows waiting-for-proxy state when proxy is off (got '{sub}')");
      }

      // H16 + H17: live proxy on ephemeral port (!= 53129) + blocked door.
      using var ctrl16 = new BetaServiceController(Path.Combine(h16Dir, "beta-" + en + ".log"), Path.Combine(h16Dir, "gate-" + en + ".json"));
      h16Proxy = new BetaConnectProxy(ctrl16.Routes);
      h16Door = new BetaLoopbackDoor(new Dictionary<IPAddress, string> { [IPAddress.Loopback] = "mock.invalid" }, () => ctrl16.ProxyPort);
      h16Door.SetBlockerForTest(new BetaPortBlocker("door", 443, "TCP", BetaBindCause.Held, "fixture-443", "fixture 443 held"));
      ctrl16.ProxyForTest = () => h16Proxy; ctrl16.StartProxyForTest = p => p.Start(0);
      ctrl16.DoorForTest = () => h16Door; ctrl16.StartDoorForTest = _ => false;
      var sBlock = new AppSettings { BetaFeaturesEnabled = true, BetaLocalProxy = true, BetaLoopbackDoor = true, BetaUpstreamProxyProtected = "", NoSave = true };
      ctrl16.Sync(sBlock);
      int actualPort = ctrl16.ProxyPort;
      Check(actualPort > 0 && actualPort != 53129 && ctrl16.ProxyRunning && !ctrl16.LoopbackDoorRunning,
       $"H16/H17 en={en}: live proxy bound on non-53129 ephemeral port {actualPort}");
      using (var bwBlock = new BetaWorkspaceForm(sBlock, ctrl16, null)) {
       string doorSub = bwBlock.ToggleForTest("door").Subtitle;
       string proxySub = bwBlock.ToggleForTest("proxy").Subtitle;
       Check(bwBlock.ToggleForTest("door").SubtitleColor == Theme.Amber &&
             doorSub.Contains(en ? "Port 443 busy" : "Порт 443 занят", StringComparison.OrdinalIgnoreCase) &&
             proxySub.Contains("127.0.0.1:" + actualPort, StringComparison.Ordinal) && !proxySub.Contains("53129", StringComparison.Ordinal) &&
             bwBlock.ProxyDirectNoteTextForTest == L.T("Без внешнего прокси подключение прямое"),
        $"H16/H17 en={en}: workspace shows door blocked, direct note and actual proxy port {actualPort} (door='{doorSub}', proxy='{proxySub}')");
      }

      // H17 on MainForm: actual port + direct mode text + unreadable upstream text.
      using (var mf = new MainForm(true)) {
       mf.SettingsForTest.BetaFeaturesEnabled = true;
       mf.SettingsForTest.BetaLocalProxy = true;
       mf.SettingsForTest.BetaUpstreamProxyProtected = "";
       mf.SetBetaServiceForTest(ctrl16);
       mf.OpenBetaForTest();
       string mfSub = mf.BetaLocalProxyToggleForTest.Subtitle;
       string mfDirect = mf.BetaProxyDirectLabelTextForTest;
       Check(mfSub.Contains("127.0.0.1:" + actualPort, StringComparison.Ordinal) && !mfSub.Contains("53129", StringComparison.Ordinal) &&
             mf.BetaProxyDirectVisibleForTest && mfDirect == L.T("Без внешнего прокси подключение прямое"),
        $"H17 en={en}: MainForm shows actual port {actualPort} and unified direct label ('{mfSub}' / '{mfDirect}')");
       mf.SetBetaServiceForTest(null);
      }
      using (var mfBad = new MainForm(true)) {
       mfBad.SettingsForTest.BetaFeaturesEnabled = true;
       mfBad.SettingsForTest.BetaLocalProxy = true;
       mfBad.SettingsForTest.BetaUpstreamProxyProtected = "dpapi:UNREADABLE_H17";
       mfBad.SetBetaServiceForTest(ctrl16);
       mfBad.OpenBetaForTest();
       Check(mfBad.BetaProxyDirectVisibleForTest && mfBad.BetaProxyDirectLabelTextForTest == L.T("Укажите прокси заново или удалите адрес"),
        $"H17 en={en}: MainForm shows unified unreadable-proxy prompt ('{mfBad.BetaProxyDirectLabelTextForTest}')");
       mfBad.SetBetaServiceForTest(null);
      }

      // H16: door running -> shows arrow + actual proxy port, green.
      h16Door.Dispose();
      h16Door = new BetaLoopbackDoor(new Dictionary<IPAddress, string> { [IPAddress.Loopback] = "mock.invalid" }, () => ctrl16.ProxyPort);
      ctrl16.DoorForTest = () => h16Door; ctrl16.StartDoorForTest = d => d.Start(0);
      ctrl16.Sync(sBlock);
      using (var bwOk = new BetaWorkspaceForm(sBlock, ctrl16, null)) {
       string doorOk = bwOk.ToggleForTest("door").Subtitle;
       Check(ctrl16.LoopbackDoorRunning && bwOk.ToggleForTest("door").SubtitleColor == Theme.Green &&
             doorOk.Contains(":" + actualPort, StringComparison.Ordinal),
        $"H16 en={en}: running :443 door displays actual proxy port :{actualPort} in green (got '{doorOk}')");
      }
      // Stopping proxy stops door immediately.
      sBlock.BetaLocalProxy = false;
      ctrl16.Sync(sBlock);
      Check(!ctrl16.ProxyRunning && !ctrl16.LoopbackDoorRunning,
       $"H16 en={en}: stopping proxy closes dependent :443 door");
      h16Door = null; h16Proxy = null;
     }
    } finally {
     L.En = prevEn16;
     try { h16Door?.Dispose(); } catch { }
     try { h16Proxy?.Dispose(); } catch { }
     try { Directory.Delete(h16Dir, true); } catch { }
    }
   }

   // H19: bypass & loopback boundaries (localhost, 0.0.0.0, ::, leading-zero ports, .., trailing dot/case/suffix/CIDR/IPv4-mapped IPv6).
   {
    var badTokens = new[] {
     "localhost", "LOCALHOST.", "sub.localhost", "0.0.0.0", "::", "::ffff:0.0.0.0", "::ffff:127.0.0.1",
     "::ffff:127.0.0.0/104", "127.0.0.0/8", "::1/128", "example.com:0443", "[2001:db8::1]:080",
     "bad..domain", "example.com..", "203.0.113.0/0", "203.0.113.0/33", "2001:db8::/129", "::ffff:0.0.0.0/96"
    };
    foreach (string tok in badTokens) {
     BetaBypassMatcher.Parse(tok, out var tokErrs);
     Check(tokErrs.Length == 1, "H19: invalid/forbidden bypass rule rejected: " + tok);
    }
    var bm = BetaBypassMatcher.Parse("EXAMPLE.COM., .suffix.example, *.wild.example, 203.0.113.0/24, 2001:db8::/32, api.example.org:443", out var bmErrs);
    Check(bmErrs.Length == 0 &&
          bm.Matches("example.com", 443) && bm.Matches("EXAMPLE.COM.", 443) &&
          !bm.Matches("sub.example.com", 443) && !bm.Matches("notexample.com", 443) &&
          bm.Matches("suffix.example", 443) && bm.Matches("a.b.SUFFIX.EXAMPLE.", 443) &&
          !bm.Matches("fakesuffix.example", 443) && !bm.Matches("suffix.example.evil", 443) &&
          bm.Matches("wild.example", 443) && bm.Matches("x.wild.example", 443) && !bm.Matches("fakewild.example", 443) &&
          bm.Matches("203.0.113.0", 443) && bm.Matches("203.0.113.255", 443) && bm.Matches("::ffff:203.0.113.9", 443) && !bm.Matches("203.0.114.0", 443) &&
          bm.Matches("2001:db8::1", 443) && !bm.Matches("2001:db9::1", 443) &&
          bm.Matches("api.example.org", 443) && !bm.Matches("api.example.org", 8443) &&
          bm.Matches("::ffff:10.0.0.1", 443) && bm.Matches("::ffff:192.168.1.5", 443) &&
          bm.Matches("::ffff:172.16.0.1", 443) && bm.Matches("::ffff:169.254.1.1", 443) && !bm.Matches("::ffff:1.1.1.1", 443) &&
          !bm.Matches("localhost", 443) && !bm.Matches("sub.localhost.", 443) &&
          !bm.Matches("0.0.0.0", 443) && !bm.Matches("::", 443) && !bm.Matches("::ffff:0.0.0.0", 443) && !bm.Matches("::ffff:127.0.0.1", 443),
     "H19: domain case/trailing-dot/suffix, CIDR, port scope, private mapped IPv6 and loopback boundaries enforced");
    Check(BetaConnectProxy.IsLoopbackTarget("localhost") && BetaConnectProxy.IsLoopbackTarget("LOCALHOST.") &&
          BetaConnectProxy.IsLoopbackTarget("foo.localhost.") && BetaConnectProxy.IsLoopbackTarget("0.0.0.0") &&
          BetaConnectProxy.IsLoopbackTarget("::") && BetaConnectProxy.IsLoopbackTarget("::ffff:127.0.0.1") &&
          BetaConnectProxy.IsLoopbackTarget("::ffff:0.0.0.0") && !BetaConnectProxy.IsLoopbackTarget("cloudcode-pa.googleapis.com"),
     "H19: IsLoopbackTarget rejects localhost/unspecified/mapped loopback targets");
   }

   // H20: no phantom double-Direct fallback; route table records LastOk/LastRefusal timestamps in snapshot, UI and report.
   {
    int directAttempts = 0;
    using (var p20 = new BetaConnectProxy(new BetaRouteTable(), null, null, null,
     (h, p, t, ct) => { Interlocked.Increment(ref directAttempts); return Task.FromException<TcpClient>(new IOException("DIRECT_FAIL")); })) {
     Check(p20.Start(0), "H20: proxy bound for single-Direct fallback test");
     string resp502 = Task.Run(async () => {
      using var cli = new TcpClient();
      await cli.ConnectAsync(IPAddress.Loopback, p20.BoundPort).ConfigureAwait(false);
      var st = cli.GetStream();
      await st.WriteAsync(Encoding.ASCII.GetBytes("CONNECT mock.invalid:443 HTTP/1.1\r\nHost: mock.invalid:443\r\n\r\n")).ConfigureAwait(false);
      var rb = new byte[128];
      int n = await st.ReadAsync(rb).ConfigureAwait(false);
      return Encoding.ASCII.GetString(rb, 0, n);
     }).GetAwaiter().GetResult();
     Check(resp502.Contains("502", StringComparison.Ordinal) && Volatile.Read(ref directAttempts) == 1,
      "H20: failed Direct CONNECT returns 502 after exactly 1 attempt (no phantom double-Direct)");
    }
    var t20 = new DateTime(2026, 12, 29, 8, 0, 0, DateTimeKind.Utc);
    var rt20 = new BetaRouteTable();
    rt20.SetUsable(BetaRouteKind.Direct, false);
    Check(!rt20.Order(t20).Contains(BetaRouteKind.Direct), "H20: disabled Direct is not resurrected in route order");
    rt20.SetUsable(BetaRouteKind.Direct, true);
    rt20.RecordProbe(BetaRouteKind.Direct, true, 42, t20);
    rt20.Credit(BetaRouteKind.Direct, t20.AddSeconds(10));
    var tun20 = rt20.OpenTunnel(BetaRouteKind.Direct, "cloudcode-pa.googleapis.com", IPAddress.Parse("198.51.100.2"), t20.AddSeconds(11), () => { });
    rt20.MarkAnswered(tun20, t20.AddSeconds(12));
    bool blamed = rt20.Blame(BetaRouteKind.Direct, t20.AddSeconds(20));
    var row20 = rt20.Snapshot(t20.AddSeconds(21)).First(r => r.Kind == BetaRouteKind.Direct);
    Check(!blamed && row20.LastOkUtc == t20.AddSeconds(10) && row20.LastRefusalUtc == t20.AddSeconds(20) &&
          row20.AnswerCount == 1 && row20.RefusalCount == 1,
     "H20: route snapshot records LastOkUtc and LastRefusalUtc timestamps (even when active stream shields bench)");
    rt20.SetContext("new-context");
    var row20Reset = rt20.Snapshot(t20.AddSeconds(22)).First(r => r.Kind == BetaRouteKind.Direct);
    Check(row20Reset.LastOkUtc == null && row20Reset.LastRefusalUtc == null && row20Reset.LatencyMs == 42,
     "H20: SetContext clears LastOkUtc/LastRefusalUtc while retaining warm LatencyMs");
    string rep20 = BetaReportBuilder.BuildRedactedReport(new AppSettings { BetaFeaturesEnabled = true }, null, new BetaReportSnapshot {
     Gate = new BetaGateSnapshot { TimestampUtc = t20, StartedUtc = t20, Routes = new[] { row20 } },
     WslBackendDetected = false, SystemProxySummary = "direct", GlobalIpv6 = false, EnableLua = true,
     Egress = new BetaPortDiagnostics.BetaEgressSnapshot(1, false, false, Array.Empty<string>()),
     AgLsProxy = "not set", ForeignHttpsProxy = false, BusyUpdaters = Array.Empty<string>(),
     EditorExtensions = Array.Empty<string>(), LegacyBrowserPolicies = Array.Empty<string>()
    });
    Check(rep20.Contains("lastOk=08:00:10Z", StringComparison.Ordinal) && rep20.Contains("lastRef=08:00:20Z", StringComparison.Ordinal),
     "H20: redacted report includes UTC lastOk and lastRef timestamps");
    using (var bw20 = new BetaWorkspaceForm(new AppSettings { BetaFeaturesEnabled = true, NoSave = true }, null, null)) {
     bw20.SetSampleRoutesForTest(new[] { row20 });
     string rowText = string.Join(" || ", bw20.RouteRowsTextForTest);
     string okLocal = t20.AddSeconds(10).ToLocalTime().ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
     string refLocal = t20.AddSeconds(20).ToLocalTime().ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
     Check(rowText.Contains(okLocal, StringComparison.Ordinal) && rowText.Contains(refLocal, StringComparison.Ordinal),
      "H20: workspace route row displays local LastOk and LastRefusal timestamps");
    }
   }

   // H22: AppSettings normalization strips null/empty BetaManualInstalls and retains Rotation/Compact defaults.
   {
    var s22 = new AppSettings {
     BetaManualInstalls = new List<string> { null, "", "   ", @"C:\Keep\Antigravity" },
     BetaUpstreamProxyProtected = null, BetaDirectBypassRules = null, BetaCustomDnsPool = null,
     BetaDisabledDnsProviders = null, BetaDnsProviderOrder = null
    };
    s22.NormalizeProfileIdentity();
    Check(s22.BetaManualInstalls.Count == 1 && s22.BetaManualInstalls[0] == @"C:\Keep\Antigravity" &&
          s22.BetaUpstreamProxyProtected == "" && s22.BetaDirectBypassRules == "" && s22.BetaCustomDnsPool == "" &&
          s22.BetaDisabledDnsProviders == "" && s22.BetaDnsProviderOrder == "" &&
          s22.BetaDnsRotation && s22.BetaKeepLogsCompact,
     "H22: NormalizeProfileIdentity strips null/empty manual installs and preserves Rotation/Compact defaults");
    var parsed22 = SettingsRecovery.Parse("{\"SettingsVersion\":1,\"BetaManualInstalls\":[null,\"\",\"  \",\"C:\\\\Valid\"]}");
    Check(parsed22.Settings != null && parsed22.Settings.BetaManualInstalls.Count == 1 &&
          parsed22.Settings.BetaManualInstalls[0] == @"C:\Valid" &&
          parsed22.Settings.BetaDnsRotation && parsed22.Settings.BetaKeepLogsCompact,
     "H22: SettingsRecovery.Parse normalizes null/empty BetaManualInstalls and defaults Rotation/Compact to true");
    var s22Null = new AppSettings { BetaManualInstalls = null };
    s22Null.NormalizeProfileIdentity();
    Check(s22Null.BetaManualInstalls != null && s22Null.BetaManualInstalls.Count == 0,
     "H22: NormalizeProfileIdentity replaces null BetaManualInstalls list with empty list");
   }

   // H24: ApplyDenyAndOrder priority, deny, deny-all, dedupe and unknown code handling (P9/P6/P16/custom ID).
   {
    var src24 = BetaResolverPool.BuildPoolFromCatalog(new AppSettings())
     .Concat(BetaResolverPool.ParseCustomEntries("https://dns.example.org/dns-query, 1.1.1.1", out _)).ToArray();
    var ord24 = BetaResolverPool.ApplyDenyAndOrder(src24, "P6, p6, custom-udp-1.1.1.1, UNKNOWN_CODE", "P16, P16, P99, P9");
    Check(ord24.Length == 3 && ord24[0].Slot == "P16" && ord24[1].Slot == "P9" && ord24[2].Id == "custom-doh-dns.example.org",
     "H24: ApplyDenyAndOrder handles priority, deny, duplicate tokens and ignores unknown codes");
    var allDenied24 = BetaResolverPool.ApplyDenyAndOrder(src24, "P9, P6, P16, custom-doh-dns.example.org, custom-udp-1.1.1.1", "P9");
    Check(allDenied24.Length == 0, "H24: ApplyDenyAndOrder deny-all returns empty array");
    var unk24 = BetaResolverPool.FindUnknownProviderTokens(src24, "P9, P99, p99, custom-missing, P16");
    Check(unk24.Length == 2 && unk24.Contains("P99", StringComparer.OrdinalIgnoreCase) && unk24.Contains("custom-missing", StringComparer.OrdinalIgnoreCase),
     "H24: FindUnknownProviderTokens returns deduplicated unknown IDs only");
   }

   // H25: ResolveAsync returns first valid A immediately without waiting for slow/inferior resolvers and cancels them.
   {
    using var pool25 = new BetaResolverPool();
    var q25 = BetaDnsWire.BuildQuery("h25-race.example", BetaDnsWire.TypeA, 0x2525);
    var validA = BetaDnsWire.SynthesizeAReply(q25, IPAddress.Parse("198.51.100.44"), 60);
    var sf25 = BetaDnsWire.SynthesizeServFail(q25);
    var eSf = new BetaResolverEntry("r-sf", "SF", BetaResolverKind.Udp, "198.51.100.1", new[] { IPAddress.Parse("198.51.100.1") });
    var eFast = new BetaResolverEntry("r-fast", "Fast", BetaResolverKind.Udp, "198.51.100.2", new[] { IPAddress.Parse("198.51.100.2") });
    var eSlow = new BetaResolverEntry("r-slow", "Slow", BetaResolverKind.Udp, "198.51.100.3", new[] { IPAddress.Parse("198.51.100.3") });
    var slowCanceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
    pool25.QueryProviderOverrideForTest = (entry, query, budget, ifIndex, ct) => {
     if (entry.Id == "r-sf") return Task.FromResult(sf25);
     if (entry.Id == "r-fast") return Task.FromResult(validA);
     ct.Register(() => slowCanceled.TrySetResult(true));
     return new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously).Task;
    };
    var r25 = pool25.ResolveAsync(q25, new[] { eSf, eFast, eSlow }, null, true, 0, TimeSpan.FromSeconds(5), CancellationToken.None).GetAwaiter().GetResult();
    Check(r25.ProviderId == "r-fast" && r25.Verdict == BetaAnswerVerdict.Unknown &&
          BetaDnsWire.ParseAddresses(r25.Wire, 0x2525)[0].Equals(IPAddress.Parse("198.51.100.44")) &&
          slowCanceled.Task.Wait(2000),
     "H25: ResolveAsync returns first valid A over SERVFAIL immediately and cancels slower resolver");

    // With a reference resolver confirming Substituted, ResolveAsync returns immediately and cancels slower provider.
    var q25Ref = BetaDnsWire.BuildQuery("h25-ref.example", BetaDnsWire.TypeA, 0x2526);
    var refWire = BetaDnsWire.SynthesizeAReply(q25Ref, IPAddress.Parse("142.250.1.1"), 60);
    var subWire = BetaDnsWire.SynthesizeAReply(q25Ref, IPAddress.Parse("198.51.100.55"), 60);
    var eRef = new BetaResolverEntry("ref-1", "Ref", BetaResolverKind.Udp, "198.51.100.9", new[] { IPAddress.Parse("198.51.100.9") }, IsReference: true);
    var slowRefCanceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
    pool25.QueryProviderOverrideForTest = (entry, query, budget, ifIndex, ct) => {
     if (entry.Id == "ref-1") return Task.FromResult(refWire);
     if (entry.Id == "r-fast") return Task.FromResult(subWire);
     ct.Register(() => slowRefCanceled.TrySetResult(true));
     return new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously).Task;
    };
    var r25Ref = pool25.ResolveAsync(q25Ref, new[] { eFast, eSlow }, new[] { eRef }, true, 0, TimeSpan.FromSeconds(5), CancellationToken.None).GetAwaiter().GetResult();
    Check(r25Ref.ProviderId == "r-fast" && r25Ref.Verdict == BetaAnswerVerdict.Substituted && slowRefCanceled.Task.Wait(2000),
     "H25: ResolveAsync returns confirmed Substituted answer immediately and cancels slow provider");
   }

   // H26: DNS cache rejects age<0, wrong question, TTL=0, QR=0, error rcodes; rewrites transaction ID.
   {
    using var pool26 = new BetaResolverPool();
    var t26 = new DateTime(2026, 12, 29, 9, 0, 0, DateTimeKind.Utc);
    var q26 = BetaDnsWire.BuildQuery("h26.example", BetaDnsWire.TypeA, 0x1111);
    var q26OtherName = BetaDnsWire.BuildQuery("other.example", BetaDnsWire.TypeA, 0x1111);
    var q26OtherType = BetaDnsWire.BuildQuery("h26.example", BetaDnsWire.TypeAaaa, 0x1111);
    var ok26 = BetaDnsWire.SynthesizeAReply(q26, IPAddress.Parse("198.51.100.66"), 60);
    var nx26 = (byte[])BetaDnsWire.SynthesizeServFail(q26).Clone(); nx26[3] = 0x83; // NXDOMAIN
    var ref26 = (byte[])BetaDnsWire.SynthesizeServFail(q26).Clone(); ref26[3] = 0x85; // REFUSED
    pool26.StoreAnswer(q26, BetaDnsWire.SynthesizeAReply(q26OtherName, IPAddress.Parse("198.51.100.67"), 60), BetaAnswerVerdict.Unknown, "bad-name", t26);
    pool26.StoreAnswer(q26, BetaDnsWire.SynthesizeNoData(q26OtherType), BetaAnswerVerdict.Unknown, "bad-type", t26);
    pool26.StoreAnswer(q26, BetaDnsWire.SynthesizeAReply(q26, IPAddress.Parse("198.51.100.68"), 0), BetaAnswerVerdict.Unknown, "ttl0", t26);
    pool26.StoreAnswer(q26, (byte[])q26.Clone(), BetaAnswerVerdict.Unknown, "qr0", t26);
    pool26.StoreAnswer(q26, BetaDnsWire.SynthesizeServFail(q26), BetaAnswerVerdict.Unknown, "sf", t26);
    pool26.StoreAnswer(q26, nx26, BetaAnswerVerdict.Unknown, "nx", t26);
    pool26.StoreAnswer(q26, ref26, BetaAnswerVerdict.Unknown, "ref", t26);
    Check(pool26.TryGetCached(q26, t26, out _, out _) == null,
     "H26: cache rejects wrong question, TTL=0, QR=0, SERVFAIL, NXDOMAIN and REFUSED");
    pool26.StoreAnswer(q26, ok26, BetaAnswerVerdict.Passthrough, "ok26", t26);
    Check(pool26.TryGetCached(q26, t26.AddSeconds(-1), out _, out _) == null,
     "H26: cache rejects negative age (backward clock jump)");
    var q26Req2 = BetaDnsWire.BuildQuery("h26.example", BetaDnsWire.TypeA, 0xBEEF);
    var hit26 = pool26.TryGetCached(q26Req2, t26.AddSeconds(5), out var v26, out string p26);
    Check(hit26 != null && v26 == BetaAnswerVerdict.Passthrough && p26 == "ok26" && BetaDnsWire.ReadTransactionId(hit26) == 0xBEEF,
     "H26: cache hit rewrites transaction ID to current request");
   }

   // H34: report service status from gate snapshot when svc == null (missing/corrupt -> unknown, valid zero -> stopped, running -> running).
   {
    string h34Dir = Path.Combine(Path.GetTempPath(), "agdns-h34-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(h34Dir);
    try {
     string corruptFile = Path.Combine(h34Dir, "corrupt.json");
     string zeroFile = Path.Combine(h34Dir, "zero.json");
     File.WriteAllText(corruptFile, "{bad json", new UTF8Encoding(false));
     Check(BetaGateSnapshot.TryRead(Path.Combine(h34Dir, "missing.json")) == null && BetaGateSnapshot.TryRead(corruptFile) == null,
      "H34: missing and corrupt gate snapshots read as null");
     var now34 = DateTime.UtcNow;
     var zeroSnap = new BetaGateSnapshot { TimestampUtc = now34, StartedUtc = now34, ProxyPort = 0, DnsRelayPort = 0, LoopbackDoorActive = false };
     Check(BetaGateSnapshot.TryWriteAtomic(zeroFile, zeroSnap), "H34: valid zero gate snapshot saved");
     var readZero = BetaGateSnapshot.TryRead(zeroFile);
     Check(readZero != null && readZero.ProxyPort == 0 && readZero.DnsRelayPort == 0 && !readZero.LoopbackDoorActive,
      "H34: valid zero gate snapshot roundtrips distinctly from missing/corrupt");
     BetaReportSnapshot MkSnap34(BetaGateSnapshot g) => new BetaReportSnapshot {
      Gate = g, WslBackendDetected = false, SystemProxySummary = "direct", GlobalIpv6 = false, EnableLua = true,
      Egress = new BetaPortDiagnostics.BetaEgressSnapshot(1, false, false, Array.Empty<string>()),
      AgLsProxy = "not set", ForeignHttpsProxy = false, BusyUpdaters = Array.Empty<string>(),
      EditorExtensions = Array.Empty<string>(), LegacyBrowserPolicies = Array.Empty<string>()
     };
     var s34 = new AppSettings { BetaFeaturesEnabled = true };
     string repStale = BetaReportBuilder.BuildRedactedReport(s34, null, MkSnap34(new BetaGateSnapshot { TimestampUtc = now34.AddSeconds(-200), ProxyPort = 53129 }));
     string repZero = BetaReportBuilder.BuildRedactedReport(s34, null, MkSnap34(readZero));
     string repRun = BetaReportBuilder.BuildRedactedReport(s34, null, MkSnap34(new BetaGateSnapshot { TimestampUtc = now34, StartedUtc = now34, ProxyPort = 43129, DnsRelayPort = 5353, LoopbackDoorActive = true }));
     Check(repStale.Contains("LocalProxy: unknown (port unknown) | DnsRelay: unknown (port unknown) | LoopbackDoor: unknown", StringComparison.Ordinal) &&
           repZero.Contains("LocalProxy: False (port 0) | DnsRelay: False (port 0) | LoopbackDoor: False", StringComparison.Ordinal) &&
           repRun.Contains("LocalProxy: True (port 43129) | DnsRelay: True (port 5353) | LoopbackDoor: True", StringComparison.Ordinal),
      "H34: report with svc==null maps stale->unknown, valid zero->stopped and fresh active->running");
    } finally { try { Directory.Delete(h34Dir, true); } catch { } }
   }

   // H35: nullable bool? InternetReachableByUi yields 3 distinct outcomes (true, false, null).
   {
    var now35 = new DateTime(2026, 12, 29, 10, 0, 0, DateTimeKind.Utc);
    var cutGate = new BetaGateSnapshot {
     TimestampUtc = now35, StartedUtc = now35.AddMinutes(-5), LastInternetReachedUtc = null, HasTrafficFailures = true
    };
    var vTrue = BetaStatusEngine.Evaluate(new BetaStatusInput { NowUtc = now35, BetaEnabled = true, InternetReachableByUi = true, Gate = cutGate });
    var vFalse = BetaStatusEngine.Evaluate(new BetaStatusInput { NowUtc = now35, BetaEnabled = true, InternetReachableByUi = false, Gate = cutGate });
    var vNull = BetaStatusEngine.Evaluate(new BetaStatusInput { NowUtc = now35, BetaEnabled = true, InternetReachableByUi = null, Gate = cutGate });
    Check(vTrue.Code == "RELAY_CUT_OFF" && vTrue.Tone == BetaStatusTone.Action && vTrue.Detail.Contains("UI reaches the internet", StringComparison.OrdinalIgnoreCase) &&
          vFalse.Code == "NO_INTERNET" && vFalse.Tone == BetaStatusTone.Off &&
          vNull.Code == "RELAY_CUT_OFF" && vNull.Tone == BetaStatusTone.Action && vNull.Detail.Contains("not measured", StringComparison.OrdinalIgnoreCase),
     "H35: InternetReachableByUi true/false/null produce 3 distinct verdicts");
   }

   // H36/H37 extra: ResponseID without 200, generationSeen multi-line EOF with/without timestamp reset, completed=false, word-boundary filtering.
   {
    var now37 = new DateTime(2026, 12, 29, 10, 30, 0, DateTimeKind.Local).ToUniversalTime();
    string st1 = now37.AddSeconds(-4).ToLocalTime().ToString("MMdd HH:mm:ss");
    string st2 = now37.AddSeconds(-2).ToLocalTime().ToString("MMdd HH:mm:ss");
    var ridOnly = new BetaLogSummary();
    BetaLogAnalyzer.ParseTextInto(ridOnly, $"I{st1} 1 streamGenerateContent ResponseID: rid-only-no-200\n", now37);
    var vRid = BetaStatusEngine.Evaluate(new BetaStatusInput { NowUtc = now37, BetaEnabled = true, Logs = ridOnly });
    Check(ridOnly.LastStreamStartUtc.HasValue && !ridOnly.LastAnswerUtc.HasValue && vRid.Code == "STREAM_STARTED",
     "H37: ResponseID without literal 200 sets STREAM_STARTED and never MODEL_ANSWERED");

    var mlNoReset = new BetaLogSummary();
    BetaLogAnalyzer.ParseTextInto(mlNoReset, $"I{st1} 1 streamGenerateContent https://cloudcode-pa.googleapis.com\nEOF\n", now37);
    Check(mlNoReset.LastStreamDropUtc.HasValue && !mlNoReset.LastAnswerUtc.HasValue,
     "H36/H37: generationSeen keeps multi-line EOF attribution when no new timestamp resets it");

    var mlReset = new BetaLogSummary();
    BetaLogAnalyzer.ParseTextInto(mlReset, $"I{st1} 1 streamGenerateContent https://cloudcode-pa.googleapis.com\nI{st2} 1 EOF\n", now37);
    Check(!mlReset.LastStreamDropUtc.HasValue,
     "H36/H37: new glog timestamp resets generationSeen so unrelated EOF line is not treated as stream drop");

    var compFalse = new BetaLogSummary();
    BetaLogAnalyzer.ParseTextInto(compFalse,
     $"I{st1} 1 streamGenerateContent completed=false\n" +
     $"I{st1} 1 streamGenerateContent not completed\n" +
     $"I{st1} 1 streamGenerateContent completed status=failed\n", now37);
    Check(!compFalse.LastAnswerUtc.HasValue && compFalse.Answers12h == 0,
     "H37: completed=false, not completed and status=failed never produce MODEL_ANSWERED");

    var wordBoundOk = new BetaLogSummary();
    BetaLogAnalyzer.ParseTextInto(wordBoundOk,
     $"I{st2} 1 streamGenerateContent completed model=gemini-2500-preview tokens=1403 foo_error_bar retryingx requestid=42900\n", now37);
    var wordBoundFail = new BetaLogSummary();
    BetaLogAnalyzer.ParseTextInto(wordBoundFail,
     $"I{st2} 1 streamGenerateContent completed error\n", now37);
    Check(wordBoundOk.LastAnswerUtc.HasValue && wordBoundOk.Answers12h == 1 && !wordBoundFail.LastAnswerUtc.HasValue,
     "H37: word-boundary failure filtering ignores embedded tokens while blocking standalone error");
   }

   // H39: compactFile checked before dedupe; toggling compact mode on/off and DefaultCompactFile propagation across controller Sync.
   {
    string h39Dir = Path.Combine(Path.GetTempPath(), "agdns-h39-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(h39Dir);
    try {
     string logPath = Path.Combine(h39Dir, "compact.log");
     var lg = new BetaCompactLog(logPath);
     lg.Append("INFO", "same-msg Bearer tok39 peer=203.0.113.5", compactFile: true);
     lg.Append("INFO", "same-msg Bearer tok39 peer=203.0.113.5", compactFile: false);
     var tSwitch = lg.Tail(10);
     Check(tSwitch.Length == 2 && !tSwitch[0].Contains("×2", StringComparison.Ordinal) &&
           tSwitch.All(l => !l.Contains("tok39", StringComparison.Ordinal) && !l.Contains("203.0.113.5", StringComparison.Ordinal)) &&
           File.ReadAllLines(logPath).Length == 2,
      "H39: compactFile=false immediately after compactFile=true skips dedupe and still scrubs secrets");

     lg.Append("INFO", "dup-compact", compactFile: true);
     lg.Append("INFO", "dup-compact", compactFile: true);
     lg.Append("INFO", "dup-raw", compactFile: false);
     lg.Append("INFO", "dup-raw", compactFile: false);
     var tAll = lg.Tail(10);
     Check(tAll.Length == 5 && tAll[2].Contains("dup-compact", StringComparison.Ordinal) && tAll[2].Contains("×2", StringComparison.Ordinal) &&
           tAll[3].Contains("dup-raw", StringComparison.Ordinal) && tAll[4].Contains("dup-raw", StringComparison.Ordinal) &&
           File.ReadAllLines(logPath).Length == 5,
      "H39: compact mode collapses duplicates while non-compact mode keeps every scrubbed line without restart");

     using var ctrl39 = new BetaServiceController(Path.Combine(h39Dir, "svc.log"), Path.Combine(h39Dir, "gate.json"));
     var s39 = new AppSettings { BetaFeaturesEnabled = true, BetaKeepLogsCompact = false, NoSave = true };
     ctrl39.Sync(s39);
     bool offProp = !ctrl39.Log.DefaultCompactFile;
     s39.BetaKeepLogsCompact = true;
     ctrl39.Sync(s39);
     bool onProp = ctrl39.Log.DefaultCompactFile;
     s39.BetaKeepLogsCompact = false;
     ctrl39.Sync(s39);
     s39.BetaFeaturesEnabled = false;
     ctrl39.Sync(s39);
     Check(offProp && onProp && ctrl39.Log.DefaultCompactFile,
      "H39: DefaultCompactFile tracks BetaKeepLogsCompact across Sync and resets to true when master is off");
    } finally { try { Directory.Delete(h39Dir, true); } catch { } }
   }

   // H38+: LastWriteError surfaced in report and BetaWorkspaceForm UI without raw paths/secrets.
   {
    bool prevEnLw = L.En;
    string lwDir = Path.Combine(Path.GetTempPath(), "agdns-lw-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(lwDir);
    try {
     string badLogDir = Path.Combine(lwDir, "dir-as-log");
     Directory.CreateDirectory(badLogDir);
     string ruFmt = BetaReportBuilder.FormatLogWriteError("UnauthorizedAccessException", english: false);
     string enFmt = BetaReportBuilder.FormatLogWriteError("UnauthorizedAccessException", english: true);
     string rawFmtRu = BetaReportBuilder.FormatLogWriteError(@"C:\Users\Alice\secret.log boom", english: false);
     string rawFmtEn = BetaReportBuilder.FormatLogWriteError(@"C:\Users\Alice\secret.log boom", english: true);
     Check(!ruFmt.Contains("UnauthorizedAccessException", StringComparison.Ordinal) && ruFmt.Contains("доступ", StringComparison.OrdinalIgnoreCase) &&
           enFmt.Contains("UnauthorizedAccessException", StringComparison.Ordinal) &&
           !rawFmtRu.Contains("Alice", StringComparison.Ordinal) && !rawFmtRu.Contains("secret.log", StringComparison.Ordinal) &&
           rawFmtEn == "write failed",
      "H38+: FormatLogWriteError localizes RU safely and strips paths/non-exception strings in EN");

     using var ctrlLw = new BetaServiceController(badLogDir, Path.Combine(lwDir, "gate.json"));
     ctrlLw.Log.Append("INFO", "trigger-write-error");
     Check(!string.IsNullOrEmpty(ctrlLw.Log.LastWriteError), "H38+: directory log path triggers LastWriteError");
     string lwRep = BetaReportBuilder.BuildRedactedReport(new AppSettings { BetaFeaturesEnabled = true }, ctrlLw, new BetaReportSnapshot {
      Gate = new BetaGateSnapshot(), WslBackendDetected = false, SystemProxySummary = "direct", GlobalIpv6 = false, EnableLua = true,
      Egress = new BetaPortDiagnostics.BetaEgressSnapshot(1, false, false, Array.Empty<string>()),
      AgLsProxy = "not set", ForeignHttpsProxy = false, BusyUpdaters = Array.Empty<string>(),
      EditorExtensions = Array.Empty<string>(), LegacyBrowserPolicies = Array.Empty<string>(),
      LastLogWriteError = ctrlLw.Log.LastWriteError
     });
     Check(lwRep.Contains("BetaLogWriteError: ", StringComparison.Ordinal) && !lwRep.Contains(badLogDir, StringComparison.Ordinal),
      "H38+: redacted report exposes BetaLogWriteError without filesystem path");
     foreach (bool en in new[] { false, true }) {
      L.En = en;
      using var bwLw = new BetaWorkspaceForm(new AppSettings { BetaFeaturesEnabled = true, NoSave = true }, ctrlLw, null);
      Check(bwLw.CompactLogSubtitleForTest.Contains(en ? "Log write error:" : "Ошибка записи журнала:", StringComparison.Ordinal) &&
            bwLw.LogWriteErrorTargetsTextForTest.Contains(en ? "AGDNS log (in memory only):" : "Журнал AGDNS (в памяти):", StringComparison.Ordinal) &&
            !bwLw.CompactLogSubtitleForTest.Contains(badLogDir, StringComparison.Ordinal),
       $"H38+ en={en}: workspace surfaces log write error in subtitle and diagnostics label without path");
     }
    } finally {
     L.En = prevEnLw;
     try { Directory.Delete(lwDir, true); } catch { }
    }
   }

   // H41+: BetaBuildWatcher prunes removed paths from internal tracking dictionary.
   {
    string p41Dir = Path.Combine(Path.GetTempPath(), "agdns-h41p-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(p41Dir);
    try {
     string f1 = Path.Combine(p41Dir, "a.exe");
     string f2 = Path.Combine(p41Dir, "b.exe");
     File.WriteAllText(f1, "v1", new UTF8Encoding(false));
     File.WriteAllText(f2, "v1", new UTF8Encoding(false));
     var w = new BetaBuildWatcher();
     Check(w.Poll(new[] { f1, f2 }).Length == 0 && w.TrackedCountForTest == 2, "H41+: watcher tracks 2 existing files");
     File.Delete(f2);
     Check(w.Poll(new[] { f1, f2 }).Length == 0 && w.TrackedCountForTest == 1, "H41+: deleted file is pruned from watcher state");
     Check(w.Poll(Array.Empty<string>()).Length == 0 && w.TrackedCountForTest == 0, "H41+: empty poll prunes remaining entries");
    } finally { try { Directory.Delete(p41Dir, true); } catch { } }
   }

   // H42: AddManualInstall trailing backslash normalization, dedupe and inline error/SaveFailed handling.
   {
    bool prevEn42 = L.En;
    string h42Dir = Path.Combine(Path.GetTempPath(), "agdns-h42-" + Guid.NewGuid().ToString("N"));
    string instRoot = Path.Combine(h42Dir, "Antigravity Ручной");
    Directory.CreateDirectory(Path.Combine(instRoot, "resources", "bin"));
    File.WriteAllText(Path.Combine(instRoot, "resources", "bin", "language_server_windows_x64.exe"), "stub", new UTF8Encoding(false));
    string emptyDir = Path.Combine(h42Dir, "not-an-install");
    Directory.CreateDirectory(emptyDir);
    try {
     L.En = false;
     var s42 = new AppSettings { BetaFeaturesEnabled = true, NoSave = true };
     s42.SaveOverrideForTest = _ => true;
     using var bw42 = new BetaWorkspaceForm(s42, null, null);
     bw42.SuppressBackgroundProbeForTest = true;
     bw42.AddManualInstallForTest("");
     Check(s42.BetaManualInstalls.Count == 0 && bw42.ManualValidationTextForTest.Contains("Папка установки:", StringComparison.Ordinal),
      "H42: empty manual install shows inline error");
     bw42.AddManualInstallForTest(emptyDir);
     Check(s42.BetaManualInstalls.Count == 0 && bw42.ManualValidationTextForTest.Length > 0 && bw42.ManualPathFieldForTest == emptyDir,
      "H42: invalid folder shows inline error and keeps entered text editable");
     bw42.AddManualInstallForTest(Path.Combine(h42Dir, "missing-folder"));
     Check(s42.BetaManualInstalls.Count == 0 && bw42.ManualValidationTextForTest.Contains("не найден", StringComparison.OrdinalIgnoreCase),
      "H42: missing folder shows inline error");
     bw42.AddManualInstallForTest(instRoot + @"\\\");
     Check(s42.BetaManualInstalls.Count == 1 && !s42.BetaManualInstalls[0].EndsWith("\\", StringComparison.Ordinal) &&
           string.Equals(s42.BetaManualInstalls[0], Path.GetFullPath(instRoot).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase),
      "H42: trailing backslashes are normalized on AddManualInstall");
     bw42.AddManualInstallForTest(instRoot.ToUpperInvariant() + "/");
     Check(s42.BetaManualInstalls.Count == 1 && bw42.ManualValidationTextForTest.Contains("уже добавлен", StringComparison.OrdinalIgnoreCase),
      "H42: duplicate manual install with case/slash difference is deduplicated with inline notice");
     string instRoot2 = Path.Combine(h42Dir, "Antigravity Второй");
     Directory.CreateDirectory(Path.Combine(instRoot2, "resources", "bin"));
     File.WriteAllText(Path.Combine(instRoot2, "resources", "bin", "language_server_windows_x64.exe"), "stub2", new UTF8Encoding(false));
     s42.SaveOverrideForTest = _ => false;
     bw42.AddManualInstallForTest(instRoot2);
     Check(s42.BetaManualInstalls.Count == 1 && bw42.ManualPathFieldForTest == instRoot2 &&
           bw42.ManualValidationTextForTest.Contains("не удалось сохранить", StringComparison.OrdinalIgnoreCase),
      "H42: SaveFailed rolls back added path, keeps prior list and keeps entered text editable");
    } finally {
     L.En = prevEn42;
     try { Directory.Delete(h42Dir, true); } catch { }
    }
   }

   // H47: BetaWorkspaceForm dirty-close prompt fires on UserClosing only when draft text actually changed.
   {
    string savedProt = BetaUpstreamProxy.Protect("http://alice:pw@proxy.example:8080");
    var s47 = new AppSettings { BetaFeaturesEnabled = true, BetaUpstreamProxyProtected = savedProt, BetaDirectBypassRules = "keep.example", NoSave = true };
    int prompts = 0;
    using (var clean = new BetaWorkspaceForm(s47, null, null)) {
     clean.SuppressBackgroundProbeForTest = true;
     clean.ConfirmDiscardForTest = () => { prompts++; return false; };
     clean.StartPosition = System.Windows.Forms.FormStartPosition.Manual;
     clean.Location = new System.Drawing.Point(-3000, -3000);
     clean.Show(); System.Windows.Forms.Application.DoEvents();
     clean.ToggleSectionForTest(1); System.Windows.Forms.Application.DoEvents();
     clean.Close(); System.Windows.Forms.Application.DoEvents();
     Check(prompts == 0 && (clean.IsDisposed || !clean.Visible),
      "H47: clean form with loaded masked proxy and section toggle closes immediately with zero prompts");
    }
    prompts = 0;
    using (var dirty = new BetaWorkspaceForm(s47, null, null)) {
     dirty.SuppressBackgroundProbeForTest = true;
     dirty.ConfirmDiscardForTest = () => { prompts++; return false; };
     dirty.StartPosition = System.Windows.Forms.FormStartPosition.Manual;
     dirty.Location = new System.Drawing.Point(-3000, -3000);
     dirty.Show(); System.Windows.Forms.Application.DoEvents();
     dirty.SetDraftFieldsForTest(dirty.UpstreamFieldForTest, "changed.example", "", dirty.DnsPoolFieldForTest, dirty.DnsOrderFieldForTest, dirty.DnsDisabledFieldForTest, "");
     dirty.Close(); System.Windows.Forms.Application.DoEvents();
     Check(prompts == 1 && dirty.Visible && !dirty.IsDisposed,
      "H47: dirty form Stay choice prompts once and keeps dialog open");
     dirty.ConfirmDiscardForTest = () => { prompts++; return true; };
     dirty.Close(); System.Windows.Forms.Application.DoEvents();
     Check(prompts == 2 && (dirty.IsDisposed || !dirty.Visible),
      "H47: dirty form Discard choice prompts once and closes dialog");
    }
    prompts = 0;
    using (var reverted = new BetaWorkspaceForm(s47, null, null)) {
     reverted.SuppressBackgroundProbeForTest = true;
     reverted.ConfirmDiscardForTest = () => { prompts++; return false; };
     reverted.StartPosition = System.Windows.Forms.FormStartPosition.Manual;
     reverted.Location = new System.Drawing.Point(-3000, -3000);
     reverted.Show(); System.Windows.Forms.Application.DoEvents();
     reverted.SetDraftFieldsForTest(reverted.UpstreamFieldForTest, "temp.example", "", reverted.DnsPoolFieldForTest, reverted.DnsOrderFieldForTest, reverted.DnsDisabledFieldForTest, "");
     reverted.SetDraftFieldsForTest(reverted.UpstreamFieldForTest, "keep.example", "", reverted.DnsPoolFieldForTest, reverted.DnsOrderFieldForTest, reverted.DnsDisabledFieldForTest, "");
     reverted.Close(); System.Windows.Forms.Application.DoEvents();
     Check(prompts == 0 && (reverted.IsDisposed || !reverted.Visible),
      "H47: reverting draft text back to clean value closes immediately without prompt");
    }
    prompts = 0;
    var s47Save = new AppSettings { BetaFeaturesEnabled = true, BetaDirectBypassRules = "keep.example", NoSave = true };
    s47Save.SaveOverrideForTest = _ => true;
    using (var savedForm = new BetaWorkspaceForm(s47Save, null, null)) {
     savedForm.SuppressBackgroundProbeForTest = true;
     savedForm.ConfirmDiscardForTest = () => { prompts++; return false; };
     savedForm.StartPosition = System.Windows.Forms.FormStartPosition.Manual;
     savedForm.Location = new System.Drawing.Point(-3000, -3000);
     savedForm.Show(); System.Windows.Forms.Application.DoEvents();
     savedForm.SaveProxyAndBypassForTest("", "saved.example");
     savedForm.Close(); System.Windows.Forms.Application.DoEvents();
     Check(prompts == 0 && (savedForm.IsDisposed || !savedForm.Visible),
      "H47: saving draft updates clean baseline so close is immediate");
    }
   }
  }
 }

  internal static int WriteBetaGuideFixture(string outputDirectory) {
   if (string.IsNullOrWhiteSpace(outputDirectory)) return 2;
   string outDir = Path.GetFullPath(outputDirectory);
   string browser = "Chrome / Edge / Яндекс <Браузер> & \"тест\"";
   string legacyPath = "C:\\Пользователи\\Иван Тестов\\AppData\\Local\\AntigravityDnsUnlocker\\beta-web-ext <&>\"quoted\"";
   try {
    PatcherNativeIo.VerifyNoReparseInPath(outDir, allowMissingTail: true);
    Directory.CreateDirectory(outDir);
    var files = new List<Dictionary<string, object>>();
    foreach (string lang in new[] { "ru", "en" }) {
     string html = BetaBrowserExtension.GenerateOfflineSetupGuideHtmlForFixture(lang, browser, legacyPath);
     byte[] bytes = new UTF8Encoding(false).GetBytes(html);
     string name = "guide-" + lang + ".html";
     string full = Path.Combine(outDir, name);
     PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: true);
     File.WriteAllBytes(full, bytes);
     files.Add(new Dictionary<string, object> {
      ["Language"] = lang,
      ["HtmlFile"] = name,
      ["HtmlBytes"] = bytes.Length,
      ["HtmlSha256"] = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)),
      ["BrowserName"] = browser,
      ["LegacyPath"] = legacyPath,
      ["LegacyPathExcluded"] = !html.Contains(legacyPath, StringComparison.Ordinal)
     });
    }
    var manifest = new Dictionary<string, object> {
     ["Version"] = AppInfo.Version,
     ["Generator"] = "BetaBrowserExtension.GenerateOfflineSetupGuideHtml",
     ["Files"] = files
    };
    string manifestPath = Path.Combine(outDir, "fixture.json");
    PatcherNativeIo.VerifyNoReparseInPath(manifestPath, allowMissingTail: true);
    File.WriteAllText(manifestPath, System.Text.Json.JsonSerializer.Serialize(manifest, Program.JsonOptions), new UTF8Encoding(false));
    return 0;
   } catch (Exception ex) {
    Console.Error.WriteLine("BETA_GUIDE_FIXTURE_FAILED " + ex.GetType().Name);
    return 1;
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
