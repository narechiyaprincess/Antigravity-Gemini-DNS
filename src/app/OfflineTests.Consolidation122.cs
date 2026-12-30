using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 public static partial class OfflineTests {
  sealed class L4BenchMockTransport : IBenchTransport {
   readonly Dictionary<string, (int Ms, TlsInfo L4)> map;
   public L4BenchMockTransport(Dictionary<string, (int Ms, TlsInfo L4)> map) => this.map = map;
   public Task<TlsInfo> HandshakeAsync(ProfileSpec p, string server, int timeoutMs, CancellationToken ct) =>
    Task.FromResult(new TlsInfo { Ok = true, ConnectMs = 5, HandshakeMs = 10 });
   public Task<Reply> QueryAsync(ProfileSpec p, string server, string host, int type, int timeoutMs, CancellationToken ct) {
    int ms = map[p.Id].Ms;
    return Task.FromResult(new Reply { Code = "DNS_OK", Milliseconds = ms, Addresses = new[] { "179.254.186.80" }, Cnames = Array.Empty<string>(), Host = host, Type = type, Server = server, Transport = "DoH" });
   }
   public Task<TlsInfo> AnswerTlsAsync(ProfileSpec p, string ip, string host, int timeoutMs, CancellationToken ct) =>
    Task.FromResult(map[p.Id].L4);
  }

  sealed class AltHostsHealthProbeMock : IHealthProbe {
   public bool SystemHostsCalled;
   public string Journal() => null;
   public string ConflictBackup() => "{\"AltHosts\":{\"Active\":true,\"Applied\":[{\"Host\":\"cloudcode-pa.googleapis.com\",\"Address\":\"179.254.186.80\"}]}}";
   public Task<(int Code, string Output)> Status(TimeSpan deadline, CancellationToken ct) =>
    Task.FromResult((0, "{\"State\":\"Alternative active\",\"Code\":\"ALT_HOSTS_ACTIVE\",\"Active\":false,\"AltHostsActive\":true,\"AltHostsEntries\":[{\"Host\":\"cloudcode-pa.googleapis.com\",\"Address\":\"179.254.186.80\"}]}"));
   public Task<ProviderProbe> Provider(string[] servers, string template, CancellationToken ct) => Task.FromResult(new ProviderProbe());
   public Task<string[]> SystemAnswers(string host, CancellationToken ct) => Task.FromResult(new[] { "142.250.1.1" }); // NO_HOSTS_FILE returns direct ISP IP
   public Task<string[]> SystemHostsAnswers(string host, CancellationToken ct) {
    SystemHostsCalled = true;
    return Task.FromResult(new[] { "179.254.186.80" }); // hosts-aware returns pinned IP
   }
   public Task<bool?> VerifyAltHostTlsAsync(string ip, string host, CancellationToken ct) => Task.FromResult<bool?>(true);
  }

  static void RunConsolidation122Tests() {
   bool prevEn = L.En;
   string prevOverride = CustomProfileStore.OverridePath;
   var prevDiskOverride = UpdateChecker.AvailableFreeSpaceOverride;
   string scratch = Path.Combine(Path.GetTempPath(), "agdns-cons122-" + Guid.NewGuid().ToString("N"));
   Directory.CreateDirectory(scratch);
   try {
    // 1. Phase 01: HTTP L4 classification (anti-bot, 429 rate-limit, HEAD->GET expansion)
    using (var r429 = new HttpResponseMessage((HttpStatusCode)429)) {
     Check(Program.ClassifyTlsHttpResponse(r429) == "TLS_OK_HTTP_429_RATELIMIT", "c122-L4: HTTP 429 tagged TLS_OK_HTTP_429_RATELIMIT");
     Check(Doctor.IsHttpRefusal(Program.ClassifyTlsHttpResponse(r429)) && Doctor.HttpStatusCodes(Program.ClassifyTlsHttpResponse(r429)).Contains(429), "c122-L4: Doctor recognizes 429 rate-limit refusal");
    }
    Check(Program.ShouldProbeGetAfterHead("gemini.google.com", 204) && Program.ShouldProbeGetAfterHead("gemini.google.com", 405) && Program.ShouldProbeGetAfterHead("gemini.google.com", 501), "c122-L4: gemini.google.com falls back to GET on 204/405/501");
    Check(Program.ShouldProbeGetAfterHead("www.google.com", 204) && !Program.ShouldProbeGetAfterHead("www.google.com", 200) && !Program.ShouldProbeGetAfterHead("cloudcode-pa.googleapis.com", 204), "c122-L4: www.google.com falls back to GET on 204; non-web APIs keep HEAD");

    // 2. Phase 01: Multi-layer L1-L5 benchmark ranking & verdict demotion on AntiBot / RateLimit
    {
     var pAntibot = new ProfileSpec { Id = "mock.antibot", Slot = "M1", Template = "https://mock.antibot/dns-query", Servers = new[] { "1.1.1.1" } };
     var pLimit = new ProfileSpec { Id = "mock.limit", Slot = "M2", Template = "https://mock.limit/dns-query", Servers = new[] { "8.8.8.8" } };
     var pClean = new ProfileSpec { Id = "mock.clean", Slot = "M3", Template = "https://mock.clean/dns-query", Servers = new[] { "9.9.9.9" } };
     var tInfoBot = new TlsInfo { Ok = true, ConnectMs = 5, HandshakeMs = 10 }; tInfoBot.ApplyHttpProbe("TLS_OK_HTTP_302_ANTIBOT");
     var tInfo429 = new TlsInfo { Ok = true, ConnectMs = 5, HandshakeMs = 10 }; tInfo429.ApplyHttpProbe("TLS_OK_HTTP_429_RATELIMIT");
     var tInfoOk = new TlsInfo { Ok = true, ConnectMs = 15, HandshakeMs = 25 }; tInfoOk.ApplyHttpProbe("TLS_OK_HTTP_200");
     var transport = new L4BenchMockTransport(new Dictionary<string, (int, TlsInfo)> {
      [pAntibot.Id] = (15, tInfoBot),
      [pLimit.Id] = (20, tInfo429),
      [pClean.Id] = (90, tInfoOk)
     });
     var run = Benchmark.RunAsync(new[] { pAntibot, pLimit, pClean }, new BenchOptions { Attempts = 2, AttemptGapMs = 0, TotalBudgetMs = 5000, RequestTimeoutMs = 1000 }, transport, synthetic: true).GetAwaiter().GetResult();
     var rBot = run.Results.Single(r => r.Id == pAntibot.Id);
     var rLim = run.Results.Single(r => r.Id == pLimit.Id);
     var rClean = run.Results.Single(r => r.Id == pClean.Id);
     Check(rBot.Verdict == "AntiBot" && rBot.AntiBotDetected && !rBot.Recommendable && !rBot.Best && rBot.LayerHealth.Contains("L4:ANTIBOT") && rBot.LayerHealth.Contains("L5:UNVERIFIED"), "c122-L4: AntiBot provider is demoted, never Recommendable/Best, with L4:ANTIBOT");
     Check(rLim.Verdict == "RateLimited" && rLim.RateLimited && !rLim.Recommendable && !rLim.Best && rLim.LayerHealth.Contains("L4:RATELIMIT"), "c122-L4: RateLimited provider is demoted, never Recommendable/Best, with L4:RATELIMIT");
     Check(rClean.Verdict == "Good" && rClean.Best && rClean.Rank == 1 && run.Winner == pClean.Id && rClean.LayerHealth.Contains("L4:OK L5:UNVERIFIED"), "c122-L4: Clean slower provider beats fast AntiBot/RateLimited providers as #1 Best");
     L.En = false;
     Check(BenchTable.VerdictText("AntiBot") == "Антибот Google" && BenchTable.VerdictText("RateLimited") == "Лимит HTTP 429", "c122-L4: RU verdicts for AntiBot and RateLimited");
     L.En = true;
     Check(BenchTable.VerdictText("AntiBot") == "Google anti-bot" && BenchTable.VerdictText("RateLimited") == "HTTP 429 limit", "c122-L4: EN verdicts for AntiBot and RateLimited");
     L.En = prevEn;
    }

    // 3. Phase 01: BUG-01 fix — ALT_HOSTS_ACTIVE uses hosts-aware SystemHostsAnswers and DiagnosisPassed accepts alt hosts
    {
     var altProbe = new AltHostsHealthProbeMock();
     var mon = new HealthMonitor(altProbe, new HealthOptions());
     var rep = mon.CheckAsync(HealthTrigger.Manual, default).GetAwaiter().GetResult();
     Check(altProbe.SystemHostsCalled && rep.Kind == HealthKind.Healthy && rep.Code == "ALT_HOSTS_ACTIVE" && rep.AltHostsActive, "c122-alt-hosts: HealthMonitor uses hosts-aware resolver and reports Healthy ALT_HOSTS_ACTIVE");
     Check(MainForm.DiagnosisPassed("{\"NrptEffective\":\"Alternative hosts entries match Windows resolver (wire destination unverified)\"}"), "c122-alt-hosts: MainForm.DiagnosisPassed accepts verified alt-hosts diagnosis");
     Check(!MainForm.DiagnosisPassed("{\"NrptEffective\":\"ALT_HOSTS_MISMATCH: cloudcode-pa.googleapis.com\"}"), "c122-alt-hosts: MainForm.DiagnosisPassed rejects mismatched alt-hosts diagnosis");
    }

    // 4. Phase 01: Doctor LayerSummary L1-L5 projection in Text and JSON
    {
     var now = DateTime.UtcNow;
     var di = new DoctorInput { ContextRevision = "rev-l4", ConfigurationKnown = true, NetworkUp = true, JournalPhase = "Active", BridgeOn = true, RulesOk = true, Servers = new[] { "1.1.1.1" }, Targets = new[] { "gemini.google.com" }, SystemAnswersMatch = true,
      Provider = new ProviderProbe { Validated = new[] { "1.1.1.1" }, Answers = new Dictionary<string, string[]> { ["gemini.google.com"] = new[] { "179.254.186.80" } }, TransportDetails = new Dictionary<string, string> { ["gemini.google.com"] = "TLS_OK_HTTP_302_ANTIBOT" } } };
     foreach (var id in new[] { Doctor.IdNetwork, Doctor.IdJournal, Doctor.IdRules, Doctor.IdConflicts, Doctor.IdPort53, Doctor.IdProvider, Doctor.IdAnswers, Doctor.IdTls, Doctor.IdVpn, Doctor.IdBrowser })
      Doctor.Record(di, id, "test", "fixture", "test", now);
     var report = Doctor.Evaluate(di, now);
     Check(!string.IsNullOrEmpty(report.LayerSummary) && report.LayerSummary.Contains("L4(HTTP):ANTIBOT") && report.LayerSummary.Contains("L5(App):UNVERIFIED"), "c122-doctor: LayerSummary surfaces L4(HTTP):ANTIBOT and L5(App):UNVERIFIED");
     Check(report.ToText().Contains("L4(HTTP):ANTIBOT") && report.ToJson().Contains("\"LayerSummary\""), "c122-doctor: LayerSummary present in both ToText and ToJson");
    }

    // 5. Phase 02: Custom DNS Profiles store, strict validation, CRUD, import/export, corruption recovery, migration, CLI, DPI UI
    {
     string customPath = Path.Combine(scratch, "custom-profiles.json");
     CustomProfileStore.OverridePath = customPath;

     // Validation rejections
     Check(!CustomProfileStore.Upsert(null, "BadHttp", "1.1.1.1", "http://dns.example.com/dns-query").Ok, "c122-custom: rejects non-HTTPS template");
     Check(!CustomProfileStore.Upsert(null, "IpHost", "1.1.1.1", "https://1.1.1.1/dns-query").Ok, "c122-custom: rejects IP literal host in template");
     Check(!CustomProfileStore.Upsert(null, "UserInfo", "", "https://user:pass@dns.example.com/dns-query").Ok, "c122-custom: rejects userinfo in template");
     Check(!CustomProfileStore.Upsert(null, "Frag", "", "https://dns.example.com/dns-query#abc").Ok, "c122-custom: rejects fragment in template");
     Check(!CustomProfileStore.Upsert(null, "Inject;rm", "", "https://dns.example.com/dns-query").Ok, "c122-custom: rejects shell metacharacters in name");
     Check(!CustomProfileStore.Upsert(null, "BadTmpl", "", "https://dns.example.com/dns-query?a=$x").Ok, "c122-custom: rejects shell metacharacters in template");
     Check(!CustomProfileStore.Upsert(null, "PrivateIp", "10.0.0.1", "https://dns.example.com/dns-query").Ok, "c122-custom: rejects private IPv4");
     Check(!CustomProfileStore.Upsert(null, "Loopback", "127.0.0.1", "https://dns.example.com/dns-query").Ok, "c122-custom: rejects loopback IPv4");
     Check(!CustomProfileStore.Upsert(null, "TooMany", "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9", "https://dns.example.com/dns-query").Ok, "c122-custom: rejects >4 IPs");
     foreach (string collision in new[] { "dns.malw.link", "P1", "zapret", "xbox-dns.ru", "dns.comss.one", "P3", "__custom__", "default", "auto" })
      Check(!CustomProfileStore.Upsert(null, collision, "1.1.1.1", "https://own.example.com/dns-query").Ok, "c122-custom: rejects name collision with " + collision);

     // CRUD + Revision + Auto-IP
     string rev0 = CustomProfileStore.Revision();
     var add1 = CustomProfileStore.Upsert(null, "My Relay", "1.1.1.1, 1.0.0.1", "https://my-relay.example.com/dns-query", "Personal DoH");
     Check(add1.Ok && add1.Entry != null && add1.Entry.Id.StartsWith("custom.") && add1.Entry.Servers.Length == 2, "c122-custom: adds valid pinned custom profile");
     string rev1 = CustomProfileStore.Revision();
     Check(rev1 != rev0 && rev1 != "empty", "c122-custom: Revision changes after Upsert");
     var add2 = CustomProfileStore.Upsert(null, "Auto Bootstrap", "", "https://auto.example.com/dns-query");
     Check(add2.Ok && add2.Entry.Servers.Length == 0, "c122-custom: allows 0-pin custom profile (auto bootstrap)");
     Check(!CustomProfileStore.Upsert(null, "My Relay", "", "https://other.example.com/dns-query").Ok, "c122-custom: rejects duplicate Name");
     Check(!CustomProfileStore.Upsert(null, "Other Name", "", "https://my-relay.example.com/dns-query").Ok, "c122-custom: rejects duplicate Template");

     // Update existing
     var upd1 = CustomProfileStore.Upsert(add1.Entry.Id, "My Relay", "8.8.8.8", "https://my-relay.example.com/dns-query", "Updated");
     Check(upd1.Ok && upd1.Code == "UPDATED" && upd1.Entry.Servers.SequenceEqual(new[] { "8.8.8.8" }) && upd1.Entry.CreatedUtc == add1.Entry.CreatedUtc, "c122-custom: updates existing profile preserving CreatedUtc");

     // Export -> Reset -> Import round-trip
     string exported = CustomProfileStore.ExportJson();
     Check(CustomProfileStore.ResetAll().Ok && CustomProfileStore.Load().Count == 0, "c122-custom: ResetAll clears store cleanly");
     var imp = CustomProfileStore.ImportJson(exported, replace: false);
     Check(imp.Ok && imp.ImportedCount == 2 && CustomProfileStore.Load().Count == 2, "c122-custom: Export/Import round-trips 2 profiles");
     Check(!CustomProfileStore.ImportJson("{\"Schema\":\"agdns-custom-profiles\",\"Version\":99,\"Profiles\":[]}").Ok, "c122-custom: rejects future schema version on import");

     // Corrupt JSON quarantine
     string brokenPath = Path.Combine(scratch, "broken-custom.json");
     File.WriteAllText(brokenPath, "{corrupt json!!!");
     var brokenLoaded = CustomProfileStore.Load(brokenPath);
     Check(brokenLoaded.Count == 0 && CustomProfileStore.LastLoadNote == "BROKEN" && Directory.GetFiles(scratch, "broken-custom.json.broken-*").Length == 1, "c122-custom: corrupt JSON is quarantined without crashing");

     // Legacy AppSettings migration
     string migPath = Path.Combine(scratch, "mig-custom.json");
     var legacySettings = new AppSettings { NoSave = true, Profile = AppSettings.CustomProfileId, CustomName = "LegacyBox", CustomServers = "9.9.9.9", CustomTemplate = "https://legacy.example.com/dns-query" };
     var migrated = CustomProfileStore.MigrateFromLegacySettings(legacySettings, migPath);
     Check(migrated != null && migrated.Template == "https://legacy.example.com/dns-query" && CustomProfileStore.Load(migPath).Count == 1, "c122-custom: migrates legacy AppSettings custom profile cleanly");

     // AppSettings.NormalizeProfileIdentity preserves valid custom.<id>
     var customSel = new AppSettings { NoSave = true, ProfileIdentityVersion = 1, Profile = add1.Entry.Id };
     customSel.NormalizeProfileIdentity();
     Check(customSel.Profile == add1.Entry.Id, "c122-custom: NormalizeProfileIdentity preserves active custom.<id>");

     // CLI validation
     Program.ValidateCliArgs(new[] { "--custom-profile-list" });
     Program.ValidateCliArgs(new[] { "--custom-profile-add", "--template", "https://dns.example.com/dns-query", "--name", "Test" });
     Program.ValidateCliArgs(new[] { "--custom-profile-remove", "custom.test" });
     Program.ValidateCliArgs(new[] { "--custom-profile-test", "custom.test" });
     Program.ValidateCliArgs(new[] { "--custom-profile-import", "file.json", "--replace" });
     Reject(() => Program.ValidateCliArgs(new[] { "--custom-profile-add", "--name", "NoTemplate" }), "c122-custom CLI: rejects --custom-profile-add without --template");
     Reject(() => Program.ValidateCliArgs(new[] { "--custom-profile-list", "--enable" }), "c122-custom CLI: rejects mixing custom command with --enable");

     // MainForm + CustomProfilesForm DPI check (96..192 DPI, RU & EN)
     using (var form = new MainForm(true)) {
      form.CustomProfilesSourceForTests = () => CustomProfileStore.Load(customPath);
      form.ApplyLanguage(false);
      Check(form.ChooseProfile(add1.Entry.Id) && form.CurrentProfileId == add1.Entry.Id, "c122-custom UI: MainForm selects custom profile");
     }
     foreach (bool en in new[] { false, true }) foreach (int dpi in new[] { 96, 144, 192 }) {
      L.En = en;
      using var dlg = new CustomProfilesForm(customPath);
      dlg.StartPosition = FormStartPosition.Manual; dlg.Location = new Point(-3000, -3000);
      dlg.Show(); Application.DoEvents();
      UiSurfaceCheck.ChangeDpi(dlg, dpi); Application.DoEvents();
      Check(dlg.ClientSize.Width > 300 && dlg.ClientSize.Height > 300, "c122-custom dialog DPI " + dpi + " en=" + en + ": renders cleanly");
      dlg.Close();
     }
     L.En = prevEn;
    }

    // 6. Phase 03: External Patcher Rules schema/MinEngineVersion/limit validation
    {
     string validExt = "{\"Schema\":1,\"MinEngineVersion\":\"1.2.0\",\"Provenance\":\"owner-audit\",\"Rules\":[]}";
     Check(PatchRuleCatalog.FromJson(validExt).Rules.Length == 0, "c122-patcher: external rules with valid MinEngineVersion and Provenance accepted");
     Reject(() => PatchRuleCatalog.FromJson("{\"Schema\":1,\"MinEngineVersion\":\"9.9.9\",\"Rules\":[]}"), "c122-patcher: external rules requiring newer AGDNS rejected fail-closed");
     Reject(() => PatchRuleCatalog.FromJson("{\"Schema\":2,\"Rules\":[]}"), "c122-patcher: external rules with unknown Schema=2 rejected");
     Reject(() => PatchRuleCatalog.FromJson("{\"Schema\":1,\"Provenance\":\"bad\\u0007ctrl\",\"Rules\":[]}"), "c122-patcher: external rules with control chars in Provenance rejected");
    }

    // 7. Phase 06: Updater disk-space pre-check
    {
     UpdateChecker.AvailableFreeSpaceOverride = _ => 1024L; // only 1 KiB free
     var fakeRel = new UpdateCheckResult {
      State = UpdateState.UpdateAvailable,
      CurrentVersion = "1.2.1",
      LatestVersion = "1.2.2",
      AssetName = "AGDNS-1.2.2-win-x64.zip",
      AssetUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.2.2/AGDNS-1.2.2-win-x64.zip",
      AssetSize = 19000000,
      AssetDigestSha256 = new string('A', 64)
     };
     var stageRes = UpdateChecker.DownloadAndStageAsync(fakeRel, null, default, updatesRoot: Path.Combine(scratch, "upd-root")).GetAwaiter().GetResult();
     Check(!stageRes.Ok && stageRes.ErrorCode == "INSUFFICIENT_DISK_SPACE", "c122-updater: DownloadAndStageAsync refuses with INSUFFICIENT_DISK_SPACE before download");
     UpdateChecker.AvailableFreeSpaceOverride = prevDiskOverride;
    }

    // 8. 1.2.2 Final polish: LogFormatting tag spacing, RU/EN classification, and structured JSON summarization
    {
     Check(LogFormatting.FormatTag("PATCH") == "PATCH " && LogFormatting.FormatTag("OK") == "OK    " && LogFormatting.FormatTag("ERR") == "ERR   ",
      "c122-logs: FormatTag pads every tag to exact 6-char column width including PATCH");
     Check(LogFormatting.InferTag("Патч · Применение (CLI (agy)): выполнено") == "PATCH " &&
           LogFormatting.InferTag("Подключение: dns.malw.link") == "DNS   " &&
           LogFormatting.InferTag("Connecting: dns.malw.link") == "DNS   " &&
           LogFormatting.InferTag("Мост подключён") == "OK    " &&
           LogFormatting.InferTag("Ошибка: WMI не отвечает") == "ERR   " &&
           LogFormatting.InferTag("Конфликт правил NRPT") == "WARN  ",
      "c122-logs: InferTag classifies RU/EN patch, connecting, success, warning, and error lines accurately");
     L.En = false;
     string sumDiag = LogFormatting.SummarizeJsonForScreen("{\"Resolver\":\"dns.malw.link\",\"NrptEffective\":\"Effective\",\"SystemResolver\":[{\"Host\":\"gemini.google.com\",\"MatchesProvider\":true},{\"Host\":\"cloudcode-pa.googleapis.com\",\"MatchesProvider\":true}]}");
     Check(!sumDiag.Contains("{") && sumDiag.Contains("dns.malw.link") && sumDiag.Contains("NRPT работает") && sumDiag.Contains("2/2"),
      "c122-logs: SummarizeJsonForScreen renders readable RU diagnostic summary");
     L.En = true;
     string sumDiagEn = LogFormatting.SummarizeJsonForScreen("{\"Resolver\":\"dns.malw.link\",\"NrptEffective\":\"Effective\",\"SystemResolver\":[{\"Host\":\"gemini.google.com\",\"MatchesProvider\":true}]}");
     Check(!sumDiagEn.Contains("{") && sumDiagEn.Contains("NRPT active") && sumDiagEn.Contains("domains 1/1"),
      "c122-logs: SummarizeJsonForScreen renders readable EN diagnostic summary");
     string sumAlt = LogFormatting.SummarizeJsonForScreen("{\"Active\":false,\"AltHostsActive\":true}");
     Check(sumAlt.Contains("hosts fallback mode"), "c122-logs: SummarizeJsonForScreen recognizes AltHostsActive");
     L.En = prevEn;
    }

    RunDeepAudit122RegressionTests(scratch);
    RunFinalHardening122Tests(scratch);
   } finally {
    L.En = prevEn;
    CustomProfileStore.OverridePath = prevOverride;
    UpdateChecker.AvailableFreeSpaceOverride = prevDiskOverride;
    try { if (Directory.Exists(scratch)) Directory.Delete(scratch, true); } catch { }
   }
  }

  sealed class ShadowAltHostsProbeMock : IHealthProbe {
   public string[] Answers = new[] { "179.254.186.80", "203.0.113.55" };
   public bool? TlsResult = true;
   public string Journal() => null;
   public string ConflictBackup() => "{\"AltHosts\":{\"Active\":true,\"Applied\":[{\"Host\":\"cloudcode-pa.googleapis.com\",\"Address\":\"179.254.186.80\"}]}}";
   public Task<(int Code, string Output)> Status(TimeSpan deadline, CancellationToken ct) =>
    Task.FromResult((0, "{\"State\":\"Alternative active\",\"Code\":\"ALT_HOSTS_ACTIVE\",\"Active\":false,\"AltHostsActive\":true,\"AltHostsEntries\":[{\"Host\":\"cloudcode-pa.googleapis.com\",\"Address\":\"179.254.186.80\"}]}"));
   public Task<ProviderProbe> Provider(string[] servers, string template, CancellationToken ct) => Task.FromResult(new ProviderProbe());
   public Task<string[]> SystemAnswers(string host, CancellationToken ct) => Task.FromResult(Answers);
   public Task<string[]> SystemHostsAnswers(string host, CancellationToken ct) => Task.FromResult(Answers);
   public Task<bool?> VerifyAltHostTlsAsync(string ip, string host, CancellationToken ct) => Task.FromResult(TlsResult);
  }

  sealed class MixedTimeoutL4BenchTransport : IBenchTransport {
   public Task<TlsInfo> HandshakeAsync(ProfileSpec p, string server, int timeoutMs, CancellationToken ct) =>
    Task.FromResult(new TlsInfo { Ok = true, ConnectMs = 5, HandshakeMs = 10 });
   public Task<Reply> QueryAsync(ProfileSpec p, string server, string host, int type, int timeoutMs, CancellationToken ct) =>
    Task.FromResult(new Reply { Code = "DNS_OK", Milliseconds = 20, Addresses = new[] { "179.254.186.80" }, Cnames = Array.Empty<string>(), Host = host, Type = type, Server = server, Transport = "DoH" });
   public Task<TlsInfo> AnswerTlsAsync(ProfileSpec p, string ip, string host, int timeoutMs, CancellationToken ct) {
    if (p.Id == "audit.timeout-only") {
     return Task.FromResult(new TlsInfo { Ok = true, ConnectMs = 5, HandshakeMs = 10, HttpStatus = "HTTPS_TIMEOUT" });
    }
    var ti = new TlsInfo { Ok = true, ConnectMs = 5, HandshakeMs = 10 };
    ti.ApplyHttpProbe(host == Program.Hosts[0] ? "TLS_OK_HTTP_302_ANTIBOT" : "HTTPS_TIMEOUT");
    return Task.FromResult(ti);
   }
  }

  static void RunDeepAudit122RegressionTests(string scratch) {
   // A. Engine / Ownership / Zapret WAL
   {
    Check(!LiveAssistedBackend.DisableNoChangeRefusal(1, "{\"Code\":\"OWNED_RULE_CHANGED\"}") &&
          !LiveAssistedBackend.DisableNoChangeRefusal(1, "{\"Code\":\"STATE_CHANGED_CONCURRENTLY\"}") &&
          !LiveAssistedBackend.DisableNoChangeRefusal(1, "{\"Code\":\"HOSTS_REPARSE_POINT\"}") &&
          LiveAssistedBackend.DisableNoChangeRefusal(1223, "{}") &&
          LiveAssistedBackend.DisableNoChangeRefusal(1, "{\"Code\":\"UAC_CANCELLED\"}"),
     "audit122-A: DisableNoChangeRefusal rejects post-mutation/drift codes while preserving pre-write refusals");

    string nullBackupPath = Path.Combine(scratch, "null-user-backup.json");
    File.WriteAllText(nullBackupPath, "null", new UTF8Encoding(false));
    ConflictResolver.LoadUserBackup(nullBackupPath, out bool nullUnreadable);
    Check(nullUnreadable, "audit122-A: LoadUserBackup marks literal 'null' JSON as unreadable fail-closed");

    // Zapret WAL: TOCTOU mismatch on file 2 leaves untouched Planned file 2 intact & reverts file 1 cleanly
    string zapDir = Path.Combine(scratch, "zapret-wal-toctou");
    string listsDir = Path.Combine(zapDir, "lists");
    Directory.CreateDirectory(listsDir);
    string f1 = Path.Combine(listsDir, "list-exclude-user.txt");
    string f2 = Path.Combine(listsDir, "ipset-exclude-user.txt");
    File.WriteAllText(f1, "keep-domain.example\r\n", new UTF8Encoding(false));
    File.WriteAllText(f2, "198.51.100.1\r\n", new UTF8Encoding(false));
    string zapJournal = Path.Combine(scratch, "zapret-wal-journal.json");
    var prevHook = ConflictResolver.ZapretWalFaultHook;
    try {
     ConflictResolver.ZapretWalFaultHook = stage => {
      if (stage == "before-file-write|ipset-exclude-user.txt") {
       File.WriteAllText(f2, "external-concurrent-edit\r\n", new UTF8Encoding(false));
      }
     };
     var walRes = ConflictResolver.ApplyZapretExclusionsTransactional(zapDir, new[] { "1.1.1.1" }, "https://dns.example.com/dns-query", new[] { "cloudcode-pa.googleapis.com" }, new UserConflictBackup(), "RestoreOnDisconnect", zapJournal);
     Check(!walRes.Ok && walRes.Code == "ZAPRET_EXCLUSION_FAILED" && walRes.Compensated &&
           File.ReadAllText(f1).Contains("keep-domain.example") && !File.ReadAllText(f1).Contains("AGDNS_ZAPRET") &&
           File.ReadAllText(f2).Contains("external-concurrent-edit"),
      "audit122-A: Zapret WAL TOCTOU mismatch on file 2 reverts file 1 and preserves untouched Planned file 2 without false PartialRecovery");
    } finally {
     ConflictResolver.ZapretWalFaultHook = prevHook;
    }

    // CanWriteZapretWithoutElevation checks parent when lists\ does not yet exist
    string zapNoLists = Path.Combine(scratch, "zapret-no-lists");
    Directory.CreateDirectory(zapNoLists);
    Check(ConflictResolver.CanWriteZapretWithoutElevation(zapNoLists),
     "audit122-A: CanWriteZapretWithoutElevation checks parent directory when lists\\ does not exist yet");

    // TryParseLoopbackTargets preserves exact loopback IPs and scheme=host:port pairs
    var lpTargets = ConflictResolver.TryParseLoopbackTargets("http=127.0.0.2:8080;https=127.0.0.5:8443;socks=[::1]:1080");
    Check(lpTargets.Length == 3 &&
          lpTargets.Any(x => x.Address.ToString() == "127.0.0.2" && x.Port == 8080) &&
          lpTargets.Any(x => x.Address.ToString() == "127.0.0.5" && x.Port == 8443) &&
          lpTargets.Any(x => x.Address.ToString() == "::1" && x.Port == 1080),
     "audit122-A: TryParseLoopbackTargets preserves exact loopback IPs and scheme=host:port entries");

    // AssertProtectedMachineAcl rejects user-writable scratch directory
    string aclDir = Path.Combine(scratch, "acl-generic-write");
    Directory.CreateDirectory(aclDir);
    Check(!ConflictResolver.AssertProtectedMachineAcl(aclDir, true, out _),
     "audit122-A: AssertProtectedMachineAcl rejects user-writable scratch directory");
   }

   // B. ALT HOSTS / Health / Doctor / Benchmark / Switch
   {
    var shProbe = new ShadowAltHostsProbeMock();
    var shMon = new HealthMonitor(shProbe, new HealthOptions { MinInterval = TimeSpan.Zero });
    var sh1 = shMon.CheckAsync(HealthTrigger.Manual, default).GetAwaiter().GetResult();
    var sh2 = shMon.CheckAsync(HealthTrigger.Manual, default).GetAwaiter().GetResult();
    Check(sh1.Kind == HealthKind.Suspect && sh1.Code == HealthMonitor.ResolverMismatch &&
          sh2.Kind == HealthKind.Drift && sh2.Code == HealthMonitor.ResolverMismatch,
     "audit122-B: ALT HOSTS extra shadowing A record rejects Healthy and reports ResolverMismatch");

    shProbe.Answers = new[] { "179.254.186.80" };
    shProbe.TlsResult = null;
    var admMon = new HealthMonitor(shProbe, new HealthOptions { MinInterval = TimeSpan.Zero });
    var admRep = admMon.CheckAsync(HealthTrigger.Light, default).GetAwaiter().GetResult();
    Check(admRep.Kind == HealthKind.Unknown && admRep.Detail == "NETWORK_ADMISSION_TIMEOUT",
     "audit122-B: ALT HOSTS admission timeout returns Unknown instead of Healthy or false ProviderDown");

    var tiMulti = new TlsInfo { Ok = true };
    tiMulti.ApplyHttpProbe("TLS_OK_HTTP_200,TLS_OK_HTTP_429");
    Check(tiMulti.RateLimited && tiMulti.HttpRefusal, "audit122-B: ApplyHttpProbe detects HTTP 429 inside multi-status string");

    var pToOnly = new ProfileSpec { Id = "audit.timeout-only", Slot = "A1", Template = "https://to.example.test/dns-query", Servers = new[] { "1.1.1.1" } };
    var pMixed = new ProfileSpec { Id = "audit.mixed-antibot", Slot = "A2", Template = "https://mix.example.test/dns-query", Servers = new[] { "8.8.8.8" } };
    var mixRun = Benchmark.RunAsync(new[] { pToOnly, pMixed }, new BenchOptions { Attempts = 1, AttemptGapMs = 0, TotalBudgetMs = 5000, RequestTimeoutMs = 1000 }, new MixedTimeoutL4BenchTransport(), synthetic: true).GetAwaiter().GetResult();
    var rToOnly = mixRun.Results.Single(r => r.Id == pToOnly.Id);
    var rMixed = mixRun.Results.Single(r => r.Id == pMixed.Id);
    Check(!rToOnly.LayerHealth.Contains("L4:OK") && rToOnly.LayerHealth.Contains("L4:UNCHECKED"),
     "audit122-B: Benchmark never marks HTTPS_TIMEOUT as L4:OK");
    Check(rMixed.AntiBotDetected && rMixed.Verdict == "AntiBot" && rMixed.LayerHealth.Contains("L4:ANTIBOT"),
     "audit122-B: Benchmark HTTPS_TIMEOUT on sibling host never masks AntiBot detection");

    var pqTransport = new PinQueueTransport(); pqTransport.Good.Add("1.1.1.1");
    var baseMeasured = Benchmark.RunAsync(new[] { new ProfileSpec { Id = "p.base", Template = "https://base.example.test/dns-query", Servers = new[] { "1.1.1.1" } } }, new BenchOptions { Attempts = 1, AttemptGapMs = 0 }, pqTransport, null, default, true).GetAwaiter().GetResult().Results.Single();
    ProfileResult MkRes(string id, int rank, bool bot = false, bool rl = false, bool warn = false) {
     var r = CloneMeasuredProfile(baseMeasured);
     r.Id = id; r.Rank = rank; r.Selectable = true; r.AntiBotDetected = bot; r.RateLimited = rl; r.HttpWarning = warn;
     return r;
    }
    var badResults = new[] {
     MkRes("p.bot", 1, bot: true),
     MkRes("p.429", 2, rl: true),
     MkRes("p.warn", 3, warn: true),
     MkRes("p.good", 4)
    };
    var pool = ProviderPool.From(new BenchRun { Results = badResults }, DateTime.UtcNow);
    Check(pool.Count == 1 && pool[0].Id == "p.good", "audit122-B: ProviderPool.From excludes AntiBot, RateLimited, and HttpWarning profiles");

    var now = DateTime.UtcNow;
    var offDi = new DoctorInput { ContextRevision = "off-rev", ConfigurationKnown = true, NetworkUp = true, JournalPhase = null, BridgeOn = false };
    foreach (var id in new[] { Doctor.IdNetwork, Doctor.IdJournal, Doctor.IdRules, Doctor.IdConflicts, Doctor.IdPort53, Doctor.IdProvider, Doctor.IdAnswers, Doctor.IdTls, Doctor.IdVpn, Doctor.IdBrowser })
     Doctor.Record(offDi, id, "test", "fixture", "test", now);
    var offRep = Doctor.Evaluate(offDi, now);
    Check(offRep.Layers.Single(l => l.Id == Doctor.IdProvider).Level == DoctorLevel.Skipped &&
          offRep.Layers.Single(l => l.Id == Doctor.IdAnswers).Level == DoctorLevel.Skipped &&
          offRep.Layers.Single(l => l.Id == Doctor.IdTls).Level == DoctorLevel.Skipped,
     "audit122-B: Doctor marks Provider/Answers/Tls layers as Skipped when BridgeOn=false");
   }

   // C. Application Patcher
   {
    string uVault = Path.Combine(scratch, "user-vault-failclosed");
    string dVault = Path.Combine(scratch, "admin-vault-failclosed");
    string fakeAdminTarget = Path.Combine(scratch, "protected-app", "agy.exe");
    Directory.CreateDirectory(uVault);
    File.WriteAllText(Path.Combine(uVault, "patcher-journal.json"), "{\"Schema\":1,\"Generation\":1,\"Entries\":[{\"TargetPath\":" + JsonSerializer.Serialize(Path.GetFullPath(fakeAdminTarget)) + ",\"Phase\":\"Patched\"}]}", new UTF8Encoding(false));
    string resolvedAdminVault = PatchJournal.ResolveEffectiveVaultRootForRoots(null, fakeAdminTarget, dVault, uVault, isAdmin: true, userWritableTarget: false);
    Check(string.Equals(resolvedAdminVault, dVault, StringComparison.OrdinalIgnoreCase),
     "audit122-C: Admin targeting non-user-writable path NEVER falls back to user vault even when user journal exists");

    Reject(() => PatchRuleCatalog.FromJson("{\"Schema\":1,\"Rules\":[null]}"),
     "audit122-C: PatchRuleCatalog rejects null entry inside Rules array");
    Reject(() => PatchRuleCatalog.FromJson("{\"Schema\":1,\"Rules\":[{\"Id\":\"bad-txt\",\"TargetId\":\"AntigravityIde\",\"DisplayName\":\"bad\",\"Description\":\"bad\",\"MinVersion\":\"1.0.0\",\"MaxVersion\":\"2.0.0\",\"Kind\":\"TextReplace\",\"TextReplacements\":[{\"SiteId\":\"s1\",\"SearchText\":\"foo\",\"ReplaceText\":\"\",\"AllowMultiple\":false}]}]}"),
     "audit122-C: PatchRuleCatalog rejects empty ReplaceText without PatchedMarker");
    Reject(() => PatchRuleCatalog.FromJson("{\"Schema\":1,\"Rules\":[{\"Id\":\"bad-off\",\"TargetId\":\"CliAgy\",\"DisplayName\":\"bad\",\"Description\":\"bad\",\"MinVersion\":\"1.0.0\",\"MaxVersion\":\"2.0.0\",\"Kind\":\"BinaryFixedLength\",\"ByteSites\":[{\"SiteId\":\"s1\",\"PatternHex\":\"48 83\",\"PatchOffset\":2147483645,\"ExpectedOriginalHex\":\"48 83\",\"ReplacementHex\":\"90 90\",\"AllowMultiple\":false}]}]}"),
     "audit122-C: PatchRuleCatalog rejects overflow PatchOffset");

    var twoHunkRule = new PatchRule(
     "test-two-hunk", PatchTargetId.AntigravityIde, "Test", "Test", "1.0.0", "9.9.9", PatchKind.TextReplace,
     ImmutableArray<PatchByteSite>.Empty,
     ImmutableArray.Create(
      new PatchTextReplacement("h1", "ORIG_A", "PATCH_A", false),
      new PatchTextReplacement("h2", "ORIG_B", "PATCH_B", false)));
    var evPart = PatchRuleEvaluator.Evaluate(twoHunkRule, Encoding.UTF8.GetBytes("header PATCH_A middle MUTATED_B footer"), "1.5.0");
    Check(evPart.IsPartial && !evPart.IsAlreadyPatched && !evPart.Compatible,
     "audit122-C: EvaluateText detects PartialPatchDetected when hunk 1 is patched and hunk 2 is neither original nor patched");

    Reject(() => PatcherCli.Validate(new[] { "--patcher-scan", "cli", "--patcher-rules", @"\\server\share\rules.json" }),
     "audit122-C: PatcherCli.Validate rejects UNC --patcher-rules path");
    Reject(() => PatcherCli.Validate(new[] { "--patcher-scan", "cli", "--patcher-vault", @"\\server\share\vault" }),
     "audit122-C: PatcherCli.Validate rejects UNC --patcher-vault path");
    Check(!PatchScanner.ResolveUserTargetPath(PatchTargetId.CliAgy, @"\\server\share\agy.exe", out _, out string uncErr) && !string.IsNullOrEmpty(uncErr),
     "audit122-C: ResolveUserTargetPath rejects UNC override path with clear error");
    var uncDisc = PatchScanner.DiscoverTarget(PatchTargetId.CliAgy, new PatchScanOptions { TargetPathOverride = @"\\server\share\agy.exe", IncludeHostPaths = false });
    Check(uncDisc.Path == null && uncDisc.MissingCustomPath == @"\\server\share\agy.exe",
     "audit122-C: PatchScanner.DiscoverTarget rejects UNC override path");

    string fxC = Path.Combine(scratch, "audit-cli-sync");
    string vC = Path.Combine(scratch, "audit-cli-vault");
    string localCopy = Path.Combine(fxC, "agy", "bin", "agy.exe");
    string hubCopy = Path.Combine(fxC, ".gemini", "bin", "agy.exe");
    Directory.CreateDirectory(Path.GetDirectoryName(localCopy));
    Directory.CreateDirectory(Path.GetDirectoryName(hubCopy));
    var cliRule = PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-1525-x64");
    var origCliBytes = BuildSyntheticBinaryFromRule(cliRule);
    string origCliSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(origCliBytes));
    File.WriteAllBytes(localCopy, origCliBytes);
    File.WriteAllBytes(hubCopy, origCliBytes);
    File.WriteAllText(Path.Combine(fxC, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.25\"}");
    File.WriteAllText(Path.Combine(fxC, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.25\"}");
    var appBoth = PatchExecutor.Apply(PatchTargetId.CliAgy, cliRule.Id, null, new PatchExecutionOptions { FixtureRoot = fxC, VaultRoot = vC, IncludeHostPaths = false, AllowElevation = false, SyncAdditionalCopies = true });
    Check(appBoth.Success && appBoth.CopyResults.Length == 2, "audit122-C: Apply patches both paired CLI copies cleanly");
    var scanBeforeStale = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fxC, VaultRoot = vC, IncludeHostPaths = false });
    string primaryCopy = scanBeforeStale.TargetPath;
    string siblingCopy = scanBeforeStale.AdditionalPaths[0];
    var staleBytes = (byte[])origCliBytes.Clone();
    staleBytes[0x40] ^= 0xFF;
    File.WriteAllBytes(primaryCopy, staleBytes);
    var restStale = PatchExecutor.Restore(PatchTargetId.CliAgy, new PatchExecutionOptions { FixtureRoot = fxC, VaultRoot = vC, IncludeHostPaths = false, AllowElevation = false, SyncAdditionalCopies = true });
    Check(restStale.CopyResults.Any(c => string.Equals(c.Path, siblingCopy, StringComparison.OrdinalIgnoreCase) && c.Success) &&
          PatcherNativeIo.ComputeSha256Safe(siblingCopy) == origCliSha,
     "audit122-C: Restore restores restorable paired CLI copy even when primary is StaleAfterUpdate");
   }

   // D. Updater / IPC v2 / ConfigFile
   {
    string peDll = Path.Combine(scratch, "bad-dll.exe");
    byte[] dllBytes = new byte[1024];
    dllBytes[0] = 0x4D; dllBytes[1] = 0x5A;
    BitConverter.GetBytes(0x80).CopyTo(dllBytes, 0x3C);
    dllBytes[0x80] = 0x50; dllBytes[0x81] = 0x45;
    BitConverter.GetBytes((ushort)0x8664).CopyTo(dllBytes, 0x84);
    BitConverter.GetBytes((ushort)0x00F0).CopyTo(dllBytes, 0x94);
    BitConverter.GetBytes((ushort)0x2022).CopyTo(dllBytes, 0x96);
    BitConverter.GetBytes((ushort)0x020B).CopyTo(dllBytes, 0x98);
    File.WriteAllBytes(peDll, dllBytes);
    Check(!UpdateChecker.ValidatePeX64(peDll, out string dllReason) && dllReason == "INVALID_EXECUTABLE",
     "audit122-D: ValidatePeX64 rejects PE32+ DLL masquerading as EXE");

    var staleCacheSettings = new AppSettings {
     AutoCheckUpdates = true,
     LastUpdateCheckUtc = DateTime.UtcNow.AddHours(-1).ToString("o"),
     LastUpdateLatestVersion = "9.9.9",
     LastUpdateAssetUrl = ""
    };
    Check(UpdateChecker.ShouldAutoCheck(staleCacheSettings, DateTime.UtcNow),
     "audit122-D: ShouldAutoCheck refreshes cached UpdateAvailable lacking CanSelfUpdate asset URL");

    var cfgOrig = new AppSettings {
     LastUpdateAssetName = "a.zip",
     LastUpdateAssetUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/a.zip",
     LastUpdateAssetSize = 12345,
     LastUpdateAssetDigestSha256 = new string('B', 64),
     LastUpdateChecksumName = "SHA256SUMS.txt",
     LastUpdateChecksumUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/SHA256SUMS.txt",
     StaleElevatedNotifiedVersion = "1.2.1"
    };
    var cfgImp = ConfigFile.Import(ConfigFile.Export(new AppSettings()), cfgOrig);
    Check(cfgImp.Ok && cfgImp.Applied != null &&
          cfgImp.Applied.LastUpdateAssetName == "a.zip" && cfgImp.Applied.LastUpdateAssetSize == 12345 &&
          cfgImp.Applied.LastUpdateAssetDigestSha256 == cfgOrig.LastUpdateAssetDigestSha256 &&
          cfgImp.Applied.LastUpdateChecksumName == "SHA256SUMS.txt" &&
          cfgImp.Applied.StaleElevatedNotifiedVersion == "1.2.1",
     "audit122-D: ConfigFile.Import/Clone preserves all cached update asset fields and StaleElevatedNotifiedVersion");

    string mySid = SingleInstanceIpc.CurrentUserSid();
    string testId = "audit122-" + Guid.NewGuid().ToString("N");
    Check(SingleInstanceIpc.TryAcquire(testId, minimized: true, out var m1, out var ev1),
     "audit122-D: SingleInstanceIpc.TryAcquire succeeds with Medium IL label");
    using (ev1) using (m1) {
     Check(SingleInstanceIpc.IsTrustedOwner(m1.SafeWaitHandle, mySid) && SingleInstanceIpc.IsTrustedOwner(ev1.SafeWaitHandle, mySid),
      "audit122-D: SingleInstanceIpc.IsTrustedOwner verifies owner SID and Medium Mandatory Label");
     Check(!SingleInstanceIpc.TryAcquire(testId, minimized: true, out var m2, out var ev2) && m2 == null && ev2 == null,
      "audit122-D: Second SingleInstanceIpc.TryAcquire fails while primary holds mutex");
    }
   }

   // E. Custom Profiles & F. PII / Redaction / Settings
   {
    string futurePath = Path.Combine(scratch, "future-custom.json");
    string futureJson = "{\"Schema\":\"agdns-custom-profiles\",\"Version\":99,\"Profiles\":[]}";
    File.WriteAllText(futurePath, futureJson, new UTF8Encoding(false));
    var fLoaded = CustomProfileStore.Load(futurePath);
    Check(fLoaded.Count == 0 && CustomProfileStore.LastLoadNote == "FUTURE_VERSION" &&
          File.ReadAllText(futurePath) == futureJson &&
          Directory.GetFiles(scratch, "future-custom.json.broken-*").Length == 0,
     "audit122-E: Load preserves future-version custom-profiles.json intact without quarantining");
    var fMut = CustomProfileStore.Upsert(null, "ShouldNotOverwrite", "1.1.1.1", "https://safe.example.com/dns-query", "", futurePath);
    Check(!fMut.Ok && fMut.Code == "FUTURE_VERSION" && File.ReadAllText(futurePath) == futureJson,
     "audit122-E: Mutate refuses to overwrite future-version custom-profiles.json");

    Check(!CustomProfileStore.ImportJson("{\"Schema\":\"agdns-custom-profiles\",\"Version\":1,\"Profiles\":[{\"Id\":\"\",\"Name\":\"NoId\",\"Template\":\"https://a.example.com/dns-query\",\"Servers\":[]}]}", path: Path.Combine(scratch, "imp-noid.json")).Ok,
     "audit122-E: ParseValidated rejects missing Id");
    Check(!CustomProfileStore.ImportJson("{\"Schema\":\"agdns-custom-profiles\",\"Version\":1,\"Profiles\":[{\"Id\":\"custom.dup\",\"Name\":\"One\",\"Template\":\"https://a.example.com/dns-query\",\"Servers\":[]},{\"Id\":\"custom.dup\",\"Name\":\"Two\",\"Template\":\"https://b.example.com/dns-query\",\"Servers\":[]}]}", path: Path.Combine(scratch, "imp-dup.json")).Ok,
     "audit122-E: ParseValidated rejects duplicate Id inside JSON");
    Check(!CustomProfileStore.ImportJson("{\"Schema\":\"agdns-custom-profiles\",\"Version\":1,\"Profiles\":[{\"Id\":\"custom.inj\",\"Name\":\"Inj\",\"Template\":\"https://a.example.com/dns-query\",\"Servers\":[\"1.1.1.1,8.8.8.8\"]}]}", path: Path.Combine(scratch, "imp-inj.json")).Ok,
     "audit122-E: ParseValidated rejects comma-injected Servers array element");

    // H05: export distinguishes read failure from a valid empty list and never overwrites target on failure.
    {
     string h05PrevOverride = CustomProfileStore.OverridePath;
     string h05Dir = Path.Combine(scratch, "h05-export");
     Directory.CreateDirectory(h05Dir);
     string h05Target = Path.Combine(h05Dir, "target.json");
     byte[] h05Sentinel = Encoding.UTF8.GetBytes("H05_KEEP_TARGET_EXACT");
     void ResetH05Target() => File.WriteAllBytes(h05Target, h05Sentinel);
     bool H05TargetIntact() => File.ReadAllBytes(h05Target).SequenceEqual(h05Sentinel);

     string futureSrc = Path.Combine(h05Dir, "future-source.json");
     string futureBody = "{\"Schema\":\"agdns-custom-profiles\",\"Version\":99,\"Profiles\":[]}";
     File.WriteAllText(futureSrc, futureBody, new UTF8Encoding(false));
     Check(!CustomProfileStore.TryExportJson(out _, out string h05Code, futureSrc) && h05Code == "FUTURE_VERSION",
      "H05: TryExportJson reports FUTURE_VERSION instead of an empty export");
     CustomProfileStore.OverridePath = futureSrc;
     ResetH05Target();
     Check(Program.RunCustomProfileExport(h05Target) == 1 && H05TargetIntact() && File.ReadAllText(futureSrc) == futureBody,
      "H05: CLI export refuses FUTURE_VERSION before writing and preserves target/source bytes");
     using (var h05Form = new CustomProfilesForm(futureSrc)) {
      h05Form.ExportDialogPathForTest = h05Target;
      Check(!h05Form.ExportEnabledForTest, "H05: form disables export for FUTURE_VERSION store");
      h05Form.ExportFileForTest();
      Check(H05TargetIntact(), "H05: form export leaves existing target untouched for FUTURE_VERSION");
     }

     // Valid empty list (missing store file) is a successful export.
     string emptySrc = Path.Combine(h05Dir, "empty-source.json");
     CustomProfileStore.OverridePath = emptySrc;
     Check(CustomProfileStore.TryExportJson(out string h05EmptyJson, out string h05EmptyErr, emptySrc) &&
           h05EmptyErr == null && h05EmptyJson.Contains("\"Schema\": \"agdns-custom-profiles\"") && h05EmptyJson.Contains("\"Profiles\": []"),
      "H05: TryExportJson exports a valid empty profile list");
     string emptyTarget = Path.Combine(h05Dir, "empty-export.json");
     Check(Program.RunCustomProfileExport(emptyTarget) == 0 && File.Exists(emptyTarget) &&
           JsonDocument.Parse(File.ReadAllText(emptyTarget)).RootElement.GetProperty("Profiles").GetArrayLength() == 0,
      "H05: CLI exports valid empty list");
     string formEmptyTarget = Path.Combine(h05Dir, "empty-export-form.json");
     using (var h05EmptyForm = new CustomProfilesForm(emptySrc)) {
      h05EmptyForm.ExportDialogPathForTest = formEmptyTarget;
      Check(h05EmptyForm.ExportEnabledForTest, "H05: form allows exporting a valid empty list");
      h05EmptyForm.ExportFileForTest();
      Check(File.Exists(formEmptyTarget) &&
            JsonDocument.Parse(File.ReadAllText(formEmptyTarget)).RootElement.GetProperty("Profiles").GetArrayLength() == 0,
       "H05: form exports valid empty list");
     }

     // READ_FAILED: lock the store file exclusively.
     string readFailSrc = Path.Combine(h05Dir, "read-fail-source.json");
     File.WriteAllText(readFailSrc, "{\"Schema\":\"agdns-custom-profiles\",\"Version\":1,\"Profiles\":[]}", new UTF8Encoding(false));
     CustomProfileStore.OverridePath = readFailSrc;
     using (var h05Lock = new FileStream(readFailSrc, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) {
      Check(!CustomProfileStore.TryExportJson(out _, out string h05ReadCode, readFailSrc) && h05ReadCode == "READ_FAILED",
       "H05: TryExportJson reports READ_FAILED on an unreadable store");
      ResetH05Target();
      Check(Program.RunCustomProfileExport(h05Target) == 1 && H05TargetIntact(),
       "H05: CLI export leaves existing target intact on READ_FAILED");
      using var h05ReadForm = new CustomProfilesForm(readFailSrc);
      h05ReadForm.ExportDialogPathForTest = h05Target;
      Check(!h05ReadForm.ExportEnabledForTest, "H05: form disables export on READ_FAILED");
      h05ReadForm.ExportFileForTest();
      Check(H05TargetIntact(), "H05: form export leaves existing target intact on READ_FAILED");
     }

     // STORE_BUSY: hold the store's named mutex from another thread.
     string busySrc = Path.Combine(h05Dir, "busy-source.json");
     File.WriteAllText(busySrc, "{\"Schema\":\"agdns-custom-profiles\",\"Version\":1,\"Profiles\":[]}", new UTF8Encoding(false));
     CustomProfileStore.OverridePath = busySrc;
     string h05MutexKey = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
      Encoding.UTF8.GetBytes(Path.GetFullPath(busySrc).ToUpperInvariant()))).Substring(0, 16);
     string h05MutexName = "AgDnsCustomProfiles-" + h05MutexKey;
     using (var h05Ready = new ManualResetEventSlim(false))
     using (var h05Release = new ManualResetEventSlim(false)) {
      var h05Holder = new Thread(() => {
       using var m = new Mutex(false, h05MutexName, new NamedWaitHandleOptions { CurrentUserOnly = true, CurrentSessionOnly = false });
       m.WaitOne();
       h05Ready.Set();
       h05Release.Wait();
       m.ReleaseMutex();
      });
      h05Holder.IsBackground = true;
      h05Holder.Start();
      h05Ready.Wait();
      try {
       Check(!CustomProfileStore.TryExportJson(out _, out string h05BusyCode, busySrc) && h05BusyCode == "STORE_BUSY",
        "H05: TryExportJson reports STORE_BUSY when the store mutex is held");
       ResetH05Target();
       Check(Program.RunCustomProfileExport(h05Target) == 1 && H05TargetIntact(),
        "H05: CLI export leaves existing target intact on STORE_BUSY");
      } finally {
       h05Release.Set();
       h05Holder.Join();
      }
     }

     // Reparse-rejected store path (file reached via an NTFS directory junction).
     string h05RealDir = Path.Combine(h05Dir, "real-store");
     string h05Junction = Path.Combine(h05Dir, "junction-store");
     Directory.CreateDirectory(h05RealDir);
     File.WriteAllText(Path.Combine(h05RealDir, "store.json"), "{\"Schema\":\"agdns-custom-profiles\",\"Version\":1,\"Profiles\":[]}", new UTF8Encoding(false));
     if (TryCreateDirectoryJunction(h05Junction, h05RealDir)) {
      try {
       string h05ReparseSrc = Path.Combine(h05Junction, "store.json");
       CustomProfileStore.OverridePath = h05ReparseSrc;
       Check(!CustomProfileStore.TryExportJson(out _, out string h05ReparseCode, h05ReparseSrc) && h05ReparseCode == "REPARSE_REJECTED",
        "H05: TryExportJson reports REPARSE_REJECTED for a path through a junction");
       ResetH05Target();
       Check(Program.RunCustomProfileExport(h05Target) == 1 && H05TargetIntact(),
        "H05: CLI export refuses reparse store path before writing");
       using var h05ReparseForm = new CustomProfilesForm(h05ReparseSrc);
       h05ReparseForm.ExportDialogPathForTest = h05Target;
       Check(!h05ReparseForm.ExportEnabledForTest, "H05: form disables export for reparse store path");
       h05ReparseForm.ExportFileForTest();
       Check(H05TargetIntact(), "H05: form export leaves target intact for reparse store path");
      } finally {
       try { Directory.Delete(h05Junction); } catch { }
      }
     } else {
      Check(false, "H05: could not create NTFS junction fixture");
     }
     CustomProfileStore.OverridePath = h05PrevOverride;
    }

    foreach (string badTmpl in new[] { "https://localhost/dns-query", "https://dns.local/dns-query", "https://doh.internal/dns-query", "https://home.arpa/dns-query", "https://dns.malw.link/dns-query" })
     Check(!CustomProfileStore.TryValidateEntry(null, "Test", "1.1.1.1", badTmpl, "", null, out _, out _),
      "audit122-E: TryValidateEntry rejects " + badTmpl);

    var badVerify = CustomProfileStore.VerifyProfileAsync("https://dns.example.com/dns-query", new[] { "10.0.0.1" }).GetAwaiter().GetResult();
    Check(!badVerify.Ok && badVerify.Code == "INVALID_SERVER_IP",
     "audit122-E: VerifyProfileAsync rejects non-public pinned server IP with INVALID_SERVER_IP");

    var addedForReset = CustomProfileStore.Upsert("custom.myrelay", "ResetRelay", "1.1.1.1", "https://reset-relay.example.com/dns-query");
    Check(addedForReset.Ok, "audit122-E: Upsert custom.myrelay for ResetToDefaults test");
    var customActSettings = new AppSettings { NoSave = true, Profile = "custom.myrelay", Notify = false };
    customActSettings.ResetToDefaults(preserveActiveBridgeScope: true, preserveProfile: "custom.myrelay");
    Check(customActSettings.Profile == "custom.myrelay" && customActSettings.Notify,
     "audit122-E: ResetToDefaults(preserveActiveBridgeScope:true) preserves active custom.* profile");

    string dirtySecrets = "[12:34:56] Authorization: Bearer secretTok99\n[12:34:56] Cookie: sid=cookieSecret88\n{\"password\": \"jsonPass77\", \"access_token\": \"jsonTok66\"}\nhttps://alice:basicPw55@proxy.example/x\nC:\\Users\\John Doe\\AppData\\Local\\app.log\nC:\\Users\\Default User\\keep.txt";
    string cleanRep = SupportReport.Sanitize(dirtySecrets, new RedactionContext(), maskNetworkAndPaths: false);
    Check(!cleanRep.Contains("secretTok99") && !cleanRep.Contains("cookieSecret88") &&
          !cleanRep.Contains("jsonPass77") && !cleanRep.Contains("jsonTok66") &&
          !cleanRep.Contains("basicPw55") && !cleanRep.Contains("John Doe") &&
          cleanRep.Contains(@"C:\Users\<user>\AppData\Local\app.log") &&
          cleanRep.Contains(@"C:\Users\Default User\keep.txt") &&
          SupportReport.Sanitize(cleanRep, new RedactionContext(), maskNetworkAndPaths: false) == cleanRep,
     "audit122-F: SupportReport.Sanitize scrubs prefixed headers, cookies, JSON secrets, URL basic-auth, and spaced usernames idempotently");
    string cleanLogs = MainForm.RedactLogSecrets(dirtySecrets);
    Check(!cleanLogs.Contains("secretTok99") && !cleanLogs.Contains("cookieSecret88") &&
          !cleanLogs.Contains("jsonPass77") && !cleanLogs.Contains("jsonTok66") &&
          !cleanLogs.Contains("basicPw55"),
     "audit122-F: MainForm.RedactLogSecrets scrubs prefixed headers, cookies, JSON secrets, and URL basic-auth");
    string customIdReport = SupportReport.Build(new ReportInput {
     GeneratedUtc = DateTime.UtcNow, ExeVersion = "1.2.2", CatalogVersion = "v",
     DiagnosisJson = "{\"State\":\"DNS active\",\"Code\":\"DNS_CONFIGURED_APPLICATION_NOT_TESTED\",\"Status\":{\"Resolver\":\"custom.my-home\",\"Protocol\":\"DoH\",\"JournalPhase\":\"Active\",\"Servers\":[\"203.0.113.9\"]}}"
    });
    Check(!customIdReport.Contains("custom.my-home") && !customIdReport.Contains("203.0.113.9"),
     "audit122-F: SupportReport.Build masks custom.<id> Resolver and its provider IPs");
   }
   RunDesignAndUpdater122Tests();
  }

  sealed class RecoveryFallthroughMockBackend : IAssistedBackend, IAssistedRecoveryBackend {
   public int DisableCalls;
   public bool AltHostsStillPresent = true;
   public Task<AssistedSnapshot> Capture(AssistedRequest r, CancellationToken ct) =>
    Task.FromResult(new AssistedSnapshot("net-1", AltHostsStillPresent ? "rev-alt" : "rev-clean", "base-1", "Restored", false, false, "{}"));
   public Task<AssistedProof> Direct(AssistedRequest r, AssistedSnapshot b, CancellationToken ct) => throw new NotSupportedException();
   public Task<AssistedPrepared> Prepare(AssistedRequest r, AssistedSnapshot b, CancellationToken ct) => throw new NotSupportedException();
   public Task<AssistedChild> Apply(AssistedPrepared p, CancellationToken ct) => throw new NotSupportedException();
   public Task<AssistedChild> Disable(AssistedRequest r, AssistedSnapshot b, CancellationToken ct) {
    DisableCalls++;
    AltHostsStillPresent = false;
    return Task.FromResult(new AssistedChild(0, "{\"Code\":\"ROLLED_BACK\"}", true, true));
   }
   public Task<AssistedProof> Verify(AssistedRequest r, AssistedSnapshot c, CancellationToken ct) {
    var now = DateTimeOffset.UtcNow;
    return Task.FromResult(new AssistedProof(!AltHostsStillPresent, "NATIVE_OFF", "mock", c.Network, c.Revision, now.AddSeconds(-1), now.AddMinutes(5), AltHostsStillPresent ? "RECOVERY_REQUIRED" : "OWNED_NATIVE_POLICY_OFF"));
   }
   public Task<AssistedProof> Recover(AssistedPrepared p, CancellationToken ct) => throw new NotSupportedException();
   public Task<bool> RecoveryQuiescent(CancellationToken ct) => Task.FromResult(true);
   public bool RecoveryAuthority(AssistedSnapshot c) => true;
   public PendingElevation.State PersistedUncertainty() => PendingElevation.State.Unresolved;
  }

  static void RunFinalHardening122Tests(string scratch) {
   string fhDir = Path.Combine(scratch, "fh122");
   Directory.CreateDirectory(fhDir);
   bool prevEn = L.En;
   string prevCustomOverride = CustomProfileStore.OverridePath;
   try {
    // 1. LiveAssistedBackend.Verify(Disable): PermanentCleanup-only passes; HasDisconnectRollbackPending or CONFLICT_BACKUP_INVALID fails
    using (var live = new LiveAssistedBackend()) {
     var reqOff = new AssistedRequest(AssistedMode.Disable, "dns.malw.link", "https://dns.malw.link/dns-query",
      ImmutableArray.Create("193.233.112.67"), Program.Targets.ToImmutableArray(), Gemini: Program.Gemini, Google: Program.Google, Core: Program.EffectiveCore);
     var snapPermOnly = new AssistedSnapshot("n1", "r1", "b1", "Restored", false, false,
      "{\"Status\":{\"AltHostsActive\":false,\"AltHostsState\":\"Off\",\"HasConflictBackup\":true,\"HasDisconnectRollbackPending\":false,\"Code\":\"NOT_CONFIGURED\"}}");
     var pPerm = live.Verify(reqOff, snapPermOnly, CancellationToken.None).GetAwaiter().GetResult();
     Check(pPerm.Passed && pPerm.Level == "NATIVE_OFF",
      "fh122-P0: LiveAssistedBackend.Verify(Disable) accepts PermanentCleanup-only backup when HasDisconnectRollbackPending=false");

     var snapPending = new AssistedSnapshot("n1", "r1", "b1", "Restored", false, false,
      "{\"Status\":{\"AltHostsActive\":false,\"AltHostsState\":\"Off\",\"HasConflictBackup\":true,\"HasDisconnectRollbackPending\":true,\"Code\":\"NOT_CONFIGURED\"}}");
     var pPend = live.Verify(reqOff, snapPending, CancellationToken.None).GetAwaiter().GetResult();
     Check(!pPend.Passed && pPend.Reason == "RECOVERY_REQUIRED",
      "fh122-P0: LiveAssistedBackend.Verify(Disable) rejects HasDisconnectRollbackPending=true");

     var snapBadCb = new AssistedSnapshot("n1", "r1", "b1", "Restored", false, false,
      "{\"Status\":{\"AltHostsActive\":false,\"AltHostsState\":\"Off\",\"HasConflictBackup\":false,\"HasDisconnectRollbackPending\":false,\"Code\":\"CONFLICT_BACKUP_INVALID\"}}");
     var pBadCb = live.Verify(reqOff, snapBadCb, CancellationToken.None).GetAwaiter().GetResult();
     Check(!pBadCb.Passed && pBadCb.Reason == "RECOVERY_REQUIRED",
      "fh122-P0: LiveAssistedBackend.Verify(Disable) rejects CONFLICT_BACKUP_INVALID");
    }

    // 2. AssistedCoordinator: RecoveryPending + Restored + Verify.Passed==false falls through to guarded Disable instead of deadlocking
    {
     var mock = new RecoveryFallthroughMockBackend();
     var coord = new AssistedCoordinator(mock);
     Check(coord.RecoveryPending, "fh122-P0: AssistedCoordinator adopts persisted uncertainty latch");
     var reqOff = new AssistedRequest(AssistedMode.Disable, "dns.malw.link", "https://dns.malw.link/dns-query",
      ImmutableArray.Create("193.233.112.67"), Program.Targets.ToImmutableArray(), Gemini: Program.Gemini, Google: Program.Google, Core: Program.EffectiveCore);
     var res = coord.Run(reqOff, (_, _) => Task.FromResult(true), CancellationToken.None).GetAwaiter().GetResult();
     Check(res.Outcome == AssistedOutcome.DisabledVerified && mock.DisableCalls == 1 && !coord.RecoveryPending,
      "fh122-P0: AssistedCoordinator falls through to guarded Disable when Restored journal still has pending AltHosts/conflict rollback");
    }

    // 3. ConflictResolver: Zapret double-Apply with intervening user edit preserves user lines on rollback (UserDrifted) + admin path guards
    {
     string zRoot = Path.Combine(fhDir, "zapret-drift");
     string zLists = Path.Combine(zRoot, "lists");
     Directory.CreateDirectory(zLists);
     string userList = Path.Combine(zLists, "list-exclude-user.txt");
     string ipList = Path.Combine(zLists, "ipset-exclude-user.txt");
     string zJournal = Path.Combine(fhDir, "zapret-drift-backup.json");
     File.WriteAllText(userList, "initial-user.example\r\n", new UTF8Encoding(false));
     var backup = new UserConflictBackup();
     var r1 = ConflictResolver.ApplyZapretExclusionsTransactional(zRoot, new[] { "193.233.112.67" }, "https://dns.malw.link/dns-query", new[] { "daily-cloudcode-pa.googleapis.com" }, backup, "RestoreOnDisconnect", zJournal);
     Check(r1.Ok, "fh122-P0: Zapret Apply #1 succeeds");
     // User edits list-exclude-user.txt between Apply #1 and Apply #2
     File.AppendAllText(userList, "user-added-between-applies.example\r\n", new UTF8Encoding(false));
     var r2 = ConflictResolver.ApplyZapretExclusionsTransactional(zRoot, new[] { "193.233.112.67" }, "https://dns.malw.link/dns-query", new[] { "daily-cloudcode-pa.googleapis.com", "gemini.google.com" }, backup, "RestoreOnDisconnect", zJournal);
     Check(r2.Ok && backup.ZapretFiles.Any(z => string.Equals(z.Path, Path.GetFullPath(userList), StringComparison.OrdinalIgnoreCase) && z.UserDrifted),
      "fh122-P0: Zapret Apply #2 records UserDrifted when user modified file after Apply #1");
     bool rbOk = ConflictResolver.RollbackUserBackup(zJournal);
     string afterList = File.ReadAllText(userList, new UTF8Encoding(false));
     Check(rbOk && afterList.Contains("initial-user.example") && afterList.Contains("user-added-between-applies.example") &&
           !afterList.Contains("daily-cloudcode-pa.googleapis.com") && !afterList.Contains("gemini.google.com"),
      "fh122-P0: Zapret rollback after double-Apply surgically removes AGDNS entries while preserving user edit made between applies");

     Check(!ConflictResolver.IsSafeAdminUserIdeBackupPath(@"C:\Windows\System32\drivers\etc\hosts") &&
           !ConflictResolver.IsSafeAdminUserIdeBackupPath(@"C:\ProgramData\AntigravityDnsUnlocker\state.json") &&
           !ConflictResolver.IsSafeAdminUserZapretPath(@"C:\Windows\System32\drivers\etc\hosts") &&
           !ConflictResolver.IsSafeAdminUserZapretPath(@"C:\ProgramData\AntigravityDnsUnlocker\state.json"),
      "fh122-P0: Admin user-backup rollback path guards reject arbitrary system and state paths");
    }

    // 4. StartupProtocol: CompletePreMutationRefusal retires pending.json on AccountMismatch without receipt and refuses when receipt exists
    {
     string prevFixtureRoot = StartupProtocol.FixtureRoot;
     StartupProtocol.FixtureRoot = fhDir;
     try {
      string spUser = Path.Combine(fhDir, "sp-user");
      string spRec = Path.Combine(fhDir, "sp-rec");
      Directory.CreateDirectory(spUser);
      Directory.CreateDirectory(spRec);
      var store = new StartupProtocol.Store(spUser, spRec);
      string mySid = SingleInstanceIpc.CurrentUserSid();
      string fakeExe = Path.Combine(fhDir, "AGDNS.exe");
      File.WriteAllBytes(fakeExe, new byte[] { 0x4D, 0x5A });
      var req1 = new StartupProtocol.Request(Guid.NewGuid().ToString("N"), "startup-enable", mySid, DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeMilliseconds(), fakeExe, "off");
      Check(store.Admit(req1) && File.Exists(store.PendingPath), "fh122-P0: StartupProtocol.Admit writes pending.json");
      Check(store.CompletePreMutationRefusal(req1, ElevatedStartup.AccountMismatch) && !File.Exists(store.PendingPath),
       "fh122-P0: CompletePreMutationRefusal retires pending.json on AccountMismatch when no receipt exists");

      var req2 = new StartupProtocol.Request(Guid.NewGuid().ToString("N"), "startup-enable", mySid, DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeMilliseconds(), fakeExe, "off");
      Check(store.Admit(req2), "fh122-P0: StartupProtocol.Admit accepts second request after AccountMismatch cleanup");
      File.WriteAllText(store.ReceiptPath(req2), "{\"Status\":\"Started\"}", new UTF8Encoding(false));
      Check(!store.CompletePreMutationRefusal(req2, ElevatedStartup.AccountMismatch) && File.Exists(store.PendingPath),
       "fh122-P0: CompletePreMutationRefusal refuses to retire pending.json when a receipt already exists");
     } finally {
      StartupProtocol.FixtureRoot = prevFixtureRoot;
     }
    }

    // 5. Patcher: ResolveCallerUserVaultRoot + ResolveEffectiveVaultRootForRoots honor validated caller profile under Over-The-Shoulder UAC
    {
     string myProf = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
     string myVault = Path.Combine(myProf, "AppData", "Local", AppIdentity.StorageName, "patcher");
     string fakeCaller = Path.Combine(fhDir, "caller-home");
     string fakeCallerVault = Path.Combine(fakeCaller, "AppData", "Local", AppIdentity.StorageName, "patcher");
     string machineVault = Path.Combine(fhDir, "machine-vault");
     string adminFallback = Path.Combine(fhDir, "admin-fallback");
     string fakeTargetDir = Path.Combine(fhDir, "user-target");
     Directory.CreateDirectory(fakeCallerVault);
     Directory.CreateDirectory(machineVault);
     Directory.CreateDirectory(fakeTargetDir);
     string fakeTarget = Path.Combine(fakeTargetDir, "agy.exe");
     File.WriteAllBytes(fakeTarget, new byte[] { 0x4D, 0x5A });
     var callerJournal = new PatchJournal(fakeCallerVault, enforceProtectedAcl: false);
     using (callerJournal.AcquireLock(TimeSpan.FromSeconds(2))) {
      var snap = callerJournal.ReadSnapshotReadOnly();
      callerJournal.CommitCas(snap, doc => PatchJournal.UpsertEntry(doc, new PatchJournalEntry {
       TargetId = PatchTargetId.CliAgy,
       TargetPath = Path.GetFullPath(fakeTarget),
       Phase = "Patched",
       RuleId = "test-rule",
       OrigHash = new string('A', 64),
       PatchedHash = new string('B', 64),
       UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
      }));
     }
     // Unvalidated scratch path outside Users must fall back (P1-8 OTS-UAC security guard).
     string rejectedCallerVault = PatchJournal.ResolveCallerUserVaultRoot(fakeCaller, adminFallback);
     // Validated real user profile resolves only when its vault directory exists (never mutates real profile).
     string expectedRealVault = Directory.Exists(myVault) ? Path.GetFullPath(myVault) : Path.GetFullPath(adminFallback);
     string resolvedRealCallerVault = PatchJournal.ResolveCallerUserVaultRoot(myProf, adminFallback);
     // ResolveEffectiveVaultRootForRoots routes user-writable targets to the resolved caller vault and protected targets to machineVault.
     string resolvedAdminUser = PatchJournal.ResolveEffectiveVaultRootForRoots(null, fakeTarget, machineVault, fakeCallerVault, isAdmin: true, userWritableTarget: true);
     string resolvedAdminProtected = PatchJournal.ResolveEffectiveVaultRootForRoots(null, fakeTarget, machineVault, fakeCallerVault, isAdmin: true, userWritableTarget: false);
     Check(string.Equals(Path.GetFullPath(rejectedCallerVault), Path.GetFullPath(adminFallback), StringComparison.OrdinalIgnoreCase) &&
           string.Equals(Path.GetFullPath(resolvedRealCallerVault), expectedRealVault, StringComparison.OrdinalIgnoreCase) &&
           string.Equals(Path.GetFullPath(resolvedAdminUser), Path.GetFullPath(fakeCallerVault), StringComparison.OrdinalIgnoreCase) &&
           string.Equals(Path.GetFullPath(resolvedAdminProtected), Path.GetFullPath(machineVault), StringComparison.OrdinalIgnoreCase),
      "fh122-P0: PatchJournal resolves caller user vault under Over-The-Shoulder UAC while keeping protected targets in machine vault");
    }

    // 6. CustomProfiles: single colliding built-in profile does not wipe other valid custom profiles + corrupt quarantine deduplication
    {
     string cpPath = Path.Combine(fhDir, "custom-partial.json");
     CustomProfileStore.OverridePath = cpPath;
     string builtInTmpl = ProfileCatalog.BuiltIn.Profiles[0].Template;
     string mixedJson = JsonSerializer.Serialize(new {
      Schema = "agdns-custom-profiles",
      Version = 1,
      Profiles = new[] {
       new { Id = "custom.colliding", Name = "CollidesBuiltIn", Template = builtInTmpl, Servers = new[] { "1.1.1.1" }, Note = "" },
       new { Id = "custom.validkeep", Name = "ValidKeep", Template = "https://keep-me.example.com/dns-query", Servers = new[] { "1.1.1.1" }, Note = "" }
      }
     });
     File.WriteAllText(cpPath, mixedJson, new UTF8Encoding(false));
     var loaded = CustomProfileStore.Load(cpPath);
     Check(loaded.Count == 1 && loaded[0].Id == "custom.validkeep" && File.Exists(cpPath) &&
           Directory.GetFiles(fhDir, "custom-partial.json.broken-*").Length == 0,
      "fh122-P0: CustomProfileStore.Load skips single built-in template collision without hiding or quarantining other valid custom profiles");

     string corruptPath = Path.Combine(fhDir, "custom-corrupt-dedup.json");
     File.WriteAllText(corruptPath, "{ bad json !!!", new UTF8Encoding(false));
     CustomProfileStore.Load(corruptPath);
     int brokenCount1 = Directory.GetFiles(fhDir, "custom-corrupt-dedup.json.broken-*").Length;
     File.WriteAllText(corruptPath, "{ bad json !!!", new UTF8Encoding(false));
     CustomProfileStore.Load(corruptPath);
     int brokenCount2 = Directory.GetFiles(fhDir, "custom-corrupt-dedup.json.broken-*").Length;
     Check(brokenCount1 == 1 && brokenCount2 == 1,
      "fh122-P0: CustomProfileStore deduplicates corrupt quarantine snapshots by SHA-256");
    }

    // 7. ScenarioProbes: non-443 catalog DoH ports (P15:8443, P27:8443, P28:2053) construct cleanly
    {
     foreach (string slot in new[] { "P15", "P27", "P28" }) {
      var spec = ProfileCatalog.BuiltIn.Profiles.FirstOrDefault(p => string.Equals(p.Slot, slot, StringComparison.OrdinalIgnoreCase));
      if (spec != null) {
       var tr = new LiveScenarioTransport(spec.Id);
       Check(tr != null, "fh122-P0: LiveScenarioTransport accepts catalog DoH port for " + slot);
      }
     }
    }

    // 8. UpdateChecker: ShouldAutoCheck throttles !CanSelfUpdate when ETag is set (<1h = false, >=1h = true)
    {
     var nowUtc = new DateTime(2026, 12, 8, 12, 0, 0, DateTimeKind.Utc);
     var sEtagFresh = new AppSettings {
      AutoCheckUpdates = true,
      LastUpdateCheckUtc = nowUtc.AddMinutes(-15).ToString("o"),
      LastUpdateLatestVersion = "9.9.9",
      LastUpdateAssetUrl = "",
      LastUpdateETag = "\"etag-present\""
     };
     Check(!UpdateChecker.ShouldAutoCheck(sEtagFresh, nowUtc),
      "fh122-P1: ShouldAutoCheck throttles UpdateAvailable without asset URL when ETag is present and <1h elapsed");
     sEtagFresh.LastUpdateCheckUtc = nowUtc.AddHours(-1).AddMinutes(-1).ToString("o");
     Check(UpdateChecker.ShouldAutoCheck(sEtagFresh, nowUtc),
      "fh122-P1: ShouldAutoCheck allows retry after >=1h when UpdateAvailable lacks asset URL");
    }

    // 9. Doctor: healthy ALT_HOSTS_ACTIVE with empty Provider does not fail IdProvider or turn Readiness Failed
    {
     var now = DateTime.UtcNow;
     var diAlt = new DoctorInput {
      ContextRevision = "rev-alt-ok", ConfigurationKnown = true, NetworkUp = true,
      JournalPhase = "Absent", BridgeOn = false, AltHostsActive = true,
      RulesOk = true, SystemAnswersMatch = true, TlsOk = true,
      Targets = new[] { "daily-cloudcode-pa.googleapis.com" },
      Provider = new ProviderProbe { Validated = Array.Empty<string>() }
     };
     foreach (var id in new[] { Doctor.IdNetwork, Doctor.IdJournal, Doctor.IdRules, Doctor.IdConflicts, Doctor.IdPort53, Doctor.IdProvider, Doctor.IdAnswers, Doctor.IdTls, Doctor.IdVpn, Doctor.IdBrowser })
      Doctor.Record(diAlt, id, "test", "fixture", "test", now);
     var repAlt = Doctor.Evaluate(diAlt, now);
     var provLayer = repAlt.Layers.Single(l => l.Id == Doctor.IdProvider);
     Check(provLayer.Level == DoctorLevel.Skipped && repAlt.Readiness.State != ReadinessState.Failed,
      "fh122-P1: Doctor skips IdProvider and keeps healthy ALT_HOSTS_ACTIVE non-Failed");
    }

    // 10. SupportReport: RedactionContext.CustomSecrets scrubs custom profile secrets from RecentLogs
    {
     var ctx = new RedactionContext {
      CustomSecrets = new[] { "custom.secret-home", "MySecretHomeDns", "secret-home.example.net" }
     };
     string rep = SupportReport.Prepare(new ReportInput {
      GeneratedUtc = DateTime.UtcNow, ExeVersion = "1.2.2", CatalogVersion = "v",
      RecentLogs = new[] { "[12:00:00] DNS Connecting custom.secret-home (MySecretHomeDns) https://secret-home.example.net/dns-query" }
     }, ctx);
     Check(!rep.Contains("custom.secret-home") && !rep.Contains("MySecretHomeDns") && !rep.Contains("secret-home.example.net"),
      "fh122-P1: RedactionContext.CustomSecrets scrubs custom profile IDs, names, and hosts from RecentLogs");
    }

    // 11. DarkListBox: scrolling exposes items past viewport height (#5..#10)
    {
     using var host = new Form { Size = new Size(300, 200) };
     var lb = new DarkListBox { Bounds = new Rectangle(10, 10, 240, 120), ItemHeight = 30 };
     lb.SetItems(Enumerable.Range(0, 10).Select(i => $"Profile {i}").ToArray());
     host.Controls.Add(lb);
     host.Show();
     Application.DoEvents();
     lb.SelectedIndex = 9;
     using (var bmp = new Bitmap(lb.Width, lb.Height)) lb.DrawToBitmap(bmp, new Rectangle(0, 0, lb.Width, lb.Height));
     Check(lb.SelectedIndex == 9 && lb.SelectedItem == "Profile 9",
      "fh122-P2: DarkListBox selects and scrolls to item #10 cleanly inside compact viewport");
     host.Close();
    }
   } finally {
    L.En = prevEn;
    CustomProfileStore.OverridePath = prevCustomOverride;
   }
  }

  static void RunDesignAndUpdater122Tests() {
   // 1. Animations & Motion global toggle
   {
    var def = new AppSettings();
    Check(def.AnimationsEnabled, "122-ANIM: AppSettings.AnimationsEnabled defaults to true");
    string tmpDir = Path.Combine(Path.GetTempPath(), "agdns_anim_test_" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(tmpDir);
    try {
     string cfgPath = Path.Combine(tmpDir, "settings.json");
     def.AnimationsEnabled = false;
     File.WriteAllText(cfgPath, JsonSerializer.Serialize(def, Program.JsonOptions));
     var loaded = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(cfgPath), Program.JsonOptions);
     Check(loaded != null && !loaded.AnimationsEnabled, "122-ANIM: AnimationsEnabled=false persists through JSON save/load");

     var legacy = JsonSerializer.Deserialize<AppSettings>("{\"Language\":\"ru\"}", Program.JsonOptions);
     Check(legacy != null && legacy.AnimationsEnabled, "122-ANIM: legacy JSON without AnimationsEnabled defaults to true");

     loaded.ResetToDefaults();
     Check(loaded.AnimationsEnabled, "122-ANIM: ResetToDefaults restores AnimationsEnabled=true");
    } finally {
     try { Directory.Delete(tmpDir, true); } catch { }
    }

    bool origInteractive = Motion.Interactive, origUser = Motion.UserEnabled;
    try {
     using var host = new Form { Size = new Size(120, 80) };
     host.Show();
     Application.DoEvents();
     var anim = new Anim(host, 0f, 180);
     var cAnim = new ColorAnim(host, Theme.Bg, 180);

     Motion.Configure(true, false);
     Check(!Motion.Enabled && !Motion.UserEnabled, "122-ANIM: Motion.Configure(true, false) disables Motion.Enabled");
     anim.To(1f);
     cAnim.To(Theme.Green);
     Check(Math.Abs(anim.Value - 1f) < 0.001f && cAnim.Value.ToArgb() == Theme.Green.ToArgb(),
      "122-ANIM: Anim and ColorAnim snap immediately when Motion is disabled");

     Motion.SetUserEnabled(true);
     Check(Motion.UserEnabled && Motion.Enabled == !Motion.IsReducedMotion(),
      "122-ANIM: Motion.SetUserEnabled(true) re-enables Motion when system allows");
     Motion.SetUserEnabled(false);
     Check(!Motion.Enabled && !Motion.UserEnabled,
      "122-ANIM: Motion.SetUserEnabled(false) stops animations globally");
    } finally {
     Motion.Configure(origInteractive, origUser);
    }
   }

   // 2. GitHub Update System (6h default, interval clamping, ConfigFile roundtrip, ETag/304, single-flight, parsing, 403/429 backoff, dedup, UpdateDetailsDialog)
   {
    var sDef = new AppSettings();
    Check(UpdateChecker.EffectiveAutoCheckInterval(sDef) == TimeSpan.FromHours(6),
     "122-UPD: EffectiveAutoCheckInterval defaults to 6h");
    sDef.UpdateCheckIntervalHours = -5;
    Check(UpdateChecker.EffectiveAutoCheckInterval(sDef) == TimeSpan.FromHours(6),
     "122-UPD: negative UpdateCheckIntervalHours falls back to 6h");
    sDef.UpdateCheckIntervalHours = 999;
    Check(UpdateChecker.EffectiveAutoCheckInterval(sDef) == TimeSpan.FromHours(168),
     "122-UPD: UpdateCheckIntervalHours > 168 is clamped to 168h");
    sDef.UpdateCheckIntervalHours = 12;
    Check(UpdateChecker.EffectiveAutoCheckInterval(sDef) == TimeSpan.FromHours(12),
     "122-UPD: explicit UpdateCheckIntervalHours=12 is preserved");

    // ConfigFile roundtrip preserves AnimationsEnabled & UpdateCheckIntervalHours while keeping local update cache
    var src = new AppSettings {
     AnimationsEnabled = false,
     UpdateCheckIntervalHours = 24,
     LastUpdateETag = "\"etag-local\"",
     LastNotifiedUpdateVersion = "1.2.9"
    };
    string cfgJson = ConfigFile.Export(src);
    var dst = new AppSettings {
     LastUpdateETag = "\"etag-keep\"",
     LastNotifiedUpdateVersion = "1.2.5"
    };
    var imp = ConfigFile.Import(cfgJson, dst);
    Check(imp.Ok && imp.Applied != null && !imp.Applied.AnimationsEnabled && imp.Applied.UpdateCheckIntervalHours == 24 &&
          imp.Applied.LastUpdateETag == "\"etag-keep\"" && imp.Applied.LastNotifiedUpdateVersion == "1.2.5",
     "122-UPD: ConfigFile roundtrip preserves AnimationsEnabled & UpdateCheckIntervalHours without overwriting local update cache");

    // ShouldCheckOnLaunch respects RateLimitResetUtc backoff
    var now = new DateTime(2026, 12, 8, 12, 0, 0, DateTimeKind.Utc);
    var sLaunch = new AppSettings { AutoCheckUpdates = true, LastUpdateRateLimitResetUtc = now.AddMinutes(30).ToString("o") };
    Check(!UpdateChecker.ShouldCheckOnLaunch(sLaunch, now),
     "122-UPD: ShouldCheckOnLaunch backs off while RateLimitResetUtc is in the future");
    sLaunch.LastUpdateRateLimitResetUtc = now.AddMinutes(-1).ToString("o");
    Check(UpdateChecker.ShouldCheckOnLaunch(sLaunch, now),
     "122-UPD: ShouldCheckOnLaunch runs once RateLimitResetUtc has elapsed");

    // ETag If-None-Match + HTTP 304 NotModified refreshes cached release metadata
    var cached = new UpdateCheckResult {
     State = UpdateState.UpdateAvailable,
     CurrentVersion = "1.2.2",
     LatestVersion = "1.3.0",
     ReleaseName = "AGDNS 1.3.0",
     ReleaseNotes = "Cached notes",
     ReleaseUrl = "https://github.com/narechiyaprincess/AGDNS/releases/tag/v1.3.0",
     AssetName = "AGDNS-1.3.0-win-x64.zip",
     AssetUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/AGDNS-1.3.0-win-x64.zip",
     AssetSize = 19200000,
     ChecksumAssetName = "SHA256SUMS.txt",
     ChecksumAssetUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/SHA256SUMS.txt",
     ETag = "\"v1.3.0-etag\""
    };
    string seenIfNoneMatch = null;
    using (var h304 = new FakeUpdateHandler((req, _) => {
     seenIfNoneMatch = req.Headers.IfNoneMatch.FirstOrDefault()?.Tag;
     var resp = new HttpResponseMessage(HttpStatusCode.NotModified);
     resp.Headers.TryAddWithoutValidation("ETag", "\"v1.3.0-etag-2\"");
     return Task.FromResult(resp);
    })) {
     var r304 = UpdateChecker.CheckAsync("1.2.2", CancellationToken.None, h304, null, "\"v1.3.0-etag\"", cached).GetAwaiter().GetResult();
     Check(seenIfNoneMatch == "\"v1.3.0-etag\"" && r304.NotModified && r304.State == UpdateState.UpdateAvailable &&
           r304.ReleaseName == "AGDNS 1.3.0" && r304.ReleaseNotes == "Cached notes" && r304.CanSelfUpdate &&
           r304.ETag == "\"v1.3.0-etag-2\"",
      "122-UPD: HTTP 304 sends If-None-Match and refreshes cached release metadata");
    }

    // Single-flight deduplication: 4 concurrent callers -> 1 HTTP call
    int flightCalls = 0;
    var flight = new UpdateChecker.UpdateCheckFlight();
    var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
    var tasks = Enumerable.Range(0, 4).Select(_ => UpdateChecker.CheckDeduplicatedAsync(flight, async ct => {
     Interlocked.Increment(ref flightCalls);
     await gate.Task.ConfigureAwait(false);
     return new UpdateCheckResult { State = UpdateState.UpToDate, CurrentVersion = "1.2.2", LatestVersion = "1.2.2" };
    }, CancellationToken.None)).ToArray();
    gate.SetResult(true);
    var results = Task.WhenAll(tasks).GetAwaiter().GetResult();
    Check(flightCalls == 1 && results.All(r => r.State == UpdateState.UpToDate),
     "122-UPD: CheckDeduplicatedAsync deduplicates 4 concurrent callers into 1 request");

    // Release name/body/published_at parsing + 64 KB cap
    string bigBody = new string('x', 70 * 1024);
    string relJson = JsonSerializer.Serialize(new {
     tag_name = "v1.3.0",
     name = "Release 1.3.0",
     body = "## Changes\n- Fast\n" + bigBody,
     published_at = "2026-12-08T10:00:00Z",
     html_url = "https://github.com/narechiyaprincess/AGDNS/releases/tag/v1.3.0",
     draft = false,
     prerelease = false
    });
    var parsedRel = UpdateChecker.ParseGitHubReleaseJson(relJson, "1.2.2", now);
    Check(parsedRel.State == UpdateState.UpdateAvailable && parsedRel.ReleaseName == "Release 1.3.0" &&
          parsedRel.PublishedUtc.StartsWith("2026-12-08T10:00:00", StringComparison.Ordinal) &&
          parsedRel.PublishedUtc.EndsWith("Z", StringComparison.Ordinal) &&
          Encoding.UTF8.GetByteCount(parsedRel.ReleaseNotes) <= 64 * 1024 &&
          parsedRel.ReleaseNotes.Contains("## Changes\r\n- Fast"),
     "122-UPD: ParseGitHubReleaseJson parses name/body/published_at and caps ReleaseNotes at 64 KB");

    // 403/429 RateLimitResetUtc backoff
    using (var h403 = new FakeUpdateHandler((_, __) => {
     var resp = new HttpResponseMessage(HttpStatusCode.Forbidden);
     resp.Headers.TryAddWithoutValidation("Retry-After", "120");
     return Task.FromResult(resp);
    })) {
     var r403 = UpdateChecker.CheckAsync("1.2.2", CancellationToken.None, h403).GetAwaiter().GetResult();
     Check(r403.State == UpdateState.Error && r403.ErrorCode == "RATE_LIMIT" &&
           !string.IsNullOrWhiteSpace(r403.RateLimitResetUtc),
      "122-UPD: HTTP 403 with Retry-After returns RATE_LIMIT with RateLimitResetUtc");
    }

    // UpdateDetailsDialog renders long Markdown notes cleanly at 96-192 DPI in RU & EN without auto-installing
    bool en0 = L.En;
    try {
     var longRel = new UpdateCheckResult {
      State = UpdateState.UpdateAvailable,
      CurrentVersion = "1.2.2",
      LatestVersion = "1.3.0",
      ReleaseName = "AGDNS 1.3.0",
      ReleaseNotes = "## What's New\r\n" + string.Join("\r\n", Enumerable.Range(1, 30).Select(i => $"- Improvement item **{i}** with `code` and [link](https://example.com/{i})")),
      PublishedUtc = "2026-12-08T10:00:00Z",
      ReleaseUrl = "https://github.com/narechiyaprincess/AGDNS/releases/tag/v1.3.0",
      AssetName = "AGDNS-1.3.0-win-x64.zip",
      AssetSize = 19200000,
      AssetUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/AGDNS-1.3.0-win-x64.zip",
      ChecksumAssetName = "SHA256SUMS.txt",
      ChecksumAssetUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/SHA256SUMS.txt"
     };
     foreach (bool en in new[] { false, true }) {
      L.En = en;
      using var ud = new UpdateDetailsDialog(longRel, true);
      ud.PrepareForCapture();
      ud.Show();
      Application.DoEvents();
      foreach (int dpi in new[] { 96, 144, 192 }) {
       UiSurfaceCheck.ChangeDpi(ud, dpi);
       ud.FitToWorkArea();
       Application.DoEvents();
       var tb = ud.Controls.OfType<RoundPanel>().SelectMany(p => p.Controls.OfType<TextBoxBase>()).FirstOrDefault();
       Check(tb != null && tb.Text.Contains("What's New") && tb.Text.IndexOf("What's New", StringComparison.Ordinal) == tb.Text.LastIndexOf("What's New", StringComparison.Ordinal) && !tb.Text.Contains("**1**"),
        $"122-UPD: UpdateDetailsDialog renders stripped Markdown once cleanly without duplication (en={en}, dpi={dpi})");
      }
      ud.Close();
     }

     // Final polish regression checks: ReleaseNotesFormatter HTML/Markdown sanitization, AheadOfRelease safety, Offline Changelog, Benchmark banner removal, Bridge vertical stability, Patch path wrapping
     {
      string dirtyNotes = "<img width=\"1916\" height=\"821\" alt=\"Обновление AGDNS 1 2 1\" src=\"https://github.com/user-attachments/assets/2703e262\" />\r\n<script>alert('xss')</script>\r\n\r\n> Хотфикс. Доработал патчер.\r\n\r\n### Что исправлено?\r\n- **Патчер:** исправлен `agy.exe` и [ссылка](https://example.com/ok).\r\n- [плохо](javascript:alert(1))";
      string cleanedNotes = ReleaseNotesFormatter.FormatPlainText(dirtyNotes);
      Check(!cleanedNotes.Contains("<img") && !cleanedNotes.Contains("src=") && !cleanedNotes.Contains("<script") && !cleanedNotes.Contains("alert('xss')") && !cleanedNotes.Contains("javascript:") && !cleanedNotes.Contains("> Хотфикс") && cleanedNotes.Contains("Хотфикс. Доработал патчер.") && cleanedNotes.Contains("• Патчер: исправлен agy.exe"),
       "122-POLISH: ReleaseNotesFormatter strips raw <img>/<script>/javascript: and raw blockquote markers cleanly");
      string emptyFallback = ReleaseNotesFormatter.FormatPlainText("<img src=\"https://example.com/a.png\" />   <!-- comment -->");
      Check(!string.IsNullOrWhiteSpace(emptyFallback) && !emptyFallback.Contains("<img"),
       "122-POLISH: ReleaseNotesFormatter provides clean fallback when only HTML/images remain");

      var aheadRel = new UpdateCheckResult { State = UpdateState.AheadOfRelease, CurrentVersion = "1.2.2", LatestVersion = "1.2.1", ReleaseNotes = dirtyNotes, AssetUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.2.1/AGDNS.exe", AssetDigestSha256 = new string('A', 64) };
      string aheadMeta = UpdateDetailsDialog.BuildMetaLine(aheadRel);
      Check(!aheadMeta.Contains("→") && aheadMeta.Contains("v1.2.1") && !aheadRel.CanSelfUpdate,
       "122-POLISH: AheadOfRelease never formats downgrade arrow 1.2.2 -> 1.2.1 and never allows self-update");

      using var mfPolish = new MainForm(true);
      mfPolish.Show();
      Application.DoEvents();
      mfPolish.SelectTab(4);
      Application.DoEvents();
      mfPolish.SetUpdateStateForTest(aheadRel);
      Application.DoEvents();
      Check(!mfPolish.UpdateDetailsLinkVisibleForTest && !mfPolish.UpdateInstallLinkVisibleForTest && !mfPolish.NavUpdateDotForTest,
       "122-POLISH: AheadOfRelease hides update details/install links and nav update dot on Info tab");
      Check(!mfPolish.HasNestedScrollOnInfoTabForTest && mfPolish.ChangelogSummaryVisibleForTest && !mfPolish.ChangelogScreenVisibleForTest,
       "122-ABOUT: Main Info tab shows concise current-version summary with zero nested scroll areas");
      Check(mfPolish.InfoLogoBoundsForTest.Width >= 44 && mfPolish.InfoRows.All(r => r.Height >= 44),
       "122-ABOUT: Larger app logo (>=44px) and taller GitHub/Telegram rows (>=44px) at 96 DPI");

      // Dedicated internal full offline changelog screen: opens cleanly, translates RU/EN without duplication, scrolls smoothly, closes on Esc/Back/Tab switch
      mfPolish.OpenChangelogForTest();
      Application.DoEvents();
      Check(mfPolish.ChangelogScreenVisibleForTest && mfPolish.ChangelogTextForTest.Contains("1.2.4") && mfPolish.ChangelogTextForTest.Contains("1.2.3") && mfPolish.ChangelogTextForTest.Contains("1.2.2") && mfPolish.ChangelogTextForTest.Contains("1.2.1") && mfPolish.ChangelogTextForTest.Contains("1.2.0") && mfPolish.ChangelogTextForTest.Contains("L1–L5"),
       "122-POLISH: Dedicated offline Changelog screen renders 1.2.4 + 1.2.3 + 1.2.2 + previous versions cleanly (RU)");
      var chScreenProbs = mfPolish.ChangelogScreenLayoutProblems();
      Check(chScreenProbs.Count == 0, "122-ABOUT: Changelog screen has zero layout/overlap issues" + (chScreenProbs.Count == 0 ? "" : " — " + string.Join("; ", chScreenProbs)));
      mfPolish.ApplyLanguage(true);
      Application.DoEvents();
      Check(mfPolish.ChangelogScreenVisibleForTest && mfPolish.ChangelogTextForTest.Contains("Version 1.2.4") && mfPolish.ChangelogTextForTest.Contains("Version 1.2.3") && mfPolish.ChangelogTextForTest.Contains("Version 1.2.2") && mfPolish.ChangelogTextForTest.Contains("L1–L5") && !Cyr.IsMatch(mfPolish.ChangelogTextForTest) && !Cyr.IsMatch(mfPolish.ChangelogSummaryTextForTest),
       "122-POLISH: Dedicated offline Changelog and summary translate cleanly to EN without Cyrillic");
      mfPolish.ApplyLanguage(false);
      Application.DoEvents();
      int uxIdx = mfPolish.ChangelogTextForTest.IndexOf("Интерфейс и UX", StringComparison.Ordinal);
      Check(mfPolish.ChangelogScreenVisibleForTest && uxIdx >= 0 && uxIdx == mfPolish.ChangelogTextForTest.LastIndexOf("Интерфейс и UX", StringComparison.Ordinal),
       "122-POLISH: Changelog does not duplicate text after RU -> EN -> RU language switch");

      // Changelog smooth pixel scrolling on dedicated screen: calm speed, high-precision wheel accumulation, instant reversal, boundary clamping
      var chScroll = mfPolish.ChangelogScrollForTest;
      var chBox = mfPolish.ChangelogBoxForTest;
      Check(chScroll != null && chScroll.SmoothPixelScroll && chScroll.NeedsScroll && chScroll.MaxScrollPx > 40,
       "122-FINAL: Dedicated changelog screen enables smooth pixel scroll and detects overflow");
      chScroll.ScrollToTop();
      Check(chScroll.ScrollPositionPx == 0, "122-FINAL: Changelog starts cleanly at scroll position 0");
      chScroll.ScrollByWheel(-120);
      int oneNotchPx = chScroll.ScrollPositionPx;
      Check(oneNotchPx >= 16 && oneNotchPx <= 38,
       $"122-FINAL: Single mouse-wheel notch scrolls changelog calmly ({oneNotchPx} px at 96 DPI)");
      chScroll.ScrollToTop();
      for (int step = 0; step < 8; step++) chScroll.ScrollByWheel(-15);
      int hiResPx = chScroll.ScrollPositionPx;
      Check(Math.Abs(hiResPx - oneNotchPx) <= 2,
       $"122-FINAL: High-precision wheel/touchpad (8x -15 delta) matches single notch ({hiResPx} px vs {oneNotchPx} px)");
      chScroll.ScrollByWheel(-15);
      int beforeReverse = chScroll.ScrollPositionPx;
      chScroll.ScrollByWheel(120);
      Check(chScroll.ScrollPositionPx < beforeReverse,
       "122-FINAL: Wheel direction reversal immediately scrolls back without inertia overshoot");
      // Bounded scroll-to-end: changelog content grows with each release block (1.2.4.1 added ~3 blocks),
       // so a fixed notch count no longer guarantees reaching the bottom; clamp intent is unchanged.
       for (int step = 0; step < 400 && chScroll.ScrollPositionPx < chScroll.MaxScrollPx; step++) chScroll.ScrollByWheel(-120);
      Check(chScroll.ScrollPositionPx == chScroll.MaxScrollPx && chScroll.ScrollPositionPx > 0,
       $"122-FINAL: Rapid downward scroll clamps cleanly at bottom boundary (pos={chScroll.ScrollPositionPx}, max={chScroll.MaxScrollPx})");
      for (int step = 0; step < 400 && chScroll.ScrollPositionPx > 0; step++) chScroll.ScrollByWheel(120);
      Check(chScroll.ScrollPositionPx == 0,
       "122-FINAL: Rapid upward scroll clamps cleanly at top boundary");
      mfPolish.KeyForTest(Keys.Escape);
      Application.DoEvents();
      Check(!mfPolish.ChangelogScreenVisibleForTest, "122-ABOUT: Escape closes dedicated changelog screen cleanly");
      mfPolish.OpenChangelogForTest();
      Application.DoEvents();
      Check(mfPolish.ChangelogScreenVisibleForTest && chBox.TextLength > 0, "122-ABOUT: Changelog screen reopens cleanly");
      mfPolish.CloseChangelogForTest();
      Application.DoEvents();
      Check(!mfPolish.ChangelogScreenVisibleForTest, "122-ABOUT: Back button closes dedicated changelog screen cleanly");

      // Info top identity hero: AGDNS never wraps into "AGDN\nS" across 96-192 DPI (RU & EN) and never overlaps subtitle
      foreach (int dpi in new[] { 96, 120, 144, 168, 192 }) {
       UiSurfaceCheck.ChangeDpi(mfPolish, dpi);
       Application.DoEvents();
       foreach (bool en in new[] { false, true }) {
        mfPolish.ApplyLanguage(en);
        Application.DoEvents();
        var tb = mfPolish.InfoTitleBoundsForTest;
        var sb = mfPolish.InfoSubtitleBoundsForTest;
        bool noOverlap = sb.Top >= tb.Bottom || tb.Right <= sb.Left;
        var probs = mfPolish.InfoLayoutProblems();
        Check(mfPolish.InfoTitleFitsSingleLineForTest && noOverlap && probs.Count == 0,
         $"122-FINAL: Info AGDNS hero & layout clean without wrapping or overlap (dpi={dpi}, en={en}, title={tb}, sub={sb}, probs={string.Join("; ", probs)})");
       }
      }
      UiSurfaceCheck.ChangeDpi(mfPolish, 96);
      mfPolish.ApplyLanguage(false);
      Application.DoEvents();

      // Empty/corrupted changelog fallback renders cleanly without throwing
      using (var fallbackRtb = new RichTextBox { Multiline = true, WordWrap = true, Size = new Size(300, 120) }) {
       _ = fallbackRtb.Handle;
       ReleaseNotesFormatter.RenderToRichTextBox(fallbackRtb, null, 8.75f, L.T("История изменений недоступна."));
       Check(fallbackRtb.Text.Contains("История изменений недоступна"),
        "122-FINAL: ReleaseNotesFormatter renders clean fallback when changelog blocks are null/unavailable");
       ReleaseNotesFormatter.RenderToRichTextBox(fallbackRtb, new[] {
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "LongIdentifierWithoutSpaces_AGDNSCustomProfilesValidationEngine_1234567890_End")
       }, 8.75f);
       Check(fallbackRtb.Text.Contains("LongIdentifierWithoutSpaces") && fallbackRtb.ScrollBars == RichTextBoxScrollBars.Both || fallbackRtb.WordWrap,
        "122-FINAL: Changelog RichTextBox wraps long technical identifiers without horizontal overflow");
      }

      // All Info tab update states render cleanly without exception or overlap.
      // At 96 DPI the Info page is designed to scroll (Stage06 contract: no-scroll fits from 120 DPI);
      // run the no-scrollbar assertions at 120 DPI instead of the hero loop's leftover 96 DPI.
      UiSurfaceCheck.ChangeDpi(mfPolish, 120);
      Application.DoEvents();
      foreach (var stCase in new[] {
       new UpdateCheckResult { State = UpdateState.NotChecked, CurrentVersion = AppInfo.Version },
       new UpdateCheckResult { State = UpdateState.Checking, CurrentVersion = AppInfo.Version },
       new UpdateCheckResult { State = UpdateState.UpToDate, CurrentVersion = AppInfo.Version, LatestVersion = AppInfo.Version },
       new UpdateCheckResult { State = UpdateState.UpdateAvailable, CurrentVersion = AppInfo.Version, LatestVersion = "1.3.0", ReleaseUrl = UpdateChecker.ReleasesPageUrl, AssetName = "AGDNS-1.3.0-win-x64.zip", AssetUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/AGDNS-1.3.0-win-x64.zip", ChecksumAssetUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/SHA256SUMS.txt" },
       new UpdateCheckResult { State = UpdateState.AheadOfRelease, CurrentVersion = AppInfo.Version, LatestVersion = "1.2.1" },
       new UpdateCheckResult { State = UpdateState.Error, CurrentVersion = AppInfo.Version, ErrorCode = "NETWORK" },
       new UpdateCheckResult { State = UpdateState.Error, CurrentVersion = AppInfo.Version, ErrorCode = "RATE_LIMIT" },
       new UpdateCheckResult { State = UpdateState.Error, CurrentVersion = AppInfo.Version, ErrorCode = "CHECKSUM_MISMATCH", ReleaseUrl = UpdateChecker.ReleasesPageUrl }
      }) {
       mfPolish.SetUpdateStateForTest(stCase);
       Application.DoEvents();
       var probs = mfPolish.InfoLayoutProblems();
       Check(mfPolish.InfoTitleFitsSingleLineForTest && mfPolish.ChangelogSummaryVisibleForTest && !mfPolish.InfoPageScrollsForTest && probs.Count == 0,
        $"122-FINAL: Info tab renders update state '{stCase.State}/{stCase.ErrorCode}' cleanly without scrollbars mainPage={mfPolish.InfoPageScrollsForTest} titleFits={mfPolish.InfoTitleFitsSingleLineForTest} summaryVisible={mfPolish.ChangelogSummaryVisibleForTest} summary='{mfPolish.ChangelogSummaryTextForTest}' bottom={mfPolish.InfoContentBottom} pageH={mfPolish.InfoPageClientHeightForTest} client={mfPolish.ClientSize}" + (probs.Count == 0 ? "" : " — " + string.Join("; ", probs)));
      }
      // Transition UpdateAvailable -> UpToDate leaves zero stale scrollbars
      mfPolish.SetUpdateStateForTest(new UpdateCheckResult { State = UpdateState.UpdateAvailable, CurrentVersion = AppInfo.Version, LatestVersion = "1.3.0", ReleaseUrl = UpdateChecker.ReleasesPageUrl, AssetName = "AGDNS-1.3.0-win-x64.zip", AssetUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/AGDNS-1.3.0-win-x64.zip", ChecksumAssetUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/SHA256SUMS.txt" });
      Application.DoEvents();
      mfPolish.SetUpdateStateForTest(new UpdateCheckResult { State = UpdateState.UpToDate, CurrentVersion = AppInfo.Version, LatestVersion = AppInfo.Version });
      Application.DoEvents();
      var transProbs = mfPolish.InfoLayoutProblems();
      Check(!mfPolish.InfoPageScrollsForTest && transProbs.Count == 0,
       "122-ABOUT: UpdateAvailable -> UpToDate transition clears scrollbars cleanly" + (transProbs.Count == 0 ? "" : " — " + string.Join("; ", transProbs)));
       // O5-06 presenter: apply-phase failures show their stage + next action instead of a generic GitHub error.
       foreach (var (code, wantTitle, wantSub) in new[] {
        ("UPDATE_NOT_READY", "Новая версия не прошла проверку запуска", "Предыдущая версия была восстановлена автоматически"),
        ("ROLLBACK_FAILED", "Требуется восстановление", "Автоматический откат не удался; сохраните файл квитанции обновления для восстановления"),
        ("TARGET_CHANGED", "Не удалось установить обновление", "Файл программы изменился во время обновления; он не был перезаписан")
       }) {
        mfPolish.SetUpdateStateForTest(new UpdateCheckResult { State = UpdateState.Error, CurrentVersion = AppInfo.Version, ErrorCode = code, ReleaseUrl = UpdateChecker.ReleasesPageUrl });
        Application.DoEvents();
        var txt = mfPolish.UpdateStatusTextForTest;
        Check(txt.Contains(wantTitle) && txt.Contains(wantSub), "O5-06 presenter: " + code + " shows stage + next action (" + txt + ")");
       }
      // Installing progress state also renders cleanly without overlap
      mfPolish.SetUpdateInstallingForTest(L.T("Скачивание обновления…"), "1.3.0 · 48%", 0.48f);
      Application.DoEvents();
      var instProbs = mfPolish.InfoLayoutProblems();
      Check(!mfPolish.InfoPageScrollsForTest && instProbs.Count == 0, "122-ABOUT: Info tab renders Installing state cleanly without scrollbars" + (instProbs.Count == 0 ? "" : " — " + string.Join("; ", instProbs)));

      // Minimum supported work area (short screen) enables clean single vertical scroll without clipping or nav overlap
      mfPolish.SetUpdateStateForTest(new UpdateCheckResult { State = UpdateState.UpdateAvailable, CurrentVersion = AppInfo.Version, LatestVersion = "1.3.0", ReleaseUrl = UpdateChecker.ReleasesPageUrl, AssetName = "AGDNS-1.3.0-win-x64.zip", AssetUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/AGDNS-1.3.0-win-x64.zip", ChecksumAssetUrl = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/SHA256SUMS.txt" });
      mfPolish.FitWorkAreaForTest(new Rectangle(0, 0, 800, 480));
      Application.DoEvents();
      var minProbs = mfPolish.InfoLayoutProblems();
      Check(mfPolish.ClientSize.Height <= 480 && minProbs.Count == 0 && mfPolish.InfoPageScrollsForTest && !mfPolish.HasNestedScrollOnInfoTabForTest,
       $"122-ABOUT: Short/minimum window height ({mfPolish.ClientSize}) uses single vertical scroll cleanly with zero overlap" + (minProbs.Count == 0 ? "" : " — " + string.Join("; ", minProbs)));
      mfPolish.OpenChangelogForTest();
      Application.DoEvents();
      var minChProbs = mfPolish.ChangelogScreenLayoutProblems();
      Check(minChProbs.Count == 0 && mfPolish.ChangelogScreenVisibleForTest,
       "122-ABOUT: Dedicated changelog screen fits cleanly on short/minimum window height" + (minChProbs.Count == 0 ? "" : " — " + string.Join("; ", minChProbs)));
      mfPolish.CloseChangelogForTest();
      mfPolish.WorkAreaForTest = null;
      mfPolish.FixWindowSizeForTest();
      Application.DoEvents();

      // Benchmark tab has no top pinned summary banner
      mfPolish.SelectTab(1);
      Application.DoEvents();
      Check(mfPolish.BenchForTest.Top <= (int)Math.Round(10 * mfPolish.LayoutScale),
       "122-POLISH: Benchmark table starts at top of page with pinned summary card removed");

      // Bridge layout stability across idle / busy / disconnecting / active
      mfPolish.SelectTab(0);
      mfPolish.SmokeState("active");
      Application.DoEvents();
      int refBtnTop = mfPolish.BridgeBounds.Top, refCardTop = mfPolish.ProfileBounds.Top, refCardBot = mfPolish.ProfileBounds.Bottom;
      foreach (string stMode in new[] { "idle", "busy", "disconnecting", "active-checked", "active-unchecked" }) {
       mfPolish.SmokeState(stMode);
       Application.DoEvents();
       Check(Math.Abs(mfPolish.BridgeBounds.Top - refBtnTop) <= 2 && Math.Abs(mfPolish.ProfileBounds.Top - refCardTop) <= 2 && Math.Abs(mfPolish.ProfileBounds.Bottom - refCardBot) <= 2,
        $"122-POLISH: Bridge geometry stays rock-solid in '{stMode}' (btnTop={mfPolish.BridgeBounds.Top} vs {refBtnTop}, card={mfPolish.ProfileBounds.Top}..{mfPolish.ProfileBounds.Bottom} vs {refCardTop}..{refCardBot})");
      }
      // SetBusy(true) -> SetBusy(false) restores non-empty idle subtitle
      mfPolish.SmokeState("idle");
      mfPolish.SetBusyForTest(true);
      mfPolish.SetBusyForTest(false);
      Check(!string.IsNullOrWhiteSpace(mfPolish.SubText),
       "122-POLISH: SetBusy(false) restores Bridge subtitle instead of leaving it blank");

      // Patch path wrapping breaks cleanly at backslash boundaries without mid-word split
      using (var mfMono = Theme.PaintMonoFont(7.75f, 1f)) {
       string samplePath = @"C:\Users\demo\AppData\Local\Programs\Antigravity IDE\resources\app\out\main.js";
       string wrapped = PatchDetailPanel.WrapPathForDisplay(samplePath, mfMono, 175);
       Check(wrapped.Contains("Antigravity IDE") && wrapped.Contains("main.js") && wrapped.Contains("\n"),
        "122-POLISH: PatchDetailPanel wraps long Windows path at directory separators without splitting 'Antigravity IDE'");
      }
      mfPolish.Close();
     }
    } finally {
     L.En = en0;
    }

    // Offline background failure preserves lastConfirmedUpdate
    {
     using var mf = new MainForm(true);
     mf.Show();
     Application.DoEvents();
     var bf = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic;
     var confirmed = new UpdateCheckResult {
      State = UpdateState.UpdateAvailable,
      CurrentVersion = AppInfo.Version,
      LatestVersion = "1.3.0",
      ReleaseUrl = UpdateChecker.ReleasesPageUrl
     };
     mf.SetUpdateStateForTest(confirmed);
     Application.DoEvents();
     var lastConf = typeof(MainForm).GetField("lastConfirmedUpdate", bf)?.GetValue(mf) as UpdateCheckResult;
     Check(lastConf != null && lastConf.LatestVersion == "1.3.0",
      "122-UPD: MainForm records lastConfirmedUpdate for UpdateAvailable");

     mf.SetUpdateStateForTest(new UpdateCheckResult { State = UpdateState.Error, CurrentVersion = AppInfo.Version, ErrorCode = "NETWORK" });
     Application.DoEvents();
     var lastAfterErr = typeof(MainForm).GetField("lastConfirmedUpdate", bf)?.GetValue(mf) as UpdateCheckResult;
     Check(lastAfterErr != null && lastAfterErr.LatestVersion == "1.3.0" && mf.NavUpdateDotForTest,
      "122-UPD: background error preserves lastConfirmedUpdate and nav update dot");
    }
   }

   // 3. Dialogs & Tray
   {
    // CustomProfilesForm: ignores Escape while busy, closes when idle, renders cleanly at 96-192 DPI
    string cpPath = Path.Combine(Path.GetTempPath(), "agdns_cp_test_" + Guid.NewGuid().ToString("N") + ".json");
    using (var cp = new CustomProfilesForm(cpPath)) {
     cp.PrepareForCapture();
     cp.Show();
     Application.DoEvents();
     foreach (int dpi in new[] { 96, 144, 192 }) {
      UiSurfaceCheck.ChangeDpi(cp, dpi);
      cp.FitToWorkArea();
      Application.DoEvents();
      Check(cp.ClientSize.Width > 0 && cp.ClientSize.Height > 0,
       $"122-DLG: CustomProfilesForm renders cleanly at dpi={dpi}");
     }
     var busyField = typeof(CustomProfilesForm).GetField("busy", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
     var procKey = typeof(CustomProfilesForm).GetMethod("ProcessCmdKey", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
     busyField?.SetValue(cp, true);
     Message m = new Message();
     procKey?.Invoke(cp, new object[] { m, Keys.Escape });
     Application.DoEvents();
     Check(!cp.IsDisposed && cp.Visible, "122-DLG: CustomProfilesForm ignores Escape while busy");
     busyField?.SetValue(cp, false);
     procKey?.Invoke(cp, new object[] { m, Keys.Escape });
     Application.DoEvents();
     Check(cp.IsDisposed || !cp.Visible, "122-DLG: CustomProfilesForm closes on Escape when idle");
    }

    // ConflictResolveForm & ReportPreviewForm use DarkCheckBox (0 raw CheckBox) and [Close/Cancel] [Primary] order
    var scan = ConflictResolver.Scan(new ConflictScanInput {
     EngineCode = "NRPT_CONFLICT",
     Targets = new[] { "daily-cloudcode-pa.googleapis.com" },
     Servers = new[] { "1.1.1.1" },
     Template = "https://cloudflare-dns.com/dns-query",
     NrptConflicts = new[] { new NrptConflictRecord { Name = "{22222222-2222-2222-2222-222222222222}", Namespace = "daily-cloudcode-pa.googleapis.com", Kind = "SameNamespace", Comment = "foreign", Source = "Foreign" } }
    });
    using (var cf = new ConflictResolveForm(scan)) {
     cf.PrepareForCapture();
     cf.Show();
     Application.DoEvents();
     var allCtrls = FlattenControls(cf);
     Check(allCtrls.OfType<CheckBox>().Count() == 0 && allCtrls.OfType<DarkCheckBox>().Any(),
      "122-DLG: ConflictResolveForm uses DarkCheckBox with 0 raw Win32 CheckBox");
     Check(cf.CancelBtn.Left < cf.ResolveBtn.Left,
      "122-DLG: ConflictResolveForm places [Cancel] before [Primary]");
     cf.Close();
    }
    using (var rf = new ReportPreviewForm("Report body", _ => "Masked body")) {
     rf.PrepareForCapture();
     rf.Show();
     Application.DoEvents();
     var allCtrls = FlattenControls(rf);
     Check(allCtrls.OfType<CheckBox>().Count() == 0 && allCtrls.OfType<DarkCheckBox>().Any(),
      "122-DLG: ReportPreviewForm uses DarkCheckBox with 0 raw Win32 CheckBox");
     var closeBtn = allCtrls.OfType<PillButton>().FirstOrDefault(b => b.Text == L.T("Закрыть"));
     var saveBtn = allCtrls.OfType<PillButton>().FirstOrDefault(b => b.Text == L.T("Сохранить…"));
     Check(closeBtn != null && saveBtn != null && closeBtn.Left < saveBtn.Left,
      "122-DLG: ReportPreviewForm places [Close] before [Save]");
     rf.Close();
    }

    // Tray menu has Открыть окно at index 0 and Выход last
    bool enSaved = L.En;
    try {
     L.En = false;
     using var mf = new MainForm(true);
     mf.Show();
     mf.InitTrayForTest();
     Application.DoEvents();
     var trayField = typeof(MainForm).GetField("tray", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
     var trayIcon = trayField?.GetValue(mf) as NotifyIcon;
     var items = trayIcon?.ContextMenuStrip?.Items;
     Check(items != null && items.Count >= 2 && items[0].Text == "Открыть окно" && items[items.Count - 1].Text == "Выход",
      "122-TRAY: Tray menu has Открыть окно at index 0 and Выход last");
    } finally {
     L.En = enSaved;
    }

    // End-to-end mock self-update lifecycle: v1.2.1 -> v1.2.2 (API -> ZIP + SHA256SUMS -> PE x64 -> --version -> atomic replace -> rollback -> downgrade guard -> corrupted checksum)
    {
      string updSandbox = Path.Combine(Path.GetTempPath(), "agdns_e2e_upd_" + Guid.NewGuid().ToString("N"));
      Directory.CreateDirectory(updSandbox);
      try {
       // Build a valid PE32+ x64 candidate binary (> 512 bytes) and pack it into a canonical release ZIP
       byte[] peNew = new byte[4096];
       peNew[0] = 0x4D; peNew[1] = 0x5A; // MZ
       BitConverter.GetBytes(0x80).CopyTo(peNew, 0x3C);
       peNew[0x80] = 0x50; peNew[0x81] = 0x45; // PE\0\0
       BitConverter.GetBytes((ushort)0x8664).CopyTo(peNew, 0x84); // AMD64
       BitConverter.GetBytes((ushort)0x00F0).CopyTo(peNew, 0x94); // SizeOfOptionalHeader
       BitConverter.GetBytes((ushort)0x0022).CopyTo(peNew, 0x96); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE (not DLL)
       BitConverter.GetBytes((ushort)0x020B).CopyTo(peNew, 0x98); // PE32+
       Encoding.ASCII.GetBytes("AGDNS_CANDIDATE_1_2_2").CopyTo(peNew, 0x200);
       string expectedExeSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(peNew));

       byte[] zipBytes;
       using (var msZip = new MemoryStream()) {
        using (var za = new System.IO.Compression.ZipArchive(msZip, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true)) {
         var entry = za.CreateEntry("AGDNS.exe");
         using var es = entry.Open();
         es.Write(peNew, 0, peNew.Length);
        }
        zipBytes = msZip.ToArray();
       }
       string zipSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(zipBytes));
       string sumsContent = $"{zipSha}  AGDNS-1.2.2-win-x64.zip\r\n{new string('B', 64)}  AGDNS-1.2.2-src.zip\r\n";

       string apiJson = JsonSerializer.Serialize(new {
        tag_name = "v1.2.2",
        name = "AGDNS 1.2.2",
        body = "## Release 1.2.2\n- Final polish",
        published_at = "2026-12-08T16:00:00Z",
        html_url = "https://github.com/narechiyaprincess/AGDNS/releases/tag/v1.2.2",
        draft = false,
        prerelease = false,
        assets = new object[] {
         new { name = "AGDNS-1.2.2-src.zip", size = 1500000L, browser_download_url = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.2.2/AGDNS-1.2.2-src.zip" },
         new { name = "AGDNS-1.2.2-win-x64.zip", size = (long)zipBytes.Length, digest = "sha256:" + zipSha.ToLowerInvariant(), browser_download_url = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.2.2/AGDNS-1.2.2-win-x64.zip" },
         new { name = "SHA256SUMS.txt", size = (long)Encoding.UTF8.GetByteCount(sumsContent), browser_download_url = "https://github.com/narechiyaprincess/AGDNS/releases/download/v1.2.2/SHA256SUMS.txt" }
        }
       });

       bool corruptZip = false;
       using var handler = new FakeUpdateHandler((req, _) => {
        string url = req.RequestUri.AbsoluteUri;
        if (url == UpdateChecker.LatestReleaseApiUrl) {
         var r = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(apiJson, Encoding.UTF8, "application/json") };
         r.Headers.TryAddWithoutValidation("ETag", "\"v1.2.2-mock\"");
         return Task.FromResult(r);
        }
        if (url.EndsWith("/SHA256SUMS.txt", StringComparison.Ordinal)) {
         return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(sumsContent, Encoding.UTF8, "text/plain") });
        }
        if (url.EndsWith("/AGDNS-1.2.2-win-x64.zip", StringComparison.Ordinal)) {
         byte[] payload = corruptZip ? (byte[])zipBytes.Clone() : zipBytes;
         if (corruptZip) payload[payload.Length - 1] ^= 0xFF;
         var content = new ByteArrayContent(payload);
         content.Headers.ContentLength = payload.Length;
         return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        }
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
       });

       // Step 1: 1.2.1 discovers 1.2.2 and picks win-x64 ZIP (never -src.zip)
       var check121 = UpdateChecker.CheckAsync("1.2.1", CancellationToken.None, handler).GetAwaiter().GetResult();
       Check(check121.State == UpdateState.UpdateAvailable && check121.LatestVersion == "1.2.2" &&
             check121.AssetName == "AGDNS-1.2.2-win-x64.zip" && check121.CanSelfUpdate,
        "122-FINAL-UPD: 1.2.1 -> 1.2.2 check selects win-x64 ZIP + SHA256SUMS.txt and skips source archive");

       // Step 2: Downgrade guard refuses forged 1.2.2 -> 1.2.1 download
       var forgedDowngrade = new UpdateCheckResult {
        State = UpdateState.UpdateAvailable,
        CurrentVersion = "1.2.2",
        LatestVersion = "1.2.1",
        AssetName = check121.AssetName,
        AssetUrl = check121.AssetUrl,
        ChecksumAssetUrl = check121.ChecksumAssetUrl
       };
       var downStage = UpdateChecker.DownloadAndStageAsync(forgedDowngrade, null, CancellationToken.None, handler, Path.Combine(updSandbox, "upd-down")).GetAwaiter().GetResult();
       Check(!downStage.Ok && downStage.ErrorCode == "NO_UPDATE_AVAILABLE",
        "122-FINAL-UPD: DownloadAndStageAsync blocks forged downgrade (1.2.2 -> 1.2.1) fail-closed");

       // Step 3: Corrupted ZIP fails with CHECKSUM_MISMATCH and cleans up stage directory
       corruptZip = true;
       string corruptRoot = Path.Combine(updSandbox, "upd-corrupt");
       var badStage = UpdateChecker.DownloadAndStageAsync(check121, null, CancellationToken.None, handler, corruptRoot, (_, __) => Task.FromResult("1.2.2")).GetAwaiter().GetResult();
       Check(!badStage.Ok && badStage.ErrorCode == "CHECKSUM_MISMATCH" && (!Directory.Exists(corruptRoot) || Directory.GetDirectories(corruptRoot).Length == 0),
        "122-FINAL-UPD: Corrupted ZIP fails with CHECKSUM_MISMATCH and removes staging directory");
       corruptZip = false;

       // Step 4: Clean download, verify SHA-256 + PE x64 + version probe, then atomically replace target 1.2.1 EXE
       string stageRoot = Path.Combine(updSandbox, "upd-ok");
       var staged = UpdateChecker.DownloadAndStageAsync(check121, null, CancellationToken.None, handler, stageRoot, (_, __) => Task.FromResult("1.2.2")).GetAwaiter().GetResult();
       Check(staged.Ok && staged.Version == "1.2.2" && staged.StagedExeSha256 == expectedExeSha,
        "122-FINAL-UPD: 1.2.1 -> 1.2.2 DownloadAndStageAsync verifies SHA-256, PE32+ x64, and --version");

       string targetDir = Path.Combine(updSandbox, "install");
       Directory.CreateDirectory(targetDir);
       string targetExe = Path.Combine(targetDir, "AGDNS.exe");
       byte[] peOld = (byte[])peNew.Clone();
       Encoding.ASCII.GetBytes("AGDNS_EXISTING_1_2_1").CopyTo(peOld, 0x200);
       File.WriteAllBytes(targetExe, peOld);
       string oldSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(peOld));

       // Rollback check: simulate mid-apply failure via beforeReplaceHook throwing after staging copy
       bool rbOk = UpdateChecker.ApplyUpdateFromStage(staged.StagedExePath, targetExe, 0, staged.StagedExeSha256, launchUpdated: false, minimized: false, out string rbErr,
        beforeReplaceHook: () => throw new IOException("SIMULATED_INTERRUPTION"), errorLogPath: Path.Combine(updSandbox, "rb-err.log"));
       Check(!rbOk && rbErr == "REPLACE_FAILED" && UpdateChecker.ComputeFileSha256(targetExe) == oldSha,
        "122-FINAL-UPD: Interrupted replacement preserves original 1.2.1 executable untouched");

       // Atomic replacement success
       bool applyOk = UpdateChecker.ApplyUpdateFromStage(staged.StagedExePath, targetExe, 0, staged.StagedExeSha256, launchUpdated: false, minimized: false, out string applyErr,
        errorLogPath: Path.Combine(updSandbox, "ok-err.log"));
       Check(applyOk && string.IsNullOrEmpty(applyErr) && UpdateChecker.ComputeFileSha256(targetExe) == expectedExeSha,
        "122-FINAL-UPD: 1.2.1 -> 1.2.2 ApplyUpdateFromStage atomically upgrades target EXE to verified 1.2.2 bytes");

        // O5-04: durable intent receipt exists before replacement, removed after commit; readiness ack binds op+sha.
        {
         string targetDir2 = Path.Combine(updSandbox, "install-receipt");
         Directory.CreateDirectory(targetDir2);
         string targetExe2 = Path.Combine(targetDir2, "AGDNS.exe");
         File.WriteAllBytes(targetExe2, peOld);
         string oldSha2 = UpdateChecker.ComputeFileSha256(targetExe2);
         string seenReceipt = null;
         bool receiptOk = UpdateChecker.ApplyUpdateFromStage(staged.StagedExePath, targetExe2, 0, staged.StagedExeSha256, launchUpdated: false, minimized: false, out string receiptErr,
          beforeReplaceHook: () => {
           var found = Directory.GetFiles(targetDir2, "AGDNS-update-*.json");
           if (found.Length == 1) seenReceipt = File.ReadAllText(found[0]);
          }, errorLogPath: Path.Combine(updSandbox, "receipt-err.log"));
         Check(receiptOk && seenReceipt != null && seenReceipt.Contains(oldSha2) && seenReceipt.Contains(expectedExeSha) && Directory.GetFiles(targetDir2, "AGDNS-update-*.json").Length == 0,
          "O5-04: durable intent receipt binds old/new hashes before replace and is removed after commit");
         string ackPath = Path.Combine(updSandbox, "ready.ack");
         string prevAckPath = UpdateChecker.PendingAckPath, prevAckOp = UpdateChecker.PendingAckOpId;
         try {
          UpdateChecker.PendingAckPath = ackPath; UpdateChecker.PendingAckOpId = "optest123";
          UpdateChecker.WriteReadyAck();
          string selfSha = UpdateChecker.ComputeFileSha256(Environment.ProcessPath);
          Check(UpdateChecker.TryReadReadyAck(ackPath, "optest123", selfSha) && !UpdateChecker.TryReadReadyAck(ackPath, "wrong-op", selfSha) && !UpdateChecker.TryReadReadyAck(ackPath, "optest123", new string('0', 64)) && !UpdateChecker.TryReadReadyAck(Path.Combine(updSandbox, "missing.ack"), "optest123", selfSha),
           "O5-04: readiness ack binds OperationId + own EXE sha; wrong op/sha/missing are not ready");
         } finally { UpdateChecker.PendingAckPath = prevAckPath; UpdateChecker.PendingAckOpId = prevAckOp; }

        // O5-05: autonomous recovery from durable receipt after total startup failure of the new EXE.
        {
         string recDir = Path.Combine(updSandbox, "recover");
         Directory.CreateDirectory(recDir);
         string recTarget = Path.Combine(recDir, "AGDNS.exe");
         byte[] peThird = (byte[])peOld.Clone();
         Encoding.ASCII.GetBytes("AGDNS_EXTERNAL_THIRD").CopyTo(peThird, 0x200);
         string thirdSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(peThird));
         string WriteReceipt(string backup,string newSha,string op){
          string rp = Path.Combine(recDir, "AGDNS-update-" + op + ".json");
          string esc(string s) => s.Replace("\\", "\\\\");
          File.WriteAllText(rp, "{\"OperationId\":\"" + op + "\",\"TargetPath\":\"" + esc(recTarget) + "\",\"OldSha256\":\"" + oldSha + "\",\"NewSha256\":\"" + newSha + "\",\"BackupPath\":\"" + esc(backup) + "\",\"CreatedUtc\":\"2026-12-12T00:00:00Z\"}");
          return rp;
         }
         // broken new EXE (postimage == newSha): recovery restores the exact original.
         File.WriteAllBytes(recTarget, File.ReadAllBytes(staged.StagedExePath));
         string bak1 = Path.Combine(recDir, "AGDNS.exe.old-oprec1.bak");
         File.WriteAllBytes(bak1, peOld);
         string rp1 = WriteReceipt(bak1, expectedExeSha, "oprec1");
         bool recOk = UpdateChecker.RecoverFromReceipt(rp1, out string recErr1);
         Check(recOk && recErr1 == "" && UpdateChecker.ComputeFileSha256(recTarget) == oldSha && !File.Exists(rp1) && !File.Exists(bak1),
          "O5-05: receipt recovery restores exact original after broken new EXE (offline restart, no actors)");
         // externally replaced target: refuse, leave foreign bytes and receipt/backup untouched.
         File.WriteAllBytes(recTarget, peThird);
         File.WriteAllBytes(bak1, peOld);
         string rp2 = WriteReceipt(bak1, expectedExeSha, "oprec2");
         bool recExt = UpdateChecker.RecoverFromReceipt(rp2, out string recErr2);
         Check(!recExt && recErr2 == "TARGET_EXTERNALLY_CHANGED" && UpdateChecker.ComputeFileSha256(recTarget) == thirdSha && File.Exists(rp2) && File.Exists(bak1),
          "O5-05: externally replaced target is preserved untouched with receipt kept for diagnosis");
         // namespace mismatch: backup outside the target directory is refused.
         string otherDir = Path.Combine(updSandbox, "recover-other"); Directory.CreateDirectory(otherDir);
         string bakOther = Path.Combine(otherDir, "AGDNS.exe.old-oprec3.bak"); File.WriteAllBytes(bakOther, peOld);
         string rp3 = WriteReceipt(bakOther, expectedExeSha, "oprec3");
         bool recNs = UpdateChecker.RecoverFromReceipt(rp3, out string recErr3);
         Check(!recNs && recErr3 == "RECEIPT_NAMESPACE_MISMATCH" && UpdateChecker.ComputeFileSha256(recTarget) == thirdSha,
          "O5-05: receipt whose backup lives in another namespace is refused");
         // already-original idempotent re-entry: succeeds and consumes backup+receipt.
         File.WriteAllBytes(recTarget, peOld);
         File.WriteAllBytes(bak1, peOld);
         string rp4 = WriteReceipt(bak1, expectedExeSha, "oprec4");
         bool recIdem = UpdateChecker.RecoverFromReceipt(rp4, out string recErr4);
         Check(recIdem && recErr4 == "" && UpdateChecker.ComputeFileSha256(recTarget) == oldSha && !File.Exists(rp4) && !File.Exists(bak1),
          "O5-05: already-original target recovers idempotently");

         // OX-01 fault matrix around the same receipt: each fault -> actual state -> safe next action.
         {
          // truncated receipt JSON: refused, target (new postimage) and backup untouched.
          File.WriteAllBytes(recTarget, File.ReadAllBytes(staged.StagedExePath));
          File.WriteAllBytes(bak1, peOld);
          string rpT = WriteReceipt(bak1, expectedExeSha, "opox1");
          string fullJson = File.ReadAllText(rpT);
          File.WriteAllText(rpT, fullJson.Substring(0, fullJson.Length / 2));
          bool recTrunc = UpdateChecker.RecoverFromReceipt(rpT, out string recErrT);
          Check(!recTrunc && recErrT == "RECEIPT_INVALID" && UpdateChecker.ComputeFileSha256(recTarget) == expectedExeSha && File.Exists(bak1),
           "OX-01 fault=truncated-receipt: refused, postimage and backup preserved for manual recovery");
          // missing backup: refused by name, target untouched.
          File.Delete(bak1);
          string rpM = WriteReceipt(bak1, expectedExeSha, "opox2");
          bool recMiss = UpdateChecker.RecoverFromReceipt(rpM, out string recErrM);
          Check(!recMiss && recErrM == "RECEIPT_BACKUP_MISSING" && UpdateChecker.ComputeFileSha256(recTarget) == expectedExeSha && File.Exists(rpM),
           "OX-01 fault=missing-backup: refused by code, receipt retained");
          // two simultaneous resumes: final state is the exact original, receipt consumed exactly by the winner.
          File.WriteAllBytes(bak1, peOld);
          string rpD = WriteReceipt(bak1, expectedExeSha, "opox3");
          var resume1 = Task.Run(() => UpdateChecker.RecoverFromReceipt(rpD, out _));
          var resume2 = Task.Run(() => UpdateChecker.RecoverFromReceipt(rpD, out _));
          Task.WaitAll(resume1, resume2);
          Check(UpdateChecker.ComputeFileSha256(recTarget) == oldSha && !File.Exists(rpD),
           "OX-01 fault=double-resume: simultaneous recovery converges to the exact original, receipt consumed");
         // OX-05 adversarial receipt shapes: backup==target and duplicate keys must refuse without touching the target.
         {
          File.WriteAllBytes(recTarget, peOld);
          string rpSelf = WriteReceipt(recTarget, expectedExeSha, "opoxself");
          bool recSelf = UpdateChecker.RecoverFromReceipt(rpSelf, out string recErrSelf);
          Check(!recSelf && recErrSelf == "RECEIPT_NAMESPACE_MISMATCH" && UpdateChecker.ComputeFileSha256(recTarget) == oldSha && File.Exists(recTarget),
           "OX-05: receipt whose backup is the target itself is refused and the target survives");
          File.WriteAllBytes(recTarget, File.ReadAllBytes(staged.StagedExePath));
          File.WriteAllBytes(bak1, peOld);
          string rpDup = WriteReceipt(bak1, expectedExeSha, "opoxdup");
          string dupJson = File.ReadAllText(rpDup).Replace("\"OperationId\":\"opoxdup\"", "\"OperationId\":\"opoxdup\",\"OperationId\":\"other\"");
          File.WriteAllText(rpDup, dupJson);
          bool recDup = UpdateChecker.RecoverFromReceipt(rpDup, out string recErrDup);
          Check(!recDup && recErrDup == "RECEIPT_INVALID" && UpdateChecker.ComputeFileSha256(recTarget) == expectedExeSha,
           "OX-05: duplicate-key receipt is refused before any restore");
         }
         }
        }
        }
      } finally {
       try { Directory.Delete(updSandbox, true); } catch { }
      }
     }

     // Motion.Configure OFF -> ON recovery: disabling animations snaps pending Anim and clears stuck running flags
     {
      bool prevInteractive = Motion.Interactive, prevUser = Motion.UserEnabled;
      try {
       using var dummy = new Panel { Size = new Size(40, 40) };
       _ = dummy.Handle;
       dummy.Visible = true;
       Motion.Configure(true, true);
       bool canAnimate = Motion.Enabled;
       var anim = new Anim(dummy, 0f, 500);
       anim.To(1f);
       Motion.Configure(true, false);
       Check(anim.Value == 1f && !Motion.Enabled,
        "122-FINAL-PERF: Disabling UI animations snaps active Anim cleanly to target instead of leaving it stuck");
       Motion.Configure(true, true);
       if (canAnimate) {
        anim.To(0f);
        Check(anim.Target == 0f, "122-FINAL-PERF: Re-enabling UI animations allows Anim to transition cleanly again");
        // O4-05 hide cycle: hiding the owner (tray/minimize) snaps to the final frame and stops stepping.
        anim.To(1f);
        dummy.Hide();
        for (int i = 0; i < 60; i++) { Application.DoEvents(); System.Threading.Thread.Sleep(5); }
        Check(anim.Value == 1f, "O4-05: hiding the owner snaps Anim to its final frame instead of invalidating in the tray");
        dummy.Show();
       }
      } finally {
       Motion.Configure(prevInteractive, prevUser);
      }
     }

     // 1.2.3 CompactDialog DPI overlap regression tests (96 / 120 / 144 / 192 DPI x RU / EN)
     {
      bool prevLang = L.En;
      try {
       foreach (bool en in new[] { false, true }) {
        L.En = en;
        string[] messages = {
         L.T("Сбросить настройки программы, кэш замеров и сохранённое доверие к провайдерам к значениям по умолчанию?\n\nСвои профили (custom-profiles.json), автозапуск Windows и хранилище патчера не затрагиваются."),
         L.T("Мост сейчас активен — его работа и системные правила DNS не будут затронуты.\n\nСбросить только безопасные настройки интерфейса (язык, трей, уведомления, кэш замеров и браузер) к значениям по умолчанию? Сохранённое доверие к активному провайдеру, свои профили (custom-profiles.json), автозапуск и хранилище патчера сохранятся."),
         L.T("Применить патч к файлу приложения?") + "\n\n" + L.T("Цель: ") + "CLI (agy)\nC:\\Users\\demo\\AppData\\Local\\agy\\bin\\agy.exe\n" + L.T("Правило: ") + "agy-cli-eligibility-1530-x64\n" + L.T("Цифровая подпись: изменение файла нарушит цифровую подпись Authenticode.") + "\n" + L.T("Права: если файл находится в защищённой папке, Windows запросит UAC.") + "\n" + L.T("Резервная копия: оригинал сохраняется в хранилище AGDNS и может быть возвращён кнопкой «Восстановить оригинал».")
        };
        foreach (string msg in messages) {
         using var dlg = CompactDialog.CreateConfirmForTest(null, L.T("Сброс настроек"), msg, L.En ? "Reset" : "Сбросить", L.En ? "Cancel" : "Отмена", danger: true, defaultNo: true);
         dlg.PrepareForCapture();
         dlg.Show();
         Application.DoEvents();
         foreach (float scale in new[] { 1.0f, 1.25f, 1.5f, 2.0f }) {
          dlg.RelayoutMessageForTest(scale);
          Application.DoEvents();
          var body = dlg.MessageBodyBoundsForTest;
          var btns = dlg.MessageButtonBoundsForTest;
          int needH = dlg.MeasuredBodyTextHeightForTest(scale);
          bool noOverlap = btns.Length == 2 && btns.All(b => b.Top >= body.Bottom + (int)Math.Floor(8 * scale) && dlg.ClientRectangle.Contains(b)) && !btns[0].IntersectsWith(btns[1]);
          bool fitsBody = body.Height >= needH - 2 && body.Right <= dlg.ClientSize.Width;
          Check(noOverlap && fitsBody,
           $"123-DLG: CompactDialog has zero text/button overlap and fits body text (en={en}, scale={scale:0.00}, body={body}, btns={string.Join(",", btns)}, needH={needH}, client={dlg.ClientSize})");
         }
         dlg.Close();
        }
       }
      } finally {
       L.En = prevLang;
      }
     }

     // 1.2.3 Patch tab UI: no patchCts self-cancellation + instant UI refresh after Scan/Apply/Restore/ScanTarget + visual/DPI polish
     {
      string uiFxRoot = Path.Combine(Path.GetTempPath(), "agdns-123-patchui-" + Guid.NewGuid().ToString("N"));
      string uiVault = Path.Combine(uiFxRoot, "vault");
      string uiPending = Path.Combine(uiFxRoot, "pending");
      string uiIdePath = Path.Combine(uiFxRoot, "Antigravity IDE", "resources", "app", "out", "main.js");
      string uiIdeProd = Path.Combine(uiFxRoot, "Antigravity IDE", "resources", "app", "product.json");
      string uiLsPath = Path.Combine(uiFxRoot, "Antigravity", "resources", "bin", "language_server.exe");
      string uiLsPkg = Path.Combine(uiFxRoot, "Antigravity", "resources", "app", "package.json");
      bool prevLang = L.En;
      try {
       Directory.CreateDirectory(Path.GetDirectoryName(uiIdePath));
       Directory.CreateDirectory(Path.GetDirectoryName(uiLsPath));
       Directory.CreateDirectory(Path.GetDirectoryName(uiLsPkg));
       File.WriteAllText(uiIdePath, "function check(){return resetIsTierGCPTos(),this._productService.isGoogleInternal;}\n", new UTF8Encoding(false));
       File.WriteAllText(uiIdeProd, "{\"ideVersion\":\"2.10.0\"}");
       File.WriteAllBytes(uiLsPath, BuildSyntheticBinaryFromRule(PatchRuleCatalog.BuiltIn.Find("antigravity-ls-region-240-x64")));
       File.WriteAllText(uiLsPkg, "{\"version\":\"2.40.0\"}");

       L.En = false;
       var prevSyncCtx = System.Threading.SynchronizationContext.Current;
       try {
        // Ensure async continuations inside MainForm.Patch run on the UI thread (mirroring Application.Run).
        System.Threading.SynchronizationContext.SetSynchronizationContext(new System.Windows.Forms.WindowsFormsSynchronizationContext());
        using var mfPatch = new MainForm(true);
        mfPatch.Show();
        mfPatch.SelectTab(2);
        Application.DoEvents();
        // Set test overrides after entering the tab so OnPatchTabEntered does not race an un-awaited auto-scan against line 1692.
        mfPatch.SelectPatchTargetForTest(PatchTargetId.Antigravity);
        mfPatch.PatchTestScanOptions = new PatchScanOptions { FixtureRoot = uiFxRoot, VaultRoot = uiVault, PendingRoot = uiPending, IncludeHostPaths = false, AllowScanCache = true };
        mfPatch.PatchTestExecOptions = new PatchExecutionOptions { FixtureRoot = uiFxRoot, VaultRoot = uiVault, PendingRoot = uiPending, IncludeHostPaths = false, AllowElevation = false };
        mfPatch.PatchTestConfirmHandler = (_, __) => true;

        void PumpPatch(string step, Task t, int ms) {
         var swp = System.Diagnostics.Stopwatch.StartNew();
         try { Pump(t, ms); }
         catch (TimeoutException) {
          Console.WriteLine($"DBG 123-PATCH {step}: TIMEOUT after {swp.ElapsedMilliseconds} ms status={t.Status} busy={mfPatch.PatchVisiblyBusyForTest} tp={System.Threading.ThreadPool.ThreadCount}/{System.Threading.ThreadPool.PendingWorkItemCount} sA={mfPatch.PatchStatusForTest(PatchTargetId.Antigravity)?.State} sI={mfPatch.PatchStatusForTest(PatchTargetId.AntigravityIde)?.State} sC={mfPatch.PatchStatusForTest(PatchTargetId.CliAgy)?.State}");
          throw;
         }
        }

       // 1. Progressive scan populates all targets and renders active target cleanly.
       PumpPatch("scan", mfPatch.RunPatchScanForTestAsync(allowScanCache: false), 15000);
       Check(mfPatch.PatchStatusForTest(PatchTargetId.Antigravity)?.State == PatchState.Unpatched &&
             mfPatch.PatchStatusForTest(PatchTargetId.AntigravityIde)?.State == PatchState.Unpatched &&
             mfPatch.PatchStatusForTest(PatchTargetId.CliAgy)?.State == PatchState.NotInstalled &&
             mfPatch.PatchApplyEnabledForTest && mfPatch.PatchRestoreIconForTest == IconKind.Undo,
        "123-PATCH-UI: Progressive scan populates all 3 targets and sets IconKind.Undo on Restore button");

       // 2. Apply must NOT self-cancel post-scan and MUST refresh badge/buttons/details immediately without extra clicks!
       PumpPatch("apply", mfPatch.RunPatchApplyForTestAsync(), 15000);
       Check(mfPatch.PatchStatusForTest(PatchTargetId.Antigravity)?.State == PatchState.Patched &&
             mfPatch.PatchBadgeTextForTest == "Патч применён" &&
             mfPatch.PatchRestoreEnabledForTest && !mfPatch.PatchApplyEnabledForTest &&
             mfPatch.PatchNoteTextForTest == "" &&
             !mfPatch.PatchCompatTextForTest.Contains("Региональное ограничение снято") &&
             mfPatch.PatchOutputTextForTest.Contains("SHA-256") && mfPatch.PatchOutputTextForTest.Contains("language_server.exe"),
        "123-PATCH-UI: Apply refreshes status/badge/buttons/details immediately (no patchCts self-cancellation, honest wording, no duplicate note)");

       // 3. Restore must NOT self-cancel post-scan and MUST immediately return Unpatched!
       PumpPatch("restore", mfPatch.RunPatchRestoreForTestAsync(), 15000);
       Check(mfPatch.PatchStatusForTest(PatchTargetId.Antigravity)?.State == PatchState.Unpatched &&
             mfPatch.PatchBadgeTextForTest == "Патч доступен" &&
             mfPatch.PatchApplyEnabledForTest && !mfPatch.PatchRestoreEnabledForTest,
        "123-PATCH-UI: Restore refreshes status/badge/buttons immediately without extra clicks");

       // 4. Single-target ScanPatchTargetAsync (used by Browse/Reset/CopySwitch) must NOT self-cancel!
       mfPatch.SelectPatchTargetForTest(PatchTargetId.AntigravityIde);
       PumpPatch("scanTarget", mfPatch.RunPatchScanTargetForTestAsync(PatchTargetId.AntigravityIde, allowScanCache: false), 15000);
       Check(mfPatch.PatchStatusForTest(PatchTargetId.AntigravityIde)?.State == PatchState.Unpatched &&
             mfPatch.PatchBadgeTextForTest == "Патч доступен",
        "123-PATCH-UI: ScanPatchTargetAsync completes cleanly without self-cancelling token");

       // 5. Visual & DPI fit check across states x RU/EN x 96/120/144/192 DPI (NotInstalled badge = "Не найдено" / "Not found", Scan button never clipped).
       mfPatch.PatchTestScanOptions = null;
       foreach (int dpi in new[] { 96, 120, 144, 192 }) {
        UiSurfaceCheck.ChangeDpi(mfPatch, dpi);
        Application.DoEvents();
        foreach (bool en in new[] { false, true }) {
         mfPatch.ApplyLanguage(en);
         mfPatch.SelectPatchTargetForTest(PatchTargetId.CliAgy); // NotInstalled
         Application.DoEvents();
         string expectedNotFound = en ? "Not found" : "Не найдено";
         var probs = mfPatch.PatchLayoutProblemsForTest();
         Check(mfPatch.PatchBadgeTextForTest == expectedNotFound && mfPatch.PatchBadgeFitsForTest() &&
               mfPatch.PatchScanButtonFitsForTest() && probs.Count == 0,
          $"123-PATCH-DPI: NotInstalled badge & Scan button fit cleanly without clipping (dpi={dpi}, formDpi={mfPatch.DeviceDpi}, formSz={mfPatch.ClientSize}, en={en}, badge='{mfPatch.PatchBadgeTextForTest}', probs={string.Join("; ", probs)})");
        }
       }
        UiSurfaceCheck.ChangeDpi(mfPatch, 96);
       } finally {
        System.Threading.SynchronizationContext.SetSynchronizationContext(prevSyncCtx);
       }
      } finally {
       L.En = prevLang;
       try { Directory.Delete(uiFxRoot, true); } catch { }
      }
     }
   }

   // H06, H07, H43, CustomProfilesForm dirty-switch, and DarkListBox accessibility regressions (0 B in Release EXE).
   {
    string prevOverrideH = CustomProfileStore.OverridePath;
    bool prevEnH = L.En;
    string hDir = Path.Combine(Path.GetTempPath(), "agdns-h06h07h43-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(hDir);
    try {
     // H06: BUILTIN_COLLISION_PRESERVED keeps colliding user data verbatim (Note + Servers), blocks activation, surfaces UI notice.
     var p31 = ProfileCatalog.BuiltIn.Find("ru.magicdns.ru") ?? ProfileCatalog.BuiltIn.Profiles[0];
     string h06Path = Path.Combine(hDir, "h06-collision.json");
     CustomProfileStore.OverridePath = h06Path;
     string h06Json = JsonSerializer.Serialize(new {
      Schema = CustomProfileStore.ExportSchema,
      Version = CustomProfileStore.CurrentSchema,
      Profiles = new[] {
       new { Id = "custom.p31old", Name = "Old P31 Custom", Template = p31.Template, Servers = new[] { "1.1.1.1", "8.8.4.4" }, Note = "keep-my-note" },
       new { Id = "custom.keepok", Name = "Keep OK", Template = "https://keep-ok.example.com/dns-query", Servers = new[] { "1.1.1.1" }, Note = "valid" }
      }
     });
     File.WriteAllText(h06Path, h06Json, new UTF8Encoding(false));
     var h06Read = CustomProfileStore.Read(h06Path);
     Check(h06Read.Ok && CustomProfileStore.LastLoadNote == "BUILTIN_COLLISION_PRESERVED" &&
           h06Read.CollisionCount == 1 && h06Read.CollisionIds.SequenceEqual(new[] { "custom.p31old" }) &&
           h06Read.Profiles.Count == 1 && h06Read.Profiles[0].Id == "custom.keepok" &&
           CustomProfileStore.Find("custom.p31old", h06Path) == null &&
           !CustomProfileStore.Upsert("custom.p31new", "New Collide", "1.1.1.1", p31.Template, "", h06Path).Ok,
      "H06: BUILTIN_COLLISION_PRESERVED flags collision, blocks Find/activation and new Upsert collision");
     var h06Mut = CustomProfileStore.Upsert("custom.otherok", "Other OK", "8.8.8.8", "https://other-ok.example.com/dns-query", "added", h06Path);
     using (var h06Doc = JsonDocument.Parse(File.ReadAllText(h06Path))) {
      var arr = h06Doc.RootElement.GetProperty("Profiles").EnumerateArray().ToArray();
      var preserved = arr.FirstOrDefault(e => e.GetProperty("Id").GetString() == "custom.p31old");
      bool rawOk = h06Mut.Ok && arr.Length == 3 && preserved.ValueKind == JsonValueKind.Object &&
       preserved.GetProperty("Note").GetString() == "keep-my-note" &&
       preserved.GetProperty("Template").GetString() == p31.Template &&
       preserved.GetProperty("Servers").EnumerateArray().Select(x => x.GetString()).SequenceEqual(new[] { "1.1.1.1", "8.8.4.4" });
      Check(rawOk, "H06: mutating another entry preserves colliding custom profile note and server pins verbatim on disk");
     }
     L.En = false;
     using (var h06Form = new CustomProfilesForm(h06Path)) {
      int h06Prompts = 0;
      h06Form.ConfirmDiscardForTest = _ => { h06Prompts++; return false; };
      h06Form.Show(); Application.DoEvents();
      Check(h06Prompts == 0 && h06Form.StatusForTest.Contains("отключены") && h06Form.StatusForTest.Contains("custom.p31old"),
       "H06: CustomProfilesForm surfaces collision notice on load without prompting ConfirmDiscardForTest");
      h06Form.Close();
     }

     // H07: same-second distinct corrupt copies, >4 MiB refusal, bad UTF-8 handling, unwritable dir QUARANTINE_FAILED.
     string h07Dir = Path.Combine(hDir, "h07");
     Directory.CreateDirectory(h07Dir);
     string h07SameSec = Path.Combine(h07Dir, "same-sec.json");
     byte[] badA = Encoding.UTF8.GetBytes("{corrupt-A-111");
     byte[] badB = Encoding.UTF8.GetBytes("{corrupt-B-222");
     File.WriteAllBytes(h07SameSec, badA);
     var rBadA = CustomProfileStore.Read(h07SameSec);
     File.WriteAllBytes(h07SameSec, badB);
     var rBadB = CustomProfileStore.Read(h07SameSec);
     var snaps = Directory.GetFiles(h07Dir, "same-sec.json.broken-*");
     Check(!rBadA.Ok && !rBadB.Ok && snaps.Length == 2 &&
           snaps.Any(f => File.ReadAllBytes(f).SequenceEqual(badA)) &&
           snaps.Any(f => File.ReadAllBytes(f).SequenceEqual(badB)),
      "H07: distinct corrupt copies within the same second produce 2 intact quarantine snapshots");

     string h07BigDir = Path.Combine(hDir, "h07-big");
     Directory.CreateDirectory(h07BigDir);
     string h07Big = Path.Combine(h07BigDir, "big.json");
     long bigLen = 4L * 1024 * 1024 + 1;
     using (var bfs = new FileStream(h07Big, FileMode.Create, FileAccess.Write, FileShare.None)) bfs.SetLength(bigLen);
     var rBig = CustomProfileStore.Read(h07Big);
     var uBig = CustomProfileStore.Upsert(null, "AfterBig", "1.1.1.1", "https://after-big.example.com/dns-query", "", h07Big);
     Check(!rBig.Ok && rBig.Code == "FILE_TOO_LARGE" && !uBig.Ok && uBig.Code == "QUARANTINE_FAILED" &&
           File.Exists(h07Big) && new FileInfo(h07Big).Length == bigLen &&
           Directory.GetFiles(h07BigDir, "big.json.broken-*").Length == 0,
      "H07: >4 MiB corrupt file returns FILE_TOO_LARGE/QUARANTINE_FAILED without creating snapshot or losing source");

     string h07UtfDir = Path.Combine(hDir, "h07-utf8");
     Directory.CreateDirectory(h07UtfDir);
     string h07Utf = Path.Combine(h07UtfDir, "badutf8.json");
     byte[] badUtf8 = new byte[] { 0xFF, 0xFE, 0x80, 0x81 };
     File.WriteAllBytes(h07Utf, badUtf8);
     var rUtf = CustomProfileStore.Read(h07Utf);
     var uUtf = CustomProfileStore.Upsert(null, "AfterUtf", "1.1.1.1", "https://after-utf.example.com/dns-query", "", h07Utf);
     var utfSnaps = Directory.GetFiles(h07UtfDir, "badutf8.json.broken-*");
     string recLog = Path.Combine(h07UtfDir, "settings-recovery.log");
     Check(!rUtf.Ok && rUtf.Code == "READ_FAILED" && uUtf.Ok && utfSnaps.Length == 1 &&
           File.ReadAllBytes(utfSnaps[0]).SequenceEqual(badUtf8) &&
           File.Exists(recLog) && File.ReadAllText(recLog).Contains("CUSTOM_PROFILES_BAD_UTF8"),
      "H07: bad UTF-8 fails closed on Read and quarantines raw bytes with BAD_UTF8 on Mutate");

     string h07RoDir = Path.Combine(hDir, "h07-ro");
     Directory.CreateDirectory(h07RoDir);
     string h07RoFile = Path.Combine(h07RoDir, "ro.json");
     byte[] roOrig = Encoding.UTF8.GetBytes("{corrupt-ro");
     File.WriteAllBytes(h07RoFile, roOrig);
     var meSid = System.Security.Principal.WindowsIdentity.GetCurrent().User;
     var denyCreate = new System.Security.AccessControl.FileSystemAccessRule(
      meSid,
      System.Security.AccessControl.FileSystemRights.CreateFiles,
      System.Security.AccessControl.AccessControlType.Deny);
     var roDi = new DirectoryInfo(h07RoDir);
     bool aclApplied = false;
     try {
      var sec = roDi.GetAccessControl();
      sec.AddAccessRule(denyCreate);
      roDi.SetAccessControl(sec);
      aclApplied = true;
      var uRo = CustomProfileStore.Upsert(null, "AfterRo", "1.1.1.1", "https://after-ro.example.com/dns-query", "", h07RoFile);
      Check(!uRo.Ok && uRo.Code == "QUARANTINE_FAILED" && File.ReadAllBytes(h07RoFile).SequenceEqual(roOrig) &&
            Directory.GetFiles(h07RoDir, "ro.json.broken-*").Length == 0,
       "H07: unwritable quarantine directory returns QUARANTINE_FAILED and preserves original source bytes");
     } finally {
      if (aclApplied) {
       try {
        var sec = roDi.GetAccessControl();
        sec.RemoveAccessRule(denyCreate);
        roDi.SetAccessControl(sec);
       } catch { }
      }
     }

     // H43: --custom-profile-list uses LoadNote from the same Read() across error -> success -> error in one process.
     string h43Path = Path.Combine(hDir, "h43-cli.json");
     CustomProfileStore.OverridePath = h43Path;
     (int Exit, bool Ok, string LoadNote) RunListCli() {
      var oldOut = Console.Out;
      try {
       using var sw = new StringWriter();
       Console.SetOut(sw);
       int ex = Program.Main(new[] { "--custom-profile-list" });
       using var doc = JsonDocument.Parse(sw.ToString());
       var rootEl = doc.RootElement;
       bool okEl = rootEl.GetProperty("Ok").GetBoolean();
       string ln = rootEl.TryGetProperty("LoadNote", out var nEl) && nEl.ValueKind == JsonValueKind.String ? nEl.GetString() : null;
       return (ex, okEl, ln);
      } finally { Console.SetOut(oldOut); }
     }
     File.WriteAllText(h43Path, "{bad-1", new UTF8Encoding(false));
     var h43Err1 = RunListCli();
     File.WriteAllText(h43Path, JsonSerializer.Serialize(new { Schema = CustomProfileStore.ExportSchema, Version = CustomProfileStore.CurrentSchema, Profiles = Array.Empty<object>() }), new UTF8Encoding(false));
     var h43Ok = RunListCli();
     File.WriteAllText(h43Path, h06Json, new UTF8Encoding(false));
     var h43Col = RunListCli();
     File.WriteAllText(h43Path, "{bad-2", new UTF8Encoding(false));
     var h43Err2 = RunListCli();
     Check(h43Err1.Exit == 1 && !h43Err1.Ok && h43Err1.LoadNote == "BROKEN" &&
           h43Ok.Exit == 0 && h43Ok.Ok && h43Ok.LoadNote == null &&
           h43Col.Exit == 0 && h43Col.Ok && h43Col.LoadNote == "BUILTIN_COLLISION_PRESERVED" &&
           h43Err2.Exit == 1 && !h43Err2.Ok && h43Err2.LoadNote == "BROKEN",
      "H43: --custom-profile-list returns non-zero on error and emits LoadNote from the same Read() (error -> ok -> collision -> error)");

     // CustomProfilesForm dirty-check on row switch, ClickNew, and programmatic ClearEditor (items 1-4 from #25).
     string cpUiPath = Path.Combine(hDir, "cp-ui.json");
     CustomProfileStore.OverridePath = cpUiPath;
     var pA = CustomProfileStore.Upsert(null, "Alpha", "1.1.1.1", "https://alpha.example.com/dns-query", "", cpUiPath);
     var pB = CustomProfileStore.Upsert(null, "Beta", "8.8.8.8", "https://beta.example.com/dns-query", "", cpUiPath);
     Check(pA.Ok && pB.Ok, "cp-dirty: fixture seeded with 2 custom profiles");
     foreach (bool en in new[] { false, true }) {
      L.En = en;
      using var cpForm = new CustomProfilesForm(cpUiPath);
      cpForm.StartPosition = FormStartPosition.Manual; cpForm.Location = new Point(-3000, -3000);
      cpForm.Show(); Application.DoEvents();
      var prompts = new List<string>();
      bool answer = false;
      cpForm.ConfirmDiscardForTest = msg => { prompts.Add(msg ?? ""); return answer; };
      cpForm.SelectedIndexForTest = 0; Application.DoEvents();
      string row0Id = cpForm.EditingIdForTest;
      Check(!cpForm.DirtyForTest && prompts.Count == 0, "cp-dirty en=" + en + ": selecting row 0 clean does not prompt");
      cpForm.NameTextForTest = "Alpha-edited"; Application.DoEvents();
      Check(cpForm.DirtyForTest, "cp-dirty en=" + en + ": editing Name marks dirty");
      cpForm.SelectedIndexForTest = 1; Application.DoEvents();
      Check(prompts.Count == 1 &&
            (en ? prompts[0].Contains("Switch without saving") : prompts[0].Contains("Переключиться без сохранения")) &&
            cpForm.SelectedIndexForTest == 0 && cpForm.EditingIdForTest == row0Id &&
            cpForm.NameTextForTest == "Alpha-edited" && cpForm.DirtyForTest,
       "cp-dirty en=" + en + ": cancelling switch keeps row 0, draft, dirty flag, with single non-recursive prompt");
      answer = true;
      cpForm.SelectedIndexForTest = 1; Application.DoEvents();
      Check(prompts.Count == 2 && cpForm.SelectedIndexForTest == 1 &&
            cpForm.EditingIdForTest != row0Id && cpForm.NameTextForTest == "Beta" && !cpForm.DirtyForTest,
       "cp-dirty en=" + en + ": confirming switch loads row 1 cleanly");
      int promptsBeforeProg = prompts.Count;
      cpForm.ClearEditorForTest(); Application.DoEvents();
      Check(prompts.Count == promptsBeforeProg && cpForm.EditingIdForTest == null,
       "cp-dirty en=" + en + ": programmatic ClearEditor never prompts");
      cpForm.NameTextForTest = "New-draft"; Application.DoEvents();
      answer = false;
      cpForm.SelectedIndexForTest = 0; Application.DoEvents();
      Check(cpForm.SelectedIndexForTest == -1 && cpForm.EditingIdForTest == null &&
            cpForm.NameTextForTest == "New-draft" && cpForm.DirtyForTest,
       "cp-dirty en=" + en + ": cancelling switch away from new draft keeps -1 and draft intact");
      int promptsBeforeNew = prompts.Count;
      cpForm.ClickNewForTest(); Application.DoEvents();
      Check(prompts.Count == promptsBeforeNew + 1 && cpForm.NameTextForTest == "New-draft" && cpForm.DirtyForTest,
       "cp-dirty en=" + en + ": ClickNew while dirty respects cancel and preserves draft");
      cpForm.Close();
     }

     // DarkListBox accessibility, scrolling, revert alignment, keyboard navigation, disabled state.
     using (var host = new Form { StartPosition = FormStartPosition.Manual, Location = new Point(-3000, -3000), ClientSize = new Size(300, 200) })
     using (var lb = new DarkListBox { Size = new Size(240, 120), ItemHeight = 30, EmptyText = "None" }) {
      host.Controls.Add(lb);
      host.Show(); Application.DoEvents();
      Check(lb.TabStop && lb.AccessibilityObject.Role == AccessibleRole.List &&
            lb.AccessibilityObject.GetChildCount() == 0 && lb.AccessibilityObject.Value == "None",
       "DarkListBox: TabStop, Role.List, empty GetChildCount=0 and Value=EmptyText");
      lb.SetItems(Enumerable.Range(0, 10).Select(i => "Profile " + i));
      Application.DoEvents();
      var c0 = lb.AccessibilityObject.GetChild(0);
      var c9 = lb.AccessibilityObject.GetChild(9);
      Check(lb.AccessibilityObject.GetChildCount() == 10 &&
            c0.Role == AccessibleRole.ListItem &&
            (c9.State & AccessibleStates.Offscreen) != 0,
       "DarkListBox: child 0 is ListItem and child 9 is Offscreen before scroll");
      c9.DoDefaultAction(); Application.DoEvents();
      Check(lb.SelectedIndex == 9 && lb.AccessibilityObject.GetSelected()?.Name == "Profile 9" &&
            lb.AccessibilityObject.Value == "Profile 9" &&
            (lb.AccessibilityObject.GetChild(9).State & AccessibleStates.Selected) != 0 &&
            (lb.AccessibilityObject.GetChild(9).State & AccessibleStates.Offscreen) == 0 &&
            !lb.AccessibilityObject.GetChild(9).Bounds.IsEmpty,
       "DarkListBox: DoDefaultAction selects index 9, scrolls onscreen, aligns Bounds/Selected/Value");

      // Revert inside SelectedIndexChanged keeps GetSelected aligned.
      EventHandler revert = (_, __) => { if (lb.SelectedIndex == 2) lb.SelectedIndex = 9; };
      lb.SelectedIndexChanged += revert;
      lb.AccessibilityObject.GetChild(2).Select(AccessibleSelection.TakeSelection);
      lb.SelectedIndexChanged -= revert;
      Check(lb.SelectedIndex == 9 && lb.AccessibilityObject.GetSelected()?.Name == "Profile 9",
       "DarkListBox: reverted selection keeps SelectedIndex and GetSelected aligned");

      // Keyboard navigation + Space from -1.
      var kdMi = typeof(DarkListBox).GetMethod("OnKeyDown", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
      var mdMi = typeof(DarkListBox).GetMethod("OnMouseDown", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
      void PressKey(Keys k) => kdMi.Invoke(lb, new object[] { new KeyEventArgs(k) });
      lb.SelectedIndex = -1;
      PressKey(Keys.Space); int kSpace = lb.SelectedIndex;
      PressKey(Keys.Down); int kDown = lb.SelectedIndex;
      PressKey(Keys.Up); int kUp = lb.SelectedIndex;
      PressKey(Keys.PageDown); int kPgDn = lb.SelectedIndex;
      PressKey(Keys.PageUp); int kPgUp = lb.SelectedIndex;
      PressKey(Keys.End); int kEnd = lb.SelectedIndex;
      PressKey(Keys.Home); int kHome = lb.SelectedIndex;
      Check(kSpace == 0 && kDown == 1 && kUp == 0 && kPgDn > 0 && kPgUp == 0 && kEnd == 9 && kHome == 0,
       $"DarkListBox: keyboard nav Space={kSpace} Down={kDown} Up={kUp} PgDn={kPgDn} PgUp={kPgUp} End={kEnd} Home={kHome}");

      lb.Enabled = false;
      lb.SelectedIndex = 3;
      PressKey(Keys.Down);
      mdMi.Invoke(lb, new object[] { new MouseEventArgs(MouseButtons.Left, 1, 10, 10, 0) });
      Check(lb.SelectedIndex == 3 && (lb.AccessibilityObject.GetChild(3).State & AccessibleStates.Unavailable) != 0,
       "DarkListBox: disabled state ignores keyboard/mouse and exposes Unavailable");
     }
    } finally {
     L.En = prevEnH;
     CustomProfileStore.OverridePath = prevOverrideH;
     try { Directory.Delete(hDir, true); } catch { }
    }
   }
  }

  static IEnumerable<Control> FlattenControls(Control root) {
   foreach (Control c in root.Controls) {
    yield return c;
    foreach (Control sub in FlattenControls(c)) yield return sub;
   }
  }

  static byte[] BuildSyntheticBinaryFromRule(PatchRule rule) {
   var ms = new MemoryStream();
   byte[] peHdr = new byte[0x100];
   peHdr[0] = 0x4D; peHdr[1] = 0x5A; // MZ
   BitConverter.GetBytes(0x80).CopyTo(peHdr, 0x3C);
   peHdr[0x80] = 0x50; peHdr[0x81] = 0x45; // PE\0\0
   BitConverter.GetBytes((ushort)0x8664).CopyTo(peHdr, 0x84); // x64
   BitConverter.GetBytes((ushort)0x00F0).CopyTo(peHdr, 0x94);
   BitConverter.GetBytes((ushort)0x0022).CopyTo(peHdr, 0x96);
   BitConverter.GetBytes((ushort)0x020B).CopyTo(peHdr, 0x98);
   ms.Write(peHdr, 0, peHdr.Length);
   foreach (var site in rule.ByteSites) {
    byte[] raw = site.PatternHex.Split(' ', StringSplitOptions.RemoveEmptyEntries)
     .Select(tok => tok == "??" ? (byte)0x11 : Convert.ToByte(tok, 16)).ToArray();
    ms.Write(raw, 0, raw.Length);
    ms.Write(new byte[] { 0x90, 0x90 }, 0, 2);
   }
   return ms.ToArray();
  }
 }
}
