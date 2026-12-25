using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace AGDNS {
 // O7-05: bounded automatic reserve-switch policy scenarios (TESTS-only prototype, fake applier seam).
 public static partial class OfflineTests {
  [DllImport("user32.dll")] static extern int GetGuiResources(IntPtr hProcess, int uiFlags);
  // OX-02 soak: 200 show/hide cycles alternating DPI, language and badge pulses (synthetic network/state pulses),
  // with an animation cancelled by hiding on every cycle. Handles/GDI must plateau, final frame must be exact.
  static void RunSoakTests() {
   bool prevEn = L.En, prevMotion = Motion.Enabled, prevUser = Motion.UserEnabled, prevInteractive = Motion.Interactive;
   try {
    Motion.Configure(true, true);
    using var host = new Form { ClientSize = new Size(240, 240), ShowInTaskbar = false };
    using var logo = new LogoBox { Size = new Size(180, 180), Location = new Point(30, 30) };
    host.Controls.Add(logo);
    host.Show();
    Application.DoEvents();
    // warmup cycles so one-time lazy handles are inside the baseline
    for (int i = 0; i < 3; i++) { logo.Badge = i % 2 == 0 ? LogoBadge.Verified : LogoBadge.Warning; host.Hide(); Application.DoEvents(); host.Show(); Application.DoEvents(); }
    GC.Collect(); GC.WaitForPendingFinalizers();
    using var procObj = Process.GetCurrentProcess();
    IntPtr proc = procObj.Handle;
    int handles0 = procObj.HandleCount;
    int gdi0 = GetGuiResources(proc, 0);
    var sw = Stopwatch.StartNew();
    int[] dpis = { 96, 120, 144, 192 };
    for (int i = 0; i < 200; i++) {
     logo.Badge = i % 2 == 0 ? LogoBadge.Warning : LogoBadge.Verified;
     if (i % 50 == 49) UiSurfaceCheck.ChangeDpi(host, dpis[(i / 50) % dpis.Length]);
     if (i % 40 == 39) { L.En = !L.En; logo.Invalidate(); }
     host.Hide();
     Application.DoEvents(); Thread.Sleep(2);
     host.Show();
     Application.DoEvents();
    }
    logo.Hide();
    for (int i = 0; i < 40; i++) { Application.DoEvents(); Thread.Sleep(5); }
    GC.Collect(); GC.WaitForPendingFinalizers();
    int handles1 = procObj.HandleCount;
    int gdi1 = GetGuiResources(proc, 0);
    sw.Stop();
    bool canMotion = prevMotion;
    Check(logo.RingPulseValueForTest == 0f || logo.RingPulseValueForTest == 1f, "OX-02: no stale mid-animation state after 200 hide cycles (value=" + logo.RingPulseValueForTest + ")");
    Check(handles1 - handles0 <= 64 && Math.Abs(gdi1 - gdi0) <= 32, "OX-02: handles/GDI plateau after soak (handles " + handles0 + "->" + handles1 + ", gdi " + gdi0 + "->" + gdi1 + ", " + sw.ElapsedMilliseconds + " ms)");
   } finally {
    Motion.Configure(prevInteractive, prevUser);
    L.En = prevEn;
   }
  }
  static void RunAutoReservePolicyTests() {
   var t0 = new DateTime(2026, 12, 11, 0, 0, 0, DateTimeKind.Utc);
   var policy = new AutoReservePolicy();
   Check(policy.Decide("a", "b", 7, ReserveEvidence.ConfirmedProviderFailure, true, t0) == "AUTORESERVE_NOT_APPROVED", "O7-05: no pre-confirmed pair, no decision");
   policy.Approve("a", "b", 7);
   Check(policy.Decide("a", "b", 7, ReserveEvidence.SuspectTimeout, true, t0) == "AUTORESERVE_EVIDENCE", "O7-05: first timeout (suspect evidence) never auto-switches");
   Check(policy.Decide("a", "b", 7, ReserveEvidence.ForeignDrift, true, t0) == "AUTORESERVE_EVIDENCE", "O7-05: foreign drift never triggers a reserve switch");
   Check(policy.Decide("a", "b", 7, ReserveEvidence.ConfirmedProviderFailure, false, t0) == "AUTORESERVE_RESOLVER_UNKNOWN", "O7-05: unknown resolver blocks the decision");
   Check(policy.Decide("a", "c", 7, ReserveEvidence.ConfirmedProviderFailure, true, t0) == "AUTORESERVE_OUT_OF_SCOPE", "O7-05: candidate outside the pre-confirmed pair is blocked");
   Check(policy.Decide("a", "b", 8, ReserveEvidence.ConfirmedProviderFailure, true, t0) == "AUTORESERVE_CONTEXT_CHANGED", "O7-05: network/context change voids the approved pair");
   Check(policy.Decide("a", "b", 7, ReserveEvidence.ConfirmedProviderFailure, true, t0) == null && policy.Decisions == 1, "O7-05: confirmed failure inside approved scope decides once");
   Check(policy.Decide("a", "b", 7, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(5)) == "AUTORESERVE_COOLDOWN", "O7-05: cooldown suppresses churn");
   Check(policy.Decide("a", "b", 7, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(11)) == null, "O7-05: decision allowed again after cooldown");
   Check(policy.Decide("a", "b", 7, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(22)) == null && policy.Decisions == 3, "O7-05: third decision reaches the cap exactly");
   Check(policy.Decide("a", "b", 7, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(33)) == "AUTORESERVE_CAP", "O7-05: decision cap blocks further automatic switches");
   // G07: rolling 60-minute window releases earliest slot after 60m elapsed (59m still capped, 61m allowed).
   Check(policy.Decide("a", "b", 7, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(59)) == "AUTORESERVE_CAP", "G07: rolling 60m window stays capped at 59m");
   Check(policy.Decide("a", "b", 7, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(61)) == null, "G07: rolling 60m window allows next decision at 61m after earliest expired");
   policy.Stop();
   Check(policy.Decide("a", "b", 7, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(75)) == "AUTORESERVE_STOPPED", "O7-05: manual stop blocks every further decision");
   string[] expectedHistory = { "AUTORESERVE_NOT_APPROVED", "AUTORESERVE_EVIDENCE", "AUTORESERVE_EVIDENCE", "AUTORESERVE_RESOLVER_UNKNOWN", "AUTORESERVE_OUT_OF_SCOPE", "AUTORESERVE_CONTEXT_CHANGED", "AUTORESERVE_DECISION", "AUTORESERVE_COOLDOWN", "AUTORESERVE_DECISION", "AUTORESERVE_DECISION", "AUTORESERVE_CAP", "AUTORESERVE_CAP", "AUTORESERVE_DECISION", "STOP", "AUTORESERVE_STOPPED" };
   bool historyOk = policy.History.Count == expectedHistory.Length;
   for (int i = 0; historyOk && i < expectedHistory.Length; i++) historyOk = policy.History[i] == expectedHistory[i];
   Check(historyOk, "O7-05: exact decision history sequence (" + string.Join(",", policy.History) + ")");
  }

  // AGDNS 1.2.5 T1-T3: Local features live inside Settings; beta features stay off by default,
  // AutoReserve is gated behind the Beta switches, and settings import/export never carries beta gates.
  static void RunBeta125Tests() {
   var defaults = new AppSettings();
   Check(!defaults.BetaFeaturesEnabled && !defaults.BetaAutoReserve && !defaults.BetaHideExperimentalProfiles,
    "1.2.5 beta: feature flags are off by default");
   var betaOn = new AppSettings { BetaFeaturesEnabled = true, BetaAutoReserve = true, BetaHideExperimentalProfiles = true };
   string exported = ConfigFile.Export(betaOn);
   Check(!exported.Contains("BetaFeaturesEnabled") && !exported.Contains("BetaAutoReserve") && !exported.Contains("BetaHideExperimentalProfiles"),
    "1.2.5 beta: feature flags never leave the machine via config export");
   var imported = ConfigFile.Import("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"BetaFeaturesEnabled\":true,\"BetaAutoReserve\":true,\"BetaHideExperimentalProfiles\":true}}", betaOn);
   Check(imported.Ok && !imported.Applied.BetaFeaturesEnabled && !imported.Applied.BetaAutoReserve && !imported.Applied.BetaHideExperimentalProfiles,
    "1.2.5 beta: config import cannot enable beta features (local machine only)");
   Check(!BetaAutoReserveRuntime.Enabled(null) && !BetaAutoReserveRuntime.Enabled(new AppSettings { BetaFeaturesEnabled = true }) &&
    !BetaAutoReserveRuntime.Enabled(new AppSettings { BetaAutoReserve = true }) &&
    BetaAutoReserveRuntime.Enabled(new AppSettings { BetaFeaturesEnabled = true, BetaAutoReserve = true }),
    "1.2.5 beta: AutoReserve requires both the Beta master switch and its own toggle");
   var rt = new BetaAutoReserveRuntime();
   var t0 = new DateTime(2026, 12, 18, 0, 0, 0, DateTimeKind.Utc);
   rt.BeginAttempt("a", "b", 7);
   Check(rt.Decide("a", "b", 7, 7, t0, true) == null, "1.2.5 beta: AutoReserve allows one confirmed in-scope switch");
   Check(rt.Decide("a", "b", 7, 7, t0.AddMinutes(5), true) == "AUTORESERVE_COOLDOWN" &&
    rt.Decide("a", "b", 7, 8, t0.AddMinutes(11), true) == "AUTORESERVE_CONTEXT_CHANGED",
    "1.2.5 beta: AutoReserve keeps cooldown and context-revision fences");
   bool en0 = L.En;
   try {
    L.En = false;
    using (var form = new MainForm(true)) {
     form.Show(); Application.DoEvents();
     form.OpenBetaForTest();
     Check(form.TabCount == 5 && form.SelectedTabIndex == 3 && form.BetaControlsInSettingsForTest && form.BetaVisibleForTest,
      "1.2.5 beta: local toggles open inside Settings with five tabs");
     Check(form.KeyForTest(Keys.Escape) && !form.BetaVisibleForTest && form.SelectedTabIndex == 3, "Escape returns to Settings");
     form.OpenBetaForTest();
     Check(!form.BetaFeaturesToggleForTest.Checked && !form.BetaAutoReserveToggleForTest.Enabled && !form.BetaHideExperimentalToggleForTest.Enabled &&
      !form.BetaAutoReserveToggleForTest.Checked && !form.BetaHideExperimentalToggleForTest.Checked,
      "1.2.5 beta: Beta toggles start off/disabled");
     int allProfiles = form.ProfileLabels.Length;
     Check(form.BetaAutoReserveProbeForTest("a", "b", 7, 7, t0, true) == "BETA_OFF",
      "1.2.5 beta: AutoReserve is inactive while beta features are off");
     form.BetaFeaturesToggleForTest.Checked = true; Application.DoEvents();
     Check(form.BetaAutoReserveToggleForTest.Enabled && form.BetaHideExperimentalToggleForTest.Enabled,
      "1.2.5 beta: enabling beta features unlocks the child toggles");
     Check(form.BetaAutoReserveProbeForTest("a", "b", 7, 7, t0, true) == "AUTORESERVE_NOT_APPROVED" ||
           form.BetaAutoReserveProbeForTest("a", "b", 7, 7, t0, true) == "BETA_OFF",
      "1.2.5 beta: AutoReserve still needs its own toggle");
     form.BetaAutoReserveToggleForTest.Checked = true; Application.DoEvents();
     string gate = form.BetaAutoReserveProbeForTest("a", "b", 7, 8, t0, true);
     Check(gate == "AUTORESERVE_CONTEXT_CHANGED", "1.2.5 beta: AutoReserve on reaches the live policy gate (" + gate + ")");
     form.BetaHideExperimentalToggleForTest.Checked = true; Application.DoEvents();
     Check(form.ProfileLabels.Length < allProfiles && form.ProfileLabels.All(l => !l.Contains("dns.zapret.moe")),
      "1.2.5 beta: hiding experimental profiles removes them from the profile selector without touching the catalog");
     form.BetaHideExperimentalToggleForTest.Checked = false; Application.DoEvents();
     Check(form.ProfileLabels.Length == allProfiles && form.ProfileLabels.Any(l => l.Contains("dns.zapret.moe")),
      "1.2.5 beta: showing experimental profiles restores the selector list");
     var layoutBad = new List<string>();
     foreach (bool en in new[] { false, true }) {
      form.ApplyLanguage(en);
      foreach (int dpi in new[] { 96, 120, 144, 192 }) {
       UiSurfaceCheck.ChangeDpi(form, dpi);
       foreach (var p in form.BetaLayoutProblemsForTest()) layoutBad.Add((en ? "en " : "ru ") + dpi + ": " + p);
      }
     }
     UiSurfaceCheck.ChangeDpi(form, 96);
     Check(layoutBad.Count == 0, "1.2.5 beta: Beta settings layout fits 96-192 DPI in RU/EN" + (layoutBad.Count == 0 ? "" : " — " + string.Join("; ", layoutBad.Take(6))));
     form.Close();
    }
   } finally { L.En = en0; }
  }

  // R4 F13 (G07): HTTP refusals (429, /sorry, 403/5xx), Light checks, and incomplete probe results
  // must be separated BEFORE confirmation counting and BEFORE every automatic path (AutoReserve AND AutoRepair).
  internal static List<string> CollectF13Failures() {
   var fails = new List<string>();
   void Assert(bool cond, string name, string detail = "") {
    Console.WriteLine((cond ? "F13_PASS: " : "F13_FAIL: ") + name + (string.IsNullOrEmpty(detail) ? "" : " (" + detail + ")"));
    if (!cond) fails.Add(name + (string.IsNullOrEmpty(detail) ? "" : ": " + detail));
   }
   const string activeJournal = "{\"Schema\":1,\"Phase\":\"Active\",\"Servers\":[\"212.109.195.91\"],\"Template\":\"https://x.example.test/dns-query\",\"Targets\":[\"a.example.test\"]}";
   ProviderProbe MakeProv(string[] validated, string tlsDetail = null, bool incomplete = false, string answerIp = "203.0.113.10") {
    var pp = new ProviderProbe { Validated = validated ?? Array.Empty<string>(), Incomplete = incomplete };
    pp.Answers["a.example.test"] = new[] { answerIp };
    if (tlsDetail != null) pp.TransportDetails["a.example.test"] = tlsDetail;
    return pp;
   }
   HealthOptions MakeOpt() => new HealthOptions { Targets = new[] { "a.example.test" } };
   (MainForm Form, string MatchStatus, Func<int> Mutates, Action<int> ResetMutates) OpenActiveForm(bool betaAutoReserve) {
    var form = new MainForm(true);
    form.Show(); Application.DoEvents();
    var curTpl = ProfileCatalog.BuiltIn.Profiles.First(p => p.Id == form.CurrentProfileId).Template;
    string matchStatus = System.Text.Json.JsonSerializer.Serialize(new {
     State = "DNS active", Active = true, JournalPhase = "Active",
     Servers = new[] { "212.109.195.91" }, Template = curTpl, Targets = Program.Targets
    });
    int mutates = 0;
    form.MutateHook = (a, rep) => { mutates++; return System.Threading.Tasks.Task.CompletedTask; };
    form.CanRepairSilently = () => true;
    form.JournalReader = () => activeJournal;
    form.PresentForTest(matchStatus);
    form.SetFailoverForTest(false);
    if (betaAutoReserve) {
     form.OpenBetaForTest();
     form.BetaFeaturesToggleForTest.Checked = true; Application.DoEvents();
     form.BetaAutoReserveToggleForTest.Checked = true; Application.DoEvents();
     form.SelectTab(0); Application.DoEvents();
    }
    return (form, matchStatus, () => mutates, v => mutates = v);
   }
   FakeProbe MakeMonitorProbe(string statusJson, string sysIp = "203.0.113.10") {
    var fp = new FakeProbe {
     JournalText = activeJournal,
     StatusFn = () => (0, statusJson)
    };
    fp.Sys["a.example.test"] = new[] { sysIp };
    return fp;
   }
   void RunSeries(string name, (HealthTrigger Trigger, ProviderProbe Prov)[] steps, bool betaAutoReserve, Action<HealthReport[], Func<int>, MainForm> verify) {
    var (form, statusJson, mutates, _) = OpenActiveForm(betaAutoReserve);
    try {
     var fp = MakeMonitorProbe(statusJson);
     var mon = new HealthMonitor(fp, MakeOpt());
     var reps = new HealthReport[steps.Length];
     for (int i = 0; i < steps.Length; i++) {
      fp.Prov = steps[i].Prov;
      reps[i] = Sync(() => mon.CheckAsync(steps[i].Trigger, CancellationToken.None));
      form.ApplyHealth(reps[i]);
      Application.DoEvents();
     }
     verify(reps, mutates, form);
    } finally { form.Close(); form.Dispose(); }
   }

   // 1. 429 x 2 (validated IP present, HTTP 429 in TransportDetails)
   RunSeries("429x2_validated", new[] {
    (HealthTrigger.Periodic, MakeProv(new[] { "212.109.195.91" }, "TLS_OK_HTTP_429_RATELIMIT")),
    (HealthTrigger.Periodic, MakeProv(new[] { "212.109.195.91" }, "TLS_OK_HTTP_429_RATELIMIT"))
   }, betaAutoReserve: true, (reps, mut, form) => {
    var r2 = reps[1];
    Assert(mut() == 0 && !r2.CanFix && !form.CanOfferFor(r2), "429x2_validated_no_auto_mutate",
     $"kind={r2.Kind} code={r2.Code} canFix={r2.CanFix} canOffer={form.CanOfferFor(r2)} mutates={mut()} detail={r2.Detail}");
   });

   // 2. 429 x 2 (empty validated array, HTTP 429 in TransportDetails)
   // Keep betaAutoReserve=false so unpatched Health.cs:379 cannot fall into LiveTransport via AutoReserveAsync.
   RunSeries("429x2_empty_validated", new[] {
    (HealthTrigger.Periodic, MakeProv(Array.Empty<string>(), "TLS_OK_HTTP_429_RATELIMIT")),
    (HealthTrigger.Periodic, MakeProv(Array.Empty<string>(), "TLS_OK_HTTP_429_RATELIMIT"))
   }, betaAutoReserve: false, (reps, mut, form) => {
    var r2 = reps[1];
    Assert(mut() == 0 && !r2.CanFix && !form.CanOfferFor(r2), "429x2_empty_validated_no_auto_mutate",
     $"kind={r2.Kind} code={r2.Code} canFix={r2.CanFix} canOffer={form.CanOfferFor(r2)} mutates={mut()} detail={r2.Detail}");
   });

   // 3. Light x 2 (no HTTP refusal, repeated light check failure -> zero automatic mutations, manual still works)
   RunSeries("Lightx2_empty", new[] {
    (HealthTrigger.Light, MakeProv(Array.Empty<string>())),
    (HealthTrigger.Light, MakeProv(Array.Empty<string>()))
   }, betaAutoReserve: true, (reps, mut, form) => {
    var r2 = reps[1];
    int autoMut = mut();
    Assert(autoMut == 0 && !form.CanOfferFor(r2), "Lightx2_no_auto_mutate",
     $"kind={r2.Kind} code={r2.Code} light={r2.Light} canFix={r2.CanFix} canOffer={form.CanOfferFor(r2)} mutates={autoMut}");
    form.MutationEntryForTest("enable", true).GetAwaiter().GetResult();
    Assert(mut() == 1, "Lightx2_manual_action_preserved", $"mutatesAfterManual={mut()}");
   });

   // 4. /sorry sequences (302 antibot x 2, raw /sorry URL x 2, 429 -> /sorry)
   RunSeries("Sorryx2_302", new[] {
    (HealthTrigger.Periodic, MakeProv(new[] { "212.109.195.91" }, "TLS_OK_HTTP_302_ANTIBOT")),
    (HealthTrigger.Periodic, MakeProv(new[] { "212.109.195.91" }, "TLS_OK_HTTP_302_ANTIBOT"))
   }, betaAutoReserve: true, (reps, mut, form) => {
    var r2 = reps[1];
    Assert(mut() == 0 && !r2.CanFix && !form.CanOfferFor(r2), "Sorryx2_no_auto_mutate",
     $"kind={r2.Kind} code={r2.Code} canFix={r2.CanFix} canOffer={form.CanOfferFor(r2)} mutates={mut()} detail={r2.Detail}");
   });
   RunSeries("Sorryx2_raw_url", new[] {
    (HealthTrigger.Periodic, MakeProv(new[] { "212.109.195.91" }, "https://www.google.com/sorry/index")),
    (HealthTrigger.Periodic, MakeProv(new[] { "212.109.195.91" }, "https://www.google.com/sorry/index"))
   }, betaAutoReserve: true, (reps, mut, form) => {
    var r2 = reps[1];
    Assert(mut() == 0 && !r2.CanFix && !form.CanOfferFor(r2), "Sorryx2_raw_url_no_auto_mutate",
     $"kind={r2.Kind} code={r2.Code} canFix={r2.CanFix} canOffer={form.CanOfferFor(r2)} mutates={mut()} detail={r2.Detail}");
   });
   RunSeries("Http429_then_Sorry", new[] {
    (HealthTrigger.Periodic, MakeProv(new[] { "212.109.195.91" }, "TLS_OK_HTTP_429_RATELIMIT")),
    (HealthTrigger.Periodic, MakeProv(new[] { "212.109.195.91" }, "TLS_OK_HTTP_302_ANTIBOT"))
   }, betaAutoReserve: true, (reps, mut, form) => {
    var r2 = reps[1];
    Assert(mut() == 0 && !r2.CanFix && !form.CanOfferFor(r2), "Http429_then_Sorry_no_auto_mutate",
     $"kind={r2.Kind} code={r2.Code} canFix={r2.CanFix} canOffer={form.CanOfferFor(r2)} mutates={mut()} detail={r2.Detail}");
   });

   // 5. HTTP refusal -> single network failure (must NOT share softCode/ProviderDown confirmation!)
   RunSeries("Http429_then_SingleNetFail", new[] {
    (HealthTrigger.Periodic, MakeProv(new[] { "212.109.195.91" }, "TLS_OK_HTTP_429_RATELIMIT")),
    (HealthTrigger.Periodic, MakeProv(Array.Empty<string>()))
   }, betaAutoReserve: false, (reps, mut, form) => {
    var r2 = reps[1];
    Assert(mut() == 0 && r2.Kind != HealthKind.Drift && !r2.CanFix && !form.CanOfferFor(r2), "Http429_then_SingleNetFail_no_auto_mutate",
     $"kind={r2.Kind} code={r2.Code} canFix={r2.CanFix} canOffer={form.CanOfferFor(r2)} mutates={mut()} detail={r2.Detail}");
   });
   RunSeries("Sorry_then_SingleNetFail", new[] {
    (HealthTrigger.Periodic, MakeProv(new[] { "212.109.195.91" }, "TLS_OK_HTTP_302_ANTIBOT")),
    (HealthTrigger.Periodic, MakeProv(Array.Empty<string>()))
   }, betaAutoReserve: false, (reps, mut, form) => {
    var r2 = reps[1];
    Assert(mut() == 0 && r2.Kind != HealthKind.Drift && !r2.CanFix && !form.CanOfferFor(r2), "Sorry_then_SingleNetFail_no_auto_mutate",
     $"kind={r2.Kind} code={r2.Code} canFix={r2.CanFix} canOffer={form.CanOfferFor(r2)} mutates={mut()} detail={r2.Detail}");
   });
   RunSeries("SingleNetFail_then_Http429", new[] {
    (HealthTrigger.Periodic, MakeProv(Array.Empty<string>())),
    (HealthTrigger.Periodic, MakeProv(new[] { "212.109.195.91" }, "TLS_OK_HTTP_429_RATELIMIT"))
   }, betaAutoReserve: false, (reps, mut, form) => {
    var r2 = reps[1];
    Assert(mut() == 0 && !r2.CanFix && !form.CanOfferFor(r2), "SingleNetFail_then_Http429_no_auto_mutate",
     $"kind={r2.Kind} code={r2.Code} canFix={r2.CanFix} canOffer={form.CanOfferFor(r2)} mutates={mut()} detail={r2.Detail}");
   });

   // 6. Fresh-reprobe HTTP refusal (Health.cs:410 path) -> single network failure
   {
    var (form, statusJson, mutates, _) = OpenActiveForm(false);
    try {
     var fp = MakeMonitorProbe(statusJson, sysIp: "193.233.112.99");
     foreach (string h in Program.Hosts) fp.Sys[h] = new[] { "193.233.112.99" };
     var statusTargets = new[] { "a.example.test" };
     var singleTargetStatus = System.Text.Json.JsonSerializer.Serialize(new {
      State = "DNS active", Active = true, JournalPhase = "Active",
      Servers = new[] { "212.109.195.91" }, Template = "https://x.example.test/dns-query", Targets = statusTargets
     });
     fp.StatusFn = () => (0, singleTargetStatus);
     int provCall = 0;
     var switching = new FreshRefusalProbe(fp, () => {
      provCall++;
      return provCall == 1
       ? MakeProv(new[] { "212.109.195.91" }, "TLS_OK_HTTP_200", answerIp: "203.0.113.10")
       : provCall == 2
        ? MakeProv(new[] { "212.109.195.91" }, "TLS_OK_HTTP_429_RATELIMIT", answerIp: "203.0.113.10")
        : MakeProv(Array.Empty<string>());
     });
     var monFresh = new HealthMonitor(switching, MakeOpt());
     var r1 = Sync(() => monFresh.CheckAsync(HealthTrigger.Periodic, CancellationToken.None));
     form.ApplyHealth(r1); Application.DoEvents();
     var r2 = Sync(() => monFresh.CheckAsync(HealthTrigger.Periodic, CancellationToken.None));
     form.ApplyHealth(r2); Application.DoEvents();
     Assert(provCall == 3 && mutates() == 0 && r2.Kind != HealthKind.Drift && !r2.CanFix && !form.CanOfferFor(r2), "FreshPp429_then_SingleNetFail_no_auto_mutate",
      $"provCalls={provCall} r1=({r1.Kind},{r1.Code},{r1.Detail}) r2=({r2.Kind},{r2.Code},canFix={r2.CanFix},{r2.Detail}) mutates={mutates()}");
    } finally { form.Close(); form.Dispose(); }
   }

   // 7. Incomplete results (both Periodic and Light)
   RunSeries("Incomplete_Periodic_x2", new[] {
    (HealthTrigger.Periodic, MakeProv(Array.Empty<string>(), incomplete: true)),
    (HealthTrigger.Periodic, MakeProv(Array.Empty<string>(), incomplete: true))
   }, betaAutoReserve: true, (reps, mut, form) => {
    Assert(mut() == 0 && reps[0].Kind == HealthKind.Unknown && reps[1].Kind == HealthKind.Unknown && !reps[1].CanFix,
     "Incomplete_Periodic_no_auto_mutate", $"r1={reps[0].Kind} r2={reps[1].Kind} mutates={mut()}");
   });
   RunSeries("Incomplete_Light_x2", new[] {
    (HealthTrigger.Light, MakeProv(Array.Empty<string>(), incomplete: true)),
    (HealthTrigger.Light, MakeProv(Array.Empty<string>(), incomplete: true))
   }, betaAutoReserve: true, (reps, mut, form) => {
    Assert(mut() == 0 && reps[0].Kind == HealthKind.Unknown && reps[1].Kind == HealthKind.Unknown && !reps[1].CanFix,
     "Incomplete_Light_no_auto_mutate", $"r1={reps[0].Kind} r2={reps[1].Kind} mutates={mut()}");
   });

   // 8. Direct ApplyHealth + AutoRepairAsync guards against unsafe Drift reports
   (string Label, HealthReport Report)[] blockedReports = {
    ("Direct_HttpRefusalPrefix", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Detail = "HTTP_REFUSAL: Google /sorry or HTTP 429", Utc = DateTime.UtcNow }),
    ("Direct_FreshPpDetail", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Detail = "Google /sorry or HTTP 429", Utc = DateTime.UtcNow }),
    ("Direct_Tls429", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Detail = "TLS_OK_HTTP_429_RATELIMIT", Utc = DateTime.UtcNow }),
    ("Direct_Tls302Antibot", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Detail = "TLS_OK_HTTP_302_ANTIBOT", Utc = DateTime.UtcNow }),
    ("Direct_Tls403", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Detail = "TLS_OK_HTTP_403", Utc = DateTime.UtcNow }),
    ("Direct_Light", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Light = true, Detail = "no active address passed DoH + TLS (light check)", Utc = DateTime.UtcNow }),
    ("Direct_Incomplete", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Detail = "NETWORK_ADMISSION_TIMEOUT", Utc = DateTime.UtcNow }),
   };
   foreach (var (label, rep) in blockedReports) {
    var (form, _, mutates, _) = OpenActiveForm(betaAutoReserve: false);
    try {
     form.ApplyHealth(rep);
     Application.DoEvents();
     bool autoRepairRet = form.AutoRepairAsync(rep).GetAwaiter().GetResult();
     Application.DoEvents();
     Assert(mutates() == 0 && !autoRepairRet && !form.CanOfferFor(rep), label + "_blocked",
      $"autoRepairRet={autoRepairRet} canOffer={form.CanOfferFor(rep)} mutates={mutates()}");
    } finally { form.Close(); form.Dispose(); }
   }

   // 8b. AMBER R4: freshness gate on every automatic entry (ApplyHealth -> AutoRepairAsync -> MutateHook).
   // CanRepairSilently=true and AutoFailover/AutoReserve off, independent form per case, so only the checked condition can block.
   (string Label, HealthReport Report)[] staleReports = {
    ("Fresh_NoTime", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true }),
    ("Fresh_Older", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Utc = DateTime.UtcNow - Doctor.Freshness - TimeSpan.FromSeconds(1) }),
    ("Fresh_Exactly", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Utc = DateTime.UtcNow - Doctor.Freshness }),
    ("Fresh_Future", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Utc = DateTime.UtcNow.AddMinutes(5) }),
    ("Fresh_Light", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Light = true, Utc = DateTime.UtcNow }),
    ("Fresh_Incomplete", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Detail = "NETWORK_ADMISSION_TIMEOUT", Utc = DateTime.UtcNow }),
    ("Fresh_Http429", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Detail = "TLS_OK_HTTP_429_RATELIMIT", Utc = DateTime.UtcNow }),
    ("Fresh_Sorry", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Detail = "https://www.google.com/sorry/index", Utc = DateTime.UtcNow }),
    ("Fresh_CannotFix", new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = false, Utc = DateTime.UtcNow }),
   };
   foreach (var (label, rep) in staleReports) {
    var (form, _, mutates, _) = OpenActiveForm(betaAutoReserve: false);
    try {
     form.ApplyHealth(rep); Application.DoEvents();
     bool ret = form.AutoRepairAsync(rep).GetAwaiter().GetResult(); Application.DoEvents();
     Assert(mutates() == 0 && !ret && !form.CanOfferFor(rep), label + "_blocked",
      $"autoRepairRet={ret} canOffer={form.CanOfferFor(rep)} mutates={mutates()} allowsAuto={MainForm.AllowsAutomaticAction(rep)}");
    } finally { form.Close(); form.Dispose(); }
   }
   // Fresh confirmed Drift reaches MutateHook exactly once via ApplyHealth; second within 5 min is interval-blocked.
   {
    var (form, _, mutates, _) = OpenActiveForm(betaAutoReserve: false);
    try {
     var rep = new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Utc = DateTime.UtcNow };
     form.ApplyHealth(rep); Application.DoEvents();
     Assert(MainForm.AllowsAutomaticAction(rep) && mutates() == 1, "Fresh_Confirmed_once_via_ApplyHealth", $"mutates={mutates()}");
     var rep2 = new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Utc = DateTime.UtcNow };
     form.ApplyHealth(rep2); Application.DoEvents();
     Assert(mutates() == 1, "Fresh_Second_within_5min_blocked", $"mutates={mutates()}");
    } finally { form.Close(); form.Dispose(); }
   }

   // 9. Positive control: confirmed genuine ProviderDown still allows offer + AutoRepair when permitted, and manual action works.
   RunSeries("Positive_GenuineProviderDown_x2", new[] {
    (HealthTrigger.Periodic, MakeProv(Array.Empty<string>())),
    (HealthTrigger.Periodic, MakeProv(Array.Empty<string>()))
   }, betaAutoReserve: false, (reps, mut, form) => {
    var r2 = reps[1];
    Assert(r2.Kind == HealthKind.Drift && r2.Code == HealthMonitor.ProviderDown && r2.CanFix && !r2.Light && form.CanOfferFor(r2) && mut() == 1,
     "Positive_GenuineProviderDown_allowed",
     $"kind={r2.Kind} code={r2.Code} canFix={r2.CanFix} light={r2.Light} canOffer={form.CanOfferFor(r2)} mutates={mut()}");
   });

   // 10. Manual repair remains available after HTTP 429 refusal.
   {
    var (form, statusJson, mutates, _) = OpenActiveForm(false);
    try {
     var fp = MakeMonitorProbe(statusJson);
     var mon = new HealthMonitor(fp, MakeOpt());
     fp.Prov = MakeProv(new[] { "212.109.195.91" }, "TLS_OK_HTTP_429_RATELIMIT");
     form.ApplyHealth(Sync(() => mon.CheckAsync(HealthTrigger.Periodic, CancellationToken.None))); Application.DoEvents();
     form.ApplyHealth(Sync(() => mon.CheckAsync(HealthTrigger.Periodic, CancellationToken.None))); Application.DoEvents();
     int autoMut = mutates();
     form.MutationEntryForTest("enable", true).GetAwaiter().GetResult();
     Assert(autoMut == 0 && mutates() == 1, "Manual_repair_after_429_works", $"autoMut={autoMut} afterManual={mutates()}");
    } finally { form.Close(); form.Dispose(); }
   }

   // 11. Benchmark measurement never mutates system state.
   {
    var (form, _, mutates, _) = OpenActiveForm(true);
    try {
     var transport = new RotatingFailoverTransport();
     var specs = new[] {
      new ProfileSpec { Id = "pooled", Template = "https://pooled.test/dns-query", Servers = new[] { "1.1.1.1" } },
      new ProfileSpec { Id = "primary", Template = "https://primary.test/dns-query", Servers = new[] { "1.1.1.1" } },
      new ProfileSpec { Id = "incomplete", Template = "https://incomplete.test/dns-query", Servers = new[] { "1.1.1.1" } },
      new ProfileSpec { Id = "reserve", Reserve = true, Template = "https://reserve.test/dns-query", Servers = new[] { "1.1.1.1" } },
     };
     var run = Sync(() => Benchmark.RunAsync(specs, new BenchOptions { Attempts = 1, AttemptGapMs = 0 }, transport, null, CancellationToken.None, true));
     Application.DoEvents();
     Assert(run != null && run.Results.Length == 4 && mutates() == 0, "Benchmark_does_not_mutate",
      $"results={run?.Results.Length} mutates={mutates()}");
    } finally { form.Close(); form.Dispose(); }
   }

   return fails;
  }

  sealed class FreshRefusalProbe : IHealthProbe {
   readonly FakeProbe inner; readonly Func<ProviderProbe> next;
   public FreshRefusalProbe(FakeProbe inner, Func<ProviderProbe> next) { this.inner = inner; this.next = next; }
   public string Journal() => inner.Journal();
   public System.Threading.Tasks.Task<(int Code, string Output)> Status(TimeSpan d, CancellationToken ct) => inner.Status(d, ct);
   public System.Threading.Tasks.Task<ProviderProbe> Provider(string[] s, string t, CancellationToken ct) => System.Threading.Tasks.Task.FromResult(next());
   public System.Threading.Tasks.Task<string[]> SystemAnswers(string h, CancellationToken ct) => inner.SystemAnswers(h, ct);
  }

  static void RunF13AutoSafetyTests() {
   var fails = CollectF13Failures();
   Check(fails.Count == 0, "R4 F13 (G07) auto-safety checks (" + fails.Count + " failed): " + string.Join(" | ", fails));
  }

  // R4 F14 (G07): AutoReservePolicy boundaries, persistence across restarts, clock rollback safety,
  // corrupt/unavailable storage fail-closed behavior, stale/context/disconnect fences, and distinct stages.
  internal static List<string> CollectF14Failures() {
   var fails = new List<string>();
   void Assert(bool cond, string name, string detail = "") {
    Console.WriteLine((cond ? "F14_PASS: " : "F14_FAIL: ") + name + (string.IsNullOrEmpty(detail) ? "" : " (" + detail + ")"));
    if (!cond) fails.Add(name + (string.IsNullOrEmpty(detail) ? "" : ": " + detail));
   }
   var t0 = new DateTime(2026, 12, 22, 12, 0, 0, DateTimeKind.Utc);

   // 1. Exact boundaries: 0 / 9 / 10 / 20 / 30 / 59 / 60 and separate 0 / 10 / 20 / 30 / 59 / 61
   {
    var p = new AutoReservePolicy();
    p.Approve("a", "b", 1);
    Assert(p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0) == null && p.Decisions == 1, "boundary_0_allowed");
    Assert(p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(9)) == "AUTORESERVE_COOLDOWN" && p.Decisions == 1, "boundary_9_cooldown");
    Assert(p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(10)) == null && p.Decisions == 2, "boundary_10_allowed");
    Assert(p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(19)) == "AUTORESERVE_COOLDOWN" && p.Decisions == 2, "boundary_19_cooldown");
    Assert(p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(20)) == null && p.Decisions == 3, "boundary_20_allowed");
    Assert(p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(30)) == "AUTORESERVE_CAP" && p.Decisions == 3, "boundary_30_capped");
    Assert(p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(59)) == "AUTORESERVE_CAP" && p.Decisions == 3, "boundary_59_capped");
    Assert(p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(60)) == null && p.Decisions == 3, "boundary_60_allowed");
    Assert(p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(61)) == "AUTORESERVE_CAP" && p.Decisions == 3, "boundary_61_after_60_capped");
   }
   {
    var p = new AutoReservePolicy();
    p.Approve("a", "b", 1);
    p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0);
    p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(10));
    p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(20));
    Assert(p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(30)) == "AUTORESERVE_CAP", "series61_30_capped");
    Assert(p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(59)) == "AUTORESERVE_CAP", "series61_59_capped");
    Assert(p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(61)) == null, "series61_61_allowed");
   }

   // 2. Clock rollback backwards: future timestamps MUST NOT be pruned (no 4th decision inside real 60m window!)
   {
    var p = new AutoReservePolicy();
    p.Approve("a", "b", 1);
    p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0);
    p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(10));
    p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(20));
    var rBack15 = p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(15));
    Assert(rBack15 != null && p.Decisions == 3, "clock_rollback_t15_keeps_all_3", $"code={rBack15} decisions={p.Decisions}");
    var rBackNeg5 = p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(-5));
    Assert(rBackNeg5 != null && p.Decisions == 3, "clock_rollback_t_minus5_keeps_all_3", $"code={rBackNeg5} decisions={p.Decisions}");
    var rFwd35 = p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(35));
    Assert(rFwd35 == "AUTORESERVE_CAP" && p.Decisions == 3, "clock_rollback_then_t35_still_capped", $"code={rFwd35} decisions={p.Decisions}");
    var exported = p.ExportTimestamps(t0.AddMinutes(10));
    Assert(exported.Count == 3, "export_under_rollback_keeps_future_timestamps", $"exported={exported.Count}");
   }
   {
    var p = new AutoReservePolicy();
    p.Approve("a", "b", 1);
    p.ImportTimestamps(new[] { t0.AddMinutes(5), t0.AddMinutes(15), t0.AddMinutes(25) }, t0.AddMinutes(10));
    var afterImport = p.Decide("a", "b", 1, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(16));
    Assert(p.Decisions == 3 && afterImport != null, "import_keeps_future_timestamps", $"decisions={p.Decisions} code={afterImport}");
   }

   // 3. Export -> Import roundtrip (0/10/20 -> new instance -> 30/59 refused, 61 allowed)
   {
    var rt1 = new BetaAutoReserveRuntime();
    rt1.BeginAttempt("a", "b", 1);
    rt1.Decide("a", "b", 1, 1, t0, true);
    rt1.Decide("a", "b", 1, 1, t0.AddMinutes(10), true);
    rt1.Decide("a", "b", 1, 1, t0.AddMinutes(20), true);
    var saved = rt1.ExportTimestamps(t0.AddMinutes(25));
    var rt2 = new BetaAutoReserveRuntime();
    rt2.ImportTimestamps(saved, t0.AddMinutes(30));
    rt2.BeginAttempt("a", "b", 1);
    Assert(rt2.Decide("a", "b", 1, 1, t0.AddMinutes(30), true) == "AUTORESERVE_CAP" &&
           rt2.Decide("a", "b", 1, 1, t0.AddMinutes(59), true) == "AUTORESERVE_CAP" &&
           rt2.Decide("a", "b", 1, 1, t0.AddMinutes(61), true) == null,
     "runtime_export_import_roundtrip_0_10_20_30_59_61");
   }

   // 4. Restart / new MainForm instance persistence via isolated store: 0/10/20 on f1 -> restart f2 -> 30/59 refused, 61 allowed
   string f14TempRoot = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "agdns-f14-" + Guid.NewGuid().ToString("N"));
   System.IO.Directory.CreateDirectory(f14TempRoot);
   try {
    // 4a. Confirm synthetic MainForm(true) without ConfigureAutoReserveStore does NOT create/touch default %LOCALAPPDATA% store.
    string defaultStore = AutoReserveStateStore.DefaultPath;
    bool defExistedBefore = System.IO.File.Exists(defaultStore);
    DateTime defWriteBefore = defExistedBefore ? System.IO.File.GetLastWriteTimeUtc(defaultStore) : DateTime.MinValue;
    using (var fIso = new MainForm(true)) {
     fIso.OpenBetaForTest();
     fIso.BetaFeaturesToggleForTest.Checked = true; Application.DoEvents();
     fIso.BetaAutoReserveToggleForTest.Checked = true; Application.DoEvents();
     fIso.BetaAutoReserveProbeForTest("a", "b", 7, 7, t0, true);
    }
    bool defExistedAfter = System.IO.File.Exists(defaultStore);
    DateTime defWriteAfter = defExistedAfter ? System.IO.File.GetLastWriteTimeUtc(defaultStore) : DateTime.MinValue;
    Assert(defExistedBefore == defExistedAfter && defWriteBefore == defWriteAfter, "synthetic_form_does_not_touch_real_store");

    // 4b. Restart persistence across two MainForm instances backed by the same isolated temp file.
    string storePath = System.IO.Path.Combine(f14TempRoot, "auto-reserve-state.json");
    using (var f1 = new MainForm(true)) {
     f1.ConfigureAutoReserveStore(storePath, t0);
     f1.OpenBetaForTest();
     f1.BetaFeaturesToggleForTest.Checked = true; Application.DoEvents();
     f1.BetaAutoReserveToggleForTest.Checked = true; Application.DoEvents();
     Assert(f1.BetaAutoReserveProbeForTest("a", "b", 7, 7, t0, true) == "AUTORESERVE_DECISION" &&
            f1.BetaAutoReserveProbeForTest("a", "b", 7, 7, t0.AddMinutes(10), true) == "AUTORESERVE_DECISION" &&
            f1.BetaAutoReserveProbeForTest("a", "b", 7, 7, t0.AddMinutes(20), true) == "AUTORESERVE_DECISION" &&
            f1.BetaAutoReserveProbeForTest("a", "b", 7, 7, t0.AddMinutes(30), true) == "AUTORESERVE_CAP",
      "form1_records_0_10_20_caps_30");
    }
    using (var f2 = new MainForm(true)) {
     f2.ConfigureAutoReserveStore(storePath, t0.AddMinutes(30));
     f2.OpenBetaForTest();
     f2.BetaFeaturesToggleForTest.Checked = true; Application.DoEvents();
     f2.BetaAutoReserveToggleForTest.Checked = true; Application.DoEvents();
     string r30 = f2.BetaAutoReserveProbeForTest("a", "b", 7, 7, t0.AddMinutes(30), true);
     string r59 = f2.BetaAutoReserveProbeForTest("a", "b", 7, 7, t0.AddMinutes(59), true);
     string r61 = f2.BetaAutoReserveProbeForTest("a", "b", 7, 7, t0.AddMinutes(61), true);
     Assert(r30 == "AUTORESERVE_CAP" && r59 == "AUTORESERVE_CAP" && r61 == "AUTORESERVE_DECISION",
      "form2_restart_persists_cap_30_59_allows_61", $"r30={r30} r59={r59} r61={r61}");
    }

    // 4c. Clock rollback persisted across restart keeps future timestamps.
    using (var f3 = new MainForm(true)) {
     f3.ConfigureAutoReserveStore(storePath, t0.AddMinutes(10));
     f3.OpenBetaForTest();
     f3.BetaFeaturesToggleForTest.Checked = true; Application.DoEvents();
     f3.BetaAutoReserveToggleForTest.Checked = true; Application.DoEvents();
     string rbCode = f3.BetaAutoReserveProbeForTest("a", "b", 7, 7, t0.AddMinutes(10), true);
     Assert(rbCode != "AUTORESERVE_DECISION" && f3.AutoReserveRuntime.Decisions == 3,
      "form3_restart_under_rollback_keeps_future_timestamps", $"code={rbCode} decisions={f3.AutoReserveRuntime.Decisions}");
    }

    // 4d. Corrupt and unavailable storage MUST fail closed (never grant extra automatic decisions).
    void AssertBlockedStore(string label, string filePath, string expectedCode, Action setup = null, Action cleanup = null) {
     try {
      setup?.Invoke();
      using var f = new MainForm(true);
      f.ConfigureAutoReserveStore(filePath, t0);
      f.OpenBetaForTest();
      f.BetaFeaturesToggleForTest.Checked = true; Application.DoEvents();
      f.BetaAutoReserveToggleForTest.Checked = true; Application.DoEvents();
      string res = f.BetaAutoReserveProbeForTest("a", "b", 7, 7, t0, true);
      Assert(res == expectedCode && f.AutoReserveRuntime.StorageBlocked && f.AutoReserveRuntime.Decisions == 0,
       label, $"res={res} blocked={f.AutoReserveRuntime.StorageBlocked} code={f.AutoReserveRuntime.StorageBlockedCode} decisions={f.AutoReserveRuntime.Decisions}");
     } finally { cleanup?.Invoke(); }
    }
    string corruptJson = System.IO.Path.Combine(f14TempRoot, "corrupt.json");
    System.IO.File.WriteAllText(corruptJson, "{not json");
    AssertBlockedStore("storage_corrupt_json_fails_closed", corruptJson, "AUTORESERVE_STORAGE_CORRUPT");

    string emptyFile = System.IO.Path.Combine(f14TempRoot, "empty.json");
    System.IO.File.WriteAllText(emptyFile, "");
    AssertBlockedStore("storage_empty_file_fails_closed", emptyFile, "AUTORESERVE_STORAGE_CORRUPT");

    string badSchema = System.IO.Path.Combine(f14TempRoot, "schema.json");
    System.IO.File.WriteAllText(badSchema, "{\"Schema\":99,\"TimestampsUtc\":[]}");
    AssertBlockedStore("storage_bad_schema_fails_closed", badSchema, "AUTORESERVE_STORAGE_CORRUPT");

    string nonUtc = System.IO.Path.Combine(f14TempRoot, "nonutc.json");
    System.IO.File.WriteAllText(nonUtc, "{\"Schema\":1,\"TimestampsUtc\":[\"2026-12-22T12:00:00\"]}");
    AssertBlockedStore("storage_non_utc_fails_closed", nonUtc, "AUTORESERVE_STORAGE_CORRUPT");

    string farFuture = System.IO.Path.Combine(f14TempRoot, "farfuture.json");
    System.IO.File.WriteAllText(farFuture, "{\"Schema\":1,\"TimestampsUtc\":[\"" + t0.AddDays(400).ToString("O") + "\"]}");
    AssertBlockedStore("storage_far_future_fails_closed", farFuture, "AUTORESERVE_STORAGE_CORRUPT");

    string tooMany = System.IO.Path.Combine(f14TempRoot, "toomany.json");
    var many = Enumerable.Range(0, 65).Select(i => "\"" + t0.AddMinutes(-i).ToString("O") + "\"");
    System.IO.File.WriteAllText(tooMany, "{\"Schema\":1,\"TimestampsUtc\":[" + string.Join(",", many) + "]}");
    AssertBlockedStore("storage_over_limit_fails_closed", tooMany, "AUTORESERVE_STORAGE_CORRUPT");

    string dirAsFile = System.IO.Path.Combine(f14TempRoot, "dir-as-file");
    System.IO.Directory.CreateDirectory(dirAsFile);
    AssertBlockedStore("storage_directory_path_fails_closed", dirAsFile, "AUTORESERVE_STORAGE_UNAVAILABLE");

    string lockedFile = System.IO.Path.Combine(f14TempRoot, "locked.json");
    System.IO.File.WriteAllText(lockedFile, "{\"Schema\":1,\"TimestampsUtc\":[]}");
    using (var holder = new System.IO.FileStream(lockedFile, System.IO.FileMode.Open, System.IO.FileAccess.ReadWrite, System.IO.FileShare.None)) {
     AssertBlockedStore("storage_locked_file_fails_closed", lockedFile, "AUTORESERVE_STORAGE_UNAVAILABLE");
    }

    // 4e. File becomes corrupted AFTER initial AttachStore -> Decide reloads, blocks, and commits 0 new slots.
    string flipFile = System.IO.Path.Combine(f14TempRoot, "flip.json");
    {
     var rtFlip = new BetaAutoReserveRuntime();
     rtFlip.AttachStore(new AutoReserveStateStore(flipFile), t0);
     rtFlip.BeginAttempt("a", "b", 1);
     Assert(rtFlip.Decide("a", "b", 1, 1, t0, true) == null && rtFlip.Decisions == 1, "storage_flip_initial_write_ok");
     System.IO.File.WriteAllText(flipFile, "CORRUPTED");
     string resAfter = rtFlip.Decide("a", "b", 1, 1, t0.AddMinutes(15), true);
     Assert(resAfter == "AUTORESERVE_STORAGE_CORRUPT" && rtFlip.Decisions == 1, "storage_corrupted_after_attach_fails_closed",
      $"res={resAfter} decisions={rtFlip.Decisions}");
    }

    // 4f. Locked/unwritable file on persist rolls back without granting an in-memory slot.
    string roFile = System.IO.Path.Combine(f14TempRoot, "readonly.json");
    {
     var rtRo = new BetaAutoReserveRuntime();
     rtRo.AttachStore(new AutoReserveStateStore(roFile), t0);
     rtRo.BeginAttempt("a", "b", 1);
     Assert(rtRo.Decide("a", "b", 1, 1, t0, true) == null && rtRo.Decisions == 1, "storage_ro_seed_ok");
     System.IO.File.SetAttributes(roFile, System.IO.FileAttributes.ReadOnly);
     try {
      string resRo = rtRo.Decide("a", "b", 1, 1, t0.AddMinutes(15), true);
      Assert(resRo == "AUTORESERVE_STORAGE_UNAVAILABLE" && rtRo.Decisions == 1, "storage_readonly_persist_failure_rolls_back",
       $"res={resRo} decisions={rtRo.Decisions}");
     } finally {
      System.IO.File.SetAttributes(roFile, System.IO.FileAttributes.Normal);
     }
    }
   } finally {
    try { System.IO.Directory.Delete(f14TempRoot, true); } catch { }
   }

   // 5. Distinct representation: Proposal vs Decision vs Attempt vs ConfirmedSwitch / Cancelled / Failed
   {
    var rt = new BetaAutoReserveRuntime();
    rt.BeginAttempt("a", "b", 7);
    rt.RecordProposal("a", "b", 7, t0);
    Assert(rt.LastStage == ReserveStage.Proposal && rt.LastCode == "AUTORESERVE_PROPOSAL" && rt.Decisions == 0, "stage_proposal_distinct");
    Assert(rt.Decide("a", "b", 7, 7, t0, true) == null && rt.LastStage == ReserveStage.Decision && rt.LastCode == "AUTORESERVE_DECISION" && rt.Decisions == 1, "stage_decision_distinct");
    rt.RecordAttempt("a", "b", 7, t0.AddSeconds(1));
    Assert(rt.LastStage == ReserveStage.Attempt && rt.LastCode == "AUTORESERVE_ATTEMPT", "stage_attempt_distinct");
    rt.RecordSwitchResult("a", "b", 7, confirmed: false, cancelled: true, "AUTORESERVE_CANCELLED", t0.AddSeconds(2), "UAC_CANCELLED");
    Assert(rt.LastStage == ReserveStage.Cancelled && rt.LastCode == "AUTORESERVE_CANCELLED", "stage_cancelled_distinct");
    rt.RecordSwitchResult("a", "b", 7, confirmed: true, cancelled: false, "AUTORESERVE_SWITCH_CONFIRMED", t0.AddSeconds(3));
    Assert(rt.LastStage == ReserveStage.ConfirmedSwitch && rt.LastCode == "AUTORESERVE_SWITCH_CONFIRMED", "stage_confirmed_distinct");
    var stages = rt.Events.Select(e => e.Stage).ToArray();
    Assert(stages.SequenceEqual(new[] { ReserveStage.Proposal, ReserveStage.Decision, ReserveStage.Attempt, ReserveStage.Cancelled, ReserveStage.ConfirmedSwitch }),
     "stage_audit_sequence_distinct", string.Join("->", stages));
   }

   // 6. MainForm SwitchToOfferedAsync(fromAutoReserve: true): UAC cancel vs ConfirmedSwitch vs Failed
   void RunFormSwitchOutcome(string label, Action<MainForm, ProfileSpec> mutateAction, ReserveStage expectedStage, string expectedCode) {
    using var form = new MainForm(true);
    form.Show(); Application.DoEvents();
    form.OpenBetaForTest();
    form.BetaFeaturesToggleForTest.Checked = true; Application.DoEvents();
    form.BetaAutoReserveToggleForTest.Checked = true; Application.DoEvents();
    form.SelectTab(0); Application.DoEvents();
    var curSpec = ProfileCatalog.BuiltIn.Profiles.First(p => p.Id == form.CurrentProfileId);
    var targetSpec = ProfileCatalog.BuiltIn.Profiles.First(p => p.Id != curSpec.Id && !p.Experimental);
    string statusJson = System.Text.Json.JsonSerializer.Serialize(new {
     State = "DNS active", Active = true, JournalPhase = "Active",
     Servers = new[] { "212.109.195.91" }, Template = curSpec.Template, Targets = Program.Targets
    });
    form.JournalReader = () => "{\"Schema\":1,\"Phase\":\"Active\",\"Servers\":[\"212.109.195.91\"],\"Template\":\"" + curSpec.Template + "\"}";
    form.PresentForTest(statusJson);
    var failure = new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Utc = DateTime.UtcNow };
    form.ApplyHealth(failure); Application.DoEvents();
    form.SetOfferForTest(targetSpec.Id);
    // Wire offeredFailure/offeredContext and Reason="PROVIDER_DOWN" to match OfferAlternativeAsync.
    var flags = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic;
    var tForm = typeof(MainForm);
    tForm.GetField("offeredFailure", flags).SetValue(form, failure);
    string ctx = (string)tForm.GetMethod("HealthContext", flags).Invoke(form, null);
    tForm.GetField("offeredContext", flags).SetValue(form, ctx);
    var offerObj = (SwitchOffer)tForm.GetField("offer", flags).GetValue(form);
    offerObj.Reason = HealthMonitor.ProviderDown;
    form.MutateHook = (a, rep) => { mutateAction(form, targetSpec); return System.Threading.Tasks.Task.CompletedTask; };
    var swTask = (System.Threading.Tasks.Task)tForm.GetMethod("SwitchToOfferedAsync", flags).Invoke(form, new object[] { true });
    swTask.GetAwaiter().GetResult();
    Application.DoEvents();
    var evStages = form.AutoReserveRuntime.Events.Select(e => e.Stage).ToArray();
    Assert(form.AutoReserveRuntime.LastStage == expectedStage && form.AutoReserveRuntime.LastCode == expectedCode &&
           evStages.SequenceEqual(new[] { ReserveStage.Attempt, expectedStage }),
     label, $"lastStage={form.AutoReserveRuntime.LastStage} lastCode={form.AutoReserveRuntime.LastCode} stages={string.Join("->", evStages)}");
    form.Close();
   }
   RunFormSwitchOutcome("switch_uac_cancel_records_cancelled_not_confirmed",
    (f, tgt) => f.ShowFailureForTest("UAC_CANCELLED"), ReserveStage.Cancelled, "AUTORESERVE_CANCELLED");
   RunFormSwitchOutcome("switch_engine_error_records_failed_not_confirmed",
    (f, tgt) => f.ShowFailureForTest("ENGINE_ERROR"), ReserveStage.Failed, "AUTORESERVE_SWITCH_FAILED");
   RunFormSwitchOutcome("switch_verified_target_records_confirmed",
    (f, tgt) => {
     string tgtStatus = System.Text.Json.JsonSerializer.Serialize(new {
      State = "DNS active", Active = true, JournalPhase = "Active",
      Servers = tgt.Servers, Template = tgt.Template, Targets = Program.Targets
     });
     f.JournalReader = () => "{\"Schema\":1,\"Phase\":\"Active\",\"Servers\":[\"212.109.195.91\"],\"Template\":\"" + tgt.Template + "\"}";
     f.PresentForTest(tgtStatus);
    }, ReserveStage.ConfirmedSwitch, "AUTORESERVE_SWITCH_CONFIRMED");

   // 7. Network change, stale probe, manual disconnect
   {
    var rt = new BetaAutoReserveRuntime();
    rt.BeginAttempt("a", "b", 7);
    Assert(rt.Decide("a", "b", 7, 8, t0, true) == "AUTORESERVE_CONTEXT_CHANGED" && rt.Decisions == 0,
     "network_change_refuses_without_consuming_slot");
    rt.Stop();
    Assert(rt.Decide("a", "b", 7, 7, t0.AddMinutes(75), true) == "AUTORESERVE_STOPPED" && rt.Decisions == 0,
     "manual_disconnect_stop_blocks_future_decisions");
   }
   {
    using var form = new MainForm(true);
    form.Show(); Application.DoEvents();
    var tpl = ProfileCatalog.BuiltIn.Profiles.First(p => p.Id == form.CurrentProfileId).Template;
    int staleMutates = 0;
    form.MutateHook = (a, rep) => { staleMutates++; return System.Threading.Tasks.Task.CompletedTask; };
    form.CanRepairSilently = () => true;
    string statusJson = System.Text.Json.JsonSerializer.Serialize(new {
     State = "DNS active", Active = true, JournalPhase = "Active",
     Servers = new[] { "212.109.195.91" }, Template = tpl, Targets = Program.Targets
    });
    form.JournalReader = () => "{\"Schema\":1,\"Phase\":\"Active\",\"Servers\":[\"212.109.195.91\"],\"Template\":\"" + tpl + "\"}";
    form.PresentForTest(statusJson);
    var stale = new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Utc = DateTime.UtcNow - Doctor.Freshness - TimeSpan.FromSeconds(1) };
    form.ApplyHealth(stale); Application.DoEvents();
    Assert(!form.CanOfferFor(stale) && staleMutates == 0 && !form.AutoRepairAsync(stale).GetAwaiter().GetResult() && staleMutates == 0, "stale_probe_rejected_by_CanOfferFor");
    var future = new HealthReport { Kind = HealthKind.Drift, Code = HealthMonitor.ProviderDown, CanFix = true, Utc = DateTime.UtcNow.AddMinutes(5) };
    form.ApplyHealth(future); Application.DoEvents();
    Assert(!form.CanOfferFor(future) && staleMutates == 0 && !form.AutoRepairAsync(future).GetAwaiter().GetResult() && staleMutates == 0, "future_probe_rejected_by_CanOfferFor");
    form.Close();
   }

   return fails;
  }

  static void RunF14PersistenceAndStateTests() {
   var fails = CollectF14Failures();
   Check(fails.Count == 0, "R4 F14 (G07) persistence/rollback checks (" + fails.Count + " failed): " + string.Join(" | ", fails));
  }
 }
}
