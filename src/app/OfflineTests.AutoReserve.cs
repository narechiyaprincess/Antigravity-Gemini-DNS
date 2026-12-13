using System;
using System.Diagnostics;
using System.Drawing;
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
   policy.Stop();
   Check(policy.Decide("a", "b", 7, ReserveEvidence.ConfirmedProviderFailure, true, t0.AddMinutes(44)) == "AUTORESERVE_STOPPED", "O7-05: manual stop blocks every further decision");
   string[] expectedHistory = { "AUTORESERVE_NOT_APPROVED", "AUTORESERVE_EVIDENCE", "AUTORESERVE_EVIDENCE", "AUTORESERVE_RESOLVER_UNKNOWN", "AUTORESERVE_OUT_OF_SCOPE", "AUTORESERVE_CONTEXT_CHANGED", "AUTORESERVE_DECISION", "AUTORESERVE_COOLDOWN", "AUTORESERVE_DECISION", "AUTORESERVE_DECISION", "AUTORESERVE_CAP", "STOP", "AUTORESERVE_STOPPED" };
   bool historyOk = policy.History.Count == expectedHistory.Length;
   for (int i = 0; historyOk && i < expectedHistory.Length; i++) historyOk = policy.History[i] == expectedHistory[i];
   Check(historyOk, "O7-05: exact decision history sequence (" + string.Join(",", policy.History) + ")");
  }
 }
}
