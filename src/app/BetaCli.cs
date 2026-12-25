using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;

namespace AGDNS {
 // Read-only CLI suite for Beta diagnostics, PAC preview, bypass testing, and MV3 Native Messaging dispatch.
 public static class BetaCli {
#if TESTS
  internal static Func<string[]> LogDiscoveryOverrideForTests;
#endif
  static string[] DiscoverLogsForCli() {
#if TESTS
   if (LogDiscoveryOverrideForTests != null) return LogDiscoveryOverrideForTests();
#endif
   return BetaLogAnalyzer.DiscoverClientLogs();
  }

  public static bool IsCommand(string[] args) =>
   args != null && args.Length > 0 && args[0].StartsWith("--beta-", StringComparison.OrdinalIgnoreCase);

  public static void Validate(string[] args) {
   if (args == null || args.Length == 0) throw new ArgumentException("Missing beta command.");
   string cmd = args[0].ToLowerInvariant();
   switch (cmd) {
    case "--beta-diag":
    case "--beta-log-scan":
    case "--beta-targets":
    case "--beta-pac-preview":
    case "--beta-egress":
     if (args.Length > 2 || (args.Length == 2 && !string.Equals(args[1], "--en", StringComparison.OrdinalIgnoreCase)))
      throw new ArgumentException("Unexpected arguments for " + cmd);
     return;
    case "--beta-check-bypass":
    case "--beta-report-save": {
     string val = null;
     bool seenEn = false;
     for (int i = 1; i < args.Length; i++) {
      if (string.Equals(args[i], "--en", StringComparison.OrdinalIgnoreCase)) {
       if (seenEn) throw new ArgumentException("Duplicate --en argument for " + cmd);
       seenEn = true;
      } else if (args[i].StartsWith("--", StringComparison.Ordinal)) {
       throw new ArgumentException("Unexpected option for " + cmd + ": " + args[i]);
      } else if (val == null) {
       val = args[i];
      } else {
       throw new ArgumentException("Unexpected extra argument for " + cmd + ": " + args[i]);
      }
     }
     if (string.IsNullOrWhiteSpace(val))
      throw new ArgumentException(cmd + " requires exactly one value argument.");
     return;
    }
    case "--beta-native-host":
     return;
    default:
     throw new ArgumentException("Unknown beta command: " + args[0]);
   }
  }

  public static int Run(string[] args) {
   Validate(args);
   string cmd = args[0].ToLowerInvariant();
   if (cmd == "--beta-native-host") return BetaBrowserExtension.RunNativeHostLoop(args);
   var settings = AppSettings.TryReadWithoutSideEffects(AppSettings.FilePath);
   switch (cmd) {
    case "--beta-diag": {
     // B2: explicit CLI command performs a one-time read of client logs regardless of background UI setting.
     string logReadNotice = L.En
      ? "One-time read of client logs by your explicit command (BetaClientLogDiagnostics controls background UI/report scans)."
      : "Разовое чтение журналов клиентов по вашей команде (BetaClientLogDiagnostics управляет фоновым чтением в UI и отчётах).";
     Console.Error.WriteLine(logReadNotice);
     var now = DateTime.UtcNow;
     var logPaths = DiscoverLogsForCli();
     var logs = BetaLogAnalyzer.ScanFiles(logPaths, now);
     var verdict = BetaStatusEngine.Evaluate(new BetaStatusInput {
      NowUtc = now,
      BetaEnabled = settings.BetaFeaturesEnabled,
      ProxyWanted = settings.BetaLocalProxy,
      Logs = logs,
      // F23: CLI shares the same gate evidence as UI/report instead of skipping cutoff checks.
      Gate = BetaGateSnapshot.TryRead()
     });
     var payload = new {
      Version = AppInfo.Version,
      settings.BetaFeaturesEnabled,
      LogReadMode = "explicit-one-shot-command",
      LogReadNotice = logReadNotice,
      Verdict = verdict,
      SystemProxy = BetaNetworkHygiene.ReadSystemProxySummary(),
      GlobalIpv6 = BetaNetworkHygiene.HasGlobalIpv6Address(),
      EnableLua = BetaNetworkHygiene.ReadEnableLua(),
      AgLsProxy = BetaNetworkHygiene.CheckAgLsProxyEnv(null),
      ForeignHttpsProxy = BetaNetworkHygiene.HasForeignHttpsProxy(null),
      BusyUpdaters = BetaTargetInspector.DetectBusyUpdaters(),
      EditorExtensions = BetaTargetInspector.DiscoverEditorExtensions(),
      LegacyBrowserPolicies = BetaNetworkHygiene.AuditLegacyBrowserPolicies(),
      Logs = logs
     };
     Console.WriteLine(JsonSerializer.Serialize(payload, Program.JsonOptions));
     return 0;
    }
    case "--beta-log-scan": {
     // B2: disclose explicit one-time client log read on stderr without changing JSON stdout schema.
     Console.Error.WriteLine(L.En
      ? "One-time read of client logs by your explicit command (BetaClientLogDiagnostics controls background UI/report scans)."
      : "Разовое чтение журналов клиентов по вашей команде (BetaClientLogDiagnostics управляет фоновым чтением в UI и отчётах).");
     var logs = BetaLogAnalyzer.ScanFiles(DiscoverLogsForCli(), DateTime.UtcNow);
     Console.WriteLine(JsonSerializer.Serialize(logs, Program.JsonOptions));
     return 0;
    }
    case "--beta-targets": {
     var opts = new PatchScanOptions { IncludeHostPaths = true, AllowScanCache = true };
     var rows = PatchTargetCatalog.All.Select(d => {
      var found = PatchScanner.DiscoverTarget(d.Id, opts, skipLargeGoScan: true);
      var info = !string.IsNullOrWhiteSpace(found?.Path) ? BetaTargetInspector.InspectFile(found.Path) : new BetaTargetInfo("", "Missing", 0, null, false);
      return new { Target = d.Id.ToString(), Display = d.DisplayName, Version = found?.Version, VersionSource = found?.VersionSource, Info = info };
     }).ToArray();
     Console.WriteLine(JsonSerializer.Serialize(new { Targets = rows, Extensions = BetaTargetInspector.DiscoverEditorExtensions(), BusyUpdaters = BetaTargetInspector.DetectBusyUpdaters() }, Program.JsonOptions));
     return 0;
    }
    case "--beta-pac-preview": {
     // F22 (G11): active PAC is deferred in 1.2.5; preview must not hand out an applicable script.
     Console.WriteLine("{\"Deferred\":\"" + BetaBrowserExtension.DeferredCode + "\",\"Active\":false}");
     return 0;
    }
    case "--beta-egress": {
     var eg = BetaPortDiagnostics.MeasureWindowsEgress();
     Console.WriteLine(JsonSerializer.Serialize(new {
      eg.BestIfIndex,
      eg.VpnActive,
      eg.HasGlobalIpv6,
      eg.ActiveTunnelProducts,
      SystemProxy = BetaNetworkHygiene.ReadSystemProxySummary(),
      AgLsProxy = BetaNetworkHygiene.CheckAgLsProxyEnv(null),
      ForeignHttpsProxy = BetaNetworkHygiene.HasForeignHttpsProxy(null)
     }, Program.JsonOptions));
     return 0;
    }
    case "--beta-check-bypass": {
     string valueArg = args.Skip(1).First(a => !string.Equals(a, "--en", StringComparison.OrdinalIgnoreCase));
     string target = valueArg.Trim();
     if (!BetaBypassMatcher.TryParseHostPort(target, out string host, out int port)) {
      Console.WriteLine(JsonSerializer.Serialize(new { Target = target, Error = "INVALID_TARGET" }, Program.JsonOptions));
      return 2;
     }
     var matcher = BetaBypassMatcher.Parse(settings.BetaDirectBypassRules, out var errs);
     bool matched = matcher.Matches(host, port);
     Console.WriteLine(JsonSerializer.Serialize(new { Target = target, Host = host, Port = port, Bypassed = matched, Errors = errs }, Program.JsonOptions));
     return matched ? 0 : 1;
    }
    case "--beta-report-save": {
     string valueArg = args.Skip(1).First(a => !string.Equals(a, "--en", StringComparison.OrdinalIgnoreCase));
     string full = Path.GetFullPath(valueArg);
     PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: true);
     string text = BetaReportBuilder.BuildRedactedReport(settings, null);
     File.WriteAllText(full, text, new UTF8Encoding(true));
     Console.WriteLine("BETA_REPORT_SAVED " + BetaLogScrubber.Scrub(full));
     return 0;
    }
    default:
     return 2;
   }
  }
 }
}
