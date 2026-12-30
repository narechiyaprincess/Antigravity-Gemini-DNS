using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AGDNS {
 public static class PatcherCli {
#if TESTS
  internal const bool TestBuild=true;
#else
  internal const bool TestBuild=false;
#endif
  static readonly Regex OpIdRegex = new Regex("^[a-f0-9]{32}$", RegexOptions.Compiled);

  static readonly HashSet<string> Commands = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
   "--patcher-scan",
   "--patcher-status",
   "--patcher-dry-run",
   "--patcher-apply",
   "--patcher-restore",
   "--patcher-elevated-apply",
   "--patcher-elevated-restore"
  };

  public static bool IsCommand(string[] args) =>
   args != null && args.Any(a => a.StartsWith("--patcher-", StringComparison.OrdinalIgnoreCase));

  public static void Validate(string[] args)=>ValidateCore(args,TestBuild);

  internal static void ValidateCore(string[] args,bool testBuild) {
   if (args == null || args.Length == 0 || !Commands.Contains(args[0])) {
    throw new ArgumentException("Unknown or misplaced patcher CLI command.");
   }
   string cmd = args[0].ToLowerInvariant();
   if (args.Skip(1).Any(a => Commands.Contains(a))) {
    throw new ArgumentException("Cannot combine multiple patcher commands.");
   }

   int i = 1;
   if (cmd == "--patcher-scan" || cmd == "--patcher-status") {
    if (i < args.Length && !args[i].StartsWith("--", StringComparison.Ordinal)) {
     if (!PatchTargetCatalog.TryParseId(args[i], out _)) {
      throw new ArgumentException("Unknown patcher target: " + args[i]);
     }
     i++;
    }
   } else {
    if (i >= args.Length || args[i].StartsWith("--", StringComparison.Ordinal)) {
     throw new ArgumentException(cmd + " requires a target (antigravity | ide | cli).");
    }
    if (!PatchTargetCatalog.TryParseId(args[i], out _)) {
     throw new ArgumentException("Unknown patcher target: " + args[i]);
    }
    i++;
   }

   bool hasRule = false;
   bool hasOpId = false;
   bool hasNotAfter = false;
   bool hasPlanSha = false;
   bool hasOwnerSid = false;
   bool hasTargetPath = false;
   bool hasSyncCopies = false;
   bool hasCallerProfile = false;
   var seenValuedFlags = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   for (; i < args.Length; i++) {
    string flag = args[i];
    if (!flag.StartsWith("--", StringComparison.Ordinal)) {
     throw new ArgumentException("Unexpected positional argument: " + flag);
    }
    if (string.Equals(flag, "--en", StringComparison.OrdinalIgnoreCase)) {
     continue;
    }
    if (string.Equals(flag, "--sync-copies", StringComparison.OrdinalIgnoreCase)) {
     if (cmd != "--patcher-elevated-apply" && cmd != "--patcher-elevated-restore") {
      throw new ArgumentException("--sync-copies is only supported on elevated patcher worker commands.");
     }
     hasSyncCopies = true;
     continue;
    }
    if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal)) {
     throw new ArgumentException("Missing value for " + flag);
    }
    if (!seenValuedFlags.Add(flag)) {
     throw new ArgumentException("Duplicate option: " + flag);
    }
    string val = args[i + 1];
    switch (flag.ToLowerInvariant()) {
     case "--rule":
      hasRule = true;
      break;
     case "--target-path":
      if (string.IsNullOrWhiteSpace(val) || !Path.IsPathFullyQualified(val) || val.StartsWith(@"\\", StringComparison.Ordinal) || val.StartsWith("//", StringComparison.Ordinal)) throw new ArgumentException("--target-path must be a local absolute path.");
      hasTargetPath = true;
      break;
     case "--caller-profile":
      if (cmd != "--patcher-elevated-apply" && cmd != "--patcher-elevated-restore") {
       throw new ArgumentException("--caller-profile is only supported on elevated patcher worker commands.");
      }
      if (!Path.IsPathFullyQualified(val) || val.StartsWith(@"\\", StringComparison.Ordinal) || val.StartsWith("//", StringComparison.Ordinal)) throw new ArgumentException("--caller-profile must be a local absolute path.");
      hasCallerProfile = true;
      break;
     case "--expected-hash":
      if (cmd != "--patcher-apply" && cmd != "--patcher-elevated-apply" && cmd != "--patcher-restore" && cmd != "--patcher-elevated-restore") {
       throw new ArgumentException("--expected-hash is only supported on patcher mutation commands.");
      }
      if (!Regex.IsMatch(val, "^[a-fA-F0-9]{64}$")) throw new ArgumentException("Invalid SHA-256 hash.");
      break;
     case "--patcher-vault":
     case "--patcher-pending-root":
     case "--patcher-rules":
      if (string.IsNullOrWhiteSpace(val) || !Path.IsPathFullyQualified(val) || val.StartsWith(@"\\", StringComparison.Ordinal) || val.StartsWith("//", StringComparison.Ordinal)) throw new ArgumentException("Invalid or non-local path value for " + flag);
      if (!testBuild && (cmd == "--patcher-apply" || cmd == "--patcher-restore" || cmd == "--patcher-elevated-apply" || cmd == "--patcher-elevated-restore")) {
       throw new ArgumentException("TEST_STAND_NOT_IN_RELEASE: " + flag + " is not permitted on patcher mutation commands in release builds.");
      }
      break;
     case "--patcher-test-root":
      if (!testBuild && cmd != "--patcher-scan" && cmd != "--patcher-status" && cmd != "--patcher-dry-run") {
       throw new ArgumentException("TEST_STAND_NOT_IN_RELEASE: --patcher-test-root mutation requires test build.");
      }
      if (cmd == "--patcher-elevated-apply" || cmd == "--patcher-elevated-restore") {
       throw new ArgumentException("Elevated worker cannot use --patcher-test-root.");
      }
      if (!Path.IsPathFullyQualified(val) || val.StartsWith(@"\\", StringComparison.Ordinal) || val.StartsWith("//", StringComparison.Ordinal)) throw new ArgumentException("--patcher-test-root must be a local absolute path.");
      break;
     case "--operation-id":
      if (cmd != "--patcher-elevated-apply" && cmd != "--patcher-elevated-restore") {
       throw new ArgumentException("--operation-id is only supported on elevated patcher worker commands.");
      }
      if (!OpIdRegex.IsMatch(val)) throw new ArgumentException("Invalid --operation-id.");
      hasOpId = true;
      break;
     case "--not-after-ms":
      if (cmd != "--patcher-elevated-apply" && cmd != "--patcher-elevated-restore") {
       throw new ArgumentException("--not-after-ms is only supported on elevated patcher worker commands.");
      }
      if (!long.TryParse(val, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _)) {
       throw new ArgumentException("Invalid --not-after-ms.");
      }
      hasNotAfter = true;
      break;
     case "--plan-sha256":
      if (cmd != "--patcher-elevated-apply" && cmd != "--patcher-elevated-restore") {
       throw new ArgumentException("--plan-sha256 is only supported on elevated patcher worker commands.");
      }
      if (!Regex.IsMatch(val, "^[a-fA-F0-9]{64}$")) throw new ArgumentException("Invalid --plan-sha256.");
      hasPlanSha = true;
      break;
     case "--owner-sid":
      if (cmd != "--patcher-elevated-apply" && cmd != "--patcher-elevated-restore") {
       throw new ArgumentException("--owner-sid is only supported on elevated patcher worker commands.");
      }
      try { _ = new System.Security.Principal.SecurityIdentifier(val); }
      catch { throw new ArgumentException("Invalid --owner-sid."); }
      hasOwnerSid = true;
      break;
     default:
      throw new ArgumentException("Unknown patcher option: " + flag);
    }
    i++;
   }

   if (hasSyncCopies && hasTargetPath) {
    throw new ArgumentException("Cannot combine explicit --target-path override with --sync-copies.");
   }
   if (hasCallerProfile && !hasSyncCopies) {
    throw new ArgumentException("--caller-profile requires --sync-copies.");
   }
   if (cmd == "--patcher-apply" && !hasRule) {
    throw new ArgumentException("--patcher-apply requires --rule <id>.");
   }
   if (cmd == "--patcher-elevated-apply" || cmd == "--patcher-elevated-restore") {
    if (!hasOpId || !hasNotAfter || !hasPlanSha || !hasOwnerSid) {
     throw new ArgumentException(cmd + " requires --operation-id, --not-after-ms, --plan-sha256, and --owner-sid.");
    }
    if (cmd == "--patcher-elevated-apply" && !hasRule) {
     throw new ArgumentException("--patcher-elevated-apply requires --rule <id>.");
    }
   }
  }

  public static bool TryHandle(string[] args, out int exitCode)=>TryHandleCore(args,TestBuild,out exitCode);

  internal static bool TryHandleCore(string[] args,bool testBuild,out int exitCode) {
   exitCode = 0;
   if (!IsCommand(args)) return false;

   try {
    if (args.Any(a => string.Equals(a, "--en", StringComparison.OrdinalIgnoreCase))) {
     L.En = true;
    }
    ValidateCore(args,testBuild);
    string cmd = args[0].ToLowerInvariant();
    string testRoot = GetOption(args, "--patcher-test-root");
    string vaultRoot = GetOption(args, "--patcher-vault");
    string pendingRoot = GetOption(args, "--patcher-pending-root");
    string rulesFile = GetOption(args, "--patcher-rules");
    string ruleId = GetOption(args, "--rule");
    string targetPath = GetOption(args, "--target-path");
    string expectedHash = GetOption(args, "--expected-hash");
    string callerProfile = GetOption(args, "--caller-profile");
    bool syncCopies = args.Any(a => string.Equals(a, "--sync-copies", StringComparison.OrdinalIgnoreCase));

    PatchRuleCatalog catalog = PatchRuleCatalog.BuiltIn;
    if (!string.IsNullOrWhiteSpace(rulesFile)) {
     const int MaxRulesBytes = 512 * 1024;
     byte[] ruleBytes;
     try {
      ruleBytes = PatcherNativeIo.ReadAllBytesSafe(rulesFile, out _, maxBytes: MaxRulesBytes);
     } catch (PatcherException ex) when (ex.Message.Contains("safety limit", StringComparison.Ordinal)) {
      throw new FormatException("Patcher rules file exceeds 512 KiB.", ex);
     }
     if (ruleBytes.Length > MaxRulesBytes) throw new FormatException("Patcher rules file exceeds 512 KiB.");
     catalog = PatchRuleCatalog.FromJson(new System.Text.UTF8Encoding(false, true).GetString(ruleBytes));
    }

    bool includeHost = string.IsNullOrWhiteSpace(testRoot);
    ResolvedPatcherPaths? cliIso = null;
    if (!includeHost) {
     var resolvedIso = PatcherIsolation.Resolve(testRoot, vaultRoot, pendingRoot, null, includeHostPaths: false, allowElevation: false, targetPathForVault: null, callerUserProfileOverride: null);
     if (!string.IsNullOrWhiteSpace(targetPath)) {
      targetPath = PatcherIsolation.ValidateTargetOverride(resolvedIso, targetPath);
     }
     vaultRoot = resolvedIso.VaultRoot;
     pendingRoot = resolvedIso.PendingRoot;
     cliIso = resolvedIso;
    }

    if (cmd == "--patcher-scan" || cmd == "--patcher-status") {
     PatchTargetId scanTargetId = default;
     bool hasSingleTarget = args.Length > 1 && !args[1].StartsWith("--", StringComparison.Ordinal) && PatchTargetCatalog.TryParseId(args[1], out scanTargetId);
     if (hasSingleTarget) {
      var single = PatchScanner.ScanTarget(scanTargetId, new PatchScanOptions {
       FixtureRoot = testRoot,
       VaultRoot = vaultRoot,
       PendingRoot = pendingRoot,
       ReceiptRoot = cliIso?.ReceiptRoot,
       IncludeHostPaths = includeHost,
       Catalog = catalog,
       TargetPathOverride = targetPath
      });
      object singlePayload = cmd == "--patcher-status" ? ToStatusSummary(single) : single;
      Console.WriteLine(JsonSerializer.Serialize(singlePayload, PatcherJson.Options));
      exitCode = 0;
      return true;
     }

     IReadOnlyDictionary<PatchTargetId, string> scanOverrides = null;
     string globalTargetOverride = targetPath;
     if (!string.IsNullOrWhiteSpace(targetPath)) {
      var inferred = new Dictionary<PatchTargetId, string>();
      foreach (var desc in PatchTargetCatalog.All) {
       if (PatchScanner.ResolveUserTargetPath(desc.Id, targetPath, cliIso?.FixtureRoot, out string resolved, out _)) {
        inferred[desc.Id] = resolved;
       }
      }
      if (inferred.Count > 0) {
       scanOverrides = inferred;
       globalTargetOverride = null;
      }
     }
     var statuses = PatchScanner.Scan(new PatchScanOptions {
      FixtureRoot = testRoot,
      VaultRoot = vaultRoot,
      PendingRoot = pendingRoot,
      ReceiptRoot = cliIso?.ReceiptRoot,
      IncludeHostPaths = includeHost,
      Catalog = catalog,
      TargetPathOverride = globalTargetOverride,
      TargetPathOverrides = scanOverrides
     });
     object listPayload = cmd == "--patcher-status" ? statuses.Select(ToStatusSummary).ToArray() : statuses;
     Console.WriteLine(JsonSerializer.Serialize(listPayload, PatcherJson.Options));
     exitCode = 0;
     return true;
    }

    PatchTargetCatalog.TryParseId(args[1], out var targetId);
    var execOpts = new PatchExecutionOptions {
     FixtureRoot = testRoot,
     VaultRoot = vaultRoot,
     PendingRoot = pendingRoot,
     ReceiptRoot = cliIso?.ReceiptRoot,
     IncludeHostPaths = includeHost,
     AllowElevation = includeHost,
     Catalog = catalog,
     TargetPathOverride = targetPath,
     SyncAdditionalCopies = includeHost && syncCopies,
     CallerUserProfileOverride = includeHost ? callerProfile : null
    };

    if (cmd == "--patcher-dry-run") {
     var plan = PatchExecutor.PreviewDryRun(targetId, ruleId, execOpts);
     Console.WriteLine(JsonSerializer.Serialize(plan, PatcherJson.Options));
     exitCode = plan.Success ? 0 : 1;
     return true;
    }

    if (cmd == "--patcher-apply") {
     var result = PatchExecutor.ApplyAsync(targetId, ruleId, expectedHash, execOpts).GetAwaiter().GetResult();
     Console.WriteLine(JsonSerializer.Serialize(result, PatcherJson.Options));
     exitCode = ExitCodeFor(result);
     return true;
    }

    if (cmd == "--patcher-restore") {
     var result = PatchExecutor.RestoreAsync(targetId, execOpts).GetAwaiter().GetResult();
     Console.WriteLine(JsonSerializer.Serialize(result, PatcherJson.Options));
     exitCode = ExitCodeFor(result);
     return true;
    }

    if (cmd == "--patcher-elevated-apply" || cmd == "--patcher-elevated-restore") {
     exitCode = RunElevatedWorker(cmd, targetId, ruleId, expectedHash, args, execOpts);
     return true;
    }

    exitCode = 1;
    return true;
   } catch (OutOfMemoryException) {
    throw;
   } catch (Exception ex) {
    Console.Error.WriteLine("PATCHER_ERROR: " + ex.Message);
    exitCode = ex.Message.Contains("TEST_STAND_NOT_IN_RELEASE", StringComparison.Ordinal) ? 3 : 1;
    return true;
   }
  }

  static int RunElevatedWorker(
   string cmd,
   PatchTargetId targetId,
   string ruleId,
   string expectedHash,
   string[] args,
   PatchExecutionOptions options
  ) {
   string opId = GetOption(args, "--operation-id");
   long notAfterMs = long.Parse(GetOption(args, "--not-after-ms"), System.Globalization.CultureInfo.InvariantCulture);
   string planSha256 = GetOption(args, "--plan-sha256");
   string ownerSid = GetOption(args, "--owner-sid");
   string action = cmd == "--patcher-elevated-apply" ? "patcher-apply" : "patcher-restore";
   var journal = new PatchJournal(options.VaultRoot);

   if (!Program.IsAdmin()) {
    var denied = PatchExecutor.Fail(targetId, PatchState.Unpatched, PatcherCodes.ElevationRequired, L.T("Требуются права администратора."), null, ruleId, null);
    Console.WriteLine(JsonSerializer.Serialize(denied, PatcherJson.Options));
    return 1;
   }

   var prior = PatcherPendingLatch.Inspect(options.PendingRoot, journal.ReceiptsDirectory, omitId: opId, targetId: targetId);
   if (prior == PatcherPendingLatch.LatchState.Busy ||
       (prior == PatcherPendingLatch.LatchState.Unresolved && action != "patcher-restore")) {
    using var refusedSession = PatcherPendingLatch.ReceiptSession.Begin(opId, action, journal, options.PendingRoot, targetId: targetId);
    var refused = PatchExecutor.Fail(
     targetId, PatchState.RecoveryNeeded,
     prior == PatcherPendingLatch.LatchState.Busy ? PatcherCodes.PendingOperationInProgress : PatcherCodes.PendingOperationUnresolved,
     L.T("Операция отклонена из-за другой незавершённой задачи патчера."), null, ruleId, null
    );
    refusedSession.Finish(1, refused);
    Console.WriteLine(JsonSerializer.Serialize(refused, PatcherJson.Options));
    return 1;
   }

   using var session = PatcherPendingLatch.ReceiptSession.Begin(opId, action, journal, options.PendingRoot, targetId: targetId);
   if (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() > notAfterMs) {
    var expired = PatchExecutor.Fail(targetId, PatchState.Unpatched, PatcherCodes.ElevationExpired,
     L.T("Срок подтверждения UAC истёк; изменения не выполнялись."), null, ruleId, null);
    session.Finish(1, expired);
    Console.WriteLine(JsonSerializer.Serialize(expired, PatcherJson.Options));
    return 1;
   }

   PatchApprovedPlan approvedPlan;
   try {
    approvedPlan = PatcherApprovedPlanStore.LoadAndVerify(
     opId,
     action,
     targetId,
     notAfterMs,
     planSha256,
     ownerSid,
     options.SyncAdditionalCopies,
     options.GetTargetPathOverride(targetId),
     options.CallerUserProfileOverride,
     options.PendingRoot
    );
   } catch (PatcherException ex) {
    var rejected = PatchExecutor.Fail(targetId, PatchState.StaleAfterUpdate, ex.Code, ex.Message, options.GetTargetPathOverride(targetId), ruleId, null);
    session.Finish(1, rejected);
    Console.WriteLine(JsonSerializer.Serialize(rejected, PatcherJson.Options));
    return 1;
   }

   session.BindApprovedPlan(approvedPlan, planSha256);
   options.ReceiptRoot = journal.ReceiptsDirectory;
   options.AdmittedReceipt = session;
   options.ExpectedCopyPlan = PatcherApprovedPlanStore.ToExpectedCopyPlan(approvedPlan);
   options.RequireApprovedPlan = true;
   PatchOperationResult result;
   try {
    result = action == "patcher-apply"
     ? PatchExecutor.Apply(targetId, ruleId, expectedHash, options)
     : PatchExecutor.Restore(targetId, options);
   } catch (OutOfMemoryException) {
    throw;
   } catch (Exception ex) {
    result = PatchExecutor.Fail(
     targetId,
     PatchState.RecoveryNeeded,
     ex is PatcherException pe ? pe.Code : PatcherCodes.ReadFailed,
     ex.Message,
     options.GetTargetPathOverride(targetId),
     ruleId,
     null
    );
   }
   int code = ExitCodeFor(result);
   session.Finish(code, result);
   Console.WriteLine(JsonSerializer.Serialize(result, PatcherJson.Options));
   return code;
  }

  static int ExitCodeFor(PatchOperationResult result) {
   if (result.Success) return 0;
   if (result.ReasonCode == PatcherCodes.ElevationCancelled) return 1223;
   if (result.ReasonCode == PatcherCodes.ElevationTimeout) return 1460;
   return 1;
  }

  static string GetOption(string[] args, string flag) {
   for (int i = 1; i < args.Length - 1; i++) {
    if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
   }
   return null;
  }

  sealed record PatcherStatusSummary(
   PatchTargetId TargetId,
   string DisplayName,
   string InstallId,
   string EffectiveOrigin,
   PatchState State,
   string StateLabel,
   string Severity,
   string TargetPath,
   string ActiveRuleId,
   string Version,
   string VersionSource,
   string CurrentSha256,
   string Architecture,
   PatchSignatureState SignatureState,
   bool HasVaultBackup,
   PatchExternalBackupState ExternalBackupState,
   bool CanApply,
   bool CanRestore,
   bool CanDryRun,
   bool CanInspect,
   bool CanSyncCopies,
   bool RequiresElevation,
   bool UpdatedSinceLastPatch,
   bool IsCustomPath,
   string ReasonCode,
   string Message,
   ImmutableArray<PatchCopyStatus> AdditionalCopies
  );

  static PatcherStatusSummary ToStatusSummary(PatchTargetStatus s) => new PatcherStatusSummary(
   s.TargetId,
   s.DisplayName,
   s.InstallId,
   s.EffectiveOrigin,
   s.State,
   s.StateLabel,
   PatcherMessages.StatusSeverity(s).ToString(),
   s.TargetPath,
   s.ActiveRuleId,
   s.Version,
   s.VersionSource,
   s.CurrentSha256,
   s.Architecture,
   s.SignatureState,
   s.HasVaultBackup,
   s.ExternalBackupState,
   s.CanApply,
   s.CanRestore,
   s.CanDryRun,
   s.CanInspect,
   s.CanSyncCopies,
   s.RequiresElevation,
   s.UpdatedSinceLastPatch,
   s.IsCustomPath,
   s.ReasonCode,
   s.Message,
   s.AdditionalCopies
  );
 }
}
