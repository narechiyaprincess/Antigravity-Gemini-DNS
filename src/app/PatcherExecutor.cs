using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 public sealed class PatchExecutionOptions {
  public string FixtureRoot { get; init; }
  public string VaultRoot { get; init; }
  public string PendingRoot { get; init; }
  public string ReceiptRoot { get; set; }
  public string[] CacheRootsOverride { get; init; }
  public bool IncludeHostPaths { get; init; } = true;
  public bool AllowElevation { get; init; } = true;
  public PatchRuleCatalog Catalog { get; init; }
  public TimeSpan LockTimeout { get; init; } = TimeSpan.FromMilliseconds(200);
  public string TargetPathOverride { get; init; }
  public IReadOnlyDictionary<PatchTargetId, string> TargetPathOverrides { get; init; }
  internal Func<string, bool> BeforeReplaceTestHook { get; init; }
  internal Action<int> BeforeReplaceAttemptTestHook { get; init; }
  internal Action<PatchJournal, PatchJournalEntry> BeforeAtomicReplaceTestHook { get; init; }
  internal Action<PatchJournal, PatchJournalEntry> AfterReplaceBeforeCommitTestHook { get; init; }
#if TESTS
  internal Action<string> AfterDestShaCheckBeforeReplaceTestHook { get; init; }
  internal Func<string, int, Exception> ReadbackFaultTestHook { get; init; }
#endif
  internal IReadOnlyDictionary<string, (string Sha256, string Version, string RuleId)> ExpectedCopyPlan { get; set; }
  internal bool RequireApprovedPlan { get; set; }
  internal bool SkipCopySetMembershipCheck { get; init; }
  internal PatcherPendingLatch.ReceiptSession AdmittedReceipt { get; set; }
  internal bool SyncAdditionalCopies { get; init; }
  internal string CallerUserProfileOverride { get; init; }

  internal string GetTargetPathOverride(PatchTargetId id) {
   if (!string.IsNullOrWhiteSpace(TargetPathOverride)) return TargetPathOverride;
   if (TargetPathOverrides != null && TargetPathOverrides.TryGetValue(id, out string p) && !string.IsNullOrWhiteSpace(p)) return p;
   return null;
  }
 }

 public static class PatchExecutor {
  static readonly TimeSpan ElevationDeadline = TimeSpan.FromSeconds(45);

  static PatchExecutionOptions WithVaultRoot(PatchExecutionOptions options, string vaultRoot) => new PatchExecutionOptions {
   FixtureRoot = options.FixtureRoot,
   VaultRoot = vaultRoot,
   PendingRoot = options.PendingRoot,
   ReceiptRoot = options.ReceiptRoot ?? (string.IsNullOrWhiteSpace(vaultRoot) ? null : Path.Combine(vaultRoot, "receipts")),
   CacheRootsOverride = options.CacheRootsOverride,
   IncludeHostPaths = options.IncludeHostPaths,
   AllowElevation = options.AllowElevation,
   Catalog = options.Catalog,
   LockTimeout = options.LockTimeout,
   TargetPathOverride = options.TargetPathOverride,
   TargetPathOverrides = options.TargetPathOverrides,
   BeforeReplaceTestHook = options.BeforeReplaceTestHook,
   BeforeReplaceAttemptTestHook = options.BeforeReplaceAttemptTestHook,
   BeforeAtomicReplaceTestHook = options.BeforeAtomicReplaceTestHook,
   AfterReplaceBeforeCommitTestHook = options.AfterReplaceBeforeCommitTestHook,
#if TESTS
   AfterDestShaCheckBeforeReplaceTestHook = options.AfterDestShaCheckBeforeReplaceTestHook,
   ReadbackFaultTestHook = options.ReadbackFaultTestHook,
#endif
   ExpectedCopyPlan = options.ExpectedCopyPlan,
   RequireApprovedPlan = options.RequireApprovedPlan,
   SyncAdditionalCopies = options.SyncAdditionalCopies,
   CallerUserProfileOverride = options.CallerUserProfileOverride
  };

  static PatchScanOptions ToScanOptions(PatchExecutionOptions options) {
   bool isFixture = !string.IsNullOrWhiteSpace(options.FixtureRoot);
   bool includeHost = !isFixture && options.IncludeHostPaths;
   string receiptRoot = options.ReceiptRoot ?? (string.IsNullOrWhiteSpace(options.VaultRoot) ? null : Path.Combine(options.VaultRoot, "receipts"));
   return new PatchScanOptions {
    FixtureRoot = options.FixtureRoot,
    VaultRoot = options.VaultRoot,
    PendingRoot = options.PendingRoot,
    ReceiptRoot = receiptRoot,
    IncludeHostPaths = includeHost,
    Catalog = options.Catalog,
    TargetPathOverride = options.TargetPathOverride,
    TargetPathOverrides = options.TargetPathOverrides,
    CallerUserProfileOverride = (includeHost && options.AdmittedReceipt != null) ? options.CallerUserProfileOverride : null
   };
  }

  internal static string ComputePatchedSha256(byte[] originalBytes, ImmutableArray<PatchEditAction> edits) {
   if (edits.IsDefaultOrEmpty) return PatcherNativeIo.Sha256Hex(originalBytes);
   using var sha = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
   int pos = 0;
   foreach (var edit in edits) {
    if (edit.Offset > pos) {
     sha.AppendData(originalBytes, pos, edit.Offset - pos);
    }
    sha.AppendData(edit.ReplacementBytes);
    pos = edit.Offset + edit.ReplacementBytes.Length;
   }
   if (pos < originalBytes.Length) {
    sha.AppendData(originalBytes, pos, originalBytes.Length - pos);
   }
   return Convert.ToHexString(sha.GetHashAndReset());
  }

  public static PatchDryRunPlan PreviewDryRun(PatchTargetId targetId, string ruleId = null, PatchExecutionOptions options = null) {
   options ??= new PatchExecutionOptions();
   var scan = PatchScanner.ScanTargetWithBytes(targetId, ToScanOptions(options), out byte[] scannedBytes);
   if (scan.State == PatchState.NotInstalled || string.IsNullOrWhiteSpace(scan.TargetPath) || string.IsNullOrWhiteSpace(scan.CurrentSha256)) {
    return new PatchDryRunPlan(
     false, targetId, ruleId, scan.TargetPath, scan.Version, scan.CurrentSha256, null, scan.FileSize, 0,
     false, false, ImmutableArray<PatchDiffHunk>.Empty, ImmutableArray<string>.Empty,
     scan.ReasonCode, scan.Message,
     scan.Architecture, scan.SignatureMatched, false, scan.SignatureState,
     scan.HasVaultBackup, scan.ExternalBackupState, scan.ExternalBackupPath
    );
   }

   var catalog = options.Catalog ?? PatchRuleCatalog.BuiltIn;
   PatchRule rule = !string.IsNullOrWhiteSpace(ruleId)
    ? catalog.Find(ruleId)
    : catalog.ForTarget(targetId).FirstOrDefault(r => scan.AvailableRules.Any(s => s.RuleId == r.Id && s.Compatible))
      ?? catalog.ForTarget(targetId).FirstOrDefault(r => r.Id == scan.ActiveRuleId)
      ?? catalog.ForTarget(targetId).FirstOrDefault();

   if (rule == null || rule.TargetId != targetId) {
    return new PatchDryRunPlan(
     false, targetId, ruleId, scan.TargetPath, scan.Version, scan.CurrentSha256, null, scan.FileSize, scan.FileSize,
     scan.RequiresElevation, false, ImmutableArray<PatchDiffHunk>.Empty, ImmutableArray<string>.Empty,
     PatcherCodes.NoVerifiedRuleForBuild, PatcherMessages.NoVerifiedRuleMessage,
     scan.Architecture, scan.SignatureMatched, false, scan.SignatureState,
     scan.HasVaultBackup, scan.ExternalBackupState, scan.ExternalBackupPath
    );
   }

   byte[] targetBytes;
   string actualSha;
   if (scannedBytes != null && !string.IsNullOrWhiteSpace(scan.CurrentSha256)) {
    targetBytes = scannedBytes;
    actualSha = scan.CurrentSha256;
   } else {
    try {
     targetBytes = PatcherNativeIo.ReadAllBytesSafe(scan.TargetPath, out actualSha);
    } catch (Exception ex) {
     return new PatchDryRunPlan(
      false, targetId, rule.Id, scan.TargetPath, scan.Version, scan.CurrentSha256, null, scan.FileSize, scan.FileSize,
      scan.RequiresElevation, ex is PatcherException pe && pe.Code == PatcherCodes.TargetInUse,
      ImmutableArray<PatchDiffHunk>.Empty, ImmutableArray<string>.Empty,
      ex is PatcherException pe2 ? pe2.Code : PatcherCodes.ReadFailed, ex.Message,
      scan.Architecture, scan.SignatureMatched, false, scan.SignatureState,
      scan.HasVaultBackup, scan.ExternalBackupState, scan.ExternalBackupPath
     );
    }
   }

   bool needPredicted = rule.Kind == PatchKind.TextReplace;
   var eval = PatchRuleEvaluator.Evaluate(rule, targetBytes, scan.Version, computePredictedBytes: needPredicted);
   if (!eval.Compatible && !eval.IsAlreadyPatched && !eval.IsPartial &&
       string.IsNullOrWhiteSpace(scan.Version) &&
       string.Equals(eval.ReasonCode, PatcherCodes.UnknownVersion, StringComparison.Ordinal) &&
       PatchTargetStatus.IsPatchedState(scan.State)) {
    var bytesCheck = PatchRuleEvaluator.EvaluateBytesOnly(rule, targetBytes, computePredictedBytes: false);
    if (bytesCheck.IsAlreadyPatched) {
     eval = bytesCheck;
    }
   }
   bool inUse = false;
   bool needsElev = scan.RequiresElevation;
   bool checkParentElectron = targetId == PatchTargetId.AntigravityIde || targetId == PatchTargetId.Antigravity;
   try {
    var probe = PatcherNativeIo.ProbeWriteAccess(scan.TargetPath);
    var running = PatcherNativeIo.FindRunningProcessesUsingPath(scan.TargetPath, includeParentElectronApp: checkParentElectron, includeUpdater: true);
    inUse = probe.InUse || running.Count > 0;
    needsElev = probe.NeedsElevation || scan.RequiresElevation;
   } catch (PatcherException pe) when (pe.Code == PatcherCodes.SymlinkOrReparseRejected) {
    return new PatchDryRunPlan(
     false, targetId, rule.Id, scan.TargetPath, scan.Version, actualSha, null, targetBytes.LongLength, targetBytes.LongLength,
     needsElev, inUse, ImmutableArray<PatchDiffHunk>.Empty, ImmutableArray<string>.Empty,
     pe.Code, pe.Message,
     scan.Architecture, scan.SignatureMatched, false, scan.SignatureState,
     scan.HasVaultBackup, scan.ExternalBackupState, scan.ExternalBackupPath, eval.SiteDiagnostics,
     scan.SignaturePublisher, scan.SignatureDetail
    );
   } catch (UnauthorizedAccessException) {
    needsElev = true;
   } catch (Exception ex) {
    System.Diagnostics.Trace.TraceWarning("PreviewDryRun probe failed: " + ex.GetType().Name);
   }
   var cacheDirs = GetElectronCacheDirs(targetId, options, scan.TargetPath).ToImmutableArray();

   if (eval.IsAlreadyPatched) {
    return new PatchDryRunPlan(
     true, targetId, rule.Id, scan.TargetPath, scan.Version, actualSha, actualSha,
     targetBytes.LongLength, targetBytes.LongLength, needsElev, inUse, ImmutableArray<PatchDiffHunk>.Empty, cacheDirs,
     PatcherCodes.AlreadyPatched,
     L.T("Байты обхода региона уже применены в файле; изменений при применении не требуется."),
     eval.Architecture, true, true, scan.SignatureState,
     scan.HasVaultBackup, scan.ExternalBackupState, scan.ExternalBackupPath, eval.SiteDiagnostics,
     scan.SignaturePublisher, scan.SignatureDetail
    );
   }

   if (!eval.Compatible || eval.IsPartial) {
    return new PatchDryRunPlan(
     false, targetId, rule.Id, scan.TargetPath, scan.Version, actualSha, null, targetBytes.LongLength, targetBytes.LongLength,
     needsElev, inUse, ImmutableArray<PatchDiffHunk>.Empty, cacheDirs,
     eval.ReasonCode, eval.Note,
     eval.Architecture, eval.SignatureMatched, false, scan.SignatureState,
     scan.HasVaultBackup, scan.ExternalBackupState, scan.ExternalBackupPath, eval.SiteDiagnostics,
     scan.SignaturePublisher, scan.SignatureDetail
    );
   }

   string predictedSha = eval.PredictedBytes != null
    ? PatcherNativeIo.Sha256Hex(eval.PredictedBytes)
    : ComputePatchedSha256(targetBytes, eval.Edits);
   long predictedLen = eval.PredictedBytes != null
    ? eval.PredictedBytes.LongLength
    : targetBytes.LongLength;

   return new PatchDryRunPlan(
    true, targetId, rule.Id, scan.TargetPath, scan.Version, actualSha, predictedSha,
    targetBytes.LongLength, predictedLen, needsElev, inUse, eval.Hunks, cacheDirs,
    PatcherCodes.DryRunReady,
    L.F("Готово к патчу: {0} изменений; предсказуемый SHA-256 вычислен без записи на диск.", eval.Hunks.Length),
    eval.Architecture, true, false, scan.SignatureState,
    scan.HasVaultBackup, scan.ExternalBackupState, scan.ExternalBackupPath, eval.SiteDiagnostics,
    scan.SignaturePublisher, scan.SignatureDetail
   );
  }

  public static async Task<PatchOperationResult> ApplyAsync(
   PatchTargetId targetId,
   string ruleId,
   string expectedOrigSha256 = null,
   PatchExecutionOptions options = null,
   CancellationToken cancellationToken = default
  ) {
   options ??= new PatchExecutionOptions();
   cancellationToken.ThrowIfCancellationRequested();

   var (scan, iso, vaultNeedsElevation, extraNeedsElevation) = await Task.Run(() => {
    var sc = PatchScanner.ScanTarget(targetId, ToScanOptions(options));
    var paths = PatcherIsolation.Resolve(options.FixtureRoot, options.VaultRoot, options.PendingRoot, options.ReceiptRoot, options.IncludeHostPaths, options.AllowElevation, sc.TargetPath, options.CallerUserProfileOverride, allowMissingVaultForReadOnly: true);
    bool vne = !paths.IsIsolatedMode && !Program.IsAdmin() && !PatchJournal.CanWriteVaultWithoutElevation(paths.VaultRoot);
    bool ene = !paths.IsIsolatedMode && !Program.IsAdmin() && string.IsNullOrWhiteSpace(options.GetTargetPathOverride(targetId)) && !sc.IsCustomPath && AdditionalCopiesRequireElevation(targetId, sc, options);
    return (sc, paths, vne, ene);
   }, cancellationToken).ConfigureAwait(false);
   string effectiveVault = iso.VaultRoot;
   bool hasExplicitOverride = !string.IsNullOrWhiteSpace(options.GetTargetPathOverride(targetId));
   bool primaryAlreadyPatched = PatchTargetStatus.IsPatchedState(scan.State) && (string.IsNullOrWhiteSpace(ruleId) || string.Equals(scan.ActiveRuleId, ruleId, StringComparison.Ordinal));
   bool primaryExternalWithSync = scan.State == PatchState.ExternalPatch && scan.CanSyncCopies && !hasExplicitOverride && !scan.IsCustomPath;
   if (primaryAlreadyPatched || primaryExternalWithSync) {
    var already = new PatchOperationResult(
     true, targetId, scan.State, PatcherCodes.AlreadyPatched,
     scan.State == PatchState.ExternalPatch
      ? L.T("Основная копия уже пропатчена (внешне).")
      : (scan.State == PatchState.PartialPatched
        ? L.T("Запасной патч уже применён частично (повторное применение не требуется).")
        : L.T("Цель уже пропатчена (повторное применение не требуется).")),
     scan.TargetPath, scan.ActiveRuleId ?? ruleId, scan.CurrentSha256, scan.CurrentSha256,
     0, false, false, PatcherMessages.ServerLimitationNote
    );
     if (!hasExplicitOverride && !scan.IsCustomPath && !scan.AdditionalPaths.IsDefaultOrEmpty && scan.AdditionalPaths.Length > 0 &&
         (scan.AdditionalCopies.IsDefaultOrEmpty || scan.HasUnpatchedAdditionalCopy)) {
      if ((extraNeedsElevation || vaultNeedsElevation) && !Program.IsAdmin()) {
       if (!iso.AllowElevation || iso.IsIsolatedMode) {
        return Fail(targetId, scan.State, PatcherCodes.ElevationRequired, L.T("Для изменения дополнительной копии требуются права администратора."), scan.TargetPath, ruleId, scan.CurrentSha256);
       }
       var elevSyncOpts = WithVaultRoot(options, effectiveVault);
       var elevSyncRes = await ElevateAsync("patcher-apply", targetId, scan.ActiveRuleId ?? ruleId, expectedOrigSha256 ?? scan.CurrentSha256, null, elevSyncOpts, cancellationToken, syncAdditionalCopies: true, callerUserProfile: Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), preState: scan.State, preScan: scan);
       if (elevSyncRes.Success && !elevSyncRes.CacheCleared && !string.IsNullOrWhiteSpace(elevSyncRes.TargetPath)) {
        bool userCleared = ClearElectronCaches(targetId, options, elevSyncRes.TargetPath, out string userCacheNote);
        if (userCleared || !string.IsNullOrEmpty(userCacheNote)) {
         elevSyncRes = elevSyncRes with { CacheCleared = userCleared, Message = elevSyncRes.Message + (string.IsNullOrEmpty(userCacheNote) ? "" : " " + userCacheNote) };
        }
       }
       PatchScanner.InvalidateScanCache(targetId);
       return elevSyncRes;
      }
      return await Task.Run(() => Apply(targetId, scan.ActiveRuleId ?? ruleId, expectedOrigSha256, options), cancellationToken).ConfigureAwait(false);
     }
     return already;
    }
    if (!scan.CanApply) {
     return Fail(targetId, scan.State, scan.ReasonCode ?? PatcherCodes.NoVerifiedRuleForBuild, scan.Message, scan.TargetPath, ruleId, scan.CurrentSha256);
    }

    if ((scan.RequiresElevation || vaultNeedsElevation || extraNeedsElevation) && !Program.IsAdmin()) {
     if (!iso.AllowElevation || iso.IsIsolatedMode) {
      return Fail(targetId, scan.State, PatcherCodes.ElevationRequired, L.T("Для изменения выбранной папки требуются права администратора."), scan.TargetPath, ruleId, scan.CurrentSha256);
     }
     var elevOpts = WithVaultRoot(options, effectiveVault);
     bool syncCopies = !hasExplicitOverride && !scan.IsCustomPath;
     string elevTargetOverride = hasExplicitOverride ? options.GetTargetPathOverride(targetId) : null;
     string callerProfile = syncCopies ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) : null;
     var elevRes = await ElevateAsync("patcher-apply", targetId, ruleId, expectedOrigSha256 ?? scan.CurrentSha256, elevTargetOverride, elevOpts, cancellationToken, syncAdditionalCopies: syncCopies, callerUserProfile: callerProfile, preState: scan.State, preScan: scan);
    if (elevRes.Success && !elevRes.CacheCleared && !string.IsNullOrWhiteSpace(elevRes.TargetPath)) {
     bool userCleared = ClearElectronCaches(targetId, options, elevRes.TargetPath, out string userCacheNote);
     if (userCleared || !string.IsNullOrEmpty(userCacheNote)) {
      elevRes = elevRes with { CacheCleared = userCleared, Message = elevRes.Message + (string.IsNullOrEmpty(userCacheNote) ? "" : " " + userCacheNote) };
     }
    }
    PatchScanner.InvalidateScanCache(targetId);
    return elevRes;
   }

   return await Task.Run(() => Apply(targetId, ruleId, expectedOrigSha256, options), cancellationToken);
  }

  public static async Task<PatchOperationResult> RestoreAsync(
   PatchTargetId targetId,
   PatchExecutionOptions options = null,
   CancellationToken cancellationToken = default
  ) {
   options ??= new PatchExecutionOptions();
   cancellationToken.ThrowIfCancellationRequested();

   var (scan, iso, vaultNeedsElevation, extraNeedsElevation) = await Task.Run(() => {
    var sc = PatchScanner.ScanTarget(targetId, ToScanOptions(options));
    var paths = PatcherIsolation.Resolve(options.FixtureRoot, options.VaultRoot, options.PendingRoot, options.ReceiptRoot, options.IncludeHostPaths, options.AllowElevation, sc.TargetPath, options.CallerUserProfileOverride, allowMissingVaultForReadOnly: true);
    bool vne = !paths.IsIsolatedMode && !Program.IsAdmin() && !PatchJournal.CanWriteVaultWithoutElevation(paths.VaultRoot);
    bool ene = !paths.IsIsolatedMode && !Program.IsAdmin() && string.IsNullOrWhiteSpace(options.GetTargetPathOverride(targetId)) && !sc.IsCustomPath && AdditionalCopiesRequireElevation(targetId, sc, options, checkRestore: true);
    return (sc, paths, vne, ene);
   }, cancellationToken).ConfigureAwait(false);
   string effectiveVault = iso.VaultRoot;
   bool hasExplicitOverride = !string.IsNullOrWhiteSpace(options.GetTargetPathOverride(targetId));
   if (scan.State == PatchState.NotInstalled) {
    return Fail(targetId, PatchState.NotInstalled, PatcherCodes.NotInstalled,
     L.T("Приложение не найдено в разрешённых папках."), null, null, null);
   }
   if (scan.ReasonCode == PatcherCodes.SymlinkOrReparseRejected) {
    return Fail(targetId, scan.State, PatcherCodes.SymlinkOrReparseRejected, scan.Message, scan.TargetPath, scan.ActiveRuleId, scan.CurrentSha256);
   }
   bool canRestoreExtras = scan.HasRestorableAdditionalCopy && !hasExplicitOverride && !scan.IsCustomPath;
   if (scan.State == PatchState.StaleAfterUpdate && scan.ReasonCode == PatcherCodes.StaleAfterUpdate && !canRestoreExtras) {
    return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.StaleAfterUpdate,
     string.IsNullOrWhiteSpace(scan.Message) ? L.T("Целевой файл изменился после патча (например, при обновлении приложения). Откат отклонён.") : scan.Message,
     scan.TargetPath, scan.ActiveRuleId, scan.CurrentSha256);
   }
   bool canRepeatRestored = scan.HasVaultBackup && scan.State == PatchState.Unpatched;
   if (!scan.CanRestore && !canRestoreExtras && !canRepeatRestored) {
    string failCode = (scan.State == PatchState.Unpatched || string.IsNullOrWhiteSpace(scan.ReasonCode))
     ? PatcherCodes.NoBackupAvailable
     : scan.ReasonCode;
    string failMsg = scan.State == PatchState.Unpatched || string.IsNullOrWhiteSpace(scan.Message)
     ? L.T("В хранилище нет резервной копии для восстановления.")
     : scan.Message;
    return Fail(targetId, scan.State, failCode,
     failMsg,
     scan.TargetPath, scan.ActiveRuleId, scan.CurrentSha256);
   }
   bool needsTargetWriteElevation = scan.RequiresElevation && (!canRepeatRestored || canRestoreExtras);
   if ((needsTargetWriteElevation || vaultNeedsElevation || extraNeedsElevation) && !Program.IsAdmin()) {
    if (!iso.AllowElevation || iso.IsIsolatedMode) {
     return Fail(targetId, scan.State, PatcherCodes.ElevationRequired, L.T("Для восстановления выбранной папки требуются права администратора."), scan.TargetPath, scan.ActiveRuleId, scan.CurrentSha256);
    }
    var elevOpts = WithVaultRoot(options, effectiveVault);
    bool syncCopies = !hasExplicitOverride && !scan.IsCustomPath;
    string elevTargetOverride = hasExplicitOverride ? options.GetTargetPathOverride(targetId) : null;
    string callerProfile = syncCopies ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) : null;
    var elevRes = await ElevateAsync("patcher-restore", targetId, null, null, elevTargetOverride, elevOpts, cancellationToken, syncAdditionalCopies: syncCopies, callerUserProfile: callerProfile, preState: scan.State, preScan: scan);
    if (elevRes.Success) {
     PatcherPendingLatch.ClearForTarget(targetId, iso.PendingRoot, iso.ReceiptRoot ?? new PatchJournal(effectiveVault).ReceiptsDirectory);
    }
    if (elevRes.Success && !elevRes.CacheCleared && !string.IsNullOrWhiteSpace(elevRes.TargetPath)) {
     bool userCleared = ClearElectronCaches(targetId, options, elevRes.TargetPath, out string userCacheNote);
     if (userCleared || !string.IsNullOrEmpty(userCacheNote)) {
      elevRes = elevRes with { CacheCleared = userCleared, Message = elevRes.Message + (string.IsNullOrEmpty(userCacheNote) ? "" : " " + userCacheNote) };
     }
    }
    PatchScanner.InvalidateScanCache(targetId);
    return elevRes;
   }

   return await Task.Run(() => Restore(targetId, options), cancellationToken);
  }

  public static PatchOperationResult Apply(
   PatchTargetId targetId,
   string ruleId,
   string expectedOrigSha256 = null,
   PatchExecutionOptions options = null
  ) {
   options ??= new PatchExecutionOptions();
   var scanOpts = ToScanOptions(options);
   var discovered = PatchScanner.DiscoverTarget(targetId, scanOpts, skipLargeGoScan: true);
   if (discovered.ReparseErrorPath != null) {
    return Fail(targetId, PatchState.IncompatibleVersion, PatcherCodes.SymlinkOrReparseRejected, L.F("Отклонён небезопасный путь (reparse point): {0}", discovered.ReparseErrorPath), null, ruleId, null);
   }
   if (discovered.Path == null) {
    return Fail(targetId, PatchState.NotInstalled, PatcherCodes.NotInstalled, L.T("Приложение не найдено в разрешённых папках."), null, ruleId, null);
   }

   ResolvedPatcherPaths iso;
   try {
    iso = PatcherIsolation.Resolve(options.FixtureRoot, options.VaultRoot, options.PendingRoot, options.ReceiptRoot, options.IncludeHostPaths, options.AllowElevation, discovered.Path, options.CallerUserProfileOverride);
   } catch (PatcherException ex) {
    return Fail(targetId, PatchState.IncompatibleVersion, ex.Code, ex.Message, discovered.Path, ruleId, null);
   }
   var journal = new PatchJournal(iso.VaultRoot);
   string receiptRoot = iso.ReceiptRoot ?? journal.ReceiptsDirectory;

   // F04 / G03: missing plan never silently authorizes all copies when a plan is required or inside an elevated worker.
   if ((options.RequireApprovedPlan || options.AdmittedReceipt != null) &&
       (options.ExpectedCopyPlan == null || options.ExpectedCopyPlan.Count == 0)) {
    return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
     L.T("Отсутствует подтверждённый план копий; требуется повторная проверка и новое согласие."), discovered.Path, ruleId, null);
   }
   if (options.ExpectedCopyPlan != null && options.ExpectedCopyPlan.Count == 0) {
    return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
     L.T("Подтверждённый план копий пуст; требуется повторная проверка и новое согласие."), discovered.Path, ruleId, null);
   }

   var latch = PatcherPendingLatch.InspectWithReceipt(iso.PendingRoot, receiptRoot, options.AdmittedReceipt, targetId: targetId);
   if (latch == PatcherPendingLatch.LatchState.Busy) {
    return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PendingOperationInProgress, L.T("Другая операция патчера ещё выполняется."), null, ruleId, null);
   }
   if (latch == PatcherPendingLatch.LatchState.Unresolved) {
    return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PendingOperationUnresolved, L.T("Предыдущая операция патчера завершилась без подтверждения; сначала выполните восстановление."), null, ruleId, null);
   }

   var catalog = options.Catalog ?? PatchRuleCatalog.BuiltIn;
   var rule = catalog.Find(ruleId);
   if (rule == null || rule.TargetId != targetId) {
    return Fail(targetId, PatchState.IncompatibleVersion, PatcherCodes.NoVerifiedRuleForBuild, PatcherMessages.NoVerifiedRuleMessage, discovered.Path, ruleId, null);
   }

   IDisposable lockHandle;
   try {
    lockHandle = journal.AcquireLock(options.LockTimeout);
   } catch (PatcherException ex) {
    return Fail(targetId, PatchState.Unpatched, ex.Code, ex.Message, discovered.Path, rule.Id, null);
   } catch (UnauthorizedAccessException) {
    return Fail(targetId, PatchState.Unpatched, PatcherCodes.ElevationRequired, L.T("Недостаточно прав для доступа к хранилищу патчера; требуется подтверждение UAC."), discovered.Path, rule.Id, null);
   }

   PatchOperationResult result;
   try {
    using (lockHandle) {
     // G03: verify Busy/Unresolved latch state under patcher.lock before any write.
     var lockedLatch = PatcherPendingLatch.InspectWithReceipt(iso.PendingRoot, receiptRoot, options.AdmittedReceipt, targetId: targetId);
     if (lockedLatch == PatcherPendingLatch.LatchState.Busy) {
      return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PendingOperationInProgress, L.T("Другая операция патчера ещё выполняется."), discovered.Path, rule.Id, null);
     }
     if (lockedLatch == PatcherPendingLatch.LatchState.Unresolved) {
      return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PendingOperationUnresolved, L.T("Предыдущая операция патчера завершилась без подтверждения; сначала выполните восстановление."), discovered.Path, rule.Id, null);
     }
     result = ApplyLocked();
    }
    if (ShouldSyncAdditionalCopies(targetId, options, discovered.IsCustomPath, discovered.AdditionalPaths)) {
     if (result.Success) {
      return SyncAdditionalCopiesApply(targetId, rule.Id, discovered.AdditionalPaths, options, result);
     }
     if (result.ReasonCode == PatcherCodes.ExternalPatchDetected && result.ResultingState == PatchState.ExternalPatch) {
      bool anyExtraUnpatched = false;
      foreach (string extra in discovered.AdditionalPaths) {
       if (string.IsNullOrWhiteSpace(extra)) continue;
       try {
        var stExtra = PatchScanner.ScanTarget(targetId, ToScanOptions(WithSiblingOverride(options, extra)));
        if (stExtra.State == PatchState.Unpatched && stExtra.CanApply) {
         anyExtraUnpatched = true;
         break;
        }
       } catch { }
      }
      if (anyExtraUnpatched) {
       var extPrimary = new PatchOperationResult(
        true, targetId, PatchState.ExternalPatch, PatcherCodes.AlreadyPatched,
        L.T("Основная копия уже пропатчена (внешне)."),
        discovered.Path, rule.Id, result.BeforeSha256, result.BeforeSha256, result.JournalGeneration,
        false, Program.IsAdmin(), PatcherMessages.ServerLimitationNote
       );
       return SyncAdditionalCopiesApply(targetId, rule.Id, discovered.AdditionalPaths, options, extPrimary);
      }
     }
    }
    return result;
   } finally {
    PatchScanner.InvalidateScanCache(targetId);
   }

   PatchOperationResult ApplyLocked() {
    byte[] origBytes;
    string origSha;
    try {
     origBytes = PatcherNativeIo.ReadAllBytesSafe(discovered.Path, out origSha);
    } catch (Exception ex) {
     return Fail(targetId, PatchState.RecoveryNeeded, ex is PatcherException pe ? pe.Code : PatcherCodes.ReadFailed, ex.Message, discovered.Path, rule.Id, null);
    }

    if (!string.IsNullOrWhiteSpace(expectedOrigSha256) &&
        !string.Equals(origSha, expectedOrigSha256.Trim(), StringComparison.OrdinalIgnoreCase)) {
     return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
      L.T("Файл изменился с момента сканирования; повторите анализ."), discovered.Path, rule.Id, origSha);
    }

    PatchJournalSnapshot snapshot;
    try {
     snapshot = journal.ReadSnapshotReadOnly();
    } catch (PatcherException ex) {
     return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message, discovered.Path, rule.Id, origSha);
    }

    string canonPlanPath = Path.GetFullPath(discovered.Path);
    var existingEntry = snapshot.Document.Entries.FirstOrDefault(e => string.Equals(e.TargetPath, canonPlanPath, StringComparison.OrdinalIgnoreCase));
    bool isElectronJs = PatchTargetCatalog.Get(targetId).IsElectronJs;
    PatchSignatureState origSigState = PatchSignatureState.NotApplicable;
    string origSigPublisher = null;
    bool sigInspected = isElectronJs;
    void EnsureOrigSigInspected() {
     if (sigInspected) return;
     (origSigState, _, origSigPublisher, _) = PatchScanner.InspectAuthenticodeEffective(discovered.Path);
     sigInspected = true;
    }

    string ResolveLiveVersionForApply() {
     string v = discovered.Version;
     if (string.IsNullOrWhiteSpace(v) && (targetId == PatchTargetId.Antigravity || targetId == PatchTargetId.CliAgy)) {
      v = PatchScanner.TryReadGoBuildInfoVersion(origBytes.AsSpan());
     }
     if (string.IsNullOrWhiteSpace(v) && targetId == PatchTargetId.CliAgy && iso.IncludeHostPaths) {
      v = PatchScanner.TryReadTwinCliManifestVersion(discovered.Path, origBytes, currentSha: origSha, callerUserProfileOverride: iso.CallerUserProfileOverride);
     }
     if (string.IsNullOrWhiteSpace(v)) {
      var matchedEntry = (existingEntry != null && !string.IsNullOrWhiteSpace(existingEntry.Version) &&
          string.Equals(origSha, existingEntry.OrigHash, StringComparison.OrdinalIgnoreCase))
       ? existingEntry
       : PatchScanner.FindJournalVersionByHash(journal, targetId, origSha);
      v = matchedEntry?.Version;
     }
     if (string.IsNullOrWhiteSpace(v) && targetId == PatchTargetId.CliAgy && iso.IncludeHostPaths) {
      EnsureOrigSigInspected();
      if (origSigState == PatchSignatureState.Valid) {
       v = PatchScanner.TryReadSignedCliVersion(discovered.Path, origSigState, origBytes, origSha);
      }
     }
     return v;
    }

    bool primaryInPlan = options.ExpectedCopyPlan == null || options.ExpectedCopyPlan.ContainsKey(canonPlanPath);
    if (existingEntry != null && existingEntry.Phase == "Patched" && string.Equals(origSha, existingEntry.PatchedHash, StringComparison.OrdinalIgnoreCase)) {
     if (!primaryInPlan) {
      if (!VerifyApprovedCopySetUnderLock(targetId, discovered, isRestore: false, rule.Id, options, journal, origSha, ResolveLiveVersionForApply(), out string syncPlanErr)) {
       return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
        L.T("План патча устарел: ") + syncPlanErr, discovered.Path, rule.Id, origSha, snapshot.Generation);
      }
     } else if (options.ExpectedCopyPlan != null) {
      return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
       L.T("План патча устарел (основная копия уже изменена). Повторите проверку и подтвердите новый план."), discovered.Path, rule.Id, origSha, snapshot.Generation);
     }
     if (string.IsNullOrWhiteSpace(existingEntry.RuleId) || string.Equals(existingEntry.RuleId, rule.Id, StringComparison.Ordinal)) {
      var existingRuleCheck = PatchRuleEvaluator.EvaluateBytesOnly(rule, origBytes, computePredictedBytes: false);
      if (existingRuleCheck.IsAlreadyPatched) {
       var existingState = rule.IsFallback ? PatchState.PartialPatched : PatchState.Patched;
       return new PatchOperationResult(
        true, targetId, existingState, PatcherCodes.AlreadyPatched,
        rule.IsFallback
         ? L.T("Запасной патч уже применён частично; файл и резервная копия не изменялись.")
         : L.T("Цель уже пропатчена; файл и резервная копия не изменялись."),
        discovered.Path, existingEntry.RuleId ?? rule.Id, origSha, origSha,
        snapshot.Generation, false, Program.IsAdmin(), PatcherMessages.ServerLimitationNote
       );
      }
     }
     return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PartialPatchDetected,
      L.T("Обнаружен прежний неполный патч AGDNS; нажмите «Восстановить частичный патч», затем примените обновлённый патч."),
      discovered.Path, rule.Id, origSha, snapshot.Generation);
    }

    if (existingEntry != null && (existingEntry.Phase == "Applying" || existingEntry.Phase == "Restoring" || existingEntry.Phase == "Failed")) {
     return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PendingOperationUnresolved,
      L.T("Обнаружена незавершённая транзакция в журнале; сначала выполните восстановление."), discovered.Path, rule.Id, origSha);
    }

    string effectiveVersion = ResolveLiveVersionForApply();

    // F04 / G03: verify full approved plan (set membership + path, SHA, VERSION, and rule on ALL copies) UNDER lock before first write.
    if (options.ExpectedCopyPlan != null) {
     if (!VerifyApprovedCopySetUnderLock(targetId, discovered, isRestore: false, rule.Id, options, journal, origSha, effectiveVersion, out string planErr)) {
      return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
       L.T("План патча устарел (изменились набор копий, путь, версия, хеш или правило). Повторите проверку и подтвердите новый план. ") + planErr,
       discovered.Path, rule.Id, origSha, snapshot.Generation);
     }
     if (primaryInPlan &&
         !ValidateBoundCopyEntry(canonPlanPath, origSha, effectiveVersion, rule.Id, isRestore: false, options.ExpectedCopyPlan, out string entryErr)) {
      return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
       L.T("План патча устарел (изменились путь, версия, хеш или правило). Повторите проверку и подтвердите новый план. ") + entryErr,
       discovered.Path, rule.Id, origSha, snapshot.Generation);
     }
    }

    var eval = PatchRuleEvaluator.Evaluate(rule, origBytes, effectiveVersion);
    if (options.ExpectedCopyPlan == null &&
        !eval.Compatible && !eval.IsAlreadyPatched && !eval.IsPartial &&
        ShouldSyncAdditionalCopies(targetId, options, discovered.IsCustomPath, discovered.AdditionalPaths)) {
     foreach (var alt in catalog.ForTarget(targetId)) {
      if (string.Equals(alt.Id, rule.Id, StringComparison.Ordinal)) continue;
      var altEval = PatchRuleEvaluator.Evaluate(alt, origBytes, effectiveVersion);
      if (altEval.Compatible && !altEval.IsAlreadyPatched && !altEval.IsPartial) {
       rule = alt;
       eval = altEval;
       break;
      }
     }
    }
    if (eval.IsAlreadyPatched) {
     return Fail(targetId, PatchState.ExternalPatch, PatcherCodes.ExternalPatchDetected,
      L.T("Обнаружена внешняя модификация вне хранилища AGDNS; применение и откат без резервной копии невозможны."),
      discovered.Path, rule.Id, origSha, snapshot.Generation);
    }
    if (!eval.Compatible || eval.IsPartial || eval.PredictedBytes == null) {
     return Fail(targetId, eval.IsPartial ? PatchState.StaleAfterUpdate : PatchState.IncompatibleVersion, eval.ReasonCode, eval.Note, discovered.Path, rule.Id, origSha);
    }

    if (rule.Kind == PatchKind.BinaryFixedLength && eval.PredictedBytes.LongLength != origBytes.LongLength) {
     return Fail(targetId, PatchState.IncompatibleVersion, PatcherCodes.InvalidRule, L.T("Нарушена инвариантность длины бинарного патча."), discovered.Path, rule.Id, origSha);
    }

    // Check running processes, file-in-use, and ACL requirements BEFORE creating vault backup or mutating journal.
    try {
     var running = PatcherNativeIo.FindRunningProcessDetailsUsingPath(discovered.Path, includeParentElectronApp: targetId == PatchTargetId.AntigravityIde || targetId == PatchTargetId.Antigravity, includeUpdater: true);
     if (running.Count > 0) {
      return Fail(targetId, PatchState.Unpatched, PatcherCodes.TargetInUse,
       L.F("Приложение запущено или обновляется ({0}). Закройте его и повторите.", PatcherNativeIo.FormatRunningProcessList(running)), discovered.Path, rule.Id, origSha);
     }
     var probe = PatcherNativeIo.ProbeWriteAccess(discovered.Path);
     if (probe.InUse) {
      return Fail(targetId, PatchState.Unpatched, PatcherCodes.TargetInUse,
       L.T("Целевой файл используется запущенным процессом. Закройте приложение и повторите."), discovered.Path, rule.Id, origSha);
     }
     if (probe.NeedsElevation) {
      return Fail(targetId, PatchState.Unpatched, PatcherCodes.ElevationRequired,
       L.T("Недостаточно прав для записи в папку приложения; требуется подтверждение UAC."), discovered.Path, rule.Id, origSha);
     }
    } catch (PatcherException ex) {
     return Fail(targetId, PatchState.Unpatched, ex.Code, ex.Message, discovered.Path, rule.Id, origSha);
    } catch (UnauthorizedAccessException) {
     return Fail(targetId, PatchState.Unpatched, PatcherCodes.ElevationRequired,
      L.T("Недостаточно прав для записи в папку приложения; требуется подтверждение UAC."), discovered.Path, rule.Id, origSha);
    }

    string predictedSha = PatcherNativeIo.Sha256Hex(eval.PredictedBytes);
    string nowUtc = DateTimeOffset.UtcNow.ToString("O");

    // 1. Store verified original backup inside vault (never .bak next to target).
    try {
     journal.StoreBackup(origBytes, origSha);
    } catch (PatcherException ex) {
     PatchState st = ex.Code == PatcherCodes.InsufficientSpace ? PatchState.Unpatched : PatchState.RecoveryNeeded;
     return Fail(targetId, st, ex.Code, ex.Message, discovered.Path, rule.Id, origSha);
    }

    // Record original Authenticode metadata before replacing target bytes so post-patch scans report publisher accurately.
    if (!isElectronJs && !sigInspected) {
     EnsureOrigSigInspected();
    }

    // 2. Journal "Applying" via CAS before touching target.
    var applyingEntry = new PatchJournalEntry {
     TargetId = targetId,
     TargetPath = Path.GetFullPath(discovered.Path),
     Phase = "Applying",
     RuleId = rule.Id,
     Version = effectiveVersion,
     OrigHash = origSha,
     PatchedHash = predictedSha,
     OrigSize = origBytes.LongLength,
     PatchedSize = eval.PredictedBytes.LongLength,
     CreatedUtc = existingEntry?.CreatedUtc ?? nowUtc,
     UpdatedUtc = nowUtc,
     LastErrorCode = null,
     OrigSignatureState = isElectronJs ? null : origSigState.ToString(),
     OrigSigner = origSigPublisher
    };

    try {
     snapshot = journal.CommitCas(snapshot, doc => PatchJournal.UpsertEntry(doc, applyingEntry));
    } catch (PatcherException ex) {
     return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message, discovered.Path, rule.Id, origSha);
    }

    // 3. Optional test fault hook before atomic replace.
    try {
     options.BeforeAtomicReplaceTestHook?.Invoke(journal, applyingEntry);
    } catch (Exception ex) {
     return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PostWriteVerifyFailed, ex.Message, discovered.Path, rule.Id, origSha, snapshot.Generation);
    }

    // 4. Atomic write in target dir -> Flush(true) -> temp SHA-256 verify -> expected-destination CAS -> File.Replace.
    try {
     PatcherNativeIo.AtomicWriteNewOrReplace(
      discovered.Path, eval.PredictedBytes, predictedSha, options.BeforeReplaceTestHook,
      expectedDestinationSha256: origSha, requireExistingDestination: true,
      beforeReplaceAttemptTestHook: options.BeforeReplaceAttemptTestHook,
      retainPreviousOnMismatch: true
#if TESTS
      , afterDestShaCheckBeforeReplaceTestHook: options.AfterDestShaCheckBeforeReplaceTestHook
      , readbackFaultTestHook: options.ReadbackFaultTestHook
#endif
     );
    } catch (PatcherException ex) when (ex.Code == PatcherCodes.TargetInUse || ex.Code == PatcherCodes.PostWriteVerifyFailed || ex.Code == PatcherCodes.InsufficientSpace || ex.Code == PatcherCodes.TargetChangedSinceScan) {
     // F03: once File.Replace ran (or outcome is uncertain), never roll back journal intent or auto-overwrite.
     if (PatcherNativeIo.IsPostReplaceError(ex)) {
      return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message, discovered.Path, rule.Id, origSha, snapshot.Generation);
     }
     // Target was not replaced; roll back Applying phase cleanly if disk file is unchanged.
     bool unchanged = false;
     // Safe: if re-hashing fails, unchanged stays false so Applying remains fail-closed as RecoveryNeeded.
     try { string diskSha = PatcherNativeIo.ComputeSha256Safe(discovered.Path); unchanged = string.Equals(diskSha, origSha, StringComparison.OrdinalIgnoreCase); } catch { }
     if (unchanged) {
      bool journalReverted = false;
      string revertErr = null;
      try {
       snapshot = journal.CommitCas(snapshot, doc => {
        if (existingEntry != null) PatchJournal.UpsertEntry(doc, existingEntry);
        else doc.Entries.RemoveAll(e => string.Equals(e.TargetPath, applyingEntry.TargetPath, StringComparison.OrdinalIgnoreCase));
       });
       journalReverted = true;
      } catch (Exception jex) {
       revertErr = jex is PatcherException pe ? pe.Code : jex.GetType().Name;
      }
      if (!journalReverted) {
       return Fail(targetId, PatchState.RecoveryNeeded, ex.Code,
        ex.Message + " [" + revertErr + "]", discovered.Path, rule.Id, origSha, snapshot.Generation);
      }
      return Fail(targetId, PatchState.Unpatched, ex.Code, ex.Message, discovered.Path, rule.Id, origSha, snapshot.Generation);
     }
     return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message, discovered.Path, rule.Id, origSha, snapshot.Generation);
    } catch (UnauthorizedAccessException) {
     bool unchanged = false;
     // Safe: if re-hashing fails, unchanged stays false so Applying remains fail-closed as RecoveryNeeded.
     try { string diskSha = PatcherNativeIo.ComputeSha256Safe(discovered.Path); unchanged = string.Equals(diskSha, origSha, StringComparison.OrdinalIgnoreCase); } catch { }
     bool likelyAvBlock = Program.IsAdmin() || PatcherNativeIo.CurrentUserCanWritePath(discovered.Path);
     if (unchanged) {
      bool journalReverted = false;
      string revertErr = null;
      try {
       snapshot = journal.CommitCas(snapshot, doc => {
        if (existingEntry != null) PatchJournal.UpsertEntry(doc, existingEntry);
        else doc.Entries.RemoveAll(e => string.Equals(e.TargetPath, applyingEntry.TargetPath, StringComparison.OrdinalIgnoreCase));
       });
       journalReverted = true;
      } catch (Exception jex) {
       revertErr = jex is PatcherException pe ? pe.Code : jex.GetType().Name;
      }
      string baseMsg = likelyAvBlock
       ? L.T("Доступ к записи заблокирован системой или антивирусом. Проверьте защиту от программ-вымогателей и повторите.")
       : L.T("Нет прав записи; требуется UAC.");
      if (!journalReverted) {
       return Fail(targetId, PatchState.RecoveryNeeded, likelyAvBlock ? PatcherCodes.WriteBlockedBySecurity : PatcherCodes.ElevationRequired,
        baseMsg + " [" + revertErr + "]", discovered.Path, rule.Id, origSha, snapshot.Generation);
      }
      return Fail(targetId, PatchState.Unpatched, likelyAvBlock ? PatcherCodes.WriteBlockedBySecurity : PatcherCodes.ElevationRequired,
       baseMsg, discovered.Path, rule.Id, origSha, snapshot.Generation);
     }
     return Fail(targetId, PatchState.RecoveryNeeded, likelyAvBlock ? PatcherCodes.WriteBlockedBySecurity : PatcherCodes.ElevationRequired,
      likelyAvBlock
       ? L.T("Запись заблокирована системой или антивирусом после начала изменения файла; используйте восстановление.")
       : L.T("Нет прав записи после начала изменения файла; используйте восстановление."),
      discovered.Path, rule.Id, origSha, snapshot.Generation);
    } catch (Exception ex) {
     return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PostWriteVerifyFailed, ex.Message, discovered.Path, rule.Id, origSha, snapshot.Generation);
    }

    // O3-04 fault seam: crash after the atomic replace but before post-write verification
    // and the terminal Patched commit. Journal stays Applying; Restore heals from the vault.
    try {
     options.AfterReplaceBeforeCommitTestHook?.Invoke(journal, applyingEntry);
    } catch (Exception ex) {
     return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PostWriteVerifyFailed, ex.Message, discovered.Path, rule.Id, origSha, snapshot.Generation);
    }

    // 5. Post-write verification: AtomicWriteNewOrReplace already verified on-disk readback SHA-256
    // == predictedSha under retainPreviousOnMismatch=true. Only re-hash here when a test hook runs after replace.
    if (options.AfterReplaceBeforeCommitTestHook != null) {
     try {
      string actualSha = null;
      Exception lastReadEx = null;
      for (int attempt = 0; attempt < 3; attempt++) {
       try {
        actualSha = PatcherNativeIo.ComputeSha256Safe(discovered.Path);
        lastReadEx = null;
        break;
       } catch (Exception rex) when (attempt < 2 && (rex is IOException || rex is UnauthorizedAccessException)) {
        lastReadEx = rex;
        Thread.Sleep(50 * (attempt + 1));
       }
      }
      if (lastReadEx != null) throw lastReadEx;
      if (!string.Equals(actualSha, predictedSha, StringComparison.OrdinalIgnoreCase)) {
       // Attempt immediate verified rollback from vault backup only if disk still matches what we wrote.
       bool rolledBack = TryEmergencyRollback(discovered.Path, origSha, predictedSha, journal, snapshot, out string rbErr);
       return Fail(targetId, rolledBack ? PatchState.Unpatched : PatchState.RecoveryNeeded, PatcherCodes.PostWriteVerifyFailed,
        L.T("Проверка файла после записи не пройдена.") + (string.IsNullOrEmpty(rbErr) ? "" : " [" + rbErr + "]"), discovered.Path, rule.Id, origSha, snapshot.Generation);
      }
     } catch (Exception ex) {
      bool rolledBack = TryEmergencyRollback(discovered.Path, origSha, predictedSha, journal, snapshot, out string rbErr);
      return Fail(targetId, rolledBack ? PatchState.Unpatched : PatchState.RecoveryNeeded, PatcherCodes.PostWriteVerifyFailed,
       ex.Message + (string.IsNullOrEmpty(rbErr) ? "" : " [" + rbErr + "]"), discovered.Path, rule.Id, origSha, snapshot.Generation);
     }
    }

    // 6. Electron compile-cache cleanup on JS targets.
    bool cacheCleared = ClearElectronCaches(targetId, options, discovered.Path, out string cacheNote);

    // 7. Commit terminal "Patched" receipt via CAS. A fallback-only rule records the same
    // journal phase for restore compatibility but is reported as PartialPatched (R-P1).
    var patchedEntry = PatchJournal.CloneEntry(applyingEntry);
    patchedEntry.Phase = "Patched";
    patchedEntry.UpdatedUtc = DateTimeOffset.UtcNow.ToString("O");
    patchedEntry.LastErrorCode = null;
    try {
     snapshot = journal.CommitCas(snapshot, doc => PatchJournal.UpsertEntry(doc, patchedEntry));
    } catch (PatcherException ex) {
     return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message, discovered.Path, rule.Id, origSha, snapshot.Generation);
    }

    bool fallbackApplied = rule.IsFallback;
    PatchState finalState = fallbackApplied ? PatchState.PartialPatched : PatchState.Patched;
    string finalMessage = fallbackApplied
     ? L.T("Запасной патч переименования поля применён частично: основные кодовые гейты не подтверждены; SHA-256 проверен.")
     : L.T("Патч успешно применён и подтверждён проверкой SHA-256.");
    return new PatchOperationResult(
     true, targetId, finalState, fallbackApplied ? PatcherCodes.PartialPatchApplied : PatcherCodes.Applied,
     finalMessage + (string.IsNullOrEmpty(cacheNote) ? "" : " " + cacheNote),
     discovered.Path, rule.Id, origSha, predictedSha, snapshot.Generation,
     cacheCleared, Program.IsAdmin(), PatcherMessages.ServerLimitationNote
    );
   }
  }

  static bool AdditionalCopiesRequireElevation(PatchTargetId targetId, PatchTargetStatus scan, PatchExecutionOptions options, bool checkRestore = false) {
   if (scan == null || scan.AdditionalPaths.IsDefaultOrEmpty || scan.AdditionalPaths.Length == 0) return false;
   if (!scan.AdditionalCopies.IsDefaultOrEmpty) {
    foreach (var copy in scan.AdditionalCopies) {
     if (checkRestore ? copy.CanRestore : (copy.State == PatchState.Unpatched && copy.CanApply)) {
      string ev = PatchJournal.ResolveEffectiveVaultRoot(options.VaultRoot, copy.Path, options.CallerUserProfileOverride);
      if (copy.RequiresElevation || !PatchJournal.CanWriteVaultWithoutElevation(ev)) return true;
     }
    }
    return false;
   }
   foreach (string extra in scan.AdditionalPaths) {
    if (string.IsNullOrWhiteSpace(extra)) continue;
    try {
     var st = PatchScanner.ScanTarget(targetId, ToScanOptions(WithSiblingOverride(options, extra)));
     if (checkRestore ? st.CanRestore : (st.State == PatchState.Unpatched)) {
      string ev = PatchJournal.ResolveEffectiveVaultRoot(options.VaultRoot, extra, options.CallerUserProfileOverride);
      if (st.RequiresElevation || !PatchJournal.CanWriteVaultWithoutElevation(ev)) return true;
     }
    } catch { }
   }
   return false;
  }

  static bool ShouldSyncAdditionalCopies(PatchTargetId targetId, PatchExecutionOptions options, bool isCustomPath, ImmutableArray<string> additionalPaths) {
   if (!string.IsNullOrWhiteSpace(options.GetTargetPathOverride(targetId)) || isCustomPath ||
       additionalPaths.IsDefaultOrEmpty || additionalPaths.Length == 0) {
    return false;
   }
   // Inside an admitted elevated worker, additional-copy sync must be explicitly authorized via SyncAdditionalCopies (--sync-copies).
   if (options.AdmittedReceipt != null && !options.SyncAdditionalCopies) {
    return false;
   }
   return true;
  }

  static PatchExecutionOptions WithSiblingOverride(PatchExecutionOptions options, string path) => new PatchExecutionOptions {
   FixtureRoot = options.FixtureRoot,
   VaultRoot = options.VaultRoot,
   PendingRoot = options.PendingRoot,
   ReceiptRoot = options.ReceiptRoot,
   CacheRootsOverride = options.CacheRootsOverride,
   IncludeHostPaths = options.IncludeHostPaths,
   AllowElevation = false,
   Catalog = options.Catalog,
   LockTimeout = options.LockTimeout,
   BeforeReplaceTestHook = options.BeforeReplaceTestHook,
   BeforeReplaceAttemptTestHook = options.BeforeReplaceAttemptTestHook,
   AfterReplaceBeforeCommitTestHook = options.AfterReplaceBeforeCommitTestHook,
#if TESTS
   AfterDestShaCheckBeforeReplaceTestHook = options.AfterDestShaCheckBeforeReplaceTestHook,
   ReadbackFaultTestHook = options.ReadbackFaultTestHook,
#endif
   ExpectedCopyPlan = options.ExpectedCopyPlan,
   RequireApprovedPlan = options.RequireApprovedPlan,
   SkipCopySetMembershipCheck = true,
   AdmittedReceipt = options.AdmittedReceipt,
   SyncAdditionalCopies = false,
   CallerUserProfileOverride = options.CallerUserProfileOverride,
   TargetPathOverride = path
  };

  static string NormalizePlanVersion(string version) => string.IsNullOrWhiteSpace(version) ? "" : version.Trim();

  static bool ValidateBoundCopyEntry(
   string canonicalPath,
   string actualSha,
   string actualVersion,
   string actualRuleId,
   bool isRestore,
   IReadOnlyDictionary<string, (string Sha256, string Version, string RuleId)> plan,
   out string reason
  ) {
   reason = null;
   if (plan == null) return true;
   if (!plan.TryGetValue(canonicalPath, out var bound)) {
    reason = "copy not in approved plan: " + FormatCopyShortLabel(canonicalPath);
    return false;
   }
   if (!string.Equals(actualSha, (bound.Sha256 ?? "").Trim(), StringComparison.OrdinalIgnoreCase)) {
    reason = "SHA-256 changed: " + FormatCopyShortLabel(canonicalPath);
    return false;
   }
   if (!string.Equals(NormalizePlanVersion(actualVersion), NormalizePlanVersion(bound.Version), StringComparison.Ordinal)) {
    reason = $"version changed ({NormalizePlanVersion(bound.Version)} -> {NormalizePlanVersion(actualVersion)}): " + FormatCopyShortLabel(canonicalPath);
    return false;
   }
   string boundRule = (bound.RuleId ?? "").Trim();
   string liveRule = (actualRuleId ?? "").Trim();
   if (isRestore) {
    if (!string.Equals(liveRule, boundRule, StringComparison.Ordinal)) {
     reason = $"rule changed ({boundRule} -> {liveRule}): " + FormatCopyShortLabel(canonicalPath);
     return false;
    }
   } else {
    if (string.IsNullOrEmpty(boundRule) || !string.Equals(liveRule, boundRule, StringComparison.Ordinal)) {
     reason = $"rule changed ({boundRule} -> {liveRule}): " + FormatCopyShortLabel(canonicalPath);
     return false;
    }
   }
   return true;
  }

  static bool VerifyApprovedCopySetUnderLock(
   PatchTargetId targetId,
   DiscoveredTarget discovered,
   bool isRestore,
   string primaryRuleId,
   PatchExecutionOptions options,
   PatchJournal journal,
   string primarySha,
   string primaryVersion,
   out string failReason
  ) {
   failReason = null;
   var plan = options.ExpectedCopyPlan;
   if (plan == null) return true;
   if (plan.Count == 0) {
    failReason = "approved copy plan is empty";
    return false;
   }
   if (options.SkipCopySetMembershipCheck) return true;

   string primaryCanon = Path.GetFullPath(discovered.Path);
   bool syncExtras = ShouldSyncAdditionalCopies(targetId, options, discovered.IsCustomPath, discovered.AdditionalPaths);
   var livePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { primaryCanon };
   if (syncExtras) {
    foreach (string extra in discovered.AdditionalPaths) {
     if (string.IsNullOrWhiteSpace(extra)) continue;
     livePaths.Add(Path.GetFullPath(extra));
    }
   }

   // 1. Refuse disappeared copies (every copy in the approved plan must still be discovered and exist on disk).
   foreach (var kv in plan) {
    string p = Path.GetFullPath(kv.Key);
    if (!livePaths.Contains(p) || !File.Exists(p)) {
     failReason = "approved copy disappeared: " + FormatCopyShortLabel(p);
     return false;
    }
   }

   // 2. Refuse newly discovered actionable copies (e.g. A -> A+B after consent).
   if (syncExtras) {
    foreach (string extra in discovered.AdditionalPaths) {
     if (string.IsNullOrWhiteSpace(extra)) continue;
     string extraCanon = Path.GetFullPath(extra);
     if (plan.ContainsKey(extraCanon)) continue;
     PatchTargetStatus extraSt;
     try {
      extraSt = PatchScanner.ScanTarget(targetId, ToScanOptions(WithSiblingOverride(options, extraCanon)));
     } catch (Exception ex) {
      failReason = "new copy appeared and could not be inspected: " + FormatCopyShortLabel(extraCanon) + " (" + ex.Message + ")";
      return false;
     }
     bool actionable = isRestore
      ? (extraSt.CanRestore || extraSt.State == PatchState.RecoveryNeeded)
      : (extraSt.State == PatchState.Unpatched || extraSt.State == PatchState.RecoveryNeeded || extraSt.State == PatchState.StaleAfterUpdate || extraSt.CanApply);
     if (actionable) {
      failReason = "new copy added after consent: " + FormatCopyShortLabel(extraCanon);
      return false;
     }
    }
   }

   // 3. Pre-verify every approved copy (primary + secondary) for exact path, SHA-256, version, and rule BEFORE the first write.
   foreach (var kv in plan) {
    string copyCanon = Path.GetFullPath(kv.Key);
    if (string.Equals(copyCanon, primaryCanon, StringComparison.OrdinalIgnoreCase)) {
     if (!ValidateBoundCopyEntry(copyCanon, primarySha, primaryVersion, primaryRuleId, isRestore, plan, out failReason)) {
      return false;
     }
     continue;
    }
    PatchTargetStatus copySt;
    try {
     copySt = PatchScanner.ScanTarget(targetId, ToScanOptions(WithSiblingOverride(options, copyCanon)));
    } catch (Exception ex) {
     failReason = "approved copy unreadable: " + FormatCopyShortLabel(copyCanon) + " (" + ex.Message + ")";
     return false;
    }
    if (copySt == null || copySt.State == PatchState.NotInstalled || string.IsNullOrWhiteSpace(copySt.CurrentSha256)) {
     failReason = "approved copy missing or unreadable: " + FormatCopyShortLabel(copyCanon);
     return false;
    }
    string copyRule = isRestore ? copySt.ActiveRuleId : kv.Value.RuleId;
    if (!ValidateBoundCopyEntry(copyCanon, copySt.CurrentSha256, copySt.Version, copyRule, isRestore, plan, out failReason)) {
     return false;
    }
    if (!isRestore) {
     if (copySt.State != PatchState.Unpatched || !copySt.CanApply) {
      failReason = "approved copy state changed: " + FormatCopyShortLabel(copyCanon);
      return false;
     }
     bool ruleCompat = !copySt.AvailableRules.IsDefaultOrEmpty &&
      copySt.AvailableRules.Any(r => string.Equals(r.RuleId, copyRule, StringComparison.Ordinal) && r.Compatible);
     if (!ruleCompat) {
      failReason = "approved rule is no longer compatible for copy: " + FormatCopyShortLabel(copyCanon);
      return false;
     }
    }
   }
   return true;
  }

  internal static string FormatCopyShortLabel(string fullPath) {
   if (string.IsNullOrWhiteSpace(fullPath)) return "";
   try {
    string[] parts = Path.GetFullPath(fullPath).Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
    if (parts.Length >= 3) return parts[^3] + "\\" + parts[^2] + "\\" + parts[^1];
    if (parts.Length == 2) return parts[0] + "\\" + parts[1];
    return parts.Length == 1 ? parts[0] : fullPath;
   } catch {
    return Path.GetFileName(fullPath);
   }
  }

  static PatchCopyOutcome ToCopyOutcome(PatchOperationResult r) => new PatchCopyOutcome(
   r.TargetPath, r.Success, r.ResultingState, r.ReasonCode, r.BeforeSha256, r.AfterSha256, r.RuleId, r.Message
  );

  static PatchOperationResult FinalizeMultiCopyResult(PatchOperationResult primary, List<PatchCopyOutcome> outcomes, int synced, List<string> notes) {
   var copyArray = outcomes.ToImmutableArray();
   var failed = outcomes.Where(o => !o.Success).ToList();
   string suffix = (synced > 0 ? L.F(" (синхронизировано доп. копий: {0})", synced) : "") +
                   (notes.Count > 0 ? L.F(" (доп. копии: {0})", string.Join("; ", notes)) : "");
   if (failed.Count > 0) {
    var firstFail = failed[0];
    PatchState worstState = failed.Any(f => f.ResultingState == PatchState.RecoveryNeeded)
     ? PatchState.RecoveryNeeded
     : failed.Any(f => f.ResultingState == PatchState.StaleAfterUpdate)
      ? PatchState.StaleAfterUpdate
      : firstFail.ResultingState;
    return primary with {
     Success = false,
     ResultingState = worstState,
     ReasonCode = firstFail.ReasonCode,
     Message = primary.Message + suffix,
     CopyResults = copyArray
    };
   }
   bool anyPartial = outcomes.Any(o => o.ResultingState == PatchState.PartialPatched);
   if (primary.ReasonCode == PatcherCodes.AlreadyPatched && synced > 0) {
    return primary with {
     ResultingState = anyPartial ? PatchState.PartialPatched : primary.ResultingState,
     ReasonCode = anyPartial ? PatcherCodes.PartialPatchApplied : PatcherCodes.Applied,
     Message = anyPartial
      ? L.F("Дополнительные копии синхронизированы ({0}): запасной патч применён частично.", synced)
      : L.F("Дополнительные копии синхронизированы ({0}): патч применён и проверен по SHA-256.", synced),
     CopyResults = copyArray
    };
   }
   if (anyPartial && primary.ResultingState != PatchState.PartialPatched) {
    return primary with {
     ResultingState = PatchState.PartialPatched,
     ReasonCode = PatcherCodes.PartialPatchApplied,
     Message = primary.Message + suffix + " " + L.T("(не все копии покрыты основным правилом — частичный результат)"),
     CopyResults = copyArray
    };
   }
   return primary with {
    Message = string.IsNullOrEmpty(suffix) ? primary.Message : primary.Message + suffix,
    CopyResults = copyArray
   };
  }

  static PatchOperationResult SyncAdditionalCopiesApply(
   PatchTargetId targetId,
   string ruleId,
   ImmutableArray<string> extras,
   PatchExecutionOptions options,
   PatchOperationResult primary
  ) {
   int synced = 0;
   var notes = new List<string>();
   var outcomes = new List<PatchCopyOutcome> { ToCopyOutcome(primary) };
   foreach (string extra in extras) {
    if (string.IsNullOrWhiteSpace(extra)) continue;
    if (options.ExpectedCopyPlan != null && !options.ExpectedCopyPlan.ContainsKey(Path.GetFullPath(extra))) {
     // F04 / G03: refuse newly discovered actionable copies instead of silently skipping.
     try {
      var extraCheck = PatchScanner.ScanTarget(targetId, ToScanOptions(WithSiblingOverride(options, extra)));
      if (extraCheck.State == PatchState.Unpatched || extraCheck.CanApply || extraCheck.State == PatchState.RecoveryNeeded || extraCheck.State == PatchState.StaleAfterUpdate) {
       var refuse = Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
        L.T("Обнаружена новая копия после подтверждения плана; требуется новое согласие."), extra, ruleId, extraCheck.CurrentSha256);
       outcomes.Add(ToCopyOutcome(refuse));
       notes.Add(FormatCopyShortLabel(extra) + ": NEW_COPY_REFUSED");
      }
     } catch (Exception ex) {
      outcomes.Add(new PatchCopyOutcome(extra, false, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan, null, null, ruleId, ex.Message));
      notes.Add(FormatCopyShortLabel(extra) + ": NEW_COPY_REFUSED");
     }
     continue;
    }
    try {
     var extraOpts = WithSiblingOverride(options, extra);
     string extraRuleId = ruleId;
     string extraExpectedSha = null;
     if (options.ExpectedCopyPlan != null && options.ExpectedCopyPlan.TryGetValue(Path.GetFullPath(extra), out var boundExtra)) {
      if (!string.IsNullOrWhiteSpace(boundExtra.RuleId)) extraRuleId = boundExtra.RuleId;
      extraExpectedSha = boundExtra.Sha256;
     }
     var extraScan = PatchScanner.ScanTarget(targetId, ToScanOptions(extraOpts));
     if (options.ExpectedCopyPlan == null) {
      if (extraScan != null && PatchTargetStatus.IsPatchedState(extraScan.State)) {
       outcomes.Add(new PatchCopyOutcome(extra, true, extraScan.State, PatcherCodes.AlreadyPatched, extraScan.CurrentSha256, extraScan.CurrentSha256, extraScan.ActiveRuleId ?? ruleId,
        extraScan.State == PatchState.PartialPatched ? L.T("Дополнительная копия уже пропатчена частично.") : L.T("Дополнительная копия уже пропатчена.")));
       continue;
      }
      if (extraScan != null && extraScan.State == PatchState.ExternalPatch) {
       outcomes.Add(new PatchCopyOutcome(extra, true, PatchState.ExternalPatch, PatcherCodes.AlreadyPatched, extraScan.CurrentSha256, extraScan.CurrentSha256, extraScan.ActiveRuleId, L.T("Дополнительная копия уже пропатчена (внешне).")));
       continue;
      }
      if (extraScan != null && !extraScan.AvailableRules.IsDefaultOrEmpty) {
       bool requestedWorks = extraScan.AvailableRules.Any(sr => string.Equals(sr.RuleId, ruleId, StringComparison.Ordinal) && sr.Compatible);
       if (!requestedWorks) {
        var altRule = extraScan.AvailableRules.FirstOrDefault(sr => sr.Compatible);
        if (altRule != null) extraRuleId = altRule.RuleId;
        else if (PatchTargetStatus.IsPatchedState(extraScan.State) && !string.IsNullOrWhiteSpace(extraScan.ActiveRuleId)) extraRuleId = extraScan.ActiveRuleId;
       }
      }
     }
     var r = Apply(targetId, extraRuleId, extraExpectedSha, extraOpts);
     outcomes.Add(ToCopyOutcome(r));
     if (r.Success && (r.ReasonCode == PatcherCodes.Applied || r.ReasonCode == PatcherCodes.PartialPatchApplied)) synced++;
     else if (!r.Success) notes.Add(FormatCopyShortLabel(extra) + ": " + r.ReasonCode);
    } catch (Exception ex) {
     outcomes.Add(new PatchCopyOutcome(extra, false, PatchState.RecoveryNeeded, PatcherCodes.ReadFailed, null, null, ruleId, ex.Message));
     notes.Add(FormatCopyShortLabel(extra) + ": " + ex.Message);
    }
   }
   return FinalizeMultiCopyResult(primary, outcomes, synced, notes);
  }

  static PatchOperationResult SyncAdditionalCopiesRestore(
   PatchTargetId targetId,
   ImmutableArray<string> extras,
   PatchExecutionOptions options,
   PatchOperationResult primary
  ) {
   int synced = 0;
   var notes = new List<string>();
   var outcomes = new List<PatchCopyOutcome> { ToCopyOutcome(primary) };
   foreach (string extra in extras) {
    if (string.IsNullOrWhiteSpace(extra)) continue;
    if (options.ExpectedCopyPlan != null && !options.ExpectedCopyPlan.ContainsKey(Path.GetFullPath(extra))) {
     try {
      var stCheck = PatchScanner.ScanTarget(targetId, ToScanOptions(WithSiblingOverride(options, extra)));
      if (stCheck.CanRestore || stCheck.State == PatchState.RecoveryNeeded) {
       var refuse = Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
        L.T("Обнаружена новая копия после подтверждения плана восстановления; требуется новое согласие."), extra, stCheck.ActiveRuleId, stCheck.CurrentSha256);
       outcomes.Add(ToCopyOutcome(refuse));
       notes.Add(FormatCopyShortLabel(extra) + ": NEW_COPY_REFUSED");
      }
     } catch (Exception ex) {
      outcomes.Add(new PatchCopyOutcome(extra, false, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan, null, null, null, ex.Message));
      notes.Add(FormatCopyShortLabel(extra) + ": NEW_COPY_REFUSED");
     }
     continue;
    }
    try {
     var extraOpts = WithSiblingOverride(options, extra);
     var st = PatchScanner.ScanTarget(targetId, ToScanOptions(extraOpts));
     bool plannedCopy = options.ExpectedCopyPlan != null && options.ExpectedCopyPlan.ContainsKey(Path.GetFullPath(extra));
     if (!st.CanRestore) {
      if (st.State == PatchState.RecoveryNeeded || st.State == PatchState.StaleAfterUpdate) {
       var fail = Fail(targetId, st.State, st.ReasonCode, st.Message, extra, st.ActiveRuleId, st.CurrentSha256);
       outcomes.Add(ToCopyOutcome(fail));
       notes.Add(FormatCopyShortLabel(extra) + ": " + st.ReasonCode);
      } else if (plannedCopy) {
       var fail = Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
        L.T("Запланированная копия изменилась после подтверждения плана восстановления; повторите проверку."),
        extra, st.ActiveRuleId, st.CurrentSha256);
       outcomes.Add(ToCopyOutcome(fail));
       notes.Add(FormatCopyShortLabel(extra) + ": " + PatcherCodes.TargetChangedSinceScan);
      } else {
       outcomes.Add(new PatchCopyOutcome(extra, true, st.State, st.ReasonCode, st.CurrentSha256, st.CurrentSha256, st.ActiveRuleId, st.Message));
      }
      continue;
     }
     var r = Restore(targetId, extraOpts);
     outcomes.Add(ToCopyOutcome(r));
     if (r.Success) synced++;
     else notes.Add(FormatCopyShortLabel(extra) + ": " + r.ReasonCode);
    } catch (Exception ex) {
     outcomes.Add(new PatchCopyOutcome(extra, false, PatchState.RecoveryNeeded, PatcherCodes.ReadFailed, null, null, null, ex.Message));
     notes.Add(FormatCopyShortLabel(extra) + ": " + ex.Message);
    }
   }
   return FinalizeMultiCopyResult(primary, outcomes, synced, notes);
  }

  public static PatchOperationResult Restore(PatchTargetId targetId, PatchExecutionOptions options = null) {
   options ??= new PatchExecutionOptions();
   var scanOpts = ToScanOptions(options);
   var discovered = PatchScanner.DiscoverTarget(targetId, scanOpts, skipLargeGoScan: true);

   if (discovered.ReparseErrorPath != null) {
    return Fail(targetId, PatchState.IncompatibleVersion, PatcherCodes.SymlinkOrReparseRejected,
     L.F("Отклонён небезопасный путь (reparse point): {0}", discovered.ReparseErrorPath), null, null, null);
   }
   if (discovered.Path == null) {
    return Fail(targetId, PatchState.NotInstalled, PatcherCodes.NotInstalled,
     L.T("Приложение не найдено в разрешённых папках."), null, null, null);
   }

   ResolvedPatcherPaths iso;
   try {
    iso = PatcherIsolation.Resolve(options.FixtureRoot, options.VaultRoot, options.PendingRoot, options.ReceiptRoot, options.IncludeHostPaths, options.AllowElevation, discovered.Path, options.CallerUserProfileOverride);
   } catch (PatcherException ex) {
    return Fail(targetId, PatchState.IncompatibleVersion, ex.Code, ex.Message, discovered.Path, null, null);
   }
   var journal = new PatchJournal(iso.VaultRoot);
   string receiptRoot = iso.ReceiptRoot ?? journal.ReceiptsDirectory;

   // F04 / G03: missing plan never silently authorizes all copies when a plan is required or inside an elevated worker.
   if ((options.RequireApprovedPlan || options.AdmittedReceipt != null) &&
       (options.ExpectedCopyPlan == null || options.ExpectedCopyPlan.Count == 0)) {
    return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
     L.T("Отсутствует подтверждённый план копий; требуется повторная проверка и новое согласие."), discovered.Path, null, null);
   }
   if (options.ExpectedCopyPlan != null && options.ExpectedCopyPlan.Count == 0) {
    return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
     L.T("Подтверждённый план копий пуст; требуется повторная проверка и новое согласие."), discovered.Path, null, null);
   }

   // G03 / F09: refuse local/elevated Restore immediately if another operation holds a live pending marker for this target.
   var latch = PatcherPendingLatch.InspectWithReceipt(iso.PendingRoot, receiptRoot, options.AdmittedReceipt, targetId: targetId);
   if (latch == PatcherPendingLatch.LatchState.Busy) {
    return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PendingOperationInProgress, L.T("Другая операция патчера ещё выполняется."), discovered.Path, null, null);
   }

   IDisposable lockHandle;
   try {
    lockHandle = journal.AcquireLock(options.LockTimeout);
   } catch (PatcherException ex) {
    return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message, discovered.Path, null, null);
   } catch (UnauthorizedAccessException) {
    return Fail(targetId, PatchState.Unpatched, PatcherCodes.ElevationRequired, L.T("Недостаточно прав для доступа к хранилищу патчера; требуется подтверждение UAC."), discovered.Path, null, null);
   }

   PatchOperationResult result;
   try {
    using (lockHandle) {
     // G03 / F09: re-verify live foreign pending marker UNDER patcher.lock before any write, matching Apply.
     var lockedLatch = PatcherPendingLatch.InspectWithReceipt(iso.PendingRoot, receiptRoot, options.AdmittedReceipt, targetId: targetId);
     if (lockedLatch == PatcherPendingLatch.LatchState.Busy) {
      return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PendingOperationInProgress, L.T("Другая операция патчера ещё выполняется."), discovered.Path, null, null);
     }
     result = RestoreLocked();
    }
    PatchOperationResult finalResult = result;
    if (ShouldSyncAdditionalCopies(targetId, options, discovered.IsCustomPath, discovered.AdditionalPaths)) {
     if (result.Success) {
      finalResult = SyncAdditionalCopiesRestore(targetId, discovered.AdditionalPaths, options, result);
     } else if (result.ReasonCode == PatcherCodes.NoBackupAvailable || result.ReasonCode == PatcherCodes.StaleAfterUpdate || result.ResultingState == PatchState.ExternalPatch) {
      bool primaryBoundInPlan = options.ExpectedCopyPlan != null && options.ExpectedCopyPlan.ContainsKey(Path.GetFullPath(discovered.Path));
      bool anyExtraRestorable = false;
      if (!primaryBoundInPlan) {
       foreach (string extra in discovered.AdditionalPaths) {
        if (string.IsNullOrWhiteSpace(extra)) continue;
        try {
         if (PatchScanner.ScanTarget(targetId, ToScanOptions(WithSiblingOverride(options, extra))).CanRestore) {
          anyExtraRestorable = true;
          break;
         }
        } catch { }
       }
      }
      if (anyExtraRestorable) {
       PatchOperationResult primaryForSync =
        (result.ReasonCode == PatcherCodes.NoBackupAvailable && result.ResultingState == PatchState.Unpatched)
         ? new PatchOperationResult(
            true, targetId, PatchState.Unpatched, PatcherCodes.Restored,
            L.T("Основная копия уже в исходном состоянии."),
            discovered.Path, null, result.BeforeSha256, result.BeforeSha256, result.JournalGeneration,
            false, Program.IsAdmin(), PatcherMessages.ServerLimitationNote)
         : (result.ReasonCode == PatcherCodes.StaleAfterUpdate && !primaryBoundInPlan)
          ? new PatchOperationResult(
             true, targetId, PatchState.StaleAfterUpdate, PatcherCodes.Restored,
             L.T("Основная копия обновлена и не изменялась; восстановлены выбранные совместимые копии."),
             discovered.Path, null, result.BeforeSha256, result.BeforeSha256, result.JournalGeneration,
             false, Program.IsAdmin(), PatcherMessages.ServerLimitationNote)
          : result;
       finalResult = SyncAdditionalCopiesRestore(targetId, discovered.AdditionalPaths, options, primaryForSync);
      }
     }
    }
    if (finalResult.Success) {
     PatcherPendingLatch.ClearForTarget(targetId, iso.PendingRoot, iso.ReceiptRoot ?? journal.ReceiptsDirectory, omitId: options.AdmittedReceipt?.OperationId);
    }
    return finalResult;
   } finally {
    PatchScanner.InvalidateScanCache(targetId);
   }

   PatchOperationResult RestoreLocked() {
    PatchJournalSnapshot snapshot;
    try {
     snapshot = journal.ReadSnapshotReadOnly();
    } catch (PatcherException ex) {
     return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message, discovered.Path, null, null);
    }

    string canonicalPath = Path.GetFullPath(discovered.Path);
    var entry = snapshot.Document.Entries.FirstOrDefault(e => string.Equals(e.TargetPath, canonicalPath, StringComparison.OrdinalIgnoreCase));

    byte[] currentBytes;
    string currentSha;
    try {
     currentBytes = PatcherNativeIo.ReadAllBytesSafe(canonicalPath, out currentSha);
    } catch (Exception ex) {
     return Fail(targetId, PatchState.RecoveryNeeded, ex is PatcherException pe ? pe.Code : PatcherCodes.ReadFailed, ex.Message, canonicalPath, entry?.RuleId, null);
    }

    bool canRepeatIdempotentRestore = entry != null &&
     entry.Phase == "Restored" &&
     !string.IsNullOrWhiteSpace(entry.OrigHash) &&
     string.Equals(currentSha, entry.OrigHash, StringComparison.OrdinalIgnoreCase);

    string liveRestoreVersion = discovered.Version;
    if (string.IsNullOrWhiteSpace(liveRestoreVersion) && (targetId == PatchTargetId.Antigravity || targetId == PatchTargetId.CliAgy)) {
     liveRestoreVersion = PatchScanner.TryReadGoBuildInfoVersion(currentBytes.AsSpan());
    }
    if (string.IsNullOrWhiteSpace(liveRestoreVersion) && targetId == PatchTargetId.CliAgy && iso.IncludeHostPaths) {
     liveRestoreVersion = PatchScanner.TryReadTwinCliManifestVersion(canonicalPath, currentBytes, currentSha: currentSha, callerUserProfileOverride: iso.CallerUserProfileOverride);
    }
    if (string.IsNullOrWhiteSpace(liveRestoreVersion) && targetId == PatchTargetId.CliAgy && entry == null && iso.IncludeHostPaths) {
     var (rSig, _, _, _) = PatchScanner.InspectAuthenticodeEffective(canonicalPath);
     if (rSig == PatchSignatureState.Valid) {
      liveRestoreVersion = PatchScanner.TryReadSignedCliVersion(canonicalPath, rSig, currentBytes, currentSha);
     }
    }
    if (string.IsNullOrWhiteSpace(liveRestoreVersion) && entry != null && !string.IsNullOrWhiteSpace(entry.Version) &&
        (string.Equals(currentSha, entry.OrigHash, StringComparison.OrdinalIgnoreCase) || string.Equals(currentSha, entry.PatchedHash, StringComparison.OrdinalIgnoreCase))) {
     liveRestoreVersion = entry.Version;
    }

    // F04 / G03: verify full approved plan (set membership + path, SHA, version, and rule) BEFORE BOTH external backup restore and vault restore.
    if (options.ExpectedCopyPlan != null) {
     bool primaryInRestorePlan = options.ExpectedCopyPlan.ContainsKey(canonicalPath);
     if (!VerifyApprovedCopySetUnderLock(targetId, discovered, isRestore: true, entry?.RuleId, options, journal, currentSha, liveRestoreVersion, out string rPlanErr)) {
      return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
       L.T("План восстановления устарел (изменились набор копий, путь, версия, хеш или правило). Повторите проверку и подтвердите новый план. ") + rPlanErr,
       canonicalPath, entry?.RuleId, currentSha, snapshot.Generation);
     }
     if (primaryInRestorePlan &&
         !ValidateBoundCopyEntry(canonicalPath, currentSha, liveRestoreVersion, entry?.RuleId, isRestore: true, options.ExpectedCopyPlan, out string rEntryErr)) {
      return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan,
       L.T("Файл изменился после подтверждения плана восстановления; повторите проверку. ") + rEntryErr,
       canonicalPath, entry?.RuleId, currentSha, snapshot.Generation);
     }
    }

    if (entry == null || string.IsNullOrWhiteSpace(entry.OrigHash) ||
        (entry.Phase != "Patched" && entry.Phase != "Applying" && entry.Phase != "Restoring" && entry.Phase != "Failed" && !canRepeatIdempotentRestore)) {
     // Check if a cryptographically verified external backup (.agybak / .bak / .ag_backup) exists for an externally patched target.
     var catalog = options.Catalog ?? PatchRuleCatalog.BuiltIn;
     var extMaskMemo = new MaskScanMemo();
     var evals = catalog.ForTarget(targetId).Select(r => PatchRuleEvaluator.EvaluateBytesOnly(r, currentBytes, computePredictedBytes: false, maskMemo: extMaskMemo)).ToList();
     bool isExtPatched = evals.Any(ev => ev.IsAlreadyPatched);
     if (isExtPatched) {
      var (extState, extPath, extBytes) = PatchScanner.InspectExternalBackup(targetId, canonicalPath, currentSha, PatchState.ExternalPatch, catalog);
      if (extState == PatchExternalBackupState.VerifiedOriginal && extBytes != null) {
       string extOrigSha = PatcherNativeIo.Sha256Hex(extBytes);
       try {
        var runningExt = PatcherNativeIo.FindRunningProcessDetailsUsingPath(canonicalPath, includeParentElectronApp: targetId == PatchTargetId.AntigravityIde || targetId == PatchTargetId.Antigravity, includeUpdater: true);
        if (runningExt.Count > 0) {
         return Fail(targetId, PatchState.ExternalPatch, PatcherCodes.TargetInUse,
          L.F("Приложение запущено или обновляется ({0}). Закройте его и повторите восстановление.", PatcherNativeIo.FormatRunningProcessList(runningExt)), canonicalPath, null, currentSha, snapshot.Generation);
        }
        var probeExt = PatcherNativeIo.ProbeWriteAccess(canonicalPath);
        if (probeExt.InUse) {
         return Fail(targetId, PatchState.ExternalPatch, PatcherCodes.TargetInUse,
          L.T("Целевой файл используется запущенным процессом. Закройте приложение и повторите восстановление."), canonicalPath, null, currentSha, snapshot.Generation);
        }
        if (probeExt.NeedsElevation) {
         return Fail(targetId, PatchState.ExternalPatch, PatcherCodes.ElevationRequired,
          L.T("Для восстановления требуются права администратора (UAC)."), canonicalPath, null, currentSha, snapshot.Generation);
        }
       } catch (PatcherException ex) {
        return Fail(targetId, PatchState.ExternalPatch, ex.Code, ex.Message, canonicalPath, null, currentSha, snapshot.Generation);
       } catch (UnauthorizedAccessException) {
        return Fail(targetId, PatchState.ExternalPatch, PatcherCodes.ElevationRequired,
         L.T("Для восстановления требуются права администратора (UAC)."), canonicalPath, null, currentSha, snapshot.Generation);
       }
       try {
        PatcherNativeIo.AtomicWriteNewOrReplace(
         canonicalPath, extBytes, extOrigSha, options.BeforeReplaceTestHook,
         expectedDestinationSha256: currentSha, requireExistingDestination: true,
         beforeReplaceAttemptTestHook: options.BeforeReplaceAttemptTestHook,
         retainPreviousOnMismatch: true
#if TESTS
         , afterDestShaCheckBeforeReplaceTestHook: options.AfterDestShaCheckBeforeReplaceTestHook
         , readbackFaultTestHook: options.ReadbackFaultTestHook
#endif
        );
       } catch (PatcherException ex) {
        PatchState errState = PatcherNativeIo.IsPostReplaceError(ex) ? PatchState.RecoveryNeeded : PatchState.ExternalPatch;
        return Fail(targetId, errState, ex.Code, ex.Message, canonicalPath, null, currentSha, snapshot.Generation);
       } catch (UnauthorizedAccessException) {
        return Fail(targetId, PatchState.ExternalPatch, PatcherCodes.ElevationRequired,
         L.T("Для восстановления требуются права администратора (UAC)."), canonicalPath, null, currentSha, snapshot.Generation);
       }
       bool extCacheCleared = ClearElectronCaches(targetId, options, canonicalPath, out string extCacheNote);

    return new PatchOperationResult(
        true, targetId, PatchState.Unpatched, PatcherCodes.Restored,
        L.F("Исходный файл восстановлен из проверенной внешней резервной копии ({0}).", Path.GetFileName(extPath)) + (string.IsNullOrEmpty(extCacheNote) ? "" : " " + extCacheNote),
        canonicalPath, null, currentSha, extOrigSha, snapshot.Generation,
        extCacheCleared, Program.IsAdmin(), PatcherMessages.ServerLimitationNote
       );
      }
     }
     return Fail(targetId, isExtPatched ? PatchState.ExternalPatch : PatchState.Unpatched, PatcherCodes.NoBackupAvailable,
      L.T("В хранилище нет резервной копии для восстановления."), canonicalPath, null, currentSha);
    }

    // G02: Shared restore authorization predicate across Patched, Applying, Restoring, and Failed.
    // Never overwrite an updated/unknown binary or create a vanished file.
    // (F04: approved copy plan was already verified above before both external and vault restore paths.)
    var restoreRule = string.IsNullOrWhiteSpace(entry.RuleId) ? null : (options.Catalog ?? PatchRuleCatalog.BuiltIn).Find(entry.RuleId);
    byte[] backupBytes = null;
    bool hasVerifiedBackup = false;
    try {
     backupBytes = journal.ReadVerifiedBackup(entry.OrigHash);
     hasVerifiedBackup = true;
    } catch (PatcherException ex) {
     PatchState errState = (entry.Phase == "Restored" && ex.Code == PatcherCodes.NoBackupAvailable)
      ? PatchState.Unpatched
      : PatchState.RecoveryNeeded;
     return Fail(targetId, errState, ex.Code, ex.Message, canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
    }

    var eligibility = PatcherRestorePolicy.Evaluate(entry, canonicalPath, currentSha, hasVerifiedBackup, backupBytes, currentBytes, restoreRule, liveRestoreVersion);
    if (eligibility == PatchRestoreEligibility.StaleExternalChange) {
     string backupPath = "";
     try { backupPath = journal.BackupPathFor(entry.OrigHash); } catch { }
     string backupNote = string.IsNullOrWhiteSpace(backupPath)
      ? L.F("Оригинал прошлой сборки (v{0}, SHA-256 {1}) сохранён в хранилище AGDNS.", entry.Version, entry.OrigHash)
      : L.F("Оригинал прошлой сборки (v{0}, SHA-256 {1}) валиден в хранилище AGDNS: {2}", entry.Version, entry.OrigHash, backupPath);
     return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.StaleAfterUpdate,
      backupNote + " " + L.T("Старый файл не подставляется в новую сборку. Скопируйте оригинал вручную из vault при необходимости или нажмите «Пересканировать сборку» для нового плана."),
      canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
    }
    if (eligibility == PatchRestoreEligibility.MissingOrUnreadable) {
     return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.ReadFailed,
      L.T("Целевой файл отсутствует или недоступен для чтения; восстановление остановлено."), canonicalPath, entry.RuleId, null, snapshot.Generation);
    }
    if (eligibility == PatchRestoreEligibility.NoBackup) {
     return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.NoBackupAvailable,
      L.T("В хранилище нет проверенной резервной копии для восстановления."), canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
    }

    // If current file already matches original verified backup, finalize cleanly as Restored (zero writes if already Restored).
    if (eligibility == PatchRestoreEligibility.AlreadyOriginal) {
     if (entry.Phase != "Restored") {
      var alreadyRestored = PatchJournal.CloneEntry(entry);
      alreadyRestored.Phase = "Restored";
      alreadyRestored.UpdatedUtc = DateTimeOffset.UtcNow.ToString("O");
      alreadyRestored.LastErrorCode = null;
      try {
       snapshot = journal.CommitCas(snapshot, doc => PatchJournal.UpsertEntry(doc, alreadyRestored));
      } catch (PatcherException ex) {
       return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message, canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
      }
     }

    return new PatchOperationResult(
      true, targetId, PatchState.Unpatched, PatcherCodes.Restored,
      L.T("Исходный файл уже восстановлен."), canonicalPath, entry.RuleId, currentSha, entry.OrigHash,
      snapshot.Generation, false, Program.IsAdmin(), PatcherMessages.ServerLimitationNote
     );
    }

    // Probe running processes, file lock, and ACL before modifying journal.
    PatchState preRestoreState = entry.Phase == "Patched"
     ? (restoreRule != null && restoreRule.IsFallback ? PatchState.PartialPatched : PatchState.Patched)
     : PatchState.RecoveryNeeded;
    try {
     var running = PatcherNativeIo.FindRunningProcessDetailsUsingPath(canonicalPath, includeParentElectronApp: targetId == PatchTargetId.AntigravityIde || targetId == PatchTargetId.Antigravity, includeUpdater: true);
     if (running.Count > 0) {
      return Fail(targetId, preRestoreState, PatcherCodes.TargetInUse,
       L.F("Приложение запущено или обновляется ({0}). Закройте его и повторите восстановление.", PatcherNativeIo.FormatRunningProcessList(running)), canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
     }
     var probe = PatcherNativeIo.ProbeWriteAccess(canonicalPath);
     if (probe.InUse) {
      return Fail(targetId, preRestoreState, PatcherCodes.TargetInUse,
       L.T("Целевой файл используется запущенным процессом. Закройте приложение и повторите восстановление."), canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
     }
     if (probe.NeedsElevation) {
      return Fail(targetId, preRestoreState, PatcherCodes.ElevationRequired,
       L.T("Для восстановления требуются права администратора (UAC)."), canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
     }
    } catch (PatcherException ex) {
     return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message, canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
    } catch (UnauthorizedAccessException) {
     return Fail(targetId, preRestoreState, PatcherCodes.ElevationRequired,
      L.T("Для восстановления требуются права администратора (UAC)."), canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
    }

    var restoringEntry = PatchJournal.CloneEntry(entry);
    restoringEntry.Phase = "Restoring";
    restoringEntry.UpdatedUtc = DateTimeOffset.UtcNow.ToString("O");
    try {
     snapshot = journal.CommitCas(snapshot, doc => PatchJournal.UpsertEntry(doc, restoringEntry));
    } catch (PatcherException ex) {
     return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message, canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
    }

    try {
     PatcherNativeIo.AtomicWriteNewOrReplace(
      canonicalPath, backupBytes, entry.OrigHash, options.BeforeReplaceTestHook,
      expectedDestinationSha256: currentSha, requireExistingDestination: true,
      beforeReplaceAttemptTestHook: options.BeforeReplaceAttemptTestHook,
      retainPreviousOnMismatch: true
#if TESTS
      , afterDestShaCheckBeforeReplaceTestHook: options.AfterDestShaCheckBeforeReplaceTestHook
      , readbackFaultTestHook: options.ReadbackFaultTestHook
#endif
     );
    } catch (PatcherException ex) {
     if (ex.Code == PatcherCodes.TargetChangedSinceScan || PatcherNativeIo.IsPostReplaceError(ex)) {
      return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message, canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
     }
     bool unchanged = false;
     try { string diskSha = PatcherNativeIo.ComputeSha256Safe(canonicalPath); unchanged = string.Equals(diskSha, currentSha, StringComparison.OrdinalIgnoreCase); } catch { }
     if (unchanged && entry.Phase == "Patched") {
      bool journalReverted = false;
      string revertErr = null;
      try {
       snapshot = journal.CommitCas(snapshot, doc => PatchJournal.UpsertEntry(doc, entry));
       journalReverted = true;
      } catch (Exception jex) {
       revertErr = jex is PatcherException pe ? pe.Code : jex.GetType().Name;
      }
      if (!journalReverted) {
       return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message + " [" + revertErr + "]", canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
      }
      return Fail(targetId, preRestoreState, ex.Code, ex.Message, canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
     }
     return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message, canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
    } catch (UnauthorizedAccessException) {
     bool unchanged = false;
     try { string diskSha = PatcherNativeIo.ComputeSha256Safe(canonicalPath); unchanged = string.Equals(diskSha, currentSha, StringComparison.OrdinalIgnoreCase); } catch { }
     bool likelyAvBlock = Program.IsAdmin() || PatcherNativeIo.CurrentUserCanWritePath(canonicalPath);
     string errMsg = likelyAvBlock
      ? L.T("Доступ к записи заблокирован системой или антивирусом. Проверьте защиту от программ-вымогателей и повторите.")
      : L.T("Недостаточно прав для восстановления файла.");
     string errCode = likelyAvBlock ? PatcherCodes.WriteBlockedBySecurity : PatcherCodes.ElevationRequired;
     if (unchanged && entry.Phase == "Patched") {
      bool journalReverted = false;
      string revertErr = null;
      try {
       snapshot = journal.CommitCas(snapshot, doc => PatchJournal.UpsertEntry(doc, entry));
       journalReverted = true;
      } catch (Exception jex) {
       revertErr = jex is PatcherException pe ? pe.Code : jex.GetType().Name;
      }
      if (!journalReverted) {
       return Fail(targetId, PatchState.RecoveryNeeded, errCode, errMsg + " [" + revertErr + "]", canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
      }
      return Fail(targetId, preRestoreState, errCode, errMsg, canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
     }
     return Fail(targetId, PatchState.RecoveryNeeded, errCode,
      errMsg, canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
    }

    bool cacheCleared = ClearElectronCaches(targetId, options, canonicalPath, out string cacheNote);

    var restoredEntry = PatchJournal.CloneEntry(restoringEntry);
    restoredEntry.Phase = "Restored";
    restoredEntry.UpdatedUtc = DateTimeOffset.UtcNow.ToString("O");
    restoredEntry.LastErrorCode = null;
    try {
     snapshot = journal.CommitCas(snapshot, doc => PatchJournal.UpsertEntry(doc, restoredEntry));
    } catch (PatcherException ex) {
     return Fail(targetId, PatchState.RecoveryNeeded, ex.Code, ex.Message, canonicalPath, entry.RuleId, currentSha, snapshot.Generation);
    }

    return new PatchOperationResult(
     true, targetId, PatchState.Unpatched, PatcherCodes.Restored,
     L.T("Исходный файл восстановлен из проверенной резервной копии.") + (string.IsNullOrEmpty(cacheNote) ? "" : " " + cacheNote),
     canonicalPath, entry.RuleId, currentSha, entry.OrigHash, snapshot.Generation,
     cacheCleared, Program.IsAdmin(), PatcherMessages.ServerLimitationNote
    );
   }
  }

  static bool TryEmergencyRollback(string targetPath, string origHash, string expectedCurrentSha, PatchJournal journal, PatchJournalSnapshot snapshot, out string errorCode) {
   errorCode = null;
   try {
    byte[] orig = journal.ReadVerifiedBackup(origHash);
    PatcherNativeIo.AtomicWriteNewOrReplace(
     targetPath, orig, origHash,
     expectedDestinationSha256: expectedCurrentSha,
     requireExistingDestination: true,
     retainPreviousOnMismatch: true);
    string rolledSha = PatcherNativeIo.ComputeSha256Safe(targetPath);
    if (!string.Equals(rolledSha, origHash, StringComparison.OrdinalIgnoreCase)) throw new IOException("Emergency rollback hash mismatch.");
    journal.CommitCas(snapshot, doc => {
     var e = doc.Entries.FirstOrDefault(x => string.Equals(x.TargetPath, Path.GetFullPath(targetPath), StringComparison.OrdinalIgnoreCase));
     if (e != null) { e.Phase = "Restored"; e.LastErrorCode = PatcherCodes.PostWriteVerifyFailed; e.UpdatedUtc = DateTimeOffset.UtcNow.ToString("O"); }
    });
    return true;
   } catch (Exception ex) {
    errorCode = ex is PatcherException pe ? pe.Code : ex.GetType().Name;
    try {
     journal.CommitCas(snapshot, doc => {
      var e = doc.Entries.FirstOrDefault(x => string.Equals(x.TargetPath, Path.GetFullPath(targetPath), StringComparison.OrdinalIgnoreCase));
      if (e != null) { e.Phase = "Failed"; e.LastErrorCode = PatcherCodes.PostWriteVerifyFailed; e.UpdatedUtc = DateTimeOffset.UtcNow.ToString("O"); }
     });
    } catch (Exception jex) {
     // Safe: if marking Failed throws, the journal stays Applying (already fail-closed as RecoveryNeeded); keep the code without secrets.
     errorCode += "/" + (jex is PatcherException jpe ? jpe.Code : jex.GetType().Name);
    }
    return false;
   }
  }

  internal static string ResolveElevatedReceiptRoot(string elevatedVaultArg, PatchExecutionOptions options, PatchJournal journal) =>
   string.IsNullOrWhiteSpace(elevatedVaultArg) ? journal.ReceiptsDirectory : (options.ReceiptRoot ?? journal.ReceiptsDirectory);

  internal static PatchApprovedPlan BuildApprovedPlanForElevation(
   string action,
   PatchTargetId targetId,
   string ruleId,
   string targetPathOverride,
   string operationId,
   DateTimeOffset notAfter,
   bool syncAdditionalCopies,
   string callerUserProfile,
   string ownerSid,
   PatchExecutionOptions options,
   PatchTargetStatus preScan,
   out string error
  ) {
   error = null;
   bool isRestore = action == "patcher-restore";
   var copies = new List<PatchApprovedCopy>();
   string primaryCanon = !string.IsNullOrWhiteSpace(targetPathOverride)
    ? Path.GetFullPath(targetPathOverride)
    : (!string.IsNullOrWhiteSpace(preScan?.TargetPath) ? Path.GetFullPath(preScan.TargetPath) : null);

   if (options?.ExpectedCopyPlan != null) {
    if (options.ExpectedCopyPlan.Count == 0) {
     error = L.T("Подтверждённый план копий пуст; требуется новое согласие.");
     return null;
    }
    foreach (var kv in options.ExpectedCopyPlan) {
     string p = Path.GetFullPath(kv.Key);
     bool isPrimary = primaryCanon != null && string.Equals(p, primaryCanon, StringComparison.OrdinalIgnoreCase);
     copies.Add(new PatchApprovedCopy(p, kv.Value.Sha256, kv.Value.Version ?? "", kv.Value.RuleId ?? "", isPrimary));
    }
   } else if (preScan != null) {
    if (options?.RequireApprovedPlan == true) {
     error = L.T("Отсутствует подтверждённый план копий; требуется новое согласие.");
     return null;
    }
    bool syncingCopies = !isRestore && preScan.CanSyncCopies && string.IsNullOrWhiteSpace(targetPathOverride) && !preScan.IsCustomPath;
    bool restoringCopiesOnly = isRestore && !preScan.CanRestore && preScan.HasRestorableAdditionalCopy && string.IsNullOrWhiteSpace(targetPathOverride) && !preScan.IsCustomPath;
    if (!syncingCopies && !restoringCopiesOnly && !string.IsNullOrWhiteSpace(preScan.TargetPath) && !string.IsNullOrWhiteSpace(preScan.CurrentSha256)) {
     string pRule = isRestore ? (preScan.ActiveRuleId ?? "") : (ruleId ?? "");
     copies.Add(new PatchApprovedCopy(Path.GetFullPath(preScan.TargetPath), preScan.CurrentSha256, preScan.Version ?? "", pRule, true));
    }
    if (syncAdditionalCopies && !preScan.AdditionalCopies.IsDefaultOrEmpty && !preScan.IsCustomPath) {
     foreach (var copy in preScan.AdditionalCopies) {
      if (string.IsNullOrWhiteSpace(copy.Path)) continue;
      bool include = isRestore ? copy.CanRestore : (copy.State == PatchState.Unpatched && copy.CanApply);
      if (!include) continue;
      try {
       string cCanon = Path.GetFullPath(copy.Path);
       string cSha = PatcherNativeIo.ComputeSha256Safe(cCanon);
       string cRule = "";
       if (isRestore) {
        string ev = PatchJournal.ResolveEffectiveVaultRoot(options?.VaultRoot, cCanon, callerUserProfile);
        cRule = new PatchJournal(ev, enforceProtectedAcl: false).FindEntryReadOnly(cCanon)?.RuleId ?? "";
       } else {
        cRule = ruleId ?? "";
        if (!string.Equals(copy.Version ?? "", preScan.Version ?? "", StringComparison.OrdinalIgnoreCase) || string.IsNullOrWhiteSpace(cRule)) {
         var cScan = PatchScanner.ScanTarget(targetId, ToScanOptions(WithSiblingOverride(options, cCanon)));
         if (cScan != null && !cScan.AvailableRules.IsDefaultOrEmpty) {
          bool primaryCompat = !string.IsNullOrWhiteSpace(cRule) && cScan.AvailableRules.Any(sr => string.Equals(sr.RuleId, cRule, StringComparison.Ordinal) && sr.Compatible);
          if (!primaryCompat) {
           var bestRule = cScan.AvailableRules.FirstOrDefault(sr => sr.Compatible);
           if (bestRule != null) cRule = bestRule.RuleId;
          }
         }
        }
       }
       copies.Add(new PatchApprovedCopy(cCanon, cSha, copy.Version ?? "", cRule, false));
      } catch (Exception ex) {
       error = L.T("Не удалось зафиксировать дополнительную копию в плане: ") + ex.Message;
       return null;
      }
     }
    }
   }
   if (copies.Count == 0) {
    error = L.T("Не удалось сформировать непустой план копий; требуется повторная проверка.");
    return null;
   }
   if (string.IsNullOrWhiteSpace(ownerSid)) {
    error = L.T("Не удалось определить владельца операции.");
    return null;
   }
   return new PatchApprovedPlan(
    1,
    operationId,
    action,
    targetId,
    ownerSid,
    notAfter.ToUnixTimeMilliseconds(),
    syncAdditionalCopies,
    targetPathOverride,
    callerUserProfile,
    copies.ToArray()
   );
  }

  static async Task<PatchOperationResult> ElevateAsync(
   string action,
   PatchTargetId targetId,
   string ruleId,
   string expectedHash,
   string targetPath,
   PatchExecutionOptions options,
   CancellationToken cancellationToken,
   bool syncAdditionalCopies = false,
   string callerUserProfile = null,
   PatchState preState = PatchState.Unpatched,
   PatchTargetStatus preScan = null
  ) {
   string elevatedVaultArg = options.VaultRoot;
   string elevatedPendingArg = options.PendingRoot;
#if !TESTS
   // Release elevated worker forbids --patcher-vault / --patcher-pending-root overrides (TEST_STAND_NOT_IN_RELEASE)
   // and always uses the canonical protected ProgramData vault & pending latch paths.
   elevatedVaultArg = null;
   elevatedPendingArg = null;
#endif
   var journal = new PatchJournal(elevatedVaultArg);
   string receiptRoot = ResolveElevatedReceiptRoot(elevatedVaultArg, options, journal);
   var prior = PatcherPendingLatch.Inspect(elevatedPendingArg, receiptRoot, targetId: targetId);
   if (prior == PatcherPendingLatch.LatchState.Busy) {
    return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PendingOperationInProgress, L.T("Другая операция патчера ещё выполняется."), null, ruleId, null);
   }
   if (prior == PatcherPendingLatch.LatchState.Unresolved && action != "patcher-restore") {
    return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PendingOperationUnresolved, L.T("Предыдущая операция патчера не подтверждена."), null, ruleId, null);
   }

   string id = Guid.NewGuid().ToString("N");
   var notAfter = DateTimeOffset.UtcNow.Add(ElevationDeadline);
   cancellationToken.ThrowIfCancellationRequested();
   string ownerSid = PatcherApprovedPlanStore.CurrentOwnerSid();
   var plan = BuildApprovedPlanForElevation(action, targetId, ruleId, targetPath, id, notAfter, syncAdditionalCopies, callerUserProfile, ownerSid, options, preScan, out string planBuildError);
   if (plan == null) {
    return Fail(targetId, PatchState.StaleAfterUpdate, PatcherCodes.TargetChangedSinceScan, planBuildError ?? L.T("Требуется повторная проверка и новое согласие."), targetPath, ruleId, expectedHash);
   }
   string planSha256;
   try {
    planSha256 = PatcherApprovedPlanStore.Write(plan, elevatedPendingArg);
   } catch (Exception ex) {
    return Fail(targetId, preState, ex is PatcherException pe ? pe.Code : PatcherCodes.PendingOperationUnresolved, ex.Message, targetPath, ruleId, expectedHash);
   }
   string args;
   try {
    args = BuildElevatedArgs(action, targetId, ruleId, expectedHash, targetPath, id, notAfter, elevatedVaultArg, elevatedPendingArg, syncAdditionalCopies, callerUserProfile, planSha256, ownerSid);
   } catch (Exception ex) {
    PatcherApprovedPlanStore.Delete(id, elevatedPendingArg);
    return Fail(targetId, preState, PatcherCodes.TargetChangedSinceScan, ex.Message, targetPath, ruleId, expectedHash);
   }
   try {
    PatcherPendingLatch.Mark(id, action, notAfter, elevatedPendingArg, targetId: targetId);
   } catch (Exception ex) {
    PatcherApprovedPlanStore.Delete(id, elevatedPendingArg);
    return Fail(targetId, preState, PatcherCodes.PendingOperationUnresolved, ex.Message, null, ruleId, null);
   }

   var psi = new ProcessStartInfo(Environment.ProcessPath) {
    UseShellExecute = true,
    Verb = "runas",
    WindowStyle = ProcessWindowStyle.Hidden,
    Arguments = args
   };

   bool procStarted = false;
   try {
    cancellationToken.ThrowIfCancellationRequested();
    procStarted = true;
    using var proc = await Task.Run(() => Process.Start(psi));
    if (proc == null) {
     PatcherPendingLatch.Clear(id, elevatedPendingArg);
     PatcherApprovedPlanStore.Delete(id, elevatedPendingArg);
     return Fail(targetId, preState, PatcherCodes.ElevationStartFailed, L.T("Не удалось запустить процесс с правами администратора."), null, ruleId, null);
    }
    using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
    cts.CancelAfter(ElevationDeadline + TimeSpan.FromSeconds(45));
    try {
     await proc.WaitForExitAsync(cts.Token);
    } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
     throw;
    } catch (OperationCanceledException) {
     return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.ElevationTimeout, L.T("Истекло время ожидания операции патчера."), null, ruleId, null);
    }

    string receiptPath = PatcherPendingLatch.ReceiptPath(receiptRoot, id);
    if (File.Exists(receiptPath)) {
     try {
      PatcherNativeIo.VerifyNoReparseInPath(receiptPath, allowMissingTail: false);
      string json = File.ReadAllText(receiptPath);
      using var doc = JsonDocument.Parse(json);
      if (PatcherPendingLatch.IsTerminalReceipt(doc.RootElement, id, action) &&
          doc.RootElement.TryGetProperty("Result", out var resEl)) {
       var res = JsonSerializer.Deserialize<PatchOperationResult>(resEl.GetRawText(), PatcherJson.Options);
       PatcherPendingLatch.Clear(id, elevatedPendingArg);
       PatcherApprovedPlanStore.Delete(id, elevatedPendingArg);
       if (res != null) return res;
      }
     } catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is JsonException) {
      return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PendingOperationUnresolved, L.T("Не удалось прочитать подтверждающий чек операции патчера: ") + ex.Message, null, ruleId, null);
     }
    }
    return Fail(targetId, PatchState.RecoveryNeeded, PatcherCodes.PendingOperationUnresolved, L.T("Не найден подтверждающий чек операции патчера."), null, ruleId, null);
   } catch (OperationCanceledException) when (!procStarted) {
    PatcherPendingLatch.Clear(id, elevatedPendingArg);
    PatcherApprovedPlanStore.Delete(id, elevatedPendingArg);
    throw;
   } catch (Win32Exception ex) when (ex.NativeErrorCode == 1223) {
    PatcherPendingLatch.Clear(id, elevatedPendingArg);
    PatcherApprovedPlanStore.Delete(id, elevatedPendingArg);
    return Fail(targetId, preState, PatcherCodes.ElevationCancelled, L.T("Запрос прав администратора (UAC) отменён пользователем."), null, ruleId, null);
   } catch (Win32Exception ex) {
    PatcherPendingLatch.Clear(id, elevatedPendingArg);
    PatcherApprovedPlanStore.Delete(id, elevatedPendingArg);
    return Fail(targetId, preState, PatcherCodes.ElevationStartFailed, L.T("Не удалось запустить процесс с правами администратора: ") + ex.Message, null, ruleId, null);
   }
  }

  internal static string BuildElevatedArgs(
   string action,
   PatchTargetId targetId,
   string ruleId,
   string expectedHash,
   string targetPath,
   string operationId,
   DateTimeOffset notAfter,
   string vaultRoot,
   string pendingRoot,
   bool syncAdditionalCopies = false,
   string callerUserProfile = null,
   string planSha256 = null,
   string ownerSid = null
  ) {
   string cliCmd = action == "patcher-apply" ? "--patcher-elevated-apply"
    : action == "patcher-restore" ? "--patcher-elevated-restore"
    : throw new ArgumentException("Unsupported elevated patcher action: " + action, nameof(action));
   var parts = new List<string> {
    cliCmd,
    targetId.ToString(),
    "--operation-id", operationId,
    "--not-after-ms", notAfter.ToUnixTimeMilliseconds().ToString(System.Globalization.CultureInfo.InvariantCulture)
   };
   if (!string.IsNullOrWhiteSpace(planSha256)) {
    parts.Add("--plan-sha256");
    parts.Add(planSha256.Trim());
   }
   if (!string.IsNullOrWhiteSpace(ownerSid)) {
    parts.Add("--owner-sid");
    parts.Add(QuoteArg(ownerSid.Trim()));
   }
   if (!string.IsNullOrWhiteSpace(ruleId)) {
    parts.Add("--rule");
    parts.Add(QuoteArg(ruleId));
   }
   if (!string.IsNullOrWhiteSpace(expectedHash)) {
    parts.Add("--expected-hash");
    parts.Add(expectedHash);
   }
   if (!string.IsNullOrWhiteSpace(targetPath)) {
    parts.Add("--target-path");
    parts.Add(QuoteArg(targetPath));
   } else if (syncAdditionalCopies) {
    parts.Add("--sync-copies");
    if (!string.IsNullOrWhiteSpace(callerUserProfile)) {
     parts.Add("--caller-profile");
     parts.Add(QuoteArg(callerUserProfile));
    }
   }
   if (!string.IsNullOrWhiteSpace(vaultRoot)) {
    parts.Add("--patcher-vault");
    parts.Add(QuoteArg(vaultRoot));
   }
   if (!string.IsNullOrWhiteSpace(pendingRoot)) {
    parts.Add("--patcher-pending-root");
    parts.Add(QuoteArg(pendingRoot));
   }
   if (L.En) {
    parts.Add("--en");
   }
   return string.Join(" ", parts);
  }

  static string QuoteArg(string s) {
   if (s.Contains('"') || s.Any(char.IsControl)) throw new ArgumentException("Invalid argument token.");
   return Program.QuoteWin32Arg(s, alwaysQuote: false);
  }

  internal static IEnumerable<string> GetElectronCacheDirs(PatchTargetId targetId, PatchExecutionOptions options, string targetPath = null) {
   if (!PatchTargetCatalog.Get(targetId).IsElectronJs) yield break;

   bool isIsolated = !options.IncludeHostPaths || !string.IsNullOrWhiteSpace(options.FixtureRoot);
   var roots = new List<string>();
   if (options.CacheRootsOverride != null) {
    foreach (string rawRoot in options.CacheRootsOverride) {
     if (string.IsNullOrWhiteSpace(rawRoot)) continue;
     if (isIsolated) {
      try {
       roots.Add(PatcherIsolation.ValidateIsolatedRoot(rawRoot, "CacheRoot", allowMissingTail: false));
      } catch {
       continue;
      }
     } else {
      roots.Add(rawRoot);
     }
    }
   } else if (isIsolated) {
    // G01: isolated/fixture runs without explicit CacheRootsOverride must never touch real AppData/UserProfile caches.
    yield break;
   } else {
    string dynamicNameShort = TryReadIdeProductNameShort(targetPath);
    string targetUserProfile = ExtractUserProfileFromPath(targetPath);
    if (!string.IsNullOrWhiteSpace(targetUserProfile)) {
     if (!string.IsNullOrWhiteSpace(dynamicNameShort)) roots.Add(Path.Combine(targetUserProfile, "AppData", "Roaming", dynamicNameShort));
     roots.Add(Path.Combine(targetUserProfile, "AppData", "Roaming", "Antigravity IDE"));
     roots.Add(Path.Combine(targetUserProfile, "AppData", "Roaming", "Antigravity"));
     roots.Add(Path.Combine(targetUserProfile, "scoop", "persist", "antigravity-ide", "data", "user-data"));
    }
    // Portable Electron installs store user-data alongside the install root (e.g. <root>\data\user-data).
    if (!string.IsNullOrWhiteSpace(targetPath)) {
     try {
      string p = Path.GetDirectoryName(Path.GetFullPath(targetPath));
      for (int depth = 0; depth < 4 && !string.IsNullOrEmpty(p); depth++) {
       string portableData = Path.Combine(p, "data", "user-data");
       if (Directory.Exists(portableData)) roots.Add(portableData);
       p = Path.GetDirectoryName(p);
      }
     } catch { }
    }
    string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    if (!string.IsNullOrWhiteSpace(appData)) {
     if (!string.IsNullOrWhiteSpace(dynamicNameShort)) roots.Add(Path.Combine(appData, dynamicNameShort));
     roots.Add(Path.Combine(appData, "Antigravity IDE"));
     roots.Add(Path.Combine(appData, "Antigravity"));
    }
    if (!string.IsNullOrWhiteSpace(userProfile)) roots.Add(Path.Combine(userProfile, "scoop", "persist", "antigravity-ide", "data", "user-data"));
   }

   var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   foreach (string root in roots) {
    if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;
    string canonRoot;
    try {
     canonRoot = Path.GetFullPath(root);
     PatcherNativeIo.VerifyNoReparseInPath(canonRoot, allowMissingTail: false);
    } catch {
     continue;
    }
    foreach (string sub in new[] { "CachedData", Path.Combine("Code Cache", "js") }) {
     string full = Path.GetFullPath(Path.Combine(canonRoot, sub));
     if (!PatcherIsolation.IsPathWithin(canonRoot, full)) continue;
     if (!seen.Add(full) || !Directory.Exists(full)) continue;
     try {
      PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: false);
      if (isIsolated && PatcherIsolation.ConflictsWithForbiddenHostRoot(full)) continue;
     } catch {
      continue;
     }
     yield return full;
    }
   }
  }

  static string TryReadIdeProductNameShort(string targetPath) {
   if (string.IsNullOrWhiteSpace(targetPath)) return null;
   try {
    string dir = Path.GetDirectoryName(Path.GetFullPath(targetPath));
    for (int depth = 0; depth < 4 && !string.IsNullOrEmpty(dir); depth++) {
     foreach (string prodPath in new[] { Path.Combine(dir, "product.json"), Path.Combine(dir, "app", "product.json") }) {
      if (!File.Exists(prodPath)) continue;
      byte[] bytes = PatcherNativeIo.ReadAllBytesSafe(prodPath, out _);
      string name = PatchScanner.TryParseJsonStringProperty(bytes, "nameShort");
      if (!string.IsNullOrWhiteSpace(name)) {
       string trimmed = name.Trim();
       if (trimmed.Length <= 64 &&
           !trimmed.Contains('\\') && !trimmed.Contains('/') && !trimmed.Contains("..") &&
           trimmed.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
           trimmed.IndexOf("antigravity", StringComparison.OrdinalIgnoreCase) >= 0) {
        return trimmed;
       }
      }
     }
     dir = Path.GetDirectoryName(dir);
    }
   } catch { }
   return null;
  }

  static string ExtractUserProfileFromPath(string targetPath) {
   if (string.IsNullOrWhiteSpace(targetPath)) return null;
   try {
    string full = Path.GetFullPath(targetPath);
    int idx = full.IndexOf(@"\Users\", StringComparison.OrdinalIgnoreCase);
    if (idx < 0) return null;
    int start = idx + @"\Users\".Length;
    int next = full.IndexOf('\\', start);
    if (next <= start) return null;
    string user = full.Substring(start, next - start);
    if (string.Equals(user, "Public", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(user, "Default", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(user, "Default User", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(user, "All Users", StringComparison.OrdinalIgnoreCase)) return null;
    string profile = full.Substring(0, next);
    return Directory.Exists(profile) ? profile : null;
   } catch {
    return null;
   }
  }

  static bool ClearElectronCaches(PatchTargetId targetId, PatchExecutionOptions options, string targetPath, out string warningNote) {
   warningNote = null;
   bool isIsolated = !options.IncludeHostPaths || !string.IsNullOrWhiteSpace(options.FixtureRoot);
   if (isIsolated && options.CacheRootsOverride == null) {
    return false;
   }
   // Never delete user-writable %AppData% caches from an elevated process;
   // the non-elevated parent clears Electron caches after elevated Apply/Restore returns.
   if (Program.IsAdmin() && options.CacheRootsOverride == null) {
    return false;
   }
   bool clearedAny = false;
   var failedDirs = new List<string>();
   foreach (string dir in GetElectronCacheDirs(targetId, options, targetPath).ToArray()) {
    try {
     PatcherNativeIo.VerifyNoReparseInPath(dir, allowMissingTail: false);
     if (isIsolated && PatcherIsolation.ConflictsWithForbiddenHostRoot(dir)) {
      failedDirs.Add(Path.GetFileName(dir));
      continue;
     }
     if (PatcherIsolation.ContainsReparseDescendant(dir)) {
      failedDirs.Add(Path.GetFileName(dir));
      continue;
     }
     Directory.Delete(dir, recursive: true);
     clearedAny = true;
    } catch {
     failedDirs.Add(Path.GetFileName(dir));
    }
   }
   if (failedDirs.Count > 0) {
    warningNote = L.T("Кэш Electron не удалось полностью очистить; закройте редактор и повторите запуск.");
   }
   return clearedAny;
  }

  internal static PatchOperationResult Fail(
   PatchTargetId targetId,
   PatchState state,
   string code,
   string message,
   string targetPath,
   string ruleId,
   string beforeSha,
   long generation = 0
  ) => new PatchOperationResult(
   false, targetId, state, code, message, targetPath, ruleId, beforeSha, beforeSha, generation, false, Program.IsAdmin(), PatcherMessages.ServerLimitationNote
  );
 }
}
