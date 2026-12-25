using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace AGDNS {
 public enum PatchTargetId {
  Antigravity,
  AntigravityIde,
  CliAgy
 }

 public enum PatchState {
  NotInstalled,
  Unpatched,
  Patched,
  // R-P1: a fallback-only rule (field rename) cannot prove the primary gates were covered,
  // so a successful fallback application is reported as partial success, never as full Patched.
  PartialPatched,
  ExternalPatch,
  StaleAfterUpdate,
  IncompatibleVersion,
  RecoveryNeeded
 }

  public enum PatchSignatureState {
   NotApplicable,
   NotSigned,
   Valid,
   InvalidOrTampered,
   InvalidatedByPatch
  }

  public sealed record PatchCopyStatus(
   string Path,
   PatchState State,
   string Version,
   bool CanApply,
   bool CanRestore,
   bool RequiresElevation,
   bool IsIdeHub = false
  ) {
   public string InstallId => PatchTargetCatalog.InstallIdFor(Path);
  }

  // O3-02: shallow inventory row — identity and version only, never a patch proof.
  public sealed record PatchInventoryEntry(
   PatchTargetId TargetId,
   string Path,
   string InstallId,
   string Origin,
   string Version,
   string VersionSource,
   bool IsCustomPath,
   bool IsAdditionalCopy
  );

  public enum PatchExternalBackupState {
   None,
   VerifiedOriginal,
   AlreadyPatched,
   StaleOrMismatched,
   Unreadable,
   ReparseRejected
  }

  public enum PatchBackupState {
   NotNeeded,
   Valid,
   Corrupted,
   Missing
  }

  public enum PatchSiteMatchState {
   Unpatched,
   Patched,
   Missing,
   Ambiguous,
   Mixed
  }

  public sealed record PatchSiteDiagnostic(
   string SiteId,
   PatchSiteMatchState State,
   int UnpatchedMatches,
   int PatchedMatches
  );

 public enum PatchKind {
  BinaryFixedLength,
  TextReplace
 }

 public static class PatcherCodes {
  public const string NoVerifiedRuleForBuild = "NoVerifiedRuleForBuild";
  public const string NotInstalled = "NOT_INSTALLED";
  public const string TargetInUse = "TARGET_IN_USE";
  public const string SymlinkOrReparseRejected = "REPARSE_POINT_REJECTED";
  public const string TargetChangedSinceScan = "TARGET_CHANGED_SINCE_SCAN";
  public const string AlreadyPatched = "ALREADY_PATCHED";
  public const string ExternalPatchDetected = "EXTERNAL_PATCH_DETECTED";
  public const string UnknownVersion = "UNKNOWN_VERSION";
  public const string StaleAfterUpdate = "STALE_AFTER_UPDATE";
  public const string PartialPatchDetected = "PARTIAL_PATCH_DETECTED";
  public const string AmbiguousMatch = "AMBIGUOUS_PATCH_MATCH";
  public const string NoBackupAvailable = "NO_BACKUP_AVAILABLE";
  public const string VaultCasMismatch = "VAULT_CAS_MISMATCH";
  public const string VaultUntrustedAcl = "VAULT_UNTRUSTED_ACL";
  public const string PatcherLockContention = "PATCHER_LOCK_CONTENTION";
  public const string ElevationRequired = "PATCHER_ELEVATION_REQUIRED";
  public const string ElevationCancelled = "PATCHER_UAC_CANCELLED";
  public const string ElevationExpired = "PATCHER_ELEVATION_EXPIRED";
  public const string ElevationTimeout = "PATCHER_ELEVATION_TIMEOUT";
  public const string ElevationStartFailed = "PATCHER_ELEVATION_START_FAILED";
  public const string PendingOperationUnresolved = "PATCHER_OPERATION_UNCONFIRMED";
  public const string PendingOperationInProgress = "PATCHER_OPERATION_IN_PROGRESS";
  public const string PostWriteVerifyFailed = "POST_WRITE_VERIFY_FAILED";
  public const string InvalidRule = "INVALID_PATCH_RULE";
  public const string AuthBypassForbidden = "AUTH_BYPASS_RULE_FORBIDDEN";
  public const string VersionMismatch = "VERSION_MISMATCH";
  public const string ReadFailed = "TARGET_READ_FAILED";
  public const string WriteBlockedBySecurity = "WRITE_BLOCKED_BY_SECURITY";
  public const string InsufficientSpace = "INSUFFICIENT_DISK_SPACE";
  public const string Applied = "PATCH_APPLIED";
  public const string PartialPatchApplied = "PATCH_APPLIED_PARTIAL";
  public const string Restored = "PATCH_RESTORED";
  public const string DryRunReady = "DRY_RUN_READY";
 }

 public enum PatchSeverity {
  Ok,
  Warning,
  Fail
 }

 public static class PatcherMessages {
  public static PatchSeverity StateSeverity(PatchState state) => state switch {
   PatchState.RecoveryNeeded => PatchSeverity.Fail,
   PatchState.PartialPatched or PatchState.ExternalPatch or PatchState.StaleAfterUpdate or PatchState.IncompatibleVersion => PatchSeverity.Warning,
   _ => PatchSeverity.Ok
  };

  // Shared severity predicate across Doctor, --patcher-status CLI, and Patch tab GUI (B3 / A1).
  public static PatchSeverity StatusSeverity(PatchTargetStatus status) {
   if (status == null) return PatchSeverity.Ok;
   var worst = StateSeverity(status.State);
   if (string.Equals(status.ReasonCode, PatcherCodes.PendingOperationUnresolved, StringComparison.Ordinal)) {
    worst = PatchSeverity.Fail;
   } else if (string.Equals(status.ReasonCode, PatcherCodes.PartialPatchDetected, StringComparison.Ordinal) && worst < PatchSeverity.Warning) {
    worst = PatchSeverity.Warning;
   }
   if (!status.IsCustomPath && !status.AdditionalCopies.IsDefaultOrEmpty) {
    foreach (var copy in status.AdditionalCopies) {
     if (copy == null) continue;
     var cs = StateSeverity(copy.State);
     if (cs > worst) worst = cs;
    }
    if (worst == PatchSeverity.Ok && PatchTargetStatus.IsPatchedState(status.State) && status.HasIncompleteAdditionalCopy) {
     worst = PatchSeverity.Warning;
    }
   }
   return worst;
  }

  public static string StateLabel(PatchState state) => state switch {
   PatchState.NotInstalled => L.T("Приложение не найдено"),
   PatchState.Unpatched => L.T("Патч доступен"),
   PatchState.Patched => L.T("Патч применён"),
   PatchState.PartialPatched => L.T("Патч применён частично"),
   PatchState.ExternalPatch => L.T("Патч применён (внешне)"),
   PatchState.StaleAfterUpdate => L.T("Устарело"),
   PatchState.IncompatibleVersion => L.T("Патч недоступен"),
   PatchState.RecoveryNeeded => L.T("Требуется восстановление"),
   _ => state.ToString()
  };

  public static string NoVerifiedRuleMessage => L.T("Нет подтверждённого правила для данной версии");

  public static string ServerLimitationNote => L.T("Локальный обход региональных ограничений. Серверные ошибки HTTP 403/500 и ограничения аккаунта не обходит.");
 }

 public sealed record PatchTargetDescriptor(
  PatchTargetId Id,
  string DisplayName,
  string RelativeBinaryHint,
  bool IsElectronJs
 );

 public static class PatchTargetCatalog {
  public static readonly ImmutableArray<PatchTargetDescriptor> All = ImmutableArray.Create(
   new PatchTargetDescriptor(PatchTargetId.Antigravity, "Antigravity", @"resources\bin\language_server.exe", false),
   new PatchTargetDescriptor(PatchTargetId.AntigravityIde, "Antigravity IDE", @"resources\app\out\main.js", true),
   new PatchTargetDescriptor(PatchTargetId.CliAgy, "CLI (agy)", "agy.exe", false)
  );

  public static PatchTargetDescriptor Get(PatchTargetId id) {
   foreach (var item in All) {
    if (item.Id == id) return item;
   }
   throw new ArgumentOutOfRangeException(nameof(id), id, "Unknown patch target.");
  }

  // O3-01: stable per-install identity from the canonical path only. The same file reached
   // through case or separator variants yields the same id; different copies never share one.
   // This is an inventory identity for selection/plans — it grants no mutation permission.
   public static string InstallIdFor(string canonicalPath) {
    if (string.IsNullOrWhiteSpace(canonicalPath)) return null;
    string canon;
    try { canon = System.IO.Path.GetFullPath(canonicalPath.Trim().Trim('"', '\'')); } catch { canon = canonicalPath.Trim(); }
    return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(canon.ToLowerInvariant()))).Substring(0, 16).ToLowerInvariant();
   }

   public static bool TryParseId(string raw, out PatchTargetId id) {
   id = PatchTargetId.Antigravity;
   if (string.IsNullOrWhiteSpace(raw)) return false;
   switch (raw.Trim().ToLowerInvariant()) {
    case "antigravity":
    case "manager":
    case "language_server":
     id = PatchTargetId.Antigravity;
     return true;
    case "antigravityide":
    case "antigravity-ide":
    case "ide":
     id = PatchTargetId.AntigravityIde;
     return true;
    case "cliagy":
    case "cli-agy":
    case "cli":
    case "agy":
     id = PatchTargetId.CliAgy;
     return true;
    default:
     return false;
   }
  }
 }

 public sealed record PatchByteSiteVariant(
  string VariantId,
  string PatternHex,
  int PatchOffset,
  string ExpectedOriginalHex,
  string ReplacementHex,
  string Architecture = null
 );

 public sealed record PatchByteSite(
  string SiteId,
  string PatternHex,
  int PatchOffset,
  string ExpectedOriginalHex,
  string ReplacementHex,
  bool AllowMultiple,
  string Architecture = "any",
  ImmutableArray<PatchByteSiteVariant> AlternativeSites = default
 ) {
  public ImmutableArray<PatchByteSiteVariant> AlternativeSites { get; init; } =
   AlternativeSites.IsDefault ? ImmutableArray<PatchByteSiteVariant>.Empty : AlternativeSites;
 }

 public sealed record PatchTextReplacement(
  string SiteId,
  string SearchText,
  string ReplaceText,
  bool AllowMultiple,
  bool IsRegex = false,
  string PatchedMarker = null,
  string PatchedMarkerRegex = null
 );

 public sealed record PatchRule(
  string Id,
  PatchTargetId TargetId,
  string DisplayName,
  string Description,
  string MinVersion,
  string MaxVersion,
  PatchKind Kind,
  ImmutableArray<PatchByteSite> ByteSites,
  ImmutableArray<PatchTextReplacement> TextReplacements,
  bool RequiresVerifiedBuild = true,
  bool IsBuiltIn = false,
  string DisplayNameEn = null,
  string DescriptionEn = null,
  bool IsFallback = false,
  bool IsLegacySuperseded = false
 ) {
  public string DisplayNameFor(bool english) => english && !string.IsNullOrWhiteSpace(DisplayNameEn) ? DisplayNameEn : DisplayName;
  public string DescriptionFor(bool english) => english && !string.IsNullOrWhiteSpace(DescriptionEn) ? DescriptionEn : Description;
 }

 public sealed record PatchRuleSummary(
  string RuleId,
  string DisplayName,
  string Description,
  bool Compatible,
  string CompatibilityNote,
  ImmutableArray<PatchSiteDiagnostic> SiteDiagnostics = default
 ) {
  public ImmutableArray<PatchSiteDiagnostic> SiteDiagnostics { get; init; } =
   SiteDiagnostics.IsDefault ? ImmutableArray<PatchSiteDiagnostic>.Empty : SiteDiagnostics;
 }

 public sealed record PatchTargetStatus(
  PatchTargetId TargetId,
  string DisplayName,
  PatchState State,
  string StateLabel,
  string TargetPath,
  string Version,
  string VersionSource,
  string CurrentSha256,
  long FileSize,
  bool WritableByCurrentUser,
  bool RequiresElevation,
  bool HasVaultBackup,
  string ActiveRuleId,
  string ReasonCode,
  string Message,
  string LimitationNote,
  ImmutableArray<PatchRuleSummary> AvailableRules,
  PatchSignatureState SignatureState = PatchSignatureState.NotApplicable,
  string SignatureDetail = null,
  ImmutableArray<string> AdditionalPaths = default,
  string Architecture = null,
  bool SignatureMatched = false,
  PatchExternalBackupState ExternalBackupState = PatchExternalBackupState.None,
  string ExternalBackupPath = null,
  string VaultBackupSha256 = null,
  bool IsCustomPath = false,
  bool UpdatedSinceLastPatch = false,
  string StaleVaultBackupSha256 = null,
  string StaleJournalVersion = null,
  string SignaturePublisher = null,
  ImmutableArray<PatchCopyStatus> AdditionalCopies = default
 ) {
  public ImmutableArray<string> AdditionalPaths { get; init; } = AdditionalPaths.IsDefault ? ImmutableArray<string>.Empty : AdditionalPaths;
  public ImmutableArray<PatchCopyStatus> AdditionalCopies { get; init; } = AdditionalCopies.IsDefault ? ImmutableArray<PatchCopyStatus>.Empty : AdditionalCopies;
  public static bool IsPatchedState(PatchState state) => state == PatchState.Patched || state == PatchState.PartialPatched;
  public bool HasUnpatchedAdditionalCopy => !AdditionalCopies.IsDefaultOrEmpty && AdditionalCopies.Any(c => c.State == PatchState.Unpatched && c.CanApply);
  public bool HasIncompleteAdditionalCopy => !IsCustomPath && !AdditionalCopies.IsDefaultOrEmpty && AdditionalCopies.Any(c => !IsPatchedState(c.State) && c.State != PatchState.ExternalPatch);
  public bool HasRestorableAdditionalCopy => !IsCustomPath && !AdditionalCopies.IsDefaultOrEmpty && AdditionalCopies.Any(c => c.CanRestore);
  public bool CanSyncCopies => !IsCustomPath && (IsPatchedState(State) || State == PatchState.ExternalPatch) && HasUnpatchedAdditionalCopy;
  public bool CanApply => State == PatchState.Unpatched && AvailableRules.Any(r => r.Compatible);
  public bool CanRestore => (HasVaultBackup && (IsPatchedState(State) || State == PatchState.RecoveryNeeded)) ||
                            (State == PatchState.ExternalPatch && ExternalBackupState == PatchExternalBackupState.VerifiedOriginal);
  public bool CanDryRun => State == PatchState.Unpatched && AvailableRules.Any(r => r.Compatible);
  public bool CanInspect => State != PatchState.NotInstalled && !string.IsNullOrWhiteSpace(TargetPath);
  // O3-01: stable per-install identity (canonical path derived) and inventory origin.
  public string InstallId => PatchTargetCatalog.InstallIdFor(TargetPath);
  public string EffectiveOrigin => IsCustomPath ? "manual" : "discovery";
 }

 public sealed record PatchDiffHunk(
  string SiteId,
  long Offset,
  int Length,
  string OriginalPreview,
  string PatchedPreview
 );

 public sealed record PatchDryRunPlan(
  bool Success,
  PatchTargetId TargetId,
  string RuleId,
  string TargetPath,
  string Version,
  string OriginalSha256,
  string PredictedSha256,
  long OriginalSize,
  long PredictedSize,
  bool RequiresElevation,
  bool TargetInUse,
  ImmutableArray<PatchDiffHunk> Hunks,
  ImmutableArray<string> CacheDirectoriesToClear,
  string ReasonCode,
  string Message,
  string Architecture = null,
  bool SignatureMatched = false,
  bool IsAlreadyPatched = false,
  PatchSignatureState SignatureState = PatchSignatureState.NotApplicable,
  bool HasVaultBackup = false,
  PatchExternalBackupState ExternalBackupState = PatchExternalBackupState.None,
  string ExternalBackupPath = null,
  ImmutableArray<PatchSiteDiagnostic> SiteDiagnostics = default,
  string SignaturePublisher = null,
  string SignatureDetail = null
 ) {
  public ImmutableArray<PatchSiteDiagnostic> SiteDiagnostics { get; init; } =
   SiteDiagnostics.IsDefault ? ImmutableArray<PatchSiteDiagnostic>.Empty : SiteDiagnostics;
  // O3-03: plan identity is the target install, derived from the canonical target path.
  public string InstallId => PatchTargetCatalog.InstallIdFor(TargetPath);
 }

 public sealed record PatchCopyOutcome(
  string Path,
  bool Success,
  PatchState ResultingState,
  string ReasonCode,
  string BeforeSha256,
  string AfterSha256,
  string RuleId,
  string Message
 );

 public sealed record PatchOperationResult(
  bool Success,
  PatchTargetId TargetId,
  PatchState ResultingState,
  string ReasonCode,
  string Message,
  string TargetPath,
  string RuleId,
  string BeforeSha256,
  string AfterSha256,
  long JournalGeneration,
  bool CacheCleared,
  bool Elevated,
  string LimitationNote,
  ImmutableArray<PatchCopyOutcome> CopyResults = default
 ) {
  public ImmutableArray<PatchCopyOutcome> CopyResults { get; init; } =
   CopyResults.IsDefault ? ImmutableArray<PatchCopyOutcome>.Empty : CopyResults;
 }

 internal sealed record CompiledByteSite(
  PatchByteSite Site,
  byte?[] UnpatchedMask,
  byte?[] PatchedMask,
  byte?[] ExpectedOriginalMask,
  byte[] Replacement,
  int PatchOffset = 0,
  string VariantId = "primary",
  string EffectiveArchitecture = "any"
 );

 internal static class PatcherJson {
  internal static readonly JsonSerializerOptions Options = CreateOptions();

  static JsonSerializerOptions CreateOptions() {
   var opts = new JsonSerializerOptions {
    IncludeFields = true,
    PropertyNameCaseInsensitive = true,
    WriteIndented = true
   };
   opts.Converters.Add(new JsonStringEnumConverter());
   return opts;
  }
 }

 public sealed class PatchRuleCatalog {
  static readonly string[] ForbiddenAuthMarkers = {
   "hasValidAuth",
   "isChannelChanged"
  };

  // Clean-room verified regional-restriction bypass rules.
  // Any unknown or modified binary without a verified anchor fails closed with NoVerifiedRuleForBuild.
  // 1.2.5 R-P2 version policy (decision: explicit MaxVersion bounds, no open-ended null):
  // every built-in rule declares MinVersion and a finite MaxVersion for its verified client line
  // (Antigravity/IDE 2.xx -> 2.99.99, agy 1.xx -> 1.99.99). A newer major line fails closed as
  // VersionMismatch until a rule revision is shipped; no silent unknown build admission is allowed.
  // R-P3 unknown version (no source) is likewise refused with UnknownVersion instead of a SHA-mask guess.
  static readonly ImmutableArray<PatchByteSiteVariant> RegionGateX64Variants = ImmutableArray.Create(
   new PatchByteSiteVariant(
    VariantId: "disp32-rcx",
    PatternHex: "80 79 08 00 74 ?? 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 60 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 68",
    PatchOffset: 0,
    ExpectedOriginalHex: "80 79 08 00 74 ??",
    ReplacementHex: "C6 41 08 01 90 90",
    Architecture: "x64"
   ),
   new PatchByteSiteVariant(
    VariantId: "disp32-rdx",
    PatternHex: "80 7A 08 00 74 ?? 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 60 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 68",
    PatchOffset: 0,
    ExpectedOriginalHex: "80 7A 08 00 74 ??",
    ReplacementHex: "C6 42 08 01 90 90",
    Architecture: "x64"
   ),
   new PatchByteSiteVariant(
    VariantId: "disp8-rax",
    PatternHex: "80 78 08 00 74 ?? 48 8B ?? 24 ?? 48 89 ?? 60 48 8B ?? 24 ?? 48 89 ?? 68",
    PatchOffset: 0,
    ExpectedOriginalHex: "80 78 08 00 74 ??",
    ReplacementHex: "C6 40 08 01 90 90",
    Architecture: "x64"
   ),
   new PatchByteSiteVariant(
    VariantId: "disp8-disp32-rax",
    PatternHex: "80 78 08 00 74 ?? 48 8B ?? 24 ?? 48 89 ?? 60 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 68",
    PatchOffset: 0,
    ExpectedOriginalHex: "80 78 08 00 74 ??",
    ReplacementHex: "C6 40 08 01 90 90",
    Architecture: "x64"
   ),
   new PatchByteSiteVariant(
    VariantId: "disp32-disp8-rax",
    PatternHex: "80 78 08 00 74 ?? 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 60 48 8B ?? 24 ?? 48 89 ?? 68",
    PatchOffset: 0,
    ExpectedOriginalHex: "80 78 08 00 74 ??",
    ReplacementHex: "C6 40 08 01 90 90",
    Architecture: "x64"
   )
  );

  public static readonly PatchRuleCatalog BuiltIn = new PatchRuleCatalog(new[] {
   // AGDNS 1.2.4.1+: Antigravity 2.40+/2.41+ complete regional bypass rule.
   // Combines three verified x64 code sites (PersonalAuthValidator.Validate, checkFreeTierEligibility
   // loop tail, and unified sentinel choice +0x98 -> +8) with clean-room equal-length protobuf/JSON
   // eligibility field renaming ("ineligible" -> "agdnsfield", 10 lowercase ASCII letters so Go
   // FileDescriptorProto names, camelCase JsonNames, and struct tags remain 100% consistent while
   // server JSON ineligibleTiers / oneof ineligible payloads are ignored).
   new PatchRule(
    Id: "antigravity-ls-region-241-x64",
    // MaxVersion pinned by R-P2 policy (2.xx line)
    TargetId: PatchTargetId.Antigravity,
    DisplayName: "2.40+ x64 · Полный обход региона (рекомендуется)",
    Description: "Полный локальный патч региональных ограничений Antigravity 2.40+ (x64): PersonalAuthValidator.Validate, checkFreeTierEligibility, unified sentinel choice и переименование protobuf/JSON-поля ineligible.",
    MinVersion: "2.40.0",
    MaxVersion: "2.99.99",
    Kind: PatchKind.BinaryFixedLength,
    ByteSites: ImmutableArray.Create(
     new PatchByteSite(
      SiteId: "ls-region-gate-241-x64",
      PatternHex: "80 78 08 00 74 ?? 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 60 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 68",
      PatchOffset: 0,
      ExpectedOriginalHex: "80 78 08 00 74 ??",
      ReplacementHex: "C6 40 08 01 90 90",
      AllowMultiple: false,
      Architecture: "x64",
      AlternativeSites: RegionGateX64Variants
     ),
     new PatchByteSite(
      SiteId: "ls-freetier-gate-x64",
      PatternHex: "48 89 48 10 48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50 C9 C3 ?? FF ?? ?? 39 ??",
      PatchOffset: 4,
      ExpectedOriginalHex: "48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50",
      ReplacementHex: "C6 40 08 01 31 C9 48 89 48 18 90 90 90 90 90",
      AllowMultiple: false,
      Architecture: "x64",
      AlternativeSites: ImmutableArray.Create(
       new PatchByteSiteVariant(
        VariantId: "return-nil",
        PatternHex: "48 89 48 10 48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50 C9 C3 31 C0 C9 C3",
        PatchOffset: 4,
        ExpectedOriginalHex: "48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50",
        ReplacementHex: "C6 40 08 01 31 C9 48 89 48 18 90 90 90 90 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "loop-lea-rdx",
        PatternHex: "48 89 48 10 48 8D 15 ?? ?? ?? ?? 48 89 50 48 48 89 48 50 C9 C3 ?? FF ?? ?? 39 ??",
        PatchOffset: 4,
        ExpectedOriginalHex: "48 8D 15 ?? ?? ?? ?? 48 89 50 48 48 89 48 50",
        ReplacementHex: "C6 40 08 01 31 C9 48 89 48 18 90 90 90 90 90",
        Architecture: "x64"
       )
      )
     ),
     new PatchByteSite(
      SiteId: "ls-sentinel-gate-x64",
      PatternHex: "48 8D 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? C6 80 98 00 00 00 01 48 8D 0D ?? ?? ?? ?? 48 89 48 48",
      PatchOffset: 12,
      ExpectedOriginalHex: "C6 80 98 00 00 00 01",
      ReplacementHex: "C6 80 08 00 00 00 01",
      AllowMultiple: false,
      Architecture: "x64",
      AlternativeSites: ImmutableArray.Create(
       new PatchByteSiteVariant(
        VariantId: "lea-rdx",
        PatternHex: "48 8D 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? C6 80 98 00 00 00 01 48 8D 15 ?? ?? ?? ?? 48 89 50 48",
        PatchOffset: 12,
        ExpectedOriginalHex: "C6 80 98 00 00 00 01",
        ReplacementHex: "C6 80 08 00 00 00 01",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "lea-rbx",
        PatternHex: "48 8D 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? C6 80 98 00 00 00 01 48 8D 1D ?? ?? ?? ?? 48 89 58 48",
        PatchOffset: 12,
        ExpectedOriginalHex: "C6 80 98 00 00 00 01",
        ReplacementHex: "C6 80 08 00 00 00 01",
        Architecture: "x64"
       )
      )
     ),
     // Clean-room equal-length protobuf/JSON field rename: "ineligible" -> "agdnsfield" (10 bytes).
     new PatchByteSite(
      SiteId: "ls-ineligible-field-x64",
      PatternHex: "69 6E 65 6C 69 67 69 62 6C 65",
      PatchOffset: 0,
      ExpectedOriginalHex: "69 6E 65 6C 69 67 69 62 6C 65",
      ReplacementHex: "61 67 64 6E 73 66 69 65 6C 64",
      AllowMultiple: true,
      Architecture: "x64"
     )
    ),
    TextReplacements: ImmutableArray<PatchTextReplacement>.Empty,
    RequiresVerifiedBuild: true,
    IsBuiltIn: true,
    DisplayNameEn: "2.40+ x64 · Full region bypass (recommended)",
    DescriptionEn: "Complete local patch for the regional gates in Antigravity 2.40+ (x64): PersonalAuthValidator.Validate, checkFreeTierEligibility, unified sentinel choice, and renaming the ineligible protobuf/JSON field."
   ),
   // Pre-2.40 Antigravity Desktop x64 single-site rule (capped at 2.39.99 so 2.40+ builds
   // always auto-select the complete 4-site rule or universal field-rename fallback).
   new PatchRule(
    Id: "antigravity-ls-region-x64",
    TargetId: PatchTargetId.Antigravity,
    DisplayName: "x64 · Обход региона (language_server)",
    Description: "Обход регионального ограничения клиента Antigravity (x64).",
    MinVersion: "2.15.0",
    MaxVersion: "2.39.99",
    Kind: PatchKind.BinaryFixedLength,
    ByteSites: ImmutableArray.Create(
     new PatchByteSite(
      SiteId: "ls-region-gate-x64",
      PatternHex: "80 78 08 00 74 ?? 48 8B ?? 24 ?? 48 89 ?? 60",
      PatchOffset: 0,
      ExpectedOriginalHex: "80 78 08 00 74 ??",
      ReplacementHex: "C6 40 08 01 90 90",
      AllowMultiple: false,
      Architecture: "x64"
     )
    ),
    TextReplacements: ImmutableArray<PatchTextReplacement>.Empty,
    RequiresVerifiedBuild: true,
    IsBuiltIn: true,
    DisplayNameEn: "x64 · Region bypass (language_server)",
    DescriptionEn: "Bypasses the regional gate in the Antigravity client binary (x64)."
   ),
   // Architecture-independent resilient fallback: renames the protobuf/JSON field "ineligible" -> "agdnsfield"
   // without code-pattern dependencies, so future builds survive Go codegen drift (x64 & arm64).
   // Catalogued AFTER antigravity-ls-region-241-x64 and BEFORE legacy 1-site 240 so future builds where
   // checkFreeTier/sentinel drift automatically pick this complete field-rename bypass instead of the
   // superseded 1-site 240 rule.
   new PatchRule(
    Id: "antigravity-ls-field-rename",
    TargetId: PatchTargetId.Antigravity,
    DisplayName: "Запасной · Переименование поля",
    Description: "Устойчивый запасной патч без кодовых сигнатур (x64/arm64): переименование protobuf/JSON-поля ineligible во всех вхождениях. Автовыбор при изменении кодовых сигнатур в новых сборках.",
    MinVersion: "2.15.0",
    MaxVersion: "2.99.99",
    Kind: PatchKind.BinaryFixedLength,
    ByteSites: ImmutableArray.Create(
     new PatchByteSite(
      SiteId: "ls-ineligible-field",
      PatternHex: "69 6E 65 6C 69 67 69 62 6C 65",
      PatchOffset: 0,
      ExpectedOriginalHex: "69 6E 65 6C 69 67 69 62 6C 65",
      ReplacementHex: "61 67 64 6E 73 66 69 65 6C 64",
      AllowMultiple: true,
      Architecture: "any"
     )
    ),
    TextReplacements: ImmutableArray<PatchTextReplacement>.Empty,
    RequiresVerifiedBuild: true,
    IsBuiltIn: true,
    DisplayNameEn: "Fallback · Field rename",
    DescriptionEn: "Code-independent resilient fallback (x64/arm64): renames the ineligible protobuf/JSON field at every occurrence. Auto-selected when code patterns change in newer builds.",
    IsFallback: true
   ),
   // Superseded 1.2.4 single-site rule retained strictly for backwards recognition and upgrade detection
   // of existing 1.2.4-patched installations (marked IsLegacySuperseded).
   new PatchRule(
    Id: "antigravity-ls-region-240-x64",
    TargetId: PatchTargetId.Antigravity,
    DisplayName: "2.40 legacy · Базовый обход (устаревшее)",
    Description: "Устаревшее односайтовое правило 1.2.4 (только Validate); сохранено для распознавания и обновления старых установок.",
    MinVersion: "2.40.0",
    MaxVersion: "2.99.99",
    Kind: PatchKind.BinaryFixedLength,
    ByteSites: ImmutableArray.Create(
     new PatchByteSite(
      SiteId: "ls-region-gate-240-x64",
      PatternHex: "80 78 08 00 74 ?? 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 60 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 68",
      PatchOffset: 0,
      ExpectedOriginalHex: "80 78 08 00 74 ??",
      ReplacementHex: "C6 40 08 01 90 90",
      AllowMultiple: false,
      Architecture: "x64",
      AlternativeSites: RegionGateX64Variants
     )
    ),
    TextReplacements: ImmutableArray<PatchTextReplacement>.Empty,
    RequiresVerifiedBuild: true,
    IsBuiltIn: true,
    DisplayNameEn: "2.40 legacy · Basic gate only (legacy)",
    DescriptionEn: "Superseded 1.2.4 single-site rule (Validate only); kept for recognizing and upgrading older installations.",
    IsLegacySuperseded: true
   ),
   new PatchRule(
    Id: "antigravity-ide-region-js",
    TargetId: PatchTargetId.AntigravityIde,
    DisplayName: "JS · Обход региона (рекомендуется)",
    Description: "Обход регионального флага в main.js Antigravity IDE (для панели агента и входа также нужен патч CLI (agy)).",
    MinVersion: "2.5.5",
    MaxVersion: "2.99.99",
    Kind: PatchKind.TextReplace,
    ByteSites: ImmutableArray<PatchByteSite>.Empty,
    TextReplacements: ImmutableArray.Create(
     new PatchTextReplacement(
      SiteId: "ide-region-gate",
      SearchText: @"(resetIsTierGCPTos\(\)\s*,\s*)(?:this|[A-Za-z_$][A-Za-z_$0-9]*)(?:\.[A-Za-z_$][A-Za-z_$0-9]*)+\.isGoogleInternal\b",
      ReplaceText: "resetIsTierGCPTos(),true",
      AllowMultiple: true,
      IsRegex: true,
      PatchedMarker: "resetIsTierGCPTos(),true",
      PatchedMarkerRegex: @"resetIsTierGCPTos\(\)\s*,\s*true\b"
     )
    ),
    RequiresVerifiedBuild: true,
    IsBuiltIn: true,
    DisplayNameEn: "JS · Region bypass (recommended)",
    DescriptionEn: "Bypasses the regional flag in Antigravity IDE main.js (also patch CLI (agy) for the agent panel and sign-in)."
   ),
   // Resilient IDE fallback: if future IDE builds refactor resetIsTierGCPTos()/isGoogleInternal,
   // renaming property access .ineligibleTiers -> .agdnsfieldTiers bypasses the free-tier refusal loop.
   new PatchRule(
    Id: "antigravity-ide-ineligible-js",
    TargetId: PatchTargetId.AntigravityIde,
    DisplayName: "JS · Поле ineligibleTiers (запасной)",
    Description: "Устойчивый запасной патч для main.js Antigravity IDE: переименование свойства .ineligibleTiers, если основная сигнатура изменилась в новой версии.",
    MinVersion: "2.5.5",
    MaxVersion: "2.99.99",
    Kind: PatchKind.TextReplace,
    ByteSites: ImmutableArray<PatchByteSite>.Empty,
    TextReplacements: ImmutableArray.Create(
     new PatchTextReplacement(
      SiteId: "ide-ineligible-tiers",
      SearchText: @"\.ineligibleTiers\b",
      ReplaceText: ".agdnsfieldTiers",
      AllowMultiple: true,
      IsRegex: true,
      PatchedMarker: ".agdnsfieldTiers",
      PatchedMarkerRegex: @"\.agdnsfieldTiers\b"
     )
    ),
    RequiresVerifiedBuild: true,
    IsBuiltIn: true,
    DisplayNameEn: "JS · ineligibleTiers property (fallback)",
    DescriptionEn: "Resilient fallback for Antigravity IDE main.js: renames .ineligibleTiers property access when the primary signature changes in newer builds.",
    IsFallback: true
   ),
   // AGDNS 1.2.4.1+: Complete agy.exe 1.5.30+/1.5.31+ regional bypass (CLI + Antigravity IDE hub).
   // Catalogued FIRST for CliAgy so newer/complete builds always auto-select the 6-site rule ahead of
   // pre-1.5.30 rules whose patterns overlap its disp8/return-nil variants.
   // Patches all 5 verified x64 code sites (eligibility, auth result, PersonalAuthValidator.Validate,
   // checkFreeTierEligibility, and unified sentinel choice) plus clean-room equal-length protobuf/JSON
   // eligibility field renaming ("ineligible" -> "agdnsfield").
   new PatchRule(
    Id: "agy-cli-region-1530-x64",
    TargetId: PatchTargetId.CliAgy,
    DisplayName: "1.5.30+ x64 · Полный обход региона (рекомендуется)",
    Description: "Полное снятие региональных ограничений CLI и hub-сервера Antigravity IDE в agy.exe 1.5.30+ (x64): все 5 кодовых участков (вкл. unified sentinel choice) и переименование protobuf/JSON-поля ineligible.",
    MinVersion: "1.5.30",
    MaxVersion: "1.99.99",
    Kind: PatchKind.BinaryFixedLength,
    ByteSites: ImmutableArray.Create(
     new PatchByteSite(
      SiteId: "agy-eligibility-x64",
      PatternHex: "48 85 C0 0F 85 ?? ?? ?? ?? 48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
      PatchOffset: 18,
      ExpectedOriginalHex: "80 79 08 00",
      ReplacementHex: "48 85 C9 90",
      AllowMultiple: false,
      Architecture: "x64",
      AlternativeSites: ImmutableArray.Create(
       new PatchByteSiteVariant(
        VariantId: "rax-stack",
        PatternHex: "48 85 C9 0F 85 ?? ?? ?? ?? 48 85 C0 0F 84 ?? ?? ?? ?? 80 78 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
        PatchOffset: 18,
        ExpectedOriginalHex: "80 78 08 00",
        ReplacementHex: "48 85 C0 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "rdx-stack",
        PatternHex: "48 85 C0 0F 85 ?? ?? ?? ?? 48 85 D2 0F 84 ?? ?? ?? ?? 80 7A 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
        PatchOffset: 18,
        ExpectedOriginalHex: "80 7A 08 00",
        ReplacementHex: "48 85 D2 90",
        Architecture: "x64"
       ),
       // Go x86-64 alignment padding (nop1..nop8) between jne rel32 and test rcx, rcx (observed nop4 in agy.exe 1.6.4).
       new PatchByteSiteVariant(
        VariantId: "rcx-nop1",
        PatternHex: "48 85 C0 0F 85 ?? ?? ?? ?? 90 48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
        PatchOffset: 19,
        ExpectedOriginalHex: "80 79 08 00",
        ReplacementHex: "48 85 C9 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "rcx-nop2",
        PatternHex: "48 85 C0 0F 85 ?? ?? ?? ?? 66 90 48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
        PatchOffset: 20,
        ExpectedOriginalHex: "80 79 08 00",
        ReplacementHex: "48 85 C9 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "rcx-nop3",
        PatternHex: "48 85 C0 0F 85 ?? ?? ?? ?? 0F 1F 00 48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
        PatchOffset: 21,
        ExpectedOriginalHex: "80 79 08 00",
        ReplacementHex: "48 85 C9 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "rcx-nop4",
        PatternHex: "48 85 C0 0F 85 ?? ?? ?? ?? 0F 1F 40 00 48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
        PatchOffset: 22,
        ExpectedOriginalHex: "80 79 08 00",
        ReplacementHex: "48 85 C9 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "rcx-nop5",
        PatternHex: "48 85 C0 0F 85 ?? ?? ?? ?? 0F 1F 44 00 00 48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
        PatchOffset: 23,
        ExpectedOriginalHex: "80 79 08 00",
        ReplacementHex: "48 85 C9 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "rcx-nop6",
        PatternHex: "48 85 C0 0F 85 ?? ?? ?? ?? 66 0F 1F 44 00 00 48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
        PatchOffset: 24,
        ExpectedOriginalHex: "80 79 08 00",
        ReplacementHex: "48 85 C9 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "rcx-nop7",
        PatternHex: "48 85 C0 0F 85 ?? ?? ?? ?? 0F 1F 80 00 00 00 00 48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
        PatchOffset: 25,
        ExpectedOriginalHex: "80 79 08 00",
        ReplacementHex: "48 85 C9 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "rcx-nop8",
        PatternHex: "48 85 C0 0F 85 ?? ?? ?? ?? 0F 1F 84 00 00 00 00 00 48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
        PatchOffset: 26,
        ExpectedOriginalHex: "80 79 08 00",
        ReplacementHex: "48 85 C9 90",
        Architecture: "x64"
       )
      )
     ),
     new PatchByteSite(
      SiteId: "agy-auth-result-x64",
      PatternHex: "48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 89 ?? E8",
      PatchOffset: 9,
      ExpectedOriginalHex: "80 79 08 00",
      ReplacementHex: "48 85 C9 90",
      AllowMultiple: false,
      Architecture: "x64",
      AlternativeSites: ImmutableArray.Create(
       new PatchByteSiteVariant(
        VariantId: "rax-call",
        PatternHex: "48 85 C0 0F 84 ?? ?? ?? ?? 80 78 08 00 0F 85 ?? ?? ?? ?? 48 89 ?? E8",
        PatchOffset: 9,
        ExpectedOriginalHex: "80 78 08 00",
        ReplacementHex: "48 85 C0 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "rdx-call",
        PatternHex: "48 85 D2 0F 84 ?? ?? ?? ?? 80 7A 08 00 0F 85 ?? ?? ?? ?? 48 89 ?? E8",
        PatchOffset: 9,
        ExpectedOriginalHex: "80 7A 08 00",
        ReplacementHex: "48 85 D2 90",
        Architecture: "x64"
       )
      )
     ),
     new PatchByteSite(
      SiteId: "agy-ls-region-x64",
      PatternHex: "80 78 08 00 74 ?? 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 60 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 68",
      PatchOffset: 0,
      ExpectedOriginalHex: "80 78 08 00 74 ??",
      ReplacementHex: "C6 40 08 01 90 90",
      AllowMultiple: false,
      Architecture: "x64",
      AlternativeSites: RegionGateX64Variants
     ),
     new PatchByteSite(
      SiteId: "agy-check-free-tier-x64",
      PatternHex: "48 89 48 10 48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50 C9 C3 ?? FF ?? ?? 39 ??",
      PatchOffset: 4,
      ExpectedOriginalHex: "48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50",
      ReplacementHex: "C6 40 08 01 31 C9 48 89 48 18 90 90 90 90 90",
      AllowMultiple: false,
      Architecture: "x64",
      AlternativeSites: ImmutableArray.Create(
       new PatchByteSiteVariant(
        VariantId: "return-nil",
        PatternHex: "48 89 48 10 48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50 C9 C3 31 C0 C9 C3",
        PatchOffset: 4,
        ExpectedOriginalHex: "48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50",
        ReplacementHex: "C6 40 08 01 31 C9 48 89 48 18 90 90 90 90 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "loop-lea-rdx",
        PatternHex: "48 89 48 10 48 8D 15 ?? ?? ?? ?? 48 89 50 48 48 89 48 50 C9 C3 ?? FF ?? ?? 39 ??",
        PatchOffset: 4,
        ExpectedOriginalHex: "48 8D 15 ?? ?? ?? ?? 48 89 50 48 48 89 48 50",
        ReplacementHex: "C6 40 08 01 31 C9 48 89 48 18 90 90 90 90 90",
        Architecture: "x64"
       )
      )
     ),
     new PatchByteSite(
      SiteId: "agy-sentinel-gate-x64",
      PatternHex: "48 8D 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? C6 80 98 00 00 00 01 48 8D 0D ?? ?? ?? ?? 48 89 48 48",
      PatchOffset: 12,
      ExpectedOriginalHex: "C6 80 98 00 00 00 01",
      ReplacementHex: "C6 80 08 00 00 00 01",
      AllowMultiple: false,
      Architecture: "x64",
      AlternativeSites: ImmutableArray.Create(
       new PatchByteSiteVariant(
        VariantId: "lea-rdx",
        PatternHex: "48 8D 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? C6 80 98 00 00 00 01 48 8D 15 ?? ?? ?? ?? 48 89 50 48",
        PatchOffset: 12,
        ExpectedOriginalHex: "C6 80 98 00 00 00 01",
        ReplacementHex: "C6 80 08 00 00 00 01",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "lea-rbx",
        PatternHex: "48 8D 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? C6 80 98 00 00 00 01 48 8D 1D ?? ?? ?? ?? 48 89 58 48",
        PatchOffset: 12,
        ExpectedOriginalHex: "C6 80 98 00 00 00 01",
        ReplacementHex: "C6 80 08 00 00 00 01",
        Architecture: "x64"
       )
      )
     ),
     new PatchByteSite(
      SiteId: "agy-ineligible-field-x64",
      PatternHex: "69 6E 65 6C 69 67 69 62 6C 65",
      PatchOffset: 0,
      ExpectedOriginalHex: "69 6E 65 6C 69 67 69 62 6C 65",
      ReplacementHex: "61 67 64 6E 73 66 69 65 6C 64",
      AllowMultiple: true,
      Architecture: "x64"
     )
    ),
    TextReplacements: ImmutableArray<PatchTextReplacement>.Empty,
    RequiresVerifiedBuild: true,
    IsBuiltIn: true,
    DisplayNameEn: "1.5.30+ x64 · Full region bypass (recommended)",
    DescriptionEn: "Complete local patch for CLI and Antigravity IDE hub in agy.exe 1.5.30+ (x64): all 5 code sites (including unified sentinel choice) plus renaming the ineligible protobuf/JSON field."
   ),
   new PatchRule(
    Id: "agy-cli-eligibility-1525-x64",
    TargetId: PatchTargetId.CliAgy,
    DisplayName: "x64 · Экран региона (agy 1.5.25–1.5.29)",
    Description: "Полное снятие региональных проверок CLI и hub-сервера Antigravity IDE в agy.exe 1.5.25–1.5.29 (x64).",
    MinVersion: "1.5.25",
    MaxVersion: "1.5.29",
    Kind: PatchKind.BinaryFixedLength,
    ByteSites: ImmutableArray.Create(
     new PatchByteSite(
      SiteId: "agy-eligibility-x64",
      PatternHex: "48 85 C0 0F 84 ?? ?? ?? ?? 80 78 08 00 0F 85 ?? ?? ?? ??",
      PatchOffset: 9,
      ExpectedOriginalHex: "80 78 08 00",
      ReplacementHex: "48 85 C0 90",
      AllowMultiple: false,
      Architecture: "x64"
     ),
     new PatchByteSite(
      SiteId: "agy-auth-result-x64",
      PatternHex: "48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ??",
      PatchOffset: 9,
      ExpectedOriginalHex: "80 79 08 00",
      ReplacementHex: "48 85 C9 90",
      AllowMultiple: false,
      Architecture: "x64"
     ),
     new PatchByteSite(
      SiteId: "agy-ls-region-x64",
      PatternHex: "80 78 08 00 74 ?? 48 8B ?? 24 ?? 48 89 ?? 60",
      PatchOffset: 0,
      ExpectedOriginalHex: "80 78 08 00 74 ??",
      ReplacementHex: "C6 40 08 01 90 90",
      AllowMultiple: false,
      Architecture: "x64"
     ),
     new PatchByteSite(
      SiteId: "agy-check-free-tier-x64",
      PatternHex: "48 89 48 10 48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50 C9 C3 31 C0 C9 C3",
      PatchOffset: 4,
      ExpectedOriginalHex: "48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50",
      ReplacementHex: "C6 40 08 01 31 C9 48 89 48 18 90 90 90 90 90",
      AllowMultiple: false,
      Architecture: "x64"
     )
    ),
    TextReplacements: ImmutableArray<PatchTextReplacement>.Empty,
    RequiresVerifiedBuild: true,
    IsBuiltIn: true,
    DisplayNameEn: "x64 · Region bypass (agy 1.5.25–1.5.29)",
    DescriptionEn: "Bypasses all verified regional eligibility gates in agy.exe 1.5.25–1.5.29 for CLI and Antigravity IDE hub (x64)."
   ),
   new PatchRule(
    Id: "agy-cli-eligibility-x64",
    TargetId: PatchTargetId.CliAgy,
    DisplayName: "x64 · Экран региона (agy)",
    Description: "Полное снятие региональных проверок CLI и hub-сервера Antigravity IDE в agy.exe (x64).",
    MinVersion: "1.0.0",
    MaxVersion: "1.99.99",
    Kind: PatchKind.BinaryFixedLength,
    ByteSites: ImmutableArray.Create(
     new PatchByteSite(
      SiteId: "agy-eligibility-x64",
      PatternHex: "48 85 C0 0F 84 ?? ?? ?? ?? 80 78 08 00 0F 85 ?? ?? ?? ??",
      PatchOffset: 9,
      ExpectedOriginalHex: "80 78 08 00",
      ReplacementHex: "48 85 C0 90",
      AllowMultiple: false,
      Architecture: "x64"
     ),
     new PatchByteSite(
      SiteId: "agy-auth-result-x64",
      PatternHex: "48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ??",
      PatchOffset: 9,
      ExpectedOriginalHex: "80 79 08 00",
      ReplacementHex: "48 85 C9 90",
      AllowMultiple: false,
      Architecture: "x64"
     ),
     new PatchByteSite(
      SiteId: "agy-ls-region-x64",
      PatternHex: "80 78 08 00 74 ?? 48 8B ?? 24 ?? 48 89 ?? 60",
      PatchOffset: 0,
      ExpectedOriginalHex: "80 78 08 00 74 ??",
      ReplacementHex: "C6 40 08 01 90 90",
      AllowMultiple: false,
      Architecture: "x64"
     ),
     new PatchByteSite(
      SiteId: "agy-validate-onboard-x64",
      PatternHex: "48 89 50 10 48 8D 15 ?? ?? ?? ?? 48 89 50 48 48 89 70 50 31 DB 31 C9 C9 C3",
      PatchOffset: 11,
      ExpectedOriginalHex: "48 89 50 48 48 89 70 50 31 DB 31 C9",
      ReplacementHex: "C6 40 08 01 31 DB 31 C9 48 89 58 18",
      AllowMultiple: false,
      Architecture: "x64"
     )
    ),
    TextReplacements: ImmutableArray<PatchTextReplacement>.Empty,
    RequiresVerifiedBuild: true,
    IsBuiltIn: true,
    DisplayNameEn: "x64 · Region bypass (agy)",
    DescriptionEn: "Bypasses all verified regional eligibility gates in agy.exe for CLI and Antigravity IDE hub (x64)."
   ),
   // Architecture-independent resilient CLI/IDE-hub fallback (x64 & arm64): survives Go codegen drift across future agy updates.
   new PatchRule(
    Id: "agy-cli-field-rename",
    TargetId: PatchTargetId.CliAgy,
    DisplayName: "Запасной · Переименование поля",
    Description: "Устойчивый запасной патч для agy.exe без кодовых сигнатур (x64/arm64): переименование protobuf/JSON-поля ineligible во всех вхождениях. Автовыбор при изменении кодовых сигнатур в новых сборках.",
    MinVersion: "1.0.0",
    MaxVersion: "1.99.99",
    Kind: PatchKind.BinaryFixedLength,
    ByteSites: ImmutableArray.Create(
     new PatchByteSite(
      SiteId: "agy-ineligible-field",
      PatternHex: "69 6E 65 6C 69 67 69 62 6C 65",
      PatchOffset: 0,
      ExpectedOriginalHex: "69 6E 65 6C 69 67 69 62 6C 65",
      ReplacementHex: "61 67 64 6E 73 66 69 65 6C 64",
      AllowMultiple: true,
      Architecture: "any"
     )
    ),
    TextReplacements: ImmutableArray<PatchTextReplacement>.Empty,
    RequiresVerifiedBuild: true,
    IsBuiltIn: true,
    DisplayNameEn: "Fallback · Field rename",
    DescriptionEn: "Code-independent resilient fallback for agy.exe (x64/arm64): renames the ineligible protobuf/JSON field at every occurrence. Auto-selected when code patterns change in newer builds.",
    IsFallback: true
   ),
   // Superseded 1.2.3/1.2.4 4-site CLI rule kept after field-rename for backwards recognition and upgrade detection.
   new PatchRule(
    Id: "agy-cli-eligibility-1530-x64",
    TargetId: PatchTargetId.CliAgy,
    DisplayName: "1.5.30 legacy · Кодовый обход (устаревшее)",
    Description: "Устаревшее четырёхсайтовое правило 1.2.4 для agy.exe (без sentinel и переименования поля); сохранено для распознавания и обновления старых установок.",
    MinVersion: "1.5.30",
    MaxVersion: "1.99.99",
    Kind: PatchKind.BinaryFixedLength,
    ByteSites: ImmutableArray.Create(
     new PatchByteSite(
      SiteId: "agy-eligibility-x64",
      PatternHex: "48 85 C0 0F 85 ?? ?? ?? ?? 48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
      PatchOffset: 18,
      ExpectedOriginalHex: "80 79 08 00",
      ReplacementHex: "48 85 C9 90",
      AllowMultiple: false,
      Architecture: "x64",
      AlternativeSites: ImmutableArray.Create(
       new PatchByteSiteVariant(
        VariantId: "rax-stack",
        PatternHex: "48 85 C9 0F 85 ?? ?? ?? ?? 48 85 C0 0F 84 ?? ?? ?? ?? 80 78 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
        PatchOffset: 18,
        ExpectedOriginalHex: "80 78 08 00",
        ReplacementHex: "48 85 C0 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "rdx-stack",
        PatternHex: "48 85 C0 0F 85 ?? ?? ?? ?? 48 85 D2 0F 84 ?? ?? ?? ?? 80 7A 08 00 0F 85 ?? ?? ?? ?? 48 8B ?? 24",
        PatchOffset: 18,
        ExpectedOriginalHex: "80 7A 08 00",
        ReplacementHex: "48 85 D2 90",
        Architecture: "x64"
       )
      )
     ),
     new PatchByteSite(
      SiteId: "agy-auth-result-x64",
      PatternHex: "48 85 C9 0F 84 ?? ?? ?? ?? 80 79 08 00 0F 85 ?? ?? ?? ?? 48 89 ?? E8",
      PatchOffset: 9,
      ExpectedOriginalHex: "80 79 08 00",
      ReplacementHex: "48 85 C9 90",
      AllowMultiple: false,
      Architecture: "x64",
      AlternativeSites: ImmutableArray.Create(
       new PatchByteSiteVariant(
        VariantId: "rax-call",
        PatternHex: "48 85 C0 0F 84 ?? ?? ?? ?? 80 78 08 00 0F 85 ?? ?? ?? ?? 48 89 ?? E8",
        PatchOffset: 9,
        ExpectedOriginalHex: "80 78 08 00",
        ReplacementHex: "48 85 C0 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "rdx-call",
        PatternHex: "48 85 D2 0F 84 ?? ?? ?? ?? 80 7A 08 00 0F 85 ?? ?? ?? ?? 48 89 ?? E8",
        PatchOffset: 9,
        ExpectedOriginalHex: "80 7A 08 00",
        ReplacementHex: "48 85 D2 90",
        Architecture: "x64"
       )
      )
     ),
     new PatchByteSite(
      SiteId: "agy-ls-region-x64",
      PatternHex: "80 78 08 00 74 ?? 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 60 48 8B ?? 24 ?? ?? ?? ?? 48 89 ?? 68",
      PatchOffset: 0,
      ExpectedOriginalHex: "80 78 08 00 74 ??",
      ReplacementHex: "C6 40 08 01 90 90",
      AllowMultiple: false,
      Architecture: "x64",
      AlternativeSites: RegionGateX64Variants
     ),
     new PatchByteSite(
      SiteId: "agy-check-free-tier-x64",
      PatternHex: "48 89 48 10 48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50 C9 C3 ?? FF ?? ?? 39 ??",
      PatchOffset: 4,
      ExpectedOriginalHex: "48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50",
      ReplacementHex: "C6 40 08 01 31 C9 48 89 48 18 90 90 90 90 90",
      AllowMultiple: false,
      Architecture: "x64",
      AlternativeSites: ImmutableArray.Create(
       new PatchByteSiteVariant(
        VariantId: "return-nil",
        PatternHex: "48 89 48 10 48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50 C9 C3 31 C0 C9 C3",
        PatchOffset: 4,
        ExpectedOriginalHex: "48 8D 0D ?? ?? ?? ?? 48 89 48 48 48 89 50 50",
        ReplacementHex: "C6 40 08 01 31 C9 48 89 48 18 90 90 90 90 90",
        Architecture: "x64"
       ),
       new PatchByteSiteVariant(
        VariantId: "loop-lea-rdx",
        PatternHex: "48 89 48 10 48 8D 15 ?? ?? ?? ?? 48 89 50 48 48 89 48 50 C9 C3 ?? FF ?? ?? 39 ??",
        PatchOffset: 4,
        ExpectedOriginalHex: "48 8D 15 ?? ?? ?? ?? 48 89 50 48 48 89 48 50",
        ReplacementHex: "C6 40 08 01 31 C9 48 89 48 18 90 90 90 90 90",
        Architecture: "x64"
       )
      )
     )
    ),
    TextReplacements: ImmutableArray<PatchTextReplacement>.Empty,
    RequiresVerifiedBuild: true,
    IsBuiltIn: true,
    DisplayNameEn: "1.5.30 legacy · Code gates only (legacy)",
    DescriptionEn: "Superseded 1.2.4 four-site rule for agy.exe (without sentinel or field rename); kept for recognizing and upgrading older installations.",
    IsLegacySuperseded: true
   )
  });

  public ImmutableArray<PatchRule> Rules { get; }

  public PatchRuleCatalog(IEnumerable<PatchRule> rules) {
   var list = ImmutableArray.CreateBuilder<PatchRule>();
   var seen = new HashSet<string>(StringComparer.Ordinal);
   if (rules != null) {
    foreach (var rule in rules) {
     if (rule == null) throw new ArgumentException("Null patch rule entry.");
     if (!ValidateRule(rule, out string error)) throw new ArgumentException(error, nameof(rules));
     if (!seen.Add(rule.Id)) throw new ArgumentException("Duplicate patch rule id: " + rule.Id, nameof(rules));
     list.Add(rule);
    }
   }
   Rules = list.ToImmutable();
  }

  public PatchRule Find(string id) {
   if (string.IsNullOrWhiteSpace(id)) return null;
   foreach (var r in Rules) {
    if (string.Equals(r.Id, id.Trim(), StringComparison.Ordinal)) return r;
   }
   return null;
  }

  public IEnumerable<PatchRule> ForTarget(PatchTargetId targetId) {
   foreach (var r in Rules) {
    if (r.TargetId == targetId) yield return r;
   }
  }

  sealed class ExternalRuleEnvelope {
   public int Schema { get; set; }
   public string MinEngineVersion { get; set; }
   public string Provenance { get; set; }
   public List<PatchRule> Rules { get; set; }
  }

  public static PatchRuleCatalog FromJson(string json) {
   if (string.IsNullOrWhiteSpace(json)) throw new FormatException("Empty patch rule catalog JSON.");
   if (json.Length > 512 * 1024) throw new FormatException("Patch rule catalog exceeds 512 KiB limit.");
   var envelope = JsonSerializer.Deserialize<ExternalRuleEnvelope>(json, PatcherJson.Options);
   if (envelope == null || envelope.Schema != 1 || envelope.Rules == null) {
    throw new FormatException("Patch rule catalog requires Schema = 1 and a Rules array.");
   }
   if (envelope.Rules.Count > 64) {
    throw new FormatException("Patch rule catalog exceeds 64-rule limit.");
   }
   if (!string.IsNullOrWhiteSpace(envelope.Provenance) && (envelope.Provenance.Length > 256 || envelope.Provenance.Any(char.IsControl))) {
    throw new FormatException("Invalid Provenance metadata in patch rule catalog.");
   }
   if (!string.IsNullOrWhiteSpace(envelope.MinEngineVersion)) {
    if (!UpdateChecker.TryParseVersion(envelope.MinEngineVersion.Trim(), out _, out _)) {
     throw new FormatException("Invalid MinEngineVersion in patch rule catalog: " + envelope.MinEngineVersion);
    }
    if (UpdateChecker.CompareVersions(AppInfo.Version, envelope.MinEngineVersion.Trim()) < 0) {
     throw new FormatException("Patch rule catalog requires AGDNS " + envelope.MinEngineVersion.Trim() + " or newer (current: " + AppInfo.Version + ").");
    }
   }
   if (envelope.Rules.Any(r => r == null)) {
    throw new FormatException("Patch rule catalog contains a null rule entry.");
   }
   return new PatchRuleCatalog(envelope.Rules.Select(r => r with { IsBuiltIn = false }));
  }

  public static bool ValidateRule(PatchRule rule, out string error) {
   error = null;
   if (rule == null) { error = "Rule is null."; return false; }
   if (string.IsNullOrWhiteSpace(rule.Id) || !Regex.IsMatch(rule.Id, "^[a-z0-9][a-z0-9._-]{1,63}$", RegexOptions.CultureInvariant)) {
    error = "Invalid rule id: " + (rule.Id ?? "<null>");
    return false;
   }
   if (!Enum.IsDefined(typeof(PatchTargetId), rule.TargetId)) {
    error = "Invalid target id on rule " + rule.Id;
    return false;
   }
   if (string.IsNullOrWhiteSpace(rule.DisplayName)) {
    error = "Missing DisplayName on rule " + rule.Id;
    return false;
   }
   Version minVer = null, maxVer = null;
   if (!string.IsNullOrWhiteSpace(rule.MinVersion) && !TryParseNormalizedVersion(rule.MinVersion, out minVer)) {
    error = "Invalid MinVersion on rule " + rule.Id;
    return false;
   }
   if (!string.IsNullOrWhiteSpace(rule.MaxVersion) && !TryParseNormalizedVersion(rule.MaxVersion, out maxVer)) {
    error = "Invalid MaxVersion on rule " + rule.Id;
    return false;
   }
   if (minVer != null && maxVer != null && minVer > maxVer) {
    error = $"MinVersion ({rule.MinVersion}) exceeds MaxVersion ({rule.MaxVersion}) on rule {rule.Id}";
    return false;
   }

   if (rule.Kind == PatchKind.BinaryFixedLength) {
    if (rule.ByteSites.IsDefaultOrEmpty) {
     error = "Binary rule requires at least one byte site: " + rule.Id;
     return false;
    }
    var siteIds = new HashSet<string>(StringComparer.Ordinal);
    foreach (var site in rule.ByteSites) {
     if (!TryCompileByteSiteVariants(site, out _, out string siteError)) {
      error = $"Rule {rule.Id}: {siteError}";
      return false;
     }
     if (!siteIds.Add(site.SiteId)) {
      error = $"Rule {rule.Id}: duplicate SiteId {site.SiteId}";
      return false;
     }
    }
    return true;
   }

   if (rule.Kind == PatchKind.TextReplace) {
    if (rule.TextReplacements.IsDefaultOrEmpty) {
     error = "Text rule requires at least one replacement: " + rule.Id;
     return false;
    }
    var siteIds = new HashSet<string>(StringComparer.Ordinal);
    foreach (var tr in rule.TextReplacements) {
     if (tr == null || string.IsNullOrWhiteSpace(tr.SiteId)) {
      error = $"Rule {rule.Id}: invalid text replacement site id.";
      return false;
     }
     if (!siteIds.Add(tr.SiteId)) {
      error = $"Rule {rule.Id}: duplicate SiteId {tr.SiteId}";
      return false;
     }
     if (string.IsNullOrEmpty(tr.SearchText) || tr.ReplaceText == null || string.Equals(tr.SearchText, tr.ReplaceText, StringComparison.Ordinal)) {
      error = $"Rule {rule.Id}/{tr.SiteId}: SearchText and ReplaceText must be non-empty and distinct.";
      return false;
     }
     if (tr.ReplaceText.Length == 0 && string.IsNullOrEmpty(tr.PatchedMarker)) {
      error = $"Rule {rule.Id}/{tr.SiteId}: empty ReplaceText requires a non-empty PatchedMarker.";
      return false;
     }
     if (tr.IsRegex) {
      try {
       _ = new Regex(tr.SearchText, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
      } catch (ArgumentException ex) {
       error = $"Rule {rule.Id}/{tr.SiteId}: invalid regex SearchText: {ex.Message}";
       return false;
      }
      if (string.IsNullOrEmpty(tr.PatchedMarker) && tr.ReplaceText.Contains('$')) {
       error = $"Rule {rule.Id}/{tr.SiteId}: regex replacement with capture refs requires PatchedMarker.";
       return false;
      }
     }
     if (!string.IsNullOrEmpty(tr.PatchedMarkerRegex)) {
      try {
       _ = new Regex(tr.PatchedMarkerRegex, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
      } catch (ArgumentException ex) {
       error = $"Rule {rule.Id}/{tr.SiteId}: invalid PatchedMarkerRegex: {ex.Message}";
       return false;
      }
     }
     if (ContainsForbiddenAuthMarker(tr.SearchText) || ContainsForbiddenAuthMarker(tr.ReplaceText) || ContainsForbiddenAuthMarker(tr.PatchedMarker) || ContainsForbiddenAuthMarker(tr.PatchedMarkerRegex)) {
      error = $"{PatcherCodes.AuthBypassForbidden}: rule {rule.Id} references prohibited auth/update bypass identifiers.";
      return false;
     }
    }
    return true;
   }

   error = "Unsupported PatchKind on rule " + rule.Id;
   return false;
  }

  internal static bool ContainsForbiddenAuthMarker(string text) {
   if (string.IsNullOrEmpty(text)) return false;
   foreach (var marker in ForbiddenAuthMarkers) {
    if (text.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0) return true;
   }
   return false;
  }

  static string VariantSignatureKey(CompiledByteSite c) {
   var sb = new StringBuilder(c.UnpatchedMask.Length * 2 + c.Replacement.Length * 2 + 24);
   sb.Append((c.EffectiveArchitecture ?? "any").ToLowerInvariant()).Append('|').Append(c.PatchOffset).Append('|');
   foreach (var b in c.UnpatchedMask) sb.Append(b.HasValue ? b.Value.ToString("X2") : "..");
   sb.Append('|').Append(Convert.ToHexString(c.Replacement));
   return sb.ToString();
  }

  internal static bool TryCompileByteSiteVariants(PatchByteSite site, out List<CompiledByteSite> variants, out string error) {
   variants = null;
   error = null;
   if (!TryCompileByteSite(site, out var primary, out error)) return false;
   var list = new List<CompiledByteSite> { primary };
   var seenSignatures = new HashSet<string>(StringComparer.Ordinal) { VariantSignatureKey(primary) };
   if (!site.AlternativeSites.IsDefaultOrEmpty) {
    if (site.AlternativeSites.Length > 16) {
     error = $"Site {site.SiteId} exceeds maximum 16 alternative variants.";
     return false;
    }
    var seenVariantIds = new HashSet<string>(StringComparer.Ordinal) { "primary" };
    for (int i = 0; i < site.AlternativeSites.Length; i++) {
     var alt = site.AlternativeSites[i];
     if (alt == null) {
      error = $"Site {site.SiteId}: null alternative variant at index {i}.";
      return false;
     }
     string vid = string.IsNullOrWhiteSpace(alt.VariantId) ? $"alt-{i + 1}" : alt.VariantId.Trim();
     if (!seenVariantIds.Add(vid)) {
      error = $"Site {site.SiteId}: duplicate VariantId {vid}.";
      return false;
     }
     string effArch = string.IsNullOrWhiteSpace(alt.Architecture) ? (site.Architecture ?? "any") : alt.Architecture;
     var syntheticSite = new PatchByteSite(site.SiteId, alt.PatternHex, alt.PatchOffset, alt.ExpectedOriginalHex, alt.ReplacementHex, site.AllowMultiple, effArch);
     if (!TryCompileByteSite(syntheticSite, out var compiledAlt, out string altErr)) {
      error = $"Site {site.SiteId}/{vid}: {altErr}";
      return false;
     }
     var finalAlt = compiledAlt with { Site = site, PatchOffset = alt.PatchOffset, VariantId = vid, EffectiveArchitecture = effArch };
     if (!seenSignatures.Add(VariantSignatureKey(finalAlt))) {
      error = $"Site {site.SiteId}/{vid}: duplicate pattern signature.";
      return false;
     }
     list.Add(finalAlt);
    }
   }
   variants = list;
   return true;
  }

  internal static bool TryCompileByteSite(PatchByteSite site, out CompiledByteSite compiled, out string error) {
   compiled = null;
   error = null;
   if (site == null || string.IsNullOrWhiteSpace(site.SiteId)) { error = "Missing SiteId."; return false; }
   if (!TryParseHexMask(site.PatternHex, out byte?[] mask, out string maskErr)) { error = maskErr; return false; }
   if (!TryParseHexMask(site.ExpectedOriginalHex, out byte?[] origMask, out string origErr)) { error = "ExpectedOriginalHex: " + origErr; return false; }
   if (!TryParseExactHex(site.ReplacementHex, out byte[] repl, out string replErr)) { error = "ReplacementHex: " + replErr; return false; }

   int fixedCount = mask.Count(b => b.HasValue);
   if (fixedCount < 4) { error = $"Site {site.SiteId} must contain at least 4 fixed pattern bytes."; return false; }
   if (origMask.Length == 0 || origMask.Length != repl.Length) {
    error = $"Site {site.SiteId} must preserve exact byte length (orig={origMask.Length}, repl={repl.Length}).";
    return false;
   }
   if (origMask.Count(b => b.HasValue) == 0) {
    error = $"Site {site.SiteId} ExpectedOriginalHex must contain at least one fixed byte.";
    return false;
   }
   bool allSame = true;
   for (int i = 0; i < origMask.Length; i++) {
    if (!origMask[i].HasValue || origMask[i].Value != repl[i]) { allSame = false; break; }
   }
   if (allSame) {
    error = $"Site {site.SiteId} ReplacementHex must differ from ExpectedOriginalHex.";
    return false;
   }
   if (site.PatchOffset < 0 || site.PatchOffset > mask.Length - origMask.Length) {
    error = $"Site {site.SiteId} PatchOffset {site.PatchOffset} out of pattern bounds {mask.Length}.";
    return false;
   }
   for (int i = 0; i < origMask.Length; i++) {
    byte? maskByte = mask[site.PatchOffset + i];
    byte? origByte = origMask[i];
    if (maskByte.HasValue && origByte.HasValue && maskByte.Value != origByte.Value) {
     error = $"Site {site.SiteId} ExpectedOriginalHex mismatches fixed PatternHex byte at +{i}.";
     return false;
    }
   }

   string origAscii = Encoding.ASCII.GetString(origMask.Select(b => b ?? (byte)0).ToArray());
   string replAscii = Encoding.ASCII.GetString(repl);
   if (ContainsForbiddenAuthMarker(origAscii) || ContainsForbiddenAuthMarker(replAscii)) {
    error = $"{PatcherCodes.AuthBypassForbidden}: site {site.SiteId} contains prohibited auth/update bypass bytes.";
    return false;
   }

   var patchedMask = (byte?[])mask.Clone();
   for (int i = 0; i < repl.Length; i++) {
    patchedMask[site.PatchOffset + i] = repl[i];
   }
   compiled = new CompiledByteSite(site, mask, patchedMask, origMask, repl, site.PatchOffset, "primary", string.IsNullOrWhiteSpace(site.Architecture) ? "any" : site.Architecture);
   return true;
  }

  static bool TryParseHexMask(string hex, out byte?[] bytes, out string error) {
   bytes = null;
   error = null;
   if (string.IsNullOrWhiteSpace(hex)) { error = "PatternHex is empty."; return false; }
   string[] tokens = hex.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
   if (tokens.Length == 0) { error = "PatternHex has no tokens."; return false; }
   var result = new byte?[tokens.Length];
   for (int i = 0; i < tokens.Length; i++) {
    string t = tokens[i];
    if (t == "??" || t == "?") {
     result[i] = null;
     continue;
    }
    if (t.Length != 2 || !byte.TryParse(t, System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out byte b)) {
     error = "Invalid PatternHex token: " + t;
     return false;
    }
    result[i] = b;
   }
   bytes = result;
   return true;
  }

  static bool TryParseExactHex(string hex, out byte[] bytes, out string error) {
   bytes = null;
   error = null;
   if (string.IsNullOrWhiteSpace(hex)) { error = "Empty hex string."; return false; }
   string[] tokens = hex.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
   if (tokens.Length == 0) { error = "Empty hex tokens."; return false; }
   var result = new byte[tokens.Length];
   for (int i = 0; i < tokens.Length; i++) {
    string t = tokens[i];
    if (t.Length != 2 || !byte.TryParse(t, System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out byte b)) {
     error = "Invalid exact hex token: " + t;
     return false;
    }
    result[i] = b;
   }
   bytes = result;
   return true;
  }

  internal static bool TryParseNormalizedVersion(string raw, out Version version) {
   version = null;
   if (string.IsNullOrWhiteSpace(raw)) return false;
   string trimmed = raw.Trim();
   if (trimmed.Length > 1 && (trimmed[0] == 'v' || trimmed[0] == 'V') && char.IsDigit(trimmed[1])) {
    trimmed = trimmed.Substring(1);
   }
   int plus = trimmed.IndexOf('+');
   if (plus >= 0) trimmed = trimmed.Substring(0, plus);
   int dash = trimmed.IndexOf('-');
   if (dash >= 0) trimmed = trimmed.Substring(0, dash);
   var m = Regex.Match(trimmed, @"^(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?$");
   if (!m.Success) return false;
   if (!int.TryParse(m.Groups[1].Value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int major)) return false;
   if (!int.TryParse(m.Groups[2].Value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int minor)) return false;
   int build = 0;
   if (m.Groups[3].Success && !int.TryParse(m.Groups[3].Value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out build)) return false;
   int rev = 0;
   if (m.Groups[4].Success && !int.TryParse(m.Groups[4].Value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out rev)) return false;
   version = new Version(major, minor, build, rev);
   return true;
  }

  internal static bool IsVersionCompatible(PatchRule rule, string detectedVersion, out string note) {
   note = null;
   bool hasMin = !string.IsNullOrWhiteSpace(rule.MinVersion);
   bool hasMax = !string.IsNullOrWhiteSpace(rule.MaxVersion);
   if (!hasMin && !hasMax && !rule.RequiresVerifiedBuild) return true;
   if (!TryParseNormalizedVersion(detectedVersion, out var actual)) {
    note = L.T("Версия приложения не определена для проверки совместимости.");
    return false;
   }
   if (hasMin && TryParseNormalizedVersion(rule.MinVersion, out var min) && actual < min) {
    note = L.F("Требуется версия не ниже {0} (обнаружена {1}).", rule.MinVersion, detectedVersion);
    return false;
   }
   if (hasMax && TryParseNormalizedVersion(rule.MaxVersion, out var max) && actual > max) {
    note = L.F("Поддерживается версия до {0} (обнаружена {1}).", rule.MaxVersion, detectedVersion);
    return false;
   }
   return true;
  }
 }
}
