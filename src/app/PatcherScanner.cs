using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace AGDNS {
 public sealed class PatchScanOptions {
  public string FixtureRoot { get; init; }
  public string VaultRoot { get; init; }
  public string PendingRoot { get; init; }
  public string ReceiptRoot { get; init; }
  public bool IncludeHostPaths { get; init; } = true;
  public PatchRuleCatalog Catalog { get; init; }
  public string TargetPathOverride { get; init; }
  public IReadOnlyDictionary<PatchTargetId, string> TargetPathOverrides { get; init; }
  internal IReadOnlyDictionary<PatchTargetId, string> ViewedCopyOverrides { get; init; }
  internal string CallerUserProfileOverride { get; init; }
  // O3-02: cooperative cancellation checked between targets/copies and before the deep read.
  public CancellationToken CancellationToken { get; init; }
  // O3-02: deep-scan cache is a UI hint only (keyed by install+size+stamp+rule epoch).
  // Executor proof scans never set it, so a cached status can never authorize a write.
  public bool AllowScanCache { get; init; }

  internal string GetTargetPathOverride(PatchTargetId id) {
   if (!string.IsNullOrWhiteSpace(TargetPathOverride)) return TargetPathOverride;
   if (TargetPathOverrides != null && TargetPathOverrides.TryGetValue(id, out string p) && !string.IsNullOrWhiteSpace(p)) return p;
   return null;
  }

  internal string GetViewedCopyOverride(PatchTargetId id) {
   if (ViewedCopyOverrides != null && ViewedCopyOverrides.TryGetValue(id, out string p) && !string.IsNullOrWhiteSpace(p)) return p;
   return null;
  }
 }

 internal sealed record DiscoveredTarget(
  PatchTargetId TargetId,
  string Path,
  string Version,
  string VersionSource,
  string ReparseErrorPath,
  ImmutableArray<string> AdditionalPaths = default,
  bool IsCustomPath = false,
  string MissingCustomPath = null
 ) {
  public ImmutableArray<string> AdditionalPaths { get; init; } = AdditionalPaths.IsDefault ? ImmutableArray<string>.Empty : AdditionalPaths;
  // O3-01: stable per-install identity plus how this copy entered the inventory
  // (discovery from known/registry candidates, manual user path, or test fixture root).
  public string InstallId => PatchTargetCatalog.InstallIdFor(Path);
  public string Origin { get; init; }
  public string EffectiveOrigin => Origin ?? (IsCustomPath ? "manual" : "discovery");
 }

 internal sealed record PatchEditAction(
  string SiteId,
  int Offset,
  byte[] OriginalBytes,
  byte[] ReplacementBytes
 );

 internal sealed record RuleEvaluation(
  PatchRule Rule,
  bool Compatible,
  bool IsAlreadyPatched,
  bool IsPartial,
  string ReasonCode,
  string Note,
  ImmutableArray<PatchEditAction> Edits,
  byte[] PredictedBytes,
  ImmutableArray<PatchDiffHunk> Hunks,
  string Architecture = null,
  bool SignatureMatched = false,
  ImmutableArray<PatchSiteDiagnostic> SiteDiagnostics = default
 ) {
  public ImmutableArray<PatchSiteDiagnostic> SiteDiagnostics { get; init; } =
   SiteDiagnostics.IsDefault ? ImmutableArray<PatchSiteDiagnostic>.Empty : SiteDiagnostics;
 }

 internal static class AsarReader {
  const uint MaxHeaderBytes = 16 * 1024 * 1024;
  const int MaxEntryBytes = 4 * 1024 * 1024;

  public static string TryReadPackageVersion(string asarPath) {
   byte[] pkg = TryReadFile(asarPath, new[] { "package.json" });
   if (pkg == null) return null;
   return PatchScanner.TryParseVersionFromPackageJsonBytes(pkg);
  }

  public static byte[] TryReadFile(string asarPath, params string[] relativeSegments) {
   if (string.IsNullOrWhiteSpace(asarPath) || relativeSegments == null || relativeSegments.Length == 0) return null;
   if (!File.Exists(asarPath)) return null;

   PatcherNativeIo.VerifyNoReparseInPath(asarPath, allowMissingTail: false);
   using var fs = new FileStream(asarPath, FileMode.Open, FileAccess.Read, FileShare.Read);
   if (fs.Length < 16) return null;

   using var br = new BinaryReader(fs, Encoding.UTF8, leaveOpen: true);
   uint sizePicklePayload = br.ReadUInt32();
   uint headerSize = br.ReadUInt32();
   uint headerPicklePayload = br.ReadUInt32();
   uint jsonByteLength = br.ReadUInt32();

   if (sizePicklePayload != 4) return null;
   if (headerSize < 8 || headerSize > MaxHeaderBytes) return null;
   if (headerPicklePayload < 4 || headerPicklePayload > headerSize - 4) return null;
   if (jsonByteLength == 0 || jsonByteLength > headerPicklePayload - 4) return null;

   long payloadBase = 8L + headerSize;
   if (payloadBase > fs.Length || 16L + jsonByteLength > fs.Length) return null;

   byte[] jsonBytes = br.ReadBytes(checked((int)jsonByteLength));
   if (jsonBytes.Length != jsonByteLength) return null;

   using var doc = JsonDocument.Parse(jsonBytes);
   JsonElement current = doc.RootElement;
   foreach (string seg in relativeSegments) {
    if (current.ValueKind != JsonValueKind.Object ||
        !current.TryGetProperty("files", out var files) ||
        files.ValueKind != JsonValueKind.Object ||
        !files.TryGetProperty(seg, out current)) {
     return null;
    }
   }

   if (current.ValueKind != JsonValueKind.Object) return null;
   if (current.TryGetProperty("unpacked", out var unpacked) && unpacked.ValueKind == JsonValueKind.True) {
    string unpackedRoot = asarPath + ".unpacked";
    string unpackedFile = Path.GetFullPath(Path.Combine(new[] { unpackedRoot }.Concat(relativeSegments).ToArray()));
    if (!PatchScanner.IsSubPath(unpackedRoot, unpackedFile) || !File.Exists(unpackedFile)) return null;
    try {
     byte[] unpackedBytes = PatcherNativeIo.ReadAllBytesSafe(unpackedFile, out _);
     return unpackedBytes.Length <= MaxEntryBytes ? unpackedBytes : null;
    } catch { return null; }
   }
   if (!current.TryGetProperty("size", out var sizeEl) || !sizeEl.TryGetInt32(out int size)) return null;
   if (!current.TryGetProperty("offset", out var offEl) || offEl.ValueKind != JsonValueKind.String) return null;
   if (!long.TryParse(offEl.GetString(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long relOffset)) return null;
   if (size < 0 || size > MaxEntryBytes || relOffset < 0) return null;

   long absOffset = payloadBase + relOffset;
   if (absOffset < payloadBase || absOffset > fs.Length || size > fs.Length - absOffset) return null;

   fs.Seek(absOffset, SeekOrigin.Begin);
   byte[] content = new byte[size];
   int readTotal = 0;
   while (readTotal < size) {
    int n = fs.Read(content, readTotal, size - readTotal);
    if (n <= 0) break;
    readTotal += n;
   }
   return readTotal == size ? content : null;
  }
 }

 internal sealed class MaskScanMemo {
  internal readonly Dictionary<string, List<int>> MaskHits = new(StringComparer.Ordinal);
  internal readonly Dictionary<string, List<int>> AnchorHits = new(StringComparer.Ordinal);
 }

 internal static class PatchRuleEvaluator {
  public static RuleEvaluation EvaluateBytesOnly(PatchRule rule, byte[] targetBytes, bool computePredictedBytes = true) =>
   EvaluateBytesOnly(rule, targetBytes, computePredictedBytes, maskMemo: null);

  internal static RuleEvaluation EvaluateBytesOnly(PatchRule rule, byte[] targetBytes, bool computePredictedBytes, MaskScanMemo maskMemo) {
   if (rule == null) throw new ArgumentNullException(nameof(rule));
   string arch = rule.Kind == PatchKind.BinaryFixedLength ? (DetectPeArchitecture(targetBytes) ?? "unknown") : "JS";
   var res = rule.Kind == PatchKind.BinaryFixedLength
    ? EvaluateBinary(rule, targetBytes, computePredictedBytes, maskMemo)
    : EvaluateText(rule, targetBytes, computePredictedBytes);
   bool sigMatched = res.IsAlreadyPatched || res.Compatible || res.IsPartial;
   return res with { Architecture = arch, SignatureMatched = sigMatched };
  }

  public static RuleEvaluation Evaluate(PatchRule rule, byte[] targetBytes, string detectedVersion, bool computePredictedBytes = true) =>
   Evaluate(rule, targetBytes, detectedVersion, computePredictedBytes, maskMemo: null);

  internal static RuleEvaluation Evaluate(PatchRule rule, byte[] targetBytes, string detectedVersion, bool computePredictedBytes, MaskScanMemo maskMemo) {
   if (rule == null) throw new ArgumentNullException(nameof(rule));
   bool versionOk = PatchRuleCatalog.IsVersionCompatible(rule, detectedVersion, out string verNote);
   // Fast-skip 230-300 MB byte scans when version is explicitly known and excluded by rule MinVersion/MaxVersion.
   if (!versionOk && !string.IsNullOrWhiteSpace(detectedVersion) &&
       rule.Kind == PatchKind.BinaryFixedLength && targetBytes != null && targetBytes.Length > 16 * 1024 * 1024) {
    return new RuleEvaluation(
     rule,
     Compatible: false,
     IsAlreadyPatched: false,
     IsPartial: false,
     ReasonCode: PatcherCodes.VersionMismatch,
     Note: verNote,
     Edits: ImmutableArray<PatchEditAction>.Empty,
     PredictedBytes: null,
     Hunks: ImmutableArray<PatchDiffHunk>.Empty,
     Architecture: DetectPeArchitecture(targetBytes) ?? "unknown",
     SignatureMatched: false,
     SiteDiagnostics: ImmutableArray<PatchSiteDiagnostic>.Empty
    );
   }
   var byteEval = EvaluateBytesOnly(rule, targetBytes, computePredictedBytes, maskMemo);
   if (!versionOk) {
    string verCode = string.IsNullOrWhiteSpace(detectedVersion) ? PatcherCodes.UnknownVersion : PatcherCodes.VersionMismatch;
    if (string.IsNullOrWhiteSpace(detectedVersion) && byteEval.SignatureMatched && !byteEval.IsAlreadyPatched) {
     verNote = L.T("Сигнатура участков найдена, но версию файла определить не удалось. Применение отключено: проверьте версию приложения или обновите AGDNS.");
    }
    return new RuleEvaluation(
     rule,
     Compatible: false,
     IsAlreadyPatched: byteEval.IsAlreadyPatched,
     IsPartial: byteEval.IsPartial,
     ReasonCode: verCode,
     Note: verNote,
     Edits: ImmutableArray<PatchEditAction>.Empty,
     PredictedBytes: (computePredictedBytes && byteEval.IsAlreadyPatched) ? targetBytes : null,
     Hunks: ImmutableArray<PatchDiffHunk>.Empty,
     Architecture: byteEval.Architecture,
     SignatureMatched: byteEval.SignatureMatched,
     SiteDiagnostics: byteEval.SiteDiagnostics
    );
   }

   return byteEval;
  }

  internal static string DetectPeArchitecture(byte[] data) {
   if (data == null || data.Length < 0x40 || data[0] != 0x4D || data[1] != 0x5A) return null;
   int peOff = BitConverter.ToInt32(data, 0x3C);
   if (peOff < 0x40 || peOff > data.Length - 6) return null;
   if (data[peOff] != 0x50 || data[peOff + 1] != 0x45 || data[peOff + 2] != 0 || data[peOff + 3] != 0) return null;
   ushort machine = BitConverter.ToUInt16(data, peOff + 4);
   return machine switch {
    0x8664 => "x64",
    0xAA64 => "arm64",
    0x014C => "x86",
    _ => "unknown"
   };
  }

  static bool MatchesArchitecture(string siteArch, string peArch) =>
   string.IsNullOrWhiteSpace(siteArch) ||
   string.Equals(siteArch, "any", StringComparison.OrdinalIgnoreCase) ||
   (peArch != null && string.Equals(siteArch, peArch, StringComparison.OrdinalIgnoreCase));

  static RuleEvaluation EvaluateBinary(PatchRule rule, byte[] data, bool computePredictedBytes, MaskScanMemo maskMemo) {
   string peArch = DetectPeArchitecture(data);
   var applicableLogicalSites = new List<(PatchByteSite Site, List<CompiledByteSite> Variants)>();
   foreach (var site in rule.ByteSites) {
    if (!PatchRuleCatalog.TryCompileByteSiteVariants(site, out var allVariants, out string err)) {
     return new RuleEvaluation(rule, false, false, false, PatcherCodes.InvalidRule, err, ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty);
    }
    var archVariants = allVariants.Where(v => MatchesArchitecture(v.EffectiveArchitecture, peArch)).ToList();
    if (archVariants.Count > 0) {
     applicableLogicalSites.Add((site, archVariants));
    }
   }

   if (applicableLogicalSites.Count == 0) {
    return new RuleEvaluation(rule, false, false, false, PatcherCodes.NoVerifiedRuleForBuild,
     L.T("Архитектура бинарного файла не поддерживается."),
     ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty);
   }

   var edits = new List<PatchEditAction>();
   var hunks = new List<PatchDiffHunk>();
   var siteDiags = new List<PatchSiteDiagnostic>();
   int unpatchedSiteHits = 0;
   int patchedSiteHits = 0;
   string ambiguousSiteId = null;
   string mixedSiteId = null;

   foreach (var (site, variants) in applicableLogicalSites) {
    var unpatchedByOffset = new Dictionary<int, (byte[] Replacement, string VariantId)>();
    var patchedOffsets = new HashSet<int>();
    bool variantConflict = false;

    foreach (var compiled in variants) {
     var unpatchedMatches = FindMaskMatchesMemo(data, compiled.UnpatchedMask, compiled.PatchOffset, compiled.ExpectedOriginalMask, maskMemo);
     var patchedExactMask = compiled.Replacement.Select(b => (byte?)b).ToArray();
     var patchedMatches = FindMaskMatchesMemo(data, compiled.PatchedMask, compiled.PatchOffset, patchedExactMask, maskMemo);

     foreach (int matchStart in unpatchedMatches) {
      int editOffset = matchStart + compiled.PatchOffset;
      if (unpatchedByOffset.TryGetValue(editOffset, out var existing)) {
       if (!existing.Replacement.SequenceEqual(compiled.Replacement)) {
        variantConflict = true;
       }
      } else {
       unpatchedByOffset[editOffset] = (compiled.Replacement, compiled.VariantId);
      }
     }
     foreach (int matchStart in patchedMatches) {
      patchedOffsets.Add(matchStart + compiled.PatchOffset);
     }
    }

    int unpatchedCount = unpatchedByOffset.Count;
    int patchedCount = patchedOffsets.Count;

    if (variantConflict || (!site.AllowMultiple && (unpatchedCount > 1 || patchedCount > 1))) {
     siteDiags.Add(new PatchSiteDiagnostic(site.SiteId, PatchSiteMatchState.Ambiguous, unpatchedCount, patchedCount));
     ambiguousSiteId ??= site.SiteId;
     continue;
    }

    if (unpatchedCount > 0 && patchedCount > 0) {
     siteDiags.Add(new PatchSiteDiagnostic(site.SiteId, PatchSiteMatchState.Mixed, unpatchedCount, patchedCount));
     mixedSiteId ??= site.SiteId;
     continue;
    }

    if (unpatchedCount > 0) {
     unpatchedSiteHits++;
     siteDiags.Add(new PatchSiteDiagnostic(site.SiteId, PatchSiteMatchState.Unpatched, unpatchedCount, 0));
     foreach (var kv in unpatchedByOffset.OrderBy(x => x.Key)) {
      int editOffset = kv.Key;
      byte[] repl = kv.Value.Replacement;
      byte[] actualOriginal = new byte[repl.Length];
      Buffer.BlockCopy(data, editOffset, actualOriginal, 0, actualOriginal.Length);
      edits.Add(new PatchEditAction(site.SiteId, editOffset, actualOriginal, repl));
      hunks.Add(new PatchDiffHunk(
       site.SiteId,
       editOffset,
       actualOriginal.Length,
       FormatHexPreview(actualOriginal),
       FormatHexPreview(repl)
      ));
     }
    } else if (patchedCount > 0) {
     patchedSiteHits++;
     siteDiags.Add(new PatchSiteDiagnostic(site.SiteId, PatchSiteMatchState.Patched, 0, patchedCount));
    } else {
     siteDiags.Add(new PatchSiteDiagnostic(site.SiteId, PatchSiteMatchState.Missing, 0, 0));
    }
   }

   var diagsImmutable = siteDiags.ToImmutableArray();

   if (ambiguousSiteId != null) {
    return new RuleEvaluation(rule, false, false, false, PatcherCodes.AmbiguousMatch,
     L.F("Сигнатура {0} найдена неоднократно; правило требует точного совпадения.", ambiguousSiteId),
     ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: diagsImmutable);
   }

   if (mixedSiteId != null) {
    return new RuleEvaluation(rule, false, false, true, PatcherCodes.PartialPatchDetected,
     L.F("Обнаружен частичный патч на участке {0}.", mixedSiteId),
     ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: diagsImmutable);
   }

   if (unpatchedSiteHits > 0 && patchedSiteHits > 0) {
    return new RuleEvaluation(rule, false, false, true, PatcherCodes.PartialPatchDetected,
     L.T("Файл пропатчен частично; требуется восстановление или перепроверка."),
     ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: diagsImmutable);
   }

   if (unpatchedSiteHits == 0 && patchedSiteHits == applicableLogicalSites.Count) {
    return new RuleEvaluation(rule, true, true, false, PatcherCodes.AlreadyPatched,
     L.T("Изменение файла патчем подтверждено; доступ аккаунта не проверяется."),
     ImmutableArray<PatchEditAction>.Empty, computePredictedBytes ? data : null, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: diagsImmutable);
   }

   if (unpatchedSiteHits == 0 && patchedSiteHits > 0) {
    return new RuleEvaluation(rule, false, false, true, PatcherCodes.PartialPatchDetected,
     L.T("Файл пропатчен частично; требуется восстановление или перепроверка."),
     ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: diagsImmutable);
   }

   if (unpatchedSiteHits != applicableLogicalSites.Count) {
    string missNote = PatcherMessages.NoVerifiedRuleMessage;
    if (unpatchedSiteHits > 0) {
     var missingIds = siteDiags.Where(d => d.State == PatchSiteMatchState.Missing).Select(d => d.SiteId).ToArray();
     missNote = L.F("Совпало участков: {0}/{1} (изменено в сборке: {2}). Применение заблокировано.", unpatchedSiteHits, applicableLogicalSites.Count, string.Join(", ", missingIds));
    }
    return new RuleEvaluation(rule, false, false, false, PatcherCodes.NoVerifiedRuleForBuild,
     missNote,
     ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: diagsImmutable);
   }

   edits.Sort((a, b) => a.Offset.CompareTo(b.Offset));
   for (int i = 1; i < edits.Count; i++) {
    if (edits[i - 1].Offset + edits[i - 1].OriginalBytes.Length > edits[i].Offset) {
     return new RuleEvaluation(rule, false, false, false, PatcherCodes.AmbiguousMatch,
      L.T("Пересекающиеся смещения патча отклонены."),
      ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty);
    }
   }

   byte[] predicted = null;
   if (computePredictedBytes) {
    predicted = (byte[])data.Clone();
    foreach (var edit in edits) {
     if (edit.Offset < 0 || edit.Offset + edit.ReplacementBytes.Length > predicted.Length) {
      return new RuleEvaluation(rule, false, false, false, PatcherCodes.InvalidRule,
       L.T("Смещение патча выходит за пределы файла."),
       ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty);
     }
     for (int i = 0; i < edit.OriginalBytes.Length; i++) {
      if (predicted[edit.Offset + i] != edit.OriginalBytes[i]) {
       return new RuleEvaluation(rule, false, false, false, PatcherCodes.TargetChangedSinceScan,
        L.T("Байты файла не совпадают с ожидаемым образцом."),
        ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty);
      }
     }
     Buffer.BlockCopy(edit.ReplacementBytes, 0, predicted, edit.Offset, edit.ReplacementBytes.Length);
    }
   } else {
    foreach (var edit in edits) {
     if (edit.Offset < 0 || edit.Offset + edit.ReplacementBytes.Length > data.Length) {
      return new RuleEvaluation(rule, false, false, false, PatcherCodes.InvalidRule,
       L.T("Смещение патча выходит за пределы файла."),
       ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty);
     }
    }
   }

   return new RuleEvaluation(
    rule,
    Compatible: true,
    IsAlreadyPatched: false,
    IsPartial: false,
    ReasonCode: PatcherCodes.DryRunReady,
    Note: L.T("Обход региональных ограничений готов к применению."),
    Edits: edits.ToImmutableArray(),
    PredictedBytes: predicted,
    Hunks: hunks.ToImmutableArray(),
    SiteDiagnostics: diagsImmutable
   );
  }

  static RuleEvaluation EvaluateText(PatchRule rule, byte[] data, bool computePredictedBytes) {
   bool hasBom = data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF;
   var utf8Strict = new UTF8Encoding(encoderShouldEmitUTF8Identifier: hasBom, throwOnInvalidBytes: true);
   string text;
   try {
    int start = hasBom ? 3 : 0;
    text = utf8Strict.GetString(data, start, data.Length - start);
   } catch (DecoderFallbackException) {
    return new RuleEvaluation(rule, false, false, false, PatcherCodes.ReadFailed,
     L.T("Текстовый файл не является корректным UTF-8."),
     ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty);
   }

   var textEdits = new List<(string SiteId, int CharOffset, string Search, string Replace)>();
   var textDiags = new List<PatchSiteDiagnostic>();
   int patchedCount = 0;
   int unpatchedCount = 0;

   foreach (var tr in rule.TextReplacements) {
    var searchHits = new List<(int Index, int Length, string MatchedText, string ReplacementText)>();
    if (tr.IsRegex) {
     try {
      var regex = new Regex(tr.SearchText, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(4));
      foreach (Match m in regex.Matches(text)) {
       if (m.Success && m.Length > 0) {
        searchHits.Add((m.Index, m.Length, m.Value, m.Result(tr.ReplaceText)));
       }
      }
     } catch (RegexMatchTimeoutException) {
      return new RuleEvaluation(rule, false, false, false, PatcherCodes.ReadFailed,
       L.T("Превышено время анализа текстового файла (regex timeout)."),
       ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty);
     }
    } else {
     foreach (int pos in FindStringPositions(text, tr.SearchText)) {
      searchHits.Add((pos, tr.SearchText.Length, tr.SearchText, tr.ReplaceText));
     }
    }

    List<int> replacePositions;
    if (!string.IsNullOrEmpty(tr.PatchedMarkerRegex)) {
     replacePositions = new List<int>();
     try {
      var pRx = new Regex(tr.PatchedMarkerRegex, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(4));
      foreach (Match pm in pRx.Matches(text)) {
       if (pm.Success && pm.Length > 0 && !searchHits.Any(sp => pm.Index >= sp.Index && pm.Index < sp.Index + sp.Length)) {
        replacePositions.Add(pm.Index);
       }
      }
     } catch (RegexMatchTimeoutException) {
      return new RuleEvaluation(rule, false, false, false, PatcherCodes.ReadFailed,
       L.T("Превышено время анализа текстового файла (regex timeout)."),
       ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty);
     }
    } else {
     string patchedNeedle = string.IsNullOrEmpty(tr.PatchedMarker) ? tr.ReplaceText : tr.PatchedMarker;
     replacePositions = FindStringPositions(text, patchedNeedle)
      .Where(rp => !searchHits.Any(sp => rp >= sp.Index && rp < sp.Index + sp.Length))
      .ToList();
    }

    if (!tr.AllowMultiple && (searchHits.Count > 1 || replacePositions.Count > 1)) {
     textDiags.Add(new PatchSiteDiagnostic(tr.SiteId, PatchSiteMatchState.Ambiguous, searchHits.Count, replacePositions.Count));
     return new RuleEvaluation(rule, false, false, false, PatcherCodes.AmbiguousMatch,
      L.F("Фрагмент {0} встречается несколько раз.", tr.SiteId),
      ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: textDiags.ToImmutableArray());
    }

    if (searchHits.Count > 0 && replacePositions.Count > 0) {
     textDiags.Add(new PatchSiteDiagnostic(tr.SiteId, PatchSiteMatchState.Mixed, searchHits.Count, replacePositions.Count));
     return new RuleEvaluation(rule, false, false, true, PatcherCodes.PartialPatchDetected,
      L.F("Обнаружен частичный текстовый патч на участке {0}.", tr.SiteId),
      ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: textDiags.ToImmutableArray());
    }

    if (searchHits.Count > 0) {
     unpatchedCount++;
     textDiags.Add(new PatchSiteDiagnostic(tr.SiteId, PatchSiteMatchState.Unpatched, searchHits.Count, 0));
     foreach (var hit in searchHits) {
      textEdits.Add((tr.SiteId, hit.Index, hit.MatchedText, hit.ReplacementText));
     }
    } else if (replacePositions.Count > 0) {
     patchedCount++;
     textDiags.Add(new PatchSiteDiagnostic(tr.SiteId, PatchSiteMatchState.Patched, 0, replacePositions.Count));
    } else {
     textDiags.Add(new PatchSiteDiagnostic(tr.SiteId, PatchSiteMatchState.Missing, 0, 0));
    }
   }

   var textDiagsImmutable = textDiags.ToImmutableArray();

   if (unpatchedCount > 0 && patchedCount > 0) {
    return new RuleEvaluation(rule, false, false, true, PatcherCodes.PartialPatchDetected,
     L.T("Текстовый файл пропатчен частично."),
     ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: textDiagsImmutable);
   }

   if (unpatchedCount == 0 && patchedCount == rule.TextReplacements.Length) {
    return new RuleEvaluation(rule, true, true, false, PatcherCodes.AlreadyPatched,
     L.T("Изменение файла патчем подтверждено; доступ аккаунта не проверяется."),
     ImmutableArray<PatchEditAction>.Empty, computePredictedBytes ? data : null, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: textDiagsImmutable);
   }

   if (unpatchedCount == 0 && patchedCount > 0) {
    return new RuleEvaluation(rule, false, false, true, PatcherCodes.PartialPatchDetected,
     L.T("Текстовый файл пропатчен частично."),
     ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: textDiagsImmutable);
   }

   if (unpatchedCount != rule.TextReplacements.Length) {
    return new RuleEvaluation(rule, false, false, false, PatcherCodes.NoVerifiedRuleForBuild,
     PatcherMessages.NoVerifiedRuleMessage,
     ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: textDiagsImmutable);
   }

   textEdits.Sort((a, b) => a.CharOffset.CompareTo(b.CharOffset));
   for (int i = 1; i < textEdits.Count; i++) {
    if (textEdits[i - 1].CharOffset + textEdits[i - 1].Search.Length > textEdits[i].CharOffset) {
     return new RuleEvaluation(rule, false, false, false, PatcherCodes.AmbiguousMatch,
      L.T("Пересекающиеся текстовые замены отклонены."),
      ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty);
    }
   }

   var hunks = new List<PatchDiffHunk>();
   byte[] predicted = null;
   if (computePredictedBytes) {
    var sb = new StringBuilder(text.Length);
    int cursor = 0;
    foreach (var edit in textEdits) {
     sb.Append(text, cursor, edit.CharOffset - cursor);
     sb.Append(edit.Replace);
     long byteOffset = (hasBom ? 3 : 0) + Encoding.UTF8.GetByteCount(text, 0, edit.CharOffset);
     int byteLen = Encoding.UTF8.GetByteCount(edit.Search);
     hunks.Add(new PatchDiffHunk(edit.SiteId, byteOffset, byteLen, TruncatePreview(edit.Search), TruncatePreview(edit.Replace)));
     cursor = edit.CharOffset + edit.Search.Length;
    }
    sb.Append(text, cursor, text.Length - cursor);

    byte[] bodyBytes = new UTF8Encoding(false).GetBytes(sb.ToString());
    if (hasBom) {
     predicted = new byte[3 + bodyBytes.Length];
     predicted[0] = 0xEF; predicted[1] = 0xBB; predicted[2] = 0xBF;
     Buffer.BlockCopy(bodyBytes, 0, predicted, 3, bodyBytes.Length);
    } else {
     predicted = bodyBytes;
    }
   } else {
    foreach (var edit in textEdits) {
     long byteOffset = (hasBom ? 3 : 0) + Encoding.UTF8.GetByteCount(text, 0, edit.CharOffset);
     int byteLen = Encoding.UTF8.GetByteCount(edit.Search);
     hunks.Add(new PatchDiffHunk(edit.SiteId, byteOffset, byteLen, TruncatePreview(edit.Search), TruncatePreview(edit.Replace)));
    }
   }

   return new RuleEvaluation(
    rule,
    Compatible: true,
    IsAlreadyPatched: false,
    IsPartial: false,
    ReasonCode: PatcherCodes.DryRunReady,
    Note: L.T("Обход региональных ограничений готов к применению."),
    Edits: ImmutableArray<PatchEditAction>.Empty,
    PredictedBytes: predicted,
    Hunks: hunks.ToImmutableArray(),
    SiteDiagnostics: textDiagsImmutable
   );
  }

  static string MaskMemoKey(byte?[] mask, int patchOffset, byte?[] expectedSliceMask) {
   var sb = new StringBuilder(mask.Length * 2 + expectedSliceMask.Length * 2 + 8);
   foreach (var b in mask) sb.Append(b.HasValue ? b.Value.ToString("X2") : "..");
   sb.Append('|').Append(patchOffset).Append('|');
   foreach (var b in expectedSliceMask) sb.Append(b.HasValue ? b.Value.ToString("X2") : "..");
   return sb.ToString();
  }

  static List<int> FindMaskMatchesMemo(byte[] data, byte?[] mask, int patchOffset, byte?[] expectedSliceMask, MaskScanMemo maskMemo) {
   if (maskMemo == null) return FindMaskMatches(data, mask, patchOffset, expectedSliceMask, null);
   string key = MaskMemoKey(mask, patchOffset, expectedSliceMask);
   if (maskMemo.MaskHits.TryGetValue(key, out var cached)) return cached;
   var found = FindMaskMatches(data, mask, patchOffset, expectedSliceMask, maskMemo.AnchorHits);
   maskMemo.MaskHits[key] = found;
   return found;
  }

  static List<int> FindMaskMatches(byte[] data, byte?[] mask, int patchOffset, byte?[] expectedSliceMask, Dictionary<string, List<int>> anchorMemo = null) {
   var hits = new List<int>();
   int len = mask.Length;
   if (data.Length < len) return hits;

   // Locate longest contiguous fixed byte run in mask to accelerate large binary scans via Span.IndexOf.
   int bestStart = 0, bestLen = 0, curStart = -1;
   for (int j = 0; j < len; j++) {
    if (mask[j].HasValue) {
     if (curStart < 0) curStart = j;
     int curLen = j - curStart + 1;
     if (curLen > bestLen) { bestStart = curStart; bestLen = curLen; }
    } else {
     curStart = -1;
    }
   }

   if (bestLen <= 0) return hits;
   byte[] anchor = new byte[bestLen];
   for (int j = 0; j < bestLen; j++) anchor[j] = mask[bestStart + j].Value;

   int maxCandStart = data.Length - len;

   bool MatchesAt(int candStart) {
    if (candStart < 0 || candStart > maxCandStart) return false;
    for (int j = 0; j < len; j++) {
     if (mask[j].HasValue && data[candStart + j] != mask[j].Value) return false;
    }
    for (int k = 0; k < expectedSliceMask.Length; k++) {
     if (expectedSliceMask[k].HasValue && data[candStart + patchOffset + k] != expectedSliceMask[k].Value) return false;
    }
    return true;
   }

   // Reuse anchor hit offsets across sibling variants/rules sharing the same fixed byte run.
   if (anchorMemo != null && bestLen >= 4) {
    string anchorKey = Convert.ToHexString(anchor);
    if (!anchorMemo.TryGetValue(anchorKey, out var cachedPositions)) {
     const int maxCachedAnchorHits = 65536;
     var positions = new List<int>();
     ReadOnlySpan<byte> fullSpan = data;
     ReadOnlySpan<byte> anchorSpanMemo = anchor;
     int pos = 0;
     int maxPos = data.Length - bestLen;
     bool overflow = false;
     while (pos <= maxPos) {
      int rel = fullSpan.Slice(pos, maxPos - pos + bestLen).IndexOf(anchorSpanMemo);
      if (rel < 0) break;
      int anchorPos = pos + rel;
      if (!overflow) {
       if (positions.Count < maxCachedAnchorHits) {
        positions.Add(anchorPos);
       } else {
        overflow = true;
        foreach (int p0 in positions) {
         int c0 = p0 - bestStart;
         if (MatchesAt(c0)) hits.Add(c0);
        }
        positions = null;
       }
      }
      if (overflow) {
       int c = anchorPos - bestStart;
       if (MatchesAt(c)) hits.Add(c);
      }
      pos = anchorPos + 1;
     }
     if (overflow) return hits;
     anchorMemo[anchorKey] = positions;
     cachedPositions = positions;
    }
    foreach (int anchorPos in cachedPositions) {
     int candStart = anchorPos - bestStart;
     if (MatchesAt(candStart)) hits.Add(candStart);
    }
    return hits;
   }

   ReadOnlySpan<byte> dataSpan = data;
   ReadOnlySpan<byte> anchorSpan = anchor;
   int searchPos = bestStart;
   int maxAnchorStart = data.Length - len + bestStart;

   while (searchPos <= maxAnchorStart) {
    int rel = dataSpan.Slice(searchPos, maxAnchorStart - searchPos + bestLen).IndexOf(anchorSpan);
    if (rel < 0) break;
    int anchorPos = searchPos + rel;
    int candStart = anchorPos - bestStart;
    if (MatchesAt(candStart)) hits.Add(candStart);
    searchPos = anchorPos + 1;
   }
   return hits;
  }

  static List<int> FindStringPositions(string text, string needle) {
   var hits = new List<int>();
   if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(needle)) return hits;
   int idx = 0;
   while (idx <= text.Length - needle.Length) {
    int found = text.IndexOf(needle, idx, StringComparison.Ordinal);
    if (found < 0) break;
    hits.Add(found);
    idx = found + needle.Length;
   }
   return hits;
  }

  static string FormatHexPreview(byte[] bytes) {
   if (bytes.Length <= 16) return BitConverter.ToString(bytes).Replace('-', ' ');
   return BitConverter.ToString(bytes, 0, 16).Replace('-', ' ') + " ...";
  }

  static string TruncatePreview(string text) {
   if (string.IsNullOrEmpty(text)) return "";
   return text.Length <= 80 ? text : text.Substring(0, 77) + "...";
  }
 }

 public static class PatchScanner {
  public static string TryReadAsarVersion(string asarPath) => AsarReader.TryReadPackageVersion(asarPath);

  public static bool IsTargetInstalled(PatchTargetId targetId, PatchScanOptions options = null) {
   var discovered = DiscoverTarget(targetId, options ?? new PatchScanOptions());
   return !string.IsNullOrEmpty(discovered.Path);
  }

  public static ImmutableArray<PatchTargetStatus> Scan(PatchScanOptions options = null) {
   options ??= new PatchScanOptions();
   var builder = ImmutableArray.CreateBuilder<PatchTargetStatus>(PatchTargetCatalog.All.Length);
   foreach (var desc in PatchTargetCatalog.All) {
    options.CancellationToken.ThrowIfCancellationRequested();
     builder.Add(ScanTarget(desc.Id, options));
   }
   return builder.ToImmutable();
  }

  public static PatchTargetStatus ScanTarget(PatchTargetId targetId, PatchScanOptions options = null) =>
   ScanTargetCore(targetId, options, inspectAdditionalCopies: true, out _);

  internal static PatchTargetStatus ScanTargetWithBytes(PatchTargetId targetId, PatchScanOptions options, out byte[] targetBytes) =>
   ScanTargetCore(targetId, options, inspectAdditionalCopies: true, out targetBytes);

  // O3-02: shallow listing only — discovery plus bounded version probes, never a deep byte scan
  // of the target binary. Entries carry identity/origin/version; patch state still requires the
  // deep ScanTarget proof, so a shallow row can never be mistaken for eligibility.
  public static ImmutableArray<PatchInventoryEntry> ShallowInventory(PatchScanOptions options = null) {
   options??=new PatchScanOptions();
   ResolvedPatcherPaths iso;
   try {
    iso = PatcherIsolation.Resolve(
     options.FixtureRoot, options.VaultRoot, options.PendingRoot, options.ReceiptRoot,
     options.IncludeHostPaths, allowElevation: false, targetPathForVault: null,
     options.CallerUserProfileOverride, allowMissingVaultForReadOnly: true);
   } catch {
    return ImmutableArray<PatchInventoryEntry>.Empty;
   }
   string allowVerRoot = iso.IsFixtureMode ? iso.FixtureRoot : null;
   var builder=ImmutableArray.CreateBuilder<PatchInventoryEntry>();
   foreach(var desc in PatchTargetCatalog.All) {
    options.CancellationToken.ThrowIfCancellationRequested();
    var discovered=DiscoverTarget(desc.Id,options,skipLargeGoScan:true);
    if(discovered.Path==null) {
     builder.Add(new PatchInventoryEntry(desc.Id,null,null,discovered.EffectiveOrigin,null,null,discovered.IsCustomPath,false));
     continue;
    }
    string safePrimary;
    try {
     safePrimary = PatcherIsolation.ValidateResolvedTarget(iso, discovered.Path, allowMissingTail: false);
    } catch {
     builder.Add(new PatchInventoryEntry(desc.Id,null,null,discovered.EffectiveOrigin,null,null,discovered.IsCustomPath,false));
     continue;
    }
    builder.Add(new PatchInventoryEntry(desc.Id,safePrimary,discovered.InstallId,discovered.EffectiveOrigin,discovered.Version,discovered.VersionSource,discovered.IsCustomPath,false));
    if(!discovered.AdditionalPaths.IsDefaultOrEmpty)
     foreach(var extra in discovered.AdditionalPaths) {
      options.CancellationToken.ThrowIfCancellationRequested();
      if(string.IsNullOrWhiteSpace(extra))continue;
      string safeExtra;
      try {
       safeExtra = PatcherIsolation.ValidateResolvedTarget(iso, extra, allowMissingTail: false);
      } catch { continue; }
      var (v,vs)=DetectVersion(desc.Id,safeExtra,allowVerRoot,null,skipLargeGoScan:true);
      builder.Add(new PatchInventoryEntry(desc.Id,safeExtra,PatchTargetCatalog.InstallIdFor(safeExtra),!string.IsNullOrWhiteSpace(options.FixtureRoot)?"fixture":"discovery",v,vs,false,true));
     }
   }
   return builder.ToImmutable();
  }

  internal static bool IsIdeHubCliPath(PatchTargetId targetId, string path) =>
   targetId == PatchTargetId.CliAgy && !string.IsNullOrWhiteSpace(path) &&
   path.IndexOf(@"\.gemini\", StringComparison.OrdinalIgnoreCase) >= 0;

  internal static bool IsAutoDiscoveredPath(PatchTargetId targetId, string candidatePath) {
   if (string.IsNullOrWhiteSpace(candidatePath)) return false;
   try {
    string canon = Path.GetFullPath(candidatePath.Trim().Trim('"', '\''));
    var discovered = DiscoverTarget(targetId, new PatchScanOptions { IncludeHostPaths = true }, skipLargeGoScan: true);
    if (!string.IsNullOrWhiteSpace(discovered.Path) && string.Equals(Path.GetFullPath(discovered.Path), canon, StringComparison.OrdinalIgnoreCase)) {
     return true;
    }
    if (!discovered.AdditionalPaths.IsDefaultOrEmpty) {
     foreach (string p in discovered.AdditionalPaths) {
      if (!string.IsNullOrWhiteSpace(p) && string.Equals(Path.GetFullPath(p), canon, StringComparison.OrdinalIgnoreCase)) return true;
     }
    }
   } catch { }
   return false;
  }

#if TESTS
  internal static Func<bool> IsAdminOverrideForTests;
  internal static Func<string, (bool Valid, string Publisher)> TrustedGoogleSigOverrideForTests;
#endif

  internal static bool EffectiveIsAdmin() =>
#if TESTS
   IsAdminOverrideForTests != null ? IsAdminOverrideForTests() : Program.IsAdmin();
#else
   Program.IsAdmin();
#endif

  static readonly System.Collections.Concurrent.ConcurrentDictionary<string,(PatchSignatureState State, string Detail, string Publisher, int HResult)> AuthenticodeVerifiedCache =
   new(StringComparer.OrdinalIgnoreCase);

  // Content-addressed cache for full Authenticode verification. WinVerifyTrust hashes the whole
  // 230-300+ MiB binary (~1 s), so repeat scans of unchanged bytes reuse the exact result.
  internal static (PatchSignatureState State, string Detail, string Publisher, int HResult) InspectAuthenticodeVerified(string filePath, string contentSha256) {
#if TESTS
   if (TrustedGoogleSigOverrideForTests != null) return InspectAuthenticodeEffective(filePath);
#endif
   string key = string.IsNullOrWhiteSpace(contentSha256) ? null : contentSha256.Trim();
   if (key == null) return InspectAuthenticodeEffective(filePath);
   if (AuthenticodeVerifiedCache.TryGetValue(key, out var cached)) return cached;
   var inspected = InspectAuthenticodeEffective(filePath);
   if (AuthenticodeVerifiedCache.Count >= 64) AuthenticodeVerifiedCache.Clear();
   AuthenticodeVerifiedCache[key] = inspected;
   return inspected;
  }

  internal static (PatchSignatureState State, string Detail, string Publisher, int HResult) InspectAuthenticodeEffective(string filePath) {
#if TESTS
   if (TrustedGoogleSigOverrideForTests != null) {
    var ov = TrustedGoogleSigOverrideForTests(filePath);
    if (ov.Valid) {
     return (PatchSignatureState.Valid, string.IsNullOrWhiteSpace(ov.Publisher) ? "Authenticode Valid" : $"Authenticode Valid ({ov.Publisher})", ov.Publisher, 0);
    }
    return (PatchSignatureState.NotSigned, "Not signed", ov.Publisher, 0);
   }
#endif
   return InspectAuthenticodeDetailed(filePath);
  }

  static bool HasTrustedGoogleSigTestOverride =>
#if TESTS
   TrustedGoogleSigOverrideForTests != null;
#else
   false;
#endif

  static int RuleSiteCount(PatchRule rule) =>
   (rule.ByteSites.IsDefaultOrEmpty ? 0 : rule.ByteSites.Length) +
   (rule.TextReplacements.IsDefaultOrEmpty ? 0 : rule.TextReplacements.Length);

  // Shared decision logic for both ScanTargetCoreUncached and TryBuildIdenticalTwinCopyStatus:
  // 1. A journal-recorded Patched install whose own rule no longer validates as AlreadyPatched (partial
  //    or missing due to rule revision, e.g. prior fallback payload), OR whose recorded rule is
  //    IsLegacySuperseded while a newer primary rule has all its sites present (0 Missing, >0 Unpatched)
  //    or a universal fallback rule is unpatched & compatible, MUST surface as RecoveryNeeded
  //    (isOwnLegacyPartial) so upgrades from older AGDNS builds are never masked as green Patched.
  // 2. A journal-recorded Patched install whose recorded rule evaluates IsAlreadyPatched (e.g. universal
  //    fallback applied to a future build where code sites are Missing) stays cleanly Patched.
  // 3. Outside a journal-confirmed Patched rule, an unpatched IsFallback or IsLegacySuperseded rule MUST
  //    NOT mask an IsPartial finding from a primary rule (e.g. corrupted half-patched binary).
  internal static (RuleEvaluation Partial, bool IsOwnLegacyPartial) ResolvePartialOrSuperseded(
   List<RuleEvaluation> evaluations,
   PatchJournalEntry entry,
   string currentSha,
   bool hasBackup
  ) {
   bool isJournalPatched = entry != null &&
    string.Equals(entry.Phase, "Patched", StringComparison.Ordinal) &&
    string.Equals(currentSha, entry.PatchedHash, StringComparison.OrdinalIgnoreCase);

   if (isJournalPatched) {
    var recordedEval = !string.IsNullOrWhiteSpace(entry.RuleId)
     ? evaluations.FirstOrDefault(e => string.Equals(e.Rule.Id, entry.RuleId, StringComparison.Ordinal))
     : null;

    if (recordedEval != null && !recordedEval.IsAlreadyPatched && !recordedEval.SiteDiagnostics.IsDefaultOrEmpty) {
     var flagged = recordedEval.IsPartial && recordedEval.ReasonCode == PatcherCodes.PartialPatchDetected
      ? recordedEval
      : recordedEval with { IsPartial = true, ReasonCode = PatcherCodes.PartialPatchDetected };
     return (flagged, hasBackup);
    }

    if (recordedEval != null && recordedEval.Rule.IsLegacySuperseded) {
     var upgradePartial = evaluations.FirstOrDefault(e =>
      !e.Rule.IsFallback &&
      !e.Rule.IsLegacySuperseded &&
      e.IsPartial &&
      !e.SiteDiagnostics.IsDefaultOrEmpty &&
      !e.SiteDiagnostics.Any(d => d.State == PatchSiteMatchState.Missing) &&
      e.SiteDiagnostics.Any(d => d.State == PatchSiteMatchState.Unpatched));
     if (upgradePartial != null) {
      return (upgradePartial, hasBackup);
     }
     var fallbackUpgrade = evaluations.FirstOrDefault(e =>
      e.Rule.IsFallback &&
      e.Compatible &&
      !e.IsAlreadyPatched &&
      !e.IsPartial);
     if (fallbackUpgrade != null) {
      return (fallbackUpgrade with { IsPartial = true, ReasonCode = PatcherCodes.PartialPatchDetected }, hasBackup);
     }
    }

    if (recordedEval != null && recordedEval.IsAlreadyPatched) {
     return (null, false);
    }
   }

   int maxNonLegacyPartialPatchedSites = evaluations
    .Where(e => !e.Rule.IsFallback && !e.Rule.IsLegacySuperseded && e.IsPartial && !e.SiteDiagnostics.IsDefaultOrEmpty)
    .Select(e => e.SiteDiagnostics.Count(d => d.State == PatchSiteMatchState.Patched || d.State == PatchSiteMatchState.Mixed))
    .DefaultIfEmpty(0)
    .Max();

   bool hasCleanMatch = evaluations.Any(e => {
    if (!e.Rule.IsLegacySuperseded && e.IsAlreadyPatched) return true;
    if (!e.Rule.IsFallback && !e.Rule.IsLegacySuperseded && e.Compatible && !e.IsPartial) return true;
    if (e.Rule.IsLegacySuperseded && e.IsAlreadyPatched && RuleSiteCount(e.Rule) >= maxNonLegacyPartialPatchedSites) return true;
    return false;
   });
   if (hasCleanMatch) return (null, false);

   var partial = evaluations.FirstOrDefault(e => e.IsPartial);
   if (partial == null) return (null, false);

   return (partial, isJournalPatched && hasBackup);
  }

  sealed record PrimaryCopyScanReuse(
   string Sha256,
   long FileSize,
   string Version,
   string VersionSource,
   string Architecture,
   List<RuleEvaluation> Evaluations,
   bool AnySigMatched,
   PatchSignatureState SignatureState,
   string SignatureDetail,
   string SignaturePublisher,
   int SignatureHr
  );

  static ImmutableArray<PatchCopyStatus> InspectAdditionalCopies(
   PatchTargetId targetId,
   ImmutableArray<string> additionalPaths,
   PatchScanOptions options,
   PrimaryCopyScanReuse primaryReuse = null
  ) {
   if (additionalPaths.IsDefaultOrEmpty || additionalPaths.Length == 0) return ImmutableArray<PatchCopyStatus>.Empty;
   ResolvedPatcherPaths iso;
   try {
    iso = PatcherIsolation.Resolve(
     options.FixtureRoot, options.VaultRoot, options.PendingRoot, options.ReceiptRoot,
     options.IncludeHostPaths, allowElevation: false, targetPathForVault: null,
     options.CallerUserProfileOverride, allowMissingVaultForReadOnly: true);
   } catch {
    return ImmutableArray<PatchCopyStatus>.Empty;
   }
   var catalog = options.Catalog ?? PatchRuleCatalog.BuiltIn;
   var list = ImmutableArray.CreateBuilder<PatchCopyStatus>(additionalPaths.Length);
   foreach (string extra in additionalPaths) {
    options.CancellationToken.ThrowIfCancellationRequested();
    if (string.IsNullOrWhiteSpace(extra)) continue;
    bool isIdeHub = IsIdeHubCliPath(targetId, extra);
    string safeExtra;
    try {
     safeExtra = PatcherIsolation.ValidateResolvedTarget(iso, extra, allowMissingTail: false);
    } catch {
     list.Add(new PatchCopyStatus(extra, PatchState.IncompatibleVersion, null, CanApply: false, CanRestore: false, RequiresElevation: false, IsIdeHub: isIdeHub));
     continue;
    }
    try {
     if (primaryReuse != null && TryBuildIdenticalTwinCopyStatus(targetId, safeExtra, options, primaryReuse, catalog, isIdeHub, out var fastCopy)) {
      list.Add(fastCopy);
      continue;
     }
     var subOpts = new PatchScanOptions {
      FixtureRoot = options.FixtureRoot,
      VaultRoot = options.VaultRoot,
      PendingRoot = options.PendingRoot,
      ReceiptRoot = options.ReceiptRoot,
      IncludeHostPaths = options.IncludeHostPaths,
      Catalog = options.Catalog,
      TargetPathOverride = safeExtra,
      CallerUserProfileOverride = options.CallerUserProfileOverride,
      CancellationToken = options.CancellationToken
     };
     var sub = ScanTargetCoreUncached(targetId, subOpts, inspectAdditionalCopies: false, out _);
     list.Add(new PatchCopyStatus(safeExtra, sub.State, sub.Version, sub.CanApply, sub.CanRestore, sub.RequiresElevation, isIdeHub));
    } catch (OperationCanceledException) {
     throw;
    } catch {
     list.Add(new PatchCopyStatus(safeExtra, PatchState.RecoveryNeeded, null, CanApply: false, CanRestore: false, RequiresElevation: false, IsIdeHub: isIdeHub));
    }
   }
   return list.ToImmutable();
  }

  static bool TryBuildIdenticalTwinCopyStatus(
   PatchTargetId targetId,
   string extraPath,
   PatchScanOptions options,
   PrimaryCopyScanReuse primaryReuse,
   PatchRuleCatalog catalog,
   bool isIdeHub,
   out PatchCopyStatus copyStatus
  ) {
   copyStatus = null;
   try {
    if (string.IsNullOrWhiteSpace(primaryReuse.Sha256) || primaryReuse.FileSize <= 0) return false;
    ResolvedPatcherPaths iso;
    try {
     iso = PatcherIsolation.Resolve(
      options.FixtureRoot, options.VaultRoot, options.PendingRoot, options.ReceiptRoot,
      options.IncludeHostPaths, allowElevation: false, targetPathForVault: null,
      options.CallerUserProfileOverride, allowMissingVaultForReadOnly: true);
    } catch {
     return false;
    }
    string full;
    try {
     full = PatcherIsolation.ValidateResolvedTarget(iso, extraPath, allowMissingTail: false);
    } catch {
     return false;
    }
    if (!File.Exists(full)) return false;
    var fi = new FileInfo(full);
    if (fi.Length != primaryReuse.FileSize) return false;
    string extraSha = PatcherNativeIo.ComputeSha256Safe(full);
    if (!string.Equals(extraSha, primaryReuse.Sha256, StringComparison.OrdinalIgnoreCase)) return false;

    string allowVerRoot = iso.IsFixtureMode ? iso.FixtureRoot : null;
    var (detectedExtraVer, _) = DetectVersion(targetId, full, allowVerRoot, null, skipLargeGoScan: true);
    if (!string.IsNullOrWhiteSpace(detectedExtraVer) &&
        !string.Equals(detectedExtraVer, primaryReuse.Version, StringComparison.OrdinalIgnoreCase)) {
     return false;
    }
    string effVer = !string.IsNullOrWhiteSpace(detectedExtraVer) ? detectedExtraVer : primaryReuse.Version;
    if (string.IsNullOrWhiteSpace(detectedExtraVer) && !iso.IncludeHostPaths && !string.IsNullOrWhiteSpace(primaryReuse.Version)) {
     // In isolated fixture tests, missing local agy.version.json must not borrow sibling version silently.
     return false;
    }

    if (!iso.IsIsolatedMode) {
     try {
      iso = PatcherIsolation.Resolve(
       options.FixtureRoot, options.VaultRoot, options.PendingRoot, options.ReceiptRoot,
       options.IncludeHostPaths, allowElevation: false, targetPathForVault: full,
       options.CallerUserProfileOverride, allowMissingVaultForReadOnly: true);
     } catch {
      return false;
     }
    }
    PatchJournal journal = iso.VaultRoot != null ? new PatchJournal(iso.VaultRoot) : null;
    var pendingState = iso.PendingRoot != null
     ? PatcherPendingLatch.Inspect(iso.PendingRoot, iso.ReceiptRoot ?? journal?.ReceiptsDirectory, targetId: targetId)
     : PatcherPendingLatch.LatchState.None;
    bool writable = PatcherNativeIo.CurrentUserCanWritePath(full);
    bool needsElevation = !writable;
    PatchJournalEntry entry = null;
    bool journalCorrupt = false;
    if (journal != null) {
     try { entry = journal.FindEntryReadOnly(full); } catch { journalCorrupt = true; }
    }
    bool hasBackup = journal != null && entry != null && journal.HasVerifiedBackup(entry.OrigHash);

    if (pendingState == PatcherPendingLatch.LatchState.Unresolved || journalCorrupt ||
        (entry != null && (entry.Phase == "Applying" || entry.Phase == "Restoring" || entry.Phase == "Failed"))) {
     bool twinCanRestore = hasBackup;
     if (!journalCorrupt && entry != null && (entry.Phase == "Applying" || entry.Phase == "Restoring" || entry.Phase == "Failed")) {
      var twinRule = string.IsNullOrWhiteSpace(entry.RuleId) ? null : catalog.Find(entry.RuleId);
      byte[] twinOrig = null;
      byte[] twinCur = null;
      if (hasBackup && twinRule != null && twinRule.Kind == PatchKind.BinaryFixedLength &&
          !string.Equals(extraSha, entry.OrigHash, StringComparison.OrdinalIgnoreCase) &&
          !string.Equals(extraSha, entry.PatchedHash, StringComparison.OrdinalIgnoreCase)) {
       try { twinOrig = journal.ReadVerifiedBackup(entry.OrigHash); twinCur = PatcherNativeIo.ReadAllBytesSafe(full, out _); } catch { }
      }
      var elig = PatcherRestorePolicy.Evaluate(entry, full, extraSha, hasBackup, twinOrig, twinCur, twinRule, effVer);
      if (elig == PatchRestoreEligibility.StaleExternalChange) {
       copyStatus = new PatchCopyStatus(extraPath, PatchState.StaleAfterUpdate, effVer, CanApply: false, CanRestore: false, RequiresElevation: needsElevation, IsIdeHub: isIdeHub);
       return true;
      }
      twinCanRestore = elig == PatchRestoreEligibility.AlreadyOriginal || elig == PatchRestoreEligibility.RestorePatched || elig == PatchRestoreEligibility.RestoreProvenPartial;
     }
     copyStatus = new PatchCopyStatus(extraPath, PatchState.RecoveryNeeded, effVer, CanApply: false, CanRestore: twinCanRestore, RequiresElevation: needsElevation, IsIdeHub: isIdeHub);
     return true;
    }

    var (twinPartial, twinOwnLegacy) = ResolvePartialOrSuperseded(primaryReuse.Evaluations, entry, extraSha, hasBackup);
    if (twinPartial != null) {
     copyStatus = new PatchCopyStatus(extraPath, twinOwnLegacy ? PatchState.RecoveryNeeded : PatchState.StaleAfterUpdate, effVer, CanApply: false, CanRestore: twinOwnLegacy && hasBackup, RequiresElevation: needsElevation, IsIdeHub: isIdeHub);
     return true;
    }

    if (entry != null && entry.Phase == "Patched") {
     bool twinVersionDrift = PatcherRestorePolicy.IsVersionMismatch(entry, effVer);
     bool twinMatchesPatched = string.Equals(extraSha, entry.PatchedHash, StringComparison.OrdinalIgnoreCase);
     if (twinMatchesPatched && !twinVersionDrift) {
      var twinRule = string.IsNullOrWhiteSpace(entry.RuleId) ? null : catalog.Find(entry.RuleId);
      var twinState = twinRule != null && twinRule.IsFallback ? PatchState.PartialPatched : PatchState.Patched;
      copyStatus = new PatchCopyStatus(extraPath, twinState, effVer, CanApply: false, CanRestore: hasBackup, RequiresElevation: needsElevation, IsIdeHub: isIdeHub);
      return true;
     }
     if (!string.Equals(extraSha, entry.OrigHash, StringComparison.OrdinalIgnoreCase)) {
      bool versionOnlyDrift = twinMatchesPatched && twinVersionDrift;
      bool extPatched = primaryReuse.Evaluations.Any(e => e.IsAlreadyPatched);
      bool cleanUpd = primaryReuse.Evaluations.Any(e => e.Compatible && !e.IsAlreadyPatched && !e.IsPartial);
      if (versionOnlyDrift || (!extPatched && !cleanUpd)) {
       copyStatus = new PatchCopyStatus(extraPath, PatchState.StaleAfterUpdate, effVer, CanApply: false, CanRestore: false, RequiresElevation: needsElevation, IsIdeHub: isIdeHub);
       return true;
      }
     }
    }

    if (primaryReuse.Evaluations.Any(e => e.IsAlreadyPatched)) {
     var (extState, _, _) = InspectExternalBackup(targetId, full, extraSha, PatchState.ExternalPatch, catalog);
     bool canRestoreExt = extState == PatchExternalBackupState.VerifiedOriginal;
     copyStatus = new PatchCopyStatus(extraPath, PatchState.ExternalPatch, effVer, CanApply: false, CanRestore: canRestoreExt, RequiresElevation: needsElevation, IsIdeHub: isIdeHub);
     return true;
    }

    if (primaryReuse.Evaluations.Any(e => e.Compatible && !e.IsAlreadyPatched)) {
     copyStatus = new PatchCopyStatus(extraPath, PatchState.Unpatched, effVer, CanApply: true, CanRestore: false, RequiresElevation: needsElevation, IsIdeHub: isIdeHub);
     return true;
    }

    copyStatus = new PatchCopyStatus(extraPath, PatchState.IncompatibleVersion, effVer, CanApply: false, CanRestore: false, RequiresElevation: needsElevation, IsIdeHub: isIdeHub);
    return true;
   } catch {
    return false;
   }
  }

  static readonly System.Collections.Concurrent.ConcurrentDictionary<string,PatchTargetStatus> DeepScanCache=new();

  public static void InvalidateScanCache(PatchTargetId? targetId = null) {
   if (!targetId.HasValue) {
    DeepScanCache.Clear();
    return;
   }
   string prefix = targetId.Value.ToString() + "|";
   foreach (string k in DeepScanCache.Keys) {
    if (k.StartsWith(prefix, StringComparison.Ordinal)) {
     DeepScanCache.TryRemove(k, out _);
    }
   }
  }

  static string CatalogEpoch(PatchRuleCatalog catalog,PatchTargetId targetId) {
   var sb=new StringBuilder();
   foreach(var r in catalog.ForTarget(targetId)){
    sb.Append(r.Id).Append('|').Append(r.MinVersion??"").Append('|').Append(r.MaxVersion??"").Append('|')
      .Append(r.IsFallback?"F":"P").Append(r.IsLegacySuperseded?"L":"C").Append('|');
    if(!r.ByteSites.IsDefaultOrEmpty){
     foreach(var s in r.ByteSites){
      sb.Append(s.SiteId).Append('|').Append(s.Architecture??"").Append('|').Append(s.AllowMultiple?"M":"1").Append('|')
        .Append(s.PatternHex).Append('|').Append(s.PatchOffset).Append('|').Append(s.ExpectedOriginalHex).Append('|').Append(s.ReplacementHex).Append('|');
      if(!s.AlternativeSites.IsDefaultOrEmpty){
       foreach(var a in s.AlternativeSites)sb.Append(a.VariantId).Append(':').Append(a.PatternHex).Append(':').Append(a.PatchOffset).Append(':').Append(a.ReplacementHex).Append(',');
      }
      sb.Append(';');
     }
    }
    if(!r.TextReplacements.IsDefaultOrEmpty){
     foreach(var t in r.TextReplacements)sb.Append(t.SiteId).Append('|').Append(t.SearchText).Append('|').Append(t.ReplaceText).Append('|').Append(t.PatchedMarker??"").Append('|').Append(t.PatchedMarkerRegex??"").Append(';');
    }
   }
   return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()))).Substring(0,12).ToLowerInvariant();
  }

  static string FileStamp(string path) {
   if (string.IsNullOrWhiteSpace(path)) return "-";
   try {
    if (!File.Exists(path)) return "0";
    var fi = new FileInfo(path);
    return fi.Length + ":" + fi.LastWriteTimeUtc.Ticks;
   } catch { return "?"; }
  }

  static string PendingDirStamp(string pendingRoot, bool isIsolated) {
   try {
    string root = string.IsNullOrWhiteSpace(pendingRoot)
     ? (isIsolated ? null : PatcherPendingLatch.DefaultPendingRoot)
     : Path.GetFullPath(pendingRoot);
    if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) return "0";
    var files = Directory.GetFiles(root, "patcher-pending-*.json");
    if (files.Length == 0) return "0";
    long maxTicks = 0;
    foreach (string f in files) {
     try { long t = File.GetLastWriteTimeUtc(f).Ticks; if (t > maxTicks) maxTicks = t; } catch { }
    }
    return files.Length + ":" + maxTicks;
   } catch { return "?"; }
  }

  static bool TryBuildDeepScanCacheKey(PatchTargetId targetId, DiscoveredTarget discovered, PatchScanOptions options, PatchRuleCatalog catalog, out string key) {
   key = null;
   if (discovered == null || string.IsNullOrWhiteSpace(discovered.Path)) return false;
   try {
    var iso = PatcherIsolation.Resolve(
     options.FixtureRoot, options.VaultRoot, options.PendingRoot, options.ReceiptRoot,
     options.IncludeHostPaths, allowElevation: false, targetPathForVault: null,
     options.CallerUserProfileOverride, allowMissingVaultForReadOnly: true);
    string safeTarget = PatcherIsolation.ValidateResolvedTarget(iso, discovered.Path, allowMissingTail: false);
    if (!iso.IsIsolatedMode) {
     iso = PatcherIsolation.Resolve(
      options.FixtureRoot, options.VaultRoot, options.PendingRoot, options.ReceiptRoot,
      options.IncludeHostPaths, allowElevation: false, targetPathForVault: safeTarget,
      options.CallerUserProfileOverride, allowMissingVaultForReadOnly: true);
    }
    var fi = new FileInfo(safeTarget);
    if (!fi.Exists) return false;
    var journal = iso.VaultRoot != null ? new PatchJournal(iso.VaultRoot) : null;
    string journalStamp = journal != null ? FileStamp(journal.JournalPath) : "none";
    string backupStamp = "-";
    if (journal != null) {
     try {
      var entry = journal.FindEntryReadOnly(safeTarget);
      if (entry != null && !string.IsNullOrWhiteSpace(entry.OrigHash)) {
       backupStamp = entry.Phase + ":" + FileStamp(journal.BackupPathFor(entry.OrigHash));
      }
     } catch { backupStamp = "err"; }
    }

    var sb = new StringBuilder(256);
    sb.Append(targetId).Append('|')
      .Append(PatchTargetCatalog.InstallIdFor(safeTarget)).Append('|')
      .Append(fi.Length).Append('|').Append(fi.LastWriteTimeUtc.Ticks).Append('|')
      .Append(CatalogEpoch(catalog, targetId)).Append('|')
      .Append(L.En ? "en" : "ru").Append('|')
      .Append(discovered.IsCustomPath ? "1" : "0").Append('|')
      .Append(discovered.Version ?? "").Append('|').Append(discovered.VersionSource ?? "").Append('|')
      .Append(EffectiveIsAdmin() ? "adm" : "usr").Append('|')
      .Append((iso.VaultRoot ?? "").ToLowerInvariant()).Append('|')
      .Append((iso.ReceiptRoot ?? "").ToLowerInvariant()).Append('|')
      .Append(journalStamp).Append('|').Append(backupStamp).Append('|')
      .Append(PendingDirStamp(iso.PendingRoot, iso.IsIsolatedMode)).Append('|');

    // External backup sidecars stamp
    string[] suffixes = PatchTargetCatalog.Get(targetId).IsElectronJs
     ? new[] { ".bak", ".ag_backup", ".agybak" }
     : new[] { ".agybak", ".bak" };
    foreach (string suf in suffixes) {
     sb.Append(FileStamp(discovered.Path + suf)).Append(',');
    }
    sb.Append('|');

    // Additional copies stamp (path + size + mtime + journal/backup of each copy)
    if (!discovered.AdditionalPaths.IsDefaultOrEmpty) {
     foreach (string extra in discovered.AdditionalPaths) {
      if (string.IsNullOrWhiteSpace(extra)) continue;
      string safeExtra;
      try {
       safeExtra = PatcherIsolation.ValidateResolvedTarget(iso, extra, allowMissingTail: false);
      } catch {
       return false;
      }
      string extraVault = iso.IsIsolatedMode
       ? iso.VaultRoot
       : PatchJournal.ResolveEffectiveVaultRoot(options.VaultRoot, safeExtra, options.CallerUserProfileOverride);
      string extraJournalStamp = extraVault != null ? FileStamp(new PatchJournal(extraVault).JournalPath) : "none";
      sb.Append(PatchTargetCatalog.InstallIdFor(safeExtra)).Append('=')
        .Append(FileStamp(safeExtra)).Append('@')
        .Append(extraJournalStamp).Append(';');
     }
    }

    // Twin agy.version.json manifest stamp when primary version came from or depends on host manifest
    if (targetId == PatchTargetId.CliAgy) {
     string cliDir = Path.GetDirectoryName(safeTarget);
     if (!string.IsNullOrWhiteSpace(cliDir)) sb.Append("|new:").Append(FileStamp(Path.Combine(cliDir, ".new")));
     if (iso.IncludeHostPaths) {
      string up = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
      string la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
      if (!string.IsNullOrWhiteSpace(up)) sb.Append("|gm:").Append(FileStamp(Path.Combine(up, ".gemini", "bin", "agy.version.json")));
      if (!string.IsNullOrWhiteSpace(la)) sb.Append("|la:").Append(FileStamp(Path.Combine(la, "agy", "bin", "agy.version.json")));
     }
    }

    key = sb.ToString();
    return true;
   } catch {
    return false;
   }
  }

  static PatchTargetStatus ScanTargetCore(PatchTargetId targetId, PatchScanOptions options, bool inspectAdditionalCopies, out byte[] targetBytes) {
   targetBytes = null;
   options??=new PatchScanOptions();
   options.CancellationToken.ThrowIfCancellationRequested();
   if(!options.AllowScanCache||!inspectAdditionalCopies)return ScanTargetCoreUncached(targetId,options,inspectAdditionalCopies,out targetBytes);
   // UI hint only: keyed by install identity, size, write stamp, rule epoch, language, copies, vault/journal,
   // pending latch and external sidecars. Never authorizes a write (Executor proof scans run uncached).
   var catalog = options.Catalog ?? PatchRuleCatalog.BuiltIn;
   var discovered = DiscoverTarget(targetId, options, skipLargeGoScan: true);
   if (string.IsNullOrWhiteSpace(discovered.Path) || !TryBuildDeepScanCacheKey(targetId, discovered, options, catalog, out string key)) {
    return ScanTargetCoreUncached(targetId, options, inspectAdditionalCopies, out targetBytes, preDiscovered: discovered);
   }
   if (DeepScanCache.TryGetValue(key, out var cached)) return cached;
   var fresh = ScanTargetCoreUncached(targetId, options, inspectAdditionalCopies, out targetBytes, preDiscovered: discovered);
   if (DeepScanCache.Count >= 64) DeepScanCache.Clear();
   DeepScanCache[key] = fresh;
   return fresh;
  }

  static PatchTargetStatus ScanTargetCoreUncached(PatchTargetId targetId, PatchScanOptions options, bool inspectAdditionalCopies, out byte[] targetBytesOut, DiscoveredTarget preDiscovered = null) {
   targetBytesOut = null;
   options ??= new PatchScanOptions();
   options.CancellationToken.ThrowIfCancellationRequested();
   var desc = PatchTargetCatalog.Get(targetId);
   var catalog = options.Catalog ?? PatchRuleCatalog.BuiltIn;
   var discovered = preDiscovered ?? DiscoverTarget(targetId, options, skipLargeGoScan: true);
   ResolvedPatcherPaths iso;
   try {
    iso = PatcherIsolation.Resolve(
     options.FixtureRoot, options.VaultRoot, options.PendingRoot, options.ReceiptRoot,
     options.IncludeHostPaths, allowElevation: false, targetPathForVault: discovered.Path,
     options.CallerUserProfileOverride, allowMissingVaultForReadOnly: true);
   } catch (PatcherException ex) {
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.IncompatibleVersion, PatcherMessages.StateLabel(PatchState.IncompatibleVersion),
     null, null, null, null, 0, false, false, false, null,
     ex.Code, ex.Message, PatcherMessages.ServerLimitationNote,
     ImmutableArray<PatchRuleSummary>.Empty,
     AdditionalPaths: discovered.AdditionalPaths,
     IsCustomPath: discovered.IsCustomPath,
     AdditionalCopies: ImmutableArray<PatchCopyStatus>.Empty
    );
   }
   PatchJournal journal = iso.VaultRoot != null ? new PatchJournal(iso.VaultRoot) : null;

   // Check patcher-specific pending elevation latch first (scoped to this target when recorded).
   var pendingState = iso.PendingRoot != null
    ? PatcherPendingLatch.Inspect(iso.PendingRoot, iso.ReceiptRoot ?? journal?.ReceiptsDirectory, targetId: targetId)
    : PatcherPendingLatch.LatchState.None;

   if (discovered.ReparseErrorPath != null) {
    var earlyCopies = inspectAdditionalCopies
     ? InspectAdditionalCopies(targetId, discovered.AdditionalPaths, options)
     : ImmutableArray<PatchCopyStatus>.Empty;
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.IncompatibleVersion, PatcherMessages.StateLabel(PatchState.IncompatibleVersion),
     null, null, null, null, 0, false, false, false, null,
     PatcherCodes.SymlinkOrReparseRejected,
     L.F("Обнаружена небезопасная символическая ссылка или точка повторной обработки: {0}", discovered.ReparseErrorPath),
     PatcherMessages.ServerLimitationNote,
     ImmutableArray<PatchRuleSummary>.Empty,
     AdditionalPaths: discovered.AdditionalPaths,
     IsCustomPath: discovered.IsCustomPath,
     AdditionalCopies: earlyCopies
    );
   }

   if (discovered.Path == null) {
    var earlyCopies = inspectAdditionalCopies
     ? InspectAdditionalCopies(targetId, discovered.AdditionalPaths, options)
     : ImmutableArray<PatchCopyStatus>.Empty;
    var rules = catalog.ForTarget(targetId).Select(r => new PatchRuleSummary(r.Id, r.DisplayNameFor(L.En), r.DescriptionFor(L.En), false, PatcherMessages.StateLabel(PatchState.NotInstalled))).ToImmutableArray();
    string safeMissing = null;
    if (!string.IsNullOrWhiteSpace(discovered.MissingCustomPath)) {
     if (!iso.IsIsolatedMode) {
      safeMissing = discovered.MissingCustomPath;
     } else {
      try {
       safeMissing = PatcherIsolation.ValidateTargetOverride(iso, discovered.MissingCustomPath);
      } catch {
       safeMissing = null;
      }
     }
    }
    string msg = safeMissing != null
     ? L.F("Выбранный вручную файл не найден: {0}", safeMissing)
     : L.F("{0} не найден в разрешённых папках установки.", desc.DisplayName);
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.NotInstalled, PatcherMessages.StateLabel(PatchState.NotInstalled),
     safeMissing, null, null, null, 0, false, false, false, null,
     PatcherCodes.NotInstalled,
     msg,
     PatcherMessages.ServerLimitationNote,
     rules,
     AdditionalPaths: discovered.AdditionalPaths,
     IsCustomPath: discovered.IsCustomPath,
     AdditionalCopies: earlyCopies
    );
   }

   string safeTargetPath;
   try {
    safeTargetPath = PatcherIsolation.ValidateResolvedTarget(iso, discovered.Path, allowMissingTail: false);
   } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.IncompatibleVersion, PatcherMessages.StateLabel(PatchState.IncompatibleVersion),
     null, discovered.Version, discovered.VersionSource, null, 0, false, false, false, null,
     PatcherCodes.SymlinkOrReparseRejected,
     L.F("Отклонён небезопасный файл (reparse point): {0}", discovered.Path),
     PatcherMessages.ServerLimitationNote,
     ImmutableArray<PatchRuleSummary>.Empty,
     AdditionalPaths: discovered.AdditionalPaths,
     IsCustomPath: discovered.IsCustomPath
    );
   } catch (PatcherException ex) {
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.IncompatibleVersion, PatcherMessages.StateLabel(PatchState.IncompatibleVersion),
     null, null, null, null, 0, false, false, false, null,
     ex.Code,
     ex.Message,
     PatcherMessages.ServerLimitationNote,
     ImmutableArray<PatchRuleSummary>.Empty,
     AdditionalPaths: discovered.AdditionalPaths,
     IsCustomPath: discovered.IsCustomPath
    );
   } catch (Exception ex) {
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.RecoveryNeeded, PatcherMessages.StateLabel(PatchState.RecoveryNeeded),
     null, null, null, null, 0, false, false, false, null,
     PatcherCodes.ReadFailed,
     ex.Message,
     PatcherMessages.ServerLimitationNote,
     ImmutableArray<PatchRuleSummary>.Empty,
     AdditionalPaths: discovered.AdditionalPaths,
     IsCustomPath: discovered.IsCustomPath
    );
   }
   discovered = discovered with { Path = safeTargetPath };

   byte[] targetBytes;
   string currentSha;
   try {
    targetBytes = PatcherNativeIo.ReadAllBytesSafe(discovered.Path, out currentSha);
    targetBytesOut = targetBytes;
   } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.IncompatibleVersion, PatcherMessages.StateLabel(PatchState.IncompatibleVersion),
     null, discovered.Version, discovered.VersionSource, null, 0, false, false, false, null,
     PatcherCodes.SymlinkOrReparseRejected,
     L.F("Отклонён небезопасный файл (reparse point): {0}", discovered.Path),
     PatcherMessages.ServerLimitationNote,
     ImmutableArray<PatchRuleSummary>.Empty,
     AdditionalPaths: discovered.AdditionalPaths,
     IsCustomPath: discovered.IsCustomPath
    );
   } catch (Exception ex) {
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.RecoveryNeeded, PatcherMessages.StateLabel(PatchState.RecoveryNeeded),
     discovered.Path, discovered.Version, discovered.VersionSource, null, 0, false, false, false, null,
     ex is PatcherException pe ? pe.Code : PatcherCodes.ReadFailed,
     ex.Message,
     PatcherMessages.ServerLimitationNote,
     ImmutableArray<PatchRuleSummary>.Empty,
     AdditionalPaths: discovered.AdditionalPaths,
     IsCustomPath: discovered.IsCustomPath
    );
   }

   bool writable = PatcherNativeIo.CurrentUserCanWritePath(discovered.Path);
   bool needsElevation = !writable;
   string targetArch = desc.IsElectronJs ? "JS" : (PatchRuleEvaluator.DetectPeArchitecture(targetBytes) ?? "unknown");

   PatchJournalEntry entry = null;
   bool journalCorrupt = false;
   if (journal != null) {
    try {
     entry = journal.FindEntryReadOnly(discovered.Path);
    } catch {
     journalCorrupt = true;
    }
   }

   bool hasBackup = false;
   string vaultBackupSha = null;

   PatchSignatureState sigState = PatchSignatureState.NotApplicable;
   string sigDetail = desc.IsElectronJs ? "JS script (Authenticode N/A)" : null;
   string sigPublisher = null;
   int sigHr = 0;
   bool sigInspected = desc.IsElectronJs;
   // Hashing a stale 240-325 MiB vault backup and running WinVerifyTrust on the target are
   // independent of rule evaluation; run them while the byte masks are scanned.
   Task<bool> verifiedBackupTask = (journal != null && entry != null && !string.IsNullOrWhiteSpace(entry.OrigHash))
    ? Task.Run(() => journal.HasVerifiedBackup(entry.OrigHash))
    : null;
   Task<(PatchSignatureState State, string Detail, string Publisher, int HResult)> sigTask = null;
   if (!desc.IsElectronJs && inspectAdditionalCopies) {
    sigTask = Task.Run(() => InspectAuthenticodeVerified(discovered.Path, currentSha));
   }

   string effectiveVer = discovered.Version;
   string effectiveVerSource = discovered.VersionSource;
   if (string.IsNullOrWhiteSpace(effectiveVer) && (targetId == PatchTargetId.Antigravity || targetId == PatchTargetId.CliAgy)) {
    string inMemGoVer = TryReadGoBuildInfoVersion(targetBytes.AsSpan());
    if (!string.IsNullOrWhiteSpace(inMemGoVer)) {
     effectiveVer = inMemGoVer;
     effectiveVerSource = "GoBuildInfo";
    }
   }
   if (string.IsNullOrWhiteSpace(effectiveVer) && targetId == PatchTargetId.CliAgy && iso.IncludeHostPaths) {
    string hostVer = TryReadTwinCliManifestVersion(discovered.Path, targetBytes, currentSha: currentSha, callerUserProfileOverride: iso.CallerUserProfileOverride);
    if (!string.IsNullOrWhiteSpace(hostVer)) {
     effectiveVer = hostVer;
     effectiveVerSource = "AgyVersionJson";
    }
   }
   if (string.IsNullOrWhiteSpace(effectiveVer)) {
    var matchedEntry = (entry != null && !string.IsNullOrWhiteSpace(entry.Version) &&
        (string.Equals(currentSha, entry.PatchedHash, StringComparison.OrdinalIgnoreCase) ||
         string.Equals(currentSha, entry.OrigHash, StringComparison.OrdinalIgnoreCase)))
     ? entry
     : FindJournalVersionByHash(journal, targetId, currentSha);
    if (matchedEntry != null) {
     effectiveVer = matchedEntry.Version;
     effectiveVerSource = "PatchJournal";
    }
   }
   if (string.IsNullOrWhiteSpace(effectiveVer) && targetId == PatchTargetId.CliAgy && (iso.IncludeHostPaths || HasTrustedGoogleSigTestOverride)) {
    if (!sigInspected) {
     if (sigTask != null) {
      (sigState, sigDetail, sigPublisher, sigHr) = sigTask.GetAwaiter().GetResult();
     } else {
      (sigState, sigDetail, sigPublisher, sigHr) = InspectAuthenticodeVerified(discovered.Path, currentSha);
     }
     sigInspected = true;
    }
    if (sigState == PatchSignatureState.Valid && iso.IncludeHostPaths) {
     string cliVer = TryReadSignedCliVersion(discovered.Path, sigState, targetBytes, currentSha);
     if (!string.IsNullOrWhiteSpace(cliVer)) {
      effectiveVer = cliVer;
      effectiveVerSource = "SignedCliVersion";
     }
    }
   }

   // Evaluate all rules for this target sharing one per-buffer mask+anchor memo (deduplicates repeated 300 MB passes).
   var maskMemo = new MaskScanMemo();
   var evaluations = catalog.ForTarget(targetId)
    .Select(r => PatchRuleEvaluator.Evaluate(r, targetBytes, effectiveVer, computePredictedBytes: false, maskMemo: maskMemo))
    .ToList();

   if (sigTask != null && !sigInspected) {
    (sigState, sigDetail, sigPublisher, sigHr) = sigTask.GetAwaiter().GetResult();
    sigInspected = true;
   }
   if (verifiedBackupTask != null) {
    hasBackup = verifiedBackupTask.GetAwaiter().GetResult();
    vaultBackupSha = hasBackup ? entry.OrigHash : null;
   }

   bool anySigMatched = evaluations.Any(e => e.SignatureMatched);

   var primaryReuse = new PrimaryCopyScanReuse(
    currentSha, targetBytes.LongLength, effectiveVer, effectiveVerSource, targetArch,
    evaluations, anySigMatched, sigState, sigDetail, sigPublisher, sigHr
   );
   var additionalCopies = inspectAdditionalCopies && !discovered.IsCustomPath
    ? InspectAdditionalCopies(targetId, discovered.AdditionalPaths, options, primaryReuse)
    : ImmutableArray<PatchCopyStatus>.Empty;

   var summaries = evaluations.Select(ev => new PatchRuleSummary(
    ev.Rule.Id,
    ev.Rule.DisplayNameFor(L.En),
    ev.Rule.DescriptionFor(L.En),
    ev.Compatible && !ev.IsPartial,
    ev.Note ?? "",
    ev.SiteDiagnostics
   )).ToImmutableArray();

   // Unresolved patcher UAC latch or interrupted Applying/Restoring/Failed phase demands recovery check first.
   if (pendingState == PatcherPendingLatch.LatchState.Unresolved || journalCorrupt ||
       (entry != null && (entry.Phase == "Applying" || entry.Phase == "Restoring" || entry.Phase == "Failed"))) {
    string canonTarget = Path.GetFullPath(discovered.Path);
    if (!journalCorrupt && entry != null && (entry.Phase == "Applying" || entry.Phase == "Restoring" || entry.Phase == "Failed")) {
     var recRule = string.IsNullOrWhiteSpace(entry.RuleId) ? null : catalog.Find(entry.RuleId);
     byte[] recOrig = null;
     if (hasBackup && recRule != null && recRule.Kind == PatchKind.BinaryFixedLength &&
         !string.Equals(currentSha, entry.OrigHash, StringComparison.OrdinalIgnoreCase) &&
         !string.Equals(currentSha, entry.PatchedHash, StringComparison.OrdinalIgnoreCase)) {
      try { recOrig = journal.ReadVerifiedBackup(entry.OrigHash); } catch { }
     }
     var elig = PatcherRestorePolicy.Evaluate(entry, canonTarget, currentSha, hasBackup, recOrig, targetBytes, recRule, effectiveVer);
     if (elig == PatchRestoreEligibility.StaleExternalChange) {
      string staleMsg = L.F("Файл изменился после прерванной операции (старое правило {0}, версия {1}). Оригинал прошлой сборки валиден в хранилище AGDNS (SHA-256 {2}); путь: {3}. Старый файл не подставляется в новую сборку.",
       entry.RuleId ?? "?", entry.Version ?? "?", entry.OrigHash, journal?.BackupPathFor(entry.OrigHash) ?? "");
      staleMsg = AppendCliDiagnosticNotes(staleMsg, targetId, discovered.Path, effectiveVer, sigState);
      if (pendingState == PatcherPendingLatch.LatchState.Unresolved) {
       staleMsg += " " + L.T("Предыдущая операция патчера также не подтверждена; требуется ручная проверка.");
      }
      return new PatchTargetStatus(
       targetId, desc.DisplayName, PatchState.StaleAfterUpdate, PatcherMessages.StateLabel(PatchState.StaleAfterUpdate),
       discovered.Path, effectiveVer, effectiveVerSource, currentSha, targetBytes.LongLength,
       writable, needsElevation, false, entry.RuleId,
       PatcherCodes.StaleAfterUpdate, staleMsg,
       PatcherMessages.ServerLimitationNote,
       summaries, sigState, sigDetail, discovered.AdditionalPaths,
       targetArch, anySigMatched, PatchExternalBackupState.None, null, null, discovered.IsCustomPath, true,
       vaultBackupSha, entry.Version, sigPublisher, additionalCopies
      );
     }
     bool partialAfterCrash = elig == PatchRestoreEligibility.RestorePatched || elig == PatchRestoreEligibility.RestoreProvenPartial;
     bool effectiveCanHaveBackup = elig == PatchRestoreEligibility.AlreadyOriginal || partialAfterCrash;
     string recoveryCode = pendingState == PatcherPendingLatch.LatchState.Unresolved
       ? PatcherCodes.PendingOperationUnresolved
       : (partialAfterCrash ? PatcherCodes.PartialPatchDetected : (entry.LastErrorCode ?? PatcherCodes.VaultCasMismatch));
     string recoveryMsg = partialAfterCrash
       ? L.T("Файл изменён частично после прерванной записи; восстановите частичный патч из проверенной резервной копии.")
       : L.T("Прошлая операция патчера не завершена; используйте восстановление.");
     return new PatchTargetStatus(
      targetId, desc.DisplayName, PatchState.RecoveryNeeded, PatcherMessages.StateLabel(PatchState.RecoveryNeeded),
      discovered.Path, effectiveVer, effectiveVerSource, currentSha, targetBytes.LongLength,
      writable, needsElevation, effectiveCanHaveBackup, entry.RuleId,
      recoveryCode, recoveryMsg,
      PatcherMessages.ServerLimitationNote,
      summaries, sigState, sigDetail, discovered.AdditionalPaths,
      targetArch, anySigMatched, PatchExternalBackupState.None, null, effectiveCanHaveBackup ? vaultBackupSha : null, discovered.IsCustomPath,
      SignaturePublisher: sigPublisher, AdditionalCopies: additionalCopies
     );
    }
    string fallbackRecCode = pendingState == PatcherPendingLatch.LatchState.Unresolved
      ? PatcherCodes.PendingOperationUnresolved
      : (entry?.LastErrorCode ?? PatcherCodes.VaultCasMismatch);
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.RecoveryNeeded, PatcherMessages.StateLabel(PatchState.RecoveryNeeded),
     discovered.Path, effectiveVer, effectiveVerSource, currentSha, targetBytes.LongLength,
     writable, needsElevation, hasBackup, entry?.RuleId,
     fallbackRecCode, L.T("Прошлая операция патчера не завершена; используйте восстановление."),
     PatcherMessages.ServerLimitationNote,
     summaries, sigState, sigDetail, discovered.AdditionalPaths,
     targetArch, anySigMatched, PatchExternalBackupState.None, null, vaultBackupSha, discovered.IsCustomPath,
     SignaturePublisher: sigPublisher, AdditionalCopies: additionalCopies
    );
   }

   // Any rule showing partial patch or superseded legacy AGDNS patch demands restore/recheck first.
   var (partial, isOwnLegacyPartial) = ResolvePartialOrSuperseded(evaluations, entry, currentSha, hasBackup);
   if (partial != null) {
    return new PatchTargetStatus(
     targetId, desc.DisplayName, isOwnLegacyPartial ? PatchState.RecoveryNeeded : PatchState.StaleAfterUpdate,
     PatcherMessages.StateLabel(isOwnLegacyPartial ? PatchState.RecoveryNeeded : PatchState.StaleAfterUpdate),
     discovered.Path, effectiveVer, effectiveVerSource, currentSha, targetBytes.LongLength,
     writable, needsElevation, hasBackup, entry?.RuleId ?? partial.Rule.Id,
     partial.ReasonCode,
     isOwnLegacyPartial
      ? L.T("Обнаружен прежний неполный патч AGDNS; нажмите «Восстановить оригинал», затем примените обновлённый патч.")
      : partial.Note,
     PatcherMessages.ServerLimitationNote,
     summaries, sigState, sigDetail, discovered.AdditionalPaths,
     targetArch, true, PatchExternalBackupState.None, null, vaultBackupSha, discovered.IsCustomPath,
     SignaturePublisher: sigPublisher, AdditionalCopies: additionalCopies
    );
   }

   bool updatedSinceLastPatch = false;
   string staleVaultBackupSha = null;
   string staleJournalVersion = null;
   // Journal-recorded Patched state check (detects auto-update drift!).
   if (entry != null && entry.Phase == "Patched") {
    bool versionDrift = PatcherRestorePolicy.IsVersionMismatch(entry, effectiveVer);
    bool matchesPatchedHash = string.Equals(currentSha, entry.PatchedHash, StringComparison.OrdinalIgnoreCase);
    if (!matchesPatchedHash || versionDrift) {
     if (!string.Equals(currentSha, entry.OrigHash, StringComparison.OrdinalIgnoreCase)) {
      staleVaultBackupSha = vaultBackupSha;
      staleJournalVersion = entry.Version;
      updatedSinceLastPatch = true;
      hasBackup = false;
      vaultBackupSha = null;
      bool versionOnlyDrift = matchesPatchedHash && versionDrift;
      bool externallyPatchedNewBuild = evaluations.Any(e => e.IsAlreadyPatched);
      bool cleanUpdatedBuild = evaluations.Any(e => e.Compatible && !e.IsAlreadyPatched && !e.IsPartial);
      if (versionOnlyDrift || (!externallyPatchedNewBuild && !cleanUpdatedBuild)) {
       string staleMsg = AppendCliDiagnosticNotes(
        L.F("Файл изменился после установки патча (старое правило {0}, версия {1}). Оригинал прошлой сборки валиден в хранилище AGDNS (SHA-256 {2}); путь: {3}. Старый файл не подставляется в новую сборку. Скопируйте оригинал вручную из vault при необходимости или нажмите «Пересканировать сборку» для нового плана.",
         entry.RuleId ?? "?", entry.Version ?? "?", entry.OrigHash, journal.BackupPathFor(entry.OrigHash)),
        targetId, discovered.Path, effectiveVer, sigState);
       return new PatchTargetStatus(
        targetId, desc.DisplayName, PatchState.StaleAfterUpdate, PatcherMessages.StateLabel(PatchState.StaleAfterUpdate),
        discovered.Path, effectiveVer, effectiveVerSource, currentSha, targetBytes.LongLength,
        writable, needsElevation, false, entry.RuleId,
        PatcherCodes.StaleAfterUpdate,
        staleMsg,
        PatcherMessages.ServerLimitationNote,
        summaries, sigState, sigDetail, discovered.AdditionalPaths,
        targetArch, anySigMatched, PatchExternalBackupState.None, null, null, discovered.IsCustomPath, true,
        staleVaultBackupSha, staleJournalVersion, sigPublisher, additionalCopies
       );
      }
     }
    } else {
     var (extStateP, extPathP, _) = InspectExternalBackup(targetId, discovered.Path, currentSha, PatchState.Patched, catalog);
     var effectiveSigState = sigState;
     var effectiveSigDetail = sigDetail;
     string effectivePublisher = !string.IsNullOrWhiteSpace(entry.OrigSigner) ? entry.OrigSigner : sigPublisher;
     bool origWasValid = string.IsNullOrWhiteSpace(entry.OrigSignatureState) ||
                         string.Equals(entry.OrigSignatureState, nameof(PatchSignatureState.Valid), StringComparison.OrdinalIgnoreCase);
     if (!desc.IsElectronJs && sigState == PatchSignatureState.InvalidOrTampered && sigHr == TrustEBadDigest && origWasValid) {
      effectiveSigState = PatchSignatureState.InvalidatedByPatch;
      effectiveSigDetail = !string.IsNullOrWhiteSpace(effectivePublisher)
       ? $"Invalidated by AGDNS patch (original: {effectivePublisher}, 0x80096010)"
       : "Invalidated by AGDNS patch (0x80096010)";
     }
     var recordedRule = string.IsNullOrWhiteSpace(entry.RuleId) ? null : catalog.Find(entry.RuleId);
     bool fallbackOnly = recordedRule != null && recordedRule.IsFallback;
     string patchedMsg = fallbackOnly
      ? (hasBackup
        ? L.T("Применён только запасной патч переименования поля; основные кодовые гейты не подтверждены. Оригинал доступен для отката.")
        : L.T("Применён только запасной патч переименования поля; основные кодовые гейты не подтверждены, резервная копия отсутствует."))
      : (hasBackup
        ? L.T("Подтверждённый патч применён и проверен по SHA-256.")
        : L.T("Патч применён, но резервная копия в хранилище AGDNS отсутствует — откат недоступен."));
     var appliedState = fallbackOnly ? PatchState.PartialPatched : PatchState.Patched;
     return new PatchTargetStatus(
      targetId, desc.DisplayName, appliedState, PatcherMessages.StateLabel(appliedState),
      discovered.Path, effectiveVer, effectiveVerSource, currentSha, targetBytes.LongLength,
      writable, needsElevation, hasBackup, entry.RuleId,
      fallbackOnly ? PatcherCodes.PartialPatchApplied : PatcherCodes.AlreadyPatched,
      patchedMsg,
      PatcherMessages.ServerLimitationNote,
      summaries, effectiveSigState, effectiveSigDetail, discovered.AdditionalPaths,
      targetArch, true, extStateP, extPathP, vaultBackupSha, discovered.IsCustomPath,
      SignaturePublisher: effectivePublisher, AdditionalCopies: additionalCopies
     );
    }
   }

   if (entry != null && entry.Phase == "Restored" &&
       !string.Equals(currentSha, entry.OrigHash, StringComparison.OrdinalIgnoreCase)) {
    staleVaultBackupSha = vaultBackupSha;
    staleJournalVersion = entry.Version;
    hasBackup = false;
    vaultBackupSha = null;
   }

   var alreadyPatchedRule = evaluations.FirstOrDefault(e => e.IsAlreadyPatched);
   if (alreadyPatchedRule != null) {
    var (extState, extPath, _) = InspectExternalBackup(targetId, discovered.Path, currentSha, PatchState.ExternalPatch, catalog);
    string extSigDetail = (!desc.IsElectronJs && sigState == PatchSignatureState.InvalidOrTampered && sigHr == TrustEBadDigest)
     ? (!string.IsNullOrWhiteSpace(sigPublisher)
      ? $"Digest mismatch (external patch, original: {sigPublisher}, 0x80096010)"
      : "Digest mismatch (external patch, 0x80096010)")
     : sigDetail;
    string extMsg = extState == PatchExternalBackupState.VerifiedOriginal
     ? L.T("Байты обхода региона уже присутствуют в файле (применены вне AGDNS). Найдена проверенная внешняя резервная копия — доступен откат.")
     : extState == PatchExternalBackupState.StaleOrMismatched
      ? L.T("Байты обхода региона уже присутствуют в файле (применены вне AGDNS). Внешняя резервная копия рядом с файлом устарела или не совпадает — откат недоступен.")
      : L.T("Байты обхода региона уже присутствуют в файле (применены вне AGDNS). Оригинальная резервная копия отсутствует — откат недоступен.");
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.ExternalPatch, PatcherMessages.StateLabel(PatchState.ExternalPatch),
     discovered.Path, effectiveVer, effectiveVerSource, currentSha, targetBytes.LongLength,
     writable, needsElevation, false, alreadyPatchedRule.Rule.Id,
     PatcherCodes.ExternalPatchDetected,
     extMsg,
     PatcherMessages.ServerLimitationNote,
     summaries, sigState, extSigDetail, discovered.AdditionalPaths,
     targetArch, true, extState, extPath, null, discovered.IsCustomPath, updatedSinceLastPatch,
     staleVaultBackupSha, staleJournalVersion, sigPublisher, additionalCopies
    );
   }

   var applicableRule = evaluations.FirstOrDefault(e => e.Compatible && !e.IsAlreadyPatched);
   if (applicableRule != null) {
    var (extStateU, extPathU, _) = InspectExternalBackup(targetId, discovered.Path, currentSha, PatchState.Unpatched, catalog);
    string unpatchedMsg = updatedSinceLastPatch
     ? L.T("Приложение обновилось с момента прошлого патча; найдено совместимое правило для новой версии.")
     : L.T("Найдено совместимое правило; перед применением проверьте анализ (Dry-Run).");
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.Unpatched, PatcherMessages.StateLabel(PatchState.Unpatched),
     discovered.Path, effectiveVer, effectiveVerSource, currentSha, targetBytes.LongLength,
     writable, needsElevation, hasBackup, null,
     PatcherCodes.DryRunReady,
     unpatchedMsg,
     PatcherMessages.ServerLimitationNote,
     summaries, sigState, sigDetail, discovered.AdditionalPaths,
     targetArch, true, extStateU, extPathU, vaultBackupSha, discovered.IsCustomPath, updatedSinceLastPatch,
     staleVaultBackupSha, staleJournalVersion, sigPublisher, additionalCopies
    );
   }

   // Fail closed honestly if no verified clean-room rule matches this build.
   var firstNonVersion = evaluations.FirstOrDefault(e => e.ReasonCode != PatcherCodes.VersionMismatch && e.ReasonCode != PatcherCodes.UnknownVersion);
   bool missingVersionOnly = string.IsNullOrWhiteSpace(effectiveVer) && firstNonVersion == null && evaluations.Count > 0;
   string reasonCode = missingVersionOnly
    ? (anySigMatched ? PatcherCodes.UnknownVersion : PatcherCodes.NoVerifiedRuleForBuild)
    : (firstNonVersion?.ReasonCode ?? evaluations.FirstOrDefault()?.ReasonCode ?? PatcherCodes.NoVerifiedRuleForBuild);
   string reasonMsg = missingVersionOnly
    ? (anySigMatched ? (evaluations.FirstOrDefault()?.Note ?? PatcherMessages.NoVerifiedRuleMessage) : PatcherMessages.NoVerifiedRuleMessage)
    : (firstNonVersion?.Note ?? evaluations.FirstOrDefault()?.Note ?? PatcherMessages.NoVerifiedRuleMessage);
   if (missingVersionOnly) {
    reasonMsg = AppendCliDiagnosticNotes(reasonMsg, targetId, discovered.Path, effectiveVer, sigState);
   }
   var (extStateInc, extPathInc, _) = InspectExternalBackup(targetId, discovered.Path, currentSha, PatchState.IncompatibleVersion, catalog);
   return new PatchTargetStatus(
    targetId, desc.DisplayName, PatchState.IncompatibleVersion, PatcherMessages.StateLabel(PatchState.IncompatibleVersion),
    discovered.Path, effectiveVer, effectiveVerSource, currentSha, targetBytes.LongLength,
    writable, needsElevation, hasBackup, null,
    reasonCode,
    reasonMsg,
    PatcherMessages.ServerLimitationNote,
    summaries, sigState, sigDetail, discovered.AdditionalPaths,
    targetArch, anySigMatched, extStateInc, extPathInc, vaultBackupSha, discovered.IsCustomPath,
    SignaturePublisher: sigPublisher, AdditionalCopies: additionalCopies
   );
  }

  internal static (PatchExternalBackupState State, string Path, byte[] VerifiedBytes) InspectExternalBackup(
   PatchTargetId targetId,
   string targetPath,
   string currentSha,
   PatchState currentState,
   PatchRuleCatalog catalog
  ) {
   if (string.IsNullOrWhiteSpace(targetPath)) return (PatchExternalBackupState.None, null, null);
   string[] suffixes = PatchTargetCatalog.Get(targetId).IsElectronJs
    ? new[] { ".bak", ".ag_backup", ".agybak" }
    : new[] { ".agybak", ".bak" };

   PatchExternalBackupState bestState = PatchExternalBackupState.None;
   string bestPath = null;
   int bestRank = 0;

   void ConsiderFallback(PatchExternalBackupState st, string path, int rank) {
    if (rank > bestRank) {
     bestRank = rank;
     bestState = st;
     bestPath = path;
    }
   }

   foreach (string suffix in suffixes) {
    string cand = targetPath + suffix;
    if (!PathSegmentExistsOrReparse(cand, out bool hadReparse, out _)) {
     if (hadReparse) ConsiderFallback(PatchExternalBackupState.ReparseRejected, cand, 4);
     continue;
    }
    try {
     byte[] bakBytes = PatcherNativeIo.ReadAllBytesSafe(cand, out string bakSha);
     if (bakBytes.Length == 0) {
      ConsiderFallback(PatchExternalBackupState.StaleOrMismatched, cand, 2);
      continue;
     }
     bool needPredicted = currentState == PatchState.ExternalPatch || currentState == PatchState.Patched;
     var maskMemo = new MaskScanMemo();
     var evals = catalog.ForTarget(targetId).Select(r => PatchRuleEvaluator.EvaluateBytesOnly(r, bakBytes, computePredictedBytes: needPredicted && r.Kind == PatchKind.TextReplace, maskMemo: maskMemo)).ToList();
     if (needPredicted) {
      if (evals.Any(ev => {
       if (!ev.Compatible || ev.IsAlreadyPatched) return false;
       string predSha = ev.PredictedBytes != null
        ? PatcherNativeIo.Sha256Hex(ev.PredictedBytes)
        : PatchExecutor.ComputePatchedSha256(bakBytes, ev.Edits);
       return string.Equals(predSha, currentSha, StringComparison.OrdinalIgnoreCase);
      })) {
       return (PatchExternalBackupState.VerifiedOriginal, cand, bakBytes);
      }
      if (evals.Any(ev => ev.IsAlreadyPatched)) {
       ConsiderFallback(PatchExternalBackupState.AlreadyPatched, cand, 3);
       continue;
      }
      ConsiderFallback(PatchExternalBackupState.StaleOrMismatched, cand, 2);
      continue;
     }
     if (string.Equals(bakSha, currentSha, StringComparison.OrdinalIgnoreCase)) {
      return (PatchExternalBackupState.VerifiedOriginal, cand, null);
     }
     if (evals.Any(ev => ev.IsAlreadyPatched)) {
      ConsiderFallback(PatchExternalBackupState.AlreadyPatched, cand, 3);
      continue;
     }
     ConsiderFallback(PatchExternalBackupState.StaleOrMismatched, cand, 2);
    } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
     ConsiderFallback(PatchExternalBackupState.ReparseRejected, cand, 4);
    } catch {
     ConsiderFallback(PatchExternalBackupState.Unreadable, cand, 1);
    }
   }
   return (bestState, bestPath, null);
  }

  public static bool ResolveUserTargetPath(PatchTargetId targetId, string rawInput, out string resolvedPath, out string error) =>
   ResolveUserTargetPath(targetId, rawInput, allowedRoot: null, out resolvedPath, out error);

  internal static bool ResolveUserTargetPath(PatchTargetId targetId, string rawInput, string allowedRoot, out string resolvedPath, out string error) {
   resolvedPath = null;
   error = null;
   string cleaned = (rawInput ?? "").Trim().Trim('"', '\'');
   if (string.IsNullOrWhiteSpace(cleaned) || !Path.IsPathFullyQualified(cleaned)) {
    error = L.T("Укажите полный путь к файлу или папке приложения.");
    return false;
   }
   if (cleaned.StartsWith(@"\\", StringComparison.Ordinal)) {
    error = L.T("Сетевые (UNC) и служебные пути не поддерживаются.");
    return false;
   }
   string canonAllowedRoot = null;
   if (!string.IsNullOrWhiteSpace(allowedRoot)) {
    if (PatcherIsolation.IsUncOrRelative(allowedRoot)) {
     error = L.T("Сетевые (UNC) и служебные пути не поддерживаются.");
     return false;
    }
    try {
     canonAllowedRoot = Path.GetFullPath(allowedRoot.Trim().Trim('"', '\''));
    } catch (Exception ex) {
     error = ex.Message;
     return false;
    }
    if (!Directory.Exists(canonAllowedRoot)) {
     error = L.F("Выбранный путь не найден: {0}", canonAllowedRoot);
     return false;
    }
    try {
     PatcherNativeIo.VerifyNoReparseInPath(canonAllowedRoot, allowMissingTail: false);
    } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
     error = L.F("Отклонён небезопасный путь (reparse point): {0}", canonAllowedRoot);
     return false;
    } catch (Exception ex) {
     error = ex.Message;
     return false;
    }
   }
   string full;
   try {
    full = Path.GetFullPath(cleaned);
   } catch (Exception ex) {
    error = ex.Message;
    return false;
   }
   if (canonAllowedRoot != null && !PatcherIsolation.IsPathWithin(canonAllowedRoot, full)) {
    error = L.F("Выбранный путь выходит за пределы разрешённого корня: {0}", canonAllowedRoot);
    return false;
   }

   try {
    PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: false);
   } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
    error = L.F("Отклонён небезопасный путь (reparse point): {0}", full);
    return false;
   } catch (FileNotFoundException) {
    error = L.F("Выбранный путь не найден: {0}", full);
    return false;
   } catch (Exception ex) {
    error = ex.Message;
    return false;
   }

   if (File.Exists(full)) {
    if (IsAllowedFilename(targetId, full)) {
     resolvedPath = full;
     return true;
    }
    // Convenience: if the user selected a known launcher/wrapper (Antigravity.exe, Antigravity IDE.exe,
    // Update.exe, agy.cmd/.bat/.ps1), resolve the real target binary/script inside its installation directory.
    string leaf = Path.GetFileName(full);
    bool isLauncher =
     string.Equals(leaf, "Antigravity.exe", StringComparison.OrdinalIgnoreCase) ||
     string.Equals(leaf, "Antigravity IDE.exe", StringComparison.OrdinalIgnoreCase) ||
     string.Equals(leaf, "Update.exe", StringComparison.OrdinalIgnoreCase) ||
     (targetId == PatchTargetId.CliAgy && (
      string.Equals(leaf, "agy.cmd", StringComparison.OrdinalIgnoreCase) ||
      string.Equals(leaf, "agy.bat", StringComparison.OrdinalIgnoreCase) ||
      string.Equals(leaf, "agy.ps1", StringComparison.OrdinalIgnoreCase)));
    if (isLauncher) {
     string parentDir = Path.GetDirectoryName(full);
     if (!string.IsNullOrEmpty(parentDir) &&
         (canonAllowedRoot == null || PatcherIsolation.IsPathWithin(canonAllowedRoot, parentDir))) {
      if (TryResolveFromInstallDirectory(targetId, parentDir, canonAllowedRoot, out resolvedPath, out error)) {
       if (ValidateResolvedCandidate(canonAllowedRoot, ref resolvedPath, out error)) return true;
       return false;
      }
      if (!string.IsNullOrEmpty(error)) return false;
      // If launcher/wrapper lives inside a "bin" folder, also inspect its parent installation root when still inside allowedRoot.
      string grandParent = Path.GetDirectoryName(parentDir);
      if (!string.IsNullOrEmpty(grandParent) &&
          string.Equals(Path.GetFileName(parentDir), "bin", StringComparison.OrdinalIgnoreCase) &&
          (canonAllowedRoot == null || PatcherIsolation.IsPathWithin(canonAllowedRoot, grandParent))) {
       if (TryResolveFromInstallDirectory(targetId, grandParent, canonAllowedRoot, out resolvedPath, out error)) {
        if (ValidateResolvedCandidate(canonAllowedRoot, ref resolvedPath, out error)) return true;
        return false;
       }
       if (!string.IsNullOrEmpty(error)) return false;
      }
     }
     string expectedLauncher = Path.GetFileName(PatchTargetCatalog.Get(targetId).RelativeBinaryHint);
     error = L.F("Рядом с {0} не найден целевой файл {1} для «{2}».", leaf, expectedLauncher, PatchTargetCatalog.Get(targetId).DisplayName);
     return false;
    }
    string expected = Path.GetFileName(PatchTargetCatalog.Get(targetId).RelativeBinaryHint);
    string displayName = PatchTargetCatalog.Get(targetId).DisplayName;
    bool belongsToAnotherTarget =
     (targetId != PatchTargetId.Antigravity && IsAllowedFilename(PatchTargetId.Antigravity, full)) ||
     (targetId != PatchTargetId.AntigravityIde && IsAllowedFilename(PatchTargetId.AntigravityIde, full)) ||
     (targetId != PatchTargetId.CliAgy && IsAllowedFilename(PatchTargetId.CliAgy, full));
    error = belongsToAnotherTarget
     ? L.F("Выбран файл {0}, но для цели «{1}» требуется {2} или папка установки.", leaf, displayName, expected)
     : L.F("Ожидается файл {0} или папка установки «{1}».", expected, displayName);
    return false;
   }

   if (Directory.Exists(full)) {
    if (TryResolveFromInstallDirectory(targetId, full, canonAllowedRoot, out resolvedPath, out error)) {
     if (ValidateResolvedCandidate(canonAllowedRoot, ref resolvedPath, out error)) return true;
     return false;
    }
    if (!string.IsNullOrEmpty(error)) return false;
    string expected = Path.GetFileName(PatchTargetCatalog.Get(targetId).RelativeBinaryHint);
    error = L.F("В выбранной папке не найден файл {0}.", expected);
    return false;
   }

   error = L.F("Выбранный путь не найден: {0}", full);
   return false;
  }

  static bool ValidateResolvedCandidate(string canonAllowedRoot, ref string resolvedPath, out string error) {
   error = null;
   string canon;
   try {
    canon = Path.GetFullPath(resolvedPath);
   } catch (Exception ex) {
    resolvedPath = null;
    error = ex.Message;
    return false;
   }
   if (canonAllowedRoot != null && !PatcherIsolation.IsPathWithin(canonAllowedRoot, canon)) {
    resolvedPath = null;
    error = L.F("Выбранный путь выходит за пределы разрешённого корня: {0}", canonAllowedRoot);
    return false;
   }
   try {
    PatcherNativeIo.VerifyNoReparseInPath(canon, allowMissingTail: false);
   } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
    resolvedPath = null;
    error = L.F("Отклонён небезопасный путь (reparse point): {0}", canon);
    return false;
   } catch (Exception ex) {
    resolvedPath = null;
    error = ex.Message;
    return false;
   }
   resolvedPath = canon;
   return true;
  }

  static string[] TargetRelativePaths(PatchTargetId targetId) => targetId switch {
   PatchTargetId.Antigravity => new[] {
    @"resources\bin\language_server.exe",
    @"resources\bin\language_server_windows_x64.exe",
    @"resources\app\extensions\antigravity\bin\language_server_windows_x64.exe",
    @"resources\app.asar.unpacked\extensions\antigravity\bin\language_server_windows_x64.exe",
    @"resources\app.asar.unpacked\bin\language_server.exe",
    @"resources\app.asar.unpacked\bin\language_server_windows_x64.exe",
    "language_server.exe",
    "language_server_windows_x64.exe"
   },
   PatchTargetId.AntigravityIde => new[] {
    @"resources\app\out\main.js",
    @"resources\app\main.js",
    @"resources\app.asar.unpacked\out\main.js",
    @"out\main.js",
    "main.js"
   },
   PatchTargetId.CliAgy => new[] {
    "agy.exe",
    @"bin\agy.exe",
    @"resources\bin\agy.exe",
    @".gemini\bin\agy.exe",
    @".antigravity\bin\agy.exe",
    @"agy\bin\agy.exe",
    @"agy\agy.exe"
   },
   _ => Array.Empty<string>()
  };

  static bool TryResolveGlobbedLanguageServer(string baseDir, string rootDir, string boundaryRoot, out string resolvedPath, out string error) {
   resolvedPath = null;
   error = null;
   foreach (string sub in StandardLanguageServerRelDirs) {
    string dir = string.IsNullOrEmpty(sub) ? baseDir : Path.Combine(baseDir, sub);
    if (!IsSubPath(rootDir, dir) || (boundaryRoot != null && !IsSubPath(boundaryRoot, dir))) continue;
    try {
     PatcherNativeIo.VerifyNoReparseInPath(dir, allowMissingTail: false);
    } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
     error = L.F("Отклонён небезопасный путь (reparse point): {0}", dir);
     return false;
    } catch {
     continue;
    }
    if (!Directory.Exists(dir)) continue;
    try {
     foreach (string file in Directory.GetFiles(dir, "language_server*.exe").OrderBy(f => f, StringComparer.OrdinalIgnoreCase)) {
      if (!IsAllowedFilename(PatchTargetId.Antigravity, file)) continue;
      string cand = Path.GetFullPath(file);
      if (!IsSubPath(rootDir, cand) || (boundaryRoot != null && !IsSubPath(boundaryRoot, cand))) continue;
      if (PathSegmentExistsOrReparse(cand, out bool hadReparse, out _)) {
       if (!ValidateResolvedCandidate(boundaryRoot ?? rootDir, ref cand, out error)) return false;
       resolvedPath = cand;
       return true;
      }
      if (hadReparse) {
       error = L.F("Отклонён небезопасный путь (reparse point): {0}", cand);
       return false;
      }
     }
    } catch { }
   }
   return false;
  }

  static bool TryResolveFromInstallDirectory(PatchTargetId targetId, string rootDir, string boundaryRoot, out string resolvedPath, out string error) {
   resolvedPath = null;
   error = null;
   if (boundaryRoot != null && !IsSubPath(boundaryRoot, rootDir)) return false;
   string[] rels = TargetRelativePaths(targetId);
   foreach (string rel in rels) {
    string cand = Path.GetFullPath(Path.Combine(rootDir, rel));
    if (!IsSubPath(rootDir, cand) || (boundaryRoot != null && !IsSubPath(boundaryRoot, cand))) continue;
    if (PathSegmentExistsOrReparse(cand, out bool hadReparse, out _)) {
     if (!ValidateResolvedCandidate(boundaryRoot ?? rootDir, ref cand, out error)) return false;
     resolvedPath = cand;
     return true;
    }
    if (hadReparse) {
     error = L.F("Отклонён небезопасный путь (reparse point): {0}", cand);
     return false;
    }
   }
   if (targetId == PatchTargetId.Antigravity) {
    if (TryResolveGlobbedLanguageServer(rootDir, rootDir, boundaryRoot, out resolvedPath, out error)) return true;
    if (!string.IsNullOrEmpty(error)) return false;
   }
   // Support Squirrel/Electron versioned app-* folders directly under the selected installation directory.
   try {
    foreach (string appDir in OrderVersionDirsDesc(Directory.GetDirectories(rootDir, "app-*"))) {
     if (!IsSubPath(rootDir, appDir) || (boundaryRoot != null && !IsSubPath(boundaryRoot, appDir))) continue;
     try {
      PatcherNativeIo.VerifyNoReparseInPath(appDir, allowMissingTail: false);
     } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
      error = L.F("Отклонён небезопасный путь (reparse point): {0}", appDir);
      return false;
     } catch {
      continue;
     }
     foreach (string rel in rels) {
      string cand = Path.GetFullPath(Path.Combine(appDir, rel));
      if (!IsSubPath(rootDir, cand) || (boundaryRoot != null && !IsSubPath(boundaryRoot, cand))) continue;
      if (PathSegmentExistsOrReparse(cand, out bool hadReparse, out _)) {
       if (!ValidateResolvedCandidate(boundaryRoot ?? rootDir, ref cand, out error)) return false;
       resolvedPath = cand;
       return true;
      }
      if (hadReparse) {
       error = L.F("Отклонён небезопасный путь (reparse point): {0}", cand);
       return false;
      }
     }
     if (targetId == PatchTargetId.Antigravity) {
      if (TryResolveGlobbedLanguageServer(appDir, rootDir, boundaryRoot, out resolvedPath, out error)) return true;
      if (!string.IsNullOrEmpty(error)) return false;
     }
    }
   } catch { }
   return false;
  }

  static string GetOverrideBoundary(in ResolvedPatcherPaths iso, string rawOverride) {
   if (iso.IsFixtureMode) return iso.FixtureRoot;
   if (!iso.IsIsolatedMode || string.IsNullOrWhiteSpace(rawOverride)) return null;
   try {
    string full = Path.GetFullPath(rawOverride.Trim().Trim('"', '\''));
    return Directory.Exists(full) ? full : Path.GetDirectoryName(full);
   } catch {
    return null;
   }
  }

  internal static DiscoveredTarget DiscoverTarget(PatchTargetId targetId, PatchScanOptions options, bool skipLargeGoScan = false) {
   var candidates = new List<(string FilePath, string AllowRoot, string RegistryVersion)>();
   ResolvedPatcherPaths iso;
   string rawOverride = options.GetTargetPathOverride(targetId);
   try {
    iso = PatcherIsolation.Resolve(
     options.FixtureRoot, options.VaultRoot, options.PendingRoot, options.ReceiptRoot,
     options.IncludeHostPaths, allowElevation: false, targetPathForVault: null,
     options.CallerUserProfileOverride, allowMissingVaultForReadOnly: true);
    if (!string.IsNullOrWhiteSpace(rawOverride)) {
     PatcherIsolation.ValidateTargetOverride(iso, rawOverride);
    }
    string rawViewed = options.GetViewedCopyOverride(targetId);
    if (!string.IsNullOrWhiteSpace(rawViewed)) {
     PatcherIsolation.ValidateTargetOverride(iso, rawViewed);
    }
   } catch (PatcherException ex) {
    bool isReparse = ex.Code == PatcherCodes.SymlinkOrReparseRejected;
    bool hasOverride = !string.IsNullOrWhiteSpace(rawOverride);
    return new DiscoveredTarget(
     targetId,
     null,
     null,
     null,
     isReparse ? (hasOverride ? rawOverride : ex.Message) : (hasOverride ? null : ex.Message),
     IsCustomPath: hasOverride,
     MissingCustomPath: hasOverride ? rawOverride : null
    ){Origin = !string.IsNullOrWhiteSpace(options.FixtureRoot) ? "fixture" : "manual"};
   }

   if (iso.IsFixtureMode) {
    string fixRoot = iso.FixtureRoot;
    try {
     if (Directory.Exists(fixRoot)) {
      PatcherNativeIo.VerifyNoReparseInPath(fixRoot, allowMissingTail: false);
     }
    } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
     return new DiscoveredTarget(targetId, null, null, null, fixRoot){Origin="fixture"};
    }

    foreach (string rel in FixtureRelativeCandidates(targetId)) {
     string full = Path.GetFullPath(Path.Combine(fixRoot, rel));
     if (IsSubPath(fixRoot, full)) {
      candidates.Add((full, fixRoot, null));
     }
    }
    if (targetId == PatchTargetId.Antigravity && Directory.Exists(fixRoot)) {
     foreach (string baseSub in new[] { Path.Combine(fixRoot, "Antigravity"), Path.Combine(fixRoot, "Programs", "Antigravity"), fixRoot }) {
      AddGlobbedLanguageServerCandidates(baseSub, fixRoot, null, candidates);
     }
    }
   }

   if (iso.IncludeHostPaths) {
    AddHostCandidates(targetId, candidates, iso.CallerUserProfileOverride);
   }

   // Deduplicate candidates by canonical path while preserving non-empty RegistryVersion from later uninstall-key entries.
   var dedupOrder = new List<string>();
   var dedupMap = new Dictionary<string, (string FilePath, string AllowRoot, string RegistryVersion)>(StringComparer.OrdinalIgnoreCase);
   foreach (var cand in candidates) {
    string full;
    try { full = Path.GetFullPath(cand.FilePath); } catch { continue; }
    if (iso.IsFixtureMode && !IsSubPath(iso.FixtureRoot, full)) continue;
    if (!IsAllowedFilename(targetId, full)) continue;
    if (dedupMap.TryGetValue(full, out var prev)) {
     if (string.IsNullOrWhiteSpace(prev.RegistryVersion) && !string.IsNullOrWhiteSpace(cand.RegistryVersion)) {
      dedupMap[full] = (prev.FilePath, prev.AllowRoot, cand.RegistryVersion);
     }
    } else {
     dedupOrder.Add(full);
     dedupMap[full] = (full, cand.AllowRoot, cand.RegistryVersion);
    }
   }

   var found = new List<(string FilePath, string Version, string VersionSource)>();
   string reparseHit = null;

   foreach (string full in dedupOrder) {
    var cand = dedupMap[full];
    try {
     // Check reparse status on path segments even if leaf appears dangling or missing.
     if (!PathSegmentExistsOrReparse(full, out bool hadReparse, out string reparseSeg)) {
      if (hadReparse) reparseHit ??= reparseSeg;
      continue;
     }
     string safeFull = PatcherIsolation.ValidateResolvedTarget(iso, full, allowMissingTail: false);
     if (!File.Exists(safeFull)) continue;

     string safeAllowRoot = iso.IsFixtureMode ? iso.FixtureRoot : cand.AllowRoot;
     var (ver, verSource) = DetectVersion(targetId, safeFull, safeAllowRoot, cand.RegistryVersion, skipLargeGoScan);
     found.Add((safeFull, ver, verSource));
    } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
     reparseHit ??= full;
    } catch {
     // Ignore unreadable or transient probe candidates and continue checking allowlist.
    }
   }

   if (found.Count > 0) {
    PatchJournalDocument journalDoc = null;
    if (!string.IsNullOrWhiteSpace(iso.VaultRoot)) {
     try { journalDoc = new PatchJournal(iso.VaultRoot).ReadReadOnly(); } catch { }
    }
    PatchJournalDocument userJournalDoc = null;
    if (!iso.IsIsolatedMode && string.IsNullOrWhiteSpace(options.VaultRoot) && Directory.Exists(PatchJournal.UserVaultRoot)) {
     try { userJournalDoc = new PatchJournal(PatchJournal.UserVaultRoot, enforceProtectedAcl: false).ReadReadOnly(); } catch { }
    }
    string customOverride = options.GetTargetPathOverride(targetId);
    if (!string.IsNullOrWhiteSpace(customOverride)) {
     return ResolveCustomOverrideTarget(targetId, customOverride, iso, found, skipLargeGoScan);
    }

    string viewedOverride = options.GetViewedCopyOverride(targetId);
    if (!string.IsNullOrWhiteSpace(viewedOverride)) {
     try {
      string viewedCanon = PatcherIsolation.ValidateResolvedTarget(iso, viewedOverride, allowMissingTail: false);
      var viewedMatched = found.FirstOrDefault(f => string.Equals(f.FilePath, viewedCanon, StringComparison.OrdinalIgnoreCase));
      if (viewedMatched.FilePath != null) {
       var viewedExtras = found.Where(f => !string.Equals(f.FilePath, viewedMatched.FilePath, StringComparison.OrdinalIgnoreCase)).Select(f => f.FilePath).ToImmutableArray();
       return new DiscoveredTarget(targetId, viewedMatched.FilePath, viewedMatched.Version, viewedMatched.VersionSource, null, viewedExtras, IsCustomPath: false);
      }
     } catch { }
    }

    var orderedFound = found
     .OrderByDescending(f => !string.IsNullOrWhiteSpace(f.Version))
     .ThenByDescending(f => PatchRuleCatalog.TryParseNormalizedVersion(f.Version, out var parsed) ? parsed : new Version(0, 0, 0, 0))
     .ThenByDescending(f => targetId == PatchTargetId.CliAgy && f.FilePath.IndexOf(@"\.gemini\", StringComparison.OrdinalIgnoreCase) >= 0)
     .ThenByDescending(f => { try { return File.GetLastWriteTimeUtc(f.FilePath); } catch { return DateTime.MinValue; } })
     .ToList();

    var primary = orderedFound.FirstOrDefault(f =>
     (journalDoc != null && journalDoc.Entries.Any(e => !string.Equals(e.Phase, "Restored", StringComparison.OrdinalIgnoreCase) && string.Equals(e.TargetPath, f.FilePath, StringComparison.OrdinalIgnoreCase))) ||
     (userJournalDoc != null && userJournalDoc.Entries.Any(e => !string.Equals(e.Phase, "Restored", StringComparison.OrdinalIgnoreCase) && string.Equals(e.TargetPath, f.FilePath, StringComparison.OrdinalIgnoreCase))));
    if (primary.FilePath == null) {
     primary = orderedFound[0];
    }
    var extras = orderedFound.Where(f => !string.Equals(f.FilePath, primary.FilePath, StringComparison.OrdinalIgnoreCase)).Select(f => f.FilePath).ToImmutableArray();
    return new DiscoveredTarget(targetId, primary.FilePath, primary.Version, primary.VersionSource, null, extras){Origin=!string.IsNullOrWhiteSpace(options.FixtureRoot)?"fixture":"discovery"};
   }

   string customOnly = options.GetTargetPathOverride(targetId);
   if (!string.IsNullOrWhiteSpace(customOnly)) {
    return ResolveCustomOverrideTarget(targetId, customOnly, iso, found, skipLargeGoScan);
   }

   return new DiscoveredTarget(targetId, null, null, null, reparseHit){Origin=!string.IsNullOrWhiteSpace(options.FixtureRoot)?"fixture":"discovery"};
  }

  static DiscoveredTarget ResolveCustomOverrideTarget(
   PatchTargetId targetId,
   string customOverride,
   ResolvedPatcherPaths iso,
   List<(string FilePath, string Version, string VersionSource)> found,
   bool skipLargeGoScan) {
   var allFoundPaths = found.Count > 0
    ? found.Select(f => f.FilePath).ToImmutableArray()
    : ImmutableArray<string>.Empty;
   string overrideBoundary = GetOverrideBoundary(iso, customOverride);
   if (ResolveUserTargetPath(targetId, customOverride, overrideBoundary, out string customResolved, out _)) {
    string customCanon;
    try {
     customCanon = PatcherIsolation.ValidateResolvedTarget(iso, customResolved, allowMissingTail: false);
     if (overrideBoundary != null && !PatcherIsolation.IsPathWithin(overrideBoundary, customCanon)) {
      throw new PatcherException(PatcherCodes.InvalidRule, "Resolved target escaped allowed override boundary.");
     }
    } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
     return new DiscoveredTarget(targetId, null, null, null, customOverride, allFoundPaths, IsCustomPath: true){Origin="manual"};
    } catch {
     return new DiscoveredTarget(targetId, null, null, null, null, allFoundPaths, IsCustomPath: true, MissingCustomPath: customOverride){Origin="manual"};
    }
    var matched = found.FirstOrDefault(f => string.Equals(f.FilePath, customCanon, StringComparison.OrdinalIgnoreCase));
    if (matched.FilePath == null) {
     string versionAllowRoot = iso.IsFixtureMode ? iso.FixtureRoot : null;
     var (cVer, cVerSrc) = DetectVersion(targetId, customCanon, versionAllowRoot, null, skipLargeGoScan);
     matched = (customCanon, cVer, cVerSrc);
    }
    var customExtras = found.Count > 0
     ? found.Where(f => !string.Equals(f.FilePath, matched.FilePath, StringComparison.OrdinalIgnoreCase)).Select(f => f.FilePath).ToImmutableArray()
     : ImmutableArray<string>.Empty;
    return new DiscoveredTarget(targetId, matched.FilePath, matched.Version, matched.VersionSource, null, customExtras, IsCustomPath: true){Origin="manual"};
   }
   try {
    string cleanCust = customOverride.Trim().Trim('"', '\'');
    if (Path.IsPathFullyQualified(cleanCust) && !cleanCust.StartsWith(@"\\", StringComparison.Ordinal)) {
     string fullCust = Path.GetFullPath(cleanCust);
     if (overrideBoundary == null || PatcherIsolation.IsPathWithin(overrideBoundary, fullCust)) {
      PatcherNativeIo.VerifyNoReparseInPath(fullCust, allowMissingTail: true);
     }
    }
   } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
    return new DiscoveredTarget(targetId, null, null, null, customOverride, allFoundPaths, IsCustomPath: true){Origin="manual"};
   } catch { }
   return new DiscoveredTarget(targetId, null, null, null, null, allFoundPaths, IsCustomPath: true, MissingCustomPath: customOverride){Origin="manual"};
  }

  static bool PathSegmentExistsOrReparse(string fullPath, out bool hasReparse, out string reparseSegment) {
   hasReparse = false;
   reparseSegment = null;
   string root = Path.GetPathRoot(fullPath);
   if (string.IsNullOrEmpty(root)) return false;

   // Walk segments below root to detect dangling symlinks/junctions before File.Exists.
   string rel = fullPath.Substring(root.Length);
   string cur = root.TrimEnd('\\');
   foreach (string part in rel.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries)) {
    cur = cur + "\\" + part;
    try {
     var attrs = File.GetAttributes(cur);
     if ((attrs & FileAttributes.ReparsePoint) != 0) {
      hasReparse = true;
      reparseSegment = cur;
      return false;
     }
    } catch (FileNotFoundException) {
     return false;
    } catch (DirectoryNotFoundException) {
     return false;
    } catch {
     return false;
    }
   }
   return File.Exists(fullPath);
  }

  static string[] FixtureRelativeCandidates(PatchTargetId targetId) => targetId switch {
   PatchTargetId.Antigravity => new[] {
    @"Antigravity\resources\bin\language_server.exe",
    @"Programs\Antigravity\resources\bin\language_server.exe",
    @"Antigravity\language_server.exe",
    @"resources\bin\language_server.exe"
   },
   PatchTargetId.AntigravityIde => new[] {
    @"Antigravity IDE\resources\app\out\main.js",
    @"Programs\Antigravity IDE\resources\app\out\main.js",
    @"resources\app\out\main.js"
   },
   PatchTargetId.CliAgy => new[] {
    @"agy\agy.exe",
    @"agy\bin\agy.exe",
    @".gemini\bin\agy.exe",
    @"Antigravity\agy.exe",
    @"bin\agy.exe"
   },
   _ => Array.Empty<string>()
  };

  // Shared H40 relative install layout definitions reused by BetaTargetInspector and PatchScanner.
  internal static readonly ImmutableArray<string> StandardInstallArtifactRelPaths = ImmutableArray.Create(
   @"resources\bin\language_server.exe",
   @"resources\bin\language_server_windows_x64.exe",
   @"resources\app\extensions\antigravity\bin\language_server_windows_x64.exe",
   @"resources\app.asar.unpacked\extensions\antigravity\bin\language_server_windows_x64.exe",
   @"resources\app.asar.unpacked\bin\language_server.exe",
   @"resources\app.asar.unpacked\bin\language_server_windows_x64.exe",
   @"resources\app\out\main.js",
   @"resources\app\main.js",
   @"resources\app.asar.unpacked\out\main.js",
   @"out\main.js",
   @"resources\bin\agy.exe",
   @"agy\bin\agy.exe",
   @"agy\agy.exe",
   @"bin\agy.exe",
   "agy.exe",
   @".gemini\bin\agy.exe",
   @".antigravity\bin\agy.exe",
   @".local\bin\agy.exe"
  );

  internal static readonly ImmutableArray<string> StandardLanguageServerRelDirs = ImmutableArray.Create(
   @"resources\bin",
   @"resources\app\extensions\antigravity\bin",
   @"resources\app.asar.unpacked\bin",
   ""
  );

  internal static readonly Regex AllowedLanguageServerExeRegex = new Regex(@"^language_server(?:_[a-z0-9_]+)?\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

  static bool IsAllowedFilename(PatchTargetId targetId, string fullPath) {
   string name = Path.GetFileName(fullPath);
   if (string.IsNullOrEmpty(name)) return false;
   return targetId switch {
    PatchTargetId.Antigravity => AllowedLanguageServerExeRegex.IsMatch(name),
    PatchTargetId.AntigravityIde => string.Equals(name, "main.js", StringComparison.OrdinalIgnoreCase),
    PatchTargetId.CliAgy => string.Equals(name, "agy.exe", StringComparison.OrdinalIgnoreCase),
    _ => false
   };
  }

  static void AddGlobbedLanguageServerCandidates(
   string baseDir,
   string allowRoot,
   string registryVersion,
   List<(string FilePath, string AllowRoot, string RegistryVersion)> candidates
  ) {
   if (string.IsNullOrWhiteSpace(baseDir) || !Directory.Exists(baseDir)) return;
   foreach (string sub in StandardLanguageServerRelDirs) {
    if (sub.Length == 0) continue;
    string dir = Path.Combine(baseDir, sub);
    if (!IsSubPath(allowRoot, dir)) continue;
    try {
     PatcherNativeIo.VerifyNoReparseInPath(dir, allowMissingTail: false);
     if (!Directory.Exists(dir)) continue;
     foreach (string file in Directory.GetFiles(dir, "language_server*.exe").OrderBy(f => f, StringComparer.OrdinalIgnoreCase)) {
      if (!IsAllowedFilename(PatchTargetId.Antigravity, file)) continue;
      string full = Path.GetFullPath(file);
      if (IsSubPath(allowRoot, full)) {
       candidates.Add((full, allowRoot, registryVersion));
      }
     }
    } catch { }
   }
  }

  static bool IsPackageManagerShimPath(string fullPath) {
   if (string.IsNullOrWhiteSpace(fullPath)) return false;
   return fullPath.IndexOf(@"\scoop\shims\", StringComparison.OrdinalIgnoreCase) >= 0 ||
          fullPath.IndexOf(@"\scoop\apps\agy\current\", StringComparison.OrdinalIgnoreCase) >= 0 ||
          fullPath.IndexOf(@"\chocolatey\bin\", StringComparison.OrdinalIgnoreCase) >= 0 ||
          fullPath.IndexOf(@"\microsoft\winget\links\", StringComparison.OrdinalIgnoreCase) >= 0;
  }

  static IEnumerable<string> OrderVersionDirsDesc(IEnumerable<string> dirs) {
   return dirs.OrderByDescending(d => PatchRuleCatalog.TryParseNormalizedVersion(Path.GetFileName(d), out var v) ? v : new Version(0, 0, 0, 0))
              .ThenByDescending(d => { try { return Directory.GetLastWriteTimeUtc(d); } catch { return DateTime.MinValue; } })
              .ThenByDescending(d => d, StringComparer.OrdinalIgnoreCase);
  }

  static bool IsLocalFixedDrivePath(string fullPath) {
   try {
    if (string.IsNullOrWhiteSpace(fullPath) || !Path.IsPathFullyQualified(fullPath)) return false;
    if (fullPath.StartsWith(@"\\", StringComparison.Ordinal)) return false;
    string root = Path.GetPathRoot(fullPath);
    if (string.IsNullOrWhiteSpace(root)) return false;
    var di = new DriveInfo(root);
    return di.DriveType == DriveType.Fixed;
   } catch {
    return false;
   }
  }

  static string ExtractInstallDirFromRegistryValue(string raw) {
   if (string.IsNullOrWhiteSpace(raw)) return null;
   string s = raw.Trim();
   if (s.StartsWith("\"", StringComparison.Ordinal)) {
    int end = s.IndexOf('"', 1);
    if (end > 1) s = s.Substring(1, end - 1);
   } else {
    int comma = s.IndexOf(',');
    if (comma > 0) s = s.Substring(0, comma);
    int exeIdx = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
    if (exeIdx > 0) s = s.Substring(0, exeIdx + 4);
   }
   s = s.Trim().Trim('"');
   if (string.IsNullOrWhiteSpace(s) || !Path.IsPathFullyQualified(s)) return null;
   try {
    string full = Path.GetFullPath(s);
    if (full.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return Path.GetDirectoryName(full);
    return full;
   } catch {
    return null;
   }
  }

  internal static bool TryValidateCallerUserProfile(string rawProfile, out string validProfile) {
   validProfile = null;
   if (string.IsNullOrWhiteSpace(rawProfile)) return false;
   try {
    string clean = rawProfile.Trim().Trim('"', '\'');
    if (!Path.IsPathFullyQualified(clean)) return false;
    string full = Path.GetFullPath(clean).TrimEnd('\\');
    string curProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    string usersRoot = !string.IsNullOrWhiteSpace(curProfile) ? Path.GetDirectoryName(Path.GetFullPath(curProfile).TrimEnd('\\')) : null;
    if (string.IsNullOrWhiteSpace(usersRoot)) return false;
    string parent = Path.GetDirectoryName(full);
    if (!string.Equals(parent, usersRoot, StringComparison.OrdinalIgnoreCase)) return false;
    string name = Path.GetFileName(full);
    if (string.IsNullOrWhiteSpace(name) ||
        string.Equals(name, "Public", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(name, "Default", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(name, "Default User", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(name, "All Users", StringComparison.OrdinalIgnoreCase)) return false;
    if (!Directory.Exists(full)) return false;
    PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: false);
    validProfile = full;
    return true;
   } catch {
    return false;
   }
  }

  static void AddRootWithSquirrelCandidates(
   PatchTargetId targetId,
   string installRoot,
   string registryVersion,
   List<(string FilePath, string AllowRoot, string RegistryVersion)> candidates
  ) {
   if (string.IsNullOrWhiteSpace(installRoot)) return;
   string[] rels = targetId switch {
    PatchTargetId.Antigravity => new[] {
     @"resources\bin\language_server.exe",
     @"resources\bin\language_server_windows_x64.exe",
     @"resources\app\extensions\antigravity\bin\language_server_windows_x64.exe",
     @"resources\app.asar.unpacked\extensions\antigravity\bin\language_server_windows_x64.exe",
     @"resources\app.asar.unpacked\bin\language_server.exe",
     @"resources\app.asar.unpacked\bin\language_server_windows_x64.exe"
    },
    PatchTargetId.AntigravityIde => new[] {
     @"resources\app\out\main.js",
     @"resources\app\main.js",
     @"resources\app.asar.unpacked\out\main.js"
    },
    PatchTargetId.CliAgy => new[] {
     @"resources\bin\agy.exe",
     @"bin\agy.exe",
     "agy.exe"
    },
    _ => Array.Empty<string>()
   };
   foreach (string rel in rels) {
    candidates.Add((Path.Combine(installRoot, rel), installRoot, registryVersion));
   }
   if (!Directory.Exists(installRoot)) return;
   if (targetId == PatchTargetId.Antigravity) {
    AddGlobbedLanguageServerCandidates(installRoot, installRoot, registryVersion, candidates);
   }
   try {
    foreach (string appDir in OrderVersionDirsDesc(Directory.GetDirectories(installRoot, "app-*"))) {
     foreach (string rel in rels) {
      candidates.Add((Path.Combine(appDir, rel), installRoot, registryVersion));
     }
     if (targetId == PatchTargetId.Antigravity) {
      AddGlobbedLanguageServerCandidates(appDir, installRoot, registryVersion, candidates);
     }
    }
   } catch { }
  }

  static void AddHostCandidates(PatchTargetId targetId, List<(string FilePath, string AllowRoot, string RegistryVersion)> candidates, string callerUserProfileOverride = null) {
   string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
   string progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
   string progFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
   string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
   string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
   var userProfiles = new List<string>();
   if (TryValidateCallerUserProfile(callerUserProfileOverride, out string validCaller)) {
    userProfiles.Add(validCaller);
   }
   if (!string.IsNullOrWhiteSpace(userProfile)) {
    string curProf = Path.GetFullPath(userProfile).TrimEnd('\\');
    if (!userProfiles.Any(u => string.Equals(u, curProf, StringComparison.OrdinalIgnoreCase))) {
     userProfiles.Add(curProf);
    }
   }

   string LocalAppFor(string prof) =>
    !string.IsNullOrWhiteSpace(userProfile) &&
    string.Equals(prof, Path.GetFullPath(userProfile).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) &&
    !string.IsNullOrWhiteSpace(localApp)
     ? localApp
     : Path.Combine(prof, "AppData", "Local");

   var localAppDirs = userProfiles.Select(LocalAppFor).Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
   var trustedInstallParents = localAppDirs.Concat(new[] { progFiles, progFilesX86, programData })
    .Where(p => !string.IsNullOrWhiteSpace(p))
    .Select(Path.GetFullPath)
    .Distinct(StringComparer.OrdinalIgnoreCase)
    .ToArray();

   if (targetId == PatchTargetId.Antigravity) {
    var bases = new List<string>();
    foreach (string la in localAppDirs) bases.Add(Path.Combine(la, "Programs"));
    bases.Add(progFiles);
    bases.Add(progFilesX86);
    bases.AddRange(localAppDirs);
    foreach (string b in bases.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase)) {
     AddRootWithSquirrelCandidates(targetId, Path.Combine(b, "Antigravity"), null, candidates);
     // Allow one level of Antigravity* folder (including Antigravity IDE if it bundles language_server*.exe).
     if (Directory.Exists(b)) {
      try {
       foreach (string dir in Directory.GetDirectories(b, "Antigravity*")) {
        AddRootWithSquirrelCandidates(targetId, dir, null, candidates);
       }
      } catch { }
     }
    }
    AddUninstallRegistryCandidates(targetId, trustedInstallParents, candidates);
    AddAppPathsRegistryCandidates(targetId, trustedInstallParents, candidates);
    foreach (string la in localAppDirs) AddWinGetCandidates(targetId, la, candidates);
    AddChocolateyCandidates(targetId, programData, candidates);
    foreach (string prof in userProfiles) AddScoopCandidates(prof, "antigravity", new[] { @"resources\bin\language_server.exe", @"resources\bin\language_server_windows_x64.exe", @"resources\app.asar.unpacked\extensions\antigravity\bin\language_server_windows_x64.exe", "language_server.exe" }, candidates);
    return;
   }

   if (targetId == PatchTargetId.AntigravityIde) {
    var ideBases = new List<string>();
    foreach (string la in localAppDirs) ideBases.Add(Path.Combine(la, "Programs"));
    ideBases.Add(progFiles);
    ideBases.Add(progFilesX86);
    ideBases.AddRange(localAppDirs);
    foreach (string b in ideBases.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase)) {
     AddRootWithSquirrelCandidates(targetId, Path.Combine(b, "Antigravity IDE"), null, candidates);
     AddRootWithSquirrelCandidates(targetId, Path.Combine(b, "AntigravityIDE"), null, candidates);
     if (Directory.Exists(b)) {
      try {
       foreach (string dir in Directory.GetDirectories(b, "Antigravity*")) {
        string name = Path.GetFileName(dir);
        if (name.IndexOf("IDE", StringComparison.OrdinalIgnoreCase) >= 0) {
         AddRootWithSquirrelCandidates(targetId, dir, null, candidates);
        }
       }
      } catch { }
     }
    }
    AddUninstallRegistryCandidates(targetId, trustedInstallParents, candidates);
    AddAppPathsRegistryCandidates(targetId, trustedInstallParents, candidates);
    foreach (string la in localAppDirs) AddWinGetCandidates(targetId, la, candidates);
    AddChocolateyCandidates(targetId, programData, candidates);
    foreach (string prof in userProfiles) AddScoopCandidates(prof, "antigravity-ide", new[] { @"resources\app\out\main.js", @"resources\app\main.js" }, candidates);
    return;
   }

   if (targetId == PatchTargetId.CliAgy) {
    foreach (string prof in userProfiles) {
     string profLocal = LocalAppFor(prof);
     if (!string.IsNullOrWhiteSpace(profLocal)) {
      string agyLocal = Path.Combine(profLocal, "agy");
      candidates.Add((Path.Combine(agyLocal, "agy.exe"), agyLocal, null));
      candidates.Add((Path.Combine(agyLocal, "bin", "agy.exe"), agyLocal, null));
      string agyProg = Path.Combine(profLocal, "Programs", "agy");
      candidates.Add((Path.Combine(agyProg, "agy.exe"), agyProg, null));
      candidates.Add((Path.Combine(agyProg, "bin", "agy.exe"), agyProg, null));
      AddRootWithSquirrelCandidates(targetId, Path.Combine(profLocal, "Programs", "Antigravity"), null, candidates);
      AddRootWithSquirrelCandidates(targetId, Path.Combine(profLocal, "Antigravity"), null, candidates);
      AddRootWithSquirrelCandidates(targetId, Path.Combine(profLocal, "Programs", "Antigravity IDE"), null, candidates);
      AddRootWithSquirrelCandidates(targetId, Path.Combine(profLocal, "Antigravity IDE"), null, candidates);
      AddRootWithSquirrelCandidates(targetId, Path.Combine(profLocal, "AntigravityIDE"), null, candidates);
      if (Directory.Exists(profLocal)) {
       try {
        foreach (string sub in Directory.GetDirectories(profLocal, "Antigravity*")) {
         AddRootWithSquirrelCandidates(targetId, sub, null, candidates);
        }
       } catch { }
      }
     }
     string gemRoot = Path.Combine(prof, ".gemini");
     candidates.Add((Path.Combine(gemRoot, "bin", "agy.exe"), gemRoot, null));
     string agDotRoot = Path.Combine(prof, ".antigravity");
     candidates.Add((Path.Combine(agDotRoot, "bin", "agy.exe"), agDotRoot, null));
     string localBinRoot = Path.Combine(prof, ".local");
     candidates.Add((Path.Combine(localBinRoot, "bin", "agy.exe"), localBinRoot, null));
    }
    foreach (string pf in new[] { progFiles, progFilesX86 }) {
     if (string.IsNullOrWhiteSpace(pf)) continue;
     string agyPf = Path.Combine(pf, "agy");
     candidates.Add((Path.Combine(agyPf, "agy.exe"), agyPf, null));
     candidates.Add((Path.Combine(agyPf, "bin", "agy.exe"), agyPf, null));
     AddRootWithSquirrelCandidates(targetId, Path.Combine(pf, "Antigravity"), null, candidates);
     AddRootWithSquirrelCandidates(targetId, Path.Combine(pf, "Antigravity IDE"), null, candidates);
    }
    AddUninstallRegistryCandidates(targetId, trustedInstallParents, candidates);
    AddAppPathsRegistryCandidates(targetId, trustedInstallParents, candidates);
    foreach (string la in localAppDirs) AddWinGetCandidates(targetId, la, candidates);
    AddChocolateyCandidates(targetId, programData, candidates);
    // Scoop: inspect non-reparse versioned directories (skip "current" junction).
    var scoopRoots = userProfiles.Select(p => Path.Combine(p, "scoop", "apps", "agy")).ToList();
    if (Environment.GetEnvironmentVariable("SCOOP") is string s && !string.IsNullOrWhiteSpace(s)) scoopRoots.Add(Path.Combine(s, "apps", "agy"));
    foreach (string scoopRoot in scoopRoots.Distinct(StringComparer.OrdinalIgnoreCase)) {
     if (string.IsNullOrWhiteSpace(scoopRoot) || !Directory.Exists(scoopRoot)) continue;
     try {
      foreach (string verDir in OrderVersionDirsDesc(Directory.GetDirectories(scoopRoot))) {
       if (string.Equals(Path.GetFileName(verDir), "current", StringComparison.OrdinalIgnoreCase)) continue;
       candidates.Add((Path.Combine(verDir, "agy.exe"), verDir, null));
       candidates.Add((Path.Combine(verDir, "bin", "agy.exe"), verDir, null));
      }
     } catch { }
    }
    // PATH entries (strictly rooted non-reparse directories, never CWD/relative ".", package-manager shims, or reparse junctions).
    string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
    foreach (string rawEntry in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)) {
     string entry = rawEntry.Trim().Trim('"');
     if (string.IsNullOrWhiteSpace(entry) || !Path.IsPathFullyQualified(entry) || entry.StartsWith(@"\\", StringComparison.Ordinal)) continue;
     try {
      string fullDir = Path.GetFullPath(entry);
      if (!IsLocalFixedDrivePath(fullDir) || !Directory.Exists(fullDir)) continue;
      string candPath = Path.Combine(fullDir, "agy.exe");
      if (IsPackageManagerShimPath(candPath)) continue;
      // Skip PATH directories or leaf binaries that traverse a symlink/junction so shims in PATH never poison reparseHit.
      if (!PathSegmentExistsOrReparse(candPath, out _, out _)) continue;
      long len = new FileInfo(candPath).Length;
      if (len < 512 * 1024) continue; // Skip tiny launcher/shim stubs in PATH so real Go binary wins.
      candidates.Add((candPath, fullDir, null));
     } catch { }
    }
   }
  }

  static void AddAppPathsRegistryCandidates(
   PatchTargetId targetId,
   string[] trustedParents,
   List<(string FilePath, string AllowRoot, string RegistryVersion)> candidates
  ) {
   const string appPathsKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
   string[] exeNames = targetId switch {
    PatchTargetId.Antigravity => new[] { "Antigravity.exe", "Antigravity IDE.exe" },
    PatchTargetId.AntigravityIde => new[] { "Antigravity IDE.exe", "Antigravity.exe" },
    PatchTargetId.CliAgy => new[] { "agy.exe", "Antigravity.exe", "Antigravity IDE.exe" },
    _ => Array.Empty<string>()
   };
   var hives = new[] {
    (RegistryHive.CurrentUser, RegistryView.Registry64),
    (RegistryHive.CurrentUser, RegistryView.Registry32),
    (RegistryHive.LocalMachine, RegistryView.Registry64),
    (RegistryHive.LocalMachine, RegistryView.Registry32)
   };
   foreach (var (hive, view) in hives) {
    try {
     using var baseKey = RegistryKey.OpenBaseKey(hive, view);
     using var appPaths = baseKey.OpenSubKey(appPathsKey, writable: false);
     if (appPaths == null) continue;
     foreach (string exeName in exeNames) {
      try {
       using var sub = appPaths.OpenSubKey(exeName, writable: false);
       if (sub == null) continue;
       string raw = (sub.GetValue(null) as string) ?? (sub.GetValue("Path") as string);
       string dir = ExtractInstallDirFromRegistryValue(raw);
       if (string.IsNullOrWhiteSpace(dir)) continue;
       string fullLoc = Path.GetFullPath(dir);
       if (!trustedParents.Any(p => IsSubPath(p, fullLoc)) && !IsLocalFixedDrivePath(fullLoc)) continue;
       AddRootWithSquirrelCandidates(targetId, fullLoc, null, candidates);
      } catch { }
     }
    } catch { }
   }
  }

  static void AddWinGetCandidates(
   PatchTargetId targetId,
   string localAppDir,
   List<(string FilePath, string AllowRoot, string RegistryVersion)> candidates
  ) {
   if (string.IsNullOrWhiteSpace(localAppDir)) return;
   string pkgRoot = Path.Combine(localAppDir, "Microsoft", "WinGet", "Packages");
   if (!Directory.Exists(pkgRoot)) return;
   string[] patterns = targetId switch {
    PatchTargetId.CliAgy => new[] { "*Antigravity*", "*agy*" },
    _ => new[] { "*Antigravity*" }
   };
   var seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   foreach (string pat in patterns) {
    try {
     foreach (string pkgDir in Directory.GetDirectories(pkgRoot, pat)) {
      if (!seenDirs.Add(pkgDir)) continue;
      if ((File.GetAttributes(pkgDir) & FileAttributes.ReparsePoint) != 0) continue;
      AddRootWithSquirrelCandidates(targetId, pkgDir, null, candidates);
      try {
       foreach (string subDir in Directory.GetDirectories(pkgDir)) {
        if ((File.GetAttributes(subDir) & FileAttributes.ReparsePoint) != 0) continue;
        AddRootWithSquirrelCandidates(targetId, subDir, null, candidates);
       }
      } catch { }
     }
    } catch { }
   }
  }

  static void AddChocolateyCandidates(
   PatchTargetId targetId,
   string programData,
   List<(string FilePath, string AllowRoot, string RegistryVersion)> candidates
  ) {
   var chocoLibs = new List<string>();
   string envChoco = Environment.GetEnvironmentVariable("ChocolateyInstall");
   if (!string.IsNullOrWhiteSpace(envChoco) && Path.IsPathFullyQualified(envChoco)) {
    chocoLibs.Add(Path.Combine(envChoco.Trim().Trim('"'), "lib"));
   }
   if (!string.IsNullOrWhiteSpace(programData)) {
    chocoLibs.Add(Path.Combine(programData, "chocolatey", "lib"));
   }
   string[] patterns = targetId switch {
    PatchTargetId.CliAgy => new[] { "*antigravity*", "*agy*" },
    _ => new[] { "*antigravity*" }
   };
   foreach (string libRoot in chocoLibs.Distinct(StringComparer.OrdinalIgnoreCase)) {
    if (!Directory.Exists(libRoot) || !IsLocalFixedDrivePath(libRoot)) continue;
    var seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    foreach (string pat in patterns) {
     try {
      foreach (string pkgDir in Directory.GetDirectories(libRoot, pat)) {
       if (!seenDirs.Add(pkgDir)) continue;
       if ((File.GetAttributes(pkgDir) & FileAttributes.ReparsePoint) != 0) continue;
       AddRootWithSquirrelCandidates(targetId, pkgDir, null, candidates);
       string toolsDir = Path.Combine(pkgDir, "tools");
       if (Directory.Exists(toolsDir) && (File.GetAttributes(toolsDir) & FileAttributes.ReparsePoint) == 0) {
        AddRootWithSquirrelCandidates(targetId, toolsDir, null, candidates);
       }
      }
     } catch { }
    }
   }
  }

  static void AddScoopCandidates(
   string userProfile,
   string appPrefix,
   string[] relPaths,
   List<(string FilePath, string AllowRoot, string RegistryVersion)> candidates
  ) {
   foreach (string appsRoot in new[] {
    string.IsNullOrWhiteSpace(userProfile) ? null : Path.Combine(userProfile, "scoop", "apps"),
    Environment.GetEnvironmentVariable("SCOOP") is string s && !string.IsNullOrWhiteSpace(s) ? Path.Combine(s, "apps") : null
   }) {
    if (string.IsNullOrWhiteSpace(appsRoot) || !Directory.Exists(appsRoot)) continue;
    try {
     foreach (string appDir in Directory.GetDirectories(appsRoot, appPrefix + "*")) {
      foreach (string verDir in OrderVersionDirsDesc(Directory.GetDirectories(appDir))) {
       if (string.Equals(Path.GetFileName(verDir), "current", StringComparison.OrdinalIgnoreCase)) continue;
       foreach (string rel in relPaths) {
        candidates.Add((Path.Combine(verDir, rel), verDir, null));
       }
      }
     }
    } catch { }
   }
  }

  static void AddUninstallRegistryCandidates(
   PatchTargetId targetId,
   string[] trustedParents,
   List<(string FilePath, string AllowRoot, string RegistryVersion)> candidates
  ) {
   const string uninstallPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
   var hives = new[] {
    (RegistryHive.CurrentUser, RegistryView.Registry64),
    (RegistryHive.CurrentUser, RegistryView.Registry32),
    (RegistryHive.LocalMachine, RegistryView.Registry64),
    (RegistryHive.LocalMachine, RegistryView.Registry32)
   };

   // Also check well-known per-user Electron-builder NSIS install key if present.
   try {
    using var nsisKey = Registry.CurrentUser.OpenSubKey(@"Software\121a0be4-63bd-531e-acf8-fc3924c7e984", writable: false);
    string nsisLoc = nsisKey?.GetValue("InstallLocation") as string;
    if (!string.IsNullOrWhiteSpace(nsisLoc) && Path.IsPathFullyQualified(nsisLoc)) {
     string fullLoc = Path.GetFullPath(nsisLoc.Trim().Trim('"'));
     if (IsLocalFixedDrivePath(fullLoc)) {
      AddRootWithSquirrelCandidates(targetId, fullLoc, null, candidates);
     }
    }
   } catch { }

   foreach (var (hive, view) in hives) {
    try {
     using var baseKey = RegistryKey.OpenBaseKey(hive, view);
     using var uninstall = baseKey.OpenSubKey(uninstallPath, writable: false);
     if (uninstall == null) continue;
     foreach (string subName in uninstall.GetSubKeyNames()) {
      try {
       using var sub = uninstall.OpenSubKey(subName, writable: false);
       if (sub == null) continue;
       string displayName = sub.GetValue("DisplayName") as string;
       string installLoc = sub.GetValue("InstallLocation") as string;
       if (string.IsNullOrWhiteSpace(installLoc)) {
        installLoc = ExtractInstallDirFromRegistryValue(sub.GetValue("DisplayIcon") as string)
                  ?? ExtractInstallDirFromRegistryValue(sub.GetValue("UninstallString") as string);
       }
       string displayVersion = sub.GetValue("DisplayVersion") as string;
       if (string.IsNullOrWhiteSpace(displayName) || string.IsNullOrWhiteSpace(installLoc)) continue;
       if (!Path.IsPathFullyQualified(installLoc)) continue;

       string fullLoc = Path.GetFullPath(installLoc.Trim().Trim('"'));
       if (!trustedParents.Any(p => IsSubPath(p, fullLoc)) && !IsLocalFixedDrivePath(fullLoc)) continue;

       bool isIdeKey = displayName.IndexOf("Antigravity IDE", StringComparison.OrdinalIgnoreCase) >= 0 ||
                       displayName.IndexOf("AntigravityIDE", StringComparison.OrdinalIgnoreCase) >= 0 ||
                       subName.Equals("{AA73B3E3-C6C8-45C8-B1DC-4AE56C751432}_is1", StringComparison.OrdinalIgnoreCase);
       bool isAgKey = !isIdeKey && (displayName.IndexOf("Antigravity", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    subName.Equals("121a0be4-63bd-531e-acf8-fc3924c7e984", StringComparison.OrdinalIgnoreCase));
       bool isAgyKey = displayName.Equals("agy", StringComparison.OrdinalIgnoreCase) ||
                       displayName.IndexOf("Antigravity CLI", StringComparison.OrdinalIgnoreCase) >= 0 ||
                       displayName.IndexOf("agy ", StringComparison.OrdinalIgnoreCase) >= 0 ||
                       displayName.EndsWith(" agy", StringComparison.OrdinalIgnoreCase);

       if (targetId == PatchTargetId.AntigravityIde && (isIdeKey || isAgKey)) {
        AddRootWithSquirrelCandidates(targetId, fullLoc, displayVersion, candidates);
       } else if (targetId == PatchTargetId.Antigravity && (isAgKey || isIdeKey)) {
        AddRootWithSquirrelCandidates(targetId, fullLoc, displayVersion, candidates);
       } else if (targetId == PatchTargetId.CliAgy && (isAgKey || isIdeKey || isAgyKey)) {
        AddRootWithSquirrelCandidates(targetId, fullLoc, displayVersion, candidates);
       }
      } catch { }
     }
    } catch { }
   }
  }

  static IEnumerable<string> AncestorDirs(string filePath, string allowRoot, int maxDepth) {
   string dir = Path.GetDirectoryName(filePath);
   for (int depth = 0; depth < maxDepth && !string.IsNullOrEmpty(dir); depth++) {
    if (!string.IsNullOrEmpty(allowRoot) && !IsSubPath(allowRoot, dir) && !string.Equals(dir.TrimEnd('\\'), allowRoot.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) {
     break;
    }
    yield return dir;
    dir = Path.GetDirectoryName(dir);
   }
  }

  static string TryReadPeVersionSafe(string exePath) {
   if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath)) return null;
   try {
    PatcherNativeIo.VerifyNoReparseInPath(exePath, allowMissingTail: false);
    var info = FileVersionInfo.GetVersionInfo(exePath);
    string peVer = !string.IsNullOrWhiteSpace(info.ProductVersion) ? info.ProductVersion : info.FileVersion;
    peVer = CleanVersionString(peVer);
    if (!string.IsNullOrWhiteSpace(peVer) && peVer != "0.0.0.0" && PatchRuleCatalog.TryParseNormalizedVersion(peVer, out _)) {
     return peVer;
    }
   } catch { }
   return null;
  }

  internal static PatchJournalEntry FindJournalVersionByHash(PatchJournal journal, PatchTargetId targetId, string sha256) {
   if (journal == null || string.IsNullOrWhiteSpace(sha256)) return null;
   try {
    var snap = journal.ReadSnapshotReadOnly();
    return snap.Document.Entries.FirstOrDefault(e =>
     e.TargetId == targetId &&
     !string.IsNullOrWhiteSpace(e.Version) &&
     (string.Equals(sha256, e.PatchedHash, StringComparison.OrdinalIgnoreCase) ||
      string.Equals(sha256, e.OrigHash, StringComparison.OrdinalIgnoreCase)));
   } catch {
    return null;
   }
  }

  internal static string TryReadTwinCliManifestVersion(string filePath, byte[] targetBytes, IEnumerable<string> manifestCandidates = null, string currentSha = null, string callerUserProfileOverride = null) {
   if (string.IsNullOrWhiteSpace(filePath) || targetBytes == null || targetBytes.Length == 0) return null;
   try {
    var candidates = new List<string>();
    if (manifestCandidates != null) {
     candidates.AddRange(manifestCandidates.Where(p => !string.IsNullOrWhiteSpace(p)));
    } else {
     string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
     if (!string.IsNullOrWhiteSpace(userProfile)) {
      candidates.Add(Path.Combine(userProfile, ".gemini", "bin", "agy.version.json"));
     }
     string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
     if (!string.IsNullOrWhiteSpace(localAppData)) {
      candidates.Add(Path.Combine(localAppData, "agy", "bin", "agy.version.json"));
     }
     if (TryValidateCallerUserProfile(callerUserProfileOverride, out string validCaller)) {
      candidates.Add(Path.Combine(validCaller, ".gemini", "bin", "agy.version.json"));
      candidates.Add(Path.Combine(validCaller, "AppData", "Local", "agy", "bin", "agy.version.json"));
     }
    }
    string actualSha512 = null;
    string actualSha256 = currentSha;
    foreach (string mPath in candidates) {
     try {
      if (!File.Exists(mPath)) continue;
      byte[] jsonBytes = PatcherNativeIo.ReadAllBytesSafe(mPath, out _);
      using var doc = JsonDocument.Parse(jsonBytes);
      if (doc.RootElement.ValueKind != JsonValueKind.Object) continue;
      if (!doc.RootElement.TryGetProperty("version", out var vEl) || vEl.ValueKind != JsonValueKind.String) continue;
      if (doc.RootElement.TryGetProperty("size", out var sEl) && sEl.TryGetInt64(out long expectedSize) && expectedSize != targetBytes.LongLength) continue;
      if (doc.RootElement.TryGetProperty("sha512", out var hEl) && hEl.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(hEl.GetString())) {
       if (actualSha512 == null) {
        actualSha512 = Convert.ToHexString(System.Security.Cryptography.SHA512.HashData(targetBytes));
       }
       if (string.Equals(actualSha512, hEl.GetString()?.Trim(), StringComparison.OrdinalIgnoreCase)) {
        string ver = CleanVersionString(vEl.GetString());
        if (!string.IsNullOrWhiteSpace(ver)) return ver;
       }
       continue;
      }
      // Fallback when updater rewrote agy.version.json without sha512: verify cryptographic SHA-256 against twin agy.exe beside the manifest.
      string siblingExe = Path.Combine(Path.GetDirectoryName(mPath) ?? "", "agy.exe");
      if (File.Exists(siblingExe) && !string.Equals(Path.GetFullPath(siblingExe), Path.GetFullPath(filePath), StringComparison.OrdinalIgnoreCase)) {
       actualSha256 ??= PatcherNativeIo.Sha256Hex(targetBytes);
       string siblingSha = PatcherNativeIo.ComputeSha256Safe(siblingExe);
       if (string.Equals(actualSha256, siblingSha, StringComparison.OrdinalIgnoreCase)) {
        string ver = CleanVersionString(vEl.GetString());
        if (!string.IsNullOrWhiteSpace(ver)) return ver;
       }
      }
     } catch { }
    }
   } catch { }
   return null;
  }

  static (string Version, string Source) DetectVersion(PatchTargetId targetId, string filePath, string allowRoot, string registryVersion, bool skipLargeGoScan = false) {
   // 1. PE FileVersionInfo for Windows executables.
   if (targetId == PatchTargetId.Antigravity || targetId == PatchTargetId.CliAgy) {
    string peVer = TryReadPeVersionSafe(filePath);
    if (!string.IsNullOrWhiteSpace(peVer)) {
     return (peVer, "PEFileVersion");
    }
   }

   if (targetId == PatchTargetId.CliAgy) {
    try {
     string cliDir = Path.GetDirectoryName(filePath);
     string verJson = string.IsNullOrEmpty(cliDir) ? null : Path.Combine(cliDir, "agy.version.json");
     if (!string.IsNullOrEmpty(verJson) && File.Exists(verJson)) {
      byte[] bytes = PatcherNativeIo.ReadAllBytesSafe(verJson, out _);
      string ver = TryParseVersionFromPackageJsonBytes(bytes);
      if (!string.IsNullOrWhiteSpace(ver)) return (ver, "AgyVersionJson");
     }
    } catch { }
   }

   var ancestors = AncestorDirs(filePath, allowRoot, maxDepth: 6).ToList();

   // 1b. Antigravity IDE is a VS Code-based Electron app: package.json carries the upstream VS Code
   // engine version (e.g. 1.107.0), whereas product.json ("ideVersion") and Antigravity IDE.exe
   // carry the actual Antigravity IDE product version (e.g. 2.9.0).
   if (targetId == PatchTargetId.AntigravityIde) {
    foreach (string dir in ancestors) {
     foreach (string prodPath in new[] {
      Path.Combine(dir, "product.json"),
      Path.Combine(dir, "app", "product.json"),
      Path.Combine(dir, "resources", "app", "product.json")
     }) {
      if (File.Exists(prodPath)) {
       try {
        byte[] bytes = PatcherNativeIo.ReadAllBytesSafe(prodPath, out _);
        string ideVer = TryParseJsonStringProperty(bytes, "ideVersion");
        if (!string.IsNullOrWhiteSpace(ideVer)) return (ideVer, "ProductJson");
       } catch { }
      }
     }
    }

    foreach (string dir in ancestors) {
     string launcher = Path.Combine(dir, "Antigravity IDE.exe");
     string launcherVer = TryReadPeVersionSafe(launcher);
     if (!string.IsNullOrWhiteSpace(launcherVer)) return (launcherVer, "LauncherPEVersion");
    }

    string ideReg = CleanVersionString(registryVersion);
    if (!string.IsNullOrWhiteSpace(ideReg)) {
     return (ideReg, "UninstallRegistry");
    }
   }

   // 2. Walk up parent directories within allowRoot to inspect package.json and ASAR archives (Electron apps only, not standalone CLI).
   if (targetId != PatchTargetId.CliAgy) {
    foreach (string dir in ancestors) {
     foreach (string pkgPath in new[] {
      Path.Combine(dir, "package.json"),
      Path.Combine(dir, "app", "package.json"),
      Path.Combine(dir, "resources", "app", "package.json")
     }) {
      if (File.Exists(pkgPath)) {
       try {
        byte[] bytes = PatcherNativeIo.ReadAllBytesSafe(pkgPath, out _);
        string ver = TryParseVersionFromPackageJsonBytes(bytes);
        if (!string.IsNullOrWhiteSpace(ver)) return (ver, "PackageJson");
       } catch { }
      }
     }

     foreach (string asarName in new[] { "app.asar", "app1.asar" }) {
      foreach (string asarCandidate in new[] { Path.Combine(dir, asarName), Path.Combine(dir, "resources", asarName) }) {
       if (File.Exists(asarCandidate)) {
        try {
         string ver = AsarReader.TryReadPackageVersion(asarCandidate);
         if (!string.IsNullOrWhiteSpace(ver)) return (ver, "AsarHeader");
        } catch { }
       }
      }
     }
    }
   }

   // 2b. Parent Electron launcher PE version fallback for Antigravity Desktop.
   if (targetId == PatchTargetId.Antigravity) {
    foreach (string dir in ancestors) {
     string launcher = Path.Combine(dir, "Antigravity.exe");
     string launcherVer = TryReadPeVersionSafe(launcher);
     if (!string.IsNullOrWhiteSpace(launcherVer)) return (launcherVer, "LauncherPEVersion");
    }
   }

   // 3. Uninstall registry DisplayVersion (host installs only).
   string cleanReg = CleanVersionString(registryVersion);
   if (!string.IsNullOrWhiteSpace(cleanReg)) {
    return (cleanReg, "UninstallRegistry");
   }

   // 4. Clean-room Go debug/buildinfo module version fallback for Go PE binaries without PE FileVersionInfo.
   if (targetId == PatchTargetId.Antigravity || targetId == PatchTargetId.CliAgy) {
    bool allowDiskScan = true;
    if (skipLargeGoScan) {
     try { allowDiskScan = new FileInfo(filePath).Length <= 16L * 1024 * 1024; } catch { allowDiskScan = false; }
    }
    if (allowDiskScan) {
     string goVer = TryReadGoBuildInfoVersion(filePath);
     if (!string.IsNullOrWhiteSpace(goVer)) {
      return (goVer, "GoBuildInfo");
     }
    }
   }

   return (null, null);
  }

  static readonly byte[] GoBuildInfoMagic = new byte[] { 0xFF, (byte)' ', (byte)'G', (byte)'o', (byte)' ', (byte)'b', (byte)'u', (byte)'i', (byte)'l', (byte)'d', (byte)'i', (byte)'n', (byte)'f', (byte)':' };

  internal static string TryReadGoBuildInfoVersion(ReadOnlySpan<byte> data) {
   try {
    if (data.Length < 64) return null;
    int searchFrom = 0;
    while (searchFrom <= data.Length - GoBuildInfoMagic.Length) {
     int rel = data.Slice(searchFrom).IndexOf(GoBuildInfoMagic);
     if (rel < 0) break;
     int idx = searchFrom + rel;
     if (idx + 34 < data.Length && (data[idx + 15] & 0x02) != 0) {
      int pos = idx + 32;
      if (TryReadUvarint(data, ref pos, out ulong goVerLen) && goVerLen < 256 && pos + (int)goVerLen < data.Length) {
       pos += (int)goVerLen;
       if (TryReadUvarint(data, ref pos, out ulong modLen) && modLen > 0 && modLen <= 65536) {
        int avail = Math.Min((int)modLen, data.Length - pos);
        string inlineMod = Encoding.UTF8.GetString(data.Slice(pos, avail));
        string inlineVer = ExtractGoBuildInfoVersion(inlineMod);
        if (!string.IsNullOrWhiteSpace(inlineVer)) return inlineVer;
       }
      }
     }
     int winLen = Math.Min(data.Length - idx, 8192);
     string text = Encoding.ASCII.GetString(data.Slice(idx, winLen));
     string ver = ExtractGoBuildInfoVersion(text);
     if (!string.IsNullOrWhiteSpace(ver)) return ver;
     searchFrom = idx + GoBuildInfoMagic.Length;
    }
   } catch { }
   return null;
  }

  static bool TryReadUvarint(ReadOnlySpan<byte> buf, ref int pos, out ulong value) {
   value = 0;
   int shift = 0;
   while (pos < buf.Length && shift <= 63) {
    byte b = buf[pos++];
    value |= (ulong)(b & 0x7F) << shift;
    if ((b & 0x80) == 0) return true;
    shift += 7;
   }
   return false;
  }

  internal static string TryReadGoBuildInfoVersion(string filePath) {
   try {
    using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
    if (fs.Length < 64 || fs.Length > 512L * 1024 * 1024) return null;
    const int chunkSize = 256 * 1024;
    const int overlap = 8192;
    byte[] buf = new byte[chunkSize + overlap];
    int carry = 0;
    int read;
    while ((read = fs.Read(buf, carry, chunkSize)) > 0) {
     int total = carry + read;
     var span = new ReadOnlySpan<byte>(buf, 0, total);
     int searchFrom = 0;
     while (searchFrom <= total - GoBuildInfoMagic.Length) {
      int rel = span.Slice(searchFrom).IndexOf(GoBuildInfoMagic);
      if (rel < 0) break;
      int idx = searchFrom + rel;
      // Go 1.18+ inline varint buildinfo (flags & 0x02 at magic+15, inline strings at magic+32).
      if (idx + 34 < total && (buf[idx + 15] & 0x02) != 0) {
       int pos = idx + 32;
       if (TryReadUvarint(span, ref pos, out ulong goVerLen) && goVerLen < 256 && pos + (int)goVerLen < total) {
        pos += (int)goVerLen;
        if (TryReadUvarint(span, ref pos, out ulong modLen) && modLen > 0 && modLen <= 65536) {
         int avail = Math.Min((int)modLen, total - pos);
         string inlineMod = Encoding.UTF8.GetString(buf, pos, avail);
         string inlineVer = ExtractGoBuildInfoVersion(inlineMod);
         if (!string.IsNullOrWhiteSpace(inlineVer)) return inlineVer;
        }
       }
      }
      // Inspect a bounded window right after the buildinfo header for a Go module line: "mod\t<path>\tvX.Y.Z".
      int winLen = Math.Min(total - idx, 8192);
      string text = Encoding.ASCII.GetString(buf, idx, winLen);
      string ver = ExtractGoBuildInfoVersion(text);
      if (!string.IsNullOrWhiteSpace(ver)) return ver;
      searchFrom = idx + GoBuildInfoMagic.Length;
     }
     carry = Math.Min(overlap, total);
     if (carry > 0) Buffer.BlockCopy(buf, total - carry, buf, 0, carry);
    }
   } catch { }
   return null;
  }

  static string ExtractGoBuildInfoVersion(string text) {
   if (string.IsNullOrEmpty(text)) return null;
   var m = Regex.Match(text, @"(?:^|[\r\n])mod\t[^\t\r\n]+\tv(\d+\.\d+(?:\.\d+)?(?:\.\d+)?)", RegexOptions.CultureInvariant);
   if (m.Success) return CleanVersionString(m.Groups[1].Value);
   var mVer = Regex.Match(text, @"-X=[^\s]*[Vv]ersion=v?(\d+\.\d+(?:\.\d+)?(?:\.\d+)?)", RegexOptions.CultureInvariant);
   if (mVer.Success) return CleanVersionString(mVer.Groups[1].Value);
   return null;
  }

  internal static string ParseCliVersionOutput(string stdout) {
   if (string.IsNullOrWhiteSpace(stdout)) return null;
   foreach (string rawLine in stdout.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)) {
    string line = rawLine.Trim();
    if (line.Length == 0 || line.Length > 128) continue;
    string cleaned = CleanVersionString(line);
    if (!string.IsNullOrWhiteSpace(cleaned) && PatchRuleCatalog.TryParseNormalizedVersion(cleaned, out _)) {
     return cleaned;
    }
    var m = Regex.Match(line, @"\bv?(\d+\.\d+\.\d+(?:\.\d+)?)\b", RegexOptions.CultureInvariant);
    if (m.Success) {
     string found = CleanVersionString(m.Groups[1].Value);
     if (!string.IsNullOrWhiteSpace(found) && PatchRuleCatalog.TryParseNormalizedVersion(found, out _)) return found;
    }
   }
   return null;
  }

  internal static bool IsSignedByTrustedGooglePublisher(string filePath) {
   try {
#pragma warning disable SYSLIB0057
    using var cert = System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(filePath);
#pragma warning restore SYSLIB0057
    string org = ParseDistinguishedNameField(cert?.Subject, "O");
    return string.Equals(org, "Google LLC", StringComparison.Ordinal);
   } catch {
    return false;
   }
  }

  internal static string FormatPendingSiblingUpdateNote(PatchTargetId targetId, string filePath) {
   if (targetId != PatchTargetId.CliAgy || string.IsNullOrWhiteSpace(filePath)) return null;
   try {
    string dir = Path.GetDirectoryName(filePath);
    if (string.IsNullOrWhiteSpace(dir)) return null;
    string pendingPath = Path.Combine(dir, ".new");
    if (!PathSegmentExistsOrReparse(pendingPath, out _, out _)) return null;
    long size = new FileInfo(pendingPath).Length;
    if (size <= 0) return null;
    string sizeText = size >= 1024L * 1024L
     ? (size / (1024.0 * 1024.0)).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture) + (L.En ? " MB" : " МБ")
     : (size >= 1024L
      ? (size / 1024.0).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture) + (L.En ? " KB" : " КБ")
      : size + " B");
    return L.F("Рядом найден файл .new ({0}) — возможно, автообновление CLI не завершилось.", sizeText);
   } catch {
    return null;
   }
  }

  internal static string FormatAdminCliVersionNote(PatchTargetId targetId, string effectiveVer, PatchSignatureState sigState, bool? isAdminOverride = null) {
   if (targetId != PatchTargetId.CliAgy || !string.IsNullOrWhiteSpace(effectiveVer) || sigState != PatchSignatureState.Valid) return null;
   bool isAdmin = isAdminOverride ?? EffectiveIsAdmin();
   if (!isAdmin) return null;
   return L.T("Версия не определена в режиме администратора: перезапустите AGDNS без прав администратора, чтобы прочитать версию подписанного CLI.");
  }

  static string AppendCliDiagnosticNotes(string baseMsg, PatchTargetId targetId, string filePath, string effectiveVer, PatchSignatureState sigState) {
   string msg = baseMsg ?? "";
   string adminNote = FormatAdminCliVersionNote(targetId, effectiveVer, sigState);
   if (!string.IsNullOrWhiteSpace(adminNote)) msg = string.IsNullOrWhiteSpace(msg) ? adminNote : (msg + " " + adminNote);
   string pendingNote = FormatPendingSiblingUpdateNote(targetId, filePath);
   if (!string.IsNullOrWhiteSpace(pendingNote)) msg = string.IsNullOrWhiteSpace(msg) ? pendingNote : (msg + " " + pendingNote);
   return msg;
  }

  static readonly object SignedCliVersionCacheLock = new object();
  static readonly Dictionary<string, string> SignedCliVersionCache = new Dictionary<string, string>(StringComparer.Ordinal);
  static readonly Dictionary<string, long> SignedCliVersionNegativeCache = new Dictionary<string, long>(StringComparer.Ordinal);
  static readonly long SignedCliVersionNegativeTtlTicks = TimeSpan.FromSeconds(60).Ticks;

  // Opens agy.exe with FILE_SHARE_READ (blocking writes/deletes/renames), rejects reparse points on the handle,
  // and verifies Authenticode signature (WinVerifyTrust) + Google LLC org while the handle stays pinned.
  static bool TryOpenAndVerifyGoogleCli(string filePath, out string full, out SafeFileHandle pinnedHandle) {
   full = null;
   pinnedHandle = null;
   if (string.IsNullOrWhiteSpace(filePath)) return false;
   try {
    full = Path.GetFullPath(filePath);
    if (!IsLocalFixedDrivePath(full)) return false;
    if (!string.Equals(Path.GetFileName(full), "agy.exe", StringComparison.OrdinalIgnoreCase)) return false;
    PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: false);
    var handle = CreateFileW(full, GENERIC_READ, FILE_SHARE_READ, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
    if (handle == null || handle.IsInvalid) {
     handle?.Dispose();
     return false;
    }
    try {
     PatcherNativeIo.AssertHandleNotReparse(handle, full, expectDirectory: false);
     if (VerifyWinTrustFileHandle(full, handle) != 0 || !IsSignedByTrustedGooglePublisher(full)) {
      handle.Dispose();
      return false;
     }
     pinnedHandle = handle;
     return true;
    } catch {
     handle.Dispose();
     return false;
    }
   } catch {
    return false;
   }
  }

  // Cryptographically gated fallback for Blaze-built Google CLI binaries (e.g., agy.exe without PE FileVersion or agy.version.json).
  // Never runs with an elevated token (uses a verified de-elevated Medium-IL token when AGDNS is elevated),
  // never runs on unsigned/tampered/reparse/non-fixed-drive binaries, and enforces a strict 6s timeout.
  internal static string TryReadSignedCliVersion(string filePath, PatchSignatureState sigState, byte[] targetBytes = null, string currentSha = null) {
   if (sigState != PatchSignatureState.Valid || string.IsNullOrWhiteSpace(filePath)) return null;
   string cacheKey = (!string.IsNullOrWhiteSpace(currentSha) && currentSha.Trim().Length == 64) ? currentSha.Trim().ToUpperInvariant() : null;
   if (cacheKey != null) {
    long nowTicks = DateTime.UtcNow.Ticks;
    lock (SignedCliVersionCacheLock) {
     if (SignedCliVersionCache.TryGetValue(cacheKey, out string cached)) return cached;
     if (SignedCliVersionNegativeCache.TryGetValue(cacheKey, out long negUntil)) {
      if (nowTicks < negUntil) return null;
      SignedCliVersionNegativeCache.Remove(cacheKey);
     }
    }
   }
   bool isAdmin = EffectiveIsAdmin();
#if TESTS
   // Preserve unit-test mocks that simulate Admin without executing real child probes.
   if (isAdmin && IsAdminOverrideForTests != null) return null;
#endif
   string ver = null;
   bool probed = false;
   try {
    if (!TryOpenAndVerifyGoogleCli(filePath, out string full, out SafeFileHandle pinnedHandle)) {
     return null;
    }
    using (pinnedHandle) {
     probed = true;
     if (isAdmin) {
      ver = TryRunDeElevatedSignedCliVersionCore(full, 6000);
     } else {
      var psi = new ProcessStartInfo {
       FileName = full,
       Arguments = "--version",
       UseShellExecute = false,
       CreateNoWindow = true,
       RedirectStandardOutput = true,
       RedirectStandardError = true,
       WorkingDirectory = Environment.SystemDirectory
      };
      using var proc = Process.Start(psi);
      if (proc != null) {
       var readOut = proc.StandardOutput.ReadToEndAsync();
       var readErr = proc.StandardError.ReadToEndAsync();
       if (!proc.WaitForExit(6000)) {
        try { proc.Kill(entireProcessTree: true); } catch { }
        try { proc.WaitForExit(500); } catch { }
       } else {
        try { readErr.Wait(200); } catch { }
        if (proc.ExitCode == 0) {
         string output = readOut.Wait(500) ? readOut.Result : null;
         ver = ParseCliVersionOutput(output);
        }
       }
      }
     }
    }
   } catch {
    ver = null;
   }
   if (cacheKey != null) {
    lock (SignedCliVersionCacheLock) {
     if (!string.IsNullOrWhiteSpace(ver)) {
      SignedCliVersionNegativeCache.Remove(cacheKey);
      if (SignedCliVersionCache.Count >= 32) SignedCliVersionCache.Clear();
      SignedCliVersionCache[cacheKey] = ver;
     } else if (probed) {
      if (SignedCliVersionNegativeCache.Count >= 32) SignedCliVersionNegativeCache.Clear();
      SignedCliVersionNegativeCache[cacheKey] = DateTime.UtcNow.Ticks + SignedCliVersionNegativeTtlTicks;
     }
    }
   }
   return ver;
  }

  // Safely runs a Google LLC-signed agy.exe --version using a verified non-elevated Medium-IL token
  // (linked UAC token first, SAFER_LEVELID_NORMALUSER fallback) and an explicit single-handle stdout pipe.
  internal static string TryRunDeElevatedSignedCliVersion(string filePath, int timeoutMs = 6000) {
   if (!TryOpenAndVerifyGoogleCli(filePath, out string full, out SafeFileHandle pinnedHandle)) {
    return null;
   }
   using (pinnedHandle) {
    return TryRunDeElevatedSignedCliVersionCore(full, timeoutMs);
   }
  }

  static string TryRunDeElevatedSignedCliVersionCore(string full, int timeoutMs) {
   // Method 1: UAC split-token linked standard-user token (preferred on interactive admin sessions).
   if (TryAcquireLinkedNonElevatedPrimaryToken(out IntPtr linkedToken)) {
    try {
     if (VerifyTokenIsNonElevatedMedium(linkedToken, requireElevationZero: true, requireSameUser: true)) {
      string ver = RunWithPrimaryTokenCaptureStdout(linkedToken, full, "--version", timeoutMs);
      if (!string.IsNullOrWhiteSpace(ver)) return ver;
     }
    } finally {
     CloseHandle(linkedToken);
    }
   }

   // Method 2: Windows SAFER NormalUser token explicitly lowered to Medium IL (works without split token).
   if (TryAcquireSaferMediumPrimaryToken(out IntPtr saferToken)) {
    try {
     if (VerifyTokenIsNonElevatedMedium(saferToken, requireElevationZero: false, requireSameUser: true)) {
      return RunWithPrimaryTokenCaptureStdout(saferToken, full, "--version", timeoutMs);
     }
    } finally {
     CloseHandle(saferToken);
    }
   }
   return null;
  }

  static bool TryAcquireLinkedNonElevatedPrimaryToken(out IntPtr primaryToken) {
   primaryToken = IntPtr.Zero;
   IntPtr selfToken = IntPtr.Zero;
   IntPtr buf = IntPtr.Zero;
   try {
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, out selfToken)) return false;
    buf = Marshal.AllocHGlobal(IntPtr.Size);
    if (!GetTokenInformation(selfToken, TokenLinkedTokenClass, buf, IntPtr.Size, out _)) return false;
    IntPtr linked = Marshal.ReadIntPtr(buf);
    if (linked == IntPtr.Zero) return false;
    try {
     return DuplicateTokenEx(linked, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
      IntPtr.Zero, SecurityImpersonation, TokenPrimary, out primaryToken);
    } finally {
     CloseHandle(linked);
    }
   } catch {
    if (primaryToken != IntPtr.Zero) { CloseHandle(primaryToken); primaryToken = IntPtr.Zero; }
    return false;
   } finally {
    if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
    if (selfToken != IntPtr.Zero) CloseHandle(selfToken);
   }
  }

  static bool TryAcquireSaferMediumPrimaryToken(out IntPtr primaryToken) {
   primaryToken = IntPtr.Zero;
   IntPtr level = IntPtr.Zero;
   IntPtr saferToken = IntPtr.Zero;
   IntPtr medSid = IntPtr.Zero;
   IntPtr tmlBuf = IntPtr.Zero;
   try {
    if (!SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, out level, IntPtr.Zero)) return false;
    if (!SaferComputeTokenFromLevel(level, IntPtr.Zero, out saferToken, 0, IntPtr.Zero)) return false;
    if (!ConvertStringSidToSidW("S-1-16-8192", out medSid)) return false;
    var tml = new TOKEN_MANDATORY_LABEL {
     Label = new SID_AND_ATTRIBUTES { Sid = medSid, Attributes = SE_GROUP_INTEGRITY }
    };
    int sz = Marshal.SizeOf<TOKEN_MANDATORY_LABEL>();
    tmlBuf = Marshal.AllocHGlobal(sz);
    Marshal.StructureToPtr(tml, tmlBuf, false);
    if (!SetTokenInformation(saferToken, TokenIntegrityLevelClass, tmlBuf, sz)) return false;
    primaryToken = saferToken;
    saferToken = IntPtr.Zero;
    return true;
   } catch {
    return false;
   } finally {
    if (tmlBuf != IntPtr.Zero) Marshal.FreeHGlobal(tmlBuf);
    if (medSid != IntPtr.Zero) LocalFree(medSid);
    if (saferToken != IntPtr.Zero) CloseHandle(saferToken);
    if (level != IntPtr.Zero) SaferCloseLevel(level);
   }
  }

  internal static bool VerifyTokenIsNonElevatedMedium(IntPtr token, bool requireElevationZero, bool requireSameUser) {
   if (token == IntPtr.Zero) return false;
   IntPtr adminSid = IntPtr.Zero;
   try {
    // 1. Mandatory Integrity Level MUST be Medium (0x2000) or lower.
    if (!TryGetTokenInfoBuffer(token, TokenIntegrityLevelClass, out IntPtr ilBuf, out int ilLen) || ilLen < IntPtr.Size) return false;
    try {
     IntPtr sid = Marshal.ReadIntPtr(ilBuf);
     if (sid == IntPtr.Zero) return false;
     IntPtr cntPtr = GetSidSubAuthorityCount(sid);
     if (cntPtr == IntPtr.Zero) return false;
     byte cnt = Marshal.ReadByte(cntPtr);
     if (cnt == 0) return false;
     IntPtr ridPtr = GetSidSubAuthority(sid, (uint)(cnt - 1));
     if (ridPtr == IntPtr.Zero) return false;
     uint rid = unchecked((uint)Marshal.ReadInt32(ridPtr));
     if (rid > SECURITY_MANDATORY_MEDIUM_RID) return false;
    } finally {
     Marshal.FreeHGlobal(ilBuf);
    }

    // 2. When required (linked UAC token), TokenIsElevated MUST be 0.
    if (requireElevationZero) {
     if (!TryGetTokenInfoBuffer(token, TokenElevationClass, out IntPtr elBuf, out int elLen) || elLen < 4) return false;
     try {
      if (Marshal.ReadInt32(elBuf) != 0) return false;
     } finally {
      Marshal.FreeHGlobal(elBuf);
     }
    }

    // 3. BUILTIN\Administrators (S-1-5-32-544) MUST NOT be enabled in TokenGroups.
    if (!ConvertStringSidToSidW("S-1-5-32-544", out adminSid)) return false;
    if (!TryGetTokenInfoBuffer(token, TokenGroupsClass, out IntPtr grpBuf, out int grpLen) || grpLen < 4) return false;
    try {
     int count = Marshal.ReadInt32(grpBuf);
     int offset = IntPtr.Size; // 8-byte aligned SID_AND_ATTRIBUTES array on x64
     int entrySize = Marshal.SizeOf<SID_AND_ATTRIBUTES>();
     if (count < 0 || (long)offset + (long)count * entrySize > grpLen) return false;
     for (int i = 0; i < count; i++) {
      IntPtr entryPtr = IntPtr.Add(grpBuf, offset + i * entrySize);
      IntPtr gSid = Marshal.ReadIntPtr(entryPtr);
      uint attrs = unchecked((uint)Marshal.ReadInt32(entryPtr, IntPtr.Size));
      if (gSid != IntPtr.Zero && (attrs & SE_GROUP_ENABLED) != 0 && EqualSid(gSid, adminSid)) {
       return false;
      }
     }
    } finally {
     Marshal.FreeHGlobal(grpBuf);
    }

    // 4. Child token MUST match current process user SID (never impersonate another user).
    if (requireSameUser) {
     IntPtr selfToken = IntPtr.Zero;
     if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, out selfToken)) return false;
     try {
      if (!TryGetTokenInfoBuffer(selfToken, TokenUserClass, out IntPtr uSelf, out int uSelfLen) || uSelfLen < IntPtr.Size) return false;
      try {
       if (!TryGetTokenInfoBuffer(token, TokenUserClass, out IntPtr uChild, out int uChildLen) || uChildLen < IntPtr.Size) return false;
       try {
        IntPtr s1 = Marshal.ReadIntPtr(uSelf);
        IntPtr s2 = Marshal.ReadIntPtr(uChild);
        if (s1 == IntPtr.Zero || s2 == IntPtr.Zero || !EqualSid(s1, s2)) return false;
       } finally {
        Marshal.FreeHGlobal(uChild);
       }
      } finally {
       Marshal.FreeHGlobal(uSelf);
      }
     } finally {
      CloseHandle(selfToken);
     }
    }
    return true;
   } catch {
    return false;
   } finally {
    if (adminSid != IntPtr.Zero) LocalFree(adminSid);
   }
  }

  static bool TryGetTokenInfoBuffer(IntPtr token, int infoClass, out IntPtr buffer, out int length) {
   buffer = IntPtr.Zero;
   length = 0;
   GetTokenInformation(token, infoClass, IntPtr.Zero, 0, out int needed);
   if (needed <= 0 || needed > 1024 * 1024) return false;
   IntPtr mem = Marshal.AllocHGlobal(needed);
   if (!GetTokenInformation(token, infoClass, mem, needed, out int retLen)) {
    Marshal.FreeHGlobal(mem);
    return false;
   }
   buffer = mem;
   length = retLen;
   return true;
  }

  static string RunWithPrimaryTokenCaptureStdout(IntPtr primaryToken, string fullPath, string args, int timeoutMs) {
   IntPtr hRead = IntPtr.Zero;
   IntPtr hWrite = IntPtr.Zero;
   SafeFileHandle readSafe = null;
   IntPtr hJob = IntPtr.Zero;
   IntPtr attrList = IntPtr.Zero;
   IntPtr handleArrayBuf = IntPtr.Zero;
   bool attrInitialized = false;
   var pi = new PROCESS_INFORMATION();
   try {
    var sa = new SECURITY_ATTRIBUTES {
     nLength = Marshal.SizeOf<SECURITY_ATTRIBUTES>(),
     lpSecurityDescriptor = IntPtr.Zero,
     bInheritHandle = true
    };
    if (!CreatePipe(out hRead, out hWrite, ref sa, 0)) return null;
    if (!SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0)) return null;

    IntPtr attrSize = IntPtr.Zero;
    InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSize);
    if (attrSize == IntPtr.Zero) return null;
    attrList = Marshal.AllocHGlobal(attrSize);
    if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref attrSize)) return null;
    attrInitialized = true;

    handleArrayBuf = Marshal.AllocHGlobal(IntPtr.Size);
    Marshal.WriteIntPtr(handleArrayBuf, hWrite);
    if (!UpdateProcThreadAttribute(attrList, 0, (IntPtr)PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handleArrayBuf, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) {
     return null;
    }

    hJob = CreateJobObjectW(IntPtr.Zero, null);
    if (hJob != IntPtr.Zero) {
     var jobInfo = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
      BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION {
       LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
      }
     };
     if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, ref jobInfo, (uint)Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())) {
      CloseHandle(hJob);
      hJob = IntPtr.Zero;
     }
    }

    var siEx = new STARTUPINFOEX {
     StartupInfo = new STARTUPINFO {
      cb = Marshal.SizeOf<STARTUPINFOEX>(),
      dwFlags = STARTF_USESTDHANDLES,
      hStdOutput = hWrite,
      hStdError = IntPtr.Zero,
      hStdInput = IntPtr.Zero
     },
     lpAttributeList = attrList
    };
    var cmdLine = new StringBuilder("\"" + fullPath + "\"" + (string.IsNullOrEmpty(args) ? "" : " " + args));
    bool started = CreateProcessAsUserW(
     primaryToken, fullPath, cmdLine, IntPtr.Zero, IntPtr.Zero, true,
     EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_SUSPENDED, IntPtr.Zero, Environment.SystemDirectory,
     ref siEx, out pi);
    if (!started) return null;

    if (hJob != IntPtr.Zero && !AssignProcessToJobObject(hJob, pi.hProcess)) {
     CloseHandle(hJob);
     hJob = IntPtr.Zero;
    }
    if (ResumeThread(pi.hThread) == uint.MaxValue) {
     if (hJob != IntPtr.Zero) TerminateJobObject(hJob, 1);
     else TerminateProcess(pi.hProcess, 1);
     WaitForSingleObject(pi.hProcess, 1500);
     return null;
    }

    // Close child write end in parent immediately so ReadFile sees EOF once child exits.
    CloseHandle(hWrite);
    hWrite = IntPtr.Zero;

    readSafe = new SafeFileHandle(hRead, ownsHandle: true);
    hRead = IntPtr.Zero;
    bool gotRef = false;
    readSafe.DangerousAddRef(ref gotRef);
    Task<string> readTask;
    try {
     readTask = Task.Run(() => {
      try {
       var ms = new MemoryStream(256);
       byte[] chunk = new byte[512];
       IntPtr rawRead = readSafe.DangerousGetHandle();
       while (ms.Length < 4096) {
        if (!ReadFile(rawRead, chunk, (uint)Math.Min(chunk.Length, 4096 - (int)ms.Length), out uint read, IntPtr.Zero) || read == 0) {
         break;
        }
        ms.Write(chunk, 0, (int)read);
       }
       return Encoding.UTF8.GetString(ms.ToArray());
      } catch {
       return null;
      } finally {
       if (gotRef) readSafe.DangerousRelease();
      }
     });
    } catch {
     if (gotRef) readSafe.DangerousRelease();
     throw;
    }

    uint wait = WaitForSingleObject(pi.hProcess, (uint)Math.Max(1000, timeoutMs));
    if (wait != WAIT_OBJECT_0) {
     if (hJob != IntPtr.Zero) {
      TerminateJobObject(hJob, 1);
      CloseHandle(hJob);
      hJob = IntPtr.Zero;
     } else {
      TerminateProcess(pi.hProcess, 1);
     }
     WaitForSingleObject(pi.hProcess, 1500);
     if (!readTask.IsCompleted && !readSafe.IsClosed && !readSafe.IsInvalid) {
      try { CancelIoEx(readSafe, IntPtr.Zero); } catch { }
     }
     try { readTask.Wait(300); } catch { }
     return null;
    }
    if (!GetExitCodeProcess(pi.hProcess, out uint exitCode) || exitCode != 0) {
     if (hJob != IntPtr.Zero) {
      CloseHandle(hJob);
      hJob = IntPtr.Zero;
     }
     if (!readTask.IsCompleted && !readSafe.IsClosed && !readSafe.IsInvalid) {
      try { CancelIoEx(readSafe, IntPtr.Zero); } catch { }
     }
     try { readTask.Wait(300); } catch { }
     return null;
    }
    bool readDone = readTask.Wait(1000);
    if (!readDone) {
     if (hJob != IntPtr.Zero) {
      CloseHandle(hJob);
      hJob = IntPtr.Zero;
     }
     if (!readSafe.IsClosed && !readSafe.IsInvalid) {
      try { CancelIoEx(readSafe, IntPtr.Zero); } catch { }
     }
     try { readDone = readTask.Wait(300); } catch { }
    }
    string stdout = readDone && readTask.Status == TaskStatus.RanToCompletion ? readTask.Result : null;
    return ParseCliVersionOutput(stdout);
   } catch {
    return null;
   } finally {
    if (hJob != IntPtr.Zero) CloseHandle(hJob);
    if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
    if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
    if (hWrite != IntPtr.Zero) CloseHandle(hWrite);
    readSafe?.Dispose();
    if (hRead != IntPtr.Zero) CloseHandle(hRead);
    if (attrInitialized) DeleteProcThreadAttributeList(attrList);
    if (attrList != IntPtr.Zero) Marshal.FreeHGlobal(attrList);
    if (handleArrayBuf != IntPtr.Zero) Marshal.FreeHGlobal(handleArrayBuf);
   }
  }

  const uint SAFER_SCOPEID_USER = 2;
  const uint SAFER_LEVELID_NORMALUSER = 0x20000;
  const uint SAFER_LEVEL_OPEN = 1;
  const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
  const uint TOKEN_DUPLICATE = 0x0002;
  const uint TOKEN_QUERY = 0x0008;
  const uint TOKEN_ADJUST_DEFAULT = 0x0080;
  const int TokenUserClass = 1;
  const int TokenGroupsClass = 2;
  const int TokenLinkedTokenClass = 19;
  const int TokenElevationClass = 20;
  const int TokenIntegrityLevelClass = 25;
  const int SecurityImpersonation = 2;
  const int TokenPrimary = 1;
  const uint SE_GROUP_ENABLED = 0x00000004;
  const uint SE_GROUP_INTEGRITY = 0x00000020;
  const uint SECURITY_MANDATORY_MEDIUM_RID = 0x00002000;
  const uint HANDLE_FLAG_INHERIT = 0x00000001;
  const int STARTF_USESTDHANDLES = 0x00000100;
  const int PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002;
  const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
  const uint CREATE_NO_WINDOW = 0x08000000;
  const uint CREATE_SUSPENDED = 0x00000004;
  const uint WAIT_OBJECT_0 = 0x00000000;
  const uint GENERIC_READ = 0x80000000;
  const uint FILE_SHARE_READ = 0x00000001;
  const uint OPEN_EXISTING = 3;
  const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
  const int JobObjectExtendedLimitInformation = 9;
  const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;

  [StructLayout(LayoutKind.Sequential)]
  struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
   public long PerProcessUserTimeLimit;
   public long PerJobUserTimeLimit;
   public uint LimitFlags;
   public UIntPtr MinimumWorkingSetSize;
   public UIntPtr MaximumWorkingSetSize;
   public uint ActiveProcessLimit;
   public UIntPtr Affinity;
   public uint PriorityClass;
   public uint SchedulingClass;
  }

  [StructLayout(LayoutKind.Sequential)]
  struct IO_COUNTERS {
   public ulong ReadOperationCount;
   public ulong WriteOperationCount;
   public ulong OtherOperationCount;
   public ulong ReadTransferCount;
   public ulong WriteTransferCount;
   public ulong OtherTransferCount;
  }

  [StructLayout(LayoutKind.Sequential)]
  struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
   public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
   public IO_COUNTERS IoInfo;
   public UIntPtr ProcessMemoryLimit;
   public UIntPtr JobMemoryLimit;
   public UIntPtr PeakProcessMemoryUsed;
   public UIntPtr PeakJobMemoryUsed;
  }

  [StructLayout(LayoutKind.Sequential)]
  struct SID_AND_ATTRIBUTES {
   public IntPtr Sid;
   public uint Attributes;
  }

  [StructLayout(LayoutKind.Sequential)]
  struct TOKEN_MANDATORY_LABEL {
   public SID_AND_ATTRIBUTES Label;
  }

  [StructLayout(LayoutKind.Sequential)]
  struct SECURITY_ATTRIBUTES {
   public int nLength;
   public IntPtr lpSecurityDescriptor;
   [MarshalAs(UnmanagedType.Bool)] public bool bInheritHandle;
  }

  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct STARTUPINFO {
   public int cb;
   public string lpReserved;
   public string lpDesktop;
   public string lpTitle;
   public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
   public short wShowWindow, cbReserved2;
   public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
  }

  [StructLayout(LayoutKind.Sequential)]
  struct STARTUPINFOEX {
   public STARTUPINFO StartupInfo;
   public IntPtr lpAttributeList;
  }

  [StructLayout(LayoutKind.Sequential)]
  struct PROCESS_INFORMATION {
   public IntPtr hProcess, hThread;
   public int dwProcessId, dwThreadId;
  }

  [DllImport("kernel32.dll")]
  static extern IntPtr GetCurrentProcess();

  [DllImport("advapi32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

  [DllImport("advapi32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, IntPtr TokenInformation, int TokenInformationLength, out int ReturnLength);

  [DllImport("advapi32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool SetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, IntPtr TokenInformation, int TokenInformationLength);

  [DllImport("advapi32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes, int ImpersonationLevel, int TokenType, out IntPtr phNewToken);

  [DllImport("advapi32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool SaferCreateLevel(uint dwScopeId, uint dwLevelId, uint OpenFlags, out IntPtr pLevelHandle, IntPtr lpReserved);

  [DllImport("advapi32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool SaferComputeTokenFromLevel(IntPtr LevelHandle, IntPtr InAccessToken, out IntPtr OutAccessToken, uint dwFlags, IntPtr lpReserved);

  [DllImport("advapi32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool SaferCloseLevel(IntPtr hLevelHandle);

  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool ConvertStringSidToSidW(string StringSid, out IntPtr Sid);

  [DllImport("advapi32.dll")]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool EqualSid(IntPtr pSid1, IntPtr pSid2);

  [DllImport("advapi32.dll")]
  static extern IntPtr GetSidSubAuthorityCount(IntPtr pSid);

  [DllImport("advapi32.dll")]
  static extern IntPtr GetSidSubAuthority(IntPtr pSid, uint nSubAuthority);

  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool CreateProcessAsUserW(
   IntPtr hToken, string lpApplicationName, StringBuilder lpCommandLine,
   IntPtr lpProcessAttributes, IntPtr lpThreadAttributes,
   [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
   uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,
   ref STARTUPINFOEX lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern SafeFileHandle CreateFileW(
   string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes,
   uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);

  [DllImport("kernel32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool SetInformationJobObject(IntPtr hJob, int JobObjectInfoClass, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInfo, uint cbJobObjectInfoLength);

  [DllImport("kernel32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

  [DllImport("kernel32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

  [DllImport("kernel32.dll", SetLastError = true)]
  static extern uint ResumeThread(IntPtr hThread);

  [DllImport("kernel32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool CancelIoEx(SafeFileHandle hFile, IntPtr lpOverlapped);

  [DllImport("kernel32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe, ref SECURITY_ATTRIBUTES lpPipeAttributes, uint nSize);

  [DllImport("kernel32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);

  [DllImport("kernel32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool ReadFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToRead, out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

  [DllImport("kernel32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);

  [DllImport("kernel32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr Attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

  [DllImport("kernel32.dll")]
  static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

  [DllImport("kernel32.dll", SetLastError = true)]
  static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

  [DllImport("kernel32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

  [DllImport("kernel32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

  [DllImport("kernel32.dll", SetLastError = true)]
  [return: MarshalAs(UnmanagedType.Bool)]
  static extern bool CloseHandle(IntPtr hObject);

  [DllImport("kernel32.dll")]
  static extern IntPtr LocalFree(IntPtr hMem);

  internal static string TryParseVersionFromPackageJsonBytes(byte[] bytes) =>
   TryParseJsonStringProperty(bytes, "version");

  internal static string TryParseJsonStringProperty(byte[] bytes, string propertyName) {
   try {
    if (bytes == null || bytes.Length == 0 || string.IsNullOrEmpty(propertyName)) return null;
    ReadOnlySpan<byte> span = bytes;
    if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF) {
     span = span.Slice(3);
    }
    using var doc = JsonDocument.Parse(span.ToArray());
    if (doc.RootElement.ValueKind == JsonValueKind.Object &&
        doc.RootElement.TryGetProperty(propertyName, out var v) &&
        v.ValueKind == JsonValueKind.String) {
     return CleanVersionString(v.GetString());
    }
   } catch { }
   return null;
  }

  static string CleanVersionString(string raw) {
   if (string.IsNullOrWhiteSpace(raw)) return null;
   string trimmed = raw.Trim();
   if (trimmed.Length > 1 && (trimmed[0] == 'v' || trimmed[0] == 'V') && char.IsDigit(trimmed[1])) {
    trimmed = trimmed.Substring(1);
   }
   int plus = trimmed.IndexOf('+');
   if (plus >= 0) trimmed = trimmed.Substring(0, plus);
   return trimmed;
  }

  internal static bool IsSubPath(string rootDir, string childPath) =>
   PatcherIsolation.IsPathWithin(rootDir, childPath);

  static readonly Guid WinTrustActionGenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct WINTRUST_FILE_INFO {
   public uint cbStruct;
   [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
   public IntPtr hFile;
   public IntPtr pgKnownSubject;
  }

  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct WINTRUST_DATA {
   public uint cbStruct;
   public IntPtr pPolicyCallbackData;
   public IntPtr pSIPClientData;
   public uint dwUIChoice;
   public uint fdwRevocationChecks;
   public uint dwUnionChoice;
   public IntPtr pFile;
   public uint dwStateAction;
   public IntPtr hWVTStateData;
   [MarshalAs(UnmanagedType.LPWStr)] public string pwszURLReference;
   public uint dwProvFlags;
   public uint dwUIContext;
   public IntPtr pSignatureSettings;
  }

  [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

  internal const int TrustEBadDigest = unchecked((int)0x80096010);

  static bool IsPeFileForAuthenticode(string filePath) {
   if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) return false;
   string ext = Path.GetExtension(filePath);
   if (string.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase) || string.Equals(ext, ".dll", StringComparison.OrdinalIgnoreCase)) {
    return true;
   }
   if (string.Equals(ext, ".js", StringComparison.OrdinalIgnoreCase) || string.Equals(ext, ".json", StringComparison.OrdinalIgnoreCase)) {
    return false;
   }
   try {
    using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
    if (fs.Length < 64) return false;
    int b0 = fs.ReadByte();
    int b1 = fs.ReadByte();
    return b0 == 0x4D && b1 == 0x5A;
   } catch {
    return false;
   }
  }

  internal static string ParseDistinguishedNameField(string subject, string fieldName) {
   if (string.IsNullOrWhiteSpace(subject) || string.IsNullOrWhiteSpace(fieldName)) return null;
   string needle = fieldName + "=";
   int idx = 0;
   while (idx < subject.Length) {
    int pos = subject.IndexOf(needle, idx, StringComparison.OrdinalIgnoreCase);
    if (pos < 0) return null;
    if (pos > 0 && subject[pos - 1] != ',' && !char.IsWhiteSpace(subject[pos - 1])) {
     idx = pos + needle.Length;
     continue;
    }
    int start = pos + needle.Length;
    if (start >= subject.Length) return null;
    if (subject[start] == '"') {
     int endQ = subject.IndexOf('"', start + 1);
     if (endQ > start + 1) return subject.Substring(start + 1, endQ - start - 1).Trim();
    }
    int endC = subject.IndexOf(',', start);
    string val = (endC >= 0 ? subject.Substring(start, endC - start) : subject.Substring(start)).Trim().Trim('"');
    if (!string.IsNullOrWhiteSpace(val)) return val;
    idx = start;
   }
   return null;
  }

  internal static string TryReadAuthenticodePublisher(string filePath) {
   if (string.IsNullOrWhiteSpace(filePath)) return null;
   try {
#pragma warning disable SYSLIB0057
    using var cert = System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(filePath);
#pragma warning restore SYSLIB0057
    string subject = cert?.Subject;
    if (string.IsNullOrWhiteSpace(subject)) return null;
    return ParseDistinguishedNameField(subject, "CN") ?? ParseDistinguishedNameField(subject, "O");
   } catch {
    return null;
   }
  }

  static int VerifyWinTrustFileHandle(string full, SafeFileHandle existingHandle) {
   IntPtr filePtr = IntPtr.Zero;
   var wtd = new WINTRUST_DATA();
   bool gotRef = false;
   try {
    IntPtr rawHandle = IntPtr.Zero;
    if (existingHandle != null) {
     existingHandle.DangerousAddRef(ref gotRef);
     rawHandle = existingHandle.DangerousGetHandle();
    }
    var fileInfo = new WINTRUST_FILE_INFO {
     cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
     pcwszFilePath = full,
     hFile = rawHandle,
     pgKnownSubject = IntPtr.Zero
    };
    filePtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_FILE_INFO>());
    Marshal.StructureToPtr(fileInfo, filePtr, false);

    wtd = new WINTRUST_DATA {
     cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
     dwUIChoice = 2, // WTD_UI_NONE
     fdwRevocationChecks = 0, // WTD_REVOKE_NONE
     dwUnionChoice = 1, // WTD_CHOICE_FILE
     pFile = filePtr,
     dwStateAction = 1, // WTD_STATEACTION_VERIFY
     dwProvFlags = 0x00001010 // WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE (never stall offline)
    };
    return WinVerifyTrust(IntPtr.Zero, WinTrustActionGenericVerifyV2, ref wtd);
   } finally {
    if (wtd.hWVTStateData != IntPtr.Zero) {
     wtd.dwStateAction = 2; // WTD_STATEACTION_CLOSE
     try { WinVerifyTrust(IntPtr.Zero, WinTrustActionGenericVerifyV2, ref wtd); } catch { }
    }
    if (filePtr != IntPtr.Zero) {
     try { Marshal.DestroyStructure<WINTRUST_FILE_INFO>(filePtr); } catch { }
     Marshal.FreeCoTaskMem(filePtr);
    }
    if (gotRef) existingHandle.DangerousRelease();
   }
  }

  internal static (PatchSignatureState State, string Detail, string Publisher, int HResult) InspectAuthenticodeDetailed(string filePath) {
   if (!IsPeFileForAuthenticode(filePath)) {
    return (PatchSignatureState.NotApplicable, null, null, 0);
   }
   try {
    string full = Path.GetFullPath(filePath);
    int hr = VerifyWinTrustFileHandle(full, null);
    const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
    const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
    const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
    if (hr == TRUST_E_NOSIGNATURE || hr == TRUST_E_SUBJECT_FORM_UNKNOWN || hr == TRUST_E_PROVIDER_UNKNOWN) {
     return (PatchSignatureState.NotSigned, "Not signed", null, hr);
    }
    string publisher = TryReadAuthenticodePublisher(full);
    if (hr == 0) {
     return (PatchSignatureState.Valid, string.IsNullOrWhiteSpace(publisher) ? "Authenticode Valid" : $"Authenticode Valid ({publisher})", publisher, 0);
    }
    if (hr == TrustEBadDigest) {
     return (PatchSignatureState.InvalidOrTampered, string.IsNullOrWhiteSpace(publisher) ? "Digest mismatch (0x80096010)" : $"Digest mismatch ({publisher}, 0x80096010)", publisher, hr);
    }
    return (PatchSignatureState.InvalidOrTampered, string.IsNullOrWhiteSpace(publisher) ? $"Signature invalid (0x{hr:X8})" : $"Signature invalid ({publisher}, 0x{hr:X8})", publisher, hr);
   } catch (Exception ex) {
    return (PatchSignatureState.NotApplicable, ex.Message, null, 0);
   }
  }
 }
}
