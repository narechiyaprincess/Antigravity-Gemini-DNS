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
using Microsoft.Win32;

namespace AntigravityGeminiDns {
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

 internal static class PatchRuleEvaluator {
  public static RuleEvaluation EvaluateBytesOnly(PatchRule rule, byte[] targetBytes, bool computePredictedBytes = true) {
   if (rule == null) throw new ArgumentNullException(nameof(rule));
   string arch = rule.Kind == PatchKind.BinaryFixedLength ? (DetectPeArchitecture(targetBytes) ?? "unknown") : "JS";
   var res = rule.Kind == PatchKind.BinaryFixedLength
    ? EvaluateBinary(rule, targetBytes, computePredictedBytes)
    : EvaluateText(rule, targetBytes, computePredictedBytes);
   bool sigMatched = res.IsAlreadyPatched || res.Compatible || res.IsPartial;
   return res with { Architecture = arch, SignatureMatched = sigMatched };
  }

  public static RuleEvaluation Evaluate(PatchRule rule, byte[] targetBytes, string detectedVersion, bool computePredictedBytes = true) {
   if (rule == null) throw new ArgumentNullException(nameof(rule));
   var byteEval = EvaluateBytesOnly(rule, targetBytes, computePredictedBytes);
   if (!PatchRuleCatalog.IsVersionCompatible(rule, detectedVersion, out string verNote)) {
    string verCode = string.IsNullOrWhiteSpace(detectedVersion) ? PatcherCodes.UnknownVersion : PatcherCodes.VersionMismatch;
    if (string.IsNullOrWhiteSpace(detectedVersion) && byteEval.SignatureMatched && !byteEval.IsAlreadyPatched) {
     verNote = L.T("Сигнатура найдена, но версия файла не определена (применение заблокировано политикой проверки версии).");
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

  static RuleEvaluation EvaluateBinary(PatchRule rule, byte[] data, bool computePredictedBytes) {
   string peArch = DetectPeArchitecture(data);
   var applicableSites = rule.ByteSites
    .Where(s => string.IsNullOrWhiteSpace(s.Architecture) ||
                string.Equals(s.Architecture, "any", StringComparison.OrdinalIgnoreCase) ||
                (peArch != null && string.Equals(s.Architecture, peArch, StringComparison.OrdinalIgnoreCase)))
    .ToList();

   if (applicableSites.Count == 0) {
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

   foreach (var site in applicableSites) {
    if (!PatchRuleCatalog.TryCompileByteSite(site, out var compiled, out string err)) {
     return new RuleEvaluation(rule, false, false, false, PatcherCodes.InvalidRule, err, ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty);
    }

    var unpatchedMatches = FindMaskMatches(data, compiled.UnpatchedMask, site.PatchOffset, compiled.ExpectedOriginalMask);
    var patchedExactMask = compiled.Replacement.Select(b => (byte?)b).ToArray();
    var patchedMatches = FindMaskMatches(data, compiled.PatchedMask, site.PatchOffset, patchedExactMask);

    if (!site.AllowMultiple && (unpatchedMatches.Count > 1 || patchedMatches.Count > 1)) {
     siteDiags.Add(new PatchSiteDiagnostic(site.SiteId, PatchSiteMatchState.Ambiguous, unpatchedMatches.Count, patchedMatches.Count));
     ambiguousSiteId ??= site.SiteId;
     continue;
    }

    if (unpatchedMatches.Count > 0 && patchedMatches.Count > 0) {
     siteDiags.Add(new PatchSiteDiagnostic(site.SiteId, PatchSiteMatchState.Mixed, unpatchedMatches.Count, patchedMatches.Count));
     mixedSiteId ??= site.SiteId;
     continue;
    }

    if (unpatchedMatches.Count > 0) {
     unpatchedSiteHits++;
     siteDiags.Add(new PatchSiteDiagnostic(site.SiteId, PatchSiteMatchState.Unpatched, unpatchedMatches.Count, 0));
     foreach (int matchStart in unpatchedMatches) {
      int editOffset = matchStart + site.PatchOffset;
      byte[] actualOriginal = new byte[compiled.Replacement.Length];
      Buffer.BlockCopy(data, editOffset, actualOriginal, 0, actualOriginal.Length);
      edits.Add(new PatchEditAction(site.SiteId, editOffset, actualOriginal, compiled.Replacement));
      hunks.Add(new PatchDiffHunk(
       site.SiteId,
       editOffset,
       actualOriginal.Length,
       FormatHexPreview(actualOriginal),
       FormatHexPreview(compiled.Replacement)
      ));
     }
    } else if (patchedMatches.Count > 0) {
     patchedSiteHits++;
     siteDiags.Add(new PatchSiteDiagnostic(site.SiteId, PatchSiteMatchState.Patched, 0, patchedMatches.Count));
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

   if (unpatchedSiteHits == 0 && patchedSiteHits == applicableSites.Count) {
    return new RuleEvaluation(rule, true, true, false, PatcherCodes.AlreadyPatched,
     L.T("Региональное ограничение снято."),
     ImmutableArray<PatchEditAction>.Empty, data, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: diagsImmutable);
   }

   if (unpatchedSiteHits == 0 && patchedSiteHits > 0) {
    return new RuleEvaluation(rule, false, false, true, PatcherCodes.PartialPatchDetected,
     L.T("Файл пропатчен частично; требуется восстановление или перепроверка."),
     ImmutableArray<PatchEditAction>.Empty, null, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: diagsImmutable);
   }

   if (unpatchedSiteHits != applicableSites.Count) {
    string missNote = PatcherMessages.NoVerifiedRuleMessage;
    if (unpatchedSiteHits > 0) {
     var missingIds = siteDiags.Where(d => d.State == PatchSiteMatchState.Missing).Select(d => d.SiteId).ToArray();
     missNote = L.F("Совпало участков: {0}/{1} (изменено в сборке: {2}). Применение заблокировано.", unpatchedSiteHits, applicableSites.Count, string.Join(", ", missingIds));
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

    string patchedNeedle = string.IsNullOrEmpty(tr.PatchedMarker) ? tr.ReplaceText : tr.PatchedMarker;
    var replacePositions = FindStringPositions(text, patchedNeedle)
     .Where(rp => !searchHits.Any(sp => rp >= sp.Index && rp < sp.Index + sp.Length))
     .ToList();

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
     L.T("Региональное ограничение снято."),
     ImmutableArray<PatchEditAction>.Empty, data, ImmutableArray<PatchDiffHunk>.Empty, SiteDiagnostics: textDiagsImmutable);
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

   var sb = new StringBuilder(text.Length);
   var hunks = new List<PatchDiffHunk>();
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
   byte[] predicted;
   if (hasBom) {
    predicted = new byte[3 + bodyBytes.Length];
    predicted[0] = 0xEF; predicted[1] = 0xBB; predicted[2] = 0xBF;
    Buffer.BlockCopy(bodyBytes, 0, predicted, 3, bodyBytes.Length);
   } else {
    predicted = bodyBytes;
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

  static List<int> FindMaskMatches(byte[] data, byte?[] mask, int patchOffset, byte?[] expectedSliceMask) {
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

   ReadOnlySpan<byte> dataSpan = data;
   ReadOnlySpan<byte> anchorSpan = anchor;
   int searchPos = bestStart;
   int maxAnchorStart = data.Length - len + bestStart;

   while (searchPos <= maxAnchorStart) {
    int rel = dataSpan.Slice(searchPos, maxAnchorStart - searchPos + bestLen).IndexOf(anchorSpan);
    if (rel < 0) break;
    int anchorPos = searchPos + rel;
    int candStart = anchorPos - bestStart;

    bool match = true;
    for (int j = 0; j < len; j++) {
     if (mask[j].HasValue && data[candStart + j] != mask[j].Value) {
      match = false;
      break;
     }
    }
    if (match) {
     for (int k = 0; k < expectedSliceMask.Length; k++) {
      if (expectedSliceMask[k].HasValue && data[candStart + patchOffset + k] != expectedSliceMask[k].Value) {
       match = false;
       break;
      }
     }
    }
    if (match) hits.Add(candStart);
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
    builder.Add(ScanTarget(desc.Id, options));
   }
   return builder.ToImmutable();
  }

  public static PatchTargetStatus ScanTarget(PatchTargetId targetId, PatchScanOptions options = null) =>
   ScanTargetCore(targetId, options, inspectAdditionalCopies: true);

  internal static bool IsIdeHubCliPath(PatchTargetId targetId, string path) =>
   targetId == PatchTargetId.CliAgy && !string.IsNullOrWhiteSpace(path) &&
   path.IndexOf(@"\.gemini\", StringComparison.OrdinalIgnoreCase) >= 0;

  internal static bool IsAutoDiscoveredPath(PatchTargetId targetId, string candidatePath) {
   if (string.IsNullOrWhiteSpace(candidatePath)) return false;
   try {
    string canon = Path.GetFullPath(candidatePath.Trim().Trim('"', '\''));
    var discovered = DiscoverTarget(targetId, new PatchScanOptions { IncludeHostPaths = true });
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

  static ImmutableArray<PatchCopyStatus> InspectAdditionalCopies(PatchTargetId targetId, ImmutableArray<string> additionalPaths, PatchScanOptions options) {
   if (additionalPaths.IsDefaultOrEmpty || additionalPaths.Length == 0) return ImmutableArray<PatchCopyStatus>.Empty;
   var list = ImmutableArray.CreateBuilder<PatchCopyStatus>(additionalPaths.Length);
   foreach (string extra in additionalPaths) {
    if (string.IsNullOrWhiteSpace(extra)) continue;
    bool isIdeHub = IsIdeHubCliPath(targetId, extra);
    try {
     var subOpts = new PatchScanOptions {
      FixtureRoot = options.FixtureRoot,
      VaultRoot = options.VaultRoot,
      PendingRoot = options.PendingRoot,
      ReceiptRoot = options.ReceiptRoot,
      IncludeHostPaths = options.IncludeHostPaths,
      Catalog = options.Catalog,
      TargetPathOverride = extra,
      CallerUserProfileOverride = options.CallerUserProfileOverride
     };
     var sub = ScanTargetCore(targetId, subOpts, inspectAdditionalCopies: false);
     list.Add(new PatchCopyStatus(extra, sub.State, sub.Version, sub.CanApply, sub.CanRestore, sub.RequiresElevation, isIdeHub));
    } catch {
     list.Add(new PatchCopyStatus(extra, PatchState.RecoveryNeeded, null, CanApply: false, CanRestore: false, RequiresElevation: false, IsIdeHub: isIdeHub));
    }
   }
   return list.ToImmutable();
  }

  static PatchTargetStatus ScanTargetCore(PatchTargetId targetId, PatchScanOptions options, bool inspectAdditionalCopies) {
   options ??= new PatchScanOptions();
   var desc = PatchTargetCatalog.Get(targetId);
   var catalog = options.Catalog ?? PatchRuleCatalog.BuiltIn;
   var discovered = DiscoverTarget(targetId, options);
   string effectiveVault = PatchJournal.ResolveEffectiveVaultRoot(options.VaultRoot, discovered.Path, options.CallerUserProfileOverride);
   var journal = new PatchJournal(effectiveVault);

   // Check patcher-specific pending elevation latch first (scoped to this target when recorded).
   var pendingState = PatcherPendingLatch.Inspect(options.PendingRoot, options.ReceiptRoot ?? journal.ReceiptsDirectory, targetId: targetId);

   var additionalCopies = inspectAdditionalCopies
    ? InspectAdditionalCopies(targetId, discovered.AdditionalPaths, options)
    : ImmutableArray<PatchCopyStatus>.Empty;

   if (discovered.ReparseErrorPath != null) {
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.IncompatibleVersion, PatcherMessages.StateLabel(PatchState.IncompatibleVersion),
     null, null, null, null, 0, false, false, false, null,
     PatcherCodes.SymlinkOrReparseRejected,
     L.F("Обнаружена небезопасная символическая ссылка или точка повторной обработки: {0}", discovered.ReparseErrorPath),
     PatcherMessages.ServerLimitationNote,
     ImmutableArray<PatchRuleSummary>.Empty,
     AdditionalPaths: discovered.AdditionalPaths,
     IsCustomPath: discovered.IsCustomPath
    );
   }

   if (discovered.Path == null) {
    var rules = catalog.ForTarget(targetId).Select(r => new PatchRuleSummary(r.Id, r.DisplayNameFor(L.En), r.DescriptionFor(L.En), false, PatcherMessages.StateLabel(PatchState.NotInstalled))).ToImmutableArray();
    string msg = discovered.MissingCustomPath != null
     ? L.F("Выбранный вручную файл не найден: {0}", discovered.MissingCustomPath)
     : L.F("{0} не найден в разрешённых папках установки.", desc.DisplayName);
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.NotInstalled, PatcherMessages.StateLabel(PatchState.NotInstalled),
     discovered.MissingCustomPath, null, null, null, 0, false, false, false, null,
     PatcherCodes.NotInstalled,
     msg,
     PatcherMessages.ServerLimitationNote,
     rules,
     AdditionalPaths: discovered.AdditionalPaths,
     IsCustomPath: discovered.IsCustomPath
    );
   }

   byte[] targetBytes;
   string currentSha;
   try {
    targetBytes = PatcherNativeIo.ReadAllBytesSafe(discovered.Path, out currentSha);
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
   try {
    entry = journal.FindEntryReadOnly(discovered.Path);
   } catch {
    journalCorrupt = true;
   }

   bool hasBackup = entry != null && journal.HasVerifiedBackup(entry.OrigHash);
   string vaultBackupSha = hasBackup ? entry.OrigHash : null;

   PatchSignatureState sigState = PatchSignatureState.NotApplicable;
   string sigDetail = desc.IsElectronJs ? "JS script (Authenticode N/A)" : null;
   string sigPublisher = null;
   int sigHr = 0;
   bool sigInspected = desc.IsElectronJs;
   if (!desc.IsElectronJs && inspectAdditionalCopies) {
    (sigState, sigDetail, sigPublisher, sigHr) = InspectAuthenticodeDetailed(discovered.Path);
    sigInspected = true;
   }

   string effectiveVer = discovered.Version;
   string effectiveVerSource = discovered.VersionSource;
   if (string.IsNullOrWhiteSpace(effectiveVer) && targetId == PatchTargetId.CliAgy && options.IncludeHostPaths) {
    string hostVer = TryReadTwinCliManifestVersion(discovered.Path, targetBytes, currentSha: currentSha, callerUserProfileOverride: options.CallerUserProfileOverride);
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
   if (string.IsNullOrWhiteSpace(effectiveVer) && targetId == PatchTargetId.CliAgy && options.IncludeHostPaths) {
    if (!sigInspected) {
     (sigState, sigDetail, sigPublisher, sigHr) = InspectAuthenticodeDetailed(discovered.Path);
     sigInspected = true;
    }
    if (sigState == PatchSignatureState.Valid) {
     string cliVer = TryReadSignedCliVersion(discovered.Path, sigState, targetBytes);
     if (!string.IsNullOrWhiteSpace(cliVer)) {
      effectiveVer = cliVer;
      effectiveVerSource = "SignedCliVersion";
     }
    }
   }

   // Evaluate all rules for this target without allocating full predicted output buffers during scan.
   var evaluations = catalog.ForTarget(targetId)
    .Select(r => PatchRuleEvaluator.Evaluate(r, targetBytes, effectiveVer, computePredictedBytes: false))
    .ToList();
   bool anySigMatched = evaluations.Any(e => e.SignatureMatched);

   var summaries = evaluations.Select(ev => new PatchRuleSummary(
    ev.Rule.Id,
    ev.Rule.DisplayNameFor(L.En),
    ev.Rule.DescriptionFor(L.En),
    ev.Compatible && !ev.IsPartial,
    ev.Note ?? "",
    ev.SiteDiagnostics
   )).ToImmutableArray();

   // Unresolved patcher UAC latch or interrupted Applying/Restoring phase demands recovery first.
   if (pendingState == PatcherPendingLatch.LatchState.Unresolved || journalCorrupt ||
       (entry != null && (entry.Phase == "Applying" || entry.Phase == "Restoring" || entry.Phase == "Failed"))) {
    return new PatchTargetStatus(
     targetId, desc.DisplayName, PatchState.RecoveryNeeded, PatcherMessages.StateLabel(PatchState.RecoveryNeeded),
     discovered.Path, effectiveVer, effectiveVerSource, currentSha, targetBytes.LongLength,
     writable, needsElevation, hasBackup, entry?.RuleId,
     pendingState == PatcherPendingLatch.LatchState.Unresolved ? PatcherCodes.PendingOperationUnresolved : (entry?.LastErrorCode ?? PatcherCodes.VaultCasMismatch),
     L.T("Прошлая операция патчера не завершена; используйте восстановление."),
     PatcherMessages.ServerLimitationNote,
     summaries, sigState, sigDetail, discovered.AdditionalPaths,
     targetArch, anySigMatched, PatchExternalBackupState.None, null, vaultBackupSha, discovered.IsCustomPath,
     SignaturePublisher: sigPublisher, AdditionalCopies: additionalCopies
    );
   }

   // Any rule showing partial patch indicates interrupted, legacy-partial, or drifted state,
   // unless another verified rule for this target matched cleanly (e.g. version-specific sibling rule).
   bool hasCleanRuleMatch = evaluations.Any(e => e.IsAlreadyPatched || (e.Compatible && !e.IsPartial));
   var partial = hasCleanRuleMatch ? null : evaluations.FirstOrDefault(e => e.IsPartial);
   if (partial != null) {
    bool isOwnLegacyPartial = hasBackup && entry != null && entry.Phase == "Patched" &&
     string.Equals(currentSha, entry.PatchedHash, StringComparison.OrdinalIgnoreCase);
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
    if (!string.Equals(currentSha, entry.PatchedHash, StringComparison.OrdinalIgnoreCase)) {
     if (!string.Equals(currentSha, entry.OrigHash, StringComparison.OrdinalIgnoreCase)) {
      staleVaultBackupSha = vaultBackupSha;
      staleJournalVersion = entry.Version;
      updatedSinceLastPatch = true;
      hasBackup = false;
      vaultBackupSha = null;
      bool externallyPatchedNewBuild = evaluations.Any(e => e.IsAlreadyPatched);
      bool cleanUpdatedBuild = evaluations.Any(e => e.Compatible && !e.IsAlreadyPatched && !e.IsPartial);
      if (!externallyPatchedNewBuild && !cleanUpdatedBuild) {
       return new PatchTargetStatus(
        targetId, desc.DisplayName, PatchState.StaleAfterUpdate, PatcherMessages.StateLabel(PatchState.StaleAfterUpdate),
        discovered.Path, effectiveVer, effectiveVerSource, currentSha, targetBytes.LongLength,
        writable, needsElevation, false, entry.RuleId,
        PatcherCodes.StaleAfterUpdate,
        L.T("Файл изменился после установки патча (вероятно, после обновления приложения). Откат заблокирован во избежание повреждения новой сборки."),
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
     string patchedMsg = hasBackup
      ? L.T("Подтверждённый патч применён и проверен по SHA-256.")
      : L.T("Патч применён, но резервная копия в хранилище AGDNS отсутствует — откат недоступен.");
     return new PatchTargetStatus(
      targetId, desc.DisplayName, PatchState.Patched, PatcherMessages.StateLabel(PatchState.Patched),
      discovered.Path, effectiveVer, effectiveVerSource, currentSha, targetBytes.LongLength,
      writable, needsElevation, hasBackup, entry.RuleId,
      PatcherCodes.AlreadyPatched,
      patchedMsg,
      PatcherMessages.ServerLimitationNote,
      summaries, effectiveSigState, effectiveSigDetail, discovered.AdditionalPaths,
      targetArch, true, extStateP, extPathP, vaultBackupSha, discovered.IsCustomPath,
      SignaturePublisher: effectivePublisher, AdditionalCopies: additionalCopies
     );
    }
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
     var evals = catalog.ForTarget(targetId).Select(r => PatchRuleEvaluator.EvaluateBytesOnly(r, bakBytes)).ToList();
     if (currentState == PatchState.ExternalPatch || currentState == PatchState.Patched) {
      if (evals.Any(ev => ev.Compatible && !ev.IsAlreadyPatched && ev.PredictedBytes != null &&
                          string.Equals(PatcherNativeIo.Sha256Hex(ev.PredictedBytes), currentSha, StringComparison.OrdinalIgnoreCase))) {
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

  public static bool ResolveUserTargetPath(PatchTargetId targetId, string rawInput, out string resolvedPath, out string error) {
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
   string full;
   try {
    full = Path.GetFullPath(cleaned);
   } catch (Exception ex) {
    error = ex.Message;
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
    // Convenience: if the user selected the main Electron launcher (Antigravity.exe / Antigravity IDE.exe),
    // try resolving the real target binary/script inside its installation directory.
    string leaf = Path.GetFileName(full);
    if ((targetId == PatchTargetId.Antigravity || targetId == PatchTargetId.AntigravityIde) &&
        (string.Equals(leaf, "Antigravity.exe", StringComparison.OrdinalIgnoreCase) ||
         string.Equals(leaf, "Antigravity IDE.exe", StringComparison.OrdinalIgnoreCase))) {
     string parentDir = Path.GetDirectoryName(full);
     if (!string.IsNullOrEmpty(parentDir) && TryResolveFromInstallDirectory(targetId, parentDir, out resolvedPath, out error)) {
      return true;
     }
     if (!string.IsNullOrEmpty(error)) return false;
    }
    string expected = Path.GetFileName(PatchTargetCatalog.Get(targetId).RelativeBinaryHint);
    error = L.F("Ожидается файл {0}.", expected);
    return false;
   }

   if (Directory.Exists(full)) {
    if (TryResolveFromInstallDirectory(targetId, full, out resolvedPath, out error)) {
     return true;
    }
    if (!string.IsNullOrEmpty(error)) return false;
    string expected = Path.GetFileName(PatchTargetCatalog.Get(targetId).RelativeBinaryHint);
    error = L.F("В выбранной папке не найден файл {0}.", expected);
    return false;
   }

   error = L.F("Выбранный путь не найден: {0}", full);
   return false;
  }

  static bool TryResolveFromInstallDirectory(PatchTargetId targetId, string rootDir, out string resolvedPath, out string error) {
   resolvedPath = null;
   error = null;
   string[] rels = targetId switch {
    PatchTargetId.Antigravity => new[] {
     @"resources\bin\language_server.exe",
     @"resources\bin\language_server_windows_x64.exe",
     @"resources\app\extensions\antigravity\bin\language_server_windows_x64.exe",
     "language_server.exe",
     "language_server_windows_x64.exe"
    },
    PatchTargetId.AntigravityIde => new[] {
     @"resources\app\out\main.js",
     @"resources\app\main.js",
     @"out\main.js",
     "main.js"
    },
    PatchTargetId.CliAgy => new[] {
     "agy.exe",
     @"bin\agy.exe",
     @"resources\bin\agy.exe",
     @".gemini\bin\agy.exe"
    },
    _ => Array.Empty<string>()
   };
   foreach (string rel in rels) {
    string cand = Path.GetFullPath(Path.Combine(rootDir, rel));
    if (!IsSubPath(rootDir, cand)) continue;
    if (PathSegmentExistsOrReparse(cand, out bool hadReparse, out _)) {
     resolvedPath = cand;
     return true;
    }
    if (hadReparse) {
     error = L.F("Отклонён небезопасный путь (reparse point): {0}", cand);
     return false;
    }
   }
   return false;
  }

  internal static DiscoveredTarget DiscoverTarget(PatchTargetId targetId, PatchScanOptions options) {
   var candidates = new List<(string FilePath, string AllowRoot, string RegistryVersion)>();

   if (!string.IsNullOrWhiteSpace(options.FixtureRoot)) {
    string fixRoot = Path.GetFullPath(options.FixtureRoot);
    try {
     if (Directory.Exists(fixRoot)) {
      PatcherNativeIo.VerifyNoReparseInPath(fixRoot, allowMissingTail: false);
     }
    } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
     return new DiscoveredTarget(targetId, null, null, null, fixRoot);
    }

    foreach (string rel in FixtureRelativeCandidates(targetId)) {
     string full = Path.GetFullPath(Path.Combine(fixRoot, rel));
     if (IsSubPath(fixRoot, full)) {
      candidates.Add((full, fixRoot, null));
     }
    }
   }

   if (options.IncludeHostPaths) {
    AddHostCandidates(targetId, candidates, options.CallerUserProfileOverride);
   }

   // Deduplicate candidates by canonical path while preserving non-empty RegistryVersion from later uninstall-key entries.
   var dedupOrder = new List<string>();
   var dedupMap = new Dictionary<string, (string FilePath, string AllowRoot, string RegistryVersion)>(StringComparer.OrdinalIgnoreCase);
   foreach (var cand in candidates) {
    string full;
    try { full = Path.GetFullPath(cand.FilePath); } catch { continue; }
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
     PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: false);
     if (!File.Exists(full)) continue;

     var (ver, verSource) = DetectVersion(targetId, full, cand.AllowRoot, cand.RegistryVersion);
     found.Add((full, ver, verSource));
    } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
     reparseHit ??= full;
    } catch {
     // Ignore unreadable or transient probe candidates and continue checking allowlist.
    }
   }

   if (found.Count > 0) {
    PatchJournalDocument journalDoc = null;
    try { journalDoc = new PatchJournal(options.VaultRoot).ReadReadOnly(); } catch { }
    PatchJournalDocument userJournalDoc = null;
    if (string.IsNullOrWhiteSpace(options.VaultRoot) && Directory.Exists(PatchJournal.UserVaultRoot)) {
     try { userJournalDoc = new PatchJournal(PatchJournal.UserVaultRoot, enforceProtectedAcl: false).ReadReadOnly(); } catch { }
    }
    string customOverride = options.GetTargetPathOverride(targetId);
    if (!string.IsNullOrWhiteSpace(customOverride)) {
     if (ResolveUserTargetPath(targetId, customOverride, out string customResolved, out _)) {
      string customCanon = Path.GetFullPath(customResolved);
      var matched = found.FirstOrDefault(f => string.Equals(f.FilePath, customCanon, StringComparison.OrdinalIgnoreCase));
      if (matched.FilePath == null) {
       var (cVer, cVerSrc) = DetectVersion(targetId, customCanon, null, null);
       matched = (customCanon, cVer, cVerSrc);
      }
      var customExtras = found.Where(f => !string.Equals(f.FilePath, matched.FilePath, StringComparison.OrdinalIgnoreCase)).Select(f => f.FilePath).ToImmutableArray();
      return new DiscoveredTarget(targetId, matched.FilePath, matched.Version, matched.VersionSource, null, customExtras, IsCustomPath: true);
     }
     // Check if customOverride failed specifically because of a reparse point.
     try {
      string cleanCust = customOverride.Trim().Trim('"', '\'');
      if (Path.IsPathFullyQualified(cleanCust) && !cleanCust.StartsWith(@"\\", StringComparison.Ordinal)) PatcherNativeIo.VerifyNoReparseInPath(Path.GetFullPath(cleanCust), allowMissingTail: true);
     } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
      return new DiscoveredTarget(targetId, null, null, null, customOverride, found.Select(f => f.FilePath).ToImmutableArray(), IsCustomPath: true);
     } catch { }
     return new DiscoveredTarget(targetId, null, null, null, null, found.Select(f => f.FilePath).ToImmutableArray(), IsCustomPath: true, MissingCustomPath: customOverride);
    }

    string viewedOverride = options.GetViewedCopyOverride(targetId);
    if (!string.IsNullOrWhiteSpace(viewedOverride)) {
     try {
      string viewedCanon = Path.GetFullPath(viewedOverride.Trim().Trim('"', '\''));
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
    return new DiscoveredTarget(targetId, primary.FilePath, primary.Version, primary.VersionSource, null, extras);
   }

   string customOnly = options.GetTargetPathOverride(targetId);
   if (!string.IsNullOrWhiteSpace(customOnly)) {
    if (ResolveUserTargetPath(targetId, customOnly, out string customResolved, out _)) {
     string customCanon = Path.GetFullPath(customResolved);
     var (cVer, cVerSrc) = DetectVersion(targetId, customCanon, null, null);
     return new DiscoveredTarget(targetId, customCanon, cVer, cVerSrc, null, ImmutableArray<string>.Empty, IsCustomPath: true);
    }
    try {
     string cleanCust = customOnly.Trim().Trim('"', '\'');
     if (Path.IsPathFullyQualified(cleanCust) && !cleanCust.StartsWith(@"\\", StringComparison.Ordinal)) PatcherNativeIo.VerifyNoReparseInPath(Path.GetFullPath(cleanCust), allowMissingTail: true);
    } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
     return new DiscoveredTarget(targetId, null, null, null, customOnly, ImmutableArray<string>.Empty, IsCustomPath: true);
    } catch { }
    return new DiscoveredTarget(targetId, null, null, null, null, ImmutableArray<string>.Empty, IsCustomPath: true, MissingCustomPath: customOnly);
   }

   return new DiscoveredTarget(targetId, null, null, null, reparseHit);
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

  static bool IsAllowedFilename(PatchTargetId targetId, string fullPath) {
   string name = Path.GetFileName(fullPath);
   return targetId switch {
    PatchTargetId.Antigravity => string.Equals(name, "language_server.exe", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(name, "language_server_windows_x64.exe", StringComparison.OrdinalIgnoreCase),
    PatchTargetId.AntigravityIde => string.Equals(name, "main.js", StringComparison.OrdinalIgnoreCase),
    PatchTargetId.CliAgy => string.Equals(name, "agy.exe", StringComparison.OrdinalIgnoreCase),
    _ => false
   };
  }

  static bool IsPackageManagerShimPath(string fullPath) {
   if (string.IsNullOrWhiteSpace(fullPath)) return false;
   return fullPath.IndexOf(@"\scoop\shims\", StringComparison.OrdinalIgnoreCase) >= 0 ||
          fullPath.IndexOf(@"\chocolatey\bin\", StringComparison.OrdinalIgnoreCase) >= 0;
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
     string direct = Path.Combine(b, "Antigravity", "resources", "bin", "language_server.exe");
     candidates.Add((direct, Path.Combine(b, "Antigravity"), null));
     candidates.Add((Path.Combine(b, "Antigravity", "resources", "bin", "language_server_windows_x64.exe"), Path.Combine(b, "Antigravity"), null));
     candidates.Add((Path.Combine(b, "Antigravity", "resources", "app", "extensions", "antigravity", "bin", "language_server_windows_x64.exe"), Path.Combine(b, "Antigravity"), null));
     // Allow one level of Antigravity* versioned folder under allowlisted Programs/ProgramFiles.
     if (Directory.Exists(b)) {
      try {
       foreach (string dir in Directory.GetDirectories(b, "Antigravity*")) {
        string name = Path.GetFileName(dir);
        if (string.Equals(name, "Antigravity IDE", StringComparison.OrdinalIgnoreCase)) continue;
        candidates.Add((Path.Combine(dir, "resources", "bin", "language_server.exe"), dir, null));
        candidates.Add((Path.Combine(dir, "resources", "bin", "language_server_windows_x64.exe"), dir, null));
        candidates.Add((Path.Combine(dir, "resources", "app", "extensions", "antigravity", "bin", "language_server_windows_x64.exe"), dir, null));
       }
      } catch { }
     }
    }
     AddUninstallRegistryCandidates(targetId, trustedInstallParents, candidates);
     foreach (string prof in userProfiles) AddScoopCandidates(prof, "antigravity", new[] { @"resources\bin\language_server.exe", @"resources\bin\language_server_windows_x64.exe", "language_server.exe" }, candidates);
     return;
    }

    if (targetId == PatchTargetId.AntigravityIde) {
     var ideBases = new List<string>();
     foreach (string la in localAppDirs) ideBases.Add(Path.Combine(la, "Programs"));
     ideBases.Add(progFiles);
     ideBases.Add(progFilesX86);
     foreach (string b in ideBases.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase)) {
      string root = Path.Combine(b, "Antigravity IDE");
      candidates.Add((Path.Combine(root, "resources", "app", "out", "main.js"), root, null));
      candidates.Add((Path.Combine(root, "resources", "app", "main.js"), root, null));
     }
     AddUninstallRegistryCandidates(targetId, trustedInstallParents, candidates);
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
      string agProg = Path.Combine(profLocal, "Programs", "Antigravity");
      candidates.Add((Path.Combine(agProg, "resources", "bin", "agy.exe"), agProg, null));
      candidates.Add((Path.Combine(agProg, "bin", "agy.exe"), agProg, null));
      candidates.Add((Path.Combine(agProg, "agy.exe"), agProg, null));
     }
     string gemRoot = Path.Combine(prof, ".gemini");
     candidates.Add((Path.Combine(gemRoot, "bin", "agy.exe"), gemRoot, null));
    }
    foreach (string pf in new[] { progFiles, progFilesX86 }) {
     if (string.IsNullOrWhiteSpace(pf)) continue;
     string agPf = Path.Combine(pf, "Antigravity");
     candidates.Add((Path.Combine(agPf, "bin", "agy.exe"), agPf, null));
     candidates.Add((Path.Combine(agPf, "agy.exe"), agPf, null));
    }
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
    // PATH entries (strictly rooted directories, never CWD/relative "." or package manager shims).
    string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
    foreach (string rawEntry in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)) {
     string entry = rawEntry.Trim().Trim('"');
     if (string.IsNullOrWhiteSpace(entry) || !Path.IsPathFullyQualified(entry) || entry.StartsWith(@"\\", StringComparison.Ordinal)) continue;
     try {
      string fullDir = Path.GetFullPath(entry);
      string candPath = Path.Combine(fullDir, "agy.exe");
      if (IsPackageManagerShimPath(candPath)) continue;
      bool exists = File.Exists(candPath);
      if (!exists) {
       // Only inspect non-existent PATH candidates if an agy.exe leaf reparse/dangling symlink itself exists.
       try {
        var leafAttrs = File.GetAttributes(candPath);
        if ((leafAttrs & FileAttributes.ReparsePoint) == 0) continue;
       } catch { continue; }
      } else {
       long len = new FileInfo(candPath).Length;
       if (len < 512 * 1024) continue; // Skip tiny launcher/shim stubs in PATH so real Go binary wins.
      }
      candidates.Add((candPath, fullDir, null));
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
    (RegistryHive.CurrentUser, RegistryView.Default),
    (RegistryHive.LocalMachine, RegistryView.Registry64),
    (RegistryHive.LocalMachine, RegistryView.Registry32)
   };

   // Also check well-known per-user Electron-builder NSIS install key if present.
   if (targetId == PatchTargetId.Antigravity || targetId == PatchTargetId.AntigravityIde) {
    try {
     using var nsisKey = Registry.CurrentUser.OpenSubKey(@"Software\121a0be4-63bd-531e-acf8-fc3924c7e984", writable: false);
     string nsisLoc = nsisKey?.GetValue("InstallLocation") as string;
     if (!string.IsNullOrWhiteSpace(nsisLoc) && Path.IsPathFullyQualified(nsisLoc)) {
      string fullLoc = Path.GetFullPath(nsisLoc.Trim().Trim('"'));
      if (IsLocalFixedDrivePath(fullLoc)) {
       if (targetId == PatchTargetId.Antigravity) {
        candidates.Add((Path.Combine(fullLoc, "resources", "bin", "language_server.exe"), fullLoc, null));
        candidates.Add((Path.Combine(fullLoc, "resources", "bin", "language_server_windows_x64.exe"), fullLoc, null));
        candidates.Add((Path.Combine(fullLoc, "resources", "app", "extensions", "antigravity", "bin", "language_server_windows_x64.exe"), fullLoc, null));
       } else {
        candidates.Add((Path.Combine(fullLoc, "resources", "app", "out", "main.js"), fullLoc, null));
        candidates.Add((Path.Combine(fullLoc, "resources", "app", "main.js"), fullLoc, null));
       }
      }
     }
    } catch { }
   }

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
                       subName.Equals("{AA73B3E3-C6C8-45C8-B1DC-4AE56C751432}_is1", StringComparison.OrdinalIgnoreCase);
       bool isAgKey = !isIdeKey && (displayName.IndexOf("Antigravity", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    subName.Equals("121a0be4-63bd-531e-acf8-fc3924c7e984", StringComparison.OrdinalIgnoreCase));

       if (targetId == PatchTargetId.AntigravityIde && (isIdeKey || isAgKey)) {
        candidates.Add((Path.Combine(fullLoc, "resources", "app", "out", "main.js"), fullLoc, displayVersion));
        candidates.Add((Path.Combine(fullLoc, "resources", "app", "main.js"), fullLoc, displayVersion));
       } else if (targetId == PatchTargetId.Antigravity && isAgKey) {
        candidates.Add((Path.Combine(fullLoc, "resources", "bin", "language_server.exe"), fullLoc, displayVersion));
        candidates.Add((Path.Combine(fullLoc, "resources", "bin", "language_server_windows_x64.exe"), fullLoc, displayVersion));
        candidates.Add((Path.Combine(fullLoc, "resources", "app", "extensions", "antigravity", "bin", "language_server_windows_x64.exe"), fullLoc, displayVersion));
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
        using var sha512 = System.Security.Cryptography.SHA512.Create();
        actualSha512 = BitConverter.ToString(sha512.ComputeHash(targetBytes)).Replace("-", "");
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

  static (string Version, string Source) DetectVersion(PatchTargetId targetId, string filePath, string allowRoot, string registryVersion) {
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
    string goVer = TryReadGoBuildInfoVersion(filePath);
    if (!string.IsNullOrWhiteSpace(goVer)) {
     return (goVer, "GoBuildInfo");
    }
   }

   return (null, null);
  }

  static readonly byte[] GoBuildInfoMagic = new byte[] { 0xFF, (byte)' ', (byte)'G', (byte)'o', (byte)' ', (byte)'b', (byte)'u', (byte)'i', (byte)'l', (byte)'d', (byte)'i', (byte)'n', (byte)'f', (byte)':' };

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
     int idx = span.IndexOf(GoBuildInfoMagic);
     if (idx >= 0) {
      // Go 1.18+ inline varint buildinfo (flags & 0x02 at magic+15, inline strings at magic+32).
      if (idx + 34 < total && (buf[idx + 15] & 0x02) != 0) {
       int pos = idx + 32;
       if (TryReadUvarint(buf, total, ref pos, out ulong goVerLen) && goVerLen < 256 && pos + (int)goVerLen < total) {
        pos += (int)goVerLen;
        if (TryReadUvarint(buf, total, ref pos, out ulong modLen) && modLen > 0 && modLen <= 65536) {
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
     }
     carry = Math.Min(overlap, total);
     if (carry > 0) Buffer.BlockCopy(buf, total - carry, buf, 0, carry);
    }
   } catch { }
   return null;
  }

  static bool TryReadUvarint(byte[] buf, int limit, ref int pos, out ulong value) {
   value = 0;
   int shift = 0;
   while (pos < limit && shift <= 63) {
    byte b = buf[pos++];
    value |= (ulong)(b & 0x7F) << shift;
    if ((b & 0x80) == 0) return true;
    shift += 7;
   }
   return false;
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

  // Cryptographically gated fallback for Blaze-built Google CLI binaries (e.g., agy.exe without PE FileVersion or agy.version.json).
  // Never runs elevated, never runs on unsigned/tampered/reparse/non-fixed-drive binaries, and enforces a strict 2.5s timeout.
  internal static string TryReadSignedCliVersion(string filePath, PatchSignatureState sigState, byte[] targetBytes = null) {
   if (sigState != PatchSignatureState.Valid || string.IsNullOrWhiteSpace(filePath)) return null;
   if (Program.IsAdmin()) return null;
   try {
    string full = Path.GetFullPath(filePath);
    if (!IsLocalFixedDrivePath(full)) return null;
    if (!string.Equals(Path.GetFileName(full), "agy.exe", StringComparison.OrdinalIgnoreCase)) return null;
    PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: false);
    if (targetBytes != null && !PatchRuleCatalog.BuiltIn.ForTarget(PatchTargetId.CliAgy).Any(r => PatchRuleEvaluator.EvaluateBytesOnly(r, targetBytes, computePredictedBytes: false).SignatureMatched)) {
     return null;
    }
    if (!IsSignedByTrustedGooglePublisher(full)) return null;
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
    if (proc == null) return null;
    var readOut = proc.StandardOutput.ReadToEndAsync();
    var readErr = proc.StandardError.ReadToEndAsync();
    if (!proc.WaitForExit(2500)) {
     try { proc.Kill(entireProcessTree: true); } catch { }
     return null;
    }
    try { readErr.Wait(200); } catch { }
    if (proc.ExitCode != 0) return null;
    string output = readOut.Wait(500) ? readOut.Result : null;
    return ParseCliVersionOutput(output);
   } catch {
    return null;
   }
  }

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

  internal static bool IsSubPath(string rootDir, string childPath) {
   string root = Path.GetFullPath(rootDir).TrimEnd('\\') + "\\";
   string child = Path.GetFullPath(childPath);
   return child.StartsWith(root, StringComparison.OrdinalIgnoreCase) ||
          string.Equals(child.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
  }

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

  internal static (PatchSignatureState State, string Detail) InspectAuthenticode(string filePath) {
   var res = InspectAuthenticodeDetailed(filePath);
   return (res.State, res.Detail);
  }

  internal static (PatchSignatureState State, string Detail, string Publisher, int HResult) InspectAuthenticodeDetailed(string filePath) {
   if (!IsPeFileForAuthenticode(filePath)) {
    return (PatchSignatureState.NotApplicable, null, null, 0);
   }
   IntPtr filePtr = IntPtr.Zero;
   var wtd = new WINTRUST_DATA();
   try {
    string full = Path.GetFullPath(filePath);
    var fileInfo = new WINTRUST_FILE_INFO {
     cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
     pcwszFilePath = full,
     hFile = IntPtr.Zero,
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

    int hr = WinVerifyTrust(IntPtr.Zero, WinTrustActionGenericVerifyV2, ref wtd);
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
   } finally {
    if (wtd.hWVTStateData != IntPtr.Zero) {
     wtd.dwStateAction = 2; // WTD_STATEACTION_CLOSE
     try { WinVerifyTrust(IntPtr.Zero, WinTrustActionGenericVerifyV2, ref wtd); } catch { }
    }
    if (filePtr != IntPtr.Zero) {
     try { Marshal.DestroyStructure<WINTRUST_FILE_INFO>(filePtr); } catch { }
     Marshal.FreeCoTaskMem(filePtr);
    }
   }
  }
 }
}
