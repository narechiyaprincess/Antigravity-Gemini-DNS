using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;

namespace AGDNS {
 // O7-05 lab policy promoted to the Beta tab runtime: bounded automatic reserve switching over a
 // pre-confirmed pair+scope. The user's explicit Beta toggle is the pre-approval; every decision still
 // enforces confirmed evidence, a known resolver, a context revision fence, a 10-minute cooldown and a
 // three-decision cap. The actual connection always goes through the ordinary trust/UAC enable path.
 internal enum ReserveEvidence { SuspectTimeout, ConfirmedProviderFailure, ForeignDrift, Healthy }
 internal enum ReserveStage { None, Proposal, Decision, Attempt, ConfirmedSwitch, Cancelled, Failed }
 internal sealed record ReserveAuditEntry(ReserveStage Stage, string Code, string FromId, string ToId, long ContextRevision, DateTime Utc, string Detail = null);

 // Persistent decision-timestamp store for AutoReservePolicy (G07/F14).
 // Fails closed on corrupt JSON, invalid/far-future timestamps, reparse points, or unavailable storage
 // so storage failures never grant extra automatic decisions.
 internal sealed class AutoReserveStateStore {
  public const int CurrentSchema = 1;
  public const int MaxStoredTimestamps = 64;
  static readonly TimeSpan MaxFutureSkew = TimeSpan.FromDays(365);
  public string FilePath { get; }
  public bool Blocked { get; private set; }
  public string BlockedCode { get; private set; }
#if TESTS
  internal Action<string, string> ReplaceFileForTest;
#endif

  public AutoReserveStateStore(string filePath) {
   FilePath = filePath;
  }

  public static string DefaultPath => Path.Combine(AppSettings.UserDataDir, "auto-reserve-state.json");

  static DateTime NormalizeUtc(DateTime dt) =>
   dt.Kind == DateTimeKind.Utc ? dt : dt.Kind == DateTimeKind.Local ? dt.ToUniversalTime() : DateTime.SpecifyKind(dt, DateTimeKind.Utc);

  Mutex OpenMutex() {
   string full = Path.GetFullPath(FilePath);
   string key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(full.ToUpperInvariant()))).Substring(0, 16);
   return new Mutex(false, "AgDnsAutoReserve-" + key, new NamedWaitHandleOptions { CurrentUserOnly = true, CurrentSessionOnly = false });
  }

  internal bool TryEnter(out Mutex mutex) {
   mutex = null;
   if (string.IsNullOrWhiteSpace(FilePath)) {
    Block("AUTORESERVE_STORAGE_UNAVAILABLE");
    return false;
   }
   try {
    mutex = OpenMutex();
    bool held = false;
    try { held = mutex.WaitOne(2000); }
    catch (AbandonedMutexException) { held = true; }
    if (!held) {
     mutex.Dispose();
     mutex = null;
     Block("AUTORESERVE_STORAGE_UNAVAILABLE");
     return false;
    }
    return true;
   } catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException || ex is ArgumentException || ex is NotSupportedException) {
    mutex?.Dispose();
    mutex = null;
    Block("AUTORESERVE_STORAGE_UNAVAILABLE");
    return false;
   }
  }

  void Block(string code) {
   Blocked = true;
   BlockedCode = code;
  }

  internal IReadOnlyList<DateTime> LoadUnsafe(DateTime nowUtc) {
   nowUtc = NormalizeUtc(nowUtc);
   if (string.IsNullOrWhiteSpace(FilePath)) {
    Block("AUTORESERVE_STORAGE_UNAVAILABLE");
    return Array.Empty<DateTime>();
   }
   try {
    string full = Path.GetFullPath(FilePath);
    if (Directory.Exists(full)) {
     Block("AUTORESERVE_STORAGE_UNAVAILABLE");
     return Array.Empty<DateTime>();
    }
    PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: true);
    if (!File.Exists(full)) return Array.Empty<DateTime>();
    PatcherNativeIo.AssertLeafNotReparse(full, expectDirectory: false);
    var fi = new FileInfo(full);
    if (fi.Length == 0 || fi.Length > 64 * 1024) {
     Block("AUTORESERVE_STORAGE_CORRUPT");
     return Array.Empty<DateTime>();
    }
    byte[] bytes;
    using (var fs = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
    using (var ms = new MemoryStream()) {
     fs.CopyTo(ms);
     bytes = ms.ToArray();
    }
    string text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes);
    using var doc = JsonDocument.Parse(text);
    var root = doc.RootElement;
    if (root.ValueKind != JsonValueKind.Object) {
     Block("AUTORESERVE_STORAGE_CORRUPT");
     return Array.Empty<DateTime>();
    }
    if (!root.TryGetProperty("Schema", out var schemaProp) || schemaProp.ValueKind != JsonValueKind.Number || !schemaProp.TryGetInt32(out int schema) || schema != CurrentSchema) {
     Block("AUTORESERVE_STORAGE_CORRUPT");
     return Array.Empty<DateTime>();
    }
    if (!root.TryGetProperty("TimestampsUtc", out var arrProp) || arrProp.ValueKind != JsonValueKind.Array) {
     Block("AUTORESERVE_STORAGE_CORRUPT");
     return Array.Empty<DateTime>();
    }
    if (arrProp.GetArrayLength() > MaxStoredTimestamps) {
     Block("AUTORESERVE_STORAGE_CORRUPT");
     return Array.Empty<DateTime>();
    }
    var list = new List<DateTime>();
    foreach (var item in arrProp.EnumerateArray()) {
     if (item.ValueKind != JsonValueKind.String) {
      Block("AUTORESERVE_STORAGE_CORRUPT");
      return Array.Empty<DateTime>();
     }
     string raw = item.GetString();
     if (string.IsNullOrWhiteSpace(raw) || !(raw.EndsWith("Z", StringComparison.Ordinal) || raw.EndsWith("+00:00", StringComparison.Ordinal))) {
      Block("AUTORESERVE_STORAGE_CORRUPT");
      return Array.Empty<DateTime>();
     }
     if (!DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dto)) {
      Block("AUTORESERVE_STORAGE_CORRUPT");
      return Array.Empty<DateTime>();
     }
     var ts = dto.UtcDateTime;
     if (ts > nowUtc && ts - nowUtc > MaxFutureSkew) {
      Block("AUTORESERVE_STORAGE_CORRUPT");
      return Array.Empty<DateTime>();
     }
     // Keep future timestamps within rollback tolerance so a backward clock jump never opens extra decisions.
     if (ts > nowUtc || nowUtc - ts < AutoReservePolicy.Window) {
      list.Add(ts);
     }
    }
    list.Sort();
    return list;
   } catch (Exception ex) when (ex is JsonException || ex is DecoderFallbackException || ex is FormatException) {
    Block("AUTORESERVE_STORAGE_CORRUPT");
    return Array.Empty<DateTime>();
   } catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException || ex is ArgumentException || ex is NotSupportedException || ex is InvalidOperationException) {
    Block("AUTORESERVE_STORAGE_UNAVAILABLE");
    return Array.Empty<DateTime>();
   }
  }

  public IReadOnlyList<DateTime> Load(DateTime nowUtc) {
   if (!TryEnter(out var mutex)) return Array.Empty<DateTime>();
   try { return LoadUnsafe(nowUtc); }
   finally { try { mutex.ReleaseMutex(); } catch { } mutex.Dispose(); }
  }

  internal bool TryPersistUnsafe(IReadOnlyList<DateTime> timestampsUtc) {
   if (Blocked) return false;
   if (string.IsNullOrWhiteSpace(FilePath) || timestampsUtc == null || timestampsUtc.Count > MaxStoredTimestamps) {
    Block("AUTORESERVE_STORAGE_UNAVAILABLE");
    return false;
   }
   string tmp = null;
   try {
    string full = Path.GetFullPath(FilePath);
    if (Directory.Exists(full)) {
     Block("AUTORESERVE_STORAGE_UNAVAILABLE");
     return false;
    }
    PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: true);
    string dir = Path.GetDirectoryName(full);
    if (string.IsNullOrWhiteSpace(dir)) {
     Block("AUTORESERVE_STORAGE_UNAVAILABLE");
     return false;
    }
    Directory.CreateDirectory(dir);
    PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: true);
    if (File.Exists(full)) PatcherNativeIo.AssertLeafNotReparse(full, expectDirectory: false);
    var payload = new {
     Schema = CurrentSchema,
     TimestampsUtc = timestampsUtc.Select(ts => NormalizeUtc(ts).ToString("O", CultureInfo.InvariantCulture)).ToArray()
    };
    byte[] bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload, Program.JsonOptions));
    tmp = full + "." + Guid.NewGuid().ToString("N") + ".tmp";
    using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) {
     fs.Write(bytes, 0, bytes.Length);
     fs.Flush(true);
    }
    for (int attempt = 0; ; attempt++) {
     try {
      if (File.Exists(full)) {
#if TESTS
       if (ReplaceFileForTest != null) ReplaceFileForTest(tmp, full);
       else
#endif
       File.Replace(tmp, full, destinationBackupFileName: null, ignoreMetadataErrors: true);
      } else {
       File.Move(tmp, full);
      }
      break;
     } catch (Exception ex) when (attempt < 3 && (ex is IOException io && ((io.HResult & 0xffff) == 32 || (io.HResult & 0xffff) == 33))) {
      System.Threading.Thread.Sleep(35 * (attempt + 1));
     }
    }
    tmp = null;
    return true;
   } catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException || ex is ArgumentException || ex is NotSupportedException || ex is InvalidOperationException) {
    Block("AUTORESERVE_STORAGE_UNAVAILABLE");
    return false;
   } finally {
    if (tmp != null) { try { File.Delete(tmp); } catch { } }
   }
  }

  public bool TryPersist(IReadOnlyList<DateTime> timestampsUtc) {
   if (!TryEnter(out var mutex)) return false;
   try { return TryPersistUnsafe(timestampsUtc); }
   finally { try { mutex.ReleaseMutex(); } catch { } mutex.Dispose(); }
  }
 }

 internal sealed class AutoReservePolicy {
  public const int MaxDecisions = 3;
  public static readonly TimeSpan Cooldown = TimeSpan.FromMinutes(10);
  public static readonly TimeSpan Window = TimeSpan.FromMinutes(60);
  AutoReserveStateStore store;
  string approvedFrom = "", approvedTo = "";
  long approvedContextRev;
  bool hasApproval;
  public bool Stopped { get; private set; }
  public bool StorageBlocked => store != null && store.Blocked;
  public string StorageBlockedCode => store?.BlockedCode;
  public ReserveStage LastStage { get; private set; } = ReserveStage.None;
  public string LastCode { get; private set; } = "";
  readonly List<DateTime> decisionTimestampsUtc = new List<DateTime>();
  public int Decisions => decisionTimestampsUtc.Count;
  public int DecisionsInWindow(DateTime nowUtc) {
   PruneWindow(nowUtc);
   return decisionTimestampsUtc.Count;
  }
  DateTime? lastDecisionUtc => decisionTimestampsUtc.Count > 0 ? decisionTimestampsUtc[decisionTimestampsUtc.Count - 1] : (DateTime?)null;
  public readonly List<string> History = new List<string>();
  public readonly List<ReserveAuditEntry> Events = new List<ReserveAuditEntry>();

  public AutoReservePolicy(AutoReserveStateStore store = null) {
   this.store = store;
  }

  static DateTime NormalizeUtc(DateTime dt) =>
   dt.Kind == DateTimeKind.Utc ? dt : dt.Kind == DateTimeKind.Local ? dt.ToUniversalTime() : DateTime.SpecifyKind(dt, DateTimeKind.Utc);

  public void AttachStore(AutoReserveStateStore newStore, DateTime nowUtc) {
   store = newStore;
   if (store == null) return;
   var loaded = store.Load(nowUtc);
   if (store.Blocked) {
    LastCode = store.BlockedCode;
    return;
   }
   MergeTimestamps(loaded, nowUtc);
  }

  void MergeTimestamps(IEnumerable<DateTime> incoming, DateTime nowUtc) {
   nowUtc = NormalizeUtc(nowUtc);
   if (incoming == null) return;
   var merged = new HashSet<DateTime>(decisionTimestampsUtc);
   foreach (var raw in incoming) {
    var ts = NormalizeUtc(raw);
    if (ts > nowUtc || nowUtc - ts < Window) merged.Add(ts);
   }
   decisionTimestampsUtc.Clear();
   decisionTimestampsUtc.AddRange(merged);
   decisionTimestampsUtc.Sort();
  }

  // Only prune entries that are in the past AND at least Window old.
  // Never discard future timestamps on backward system-clock jumps.
  void PruneWindow(DateTime nowUtc) {
   nowUtc = NormalizeUtc(nowUtc);
   decisionTimestampsUtc.RemoveAll(ts => ts <= nowUtc && nowUtc - ts >= Window);
  }

  public IReadOnlyList<DateTime> ExportTimestamps(DateTime nowUtc) {
   PruneWindow(nowUtc);
   return decisionTimestampsUtc.ToArray();
  }

  public void ImportTimestamps(IEnumerable<DateTime> timestamps, DateTime nowUtc) {
   nowUtc = NormalizeUtc(nowUtc);
   decisionTimestampsUtc.Clear();
   if (timestamps == null) return;
   foreach (var raw in timestamps) {
    var ts = NormalizeUtc(raw);
    if (ts > nowUtc || nowUtc - ts < Window) decisionTimestampsUtc.Add(ts);
   }
   decisionTimestampsUtc.Sort();
  }

  public void Approve(string fromId, string toId, long contextRevision) {
   approvedFrom = fromId ?? ""; approvedTo = toId ?? ""; approvedContextRev = contextRevision; hasApproval = true;
  }

  public void RecordProposal(string fromId, string toId, long contextRevision, DateTime nowUtc) {
   nowUtc = NormalizeUtc(nowUtc);
   LastStage = ReserveStage.Proposal;
   LastCode = "AUTORESERVE_PROPOSAL";
   Events.Add(new ReserveAuditEntry(ReserveStage.Proposal, LastCode, fromId ?? "", toId ?? "", contextRevision, nowUtc));
  }

  public void RecordAttempt(string fromId, string toId, long contextRevision, DateTime nowUtc) {
   nowUtc = NormalizeUtc(nowUtc);
   LastStage = ReserveStage.Attempt;
   LastCode = "AUTORESERVE_ATTEMPT";
   Events.Add(new ReserveAuditEntry(ReserveStage.Attempt, LastCode, fromId ?? "", toId ?? "", contextRevision, nowUtc));
  }

  public void RecordSwitchResult(string fromId, string toId, long contextRevision, bool confirmed, bool cancelled, string code, DateTime nowUtc, string detail = null) {
   nowUtc = NormalizeUtc(nowUtc);
   var stage = confirmed ? ReserveStage.ConfirmedSwitch : cancelled ? ReserveStage.Cancelled : ReserveStage.Failed;
   string resolvedCode = string.IsNullOrWhiteSpace(code)
    ? (confirmed ? "AUTORESERVE_SWITCH_CONFIRMED" : cancelled ? "AUTORESERVE_CANCELLED" : "AUTORESERVE_SWITCH_FAILED")
    : code;
   LastStage = stage;
   LastCode = resolvedCode;
   Events.Add(new ReserveAuditEntry(stage, resolvedCode, fromId ?? "", toId ?? "", contextRevision, nowUtc, detail));
  }

  public void Stop() { Stopped = true; History.Add("STOP"); LastCode = "AUTORESERVE_STOPPED"; }

  string EvaluateGate(string fromId, string candidateId, long contextRevision, ReserveEvidence evidence, bool resolverKnown, DateTime nowUtc) {
   if (Stopped) return "AUTORESERVE_STOPPED";
   if (store != null && store.Blocked) return store.BlockedCode ?? "AUTORESERVE_STORAGE_UNAVAILABLE";
   if (!hasApproval) return "AUTORESERVE_NOT_APPROVED";
   if (!string.Equals(fromId, approvedFrom, StringComparison.OrdinalIgnoreCase) || !string.Equals(candidateId, approvedTo, StringComparison.OrdinalIgnoreCase)) return "AUTORESERVE_OUT_OF_SCOPE";
   if (contextRevision != approvedContextRev) return "AUTORESERVE_CONTEXT_CHANGED";
   if (evidence != ReserveEvidence.ConfirmedProviderFailure) return "AUTORESERVE_EVIDENCE";
   if (!resolverKnown) return "AUTORESERVE_RESOLVER_UNKNOWN";
   if (decisionTimestampsUtc.Count >= MaxDecisions) return "AUTORESERVE_CAP";
   if (lastDecisionUtc != null && nowUtc - lastDecisionUtc.Value < Cooldown) return "AUTORESERVE_COOLDOWN";
   return null;
  }

  // null = decision allowed now; otherwise the exact refusal/decision code recorded in History.
  public string Decide(string fromId, string candidateId, long contextRevision, ReserveEvidence evidence, bool resolverKnown, DateTime nowUtc) {
   nowUtc = NormalizeUtc(nowUtc);
   if (store != null) {
    if (!store.TryEnter(out var mutex)) {
     string blocked = store.BlockedCode ?? "AUTORESERVE_STORAGE_UNAVAILABLE";
     LastCode = blocked;
     History.Add(blocked);
     return blocked;
    }
    try {
     var loaded = store.LoadUnsafe(nowUtc);
     if (!store.Blocked) MergeTimestamps(loaded, nowUtc);
     PruneWindow(nowUtc);
     string code = EvaluateGate(fromId, candidateId, contextRevision, evidence, resolverKnown, nowUtc);
     if (code != null) {
      LastCode = code;
      History.Add(code);
      return code;
     }
     var next = new List<DateTime>(decisionTimestampsUtc) { nowUtc };
     next.Sort();
     if (!store.TryPersistUnsafe(next)) {
      string err = store.BlockedCode ?? "AUTORESERVE_STORAGE_UNAVAILABLE";
      LastCode = err;
      History.Add(err);
      return err;
     }
     decisionTimestampsUtc.Clear();
     decisionTimestampsUtc.AddRange(next);
     LastStage = ReserveStage.Decision;
     LastCode = "AUTORESERVE_DECISION";
     History.Add("AUTORESERVE_DECISION");
     Events.Add(new ReserveAuditEntry(ReserveStage.Decision, "AUTORESERVE_DECISION", fromId ?? "", candidateId ?? "", contextRevision, nowUtc));
     return null;
    } finally {
     try { mutex.ReleaseMutex(); } catch { }
     mutex.Dispose();
    }
   }

   PruneWindow(nowUtc);
   string memCode = EvaluateGate(fromId, candidateId, contextRevision, evidence, resolverKnown, nowUtc);
   if (memCode != null) {
    LastCode = memCode;
    History.Add(memCode);
    return memCode;
   }
   decisionTimestampsUtc.Add(nowUtc);
   decisionTimestampsUtc.Sort();
   LastStage = ReserveStage.Decision;
   LastCode = "AUTORESERVE_DECISION";
   History.Add("AUTORESERVE_DECISION");
   Events.Add(new ReserveAuditEntry(ReserveStage.Decision, "AUTORESERVE_DECISION", fromId ?? "", candidateId ?? "", contextRevision, nowUtc));
   return null;
  }
 }

 internal sealed class BetaAutoReserveRuntime {
  readonly AutoReservePolicy policy;
  public BetaAutoReserveRuntime(AutoReserveStateStore store = null) {
   policy = new AutoReservePolicy(store);
  }
  public int Decisions => policy.Decisions;
  public int DecisionsInWindow(DateTime nowUtc) => policy.DecisionsInWindow(nowUtc);
  public bool Stopped => policy.Stopped;
  public bool StorageBlocked => policy.StorageBlocked;
  public string StorageBlockedCode => policy.StorageBlockedCode;
  public ReserveStage LastStage => policy.LastStage;
  public string LastCode => policy.LastCode;
  public IReadOnlyList<ReserveAuditEntry> Events => policy.Events;
  public static bool Enabled(AppSettings settings) => settings != null && settings.BetaFeaturesEnabled && settings.BetaAutoReserve;
  public void AttachStore(AutoReserveStateStore store, DateTime nowUtc) => policy.AttachStore(store, nowUtc);
  public void BeginAttempt(string fromId, string toId, long contextRevision) => policy.Approve(fromId, toId, contextRevision);
  public void RecordProposal(string fromId, string toId, long contextRevision, DateTime nowUtc) => policy.RecordProposal(fromId, toId, contextRevision, nowUtc);
  public void RecordAttempt(string fromId, string toId, long contextRevision, DateTime nowUtc) => policy.RecordAttempt(fromId, toId, contextRevision, nowUtc);
  public void RecordSwitchResult(string fromId, string toId, long contextRevision, bool confirmed, bool cancelled, string code, DateTime nowUtc, string detail = null) =>
   policy.RecordSwitchResult(fromId, toId, contextRevision, confirmed, cancelled, code, nowUtc, detail);
  public string Decide(string fromId, string toId, long capturedContextRevision, long currentContextRevision, DateTime nowUtc, bool resolverKnown, ReserveEvidence evidence = ReserveEvidence.ConfirmedProviderFailure) {
   if (currentContextRevision != capturedContextRevision) {
    // A network/state change while the search was running voids the attempt; record it through the policy.
    return policy.Decide(fromId, toId, currentContextRevision, evidence, resolverKnown, nowUtc);
   }
   return policy.Decide(fromId, toId, capturedContextRevision, evidence, resolverKnown, nowUtc);
  }
  public IReadOnlyList<DateTime> ExportTimestamps(DateTime nowUtc) => policy.ExportTimestamps(nowUtc);
  public void ImportTimestamps(IEnumerable<DateTime> timestamps, DateTime nowUtc) => policy.ImportTimestamps(timestamps, nowUtc);
  public void Stop() => policy.Stop();
 }
}
