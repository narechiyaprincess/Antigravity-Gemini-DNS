using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 // Adaptive route breaker/table, DNS route tracker, bypass matcher, and DPAPI upstream CONNECT client.

 internal sealed class BetaHealthBreaker {
  public const int DudLimit = 2;
  static readonly TimeSpan BaseBench = TimeSpan.FromMinutes(5);
  readonly object gate = new object();
  int duds;
  int streak;
  DateTime? benchedUntilUtc;

  public bool IsBenched(DateTime nowUtc) {
   lock (gate) {
    if (benchedUntilUtc.HasValue && nowUtc >= benchedUntilUtc.Value) {
     benchedUntilUtc = null;
     return false;
    }
    return benchedUntilUtc.HasValue;
   }
  }

  public int Streak { get { lock (gate) return streak; } }

  // Parallel-burst safe: failures arriving while already benched never escalate the streak.
  public void Note(bool ok, DateTime nowUtc) {
   lock (gate) {
    if (ok) { ReviveUnlocked(); return; }
    if (benchedUntilUtc.HasValue && nowUtc < benchedUntilUtc.Value) return;
    duds++;
    if (duds >= DudLimit) {
     duds = 0;
     int shift = Math.Min(5, streak);
     streak = Math.Min(6, streak + 1);
     benchedUntilUtc = nowUtc + TimeSpan.FromMinutes(BaseBench.TotalMinutes * (1 << shift)); // 5, 10, 20, 40, 80, 160m
    }
   }
  }

  public void ProbeFailed(DateTime nowUtc) {
   lock (gate) {
    duds = 0;
    int shift = Math.Min(5, streak);
    streak = Math.Min(6, streak + 1);
    benchedUntilUtc = nowUtc + TimeSpan.FromMinutes(BaseBench.TotalMinutes * (1 << shift));
   }
  }

  public void Revive() {
   lock (gate) ReviveUnlocked();
  }

  void ReviveUnlocked() {
   duds = 0;
   streak = 0;
   benchedUntilUtc = null;
  }
 }

 internal enum BetaRouteKind { Own, Direct, Fallback }

 internal sealed class BetaRouteRow {
  public BetaRouteKind Kind { get; set; }
  public string Label { get; set; } = "";
  public bool Usable { get; set; }
  public int Tier { get; set; } // 0=proven, 1=measured, 2=unmeasured, 3=benched
  public double? LatencyMs { get; set; }
  public bool Proven { get; set; }
  public int AnswerCount { get; set; }
  public int RefusalCount { get; set; }
  public int OpenTunnels { get; set; }
  public int BenchRemainingMinutes { get; set; }
  public DateTime? LastOkUtc { get; set; }
  public DateTime? LastRefusalUtc { get; set; }
 }

 internal sealed class BetaTunnelRecord {
  public string Id { get; init; }
  public BetaRouteKind Kind { get; init; }
  public string Host { get; init; }
  public IPAddress TargetIp { get; init; }
  public DateTime OpenedUtc { get; init; }
  public DateTime? ClosedUtc { get; set; }
  public DateTime? AnsweredUtc { get; set; }
  public long ToUpstreamBytes { get; set; }
  public long ToClientBytes { get; set; }
  public Action CutAction { get; init; }
  public bool IsOpen => !ClosedUtc.HasValue;
 }

 // 4-tier adaptive route scorer: Proven (12h, ok > bad) -> Measured (15m, EWMA) -> Unmeasured (static) -> Benched.
 // Includes 20% hysteresis margin, streaming-tunnel protection, 90s post-answer shield, escalating cooldowns,
 // silent-tunnel & EOF-drop benches, and [opened-3s, closed+3s] log attribution.
 internal sealed class BetaRouteTable {
  sealed class RouteState {
   public BetaRouteKind Kind;
   public bool Usable = true;
   public double? LatencyMs;
   public DateTime? SampledUtc;
   public DateTime? OkUtc;
   public DateTime? BadUtc;
   public DateTime? RefusedUtc;
   public DateTime? BenchedUntilUtc;
   public int BlameStreak;
   public int EofStreak;
   public int AnswerCount;
   public int RefusalCount;
  }

  public static readonly TimeSpan ProofTtl = TimeSpan.FromHours(12);
  public static readonly TimeSpan SampleTtl = TimeSpan.FromMinutes(15);
  public static readonly TimeSpan ProofProtection = TimeSpan.FromSeconds(90);
  public static readonly TimeSpan StumbleDuration = TimeSpan.FromSeconds(60);
  public static readonly TimeSpan ProbeFailDuration = TimeSpan.FromMinutes(12);
  public static readonly TimeSpan TunnelRetention = TimeSpan.FromMinutes(10);
  public const double SwitchMargin = 0.20;
  public const int MaxRetainedTunnels = 512;
  static readonly int[] BlameMinutes = { 2, 10, 60, 360 };
  static readonly int[] DropMinutes = { 2, 10 };
  static readonly BetaRouteKind[] StaticOrder = { BetaRouteKind.Own, BetaRouteKind.Direct, BetaRouteKind.Fallback };

  readonly object stateLock = new object();
  readonly object tunnelLock = new object();
  readonly Dictionary<BetaRouteKind, RouteState> states = StaticOrder.ToDictionary(k => k, k => new RouteState { Kind = k });
  readonly List<BetaTunnelRecord> tunnels = new List<BetaTunnelRecord>();
  BetaRouteKind leader = BetaRouteKind.Own;
  string contextFingerprint = "";

  public void SetUsable(BetaRouteKind kind, bool usable) {
   lock (stateLock) { if (states.TryGetValue(kind, out var s)) s.Usable = usable; }
  }

  public void SetContext(string fingerprint) {
   string fp = fingerprint ?? "";
   lock (stateLock) {
    if (string.Equals(contextFingerprint, fp, StringComparison.Ordinal)) return;
    contextFingerprint = fp;
    foreach (var s in states.Values) {
     s.OkUtc = null; s.BadUtc = null; s.RefusedUtc = null;
     s.BenchedUntilUtc = null; s.BlameStreak = 0; s.EofStreak = 0;
     // Retain LatencyMs across transient route flips for warm tie-breaking.
    }
   }
  }

  public void RecordProbe(BetaRouteKind kind, bool ok, double latencyMs, DateTime nowUtc) {
   if (ok) {
    lock (stateLock) {
     if (!states.TryGetValue(kind, out var s)) return;
     bool fresh = s.SampledUtc.HasValue && nowUtc - s.SampledUtc.Value <= SampleTtl && s.LatencyMs.HasValue;
     s.LatencyMs = fresh ? (s.LatencyMs.Value * 0.5 + latencyMs * 0.5) : latencyMs;
     s.SampledUtc = nowUtc;
    }
    return;
   }
   if (HasActiveStream(kind)) return;
   lock (stateLock) {
    if (!states.TryGetValue(kind, out var s)) return;
    var until = nowUtc + ProbeFailDuration;
    if (!s.BenchedUntilUtc.HasValue || s.BenchedUntilUtc.Value < until) s.BenchedUntilUtc = until;
   }
  }

  public void Stumble(BetaRouteKind kind, DateTime nowUtc) {
   lock (stateLock) {
    if (!states.TryGetValue(kind, out var s)) return;
    var until = nowUtc + StumbleDuration;
    if (!s.BenchedUntilUtc.HasValue || s.BenchedUntilUtc.Value < until) s.BenchedUntilUtc = until;
   }
  }

  public void Credit(BetaRouteKind kind, DateTime nowUtc) {
   lock (stateLock) {
    if (!states.TryGetValue(kind, out var s)) return;
    s.OkUtc = nowUtc;
    s.AnswerCount++;
    s.BlameStreak = 0;
    s.EofStreak = 0;
    s.BenchedUntilUtc = null;
   }
  }

  // Returns true if the refusal took effect (not protected by an active stream or recent 90s answer).
  public bool Blame(BetaRouteKind kind, DateTime nowUtc) {
   bool protectedNow = HasRecentOrActiveProof(kind, nowUtc);
   lock (stateLock) {
    if (!states.TryGetValue(kind, out var s)) return false;
    s.RefusedUtc = nowUtc;
    s.RefusalCount++;
    if (protectedNow) return false;
    s.BadUtc = nowUtc;
    if (s.BenchedUntilUtc.HasValue && s.BenchedUntilUtc.Value > nowUtc) return true; // already benched: don't escalate
    int mins = BlameMinutes[Math.Min(s.BlameStreak, BlameMinutes.Length - 1)];
    s.BlameStreak = Math.Min(s.BlameStreak + 1, BlameMinutes.Length - 1);
    s.BenchedUntilUtc = nowUtc + TimeSpan.FromMinutes(mins);
    return true;
   }
  }

  public bool NoteEofDrop(BetaRouteKind kind, DateTime nowUtc) {
   if (HasRecentOrActiveProof(kind, nowUtc)) return false;
   lock (stateLock) {
    if (!states.TryGetValue(kind, out var s)) return false;
    s.EofStreak++;
    if (s.EofStreak >= 2) {
     int idx = Math.Min(s.EofStreak - 2, DropMinutes.Length - 1);
     var until = nowUtc + TimeSpan.FromMinutes(DropMinutes[idx]);
     if (!s.BenchedUntilUtc.HasValue || s.BenchedUntilUtc.Value < until) s.BenchedUntilUtc = until;
     return true;
    }
    return false;
   }
  }

  public void NoteSilentTunnel(BetaTunnelRecord rec, DateTime nowUtc) {
   if (rec == null || rec.AnsweredUtc.HasValue || rec.ToUpstreamBytes <= 0 || rec.ToClientBytes >= 64) return;
   NoteEofDrop(rec.Kind, nowUtc);
  }

  public BetaTunnelRecord OpenTunnel(BetaRouteKind kind, string host, IPAddress targetIp, DateTime nowUtc, Action cutAction) {
   var rec = new BetaTunnelRecord {
    Id = Guid.NewGuid().ToString("N").Substring(0, 12),
    Kind = kind,
    Host = (host ?? "").ToLowerInvariant(),
    TargetIp = targetIp,
    OpenedUtc = nowUtc,
    CutAction = cutAction
   };
   lock (tunnelLock) {
    tunnels.Add(rec);
    PruneTunnelsUnlocked(nowUtc);
   }
   return rec;
  }

  public void MarkAnswered(BetaTunnelRecord rec, DateTime answeredUtc) {
   if (rec == null) return;
   lock (tunnelLock) { rec.AnsweredUtc = answeredUtc; }
  }

  public void CloseTunnel(BetaTunnelRecord rec, DateTime nowUtc) {
   if (rec == null) return;
   lock (tunnelLock) {
    rec.ClosedUtc = nowUtc;
    PruneTunnelsUnlocked(nowUtc);
   }
   NoteSilentTunnel(rec, nowUtc);
  }

  public BetaTunnelRecord Attribute(string host, DateTime eventUtc) {
   string h = (host ?? "").ToLowerInvariant();
   lock (tunnelLock) {
    return tunnels
     .Where(t => string.Equals(t.Host, h, StringComparison.OrdinalIgnoreCase) &&
                 eventUtc >= t.OpenedUtc - TimeSpan.FromSeconds(3) &&
                 (!t.ClosedUtc.HasValue || eventUtc <= t.ClosedUtc.Value + TimeSpan.FromSeconds(3)))
     .OrderByDescending(t => t.OpenedUtc)
     .FirstOrDefault();
   }
  }

  public bool CutRefusedTunnel(string tunnelId) {
   Action cut = null;
   lock (tunnelLock) cut = tunnels.FirstOrDefault(t => t.IsOpen && t.Id == tunnelId)?.CutAction;
   if (cut == null) return false;
   try { cut(); return true; } catch { return false; }
  }

  public BetaRouteKind[] Order(DateTime nowUtc) {
   BetaRouteKind? activeStreaming = null;
   lock (tunnelLock) {
    activeStreaming = tunnels.Where(t => t.IsOpen && t.AnsweredUtc.HasValue).OrderByDescending(t => t.AnsweredUtc.Value).FirstOrDefault()?.Kind;
   }
   lock (stateLock) {
    var rows = states.Values.Where(s => s.Usable).Select(s => (State: s, Tier: TierOf(s, nowUtc))).ToList();
    if (rows.Count == 0) return Array.Empty<BetaRouteKind>();
    rows.Sort((a, b) => {
     int tc = a.Tier.CompareTo(b.Tier);
     if (tc != 0) return tc;
     if (a.Tier == 3) {
      var au = a.State.BenchedUntilUtc ?? DateTime.MaxValue;
      var bu = b.State.BenchedUntilUtc ?? DateTime.MaxValue;
      return au.CompareTo(bu);
     }
     if (a.Tier <= 1) {
      double al = a.State.LatencyMs ?? double.MaxValue;
      double bl = b.State.LatencyMs ?? double.MaxValue;
      return al.CompareTo(bl);
     }
     return Array.IndexOf(StaticOrder, a.State.Kind).CompareTo(Array.IndexOf(StaticOrder, b.State.Kind));
    });
    // 20% hysteresis margin: keep current leader if it shares the top tier and isn't clearly slower.
    var top = rows[0];
    var cur = rows.FirstOrDefault(r => r.State.Kind == leader);
    if (cur.State != null && cur.Tier == top.Tier && top.Tier <= 1 && cur.State.LatencyMs.HasValue && top.State.LatencyMs.HasValue) {
     if (cur.State.LatencyMs.Value <= top.State.LatencyMs.Value * (1.0 + SwitchMargin)) {
      rows.Remove(cur);
      rows.Insert(0, cur);
     }
    }
    if (activeStreaming.HasValue) {
     var sRow = rows.FirstOrDefault(r => r.State.Kind == activeStreaming.Value && r.Tier < 3);
     if (sRow.State != null) { rows.Remove(sRow); rows.Insert(0, sRow); }
    }
    leader = rows[0].State.Kind;
    return rows.Select(r => r.State.Kind).ToArray();
   }
  }

  public BetaRouteRow[] Snapshot(DateTime nowUtc) {
   Dictionary<BetaRouteKind, int> openCounts;
   lock (tunnelLock) {
    openCounts = tunnels.Where(t => t.IsOpen).GroupBy(t => t.Kind).ToDictionary(g => g.Key, g => g.Count());
   }
   var ordered = Order(nowUtc);
   var result = new List<BetaRouteRow>();
   lock (stateLock) {
    IEnumerable<BetaRouteKind> seq = ordered.Concat(StaticOrder.Where(k => !ordered.Contains(k)));
    foreach (var k in seq) {
     var s = states[k];
     int tier = TierOf(s, nowUtc);
     int rem = s.BenchedUntilUtc.HasValue && s.BenchedUntilUtc.Value > nowUtc ? (int)Math.Ceiling((s.BenchedUntilUtc.Value - nowUtc).TotalMinutes) : 0;
     result.Add(new BetaRouteRow {
      Kind = k,
      Label = k switch { BetaRouteKind.Own => "Own", BetaRouteKind.Direct => "Direct", _ => "Fallback" },
      Usable = s.Usable,
      Tier = tier,
      LatencyMs = s.LatencyMs,
      Proven = tier == 0,
      AnswerCount = s.AnswerCount,
      RefusalCount = s.RefusalCount,
      OpenTunnels = openCounts.TryGetValue(k, out int c) ? c : 0,
      BenchRemainingMinutes = rem,
      LastOkUtc = s.OkUtc,
      LastRefusalUtc = s.RefusedUtc
     });
    }
   }
   return result.ToArray();
  }

  int TierOf(RouteState s, DateTime nowUtc) {
   if (s.BenchedUntilUtc.HasValue && s.BenchedUntilUtc.Value > nowUtc) return 3;
   if (s.OkUtc.HasValue && nowUtc - s.OkUtc.Value <= ProofTtl && (!s.BadUtc.HasValue || s.OkUtc.Value > s.BadUtc.Value)) return 0;
   if (s.SampledUtc.HasValue && nowUtc - s.SampledUtc.Value <= SampleTtl && s.LatencyMs.HasValue) return 1;
   return 2;
  }

  bool HasActiveStream(BetaRouteKind kind) {
   lock (tunnelLock) return tunnels.Any(t => t.IsOpen && t.Kind == kind && t.AnsweredUtc.HasValue);
  }

  bool HasRecentOrActiveProof(BetaRouteKind kind, DateTime nowUtc) {
   lock (tunnelLock) {
    return tunnels.Any(t => t.Kind == kind && t.AnsweredUtc.HasValue && (t.IsOpen || nowUtc - t.AnsweredUtc.Value <= ProofProtection));
   }
  }

  void PruneTunnelsUnlocked(DateTime nowUtc) {
   tunnels.RemoveAll(t => t.ClosedUtc.HasValue && nowUtc - t.ClosedUtc.Value > TunnelRetention);
   if (tunnels.Count > MaxRetainedTunnels) {
    int over = tunnels.Count - MaxRetainedTunnels;
    for (int i = 0; i < tunnels.Count && over > 0;) {
     if (tunnels[i].ClosedUtc.HasValue) { tunnels.RemoveAt(i); over--; } else i++;
    }
   }
  }
 }

 // Per-(host, proxy IP) eligibility tracker: unauthenticated HTTP probes never clear a real region refusal.
 internal sealed class BetaDnsRouteTracker {
  sealed class Entry {
   public bool Reachable;
   public bool Proven;
   public bool Refused;
   public double LatencyMs;
   public DateTime CheckedUtc;
   public DateTime? BackoffUntilUtc;
   public int FailStreak;
  }

  public static readonly TimeSpan Freshness = TimeSpan.FromMinutes(25);
  public const int MaxEntries = 512;
  static readonly int[] BackoffMinutes = { 20, 40, 80, 120 };
  readonly object gate = new object();
  readonly Dictionary<string, Entry> entries = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
  int generation;

  public int Generation => Volatile.Read(ref generation);
  public void Reset() { lock (gate) { entries.Clear(); generation++; } }

  static string Key(string host, IPAddress ip) => (host ?? "").ToLowerInvariant() + "|" + ip;

  public void RecordProbe(string host, IPAddress ip, int capturedGen, bool reachable, bool refused, double latencyMs, DateTime nowUtc, ISet<IPAddress> shieldedIps = null) {
   if (ip == null) return;
   lock (gate) {
    if (capturedGen != generation) return;
    var e = GetOrCreate(host, ip);
    e.CheckedUtc = nowUtc;
    if (refused) {
     if (shieldedIps != null && shieldedIps.Contains(ip)) return;
     e.Refused = true; e.Proven = false; e.Reachable = false;
     return;
    }
    if (reachable) {
     e.Reachable = true;
     e.LatencyMs = latencyMs;
     e.FailStreak = 0;
     e.BackoffUntilUtc = null;
     // Crucial invariant: transport reachability NEVER clears e.Refused.
     return;
    }
    if (shieldedIps != null && shieldedIps.Contains(ip)) return;
    e.Reachable = false;
    int mins = BackoffMinutes[Math.Min(e.FailStreak, BackoffMinutes.Length - 1)];
    e.FailStreak = Math.Min(e.FailStreak + 1, BackoffMinutes.Length - 1);
    e.BackoffUntilUtc = nowUtc + TimeSpan.FromMinutes(mins);
   }
  }

  public void RecordTrafficFeedback(string host, IPAddress ip, bool modelAnswered, DateTime nowUtc) {
   if (ip == null) return;
   lock (gate) {
    var e = GetOrCreate(host, ip);
    e.CheckedUtc = nowUtc;
    if (modelAnswered) { e.Proven = true; e.Refused = false; e.Reachable = true; e.FailStreak = 0; e.BackoffUntilUtc = null; }
    else { e.Refused = true; e.Proven = false; e.Reachable = false; }
   }
  }

  public IPAddress[] UsableFor(string host, DateTime nowUtc) {
   string prefix = (host ?? "").ToLowerInvariant() + "|";
   lock (gate) {
    return entries
     .Where(kv => kv.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
     .Select(kv => (Ip: IPAddress.Parse(kv.Key.Substring(prefix.Length)), E: kv.Value))
     .Where(x => x.E.Reachable && !x.E.Refused && nowUtc - x.E.CheckedUtc <= Freshness && (!x.E.BackoffUntilUtc.HasValue || x.E.BackoffUntilUtc.Value <= nowUtc))
     .OrderBy(x => x.E.Proven ? 0 : 1)
     .ThenBy(x => x.E.LatencyMs)
     .Select(x => x.Ip)
     .ToArray();
   }
  }

  Entry GetOrCreate(string host, IPAddress ip) {
   string k = Key(host, ip);
   if (!entries.TryGetValue(k, out var e)) {
    if (entries.Count >= MaxEntries) {
     foreach (var oldKey in entries.OrderBy(kv => kv.Value.CheckedUtc).Take(Math.Max(1, entries.Count - MaxEntries + 1)).Select(kv => kv.Key).ToArray())
      entries.Remove(oldKey);
    }
    e = new Entry();
    entries[k] = e;
   }
   return e;
  }
 }

 // Direct-bypass rule matcher (IP, CIDR, exact/wildcard domain suffix, optional :port, implicit RFC 1918, loopback rejection).
 internal sealed class BetaBypassMatcher {
  sealed class Rule {
   public IPAddress Network;
   public int PrefixLen = -1;
   public string Domain;
   public bool IsSuffix;
   public int? Port;
   public string Canonical;
  }

  readonly List<Rule> rules = new List<Rule>();
  public string[] CanonicalRules => rules.Select(r => r.Canonical).ToArray();

  public static BetaBypassMatcher Parse(string raw, out string[] errors) {
   var m = new BetaBypassMatcher();
   var errs = new List<string>();
   if (!string.IsNullOrWhiteSpace(raw)) {
    var tokens = raw.Split(new[] { ' ', '\t', '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries);
    foreach (var t in tokens) {
     if (TryParseRule(t.Trim(), out var r, out string err)) m.rules.Add(r);
     else errs.Add(err);
    }
   }
   errors = errs.ToArray();
   return m;
  }

  public static bool TryParseHostPort(string raw, out string host, out int port) =>
   TryParseHostPort(raw, out host, out port, out _);

  public static bool TryParseHostPort(string raw, out string host, out int port, out string error) {
   host = null; port = 443; error = null;
   string target = (raw ?? "").Trim();
   if (target.Length == 0) { error = "EMPTY"; return false; }
   bool ValidHostName(string candidate) {
    string clean = (candidate ?? "").Trim().TrimEnd('.');
    if (clean.Length == 0) return false;
    if (IPAddress.TryParse(clean, out var ip)) return ip.AddressFamily == AddressFamily.InterNetwork || ip.AddressFamily == AddressFamily.InterNetworkV6;
    return IsValidHost(clean.ToLowerInvariant());
   }
   if (target.StartsWith("[")) {
    int close = target.IndexOf(']');
    if (close <= 1) { error = "BAD_IPV6"; return false; }
    string inside = target.Substring(1, close - 1).Trim();
    if (!IPAddress.TryParse(inside, out var v6) || v6.AddressFamily != AddressFamily.InterNetworkV6) { error = "BAD_IPV6"; return false; }
    string tail = target.Substring(close + 1);
    if (tail.Length > 0) {
     if (!tail.StartsWith(":") || !int.TryParse(tail.Substring(1), NumberStyles.None, CultureInfo.InvariantCulture, out int p) || p < 1 || p > 65535) {
      error = tail.StartsWith(":") ? "BAD_PORT" : "BAD_HOST"; return false;
     }
     port = p;
    }
    host = inside;
    return true;
   }
   int firstColon = target.IndexOf(':');
   int lastColon = target.LastIndexOf(':');
   if (firstColon >= 0 && firstColon != lastColon) {
    if (!IPAddress.TryParse(target, out var bareV6) || bareV6.AddressFamily != AddressFamily.InterNetworkV6) { error = "BAD_HOST"; return false; }
    host = target;
    port = 443;
    return true;
   }
   if (lastColon > 0) {
    if (!int.TryParse(target.Substring(lastColon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out int p) || p < 1 || p > 65535) {
     error = "BAD_PORT"; return false;
    }
    string h = target.Substring(0, lastColon).Trim();
    if (!ValidHostName(h)) { error = "BAD_HOST"; return false; }
    host = h;
    port = p;
    return true;
   }
   if (firstColon == 0 || !ValidHostName(target)) { error = "BAD_HOST"; return false; }
   host = target;
   port = 443;
   return true;
  }

  static bool TryParseRule(string token, out Rule rule, out string error) {
   rule = null; error = null;
   if (string.IsNullOrWhiteSpace(token)) { error = "EMPTY_RULE"; return false; }
   string target = token;
   int? port = null;
   if (target.StartsWith("[")) {
    int close = target.IndexOf(']');
    if (close <= 1) { error = "BAD_IPV6:" + token; return false; }
    string tail = target.Substring(close + 1);
    if (tail.StartsWith(":")) {
     string ps = tail.Substring(1);
     if (ps.Length > 1 && ps[0] == '0') { error = "BAD_PORT:" + token; return false; }
     if (!int.TryParse(ps, NumberStyles.None, CultureInfo.InvariantCulture, out int p) || p < 1 || p > 65535) { error = "BAD_PORT:" + token; return false; }
     port = p;
    } else if (tail.Length > 0) { error = "BAD_IPV6_TAIL:" + token; return false; }
    target = target.Substring(1, close - 1);
   } else if (!target.Contains('/') || target.Count(c => c == ':') == 1) {
    int lastColon = target.LastIndexOf(':');
    if (lastColon > 0 && target.IndexOf(':') == lastColon) {
     string ps = target.Substring(lastColon + 1);
     if (ps.Length > 1 && ps[0] == '0') { error = "BAD_PORT:" + token; return false; }
     if (!int.TryParse(ps, NumberStyles.None, CultureInfo.InvariantCulture, out int p) || p < 1 || p > 65535) { error = "BAD_PORT:" + token; return false; }
     port = p;
     target = target.Substring(0, lastColon);
    }
   }
   int slash = target.IndexOf('/');
   if (slash > 0) {
    string ipPart = target.Substring(0, slash);
    string pLenPart = target.Substring(slash + 1);
    if (!IPAddress.TryParse(ipPart, out var netIp) || !int.TryParse(pLenPart, NumberStyles.None, CultureInfo.InvariantCulture, out int pLen)) { error = "BAD_CIDR:" + token; return false; }
    int maxBits = netIp.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
    if (pLen < 1 || pLen > maxBits) { error = "BAD_PREFIX:" + token; return false; }
    if (netIp.IsIPv4MappedToIPv6 && pLen >= 96) { netIp = netIp.MapToIPv4(); pLen -= 96; if (pLen < 1) { error = "BAD_PREFIX:" + token; return false; } }
    if (IPAddress.IsLoopback(BetaDnsWire.NormalizeIp(netIp))) { error = "LOOPBACK_FORBIDDEN:" + token; return false; }
    rule = new Rule { Network = netIp, PrefixLen = pLen, Port = port, Canonical = netIp + "/" + pLen + (port.HasValue ? ":" + port : "") };
    return true;
   }
   if (IPAddress.TryParse(target, out var ip)) {
    ip = BetaDnsWire.NormalizeIp(ip);
    if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) { error = "LOOPBACK_FORBIDDEN:" + token; return false; }
    int bits = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
    rule = new Rule { Network = ip, PrefixLen = bits, Port = port, Canonical = ip + (port.HasValue ? ":" + port : "") };
    return true;
   }
   bool suffix = false;
   string dom = target.ToLowerInvariant();
   if (dom.StartsWith("*.")) { suffix = true; dom = dom.Substring(2); }
   else if (dom.StartsWith(".")) { suffix = true; dom = dom.Substring(1); }
   if (dom.EndsWith("..", StringComparison.Ordinal)) { error = "BAD_DOMAIN:" + token; return false; }
   dom = dom.TrimEnd('.');
   if (string.Equals(dom, "localhost", StringComparison.OrdinalIgnoreCase) || dom.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)) { error = "LOOPBACK_FORBIDDEN:" + token; return false; }
   if (!IsValidHost(dom)) { error = "BAD_DOMAIN:" + token; return false; }
   rule = new Rule { Domain = dom, IsSuffix = suffix, Port = port, Canonical = (suffix ? "." : "") + dom + (port.HasValue ? ":" + port : "") };
   return true;
  }

  public static bool IsValidHost(string host) {
   if (string.IsNullOrEmpty(host) || host.Length > 253) return false;
   foreach (var label in host.Split('.')) {
    if (label.Length == 0 || label.Length > 63 || label.StartsWith('-') || label.EndsWith('-')) return false;
    foreach (char c in label) if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
   }
   return true;
  }

  public static bool IsPrivateRfc1918OrLinkLocal(IPAddress ip) {
   ip = BetaDnsWire.NormalizeIp(ip);
   if (ip == null) return false;
   if (ip.AddressFamily == AddressFamily.InterNetwork) {
    var b = ip.GetAddressBytes();
    return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
   }
   if (ip.AddressFamily == AddressFamily.InterNetworkV6) return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || (ip.GetAddressBytes()[0] & 0xFE) == 0xFC;
   return false;
  }

  public bool Matches(string hostOrIp, int port) {
   if (string.IsNullOrWhiteSpace(hostOrIp)) return false;
   string clean = hostOrIp.Trim().Trim('[', ']').TrimEnd('.').ToLowerInvariant();
   if (IPAddress.TryParse(clean, out var ip)) {
    ip = BetaDnsWire.NormalizeIp(ip);
    if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return false; // never bypass loopback/unspecified blindly
    if (IsPrivateRfc1918OrLinkLocal(ip)) return true;
    if (string.Equals(clean, "localhost", StringComparison.OrdinalIgnoreCase) || clean.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)) return false;
   foreach (var r in rules) {
     if (r.Network == null || (r.Port.HasValue && r.Port.Value != port)) continue;
     if (CidrContains(r.Network, r.PrefixLen, ip)) return true;
    }
    return false;
   }
   if (string.Equals(clean, "localhost", StringComparison.OrdinalIgnoreCase) || clean.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)) return false;
   foreach (var r in rules) {
    if (r.Domain == null || (r.Port.HasValue && r.Port.Value != port)) continue;
    if (r.IsSuffix) {
     if (clean == r.Domain || clean.EndsWith("." + r.Domain, StringComparison.Ordinal)) return true;
    } else if (clean == r.Domain) return true;
   }
   return false;
  }

  static bool CidrContains(IPAddress network, int prefixLen, IPAddress candidate) {
   if (network.AddressFamily != candidate.AddressFamily) return false;
   var nb = network.GetAddressBytes();
   var cb = candidate.GetAddressBytes();
   int fullBytes = prefixLen / 8;
   int remBits = prefixLen % 8;
   for (int i = 0; i < fullBytes; i++) if (nb[i] != cb[i]) return false;
   if (remBits > 0) {
    int mask = (0xFF << (8 - remBits)) & 0xFF;
    if ((nb[fullBytes] & mask) != (cb[fullBytes] & mask)) return false;
   }
   return true;
  }
 }

 // DPAPI-backed bring-your-own HTTP CONNECT upstream proxy parser and dialer (no built-in commercial servers).
 internal sealed class BetaUpstreamProxy {
  public string Host { get; init; }
  public int Port { get; init; }
  public string User { get; init; }
  public string Password { get; init; }
  public bool UseTls { get; init; }

  public string DisplayMasked() =>
   (UseTls ? "https://" : "http://") + (!string.IsNullOrEmpty(User) ? "***:***@" : "") + (Host.Contains(':') ? "[" + Host + "]" : Host) + ":" + Port;

  public static bool TryParse(string raw, out BetaUpstreamProxy proxy, out string error) {
   proxy = null; error = null;
   if (string.IsNullOrWhiteSpace(raw)) { error = "EMPTY_PROXY"; return false; }
   string s = raw.Trim();
   bool useTls = false;
   int schemeIdx = s.IndexOf("://", StringComparison.Ordinal);
   if (schemeIdx >= 0) {
    string scheme = s.Substring(0, schemeIdx).ToLowerInvariant();
    if (scheme == "https") useTls = true;
    else if (scheme != "http") { error = "UNSUPPORTED_SCHEME"; return false; }
    s = s.Substring(schemeIdx + 3);
   }
   int slash = s.IndexOf('/');
   if (slash >= 0) s = s.Substring(0, slash);
   string user = null, pass = null;
   int at = s.LastIndexOf('@'); // last '@' allows '@' inside passwords
   if (at >= 0) {
    string creds = s.Substring(0, at);
    s = s.Substring(at + 1);
    int colon = creds.IndexOf(':');
    try {
     if (colon >= 0) { user = Uri.UnescapeDataString(creds.Substring(0, colon)); pass = Uri.UnescapeDataString(creds.Substring(colon + 1)); }
     else { user = Uri.UnescapeDataString(creds); pass = ""; }
    } catch (UriFormatException) {
     error = "BAD_PROXY_CREDS";
     return false;
    }
   }
   string host;
   int port;
   if (s.StartsWith("[")) {
    int close = s.IndexOf(']');
    if (close <= 1 || close + 2 > s.Length || s[close + 1] != ':') { error = "BAD_PROXY_HOSTPORT"; return false; }
    host = s.Substring(1, close - 1);
    if (!int.TryParse(s.Substring(close + 2), out port) || port < 1 || port > 65535) { error = "BAD_PROXY_PORT"; return false; }
   } else {
    int colon = s.LastIndexOf(':');
    if (colon <= 0) { error = "MISSING_PROXY_PORT"; return false; }
    host = s.Substring(0, colon);
    if (!int.TryParse(s.Substring(colon + 1), out port) || port < 1 || port > 65535) { error = "BAD_PROXY_PORT"; return false; }
   }
   if (string.IsNullOrWhiteSpace(host) || host.Any(char.IsWhiteSpace) || host.Any(char.IsControl)) { error = "BAD_PROXY_HOST"; return false; }
   proxy = new BetaUpstreamProxy { Host = host, Port = port, User = user, Password = pass, UseTls = useTls };
   return true;
  }

  internal sealed class BetaProxiedConnection : IDisposable {
   public TcpClient Tcp { get; init; }
   public Stream Stream { get; init; }
   public void Dispose() {
    try { Stream?.Dispose(); } catch { }
    try { Tcp?.Dispose(); } catch { }
   }
  }

  internal static int ParseHttpStatusCode(string statusLine) {
   if (string.IsNullOrWhiteSpace(statusLine)) return 0;
   int nl = statusLine.IndexOf('\n');
   string first = (nl >= 0 ? statusLine.Substring(0, nl) : statusLine).Trim();
   var parts = first.Split(' ', StringSplitOptions.RemoveEmptyEntries);
   if (parts.Length < 2 || !parts[0].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase)) return 0;
   return int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int code) ? code : 0;
  }

  public async Task<BetaProxiedConnection> DialConnectAsync(string targetHost, int targetPort, TimeSpan budget, CancellationToken ct, int ownProxyPort = 0) {
   using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
   cts.CancelAfter(budget);
   var addrs = IPAddress.TryParse(Host, out var lit) ? new[] { lit } : await Dns.GetHostAddressesAsync(Host, cts.Token).ConfigureAwait(false);
   Exception lastEx = null;
   foreach (var ip in addrs.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)) {
    var normIp = BetaDnsWire.NormalizeIp(ip);
    // F21: never dial back into AGDNS's own listener (a different local proxy on another port stays allowed).
    if (ownProxyPort > 0 && Port == ownProxyPort && IPAddress.IsLoopback(normIp)) continue;
    TcpClient tcp = null;
    Stream stream = null;
    try {
     tcp = new TcpClient(ip.AddressFamily) { NoDelay = true };
     await tcp.ConnectAsync(ip, Port, cts.Token).ConfigureAwait(false);
     stream = tcp.GetStream();
     if (UseTls) {
      var ssl = new SslStream(stream, false);
      await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = Host }, cts.Token).ConfigureAwait(false);
      stream = ssl;
     }
     string auth = !string.IsNullOrEmpty(User)
      ? "Proxy-Authorization: Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(User + ":" + (Password ?? ""))) + "\r\n"
      : "";
     string authority = (targetHost.Contains(':') ? "[" + targetHost + "]" : targetHost) + ":" + targetPort;
     var reqBytes = Encoding.ASCII.GetBytes($"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth}Connection: keep-alive\r\n\r\n");
     await stream.WriteAsync(reqBytes, cts.Token).ConfigureAwait(false);
     await stream.FlushAsync(cts.Token).ConfigureAwait(false);
     string statusLine = await ReadHeaderBlockAsync(stream, cts.Token).ConfigureAwait(false);
     int statusCode = ParseHttpStatusCode(statusLine);
     if (statusCode == 200) {
      BetaNetPin.NoteReached();
      return new BetaProxiedConnection { Tcp = tcp, Stream = stream };
     }
     if (statusCode == 407) throw new IOException("PROXY_AUTH_REQUIRED");
     if (statusCode == 403) throw new IOException("PROXY_FORBIDDEN");
     throw new IOException("PROXY_CONNECT_FAILED");
    } catch (Exception ex) {
     lastEx = ex;
     try { stream?.Dispose(); } catch { }
     tcp?.Dispose();
    }
   }
   throw lastEx ?? new IOException("PROXY_CONNECT_FAILED");
  }

  static async Task<string> ReadHeaderBlockAsync(Stream stream, CancellationToken ct) {
   var buf = new List<byte>(256);
   var one = new byte[1];
   while (buf.Count < 8192) {
    int n = await stream.ReadAsync(one.AsMemory(0, 1), ct).ConfigureAwait(false);
    if (n <= 0) throw new EndOfStreamException("PROXY_EOF");
    buf.Add(one[0]);
    int c = buf.Count;
    if (c >= 4 && buf[c - 4] == '\r' && buf[c - 3] == '\n' && buf[c - 2] == '\r' && buf[c - 1] == '\n') break;
   }
   if (buf.Count >= 8192) throw new InvalidDataException("PROXY_HEADER_TOO_LARGE");
   string all = Encoding.ASCII.GetString(buf.ToArray());
   int nl = all.IndexOf('\n');
   return (nl > 0 ? all.Substring(0, nl) : all).Trim();
  }

  // Current-user DPAPI protection (zero extra packages, credentials never stored plaintext in settings.json).
  [StructLayout(LayoutKind.Sequential)] struct DataBlob { public int cbData; public IntPtr pbData; }
  [DllImport("crypt32.dll", SetLastError = true)] static extern bool CryptProtectData(ref DataBlob dataIn, string desc, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out DataBlob dataOut);
  [DllImport("crypt32.dll", SetLastError = true)] static extern bool CryptUnprotectData(ref DataBlob dataIn, IntPtr desc, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out DataBlob dataOut);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr hMem);

  public static string Protect(string plaintext) {
   if (string.IsNullOrWhiteSpace(plaintext)) return "";
   var raw = Encoding.UTF8.GetBytes(plaintext.Trim());
   var inHandle = GCHandle.Alloc(raw, GCHandleType.Pinned);
   var blobIn = new DataBlob { cbData = raw.Length, pbData = inHandle.AddrOfPinnedObject() };
   try {
    if (!CryptProtectData(ref blobIn, "AGDNS-BetaProxy", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0x01 /* CRYPTPROTECT_UI_FORBIDDEN */, out var blobOut))
     return null;
    try {
     var enc = new byte[blobOut.cbData];
     Marshal.Copy(blobOut.pbData, enc, 0, enc.Length);
     return "dpapi:" + Convert.ToBase64String(enc);
    } finally { LocalFree(blobOut.pbData); }
   } finally { inHandle.Free(); }
  }

  public static string Unprotect(string stored) {
   if (string.IsNullOrWhiteSpace(stored) || !stored.StartsWith("dpapi:", StringComparison.Ordinal)) return "";
   try {
    var enc = Convert.FromBase64String(stored.Substring(6));
    var inHandle = GCHandle.Alloc(enc, GCHandleType.Pinned);
    var blobIn = new DataBlob { cbData = enc.Length, pbData = inHandle.AddrOfPinnedObject() };
    try {
     if (!CryptUnprotectData(ref blobIn, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0x01, out var blobOut))
      return "";
     try {
      var raw = new byte[blobOut.cbData];
      Marshal.Copy(blobOut.pbData, raw, 0, raw.Length);
      return Encoding.UTF8.GetString(raw);
     } finally { LocalFree(blobOut.pbData); }
    } finally { inHandle.Free(); }
   } catch { return ""; }
  }
 }
}
