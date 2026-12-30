using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace AGDNS {
 // Read-only beta diagnostics: client glog analyzer, status ladder, target/updater inspector,
 // build-change watcher, network hygiene checks, log scrubber, and redacted report builder.

 internal static class BetaAtomicFile {
  public static void WriteUtf8Atomic(string path, string content, bool withBom = false) {
   string full = Path.GetFullPath(path);
   PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: true);
   string dir = Path.GetDirectoryName(full);
   if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
   byte[] bytes = new UTF8Encoding(withBom).GetBytes(content ?? "");
   string tmp = full + "." + Environment.ProcessId + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + ".tmp";
   PatcherNativeIo.VerifyNoReparseInPath(tmp, allowMissingTail: true);
   try {
    using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) {
     fs.Write(bytes, 0, bytes.Length);
     fs.Flush(true);
    }
    if (File.Exists(full)) File.Replace(tmp, full, null, ignoreMetadataErrors: true);
    else File.Move(tmp, full);
   } finally {
    try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
   }
  }
 }

 internal static class BetaLogScrubber {
  static readonly Regex UriRx = new Regex(@"(?i)\b(?:https?|tls|wss?|socks5h?|socks4a?|ftp|ssh|file)://[^\s""'<>]+", RegexOptions.Compiled);
  static readonly Regex CredsRx = new Regex(@"[^\s/:]+:[^\s/]*@", RegexOptions.Compiled);
  static readonly Regex BearerRx = new Regex(@"((?:Proxy-)?Authorization\s*:\s*(?:Bearer|Basic)\s+)[^\s""',;]+", RegexOptions.IgnoreCase | RegexOptions.Compiled);
  static readonly Regex SecretParamRx = new Regex(@"\b([A-Za-z0-9_.-]*(?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|token|secret|password|passwd|pwd|hwid|machine[_-]?guid|machineguid|guid|serial(?:[_-]?number)?|device[_-]?id|uuid|foreign[_-]?log|log[_-]?marker|marker)[A-Za-z0-9_.-]*)\s*[""']?\s*[:=]\s*(""[^""]*""|'[^']*'|[^\s""'&,;]+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
  static readonly Regex VerifyUrlRx = new Regex(@"https://([a-z0-9.-]*google\.com)(?:/[^\s""']*)?", RegexOptions.IgnoreCase | RegexOptions.Compiled);
  static readonly Regex ExitIpRx = new Regex(@"(exit|egress|assigned|route)\s*[:=]\s*(\d{1,3}(?:\.\d{1,3}){3})", RegexOptions.IgnoreCase | RegexOptions.Compiled);
  static readonly Regex UserProfileRx = new Regex(@"(?i)\b[A-Za-z]:[\\/]Users[\\/][^\\/\r\n""'<>|]+(?:[\\/][^\s""'<>|,;]*)*", RegexOptions.Compiled);
  static readonly Regex HwidTokenRx = new Regex(@"(?i)\b(?:HWID[-_][A-Za-z0-9._-]{4,}|\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?)\b", RegexOptions.Compiled);
  static readonly Regex LongHexRx = new Regex(@"(?i)\b[0-9a-f]{32,64}\b", RegexOptions.Compiled);

  static string MaskUri(Match m) {
   string raw = m.Value;
   int sep = raw.IndexOf("://", StringComparison.Ordinal);
   if (sep < 0) return raw;
   int start = sep + 3, end = start;
   while (end < raw.Length && raw[end] != '/' && raw[end] != '?' && raw[end] != '#') end++;
   string authority = raw.Substring(start, end - start);
   int at = authority.LastIndexOf('@');
   if (at >= 0) authority = "***:***@" + authority.Substring(at + 1);
   return raw.Substring(0, start) + authority + (end < raw.Length ? "/<redacted>" : "");
  }

  public static string Scrub(string input, string extraSecretDisplay = null) {
   if (string.IsNullOrEmpty(input)) return "";
   string s = input;
   if (!string.IsNullOrWhiteSpace(extraSecretDisplay)) s = s.Replace(extraSecretDisplay, "<proxy>", StringComparison.OrdinalIgnoreCase);
   s = UriRx.Replace(s, MaskUri);
   s = CredsRx.Replace(s, "***:***@");
   s = BearerRx.Replace(s, "$1<redacted>");
   s = SecretParamRx.Replace(s, "$1=<redacted>");
   s = VerifyUrlRx.Replace(s, m => "https://" + m.Groups[1].Value + "/<redacted>");
   s = ExitIpRx.Replace(s, m => m.Groups[1].Value + "=<ip-redacted>");
   s = MaskKnownRoot(s, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "%LOCALAPPDATA%");
   s = MaskKnownRoot(s, Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "%APPDATA%");
   s = MaskKnownRoot(s, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "%USERPROFILE%");
   s = UserProfileRx.Replace(s, "%USERPROFILE%");
   s = MaskIdentifier(s, Environment.UserName, "<user>");
   s = MaskIdentifier(s, Environment.MachineName, "<machine>");
   s = HwidTokenRx.Replace(s, "<hwid-redacted>");
   s = LongHexRx.Replace(s, "<id-redacted>");
   s = MaskIpAddresses(s);
   return s;
  }

  static readonly Regex Ipv6CandidateRx = new Regex(@"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]+(?:%[A-Za-z0-9._-]+)?", RegexOptions.Compiled);
  static readonly Regex Ipv4Rx = new Regex(@"\b(?:\d{1,3}\.){3}\d{1,3}\b", RegexOptions.Compiled);

  // F25 (G12): mask every non-loopback address in the final text (both families, including IPv6 zone IDs), whatever preceded it.
  static string MaskIpAddresses(string text) {
   string MaskV6(Match m) {
    string cand = m.Value.Trim('.', ':');
    int pct = cand.IndexOf('%');
    string parsePart = pct >= 0 ? cand.Substring(0, pct) : cand;
    if (parsePart.Length == 0 || !parsePart.Contains(':')) return m.Value;
    if (IPAddress.TryParse(parsePart, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && !IPAddress.IsLoopback(ip))
     return "<ip-redacted>";
    return m.Value;
   }
   string s = Ipv6CandidateRx.Replace(text, MaskV6);
   return Ipv4Rx.Replace(s, m => IPAddress.TryParse(m.Value, out var ip) && IPAddress.IsLoopback(ip) ? m.Value : "<ip-redacted>");
  }

  static string MaskIdentifier(string text, string value, string token) {
   if (string.IsNullOrWhiteSpace(value) || value.Length < 3) return text;
   return Regex.Replace(text, @"(?<![A-Za-z0-9_-])" + Regex.Escape(value) + @"(?![A-Za-z0-9_-])", token, RegexOptions.IgnoreCase);
  }

  static string MaskKnownRoot(string text, string root, string token) {
   if (string.IsNullOrWhiteSpace(root)) return text;
   return text.Replace(root, token, StringComparison.OrdinalIgnoreCase);
  }
 }

 internal sealed class BetaLogEvent {
  public string Key { get; set; }
  public string Session { get; set; }
  public string Source { get; set; }
  public string Kind { get; set; }
  public DateTime Utc { get; set; }
  public string Host { get; set; }
 }

 internal sealed class BetaLogSummary {
  public List<BetaLogEvent> Events { get; set; } = new List<BetaLogEvent>();
  public long ParseSequence { get; set; }
  public DateTime? LastAnswerUtc { get; set; }
  public int Answers12h { get; set; }
  public string LastAnsweredHost { get; set; }
  public long LastAnswerSeq { get; set; }
  public DateTime? LastRegionRefusalUtc { get; set; }
  public int RegionRefusals10m { get; set; }
  public string LastRefusalHost { get; set; }
  public long LastRegionRefusalSeq { get; set; }
  public DateTime? LastAccountDenialUtc { get; set; }
  public long LastAccountDenialSeq { get; set; }
  public DateTime? LastHttp403Utc { get; set; }
  public long LastHttp403Seq { get; set; }
  public DateTime? LastCapacity503Utc { get; set; }
  public string Capacity503Model { get; set; }
  public long LastCapacity503Seq { get; set; }
  public DateTime? LastQuota429Utc { get; set; }
  public string Quota429Model { get; set; }
  public long LastQuota429Seq { get; set; }
  public DateTime? LastMessageTooLargeUtc { get; set; }
  public string MessageTooLargeDetail { get; set; }
  public long LastMessageTooLargeSeq { get; set; }
  public DateTime? LastSafetyBlockUtc { get; set; }
  public long LastSafetyBlockSeq { get; set; }
  public DateTime? LastRpc404Utc { get; set; }
  public long LastRpc404Seq { get; set; }
  public int Internal500Count12h { get; set; }
  public int Auth401Count10m { get; set; }
  public DateTime? LastStreamDropUtc { get; set; }
  public long LastStreamDropSeq { get; set; }
  public DateTime? LastStreamStartUtc { get; set; }
  public long LastStreamStartSeq { get; set; }
  public DateTime? LastVerificationUtc { get; set; }
  public string VerificationHost { get; set; }
  public long LastVerificationSeq { get; set; }
  public DateTime? LastWfp10013Utc { get; set; }
  public long LastWfp10013Seq { get; set; }
  public DateTime? LastPort8047ConflictUtc { get; set; }
  public long LastPort8047ConflictSeq { get; set; }
  public string[] FilesScanned { get; set; } = Array.Empty<string>();
 }

 // Dual-mode glog analyzer (stateful tailing + bounded 256 KiB history scan).
 internal sealed class BetaLogAnalyzer {
  static readonly Regex GlogStampRx = new Regex(@"^(?:ERROR: logging before google\.Init:\s*)?[IWEF](\d{2})(\d{2})\s+(\d{2}):(\d{2}):(\d{2})", RegexOptions.Compiled);
  static readonly Regex ModelRx = new Regex(@"(?:model|models)[""'=: /\s]+([a-z0-9._-]{3,48})", RegexOptions.IgnoreCase | RegexOptions.Compiled);
  static readonly Regex SizeRx = new Regex(@"(\d+)\s*(?:bytes?|B)\D{0,24}(\d+)\s*MB", RegexOptions.IgnoreCase | RegexOptions.Compiled);
  static readonly Regex VerifyUrlExtractRx = new Regex(@"(?:validation_url|validationUrl|ValidationURL)[""'\\:=\s]+(https://[^\s""'\\,}]*)", RegexOptions.Compiled);
  static readonly Regex HostUrlRx = new Regex(@"https://([a-z0-9.-]+(?:\.googleapis\.com|\.google\.com))", RegexOptions.IgnoreCase | RegexOptions.Compiled);
  static readonly Regex CompletionFailureTokenRx = new Regex(
   @"(?<![A-Za-z0-9_])(?:400|401|403|404|429|500|502|503|504|error|failed|retry|retrying|unsupported_location|eof|cancell?ed|timeout|permission_denied|resource_exhausted|unavailable|internal|unauthenticated|not\s+completed|completed\s*[=:]\s*false|status\s*=\s*(?:err|error|fail|failed))(?![A-Za-z0-9_])",
   RegexOptions.IgnoreCase | RegexOptions.Compiled);
  static readonly Regex Port8047Rx = new Regex(@"127\.0\.0\.1:8047(?!\d)", RegexOptions.Compiled);
  static readonly Regex Num400Rx = new Regex(@"\b400\b", RegexOptions.Compiled);
  static readonly Regex Num401Rx = new Regex(@"\b401\b", RegexOptions.Compiled);
  static readonly Regex Num404Rx = new Regex(@"\b404\b", RegexOptions.Compiled);
  static readonly Regex Num429Rx = new Regex(@"\b429\b", RegexOptions.Compiled);
  static readonly Regex Num500Rx = new Regex(@"\b500\b", RegexOptions.Compiled);
  static readonly Regex Num503Rx = new Regex(@"\b503\b", RegexOptions.Compiled);
  static readonly Regex Num10013Rx = new Regex(@"\b10013\b", RegexOptions.Compiled);
  static readonly Regex HttpStatusRx = new Regex(
   @"(?i)(?:\bHTTP(?:/[0-9.]+)?\s+([1-5][0-9]{2})\b|\bstatus(?:\s+code)?\s*[:=]?\s*([1-5][0-9]{2})\b|\bcode\s*[:=]\s*([1-5][0-9]{2})\b)",
   RegexOptions.Compiled);
  static readonly Regex EofTokenRx = new Regex(@"(?i)\bEOF\b", RegexOptions.Compiled);
  static readonly string[] SafetyMarkers = {
   "SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "RECITATION", "CONTENT_FILTER", "content policy", "blocked by safety", "SPII"
  };
  static bool HasHttpStatus(string line, string code) {
   foreach (Match m in HttpStatusRx.Matches(line ?? ""))
    for (int g = 1; g < m.Groups.Count; g++)
     if (m.Groups[g].Success && m.Groups[g].Value == code) return true;
   return false;
  }

  public static string[] DiscoverClientLogs() {
   var files = new List<string>();
   string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
   if (!string.IsNullOrEmpty(appData) && Directory.Exists(appData)) {
    try {
     foreach (var dir in Directory.EnumerateDirectories(appData, "Antigravity*").Take(8)) {
      string lsLog = Path.Combine(dir, "logs", "language_server.log");
      if (File.Exists(lsLog)) files.Add(lsLog);
      string logsDir = Path.Combine(dir, "logs");
      if (Directory.Exists(logsDir)) {
       var newestSession = Directory.EnumerateDirectories(logsDir).OrderByDescending(d => Directory.GetLastWriteTimeUtc(d)).FirstOrDefault();
       if (newestSession != null) {
        string ideMain = Path.Combine(newestSession, "ls-main.log");
        if (File.Exists(ideMain)) files.Add(ideMain);
       }
      }
     }
    } catch { }
   }
   string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
   if (!string.IsNullOrEmpty(profile)) {
    foreach (var sub in new[] { Path.Combine(".gemini", "antigravity-cli", "log"), Path.Combine(".gemini", "antigravity", "log") }) {
     string dir = Path.Combine(profile, sub);
     if (!Directory.Exists(dir)) continue;
     try {
      var newest = Directory.EnumerateFiles(dir, "cli-*.log").OrderByDescending(f => File.GetLastWriteTimeUtc(f)).FirstOrDefault();
      if (newest != null) files.Add(newest);
     } catch { }
    }
   }
   return files.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
  }

  public static BetaLogSummary ScanFiles(IEnumerable<string> paths, DateTime nowUtc, int tailBytes = 256 * 1024) {
   var sum = new BetaLogSummary();
   var scanned = new List<string>();
   foreach (var path in paths ?? Array.Empty<string>()) {
    if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) continue;
    try {
     using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
     int maxTail = Math.Clamp(tailBytes, 1, 4 * 1024 * 1024);
     long start = Math.Max(0, fs.Length - maxTail);
     fs.Seek(start, SeekOrigin.Begin);
     int toRead = (int)Math.Min(maxTail, Math.Max(0L, fs.Length - start));
     var bytes = new byte[toRead];
     int read = toRead > 0 ? fs.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false) : 0;
     int offset = 0;
     if (start == 0 && read >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) {
      offset = 3;
     } else if (start > 0 && read > 0) {
      int firstNl = Array.IndexOf(bytes, (byte)'\n', 0, read);
      if (firstNl < 0) continue; // entire tail chunk is one partial line
      offset = firstNl + 1;
     }
     string text = Encoding.UTF8.GetString(bytes, offset, Math.Max(0, read - offset));
     string fullPath = path;
     try { fullPath = Path.GetFullPath(path); } catch { }
     string session = "";
     try { session = Path.GetDirectoryName(fullPath) ?? ""; } catch { }
     ParseTextInto(sum, text, nowUtc, hasPriorStamp: false, source: fullPath, session: session);
     scanned.Add(BetaLogScrubber.Scrub(path));
    } catch (OutOfMemoryException) { break; }
      catch { }
   }
   sum.FilesScanned = scanned.ToArray();
   return sum;
  }

  static string HashEventLine(string line) {
   ulong h = 14695981039346656037UL;
   foreach (char c in line ?? "") { h ^= c; h *= 1099511628211UL; }
   return h.ToString("x16");
  }

  static void AddLogEvent(BetaLogSummary sum, string kind, DateTime utc, string host, string line, string source, string session) {
   if (sum == null) return;
   string src = string.IsNullOrEmpty(source) ? "inline" : source;
   string ses = session ?? "";
   string key = ses + "|" + src + "|" + kind + "|" + utc.Ticks.ToString() + "|" + (host ?? "") + "|" + HashEventLine(line);
   sum.Events.Add(new BetaLogEvent { Key = key, Session = ses, Source = src, Kind = kind, Utc = utc, Host = host });
  }

  public static void ParseTextInto(BetaLogSummary sum, string text, DateTime nowUtc, bool hasPriorStamp = true, string source = null, string session = null) {
   if (sum == null || string.IsNullOrEmpty(text)) return;
   if (text[0] == '\uFEFF') text = text.Substring(1);
   if (sum.Events == null) sum.Events = new List<BetaLogEvent>();
   var lines = text.Split('\n');
   string lastHost = null;
   DateTime lastStamp = nowUtc;
   bool stampKnown = hasPriorStamp;
   bool pendingLocationError = false;
   bool generationSeen = false;
   long NextSeq() => ++sum.ParseSequence;
   for (int i = 0; i < lines.Length; i++) {
    string line = lines[i].TrimEnd('\r');
    if (line.Length == 0) continue;
    if (TryParseGlogTimestamp(line, nowUtc, out var ts)) { lastStamp = ts; stampKnown = true; pendingLocationError = false; lastHost = null; generationSeen = false; }
    var hm = HostUrlRx.Match(line);
    if (hm.Success) lastHost = hm.Groups[1].Value.ToLowerInvariant();
    if (!stampKnown) continue;
    bool in10m = nowUtc - lastStamp <= TimeSpan.FromMinutes(10);
    bool in12h = nowUtc - lastStamp <= TimeSpan.FromHours(12);
    if (pendingLocationError && line.Contains("UNSUPPORTED_LOCATION", StringComparison.OrdinalIgnoreCase)) {
     pendingLocationError = false;
     if (in10m) sum.RegionRefusals10m++;
     if (!sum.LastRegionRefusalUtc.HasValue || lastStamp >= sum.LastRegionRefusalUtc.Value) { sum.LastRegionRefusalUtc = lastStamp; sum.LastRefusalHost = lastHost; sum.LastRegionRefusalSeq = NextSeq(); }
     AddLogEvent(sum, "refusal", lastStamp, lastHost, line, source, session);
     continue;
    }
    if (line.Contains("\"error\"", StringComparison.OrdinalIgnoreCase) && line.Contains("{", StringComparison.Ordinal)) pendingLocationError = true;
    bool generation = line.Contains("streamGenerateContent", StringComparison.OrdinalIgnoreCase);
    if (generation) generationSeen = true;
    bool headers200 = generation && (line.Contains("ResponseID", StringComparison.OrdinalIgnoreCase) || HasHttpStatus(line, "200") ||
     line.Contains(":status: 200", StringComparison.OrdinalIgnoreCase) || line.Contains("status code 200", StringComparison.OrdinalIgnoreCase));
    if (headers200) {
     // A response ID or HTTP 200 headers mean the stream started, never that the model finished.
     if (!sum.LastStreamStartUtc.HasValue || lastStamp >= sum.LastStreamStartUtc.Value) { sum.LastStreamStartUtc = lastStamp; sum.LastStreamStartSeq = NextSeq(); }
    }
    bool safetyHit = SafetyMarkers.Any(m => line.Contains(m, StringComparison.OrdinalIgnoreCase));
    bool completedGeneration =
     (generation || line.Contains("GenerateContent", StringComparison.OrdinalIgnoreCase)) &&
     (line.Contains("completed", StringComparison.OrdinalIgnoreCase) ||
      line.Contains("stream finished", StringComparison.OrdinalIgnoreCase) ||
      line.Contains("status=OK", StringComparison.OrdinalIgnoreCase)) &&
     !CompletionFailureTokenRx.IsMatch(line) && !safetyHit;
    if (completedGeneration) {
     if (in12h) sum.Answers12h++;
     if (!sum.LastAnswerUtc.HasValue || lastStamp >= sum.LastAnswerUtc.Value) {
      sum.LastAnswerUtc = lastStamp;
      sum.LastAnsweredHost = lastHost;
      sum.LastAnswerSeq = NextSeq();
     }
     AddLogEvent(sum, "answer", lastStamp, lastHost, line, source, session);
     continue;
    }
    if (line.Contains("UNSUPPORTED_LOCATION", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("User location is not supported", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("aicode_fallback", StringComparison.OrdinalIgnoreCase) && line.Contains("ineligib", StringComparison.OrdinalIgnoreCase)) {
     if (in10m) sum.RegionRefusals10m++;
     if (!sum.LastRegionRefusalUtc.HasValue || lastStamp >= sum.LastRegionRefusalUtc.Value) { sum.LastRegionRefusalUtc = lastStamp; sum.LastRefusalHost = lastHost; sum.LastRegionRefusalSeq = NextSeq(); }
     AddLogEvent(sum, "refusal", lastStamp, lastHost, line, source, session);
     continue;
    }
    if (line.Contains("account is not eligible", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("no paid tier", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("not available in your location", StringComparison.OrdinalIgnoreCase)) {
     if (!sum.LastAccountDenialUtc.HasValue || lastStamp >= sum.LastAccountDenialUtc.Value) { sum.LastAccountDenialUtc = lastStamp; sum.LastAccountDenialSeq = NextSeq(); }
     continue;
    }
    if (line.Contains("VALIDATION_REQUIRED", StringComparison.Ordinal)) {
     string vHost = TryExtractSafeVerificationHost(lines, i);
     if (vHost != null && (!sum.LastVerificationUtc.HasValue || lastStamp >= sum.LastVerificationUtc.Value)) {
      sum.LastVerificationUtc = lastStamp;
      sum.VerificationHost = vHost;
      sum.LastVerificationSeq = NextSeq();
     }
     continue;
    }
    if (Num401Rx.IsMatch(line) && line.Contains("UNAUTHENTICATED", StringComparison.OrdinalIgnoreCase)) {
     if (in10m) sum.Auth401Count10m++;
     continue;
    }
    if (!line.Contains("proxyconnect", StringComparison.OrdinalIgnoreCase) && (HasHttpStatus(line, "403") || line.Contains("PERMISSION_DENIED", StringComparison.OrdinalIgnoreCase))) {
     if (!sum.LastHttp403Utc.HasValue || lastStamp >= sum.LastHttp403Utc.Value) { sum.LastHttp403Utc = lastStamp; sum.LastHttp403Seq = NextSeq(); }
     continue;
    }
    if (Num503Rx.IsMatch(line) && (line.Contains("capacity", StringComparison.OrdinalIgnoreCase) || line.Contains("high traffic", StringComparison.OrdinalIgnoreCase) || line.Contains("overloaded", StringComparison.OrdinalIgnoreCase))) {
     if (!sum.LastCapacity503Utc.HasValue || lastStamp >= sum.LastCapacity503Utc.Value) {
      sum.LastCapacity503Utc = lastStamp;
      sum.LastCapacity503Seq = NextSeq();
      var mm = ModelRx.Match(line);
      if (mm.Success) sum.Capacity503Model = mm.Groups[1].Value;
     }
     continue;
    }
    if (line.Contains("RESOURCE_EXHAUSTED", StringComparison.OrdinalIgnoreCase) ||
        Num429Rx.IsMatch(line) && (line.Contains("quota", StringComparison.OrdinalIgnoreCase) || HasHttpStatus(line, "429") || line.Contains("too many requests", StringComparison.OrdinalIgnoreCase))) {
     if (!sum.LastQuota429Utc.HasValue || lastStamp >= sum.LastQuota429Utc.Value) {
      sum.LastQuota429Utc = lastStamp;
      sum.LastQuota429Seq = NextSeq();
      var mm = ModelRx.Match(line);
      if (mm.Success) sum.Quota429Model = mm.Groups[1].Value;
     }
     continue;
    }
    if (Num400Rx.IsMatch(line) && line.Contains("exceeds", StringComparison.OrdinalIgnoreCase) && line.Contains("MB", StringComparison.OrdinalIgnoreCase)) {
     if (!sum.LastMessageTooLargeUtc.HasValue || lastStamp >= sum.LastMessageTooLargeUtc.Value) {
      sum.LastMessageTooLargeUtc = lastStamp;
      sum.LastMessageTooLargeSeq = NextSeq();
      var sm = SizeRx.Match(line);
      sum.MessageTooLargeDetail = sm.Success ? sm.Groups[1].Value + " B / " + sm.Groups[2].Value + " MB" : "payload exceeds limit";
     }
     continue;
    }
    if (safetyHit) {
     if (!sum.LastSafetyBlockUtc.HasValue || lastStamp >= sum.LastSafetyBlockUtc.Value) { sum.LastSafetyBlockUtc = lastStamp; sum.LastSafetyBlockSeq = NextSeq(); }
     continue;
    }
    if (!line.Contains("proxy", StringComparison.OrdinalIgnoreCase) &&
        ((Num404Rx.IsMatch(line) && line.Contains("NOT_FOUND", StringComparison.OrdinalIgnoreCase)) || HasHttpStatus(line, "404"))) {
     if (!sum.LastRpc404Utc.HasValue || lastStamp >= sum.LastRpc404Utc.Value) { sum.LastRpc404Utc = lastStamp; sum.LastRpc404Seq = NextSeq(); }
     continue;
    }
    if (Num500Rx.IsMatch(line) && line.Contains("INTERNAL", StringComparison.OrdinalIgnoreCase) && in12h) {
     sum.Internal500Count12h++;
     continue;
    }
    bool eofFailure = line.Contains("unexpected EOF", StringComparison.OrdinalIgnoreCase) ||
     line.Contains("closed network connection", StringComparison.OrdinalIgnoreCase) ||
     EofTokenRx.IsMatch(line) && (line.Contains("failed", StringComparison.OrdinalIgnoreCase) || line.Contains("error", StringComparison.OrdinalIgnoreCase) ||
      line.Contains("stream", StringComparison.OrdinalIgnoreCase) || generation || generationSeen);
    if (eofFailure && !line.Contains("summary", StringComparison.OrdinalIgnoreCase)) {
     if (!sum.LastStreamDropUtc.HasValue || lastStamp >= sum.LastStreamDropUtc.Value) { sum.LastStreamDropUtc = lastStamp; sum.LastStreamDropSeq = NextSeq(); }
     AddLogEvent(sum, "stream_drop", lastStamp, lastHost, line, source, session);
     continue;
    }
    if (!line.Contains("proxyconnect", StringComparison.OrdinalIgnoreCase) &&
        (Num10013Rx.IsMatch(line) || line.Contains("WSAEACCES", StringComparison.OrdinalIgnoreCase) || line.Contains("forbidden by its access permissions", StringComparison.OrdinalIgnoreCase))) {
     if (!sum.LastWfp10013Utc.HasValue || lastStamp >= sum.LastWfp10013Utc.Value) { sum.LastWfp10013Utc = lastStamp; sum.LastWfp10013Seq = NextSeq(); }
     continue;
    }
    if (!line.Contains("proxyconnect", StringComparison.OrdinalIgnoreCase) && Port8047Rx.IsMatch(line)) {
     if (!sum.LastPort8047ConflictUtc.HasValue || lastStamp >= sum.LastPort8047ConflictUtc.Value) { sum.LastPort8047ConflictUtc = lastStamp; sum.LastPort8047ConflictSeq = NextSeq(); }
    }
   }
  }

  public static bool TryParseGlogTimestamp(string line, DateTime nowUtc, out DateTime utc) {
   utc = nowUtc;
   int scan = Math.Min(line.Length, 200);
   string head = line.Substring(0, scan);
   var m = GlogStampRx.Match(head);
   if (!m.Success) return false;
   if (!int.TryParse(m.Groups[1].Value, out int month) || !int.TryParse(m.Groups[2].Value, out int day) ||
       !int.TryParse(m.Groups[3].Value, out int hour) || !int.TryParse(m.Groups[4].Value, out int min) ||
       !int.TryParse(m.Groups[5].Value, out int sec)) return false;
   if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 59) return false;
   var localNow = nowUtc.ToLocalTime();
   for (int yearOffset = 0; yearOffset >= -1; yearOffset--) {
    int y = localNow.Year + yearOffset;
    if (day > DateTime.DaysInMonth(y, month)) continue;
    var cand = new DateTime(y, month, day, hour, min, sec, DateTimeKind.Local).ToUniversalTime();
    if (cand <= nowUtc.AddSeconds(5)) { utc = cand; return true; }
   }
   return false;
  }

  // Strictly validates extracted validation_url: https://, <=8 KiB, no control/whitespace/userinfo/port/backslash, exact google.com or *.google.com.
  public static string TryExtractSafeVerificationHost(string[] lines, int hitIdx) {
   int from = Math.Max(0, hitIdx - 4);
   int to = Math.Min(lines.Length - 1, hitIdx + 12);
   var window = string.Join(" ", lines.Skip(from).Take(to - from + 1));
   var m = VerifyUrlExtractRx.Match(window);
   if (!m.Success) return null;
   string raw = m.Groups[1].Value.Trim();
   if (raw.Length > 8192 || raw.Contains('\\') || raw.Any(c => char.IsControl(c) || char.IsWhiteSpace(c))) return null;
   if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)) return null;
   if (!string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase)) return null;
   if (!string.IsNullOrEmpty(uri.UserInfo) || !uri.IsDefaultPort) return null;
   string host = uri.IdnHost.ToLowerInvariant();
   if (host == "google.com" || host.EndsWith(".google.com", StringComparison.Ordinal)) return host;
   return null;
  }
 }

 internal enum BetaStatusTone { Off, Wait, Fixing, Action, Ok }

 internal sealed record BetaStatusVerdict(BetaStatusTone Tone, string Code, string Title, string Detail, string SuggestedAction);

 internal sealed class BetaStatusInput {
  public DateTime NowUtc { get; set; } = DateTime.UtcNow;
  public bool InstallsFound { get; set; } = true;
  public bool BetaEnabled { get; set; }
  public bool ProxyWanted { get; set; }
  public bool ServiceHealthy { get; set; } = true;
  public bool WslBackendDetected { get; set; }
  public bool? InternetReachableByUi { get; set; }
  public BetaLogSummary Logs { get; set; }
  public BetaGateSnapshot Gate { get; set; }
 }

 // Pure 21-step status precedence ladder: green Ok strictly requires a proven model answer newer than any refusal.
 internal static class BetaStatusEngine {
  public static BetaStatusVerdict Evaluate(BetaStatusInput x) {
   x ??= new BetaStatusInput();
   var logs = x.Logs ?? new BetaLogSummary();
   var now = x.NowUtc;
   bool gateFresh = x.Gate != null && !BetaGateSnapshot.IsStale(x.Gate, now);
   long lastAnsSeq = logs.LastAnswerSeq;
   bool AfterAnswer(DateTime? ev, long evSeq) {
    if (!ev.HasValue) return false;
    if (!logs.LastAnswerUtc.HasValue) return true;
    if (ev.Value != logs.LastAnswerUtc.Value) return ev.Value > logs.LastAnswerUtc.Value;
    if (evSeq != 0 || lastAnsSeq != 0) return evSeq > lastAnsSeq;
    return false;
   }
   bool RecentUnanswered(DateTime? ev, TimeSpan win, long evSeq = 0) => ev.HasValue && now - ev.Value <= win && AfterAnswer(ev, evSeq);

   if (!x.InstallsFound && !x.BetaEnabled) return new BetaStatusVerdict(BetaStatusTone.Off, "NO_INSTALLS", "No client installs found", "Add a manual installation folder in Beta Center.", "add_install");
   if (RecentUnanswered(logs.LastVerificationUtc, TimeSpan.FromMinutes(30), logs.LastVerificationSeq)) return new BetaStatusVerdict(BetaStatusTone.Action, "VALIDATION_REQUIRED", "Account verification required", "Google requested verification on " + (logs.VerificationHost ?? "google.com") + ".", "verify_account");
   if (RecentUnanswered(logs.LastAccountDenialUtc, TimeSpan.FromMinutes(20), logs.LastAccountDenialSeq)) return new BetaStatusVerdict(BetaStatusTone.Action, "ACCOUNT_INELIGIBLE", "Account or plan restriction", "The server declined this account/plan independently of DNS routing.", "check_account");
   if (RecentUnanswered(logs.LastHttp403Utc, TimeSpan.FromMinutes(10), logs.LastHttp403Seq)) return new BetaStatusVerdict(BetaStatusTone.Action, "HTTP_403_FORBIDDEN", "Access denied (403)", "The server rejected the request (HTTP 403). Check account access and sign in again.", "check_account");
   if (logs.Auth401Count10m >= 2 && (!logs.LastAnswerUtc.HasValue || now - logs.LastAnswerUtc.Value > TimeSpan.FromMinutes(10)))
    return new BetaStatusVerdict(BetaStatusTone.Action, "AUTH_401_REPEATED", "Sign-in expired (401)", "Repeated UNAUTHENTICATED responses; sign in again in the client.", "none");
   if (RecentUnanswered(logs.LastCapacity503Utc, TimeSpan.FromMinutes(10), logs.LastCapacity503Seq)) return new BetaStatusVerdict(BetaStatusTone.Action, "SERVER_503_CAPACITY", "Upstream capacity limit (503)", "Model temporarily overloaded" + (string.IsNullOrEmpty(logs.Capacity503Model) ? "." : ": " + logs.Capacity503Model), "none");
   if (RecentUnanswered(logs.LastQuota429Utc, TimeSpan.FromMinutes(10), logs.LastQuota429Seq)) return new BetaStatusVerdict(BetaStatusTone.Action, "SERVER_429_QUOTA", "Quota exhausted (429)", "Rate or quota limit reached" + (string.IsNullOrEmpty(logs.Quota429Model) ? "." : ": " + logs.Quota429Model), "none");
   if (RecentUnanswered(logs.LastMessageTooLargeUtc, TimeSpan.FromMinutes(10), logs.LastMessageTooLargeSeq)) return new BetaStatusVerdict(BetaStatusTone.Action, "MESSAGE_TOO_LARGE", "Payload too large (400)", logs.MessageTooLargeDetail ?? "Message exceeds server limit.", "none");
   if (RecentUnanswered(logs.LastSafetyBlockUtc, TimeSpan.FromMinutes(10), logs.LastSafetyBlockSeq)) return new BetaStatusVerdict(BetaStatusTone.Action, "SAFETY_BLOCK", "Content safety filter", "Request was blocked by upstream content policy.", "none");
   if (RecentUnanswered(logs.LastRpc404Utc, TimeSpan.FromMinutes(10), logs.LastRpc404Seq)) return new BetaStatusVerdict(BetaStatusTone.Action, "RPC_404", "Upstream RPC not found (404)", "Transient model/endpoint 404 (distinct from proxy errors).", "none");
   if (RecentUnanswered(logs.LastPort8047ConflictUtc, TimeSpan.FromMinutes(20), logs.LastPort8047ConflictSeq)) return new BetaStatusVerdict(BetaStatusTone.Action, "PORT_8047_CONFLICT", "Competing local gateway (8047)", "Another local tool is listening or targeted on 127.0.0.1:8047.", "none");
   if (!x.BetaEnabled) return new BetaStatusVerdict(BetaStatusTone.Off, "BETA_OFF", "Beta features disabled", "Enable Beta features to activate diagnostics or local relay.", "enable_beta");
   if (x.ProxyWanted && !x.ServiceHealthy) return new BetaStatusVerdict(BetaStatusTone.Action, "SERVICE_UNHEALTHY", "Local relay needs attention", "Restart the local Beta relay in Beta Center.", "repair");
   if (gateFresh && x.Gate.Blockers?.Length > 0) {
    var b = x.Gate.Blockers[0];
    return new BetaStatusVerdict(BetaStatusTone.Action, "BIND_" + b.Cause.ToString().ToUpperInvariant(), $"Port {b.Port} ({b.Protocol}) blocked", b.Hint + (string.IsNullOrEmpty(b.Owner) ? "" : " [" + b.Owner + "]"), "repair");
   }
   if (gateFresh && BetaGateSnapshot.IsCutOff(x.Gate, now)) {
    if (x.InternetReachableByUi == false)
     return new BetaStatusVerdict(BetaStatusTone.Off, "NO_INTERNET", "No internet connection", "Both UI and relay cannot reach the internet.", "none");
    return x.InternetReachableByUi == true
     ? new BetaStatusVerdict(BetaStatusTone.Action, "RELAY_CUT_OFF", "Local relay blocked from internet", "UI reaches the internet, but the relay has no replies for 4+ minutes.", "repair")
     : new BetaStatusVerdict(BetaStatusTone.Action, "RELAY_CUT_OFF", "Local relay traffic failures", "Local relay recorded request failures for 4+ minutes (UI internet check not measured).", "repair");
   }
   if (x.WslBackendDetected) return new BetaStatusVerdict(BetaStatusTone.Action, "WSL_BACKEND", "Client uses WSL backend", "Antigravity is configured with a WSL backend; Windows loopback rules may not apply inside WSL.", "check_wsl");
   if (RecentUnanswered(logs.LastWfp10013Utc, TimeSpan.FromMinutes(15), logs.LastWfp10013Seq)) return new BetaStatusVerdict(BetaStatusTone.Action, "DIRECT_WFP_10013", "Direct socket blocked (10013)", "Firewall/WFP denied direct dial tcp (WSAEACCES).", "check_firewall");
   if (RecentUnanswered(logs.LastStreamDropUtc, TimeSpan.FromMinutes(10), logs.LastStreamDropSeq)) return new BetaStatusVerdict(BetaStatusTone.Action, "STREAM_DROPPED", "Generation stream dropped", "The connection ended early (EOF). Restart Antigravity after switching DNS. If this repeats, check the VPN or proxy route.", "none");
   if (AfterAnswer(logs.LastRegionRefusalUtc, logs.LastRegionRefusalSeq)) {
    if (now - logs.LastRegionRefusalUtc.Value > TimeSpan.FromMinutes(10)) return new BetaStatusVerdict(BetaStatusTone.Wait, "REFUSAL_STALE", "Needs fresh check", "Last region refusal is older than 10 minutes.", "none");
    if (logs.RegionRefusals10m >= 12) return new BetaStatusVerdict(BetaStatusTone.Action, "REFUSAL_LOOP", "Repeated region refusals", "12+ refusals in the last 10 minutes; switch DNS profile or check routing.", "switch_profile");
    return new BetaStatusVerdict(BetaStatusTone.Fixing, "REFUSAL_ACTIVE", "Active region refusal", "Last refusal on " + (logs.LastRefusalHost ?? "gate host") + ".", "none");
   }
   if (RecentUnanswered(logs.LastStreamStartUtc, TimeSpan.FromMinutes(10), logs.LastStreamStartSeq))
    return new BetaStatusVerdict(BetaStatusTone.Wait, "STREAM_STARTED", "Generation started", "Response headers received. Completion is unconfirmed.", "none");
   if (logs.LastAnswerUtc.HasValue && now - logs.LastAnswerUtc.Value <= TimeSpan.FromHours(12))
    return new BetaStatusVerdict(BetaStatusTone.Ok, "MODEL_ANSWERED", "Model answered", "Verified stream response at " + logs.LastAnswerUtc.Value.ToLocalTime().ToString("HH:mm:ss") + ".", "none");
   if (x.Gate != null && BetaGateSnapshot.IsStale(x.Gate, now))
    return new BetaStatusVerdict(BetaStatusTone.Wait, "RELAY_STARTING", "Waiting for relay status", "Local relay record is stale or starting up.", "none");
   return new BetaStatusVerdict(BetaStatusTone.Wait, "READY_UNPROVEN", "Ready — awaiting model test", "Send a message in the client to confirm end-to-end streaming.", "none");
  }
 }

 internal static class BetaStatusLocalizer {
  public static string Title(BetaStatusVerdict v) {
   if (v == null) return "";
   if (L.En) return v.Title;
   return v.Code switch {
    "NO_INSTALLS" => "Клиенты не найдены",
    "VALIDATION_REQUIRED" => "Нужно подтверждение аккаунта",
    "ACCOUNT_INELIGIBLE" => "Ограничение аккаунта или плана",
    "HTTP_403_FORBIDDEN" => "Доступ запрещён (403)",
    "AUTH_401_REPEATED" => "Сессия истекла (401)",
    "SERVER_503_CAPACITY" => "Перегрузка сервера модели (503)",
    "SERVER_429_QUOTA" => "Исчерпана квота (429)",
    "MESSAGE_TOO_LARGE" => "Слишком большой запрос (400)",
    "SAFETY_BLOCK" => "Блокировка фильтром безопасности",
    "RPC_404" => "Endpoint модели не найден (404)",
    "PORT_8047_CONFLICT" => "Конфликт локального порта 8047",
    "BETA_OFF" => "Бета-функции выключены",
    "SERVICE_UNHEALTHY" => "Локальный релей требует внимания",
    "RELAY_CUT_OFF" => "Нет связи через локальный релей",
    "NO_INTERNET" => "Нет подключения к интернету",
    "WSL_BACKEND" => "Клиент использует WSL",
    "DIRECT_WFP_10013" => "Прямое соединение заблокировано (10013)",
    "STREAM_DROPPED" => "Поток ответа оборван",
    "REFUSAL_STALE" => "Нет свежих данных",
    "REFUSAL_LOOP" => "Повторяющиеся отказы региона",
    "REFUSAL_ACTIVE" => "Активный отказ региона",
    "STREAM_STARTED" => "Ответ начат, завершение не подтверждено",
    "MODEL_ANSWERED" => "Модель ответила",
    "RELAY_STARTING" => "Ожидание статуса релея",
    "READY_UNPROVEN" => "Пока тихо. Жду первый запрос",
    _ => v.Code.StartsWith("BIND_", StringComparison.Ordinal) ? "Локальный порт занят или заблокирован" : v.Title
   };
  }
  public static string Detail(BetaStatusVerdict v) {
   if (v == null) return "";
   if (L.En) return v.Detail;
   return v.Code switch {
    "NO_INSTALLS" => "Добавьте папку установки вручную в Центре бета-функций.",
    "VALIDATION_REQUIRED" => "Google запросил проверку аккаунта. Откройте клиент и подтвердите вход.",
    "ACCOUNT_INELIGIBLE" => "Сервер отклонил аккаунт или тариф независимо от маршрута DNS.",
    "HTTP_403_FORBIDDEN" => "Сервер отклонил запрос (HTTP 403). Проверьте доступ аккаунта и войдите снова.",
    "AUTH_401_REPEATED" => "Повторяющиеся ответы UNAUTHENTICATED — войдите в аккаунт заново в клиенте.",
    "SERVER_503_CAPACITY" => "Сервер модели временно перегружен. Повторите запрос чуть позже.",
    "SERVER_429_QUOTA" => "Достигнут лимит запросов или квоты для текущей модели.",
    "MESSAGE_TOO_LARGE" => "Размер сообщения превышает ограничение сервера.",
    "SAFETY_BLOCK" => "Запрос отклонён правилами безопасности сервиса.",
    "RPC_404" => "Временный ответ 404 от конечной точки модели (не ошибка локального шлюза).",
    "PORT_8047_CONFLICT" => "Другой локальный инструмент занимает порт 127.0.0.1:8047.",
    "BETA_OFF" => "Включите бета-функции для диагностики или локальных служб.",
    "SERVICE_UNHEALTHY" => "Перезапустите локальные службы в Центре бета-функций.",
    "WSL_BACKEND" => "Antigravity настроен через WSL; локальные правила Windows могут не действовать внутри WSL.",
    "DIRECT_WFP_10013" => "Брандмауэр или WFP заблокировал прямое подключение (WSAEACCES).",
    "STREAM_DROPPED" => "Соединение оборвалось раньше конца ответа (EOF). Перезапустите клиент или проверьте VPN.",
    "REFUSAL_STALE" => "Последний отказ региона был больше 10 минут назад — нужна свежая проверка.",
    "REFUSAL_LOOP" => "12+ отказов региона за 10 минут. Смените DNS-профиль или проверьте маршрут.",
    "REFUSAL_ACTIVE" => "Зафиксирован недавний отказ региона в журнале клиента.",
    "READY_UNPROVEN" => "Отправьте сообщение в клиенте для проверки полного ответа модели.",
    "RELAY_STARTING" => "Нет свежих данных от локального релея или идёт запуск.",
    "RELAY_CUT_OFF" => "У локального релея зафиксированы сбои запросов за последние 4+ минуты.",
    "STREAM_STARTED" => "Заголовок ответа получен. Завершение потока пока не подтверждено.",
    "MODEL_ANSWERED" => "Подтверждённый ответ потока получен в журнале клиента.",
    "NO_INTERNET" => "Нет доступа к интернету.",
    _ when v.Code.StartsWith("BIND_", StringComparison.Ordinal) => "Не удалось открыть локальный порт — освободите его или проверьте брандмауэр.",
    _ => v.Detail
   };
  }
 }

 internal sealed record BetaTargetInfo(string Path, string MagicKind, long SizeKiB, string SymlinkTarget, bool UpdaterBusy);

 // Read-only binary magic/size/symlink inspector, updater-busy detector, editor extension scanner, WSL helpers, and settled build watcher.
 internal static class BetaTargetInspector {
  public static string IdentifyMagic(byte[] header) {
   if (header == null || header.Length == 0) return "Empty";
   if (header.Length >= 2 && header[0] == (byte)'M' && header[1] == (byte)'Z') {
    if (header.Length >= 64) {
     int peOff = BitConverter.ToInt32(header, 60);
     if (peOff >= 0 && peOff + 6 <= header.Length && header[peOff] == (byte)'P' && header[peOff + 1] == (byte)'E') {
      ushort machine = BitConverter.ToUInt16(header, peOff + 4);
      if (machine == 0x8664) return "PE32+ (x64)";
      if (machine == 0xAA64) return "PE32+ (ARM64)";
      if (machine == 0x014C) return "PE32 (x86)";
      return "PE (0x" + machine.ToString("X4") + ")";
     }
    }
    return "PE";
   }
   if (header.Length >= 4 && header[0] == 0x7F && header[1] == (byte)'E' && header[2] == (byte)'L' && header[3] == (byte)'F') return "ELF";
   if (header.Length >= 4) {
    uint m = BitConverter.ToUInt32(header, 0);
    if (m == 0xFEEDFACE || m == 0xFEEDFACF || m == 0xCEFAEDFE || m == 0xCFFAEDFE || m == 0xBEBAFECA || m == 0xCAFEBABE) return "Mach-O";
   }
   if (header.Length >= 2 && header[0] == (byte)'#' && header[1] == (byte)'!') return "Shebang Script";
   if (header.All(b => b == 9 || b == 10 || b == 13 || (b >= 32 && b < 127) || b >= 128)) return "JS/Text";
   return "Binary/Unknown";
  }

  public static BetaTargetInfo InspectFile(string path) {
   if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return new BetaTargetInfo(path ?? "", "Missing", 0, null, false);
   try {
    var fi = new FileInfo(path);
    string linkTarget = null;
    try { linkTarget = fi.LinkTarget; } catch { }
    var buf = new byte[(int)Math.Min(4096L, Math.Max(0L, fi.Length))];
    using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
     if (buf.Length > 0) fs.ReadAtLeast(buf, buf.Length, throwOnEndOfStream: false);
    }
    return new BetaTargetInfo(BetaLogScrubber.Scrub(path), IdentifyMagic(buf), fi.Length / 1024, linkTarget != null ? BetaLogScrubber.Scrub(linkTarget) : null, false);
   } catch { return new BetaTargetInfo(BetaLogScrubber.Scrub(path), "Unreadable", 0, null, false); }
  }

  // Read-only updater-busy detection: inspects running process image paths without ever opening installer files for write.
  public static string[] DetectBusyUpdaters() {
   var hits = new List<string>();
   string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
   if (string.IsNullOrEmpty(local)) return Array.Empty<string>();
   var pendingDirs = new[] {
    Path.Combine(local, "Programs", "Antigravity", "pending"),
    Path.Combine(local, "antigravity-updater", "pending")
   }.Where(Directory.Exists)
    .Select(d => d.EndsWith(Path.DirectorySeparatorChar) ? d : d + Path.DirectorySeparatorChar)
    .ToArray();
   if (pendingDirs.Length == 0) return Array.Empty<string>();
   var procs = Process.GetProcesses();
   foreach (var p in procs) {
    try {
     string exe = p.MainModule?.FileName;
     if (!string.IsNullOrEmpty(exe) && pendingDirs.Any(d => exe.StartsWith(d, StringComparison.OrdinalIgnoreCase)))
      hits.Add(Path.GetFileName(exe) + " (PID " + p.Id + ")");
    } catch { }
    finally { p.Dispose(); }
   }
   return hits.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
  }

  public static string[] DiscoverEditorExtensions() {
   var found = new List<string>();
   string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
   if (string.IsNullOrEmpty(profile)) return Array.Empty<string>();
   foreach (var dot in new[] { ".vscode", ".vscode-insiders", ".vscode-oss", ".cursor", ".windsurf" }) {
    string extRoot = Path.Combine(profile, dot, "extensions");
    if (!Directory.Exists(extRoot)) continue;
    try {
     foreach (var dir in Directory.EnumerateDirectories(extRoot, "google.google-antigravity-*"))
      found.Add(dot + "/" + Path.GetFileName(dir));
    } catch { }
   }
   string geminiBin = Path.Combine(profile, ".gemini", "bin", "agy.exe");
   if (File.Exists(geminiBin)) found.Add("~/.gemini/bin/agy.exe");
   return found.ToArray();
  }

  public static string ConvertWslPathToWindows(string posixPath, string distro) {
   if (string.IsNullOrWhiteSpace(posixPath) || string.IsNullOrWhiteSpace(distro)) return null;
   if (Regex.IsMatch(posixPath, @"^/mnt/([a-zA-Z])(/.*)?$")) {
    char drive = char.ToUpperInvariant(posixPath[5]);
    string rest = posixPath.Length > 6 ? posixPath.Substring(6).Replace('/', '\\') : "\\";
    return drive + ":" + rest;
   }
   if (!posixPath.StartsWith("/")) return null;
   return @"\\wsl.localhost\" + distro.Trim() + posixPath.Replace('/', '\\');
  }

  public static string ConvertWindowsPathToWsl(string winPath) {
   if (string.IsNullOrWhiteSpace(winPath)) return null;
   var m = Regex.Match(winPath, @"^([a-zA-Z]):\\(.*)$");
   if (m.Success) return "/mnt/" + char.ToLowerInvariant(m.Groups[1].Value[0]) + "/" + m.Groups[2].Value.Replace('\\', '/');
   var w = Regex.Match(winPath, @"^\\\\wsl(?:\.localhost|\$)\\[^\\]+\\(.*)$", RegexOptions.IgnoreCase);
   if (w.Success) return "/" + w.Groups[1].Value.Replace('\\', '/');
   return null;
  }

  static bool LooksLikeInstallRoot(string dir, out bool accessDenied) {
   accessDenied = false;
   if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) return false;
   try {
    if (Directory.Exists(Path.Combine(dir, "resources", "bin")) ||
        Directory.Exists(Path.Combine(dir, "resources", "app")) ||
        Directory.Exists(Path.Combine(dir, "resources", "app.asar.unpacked")) ||
        File.Exists(Path.Combine(dir, "resources", "app.asar")) ||
        File.Exists(Path.Combine(dir, "out", "main.js")) ||
        File.Exists(Path.Combine(dir, "bin", "agy.exe")) ||
        File.Exists(Path.Combine(dir, "agy.exe")) ||
        File.Exists(Path.Combine(dir, "agy", "bin", "agy.exe")) ||
        File.Exists(Path.Combine(dir, "agy", "agy.exe")) ||
        File.Exists(Path.Combine(dir, ".gemini", "bin", "agy.exe")) ||
        File.Exists(Path.Combine(dir, ".antigravity", "bin", "agy.exe")) ||
        File.Exists(Path.Combine(dir, ".local", "bin", "agy.exe"))) return true;
    foreach (string f in Directory.EnumerateFiles(dir, "language_server*.exe")) {
     if (PatchScanner.AllowedLanguageServerExeRegex.IsMatch(Path.GetFileName(f))) return true;
    }
    foreach (string appDir in Directory.EnumerateDirectories(dir, "app-*")) {
     if (LooksLikeInstallRoot(appDir, out bool subDenied)) return true;
     if (subDenied) accessDenied = true;
    }
   } catch (UnauthorizedAccessException) { accessDenied = true; }
   catch (System.Security.SecurityException) { accessDenied = true; }
   catch { }
   return false;
  }

  public static string ResolveManualInstallRoot(string input) => ResolveManualInstallRoot(input, out _);

  public static string ResolveManualInstallRoot(string input, out string errorCode) {
   errorCode = null;
   if (string.IsNullOrWhiteSpace(input)) { errorCode = "EMPTY"; return null; }
   string cur = input.Trim().Trim('"', '\'');
   if (cur.Length == 0) { errorCode = "EMPTY"; return null; }
   try { cur = Path.GetFullPath(cur); } catch { errorCode = "INVALID_PATH"; return null; }
   string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
   if (!string.IsNullOrEmpty(win)) {
    string winRoot = win.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    if (string.Equals(cur.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar), winRoot, StringComparison.OrdinalIgnoreCase) ||
        cur.StartsWith(winRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
        cur.StartsWith(winRoot + Path.AltDirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) {
     errorCode = "SYSTEM_DIR";
     return null;
    }
   }
   bool isFile = false;
   try {
    var attrs = File.GetAttributes(cur);
    isFile = (attrs & FileAttributes.Directory) == 0;
   } catch (UnauthorizedAccessException) { errorCode = "ACCESS_DENIED"; return null; }
   catch (System.Security.SecurityException) { errorCode = "ACCESS_DENIED"; return null; }
   catch (FileNotFoundException) { errorCode = "NOT_FOUND"; return null; }
   catch (DirectoryNotFoundException) { errorCode = "NOT_FOUND"; return null; }
   catch (PathTooLongException) { errorCode = "INVALID_PATH"; return null; }
   catch {
    if (!File.Exists(cur) && !Directory.Exists(cur)) { errorCode = "NOT_FOUND"; return null; }
    isFile = File.Exists(cur) && !Directory.Exists(cur);
   }
   if (isFile) cur = Path.GetDirectoryName(cur);
   bool sawDenied = false;
   for (int depth = 0; depth < 4 && !string.IsNullOrEmpty(cur); depth++) {
    if (LooksLikeInstallRoot(cur, out bool denied)) {
     try { PatcherNativeIo.VerifyNoReparseInPath(cur, allowMissingTail: false); } catch { errorCode = "UNSAFE_PATH"; return null; }
     return cur;
    }
    if (denied) sawDenied = true;
    cur = Path.GetDirectoryName(cur);
   }
   errorCode = sawDenied ? "ACCESS_DENIED" : "NOT_INSTALL_ROOT";
   return null;
  }

  static string[] BuildStandardInstallRoots() {
   string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
   string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
   string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
   string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
   var roots = new List<string>();
   void Add(string root) { if (!string.IsNullOrWhiteSpace(root)) roots.Add(root); }
   if (!string.IsNullOrEmpty(local)) {
    Add(Path.Combine(local, "Programs", "Antigravity"));
    Add(Path.Combine(local, "Antigravity"));
    Add(Path.Combine(local, "Programs", "Antigravity IDE"));
    Add(Path.Combine(local, "Antigravity IDE"));
    Add(Path.Combine(local, "Programs", "AntigravityIDE"));
    Add(Path.Combine(local, "AntigravityIDE"));
    Add(Path.Combine(local, "Programs", "agy"));
    Add(Path.Combine(local, "agy"));
    Add(Path.Combine(local, "agy", "bin"));
   }
   if (!string.IsNullOrEmpty(pf)) {
    Add(Path.Combine(pf, "Antigravity"));
    Add(Path.Combine(pf, "Antigravity IDE"));
    Add(Path.Combine(pf, "AntigravityIDE"));
    Add(Path.Combine(pf, "agy"));
   }
   if (!string.IsNullOrEmpty(pf86)) {
    Add(Path.Combine(pf86, "Antigravity"));
    Add(Path.Combine(pf86, "Antigravity IDE"));
    Add(Path.Combine(pf86, "AntigravityIDE"));
    Add(Path.Combine(pf86, "agy"));
   }
   if (!string.IsNullOrEmpty(profile)) {
    Add(Path.Combine(profile, ".gemini"));
    Add(Path.Combine(profile, ".gemini", "bin"));
    Add(Path.Combine(profile, ".antigravity"));
    Add(Path.Combine(profile, ".local"));
   }
   return roots.ToArray();
  }

#if TESTS
  internal static string[] StandardInstallRootsForTest;
#endif

  static string NormalizeDir(string path) {
   if (string.IsNullOrWhiteSpace(path)) return null;
   try {
    string full = Path.GetFullPath(path.Trim().Trim('"', '\''));
    string root = Path.GetPathRoot(full);
    if (!string.Equals(full, root, StringComparison.OrdinalIgnoreCase)) full = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    return full;
   } catch { return null; }
  }

  public static string[] DiscoverStandardInstalls(IEnumerable<string> manualRoots = null) {
   var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   IEnumerable<string> standardRoots = BuildStandardInstallRoots();
#if TESTS
   if (StandardInstallRootsForTest != null) standardRoots = StandardInstallRootsForTest;
#endif
   foreach (string raw in standardRoots ?? Array.Empty<string>()) {
    string root = NormalizeDir(raw);
    if (!string.IsNullOrEmpty(root)) roots.Add(root);
   }
   if (manualRoots != null) {
    foreach (string raw in manualRoots) {
     if (string.IsNullOrWhiteSpace(raw)) continue;
     string resolved = ResolveManualInstallRoot(raw);
     if (string.IsNullOrEmpty(resolved)) continue;
     string root = NormalizeDir(resolved);
     if (!string.IsNullOrEmpty(root)) roots.Add(root);
    }
   }
   var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   void AddFile(string full) {
    if (string.IsNullOrWhiteSpace(full)) return;
    try {
     if (!File.Exists(full)) return;
     string canon = Path.GetFullPath(full);
     PatcherNativeIo.VerifyNoReparseInPath(canon, allowMissingTail: false);
     files.Add(canon);
    } catch { }
   }
   void ScanDir(string targetDir) {
    PatcherNativeIo.VerifyNoReparseInPath(targetDir, allowMissingTail: false);
    foreach (string rel in PatchScanner.StandardInstallArtifactRelPaths) AddFile(Path.Combine(targetDir, rel));
    foreach (string relDir in PatchScanner.StandardLanguageServerRelDirs) {
     string scanDir = string.IsNullOrEmpty(relDir) ? targetDir : Path.Combine(targetDir, relDir);
     if (!Directory.Exists(scanDir)) continue;
     try {
      PatcherNativeIo.VerifyNoReparseInPath(scanDir, allowMissingTail: false);
      foreach (string file in Directory.GetFiles(scanDir, "language_server*.exe")) {
       if (PatchScanner.AllowedLanguageServerExeRegex.IsMatch(Path.GetFileName(file))) AddFile(file);
      }
     } catch { }
    }
   }
   void ScanRoot(string dir) {
    if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) return;
    try {
     string fullDir = Path.GetFullPath(dir);
     ScanDir(fullDir);
     try {
      foreach (string appDir in Directory.GetDirectories(fullDir, "app-*")) {
       try { ScanDir(appDir); } catch { }
      }
     } catch { }
    } catch { }
   }
   foreach (string root in roots) ScanRoot(root);
   return files.OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToArray();
  }

  public static bool DetectWslBackend() {
   try {
    string wslJson = null;
    string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    if (!string.IsNullOrEmpty(appData)) {
     string p = Path.Combine(appData, "Antigravity", "wsl_state.json");
     if (File.Exists(p) && new FileInfo(p).Length <= 16 * 1024) wslJson = File.ReadAllText(p, Encoding.UTF8);
    }
    return Interference.AntigravityWslSignals(Environment.GetEnvironmentVariable, wslJson).Length > 0;
   } catch { return false; }
  }
 }

 // Read-only settled (size, mtime) build-change watcher: alerts user to re-scan; NEVER auto-patches or kills processes.
 internal sealed class BetaBuildWatcher {
  readonly Dictionary<string, (long Size, DateTime Mtime, int Streak, bool Alerted, bool Baseline)> state = new Dictionary<string, (long, DateTime, int, bool, bool)>(StringComparer.OrdinalIgnoreCase);

  public void Reset() => state.Clear();

  public string[] Poll(IEnumerable<string> paths) {
   var alerts = new List<string>();
   var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   foreach (var path in paths ?? Array.Empty<string>()) {
    if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) continue;
    seen.Add(path);
    try {
     var fi = new FileInfo(path);
     long size = fi.Length;
     var mtime = fi.LastWriteTimeUtc;
     if (!state.TryGetValue(path, out var prev)) {
      state[path] = (size, mtime, 1, false, true);
      continue;
     }
     if (prev.Size == size && prev.Mtime == mtime) {
      int streak = Math.Min(10, prev.Streak + 1);
      bool alerted = prev.Alerted;
      bool baseline = prev.Baseline;
      if (streak >= 2 && baseline) {
       // First settled version is the baseline: it never alerts.
       baseline = false;
       alerted = true;
      } else if (streak >= 2 && !alerted && !baseline) {
       // F24: exactly one alert, only after the new version stabilizes (two equal observations).
       alerted = true;
       alerts.Add(BetaLogScrubber.Scrub(path));
      }
      state[path] = (size, mtime, streak, alerted, baseline);
     } else {
      // Intermediate write in progress: remember as pending, alert nothing yet.
      state[path] = (size, mtime, 1, false, false);
     }
    } catch { }
   }
   if (state.Count > seen.Count) {
    foreach (string stale in state.Keys.Where(k => !seen.Contains(k)).ToArray())
     state.Remove(stale);
   }
   return alerts.ToArray();
  }
#if TESTS
  internal int TrackedCountForTest => state.Count;
#endif
 }

 // Read-only system proxy/WPAD, UAC EnableLUA, IPv4 precedence, legacy browser policy, hosts encoding & AG_LS_PROXY hygiene.
 internal static class BetaNetworkHygiene {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct WinHttpCurrentUserIeProxyConfig {
   [MarshalAs(UnmanagedType.Bool)] public bool AutoDetect;
   public IntPtr AutoConfigUrl;
   public IntPtr Proxy;
   public IntPtr ProxyBypass;
  }
  [DllImport("winhttp.dll", SetLastError = true)]
  static extern bool WinHttpGetIEProxyConfigForCurrentUser(ref WinHttpCurrentUserIeProxyConfig cfg);
  [DllImport("kernel32.dll")]
  static extern IntPtr GlobalFree(IntPtr hMem);

  static readonly object wpadLock = new object();
  static (DateTime UntilUtc, string Summary) wpadCache;

  public static bool IsValidWpadUrl(string url) {
   if (string.IsNullOrWhiteSpace(url) || url.Length > 2048) return false;
   if (url.Any(c => char.IsControl(c) || char.IsWhiteSpace(c))) return false;
   if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;
   if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) return false;
   if (!string.IsNullOrEmpty(uri.UserInfo) || uri.Port < 1 || uri.Port > 65535) return false;
   return !string.IsNullOrWhiteSpace(uri.IdnHost);
  }

  public static string ReadSystemProxySummary(bool force = false) {
   lock (wpadLock) {
    if (!force && wpadCache.UntilUtc > DateTime.UtcNow && wpadCache.Summary != null) return wpadCache.Summary;
   }
   var cfg = new WinHttpCurrentUserIeProxyConfig();
   string summary = "Direct (no system proxy)";
   try {
    if (WinHttpGetIEProxyConfigForCurrentUser(ref cfg)) {
     var parts = new List<string>();
     if (cfg.AutoDetect) parts.Add("WPAD AutoDetect");
     if (cfg.AutoConfigUrl != IntPtr.Zero) {
      string pac = Marshal.PtrToStringUni(cfg.AutoConfigUrl);
      parts.Add("PAC=" + (IsValidWpadUrl(pac) ? BetaLogScrubber.Scrub(pac) : "<invalid-pac-url>"));
     }
     if (cfg.Proxy != IntPtr.Zero) {
      parts.Add("Proxy=" + BetaLogScrubber.Scrub(Marshal.PtrToStringUni(cfg.Proxy)));
     }
     if (parts.Count > 0) summary = string.Join("; ", parts);
    }
   } catch { summary = "WinHTTP query unavailable"; }
   finally {
    if (cfg.AutoConfigUrl != IntPtr.Zero) GlobalFree(cfg.AutoConfigUrl);
    if (cfg.Proxy != IntPtr.Zero) GlobalFree(cfg.Proxy);
    if (cfg.ProxyBypass != IntPtr.Zero) GlobalFree(cfg.ProxyBypass);
   }
   lock (wpadLock) wpadCache = (DateTime.UtcNow.AddSeconds(30), summary);
   return summary;
  }

  internal static string LocalizeSystemProxySummary(string summary, bool english) {
   if (string.IsNullOrWhiteSpace(summary)) return summary;
   if (string.Equals(summary, "Direct (no system proxy)", StringComparison.Ordinal)) return english ? "direct" : "напрямую";
   if (english) return summary;
   if (string.Equals(summary, "WinHTTP query unavailable", StringComparison.Ordinal)) return "запрос WinHTTP недоступен";
   var parts = summary.Split(new[] { "; " }, StringSplitOptions.None);
   bool changed = false;
   for (int i = 0; i < parts.Length; i++) {
    string p = parts[i];
    if (string.Equals(p, "WPAD AutoDetect", StringComparison.Ordinal)) {
     parts[i] = "автоопределение WPAD";
     changed = true;
    } else if (p.StartsWith("PAC=", StringComparison.Ordinal)) {
     string val = p.Substring(4);
     if (string.Equals(val, "<invalid-pac-url>", StringComparison.Ordinal)) val = "<недопустимый URL>";
     parts[i] = "сценарий PAC: " + val;
     changed = true;
    } else if (p.StartsWith("Proxy=", StringComparison.Ordinal)) {
     parts[i] = "сервер: " + p.Substring(6);
     changed = true;
    }
   }
   return changed ? string.Join("; ", parts) : summary;
  }

  public static bool? ReadEnableLua() {
   try {
    using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", false);
    if (k?.GetValue("EnableLUA") is int v) return v != 0;
   } catch { }
   return null;
  }

  public static bool HasGlobalIpv6Address() {
   try {
    foreach (var nic in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)) {
     foreach (var ua in nic.GetIPProperties().UnicastAddresses) {
      var ip = BetaDnsWire.NormalizeIp(ua.Address);
      if (ip == null || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) continue;
      if (ip.IsIPv6LinkLocal || IPAddress.IsLoopback(ip)) continue;
      return true;
     }
    }
   } catch { }
   return false;
  }

  public static string[] AuditLegacyBrowserPolicies() {
   var hits = new List<string>();
   string[] roots = {
    @"SOFTWARE\Policies\Google\Chrome",
    @"SOFTWARE\Policies\Microsoft\Edge",
    @"SOFTWARE\Policies\BraveSoftware\Brave",
    @"SOFTWARE\Policies\Yandex\YandexBrowser",
    @"SOFTWARE\Policies\Mozilla\Firefox"
   };
   foreach (var (hiveName, hive) in new[] { ("HKCU", Registry.CurrentUser), ("HKLM", Registry.LocalMachine) }) {
    foreach (var path in roots) {
     try {
      using var k = hive.OpenSubKey(path, false);
      if (k == null) continue;
      if (k.GetValue("ProxySettings") != null) hits.Add($"{hiveName}\\{path}\\ProxySettings");
      if (k.GetValue("ProxyMode") != null) hits.Add($"{hiveName}\\{path}\\ProxyMode");
      using var ffk = k.OpenSubKey("Proxy", false);
      if (ffk != null && ffk.GetValueNames().Length > 0) hits.Add($"{hiveName}\\{path}\\Proxy");
     } catch { }
    }
   }
   return hits.ToArray();
  }

  // Encoding-safe hosts block inspector (UTF-8 / UTF-16 LE/BE BOM; refuses raw NUL bytes without BOM).
  public static string InspectHostsFileEncoding(byte[] rawBytes, out bool safeToEdit) {
   safeToEdit = false;
   if (rawBytes == null) return "missing";
   if (rawBytes.Length >= 2 && rawBytes[0] == 0xFF && rawBytes[1] == 0xFE) {
    safeToEdit = rawBytes.Length % 2 == 0;
    return safeToEdit ? "UTF-16 LE BOM" : "UTF-16 LE (odd length)";
   }
   if (rawBytes.Length >= 2 && rawBytes[0] == 0xFE && rawBytes[1] == 0xFF) {
    safeToEdit = rawBytes.Length % 2 == 0;
    return safeToEdit ? "UTF-16 BE BOM" : "UTF-16 BE (odd length)";
   }
   if (rawBytes.Contains((byte)0)) return "Binary/NUL (refused)";
   safeToEdit = true;
   return rawBytes.Length >= 3 && rawBytes[0] == 0xEF && rawBytes[1] == 0xBB && rawBytes[2] == 0xBF ? "UTF-8 BOM" : "UTF-8 / ANSI";
  }

  public static bool HasForeignHttpsProxy(Func<string, string> readEnv) {
   readEnv ??= Environment.GetEnvironmentVariable;
   string v = readEnv("HTTPS_PROXY");
   if (string.IsNullOrWhiteSpace(v)) v = readEnv("https_proxy");
   return !string.IsNullOrWhiteSpace(v);
  }

  public static string CheckAgLsProxyEnv(Func<string, string> readEnv) {
   readEnv ??= Environment.GetEnvironmentVariable;
   string ag = readEnv("AG_LS_PROXY");
   if (string.IsNullOrWhiteSpace(ag)) return "not set";
   return "set: " + BetaLogScrubber.Scrub(ag);
  }

  public static int? ParseIpv4PrefixPrecedence(string netshPrefixPoliciesOutput) {
   if (string.IsNullOrWhiteSpace(netshPrefixPoliciesOutput)) return null;
   var m = Regex.Match(netshPrefixPoliciesOutput, @"^\s*(\d+)\s+\d+\s+::ffff:0:0/96\b", RegexOptions.Multiline | RegexOptions.IgnoreCase);
   return m.Success && int.TryParse(m.Groups[1].Value, out int prec) ? prec : null;
  }

  // Encoding-safe reversible hosts marker block updater (operates strictly on supplied bytes; never touches system hosts implicitly).
  public static byte[] UpsertHostsMarkerBlock(byte[] originalBytes, string beginMarker, string endMarker, IEnumerable<string> lines, out string error) {
   error = null;
   string enc = InspectHostsFileEncoding(originalBytes ?? Array.Empty<byte>(), out bool safe);
   if (!safe) { error = "UNSAFE_HOSTS_ENCODING:" + enc; return null; }
   Encoding encoding = enc switch {
    "UTF-16 LE BOM" => new UnicodeEncoding(false, true),
    "UTF-16 BE BOM" => new UnicodeEncoding(true, true),
    "UTF-8 BOM" => new UTF8Encoding(true),
    _ => new UTF8Encoding(false)
   };
   int preambleLen = enc.Contains("UTF-16") ? 2 : (enc == "UTF-8 BOM" ? 3 : 0);
   string text = originalBytes != null && originalBytes.Length > preambleLen ? encoding.GetString(originalBytes, preambleLen, originalBytes.Length - preambleLen) : "";
   var rawLines = text.Replace("\r\n", "\n").Split('\n').ToList();
   var outLines = new List<string>();
   bool skipping = false;
   foreach (var l in rawLines) {
    if (l.Trim() == beginMarker) { skipping = true; continue; }
    if (skipping) { if (l.Trim() == endMarker) skipping = false; continue; }
    outLines.Add(l);
   }
   while (outLines.Count > 0 && outLines[^1].Length == 0) outLines.RemoveAt(outLines.Count - 1);
   var add = (lines ?? Array.Empty<string>()).Where(s => !string.IsNullOrWhiteSpace(s)).ToArray();
   if (add.Length > 0) {
    if (outLines.Count > 0) outLines.Add("");
    outLines.Add(beginMarker);
    outLines.AddRange(add);
    outLines.Add(endMarker);
   }
   string finalTxt = string.Join("\r\n", outLines) + (outLines.Count > 0 ? "\r\n" : "");
   using var ms = new MemoryStream();
   if (preambleLen > 0) { var pre = encoding.GetPreamble(); ms.Write(pre, 0, pre.Length); }
   var body = encoding.GetBytes(finalTxt);
   ms.Write(body, 0, body.Length);
   return ms.ToArray();
  }

  // Non-destructive JSONC property inspection helper (ignores // comments and trailing commas).
  public static string ReadJsoncStringProperty(string jsoncText, string key) {
   if (string.IsNullOrWhiteSpace(jsoncText) || string.IsNullOrWhiteSpace(key)) return null;
   try {
    using var doc = JsonDocument.Parse(jsoncText.TrimStart('\uFEFF'), new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
    if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty(key, out var val) && val.ValueKind == JsonValueKind.String)
     return val.GetString();
   } catch { }
   return null;
  }
 }

 internal sealed class BetaReportSnapshot {
  public BetaLogSummary Logs { get; init; }
  public BetaGateSnapshot Gate { get; init; }
  public bool? WslBackendDetected { get; init; }
  public string SystemProxySummary { get; init; }
  public bool? GlobalIpv6 { get; init; }
  public bool? EnableLua { get; init; }
  public BetaPortDiagnostics.BetaEgressSnapshot Egress { get; init; }
  public string AgLsProxy { get; init; }
  public bool? ForeignHttpsProxy { get; init; }
  public string[] BusyUpdaters { get; init; }
  public string[] EditorExtensions { get; init; }
  public string[] LegacyBrowserPolicies { get; init; }
  public string LastLogWriteError { get; init; }
 }

 internal static class BetaReportBuilder {
  static readonly Regex SafeExceptionNameRx = new Regex(@"^[A-Za-z][A-Za-z0-9_]{0,63}Exception$", RegexOptions.Compiled);

  public static string FormatLogWriteError(string rawCode, bool english) {
   if (string.IsNullOrWhiteSpace(rawCode)) return "";
   string code = BetaLogScrubber.Scrub(rawCode.Replace("\r", " ").Replace("\n", " ")).Trim();
   if (code.Length == 0) return "";
   return code switch {
    "UnauthorizedAccessException" => english ? "access denied (UnauthorizedAccessException)" : "нет доступа к файлу",
    "DirectoryNotFoundException" => english ? "folder not found (DirectoryNotFoundException)" : "папка не найдена",
    "PathTooLongException" => english ? "path too long (PathTooLongException)" : "слишком длинный путь",
    "IOException" => english ? "disk I/O error (IOException)" : "ошибка записи на диск",
    "OutOfMemoryException" => english ? "out of memory (OutOfMemoryException)" : "недостаточно памяти",
    "SecurityException" => english ? "blocked by security policy (SecurityException)" : "заблокировано политикой безопасности",
    _ => english
     ? (SafeExceptionNameRx.IsMatch(code) ? $"write failed ({code})" : "write failed")
     : "ошибка записи на диск"
   };
  }

  public static string BuildRedactedReport(AppSettings settings, BetaServiceController svc = null, BetaReportSnapshot snapshot = null) {
   static string Clean(string value) => BetaLogScrubber.Scrub((value ?? "").Replace("\r", " ").Replace("\n", " "));
   var now = DateTime.UtcNow;
   bool masterOn = settings?.BetaFeaturesEnabled == true;
   var logs = snapshot?.Logs ?? (masterOn && settings.BetaClientLogDiagnostics
    ? BetaLogAnalyzer.ScanFiles(BetaLogAnalyzer.DiscoverClientLogs(), now)
    : new BetaLogSummary());
   var gate = snapshot?.Gate ?? svc?.BuildSnapshot() ?? BetaGateSnapshot.TryRead();
   bool gateFresh = gate != null && !BetaGateSnapshot.IsStale(gate, now);
   bool wsl = snapshot?.WslBackendDetected ?? BetaTargetInspector.DetectWslBackend();
   bool svcHealthy = svc != null
    ? !(settings?.BetaLocalProxy == true && !svc.ProxyRunning)
    : !(settings?.BetaLocalProxy == true && gateFresh && gate.ProxyPort <= 0);
   var verdict = BetaStatusEngine.Evaluate(new BetaStatusInput {
    NowUtc = now,
    BetaEnabled = masterOn,
    ProxyWanted = settings?.BetaLocalProxy == true,
    ServiceHealthy = svcHealthy,
    WslBackendDetected = wsl,
    InternetReachableByUi = null,
    Logs = logs,
    Gate = gate
   });
   var sb = new StringBuilder();
   sb.AppendLine("AGDNS Beta Diagnostic Report (redacted — zero HWID / credentials)");
   sb.AppendLine($"Version: {AppInfo.Version}");
   sb.AppendLine($"Generated (UTC): {now:yyyy-MM-dd HH:mm:ss}Z");
   sb.AppendLine($"Status: [{verdict.Tone}] {verdict.Code} — {Clean(verdict.Title)} ({Clean(verdict.Detail)})");
   sb.AppendLine($"BetaEnabled: {settings?.BetaFeaturesEnabled} | AutoReserve: {settings?.BetaAutoReserve} | HideExp: {settings?.BetaHideExperimentalProfiles}");
   if (svc != null) {
    sb.AppendLine($"LocalProxy: {svc.ProxyRunning} (port {svc.ProxyPort}) | DnsRelay: {svc.DnsRelayRunning} (port {svc.DnsRelayPort}) | LoopbackDoor: {svc.LoopbackDoorRunning}");
   } else if (gateFresh) {
    sb.AppendLine($"LocalProxy: {gate.ProxyPort > 0} (port {gate.ProxyPort}) | DnsRelay: {gate.DnsRelayPort > 0} (port {gate.DnsRelayPort}) | LoopbackDoor: {gate.LoopbackDoorActive}");
   } else {
    sb.AppendLine("LocalProxy: unknown (port unknown) | DnsRelay: unknown (port unknown) | LoopbackDoor: unknown");
   }
   string sysProxy = snapshot?.SystemProxySummary ?? BetaNetworkHygiene.ReadSystemProxySummary();
   bool globalV6 = snapshot?.GlobalIpv6 ?? BetaNetworkHygiene.HasGlobalIpv6Address();
   bool? lua = snapshot?.EnableLua ?? BetaNetworkHygiene.ReadEnableLua();
   sb.AppendLine($"SystemProxy/WPAD: {Clean(sysProxy)}");
   sb.AppendLine($"GlobalIPv6: {globalV6} | EnableLUA: {lua}");
   var eg = snapshot?.Egress ?? BetaPortDiagnostics.MeasureWindowsEgress();
   sb.AppendLine($"Egress: ifIndex={eg.BestIfIndex} | VPN={eg.VpnActive}" + (eg.ActiveTunnelProducts.Length > 0 ? " (" + string.Join(", ", eg.ActiveTunnelProducts.Select(Clean)) + ")" : ""));
   string agLs = snapshot?.AgLsProxy ?? BetaNetworkHygiene.CheckAgLsProxyEnv(null);
   bool foreignHttps = snapshot?.ForeignHttpsProxy ?? BetaNetworkHygiene.HasForeignHttpsProxy(null);
   sb.AppendLine($"AG_LS_PROXY: {Clean(agLs)} | ForeignHTTPS_PROXY: {foreignHttps}");
   string up = BetaUpstreamProxy.Unprotect(settings?.BetaUpstreamProxyProtected);
   sb.AppendLine("UpstreamProxy: " + Clean(BetaUpstreamProxy.TryParse(up, out var parsedUp, out _) ? parsedUp.DisplayMasked() : "none"));
   var busyUpd = snapshot?.BusyUpdaters ?? BetaTargetInspector.DetectBusyUpdaters();
   sb.AppendLine("BusyUpdaters: " + (busyUpd.Length == 0 ? "none" : string.Join(", ", busyUpd.Select(Clean))));
   var exts = snapshot?.EditorExtensions ?? BetaTargetInspector.DiscoverEditorExtensions();
   sb.AppendLine("EditorExtensions: " + (exts.Length == 0 ? "none" : string.Join(", ", exts.Select(Clean))));
   var legacyPol = snapshot?.LegacyBrowserPolicies ?? BetaNetworkHygiene.AuditLegacyBrowserPolicies();
   sb.AppendLine("LegacyBrowserPolicies: " + (legacyPol.Length == 0 ? "none" : string.Join(", ", legacyPol.Select(Clean))));
   sb.AppendLine($"Logs: answers12h={logs.Answers12h}, refusals10m={logs.RegionRefusals10m}, auth401={logs.Auth401Count10m}, internal500={logs.Internal500Count12h}, verifyHost={Clean(logs.VerificationHost ?? "none")}");
   string logWriteErr = snapshot?.LastLogWriteError ?? svc?.Log?.LastWriteError;
   if (!string.IsNullOrWhiteSpace(logWriteErr))
    sb.AppendLine("BetaLogWriteError: " + Clean(FormatLogWriteError(logWriteErr, english: true)));
   if (gate?.Routes?.Length > 0) {
    sb.AppendLine("Routes:");
    foreach (var r in gate.Routes)
     sb.AppendLine($"  - {Clean(r.Label)} tier={r.Tier} usable={r.Usable} lat={r.LatencyMs?.ToString("0") ?? "-"}ms ok={r.AnswerCount} ref={r.RefusalCount} open={r.OpenTunnels} benchMin={r.BenchRemainingMinutes} lastOk={r.LastOkUtc?.ToString("HH:mm:ss'Z'") ?? "-"} lastRef={r.LastRefusalUtc?.ToString("HH:mm:ss'Z'") ?? "-"}");
   }
   var tail = svc?.Log.Tail(60) ?? Array.Empty<string>();
   if (tail.Length > 0) {
    sb.AppendLine("RecentBetaLog:");
    foreach (var line in tail) sb.AppendLine("  " + Clean(line));
   }
   // Final defense-in-depth pass over the finished text; preserve ONLY the Version header line so a literal IP matching the version string in logs still gets redacted.
   const string versionHeaderToken = "Version: __AGDNS_VERSION_PLACEHOLDER__";
   string versionHeader = "Version: " + AppInfo.Version;
   string report = sb.ToString();
   if (report.Contains(versionHeader, StringComparison.Ordinal)) {
    int idx = report.IndexOf(versionHeader, StringComparison.Ordinal);
    report = report.Substring(0, idx) + versionHeaderToken + report.Substring(idx + versionHeader.Length);
   }
   report = BetaLogScrubber.Scrub(report);
   return report.Replace(versionHeaderToken, versionHeader);
  }
 }
}
