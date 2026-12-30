using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 // Layer 3 of the catalog architecture: user-owned custom DoH profiles stored locally outside
 // the immutable embedded catalog and optional signed catalog layer. Every entry passes strict
 // transport, URI, IP, and collision validation; never bypasses AddressPolicy or ConnectionTrust.
 public sealed class CustomProfileEntry {
  public string Id { get; set; } = "";
  public string Name { get; set; } = "";
  public string Template { get; set; } = "";
  public string[] Servers { get; set; } = Array.Empty<string>();
  public string Note { get; set; } = "";
  public string CreatedUtc { get; set; } = "";
  public string UpdatedUtc { get; set; } = "";

  public ProfileSpec ToProfileSpec() => new ProfileSpec {
   Id = Id,
   Slot = "U",
   Template = Template,
   Servers = Servers ?? Array.Empty<string>(),
   Custom = true,
   Origin = "custom",
   Note = Note,
   NoteEn = Note
  };
 }

 public sealed class CustomProfileVerifyResult {
  public bool Ok;
  public string Code = "";
  public string LayerSummary = "";
  public string[] DiscoveredServers = Array.Empty<string>();
  public string[] ValidatedServers = Array.Empty<string>();
  public bool AntiBotDetected;
  public bool RateLimited;
  public bool HttpWarning;
  public string Detail = "";
 }

 public sealed class CustomProfileOpResult {
  public bool Ok;
  public string Code = "";
  public string Message = "";
  public CustomProfileEntry Entry;
  public int ImportedCount;
 }

 public sealed class CustomProfileReadResult {
  public bool Ok;
  public string Code;
  public List<CustomProfileEntry> Profiles = new List<CustomProfileEntry>();
  public int CollisionCount;
  public string[] CollisionIds = Array.Empty<string>();
 }

 public static class CustomProfileStore {
  public const string ExportSchema = "agdns-custom-profiles";
  public const int CurrentSchema = 1;
  public const int MaxProfiles = 32;
  public const int MaxFileBytes = 256 * 1024;
  public const int MaxIdLength = 28;
  public const int MaxNameLength = 28;
  public const int MaxTemplateLength = 256;
  public const int MaxNoteLength = 200;

  static readonly Regex CanonicalIdRegex = new Regex(@"^custom\.[a-z0-9][a-z0-9._-]{0,20}$", RegexOptions.Compiled);
  static readonly char[] ForbiddenShellChars = { '$', '`', ';', '|', '&', '<', '>', '"', '\'', '\r', '\n', '\t', '\0' };

  internal static string DefaultPath => Path.Combine(AppSettings.UserDataDir, "custom-profiles.json");
  internal static string OverridePath { get; set; }
  public static string ActivePath => string.IsNullOrWhiteSpace(OverridePath) ? DefaultPath : OverridePath;
  public static string LastLoadNote { get; private set; }

  sealed class DocumentModel {
   public string Schema { get; set; } = ExportSchema;
   public int Version { get; set; } = CurrentSchema;
   public List<CustomProfileEntry> Profiles { get; set; } = new List<CustomProfileEntry>();
  }

  static Mutex OpenMutex(string path) {
   string key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Path.GetFullPath(path).ToUpperInvariant()))).Substring(0, 16);
   return new Mutex(false, "AgDnsCustomProfiles-" + key, new NamedWaitHandleOptions { CurrentUserOnly = true, CurrentSessionOnly = false });
  }

  static bool HasUnsafeChars(string value) => !string.IsNullOrEmpty(value) && value.Any(c => char.IsControl(c) || ForbiddenShellChars.Contains(c));

  public static bool IsCustomId(string id) => !string.IsNullOrWhiteSpace(id) && CanonicalIdRegex.IsMatch(id.Trim());

  public static bool IsBuiltInOrReservedName(string candidate) {
   if (string.IsNullOrWhiteSpace(candidate)) return true;
   string c = candidate.Trim();
   if (string.Equals(c, AppSettings.CustomProfileId, StringComparison.OrdinalIgnoreCase)
    || string.Equals(c, "default", StringComparison.OrdinalIgnoreCase)
    || string.Equals(c, "auto", StringComparison.OrdinalIgnoreCase)) return true;
   return ProfileCatalog.BuiltIn.Find(c) != null || ProfileCatalog.BuiltIn.FindRetired(c) != null;
  }

  public static string GenerateId(string name, string template, IEnumerable<string> existingIds = null) {
   var taken = new HashSet<string>(existingIds ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
   string seed = (name ?? "").Trim().ToLowerInvariant();
   if (string.IsNullOrEmpty(seed) && Uri.TryCreate(template ?? "", UriKind.Absolute, out var u)) seed = u.IdnHost.ToLowerInvariant();
   var sb = new StringBuilder();
   bool prevDash = false;
   foreach (char ch in seed) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) { sb.Append(ch); prevDash = false; }
    else if (ch == '.' || ch == '_' || ch == '-') { if (sb.Length > 0 && !prevDash) { sb.Append(ch); prevDash = ch == '-'; } }
    else if (!prevDash && sb.Length > 0) { sb.Append('-'); prevDash = true; }
   }
   string slug = sb.ToString().Trim('-', '.', '_');
   if (string.IsNullOrEmpty(slug)) slug = "dns-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(template ?? Guid.NewGuid().ToString("N")))).Substring(0, 8).ToLowerInvariant();
   if (slug.Length > 18) slug = slug.Substring(0, 18).TrimEnd('-', '.', '_');
   if (string.IsNullOrEmpty(slug)) slug = "provider";
   string candidate = "custom." + slug;
   if (!taken.Contains(candidate) && !IsBuiltInOrReservedName(candidate) && CanonicalIdRegex.IsMatch(candidate)) return candidate;
   for (int n = 2; n < 1000; n++) {
    string suffix = "-" + n;
    int maxSlug = MaxIdLength - "custom.".Length - suffix.Length;
    string trimmed = slug.Length > maxSlug ? slug.Substring(0, Math.Max(1, maxSlug)).TrimEnd('-', '.', '_') : slug;
    if (string.IsNullOrEmpty(trimmed)) trimmed = "p";
    string numbered = "custom." + trimmed + suffix;
    if (!taken.Contains(numbered) && !IsBuiltInOrReservedName(numbered) && CanonicalIdRegex.IsMatch(numbered)) return numbered;
   }
   return "custom.p" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Guid.NewGuid().ToString("N")))).Substring(0, 12).ToLowerInvariant();
  }

  static bool TryCanonicalTemplate(string raw, out string canonical, out Uri uri) {
   canonical = null; uri = null;
   string rawTmpl = (raw ?? "").Trim();
   if (rawTmpl.Length == 0 || rawTmpl.Length > MaxTemplateLength) return false;
   if (rawTmpl.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || ForbiddenShellChars.Contains(c))) return false;
   if (!Uri.TryCreate(rawTmpl, UriKind.Absolute, out uri)
    || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
    || !string.IsNullOrEmpty(uri.UserInfo)
    || !string.IsNullOrEmpty(uri.Fragment)
    || uri.Port < 1 || uri.Port > 65535
    || IPAddress.TryParse(uri.IdnHost, out _)
    || Uri.CheckHostName(uri.IdnHost) != UriHostNameType.Dns
    || !uri.IdnHost.Contains('.')) return false;
   string host = uri.IdnHost.TrimEnd('.').ToLowerInvariant();
   if (host == "localhost"
    || host == "home.arpa"
    || host.EndsWith(".localhost", StringComparison.Ordinal)
    || host.EndsWith(".local", StringComparison.Ordinal)
    || host.EndsWith(".internal", StringComparison.Ordinal)
    || host.EndsWith(".home.arpa", StringComparison.Ordinal)) return false;
   try { canonical = PolicyCompiler.Endpoint(rawTmpl); }
   catch (FormatException) { return false; }
   return !string.IsNullOrEmpty(canonical) && canonical.Length <= MaxTemplateLength;
  }

  static bool IsBuiltInTemplate(string canonicalTemplate) {
   if (string.IsNullOrWhiteSpace(canonicalTemplate)) return false;
   foreach (var p in ProfileCatalog.BuiltIn.Profiles) {
    try {
     if (DohTemplatePolicy.AreEqual(PolicyCompiler.Endpoint(p.Template), canonicalTemplate)) return true;
    } catch { }
   }
   return false;
  }

  public static bool TryValidateEntry(string id, string name, string serversCsvOrJoined, string template, string note, IEnumerable<CustomProfileEntry> existing, out CustomProfileEntry normalized, out string error) {
   normalized = null; error = null;
   string rawTmpl = (template ?? "").Trim();
   if (rawTmpl.Length == 0 || rawTmpl.Length > MaxTemplateLength) {
    error = L.T("DoH-ссылка обязательна и должна быть не длиннее 256 символов.");
    return false;
   }
   if (rawTmpl.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || ForbiddenShellChars.Contains(c))) {
    error = L.T("DoH-ссылка содержит недопустимые пробелы или спецсимволы.");
    return false;
   }
   if (!TryCanonicalTemplate(rawTmpl, out string cleanTmpl, out var uri)) {
    error = L.T("DoH-ссылка должна начинаться с https:// и содержать публичное доменное имя (без IP, localhost/.local, логина и фрагмента #, до 256 символов).");
    return false;
   }
   if (IsBuiltInTemplate(cleanTmpl)) {
    error = L.T("Эта DoH-ссылка уже есть во встроенном каталоге: ") + cleanTmpl;
    return false;
   }

   string nm = string.IsNullOrWhiteSpace(name) ? uri.IdnHost : name.Trim();
   if (nm.Length < 1 || nm.Length > MaxNameLength || HasUnsafeChars(nm)) {
    error = L.T("Название должно быть длиной 1–28 символов без кавычек, управляющих и командных символов.");
    return false;
   }
   if (IsBuiltInOrReservedName(nm)) {
    error = L.T("Название конфликтует со встроенным, архивным или зарезервированным профилем: ") + nm;
    return false;
   }

   string cleanNote = (note ?? "").Trim();
   if (cleanNote.Length > MaxNoteLength || cleanNote.Any(char.IsControl)) {
    error = L.T("Заметка должна быть не длиннее 200 символов и без управляющих символов.");
    return false;
   }

   var parts = (serversCsvOrJoined ?? "").Split(new[] { ',', ';', ' ', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
   if (parts.Length > 4) {
    error = L.T("Можно указать не больше 4 публичных IPv4-адресов.");
    return false;
   }
   var ipList = new List<string>();
   foreach (string part in parts) {
    string trimmed = part.Trim('[', ']');
    if (!IPAddress.TryParse(trimmed, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || !AddressPolicy.ProviderAddress(ip.ToString())) {
     error = L.T("Допустимы только публичные IPv4-адреса (локальные/приватные адреса отклоняются политикой движка): ") + part;
     return false;
    }
    string canonical = ip.ToString();
    if (!ipList.Contains(canonical, StringComparer.Ordinal)) ipList.Add(canonical);
   }

   var existingList = (existing ?? Array.Empty<CustomProfileEntry>()).Where(e => e != null).ToList();
   string cleanId = (id ?? "").Trim().ToLowerInvariant();
   if (string.IsNullOrEmpty(cleanId)) {
    cleanId = GenerateId(nm, cleanTmpl, existingList.Select(e => e.Id));
   } else {
    if (!CanonicalIdRegex.IsMatch(cleanId) || cleanId.Length > MaxIdLength) {
     error = L.T("ID своего профиля должен иметь формат custom.<имя> (a-z, 0-9, ., _, -, до 28 символов).");
     return false;
    }
    if (IsBuiltInOrReservedName(cleanId)) {
     error = L.T("ID профиля конфликтует со встроенным или архивным каталогом: ") + cleanId;
     return false;
    }
   }

   if (existingList.Any(e => !string.Equals(e.Id, cleanId, StringComparison.OrdinalIgnoreCase) && string.Equals(e.Name, nm, StringComparison.OrdinalIgnoreCase))) {
    error = L.T("Свой профиль с таким названием уже существует: ") + nm;
    return false;
   }
   if (existingList.Any(e => !string.Equals(e.Id, cleanId, StringComparison.OrdinalIgnoreCase) && DohTemplatePolicy.AreEqual(e.Template, cleanTmpl))) {
    error = L.T("Свой профиль с этой DoH-ссылкой уже существует: ") + cleanTmpl;
    return false;
   }

   var prev = existingList.FirstOrDefault(e => string.Equals(e.Id, cleanId, StringComparison.OrdinalIgnoreCase));
   string now = DateTime.UtcNow.ToString("o");
   normalized = new CustomProfileEntry {
    Id = cleanId,
    Name = nm,
    Template = cleanTmpl,
    Servers = ipList.ToArray(),
    Note = cleanNote,
    CreatedUtc = string.IsNullOrWhiteSpace(prev?.CreatedUtc) ? now : prev.CreatedUtc,
    UpdatedUtc = now
   };
   return true;
  }

  static bool RejectReparse(string path) {
   try {
    string full = Path.GetFullPath(path);
    PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: true);
    return false;
   } catch (OutOfMemoryException) {
    throw;
   } catch {
    return true;
   }
  }

  const long MaxQuarantineBytes = 4L * 1024 * 1024;

  static bool TryReadBoundedBytes(string path, long maxBytes, out byte[] bytes) {
   bytes = null;
   using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
   if (fs.Length > maxBytes) return false;
   using var ms = new MemoryStream((int)Math.Min(fs.Length, 64 * 1024));
   byte[] buf = new byte[16 * 1024];
   long total = 0;
   int n;
   while ((n = fs.Read(buf, 0, buf.Length)) > 0) {
    total += n;
    if (total > maxBytes) return false;
    ms.Write(buf, 0, n);
   }
   bytes = ms.ToArray();
   return true;
  }

  static bool QuarantineCorrupt(string path, string reason) {
   try {
    if (!File.Exists(path)) return true;
    if (RejectReparse(path)) return false;
    string dir = Path.GetDirectoryName(Path.GetFullPath(path)) ?? ".";
    string baseName = Path.GetFileName(path);
    if (!TryReadBoundedBytes(path, MaxQuarantineBytes, out byte[] srcBytes)) return false;
    string srcSha = Convert.ToHexString(SHA256.HashData(srcBytes));
    // Avoid creating duplicate .broken-* copies on repeated read-only Load() calls for the same corrupt bytes.
    foreach (string existing in Directory.EnumerateFiles(dir, baseName + ".broken-*", SearchOption.TopDirectoryOnly)) {
     try {
      if (TryReadBoundedBytes(existing, MaxQuarantineBytes, out byte[] exBytes) &&
          exBytes.Length == srcBytes.Length &&
          string.Equals(Convert.ToHexString(SHA256.HashData(exBytes)), srcSha, StringComparison.Ordinal)) {
       return true;
      }
     } catch (OutOfMemoryException) { throw; }
     catch { }
    }
    string stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss");
    string shortSha = srcSha.Substring(0, 8).ToLowerInvariant();
    string copy = path + ".broken-" + stamp + "-" + shortSha;
    for (int seq = 1; File.Exists(copy); seq++) {
     copy = path + ".broken-" + stamp + "-" + shortSha + "-" + seq;
    }
    using (var dst = new FileStream(copy, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) {
     dst.Write(srcBytes, 0, srcBytes.Length);
     dst.Flush(true);
    }
    try {
     File.AppendAllText(Path.Combine(dir, "settings-recovery.log"),
      stamp + " CUSTOM_PROFILES_" + reason + " -> " + Path.GetFileName(copy) + Environment.NewLine);
    } catch { }
    return true;
   } catch (OutOfMemoryException) {
    throw;
   } catch {
    return false;
   }
  }

  static List<CustomProfileEntry> ParseValidated(string json, out string errorCode, bool skipBuiltInCollisions = false) =>
   ParseValidated(json, out errorCode, out _, out _, skipBuiltInCollisions);

  static List<CustomProfileEntry> ParseValidated(string json, out string errorCode, out List<JsonElement> preservedCollisions, out List<string> collisionIds, bool skipBuiltInCollisions = false) {
   errorCode = null;
   preservedCollisions = new List<JsonElement>();
   collisionIds = new List<string>();
   if (string.IsNullOrWhiteSpace(json)) { errorCode = "EMPTY"; return null; }
   if (Encoding.UTF8.GetByteCount(json) > MaxFileBytes) { errorCode = "FILE_TOO_LARGE"; return null; }
   try {
    using var doc = JsonDocument.Parse(json);
    var root = doc.RootElement;
    if (root.ValueKind != JsonValueKind.Object) { errorCode = "BROKEN"; return null; }
    if (!root.TryGetProperty("Schema", out var sc) || sc.ValueKind != JsonValueKind.String || sc.GetString() != ExportSchema) {
     errorCode = "BAD_SCHEMA"; return null;
    }
    if (!root.TryGetProperty("Version", out var ver) || ver.ValueKind != JsonValueKind.Number || !ver.TryGetInt32(out int v) || v < 1) {
     errorCode = "BAD_VERSION"; return null;
    }
    if (v > CurrentSchema) { errorCode = "FUTURE_VERSION"; return null; }
    if (!root.TryGetProperty("Profiles", out var arr) || arr.ValueKind != JsonValueKind.Array) {
     errorCode = "BAD_PROFILES"; return null;
    }
    var list = new List<CustomProfileEntry>();
    foreach (var item in arr.EnumerateArray()) {
     if (item.ValueKind != JsonValueKind.Object) { errorCode = "BAD_ENTRY"; return null; }
     if (list.Count >= MaxProfiles) { errorCode = "TOO_MANY_PROFILES"; return null; }
     string id = item.TryGetProperty("Id", out var pId) && pId.ValueKind == JsonValueKind.String ? pId.GetString() : "";
     if (string.IsNullOrWhiteSpace(id)) { errorCode = "MISSING_ID"; return null; }
     if (list.Any(e => string.Equals(e.Id, id.Trim(), StringComparison.OrdinalIgnoreCase))) { errorCode = "DUPLICATE_ID"; return null; }
     string name = item.TryGetProperty("Name", out var pName) && pName.ValueKind == JsonValueKind.String ? pName.GetString() : "";
     string tmpl = item.TryGetProperty("Template", out var pTmpl) && pTmpl.ValueKind == JsonValueKind.String ? pTmpl.GetString() : "";
     string note = item.TryGetProperty("Note", out var pNote) && pNote.ValueKind == JsonValueKind.String ? pNote.GetString() : "";
     string created = item.TryGetProperty("CreatedUtc", out var pCr) && pCr.ValueKind == JsonValueKind.String ? pCr.GetString() : "";
     string updated = item.TryGetProperty("UpdatedUtc", out var pUp) && pUp.ValueKind == JsonValueKind.String ? pUp.GetString() : "";
     if (!string.IsNullOrWhiteSpace(created) && !DateTime.TryParse(created, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out _)) { errorCode = "BAD_TIMESTAMP"; return null; }
     if (!string.IsNullOrWhiteSpace(updated) && !DateTime.TryParse(updated, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out _)) { errorCode = "BAD_TIMESTAMP"; return null; }
     var srvs = new List<string>();
     if (item.TryGetProperty("Servers", out var pSrv)) {
      if (pSrv.ValueKind != JsonValueKind.Array) { errorCode = "BAD_SERVERS"; return null; }
      foreach (var s in pSrv.EnumerateArray()) {
       if (s.ValueKind != JsonValueKind.String) { errorCode = "BAD_SERVERS"; return null; }
       string sv = s.GetString();
       if (string.IsNullOrWhiteSpace(sv) || sv.IndexOfAny(new[] { ',', ';', ' ', '\t', '\r', '\n' }) >= 0) { errorCode = "BAD_SERVERS"; return null; }
       srvs.Add(sv);
      }
     }
     if (!TryValidateEntry(id, name, string.Join(",", srvs), tmpl, note, list, out var entry, out _)) {
      // If a previously saved custom profile now collides with a provider promoted to the built-in catalog,
      // skip only that entry during Load/Mutate so other valid custom profiles are preserved intact.
      bool builtInCollision = skipBuiltInCollisions && TryCanonicalTemplate((tmpl ?? "").Trim(), out string cTmpl, out var cUri) &&
       (IsBuiltInTemplate(cTmpl) || IsBuiltInOrReservedName(string.IsNullOrWhiteSpace(name) ? cUri.IdnHost : name.Trim()) || IsBuiltInOrReservedName(id.Trim().ToLowerInvariant()));
      if (builtInCollision) {
       // H06: preserve colliding user data verbatim instead of silently deleting it on the next Mutate().
       preservedCollisions.Add(item.Clone());
       collisionIds.Add(id.Trim());
       continue;
      }
      errorCode = "INVALID_ENTRY"; return null;
     }
     if (!string.IsNullOrWhiteSpace(created)) entry.CreatedUtc = created;
     if (!string.IsNullOrWhiteSpace(updated)) entry.UpdatedUtc = updated;
     list.Add(entry);
    }
    return list;
   } catch (OutOfMemoryException) {
    throw;
   } catch {
    errorCode = "BROKEN";
    return null;
   }
  }

  static CustomProfileReadResult ReadFailed(string code) {
   LastLoadNote = code;
   return new CustomProfileReadResult { Ok = false, Code = code, Profiles = new List<CustomProfileEntry>() };
  }

  public static CustomProfileReadResult Read(string path = null) {
   string target = string.IsNullOrWhiteSpace(path) ? ActivePath : path;
   try {
    if (!File.Exists(target)) { LastLoadNote = null; return new CustomProfileReadResult { Ok = true, Code = null }; }
    if (RejectReparse(target)) return ReadFailed("REPARSE_REJECTED");
    using var mutex = OpenMutex(target);
    bool held = false;
    try {
     try { held = mutex.WaitOne(2000); } catch (AbandonedMutexException) { held = true; }
     if (!held) return ReadFailed("STORE_BUSY");
     if (!File.Exists(target)) { LastLoadNote = null; return new CustomProfileReadResult { Ok = true, Code = null }; }
     string text;
     using (var fs = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
      if (fs.Length > MaxFileBytes) {
       QuarantineCorrupt(target, "FILE_TOO_LARGE");
       return ReadFailed("FILE_TOO_LARGE");
      }
      using (var sr = new StreamReader(fs, new UTF8Encoding(false, true))) text = sr.ReadToEnd();
     }
     var parsed = ParseValidated(text, out string err, out _, out var colIds, skipBuiltInCollisions: true);
     if (parsed != null) {
      LastLoadNote = colIds.Count > 0 ? "BUILTIN_COLLISION_PRESERVED" : null;
      return new CustomProfileReadResult { Ok = true, Code = null, Profiles = parsed, CollisionCount = colIds.Count, CollisionIds = colIds.ToArray() };
     }
     if (err == "FUTURE_VERSION") return ReadFailed("FUTURE_VERSION");
     QuarantineCorrupt(target, err ?? "BROKEN");
     return ReadFailed(err ?? "BROKEN");
    } finally { if (held) mutex.ReleaseMutex(); }
   } catch (OutOfMemoryException) {
    throw;
   } catch {
    return ReadFailed("READ_FAILED");
   }
  }

  public static List<CustomProfileEntry> Load(string path = null) => Read(path).Profiles;

  public static CustomProfileEntry Find(string idOrName, string path = null) {
   if (string.IsNullOrWhiteSpace(idOrName)) return null;
   string key = idOrName.Trim();
   var all = Load(path);
   return all.FirstOrDefault(e => string.Equals(e.Id, key, StringComparison.OrdinalIgnoreCase))
       ?? all.FirstOrDefault(e => string.Equals(e.Name, key, StringComparison.OrdinalIgnoreCase));
  }

  public static string Revision(string path = null) {
   string target = string.IsNullOrWhiteSpace(path) ? ActivePath : path;
   try {
    if (!File.Exists(target) || RejectReparse(target)) return "empty";
    var fi = new FileInfo(target);
    if (fi.Length > MaxFileBytes) return "oversize";
    using var fs = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
    using var sha = SHA256.Create();
    return Convert.ToHexString(sha.ComputeHash(fs));
   } catch (OutOfMemoryException) { throw; }
   catch { return "unreadable"; }
  }

  static void SaveUnlocked(string target, List<CustomProfileEntry> profiles, List<JsonElement> preservedCollisions = null) {
   if (profiles.Count + (preservedCollisions?.Count ?? 0) > MaxProfiles) throw new InvalidOperationException("TOO_MANY_PROFILES");
   if (RejectReparse(target)) throw new UnauthorizedAccessException("REPARSE_REJECTED");
   string dir = Path.GetDirectoryName(Path.GetFullPath(target));
   if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
   if (RejectReparse(target)) throw new UnauthorizedAccessException("REPARSE_REJECTED");
   string json;
   if (preservedCollisions == null || preservedCollisions.Count == 0) {
    json = JsonSerializer.Serialize(new DocumentModel { Schema = ExportSchema, Version = CurrentSchema, Profiles = profiles }, Program.JsonOptions);
   } else {
    var combined = new List<object>(profiles.Count + preservedCollisions.Count);
    foreach (var p in profiles) combined.Add(p);
    foreach (var raw in preservedCollisions) combined.Add(raw);
    json = JsonSerializer.Serialize(new { Schema = ExportSchema, Version = CurrentSchema, Profiles = combined }, Program.JsonOptions);
   }
   byte[] bytes = Encoding.UTF8.GetBytes(json);
   if (bytes.Length > MaxFileBytes) throw new InvalidOperationException("FILE_TOO_LARGE");
   string tmp = target + "." + Guid.NewGuid().ToString("N") + ".tmp";
   try {
    using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) {
     fs.Write(bytes, 0, bytes.Length);
     fs.Flush(true);
    }
    int[] backoff = { 30, 60, 120, 200 };
    for (int attempt = 0; ; attempt++) {
     try {
      if (File.Exists(target)) File.Replace(tmp, target, null, ignoreMetadataErrors: true);
      else File.Move(tmp, target);
      break;
     } catch (Exception ex) when (attempt < backoff.Length && ((ex is IOException io && ((io.HResult & 0xffff) == 32 || (io.HResult & 0xffff) == 33)) || (ex is UnauthorizedAccessException && File.Exists(target)))) {
      Thread.Sleep(backoff[attempt]);
     }
    }
   } finally { try { if (File.Exists(tmp)) File.Delete(tmp); } catch { } }
  }

  static CustomProfileOpResult Mutate(string path, Func<List<CustomProfileEntry>, CustomProfileOpResult> edit) {
   string target = string.IsNullOrWhiteSpace(path) ? ActivePath : path;
   try {
    if (RejectReparse(target)) return new CustomProfileOpResult { Ok = false, Code = "REPARSE_REJECTED", Message = L.T("Обнаружена небезопасная ссылка (reparse point)") };
    string dir = Path.GetDirectoryName(Path.GetFullPath(target));
    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
    if (RejectReparse(target)) return new CustomProfileOpResult { Ok = false, Code = "REPARSE_REJECTED", Message = L.T("Обнаружена небезопасная ссылка (reparse point)") };
    using var mutex = OpenMutex(target);
    bool held = false;
    try {
     try { held = mutex.WaitOne(2000); } catch (AbandonedMutexException) { held = true; }
     if (!held) return new CustomProfileOpResult { Ok = false, Code = "STORE_BUSY", Message = L.T("Хранилище профилей занято другим процессом.") };
     List<CustomProfileEntry> current = new List<CustomProfileEntry>();
     List<JsonElement> preservedCollisions = new List<JsonElement>();
     if (File.Exists(target)) {
      string text = null;
      string readErr = null;
      try {
       using var fs = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
       if (fs.Length > MaxFileBytes) readErr = "FILE_TOO_LARGE";
       else { using var sr = new StreamReader(fs, new UTF8Encoding(false, true)); text = sr.ReadToEnd(); }
      } catch (DecoderFallbackException) { readErr = "BAD_UTF8"; }
      var parsed = readErr == null ? ParseValidated(text, out readErr, out preservedCollisions, out _, skipBuiltInCollisions: true) : null;
      if (parsed != null) current = parsed;
      else if (readErr == "FUTURE_VERSION") return new CustomProfileOpResult { Ok = false, Code = "FUTURE_VERSION", Message = L.T("Файл профилей создан более новой версией программы.") };
      else if (!QuarantineCorrupt(target, readErr ?? "BROKEN")) {
       return new CustomProfileOpResult { Ok = false, Code = "QUARANTINE_FAILED", Message = L.T("Не удалось сохранить резервную копию повреждённого файла профилей; исходный файл оставлен без изменений.") };
      }
     }
     var result = edit(current);
     if (result.Ok) SaveUnlocked(target, current, preservedCollisions);
     return result;
    } finally { if (held) mutex.ReleaseMutex(); }
   } catch (OutOfMemoryException) {
    throw;
   } catch (Exception ex) {
    return new CustomProfileOpResult { Ok = false, Code = "SAVE_FAILED", Message = ex.Message };
   }
  }

  public static CustomProfileOpResult Upsert(string id, string name, string serversCsv, string template, string note = "", string path = null) {
   return Mutate(path, list => {
    if (!TryValidateEntry(id, name, serversCsv, template, note, list, out var entry, out string err))
     return new CustomProfileOpResult { Ok = false, Code = "VALIDATION_FAILED", Message = err };
    int idx = list.FindIndex(e => string.Equals(e.Id, entry.Id, StringComparison.OrdinalIgnoreCase));
    if (idx < 0 && list.Count >= MaxProfiles)
     return new CustomProfileOpResult { Ok = false, Code = "TOO_MANY_PROFILES", Message = L.F("Достигнут лимит своих профилей ({0}).", MaxProfiles) };
    if (idx >= 0) list[idx] = entry;
    else list.Add(entry);
    return new CustomProfileOpResult { Ok = true, Code = idx >= 0 ? "UPDATED" : "ADDED", Message = L.T("Профиль сохранён."), Entry = entry };
   });
  }

  public static CustomProfileOpResult Remove(string id, string path = null) {
   if (string.IsNullOrWhiteSpace(id)) return new CustomProfileOpResult { Ok = false, Code = "CUSTOM_PROFILE_NOT_FOUND", Message = L.T("Профиль не указан.") };
   return Mutate(path, list => {
    int removed = list.RemoveAll(e => string.Equals(e.Id, id.Trim(), StringComparison.OrdinalIgnoreCase));
    if (removed == 0) return new CustomProfileOpResult { Ok = false, Code = "CUSTOM_PROFILE_NOT_FOUND", Message = L.T("Свой профиль не найден: ") + id };
    return new CustomProfileOpResult { Ok = true, Code = "REMOVED", Message = L.T("Профиль удалён.") };
   });
  }

  public static CustomProfileOpResult ResetAll(string path = null) {
   return Mutate(path, list => {
    list.Clear();
    return new CustomProfileOpResult { Ok = true, Code = "RESET", Message = L.T("Все свои профили удалены; активен стандартный каталог.") };
   });
  }

  public static bool TryExportJson(out string json, out string errorCode, string path = null) {
   json = null; errorCode = null;
   var read = Read(path);
   if (!read.Ok) { errorCode = read.Code ?? "READ_FAILED"; return false; }
   json = JsonSerializer.Serialize(new DocumentModel { Schema = ExportSchema, Version = CurrentSchema, Profiles = read.Profiles ?? new List<CustomProfileEntry>() }, Program.JsonOptions);
   return true;
  }

  public static string ExportJson(string path = null) {
   if (!TryExportJson(out string json, out string errorCode, path))
    throw new InvalidOperationException("CUSTOM_PROFILES_EXPORT_FAILED:" + (errorCode ?? "READ_FAILED"));
   return json;
  }

  public static CustomProfileOpResult ImportJson(string json, bool replace = false, string path = null) {
   var incoming = ParseValidated(json, out string err);
   if (incoming == null) {
    string msg = err == "FUTURE_VERSION" ? L.T("Файл профилей создан более новой версией программы.")
     : err == "FILE_TOO_LARGE" ? L.T("Файл профилей превышает допустимый размер (256 КиБ).")
     : L.T("Файл не является корректным экспортом своих DNS-профилей (") + (err ?? "BROKEN") + ").";
    return new CustomProfileOpResult { Ok = false, Code = err ?? "INVALID_IMPORT", Message = msg };
   }
   return Mutate(path, list => {
    var working = replace ? new List<CustomProfileEntry>() : new List<CustomProfileEntry>(list);
    int added = 0, updated = 0;
    foreach (var item in incoming) {
     if (!TryValidateEntry(item.Id, item.Name, string.Join(",", item.Servers ?? Array.Empty<string>()), item.Template, item.Note, working, out var entry, out string vErr))
      return new CustomProfileOpResult { Ok = false, Code = "IMPORT_CONFLICT", Message = vErr };
     int idx = working.FindIndex(e => string.Equals(e.Id, entry.Id, StringComparison.OrdinalIgnoreCase));
     if (idx >= 0) {
      working[idx] = entry;
      updated++;
     } else {
      if (working.Count >= MaxProfiles)
       return new CustomProfileOpResult { Ok = false, Code = "TOO_MANY_PROFILES", Message = L.F("Достигнут лимит своих профилей ({0}).", MaxProfiles) };
      working.Add(entry);
      added++;
     }
    }
    list.Clear();
    list.AddRange(working);
    int total = added + updated;
    string msg = updated > 0
     ? L.F("Импортировано профилей: {0}.", total) + $" (+{added} / ~{updated})"
     : L.F("Импортировано профилей: {0}.", added);
    return new CustomProfileOpResult { Ok = true, Code = "IMPORTED", Message = msg, ImportedCount = total };
   });
  }

  // One-time migration from legacy single custom profile fields in AppSettings (v1.0-v1.1).
  public static CustomProfileEntry MigrateFromLegacySettings(AppSettings settings, string path = null) {
   if (settings == null || string.IsNullOrWhiteSpace(settings.CustomTemplate)) return null;
   string canonTmpl = TryCanonicalTemplate(settings.CustomTemplate, out var c, out _) ? c : settings.CustomTemplate.Trim();
   var existing = Load(path);
   var match = existing.FirstOrDefault(e => DohTemplatePolicy.AreEqual(e.Template, canonTmpl));
   if (match != null) return match;
   string baseName = string.IsNullOrWhiteSpace(settings.CustomName) ? "" : settings.CustomName.Trim();
   if (IsBuiltInOrReservedName(baseName)) baseName = "My " + (baseName.Length > 24 ? baseName.Substring(0, 24) : baseName);
   var res = Upsert(null, baseName, settings.CustomServers ?? "", settings.CustomTemplate, "Migrated from legacy settings", path);
   return res.Ok ? res.Entry : null;
  }

  // Read-only L1-L4 pre-apply verification: discovers IPs via Bootstrap if none pinned, then runs DoH + TLS + HTTP/antibot checks.
  public static async Task<CustomProfileVerifyResult> VerifyProfileAsync(string template, string[] servers, CancellationToken ct = default) {
   var result = new CustomProfileVerifyResult();
   var rawServers = (servers ?? Array.Empty<string>()).Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()).ToArray();
   var parsedIps = new List<string>();
   if (rawServers.Length > 4) {
    result.Ok = false;
    result.Code = "INVALID_SERVER_IP";
    result.LayerSummary = "L1:FAIL L2:SKIP L3:SKIP L4:SKIP L5:UNVERIFIED";
    result.Detail = L.T("Можно указать не больше 4 публичных IPv4-адресов.");
    return result;
   }
   foreach (string rawIp in rawServers) {
    string clean = rawIp.Trim('[', ']');
    if (!IPAddress.TryParse(clean, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || !AddressPolicy.ProviderAddress(ip.ToString())) {
     result.Ok = false;
     result.Code = "INVALID_SERVER_IP";
     result.LayerSummary = "L1:FAIL L2:SKIP L3:SKIP L4:SKIP L5:UNVERIFIED";
     result.Detail = L.T("Допустимы только публичные IPv4-адреса (локальные/приватные адреса отклоняются политикой движка): ") + rawIp;
     return result;
    }
    string canon = ip.ToString();
    if (!parsedIps.Contains(canon, StringComparer.Ordinal)) parsedIps.Add(canon);
   }
   string[] ips = parsedIps.ToArray();
   try {
    if (ips.Length == 0) {
     ips = await Bootstrap.PinnedAsync(template, ct).ConfigureAwait(false);
     result.DiscoveredServers = ips ?? Array.Empty<string>();
     if (ips == null || ips.Length == 0) {
      result.Ok = false;
      result.Code = "BOOTSTRAP_NO_ADDRESS";
      result.LayerSummary = "L1:FAIL L2:SKIP L3:SKIP L4:SKIP L5:UNVERIFIED";
      result.Detail = L.T("Не удалось найти и подтвердить публичные IPv4-адреса по TLS для этого DoH-хоста.");
      return result;
     }
    }
    var candidates = await Program.NetworkCandidates(ips, template, includePlain: false, ct).ConfigureAwait(false);
    var valid = candidates.Where(c => c.DohValidated).ToArray();
    result.ValidatedServers = valid.Select(c => c.Server).ToArray();
    bool anyDohOk = candidates.Any(c => (c.Probes ?? Array.Empty<Reply>()).Any(p => p.Code == "DNS_OK"));
    bool allTargetsTlsOk = valid.Length > 0;
    var tlsValues = candidates.SelectMany(c => c.TargetTls?.Values ?? Enumerable.Empty<string>()).Where(v => !string.IsNullOrEmpty(v)).ToArray();
    result.AntiBotDetected = tlsValues.Any(Doctor.IsAntiBotRedirect);
    result.RateLimited = tlsValues.Any(v => Doctor.HttpStatusCodes(v).Contains(429) || v.IndexOf("_RATELIMIT", StringComparison.OrdinalIgnoreCase) >= 0);
    result.HttpWarning = tlsValues.Any(Doctor.IsHttpRefusal);
    string l1 = anyDohOk ? "OK" : "FAIL";
    bool anyBogus = candidates.Any(c => (c.Probes ?? Array.Empty<Reply>()).Any(p => p.Code == "DNS_OK" && p.Addresses != null && p.Addresses.Any(ip => !AddressPolicy.ProtectedDestination(ip))));
    bool allHostsResolved = candidates.Any(c => c.Probes != null && Program.Hosts.All(h => c.Probes.Any(p => string.Equals(p.Host, h, StringComparison.OrdinalIgnoreCase) && p.Code == "DNS_OK" && p.Addresses != null && p.Addresses.Length > 0 && p.Addresses.All(AddressPolicy.ProtectedDestination))));
    string l2 = !anyDohOk ? "FAIL" : (anyBogus ? "BOGUS" : (allHostsResolved ? "OK" : "PARTIAL"));
    string l3 = allTargetsTlsOk ? "OK" : "FAIL";
    bool anyHttpOk = tlsValues.Any(v => v.StartsWith("TLS_OK_HTTP_", StringComparison.Ordinal));
    string l4 = !allTargetsTlsOk ? "SKIP" : (result.AntiBotDetected ? "ANTIBOT" : result.RateLimited ? "RATELIMIT" : result.HttpWarning ? "REFUSED" : anyHttpOk ? "OK" : "UNCHECKED");
    result.LayerSummary = $"L1:{l1} L2:{l2} L3:{l3} L4:{l4} L5:UNVERIFIED";
    if (!allTargetsTlsOk) {
     result.Ok = false;
     result.Code = "DOH_OR_TLS_FAILED";
     result.Detail = L.T("Провайдер не прошёл проверку DoH + TLS для целевых доменов.");
     return result;
    }
    result.Ok = true;
    result.Code = result.AntiBotDetected ? "VERIFIED_WITH_ANTIBOT_WARNING"
     : result.RateLimited ? "VERIFIED_WITH_RATELIMIT_WARNING"
     : result.HttpWarning ? "VERIFIED_WITH_HTTP_WARNING"
     : "VERIFIED_OK";
    result.Detail = result.AntiBotDetected
     ? L.T("DoH и TLS работают, но Google возвращает проверку /sorry (антибот) для IP этого провайдера.")
     : result.RateLimited
     ? L.T("DoH и TLS работают, но сервер возвращает HTTP 429 (лимит запросов).")
     : L.F("Проверка пройдена ({0}): подтверждено адресов — {1}. Работа приложения и аккаунта (L5) проверяется пользователем.", result.LayerSummary, result.ValidatedServers.Length);
    return result;
   } catch (OperationCanceledException) {
    throw;
   } catch (Exception ex) {
    result.Ok = false;
    result.Code = "VERIFY_ERROR";
    result.LayerSummary = "L1:FAIL L2:SKIP L3:SKIP L4:SKIP L5:UNVERIFIED";
    result.Detail = ex.Message;
    return result;
   }
  }
 }
}
