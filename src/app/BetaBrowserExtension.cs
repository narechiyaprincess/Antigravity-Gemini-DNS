using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace AGDNS {
 // Clean-room AGDNS Manifest V3 browser extension companion (under BetaFeaturesEnabled).
 // Uses ONLY AGDNS's own open host catalog (derived from profiles.json core/gemini hosts + user edits),
 // original AGDNS code/UI/icons, strict DNS-label validation, non-destructive proxy.settings lifecycle,
 // closed Shadow DOM notice banner, CSP-locked offline HTML setup guide, and framed stdio native messaging.
 // Zero vendor UI tampering (no site-specific feature-gate scripts), zero <all_urls>, zero incognito.

 internal static class BetaBrowserExtension {
  public const string NativeHostName = "com.agdns.beta.bridge";
  // F22 (G11): the active MV3/PAC experiment is deferred for 1.2.5. No entry point (UI, CLI,
  // old settings, autostart, native set_mode) may install the extension, register the native
  // host, or enable proxy control; receipt-verified removal of earlier installs stays available.
  public const string DeferredCode = "BETA_EXTENSION_DEFERRED_1_2_5";
  public static readonly bool ExtensionDeferred = true;
  public const int MaxNativeFrameBytes = 1024;
  static readonly HashSet<string> AllowedNativeFields = new HashSet<string>(StringComparer.Ordinal) { "type", "mode", "verifyHost" };

  public static string DefaultExtensionDir => Path.Combine(AppSettings.UserDataDir, "beta-web-ext");
  public static string DefaultNativeManifestPath => Path.Combine(AppSettings.UserDataDir, "beta-native-host.json");

  // Per-user-SID named OS synchronization event name for browser-extension presence (avoids stale marker files).
  public static string BrowserPresenceEventName(string browserFamily = "chromium") {
   string sid = System.Security.Principal.WindowsIdentity.GetCurrent()?.User?.Value ?? "anon";
   string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sid))).Substring(0, 12).ToLowerInvariant();
   string fam = new string((browserFamily ?? "chromium").ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());
   if (fam.Length == 0) fam = "chromium";
   return $@"Local\AGDNS-Beta-Browser-{fam}-{hash}";
  }

  public static string[] DefaultManagedHosts() {
   var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   try {
    foreach (var t in ProfileCatalog.BuiltIn.Targets ?? Array.Empty<string>())
     if (IsValidDnsHost(t)) hosts.Add(t.ToLowerInvariant());
    foreach (var g in ProfileCatalog.BuiltIn.GeminiTargets ?? Array.Empty<string>())
     if (IsValidDnsHost(g)) hosts.Add(g.ToLowerInvariant());
   } catch { }
   return hosts.OrderBy(h => h, StringComparer.OrdinalIgnoreCase).ToArray();
  }

  // Strict RFC LDH DNS-label validation (<=253 chars, rejects wildcards, IP literals, userinfo, uppercase).
  public static bool IsValidDnsHost(string raw) {
   if (string.IsNullOrWhiteSpace(raw)) return false;
   string host = raw.Trim().TrimEnd('.').ToLowerInvariant();
   if (host.Length == 0 || host.Length > 253 || IPAddress.TryParse(host, out _)) return false;
   var labels = host.Split('.');
   if (labels.Length < 2) return false;
   foreach (var label in labels) {
    if (label.Length == 0 || label.Length > 63 || label.StartsWith('-') || label.EndsWith('-')) return false;
    foreach (char c in label) {
     if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
    }
   }
   return true;
  }

  public static string GenerateOfflineSetupGuideHtml(string browserName, string extensionsUrl, string extensionDir) {
   string Enc(string s) => System.Net.WebUtility.HtmlEncode(s ?? "");
   return "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
          "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">" +
          "<title>AGDNS Beta Extension Setup</title>" +
          "<style>body{background:#0f1115;color:#e8ecf2;font-family:'AGDNS Sans','Segoe UI',sans-serif;padding:32px;max-width:680px;margin:auto;line-height:1.5}" +
          "code{background:#1b2029;padding:3px 7px;border-radius:6px;user-select:all;display:inline-block;margin-top:4px}" +
          ".card{background:#161a22;border:1px solid #262c38;border-radius:12px;padding:18px;margin-top:16px}</style></head><body>" +
          "<h1>AGDNS Beta Browser Extension (" + Enc(browserName) + ")</h1>" +
          "<div class=\"card\"><p>The browser extension experiment is <strong>deferred in AGDNS 1.2.5</strong>: " +
          "no installable extension is generated and no PAC/proxy control is enabled. " +
          "Browser Inject in the main window is a separate feature and is unaffected.</p>" +
          "<p>To remove files from an earlier beta install, open AGDNS Beta Center and use " +
          "<strong>Remove files</strong> / <strong>Unlink extension</strong> there; AGDNS deletes only files " +
          "matching its verified receipt and leaves edited or foreign files untouched.</p>" +
          "<p>Internal page for reference only: <code>" + Enc(extensionsUrl) + "</code>; previous folder: <code>" + Enc(extensionDir) + "</code></p></div>" +
          "<p>This offline guide uses no scripts and does not alter browser policies.</p></body></html>";
  }

  public sealed class NativeFrameResult {
   public bool Ok { get; init; }
   public string Error { get; init; }
   public string Type { get; init; }
   public string Mode { get; init; }
   public string VerifyHost { get; init; }
  }

  // Validates bounded (<=1 KiB) framed JSON native-messaging payloads, rejecting unknown fields.
  public static NativeFrameResult ParseNativeMessage(byte[] utf8Json) {
   if (utf8Json == null || utf8Json.Length == 0 || utf8Json.Length > MaxNativeFrameBytes)
    return new NativeFrameResult { Ok = false, Error = "FRAME_SIZE_INVALID" };
   try {
    using var doc = JsonDocument.Parse(utf8Json);
    if (doc.RootElement.ValueKind != JsonValueKind.Object) return new NativeFrameResult { Ok = false, Error = "NOT_OBJECT" };
    foreach (var prop in doc.RootElement.EnumerateObject()) {
     if (!AllowedNativeFields.Contains(prop.Name)) return new NativeFrameResult { Ok = false, Error = "UNKNOWN_FIELD:" + prop.Name };
    }
    string type = doc.RootElement.TryGetProperty("type", out var tp) && tp.ValueKind == JsonValueKind.String ? tp.GetString() : null;
    string mode = doc.RootElement.TryGetProperty("mode", out var mp) && mp.ValueKind == JsonValueKind.String ? mp.GetString() : null;
    string vh = doc.RootElement.TryGetProperty("verifyHost", out var vp) && vp.ValueKind == JsonValueKind.String ? vp.GetString() : null;
    if (string.IsNullOrEmpty(type) || (type != "ping" && type != "status" && type != "set_mode"))
     return new NativeFrameResult { Ok = false, Error = "INVALID_TYPE" };
    if (mode != null && mode != "off" && mode != "proxy")
     return new NativeFrameResult { Ok = false, Error = "INVALID_MODE" };
    if (vh != null && !IsValidDnsHost(vh))
     return new NativeFrameResult { Ok = false, Error = "INVALID_VERIFY_HOST" };
    return new NativeFrameResult { Ok = true, Type = type, Mode = mode, VerifyHost = vh };
   } catch { return new NativeFrameResult { Ok = false, Error = "BAD_JSON" }; }
  }

  public static byte[] ReadLengthPrefixedFrame(Stream input) {
   var lenBytes = new byte[4];
   int off = 0;
   while (off < 4) {
    int n = input.Read(lenBytes, off, 4 - off);
    if (n <= 0) return null;
    off += n;
   }
   int len = BitConverter.ToInt32(lenBytes, 0);
   if (len <= 0 || len > MaxNativeFrameBytes) throw new InvalidDataException("NATIVE_FRAME_LIMIT");
   var payload = new byte[len];
   off = 0;
   while (off < len) {
    int n = input.Read(payload, off, len - off);
    if (n <= 0) throw new EndOfStreamException("NATIVE_FRAME_EOF");
    off += n;
   }
   return payload;
  }

  public static void WriteLengthPrefixedFrame(Stream output, object payloadObj) {
   var bytes = JsonSerializer.SerializeToUtf8Bytes(payloadObj, Program.JsonOptions);
   var lenBytes = BitConverter.GetBytes(bytes.Length);
   output.Write(lenBytes, 0, 4);
   output.Write(bytes, 0, bytes.Length);
   output.Flush();
  }

  public static int RunNativeHostLoop(string[] args) {
   // Fail-closed: refuse deprecated firefox native flags or invalid origin prefix.
   if (args.Any(a => a.Contains("firefox", StringComparison.OrdinalIgnoreCase))) return 2;
   var origin = args.FirstOrDefault(a => a.StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase));
   if (origin == null) {
    Console.Error.WriteLine("NATIVE_ORIGIN_REQUIRED");
    return 2;
   }
   var stdin = Console.OpenStandardInput();
   var stdout = Console.OpenStandardOutput();
   while (true) {
    byte[] frame;
    try { frame = ReadLengthPrefixedFrame(stdin); } catch { return 1; }
    if (frame == null) return 0;
    var msg = ParseNativeMessage(frame);
    if (!msg.Ok) {
     WriteLengthPrefixedFrame(stdout, new { ok = false, error = msg.Error });
     continue;
    }
    if (msg.Type == "set_mode" && !string.IsNullOrEmpty(msg.Mode)) {
     if (msg.Mode == "off") {
      var settings = AppSettings.Load();
      settings.BetaBrowserExtension = false;
      if (!settings.Save()) {
       WriteLengthPrefixedFrame(stdout, new { ok = false, error = "SAVE_FAILED" });
       continue;
      }
     } else if (msg.Mode == "proxy") {
      // F22: native messaging can no longer enable the deferred extension experiment.
      WriteLengthPrefixedFrame(stdout, new { ok = false, error = DeferredCode });
      continue;
     }
    }
    if (msg.Type == "ping") {
     WriteLengthPrefixedFrame(stdout, new { ok = true, type = "pong", version = AppInfo.Version, port = 0 });
     continue;
    }
    WriteLengthPrefixedFrame(stdout, new {
     ok = true,
     type = msg.Type,
     mode = "off",
     port = 0,
     hosts = DefaultManagedHosts()
    });
   }
  }

  // A3: InstallExtensionFiles, RegisterNativeHostHkcu, GeneratePacScript, and MV3 asset builders were removed
  // because the active extension experiment is deferred in 1.2.5 (only receipt-verified removal & unlink remain).
  public static (bool Ok, string Message) RemoveExtensionFiles(string targetDir = null) {
   string dir = Path.GetFullPath(targetDir ?? DefaultExtensionDir);
   var retained = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
   try {
    if (!Directory.Exists(dir)) return (true, "ALREADY_ABSENT");
    PatcherNativeIo.VerifyNoReparseInPath(dir, allowMissingTail: false);
    string receiptPath = Path.Combine(dir, "receipt.json");
    if (File.Exists(receiptPath)) {
     PatcherNativeIo.AssertLeafNotReparse(receiptPath, expectDirectory: false);
     var receipt = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(receiptPath)) ?? new Dictionary<string, string>();
     var allowedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
      "manifest.json", "hosts.json", "worker.js", "popup.html", "popup.css", "popup.js", "notice.js",
      "icon-16.png", "icon-48.png", "icon-128.png"
     };
     foreach (var kv in receipt) {
      string name = kv.Key;
      string expectedSha = kv.Value;
      if (string.IsNullOrWhiteSpace(name) || !allowedNames.Contains(name) || name.Contains(Path.DirectorySeparatorChar) || name.Contains(Path.AltDirectorySeparatorChar) || name.Contains("..")) {
       retained[name] = expectedSha;
       continue;
      }
      string fp = Path.Combine(dir, name);
      if (File.Exists(fp)) {
       PatcherNativeIo.VerifyNoReparseInPath(fp, allowMissingTail: false);
       string diskSha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(fp)));
       if (string.IsNullOrWhiteSpace(expectedSha) || !string.Equals(diskSha, expectedSha, StringComparison.OrdinalIgnoreCase)) {
        // G11: preserve user-modified file instead of deleting it!
        retained[name] = expectedSha;
        continue;
       }
       File.Delete(fp);
      }
     }
     if (retained.Count > 0) {
      File.WriteAllText(receiptPath, JsonSerializer.Serialize(retained, Program.JsonOptions), new UTF8Encoding(false));
      return (false, "MODIFIED_FILES_RETAINED:" + string.Join(",", retained.Keys));
     }
     File.Delete(receiptPath);
    }
    if (Directory.EnumerateFileSystemEntries(dir).Any() == false) Directory.Delete(dir, false);
    return (true, "OK");
   } catch (Exception ex) { return (false, ex.Message); }
  }

  public static void UnregisterNativeHostHkcu(string manifestPath = null, RegistryKey rootOverride = null) {
   UnregisterNativeHostHkcuDetailed(manifestPath, rootOverride);
  }

  public static (bool Ok, string Code, int Removed, int ForeignKept) UnregisterNativeHostHkcuDetailed(string manifestPath = null, RegistryKey rootOverride = null) {
   string mp = Path.GetFullPath(manifestPath ?? DefaultNativeManifestPath);
   string[] keys = {
    @"Software\Google\Chrome\NativeMessagingHosts\" + NativeHostName,
    @"Software\Microsoft\Edge\NativeMessagingHosts\" + NativeHostName
   };
   var root = rootOverride ?? Registry.CurrentUser;
   int removed = 0, foreignKept = 0, errors = 0;
   foreach (var kPath in keys) {
    try {
     using var k = root.OpenSubKey(kPath, true);
     if (k == null) continue;
     string cur = k.GetValue("", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
     if (string.IsNullOrEmpty(cur)) continue;
     string curFull;
     try {
      if (cur.IndexOf('%') >= 0) { foreignKept++; continue; }
      curFull = Path.GetFullPath(cur);
     } catch (Exception ex) when (ex is ArgumentException || ex is NotSupportedException || ex is PathTooLongException) {
      foreignKept++;
      continue;
     }
     if (string.Equals(curFull, mp, StringComparison.OrdinalIgnoreCase)) {
      k.DeleteValue("", false);
      removed++;
      if (k.ValueCount == 0 && k.SubKeyCount == 0) {
       k.Dispose();
       root.DeleteSubKey(kPath, false);
      }
     } else {
      foreignKept++;
     }
    } catch { errors++; }
   }
   if (errors > 0) return (false, "REGISTRY_ERROR", removed, foreignKept);
   if (foreignKept > 0 && removed == 0) return (false, "FOREIGN_KEPT", removed, foreignKept);
   if (foreignKept > 0) return (true, "REMOVED_WITH_FOREIGN_KEPT", removed, foreignKept);
   return (true, removed > 0 ? "REMOVED" : "ALREADY_ABSENT", removed, foreignKept);
  }
 }
}
