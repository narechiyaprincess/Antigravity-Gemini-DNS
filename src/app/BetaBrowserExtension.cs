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
#if TESTS
  public static readonly bool ExtensionDeferred = true;
#endif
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

  public static string GenerateOfflineSetupGuideHtml(string language = "ru", string browserName = null) {
   bool en;
   if (string.IsNullOrWhiteSpace(language)) en = L.En;
   else if (language.Trim().StartsWith("ru", StringComparison.OrdinalIgnoreCase)) en = false;
   else en = true;
   string Enc(string s) => WebUtility.HtmlEncode(s ?? "");
   string browser = string.IsNullOrWhiteSpace(browserName)
    ? (en ? "Chrome, Edge, or Yandex Browser" : "Chrome, Edge или Яндекс Браузер")
    : browserName.Trim();
   string lang = en ? "en" : "ru";
   string title = en ? "Removing an earlier AGDNS extension" : "Снятие прежнего расширения AGDNS";
   string css =
    ":root{color-scheme:dark}" +
    "*{box-sizing:border-box}" +
    "html,body{margin:0;padding:0;max-width:100%}" +
    "body{background:#0f1115;color:#e8ecf2;font-family:'Segoe UI',Tahoma,Arial,sans-serif;line-height:1.55;font-size:16px}" +
    "main{width:100%;max-width:760px;margin:0 auto;padding:24px 16px 36px}" +
    "h1{font-size:clamp(1.4rem,5vw,1.9rem);line-height:1.2;margin:0 0 12px}" +
    "h2{font-size:1.1rem;line-height:1.3;margin:0 0 8px;color:#fff}" +
    "p,li{overflow-wrap:anywhere;word-break:break-word}" +
    ".lead{color:#c7ced8;margin:0 0 14px}" +
    ".card{background:#161a22;border:1px solid #262c38;border-radius:12px;padding:16px;margin-top:14px;min-width:0}" +
    "ol,ul{margin:8px 0;padding-left:1.35rem}" +
    "li{margin:6px 0}" +
    ".meta{color:#9aa4b2;font-size:.9rem;margin:14px 0 0}" +
    "@media (max-width:420px){main{padding:16px 14px 30px}.card{padding:14px}body{font-size:15px}}";
   string body = en
    ? "<h1>Removing an earlier AGDNS extension</h1>" +
      "<p class=\"lead\">This guide is only for users who previously enabled the experimental AGDNS browser extension. " +
      "In AGDNS " + AppInfo.Version + " the extension, PAC, and Native Host experiment is disabled: no new files or bindings are created.</p>" +
      "<section class=\"card\"><h2>How this differs from Browser Inject</h2>" +
      "<p>Browser Inject is the separate browser setup in the main AGDNS window and follows its own rules. " +
      "This page covers only removal of the earlier experimental extension. Do not change Browser Inject policies because of this guide.</p></section>" +
      "<section class=\"card\"><h2>Removal steps</h2><ol>" +
      "<li>Open the browser menu (three dots or three lines) and choose its extensions section: Extensions → Manage extensions. " +
      "Menu names can vary slightly in Chrome, Edge, and Yandex Browser.</li>" +
      "<li>Find the earlier experimental AGDNS extension. Turn it off, then remove it from the browser. " +
      "If it is no longer listed, continue to the next step.</li>" +
      "<li>Check the browser proxy settings. If the experiment left an AGDNS proxy or PAC script behind, restore system settings or direct connection. " +
      "Do not delete foreign policies or parameters by hand.</li>" +
      "<li>In AGDNS open Settings → Beta features → Settings and diagnostics → Earlier installs. " +
      "Click Remove files and Unlink extension; these are separate actions. The first removes only files confirmed by the AGDNS receipt; " +
      "edited and foreign files remain. The second removes only AGDNS Native Host bindings in HKCU; foreign entries remain.</li>" +
      "<li>Verify manually: restart the browser, open ordinary websites, and make sure AGDNS is not listed among extensions " +
      "and proxy or PAC settings no longer point to the old experiment. If needed, use Open folder in AGDNS to inspect retained files.</li>" +
      "</ol></section>" +
      "<section class=\"card\"><h2>Cancel and manual check</h2>" +
      "<p>AGDNS asks for confirmation before removing files. Unlinking removes only AGDNS Native Host bindings in HKCU immediately (foreign entries are always kept). Repeating an action is safe: " +
      "missing files and entries are skipped, and edited or foreign data is preserved. Removed files cannot be restored automatically; " +
      "AGDNS " + AppInfo.Version + " does not recreate the extension. If the browser loses connectivity after removal, stop local services and turn off beta features in AGDNS, " +
      "check the browser proxy settings, and restart the browser.</p></section>" +
      "<p class=\"meta\">Browser: " + Enc(browser) + "</p>" +
      "<p class=\"meta\">This file opens locally, contains no scripts, forms, or external resources, and changes nothing without your actions.</p>"
    : "<h1>Снятие прежнего расширения AGDNS</h1>" +
      "<p class=\"lead\">Эта инструкция нужна, только если вы раньше включали экспериментальное расширение AGDNS в браузере. " +
      "В AGDNS " + AppInfo.Version + " эксперимент с расширением, PAC и Native Host отключён: новые файлы и привязки не создаются.</p>" +
      "<section class=\"card\"><h2>Чем это не Browser Inject</h2>" +
      "<p>Browser Inject — отдельная настройка браузеров в главном окне AGDNS, она работает по своим правилам. " +
      "Эта страница описывает только снятие прежнего экспериментального расширения. Не меняйте политики Browser Inject из-за этой инструкции.</p></section>" +
      "<section class=\"card\"><h2>Порядок снятия</h2><ol>" +
      "<li>Откройте меню браузера (три точки или три полосы) и выберите раздел расширений: «Расширения» → «Управление расширениями». " +
      "Названия пунктов могут немного отличаться в Chrome, Edge и Яндекс Браузере.</li>" +
      "<li>Найдите прежнее экспериментальное расширение AGDNS. Отключите его, затем удалите из браузера. " +
      "Если расширения уже нет в списке, переходите к следующему шагу.</li>" +
      "<li>Проверьте настройки прокси браузера. Если после эксперимента остался прокси или PAC-скрипт AGDNS, верните системные настройки или прямое подключение. " +
      "Не удаляйте чужие политики и параметры вручную.</li>" +
      "<li>В AGDNS откройте «Настройки» → «Бета-функции» → «Настроить и проверить» → «Прежние установки». " +
      "Нажмите «Удалить файлы» и «Отвязать расширение» — это разные действия. Первое удаляет только файлы, подтверждённые квитанцией AGDNS; " +
      "изменённые и чужие файлы остаются. Второе убирает только привязку Native Host AGDNS в HKCU; чужие записи сохраняются.</li>" +
      "<li>Проверьте результат вручную: перезапустите браузер, откройте обычные сайты и убедитесь, что в списке расширений нет AGDNS, " +
      "а прокси или PAC больше не указывает на старый эксперимент. При необходимости откройте папку прежней установки кнопкой «Открыть папку» и осмотрите сохранённые файлы.</li>" +
      "</ol></section>" +
      "<section class=\"card\"><h2>Отмена и ручная проверка</h2>" +
      "<p>Перед удалением файлов AGDNS запрашивает подтверждение — нажмите «Отмена», если не уверены. Отвязка сразу убирает только запись Native Host AGDNS в HKCU (чужие записи всегда сохраняются). Повторное действие безопасно: " +
      "отсутствующие файлы и записи пропускаются, а изменённые или чужие данные сохраняются. Автоматически вернуть удалённое расширение нельзя: " +
      "AGDNS " + AppInfo.Version + " не создаёт его заново. Если после снятия браузер потерял связь, отключите локальные службы и общую бету в AGDNS, " +
      "проверьте настройки прокси браузера и перезапустите браузер.</p></section>" +
      "<p class=\"meta\">Браузер: " + Enc(browser) + "</p>" +
      "<p class=\"meta\">Файл открывается локально, не содержит скриптов, форм и внешних ресурсов и ничего не меняет без ваших действий.</p>";
   return "<!doctype html><html lang=\"" + lang + "\"><head><meta charset=\"utf-8\">" +
          "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">" +
          "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">" +
          "<title>" + Enc(title) + "</title><style>" + css + "</style></head><body><main>" + body + "</main></body></html>";
  }

#if TESTS
  internal static string GenerateOfflineSetupGuideHtmlForFixture(string language, string browserName, string legacyFolderPath) {
   _ = legacyFolderPath; // absolute user paths are intentionally never embedded in the guide
   return GenerateOfflineSetupGuideHtml(language, browserName);
  }
#endif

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

  public static int RunNativeHostLoop(string[] args) =>
   RunNativeHostLoopOnStreams(Console.OpenStandardInput(), Console.OpenStandardOutput(), Console.Error, args);

  internal static int RunNativeHostLoopOnStreams(Stream stdin, Stream stdout, string[] args) =>
   RunNativeHostLoopOnStreams(stdin, stdout, TextWriter.Null, args);

  static int RunNativeHostLoopOnStreams(Stream stdin, Stream stdout, TextWriter stderr, string[] args) {
   // Fail-closed: refuse deprecated firefox native flags or invalid origin prefix.
   if (args != null && args.Any(a => a.Contains("firefox", StringComparison.OrdinalIgnoreCase))) return 2;
   var origin = args?.FirstOrDefault(a => a.StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase));
   if (origin == null) {
    stderr.WriteLine("NATIVE_ORIGIN_REQUIRED");
    return 2;
   }
   if (stdin == null || stdout == null) return 2;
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
  static string ComputeFileSha256Hex(string path) {
   using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, FileOptions.SequentialScan);
   using var sha = SHA256.Create();
   return Convert.ToHexString(sha.ComputeHash(fs));
  }

  public static (bool Ok, string Message) RemoveExtensionFiles(string targetDir = null) {
   var retained = new Dictionary<string, string>(StringComparer.Ordinal);
   try {
    string dir = Path.GetFullPath(targetDir ?? DefaultExtensionDir);
    if (!Directory.Exists(dir)) return (true, "ALREADY_ABSENT");
    PatcherNativeIo.VerifyNoReparseInPath(dir, allowMissingTail: false);
    string receiptPath = Path.Combine(dir, "receipt.json");
    if (!File.Exists(receiptPath)) return (false, "RECEIPT_MISSING");
    PatcherNativeIo.AssertLeafNotReparse(receiptPath, expectDirectory: false);
    const int MaxReceiptBytes = 64 * 1024;
    byte[] receiptBytes;
    using (var fs = new FileStream(receiptPath, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.SequentialScan)) {
     PatcherNativeIo.AssertHandleNotReparse(fs.SafeFileHandle, receiptPath, expectDirectory: false);
     using var ms = new MemoryStream();
     var buf = new byte[4096];
     int total = 0;
     while (true) {
      int n = fs.Read(buf, 0, Math.Min(buf.Length, MaxReceiptBytes + 1 - total));
      if (n <= 0) break;
      total += n;
      if (total > MaxReceiptBytes) return (false, "RECEIPT_INVALID");
      ms.Write(buf, 0, n);
     }
     receiptBytes = ms.ToArray();
    }
    ReadOnlySpan<byte> receiptSpan = receiptBytes;
    if (receiptSpan.Length >= 3 && receiptSpan[0] == 0xEF && receiptSpan[1] == 0xBB && receiptSpan[2] == 0xBF) {
     receiptSpan = receiptSpan.Slice(3);
    }
    Dictionary<string, string> receipt;
    try {
     receipt = JsonSerializer.Deserialize<Dictionary<string, string>>(receiptSpan);
    } catch (JsonException) {
     return (false, "RECEIPT_INVALID");
    }
    if (receipt == null || receipt.Count == 0) return (false, "RECEIPT_INVALID");
    var allowedNames = new HashSet<string>(StringComparer.Ordinal) {
     "manifest.json", "hosts.json", "worker.js", "popup.html", "popup.css", "popup.js", "notice.js",
     "icon-16.png", "icon-48.png", "icon-128.png"
    };
    foreach (var kv in receipt) {
     string name = kv.Key;
     string expectedSha = kv.Value;
     if (string.IsNullOrWhiteSpace(name) || !allowedNames.Contains(name)) {
      retained[name] = expectedSha;
      continue;
     }
     string fp = Path.Combine(dir, name);
     PatcherNativeIo.VerifyNoReparseInPath(fp, allowMissingTail: true);
     if (Directory.Exists(fp)) {
      retained[name] = expectedSha;
      continue;
     }
     if (!File.Exists(fp)) continue;
     string diskSha = ComputeFileSha256Hex(fp);
     if (string.IsNullOrWhiteSpace(expectedSha) || !string.Equals(diskSha, expectedSha, StringComparison.OrdinalIgnoreCase)) {
      // G11: preserve user-modified file instead of deleting it!
      retained[name] = expectedSha;
      continue;
     }
     File.Delete(fp);
    }
    if (retained.Count > 0) {
     BetaAtomicFile.WriteUtf8Atomic(receiptPath, JsonSerializer.Serialize(retained, Program.JsonOptions), withBom: false);
     return (false, "MODIFIED_FILES_RETAINED:" + string.Join(",", retained.Keys));
    }
    PatcherNativeIo.AssertLeafNotReparse(receiptPath, expectDirectory: false);
    File.Delete(receiptPath);
    if (Directory.EnumerateFileSystemEntries(dir).Any() == false) Directory.Delete(dir, false);
    return (true, "OK");
   } catch (UnauthorizedAccessException) { return (false, "ACCESS_DENIED"); }
   catch (PatcherException) { return (false, "UNSAFE_PATH"); }
   catch (IOException) { return (false, "IO_ERROR"); }
   catch (ArgumentException) { return (false, "INVALID_PATH"); }
   catch (NotSupportedException) { return (false, "INVALID_PATH"); }
   catch (OutOfMemoryException) { throw; }
   catch (Exception) { return (false, "REMOVE_FAILED"); }
  }

  static bool TryNormalizeManifestPath(string raw, out string full) {
   full = null;
   if (string.IsNullOrEmpty(raw) || raw.IndexOf('%') >= 0) return false;
   try { full = Path.GetFullPath(raw); return true; }
   catch (ArgumentException) { return false; }
   catch (NotSupportedException) { return false; }
   catch (PathTooLongException) { return false; }
   catch (System.Security.SecurityException) { return false; }
  }

  internal enum NativeHostStoreOutcome { Absent, Removed, Foreign }

  internal interface INativeHostStore {
   NativeHostStoreOutcome TryRemoveOwnedDefault(string keyPath, string expectedManifestPath);
  }

  sealed class RealNativeHostStore : INativeHostStore {
   readonly RegistryKey _root;
   public RealNativeHostStore(RegistryKey root) { _root = root ?? Registry.CurrentUser; }
   public NativeHostStoreOutcome TryRemoveOwnedDefault(string keyPath, string expectedManifestPath) {
    // H48: inspect read-only first so a foreign entry under a read-only ACL returns Foreign instead of REGISTRY_ERROR.
    string cur;
    using (var rk = _root.OpenSubKey(keyPath, false)) {
     if (rk == null) return NativeHostStoreOutcome.Absent;
     cur = rk.GetValue("", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
    }
    if (string.IsNullOrEmpty(cur)) return NativeHostStoreOutcome.Absent;
    if (!TryNormalizeManifestPath(cur, out string curFull) ||
        !string.Equals(curFull, expectedManifestPath, StringComparison.OrdinalIgnoreCase))
     return NativeHostStoreOutcome.Foreign;
    using var k = _root.OpenSubKey(keyPath, true);
    if (k == null) return NativeHostStoreOutcome.Absent;
    string curAgain = k.GetValue("", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
    if (string.IsNullOrEmpty(curAgain)) return NativeHostStoreOutcome.Absent;
    if (!TryNormalizeManifestPath(curAgain, out string curAgainFull) ||
        !string.Equals(curAgainFull, expectedManifestPath, StringComparison.OrdinalIgnoreCase))
     return NativeHostStoreOutcome.Foreign;
    k.DeleteValue("", false);
    if (k.ValueCount == 0 && k.SubKeyCount == 0) {
     k.Dispose();
     _root.DeleteSubKey(keyPath, false);
    }
    return NativeHostStoreOutcome.Removed;
   }
  }

#if TESTS
  sealed class FakeNativeHostStore : INativeHostStore {
   readonly Dictionary<string, string> _values;
   public FakeNativeHostStore(Dictionary<string, string> values) {
    _values = values ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
   }
   public NativeHostStoreOutcome TryRemoveOwnedDefault(string keyPath, string expectedManifestPath) {
    if (!_values.TryGetValue(keyPath, out string cur) || string.IsNullOrEmpty(cur)) return NativeHostStoreOutcome.Absent;
    if (!TryNormalizeManifestPath(cur, out string curFull) ||
        !string.Equals(curFull, expectedManifestPath, StringComparison.OrdinalIgnoreCase))
     return NativeHostStoreOutcome.Foreign;
    _values.Remove(keyPath);
    return NativeHostStoreOutcome.Removed;
   }
  }
#endif

  static (bool Ok, string Code, int Removed, int ForeignKept) UnregisterNativeHostHkcuCore(string manifestPath, INativeHostStore store) {
   string mp;
   try { mp = Path.GetFullPath(manifestPath ?? DefaultNativeManifestPath); }
   catch (ArgumentException) { return (false, "INVALID_MANIFEST_PATH", 0, 0); }
   catch (NotSupportedException) { return (false, "INVALID_MANIFEST_PATH", 0, 0); }
   string[] keys = {
    @"Software\Google\Chrome\NativeMessagingHosts\" + NativeHostName,
    @"Software\Microsoft\Edge\NativeMessagingHosts\" + NativeHostName,
    @"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\" + NativeHostName,
    @"Software\Yandex\YandexBrowser\NativeMessagingHosts\" + NativeHostName,
    @"Software\Vivaldi\NativeMessagingHosts\" + NativeHostName
   };
   int removed = 0, foreignKept = 0, errors = 0;
   foreach (var kPath in keys) {
    try {
     switch (store.TryRemoveOwnedDefault(kPath, mp)) {
      case NativeHostStoreOutcome.Removed: removed++; break;
      case NativeHostStoreOutcome.Foreign: foreignKept++; break;
     }
    } catch { errors++; }
   }
   if (errors > 0) return (false, "REGISTRY_ERROR", removed, foreignKept);
   if (foreignKept > 0 && removed == 0) return (false, "FOREIGN_KEPT", removed, foreignKept);
   if (foreignKept > 0) return (true, "REMOVED_WITH_FOREIGN_KEPT", removed, foreignKept);
   return (true, removed > 0 ? "REMOVED" : "ALREADY_ABSENT", removed, foreignKept);
  }

  public static (bool Ok, string Code, int Removed, int ForeignKept) UnregisterNativeHostHkcuDetailed(string manifestPath = null, RegistryKey rootOverride = null) {
   return UnregisterNativeHostHkcuCore(manifestPath, new RealNativeHostStore(rootOverride ?? Registry.CurrentUser));
  }

#if TESTS
  internal static (bool Ok, string Code, int Removed, int ForeignKept) UnregisterNativeHostHkcuDetailedForTest(string manifestPath, Dictionary<string, string> registryValues) {
   return UnregisterNativeHostHkcuCore(manifestPath, new FakeNativeHostStore(registryValues));
  }
#endif
 }
}
