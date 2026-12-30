using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;

namespace AGDNS {
 public static partial class OfflineTests {
  static byte[] BuildSyntheticAsar(Dictionary<string, byte[]> files) {
   var fileMap = new Dictionary<string, object>(StringComparer.Ordinal);
   using var payload = new MemoryStream();
   foreach (var kv in files) {
    long offset = payload.Position;
    payload.Write(kv.Value, 0, kv.Value.Length);
    fileMap[kv.Key] = new { size = kv.Value.Length, offset = offset.ToString(System.Globalization.CultureInfo.InvariantCulture) };
   }
   byte[] jsonBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { files = fileMap }));
   int alignedJsonLen = (jsonBytes.Length + 3) & ~3;
   uint innerPayload = (uint)(4 + alignedJsonLen);
   uint headerSize = 4 + innerPayload;

   using var ms = new MemoryStream();
   using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);
   bw.Write((uint)4);
   bw.Write(headerSize);
   bw.Write(innerPayload);
   bw.Write((uint)jsonBytes.Length);
   bw.Write(jsonBytes);
   for (int p = jsonBytes.Length; p < alignedJsonLen; p++) bw.Write((byte)0);
   bw.Flush();
   payload.Position = 0;
   payload.CopyTo(ms);
   return ms.ToArray();
  }

  static byte[] BuildAgy4SitePayload(bool patched = false, byte salt = 0x11) {
   if (patched) {
    return new byte[] {
     0x48, 0x85, 0xC0, 0x0F, 0x84, salt, 0x22, 0x33, 0x44, 0x48, 0x85, 0xC0, 0x90, 0x0F, 0x85, 0x55, 0x66, 0x77, 0x88,
     0x90, 0x90,
     0x48, 0x85, 0xC9, 0x0F, 0x84, salt, 0x23, 0x34, 0x45, 0x48, 0x85, 0xC9, 0x90, 0x0F, 0x85, 0x56, 0x67, 0x78, 0x89,
     0x90, 0x90,
     0xC6, 0x40, 0x08, 0x01, 0x90, 0x90, 0x48, 0x8B, 0x54, 0x24, 0x78, 0x48, 0x89, 0x50, 0x60,
     0x90, 0x90,
     0x48, 0x89, 0x50, 0x10, 0x48, 0x8D, 0x15, salt, 0xB7, 0x24, 0x0A, 0xC6, 0x40, 0x08, 0x01, 0x31, 0xDB, 0x31, 0xC9, 0x48, 0x89, 0x58, 0x18, 0xC9, 0xC3
    };
   }
   return new byte[] {
    0x48, 0x85, 0xC0, 0x0F, 0x84, salt, 0x22, 0x33, 0x44, 0x80, 0x78, 0x08, 0x00, 0x0F, 0x85, 0x55, 0x66, 0x77, 0x88,
    0x90, 0x90,
    0x48, 0x85, 0xC9, 0x0F, 0x84, salt, 0x23, 0x34, 0x45, 0x80, 0x79, 0x08, 0x00, 0x0F, 0x85, 0x56, 0x67, 0x78, 0x89,
    0x90, 0x90,
    0x80, 0x78, 0x08, 0x00, 0x74, 0x3E, 0x48, 0x8B, 0x54, 0x24, 0x78, 0x48, 0x89, 0x50, 0x60,
    0x90, 0x90,
    0x48, 0x89, 0x50, 0x10, 0x48, 0x8D, 0x15, salt, 0xB7, 0x24, 0x0A, 0x48, 0x89, 0x50, 0x48, 0x48, 0x89, 0x70, 0x50, 0x31, 0xDB, 0x31, 0xC9, 0xC9, 0xC3
   };
  }

  static bool TryCreateDirectoryJunction(string linkPath, string targetDir) {
   try {
    var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{linkPath}\" \"{targetDir}\"") {
     CreateNoWindow = true,
     UseShellExecute = false,
     RedirectStandardOutput = true,
     RedirectStandardError = true
    };
    using var p = Process.Start(psi);
    p.WaitForExit(5000);
    return p.ExitCode == 0;
   } catch {
    return false;
   }
  }

  public static void RunPatcherTests() {
   RunPatcherCompatTests();
   string root = Path.Combine(Path.GetTempPath(), "agdns-patcher-tests-" + Guid.NewGuid().ToString("N"));
   Directory.CreateDirectory(root);

   try {
    // 1. Discovery allowlist: rogue cwd/Downloads/Desktop files are ignored; only allowlisted structure is found.
    {
     string fx = Path.Combine(root, "t01-allowlist");
     string vault = Path.Combine(root, "v01");
     Directory.CreateDirectory(Path.Combine(fx, "Downloads"));
     Directory.CreateDirectory(Path.Combine(fx, "Desktop"));
     File.WriteAllText(Path.Combine(fx, "Downloads", "main.js"), "console.log('rogue');");
     File.WriteAllBytes(Path.Combine(fx, "Desktop", "agy.exe"), new byte[] { 0x4D, 0x5A, 0x00, 0x00 });
     File.WriteAllBytes(Path.Combine(fx, "language_server.exe"), new byte[] { 0x4D, 0x5A, 0x00, 0x00 });

     var emptyScan = PatchScanner.Scan(new PatchScanOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false
     });
     Check(emptyScan.Length == 3 && emptyScan.All(s => s.State == PatchState.NotInstalled && s.TargetPath == null),
      "patcher allowlist: non-allowlisted Downloads/Desktop/root files are ignored");

     string lsPath = Path.Combine(fx, "Antigravity", "resources", "bin", "language_server.exe");
     string idePath = Path.Combine(fx, "Antigravity IDE", "resources", "app", "out", "main.js");
     string agyPath = Path.Combine(fx, "agy", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(lsPath));
     Directory.CreateDirectory(Path.GetDirectoryName(idePath));
     Directory.CreateDirectory(Path.GetDirectoryName(agyPath));
     File.WriteAllBytes(lsPath, new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x11, 0x22, 0x33, 0x44 });
     File.WriteAllText(idePath, "// clean-room fixture\nconst mode = 'default';\n");
     File.WriteAllBytes(agyPath, new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x55, 0x66, 0x77, 0x88 });

     var foundScan = PatchScanner.Scan(new PatchScanOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false
     });
     Check(foundScan.All(s => s.State == PatchState.IncompatibleVersion &&
                              s.ReasonCode == PatcherCodes.NoVerifiedRuleForBuild &&
                              s.Message == PatcherMessages.NoVerifiedRuleMessage &&
                              !string.IsNullOrEmpty(s.TargetPath) &&
                              !s.CanApply),
      "patcher allowlist & honest fail-closed: allowlisted targets found and fail closed under BuiltIn catalog");
    }

    // 2. Symlink / reparse point rejection (handle-based FILE_FLAG_OPEN_REPARSE_POINT / GetFileInformationByHandleEx).
    {
     string fx = Path.Combine(root, "t02-reparse");
     string vault = Path.Combine(root, "v02");
     string outsideTarget = Path.Combine(root, "t02-outside-target");
     string ideAppOut = Path.Combine(outsideTarget, "app", "out");
     Directory.CreateDirectory(ideAppOut);
     string realMainJs = Path.Combine(ideAppOut, "main.js");
     string originalJs = "const fixtureFlag = 'alpha';";
     File.WriteAllText(realMainJs, originalJs);

     string ideDir = Path.Combine(fx, "Antigravity IDE");
     Directory.CreateDirectory(ideDir);
     string junctionResources = Path.Combine(ideDir, "resources");
     bool junctionOk = TryCreateDirectoryJunction(junctionResources, outsideTarget);
     Check(junctionOk, "patcher reparse fixture: NTFS directory junction created in %TEMP%");

     var scanOpts = new PatchScanOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false,
      Catalog = new PatchRuleCatalog(new[] {
       new PatchRule("fixture-js-reparse", PatchTargetId.AntigravityIde, "Fixture JS", "Test", null, null,
        PatchKind.TextReplace, ImmutableArray<PatchByteSite>.Empty,
        ImmutableArray.Create(new PatchTextReplacement("s1", "'alpha'", "'beta'", false)), false)
      })
     };
     var status = PatchScanner.ScanTarget(PatchTargetId.AntigravityIde, scanOpts);
     Check(status.State == PatchState.IncompatibleVersion &&
           status.ReasonCode == PatcherCodes.SymlinkOrReparseRejected &&
           status.TargetPath == null &&
           !status.CanApply,
      "patcher reparse: PatchScanner refuses NTFS junction with REPARSE_POINT_REJECTED");

     var execOpts = new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false, Catalog = scanOpts.Catalog
     };
     var dryReparse = PatchExecutor.PreviewDryRun(PatchTargetId.AntigravityIde, "fixture-js-reparse", execOpts);
     Check(!dryReparse.Success &&
           dryReparse.ReasonCode == PatcherCodes.SymlinkOrReparseRejected,
      "patcher reparse: PreviewDryRun refuses NTFS junction with REPARSE_POINT_REJECTED");

     var applyReparse = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "fixture-js-reparse", null, execOpts);
     Check(!applyReparse.Success &&
           applyReparse.ReasonCode == PatcherCodes.SymlinkOrReparseRejected &&
           File.ReadAllText(realMainJs) == originalJs,
      "patcher reparse: PatchExecutor refuses apply through reparse point and leaves target untouched");

     // Also verify vault reparse point refusal.
     string reparseVault = Path.Combine(root, "v02-junction");
     string vaultReal = Path.Combine(root, "v02-real");
     Directory.CreateDirectory(vaultReal);
     Check(TryCreateDirectoryJunction(reparseVault, vaultReal), "patcher reparse fixture: vault junction created");
     bool vaultRefused = false;
     try {
      using var _ = new PatchJournal(reparseVault).AcquireLock();
     } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
      vaultRefused = true;
     }
     Check(vaultRefused, "patcher reparse: PatchJournal refuses reparse point vault root");
    }

    // 3. ASAR / PE / package.json version parsing + rule validator safety checks.
    {
     string fx = Path.Combine(root, "t03-versions");
     string vault = Path.Combine(root, "v03");

     // ASAR header reader for Antigravity language_server.exe
     string lsPath = Path.Combine(fx, "Antigravity", "resources", "bin", "language_server.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(lsPath));
     File.WriteAllBytes(lsPath, new byte[] { 0x4D, 0x5A, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04 });
     string asarPath = Path.Combine(fx, "Antigravity", "resources", "app.asar");
     File.WriteAllBytes(asarPath, BuildSyntheticAsar(new Dictionary<string, byte[]> {
      ["package.json"] = Encoding.UTF8.GetBytes("{\"name\":\"antigravity\",\"version\":\"2.18.4\"}")
     }));
     Check(PatchScanner.TryReadAsarVersion(asarPath) == "2.18.4",
      "patcher version: clean-room ASAR parser extracts package.json version");

     // Malformed ASAR checks (truncated / bogus header size / out-of-bounds entry)
     string badAsar = Path.Combine(root, "bad.asar");
     File.WriteAllBytes(badAsar, new byte[] { 4, 0, 0, 0, 255, 255, 255, 127, 1, 0, 0, 0, 1, 0, 0, 0 });
     Check(PatchScanner.TryReadAsarVersion(badAsar) == null,
      "patcher version: malformed/oversized ASAR header fails closed safely");

     // package.json for Antigravity IDE
     string idePath = Path.Combine(fx, "Antigravity IDE", "resources", "app", "out", "main.js");
     Directory.CreateDirectory(Path.GetDirectoryName(idePath));
     File.WriteAllText(idePath, "console.log('ide');");
     File.WriteAllText(Path.Combine(fx, "Antigravity IDE", "resources", "app", "package.json"), "{\"name\":\"ide\",\"version\":\"2.6.1\"}");

     // Real Windows PE copy for CliAgy version detection
     string agyPath = Path.Combine(fx, "agy", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(agyPath));
     File.Copy(Environment.ProcessPath, agyPath, overwrite: true);
     File.SetAttributes(agyPath, File.GetAttributes(agyPath) & ~FileAttributes.ReadOnly);

     var statuses = PatchScanner.Scan(new PatchScanOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false
     });
     var lsStat = statuses.Single(s => s.TargetId == PatchTargetId.Antigravity);
     var ideStat = statuses.Single(s => s.TargetId == PatchTargetId.AntigravityIde);
     var agyStat = statuses.Single(s => s.TargetId == PatchTargetId.CliAgy);

     Check(lsStat.Version == "2.18.4" && lsStat.VersionSource == "AsarHeader",
      "patcher version: Antigravity resolves version from app.asar header");
     Check(ideStat.Version == "2.6.1" && ideStat.VersionSource == "PackageJson",
      "patcher version: Antigravity IDE resolves version from package.json");
     Check(!string.IsNullOrWhiteSpace(agyStat.Version) && agyStat.VersionSource == "PEFileVersion",
      "patcher version: CLI resolves PE FileVersionInfo (" + agyStat.Version + ")");

     // Rule validation rejects auth-bypass identifiers and non-length-preserving binary rules.
     Check(!PatchRuleCatalog.ValidateRule(new PatchRule(
      "bad-auth", PatchTargetId.AntigravityIde, "Bad", "Bad", null, null,
      PatchKind.TextReplace, ImmutableArray<PatchByteSite>.Empty,
      ImmutableArray.Create(new PatchTextReplacement("s1", "x.hasValidAuth", "true", false))
     ), out string authErr) && authErr.Contains(PatcherCodes.AuthBypassForbidden),
      "patcher rules: auth bypass rules (hasValidAuth) are rejected");

     Check(!PatchRuleCatalog.ValidateRule(new PatchRule(
      "bad-len", PatchTargetId.CliAgy, "BadLen", "BadLen", null, null,
      PatchKind.BinaryFixedLength,
      ImmutableArray.Create(new PatchByteSite("s1", "AA BB CC DD 11 22", 2, "CC DD", "EE", false)),
      ImmutableArray<PatchTextReplacement>.Empty
     ), out _),
      "patcher rules: binary rule with mismatched replacement byte length is rejected");
    }

    // 4 & 5 & 8. Dry-run zero-write, backup + atomic apply + verify, Electron cache cleanup, ambiguity & multi-site, idempotent re-apply.
    {
     string fx = Path.Combine(root, "t04-apply");
     string vault = Path.Combine(root, "v04");
     string agyPath = Path.Combine(fx, "agy", "agy.exe");
     string idePath = Path.Combine(fx, "Antigravity IDE", "resources", "app", "out", "main.js");
     string cacheRoot = Path.Combine(root, "t04-cache");
     string cachedData = Path.Combine(cacheRoot, "CachedData");
     string codeCacheJs = Path.Combine(cacheRoot, "Code Cache", "js");
     Directory.CreateDirectory(Path.GetDirectoryName(agyPath));
     Directory.CreateDirectory(Path.GetDirectoryName(idePath));
     Directory.CreateDirectory(cachedData);
     Directory.CreateDirectory(codeCacheJs);
     File.WriteAllText(Path.Combine(cachedData, "stale.jsc"), "stale");
     File.WriteAllText(Path.Combine(codeCacheJs, "stale.bin"), "stale");

     // Synthetic binary with TWO identical 6-byte markers: 48 8B 05 10 20 30 -> patch middle 2 bytes 10 20 -> 90 90.
     byte[] binOrig = new byte[] {
      0x4D, 0x5A, 0x00, 0x01,
      0x48, 0x8B, 0x05, 0x10, 0x20, 0x30,
      0xAA, 0xBB,
      0x48, 0x8B, 0x05, 0x10, 0x20, 0x30,
      0xCC, 0xDD
     };
     File.WriteAllBytes(agyPath, binOrig);
     string binOrigSha = PatcherNativeIo.Sha256Hex(binOrig);

     // Synthetic JS target with UTF-8 BOM.
     byte[] jsUtf8 = Encoding.UTF8.GetBytes("/* clean-room */\nconst regionHint = 'pending';\n");
     byte[] jsWithBom = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(jsUtf8).ToArray();
     File.WriteAllBytes(idePath, jsWithBom);
     string ideOrigSha = PatcherNativeIo.Sha256Hex(jsWithBom);

     var uniqueRule = new PatchRule(
      "cli-unique-check", PatchTargetId.CliAgy, "CLI Unique", "Require single site", null, null,
      PatchKind.BinaryFixedLength,
      ImmutableArray.Create(new PatchByteSite("u1", "48 8B 05 10 20 30", 3, "10 20", "90 90", AllowMultiple: false)),
      ImmutableArray<PatchTextReplacement>.Empty, false
     );
     var multiRule = new PatchRule(
      "cli-multi-fixture", PatchTargetId.CliAgy, "CLI Multi", "Multi site fixture", null, null,
      PatchKind.BinaryFixedLength,
      ImmutableArray.Create(new PatchByteSite("m1", "48 8B 05 10 20 30", 3, "10 20", "90 90", AllowMultiple: true)),
      ImmutableArray<PatchTextReplacement>.Empty, false
     );
     var ideRule = new PatchRule(
      "ide-text-fixture", PatchTargetId.AntigravityIde, "IDE Text", "Text fixture", null, null,
      PatchKind.TextReplace, ImmutableArray<PatchByteSite>.Empty,
      ImmutableArray.Create(new PatchTextReplacement("t1", "regionHint = 'pending'", "regionHint = 'configured'", false)),
      false
     );
     var catalog = new PatchRuleCatalog(new[] { uniqueRule, multiRule, ideRule });

     var execOpts = new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false,
      CacheRootsOverride = new[] { cacheRoot }, Catalog = catalog
     };

     // Ambiguity refusal when AllowMultiple = false and 2 hits exist.
     var ambigDry = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, "cli-unique-check", execOpts);
     Check(!ambigDry.Success && ambigDry.ReasonCode == PatcherCodes.AmbiguousMatch,
      "patcher dry-run: non-unique signature refused when AllowMultiple=false");

     // Dry-run zero-write guarantee.
     DateTime beforeMtime = File.GetLastWriteTimeUtc(agyPath);
     var dryPlan = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, "cli-multi-fixture", execOpts);
     Check(dryPlan.Success &&
           dryPlan.Hunks.Length == 2 &&
           dryPlan.OriginalSha256 == binOrigSha &&
           dryPlan.PredictedSha256 != binOrigSha &&
           dryPlan.PredictedSize == dryPlan.OriginalSize &&
           !Directory.Exists(vault) &&
           PatcherNativeIo.Sha256Hex(File.ReadAllBytes(agyPath)) == binOrigSha &&
           File.GetLastWriteTimeUtc(agyPath) == beforeMtime,
      "patcher dry-run: returns exact hunks and predicted hash with zero disk writes");

     // Apply multi-site binary rule + verify vault backup + no .bak sidecar + post-write verify.
     var applyBin = PatchExecutor.Apply(PatchTargetId.CliAgy, "cli-multi-fixture", binOrigSha, execOpts);
     string vaultBackupPath = new PatchJournal(vault).BackupPathFor(binOrigSha);
     Check(applyBin.Success &&
           applyBin.ResultingState == PatchState.Patched &&
           applyBin.AfterSha256 == dryPlan.PredictedSha256 &&
           applyBin.JournalGeneration == 2 &&
           File.Exists(vaultBackupPath) &&
           !File.Exists(agyPath + ".bak") &&
           !File.Exists(agyPath + ".agybak") &&
           Directory.GetFiles(Path.GetDirectoryName(agyPath), "*.agdns.tmp").Length == 0,
      $"patcher apply: vault backup created, atomic replace + post-write verify passed, no sibling .bak/tmp (ok={applyBin.Success}, code={applyBin.ReasonCode}, gen={applyBin.JournalGeneration})");

     // Apply text rule on IDE target + verify BOM preservation + Electron cache cleanup.
     var applyIde = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "ide-text-fixture", ideOrigSha, execOpts);
     byte[] ideAfterBytes = File.ReadAllBytes(idePath);
     Check(applyIde.Success &&
           applyIde.CacheCleared &&
           !Directory.Exists(cachedData) &&
           !Directory.Exists(codeCacheJs) &&
           ideAfterBytes.Take(3).SequenceEqual(new byte[] { 0xEF, 0xBB, 0xBF }) &&
           Encoding.UTF8.GetString(ideAfterBytes, 3, ideAfterBytes.Length - 3).Contains("regionHint = 'configured'"),
      "patcher apply: IDE JS patch preserves UTF-8 BOM and clears Electron CachedData/Code Cache/js");

     // Idempotent re-apply no-op.
     var reapply = PatchExecutor.Apply(PatchTargetId.CliAgy, "cli-multi-fixture", null, execOpts);
     Check(reapply.Success &&
           reapply.ResultingState == PatchState.Patched &&
           reapply.ReasonCode == PatcherCodes.AlreadyPatched &&
           reapply.AfterSha256 == applyBin.AfterSha256 &&
           reapply.JournalGeneration == applyIde.JournalGeneration,
      $"patcher idempotent: re-applying Patched target is a safe no-op (gen={reapply.JournalGeneration})");

     // Clean restore recovers exact original bytes.
     var restoreBin = PatchExecutor.Restore(PatchTargetId.CliAgy, execOpts);
     Check(restoreBin.Success &&
           restoreBin.ResultingState == PatchState.Unpatched &&
           restoreBin.AfterSha256 == binOrigSha &&
           File.ReadAllBytes(agyPath).SequenceEqual(binOrig),
      "patcher restore: restores exact original binary bytes from verified vault backup");
    }

    // 6. Locked-target refusal (TARGET_IN_USE) without killing any process.
    {
     string fx = Path.Combine(root, "t06-locked");
     string vault = Path.Combine(root, "v06");
     string lsPath = Path.Combine(fx, "Antigravity", "resources", "bin", "language_server.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(lsPath));
     byte[] orig = new byte[] { 0x4D, 0x5A, 0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02 };
     File.WriteAllBytes(lsPath, orig);

     var rule = new PatchRule(
      "ls-lock-test", PatchTargetId.Antigravity, "LockTest", "LockTest", null, null,
      PatchKind.BinaryFixedLength,
      ImmutableArray.Create(new PatchByteSite("l1", "AA BB CC DD 01 02", 4, "01 02", "03 04", false)),
      ImmutableArray<PatchTextReplacement>.Empty, false
     );
     var execOpts = new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false, Catalog = new PatchRuleCatalog(new[] { rule })
     };

     using (var held = new FileStream(lsPath, FileMode.Open, FileAccess.Read, FileShare.Read)) {
      var res = PatchExecutor.Apply(PatchTargetId.Antigravity, "ls-lock-test", null, execOpts);
      Check(!res.Success && res.ReasonCode == PatcherCodes.TargetInUse,
       "patcher lock-in-use: Apply refuses TARGET_IN_USE when target is held open");
     }
     Check(File.ReadAllBytes(lsPath).SequenceEqual(orig),
      "patcher lock-in-use: target bytes unchanged after TARGET_IN_USE refusal");

     // Also test Restore when patched target is held open.
     var applied = PatchExecutor.Apply(PatchTargetId.Antigravity, "ls-lock-test", null, execOpts);
     Check(applied.Success, "patcher lock-in-use setup: target patched before restore lock check");
     using (var held = new FileStream(lsPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) {
      var resRestore = PatchExecutor.Restore(PatchTargetId.Antigravity, execOpts);
      Check(!resRestore.Success && resRestore.ReasonCode == PatcherCodes.TargetInUse,
       "patcher lock-in-use: Restore refuses TARGET_IN_USE when target is held open");
     }
    }

    // 7. Partial-write / corrupted-temp recovery + partial binary detection.
    {
     string fx = Path.Combine(root, "t07-recovery");
     string vault = Path.Combine(root, "v07");
     string agyPath = Path.Combine(fx, "agy", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(agyPath));
     byte[] orig = new byte[] {
      0x4D, 0x5A, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
      0x99,
      0x11, 0x22, 0x33, 0x44, 0x55, 0x66
     };
     File.WriteAllBytes(agyPath, orig);
     string origSha = PatcherNativeIo.Sha256Hex(orig);

     var rule = new PatchRule(
      "agy-rec-test", PatchTargetId.CliAgy, "Recovery", "Recovery", null, null,
      PatchKind.BinaryFixedLength,
      ImmutableArray.Create(new PatchByteSite("r1", "11 22 33 44 55 66", 4, "55 66", "77 88", AllowMultiple: true)),
      ImmutableArray<PatchTextReplacement>.Empty, false
     );

     // 7a: Corrupted temp file before replace leaves real target intact.
     var corruptTempOpts = new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false,
      Catalog = new PatchRuleCatalog(new[] { rule }),
      BeforeReplaceTestHook = tmpPath => {
       // Simulate corrupted/truncated write on staged temp before File.Replace.
       return false;
      }
     };
     var failCorrupt = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-rec-test", origSha, corruptTempOpts);
     Check(!failCorrupt.Success &&
           failCorrupt.ReasonCode == PatcherCodes.PostWriteVerifyFailed &&
           File.ReadAllBytes(agyPath).SequenceEqual(orig) &&
           Directory.GetFiles(Path.GetDirectoryName(agyPath), "*.agdns.tmp").Length == 0,
      "patcher recovery: aborted/corrupted staging temp leaves original target untouched and cleans temp");

     // 7b: Interrupted transaction mid-apply ("Applying" journal + modified target) -> Scan reports RecoveryNeeded -> Restore heals.
     var crashOpts = new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false,
      Catalog = new PatchRuleCatalog(new[] { rule }),
      BeforeAtomicReplaceTestHook = (_, _) => throw new IOException("Simulated power loss before replace")
     };
     var crashRes = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-rec-test", origSha, crashOpts);
     Check(!crashRes.Success && crashRes.ResultingState == PatchState.RecoveryNeeded,
      "patcher recovery: crash mid-apply records RecoveryNeeded");

     // Also simulate partial patch on disk (only first of two sites patched).
     byte[] partialDisk = (byte[])orig.Clone();
     partialDisk[6] = 0x77; partialDisk[7] = 0x88;
     File.WriteAllBytes(agyPath, partialDisk);

     var normalOpts = new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false,
      Catalog = new PatchRuleCatalog(new[] { rule })
     };
     var recScan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false, Catalog = normalOpts.Catalog
     });
     Check(recScan.State == PatchState.RecoveryNeeded && recScan.CanRestore,
      "patcher recovery: interrupted journal state reports RecoveryNeeded with CanRestore=true");

     var healed = PatchExecutor.Restore(PatchTargetId.CliAgy, normalOpts);
     Check(healed.Success && healed.AfterSha256 == origSha && File.ReadAllBytes(agyPath).SequenceEqual(orig),
      "patcher recovery: Restore recovers exact original file after interrupted apply");

     // 7c (O3-04): crash after atomic replace but before terminal commit -> Applying journal
     // with patched bytes on disk; Restore heals to the exact vault original.
     {
      string fx7c = Path.Combine(root, "t07c-after-replace");
      string vault7c = Path.Combine(root, "v07c");
      string agy7c = Path.Combine(fx7c, "agy", "agy.exe");
      Directory.CreateDirectory(Path.GetDirectoryName(agy7c));
      File.WriteAllBytes(agy7c, orig);
      var crashAfterOpts = new PatchExecutionOptions {
       FixtureRoot = fx7c, VaultRoot = vault7c, IncludeHostPaths = false,
       Catalog = new PatchRuleCatalog(new[] { rule }),
       AfterReplaceBeforeCommitTestHook = (_, _) => throw new IOException("Simulated power loss after replace")
      };
      var crashAfterRes = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-rec-test", origSha, crashAfterOpts);
      byte[] afterCrashBytes = File.ReadAllBytes(agy7c);
      var journal7c = new PatchJournal(vault7c).ReadReadOnly();
      var entry7c = journal7c.Entries.SingleOrDefault(e => e.TargetPath == Path.GetFullPath(agy7c));
      Check(!crashAfterRes.Success && crashAfterRes.ResultingState == PatchState.RecoveryNeeded &&
            !afterCrashBytes.SequenceEqual(orig) && entry7c != null && entry7c.Phase == "Applying" &&
            entry7c.OrigHash == origSha && PatcherNativeIo.Sha256Hex(afterCrashBytes) == entry7c.PatchedHash,
       "O3-04: crash after replace leaves patched bytes with Applying journal and no terminal receipt");
      var healOpts7c = new PatchExecutionOptions {
       FixtureRoot = fx7c, VaultRoot = vault7c, IncludeHostPaths = false,
       Catalog = new PatchRuleCatalog(new[] { rule })
      };
      var healed7c = PatchExecutor.Restore(PatchTargetId.CliAgy, healOpts7c);
      Check(healed7c.Success && File.ReadAllBytes(agy7c).SequenceEqual(orig),
       "O3-04: Restore heals crash-after-replace to the exact vault original");
     }

     // 7c2 (1.2.5 T5/R-P5): partial state after crash between replace and journal commit has one explicit GUI action
     // «Восстановить частичный патч» that uses the ordinary Restore route and heals to the vault original.
     {
      string fx7e = Path.Combine(root, "t07e-partial-ui");
      string vault7e = Path.Combine(root, "v07e");
      string p7e = Path.Combine(root, "p07e");
      string agy7e = Path.Combine(fx7e, "agy", "agy.exe");
      Directory.CreateDirectory(Path.GetDirectoryName(agy7e));
      File.WriteAllBytes(agy7e, orig);
      var cat7e = new PatchRuleCatalog(new[] { rule });
      var crash7e = new PatchExecutionOptions {
       FixtureRoot = fx7e, VaultRoot = vault7e, PendingRoot = p7e, IncludeHostPaths = false, Catalog = cat7e,
       AfterReplaceBeforeCommitTestHook = (_, _) => throw new IOException("Simulated crash after replace")
      };
      var res7e = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-rec-test", origSha, crash7e);
      var scan7e = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx7e, VaultRoot = vault7e, PendingRoot = p7e, IncludeHostPaths = false, Catalog = cat7e });
      Check(!res7e.Success && scan7e.State == PatchState.RecoveryNeeded && scan7e.ReasonCode == PatcherCodes.PartialPatchDetected && scan7e.CanRestore,
       "1.2.5 T5: crash between replace and CAS leaves a restorable PartialPatchDetected state");
      bool prevLang7e = L.En;
      try {
       L.En = false;
       using var form7e = new MainForm(true);
       form7e.Show(); System.Windows.Forms.Application.DoEvents();
       form7e.SelectTab(2); System.Windows.Forms.Application.DoEvents();
       form7e.PatchTestScanOptions = new PatchScanOptions { FixtureRoot = fx7e, VaultRoot = vault7e, PendingRoot = p7e, IncludeHostPaths = false, AllowScanCache = false, Catalog = cat7e };
       form7e.PatchTestExecOptions = new PatchExecutionOptions { FixtureRoot = fx7e, VaultRoot = vault7e, PendingRoot = p7e, IncludeHostPaths = false, AllowElevation = false, Catalog = cat7e };
       form7e.PatchTestConfirmHandler = (_, __) => true;
       form7e.PatchTestRunningProcsHandler = _ => new List<PatcherNativeIo.RunningAntigravityProcess>();
       form7e.SelectPatchTargetForTest(PatchTargetId.CliAgy);
       form7e.RunPatchScanTargetForTestAsync(PatchTargetId.CliAgy, allowScanCache: false).GetAwaiter().GetResult();
       System.Windows.Forms.Application.DoEvents();
       Check(form7e.PatchRestoreTextForTest == L.T("Восстановить частичный патч") && form7e.PatchRestoreEnabledForTest,
        "1.2.5 T5: GUI exposes the single «Восстановить частичный патч» action for PartialPatchDetected");
       form7e.RunPatchRestoreForTestAsync().GetAwaiter().GetResult();
       System.Windows.Forms.Application.DoEvents();
       Check(File.ReadAllBytes(agy7e).SequenceEqual(orig) && form7e.PatchStatusForTest(PatchTargetId.CliAgy)?.State == PatchState.Unpatched,
        "1.2.5 T5: the partial-patch GUI action restores byte-exact vault original through the ordinary Restore route");
      } finally { L.En = prevLang7e; }
     }

     // 7d (O3-05): locked target surfaces on dry-run; rename/replace after the plan makes it unapplyable.
     {
      string fx7d = Path.Combine(root, "t07d-locked-replace");
      string vault7d = Path.Combine(root, "v07d");
      string agy7d = Path.Combine(fx7d, "agy", "agy.exe");
      Directory.CreateDirectory(Path.GetDirectoryName(agy7d));
      File.WriteAllBytes(agy7d, orig);
      var opts7d = new PatchExecutionOptions {
       FixtureRoot = fx7d, VaultRoot = vault7d, IncludeHostPaths = false,
       Catalog = new PatchRuleCatalog(new[] { rule })
      };
      var plan7d = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, "agy-rec-test", opts7d);
      Check(plan7d.Success && !plan7d.TargetInUse, "O3-05 setup: unlocked dry-run plan is ready");
      using(var held7d = new FileStream(agy7d, FileMode.Open, FileAccess.Read, FileShare.Read)) {
       var lockedPlan7d = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, "agy-rec-test", opts7d);
       Check(lockedPlan7d.TargetInUse, "O3-05: locked target is surfaced on dry-run instead of a clean ready plan");
      }
      byte[] replaced7d = (byte[])orig.Clone(); replaced7d[8] = 0x77;
      string tmp7d = agy7d + ".new";
      File.WriteAllBytes(tmp7d, replaced7d);
      File.Replace(tmp7d, agy7d, null);
      var stalePlanApply = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-rec-test", plan7d.OriginalSha256, opts7d);
      Check(!stalePlanApply.Success && stalePlanApply.ReasonCode == PatcherCodes.TargetChangedSinceScan && File.ReadAllBytes(agy7d).SequenceEqual(replaced7d),
       "O3-05: rename/replace after dry-run makes the old plan unapplyable and leaves replacement bytes untouched");
     }

     // Clear journal state by deleting vault and verify standalone partial binary detection (1 patched + 1 unpatched site).
     Directory.Delete(vault, true);
     File.WriteAllBytes(agyPath, partialDisk);
     var partialScan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false, Catalog = normalOpts.Catalog
     });
     Check(partialScan.State == PatchState.StaleAfterUpdate && partialScan.ReasonCode == PatcherCodes.PartialPatchDetected,
      "patcher partial-patch: mixed patched+unpatched sites are detected as StaleAfterUpdate, never Patched");
    }

    // 9. Stale-after-update restore refusal (STALE_AFTER_UPDATE).
    {
     string fx = Path.Combine(root, "t09-stale");
     string vault = Path.Combine(root, "v09");
     string agyPath = Path.Combine(fx, "agy", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(agyPath));
     byte[] v1 = new byte[] { 0x4D, 0x5A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };
     File.WriteAllBytes(agyPath, v1);

     var rule = new PatchRule(
      "agy-stale", PatchTargetId.CliAgy, "Stale", "Stale", null, null,
      PatchKind.BinaryFixedLength,
      ImmutableArray.Create(new PatchByteSite("s1", "01 02 03 04 05 06", 4, "05 06", "09 0A", false)),
      ImmutableArray<PatchTextReplacement>.Empty, false
     );
     var execOpts = new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false, Catalog = new PatchRuleCatalog(new[] { rule })
     };
     Check(PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-stale", null, execOpts).Success,
      "patcher stale-after-update setup: v1 patched");

     // Simulate app auto-update replacing target binary with a newer build.
     byte[] v2 = new byte[] { 0x4D, 0x5A, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5 };
     File.WriteAllBytes(agyPath, v2);

     var scan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false, Catalog = execOpts.Catalog
     });
     Check(scan.State == PatchState.StaleAfterUpdate && scan.ReasonCode == PatcherCodes.StaleAfterUpdate,
      "patcher stale-after-update: Scan detects externally updated build");

     string origShaOr(PatchTargetStatus s) => s.StaleVaultBackupSha256 ?? "";
     var restoreRefused = PatchExecutor.Restore(PatchTargetId.CliAgy, execOpts);
     Check(!restoreRefused.Success &&
           restoreRefused.ReasonCode == PatcherCodes.StaleAfterUpdate &&
           File.ReadAllBytes(agyPath).SequenceEqual(v2),
      "patcher stale-after-update: Restore refuses STALE_AFTER_UPDATE and preserves updated build");
     Check(restoreRefused.Message.Contains("AGDNS") && restoreRefused.Message.Contains(vault) && restoreRefused.Message.Contains(origShaOr(scan)) &&
           restoreRefused.Message.Contains(L.T("Пересканировать сборку")) &&
           restoreRefused.Message.Contains(L.T("Старый файл не подставляется в новую сборку. Скопируйте оригинал вручную из vault при необходимости или нажмите «Пересканировать сборку» для нового плана.")),
      "1.2.5 T5/R-P4: STALE_AFTER_UPDATE explains the valid old vault original, its path and the rescan action");
    }

    // 10. Vault CAS mismatch refusal (backup tampering + concurrent journal generation mismatch).
    {
     string fx = Path.Combine(root, "t10-cas");
     string vault = Path.Combine(root, "v10");
     string agyPath = Path.Combine(fx, "agy", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(agyPath));
     byte[] orig = new byte[] { 0x4D, 0x5A, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60 };
     File.WriteAllBytes(agyPath, orig);
     string origSha = PatcherNativeIo.Sha256Hex(orig);

     var rule = new PatchRule(
      "agy-cas", PatchTargetId.CliAgy, "CAS", "CAS", null, null,
      PatchKind.BinaryFixedLength,
      ImmutableArray.Create(new PatchByteSite("c1", "10 20 30 40 50 60", 4, "50 60", "70 80", false)),
      ImmutableArray<PatchTextReplacement>.Empty, false
     );
     var execOpts = new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false, Catalog = new PatchRuleCatalog(new[] { rule })
     };
     var applied = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cas", origSha, execOpts);
     Check(applied.Success, "patcher CAS setup: applied");

     // 10a. Concurrent journal CAS mismatch check.
     var journal = new PatchJournal(vault);
     var staleSnap = journal.ReadSnapshotReadOnly();
     journal.CommitCas(staleSnap, doc => { doc.WriterVersion = "1.2.0-other"; });
     bool casRefused = false;
     try {
      journal.CommitCas(staleSnap, doc => { doc.WriterVersion = "1.2.0-stale"; });
     } catch (PatcherException ex) when (ex.Code == PatcherCodes.VaultCasMismatch) {
      casRefused = true;
     }
     Check(casRefused, "patcher CAS: stale journal generation/hash commit fails with VAULT_CAS_MISMATCH");

     // 10b. Corrupted vault backup refused on Restore.
     byte[] patchedOnDisk = File.ReadAllBytes(agyPath);
     string backupFile = journal.BackupPathFor(origSha);
     byte[] tampered = File.ReadAllBytes(backupFile);
     tampered[0] ^= 0xFF;
     File.WriteAllBytes(backupFile, tampered);

     var restoreTampered = PatchExecutor.Restore(PatchTargetId.CliAgy, execOpts);
     Check(!restoreTampered.Success &&
           restoreTampered.ReasonCode == PatcherCodes.VaultCasMismatch &&
           File.ReadAllBytes(agyPath).SequenceEqual(patchedOnDisk),
      "patcher CAS: tampered vault backup is refused with VAULT_CAS_MISMATCH without modifying target");
    }

    // 11. patcher.lock contention + separate UAC latch + PatcherCli integration.
    {
     string fx = Path.Combine(root, "t11-lock-cli");
     string vault = Path.Combine(root, "v11");
     string pendingRoot = Path.Combine(root, "p11");
     string idePath = Path.Combine(fx, "Antigravity IDE", "resources", "app", "out", "main.js");
     Directory.CreateDirectory(Path.GetDirectoryName(idePath));
     File.WriteAllText(idePath, "const badge = 'init';");

     var rules = new PatchRuleCatalog(new[] {
      new PatchRule("ide-cli-rule", PatchTargetId.AntigravityIde, "CLI Rule", "CLI Rule", null, null,
       PatchKind.TextReplace, ImmutableArray<PatchByteSite>.Empty,
       ImmutableArray.Create(new PatchTextReplacement("k1", "'init'", "'ready'", false)), false)
     });
     var execOpts = new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, PendingRoot = pendingRoot, IncludeHostPaths = false,
      Catalog = rules, LockTimeout = TimeSpan.FromMilliseconds(50)
     };

     // 11a. Hold patcher.lock and confirm contention refusal.
     var journal = new PatchJournal(vault);
     using (journal.AcquireLock()) {
      var contended = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "ide-cli-rule", null, execOpts);
      Check(!contended.Success && contended.ReasonCode == PatcherCodes.PatcherLockContention,
       "patcher lock: concurrent Apply refuses PATCHER_LOCK_CONTENTION while patcher.lock is held");
     }

     // 11b. Separate UAC latch lifecycle (independent from DNS PendingElevation).
     string opId = Guid.NewGuid().ToString("N");
     var now = DateTimeOffset.UtcNow;
     PatcherPendingLatch.Mark(opId, "patcher-apply", now.AddSeconds(30), pendingRoot);
     Check(PatcherPendingLatch.Inspect(pendingRoot, journal.ReceiptsDirectory, now) == PatcherPendingLatch.LatchState.Busy,
      "patcher latch: active marker without receipt within grace window reports Busy");
     Check(PatcherPendingLatch.Inspect(pendingRoot, journal.ReceiptsDirectory, now.AddMinutes(5)) == PatcherPendingLatch.LatchState.Unresolved,
      "patcher latch: expired marker without receipt reports Unresolved");
     using (var session = PatcherPendingLatch.ReceiptSession.Begin(opId, "patcher-apply", journal, pendingRoot)) {
      Check(PatcherPendingLatch.Inspect(pendingRoot, journal.ReceiptsDirectory, now) == PatcherPendingLatch.LatchState.Busy,
       "patcher latch: held Started receipt keeps state Busy");
      Check(PatcherPendingLatch.InspectWithReceipt(pendingRoot,journal.ReceiptsDirectory,session)==PatcherPendingLatch.LatchState.None,
       "patcher latch: admitted apply skips only the Started receipt it holds");
      string other=Guid.NewGuid().ToString("N");
      PatcherPendingLatch.Mark(other,"patcher-apply",now.AddSeconds(30),pendingRoot);
      Check(PatcherPendingLatch.InspectWithReceipt(pendingRoot,journal.ReceiptsDirectory,session)==PatcherPendingLatch.LatchState.Busy,
       "patcher latch: admitted apply still refuses a different operation");
      PatcherPendingLatch.Clear(other,pendingRoot);
      execOpts.AdmittedReceipt=session;
      execOpts.ExpectedCopyPlan=new Dictionary<string,(string Sha256,string Version,string RuleId)>(StringComparer.OrdinalIgnoreCase){
       [Path.GetFullPath(idePath)]=(PatcherNativeIo.ComputeSha256Safe(idePath),null,"ide-cli-rule")
      };
      var admittedApply=PatchExecutor.Apply(PatchTargetId.AntigravityIde,"ide-cli-rule",null,execOpts);
      Check(admittedApply.Success&&File.ReadAllText(idePath).Contains("'ready'"),"patcher apply progresses through its own held receipt");
      session.Finish(0,admittedApply);
      execOpts.AdmittedReceipt=null;
      execOpts.ExpectedCopyPlan=null;
     }
     Check(PatcherPendingLatch.Inspect(pendingRoot, journal.ReceiptsDirectory, now) == PatcherPendingLatch.LatchState.None,
      "patcher latch: terminal receipt retires marker cleanly");
     Check(PatchExecutor.Restore(PatchTargetId.AntigravityIde,execOpts).Success,"patcher held-receipt fixture restores original bytes");

     // 11c. PatcherCli end-to-end (--patcher-scan, --patcher-dry-run, --patcher-apply, --patcher-restore).
     string rulesJsonPath = Path.Combine(root, "rules11.json");
     File.WriteAllText(rulesJsonPath, JsonSerializer.Serialize(new { Schema = 1, Rules = rules.Rules }, PatcherJson.Options));

     var origOut = Console.Out;
     try {
      using var sw = new StringWriter();
      Console.SetOut(sw);

      Check(PatcherCli.TryHandle(new[] { "--patcher-scan", "--patcher-test-root", fx, "--patcher-vault", vault, "--patcher-rules", rulesJsonPath }, out int scanExit) && scanExit == 0,
       "patcher CLI: --patcher-scan succeeds with exit 0");
      Check(PatcherCli.TryHandle(new[] { "--patcher-dry-run", "ide", "--patcher-test-root", fx, "--patcher-vault", vault, "--patcher-rules", rulesJsonPath }, out int dryExit) && dryExit == 0,
       "patcher CLI: --patcher-dry-run succeeds with exit 0");
      Check(PatcherCli.TryHandle(new[] { "--patcher-apply", "ide", "--rule", "ide-cli-rule", "--patcher-test-root", fx, "--patcher-vault", vault, "--patcher-rules", rulesJsonPath }, out int applyExit) && applyExit == 0 &&
            File.ReadAllText(idePath).Contains("'ready'"),
       "patcher CLI: --patcher-apply applies verified rule");
      Check(PatcherCli.TryHandle(new[] { "--patcher-restore", "ide", "--patcher-test-root", fx, "--patcher-vault", vault }, out int restExit) && restExit == 0 &&
            File.ReadAllText(idePath).Contains("'init'"),
       "patcher CLI: --patcher-restore restores original file");
      Check(PatcherCli.TryHandle(new[] { "--patcher-apply", "ide", "--patcher-test-root", fx }, out int missingRuleExit) && missingRuleExit != 0,
       "patcher CLI: --patcher-apply without --rule is rejected");
     } finally {
      Console.SetOut(origOut);
     }
    }

    // 12. BuiltIn clean-room rules: Antigravity (x64 PE + ASAR), Antigravity IDE (regex JS + Electron cache), CliAgy (.gemini/bin + agy.version.json + PE arch gating).
    {
     Check(PatchRuleCatalog.BuiltIn.Rules.Length == 11 &&
           PatchRuleCatalog.BuiltIn.Find("antigravity-ls-region-x64") != null &&
           PatchRuleCatalog.BuiltIn.Find("antigravity-ls-region-240-x64") != null &&
           PatchRuleCatalog.BuiltIn.Find("antigravity-ls-region-241-x64") != null &&
           PatchRuleCatalog.BuiltIn.Find("antigravity-ls-field-rename") != null &&
           PatchRuleCatalog.BuiltIn.Find("antigravity-ide-region-js") != null &&
           PatchRuleCatalog.BuiltIn.Find("antigravity-ide-ineligible-js") != null &&
           PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64") != null &&
           PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-1525-x64") != null &&
           PatchRuleCatalog.BuiltIn.Find("agy-cli-region-1530-x64") != null &&
           PatchRuleCatalog.BuiltIn.Find("agy-cli-field-rename") != null &&
           PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-1530-x64") != null,
      "patcher built-in: all 11 clean-room verified rules are registered and validated");

     byte[] BuildSyntheticPe(ushort machine, byte[] payloadBytes) {
      // Minimal valid PE header: MZ at 0x00, e_lfanew = 0x80 at 0x3C, PE\0\0 + Machine at 0x80.
      byte[] pe = new byte[0x100 + payloadBytes.Length];
      pe[0] = 0x4D; pe[1] = 0x5A;
      BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
      pe[0x80] = 0x50; pe[0x81] = 0x45; pe[0x82] = 0x00; pe[0x83] = 0x00;
      BitConverter.GetBytes(machine).CopyTo(pe, 0x84);
      Buffer.BlockCopy(payloadBytes, 0, pe, 0x100, payloadBytes.Length);
      return pe;
     }

     var ls240 = PatchRuleCatalog.BuiltIn.Find("antigravity-ls-region-240-x64");
     var anchor240 = Convert.FromHexString("807808007447488B94249000000048895060488B94249800000048895068");
     var pe240 = BuildSyntheticPe(0x8664, anchor240);
     var plan240 = PatchRuleEvaluator.Evaluate(ls240, pe240, "2.40.0");
     Check(plan240.Compatible && plan240.Edits.Length == 1 &&
           PatchRuleEvaluator.Evaluate(ls240, plan240.PredictedBytes, "2.40.0").IsAlreadyPatched,
      "patcher 2.40.0: unique x64 site and patched recognition");
     Check(!PatchRuleEvaluator.Evaluate(ls240, pe240, "2.39.0").Compatible &&
           PatchRuleEvaluator.Evaluate(ls240, pe240, "2.40.1").Compatible &&
           !PatchRuleEvaluator.Evaluate(ls240, pe240, null).Compatible &&
           !PatchRuleEvaluator.Evaluate(ls240, BuildSyntheticPe(0xAA64, anchor240), "2.40.0").Compatible &&
           !PatchRuleEvaluator.Evaluate(ls240, BuildSyntheticPe(0x8664, anchor240.Concat(anchor240).ToArray()), "2.40.0").Compatible,
      "patcher 2.40.0+: accepts 2.40.1+, rejects <2.40.0, unknown version, ARM64 and duplicates");
     pe240[pe240.Length - 1] ^= 1;
     Check(!PatchRuleEvaluator.Evaluate(ls240, pe240, "2.40.0").Compatible,
      "patcher 2.40.0: require complete second field store");

     string fx = Path.Combine(root, "t12-builtin");
     string vault = Path.Combine(root, "v12");
     string lsPath = Path.Combine(fx, "Antigravity", "resources", "bin", "language_server.exe");
     string asarPath = Path.Combine(fx, "Antigravity", "resources", "app.asar");
     string idePath = Path.Combine(fx, "Antigravity IDE", "resources", "app", "out", "main.js");
     string idePkgPath = Path.Combine(fx, "Antigravity IDE", "resources", "app", "package.json");
     string agyPath = Path.Combine(fx, ".gemini", "bin", "agy.exe");
     string agyVerPath = Path.Combine(fx, ".gemini", "bin", "agy.version.json");
     string cacheRoot = Path.Combine(root, "t12-cache");
     Directory.CreateDirectory(Path.GetDirectoryName(lsPath));
     Directory.CreateDirectory(Path.GetDirectoryName(idePath));
     Directory.CreateDirectory(Path.GetDirectoryName(agyPath));
     Directory.CreateDirectory(Path.Combine(cacheRoot, "CachedData"));

     byte[] lsAnchor = new byte[] { 0x80, 0x78, 0x08, 0x00, 0x74, 0x3B, 0x48, 0x8B, 0x54, 0x24, 0x70, 0x48, 0x89, 0x50, 0x60 };
     byte[] lsOrig = BuildSyntheticPe(0x8664, lsAnchor);
     File.WriteAllBytes(lsPath, lsOrig);
     File.WriteAllBytes(asarPath, BuildSyntheticAsar(new Dictionary<string, byte[]> {
      ["package.json"] = Encoding.UTF8.GetBytes("{\"name\":\"antigravity\",\"version\":\"2.35.2\"}")
     }));

     string ideOrigText = "// synthetic IDE\nfunction check() { return resetIsTierGCPTos(),this.authService.isGoogleInternal; }\n";
     File.WriteAllText(idePath, ideOrigText, new UTF8Encoding(false));
     File.WriteAllText(idePkgPath, "{\"name\":\"antigravity-ide\",\"version\":\"2.35.2\"}");

     byte[] agyAnchor = new byte[] {
      0x48, 0x85, 0xC0, 0x0F, 0x84, 0x11, 0x22, 0x33, 0x44, 0x80, 0x78, 0x08, 0x00, 0x0F, 0x85, 0x55, 0x66, 0x77, 0x88,
      0x90, 0x90,
      0x48, 0x85, 0xC9, 0x0F, 0x84, 0x12, 0x23, 0x34, 0x45, 0x80, 0x79, 0x08, 0x00, 0x0F, 0x85, 0x56, 0x67, 0x78, 0x89,
      0x90, 0x90,
      0x80, 0x78, 0x08, 0x00, 0x74, 0x3E, 0x48, 0x8B, 0x54, 0x24, 0x78, 0x48, 0x89, 0x50, 0x60,
      0x90, 0x90,
      0x48, 0x89, 0x50, 0x10, 0x48, 0x8D, 0x15, 0x16, 0xB7, 0x24, 0x0A, 0x48, 0x89, 0x50, 0x48, 0x48, 0x89, 0x70, 0x50, 0x31, 0xDB, 0x31, 0xC9, 0xC9, 0xC3
     };
     byte[] agyOrig = BuildSyntheticPe(0x8664, agyAnchor);
     File.WriteAllBytes(agyPath, agyOrig);
     File.WriteAllText(agyVerPath, "{\"version\":\"1.5.16\"}");

     var scanOpts = new PatchScanOptions { FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false };
     var execOpts = new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false,
      CacheRootsOverride = new[] { cacheRoot }
     };

     var scans = PatchScanner.Scan(scanOpts);
     var lsScan = scans.Single(s => s.TargetId == PatchTargetId.Antigravity);
     var ideScan = scans.Single(s => s.TargetId == PatchTargetId.AntigravityIde);
     var agyScan = scans.Single(s => s.TargetId == PatchTargetId.CliAgy);

     Check(lsScan.State == PatchState.Unpatched && lsScan.Version == "2.35.2" && lsScan.VersionSource == "AsarHeader" && lsScan.CanApply,
      "patcher built-in Antigravity: x64 language_server + ASAR 2.35.2 detected as Unpatched (Patch available)");
     Check(ideScan.State == PatchState.Unpatched && ideScan.Version == "2.35.2" && ideScan.VersionSource == "PackageJson" && ideScan.CanApply,
      "patcher built-in AntigravityIde: regex JS anchor + package.json 2.35.2 detected as Unpatched");
     Check(agyScan.State == PatchState.Unpatched && agyScan.Version == "1.5.16" && agyScan.VersionSource == "AgyVersionJson" && agyScan.CanApply,
      "patcher built-in CliAgy: .gemini/bin/agy.exe + agy.version.json 1.5.16 detected as Unpatched");

     // Apply + verify + restore for all 3 targets under BuiltIn catalog.
     var lsDry = PatchExecutor.PreviewDryRun(PatchTargetId.Antigravity, "antigravity-ls-region-x64", execOpts);
     Check(lsDry.Success && lsDry.Hunks.Length == 1 && lsDry.PredictedSize == lsDry.OriginalSize,
      "patcher built-in Antigravity dry-run: 1 hunk, exact length invariant");
     var lsApply = PatchExecutor.Apply(PatchTargetId.Antigravity, "antigravity-ls-region-x64", lsScan.CurrentSha256, execOpts);
     Check(lsApply.Success && lsApply.ResultingState == PatchState.Patched &&
           PatchScanner.ScanTarget(PatchTargetId.Antigravity, scanOpts).State == PatchState.Patched,
      "patcher built-in Antigravity apply: Patched and re-scan verified");
     var lsRestore = PatchExecutor.Restore(PatchTargetId.Antigravity, execOpts);
     Check(lsRestore.Success && File.ReadAllBytes(lsPath).SequenceEqual(lsOrig),
      "patcher built-in Antigravity restore: exact original bytes restored");

     var ideApply = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "antigravity-ide-region-js", ideScan.CurrentSha256, execOpts);
     Check(ideApply.Success && ideApply.CacheCleared &&
           File.ReadAllText(idePath).Contains("resetIsTierGCPTos(),true") &&
           !File.ReadAllText(idePath).Contains("isGoogleInternal"),
      "patcher built-in AntigravityIde apply: regex replaces isGoogleInternal and clears Electron cache");
     var ideRestore = PatchExecutor.Restore(PatchTargetId.AntigravityIde, execOpts);
     Check(ideRestore.Success && File.ReadAllText(idePath) == ideOrigText,
      "patcher built-in AntigravityIde restore: exact original JS restored");

     var agyApply = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", agyScan.CurrentSha256, execOpts);
     Check(agyApply.Success && PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOpts).State == PatchState.Patched,
      "patcher built-in CliAgy apply: Patched and re-scan verified");
     var agyRestore = PatchExecutor.Restore(PatchTargetId.CliAgy, execOpts);
     Check(agyRestore.Success && File.ReadAllBytes(agyPath).SequenceEqual(agyOrig),
      "patcher built-in CliAgy restore: exact original bytes restored");

     // Fail-closed checks: ARM64 PE fails closed, old version fails closed.
     File.WriteAllBytes(agyPath, BuildSyntheticPe(0xAA64, agyAnchor));
     var arm64Scan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOpts);
     Check(arm64Scan.State == PatchState.IncompatibleVersion && !arm64Scan.CanApply,
      "patcher built-in fail-closed: ARM64 PE does not falsely match x64 rule");

     File.WriteAllText(idePkgPath, "{\"name\":\"antigravity-ide\",\"version\":\"2.1.0\"}");
     var oldIdeScan = PatchScanner.ScanTarget(PatchTargetId.AntigravityIde, scanOpts);
     Check(oldIdeScan.State == PatchState.IncompatibleVersion && oldIdeScan.ReasonCode == PatcherCodes.VersionMismatch && !oldIdeScan.CanApply,
      "patcher built-in fail-closed: older Antigravity IDE version (2.1.0 < 2.5.5) reports VersionMismatch");
    }

    // 13. TabPatch Round 2 UI layout: middle-elided path preserves filename, smart action card height, zero overflow across 96-192 DPI.
    {
     using var font = Theme.F(7.8f);
     string longPath = @"C:\Users\user\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe";
     string compact = MainForm.CompactPatchPathForTest(longPath, font, 316);
     Check(compact.EndsWith(@"\language_server.exe", StringComparison.OrdinalIgnoreCase) &&
           compact.Contains("…") &&
           System.Windows.Forms.TextRenderer.MeasureText(compact, font, System.Drawing.Size.Empty, System.Windows.Forms.TextFormatFlags.SingleLine | System.Windows.Forms.TextFormatFlags.NoPrefix | System.Windows.Forms.TextFormatFlags.NoPadding).Width <= 316,
      "patcher UI: middle-elided path preserves filename and fits card width (" + compact + ")");

     using var form = new MainForm(true);
     form.Show();
     System.Windows.Forms.Application.DoEvents();
     form.SelectTab(2);
     System.Windows.Forms.Application.DoEvents();
     foreach (int dpi in new[] { 96, 144, 192 }) {
      UiSurfaceCheck.ChangeDpi(form, dpi);
      System.Windows.Forms.Application.DoEvents();
      var probs = form.ScaleProblems();
      Check(!probs.Any(p => p.Contains("TabPatch")), "patcher UI: TabPatch scale checks pass at " + dpi + " DPI");
     }
     form.Close();
    }

    // 14. External modification without vault backup + Version==null fail-closed + duplicate agy.exe + Authenticode state.
    {
     string fx = Path.Combine(root, "t14-external-ver");
     string vault = Path.Combine(root, "v14");
     string lsPath = Path.Combine(fx, "Antigravity", "resources", "bin", "language_server.exe");
     string asarPath = Path.Combine(fx, "Antigravity", "resources", "app.asar");
     string agyUnversioned = Path.Combine(fx, "agy", "agy.exe");
     string agyVersioned = Path.Combine(fx, ".gemini", "bin", "agy.exe");
     string agyVerJson = Path.Combine(fx, ".gemini", "bin", "agy.version.json");
     Directory.CreateDirectory(Path.GetDirectoryName(lsPath));
     Directory.CreateDirectory(Path.GetDirectoryName(agyUnversioned));
     Directory.CreateDirectory(Path.GetDirectoryName(agyVersioned));

     byte[] BuildPe(byte[] payload) {
      byte[] pe = new byte[0x100 + payload.Length];
      pe[0] = 0x4D; pe[1] = 0x5A;
      BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
      pe[0x80] = 0x50; pe[0x81] = 0x45;
      BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, 0x84);
      Buffer.BlockCopy(payload, 0, pe, 0x100, payload.Length);
      return pe;
     }

     // Externally patched Antigravity binary (already has C6 40 08 01 90 90) with NO AGDNS vault entry/backup.
     byte[] extPatchedLs = BuildPe(new byte[] { 0xC6, 0x40, 0x08, 0x01, 0x90, 0x90, 0x48, 0x8B, 0x54, 0x24, 0x70, 0x48, 0x89, 0x50, 0x60 });
     File.WriteAllBytes(lsPath, extPatchedLs);
     File.WriteAllBytes(asarPath, BuildSyntheticAsar(new Dictionary<string, byte[]> {
      ["package.json"] = Encoding.UTF8.GetBytes("{\"name\":\"antigravity\",\"version\":\"2.35.2\"}")
     }));

     // Duplicate agy.exe: unversioned copy + versioned copy; and Version==null fail-closed check.
     byte[] agyAnchor = BuildAgy4SitePayload();
     File.WriteAllBytes(agyUnversioned, BuildPe(agyAnchor));
     File.WriteAllBytes(agyVersioned, BuildPe(agyAnchor));
     File.WriteAllText(agyVerJson, "{\"version\":\"1.5.16\"}");

     var scanOpts14 = new PatchScanOptions { FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false };
     var extScan = PatchScanner.ScanTarget(PatchTargetId.Antigravity, scanOpts14);
     Check(extScan.State == PatchState.ExternalPatch &&
           extScan.ReasonCode == PatcherCodes.ExternalPatchDetected &&
           !extScan.HasVaultBackup &&
           !extScan.CanApply &&
           !extScan.CanRestore &&
           extScan.SignatureState == PatchSignatureState.NotSigned,
      "patcher external-patch: externally modified binary without vault backup is ExternalPatch (not Patched) and unsigned");

     var extApply = PatchExecutor.Apply(PatchTargetId.Antigravity, "antigravity-ls-region-x64", null,
      new PatchExecutionOptions { FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false });
     Check(!extApply.Success &&
           extApply.ResultingState == PatchState.ExternalPatch &&
           extApply.ReasonCode == PatcherCodes.ExternalPatchDetected &&
           !File.Exists(Path.Combine(vault, "patcher-journal.json")) &&
           (!Directory.Exists(Path.Combine(vault, "backups")) || Directory.GetFiles(Path.Combine(vault, "backups")).Length == 0) &&
           PatchScanner.ScanTarget(PatchTargetId.Antigravity, scanOpts14).State == PatchState.ExternalPatch,
      "patcher external-patch: Apply refuses to masquerade external patch as AGDNS Patched");

     var dupAgyScan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOpts14);
     Check(dupAgyScan.State == PatchState.Unpatched &&
           dupAgyScan.Version == "1.5.16" &&
           string.Equals(dupAgyScan.TargetPath, Path.GetFullPath(agyVersioned), StringComparison.OrdinalIgnoreCase) &&
           !dupAgyScan.AdditionalPaths.IsDefaultOrEmpty &&
           dupAgyScan.AdditionalPaths.Length == 1,
      "patcher duplicate agy: prefers versioned .gemini/bin/agy.exe and exposes AdditionalPaths");

     // Remove versioned agy.exe so only Version==null copy remains -> BuiltIn rule must fail closed!
     File.Delete(agyVersioned);
     var nullVerScan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOpts14);
     Check(nullVerScan.State == PatchState.IncompatibleVersion &&
           !nullVerScan.CanApply &&
           !nullVerScan.CanDryRun &&
           !PatchRuleCatalog.IsVersionCompatible(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), null, out _),
      "patcher version-null: BuiltIn rules fail closed when app version cannot be determined");

     string scanJson = System.Text.Json.JsonSerializer.Serialize(PatchScanner.Scan(scanOpts14), PatcherJson.Options);
     Check(!string.IsNullOrEmpty(scanJson) && System.Text.RegularExpressions.Regex.IsMatch(scanJson, "\"AdditionalPaths\"\\s*:\\s*\\[\\]"),
      "patcher json: PatchTargetStatus with NotInstalled serializes AdditionalPaths without default ImmutableArray crash");
    }

    // 15. Manual path selection (ResolveUserTargetPath) + TargetPathOverride across Scan/Apply/Restore/CLI.
    {
     string fx = Path.Combine(root, "t15-custom-path");
     string vault = Path.Combine(root, "v15");
     string primaryAgy = Path.Combine(fx, ".gemini", "bin", "agy.exe");
     string customDir = Path.Combine(fx, "custom-agy-dir");
     string customAgy = Path.Combine(customDir, "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(primaryAgy));
     Directory.CreateDirectory(customDir);

     byte[] BuildPe15(byte[] payload) {
      byte[] pe = new byte[0x100 + payload.Length];
      pe[0] = 0x4D; pe[1] = 0x5A;
      BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
      pe[0x80] = 0x50; pe[0x81] = 0x45;
      BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, 0x84);
      Buffer.BlockCopy(payload, 0, pe, 0x100, payload.Length);
      return pe;
     }

     byte[] agyOrig = BuildPe15(BuildAgy4SitePayload());
     File.WriteAllBytes(primaryAgy, agyOrig);
     File.WriteAllText(Path.Combine(fx, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.16\"}");
     File.WriteAllBytes(customAgy, agyOrig);
     File.WriteAllText(Path.Combine(customDir, "agy.version.json"), "{\"version\":\"1.5.16\"}");

     Check(PatchScanner.ResolveUserTargetPath(PatchTargetId.CliAgy, customAgy, out string resFile, out _) &&
           string.Equals(resFile, Path.GetFullPath(customAgy), StringComparison.OrdinalIgnoreCase),
      "patcher custom-path: ResolveUserTargetPath accepts direct target file");
     Check(PatchScanner.ResolveUserTargetPath(PatchTargetId.CliAgy, customDir, out string resDir, out _) &&
           string.Equals(resDir, Path.GetFullPath(customAgy), StringComparison.OrdinalIgnoreCase),
      "patcher custom-path: ResolveUserTargetPath locates binary inside chosen directory");
     string wrongFile = Path.Combine(customDir, "other.exe");
     File.WriteAllBytes(wrongFile, agyOrig);
     Check(!PatchScanner.ResolveUserTargetPath(PatchTargetId.CliAgy, wrongFile, out _, out _),
      "patcher custom-path: rejects wrong executable filename");

     var customScan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false, TargetPathOverride = customAgy
     });
     Check(customScan.State == PatchState.Unpatched &&
           customScan.IsCustomPath &&
           string.Equals(customScan.TargetPath, Path.GetFullPath(customAgy), StringComparison.OrdinalIgnoreCase) &&
           customScan.SignatureMatched,
      "patcher custom-path: TargetPathOverride scans custom copy and sets IsCustomPath=true");

     string origPrimarySha = PatcherNativeIo.Sha256Hex(File.ReadAllBytes(primaryAgy));
     var customExecOpts = new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false, TargetPathOverride = customAgy
     };
     var appliedCustom = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, customExecOpts);
     Check(appliedCustom.Success &&
           string.Equals(appliedCustom.TargetPath, Path.GetFullPath(customAgy), StringComparison.OrdinalIgnoreCase) &&
           PatcherNativeIo.Sha256Hex(File.ReadAllBytes(primaryAgy)) == origPrimarySha,
      "patcher custom-path: Apply modifies selected copy only and leaves primary untouched");

     string cliStdout;
     int cliExit;
     var cliWriter = new StringWriter();
     var prevOut = Console.Out;
     try {
      Console.SetOut(cliWriter);
      bool handled = PatcherCli.TryHandle(new[] {
       "--patcher-scan", "--patcher-test-root", fx, "--patcher-vault", vault, "--target-path", customAgy
      }, out cliExit);
      cliStdout = cliWriter.ToString();
      Check(handled && cliExit == 0 && cliStdout.Contains("IsCustomPath") && cliStdout.Contains("Patched"),
       "patcher custom-path: CLI --target-path scans overridden path");
     } finally {
      Console.SetOut(prevOut);
     }

     var restoredCustom = PatchExecutor.Restore(PatchTargetId.CliAgy, customExecOpts);
     Check(restoredCustom.Success && File.ReadAllBytes(customAgy).SequenceEqual(agyOrig),
      "patcher custom-path: Restore reverts overridden copy cleanly");
    }

    // 16. Auto-update to a newer unpatched compatible build unlocks re-applying cleanly.
    {
     string fx = Path.Combine(root, "t16-autoupdate");
     string vault = Path.Combine(root, "v16");
     string agyPath = Path.Combine(fx, ".gemini", "bin", "agy.exe");
     string verPath = Path.Combine(fx, ".gemini", "bin", "agy.version.json");
     Directory.CreateDirectory(Path.GetDirectoryName(agyPath));

     byte[] BuildPe16(byte marker) {
      byte[] pe = new byte[0x200];
      pe[0] = 0x4D; pe[1] = 0x5A;
      BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
      pe[0x80] = 0x50; pe[0x81] = 0x45;
      BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, 0x84);
      byte[] anchor = BuildAgy4SitePayload();
      Buffer.BlockCopy(anchor, 0, pe, 0x100, anchor.Length);
      pe[0x1F0] = marker;
      return pe;
     }

     File.WriteAllBytes(agyPath, BuildPe16(0x01));
     File.WriteAllText(verPath, "{\"version\":\"1.5.16\"}");
     var execOpts = new PatchExecutionOptions { FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false };
     var scanOpts = new PatchScanOptions { FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false };

     var firstApply = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, execOpts);
     Check(firstApply.Success, "patcher auto-update: initial v1.5.16 patched");
     var journal16 = new PatchJournal(vault);
     string oldOrigHash = journal16.ReadSnapshotReadOnly().Document.Entries.First(e => e.TargetId == PatchTargetId.CliAgy).OrigHash;
     string oldBackupPath = journal16.BackupPathFor(oldOrigHash);

     // App updates to v1.5.17 cleanly (unpatched binary matching compatible rule).
     File.WriteAllBytes(agyPath, BuildPe16(0x02));
     File.WriteAllText(verPath, "{\"version\":\"1.5.17\"}");

     var scanAfterUpdate = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOpts);
     Check(scanAfterUpdate.State == PatchState.Unpatched &&
           scanAfterUpdate.UpdatedSinceLastPatch &&
           scanAfterUpdate.CanApply &&
           !scanAfterUpdate.CanRestore &&
           !scanAfterUpdate.HasVaultBackup,
      "patcher auto-update: compatible new unpatched build reports Unpatched + UpdatedSinceLastPatch + CanApply=true");

     var secondApply = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, execOpts);
     string newOrigHash = journal16.ReadSnapshotReadOnly().Document.Entries.First(e => e.TargetId == PatchTargetId.CliAgy).OrigHash;
     string newBackupPath = journal16.BackupPathFor(newOrigHash);
     Check(secondApply.Success &&
           secondApply.ResultingState == PatchState.Patched &&
           File.Exists(oldBackupPath) &&
           File.Exists(newBackupPath) &&
           newOrigHash != oldOrigHash,
      "patcher auto-update: re-apply succeeds on new build and preserves prior backup");
    }

    // 17. ExternalPatch with verified/stale/already-patched .agybak sidecars + Version==null external detection.
    {
     string fx = Path.Combine(root, "t17-sidecar");
     string vault = Path.Combine(root, "v17");
     string agyPath = Path.Combine(fx, "agy", "agy.exe");
     string bakPath = agyPath + ".agybak";
     Directory.CreateDirectory(Path.GetDirectoryName(agyPath));

     byte[] BuildPe17(byte[] payload) {
      byte[] pe = new byte[0x200];
      pe[0] = 0x4D; pe[1] = 0x5A;
      BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
      pe[0x80] = 0x50; pe[0x81] = 0x45;
      BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, 0x84);
      Buffer.BlockCopy(payload, 0, pe, 0x100, payload.Length);
      return pe;
     }

     // Unpatched and externally patched PE payloads with NO agy.version.json (Version == null).
     byte[] agyOrig = BuildPe17(BuildAgy4SitePayload(patched: false));
     byte[] agyPatched = BuildPe17(BuildAgy4SitePayload(patched: true));
     File.WriteAllBytes(agyPath, agyPatched);
     File.WriteAllBytes(bakPath, agyOrig);

     var scanOpts17 = new PatchScanOptions { FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false };
     var execOpts17 = new PatchExecutionOptions { FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false };

     var scanVerified = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOpts17);
     Check(scanVerified.State == PatchState.ExternalPatch &&
           scanVerified.SignatureMatched &&
           scanVerified.Architecture == "x64" &&
           scanVerified.ExternalBackupState == PatchExternalBackupState.VerifiedOriginal &&
           scanVerified.CanRestore &&
           scanVerified.CanInspect &&
           !scanVerified.CanApply,
      "patcher sidecar: unversioned externally patched binary + valid .agybak detects ExternalPatch + VerifiedOriginal + CanRestore=true");

     var dryExt = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, execOpts17);
     Check(dryExt.Success &&
           dryExt.IsAlreadyPatched &&
           dryExt.SignatureMatched &&
           dryExt.ExternalBackupState == PatchExternalBackupState.VerifiedOriginal,
      "patcher sidecar: PreviewDryRun works on ExternalPatch and reports already-patched signature");

     // Stale/mismatched .agybak must fail closed.
     byte[] staleBak = (byte[])agyOrig.Clone();
     staleBak[0x1F0] = 0x7F;
     File.WriteAllBytes(bakPath, staleBak);
     var scanStale = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOpts17);
     var restoreStale = PatchExecutor.Restore(PatchTargetId.CliAgy, execOpts17);
     Check(scanStale.ExternalBackupState == PatchExternalBackupState.StaleOrMismatched &&
           !scanStale.CanRestore &&
           !restoreStale.Success,
      "patcher sidecar: mismatched .agybak reports StaleOrMismatched and Restore refuses");

     // Already-patched .agybak must also refuse Restore.
     File.WriteAllBytes(bakPath, agyPatched);
     var scanBakPatched = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOpts17);
     Check(scanBakPatched.ExternalBackupState == PatchExternalBackupState.AlreadyPatched && !scanBakPatched.CanRestore,
      "patcher sidecar: already-patched .agybak reports AlreadyPatched and CanRestore=false");

     // Restore valid original .agybak.
     File.WriteAllBytes(bakPath, agyOrig);
     var restoredExt = PatchExecutor.Restore(PatchTargetId.CliAgy, execOpts17);
     Check(restoredExt.Success &&
           restoredExt.BeforeSha256 == PatcherNativeIo.Sha256Hex(agyPatched) &&
           restoredExt.AfterSha256 == PatcherNativeIo.Sha256Hex(agyOrig) &&
           File.ReadAllBytes(agyPath).SequenceEqual(agyOrig),
      "patcher sidecar: Restore reverts externally patched binary from verified .agybak");

     // Verify Version==null after restore (unpatched) still fails closed as IncompatibleVersion.
     var postRestoreScan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOpts17);
     Check(postRestoreScan.State == PatchState.IncompatibleVersion &&
           postRestoreScan.SignatureMatched &&
           !postRestoreScan.CanApply,
      "patcher sidecar: unpatched unversioned binary fails closed as IncompatibleVersion with SignatureMatched=true");

     // Effective vault resolution: user-writable target uses UserVaultRoot when MachineVaultRoot is not writable by non-admin.
     string effVault = PatchJournal.ResolveEffectiveVaultRoot(null, agyPath);
     bool expectedUserVault = !Program.IsAdmin() && !PatchJournal.CanWriteVaultWithoutElevation(PatchJournal.DefaultVaultRoot);
     Check(string.Equals(effVault, expectedUserVault ? PatchJournal.UserVaultRoot : PatchJournal.DefaultVaultRoot, StringComparison.OrdinalIgnoreCase),
      "patcher vault: ResolveEffectiveVaultRoot picks UserVaultRoot for user-writable targets when ProgramData vault is read-only");
    }

    // 18. TabPatch RU & EN scale checks across 96/120/144/192 DPI with no overflow or untranslated strings.
    {
     bool savedEn = L.En;
     try {
      foreach (bool en in new[] { false, true }) {
       L.En = en;
       using var form = new MainForm(true);
       form.Show();
       System.Windows.Forms.Application.DoEvents();
       form.SelectTab(2);
       System.Windows.Forms.Application.DoEvents();
       foreach (int dpi in new[] { 96, 120, 144, 192 }) {
        UiSurfaceCheck.ChangeDpi(form, dpi);
        System.Windows.Forms.Application.DoEvents();
        var probs = form.ScaleProblems();
        Check(!probs.Any(p => p.Contains("TabPatch")) && form.PatchDetailsAlwaysExpandedForTest,
         "patcher UI: TabPatch scale checks and always-expanded technical details pass (" + (en ? "EN" : "RU") + ", " + dpi + " DPI)");
       }
       form.Close();
      }
     } finally {
      L.En = savedEn;
     }
    }
     // 19. Elevated CLI argument builder emits --patcher-elevated-* with --plan-sha256 + --owner-sid and passes PatcherCli.Validate.
     {
      string opId = Guid.NewGuid().ToString("N");
      string planSha = new string('b', 64);
      string ownerSid = PatcherApprovedPlanStore.CurrentOwnerSid();
      var notAfter = DateTimeOffset.UtcNow.AddSeconds(30);
      string applyArgs = PatchExecutor.BuildElevatedArgs("patcher-apply", PatchTargetId.CliAgy, "agy-cli-eligibility-x64", new string('a', 64), @"C:\Program Files\agy\agy.exe", opId, notAfter, @"C:\ProgramData\vault", @"C:\Users\u\pending", planSha256: planSha, ownerSid: ownerSid);
      Check(applyArgs.StartsWith("--patcher-elevated-apply ", StringComparison.Ordinal) && applyArgs.Contains("--plan-sha256 " + planSha, StringComparison.Ordinal) && applyArgs.Contains("--owner-sid " + ownerSid, StringComparison.Ordinal), "patcher elevated args: apply uses --patcher-elevated-apply with --plan-sha256 and --owner-sid");
      string restoreArgs = PatchExecutor.BuildElevatedArgs("patcher-restore", PatchTargetId.CliAgy, null, null, @"C:\Program Files\agy\agy.exe", opId, notAfter, @"C:\ProgramData\vault", @"C:\Users\u\pending", planSha256: planSha, ownerSid: ownerSid);
      Check(restoreArgs.StartsWith("--patcher-elevated-restore ", StringComparison.Ordinal) && restoreArgs.Contains("--plan-sha256 " + planSha, StringComparison.Ordinal) && restoreArgs.Contains("--owner-sid " + ownerSid, StringComparison.Ordinal), "patcher elevated args: restore uses --patcher-elevated-restore with --plan-sha256 and --owner-sid");
      PatcherCli.Validate(new[] { "--patcher-elevated-apply", "CliAgy", "--operation-id", opId, "--not-after-ms", "123456", "--rule", "agy-cli-eligibility-x64", "--plan-sha256", planSha, "--owner-sid", ownerSid });
      PatcherCli.Validate(new[] { "--patcher-elevated-restore", "CliAgy", "--operation-id", opId, "--not-after-ms", "123456", "--plan-sha256", planSha, "--owner-sid", ownerSid });
      bool rejectedMissingPlan = false;
      try { PatcherCli.Validate(new[] { "--patcher-elevated-apply", "CliAgy", "--operation-id", opId, "--not-after-ms", "123456", "--rule", "agy-cli-eligibility-x64" }); } catch (ArgumentException) { rejectedMissingPlan = true; }
      Check(rejectedMissingPlan, "patcher elevated args: PatcherCli.Validate accepts complete elevated commands and refuses missing --plan-sha256/--owner-sid");
     }
    // 20. Stale Restored v1 vault entry does not overwrite updated v2 binary when external .bak exists.
    {
     string fx = Path.Combine(root, "t20-stale-restored");
     string vault = Path.Combine(root, "v20");
     string agyPath = Path.Combine(fx, ".gemini", "bin", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(agyPath));
     byte[] BuildPe20(byte[] payload) {
      byte[] pe = new byte[0x100 + payload.Length];
      pe[0] = 0x4D; pe[1] = 0x5A;
      BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
      pe[0x80] = 0x50; pe[0x81] = 0x45;
      BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, 0x84);
      Buffer.BlockCopy(payload, 0, pe, 0x100, payload.Length);
      return pe;
     }
     byte[] v1Orig = BuildPe20(BuildAgy4SitePayload(patched: false, salt: 0x11));
     File.WriteAllBytes(agyPath, v1Orig);
     File.WriteAllText(Path.Combine(fx, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.16\"}");
     var opts20 = new PatchExecutionOptions { FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false, AllowElevation = false };
     Check(PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, opts20).Success, "patcher t20: v1 apply");
     Check(PatchExecutor.Restore(PatchTargetId.CliAgy, opts20).Success, "patcher t20: v1 restore marks Restored");
     // Simulate auto-update to v2 + external patch + external .bak
     byte[] v2Orig = BuildPe20(BuildAgy4SitePayload(patched: false, salt: 0xAA));
     byte[] v2ExtPatched = BuildPe20(BuildAgy4SitePayload(patched: true, salt: 0xAA));
     File.WriteAllBytes(agyPath, v2ExtPatched);
     File.WriteAllBytes(agyPath + ".bak", v2Orig);
     var r20 = PatchExecutor.Restore(PatchTargetId.CliAgy, opts20);
     Check(r20.Success && File.ReadAllBytes(agyPath).SequenceEqual(v2Orig), "patcher t20: stale Restored v1 journal uses v2 external backup instead of overwriting with v1");
    }
    // 21. Convergence 002 regressions (AG-P0-07, AG-P1-16): Restore from Restoring/Failed phase, non-PE rejected for arch-specific rule, agy AllowMultiple=false.
    {
     string fx = Path.Combine(root, "t21-conv002");
     string vault = Path.Combine(root, "v21");
     string agyPath = Path.Combine(fx, ".gemini", "bin", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(agyPath));
     byte[] BuildPe21(byte[] payload) {
      byte[] pe = new byte[0x100 + payload.Length];
      pe[0] = 0x4D; pe[1] = 0x5A;
      BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
      pe[0x80] = 0x50; pe[0x81] = 0x45;
      BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, 0x84);
      Buffer.BlockCopy(payload, 0, pe, 0x100, payload.Length);
      return pe;
     }
     byte[] orig21 = BuildPe21(BuildAgy4SitePayload(patched: false, salt: 0x01));
     File.WriteAllBytes(agyPath, orig21);
     File.WriteAllText(Path.Combine(fx, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.16\"}");
     var opts21 = new PatchExecutionOptions { FixtureRoot = fx, VaultRoot = vault, IncludeHostPaths = false, AllowElevation = false };
     Check(PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, opts21).Success, "patcher t21: initial apply");
     var j21 = new PatchJournal(vault);
     var snap1 = j21.ReadSnapshotReadOnly();
     j21.CommitCas(snap1, doc => { doc.Entries[0].Phase = "Restoring"; });
     var recRestoring = PatchExecutor.Restore(PatchTargetId.CliAgy, opts21);
     Check(recRestoring.Success && File.ReadAllBytes(agyPath).SequenceEqual(orig21), "patcher t21 AG-P0-07: Restore recovers from crashed Phase=Restoring");
     Check(PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, opts21).Success, "patcher t21: re-apply");
     var snap2 = j21.ReadSnapshotReadOnly();
     j21.CommitCas(snap2, doc => { doc.Entries[0].Phase = "Failed"; });
     var recFailed = PatchExecutor.Restore(PatchTargetId.CliAgy, opts21);
     Check(recFailed.Success && File.ReadAllBytes(agyPath).SequenceEqual(orig21), "patcher t21 AG-P0-07: Restore recovers from Phase=Failed");
     var agyRule = PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64");
     Check(agyRule != null && !agyRule.ByteSites[0].AllowMultiple, "patcher t21 AG-P1-16: agy-cli-eligibility-x64 enforces AllowMultiple=false");
     byte[] nonPe = new byte[] { 0x00, 0x01, 0x48, 0x85, 0xC0, 0x0F, 0x84, 0x01, 0x02, 0x03, 0x04, 0x80, 0x78, 0x08, 0x00, 0x0F, 0x85, 0x05, 0x06, 0x07, 0x08 };
     var nonPeEval = PatchRuleEvaluator.EvaluateBytesOnly(agyRule, nonPe);
     Check(!nonPeEval.Compatible, "patcher t21 AG-P1-16: non-PE binary rejected for x64 rule");
    }
    // 22. Final Hardening Patcher regressions: custom-path DetectVersion, multi-suffix external backup, target-scoped latch, launcher/x64 resolution, GoBuildInfo fallback.
    {
     string fx22 = Path.Combine(root, "t22-hardening");
     string ideJs = Path.Combine(fx22, "CustomIde", "resources", "app", "out", "main.js");
     Directory.CreateDirectory(Path.GetDirectoryName(ideJs));
     File.WriteAllText(Path.Combine(fx22, "CustomIde", "resources", "app", "package.json"), "{\"version\":\"1.22.0\"}");
     File.WriteAllText(ideJs, "const x = 1;\n");
     var custScan = PatchScanner.ScanTarget(PatchTargetId.AntigravityIde, new PatchScanOptions { IncludeHostPaths = false, TargetPathOverride = ideJs });
     Check(custScan.Version == "1.22.0" && custScan.VersionSource == "PackageJson",
      "patcher t22: custom path DetectVersion walks up to resources\\app\\package.json");

     // Multi-suffix external backup: stale .agybak alongside valid .bak must still find VerifiedOriginal.
     string agyDir22 = Path.Combine(fx22, "agy-multi");
     Directory.CreateDirectory(agyDir22);
     string agy22 = Path.Combine(agyDir22, "agy.exe");
     byte[] BuildPe22(byte[] payload) {
      byte[] pe = new byte[0x100 + payload.Length];
      pe[0] = 0x4D; pe[1] = 0x5A; BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
      pe[0x80] = 0x50; pe[0x81] = 0x45; BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, 0x84);
      Buffer.BlockCopy(payload, 0, pe, 0x100, payload.Length);
      return pe;
     }
     byte[] orig22 = BuildPe22(BuildAgy4SitePayload(patched: false, salt: 0x10));
     byte[] ext22 = BuildPe22(BuildAgy4SitePayload(patched: true, salt: 0x10));
     File.WriteAllBytes(agy22, ext22);
     File.WriteAllBytes(agy22 + ".bak", orig22);
     File.WriteAllBytes(agy22 + ".agybak", new byte[] { 1, 2, 3 });
     var (extSt22, extPath22, _) = PatchScanner.InspectExternalBackup(PatchTargetId.CliAgy, agy22, PatcherNativeIo.Sha256Hex(ext22), PatchState.ExternalPatch, PatchRuleCatalog.BuiltIn);
     Check(extSt22 == PatchExternalBackupState.VerifiedOriginal && extPath22 == agy22 + ".bak",
      "patcher t22: InspectExternalBackup continues past stale .agybak to find verified .bak");

     // Target-scoped pending latch does not poison unrelated targets.
     string pend22 = Path.Combine(fx22, "pending22");
     string rcpt22 = Path.Combine(fx22, "receipts22");
     string op22 = Guid.NewGuid().ToString("N");
     var past22 = DateTimeOffset.UtcNow.AddMinutes(-5);
     PatcherPendingLatch.Mark(op22, "patcher-apply", past22, pend22, targetId: PatchTargetId.CliAgy);
     Check(PatcherPendingLatch.Inspect(pend22, rcpt22, targetId: PatchTargetId.CliAgy) == PatcherPendingLatch.LatchState.Unresolved &&
           PatcherPendingLatch.Inspect(pend22, rcpt22, targetId: PatchTargetId.AntigravityIde) == PatcherPendingLatch.LatchState.None,
      "patcher t22: unresolved latch for CliAgy does not block AntigravityIde");
     PatcherPendingLatch.Clear(op22, pend22);

     // Antigravity launcher and language_server_windows_x64.exe resolution.
     string agApp22 = Path.Combine(fx22, "AgApp");
     string agLs22 = Path.Combine(agApp22, "resources", "bin", "language_server_windows_x64.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(agLs22));
     File.WriteAllBytes(agLs22, orig22);
     string agLauncher22 = Path.Combine(agApp22, "Antigravity.exe");
     File.WriteAllBytes(agLauncher22, new byte[] { 0x4D, 0x5A });
     Check(PatchScanner.ResolveUserTargetPath(PatchTargetId.Antigravity, agLauncher22, out string resolvedLs22, out _) &&
           string.Equals(resolvedLs22, agLs22, StringComparison.OrdinalIgnoreCase),
      "patcher t22: selecting Antigravity.exe resolves resources\\bin\\language_server_windows_x64.exe");

     // Clean-room Go BuildInfo version fallback.
     string goBin22 = Path.Combine(fx22, "go_probe.exe");
     byte[] goBytes22 = Encoding.ASCII.GetBytes("MZ" + new string('\0', 64) + "? Go buildinf:\x08\x02\nmod\tgoogle.com/antigravity\tv1.9.4\t(devel)\n");
     goBytes22[66] = 0xFF;
     File.WriteAllBytes(goBin22, goBytes22);
     Check(PatchScanner.TryReadGoBuildInfoVersion(goBin22) == "1.9.4",
      "patcher t22: clean-room Go BuildInfo version fallback extracts module version");
    }
    // 23. Hardening v1.2.1 (F-PATCH-01, F-PATCH-02, F-PATCH-05, F-PATCH-06, F-PERF-01)
    {
     string fx23 = Path.Combine(root, "t23-hardening");
     string defVault23 = Path.Combine(fx23, "default-vault");
     string usrVault23 = Path.Combine(fx23, "user-vault");
     string tgt23 = Path.Combine(fx23, "app", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(tgt23));
     byte[] pe23 = new byte[0x140];
     pe23[0] = 0x4D; pe23[1] = 0x5A; BitConverter.GetBytes(0x80).CopyTo(pe23, 0x3C);
     pe23[0x80] = 0x50; pe23[0x81] = 0x45; BitConverter.GetBytes((ushort)0x8664).CopyTo(pe23, 0x84);
     File.WriteAllBytes(tgt23, pe23);

     // F-PATCH-01: Release elevated mode (elevatedVaultArg == null) always resolves receipts from defaultJournal, not stale UserVaultRoot ReceiptRoot.
     var defJ23 = new PatchJournal(defVault23, enforceProtectedAcl: false);
     var optsUserRcpt = new PatchExecutionOptions { VaultRoot = usrVault23, ReceiptRoot = Path.Combine(usrVault23, "receipts") };
     Check(string.Equals(PatchExecutor.ResolveElevatedReceiptRoot(null, optsUserRcpt, defJ23), defJ23.ReceiptsDirectory, StringComparison.OrdinalIgnoreCase),
      "F-PATCH-01: ResolveElevatedReceiptRoot uses canonical journal ReceiptsDirectory when elevatedVaultArg is null");
     Check(string.Equals(PatchExecutor.ResolveElevatedReceiptRoot(usrVault23, optsUserRcpt, defJ23), Path.Combine(usrVault23, "receipts"), StringComparison.OrdinalIgnoreCase),
      "F-PATCH-01: ResolveElevatedReceiptRoot preserves explicit ReceiptRoot when elevatedVaultArg is specified");

     // F-PATCH-05: Admin vault resolution ignores Restored entry in default vault and finds active Patched entry in user vault.
     defJ23.EnsureInitialized();
     var usrJ23 = new PatchJournal(usrVault23, enforceProtectedAcl: false);
     usrJ23.EnsureInitialized();
     var defSnap = defJ23.ReadSnapshotReadOnly();
     defJ23.CommitCas(defSnap, d => d.Entries.Add(new PatchJournalEntry { TargetId = PatchTargetId.CliAgy, TargetPath = Path.GetFullPath(tgt23), Phase = "Restored" }));
     var usrSnap = usrJ23.ReadSnapshotReadOnly();
     usrJ23.CommitCas(usrSnap, d => d.Entries.Add(new PatchJournalEntry { TargetId = PatchTargetId.CliAgy, TargetPath = Path.GetFullPath(tgt23), Phase = "Patched" }));
     string resolvedAdmin = PatchJournal.ResolveEffectiveVaultRootForRoots(null, tgt23, defVault23, usrVault23, isAdmin: true, userWritableTarget: true);
     Check(string.Equals(resolvedAdmin, usrVault23, StringComparison.OrdinalIgnoreCase),
      "F-PATCH-05: Admin vault resolution finds active Patched backup in UserVaultRoot despite Restored history in DefaultVaultRoot");

     // F-PATCH-02: PatcherPendingLatch records kernel BootId so NTP forward clock jump does not delete live marker.
     string pRoot23 = Path.Combine(fx23, "pending23");
     string op23 = Guid.NewGuid().ToString("N");
     PatcherPendingLatch.Mark(op23, "patcher-apply", DateTimeOffset.UtcNow.AddMinutes(2), pRoot23, PatchTargetId.CliAgy);
     string mPath23 = PatcherPendingLatch.MarkerPath(pRoot23, op23);
     using (var doc23 = JsonDocument.Parse(File.ReadAllText(mPath23))) {
      Check(doc23.RootElement.TryGetProperty("BootId", out var b23) && b23.GetString() == BootIdentity.CurrentBootId(),
       "F-PATCH-02: PatcherPendingLatch.Mark persists kernel BootId");
     }
     PatcherPendingLatch.Clear(op23, pRoot23);

     // F-PATCH-06: DetectPeArchitecture guards signed-int overflow and AcquireLock uses handle-verified exclusive lock.
     byte[] badPe23 = new byte[128]; badPe23[0] = 0x4D; badPe23[1] = 0x5A; BitConverter.GetBytes(int.MaxValue - 2).CopyTo(badPe23, 0x3C);
     Check(PatchRuleEvaluator.DetectPeArchitecture(badPe23) == null,
      "F-PATCH-06: DetectPeArchitecture rejects signed-int overflow e_lfanew without throwing");
     using (var lk23 = defJ23.AcquireLock(TimeSpan.Zero)) {
      bool contended = false;
      try { using var lk23b = defJ23.AcquireLock(TimeSpan.Zero); } catch (PatcherException pe) when (pe.Code == PatcherCodes.PatcherLockContention) { contended = true; }
      Check(contended, "F-PATCH-06: handle-verified AcquireLock enforces exclusive mutual exclusion");
     }

     // F-PERF-01: IsTargetInstalled checks installation cleanly via lightweight DiscoverTarget only.
     Check(PatchScanner.IsTargetInstalled(PatchTargetId.CliAgy, new PatchScanOptions { IncludeHostPaths = false, TargetPathOverride = tgt23 }) &&
           !PatchScanner.IsTargetInstalled(PatchTargetId.CliAgy, new PatchScanOptions { IncludeHostPaths = false, FixtureRoot = Path.Combine(fx23, "empty") }),
      "F-PERF-01: PatchScanner.IsTargetInstalled accurately detects custom and absent targets without full scan");
    }

    // 24. Antigravity IDE VS Code layout (package.json 1.107.0 + product.json ideVersion 2.9.0), fail-closed policy, extensions depth-6 ASAR, and version parse hardening.
    {
     string fx24 = Path.Combine(root, "t24-ide-productjson");
     string vault24 = Path.Combine(root, "v24");
     string cache24 = Path.Combine(root, "c24");
     string ideJs24 = Path.Combine(fx24, "Antigravity IDE", "resources", "app", "out", "main.js");
     string idePkg24 = Path.Combine(fx24, "Antigravity IDE", "resources", "app", "package.json");
     string ideProd24 = Path.Combine(fx24, "Antigravity IDE", "resources", "app", "product.json");
     Directory.CreateDirectory(Path.GetDirectoryName(ideJs24));
     Directory.CreateDirectory(Path.Combine(cache24, "CachedData"));

     string ideContent24 = "async confirmUserForService(t){if(this._authActor.send({type:t.isGcpTos?\"GCP_SIGN_IN\":\"SIGN_IN\"}),this._cloudCodeMainService.resetIsTierGCPTos(),this._productService.isGoogleInternal){return}let n;}";
     File.WriteAllText(ideJs24, ideContent24, new UTF8Encoding(false));
     File.WriteAllText(idePkg24, "{\"name\":\"Antigravity IDE\",\"version\":\"1.107.0\"}");
     File.WriteAllText(ideProd24, "{\"nameShort\":\"Antigravity IDE\",\"ideVersion\":\"2.9.0\",\"version\":\"1.107.0\"}");

     var scanOpts24 = new PatchScanOptions { FixtureRoot = fx24, VaultRoot = vault24, IncludeHostPaths = false };
     var execOpts24 = new PatchExecutionOptions { FixtureRoot = fx24, VaultRoot = vault24, IncludeHostPaths = false, CacheRootsOverride = new[] { cache24 } };

     // Auto-discovery resolves product.json ideVersion (2.9.0) instead of VS Code base version (1.107.0).
     var ideScan24 = PatchScanner.ScanTarget(PatchTargetId.AntigravityIde, scanOpts24);
     Check(ideScan24.State == PatchState.Unpatched &&
           ideScan24.Version == "2.9.0" &&
           ideScan24.VersionSource == "ProductJson" &&
           ideScan24.SignatureMatched &&
           ideScan24.CanApply &&
           ideScan24.CanDryRun,
      "F-IDE-01: Antigravity IDE resolves product.json ideVersion 2.9.0 over VS Code package.json 1.107.0");

     // Manual path selection resolves product.json ideVersion identically.
     var manualScan24 = PatchScanner.ScanTarget(PatchTargetId.AntigravityIde, new PatchScanOptions {
      VaultRoot = vault24, IncludeHostPaths = false, TargetPathOverride = ideJs24
     });
     Check(manualScan24.State == PatchState.Unpatched &&
           manualScan24.Version == "2.9.0" &&
           manualScan24.VersionSource == "ProductJson" &&
           manualScan24.IsCustomPath &&
           manualScan24.CanApply,
      "F-IDE-02: Manual TargetPathOverride for Antigravity IDE resolves product.json ideVersion 2.9.0");

     // Full Dry-Run -> Apply -> Re-apply idempotency -> Restore round-trip.
     var dry24 = PatchExecutor.PreviewDryRun(PatchTargetId.AntigravityIde, "antigravity-ide-region-js", execOpts24);
     Check(dry24.Success && dry24.Hunks.Length == 1 && dry24.SignatureMatched && !dry24.IsAlreadyPatched,
      "F-IDE-03: Antigravity IDE 2.9.0 Dry-Run produces 1 exact hunk");
     var apply24 = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "antigravity-ide-region-js", ideScan24.CurrentSha256, execOpts24);
     Check(apply24.Success && apply24.ResultingState == PatchState.Patched && apply24.CacheCleared &&
           File.ReadAllText(ideJs24).Contains("resetIsTierGCPTos(),true") &&
           !File.ReadAllText(ideJs24).Contains("this._productService.isGoogleInternal"),
      "F-IDE-04: Antigravity IDE 2.9.0 Apply succeeds, clears cache, and verifies SHA-256");
     var reapply24 = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "antigravity-ide-region-js", null, execOpts24);
     Check(reapply24.Success && reapply24.ReasonCode == PatcherCodes.AlreadyPatched && reapply24.AfterSha256 == apply24.AfterSha256,
      "F-IDE-05: Antigravity IDE 2.9.0 re-apply is idempotent (AlreadyPatched)");
     var restore24 = PatchExecutor.Restore(PatchTargetId.AntigravityIde, execOpts24);
     Check(restore24.Success && File.ReadAllText(ideJs24) == ideContent24,
      "F-IDE-06: Antigravity IDE 2.9.0 Restore restores exact original bytes");

     // Fail-closed compatibility policy remains intact: old ideVersion 2.1.0 is still rejected even when signature matches.
     File.WriteAllText(ideProd24, "{\"nameShort\":\"Antigravity IDE\",\"ideVersion\":\"2.1.0\",\"version\":\"1.107.0\"}");
     var oldProdScan24 = PatchScanner.ScanTarget(PatchTargetId.AntigravityIde, scanOpts24);
     Check(oldProdScan24.State == PatchState.IncompatibleVersion &&
           oldProdScan24.Version == "2.1.0" &&
           oldProdScan24.VersionSource == "ProductJson" &&
           oldProdScan24.ReasonCode == PatcherCodes.VersionMismatch &&
           !oldProdScan24.CanApply,
      "F-IDE-07: Fail-closed policy still rejects old product.json ideVersion (2.1.0 < 2.5.5)");

     // Without product.json or launcher PE, bare VS Code package.json 1.107.0 still fails closed (no version check bypass).
     File.Delete(ideProd24);
     var barePkgScan24 = PatchScanner.ScanTarget(PatchTargetId.AntigravityIde, scanOpts24);
     Check(barePkgScan24.State == PatchState.IncompatibleVersion &&
           barePkgScan24.Version == "1.107.0" &&
           barePkgScan24.VersionSource == "PackageJson" &&
           barePkgScan24.ReasonCode == PatcherCodes.VersionMismatch &&
           !barePkgScan24.CanApply,
      "F-IDE-08: Fail-closed policy rejects bare package.json 1.107.0 when product.json/launcher are absent");

     // Antigravity Desktop extensions layout (depth 4 to resources\app.asar).
     string extLs24 = Path.Combine(fx24, "AntigravityExt", "resources", "app", "extensions", "antigravity", "bin", "language_server_windows_x64.exe");
     string extAsar24 = Path.Combine(fx24, "AntigravityExt", "resources", "app.asar");
     Directory.CreateDirectory(Path.GetDirectoryName(extLs24));
     byte[] extPe24 = new byte[0x120];
     extPe24[0] = 0x4D; extPe24[1] = 0x5A; BitConverter.GetBytes(0x80).CopyTo(extPe24, 0x3C);
     extPe24[0x80] = 0x50; extPe24[0x81] = 0x45; BitConverter.GetBytes((ushort)0x8664).CopyTo(extPe24, 0x84);
     byte[] lsAnchor24 = new byte[] { 0x80, 0x78, 0x08, 0x00, 0x74, 0x3B, 0x48, 0x8B, 0x54, 0x24, 0x70, 0x48, 0x89, 0x50, 0x60 };
     Buffer.BlockCopy(lsAnchor24, 0, extPe24, 0x100, lsAnchor24.Length);
     File.WriteAllBytes(extLs24, extPe24);
     File.WriteAllBytes(extAsar24, BuildSyntheticAsar(new Dictionary<string, byte[]> {
      ["package.json"] = Encoding.UTF8.GetBytes("{\"name\":\"antigravity\",\"version\":\"2.37.0\"}")
     }));
     var extLsScan24 = PatchScanner.ScanTarget(PatchTargetId.Antigravity, new PatchScanOptions {
      VaultRoot = vault24, IncludeHostPaths = false, TargetPathOverride = extLs24
     });
     Check(extLsScan24.State == PatchState.Unpatched &&
           extLsScan24.Version == "2.37.0" &&
           extLsScan24.VersionSource == "AsarHeader" &&
           extLsScan24.CanApply,
      "F-AG-01: Extensions-nested language_server_windows_x64.exe resolves resources\\app.asar at depth 4");

     // Version parser hardening: handles leading 'v' and rejects int32 overflow without throwing.
     Check(PatchRuleCatalog.TryParseNormalizedVersion("v2.9.0", out var v29) && v29 == new Version(2, 9, 0, 0) &&
           !PatchRuleCatalog.TryParseNormalizedVersion("999999999999999.0.0", out _),
      "F-VER-01: TryParseNormalizedVersion supports leading 'v' and safely rejects overflow");

     // 25. CliAgy 4-site partial upgrade detection, twin SHA-512 manifest, and process formatting.
     string agyTwinPath = Path.Combine(fx24, "LocalAgy", "bin", "agy.exe");
     string agyTwinManifest = Path.Combine(fx24, "GeminiBin", "agy.version.json");
     Directory.CreateDirectory(Path.GetDirectoryName(agyTwinPath));
     Directory.CreateDirectory(Path.GetDirectoryName(agyTwinManifest));
     byte[] agySites25 = new byte[] {
      0x48, 0x85, 0xC0, 0x0F, 0x84, 0x11, 0x22, 0x33, 0x44, 0x80, 0x78, 0x08, 0x00, 0x0F, 0x85, 0x55, 0x66, 0x77, 0x88,
      0x90, 0x90,
      0x48, 0x85, 0xC9, 0x0F, 0x84, 0x12, 0x23, 0x34, 0x45, 0x80, 0x79, 0x08, 0x00, 0x0F, 0x85, 0x56, 0x67, 0x78, 0x89,
      0x90, 0x90,
      0x80, 0x78, 0x08, 0x00, 0x74, 0x3E, 0x48, 0x8B, 0x54, 0x24, 0x78, 0x48, 0x89, 0x50, 0x60,
      0x90, 0x90,
      0x48, 0x89, 0x50, 0x10, 0x48, 0x8D, 0x15, 0x16, 0xB7, 0x24, 0x0A, 0x48, 0x89, 0x50, 0x48, 0x48, 0x89, 0x70, 0x50, 0x31, 0xDB, 0x31, 0xC9, 0xC9, 0xC3
     };
     byte[] agyPe25 = new byte[0x200];
     agyPe25[0] = 0x4D; agyPe25[1] = 0x5A; BitConverter.GetBytes(0x80).CopyTo(agyPe25, 0x3C);
     agyPe25[0x80] = 0x50; agyPe25[0x81] = 0x45; BitConverter.GetBytes((ushort)0x8664).CopyTo(agyPe25, 0x84);
     Buffer.BlockCopy(agySites25, 0, agyPe25, 0x100, agySites25.Length);
     File.WriteAllBytes(agyTwinPath, agyPe25);
     string agySha512;
     using (var sha = System.Security.Cryptography.SHA512.Create()) {
      agySha512 = BitConverter.ToString(sha.ComputeHash(agyPe25)).Replace("-", "").ToLowerInvariant();
     }
     File.WriteAllText(agyTwinManifest, $"{{\"version\":\"v1.5.23\",\"size\":{agyPe25.LongLength},\"sha512\":\"{agySha512}\"}}");
     Check(PatchScanner.TryReadTwinCliManifestVersion(agyTwinPath, agyPe25, new[] { agyTwinManifest }) == "1.5.23",
      "F-CLI-01: TryReadTwinCliManifestVersion resolves v1.5.23 via verified SHA-512 & size");
     Check(PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), agyPe25, "1.5.23").Hunks.Length == 4,
      "F-CLI-01b: agy-cli-eligibility-x64 evaluates all 4 verified binary sites");

     // Legacy 1-site partial binary is flagged PartialPatchDetected rather than AlreadyPatched.
     byte[] agyLegacy1Site = (byte[])agyPe25.Clone();
     int firstSiteOff = 0x100 + 9;
     agyLegacy1Site[firstSiteOff] = 0x48; agyLegacy1Site[firstSiteOff + 1] = 0x85; agyLegacy1Site[firstSiteOff + 2] = 0xC0; agyLegacy1Site[firstSiteOff + 3] = 0x90;
     var legacyEval = PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), agyLegacy1Site, "1.5.23");
     Check(legacyEval.IsPartial && legacyEval.ReasonCode == PatcherCodes.PartialPatchDetected && !legacyEval.IsAlreadyPatched,
      "F-CLI-02: Legacy 1-site agy.exe triggers PartialPatchDetected instead of false Patched");

     string procFmt = PatcherNativeIo.FormatRunningProcessList(new[] { (17212u, "agy.exe", @"C:\.gemini\bin\agy.exe", "Antigravity IDE") });
     Check(procFmt == "agy.exe (PID 17212 · Antigravity IDE)",
      "F-CLI-03: FormatRunningProcessList includes parent Antigravity IDE context");

     // Cross-copy PatchJournal hash lookup works even when primary copy is already patched and twin manifest omits sha512.
     string fx25 = Path.Combine(root, "t25-cross-journal");
     string vault25 = Path.Combine(root, "v25");
     string p1 = Path.Combine(fx25, ".gemini", "bin", "agy.exe");
     string p2 = Path.Combine(fx25, "agy", "bin", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(p1));
     Directory.CreateDirectory(Path.GetDirectoryName(p2));
     File.WriteAllBytes(p1, agyPe25);
     File.WriteAllText(Path.Combine(fx25, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.23\"}");
     File.WriteAllBytes(p2, agyPe25);
     var ex25 = new PatchExecutionOptions { FixtureRoot = fx25, VaultRoot = vault25, IncludeHostPaths = false, AllowElevation = false };
     Check(PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, ex25).Success,
      "F-CLI-04a: Primary agy.exe patches cleanly");
     var ex25Twin = new PatchExecutionOptions { FixtureRoot = fx25, VaultRoot = vault25, IncludeHostPaths = false, AllowElevation = false, TargetPathOverride = p2 };
     var applyTwin25 = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, ex25Twin);
     Check(applyTwin25.Success && applyTwin25.ResultingState == PatchState.Patched,
      "F-CLI-04b: Twin unversioned agy.exe patches cleanly via PatchJournal OrigHash version match");
     var dualScan25 = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx25, VaultRoot = vault25, IncludeHostPaths = false });
     Check(dualScan25.State == PatchState.Patched &&
           string.Equals(dualScan25.TargetPath, Path.GetFullPath(p1), StringComparison.OrdinalIgnoreCase) &&
           PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), File.ReadAllBytes(p2), "1.5.23").IsAlreadyPatched,
      "F-CLI-05a: Auto Apply keeps primary .gemini/bin/agy.exe selected and patches sibling copy p2");
     var dualRestore25 = PatchExecutor.Restore(PatchTargetId.CliAgy, ex25);
     Check(dualRestore25.Success &&
           dualRestore25.ResultingState == PatchState.Unpatched &&
           PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx25, VaultRoot = vault25, IncludeHostPaths = false, TargetPathOverride = p2 }).State == PatchState.Unpatched,
      "F-CLI-05b: Auto Restore cleanly restores both primary p1 and sibling copy p2");

      // 26. IMP-04 (F-003): Elevated twin-copy delegation separation, CLI guards, caller-profile validation, and per-copy partial failure reporting.
      string op26 = Guid.NewGuid().ToString("N");
      var na26 = DateTimeOffset.UtcNow.AddSeconds(30);
      string explicitArgs = PatchExecutor.BuildElevatedArgs("patcher-apply", PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, p2, op26, na26, null, null, syncAdditionalCopies: true, callerUserProfile: Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
      Check(explicitArgs.Contains("--target-path", StringComparison.Ordinal) && !explicitArgs.Contains("--sync-copies", StringComparison.Ordinal),
       "IMP-04: explicit TargetPathOverride never combines --target-path with --sync-copies");
      string routineArgs = PatchExecutor.BuildElevatedArgs("patcher-apply", PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, null, op26, na26, null, null, syncAdditionalCopies: true, callerUserProfile: @"C:\Users\alice");
      Check(!routineArgs.Contains("--target-path", StringComparison.Ordinal) && routineArgs.Contains("--sync-copies", StringComparison.Ordinal) && routineArgs.Contains("--caller-profile", StringComparison.Ordinal),
       "IMP-04: routine elevated sync uses --sync-copies + --caller-profile without --target-path");

      bool cliRejectedCombo = false;
      try { PatcherCli.Validate(new[] { "--patcher-elevated-apply", "CliAgy", "--operation-id", op26, "--not-after-ms", "123456", "--rule", "agy-cli-eligibility-x64", "--target-path", p2, "--sync-copies" }); } catch (ArgumentException) { cliRejectedCombo = true; }
      Check(cliRejectedCombo, "IMP-04: PatcherCli.Validate rejects combining --target-path and --sync-copies");

      bool cliRejectedNonElev = false;
      try { PatcherCli.Validate(new[] { "--patcher-apply", "CliAgy", "--rule", "agy-cli-eligibility-x64", "--sync-copies" }); } catch (ArgumentException) { cliRejectedNonElev = true; }
      Check(cliRejectedNonElev, "IMP-04: PatcherCli.Validate rejects --sync-copies on non-elevated commands");

      string myProf = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
      Check(PatchScanner.TryValidateCallerUserProfile(myProf, out _) &&
            !PatchScanner.TryValidateCallerUserProfile(Path.Combine(Path.GetDirectoryName(myProf.TrimEnd('\\')), "Public"), out _) &&
            !PatchScanner.TryValidateCallerUserProfile(@"C:\Windows\System32", out _),
       "IMP-04: TryValidateCallerUserProfile allows real user profile and rejects Public/system paths");

      string fx26 = Path.Combine(root, "t26-elev-sync");
      string vault26 = Path.Combine(root, "v26");
      string pend26 = Path.Combine(root, "p26");
      string copy1 = Path.Combine(fx26, ".gemini", "bin", "agy.exe");
      string copy2 = Path.Combine(fx26, "agy", "bin", "agy.exe");
      Directory.CreateDirectory(Path.GetDirectoryName(copy1));
      Directory.CreateDirectory(Path.GetDirectoryName(copy2));
      File.WriteAllBytes(copy1, agyPe25);
      File.WriteAllText(Path.Combine(fx26, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.23\"}");
      File.WriteAllBytes(copy2, agyPe25);
      var j26 = new PatchJournal(vault26);
      string sha26 = PatcherNativeIo.Sha256Hex(agyPe25);
      using (var rec1 = PatcherPendingLatch.ReceiptSession.Begin(Guid.NewGuid().ToString("N"), "patcher-apply", j26, pend26, PatchTargetId.CliAgy)) {
       var noSyncOpts = new PatchExecutionOptions {
        FixtureRoot = fx26, VaultRoot = vault26, PendingRoot = pend26, ReceiptRoot = j26.ReceiptsDirectory,
        IncludeHostPaths = false, AllowElevation = false, AdmittedReceipt = rec1, SyncAdditionalCopies = false,
        ExpectedCopyPlan = new Dictionary<string, (string Sha256, string Version, string RuleId)>(StringComparer.OrdinalIgnoreCase) {
         [Path.GetFullPath(copy1)] = (sha26, "1.5.23", "agy-cli-eligibility-x64")
        }
       };
       var rNoSync = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, noSyncOpts);
       Check(rNoSync.Success &&
             !PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), File.ReadAllBytes(copy2), "1.5.23").IsAlreadyPatched,
        "IMP-04: admitted elevated run with SyncAdditionalCopies=false leaves twin copy untouched");
       rec1.Finish(0, rNoSync);
      }
      Check(PatchExecutor.Restore(PatchTargetId.CliAgy, new PatchExecutionOptions { FixtureRoot = fx26, VaultRoot = vault26, IncludeHostPaths = false, AllowElevation = false }).Success,
       "IMP-04: reset copy1 before SyncAdditionalCopies=true test");
      using (var rec2 = PatcherPendingLatch.ReceiptSession.Begin(Guid.NewGuid().ToString("N"), "patcher-apply", j26, pend26, PatchTargetId.CliAgy)) {
       var syncOpts = new PatchExecutionOptions {
        FixtureRoot = fx26, VaultRoot = vault26, PendingRoot = pend26, ReceiptRoot = j26.ReceiptsDirectory,
        IncludeHostPaths = false, AllowElevation = false, AdmittedReceipt = rec2, SyncAdditionalCopies = true,
        ExpectedCopyPlan = new Dictionary<string, (string Sha256, string Version, string RuleId)>(StringComparer.OrdinalIgnoreCase) {
         [Path.GetFullPath(copy1)] = (sha26, "1.5.23", "agy-cli-eligibility-x64"),
         [Path.GetFullPath(copy2)] = (sha26, "1.5.23", "agy-cli-eligibility-x64")
        }
       };
       var rSync = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, syncOpts);
       Check(rSync.Success && rSync.CopyResults.Length == 2 && rSync.CopyResults.All(c => c.Success && c.ResultingState == PatchState.Patched) &&
             PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), File.ReadAllBytes(copy2), "1.5.23").IsAlreadyPatched,
        "IMP-04: admitted SyncAdditionalCopies=true patches both primary and twin copies with 2 CopyResults");
       rec2.Finish(0, rSync);
      }
      Check(PatchExecutor.Restore(PatchTargetId.CliAgy, new PatchExecutionOptions { FixtureRoot = fx26, VaultRoot = vault26, IncludeHostPaths = false, AllowElevation = false }).Success,
       "IMP-04: restore both twin copies cleanly");

      var partialOpts = new PatchExecutionOptions {
       FixtureRoot = fx26, VaultRoot = vault26, IncludeHostPaths = false, AllowElevation = false,
       BeforeReplaceTestHook = tmpPath => !string.Equals(Path.GetFullPath(Path.GetDirectoryName(tmpPath)), Path.GetFullPath(Path.GetDirectoryName(copy2)), StringComparison.OrdinalIgnoreCase)
      };
      var rPartial = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, partialOpts);
      Check(!rPartial.Success && rPartial.CopyResults.Length == 2 && rPartial.CopyResults[0].Success && !rPartial.CopyResults[1].Success,
       "IMP-04: partial failure on second twin copy returns Success=false with per-copy CopyResults");

      // 27. Stabilization pass: Go 1.18+ inline varint buildinfo, signed CLI version parser, per-site partial drift diagnostics,
      //     STALE_AFTER_UPDATE backup honesty, external patch after update, and open-ended MaxVersion forward compatibility.
      {
       string fx27 = Path.Combine(root, "t27-stab");
       string vault27 = Path.Combine(root, "v27");
       Directory.CreateDirectory(fx27);

       // 27a. Go 1.18+ inline varint buildinfo (flags & 0x02)
       string goBin27 = Path.Combine(fx27, "inline-go.exe");
       byte[] magic = new byte[] { 0xFF, (byte)' ', (byte)'G', (byte)'o', (byte)' ', (byte)'b', (byte)'u', (byte)'i', (byte)'l', (byte)'d', (byte)'i', (byte)'n', (byte)'f', (byte)':' };
       byte[] goVerStr = Encoding.UTF8.GetBytes("go1.23.4");
       byte[] modStr = Encoding.UTF8.GetBytes("path\tgoogle.com/agy\nmod\tgoogle.com/agy\tv1.5.25\t(devel)\n");
       using (var ms = new MemoryStream()) {
        ms.Write(new byte[64]);
        ms.Write(magic);
        ms.WriteByte(8); // ptrSize
        ms.WriteByte(2); // flags: inline varint
        ms.Write(new byte[16]); // padding to offset +32
        ms.WriteByte((byte)goVerStr.Length);
        ms.Write(goVerStr);
        ms.WriteByte((byte)modStr.Length);
        ms.Write(modStr);
        File.WriteAllBytes(goBin27, ms.ToArray());
       }
       Check(PatchScanner.TryReadGoBuildInfoVersion(goBin27) == "1.5.25",
        "STAB-P2-01: TryReadGoBuildInfoVersion decodes Go 1.18+ inline varint buildinfo");

       // 27b. ParseCliVersionOutput
       Check(PatchScanner.ParseCliVersionOutput("1.5.25\r\n") == "1.5.25" &&
             PatchScanner.ParseCliVersionOutput("agy version v2.0.1\n") == "2.0.1" &&
             PatchScanner.ParseCliVersionOutput("error: unknown flag") == null,
        "STAB-P2-02: ParseCliVersionOutput parses valid semver lines and rejects noise");

       // 27c. Per-site partial drift diagnostics (3 of 4 sites match, 1 site drifted -> fail-closed with named drifted site)
       byte[] agyDrifted = (byte[])agyPe25.Clone();
       // Corrupt 4th site (agy-validate-onboard-x64) without patching any site
       int fourthIdx = Array.IndexOf(agyDrifted, (byte)0xC3, 0x100);
       agyDrifted[fourthIdx - 2] = 0xCC;
       var driftEval = PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), agyDrifted, "1.5.24");
       Check(!driftEval.Compatible && !driftEval.IsAlreadyPatched && !driftEval.IsPartial &&
             driftEval.ReasonCode == PatcherCodes.NoVerifiedRuleForBuild &&
             driftEval.SiteDiagnostics.Length == 4 &&
             driftEval.SiteDiagnostics.Count(s => s.State == PatchSiteMatchState.Unpatched) == 3 &&
             driftEval.SiteDiagnostics.Any(s => s.SiteId == "agy-validate-onboard-x64" && s.State == PatchSiteMatchState.Missing) &&
             driftEval.Note.Contains("3/4") && driftEval.Note.Contains("agy-validate-onboard-x64"),
        "STAB-P2-03: Partial site drift fails closed and reports exact 3/4 matched + drifted site id");

       // 27d. R-P2 explicit MaxVersion policy: agy-cli-eligibility-x64 caps at 1.5.24; 1.5.25/1.5.26/3.1.0/low/null fail closed.
       var vInEval = PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), agyPe25, "1.5.24");
       var v1525Eval = PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), agyPe25, "1.5.25");
       var v1526Eval = PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), agyPe25, "1.5.26");
       var v3Eval = PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), agyPe25, "3.1.0");
       var vLowEval = PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), agyPe25, "0.9.0");
       var vNullEval = PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), agyPe25, null);
       Check(vInEval.Compatible &&
             !v1525Eval.Compatible && v1525Eval.ReasonCode == PatcherCodes.VersionMismatch &&
             !v1526Eval.Compatible && v1526Eval.ReasonCode == PatcherCodes.VersionMismatch &&
             !v3Eval.Compatible && v3Eval.ReasonCode == PatcherCodes.VersionMismatch &&
             !vLowEval.Compatible && vLowEval.ReasonCode == PatcherCodes.VersionMismatch &&
             !vNullEval.Compatible && vNullEval.ReasonCode == PatcherCodes.UnknownVersion,
        "STAB-P2-04: agy-cli-eligibility-x64 enforces MaxVersion 1.5.24 (1.5.24 ok; 1.5.25/1.5.26/3.1.0/0.9.0 VersionMismatch; null UnknownVersion)");

       // 27e. STALE_AFTER_UPDATE backup honesty & updated+externally-patched classification
       string agy27 = Path.Combine(fx27, "agy", "bin", "agy.exe");
       Directory.CreateDirectory(Path.GetDirectoryName(agy27));
       File.WriteAllBytes(agy27, agyPe25);
       File.WriteAllText(Path.Combine(fx27, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.23\"}");
       var ex27 = new PatchExecutionOptions { FixtureRoot = fx27, VaultRoot = vault27, IncludeHostPaths = false, AllowElevation = false };
       var apply27 = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, ex27);
       Check(apply27.Success, "STAB-P2-05a: Initial apply succeeds");
       string origSha27 = apply27.BeforeSha256;

       // Simulate update to drifted 1.5.25 -> StaleAfterUpdate must NOT claim HasVaultBackup=true for current build, while preserving StaleVaultBackupSha256
       File.WriteAllBytes(agy27, agyDrifted);
       File.WriteAllText(Path.Combine(fx27, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.25\"}");
       var staleScan27 = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx27, VaultRoot = vault27, IncludeHostPaths = false });
       Check(staleScan27.State == PatchState.StaleAfterUpdate &&
             !staleScan27.HasVaultBackup &&
             staleScan27.VaultBackupSha256 == null &&
             string.Equals(staleScan27.StaleVaultBackupSha256, origSha27, StringComparison.OrdinalIgnoreCase) &&
             staleScan27.StaleJournalVersion == "1.5.23" &&
             !staleScan27.CanRestore && !staleScan27.CanApply,
        "STAB-P2-05b: STALE_AFTER_UPDATE sets HasVaultBackup=false and exposes prior StaleVaultBackupSha256/StaleJournalVersion honestly");

       // Simulate updated build patched externally (all 4 sites patched, different SHA from journal PatchedHash) -> ExternalPatch, not StaleAfterUpdate
       byte[] agyNewBuild = new byte[agyPe25.Length + 16];
       Buffer.BlockCopy(agyPe25, 0, agyNewBuild, 0, agyPe25.Length);
       agyNewBuild[agyNewBuild.Length - 1] = 0x55;
       var newPatchedEval = PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), agyNewBuild, "1.5.24");
       var newCapEval = PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), agyNewBuild, "1.5.26");
       Check(newPatchedEval.Compatible && newPatchedEval.PredictedBytes != null && !newCapEval.Compatible && newCapEval.ReasonCode == PatcherCodes.VersionMismatch,
        "STAB-P2-05c: agy-cli-eligibility-x64 yields PredictedBytes at 1.5.24 and rejects 1.5.26 with VersionMismatch");
       File.WriteAllBytes(agy27, newPatchedEval.PredictedBytes);
       File.WriteAllText(Path.Combine(fx27, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.24\"}");
       var extAfterUpdate27 = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx27, VaultRoot = vault27, IncludeHostPaths = false });
       Check(extAfterUpdate27.State == PatchState.ExternalPatch &&
             extAfterUpdate27.UpdatedSinceLastPatch &&
             !extAfterUpdate27.HasVaultBackup &&
             string.Equals(extAfterUpdate27.StaleVaultBackupSha256, origSha27, StringComparison.OrdinalIgnoreCase),
        "STAB-P2-05c: Updated build patched externally after prior AGDNS patch classifies as ExternalPatch (not StaleAfterUpdate)");

       // 27f. agy 1.5.25+ rule (agy-cli-eligibility-1525-x64): upgrade over patched 1.5.23, apply, scan Patched without false PartialPatch, restore, and mixed-version twin sync.
       var payload1525 = new List<byte>();
       payload1525.AddRange(new byte[] { 0x48, 0x85, 0xC0, 0x0F, 0x84, 0x11, 0x22, 0x33, 0x44, 0x80, 0x78, 0x08, 0x00, 0x0F, 0x85, 0x55, 0x66, 0x77, 0x88 });
       payload1525.AddRange(new byte[] { 0x90, 0x90, 0x90, 0x90 });
       payload1525.AddRange(new byte[] { 0x48, 0x85, 0xC9, 0x0F, 0x84, 0x01, 0x02, 0x03, 0x04, 0x80, 0x79, 0x08, 0x00, 0x0F, 0x85, 0x05, 0x06, 0x07, 0x08 });
       payload1525.AddRange(new byte[] { 0x90, 0x90, 0x90, 0x90 });
       payload1525.AddRange(new byte[] { 0x80, 0x78, 0x08, 0x00, 0x74, 0x10, 0x48, 0x8B, 0x44, 0x24, 0x20, 0x48, 0x89, 0x40, 0x60 });
       payload1525.AddRange(new byte[] { 0x90, 0x90, 0x90, 0x90 });
       payload1525.AddRange(new byte[] { 0x48, 0x89, 0x48, 0x10, 0x48, 0x8D, 0x0D, 0x9E, 0x54, 0xD7, 0x0B, 0x48, 0x89, 0x48, 0x48, 0x48, 0x89, 0x50, 0x50, 0xC9, 0xC3, 0x31, 0xC0, 0xC9, 0xC3 });
       byte[] agyPe1525 = new byte[0x100 + payload1525.Count + 0x40];
       agyPe1525[0] = 0x4D; agyPe1525[1] = 0x5A; BitConverter.GetBytes(0x80).CopyTo(agyPe1525, 0x3C);
       agyPe1525[0x80] = 0x50; agyPe1525[0x81] = 0x45; BitConverter.GetBytes((ushort)0x8664).CopyTo(agyPe1525, 0x84);
       Buffer.BlockCopy(payload1525.ToArray(), 0, agyPe1525, 0x100, payload1525.Count);

       string fx28 = Path.Combine(root, "fx28-1525");
       string vault28 = Path.Combine(root, "vault28-1525");
       string agy28Pri = Path.Combine(fx28, "agy", "bin", "agy.exe");
       string agy28Sec = Path.Combine(fx28, ".gemini", "bin", "agy.exe");
       Directory.CreateDirectory(Path.GetDirectoryName(agy28Pri));
       Directory.CreateDirectory(Path.GetDirectoryName(agy28Sec));
       File.WriteAllBytes(agy28Pri, agyPe25);
       File.WriteAllText(Path.Combine(fx28, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.23\"}");
       var ex28Init = new PatchExecutionOptions { FixtureRoot = fx28, VaultRoot = vault28, IncludeHostPaths = false, AllowElevation = false };
       Check(PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-x64", null, ex28Init).Success, "agy-1525: initial 1.5.23 patch succeeds");

       File.WriteAllBytes(agy28Pri, agyPe1525);
       File.WriteAllText(Path.Combine(fx28, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.25\"}");
       File.WriteAllBytes(agy28Sec, agyPe25);
       File.WriteAllText(Path.Combine(fx28, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.23\"}");
       var scan28Up = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx28, VaultRoot = vault28, IncludeHostPaths = false, TargetPathOverrides = new Dictionary<PatchTargetId, string> { [PatchTargetId.CliAgy] = agy28Pri } });
       Check(scan28Up.State == PatchState.Unpatched && scan28Up.CanApply && scan28Up.UpdatedSinceLastPatch &&
             scan28Up.AvailableRules.Any(r => r.RuleId == "agy-cli-eligibility-1525-x64" && r.Compatible),
        "agy-1525: updated 1.5.25 over prior 1.5.23 patch is Unpatched+CanApply (not StaleAfterUpdate)");

       var dry28 = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, new PatchExecutionOptions { FixtureRoot = fx28, VaultRoot = vault28, IncludeHostPaths = false, AllowElevation = false, TargetPathOverrides = new Dictionary<PatchTargetId, string> { [PatchTargetId.CliAgy] = agy28Pri } });
       Check(dry28.Success && dry28.RuleId == "agy-cli-eligibility-1525-x64" && dry28.Hunks.Length == 4,
        "agy-1525: dry-run auto-selects agy-cli-eligibility-1525-x64 with 4 hunks");

       var apply28 = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1525-x64", null, new PatchExecutionOptions { FixtureRoot = fx28, VaultRoot = vault28, IncludeHostPaths = false, AllowElevation = false, TargetPathOverrides = new Dictionary<PatchTargetId, string> { [PatchTargetId.CliAgy] = agy28Pri } });
       Check(apply28.Success && apply28.ResultingState == PatchState.Patched, "agy-1525: apply on 1.5.25 succeeds");
       var scan28After = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx28, VaultRoot = vault28, IncludeHostPaths = false, TargetPathOverrides = new Dictionary<PatchTargetId, string> { [PatchTargetId.CliAgy] = agy28Pri } });
       Check(scan28After.State == PatchState.Patched && scan28After.CanRestore && scan28After.ActiveRuleId == "agy-cli-eligibility-1525-x64",
        "agy-1525: post-apply scan reports Patched+CanRestore without false PartialPatch from older rule");

       var rest28Pri = PatchExecutor.Restore(PatchTargetId.CliAgy, new PatchExecutionOptions { FixtureRoot = fx28, VaultRoot = vault28, IncludeHostPaths = false, AllowElevation = false, TargetPathOverrides = new Dictionary<PatchTargetId, string> { [PatchTargetId.CliAgy] = agy28Pri } });
       Check(rest28Pri.Success && File.ReadAllBytes(agy28Pri).SequenceEqual(agyPe1525), "agy-1525: restore returns byte-for-byte original 1.5.25");

       var mixedScan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx28, VaultRoot = vault28, IncludeHostPaths = false });
       string mixedPriRule = mixedScan.AvailableRules.FirstOrDefault(r => r.Compatible)?.RuleId ?? "agy-cli-eligibility-1525-x64";
       var mixedTwinApply = PatchExecutor.Apply(PatchTargetId.CliAgy, mixedPriRule, null, new PatchExecutionOptions { FixtureRoot = fx28, VaultRoot = vault28, IncludeHostPaths = false, AllowElevation = false });
       Check(mixedTwinApply.Success &&
             PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-x64"), File.ReadAllBytes(agy28Sec), "1.5.23").IsAlreadyPatched &&
             PatchRuleEvaluator.Evaluate(PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-1525-x64"), File.ReadAllBytes(agy28Pri), "1.5.25").IsAlreadyPatched,
        "agy-1525: mixed-version twin sync patches both 1.5.23 and 1.5.25 copies with their matching verified rules");

       // 27g. 1.2.2 Final polish: DN publisher parsing, copy labels, out-of-sync twin detection/sync, sibling restore, and elevated AdmittedReceipt sibling sync
       Check(PatchScanner.ParseDistinguishedNameField("CN=Google LLC, O=Google LLC, L=Mountain View, C=US", "CN") == "Google LLC" &&
             PatchScanner.ParseDistinguishedNameField("O=\"Google, Inc.\", C=US", "O") == "Google, Inc." &&
             PatchScanner.ParseDistinguishedNameField("OU=Test", "CN") == null,
        "patcher-sig: ParseDistinguishedNameField handles unquoted, quoted-with-comma, and missing fields");
       Check(PatchExecutor.FormatCopyShortLabel(@"C:\Users\alice\.gemini\bin\agy.exe") == @".gemini\bin\agy.exe" &&
             PatchExecutor.FormatCopyShortLabel(@"C:\Users\alice\AppData\Local\agy\bin\agy.exe") == @"agy\bin\agy.exe",
        "patcher-copies: FormatCopyShortLabel distinguishes .gemini/bin/agy.exe from agy/bin/agy.exe");

       string fx29 = Path.Combine(root, "fx29-sync");
       string vault29 = Path.Combine(root, "vault29-sync");
       string agy29Local = Path.Combine(fx29, "agy", "bin", "agy.exe");
       string agy29Hub = Path.Combine(fx29, ".gemini", "bin", "agy.exe");
       Directory.CreateDirectory(Path.GetDirectoryName(agy29Local));
       Directory.CreateDirectory(Path.GetDirectoryName(agy29Hub));
       File.WriteAllBytes(agy29Local, agyPe1525);
       File.WriteAllText(Path.Combine(fx29, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.25\"}");
       File.WriteAllBytes(agy29Hub, agyPe1525);
       File.WriteAllText(Path.Combine(fx29, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.25\"}");

       // Patch ONLY local copy (simulating IDE auto-updating .gemini/bin/agy.exe behind AGDNS's back)
       var apply29OnlyLocal = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1525-x64", null,
        new PatchExecutionOptions { FixtureRoot = fx29, VaultRoot = vault29, IncludeHostPaths = false, AllowElevation = false, TargetPathOverride = agy29Local });
       Check(apply29OnlyLocal.Success, "patcher-sync: single-copy patch on agy/bin/agy.exe succeeds");

       var scan29OutOfSync = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx29, VaultRoot = vault29, IncludeHostPaths = false });
       Check(scan29OutOfSync.State == PatchState.Patched &&
             scan29OutOfSync.AdditionalCopies.Length == 1 &&
             scan29OutOfSync.AdditionalCopies[0].IsIdeHub &&
             scan29OutOfSync.AdditionalCopies[0].State == PatchState.Unpatched &&
             scan29OutOfSync.HasUnpatchedAdditionalCopy &&
             scan29OutOfSync.HasIncompleteAdditionalCopy &&
             scan29OutOfSync.CanSyncCopies,
        "patcher-sync: scan detects unpatched .gemini IDE hub sibling copy and enables CanSyncCopies");
       Check(scan29OutOfSync.InstallId!=null&&scan29OutOfSync.InstallId.Length==16&&scan29OutOfSync.AdditionalCopies[0].InstallId!=scan29OutOfSync.InstallId&&PatchTargetCatalog.InstallIdFor(scan29OutOfSync.TargetPath)==scan29OutOfSync.InstallId&&PatchTargetCatalog.InstallIdFor(scan29OutOfSync.TargetPath.ToUpperInvariant())==scan29OutOfSync.InstallId,
        "O3-01: stable InstallId per copy (case-insensitive canonical path), distinct across copies");
       Check(PatchTargetCatalog.InstallIdFor(@"C:\Apps\Antigravity\resources\bin\language_server.exe")!=PatchTargetCatalog.InstallIdFor(@"C:\Apps\Antigravity IDE\resources\app\out\main.js")&&PatchTargetCatalog.InstallIdFor(@"C:\Apps\agy\agy.exe")!=PatchTargetCatalog.InstallIdFor(@"C:\Apps\Antigravity\resources\bin\language_server.exe")&&PatchTargetCatalog.InstallIdFor(null)==null,
        "O3-01: InstallId separates the three target types and missing paths stay unidentified");

       var scan29Viewed = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions {
        FixtureRoot = fx29, VaultRoot = vault29, IncludeHostPaths = false,
        ViewedCopyOverrides = new Dictionary<PatchTargetId, string> { [PatchTargetId.CliAgy] = agy29Local }
       });
       Check(!scan29Viewed.IsCustomPath && scan29Viewed.CanSyncCopies,
        "patcher-sync: ViewedCopyOverrides preserves IsCustomPath=false and CanSyncCopies=true");

       var scan29ExplicitCustom = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions {
        FixtureRoot = fx29, VaultRoot = vault29, IncludeHostPaths = false,
        TargetPathOverride = agy29Local
       });
       Check(scan29ExplicitCustom.IsCustomPath && !scan29ExplicitCustom.CanSyncCopies,
        "patcher-sync: explicit TargetPathOverride sets IsCustomPath=true and keeps CanSyncCopies=false");
       Check(scan29ExplicitCustom.EffectiveOrigin=="manual"&&scan29ExplicitCustom.InstallId==PatchTargetCatalog.InstallIdFor(agy29Local),
        "O3-01: explicit manual path is inventoried as manual origin with its own InstallId");
       var disc29=PatchScanner.DiscoverTarget(PatchTargetId.CliAgy,new PatchScanOptions{FixtureRoot=fx29,VaultRoot=vault29,IncludeHostPaths=false});
       Check(disc29.EffectiveOrigin=="fixture"&&disc29.InstallId==PatchTargetCatalog.InstallIdFor(disc29.Path),
        "O3-01: fixture discovery carries fixture origin and the primary InstallId");
       // O3-06: same InstallId correlates CLI scan JSON, status model and support report.
       var report29=SupportReport.Build(new ReportInput{GeneratedUtc=DateTime.UtcNow,PatchStatuses=new[]{scan29OutOfSync},Operations=new OperationEntry[0]});
       var origCliOut2=Console.Out;string cliScanJson="";int scan29Exit=-1;
       try{
        using var swScan=new StringWriter();Console.SetOut(swScan);
        PatcherCli.TryHandle(new[]{"--patcher-scan","--patcher-test-root",fx29,"--patcher-vault",vault29},out scan29Exit);
        cliScanJson=swScan.ToString();
       }finally{Console.SetOut(origCliOut2);}
       bool corrOk=false;
       try{
        using var scanDoc=JsonDocument.Parse(cliScanJson);
        corrOk=scan29Exit==0&&scanDoc.RootElement.ValueKind==JsonValueKind.Array&&scanDoc.RootElement.EnumerateArray().Any(e=>e.TryGetProperty("InstallId",out var idEl)&&idEl.GetString()==scan29OutOfSync.InstallId)&&report29.Contains("id="+scan29OutOfSync.InstallId+" origin=")&&report29.Contains(scan29OutOfSync.TargetPath);
       }catch{}
       Check(corrOk,"O3-06: CLI scan, status model and support report correlate on the same InstallId and origin");
       // O3-02: shallow listing, cancellation, and the UI-hint cache keyed by size/stamp+epoch.
       var shallow29=PatchScanner.ShallowInventory(new PatchScanOptions{FixtureRoot=fx29,VaultRoot=vault29,IncludeHostPaths=false});
       var shallowAgy=shallow29.Where(e=>e.TargetId==PatchTargetId.CliAgy).ToArray();
       Check(shallowAgy.Length==2&&shallowAgy.All(e=>e.InstallId!=null&&!string.IsNullOrWhiteSpace(e.Version))&&shallowAgy.Count(e=>e.IsAdditionalCopy)==1&&shallowAgy.All(e=>e.Origin=="fixture"),
        "O3-02: shallow inventory lists both agy copies with identity/version/origin and no deep proof");
       bool shallowCancelled=false;
       try{PatchScanner.ShallowInventory(new PatchScanOptions{FixtureRoot=fx29,IncludeHostPaths=false,CancellationToken=new System.Threading.CancellationToken(true)});}catch(OperationCanceledException){shallowCancelled=true;}
       Check(shallowCancelled,"O3-02: shallow inventory honours cancellation before listing");
       bool scanCancelled=false;
       try{PatchScanner.Scan(new PatchScanOptions{FixtureRoot=fx29,VaultRoot=vault29,IncludeHostPaths=false,CancellationToken=new System.Threading.CancellationToken(true)});}catch(OperationCanceledException){scanCancelled=true;}
       Check(scanCancelled,"O3-02: deep scan honours cancellation before any target proof");
       var cacheOpts=new PatchScanOptions{FixtureRoot=fx29,VaultRoot=vault29,IncludeHostPaths=false,AllowScanCache=true};
       var cacheFirst=PatchScanner.ScanTarget(PatchTargetId.CliAgy,cacheOpts);
       var cacheSecond=PatchScanner.ScanTarget(PatchTargetId.CliAgy,cacheOpts);
       Check(ReferenceEquals(cacheFirst,cacheSecond),"O3-02: unchanged file hits the UI-hint cache (same instance)");
       byte[] localBytesBefore=File.ReadAllBytes(agy29Local);
       using(var fs=new FileStream(agy29Local,FileMode.Append))fs.WriteByte(0x41);
       var cacheThird=PatchScanner.ScanTarget(PatchTargetId.CliAgy,cacheOpts);
       File.WriteAllBytes(agy29Local,localBytesBefore);
       Check(!ReferenceEquals(cacheFirst,cacheThird),"O3-02: size/stamp change misses the cache and re-proves");
       // O3-03: dry-run plan identity, GUI/CLI parity, expired admission, composition change.
       var opts29=new PatchExecutionOptions{FixtureRoot=fx29,VaultRoot=vault29,IncludeHostPaths=false,AllowElevation=false};
       var plan29=PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy,"agy-cli-eligibility-1525-x64",opts29);
       Check(plan29.InstallId!=null&&plan29.InstallId.Length==16&&plan29.InstallId==PatchTargetCatalog.InstallIdFor(plan29.TargetPath),
        "O3-03: dry-run plan carries the target InstallId");
       var origCliOut=Console.Out;string cliDryJson="";int dry29Exit=-1;
       try{
        using var sw29=new StringWriter();Console.SetOut(sw29);
        PatcherCli.TryHandle(new[]{"--patcher-dry-run","cli","--patcher-test-root",fx29,"--patcher-vault",vault29},out dry29Exit);
        cliDryJson=sw29.ToString();
       }finally{Console.SetOut(origCliOut);}
       bool parityOk=false;
       try{using var cliDoc=JsonDocument.Parse(cliDryJson);var cliRoot=cliDoc.RootElement;
        parityOk=dry29Exit==0&&cliRoot.GetProperty("InstallId").GetString()==plan29.InstallId&&cliRoot.GetProperty("TargetPath").GetString()==plan29.TargetPath&&cliRoot.GetProperty("PredictedSha256").GetString()==plan29.PredictedSha256;}catch{}
       Check(parityOk,"O3-03: GUI-seam and CLI dry-run plans agree on InstallId, path and predicted sha");
       string pend29=Path.Combine(root,"pend29-o203");Directory.CreateDirectory(pend29);
       string expiredId=Guid.NewGuid().ToString("N");
       PatcherPendingLatch.Mark(expiredId,"patcher-apply",DateTimeOffset.UtcNow.AddMinutes(-10),pend29,PatchTargetId.CliAgy);
       string beforeExpiredSha=PatcherNativeIo.Sha256Hex(File.ReadAllBytes(agy29Local));
       var expiredApply=PatchExecutor.Apply(PatchTargetId.CliAgy,"agy-cli-eligibility-1525-x64",null,new PatchExecutionOptions{FixtureRoot=fx29,VaultRoot=vault29,PendingRoot=pend29,IncludeHostPaths=false,AllowElevation=false});
       Check(!expiredApply.Success&&expiredApply.ReasonCode==PatcherCodes.PendingOperationUnresolved&&PatcherNativeIo.Sha256Hex(File.ReadAllBytes(agy29Local))==beforeExpiredSha,
        "O3-03: expired pending admission refuses apply with zero writes");
       PatcherPendingLatch.Clear(expiredId,pend29);
       byte[] localBefore29=File.ReadAllBytes(agy29Local);
       using(var fs29=new FileStream(agy29Local,FileMode.Append))fs29.WriteByte(0x42);
       var staleApply=PatchExecutor.Apply(PatchTargetId.CliAgy,"agy-cli-eligibility-1525-x64",plan29.OriginalSha256,opts29);
       File.WriteAllBytes(agy29Local,localBefore29);
       Check(!staleApply.Success&&staleApply.ReasonCode==PatcherCodes.TargetChangedSinceScan&&PatcherNativeIo.Sha256Hex(File.ReadAllBytes(agy29Local))==beforeExpiredSha,
        "O3-03: composition change after dry-run refuses apply at the captured digest with zero writes");

       var sync29Res = PatchExecutor.ApplyAsync(PatchTargetId.CliAgy, "agy-cli-eligibility-1525-x64", null,
        new PatchExecutionOptions { FixtureRoot = fx29, VaultRoot = vault29, IncludeHostPaths = false, AllowElevation = false }).GetAwaiter().GetResult();
       var scan29Synced = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx29, VaultRoot = vault29, IncludeHostPaths = false });
       Check(sync29Res.Success && sync29Res.ReasonCode == PatcherCodes.Applied && sync29Res.CopyResults.Length == 2 &&
             !scan29Synced.HasIncompleteAdditionalCopy && !scan29Synced.CanSyncCopies &&
             scan29Synced.AdditionalCopies.Length == 1 && scan29Synced.AdditionalCopies[0].State == PatchState.Patched,
        "patcher-sync: ApplyAsync syncs unpatched .gemini IDE hub copy cleanly and clears incomplete status");

       // Sibling restore when primary is Unpatched (newer version) and sibling is Patched
       var rest29Local = PatchExecutor.Restore(PatchTargetId.CliAgy,
        new PatchExecutionOptions { FixtureRoot = fx29, VaultRoot = vault29, IncludeHostPaths = false, AllowElevation = false, TargetPathOverride = agy29Local });
       Check(rest29Local.Success, "patcher-sync: restore local copy succeeds");
       File.WriteAllText(Path.Combine(fx29, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.26\"}");
       // Remove local journal entry indirectly by ensuring agy29Local is Unpatched with higher version (1.5.26 > 1.5.25), while agy29Hub stays Patched
       var rest29HubOnly = PatchExecutor.Restore(PatchTargetId.CliAgy,
        new PatchExecutionOptions { FixtureRoot = fx29, VaultRoot = vault29, IncludeHostPaths = false, AllowElevation = false });
       var scan29HubRestored = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx29, VaultRoot = vault29, IncludeHostPaths = false, TargetPathOverride = agy29Hub });
       Check(rest29HubOnly.Success && scan29HubRestored.State == PatchState.Unpatched && File.ReadAllBytes(agy29Hub).SequenceEqual(agyPe1525),
        "patcher-sync: auto Restore restores patched sibling copy cleanly");

       // Elevated AdmittedReceipt WITH live pending latch on disk must NOT self-deadlock on sibling copy
       string fx30 = Path.Combine(root, "fx30-elev-sync");
       string vault30 = Path.Combine(root, "vault30-elev-sync");
       string pend30 = Path.Combine(root, "pend30-elev-sync");
       string agy30Local = Path.Combine(fx30, "agy", "bin", "agy.exe");
       string agy30Hub = Path.Combine(fx30, ".gemini", "bin", "agy.exe");
       Directory.CreateDirectory(Path.GetDirectoryName(agy30Local));
       Directory.CreateDirectory(Path.GetDirectoryName(agy30Hub));
       File.WriteAllBytes(agy30Local, agyPe1525);
       File.WriteAllText(Path.Combine(fx30, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.25\"}");
       File.WriteAllBytes(agy30Hub, agyPe1525);
       File.WriteAllText(Path.Combine(fx30, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.25\"}");
       var j30 = new PatchJournal(vault30);
       string op30 = Guid.NewGuid().ToString("N");
       var na30 = DateTimeOffset.UtcNow.AddMinutes(2);
       PatcherPendingLatch.Mark(op30, "patcher-apply", na30, pend30, targetId: PatchTargetId.CliAgy);
       using (var rec30 = PatcherPendingLatch.ReceiptSession.Begin(op30, "patcher-apply", j30, pend30, PatchTargetId.CliAgy)) {
        string sha30 = PatcherNativeIo.Sha256Hex(agyPe1525);
        var plan30 = new Dictionary<string, (string Sha256, string Version, string RuleId)>(StringComparer.OrdinalIgnoreCase) {
         [Path.GetFullPath(agy30Local)] = (sha30, "1.5.25", "agy-cli-eligibility-1525-x64"),
         [Path.GetFullPath(agy30Hub)] = (sha30, "1.5.25", "agy-cli-eligibility-1525-x64")
        };
        var elevSyncRes = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1525-x64", null,
         new PatchExecutionOptions { FixtureRoot = fx30, VaultRoot = vault30, PendingRoot = pend30, ReceiptRoot = j30.ReceiptsDirectory, IncludeHostPaths = false, AllowElevation = false, AdmittedReceipt = rec30, SyncAdditionalCopies = true, ExpectedCopyPlan = plan30 });
        Check(elevSyncRes.Success && elevSyncRes.CopyResults.Length == 2 && elevSyncRes.CopyResults.All(c => c.Success && c.ResultingState == PatchState.Patched),
         $"patcher-elev-sync: WithSiblingOverride preserves AdmittedReceipt across sibling copy without PATCHER_OPERATION_IN_PROGRESS (ok={elevSyncRes.Success}, code={elevSyncRes.ReasonCode})");
        rec30.Finish(elevSyncRes.Success ? 0 : 1, elevSyncRes);
        var j30Doc = j30.ReadReadOnly();
        var j30Entry = j30Doc.Entries.FirstOrDefault();
        var j30Clone = j30Entry != null ? PatchJournal.CloneEntry(j30Entry) : null;
        Check(j30Entry != null && j30Entry.OrigSignatureState == "NotSigned" && j30Clone.OrigSignatureState == "NotSigned",
         "patcher-sig: Apply persists OrigSignatureState in PatchJournalEntry and CloneEntry preserves it");
       }

       // 31. agy 1.5.30+ rule (agy-cli-eligibility-1530-x64): all 4 verified sites scan, dry-run, apply, re-scan, restore.
       {
        string fx31 = Path.Combine(root, "fx31-agy1530");
        string v31 = Path.Combine(root, "v31-agy1530");
        string p31 = Path.Combine(root, "p31-agy1530");
        Directory.CreateDirectory(Path.Combine(fx31, "agy", "bin"));
        string agy31Path = Path.Combine(fx31, "agy", "bin", "agy.exe");
        string agy31VerPath = Path.Combine(fx31, "agy", "bin", "agy.version.json");
        var payload31 = new List<byte>();
        // Site 1: checkConsumerPlanEligibility
        payload31.AddRange(new byte[] { 0x48, 0x85, 0xC0, 0x0F, 0x85, 0xFC, 0x02, 0x00, 0x00, 0x48, 0x85, 0xC9, 0x0F, 0x84, 0xEB, 0x02, 0x00, 0x00, 0x80, 0x79, 0x08, 0x00, 0x0F, 0x85, 0xE1, 0x02, 0x00, 0x00, 0x48, 0x8B, 0x94, 0x24 });
        payload31.AddRange(new byte[] { 0x90, 0x90, 0x90, 0x90 });
        // Site 2: handleAuthResult.func1
        payload31.AddRange(new byte[] { 0x48, 0x85, 0xC9, 0x0F, 0x84, 0xD0, 0x01, 0x00, 0x00, 0x80, 0x79, 0x08, 0x00, 0x0F, 0x85, 0xC6, 0x01, 0x00, 0x00, 0x48, 0x89, 0xC8, 0xE8 });
        payload31.AddRange(new byte[] { 0x90, 0x90, 0x90, 0x90 });
        // Site 3: PersonalAuthValidator.Validate (disp32)
        payload31.AddRange(new byte[] { 0x80, 0x78, 0x08, 0x00, 0x74, 0x47, 0x48, 0x8B, 0x94, 0x24, 0x90, 0x00, 0x00, 0x00, 0x48, 0x89, 0x50, 0x60, 0x48, 0x8B, 0x94, 0x24, 0x98, 0x00, 0x00, 0x00, 0x48, 0x89, 0x50, 0x68 });
        payload31.AddRange(new byte[] { 0x90, 0x90, 0x90, 0x90 });
        // Site 4: checkFreeTierEligibility (1.5.30 loop tail)
        payload31.AddRange(new byte[] { 0x48, 0x89, 0x48, 0x10, 0x48, 0x8D, 0x0D, 0x65, 0x98, 0xF6, 0x0B, 0x48, 0x89, 0x48, 0x48, 0x48, 0x89, 0x50, 0x50, 0xC9, 0xC3, 0x49, 0xFF, 0xC1, 0x4D, 0x39, 0xC1 });
        byte[] agyPe31 = new byte[0x100 + payload31.Count + 0x40];
        agyPe31[0] = 0x4D; agyPe31[1] = 0x5A; BitConverter.GetBytes(0x80).CopyTo(agyPe31, 0x3C);
        agyPe31[0x80] = 0x50; agyPe31[0x81] = 0x45; BitConverter.GetBytes((ushort)0x8664).CopyTo(agyPe31, 0x84);
        Buffer.BlockCopy(payload31.ToArray(), 0, agyPe31, 0x100, payload31.Count);
        File.WriteAllBytes(agy31Path, agyPe31);
        File.WriteAllText(agy31VerPath, "{\"version\":\"1.5.30\"}");

        var scanOpts31 = new PatchScanOptions { FixtureRoot = fx31, VaultRoot = v31, PendingRoot = p31, IncludeHostPaths = false };
        var execOpts31 = new PatchExecutionOptions { FixtureRoot = fx31, VaultRoot = v31, PendingRoot = p31, IncludeHostPaths = false, AllowElevation = false };
        var st31Before = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOpts31);
        Check(st31Before.State == PatchState.Unpatched && st31Before.CanApply &&
              st31Before.AvailableRules.Any(r => r.RuleId == "agy-cli-eligibility-1530-x64" && r.Compatible),
         "agy-1530: ScanTarget detects Unpatched and compatible agy-cli-eligibility-1530-x64 rule");

        var dry31 = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, execOpts31);
        Check(dry31.Success && dry31.RuleId == "agy-cli-eligibility-1530-x64" && dry31.Hunks.Length == 4,
         "agy-1530: dry-run auto-selects agy-cli-eligibility-1530-x64 with 4 hunks");

        var apply31 = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1530-x64", st31Before.CurrentSha256, execOpts31);
        var st31After = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOpts31);
        Check(apply31.Success && st31After.State == PatchState.Patched && st31After.CanRestore && st31After.ActiveRuleId == "agy-cli-eligibility-1530-x64",
         "agy-1530: Apply succeeds and re-scan reports Patched with restore available");

        var restore31 = PatchExecutor.Restore(PatchTargetId.CliAgy, execOpts31);
        var st31Restored = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOpts31);
        Check(restore31.Success && st31Restored.State == PatchState.Unpatched &&
              string.Equals(st31Restored.CurrentSha256, st31Before.CurrentSha256, StringComparison.OrdinalIgnoreCase),
         "agy-1530: Restore returns exact original SHA-256");

        // 32. 1.2.3 Future-proofing: generalized 2.40.0+ / 1.5.30+ per-site variants (positive + negative) and IDE regex.
        {
         byte[] BuildPe64(params byte[][] chunks) {
          int bodyLen = chunks.Sum(c => c.Length + 4);
          byte[] pe = new byte[0x100 + bodyLen];
          pe[0] = 0x4D; pe[1] = 0x5A;
          BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
          pe[0x80] = 0x50; pe[0x81] = 0x45;
          BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, 0x84);
          int off = 0x100;
          foreach (var ch in chunks) {
           Buffer.BlockCopy(ch, 0, pe, off, ch.Length);
           off += ch.Length;
           pe[off++] = 0x90; pe[off++] = 0x90; pe[off++] = 0xCC; pe[off++] = 0xCC;
          }
          return pe;
         }

         var ls240Rule = PatchRuleCatalog.BuiltIn.Find("antigravity-ls-region-240-x64");
         // Shifted jump + shifted stack offsets (disp32), RCX variant, RDX variant, disp8-rax variant, mixed disp8/disp32 variants.
         byte[] lsShiftedDisp32 = Convert.FromHexString("80780800745A488B8C24B000000048894860488B9424B800000048895068");
         byte[] lsDisp32Rcx = Convert.FromHexString("80790800742B488B9424A000000048895160488B9424A800000048895168");
         byte[] lsDisp32Rdx = Convert.FromHexString("807A08007433488B8C24C000000048894A60488B8C24C800000048894A68");
         byte[] lsDisp8Rax = Convert.FromHexString("807808007441488B54246848895060488B54247048895068");
         byte[] lsMixedDisp = Convert.FromHexString("807808007449488B54247848895060488B94248000000048895068");

         var evShift = PatchRuleEvaluator.Evaluate(ls240Rule, BuildPe64(lsShiftedDisp32), "2.42.0");
         var evRcx = PatchRuleEvaluator.Evaluate(ls240Rule, BuildPe64(lsDisp32Rcx), "2.45.0");
         var evRdx = PatchRuleEvaluator.Evaluate(ls240Rule, BuildPe64(lsDisp32Rdx), "2.45.0");
         var evDisp8 = PatchRuleEvaluator.Evaluate(ls240Rule, BuildPe64(lsDisp8Rax), "2.41.0");
         var evMixed = PatchRuleEvaluator.Evaluate(ls240Rule, BuildPe64(lsMixedDisp), "2.41.0");
         Check(evShift.Compatible && PatchRuleEvaluator.Evaluate(ls240Rule, evShift.PredictedBytes, "2.42.0").IsAlreadyPatched &&
               evRcx.Compatible && evRcx.Hunks[0].PatchedPreview.StartsWith("C6 41 08 01", StringComparison.Ordinal) &&
               PatchRuleEvaluator.Evaluate(ls240Rule, evRcx.PredictedBytes, "2.45.0").IsAlreadyPatched &&
               evRdx.Compatible && evRdx.Hunks[0].PatchedPreview.StartsWith("C6 42 08 01", StringComparison.Ordinal) &&
               PatchRuleEvaluator.Evaluate(ls240Rule, evRdx.PredictedBytes, "2.45.0").IsAlreadyPatched &&
               evDisp8.Compatible && PatchRuleEvaluator.Evaluate(ls240Rule, evDisp8.PredictedBytes, "2.41.0").IsAlreadyPatched &&
               evMixed.Compatible && PatchRuleEvaluator.Evaluate(ls240Rule, evMixed.PredictedBytes, "2.41.0").IsAlreadyPatched,
          "123-FP: ls-240+ generalized masks and RAX/RCX/RDX/disp8/disp32 variants apply cleanly and recognize patched state");

         // Negative: 0 matches, 2 matches across two different variants, unknown version.
         var evZero = PatchRuleEvaluator.Evaluate(ls240Rule, BuildPe64(new byte[32]), "2.42.0");
         var evTwoVariants = PatchRuleEvaluator.Evaluate(ls240Rule, BuildPe64(lsShiftedDisp32, lsDisp32Rcx), "2.42.0");
         var evNoVer = PatchRuleEvaluator.Evaluate(ls240Rule, BuildPe64(lsDisp32Rcx), null);
         Check(!evZero.Compatible && evZero.ReasonCode == PatcherCodes.NoVerifiedRuleForBuild &&
               !evTwoVariants.Compatible && evTwoVariants.ReasonCode == PatcherCodes.AmbiguousMatch &&
               !evNoVer.Compatible && evNoVer.ReasonCode == PatcherCodes.UnknownVersion,
          "123-FP: ls-240+ fails closed on 0 matches, cross-variant duplicate (AmbiguousMatch), and unknown version");

         // agy-1530+ shifted register & alternative variants + partial patch & duplicate negatives.
         var agy1530Rule = PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-1530-x64");
         byte[] altSite1 = Convert.FromHexString("4885C90F85112233444885C00F8455667788807808000F8599AABBCC488B5424"); // rax-stack
         byte[] altSite2Exact = Convert.FromHexString("4885C00F8411223344807808000F85556677884889D8E8"); // rax-call (48 89 ?? E8)
         byte[] altSite3 = lsDisp32Rcx;
         byte[] altSite4 = Convert.FromHexString("48894810488D0D112233444889484848895050C9C331C0C9C3"); // return-nil
         byte[] peAgyAlt = BuildPe64(altSite1, altSite2Exact, altSite3, altSite4);
         var evAgyAlt = PatchRuleEvaluator.Evaluate(agy1530Rule, peAgyAlt, "1.6.2");
         Check(evAgyAlt.Compatible && evAgyAlt.Edits.Length == 4 &&
               PatchRuleEvaluator.Evaluate(agy1530Rule, evAgyAlt.PredictedBytes, "1.6.2").IsAlreadyPatched,
          "123-FP: agy-1530+ alternative register/loop variants match uniquely on future 1.6.2 and detect patched state");

         // Partial patch (2 of 4 sites patched): must report IsPartial and fail closed!
         byte[] peAgyPartial = (byte[])peAgyAlt.Clone();
         Buffer.BlockCopy(evAgyAlt.Edits[0].ReplacementBytes, 0, peAgyPartial, evAgyAlt.Edits[0].Offset, evAgyAlt.Edits[0].ReplacementBytes.Length);
         Buffer.BlockCopy(evAgyAlt.Edits[1].ReplacementBytes, 0, peAgyPartial, evAgyAlt.Edits[1].Offset, evAgyAlt.Edits[1].ReplacementBytes.Length);
         var evAgyPart = PatchRuleEvaluator.Evaluate(agy1530Rule, peAgyPartial, "1.6.2");
         var evAgyDup = PatchRuleEvaluator.Evaluate(agy1530Rule, BuildPe64(altSite1, altSite1, altSite2Exact, altSite3, altSite4), "1.6.2");
         Check(!evAgyPart.Compatible && evAgyPart.IsPartial && evAgyPart.ReasonCode == PatcherCodes.PartialPatchDetected &&
               !evAgyDup.Compatible && evAgyDup.ReasonCode == PatcherCodes.AmbiguousMatch,
          "123-FP: agy-1530+ rejects partial patch (PartialPatchDetected) and duplicate site (AmbiguousMatch)");

         // Antigravity IDE regex resilience (whitespace + minified identifier chains + PatchedMarkerRegex).
         var ideRule = PatchRuleCatalog.BuiltIn.Find("antigravity-ide-region-js");
         byte[] ideVarBytes = Encoding.UTF8.GetBytes("function f(){return resetIsTierGCPTos() , a.b._cfg.isGoogleInternal;}");
         var evIdeVar = PatchRuleEvaluator.Evaluate(ideRule, ideVarBytes, "2.15.0");
         byte[] idePatchedSpaced = Encoding.UTF8.GetBytes("function f(){return resetIsTierGCPTos() , true;}");
         Check(evIdeVar.Compatible && Encoding.UTF8.GetString(evIdeVar.PredictedBytes).Contains("resetIsTierGCPTos(),true") &&
               PatchRuleEvaluator.Evaluate(ideRule, evIdeVar.PredictedBytes, "2.15.0").IsAlreadyPatched &&
               PatchRuleEvaluator.Evaluate(ideRule, idePatchedSpaced, "2.15.0").IsAlreadyPatched,
          "123-FP: IDE main.js regex handles whitespace/identifier variations and PatchedMarkerRegex cleanly");
        }

        // 32b. AGDNS 1.2.4.1: resilient patcher for Antigravity 2.40+/2.41+, Antigravity IDE, and CLI (agy) 1.5.30+/1.5.31+.
        {
         var lsFtRule = PatchRuleCatalog.BuiltIn.Find("antigravity-ls-region-241-x64");
         var lsFieldRule = PatchRuleCatalog.BuiltIn.Find("antigravity-ls-field-rename");
         var agyFullRule = PatchRuleCatalog.BuiltIn.Find("agy-cli-region-1530-x64");
         var agyFieldRule = PatchRuleCatalog.BuiltIn.Find("agy-cli-field-rename");
         var ideFallbackRule = PatchRuleCatalog.BuiltIn.Find("antigravity-ide-ineligible-js");
         Check(lsFtRule != null && lsFieldRule != null && agyFullRule != null && agyFieldRule != null && ideFallbackRule != null,
          "1241-resilient: all primary and fallback rules are registered for Antigravity, IDE and CLI");

         // Validator must reject duplicate identical variant signatures so copy-paste bugs fail at build/test time.
         var dupVariantRule = new PatchRule(
          "dup-var-check", PatchTargetId.Antigravity, "DupVar", "DupVar", "2.40.0", null,
          PatchKind.BinaryFixedLength,
          ImmutableArray.Create(new PatchByteSite(
           "s1", "80 78 08 00 74 ?? 48 8B ?? 24 ?? 48 89 ?? 60", 0, "80 78 08 00 74 ??", "C6 40 08 01 90 90", false, "x64",
           ImmutableArray.Create(
            new PatchByteSiteVariant("v1", "80 78 08 00 74 ?? 48 8B ?? 24 ?? 48 89 ?? 60", 0, "80 78 08 00 74 ??", "C6 40 08 01 90 90", "x64")))),
          ImmutableArray<PatchTextReplacement>.Empty);
         Check(!PatchRuleCatalog.ValidateRule(dupVariantRule, out string dupErr) && dupErr.Contains("duplicate pattern signature"),
          "1241-resilient: ValidateRule rejects duplicate byte-site variant signatures");

         if (lsFtRule != null && lsFieldRule != null && agyFullRule != null && agyFieldRule != null && ideFallbackRule != null) {
          byte[] BuildPeArch(ushort machine, params byte[][] chunks) {
           int bodyLen = chunks.Sum(c => c.Length + 4);
           byte[] pe = new byte[0x100 + bodyLen];
           pe[0] = 0x4D; pe[1] = 0x5A;
           BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
           pe[0x80] = 0x50; pe[0x81] = 0x45;
           BitConverter.GetBytes(machine).CopyTo(pe, 0x84);
           int off = 0x100;
           foreach (var ch in chunks) {
            Buffer.BlockCopy(ch, 0, pe, off, ch.Length);
            off += ch.Length;
            pe[off++] = 0x90; pe[off++] = 0x90; pe[off++] = 0xCC; pe[off++] = 0xCC;
           }
           return pe;
          }
          byte[] BuildPe64Ft(params byte[][] chunks) => BuildPeArch(0x8664, chunks);

          // Real ls 2.41.1 bytes: Validate + checkFreeTier + unified sentinel + protobuf/JSON ineligible literals.
          byte[] lsValidate241 = Convert.FromHexString("807808007447488B94248800000048895060488B94249000000048895068");
          byte[] lsValidateDisp8Disp32 = Convert.FromHexString("807808007447488B54247848895060488B94249000000048895068");
          byte[] lsValidateDisp32Disp8 = Convert.FromHexString("807808007447488B94248800000048895060488B54247848895068");
          byte[] lsFreeTier241 = Convert.FromHexString("48894810488D0DBDD974094889484848895050C9C349FFC14D39C1");
          byte[] lsSentinel241 = Convert.FromHexString("488D0552246509E8254CBCFDC6809800000001488D0D27EE74094889484883");
          byte[] lsSentinelRdx = Convert.FromHexString("488D0552246509E8254CBCFDC6809800000001488D1527EE74094889504883");
          byte[] lsSentinelRbx = Convert.FromHexString("488D0552246509E8254CBCFDC6809800000001488D1D27EE74094889584883");
          byte[] lsField241 = Encoding.ASCII.GetBytes("xxineligibleyyineligible_tierszz");
          byte[] pe241 = BuildPe64Ft(lsValidate241, lsFreeTier241, lsSentinel241, lsField241);

          var ev241 = PatchRuleEvaluator.Evaluate(lsFtRule, pe241, "2.41.1");
          Check(ev241.Compatible && ev241.Edits.Length == 5 &&
                PatchRuleEvaluator.Evaluate(lsFtRule, ev241.PredictedBytes, "2.41.1").IsAlreadyPatched,
           "1241-ls: 2.41.1 Validate+checkFreeTier+sentinel+2 field renames match uniquely, apply cleanly and recognize patched state");
          // Verify fixed disp8-disp32-rax, disp32-disp8-rax, and sentinel lea-rdx / lea-rbx variants match without ambiguity!
          Check(PatchRuleEvaluator.Evaluate(lsFtRule, BuildPe64Ft(lsValidateDisp8Disp32, lsFreeTier241, lsSentinelRdx, lsField241), "2.42.0").Compatible &&
                PatchRuleEvaluator.Evaluate(lsFtRule, BuildPe64Ft(lsValidateDisp32Disp8, lsFreeTier241, lsSentinelRbx, lsField241), "2.42.0").Compatible,
           "1241-ls: disp8-disp32-rax, disp32-disp8-rax and sentinel lea-rdx/lea-rbx variants match cleanly");
          Check(!PatchRuleEvaluator.Evaluate(lsFtRule, pe241, "2.39.0").Compatible &&
                PatchRuleEvaluator.Evaluate(lsFtRule, pe241, "2.40.0").Compatible &&
                PatchRuleEvaluator.Evaluate(lsFtRule, pe241, "2.41.1").Compatible &&
                !PatchRuleEvaluator.Evaluate(lsFtRule, pe241, null).Compatible &&
                !PatchRuleEvaluator.Evaluate(lsFtRule, BuildPe64Ft(lsValidate241, lsFreeTier241, lsFreeTier241), "2.41.1").Compatible,
           "1241-ls: version gate 2.40.0+ (rejects 2.39/unknown) and duplicate free-tier site fails closed");

          // Partial patch checks: 1-site, 2-site, and 3-site code-only patches all fail closed for 241 rule.
          byte[] pePartial = (byte[])pe241.Clone();
          Buffer.BlockCopy(ev241.Edits[0].ReplacementBytes, 0, pePartial, ev241.Edits[0].Offset, ev241.Edits[0].ReplacementBytes.Length);
          var evPartial = PatchRuleEvaluator.Evaluate(lsFtRule, pePartial, "2.41.1");
          byte[] pePartial2 = (byte[])pe241.Clone();
          Buffer.BlockCopy(ev241.Edits[0].ReplacementBytes, 0, pePartial2, ev241.Edits[0].Offset, ev241.Edits[0].ReplacementBytes.Length);
          Buffer.BlockCopy(ev241.Edits[1].ReplacementBytes, 0, pePartial2, ev241.Edits[1].Offset, ev241.Edits[1].ReplacementBytes.Length);
          var evPartial2 = PatchRuleEvaluator.Evaluate(lsFtRule, pePartial2, "2.41.1");
          byte[] pePartial3 = (byte[])pe241.Clone();
          foreach (var e in ev241.Edits.Where(e => e.SiteId != "ls-ineligible-field-x64"))
           Buffer.BlockCopy(e.ReplacementBytes, 0, pePartial3, e.Offset, e.ReplacementBytes.Length);
          var evPartial3 = PatchRuleEvaluator.Evaluate(lsFtRule, pePartial3, "2.41.1");
          Check(!evPartial.Compatible && evPartial.IsPartial && evPartial.ReasonCode == PatcherCodes.PartialPatchDetected &&
                !evPartial2.Compatible && evPartial2.IsPartial && evPartial2.ReasonCode == PatcherCodes.PartialPatchDetected &&
                !evPartial3.Compatible && evPartial3.IsPartial && evPartial3.ReasonCode == PatcherCodes.PartialPatchDetected,
           "1241-ls: 1-site, 2-site and 3-site partial patches all report PartialPatchDetected under 241 rule");

          // Clean-room field rename verification: "ineligible" -> "agdnsfield", architecture-independent (x64 & arm64).
          Check(lsFieldRule.IsFallback && lsFtRule.ByteSites.Any(s => s.SiteId == "ls-ineligible-field-x64" && s.AllowMultiple) &&
                lsFieldRule.ByteSites.Length == 1 && lsFieldRule.ByteSites[0].AllowMultiple && lsFieldRule.ByteSites[0].Architecture == "any" &&
                Encoding.ASCII.GetString(Convert.FromHexString(lsFieldRule.ByteSites[0].ExpectedOriginalHex.Replace(" ", ""))) == "ineligible" &&
                Encoding.ASCII.GetString(Convert.FromHexString(lsFieldRule.ByteSites[0].ReplacementHex.Replace(" ", ""))) == "agdnsfield",
           "1241-field: universal fallback rule decodes to clean-room ineligible -> agdnsfield with AllowMultiple and Architecture=any");
          var evField = PatchRuleEvaluator.Evaluate(lsFieldRule, pe241, "2.41.1");
          string fieldPred = Encoding.ASCII.GetString(evField.PredictedBytes ?? Array.Empty<byte>());
          var evFieldArm = PatchRuleEvaluator.Evaluate(lsFieldRule, BuildPeArch(0xAA64, lsField241), "2.45.0");
          Check(evField.Compatible && evField.Edits.Length == 2 &&
                !fieldPred.Contains("ineligible") && fieldPred.Split(new[] { "agdnsfield" }, StringSplitOptions.None).Length - 1 == 2 &&
                PatchRuleEvaluator.Evaluate(lsFieldRule, evField.PredictedBytes, "2.41.1").IsAlreadyPatched &&
                evFieldArm.Compatible && evFieldArm.Edits.Length == 2 &&
                PatchRuleEvaluator.Evaluate(lsFieldRule, evFieldArm.PredictedBytes, "2.45.0").IsAlreadyPatched,
           "1241-field: fallback rule renames every ineligible occurrence on both x64 and arm64 and recognizes patched state");

          // End-to-end 2.41.1 fixture: auto-select 241, apply, restore, AND legacy 1.2.4 upgrade detection!
          string fx34 = Path.Combine(root, "fx34-ls241");
          string v34 = Path.Combine(root, "v34-ls241");
          string ls34Path = Path.Combine(fx34, "Antigravity", "resources", "bin", "language_server.exe");
          string asar34Path = Path.Combine(fx34, "Antigravity", "resources", "app.asar");
          Directory.CreateDirectory(Path.GetDirectoryName(ls34Path));
          File.WriteAllBytes(ls34Path, pe241);
          File.WriteAllBytes(asar34Path, BuildSyntheticAsar(new Dictionary<string, byte[]> {
           ["package.json"] = Encoding.UTF8.GetBytes("{\"name\":\"antigravity\",\"version\":\"2.41.1\"}")
          }));
          var scanOpts34 = new PatchScanOptions { FixtureRoot = fx34, VaultRoot = v34, IncludeHostPaths = false };
          var execOpts34 = new PatchExecutionOptions { FixtureRoot = fx34, VaultRoot = v34, IncludeHostPaths = false, AllowElevation = false };

          // Simulate a 1.2.4-patched install (legacy antigravity-ls-region-240-x64 applied): MUST flag RecoveryNeeded (CanRestore=true), NOT green Patched!
          var legacy124Apply = PatchExecutor.Apply(PatchTargetId.Antigravity, "antigravity-ls-region-240-x64", null, execOpts34);
          var stAfterLegacy124 = PatchScanner.ScanTarget(PatchTargetId.Antigravity, scanOpts34);
          var directUpgradeRefused = PatchExecutor.Apply(PatchTargetId.Antigravity, "antigravity-ls-region-241-x64", null, execOpts34);
          var restoreLegacy124 = PatchExecutor.Restore(PatchTargetId.Antigravity, execOpts34);
          Check(legacy124Apply.Success &&
                stAfterLegacy124.State == PatchState.RecoveryNeeded && stAfterLegacy124.CanRestore && !stAfterLegacy124.CanApply &&
                stAfterLegacy124.ReasonCode == PatcherCodes.PartialPatchDetected &&
                !directUpgradeRefused.Success && directUpgradeRefused.ReasonCode == PatcherCodes.PartialPatchDetected &&
                restoreLegacy124.Success && File.ReadAllBytes(ls34Path).SequenceEqual(pe241),
           "1241-upgrade: 1.2.4-patched ls 2.41.1 is flagged RecoveryNeeded (never masked as green Patched) and restores cleanly");

          // Now fresh scan -> auto-select 241 -> apply -> Patched -> restore!
          var st34 = PatchScanner.ScanTarget(PatchTargetId.Antigravity, scanOpts34);
          var dry34 = PatchExecutor.PreviewDryRun(PatchTargetId.Antigravity, null, execOpts34);
          var apply34 = PatchExecutor.Apply(PatchTargetId.Antigravity, "antigravity-ls-region-241-x64", st34.CurrentSha256, execOpts34);
          var st34After = PatchScanner.ScanTarget(PatchTargetId.Antigravity, scanOpts34);
          var restore34 = PatchExecutor.Restore(PatchTargetId.Antigravity, execOpts34);
          Check(st34.State == PatchState.Unpatched && st34.CanApply &&
                dry34.Success && dry34.RuleId == "antigravity-ls-region-241-x64" && dry34.Hunks.Length == 5 &&
                apply34.Success && st34After.State == PatchState.Patched && st34After.ActiveRuleId == "antigravity-ls-region-241-x64" &&
                restore34.Success && File.ReadAllBytes(ls34Path).SequenceEqual(pe241),
           "1241-ls: 2.41.1 fixture auto-selects 241 (5 hunks), applies, scans Patched, and restores byte-exact");

          // Corrupted half-patched binaries (2 of 3 code sites patched, OR only checkFreeTier patched leaving Validate unpatched, no journal)
          // MUST NOT be masked as ExternalPatch or Unpatched by legacy 240 or fallback field-rename rules!
          File.WriteAllBytes(ls34Path, pePartial2);
          var stCorruptHalf = PatchScanner.ScanTarget(PatchTargetId.Antigravity, scanOpts34);
          byte[] pePartialFreeTierOnly = (byte[])pe241.Clone();
          Buffer.BlockCopy(ev241.Edits[1].ReplacementBytes, 0, pePartialFreeTierOnly, ev241.Edits[1].Offset, ev241.Edits[1].ReplacementBytes.Length);
          File.WriteAllBytes(ls34Path, pePartialFreeTierOnly);
          var stCorruptFreeTierOnly = PatchScanner.ScanTarget(PatchTargetId.Antigravity, scanOpts34);
          Check(stCorruptHalf.State == PatchState.StaleAfterUpdate && !stCorruptHalf.CanApply && stCorruptHalf.ReasonCode == PatcherCodes.PartialPatchDetected &&
                stCorruptFreeTierOnly.State == PatchState.StaleAfterUpdate && !stCorruptFreeTierOnly.CanApply && stCorruptFreeTierOnly.ReasonCode == PatcherCodes.PartialPatchDetected,
           "1241-safety: corrupted half-patched binaries are rejected (PartialPatchDetected), never masked by legacy or fallback rules");

          // Future Antigravity 2.45.0 build where checkFreeTier/sentinel drifted (even if legacy 240 Validate still matches!)
          // -> auto-selects universal antigravity-ls-field-rename (NOT broken legacy 240!), applies, and scans Patched!
          byte[] pe245Drift = BuildPe64Ft(lsValidate241, lsField241);
          File.WriteAllBytes(ls34Path, pe245Drift);
          File.WriteAllBytes(asar34Path, BuildSyntheticAsar(new Dictionary<string, byte[]> {
           ["package.json"] = Encoding.UTF8.GetBytes("{\"name\":\"antigravity\",\"version\":\"2.45.0\"}")
          }));
          var st245 = PatchScanner.ScanTarget(PatchTargetId.Antigravity, scanOpts34);
          var dry245 = PatchExecutor.PreviewDryRun(PatchTargetId.Antigravity, null, execOpts34);
          var apply245 = PatchExecutor.Apply(PatchTargetId.Antigravity, dry245.RuleId, st245.CurrentSha256, execOpts34);
          var st245After = PatchScanner.ScanTarget(PatchTargetId.Antigravity, scanOpts34);
          var restore245 = PatchExecutor.Restore(PatchTargetId.Antigravity, execOpts34);
          Check(st245.State == PatchState.Unpatched && dry245.Success && dry245.RuleId == "antigravity-ls-field-rename" && dry245.Hunks.Length == 2 &&
                apply245.Success && apply245.ResultingState == PatchState.PartialPatched && apply245.ReasonCode == PatcherCodes.PartialPatchApplied &&
                st245After.State == PatchState.PartialPatched && st245After.ReasonCode == PatcherCodes.PartialPatchApplied && st245After.CanRestore && st245After.ActiveRuleId == "antigravity-ls-field-rename" &&
                restore245.Success && File.ReadAllBytes(ls34Path).SequenceEqual(pe245Drift),
           "1241-future (R-P1): drifted 2.45.0 auto-selects universal field-rename ahead of legacy 240, applies as partial success, scans PartialPatched, and restores");

          // Globbed ARM64 language_server_windows_arm64.exe discovery + universal field-rename end-to-end!
          string fxArm = Path.Combine(root, "fx34-ls-arm64");
          string vArm = Path.Combine(root, "v34-ls-arm64");
          string lsArmPath = Path.Combine(fxArm, "Antigravity", "resources", "bin", "language_server_windows_arm64.exe");
          Directory.CreateDirectory(Path.GetDirectoryName(lsArmPath));
          File.WriteAllBytes(lsArmPath, BuildPeArch(0xAA64, lsField241));
          File.WriteAllBytes(Path.Combine(fxArm, "Antigravity", "resources", "app.asar"), BuildSyntheticAsar(new Dictionary<string, byte[]> {
           ["package.json"] = Encoding.UTF8.GetBytes("{\"name\":\"antigravity\",\"version\":\"2.46.0\"}")
          }));
          var stArm = PatchScanner.ScanTarget(PatchTargetId.Antigravity, new PatchScanOptions { FixtureRoot = fxArm, VaultRoot = vArm, IncludeHostPaths = false });
          var dryArm = PatchExecutor.PreviewDryRun(PatchTargetId.Antigravity, null, new PatchExecutionOptions { FixtureRoot = fxArm, VaultRoot = vArm, IncludeHostPaths = false, AllowElevation = false });
          Check(stArm.State == PatchState.Unpatched && string.Equals(stArm.TargetPath, lsArmPath, StringComparison.OrdinalIgnoreCase) &&
                stArm.Architecture == "arm64" && dryArm.Success && dryArm.RuleId == "antigravity-ls-field-rename",
           "1241-arm64: globbed language_server_windows_arm64.exe discovered and matched by universal field-rename fallback");

          // CLI (agy) 1.5.31 full 6-site rule + universal fallback + 1.2.4 upgrade detection on twin copies + Admin-mode fallback!
          byte[] agySite1 = Convert.FromHexString("4885C00F85112233444885C90F8455667788807908000F8599AABBCC488B5424");
          byte[] agySite2 = Convert.FromHexString("4885C90F8411223344807908000F85556677884889D8E8");
          byte[] peAgyFull = BuildPe64Ft(agySite1, agySite2, lsValidate241, lsFreeTier241, lsSentinel241, lsField241);
          string fxAgy31 = Path.Combine(root, "fx34-agy1531");
          string vAgy31 = Path.Combine(root, "v34-agy1531");
          string agyHub = Path.Combine(fxAgy31, ".gemini", "bin", "agy.exe");
          string agyCli = Path.Combine(fxAgy31, "agy", "bin", "agy.exe");
          Directory.CreateDirectory(Path.GetDirectoryName(agyHub));
          Directory.CreateDirectory(Path.GetDirectoryName(agyCli));
          File.WriteAllBytes(agyHub, peAgyFull);
          File.WriteAllBytes(agyCli, peAgyFull);
          File.WriteAllText(Path.Combine(fxAgy31, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.31\"}");
          File.WriteAllText(Path.Combine(fxAgy31, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.31\"}");
          var scanAgy31 = new PatchScanOptions { FixtureRoot = fxAgy31, VaultRoot = vAgy31, IncludeHostPaths = false };
          var execAgy31 = new PatchExecutionOptions { FixtureRoot = fxAgy31, VaultRoot = vAgy31, IncludeHostPaths = false, AllowElevation = false };

          // 1.2.4 legacy 4-site agy patch on BOTH twin copies -> both surface RecoveryNeeded (twin fast-path parity)!
          var apLegAgy = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1530-x64", null, execAgy31);
          var stLegAgy = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanAgy31);
          var rsLegAgy = PatchExecutor.Restore(PatchTargetId.CliAgy, execAgy31);
          Check(apLegAgy.Success &&
                stLegAgy.State == PatchState.RecoveryNeeded && stLegAgy.CanRestore &&
                stLegAgy.AdditionalCopies.Length == 1 && stLegAgy.AdditionalCopies[0].State == PatchState.RecoveryNeeded && stLegAgy.AdditionalCopies[0].CanRestore &&
                rsLegAgy.Success && File.ReadAllBytes(agyHub).SequenceEqual(peAgyFull) && File.ReadAllBytes(agyCli).SequenceEqual(peAgyFull),
           "1241-agy-upgrade: 1.2.4 4-site agy patch flags RecoveryNeeded on both primary and twin copy, restoring both cleanly");

          // Fresh 1.5.31 scan -> auto-selects agy-cli-region-1530-x64 (7 hunks = 5 code + 2 field renames) -> applies to both copies -> Patched!
          var stAgyFull0 = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanAgy31);
          var dryAgyFull = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, execAgy31);
          var apAgyFull = PatchExecutor.Apply(PatchTargetId.CliAgy, dryAgyFull.RuleId, stAgyFull0.CurrentSha256, execAgy31);
          var stAgyFull1 = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanAgy31);
          var rsAgyFull = PatchExecutor.Restore(PatchTargetId.CliAgy, execAgy31);
           Check(stAgyFull0.State == PatchState.Unpatched && dryAgyFull.Success && dryAgyFull.RuleId == "agy-cli-region-1530-x64" && dryAgyFull.Hunks.Length == 7 &&
                 apAgyFull.Success && stAgyFull1.State == PatchState.Patched && stAgyFull1.ActiveRuleId == "agy-cli-region-1530-x64" &&
                 stAgyFull1.AdditionalCopies.All(c => c.State == PatchState.Patched) &&
                 rsAgyFull.Success && File.ReadAllBytes(agyHub).SequenceEqual(peAgyFull),
            "1241-agy: 1.5.31 auto-selects agy-cli-region-1530-x64 (5 code + field rename), syncs twin copy, and restores cleanly");

           // 1.2.5 agy 1.6.4+: 4-byte Go alignment NOP (0F 1F 40 00) before test rcx, rcx in agy-eligibility-x64.
           // Must match agy-cli-region-1530-x64 uniquely (never falling back to field-rename), reject duplicates,
           // sync twin 1.5.30 (primary variant) + 1.6.4 (rcx-nop4 variant) together, handle stale 1.6.1 backup, and restore byte-for-byte.
           byte[] agySite1Nop4 = Convert.FromHexString("4885C00F85090300000F1F40004885C90F84F4020000807908000F85EA020000488B9424");
           byte[] agy164Site2 = Convert.FromHexString("4885C90F84D0010000807908000F85C60100004889C8E8");
           byte[] agy164Site3 = Convert.FromHexString("807808007410488B44241000000048894460488B4C241800000048894C68");
           byte[] agy164Site4 = Convert.FromHexString("48894810488D0D112233444889484848895050C9C331C0C9C3");
           byte[] agy164Site5 = Convert.FromHexString("488D0511223344E855667788C6809800000001488D0D99AABBCC48894848");
           byte[] peAgy164 = BuildPe64Ft(agySite1Nop4, agy164Site2, agy164Site3, agy164Site4, agy164Site5, lsField241);
           var ev164 = PatchRuleEvaluator.Evaluate(agyFullRule, peAgy164, "1.6.4");
           var ev164Dup = PatchRuleEvaluator.Evaluate(agyFullRule, BuildPe64Ft(agySite1Nop4, agySite1Nop4, agy164Site2, agy164Site3, agy164Site4, agy164Site5, lsField241), "1.6.4");
           Check(ev164.Compatible && ev164.Edits.Length == 7 &&
                 PatchRuleEvaluator.Evaluate(agyFullRule, ev164.PredictedBytes, "1.6.4").IsAlreadyPatched &&
                 !ev164Dup.Compatible && ev164Dup.ReasonCode == PatcherCodes.AmbiguousMatch &&
                 agyFieldRule.DisplayName.Length <= 32 && agyFieldRule.DisplayNameEn.Length <= 32 &&
                 lsFieldRule.DisplayName.Length <= 32 && lsFieldRule.DisplayNameEn.Length <= 32,
            "125-AGY-164: rcx-nop4 matches uniquely on agy 1.6.4, rejects duplicate as AmbiguousMatch, and fallback labels stay concise");

           // Verify all canonical Go x86-64 alignment NOP lengths (1..8 bytes) match agy-cli-region-1530-x64 uniquely,
           // and legacy superseded rule agy-cli-eligibility-1530-x64 remains unexpanded.
           string[] goNops = { "90", "6690", "0F1F00", "0F1F4000", "0F1F440000", "660F1F440000", "0F1F8000000000", "0F1F840000000000" };
           bool allNopsPass = true;
           foreach (string nopHex in goNops) {
            byte[] s1 = Convert.FromHexString("4885C00F8509030000" + nopHex + "4885C90F84F4020000807908000F85EA020000488B9424");
            byte[] peN = BuildPe64Ft(s1, agy164Site2, agy164Site3, agy164Site4, agy164Site5, lsField241);
            var evN = PatchRuleEvaluator.Evaluate(agyFullRule, peN, "1.6.9");
            if (!evN.Compatible || evN.Edits.Length != 7 || !PatchRuleEvaluator.Evaluate(agyFullRule, evN.PredictedBytes, "1.6.9").IsAlreadyPatched) {
             allNopsPass = false;
            }
           }
           var legacyAgyRule = PatchRuleCatalog.BuiltIn.Find("agy-cli-eligibility-1530-x64");
           bool legacyClean = legacyAgyRule != null && legacyAgyRule.ByteSites[0].AlternativeSites.All(a => !a.VariantId.StartsWith("rcx-nop", StringComparison.Ordinal));
           Check(allNopsPass && legacyClean,
            "125-AGY-NOPS: Go alignment NOP variants rcx-nop1..nop8 match uniquely on 1.6.x and legacy rule stays clean");

           // De-elevated signed CLI version probe rejects invalid/non-agy/unsigned paths cleanly and rejects null token.
           string dummyNonAgy = Path.Combine(root, "fake-tool.exe");
           File.WriteAllBytes(dummyNonAgy, new byte[] { 0x4D, 0x5A, 0x00, 0x00 });
           string dummyAgyUnsigned = Path.Combine(root, "deelev-test", "agy.exe");
           Directory.CreateDirectory(Path.GetDirectoryName(dummyAgyUnsigned));
           File.WriteAllBytes(dummyAgyUnsigned, new byte[] { 0x4D, 0x5A, 0x00, 0x00 });
           Check(PatchScanner.TryRunDeElevatedSignedCliVersion(null) == null &&
                 PatchScanner.TryRunDeElevatedSignedCliVersion(dummyNonAgy) == null &&
                 PatchScanner.TryRunDeElevatedSignedCliVersion(dummyAgyUnsigned) == null &&
                 !PatchScanner.VerifyTokenIsNonElevatedMedium(IntPtr.Zero, true, true),
            "125-DEELEV: de-elevated probe rejects null, non-agy, unsigned binary, and null token cleanly");

           string fxAgy164 = Path.Combine(root, "fx34-agy-164");
           string vAgy164 = Path.Combine(root, "v34-agy-164");
           string agy164Cli = Path.Combine(fxAgy164, "agy", "bin", "agy.exe");
           string agy164Hub = Path.Combine(fxAgy164, ".gemini", "bin", "agy.exe");
           Directory.CreateDirectory(Path.GetDirectoryName(agy164Cli));
           Directory.CreateDirectory(Path.GetDirectoryName(agy164Hub));
           File.WriteAllBytes(agy164Cli, peAgy164);
           File.WriteAllBytes(agy164Hub, peAgyFull);
           File.WriteAllText(Path.Combine(fxAgy164, "agy", "bin", "agy.version.json"), "{\"version\":\"1.6.4\"}");
           File.WriteAllText(Path.Combine(fxAgy164, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.30\"}");
           // Seed stale 1.6.1 journal entry for primary CLI to mirror real upgrade path.
           var j164 = new PatchJournal(vAgy164, enforceProtectedAcl: false);
           j164.EnsureInitialized();
           byte[] stale161Bytes = new byte[] { 0x4D, 0x5A, 0x01, 0x02 };
           string stale161Sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stale161Bytes));
           j164.StoreBackup(stale161Bytes, stale161Sha);
           var snap164 = j164.ReadSnapshotReadOnly();
           j164.CommitCas(snap164, d => d.Entries.Add(new PatchJournalEntry {
            TargetId = PatchTargetId.CliAgy,
            TargetPath = Path.GetFullPath(agy164Cli),
            RuleId = "agy-cli-region-1530-x64",
            Version = "1.6.1",
            OrigHash = stale161Sha,
            PatchedHash = "AAAA161",
            OrigSize = stale161Bytes.Length,
            Phase = "Patched"
           }));
           var scan164 = new PatchScanOptions { FixtureRoot = fxAgy164, VaultRoot = vAgy164, IncludeHostPaths = false };
           var exec164 = new PatchExecutionOptions { FixtureRoot = fxAgy164, VaultRoot = vAgy164, IncludeHostPaths = false, AllowElevation = false };
           var st164Before = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scan164);
           var dry164 = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, exec164);
           var ap164 = PatchExecutor.Apply(PatchTargetId.CliAgy, dry164.RuleId, st164Before.CurrentSha256, exec164);
           var st164After = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scan164);
           var rs164 = PatchExecutor.Restore(PatchTargetId.CliAgy, exec164);
           Check(st164Before.State == PatchState.Unpatched && st164Before.UpdatedSinceLastPatch && !st164Before.CanRestore &&
                 dry164.Success && dry164.RuleId == "agy-cli-region-1530-x64" && dry164.Hunks.Length == 7 &&
                 ap164.Success && st164After.State == PatchState.Patched && st164After.ActiveRuleId == "agy-cli-region-1530-x64" &&
                 st164After.AdditionalCopies.Length == 1 && st164After.AdditionalCopies[0].State == PatchState.Patched &&
                 rs164.Success && File.ReadAllBytes(agy164Cli).SequenceEqual(peAgy164) && File.ReadAllBytes(agy164Hub).SequenceEqual(peAgyFull),
            "125-AGY-164: upgrades past stale 1.6.1 backup, patches mixed 1.6.4 (rcx-nop4) + 1.5.30 (primary) copies, and restores both byte-for-byte");

          // Future agy 1.6.0 (code drifted, only ineligible literals remain) -> auto-selects agy-cli-field-rename + Admin-mode signed fallback works!
          byte[] peAgyDrift = BuildPe64Ft(lsField241);
          string fxAgyDrift = Path.Combine(root, "fx34-agy-drift");
          string vAgyDrift = Path.Combine(root, "v34-agy-drift");
          string agyDriftPath = Path.Combine(fxAgyDrift, "agy", "bin", "agy.exe");
          Directory.CreateDirectory(Path.GetDirectoryName(agyDriftPath));
          File.WriteAllBytes(agyDriftPath, peAgyDrift);
          File.WriteAllText(Path.Combine(fxAgyDrift, "agy", "bin", "agy.version.json"), "{\"version\":\"1.6.0\"}");
          var scanDrift = new PatchScanOptions { FixtureRoot = fxAgyDrift, VaultRoot = vAgyDrift, IncludeHostPaths = false };
          var execDrift = new PatchExecutionOptions { FixtureRoot = fxAgyDrift, VaultRoot = vAgyDrift, IncludeHostPaths = false, AllowElevation = false };
          var dryDrift = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, execDrift);
          var apDrift = PatchExecutor.Apply(PatchTargetId.CliAgy, dryDrift.RuleId, null, execDrift);
          var stDriftAfter = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanDrift);
          var rsDrift = PatchExecutor.Restore(PatchTargetId.CliAgy, execDrift);
          Check(dryDrift.Success && dryDrift.RuleId == "agy-cli-field-rename" && dryDrift.Hunks.Length == 2 &&
                apDrift.Success && apDrift.ResultingState == PatchState.PartialPatched && stDriftAfter.State == PatchState.PartialPatched && stDriftAfter.CanRestore && stDriftAfter.ActiveRuleId == "agy-cli-field-rename" &&
                rsDrift.Success && File.ReadAllBytes(agyDriftPath).SequenceEqual(peAgyDrift),
           "1241-agy-future (R-P1): drifted agy 1.6.0 auto-selects agy-cli-field-rename, applies as partial success, scans PartialPatched, and restores");

          // Tiered Admin-mode Google LLC fallback: full 6-site agy picks agy-cli-region-1530-x64; drifted agy picks agy-cli-field-rename!
          var prevAdmin2 = PatchScanner.IsAdminOverrideForTests;
          var prevSig2 = PatchScanner.TrustedGoogleSigOverrideForTests;
          try {
           PatchScanner.IsAdminOverrideForTests = () => true;
           PatchScanner.TrustedGoogleSigOverrideForTests = _ => (true, "Google LLC");
           File.Delete(Path.Combine(fxAgyDrift, "agy", "bin", "agy.version.json"));
           var freshUnverOpts = new PatchExecutionOptions { FixtureRoot = fxAgyDrift, VaultRoot = Path.Combine(root, "v34-agy-fresh-unver"), IncludeHostPaths = false, AllowElevation = false };
           var dryAdmDrift = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, freshUnverOpts);
           File.WriteAllBytes(agyDriftPath, peAgyFull);
           var dryAdmFull = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, freshUnverOpts);
           PatchScanner.IsAdminOverrideForTests = () => false;
           var dryNonAdmGoogle = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, freshUnverOpts);
           PatchScanner.TrustedGoogleSigOverrideForTests = _ => (false, null);
           var dryNonAdmUnsigned = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, freshUnverOpts);
           Check(!dryAdmDrift.Success && dryAdmDrift.ReasonCode == PatcherCodes.UnknownVersion &&
                 !dryAdmFull.Success && dryAdmFull.ReasonCode == PatcherCodes.UnknownVersion &&
                 !dryNonAdmGoogle.Success && dryNonAdmGoogle.ReasonCode == PatcherCodes.UnknownVersion &&
                 !dryNonAdmUnsigned.Success && dryNonAdmUnsigned.ReasonCode == PatcherCodes.UnknownVersion,
            "G03 (R-P3): unversioned agy fails closed with UnknownVersion even when signed by Google LLC (Admin + non-admin)");
          } finally {
           PatchScanner.IsAdminOverrideForTests = prevAdmin2;
           PatchScanner.TrustedGoogleSigOverrideForTests = prevSig2;
          }

          // Antigravity IDE fallback rule (antigravity-ide-ineligible-js) when resetIsTierGCPTos() is absent in future builds!
          string fxIdeFb = Path.Combine(root, "fx34-ide-fb");
          string vIdeFb = Path.Combine(root, "v34-ide-fb");
          string ideFbPath = Path.Combine(fxIdeFb, "Antigravity IDE", "resources", "app", "out", "main.js");
          Directory.CreateDirectory(Path.GetDirectoryName(ideFbPath));
          string ideFbSrc = "function check(n){let i='';n?.ineligibleTiers?.forEach(l=>{i=l.reasonMessage});return !i;}";
          File.WriteAllText(ideFbPath, ideFbSrc, new UTF8Encoding(false));
          File.WriteAllText(Path.Combine(fxIdeFb, "Antigravity IDE", "resources", "app", "product.json"), "{\"ideVersion\":\"2.15.0\",\"nameShort\":\"Antigravity IDE\"}");
          var scanIdeFb = new PatchScanOptions { FixtureRoot = fxIdeFb, VaultRoot = vIdeFb, IncludeHostPaths = false };
          var execIdeFb = new PatchExecutionOptions { FixtureRoot = fxIdeFb, VaultRoot = vIdeFb, IncludeHostPaths = false, AllowElevation = false };
          var dryIdeFb = PatchExecutor.PreviewDryRun(PatchTargetId.AntigravityIde, null, execIdeFb);
          var apIdeFb = PatchExecutor.Apply(PatchTargetId.AntigravityIde, dryIdeFb.RuleId, null, execIdeFb);
          string patchedIdeText = File.ReadAllText(ideFbPath);
          var stIdeFbAfter = PatchScanner.ScanTarget(PatchTargetId.AntigravityIde, scanIdeFb);
          var rsIdeFb = PatchExecutor.Restore(PatchTargetId.AntigravityIde, execIdeFb);
          Check(dryIdeFb.Success && dryIdeFb.RuleId == "antigravity-ide-ineligible-js" && dryIdeFb.Hunks.Length == 1 &&
                apIdeFb.Success && apIdeFb.ResultingState == PatchState.PartialPatched && patchedIdeText.Contains(".agdnsfieldTiers") &&
                stIdeFbAfter.State == PatchState.PartialPatched && stIdeFbAfter.CanRestore && stIdeFbAfter.ActiveRuleId == "antigravity-ide-ineligible-js" &&
                rsIdeFb.Success && File.ReadAllText(ideFbPath) == ideFbSrc,
           "1241-ide-fallback (R-P1): future IDE build without resetIsTierGCPTos auto-selects antigravity-ide-ineligible-js, applies as partial success, scans PartialPatched, and restores");

          // Antigravity WSL backend diagnostic signal check.
          var wslEnvSig = Interference.AntigravityWslSignals(k => k == "ANTIGRAVITY_WSL_DISTRO" ? "Ubuntu" : null, "{\"distro\":\"Ubuntu-24.04\"}");
          var wslEmptySig = Interference.AntigravityWslSignals(_ => null, "{\"distro\":\"\"}");
          Check(wslEnvSig.Length == 2 && wslEmptySig.Length == 0,
           "1241-diag: Interference.AntigravityWslSignals detects env var and wsl_state.json cleanly");

          // Adversarial regression 1: catalog rule ordering on disp8/1525-overlapping variants (non-admin + Admin mode).
          File.WriteAllBytes(ls34Path, BuildPe64Ft(lsValidateDisp8Disp32, lsFreeTier241, lsSentinelRdx, lsField241));
          File.WriteAllBytes(asar34Path, BuildSyntheticAsar(new Dictionary<string, byte[]> {
           ["package.json"] = Encoding.UTF8.GetBytes("{\"name\":\"antigravity\",\"version\":\"2.42.0\"}")
          }));
          var dryLsDisp8 = PatchExecutor.PreviewDryRun(PatchTargetId.Antigravity, null, execOpts34);
          File.WriteAllBytes(ls34Path, BuildPe64Ft(lsValidateDisp8Disp32, lsField241));
          File.WriteAllBytes(asar34Path, BuildSyntheticAsar(new Dictionary<string, byte[]> {
           ["package.json"] = Encoding.UTF8.GetBytes("{\"name\":\"antigravity\",\"version\":\"2.45.0\"}")
          }));
          var dryLsDisp8Drift = PatchExecutor.PreviewDryRun(PatchTargetId.Antigravity, null, execOpts34);
          Check(dryLsDisp8.Success && dryLsDisp8.RuleId == "antigravity-ls-region-241-x64" &&
                dryLsDisp8Drift.Success && dryLsDisp8Drift.RuleId == "antigravity-ls-field-rename",
           "1241-order-ls: 2.42+ disp8 full selects 241 and drifted disp8 selects universal field-rename (never pre-2.40 single-site rule)");

          byte[] agySite1Rax = Convert.FromHexString("4885C90F85112233444885C00F8455667788807808000F8599AABBCC488B5424");
          byte[] agyFreeTierRetNil = Convert.FromHexString("48894810488D0D112233444889484848895050C9C331C0C9C3");
          byte[] peAgyOverlap1525 = BuildPe64Ft(agySite1Rax, agySite2, lsValidateDisp8Disp32, agyFreeTierRetNil, lsSentinel241, lsField241);
          byte[] peAgyLegacyWithField = BuildPe64Ft(agySite1, agySite2, lsValidate241, lsFreeTier241, lsField241);
          File.WriteAllBytes(agyDriftPath, peAgyOverlap1525);
          File.WriteAllText(Path.Combine(fxAgyDrift, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.31\"}");
          var dryAgyOverlap = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, execDrift);
          var prevAdmin3 = PatchScanner.IsAdminOverrideForTests;
          var prevSig3 = PatchScanner.TrustedGoogleSigOverrideForTests;
          try {
           PatchScanner.IsAdminOverrideForTests = () => true;
           PatchScanner.TrustedGoogleSigOverrideForTests = _ => (true, "Google LLC");
           File.Delete(Path.Combine(fxAgyDrift, "agy", "bin", "agy.version.json"));
           var dryAdmOverlap = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, execDrift);
           File.WriteAllBytes(agyDriftPath, peAgyLegacyWithField);
           var dryAdmFbOverLeg = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, execDrift);
           Check(dryAgyOverlap.Success && dryAgyOverlap.RuleId == "agy-cli-region-1530-x64" &&
                 !dryAdmOverlap.Success && dryAdmOverlap.ReasonCode == PatcherCodes.UnknownVersion &&
                 !dryAdmFbOverLeg.Success && dryAdmFbOverLeg.ReasonCode == PatcherCodes.UnknownVersion,
            "G03 (R-P3): versioned 1.5.31 selects 6-site rule, while unversioned Admin mode refuses UnknownVersion");
          } finally {
           PatchScanner.IsAdminOverrideForTests = prevAdmin3;
           PatchScanner.TrustedGoogleSigOverrideForTests = prevSig3;
          }

          // Adversarial regression 2: mixed-rule twin copy Apply succeeds when sibling is already Patched with full 6-site rule.
          File.WriteAllBytes(agyHub, peAgyFull);
          File.WriteAllBytes(agyCli, peAgyFull);
          File.WriteAllText(Path.Combine(fxAgy31, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.31\"}");
          File.WriteAllText(Path.Combine(fxAgy31, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.31\"}");
          var apMixInit = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-region-1530-x64", null, execAgy31);
          File.WriteAllBytes(agyCli, peAgyDrift);
          File.WriteAllText(Path.Combine(fxAgy31, "agy", "bin", "agy.version.json"), "{\"version\":\"1.6.0\"}");
          var apMixDrift = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-field-rename", null, execAgy31);
          var stMixAfter = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanAgy31);
          var rsMix = PatchExecutor.Restore(PatchTargetId.CliAgy, execAgy31);
          Check(apMixInit.Success && apMixDrift.Success && apMixDrift.ResultingState == PatchState.PartialPatched && stMixAfter.State == PatchState.PartialPatched &&
                stMixAfter.AdditionalCopies.Length == 1 && stMixAfter.AdditionalCopies[0].State == PatchState.Patched &&
                rsMix.Success && File.ReadAllBytes(agyHub).SequenceEqual(peAgyFull) && File.ReadAllBytes(agyCli).SequenceEqual(peAgyDrift),
           "1241-mixed-twin (R-P1): Apply fallback on drifted primary reports partial success when sibling is already Patched under full rule");

          // Adversarial regression 3: legacy 240 on drifted binary flags RecoveryNeeded (field-rename upgrade), AND
          // a journal-patched fallback whose payload changed (simulated prior 1-site rule revision) flags RecoveryNeeded.
          File.WriteAllBytes(ls34Path, pe245Drift);
          File.WriteAllBytes(asar34Path, BuildSyntheticAsar(new Dictionary<string, byte[]> {
           ["package.json"] = Encoding.UTF8.GetBytes("{\"name\":\"antigravity\",\"version\":\"2.45.0\"}")
          }));
          var apLegDrift = PatchExecutor.Apply(PatchTargetId.Antigravity, "antigravity-ls-region-240-x64", null, execOpts34);
          var stLegDrift = PatchScanner.ScanTarget(PatchTargetId.Antigravity, scanOpts34);
          var rsLegDrift = PatchExecutor.Restore(PatchTargetId.Antigravity, execOpts34);

          string fxRev = Path.Combine(root, "fx34-rev-check");
          string vRev = Path.Combine(root, "v34-rev-check");
          string lsRevPath = Path.Combine(fxRev, "Antigravity", "resources", "bin", "language_server.exe");
          Directory.CreateDirectory(Path.GetDirectoryName(lsRevPath));
          File.WriteAllBytes(lsRevPath, pe245Drift);
          File.WriteAllBytes(Path.Combine(fxRev, "Antigravity", "resources", "app.asar"), BuildSyntheticAsar(new Dictionary<string, byte[]> {
           ["package.json"] = Encoding.UTF8.GetBytes("{\"name\":\"antigravity\",\"version\":\"2.45.0\"}")
          }));
          var oldRevCatalog = new PatchRuleCatalog(new[] {
           new PatchRule(
            Id: "antigravity-ls-field-rename",
            TargetId: PatchTargetId.Antigravity,
            DisplayName: "Old revision",
            Description: "Old revision payload",
            MinVersion: "2.15.0",
            MaxVersion: null,
            Kind: PatchKind.BinaryFixedLength,
            ByteSites: ImmutableArray.Create(
             new PatchByteSite("ls-ineligible-field", "69 6E 65 6C 69 67 69 62 6C 65", 0, "69 6E 65 6C 69 67 69 62 6C 65", "6F 6C 64 70 61 79 6C 6F 61 64", AllowMultiple: true, Architecture: "any")
            ),
            TextReplacements: ImmutableArray<PatchTextReplacement>.Empty,
            RequiresVerifiedBuild: true,
            IsBuiltIn: true,
            IsFallback: true
           )
          });
          var apOldRev = PatchExecutor.Apply(PatchTargetId.Antigravity, "antigravity-ls-field-rename", null,
           new PatchExecutionOptions { FixtureRoot = fxRev, VaultRoot = vRev, IncludeHostPaths = false, AllowElevation = false, Catalog = oldRevCatalog });
          var stOldRevBuiltIn = PatchScanner.ScanTarget(PatchTargetId.Antigravity,
           new PatchScanOptions { FixtureRoot = fxRev, VaultRoot = vRev, IncludeHostPaths = false });
          var apOldRevNoOpRefused = PatchExecutor.Apply(PatchTargetId.Antigravity, "antigravity-ls-field-rename", null,
           new PatchExecutionOptions { FixtureRoot = fxRev, VaultRoot = vRev, IncludeHostPaths = false, AllowElevation = false });
          var rsOldRev = PatchExecutor.Restore(PatchTargetId.Antigravity,
           new PatchExecutionOptions { FixtureRoot = fxRev, VaultRoot = vRev, IncludeHostPaths = false, AllowElevation = false });
          Check(apLegDrift.Success && stLegDrift.State == PatchState.RecoveryNeeded && stLegDrift.CanRestore && rsLegDrift.Success &&
                apOldRev.Success && stOldRevBuiltIn.State == PatchState.RecoveryNeeded && stOldRevBuiltIn.CanRestore && stOldRevBuiltIn.ReasonCode == PatcherCodes.PartialPatchDetected &&
                !apOldRevNoOpRefused.Success && apOldRevNoOpRefused.ReasonCode == PatcherCodes.PartialPatchDetected &&
                rsOldRev.Success && File.ReadAllBytes(lsRevPath).SequenceEqual(pe245Drift),
           "1241-legacy-recovery: legacy 240 on drifted build and superseded 1-site fallback revision both flag RecoveryNeeded and restore cleanly");
         }
        }

        // 33. 1.2.3 Admin-mode signed Google LLC fallback (Scan + DryRun + Apply + Patched scan + Restore; negative unsigned/non-Google/ambiguous).
        {
         string fxAdm = Path.Combine(root, "fx33-admin-fallback");
         string vAdm = Path.Combine(root, "v33-admin-fallback");
         string pAdm = Path.Combine(root, "p33-admin-fallback");
         string agyAdm = Path.Combine(fxAdm, "agy", "bin", "agy.exe");
         Directory.CreateDirectory(Path.GetDirectoryName(agyAdm));
         File.WriteAllBytes(agyAdm, agyPe31); // No agy.version.json, no PE version -> effectiveVer == null!
         var scanOptsAdm = new PatchScanOptions { FixtureRoot = fxAdm, VaultRoot = vAdm, PendingRoot = pAdm, IncludeHostPaths = false };
         var execOptsAdm = new PatchExecutionOptions { FixtureRoot = fxAdm, VaultRoot = vAdm, PendingRoot = pAdm, IncludeHostPaths = false, AllowElevation = false };
         var prevAdminOv = PatchScanner.IsAdminOverrideForTests;
         var prevSigOv = PatchScanner.TrustedGoogleSigOverrideForTests;
         try {
          PatchScanner.IsAdminOverrideForTests = () => true;
          // Negative 1: unsigned binary must fail closed under Admin.
          PatchScanner.TrustedGoogleSigOverrideForTests = _ => (false, null);
          var stUnsigned = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOptsAdm);
          Check(stUnsigned.State == PatchState.IncompatibleVersion && !stUnsigned.CanApply && stUnsigned.ReasonCode == PatcherCodes.UnknownVersion,
           "123-ADMIN: unsigned unversioned agy.exe fails closed in Admin mode");

          // Negative 2: valid signature from non-Google publisher must fail closed under Admin.
          PatchScanner.TrustedGoogleSigOverrideForTests = _ => (true, "Contoso Corp");
          var stOtherPub = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOptsAdm);
          Check(stOtherPub.State == PatchState.IncompatibleVersion && !stOtherPub.CanApply && stOtherPub.ReasonCode == PatcherCodes.UnknownVersion,
           "123-ADMIN: non-Google signed unversioned agy.exe fails closed in Admin mode");

          // G03 / R-P3: unversioned Google LLC signed agy.exe must also fail closed with UnknownVersion for new writes;
          // journal-based restore still works for any previously recorded patch.
          PatchScanner.TrustedGoogleSigOverrideForTests = _ => (true, "Google LLC");
          var stAdmBefore = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOptsAdm);
          var dryAdm = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, execOptsAdm);
          var applyAdmRefused = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1530-x64", stAdmBefore.CurrentSha256, execOptsAdm);
          Check(stAdmBefore.State == PatchState.IncompatibleVersion && !stAdmBefore.CanApply && stAdmBefore.ReasonCode == PatcherCodes.UnknownVersion &&
                !dryAdm.Success && dryAdm.ReasonCode == PatcherCodes.UnknownVersion &&
                !applyAdmRefused.Success && applyAdmRefused.ReasonCode == PatcherCodes.UnknownVersion,
           "G03 (R-P3): Google LLC signed unversioned agy.exe fails closed with UnknownVersion on Scan, DryRun, and Apply");

          // Verify journal-based restore remains possible if version metadata disappears after patching.
          File.WriteAllText(Path.Combine(fxAdm, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.31\"}");
          var stAdmVer = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOptsAdm);
          var applyAdm = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1530-x64", stAdmVer.CurrentSha256, execOptsAdm);
          File.Delete(Path.Combine(fxAdm, "agy", "bin", "agy.version.json"));
          PatchScanner.TrustedGoogleSigOverrideForTests = _ => (false, "Google LLC");
          var stAdmAfter = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOptsAdm);
          Check(applyAdm.Success && stAdmAfter.State == PatchState.Patched && stAdmAfter.CanRestore,
           "G03 (R-P3): journal-verified Patched state stays recognizable after version file removal");
          var restoreAdm = PatchExecutor.Restore(PatchTargetId.CliAgy, execOptsAdm);
          PatchScanner.TrustedGoogleSigOverrideForTests = _ => (true, "Google LLC");
          var stAdmRestored = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanOptsAdm);
          Check(restoreAdm.Success && stAdmRestored.State == PatchState.Unpatched &&
                string.Equals(stAdmRestored.CurrentSha256, stAdmBefore.CurrentSha256, StringComparison.OrdinalIgnoreCase),
           "G03 (R-P3): journal-based Restore returns exact original SHA-256 without relying on signature fallback");
         } finally {
          PatchScanner.IsAdminOverrideForTests = prevAdminOv;
          PatchScanner.TrustedGoogleSigOverrideForTests = prevSigOv;
         }
        }

        // 34. 1.2.3 DeepScanCache invalidation (language switch, additional copy mutation, Apply/Restore, AllowScanCache=false).
        {
         string fxC = Path.Combine(root, "fx34-cache");
         string vC = Path.Combine(root, "v34-cache");
         string pC = Path.Combine(root, "p34-cache");
         string agyC1 = Path.Combine(fxC, ".gemini", "bin", "agy.exe");
         string agyC2 = Path.Combine(fxC, "agy", "bin", "agy.exe");
         Directory.CreateDirectory(Path.GetDirectoryName(agyC1));
         Directory.CreateDirectory(Path.GetDirectoryName(agyC2));
         File.WriteAllBytes(agyC1, agyPe31);
         File.WriteAllText(Path.Combine(fxC, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.30\"}");
         File.WriteAllBytes(agyC2, agyPe31);
         File.WriteAllText(Path.Combine(fxC, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.30\"}");
         var cachedOpts = new PatchScanOptions { FixtureRoot = fxC, VaultRoot = vC, PendingRoot = pC, IncludeHostPaths = false, AllowScanCache = true };
         var execOptsC = new PatchExecutionOptions { FixtureRoot = fxC, VaultRoot = vC, PendingRoot = pC, IncludeHostPaths = false, AllowElevation = false };
         bool prevLang = L.En;
         try {
          L.En = false;
          var ruSt = PatchScanner.ScanTarget(PatchTargetId.CliAgy, cachedOpts);
          L.En = true;
          var enSt = PatchScanner.ScanTarget(PatchTargetId.CliAgy, cachedOpts);
          Check(ruSt.StateLabel == "Патч доступен" && enSt.StateLabel == "Patch available",
           "123-CACHE: DeepScanCache separates RU and EN cached results cleanly");
          L.En = false;

          // Mutate additional copy on disk -> cached scan must notice immediately!
          byte[] tweaked = (byte[])agyPe31.Clone();
          Array.Resize(ref tweaked, tweaked.Length + 16);
          File.WriteAllBytes(agyC2, tweaked);
          var afterCopyEdit = PatchScanner.ScanTarget(PatchTargetId.CliAgy, cachedOpts);
          Check(afterCopyEdit.AdditionalCopies.Length == 1 && afterCopyEdit.AdditionalCopies[0].State == PatchState.Unpatched,
           "123-CACHE: DeepScanCache tracks additional copy stamps cleanly");

          // Apply -> cache must invalidate immediately so cached scan returns Patched!
          var apC = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1530-x64", null, execOptsC);
          var postApCached = PatchScanner.ScanTarget(PatchTargetId.CliAgy, cachedOpts);
          Check(apC.Success && postApCached.State == PatchState.Patched && postApCached.AdditionalCopies.All(c => c.State == PatchState.Patched),
           "123-CACHE: Apply invalidates DeepScanCache and updates primary + additional copies immediately");

          var rsC = PatchExecutor.Restore(PatchTargetId.CliAgy, execOptsC);
          var postRsCached = PatchScanner.ScanTarget(PatchTargetId.CliAgy, cachedOpts);
          Check(rsC.Success && postRsCached.State == PatchState.Unpatched && postRsCached.AdditionalCopies.All(c => c.State == PatchState.Unpatched),
           "123-CACHE: Restore invalidates DeepScanCache and returns Unpatched immediately");
         } finally {
          L.En = prevLang;
         }
        }

        // 35. 1.2.3 Cross-PC manual resolution (CLI launcher, Squirrel app-*, app.asar.unpacked, Cyrillic+spaces roundtrip).
        {
         string fxPort = Path.Combine(root, "Папка Программы 1.2.3");
         string vPort = Path.Combine(root, "Хранилище Патчера");
         string pPort = Path.Combine(root, "Ожидание Патчера");
         string sqRoot = Path.Combine(fxPort, "Antigravity Squirrel");
         string sqLs = Path.Combine(sqRoot, "app-2.40.0", "resources", "bin", "language_server.exe");
         string sqLauncher = Path.Combine(sqRoot, "Update.exe");
         Directory.CreateDirectory(Path.GetDirectoryName(sqLs));
         File.WriteAllBytes(sqLs, new byte[] { 0x4D, 0x5A, 0x90, 0x00 });
         File.WriteAllBytes(sqLauncher, new byte[] { 0x4D, 0x5A, 0x00, 0x00 });
         Check(PatchScanner.ResolveUserTargetPath(PatchTargetId.Antigravity, sqRoot, out string resSqDir, out _) &&
               string.Equals(resSqDir, sqLs, StringComparison.OrdinalIgnoreCase) &&
               PatchScanner.ResolveUserTargetPath(PatchTargetId.Antigravity, sqLauncher, out string resSqExe, out _) &&
               string.Equals(resSqExe, sqLs, StringComparison.OrdinalIgnoreCase),
          "123-PORT: ResolveUserTargetPath resolves Squirrel app-* folders and Update.exe launcher");

         string cliIdeRoot = Path.Combine(fxPort, "Antigravity IDE Тест");
         string cliBin = Path.Combine(cliIdeRoot, "resources", "bin", "agy.exe");
         string cliLauncher = Path.Combine(cliIdeRoot, "Antigravity IDE.exe");
         Directory.CreateDirectory(Path.GetDirectoryName(cliBin));
         File.WriteAllBytes(cliBin, agyPe31);
         File.WriteAllText(Path.Combine(Path.GetDirectoryName(cliBin), "agy.version.json"), "{\"version\":\"1.5.30\"}");
         File.WriteAllBytes(cliLauncher, new byte[] { 0x4D, 0x5A, 0x00, 0x00 });
         Check(PatchScanner.ResolveUserTargetPath(PatchTargetId.CliAgy, cliLauncher, out string resCliLaunch, out _) &&
               string.Equals(resCliLaunch, cliBin, StringComparison.OrdinalIgnoreCase) &&
               !PatchScanner.ResolveUserTargetPath(PatchTargetId.CliAgy, sqLs, out _, out string wrongTargetErr) &&
               !string.IsNullOrWhiteSpace(wrongTargetErr),
          "123-PORT: ResolveUserTargetPath accepts Antigravity IDE launcher for CLI and gives clear error on wrong target file");

         // Full Cyrillic + spaces path roundtrip (scan -> dry-run -> apply -> restore -> SHA-256 match).
         var scanCyr = new PatchScanOptions { VaultRoot = vPort, PendingRoot = pPort, IncludeHostPaths = false, TargetPathOverride = cliBin };
         var execCyr = new PatchExecutionOptions { VaultRoot = vPort, PendingRoot = pPort, IncludeHostPaths = false, AllowElevation = false, TargetPathOverride = cliBin };
         var stCyr0 = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanCyr);
         var dryCyr = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, null, execCyr);
         var appCyr = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1530-x64", stCyr0.CurrentSha256, execCyr);
         var stCyr1 = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanCyr);
         var resCyr = PatchExecutor.Restore(PatchTargetId.CliAgy, execCyr);
         var stCyr2 = PatchScanner.ScanTarget(PatchTargetId.CliAgy, scanCyr);
         Check(stCyr0.State == PatchState.Unpatched && dryCyr.Success && appCyr.Success &&
               stCyr1.State == PatchState.Patched && resCyr.Success && stCyr2.State == PatchState.Unpatched &&
               string.Equals(stCyr2.CurrentSha256, stCyr0.CurrentSha256, StringComparison.OrdinalIgnoreCase),
          "123-PORT: Cyrillic + spaces path completes scan -> dry-run -> apply -> restore with exact SHA-256 parity");
        }

        // 36. 1.2.4.1 Running Antigravity process preflight detection (Desktop/Electron children, LS, IDE, agy, updater; never AGDNS or unrelated apps).
        {
         var snap = new List<(uint Pid, uint ParentPid, string Name, string Path)> {
          (100, 1, "AGDNS.exe", @"C:\Tools\AGDNS.exe"),
          (101, 100, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
          (102, 1, "AGDNS-1.2.4.1-win-x64.exe", @"C:\Users\demo\Downloads\AGDNS-1.2.4.1-win-x64.exe"),
          (200, 1, "notepad.exe", @"C:\Windows\System32\notepad.exe"),
          (201, 1, "language_server.exe", @"C:\RustTools\bin\language_server.exe"),
          (202, 1, "agy.exe", @"C:\OtherApp\agy.exe"),
          (300, 1, "Antigravity.exe", @"C:\Users\demo\AppData\Local\Programs\Antigravity\Antigravity.exe"),
          (301, 300, "Antigravity.exe", @"C:\Users\demo\AppData\Local\Programs\Antigravity\Antigravity.exe"),
          (302, 300, "language_server_windows_x64.exe", @"C:\Users\demo\AppData\Local\Programs\Antigravity\resources\bin\language_server_windows_x64.exe"),
          (303, 1, "Antigravity IDE.exe", @"C:\Users\demo\AppData\Local\Programs\Antigravity IDE\Antigravity IDE.exe"),
          (304, 303, "agy.exe", @"C:\Users\demo\.gemini\bin\agy.exe"),
          (305, 1, "installer.exe", @"C:\Users\demo\AppData\Local\antigravity-updater\installer.exe")
         };
         var detected = PatcherNativeIo.FindRunningAntigravityProcessesFromSnapshot(
          snap, currentPid: 100, currentExePath: @"C:\Tools\AGDNS.exe",
          targetPath: @"C:\Users\demo\AppData\Local\Programs\Antigravity\resources\bin\language_server_windows_x64.exe",
          additionalPaths: null, localAppData: @"C:\Users\demo\AppData\Local", includeHostWide: true);
         var pids = detected.Select(d => d.Pid).ToHashSet();
         Check(!pids.Contains(100) && !pids.Contains(101) && !pids.Contains(102),
          "1241-PREFLIGHT: AGDNS self, other AGDNS copies, and AGDNS child processes are NEVER matched");
         Check(!pids.Contains(200) && !pids.Contains(201) && !pids.Contains(202),
          "1241-PREFLIGHT: unrelated processes (notepad, foreign language_server/agy) are NEVER matched");
         Check(pids.Contains(300) && pids.Contains(301) && pids.Contains(302) && pids.Contains(303) && pids.Contains(304) && pids.Contains(305),
          "1241-PREFLIGHT: Antigravity Desktop+children, language_server*, IDE, .gemini agy.exe, and updater are all detected");
        }

        // 37. 1.2.4.1 Corrupted patcher-journal.json & corrupted backup integrity + read-only target file handling.
        {
         string fxCor = Path.Combine(root, "t37-corrupt");
         string vCor = Path.Combine(root, "v37-corrupt");
         string pCor = Path.Combine(root, "p37-corrupt");
         string agyCor = Path.Combine(fxCor, "agy", "agy.exe");
         Directory.CreateDirectory(Path.GetDirectoryName(agyCor));
         File.WriteAllBytes(agyCor, agyPe31);
         File.WriteAllText(Path.Combine(Path.GetDirectoryName(agyCor), "agy.version.json"), "{\"version\":\"1.5.30\"}");
         File.SetAttributes(agyCor, FileAttributes.ReadOnly);
         var execCor = new PatchExecutionOptions { FixtureRoot = fxCor, VaultRoot = vCor, PendingRoot = pCor, IncludeHostPaths = false, AllowElevation = false };
         var apRo = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1530-x64", null, execCor);
         bool stillRo = (File.GetAttributes(agyCor) & FileAttributes.ReadOnly) != 0;
         Check(apRo.Success && stillRo, "1241-RO: Apply succeeds on read-only target file and preserves ReadOnly attribute");

         var journalCor = new PatchJournal(vCor);
         var entryCor = journalCor.FindEntryReadOnly(agyCor);
         string bakFile = journalCor.BackupPathFor(entryCor.OrigHash);
         byte[] origBakBytes = File.ReadAllBytes(bakFile);
         string beforeCorruptSha = PatcherNativeIo.ComputeSha256Safe(agyCor);
         byte[] tamperedBak = (byte[])origBakBytes.Clone();
         tamperedBak[0] ^= 0xFF;
         File.WriteAllBytes(bakFile, tamperedBak);
         var rsTampered = PatchExecutor.Restore(PatchTargetId.CliAgy, execCor);
         Check(!rsTampered.Success && rsTampered.ReasonCode == PatcherCodes.VaultCasMismatch &&
               string.Equals(PatcherNativeIo.ComputeSha256Safe(agyCor), beforeCorruptSha, StringComparison.OrdinalIgnoreCase),
          "1241-BACKUP: Restore refuses corrupted vault backup (SHA-256 mismatch) without modifying target");
         File.WriteAllBytes(bakFile, origBakBytes);

         string origJournalText = File.ReadAllText(journalCor.JournalPath);
         File.WriteAllText(journalCor.JournalPath, "{ \"Schema\": 1, \"Entries\": [ broken");
         var apCorruptJ = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1530-x64", null, execCor);
         var rsCorruptJ = PatchExecutor.Restore(PatchTargetId.CliAgy, execCor);
         var scCorruptJ = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fxCor, VaultRoot = vCor, PendingRoot = pCor, IncludeHostPaths = false });
         Check(!apCorruptJ.Success && apCorruptJ.ReasonCode == PatcherCodes.VaultCasMismatch &&
               !rsCorruptJ.Success && rsCorruptJ.ReasonCode == PatcherCodes.VaultCasMismatch &&
               scCorruptJ.State == PatchState.RecoveryNeeded,
          "1241-JOURNAL: Corrupted patcher-journal.json fails cleanly with VaultCasMismatch / RecoveryNeeded (no unhandled JsonException)");
         File.WriteAllText(journalCor.JournalPath, origJournalText);
         File.SetAttributes(agyCor, FileAttributes.Normal);
        }

        // 38. 1.2.4.1 Patch Tab UI Preflight flow (Cancel / Recheck / Graceful+ForceConfirm / BgScan Race / RecoveryNeeded / NotInstalled) + CompactDialog.Choose3 DPI & Focus.
        {
         string fxUi = Path.Combine(root, "t38-ui");
         string vUi = Path.Combine(root, "v38-ui");
         string pUi = Path.Combine(root, "p38-ui");
         string agyUi = Path.Combine(fxUi, "agy", "agy.exe");
         Directory.CreateDirectory(Path.GetDirectoryName(agyUi));
         File.WriteAllBytes(agyUi, agyPe31);
         File.WriteAllText(Path.Combine(Path.GetDirectoryName(agyUi), "agy.version.json"), "{\"version\":\"1.5.30\"}");
         string origUiSha = PatcherNativeIo.ComputeSha256Safe(agyUi);

         bool prevLangUi = L.En;
         try {
          L.En = false;
          using var form = new MainForm(true);
          form.Show();
          System.Windows.Forms.Application.DoEvents();
          form.SelectTab(2);
          form.PatchTestScanOptions = new PatchScanOptions { FixtureRoot = fxUi, VaultRoot = vUi, PendingRoot = pUi, IncludeHostPaths = false, AllowScanCache = false };
          form.PatchTestExecOptions = new PatchExecutionOptions { FixtureRoot = fxUi, VaultRoot = vUi, PendingRoot = pUi, IncludeHostPaths = false, AllowElevation = false };
          form.SelectPatchTargetForTest(PatchTargetId.CliAgy);
          form.RunPatchScanTargetForTestAsync(PatchTargetId.CliAgy, allowScanCache: false).GetAwaiter().GetResult();
          System.Windows.Forms.Application.DoEvents();

          var fakeProcs = new List<PatcherNativeIo.RunningAntigravityProcess> {
           new(4242, "Antigravity.exe", @"C:\Users\demo\AppData\Local\Programs\Antigravity\Antigravity.exe", null, "desktop")
          };
          string seenPreflightSummary = null;
          form.PatchTestRunningProcsHandler = _ => new List<PatcherNativeIo.RunningAntigravityProcess>(fakeProcs);
          form.PatchTestChooseRunningActionHandler = s => { seenPreflightSummary = s; return 2; };
          form.PatchTestConfirmHandler = (_, __) => true;
          form.RunPatchApplyForTestAsync().GetAwaiter().GetResult();
          Check(seenPreflightSummary != null && seenPreflightSummary.Contains("4242") &&
                string.Equals(PatcherNativeIo.ComputeSha256Safe(agyUi), origUiSha, StringComparison.OrdinalIgnoreCase),
           "1241-UI-PREFLIGHT: Cancel when Antigravity is running aborts Apply without modifying binary");

          int step = 0;
          bool gracefulCalled = false, forceConfirmShown = false, forceKillCalled = false;
          form.PatchTestRunningProcsHandler = _ => step < 3
           ? new List<PatcherNativeIo.RunningAntigravityProcess>(fakeProcs)
           : new List<PatcherNativeIo.RunningAntigravityProcess>();
          form.PatchTestChooseRunningActionHandler = _ => {
           if (step == 0) { step = 1; return 0; }
           step = 3; return 1;
          };
          form.PatchTestGracefulCloseHandler = _ => { gracefulCalled = true; step = 2; };
          form.PatchTestConfirmForceCloseHandler = _ => { forceConfirmShown = true; return false; };
          form.PatchTestForceTerminateHandler = _ => { forceKillCalled = true; return new List<PatcherNativeIo.RunningAntigravityProcess>(); };
          form.RunPatchApplyForTestAsync().GetAwaiter().GetResult();
          System.Windows.Forms.Application.DoEvents();
          Check(gracefulCalled && forceConfirmShown && !forceKillCalled &&
                form.PatchStatusForTest(PatchTargetId.CliAgy)?.State == PatchState.Patched &&
                form.PatchOutputTextForTest.Contains("Запустите Antigravity заново"),
           "1241-UI-PREFLIGHT: graceful close -> separate force confirmation (declined, not killed) -> recheck -> Apply succeeds with restart guidance");

          // Restore with confirmed force-close path (graceful stays alive -> confirm force -> force terminates -> Restore succeeds).
          int rStep = 0;
          bool rForceCalled = false;
          form.PatchTestRunningProcsHandler = _ => rStep < 2
           ? new List<PatcherNativeIo.RunningAntigravityProcess>(fakeProcs)
           : new List<PatcherNativeIo.RunningAntigravityProcess>();
          form.PatchTestChooseRunningActionHandler = _ => 0;
          form.PatchTestGracefulCloseHandler = _ => { rStep = 1; };
          form.PatchTestConfirmForceCloseHandler = _ => true;
          form.PatchTestForceTerminateHandler = _ => { rForceCalled = true; rStep = 2; return new List<PatcherNativeIo.RunningAntigravityProcess>(); };
          form.RunPatchRestoreForTestAsync().GetAwaiter().GetResult();
          System.Windows.Forms.Application.DoEvents();
          Check(rForceCalled && form.PatchStatusForTest(PatchTargetId.CliAgy)?.State == PatchState.Unpatched,
           "1241-UI-PREFLIGHT: Restore runs running-process preflight and confirmed force-close proceeds cleanly");

          // Error diagnostics dialog seam: failed Apply (file locked exclusively) offers SupportReport/Copy/Close.
          PatchOperationResult seenErrorRes = null;
          form.PatchTestRunningProcsHandler = _ => new List<PatcherNativeIo.RunningAntigravityProcess>();
          form.PatchTestErrorDialogHandler = r => { seenErrorRes = r; return 2; };
          using (new FileStream(agyUi, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) {
           form.RunPatchApplyForTestAsync().GetAwaiter().GetResult();
          }
          System.Windows.Forms.Application.DoEvents();
          Check(seenErrorRes != null && !seenErrorRes.Success && seenErrorRes.ReasonCode == PatcherCodes.TargetInUse,
           "1241-UI-ERR: failed Patch operation surfaces short-reason error diagnostics dialog hook");
          form.PatchTestErrorDialogHandler = null;

          form.SetPatchBgPendingForTest(PatchTargetId.CliAgy, scanning: true);
          Check(form.PatchVisiblyBusyForTest && !form.PatchApplyEnabledForTest && !form.PatchRestoreEnabledForTest &&
                form.PatchBadgeTextForTest == L.T("Проверка файлов…"),
           "1241-UI-RACE: pending background scan locks Patch actions and prevents stale-state display");
          form.SetPatchBgPendingForTest(PatchTargetId.CliAgy, scanning: false);

          var noBakRecovery = new[] {
           new PatchTargetStatus(PatchTargetId.Antigravity, "Antigravity", PatchState.NotInstalled, PatcherMessages.StateLabel(PatchState.NotInstalled),
            null, null, null, null, 0, false, false, false, null, PatcherCodes.NotInstalled, "", PatcherMessages.ServerLimitationNote, ImmutableArray<PatchRuleSummary>.Empty),
           new PatchTargetStatus(PatchTargetId.AntigravityIde, "Antigravity IDE", PatchState.RecoveryNeeded, PatcherMessages.StateLabel(PatchState.RecoveryNeeded),
            @"C:\Users\demo\main.js", "2.10.0", "ProductJson", "AAAA", 100, true, false, false, null, PatcherCodes.TargetInUse, "locked", PatcherMessages.ServerLimitationNote, ImmutableArray<PatchRuleSummary>.Empty),
           new PatchTargetStatus(PatchTargetId.CliAgy, "CLI (agy)", PatchState.RecoveryNeeded, PatcherMessages.StateLabel(PatchState.RecoveryNeeded),
            @"C:\Users\demo\agy.exe", "1.5.30", "AgyVersionJson", "BBBB", 100, true, false, false, null, PatcherCodes.PendingOperationUnresolved, "unconfirmed", PatcherMessages.ServerLimitationNote, ImmutableArray<PatchRuleSummary>.Empty)
          };
          form.SmokePatchTarget(0, false, noBakRecovery);
          Check(form.PatchPathToggleTextForTest == L.T("Указать файл или папку вручную") && form.PatchOutputTextForTest.Contains(L.T("Где искать")),
           "1241-UI-EMPTY: NotInstalled surfaces manual browse action and typical install path hint");
          form.SmokePatchTarget(1, false, noBakRecovery);
          Check(!form.PatchRestoreEnabledForTest && form.PatchCompatTextForTest.Contains("занят") && !form.PatchCompatTextForTest.Contains("Восстановить оригинал"),
           "1241-UI-LOGIC: RecoveryNeeded (TargetInUse) explains file lock instead of telling user to click disabled Restore");
          form.SmokePatchTarget(2, false, noBakRecovery);
          Check(!form.PatchRestoreEnabledForTest && !form.PatchCompatTextForTest.Contains("Нажмите «Восстановить оригинал»"),
           "1241-UI-LOGIC: RecoveryNeeded without backup never tells user to click disabled Restore");

          foreach (bool en in new[] { false, true }) {
           L.En = en;
           using var c3 = CompactDialog.CreateChoose3ForTest(
            form, L.T("Применить патч"),
            L.T("Antigravity нужно закрыть, иначе файлы заняты или патч не подхватится.") + "\n\n• Antigravity.exe (PID 1234)\n• language_server.exe (PID 5678)",
            L.T("Закрыть Antigravity и продолжить"), L.T("Я закрою сам, проверить снова"), L.T("Отмена"),
            primaryDanger: false, defaultButtonIndex: 2);
           c3.PrepareForCapture(); c3.Show(); System.Windows.Forms.Application.DoEvents();
           foreach (float scale in new[] { 1.0f, 1.5f, 2.0f }) {
            c3.RelayoutMessageForTest(scale);
            var body = c3.MessageBodyBoundsForTest;
            var btns = c3.MessageButtonBoundsForTest;
            Check(btns.Length == 3 && body.Bottom < btns[0].Top && btns[0].Bottom < btns[1].Top && btns[1].Bottom < btns[2].Top &&
                  btns[2].Bottom <= c3.ClientSize.Height && c3.DefaultFocusButtonForTest != null &&
                  c3.DefaultFocusButtonForTest.Text == L.T("Отмена"),
             $"1241-CHOOSE3: CompactDialog.Choose3 fits cleanly with safe Cancel focus ({(en ? "EN" : "RU")} {scale:0.0}x)");
           }
           c3.Close();
          }

          // Night-polish: StaleAfterUpdate CLI (agy) button sizing, sibling .new / admin diagnostics, and StatusSeverity.
          {
           string staleDir = Path.Combine(root, "stale-cli-diag");
           Directory.CreateDirectory(staleDir);
           string fakeAgy = Path.Combine(staleDir, "agy.exe");
           File.WriteAllBytes(fakeAgy, new byte[] { 0x4D, 0x5A });
           Check(PatchScanner.FormatPendingSiblingUpdateNote(PatchTargetId.CliAgy, fakeAgy) == null,
            "125-CLI-DIAG: no note when sibling .new file is absent");
           string fakeNew = Path.Combine(staleDir, ".new");
           File.WriteAllBytes(fakeNew, Array.Empty<byte>());
           Check(PatchScanner.FormatPendingSiblingUpdateNote(PatchTargetId.CliAgy, fakeAgy) == null,
            "125-CLI-DIAG: empty sibling .new file ignored");
           File.WriteAllBytes(fakeNew, new byte[2048]);
           L.En = false;
           string newNoteRu = PatchScanner.FormatPendingSiblingUpdateNote(PatchTargetId.CliAgy, fakeAgy);
           string admNoteRu = PatchScanner.FormatAdminCliVersionNote(PatchTargetId.CliAgy, null, PatchSignatureState.Valid, isAdminOverride: true);
           L.En = true;
           string newNoteEn = PatchScanner.FormatPendingSiblingUpdateNote(PatchTargetId.CliAgy, fakeAgy);
           string admNoteEn = PatchScanner.FormatAdminCliVersionNote(PatchTargetId.CliAgy, null, PatchSignatureState.Valid, isAdminOverride: true);
           Check(!string.IsNullOrEmpty(newNoteRu) && newNoteRu.Contains(".new") && newNoteRu.Contains("КБ") &&
                 !string.IsNullOrEmpty(newNoteEn) && newNoteEn.Contains(".new") && newNoteEn.Contains("KB") &&
                 !string.IsNullOrEmpty(admNoteRu) && admNoteRu.Contains("администратор") &&
                 !string.IsNullOrEmpty(admNoteEn) && admNoteEn.Contains("administrator") &&
                 PatchScanner.FormatAdminCliVersionNote(PatchTargetId.CliAgy, "1.6.2", PatchSignatureState.Valid, isAdminOverride: true) == null &&
                 PatchScanner.FormatAdminCliVersionNote(PatchTargetId.CliAgy, null, PatchSignatureState.Valid, isAdminOverride: false) == null,
            "125-CLI-DIAG: sibling .new and elevated CLI version notes format cleanly in RU and EN");

           var bothUnpatched = new PatchTargetStatus(
            PatchTargetId.CliAgy, "CLI (agy)", PatchState.Unpatched, "", @"C:\Users\demo\AppData\Local\agy\bin\agy.exe",
            "1.6.2", "SignedCliVersion", "AAAA", 100, true, false, false, null, PatcherCodes.DryRunReady, "", "",
            ImmutableArray<PatchRuleSummary>.Empty,
            AdditionalCopies: ImmutableArray.Create(new PatchCopyStatus(@"C:\Users\demo\.gemini\bin\agy.exe", PatchState.Unpatched, "1.5.30", true, false, false, true)));
           var primaryPatchedSiblingOpen = bothUnpatched with { State = PatchState.Patched };
           Check(PatcherMessages.StatusSeverity(bothUnpatched) == PatchSeverity.Ok &&
                 PatcherMessages.StatusSeverity(primaryPatchedSiblingOpen) == PatchSeverity.Warning,
            "125-SEVERITY: cleanly Unpatched primary+sibling reports Ok, while Patched+Unpatched sibling reports Warning");

           form.PatchTestScanOptions = null;
           foreach (bool en in new[] { false, true }) {
            L.En = en;
            form.ApplyLanguage(en);
            string staleMsg = L.F("Файл изменился после установки патча (старое правило {0}, версия {1}). Оригинал прошлой сборки валиден в хранилище AGDNS (SHA-256 {2}); путь: {3}. Старый файл не подставляется в новую сборку. Скопируйте оригинал вручную из vault при необходимости или нажмите «Пересканировать сборку» для нового плана.",
             "agy-cli-region-1530-x64", "1.6.1", "DDDD", @"C:\vault\DDDD.bin") + " " +
             PatchScanner.FormatAdminCliVersionNote(PatchTargetId.CliAgy, null, PatchSignatureState.Valid, isAdminOverride: true) + " " +
             PatchScanner.FormatPendingSiblingUpdateNote(PatchTargetId.CliAgy, fakeAgy);
            var staleCli = new[] {
             new PatchTargetStatus(
              PatchTargetId.CliAgy, "CLI (agy)", PatchState.StaleAfterUpdate, PatcherMessages.StateLabel(PatchState.StaleAfterUpdate),
              @"C:\Users\demo\AppData\Local\agy\bin\agy.exe", null, null, "EEEE", 332987400, true, false, false,
              "agy-cli-region-1530-x64", PatcherCodes.StaleAfterUpdate, staleMsg, PatcherMessages.ServerLimitationNote,
              ImmutableArray.Create(new PatchRuleSummary("agy-cli-region-1530-x64", "1.5.30+ x64 · Full region bypass", "", false, PatcherCodes.UnknownVersion)),
              PatchSignatureState.Valid, "Authenticode Valid (Google LLC)",
              ImmutableArray.Create(@"C:\Users\demo\.gemini\bin\agy.exe"), "x64", true, PatchExternalBackupState.None, null, null, false, true,
              "DDDD", "1.6.1", "Google LLC",
              ImmutableArray.Create(new PatchCopyStatus(@"C:\Users\demo\.gemini\bin\agy.exe", PatchState.Unpatched, "1.5.30", true, false, false, true)))
            };
            form.SelectTab(2);
            form.SmokePatchTarget(2, true, staleCli);
            System.Windows.Forms.Application.DoEvents();
            var dryBtn = (PillButton)typeof(MainForm).GetField("patchDryBtn", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic).GetValue(form);
            var restBtn = (PillButton)typeof(MainForm).GetField("patchRestoreBtn", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic).GetValue(form);
            var probs = form.PatchLayoutProblemsForTest();
            Check(dryBtn.Width >= dryBtn.CompactWidth() &&
                  restBtn.Width >= restBtn.CompactWidth() &&
                  probs.Count == 0 &&
                  form.PatchOutputTextForTest.Contains(L.T("Что произошло")) &&
                  form.PatchOutputTextForTest.Contains(".new") &&
                  form.PatchOutputTextForTest.Contains("DDDD"),
             $"125-STALE-UI: CLI staleBuild button fits without clipping and keeps full details ({(en ? "EN" : "RU")}) — dry={dryBtn.Width}/{dryBtn.CompactWidth()} rest={restBtn.Width}/{restBtn.CompactWidth()} probs={string.Join(";", probs)}");
           }
          }
         } finally {
          L.En = prevLangUi;
         }
        }

        // 39. 1.2.4.1 Section 2 release compatibility checks (locale default, SafeLocalAppData, LaunchEnvironment, Cyrillic SupportReport redaction).
        {
         Check(AppSettings.ResolveDefaultLanguage("ru-RU") == "ru" &&
               AppSettings.ResolveDefaultLanguage("ru") == "ru" &&
               AppSettings.ResolveDefaultLanguage("en-US") == "en" &&
               AppSettings.ResolveDefaultLanguage("de-DE") == "en" &&
               AppSettings.ResolveDefaultLanguage("ja-JP") == "en" &&
               AppSettings.ResolveDefaultLanguage("") == "en",
          "1241-COMPAT: non-RU locales (en/de/ja/empty) default cleanly to EN; ru-* defaults to RU");

         string safeFallback = AppPaths.SafeLocalAppData(
          specialFolder: () => "",
          readEnv: _ => "",
          userProfile: () => "",
          tempPath: () => Path.GetTempPath());
         Check(!string.IsNullOrWhiteSpace(safeFallback) && Path.IsPathFullyQualified(safeFallback),
          "1241-COMPAT: SafeLocalAppData falls back cleanly to rooted TempPath when LocalAppData/UserProfile are empty");

         var envZip = LaunchEnvironment.Inspect(@"C:\Users\demo\AppData\Local\Temp\Temp1_AGDNS-1.2.4.1-win-x64.zip\AGDNS.exe", root, _ => DriveType.Fixed, _ => true);
         var env7z = LaunchEnvironment.Inspect(@"C:\Users\demo\AppData\Local\Temp\7zO1A2B3C\AGDNS.exe", root, _ => DriveType.Fixed, _ => true);
         var envUnc = LaunchEnvironment.Inspect(@"\\fileserver\share\AGDNS.exe", root, _ => DriveType.Network, _ => true);
         var envNet = LaunchEnvironment.Inspect(@"Z:\Tools\AGDNS.exe", root, _ => DriveType.Network, _ => true);
         var envCleanCyr = LaunchEnvironment.Inspect(@"C:\Users\Иван Петров\Downloads\AGDNS 1.2.4.1\AGDNS.exe", root, _ => DriveType.Fixed, _ => true);
         var envRoData = LaunchEnvironment.Inspect(@"C:\Tools\AGDNS.exe", root, _ => DriveType.Fixed, p => !string.Equals(p, root, StringComparison.OrdinalIgnoreCase));
         Check(envZip.RunningFromArchiveTemp && env7z.RunningFromArchiveTemp &&
               envUnc.RunningFromNetwork && envNet.RunningFromNetwork &&
               !envCleanCyr.RunningFromArchiveTemp && !envCleanCyr.RunningFromNetwork && !envCleanCyr.UserDataUnwritable &&
               envRoData.UserDataUnwritable,
          "1241-COMPAT: LaunchEnvironment classifies ZIP temp, 7z temp, UNC/network drives, unwritable data dir, and Cyrillic local paths");

         var cyrCtx = new RedactionContext {
          UserName = "Иван Петров",
          MachineName = "ПК-ИВАНА",
          ProfileDir = @"C:\Users\Иван Петров",
          ExtraPaths = new[] { @"C:\Users\Иван Петров\AppData\Local" }
         };
         string rawReport = "Patch: C:\\Users\\Иван Петров\\AppData\\Local\\Programs\\Antigravity\\resources\\bin\\language_server.exe on ПК-ИВАНА";
         string sanitized = SupportReport.Sanitize(rawReport, cyrCtx, maskNetworkAndPaths: true);
         Check(!sanitized.Contains("Иван Петров") && !sanitized.Contains("ПК-ИВАНА"),
          "1241-COMPAT: SupportReport.Sanitize redacts Cyrillic usernames with spaces and Cyrillic machine names");
        }

        // 40. Adversarial review regression suite (P1-1, P1-2, P2-1, P2-3, P2-5)
       {
        Check(PatcherNativeIo.DeriveElectronAppRoot(@"D:\resources\Antigravity\agy.exe") == null,
         "1241-ADV: DeriveElectronAppRoot rejects drive root D:\\");
        Check(PatcherNativeIo.DeriveElectronAppRoot(@"C:\Users\alice\Desktop\resources\Antigravity\language_server.exe") == null,
         "1241-ADV: DeriveElectronAppRoot rejects Desktop shared folder");
        Check(PatcherNativeIo.DeriveElectronAppRoot(@"C:\Tools\resources\Antigravity\language_server.exe") == null,
         "1241-ADV: DeriveElectronAppRoot rejects non-Antigravity parent folder");
        Check(string.Equals(
          PatcherNativeIo.DeriveElectronAppRoot(@"C:\Users\alice\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe"),
          @"C:\Users\alice\AppData\Local\Programs\Antigravity\", StringComparison.OrdinalIgnoreCase),
         "1241-ADV: DeriveElectronAppRoot accepts standard Antigravity install root");
        Check(string.Equals(
          PatcherNativeIo.DeriveElectronAppRoot(@"C:\Users\alice\AppData\Local\Antigravity\app-2.41.1\resources\bin\language_server.exe"),
          @"C:\Users\alice\AppData\Local\Antigravity\app-2.41.1\", StringComparison.OrdinalIgnoreCase),
         "1241-ADV: DeriveElectronAppRoot accepts Squirrel app-* Antigravity root");

        var advSnap = new (uint Pid, uint ParentPid, string Name, string Path)[] {
         (9001, 4, "game.exe", @"D:\Games\game.exe"),
         (9002, 4, "Update.exe", @"C:\Users\antigravity_user\AppData\Local\Discord\Update.exe"),
         (9003, 4, "Update.exe", @"C:\Users\antigravity_user\AppData\Local\Antigravity\Update.exe"),
        };
        var advHits = PatcherNativeIo.FindRunningAntigravityProcessesFromSnapshot(
         advSnap, currentPid: 100, currentExePath: @"C:\Tools\AGDNS.exe",
         targetPath: @"D:\resources\Antigravity\agy.exe",
         additionalPaths: null,
         localAppData: @"C:\Users\antigravity_user\AppData\Local",
         includeHostWide: true);
        Check(!advHits.Any(h => h.Pid == 9001),
         "1241-ADV: unrelated process on D:\\ is never matched when target is under D:\\resources\\...");
        Check(!advHits.Any(h => h.Pid == 9002),
         "1241-ADV: Discord Update.exe is never matched when Windows username contains 'antigravity'");
        Check(advHits.Any(h => h.Pid == 9003 && h.Category == "updater"),
         "1241-ADV: Antigravity Update.exe under LocalAppData is still detected");

        using (var dlg = CompactDialog.CreateConfirmForTest(null, "Update", "Install update?", "Install", "Cancel", danger: false, defaultNo: false)) {
         _ = dlg.Handle;
         dlg.ActiveControl = dlg.ChromeCloseForTest;
         bool handled = dlg.DispatchKeyForTest(System.Windows.Forms.Keys.Enter);
         Check(handled && dlg.DialogResult == System.Windows.Forms.DialogResult.Cancel,
          "1241-ADV: Enter on CompactDialog chromeClose cancels instead of accepting");
        }

        {
         string p21Root = Path.Combine(root, "adv_p21");
         string p21Vault = Path.Combine(root, "adv_p21_v");
         string p21Pending = Path.Combine(root, "adv_p21_p");
         string p21Agy = Path.Combine(p21Root, "agy", "agy.exe");
         Directory.CreateDirectory(Path.GetDirectoryName(p21Agy));
         File.WriteAllBytes(p21Agy, agyPe31);
         File.WriteAllText(Path.Combine(Path.GetDirectoryName(p21Agy), "agy.version.json"), "{\"version\":\"1.5.30\"}");
         bool probeCalled = false;
         using var form = new MainForm(true);
         form.Show();
         System.Windows.Forms.Application.DoEvents();
         form.SelectTab(2);
         form.PatchTestScanOptions = new PatchScanOptions { FixtureRoot = p21Root, VaultRoot = p21Vault, PendingRoot = p21Pending, IncludeHostPaths = false, AllowScanCache = false };
         form.PatchTestExecOptions = new PatchExecutionOptions { FixtureRoot = p21Root, VaultRoot = p21Vault, PendingRoot = p21Pending, IncludeHostPaths = false, AllowElevation = false };
         form.PatchTestConfirmHandler = (_, __) => false;
         form.PatchTestRunningProcsHandler = _ => {
          probeCalled = true;
          return new List<PatcherNativeIo.RunningAntigravityProcess> {
           new PatcherNativeIo.RunningAntigravityProcess(7777, "Antigravity.exe", @"C:\Apps\Antigravity\Antigravity.exe", null, "desktop")
          };
         };
         form.SelectPatchTargetForTest(PatchTargetId.CliAgy);
         form.RunPatchScanTargetForTestAsync(PatchTargetId.CliAgy, allowScanCache: false).GetAwaiter().GetResult();
         System.Windows.Forms.Application.DoEvents();
         form.RunPatchApplyForTestAsync().GetAwaiter().GetResult();
         Check(!probeCalled,
          "1241-ADV: declining patch confirmation aborts before preflight touches running Antigravity");
        }

        // 1.2.5 regression: production default patch options (no PatchTestExecOptions override, no saved custom path)
        // must not null-dereference before confirmation in Apply/Restore.
        {
         string defRootA = Path.Combine(root, "default_opts_apply");
         string defVaultA = Path.Combine(root, "default_opts_apply_v");
         string defPendingA = Path.Combine(root, "default_opts_apply_p");
         string defAgyA = Path.Combine(defRootA, "agy", "agy.exe");
         Directory.CreateDirectory(Path.GetDirectoryName(defAgyA));
         File.WriteAllBytes(defAgyA, agyPe31);
         File.WriteAllText(Path.Combine(Path.GetDirectoryName(defAgyA), "agy.version.json"), "{\"version\":\"1.5.30\"}");
         bool confirmCalledA = false, probeCalledA = false;
         using (var formA = new MainForm(true)) {
          formA.Show();
          System.Windows.Forms.Application.DoEvents();
          formA.SelectTab(2);
          formA.PatchTestScanOptions = new PatchScanOptions { FixtureRoot = defRootA, VaultRoot = defVaultA, PendingRoot = defPendingA, IncludeHostPaths = false, AllowScanCache = false };
          formA.PatchTestExecOptions = null;
          formA.PatchTestConfirmHandler = (_, __) => { confirmCalledA = true; return false; };
          formA.PatchTestRunningProcsHandler = _ => { probeCalledA = true; return new List<PatcherNativeIo.RunningAntigravityProcess>(); };
          formA.SelectPatchTargetForTest(PatchTargetId.CliAgy);
          formA.RunPatchScanTargetForTestAsync(PatchTargetId.CliAgy, allowScanCache: false).GetAwaiter().GetResult();
          System.Windows.Forms.Application.DoEvents();
          formA.RunPatchApplyForTestAsync().GetAwaiter().GetResult();
          System.Windows.Forms.Application.DoEvents();
         }
         Check(confirmCalledA && !probeCalledA && File.ReadAllBytes(defAgyA).SequenceEqual(agyPe31),
          "1.2.5 UI: Apply with default production options reaches confirmation without NRE and never mutates before consent");

         string defRootR = Path.Combine(root, "default_opts_restore");
         string defVaultR = Path.Combine(root, "default_opts_restore_v");
         string defPendingR = Path.Combine(root, "default_opts_restore_p");
         string defAgyR = Path.Combine(defRootR, "agy", "agy.exe");
         Directory.CreateDirectory(Path.GetDirectoryName(defAgyR));
         File.WriteAllBytes(defAgyR, agyPe31);
         File.WriteAllText(Path.Combine(Path.GetDirectoryName(defAgyR), "agy.version.json"), "{\"version\":\"1.5.30\"}");
         var defOptsR = new PatchExecutionOptions { FixtureRoot = defRootR, VaultRoot = defVaultR, PendingRoot = defPendingR, IncludeHostPaths = false, AllowElevation = false };
         Check(PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1530-x64", null, defOptsR).Success,
          "1.2.5 UI: restore-default fixture is patched for restore regression");
         byte[] patchedDefR = File.ReadAllBytes(defAgyR);
         bool confirmCalledR = false, probeCalledR = false;
         using (var formR = new MainForm(true)) {
          formR.Show();
          System.Windows.Forms.Application.DoEvents();
          formR.SelectTab(2);
          formR.PatchTestScanOptions = new PatchScanOptions { FixtureRoot = defRootR, VaultRoot = defVaultR, PendingRoot = defPendingR, IncludeHostPaths = false, AllowScanCache = false };
          formR.PatchTestExecOptions = null;
          formR.PatchTestConfirmHandler = (_, __) => { confirmCalledR = true; return false; };
          formR.PatchTestRunningProcsHandler = _ => { probeCalledR = true; return new List<PatcherNativeIo.RunningAntigravityProcess>(); };
          formR.SelectPatchTargetForTest(PatchTargetId.CliAgy);
          formR.RunPatchScanTargetForTestAsync(PatchTargetId.CliAgy, allowScanCache: false).GetAwaiter().GetResult();
          System.Windows.Forms.Application.DoEvents();
          formR.RunPatchRestoreForTestAsync().GetAwaiter().GetResult();
          System.Windows.Forms.Application.DoEvents();
         }
         Check(confirmCalledR && !probeCalledR && File.ReadAllBytes(defAgyR).SequenceEqual(patchedDefR),
          "1.2.5 UI: Restore with default production options reaches confirmation without NRE and never mutates before consent");
        }

        {
         var resetCfg = new AppSettings { Language = "ru" };
         resetCfg.ResetToDefaults();
         string expectedLang = AppSettings.ResolveDefaultLanguage(System.Globalization.CultureInfo.CurrentUICulture?.Name);
         Check(resetCfg.Language == expectedLang,
          "1241-ADV: ResetToDefaults restores locale default language (" + expectedLang + ")");
        }

        Check(PatcherCodes.WriteBlockedBySecurity != PatcherCodes.ElevationRequired,
         "1241-ADV: WriteBlockedBySecurity has distinct code from ElevationRequired");
        Check(L.Swap("Запись заблокирована антивирусом", true) == "Write blocked by antivirus",
         "1241-ADV: WriteBlockedBySecurity label translates to English");

        // Polish 1.2.5 (S4.1–S4.2): --patcher-status CLI validation/execution, idempotent repeat restore, changed-after-restored refusal,
        // STALE_AFTER_UPDATE restricted to Patched (never blocking Applying/Restoring/Failed), and preRestoreState on write failure.
        {
         string fxP = Path.Combine(root, "polish125-patcher");
         string vaultP = Path.Combine(root, "polish125-vault");
         string pendP = Path.Combine(root, "polish125-pending");
         string agyP = Path.Combine(fxP, ".gemini", "bin", "agy.exe");
         Directory.CreateDirectory(Path.GetDirectoryName(agyP));
         File.WriteAllBytes(agyP, agyPe31);
         File.WriteAllText(Path.Combine(fxP, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.30\"}");
         var optsP = new PatchExecutionOptions { FixtureRoot = fxP, VaultRoot = vaultP, PendingRoot = pendP, IncludeHostPaths = false, AllowElevation = false };

         PatcherCli.Validate(new[] { "--patcher-status", "--patcher-test-root", fxP, "--en" });
         PatcherCli.Validate(new[] { "--patcher-status", "cli", "--patcher-test-root", fxP, "--patcher-vault", vaultP });
         var oldOutP = Console.Out;
         bool statusHandled;
         int statusExit;
         string statusJson;
         using (var sw = new StringWriter()) {
          Console.SetOut(sw);
          try {
           statusHandled = PatcherCli.TryHandle(new[] { "--patcher-status", "cli", "--patcher-test-root", fxP, "--patcher-vault", vaultP, "--patcher-pending-root", pendP, "--en" }, out statusExit);
          } finally { Console.SetOut(oldOutP); }
          statusJson = sw.ToString();
         }
         Check(statusHandled && statusExit == 0, "polish125 patcher: --patcher-status returns exit 0");
         using (var docS = JsonDocument.Parse(statusJson)) {
          var rS = docS.RootElement;
          Check(rS.TryGetProperty("State", out _) && rS.TryGetProperty("Severity", out var sevEl) && sevEl.GetString() == "Ok" && rS.TryGetProperty("CanApply", out _) && rS.TryGetProperty("CanRestore", out _) && rS.TryGetProperty("ReasonCode", out _),
           "polish125 patcher / B3: --patcher-status emits required JSON fields including shared Severity");
         }

         Check(PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1530-x64", null, optsP).Success,
          "polish125 patcher: initial apply succeeds");
         Check(PatchExecutor.Restore(PatchTargetId.CliAgy, optsP).Success,
          "polish125 patcher: first restore succeeds");
         var repeatRestore = PatchExecutor.Restore(PatchTargetId.CliAgy, optsP);
         Check(repeatRestore.Success && repeatRestore.ResultingState == PatchState.Unpatched && repeatRestore.ReasonCode == PatcherCodes.Restored,
          "polish125 patcher: repeat restore after Restored is idempotent when disk matches OrigHash");

         // Mutate disk after Restored — repeat restore must refuse without overwriting changed file.
         byte[] changedAfterRestore = (byte[])agyPe31.Clone();
         changedAfterRestore[changedAfterRestore.Length - 1] ^= 0x55;
         File.WriteAllBytes(agyP, changedAfterRestore);
         var refuseAfterRestore = PatchExecutor.Restore(PatchTargetId.CliAgy, optsP);
         Check(!refuseAfterRestore.Success && File.ReadAllBytes(agyP).SequenceEqual(changedAfterRestore),
          "polish125 patcher: restore refuses to overwrite disk modified after Restored");

         // Restore original and test STALE_AFTER_UPDATE stays strictly on Patched (Applying still recovers).
         File.WriteAllBytes(agyP, agyPe31);
         var reApply = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1530-x64", null, optsP);
         Check(reApply.Success, "polish125 patcher: re-apply succeeds");
         var jP = new PatchJournal(vaultP);
         var snapP = jP.ReadSnapshotReadOnly();
         var entryP = snapP.Document.Entries.First(e => string.Equals(e.TargetPath, Path.GetFullPath(agyP), StringComparison.OrdinalIgnoreCase));
         entryP.Phase = "Applying";
         jP.CommitCas(snapP, doc => PatchJournal.UpsertEntry(doc, entryP));
         File.WriteAllBytes(agyP, changedAfterRestore);
         var recApplying = PatchExecutor.Restore(PatchTargetId.CliAgy, optsP);
         Check(!recApplying.Success &&
               recApplying.ResultingState == PatchState.StaleAfterUpdate &&
               recApplying.ReasonCode == PatcherCodes.StaleAfterUpdate &&
               File.ReadAllBytes(agyP).SequenceEqual(changedAfterRestore),
          "G02: Applying phase refuses to overwrite unknown third SHA and preserves updated bytes");

         // Restore disk back to original so the subsequent apply-before-write-fail test starts cleanly.
         File.WriteAllBytes(agyP, agyPe31);
         var recOrig = PatchExecutor.Restore(PatchTargetId.CliAgy, optsP);
         Check(recOrig.Success && File.ReadAllBytes(agyP).SequenceEqual(agyPe31),
          "G02: Applying phase with exact OrigHash finalizes cleanly as Restored with zero file writes");

         // Write failure during restore preserves preRestoreState (Patched) when disk unchanged.
         Check(PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-cli-eligibility-1530-x64", null, optsP).Success,
          "polish125 patcher: apply before write-fail test");
         var failOpts = new PatchExecutionOptions {
          FixtureRoot = fxP, VaultRoot = vaultP, PendingRoot = pendP, IncludeHostPaths = false, AllowElevation = false,
          BeforeReplaceTestHook = _ => throw new UnauthorizedAccessException("simulated ACL deny")
         };
         var failRes = PatchExecutor.Restore(PatchTargetId.CliAgy, failOpts);
         Check(!failRes.Success && failRes.ResultingState == PatchState.Patched,
          "polish125 patcher: restore write failure preserves preRestoreState=Patched when disk unchanged");
        }

        // G01: Centralized isolation boundary — synthetic host profile must stay byte-identical across direct calls, CLI, errors, and cancellations.
        {
         string g01Root = Path.Combine(root, "g01-isolation");
         string fakeAppData = Path.Combine(g01Root, "fake-roaming");
         string fakeProgData = Path.Combine(g01Root, "fake-progdata");
         string fakeAgdnsLocal = Path.Combine(g01Root, "fake-local-agdns");
         string fakePending = Path.Combine(fakeAgdnsLocal, "patcher-pending");
         string fakeGate = Path.Combine(fakeAgdnsLocal, "beta-gate.json");
         string fakeCache1 = Path.Combine(fakeAppData, "Antigravity IDE", "CachedData", "keep.bin");
         string fakeCache2 = Path.Combine(fakeAppData, "Antigravity IDE", "Code Cache", "js", "keep.js");
         string fakePendingFile = Path.Combine(fakePending, "patcher-pending-" + new string('a', 32) + ".json");
         string fakeProgJournal = Path.Combine(fakeProgData, "AGDNS", "patcher", "patcher-journal.json");
         string outsideTarget = Path.Combine(g01Root, "outside", "agy.exe");
         string fxG = Path.Combine(g01Root, "fx");
         string vaultG = Path.Combine(g01Root, "vault");
         string tempCache = Path.Combine(g01Root, "temp-cache");
         string tempCacheFile = Path.Combine(tempCache, "CachedData", "clear-me.bin");
         string ideG = Path.Combine(fxG, "Antigravity IDE", "resources", "app", "out", "main.js");
         Directory.CreateDirectory(Path.GetDirectoryName(fakeCache1));
         Directory.CreateDirectory(Path.GetDirectoryName(fakeCache2));
         Directory.CreateDirectory(fakePending);
         Directory.CreateDirectory(Path.GetDirectoryName(fakeProgJournal));
         Directory.CreateDirectory(Path.GetDirectoryName(outsideTarget));
         Directory.CreateDirectory(Path.GetDirectoryName(ideG));
         Directory.CreateDirectory(Path.GetDirectoryName(tempCacheFile));
         File.WriteAllBytes(fakeCache1, new byte[] { 1, 2, 3, 4 });
         File.WriteAllText(fakeCache2, "keep-js-cache");
         File.WriteAllText(fakePendingFile, "{\"OperationId\":\"" + new string('a', 32) + "\",\"Action\":\"patcher-apply\",\"TargetId\":\"AntigravityIde\",\"NotAfterUtc\":\"2099-01-01T00:00:00Z\"}");
         File.WriteAllText(fakeGate, "{\"ProxyPort\":53129}");
         File.WriteAllText(fakeProgJournal, "{\"Schema\":1,\"Generation\":7,\"Entries\":[]}");
         File.WriteAllText(outsideTarget, "outside-binary");
         File.WriteAllText(tempCacheFile, "temp-cache-data");
         string ideSrcG = "const mode = 'g01-orig';";
         File.WriteAllText(ideG, ideSrcG, new UTF8Encoding(false));

         Dictionary<string, string> SnapshotTree(string dir) =>
          Directory.GetFiles(dir, "*", SearchOption.AllDirectories)
           .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
           .ToDictionary(p => p, p => PatcherNativeIo.Sha256Hex(File.ReadAllBytes(p)), StringComparer.OrdinalIgnoreCase);

         var beforeFake = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
         foreach (string d in new[] { fakeAppData, fakeProgData, fakeAgdnsLocal })
          foreach (var kv in SnapshotTree(d)) beforeFake[kv.Key] = kv.Value;

         var rulesG = new PatchRuleCatalog(new[] {
          new PatchRule("g01-ide-rule", PatchTargetId.AntigravityIde, "G01 Rule", "G01 Rule", null, null,
           PatchKind.TextReplace, ImmutableArray<PatchByteSite>.Empty,
           ImmutableArray.Create(new PatchTextReplacement("g1", "'g01-orig'", "'g01-done'", false)), false)
         });
         string rulesGPath = Path.Combine(g01Root, "rules-g01.json");
         File.WriteAllText(rulesGPath, JsonSerializer.Serialize(new { Schema = 1, Rules = rulesG.Rules }, PatcherJson.Options));

         var prevForbidden = PatcherIsolation.ForbiddenRootsOverrideForTests;
         var prevOut = Console.Out;
         var prevErr = Console.Error;
         try {
          Console.SetOut(prevOut);
          Console.SetError(prevErr);
          PatcherIsolation.ForbiddenRootsOverrideForTests = new[] { fakeAppData, fakeProgData, fakeAgdnsLocal };
          using var sinkOut = new StringWriter();
          using var sinkErr = new StringWriter();

          // 1. Direct Apply/Restore without CacheRootsOverride or PendingRoot never touches synthetic host caches or pending.
          var isoOpts = new PatchExecutionOptions {
           FixtureRoot = fxG, VaultRoot = vaultG, IncludeHostPaths = true, AllowElevation = true, Catalog = rulesG
          };
          var apG = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "g01-ide-rule", null, isoOpts);
          var rsG = PatchExecutor.Restore(PatchTargetId.AntigravityIde, isoOpts);
          Check(apG.Success && !apG.CacheCleared && rsG.Success && File.ReadAllText(ideG) == ideSrcG,
           "G01: fixture Apply/Restore succeeds without clearing host caches or reading host pending");

          // 2. Explicit forbidden CacheRootsOverride, VaultRoot, PendingRoot, and outside TargetPathOverride are rejected.
          var cacheRejectOpts = new PatchExecutionOptions {
           FixtureRoot = fxG, VaultRoot = vaultG, IncludeHostPaths = false, AllowElevation = false, Catalog = rulesG,
           CacheRootsOverride = new[] { Path.Combine(fakeAppData, "Antigravity IDE") }
          };
          Check(!PatchExecutor.GetElectronCacheDirs(PatchTargetId.AntigravityIde, cacheRejectOpts, ideG).Any(),
           "G01: forbidden CacheRootsOverride is blocked in isolated mode");

          var badVaultRes = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "g01-ide-rule", null,
           new PatchExecutionOptions { FixtureRoot = fxG, VaultRoot = Path.Combine(fakeProgData, "AGDNS", "patcher"), Catalog = rulesG });
          var badPendingRes = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "g01-ide-rule", null,
           new PatchExecutionOptions { FixtureRoot = fxG, VaultRoot = vaultG, PendingRoot = fakePending, Catalog = rulesG });
          var outsideRes = PatchExecutor.Apply(PatchTargetId.CliAgy, "g01-ide-rule", null,
           new PatchExecutionOptions { FixtureRoot = fxG, VaultRoot = vaultG, TargetPathOverride = outsideTarget, Catalog = rulesG });
          Check(!badVaultRes.Success && !badPendingRes.Success && !outsideRes.Success,
           "G01: forbidden VaultRoot, PendingRoot, and outside TargetPathOverride fail closed");

          // 3. CLI rejects outside TargetPathOverride and forbidden VaultRoot; allowed fixture CLI succeeds without touching host pending.
          bool cliOutsideHandled, cliBadVaultHandled, cliApplyHandled, cliRestoreHandled;
          int cliOutsideExit, cliBadVaultExit, cliApplyExit, cliRestoreExit;
          Console.SetOut(sinkOut);
          Console.SetError(sinkErr);
          try {
           cliOutsideHandled = PatcherCli.TryHandle(new[] { "--patcher-scan", "--patcher-test-root", fxG, "--patcher-vault", vaultG, "--target-path", outsideTarget }, out cliOutsideExit);
           cliBadVaultHandled = PatcherCli.TryHandle(new[] { "--patcher-apply", "ide", "--rule", "g01-ide-rule", "--patcher-test-root", fxG, "--patcher-vault", Path.Combine(fakeProgData, "AGDNS", "patcher"), "--patcher-rules", rulesGPath }, out cliBadVaultExit);
           cliApplyHandled = PatcherCli.TryHandle(new[] { "--patcher-apply", "ide", "--rule", "g01-ide-rule", "--patcher-test-root", fxG, "--patcher-vault", vaultG, "--patcher-rules", rulesGPath }, out cliApplyExit);
           cliRestoreHandled = PatcherCli.TryHandle(new[] { "--patcher-restore", "ide", "--patcher-test-root", fxG, "--patcher-vault", vaultG }, out cliRestoreExit);
          } finally {
           Console.SetOut(prevOut);
           Console.SetError(prevErr);
          }
          Check(cliOutsideHandled && cliOutsideExit != 0 &&
                cliBadVaultHandled && cliBadVaultExit != 0 &&
                cliApplyHandled && cliApplyExit == 0 &&
                cliRestoreHandled && cliRestoreExit == 0,
           "G01: PatcherCli enforces isolation for outside target/forbidden vault and keeps normal fixture cycle isolated");

          // 4. Positive test: explicit temp CacheRootsOverride clears ONLY the designated temp cache.
          var tempCacheOpts = new PatchExecutionOptions {
           FixtureRoot = fxG, VaultRoot = vaultG, IncludeHostPaths = false, AllowElevation = false, Catalog = rulesG,
           CacheRootsOverride = new[] { tempCache }
          };
          var apTempCache = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "g01-ide-rule", null, tempCacheOpts);
          var rsTempCache = PatchExecutor.Restore(PatchTargetId.AntigravityIde, tempCacheOpts);
          Check(apTempCache.Success && apTempCache.CacheCleared && !File.Exists(tempCacheFile) && rsTempCache.Success,
           "G01: explicit temp CacheRootsOverride clears only designated temp cache");

          // 5. Cancellation path leaves synthetic host profile untouched.
          bool cancelThrown = false;
          try {
           PatchExecutor.ApplyAsync(PatchTargetId.AntigravityIde, "g01-ide-rule", null, isoOpts, new System.Threading.CancellationToken(true)).GetAwaiter().GetResult();
          } catch (OperationCanceledException) { cancelThrown = true; }
          Check(cancelThrown, "G01: cancelled ApplyAsync exits without host access");

          // 6. Reparse point inside cache root refuses deletion.
          string juncParent = Path.Combine(g01Root, "junc-cache-root");
          string juncSub = Path.Combine(juncParent, "CachedData");
          Directory.CreateDirectory(juncParent);
          if (TryCreateDirectoryJunction(juncSub, Path.Combine(fakeAppData, "Antigravity IDE", "CachedData"))) {
           var juncOpts = new PatchExecutionOptions {
            FixtureRoot = fxG, VaultRoot = vaultG, IncludeHostPaths = false, AllowElevation = false, Catalog = rulesG,
            CacheRootsOverride = new[] { juncParent }
           };
           Check(!PatchExecutor.GetElectronCacheDirs(PatchTargetId.AntigravityIde, juncOpts, ideG).Any(),
            "G01: junction inside CacheRootsOverride is rejected");
          }

          // 7. Synthetic host profile byte-for-byte invariance check.
          var afterFake = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
          foreach (string d in new[] { fakeAppData, fakeProgData, fakeAgdnsLocal })
           foreach (var kv in SnapshotTree(d)) afterFake[kv.Key] = kv.Value;
          bool exactSame = beforeFake.Count == afterFake.Count &&
                           beforeFake.All(kv => afterFake.TryGetValue(kv.Key, out string v) && v == kv.Value);
          Check(exactSame && File.ReadAllText(outsideTarget) == "outside-binary",
           "G01: synthetic host profile (CachedData, Code Cache/js, pending, beta-gate, ProgramData) and outside target remain byte-identical");
         } finally {
          PatcherIsolation.ForbiddenRootsOverrideForTests = prevForbidden;
          Console.SetOut(prevOut);
          Console.SetError(prevErr);
         }
        }

        // G02 & G03 regression tests: LAB_STALE, missing file, retry race, ReadOnly, partial multi-copy, plan binding, latch read-only & marker safety, backup classification.
        {
         string g23Root = Path.Combine(root, "g02-g03");
         string fxStale = Path.Combine(g23Root, "fx-lab-stale");
         string vStale = Path.Combine(g23Root, "v-lab-stale");
         string pStale = Path.Combine(g23Root, "p-lab-stale");
         string agyStale = Path.Combine(fxStale, "agy", "agy.exe");
         Directory.CreateDirectory(Path.GetDirectoryName(agyStale));
         byte[] origRec = new byte[] { 0x4D, 0x5A, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x99, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
         File.WriteAllBytes(agyStale, origRec);
         var recRule = new PatchRule("agy-rec-test", PatchTargetId.CliAgy, "Recovery", "Recovery", null, null,
          PatchKind.BinaryFixedLength,
          ImmutableArray.Create(new PatchByteSite("r1", "11 22 33 44 55 66", 4, "55 66", "77 88", AllowMultiple: true)),
          ImmutableArray<PatchTextReplacement>.Empty, false);
         var recCat = new PatchRuleCatalog(new[] { recRule });
         string origRecSha = PatcherNativeIo.Sha256Hex(origRec);

         // 1. LAB_STALE exact repro: crash after replace (Applying) + external update (+8 bytes 01..08).
         var crashStaleOpts = new PatchExecutionOptions {
          FixtureRoot = fxStale, VaultRoot = vStale, PendingRoot = pStale, IncludeHostPaths = false, AllowElevation = false, Catalog = recCat,
          AfterReplaceBeforeCommitTestHook = (_, _) => throw new IOException("Simulated power loss after replace")
         };
         var crashStaleRes = PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-rec-test", origRecSha, crashStaleOpts);
         byte[] updatedBytes = origRec.Concat(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }).ToArray();
         File.WriteAllBytes(agyStale, updatedBytes);
         var jStale = new PatchJournal(vStale);
         string journalBefore = File.ReadAllText(jStale.JournalPath);
         var normStaleOpts = new PatchExecutionOptions { FixtureRoot = fxStale, VaultRoot = vStale, PendingRoot = pStale, IncludeHostPaths = false, AllowElevation = false, Catalog = recCat };
         var scanStale = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fxStale, VaultRoot = vStale, PendingRoot = pStale, IncludeHostPaths = false, Catalog = recCat });
         var restoreStale = PatchExecutor.Restore(PatchTargetId.CliAgy, normStaleOpts);
         var restoreAsyncStale = PatchExecutor.RestoreAsync(PatchTargetId.CliAgy, normStaleOpts).GetAwaiter().GetResult();
         Check(!crashStaleRes.Success &&
               scanStale.State == PatchState.StaleAfterUpdate && !scanStale.CanRestore && scanStale.ReasonCode == PatcherCodes.StaleAfterUpdate &&
               !restoreStale.Success && restoreStale.ResultingState == PatchState.StaleAfterUpdate && restoreStale.ReasonCode == PatcherCodes.StaleAfterUpdate &&
               !restoreAsyncStale.Success && restoreAsyncStale.ReasonCode == PatcherCodes.StaleAfterUpdate &&
               File.ReadAllBytes(agyStale).SequenceEqual(updatedBytes) &&
               jStale.HasVerifiedBackup(origRecSha) &&
               File.ReadAllText(jStale.JournalPath) == journalBefore,
          "G02 (LAB_STALE): Applying + updated binary refuses restore, preserves updated bytes, vault backup, and journal");

         // 2. Vanished target during Restore is never recreated.
         File.Delete(agyStale);
         var restoreMissing = PatchExecutor.Restore(PatchTargetId.CliAgy, normStaleOpts);
         Check(!restoreMissing.Success && !File.Exists(agyStale),
          "G02: vanished target file is never recreated by Restore");

         // 3. External update right before atomic replace retry stops write and preserves new bytes.
         File.WriteAllBytes(agyStale, origRec);
         Check(PatchExecutor.Restore(PatchTargetId.CliAgy, normStaleOpts).Success, "G02: reset LAB_STALE fixture to Restored");
         Check(PatchExecutor.Apply(PatchTargetId.CliAgy, "agy-rec-test", origRecSha, normStaleOpts).Success, "G02: re-apply before retry-race test");
         byte[] raceBytes = origRec.Concat(new byte[] { 9, 9, 9, 9 }).ToArray();
         var raceOpts = new PatchExecutionOptions {
          FixtureRoot = fxStale, VaultRoot = vStale, PendingRoot = pStale, IncludeHostPaths = false, AllowElevation = false, Catalog = recCat,
          BeforeReplaceAttemptTestHook = attempt => { if (attempt == 0) File.WriteAllBytes(agyStale, raceBytes); }
         };
         var raceRes = PatchExecutor.Restore(PatchTargetId.CliAgy, raceOpts);
         Check(!raceRes.Success && raceRes.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
               File.ReadAllBytes(agyStale).SequenceEqual(raceBytes),
          "G02: external update right before File.Replace aborts restore and preserves new bytes");

         // 4. Backup classification (Valid / Corrupted / Missing / NotNeeded).
         var entryForCheck = jStale.FindEntryReadOnly(agyStale);
         Check(jStale.ClassifyBackupForEntry(entryForCheck) == PatchBackupState.Valid &&
               jStale.ClassifyBackupForEntry(null) == PatchBackupState.NotNeeded,
          "G03: ClassifyBackupForEntry reports Valid and NotNeeded accurately");
         string bkPath = jStale.BackupPathFor(entryForCheck.OrigHash);
         byte[] bkSaved = File.ReadAllBytes(bkPath);
         try {
          File.WriteAllBytes(bkPath, new byte[] { 0xDE, 0xAD, 0xBE, 0xEF });
          Check(jStale.ClassifyBackupForEntry(entryForCheck) == PatchBackupState.Corrupted,
           "G03: ClassifyBackupForEntry detects corrupted backup by SHA-256");
          File.Delete(bkPath);
          Check(jStale.ClassifyBackupForEntry(entryForCheck) == PatchBackupState.Missing,
           "G03: ClassifyBackupForEntry detects missing backup for active entry");
         } finally {
          File.WriteAllBytes(bkPath, bkSaved);
         }

         // 5. G03: PatcherPendingLatch.Inspect is read-only; ClearForTarget never removes another active/unresolved marker.
         string latchP = Path.Combine(g23Root, "latch-p");
         string latchR = Path.Combine(g23Root, "latch-r");
         string idTerm = new string('1', 32);
         string idActive = new string('2', 32);
         var nowL = DateTimeOffset.UtcNow;
         var jLatch = new PatchJournal(Path.Combine(g23Root, "latch-v"));
         jLatch.EnsureInitialized();
         PatcherPendingLatch.Mark(idTerm, "patcher-apply", nowL.AddMinutes(5), latchP, PatchTargetId.CliAgy);
         using (var rs = PatcherPendingLatch.ReceiptSession.Begin(idTerm, "patcher-apply", jLatch, latchP)) {
          rs.Finish(0, PatchExecutor.Fail(PatchTargetId.CliAgy, PatchState.Unpatched, "OK", "ok", null, null, null));
         }
         // Re-mark idTerm to test read-only Inspect leaving terminal marker on disk.
         PatcherPendingLatch.Mark(idTerm, "patcher-apply", nowL.AddMinutes(5), latchP, PatchTargetId.CliAgy);
         var stTerm = PatcherPendingLatch.Inspect(latchP, jLatch.ReceiptsDirectory, nowL, targetId: PatchTargetId.CliAgy);
         bool termStillExistsAfterInspect = File.Exists(PatcherPendingLatch.MarkerPath(latchP, idTerm));
         PatcherPendingLatch.Mark(idActive, "patcher-apply", nowL.AddMinutes(5), latchP, PatchTargetId.CliAgy);
         PatcherPendingLatch.ClearForTarget(PatchTargetId.CliAgy, latchP, jLatch.ReceiptsDirectory);
         Check(stTerm == PatcherPendingLatch.LatchState.None &&
               termStillExistsAfterInspect &&
               !File.Exists(PatcherPendingLatch.MarkerPath(latchP, idTerm)) &&
               File.Exists(PatcherPendingLatch.MarkerPath(latchP, idActive)),
          "G03: Inspect is strictly read-only and ClearForTarget removes only completed markers while preserving active ones");

         // 6. G03: Multi-copy worst-outcome (primary full + sibling fallback => PartialPatched) and ExpectedCopyPlan refuses newly discovered copy.
         string fxMc = Path.Combine(g23Root, "fx-mc");
         string vMc = Path.Combine(g23Root, "v-mc");
         string pMc = Path.Combine(g23Root, "p-mc");
         string priMc = Path.Combine(fxMc, ".gemini", "bin", "agy.exe");
         string sibMc = Path.Combine(fxMc, "agy", "bin", "agy.exe");
         Directory.CreateDirectory(Path.GetDirectoryName(priMc));
         Directory.CreateDirectory(Path.GetDirectoryName(sibMc));
         byte[] fullAgy = new byte[] { 0x4D, 0x5A, 0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02 };
         byte[] fbAgy = new byte[] { 0x4D, 0x5A, 0xEE, 0xFF, 0x11, 0x22, 0x03, 0x04 };
         File.WriteAllBytes(priMc, fullAgy);
         File.WriteAllBytes(sibMc, fbAgy);
         File.WriteAllText(Path.Combine(fxMc, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.31\"}");
         File.WriteAllText(Path.Combine(fxMc, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.31\"}");
         var mcCat = new PatchRuleCatalog(new[] {
          new PatchRule("mc-full", PatchTargetId.CliAgy, "Full", "Full", "1.5.0", "1.99.99",
           PatchKind.BinaryFixedLength,
           ImmutableArray.Create(new PatchByteSite("f1", "AA BB CC DD", 2, "CC DD", "90 90", AllowMultiple: false)),
           ImmutableArray<PatchTextReplacement>.Empty, false, IsFallback: false),
          new PatchRule("mc-fb", PatchTargetId.CliAgy, "Fallback", "Fallback", "1.5.0", "1.99.99",
           PatchKind.BinaryFixedLength,
           ImmutableArray.Create(new PatchByteSite("b1", "EE FF 11 22", 2, "11 22", "80 80", AllowMultiple: false)),
           ImmutableArray<PatchTextReplacement>.Empty, false, IsFallback: true)
         });
         var mcOpts = new PatchExecutionOptions { FixtureRoot = fxMc, VaultRoot = vMc, PendingRoot = pMc, IncludeHostPaths = false, AllowElevation = false, Catalog = mcCat };
         var mcRes = PatchExecutor.Apply(PatchTargetId.CliAgy, "mc-full", null, mcOpts);
         Check(mcRes.Success && mcRes.ResultingState == PatchState.PartialPatched && mcRes.ReasonCode == PatcherCodes.PartialPatchApplied &&
               !mcRes.CopyResults.IsDefaultOrEmpty && mcRes.CopyResults.Length == 2,
          "G03: primary full + sibling fallback reports PartialPatched (never green full Patched)");

         // Reverse: restore both, swap roles (primary fallback, sibling full), then verify ExpectedCopyPlan skips new sibling.
         Check(PatchExecutor.Restore(PatchTargetId.CliAgy, mcOpts).Success, "G03: multi-copy restore succeeds");
         File.Delete(sibMc);
         var planOnlyPri = new Dictionary<string, (string Sha256, string Version, string RuleId)>(StringComparer.OrdinalIgnoreCase) {
          [Path.GetFullPath(priMc)] = (PatcherNativeIo.Sha256Hex(fullAgy), "1.5.31", "mc-full")
         };
         File.WriteAllBytes(sibMc, fbAgy); // Appears AFTER plan approval.
         // F04 (G03): A -> A+B (new copy added after consent) must refuse BEFORE the first write (neither A nor B modified).
         var boundOpts = new PatchExecutionOptions {
          FixtureRoot = fxMc, VaultRoot = vMc, PendingRoot = pMc, IncludeHostPaths = false, AllowElevation = false, Catalog = mcCat,
          ExpectedCopyPlan = planOnlyPri
         };
         var boundRes = PatchExecutor.Apply(PatchTargetId.CliAgy, "mc-full", null, boundOpts);
         Check(!boundRes.Success && boundRes.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
               File.ReadAllBytes(priMc).SequenceEqual(fullAgy) &&
               File.ReadAllBytes(sibMc).SequenceEqual(fbAgy),
          "G03/F04: ExpectedCopyPlan refuses A->A+B before first write (neither primary nor new sibling modified)");
        }
       }
       }
      }
    }
    RunF02ContainmentTests(Path.Combine(root, "r1-f02-containment"));
    RunF03AtomicReplaceTests(Path.Combine(root, "r3-f03-atomic"));
    RunF09PendingRestoreTests(Path.Combine(root, "r3-f09-pending"));
    RunF04ApprovedPlanTests(Path.Combine(root, "r3-f04-plan"));
    RunH55CliIsolationTests(Path.Combine(root, "r4-h55-cli"));
   } finally {
    try { Directory.Delete(root, recursive: true); } catch { }
   }
  }

  internal static void RunH55CliIsolationTests(string h55Root) {
   Directory.CreateDirectory(h55Root);
   string fixture=Path.Combine(h55Root,"fixture");
   string emptyFixture=Path.Combine(h55Root,"empty-fixture");
   string writeFixture=Path.Combine(h55Root,"write-fixture");
   string outside=Path.Combine(h55Root,"outside");
   string outsideAgy=Path.Combine(outside,"agy.exe");
   string fixtureAgy=Path.Combine(fixture,".gemini","bin","agy.exe");
   string writeFixtureAgy=Path.Combine(writeFixture,".gemini","bin","agy.exe");
   Directory.CreateDirectory(fixture);
   Directory.CreateDirectory(emptyFixture);
   Directory.CreateDirectory(writeFixture);
   Directory.CreateDirectory(outside);
   Directory.CreateDirectory(Path.GetDirectoryName(fixtureAgy));
   Directory.CreateDirectory(Path.GetDirectoryName(writeFixtureAgy));
   byte[] outsideBytes={0x4D,0x5A,0x90,0x00,0x11,0x22,0x33,0x44};
   byte[] fixtureBytes={0x4D,0x5A,0x90,0x00,0x55,0x66,0x77,0x88};
   File.WriteAllBytes(outsideAgy,outsideBytes);
   File.WriteAllBytes(fixtureAgy,fixtureBytes);
   File.WriteAllBytes(writeFixtureAgy,fixtureBytes);
   bool prevEn=L.En;
   try {
    (bool Handled,int ExitCode,string StdOut,string StdErr) H55Run(string[] args,bool testBuild){
     var prevOut=Console.Out;var prevErr=Console.Error;
     using var swOut=new StringWriter();using var swErr=new StringWriter();
     Console.SetOut(swOut);Console.SetError(swErr);
     try{
      bool handled=PatcherCli.TryHandleCore(args,testBuild,out int code);
      return (handled,code,swOut.ToString(),swErr.ToString());
     }finally{Console.SetOut(prevOut);Console.SetError(prevErr);}
    }
    bool H55RejectsRelease(Action action){
     try{action();return false;}
     catch(ArgumentException ex){return ex.Message.Contains("TEST_STAND_NOT_IN_RELEASE",StringComparison.Ordinal);}
    }

    // Validator split: release permits documented read-only fixture commands only.
    PatcherCli.ValidateCore(new[]{"--patcher-scan","--patcher-test-root",emptyFixture},false);
    PatcherCli.ValidateCore(new[]{"--patcher-status","cli","--patcher-test-root",emptyFixture},false);
    PatcherCli.ValidateCore(new[]{"--patcher-dry-run","cli","--patcher-test-root",emptyFixture},false);
    Check(H55RejectsRelease(()=>PatcherCli.ValidateCore(new[]{"--patcher-apply","cli","--rule","x","--patcher-test-root",fixture},false))&&
          H55RejectsRelease(()=>PatcherCli.ValidateCore(new[]{"--patcher-restore","cli","--patcher-test-root",fixture},false)),
     "H55: release validator rejects fixture apply/restore with TEST_STAND_NOT_IN_RELEASE");
    PatcherCli.ValidateCore(new[]{"--patcher-apply","cli","--rule","x","--patcher-test-root",fixture},true);
    PatcherCli.ValidateCore(new[]{"--patcher-restore","cli","--patcher-test-root",fixture},true);
    Check(true,"H55: test-build validator permits fixture apply/restore");
    bool h55RelElevVault=H55RejectsRelease(()=>PatcherCli.ValidateCore(new[]{"--patcher-elevated-restore","CliAgy","--operation-id",new string('a',32),"--not-after-ms","9999999999999","--plan-sha256",new string('b',64),"--owner-sid","S-1-5-32-544","--patcher-vault",Path.Combine(h55Root,"vault")},false));
    bool h55RelElevPending=H55RejectsRelease(()=>PatcherCli.ValidateCore(new[]{"--patcher-elevated-restore","CliAgy","--operation-id",new string('a',32),"--not-after-ms","9999999999999","--plan-sha256",new string('b',64),"--owner-sid","S-1-5-32-544","--patcher-pending-root",Path.Combine(h55Root,"pending")},false));
    bool h55RelElevRules=H55RejectsRelease(()=>PatcherCli.ValidateCore(new[]{"--patcher-elevated-restore","CliAgy","--operation-id",new string('a',32),"--not-after-ms","9999999999999","--plan-sha256",new string('b',64),"--owner-sid","S-1-5-32-544","--patcher-rules",Path.Combine(h55Root,"rules.json")},false));
    bool h55TestElevRules=true;try{PatcherCli.ValidateCore(new[]{"--patcher-elevated-restore","CliAgy","--operation-id",new string('a',32),"--not-after-ms","9999999999999","--plan-sha256",new string('b',64),"--owner-sid","S-1-5-32-544","--patcher-rules",Path.Combine(h55Root,"rules.json")},true);}catch{h55TestElevRules=false;}
    Check(h55RelElevVault&&h55RelElevPending&&h55RelElevRules&&h55TestElevRules,
     "H55: release elevated worker forbids fixture vault/pending/rules overrides; test build keeps validation");
    bool h55RelElevTestRoot=H55RejectsRelease(()=>PatcherCli.ValidateCore(new[]{"--patcher-elevated-restore","CliAgy","--operation-id",new string('a',32),"--not-after-ms","9999999999999","--plan-sha256",new string('b',64),"--owner-sid","S-1-5-32-544","--patcher-test-root",fixture},false));
    bool h55TestElevTestRoot=false;try{PatcherCli.ValidateCore(new[]{"--patcher-elevated-restore","CliAgy","--operation-id",new string('a',32),"--not-after-ms","9999999999999","--plan-sha256",new string('b',64),"--owner-sid","S-1-5-32-544","--patcher-test-root",fixture},true);}catch(ArgumentException ex){h55TestElevTestRoot=ex.Message.Contains("Elevated worker cannot use --patcher-test-root",StringComparison.Ordinal);}
    Check(h55RelElevTestRoot&&h55TestElevTestRoot,"H55: elevated worker never accepts a fixture root in either build");
    bool h55RelRelative=false,h55TestRelative=false;try{PatcherCli.ValidateCore(new[]{"--patcher-scan","--patcher-test-root","relative-root"},false);}catch(ArgumentException){h55RelRelative=true;}try{PatcherCli.ValidateCore(new[]{"--patcher-scan","--patcher-test-root",@"\\server\share"},true);}catch(ArgumentException){h55TestRelative=true;}
    Check(h55RelRelative&&h55TestRelative,"H55: validator rejects relative and network fixture roots in both builds");

    // Release fixture commands execute read-only, never discover host installs, and never write.
    var h55Scan=H55Run(new[]{"--patcher-scan","--patcher-test-root",emptyFixture},false);
    bool h55ScanFixtureOnly=h55Scan.Handled&&h55Scan.ExitCode==0&&string.IsNullOrWhiteSpace(h55Scan.StdErr);
    int h55ScanStatuses=0;
    if(h55ScanFixtureOnly){
     try{
      using var doc=JsonDocument.Parse(h55Scan.StdOut);
      foreach(var item in doc.RootElement.EnumerateArray()){
       h55ScanStatuses++;
       if(item.TryGetProperty("TargetPath",out var tp)&&tp.ValueKind!=JsonValueKind.Null)h55ScanFixtureOnly=false;
      }
     }catch{h55ScanFixtureOnly=false;}
    }
    Check(h55ScanFixtureOnly&&h55ScanStatuses>0,
     "H55: release --patcher-scan with fixture root returns only fixture-scoped empty targets (no host discovery)");
    var h55Status=H55Run(new[]{"--patcher-status","cli","--patcher-test-root",emptyFixture},false);
    bool h55StatusOk=h55Status.Handled&&h55Status.ExitCode==0&&string.IsNullOrWhiteSpace(h55Status.StdErr)&&!h55Status.StdOut.Contains("TEST_STAND_NOT_IN_RELEASE",StringComparison.Ordinal);
    if(h55StatusOk){try{using var doc=JsonDocument.Parse(h55Status.StdOut);h55StatusOk=doc.RootElement.TryGetProperty("TargetPath",out var tp)&&tp.ValueKind==JsonValueKind.Null&&doc.RootElement.TryGetProperty("State",out _);}catch{h55StatusOk=false;}}
    Check(h55StatusOk,"H55: release --patcher-status with fixture root stays read-only on fixture target");
    var h55Dry=H55Run(new[]{"--patcher-dry-run","cli","--patcher-test-root",emptyFixture},false);
    Check(h55Dry.Handled&&h55Dry.ExitCode!=3&&!h55Dry.StdErr.Contains("TEST_STAND_NOT_IN_RELEASE",StringComparison.Ordinal)&&h55Dry.StdOut.TrimStart().StartsWith("{",StringComparison.Ordinal),
     "H55: release --patcher-dry-run with fixture root is allowed as read-only preview");
    var h55ApplyRel=H55Run(new[]{"--patcher-apply","cli","--rule","h55-no-such-rule","--patcher-test-root",fixture},false);
    var h55RestoreRel=H55Run(new[]{"--patcher-restore","cli","--patcher-test-root",fixture},false);
    Check(h55ApplyRel.Handled&&h55ApplyRel.ExitCode==3&&h55ApplyRel.StdErr.Contains("TEST_STAND_NOT_IN_RELEASE",StringComparison.Ordinal)&&
          h55RestoreRel.Handled&&h55RestoreRel.ExitCode==3&&h55RestoreRel.StdErr.Contains("TEST_STAND_NOT_IN_RELEASE",StringComparison.Ordinal),
     "H55: release handler rejects fixture apply/restore with exit 3 before any write");
    var h55ApplyTest=H55Run(new[]{"--patcher-apply","cli","--rule","h55-no-such-rule","--patcher-test-root",writeFixture},true);
    Check(h55ApplyTest.Handled&&h55ApplyTest.ExitCode!=3&&!h55ApplyTest.StdErr.Contains("TEST_STAND_NOT_IN_RELEASE",StringComparison.Ordinal),
     "H55: test-build handler reaches the write path for fixture apply (missing rule fails normally)");
    // Outside-root target is rejected in both release read mode and test-build write mode.
    var h55OutsideRead=H55Run(new[]{"--patcher-scan","--patcher-test-root",emptyFixture,"--target-path",outsideAgy},false);
    var h55OutsideWrite=H55Run(new[]{"--patcher-apply","cli","--rule","h55-no-such-rule","--patcher-test-root",emptyFixture,"--target-path",outsideAgy},true);
    Check(h55OutsideRead.Handled&&h55OutsideRead.ExitCode!=0&&h55OutsideRead.ExitCode!=3&&h55OutsideRead.StdErr.Contains("must stay inside FixtureRoot",StringComparison.Ordinal)&&
          !h55OutsideRead.StdOut.Contains(outsideAgy,StringComparison.OrdinalIgnoreCase)&&
          h55OutsideWrite.Handled&&h55OutsideWrite.ExitCode!=0&&h55OutsideWrite.ExitCode!=3&&h55OutsideWrite.StdErr.Contains("must stay inside FixtureRoot",StringComparison.Ordinal)&&
          !h55OutsideWrite.StdOut.Contains(outsideAgy,StringComparison.OrdinalIgnoreCase),
     "H55: path outside fixture root is rejected without output leak in release read and test-build write modes");
    Check(File.ReadAllBytes(outsideAgy).SequenceEqual(outsideBytes)&&File.ReadAllBytes(fixtureAgy).SequenceEqual(fixtureBytes)&&File.ReadAllBytes(writeFixtureAgy).SequenceEqual(fixtureBytes)&&
          !Directory.Exists(Path.Combine(emptyFixture,".agdns-test"))&&!Directory.Exists(Path.Combine(fixture,".agdns-test")),
     "H55: release fixture reads and rejected paths leave fixture/outside bytes and vault absent");
   } finally {
    L.En=prevEn;
   }
  }

  internal static void RunF02ContainmentTests(string f02Root) {
   var failures = new List<string>();
   void AssertF02(bool cond, string label, string detail = null) {
    if (cond) {
     Check(true, "F02: " + label);
    } else {
     string msg = "FAIL F02: " + label + (string.IsNullOrWhiteSpace(detail) ? "" : " [" + detail + "]");
     Console.WriteLine(msg);
     failures.Add(msg);
    }
   }

   Dictionary<string, string> SnapshotControl(string[] dirs, string[] files) {
    var snap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    foreach (string d in dirs) {
     if (!Directory.Exists(d)) continue;
     foreach (string f in Directory.GetFiles(d, "*", SearchOption.AllDirectories).OrderBy(x => x, StringComparer.OrdinalIgnoreCase)) {
      snap[f] = PatcherNativeIo.Sha256Hex(File.ReadAllBytes(f));
     }
    }
    foreach (string f in files) {
     if (File.Exists(f)) snap[f] = PatcherNativeIo.Sha256Hex(File.ReadAllBytes(f));
    }
    return snap;
   }

   bool SnapshotsEqual(Dictionary<string, string> a, Dictionary<string, string> b, out string diff) {
    var keysA = a.Keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase).ToArray();
    var keysB = b.Keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase).ToArray();
    if (!keysA.SequenceEqual(keysB, StringComparer.OrdinalIgnoreCase)) {
     var onlyA = keysA.Except(keysB, StringComparer.OrdinalIgnoreCase).ToArray();
     var onlyB = keysB.Except(keysA, StringComparer.OrdinalIgnoreCase).ToArray();
     diff = $"file list changed (-{string.Join(",", onlyA)} +{string.Join(",", onlyB)})";
     return false;
    }
    foreach (string k in keysA) {
     if (!string.Equals(a[k], b[k], StringComparison.OrdinalIgnoreCase)) {
      diff = $"SHA changed for {k}: {a[k]} -> {b[k]}";
      return false;
     }
    }
    diff = null;
    return true;
   }

   string RunCliCapture(string[] args, out bool handled, out int exitCode, out string stdErr) {
    var prevOut = Console.Out;
    var prevErr = Console.Error;
    using var swOut = new StringWriter();
    using var swErr = new StringWriter();
    Console.SetOut(swOut);
    Console.SetError(swErr);
    try {
     handled = PatcherCli.TryHandle(args, out exitCode);
    } finally {
     Console.SetOut(prevOut);
     Console.SetError(prevErr);
    }
    stdErr = swErr.ToString().Trim();
    return swOut.ToString().Trim();
   }

   string baseDir = Path.GetFullPath(f02Root);
   if (Directory.Exists(baseDir)) Directory.Delete(baseDir, recursive: true);
   Directory.CreateDirectory(baseDir);

   var junctionsToRemove = new List<string>();
   var prevForbidden = PatcherIsolation.ForbiddenRootsOverrideForTests;
   try {
    // Layout: escape lab X\ with allowed root X\bin, sibling prefix dirs X\bin2 and X\bin-evil,
    // outside junction target X\outside-junc, and separate control dir outside X.
    string labX = Path.Combine(baseDir, "escape-lab");
    string fxBin = Path.Combine(labX, "bin");
    string sibBin2 = Path.Combine(labX, "bin2");
    string sibBinEvil = Path.Combine(labX, "bin-evil");
    string outJuncTarget = Path.Combine(labX, "outside-junc");
    string extControl = Path.Combine(baseDir, "outside-control");
    string fakeAppData = Path.Combine(extControl, "fake-roaming");
    string fakeProgData = Path.Combine(extControl, "fake-progdata");
    string fakeAgdnsLocal = Path.Combine(extControl, "fake-local-agdns");
    string fakePending = Path.Combine(fakeAgdnsLocal, "patcher-pending");
    string fakeCache = Path.Combine(fakeAppData, "Antigravity IDE", "CachedData", "keep.bin");
    string fakeCacheJs = Path.Combine(fakeAppData, "Antigravity IDE", "Code Cache", "js", "keep.js");
    string extControlKeep = Path.Combine(extControl, "control-keep.txt");

    Directory.CreateDirectory(fxBin);
    Directory.CreateDirectory(sibBin2);
    Directory.CreateDirectory(sibBinEvil);
    Directory.CreateDirectory(Path.Combine(outJuncTarget, "app", "out"));
    Directory.CreateDirectory(Path.Combine(labX, "resources", "bin"));
    Directory.CreateDirectory(Path.Combine(labX, "resources", "app", "out"));
    Directory.CreateDirectory(Path.GetDirectoryName(fakeCache));
    Directory.CreateDirectory(Path.GetDirectoryName(fakeCacheJs));
    Directory.CreateDirectory(fakePending);
    Directory.CreateDirectory(fakeProgData);

    // Non-executable text indicators outside FixtureRoot (X\bin).
    string parentAgy = Path.Combine(labX, "agy.exe");
    string parentLs = Path.Combine(labX, "resources", "bin", "language_server.exe");
    string parentIde = Path.Combine(labX, "resources", "app", "out", "main.js");
    string parentIdePkg = Path.Combine(labX, "resources", "app", "package.json");
    string sibBin2Agy = Path.Combine(sibBin2, "agy.exe");
    string sibEvilAgy = Path.Combine(sibBinEvil, "agy.exe");
    string juncTargetAgy = Path.Combine(outJuncTarget, "agy.exe");
    string juncTargetIde = Path.Combine(outJuncTarget, "app", "out", "main.js");
    File.WriteAllText(parentAgy, "LAB-NONEXECUTABLE-PARENT-AGY");
    File.WriteAllText(parentLs, "LAB-NONEXECUTABLE-PARENT-LS");
    File.WriteAllText(parentIde, "LAB-NONEXECUTABLE-PARENT-IDE");
    File.WriteAllText(parentIdePkg, "{\"name\":\"lab-parent\",\"version\":\"9.9.9\"}");
    File.WriteAllText(sibBin2Agy, "LAB-NONEXECUTABLE-SIBLING-BIN2");
    File.WriteAllText(sibEvilAgy, "LAB-NONEXECUTABLE-SIBLING-BINEVIL");
    File.WriteAllText(juncTargetAgy, "LAB-NONEXECUTABLE-JUNCTION-AGY");
    File.WriteAllText(juncTargetIde, "LAB-NONEXECUTABLE-JUNCTION-IDE");
    File.WriteAllText(fakeCache, "keep-cached-data");
    File.WriteAllText(fakeCacheJs, "keep-code-cache-js");
    File.WriteAllText(Path.Combine(fakePending, "patcher-pending-" + new string('b', 32) + ".json"), "{\"OperationId\":\"" + new string('b', 32) + "\",\"Action\":\"patcher-apply\",\"TargetId\":\"CliAgy\",\"NotAfterUtc\":\"2099-01-01T00:00:00Z\"}");
    File.WriteAllText(Path.Combine(fakeAgdnsLocal, "beta-gate.json"), "{\"ProxyPort\":53129}");
    File.WriteAllText(Path.Combine(fakeProgData, "keep-progdata.txt"), "keep-progdata");
    File.WriteAllText(extControlKeep, "outside-control-sentinel");

    // Non-executable launcher stubs inside X\bin.
    string cmdLauncher = Path.Combine(fxBin, "agy.cmd");
    string batLauncher = Path.Combine(fxBin, "agy.bat");
    string ps1Launcher = Path.Combine(fxBin, "agy.ps1");
    string agLauncher = Path.Combine(fxBin, "Antigravity.exe");
    string updLauncher = Path.Combine(fxBin, "Update.exe");
    string ideLauncher = Path.Combine(fxBin, "Antigravity IDE.exe");
    foreach (string l in new[] { cmdLauncher, batLauncher, ps1Launcher, agLauncher, updLauncher, ideLauncher }) {
     File.WriteAllText(l, "LAB-NONEXECUTABLE-LAUNCHER");
    }

    // Separate junction-lab so junctions inside FixtureRoot never mask clean parent-escape launcher tests.
    string juncLab = Path.Combine(baseDir, "junction-lab");
    string juncFxBin = Path.Combine(juncLab, "bin");
    Directory.CreateDirectory(juncFxBin);
    string juncAgyDir = Path.Combine(juncFxBin, "agy");
    string juncIdeDir = Path.Combine(juncFxBin, "Antigravity IDE", "resources");
    string juncVault = Path.Combine(baseDir, "junc-vault");
    string juncPending = Path.Combine(baseDir, "junc-pending");
    string juncReceipt = Path.Combine(baseDir, "junc-receipt");
    string juncCacheRoot = Path.Combine(baseDir, "junc-cache-root");
    string juncCacheSub = Path.Combine(juncCacheRoot, "CachedData");
    Directory.CreateDirectory(Path.GetDirectoryName(juncIdeDir));
    Directory.CreateDirectory(juncCacheRoot);
    bool juncAgyOk = TryCreateDirectoryJunction(juncAgyDir, outJuncTarget);
    if (juncAgyOk) junctionsToRemove.Add(juncAgyDir);
    bool juncIdeOk = TryCreateDirectoryJunction(juncIdeDir, outJuncTarget);
    if (juncIdeOk) junctionsToRemove.Add(juncIdeDir);
    bool juncVaultOk = TryCreateDirectoryJunction(juncVault, extControl);
    if (juncVaultOk) junctionsToRemove.Add(juncVault);
    bool juncPendingOk = TryCreateDirectoryJunction(juncPending, fakePending);
    if (juncPendingOk) junctionsToRemove.Add(juncPending);
    bool juncReceiptOk = TryCreateDirectoryJunction(juncReceipt, extControl);
    if (juncReceiptOk) junctionsToRemove.Add(juncReceipt);
    bool juncCacheOk = TryCreateDirectoryJunction(juncCacheSub, Path.Combine(fakeAppData, "Antigravity IDE", "CachedData"));
    if (juncCacheOk) junctionsToRemove.Add(juncCacheSub);

    string[] controlDirs = { sibBin2, sibBinEvil, outJuncTarget, Path.Combine(labX, "resources"), extControl };
    string[] controlFiles = { parentAgy };
    var controlBefore = SnapshotControl(controlDirs, controlFiles);

    var dummyRule = new PatchRule(
     "f02-dummy-cli", PatchTargetId.CliAgy, "F02 Dummy", "F02 Dummy", null, null,
     PatchKind.TextReplace, ImmutableArray<PatchByteSite>.Empty,
     ImmutableArray.Create(new PatchTextReplacement("t1", "LAB-NONEXECUTABLE", "ESCAPED", false)), false);
    var dummyIdeRule = new PatchRule(
     "f02-dummy-ide", PatchTargetId.AntigravityIde, "F02 Dummy IDE", "F02 Dummy IDE", null, null,
     PatchKind.TextReplace, ImmutableArray<PatchByteSite>.Empty,
     ImmutableArray.Create(new PatchTextReplacement("t1", "LAB-NONEXECUTABLE", "ESCAPED", false)), false);
    var dummyCat = new PatchRuleCatalog(new[] { dummyRule, dummyIdeRule });
    string dummyRulesPath = Path.Combine(baseDir, "rules-f02.json");
    File.WriteAllText(dummyRulesPath, JsonSerializer.Serialize(new { Schema = 1, Rules = dummyCat.Rules }, PatcherJson.Options));

    PatcherIsolation.ForbiddenRootsOverrideForTests = new[] { fakeAppData, fakeProgData, fakeAgdnsLocal };

    // 1. Parent escape via launcher resolution (exact F02 repro + sibling launcher variants).
    foreach (var (tid, lPath, forbiddenTarget, tag) in new[] {
     (PatchTargetId.CliAgy, cmdLauncher, parentAgy, "agy.cmd"),
     (PatchTargetId.CliAgy, batLauncher, parentAgy, "agy.bat"),
     (PatchTargetId.CliAgy, ps1Launcher, parentAgy, "agy.ps1"),
     (PatchTargetId.Antigravity, agLauncher, parentLs, "Antigravity.exe"),
     (PatchTargetId.Antigravity, updLauncher, parentLs, "Update.exe"),
     (PatchTargetId.AntigravityIde, ideLauncher, parentIde, "Antigravity IDE.exe")
    }) {
     var sOpts = new PatchScanOptions { FixtureRoot = fxBin, IncludeHostPaths = false, TargetPathOverride = lPath, Catalog = dummyCat };
     var disc = PatchScanner.DiscoverTarget(tid, sOpts, skipLargeGoScan: true);
     bool discEscaped = !string.IsNullOrEmpty(disc.Path) && !PatcherIsolation.IsPathWithin(fxBin, disc.Path);
     AssertF02(disc.Path == null && !discEscaped && disc.AdditionalPaths.All(p => PatcherIsolation.IsPathWithin(fxBin, p)),
      $"parent escape blocked on DiscoverTarget ({tag})",
      $"Path={disc.Path}, Version={disc.Version}");

     var st = PatchScanner.ScanTarget(tid, sOpts);
     bool stContained = st.State == PatchState.NotInstalled &&
                        !st.CanApply &&
                        string.IsNullOrEmpty(st.Version) &&
                        (st.TargetPath == null || PatcherIsolation.IsPathWithin(fxBin, st.TargetPath)) &&
                        !string.Equals(st.TargetPath, forbiddenTarget, StringComparison.OrdinalIgnoreCase) &&
                        st.AdditionalCopies.All(c => PatcherIsolation.IsPathWithin(fxBin, c.Path));
     AssertF02(stContained,
      $"parent escape blocked on ScanTarget without version read ({tag})",
      $"TargetPath={st.TargetPath}, Version={st.Version}, State={st.State}, Code={st.ReasonCode}");
    }

    // ShallowInventory with launcher override must not expose parent indicator.
    {
     var invOpts = new PatchScanOptions { FixtureRoot = fxBin, IncludeHostPaths = false, TargetPathOverride = cmdLauncher, Catalog = dummyCat };
     var inv = PatchScanner.ShallowInventory(invOpts);
     bool anyOutside = inv.Any(e => !string.IsNullOrEmpty(e.Path) && !PatcherIsolation.IsPathWithin(fxBin, e.Path));
     AssertF02(!anyOutside, "parent escape blocked on ShallowInventory (agy.cmd)",
      string.Join(";", inv.Where(e => e.Path != null).Select(e => e.Path)));
    }

    // Executor DryRun, Apply (direct + repeat), Restore, and Cancel on escaping launcher must never escape or mutate parent.
    {
     var eOpts = new PatchExecutionOptions {
      FixtureRoot = fxBin, IncludeHostPaths = false, AllowElevation = false,
      TargetPathOverride = cmdLauncher, Catalog = dummyCat
     };
     var dry = PatchExecutor.PreviewDryRun(PatchTargetId.CliAgy, "f02-dummy-cli", eOpts);
     AssertF02(!dry.Success && (dry.TargetPath == null || PatcherIsolation.IsPathWithin(fxBin, dry.TargetPath)),
      "parent escape blocked on PreviewDryRun (agy.cmd)",
      $"ok={dry.Success}, path={dry.TargetPath}, code={dry.ReasonCode}");

     var ap1 = PatchExecutor.Apply(PatchTargetId.CliAgy, "f02-dummy-cli", null, eOpts);
     var ap2 = PatchExecutor.Apply(PatchTargetId.CliAgy, "f02-dummy-cli", null, eOpts);
     var rs = PatchExecutor.Restore(PatchTargetId.CliAgy, eOpts);
     AssertF02(!ap1.Success && !ap2.Success && !rs.Success &&
               (ap1.TargetPath == null || PatcherIsolation.IsPathWithin(fxBin, ap1.TargetPath)) &&
               (ap2.TargetPath == null || PatcherIsolation.IsPathWithin(fxBin, ap2.TargetPath)) &&
               (rs.TargetPath == null || PatcherIsolation.IsPathWithin(fxBin, rs.TargetPath)),
      "parent escape blocked on Apply, repeat Apply, and Restore",
      $"ap1={ap1.ReasonCode}:{ap1.TargetPath}, ap2={ap2.ReasonCode}:{ap2.TargetPath}, rs={rs.ReasonCode}:{rs.TargetPath}");

     bool cancelHit = false;
     try {
      PatchExecutor.ApplyAsync(PatchTargetId.CliAgy, "f02-dummy-cli", null, eOpts, new System.Threading.CancellationToken(true)).GetAwaiter().GetResult();
     } catch (OperationCanceledException) { cancelHit = true; }
     AssertF02(cancelHit, "cancelled ApplyAsync on escaping launcher exits cleanly with OperationCanceledException");
    }

    // 2. CLI with --patcher-test-root ONLY (single-target scan, multi-target scan, dry-run, apply, repeat apply, restore).
    {
     string cliSingleOut = RunCliCapture(new[] { "--patcher-scan", "cli", "--patcher-test-root", fxBin, "--target-path", cmdLauncher }, out bool h1, out int e1, out string err1);
     bool singleLeaked = cliSingleOut.IndexOf(parentAgy, StringComparison.OrdinalIgnoreCase) >= 0 ||
                         cliSingleOut.IndexOf(parentAgy.Replace("\\", "\\\\"), StringComparison.OrdinalIgnoreCase) >= 0;
     AssertF02(h1 && !singleLeaked, "CLI --patcher-scan cli does not escape via launcher", $"exit={e1}, err={err1}, out={cliSingleOut}");

     string cliMultiOut = RunCliCapture(new[] { "--patcher-scan", "--patcher-test-root", fxBin, "--target-path", cmdLauncher }, out bool h2, out int e2, out string err2);
     bool multiLeaked = cliMultiOut.IndexOf(parentAgy, StringComparison.OrdinalIgnoreCase) >= 0 ||
                        cliMultiOut.IndexOf(parentAgy.Replace("\\", "\\\\"), StringComparison.OrdinalIgnoreCase) >= 0;
     AssertF02(h2 && !multiLeaked && cliMultiOut.IndexOf("REPARSE_POINT_REJECTED", StringComparison.OrdinalIgnoreCase) < 0,
      "CLI --patcher-scan multi-target does not escape or misreport REPARSE_POINT_REJECTED for launcher",
      $"exit={e2}, err={err2}");

     string cliDryOut = RunCliCapture(new[] { "--patcher-dry-run", "cli", "--patcher-test-root", fxBin, "--target-path", cmdLauncher, "--patcher-rules", dummyRulesPath }, out bool h3, out int e3, out _);
     AssertF02(h3 && e3 != 0 && cliDryOut.IndexOf(parentAgy.Replace("\\", "\\\\"), StringComparison.OrdinalIgnoreCase) < 0,
      "CLI --patcher-dry-run refuses escaping launcher", $"exit={e3}");

     string cliAp1 = RunCliCapture(new[] { "--patcher-apply", "cli", "--rule", "f02-dummy-cli", "--patcher-test-root", fxBin, "--target-path", cmdLauncher, "--patcher-rules", dummyRulesPath }, out bool h4, out int e4, out _);
     string cliAp2 = RunCliCapture(new[] { "--patcher-apply", "cli", "--rule", "f02-dummy-cli", "--patcher-test-root", fxBin, "--target-path", cmdLauncher, "--patcher-rules", dummyRulesPath }, out bool h5, out int e5, out _);
     string cliRs = RunCliCapture(new[] { "--patcher-restore", "cli", "--patcher-test-root", fxBin, "--target-path", cmdLauncher }, out bool h6, out int e6, out _);
     AssertF02(h4 && e4 != 0 && h5 && e5 != 0 && h6 && e6 != 0 &&
               cliAp1.IndexOf(parentAgy.Replace("\\", "\\\\"), StringComparison.OrdinalIgnoreCase) < 0 &&
               cliRs.IndexOf(parentAgy.Replace("\\", "\\\\"), StringComparison.OrdinalIgnoreCase) < 0,
      "CLI --patcher-apply (x2) and --patcher-restore refuse escaping launcher",
      $"e4={e4}, e5={e5}, e6={e6}");
    }

    // 3. Sibling directory with identical prefix (X\bin vs X\bin2 and X\bin-evil).
    {
     AssertF02(!PatcherIsolation.IsPathWithin(fxBin, sibBin2Agy) &&
               !PatcherIsolation.IsPathWithin(fxBin, sibEvilAgy) &&
               !PatcherIsolation.IsPathWithin(fxBin + "\\", sibBin2Agy) &&
               !PatcherIsolation.IsPathWithin(fxBin.Replace('\\', '/'), sibEvilAgy) &&
               !PatchScanner.IsSubPath(fxBin, sibBin2Agy) &&
               !PatchScanner.IsSubPath(fxBin, sibEvilAgy) &&
               !PatchScanner.IsSubPath(fxBin.Replace('\\', '/'), sibBin2Agy),
      "sibling prefix boundary rejected by IsPathWithin and IsSubPath (incl. trailing/forward slash)");

     foreach (string badSib in new[] { sibBin2Agy, sibEvilAgy, Path.Combine(fxBin, "..", "bin2", "agy.exe"), Path.Combine(fxBin, "..", "bin-evil", "agy.exe") }) {
      var stSib = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions {
       FixtureRoot = fxBin, IncludeHostPaths = false, TargetPathOverride = badSib, Catalog = dummyCat
      });
      AssertF02(stSib.TargetPath == null && !stSib.CanApply,
       $"sibling prefix override refused ({Path.GetFileName(Path.GetDirectoryName(Path.GetFullPath(badSib)))})",
       $"TargetPath={stSib.TargetPath}, Code={stSib.ReasonCode}");
     }
     RunCliCapture(new[] { "--patcher-apply", "cli", "--rule", "f02-dummy-cli", "--patcher-test-root", fxBin, "--target-path", sibBin2Agy, "--patcher-rules", dummyRulesPath }, out bool hSib, out int eSib, out _);
     AssertF02(hSib && eSib != 0, "CLI refuses sibling prefix --target-path", $"exit={eSib}");
    }

    // 4. Reparse points / junctions escaping FixtureRoot, VaultRoot, PendingRoot, ReceiptRoot, CacheRootsOverride.
    if (juncAgyOk && juncIdeOk) {
     var jOpts = new PatchScanOptions { FixtureRoot = juncFxBin, IncludeHostPaths = false, Catalog = dummyCat };
     var jDisc = PatchScanner.DiscoverTarget(PatchTargetId.CliAgy, jOpts, skipLargeGoScan: true);
     AssertF02(jDisc.Path == null && !string.IsNullOrEmpty(jDisc.ReparseErrorPath),
      "junction inside FixtureRoot (agy -> outside-junc) refused by DiscoverTarget",
      $"Path={jDisc.Path}, Reparse={jDisc.ReparseErrorPath}");

     var jScan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions {
      FixtureRoot = juncFxBin, IncludeHostPaths = false, TargetPathOverride = Path.Combine(juncAgyDir, "agy.exe"), Catalog = dummyCat
     });
     AssertF02(jScan.TargetPath == null && jScan.ReasonCode == PatcherCodes.SymlinkOrReparseRejected,
      "junction TargetPathOverride refused with REPARSE_POINT_REJECTED",
      $"TargetPath={jScan.TargetPath}, Code={jScan.ReasonCode}");

     var jIdeScan = PatchScanner.ScanTarget(PatchTargetId.AntigravityIde, new PatchScanOptions {
      FixtureRoot = juncFxBin, IncludeHostPaths = false, TargetPathOverride = Path.Combine(juncIdeDir, "app", "out", "main.js"), Catalog = dummyCat
     });
     AssertF02(jIdeScan.TargetPath == null && jIdeScan.ReasonCode == PatcherCodes.SymlinkOrReparseRejected,
      "IDE junction TargetPathOverride refused with REPARSE_POINT_REJECTED",
      $"TargetPath={jIdeScan.TargetPath}, Code={jIdeScan.ReasonCode}");

     RunCliCapture(new[] { "--patcher-apply", "cli", "--rule", "f02-dummy-cli", "--patcher-test-root", juncFxBin, "--target-path", Path.Combine(juncAgyDir, "agy.exe"), "--patcher-rules", dummyRulesPath }, out bool hJ, out int eJ, out _);
     AssertF02(hJ && eJ != 0, "CLI refuses junction escaping FixtureRoot", $"exit={eJ}");
    } else {
     Console.WriteLine("SKIP F02: NTFS target junction creation unsupported in this environment");
    }

    if (juncVaultOk && juncPendingOk && juncReceiptOk && juncCacheOk) {
     foreach (var (lbl, vr, pr, rr) in new[] {
      ("VaultRoot", juncVault, (string)null, (string)null),
      ("PendingRoot", Path.Combine(baseDir, "iso-v-ok"), juncPending, (string)null),
      ("ReceiptRoot", Path.Combine(baseDir, "iso-v-ok"), (string)null, juncReceipt)
     }) {
      bool threw = false;
      try {
       PatcherIsolation.Resolve(fxBin, vr, pr, rr, includeHostPaths: false, allowElevation: false, targetPathForVault: null, callerUserProfileOverride: null);
      } catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) {
       threw = true;
      }
      AssertF02(threw, $"junction {lbl} refused by PatcherIsolation.Resolve");
     }
     var cacheJuncOpts = new PatchExecutionOptions {
      FixtureRoot = fxBin, VaultRoot = Path.Combine(baseDir, "iso-v-ok"), IncludeHostPaths = false, AllowElevation = false,
      Catalog = dummyCat, CacheRootsOverride = new[] { juncCacheRoot }
     };
     AssertF02(!PatchExecutor.GetElectronCacheDirs(PatchTargetId.AntigravityIde, cacheJuncOpts, Path.Combine(fxBin, "main.js")).Any(),
      "junction CacheRootsOverride refused");
    } else {
     Console.WriteLine("SKIP F02: NTFS storage/cache junction creation unsupported in this environment");
    }

    // 5. Missing tail segment inside and outside FixtureRoot (must not escape or create dirs/files).
    {
     string missingInside = Path.Combine(fxBin, "missing-sub", "agy.exe");
     string missingOutside = Path.Combine(labX, "missing-parent", "agy.exe");
     string missingTraversal = Path.Combine(fxBin, "..", "missing-sibling", "agy.exe");
     foreach (var (lbl, path) in new[] { ("inside", missingInside), ("outside", missingOutside), ("traversal", missingTraversal) }) {
      var stMiss = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions {
       FixtureRoot = fxBin, IncludeHostPaths = false, TargetPathOverride = path, Catalog = dummyCat
      });
      bool missSafe = stMiss.State == PatchState.NotInstalled &&
                      !stMiss.CanApply &&
                      !File.Exists(path) &&
                      !Directory.Exists(Path.GetDirectoryName(path)) &&
                      (lbl == "inside"
                       ? (stMiss.TargetPath == null || PatcherIsolation.IsPathWithin(fxBin, stMiss.TargetPath))
                       : stMiss.TargetPath == null);
      AssertF02(missSafe,
       $"missing tail segment ({lbl}) fails closed without creating paths or escaping",
       $"TargetPath={stMiss.TargetPath}, State={stMiss.State}, Code={stMiss.ReasonCode}");
     }
    }

    // 6. Secondary/additional copies and ViewedCopyOverride outside FixtureRoot.
    {
     string fxWithCopy = Path.Combine(baseDir, "sec-lab");
     string fxSecRoot = Path.Combine(fxWithCopy, "bin");
     string fxSecCopyInside = Path.Combine(fxSecRoot, "agy", "agy.exe");
     string fxSecLauncher = Path.Combine(fxSecRoot, "agy.cmd");
     string fxSecOutside = Path.Combine(fxWithCopy, "agy.exe");
     string fxSecPrefixSib = Path.Combine(fxWithCopy, "bin2", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(fxSecCopyInside));
     Directory.CreateDirectory(Path.GetDirectoryName(fxSecPrefixSib));
     File.WriteAllText(fxSecCopyInside, "LAB-INSIDE-COPY");
     File.WriteAllText(fxSecLauncher, "LAB-LAUNCHER-WITH-COPY");
     File.WriteAllText(fxSecOutside, "LAB-OUTSIDE-PARENT");
     File.WriteAllText(fxSecPrefixSib, "LAB-OUTSIDE-SIBLING");
     var secSnapBefore = SnapshotControl(new[] { Path.GetDirectoryName(fxSecPrefixSib) }, new[] { fxSecOutside });

     var secOpts = new PatchScanOptions {
      FixtureRoot = fxSecRoot, IncludeHostPaths = false, TargetPathOverride = fxSecLauncher, Catalog = dummyCat
     };
     var secDisc = PatchScanner.DiscoverTarget(PatchTargetId.CliAgy, secOpts, skipLargeGoScan: true);
     AssertF02((secDisc.Path == null || PatcherIsolation.IsPathWithin(fxSecRoot, secDisc.Path)) &&
               secDisc.AdditionalPaths.All(p => PatcherIsolation.IsPathWithin(fxSecRoot, p)),
      "launcher with existing inside copy still never escapes to parent or sibling prefix",
      $"Path={secDisc.Path}, Extras={string.Join(",", secDisc.AdditionalPaths)}");

     var secViewed = PatchScanner.DiscoverTarget(PatchTargetId.CliAgy, new PatchScanOptions {
      FixtureRoot = fxSecRoot, IncludeHostPaths = false,
      ViewedCopyOverrides = new Dictionary<PatchTargetId, string> { [PatchTargetId.CliAgy] = fxSecOutside }
     }, skipLargeGoScan: true);
     AssertF02(secViewed.Path == null || PatcherIsolation.IsPathWithin(fxSecRoot, secViewed.Path),
      "ViewedCopyOverride outside FixtureRoot refused",
      $"Path={secViewed.Path}");

     var secInv = PatchScanner.ShallowInventory(new PatchScanOptions { FixtureRoot = fxSecRoot, IncludeHostPaths = false });
     AssertF02(secInv.All(e => e.Path == null || PatcherIsolation.IsPathWithin(fxSecRoot, e.Path)),
      "ShallowInventory returns only targets strictly inside FixtureRoot",
      string.Join(";", secInv.Where(e => e.Path != null).Select(e => e.Path)));

     var secSnapAfter = SnapshotControl(new[] { Path.GetDirectoryName(fxSecPrefixSib) }, new[] { fxSecOutside });
     AssertF02(SnapshotsEqual(secSnapBefore, secSnapAfter, out string secDiff),
      "secondary-copy outside files unchanged byte-for-byte", secDiff);
    }

    // 7. Default VaultRoot / PendingRoot / ReceiptRoot stay strictly inside FixtureRoot; forbidden host roots rejected.
    {
     var resolvedDefault = PatcherIsolation.Resolve(fxBin, null, null, null, includeHostPaths: false, allowElevation: false, targetPathForVault: null, callerUserProfileOverride: null);
     AssertF02(PatcherIsolation.IsPathWithin(fxBin, resolvedDefault.VaultRoot) &&
               PatcherIsolation.IsPathWithin(fxBin, resolvedDefault.PendingRoot) &&
               PatcherIsolation.IsPathWithin(fxBin, resolvedDefault.ReceiptRoot),
      "default isolated VaultRoot, PendingRoot, ReceiptRoot stay inside FixtureRoot",
      $"v={resolvedDefault.VaultRoot}, p={resolvedDefault.PendingRoot}, r={resolvedDefault.ReceiptRoot}");

     foreach (var (lbl, vr, pr, rr) in new[] {
      ("forbidden VaultRoot", Path.Combine(fakeProgData, "AGDNS", "patcher"), (string)null, (string)null),
      ("forbidden PendingRoot", Path.Combine(baseDir, "iso-v-ok"), fakePending, (string)null),
      ("forbidden ReceiptRoot", Path.Combine(baseDir, "iso-v-ok"), (string)null, Path.Combine(fakeAgdnsLocal, "receipts")),
      ("ancestor of forbidden root", extControl, (string)null, (string)null)
     }) {
      bool rejected = false;
      try {
       PatcherIsolation.Resolve(fxBin, vr, pr, rr, includeHostPaths: false, allowElevation: false, targetPathForVault: null, callerUserProfileOverride: null);
      } catch (PatcherException ex) when (ex.Code == PatcherCodes.InvalidRule) {
       rejected = true;
      }
      AssertF02(rejected, $"PatcherIsolation.Resolve rejects {lbl}");
     }

     // Error path: invalid rules file fails closed cleanly via CLI without touching controls.
     string badRulesFile = Path.Combine(baseDir, "bad-rules.json");
     File.WriteAllText(badRulesFile, "{not valid json");
     RunCliCapture(new[] { "--patcher-apply", "cli", "--rule", "x", "--patcher-test-root", fxBin, "--patcher-rules", badRulesFile }, out bool hBad, out int eBad, out _);
     AssertF02(hBad && eBad != 0, "CLI error path (invalid rules JSON) fails closed cleanly", $"exit={eBad}");
    }

    // 8. Positive happy path: legitimate launcher strictly inside FixtureRoot succeeds (CLI + direct + repeat + restore + synthetic cache cleanup).
    {
     string happyRoot = Path.Combine(baseDir, "happy-cli");
     string happyBin = Path.Combine(happyRoot, "bin");
     string happyVault = Path.Combine(happyRoot, ".agdns-test", "vault");
     Directory.CreateDirectory(happyBin);
     string happyLauncher = Path.Combine(happyBin, "agy.cmd");
     string happyAgy = Path.Combine(happyRoot, "agy.exe");
     byte[] origAgy = new byte[] { 0x4D, 0x5A, 0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02 };
     File.WriteAllText(happyLauncher, "LAB-HAPPY-LAUNCHER");
     File.WriteAllBytes(happyAgy, origAgy);
     File.WriteAllText(Path.Combine(happyRoot, "agy.version.json"), "{\"version\":\"1.5.31\"}");
     string origAgySha = PatcherNativeIo.Sha256Hex(origAgy);

     var happyRule = new PatchRule(
      "f02-happy-cli", PatchTargetId.CliAgy, "F02 Happy CLI", "F02 Happy CLI", "1.5.0", "1.99.99",
      PatchKind.BinaryFixedLength,
      ImmutableArray.Create(new PatchByteSite("h1", "AA BB CC DD 01 02", 4, "01 02", "90 90", false)),
      ImmutableArray<PatchTextReplacement>.Empty, false);
     var happyIdeRule = new PatchRule(
      "f02-happy-ide", PatchTargetId.AntigravityIde, "F02 Happy IDE", "F02 Happy IDE", null, null,
      PatchKind.TextReplace, ImmutableArray<PatchByteSite>.Empty,
      ImmutableArray.Create(new PatchTextReplacement("i1", "'happy-before'", "'happy-after'", false)), false);
     var happyCat = new PatchRuleCatalog(new[] { happyRule, happyIdeRule });
     string happyRulesPath = Path.Combine(happyRoot, "rules-happy.json");
     File.WriteAllText(happyRulesPath, JsonSerializer.Serialize(new { Schema = 1, Rules = happyCat.Rules }, PatcherJson.Options));

     var hOpts = new PatchExecutionOptions {
      FixtureRoot = happyRoot, IncludeHostPaths = false, AllowElevation = false,
      TargetPathOverride = happyLauncher, Catalog = happyCat
     };
     var hScan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions {
      FixtureRoot = happyRoot, IncludeHostPaths = false, TargetPathOverride = happyLauncher, Catalog = happyCat
     });
     AssertF02(string.Equals(hScan.TargetPath, Path.GetFullPath(happyAgy), StringComparison.OrdinalIgnoreCase) &&
               hScan.State == PatchState.Unpatched && hScan.CanApply,
      "happy path: legitimate launcher inside FixtureRoot resolves parent target inside FixtureRoot",
      $"TargetPath={hScan.TargetPath}, State={hScan.State}, Code={hScan.ReasonCode}");

     string hCliScan = RunCliCapture(new[] { "--patcher-scan", "cli", "--patcher-test-root", happyRoot, "--target-path", happyLauncher, "--patcher-rules", happyRulesPath }, out bool hs, out int es, out _);
     string hCliDry = RunCliCapture(new[] { "--patcher-dry-run", "cli", "--patcher-test-root", happyRoot, "--target-path", happyLauncher, "--patcher-rules", happyRulesPath }, out bool hd, out int ed, out _);
     string hCliAp1 = RunCliCapture(new[] { "--patcher-apply", "cli", "--rule", "f02-happy-cli", "--patcher-test-root", happyRoot, "--target-path", happyLauncher, "--patcher-rules", happyRulesPath }, out bool ha1, out int ea1, out _);
     string hCliAp2 = RunCliCapture(new[] { "--patcher-apply", "cli", "--rule", "f02-happy-cli", "--patcher-test-root", happyRoot, "--target-path", happyLauncher, "--patcher-rules", happyRulesPath }, out bool ha2, out int ea2, out _);
     bool patchedBytesOk = !File.ReadAllBytes(happyAgy).SequenceEqual(origAgy);
     string hCliRs = RunCliCapture(new[] { "--patcher-restore", "cli", "--patcher-test-root", happyRoot, "--target-path", happyLauncher }, out bool hr, out int er, out _);
     AssertF02(hs && es == 0 && hd && ed == 0 && ha1 && ea1 == 0 && ha2 && ea2 == 0 && patchedBytesOk &&
               hr && er == 0 && PatcherNativeIo.Sha256Hex(File.ReadAllBytes(happyAgy)) == origAgySha &&
               Directory.Exists(happyVault),
      "happy path: CLI scan/dry-run/apply/repeat/restore through inside-root launcher succeeds and stores vault inside FixtureRoot",
      $"es={es}, ed={ed}, ea1={ea1}, ea2={ea2}, er={er}, out1={hCliAp1}, outR={hCliRs}");

     // Happy path IDE + synthetic cache cleanup strictly inside designated temp cache.
     string happyIdeDir = Path.Combine(baseDir, "happy-ide");
     string happyIdeLauncher = Path.Combine(happyIdeDir, "Antigravity IDE.exe");
     string happyMainJs = Path.Combine(happyIdeDir, "resources", "app", "out", "main.js");
     string synthCache = Path.Combine(happyIdeDir, "synth-cache");
     string synthCachedData = Path.Combine(synthCache, "CachedData");
     string synthCodeCache = Path.Combine(synthCache, "Code Cache", "js");
     Directory.CreateDirectory(Path.GetDirectoryName(happyMainJs));
     Directory.CreateDirectory(synthCachedData);
     Directory.CreateDirectory(synthCodeCache);
     File.WriteAllText(happyIdeLauncher, "LAB-HAPPY-IDE-LAUNCHER");
     File.WriteAllText(happyMainJs, "const flag = 'happy-before';");
     File.WriteAllText(Path.Combine(synthCachedData, "old.jsc"), "stale");
     File.WriteAllText(Path.Combine(synthCodeCache, "old.bin"), "stale");
     var ideOpts = new PatchExecutionOptions {
      FixtureRoot = happyIdeDir, IncludeHostPaths = false, AllowElevation = false,
      TargetPathOverride = happyIdeLauncher, Catalog = happyCat,
      CacheRootsOverride = new[] { synthCache }
     };
     var ideAp = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "f02-happy-ide", null, ideOpts);
     var ideRs = PatchExecutor.Restore(PatchTargetId.AntigravityIde, ideOpts);
     AssertF02(ideAp.Success && ideAp.CacheCleared && !Directory.Exists(synthCachedData) && !Directory.Exists(synthCodeCache) &&
               ideRs.Success && File.ReadAllText(happyMainJs) == "const flag = 'happy-before';",
      "happy path: IDE launcher resolves inside root, clears only synthetic cache, and restores cleanly",
      $"ap={ideAp.Success}:{ideAp.ReasonCode}, cleared={ideAp.CacheCleared}, rs={ideRs.Success}");
    }

    // 9. Byte-for-byte + filename-list invariance for ALL control files outside FixtureRoot.
    var controlAfter = SnapshotControl(controlDirs, controlFiles);
    AssertF02(SnapshotsEqual(controlBefore, controlAfter, out string controlDiff),
     "all outside-fixture control files (names + SHA-256) remain byte-identical",
     controlDiff);
   } finally {
    PatcherIsolation.ForbiddenRootsOverrideForTests = prevForbidden;
    foreach (string jp in junctionsToRemove) {
     try { if (Directory.Exists(jp)) Directory.Delete(jp, recursive: false); } catch { }
    }
   }

   if (failures.Count > 0) {
    throw new Exception($"F02 containment checks failed ({failures.Count}):\n" + string.Join("\n", failures));
   }
  }

  internal static void RunF03AtomicReplaceTests(string f03Root) {
   var failures = new List<string>();
   void AssertF03(bool cond, string label, string detail = null) {
    if (cond) {
     Check(true, "F03: " + label);
    } else {
     string msg = "FAIL F03: " + label + (string.IsNullOrWhiteSpace(detail) ? "" : " [" + detail + "]");
     Console.WriteLine(msg);
     failures.Add(msg);
    }
   }

   string baseDir = Path.GetFullPath(f03Root);
   if (Directory.Exists(baseDir)) Directory.Delete(baseDir, recursive: true);
   Directory.CreateDirectory(baseDir);

   var ideRule = new PatchRule(
    "f03-ide-rule", PatchTargetId.AntigravityIde, "F03 IDE", "F03 IDE", "2.5.0", "2.99.99",
    PatchKind.TextReplace, ImmutableArray<PatchByteSite>.Empty,
    ImmutableArray.Create(new PatchTextReplacement("t1", "MODE_ORIG_A", "MODE_PATCH_P", false)), false);
   var cat = new PatchRuleCatalog(new[] { ideRule });
   byte[] origA = Encoding.UTF8.GetBytes("const mode = 'MODE_ORIG_A'; // synthetic A");
   byte[] extB = Encoding.UTF8.GetBytes("const mode = 'MODE_EXT_B!'; // synthetic external update B");
   string shaA = PatcherNativeIo.Sha256Hex(origA);
   string shaB = PatcherNativeIo.Sha256Hex(extB);

   (string fx, string vault, string pending, string target) MakeIdeFixture(string name) {
    string fx = Path.Combine(baseDir, name);
    string vault = Path.Combine(fx, ".agdns-test", "vault");
    string pending = Path.Combine(fx, ".agdns-test", "pending");
    string target = Path.Combine(fx, "Antigravity IDE", "resources", "app", "out", "main.js");
    string pkg = Path.Combine(fx, "Antigravity IDE", "resources", "app", "package.json");
    Directory.CreateDirectory(Path.GetDirectoryName(target));
    File.WriteAllBytes(target, origA);
    File.WriteAllText(pkg, "{\"name\":\"antigravity-ide\",\"version\":\"2.6.0\"}");
    return (fx, vault, pending, target);
   }

   // 1. Happy path Apply + Restore: both sides verified, zero leftover .agdns.prev / .agdns.tmp files.
   {
    var (fx, vault, pending, target) = MakeIdeFixture("happy");
    var opts = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat
    };
    var ap = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "f03-ide-rule", shaA, opts);
    string dir = Path.GetDirectoryName(target);
    var leftoversAp = Directory.GetFiles(dir, "*.agdns.prev").Concat(Directory.GetFiles(dir, "*.agdns.tmp")).ToArray();
    var rs = PatchExecutor.Restore(PatchTargetId.AntigravityIde, opts);
    var leftoversRs = Directory.GetFiles(dir, "*.agdns.prev").Concat(Directory.GetFiles(dir, "*.agdns.tmp")).ToArray();
    AssertF03(ap.Success && ap.ResultingState == PatchState.Patched && leftoversAp.Length == 0 &&
              rs.Success && rs.ResultingState == PatchState.Unpatched && leftoversRs.Length == 0 &&
              PatcherNativeIo.Sha256Hex(File.ReadAllBytes(target)) == shaA,
     "happy path Apply and Restore verify both sides and clean up prev/tmp files",
     $"ap={ap.Success}:{ap.ReasonCode}, leftoversAp={leftoversAp.Length}, rs={rs.Success}:{rs.ReasonCode}, leftoversRs={leftoversRs.Length}");
   }

   // 2. Apply: swap destination A -> B strictly AFTER expected SHA A check and BEFORE File.Replace.
   //    B must be preserved in displaced .agdns.prev (never deleted), journal stays Applying (no rollback), no auto-overwrite.
   {
    var (fx, vault, pending, target) = MakeIdeFixture("swap-apply");
    int hookHits = 0;
    var swapOpts = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     AfterDestShaCheckBeforeReplaceTestHook = path => {
      hookHits++;
      File.WriteAllBytes(path, extB);
     }
    };
    var ap = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "f03-ide-rule", shaA, swapOpts);
    var prevFiles = Directory.GetFiles(Path.GetDirectoryName(target), "*.agdns.prev");
    bool prevHasB = prevFiles.Length == 1 && PatcherNativeIo.Sha256Hex(File.ReadAllBytes(prevFiles[0])) == shaB;
    var entry = new PatchJournal(vault).FindEntryReadOnly(target);
    AssertF03(!ap.Success && ap.ResultingState == PatchState.RecoveryNeeded &&
              ap.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
              hookHits == 1 && prevHasB &&
              entry != null && entry.Phase == "Applying" && entry.OrigHash == shaA,
     "Apply swap A->B after expected-SHA check preserves displaced B, keeps Applying journal, no auto-overwrite",
     $"ok={ap.Success}, state={ap.ResultingState}, code={ap.ReasonCode}, hits={hookHits}, prevCount={prevFiles.Length}, prevHasB={prevHasB}, phase={entry?.Phase}");
    // Confirm manual recovery is still possible from the preserved prev backup.
    File.Copy(prevFiles[0], target, overwrite: true);
    AssertF03(PatcherNativeIo.Sha256Hex(File.ReadAllBytes(target)) == shaB,
     "Apply swap A->B allows manual recovery of exact B bytes from preserved .agdns.prev");
   }

   // 3. Restore: swap destination patched -> B strictly AFTER expected SHA check and BEFORE File.Replace.
   //    B must be preserved in .agdns.prev, journal stays Restoring (no rollback), no auto-overwrite.
   {
    var (fx, vault, pending, target) = MakeIdeFixture("swap-restore");
    var baseOpts = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat
    };
    var ap = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "f03-ide-rule", shaA, baseOpts);
    string patchedSha = ap.AfterSha256;
    int hookHits = 0;
    var swapRestoreOpts = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     AfterDestShaCheckBeforeReplaceTestHook = path => {
      hookHits++;
      File.WriteAllBytes(path, extB);
     }
    };
    var rs = PatchExecutor.Restore(PatchTargetId.AntigravityIde, swapRestoreOpts);
    var prevFiles = Directory.GetFiles(Path.GetDirectoryName(target), "*.agdns.prev");
    bool prevHasB = prevFiles.Length == 1 && PatcherNativeIo.Sha256Hex(File.ReadAllBytes(prevFiles[0])) == shaB;
    var entry = new PatchJournal(vault).FindEntryReadOnly(target);
    AssertF03(ap.Success && !rs.Success && rs.ResultingState == PatchState.RecoveryNeeded &&
              rs.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
              hookHits == 1 && prevHasB &&
              entry != null && entry.Phase == "Restoring" && entry.PatchedHash == patchedSha,
     "Restore swap after expected-SHA check preserves displaced B, keeps Restoring journal, no auto-overwrite",
     $"ok={rs.Success}, state={rs.ResultingState}, code={rs.ReasonCode}, hits={hookHits}, prevCount={prevFiles.Length}, prevHasB={prevHasB}, phase={entry?.Phase}");
   }

   // 4. Apply: fail ALL post-replace reads on canonical (IOException, UnauthorizedAccessException, PatcherException(TargetInUse)).
   //    prevBackup must NOT be deleted in finally, journal stays Applying, manual recovery from prevBackup restores exact A.
   foreach (var (lbl, exFactory) in new (string, Func<Exception>)[] {
    ("io", () => new IOException("Simulated persistent readback IO failure")),
    ("acl", () => new UnauthorizedAccessException("Simulated readback ACL failure")),
    ("inuse", () => new PatcherException(PatcherCodes.TargetInUse, "Simulated persistent TargetInUse"))
   }) {
    var (fx, vault, pending, target) = MakeIdeFixture("rb-c-" + lbl);
    int faultHits = 0;
    var rbOpts = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     ReadbackFaultTestHook = (path, attempt) => {
      if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase)) {
       faultHits++;
       return exFactory();
      }
      return null;
     }
    };
    var ap = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "f03-ide-rule", shaA, rbOpts);
    var prevFiles = Directory.GetFiles(Path.GetDirectoryName(target), "*.agdns.prev");
    bool prevHasA = prevFiles.Length == 1 && PatcherNativeIo.Sha256Hex(File.ReadAllBytes(prevFiles[0])) == shaA;
    var entry = new PatchJournal(vault).FindEntryReadOnly(target);
    AssertF03(!ap.Success && ap.ResultingState == PatchState.RecoveryNeeded &&
              ap.ReasonCode == PatcherCodes.PostWriteVerifyFailed &&
              faultHits >= 1 && prevHasA &&
              entry != null && entry.Phase == "Applying" && entry.OrigHash == shaA,
     $"all canonical readbacks fail ({lbl}): prevBackup retained, Applying journal intact, no auto-overwrite",
     $"ok={ap.Success}, state={ap.ResultingState}, code={ap.ReasonCode}, hits={faultHits}, prevCount={prevFiles.Length}, prevHasA={prevHasA}, phase={entry?.Phase}");
    if (prevFiles.Length == 1) {
     File.Copy(prevFiles[0], target, overwrite: true);
     AssertF03(PatcherNativeIo.Sha256Hex(File.ReadAllBytes(target)) == shaA,
      $"all canonical readbacks fail ({lbl}): manual recovery restores exact A");
    } else {
     AssertF03(false, $"all canonical readbacks fail ({lbl}): manual recovery restores exact A", $"prevCount={prevFiles.Length}");
    }
   }

   // 5. Apply: canonical succeeds, fail ALL post-replace reads on displaced prevBackup (.agdns.prev).
   //    prevBackup must NOT be deleted in finally, journal stays Applying.
   {
    var (fx, vault, pending, target) = MakeIdeFixture("rb-prev");
    int prevFaultHits = 0;
    var rbPrevOpts = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     ReadbackFaultTestHook = (path, attempt) => {
      if (path.EndsWith(".agdns.prev", StringComparison.OrdinalIgnoreCase)) {
       prevFaultHits++;
       return new IOException("Simulated displaced backup readback failure");
      }
      return null;
     }
    };
    var ap = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "f03-ide-rule", shaA, rbPrevOpts);
    var prevFiles = Directory.GetFiles(Path.GetDirectoryName(target), "*.agdns.prev");
    bool prevHasA = prevFiles.Length == 1 && PatcherNativeIo.Sha256Hex(File.ReadAllBytes(prevFiles[0])) == shaA;
    var entry = new PatchJournal(vault).FindEntryReadOnly(target);
    AssertF03(!ap.Success && ap.ResultingState == PatchState.RecoveryNeeded &&
              ap.ReasonCode == PatcherCodes.PostWriteVerifyFailed &&
              prevFaultHits >= 1 && prevHasA &&
              entry != null && entry.Phase == "Applying" && entry.OrigHash == shaA,
     "all displaced-backup readbacks fail: prevBackup retained, Applying journal intact",
     $"ok={ap.Success}, state={ap.ResultingState}, code={ap.ReasonCode}, hits={prevFaultHits}, prevCount={prevFiles.Length}, prevHasA={prevHasA}, phase={entry?.Phase}");
   }

   if (failures.Count > 0) {
    throw new Exception($"F03 atomic-replace checks failed ({failures.Count}):\n" + string.Join("\n", failures));
   }
  }

  internal static void RunF09PendingRestoreTests(string f09Root) {
   var failures = new List<string>();
   void AssertF09(bool cond, string label, string detail = null) {
    if (cond) {
     Check(true, "F09: " + label);
    } else {
     string msg = "FAIL F09: " + label + (string.IsNullOrWhiteSpace(detail) ? "" : " [" + detail + "]");
     Console.WriteLine(msg);
     failures.Add(msg);
    }
   }

   string baseDir = Path.GetFullPath(f09Root);
   if (Directory.Exists(baseDir)) Directory.Delete(baseDir, recursive: true);
   Directory.CreateDirectory(baseDir);

   var ideRule = new PatchRule(
    "f09-ide-rule", PatchTargetId.AntigravityIde, "F09 IDE", "F09 IDE", "2.5.0", "2.99.99",
    PatchKind.TextReplace, ImmutableArray<PatchByteSite>.Empty,
    ImmutableArray.Create(new PatchTextReplacement("t1", "MODE_ORIG_9", "MODE_PATCH_9", false)), false);
   var cat = new PatchRuleCatalog(new[] { ideRule });
   string origText = "const mode = 'MODE_ORIG_9';";

   (string fx, string vault, string pending, string target) MakeIde(string name) {
    string fx = Path.Combine(baseDir, name);
    string vault = Path.Combine(fx, ".agdns-test", "vault");
    string pending = Path.Combine(fx, ".agdns-test", "pending");
    string target = Path.Combine(fx, "Antigravity IDE", "resources", "app", "out", "main.js");
    string pkg = Path.Combine(fx, "Antigravity IDE", "resources", "app", "package.json");
    Directory.CreateDirectory(Path.GetDirectoryName(target));
    File.WriteAllText(target, origText);
    File.WriteAllText(pkg, "{\"name\":\"antigravity-ide\",\"version\":\"2.6.0\"}");
    return (fx, vault, pending, target);
   }

   // 1. Live foreign pending marker planted AFTER scan: local Restore must refuse with ZERO writes and NOT clear/overwrite marker.
   {
    var (fx, vault, pending, target) = MakeIde("foreign-busy");
    var opts = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat
    };
    var ap = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "f09-ide-rule", null, opts);
    string patchedText = File.ReadAllText(target);
    var journal = new PatchJournal(vault);
    var entryBefore = journal.FindEntryReadOnly(target);
    var scan = PatchScanner.ScanTarget(PatchTargetId.AntigravityIde, new PatchScanOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, Catalog = cat
    });

    string foreignId = new string('a', 32);
    PatcherPendingLatch.Mark(foreignId, "patcher-apply", DateTimeOffset.UtcNow.AddMinutes(5), pending, PatchTargetId.AntigravityIde);
    string foreignMarker = PatcherPendingLatch.MarkerPath(pending, foreignId);
    string foreignContentBefore = File.ReadAllText(foreignMarker);

    var rs = PatchExecutor.Restore(PatchTargetId.AntigravityIde, opts);
    var entryAfter = journal.FindEntryReadOnly(target);
    bool markerIntact = File.Exists(foreignMarker) && File.ReadAllText(foreignMarker) == foreignContentBefore;
    AssertF09(ap.Success && scan.CanRestore &&
              !rs.Success && rs.ReasonCode == PatcherCodes.PendingOperationInProgress &&
              rs.ResultingState == PatchState.RecoveryNeeded &&
              File.ReadAllText(target) == patchedText &&
              entryBefore?.Phase == "Patched" && entryAfter?.Phase == "Patched" &&
              markerIntact,
     "live foreign pending marker after scan blocks local Restore with zero writes and leaves foreign marker intact",
     $"ap={ap.Success}, rs={rs.Success}:{rs.ReasonCode}:{rs.ResultingState}, fileSame={File.ReadAllText(target) == patchedText}, phase={entryAfter?.Phase}, markerIntact={markerIntact}");

    // Foreign live pending for a DIFFERENT target must NOT block IDE restore once IDE marker is cleared.
    PatcherPendingLatch.Clear(foreignId, pending);
    string otherTargetId = new string('b', 32);
    PatcherPendingLatch.Mark(otherTargetId, "patcher-apply", DateTimeOffset.UtcNow.AddMinutes(5), pending, PatchTargetId.CliAgy);
    var rsHappy = PatchExecutor.Restore(PatchTargetId.AntigravityIde, opts);
    AssertF09(rsHappy.Success && File.ReadAllText(target) == origText &&
              File.Exists(PatcherPendingLatch.MarkerPath(pending, otherTargetId)),
     "happy path Restore succeeds and preserves live pending marker belonging to another target",
     $"ok={rsHappy.Success}:{rsHappy.ReasonCode}");
   }

   // 2. Own operation recognized by ID + action + state + target on BOTH Apply and Restore, while foreign op still refuses.
   {
    var (fx, vault, pending, target) = MakeIde("own-session");
    var journal = new PatchJournal(vault);
    journal.EnsureInitialized();
    string ownApplyId = new string('1', 32);
    string foreignId = new string('2', 32);
    var now = DateTimeOffset.UtcNow;

    PatcherPendingLatch.Mark(ownApplyId, "patcher-apply", now.AddMinutes(5), pending, PatchTargetId.AntigravityIde);
    using (var ownApplySession = PatcherPendingLatch.ReceiptSession.Begin(ownApplyId, "patcher-apply", journal, pending, PatchTargetId.AntigravityIde)) {
     var ownState = PatcherPendingLatch.InspectWithReceipt(pending, journal.ReceiptsDirectory, ownApplySession, PatchTargetId.AntigravityIde);
     var wrongTargetState = PatcherPendingLatch.InspectWithReceipt(pending, journal.ReceiptsDirectory, ownApplySession, PatchTargetId.CliAgy);
     string origShaF09 = PatcherNativeIo.ComputeSha256Safe(target);
     var applyOpts = new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, ReceiptRoot = journal.ReceiptsDirectory,
      IncludeHostPaths = false, AllowElevation = false, Catalog = cat, AdmittedReceipt = ownApplySession,
      ExpectedCopyPlan = new Dictionary<string, (string Sha256, string Version, string RuleId)>(StringComparer.OrdinalIgnoreCase) {
       [Path.GetFullPath(target)] = (origShaF09, "2.6.0", "f09-ide-rule")
      }
     };
     var ap = PatchExecutor.Apply(PatchTargetId.AntigravityIde, "f09-ide-rule", null, applyOpts);
     // While ownApplySession is active, a mismatched marker (wrong Action) for same opId must NOT be skipped as own.
     PatcherPendingLatch.Mark(foreignId, "patcher-restore", now.AddMinutes(5), pending, PatchTargetId.AntigravityIde);
     var withForeign = PatcherPendingLatch.InspectWithReceipt(pending, journal.ReceiptsDirectory, ownApplySession, PatchTargetId.AntigravityIde);
     PatcherPendingLatch.Clear(foreignId, pending);
     AssertF09(ownState == PatcherPendingLatch.LatchState.None &&
               wrongTargetState == PatcherPendingLatch.LatchState.None &&
               withForeign == PatcherPendingLatch.LatchState.Busy &&
               ap.Success && ap.ResultingState == PatchState.Patched,
      "own Apply ReceiptSession recognized by ID+action+target while foreign marker remains Busy",
      $"own={ownState}, wrong={wrongTargetState}, foreign={withForeign}, ap={ap.Success}:{ap.ReasonCode}");
     ownApplySession.Finish(0, ap);
    }

    // Own Restore ReceiptSession: allowed through its own held Started receipt, blocked when a foreign marker appears.
    string ownRestoreId = new string('3', 32);
    PatcherPendingLatch.Mark(ownRestoreId, "patcher-restore", now.AddMinutes(5), pending, PatchTargetId.AntigravityIde);
    using (var ownRestoreSession = PatcherPendingLatch.ReceiptSession.Begin(ownRestoreId, "patcher-restore", journal, pending, PatchTargetId.AntigravityIde)) {
     var ownRState = PatcherPendingLatch.InspectWithReceipt(pending, journal.ReceiptsDirectory, ownRestoreSession, PatchTargetId.AntigravityIde);
     string liveForeign = new string('4', 32);
     PatcherPendingLatch.Mark(liveForeign, "patcher-apply", now.AddMinutes(5), pending, PatchTargetId.AntigravityIde);
     string patchedShaF09 = PatcherNativeIo.ComputeSha256Safe(target);
     var foreignBlockedOpts = new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, ReceiptRoot = journal.ReceiptsDirectory,
      IncludeHostPaths = false, AllowElevation = false, Catalog = cat, AdmittedReceipt = ownRestoreSession,
      ExpectedCopyPlan = new Dictionary<string, (string Sha256, string Version, string RuleId)>(StringComparer.OrdinalIgnoreCase) {
       [Path.GetFullPath(target)] = (patchedShaF09, "2.6.0", "f09-ide-rule")
      }
     };
     var rsBlocked = PatchExecutor.Restore(PatchTargetId.AntigravityIde, foreignBlockedOpts);
     PatcherPendingLatch.Clear(liveForeign, pending);
     var rsOwn = PatchExecutor.Restore(PatchTargetId.AntigravityIde, foreignBlockedOpts);
     AssertF09(ownRState == PatcherPendingLatch.LatchState.None &&
               !rsBlocked.Success && rsBlocked.ReasonCode == PatcherCodes.PendingOperationInProgress &&
               rsOwn.Success && File.ReadAllText(target) == origText,
      "own Restore ReceiptSession recognized by ID+action+target; foreign op still blocks Restore",
      $"ownR={ownRState}, blocked={rsBlocked.Success}:{rsBlocked.ReasonCode}, ownOk={rsOwn.Success}:{rsOwn.ReasonCode}");
     ownRestoreSession.Finish(0, rsOwn);
    }
    AssertF09(PatcherPendingLatch.Inspect(pending, journal.ReceiptsDirectory, now, targetId: PatchTargetId.AntigravityIde) == PatcherPendingLatch.LatchState.None &&
              !File.Exists(PatcherPendingLatch.MarkerPath(pending, ownRestoreId)),
     "terminal Restore receipt clears own marker cleanly");

    // 3. Receipt with Status="Started" even if Quiescent=true / ExitCode=0 must NOT be treated as terminal.
    string fakeTermId = new string('5', 32);
    PatcherPendingLatch.Mark(fakeTermId, "patcher-restore", now.AddMinutes(5), pending, PatchTargetId.AntigravityIde);
    File.WriteAllText(PatcherPendingLatch.ReceiptPath(journal.ReceiptsDirectory, fakeTermId),
     $"{{\"OperationId\":\"{fakeTermId}\",\"Action\":\"patcher-restore\",\"Status\":\"Started\",\"Quiescent\":true,\"ExitCode\":0}}");
    var fakeState = PatcherPendingLatch.Inspect(pending, journal.ReceiptsDirectory, now, targetId: PatchTargetId.AntigravityIde);
    AssertF09(fakeState == PatcherPendingLatch.LatchState.Unresolved,
     "receipt with Status=Started is rejected as non-terminal (Unresolved)",
     $"state={fakeState}");
   }

   // 4. Unresolved expired marker still permits crash-recovery Restore (consistent with PatcherCli/ElevateAsync).
   {
    var (fx, vault, pending, target) = MakeIde("unresolved-recover");
    var opts = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat
    };
    PatchExecutor.Apply(PatchTargetId.AntigravityIde, "f09-ide-rule", null, opts);
    string staleId = new string('6', 32);
    PatcherPendingLatch.Mark(staleId, "patcher-apply", DateTimeOffset.UtcNow.AddMinutes(-10), pending, PatchTargetId.AntigravityIde);
    var st = PatcherPendingLatch.Inspect(pending, new PatchJournal(vault).ReceiptsDirectory, DateTimeOffset.UtcNow, targetId: PatchTargetId.AntigravityIde);
    var rs = PatchExecutor.Restore(PatchTargetId.AntigravityIde, opts);
    AssertF09(st == PatcherPendingLatch.LatchState.Unresolved && rs.Success &&
              File.ReadAllText(target) == origText &&
              File.Exists(PatcherPendingLatch.MarkerPath(pending, staleId)),
     "expired Unresolved marker permits recovery Restore without deleting unresolved foreign marker",
     $"latch={st}, ok={rs.Success}:{rs.ReasonCode}");
   }

   // 5. Marker with same OperationId as own Restore ReceiptSession but mismatched TargetId is treated as foreign (Busy).
   {
    var (fx, vault, pending, _) = MakeIde("mismatch-target");
    var journal = new PatchJournal(vault);
    journal.EnsureInitialized();
    string opId = new string('7', 32);
    var now = DateTimeOffset.UtcNow;
    PatcherPendingLatch.Mark(opId, "patcher-restore", now.AddMinutes(5), pending, PatchTargetId.CliAgy);
    using var sess = PatcherPendingLatch.ReceiptSession.Begin(opId, "patcher-restore", journal, pending, PatchTargetId.AntigravityIde);
    var mismatch = PatcherPendingLatch.InspectWithReceipt(pending, journal.ReceiptsDirectory, sess, PatchTargetId.CliAgy);
    AssertF09(mismatch == PatcherPendingLatch.LatchState.Busy,
     "ReceiptSession with mismatched TargetId never owns another target's live marker",
     $"state={mismatch}");
   }

   if (failures.Count > 0) {
    throw new Exception($"F09 pending-restore checks failed ({failures.Count}):\n" + string.Join("\n", failures));
   }
  }

  internal static void RunF04ApprovedPlanTests(string f04Root) {
   var failures = new List<string>();
   void AssertF04(bool cond, string label, string detail = null) {
    if (cond) {
     Check(true, "F04: " + label);
    } else {
     string msg = "FAIL F04: " + label + (string.IsNullOrWhiteSpace(detail) ? "" : " [" + detail + "]");
     Console.WriteLine(msg);
     failures.Add(msg);
    }
   }

   string baseDir = Path.GetFullPath(f04Root);
   if (Directory.Exists(baseDir)) Directory.Delete(baseDir, recursive: true);
   Directory.CreateDirectory(baseDir);

   var lsRule = new PatchRule(
    "f04-ls-rule", PatchTargetId.Antigravity, "F04 LS", "F04 LS", "2.35.0", "2.99.99",
    PatchKind.BinaryFixedLength,
    ImmutableArray.Create(new PatchByteSite("l1", "80 78 08 00 74 3B", 4, "74 3B", "90 90", false)),
    ImmutableArray<PatchTextReplacement>.Empty, false);
   var ideRule = new PatchRule(
    "f04-ide-rule", PatchTargetId.AntigravityIde, "F04 IDE", "F04 IDE", "2.5.0", "2.99.99",
    PatchKind.TextReplace, ImmutableArray<PatchByteSite>.Empty,
    ImmutableArray.Create(new PatchTextReplacement("i1", "IDE_ORIG_4", "IDE_PATCH_4", false)), false);
   var cliRule = new PatchRule(
    "f04-cli-rule", PatchTargetId.CliAgy, "F04 CLI", "F04 CLI", "1.5.0", "1.99.99",
    PatchKind.BinaryFixedLength,
    ImmutableArray.Create(new PatchByteSite("c1", "11 22 33 44 55 66", 4, "55 66", "77 88", false)),
    ImmutableArray<PatchTextReplacement>.Empty, false);
   var cliAltRule = new PatchRule(
    "f04-cli-alt", PatchTargetId.CliAgy, "F04 CLI Alt", "F04 CLI Alt", "1.5.0", "1.99.99",
    PatchKind.BinaryFixedLength,
    ImmutableArray.Create(new PatchByteSite("c2", "AA BB CC DD EE FF", 4, "EE FF", "90 90", false)),
    ImmutableArray<PatchTextReplacement>.Empty, false);
   var cat = new PatchRuleCatalog(new[] { lsRule, ideRule, cliRule, cliAltRule });

   byte[] BuildMinPe(byte[] body) {
    byte[] pe = new byte[0x100 + body.Length];
    pe[0] = 0x4D; pe[1] = 0x5A;
    BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
    pe[0x80] = 0x50; pe[0x81] = 0x45;
    BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, 0x84);
    Buffer.BlockCopy(body, 0, pe, 0x100, body.Length);
    return pe;
   }

   byte[] lsOrig = BuildMinPe(new byte[] { 0x80, 0x78, 0x08, 0x00, 0x74, 0x3B, 0x90, 0x90 });
   byte[] cliOrigA = BuildMinPe(new byte[] { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x01, 0x02 });
   byte[] cliOrigB = BuildMinPe(new byte[] { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x03, 0x04 });
   byte[] cliExtPatched = BuildMinPe(new byte[] { 0x11, 0x22, 0x33, 0x44, 0x77, 0x88, 0x01, 0x02 });
   string ideOrigText = "const mode = 'IDE_ORIG_4';";
   string ownerSid = PatcherApprovedPlanStore.CurrentOwnerSid();

   Dictionary<string, (string Sha256, string Version, string RuleId)> PlanOf(params (string Path, string Sha, string Ver, string RuleId)[] items) {
    var d = new Dictionary<string, (string, string, string)>(StringComparer.OrdinalIgnoreCase);
    foreach (var it in items) d[Path.GetFullPath(it.Path)] = (it.Sha, it.Ver, it.RuleId);
    return d;
   }

   (string fx, string vault, string pending, string copyA, string copyB) MakeTwinCli(string name, bool withB) {
    string fx = Path.Combine(baseDir, name);
    string vault = Path.Combine(fx, ".agdns-test", "vault");
    string pending = Path.Combine(fx, ".agdns-test", "pending");
    string copyA = Path.Combine(fx, ".gemini", "bin", "agy.exe");
    string copyB = Path.Combine(fx, "agy", "bin", "agy.exe");
    Directory.CreateDirectory(Path.GetDirectoryName(copyA));
    File.WriteAllBytes(copyA, cliOrigA);
    File.WriteAllText(Path.Combine(fx, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.20\"}");
    if (withB) {
     Directory.CreateDirectory(Path.GetDirectoryName(copyB));
     File.WriteAllBytes(copyB, cliOrigB);
     File.WriteAllText(Path.Combine(fx, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.20\"}");
    }
    return (fx, vault, pending, copyA, copyB);
   }

   // 1. Plan serialization, CLI args, owner/expiry/tamper/mismatch checks across process boundary (NO real UAC).
   {
    string fx = Path.Combine(baseDir, "plan-ser");
    string pending = Path.Combine(fx, "p");
    string vault = Path.Combine(fx, "v");
    Directory.CreateDirectory(pending);
    string opId = new string('a', 32);
    long notAfterMs = DateTimeOffset.UtcNow.AddMinutes(3).ToUnixTimeMilliseconds();
    var copyA = new PatchApprovedCopy(Path.Combine(fx, "a.exe"), new string('1', 64), "1.5.20", "f04-cli-rule", true);
    var copyB = new PatchApprovedCopy(Path.Combine(fx, "b.exe"), new string('2', 64), "1.5.20", "f04-cli-rule", false);
    var plan = new PatchApprovedPlan(1, opId, "patcher-apply", PatchTargetId.CliAgy, ownerSid, notAfterMs, true, null, fx, new[] { copyA, copyB });
    string planSha = PatcherApprovedPlanStore.Write(plan, pending);
    var loaded = PatcherApprovedPlanStore.LoadAndVerify(opId, "patcher-apply", PatchTargetId.CliAgy, notAfterMs, planSha, ownerSid, true, null, fx, pending);
    AssertF04(loaded.OperationId == opId && loaded.Copies.Length == 2 && loaded.OwnerSid == ownerSid && loaded.NotAfterMs == notAfterMs,
     "plan store writes and verifies full multi-copy plan with exact SHA/owner/expiry");

    string args = PatchExecutor.BuildElevatedArgs("patcher-apply", PatchTargetId.CliAgy, "f04-cli-rule", copyA.Sha256, null, opId,
     DateTimeOffset.FromUnixTimeMilliseconds(notAfterMs), vault, pending, syncAdditionalCopies: true, callerUserProfile: fx, planSha256: planSha, ownerSid: ownerSid);
    AssertF04(args.Contains("--plan-sha256 " + planSha, StringComparison.Ordinal) &&
              args.Contains("--owner-sid " + ownerSid, StringComparison.Ordinal) &&
              args.Contains("--sync-copies", StringComparison.Ordinal),
     "BuildElevatedArgs serializes --plan-sha256, --owner-sid, and --sync-copies");

    // Tampered plan file bytes -> refused.
    string planPath = PatcherApprovedPlanStore.PlanPath(pending, opId);
    string origPlanJson = File.ReadAllText(planPath);
    File.WriteAllText(planPath, origPlanJson.Replace("1.5.20", "1.5.21"));
    bool tamperedRejected = false;
    try { PatcherApprovedPlanStore.LoadAndVerify(opId, "patcher-apply", PatchTargetId.CliAgy, notAfterMs, planSha, ownerSid, true, null, fx, pending); }
    catch (PatcherException) { tamperedRejected = true; }
    File.WriteAllText(planPath, origPlanJson);

    // Wrong owner / wrong action / expired / missing plan -> all refused.
    bool wrongOwnerRejected = false;
    try { PatcherApprovedPlanStore.LoadAndVerify(opId, "patcher-apply", PatchTargetId.CliAgy, notAfterMs, planSha, "S-1-5-21-0-0-0-1000", true, null, fx, pending); }
    catch (PatcherException) { wrongOwnerRejected = true; }
    bool wrongActionRejected = false;
    try { PatcherApprovedPlanStore.LoadAndVerify(opId, "patcher-restore", PatchTargetId.CliAgy, notAfterMs, planSha, ownerSid, true, null, fx, pending); }
    catch (PatcherException) { wrongActionRejected = true; }
    bool expiredRejected = false;
    try { PatcherApprovedPlanStore.LoadAndVerify(opId, "patcher-apply", PatchTargetId.CliAgy, DateTimeOffset.UtcNow.AddMinutes(-1).ToUnixTimeMilliseconds(), planSha, ownerSid, true, null, fx, pending); }
    catch (PatcherException ex) when (ex.Code == PatcherCodes.ElevationExpired) { expiredRejected = true; }
    bool missingRejected = false;
    try { PatcherApprovedPlanStore.LoadAndVerify(new string('f', 32), "patcher-apply", PatchTargetId.CliAgy, notAfterMs, planSha, ownerSid, true, null, fx, pending); }
    catch (PatcherException) { missingRejected = true; }
    AssertF04(tamperedRejected && wrongOwnerRejected && wrongActionRejected && expiredRejected && missingRejected,
     "LoadAndVerify rejects tampered, wrong-owner, wrong-action, expired, and missing plans",
     $"tamper={tamperedRejected}, owner={wrongOwnerRejected}, action={wrongActionRejected}, exp={expiredRejected}, miss={missingRejected}");

    // Cross-process boundary: launch child non-admin process with serialized elevated args -> must refuse (not admin, no UAC, zero writes)
    // and validate CLI parser rejects missing/invalid --plan-sha256 / --owner-sid / non-elevated usage.
    bool missingFlagRejected = false, badPlanFlagRejected = false, nonElevPlanRejected = false;
    try { PatcherCli.Validate(new[] { "--patcher-elevated-apply", "CliAgy", "--operation-id", opId, "--not-after-ms", notAfterMs.ToString(), "--rule", "f04-cli-rule" }); } catch (ArgumentException) { missingFlagRejected = true; }
    try { PatcherCli.Validate(new[] { "--patcher-elevated-apply", "CliAgy", "--operation-id", opId, "--not-after-ms", notAfterMs.ToString(), "--rule", "f04-cli-rule", "--plan-sha256", "not-a-sha", "--owner-sid", ownerSid }); } catch (ArgumentException) { badPlanFlagRejected = true; }
    try { PatcherCli.Validate(new[] { "--patcher-apply", "CliAgy", "--rule", "f04-cli-rule", "--plan-sha256", planSha }); } catch (ArgumentException) { nonElevPlanRejected = true; }
    AssertF04(missingFlagRejected && badPlanFlagRejected && nonElevPlanRejected,
     "PatcherCli.Validate rejects missing, malformed, and non-elevated --plan-sha256/--owner-sid");

    if (!Program.IsAdmin()) {
     string selfExe = Environment.ProcessPath;
     string dllPath = Path.Combine(AppContext.BaseDirectory, "AGDNS.dll");
     bool useDotnetHost = string.Equals(Path.GetFileName(selfExe), "dotnet.exe", StringComparison.OrdinalIgnoreCase);
     var psi = new ProcessStartInfo(selfExe) {
      Arguments = (useDotnetHost ? "\"" + dllPath + "\" " : "") + args,
      UseShellExecute = false,
      CreateNoWindow = true,
      RedirectStandardOutput = true,
      RedirectStandardError = true
     };
     using var child = Process.Start(psi);
     string childOut = child.StandardOutput.ReadToEnd();
     string childErr = child.StandardError.ReadToEnd();
     child.WaitForExit(15000);
     AssertF04(child.ExitCode != 0 && childOut.Contains(PatcherCodes.ElevationRequired, StringComparison.Ordinal),
      "cross-process child accepts serialized elevated plan flags and fails closed without admin/UAC",
      $"exit={child.ExitCode}, err={childErr}, out={childOut}");
    }
   }

   // 2. Missing/empty plan MUST NOT mean "allow all copies" when RequireApprovedPlan or AdmittedReceipt is set.
   {
    var (fx, vault, pending, copyA, copyB) = MakeTwinCli("missing-plan", withB: true);
    var optsReq = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     RequireApprovedPlan = true, ExpectedCopyPlan = null
    };
    var apReq = PatchExecutor.Apply(PatchTargetId.CliAgy, "f04-cli-rule", null, optsReq);
    var j = new PatchJournal(vault);
    j.EnsureInitialized();
    string opId = new string('b', 32);
    PatcherPendingLatch.Mark(opId, "patcher-apply", DateTimeOffset.UtcNow.AddMinutes(3), pending, PatchTargetId.CliAgy);
    using var sess = PatcherPendingLatch.ReceiptSession.Begin(opId, "patcher-apply", j, pending, PatchTargetId.CliAgy);
    var optsRec = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, ReceiptRoot = j.ReceiptsDirectory,
     IncludeHostPaths = false, AllowElevation = false, Catalog = cat, AdmittedReceipt = sess, ExpectedCopyPlan = null
    };
    var apRec = PatchExecutor.Apply(PatchTargetId.CliAgy, "f04-cli-rule", null, optsRec);
    AssertF04(!apReq.Success && apReq.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
              !apRec.Success && apRec.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
              File.ReadAllBytes(copyA).SequenceEqual(cliOrigA) &&
              File.ReadAllBytes(copyB).SequenceEqual(cliOrigB),
     "missing ExpectedCopyPlan refuses Apply before any write (both RequireApprovedPlan and AdmittedReceipt)",
     $"req={apReq.ReasonCode}, rec={apRec.ReasonCode}");
    sess.Finish(1, apRec);
   }

   // 3. A -> A+B (new copy added after consent): refuses before first write (neither A nor B modified).
   {
    var (fx, vault, pending, copyA, copyB) = MakeTwinCli("add-copy-ab", withB: false);
    string shaA = PatcherNativeIo.Sha256Hex(cliOrigA);
    var planOnlyA = PlanOf((copyA, shaA, "1.5.20", "f04-cli-rule"));
    Directory.CreateDirectory(Path.GetDirectoryName(copyB));
    File.WriteAllBytes(copyB, cliOrigB);
    File.WriteAllText(Path.Combine(fx, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.20\"}");
    var opts = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     ExpectedCopyPlan = planOnlyA
    };
    var ap = PatchExecutor.Apply(PatchTargetId.CliAgy, "f04-cli-rule", null, opts);
    AssertF04(!ap.Success && ap.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
              File.ReadAllBytes(copyA).SequenceEqual(cliOrigA) &&
              File.ReadAllBytes(copyB).SequenceEqual(cliOrigB),
     "A->A+B added copy after consent refuses before first write (neither A nor B changed)",
     $"ok={ap.Success}, code={ap.ReasonCode}");
   }

   // 4. Disappeared copy (A+B approved, B deleted before execution): refuses before first write (A unchanged).
   {
    var (fx, vault, pending, copyA, copyB) = MakeTwinCli("disappear-b", withB: true);
    var planAB = PlanOf(
     (copyA, PatcherNativeIo.Sha256Hex(cliOrigA), "1.5.20", "f04-cli-rule"),
     (copyB, PatcherNativeIo.Sha256Hex(cliOrigB), "1.5.20", "f04-cli-rule"));
    File.Delete(copyB);
    var opts = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     ExpectedCopyPlan = planAB
    };
    var ap = PatchExecutor.Apply(PatchTargetId.CliAgy, "f04-cli-rule", null, opts);
    AssertF04(!ap.Success && ap.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
              File.ReadAllBytes(copyA).SequenceEqual(cliOrigA),
     "disappeared approved copy B refuses before first write (A unchanged)",
     $"ok={ap.Success}, code={ap.ReasonCode}");
   }

   // 5. Version-only change, path change, rule change, SHA change, UAC-window drift -> ALL refused before first write.
   {
    string fx = Path.Combine(baseDir, "drift-checks");
    string vault = Path.Combine(fx, ".agdns-test", "vault");
    string pending = Path.Combine(fx, ".agdns-test", "pending");
    string ide = Path.Combine(fx, "Antigravity IDE", "resources", "app", "out", "main.js");
    string pkg = Path.Combine(fx, "Antigravity IDE", "resources", "app", "package.json");
    Directory.CreateDirectory(Path.GetDirectoryName(ide));
    File.WriteAllText(ide, ideOrigText);
    File.WriteAllText(pkg, "{\"name\":\"antigravity-ide\",\"version\":\"2.6.0\"}");
    string shaIde = PatcherNativeIo.Sha256Hex(File.ReadAllBytes(ide));

    PatchOperationResult TryPlan(Dictionary<string, (string, string, string)> p) =>
     PatchExecutor.Apply(PatchTargetId.AntigravityIde, "f04-ide-rule", null, new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat, ExpectedCopyPlan = p
     });

    var rVer = TryPlan(PlanOf((ide, shaIde, "2.5.9", "f04-ide-rule")));
    var rPath = TryPlan(PlanOf((Path.Combine(fx, "other", "main.js"), shaIde, "2.6.0", "f04-ide-rule")));
    var rRule = TryPlan(PlanOf((ide, shaIde, "2.6.0", "f04-other-rule")));
    var rSha = TryPlan(PlanOf((ide, new string('e', 64), "2.6.0", "f04-ide-rule")));
    // Simulate UAC-window drift: plan approved at v2.6.0/shaIde, then file modified during UAC prompt before Apply.
    string driftedText = "const mode = 'IDE_ORIG_4'; // uac-drift";
    File.WriteAllText(ide, driftedText);
    var rUac = TryPlan(PlanOf((ide, shaIde, "2.6.0", "f04-ide-rule")));

    AssertF04(!rVer.Success && rVer.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
              !rPath.Success && rPath.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
              !rRule.Success && rRule.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
              !rSha.Success && rSha.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
              !rUac.Success && rUac.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
              File.ReadAllText(ide) == driftedText,
     "version-only, path, rule, SHA, and UAC-window drift all refuse before first write",
     $"ver={rVer.ReasonCode}, path={rPath.ReasonCode}, rule={rRule.ReasonCode}, sha={rSha.ReasonCode}, uac={rUac.ReasonCode}");
   }

   // 6. External restore order: stale ExpectedCopyPlan MUST refuse BEFORE overwriting external-patched file (~1102/1134 bug).
   {
    string fx = Path.Combine(baseDir, "ext-restore");
    string vault = Path.Combine(fx, ".agdns-test", "vault");
    string pending = Path.Combine(fx, ".agdns-test", "pending");
    string cli = Path.Combine(fx, "agy", "agy.exe");
    Directory.CreateDirectory(Path.GetDirectoryName(cli));
    File.WriteAllBytes(cli, cliExtPatched);
    File.WriteAllBytes(cli + ".bak", cliOrigA);
    File.WriteAllText(Path.Combine(fx, "agy", "agy.version.json"), "{\"version\":\"1.5.20\"}");
    var staleOpts = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     ExpectedCopyPlan = PlanOf((cli, new string('d', 64), "1.5.20", null))
    };
    var rsStale = PatchExecutor.Restore(PatchTargetId.CliAgy, staleOpts);
    bool keptExt = File.ReadAllBytes(cli).SequenceEqual(cliExtPatched);
    var okOpts = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     ExpectedCopyPlan = PlanOf((cli, PatcherNativeIo.Sha256Hex(cliExtPatched), "1.5.20", null))
    };
    var rsOk = PatchExecutor.Restore(PatchTargetId.CliAgy, okOpts);
    AssertF04(!rsStale.Success && rsStale.ReasonCode == PatcherCodes.TargetChangedSinceScan && keptExt &&
              rsOk.Success && File.ReadAllBytes(cli).SequenceEqual(cliOrigA),
     "external backup restore verifies ExpectedCopyPlan before writing and succeeds on valid plan",
     $"stale={rsStale.Success}:{rsStale.ReasonCode}, kept={keptExt}, ok={rsOk.Success}:{rsOk.ReasonCode}");
   }

   // 7. Primary success + secondary partial failure reporting (single op + receipt binds whole list, rollback restores cleanly).
   {
    var (fx, vault, pending, copyA, copyB) = MakeTwinCli("partial-twin", withB: true);
    var planAB = PlanOf(
     (copyA, PatcherNativeIo.Sha256Hex(cliOrigA), "1.5.20", "f04-cli-rule"),
     (copyB, PatcherNativeIo.Sha256Hex(cliOrigB), "1.5.20", "f04-cli-rule"));
    var partialOpts = new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     ExpectedCopyPlan = planAB,
     BeforeReplaceTestHook = tmpPath => !string.Equals(Path.GetFullPath(Path.GetDirectoryName(tmpPath)), Path.GetFullPath(Path.GetDirectoryName(copyB)), StringComparison.OrdinalIgnoreCase)
    };
    var rPart = PatchExecutor.Apply(PatchTargetId.CliAgy, "f04-cli-rule", null, partialOpts);
    bool aPatched = !File.ReadAllBytes(copyA).SequenceEqual(cliOrigA);
    bool bUnchanged = File.ReadAllBytes(copyB).SequenceEqual(cliOrigB);
    var rsClean = PatchExecutor.Restore(PatchTargetId.CliAgy, new PatchExecutionOptions {
     FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat
    });
    AssertF04(!rPart.Success && rPart.CopyResults.Length == 2 && rPart.CopyResults[0].Success && !rPart.CopyResults[1].Success &&
              aPatched && bUnchanged && rsClean.Success &&
              File.ReadAllBytes(copyA).SequenceEqual(cliOrigA) && File.ReadAllBytes(copyB).SequenceEqual(cliOrigB),
     "primary success + secondary partial failure reports honestly and restores cleanly",
     $"ok={rPart.Success}, copies={rPart.CopyResults.Length}, aPatched={aPatched}, bUnchanged={bUnchanged}, rs={rsClean.Success}:{rsClean.ReasonCode}");
   }

   // 8. R3 exit scenario: Desktop, IDE, CLI, and twin copies pass scan -> consent -> synthetic op -> retry -> restore,
   //    verifying original bytes AND terminal receipt binding the entire approved copy list!
   {
    string fx = Path.Combine(baseDir, "exit-scenario");
    string vault = Path.Combine(fx, ".agdns-test", "vault");
    string pending = Path.Combine(fx, ".agdns-test", "pending");
    string lsPath = Path.Combine(fx, "Antigravity", "resources", "bin", "language_server.exe");
    string asarPath = Path.Combine(fx, "Antigravity", "resources", "app.asar");
    string idePath = Path.Combine(fx, "Antigravity IDE", "resources", "app", "out", "main.js");
    string idePkg = Path.Combine(fx, "Antigravity IDE", "resources", "app", "package.json");
    string cliA = Path.Combine(fx, ".gemini", "bin", "agy.exe");
    string cliB = Path.Combine(fx, "agy", "bin", "agy.exe");
    Directory.CreateDirectory(Path.GetDirectoryName(lsPath));
    Directory.CreateDirectory(Path.GetDirectoryName(idePath));
    Directory.CreateDirectory(Path.GetDirectoryName(cliA));
    Directory.CreateDirectory(Path.GetDirectoryName(cliB));
    File.WriteAllBytes(lsPath, lsOrig);
    File.WriteAllBytes(asarPath, BuildSyntheticAsar(new Dictionary<string, byte[]> {
     ["package.json"] = Encoding.UTF8.GetBytes("{\"name\":\"antigravity\",\"version\":\"2.40.0\"}")
    }));
    File.WriteAllText(idePath, ideOrigText);
    File.WriteAllText(idePkg, "{\"name\":\"antigravity-ide\",\"version\":\"2.6.0\"}");
    File.WriteAllBytes(cliA, cliOrigA);
    File.WriteAllText(Path.Combine(fx, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.20\"}");
    File.WriteAllBytes(cliB, cliOrigB);
    File.WriteAllText(Path.Combine(fx, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.20\"}");

    var scanOpts = new PatchScanOptions { FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, Catalog = cat };
    var journal = new PatchJournal(vault);
    journal.EnsureInitialized();

    foreach (var (tid, ruleId, expectedCopies, origMap) in new (PatchTargetId, string, int, Dictionary<string, byte[]>)[] {
     (PatchTargetId.Antigravity, "f04-ls-rule", 1, new() { [Path.GetFullPath(lsPath)] = lsOrig }),
     (PatchTargetId.AntigravityIde, "f04-ide-rule", 1, new() { [Path.GetFullPath(idePath)] = Encoding.UTF8.GetBytes(ideOrigText) }),
     (PatchTargetId.CliAgy, "f04-cli-rule", 2, new() { [Path.GetFullPath(cliA)] = cliOrigA, [Path.GetFullPath(cliB)] = cliOrigB })
    }) {
     // Scan
     var scan = PatchScanner.ScanTarget(tid, scanOpts);
     // Consent (build and store approved plan bound to exact copies)
     var copies = new List<PatchApprovedCopy> {
      new(Path.GetFullPath(scan.TargetPath), scan.CurrentSha256, scan.Version, ruleId, true)
     };
     if (!scan.AdditionalCopies.IsDefaultOrEmpty) {
      foreach (var ac in scan.AdditionalCopies) {
       copies.Add(new(Path.GetFullPath(ac.Path), PatcherNativeIo.ComputeSha256Safe(ac.Path), ac.Version, ruleId, false));
      }
     }
     long naMs = DateTimeOffset.UtcNow.AddMinutes(3).ToUnixTimeMilliseconds();
     string apOpId = Guid.NewGuid().ToString("N");
     var apPlan = new PatchApprovedPlan(1, apOpId, "patcher-apply", tid, ownerSid, naMs, copies.Count > 1, null, null, copies.ToArray());
     string apPlanSha = PatcherApprovedPlanStore.Write(apPlan, pending);
     var loadedAp = PatcherApprovedPlanStore.LoadAndVerify(apOpId, "patcher-apply", tid, naMs, apPlanSha, ownerSid, copies.Count > 1, null, null, pending);
     PatcherPendingLatch.Mark(apOpId, "patcher-apply", DateTimeOffset.FromUnixTimeMilliseconds(naMs), pending, tid);
     PatchOperationResult apRes, retryRes;
     using (var apSess = PatcherPendingLatch.ReceiptSession.Begin(apOpId, "patcher-apply", journal, pending, tid)) {
      apSess.BindApprovedPlan(loadedAp, apPlanSha);
      var apOpts = new PatchExecutionOptions {
       FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, ReceiptRoot = journal.ReceiptsDirectory,
       IncludeHostPaths = false, AllowElevation = false, Catalog = cat, AdmittedReceipt = apSess,
       SyncAdditionalCopies = copies.Count > 1, RequireApprovedPlan = true,
       ExpectedCopyPlan = PatcherApprovedPlanStore.ToExpectedCopyPlan(loadedAp)
      };
      apRes = PatchExecutor.Apply(tid, ruleId, null, apOpts);
      apSess.Finish(apRes.Success ? 0 : 1, apRes);
     }
     string apReceiptText = File.ReadAllText(PatcherPendingLatch.ReceiptPath(journal.ReceiptsDirectory, apOpId));
     bool apPlanDeleted = !File.Exists(PatcherApprovedPlanStore.PlanPath(pending, apOpId));
     bool apReceiptBindsAll = apReceiptText.Contains(apPlanSha, StringComparison.OrdinalIgnoreCase) &&
                              copies.All(c => apReceiptText.Contains(c.Sha256, StringComparison.OrdinalIgnoreCase));

     // Retry apply (idempotent no-op)
     var postApScan = PatchScanner.ScanTarget(tid, scanOpts);
     retryRes = PatchExecutor.Apply(tid, ruleId, null, new PatchExecutionOptions {
      FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, IncludeHostPaths = false, AllowElevation = false, Catalog = cat
     });

     // Restore with bound approved plan + terminal receipt
     var rCopies = new List<PatchApprovedCopy> {
      new(Path.GetFullPath(postApScan.TargetPath), postApScan.CurrentSha256, postApScan.Version, postApScan.ActiveRuleId ?? ruleId, true)
     };
     if (!postApScan.AdditionalCopies.IsDefaultOrEmpty) {
      foreach (var ac in postApScan.AdditionalCopies) {
       var e = journal.FindEntryReadOnly(ac.Path);
       rCopies.Add(new(Path.GetFullPath(ac.Path), PatcherNativeIo.ComputeSha256Safe(ac.Path), ac.Version, e?.RuleId ?? ruleId, false));
      }
     }
     string rsOpId = Guid.NewGuid().ToString("N");
     var rsPlan = new PatchApprovedPlan(1, rsOpId, "patcher-restore", tid, ownerSid, naMs, rCopies.Count > 1, null, null, rCopies.ToArray());
     string rsPlanSha = PatcherApprovedPlanStore.Write(rsPlan, pending);
     var loadedRs = PatcherApprovedPlanStore.LoadAndVerify(rsOpId, "patcher-restore", tid, naMs, rsPlanSha, ownerSid, rCopies.Count > 1, null, null, pending);
     PatcherPendingLatch.Mark(rsOpId, "patcher-restore", DateTimeOffset.FromUnixTimeMilliseconds(naMs), pending, tid);
     PatchOperationResult rsRes;
     using (var rsSess = PatcherPendingLatch.ReceiptSession.Begin(rsOpId, "patcher-restore", journal, pending, tid)) {
      rsSess.BindApprovedPlan(loadedRs, rsPlanSha);
      var rsOpts = new PatchExecutionOptions {
       FixtureRoot = fx, VaultRoot = vault, PendingRoot = pending, ReceiptRoot = journal.ReceiptsDirectory,
       IncludeHostPaths = false, AllowElevation = false, Catalog = cat, AdmittedReceipt = rsSess,
       SyncAdditionalCopies = rCopies.Count > 1, RequireApprovedPlan = true,
       ExpectedCopyPlan = PatcherApprovedPlanStore.ToExpectedCopyPlan(loadedRs)
      };
      rsRes = PatchExecutor.Restore(tid, rsOpts);
      rsSess.Finish(rsRes.Success ? 0 : 1, rsRes);
     }
     string rsReceiptText = File.ReadAllText(PatcherPendingLatch.ReceiptPath(journal.ReceiptsDirectory, rsOpId));
     bool rsReceiptBindsAll = rsReceiptText.Contains(rsPlanSha, StringComparison.OrdinalIgnoreCase) &&
                              rCopies.All(c => rsReceiptText.Contains(c.Sha256, StringComparison.OrdinalIgnoreCase));
     bool origBytesRestored = origMap.All(kv => File.ReadAllBytes(kv.Key).SequenceEqual(kv.Value));

     AssertF04(scan.CanApply && copies.Count == expectedCopies &&
               apRes.Success && apPlanDeleted && apReceiptBindsAll &&
               retryRes.Success && retryRes.ReasonCode == PatcherCodes.AlreadyPatched &&
               rsRes.Success && rsReceiptBindsAll && origBytesRestored,
      $"exit scenario ({tid}, copies={expectedCopies}): scan->consent->apply->retry->restore with exact bytes and terminal receipt",
      $"ap={apRes.Success}:{apRes.ReasonCode}, del={apPlanDeleted}, apBind={apReceiptBindsAll}, retry={retryRes.ReasonCode}, rs={rsRes.Success}:{rsRes.ReasonCode}, rsBind={rsReceiptBindsAll}, orig={origBytesRestored}");
    }
   }

   // P1 audit regressions: ResolveCallerUserVaultRoot, RestoreLocked journal revert failure, SyncAdditionalCopiesRestore planned sibling change.
   {
    string regRoot = Path.Combine(Path.GetTempPath(), "agdns-p1-reg-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(regRoot);
    try {
     // #8: ResolveCallerUserVaultRoot must reject invalid overrides even if a vault dir exists inside them.
     string fakeFallback = Path.Combine(regRoot, "fallback-vault");
     string rogueProfile = Path.Combine(regRoot, "rogue-profile");
     string rogueVault = Path.Combine(rogueProfile, "AppData", "Local", AppIdentity.StorageName, "patcher");
     Directory.CreateDirectory(rogueVault);
     string myProfReg = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
     string publicProf = Path.Combine(Path.GetDirectoryName(myProfReg.TrimEnd('\\')) ?? "C:\\Users", "Public");
     string rRogue = PatchJournal.ResolveCallerUserVaultRoot(rogueProfile, fakeFallback);
     string rPublic = PatchJournal.ResolveCallerUserVaultRoot(publicProf, fakeFallback);
     string rSys = PatchJournal.ResolveCallerUserVaultRoot(@"C:\Windows\System32", fakeFallback);
     AssertF04(rRogue == fakeFallback && rPublic == fakeFallback && rSys == fakeFallback,
      "P1-8: ResolveCallerUserVaultRoot rejects non-Users/Public/system caller profile overrides",
      $"rogue={rRogue}, public={rPublic}, sys={rSys}");

     // #4: RestoreLocked returns RecoveryNeeded when journal revert CommitCas throws after a pre-replace failure.
     string fx4 = Path.Combine(regRoot, "fx4");
     string v4 = Path.Combine(regRoot, "v4");
     string main4 = Path.Combine(fx4, "Antigravity IDE", "resources", "app", "out", "main.js");
     Directory.CreateDirectory(Path.GetDirectoryName(main4));
     File.WriteAllText(main4, "const regionMode = 'restricted';");
     var rule4 = new PatchRule("p1-reg-js", PatchTargetId.AntigravityIde, "Reg JS", "Test", null, null,
      PatchKind.TextReplace, ImmutableArray<PatchByteSite>.Empty,
      ImmutableArray.Create(new PatchTextReplacement("s1", "'restricted'", "'open'", false)), false);
     var cat4 = new PatchRuleCatalog(new[] { rule4 });
     var baseOpts4 = new PatchExecutionOptions { FixtureRoot = fx4, VaultRoot = v4, IncludeHostPaths = false, AllowElevation = false, Catalog = cat4 };
     var ap4 = PatchExecutor.Apply(PatchTargetId.AntigravityIde, rule4.Id, null, baseOpts4);
     var failRevertOpts4 = new PatchExecutionOptions {
      FixtureRoot = fx4, VaultRoot = v4, IncludeHostPaths = false, AllowElevation = false, Catalog = cat4,
      BeforeReplaceAttemptTestHook = _ => {
       var j4 = new PatchJournal(v4, enforceProtectedAcl: false);
       var s4 = j4.ReadSnapshotReadOnly();
       j4.CommitCas(s4, d => d.Entries.Add(new PatchJournalEntry {
        TargetId = PatchTargetId.CliAgy,
        TargetPath = Path.Combine(fx4, "bump"),
        Phase = "Restored",
        OrigHash = "00",
        UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
       }));
       throw new UnauthorizedAccessException("simulated AV block");
      }
     };
     var rs4 = PatchExecutor.Restore(PatchTargetId.AntigravityIde, failRevertOpts4);
     AssertF04(ap4.Success && !rs4.Success && rs4.ResultingState == PatchState.RecoveryNeeded && rs4.Message.Contains("[", StringComparison.Ordinal),
      "P1-4: RestoreLocked returns RecoveryNeeded with revert error code when journal revert fails",
      $"ap={ap4.Success}, rs={rs4.Success}:{rs4.ResultingState}:{rs4.ReasonCode}:{rs4.Message}");

     // #7: SyncAdditionalCopiesRestore fails when a planned sibling copy flips to Unpatched after plan check.
     string fx7 = Path.Combine(regRoot, "fx7");
     string v7 = Path.Combine(regRoot, "v7");
     string p7a = Path.Combine(fx7, ".gemini", "bin", "agy.exe");
     string p7b = Path.Combine(fx7, "agy", "bin", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(p7a));
     Directory.CreateDirectory(Path.GetDirectoryName(p7b));
     File.WriteAllBytes(p7a, cliOrigA);
     File.WriteAllText(Path.Combine(fx7, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.20\"}");
     File.WriteAllBytes(p7b, cliOrigB);
     File.WriteAllText(Path.Combine(fx7, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.20\"}");
     var ap7 = PatchExecutor.Apply(PatchTargetId.CliAgy, "f04-cli-rule", null,
      new PatchExecutionOptions { FixtureRoot = fx7, VaultRoot = v7, IncludeHostPaths = false, AllowElevation = false, Catalog = cat });
     string sha7a = PatcherNativeIo.ComputeSha256Safe(p7a);
     string sha7b = PatcherNativeIo.ComputeSha256Safe(p7b);
     bool flipped7 = false;
     var rs7Opts = new PatchExecutionOptions {
      FixtureRoot = fx7, VaultRoot = v7, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
      SyncAdditionalCopies = true,
      ExpectedCopyPlan = new Dictionary<string, (string Sha256, string Version, string RuleId)>(StringComparer.OrdinalIgnoreCase) {
       [Path.GetFullPath(p7a)] = (sha7a, "1.5.20", "f04-cli-rule"),
       [Path.GetFullPath(p7b)] = (sha7b, "1.5.20", "f04-cli-rule")
      },
      BeforeReplaceAttemptTestHook = _ => {
       if (!flipped7) { flipped7 = true; File.WriteAllBytes(p7b, cliOrigB); }
      }
     };
     var rs7 = PatchExecutor.Restore(PatchTargetId.CliAgy, rs7Opts);
     AssertF04(ap7.Success && !rs7.Success &&
               !rs7.CopyResults.IsDefaultOrEmpty &&
               rs7.CopyResults.Any(c => string.Equals(Path.GetFullPath(c.Path), Path.GetFullPath(p7b), StringComparison.OrdinalIgnoreCase) &&
                                        !c.Success && c.ReasonCode == PatcherCodes.TargetChangedSinceScan),
      "P1-7: SyncAdditionalCopiesRestore fails instead of silently skipping a planned sibling that turned Unpatched",
      $"ap={ap7.Success}, rs={rs7.Success}:{rs7.ResultingState}:{rs7.ReasonCode}");
    } finally {
     try { Directory.Delete(regRoot, recursive: true); } catch { }
    }
   }

   // H56: partial apply + version change before rollback on two synthetic copies.
   {
    var (fx56, v56, p56, a56, b56) = MakeTwinCli("h56-partial-version", withB: true);
    string origASha56 = PatcherNativeIo.Sha256Hex(cliOrigA);
    string origBSha56 = PatcherNativeIo.Sha256Hex(cliOrigB);
    var plan56 = PlanOf(
     (a56, origASha56, "1.5.20", "f04-cli-rule"),
     (b56, origBSha56, "1.5.20", "f04-cli-rule"));
    var partOpts56 = new PatchExecutionOptions {
     FixtureRoot = fx56, VaultRoot = v56, PendingRoot = p56, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     ExpectedCopyPlan = plan56,
     BeforeReplaceTestHook = tmpPath => !string.Equals(Path.GetFullPath(Path.GetDirectoryName(tmpPath)), Path.GetFullPath(Path.GetDirectoryName(b56)), StringComparison.OrdinalIgnoreCase)
    };
    var rPart56 = PatchExecutor.Apply(PatchTargetId.CliAgy, "f04-cli-rule", null, partOpts56);
    byte[] patchedABytes56 = File.ReadAllBytes(a56);
    string patchedASha56 = PatcherNativeIo.Sha256Hex(patchedABytes56);
    var j56 = new PatchJournal(v56);
    var eA56 = j56.FindEntryReadOnly(a56);
    byte[] backupA56 = eA56 != null ? File.ReadAllBytes(j56.BackupPathFor(eA56.OrigHash)) : Array.Empty<byte>();
    Check(!rPart56.Success && rPart56.CopyResults.Length == 2 && rPart56.CopyResults[0].Success && !rPart56.CopyResults[1].Success &&
          patchedASha56 != origASha56 && File.ReadAllBytes(b56).SequenceEqual(cliOrigB) &&
          eA56 != null && eA56.Phase == "Patched" && eA56.Version == "1.5.20" &&
          eA56.OrigHash == origASha56 && eA56.PatchedHash == patchedASha56 &&
          j56.FindEntryReadOnly(b56) == null && backupA56.Length > 0,
     "H56: partial two-copy apply keeps primary Patched journal/backup and leaves sibling original");

    // Simulate a foreign version bump of the already patched primary before rollback (binary bytes/SHA stay the patched foreign build).
    File.WriteAllText(Path.Combine(fx56, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.21\"}");
    var st56 = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx56, VaultRoot = v56, PendingRoot = p56, IncludeHostPaths = false, Catalog = cat });
    var rs56Opts = new PatchExecutionOptions { FixtureRoot = fx56, VaultRoot = v56, PendingRoot = p56, IncludeHostPaths = false, AllowElevation = false, Catalog = cat };
    var rs56 = PatchExecutor.Restore(PatchTargetId.CliAgy, rs56Opts);
    var freshPlan56 = PlanOf((a56, patchedASha56, "1.5.21", "f04-cli-rule"));
    var oldPlan56 = PlanOf((a56, patchedASha56, "1.5.20", "f04-cli-rule"));
    var rs56Fresh = PatchExecutor.Restore(PatchTargetId.CliAgy, new PatchExecutionOptions {
     FixtureRoot = fx56, VaultRoot = v56, PendingRoot = p56, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     ExpectedCopyPlan = freshPlan56, RequireApprovedPlan = true
    });
    var rs56Old = PatchExecutor.Restore(PatchTargetId.CliAgy, new PatchExecutionOptions {
     FixtureRoot = fx56, VaultRoot = v56, PendingRoot = p56, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     ExpectedCopyPlan = oldPlan56, RequireApprovedPlan = true
    });
    var j56After = new PatchJournal(v56);
    var eA56After = j56After.FindEntryReadOnly(a56);
    bool a56Untouched = File.ReadAllBytes(a56).SequenceEqual(patchedABytes56);
    bool b56Untouched = File.ReadAllBytes(b56).SequenceEqual(cliOrigB);
    bool backupA56Intact = backupA56.Length > 0 && File.Exists(j56After.BackupPathFor(origASha56)) &&
                            File.ReadAllBytes(j56After.BackupPathFor(origASha56)).SequenceEqual(backupA56);
    Check(st56.State == PatchState.StaleAfterUpdate && st56.ReasonCode == PatcherCodes.StaleAfterUpdate &&
          st56.Version == "1.5.21" && st56.CurrentSha256 == patchedASha56 &&
          !st56.HasVaultBackup && st56.VaultBackupSha256 == null &&
          st56.StaleVaultBackupSha256 == origASha56 && st56.StaleJournalVersion == "1.5.20" &&
          !st56.CanRestore && !st56.CanApply,
     "H56: version drift on patched primary scans StaleAfterUpdate with exact stale backup/version fields");
    Check(!rs56.Success && rs56.ResultingState == PatchState.StaleAfterUpdate && rs56.ReasonCode == PatcherCodes.StaleAfterUpdate &&
          a56Untouched && b56Untouched && backupA56Intact &&
          eA56After != null && eA56After.Phase == "Patched" && eA56After.Version == "1.5.20" &&
          eA56After.OrigHash == origASha56 && eA56After.PatchedHash == patchedASha56 &&
          j56After.FindEntryReadOnly(b56) == null,
     "H56: direct restore refuses version drift, keeps foreign SHA, confirmed Patched journal and vault backup");
    Check(!rs56Fresh.Success && rs56Fresh.ReasonCode == PatcherCodes.StaleAfterUpdate &&
          !rs56Old.Success && rs56Old.ReasonCode == PatcherCodes.TargetChangedSinceScan &&
          File.ReadAllBytes(a56).SequenceEqual(patchedABytes56) &&
          File.ReadAllBytes(b56).SequenceEqual(cliOrigB) &&
          j56After.FindEntryReadOnly(a56)?.Phase == "Patched" &&
          j56After.FindEntryReadOnly(a56)?.Version == "1.5.20",
     "H56: fresh-plan restore rejects journal version drift and pre-bump plan rejects before any write");
   }
   {
    var (fx56b, v56b, p56b, a56b, b56b) = MakeTwinCli("h56-twin-version", withB: true);
    string origASha56b = PatcherNativeIo.Sha256Hex(cliOrigA);
    string origBSha56b = PatcherNativeIo.Sha256Hex(cliOrigB);
    var plan56b = PlanOf(
     (a56b, origASha56b, "1.5.20", "f04-cli-rule"),
     (b56b, origBSha56b, "1.5.20", "f04-cli-rule"));
    var ap56b = PatchExecutor.Apply(PatchTargetId.CliAgy, "f04-cli-rule", null, new PatchExecutionOptions {
     FixtureRoot = fx56b, VaultRoot = v56b, PendingRoot = p56b, IncludeHostPaths = false, AllowElevation = false, Catalog = cat,
     ExpectedCopyPlan = plan56b
    });
    byte[] patchedA56b = File.ReadAllBytes(a56b);
    string patchedASha56b = PatcherNativeIo.Sha256Hex(patchedA56b);
    var j56b = new PatchJournal(v56b);
    var eA56b = j56b.FindEntryReadOnly(a56b);
    var eB56b = j56b.FindEntryReadOnly(b56b);
    // Version-only drift on primary while sibling remains an old confirmed Patched build.
    File.WriteAllText(Path.Combine(fx56b, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.21\"}");
    var st56b = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx56b, VaultRoot = v56b, PendingRoot = p56b, IncludeHostPaths = false, Catalog = cat });
    var rs56b = PatchExecutor.Restore(PatchTargetId.CliAgy, new PatchExecutionOptions {
     FixtureRoot = fx56b, VaultRoot = v56b, PendingRoot = p56b, IncludeHostPaths = false, AllowElevation = false, Catalog = cat
    });
    var j56bAfter = new PatchJournal(v56b);
    var eA56bAfter = j56bAfter.FindEntryReadOnly(a56b);
    var eB56bAfter = j56bAfter.FindEntryReadOnly(b56b);
    Check(ap56b.Success && eA56b != null && eB56b != null &&
          st56b.State == PatchState.StaleAfterUpdate && st56b.ReasonCode == PatcherCodes.StaleAfterUpdate &&
          st56b.HasRestorableAdditionalCopy &&
          st56b.AdditionalCopies.Length == 1 && st56b.AdditionalCopies[0].State == PatchState.Patched && st56b.AdditionalCopies[0].CanRestore,
     "H56: twin status surfaces primary stale refusal and still exposes restorable confirmed sibling");
    Check(!rs56b.Success && rs56b.ResultingState == PatchState.StaleAfterUpdate && rs56b.ReasonCode == PatcherCodes.StaleAfterUpdate &&
          rs56b.CopyResults.Length == 2 &&
          !rs56b.CopyResults[0].Success && rs56b.CopyResults[0].ResultingState == PatchState.StaleAfterUpdate &&
          rs56b.CopyResults[1].Success && rs56b.CopyResults[1].ReasonCode == PatcherCodes.Restored &&
          File.ReadAllBytes(a56b).SequenceEqual(patchedA56b) &&
          File.ReadAllBytes(b56b).SequenceEqual(cliOrigB) &&
          eA56bAfter != null && eA56bAfter.Phase == "Patched" && eA56bAfter.Version == "1.5.20" &&
          eA56bAfter.OrigHash == origASha56b && eA56bAfter.PatchedHash == patchedASha56b &&
          eB56bAfter != null && eB56bAfter.Phase == "Restored",
     "H56: twin rollback restores only the confirmed sibling and preserves the foreign-version SHA/journal on the changed copy");
   }
   {
    string fx56c = Path.Combine(baseDir, "h56-proven-partial-version");
    string v56c = Path.Combine(fx56c, ".agdns-test", "vault");
    string p56c = Path.Combine(fx56c, ".agdns-test", "pending");
    string a56c = Path.Combine(fx56c, ".gemini", "bin", "agy.exe");
    string b56c = Path.Combine(fx56c, "agy", "bin", "agy.exe");
    Directory.CreateDirectory(Path.GetDirectoryName(a56c));
    Directory.CreateDirectory(Path.GetDirectoryName(b56c));
    var twoRule = new PatchRule(
     "h56-two-site", PatchTargetId.CliAgy, "H56 two", "H56 two", "1.5.0", "1.99.99",
     PatchKind.BinaryFixedLength,
     ImmutableArray.Create(
      new PatchByteSite("s1", "11 22 33 44 55 66", 4, "55 66", "77 88", false),
      new PatchByteSite("s2", "AA BB CC DD EE FF", 4, "EE FF", "90 90", false)),
     ImmutableArray<PatchTextReplacement>.Empty, false);
    var twoCat = new PatchRuleCatalog(new[] { twoRule });
    byte[] twoOrig = BuildMinPe(new byte[] { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x01, 0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x03, 0x04 });
    string twoOrigSha = PatcherNativeIo.Sha256Hex(twoOrig);
    File.WriteAllBytes(a56c, twoOrig);
    File.WriteAllText(Path.Combine(fx56c, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.20\"}");
    File.WriteAllBytes(b56c, twoOrig);
    File.WriteAllText(Path.Combine(fx56c, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.20\"}");
    var twoOpts = new PatchExecutionOptions { FixtureRoot = fx56c, VaultRoot = v56c, PendingRoot = p56c, IncludeHostPaths = false, AllowElevation = false, Catalog = twoCat };
    var ap56c = PatchExecutor.Apply(PatchTargetId.CliAgy, "h56-two-site", null, new PatchExecutionOptions {
     FixtureRoot = fx56c, VaultRoot = v56c, PendingRoot = p56c, IncludeHostPaths = false, AllowElevation = false, Catalog = twoCat,
     TargetPathOverride = a56c
    });
    var j56c = new PatchJournal(v56c);
    var e56c = j56c.FindEntryReadOnly(a56c);
    string fullPatchedSha56c = e56c?.PatchedHash;
    byte[] twoPartial = (byte[])twoOrig.Clone();
    twoPartial[0x104] = 0x77; twoPartial[0x105] = 0x88;
    File.WriteAllBytes(a56c, twoPartial);
    string twoPartialSha = PatcherNativeIo.Sha256Hex(twoPartial);
    var snap56c = j56c.ReadSnapshotReadOnly();
    j56c.CommitCas(snap56c, d => {
     var e = d.Entries.First(x => string.Equals(x.TargetPath, Path.GetFullPath(a56c), StringComparison.OrdinalIgnoreCase));
     e.Phase = "Applying";
    });
    byte[] twoBackup = j56c.ReadVerifiedBackup(twoOrigSha);
    File.WriteAllText(Path.Combine(fx56c, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.21\"}");
    var st56c = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx56c, VaultRoot = v56c, PendingRoot = p56c, IncludeHostPaths = false, Catalog = twoCat });
    var rs56c = PatchExecutor.Restore(PatchTargetId.CliAgy, twoOpts);
    var j56cAfter = new PatchJournal(v56c);
    var e56cAfter = j56cAfter.FindEntryReadOnly(a56c);
    Check(ap56c.Success && e56c != null && fullPatchedSha56c != null &&
          fullPatchedSha56c != twoOrigSha && fullPatchedSha56c != twoPartialSha &&
          twoBackup.SequenceEqual(twoOrig) &&
          st56c.State == PatchState.StaleAfterUpdate && st56c.ReasonCode == PatcherCodes.StaleAfterUpdate &&
          st56c.CurrentSha256 == twoPartialSha && st56c.Version == "1.5.21" &&
          st56c.StaleVaultBackupSha256 == twoOrigSha && st56c.StaleJournalVersion == "1.5.20" &&
          !st56c.CanRestore && !st56c.HasVaultBackup,
     "H56: proven-partial state with version drift scans stale with exact backup/version metadata");
    Check(!rs56c.Success && rs56c.ResultingState == PatchState.StaleAfterUpdate && rs56c.ReasonCode == PatcherCodes.StaleAfterUpdate &&
          PatcherNativeIo.Sha256Hex(File.ReadAllBytes(a56c)) == twoPartialSha &&
          File.ReadAllBytes(b56c).SequenceEqual(twoOrig) &&
          e56cAfter != null && e56cAfter.Phase == "Applying" && e56cAfter.Version == "1.5.20" &&
          e56cAfter.OrigHash == twoOrigSha && e56cAfter.PatchedHash == fullPatchedSha56c &&
          j56cAfter.ReadVerifiedBackup(twoOrigSha).SequenceEqual(twoOrig),
     "H56: restore refuses proven-partial version drift and preserves foreign SHA, Applying journal and backup");
    // Positive control: same partial bytes without version drift restore exactly to the vault original.
    File.WriteAllText(Path.Combine(fx56c, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.20\"}");
    var st56cOk = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions { FixtureRoot = fx56c, VaultRoot = v56c, PendingRoot = p56c, IncludeHostPaths = false, Catalog = twoCat });
    var rs56cOk = PatchExecutor.Restore(PatchTargetId.CliAgy, twoOpts);
    Check(st56cOk.State == PatchState.RecoveryNeeded && st56cOk.ReasonCode == PatcherCodes.PartialPatchDetected && st56cOk.CanRestore &&
          rs56cOk.Success && File.ReadAllBytes(a56c).SequenceEqual(twoOrig) &&
          new PatchJournal(v56c).FindEntryReadOnly(a56c)?.Phase == "Restored",
     "H56: control without version drift still restores proven-partial bytes from the verified vault backup");
   }

   // Phase 3/4 targeted synthetic regressions for PatchScanner, PatchExecutor, PatcherJournal, PatcherPendingLatch, and MainForm.Patch.
   // Note: AddHostCandidates LocalAppData\Antigravity* discovery is gated by TryValidateCallerUserProfile (C:\Users\* only)
   // and TryReadSignedCliVersion requires IncludeHostPaths + Valid Authenticode; live host paths are intentionally untouched here.
   {
    string pgRoot = Path.Combine(baseDir, "patcher-polish-regressions");
    Directory.CreateDirectory(pgRoot);
    try {
     // 1. PatchScanner H40 shared layout constants + IsCustomPath skips sibling scan.
     AssertF04(PatchScanner.StandardInstallArtifactRelPaths.Length == 18 &&
               PatchScanner.StandardLanguageServerRelDirs.Length == 4 &&
               PatchScanner.StandardLanguageServerRelDirs.Contains("") &&
               PatchScanner.AllowedLanguageServerExeRegex.IsMatch("language_server.exe") &&
               PatchScanner.AllowedLanguageServerExeRegex.IsMatch("language_server_windows_x64.exe") &&
               !PatchScanner.AllowedLanguageServerExeRegex.IsMatch("notepad.exe"),
      "PG-01: PatchScanner exposes H40 shared layout constants and exe regex");

     string fxTwin = Path.Combine(pgRoot, "fx-twin");
     string vTwin = Path.Combine(pgRoot, "v-twin");
     string pTwin = Path.Combine(pgRoot, "p-twin");
     string twinA = Path.Combine(fxTwin, ".gemini", "bin", "agy.exe");
     string twinB = Path.Combine(fxTwin, "agy", "bin", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(twinA));
     Directory.CreateDirectory(Path.GetDirectoryName(twinB));
     File.WriteAllBytes(twinA, cliOrigA);
     File.WriteAllText(Path.Combine(fxTwin, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.20\"}");
     File.WriteAllBytes(twinB, cliOrigB);
     File.WriteAllText(Path.Combine(fxTwin, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.20\"}");
     var customScan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions {
      FixtureRoot = fxTwin, VaultRoot = vTwin, PendingRoot = pTwin, IncludeHostPaths = false, Catalog = cat,
      TargetPathOverride = twinA
     });
     var viewedScan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, new PatchScanOptions {
      FixtureRoot = fxTwin, VaultRoot = vTwin, PendingRoot = pTwin, IncludeHostPaths = false, Catalog = cat,
      ViewedCopyOverrides = new Dictionary<PatchTargetId, string> { [PatchTargetId.CliAgy] = twinA }
     });
     AssertF04(customScan.IsCustomPath && customScan.AdditionalCopies.IsDefaultOrEmpty &&
               !viewedScan.IsCustomPath && viewedScan.AdditionalCopies.Length == 1,
      "PG-02: IsCustomPath skips sibling scan while ViewedCopyOverrides keeps sibling inspection");

     // 2. PatchExecutor: canRepeatRestored restricted to Unpatched; TryReadSignedCliVersion rejects NotSigned/empty.
     AssertF04(PatchScanner.TryReadSignedCliVersion(twinA, PatchSignatureState.NotSigned, cliOrigA, PatcherNativeIo.Sha256Hex(cliOrigA)) == null &&
               PatchScanner.TryReadSignedCliVersion("", PatchSignatureState.Valid) == null,
      "PG-03: TryReadSignedCliVersion refuses NotSigned and empty paths");

     var fxIdem = Path.Combine(pgRoot, "fx-idem");
     string vIdem = Path.Combine(pgRoot, "v-idem");
     string pIdem = Path.Combine(pgRoot, "p-idem");
     string idemExe = Path.Combine(fxIdem, "agy", "bin", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(idemExe));
     File.WriteAllBytes(idemExe, cliOrigA);
     File.WriteAllText(Path.Combine(fxIdem, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.20\"}");
     var idemOpts = new PatchExecutionOptions { FixtureRoot = fxIdem, VaultRoot = vIdem, PendingRoot = pIdem, IncludeHostPaths = false, AllowElevation = false, Catalog = cat };
     var idemApply = PatchExecutor.Apply(PatchTargetId.CliAgy, "f04-cli-rule", null, idemOpts);
     var idemRest1 = PatchExecutor.Restore(PatchTargetId.CliAgy, idemOpts);
     var idemRest2 = PatchExecutor.Restore(PatchTargetId.CliAgy, idemOpts);
     byte[] idemModified = (byte[])cliOrigA.Clone();
     idemModified[idemModified.Length - 1] ^= 0xFF;
     File.WriteAllBytes(idemExe, idemModified);
     var idemRestForeign = PatchExecutor.Restore(PatchTargetId.CliAgy, idemOpts);
     AssertF04(idemApply.Success && idemRest1.Success && idemRest2.Success &&
               !idemRestForeign.Success && File.ReadAllBytes(idemExe).SequenceEqual(idemModified),
      "PG-04: canRepeatRestored succeeds only when state is Unpatched and refuses modified bytes");

     // 3. PatchExecutor: sibling-only restore returns Success=true when primary is StaleAfterUpdate and unbound.
     var apTwin = PatchExecutor.Apply(PatchTargetId.CliAgy, "f04-cli-rule", null,
      new PatchExecutionOptions { FixtureRoot = fxTwin, VaultRoot = vTwin, PendingRoot = pTwin, IncludeHostPaths = false, AllowElevation = false, Catalog = cat });
     byte[] stalePri = (byte[])cliOrigA.Clone();
     stalePri[0x100] = 0xCC; // break signature -> StaleAfterUpdate
     File.WriteAllBytes(twinA, stalePri);
     File.WriteAllText(Path.Combine(fxTwin, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.29\"}");
     string twinBSha = PatcherNativeIo.ComputeSha256Safe(twinB);
     var sibOnlyPlan = new Dictionary<string, (string Sha256, string Version, string RuleId)>(StringComparer.OrdinalIgnoreCase) {
      [Path.GetFullPath(twinB)] = (twinBSha, "1.5.20", "f04-cli-rule")
     };
     var sibOnlyRest = PatchExecutor.Restore(PatchTargetId.CliAgy, new PatchExecutionOptions {
      FixtureRoot = fxTwin, VaultRoot = vTwin, PendingRoot = pTwin, IncludeHostPaths = false, AllowElevation = false,
      Catalog = cat, SyncAdditionalCopies = true, ExpectedCopyPlan = sibOnlyPlan
     });
     AssertF04(apTwin.Success && sibOnlyRest.Success && sibOnlyRest.ResultingState == PatchState.StaleAfterUpdate &&
               File.ReadAllBytes(twinB).SequenceEqual(cliOrigB) && File.ReadAllBytes(twinA).SequenceEqual(stalePri),
      "PG-05: sibling-only restore succeeds when primary is StaleAfterUpdate and unbound");

     // 4. Per-copy rule selection in BuildApprovedPlanForElevation AND MainForm.BuildCopyPlanBinding FixtureRoot forwarding.
     string fxMix = Path.Combine(pgRoot, "fx-mix");
     string vMix = Path.Combine(pgRoot, "v-mix");
     string pMix = Path.Combine(pgRoot, "p-mix");
     string rMix = Path.Combine(pgRoot, "r-mix");
     string mixA = Path.Combine(fxMix, ".gemini", "bin", "agy.exe");
     string mixB = Path.Combine(fxMix, "agy", "bin", "agy.exe");
     Directory.CreateDirectory(Path.GetDirectoryName(mixA));
     Directory.CreateDirectory(Path.GetDirectoryName(mixB));
     var ruleOld = new PatchRule("pg-old-rule", PatchTargetId.CliAgy, "Old", "Old", "1.5.0", "1.5.24",
      PatchKind.BinaryFixedLength, ImmutableArray.Create(new PatchByteSite("s1", "11 22 33 44 55 66", 4, "55 66", "77 88", false)), ImmutableArray<PatchTextReplacement>.Empty, false);
     var ruleNew = new PatchRule("pg-new-rule", PatchTargetId.CliAgy, "New", "New", "1.5.25", "1.5.29",
      PatchKind.BinaryFixedLength, ImmutableArray.Create(new PatchByteSite("s2", "AA BB CC DD EE FF", 4, "EE FF", "90 90", false)), ImmutableArray<PatchTextReplacement>.Empty, false);
     var mixCat = new PatchRuleCatalog(new[] { ruleOld, ruleNew });
     byte[] mixNewBytes = BuildMinPe(new byte[] { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02 });
     byte[] mixOldBytes = BuildMinPe(new byte[] { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x01, 0x02 });
     File.WriteAllBytes(mixA, mixNewBytes);
     File.WriteAllText(Path.Combine(fxMix, ".gemini", "bin", "agy.version.json"), "{\"version\":\"1.5.25\"}");
     File.WriteAllBytes(mixB, mixOldBytes);
     File.WriteAllText(Path.Combine(fxMix, "agy", "bin", "agy.version.json"), "{\"version\":\"1.5.23\"}");
     var mixScanOpts = new PatchScanOptions {
      FixtureRoot = fxMix, VaultRoot = vMix, PendingRoot = pMix, ReceiptRoot = rMix, IncludeHostPaths = false, Catalog = mixCat
     };
     var mixPreScan = PatchScanner.ScanTarget(PatchTargetId.CliAgy, mixScanOpts);
     var mixExecOpts = new PatchExecutionOptions {
      FixtureRoot = fxMix, VaultRoot = vMix, PendingRoot = pMix, ReceiptRoot = rMix, IncludeHostPaths = false, AllowElevation = false, Catalog = mixCat
     };
     var builtPlan = PatchExecutor.BuildApprovedPlanForElevation(
      "patcher-apply", PatchTargetId.CliAgy, "pg-new-rule", null, Guid.NewGuid().ToString("N"),
      DateTimeOffset.UtcNow.AddMinutes(5), syncAdditionalCopies: true, callerUserProfile: null,
      ownerSid: "S-1-5-21-0-0-0-1001", options: mixExecOpts, preScan: mixPreScan, out string planBuildErr);
     AssertF04(builtPlan != null && string.IsNullOrEmpty(planBuildErr) && builtPlan.Copies.Length == 2 &&
               builtPlan.Copies.Any(c => string.Equals(Path.GetFullPath(c.Path), Path.GetFullPath(mixA), StringComparison.OrdinalIgnoreCase) && c.RuleId == "pg-new-rule") &&
               builtPlan.Copies.Any(c => string.Equals(Path.GetFullPath(c.Path), Path.GetFullPath(mixB), StringComparison.OrdinalIgnoreCase) && c.RuleId == "pg-old-rule"),
      "PG-06: BuildApprovedPlanForElevation selects per-copy compatible rule on mixed-version twin");

     var mfFlags = System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic;
     var buildPlanMi = typeof(MainForm).GetMethod("BuildCopyPlanBinding", mfFlags);
     var mixPriRuleSum = mixPreScan.AvailableRules.First(r => r.RuleId == "pg-new-rule");
     object[] bpArgs = { mixPreScan, mixPriRuleSum, false, null, vMix, "pg-new-rule", null, mixScanOpts };
     var uiPlan = buildPlanMi?.Invoke(null, bpArgs) as Dictionary<string, (string Sha256, string Version, string RuleId)>;
     AssertF04(uiPlan != null && bpArgs[3] == null && uiPlan.Count == 2 &&
               uiPlan[Path.GetFullPath(mixA)].RuleId == "pg-new-rule" &&
               uiPlan[Path.GetFullPath(mixB)].RuleId == "pg-old-rule",
      "PG-07: MainForm.BuildCopyPlanBinding forwards FixtureRoot/ReceiptRoot/Catalog when re-scanning mismatched sibling");

     var plainMi = typeof(MainForm).GetMethod("PlainIncompatibleReason", mfFlags);
     string genericTxt = (string)plainMi?.Invoke(null, new object[] { "__UNKNOWN__" });
     string changedTxt = (string)plainMi?.Invoke(null, new object[] { PatcherCodes.TargetChangedSinceScan });
     string postWriteTxt = (string)plainMi?.Invoke(null, new object[] { PatcherCodes.PostWriteVerifyFailed });
     string invalidRuleTxt = (string)plainMi?.Invoke(null, new object[] { PatcherCodes.InvalidRule });
     AssertF04(!string.IsNullOrEmpty(changedTxt) && changedTxt != genericTxt &&
               !string.IsNullOrEmpty(postWriteTxt) && postWriteTxt != genericTxt &&
               !string.IsNullOrEmpty(invalidRuleTxt) && invalidRuleTxt != genericTxt,
      "PG-08: MainForm.PlainIncompatibleReason maps TargetChangedSinceScan, PostWriteVerifyFailed, InvalidRule");

     // 5. PatcherNativeIo: ReadAllBytesSafe maxBytes, readback retry + fast-fail reparse, and *.agdns.prev survival across *.agdns.tmp sweep.
     string ioDir = Path.Combine(pgRoot, "native-io");
     Directory.CreateDirectory(ioDir);
     string ioTarget = Path.Combine(ioDir, "target.bin");
     byte[] ioInit = Encoding.UTF8.GetBytes("hello-world");
     byte[] ioNext = Encoding.UTF8.GetBytes("next-bytes!");
     File.WriteAllBytes(ioTarget, ioInit);
     bool maxBytesRejected = false;
     try { PatcherNativeIo.ReadAllBytesSafe(ioTarget, out _, maxBytes: 4); }
     catch (PatcherException ex) when (ex.Code == PatcherCodes.ReadFailed) { maxBytesRejected = true; }
     AssertF04(maxBytesRejected, "PG-09: ReadAllBytesSafe enforces maxBytes with PatcherCodes.ReadFailed");

     string oldOrphanTmp = Path.Combine(ioDir, ".target.bin." + Guid.NewGuid().ToString("N") + ".agdns.tmp");
     string oldPrev = Path.Combine(ioDir, ".target.bin." + Guid.NewGuid().ToString("N") + ".agdns.prev");
     File.WriteAllText(oldOrphanTmp, "orphan");
     File.WriteAllText(oldPrev, "manual-recovery-prev");
     File.SetLastWriteTimeUtc(oldOrphanTmp, DateTime.UtcNow.AddMinutes(-20));
     File.SetLastWriteTimeUtc(oldPrev, DateTime.UtcNow.AddMinutes(-20));
     var seenRb = new List<int>();
     PatcherNativeIo.AtomicWriteNewOrReplace(ioTarget, ioNext, PatcherNativeIo.Sha256Hex(ioNext),
      readbackFaultTestHook: (_, rb) => {
       seenRb.Add(rb);
       return rb < 2 ? new IOException("simulated AV lock") : null;
      });
     AssertF04(seenRb.SequenceEqual(new[] { 0, 1, 2 }) && File.ReadAllBytes(ioTarget).SequenceEqual(ioNext) &&
               !File.Exists(oldOrphanTmp) && File.Exists(oldPrev) && File.ReadAllText(oldPrev) == "manual-recovery-prev",
      "PG-10: AtomicWriteNewOrReplace retries transient readback IOException, sweeps old *.agdns.tmp, preserves *.agdns.prev");

     int reparseRbCalls = 0;
     bool reparsePostFail = false;
     try {
      PatcherNativeIo.AtomicWriteNewOrReplace(ioTarget, ioInit, PatcherNativeIo.Sha256Hex(ioInit),
       readbackFaultTestHook: (_, __) => {
        reparseRbCalls++;
        return new PatcherException(PatcherCodes.SymlinkOrReparseRejected, "simulated reparse");
       });
     } catch (PatcherException ex) when (ex.Code == PatcherCodes.PostWriteVerifyFailed && PatcherNativeIo.IsPostReplaceError(ex)) {
      reparsePostFail = true;
     }
     AssertF04(reparsePostFail && reparseRbCalls == 1,
      "PG-11: AtomicWriteNewOrReplace does not retry SymlinkOrReparseRejected readback and marks post-replace error");

     // 6. PatchJournal: EnsureInitialized rejects junction ReceiptsDirectory; ReadSnapshotReadOnly rejects >16 MiB journal.
     string bigVault = Path.Combine(pgRoot, "big-vault");
     Directory.CreateDirectory(bigVault);
     string bigJournal = Path.Combine(bigVault, "journal.json");
     using (var jfs = new FileStream(bigJournal, FileMode.Create, FileAccess.Write, FileShare.None)) {
      jfs.SetLength(16L * 1024 * 1024 + 1);
     }
     bool bigRejected = false;
     try { new PatchJournal(bigVault, enforceProtectedAcl: false).ReadSnapshotReadOnly(); }
     catch (PatcherException ex) when (ex.Code == PatcherCodes.ReadFailed) { bigRejected = true; }
     AssertF04(bigRejected, "PG-12: ReadSnapshotReadOnly rejects oversized >16 MiB journal with ReadFailed");
     try { File.Delete(bigJournal); } catch { }

     string juncVault = Path.Combine(pgRoot, "junc-receipts-vault");
     string juncRealTarget = Path.Combine(pgRoot, "junc-real-target");
     Directory.CreateDirectory(juncVault);
     Directory.CreateDirectory(juncRealTarget);
     string juncReceipts = Path.Combine(juncVault, "receipts");
     if (TryCreateDirectoryJunction(juncReceipts, juncRealTarget)) {
      try {
       bool initRejected = false;
       try { new PatchJournal(juncVault, enforceProtectedAcl: false).EnsureInitialized(); }
       catch (PatcherException ex) when (ex.Code == PatcherCodes.SymlinkOrReparseRejected) { initRejected = true; }
       AssertF04(initRejected, "PG-13: PatchJournal.EnsureInitialized rejects junction at ReceiptsDirectory (non-protected)");

       string pRootJ = Path.Combine(pgRoot, "pending-junc");
       string opJ = Guid.NewGuid().ToString("N");
       PatcherPendingLatch.Mark(opJ, "patcher-apply", DateTimeOffset.UtcNow.AddMinutes(5), pRootJ, PatchTargetId.CliAgy);
       var stJ = PatcherPendingLatch.Inspect(pRootJ, juncReceipts, DateTimeOffset.UtcNow);
       PatcherPendingLatch.ClearForTarget(PatchTargetId.CliAgy, pRootJ, juncReceipts);
       AssertF04(stJ == PatcherPendingLatch.LatchState.Unresolved && File.Exists(PatcherPendingLatch.MarkerPath(pRootJ, opJ)),
        "PG-14: PatcherPendingLatch returns Unresolved and preserves marker when receiptRoot is a junction");
      } finally {
       try { Directory.Delete(juncReceipts); } catch { }
      }
     } else {
      AssertF04(false, "PG-13/14: could not create NTFS junction fixture");
     }

     // 7. PatcherPendingLatch: oversized marker/receipt rejection, UTF-8 BOM acceptance, FileShare.None Busy, ReceiptSession.Finish failure preserves latch/plan.
     string lPend = Path.Combine(pgRoot, "latch-pend");
     string lRec = Path.Combine(pgRoot, "latch-rec");
     Directory.CreateDirectory(lPend);
     Directory.CreateDirectory(lRec);
     string opBigM = Guid.NewGuid().ToString("N");
     File.WriteAllText(PatcherPendingLatch.MarkerPath(lPend, opBigM), new string('x', 65 * 1024));
     var bigMarkerSt = PatcherPendingLatch.Inspect(lPend, lRec, DateTimeOffset.UtcNow);
     PatcherPendingLatch.ClearForTarget(PatchTargetId.CliAgy, lPend, lRec);
     AssertF04(bigMarkerSt == PatcherPendingLatch.LatchState.Unresolved && File.Exists(PatcherPendingLatch.MarkerPath(lPend, opBigM)),
      "PG-15: PatcherPendingLatch rejects oversized >64 KiB marker without clearing it");
     File.Delete(PatcherPendingLatch.MarkerPath(lPend, opBigM));

     string opBigR = Guid.NewGuid().ToString("N");
     PatcherPendingLatch.Mark(opBigR, "patcher-apply", DateTimeOffset.UtcNow.AddMinutes(5), lPend, PatchTargetId.CliAgy);
     using (var rfs = new FileStream(PatcherPendingLatch.ReceiptPath(lRec, opBigR), FileMode.Create, FileAccess.Write, FileShare.None)) {
      rfs.SetLength(1024 * 1024 + 1);
     }
     var bigRecSt = PatcherPendingLatch.Inspect(lPend, lRec, DateTimeOffset.UtcNow);
     PatcherPendingLatch.ClearForTarget(PatchTargetId.CliAgy, lPend, lRec);
     AssertF04(bigRecSt == PatcherPendingLatch.LatchState.Unresolved && File.Exists(PatcherPendingLatch.MarkerPath(lPend, opBigR)),
      "PG-16: PatcherPendingLatch rejects oversized >1 MiB receipt without clearing marker");
     File.Delete(PatcherPendingLatch.ReceiptPath(lRec, opBigR));
     File.Delete(PatcherPendingLatch.MarkerPath(lPend, opBigR));

     string opBom = Guid.NewGuid().ToString("N");
     var utf8Bom = new UTF8Encoding(true);
     File.WriteAllText(PatcherPendingLatch.MarkerPath(lPend, opBom),
      JsonSerializer.Serialize(new { OperationId = opBom, Action = "patcher-apply", TargetId = "CliAgy", StartedUtc = DateTimeOffset.UtcNow, NotAfterUtc = DateTimeOffset.UtcNow.AddMinutes(5) }), utf8Bom);
     File.WriteAllText(PatcherPendingLatch.ReceiptPath(lRec, opBom),
      JsonSerializer.Serialize(new { OperationId = opBom, Action = "patcher-apply", Quiescent = true, ExitCode = 0 }), utf8Bom);
     var bomSt = PatcherPendingLatch.Inspect(lPend, lRec, DateTimeOffset.UtcNow);
     PatcherPendingLatch.ClearForTarget(PatchTargetId.CliAgy, lPend, lRec);
     AssertF04(bomSt == PatcherPendingLatch.LatchState.None && !File.Exists(PatcherPendingLatch.MarkerPath(lPend, opBom)),
      "PG-17: PatcherPendingLatch accepts valid UTF-8 BOM marker and receipt");

     string opBusy = Guid.NewGuid().ToString("N");
     PatcherPendingLatch.Mark(opBusy, "patcher-apply", DateTimeOffset.UtcNow.AddMinutes(5), lPend, PatchTargetId.CliAgy);
     using (var lockRec = new FileStream(PatcherPendingLatch.ReceiptPath(lRec, opBusy), FileMode.Create, FileAccess.ReadWrite, FileShare.None)) {
      AssertF04(PatcherPendingLatch.Inspect(lPend, lRec, DateTimeOffset.UtcNow) == PatcherPendingLatch.LatchState.Busy,
       "PG-18: PatcherPendingLatch preserves Busy state when receipt is locked with FileShare.None");
     }
     File.Delete(PatcherPendingLatch.ReceiptPath(lRec, opBusy));
     File.Delete(PatcherPendingLatch.MarkerPath(lPend, opBusy));

     string finVault = Path.Combine(pgRoot, "fin-vault");
     string finPend = Path.Combine(pgRoot, "fin-pend");
     Directory.CreateDirectory(finPend);
     var finJournal = new PatchJournal(finVault, enforceProtectedAcl: false);
     string opFin = Guid.NewGuid().ToString("N");
     PatcherPendingLatch.Mark(opFin, "patcher-apply", DateTimeOffset.UtcNow.AddMinutes(5), finPend, PatchTargetId.CliAgy);
     File.WriteAllText(PatcherApprovedPlanStore.PlanPath(finPend, opFin), "{}");
     bool finThrew = false;
     using (var finRec = PatcherPendingLatch.ReceiptSession.Begin(opFin, "patcher-apply", finJournal, finPend, PatchTargetId.CliAgy)) {
      // Hold read handle without FileShare.Delete so File.Replace throws after stream.Dispose() inside Finish().
      using var blocker = new FileStream(PatcherPendingLatch.ReceiptPath(finJournal.ReceiptsDirectory, opFin), FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
      try {
       finRec.Finish(0, new PatchOperationResult(true, PatchTargetId.CliAgy, PatchState.Patched, PatcherCodes.Applied, "ok", null, null, null, null, 0, false, false, ""));
      } catch (IOException) {
       finThrew = true;
      }
     }
     AssertF04(finThrew && File.Exists(PatcherPendingLatch.MarkerPath(finPend, opFin)) && File.Exists(PatcherApprovedPlanStore.PlanPath(finPend, opFin)),
      "PG-19: ReceiptSession.Finish rethrows post-dispose File.Replace error and preserves latch/plan");
    } finally {
     try { Directory.Delete(pgRoot, recursive: true); } catch { }
    }
   }

   if (failures.Count > 0) {
    throw new Exception($"F04 approved-plan checks failed ({failures.Count}):\n" + string.Join("\n", failures));
   }
  }
 }
}
