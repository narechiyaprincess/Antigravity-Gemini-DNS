using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AGDNS {
 // O7-06 lab prototype (TESTS assembly only): declarative exact-compatibility records bound to one
 // synthetic artifact and the single built-in test adapter. The closed schema cannot express paths,
 // offsets, templates or commands, so a record can never widen what the adapter is able to change.
 internal sealed class CompatRecordValidator {
  public const string TestAdapterId = "test-adapter-v1";
  static readonly HashSet<string> Fields = new HashSet<string>(StringComparer.Ordinal) {
   "schema", "adapterId", "artifactSha256", "artifactSize", "version", "sequence", "expiresUtc", "proof"
  };
  public sealed class Record {
   public int Schema; public string AdapterId = "", ArtifactSha256 = "", Version = "", ExpiresUtc = "", Proof = "";
   public long ArtifactSize, Sequence;
  }
  public static string Canonical(Record r) => string.Join("|", "AGDNS-COMPAT-RECORD-V1", r.AdapterId, r.ArtifactSha256.ToUpperInvariant(),
   r.ArtifactSize.ToString(CultureInfo.InvariantCulture), r.Version, r.Sequence.ToString(CultureInfo.InvariantCulture), r.ExpiresUtc);
  // Returns "" on accept, or the exact refusal code. pinnedPubKeySpkiB64==null models Stable: beta records are never trusted there.
  public static string Verify(byte[] documentBytes, byte[] artifactBytes, string pinnedPubKeySpkiB64, long lastSequence, DateTimeOffset now) {
   if (string.IsNullOrWhiteSpace(pinnedPubKeySpkiB64)) return "BETA_RECORD_NOT_TRUSTED_IN_STABLE";
   if (documentBytes == null || documentBytes.Length == 0 || documentBytes.Length > 16384) return "RECORD_SIZE";
   Record r;
   try {
    using var doc = JsonDocument.Parse(new UTF8Encoding(false, true).GetString(documentBytes));
    var root = doc.RootElement;
    if (root.ValueKind != JsonValueKind.Object) return "RECORD_SCHEMA";
    var seenFields = new HashSet<string>(StringComparer.Ordinal);
    foreach (var p in root.EnumerateObject()) if (!Fields.Contains(p.Name) || !seenFields.Add(p.Name)) return "RECORD_SCHEMA";
    string S(string n) => root.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : null;
    bool L(string n, out long v) { v = 0; return root.TryGetProperty(n, out var e) && e.ValueKind == JsonValueKind.Number && e.TryGetInt64(out v); }
    if (!root.TryGetProperty("schema", out var sch) || sch.ValueKind != JsonValueKind.Number || !sch.TryGetInt32(out int schemaNo) || schemaNo != 1) return "RECORD_SCHEMA_VERSION";
    string adapter = S("adapterId"), sha = S("artifactSha256"), version = S("version"), expires = S("expiresUtc"), proof = S("proof");
    if (adapter == null || sha == null || version == null || expires == null || proof == null) return "RECORD_SCHEMA";
    if (!L("artifactSize", out long size) || size <= 0 || !L("sequence", out long seq) || seq < 0) return "RECORD_SCHEMA";
    r = new Record { Schema = schemaNo, AdapterId = adapter, ArtifactSha256 = sha, ArtifactSize = size, Version = version, Sequence = seq, ExpiresUtc = expires, Proof = proof };
   } catch { return "RECORD_SCHEMA"; }
   if (r.AdapterId != TestAdapterId) return "UNKNOWN_ADAPTER";
   if (!DateTimeOffset.TryParse(r.ExpiresUtc, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var exp)) return "RECORD_SCHEMA";
   if (exp <= now) return "RECORD_EXPIRED";
   if (r.Sequence <= lastSequence) return "RECORD_REPLAY";
   if (artifactBytes == null) return "ARTIFACT_MISMATCH";
   string actualSha = Convert.ToHexString(SHA256.HashData(artifactBytes));
   if (artifactBytes.LongLength != r.ArtifactSize || !string.Equals(actualSha, r.ArtifactSha256, StringComparison.OrdinalIgnoreCase)) return "ARTIFACT_MISMATCH";
   try {
    using var key = ECDsa.Create();
    key.ImportSubjectPublicKeyInfo(Convert.FromBase64String(pinnedPubKeySpkiB64), out _);
    byte[] sig = Convert.FromBase64String(r.Proof);
    if (sig.Length != 64 || !key.VerifyData(Encoding.UTF8.GetBytes(Canonical(r)), sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) return "RECORD_SIGNATURE";
   } catch { return "RECORD_SIGNATURE"; }
   return "";
  }
 }
}
