using System;
using System.Security.Cryptography;
using System.Text;

namespace AGDNS {
 // O7-06 lab prototype (TESTS-only): declarative exact-compatibility records bound to one synthetic
 // artifact + the single test adapter. The dead production CompatMetadataVerifier (O7-02) was removed
 // in 1.2.5 T8; see docs/v1.2.5/DECISIONS.md.
 public static partial class OfflineTests {
  static void RunPatcherCompatTests() {
   var now = new DateTimeOffset(2026, 12, 11, 0, 0, 0, TimeSpan.Zero);
   using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
   string pub = Convert.ToBase64String(rootKey.ExportSubjectPublicKeyInfo());
   {
    byte[] artifact = Encoding.UTF8.GetBytes("synthetic-exact-artifact-v1");
    string artSha = Convert.ToHexString(SHA256.HashData(artifact));
    string MkRec(long seq, string adapter, string sha, long size, string exp, string extraField = "") {
     var rec = new CompatRecordValidator.Record { Schema = 1, AdapterId = adapter, ArtifactSha256 = sha, ArtifactSize = size, Version = "1.0.0", Sequence = seq, ExpiresUtc = exp };
     string proof = Convert.ToBase64String(rootKey.SignData(Encoding.UTF8.GetBytes(CompatRecordValidator.Canonical(rec)), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
     return "{\"schema\":1,\"adapterId\":\"" + adapter + "\",\"artifactSha256\":\"" + sha + "\",\"artifactSize\":" + size + ",\"version\":\"1.0.0\",\"sequence\":" + seq + ",\"expiresUtc\":\"" + exp + "\",\"proof\":\"" + proof + "\"" + extraField + "}";
    }
    string goodExp = "2027-01-01T00:00:00Z";
    byte[] good = Encoding.UTF8.GetBytes(MkRec(3, CompatRecordValidator.TestAdapterId, artSha, artifact.Length, goodExp));
    Check(CompatRecordValidator.Verify(good, artifact, pub, 2, now) == "", "O7-06: proof tuple for the exact artifact verifies");
    Check(CompatRecordValidator.Verify(good, artifact, null, 2, now) == "BETA_RECORD_NOT_TRUSTED_IN_STABLE", "O7-06: Stable (no beta trust root) never accepts a beta record");
    Check(CompatRecordValidator.Verify(Encoding.UTF8.GetBytes(MkRec(3, "other-adapter", artSha, artifact.Length, goodExp)), artifact, pub, 2, now) == "UNKNOWN_ADAPTER", "O7-06: unknown adapter is refused");
    Check(CompatRecordValidator.Verify(Encoding.UTF8.GetBytes(MkRec(3, CompatRecordValidator.TestAdapterId, new string('E', 64), artifact.Length, goodExp)), artifact, pub, 2, now) == "ARTIFACT_MISMATCH", "O7-06: record bound to a different artifact hash is refused");
    Check(CompatRecordValidator.Verify(good, Encoding.UTF8.GetBytes("different bytes entirely"), pub, 2, now) == "ARTIFACT_MISMATCH", "O7-06: artifact bytes that drifted from the record are refused");
    Check(CompatRecordValidator.Verify(good, artifact, pub, 3, now) == "RECORD_REPLAY", "O7-06: replayed sequence is refused");
    Check(CompatRecordValidator.Verify(Encoding.UTF8.GetBytes(MkRec(4, CompatRecordValidator.TestAdapterId, artSha, artifact.Length, "2026-01-01T00:00:00Z")), artifact, pub, 2, now) == "RECORD_EXPIRED", "O7-06: expired record is refused");
    Check(CompatRecordValidator.Verify(Encoding.UTF8.GetBytes(MkRec(4, CompatRecordValidator.TestAdapterId, artSha, artifact.Length, goodExp, ",\"command\":\"evil.exe --run\"")), artifact, pub, 2, now) == "RECORD_SCHEMA", "O7-06: executable-content field (command) breaks the closed schema");
    Check(CompatRecordValidator.Verify(Encoding.UTF8.GetBytes(MkRec(4, CompatRecordValidator.TestAdapterId, artSha, artifact.Length, goodExp, ",\"offset\":4096")), artifact, pub, 2, now) == "RECORD_SCHEMA", "O7-06: offset field breaks the closed schema (no arbitrary patching)");
    Check(CompatRecordValidator.Verify(Encoding.UTF8.GetBytes(MkRec(4, CompatRecordValidator.TestAdapterId, artSha, artifact.Length, goodExp).Replace("\"schema\":1", "\"schema\":2")), artifact, pub, 2, now) == "RECORD_SCHEMA_VERSION", "O7-06: unsupported schema version fail-closes");
    Check(CompatRecordValidator.Verify(Encoding.UTF8.GetBytes(MkRec(5, CompatRecordValidator.TestAdapterId, artSha, artifact.Length, goodExp).Replace("\"adapterId\":\"test-adapter-v1\"", "\"adapterId\":\"test-adapter-v1\",\"adapterId\":\"evil\"")), artifact, pub, 2, now) == "RECORD_SCHEMA", "OX-05: duplicate compat-record keys are refused");
   }
  }
 }
}
