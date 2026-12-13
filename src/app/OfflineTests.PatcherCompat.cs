using System;
using System.Security.Cryptography;
using System.Text;

namespace AGDNS {
 // O7-02: signed patcher compatibility metadata (isolated verifier, DEV test root generated per run).
 public static partial class OfflineTests {
  static void RunPatcherCompatTests() {
   var now = new DateTimeOffset(2026, 12, 11, 0, 0, 0, TimeSpan.Zero);
   using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
   string pub = Convert.ToBase64String(rootKey.ExportSubjectPublicKeyInfo());
   var goodRoot = new CatalogRoot("compat-test-root", pub, new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2027, 6, 1, 0, 0, 0, TimeSpan.Zero), false);
   var revokedRoot = new CatalogRoot("compat-revoked-root", pub, new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2027, 6, 1, 0, 0, 0, TimeSpan.Zero), true);
   string payload = PolicyJson.Write(new[] { new CompatEntry("cli-agy", "compatible", "OK"), new CompatEntry("ide", "unknown", "NO_RULE") });
   CompatDocument Mk(long seq, DateTimeOffset exp, ECDsa signer, string keyId = "compat-test-root", string purpose = "patcher-compat", string body = null, int schema = 1) {
    body = body ?? payload;
    var manifest = new CompatManifest(schema, purpose, "stable", seq, keyId, "ECDSA-P256-SHA256-P1363",
     new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero), exp, CompatMetadataVerifier.Hash(body), "test");
    string sig = Convert.ToBase64String(signer.SignData(CompatMetadataVerifier.SignedBytes(manifest), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    return new CompatDocument(manifest, body, sig);
   }
   var verifier = new CompatMetadataVerifier(new[] { goodRoot }, "stable");
   var doc = Mk(5, new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero), rootKey);
   Check(verifier.Verify(doc, now, 4).Length == 2 && verifier.AllowsNewAdmission(doc, now, 4, "cli-agy", out string admReason) && admReason == "",
    "O7-02: signed compat metadata verifies and admits a compatible target");
   Check(!verifier.AllowsNewAdmission(doc, now, 4, "ide", out string unkReason) && unkReason == "NO_RULE",
    "O7-02: unknown-status entry does not admit and carries its reason code");
   string CodeOf(Action a) { try { a(); return "NO_THROW"; } catch (FormatException e) { return e.Message; } }
   Check(CodeOf(() => verifier.Verify(doc, now, 5)) == "COMPAT_REPLAY", "O7-02: replayed sequence is refused");
   Check(CodeOf(() => verifier.Verify(Mk(6, new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), rootKey), now, 4)) == "COMPAT_EXPIRY_OR_CLOCK", "O7-02: expired metadata is refused");
   Check(CodeOf(() => verifier.Verify(Mk(6, new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero), rootKey, purpose: "scenario-catalog"), now, 4)) == "COMPAT_SCHEMA_PURPOSE_CHANNEL", "O7-02: wrong key purpose (scenario catalog key) is refused");
   Check(CodeOf(() => verifier.Verify(Mk(6, new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero), rootKey, schema: 2), now, 4)) == "COMPAT_SCHEMA_PURPOSE_CHANNEL", "O7-02: unsupported schema version is refused");
   using var forgedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
   Check(CodeOf(() => verifier.Verify(Mk(6, new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero), forgedKey), now, 4)) == "COMPAT_SIGNATURE", "O7-02: signature from an unpinned key is refused");
   var tampered = doc with { Payload = payload.Replace("compatible", "incompatible") };
   Check(CodeOf(() => verifier.Verify(tampered, now, 4)) == "COMPAT_HASH", "O7-02: tampered payload fails the digest");
   string pathPayload = "[{\"TargetId\":\"cli-agy\",\"Status\":\"compatible\",\"ReasonCode\":\"OK\",\"Path\":\"C:\\\\evil\\\\script.exe\"}]";
   string pathCode = CodeOf(() => verifier.Verify(Mk(6, new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero), rootKey, body: pathPayload), now, 4));
   Check(pathCode.StartsWith("COMPAT_PAYLOAD"), "O7-02: payload carrying paths/scripts is refused as non-compat data (got=" + pathCode + ")");
   var revokedVerifier = new CompatMetadataVerifier(new[] { revokedRoot }, "stable");
   var revokedDoc = Mk(6, new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero), rootKey, keyId: "compat-revoked-root");
   Check(CodeOf(() => revokedVerifier.Verify(revokedDoc, now, 4)) == "COMPAT_UNKNOWN_OR_REVOKED_KEY" && !revokedVerifier.AllowsNewAdmission(revokedDoc, now, 4, "cli-agy", out _),
    "O7-02: revoked metadata root blocks new admission (verified restore is vault-side and unaffected)");
   var parsed = CompatMetadataVerifier.Parse(Encoding.UTF8.GetBytes(PolicyJson.Write(doc)));
   Check(verifier.Verify(parsed, now, 4).Length == 2, "O7-02: document round-trips through the bounded parser");

   // O7-06: declarative exact-compat record bound to one synthetic artifact + the single test adapter.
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
