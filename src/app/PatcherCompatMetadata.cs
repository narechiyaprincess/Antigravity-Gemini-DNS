using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace AGDNS {
 // O7-02: signed compatibility metadata for the Patcher, isolated from scenario-catalog trust.
 // Metadata can only inform admission decisions; it never carries a TrustGrant, paths, scripts or bytes,
 // and a revoked/expired document blocks new admission without touching verified restore from the vault.
 public sealed record CompatManifest(int Schema, string KeyPurpose, string Channel, long Sequence, string KeyId, string Algorithm,
  DateTimeOffset IssuedUtc, DateTimeOffset ExpiresUtc, string PayloadSha256, string Reason);
 public sealed record CompatDocument(CompatManifest Manifest, string Payload, string Signature);
 public sealed record CompatEntry(string TargetId, string Status, string ReasonCode);

 public sealed class CompatMetadataVerifier {
  public const int MaximumDocumentBytes = 65536;
  readonly ImmutableDictionary<string, CatalogRoot> roots;
  readonly string channel;
  public CompatMetadataVerifier(IEnumerable<CatalogRoot> roots, string channel) {
   PolicyNames.Id(channel);
   this.roots = roots.ToImmutableDictionary(r => r.Id, StringComparer.Ordinal);
   this.channel = channel;
   foreach (var r in this.roots.Values) { PolicyNames.Id(r.Id); if (r.NotAfterUtc <= r.NotBeforeUtc) throw new ArgumentException("Invalid root lifetime"); }
  }
  public static byte[] SignedBytes(CompatManifest manifest) => Encoding.UTF8.GetBytes("AGDNS-PATCHER-COMPAT-V1\n" + PolicyJson.Write(manifest));
  public static string Hash(string payload) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(payload)));
  public static CompatDocument Parse(byte[] bytes) {
   if (bytes == null || bytes.Length > MaximumDocumentBytes) throw new FormatException("COMPAT_SIZE");
   string json; try { json = new UTF8Encoding(false, true).GetString(bytes); } catch (DecoderFallbackException) { throw new FormatException("COMPAT_UTF8"); }
   return PolicyJson.Read<CompatDocument>(json);
  }
  // Closed payload schema: a JSON array of {TargetId, Status, ReasonCode} with Status in a fixed set.
  public static CompatEntry[] ParsePayload(string payload) {
   try {
    var entries = PolicyJson.Read<CompatEntry[]>(payload);
    if (entries == null || entries.Length == 0 || entries.Length > 64) throw new FormatException("COMPAT_PAYLOAD_SHAPE");
    foreach (var e in entries) {
     if (e == null || string.IsNullOrWhiteSpace(e.TargetId) || string.IsNullOrWhiteSpace(e.ReasonCode)) throw new FormatException("COMPAT_PAYLOAD_SHAPE");
     if (e.Status != "compatible" && e.Status != "incompatible" && e.Status != "unknown") throw new FormatException("COMPAT_PAYLOAD_STATUS");
    }
    if (PolicyJson.Write(entries) != payload) throw new FormatException("COMPAT_PAYLOAD_NONCANONICAL");
    return entries;
   } catch (FormatException e) { if (e.Message.StartsWith("COMPAT_")) throw; throw new FormatException("COMPAT_PAYLOAD_SHAPE"); } catch (Exception) { throw new FormatException("COMPAT_PAYLOAD_SHAPE"); }
  }
  public CompatEntry[] Verify(CompatDocument document, DateTimeOffset now, long lastSequence) {
   if (document == null || document.Manifest == null || document.Payload == null || Encoding.UTF8.GetByteCount(PolicyJson.Write(document)) > MaximumDocumentBytes) throw new FormatException("COMPAT_SIZE_OR_EMPTY");
   var m = document.Manifest;
   if (m.Schema != 1 || m.Algorithm != "ECDSA-P256-SHA256-P1363" || m.KeyPurpose != "patcher-compat" || m.Channel != channel) throw new FormatException("COMPAT_SCHEMA_PURPOSE_CHANNEL");
   if (m.Sequence < 1 || m.Sequence <= lastSequence) throw new FormatException("COMPAT_REPLAY");
   if (m.IssuedUtc > now || m.ExpiresUtc <= now || m.ExpiresUtc <= m.IssuedUtc || m.ExpiresUtc - m.IssuedUtc > TimeSpan.FromDays(90)) throw new FormatException("COMPAT_EXPIRY_OR_CLOCK");
   if (!roots.TryGetValue(m.KeyId ?? "", out var root) || root.Revoked) throw new FormatException("COMPAT_UNKNOWN_OR_REVOKED_KEY");
   if (m.IssuedUtc < root.NotBeforeUtc || m.ExpiresUtc > root.NotAfterUtc || now < root.NotBeforeUtc || now >= root.NotAfterUtc) throw new FormatException("COMPAT_KEY_LIFETIME");
   if (m.PayloadSha256 != Hash(document.Payload)) throw new FormatException("COMPAT_HASH");
   try {
    using var key = ECDsa.Create(); key.ImportSubjectPublicKeyInfo(Convert.FromBase64String(root.PublicKey), out int used);
    if (used != Convert.FromBase64String(root.PublicKey).Length || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") throw new FormatException("COMPAT_KEY_CURVE");
    byte[] signature = Convert.FromBase64String(document.Signature ?? "");
    if (signature.Length != 64 || !key.VerifyData(SignedBytes(m), signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) throw new FormatException("COMPAT_SIGNATURE");
   } catch (CryptographicException) { throw new FormatException("COMPAT_SIGNATURE_OR_KEY"); }
   return ParsePayload(document.Payload);
  }
  // Admission = verified metadata says compatible (or unknown: caller decides policy); restore never consults metadata.
  public bool AllowsNewAdmission(CompatDocument document, DateTimeOffset now, long lastSequence, string targetId, out string reasonCode) {
   reasonCode = "";
   CompatEntry[] entries;
   try { entries = Verify(document, now, lastSequence); }
   catch (FormatException e) { reasonCode = e.Message; return false; }
   var entry = entries.FirstOrDefault(e => string.Equals(e.TargetId, targetId, StringComparison.OrdinalIgnoreCase));
   if (entry == null) { reasonCode = "COMPAT_NO_ENTRY"; return false; }
   if (entry.Status != "compatible") { reasonCode = entry.ReasonCode; return false; }
   return true;
  }
 }
}
