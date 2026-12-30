using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 // RFC 1035 wire codec, Winsock interface pinning, pooled DoH (RFC 8484) & DoT (RFC 7858),
 // and multi-provider resolver pool with reference cross-verification.

 internal static class BetaDnsWire {
  public const ushort TypeA = 1, TypeNs = 2, TypeCname = 5, TypeTxt = 16, TypeAaaa = 28, TypeOpt = 41, TypeSvcb = 64, TypeHttps = 65;
  public const int MaxDnsPayload = 65535;
  public const int MaxDotPayload = 16384;
  static int nextTxId = Random.Shared.Next(1, 65535);

  public static IPAddress NormalizeIp(IPAddress ip) =>
   ip != null && ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

  public static ushort NextTransactionId() => unchecked((ushort)Interlocked.Increment(ref nextTxId));

  public static byte[] BuildQuery(string domain, ushort qtype, ushort? txId = null) {
   if (string.IsNullOrWhiteSpace(domain)) throw new ArgumentException("Domain must not be empty.", nameof(domain));
   string clean = domain.Trim().TrimEnd('.');
   if (clean.Length == 0 || clean.Length > 253) throw new ArgumentException("Invalid domain length.", nameof(domain));
   var labels = clean.Split('.');
   foreach (var label in labels) {
    if (label.Length == 0 || label.Length > 63) throw new ArgumentException("Invalid DNS label length.", nameof(domain));
    foreach (char ch in label) {
     bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
     if (!ok) throw new ArgumentException("Invalid DNS label character.", nameof(domain));
    }
   }
   ushort id = txId ?? NextTransactionId();
   using var ms = new MemoryStream(64);
   ms.WriteByte((byte)(id >> 8)); ms.WriteByte((byte)(id & 0xFF));
   ms.WriteByte(0x01); ms.WriteByte(0x00); // RD=1
   ms.WriteByte(0x00); ms.WriteByte(0x01); // QDCOUNT=1
   ms.WriteByte(0x00); ms.WriteByte(0x00); // ANCOUNT=0
   ms.WriteByte(0x00); ms.WriteByte(0x00); // NSCOUNT=0
   ms.WriteByte(0x00); ms.WriteByte(0x00); // ARCOUNT=0
   foreach (var label in labels) {
    var lb = Encoding.ASCII.GetBytes(label);
    ms.WriteByte((byte)lb.Length);
    ms.Write(lb, 0, lb.Length);
   }
   ms.WriteByte(0x00);
   ms.WriteByte((byte)(qtype >> 8)); ms.WriteByte((byte)(qtype & 0xFF));
   ms.WriteByte(0x00); ms.WriteByte(0x01); // QCLASS=IN
   return ms.ToArray();
  }

  public static ushort ReadTransactionId(ReadOnlySpan<byte> msg) =>
   msg.Length >= 2 ? (ushort)((msg[0] << 8) | msg[1]) : (ushort)0;

  public static void StampTransactionId(byte[] msg, ushort txId) {
   if (msg == null || msg.Length < 2) return;
   msg[0] = (byte)(txId >> 8);
   msg[1] = (byte)(txId & 0xFF);
  }

  public static byte[] ZeroTransactionIdKey(ReadOnlySpan<byte> query) {
   if (query.Length >= 12 && TryReadQuestion(query, out _, out _, out _, out int qEnd)) {
    int an = (query[6] << 8) | query[7];
    int ns = (query[8] << 8) | query[9];
    int ar = (query[10] << 8) | query[11];
    if (an == 0 && ns == 0 && ar > 0) {
     int pos = qEnd;
     bool allOpt = true;
     for (int i = 0; i < ar; i++) {
      if (!SkipName(query, ref pos) || pos + 10 > query.Length) { allOpt = false; break; }
      ushort rtype = (ushort)((query[pos] << 8) | query[pos + 1]);
      int rdlen = (query[pos + 8] << 8) | query[pos + 9];
      pos += 10 + rdlen;
      if (rtype != TypeOpt || pos > query.Length) { allOpt = false; break; }
     }
     if (allOpt) {
      var norm = query.Slice(0, qEnd).ToArray();
      norm[0] = 0; norm[1] = 0;
      norm[10] = 0; norm[11] = 0; // normalize ARCOUNT after stripping EDNS0 OPT
      return norm;
     }
    }
   }
   var copy = query.ToArray();
   if (copy.Length >= 2) { copy[0] = 0; copy[1] = 0; }
   return copy;
  }

  public static bool SkipName(ReadOnlySpan<byte> msg, ref int offset) {
   int pos = offset;
   int jumps = 0;
   bool jumped = false;
   while (pos < msg.Length) {
    byte len = msg[pos];
    if (len == 0) {
     pos++;
     if (!jumped) offset = pos;
     return true;
    }
    if ((len & 0xC0) == 0xC0) {
     if (pos + 1 >= msg.Length) return false;
     int ptr = ((len & 0x3F) << 8) | msg[pos + 1];
     if (ptr >= msg.Length || ++jumps > 16) return false;
     if (!jumped) { offset = pos + 2; jumped = true; }
     pos = ptr;
     continue;
    }
    if ((len & 0xC0) != 0) return false;
    pos += 1 + len;
    if (pos > msg.Length) return false;
   }
   return false;
  }

  public static bool TryReadQuestion(ReadOnlySpan<byte> msg, out string qname, out ushort qtype, out ushort qclass, out int endOffset) {
   qname = null; qtype = 0; qclass = 0; endOffset = 0;
   if (msg.Length < 12) return false;
   int qd = (msg[4] << 8) | msg[5];
   if (qd != 1) return false;
   int pos = 12;
   var sb = new StringBuilder();
   while (pos < msg.Length) {
    byte len = msg[pos++];
    if (len == 0) break;
    if ((len & 0xC0) != 0 || pos + len > msg.Length) return false; // reject compressed qnames
    if (sb.Length > 0) sb.Append('.');
    sb.Append(Encoding.ASCII.GetString(msg.Slice(pos, len)));
    pos += len;
    if (sb.Length > 253) return false;
   }
   if (pos + 4 > msg.Length) return false;
   qtype = (ushort)((msg[pos] << 8) | msg[pos + 1]);
   qclass = (ushort)((msg[pos + 2] << 8) | msg[pos + 3]);
   endOffset = pos + 4;
   qname = sb.ToString().ToLowerInvariant();
   return true;
  }

  public static IPAddress[] ParseAddresses(ReadOnlySpan<byte> msg, ushort? expectedTxId = null) {
   var result = new List<IPAddress>();
   if (msg.Length < 12 || msg.Length > MaxDnsPayload) return result.ToArray();
   if ((msg[2] & 0x80) == 0) return result.ToArray(); // G09: QR bit must be set on a response.
   if (expectedTxId.HasValue && ReadTransactionId(msg) != expectedTxId.Value) return result.ToArray();
   int rcode = msg[3] & 0x0F;
   if (rcode != 0) return result.ToArray();
   int qd = (msg[4] << 8) | msg[5];
   int an = (msg[6] << 8) | msg[7];
   int pos = 12;
   for (int i = 0; i < qd; i++) {
    if (!SkipName(msg, ref pos) || pos + 4 > msg.Length) return result.ToArray();
    pos += 4;
   }
   for (int i = 0; i < an; i++) {
    if (!SkipName(msg, ref pos) || pos + 10 > msg.Length) break;
    ushort rtype = (ushort)((msg[pos] << 8) | msg[pos + 1]);
    ushort rclass = (ushort)((msg[pos + 2] << 8) | msg[pos + 3]);
    int rdlen = (msg[pos + 8] << 8) | msg[pos + 9];
    pos += 10;
    if (pos + rdlen > msg.Length) break;
    if (rclass == 1 && rtype == TypeA && rdlen == 4) {
     result.Add(new IPAddress(msg.Slice(pos, 4)));
    } else if (rclass == 1 && rtype == TypeAaaa && rdlen == 16) {
     result.Add(new IPAddress(msg.Slice(pos, 16)));
    }
    pos += rdlen;
   }
   return result.ToArray();
  }

  public static bool IsValidResponseForQuery(ReadOnlySpan<byte> response, ReadOnlySpan<byte> query, ushort expectedTxId, bool requireExactTxId, out int rcode) {
   rcode = -1;
   if (response.Length < 12 || response.Length > MaxDnsPayload || query.Length < 12) return false;
   if ((response[2] & 0x80) == 0) return false; // QR=1 required
   if (!IsWellFormedResponse(response)) return false; // F17: declared sections must fully fit
   if (requireExactTxId && ReadTransactionId(response) != expectedTxId) return false;
   if (!TryReadQuestion(query, out string qName, out ushort qType, out ushort qClass, out _)) return false;
   if (!TryReadQuestion(response, out string rName, out ushort rType, out ushort rClass, out _)) return false;
   if (rType != qType || rClass != qClass || !string.Equals(rName, qName, StringComparison.OrdinalIgnoreCase)) return false;
   rcode = response[3] & 0x0F;
   return true;
  }

  // F17 (G09): every declared section (QD/AN/NS/AR) must parse completely within the packet;
  // a truncated, over-declared or padded answer never reaches ranking or the cache.
  public static bool IsWellFormedResponse(ReadOnlySpan<byte> msg) {
   if (msg.Length < 12 || msg.Length > MaxDnsPayload) return false;
   if ((msg[2] & 0x80) == 0) return false; // QR=1 required
   if ((msg[2] & 0x02) != 0) return false; // TC=1: truncated answer is not a complete packet
   int qd = (msg[4] << 8) | msg[5];
   int an = (msg[6] << 8) | msg[7];
   int ns = (msg[8] << 8) | msg[9];
   int ar = (msg[10] << 8) | msg[11];
   if (qd == 0) return false;
   int pos = 12;
   for (int i = 0; i < qd; i++) {
    if (!SkipName(msg, ref pos) || pos + 4 > msg.Length) return false;
    pos += 4;
   }
   int total = an + ns + ar;
   for (int i = 0; i < total; i++) {
    if (!SkipName(msg, ref pos) || pos + 10 > msg.Length) return false;
    int rdlen = (msg[pos + 8] << 8) | msg[pos + 9];
    pos += 10;
    if (pos + rdlen > msg.Length) return false;
    pos += rdlen;
   }
   return pos == msg.Length;
  }

  public static uint MinTtl(ReadOnlySpan<byte> msg) {
   if (msg.Length < 12) return 0;
   int qd = (msg[4] << 8) | msg[5];
   int an = (msg[6] << 8) | msg[7];
   int pos = 12;
   for (int i = 0; i < qd; i++) {
    if (!SkipName(msg, ref pos) || pos + 4 > msg.Length) return 0;
    pos += 4;
   }
   uint min = uint.MaxValue;
   for (int i = 0; i < an; i++) {
    if (!SkipName(msg, ref pos) || pos + 10 > msg.Length) break;
    ushort rtype = (ushort)((msg[pos] << 8) | msg[pos + 1]);
    uint ttl = ((uint)msg[pos + 4] << 24) | ((uint)msg[pos + 5] << 16) | ((uint)msg[pos + 6] << 8) | msg[pos + 7];
    int rdlen = (msg[pos + 8] << 8) | msg[pos + 9];
    pos += 10 + rdlen;
    if (pos > msg.Length) break;
    if (rtype != TypeOpt && ttl < min) min = ttl;
   }
   return min == uint.MaxValue ? 0 : min;
  }

  // Walks answer/authority/additional RR sections, skips EDNS OPT (41), ages non-zero TTLs down to >=1s or caps at maxTtl.
  public static byte[] RewriteTtls(byte[] msg, uint subtractSeconds, uint maxTtlSeconds = uint.MaxValue) {
   if (msg == null || msg.Length < 12) return msg;
   var copy = (byte[])msg.Clone();
   int qd = (copy[4] << 8) | copy[5];
   int totalRr = ((copy[6] << 8) | copy[7]) + ((copy[8] << 8) | copy[9]) + ((copy[10] << 8) | copy[11]);
   int pos = 12;
   for (int i = 0; i < qd; i++) {
    if (!SkipName(copy, ref pos) || pos + 4 > copy.Length) return copy;
    pos += 4;
   }
   for (int i = 0; i < totalRr; i++) {
    if (!SkipName(copy, ref pos) || pos + 10 > copy.Length) break;
    ushort rtype = (ushort)((copy[pos] << 8) | copy[pos + 1]);
    int rdlen = (copy[pos + 8] << 8) | copy[pos + 9];
    if (rtype != TypeOpt) {
     uint ttl = ((uint)copy[pos + 4] << 24) | ((uint)copy[pos + 5] << 16) | ((uint)copy[pos + 6] << 8) | copy[pos + 7];
     if (ttl > 0) {
      uint next = ttl > subtractSeconds ? ttl - subtractSeconds : 1u;
      if (next > maxTtlSeconds) next = maxTtlSeconds;
      copy[pos + 4] = (byte)(next >> 24);
      copy[pos + 5] = (byte)(next >> 16);
      copy[pos + 6] = (byte)(next >> 8);
      copy[pos + 7] = (byte)(next & 0xFF);
     }
    }
    pos += 10 + rdlen;
    if (pos > copy.Length) break;
   }
   return copy;
  }

  // Conservative in-place removal of target A/AAAA RRs (only when NSCOUNT==0 and ARCOUNT<=1 root OPT).
  // Returns null when removal would leave zero address records or packet shape is unsafe to mutate.
  public static byte[] WithoutAddresses(byte[] msg, ISet<IPAddress> remove) {
   if (msg == null || msg.Length < 12 || remove == null || remove.Count == 0) return msg;
   int qd = (msg[4] << 8) | msg[5];
   int an = (msg[6] << 8) | msg[7];
   int ns = (msg[8] << 8) | msg[9];
   int ar = (msg[10] << 8) | msg[11];
   if (an == 0 || ns != 0 || ar > 1 || qd != 1) return null;
   int pos = 12;
   var span = msg.AsSpan();
   if (!SkipName(span, ref pos) || pos + 4 > msg.Length) return null;
   pos += 4;
   int qEnd = pos;
   var kept = new List<(int Start, int Length, bool IsAddr)>();
   int remainingAddrs = 0;
   for (int i = 0; i < an; i++) {
    int rrStart = pos;
    if (!SkipName(span, ref pos) || pos + 10 > msg.Length) return null;
    ushort rtype = (ushort)((msg[pos] << 8) | msg[pos + 1]);
    ushort rclass = (ushort)((msg[pos + 2] << 8) | msg[pos + 3]);
    int rdlen = (msg[pos + 8] << 8) | msg[pos + 9];
    int rrEnd = pos + 10 + rdlen;
    if (rrEnd > msg.Length) return null;
    bool drop = false;
    bool isAddr = false;
    if (rclass == 1 && rtype == TypeA && rdlen == 4) {
     isAddr = true;
     drop = remove.Contains(new IPAddress(span.Slice(pos + 10, 4)));
    } else if (rclass == 1 && rtype == TypeAaaa && rdlen == 16) {
     isAddr = true;
     drop = remove.Contains(new IPAddress(span.Slice(pos + 10, 16)));
    }
    if (!drop) {
     // Only safe when kept records do not contain forward compression pointers that would shift.
     if (HasPointerPast(msg, rrStart, rrEnd, qEnd)) return null;
     kept.Add((rrStart, rrEnd - rrStart, isAddr));
     if (isAddr) remainingAddrs++;
    }
    pos = rrEnd;
   }
   if (remainingAddrs == 0) return null;
   int arStart = pos;
   if (ar == 1) {
    if (pos >= msg.Length || msg[pos] != 0 || pos + 11 > msg.Length) return null;
    ushort arType = (ushort)((msg[pos + 1] << 8) | msg[pos + 2]);
    if (arType != TypeOpt) return null;
    int arRdLen = (msg[pos + 9] << 8) | msg[pos + 10];
    if (pos + 11 + arRdLen > msg.Length) return null;
    pos += 11 + arRdLen;
   }
   int arLen = pos - arStart;
   if (kept.Count == an) return msg;
   using var ms = new MemoryStream(msg.Length);
   ms.Write(msg, 0, qEnd);
   foreach (var item in kept) ms.Write(msg, item.Start, item.Length);
   if (arLen > 0) ms.Write(msg, arStart, arLen);
   var outBytes = ms.ToArray();
   outBytes[6] = (byte)(kept.Count >> 8);
   outBytes[7] = (byte)(kept.Count & 0xFF);
   return outBytes;
  }

  static bool HasPointerPast(byte[] msg, int start, int end, int limit) {
   int pos = start;
   while (pos < end) {
    byte len = msg[pos];
    if (len == 0) return false;
    if ((len & 0xC0) == 0xC0) {
     if (pos + 1 >= end) return true;
     int ptr = ((len & 0x3F) << 8) | msg[pos + 1];
     return ptr >= limit;
    }
    pos += 1 + len;
   }
   return false;
  }

  public static byte[] SynthesizeAReply(ReadOnlySpan<byte> query, IPAddress ipv4, uint ttlSeconds = 30) {
   if (ipv4 == null || ipv4.AddressFamily != AddressFamily.InterNetwork) return null;
   if (query.Length < 12 || (query[2] & 0x80) != 0) return null;
   if (!TryReadQuestion(query, out _, out ushort qtype, out ushort qclass, out int qEnd)) return null;
   if (qtype != TypeA || qclass != 1) return SynthesizeNoData(query);
   using var ms = new MemoryStream(qEnd + 16);
   ms.WriteByte(query[0]); ms.WriteByte(query[1]);
   ms.WriteByte(0x81); ms.WriteByte(0x80); // QR=1, RD=1, RA=1, NOERROR
   ms.WriteByte(0x00); ms.WriteByte(0x01); // QDCOUNT=1
   ms.WriteByte(0x00); ms.WriteByte(0x01); // ANCOUNT=1
   ms.WriteByte(0x00); ms.WriteByte(0x00); // NSCOUNT=0
   ms.WriteByte(0x00); ms.WriteByte(0x00); // ARCOUNT=0
   ms.Write(query.Slice(12, qEnd - 12));
   ms.WriteByte(0xC0); ms.WriteByte(0x0C); // pointer to question name
   ms.WriteByte(0x00); ms.WriteByte(0x01); // TYPE=A
   ms.WriteByte(0x00); ms.WriteByte(0x01); // CLASS=IN
   ms.WriteByte((byte)(ttlSeconds >> 24));
   ms.WriteByte((byte)(ttlSeconds >> 16));
   ms.WriteByte((byte)(ttlSeconds >> 8));
   ms.WriteByte((byte)(ttlSeconds & 0xFF));
   ms.WriteByte(0x00); ms.WriteByte(0x04); // RDLENGTH=4
   var b = ipv4.GetAddressBytes();
   ms.Write(b, 0, 4);
   return ms.ToArray();
  }

  public static byte[] SynthesizeNoData(ReadOnlySpan<byte> query) {
   if (query.Length < 12 || (query[2] & 0x80) != 0) return null;
   if (!TryReadQuestion(query, out _, out _, out _, out int qEnd)) return null;
   using var ms = new MemoryStream(qEnd);
   ms.WriteByte(query[0]); ms.WriteByte(query[1]);
   ms.WriteByte(0x81); ms.WriteByte(0x80); // QR=1, RD=1, RA=1, NOERROR
   ms.WriteByte(0x00); ms.WriteByte(0x01); // QDCOUNT=1
   ms.WriteByte(0x00); ms.WriteByte(0x00); // ANCOUNT=0
   ms.WriteByte(0x00); ms.WriteByte(0x00);
   ms.WriteByte(0x00); ms.WriteByte(0x00);
   ms.Write(query.Slice(12, qEnd - 12));
   return ms.ToArray();
  }

  public static byte[] SynthesizeServFail(ReadOnlySpan<byte> query) {
   if (query.Length < 12 || (query[2] & 0x80) != 0) return null;
   if (!TryReadQuestion(query, out _, out _, out _, out int qEnd)) return null;
   using var ms = new MemoryStream(qEnd);
   ms.WriteByte(query[0]); ms.WriteByte(query[1]);
   ms.WriteByte((byte)(0x80 | (query[2] & 0x01))); // QR=1, echo RD
   ms.WriteByte(0x82); // RA=1, RCODE=2 (SERVFAIL)
   ms.WriteByte(0x00); ms.WriteByte(0x01); // QDCOUNT=1
   ms.WriteByte(0x00); ms.WriteByte(0x00); // ANCOUNT=0
   ms.WriteByte(0x00); ms.WriteByte(0x00);
   ms.WriteByte(0x00); ms.WriteByte(0x00);
   ms.Write(query.Slice(12, qEnd - 12));
   return ms.ToArray();
  }

  public static bool IsPublicUsableIpv4(IPAddress ip) {
   if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) return false;
   var b = ip.GetAddressBytes();
   if (b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224) return false;
   if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return false; // CGNAT 100.64.0.0/10
   if (b[0] == 169 && b[1] == 254) return false; // link-local
   if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false;
   if (b[0] == 192 && b[1] == 168) return false;
   if (b[0] == 198 && (b[1] == 18 || b[1] == 19)) return false; // FakeIP / benchmark
   return true;
  }

  public static string PrefixKey(IPAddress ip) {
   if (ip == null) return "";
   var b = ip.GetAddressBytes();
   if (ip.AddressFamily == AddressFamily.InterNetwork && b.Length == 4) return b[0] + "." + b[1] + ".0.0/16";
   if (ip.AddressFamily == AddressFamily.InterNetworkV6 && b.Length == 16)
    return $"{b[0]:x2}{b[1]:x2}:{b[2]:x2}{b[3]:x2}::/32";
   return ip.ToString();
  }
 }

 // Read-only ISP interface pinning helper using Winsock IP_UNICAST_IF (big-endian for IPv4, host-order for IPv6).
 internal static class BetaNetPin {
  const int IpUnicastIf = 31;
  const int Ipv6UnicastIf = 31;

  [DllImport("iphlpapi.dll")]
  static extern uint GetBestInterface(uint destAddr, out uint bestIfIndex);

  static int pinInterfaceIndex;
  static int pinGeneration;
  static long lastReachedUnixMs;

  public static int PinInterfaceIndex {
   get => Volatile.Read(ref pinInterfaceIndex);
   set {
    int v = Math.Max(0, value);
    if (Volatile.Read(ref pinInterfaceIndex) != v) {
     Volatile.Write(ref pinInterfaceIndex, v);
     Interlocked.Increment(ref pinGeneration); // F21: interface change invalidates prior confirmations/connections
    }
   }
  }
  public static int PinGeneration => Volatile.Read(ref pinGeneration);
  public static DateTimeOffset? LastReachedUtc {
   get { long ms = Volatile.Read(ref lastReachedUnixMs); return ms <= 0 ? null : DateTimeOffset.FromUnixTimeMilliseconds(ms); }
  }
  public static void NoteReached() => Volatile.Write(ref lastReachedUnixMs, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());

  public static int GetBestInterfaceForIpv4(IPAddress dest) {
   if (dest == null || dest.AddressFamily != AddressFamily.InterNetwork) return 0;
   try {
    uint addr = BitConverter.ToUInt32(dest.GetAddressBytes(), 0);
    return GetBestInterface(addr, out uint idx) == 0 ? unchecked((int)idx) : 0;
   } catch { return 0; }
  }

  public static void ApplyUnicastIf(Socket socket, int ifIndex, bool ipv6) {
   if (socket == null || ifIndex <= 0) return;
   try {
    if (!ipv6) {
     int netOrder = IPAddress.HostToNetworkOrder(ifIndex); // Winsock quirk: IPv4 IP_UNICAST_IF expects network byte order
     socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)IpUnicastIf, BitConverter.GetBytes(netOrder));
    } else {
     socket.SetSocketOption(SocketOptionLevel.IPv6, (SocketOptionName)Ipv6UnicastIf, BitConverter.GetBytes(ifIndex));
    }
   } catch { }
  }

  public static async Task<TcpClient> ConnectTcpAsync(IPAddress ip, int port, TimeSpan timeout, int ifIndex, CancellationToken ct) {
   var sock = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
   try {
    if (ifIndex > 0) ApplyUnicastIf(sock, ifIndex, ip.AddressFamily == AddressFamily.InterNetworkV6);
    using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
    linked.CancelAfter(timeout);
    await sock.ConnectAsync(new IPEndPoint(ip, port), linked.Token).ConfigureAwait(false);
    NoteReached();
    return new TcpClient { Client = sock };
   } catch {
    sock.Dispose();
    throw;
   }
  }

  public static async Task<byte[]> SendUdpAsync(IPAddress server, byte[] query, TimeSpan timeout, int ifIndex, CancellationToken ct) {
   if (server == null || query == null || query.Length < 12) throw new ArgumentException("Invalid UDP DNS request.");
   server = BetaDnsWire.NormalizeIp(server);
   ushort txId = BetaDnsWire.ReadTransactionId(query);
   using var sock = new Socket(server.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
   if (ifIndex > 0) ApplyUnicastIf(sock, ifIndex, server.AddressFamily == AddressFamily.InterNetworkV6);
   sock.Bind(new IPEndPoint(server.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
   var target = new IPEndPoint(server, 53);
   using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
   linked.CancelAfter(timeout);
   await sock.SendToAsync(query, SocketFlags.None, target, linked.Token).ConfigureAwait(false);
   var buf = System.Buffers.ArrayPool<byte>.Shared.Rent(BetaDnsWire.MaxDnsPayload);
   try {
    EndPoint any = new IPEndPoint(server.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
    while (true) {
     var r = await sock.ReceiveFromAsync(buf.AsMemory(0, BetaDnsWire.MaxDnsPayload), SocketFlags.None, any, linked.Token).ConfigureAwait(false);
     if (r.RemoteEndPoint is IPEndPoint rep && rep.Port == 53 && BetaDnsWire.NormalizeIp(rep.Address).Equals(server) && r.ReceivedBytes >= 12 &&
         BetaDnsWire.ReadTransactionId(buf.AsSpan(0, r.ReceivedBytes)) == txId) {
      NoteReached();
      var ans = new byte[r.ReceivedBytes];
      Buffer.BlockCopy(buf, 0, ans, 0, r.ReceivedBytes);
      return ans;
     }
    }
   } finally {
    System.Buffers.ArrayPool<byte>.Shared.Return(buf);
   }
  }
 }

 // Pooled RFC 7858 DNS-over-TLS client with 2-byte length framing, SNI validation, and idle reuse.
 internal sealed class BetaDotClient : IDisposable {
  sealed class PooledConn : IDisposable {
   public TcpClient Tcp;
   public SslStream Ssl;
   public DateTime LastUsedUtc;
   public int Requests;
   public void Dispose() {
    try { Ssl?.Dispose(); } catch { }
    try { Tcp?.Dispose(); } catch { }
   }
  }

  readonly ConcurrentDictionary<string, PooledConn> pool = new ConcurrentDictionary<string, PooledConn>(StringComparer.OrdinalIgnoreCase);
  readonly ConcurrentDictionary<string, (DateTime UntilUtc, int Failures)> benches = new ConcurrentDictionary<string, (DateTime, int)>(StringComparer.OrdinalIgnoreCase);
  static readonly TimeSpan IdleMax = TimeSpan.FromSeconds(20);
  const int MaxReqsPerConn = 500;

  public async Task<byte[]> QueryAsync(string host, IPAddress ip, int port, byte[] query, TimeSpan budget, int ifIndex, CancellationToken ct) {
   if (string.IsNullOrWhiteSpace(host) || ip == null || query == null || query.Length < 12 || query.Length > BetaDnsWire.MaxDotPayload)
    throw new ArgumentException("Invalid DoT request.");
   string key = host + "|" + ip + "|" + port + "|" + ifIndex; // F21: never reuse a connection pinned to a previous interface
   if (benches.TryGetValue(key, out var b) && b.UntilUtc > DateTime.UtcNow)
    throw new IOException("DOT_ENDPOINT_BENCHED");

   for (int attempt = 0; attempt < 2; attempt++) {
    bool reused = false;
    PooledConn conn = null;
    if (attempt == 0 && pool.TryRemove(key, out var existing)) {
     if (DateTime.UtcNow - existing.LastUsedUtc <= IdleMax && existing.Requests < MaxReqsPerConn && existing.Tcp.Connected) {
      conn = existing;
      reused = true;
     } else existing.Dispose();
    }
    try {
     using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
     cts.CancelAfter(budget);
     if (conn == null) {
      TcpClient tcp = null;
      SslStream ssl = null;
      try {
       tcp = await BetaNetPin.ConnectTcpAsync(ip, port, budget, ifIndex, cts.Token).ConfigureAwait(false);
       ssl = new SslStream(tcp.GetStream(), false);
       await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
        TargetHost = host,
        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        ApplicationProtocols = new List<SslApplicationProtocol>() // RFC 7858 §3.1: empty ALPN
       }, cts.Token).ConfigureAwait(false);
       conn = new PooledConn { Tcp = tcp, Ssl = ssl, LastUsedUtc = DateTime.UtcNow };
      } catch {
       try { ssl?.Dispose(); } catch { }
       try { tcp?.Dispose(); } catch { }
       throw;
      }
     }
     var frame = new byte[2 + query.Length];
     frame[0] = (byte)(query.Length >> 8);
     frame[1] = (byte)(query.Length & 0xFF);
     Buffer.BlockCopy(query, 0, frame, 2, query.Length);
     await conn.Ssl.WriteAsync(frame, cts.Token).ConfigureAwait(false);
     await conn.Ssl.FlushAsync(cts.Token).ConfigureAwait(false);
     var lenBuf = new byte[2];
     await ReadExactAsync(conn.Ssl, lenBuf, cts.Token).ConfigureAwait(false);
     int respLen = (lenBuf[0] << 8) | lenBuf[1];
     if (respLen < 12 || respLen > BetaDnsWire.MaxDotPayload) throw new InvalidDataException("DOT_FRAME_LENGTH_INVALID");
     var resp = new byte[respLen];
     await ReadExactAsync(conn.Ssl, resp, cts.Token).ConfigureAwait(false);
     conn.LastUsedUtc = DateTime.UtcNow;
     conn.Requests++;
     if (conn.Requests < MaxReqsPerConn && !pool.TryAdd(key, conn)) conn.Dispose();
     benches.TryRemove(key, out _);
     BetaNetPin.NoteReached();
     return resp;
    } catch {
     conn?.Dispose();
     if (reused && attempt == 0 && !ct.IsCancellationRequested) continue;
     int fails = benches.TryGetValue(key, out var prev) ? prev.Failures + 1 : 1;
     var wait = TimeSpan.FromSeconds(Math.Min(900, 30 * (1 << Math.Min(5, fails - 1))));
     benches[key] = (DateTime.UtcNow + wait, fails);
     throw;
    }
   }
   throw new IOException("DOT_FAILED");
  }

  static async Task ReadExactAsync(Stream stream, byte[] buf, CancellationToken ct) {
   int off = 0;
   while (off < buf.Length) {
    int n = await stream.ReadAsync(buf.AsMemory(off, buf.Length - off), ct).ConfigureAwait(false);
    if (n <= 0) throw new EndOfStreamException("DOT_EOF");
    off += n;
   }
  }

  public void Dispose() {
   foreach (var k in pool.Keys.ToArray()) if (pool.TryRemove(k, out var c)) c.Dispose();
  }
 }

 // Pooled RFC 8484 DoH client (HTTP/2 preferred with HTTP/1.1 fallback, per-IP timeout slice, optional NIC pinning).
 internal sealed class BetaDohClient : IDisposable {
  readonly ConcurrentDictionary<string, HttpClient> clients = new ConcurrentDictionary<string, HttpClient>(StringComparer.OrdinalIgnoreCase);

  public async Task<byte[]> QueryAsync(Uri endpoint, IPAddress pinnedIp, byte[] query, TimeSpan timeout, int ifIndex, CancellationToken ct) {
   if (endpoint == null || endpoint.Scheme != Uri.UriSchemeHttps || query == null || query.Length < 12)
    throw new ArgumentException("Invalid DoH request.");
   string key = endpoint.IdnHost + "|" + (pinnedIp?.ToString() ?? "") + "|" + ifIndex + "|" + (int)Math.Ceiling(timeout.TotalMilliseconds);
   var http = clients.GetOrAdd(key, _ => {
    var handler = new SocketsHttpHandler {
     AutomaticDecompression = DecompressionMethods.None,
     PooledConnectionIdleTimeout = TimeSpan.FromSeconds(20),
     MaxConnectionsPerServer = 2,
     ConnectTimeout = timeout,
     ConnectCallback = async (ctx, token) => {
      var ip = pinnedIp;
      if (ip == null) {
       var addrs = await Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, token).ConfigureAwait(false);
       ip = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs.FirstOrDefault();
      }
      if (ip == null) throw new SocketException((int)SocketError.HostNotFound);
      var tcp = await BetaNetPin.ConnectTcpAsync(ip, ctx.DnsEndPoint.Port, timeout, ifIndex, token).ConfigureAwait(false);
      return tcp.GetStream();
     }
    };
    return new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
   });
   string b64 = Convert.ToBase64String(query).TrimEnd('=').Replace('+', '-').Replace('/', '_');
   string baseUri = endpoint.GetLeftPart(UriPartial.Query);
   string sep = endpoint.Query.Length > 0 ? (endpoint.Query == "?" ? "" : "&") : "?";
   using var req = new HttpRequestMessage(HttpMethod.Get, baseUri + sep + "dns=" + b64) {
    Version = HttpVersion.Version20,
    VersionPolicy = HttpVersionPolicy.RequestVersionOrLower
   };
   req.Headers.Accept.ParseAdd("application/dns-message");
   using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
   cts.CancelAfter(timeout);
   using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
   resp.EnsureSuccessStatusCode();
   // F20 (G10): bound the buffered body while reading instead of materializing an unbounded reply.
   byte[] body;
   using (var bodyStream = await resp.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false))
   using (var ms = new MemoryStream(BetaDnsWire.MaxDnsPayload < 4096 ? 4096 : BetaDnsWire.MaxDnsPayload)) {
    var buf = new byte[8192];
    int n;
    while ((n = await bodyStream.ReadAsync(buf, cts.Token).ConfigureAwait(false)) > 0) {
     if (ms.Length + n > BetaDnsWire.MaxDnsPayload) throw new InvalidDataException("DOH_PAYLOAD_INVALID");
     ms.Write(buf, 0, n);
    }
    body = ms.ToArray();
   }
   if (body.Length < 12) throw new InvalidDataException("DOH_PAYLOAD_INVALID");
   BetaNetPin.NoteReached();
   return body;
  }

  public void Dispose() {
   foreach (var k in clients.Keys.ToArray()) if (clients.TryRemove(k, out var c)) c.Dispose();
  }
 }

 internal enum BetaAnswerVerdict { Unknown = 0, Passthrough = 1, Sibling = 2, Substituted = 3 }
 internal enum BetaResolverKind { Udp, Doh, Dot }

 internal sealed record BetaResolverEntry(string Id, string Label, BetaResolverKind Kind, string Endpoint, IPAddress[] FixedIps, bool IsReference = false, string Slot = null, string[] Aliases = null);

 // Multi-provider racing pool with reference cross-verification, DPI-stub filtering, TTL-capped caching,
 // control-domain prefix learning, and custom DNS validation (UDP IPv4 / https:// DoH / tls:// DoT).
 internal sealed class BetaResolverPool : IDisposable {
  sealed class CachedAnswer { public byte[] Wire; public BetaAnswerVerdict Verdict; public DateTime StoredUtc; public uint OriginalTtl; public string ProviderId; public string ConfigKey; public int Generation; }
  sealed class CachedChoice { public string ProviderId; public DateTime ExpiresUtc; }

  readonly ConcurrentDictionary<string, CachedAnswer> answerCache = new ConcurrentDictionary<string, CachedAnswer>(StringComparer.Ordinal);
  readonly ConcurrentDictionary<string, CachedChoice> choiceCache = new ConcurrentDictionary<string, CachedChoice>(StringComparer.OrdinalIgnoreCase);
  readonly ConcurrentDictionary<string, HashSet<string>> learnedPrefixes = new ConcurrentDictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
  readonly HashSet<IPAddress> dpiStubs = new HashSet<IPAddress>();
  readonly object configLock = new object();
  readonly BetaDohClient doh = new BetaDohClient();
  readonly BetaDotClient dot = new BetaDotClient();
  string activeConfigKey;
  int epoch;
#if TESTS
  internal Func<BetaResolverEntry, byte[], TimeSpan, int, CancellationToken, Task<byte[]>> QueryProviderOverrideForTest;
#endif

  public static readonly TimeSpan AnswerTtl = TimeSpan.FromSeconds(30);
  public static readonly TimeSpan StaleWindow = TimeSpan.FromMinutes(5);
  public static readonly TimeSpan ChoiceTtl = TimeSpan.FromMinutes(5);
  public const uint PassthroughCapTtl = 60;

  public int Epoch => Volatile.Read(ref epoch);
  public void InvalidateAll() {
   lock (configLock) activeConfigKey = null;
   Interlocked.Increment(ref epoch);
   answerCache.Clear();
   choiceCache.Clear();
   learnedPrefixes.Clear();
   // F21: pooled transport connections belong to the previous network context.
   try { dot.Dispose(); } catch { }
   try { doh.Dispose(); } catch { }
  }

  static string ProviderConfigKey(BetaResolverEntry[] providers) =>
   string.Join("\n", providers.Select(p => (p.Id ?? "") + "|" + (int)p.Kind + "|" + (p.Endpoint ?? "") + "|" + (p.Slot ?? "")));

  int EnterConfig(string key) {
   lock (configLock) {
    if (!string.Equals(activeConfigKey, key, StringComparison.Ordinal)) {
     activeConfigKey = key;
     // H03: changing the allowed provider set is a new resolver configuration generation.
     Interlocked.Increment(ref epoch);
     answerCache.Clear();
     choiceCache.Clear();
     learnedPrefixes.Clear();
    }
    return Volatile.Read(ref epoch);
   }
  }

  public void SetDpiStubs(IEnumerable<IPAddress> stubs) {
   lock (dpiStubs) {
    dpiStubs.Clear();
    if (stubs != null) foreach (var s in stubs) if (s != null) dpiStubs.Add(s);
   }
  }

  static string SafeCustomDnsToken(string token) {
   string raw = (token ?? "").Trim();
   if (raw.Length == 0) return "";
   if (!raw.Contains("://", StringComparison.Ordinal)) return raw.Length > 80 ? raw.Substring(0, 80) : raw;
   if (Uri.TryCreate(raw, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.IdnHost))
    return uri.Scheme.ToLowerInvariant() + "://" + uri.IdnHost.ToLowerInvariant() + (uri.IsDefaultPort ? "" : ":" + uri.Port);
   return "<url>";
  }

  public static BetaResolverEntry[] ParseCustomEntries(string raw, out string[] errors) {
   var list = new List<BetaResolverEntry>();
   var errs = new List<string>();
   var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   var dohKeys = new HashSet<string>(StringComparer.Ordinal);
   var dohHosts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
   if (!string.IsNullOrWhiteSpace(raw)) {
    var tokens = raw.Split(new[] { ' ', '\t', '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries);
    foreach (var t in tokens) {
     if (list.Count >= 8) { errs.Add("MAX_8_CUSTOM_ENTRIES"); break; }
     string token = t.Trim();
     if (!seen.Add(token)) continue;
     if (IPAddress.TryParse(token, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork) {
      if (!BetaDnsWire.IsPublicUsableIpv4(ip)) { errs.Add("NON_PUBLIC_IP:" + token); continue; }
      list.Add(new BetaResolverEntry("custom-udp-" + ip, ip.ToString(), BetaResolverKind.Udp, ip.ToString(), new[] { ip }));
      continue;
     }
     if (Uri.TryCreate(token, UriKind.Absolute, out var uri)) {
      if (uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(uri.IdnHost) &&
          string.IsNullOrEmpty(uri.UserInfo) && !IPAddress.TryParse(uri.IdnHost, out var hostIp)) {
       string host = uri.IdnHost.ToLowerInvariant();
       int port = uri.IsDefaultPort || uri.Port <= 0 ? 443 : uri.Port;
       if (port < 1 || port > 65535) { errs.Add("INVALID_PORT:" + SafeCustomDnsToken(token)); continue; }
       string path = string.IsNullOrEmpty(uri.AbsolutePath) ? "/" : uri.AbsolutePath;
       string query = uri.Query ?? "";
       string endpoint = "https://" + host + (port == 443 ? "" : ":" + port.ToString(CultureInfo.InvariantCulture)) + path + query;
       string key = host + "|" + port.ToString(CultureInfo.InvariantCulture) + "|" + path + "|" + query;
       if (dohKeys.Contains(key)) continue;
       if (dohHosts.ContainsKey(host)) {
        // One legacy host-based ID per DoH host; a distinct second endpoint on the same host would be ambiguous
        // (and an old deny by custom-doh-<host> could silently stop applying to it). Refuse both entries explicitly.
        errs.Add("AMBIGUOUS_DOH_HOST:" + host);
        list.RemoveAll(e => e.Kind == BetaResolverKind.Doh && string.Equals(e.Id, "custom-doh-" + host, StringComparison.OrdinalIgnoreCase));
        continue;
       }
       string id = "custom-doh-" + host;
       if (list.Any(e => e.Kind == BetaResolverKind.Doh && string.Equals(e.Id, id, StringComparison.OrdinalIgnoreCase))) {
        errs.Add("AMBIGUOUS_DOH_HOST:" + host);
        continue;
       }
       dohKeys.Add(key);
       dohHosts[host] = key;
       list.Add(new BetaResolverEntry(id, host, BetaResolverKind.Doh, endpoint, Array.Empty<IPAddress>()));
       continue;
      }
      if (uri.Scheme.Equals("tls", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(uri.IdnHost) &&
          string.IsNullOrEmpty(uri.UserInfo)) {
       int port = uri.IsDefaultPort || uri.Port <= 0 ? 853 : uri.Port;
       if (port < 1 || port > 65535) { errs.Add("INVALID_PORT:" + SafeCustomDnsToken(token)); continue; }
       IPAddress[] fixedIps = Array.Empty<IPAddress>();
       string hostFmt = uri.IdnHost;
       if (IPAddress.TryParse(uri.IdnHost, out var dotIp)) {
        if (dotIp.AddressFamily == AddressFamily.InterNetwork) {
         if (!BetaDnsWire.IsPublicUsableIpv4(dotIp)) { errs.Add("NON_PUBLIC_IP:" + SafeCustomDnsToken(token)); continue; }
         hostFmt = dotIp.ToString();
        } else if (dotIp.AddressFamily == AddressFamily.InterNetworkV6) {
         if (!IsPublicUsableIpv6(dotIp)) { errs.Add("NON_PUBLIC_IP:" + SafeCustomDnsToken(token)); continue; }
         hostFmt = "[" + dotIp + "]";
        }
        fixedIps = new[] { dotIp };
       }
       list.Add(new BetaResolverEntry("custom-dot-" + hostFmt + ":" + port, "tls://" + hostFmt + ":" + port, BetaResolverKind.Dot, hostFmt + ":" + port, fixedIps));
       continue;
      }
     }
     errs.Add("INVALID_CUSTOM_DNS:" + SafeCustomDnsToken(token));
    }
   }
   errors = errs.ToArray();
   return list.ToArray();
  }

  public IPAddress[] FilterDpiStubs(IEnumerable<IPAddress> ips) {
   lock (dpiStubs) {
    return (ips ?? Array.Empty<IPAddress>()).Where(ip => ip != null && !dpiStubs.Contains(ip)).ToArray();
   }
  }

  // Classifies candidate answer against reference resolver answers using /16 (IPv4) or /32 (IPv6) prefix sets.
  public BetaAnswerVerdict Classify(string providerId, IPAddress[] candidate, IPAddress[] reference) {
   var cleanCand = FilterDpiStubs(candidate);
   var cleanRef = FilterDpiStubs(reference);
   if (cleanCand.Length == 0 || cleanRef.Length == 0) return BetaAnswerVerdict.Unknown;
   var refPrefixes = new HashSet<string>(cleanRef.Select(BetaDnsWire.PrefixKey), StringComparer.OrdinalIgnoreCase);
   var candPrefixes = cleanCand.Select(BetaDnsWire.PrefixKey).ToArray();
   if (candPrefixes.Any(p => refPrefixes.Contains(p))) return BetaAnswerVerdict.Passthrough;
   if (!string.IsNullOrEmpty(providerId) && learnedPrefixes.TryGetValue(providerId, out var learned) && learned.Count > 0) {
    if (candPrefixes.Any(p => learned.Contains(p))) return BetaAnswerVerdict.Substituted;
    return BetaAnswerVerdict.Sibling;
   }
   return BetaAnswerVerdict.Substituted;
  }

  public void LearnProxyPrefixes(string providerId, IEnumerable<IPAddress> substitutedIps) {
   if (string.IsNullOrEmpty(providerId) || substitutedIps == null) return;
   var set = learnedPrefixes.GetOrAdd(providerId, _ => new HashSet<string>(StringComparer.OrdinalIgnoreCase));
   lock (set) {
    foreach (var ip in substitutedIps) {
     if (ip != null && BetaDnsWire.IsPublicUsableIpv4(ip)) set.Add(BetaDnsWire.PrefixKey(ip));
    }
   }
  }

  static bool IsPublicUsableIpv6(IPAddress ip) {
   ip = BetaDnsWire.NormalizeIp(ip);
   if (ip == null || ip.AddressFamily != AddressFamily.InterNetworkV6) return false;
   if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.Equals(IPAddress.IPv6Any)) return false;
   var b = ip.GetAddressBytes();
   if ((b[0] & 0xFE) == 0xFC) return false; // ULA fc00::/7
   return true;
  }

  public static BetaResolverEntry[] ApplyDenyAndOrder(IEnumerable<BetaResolverEntry> source, string disabledCsv, string orderCsv) {
   var all = (source ?? Array.Empty<BetaResolverEntry>()).ToList();
   if (all.Count == 0) return Array.Empty<BetaResolverEntry>();
   var disabled = (disabledCsv ?? "").Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
   var order = (orderCsv ?? "").Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
   static bool Matches(BetaResolverEntry p, string token) {
    if (string.IsNullOrWhiteSpace(token)) return false;
    if (string.Equals(p.Id, token, StringComparison.OrdinalIgnoreCase)) return true;
    if (!string.IsNullOrWhiteSpace(p.Slot) && string.Equals(p.Slot, token, StringComparison.OrdinalIgnoreCase)) return true;
    if (!string.IsNullOrWhiteSpace(p.Label) && string.Equals(p.Label, token, StringComparison.OrdinalIgnoreCase)) return true;
    if (p.Aliases != null && p.Aliases.Any(a => string.Equals(a, token, StringComparison.OrdinalIgnoreCase))) return true;
    return false;
   }
   var enabled = all.Where(p => !disabled.Any(d => Matches(p, d))).ToList();
   // G09: deny-all must return empty instead of resurrecting a denied provider.
   if (enabled.Count == 0) return Array.Empty<BetaResolverEntry>();
   return enabled.OrderBy(p => {
    int idx = order.FindIndex(o => Matches(p, o));
    return idx >= 0 ? idx : order.Count + 100;
   }).ToArray();
  }

  public static string[] FindUnknownProviderTokens(IEnumerable<BetaResolverEntry> available, string csv) {
   var all = (available ?? Array.Empty<BetaResolverEntry>()).ToList();
   if (string.IsNullOrWhiteSpace(csv)) return Array.Empty<string>();
   static bool Matches(BetaResolverEntry p, string token) {
    if (string.IsNullOrWhiteSpace(token)) return false;
    if (string.Equals(p.Id, token, StringComparison.OrdinalIgnoreCase)) return true;
    if (!string.IsNullOrWhiteSpace(p.Slot) && string.Equals(p.Slot, token, StringComparison.OrdinalIgnoreCase)) return true;
    if (!string.IsNullOrWhiteSpace(p.Label) && string.Equals(p.Label, token, StringComparison.OrdinalIgnoreCase)) return true;
    if (p.Aliases != null && p.Aliases.Any(a => string.Equals(a, token, StringComparison.OrdinalIgnoreCase))) return true;
    return false;
   }
   return csv.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
    .Where(t => !all.Any(p => Matches(p, t)))
    .Distinct(StringComparer.OrdinalIgnoreCase)
    .ToArray();
  }

  public byte[] TryGetCached(byte[] query, DateTime nowUtc, out BetaAnswerVerdict verdict, out string providerId, string configKey = null, int? generation = null) {
   verdict = BetaAnswerVerdict.Unknown; providerId = null;
   string key = Convert.ToHexString(BetaDnsWire.ZeroTransactionIdKey(query));
   if (!answerCache.TryGetValue(key, out var item)) return null;
   if (generation.HasValue && item.Generation != generation.Value) return null;
   if (configKey != null && !string.Equals(item.ConfigKey, configKey, StringComparison.Ordinal)) return null;
   var age = nowUtc - item.StoredUtc;
   if (age < TimeSpan.Zero) return null; // H26: backward clock jump must not extend cache entry lifetime indefinitely.
   var freshMax = TimeSpan.FromSeconds(Math.Min(AnswerTtl.TotalSeconds, Math.Max(1, item.OriginalTtl)));
   bool validFresh = age <= freshMax;
   bool validStale = item.Verdict == BetaAnswerVerdict.Substituted && age <= StaleWindow;
   if (!validFresh && !validStale) return null;
   var aged = BetaDnsWire.RewriteTtls(item.Wire, (uint)Math.Max(0, age.TotalSeconds), item.Verdict == BetaAnswerVerdict.Substituted ? uint.MaxValue : PassthroughCapTtl);
   BetaDnsWire.StampTransactionId(aged, BetaDnsWire.ReadTransactionId(query));
   verdict = item.Verdict;
   providerId = item.ProviderId;
   return aged;
  }

  public void StoreAnswer(byte[] query, byte[] wire, BetaAnswerVerdict verdict, string providerId, DateTime nowUtc, string configKey = null, int? generation = null) {
   if (query == null || wire == null || wire.Length < 12) return;
   if ((wire[2] & 0x80) == 0) return;
   int rcode = wire[3] & 0x0F;
   if (rcode != 0) return; // G09: never cache negative/error DNS replies.
   if (!BetaDnsWire.IsWellFormedResponse(wire)) return; // F17: never cache a malformed packet.
   if (!BetaDnsWire.TryReadQuestion(query, out string expQ, out ushort expType, out ushort expClass, out _) ||
       !BetaDnsWire.TryReadQuestion(wire, out string ansQ, out ushort ansType, out ushort ansClass, out _) ||
       !string.Equals(expQ, ansQ, StringComparison.OrdinalIgnoreCase) || expType != ansType || expClass != ansClass) return; // H26: question mismatch never enters cache.
   uint ttl = BetaDnsWire.MinTtl(wire);
   if (ttl == 0) return; // G09: respect TTL=0 (do not cache).
   string key = Convert.ToHexString(BetaDnsWire.ZeroTransactionIdKey(query));
   if (answerCache.TryGetValue(key, out var old)) {
    var oldFresh = nowUtc - old.StoredUtc <= AnswerTtl;
    if (oldFresh && old.Verdict == BetaAnswerVerdict.Substituted && verdict != BetaAnswerVerdict.Substituted) return;
   }
   var stored = verdict == BetaAnswerVerdict.Substituted ? (byte[])wire.Clone() : BetaDnsWire.RewriteTtls(wire, 0, PassthroughCapTtl);
   answerCache[key] = new CachedAnswer { Wire = stored, Verdict = verdict, StoredUtc = nowUtc, OriginalTtl = ttl, ProviderId = providerId, ConfigKey = configKey, Generation = generation ?? Volatile.Read(ref epoch) };
   if (verdict == BetaAnswerVerdict.Substituted && BetaDnsWire.TryReadQuestion(query, out string qn, out ushort qt, out _, out _)) {
    choiceCache[qn + "|" + qt] = new CachedChoice { ProviderId = providerId, ExpiresUtc = nowUtc + ChoiceTtl };
   }
   // F20 (G10): hard caps — fresh entries cannot grow any cache without bound.
   if (answerCache.Count > 512) {
    int excess = answerCache.Count - 512;
    foreach (var k in answerCache.OrderBy(kv => kv.Value.StoredUtc).Take(excess + 64).Select(kv => kv.Key).ToArray())
     answerCache.TryRemove(k, out _);
   }
   if (choiceCache.Count > 1024) {
    foreach (var k in choiceCache.Where(kv => nowUtc >= kv.Value.ExpiresUtc).Select(kv => kv.Key).ToArray())
     choiceCache.TryRemove(k, out _);
    if (choiceCache.Count > 1024)
     foreach (var k in choiceCache.OrderBy(kv => kv.Value.ExpiresUtc).Take(choiceCache.Count - 1024).Select(kv => kv.Key).ToArray())
      choiceCache.TryRemove(k, out _);
   }
  }

  public async Task<byte[]> QueryProviderAsync(BetaResolverEntry entry, byte[] query, TimeSpan budget, int ifIndex, CancellationToken ct) {
#if TESTS
   if (QueryProviderOverrideForTest != null)
    return await QueryProviderOverrideForTest(entry, query, budget, ifIndex, ct).ConfigureAwait(false);
#endif
   if (entry.Kind == BetaResolverKind.Udp) {
    var ip = entry.FixedIps.FirstOrDefault() ?? IPAddress.Parse(entry.Endpoint);
    return await BetaNetPin.SendUdpAsync(ip, query, budget, ifIndex, ct).ConfigureAwait(false);
   }
   if (entry.Kind == BetaResolverKind.Doh) {
    var uri = new Uri(entry.Endpoint);
    var ip = entry.FixedIps.FirstOrDefault();
    var wire = await doh.QueryAsync(uri, ip, query, budget, ifIndex, ct).ConfigureAwait(false);
    ushort qTx = BetaDnsWire.ReadTransactionId(query);
    if (!BetaDnsWire.IsValidResponseForQuery(wire, query, qTx, requireExactTxId: false, out _)) {
     throw new InvalidDataException("DOH_RESPONSE_MISMATCH");
    }
    BetaDnsWire.StampTransactionId(wire, qTx);
    return wire;
   }
   string ep = (entry.Endpoint ?? "").Trim();
   string host;
   int port = 853;
   if (ep.StartsWith("[")) {
    int close = ep.IndexOf(']');
    if (close <= 1) throw new ArgumentException("Invalid DoT endpoint: " + ep);
    host = ep.Substring(1, close - 1);
    if (close + 1 < ep.Length && ep[close + 1] == ':' && int.TryParse(ep.Substring(close + 2), out int p) && p >= 1 && p <= 65535) port = p;
   } else {
    int firstColon = ep.IndexOf(':');
    int lastColon = ep.LastIndexOf(':');
    if (lastColon > 0 && firstColon == lastColon && int.TryParse(ep.Substring(lastColon + 1), out int p) && p >= 1 && p <= 65535) {
     host = ep.Substring(0, lastColon);
     port = p;
    } else {
     host = ep;
    }
   }
   var dotIp = entry.FixedIps.FirstOrDefault();
   if (dotIp == null && IPAddress.TryParse(host, out var parsedDotIp)) dotIp = parsedDotIp;
   if (dotIp == null) {
    var resolved = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
    dotIp = resolved.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? resolved.FirstOrDefault();
   }
   if (dotIp == null) throw new SocketException((int)SocketError.HostNotFound);
   var ans = await dot.QueryAsync(host, dotIp, port, query, budget, ifIndex, ct).ConfigureAwait(false);
   ushort dotTx = BetaDnsWire.ReadTransactionId(query);
   if (!BetaDnsWire.IsValidResponseForQuery(ans, query, dotTx, requireExactTxId: false, out _)) {
    throw new InvalidDataException("DOT_RESPONSE_MISMATCH");
   }
   BetaDnsWire.StampTransactionId(ans, dotTx);
   return ans;
  }

  public async Task<(byte[] Wire, BetaAnswerVerdict Verdict, string ProviderId)> ResolveAsync(
   byte[] query, BetaResolverEntry[] providers, BetaResolverEntry[] references, bool rotate, int ifIndex, TimeSpan budget, CancellationToken ct) {
   // F18 (G09): an empty/denied pool must never be answered from the warm cache.
   if (providers == null || providers.Length == 0) throw new InvalidOperationException("NO_BETA_RESOLVERS");
   string configKey = ProviderConfigKey(providers);
   int snapEpoch = EnterConfig(configKey);
   var cached = TryGetCached(query, DateTime.UtcNow, out var cv, out var cp, configKey, snapEpoch);
   if (cached != null) return (cached, cv, cp);
   var ordered = rotate ? providers : new[] { providers[0] };
   ushort txId = BetaDnsWire.ReadTransactionId(query);
   using var raceCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
   Task<IPAddress[]> refTask = null;
   if (rotate && references != null && references.Length > 0 && ordered.Length > 0) {
    var refEntry = references[0];
    refTask = Task.Run(async () => {
     try {
      var rw = await QueryProviderAsync(refEntry, query, TimeSpan.FromMilliseconds(Math.Min(1200, budget.TotalMilliseconds)), ifIndex, raceCts.Token).ConfigureAwait(false);
      if (!BetaDnsWire.IsValidResponseForQuery(rw, query, txId, requireExactTxId: refEntry.Kind == BetaResolverKind.Udp, out int refRcode) || refRcode != 0)
       return Array.Empty<IPAddress>();
      return BetaDnsWire.ParseAddresses(rw, txId);
     } catch { return Array.Empty<IPAddress>(); }
    }, CancellationToken.None);
   }
   var pending = ordered.Select(async p => {
    var w = await QueryProviderAsync(p, query, budget, ifIndex, raceCts.Token).ConfigureAwait(false);
    if (!BetaDnsWire.IsValidResponseForQuery(w, query, txId, requireExactTxId: p.Kind == BetaResolverKind.Udp, out int rcode))
     throw new InvalidDataException("DNS_RESPONSE_INVALID");
    var addrs = rcode == 0 ? BetaDnsWire.ParseAddresses(w, txId) : Array.Empty<IPAddress>();
    return (Provider: p, Wire: w, Addrs: addrs, Rcode: rcode);
   }).ToList();

   var succeeded = new List<(BetaResolverEntry Provider, byte[] Wire, IPAddress[] Addrs, int Rcode)>();
   IPAddress[] refAddrs = Array.Empty<IPAddress>();
   bool refDoneObserved = refTask == null;

   static int AnswerRank(int rcode, int addrCount, BetaAnswerVerdict v) {
    if (rcode == 0 && addrCount > 0) return 100 + (int)v;
    if (rcode == 0) return 50; // NODATA
    if (rcode == 3) return 20; // NXDOMAIN
    return 0; // SERVFAIL / REFUSED / other error
   }

   while (pending.Count > 0) {
    var waitList = new List<Task>(pending.Count + 1);
    waitList.AddRange(pending);
    if (!refDoneObserved) waitList.Add(refTask);
    var done = await Task.WhenAny(waitList).ConfigureAwait(false);
    if (done == refTask) {
     refDoneObserved = true;
     refAddrs = await refTask.ConfigureAwait(false);
     foreach (var s in succeeded) {
      if (s.Rcode != 0 || s.Addrs.Length == 0) continue;
      var v = refAddrs.Length > 0 ? Classify(s.Provider.Id, s.Addrs, refAddrs) : BetaAnswerVerdict.Unknown;
      if (v == BetaAnswerVerdict.Substituted) {
       LearnProxyPrefixes(s.Provider.Id, s.Addrs);
       try { raceCts.Cancel(); } catch { }
       if (snapEpoch == Epoch) StoreAnswer(query, s.Wire, v, s.Provider.Id, DateTime.UtcNow, configKey, snapEpoch);
       return (s.Wire, v, s.Provider.Id);
      }
     }
     continue;
    }
    var candTask = (Task<(BetaResolverEntry Provider, byte[] Wire, IPAddress[] Addrs, int Rcode)>)done;
    pending.Remove(candTask);
    try {
     var r = await candTask.ConfigureAwait(false);
     succeeded.Add(r);
     if (!refDoneObserved && refTask.IsCompleted) {
      refDoneObserved = true;
      refAddrs = await refTask.ConfigureAwait(false);
     }
     if (refDoneObserved && r.Rcode == 0 && r.Addrs.Length > 0) {
      if (refAddrs.Length == 0) {
       // H25: without reference resolvers, Unknown with a valid non-empty answer is already the max achievable rank.
       try { raceCts.Cancel(); } catch { }
       if (snapEpoch == Epoch) StoreAnswer(query, r.Wire, BetaAnswerVerdict.Unknown, r.Provider.Id, DateTime.UtcNow, configKey, snapEpoch);
       return (r.Wire, BetaAnswerVerdict.Unknown, r.Provider.Id);
      }
      var v = Classify(r.Provider.Id, r.Addrs, refAddrs);
      if (v == BetaAnswerVerdict.Substituted) {
       LearnProxyPrefixes(r.Provider.Id, r.Addrs);
       try { raceCts.Cancel(); } catch { }
       if (snapEpoch == Epoch) StoreAnswer(query, r.Wire, v, r.Provider.Id, DateTime.UtcNow, configKey, snapEpoch);
       return (r.Wire, v, r.Provider.Id);
      }
     }
    } catch { }
   }

   if (succeeded.Count == 0) {
    try { raceCts.Cancel(); } catch { }
    throw new IOException("ALL_BETA_RESOLVERS_FAILED");
   }
   if (!refDoneObserved) refAddrs = await refTask.ConfigureAwait(false);
   try { raceCts.Cancel(); } catch { }

   (BetaResolverEntry Provider, byte[] Wire, IPAddress[] Addrs, int Rcode, BetaAnswerVerdict Verdict, int Rank)? best = null;
   foreach (var r in succeeded) {
    var v = (r.Rcode == 0 && r.Addrs.Length > 0 && refAddrs.Length > 0)
     ? Classify(r.Provider.Id, r.Addrs, refAddrs)
     : BetaAnswerVerdict.Unknown;
    int rank = AnswerRank(r.Rcode, r.Addrs.Length, v);
    if (best == null || rank > best.Value.Rank) best = (r.Provider, r.Wire, r.Addrs, r.Rcode, v, rank);
   }
   var chosen = best.Value;
   if (chosen.Verdict == BetaAnswerVerdict.Substituted) LearnProxyPrefixes(chosen.Provider.Id, chosen.Addrs);
   if (snapEpoch == Epoch && chosen.Rcode == 0) StoreAnswer(query, chosen.Wire, chosen.Verdict, chosen.Provider.Id, DateTime.UtcNow, configKey, snapEpoch);
   return (chosen.Wire, chosen.Verdict, chosen.Provider.Id);
  }

  public static BetaResolverEntry[] BuildPoolFromCatalog(AppSettings settings) =>
   BuildPoolFromCatalog(settings, out _);

  public static BetaResolverEntry[] BuildPoolFromCatalog(AppSettings settings, out string[] customErrors) {
   customErrors = Array.Empty<string>();
   var list = new List<BetaResolverEntry>();
   // H27: the local DNS pool has an explicit primary non-experimental boundary and never inherits
   // the bridge reserve/experimental pool (notably P31), retired/pending entries, or hidden references.
   var localSlots = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "P9", "P6", "P16" };
   foreach (var p in ProfileCatalog.BuiltIn.Profiles.Where(x => !x.Reserve && !x.Experimental && localSlots.Contains(x.Slot ?? ""))) {
    var ips = (p.Servers ?? Array.Empty<string>()).Select(s => IPAddress.TryParse(s, out var ip) ? ip : null).Where(ip => ip != null).ToArray();
    list.Add(new BetaResolverEntry(p.Id, p.Label, BetaResolverKind.Doh, p.Template, ips, false, p.Slot, p.Aliases));
   }
   if (!string.IsNullOrWhiteSpace(settings?.BetaCustomDnsPool)) {
    list.AddRange(ParseCustomEntries(settings.BetaCustomDnsPool, out customErrors));
   }
   return ApplyDenyAndOrder(list, settings?.BetaDisabledDnsProviders, settings?.BetaDnsProviderOrder);
  }

  // Validates a dynamic DoH endpoint JSON feed (v=1, non-decreasing serial, <=16 public usable IPs, >=1 IPv4).
  public static bool TryParseVerifiedDohFeedJson(string json, int currentMinSerial, out int serial, out IPAddress[] ips, out string error) {
   serial = 0; ips = Array.Empty<IPAddress>(); error = null;
   if (string.IsNullOrWhiteSpace(json) || json.Length > 64 * 1024) { error = "FEED_SIZE_INVALID"; return false; }
   try {
    using var doc = System.Text.Json.JsonDocument.Parse(json);
    var root = doc.RootElement;
    if (root.ValueKind != System.Text.Json.JsonValueKind.Object) { error = "FEED_NOT_OBJECT"; return false; }
    if (!root.TryGetProperty("v", out var vEl) || !vEl.TryGetInt32(out int ver) || ver != 1) { error = "FEED_VERSION_UNSUPPORTED"; return false; }
    if (!root.TryGetProperty("serial", out var sEl) || !sEl.TryGetInt32(out serial) || serial < currentMinSerial) { error = "FEED_SERIAL_REPLAY"; return false; }
    if (!root.TryGetProperty("ips", out var ipEl) || ipEl.ValueKind != System.Text.Json.JsonValueKind.Array) { error = "FEED_IPS_MISSING"; return false; }
    var list = new List<IPAddress>();
    foreach (var item in ipEl.EnumerateArray()) {
     if (item.ValueKind != System.Text.Json.JsonValueKind.String) continue;
     if (!IPAddress.TryParse(item.GetString(), out var ip)) continue;
     ip = BetaDnsWire.NormalizeIp(ip);
     if (ip.AddressFamily == AddressFamily.InterNetwork && !BetaDnsWire.IsPublicUsableIpv4(ip)) continue;
     if (ip.AddressFamily == AddressFamily.InterNetworkV6 && !IsPublicUsableIpv6(ip)) continue;
     if (!list.Contains(ip)) list.Add(ip);
     if (list.Count >= 16) break;
    }
    if (!list.Any(i => i.AddressFamily == AddressFamily.InterNetwork)) { error = "FEED_NO_PUBLIC_IPV4"; return false; }
    ips = list.ToArray();
    return true;
   } catch { error = "FEED_BAD_JSON"; return false; }
  }

  public void Dispose() { doh.Dispose(); dot.Dispose(); }
 }
}
