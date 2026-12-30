using System;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace AGDNS {
 public static partial class OfflineTests {
  internal static int RunCatalogEvidenceTests(){try{RunCatalogEvidenceCore();Console.WriteLine("CATALOG_EVIDENCE_PASS "+passed);return 0;}catch(Exception e){Console.Error.WriteLine(e);return 1;}}
  static void RunCatalogEvidenceCore() {
   using var stream=typeof(ProfileCatalog).Assembly.GetManifestResourceStream("profiles.json");using var reader=new StreamReader(stream);
   string raw=reader.ReadToEnd();var root=JsonNode.Parse(raw);var cat=ProfileCatalog.Parse(raw);
   string[] expected={
    "free.pereval.top","dns.bezmezhau.com","sync.bezmezhau.com","dns.magicdns.ru","luma.dagami.ru",
    "dns.zapret.moe","dns.malw.link","pereval.portbuddy.tech","dns.dagami.ru",
    "api.magicinfo.art-rpc","dns.magicdns.ru-8443","ru.magicdns.ru"
   };
   Check(cat.Schema==1&&cat.Profiles.Select(p=>p.Id).SequenceEqual(expected)&&cat.Default=="free.pereval.top"&&cat.Profiles.Count(p=>!p.Reserve)==5&&cat.Profiles.Count(p=>p.Reserve)==7&&cat.Pending.Length==14&&cat.Retired.Length==17,"catalog evidence: 5 fast primary (3 Tier A + 2 Tier B) + 7 distinct reserve profiles, 14 pending and 17 retired/quarantined entries");
   Check(cat.Profiles.All(p=>p.Evidence?.Level=="LIMITED_EVIDENCE"&&p.Evidence.Observations.Length==0),"catalog evidence: no invented live measurements or VERIFIED profiles");
   var h60P31=cat.Find("P31");var h60P11=cat.Find("dns.magicdns.ru");
   Check(h60P31!=null&&h60P31.Reserve&&h60P31.Experimental&&h60P31.NoteFor(false).Contains("экспериментальный резерв",StringComparison.Ordinal)&&
         h60P31.NoteFor(true).Contains("experimental reserve",StringComparison.Ordinal)&&h60P11.NoteFor(false).Contains("экспериментальный резерв",StringComparison.Ordinal)&&
         h60P11.NoteFor(true).Contains("experimental reserve",StringComparison.Ordinal),
    "H60: catalog labels P31 and its P11 cross-reference as the experimental reserve in RU/EN");
   Check(cat.Profiles.All(p=>p.NoteFor(false).Contains("28.12.2026",StringComparison.Ordinal)&&p.NoteFor(true).Contains("2026-12-28",StringComparison.Ordinal)&&
         !p.NoteFor(false).Contains("VERIFIED",StringComparison.Ordinal)&&!p.NoteFor(true).Contains("VERIFIED",StringComparison.Ordinal)&&
         !p.NoteFor(false).Contains("всех сетей",StringComparison.OrdinalIgnoreCase)&&!p.NoteFor(true).Contains("all networks",StringComparison.OrdinalIgnoreCase)),
    "H60: catalog RU/EN notes retain the observation date and promise neither VERIFIED nor all-network availability");
   foreach(var profile in cat.Profiles) {
    Check(profile.Evidence.Sources.All(s=>s.Method=="DOC_ONLY"&&(s.RetrievedOn=="2026-11-03"||s.RetrievedOn=="2026-11-26"||s.RetrievedOn=="2026-12-01"||s.RetrievedOn=="2026-12-08"||s.RetrievedOn=="2026-12-19"||s.RetrievedOn=="2026-12-28")),"catalog evidence: primary documentary method/date recorded "+profile.Id);
    Check(cat.Find(profile.Id.ToUpperInvariant())==profile&&cat.Find(profile.Slot.ToLowerInvariant())==profile,"catalog evidence: identity/slot lookup remains case-insensitive "+profile.Id);
   }
   Check(cat.Find("ZAPRET").Id=="dns.zapret.moe"&&cat.Find("PEREVAL-LEGACY").Id=="pereval.portbuddy.tech"&&cat.Find("MAGICINFO-RPC").Id=="api.magicinfo.art-rpc"&&cat.Find("MAGICDNS-RU").Id=="ru.magicdns.ru"&&cat.Find("MALW-CF")==null&&cat.FindRetired("MALW-CF").Slot=="P30"&&cat.Find("doh.dagami.ru:2053")==null&&cat.FindRetired("doh.dagami.ru-2053").Slot=="P15"&&cat.Find("doh.dagami.ru")==null&&cat.FindRetired("doh.dagami.ru").Slot=="P20"&&cat.FindRetired("ad.dagami.ru").Slot=="P18"&&cat.FindRetired("api.magicinfo.art").Slot=="P26"&&cat.FindRetired("api.magicinfo.art-8443").Slot=="P28"&&cat.FindRetired("COMSS").Id=="dns.comss.one"&&cat.FindRetired("p2").Id=="xbox-dns.ru"&&cat.Find("P5")==null&&cat.FindRetired("P5")==null&&cat.Find("P14")==null&&cat.FindRetired("P14")==null&&cat.FindRetired("WLRUS").Id=="dns.wlrus.cfd"&&cat.FindRetired("WEBSHIFT").Id=="d.webshiftvpn.ru"&&cat.FindRetired("GEOHIDE-EU").Id=="eu.geohide.ru","catalog evidence: live aliases and retired/quarantined identity reservations remain case-insensitive; excluded P5/P14 purged");
   var zapret=cat.Find("dns.zapret.moe");
   Check(zapret.Servers.Length==2&&zapret.Experimental&&zapret.Evidence.PinPublication=="UNPUBLISHED"&&zapret.Evidence.Conflict.Contains(zapret.Servers[0])&&zapret.Evidence.Conflict.Contains("83.217.211.149"),"catalog evidence: updated pin conflict disclosure preserves current pins/experimental identity");
   Check(zapret.Servers.SequenceEqual(new[]{"188.114.96.1","188.114.97.1"})&&cat.Find("dns.bezmezhau.com").Servers.SequenceEqual(new[]{"143.20.64.55","31.58.216.201"})&&cat.Find("sync.bezmezhau.com").Servers.SequenceEqual(new[]{"185.236.10.189","178.18.158.197"})&&cat.Find("dns.dagami.ru").Servers.SequenceEqual(new[]{"91.218.247.249"})&&cat.Find("pereval.portbuddy.tech").Servers.SequenceEqual(new[]{"153.80.200.170"})&&cat.Find("ru.magicdns.ru").Servers.SequenceEqual(new[]{"170.168.16.84"}),"catalog evidence: updated 2026-12-28 live-checked addresses match catalog data");
   Check(ProviderCatalogEvidence.Summary(zapret,true).Contains("not established by the catalog")&&ProviderCatalogEvidence.Summary(zapret,false).Contains("Каталог не подтверждает"),"catalog evidence: documentary summary disclosure is honest in RU/EN");
   Check(!ProviderCatalogEvidence.Summary(zapret,true).Any(c=>c>='А'&&c<='я'),"catalog evidence: English summary has no Russian-only status text");
   Check(ProviderCatalogEvidence.Summary(null,true).Contains("unknown"),"catalog evidence: absent/custom/retired qualification defaults to unknown");
   Check(cat.Find("free.pereval.top").Evidence.Sources.Any(s=>s.SourceDateKind=="UPDATED")&&zapret.Evidence.Sources.Any(s=>s.SourceDateKind=="PAGE_LABEL"),"catalog evidence: page update/header dates are not invented publication dates");
   Check(cat.Find("dns.malw.link").Evidence.PinPublication=="PARTIAL"&&cat.Find("dns.malw.link").Evidence.Sources.SelectMany(s=>s.Pins).SequenceEqual(cat.Find("dns.malw.link").Servers.Take(1))&&cat.Find("dns.bezmezhau.com").Evidence.PinPublication=="UNPUBLISHED"&&cat.Find("dns.bezmezhau.com").Evidence.Sources.All(s=>s.Pins.Length==0),"catalog evidence: plain DNS publication is not inferred as explicit DoH pin association");
   JsonNode UpperKeys(JsonNode node) {
    if(node is JsonObject obj){var result=new JsonObject();foreach(var pair in obj)result[pair.Key.ToUpperInvariant()]=UpperKeys(pair.Value);return result;}
    if(node is JsonArray array)return new JsonArray(array.Select(UpperKeys).ToArray());return node?.DeepClone();
   }
   var mixed=ProfileCatalog.Parse(UpperKeys(root).ToJsonString());
   Check(mixed.Find("P1").Evidence.Level=="LIMITED_EVIDENCE"&&mixed.Find("PEREVAL-LEGACY").Id=="pereval.portbuddy.tech"&&mixed.FindRetired("p2").Id=="xbox-dns.ru"&&mixed.FindRetired("GEOHIDE-EU").Id=="eu.geohide.ru","catalog evidence: all schema/evidence JSON keys remain case-insensitive");
   var legacy=root.DeepClone();foreach(var profile in legacy["profiles"].AsArray())profile.AsObject().Remove("evidence");
   var old=ProfileCatalog.Parse(legacy.ToJsonString());
   Check(old.Profiles.All(p=>p.Evidence==null)&&ProviderCatalogEvidence.Summary(old.DefaultProfile,true).Contains("unknown"),"catalog evidence: metadata-absent schema1 remains accepted as unknown");
   // Preserve all pre-existing route/scenario inputs when optional metadata changes.
   var settings=new AppSettings{NoSave=true};var a=LegacyScenarioAdapter.Migrate(old,settings);var b=LegacyScenarioAdapter.Migrate(cat,settings);
   Check(PolicyJson.Write(a.Pack)==PolicyJson.Write(b.Pack)&&PolicyJson.Write(a.Providers)==PolicyJson.Write(b.Providers),"catalog evidence: metadata never changes operator trust, pins, scope, capabilities or signed scenario seed");
   JsonNode First(JsonNode n)=>n["profiles"].AsArray().First(x=>(string)x["id"]=="dns.malw.link");
   void Refuse(Action<JsonNode> mutate,string label) {
    var n=root.DeepClone();mutate(n);bool refused=false;try{ProfileCatalog.Parse(n.ToJsonString());}catch(Exception e)when(e is FormatException||e is JsonException||e is ArgumentException){refused=true;}
    Check(refused,"catalog evidence: rejects "+label);
   }
   Refuse(n=>First(n)["evidence"]["schema"]=2,"unsupported evidence schema");
   Refuse(n=>First(n)["evidence"]["level"]="AUTOMATIC_TRUST","unsupported qualification label");
   Refuse(n=>First(n)["evidence"]["level"]="VERIFIED","documentary publications cannot become two-network qualification");
   Refuse(n=>First(n)["evidence"]["futureAuthority"]=true,"unknown evidence field");
   Refuse(n=>First(n)["evidence"]["Level"]="VERIFIED","case-insensitive duplicate qualification field");
   Refuse(n=>First(n)["Evidence"]=null,"duplicate evidence wrapper cannot erase qualification");
   foreach(string wrapper in new[]{"evidence","Evidence"}) {
    string duplicate=raw.Replace("\"evidence\": {","\""+wrapper+"\":null,\"evidence\": {");bool refused=false;
    try{ProfileCatalog.Parse(duplicate);}catch(FormatException){refused=true;}
    Check(refused,"catalog evidence: rejects exact/case duplicate wrapper before valid qualification "+wrapper);
   }
   Refuse(n=>First(n)["evidence"]["sources"][0]["url"]="http://example.test/","plain HTTP source URL");
   Refuse(n=>First(n)["evidence"]["sources"][0]["url"]="https://user@example.test/","source userinfo");
   Refuse(n=>First(n)["evidence"]["reviewedOn"]="2026-99-99","invalid review date");
   Refuse(n=>First(n)["evidence"]["sources"][0]["retrievedOn"]="2026-12-29","retrieval after review");
   Refuse(n=>First(n)["evidence"]["sources"][0]["sourceDate"]="2026-12-29","future source date/type mismatch");
   Refuse(n=>First(n)["evidence"]["sources"][0]["endpoint"]="https://other.example/dns-query","source endpoint mismatch");
   Refuse(n=>First(n)["evidence"]["sources"][0]["pins"]=new JsonArray("8.8.8.8"),"published pins outside the bundled set");
   Refuse(n=>First(n)["evidence"]["sources"][0]["pins"]=new JsonArray(),"empty PARTIAL pin-publication coverage");
   Refuse(n=>First(n)["evidence"]["pinPublication"]="FULL","FULL label without full explicit DoH publication");
   Refuse(n=>First(n)["evidence"]["endpointPublication"]="UNKNOWN","unproved endpoint publication label");
   Refuse(n=>{var p=n["profiles"].AsArray().First(x=>(string)x["id"]=="dns.zapret.moe")["evidence"];p["pinPublication"]="OPERATOR_REPORTED_RETIRED_PIN";p["conflict"]=null;},"missing published conflict explanation");
   var first=cat.Find("dns.malw.link");
   JsonObject Observation(string date,string network,string hash)=>new JsonObject {
    ["observedOn"]=date,["networkId"]=network,["method"]="--bootstrap",["outcome"]="PASSED",["endpoint"]=first.Template,
    ["pins"]=new JsonArray(first.Servers.Select(s=>(JsonNode)JsonValue.Create(s)).ToArray()),
    ["targets"]=new JsonArray(cat.Targets.Select(s=>(JsonNode)JsonValue.Create(s)).ToArray()),
    ["rawEvidenceReference"]="SYNTHETIC_FIXTURE_ONLY/not-a-real-receipt",["rawEvidenceHash"]=hash
   };
   var qualified=root.DeepClone();First(qualified)["evidence"]["level"]="VERIFIED";
   First(qualified)["evidence"]["observations"]=new JsonArray(Observation("2026-11-01",new string('A',64),new string('C',64)),Observation("2026-11-02",new string('B',64),new string('D',64)));
   Check(ProfileCatalog.Parse(qualified.ToJsonString()).Find("dns.malw.link").Evidence.Level=="VERIFIED","catalog evidence: synthetic distinct bound two-date/two-network receipts satisfy structural admission only");
   var failed=root.DeepClone();var failure=Observation("2026-11-02",null,new string('E',64));failure["outcome"]="UNREACHABLE";First(failed)["evidence"]["observations"]=new JsonArray(failure);
   var datedFailure=ProfileCatalog.Parse(failed.ToJsonString());
   Check(datedFailure.Find("dns.malw.link").Evidence.Level=="LIMITED_EVIDENCE"&&datedFailure.Find("dns.malw.link").Evidence.Observations.Single().Outcome=="UNREACHABLE"&&datedFailure.FindRetired(first.Id)==null,"catalog evidence: dated measured failure is independent of source qualification and provider retirement");
   void RefuseQualified(Action<JsonNode> mutate,string label) {
    var n=qualified.DeepClone();mutate(n);bool refused=false;try{ProfileCatalog.Parse(n.ToJsonString());}catch(Exception e)when(e is FormatException||e is JsonException||e is ArgumentException){refused=true;}
    Check(refused,"catalog evidence: VERIFIED rejects "+label);
   }
   RefuseQualified(n=>First(n)["evidence"]["observations"][1]["observedOn"]="2026-11-01","duplicate date");
   RefuseQualified(n=>First(n)["evidence"]["observations"][1]["networkId"]=new string('A',64),"same independent network identity");
   RefuseQualified(n=>First(n)["evidence"]["observations"][1]["networkId"]=null,"unidentified test network");
   RefuseQualified(n=>First(n)["evidence"]["observations"][1]["networkId"]="resolver:8.8.8.8","public resolver label as independent network");
   RefuseQualified(n=>First(n)["evidence"]["observations"][1]["method"]="DOC_ONLY","publication as measurement");
   RefuseQualified(n=>First(n)["evidence"]["observations"][1]["outcome"]="UNREACHABLE","failed observation");
   RefuseQualified(n=>First(n)["evidence"]["observations"][1]["rawEvidenceHash"]=new string('C',64),"duplicated raw receipt");
   RefuseQualified(n=>First(n)["evidence"]["observations"][1]["rawEvidenceReference"]="","missing raw evidence reference");
   RefuseQualified(n=>First(n)["evidence"]["observations"][1]["pins"]=new JsonArray(first.Servers[0]),"partial pin coverage");
   RefuseQualified(n=>First(n)["evidence"]["observations"][1]["targets"]=new JsonArray(cat.Targets[0]),"partial core-scope coverage");
   using(var form=new MainForm(true)) {
    form.LogProfileNotesForTest();Check(form.LogTextForTest.Contains("Сведения каталога")||form.LogTextForTest.Contains("Catalog evidence"),"catalog evidence: existing profile notes expose documentary evidence without a new UI surface");
   }
   // Phase 2 network & profile integrity regressions (Pass 01 + Security Audit Rev3 + 1.2.5.1 cleanup)
   Check(cat.Find("P5")==null&&cat.Find("P14")==null&&cat.FindRetired("P5")==null&&cat.FindRetired("P14")==null&&cat.FindRetired("d.webshiftvpn.ru")!=null,"catalog evidence: excluded P5/P14 purged and WebShift (P17) blocked per Security Audit Rev3");
   Check(LegacyScenarioAdapter.LegacyScenarioId(new AppSettings{NoSave=true,Core=false,Ide=true,Cli=false,Gemini=true,Google=false})=="legacy.gemini"&&
         LegacyScenarioAdapter.LegacyScenarioId(new AppSettings{NoSave=true,Core=false,Ide=false,Cli=true,Gemini=false,Google=true})=="legacy.core-browser"&&
         LegacyScenarioAdapter.LegacyScenarioId(new AppSettings{NoSave=true,Core=false,Ide=false,Cli=false,Gemini=true,Google=false})=="legacy.gemini-only",
         "policy: LegacyScenarioId honors EffectiveCore (Ide|Cli) when Core is unchecked");
   Check(EvidenceContext.ParseSystemProxy(1,"127.0.0.1:3067")=="127.0.0.1:3067"&&EvidenceContext.ParseSystemProxy(0,"127.0.0.1:3067")==null&&EvidenceContext.ParseSystemProxy(1,"  ")==null,"evidence: WinINET SystemProxy parser requires ProxyEnable==1 and non-empty ProxyServer");
   {
    var chrome=new BrowserInfo{Id="chrome",Name="Google Chrome",Exe=@"C:\Program Files\Google\Chrome\Application\chrome.exe",Family=BrowserFamily.Chromium,SettingsUrl="chrome://settings/security"};
    var polOff=new MemoryBrowserEnv().SetReg(true,@"SOFTWARE\Policies\Google\Chrome","DnsOverHttpsMode","secure").SetReg(true,@"SOFTWARE\Policies\Google\Chrome","DnsOverHttpsTemplates","https://dns.example/dns-query").SetReg(true,@"SOFTWARE\Policies\Google\Chrome","BuiltInDnsClientEnabled",0);
    var vPol=BrowserCatalog.Evaluate(chrome,polOff);
    Check(vPol.Status==BypassStatus.Bypasses&&vPol.Code=="POLICY_ON"&&vPol.ByPolicy&&vPol.BuiltInDnsClientEnabled==false,"browser: BuiltInDnsClientEnabled=0 policy does NOT override DnsOverHttpsMode=secure (still bypasses OS DNS)");
    var lsOff=new MemoryBrowserEnv().SetText(new MemoryBrowserEnv().LocalAppData+@"\Google\Chrome\User Data\Local State","{\"async_dns\":{\"enabled\":false},\"dns_over_https\":{\"mode\":\"secure\",\"templates\":\"https://dns.example/dns-query\"}}");
    var vLs=BrowserCatalog.Evaluate(chrome,lsOff);
    Check(vLs.Status==BypassStatus.Bypasses&&vLs.Code=="USER_ON"&&vLs.BuiltInDnsClientEnabled==false,"browser: Local State async_dns.enabled=false still reports Bypasses when dns_over_https.mode=secure");
   }
   Check(Program.ClassifyHttpsFailure(new System.Net.Http.HttpRequestException("tls",new System.Security.Authentication.AuthenticationException("mismatch")))=="HTTPS_TLS_FAILURE"&&
         Program.ClassifyHttpsFailure(new System.Net.Http.HttpRequestException("tcp",new System.Net.Sockets.SocketException(10061)))=="HTTPS_TCP_FAILURE"&&
         Program.ClassifyHttpsFailure(new TimeoutException("timed out"))=="HTTPS_TIMEOUT",
         "program tls: separates HTTPS_TLS_FAILURE, HTTPS_TCP_FAILURE, and HTTPS_TIMEOUT");
   {
    var bogusTransport=new NetFixStubTransport(t=>t==1?new[]{"127.0.0.1"}:Array.Empty<string>());
    var bogusCand=Program.CheckCandidate("8.8.8.8","https://fixture.invalid/dns-query",transport:bogusTransport,tlsProbe:(_,__,___)=>System.Threading.Tasks.Task.FromResult("TLS_OK_HTTP_200")).GetAwaiter().GetResult();
    Check(!bogusCand.DohValidated&&bogusCand.DohTls==AnswerSanity.Code&&bogusCand.TargetTls.Values.All(v=>v==AnswerSanity.Code),"check candidate: non-public DNS_OK answer emits BOGUS_ANSWER instead of Not tested: DNS_OK");
    var v6Transport=new NetFixStubTransport(t=>new[]{t==1?"8.8.8.8":"2001:4860:4860::8888"});
    System.Threading.Tasks.Task<string> V6FailProbe(string[] ips,string host,System.Threading.CancellationToken ct)=>System.Threading.Tasks.Task.FromResult(ips[0].Contains(':')?"HTTPS_TCP_FAILURE":"TLS_OK_HTTP_200");
    var v6Live=Program.CheckCandidate("8.8.8.8","https://fixture.invalid/dns-query",transport:v6Transport,tlsProbe:V6FailProbe,ipv6Active:()=>true).GetAwaiter().GetResult();
    var v6Off=Program.CheckCandidate("8.8.8.8","https://fixture.invalid/dns-query",transport:v6Transport,tlsProbe:V6FailProbe,ipv6Active:()=>false).GetAwaiter().GetResult();
    Check(v6Live.Ipv6Status.Contains("IPV6_TARGET_TLS_FAILURE",StringComparison.Ordinal)&&v6Live.TargetTlsFailed&&!v6Off.Ipv6Status.Contains("IPV6_TARGET_TLS_FAILURE",StringComparison.Ordinal),"check candidate: IPv6 TLS failure surfaces IPV6_TARGET_TLS_FAILURE and sets TargetTlsFailed only when host IPv6 is active");
    var aaaaErrTransport=new AaaaErrorStubTransport("DNS_SERVFAIL");
    var aaaaErrCand=Program.CheckCandidate("8.8.8.8","https://fixture.invalid/dns-query",transport:aaaaErrTransport,tlsProbe:(_,__,___)=>System.Threading.Tasks.Task.FromResult("TLS_OK_HTTP_200"),ipv6Active:()=>true).GetAwaiter().GetResult();
    Check(aaaaErrCand.DohValidated&&aaaaErrCand.TargetA.Length>0,"1.2.4.2 T-W6: AAAA SERVFAIL on active-IPv6 host does not kill validated IPv4 DoH candidate");
   }
   for(int sample=0;sample<30;sample++) {
    var watch=System.Diagnostics.Stopwatch.StartNew();var parsed=ProfileCatalog.Parse(raw);double response=watch.Elapsed.TotalMilliseconds;
    var summaries=parsed.Profiles.Select(p=>ProviderCatalogEvidence.Summary(p,true)).ToArray();double completion=watch.Elapsed.TotalMilliseconds;
    Check(summaries.Length==expected.Length&&completion>=response,"catalog evidence timing: typed parse then all summary projection "+sample);
    Console.WriteLine(JsonSerializer.Serialize(new{Kind="SyntheticCatalogEvidenceTiming",Sample=sample,ResponseMs=response,CompletionMs=completion,PhysicalUi=false,NetworkMeasured=false}));
   }
  }
  sealed class NetFixStubTransport:IBenchTransport {
   readonly Func<int,string[]> addrs;
   public NetFixStubTransport(Func<int,string[]> addrs){this.addrs=addrs;}
   public System.Threading.Tasks.Task<TlsInfo> HandshakeAsync(ProfileSpec p,string server,int timeoutMs,System.Threading.CancellationToken ct)=>System.Threading.Tasks.Task.FromResult(new TlsInfo{Ok=true});
   public System.Threading.Tasks.Task<TlsInfo> AnswerTlsAsync(ProfileSpec p,string ip,string host,int timeoutMs,System.Threading.CancellationToken ct)=>System.Threading.Tasks.Task.FromResult(new TlsInfo{Ok=true});
   public System.Threading.Tasks.Task<Reply> QueryAsync(ProfileSpec p,string server,string host,int type,int timeoutMs,System.Threading.CancellationToken ct){
    var a=addrs(type);return System.Threading.Tasks.Task.FromResult(new Reply{Code=a.Length>0?"DNS_OK":"DNS_NODATA",Transport="DoH",Addresses=a,Cnames=Array.Empty<string>(),Host=host,Type=type,Server=server,Milliseconds=1});
   }
  }
  sealed class AaaaErrorStubTransport:IBenchTransport {
   readonly string aaaaCode;
   public AaaaErrorStubTransport(string aaaaCode){this.aaaaCode=aaaaCode;}
   public System.Threading.Tasks.Task<TlsInfo> HandshakeAsync(ProfileSpec p,string server,int timeoutMs,System.Threading.CancellationToken ct)=>System.Threading.Tasks.Task.FromResult(new TlsInfo{Ok=true});
   public System.Threading.Tasks.Task<TlsInfo> AnswerTlsAsync(ProfileSpec p,string ip,string host,int timeoutMs,System.Threading.CancellationToken ct)=>System.Threading.Tasks.Task.FromResult(new TlsInfo{Ok=true});
   public System.Threading.Tasks.Task<Reply> QueryAsync(ProfileSpec p,string server,string host,int type,int timeoutMs,System.Threading.CancellationToken ct){
    if(type==28)return System.Threading.Tasks.Task.FromResult(new Reply{Code=aaaaCode,Transport="DoH",Addresses=Array.Empty<string>(),Cnames=Array.Empty<string>(),Host=host,Type=28,Server=server,Milliseconds=1});
    return System.Threading.Tasks.Task.FromResult(new Reply{Code="DNS_OK",Transport="DoH",Addresses=new[]{"193.233.112.11"},Cnames=Array.Empty<string>(),Host=host,Type=1,Server=server,Milliseconds=1});
   }
  }
 }
}
