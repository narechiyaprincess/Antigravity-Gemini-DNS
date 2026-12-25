using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 // v1.3 Autonomy: the Top-3 pool, the bogus-answer classes and the failover guard. Clock passed in; the health probe is the test fake of RunHealthTests.
 public static partial class OfflineTests {

  static BenchRun RunOf(params ProfileResult[] results)=>new BenchRun{Id="t",Results=results,StartedUtc=DateTime.UtcNow.ToString("o")};

  sealed class RotatingFailoverTransport:IBenchTransport {
   public readonly List<string> Order=new();
   public readonly List<long> StageStarts=new();
   public readonly System.Diagnostics.Stopwatch Clock=System.Diagnostics.Stopwatch.StartNew();
   public Task<TlsInfo> HandshakeAsync(ProfileSpec p,string server,int timeout,CancellationToken ct)=>Task.FromResult(new TlsInfo{Ok=true});
   public Task<Reply> QueryAsync(ProfileSpec p,string server,string host,int type,int timeout,CancellationToken ct){
    if(host==Program.Hosts[0])lock(Order){Order.Add(p.Id);StageStarts.Add(Clock.ElapsedMilliseconds);}
    return Task.FromResult(new Reply{Host=host,Type=type,Transport="DoH",Server=server,Code="DNS_OK",Addresses=new[]{"193.233.112.11","193.233.112.12"},Milliseconds=15});
   }
   public Task<TlsInfo> AnswerTlsAsync(ProfileSpec p,string ip,string host,int timeout,CancellationToken ct){
    if(p.Id=="partial-tls"&&ip.EndsWith(".12",StringComparison.Ordinal))return Task.FromResult(new TlsInfo{Error="HTTPS_TIMEOUT"});
    var info=new TlsInfo{Ok=true};
    info.ApplyHttpProbe(ip.EndsWith(".11",StringComparison.Ordinal)?"TLS_OK_HTTP_200":p.Id switch {
     "pooled"=>"TLS_OK_HTTP_302_ANTIBOT","primary"=>"TLS_OK_HTTP_429_RATELIMIT","incomplete"=>"HTTPS_TIMEOUT",_=>"TLS_OK_HTTP_200"
    });
    return Task.FromResult(info);
   }
  }
  static void RunRouting125Tests() {
   ProfileSpec Spec(string id,bool reserve=false)=>new ProfileSpec{Id=id,Reserve=reserve,Template="https://"+id+".test/dns-query",Servers=new[]{"1.1.1.1"}};
   Check(MainForm.MeasurementCurrent("A","A",1,1)&&!MainForm.MeasurementCurrent("A","B",1,1)
    &&!MainForm.MeasurementCurrent("A","A",1,3)&&!MainForm.MeasurementCurrent(null,null,1,1),"Astra late benchmark: reject route change, A-B-A and missing context");
   bool Hosts(bool granted=true,bool stopped=false,bool pending=false,bool native=false,bool browserOnly=false)=>
    MainForm.CanTryHostsFallback(native,pending,stopped,AssistedOutcome.Refused,"DNS_TIMEOUT_OR_UNREACHABLE_OR_TLS_FAILURE",
     Program.TargetsOf(!browserOnly,false,browserOnly),granted);
   Check(Hosts()&&!Hosts(false)&&!Hosts(stopped:true)&&!Hosts(pending:true)&&!Hosts(native:true)&&!Hosts(browserOnly:true),
    "Astra Win10 port 53 unavailable: require consent, exact names and no outstanding restore");
   var transport=new RotatingFailoverTransport();
   var limited=Program.SelectTlsResult(new[]{"TLS_OK_HTTP_200","TLS_OK_HTTP_429_RATELIMIT;RETRY_AFTER_5","TLS_OK_HTTP_429_RATELIMIT;RETRY_AFTER_900"},out _);
   Check(Doctor.RetryAfterSeconds(limited)==900,"Astra Retry-After uses the longest observed interval");
   var opts=new BenchOptions{Attempts=1,AttemptGapMs=0};
   var profiles=new[]{Spec("reserve",true),Spec("primary"),Spec("pooled")};
   var outcome=Sync(()=>ProviderSwitch.FindAsync(profiles,"failed",transport,opts,default,new[]{"pooled"}));
   Check(outcome.Kind==SwitchKind.Offer&&outcome.Offer.ProfileId=="reserve"&&outcome.Checked==3&&
    transport.Order.SequenceEqual(new[]{"pooled","primary","reserve"}),"routing125: a clean sibling IP never hides /sorry or 429 across Top-3, primary, reserve");
   var exhausted=new RotatingFailoverTransport();
   var none=Sync(()=>ProviderSwitch.FindAsync(new[]{Spec("pooled"),Spec("primary"),Spec("partial-tls",true)},"failed",exhausted,opts,default,new[]{"pooled"}));
   Console.WriteLine("Astra Exhaustion startsMs="+string.Join(",",exhausted.StageStarts)+" totalMs="+exhausted.Clock.ElapsedMilliseconds+" calls="+string.Join(",",exhausted.Order));
   Check(none.Kind==SwitchKind.NoWorking&&none.Checked==3&&exhausted.Order.SequenceEqual(new[]{"pooled","primary","partial-tls"}),"Astra exhaustion: 302, 429 and TLS timeout leave no offer or loop");
   var run=Sync(()=>Benchmark.RunAsync(profiles.Append(Spec("incomplete")),opts,transport,null,default,true));
   Check(run.Results.Single(x=>x.Id=="pooled").AntiBotDetected&&run.Results.Single(x=>x.Id=="primary").RateLimited&&
    run.Results.Single(x=>x.Id=="incomplete").LayerHealth.Contains("L4:UNCHECKED"),"routing125: L4 keeps mixed IP warnings and requires complete HTTP observations for OK");
   var candidate=CloneMeasuredProfile(run.Results.Single(x=>x.Id=="reserve"));
   bool Rejected()=>ProviderPool.From(RunOf(candidate),DateTime.UtcNow).Count==0&&ProviderSwitch.Pick(RunOf(candidate),"failed")==null;
   candidate.Rank=0;
   Check(Rejected(),"routing125: missing rank cannot fill a short pool or win a switch");
   candidate.Rank=1;candidate.Custom=true;
   Check(Rejected(),"routing125: custom profiles remain manual-only");
   candidate.Custom=false;candidate.Verdict="Flaky";
   Check(Rejected(),"routing125: degraded but manually selectable results are not failover evidence");
   candidate.Verdict="Good";
   var cancelled=RunOf(candidate);cancelled.Cancelled=true;
   Check(ProviderSwitch.Pick(cancelled,"failed")==null,"routing125: a cancelled run cannot authorize a switch");
   Check(EngineChannel.CanPinExtraHost("TLS_OK_HTTP_200")&&EngineChannel.CanPinExtraHost("TLS_OK_HTTP_401")&&
    !EngineChannel.CanPinExtraHost("TLS_OK_HTTP_429_RATELIMIT")&&!EngineChannel.CanPinExtraHost("TLS_OK_HTTP_302_ANTIBOT")&&
    !EngineChannel.CanPinExtraHost("HTTPS_TIMEOUT")&&!EngineChannel.CanPinExtraHost(null),"routing125: extra hosts pins require TLS and refuse rate limits or Google /sorry");
   var detail=Program.SelectTlsResult(new[]{"TLS_OK_HTTP_302_ANTIBOT","TLS_OK_HTTP_200","TLS_OK_HTTP_429_RATELIMIT;RETRY_AFTER_60"},out int chosen);
   Check(chosen==1&&detail.StartsWith("TLS_OK_HTTP_200",StringComparison.Ordinal)&&Doctor.IsAntiBotRedirect(detail)&&Doctor.HttpStatusCodes(detail).Contains(429)&&
    Program.HasProxyRefusal(new Candidate{TargetTls=new(){[Program.Target]=detail}})&&Program.HasProxyRefusal(new Candidate{PlainTls="TLS_OK_HTTP_429"})&&
    !Program.HasProxyRefusal(new Candidate{DohTls="TLS_OK_HTTP_404"}),"routing125: keep the clean TLS pin and propagate mixed proxy warnings to preflight");

   var v6=new NetFixStubTransport(type=>new[]{type==1?"193.233.112.11":"2606:4700:4700::1111"});
   Task<string> Probe(string[] ips,string host,CancellationToken ct)=>Task.FromResult(ips[0].Contains(':')&&host!=Program.Target?"HTTPS_TIMEOUT":"TLS_OK_HTTP_200");
   var partial=Sync(()=>Program.CheckCandidate("1.1.1.1",transport:v6,tlsProbe:Probe,ipv6Active:()=>true));
   Check(!partial.DohValidated&&partial.DohTlsV6=="HTTPS_TIMEOUT"&&Program.SummarizeIpv6(new[]{partial},true).StartsWith("IPV6_TARGET_TLS_FAILURE",StringComparison.Ordinal),
    "routing125: successful first AAAA cannot hide an active IPv6 TLS failure on another target");
   var healthy=new Candidate{DohTlsV6="TLS_OK_HTTP_200",TargetAAAA=new[]{"2606:4700:4700::1111"}};
   Check(Program.SummarizeIpv6(new[]{healthy,partial},true).StartsWith("IPV6_TARGET_TLS_FAILURE",StringComparison.Ordinal),
    "routing125: a second pin with failing IPv6 is visible even if the first pin worked");
   var err=Sync(()=>Program.CheckCandidate("1.1.1.1",transport:new AaaaErrorStubTransport("DNS_SERVFAIL"),tlsProbe:Probe,ipv6Active:()=>true));
   Check(err.DohValidated&&Program.SummarizeIpv6(new[]{err},true).StartsWith("AAAA_UNAVAILABLE",StringComparison.Ordinal),
    "routing125: AAAA SERVFAIL is distinct from NODATA and preserves working IPv4");
   var encrypted=new NetFixStubTransport(t=>t==1?new[]{"193.233.112.11"}:Array.Empty<string>());
   Candidate Plain(string[] a,string[] aaaa)=>Sync(()=>Program.CheckCandidate("1.1.1.1",includePlain:true,transport:encrypted,tlsProbe:Probe,ipv6Active:()=>true,
    plainProbe:(h,t,s,tcp,ms,ct)=>Task.FromResult(new Reply{Host=h,Type=t,Server=s,Transport=tcp?"TCP":"UDP",Code=t==1||aaaa.Length>0?"DNS_OK":"DNS_NODATA",Addresses=t==1?a:aaaa})));
   Check(!Plain(new[]{"193.233.112.11","142.250.74.78"},Array.Empty<string>()).PlainValidated,
    "routing125: a single overlapping IP cannot hide extra direct Google A records on port 53");
   Check(!Plain(new[]{"193.233.112.11"},new[]{"2606:4700:4700::1111"}).PlainValidated&&
    !Plain(new[]{"193.233.112.11"},new[]{"fd00::1"}).PlainValidated,
    "routing125: unexpected or private plain AAAA cannot ride on a valid IPv4 result");
   Check(Plain(new[]{"193.233.112.11"},Array.Empty<string>()).PlainValidated,"routing125: corroborated IPv4-only port 53 fallback remains valid");
   // A truncated UDP reply is retried over TCP. Its successful result and the independent TCP probe both report TCP.
   Candidate Truncated(bool secondFails)=>Sync(()=>Program.CheckCandidate("1.1.1.1",includePlain:true,transport:encrypted,tlsProbe:Probe,ipv6Active:()=>true,
    plainProbe:(h,t,s,tcp,ms,ct)=>Task.FromResult(new Reply{Host=h,Type=t,Server=s,Transport="TCP",
     Code=t==28?"DNS_NODATA":tcp&&secondFails?"DNS_TIMEOUT":"DNS_OK",Addresses=t==1&&(!tcp||!secondFails)?new[]{"193.233.112.11"}:Array.Empty<string>()})));
   Check(Truncated(false).PlainValidated&&!Truncated(true).PlainValidated,"routing125: UDP-to-TCP retry preserves the independent TCP check");
   var mixed=Sync(()=>Benchmark.RunAsync(new[]{Spec("partial-tls")},opts,transport,null,default,true)).Results.Single();
   Check(mixed.Reach==0.5&&mixed.LayerHealth.Contains("L3:PARTIAL")&&mixed.LayerHealth.Contains("L4:UNCHECKED"),"routing125: failed sibling TLS is not a complete L3 pass");
  }

  static void RunAutonomyTests() {
   RunRouting125Tests();
   RunForwarderPrototypeTests();
   RunAutoReservePolicyTests();
   RunF13AutoSafetyTests();
   RunF14PersistenceAndStateTests();
   RunBeta125Tests();
   RunSoakTests();
   var now=new DateTime(2026,10,15,12,0,0,DateTimeKind.Utc);

   var transport=new PinQueueTransport();transport.Good.Add("1.1.1.1");
   var measured=Sync(()=>Benchmark.RunAsync(new[]{new ProfileSpec{Id="pool-fixture",Template="https://pool.example.test/dns-query",Servers=new[]{"1.1.1.1"}}},new BenchOptions{Attempts=1,AttemptGapMs=0},transport,null,default,true)).Results.Single();
   ProfileResult Res(string id,int rank,bool selectable=true,bool experimental=false,bool bogus=false){var r=CloneMeasuredProfile(measured);r.Id=id;r.Rank=rank;r.Selectable=selectable;r.Experimental=experimental;r.BogusAnswer=bogus;return r;}
   // C1 Top-3 pool: the best three selectable profiles of a real run, in rank order
   var pool=ProviderPool.From(RunOf(Res("d",4),Res("b",2),Res("x",1,experimental:true),Res("e",5),Res("a",1),Res("c",3,selectable:false),Res("f",0),Res("g",6,bogus:true)),now);
   Check(pool.Select(e=>e.Id).SequenceEqual(new[]{"a","b","d"}),"autonomy: the pool keeps the three best selectable profiles by rank (experimental, unselectable, bogus and unranked left out)");
   Check(pool.All(e=>DateTime.Parse(e.Utc,null,System.Globalization.DateTimeStyles.RoundtripKind).ToUniversalTime()==now),"autonomy: every pool entry carries the time of the measurement");
   var synthetic=RunOf(Res("a",1));synthetic.Synthetic=true;
   var cancelled=RunOf(Res("a",1));cancelled.Cancelled=true;
   Check(ProviderPool.From(synthetic,now).Count==0&&ProviderPool.From(cancelled,now).Count==0&&ProviderPool.From(null,now).Count==0,"autonomy: a self-test, a cancelled or a missing run never fills the pool");

   // a stored pool: fresh entries are used, the failed profile is excluded, stale and future entries are ignored, duplicates collapse
   var stored=new List<PoolEntry>{
    new PoolEntry{Id="a",Utc=now.AddDays(-1).ToString("o")},
    new PoolEntry{Id="old",Utc=now.AddDays(-8).ToString("o")},
    new PoolEntry{Id="future",Utc=now.AddHours(1).ToString("o")},
    new PoolEntry{Id="b",Utc=now.AddDays(-6).ToString("o")},
    new PoolEntry{Id="a",Utc=now.ToString("o")},
    new PoolEntry{Id="broken",Utc="not a date"},
    null};
   Check(ProviderPool.Usable(stored,now,null).SequenceEqual(new[]{"a","b"}),"autonomy: the pool skips stale (older than 7 days), future and broken entries and collapses duplicates");
   Check(ProviderPool.Usable(stored,now,"a").SequenceEqual(new[]{"b"}),"autonomy: the profile that just failed is never taken from the pool");
   Check(ProviderPool.Usable(new List<PoolEntry>(),now,null).Length==0&&ProviderPool.Usable(null,now,null).Length==0,"autonomy: an empty or missing pool gives no candidates");
   Check(ProviderPool.Usable(new List<PoolEntry>{new PoolEntry{Id="z",Utc=now.AddDays(-7).ToString("o")}},now,null).SequenceEqual(new[]{"z"}),"autonomy: an entry exactly 7 days old is still usable");
    // O7-01 context ranking: same-context proof first, legacy untagged next, other-network proof last.
    var ctxPool=new List<PoolEntry>{
     new PoolEntry{Id="othernet",Utc=now.AddDays(-1).ToString("o"),Context="net-b|t"},
     new PoolEntry{Id="legacy",Utc=now.AddDays(-1).ToString("o")},
     new PoolEntry{Id="samenet",Utc=now.AddDays(-2).ToString("o"),Context="net-a|t"},
     new PoolEntry{Id="samenet2",Utc=now.AddDays(-3).ToString("o"),Context="net-a|t"}};
    Check(ProviderPool.Usable(ctxPool,now,null,"net-a|t").SequenceEqual(new[]{"samenet","samenet2","legacy","othernet"}),"O7-01: pool proof from the current context ranks before legacy and other-network proof");
    Check(ProviderPool.Usable(ctxPool,now,null).SequenceEqual(new[]{"othernet","legacy","samenet","samenet2"}),"O7-01: without a current context the saved order is kept");
    Check(ProviderPool.IsContextStale(ctxPool,"othernet","net-a|t")&&!ProviderPool.IsContextStale(ctxPool,"samenet","net-a|t")&&!ProviderPool.IsContextStale(ctxPool,"legacy","net-a|t")&&!ProviderPool.IsContextStale(ctxPool,"missing","net-a|t"),"O7-01: stale proof is exactly the other-context entry");
    var ctxMade=ProviderPool.From(RunOf(Res("a",1)),now,"net-a|t");
    Check(ctxMade.Count==1&&ctxMade[0].Context=="net-a|t","O7-01: pool entries carry the measurement context");
    var dupPool=new List<PoolEntry>{
     new PoolEntry{Id="x",Utc=now.AddDays(-1).ToString("o"),Context="net-b|t"},
     new PoolEntry{Id="legacy",Utc=now.AddDays(-1).ToString("o")},
     new PoolEntry{Id="x",Utc=now.AddDays(-2).ToString("o"),Context="net-a|t"}};
    Check(ProviderPool.Usable(dupPool,now,null,"net-a|t").SequenceEqual(new[]{"x","legacy"}),"OX-05: duplicate pool id upgrades to its best (same-context) tier");

   // the check order: the pool first in pool order, then the rest of the catalog in its order
   var cat=new[]{"A","B","C","D"}.Select(x=>new ProfileSpec{Id=x}).ToList();
   Check(ProviderPool.CheckOrder(cat,p=>p.Id,new[]{"C","A","Z"}).Select(p=>p.Id).SequenceEqual(new[]{"C","A","B","D"}),"autonomy: pool members are checked first in pool order, unknown ids are ignored");
   Check(ProviderPool.CheckOrder(cat,p=>p.Id,null).Select(p=>p.Id).SequenceEqual(new[]{"A","B","C","D"}),"autonomy: with no pool the catalog order stays");

   // C2 bogus answers: every network of the list, the boundary addresses next to them are not bogus
   var bogusList=new[]{"0.0.0.0","0.1.2.3","127.0.0.1","169.254.1.1","10.1.2.3","172.16.0.1","172.31.255.255","192.168.1.1","100.64.0.1","100.127.255.255","224.0.0.1","240.0.0.1","255.255.255.254","::","::1","fe80::1","febf::1","fc00::1","fd00::1","ff02::1"};
   Check(bogusList.All(AnswerSanity.IsBogus),"autonomy: every bogus network of the list is recognised (IPv4 and IPv6)");
   var cleanList=new[]{"172.15.255.255","172.32.0.0","100.63.255.255","100.128.0.0","9.255.255.255","11.0.0.0","223.255.255.255","8.8.8.8","203.0.113.50","2606:4700:4700::1111","2a12:bec4:1bb0:2a30::2"};
   Check(!cleanList.Any(AnswerSanity.IsBogus),"autonomy: the boundary addresses (172.15.255.255, 172.32.0.0, 100.63.255.255, 100.128.0.0) and public addresses are not bogus");
   Check(!AnswerSanity.IsBogus((IPAddress)null)&&!AnswerSanity.IsBogus("not an address")&&!AnswerSanity.IsBogus(""),"autonomy: a missing or unreadable address is not classified as bogus");
   Check(AnswerSanity.Code=="BOGUS_ANSWER"&&CodeTable.TokenOf("BOGUS_ANSWER")=="BOGUS_ANSWER","autonomy: the reason code BOGUS_ANSWER is in the code table");

   // C3 failover: only a confirmed provider failure, only when enabled
   var one=new HealthReport{Kind=HealthKind.Suspect,Code=HealthMonitor.ProviderDown};
   var confirmed=new HealthReport{Kind=HealthKind.Drift,Code=HealthMonitor.ProviderDown};
   Check(!FailoverGuard.Triggered(true,one)&&FailoverGuard.Triggered(true,confirmed),"autonomy: one failed check is not a trigger, a confirmed provider failure is");
   Check(!FailoverGuard.Triggered(false,confirmed)&&!FailoverGuard.Triggered(true,null)&&!FailoverGuard.Triggered(true,new HealthReport{Kind=HealthKind.Drift,Code=HealthMonitor.DriftRules}),"autonomy: disabled never triggers; a rule drift is not a provider failure");

   var g=new FailoverGuard();
   Check(g.Refusal(null,now)==null&&g.Refusal("A",now)==null,"autonomy: a fresh guard allows an offer");
   g.Switched(now);
   Check(g.Refusal(null,now.AddMinutes(5))=="FAILOVER_COOLDOWN"&&g.Refusal(null,now.AddMinutes(FailoverGuard.CooldownMinutes))==null,"autonomy: a switch starts a 10 minute cooldown");

   var pp=new FailoverGuard();
   pp.Failed("X",now);
   Check(pp.Refusal("X",now.AddMinutes(10))=="FAILOVER_PING_PONG"&&pp.Refusal("X",now.AddMinutes(30))==null&&pp.Refusal("Y",now.AddMinutes(10))==null,"autonomy: a profile that failed in the last 30 minutes is not offered again (anti ping-pong)");

   var lim=new FailoverGuard();
   lim.Offered(now);lim.Offered(now.AddMinutes(1));lim.Offered(now.AddMinutes(2));
   Check(lim.Refusal(null,now.AddMinutes(3))=="FAILOVER_LIMIT"&&lim.Refusal(null,now.AddMinutes(61))==null,"autonomy: at most three offers an hour; an old offer stops counting after an hour");

   // C4: the health check decides, not one timeout. Two failed checks in a row are the trigger; a working bridge and a disabled setting never are.
   var ho=new HealthOptions{Targets=new[]{"a.example.test"}};
   var hp=HealthyProbe(ho);hp.Prov=new ProviderProbe{Validated=new string[0]};
   var hm=new HealthMonitor(hp,ho);
   var first=Hc(hm);var second=Hc(hm);
   Check(!FailoverGuard.Triggered(true,first)&&FailoverGuard.Triggered(true,second)&&!FailoverGuard.Triggered(false,second),"autonomy: a provider that fails once is not an offer; the same failure confirmed by the next check is, unless the setting is off");
   var hh=HealthyProbe(ho);var healthy=Hc(new HealthMonitor(hh,ho));
   Check(healthy.Kind==HealthKind.Healthy&&!FailoverGuard.Triggered(true,healthy),"autonomy: a working bridge is never touched by the failover");

   // T-W6: ProviderSwitch.Triggers includes TARGET_TLS_FAILURE and DNS_TIMEOUT_OR_UNREACHABLE_OR_TLS_FAILURE while rejecting unsafe codes
   Check(ProviderSwitch.IsTrigger("TARGET_TLS_FAILURE")&&ProviderSwitch.IsTrigger("TARGET_TLS_FAILURE: port 443 failed")
    &&ProviderSwitch.IsTrigger("DNS_TIMEOUT_OR_UNREACHABLE_OR_TLS_FAILURE")
    &&!ProviderSwitch.IsTrigger("NRPT_CONFLICT")&&!ProviderSwitch.IsTrigger("WMI_NOT_RESPONDING")&&!ProviderSwitch.IsTrigger("UAC_CANCELLED"),
    "1.2.4.2 T-W6: ProviderSwitch.Triggers covers TARGET_TLS_FAILURE and DNS_TIMEOUT_OR_UNREACHABLE_OR_TLS_FAILURE without triggering on conflicts/WMI/UAC");
  }
 }
}
