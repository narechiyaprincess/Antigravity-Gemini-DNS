using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 // Light = the cheap provider-only check every 10 minutes: journal + DoH/TLS to the active addresses, no engine and no CIM.
 public enum HealthTrigger { Startup, NetworkChange, Resume, Periodic, Manual, Light }
 // Off = no bridge is configured or the user switched it off (nothing to check, nothing to fix). Suspect = a soft failure seen once, confirmed by one more check
 // before anyone is told. Drift = the bridge differs from what was configured. Unknown = the check itself could not be completed (e.g. WMI did not answer).
 public enum HealthKind { Off, Healthy, Suspect, Drift, Unknown }

 public sealed class HealthReport {
  public HealthKind Kind;public string Code;public string Detail;public DateTime Utc;public HealthTrigger Trigger;
  public bool Light;    // produced by the light check: it says nothing about the rules, so a healthy light report never clears a failure of the full check
  public bool CanFix;   // Tray repair: one UAC request, address resolution and compensated profile switch.
  public bool AltHostsActive;
 }

 public sealed class ProviderProbe {
  public Dictionary<string,string> TransportDetails=new Dictionary<string,string>();
  public bool Incomplete; // local admission expired before at least one required check could start
  public bool ContextStale; // network/profile context changed while this probe ran
  public string ProfileId;
  public string Template;
  public string Transport;
  public string NetworkRevision;
  public string[] Validated=new string[0];                                   // active servers that passed DoH + TLS for both domains right now
  public Dictionary<string,string[]> Answers=new Dictionary<string,string[]>();  // per protected domain: what those servers answer (validated A)
  public Dictionary<string,string[]> AnswersV6=new Dictionary<string,string[]>(); // per protected domain: AAAA answers from those servers
  public Dictionary<string,string[]> ValidatedAnswersV6; // when non-null, strictly per-host TLS-verified AAAA answers
 }

 // Everything the health check touches, so tests replace it. The live implementation reaches CIM only through Program.Engine("status") with a short deadline.
 public interface IHealthProbe {
  string Journal();
  string ConflictBackup()=>null;
  Task<(int Code,string Output)> Status(TimeSpan deadline,CancellationToken ct);
  Task<ProviderProbe> Provider(string[] servers,string template,CancellationToken ct);
  Task<ProviderProbe> Provider(string[] servers,string template,bool includePlain,CancellationToken ct)=>Provider(servers,template,ct);
  Task<string[]> SystemAnswers(string host,CancellationToken ct);
  Task<string[]> SystemIpv6(string host,bool hostsAware,CancellationToken ct)=>Task.FromResult(Array.Empty<string>());
  Task<string[]> SystemHostsAnswers(string host,CancellationToken ct)=>SystemAnswers(host,ct);
  Task<bool?> VerifyAltHostTlsAsync(string ip,string host,CancellationToken ct)=>Task.FromResult<bool?>(null);
 }

 public sealed class HealthOptions {
  public TimeSpan CimDeadline=TimeSpan.FromSeconds(15);     // the engine's read-only status; a hung CIM is cut off here
  public TimeSpan MinInterval=TimeSpan.FromSeconds(60);     // never two checks closer than this (also the delay of the single confirmation re-check)
  public TimeSpan Period=TimeSpan.FromMinutes(45);          // 30-60 minutes: the full check (rules, CIM status, provider, Windows resolver)
  public TimeSpan LightPeriod=TimeSpan.FromMinutes(10);     // Provider-only check between full checks.
  public TimeSpan StartupDelay=TimeSpan.FromSeconds(5);
  public TimeSpan NetworkDebounce=TimeSpan.FromSeconds(15);
  public TimeSpan ResumeDelay=TimeSpan.FromSeconds(20);     // the network is usually not up yet right after wake-up
  public TimeSpan MaxDebounce=TimeSpan.FromSeconds(60);     // a storm of network events cannot postpone the check forever
  public TimeSpan BackoffStart=TimeSpan.FromMinutes(5);     // after a check that could not finish: 5, 10, 20 ... minutes, capped at Period
  public string[] Targets=new string[0];
 }

 // When to run a check. Pure logic over an injected clock: no overlap, debounce, at most one check per MinInterval, and a check that could not finish
 // (hung CIM) backs off exponentially instead of being retried in a loop.
 public sealed class HealthScheduler {
  readonly object gate=new object();readonly Func<DateTime> clock;readonly HealthOptions o;
  bool running,queued;HealthTrigger queuedTrigger;DateTime? due;HealthTrigger dueTrigger;DateTime firstRequest;
  DateTime lastStart=DateTime.MinValue,notBefore=DateTime.MinValue,nextPeriodic,nextLight;int unknownStreak;HealthTrigger runningTrigger;

  public HealthScheduler(Func<DateTime> clock,HealthOptions options){this.clock=clock;o=options;nextPeriodic=clock()+o.Period;nextLight=clock()+o.LightPeriod;}
  public bool Running{get{lock(gate)return running;}}

  TimeSpan Delay(HealthTrigger t)=>t==HealthTrigger.Startup?o.StartupDelay:t==HealthTrigger.NetworkChange?o.NetworkDebounce:t==HealthTrigger.Resume?o.ResumeDelay:TimeSpan.Zero;

  public void Trigger(HealthTrigger t) {
   lock(gate) {
    var n=clock();
    if(running){queued=true;queuedTrigger=t;return;}
    var want=n+Delay(t);
    if(due==null){firstRequest=n;due=want;}
    else{var cap=firstRequest+o.MaxDebounce;due=want<cap?want:cap;}   // trailing edge, bounded
    dueTrigger=t;
   }
  }

  // Called from a UI timer. True = start one check now (the caller must call Finished when it ends).
  public bool TryStart(out HealthTrigger trigger) {
   lock(gate) {
    trigger=default;var n=clock();
    if(running)return false;
    // Clamp timers on backward system-clock jumps so HealthScheduler cannot stall.
    if(lastStart>n)lastStart=n;
    if(nextPeriodic>n+o.Period)nextPeriodic=n+o.Period;
    if(nextLight>n+o.LightPeriod)nextLight=n+o.LightPeriod;
    if(notBefore>n+o.Period)notBefore=n+o.Period;
    if(due!=null&&due.Value>n+o.MaxDebounce+o.ResumeDelay)due=n;
    if(firstRequest>n)firstRequest=n;
    if(due==null&&n>=nextPeriodic){due=n;dueTrigger=HealthTrigger.Periodic;firstRequest=n;}
    if(due==null&&n>=nextLight){due=n;dueTrigger=HealthTrigger.Light;firstRequest=n;}   // the full check wins when both are due
    if(due!=null&&dueTrigger==HealthTrigger.Light&&n>=nextPeriodic)dueTrigger=HealthTrigger.Periodic;
    if(due==null||n<due.Value)return false;
    var earliest=lastStart+o.MinInterval;if(notBefore>earliest)earliest=notBefore;
    if(n<earliest)return false;
    running=true;lastStart=n;due=null;trigger=dueTrigger;runningTrigger=trigger;queued=false;return true;
   }
  }

  public void Finished(HealthKind kind,bool confirmSoon=false,bool contextDrifted=false) {
   lock(gate) {
    var n=clock();running=false;bool wasLight=runningTrigger==HealthTrigger.Light;
    if(contextDrifted) {
     // A network/scope change or newer operation superseded an in-flight check: do not enter WMI backoff
     // and do not discard the newly queued NetworkChange/Resume trigger.
     if(queued){due=n;dueTrigger=queuedTrigger;firstRequest=n;queued=false;}
     return;
    }
    if(!wasLight)nextPeriodic=n+o.Period;   // a light check does not postpone the full one
    nextLight=n+o.LightPeriod;
    if(kind==HealthKind.Unknown) {
     // The check could not complete. Whatever piled up meanwhile came from the same trouble: drop it and wait longer each time.
     unknownStreak++;var wait=TimeSpan.FromTicks(o.BackoffStart.Ticks<<Math.Min(unknownStreak-1,16));if(wait>o.Period)wait=o.Period;
     notBefore=n+wait;queued=false;due=null;return;
    }
    if(!wasLight){unknownStreak=0;notBefore=DateTime.MinValue;}   // only a check that exercised CIM can say that the WMI trouble is over
    if(confirmSoon){due=n+o.MinInterval;dueTrigger=wasLight?HealthTrigger.Light:HealthTrigger.Periodic;firstRequest=n;queued=false;return;}   // a suspicion is confirmed by the same kind of check
    if(queued){due=n;dueTrigger=queuedTrigger;firstRequest=n;queued=false;}
   }
  }
  public DateTime NotBefore{get{lock(gate)return notBefore;}}
 }

 // One read-only health check. It never writes, never asks for UAC, never starts a benchmark; "Починить" is a separate, user-started action.
 public sealed class HealthMonitor {
  public const string Ok="HEALTH_OK",DriftRules="HEALTH_DRIFT_RULES",ProviderDown="HEALTH_PROVIDER_DOWN",ResolverMismatch="HEALTH_RESOLVER_MISMATCH",NeedsManual="HEALTH_NEEDS_MANUAL",Unknown="HEALTH_UNKNOWN";
  readonly IHealthProbe probe;readonly HealthOptions o;readonly Func<DateTime> clock;string softCode,softCause,softJournal;

  public HealthMonitor(IHealthProbe probe,HealthOptions options,Func<DateTime> clock=null){this.probe=probe;o=options;this.clock=clock??(()=>DateTime.UtcNow);}

  static bool IsFamilyAddress(string ip,System.Net.Sockets.AddressFamily family)=>
   !string.IsNullOrWhiteSpace(ip)&&System.Net.IPAddress.TryParse(ip,out var parsed)&&parsed.AddressFamily==family;
  internal static bool MatchesIpv6(string[] actual,string[] expected)=>actual!=null&&actual.All(ip=>
   IsFamilyAddress(ip,System.Net.Sockets.AddressFamily.InterNetworkV6)&&AddressPolicy.ProtectedDestination(ip)&&(expected??Array.Empty<string>()).Contains(ip,StringComparer.OrdinalIgnoreCase));
  internal static string[] SelectVerifiedAnswers(Candidate c,string host) {
   if(c==null||string.IsNullOrEmpty(host)||c.ProxyRefused||c.ContextStale)return Array.Empty<string>();
   if(c.TargetValidatedAddresses!=null){
    return c.TargetValidatedAddresses.TryGetValue(host,out var va)&&va!=null
     ?va.Where(ip=>IsFamilyAddress(ip,System.Net.Sockets.AddressFamily.InterNetwork)&&AddressPolicy.ProtectedDestination(ip)).Distinct(StringComparer.Ordinal).ToArray()
     :Array.Empty<string>();
   }
   if(c.TargetValidatedA!=null){
    return c.TargetValidatedA.TryGetValue(host,out var single)&&IsFamilyAddress(single,System.Net.Sockets.AddressFamily.InterNetwork)&&AddressPolicy.ProtectedDestination(single)
     ?new[]{single}:Array.Empty<string>();
   }
   return Array.Empty<string>();
  }
  internal static string[] SelectVerifiedAnswersV6(Candidate c,string host) {
   if(c==null||string.IsNullOrEmpty(host)||c.ProxyRefused||c.ContextStale||c.TargetValidatedAddressesV6==null)return Array.Empty<string>();
   return c.TargetValidatedAddressesV6.TryGetValue(host,out var va)&&va!=null
    ?va.Where(ip=>IsFamilyAddress(ip,System.Net.Sockets.AddressFamily.InterNetworkV6)&&AddressPolicy.ProtectedDestination(ip)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray()
    :Array.Empty<string>();
  }
  internal static string[] ExpectedIpv6For(ProviderProbe pp,string host) {
   if(pp==null||string.IsNullOrEmpty(host)||pp.ContextStale)return null;
   if(pp.ValidatedAnswersV6!=null)return pp.ValidatedAnswersV6.TryGetValue(host,out var v)?v:null;
   if(!string.IsNullOrEmpty(pp.Template)||pp.NetworkRevision!=null)return null;
   return pp.AnswersV6!=null&&pp.AnswersV6.TryGetValue(host,out var legacy)?legacy:null;
  }
  static bool ProxyBlocked(ProviderProbe provider)=>provider!=null&&provider.TransportDetails!=null&&provider.TransportDetails.Values.Any(d=>Doctor.IsAntiBotRedirect(d)||Doctor.HttpStatusCodes(d).Contains(429));
  static bool HasHttpRefusalDetail(ProviderProbe provider)=>provider!=null&&provider.TransportDetails!=null&&provider.TransportDetails.Values.Any(Doctor.IsHttpRefusal);

  static readonly HashSet<string> ManualCodes=new HashSet<string>{"OWNED_RULE_CHANGED","DOH_CHANGED_INDEPENDENTLY","NRPT_OR_HOSTS_CONFLICT","NRPT_CONFLICT","HOSTS_CONFLICT","NRPT_GPO_CONFLICT","STATE_INVALID","DOH_OWNERSHIP_UNCERTAIN","DOH_REGISTRATION_CONFLICT","VPN_DNS_BLOCKED"};

  internal static string[] UnshadowedProbeHosts(string[] appliedTargets,string[] skippedTargets,string[] narrowerTargets,string[] fallbackTargets=null) {
   var applied=(appliedTargets??Array.Empty<string>()).Select(s=>s.Trim().TrimEnd('.').ToLowerInvariant()).Where(s=>!string.IsNullOrEmpty(s)).ToHashSet(StringComparer.OrdinalIgnoreCase);
   var shadow=(skippedTargets??Array.Empty<string>()).Concat(narrowerTargets??Array.Empty<string>()).Select(s=>s.Trim().ToLowerInvariant()).Where(s=>!string.IsNullOrEmpty(s)).ToArray();
   var rawHosts=(appliedTargets!=null&&appliedTargets.Length>0)?Program.ProbeHostsForTargets(appliedTargets):(fallbackTargets??Array.Empty<string>());
   return rawHosts.Where(h=>{
    string hl=h.Trim().TrimEnd('.').ToLowerInvariant();
    bool isExactApplied=applied.Contains(hl);
    foreach(string s in shadow){
     string sl=s=="."?".":s.TrimEnd('.');
     if(sl==hl)return false;
     if(!isExactApplied){
      if(sl==".")return false;
      if(sl.StartsWith(".")&&(hl==sl.Substring(1)||hl.EndsWith(sl)))return false;
     }
    }
    return true;
   }).ToArray();
  }
  HealthReport R(HealthKind kind,string code,string detail,HealthTrigger t,bool canFix=false,bool altHosts=false)=>new HealthReport{Kind=kind,Code=code,Detail=detail,Utc=clock(),Trigger=t,CanFix=canFix,Light=t==HealthTrigger.Light,AltHostsActive=altHosts};
  static List<(string Host,string Address)> ParseAltHostsApplied(string json,bool fromStatus=false){
   var list=new List<(string,string)>();
   if(string.IsNullOrWhiteSpace(json))return list;
   try{
    using var doc=JsonDocument.Parse(json);
    var root=doc.RootElement;
    if(fromStatus){
     if(!root.TryGetProperty("AltHostsEntries",out var arr)||arr.ValueKind!=JsonValueKind.Array)return list;
     foreach(var row in arr.EnumerateArray()){
      string h=row.TryGetProperty("Host",out var hp)&&hp.ValueKind==JsonValueKind.String?hp.GetString():null;
      string a=row.TryGetProperty("Address",out var ap)&&ap.ValueKind==JsonValueKind.String?ap.GetString():null;
      if(!string.IsNullOrWhiteSpace(h)&&!string.IsNullOrWhiteSpace(a))list.Add((h,a));
     }
     return list;
    }
    if(!root.TryGetProperty("AltHosts",out var ah)||ah.ValueKind!=JsonValueKind.Object)return list;
    if(!ah.TryGetProperty("Active",out var act)||act.ValueKind!=JsonValueKind.True)return list;
    if(!ah.TryGetProperty("Applied",out var entries)||entries.ValueKind!=JsonValueKind.Array)return list;
    foreach(var row in entries.EnumerateArray()){
     string h=row.TryGetProperty("Host",out var hp)&&hp.ValueKind==JsonValueKind.String?hp.GetString():null;
     string a=row.TryGetProperty("Address",out var ap)&&ap.ValueKind==JsonValueKind.String?ap.GetString():null;
     if(!string.IsNullOrWhiteSpace(h)&&!string.IsNullOrWhiteSpace(a))list.Add((h,a));
    }
   }catch{}
   return list;
  }
  static bool IsAltHostsActiveInBackup(string backupJson){
   if(string.IsNullOrWhiteSpace(backupJson))return false;
   try{
    using var doc=JsonDocument.Parse(backupJson);
    return doc.RootElement.TryGetProperty("AltHosts",out var ah)&&ah.ValueKind==JsonValueKind.Object&&
           ah.TryGetProperty("Active",out var act)&&act.ValueKind==JsonValueKind.True;
   }catch{return false;}
  }
  HealthReport ChangedContext(string journal,HealthTrigger trigger,string expectedBackup=null,bool altHostsExpected=false) {
   string current=probe.Journal();
   if(!string.Equals(current,journal,StringComparison.Ordinal)){
    softCode=null;softCause=null;softJournal=null;
    string phase=Recovery.PhaseOfJournal(current);
    if(!string.IsNullOrWhiteSpace(current)&&phase==null)return R(HealthKind.Unknown,Unknown,"STATE_INVALID",trigger);
    if(phase==null||phase=="Restored")return R(HealthKind.Off,"NOT_CONFIGURED","switched off during the check",trigger);
    return phase=="Active"?R(HealthKind.Unknown,Unknown,"ACTIVE_CONFIGURATION_CHANGED",trigger)
     :R(HealthKind.Drift,"RECOVERY_REQUIRED","journal phase "+phase,trigger);
   }
   if(altHostsExpected){
    string curBk=probe.ConflictBackup();
    if(!string.Equals(curBk,expectedBackup,StringComparison.Ordinal)){
     softCode=null;softCause=null;softJournal=null;
     return IsAltHostsActiveInBackup(curBk)?R(HealthKind.Unknown,Unknown,"ACTIVE_CONFIGURATION_CHANGED",trigger):R(HealthKind.Off,"NOT_CONFIGURED","switched off during the check",trigger);
    }
   }
   return null;
  }

  // The light check: the same journal gate as the full one, then only the provider: the addresses the journal says are active get DoH + TLS for both domains.
  internal static Task<T> InAppliedScope<T>(string[] targets,Func<Task<T>> check) {
   if(Program.IsKnownScope(targets))return Program.InScopeAsync(Program.HasCore(targets),Program.HasGemini(targets),Program.HasGoogle(targets),check);
   var flags=Program.ScopeFlagsCovering(targets);
   return (flags.Core||flags.Gemini||flags.Google)?Program.InScopeAsync(flags.Core,flags.Gemini,flags.Google,check):check();
  }
  bool TryOpenLiveSession(HealthTrigger trigger,CancellationToken ct,out IDisposable session,out HealthReport timeoutReport) {
   session=null;timeoutReport=null;
   if(!(probe is Live))return true;
   try{session=NetworkLifetime.OpenSession();return true;}
   catch(NetworkAdmissionTimeoutException) when(!ct.IsCancellationRequested){softCode=null;timeoutReport=R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",trigger);return false;}
   catch(OperationCanceledException) when(!ct.IsCancellationRequested){softCode=null;timeoutReport=R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",trigger);return false;}
  }

  // No engine, no CIM, no Windows-resolver comparison. A failure goes through the same Suspect and Drift confirmation; a success only withdraws an earlier provider failure.
  async Task<HealthReport> LightAsync(CancellationToken ct) {
   const HealthTrigger t=HealthTrigger.Light;
   string journal=probe.Journal();string phase=Recovery.PhaseOfJournal(journal);
   if(phase==null||phase=="Restored"){
    string backup=probe.ConflictBackup();
    if(!IsAltHostsActiveInBackup(backup)){softCode=null;softCause=null;return R(HealthKind.Off,"NOT_CONFIGURED",null,t);}
    var altEntries=ParseAltHostsApplied(backup,fromStatus:false);
    if(altEntries.Count==0)return R(HealthKind.Unknown,Unknown,"ALT_HOSTS_WITHOUT_ENTRIES",t);
    if(!TryOpenLiveSession(t,ct,out var altSession,out var altTimeout))return altTimeout;
    using(altSession)
    foreach(var (host,ip) in altEntries){
     bool? tlsOk=null;
     try{tlsOk=await probe.VerifyAltHostTlsAsync(ip,host,ct);}
     catch(NetworkAdmissionTimeoutException) when(!ct.IsCancellationRequested){softCode=null;softCause=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",t);}
     catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
     catch(OperationCanceledException){softCode=null;softCause=null;return R(HealthKind.Unknown,Unknown,"TLS_TIMEOUT",t);}
     catch{tlsOk=false;}
     ct.ThrowIfCancellationRequested();
     var altChanged=ChangedContext(journal,t,backup,altHostsExpected:true);if(altChanged!=null)return altChanged;
     if(tlsOk==null){softCode=null;softCause=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",t);}
     if(tlsOk==false)return Soft(ProviderDown,"TLS verification failed for hosts entry "+host+" ("+ip+")",t,journal,allowFix:false,altHosts:true,expectedBackup:backup,cause:"alt_tls_down");
    }
    if(softCode==ProviderDown&&softCause=="alt_tls_down"){softCode=null;softCause=null;}
    return R(HealthKind.Healthy,"ALT_HOSTS_ACTIVE",null,t,canFix:false,altHosts:true);
   }
   if(phase!="Active"){softCode=null;softCause=null;return R(HealthKind.Drift,"RECOVERY_REQUIRED","journal phase "+phase,t);}
   string[] servers=new string[0],targets=null;string template=null;bool plainMode=false;
   try{using(var doc=JsonDocument.Parse(journal)){
    var root=doc.RootElement;
    if(root.TryGetProperty("Servers",out var sv)&&sv.ValueKind==JsonValueKind.Array)servers=sv.EnumerateArray().Where(x=>x.ValueKind==JsonValueKind.String).Select(x=>x.GetString()).Where(Program.PublicIp).Distinct().ToArray();
    if(root.TryGetProperty("Template",out var tp)&&tp.ValueKind==JsonValueKind.String)template=tp.GetString();
    if(root.TryGetProperty("Targets",out var tg)&&tg.ValueKind==JsonValueKind.Array)targets=tg.EnumerateArray().Where(x=>x.ValueKind==JsonValueKind.String).Select(x=>x.GetString()).ToArray();
    if(root.TryGetProperty("Protocol",out var pr)&&pr.ValueKind==JsonValueKind.String)plainMode=string.Equals(pr.GetString(),"Plain DNS",StringComparison.OrdinalIgnoreCase);
   }}catch{}
   if(servers.Length==0||(!plainMode&&string.IsNullOrEmpty(template)))return R(HealthKind.Unknown,Unknown,"JOURNAL_WITHOUT_ADDRESSES",t);
   ProviderProbe pp=null;
   try{pp=await InAppliedScope(targets,()=>probe.Provider(servers,template,plainMode,ct));}
   catch(NetworkAdmissionTimeoutException) when(!ct.IsCancellationRequested){softCode=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",t);}
   catch(OperationCanceledException){throw;}catch{pp=null;}
   ct.ThrowIfCancellationRequested();
   var changed=ChangedContext(journal,t);if(changed!=null)return changed;
   if(pp!=null&&pp.ContextStale){softCode=null;softCause=null;return R(HealthKind.Unknown,Unknown,"ACTIVE_CONFIGURATION_CHANGED",t);}
   if(pp!=null&&!plainMode&&!string.IsNullOrEmpty(pp.Template)&&!DohTemplatePolicy.AreEqual(pp.Template,template)){softCode=null;softCause=null;return R(HealthKind.Unknown,Unknown,"PROVIDER_ENDPOINT_MISMATCH",t);}
   if(pp!=null&&pp.Incomplete){softCode=null;softCause=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",t);}
   if(pp!=null&&ProxyBlocked(pp))return Soft(ProviderDown,"HTTP_REFUSAL: Google /sorry or HTTP 429",t,journal,allowFix:false,cause:"http_refusal");
   if(pp!=null&&(pp.Validated==null||pp.Validated.Length==0)&&HasHttpRefusalDetail(pp))return Soft(ProviderDown,"HTTP_REFUSAL: upstream HTTP refusal (light check)",t,journal,allowFix:false,cause:"http_refusal");
   if(pp==null||pp.Validated==null||pp.Validated.Length==0)return Soft(ProviderDown,plainMode?"no active address passed Plain DNS + TLS (light check)":"no active address passed DoH + TLS (light check)",t,journal,allowFix:true,cause:"light_provider_down");
   if(softCode==ProviderDown&&softCause!="resolver_mismatch"){softCode=null;softCause=null;}   // only the failure this check can verify; a pending resolver suspicion of the full check stays
   return R(HealthKind.Healthy,Ok,null,t);
  }

  public async Task<HealthReport> CheckAsync(HealthTrigger trigger,CancellationToken ct) {
   ct.ThrowIfCancellationRequested();
   if(trigger==HealthTrigger.Light)return await LightAsync(ct);
   string journal=probe.Journal();string phase=Recovery.PhaseOfJournal(journal);
   string backup=null;
   bool altHostsMode=false;
   if(phase==null||phase=="Restored"){
    backup=probe.ConflictBackup();
    altHostsMode=IsAltHostsActiveInBackup(backup);
    if(!altHostsMode){softCode=null;return R(HealthKind.Off,"NOT_CONFIGURED",null,trigger);}
   }
   // An unfinished operation is the recovery state of the main page (its own "Восстановить" button); no CIM call is needed to know it.
   if(!altHostsMode&&phase!="Active"){softCode=null;return R(HealthKind.Drift,"RECOVERY_REQUIRED","journal phase "+phase,trigger);}

   (int Code,string Output) st=await probe.Status(o.CimDeadline,ct);
   ct.ThrowIfCancellationRequested();
   string code=null;JsonElement status=default;bool parsed=false;
   try{using(var doc=JsonDocument.Parse(st.Output)){status=doc.RootElement.Clone();parsed=true;}}catch{}
   if(parsed&&status.ValueKind==JsonValueKind.Object&&status.TryGetProperty("Code",out var cp)&&cp.ValueKind==JsonValueKind.String)code=cp.GetString();
   if(st.Code==1460||code=="ENGINE_TIMEOUT"){softCode=null;return R(HealthKind.Unknown,Unknown,"WMI_NOT_RESPONDING",trigger);}
   if(st.Code!=0||!parsed){softCode=null;return R(HealthKind.Unknown,Unknown,code??"ENGINE_ERROR",trigger);}
   var changed=ChangedContext(journal,trigger,backup,altHostsMode);if(changed!=null)return changed;

   if(altHostsMode){
    bool altVerified=status.TryGetProperty("AltHostsActive",out var ahProp)&&ahProp.ValueKind==JsonValueKind.True&&code=="ALT_HOSTS_ACTIVE";
    if(!altVerified){
     softCode=null;
     string why=code??"HOSTS_CONFLICT";
     return R(HealthKind.Drift,NeedsManual,why,trigger,canFix:false,altHosts:true);
    }
    var altEntries=ParseAltHostsApplied(st.Output,fromStatus:true);
    if(altEntries.Count==0)altEntries=ParseAltHostsApplied(backup,fromStatus:false);
    if(altEntries.Count==0)return R(HealthKind.Unknown,Unknown,"ALT_HOSTS_WITHOUT_ENTRIES",trigger);
    var altScope=altEntries.Select(e=>e.Host).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    if(!TryOpenLiveSession(trigger,ct,out var altSession,out var altTimeout))return altTimeout;
    using(altSession)
    foreach(var (host,expectedIp) in altEntries){
     bool? tlsOk=null;
     try{tlsOk=await probe.VerifyAltHostTlsAsync(expectedIp,host,ct);}
     catch(NetworkAdmissionTimeoutException) when(!ct.IsCancellationRequested){softCode=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",trigger);}
     catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
     catch(OperationCanceledException){softCode=null;return R(HealthKind.Unknown,Unknown,"TLS_TIMEOUT",trigger);}
     catch{tlsOk=false;}
     ct.ThrowIfCancellationRequested();
     changed=ChangedContext(journal,trigger,backup,altHostsExpected:true);if(changed!=null)return changed;
     if(tlsOk==null){softCode=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",trigger);}
     if(tlsOk==false)return Soft(ProviderDown,"TLS verification failed for hosts entry "+host+" ("+expectedIp+")",trigger,journal,allowFix:false,altHosts:true,expectedBackup:backup,cause:"alt_tls_down");
     string[] sys;
     try{
      sys=await InAppliedScope(altScope,()=>probe.SystemHostsAnswers(host,ct))??Array.Empty<string>();
      var v6=await InAppliedScope(altScope,()=>probe.SystemIpv6(host,true,ct));
      if(v6==null)return R(HealthKind.Unknown,Unknown,"SYSTEM_AAAA_UNCONFIRMED",trigger);
      if(v6.Length>0)return Soft(ResolverMismatch,"Unpinned Windows AAAA for "+host,trigger,journal,allowFix:false,altHosts:true,expectedBackup:backup);
     }
     catch(NetworkAdmissionTimeoutException) when(!ct.IsCancellationRequested){softCode=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",trigger);}
     catch(OperationCanceledException) when(!ct.IsCancellationRequested){softCode=null;return R(HealthKind.Unknown,Unknown,"SYSTEM_DNS_TIMEOUT",trigger);}
     catch(OperationCanceledException){throw;}
     catch{softCode=null;return R(HealthKind.Unknown,Unknown,"SYSTEM_DNS_PROBE_FAILED",trigger);}
     if(sys.Length==0||sys.Any(x=>!string.Equals(x,expectedIp,StringComparison.Ordinal))||sys.Any(x=>!Program.PublicIp(x))){
      return Soft(ResolverMismatch,"Windows resolver answer for "+host+" does not match pinned hosts IP "+expectedIp,trigger,journal,allowFix:false,altHosts:true,expectedBackup:backup);
     }
    }
    changed=ChangedContext(journal,trigger,backup,altHostsExpected:true);if(changed!=null)return changed;
    softCode=null;
    return R(HealthKind.Healthy,"ALT_HOSTS_ACTIVE",null,trigger,canFix:false,altHosts:true);
   }

   string stateStr=status.TryGetProperty("State",out var sp)?sp.GetString():null;
   bool active=status.TryGetProperty("Active",out var a)&&a.ValueKind==JsonValueKind.True&&(stateStr=="DNS active"||stateStr=="Partial active");
   if(!active) {
    softCode=null;
    string why=code??"UNKNOWN";
    string token=CodeTable.TokenOf(why);   // the engine says "CODE: explanation"
    if(ManualCodes.Contains(token))return R(HealthKind.Drift,NeedsManual,why,trigger);
    return R(HealthKind.Drift,token=="NRPT_NOT_EFFECTIVE"?ResolverMismatch:DriftRules,why,trigger,true);
   }
   if(status.TryGetProperty("UpgradeAvailable",out var ua)&&ua.ValueKind==JsonValueKind.True){
    softCode=null;
    return R(HealthKind.Drift,DriftRules,"PARTIAL_UPGRADE_AVAILABLE",trigger,true);
   }

   var servers=status.TryGetProperty("Servers",out var sv)&&sv.ValueKind==JsonValueKind.Array?sv.EnumerateArray().Select(x=>x.GetString()).Where(x=>!string.IsNullOrEmpty(x)).ToArray():new string[0];
   var activeTargets=status.TryGetProperty("Targets",out var tg)&&tg.ValueKind==JsonValueKind.Array?tg.EnumerateArray().Select(x=>x.GetString()).Where(x=>!string.IsNullOrEmpty(x)).ToArray():new string[0];
   var appliedTargets=status.TryGetProperty("AppliedTargets",out var atg)&&atg.ValueKind==JsonValueKind.Array?atg.EnumerateArray().Select(x=>x.GetString()).Where(x=>!string.IsNullOrEmpty(x)).ToArray():new string[0];
   var skippedTargets=status.TryGetProperty("SkippedTargets",out var stg)&&stg.ValueKind==JsonValueKind.Array?stg.EnumerateArray().Select(x=>x.GetString()).Where(x=>!string.IsNullOrEmpty(x)).ToArray():new string[0];
   var narrowerTargets=status.TryGetProperty("NarrowerForeignTargets",out var ntg)&&ntg.ValueKind==JsonValueKind.Array?ntg.EnumerateArray().Select(x=>x.GetString()).Where(x=>!string.IsNullOrEmpty(x)).ToArray():new string[0];
   string template=status.TryGetProperty("Template",out var tp)&&tp.ValueKind==JsonValueKind.String?tp.GetString():null;
   bool plainMode=status.TryGetProperty("Protocol",out var pr)&&pr.ValueKind==JsonValueKind.String&&string.Equals(pr.GetString(),"Plain DNS",StringComparison.OrdinalIgnoreCase);
   if(servers.Length==0||(!plainMode&&string.IsNullOrEmpty(template)))return R(HealthKind.Unknown,Unknown,"STATUS_WITHOUT_ADDRESSES",trigger);
   var probeTargets=(stateStr=="Partial active"&&appliedTargets.Length>0)?appliedTargets:activeTargets;
   var scopeTargets=activeTargets.Length>0?activeTargets:probeTargets;
   ProviderProbe pp=null;
   try{
    pp=await InAppliedScope(scopeTargets,()=>probe.Provider(servers,template,plainMode,ct));
   }catch(NetworkAdmissionTimeoutException) when(!ct.IsCancellationRequested){softCode=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",trigger);}
   catch(OperationCanceledException){throw;}catch{pp=null;}
   ct.ThrowIfCancellationRequested();
   changed=ChangedContext(journal,trigger);if(changed!=null)return changed;
   if(pp!=null&&pp.ContextStale){softCode=null;softCause=null;return R(HealthKind.Unknown,Unknown,"ACTIVE_CONFIGURATION_CHANGED",trigger);}
   if(pp!=null&&!plainMode&&!string.IsNullOrEmpty(pp.Template)&&!DohTemplatePolicy.AreEqual(pp.Template,template)){softCode=null;softCause=null;return R(HealthKind.Unknown,Unknown,"PROVIDER_ENDPOINT_MISMATCH",trigger);}
   if(pp!=null&&pp.Incomplete){softCode=null;softCause=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",trigger);}
   if(pp!=null&&ProxyBlocked(pp))return Soft(ProviderDown,"HTTP_REFUSAL: Google /sorry or HTTP 429",trigger,journal,allowFix:false,cause:"http_refusal");
   if(pp!=null&&(pp.Validated==null||pp.Validated.Length==0)&&HasHttpRefusalDetail(pp))return Soft(ProviderDown,"HTTP_REFUSAL: upstream HTTP refusal",trigger,journal,allowFix:false,cause:"http_refusal");
   if(pp==null||pp.Validated==null||pp.Validated.Length==0)return Soft(ProviderDown,plainMode?"no active address passed Plain DNS + TLS":"no active address passed DoH + TLS",trigger,journal,allowFix:true,cause:"full_provider_down");
   var checkHosts=UnshadowedProbeHosts(probeTargets,skippedTargets,narrowerTargets,o.Targets);
   if(checkHosts.Length==0){softCode=null;return R(HealthKind.Unknown,Unknown,"NO_UNSHADOWED_TARGETS",trigger);}
   ProviderProbe freshPp=null;
   var expectedPools=new Dictionary<string,HashSet<string>>(StringComparer.OrdinalIgnoreCase);
   foreach(var kv in pp.Answers)expectedPools[kv.Key]=new HashSet<string>(kv.Value??Array.Empty<string>(),StringComparer.Ordinal);
   if(!TryOpenLiveSession(trigger,ct,out var netSession,out var netTimeout))return netTimeout;
   using(netSession)
   foreach(string host in checkHosts) {
    string[] sys;try{sys=await InAppliedScope(scopeTargets,()=>probe.SystemAnswers(host,ct))??new string[0];}catch(NetworkAdmissionTimeoutException) when(!ct.IsCancellationRequested){softCode=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",trigger);}catch(OperationCanceledException) when(!ct.IsCancellationRequested){softCode=null;return R(HealthKind.Unknown,Unknown,"SYSTEM_DNS_TIMEOUT",trigger);}catch(OperationCanceledException){throw;}catch{softCode=null;return R(HealthKind.Unknown,Unknown,"SYSTEM_DNS_PROBE_FAILED",trigger);}
    string[] sys6;
    try{sys6=await InAppliedScope(scopeTargets,()=>probe.SystemIpv6(host,false,ct));}
    catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
    catch{sys6=null;}
    changed=ChangedContext(journal,trigger);if(changed!=null)return changed;
    if(sys6==null){softCode=null;return R(HealthKind.Unknown,Unknown,"SYSTEM_AAAA_UNCONFIRMED",trigger);}
    var expected6=ExpectedIpv6For(pp,host);
    if(!MatchesIpv6(sys6,expected6))return Soft(ResolverMismatch,"Windows AAAA outside the validated pool for "+host,trigger,journal);
    if(!expectedPools.TryGetValue(host,out var pool)){pool=new HashSet<string>(StringComparer.Ordinal);expectedPools[host]=pool;}
    if(sys.Length==0)return Soft(ResolverMismatch,"Windows resolver answer for "+host+" is empty",trigger,journal);
    if(sys.Any(x=>!pool.Contains(x))) {
     if(sys.Any(x=>!System.Net.IPAddress.TryParse(x,out var sip)||sip.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetwork||!AddressPolicy.ProtectedDestination(x)))return Soft(ResolverMismatch,"Windows resolver answer for "+host+" is non-public or non-IPv4",trigger,journal);
     if(freshPp==null) {
      try{freshPp=await InAppliedScope(scopeTargets,()=>probe.Provider(servers,template,plainMode,ct));}
      catch(NetworkAdmissionTimeoutException) when(!ct.IsCancellationRequested){softCode=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",trigger);}
      catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
      catch{freshPp=null;}
      ct.ThrowIfCancellationRequested();
      changed=ChangedContext(journal,trigger);if(changed!=null)return changed;
      if(freshPp!=null&&freshPp.ContextStale){softCode=null;softCause=null;return R(HealthKind.Unknown,Unknown,"ACTIVE_CONFIGURATION_CHANGED",trigger);}
      if(freshPp!=null&&!plainMode&&!string.IsNullOrEmpty(freshPp.Template)&&!DohTemplatePolicy.AreEqual(freshPp.Template,template)){softCode=null;softCause=null;return R(HealthKind.Unknown,Unknown,"PROVIDER_ENDPOINT_MISMATCH",trigger);}
      if(freshPp!=null&&freshPp.Incomplete){softCode=null;softCause=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",trigger);}
      if(freshPp!=null&&ProxyBlocked(freshPp))return Soft(ProviderDown,"HTTP_REFUSAL: Google /sorry or HTTP 429",trigger,journal,allowFix:false,cause:"http_refusal");
      if(freshPp?.Validated?.Length>0&&freshPp.Answers!=null){
       foreach(var fkv in freshPp.Answers){
        if(!expectedPools.TryGetValue(fkv.Key,out var fp)){fp=new HashSet<string>(StringComparer.Ordinal);expectedPools[fkv.Key]=fp;}
        if(fkv.Value!=null)foreach(var ip in fkv.Value)if(!string.IsNullOrWhiteSpace(ip))fp.Add(ip);
       }
      }
     }
     if(sys.All(x=>pool.Contains(x)))continue;
     // Rotating SNI pool: if provider proxies this host (non-Google pool) and Windows returned another public non-Google IP,
     // confirm every unseen IP via TLS 443 certificate validation for this host before declaring mismatch.
     if(pool.Count>0&&!pool.Any(Wire.IsDirectGoogleIpv4)&&sys.All(x=>!Wire.IsDirectGoogleIpv4(x))) {
      var unseen=sys.Where(x=>!pool.Contains(x)).Distinct(StringComparer.Ordinal).ToArray();
      bool allTlsOk=unseen.Length>0;
      foreach(string ip in unseen){
       bool? tlsOk;
       try{tlsOk=await probe.VerifyAltHostTlsAsync(ip,host,ct);}
       catch(NetworkAdmissionTimeoutException) when(!ct.IsCancellationRequested){softCode=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",trigger);}
       catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
       catch{tlsOk=false;}
       if(tlsOk==null){softCode=null;return R(HealthKind.Unknown,Unknown,"NETWORK_ADMISSION_TIMEOUT",trigger);}
       if(tlsOk!=true){allTlsOk=false;break;}
      }
      if(allTlsOk){foreach(string ip in unseen)pool.Add(ip);continue;}
     }
     return Soft(ResolverMismatch,"Windows resolver answer for "+host+" is not from the provider",trigger,journal);
    }
   }
   changed=ChangedContext(journal,trigger);if(changed!=null)return changed;
   softCode=null;softCause=null;return R(HealthKind.Healthy,Ok,null,trigger);
  }

  // Network-dependent failures are confirmed by one more check a minute later before they are reported as drift (waking up, Wi-Fi reconnecting).
  // Separate causes (HTTP refusal, Light check, full provider down, resolver mismatch, alt-hosts TLS) never accumulate into each other's confirmation.
  HealthReport Soft(string code,string detail,HealthTrigger t,string journal,bool allowFix=true,bool altHosts=false,string expectedBackup=null,string cause=null) {
   var changed=ChangedContext(journal,t,expectedBackup,altHosts);if(changed!=null)return changed;
   string contextKey=altHosts?(expectedBackup??journal):journal;
   if(!string.Equals(softJournal,contextKey,StringComparison.Ordinal)){softCode=null;softCause=null;}
   softJournal=contextKey;
   string effectiveCause=cause??(t==HealthTrigger.Light?"light_"+code:code);
   // ResolverMismatch, HTTP refusal, and AltHosts mode are not auto-repairable via NRPT -Repair.
   if(softCode==code&&string.Equals(softCause,effectiveCause,StringComparison.Ordinal)){
    softCode=null;softCause=null;
    bool canFix=allowFix&&code==ProviderDown&&effectiveCause!="http_refusal";
    return R(HealthKind.Drift,code,detail,t,canFix,altHosts);
   }
   softCode=code;softCause=effectiveCause;return R(HealthKind.Suspect,code,detail,t,altHosts:altHosts);
  }

  // The live probe: unelevated, read-only. CIM only through the engine's status with the short deadline; DoH and resolver checks are plain network reads.
  public sealed class Live:IHealthProbe {
   public string Journal()=>Recovery.ReadJournal();
   public string ConflictBackup()=>Recovery.ReadConflictBackup();
   public async Task<bool?> VerifyAltHostTlsAsync(string ip,string host,CancellationToken ct){
    var tls=await Probing.TlsAsync(ip,443,host,5000,ct);
    if(tls.Error=="NETWORK_ADMISSION_TIMEOUT")return null;
    return tls.Ok;
   }
   public Task<(int Code,string Output)> Status(TimeSpan deadline,CancellationToken ct)=>Program.Engine("status",false,false,null,null,null,ct,deadline);
   public Task<ProviderProbe> Provider(string[] servers,string template,CancellationToken ct)=>Provider(servers,template,null,false,ct);
   public Task<ProviderProbe> Provider(string[] servers,string template,bool includePlain,CancellationToken ct)=>Provider(servers,template,null,includePlain,ct);
   public Task<ProviderProbe> Provider(string[] servers,string template,string[] targets,CancellationToken ct)=>Provider(servers,template,targets,false,ct);
   public async Task<ProviderProbe> Provider(string[] servers,string template,string[] targets,bool includePlain,CancellationToken ct) {
    return await InAppliedScope(targets,()=>ProviderCore(servers,template,includePlain,ct));
   }
   async Task<ProviderProbe> ProviderCore(string[] servers,string template,bool includePlain,CancellationToken ct) {
    string normTemplate=DohTemplatePolicy.Normalize(template);
    var res=new ProviderProbe{
     Template=normTemplate,
     ProfileId=ProfileCatalog.BuiltIn.Profiles.FirstOrDefault(p=>DohTemplatePolicy.AreEqual(p.Template,normTemplate))?.Id,
     Transport=includePlain?"Plain DNS":"DoH",
     ValidatedAnswersV6=new Dictionary<string,string[]>()
    };
    if(servers==null||servers.Length==0)return res;
    string beforeRev=EvidenceContext.NetworkRevision();
    bool Valid(Candidate c)=>(includePlain?c.PlainValidated:c.DohValidated)&&!c.ProxyRefused&&!c.ContextStale&&(string.IsNullOrEmpty(normTemplate)||string.IsNullOrEmpty(c.Template)||DohTemplatePolicy.AreEqual(c.Template,normTemplate));
    var cands=await Program.NetworkCandidates(servers,template,includePlain,ct);
    // One lost handshake must not count as a failed check: a provider that answers nothing is asked once more after a short pause.
    if(!cands.Any(Valid)){await Task.Delay(1500,ct);cands=await Program.NetworkCandidates(servers,template,includePlain,ct);}
    string afterRev=EvidenceContext.NetworkRevision();
    res.NetworkRevision=afterRev??beforeRev;
    if(!string.IsNullOrEmpty(beforeRev)&&!string.IsNullOrEmpty(afterRev)&&!string.Equals(beforeRev,afterRev,StringComparison.Ordinal)){
     res.ContextStale=true;
     res.Validated=Array.Empty<string>();
     return res;
    }
    var ok=cands.Where(Valid).ToArray();res.Validated=ok.Select(c=>c.Server).ToArray();
    res.Incomplete=cands.Any(c=>(c.Probes??Array.Empty<Reply>()).Any(p=>p.Code=="NETWORK_ADMISSION_TIMEOUT")||(c.TargetTls!=null&&c.TargetTls.Values.Any(t=>t=="NETWORK_ADMISSION_TIMEOUT")));
    // G06: strictly use per-host TLS-verified addresses for BOTH A and AAAA so unverified siblings never count as healthy.
    foreach(string host in Program.Hosts)res.Answers[host]=ok.SelectMany(c=>SelectVerifiedAnswers(c,host)).Distinct(StringComparer.Ordinal).ToArray();
    foreach(string host in Program.Hosts){
     var v6=ok.SelectMany(c=>SelectVerifiedAnswersV6(c,host)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
     res.AnswersV6[host]=v6;
     res.ValidatedAnswersV6[host]=v6;
    }
    foreach(string host in Program.Hosts)res.TransportDetails[host]=string.Join("; ",cands.Select(c=>c.TargetTls!=null&&c.TargetTls.TryGetValue(host,out var tls)?tls:host==Program.Target?(includePlain&&!string.IsNullOrEmpty(c.PlainTls)?c.PlainTls:c.DohTls):null).Where(x=>!string.IsNullOrEmpty(x)).Distinct());
    var extra=cands.SelectMany(c=>new[]{c.DohTlsV6,includePlain?c.PlainTls:null}).Where(t=>!string.IsNullOrEmpty(t)).Distinct().ToArray();
    if(extra.Length>0)res.TransportDetails["additional"]=string.Join("; ",extra);
    return res;
   }
   public async Task<string[]> SystemAnswers(string host,CancellationToken ct) {
    ct.ThrowIfCancellationRequested();
    using var doc=JsonDocument.Parse(JsonSerializer.Serialize(await Wire.SystemQueryAsync(host,1,ct)));
    return doc.RootElement.TryGetProperty("Addresses",out var ad)&&ad.ValueKind==JsonValueKind.Array?ad.EnumerateArray().Select(x=>x.GetString()).ToArray():Array.Empty<string>();
   }
   public async Task<string[]> SystemIpv6(string host,bool hostsAware,CancellationToken ct){
    var row=hostsAware?await Wire.SystemHostsQueryAsync(host,28,ct):await Wire.SystemQueryAsync(host,28,ct);
    using var doc=JsonDocument.Parse(JsonSerializer.Serialize(row));
    var root=doc.RootElement;
    if(!root.TryGetProperty("Code",out var code)||code.GetString() is not ("DNS_OK" or "WINDOWS_DNS_STATUS_9501"))return null;
    return root.TryGetProperty("Addresses",out var a)&&a.ValueKind==JsonValueKind.Array?a.EnumerateArray().Select(x=>x.GetString()).ToArray():null;
   }
   public async Task<string[]> SystemHostsAnswers(string host,CancellationToken ct) {
    ct.ThrowIfCancellationRequested();
    using var doc=JsonDocument.Parse(JsonSerializer.Serialize(await Wire.SystemHostsQueryAsync(host,1,ct)));
    return doc.RootElement.TryGetProperty("Addresses",out var ad)&&ad.ValueKind==JsonValueKind.Array?ad.EnumerateArray().Select(x=>x.GetString()).ToArray():Array.Empty<string>();
   }
  }
 }
}
