using System;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Net.NetworkInformation;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 // Doctor: answers «on which layer is the problem», not «here is a log». Evaluate is pure: it reads only DoctorInput, so every layer is testable with fixtures.
 public enum DoctorLevel { Ok, Warning, Fail, Skipped }

 public sealed class DoctorLayer {
  public string Id;public DoctorLevel Level;public string Summary;public string Detail;public Observation Observation;
 }

 public sealed class DoctorReport {
  public DoctorLayer[] Layers=new DoctorLayer[0];
  public string FirstFailedId;   // the first layer in order that failed, null when none did
  public string Verdict;         // The reducer's bounded conclusion; incomplete evidence never implies application readiness.
  public string LayerSummary;    // Explicit L1..L5 health projection; L5 application semantics always remain UNVERIFIED.
  public DateTime Utc;
  public string ContextRevision;public Observation[] Observations=Array.Empty<Observation>();
  public ReadinessResult Readiness=new ReadinessResult{State=ReadinessState.Unknown,Reason="MISSING_OBSERVATIONS"};
  public bool HasWarnings=>Layers.Any(l=>l.Level==DoctorLevel.Warning)||Observations.Any(o=>o.Layer=="http"&&Doctor.IsHttpRefusal(o.Reason));
  public int ExitCode=>Readiness.State==ReadinessState.Failed?1:Readiness.State==ReadinessState.Off||Readiness.State==ReadinessState.LikelyReady?0:2;
  // O1-02: Doctor layers in the shared snapshot vocabulary. Skipped (no evidence) is Unknown,
   // never a pass; Warning stays Degraded rather than Verified.
   public LayerVerification[] ToVerificationLayers(DateTimeOffset now)=>Layers.Select(l=>new LayerVerification(l.Id,
    l.Level==DoctorLevel.Ok?VerificationState.Verified:l.Level==DoctorLevel.Warning?VerificationState.Degraded:l.Level==DoctorLevel.Fail?VerificationState.Blocked:VerificationState.Unknown,
    "",null,now)).ToArray();
   public StatusProjection SnapshotProjection(){
    string rev=string.IsNullOrWhiteSpace(ContextRevision)?"unknown":ContextRevision;
    var ctx=new SnapshotContext("doctor",rev,rev,0,null,Utc==default?DateTimeOffset.UtcNow:new DateTimeOffset(Utc,TimeSpan.Zero));
    bool journalFailed=Layers.Any(l=>l.Id=="journal"&&l.Level==DoctorLevel.Fail);
    var snap=new StateSnapshot(ctx,
     Readiness.State==ReadinessState.Off?ConfigurationState.Unconfigured:ConfigurationState.Ready,
     journalFailed?SystemChangesState.Drift:Readiness.State==ReadinessState.Off?SystemChangesState.NoOwnedChanges:SystemChangesState.Applied,
     ConnectionModeState.Uncertain,ClientState.Unknown,PatcherState.Unchecked,
     journalFailed?RecoveryState.Required:RecoveryState.None,
     BackgroundTaskState.Terminal,UpdateAreaState.Unknown,ToVerificationLayers(ctx.CapturedUtc));
    return StatusProjection.Project(snap,ctx,Layers.Select(l=>l.Id).ToArray());
   }
   public string ToJson(){
    var proj=SnapshotProjection();
    return JsonSerializer.Serialize(new{Verdict,LayerSummary,FirstFailedId,Utc,ContextRevision,Snapshot=new{proj.SemanticStage,Verdict=proj.Verdict.ToString(),proj.ReasonCode,proj.Configured,proj.Checking,proj.TransportVerified,proj.ClientResponded},
   Readiness=new{State=Readiness.State.ToString(),Completeness=Readiness.Completeness.ToString(),Readiness.Required,Readiness.Confirmed,Readiness.Missing,Readiness.Reason},
   Layers=Layers.Select(l=>new{l.Id,Level=l.Level.ToString(),l.Summary,l.Detail}).ToArray(),
   Observations=Observations.Select(o=>new{o.Id,o.Layer,o.Scope,o.ClientPath,o.Source,o.Method,o.ObservedUtc,o.ExpiresUtc,o.ContextRevision,Outcome=o.Outcome.ToString(),o.Reason,o.Critical}).ToArray()},Program.JsonOptions);
   }

  // Plain text for the clipboard and the support report: one line per layer, level as a word so it reads without colour.
  public string ToText() {
   var sb=new StringBuilder();
   sb.AppendLine(Verdict);
   sb.AppendLine(Readiness.State+" | "+Readiness.Confirmed+"/"+Readiness.Required+" | "+Utc.ToString("u"));
   if(!string.IsNullOrEmpty(LayerSummary))sb.AppendLine(LayerSummary);
   foreach(var l in Layers){
    sb.AppendLine("  ["+Doctor.Word(l.Level)+"] "+l.Id+": "+l.Summary);
    if(!string.IsNullOrWhiteSpace(l.Detail))sb.AppendLine("      "+l.Detail.Replace("\r\n","\n").Replace("\n","\n      "));
    if(l.Observation!=null){var o=l.Observation;sb.AppendLine("      "+o.Source+" | "+o.Method+" | "+o.ClientPath+" | "+o.ObservedUtc.ToString("u")+" .. "+o.ExpiresUtc.ToString("u"));}
   }
   foreach(var o in Observations.Where(o=>o.Layer=="http"))sb.AppendLine("  "+o.Id+": "+o.Reason+" | application semantics unknown");
   return sb.ToString();
  }
 }

 // Everything Evaluate reads. Filled from the live system by LiveDoctorProbe, or by hand in tests.
 public sealed class DoctorInput {
  public string ContextRevision;
  public bool ConfigurationKnown;
  public Dictionary<string,Observation> Observations=new Dictionary<string,Observation>(StringComparer.Ordinal);
  public bool? NetworkUp;                                   // null = not asked
  public string RetainedDoh;
  public string JournalPhase;                               // null = no journal (or a journal the program does not know)
  public CrashGuard.Kind Crash;                             // the Crash Guard decision for this start
  public bool BridgeOn;                                     // the bridge is configured: the journal says Active (or the engine reports it active)
  public bool RulesOk;                                      // the engine reports the bridge in effect (Active and «DNS active» or «Partial active»)
  public bool PartialBridge;
  public bool UpgradeAvailable;
  public string[] AppliedTargets=new string[0];
  public string[] SkippedTargets=new string[0];
  public string[] NarrowerForeignTargets=new string[0];
  public int StaleAgdnsCount;
  public string EngineCode;                                 // the engine's status Code, null when none was given
  public string EngineReason;                               // set when the engine did not answer (e.g. WMI_NOT_RESPONDING): rules, conflicts and answers are then Skipped
  public string[] ForeignConflicts=new string[0];           // NRPT policies for the protected hosts that are not ours
  public bool AgUnlockerMarker;
  public LocalPort53.Holder[] Port53=new LocalPort53.Holder[0];
  public string[] Servers=new string[0];                    // the bridge's addresses (from the engine status)
  public string Template;                                   // the bridge's DoH template
  public string[] Targets=new string[0];                    // the protected hosts
  public ProviderProbe Provider;                            // null = the provider was not probed
  public bool? SystemAnswersMatch;                          // IPv4 answers through Windows, compared with the provider
  public bool? TlsOk;                                       // null = no separate TLS result (the provider probe covers DoH and TLS together)
  public string TlsFailureClass;                            // O2-04: certificate | certificate-revoked | timeout | tls — set from the measured TlsInfo
  public PatchInventoryEntry[] PatchInventory;              // O3-06: shallow patcher inventory (null = not measured)
  public PatchTargetStatus[] PatchStatuses;                 // 1.2.5 T6: deep rule diagnostics (null = not measured)
  public string[] PatchBackupInstallIds=new string[0];      // O3-06: installs with a vault original present
  public string[] VpnAdapters=new string[0];
  public string SystemProxy;
  public bool AltHostsActive;
  public bool PlainDns;
  public bool? DohSupported;
  public bool? DnsClientServiceRunning;
  public bool FirewallBlocked;
  public bool DeadLocalProxy;
  public bool AgUnlockerLoopback;
  public bool DeadIdeProxy;
  public bool ZapretUnexcluded;
  public bool AmneziaKillSwitch;
  internal ConflictResolver.ServiceRunState? DnsClientServiceState;
  public string[] NetworkSignals=Array.Empty<string>();
  public string[] ProviderRoutes=Array.Empty<string>();
  public string[] BrowsersWithSecureDns=new string[0];
  public string[] BrowsersWithBuiltInVpn=Array.Empty<string>();
  public bool BrowserInjectNeedsAttention;
  public bool BrowserRouteUnknown;
  public string[] BrowserInjectApplied=Array.Empty<string>();
  public string[] BrowserInjectPendingRestart=Array.Empty<string>();
  public string BrowserGoogleZonesDetail;
  public string[] Ipv6LeakHosts=Array.Empty<string>();
  public string AntigravityEndpointWarning;
  public string[] StaleAntigravityProcesses=Array.Empty<string>();
 }

 public interface IDoctorProbe {
  Task<DoctorInput> CollectAsync(CancellationToken ct);
 }

 public static class Doctor {
  public const string IdNetwork="network",IdJournal="journal",IdRules="rules",IdConflicts="conflicts",IdPort53="port53",IdProvider="provider",IdAnswers="answers",IdTls="tls",IdVpn="vpn",IdBrowser="browser",IdPatcher="patcher";

  public static string Word(DoctorLevel l)=>l==DoctorLevel.Ok?L.T("ОК"):l==DoctorLevel.Warning?L.T("Внимание"):l==DoctorLevel.Fail?L.T("Сбой"):L.T("Пропущено");

  static DoctorLayer Layer(string id,DoctorLevel level,string summary,string detail=null)=>new DoctorLayer{Id=id,Level=level,Summary=summary,Detail=detail};
  static DoctorLayer Skip(string id,string why,string detail=null)=>Layer(id,DoctorLevel.Skipped,why,detail);
  static string EngineSilent=>L.T("Windows не ответил, проверка пропущена");
  static string BridgeOff=>L.T("Мост выключен, проверка пропущена");
  internal static string AgUnlockerMarkerText=>L.En?"The rule is tagged AG_UNLOCKER_NRPT_V2 (associated with AG Unlocker).":"У правила есть метка AG_UNLOCKER_NRPT_V2 (связана с AG Unlocker).";

  // The ten layers in their fixed order. Pure: no clock, no system call.
  public static DoctorReport Evaluate(DoctorInput i,DateTime utc) {
   if(i==null)throw new ArgumentNullException(nameof(i));
   var layers=new List<DoctorLayer>();
   bool bridge=i.BridgeOn;
   bool engineSilent=!string.IsNullOrEmpty(i.EngineReason);
   string phase=i.JournalPhase;

   // network: without an adapter that is up nothing below means anything.
   layers.Add(i.NetworkUp==null?Skip(IdNetwork,L.T("Сеть не проверялась"))
     :i.NetworkUp.Value?Layer(IdNetwork,DoctorLevel.Ok,L.T("Сеть есть"))
     :Layer(IdNetwork,DoctorLevel.Fail,L.T("Сети нет: ни один адаптер не подключён")));

   // journal: an interrupted change (a crash in the middle of Apply or Restore) is a failure; the Restore button fixes it.
   bool interrupted=i.Crash==CrashGuard.Kind.InterruptedChange||phase=="Applying"||phase=="Restoring"||phase=="Failed";
   layers.Add(interrupted?Layer(IdJournal,DoctorLevel.Fail,L.T("Прерванное изменение: нажмите «Восстановить»"),L.T("Журнал: ")+(phase??L.T("нет"))+(i.Crash==CrashGuard.Kind.InterruptedChange?L.T(", предыдущий запуск не завершился"):""))
     :Layer(IdJournal,DoctorLevel.Ok,bridge?L.T("Мост активен, журнал в порядке"):L.T("Журнал в порядке")));

   // rules: our own NRPT policies are in place and in effect.
   string win10Note=i.DohSupported==false?L.T("Windows 10: встроенный DoH недоступен; используется совместимый режим NRPT/hosts"):null;
   string rulesDetail=string.IsNullOrEmpty(win10Note)?i.EngineCode:string.IsNullOrEmpty(i.EngineCode)?win10Note:i.EngineCode+" | "+win10Note;
   layers.Add(!bridge?Skip(IdRules,BridgeOff,win10Note)
     :engineSilent?Skip(IdRules,EngineSilent,win10Note)
     :i.AltHostsActive?Layer(IdRules,DoctorLevel.Warning,L.T("Активен запасной режим hosts (NRPT не используется)"),rulesDetail)
     :!i.RulesOk?Layer(IdRules,DoctorLevel.Fail,L.T("Свои правила NRPT отсутствуют или не действуют"),rulesDetail)
     :i.PartialBridge?Layer(IdRules,DoctorLevel.Warning,L.F("Мост активен частично ({0} из {1} целей)",i.AppliedTargets.Length,Math.Max(1,i.Targets.Length)),rulesDetail)
     :Layer(IdRules,DoctorLevel.Ok,L.T("Свои правила NRPT на месте"),win10Note));

   // conflicts: somebody else's policy for the same hosts takes the answer away from us.
   string staleText=i.StaleAgdnsCount>0?L.F("Устаревшие правила AGDNS: {0}",i.StaleAgdnsCount):null;
   bool dnsSvcStopped=i.DnsClientServiceRunning==false||i.DnsClientServiceState==ConflictResolver.ServiceRunState.Stopped;
   string dnsSvcUnknownNote=i.DnsClientServiceState==ConflictResolver.ServiceRunState.Unknown&&!dnsSvcStopped?L.T("Состояние службы Dnscache неизвестно"):null;
   string conflictDetail=string.Join(" | ",new[]{dnsSvcStopped?L.T("Служба DNS-клиента (Dnscache) остановлена"):dnsSvcUnknownNote,string.Join(", ",i.ForeignConflicts),i.AgUnlockerMarker?AgUnlockerMarkerText:null,staleText,i.FirewallBlocked?L.T("Блокировка Windows Firewall"):null,i.DeadLocalProxy?L.T("Неработающий локальный прокси"):null,i.AgUnlockerLoopback?L.T("AG Unlocker (ag_dns.exe) слушает 127.65.71.x:443"):null,i.DeadIdeProxy?L.T("Неработающий прокси/URL в настройках Antigravity"):null,i.AmneziaKillSwitch?L.T("Активен строгий Kill Switch AmneziaVPN"):null,i.ZapretUnexcluded?L.T("Zapret без исключений DoH/HTTPS"):null}.Where(s=>!string.IsNullOrEmpty(s)));
   bool localBlocking=dnsSvcStopped||i.FirewallBlocked||i.DeadLocalProxy||i.AmneziaKillSwitch||i.AgUnlockerLoopback||i.DeadIdeProxy;
   bool blockingConflict=localBlocking||i.EngineCode=="NRPT_CONFLICT"||i.EngineCode=="NRPT_GPO_CONFLICT"||i.EngineCode=="HOSTS_CONFLICT"||i.EngineCode=="NRPT_OR_HOSTS_CONFLICT"||i.EngineCode=="DNS_SERVICE_STOPPED";
   string blockingTitle=dnsSvcStopped?CodeTable.Lookup("DNS_SERVICE_STOPPED").Title
    :i.AmneziaKillSwitch?CodeTable.Lookup("VPN_KILLSWITCH_BLOCKING").Title
    :i.FirewallBlocked?CodeTable.Lookup("FIREWALL_BLOCKED").Title
    :(i.DeadLocalProxy||i.DeadIdeProxy)?CodeTable.Lookup("DEAD_LOCAL_PROXY").Title
    :i.AgUnlockerLoopback?L.T("Обнаружен перехват AG Unlocker")
    :CodeTable.Lookup(i.EngineCode).Title;
   layers.Add(engineSilent&&!localBlocking?Skip(IdConflicts,EngineSilent,conflictDetail)
     :blockingConflict?Layer(IdConflicts,DoctorLevel.Fail,blockingTitle,conflictDetail)
     :i.ForeignConflicts.Length>0||i.ZapretUnexcluded||i.StaleAgdnsCount>0?Layer(IdConflicts,DoctorLevel.Warning,i.ZapretUnexcluded?CodeTable.Lookup("ZAPRET_INTERFERENCE").Title:i.ForeignConflicts.Length>0?L.F("Чужие правила NRPT для тех же доменов: {0}",i.ForeignConflicts.Length):staleText,conflictDetail)
     :Layer(IdConflicts,DoctorLevel.Ok,L.T("Чужих правил нет"),dnsSvcUnknownNote));

   // port53: a foreign listener never fails the check; the bridge does not use port 53, but the listener can still intercept queries.
   layers.Add(i.Port53.Length>0?Layer(IdPort53,DoctorLevel.Warning,L.F("Порт 53 занят: {0}",LocalPort53.Describe(i.Port53)))
     :Layer(IdPort53,DoctorLevel.Ok,L.T("Порт 53 свободен")));

   // provider: the bridge's addresses answer over DoH and TLS right now.
   ProviderProbe p=i.Provider;
   bool providerContextMismatch=p!=null&&(p.ContextStale||(!i.PlainDns&&!string.IsNullOrEmpty(p.Template)&&!string.IsNullOrEmpty(i.Template)&&!DohTemplatePolicy.AreEqual(p.Template,i.Template)));
   string providerMismatchReason=p==null?null:p.ContextStale?"ACTIVE_CONFIGURATION_CHANGED":"PROVIDER_ENDPOINT_MISMATCH";
   string probeSkip=!bridge?BridgeOff:i.AltHostsActive?L.T("Запасной режим hosts (DoH не используется)"):p==null?L.T("Провайдер не проверялся"):providerContextMismatch?providerMismatchReason:null;
   string providerHttpDetail=p==null?null:string.Join("; ",p.TransportDetails.Where(kv=>IsHttpRefusal(kv.Value)).Select(kv=>kv.Key+": "+kv.Value));
   if(string.IsNullOrEmpty(providerHttpDetail))providerHttpDetail=null;
   int nonStdDohPort=NonStandardDohPort(i.Template,i.PlainDns);
   string nonStdPortNote=nonStdDohPort>0?L.F("Шаблон DoH использует нестандартный порт :{0}. Встроенный DNS-клиент Windows 11 может не выполнять автоапгрейд DoH на портах кроме 443 — при сбоях выберите профиль на порту 443.",nonStdDohPort):null;
   string providerDetail=string.Join("\n",new[]{providerHttpDetail,nonStdPortNote}.Where(s=>!string.IsNullOrWhiteSpace(s)));
   if(string.IsNullOrEmpty(providerDetail))providerDetail=null;
   layers.Add(probeSkip!=null?Skip(IdProvider,probeSkip,providerDetail)
     :p.Validated.Length==0?Layer(IdProvider,DoctorLevel.Fail,L.T("Ни один адрес провайдера не отвечает по DoH и TLS"),providerDetail)
     :p.Validated.Length<Math.Max(1,i.Servers.Length)?Layer(IdProvider,DoctorLevel.Warning,L.F("Отвечают {0} из {1} адресов провайдера",p.Validated.Length,Math.Max(1,i.Servers.Length)),providerDetail)
     :nonStdDohPort>0?Layer(IdProvider,DoctorLevel.Warning,L.F("Провайдер отвечает по DoH, но использует нестандартный порт :{0}",nonStdDohPort),providerDetail)
     :Layer(IdProvider,DoctorLevel.Ok,L.T("Провайдер отвечает по DoH и TLS"),providerDetail));

   // answers: the protected hosts get an answer from the bridge's addresses.
   // Suffix namespaces (e.g. .google.com) cannot be queried directly as hosts; they are noted separately instead of marking answers incomplete.
   var answerTargets=(i.PartialBridge&&i.AppliedTargets!=null&&i.AppliedTargets.Length>0)?i.AppliedTargets:i.Targets;
   var exactTargets=answerTargets.Where(t=>!ProfileCatalog.IsSuffix(t)).ToArray();
   var suffixTargets=answerTargets.Where(ProfileCatalog.IsSuffix).ToArray();
   var measured=p==null?new string[0]:exactTargets.Where(t=>p.Answers.ContainsKey(t)).ToArray();
   var unmeasured=p==null?new string[0]:exactTargets.Where(t=>!p.Answers.ContainsKey(t)).ToArray();
   bool answersMissing=measured.Any(t=>p.Answers[t]==null||p.Answers[t].Length==0);
   string suffixNote=suffixTargets.Length>0?L.T("Суффиксы NRPT (поимённо не проверяются): ")+string.Join(", ",suffixTargets):null;
   string notMeasured=unmeasured.Length>0?L.T("Не проверены: ")+string.Join(", ",unmeasured):suffixNote;
   bool suffixOnlyOk=exactTargets.Length==0&&suffixTargets.Length>0&&p!=null&&p.Answers.Count>0&&p.Answers.Values.All(v=>v!=null&&v.Length>0);
   string answersSkip=!bridge?BridgeOff:engineSilent?EngineSilent:(p==null&&!i.AltHostsActive?L.T("Провайдер не проверялся"):(!i.AltHostsActive&&providerContextMismatch?providerMismatchReason:null));
   var extraAnswerNotes=new List<string>();
   if(!string.IsNullOrEmpty(notMeasured))extraAnswerNotes.Add(notMeasured);
   if(i.Ipv6LeakHosts!=null&&i.Ipv6LeakHosts.Length>0)extraAnswerNotes.Add(L.T("Утечка IPv6 (AAAA) мимо IPv4-моста: ")+string.Join(", ",i.Ipv6LeakHosts));
   if(!string.IsNullOrEmpty(i.AntigravityEndpointWarning))extraAnswerNotes.Add(i.AntigravityEndpointWarning);
   if(i.StaleAntigravityProcesses!=null&&i.StaleAntigravityProcesses.Length>0)extraAnswerNotes.Add(L.T("Запущен до включения моста — перезапустите: ")+string.Join(", ",i.StaleAntigravityProcesses));
   string combinedAnswerDetail=extraAnswerNotes.Count>0?string.Join("\n",extraAnswerNotes):null;
   bool hasIpv6Leak=i.Ipv6LeakHosts!=null&&i.Ipv6LeakHosts.Length>0;
   bool hasEndpointWarn=!string.IsNullOrEmpty(i.AntigravityEndpointWarning);
   bool hasStaleProcs=i.StaleAntigravityProcesses!=null&&i.StaleAntigravityProcesses.Length>0;
   layers.Add(answersSkip!=null?Skip(IdAnswers,answersSkip)
     :i.SystemAnswersMatch==false?Layer(IdAnswers,DoctorLevel.Fail,L.T("Защищённые домены не получили ответа от адресов моста"),combinedAnswerDetail)
     :i.SystemAnswersMatch==null?Skip(IdAnswers,L.T("Защищённые домены не проверялись"))
     :(!i.AltHostsActive&&!suffixOnlyOk&&measured.Length>0&&(answersMissing||i.EngineCode=="NRPT_NOT_EFFECTIVE"))?Layer(IdAnswers,DoctorLevel.Fail,L.T("Защищённые домены не получили ответа от адресов моста"),combinedAnswerDetail)
     :(!i.AltHostsActive&&!suffixOnlyOk&&measured.Length==0)?Skip(IdAnswers,L.T("Защищённые домены не проверялись"))
     :(!i.AltHostsActive&&!suffixOnlyOk&&unmeasured.Length>0)?Layer(IdAnswers,DoctorLevel.Skipped,L.T("Часть защищённых доменов не проверена"),combinedAnswerDetail)
     :hasIpv6Leak?Layer(IdAnswers,DoctorLevel.Warning,L.T("Обнаружена утечка IPv6 (AAAA): клиенты могут обходить IPv4-мост"),combinedAnswerDetail)
     :hasEndpointWarn?Layer(IdAnswers,DoctorLevel.Warning,L.T("Часть доменов Antigravity идёт в обход моста или не проходит TLS"),combinedAnswerDetail)
     :hasStaleProcs?Layer(IdAnswers,DoctorLevel.Warning,L.T("Antigravity запущен до включения моста — перезапустите приложение"),combinedAnswerDetail)
     :i.AltHostsActive?Layer(IdAnswers,DoctorLevel.Ok,L.T("Запасной режим hosts отвечает для защищённых доменов"),combinedAnswerDetail)
     :suffixOnlyOk?Layer(IdAnswers,DoctorLevel.Ok,L.T("Контрольные домены суффиксов получают ответ"),suffixNote)
     :Layer(IdAnswers,DoctorLevel.Ok,L.T("Защищённые домены получают ответ"),combinedAnswerDetail));

   // tls: only when the probe measured it separately; otherwise the provider layer already says whether TLS works.
   layers.Add(!bridge?Skip(IdTls,BridgeOff)
     :i.TlsOk==null?Skip(IdTls,L.T("TLS проверяется вместе с провайдером"))
     :i.TlsOk.Value?Layer(IdTls,DoctorLevel.Ok,L.T("TLS к целевым доменам в порядке"))
     :i.TlsFailureClass=="certificate"?Layer(IdTls,DoctorLevel.Fail,L.T("TLS не проходит: ошибка сертификата"))
     :i.TlsFailureClass=="certificate-revoked"?Layer(IdTls,DoctorLevel.Fail,L.T("TLS не проходит: сертификат отозван"))
     :i.TlsFailureClass=="timeout"?Layer(IdTls,DoctorLevel.Fail,L.T("TLS не проходит: тайм-аут"))
     :Layer(IdTls,DoctorLevel.Fail,L.T("TLS к целевым доменам не проходит")));

   // vpn, proxy and browser: they may bypass the system resolver. Warnings, never failures: the bridge itself may still be fine.
   var signals=i.NetworkSignals.Concat(string.IsNullOrWhiteSpace(i.SystemProxy)?Array.Empty<string>():new[]{"WinINET proxy/PAC"}).ToArray();
   bool possibleInterference=i.VpnAdapters.Length>0||signals.Length>0;
   bool hasProxySignal=!string.IsNullOrWhiteSpace(i.SystemProxy)||signals.Any(s=>s.IndexOf("PROXY",StringComparison.OrdinalIgnoreCase)>=0||s.IndexOf("http.proxy",StringComparison.OrdinalIgnoreCase)>=0);
   string vpnSummary=possibleInterference
    ?(L.En?"VPN/TUN, proxy or network tools detected. Their effect on the bridge is unverified.":"Обнаружены VPN/TUN, прокси или сетевые инструменты. Их влияние на мост не проверено.")
    :(L.En?"No VPN/TUN, proxy or network tools detected by these checks.":"По этим проверкам VPN/TUN, прокси и сетевые инструменты не обнаружены.");
   string routeDetails=i.ProviderRoutes.Length==0
    ?(L.En?"No provider route was measured.":"Маршрут к провайдеру не проверен.")
    :(L.En?"Windows route selection (interface index) — ":"Выбор маршрута Windows (индекс интерфейса) — ")+string.Join(", ",i.ProviderRoutes);
   string proxyNote=hasProxySignal?("\n"+(L.En?"Note: AGDNS probes DNS/TLS directly (bypassing proxies), whereas Antigravity/Electron follows system proxy, PAC, and HTTP_PROXY/HTTPS_PROXY variables.":"Внимание: AGDNS проверяет DNS/TLS напрямую (в обход прокси), а Antigravity/Electron следует системному прокси, PAC и переменным HTTP_PROXY/HTTPS_PROXY.")):"";
   // The support report masks the first detail line that contains local adapter names.
   string vpnDetail=(i.VpnAdapters.Length>0?string.Join(", ",i.VpnAdapters):"—")+"\n"+string.Join(" | ",signals.Append(routeDetails))+proxyNote;
   layers.Add(Layer(IdVpn,possibleInterference?DoctorLevel.Warning:DoctorLevel.Ok,vpnSummary,vpnDetail));
   bool hasGeminiTarget=Program.HasGemini(i.Targets)||(i.Targets!=null&&i.Targets.Any(t=>string.Equals(t,"gemini.google.com",StringComparison.OrdinalIgnoreCase)));
   string browserSkipDetail=(bridge&&(Program.HasGoogle(i.Targets)||hasGeminiTarget))
    ?L.T("Если Gemini в браузере открывается нестабильно: Chrome/Edge могут держать кэш DNS или HTTP/3 (QUIC UDP/443). Закройте все окна браузера или сбросьте chrome://net-internals/#dns и #sockets.")
     +(hasGeminiTarget&&!Program.HasGoogle(i.Targets)
      ?"\n"+L.T("При предупреждении Google о подозрительном трафике (разные IP на /sorry): gemini.google.com идёт через мост, а www.google.com — напрямую. Включите «Браузер» или смените DNS-профиль.")
      :"\n"+L.T("Если Google показывает проверку /sorry с двумя разными IP, общий IP-адрес посредника ограничен со стороны Google или www.google.com идёт напрямую — выберите другой DNS-профиль."))
     +(string.IsNullOrWhiteSpace(i.BrowserGoogleZonesDetail)?"":"\n"+i.BrowserGoogleZonesDetail)
    :i.BrowserGoogleZonesDetail;
   string JoinBrowserDetail(string head)=>string.IsNullOrWhiteSpace(head)?browserSkipDetail:(string.IsNullOrWhiteSpace(browserSkipDetail)?head:head+"\n"+browserSkipDetail);
   var vpnBrowsers=i.BrowsersWithBuiltInVpn??Array.Empty<string>();
   var injApplied=i.BrowserInjectApplied??Array.Empty<string>();
   var injRestart=i.BrowserInjectPendingRestart??Array.Empty<string>();
   if(vpnBrowsers.Length>0){
    layers.Add(Layer(IdBrowser,DoctorLevel.Warning,L.T("Включён встроенный VPN браузера: трафик идёт в обход моста"),JoinBrowserDetail(string.Join(", ",vpnBrowsers))));
   }else if(i.BrowsersWithSecureDns.Length>0){
    layers.Add(Layer(IdBrowser,DoctorLevel.Warning,L.T("Secure DNS включён в браузере: браузер может обходить мост"),JoinBrowserDetail(string.Join(", ",i.BrowsersWithSecureDns))));
   }else if(injRestart.Length>0){
    layers.Add(Layer(IdBrowser,DoctorLevel.Warning,L.T("Политика браузера применена, но требуется перезапуск браузера"),JoinBrowserDetail(string.Join(", ",injRestart))));
   }else if(i.BrowserInjectNeedsAttention){
    layers.Add(Layer(IdBrowser,DoctorLevel.Warning,L.En?"Browser policy or backup could not be verified":"Не удалось подтвердить политику браузера или резервную копию",browserSkipDetail));
   }else if(i.BrowserRouteUnknown){
    layers.Add(Layer(IdBrowser,DoctorLevel.Warning,L.En?"Browser DNS unconfirmed. Check Secure DNS and VPN.":"DNS браузера не подтверждён. Проверьте Secure DNS и VPN.",browserSkipDetail));
   }else if(injApplied.Length>0){
    layers.Add(Layer(IdBrowser,DoctorLevel.Ok,L.T("Политика браузера AGDNS активна; обход Secure DNS не обнаружен"),JoinBrowserDetail(string.Join(", ",injApplied))));
   }else{
    layers.Add(Skip(IdBrowser,L.T("Обход через Secure DNS не подтверждён; запрос браузера не проверен"),browserSkipDetail));
   }

   // patcher (O3-06): shallow inventory + vault-original availability, with the same InstallId
    // the CLI scan and support report print. Unmeasured is Skipped, never a bridge failure.
    if(i.PatchInventory==null)layers.Add(Skip(IdPatcher,L.T("Патчер не проверялся")));
    else{
     var foundPatcher=i.PatchInventory.Where(e=>e.Path!=null).ToArray();
     var backupIds=new HashSet<string>(i.PatchBackupInstallIds??Array.Empty<string>(),StringComparer.OrdinalIgnoreCase);
     var withBackup=foundPatcher.Where(e=>e.InstallId!=null&&backupIds.Contains(e.InstallId)).ToArray();
     string patcherDetail=string.Join(", ",foundPatcher.Select(e=>e.TargetId+"["+(e.InstallId??"?")+"] "+(e.Origin??"?")+" v="+(e.Version??"?")));
     if(i.PatchStatuses!=null&&i.PatchStatuses.Length>0){
      var diagLines=i.PatchStatuses.Where(s=>s!=null).Select(s=>{
       string kind=PatchTargetCatalog.Get(s.TargetId).IsElectronJs?"JS":"PE";
       string rules=string.Join("; ",s.AvailableRules.Select(r=>r.RuleId+":"+(r.Compatible?"compatible":"not-selected")+":"+(r.CompatibilityNote??"")));
       return s.TargetId+" type="+kind+" size="+s.FileSize+" source="+(string.IsNullOrWhiteSpace(s.VersionSource)?"none":s.VersionSource)+" version="+(string.IsNullOrWhiteSpace(s.Version)?"?":s.Version)+" state="+s.State+" why="+s.ReasonCode+":"+L.Swap(s.Message??"",L.En)+(string.IsNullOrWhiteSpace(rules)?"":" rules=["+rules+"]");
      });
      string deepDetail=string.Join("\n",diagLines);
      var nonNullStatuses=i.PatchStatuses.Where(s=>s!=null).ToArray();
      var worstSev=nonNullStatuses.Length==0?PatchSeverity.Ok:nonNullStatuses.Max(PatcherMessages.StatusSeverity);
      var partial=nonNullStatuses.Where(s=>s.ReasonCode==PatcherCodes.PartialPatchDetected&&(s.CanRestore||s.HasRestorableAdditionalCopy)).ToArray();
      var recovery=nonNullStatuses.Where(s=>s.State==PatchState.RecoveryNeeded||s.ReasonCode==PatcherCodes.PendingOperationUnresolved||(!s.IsCustomPath&&!s.AdditionalCopies.IsDefaultOrEmpty&&s.AdditionalCopies.Any(c=>c!=null&&c.State==PatchState.RecoveryNeeded))).ToArray();
      var stale=nonNullStatuses.Where(s=>s.State==PatchState.StaleAfterUpdate||(!s.IsCustomPath&&!s.AdditionalCopies.IsDefaultOrEmpty&&s.AdditionalCopies.Any(c=>c!=null&&c.State==PatchState.StaleAfterUpdate))).ToArray();
      var extPatch=nonNullStatuses.Where(s=>s.State==PatchState.ExternalPatch||(!s.IsCustomPath&&!s.AdditionalCopies.IsDefaultOrEmpty&&s.AdditionalCopies.Any(c=>c!=null&&c.State==PatchState.ExternalPatch))).ToArray();
      var partialApplied=nonNullStatuses.Where(s=>s.State==PatchState.PartialPatched||(!s.IsCustomPath&&!s.AdditionalCopies.IsDefaultOrEmpty&&s.AdditionalCopies.Any(c=>c!=null&&c.State==PatchState.PartialPatched))).ToArray();
      var unsupported=nonNullStatuses.Where(s=>s.State==PatchState.IncompatibleVersion||(!s.IsCustomPath&&!s.AdditionalCopies.IsDefaultOrEmpty&&s.AdditionalCopies.Any(c=>c!=null&&c.State==PatchState.IncompatibleVersion))).ToArray();
      // A1 / B3: keep IdPatcher as Warning (never a DNS bridge failure, per O3-06/T5) while surfacing the worst status and action.
      if(partial.Length>0)
       layers.Add(Layer(IdPatcher,DoctorLevel.Warning,L.T("Обнаружен частичный патч: нажмите «Восстановить частичный патч» на вкладке «Патч» или выполните --patcher-restore."),deepDetail));
      else if(recovery.Length>0||worstSev==PatchSeverity.Fail)
       layers.Add(Layer(IdPatcher,DoctorLevel.Warning,L.T("Патчер: требуется восстановление — откройте вкладку «Патч» и нажмите «Восстановить» или выполните --patcher-restore."),deepDetail));
      else if(stale.Length>0)
       layers.Add(Layer(IdPatcher,DoctorLevel.Warning,L.T("Патчер: приложение обновилось после патча — откройте вкладку «Патч» и нажмите «Пересканировать сборку»."),deepDetail));
      else if(extPatch.Length>0)
       layers.Add(Layer(IdPatcher,DoctorLevel.Warning,L.T("Патчер: обнаружено внешнее изменение файла — проверьте установку на вкладке «Патч»."),deepDetail));
      else if(partialApplied.Length>0)
       layers.Add(Layer(IdPatcher,DoctorLevel.Warning,L.T("Патчер: применён только запасной (частичный) патч — подробности на вкладке «Патч»."),deepDetail));
      else if(unsupported.Length>0)
       layers.Add(Layer(IdPatcher,DoctorLevel.Warning,L.T("Патчер: есть неподдерживаемые сборки — смотрите причину в подробностях."),deepDetail));
      else if(worstSev==PatchSeverity.Warning)
       layers.Add(Layer(IdPatcher,DoctorLevel.Warning,L.T("Патчер: не все копии в исправном состоянии — проверьте копии на вкладке «Патч»."),deepDetail));
      else
       layers.Add(foundPatcher.Length==0?Layer(IdPatcher,DoctorLevel.Ok,L.T("Клиенты для патча не установлены"),deepDetail)
        :withBackup.Length==foundPatcher.Length?Layer(IdPatcher,DoctorLevel.Ok,L.F("Оригиналы в хранилище доступны для всех найденных установок ({0})",foundPatcher.Length),deepDetail)
        :withBackup.Length>0?Layer(IdPatcher,DoctorLevel.Warning,L.F("Оригинал в хранилище есть не для всех установок ({0} из {1})",withBackup.Length,foundPatcher.Length),deepDetail)
        :Layer(IdPatcher,DoctorLevel.Warning,L.T("Найдены установки, но сохранённых оригиналов нет"),deepDetail));
     }else{
      layers.Add(foundPatcher.Length==0?Layer(IdPatcher,DoctorLevel.Ok,L.T("Клиенты для патча не установлены"),patcherDetail)
       :withBackup.Length==foundPatcher.Length?Layer(IdPatcher,DoctorLevel.Ok,L.F("Оригиналы в хранилище доступны для всех найденных установок ({0})",foundPatcher.Length),patcherDetail)
       :withBackup.Length>0?Layer(IdPatcher,DoctorLevel.Warning,L.F("Оригинал в хранилище есть не для всех установок ({0} из {1})",withBackup.Length,foundPatcher.Length),patcherDetail)
       :Layer(IdPatcher,DoctorLevel.Warning,L.T("Найдены установки, но сохранённых оригиналов нет"),patcherDetail));
     }
    }

    if(!interrupted&&!string.IsNullOrEmpty(i.RetainedDoh))layers.Single(l=>l.Id==IdJournal).Detail=i.RetainedDoh;
   var arr=layers.ToArray();
   var observations=new List<Observation>();
   foreach(var layer in arr){
    i.Observations.TryGetValue(layer.Id,out var stamp);
    bool critical=layer.Id==IdNetwork||layer.Id==IdJournal||blockingConflict&&layer.Id==IdConflicts||(bridge||!i.ConfigurationKnown)&&(layer.Id==IdRules||layer.Id==IdConflicts||(layer.Id==IdProvider&&!i.AltHostsActive)||layer.Id==IdAnswers||layer.Id==IdTls&&i.TlsOk.HasValue);
    var o=new Observation{Id=layer.Id,Layer=layer.Id,Scope=(layer.Id==IdProvider||layer.Id==IdAnswers||layer.Id==IdTls)?i.Targets.ToArray():Array.Empty<string>(),
     ClientPath=stamp?.ClientPath,Source=stamp?.Source,Method=stamp?.Method,ObservedUtc=stamp?.ObservedUtc??default,
     ExpiresUtc=stamp?.ExpiresUtc??default,ContextRevision=stamp?.ContextRevision,Critical=critical,
     Outcome=layer.Level==DoctorLevel.Fail?ObservationOutcome.Failed:layer.Level==DoctorLevel.Skipped?ObservationOutcome.Skipped:ObservationOutcome.Passed,
     Reason=layer.Detail??layer.Summary};
    if(i.Provider?.Incomplete==true&&(layer.Id==IdProvider||layer.Id==IdAnswers||layer.Id==IdTls)){o.Outcome=ObservationOutcome.Unknown;o.Reason="NETWORK_ADMISSION_TIMEOUT";}
    if(providerContextMismatch&&(layer.Id==IdProvider||layer.Id==IdAnswers||layer.Id==IdTls)){o.Outcome=ObservationOutcome.Unknown;o.Reason=providerMismatchReason;}
    if(stamp==null||stamp.Outcome==ObservationOutcome.Unknown){o.Outcome=ObservationOutcome.Unknown;o.Reason=stamp?.Reason??"MISSING_OBSERVATION";}
    bool preserveConfirmedLocalFail=layer.Level==DoctorLevel.Fail&&(layer.Id==IdJournal||(layer.Id==IdConflicts&&localBlocking))&&o.HasProvenance&&o.Outcome==ObservationOutcome.Failed;
    if(!preserveConfirmedLocalFail&&(!o.HasProvenance||!o.Fresh(utc,i.ContextRevision)||o.Outcome==ObservationOutcome.Unknown)){
     layer.Level=DoctorLevel.Skipped;layer.Summary=L.T("Проверка неполна или устарела");layer.Detail=o.Reason;
    }
    layer.Observation=o;observations.Add(o);
   }
   if(i.Provider!=null)foreach(var item in i.Provider.TransportDetails){
    i.Observations.TryGetValue(IdProvider,out var stamp);
    observations.Add(new Observation{Id="http:"+item.Key,Layer="http",Scope=new[]{item.Key},ClientPath="direct-provider",Source="provider HEAD /",Method="TLS-validated HEAD; endpoint application semantics unknown",
     ObservedUtc=stamp?.ObservedUtc??default,ExpiresUtc=stamp?.ExpiresUtc??default,ContextRevision=stamp?.ContextRevision,Outcome=ObservationOutcome.Unknown,Reason=item.Value,Critical=false});
   }
   var readiness=EvidenceReducer.Reduce(observations,i.ContextRevision,utc,bridge,i.ConfigurationKnown,i.PartialBridge);
   var firstFail=arr.FirstOrDefault(l=>l.Level==DoctorLevel.Fail);
   var firstWarn=arr.FirstOrDefault(l=>l.Level==DoctorLevel.Warning);
   var provObs=observations.FirstOrDefault(o=>o.Id==IdProvider);
   bool providerEvidenceValid=i.Provider!=null&&i.Provider.Incomplete!=true&&!providerContextMismatch&&
    (i.AltHostsActive||(provObs!=null&&provObs.HasProvenance&&provObs.Fresh(utc,i.ContextRevision)&&provObs.Outcome!=ObservationOutcome.Unknown));
   bool hasAntiBot=providerEvidenceValid&&i.Provider.TransportDetails.Values.Any(IsAntiBotRedirect);
   var refusedCodes=!providerEvidenceValid?Array.Empty<int>():i.Provider.TransportDetails.Values.SelectMany(HttpStatusCodes).Where(c=>c==401||c==403||c==429||(c>=500&&c<=599)).Distinct().ToArray();
   int retryAfterSec=providerEvidenceValid?i.Provider.TransportDetails.Values.Select(RetryAfterSeconds).DefaultIfEmpty(0).Max():0;
    string retrySuffix=retryAfterSec>0?" "+L.F("Рекомендуемый повтор — не раньше чем через {0} мин.",Math.Max(1,(retryAfterSec+59)/60)):"";
    string refusedVerdict=hasAntiBot?L.T("TLS доступен; Google вернул проверку на подозрительный трафик (/sorry) для IP посредника. Выберите другой профиль")
    :refusedCodes.Length==0?null
    :refusedCodes.Contains(403)?L.T("TLS доступен; HTTP 403 (сервер отказал в доступе). Причина не установлена")
    :refusedCodes.Contains(429)?L.T("TLS доступен; HTTP 429 (ограничение частоты или квоты). Причина не установлена")+retrySuffix
    :refusedCodes.Any(c=>c>=500&&c<=599)?L.T("TLS доступен; HTTP 5xx (ошибка сервера или посредника). Причина не установлена")
    :refusedCodes.Contains(401)?L.T("TLS доступен; HTTP 401 (требуется авторизация). Причина не установлена")
    :L.T("TLS доступен; HTTP-запрос отклонён. Причина не установлена");
   string verdict=firstFail!=null?firstFail.Summary:readiness.State==ReadinessState.Off?L.T("Мост отключён"):
    readiness.State==ReadinessState.Degraded?L.T("Проверка устарела или сеть изменилась"):
    readiness.Completeness!=EvidenceCompleteness.Complete?L.T("Проверка неполна: работа моста не подтверждена"):
    refusedVerdict!=null?refusedVerdict:
    firstWarn!=null?firstWarn.Summary:L.T("Сетевые проверки пройдены; работа приложения не проверена");
   string LState(string id){var l=arr.FirstOrDefault(x=>x.Id==id);return l==null?"SKIP":l.Level==DoctorLevel.Ok?"OK":l.Level==DoctorLevel.Warning?"WARN":l.Level==DoctorLevel.Fail?"FAIL":"SKIP";}
   string l4=!providerEvidenceValid?"SKIP":hasAntiBot?"ANTIBOT":refusedCodes.Contains(429)?"RATELIMIT":refusedCodes.Length>0?"REFUSED":(i.Provider.TransportDetails.Values.Any(v=>!string.IsNullOrEmpty(v)&&v.StartsWith("TLS_OK_HTTP_",StringComparison.Ordinal))?"OK":"SKIP");
   string tlsState=LState(IdTls);
   if(tlsState=="SKIP"&&providerEvidenceValid&&i.Provider.Validated.Length>0&&i.Provider.TransportDetails.Values.Any(v=>v?.StartsWith("TLS_OK_",StringComparison.Ordinal)==true))tlsState="OK";
   string layerSummary=(i.AltHostsActive?"L1(hosts):":i.PlainDns?"L1(Plain DNS):":"L1(DoH):")+LState(IdProvider)+" L2(DNS):"+LState(IdAnswers)+" L3(TLS):"+tlsState+" L4(HTTP):"+l4+" L5(App):UNVERIFIED";
   return new DoctorReport{Layers=arr,FirstFailedId=firstFail?.Id,Verdict=verdict,LayerSummary=layerSummary,Utc=utc,ContextRevision=i.ContextRevision,Observations=observations.ToArray(),Readiness=readiness};
  }

  // O2-04: classify a measured TLS failure by class — certificate problems must not read as
   // generic transport failure, and a revoked certificate is its own verdict.
   internal static int NonStandardDohPort(string template,bool plainDns) {
    if(plainDns||string.IsNullOrWhiteSpace(template))return 0;
    return Uri.TryCreate(template,UriKind.Absolute,out var u)&&u.Scheme==Uri.UriSchemeHttps&&u.Port>0&&u.Port!=443?u.Port:0;
   }
   internal static string TlsFailureClassOf(TlsInfo tls) {
    if(tls==null||tls.Ok)return null;
    if(tls.Error=="CERT_REVOKED")return "certificate-revoked";
    if(!string.IsNullOrEmpty(tls.PolicyErrors)&&tls.PolicyErrors.Contains("RemoteCertificate"))return "certificate";
    if(tls.Error!=null&&tls.Error.StartsWith("TIMEOUT",StringComparison.Ordinal))return "timeout";
    return "tls";
   }
   // O2-04: Retry-After captured by the TLS probe (capped at producer and consumer alike).
   internal static int RetryAfterSeconds(string detail) {
    if(string.IsNullOrEmpty(detail))return 0;
    int delay=0;
    foreach(System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(detail,"RETRY_AFTER_(\\d+)"))
     if(int.TryParse(m.Groups[1].Value,out int s))delay=Math.Max(delay,Math.Min(s,3600));
    return delay;
   }
   // O2-04: route an inline failure code to the Doctor layer that owns it, so panels can open
   // Doctor already focused on the active cause (same codes in GUI, tray, F6 and CLI).
   public static string LayerForCode(string code) {
    if(string.IsNullOrWhiteSpace(code))return null;
    string c=code.ToUpperInvariant();
    if(c.Contains("CERT")||c.Contains("TLS")||c.Contains("HTTPS"))return IdTls;
    if(c.Contains("PATCH")||c.Contains("VAULT")||c.StartsWith("TARGET_")||c.Contains("PENDING_OPERATION"))return IdPatcher;
    if(c.Contains("PROVIDER")||c.Contains("DOH")||c.Contains("NO_WORKING"))return IdProvider;
    if(c.Contains("HOSTS")||c.Contains("ALT_"))return IdAnswers;
    if(c.Contains("NRPT")||c.Contains("OWNED_RULE"))return IdRules;
    if(c.Contains("CONFLICT")||c.Contains("GPO"))return IdConflicts;
    if(c.Contains("PORT53")||c.Contains("PORT_53"))return IdPort53;
    if(c.Contains("VPN")||c.Contains("PROXY"))return IdVpn;
    if(c.Contains("BROWSER")||c.Contains("SECURE_DNS"))return IdBrowser;
    if(c.Contains("RECOVERY")||c.Contains("JOURNAL")||c.Contains("ENGINE")||c.Contains("RESTORE"))return IdJournal;
    if(c.Contains("NETWORK")||c.Contains("ROUTE"))return IdNetwork;
    return null;
   }
   internal static int[] HttpStatusCodes(string detail) {
   if(string.IsNullOrEmpty(detail))return Array.Empty<int>();
   var list=new List<int>();
   foreach(string part in detail.Split(new[]{';',','},StringSplitOptions.TrimEntries|StringSplitOptions.RemoveEmptyEntries)) {
    const string prefix="TLS_OK_HTTP_";
    int at=part.IndexOf(prefix,StringComparison.Ordinal);
    if(at<0)continue;
    string rest=part.Substring(at+prefix.Length);
    if(rest.Length>=3&&int.TryParse(rest.Substring(0,3),out int code))list.Add(code);
   }
   return list.ToArray();
  }
  internal static bool IsAntiBotRedirect(string detail)=>!string.IsNullOrEmpty(detail)&&(detail.IndexOf("_ANTIBOT",StringComparison.OrdinalIgnoreCase)>=0||detail.IndexOf("/sorry",StringComparison.OrdinalIgnoreCase)>=0);
  internal static bool IsHttpRefusal(string detail)=>IsAntiBotRedirect(detail)||HttpStatusCodes(detail).Any(c=>c==401||c==403||c==429||(c>=500&&c<=599));

  // Five minutes is a diagnostic snapshot budget, invalidated sooner by network/policy/client-context changes.
  public static readonly TimeSpan Freshness=TimeSpan.FromMinutes(5);
  public static void Record(DoctorInput input,string id,string source,string method,string path,DateTime utc,ObservationOutcome outcome=ObservationOutcome.Passed,string reason=null){
   input.Observations[id]=new Observation{Id=id,Source=source,Method=method,ClientPath=path,ObservedUtc=utc,ExpiresUtc=utc+Freshness,ContextRevision=input.ContextRevision,Outcome=outcome,Reason=reason};
  }

  public static bool ApplyJournal(DoctorInput input,string json,bool present){
   input.RetainedDoh=Recovery.RetentionSummary(json);
   input.JournalPhase=present?Recovery.PhaseOfJournal(json):"Absent";
   input.ConfigurationKnown=!present||input.JournalPhase!=null;
   input.BridgeOn=input.JournalPhase=="Active";
   return input.ConfigurationKnown;
  }

  // Engine status (JSON from `--engine status`) into the input. Pure; a status that is not JSON or a timeout code marks the engine as silent.
  public static void ApplyStatus(DoctorInput i,string statusJson,int exitCode) {
   i.ConfigurationKnown=false;i.EngineReason=null;
   if(exitCode==1460||statusJson!=null&&statusJson.Contains("ENGINE_TIMEOUT")){i.EngineReason="WMI_NOT_RESPONDING";return;}
   JsonElement st;
   try{using(var doc=JsonDocument.Parse(statusJson??"")){st=doc.RootElement.Clone();}}
   catch{i.EngineReason="ENGINE_ERROR";return;}
   if(st.ValueKind!=JsonValueKind.Object){i.EngineReason="ENGINE_ERROR";return;}
   i.EngineCode=Str(st,"Code");
   if(exitCode!=0){
    i.EngineReason=i.EngineCode??"ENGINE_ERROR";
    if(i.EngineReason.StartsWith("STATE_",StringComparison.Ordinal)&&i.Observations.TryGetValue(IdJournal,out var journal)){journal.Outcome=ObservationOutcome.Unknown;journal.Reason=i.EngineReason;}
    return;
   }
   if(!st.TryGetProperty("Active",out var active)||(active.ValueKind!=JsonValueKind.True&&active.ValueKind!=JsonValueKind.False)||string.IsNullOrEmpty(Str(st,"State"))){i.EngineReason="ENGINE_STATUS_INCOMPLETE";return;}
   string phase=Str(st,"JournalPhase");
   if(phase!="Absent"&&phase!="Restored"&&phase!="Applying"&&phase!="Active"&&phase!="Restoring"&&phase!="Failed"){i.EngineReason="ENGINE_STATUS_INCOMPLETE";return;}
   i.ConfigurationKnown=true;
   i.AltHostsActive=Bool(st,"AltHostsActive")||i.EngineCode=="ALT_HOSTS_ACTIVE";
   i.PlainDns=string.Equals(Str(st,"Protocol"),"Plain DNS",StringComparison.OrdinalIgnoreCase);
   bool? nrptSupported=st.TryGetProperty("NrptSupported",out var nrptProp)&&(nrptProp.ValueKind==JsonValueKind.True||nrptProp.ValueKind==JsonValueKind.False)?nrptProp.ValueKind==JsonValueKind.True:(bool?)null;
   if(st.TryGetProperty("DohSupported",out var dohProp)&&(dohProp.ValueKind==JsonValueKind.True||dohProp.ValueKind==JsonValueKind.False)){
    i.DohSupported=dohProp.ValueKind==JsonValueKind.True;
    WindowsCapabilities.UpdateFromEngineSnapshot(i.DohSupported,nrptSupported);
   }else if(nrptSupported.HasValue){
    WindowsCapabilities.UpdateFromEngineSnapshot(null,nrptSupported);
   }
   i.PartialBridge=Bool(st,"Partial");
   i.UpgradeAvailable=Bool(st,"UpgradeAvailable");
   i.AppliedTargets=Strings(st,"AppliedTargets");
   i.SkippedTargets=Strings(st,"SkippedTargets");
   i.NarrowerForeignTargets=Strings(st,"NarrowerForeignTargets");
   i.StaleAgdnsCount=st.TryGetProperty("StaleAgdnsRules",out var sar)&&sar.ValueKind==JsonValueKind.Array?sar.GetArrayLength():0;
   i.BridgeOn=i.BridgeOn||Str(st,"JournalPhase")=="Active"||Bool(st,"Active")||i.AltHostsActive;
   i.RulesOk=Bool(st,"Active")&&(Str(st,"State")=="DNS active"||Str(st,"State")=="Partial active");
   i.Servers=Strings(st,"Servers");
   i.Targets=Strings(st,"Targets");
   i.Template=Str(st,"Template");
   i.ForeignConflicts=Conflicts(st);
   i.AgUnlockerMarker=HasAgUnlockerMarker(st);
  }

  internal static string Str(JsonElement e,string name)=>e.TryGetProperty(name,out var v)&&v.ValueKind==JsonValueKind.String?v.GetString():null;
  static bool Bool(JsonElement e,string name)=>e.TryGetProperty(name,out var v)&&v.ValueKind==JsonValueKind.True;
  static string[] Strings(JsonElement e,string name)=>e.TryGetProperty(name,out var v)&&v.ValueKind==JsonValueKind.Array?v.EnumerateArray().Where(x=>x.ValueKind==JsonValueKind.String).Select(x=>x.GetString()).ToArray():new string[0];
  internal static bool HasAgUnlockerMarker(string json) {
   if(string.IsNullOrWhiteSpace(json))return false;
   try {
    using var doc=JsonDocument.Parse(json);
    var status=doc.RootElement;
    if(status.ValueKind==JsonValueKind.Object){
     if(status.TryGetProperty("ConflictSources",out var sources))
      return sources.ValueKind==JsonValueKind.Array&&sources.EnumerateArray().Any(s=>s.ValueKind==JsonValueKind.String&&s.GetString()=="AgUnlockerMarker");
     if(status.TryGetProperty("Status",out var nested))status=nested;
    }
    return HasAgUnlockerMarker(status);
   }catch(JsonException){return false;}
  }
  internal static bool HasAgUnlockerMarker(JsonElement status)=>status.ValueKind==JsonValueKind.Object&&status.TryGetProperty("Conflicts",out var rows)&&rows.ValueKind==JsonValueKind.Array
   &&rows.EnumerateArray().Any(c=>c.ValueKind==JsonValueKind.Object&&Str(c,"Source")=="AgUnlockerMarker");
  // a conflict is named by its namespace (the protected host or suffix it covers)
  static string[] Conflicts(JsonElement e)=>!e.TryGetProperty("Conflicts",out var v)||v.ValueKind!=JsonValueKind.Array?new string[0]
   :v.EnumerateArray().Select(c=>c.TryGetProperty("Namespace",out var ns)?(ns.ValueKind==JsonValueKind.Array?string.Join(",",ns.EnumerateArray().Select(x=>x.GetString())):ns.GetString()):null).Where(x=>!string.IsNullOrEmpty(x)).ToArray();

  // Virtual adapters that can take DNS away from the bridge: a tunnel type or a name that says VPN/TUN (excluding passive Teredo). Pure over a plain list.
  static bool IsTeredoName(string name,string description)=>((name??"")+" "+(description??"")).IndexOf("teredo",StringComparison.OrdinalIgnoreCase)>=0;
  public static string[] VpnNames(IEnumerable<(string Name,string Description,bool Tunnel,bool Up)> adapters)=>adapters
   .Where(a=>a.Up&&!IsTeredoName(a.Name,a.Description)&&(a.Tunnel||System.Text.RegularExpressions.Regex.IsMatch((a.Name??"")+" "+(a.Description??""),@"vpn|tunnel|wireguard|amnezia|wintun|tailscale|sing-box|sing-tun|tun2proxy|mihomo|clash|flclash|karing|hiddify|nekoray|nekobox|happ|throne|v2ray|xray|cloudflarewarp|\bwarp\b|outline|zerotier|openvpn|mullvad|proton|nordlynx|surfshark|expressvpn|anyconnect|pangp|forti|softether|psiphon|hamachi|byedpi|\b(?:tun|tap)\d*\b",System.Text.RegularExpressions.RegexOptions.IgnoreCase)))
   .Select(a=>a.Name).ToArray();
  internal static string ReadSystemProxy() {
   try {
    using var key=Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings",false);
    if(key?.GetValue("ProxyEnable") is int en&&en==1&&key.GetValue("ProxyServer") is string srv&&!string.IsNullOrWhiteSpace(srv))return "proxy";
    if(key?.GetValue("AutoConfigURL") is string pac&&!string.IsNullOrWhiteSpace(pac))return "PAC";
   }catch{}
   return null;
  }

  public static async Task<DoctorReport> RunAsync(IDoctorProbe probe,CancellationToken ct) {
   var input=await probe.CollectAsync(ct);
   return Evaluate(input,DateTime.UtcNow);
  }
 }

 // The live data for Doctor. Read-only and unelevated: the engine's status (the same call Health uses), the provider probe of Health, port 53, adapters and browser settings.
 // A source that fails or does not answer leaves its layer Skipped; nothing here throws into the report.
 public sealed class LiveDoctorProbe:IDoctorProbe {
  static string Revision(){
   try{
    var network=EvidenceContext.NetworkRevision();if(network==null)return null;
    var env=new LiveBrowserEnv();
    var injRev=BrowserPolicyInjector.InspectStatus();
    var browser=string.Join("|",BrowserCatalog.Detect(env).Select(b=>{var v=BrowserCatalog.Evaluate(b,env);return b.Name+":"+v.Status+":"+(v.BuiltInVpnActive?"vpn":"0");}).OrderBy(x=>x,StringComparer.Ordinal))
     +"|inj:"+string.Join(",",injRev.AppliedBrowserIds)+"|pr:"+string.Join(",",injRev.PendingRestartBrowserIds);
    string journal=Recovery.ReadJournal();
    string cb=Recovery.ReadConflictBackup();
    string route="";
    if(!string.IsNullOrWhiteSpace(journal)){
     try{
      using var jdoc=JsonDocument.Parse(journal);
      if(jdoc.RootElement.TryGetProperty("Servers",out var sv)&&sv.ValueKind==JsonValueKind.Array){
       var srvs=sv.EnumerateArray().Where(x=>x.ValueKind==JsonValueKind.String).Select(x=>x.GetString()).Where(Program.PublicIp).ToArray();
       if(srvs.Length>0)route=EvidenceContext.RouteContext(srvs)??"";
      }
     }catch{}
    }
    string hostsStamp="";
    if(!string.IsNullOrWhiteSpace(cb)&&cb.Contains("\"AltHosts\"",StringComparison.Ordinal)){
     try{
      string hp=Path.Combine(Environment.SystemDirectory,"drivers","etc","hosts");
      var fi=new FileInfo(hp);
      if(fi.Exists&&fi.Length<=4*1024*1024){
       using var fs=new FileStream(hp,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
       hostsStamp=fi.Length+"|"+fi.LastWriteTimeUtc.Ticks+"|"+Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(fs));
      }else hostsStamp=fi.Exists?(fi.Length+"|"+fi.LastWriteTimeUtc.Ticks):"missing";
     }catch{hostsStamp="err";}
    }
    return EvidenceContext.Hash(network+"|"+route+"|"+journal+"|"+cb+"|"+hostsStamp+"|"+ProfileCatalog.BuiltIn.Version+"|"+RuntimeCatalog.EvidenceRevision+"|"+CustomProfileStore.Revision()+"|"+browser+"|native-windows-resolver");
   }catch{return null;}
  }
  public async Task<DoctorInput> CollectAsync(CancellationToken ct) {
   // An address event only counts when the route-relevant network revision really changed (see EvidenceContext.NetworkRevision).
   int changed=0;string startNetwork=EvidenceContext.NetworkRevision();NetworkAddressChangedEventHandler handler=(_,__)=>{if(EvidenceContext.NetworkRevision()!=startNetwork)Interlocked.Increment(ref changed);};
   NetworkChange.NetworkAddressChanged+=handler;
   try{
    var i=new DoctorInput{ContextRevision=Revision()};
    void Record(string id,string source,string method,string path,ObservationOutcome outcome=ObservationOutcome.Passed,string reason=null)=>Doctor.Record(i,id,source,method,path,DateTime.UtcNow,outcome,reason);
    try{i.NetworkUp=NetworkInterface.GetIsNetworkAvailable();Record(Doctor.IdNetwork,"Windows NetworkInterface","GetIsNetworkAvailable","local-host");}
    catch(Exception e){Record(Doctor.IdNetwork,"Windows NetworkInterface","GetIsNetworkAvailable","local-host",ObservationOutcome.Unknown,e.GetType().Name);}
    string journal=null;
    // Opened with delete sharing: File.ReadAllText did not, and an elevated commit (File.Replace) running at that moment failed.
    try{using(var fs=new FileStream(Recovery.StatePath,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))using(var sr=new StreamReader(fs,System.Text.Encoding.UTF8))journal=sr.ReadToEnd();bool known=Doctor.ApplyJournal(i,journal,true);i.Crash=CrashGuard.Current?.Kind??CrashGuard.Kind.None;
     Record(Doctor.IdJournal,"ownership journal","read phase and crash marker","local-host",known?ObservationOutcome.Passed:ObservationOutcome.Unknown,known?null:"JOURNAL_INVALID");}
    catch(FileNotFoundException){Doctor.ApplyJournal(i,null,false);Record(Doctor.IdJournal,"ownership journal","confirmed absent file","local-host");}
    catch(DirectoryNotFoundException){Doctor.ApplyJournal(i,null,false);Record(Doctor.IdJournal,"ownership journal","confirmed absent directory","local-host");}
    catch(Exception e){Doctor.ApplyJournal(i,null,true);Record(Doctor.IdJournal,"ownership journal","read phase","local-host",ObservationOutcome.Unknown,e.GetType().Name);}
    string statusOutput=null;
    try{
     var (code,output)=await Program.Engine("status",false,false,null,null,null,ct,TimeSpan.FromSeconds(15));
     statusOutput=output;
     Doctor.ApplyStatus(i,output,code);
    }catch(OperationCanceledException){throw;}catch{Doctor.ApplyStatus(i,null,1);}
    foreach(string id in new[]{Doctor.IdRules,Doctor.IdConflicts})Record(id,"Windows NRPT engine status","bounded status/readback","windows-system-resolver",i.EngineReason==null?ObservationOutcome.Passed:ObservationOutcome.Unknown,i.EngineReason);
    var live=new HealthMonitor.Live();
    var providerAnswerUnion=new Dictionary<string,HashSet<string>>(StringComparer.OrdinalIgnoreCase);
    if(i.BridgeOn&&!i.AltHostsActive&&i.Servers.Length>0&&(i.PlainDns||!string.IsNullOrEmpty(i.Template))){
     try{
      var probeTargets=(i.PartialBridge&&i.AppliedTargets.Length>0)?i.AppliedTargets:i.Targets;
      var scopeTargets=i.Targets.Length>0?i.Targets:probeTargets;
      var scopeFlags=Program.ScopeFlagsCovering(scopeTargets);
      i.Provider=await live.Provider(i.Servers,i.Template,scopeTargets,i.PlainDns,ct);
      bool providerContextMismatch=i.Provider!=null&&(i.Provider.ContextStale||(!i.PlainDns&&!string.IsNullOrEmpty(i.Provider.Template)&&!string.IsNullOrEmpty(i.Template)&&!DohTemplatePolicy.AreEqual(i.Provider.Template,i.Template)));
      if(providerContextMismatch){
       i.SystemAnswersMatch=null;
      }else{
      if(i.Provider?.Answers!=null){
       foreach(var kv in i.Provider.Answers)providerAnswerUnion[kv.Key]=new HashSet<string>(kv.Value??Array.Empty<string>(),StringComparer.Ordinal);
      }
      if(!i.AltHostsActive&&i.RulesOk&&i.Provider.Validated.Length>0&&(scopeFlags.Core||scopeFlags.Gemini||scopeFlags.Google)){
       var hosts=HealthMonitor.UnshadowedProbeHosts(probeTargets,i.SkippedTargets,i.NarrowerForeignTargets);
       if(hosts.Length>0){
        using var netSess=NetworkLifetime.OpenSession(ct);
         i.SystemAnswersMatch=await Program.InScopeAsync(scopeFlags.Core,scopeFlags.Gemini,scopeFlags.Google,()=>
          VerifySystemAnswersWithPoolAsync(hosts,i.Provider.Answers,
           (h,tok)=>live.SystemAnswers(h,tok),
           tok=>live.Provider(i.Servers,i.Template,scopeTargets,i.PlainDns,tok),
           (ip,h,tok)=>live.VerifyAltHostTlsAsync(ip,h,tok),
           providerAnswerUnion,ct));
         await Program.InScopeAsync(scopeFlags.Core,scopeFlags.Gemini,scopeFlags.Google,()=>
          CheckSystemIpv6Async(i,hosts,false,live.SystemIpv6,ct));
        }
       }
      }
      }
      catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}catch{}
     }
     // Real-OS Antigravity endpoint & stale-process verification (only when Core is in scope; checks what Antigravity actually resolves, including hosts/cache + cloudcode-pa.googleapis.com).
     if(i.BridgeOn&&(i.RulesOk||i.AltHostsActive)&&Program.HasCore(i.Targets)){
      try{
       using var antigravityNetSess=NetworkLifetime.OpenSession(ct);
       var endpointIssues=new List<string>();
       // 1. Check cloudcode-pa.googleapis.com (production Antigravity API; on some providers uses a different SNI proxy IP than the primary catalog host).
       try{
        using var ccCts=CancellationTokenSource.CreateLinkedTokenSource(ct);
        ccCts.CancelAfter(TimeSpan.FromSeconds(4));
        var ccAddrs=(await System.Net.Dns.GetHostAddressesAsync("cloudcode-pa.googleapis.com",System.Net.Sockets.AddressFamily.InterNetwork,ccCts.Token)).Select(a=>a.ToString()).Distinct().ToArray();
        if(ccAddrs.Length==0){
         endpointIssues.Add(L.T("cloudcode-pa.googleapis.com не разрешается системным DNS Windows."));
        }else if(ccAddrs.All(Wire.IsDirectGoogleIpv4)){
         bool hasGoogleScope=Program.HasGoogle(i.Targets)||(Program.HasCore(i.Targets)&&!Program.HasLegacyCoreScope(i.Targets));
         endpointIssues.Add(hasGoogleScope
          ?L.F("Выбранный DNS-профиль не перенаправляет cloudcode-pa.googleapis.com через сервер-посредник (прямой IP Google: {0}). Выберите другой рабочий профиль во вкладке «Замер».",ccAddrs[0])
          :L.F("cloudcode-pa.googleapis.com идёт напрямую в Google ({0}). Включите «Браузер» в профиле сервисов, чтобы покрыть все домены Antigravity.",ccAddrs[0]));
        }else{
         string proxyIp=ccAddrs.FirstOrDefault(a=>!Wire.IsDirectGoogleIpv4(a)&&AddressPolicy.ProtectedDestination(a));
         if(!string.IsNullOrEmpty(proxyIp)){
          var ccTls=await Probing.TlsAsync(proxyIp,443,"cloudcode-pa.googleapis.com",3500,ct);
          if(!ccTls.Ok&&ccTls.Error!="NETWORK_ADMISSION_TIMEOUT"&&ccTls.Error!="CANCELLED"){
           endpointIssues.Add(L.F("Сервер-посредник для cloudcode-pa.googleapis.com ({0}) не прошёл TLS ({1}). Выберите другой рабочий профиль во вкладке «Замер».",proxyIp,ccTls.Error??"TLS_ERROR"));
          }
         }else{
          string bogusIp=ccAddrs.FirstOrDefault(a=>!AddressPolicy.ProtectedDestination(a))??ccAddrs[0];
          endpointIssues.Add(L.F("cloudcode-pa.googleapis.com разрешается в локальный или служебный адрес ({0}). Проверьте hosts и DNS-фильтры.",bogusIp));
         }
        }
       }catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}catch{}
       // 2. Compare real OS resolver (with hosts + Dnscache) for the primary Antigravity host against accumulated provider pool to catch stale cache or shadowing hosts without false positives on rotating SNI pools.
       string primaryHost=ProfileCatalog.BuiltIn.Targets.Length>0?ProfileCatalog.BuiltIn.Targets[0]:"";
       string[] expPrimaryUnion=null;
       if(!string.IsNullOrEmpty(primaryHost)){
        if(providerAnswerUnion.TryGetValue(primaryHost,out var pu)&&pu.Count>0)expPrimaryUnion=pu.ToArray();
        else if(i.Provider!=null&&i.Provider.Answers.TryGetValue(primaryHost,out var ep)&&ep.Length>0)expPrimaryUnion=ep;
       }
       if(!i.AltHostsActive&&!string.IsNullOrEmpty(primaryHost)&&expPrimaryUnion!=null&&expPrimaryUnion.Length>0){
        try{
         using var dcCts=CancellationTokenSource.CreateLinkedTokenSource(ct);
         dcCts.CancelAfter(TimeSpan.FromSeconds(3));
         var realPrimary=(await System.Net.Dns.GetHostAddressesAsync(primaryHost,System.Net.Sockets.AddressFamily.InterNetwork,dcCts.Token)).Select(a=>a.ToString()).Distinct().ToArray();
         if(realPrimary.Length>0&&!await IsPrimaryAnswerConsistentWithPoolAsync(primaryHost,realPrimary,expPrimaryUnion,(ip,h,tok)=>live.VerifyAltHostTlsAsync(ip,h,tok),ct)){
          endpointIssues.Add(L.F("Обычный системный резолвер Windows (кэш/hosts) отдаёт для {0} адрес {1} вместо адреса провайдера ({2}). Сбросьте DNS-кэш или проверьте hosts.",primaryHost,realPrimary[0],expPrimaryUnion[0]));
         }
        }catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}catch{}
       }
       if(endpointIssues.Count>0)i.AntigravityEndpointWarning=string.Join(" ",endpointIssues);
       // 3. Detect Antigravity / language_server / agy processes that started BEFORE the bridge was connected (stale HTTP/2, gRPC & DNS sockets).
       DateTime? bridgeUpdatedUtc=null;
       try{
        string rawTimeJson=i.AltHostsActive?Recovery.ReadConflictBackup():journal;
        if(!string.IsNullOrWhiteSpace(rawTimeJson)){
         using var tdoc=JsonDocument.Parse(rawTimeJson);
         string ts=null;
         if(i.AltHostsActive&&tdoc.RootElement.TryGetProperty("AltHosts",out var ah)&&ah.ValueKind==JsonValueKind.Object)ts=Doctor.Str(ah,"UpdatedUtc");
         else ts=Doctor.Str(tdoc.RootElement,"UpdatedUtc");
         if(!string.IsNullOrWhiteSpace(ts)&&DateTime.TryParse(ts,null,System.Globalization.DateTimeStyles.AdjustToUniversal|System.Globalization.DateTimeStyles.AssumeUniversal,out var parsedTs))bridgeUpdatedUtc=parsedTs;
        }
       }catch{}
       if(bridgeUpdatedUtc.HasValue){
        var stale=new List<string>();
        foreach(var proc in PatcherNativeIo.FindRunningAntigravityProcesses(null,null,includeHostWide:true)){
         if(proc.Pid==0||proc.Pid>int.MaxValue)continue;
         try{
          using var pObj=System.Diagnostics.Process.GetProcessById((int)proc.Pid);
          if(pObj.StartTime.ToUniversalTime()<bridgeUpdatedUtc.Value.AddSeconds(-2)){
           stale.Add(proc.Name+" (PID "+proc.Pid+")");
          }
         }catch{}
        }
        if(stale.Count>0)i.StaleAntigravityProcesses=stale.Take(6).ToArray();
       }
      }catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}catch{}
     }
    string altProbeError=null;
    if(i.BridgeOn&&i.AltHostsActive){
     try{
      var altEntries=new List<(string Host,string Address)>();
      void ParseAltRows(string rawJson,bool fromStatus){
       if(string.IsNullOrWhiteSpace(rawJson))return;
       try{
        using var sdoc=JsonDocument.Parse(rawJson);
        JsonElement arr;
        if(fromStatus){
         if(!sdoc.RootElement.TryGetProperty("AltHostsEntries",out arr)||arr.ValueKind!=JsonValueKind.Array)return;
        }else{
         if(!sdoc.RootElement.TryGetProperty("AltHosts",out var ah)||ah.ValueKind!=JsonValueKind.Object||!ah.TryGetProperty("Applied",out arr)||arr.ValueKind!=JsonValueKind.Array)return;
        }
        foreach(var row in arr.EnumerateArray()){
         string h=Doctor.Str(row,"Host"),a=Doctor.Str(row,"Address");
         if(!string.IsNullOrWhiteSpace(h)&&!string.IsNullOrWhiteSpace(a))altEntries.Add((h,a));
        }
       }catch{}
      }
      ParseAltRows(statusOutput,fromStatus:true);
      if(altEntries.Count==0)ParseAltRows(Recovery.ReadConflictBackup(),fromStatus:false);
      if(altEntries.Count>0){
       i.Provider??=new ProviderProbe();
       var altScope=altEntries.Select(e=>e.Host).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
       using var netSess=NetworkLifetime.OpenSession(ct);
       bool allSysOk=true;
       bool anySysMeasured=false;
       foreach(var (ahost,aaddr) in altEntries){
        try{
         var sys=await HealthMonitor.InAppliedScope(altScope,()=>live.SystemHostsAnswers(ahost,ct))??Array.Empty<string>();
         anySysMeasured=true;
         if(sys.Length==0||sys.Any(x=>!string.Equals(x,aaddr,StringComparison.Ordinal))||sys.Any(x=>!Program.PublicIp(x)))allSysOk=false;
        }catch(NetworkAdmissionTimeoutException) when(!ct.IsCancellationRequested){i.Provider.Incomplete=true;}
        catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
        catch{allSysOk=false;anySysMeasured=true;}
        try{
         var tls=await Probing.TlsAsync(aaddr,443,ahost,5000,ct);
         if(tls.Error=="NETWORK_ADMISSION_TIMEOUT"){i.Provider.Incomplete=true;}
         else{
          if(tls.Ok){
           string httpRes=await Program.Tls(aaddr,ahost,ct);
           if(httpRes=="NETWORK_ADMISSION_TIMEOUT")i.Provider.Incomplete=true;
           else if(!string.IsNullOrEmpty(httpRes))i.Provider.TransportDetails[ahost]=httpRes;
          }
          if(!tls.Ok){i.TlsOk=false;i.TlsFailureClass=Doctor.TlsFailureClassOf(tls);}else if(i.TlsOk==null)i.TlsOk=true;
         }
        }catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
        catch{i.TlsOk=false;i.TlsFailureClass??="tls";}
       }
       if(anySysMeasured)i.SystemAnswersMatch=allSysOk;
       await HealthMonitor.InAppliedScope(altScope,()=>CheckSystemIpv6Async(i,altScope,true,live.SystemIpv6,ct));
      }
     }catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}catch(Exception ex){
      i.SystemAnswersMatch=null;
      altProbeError="ALT_HOSTS_PROBE_FAILED:"+ex.GetType().Name;
     }
    }
    foreach(string id in new[]{Doctor.IdProvider,Doctor.IdTls}){
     bool measured=id==Doctor.IdTls?(i.TlsOk.HasValue||i.Provider!=null):(i.Provider!=null);
     ObservationOutcome provOut=!i.BridgeOn?ObservationOutcome.Skipped:(measured?ObservationOutcome.Passed:ObservationOutcome.Unknown);
     string provReason=!i.BridgeOn?"BRIDGE_OFF":(measured?null:"PROVIDER_NOT_MEASURED");
     Record(id,"provider probe","DoH query + certificate-validated target TLS","direct-provider",provOut,provReason);
    }
    ObservationOutcome ansOut=!i.BridgeOn?ObservationOutcome.Skipped:(i.SystemAnswersMatch==true?ObservationOutcome.Passed:i.SystemAnswersMatch==false?ObservationOutcome.Failed:ObservationOutcome.Unknown);
    Record(Doctor.IdAnswers,"Windows system resolver and provider probe","IPv4 and IPv6 answer comparison for applied scope","windows-system-resolver",ansOut,!i.BridgeOn?"BRIDGE_OFF":(altProbeError??(i.SystemAnswersMatch.HasValue?null:"SYSTEM_DNS_NOT_MEASURED")));
    try{
     i.Port53=LocalPort53.Find(53,out bool complete);
     bool observed=complete||i.Port53.Length>0;
     Record(Doctor.IdPort53,"Windows sockets","local TCP/UDP ownership","local-host",observed?ObservationOutcome.Passed:ObservationOutcome.Unknown,observed?null:"SOCKET_TABLE_UNAVAILABLE");
    }
    catch(Exception e){Record(Doctor.IdPort53,"Windows sockets","local TCP/UDP ownership","local-host",ObservationOutcome.Unknown,e.GetType().Name);}
    try{
     int primary=EvidenceContext.GetPrimaryInterface();
     var nics=NetworkInterface.GetAllNetworkInterfaces().Where(n=>{
      if(n.NetworkInterfaceType!=NetworkInterfaceType.Tunnel)return true;
      try{
       var p=n.GetIPProperties();int idx=-1;
       try{idx=p.GetIPv4Properties()?.Index??-1;}catch(NetworkInformationException){}
       if(idx<0)try{idx=p.GetIPv6Properties()?.Index??-1;}catch(NetworkInformationException){}
       var addrs=p.UnicastAddresses.Where(a=>!a.Address.IsIPv6LinkLocal).Select(a=>a.Address.ToString()).ToArray();
       bool passiveTeredo=idx!=primary&&addrs.Length>0&&addrs.All(a=>a.StartsWith("2001:0:",StringComparison.OrdinalIgnoreCase)||a.StartsWith("fe80:",StringComparison.OrdinalIgnoreCase));
       return !passiveTeredo;
      }catch{return true;}
     }).Select(n=>(n.Name,n.Description,n.NetworkInterfaceType==NetworkInterfaceType.Tunnel,n.OperationalStatus==OperationalStatus.Up));
     i.VpnAdapters=Doctor.VpnNames(nics);i.SystemProxy=Doctor.ReadSystemProxy();
     i.NetworkSignals=Interference.Observe();
     i.ProviderRoutes=Interference.Routes(i.Servers,EvidenceContext.BestInterfaceFor);
     try{
      var svcState=ConflictResolver.QueryServiceRunState("Dnscache");
      i.DnsClientServiceState=svcState;
      i.DnsClientServiceRunning=svcState==ConflictResolver.ServiceRunState.Running?true:svcState==ConflictResolver.ServiceRunState.Stopped?false:(bool?)null;
      var scan=await ConflictResolver.ScanLiveAsync(statusOutput,i.Servers.Length>0?i.Servers:Program.Servers,i.Template,i.Targets.Length>0?i.Targets:Program.Targets,i.PlainDns||!WindowsCapabilities.NativeDohSupported,ct);
      i.FirewallBlocked=scan.HasFirewallBlock;
      i.DeadLocalProxy=scan.Input.Proxy?.HasDeadLocalProxy??false;
      i.AgUnlockerLoopback=scan.Items.Any(it=>it.Id=="ag-unlocker-loopback"&&it.Severity==ConflictSeverity.Blocking);
      i.DeadIdeProxy=scan.Items.Any(it=>it.Id=="proxy-ide-override"&&it.Severity==ConflictSeverity.Blocking);
      i.ZapretUnexcluded=scan.CanResolveZapret;
      i.AmneziaKillSwitch=scan.Input.Amnezia?.StrictKillSwitch??false;
      if(i.EngineReason!=null&&(i.DnsClientServiceRunning==false||i.FirewallBlocked||i.DeadLocalProxy||i.AmneziaKillSwitch||i.AgUnlockerLoopback||i.DeadIdeProxy)){
       if(i.Observations.TryGetValue(Doctor.IdConflicts,out var cObs)){
        cObs.Outcome=ObservationOutcome.Passed;
        cObs.Reason="CONFIRMED_LOCAL_CONFLICT";
       }
      }
     }catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}catch(Exception ex){
      if(i.EngineReason==null&&i.ForeignConflicts.Length==0&&i.Observations.TryGetValue(Doctor.IdConflicts,out var cObs)){
       cObs.Outcome=ObservationOutcome.Unknown;
       cObs.Reason="CONFLICT_SCAN_FAILED:"+ex.GetType().Name;
      }
     }
     Record(Doctor.IdVpn,"Windows network and settings","active adapters, tool/proxy signals, and OS route selection","local-host");
    }catch(Exception e){Record(Doctor.IdVpn,"Windows adapters","active tunnel/name/proxy observation","local-host",ObservationOutcome.Unknown,e.GetType().Name);}
    try{
     var env=new LiveBrowserEnv();
     var detectedBrowsers=BrowserCatalog.Detect(env);
     var secureList=new List<string>();
     var vpnList=new List<string>();
     var follows=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
     foreach(var b in detectedBrowsers){
      var v=BrowserCatalog.Evaluate(b,env);
      if(v.BuiltInVpnActive)vpnList.Add(b.Name+(string.IsNullOrEmpty(v.BuiltInVpnName)?"":" ("+v.BuiltInVpnName+")"));
      else if(v.Status==BypassStatus.Bypasses)secureList.Add(b.Name);
      else if(v.Status==BypassStatus.Follows)follows.Add(b.Id);
     }
     i.BrowsersWithSecureDns=secureList.ToArray();
     i.BrowsersWithBuiltInVpn=vpnList.ToArray();
     var injSt=BrowserPolicyInjector.InspectStatus(null,detectedBrowsers);
     i.BrowserInjectNeedsAttention=injSt.NeedsAttention||injSt.AppliedBrowserIds.Any(id=>!follows.Contains(id));
     i.BrowserRouteUnknown=i.BridgeOn&&Program.HasGoogle(i.Targets)&&follows.Count==0;
     i.BrowserInjectApplied=injSt.AppliedBrowserIds;
     i.BrowserInjectPendingRestart=injSt.PendingRestartBrowserIds;
     if(i.BridgeOn&&!i.AltHostsActive&&i.RulesOk&&Program.HasGoogle(i.Targets)){
      var zoneNotes=new List<string>();
      foreach(string probeHost in new[]{"ai.google.dev","antigravity-unleash.goog"}){
       try{
        using var zCts=CancellationTokenSource.CreateLinkedTokenSource(ct);
        zCts.CancelAfter(TimeSpan.FromSeconds(2));
        var addrs=await System.Net.Dns.GetHostAddressesAsync(probeHost,System.Net.Sockets.AddressFamily.InterNetwork,zCts.Token);
        string ip=addrs.Length>0?addrs[0].ToString():"none";
        zoneNotes.Add(probeHost+" -> "+ip);
       }catch{zoneNotes.Add(probeHost+" -> timeout");}
      }
      if(zoneNotes.Count>0)i.BrowserGoogleZonesDetail="Google AI zones (OS resolver): "+string.Join(", ",zoneNotes);
     }
     Record(Doctor.IdBrowser,"browser settings","installed-browser Secure DNS, built-in VPN, and Browser Inject policy status","browser-settings");
    }catch(Exception e){i.BrowserInjectNeedsAttention=true;Record(Doctor.IdBrowser,"browser settings","Secure DNS settings","browser-settings",ObservationOutcome.Unknown,e.GetType().Name);}
    ct.ThrowIfCancellationRequested();
    try{
      i.PatchInventory=PatchScanner.ShallowInventory(new PatchScanOptions{CancellationToken=ct}).ToArray();
      try{i.PatchStatuses=PatchScanner.Scan(new PatchScanOptions{CancellationToken=ct}).ToArray();}catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}catch{}
      var patchBackups=new List<string>();
      var scannedPaths=(i.PatchStatuses??Array.Empty<PatchTargetStatus>()).Where(s=>s!=null&&!string.IsNullOrWhiteSpace(s.TargetPath)).Select(s=>s.TargetPath).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
      var checkedVaults=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
      var vaultRoots=new List<string>();
      foreach(var sp in scannedPaths){
       try{
        string vr=PatchJournal.ResolveEffectiveVaultRoot(null,sp,null);
        if(!string.IsNullOrWhiteSpace(vr)&&checkedVaults.Add(vr))vaultRoots.Add(vr);
       }catch{}
      }
      foreach(string vr in new[]{PatchJournal.DefaultVaultRoot,PatchJournal.UserVaultRoot}){
       try{if(!string.IsNullOrWhiteSpace(vr)&&Directory.Exists(vr)&&checkedVaults.Add(vr))vaultRoots.Add(vr);}catch{}
      }
      foreach(string vr in vaultRoots){
       try{
        var patchJournal=new PatchJournal(vr);
        foreach(var entry in patchJournal.ReadReadOnly().Entries){
         // G03: classify by verified SHA-256 across both machine and user vaults (never File.Exists alone).
         if(patchJournal.ClassifyBackupForEntry(entry)==PatchBackupState.Valid){
          patchBackups.Add(PatchTargetCatalog.InstallIdFor(entry.TargetPath));
         }
        }
       }catch{}
      }
      i.PatchBackupInstallIds=patchBackups.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
      Record(Doctor.IdPatcher,"patcher shallow inventory","discovery + vault backup presence","local-host");
     }catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
     catch(Exception e){Record(Doctor.IdPatcher,"patcher shallow inventory","discovery","local-host",ObservationOutcome.Unknown,e.GetType().Name);}
     string after=Revision();if(Volatile.Read(ref changed)!=0||after!=i.ContextRevision)i.ContextRevision=null;
    return i;
   }finally{NetworkChange.NetworkAddressChanged-=handler;}
  }
  internal static async Task<bool> CheckSystemIpv6Async(DoctorInput input,string[] hosts,bool hostsAware,
   Func<string,bool,CancellationToken,Task<string[]>> query,CancellationToken ct){
   var leaks=new List<string>();
   bool complete=true;
   foreach(string host in hosts){
    ct.ThrowIfCancellationRequested();
    string[] actual;
    try{actual=await query(host,hostsAware,ct);}
    catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
    catch{actual=null;}
    if(actual==null){complete=false;continue;}
    if(!hostsAware&&input.Provider?.ContextStale==true){complete=false;continue;}
    string[] expected=null;
    if(!hostsAware)expected=HealthMonitor.ExpectedIpv6For(input.Provider,host);
    if(!HealthMonitor.MatchesIpv6(actual,expected))leaks.Add(host+" -> "+string.Join(", ",actual.Take(2)));
   }
   input.Ipv6LeakHosts=leaks.ToArray();
   if(!complete&&input.SystemAnswersMatch==true)input.SystemAnswersMatch=null;
   return complete&&leaks.Count==0;
  }

  internal static async Task<bool?> VerifySystemAnswersWithPoolAsync(
   string[] hosts,
   Dictionary<string,string[]> initialAnswers,
   Func<string,CancellationToken,Task<string[]>> getSystemAnswers,
   Func<CancellationToken,Task<ProviderProbe>> refreshProvider,
   Func<string,string,CancellationToken,Task<bool?>> verifyTls,
   Dictionary<string,HashSet<string>> unionPool,
   CancellationToken ct) {
   unionPool??=new Dictionary<string,HashSet<string>>(StringComparer.OrdinalIgnoreCase);
   if(initialAnswers!=null){
    foreach(var kv in initialAnswers){
     if(!unionPool.TryGetValue(kv.Key,out var set)){set=new HashSet<string>(StringComparer.Ordinal);unionPool[kv.Key]=set;}
     if(kv.Value!=null)foreach(var ip in kv.Value)if(!string.IsNullOrWhiteSpace(ip))set.Add(ip);
    }
   }
   ProviderProbe fresh=null;
   foreach(var host in hosts){
    var answers=await getSystemAnswers(host,ct)??Array.Empty<string>();
    if(!unionPool.TryGetValue(host,out var pool)||pool.Count==0)return (bool?)null;
    if(answers.Length==0)return false;
    if(answers.Any(address=>!pool.Contains(address))){
     if(answers.Any(address=>!System.Net.IPAddress.TryParse(address,out var ip)||ip.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetwork||!AddressPolicy.ProtectedDestination(address)))return false;
     if(fresh==null&&refreshProvider!=null){
      fresh=await refreshProvider(ct);
      if(fresh!=null&&(fresh.Incomplete||fresh.ContextStale))return (bool?)null;
      if(fresh?.Validated?.Length>0&&fresh.Answers!=null){
       foreach(var fkv in fresh.Answers){
        if(!unionPool.TryGetValue(fkv.Key,out var fset)){fset=new HashSet<string>(StringComparer.Ordinal);unionPool[fkv.Key]=fset;}
        if(fkv.Value!=null)foreach(var ip in fkv.Value)if(!string.IsNullOrWhiteSpace(ip))fset.Add(ip);
       }
      }
     }
     if(answers.All(address=>pool.Contains(address)))continue;
     if(!pool.Any(Wire.IsDirectGoogleIpv4)&&answers.All(a=>!Wire.IsDirectGoogleIpv4(a))&&verifyTls!=null){
      var unseen=answers.Where(a=>!pool.Contains(a)).Distinct(StringComparer.Ordinal).ToArray();
      bool allTlsOk=unseen.Length>0;
      foreach(string ip in unseen){
       bool? tlsOk;
       try{tlsOk=await verifyTls(ip,host,ct);}
       catch(NetworkAdmissionTimeoutException) when(!ct.IsCancellationRequested){return (bool?)null;}
       catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
       catch{tlsOk=false;}
       if(tlsOk==null)return (bool?)null;
       if(tlsOk!=true){allTlsOk=false;break;}
      }
      if(allTlsOk){foreach(string ip in unseen)pool.Add(ip);continue;}
     }
     return false;
    }
   }
   return true;
  }
  internal static async Task<bool> IsPrimaryAnswerConsistentWithPoolAsync(
   string primaryHost,
   string[] realPrimary,
   IEnumerable<string> providerUnionPool,
   Func<string,string,CancellationToken,Task<bool?>> verifyTls,
   CancellationToken ct) {
   if(realPrimary==null||realPrimary.Length==0)return true;
   var pool=new HashSet<string>(providerUnionPool??Array.Empty<string>(),StringComparer.Ordinal);
   if(realPrimary.Any(a=>pool.Contains(a)))return true;
   if(pool.Count>0&&!pool.Any(Wire.IsDirectGoogleIpv4)&&realPrimary.All(a=>AddressPolicy.ProtectedDestination(a)&&!Wire.IsDirectGoogleIpv4(a))&&verifyTls!=null){
    bool? ok;
    try{ok=await verifyTls(realPrimary[0],primaryHost,ct);}
    catch(NetworkAdmissionTimeoutException) when(!ct.IsCancellationRequested){return true;}
    catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
    catch{ok=false;}
    if(ok!=false)return true;
   }
   return false;
  }
 }
}
