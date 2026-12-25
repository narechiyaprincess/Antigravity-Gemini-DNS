using System;
using System.Collections.Immutable;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 public sealed partial class MainForm {
  internal bool trustRevokedWhileActive;
  LiveAssistedBackend assistedBackend;AssistedCoordinator assisted;
  void EnsureAssisted() {
   if(assistedBackend==null){assistedBackend=new LiveAssistedBackend{SavedAddressSource=template=>SavedAddresses.Find(settings.SavedAddrs,template)};assisted=new AssistedCoordinator(assistedBackend);}
  }
  bool AdoptPending() {
   if(!windowSession.Interactive&&assisted==null)return false;
   EnsureAssisted();
   assisted.AdoptPersistedUncertainty();
   if(!assisted.RecoveryPending)return false;
   known=true;needsRestore=true;recoveryNeeded=true;checksPassed=false;isActive=false;StatusInfo("RECOVERY_REQUIRED");return true;
  }
  
  internal static string ConnectionReplacementNote(AssistedResult outcome,string selected,bool english) {
   if(outcome.Outcome!=AssistedOutcome.NativeVerified||outcome.Attempts.IsDefaultOrEmpty||outcome.Attempts.Length<2)return null;
   string applied=outcome.Attempts.Last().Profile;
   return applied==selected?null:english?selected+" is unavailable. Connected with "+applied+".":selected+" недоступен. Подключено через "+applied+".";
  }
  internal static string MaskAttemptTailIps(string tail) {
   if(string.IsNullOrEmpty(tail))return tail;
   string s=System.Text.RegularExpressions.Regex.Replace(
    tail,
    @"(?<![0-9A-Za-z:])\[?(?=[0-9A-Fa-f:.]{0,45}:[0-9A-Fa-f:.]{0,45}:)[0-9A-Fa-f:][0-9A-Fa-f:.]{1,45}(?:%[0-9A-Za-z_.-]{1,64})?\]?(?![0-9A-Za-z:])",
    m=>{
     string raw=m.Value.Trim('[',']');
     string addr=raw.Split('%',2)[0];
     return System.Net.IPAddress.TryParse(addr,out var ip)&&ip.AddressFamily==System.Net.Sockets.AddressFamily.InterNetworkV6?"pin":m.Value;
    });
   s=System.Text.RegularExpressions.Regex.Replace(
    s,
    @"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])",
    "pin");
   return s;
  }
  internal static string[] FormatAttemptReasons(ImmutableArray<AssistedAttempt> attempts) {
   if(attempts.IsDefaultOrEmpty)return null;
   var list=new System.Collections.Generic.List<string>();
   foreach(var a in attempts.Take(4)) {
    bool isCust=CustomProfileStore.IsCustomId(a.Profile)||a.Profile==AppSettings.CustomProfileId;
    string safeProf=isCust?"custom":(string.IsNullOrWhiteSpace(a.Profile)?"unknown":a.Profile);
    string codeToken=CodeTable.TokenOf(a.Code);
    if(string.IsNullOrWhiteSpace(codeToken))codeToken="UNKNOWN";
    string extra=null;
    if(!string.IsNullOrWhiteSpace(a.Detail)) {
     int colon=a.Detail.IndexOf(':');
     if(colon>0&&colon+1<a.Detail.Length) {
      string tail=a.Detail.Substring(colon+1).Trim();
      if(tail.Length>0&&!tail.StartsWith("{",StringComparison.Ordinal)) {
       extra=isCust?MaskAttemptTailIps(tail):tail;
      }
     }
    }
    string entry=safeProf+":"+codeToken+(string.IsNullOrEmpty(extra)?"":" ("+extra+")");
    if(entry.Length>160)entry=entry.Substring(0,160);
    list.Add(entry);
   }
   return list.Count==0?null:list.ToArray();
  }
  internal void ShowConnectionUnavailable(AssistedResult result) {
   bool timedOut=result.Code=="CONNECTION_SELECTION_TIMEOUT";lastCode=result.Code;lastInstruction=null;
   var attemptReasons=FormatAttemptReasons(result.Attempts);
   lastFailureReason=attemptReasons!=null&&attemptReasons.Length>0?string.Join("; ",attemptReasons):null;
   if(needsRestore&&isActive&&!recoveryNeeded) {
    // Nothing was changed (both codes are no-write refusals): the bridge that worked keeps working.
    Title(()=>BridgeTitle);
    Detail(()=>timedOut?(L.En?"Check timed out. Previous DNS retained.":"Время проверки истекло. Остался прежний DNS.")
      :(L.En?"Switch failed. Previous DNS retained.":"Смена не удалась. Остался прежний DNS."));
    if(!result.Attempts.IsDefaultOrEmpty&&result.Attempts.Length==1&&CodeTable.Known(result.Attempts[0].Code)){
     var reason=result.Attempts[0].Code;
     string detailLine=attemptReasons!=null&&attemptReasons.Length>0?attemptReasons[0]:reason;
     LogEvent(CodeTable.Lookup(reason).Title,"DNS switch refused: "+detailLine,"WARN");
    }
    UpdateDetailsText();UpdateButtons();return;
   }
   Title(()=>needsRestore?(L.En?"Bridge needs repair":"Мост требует исправления"):L.T("Мост отключён"));
   Detail(()=>timedOut?(L.En?"The provider check took too long. Retry or open diagnostics.":"Проверка провайдера заняла слишком много времени. Повторите или откройте диагностику."):
    (L.En?"None of the allowed profiles responded. Retry or open diagnostics.":"Разрешённые профили не ответили. Повторите или откройте диагностику."));
   UpdateDetailsText();UpdateButtons();
  }
  internal void PresentUnchangedOutcome(AssistedResult outcome,long evidenceAtStart,string networkAtStart) {
   bool noWrite=outcome.Outcome==AssistedOutcome.CancelledNoChange||outcome.Outcome==AssistedOutcome.NoChange||
    outcome.Outcome==AssistedOutcome.StalePreview||
    (outcome.Outcome==AssistedOutcome.Refused&&!outcome.Changed)||
    outcome.Code=="EXPLICIT_TRUST_DECLINED"||outcome.Code=="ALL_PROVIDERS_UNAVAILABLE"||outcome.Code=="CONNECTION_SELECTION_TIMEOUT";
   bool recoveredActive=outcome.Outcome==AssistedOutcome.RecoveredVerified&&isActive&&needsRestore&&!recoveryNeeded;
   bool preserve=(noWrite&&!outcome.Changed||recoveredActive)&&isActive&&needsRestore&&!recoveryNeeded&&evidenceAtStart==Volatile.Read(ref evidenceSerial)&&
    !string.IsNullOrWhiteSpace(networkAtStart)&&networkAtStart==NetworkRevisionForEvidence();
   if(!preserve){
    ShowJournalHint();checksPassed=false;
    if(needsRestore&&!recoveryNeeded)ScheduleStatusResync();
    return;
   }
   // These coordinator outcomes made no lasting writes; retain live state unless persisted child uncertainty wins.
   AdoptPending();Title(()=>BridgeTitle);Detail(null);UpdateDetailsText();UpdateButtons();
  }
  internal static string ExtractRolledBackInnerCode(string output) {
   if(string.IsNullOrWhiteSpace(output))return null;
   string underlying=null;
   try{
    using var doc=JsonDocument.Parse(output);
    var root=doc.RootElement;
    if(root.ValueKind==JsonValueKind.Object&&root.TryGetProperty("Code",out var c)&&c.ValueKind==JsonValueKind.String)underlying=c.GetString();
   }catch(JsonException){underlying=output;}
   if(string.IsNullOrWhiteSpace(underlying))return null;
   if(CodeTable.TokenOf(underlying)!="APPLY_FAILED_ROLLED_BACK")return null;
   int colon=underlying.IndexOf(':');
   if(colon<=0||colon+1>=underlying.Length)return null;
   string inner=CodeTable.TokenOf(underlying.Substring(colon+1));
   return inner is "VPN_DNS_BLOCKED" or "NRPT_NOT_EFFECTIVE" or "HOSTS_CONFLICT" or "NRPT_GPO_CONFLICT" or "NRPT_CONFLICT"?inner:null;
  }
  static bool IsGenericRecoveryCode(string code)=>code is "" or "ENGINE_TIMEOUT" or "ELEVATION_TIMEOUT" or "DISABLE_CHILD_UNCONFIRMED" or "RESTORE_UNCONFIRMED" or "ASSISTED_OPERATION_UNCONFIRMED" or "CHILD_COMPLETION_UNCONFIRMED" or "RECOVERY_REQUIRED";
  static bool IsNonFailureStatusCode(string code)=>code is "" or "NOT_CONFIGURED" or "ROLLED_BACK" or "ROLLED_BACK_SHARED_DOH_RETAINED" or "DNS_CONFIGURED_APPLICATION_NOT_TESTED" or "HEALTH_OK" or "CONFLICT_RESOLVED" or "CONFLICT_ROLLBACK_DONE" or "BROWSER_INJECT_APPLIED" or "BROWSER_INJECT_ROLLED_BACK";

  internal static (string DisplayCode,string ReasonCode,string Detail) ExtractRecoveryFailure(string action,AssistedResult outcome) {
   string outcomeToken=CodeTable.TokenOf(outcome?.Code);
   string outputCode=null,outputDetail=null;
   if(!string.IsNullOrWhiteSpace(outcome?.Output)) {
    try {
     using var doc=JsonDocument.Parse(outcome.Output);
     var root=doc.RootElement;
     if(root.ValueKind==JsonValueKind.Object) {
      if(root.TryGetProperty("Code",out var c)&&c.ValueKind==JsonValueKind.String){
       string raw=c.GetString();
       string tok=CodeTable.TokenOf(raw);
       if(!IsNonFailureStatusCode(tok))outputCode=tok;
       int colon=raw!=null?raw.IndexOf(':'):-1;
       if(colon>0&&colon+1<raw.Length)outputDetail=raw.Substring(colon+1).Trim();
      }
      if(root.TryGetProperty("Detail",out var d)&&d.ValueKind==JsonValueKind.String&&!string.IsNullOrWhiteSpace(d.GetString()))outputDetail=d.GetString().Trim();
      else if(root.TryGetProperty("Reason",out var r)&&r.ValueKind==JsonValueKind.String&&!string.IsNullOrWhiteSpace(r.GetString())){
       string rt=CodeTable.TokenOf(r.GetString());
       if(string.IsNullOrEmpty(outputCode)&&!IsNonFailureStatusCode(rt))outputCode=rt;
       if(string.IsNullOrEmpty(outputDetail))outputDetail=r.GetString().Trim();
      }
      if(root.TryGetProperty("ReceiptState",out var rs)&&rs.ValueKind==JsonValueKind.String&&!string.IsNullOrWhiteSpace(rs.GetString()))
       outputDetail=string.IsNullOrEmpty(outputDetail)?("ReceiptState="+rs.GetString()):(outputDetail+"; ReceiptState="+rs.GetString());
     }
    }catch(JsonException) {
     string raw=outcome.Output.Trim();
     string tok=CodeTable.TokenOf(raw);
     if(!string.IsNullOrEmpty(tok)&&CodeTable.Known(tok)&&!IsNonFailureStatusCode(tok))outputCode=tok;
     outputDetail=raw.Length>200?raw.Substring(0,200):raw;
    }
   }
   string reasonCode=!string.IsNullOrEmpty(outputCode)&&!IsGenericRecoveryCode(outputCode)?outputCode
    :!string.IsNullOrEmpty(outcomeToken)&&!IsGenericRecoveryCode(outcomeToken)?outcomeToken
    :!string.IsNullOrEmpty(outputCode)?outputCode
    :!string.IsNullOrEmpty(outcomeToken)?outcomeToken
    :(action=="enable"?"RECOVERY_REQUIRED":Recovery.RestoreUnconfirmed);
   string displayCode=!IsGenericRecoveryCode(reasonCode)&&CodeTable.Known(reasonCode)
    ?reasonCode
    :(action=="enable"?"RECOVERY_REQUIRED":Recovery.RestoreUnconfirmed);
   return (displayCode,reasonCode,outputDetail);
  }
  internal static string BuildRecoveryFailureJson(string action,AssistedResult outcome,string journalJson) {
   var f=ExtractRecoveryFailure(action,outcome);
   if(f.DisplayCode==Recovery.RestoreUnconfirmed)return Recovery.UnconfirmedJson(f.ReasonCode,journalJson,f.Detail);
   if(f.DisplayCode=="RECOVERY_REQUIRED"&&action=="enable")return Recovery.ConnectUnconfirmedJson(f.ReasonCode,journalJson,f.Detail);
   return Recovery.RecoveryFailureJson(f.DisplayCode,f.ReasonCode,f.Detail,journalJson);
  }
  internal void PresentRecoveryRequired(string action,AssistedResult outcome,bool geminiAtStart,string journalOverride=null) {
   ShowJournalHint();recoveryNeeded=true;needsRestore=true;checksPassed=false;InvalidateNetworkEvidence();
   LogRawOnly("RecoveryRequired ("+action+"): code="+(outcome?.Code??""));
   if(!string.IsNullOrWhiteSpace(outcome?.Output))LogRawOnly("RecoveryRequired output: "+outcome.Output);
   string journal=journalOverride??Recovery.ReadJournal();
   string unconfirmed=BuildRecoveryFailureJson(action,outcome,journal);
   ShowOperationFailure(unconfirmed,geminiAtStart);
   LogBlock(unconfirmed);
  }
  internal static string AssistedDisplayCode(AssistedResult result) {
   if(result.Outcome==AssistedOutcome.RecoveredVerified)return ExtractRolledBackInnerCode(result.Output)??"ASSISTED_BASELINE_RESTORED";
   if(result.Outcome==AssistedOutcome.StalePreview)return "ASSISTED_CONTEXT_CHANGED";
   if(result.Outcome==AssistedOutcome.Suspended)return "ASSISTED_NETWORK_SUSPENDED";
   if(result.Code=="UNFINISHED_NATIVE_JOURNAL")return "RECOVERY_REQUIRED";
   string underlying=null,conflictCode=null;
   if(!string.IsNullOrWhiteSpace(result.Output)) {
    try{using var doc=JsonDocument.Parse(result.Output);var root=doc.RootElement;if(root.ValueKind==JsonValueKind.Object){
     if(root.TryGetProperty("ConflictCode",out var cc)&&cc.ValueKind==JsonValueKind.String)conflictCode=cc.GetString();
     if(root.TryGetProperty("Code",out var code)&&code.ValueKind==JsonValueKind.String)underlying=code.GetString();
     else if(root.TryGetProperty("Status",out var st)&&st.ValueKind==JsonValueKind.Object&&st.TryGetProperty("Code",out var sc)&&sc.ValueKind==JsonValueKind.String)underlying=sc.GetString();
    }}catch(JsonException){underlying=result.Output;}
   }
   if(result.Code=="FOREIGN_POLICY_CONFLICT") {
    string cToken=CodeTable.TokenOf(conflictCode);
    if(CodeTable.Known(cToken))return cToken;
    string uToken=CodeTable.TokenOf(underlying);
    if(CodeTable.Known(uToken))return uToken;
    return "NRPT_CONFLICT";
   }
   string token=CodeTable.TokenOf(underlying);
   if(token=="APPLY_FAILED_ROLLED_BACK"&&!string.IsNullOrWhiteSpace(underlying)) {
    int colon=underlying.IndexOf(':');
    if(colon>0&&colon+1<underlying.Length) {
     string inner=CodeTable.TokenOf(underlying.Substring(colon+1));
     if(inner=="VPN_DNS_BLOCKED"||inner=="NRPT_NOT_EFFECTIVE"||inner=="HOSTS_CONFLICT"||inner=="NRPT_GPO_CONFLICT"||inner=="NRPT_CONFLICT")return inner;
    }
   }
   if(token=="ASSISTED_NETWORK_CHANGED")return "ASSISTED_NETWORK_SUSPENDED";
   if(token=="ASSISTED_PREVIEW_STALE"||token=="ASSISTED_PREVIEW_EXPIRED"||token=="ASSISTED_PROVIDER_CHANGED")return "ASSISTED_CONTEXT_CHANGED";
   if(CodeTable.Known(underlying))return CodeTable.TokenOf(underlying);
   return CodeTable.Known(result.Code)?CodeTable.TokenOf(result.Code):"ASSISTED_PREPARE_REFUSED";
  }
  internal static string AssistedConflictTargets(string output) {
   if(string.IsNullOrWhiteSpace(output))return null;
   try {using var doc=JsonDocument.Parse(output);return AssistedConflictTargets(doc.RootElement);}
   catch(JsonException){return null;}
  }
  static string AssistedConflictTargets(JsonElement snapshot)=>
   snapshot.ValueKind==JsonValueKind.Object&&snapshot.TryGetProperty("ConflictTargets",out var targets)&&targets.ValueKind==JsonValueKind.Array
    ?string.Join(", ",targets.EnumerateArray().Where(t=>t.ValueKind==JsonValueKind.String).Select(t=>t.GetString())):null;
  partial void OverrideConsentForTests(string title,string detail,ref bool? decision);
  bool ConfirmConsent(string title,string detail){bool? decision=null;OverrideConsentForTests(title,detail,ref decision);return decision??ProviderConsentForm.Confirm(this,title,detail);}
  internal bool AssistedTrust(AssistedPrepared prepared,CancellationToken token=default) {
   if(token.IsCancellationRequested)return false;
   if(ConnectionTrust.CoversPrepared(prepared))return true;
   var boundary=ConnectionTrust.Describe(prepared);string stamp=ConnectionTrust.ContextStamp(prepared.Request);
   string op=boundary.Operator.StartsWith("unverified",StringComparison.Ordinal)?(L.En?"Operator not independently verified":"Оператор не подтверждён независимой проверкой"):boundary.Operator;
   string pins=boundary.Pins.Length==0?(L.En?"none":"нет"):string.Join(", ",boundary.Pins);
   string detail=(L.En?"Provider and verification\n":"Провайдер и проверка\n")+
    L.T("Для этого провайдера найден новый или изменившийся адрес подключения. TLS-сертификаты проверяются Windows.")+"\n"+
    "• "+DisplayProfile(prepared.Request.Profile)+" — "+op+"\n\n"+
    (L.En?"Addresses and scope\n":"Адреса и охват\n")+
    "• "+boundary.Endpoint+"\n"+
    "  IP: "+pins+"\n"+
    "  "+(L.En?"Services: ":"Домены: ")+string.Join(", ",boundary.Scopes)+"\n\n"+
    (L.En?"Persistence and revocation\n":"Срок и отзыв\n")+
    L.T("Выбор сохранится — повторно спрашивать не будем. Сбросить можно в «Настройках».");
   if(!LiveAssistedBackend.SnapshotDohSupported(prepared.Before))detail+="\n\n"+L.T("Режим маршрута: обычный DNS через NRPT (Plain) — встроенный DoH на этой Windows недоступен; запросы к резолверу не шифруются.");
    if(prepared.Before.Active)detail+="\n\n"+L.T("Текущий маршрут этого моста будет заменён. Чужие правила сохраняются.");
   if(!ConfirmConsent(L.T("Подтверждение доверия"),detail)||token.IsCancellationRequested)return false;
   if(stamp!=ConnectionTrust.ContextStamp(prepared.Request)||boundary.Key!=ConnectionTrust.Describe(prepared).Key)return false;
   ConnectionTrust.RememberBoundaries(new[]{boundary});trustRevokedWhileActive=false;return true;
  }
  internal async Task RevokeAssistedTrust(){
   if(busy)return;
   ConnectionTrust.Revoke();offer=null;
   string j=ReadRecoveryJournal();
   bool unreadableJournal=!string.IsNullOrWhiteSpace(j)&&Recovery.PhaseOfJournal(j)==null;
   bool maybeActive=isActive||needsRestore||recoveryNeeded||unreadableJournal;
   trustRevokedWhileActive=maybeActive;
   Log(L.T("Доверие к провайдерам отозвано."));
   // Revoking consent also stops an applied route through the ordinary, journalled
   // restore path. A refused UAC/restore must remain visibly unconfirmed.
   if(needsRestore||unreadableJournal){
    await Mutate("restore");
    string afterJ=ReadRecoveryJournal();
    bool stillUnreadable=!string.IsNullOrWhiteSpace(afterJ)&&Recovery.PhaseOfJournal(afterJ)==null;
    if(needsRestore||stillUnreadable){
     trustRevokedWhileActive=true;
     Log(L.En?"Trust is revoked, but Windows has not confirmed route removal. Disconnect the bridge to finish.":"Доверие отозвано, но Windows не подтвердила удаление маршрута. Завершите отключение моста.");
    }else{
     trustRevokedWhileActive=false;
    }
   }
   UpdateButtons();
  }
  internal bool AuthorizeConnectionSet(AssistedRequest[] requests,AssistedPrepared prepared=null) {
   // Bind consent to the metadata observed before opening a modal. A catalog change
   // while the choice is open must not acquire a new grant after the user clicks Allow.
   if(requests==null||requests.Length==0||requests.Length>16)return false;
   var token=currentCts?.Token??CancellationToken.None;if(token.IsCancellationRequested)return false;
   var stamps=requests.Select(ConnectionTrust.ContextStamp).ToArray();
   var boundaries=requests.Select(ConnectionTrust.Describe).ToArray();
   if(requests.All(ConnectionTrust.Covers))return true;
   bool migration=ConnectionTrust.MigrationReviewPending;
   var toShow=migration
    ?requests.Select((r,i)=>(Req:r,Boundary:boundaries[i])).ToArray()
    :requests.Select((r,i)=>(Req:r,Boundary:boundaries[i])).Where(x=>!ConnectionTrust.Covers(x.Req)).ToArray();
   string FormatItem((AssistedRequest Req,ConnectionTrust.Boundary Boundary) x){
    var b=x.Boundary;
    string op=b.Operator.StartsWith("unverified",StringComparison.Ordinal)?(L.En?"Operator not independently verified":"Оператор не подтверждён независимой проверкой"):b.Operator;
    string pins=b.DiscoveryOnly?(L.En?"Addresses will be resolved at connect time":"Адреса будут определены при подключении"):string.Join(", ",b.Pins);
    return "• "+DisplayProfile(x.Req.Profile)+" — "+b.Endpoint+"\n  IP: "+pins+"\n  "+op;
   }
   string names=string.Join("\n\n",toShow.Select(FormatItem));
   string detail=(L.En?"Provider and verification\n":"Провайдер и проверка\n")+
    (WindowsCapabilities.NativeDohSupported
     ?L.T("Выбранные сервисы будут использовать зашифрованный DNS (DoH) указанных провайдеров. TLS-сертификаты проверяются Windows. После подтверждения потребуется запрос прав администратора (UAC).")
     :(L.En
      ?"Windows 10 does not have built-in OS DoH. AGDNS will automatically use NRPT (DNS port 53 with TLS 443 verification) or fall back to DoH+TLS-verified scoped hosts entries if port 53 is unavailable. Administrator approval (UAC) is required."
      :"В Windows 10 нет системного DoH. AGDNS автоматически использует NRPT (DNS порт 53 с проверкой TLS 443), а при недоступности порта 53 перейдёт в запасной режим hosts (резолв через DoH + проверка TLS 443). Потребуется подтверждение UAC."))+
    (migration?"\n\n"+(L.En?"Review saved permissions once to confirm exact provider, IP and service boundaries.":"Подтвердите сохранённое разрешение один раз для точных границ провайдера, адресов и сервисов."):"")+
    "\n\n"+(L.En?"Addresses and scope\n":"Адреса и охват\n")+
    names+
    "\n\n"+(L.En?"Services: ":"Домены: ")+string.Join(", ",requests[0].Targets)+
    "\n\n"+(L.En?"Persistence and revocation\n":"Срок и отзыв\n")+
    L.T("Выбор сохранится — повторно спрашивать не будем. Сбросить можно в «Настройках».");
   if(toShow.Any(x=>x.Boundary.DiscoveryOnly)){
    detail+="\n\n"+(L.En?"Bootstrap lookup may query system DNS and public DoH resolvers for the provider hostname.":"При поиске адресов bootstrap может запрашивать имя провайдера у системного DNS и публичных DoH-резолверов.");
   }
   if(!ConfirmConsent(migration?(L.En?"Review saved permissions":"Проверка сохранённого разрешения"):L.T("Разрешённые провайдеры"),detail)||token.IsCancellationRequested)return false;
   if(!stamps.SequenceEqual(requests.Select(ConnectionTrust.ContextStamp))||!boundaries.Select(b=>b.Key).SequenceEqual(requests.Select(ConnectionTrust.RequestKey)))return false;
   ConnectionTrust.RememberBoundaries(toShow.Select(x=>x.Boundary));trustRevokedWhileActive=false;return true;
  }
  internal AssistedRequest[] ConnectionCandidates(AssistedRequest selected) {
   // Legacy Pool entries have only provider ID and timestamp: no scope, network or catalog fingerprint.
   // They cannot establish comparable evidence. Keep catalog order until measurements carry that context.
   var alternatives=profiles.Where(x=>!x.Custom&&!x.Experimental&&x.Name!=selected.Profile&&x.Servers.Length>0);
   return new[]{selected}.Concat(alternatives.Select(x=>selected with{Profile=x.Name,Template=x.Template,Servers=x.Servers.ToImmutableArray(),Mode=AssistedMode.Native})).Take(4).ToArray();
  }
  // Self-repair: a confirmed drift the repair covers (own rules gone, provider down, resolver mismatch) is repaired without a click whenever
  // Windows will not ask (the program runs with administrator rights, e.g. «Запуск от администратора»); otherwise the yellow «Починить» waits
  // for one click. The repair is the ordinary journalled, compensated enable that may move to another allowed provider. At most once in
  // 5 minutes and three times an hour; never during another operation, after a manual disconnect, with an offer open or while recovery is pending.
  readonly System.Collections.Generic.List<DateTime> autoRepairs=new();
  partial void OverrideRepairPrivilegeForTests(ref bool? allowed);
  bool CanRepairWithoutPrompt(){bool? allowed=null;OverrideRepairPrivilegeForTests(ref allowed);return allowed??Program.IsAdmin();}
  internal async Task<bool> AutoRepairAsync(HealthReport r){
   var now=DateTime.UtcNow;autoRepairs.RemoveAll(t=>now-t>TimeSpan.FromHours(1));
   if(r==null||!r.CanFix||!AllowsAutomaticAction(r))return false;
   if(!MutationAvailable||busy||scopeApplying||benchRunning||failoverOfferRunning||FailoverGuard.Triggered(settings.AutoFailover,r)||!known||!needsRestore||recoveryNeeded||offer!=null||trustRevokedWhileActive||assisted!=null&&(assisted.ManualOff||assisted.RecoveryPending))return false;
   if(scopePendingApply||windowSession.Interactive&&!CanRepairSelectedScope(ReadRecoveryJournal()))return false;
   if(!CanRepairWithoutPrompt()||autoRepairs.Count>=3||autoRepairs.Count>0&&now-autoRepairs[^1]<TimeSpan.FromMinutes(5))return false;
   if(windowSession.Interactive){
    var p=Current;
    var req=new AssistedRequest(AssistedMode.Native,p.SelectionId,p.Template,p.Servers.ToImmutableArray(),Program.Targets.ToImmutableArray(),Program.Gemini,Program.Google,true,Program.EffectiveCore);
    if(!ConnectionTrust.Covers(req))return false; // Never pop a modal consent dialog from background auto-repair.
   }
   autoRepairs.Add(now);LogEvent(L.T("Автопочинка моста: без запроса Windows"),"Автопочинка моста ("+r.Code+"): без запроса Windows.","DNS");
   try{await MutateCore("enable",true,false);}catch(Exception e){Log("Автопочинка не удалась: "+e.Message);}
   return true;
  }
  internal static bool CanRepairSelectedScope(string journal) {
   try {
    using var doc=JsonDocument.Parse(journal??"");
    var root=doc.RootElement;
    if(root.GetProperty("Phase").GetString()!="Active")return false;
    var targets=root.GetProperty("Targets").EnumerateArray().Select(t=>t.GetString()).ToArray();
    return Program.IsKnownScope(targets)&&targets.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(Program.Targets);
   }catch(Exception e) when(e is JsonException||e is System.Collections.Generic.KeyNotFoundException||e is InvalidOperationException){return false;}
  }
  partial void MutationOverrideAvailableForTests(ref bool available);
  partial void OverrideMutationForTests(string action,bool repair,ref bool handled,ref Task work);
  internal static AssistedMode BridgeActionMode(string action)=>action=="restore"?AssistedMode.Disable:AssistedMode.Native;
  bool MutationAvailable{get{bool available=false;MutationOverrideAvailableForTests(ref available);return windowSession.Interactive||available;}}
  async Task Mutate(string action,bool repair=false)=>await MutateCore(action,repair,true);
  internal static string DetectPreConnectAutoHealReason(string journalJson,string currentVersion=null) {
   if(string.IsNullOrWhiteSpace(journalJson))return null;
   try {
    using var doc=JsonDocument.Parse(journalJson);
    var root=doc.RootElement;
    if(root.ValueKind!=JsonValueKind.Object)return null;
    if(root.TryGetProperty("LeaseManaged",out var lm)&&lm.ValueKind==JsonValueKind.True)return null;
    string phase=root.TryGetProperty("Phase",out var ph)&&ph.ValueKind==JsonValueKind.String?ph.GetString():null;
    if(string.IsNullOrEmpty(phase)||phase=="Restored"||phase=="Absent")return null;
    if(phase=="Applying"||phase=="Restoring"||phase=="Failed")return "UNFINISHED_NATIVE_JOURNAL";
    if(phase=="Active") {
     string writer=root.TryGetProperty("WriterVersion",out var wv)&&wv.ValueKind==JsonValueKind.String?wv.GetString():null;
     string cur=string.IsNullOrWhiteSpace(currentVersion)?AppInfo.Version:currentVersion;
     if(!string.IsNullOrWhiteSpace(writer)&&!string.IsNullOrWhiteSpace(cur)&&
        UpdateChecker.TryParseVersion(writer,out _,out _)&&UpdateChecker.TryParseVersion(cur,out _,out _)&&
        UpdateChecker.CompareVersions(writer,cur)>0)
      return "JOURNAL_FROM_NEWER_VERSION";
     if(root.TryGetProperty("Targets",out var tg)&&tg.ValueKind==JsonValueKind.Array) {
      var targets=tg.EnumerateArray().Where(x=>x.ValueKind==JsonValueKind.String).Select(x=>x.GetString()).Where(x=>!string.IsNullOrEmpty(x)).ToArray();
      if(targets.Length>0&&!Program.IsKnownScope(targets))return "RESTORE_BEFORE_SCOPE_UPGRADE";
     }
    }
   }catch(JsonException){}
   return null;
  }
  internal static bool IsAutoHealRestoreCode(string code) {
   string tok=CodeTable.TokenOf(code);
   return tok is "JOURNAL_FROM_NEWER_VERSION" or "RESTORE_BEFORE_SCOPE_UPGRADE" or "UNFINISHED_NATIVE_JOURNAL"
    or "ASSISTED_PLAIN_POLICY_REQUIRES_RESTORE" or "ASSISTED_INCOMPLETE_OWNED_PREIMAGE" or "PREVIOUS_CHILD_OR_RECOVERY_UNCONFIRMED";
  }
  internal static bool IsTransientContextRetryCode(AssistedResult outcome) {
   if(outcome==null||outcome.Changed)return false;
   if(outcome.Outcome==AssistedOutcome.StalePreview)return true;
   if(outcome.Outcome!=AssistedOutcome.Refused)return false;
   string tok=CodeTable.TokenOf(AssistedCoordinator.FailureCode(outcome)??outcome.Code);
   return tok is "ASSISTED_PREVIEW_STALE" or "ASSISTED_CONTEXT_CHANGED" or "ASSISTED_NETWORK_CHANGED"
    or "ASSISTED_ROUTE_PREVIEW_STALE" or "ASSISTED_CATALOG_PREVIEW_STALE" or "ASSISTED_PROVIDER_CHANGED"
    or "ASSISTED_PREVIEW_EXPIRED" or "STATE_CHANGED_CONCURRENTLY";
  }
  internal static async Task<AssistedResult> RunEnableWithSelfHealAsync(
   string preConnectHealReason,
   Func<CancellationToken,Task<AssistedResult>> runEnable,
   Func<CancellationToken,Task<AssistedResult>> runRestore,
   Func<int,CancellationToken,Task> delayAsync,
   Action<string,string> onStage,
   CancellationToken token) {
   bool resetDone=false;
   if(!string.IsNullOrWhiteSpace(preConnectHealReason)) {
    resetDone=true;
    onStage?.Invoke("heal-reset",preConnectHealReason);
    var reset=await runRestore(token);
    if(reset.Outcome!=AssistedOutcome.DisabledVerified)return reset;
    onStage?.Invoke("heal-reconnect",preConnectHealReason);
   }
   AssistedResult outcome=null;
   for(int transientAttempt=0;transientAttempt<3;transientAttempt++) {
    outcome=await runEnable(token);
    if(token.IsCancellationRequested||outcome.Outcome==AssistedOutcome.NativeVerified)return outcome;
    if(outcome.Outcome==AssistedOutcome.CancelledNoChange)return resetDone?outcome with{Changed=true}:outcome;
    string failCode=CodeTable.TokenOf(AssistedCoordinator.FailureCode(outcome)??outcome.Code);
    if(!resetDone&&!outcome.Changed&&IsAutoHealRestoreCode(failCode)) {
     resetDone=true;
     onStage?.Invoke("heal-reset",failCode);
     var reset=await runRestore(token);
     if(reset.Outcome!=AssistedOutcome.DisabledVerified)return reset;
     onStage?.Invoke("heal-reconnect",failCode);
     transientAttempt=-1;
     continue;
    }
    if(transientAttempt<2&&IsTransientContextRetryCode(outcome)) {
     onStage?.Invoke("transient-retry",failCode);
     if(delayAsync!=null)await delayAsync(900,token);
     continue;
    }
    return resetDone?outcome with{Changed=true}:outcome;
   }
   return resetDone&&outcome!=null?outcome with{Changed=true}:outcome;
  }
  internal static bool CanTryHostsFallback(bool nativeDoh,bool restorePending,bool cancelled,AssistedOutcome result,string code,string[] targets,bool authorized)=>
   !nativeDoh&&!restorePending&&!cancelled&&authorized&&result==AssistedOutcome.Refused&&
   (code=="ALL_PROVIDERS_UNAVAILABLE"||code=="DOH_NO_VALIDATED_ENDPOINT"||code=="DNS_TIMEOUT_OR_UNREACHABLE_OR_TLS_FAILURE"||code=="BOOTSTRAP_NO_ADDRESS"||code=="BOOTSTRAP_TIMEOUT")&&
   targets.Any(t=>!t.StartsWith(".",StringComparison.Ordinal));

  async Task MutateCore(string action,bool repair,bool allowFallback) {
   bool handled=false;Task work=null;OverrideMutationForTests(action,repair,ref handled,ref work);
   if(handled){await work;return;}
   if(!windowSession.Interactive)throw new InvalidOperationException("Synthetic UI requires a mutation hook.");
   if(busy)return;
   if(action!="enable"&&action!="restore")throw new ArgumentException("Unsupported assisted action");
   var p=Current;bool geminiAtStart=Program.Gemini;PerfLog.Mark("mutate "+action+" begin");
   if(action=="enable"&&p.Retired){Log("Профиль «"+p.Name+"» больше не входит в каталог: выберите другой профиль.");return;}
   var transition=System.Diagnostics.Stopwatch.StartNew();
   string transitionPhase="snapshot",transitionOutcome="interrupted";
   long phaseStarted=0;
   EnsureAssisted();
   currentCts?.Cancel();currentCts?.Dispose();currentCts=CancellationTokenSource.CreateLinkedTokenSource(lifeCts.Token);var token=currentCts.Token;
   var operationCts=currentCts;
   assistedBackend.Progress=phase=>{
    if(IsDisposed)return;
    long elapsed=transition.ElapsedMilliseconds;
    void ApplyProgress(){
     if(IsDisposed||!busy||!ReferenceEquals(operationCts,currentCts)||token.IsCancellationRequested)return;
     LogRawOnly("Transition "+transitionPhase+" completed ms="+(elapsed-phaseStarted));
     transitionPhase=phase;phaseStarted=elapsed;
     ProgressTitle(()=>phase=="apply"?L.T("Подключение…"):phase=="disable"?L.T("Отключение…"):phase=="recover"?L.T("Исправление моста…"):phase=="verify"?L.T("Проверка маршрута…"):L.T("Проверка DNS…"));
    }
    if(!OnUiThread){
     try{if(IsHandleCreated&&!IsDisposed)BeginInvoke(new Action(ApplyProgress));}catch(Exception ex) when(ex is InvalidOperationException||ex is ObjectDisposedException){}
    }else ApplyProgress();
   };
   lastCode="";lastInstruction=null;lastFailureReason=null;
   if(action=="enable"&&!needsRestore)InvalidateNetworkEvidence();
   // Capture evidenceAtStart after InvalidateNetworkEvidence so Settle preserves fresh connect verification.
   long evidenceAtStart=Volatile.Read(ref evidenceSerial);string networkAtStart=NetworkRevisionForEvidence();
   SetBusy(true,action=="restore"?"restore":repair?"repair":"enable");offer=null;serviceReport=null;
   ProgressTitle(()=>action=="restore"?L.T("Отключение…"):repair?L.T("Исправление моста…"):L.T("Подключение…"));
   Log(action=="restore"?L.T("Отключение моста…"):repair?L.T("Починка моста: ")+p.Name:L.T("Подключение: ")+p.Name);
   if(action=="enable")LogRawOnly("Validating selected endpoint for current network (no full benchmark).");
   try {
    // The bridge button requests provider policy; a successful direct transport probe cannot satisfy it.
    var mode=BridgeActionMode(action);
    var request=new AssistedRequest(mode,p.SelectionId,p.Template,p.Servers.ToImmutableArray(),Program.Targets.ToImmutableArray(),Program.Gemini,Program.Google,repair,Program.EffectiveCore);
    AssistedResult outcome;
    if(action=="enable") {
     var requests=allowFallback?ConnectionCandidates(request):new[]{request};
     bool? permission=null;
     bool Permit(AssistedPrepared prepared=null)=>permission??(permission=AuthorizeConnectionSet(requests,prepared)).Value;
     string appliedProfile=p.SelectionId;
     // Consent is asked before the run starts: time spent reading the dialog used to eat the 70 s candidate deadline and end a
     // consented switch in CONNECTION_SELECTION_TIMEOUT.
     if(!Permit())outcome=new AssistedResult(AssistedOutcome.Refused,"EXPLICIT_TRUST_DECLINED",false,"NONE",null);
     else {
      string preHeal=DetectPreConnectAutoHealReason(ReadRecoveryJournal(),AppInfo.Version);
      outcome=await RunEnableWithSelfHealAsync(
       preHeal,
       opCt=>assisted.RunCandidates(requests,(preview,ct)=>Task.FromResult(!ct.IsCancellationRequested&&Permit(preview)&&AssistedTrust(preview,ct)),
        candidate=>Permit()&&ConnectionTrust.Covers(candidate),(candidate,index)=>{
         appliedProfile=candidate.Profile;
         if(index>0){LogEvent(L.F("Резервный профиль: {0}",candidate.Profile),"Fallback: "+candidate.Profile,"DNS");ProgressTitle(()=>L.T("Профиль недоступен. Проверяю другой…"));}
        },opCt),
       opCt=>assisted.Run(request with{Mode=AssistedMode.Disable},null,opCt),
       (ms,ct)=>Task.Delay(ms,ct),
       (stage,code)=>{
        if(IsDisposed)return;
        if(stage=="heal-reset"){
         busyAction="repair";
         LogEvent(L.T("Обнаружен конфликт прежнего состояния моста — сбрасываю и переподключаю…"),"Self-heal restore before enable: "+code,"DNS");
         ProgressTitle(()=>L.T("Сброс прежнего состояния…"));
         UpdateDetailsText();UpdateButtons();
        }else if(stage=="heal-reconnect"){
         busyAction=repair?"repair":"enable";
         LogEvent(L.T("Прежнее состояние очищено, подключаю мост заново…"),"Self-heal restore verified; reconnecting bridge.","OK");
         ProgressTitle(()=>L.T("Подключение…"));
         UpdateDetailsText();UpdateButtons();
        }else if(stage=="transient-retry"){
         LogEvent(L.T("Условия сети обновились — повторяю проверку…"),"Transient context retry: "+code,"DNS");
         ProgressTitle(()=>L.T("Проверка DNS…"));
         UpdateDetailsText();UpdateButtons();
        }
       },token);
     }
     if(outcome.Outcome==AssistedOutcome.NativeVerified&&appliedProfile!=p.SelectionId) {
      int selected=profiles.FindIndex(x=>x.SelectionId==appliedProfile);if(selected>=0){p=profiles[selected];profileSelect.SetSelectedSilently(selected);settings.Profile=p.SelectionId;SaveSettings();UpdateDetailsText();Log("Применён разрешённый альтернативный профиль: "+p.Name);}
     }
     // Windows 10 automatic compatibility cascade: if OS lacks native DoH and Plain DNS port 53 was blocked/unavailable,
     // automatically try DoH+TLS-validated scoped hosts fallback (exact hosts only, no manual compat toggle required).
     string win10FailCode=CodeTable.TokenOf(AssistedCoordinator.FailureCode(outcome)??outcome.Code);
     if(CanTryHostsFallback(WindowsCapabilities.NativeDohSupported,needsRestore,token.IsCancellationRequested,
        outcome.Outcome,win10FailCode,Program.Targets,permission==true)){
      Log("Windows 10: NRPT Plain DNS недоступен (порт 53 заблокирован или не поддерживается провайдером); пробую автоматический запасной режим hosts (DoH + TLS)...");
      ProgressTitle(()=>L.En?"Windows 10 fallback (hosts + DoH)...":"Режим Windows 10 (hosts + DoH)…");
      var altPlan=new ConflictResolutionPlan{EnableAltHosts=true};
      var altOutcome=await ConflictResolver.ExecuteAsync(altPlan,null,p.Servers,p.Template,token,p.Custom?null:p.Name);
      LogEvent(L.T("Запасной режим hosts (Windows 10): ")+(altOutcome.Ok?L.T("активирован"):L.T("не удалось")),"Windows 10 AltHosts fallback: "+(altOutcome.Code??"UNKNOWN")+(string.IsNullOrWhiteSpace(altOutcome.Message)?"":": "+altOutcome.Message),altOutcome.Ok?"OK":"WARN");
      if(altOutcome.Ok&&altOutcome.AltHostsActive){
       transitionOutcome="ALT_HOSTS_ACTIVE";
       history.Append("win10-alt-hosts","ALT_HOSTS_ACTIVE",true,p.Custom?"custom":p.Name);
       if(!IsDisposed){
        Wire.FlushResolverCache();
        string directAlt=StatusFromOperation("resolve-conflicts",0,altOutcome.EngineJson);
        Present(directAlt??altOutcome.EngineJson);
        if(Program.EffectiveCore)NotifyIfAntigravityRunningAfterConnect();
       }
       return;
      }else{
       history.Append("win10-alt-hosts",altOutcome.Code??"ALT_HOSTS_FAILED",false,p.Custom?"custom":p.Name);
       if(!string.IsNullOrWhiteSpace(altOutcome.Message))LogRawOnly("AltHosts fallback detail: "+altOutcome.Message);
      }
     }
    }else outcome=await assisted.Run(request,null,token);
    transitionOutcome=outcome.Code;
    if(IsDisposed)return;
    if(!outcome.Attempts.IsDefaultOrEmpty)foreach(var attempt in outcome.Attempts){bool isCust=CustomProfileStore.IsCustomId(attempt.Profile)||attempt.Profile==AppSettings.CustomProfileId;string safeProf=isCust?"custom":attempt.Profile;LogRawOnly("Connect candidate "+safeProf+": "+attempt.Code);if(!string.IsNullOrWhiteSpace(attempt.Detail)&&!isCust)LogRawOnly(attempt.Detail);}
    bool verified=outcome.Outcome==AssistedOutcome.NativeVerified||outcome.Outcome==AssistedOutcome.DisabledVerified;
    if(verified&&assistedBackend.LastSnapshot!=null) {
     BrowserInjectResult userRestore=null;
     if(windowSession.Interactive&&(action=="restore"||Program.BrowserScopeRemoved(outcome.Output))){
      userRestore=await Task.Run(Program.RestoreUserBrowser);
      if(IsDisposed)return;
     }
     using var snapshot=JsonDocument.Parse(assistedBackend.LastSnapshot.Output);
     using var operation=JsonDocument.Parse(string.IsNullOrWhiteSpace(outcome.Output)?"{}":outcome.Output);
     var status=snapshot.RootElement.GetProperty("Status");checksPassed=outcome.Outcome==AssistedOutcome.NativeVerified;
     Settle(JsonSerializer.Serialize(new{State=status.GetProperty("State").GetString(),Status=status,Operation=operation.RootElement},Program.JsonOptions),evidenceAtStart,networkAtStart);
     if(outcome.Outcome==AssistedOutcome.NativeVerified&&!evidenceUncertain&&isActive){
      lastCheck=new HealthReport{Kind=HealthKind.Healthy,Code=HealthMonitor.Ok,Utc=DateTime.UtcNow,Trigger=HealthTrigger.Manual,Light=false};
      providerEvidenceRevision=Volatile.Read(ref evidenceSerial);
      providerEvidenceIdentity=ProviderHealthIdentity();
      UpdateSummary();
     }
     if(outcome.Outcome==AssistedOutcome.DisabledVerified||outcome.Outcome==AssistedOutcome.NativeVerified)trustRevokedWhileActive=false;
     bool userBackupOk=true;string userBackupErr=null;
     if(outcome.Outcome==AssistedOutcome.DisabledVerified){
      if(action=="restore")autoReserveRuntime.Stop();
      try{userBackupOk=await Task.Run(()=>ConflictResolver.RollbackUserBackup(onlyRestoreOnDisconnect:true));}
      catch(Exception ex){userBackupOk=false;userBackupErr=ex.GetType().Name+": "+ex.Message;}
     }
     ConnectionOutcome(()=>ConnectionReplacementNote(outcome,DisplayProfile(request.Profile),L.En)?.Replace(AppSettings.CustomProfileId,settings.CustomName));
     if(outcome.Outcome==AssistedOutcome.NativeVerified&&assistedBackend.AddressPlan!=null) {
      var plan=assistedBackend.AddressPlan;
      if(plan.Source=="found")SavedAddresses.Put(settings.SavedAddrs,p.Template,plan.Servers,plan.FoundUtc);
      settings.LastAddrSource=plan.Source;settings.LastAddrTime=plan.FoundUtc==default?DateTime.UtcNow.ToString("o"):plan.FoundUtc.ToString("o");
      settings.LastAddrServers=string.Join(",",plan.Servers);settings.LastAddrTemplate=p.Template;SaveSettings();
     }
     lastCode="";lastInstruction=null;lastFailureReason=null;
     string okTitle=CodeTable.Known(outcome.Code)?CodeTable.Lookup(outcome.Code).Title:outcome.Code;
     bool browserWarn=userRestore!=null&&(!userRestore.Ok||userRestore.RequiresClose||userRestore.DriftedKeysRetained.Length>0);
     if(browserWarn||!userBackupOk){
      string warning=FormatDisconnectRollbackWarning(browserWarn,!userBackupOk,L.En);
      string detail="DNS: "+outcome.Code
       +(browserWarn?" / Browser: "+userRestore.Code:"")
       +(!userBackupOk?" / UserBackup: "+(userBackupErr??"RollbackUserBackup returned false"):"");
      LogEvent(warning,detail,"WARN");
      Detail(()=>warning);Notify(warning);
     }else LogEvent(okTitle,outcome.Code,"OK");
     Wire.FlushResolverCache();
     if(outcome.Outcome==AssistedOutcome.NativeVerified&&Program.EffectiveCore)NotifyIfAntigravityRunningAfterConnect();
     _=RefreshSavedBrowserStatusAsync();
    }else if(outcome.Outcome==AssistedOutcome.RecoveryRequired) {
     PresentRecoveryRequired(action,outcome,geminiAtStart);
    }else {
     PresentUnchangedOutcome(outcome,evidenceAtStart,networkAtStart);
     string failTitle=CodeTable.Known(outcome.Code)?CodeTable.Lookup(outcome.Code).Title:outcome.Code;
     string failTag=outcome.Outcome==AssistedOutcome.CancelledNoChange||outcome.Code=="EXPLICIT_TRUST_DECLINED"?"WARN":"ERR";
     LogEvent(failTitle,outcome.Code,failTag);
     if(!string.IsNullOrWhiteSpace(outcome.Output)&&(outcome.Attempts.IsDefaultOrEmpty||outcome.Attempts[^1].Detail!=outcome.Output)){
      if(LogFormatting.SummarizeJsonForScreen(outcome.Output)!=null)LogRawOnly(outcome.Output);
      else LogBlock(outcome.Output);
     }
     if(outcome.Outcome==AssistedOutcome.CancelledNoChange||outcome.Code=="EXPLICIT_TRUST_DECLINED"){
      if(!recoveryNeeded){Title(()=>BridgeTitle);Detail(()=>L.T("Операция отменена"));UpdateDetailsText();}
     }
     else if(outcome.Outcome!=AssistedOutcome.NoChange) {
      if(outcome.Code=="ALL_PROVIDERS_UNAVAILABLE"||outcome.Code=="CONNECTION_SELECTION_TIMEOUT")ShowConnectionUnavailable(outcome);
      else {
       string failure=AssistedDisplayCode(outcome);
       bool conflict=outcome.Code=="FOREIGN_POLICY_CONFLICT";
       ShowFailure(failure,null,geminiAtStart,conflict?AssistedConflictTargets(outcome.Output):null,conflict?Doctor.HasAgUnlockerMarker(outcome.Output):false);
      }
     }
    }
    if(outcome.Outcome==AssistedOutcome.DisabledVerified)Title(()=>L.T("Мост отключён"));
    history.Append(repair?"repair":action,outcome.Code,verified,p.Custom?"custom":p.Name,reasons:!verified?FormatAttemptReasons(outcome.Attempts):null);
   }catch(OperationCanceledException)when(!IsDisposed){
    InvalidateNetworkEvidence();ScheduleStatusResync();
    Detail(()=>L.T("Операция отменена"));
   }catch(Exception e)when(!IsDisposed&&IsHandleCreated){
    // Windows may already have been changed: once busy is cleared, read the real state back instead of keeping the state from before the operation.
    Log("Операция прервана ошибкой: "+e.GetType().Name);BeginInvoke(new Action(()=>{_=RefreshStatus();}));throw;
   }finally {
    assistedBackend.Progress=null;
    PerfLog.Mark("mutate "+action+" end ("+transitionOutcome+", "+transition.ElapsedMilliseconds+" ms)");if(!IsDisposed)LogRawOnly("Transition "+transitionPhase+" completed ms="+(transition.ElapsedMilliseconds-phaseStarted)+"; totalMs="+transition.ElapsedMilliseconds+" outcome="+transitionOutcome);
    if(!IsDisposed){SetBusy(false);if(action=="enable"&&!altHostsActive&&healthSched!=null&&!assisted.ManualOff&&!assisted.RecoveryPending)healthSched.Trigger(HealthTrigger.Manual);}
   }
  }
  int restartHintSerial=-1;
  DateTime restartHintUntil;
  internal static string FormatDisconnectRollbackWarning(bool browserWarn,bool userBackupWarn,bool english) {
   if(browserWarn&&userBackupWarn)return english?"Browser and user settings rollback incomplete. Check browser and proxy/Zapret settings.":"Откат браузера и пользовательских настроек не завершён. Проверьте настройки браузера и прокси/Zapret.";
   if(browserWarn)return english?"Browser rollback incomplete. Check browser settings.":"Откат браузера не завершён. Проверьте настройки браузера.";
   return english?"User settings rollback incomplete. Check proxy/Zapret settings and conflict-user-backup.json.":"Откат пользовательских настроек не завершён. Проверьте настройки прокси/Zapret и conflict-user-backup.json.";
  }
  static string RestartHint()=>L.En?"Restart Antigravity to use the new DNS":"Перезапустите Antigravity для смены DNS";
  void NotifyIfAntigravityRunningAfterConnect() {
   if(!windowSession.Interactive||IsDisposed)return;
   int serial=opSerial;
   _=Task.Run(()=>{
    try{
     var procs=PatcherNativeIo.FindRunningAntigravityProcesses(null,null,includeHostWide:true);
     if(procs.Count==0||IsDisposed||!IsHandleCreated)return;
     string names=string.Join(", ",procs.Select(x=>x.Name).Distinct(StringComparer.OrdinalIgnoreCase).Take(4));
     BeginInvoke(new Action(()=>{
      if(IsDisposed||serial!=opSerial||(!isActive&&!altHostsActive))return;
      restartHintSerial=serial;restartHintUntil=DateTime.UtcNow.AddMinutes(2);
      UpdateDetailsText();Notify(RestartHint());
      LogEvent(
       L.F("Antigravity уже запущен ({0} проц.) — перезапустите его, чтобы сбросить старые DNS/gRPC-соединения.",procs.Count),
       "Running Antigravity detected after connect ("+procs.Count+": "+names+") — restart Antigravity to drop stale TCP/HTTP2/gRPC/DNS sockets.",
       "WARN");
     }));
    }catch{}
   });
  }
 }
}
