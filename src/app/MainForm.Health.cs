using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 public sealed partial class MainForm {
  void InitHealth(){
   var options=healthOptions=new HealthOptions{Targets=Program.Hosts};
   healthSched=new HealthScheduler(()=>DateTime.UtcNow,options);healthMon=new HealthMonitor(new HealthMonitor.Live(),options);healthCts=new CancellationTokenSource();
   healthTimer=new System.Windows.Forms.Timer{Interval=5000};healthTimer.Tick+=async(_,__)=>{try{await HealthTick();}catch(Exception ex){if(!IsDisposed)Log("Проверка моста не удалась: "+ex.Message);}};healthTimer.Start();
   seenNetwork=NetworkRevisionForEvidence();
   Volatile.Write(ref lastFallbackNetworkCheckMs,Environment.TickCount64);
   try{System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged+=OnNetworkChanged;System.Net.NetworkInformation.NetworkChange.NetworkAvailabilityChanged+=OnNetworkAvailabilityChanged;Microsoft.Win32.SystemEvents.PowerModeChanged+=OnPowerChanged;}catch{}
   if(windowSession.Interactive){ConfigureAutoReserveStore(AutoReserveStatePath,DateTime.UtcNow);try{routeWatcher=new RouteWatcher(()=>NetworkMaybeChanged());}catch{}}
   healthSched.Trigger(HealthTrigger.Startup);
  }
  void StopHealth(){
   try{routeWatcher?.Dispose();}catch{}
   routeWatcher=null;
   try{System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged-=OnNetworkChanged;System.Net.NetworkInformation.NetworkChange.NetworkAvailabilityChanged-=OnNetworkAvailabilityChanged;Microsoft.Win32.SystemEvents.PowerModeChanged-=OnPowerChanged;}catch{}
   try{healthTimer?.Stop();healthTimer?.Dispose();healthCts?.Cancel();healthCts?.Dispose();}catch(ObjectDisposedException){}
   healthTimer=null;healthCts=null;
  }
  long cachedNetRevTick,cachedNetRevSerial;bool cachedNetRevAlt;string cachedNetRev;
  long cachedHealthCtxTick,cachedHealthCtxSerial;string cachedHealthCtxKey,cachedHealthCtx;
  void ResetEvidenceContextCache(){
   Volatile.Write(ref cachedNetRevTick,0L);
   Volatile.Write(ref cachedHealthCtxTick,0L);
  }
  internal void InvalidateNetworkEvidence(){
   Interlocked.Increment(ref evidenceSerial);opSerial++;ResetEvidenceContextCache();
   checksPassed=false;networkEvidenceUtc=default;offer=null;speed=null;evidenceUncertain=needsRestore;MarkBenchStale();
   lock(pings){pings.Clear();pingPending.Clear();}
   UpdateDetailsText();UpdateButtons();
  }
  void NetworkEvidenceChanged(HealthTrigger trigger){
   if(IsDisposed)return;
   if(OnUiThread){
    InvalidateNetworkEvidence();
    healthSched?.Trigger(trigger);
    return;
   }
   Interlocked.Increment(ref evidenceSerial);
   try{if(IsHandleCreated&&!IsDisposed)BeginInvoke(new Action(()=>{if(IsDisposed)return;InvalidateNetworkEvidence();healthSched?.Trigger(trigger);}));}catch(Exception ex) when(ex is InvalidOperationException||ex is ObjectDisposedException){}
  }
  void OnNetworkChanged(object s,EventArgs e)=>NetworkMaybeChanged();
  void OnNetworkAvailabilityChanged(object s,System.Net.NetworkInformation.NetworkAvailabilityEventArgs e)=>NetworkMaybeChanged();
  internal bool NetworkMaybeChanged(){ResetEvidenceContextCache();Volatile.Write(ref lastFallbackNetworkCheckMs,Environment.TickCount64);string now=NetworkRevisionForEvidence();string was=Interlocked.Exchange(ref seenNetwork,now);if(now!=null&&now==was)return false;NetworkEvidenceChanged(HealthTrigger.NetworkChange);return true;}
  void OnPowerChanged(object s,Microsoft.Win32.PowerModeChangedEventArgs e){if(e.Mode==Microsoft.Win32.PowerModes.Resume)NetworkEvidenceChanged(HealthTrigger.Resume);}
  static string HostsEvidenceStamp(){
   try{
    string p=Path.Combine(Environment.SystemDirectory,"drivers","etc","hosts");
    var fi=new FileInfo(p);
    if(!fi.Exists)return "missing";
    if(fi.Length>4*1024*1024)return fi.Length+"|"+fi.LastWriteTimeUtc.Ticks;
    using var fs=new FileStream(p,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
    return fi.Length+"|"+fi.LastWriteTimeUtc.Ticks+"|"+Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(fs));
   }catch{return "err";}
  }
  string NetworkRevisionForEvidence(){
   long serial=Volatile.Read(ref evidenceSerial);
   if(windowSession.Interactive){
    long nowTick=Environment.TickCount64;
    long prevTick=Volatile.Read(ref cachedNetRevTick);
    if(prevTick>0&&nowTick-prevTick<1500L&&cachedNetRevSerial==serial&&cachedNetRevAlt==altHostsActive)return cachedNetRev;
   }
   string baseRev=windowSession.NetworkRevision();
   if(baseRev==null)return null;
   string route=activeServers!=null&&activeServers.Length>0?EvidenceContext.RouteContext(activeServers):null;
   string hostsStamp=altHostsActive?HostsEvidenceStamp():null;
   string computed=route==null&&hostsStamp==null?baseRev:EvidenceContext.Hash(baseRev+"|"+(route??"")+"|"+(hostsStamp??""));
   if(windowSession.Interactive){cachedNetRev=computed;cachedNetRevSerial=serial;cachedNetRevAlt=altHostsActive;Volatile.Write(ref cachedNetRevTick,Environment.TickCount64);}
   return computed;
  }
  string BenchmarkContext(){var network=NetworkRevisionForEvidence();return network==null?null:network+"|"+string.Join("|",Program.Targets);}
  string HealthContext(){
   long serial=Volatile.Read(ref evidenceSerial);
   string targetKey=Current.Template+"|"+string.Join("|",Program.Targets)+"|"+(altHostsActive?"alt1":"alt0")+"|"+CatalogEvidenceRevision();
   if(windowSession.Interactive){
    long nowTick=Environment.TickCount64;
    long prevTick=Volatile.Read(ref cachedHealthCtxTick);
    if(prevTick>0&&nowTick-prevTick<1500L&&cachedHealthCtxSerial==serial&&cachedHealthCtxKey==targetKey)return cachedHealthCtx;
   }
   var network=NetworkRevisionForEvidence();
   if(network==null)return null;
   string computed=EvidenceContext.Hash(network+"|"+targetKey+"|"+ReadRecoveryJournal()+"|"+Recovery.ReadConflictBackup());
   if(windowSession.Interactive){cachedHealthCtx=computed;cachedHealthCtxSerial=serial;cachedHealthCtxKey=targetKey;Volatile.Write(ref cachedHealthCtxTick,Environment.TickCount64);}
   return computed;
  }
  bool failoverOfferRunning;
  async Task HealthTick(){
   if(healthSched==null||healthRunning||busy||benchRunning||exiting)return;
   // When the bridge is cleanly off and known, stay strictly event-driven (zero periodic idle polling/WMI/NIC checks).
   if(known&&!isActive&&!needsRestore&&!altHostsActive&&!recoveryNeeded)return;
   if(routeWatcher==null||!routeWatcher.Subscribed||(Environment.TickCount64-Volatile.Read(ref lastFallbackNetworkCheckMs))>=60000L)NetworkMaybeChanged();
   if(isActive&&!TransportConfirmed&&!evidenceUncertain&&!recoveryNeeded&&!healthRunning)healthSched.Trigger(HealthTrigger.Manual);
   // Background checks follow HealthScheduler's Light/Periodic cadence rather than Doctor.Freshness.
   if(!healthSched.TryStart(out var trigger))return;
   var cts=healthCts;if(cts==null)return;
   CancellationToken token;try{token=cts.Token;}catch(ObjectDisposedException){return;}
   int serial=opSerial;long revision=Volatile.Read(ref evidenceSerial);string context=HealthContext();
   healthRunning=true;
   if(isActive&&!BridgeVerified&&!IsDisposed){UpdateDetailsText();UpdateButtons();}
   HealthReport report=null;
   try{report=await Task.Run(()=>healthMon.CheckAsync(trigger,token));}
   catch(OperationCanceledException){healthSched.Finished(HealthKind.Unknown,false,contextDrifted:true);healthRunning=false;if(!IsDisposed){UpdateDetailsText();UpdateButtons();}return;}
   catch(Exception e){healthRunning=false;if(!IsDisposed)InvalidateNetworkEvidence();Log("Проверка моста не удалась: "+e.Message);healthSched.Finished(HealthKind.Unknown);return;}
   healthRunning=false;
   ResetEvidenceContextCache();
   bool superseded=!busy&&(serial!=opSerial||revision!=Volatile.Read(ref evidenceSerial));
   bool ctxDrifted=!busy&&!superseded&&(context==null||context!=HealthContext());
   bool ctxInvalid=superseded||ctxDrifted;
   healthSched.Finished(ctxInvalid?HealthKind.Unknown:report.Kind,!ctxInvalid&&report.Kind==HealthKind.Suspect,contextDrifted:ctxInvalid);
   if(IsDisposed)return;
   // An operation started during the check: this report describes the state before it, so it is not shown. The check runs again once the operation has settled.
   if(busy){healthSched.Trigger(HealthTrigger.Manual);return;}
   // A newer operation or evidence refresh superseded this in-flight check; drop the stale report without wiping fresh evidence.
   if(superseded){UpdateDetailsText();UpdateButtons();return;}
   if(ctxDrifted){InvalidateNetworkEvidence();return;}
   ApplyHealth(report);
   if(isActive&&activeBridgeScope.HasFlag(BridgeScope.Google))await RefreshSavedBrowserStatusAsync();
  }
  readonly BetaAutoReserveRuntime autoReserveRuntime=new BetaAutoReserveRuntime();bool autoReserveRunning;
#if TESTS
  internal Func<bool,Task<SwitchOutcome>> AlternativeSearchForTest;
#endif
  internal static string AutoReserveStatePath=>Path.Combine(AppSettings.UserDataDir,"auto-reserve-state.json");
  internal BetaAutoReserveRuntime AutoReserveRuntime=>autoReserveRuntime;
  internal void ConfigureAutoReserveStore(string path,DateTime? nowUtc=null)=>autoReserveRuntime.AttachStore(string.IsNullOrWhiteSpace(path)?null:new AutoReserveStateStore(path),nowUtc??DateTime.UtcNow);
  internal bool AutoReserveEffective=>BetaAutoReserveRuntime.Enabled(settings);
  internal bool CanOfferFor(HealthReport failure)=>!IsDisposed&&!busy&&!benchRunning&&!scopeApplying&&known&&isActive&&needsRestore&&!recoveryNeeded&&
   !partialBridge&&!altHostsActive&&!trustRevokedWhileActive&&!scopePendingApply&&!HasPendingScopeChange&&
   ReferenceEquals(failure,health)&&failure?.Kind==HealthKind.Drift&&failure.Code==HealthMonitor.ProviderDown&&
   AllowsAutomaticAction(failure)&&
   failure.Utc<=DateTime.UtcNow&&DateTime.UtcNow-failure.Utc<Doctor.Freshness&&
   DohTemplatePolicy.AreEqual(Current?.Template,activeTemplate);
  internal static bool IsHttpRefusalReport(HealthReport r)=>r!=null&&!string.IsNullOrEmpty(r.Detail)&&(
   r.Detail.Contains("HTTP_REFUSAL",StringComparison.OrdinalIgnoreCase)||
   r.Detail.Contains("/sorry",StringComparison.OrdinalIgnoreCase)||
   r.Detail.Contains("ANTIBOT",StringComparison.OrdinalIgnoreCase)||
   r.Detail.Contains("RATELIMIT",StringComparison.OrdinalIgnoreCase)||
   r.Detail.Contains("HTTP 429",StringComparison.OrdinalIgnoreCase)||
   Doctor.HttpStatusCodes(r.Detail).Contains(429)||
   Doctor.IsHttpRefusal(r.Detail));
  internal static bool IsIncompleteReport(HealthReport r)=>r==null||r.Kind==HealthKind.Unknown||r.Code==HealthMonitor.Unknown||(
   !string.IsNullOrEmpty(r.Detail)&&(
    r.Detail.Contains("NETWORK_ADMISSION_TIMEOUT",StringComparison.OrdinalIgnoreCase)||
    r.Detail.Contains("INCOMPLETE",StringComparison.OrdinalIgnoreCase)||
    r.Detail.Contains("TLS_TIMEOUT",StringComparison.OrdinalIgnoreCase)||
    r.Detail.Contains("SYSTEM_AAAA_UNCONFIRMED",StringComparison.OrdinalIgnoreCase)||
    r.Detail.Contains("SYSTEM_DNS_TIMEOUT",StringComparison.OrdinalIgnoreCase)||
    r.Detail.Contains("SYSTEM_DNS_PROBE_FAILED",StringComparison.OrdinalIgnoreCase)));
  internal static bool IsFreshForAutomaticAction(HealthReport r){if(r==null||r.Utc==default)return false;var now=DateTime.UtcNow;return r.Utc<=now&&now-r.Utc<Doctor.Freshness;}
  internal static bool AllowsAutomaticAction(HealthReport r)=>r!=null&&r.Kind==HealthKind.Drift&&r.CanFix&&!r.Light&&IsFreshForAutomaticAction(r)&&!IsHttpRefusalReport(r)&&!IsIncompleteReport(r);
  HealthReport offeredFailure;
  string offeredContext;
  async Task AutoReserveAsync(){
   if(IsDisposed||busy||autoReserveRunning||autoReserveRuntime.Stopped||autoReserveRuntime.StorageBlocked||settings.AutoFailover)return;
   if(assisted!=null&&(assisted.ManualOff||assisted.RecoveryPending)){if(assisted.ManualOff)autoReserveRuntime.Stop();return;}
   var from=Current?.Name;
   if(string.IsNullOrEmpty(from))return;
   var failure=health;
   // G07: HTTP 429 / /sorry / HTTP refusal / Light checks / incomplete probes / unknown resolver never authorize automatic switching.
   if(!AllowsAutomaticAction(failure))return;
   long capturedRev=Volatile.Read(ref evidenceSerial);
   bool resolverKnown=!string.IsNullOrWhiteSpace(activeTemplate)&&!string.IsNullOrEmpty(HealthContext());
   autoReserveRunning=true;
   try{
    await OfferAlternativeAsync(Current,failure,true,lifeCts.Token);
    if(!CanOfferFor(failure)||!AutoReserveEffective||autoReserveRuntime.Stopped||Current?.Name!=from||capturedRev!=Volatile.Read(ref evidenceSerial)||offeredContext!=HealthContext()||IsHttpRefusalReport(failure))return;
    var o=offer;
    if(o==null||offeredFailure!=failure)return;
    // H08: offer mode wins a mid-search conflict; keep the offer visible but never consume an auto decision.
    if(settings.AutoFailover){
     history.Append("auto-reserve-deferred","AUTORESERVE_OFFER_MODE",false,o.ProfileId);
     LogEvent(L.T("Автопереключение отложено: включён режим предложения"),"auto-reserve deferred: AutoFailover offer mode is enabled ("+o.ProfileId+")");
     return;
    }
    // G07: never auto-switch to an unknown or experimental profile without explicit user consent.
    var targetProfile=profiles.FirstOrDefault(p=>string.Equals(p.SelectionId,o.ProfileId,StringComparison.OrdinalIgnoreCase)||string.Equals(p.Name,o.ProfileId,StringComparison.OrdinalIgnoreCase));
    if(targetProfile==null||targetProfile.Experimental){
     history.Append("auto-reserve","AUTORESERVE_EXPERIMENTAL_REFUSED",false,o.ProfileId);
     LogEvent(L.T("Автопереключение на экспериментальный профиль требует явного согласия"),"auto-reserve refused experimental/unknown target ("+o.ProfileId+")");
     return;
    }
    // H32: verify live state BEFORE consuming a decision slot in the hourly budget.
    if(IsDisposed||busy||!CanOfferFor(failure)||!AutoReserveEffective||autoReserveRuntime.Stopped||settings.AutoFailover||Current?.Name!=from||capturedRev!=Volatile.Read(ref evidenceSerial)||offeredContext!=HealthContext()||(assisted!=null&&(assisted.ManualOff||assisted.RecoveryPending))){
     history.Append("auto-reserve-cancelled","AUTORESERVE_CONTEXT_CHANGED",false,o.ProfileId);
     return;
    }
    var evidence=failure.Kind==HealthKind.Drift&&failure.Code==HealthMonitor.ProviderDown&&!failure.Light
     ?ReserveEvidence.ConfirmedProviderFailure
     :ReserveEvidence.SuspectTimeout;
    autoReserveRuntime.BeginAttempt(from,o.ProfileId,capturedRev);
    var code=autoReserveRuntime.Decide(from,o.ProfileId,capturedRev,Volatile.Read(ref evidenceSerial),DateTime.UtcNow,resolverKnown,evidence);
    if(code!=null){
     history.Append("auto-reserve",code,false,o.ProfileId);
     LogEvent(L.T("Автопереключение на резервный профиль отложено"),"auto-reserve "+code+" ("+o.ProfileId+")");
     return;
    }
    history.Append("auto-reserve-decision","AUTORESERVE_DECISION",false,o.ProfileId);
    LogEvent(L.F("Решение об автопереключении на {0} (выполняется попытка)",o.ProfileId),"auto-reserve decision (not yet confirmed) for "+o.ProfileId);
    await SwitchToOfferedAsync(fromAutoReserve:true);
   }finally{autoReserveRunning=false;}
  }
  async Task FailoverOfferAsync(){
   if(IsDisposed||busy||failoverOfferRunning)return;
   if(assisted!=null&&(assisted.ManualOff||assisted.RecoveryPending))return;
   failoverOfferRunning=true;
   try{
    var now=DateTime.UtcNow;failover.Failed(Current.Name,now);
    var refused=failover.Refusal(null,now);
    if(refused!=null){history.Append("failover-refused",refused,false,Current.Custom?"custom":Current.Name);return;}
    var failure=health;
    await OfferAlternativeAsync(Current,failure,false,lifeCts.Token);
    if(!CanOfferFor(failure)||!settings.AutoFailover)return;
    var o=offer;if(o==null||offeredFailure!=failure)return;
    var refusedOffer=failover.Refusal(o.ProfileId,DateTime.UtcNow);
    if(refusedOffer!=null){offer=null;history.Append("failover-refused",refusedOffer,false,o.ProfileId);UpdateButtons();return;}
    failover.Offered(DateTime.UtcNow);
    history.Append("failover-offer",HealthMonitor.ProviderDown,true,o.ProfileId);
    Notify(L.F("Провайдер {0} не отвечает. Переключить на {1}?",Current.Name,o.ProfileId));
   }finally{failoverOfferRunning=false;}
  }
  internal void ApplyHealth(HealthReport r){
   if(assisted!=null&&(assisted.RecoveryPending||assisted.ManualOff&&r.Kind!=HealthKind.Off)){if(assisted.ManualOff)autoReserveRuntime.Stop();offer=null;InvalidateNetworkEvidence();return;}
   if(r.Kind==HealthKind.Healthy&&(r.Utc==default||r.Utc>DateTime.UtcNow||DateTime.UtcNow-r.Utc>=Doctor.Freshness)){InvalidateNetworkEvidence();return;}
   if(r.Kind==HealthKind.Off&&(isActive||needsRestore||altHostsActive)){
    health=null;lastCheck=r;lastNotifiedCode=null;serviceReport=null;altHostsActive=false;partialBridge=false;
    InvalidateNetworkEvidence();ShowJournalHint();ScheduleStatusResync();return;
   }
   // An offer to switch provider belongs to a provider failure. A healthy report (the provider answers again) or a drift that is not about the provider (the rules)
   // makes it stale: it must neither linger nor hide "Починить". A provider-down drift keeps it (the repair has already failed once).
   if(offer!=null&&(r.Kind==HealthKind.Healthy||(r.Kind==HealthKind.Drift&&r.Code!=HealthMonitor.ProviderDown))){offer=null;UpdateButtons();}
   // The light provider check knows only about the provider. A healthy light report clears an earlier provider-down drift and nothing else;
   // a failing one never replaces a different drift the full check has shown (the repair covers both).
   if(r.Light&&r.Kind==HealthKind.Healthy){
    lastCheck=r;providerEvidenceRevision=Volatile.Read(ref evidenceSerial);providerEvidenceIdentity=ProviderHealthIdentity();
    if(health!=null&&health.Code==HealthMonitor.ProviderDown){health=null;lastNotifiedCode=null;if(!string.IsNullOrEmpty(last))Present(last);else{UpdateDetailsText();UpdateButtons();}}
    else UpdateSummary();
    return;
   }
   if(r.Light&&r.Kind==HealthKind.Drift&&health!=null&&health.Code!=r.Code)return;
   lastCheck=r;providerEvidenceRevision=Volatile.Read(ref evidenceSerial);providerEvidenceIdentity=ProviderHealthIdentity();
   if(r.Kind==HealthKind.Unknown){InvalidateNetworkEvidence();LogEvent(L.T("Проверка моста не удалась. Мост не менялся."),"Проверка моста не удалась ("+r.Detail+"). Мост не менялся.");return;}
   if(r.Kind==HealthKind.Suspect){InvalidateNetworkEvidence();var si=CodeTable.Known(r.Code)?CodeTable.Lookup(r.Code):null;LogEvent(L.T("Проверка моста: ")+(si!=null?si.Title:r.Code)+L.T(", перепроверяю…"),"Проверка моста: "+r.Code+", подтверждаю повторной проверкой.");return;}
   if(r.Kind==HealthKind.Off||r.Kind==HealthKind.Healthy){
    evidenceUncertain=false;
    if(r.Kind==HealthKind.Healthy){checksPassed=true;networkEvidenceUtc=r.Utc;}
    else{checksPassed=false;networkEvidenceUtc=default;serviceReport=null;}
    if(health!=null){health=null;lastNotifiedCode=null;if(r.Kind==HealthKind.Healthy&&!string.IsNullOrEmpty(last))Present(last);else{UpdateDetailsText();UpdateButtons();}}
    else{UpdateDetailsText();UpdateButtons();}
    return;
   }
   // Drift: keep altHostsActive=true on ALT_HOSTS_ACTIVE drift so the user retains one-click "Отключить запасной режим" rollback.
   serviceReport=null;health=r;var info=CodeTable.Lookup(r.Code);
   if(r.Code=="RECOVERY_REQUIRED"){recoveryNeeded=true;needsRestore=true;isActive=false;checksPassed=false;StatusInfo("RECOVERY_REQUIRED");subLabel.Text=CompactStatusDetail;lastCode=info.Code;}
   else if(!recoveryNeeded){
    bool partialUpgrade=string.Equals(r.Detail,"PARTIAL_UPGRADE_AVAILABLE",StringComparison.Ordinal);
    if(partialUpgrade){partialBridge=true;}
    else if(r.Code!=HealthMonitor.ProviderDown){isActive=false;}
    checksPassed=false;StatusInfo(r.Code);subLabel.Text=CompactStatusDetail;lastCode=info.Code;
   }
   UpdateButtons();
   bool search=CanOfferFor(r)&&!failoverOfferRunning&&!autoReserveRunning;
   // G07: on conflicting legacy flags (both AutoFailover + BetaAutoReserve), safer offer mode wins and logs clearly.
   if(search&&settings.AutoFailover&&AutoReserveEffective){
    LogEvent(L.T("Конфликт настроек авторезерва: выбрано безопасное предложение"),"auto-reserve conflict: AutoFailover+BetaAutoReserve both enabled; offering instead of auto-switching");
    _=FailoverOfferAsync();
   }
   else if(search&&FailoverGuard.Triggered(settings.AutoFailover,r))_=FailoverOfferAsync();
   else if(search&&AutoReserveEffective&&AllowsAutomaticAction(r))_=AutoReserveAsync();
   else if(r.CanFix&&!autoReserveRunning&&AllowsAutomaticAction(r))_=AutoRepairAsync(r);
   if(lastNotifiedCode!=r.Code){
    lastNotifiedCode=r.Code;
    LogEvent(L.T("Проверка моста: ")+info.Title+". "+info.Text,"Проверка моста: "+info.Title+". "+info.Text+" "+info.Action+" ["+r.Code+(string.IsNullOrEmpty(r.Detail)?"":": "+r.Detail)+"]");
    history.Append("health",r.Code,false,Current.Custom?"custom":Current.Name);
    Notify(info.Title+". "+info.Action);
   }
  }
  async Task OfferAlternativeAsync(ProfileItem failed,HealthReport failure,bool automatic,CancellationToken ct){
   const string reason=HealthMonitor.ProviderDown;
   ResetEvidenceContextCache();
   string origin=HealthContext();
   if(origin==null||!CanOfferFor(failure))return;
   if(assisted!=null&&(assisted.ManualOff||assisted.RecoveryPending))return;
   int capturedSerial=opSerial;long capturedEvidence=Volatile.Read(ref evidenceSerial);
   bool settledTitle=false;
   offer=null;Title(FindingProviderTitle);
   Log("Профиль «"+failed.Name+"» не дал рабочих адресов ("+reason+"). Проверяю остальные профили каталога: только чтение, мост не меняется.");
   try{
    SwitchOutcome res;
    string poolContext=BenchmarkContext();
    try{
#if TESTS
     if(AlternativeSearchForTest!=null)res=await AlternativeSearchForTest(automatic);
     else
#endif
     {
      var preferred=ProviderPool.Usable(settings.Pool,DateTime.UtcNow,failed.Name,poolContext);
      using(var live=new LiveTransport())res=await Task.Run(()=>ProviderSwitch.FindAsync(ProviderSwitch.Pool(ProfileCatalog.BuiltIn,settings.SavedAddrs,DateTime.UtcNow),failed.Name,live,new BenchOptions(),ct,preferred));
     }
    }
    catch(OperationCanceledException){return;}
    catch(Exception e){Log("Другого провайдера найти не удалось: "+e.Message);return;}
    if(!CanOfferFor(failure)||ct.IsCancellationRequested||(automatic?(!AutoReserveEffective||autoReserveRuntime.Stopped):!settings.AutoFailover))return;
    ResetEvidenceContextCache();
    if(origin!=HealthContext()||res.Kind==SwitchKind.Cancelled||IsDisposed||capturedSerial!=opSerial||capturedEvidence!=Volatile.Read(ref evidenceSerial)||poolContext==null||poolContext!=BenchmarkContext()||assisted!=null&&(assisted.ManualOff||assisted.RecoveryPending))return;
    if(res.Kind==SwitchKind.Offer&&profiles.Any(x=>x.Name==res.Offer.ProfileId)){
     offeredContext=origin;offeredFailure=failure;
     res.Offer.Reason=reason;res.Offer.ContextStale=ProviderPool.IsContextStale(settings.Pool,res.Offer.ProfileId,poolContext);offer=res.Offer;
     autoReserveRuntime.RecordProposal(failed.Name,res.Offer.ProfileId,capturedEvidence,DateTime.UtcNow);
     var info=CodeTable.Lookup("PROVIDER_SWITCH_OFFERED");lastCode=info.Code;
     SwitchOfferStatus(failed.Name,res.Offer.ProfileId,res.Offer.ContextStale);subLabel.Text=CompactStatusDetail;settledTitle=true;
     Log(info.Title+": «"+res.Offer.ProfileId+"» (проверено профилей: "+res.Checked+"). "+info.Action);
     history.Append("switch-offer",info.Code,true,res.Offer.ProfileId);
    }else{
     ShowFailure("NO_WORKING_PROVIDER");settledTitle=true;
     history.Append("switch-offer","NO_WORKING_PROVIDER",false,failed.Custom?"custom":failed.Name);
    }
    UpdateButtons();
   }finally{
    if(!IsDisposed&&!settledTitle&&capturedSerial==opSerial&&!busy){Title(()=>BridgeTitle);UpdateButtons();}
   }
  }
  async Task SwitchToOfferedAsync(bool fromAutoReserve=false){
   if(assisted!=null&&(assisted.ManualOff||assisted.RecoveryPending)){if(assisted.ManualOff)autoReserveRuntime.Stop();offer=null;UpdateButtons();return;}
   var o=offer;if(o==null||busy||!known)return;
   ResetEvidenceContextCache();
   if(o.Reason==HealthMonitor.ProviderDown&&(!CanOfferFor(offeredFailure)||o.FromId!=Current.Name||offeredContext!=HealthContext())){
    if(fromAutoReserve)autoReserveRuntime.RecordSwitchResult(o.FromId,o.ProfileId,Volatile.Read(ref evidenceSerial),confirmed:false,cancelled:true,"AUTORESERVE_CONTEXT_CHANGED",DateTime.UtcNow);
    offer=null;InvalidateNetworkEvidence();healthSched?.Trigger(HealthTrigger.Manual);return;
   }
   int i=profiles.FindIndex(x=>x.Name==o.ProfileId);if(i<0){offer=null;UpdateButtons();return;}
   int prevIdx=profileSelect.SelectedIndex;string prevId=settings.Profile;
   string attemptFrom=o.FromId;long attemptRev=Volatile.Read(ref evidenceSerial);
   await ProviderSwitch.ApplyAsync(o,id=>true,async id=>{
    if(fromAutoReserve&&(IsDisposed||busy||!AutoReserveEffective||autoReserveRuntime.Stopped||settings.AutoFailover||!CanOfferFor(offeredFailure)||offeredContext!=HealthContext()||(assisted!=null&&(assisted.ManualOff||assisted.RecoveryPending)))){
     autoReserveRuntime.RecordSwitchResult(attemptFrom,id,attemptRev,confirmed:false,cancelled:true,"AUTORESERVE_CONTEXT_CHANGED",DateTime.UtcNow);
     history.Append("auto-reserve-cancelled","AUTORESERVE_CONTEXT_CHANGED",false,id);
     offer=null;UpdateButtons();return;
    }
    if(fromAutoReserve){
     autoReserveRuntime.RecordAttempt(attemptFrom,id,attemptRev,DateTime.UtcNow);
     history.Append("auto-reserve-attempt","AUTORESERVE_ATTEMPT",false,id);
     LogEvent(L.F("Попытка переключения на резервный профиль {0}",id),"auto-reserve attempt for "+id+" (awaiting confirmation)");
    }
    profileSelect.SetSelectedSilently(i);settings.Profile=profiles[i].SelectionId;offer=null;UpdateDetailsText();
    Log("Переключение на «"+id+"»: начинаю обычное подключение.");
    await MutateCore("enable",false,false);
    if(IsDisposed)return;
    if(isActive&&!recoveryNeeded&&!partialBridge&&checksPassed&&DohTemplatePolicy.AreEqual(activeTemplate,profiles[i].Template)){
     SaveSettings();failover.Switched(DateTime.UtcNow);
     if(fromAutoReserve){
      autoReserveRuntime.RecordSwitchResult(attemptFrom,id,attemptRev,confirmed:true,cancelled:false,"AUTORESERVE_SWITCH_CONFIRMED",DateTime.UtcNow);
      history.Append("auto-reserve-confirmed","AUTORESERVE_SWITCH_CONFIRMED",true,id);
      LogEvent(L.F("Смена на резервный профиль {0} подтверждена",id),"auto-reserve confirmed switch to "+id,"OK");
     }
    }else{
     if(fromAutoReserve){
      bool cancelled=lastCode=="UAC_CANCELLED"||lastCode=="EXPLICIT_TRUST_DECLINED"||assisted?.ManualOff==true;
      string resCode=cancelled?"AUTORESERVE_CANCELLED":"AUTORESERVE_SWITCH_FAILED";
      autoReserveRuntime.RecordSwitchResult(attemptFrom,id,attemptRev,confirmed:false,cancelled:cancelled,resCode,DateTime.UtcNow,lastCode);
      history.Append(cancelled?"auto-reserve-cancelled":"auto-reserve-failed",resCode,false,id);
      LogEvent(cancelled?L.F("Автопереключение на {0} отменено",id):L.F("Смена на резервный профиль {0} не подтверждена",id),"auto-reserve "+resCode+" for "+id+(string.IsNullOrEmpty(lastCode)?"":" ("+lastCode+")"),"WARN");
     }
     if(prevIdx>=0&&prevIdx<profiles.Count){
      profileSelect.SetSelectedSilently(prevIdx);settings.Profile=prevId;UpdateDetailsText();MarkSelectedRow();
     }
    }
   });
  }
 }
}
