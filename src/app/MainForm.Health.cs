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
   if(windowSession.Interactive){try{routeWatcher=new RouteWatcher(()=>NetworkMaybeChanged());}catch{}}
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
   checksPassed=false;networkEvidenceUtc=default;speed=null;evidenceUncertain=needsRestore;MarkBenchStale();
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
   if(isActive&&!BridgeVerified&&!evidenceUncertain&&!recoveryNeeded&&!healthRunning)healthSched.Trigger(HealthTrigger.Manual);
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
  }
  async Task FailoverOfferAsync(){
   if(IsDisposed||busy||failoverOfferRunning)return;
   if(assisted!=null&&(assisted.ManualOff||assisted.RecoveryPending))return;
   failoverOfferRunning=true;
   try{
    var now=DateTime.UtcNow;failover.Failed(Current.Name,now);
    var refused=failover.Refusal(null,now);
    if(refused!=null){history.Append("failover-refused",refused,false,Current.Custom?"custom":Current.Name);return;}
    await OfferAlternativeAsync(Current,"PROVIDER_DOWN",lifeCts.Token);
    if(IsDisposed||busy)return;
    var o=offer;if(o==null)return;
    var refusedOffer=failover.Refusal(o.ProfileId,DateTime.UtcNow);
    if(refusedOffer!=null){offer=null;history.Append("failover-refused",refusedOffer,false,o.ProfileId);UpdateButtons();return;}
    failover.Offered(DateTime.UtcNow);
    history.Append("failover-offer","PROVIDER_DOWN",true,o.ProfileId);
    Notify(L.F("Провайдер {0} не отвечает. Переключить на {1}?",Current.Name,o.ProfileId));
   }finally{failoverOfferRunning=false;}
  }
  internal void ApplyHealth(HealthReport r){
   if(assisted!=null&&(assisted.RecoveryPending||assisted.ManualOff&&r.Kind!=HealthKind.Off)){offer=null;InvalidateNetworkEvidence();return;}
   if(r.Kind==HealthKind.Healthy&&(r.Utc==default||r.Utc>DateTime.UtcNow||DateTime.UtcNow-r.Utc>=Doctor.Freshness)){InvalidateNetworkEvidence();return;}
   if(FailoverGuard.Triggered(settings.AutoFailover,r)&&!busy&&known&&!recoveryNeeded)_=FailoverOfferAsync();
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
    else{checksPassed=false;networkEvidenceUtc=default;}
    if(health!=null){health=null;lastNotifiedCode=null;if(r.Kind==HealthKind.Healthy&&!string.IsNullOrEmpty(last))Present(last);else{UpdateDetailsText();UpdateButtons();}}
    else{UpdateDetailsText();UpdateButtons();}
    return;
   }
   // Drift: keep altHostsActive=true on ALT_HOSTS_ACTIVE drift so the user retains one-click "Отключить запасной режим" rollback.
   health=r;var info=CodeTable.Lookup(r.Code);
   if(r.Code=="RECOVERY_REQUIRED"){recoveryNeeded=true;needsRestore=true;isActive=false;checksPassed=false;StatusInfo("RECOVERY_REQUIRED");subLabel.Text=CompactStatusDetail;lastCode=info.Code;}
   else if(!recoveryNeeded){
    bool partialUpgrade=string.Equals(r.Detail,"PARTIAL_UPGRADE_AVAILABLE",StringComparison.Ordinal);
    if(partialUpgrade){partialBridge=true;}
    else if(r.Code!=HealthMonitor.ProviderDown){isActive=false;}
    checksPassed=false;StatusInfo(r.Code);subLabel.Text=CompactStatusDetail;lastCode=info.Code;
   }
   UpdateButtons();
   if(r.CanFix)_=AutoRepairAsync(r);
   if(lastNotifiedCode!=r.Code){
    lastNotifiedCode=r.Code;
    LogEvent(L.T("Проверка моста: ")+info.Title+". "+info.Text,"Проверка моста: "+info.Title+". "+info.Text+" "+info.Action+" ["+r.Code+(string.IsNullOrEmpty(r.Detail)?"":": "+r.Detail)+"]");
    history.Append("health",r.Code,false,Current.Custom?"custom":Current.Name);
    Notify(info.Title+". "+info.Action);
   }
  }
  async Task OfferAlternativeAsync(ProfileItem failed,string reason,CancellationToken ct){
   if(assisted!=null&&(assisted.ManualOff||assisted.RecoveryPending))return;
   int capturedSerial=opSerial;
   offer=null;Title(FindingProviderTitle);
   Log("Профиль «"+failed.Name+"» не дал рабочих адресов ("+reason+"). Проверяю остальные профили каталога: только чтение, мост не меняется.");
   SwitchOutcome res;
   string poolContext=BenchmarkContext();
   var preferred=ProviderPool.Usable(settings.Pool,DateTime.UtcNow,failed.Name,poolContext);
   try{using(var live=new LiveTransport())res=await Task.Run(()=>ProviderSwitch.FindAsync(ProviderSwitch.Pool(ProfileCatalog.BuiltIn,settings.SavedAddrs,DateTime.UtcNow),failed.Name,live,new BenchOptions(),ct,preferred));}
   catch(OperationCanceledException){return;}
   catch(Exception e){Log("Другого провайдера найти не удалось: "+e.Message);return;}
   if(res.Kind==SwitchKind.Cancelled||IsDisposed||capturedSerial!=opSerial||assisted!=null&&(assisted.ManualOff||assisted.RecoveryPending))return;
   if(res.Kind==SwitchKind.Offer&&profiles.Any(x=>x.Name==res.Offer.ProfileId)){
    res.Offer.Reason=reason;res.Offer.ContextStale=ProviderPool.IsContextStale(settings.Pool,res.Offer.ProfileId,poolContext);offer=res.Offer;
    var info=CodeTable.Lookup("PROVIDER_SWITCH_OFFERED");lastCode=info.Code;
    SwitchOfferStatus(failed.Name,res.Offer.ProfileId,res.Offer.ContextStale);subLabel.Text=CompactStatusDetail;
    Log(info.Title+": «"+res.Offer.ProfileId+"» (проверено профилей: "+res.Checked+"). "+info.Action);
    history.Append("switch-offer",info.Code,true,res.Offer.ProfileId);
   }else{
    ShowFailure("NO_WORKING_PROVIDER");
    history.Append("switch-offer","NO_WORKING_PROVIDER",false,failed.Custom?"custom":failed.Name);
   }
   UpdateButtons();
  }
  async Task SwitchToOfferedAsync(){
   if(assisted!=null&&(assisted.ManualOff||assisted.RecoveryPending)){offer=null;UpdateButtons();return;}
   var o=offer;if(o==null||busy||!known)return;
   int i=profiles.FindIndex(x=>x.Name==o.ProfileId);if(i<0){offer=null;UpdateButtons();return;}
   int prevIdx=profileSelect.SelectedIndex;string prevId=settings.Profile;
   await ProviderSwitch.ApplyAsync(o,id=>true,async id=>{
    profileSelect.SetSelectedSilently(i);settings.Profile=profiles[i].SelectionId;offer=null;UpdateDetailsText();
    Log("Переключение на «"+id+"»: начинаю обычное подключение.");
    await Mutate("enable");
    if(IsDisposed)return;
    if(isActive&&string.Equals(activeTemplate,profiles[i].Template,StringComparison.OrdinalIgnoreCase)){
     SaveSettings();failover.Switched(DateTime.UtcNow);
    }else if(prevIdx>=0&&prevIdx<profiles.Count){
     profileSelect.SetSelectedSilently(prevIdx);settings.Profile=prevId;UpdateDetailsText();MarkSelectedRow();
    }
   });
  }
 }
}
