using System;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 public sealed partial class MainForm {
  partial void ReadRecoveryJournalForTests(ref bool handled,ref string journal);
  string ReadRecoveryJournal(){bool handled=false;string journal=null;ReadRecoveryJournalForTests(ref handled,ref journal);return handled?journal:Recovery.ReadJournal();}
  internal static bool DiagnosisPassed(string output){
   try{using(var doc=JsonDocument.Parse(output))return doc.RootElement.TryGetProperty("NrptEffective",out var n)&&n.ValueKind==JsonValueKind.String&&(n.GetString().StartsWith("Policy + Windows resolver answers match")||n.GetString().StartsWith("Alternative hosts entries match Windows resolver"));}catch{return false;}
  }
  internal (long Revision,string Context) CaptureDiagnosticContext()=>(Volatile.Read(ref evidenceSerial),HealthContext());
  // O1-01 (C01): the diagnostic evidence context as a typed snapshot context. HealthContext()
  // already binds network revision, route, targets/profile and journal, so it fills both the
  // network and config revision slots until O1-02 splits the projection per surface.
  internal SnapshotContext CaptureSnapshotContext(){
   string context=HealthContext();
   return new SnapshotContext("mainform-diagnostic",context,context,Volatile.Read(ref evidenceSerial),null,DateTimeOffset.UtcNow);
  }
  // O1-02: the main window's fields as a snapshot. Client stays Unknown here because the
  // bridge path makes no client observation; DNS/TLS layers never claim AppResponseObserved.
  internal StateSnapshot CaptureStateSnapshot(){
   var ctx=CaptureSnapshotContext();
   VerificationState layerState=BridgeVerified?VerificationState.Verified
    :(Checking||healthRunning)?VerificationState.Running
    :evidenceUncertain?VerificationState.Unknown:VerificationState.NotRun;
   var layers=new[]{new LayerVerification("dns",layerState,"",null,DateTimeOffset.UtcNow),new LayerVerification("tls",layerState,"",null,DateTimeOffset.UtcNow)};
   return new StateSnapshot(ctx,
    known?ConfigurationState.Ready:ConfigurationState.Unconfigured,
    !known?SystemChangesState.Unknown:recoveryNeeded?SystemChangesState.Restoring:partialBridge?SystemChangesState.Partial:(isActive||altHostsActive)?SystemChangesState.Applied:needsRestore?SystemChangesState.Applying:SystemChangesState.NoOwnedChanges,
    !known?ConnectionModeState.Uncertain:altHostsActive?ConnectionModeState.HostsReserve:isActive?ConnectionModeState.ManagedDoH:ConnectionModeState.Direct,
    ClientState.Unknown,PatcherState.Unchecked,
    recoveryNeeded?RecoveryState.Required:needsRestore?RecoveryState.Available:RecoveryState.None,
    busy?BackgroundTaskState.Running:BackgroundTaskState.Terminal,
    UpdateAreaState.Unknown,layers);
  }
  internal StatusProjection CurrentStatusProjection()=>StatusProjection.Project(CaptureStateSnapshot(),CaptureSnapshotContext(),new[]{"dns","tls"});
  internal void ApplyDiagnosticEvidence(string output,(long Revision,string Context) captured){
   var capturedContext=new SnapshotContext("mainform-diagnostic",captured.Context,captured.Context,captured.Revision,null,DateTimeOffset.UtcNow);
   if(capturedContext.ClassifyAgainst(CaptureSnapshotContext()).Kind!=SnapshotClassification.Current){InvalidateNetworkEvidence();return;}
   checksPassed=DiagnosisPassed(output);networkEvidenceUtc=DateTime.UtcNow;evidenceUncertain=!checksPassed;
  }
  async Task Run(string action){
   currentCts?.Cancel();currentCts?.Dispose();currentCts=CancellationTokenSource.CreateLinkedTokenSource(lifeCts.Token);var token=currentCts.Token;SetBusy(true);int serial=opSerial;
   try{
    var p=Current;var captured=CaptureDiagnosticContext();var result=await Program.Engine(action,false,false,p.Servers,p.Template,p.Custom?null:p.Name,token);
    if(IsDisposed||serial!=opSerial)return;
    if(action=="diagnose"){Log("Диагностика:");LogBlock(result.Output);ApplyDiagnosticEvidence(result.Output,captured);lastDiagnosis=result;history.Append("diagnose",CodeOfOutput(result.Output),result.Code==0,p.Custom?"custom":p.Name);}
    // enable/restore already return post-operation status, avoiding a redundant engine start.
    var direct=StatusFromOperation(action,result.Code,result.Output);
    Present(direct??result.Output);
   }catch(OperationCanceledException){if(!IsDisposed&&serial==opSerial)Title(()=>L.T("Операция отменена"));}
   finally{if(!IsDisposed&&serial==opSerial)SetBusy(false);}
  }
  internal static string StatusFromOperation(string action,int code,string output){
   if(code!=0||string.IsNullOrWhiteSpace(output))return null;
   try{
    using(var doc=JsonDocument.Parse(output)){
     var r=doc.RootElement;
     if(action=="restore")r=r.TryGetProperty("Status",out var st)?st:default;
     if(r.ValueKind!=JsonValueKind.Object||!r.TryGetProperty("State",out var s)||s.ValueKind!=JsonValueKind.String||!r.TryGetProperty("JournalPhase",out _))return null;
     return r.GetRawText();
    }
   }catch{return null;}
  }
  bool Checking=>checking&&needsRestore&&!recoveryNeeded&&!busy;
  void ShowJournalHint(){
   string journal=ReadRecoveryJournal();string ph=Recovery.PhaseOfJournal(journal);
   known=true;checking=true;Detail(null);isActive=false;checksPassed=false;addrSource="";
   if(ph==null||ph=="Restored"){needsRestore=false;recoveryNeeded=false;Title(()=>L.T("Мост отключён"));}
   else if(ph=="Active"){needsRestore=true;recoveryNeeded=false;Title(()=>L.T("Проверка DNS…"));}
   else{needsRestore=true;recoveryNeeded=true;var ri=StatusInfo("RECOVERY_REQUIRED");lastCode=ri.Code;lastInstruction=Recovery.BuildInstruction(journal);}
   AdoptPending();
   UpdateDetailsText();UpdateButtons();
  }
  void ShowCrashNotice(){
   var c=CrashGuard.Current;if(c==null||c.Kind==CrashGuard.Kind.None)return;
   if(c.Kind==CrashGuard.Kind.InterruptedChange){
    Log("Прошлый сеанс завершился во время изменения DNS (фаза журнала: "+c.JournalPhase+"). Нужно «Восстановить».");
    Detail(()=>L.T("Прошлый запуск прервался во время изменения DNS. Нажмите «Восстановить»."));
   }else Log("Прошлый сеанс завершился некорректно. По журналу мост активен; состояние будет проверено.");
  }
  TaskCompletionSource<bool> statusRead;
  int statusReadSerial;
  async Task RefreshStatus(bool conflictCheck=false){
   if(busy||exiting||IsDisposed||!readUi.CanReadStatus)return;
   int serial=opSerial;
   while(refreshing){
    // A read started before the mutation cannot supply its result. Serialize a fresh read behind it.
    var inflight=statusRead;
    if(inflight==null||statusReadSerial==serial)return;
    await inflight.Task;
    if(busy||exiting||IsDisposed||serial!=opSerial||!readUi.CanReadStatus)return;
   }
   var myRead=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
   statusRead=myRead;
   statusReadSerial=serial;refreshing=true;
   try{
    UpdateButtons();PerfLog.Mark("status begin");
    var p=Current;
    var r=await readUi.ReadStatusAsync(p.Servers,p.Template,p.Custom?null:p.Name,lifeCts.Token);
    if(!busy&&serial==opSerial&&!IsDisposed){
     checking=false;Present(r.Output);
     if(conflictCheck){
      string code=CodeOfOutput(r.Output);
      history.Append("conflict-check",string.IsNullOrEmpty(code)?"ENGINE_ERROR":CodeTable.TokenOf(code),r.Code==0&&known&&!HasBlockingPolicyConflict,p.Custom?"custom":p.Name);
     }
     if(isActive&&!TransportConfirmed&&!healthRunning&&!recoveryNeeded&&windowSession.Interactive&&healthSched!=null){
      healthSched.Trigger(HealthTrigger.Manual);
      _=HealthTick();
     }
    }
   }catch(OperationCanceledException){}
   catch(Exception e){Log("Проверка состояния не удалась: "+e.Message);}
   finally{
    refreshing=false;
    myRead.TrySetResult(true);
    if(ReferenceEquals(statusRead,myRead))statusRead=null;
    PerfLog.Mark("status end");if(!IsDisposed){if(!busy&&serial==opSerial)checking=false;UpdateDetailsText();UpdateButtons();}
   }
  }
  internal void ScheduleStatusResync(){
   if(windowSession.Interactive&&!exiting&&IsHandleCreated&&!IsDisposed){
    try{BeginInvoke(new Action(()=>{if(!exiting&&!IsDisposed&&!busy)_=RefreshStatus();}));}
    catch(Exception ex)when(ex is InvalidOperationException||ex is ObjectDisposedException){}
   }
  }
  static string CodeOfOutput(string json){
   try{using(var doc=JsonDocument.Parse(json)){var r=doc.RootElement;if(r.TryGetProperty("Code",out var c)&&c.ValueKind==JsonValueKind.String)return c.GetString();if(r.TryGetProperty("Status",out var st)&&st.TryGetProperty("Code",out var c2)&&c2.ValueKind==JsonValueKind.String)return c2.GetString();}}catch{}
   return "";
  }
 }
}
