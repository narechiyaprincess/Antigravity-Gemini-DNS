using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 public sealed partial class MainForm {
  enum PatchBusyKind { None, Scanning, DryRun, ClosingApps, Applying, Restoring }

  static readonly PatchTargetId[] PatchTargets={PatchTargetId.Antigravity,PatchTargetId.AntigravityIde,PatchTargetId.CliAgy};

  RoundPanel patchStatusCard,patchActionCard,patchOutputCard;
  readonly Panel patchStatusDot=new Panel(),patchOutputIcon=new Panel();
  readonly Segmented patchTargetSel=new Segmented();
  readonly Label patchBadge=new Label(),patchPath=new Label(),patchVer=new Label(),patchCompat=new Label(),patchRuleCap=new Label(),patchOutputCap=new Label(),patchNote=new Label();
  readonly LinkLabel patchPathToggle=new LinkLabel();
  readonly PillSelect patchRuleSelect=new PillSelect{ShowSignalMeter=false},patchCopySelect=new PillSelect{ShowSignalMeter=false};
  readonly PillButton patchScanBtn=new PillButton(),patchBrowseBtn=new PillButton(),patchResetPathBtn=new PillButton(),patchCopyPathBtn=new PillButton(),patchCopyDetailsBtn=new PillButton(),patchDryBtn=new PillButton(),patchApplyBtn=new PillButton(),patchRestoreBtn=new PillButton();
  readonly PatchDetailPanel patchOutput=new PatchDetailPanel();
  System.Windows.Forms.Timer patchCopyFlashTimer,patchDetailsCopyFlashTimer;
  readonly ToolTip patchPathTip=Theme.CreateToolTip(8000);
  ContextMenuStrip patchBrowseMenu;

  readonly Dictionary<PatchTargetId,PatchTargetStatus> patchStatuses=new Dictionary<PatchTargetId,PatchTargetStatus>();
  readonly Dictionary<PatchTargetId,PatchDetailContent> patchSummaries=new Dictionary<PatchTargetId,PatchDetailContent>();
  readonly Dictionary<PatchTargetId,string> patchViewedCopies=new Dictionary<PatchTargetId,string>();
  readonly HashSet<PatchTargetId> patchBgPendingTargets=new HashSet<PatchTargetId>();
  readonly List<string> patchCopyPaths=new List<string>();
  PatchTargetId patchTarget=PatchTargetId.Antigravity;
  PatchBusyKind patchBusyKind=PatchBusyKind.None;
  bool patchBusy=>patchBusyKind!=PatchBusyKind.None;
  bool patchBgScanning,patchScanned,patchScanLang,patchPathExpanded,patchCanCopyPath,patchCanResetPath,patchPreflightActive;
  bool IsPatchTargetVisiblyBusy=>patchBusy||patchPreflightActive||(patchBgScanning&&(!patchStatuses.ContainsKey(patchTarget)||patchBgPendingTargets.Contains(patchTarget)));
  Color patchDotColor=Theme.Muted;
  float patchSpinAngle;long patchSpinTick;bool patchSpinRunning;
  CancellationTokenSource patchCts,patchBgCts;
  string patchLayoutKey,patchFullPath="";
  int patchLayoutNeed=PageBottom-HeaderH;

  void UpdatePatchSpinner(){
   if(IsDisposed)return;
   if(IsPatchTargetVisiblyBusy&&Motion.Enabled&&!patchSpinRunning){
    patchSpinRunning=true;
    patchSpinTick=System.Diagnostics.Stopwatch.GetTimestamp();
    Motion.Run(PatchSpinStep);
   }
   patchStatusDot.Invalidate();
  }

  bool PatchSpinStep(){
   if(IsDisposed||!IsPatchTargetVisiblyBusy||!Motion.Enabled||!Visible||WindowState==FormWindowState.Minimized){
    patchSpinRunning=false;
    return false;
   }
   long now=System.Diagnostics.Stopwatch.GetTimestamp();
   patchSpinAngle=(patchSpinAngle+(float)((now-patchSpinTick)*260d/System.Diagnostics.Stopwatch.Frequency))%360f;
   patchSpinTick=now;
   patchStatusDot.Invalidate();
   return true;
  }

  void CancelPatchBackgroundScan(){
   try{patchBgCts?.Cancel();patchBgCts?.Dispose();}catch(ObjectDisposedException){}
   patchBgCts=null;
   patchBgScanning=false;
   patchBgPendingTargets.Clear();
  }

  CancellationTokenSource ResetPatchCts(){
   CancelPatchBackgroundScan();
   try{patchCts?.Cancel();patchCts?.Dispose();}catch(ObjectDisposedException){}
   patchCts=CancellationTokenSource.CreateLinkedTokenSource(lifeCts.Token);
   return patchCts;
  }

  bool HasAnySavedPatchPath()=>
   !string.IsNullOrWhiteSpace(settings.PatchAntigravityPath)||
   !string.IsNullOrWhiteSpace(settings.PatchIdePath)||
   !string.IsNullOrWhiteSpace(settings.PatchCliPath);

  partial void ConfigurePatchOptionsForTests(ref PatchScanOptions scan,ref PatchExecutionOptions exec);
  partial void ConfirmPatchActionForTests(bool isRestore,string summary,ref bool? decision);
  partial void FindRunningProcessesForPatchPreflightForTests(PatchTargetStatus st,ref List<PatcherNativeIo.RunningAntigravityProcess> procs);
  partial void ChooseRunningProcessActionForTests(string summary,ref int? choice);
  partial void ConfirmForceCloseProcessesForTests(string summary,ref bool? decision);
  partial void RequestGracefulCloseForTests(IReadOnlyList<PatcherNativeIo.RunningAntigravityProcess> procs,ref bool handled);
  partial void ForceTerminateForTests(IReadOnlyList<PatcherNativeIo.RunningAntigravityProcess> procs,ref bool handled,ref List<PatcherNativeIo.RunningAntigravityProcess> failed);
  partial void HandlePatchErrorDialogForTests(PatchOperationResult res,ref int? choice);

  static string FormatVaultPathForDisplay(string targetPath,string explicitVaultRoot=null) {
   try{
    string root=PatchJournal.ResolveEffectiveVaultRoot(explicitVaultRoot,targetPath);
    string backups=Path.Combine(root,"backups");
    string localApp=AppPaths.SafeLocalAppData();
    string progData=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    if(!string.IsNullOrWhiteSpace(localApp)&&backups.StartsWith(localApp,StringComparison.OrdinalIgnoreCase))
     return "%LOCALAPPDATA%"+backups.Substring(localApp.Length);
    if(!string.IsNullOrWhiteSpace(progData)&&backups.StartsWith(progData,StringComparison.OrdinalIgnoreCase))
     return "%ProgramData%"+backups.Substring(progData.Length);
    return backups;
   }catch{
    return @"%LOCALAPPDATA%\AntigravityDnsUnlocker\patcher\backups";
   }
  }

  static string TypicalInstallHintForTarget(PatchTargetId id)=>id switch{
   PatchTargetId.Antigravity=>@"%LOCALAPPDATA%\Programs\Antigravity",
   PatchTargetId.AntigravityIde=>@"%LOCALAPPDATA%\Programs\Antigravity IDE",
   PatchTargetId.CliAgy=>@"%USERPROFILE%\.gemini\bin\agy.exe · %LOCALAPPDATA%\agy\bin\agy.exe",
   _=>""
  };

  static string FormatRunningProcessSummaryForDialog(IReadOnlyList<PatcherNativeIo.RunningAntigravityProcess> procs) {
   var lines=new List<string>();
   int limit=Math.Min(procs.Count,8);
   for(int i=0;i<limit;i++){
    var p=procs[i];
    lines.Add("• "+p.Name+" (PID "+p.Pid+")");
   }
   if(procs.Count>limit){
    lines.Add(L.F("• … и ещё {0}",procs.Count-limit));
   }
   return string.Join("\n",lines);
  }

  List<PatcherNativeIo.RunningAntigravityProcess> ProbeRunningAntigravityForPreflight(PatchTargetStatus st,PatchExecutionOptions execOpts) {
   List<PatcherNativeIo.RunningAntigravityProcess> overrideList=null;
   FindRunningProcessesForPatchPreflightForTests(st,ref overrideList);
   if(overrideList!=null)return overrideList;
   bool includeHostWide=string.IsNullOrWhiteSpace(execOpts?.FixtureRoot)&&(execOpts?.IncludeHostPaths??true);
   return PatcherNativeIo.FindRunningAntigravityProcesses(st?.TargetPath,st?.AdditionalPaths,includeHostWide:includeHostWide);
  }

  bool PatchBusyOrPreflight=>patchBusy||patchPreflightActive;

  async Task<bool> EnsureAntigravityClosedForPatchAsync(PatchTargetStatus st,PatchExecutionOptions execOpts,bool isRestore,CancellationToken ct) {
   var running=await Task.Run(()=>ProbeRunningAntigravityForPreflight(st,execOpts),ct);
   if(IsDisposed||Disposing||ct.IsCancellationRequested)return false;
   if(running==null||running.Count==0)return true;

   string dlgTitle=isRestore?L.T("Восстановить оригинал"):L.T("Применить патч");
   while(running.Count>0){
    if(IsDisposed||Disposing||ct.IsCancellationRequested)return false;
    string listText=FormatRunningProcessSummaryForDialog(running);
    string msg=L.T("Antigravity нужно закрыть, иначе файлы заняты или патч не подхватится.")+"\n\n"+
               L.T("Обнаружены запущенные процессы:")+"\n"+listText;
    int? testChoice=null;
    ChooseRunningProcessActionForTests(msg,ref testChoice);
    int choice;
    if(testChoice.HasValue){
     choice=testChoice.Value;
    }else if(!windowSession.Interactive){
     return false;
    }else{
     if(!Visible)ShowWindow();
     choice=CompactDialog.Choose3(
      this,
      dlgTitle,
      msg,
      L.T("Закрыть Antigravity и продолжить"),
      L.T("Я закрою сам, проверить снова"),
      L.T("Отмена"),
      primaryDanger:false,
      defaultButtonIndex:2);
    }
    if(IsDisposed||Disposing||ct.IsCancellationRequested)return false;

    if(choice==2){
     LogEvent(L.F("Патч ({0}): отменено (Antigravity запущен)",st.DisplayName),"Patch preflight cancelled while processes running: "+string.Join(", ",running.Select(r=>r.Name+":"+r.Pid)),"PATCH");
     return false;
    }

    if(choice==1){
     running=await Task.Run(()=>ProbeRunningAntigravityForPreflight(st,execOpts),ct);
     if(IsDisposed||Disposing||ct.IsCancellationRequested)return false;
     if(running==null||running.Count==0)return true;
     continue;
    }

    // Choice 0: Graceful close first, wait, then explicit separate confirmation for force-kill if still running.
    patchBusyKind=PatchBusyKind.ClosingApps;
    RenderPatchTarget();
    try{
     bool handledGraceful=false;
     RequestGracefulCloseForTests(running,ref handledGraceful);
     if(!handledGraceful){
      await Task.Run(()=>PatcherNativeIo.RequestGracefulClose(running),ct);
     }
     for(int attempt=0;attempt<18;attempt++){
      if(IsDisposed||Disposing||ct.IsCancellationRequested)return false;
      running=await Task.Run(()=>ProbeRunningAntigravityForPreflight(st,execOpts),ct);
      if(running==null||running.Count==0)return true;
      if(handledGraceful)break;
      await Task.Delay(250,ct);
     }
    }finally{
     if(patchBusyKind==PatchBusyKind.ClosingApps)patchBusyKind=PatchBusyKind.None;
     if(!IsDisposed)RenderPatchTarget();
    }

    if(IsDisposed||Disposing||ct.IsCancellationRequested)return false;
    if(running==null||running.Count==0)return true;

    string remText=FormatRunningProcessSummaryForDialog(running);
    string forceMsg=L.T("Некоторые процессы Antigravity не закрылись мягко (фоновые службы или несохранённое окно).")+"\n\n"+
                    remText+"\n\n"+
                    L.T("Завершить только перечисленные процессы Antigravity принудительно?");
    bool? forceDecision=null;
    ConfirmForceCloseProcessesForTests(forceMsg,ref forceDecision);
    if(!forceDecision.HasValue&&windowSession.Interactive&&!Visible)ShowWindow();
    bool doForce=forceDecision??(windowSession.Interactive&&CompactDialog.Confirm(
     this,
     L.T("Принудительное завершение"),
     forceMsg,
     L.T("Завершить принудительно"),
     L.T("Отмена"),
     danger:true,
     defaultNo:true));
    if(IsDisposed||Disposing||ct.IsCancellationRequested)return false;
    if(!doForce){
     running=await Task.Run(()=>ProbeRunningAntigravityForPreflight(st,execOpts),ct);
     if(IsDisposed||Disposing||ct.IsCancellationRequested)return false;
     if(running==null||running.Count==0)return true;
     continue;
    }

    List<PatcherNativeIo.RunningAntigravityProcess> failedKills=null;
    patchBusyKind=PatchBusyKind.ClosingApps;
    RenderPatchTarget();
    try{
     bool handledForce=false;
     ForceTerminateForTests(running,ref handledForce,ref failedKills);
     if(!handledForce){
      var resKill=await Task.Run(()=>PatcherNativeIo.ForceTerminateConfirmed(running),ct);
      failedKills=resKill.Failed;
     }
     for(int attempt=0;attempt<12;attempt++){
      if(IsDisposed||Disposing||ct.IsCancellationRequested)return false;
      running=await Task.Run(()=>ProbeRunningAntigravityForPreflight(st,execOpts),ct);
      if(running==null||running.Count==0)return true;
      if(handledForce)break;
      await Task.Delay(250,ct);
     }
    }finally{
     if(patchBusyKind==PatchBusyKind.ClosingApps)patchBusyKind=PatchBusyKind.None;
     if(!IsDisposed)RenderPatchTarget();
    }

    if(IsDisposed||Disposing||ct.IsCancellationRequested)return false;
    if(running==null||running.Count==0)return true;

    string stuckText=FormatRunningProcessSummaryForDialog(running);
    string stuckMsg=L.T("Не удалось закрыть процессы Antigravity автоматически (возможно, они запущены от имени администратора или заблокированы системой).")+"\n\n"+
                    stuckText+"\n\n"+
                    L.T("Закройте Antigravity вручную через значок в трее или Диспетчер задач и повторите попытку.");
    string failedDetail=(failedKills!=null&&failedKills.Count>0)?(" (terminate failed: "+string.Join(", ",failedKills.Select(r=>r.Name+":"+r.Pid))+")"):"";
    LogEvent(L.F("Патч ({0}): не удалось закрыть процессы Antigravity",st.DisplayName),"Patch preflight could not terminate: "+string.Join(", ",running.Select(r=>r.Name+":"+r.Pid))+failedDetail,"WARN");
    if(windowSession.Interactive&&!testChoice.HasValue){
     if(!Visible)ShowWindow();
     CompactDialog.Alert(this,dlgTitle,stuckMsg,danger:true);
    }
    return false;
   }
   return true;
  }

  void ShowPatchToast(string text,Color accent) {
   if(IsDisposed||!windowSession.Interactive||updateToast==null)return;
   float s=LayoutScale;
   int toastPad=(int)Math.Round(14*s),toastH=(int)Math.Round(34*s);
   updateToast.SetBounds(toastPad,nav.Top-toastH-toastPad,Math.Max(1,ClientSize.Width-2*toastPad),toastH);
   updateToast.ShowToast(text,accent,3600);
  }

  void OfferPatchErrorDiagnostics(PatchTargetStatus st,PatchOperationResult res) {
   if(IsDisposed||st==null||res==null||res.Success||res.ReasonCode==PatcherCodes.ElevationCancelled)return;
   string shortReason=FriendlyPatchReason(res.ReasonCode);
   string detail=L.Swap(res.Message??"",L.En);
   string msg=st.DisplayName+" — "+shortReason+(string.IsNullOrWhiteSpace(detail)?"":("\n\n"+detail));
   int? testChoice=null;
   HandlePatchErrorDialogForTests(res,ref testChoice);
   int choice;
   if(testChoice.HasValue){
    choice=testChoice.Value;
   }else if(!windowSession.Interactive){
    return;
   }else{
    choice=CompactDialog.Choose3(
     this,
     L.T("Ошибка операции патчера"),
     msg,
     L.T("Сохранить отчёт (SupportReport)"),
     L.T("Копировать диагностику"),
     L.T("Закрыть"),
     primaryDanger:false,
     defaultButtonIndex:2);
   }
   if(IsDisposed)return;
   if(choice==0){
    _=SupportReportAsync();
   }else if(choice==1){
    string raw=patchOutput.Text;
    if(!string.IsNullOrWhiteSpace(raw)){
     string safe=SupportReport.Sanitize(raw,RedactionContext.Live(ssids:()=>Array.Empty<string>()),maskNetworkAndPaths:false);
     if(TryCopyText(safe))ShowPatchToast(L.T("Диагностика скопирована в буфер обмена"),Theme.Green);
    }
   }
  }

  static string ShortSha(string sha) => string.IsNullOrWhiteSpace(sha) ? "?" : (sha.Length > 12 ? sha.Substring(0, 12) : sha);

  static Dictionary<string, (string Sha256, string Version, string RuleId)> BuildCopyPlanBinding(PatchTargetStatus st, PatchRuleSummary rule, bool isRestore, out string error, string explicitVaultRoot = null, string primaryRuleOverride = null, string callerUserProfile = null, PatchScanOptions copyScanOpts = null) {
   error = null;
   var plan = new Dictionary<string, (string, string, string)>(StringComparer.OrdinalIgnoreCase);
   if (st == null) {
    error = L.T("Статус цели отсутствует; повторите сканирование.");
    return null;
   }
   bool syncingCopies = !isRestore && st.CanSyncCopies;
   bool restoringCopiesOnly = isRestore && !st.CanRestore && st.HasRestorableAdditionalCopy;
   string applyRule = primaryRuleOverride ?? rule?.RuleId ?? "";
   if (!syncingCopies && !restoringCopiesOnly && !string.IsNullOrWhiteSpace(st.TargetPath) && !string.IsNullOrWhiteSpace(st.CurrentSha256)) {
    string rId = isRestore ? (st.ActiveRuleId ?? "") : applyRule;
    plan[Path.GetFullPath(st.TargetPath)] = (st.CurrentSha256, st.Version ?? "", rId);
   }
   if (!st.AdditionalCopies.IsDefaultOrEmpty && !st.IsCustomPath) {
    foreach (var copy in st.AdditionalCopies) {
     if (string.IsNullOrWhiteSpace(copy.Path)) continue;
     bool included = isRestore ? copy.CanRestore : (copy.State == PatchState.Unpatched && copy.CanApply);
     if (!included) continue;
     try {
      string cCanon = Path.GetFullPath(copy.Path);
      string sha = PatcherNativeIo.ComputeSha256Safe(cCanon);
      string rId;
      if (isRestore) {
       string ev = PatchJournal.ResolveEffectiveVaultRoot(explicitVaultRoot, cCanon, callerUserProfile);
       rId = new PatchJournal(ev, enforceProtectedAcl: false).FindEntryReadOnly(cCanon)?.RuleId ?? "";
      } else {
       rId = applyRule;
       if (!string.Equals(copy.Version ?? "", st.Version ?? "", StringComparison.OrdinalIgnoreCase) || string.IsNullOrWhiteSpace(rId)) {
        var cOpts = new PatchScanOptions {
         FixtureRoot = copyScanOpts?.FixtureRoot,
         IncludeHostPaths = copyScanOpts?.IncludeHostPaths ?? true,
         VaultRoot = copyScanOpts?.VaultRoot ?? explicitVaultRoot,
         PendingRoot = copyScanOpts?.PendingRoot,
         ReceiptRoot = copyScanOpts?.ReceiptRoot,
         Catalog = copyScanOpts?.Catalog,
         CallerUserProfileOverride = copyScanOpts?.CallerUserProfileOverride,
         TargetPathOverride = cCanon,
         CancellationToken = copyScanOpts?.CancellationToken ?? CancellationToken.None,
         AllowScanCache = true
        };
        var cScan = PatchScanner.ScanTarget(st.TargetId, cOpts);
        if (cScan != null && !cScan.AvailableRules.IsDefaultOrEmpty) {
         bool primaryCompat = !string.IsNullOrWhiteSpace(rId) && cScan.AvailableRules.Any(sr => string.Equals(sr.RuleId, rId, StringComparison.Ordinal) && sr.Compatible);
         if (!primaryCompat) {
          var bestRule = cScan.AvailableRules.FirstOrDefault(sr => sr.Compatible);
          if (bestRule != null) rId = bestRule.RuleId;
         }
        }
       }
      }
      plan[cCanon] = (sha, copy.Version ?? "", rId);
     } catch (Exception ex) {
      error = L.T("Не удалось зафиксировать копию в плане: ") + ex.Message;
      return null;
     }
    }
   }
   if (plan.Count == 0) {
    error = L.T("План копий пуст; повторите сканирование и подтвердите операцию заново.");
    return null;
   }
   return plan;
  }

  bool ConfirmPatchConsequences(PatchTargetStatus st,PatchRuleSummary rule,bool isRestore,IReadOnlyDictionary<string,(string Sha256,string Version,string RuleId)> boundPlan=null) {
   var lines=new List<string>();
   bool syncingCopies=!isRestore&&st.CanSyncCopies;
   bool restoringCopiesOnly=isRestore&&!st.CanRestore&&st.HasRestorableAdditionalCopy;
   lines.Add(isRestore
    ?L.T("Восстановить оригинальный файл из резервной копии?")
    :(syncingCopies?L.T("Применить патч к непропатченным копиям приложения?"):L.T("Применить патч к файлу приложения?")));
   lines.Add("");
   lines.Add(L.T("Действие: ")+(isRestore?L.T("Восстановление оригинала"):L.T("Применение патча")));
   if(boundPlan!=null&&boundPlan.Count>0){
    lines.Add(L.T("Затрагиваемые копии:"));
    foreach(var kv in boundPlan){
     string ver=string.IsNullOrWhiteSpace(kv.Value.Version)?"?":kv.Value.Version;
     string rId=isRestore?"":(string.IsNullOrWhiteSpace(kv.Value.RuleId)?"":" · "+kv.Value.RuleId);
     lines.Add("• "+kv.Key+" (v"+ver+", SHA "+ShortSha(kv.Value.Sha256)+rId+")");
    }
   }else if(syncingCopies){
    var targets=st.AdditionalCopies.Where(c=>c.CanApply).Select(c=>c.Path).ToArray();
    lines.Add(L.T("Цель: ")+st.DisplayName+(targets.Length==0?"":"\n"+string.Join("\n",targets)));
   }else if(restoringCopiesOnly){
    var targets=st.AdditionalCopies.Where(c=>c.CanRestore).Select(c=>c.Path).ToArray();
    lines.Add(L.T("Цель: ")+st.DisplayName+(targets.Length==0?"":"\n"+string.Join("\n",targets)));
   }else{
    string ver=string.IsNullOrWhiteSpace(st.Version)?"?":st.Version;
    lines.Add(L.T("Цель: ")+st.DisplayName+(string.IsNullOrWhiteSpace(st.TargetPath)?"":"\n"+st.TargetPath+" (v"+ver+", SHA "+ShortSha(st.CurrentSha256)+")"));
   }
   if(!isRestore&&rule!=null)lines.Add(L.T("Правило: ")+rule.RuleId);
   bool isJs=PatchTargetCatalog.Get(st.TargetId).IsElectronJs;
   if(!isRestore&&!isJs&&(st.SignatureState==PatchSignatureState.Valid||syncingCopies))
    lines.Add(L.T("Цифровая подпись: изменение файла нарушит цифровую подпись Authenticode."));
   lines.Add(L.T("Права: если файл находится в защищённой папке, Windows запросит UAC."));
   string vaultHint=FormatVaultPathForDisplay(st.TargetPath);
   lines.Add(isRestore
    ?L.F("Обратимость: целостность оригинала проверяется по SHA-256 перед возвратом ({0}).",vaultHint)
    :L.F("Резервная копия: оригинал сохраняется в хранилище AGDNS ({0}) и может быть возвращён кнопкой «Восстановить оригинал».",vaultHint));
   string summary=string.Join("\n",lines);
   bool? decision=null;
   ConfirmPatchActionForTests(isRestore,summary,ref decision);
   if(decision.HasValue)return decision.Value;
   if(!windowSession.Interactive)return true;
   return CompactDialog.Confirm(this,isRestore?L.T("Восстановить оригинал"):L.T("Применить патч"),summary,L.En?"Yes":"Да",L.En?"No":"Нет",danger:isRestore,defaultNo:true);
  }

  IReadOnlyDictionary<PatchTargetId,string> BuildSavedPatchPathOverrides() {
   var map=new Dictionary<PatchTargetId,string>();
   if(!string.IsNullOrWhiteSpace(settings.PatchAntigravityPath))map[PatchTargetId.Antigravity]=settings.PatchAntigravityPath;
   if(!string.IsNullOrWhiteSpace(settings.PatchIdePath))map[PatchTargetId.AntigravityIde]=settings.PatchIdePath;
   if(!string.IsNullOrWhiteSpace(settings.PatchCliPath))map[PatchTargetId.CliAgy]=settings.PatchCliPath;
   return map;
  }

  bool NormalizeRedundantSavedPatchPaths() {
   if(HasPatchScanTestOverride())return false;
   bool changed=false;
   if(!string.IsNullOrWhiteSpace(settings.PatchAntigravityPath)&&PatchScanner.IsAutoDiscoveredPath(PatchTargetId.Antigravity,settings.PatchAntigravityPath)){settings.PatchAntigravityPath="";changed=true;}
   if(!string.IsNullOrWhiteSpace(settings.PatchIdePath)&&PatchScanner.IsAutoDiscoveredPath(PatchTargetId.AntigravityIde,settings.PatchIdePath)){settings.PatchIdePath="";changed=true;}
   if(!string.IsNullOrWhiteSpace(settings.PatchCliPath)&&PatchScanner.IsAutoDiscoveredPath(PatchTargetId.CliAgy,settings.PatchCliPath)){settings.PatchCliPath="";changed=true;}
   return changed;
  }

  string GetSavedPatchPath(PatchTargetId id)=>id switch{
   PatchTargetId.Antigravity=>settings.PatchAntigravityPath,
   PatchTargetId.AntigravityIde=>settings.PatchIdePath,
   PatchTargetId.CliAgy=>settings.PatchCliPath,
   _=>""
  };

  void SetSavedPatchPath(PatchTargetId id,string path) {
   string clean=path??"";
   switch(id){
    case PatchTargetId.Antigravity:settings.PatchAntigravityPath=clean;break;
    case PatchTargetId.AntigravityIde:settings.PatchIdePath=clean;break;
    case PatchTargetId.CliAgy:settings.PatchCliPath=clean;break;
   }
   SaveSettings();
  }

  bool HasPatchScanTestOverride() {
   PatchScanOptions s=null;PatchExecutionOptions e=null;
   ConfigurePatchOptionsForTests(ref s,ref e);
   return s!=null;
  }

  PatchScanOptions BuildPatchScanOptions(CancellationToken tok=default,bool allowScanCache=true) {
   PatchScanOptions s=null;PatchExecutionOptions e=null;
   ConfigurePatchOptionsForTests(ref s,ref e);
   if(s!=null){
    var effectiveTok=s.CancellationToken.CanBeCanceled?s.CancellationToken:tok;
    bool effectiveCache=allowScanCache&&s.AllowScanCache;
    if(effectiveTok==s.CancellationToken&&effectiveCache==s.AllowScanCache)return s;
    return new PatchScanOptions{
     FixtureRoot=s.FixtureRoot,
     VaultRoot=s.VaultRoot,
     PendingRoot=s.PendingRoot,
     ReceiptRoot=s.ReceiptRoot,
     IncludeHostPaths=s.IncludeHostPaths,
     Catalog=s.Catalog,
     TargetPathOverride=s.TargetPathOverride,
     TargetPathOverrides=s.TargetPathOverrides,
     ViewedCopyOverrides=s.ViewedCopyOverrides,
     CallerUserProfileOverride=s.CallerUserProfileOverride,
     CancellationToken=effectiveTok,
     AllowScanCache=effectiveCache
    };
   }
   var saved=BuildSavedPatchPathOverrides();
   var viewed=patchViewedCopies.Count>0?new Dictionary<PatchTargetId,string>(patchViewedCopies):null;
   if(saved.Count==0&&(viewed==null||viewed.Count==0))return new PatchScanOptions{CancellationToken=tok,AllowScanCache=allowScanCache};
   return new PatchScanOptions{
    TargetPathOverrides=saved.Count>0?saved:null,
    ViewedCopyOverrides=viewed,
    CancellationToken=tok,
    AllowScanCache=allowScanCache
   };
  }

  PatchExecutionOptions BuildPatchExecutionOptions(bool forMutation=false,PatchTargetStatus mutationStatus=null,bool mutationIsRestore=false) {
   PatchScanOptions s=null;PatchExecutionOptions e=null;
   ConfigurePatchOptionsForTests(ref s,ref e);
   if(e!=null)return e;
   var ov=BuildSavedPatchPathOverrides();
   bool allowViewed=!forMutation;
   if(forMutation&&mutationStatus!=null&&patchViewedCopies.TryGetValue(mutationStatus.TargetId,out string viewedPath)&&
      !string.IsNullOrWhiteSpace(viewedPath)&&string.Equals(mutationStatus.TargetPath,viewedPath,StringComparison.OrdinalIgnoreCase)){
    bool syncingCopies=!mutationIsRestore&&mutationStatus.CanSyncCopies;
    bool restoringCopiesOnly=mutationIsRestore&&!mutationStatus.CanRestore&&mutationStatus.HasRestorableAdditionalCopy;
    if(!syncingCopies&&!restoringCopiesOnly)allowViewed=true;
   }
   if(allowViewed&&patchViewedCopies.Count>0){
    var merged=new Dictionary<PatchTargetId,string>(ov);
    foreach(var kv in patchViewedCopies){
     if(!string.IsNullOrWhiteSpace(kv.Value)&&!merged.ContainsKey(kv.Key))merged[kv.Key]=kv.Value;
    }
    ov=merged;
   }
   return ov.Count>0?new PatchExecutionOptions{TargetPathOverrides=ov}:new PatchExecutionOptions();
  }

  void BuildPatch(Panel pg) {
   int pad=Theme.ContentInset,cw=W-2*pad,iw=cw-2*pad;
   patchTargetSel.Bounds=new Rectangle(pad,4,cw,34);
   patchTargetSel.Font=Theme.F(8.2f,true);
   patchTargetSel.AccessibleName=L.T("Выбор приложения для патча");
   patchTargetSel.TabIndex=0;
   patchTargetSel.Items=PatchTargets.Select(id=>PatchTargetCatalog.Get(id).DisplayName).ToArray();
   patchTargetSel.Tips=new[]{
    L.T("Основной процесс Antigravity (language_server.exe)."),
    L.T("Настольный редактор Antigravity IDE (out/main.js)."),
    L.T("Консольная утилита agy CLI.")
   };
   patchTargetSel.SelectedIndex=0;
   patchTargetSel.SelectedIndexChanged+=(_,__)=>{
    pg.AutoScrollPosition=Point.Empty;
    patchTarget=PatchTargets[Math.Clamp(patchTargetSel.SelectedIndex,0,PatchTargets.Length-1)];
    patchRuleSelect.SetSelectedSilently(-1);
    RenderPatchTarget();
    if(!patchScanned&&!PatchBusyOrPreflight&&!patchBgScanning&&(windowSession.Interactive||HasPatchScanTestOverride()))_=ScanPatchAsync(allowScanCache:true);
   };
   pg.Controls.Add(patchTargetSel);

   patchStatusCard=Card(pg,pad,44,cw,124);
   patchStatusCard.TabIndex=1;
   patchStatusCard.GradientTop=Theme.CardTop;
   patchStatusCard.Paint+=(_,e)=>{
    float k=Theme.ScaleOf(patchStatusCard);
    var rf=new RectangleF(0,0,patchStatusCard.Width-1,patchStatusCard.Height-1);
    using var cp=Theme.Round(rf,Theme.SurfaceRadius*k);
    var st=e.Graphics.Save();
    e.Graphics.SetClip(cp,CombineMode.Intersect);
    Theme.DrawAuroraBackdrop(e.Graphics,rf,patchDotColor,0.07f,0.88f,0.12f);
    e.Graphics.Restore(st);
   };
   patchStatusDot.Bounds=new Rectangle(12,12,24,24);patchStatusDot.BackColor=Color.Transparent;
   patchStatusDot.Paint+=(_,e)=>{
    var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;
    float k=Theme.ScaleOf(patchStatusDot);
    float sz=Math.Min(patchStatusDot.Width,patchStatusDot.Height)-1.5f*k;
    var rf=new RectangleF((patchStatusDot.Width-sz)/2f,(patchStatusDot.Height-sz)/2f,sz,sz);
    Color bg=Theme.Mix(Theme.Field,patchDotColor,.13f);
    Color bd=Theme.Mix(Theme.Line,patchDotColor,.42f);
    using(var b=new SolidBrush(bg))using(var pen=new Pen(bd,1f)){g.FillEllipse(b,rf);g.DrawEllipse(pen,rf);}
    float cx=rf.X+rf.Width/2f,cy=rf.Y+rf.Height/2f;
    if(IsPatchTargetVisiblyBusy){
     float sr=Math.Max(5f*k,sz*0.54f);
     var srf=new RectangleF(cx-sr/2f,cy-sr/2f,sr,sr);
     using var trackPen=new Pen(Theme.Mix(Theme.Line,Theme.AccentHover,.25f),1.7f*k);
     g.DrawEllipse(trackPen,srf);
     using var arcPen=new Pen(Theme.AccentHover,1.85f*k){StartCap=LineCap.Round,EndCap=LineCap.Round};
     g.DrawArc(arcPen,srf,Motion.Enabled?patchSpinAngle-90f:-90f,110f);
    }else if(patchDotColor==Theme.Green){
     using var cp=new Pen(patchDotColor,1.55f*k){StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round};
     g.DrawLines(cp,new[]{new PointF(cx-3.4f*k,cy+0.2f*k),new PointF(cx-0.8f*k,cy+2.8f*k),new PointF(cx+3.8f*k,cy-2.6f*k)});
    }else if(patchDotColor==Theme.Amber){
     using var ap=new Pen(patchDotColor,1.75f*k){StartCap=LineCap.Round,EndCap=LineCap.Round};
     g.DrawLine(ap,cx,cy-4.0f*k,cx,cy+0.9f*k);
     using var ab=new SolidBrush(patchDotColor);
     float d=2.1f*k;
     g.FillEllipse(ab,cx-d/2f,cy+2.6f*k,d,d);
    }else{
     float ib=12*k;
     IconKind ik=patchDotColor==Theme.Red?IconKind.Wrench:patchDotColor==Theme.AccentHover?IconKind.Patch:IconKind.Info;
     Icons.Draw(g,ik,new RectangleF(cx-ib/2f,cy-ib/2f,ib,ib),patchDotColor);
    }
   };
   patchStatusCard.Controls.Add(patchStatusDot);
   patchBadge.Bounds=new Rectangle(pad+48,10,iw-164,22);patchBadge.Font=Theme.F(9.5f,true);patchBadge.BackColor=Color.Transparent;patchBadge.TextAlign=ContentAlignment.MiddleLeft;patchBadge.AutoEllipsis=true;patchBadge.UseMnemonic=false;patchStatusCard.Controls.Add(patchBadge);
   BtnAsync(patchStatusCard,patchScanBtn,L.T("Проверить"),new Rectangle(pad+iw-108,10,108,28),Theme.Raised,async()=>{await ScanPatchAsync(allowScanCache:false);});
   patchScanBtn.Font=Theme.F(7.8f,true);patchScanBtn.Icon=IconKind.Refresh;
   patchVer.Bounds=new Rectangle(pad+48,32,iw-164,18);patchVer.Font=Theme.FontBody(true);patchVer.ForeColor=Theme.Text;patchVer.BackColor=Color.Transparent;patchVer.UseMnemonic=false;patchStatusCard.Controls.Add(patchVer);
   patchCompat.Bounds=new Rectangle(pad,58,iw,32);patchCompat.Font=Theme.FontSupport();patchCompat.ForeColor=Theme.Muted;patchCompat.BackColor=Color.Transparent;patchCompat.UseMnemonic=false;patchStatusCard.Controls.Add(patchCompat);

   patchPathToggle.Text=L.T("Путь и файл");patchPathToggle.AutoSize=false;patchPathToggle.Bounds=new Rectangle(pad,96,iw,20);
   patchPathToggle.Font=Theme.FontMeta();patchPathToggle.TextAlign=ContentAlignment.MiddleLeft;
   patchPathToggle.LinkColor=Theme.Muted;patchPathToggle.ActiveLinkColor=Theme.Text;patchPathToggle.VisitedLinkColor=Theme.Muted;
   patchPathToggle.LinkBehavior=LinkBehavior.HoverUnderline;patchPathToggle.BackColor=Color.Transparent;patchPathToggle.UseMnemonic=false;
   patchPathToggle.Paint+=(_,e)=>{
    float k=Theme.ScaleOf(patchPathToggle);
    int tw=TextRenderer.MeasureText(e.Graphics,patchPathToggle.Text,patchPathToggle.Font,Size.Empty,TextFormatFlags.NoPadding|TextFormatFlags.SingleLine).Width;
    float cx=Math.Min(patchPathToggle.Width-6*k,tw+11*k),cy=patchPathToggle.Height/2f;
    Icons.DrawChevron(e.Graphics,cx,cy,3.5f*k,patchPathToggle.LinkColor,patchPathExpanded?ChevronDirection.Down:ChevronDirection.Right,1.4f*k);
   };
   patchPathToggle.LinkClicked+=(_,__)=>{patchPathExpanded=!patchPathExpanded;UpdatePatchButtons();patchLayoutKey=null;if(IsHandleCreated)FitServiceViewport();};
   patchStatusCard.Controls.Add(patchPathToggle);

   patchPath.Bounds=new Rectangle(pad,118,iw-100,24);patchPath.Font=Theme.FontMeta();patchPath.ForeColor=Theme.Muted;patchPath.BackColor=Color.Transparent;patchPath.TextAlign=ContentAlignment.MiddleLeft;patchPath.AutoEllipsis=true;patchPath.UseMnemonic=false;patchPath.Visible=false;
   patchPath.Disposed+=(_,__)=>patchPathTip.Dispose();
   patchStatusCard.Controls.Add(patchPath);

   patchCopySelect.Bounds=new Rectangle(pad,118,iw-100,28);patchCopySelect.Font=Theme.FontMeta();patchCopySelect.Visible=false;
   patchCopySelect.AccessibleName=L.T("Копия приложения");
   patchCopySelect.SelectedIndexChanged+=async(_,__)=>{await OnPatchCopySelectedAsync();};
   patchStatusCard.Controls.Add(patchCopySelect);

   Btn(patchStatusCard,patchBrowseBtn,L.T("Обзор"),new Rectangle(pad+iw-94,118,64,24),Theme.Raised,ShowPatchBrowseMenu);
   patchBrowseBtn.Font=Theme.FontMeta();patchBrowseBtn.ForeColor=Theme.Text;patchBrowseBtn.Visible=false;
   patchBrowseBtn.Disposed+=(_,__)=>{var m=patchBrowseMenu;patchBrowseMenu=null;var mf=m?.Font;m?.Dispose();mf?.Dispose();};
   patchPathTip.SetToolTip(patchBrowseBtn,L.T("Указать файл или папку вручную"));

   BtnAsync(patchStatusCard,patchResetPathBtn,"",new Rectangle(pad+iw-122,118,26,26),Theme.Raised,async()=>{await ResetPatchTargetPathAsync();});
   patchResetPathBtn.Icon=IconKind.Close;patchResetPathBtn.Font=Theme.FontSecondary();patchResetPathBtn.ForeColor=Theme.Muted;patchResetPathBtn.Visible=false;
   patchResetPathBtn.AccessibleName=L.T("Вернуть автопоиск");
   patchPathTip.SetToolTip(patchResetPathBtn,L.T("Вернуть автопоиск"));

   Btn(patchStatusCard,patchCopyPathBtn,"",new Rectangle(pad+iw-26,118,26,26),Theme.Raised,CopyPatchPath);
   patchCopyPathBtn.Icon=IconKind.Copy;patchCopyPathBtn.Font=Theme.FontMeta();patchCopyPathBtn.ForeColor=Theme.Text;patchCopyPathBtn.Visible=false;
   patchCopyPathBtn.AccessibleName=L.T("Копировать путь");
   patchPathTip.SetToolTip(patchCopyPathBtn,L.T("Копировать путь"));
   patchCopyPathBtn.Disposed+=(_,__)=>{patchCopyFlashTimer?.Stop();patchCopyFlashTimer?.Dispose();patchCopyFlashTimer=null;};

   patchScanBtn.TabIndex=0;patchPathToggle.TabIndex=1;patchCopySelect.TabIndex=2;patchResetPathBtn.TabIndex=3;patchBrowseBtn.TabIndex=4;patchCopyPathBtn.TabIndex=5;

   patchActionCard=Card(pg,pad,192,cw,138);
   patchActionCard.TabIndex=2;patchActionCard.Border=Theme.Divider;
   patchRuleCap.Bounds=new Rectangle(pad,10,iw,14);patchRuleCap.Font=Theme.FontSection();patchRuleCap.ForeColor=Theme.Muted;patchRuleCap.BackColor=Color.Transparent;patchRuleCap.UseMnemonic=false;patchRuleCap.Text=L.T("ПРАВИЛО ПАТЧА");patchActionCard.Controls.Add(patchRuleCap);
   patchRuleSelect.Bounds=new Rectangle(pad,28,iw,34);patchRuleSelect.Font=Theme.FontSupport(true);
   patchRuleSelect.AccessibleName=L.T("Правило патча");
   patchRuleSelect.SelectedIndexChanged+=(_,__)=>{UpdatePatchButtons();patchLayoutKey=null;if(IsHandleCreated)FitServiceViewport();};
   patchActionCard.Controls.Add(patchRuleSelect);
   BtnAsync(patchActionCard,patchApplyBtn,L.T("Применить патч"),new Rectangle(pad,12,iw,34),Theme.Accent,async()=>{await ApplyPatchAsync();});
   patchApplyBtn.Font=Theme.FontBody(true);patchApplyBtn.Icon=IconKind.Patch;
   int secW=(iw-8)/2;
   BtnAsync(patchActionCard,patchRestoreBtn,L.T("Восстановить оригинал"),new Rectangle(pad,52,secW,32),Theme.Raised,async()=>{await RestorePatchAsync();});
   BtnAsync(patchActionCard,patchDryBtn,L.T("Анализ"),new Rectangle(pad+secW+8,52,iw-secW-8,32),Theme.Raised,async()=>{
    var cur=CurrentPatchStatus;
    if(cur!=null&&cur.State==PatchState.StaleAfterUpdate){PatchScanner.InvalidateScanCache(cur.TargetId);await ScanPatchTargetAsync(cur.TargetId,false);}
    else await DryRunPatchAsync();
   });
   patchDryBtn.Font=patchRestoreBtn.Font=Theme.FontSecondary();
   patchRestoreBtn.Icon=IconKind.Undo;patchDryBtn.Icon=IconKind.Search;
   patchRuleSelect.TabIndex=0;patchApplyBtn.TabIndex=1;patchRestoreBtn.TabIndex=2;patchDryBtn.TabIndex=3;
   patchNote.Bounds=new Rectangle(pad,90,iw,44);patchNote.Font=Theme.FontMeta();patchNote.ForeColor=Theme.Muted;patchNote.BackColor=Color.Transparent;patchNote.UseMnemonic=false;
   patchActionCard.Controls.Add(patchNote);

   patchOutputCard=Card(pg,pad,338,cw,120);
   patchOutputCard.TabIndex=3;patchOutputCard.Border=Theme.Divider;
   patchOutputIcon.Bounds=new Rectangle(pad,10,16,16);patchOutputIcon.BackColor=Color.Transparent;
   patchOutputIcon.Paint+=(_,e)=>{
    e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
    float k=Theme.ScaleOf(patchOutputIcon),sz=15*k;
    Icons.Draw(e.Graphics,IconKind.Layers,new RectangleF((patchOutputIcon.Width-sz)/2f,(patchOutputIcon.Height-sz)/2f,sz,sz),Theme.IconInk);
   };
   patchOutputCard.Controls.Add(patchOutputIcon);
   patchOutputCap.Bounds=new Rectangle(pad+22,10,iw-50,16);patchOutputCap.Font=Theme.FontSection();patchOutputCap.ForeColor=Theme.Muted;patchOutputCap.BackColor=Color.Transparent;patchOutputCap.TextAlign=ContentAlignment.MiddleLeft;patchOutputCap.UseMnemonic=false;patchOutputCap.Text=L.T("ПОДРОБНОСТИ");patchOutputCard.Controls.Add(patchOutputCap);
   Btn(patchOutputCard,patchCopyDetailsBtn,"",new Rectangle(pad+iw-26,6,26,26),Theme.Raised,CopyPatchDetails);
   patchCopyDetailsBtn.Icon=IconKind.Copy;patchCopyDetailsBtn.Font=Theme.FontMeta();patchCopyDetailsBtn.ForeColor=Theme.Muted;
   patchCopyDetailsBtn.AccessibleName=L.T("Копировать подробности");
   patchPathTip.SetToolTip(patchCopyDetailsBtn,L.T("Копировать подробности"));
   patchCopyDetailsBtn.Disposed+=(_,__)=>{patchDetailsCopyFlashTimer?.Stop();patchDetailsCopyFlashTimer?.Dispose();patchDetailsCopyFlashTimer=null;};
   patchOutput.Bounds=new Rectangle(pad,30,iw,80);patchOutput.TabStop=false;
   patchOutputCard.Controls.Add(patchOutput);

   RenderPatchTarget();
  }

  void CopyPatchDetails() {
   string txt=patchOutput.Text;
   if(string.IsNullOrWhiteSpace(txt)||!TryCopyText(txt))return;
   patchCopyDetailsBtn.SetFill(Theme.StatusGoodBg);
   patchCopyDetailsBtn.ForeColor=Theme.Green;
   patchPathTip.SetToolTip(patchCopyDetailsBtn,L.T("Скопировано"));
   patchDetailsCopyFlashTimer?.Stop();patchDetailsCopyFlashTimer?.Dispose();
   patchDetailsCopyFlashTimer=new System.Windows.Forms.Timer{Interval=1400};
   patchDetailsCopyFlashTimer.Tick+=(_,__)=>{
    patchDetailsCopyFlashTimer?.Stop();patchDetailsCopyFlashTimer?.Dispose();patchDetailsCopyFlashTimer=null;
    if(!patchCopyDetailsBtn.IsDisposed){
     patchCopyDetailsBtn.SetFill(Theme.Raised);
     patchCopyDetailsBtn.ForeColor=Theme.Muted;
     patchPathTip.SetToolTip(patchCopyDetailsBtn,L.T("Копировать подробности"));
    }
   };
   patchDetailsCopyFlashTimer.Start();
  }

  void CopyPatchPath() {
   if(string.IsNullOrWhiteSpace(patchFullPath)||!TryCopyText(patchFullPath))return;
   patchCopyPathBtn.SetFill(Theme.StatusGoodBg);
   patchCopyPathBtn.ForeColor=Theme.Green;
   patchPathTip.SetToolTip(patchCopyPathBtn,L.T("Скопировано"));
   patchCopyFlashTimer?.Stop();patchCopyFlashTimer?.Dispose();
   patchCopyFlashTimer=new System.Windows.Forms.Timer{Interval=1400};
   patchCopyFlashTimer.Tick+=(_,__)=>{
    patchCopyFlashTimer?.Stop();patchCopyFlashTimer?.Dispose();patchCopyFlashTimer=null;
    if(!patchCopyPathBtn.IsDisposed){
     patchCopyPathBtn.SetFill(Theme.Raised);
     patchCopyPathBtn.ForeColor=Theme.Text;
     patchPathTip.SetToolTip(patchCopyPathBtn,L.T("Копировать путь"));
    }
   };
   patchCopyFlashTimer.Start();
  }

  void ShowPatchBrowseMenu() {
   if(PatchBusyOrPreflight||!windowSession.Interactive)return;
   if(patchBrowseMenu==null){
    var menu=new ContextMenuStrip();
    Theme.StyleContextMenu(menu);
    var pickFile=new ToolStripMenuItem("",null,(_,__)=>ChoosePatchTargetFile());
    var pickFolder=new ToolStripMenuItem("",null,(_,__)=>ChoosePatchTargetFolder());
    menu.Items.Add(pickFile);
    menu.Items.Add(pickFolder);
    menu.Opening+=(_,__)=>{
     pickFile.Text=L.T("Выбрать файл…");
     pickFolder.Text=L.T("Выбрать папку установки…");
    };
    patchBrowseMenu=menu;
   }
   patchBrowseMenu.Show(patchBrowseBtn,new Point(0,patchBrowseBtn.Height));
  }

  void ChoosePatchTargetFile() {
   if(PatchBusyOrPreflight||!windowSession.Interactive)return;
   string targetFile=Path.GetFileName(PatchTargetCatalog.Get(patchTarget).RelativeBinaryHint);
   string filter=patchTarget switch{
    PatchTargetId.Antigravity=>"Antigravity (language_server*.exe;Antigravity.exe)|language_server*.exe;Antigravity.exe;Antigravity IDE.exe|"+L.T("Все файлы")+" (*.*)|*.*",
    PatchTargetId.AntigravityIde=>"Antigravity IDE (main.js;Antigravity IDE.exe)|main.js;Antigravity IDE.exe;Antigravity.exe|"+L.T("Все файлы")+" (*.*)|*.*",
    PatchTargetId.CliAgy=>"CLI (agy.exe;agy.cmd;agy.bat;agy.ps1;Antigravity.exe)|agy.exe;agy.cmd;agy.bat;agy.ps1;Antigravity.exe;Antigravity IDE.exe|"+L.T("Все файлы")+" (*.*)|*.*",
    _=>targetFile+"|"+targetFile+"|"+L.T("Все файлы")+" (*.*)|*.*"
   };
   using var dlg=new OpenFileDialog{
    Title=L.F("Выберите файл {0}",targetFile),
    Filter=filter,
    CheckFileExists=true,
    RestoreDirectory=true
   };
   if(!string.IsNullOrWhiteSpace(patchFullPath)){
    try{
     string d=Path.GetDirectoryName(patchFullPath);
     if(!string.IsNullOrEmpty(d)&&Directory.Exists(d))dlg.InitialDirectory=d;
    }catch{}
   }
   if(dlg.ShowDialog(this)!=DialogResult.OK)return;
   ApplyManualPatchTargetPath(dlg.FileName);
  }

  void ChoosePatchTargetFolder() {
   if(PatchBusyOrPreflight||!windowSession.Interactive)return;
   string targetLabel=PatchTargetCatalog.Get(patchTarget).DisplayName;
   using var dlg=new FolderBrowserDialog{
    Description=L.F("Выберите папку установки {0}",targetLabel),
    UseDescriptionForTitle=true,
    ShowNewFolderButton=false
   };
   if(!string.IsNullOrWhiteSpace(patchFullPath)){
    try{
     string d=Path.GetDirectoryName(patchFullPath);
     if(!string.IsNullOrEmpty(d)&&Directory.Exists(d))dlg.InitialDirectory=d;
    }catch{}
   }
   if(dlg.ShowDialog(this)!=DialogResult.OK)return;
   ApplyManualPatchTargetPath(dlg.SelectedPath);
  }

  async void ApplyManualPatchTargetPath(string rawSelection) {
   if(PatchBusyOrPreflight||IsDisposed)return;
   var target=patchTarget;
   try{
    if(!PatchScanner.ResolveUserTargetPath(target,rawSelection,out string resolved,out string err)){
     patchSummaries[target]=PatchDetailContent.Notice(err,Theme.Amber,PatcherMessages.ServerLimitationNote);
     RenderPatchTarget();
     return;
    }
    patchSummaries.Remove(target);
    bool isAuto=await Task.Run(()=>PatchScanner.IsAutoDiscoveredPath(target,resolved));
    if(IsDisposed)return;
    if(isAuto){
     SetSavedPatchPath(target,"");
     patchViewedCopies[target]=resolved;
    }else{
     patchViewedCopies.Remove(target);
     SetSavedPatchPath(target,resolved);
    }
    string targetLabel=PatchTargetCatalog.Get(target).DisplayName;
    LogEvent(L.F("Патч ({0}): выбран файл {1}",targetLabel,PatchExecutor.FormatCopyShortLabel(resolved)),"Patch custom target ("+target+"): "+resolved,"PATCH");
    await ScanPatchTargetAsync(target,allowScanCache:false);
   }catch(Exception ex){
    if(IsDisposed)return;
    patchSummaries[target]=PatchDetailContent.Notice(L.T("Ошибка сканирования: ")+ex.Message,Theme.Red,PatcherMessages.ServerLimitationNote);
    LogEvent(L.T("Патч: ошибка проверки файлов"),"Patch manual target error ("+target+"): "+ex.Message,"ERR");
    RenderPatchTarget();
   }
  }

  async Task ResetPatchTargetPathAsync() {
   if(PatchBusyOrPreflight||IsDisposed)return;
   patchSummaries.Remove(patchTarget);
   patchViewedCopies.Remove(patchTarget);
   SetSavedPatchPath(patchTarget,"");
   string targetLabel=PatchTargetCatalog.Get(patchTarget).DisplayName;
   LogEvent(L.F("Патч ({0}): возвращён автопоиск",targetLabel),"Patch target reset to auto ("+patchTarget+")","PATCH");
   await ScanPatchTargetAsync(patchTarget,allowScanCache:false);
  }

  async Task OnPatchCopySelectedAsync() {
   if(PatchBusyOrPreflight||IsDisposed)return;
   int idx=patchCopySelect.SelectedIndex;
   if(idx<0||idx>=patchCopyPaths.Count)return;
   string chosen=patchCopyPaths[idx];
   if(string.Equals(chosen,CurrentPatchStatus?.TargetPath,StringComparison.OrdinalIgnoreCase))return;
   patchSummaries.Remove(patchTarget);
   patchViewedCopies[patchTarget]=chosen;
   string targetLabel=PatchTargetCatalog.Get(patchTarget).DisplayName;
   LogEvent(L.F("Патч ({0}): выбрана копия {1}",targetLabel,PatchExecutor.FormatCopyShortLabel(chosen)),"Patch target switched ("+patchTarget+"): "+chosen,"PATCH");
   await ScanPatchTargetAsync(patchTarget,allowScanCache:false);
  }

  void OnPatchTabEntered() {
   RelabelPatchPage();
   if(!patchScanned&&!PatchBusyOrPreflight&&!patchBgScanning&&(windowSession.Interactive||HasPatchScanTestOverride()))_=ScanPatchAsync(allowScanCache:true);
  }

  int LayoutPatch() {
   if(patchStatusCard==null)return PageBottom-HeaderH;
   float s=LayoutScale;int R(float v)=>(int)Math.Round(v*s);
   var page=pages[TabPatch];
   // Anchor every target to the page, including when extra details require the native scrollbar.
   int gutter=SystemInformation.GetVerticalScrollBarWidthForDpi(DeviceDpi);
   int margin=Math.Max(R(Theme.ContentInset),Math.Max(gutter,SystemInformation.VerticalScrollBarWidth)+R(3));
   int cardW=Math.Max(1,page.Width-2*margin);
   int pad=R(12);
   int iw=Math.Max(1,cardW-2*pad);
   bool showRule=patchRuleSelect.Visible;
   bool showPathBlock=patchPathExpanded;
   bool showCopy=showPathBlock&&patchCanCopyPath;
   bool showReset=showPathBlock&&patchCanResetPath;
   bool showCopyDrop=patchCopyPaths.Count>1;
   bool showNote=!string.IsNullOrWhiteSpace(patchNote.Text);
   int scroll=page.AutoScrollPosition.Y;
   string key=string.Join("|",
    cardW,page.ClientSize.Height,scroll,s,
    patchStatusCard.Width,patchActionCard.Width,patchOutputCard.Width,
    showRule?1:0,showPathBlock?1:0,showCopy?1:0,showReset?1:0,showCopyDrop?1:0,
    patchApplyBtn.Visible?1:0,showNote?1:0,
    patchRuleSelect.SelectedIndex,patchRuleSelect.Items.Count,
    patchBadge.Text??"",patchFullPath??"",string.Join(";",patchCopyPaths),
    patchScanBtn.Text??"",patchBrowseBtn.Text??"",patchDryBtn.Text??"",patchRestoreBtn.Text??"",
    patchVer.Text??"",patchCompat.Text??"",patchNote.Text??"",patchOutput.Text??"");
   if(key==patchLayoutKey)return patchLayoutNeed;

   int Fit(Label l,int width,int minH)=>FitWrappedLabelHeight(l,width,minH,s);
   int scanTextW=TextRenderer.MeasureText(patchScanBtn.Text??"",patchScanBtn.Font,Size.Empty,TextFormatFlags.SingleLine|TextFormatFlags.NoPadding).Width;
   int scanIconSz=(int)Math.Ceiling(Math.Clamp(Theme.LogicalPoints(patchScanBtn.Font,s)*1.45f,12f,16f)*s);
   int scanPref=scanTextW+scanIconSz+R(34);
   int scanW=Math.Max(R(96),Math.Min(Math.Max(R(96),iw/2),scanPref));
   int scanH=R(26);
   int dotSz=R(24);
   int copySz=R(24);
   int resetSz=R(24);
   int browseTextW=TextRenderer.MeasureText(patchBrowseBtn.Text??"",patchBrowseBtn.Font,Size.Empty,TextFormatFlags.SingleLine|TextFormatFlags.NoPadding).Width;
   int browseW=Math.Max(R(56),Math.Min(R(88),browseTextW+R(18)));
   int rightBtnsW=browseW+(showCopy?copySz+R(4):0)+(showReset?resetSz+R(4):0)+R(6);
   int pathAvailW=Math.Max(R(60),iw-rightBtnsW);
   int pathRowH=R(26);
   int headerTextX=pad+dotSz+R(9),headerTextW=Math.Max(1,iw-dotSz-R(15)-scanW);
   int badgeH=Math.Max(R(19),patchBadge.GetPreferredSize(new Size(headerTextW,0)).Height);
   int verH=Fit(patchVer,headerTextW,R(15));
   int titleBlockH=badgeH+verH;
   int headerH=Math.Max(dotSz,titleBlockH);
   int compatH=Fit(patchCompat,iw,R(16));
   int noteH=showNote?Fit(patchNote,iw,R(16)):0;

   int segH=R(31);
   patchTargetSel.SetBounds(margin,R(4)+scroll,cardW,segH);
   int statusTop=R(4)+segH+R(6);
   int compatY=R(7)+headerH+R(3);
   patchPathToggle.Text=patchPathExpanded
    ?L.T("Скрыть путь и файл")
    :(CurrentPatchStatus?.State==PatchState.NotInstalled?L.T("Указать файл или папку вручную"):L.T("Путь и файл"));
   int toggleY=compatY+compatH+R(2),toggleH=Math.Max(R(17),patchPathToggle.GetPreferredSize(Size.Empty).Height);
   int pathY=toggleY+toggleH+R(4);
   int statusH=showPathBlock?pathY+pathRowH+R(7):toggleY+toggleH+R(6);
   patchStatusCard.SetBounds(margin,statusTop+scroll,cardW,statusH);
   patchStatusDot.SetBounds(pad,R(7)+Math.Max(0,(headerH-dotSz)/2),dotSz,dotSz);
   patchBadge.SetBounds(headerTextX,R(7),headerTextW,badgeH);
   patchVer.SetBounds(headerTextX,R(7)+badgeH,headerTextW,verH);
   patchScanBtn.SetBounds(pad+Math.Max(0,iw-scanW),R(7)+Math.Max(0,(headerH-scanH)/2),scanW,scanH);
   patchCompat.SetBounds(pad,compatY,iw,compatH);
   patchPathToggle.SetBounds(pad,toggleY,iw,toggleH);

   patchPath.Visible=showPathBlock&&!showCopyDrop;
   patchCopySelect.Visible=showPathBlock&&showCopyDrop;
   patchBrowseBtn.Visible=showPathBlock;
   patchCopyPathBtn.Visible=showCopy;
   patchResetPathBtn.Visible=showReset;

   if(showPathBlock){
    if(showCopyDrop){
     patchCopySelect.SetBounds(pad,pathY,pathAvailW,pathRowH);
     int maxItemW=Math.Max(R(80),pathAvailW-R(46));
     for(int ci=0;ci<patchCopyPaths.Count&&ci<patchCopySelect.Items.Count;ci++){
      patchCopySelect.Items[ci]=CompactPatchPath(patchCopyPaths[ci],patchCopySelect.Font,maxItemW);
     }
     patchCopySelect.Invalidate();
    }else{
     patchPath.Text=CompactPatchPath(patchFullPath,patchPath.Font,pathAvailW);
     patchPath.SetBounds(pad,pathY,pathAvailW,pathRowH);
    }
    int rx=pad+iw;
    patchCopyPathBtn.SetBounds(rx-copySz,pathY+(pathRowH-copySz)/2,copySz,copySz);
    if(showCopy)rx-=copySz+R(4);
    rx-=browseW;
    patchBrowseBtn.SetBounds(rx,pathY+(pathRowH-copySz)/2,browseW,copySz);
    if(showReset){rx-=resetSz+R(4);patchResetPathBtn.SetBounds(rx,pathY+(pathRowH-copySz)/2,resetSz,copySz);}
   }

   int y=statusTop+statusH+R(6);
   int ay=R(7);
   if(showRule){
    int ruleCapH=Math.Max(R(15),patchRuleCap.GetPreferredSize(Size.Empty).Height);
    patchRuleCap.SetBounds(pad,R(7),iw,ruleCapH);
    int ruleSelY=R(7)+ruleCapH+R(3);
    patchRuleSelect.SetBounds(pad,ruleSelY,iw,R(29));
    ay=ruleSelY+R(29)+R(6);
   }
   int applyH=patchApplyBtn.Visible?R(32):0,secH=R(28);
   int secY=patchApplyBtn.Visible?ay+applyH+R(6):ay;
   int dryTextW=TextRenderer.MeasureText(patchDryBtn.Text??"",patchDryBtn.Font,Size.Empty,TextFormatFlags.SingleLine|TextFormatFlags.NoPadding).Width;
   int dryMin=Math.Max(R(106),patchDryBtn.CompactWidth()+R(6));
   int restMin=Math.Max(R(116),patchRestoreBtn.CompactWidth()+R(6));
   int gapSec=R(8);
   bool sideBySide=restMin+dryMin+gapSec<=iw;
   int secBottom;
   if(sideBySide){
    int dryPref=Math.Max(dryMin,Math.Min(R(136),dryTextW+R(46)));
    int dryW=Math.Min(dryPref,iw-restMin-gapSec);
    int restW=iw-dryW-gapSec;
    patchRestoreBtn.SetBounds(pad,secY,restW,secH);
    patchDryBtn.SetBounds(pad+restW+gapSec,secY,dryW,secH);
    secBottom=secY+secH;
   }else{
    patchRestoreBtn.SetBounds(pad,secY,iw,secH);
    int dryY=secY+secH+R(6);
    patchDryBtn.SetBounds(pad,dryY,iw,R(28));
    secBottom=dryY+R(28);
   }
   int noteY=secBottom+R(5);
   int actionH=showNote?noteY+noteH+R(7):secBottom+R(7);
   patchActionCard.SetBounds(margin,y+scroll,cardW,actionH);
   patchApplyBtn.SetBounds(pad,ay,iw,applyH);
   patchNote.Visible=showNote;
   if(showNote)patchNote.SetBounds(pad,noteY,iw,noteH);

   y+=actionH+R(6);
   int copyDetSz=R(24);
   int outCapH=Math.Max(R(18),patchOutputCap.GetPreferredSize(Size.Empty).Height);
   int outHeadH=Math.Max(copyDetSz,outCapH);
   int outTop=R(5)+outHeadH+R(4);
   // Even on short work areas reserve the same detail card for a linked CLI and a wrapped path.
   int detailMin=showRule&&!patchApplyBtn.Visible?R(210):R(84);
   int minBodyH=Math.Max(detailMin,page.ClientSize.Height-y-R(6));
   // Pass the same R(6) bottom allowance used in outH so 168 DPI (R(5)=9, R(6)=10) cannot push 5-row cards +1px above minBodyH.
   int contentH=patchOutput.MeasureHeight(iw,s,minBodyH-outTop-R(6));
   int outH=Math.Max(minBodyH,outTop+contentH+R(6));
   patchOutputCard.SetBounds(margin,y+scroll,cardW,outH);
   patchOutputIcon.SetBounds(pad,R(5)+Math.Max(0,(outHeadH-R(14))/2),R(14),R(14));
   patchOutputCap.SetBounds(pad+R(20),R(5)+Math.Max(0,(outHeadH-outCapH)/2),Math.Max(1,iw-copyDetSz-R(26)),outCapH);
   patchCopyDetailsBtn.SetBounds(pad+iw-copyDetSz,R(5)+Math.Max(0,(outHeadH-copyDetSz)/2),copyDetSz,copyDetSz);

   int outBoxH=Math.Max(R(44),outH-outTop-R(4));
   patchOutput.Visible=true;
   patchOutput.SetBounds(pad,outTop,iw,outBoxH);
   patchLayoutKey=key;
   return patchLayoutNeed=y+outH+R(6);
  }

  PatchTargetStatus CurrentPatchStatus=>patchStatuses.TryGetValue(patchTarget,out var st)?st:null;

  PatchRuleSummary SelectedPatchRule {
   get{
    var st=CurrentPatchStatus;
    if(st==null||st.AvailableRules.IsDefaultOrEmpty)return null;
    int idx=patchRuleSelect.SelectedIndex;
    return idx>=0&&idx<st.AvailableRules.Length?st.AvailableRules[idx]:st.AvailableRules[0];
   }
  }

  static Color PatchBadgeColor(PatchState state)=>PatcherMessages.StateSeverity(state) switch{
   PatchSeverity.Fail=>Theme.Red,
   PatchSeverity.Warning=>Theme.Amber,
   _=>state==PatchState.Patched?Theme.Green:state==PatchState.Unpatched?Theme.AccentHover:Theme.Muted
  };

  static Color PatchBadgeColor(PatchTargetStatus st)=>st==null?Theme.Muted:PatcherMessages.StatusSeverity(st) switch{
   PatchSeverity.Fail=>Theme.Red,
   PatchSeverity.Warning=>Theme.Amber,
   _=>PatchBadgeColor(st.State)
  };

  static (string Screen,string Copy,Color Color) FormatSignatureDisplay(PatchSignatureState sig,PatchState state,string publisher,bool isJs,string detail=null) {
   string pubSuffix=string.IsNullOrWhiteSpace(publisher)?"":" ("+publisher+")";
   string detailSuffix=string.IsNullOrWhiteSpace(detail)?"":" ["+detail+"]";
   return sig switch{
    PatchSignatureState.Valid=>(
     string.IsNullOrWhiteSpace(publisher)?L.T("подтверждена"):L.F("подтверждена ({0})",publisher),
     L.T("подтверждена")+pubSuffix+detailSuffix,
     Theme.Green),
    PatchSignatureState.InvalidatedByPatch=>(
     string.IsNullOrWhiteSpace(publisher)?L.T("снята патчем AGDNS"):L.F("снята патчем AGDNS ({0})",publisher),
     L.T("снята патчем AGDNS")+pubSuffix+L.T(" — вернётся при откате")+detailSuffix,
     Theme.Muted),
    PatchSignatureState.InvalidOrTampered when state==PatchState.ExternalPatch=>(
     string.IsNullOrWhiteSpace(publisher)?L.T("изменена внешним патчем"):L.F("изменена внешним патчем ({0})",publisher),
     L.T("изменена внешним патчем")+pubSuffix+detailSuffix,
     Theme.Amber),
    PatchSignatureState.InvalidOrTampered=>(
     string.IsNullOrWhiteSpace(publisher)?L.T("нарушена"):L.F("нарушена ({0})",publisher),
     L.T("нарушена")+pubSuffix+detailSuffix,
     Theme.Amber),
    PatchSignatureState.NotSigned=>(
     L.T("отсутствует"),
     L.T("отсутствует")+detailSuffix,
     Theme.Muted),
    _=>isJs
     ?(L.T("не применимо (JS)"),L.T("не применимо (JS)"),Theme.Muted)
     :(L.T("не применимо"),L.T("не применимо")+detailSuffix,Theme.Muted)
   };
  }

  (bool Found,PatchState State,string Path,string Version,bool IsHubCopy) ResolveIdeLinkedCliStatus() {
   if(!patchStatuses.TryGetValue(PatchTargetId.CliAgy,out var cliSt)||cliSt==null||cliSt.State==PatchState.NotInstalled){
    return (false,PatchState.NotInstalled,null,null,false);
   }
   if(PatchScanner.IsIdeHubCliPath(PatchTargetId.CliAgy,cliSt.TargetPath)){
    return (true,cliSt.State,cliSt.TargetPath,cliSt.Version,true);
   }
   if(!cliSt.AdditionalCopies.IsDefaultOrEmpty){
    var hub=cliSt.AdditionalCopies.FirstOrDefault(c=>c.IsIdeHub);
    if(hub!=null){
     return (true,hub.State,hub.Path,hub.Version,true);
    }
   }
   if(PatchTargetStatus.IsPatchedState(cliSt.State)&&cliSt.HasIncompleteAdditionalCopy){
    var firstBad=cliSt.AdditionalCopies.FirstOrDefault(c=>!PatchTargetStatus.IsPatchedState(c.State)&&c.State!=PatchState.ExternalPatch);
    return (true,firstBad?.State??PatchState.Unpatched,firstBad?.Path??cliSt.TargetPath,firstBad?.Version??cliSt.Version,false);
   }
   return (true,cliSt.State,cliSt.TargetPath,cliSt.Version,false);
  }

  static string FormatAdditionalCopyLine(PatchCopyStatus copy) {
   string hubTag=copy.IsIdeHub?" [IDE]":"";
   string stateStr=copy.State switch{
    PatchState.Patched=>L.T("патч применён"),
    PatchState.PartialPatched=>L.T("Патч применён частично"),
    PatchState.ExternalPatch=>L.T("патч применён (внешне)"),
    PatchState.Unpatched=>L.T("без патча"),
    PatchState.StaleAfterUpdate=>L.T("устарело"),
    PatchState.RecoveryNeeded=>L.T("требуется восстановление"),
    PatchState.IncompatibleVersion=>L.T("несовместимо"),
    _=>PatcherMessages.StateLabel(copy.State)
   };
   string ver=string.IsNullOrWhiteSpace(copy.Version)?"":" · v"+copy.Version;
   return copy.Path+hubTag+" — "+stateStr+ver;
  }

  void SetPatchStatusBadge(string text,Color color){
   patchBadge.Text=text;
   patchBadge.ForeColor=color;
   patchDotColor=color;
   patchStatusDot.Invalidate();
  }

  void RenderPatchTarget() {
   if(IsDisposed)return;
   if(!OnUiThread){
    try{if(IsHandleCreated&&!IsDisposed)BeginInvoke(new Action(RenderPatchTarget));}catch(Exception ex) when(ex is InvalidOperationException||ex is ObjectDisposedException){}
    return;
   }
   string prevRuleId=SelectedPatchRule?.RuleId;
   var st=CurrentPatchStatus;
   patchRuleSelect.Items.Clear();

   if(patchBusyKind==PatchBusyKind.Scanning||(patchBusyKind==PatchBusyKind.None&&patchBgScanning&&(st==null||patchBgPendingTargets.Contains(patchTarget)))){
    SetPatchStatusBadge(L.T("Проверка файлов…"),Theme.AccentHover);
   }else if(patchBusyKind==PatchBusyKind.DryRun){
    SetPatchStatusBadge(L.T("Анализ файла…"),Theme.AccentHover);
   }else if(patchBusyKind==PatchBusyKind.ClosingApps){
    SetPatchStatusBadge(L.T("Закрытие Antigravity…"),Theme.AccentHover);
   }else if(patchBusyKind==PatchBusyKind.Applying){
    SetPatchStatusBadge(L.T("Применение патча…"),Theme.AccentHover);
   }else if(patchBusyKind==PatchBusyKind.Restoring){
    SetPatchStatusBadge(L.T("Восстановление…"),Theme.AccentHover);
   }

   bool hasMultiCopies=false;
   patchCopyPaths.Clear();
   patchCopySelect.Items.Clear();

   if(st==null){
    if(!IsPatchTargetVisiblyBusy){
     SetPatchStatusBadge(patchScanned?L.T("Не найдено"):L.T("Не проверено"),Theme.Muted);
    }
    patchVer.Text=PatchTargetCatalog.Get(patchTarget).DisplayName;
    patchFullPath=PatchTargetCatalog.Get(patchTarget).RelativeBinaryHint;
    patchPath.Text=patchFullPath;
    patchPathTip.SetToolTip(patchPath,patchFullPath);
    patchCompat.Text=IsPatchTargetVisiblyBusy
     ?L.T("Проверка файлов…")
     :L.T("Открытие вкладки запускает безопасную проверку без записи на диск.");
    patchRuleCap.Visible=patchRuleSelect.Visible=false;
    patchRuleSelect.Items.Add(L.T("Нет доступных правил"));
    patchRuleSelect.SetSelectedSilently(0);
    patchCopySelect.Visible=false;patchPath.Visible=patchPathExpanded;
    patchResetPathBtn.Visible=patchPathExpanded&&!string.IsNullOrWhiteSpace(GetSavedPatchPath(patchTarget));
    patchOutput.SetContent(patchSummaries.TryGetValue(patchTarget,out var idleSum)&&idleSum!=null
     ?idleSum
     :PatchDetailContent.Notice(L.T("Нажмите «Анализ» для предпросмотра без записи на диск."),Theme.Muted,""));
   }else{
    bool refreshingThisTarget=patchBusyKind==PatchBusyKind.None&&patchBgScanning&&patchBgPendingTargets.Contains(patchTarget);
    if(patchBusyKind==PatchBusyKind.None&&!refreshingThisTarget){
     var linkedCli=st.TargetId==PatchTargetId.AntigravityIde?ResolveIdeLinkedCliStatus():default;
     bool ideNeedsCli=st.TargetId==PatchTargetId.AntigravityIde&&PatchTargetStatus.IsPatchedState(st.State)&&linkedCli.Found&&!PatchTargetStatus.IsPatchedState(linkedCli.State)&&linkedCli.State!=PatchState.ExternalPatch;
     if(PatchTargetStatus.IsPatchedState(st.State)&&st.HasIncompleteAdditionalCopy){
      SetPatchStatusBadge(L.T("Патч не на всех копиях"),Theme.Amber);
     }else if(ideNeedsCli){
      SetPatchStatusBadge(linkedCli.IsHubCopy?L.T("Нужен патч CLI (.gemini)"):L.T("Нужен патч CLI"),Theme.Amber);
     }else if(st.State==PatchState.NotInstalled){
      SetPatchStatusBadge(L.T("Не найдено"),PatchBadgeColor(st));
     }else{
      SetPatchStatusBadge(PatcherMessages.StateLabel(st.State),PatchBadgeColor(st));
     }
    }
    bool hasPath=!string.IsNullOrWhiteSpace(st.TargetPath);
    patchFullPath=hasPath?st.TargetPath:L.T("Путь не найден")+" ("+PatchTargetCatalog.Get(patchTarget).RelativeBinaryHint+")";
    patchPathTip.SetToolTip(patchPath,patchFullPath);

    if(st.State==PatchState.NotInstalled){
     patchVer.Text=st.DisplayName;
    }else{
     string ver=string.IsNullOrWhiteSpace(st.Version)?L.T("версия не определена"):"v"+st.Version;
     patchVer.Text=st.DisplayName+" · "+ver;
    }

    patchCompat.Text=refreshingThisTarget?L.T("Проверка файлов…"):BuildLevel1Explanation(st);

    // Multi-instance selector when 2+ copies exist on disk.
    if(!st.AdditionalPaths.IsDefaultOrEmpty&&st.AdditionalPaths.Length>0){
     hasMultiCopies=true;
     if(hasPath)patchCopyPaths.Add(st.TargetPath);
     foreach(string p in st.AdditionalPaths)if(!patchCopyPaths.Contains(p,StringComparer.OrdinalIgnoreCase))patchCopyPaths.Add(p);
     foreach(string p in patchCopyPaths)patchCopySelect.Items.Add(CompactPatchPath(p,patchCopySelect.Font,200));
     patchCopySelect.SetSelectedSilently(hasPath?0:-1);
     patchCopySelect.Detail=i=>{
      if(i==0&&hasPath)return (!string.IsNullOrWhiteSpace(st.Version)?("v"+st.Version):"",Theme.Muted);
      if(i>=0&&i<patchCopyPaths.Count&&!st.AdditionalCopies.IsDefaultOrEmpty){
       var ci=st.AdditionalCopies.FirstOrDefault(c=>string.Equals(c.Path,patchCopyPaths[i],StringComparison.OrdinalIgnoreCase));
       if(ci!=null){
        bool ciPatched=PatchTargetStatus.IsPatchedState(ci.State)||ci.State==PatchState.ExternalPatch;
        string tag=ciPatched
         ?(ci.State==PatchState.PartialPatched?L.T("частично"):(string.IsNullOrWhiteSpace(ci.Version)?"OK":"v"+ci.Version))
         :ci.State switch{
          PatchState.StaleAfterUpdate=>L.T("устарело"),
          PatchState.IncompatibleVersion=>L.T("несовм."),
          PatchState.RecoveryNeeded=>L.T("восст."),
          _=>L.T("без патча")
         };
        return (tag,ciPatched?Theme.Green:Theme.Amber);
       }
      }
      return ("",Color.Empty);
     };
     patchPathTip.SetToolTip(patchCopySelect,patchFullPath);
    }
    patchCopySelect.Visible=patchPathExpanded&&hasMultiCopies;
    patchPath.Visible=patchPathExpanded&&!hasMultiCopies;
    bool hasRealCustomPath=!string.IsNullOrWhiteSpace(GetSavedPatchPath(patchTarget))||(st.IsCustomPath&&!patchViewedCopies.ContainsKey(patchTarget));
    patchResetPathBtn.Visible=patchPathExpanded&&(hasRealCustomPath||patchViewedCopies.ContainsKey(patchTarget));

    if(st.AvailableRules.IsDefaultOrEmpty){
     patchRuleCap.Visible=patchRuleSelect.Visible=false;
     patchRuleSelect.Items.Add(L.T("Нет подтверждённого правила"));
     patchRuleSelect.SetSelectedSilently(0);
    }else{
     bool showRulePicker=st.AvailableRules.Any(r=>r.Compatible);
     patchRuleCap.Visible=patchRuleSelect.Visible=showRulePicker;
     foreach(var r in st.AvailableRules){
      string title=L.T(r.DisplayName).Replace(" (рекомендуется)","").Replace(" (recommended)","");
      patchRuleSelect.Items.Add(title+(r.Compatible?"":L.T(" · несовместимо")));
     }
     int activeIdx=!string.IsNullOrWhiteSpace(st.ActiveRuleId)?st.AvailableRules.ToList().FindIndex(r=>r.RuleId==st.ActiveRuleId):-1;
     if(activeIdx<0)activeIdx=st.AvailableRules.ToList().FindIndex(r=>r.Compatible);
     if(activeIdx<0&&!string.IsNullOrWhiteSpace(prevRuleId))activeIdx=st.AvailableRules.ToList().FindIndex(r=>r.RuleId==prevRuleId);
     patchRuleSelect.SetSelectedSilently(activeIdx<0?0:activeIdx);
    }

    if(patchSummaries.TryGetValue(patchTarget,out var cachedSum)&&cachedSum!=null){
     patchOutput.SetContent(cachedSum);
    }else{
     patchOutput.SetContent(BuildLevel3TechnicalDetails(st));
    }
   }
   UpdatePatchButtons();
   UpdatePatchSpinner();
   patchLayoutKey=null;
   if(IsHandleCreated)FitServiceViewport();
  }

  static string PlainIncompatibleReason(string reasonCode) {
   return (reasonCode??"").Trim() switch{
    PatcherCodes.UnknownVersion=>L.T("Версию файла определить не удалось — применение отключено. Проверьте версию приложения или обновите AGDNS."),
    PatcherCodes.VersionMismatch=>L.T("Эта версия приложения не входит в поддерживаемый диапазон правила. Обновите AGDNS или выберите подходящую версию."),
    PatcherCodes.NoVerifiedRuleForBuild=>L.T("Для этой сборки пока нет проверенного правила патча."),
    PatcherCodes.SymlinkOrReparseRejected=>L.T("Файл находится по небезопасной ссылке — патч отключён."),
    PatcherCodes.AmbiguousMatch=>L.T("Файл отличается от ожидаемой сборки — патч отключён для безопасности."),
    PatcherCodes.PartialPatchDetected=>L.T("Файл изменён частично — восстановите частичный патч или переустановите приложение."),
    PatcherCodes.TargetInUse=>L.T("Целевой файл используется запущенным процессом. Закройте приложение и повторите."),
    PatcherCodes.ElevationRequired=>L.T("Для операции с этой папкой требуются права администратора (UAC)."),
    PatcherCodes.InsufficientSpace=>L.T("Недостаточно свободного места на диске для безопасной резервной копии и записи файла."),
    PatcherCodes.PatcherLockContention or PatcherCodes.PendingOperationInProgress=>L.T("Другая операция патчера ещё выполняется. Подождите и повторите."),
    PatcherCodes.PendingOperationUnresolved=>L.T("Предыдущая операция патчера не завершилась чисто. Проверьте состояние и восстановите оригинал."),
    PatcherCodes.VaultCasMismatch or PatcherCodes.VaultUntrustedAcl=>L.T("Хранилище резервных копий не прошло проверку целостности или прав доступа."),
    PatcherCodes.WriteBlockedBySecurity=>L.T("Запись заблокирована защитой системы или антивирусом."),
    PatcherCodes.NoBackupAvailable=>L.T("Нет проверенной резервной копии для восстановления."),
    PatcherCodes.StaleAfterUpdate=>L.T("Файл изменился после патча — старая копия не подставляется. Пересканируйте сборку."),
    PatcherCodes.TargetChangedSinceScan=>L.T("Файл изменился после проверки"),
    PatcherCodes.PostWriteVerifyFailed=>L.T("Ошибка проверки файла после записи"),
    PatcherCodes.InvalidRule=>L.T("Некорректное правило патча"),
    PatcherCodes.ReadFailed=>L.T("Не удалось прочитать файл (нет доступа или блокировка антивирусом). Проверьте права и нажмите «Проверить»."),
    _=>L.T("Эта версия пока не поддерживается. Дождитесь обновления AGDNS.")
   };
  }

  string BuildLevel1Explanation(PatchTargetStatus st) {
   if(st==null)return "";
   if(PatchTargetStatus.IsPatchedState(st.State)&&st.HasIncompleteAdditionalCopy){
    if(st.CanSyncCopies){
     return L.T("Основная копия пропатчена, но найдена ещё одна без патча. Нажмите «Применить ко всем копиям».");
    }
    bool siblingRecovery=!st.AdditionalCopies.IsDefaultOrEmpty&&st.AdditionalCopies.Any(c=>c.State==PatchState.RecoveryNeeded&&c.CanRestore);
    return siblingRecovery
     ?L.T("Основная копия пропатчена, но другая копия требует восстановления («Восстановить оригинал» → «Применить»).")
     :L.T("Основная копия пропатчена, но другая копия требует проверки.");
   }
   if(st.TargetId==PatchTargetId.AntigravityIde&&PatchTargetStatus.IsPatchedState(st.State)){
    var linked=ResolveIdeLinkedCliStatus();
    if(linked.Found&&!PatchTargetStatus.IsPatchedState(linked.State)&&linked.State!=PatchState.ExternalPatch){
     return L.T("IDE пропатчена. Для работы агента и входа примените патч и во вкладке «CLI (agy)».");
    }
   }
   return st.State switch{
    PatchState.Unpatched=>st.UpdatedSinceLastPatch
     ?L.T("Приложение обновилось — можно применить патч заново.")
     :L.T("Можно применить патч. Оригинал сохранится для отката."),
    PatchState.Patched=>st.CanRestore
     ?L.T("Можно восстановить исходный файл.")
     :L.T("Файл изменён патчем. Резервная копия оригинала не найдена."),
    PatchState.PartialPatched=>st.CanRestore
     ?L.T("Применён только запасной патч переименования поля — частичный успех. Кодовые гейты не подтверждены; можно вернуть оригинал.")
     :L.T("Применён только запасной патч переименования поля — частичный успех; резервная копия не найдена."),
    PatchState.ExternalPatch=>st.ExternalBackupState==PatchExternalBackupState.VerifiedOriginal
     ?L.T("Патч уже установлен другой программой. Можно вернуть оригинал.")
     :L.T("Патч уже установлен другой программой. Оригинал для отката не найден."),
    PatchState.NotInstalled=>st.IsCustomPath
     ?L.T("Выбранный файл не найден. Укажите другой путь или сбросьте выбор.")
     :L.T("Приложение не найдено. Если оно установлено в другую папку, укажите файл вручную."),
    PatchState.StaleAfterUpdate=>st.ReasonCode==PatcherCodes.PartialPatchDetected
     ?L.T("Файл изменён частично — восстановите частичный патч или переустановите приложение.")
     :(st.TargetId==PatchTargetId.CliAgy&&string.IsNullOrWhiteSpace(st.Version)&&st.SignatureState==PatchSignatureState.Valid&&PatchScanner.EffectiveIsAdmin()
      ?L.T("Не удалось прочитать версию подписанного CLI в режиме администратора. Перезапустите AGDNS без прав администратора и нажмите «Проверить».")
      :L.T("Приложение обновилось — старая копия не подставляется. Нажмите «Пересканировать сборку»; путь к оригиналу в vault — в подробностях.")),
    PatchState.RecoveryNeeded=>st.ReasonCode switch{
     PatcherCodes.TargetInUse=>L.T("Файл занят запущенным процессом — закройте приложение и нажмите «Проверить»."),
     PatcherCodes.ReadFailed=>L.T("Не удалось прочитать файл (нет доступа или блокировка антивирусом). Проверьте права и нажмите «Проверить»."),
     PatcherCodes.PendingOperationInProgress=>L.T("Другая операция патчера ещё выполняется — дождитесь завершения и нажмите «Проверить»."),
     PatcherCodes.VaultCasMismatch=>st.CanRestore
      ?L.T("Обнаружено расхождение журнала патчера. Нажмите «Восстановить оригинал».")
      :L.T("Журнал или резервная копия повреждены — переустановите приложение."),
     PatcherCodes.PartialPatchDetected=>st.CanRestore||st.HasRestorableAdditionalCopy
      ?L.T("Обнаружен частичный патч — нажмите «Восстановить частичный патч», затем примените обновлённый.")
      :L.T("Файл изменён частично, резервная копия не найдена — переустановите приложение."),
     _=>st.CanRestore||st.HasRestorableAdditionalCopy
      ?L.T("Прошлая операция прервалась. Нажмите «Восстановить оригинал».")
      :L.T("Прошлая операция прервалась, а резервная копия не найдена — переустановите приложение.")
    },
    PatchState.IncompatibleVersion=>PlainIncompatibleReason(st.ReasonCode),
    _=>L.Swap(st.Message??"",L.En)
   };
  }

  string PatchExplanation(PatchTargetStatus st) {
   if(st==null)return "";
   if(st.TargetId==PatchTargetId.AntigravityIde){
    var linked=ResolveIdeLinkedCliStatus();
    if(linked.Found&&!PatchTargetStatus.IsPatchedState(linked.State)&&linked.State!=PatchState.ExternalPatch){
     return L.T("Для работы панели ИИ и входа в IDE нужен также патч во вкладке «CLI (agy)».");
    }
   }
   if(st.CanSyncCopies){
    return L.T("Оригиналы всех копий сохранятся в хранилище AGDNS.");
   }
   var selRule=SelectedPatchRule;
   if(st.State==PatchState.Unpatched&&st.CanApply&&selRule!=null&&!selRule.Compatible){
    return L.T("Выбранное правило несовместимо с этой сборкой — выберите рекомендуемое правило выше.");
   }
   return st.State switch{
    PatchState.Unpatched when st.CanApply&&st.RequiresElevation=>L.T("Для записи файла потребуются права администратора (UAC)."),
    PatchState.RecoveryNeeded when !st.CanRestore&&!st.HasRestorableAdditionalCopy&&st.ReasonCode!=PatcherCodes.TargetInUse&&st.ReasonCode!=PatcherCodes.ReadFailed&&st.ReasonCode!=PatcherCodes.PendingOperationInProgress=>L.T("Резервная копия не найдена — переустановите приложение."),
    _=>""
   };
  }

  static string ExternalBackupDescription(PatchTargetStatus st) {
   if(st==null)return L.T("не найдена");
   string name=string.IsNullOrWhiteSpace(st.ExternalBackupPath)?"":Path.GetFileName(st.ExternalBackupPath);
   return st.ExternalBackupState switch{
    PatchExternalBackupState.VerifiedOriginal=>L.F("проверена ({0}, совпадает с оригиналом)",name),
    PatchExternalBackupState.AlreadyPatched=>L.F("содержит патч ({0}, непригодна для отката)",name),
    PatchExternalBackupState.StaleOrMismatched=>L.F("устарела или от другой сборки ({0})",name),
    PatchExternalBackupState.ReparseRejected=>L.F("отклонена (символическая ссылка: {0})",name),
    PatchExternalBackupState.Unreadable=>L.F("ошибка чтения ({0})",name),
    _=>L.T("не найдена")
   };
  }

  static string FormatFileSize(long bytes) {
   if(bytes<=0)return "0 B";
   if(bytes>=1024L*1024L)return (bytes/(1024.0*1024.0)).ToString("0.0",System.Globalization.CultureInfo.InvariantCulture)+(L.En?" MB":" МБ");
   if(bytes>=1024L)return (bytes/1024.0).ToString("0.0",System.Globalization.CultureInfo.InvariantCulture)+(L.En?" KB":" КБ");
   return bytes+" B";
  }

  static string FormatSiteDiagnosticsForCopy(ImmutableArray<PatchSiteDiagnostic> sites) {
   if(sites.IsDefaultOrEmpty)return null;
   return string.Join(", ",sites.Select(s=>s.SiteId+"="+s.State+"("+s.UnpatchedMatches+"/"+s.PatchedMatches+")"));
  }

  static string FriendlyPatchReason(string code) {
   return (code??"").Trim() switch{
    PatcherCodes.PartialPatchApplied=>L.T("Патч применён частично"),
    PatcherCodes.NoVerifiedRuleForBuild=>L.T("Сборка не поддерживается правилом"),
    PatcherCodes.StaleAfterUpdate=>L.T("Файл обновился"),
    PatcherCodes.UnknownVersion=>L.T("Версия не определена"),
    PatcherCodes.AlreadyPatched=>L.T("Уже пропатчено"),
    PatcherCodes.ExternalPatchDetected=>L.T("Внешний патч"),
    PatcherCodes.TargetInUse=>L.T("Файл занят процессом"),
    PatcherCodes.ElevationRequired=>L.T("Нужны права администратора"),
    PatcherCodes.ElevationCancelled=>L.T("Запрос UAC отменён"),
    PatcherCodes.ElevationExpired=>L.T("Срок подтверждения UAC истёк"),
    PatcherCodes.ElevationTimeout=>L.T("Превышено время ожидания UAC"),
    PatcherCodes.ElevationStartFailed=>L.T("Не удалось запустить с правами администратора"),
    PatcherCodes.DryRunReady=>L.T("Готов к применению"),
    PatcherCodes.SymlinkOrReparseRejected=>L.T("Небезопасная ссылка (reparse)"),
    PatcherCodes.VersionMismatch=>L.T("Неподдерживаемая версия"),
    PatcherCodes.PartialPatchDetected=>L.T("Частичный или устаревший патч"),
    PatcherCodes.AmbiguousMatch=>L.T("Неоднозначное совпадение"),
    PatcherCodes.InsufficientSpace=>L.T("Недостаточно места на диске"),
    PatcherCodes.NoBackupAvailable=>L.T("Резервная копия не найдена"),
    PatcherCodes.VaultCasMismatch=>L.T("Ошибка целостности хранилища (SHA-256)"),
    PatcherCodes.VaultUntrustedAcl=>L.T("Небезопасные права папки хранилища"),
    PatcherCodes.PatcherLockContention=>L.T("Выполняется другая операция патчера"),
    PatcherCodes.PendingOperationInProgress=>L.T("Операция патчера ещё выполняется"),
    PatcherCodes.PendingOperationUnresolved=>L.T("Прошлая операция не подтверждена"),
    PatcherCodes.PostWriteVerifyFailed=>L.T("Ошибка проверки файла после записи"),
    PatcherCodes.TargetChangedSinceScan=>L.T("Файл изменился после проверки"),
    PatcherCodes.ReadFailed=>L.T("Ошибка чтения файла"),
    PatcherCodes.WriteBlockedBySecurity=>L.T("Запись заблокирована антивирусом"),
    PatcherCodes.NotInstalled=>L.T("Приложение не найдено"),
    PatcherCodes.InvalidRule=>L.T("Некорректное правило патча"),
    PatcherCodes.Applied=>L.T("Патч применён"),
    PatcherCodes.Restored=>L.T("Оригинал восстановлен"),
    _=>string.IsNullOrWhiteSpace(code)?L.T("Недоступно"):code
   };
  }

  PatchDetailContent BuildLevel3TechnicalDetails(PatchTargetStatus st,PatchOperationResult lastOp=null) {
   if(st==null)return PatchDetailContent.Notice(L.T("Нажмите «Анализ» для предпросмотра без записи на диск."),Theme.Muted,"");
   var rows=new List<PatchDetailRow>();
   var copyLines=new List<string>();
   void Add(string label,string value,Color? color=null,bool mono=false,bool fullWidth=false,string copyValue=null){
    rows.Add(new PatchDetailRow(label,value,color??Theme.LogText,mono,fullWidth));
    copyLines.Add(label+": "+(copyValue??value));
   }
   void AddCopyOnly(string label,string value){
    if(!string.IsNullOrWhiteSpace(value))copyLines.Add(label+": "+value);
   }

   if(lastOp!=null){
    string stTxt=PatcherMessages.StateLabel(lastOp.ResultingState);
    string stCopy=stTxt+(string.IsNullOrWhiteSpace(lastOp.ReasonCode)?"":" ["+lastOp.ReasonCode+"]");
    Color opColor=!lastOp.Success?Theme.Red:(lastOp.ResultingState==PatchState.PartialPatched?Theme.Amber:Theme.Green);
    Add(lastOp.Success?L.T("Итог"):L.T("Ошибка"),stTxt,opColor,copyValue:stCopy);
    if(!lastOp.Success&&!string.IsNullOrWhiteSpace(lastOp.Message)){
     Add(L.T("Сообщение"),L.Swap(lastOp.Message,L.En),Theme.LogText,fullWidth:true);
    }else if(!string.IsNullOrWhiteSpace(lastOp.Message)){
     AddCopyOnly(L.T("Сообщение"),L.Swap(lastOp.Message,L.En));
    }
    if(!lastOp.CopyResults.IsDefaultOrEmpty&&lastOp.CopyResults.Length>1){
     var copyUi=lastOp.CopyResults.Select(c=>PatchExecutor.FormatCopyShortLabel(c.Path)+" — "+(c.Success?PatcherMessages.StateLabel(c.ResultingState):FriendlyPatchReason(c.ReasonCode)));
     var copyRaw=lastOp.CopyResults.Select(c=>c.Path+" -> "+(c.Success?"OK":"FAIL")+" ["+c.ReasonCode+"]");
     Add(L.T("Копии"),string.Join("\n",copyUi),lastOp.CopyResults.All(c=>c.Success)?Theme.Green:Theme.Amber,mono:true,fullWidth:true,copyValue:string.Join("; ",copyRaw));
    }
    if(lastOp.CacheCleared)Add(L.T("Кэш Electron"),L.T("очищен"),Theme.Green);
    if(lastOp.Elevated)Add(L.T("Права"),L.T("подтверждены (UAC)"),Theme.Muted);
    if(!string.IsNullOrWhiteSpace(lastOp.BeforeSha256)||!string.IsNullOrWhiteSpace(lastOp.AfterSha256)){
     AddCopyOnly("SHA-256 (op)",(lastOp.BeforeSha256??"—")+" -> "+(lastOp.AfterSha256??"—"));
    }
   }

   if(!string.IsNullOrWhiteSpace(st.TargetPath)){
    string srcTag=st.IsCustomPath?L.T("выбран вручную"):L.T("автопоиск");
    Add(L.T("Файл"),st.TargetPath,Theme.LogText,mono:true,fullWidth:false,copyValue:st.TargetPath+" ("+srcTag+")");
   }else{
    Add(L.T("Файл"),L.T("не найден"),Theme.Muted);
    string hint=TypicalInstallHintForTarget(st.TargetId);
    if(!string.IsNullOrWhiteSpace(hint))Add(L.T("Где искать"),hint,Theme.Muted,mono:true,fullWidth:false);
   }
   if(!st.AdditionalCopies.IsDefaultOrEmpty&&st.AdditionalCopies.Length>0){
    bool anyBad=st.AdditionalCopies.Any(c=>!PatchTargetStatus.IsPatchedState(c.State)&&c.State!=PatchState.ExternalPatch);
    Color copyCol=anyBad?Theme.Amber:Theme.Green;
    string copyText=string.Join("\n",st.AdditionalCopies.Select(FormatAdditionalCopyLine));
    Add(L.F("Другие копии ({0})",st.AdditionalCopies.Length),copyText,copyCol,mono:true,fullWidth:true);
   }else if(!st.AdditionalPaths.IsDefaultOrEmpty&&st.AdditionalPaths.Length>0){
    Add(L.F("Другие копии ({0})",st.AdditionalPaths.Length),string.Join("\n",st.AdditionalPaths),Theme.Muted,mono:true,fullWidth:true);
   }
   if(st.TargetId==PatchTargetId.AntigravityIde){
    var linked=ResolveIdeLinkedCliStatus();
    if(linked.Found){
     bool linkedOk=PatchTargetStatus.IsPatchedState(linked.State)||linked.State==PatchState.ExternalPatch;
     string linkedLabel=linkedOk
      ?L.T("патч применён")
      :(linked.State==PatchState.Unpatched?L.T("нужен патч"):L.T("не поддерживается"));
     Color linkedCol=linkedOk?Theme.Green:Theme.Amber;
     Add("CLI (agy)",linkedLabel,linkedCol,copyValue:linkedLabel+(string.IsNullOrWhiteSpace(linked.Path)?"":" · "+linked.Path));
    }
   }
   if(st.State!=PatchState.NotInstalled){
    string verShort=string.IsNullOrWhiteSpace(st.Version)?L.T("не определена"):"v"+st.Version;
    string verCopy=string.IsNullOrWhiteSpace(st.Version)?L.T("не определена"):st.Version;
    bool isJs=PatchTargetCatalog.Get(st.TargetId).IsElectronJs;
    var sigUi=FormatSignatureDisplay(st.SignatureState,st.State,st.SignaturePublisher,isJs,st.SignatureDetail);
    Add(L.T("Версия"),verShort+" · "+FormatFileSize(st.FileSize),string.IsNullOrWhiteSpace(st.Version)?Theme.Amber:Theme.Text,
     copyValue:verCopy+" · "+(st.Architecture??"—")+" · "+st.FileSize+" B");
    AddCopyOnly(L.T("Источник версии"),string.IsNullOrWhiteSpace(st.VersionSource)?"none":st.VersionSource);
    AddCopyOnly(L.T("Подпись"),sigUi.Copy);
    AddCopyOnly("SHA-256",st.CurrentSha256);

    if(st.HasVaultBackup){
     string vaultDir=FormatVaultPathForDisplay(st.TargetPath);
     Add(L.T("Резервная копия"),L.T("сохранена (SHA-256)"),Theme.Green,copyValue:vaultDir+" ("+st.VaultBackupSha256+")");
    }else if(st.ExternalBackupState==PatchExternalBackupState.VerifiedOriginal){
     Add(L.T("Резервная копия"),L.T("найдена рядом с файлом"),Theme.Green,copyValue:ExternalBackupDescription(st));
    }else if(!string.IsNullOrWhiteSpace(st.StaleVaultBackupSha256)){
     string oldVer=string.IsNullOrWhiteSpace(st.StaleJournalVersion)?"":("v"+st.StaleJournalVersion+" · ");
     Add(L.T("Резервная копия"),L.T("от прошлой версии"),Theme.Amber,copyValue:oldVer+st.StaleVaultBackupSha256);
    }else{
     Add(L.T("Резервная копия"),L.T("нет"),Theme.Muted);
    }
    if(st.ExternalBackupState!=PatchExternalBackupState.None&&st.ExternalBackupState!=PatchExternalBackupState.VerifiedOriginal){
     AddCopyOnly(L.T("Внешняя копия"),ExternalBackupDescription(st));
    }

    if(!st.AvailableRules.IsDefaultOrEmpty){
     var preferredRule=st.AvailableRules.FirstOrDefault(r=>!string.IsNullOrWhiteSpace(st.ActiveRuleId)&&r.RuleId==st.ActiveRuleId)
      ??st.AvailableRules.FirstOrDefault(r=>r.Compatible)
      ??st.AvailableRules.OrderByDescending(r=>r.SiteDiagnostics.IsDefaultOrEmpty?0:r.SiteDiagnostics.Count(s=>s.State==PatchSiteMatchState.Unpatched||s.State==PatchSiteMatchState.Patched)).First();
     foreach(var r in st.AvailableRules){
      string siteDetail=FormatSiteDiagnosticsForCopy(r.SiteDiagnostics);
      string copyRule=r.RuleId+" · "+(r.Compatible?"compatible":L.Swap(r.CompatibilityNote,L.En))+(string.IsNullOrEmpty(siteDetail)?"":" ["+siteDetail+"]");
      if(ReferenceEquals(r,preferredRule)){
       string screenCompat=st.State==PatchState.StaleAfterUpdate
        ?L.T("требуется повторная проверка (устарело)")
        :(r.Compatible?L.T("поддерживается"):L.T("нет патча для этой версии"));
       Add(L.T("Совместимость"),screenCompat,st.State==PatchState.StaleAfterUpdate?Theme.Amber:(r.Compatible?Theme.Green:Theme.Amber),mono:false,fullWidth:false,copyValue:copyRule);
      }else{
       AddCopyOnly(L.T("Правило"),copyRule);
      }
     }
    }
   }
   if((st.State==PatchState.StaleAfterUpdate||st.State==PatchState.PartialPatched||st.ReasonCode==PatcherCodes.PartialPatchDetected||(st.State==PatchState.IncompatibleVersion&&st.ReasonCode==PatcherCodes.UnknownVersion))&&!string.IsNullOrWhiteSpace(st.Message))
    Add(L.T("Что произошло"),L.Swap(st.Message,L.En),Theme.Amber,fullWidth:true);
   AddCopyOnly(L.T("Код состояния"),st.ReasonCode);
   string screenFooter=lastOp!=null&&lastOp.Success?L.T("Запустите Antigravity заново, чтобы изменения вступили в силу."):"";
   copyLines.Add(string.IsNullOrEmpty(screenFooter)?PatcherMessages.ServerLimitationNote:(screenFooter+"\r\n"+PatcherMessages.ServerLimitationNote));
   return new PatchDetailContent(rows,screenFooter,string.Join("\r\n",copyLines));
  }

  void UpdatePatchButtons() {
   var st=CurrentPatchStatus;
   var rule=SelectedPatchRule;
   bool busyTarget=IsPatchTargetVisiblyBusy;
   bool canPickRule=!busyTarget&&st!=null&&!st.AvailableRules.IsDefaultOrEmpty&&st.AvailableRules.Count(r=>r.Compatible)>1;
   bool canSync=!busyTarget&&st!=null&&st.CanSyncCopies;
   bool canApply=!busyTarget&&st!=null&&((st.CanApply&&rule!=null&&rule.Compatible)||st.CanSyncCopies);
   bool canInspect=!busyTarget&&st!=null&&st.CanInspect;
   bool canRestore=!busyTarget&&st!=null&&(st.CanRestore||st.HasRestorableAdditionalCopy);
   bool hasPath=st!=null&&!string.IsNullOrWhiteSpace(st.TargetPath)&&st.State!=PatchState.NotInstalled;

   patchTargetSel.Enabled=!patchBusy&&!patchPreflightActive;
   patchScanBtn.Enabled=!busyTarget;
   patchBrowseBtn.Enabled=!busyTarget&&windowSession.Interactive;
   patchResetPathBtn.Enabled=!busyTarget;
   patchCopySelect.Enabled=!busyTarget;
   patchCanResetPath=st==null?!string.IsNullOrWhiteSpace(GetSavedPatchPath(patchTarget)):(st.IsCustomPath||!string.IsNullOrWhiteSpace(GetSavedPatchPath(patchTarget))||patchViewedCopies.ContainsKey(patchTarget));
   patchCanCopyPath=hasPath;
   patchCopyPathBtn.Enabled=hasPath;
   patchRuleSelect.StaticValue=st!=null&&!st.AvailableRules.IsDefaultOrEmpty&&st.AvailableRules.Count(r=>r.Compatible)==1;
   patchRuleSelect.Enabled=canPickRule;
   string ruleTitle=rule==null?"":L.T(rule.DisplayName);
   patchPathTip.SetToolTip(patchRuleSelect,ruleTitle);
   patchRuleSelect.AccessibleDescription=ruleTitle;
   bool recommended=ruleTitle.Contains("(рекомендуется)")||ruleTitle.Contains("(recommended)");
   patchRuleCap.Text=L.T("ПРАВИЛО ПАТЧА")+(recommended?(L.En?"  ·  Recommended":"  ·  Рекомендуется"):"");

   bool alreadyPatched=st!=null&&(PatchTargetStatus.IsPatchedState(st.State)||st.State==PatchState.ExternalPatch)&&!st.CanSyncCopies;
   if(canSync){
    patchApplyBtn.Text=L.T("Применить ко всем копиям");
   }else if(st!=null&&st.State==PatchState.Patched){
    patchApplyBtn.Text=L.T("Патч применён");
   }else if(st!=null&&st.State==PatchState.PartialPatched){
    patchApplyBtn.Text=L.T("Патч применён частично");
   }else if(st!=null&&st.State==PatchState.ExternalPatch){
    patchApplyBtn.Text=L.T("Патч применён (внешне)");
   }else{
    patchApplyBtn.Text=L.T("Применить патч");
   }
   patchApplyBtn.Visible=canApply||(!alreadyPatched&&!canRestore);
   patchApplyBtn.Enabled=canApply;
   patchApplyBtn.SetFill(canApply?Theme.Accent:Theme.Disabled);
   patchApplyBtn.ForeColor=canApply?Theme.ActionOn:Theme.Muted;

   patchDryBtn.Enabled=canInspect;
   patchDryBtn.ForeColor=canInspect?Theme.Text:Theme.MutedDim;
   bool staleBuild=st!=null&&st.State==PatchState.StaleAfterUpdate;
   patchDryBtn.Text=staleBuild?L.T("Пересканировать сборку"):L.T("Анализ");
   patchDryBtn.Icon=staleBuild?IconKind.Refresh:IconKind.Search;

   bool partialRestore=st!=null&&st.ReasonCode==PatcherCodes.PartialPatchDetected&&(st.CanRestore||st.HasRestorableAdditionalCopy);
   patchRestoreBtn.Text=partialRestore?L.T("Восстановить частичный патч"):L.T("Восстановить оригинал");
   patchRestoreBtn.Enabled=canRestore;
   bool rec=st!=null&&st.State==PatchState.RecoveryNeeded;
   patchRestoreBtn.SetFill(canRestore&&rec?Theme.Danger:Theme.Raised);
   patchRestoreBtn.ForeColor=!canRestore?Theme.MutedDim:rec?Theme.ActionOn:Theme.Text;
   patchNote.Text=PatchExplanation(st);
  }

  void RelabelPatchPage() {
   if(patchStatusCard==null)return;
   patchTargetSel.Tips=new[]{
    L.T("Основной процесс Antigravity (language_server.exe)."),
    L.T("Настольный редактор Antigravity IDE (out/main.js)."),
    L.T("Консольная утилита agy CLI.")
   };
   patchTargetSel.AccessibleName=L.T("Выбор приложения для патча");
   patchCopySelect.AccessibleName=L.T("Копия приложения");
   patchRuleSelect.AccessibleName=L.T("Правило патча");
   patchScanBtn.Text=L.T("Проверить");
   patchBrowseBtn.Text=L.T("Обзор");
   patchPathTip.SetToolTip(patchBrowseBtn,L.T("Указать файл или папку вручную"));
   patchResetPathBtn.AccessibleName=L.T("Вернуть автопоиск");
   patchPathTip.SetToolTip(patchResetPathBtn,L.T("Вернуть автопоиск"));
   patchCopyPathBtn.AccessibleName=L.T("Копировать путь");
   patchPathTip.SetToolTip(patchCopyPathBtn,L.T("Копировать путь"));
   patchRuleCap.Text=L.T("ПРАВИЛО ПАТЧА");
   patchOutputCap.Text=L.T("ПОДРОБНОСТИ");
   patchCopyDetailsBtn.AccessibleName=L.T("Копировать подробности");
   patchPathTip.SetToolTip(patchCopyDetailsBtn,L.T("Копировать подробности"));
   patchDryBtn.Text=L.T("Анализ");
   patchRestoreBtn.Text=L.T("Восстановить оригинал");
   if(patchScanned&&patchScanLang!=L.En&&!PatchBusyOrPreflight){
    CancelPatchBackgroundScan();
    patchSummaries.Clear();patchScanned=false;
    if(nav.Selected==TabPatch&&(windowSession.Interactive||HasPatchScanTestOverride()))_=ScanPatchAsync(allowScanCache:true);
   }
   RenderPatchTarget();
  }

  async Task ScanPatchAsync(bool allowScanCache=true) {
   if(PatchBusyOrPreflight||IsDisposed)return;
   var scanCts=ResetPatchCts();
   patchBusyKind=PatchBusyKind.Scanning;RenderPatchTarget();
   PatchTargetId firstId=patchTarget;
   CancellationTokenSource bgCts=null;
   PatchTargetId activeScanId=firstId;
   bool inBgScan=false;
   try{
    if(HasAnySavedPatchPath()){
     bool normalizedPaths=await Task.Run(()=>NormalizeRedundantSavedPatchPaths(),scanCts.Token);
     if(IsDisposed||scanCts!=patchCts||scanCts.IsCancellationRequested)return;
     if(normalizedPaths)SaveSettings();
    }
    var opts=BuildPatchScanOptions(scanCts.Token,allowScanCache);
    var firstRes=await Task.Run(()=>PatchScanner.ScanTarget(firstId,opts),scanCts.Token);
    if(IsDisposed||scanCts!=patchCts||scanCts.IsCancellationRequested)return;

    patchStatuses[firstId]=firstRes;
    patchSummaries.Remove(firstId);
    patchScanLang=L.En;
    patchBusyKind=PatchBusyKind.None;

    var remaining=PatchTargets.Where(t=>t!=firstId).ToArray();
    if(remaining.Length>0){
     bgCts=CancellationTokenSource.CreateLinkedTokenSource(lifeCts.Token);
     patchBgCts=bgCts;
     patchBgScanning=true;
     patchBgPendingTargets.Clear();
     foreach(var rem in remaining)patchBgPendingTargets.Add(rem);
    }
    RenderPatchTarget();

    if(bgCts!=null){
     inBgScan=true;
     var bgOpts=BuildPatchScanOptions(bgCts.Token,allowScanCache);
     // Scan remaining targets sequentially so peak LOH memory holds one 240-325 MB binary at a time instead of three.
     foreach(var otherId in remaining){
      activeScanId=otherId;
      var otherRes=await Task.Run(()=>PatchScanner.ScanTarget(otherId,bgOpts),bgCts.Token);
      if(IsDisposed||bgCts!=patchBgCts||bgCts.IsCancellationRequested)return;
      patchStatuses[otherId]=otherRes;
      patchSummaries.Remove(otherId);
      patchBgPendingTargets.Remove(otherId);
      if(otherId==patchTarget||(patchTarget==PatchTargetId.AntigravityIde&&otherId==PatchTargetId.CliAgy)){
       RenderPatchTarget();
      }
     }
     if(IsDisposed||bgCts!=patchBgCts||bgCts.IsCancellationRequested)return;
     inBgScan=false;
     patchBgScanning=false;
     patchBgPendingTargets.Clear();
     patchBgCts=null;
     bgCts.Dispose();
     bgCts=null;
    }

    patchScanned=true;patchScanLang=L.En;
    var results=PatchTargets.Where(id=>patchStatuses.ContainsKey(id)).Select(id=>patchStatuses[id]).ToArray();
    if(results.Any(s=>s.FileSize>=50L*1024*1024)){
     GC.Collect(2,GCCollectionMode.Optimized,blocking:false);
    }
    string brief=string.Join(", ",results.Where(s=>s.State!=PatchState.NotInstalled).Select(s=>{
     string stLbl=PatchTargetStatus.IsPatchedState(s.State)&&s.HasIncompleteAdditionalCopy?L.T("не все копии"):PatcherMessages.StateLabel(s.State);
     return s.DisplayName+": "+stLbl;
    }));
    string screenLine=string.IsNullOrEmpty(brief)?L.T("Патч: приложения не найдены"):L.T("Патч: проверка завершена — ")+brief;
    string rawLine="Patch scan: "+string.Join(" | ",results.Select(s=>s.TargetId+"="+s.State+(s.HasIncompleteAdditionalCopy?"(incompleteCopies)":"")+" v="+(s.Version??"?")+" sig="+s.SignatureState));
    LogEvent(screenLine,rawLine,"PATCH");
   }catch(OperationCanceledException){}
   catch(Exception e){
    bool stale=inBgScan?(bgCts==null||bgCts!=patchBgCts||bgCts.IsCancellationRequested):(scanCts!=patchCts||scanCts.IsCancellationRequested);
    if(!IsDisposed&&!stale){
     var errContent=PatchDetailContent.Notice(L.T("Ошибка сканирования: ")+e.Message,Theme.Red,PatcherMessages.ServerLimitationNote);
     patchSummaries[activeScanId]=errContent;
     if(patchTarget==activeScanId)patchOutput.SetContent(errContent);
     LogEvent(L.T("Патч: ошибка проверки файлов"),"Patch scan error ("+activeScanId+"): "+e.Message,"ERR");
    }
   }
   finally{
    if(scanCts==patchCts&&patchBusyKind==PatchBusyKind.Scanning)patchBusyKind=PatchBusyKind.None;
    if(bgCts!=null&&bgCts==patchBgCts){
     try{bgCts.Cancel();}catch(ObjectDisposedException){}
     patchBgScanning=false;
     patchBgPendingTargets.Clear();
     patchBgCts=null;
     try{bgCts.Dispose();}catch(ObjectDisposedException){}
    }
    if(!IsDisposed)RenderPatchTarget();
   }
  }

  async Task ScanPatchTargetAsync(PatchTargetId id,bool allowScanCache=false) {
   if(PatchBusyOrPreflight||IsDisposed)return;
   var scanCts=ResetPatchCts();
   patchBusyKind=PatchBusyKind.Scanning;RenderPatchTarget();
   try{
    var opts=BuildPatchScanOptions(scanCts.Token,allowScanCache);
    var res=await Task.Run(()=>PatchScanner.ScanTarget(id,opts),scanCts.Token);
    if(IsDisposed||scanCts!=patchCts||scanCts.IsCancellationRequested)return;
    patchStatuses[id]=res;
    patchSummaries.Remove(id);
    if(id==PatchTargetId.CliAgy)patchSummaries.Remove(PatchTargetId.AntigravityIde);
    patchScanLang=L.En;
   }catch(OperationCanceledException){}
   catch(Exception e){if(!IsDisposed&&scanCts==patchCts&&!scanCts.IsCancellationRequested){patchSummaries[id]=PatchDetailContent.Notice(L.T("Ошибка сканирования: ")+e.Message,Theme.Red,PatcherMessages.ServerLimitationNote);LogEvent(L.T("Патч: ошибка проверки файлов"),"Patch scan error ("+id+"): "+e.Message,"ERR");}}
   finally{if(scanCts==patchCts&&patchBusyKind==PatchBusyKind.Scanning)patchBusyKind=PatchBusyKind.None;if(!IsDisposed)RenderPatchTarget();}
  }

  async Task DryRunPatchAsync() {
   var st=CurrentPatchStatus;var rule=SelectedPatchRule;
   if(PatchBusyOrPreflight||st==null||!st.CanInspect||IsDisposed)return;
   var scanCts=ResetPatchCts();
   patchBusyKind=PatchBusyKind.DryRun;RenderPatchTarget();
   var opts=BuildPatchExecutionOptions(forMutation:false);
   try{
    var plan=await Task.Run(()=>PatchExecutor.PreviewDryRun(st.TargetId,rule?.RuleId,opts),scanCts.Token);
    if(IsDisposed||scanCts!=patchCts||scanCts.IsCancellationRequested)return;
    var rows=new List<PatchDetailRow>();
    var copyLines=new List<string>();
    void Add(string label,string value,Color? color=null,bool mono=false,bool fullWidth=false,string copyValue=null){
     rows.Add(new PatchDetailRow(label,value,color??Theme.LogText,mono,fullWidth));
     copyLines.Add(label+": "+(copyValue??value));
    }
    void AddCopyOnly(string label,string value){
     if(!string.IsNullOrWhiteSpace(value))copyLines.Add(label+": "+value);
    }
    string statusStr=plan.Success?(plan.IsAlreadyPatched?L.T("уже пропатчено"):L.T("готов к патчу")):FriendlyPatchReason(plan.ReasonCode);
    Add(L.T("Результат"),statusStr,plan.Success?Theme.Green:Theme.Amber,copyValue:statusStr+(string.IsNullOrWhiteSpace(plan.ReasonCode)?"":" ["+plan.ReasonCode+"]"));
    Add(L.T("Файл"),plan.TargetPath??"—",Theme.LogText,mono:true,fullWidth:false,copyValue:(plan.TargetPath??"—")+(st.IsCustomPath?L.T(" (выбран вручную)"):L.T(" (автопоиск)")));
    bool isJs=PatchTargetCatalog.Get(st.TargetId).IsElectronJs;
    var drySigUi=FormatSignatureDisplay(plan.SignatureState,st.State,plan.SignaturePublisher??st.SignaturePublisher,isJs,plan.SignatureDetail??st.SignatureDetail);
    string dryVer=string.IsNullOrWhiteSpace(plan.Version)?L.T("не определена"):("v"+plan.Version);
    Add(L.T("Версия"),dryVer+" · "+FormatFileSize(plan.OriginalSize),string.IsNullOrWhiteSpace(plan.Version)?Theme.Amber:Theme.LogText,
     copyValue:dryVer+" · "+(plan.Architecture??"—")+" · "+plan.OriginalSize+" -> "+plan.PredictedSize+" B");
    AddCopyOnly(L.T("Источник версии"),string.IsNullOrWhiteSpace(st.VersionSource)?"none":st.VersionSource);
    AddCopyOnly(L.T("Подпись"),drySigUi.Copy);
    AddCopyOnly(L.T("Правило"),(plan.RuleId??rule?.RuleId??"—")+(plan.SignatureMatched?" (matched)":" (not matched)"));
    string siteStr=FormatSiteDiagnosticsForCopy(plan.SiteDiagnostics);
    if(!string.IsNullOrEmpty(siteStr))AddCopyOnly(L.T("Участки"),siteStr);
    AddCopyOnly("SHA-256",(plan.OriginalSha256??"—")+(string.IsNullOrWhiteSpace(plan.PredictedSha256)||plan.PredictedSha256==plan.OriginalSha256?"":" -> "+plan.PredictedSha256));
    int hunkCount=plan.Hunks.IsDefault?0:plan.Hunks.Length;
    if(hunkCount>0||plan.TargetInUse){
     Add(L.T("Изменения"),hunkCount+(plan.RequiresElevation?L.T(" · потребуется UAC"):"")+(plan.TargetInUse?L.T(" · закройте приложение!"):""),plan.TargetInUse?Theme.Red:Theme.LogText);
    }else{
     AddCopyOnly(L.T("Изменения"),"0");
    }
    if(!plan.Hunks.IsDefaultOrEmpty){
     var hunkLines=plan.Hunks.Take(4).Select(h=>"@0x"+h.Offset.ToString("X")+": "+h.OriginalPreview+" -> "+h.PatchedPreview);
     AddCopyOnly(L.T("Смещения"),string.Join("; ",hunkLines));
    }
    if(!plan.CacheDirectoriesToClear.IsDefaultOrEmpty)AddCopyOnly(L.T("Кэш Electron"),plan.CacheDirectoriesToClear.Length.ToString());
    if(!plan.Success){
     string rawReason=L.Swap(plan.Message??"",L.En);
     string screenReason=PlainIncompatibleReason(plan.ReasonCode);
     Add(L.T("Причина"),screenReason,Theme.Amber,fullWidth:true,copyValue:string.IsNullOrWhiteSpace(rawReason)?screenReason:rawReason);
    }
    copyLines.Add(PatcherMessages.ServerLimitationNote);
    var sum=new PatchDetailContent(rows,"",string.Join("\r\n",copyLines));
    patchSummaries[st.TargetId]=sum;
    patchOutput.SetContent(sum);
    LogEvent(L.T("Патч · Анализ")+" ("+st.DisplayName+"): "+statusStr,"Patch dry-run ("+st.TargetId+", v="+(plan.Version??"?")+", sig="+plan.SignatureState+"): "+(plan.Success?"OK":plan.ReasonCode),plan.Success?"PATCH":"WARN");
   }catch(OperationCanceledException){}
   catch(Exception e){if(!IsDisposed&&scanCts==patchCts&&!scanCts.IsCancellationRequested){var err=PatchDetailContent.Notice(e.Message,Theme.Red,PatcherMessages.ServerLimitationNote);patchSummaries[st.TargetId]=err;patchOutput.SetContent(err);LogEvent(L.T("Патч · Анализ")+" ("+st.DisplayName+"): "+L.T("ошибка"),"Patch dry-run error ("+st.TargetId+"): "+e.Message,"ERR");}}
   finally{if(scanCts==patchCts&&patchBusyKind==PatchBusyKind.DryRun)patchBusyKind=PatchBusyKind.None;if(!IsDisposed)RenderPatchTarget();}
  }

  async Task ApplyPatchAsync() {
   var st=CurrentPatchStatus;var rule=SelectedPatchRule;
   bool canRun=st!=null&&((st.CanApply&&rule!=null&&rule.Compatible)||st.CanSyncCopies);
   if(IsPatchTargetVisiblyBusy||!canRun||IsDisposed)return;
   patchPreflightActive=true;
   CancelPatchBackgroundScan();
   UpdatePatchButtons();
   var baseExecOpts=BuildPatchExecutionOptions(forMutation:true,mutationStatus:st,mutationIsRestore:false);
   string applyRuleId=(st.CanSyncCopies&&!string.IsNullOrWhiteSpace(st.ActiveRuleId))?st.ActiveRuleId:rule?.RuleId;
   Dictionary<string,(string Sha256,string Version,string RuleId)> copyPlan;
   string planErr;
   var baseScanOpts=BuildPatchScanOptions(CancellationToken.None,allowScanCache:true);
   try{
    (copyPlan,planErr)=await Task.Run(()=>{
     var p=BuildCopyPlanBinding(st,rule,false,out string e,baseExecOpts.VaultRoot,applyRuleId,baseExecOpts.CallerUserProfileOverride,baseScanOpts);
     return (p,e);
    });
   }catch(Exception ex){
    copyPlan=null;planErr=ex.Message;
   }
   if(IsDisposed){patchPreflightActive=false;return;}
   if(copyPlan==null||copyPlan.Count==0){
    var err=PatchDetailContent.Notice(planErr??L.T("План патча не сформирован; повторите проверку."),Theme.Amber,PatcherMessages.ServerLimitationNote);
    patchSummaries[st.TargetId]=err;patchOutput.SetContent(err);
    patchPreflightActive=false;RenderPatchTarget();
    return;
   }
   var execOpts=new PatchExecutionOptions{
    FixtureRoot=baseExecOpts.FixtureRoot,
    VaultRoot=baseExecOpts.VaultRoot,
    PendingRoot=baseExecOpts.PendingRoot,
    ReceiptRoot=baseExecOpts.ReceiptRoot,
    CacheRootsOverride=baseExecOpts.CacheRootsOverride,
    IncludeHostPaths=baseExecOpts.IncludeHostPaths,
    AllowElevation=baseExecOpts.AllowElevation,
    Catalog=baseExecOpts.Catalog,
    LockTimeout=baseExecOpts.LockTimeout,
    TargetPathOverride=baseExecOpts.TargetPathOverride,
    TargetPathOverrides=baseExecOpts.TargetPathOverrides,
    CallerUserProfileOverride=baseExecOpts.CallerUserProfileOverride,
    BeforeReplaceTestHook=baseExecOpts.BeforeReplaceTestHook,
    BeforeReplaceAttemptTestHook=baseExecOpts.BeforeReplaceAttemptTestHook,
    BeforeAtomicReplaceTestHook=baseExecOpts.BeforeAtomicReplaceTestHook,
    AfterReplaceBeforeCommitTestHook=baseExecOpts.AfterReplaceBeforeCommitTestHook,
#if TESTS
    AfterDestShaCheckBeforeReplaceTestHook=baseExecOpts.AfterDestShaCheckBeforeReplaceTestHook,
    ReadbackFaultTestHook=baseExecOpts.ReadbackFaultTestHook,
#endif
    ExpectedCopyPlan=copyPlan,
    RequireApprovedPlan=true
   };
   try{
    if(!ConfirmPatchConsequences(st,rule,false,copyPlan))return;
    if(IsDisposed)return;
    var preflightCts=ResetPatchCts();
    try{
     if(!await EnsureAntigravityClosedForPatchAsync(st,execOpts,isRestore:false,preflightCts.Token))return;
    }catch(OperationCanceledException){return;}
    if(IsDisposed)return;
    var opCts=ResetPatchCts();
    patchBusyKind=PatchBusyKind.Applying;RenderPatchTarget();
    var scanOpts=BuildPatchScanOptions(opCts.Token,allowScanCache:false);
    bool viewingSibling=patchViewedCopies.ContainsKey(st.TargetId);
    string expectedSha=(viewingSibling||st.CanSyncCopies)?null:st.CurrentSha256;
    try{
     var res=await PatchExecutor.ApplyAsync(st.TargetId,applyRuleId,expectedSha,execOpts,opCts.Token);
     if(IsDisposed)return;
     PatchScanner.InvalidateScanCache(st.TargetId);
     var updated=await Task.Run(()=>PatchScanner.ScanTarget(st.TargetId,scanOpts),opCts.Token);
     if(!IsDisposed&&updated!=null){
      patchStatuses[st.TargetId]=updated;
      if(st.TargetId==PatchTargetId.CliAgy)patchSummaries.Remove(PatchTargetId.AntigravityIde);
      else if(st.TargetId==PatchTargetId.AntigravityIde)patchSummaries.Remove(PatchTargetId.CliAgy);
     }
     FormatPatchResult(res,updated??st);
     LogEvent(
      L.T("Патч · Применение")+" ("+st.DisplayName+"): "+(res.Success?L.T("выполнено"):FriendlyPatchReason(res.ReasonCode)),
      "Patch apply ("+st.TargetId+", rule="+(res.RuleId??applyRuleId??"?")+", copies="+(res.CopyResults.IsDefault?1:res.CopyResults.Length)+"): "+(res.Success?"OK ["+res.ReasonCode+"]":res.ReasonCode+" — "+res.Message),
      res.Success?"OK":"ERR");
     bool anyCopyPartial=updated!=null&&!updated.AdditionalCopies.IsDefaultOrEmpty&&updated.AdditionalCopies.Any(c=>c.State==PatchState.PartialPatched);
     if(res.Success&&(res.ResultingState==PatchState.PartialPatched||anyCopyPartial)){
      ShowPatchToast(st.DisplayName+": "+L.T("запасной патч применён частично — запустите Antigravity заново"),Theme.Amber);
     }else if(res.Success){
      ShowPatchToast(st.DisplayName+": "+L.T("патч применён — запустите Antigravity заново"),Theme.Green);
     }else if(res.ReasonCode==PatcherCodes.ElevationCancelled){
      ShowPatchToast(st.DisplayName+": "+L.T("операция отменена (UAC)"),Theme.Amber);
     }else{
      ShowPatchToast(st.DisplayName+": "+FriendlyPatchReason(res.ReasonCode),Theme.Red);
      OfferPatchErrorDiagnostics(st,res);
     }
    }catch(OperationCanceledException){}
    catch(Exception e){if(!IsDisposed){var err=PatchDetailContent.Notice(e.Message,Theme.Red,PatcherMessages.ServerLimitationNote);patchSummaries[st.TargetId]=err;patchOutput.SetContent(err);LogEvent(L.T("Патч · Применение")+" ("+st.DisplayName+"): "+L.T("ошибка"),"Patch apply error ("+st.TargetId+"): "+e.Message,"ERR");}}
    finally{if(opCts==patchCts&&patchBusyKind==PatchBusyKind.Applying)patchBusyKind=PatchBusyKind.None;}
   }finally{
    patchPreflightActive=false;
    if(!IsDisposed)RenderPatchTarget();
   }
  }

  async Task RestorePatchAsync() {
   var st=CurrentPatchStatus;
   if(IsPatchTargetVisiblyBusy||st==null||!(st.CanRestore||st.HasRestorableAdditionalCopy)||IsDisposed)return;
   patchPreflightActive=true;
   CancelPatchBackgroundScan();
   UpdatePatchButtons();
   var baseExecOptsR=BuildPatchExecutionOptions(forMutation:true,mutationStatus:st,mutationIsRestore:true);
   Dictionary<string,(string Sha256,string Version,string RuleId)> copyPlanR;
   string planErrR;
   try{
    (copyPlanR,planErrR)=await Task.Run(()=>{
     var p=BuildCopyPlanBinding(st,null,true,out string e,baseExecOptsR.VaultRoot,null,baseExecOptsR.CallerUserProfileOverride);
     return (p,e);
    });
   }catch(Exception ex){
    copyPlanR=null;planErrR=ex.Message;
   }
   if(IsDisposed){patchPreflightActive=false;return;}
   if(copyPlanR==null||copyPlanR.Count==0){
    var err=PatchDetailContent.Notice(planErrR??L.T("План восстановления не сформирован; повторите проверку."),Theme.Amber,PatcherMessages.ServerLimitationNote);
    patchSummaries[st.TargetId]=err;patchOutput.SetContent(err);
    patchPreflightActive=false;RenderPatchTarget();
    return;
   }
   var execOpts=new PatchExecutionOptions{
    FixtureRoot=baseExecOptsR.FixtureRoot,
    VaultRoot=baseExecOptsR.VaultRoot,
    PendingRoot=baseExecOptsR.PendingRoot,
    ReceiptRoot=baseExecOptsR.ReceiptRoot,
    CacheRootsOverride=baseExecOptsR.CacheRootsOverride,
    IncludeHostPaths=baseExecOptsR.IncludeHostPaths,
    AllowElevation=baseExecOptsR.AllowElevation,
    Catalog=baseExecOptsR.Catalog,
    LockTimeout=baseExecOptsR.LockTimeout,
    TargetPathOverride=baseExecOptsR.TargetPathOverride,
    TargetPathOverrides=baseExecOptsR.TargetPathOverrides,
    CallerUserProfileOverride=baseExecOptsR.CallerUserProfileOverride,
    BeforeReplaceTestHook=baseExecOptsR.BeforeReplaceTestHook,
    BeforeReplaceAttemptTestHook=baseExecOptsR.BeforeReplaceAttemptTestHook,
    BeforeAtomicReplaceTestHook=baseExecOptsR.BeforeAtomicReplaceTestHook,
    AfterReplaceBeforeCommitTestHook=baseExecOptsR.AfterReplaceBeforeCommitTestHook,
#if TESTS
    AfterDestShaCheckBeforeReplaceTestHook=baseExecOptsR.AfterDestShaCheckBeforeReplaceTestHook,
    ReadbackFaultTestHook=baseExecOptsR.ReadbackFaultTestHook,
#endif
    ExpectedCopyPlan=copyPlanR,
    RequireApprovedPlan=true
   };
   try{
    if(!ConfirmPatchConsequences(st,null,true,copyPlanR))return;
    if(IsDisposed)return;
    var preflightCts=ResetPatchCts();
    try{
     if(!await EnsureAntigravityClosedForPatchAsync(st,execOpts,isRestore:true,preflightCts.Token))return;
    }catch(OperationCanceledException){return;}
    if(IsDisposed)return;
    var opCts=ResetPatchCts();
    patchBusyKind=PatchBusyKind.Restoring;RenderPatchTarget();
    var scanOpts=BuildPatchScanOptions(opCts.Token,allowScanCache:false);
    try{
     var res=await PatchExecutor.RestoreAsync(st.TargetId,execOpts,opCts.Token);
     if(IsDisposed)return;
     PatchScanner.InvalidateScanCache(st.TargetId);
     var updated=await Task.Run(()=>PatchScanner.ScanTarget(st.TargetId,scanOpts),opCts.Token);
     if(!IsDisposed&&updated!=null){
      patchStatuses[st.TargetId]=updated;
      if(st.TargetId==PatchTargetId.CliAgy)patchSummaries.Remove(PatchTargetId.AntigravityIde);
      else if(st.TargetId==PatchTargetId.AntigravityIde)patchSummaries.Remove(PatchTargetId.CliAgy);
     }
     FormatPatchResult(res,updated??st);
     LogEvent(
      L.T("Патч · Откат")+" ("+st.DisplayName+"): "+(res.Success?L.T("выполнено"):FriendlyPatchReason(res.ReasonCode)),
      "Patch restore ("+st.TargetId+", copies="+(res.CopyResults.IsDefault?1:res.CopyResults.Length)+"): "+(res.Success?"OK ["+res.ReasonCode+"]":res.ReasonCode+" — "+res.Message),
      res.Success?"OK":"ERR");
     if(res.Success){
      ShowPatchToast(st.DisplayName+": "+L.T("оригинал восстановлен — запустите Antigravity заново"),Theme.Green);
     }else if(res.ReasonCode==PatcherCodes.ElevationCancelled){
      ShowPatchToast(st.DisplayName+": "+L.T("операция отменена (UAC)"),Theme.Amber);
     }else{
      ShowPatchToast(st.DisplayName+": "+FriendlyPatchReason(res.ReasonCode),Theme.Red);
      OfferPatchErrorDiagnostics(st,res);
     }
    }catch(OperationCanceledException){}
    catch(Exception e){if(!IsDisposed){var err=PatchDetailContent.Notice(e.Message,Theme.Red,PatcherMessages.ServerLimitationNote);patchSummaries[st.TargetId]=err;patchOutput.SetContent(err);LogEvent(L.T("Патч · Откат")+" ("+st.DisplayName+"): "+L.T("ошибка"),"Patch restore error ("+st.TargetId+"): "+e.Message,"ERR");}}
    finally{if(opCts==patchCts&&patchBusyKind==PatchBusyKind.Restoring)patchBusyKind=PatchBusyKind.None;}
   }finally{
    patchPreflightActive=false;
    if(!IsDisposed)RenderPatchTarget();
   }
  }

  void FormatPatchResult(PatchOperationResult res,PatchTargetStatus freshStatus=null) {
   PatchDetailContent sum;
   if(freshStatus!=null){
    sum=BuildLevel3TechnicalDetails(freshStatus,lastOp:res);
   }else{
    var rows=new List<PatchDetailRow>();
    var copyLines=new List<string>();
    void Add(string label,string value,Color? color=null,bool mono=false,bool fullWidth=false,string copyValue=null){
     rows.Add(new PatchDetailRow(label,value,color??Theme.LogText,mono,fullWidth));
     copyLines.Add(label+": "+(copyValue??value));
    }
    string stTxt=PatcherMessages.StateLabel(res.ResultingState);
    string stCopy=stTxt+(string.IsNullOrWhiteSpace(res.ReasonCode)?"":" ["+res.ReasonCode+"]");
    Add(res.Success?L.T("Итог"):L.T("Ошибка"),stTxt,res.Success?Theme.Green:Theme.Red,copyValue:stCopy);
    if(!string.IsNullOrWhiteSpace(res.Message))Add(L.T("Сообщение"),L.Swap(res.Message,L.En),Theme.LogText,fullWidth:true);
    if(!res.CopyResults.IsDefaultOrEmpty&&res.CopyResults.Length>1){
     var copyUi=res.CopyResults.Select(c=>PatchExecutor.FormatCopyShortLabel(c.Path)+" — "+(c.Success?PatcherMessages.StateLabel(c.ResultingState):FriendlyPatchReason(c.ReasonCode)));
     var copyRaw=res.CopyResults.Select(c=>c.Path+" -> "+(c.Success?"OK":"FAIL")+" ["+c.ReasonCode+"]");
     Add(L.T("Копии"),string.Join("\n",copyUi),res.CopyResults.All(c=>c.Success)?Theme.Green:Theme.Amber,mono:true,fullWidth:true,copyValue:string.Join("; ",copyRaw));
    }
    if(!string.IsNullOrWhiteSpace(res.BeforeSha256)||!string.IsNullOrWhiteSpace(res.AfterSha256))
     copyLines.Add("SHA-256: "+(res.BeforeSha256??"—")+" -> "+(res.AfterSha256??"—"));
    if(res.CacheCleared)Add(L.T("Кэш Electron"),L.T("очищен"),Theme.Green);
    if(res.Elevated)Add(L.T("Права"),L.T("подтверждены (UAC)"),Theme.Muted);
    string screenFooter=res.Success?L.T("Запустите Antigravity заново, чтобы изменения вступили в силу."):"";
    copyLines.Add(string.IsNullOrEmpty(screenFooter)?PatcherMessages.ServerLimitationNote:(screenFooter+"\r\n"+PatcherMessages.ServerLimitationNote));
    sum=new PatchDetailContent(rows,screenFooter,string.Join("\r\n",copyLines));
   }
   patchSummaries[res.TargetId]=sum;
   patchOutput.SetContent(sum);
  }

#if TESTS
  internal static string CompactPatchPathForTest(string fullPath,Font font,int maxWidth)=>CompactPatchPath(fullPath,font,maxWidth);
#endif

  static string CompactPatchPath(string fullPath,Font font,int maxWidth) {
   if(string.IsNullOrEmpty(fullPath)||maxWidth<=0)return fullPath??"";
   const TextFormatFlags flags=TextFormatFlags.SingleLine|TextFormatFlags.NoPrefix|TextFormatFlags.NoPadding;
   if(TextRenderer.MeasureText(fullPath,font,Size.Empty,flags).Width<=maxWidth)return fullPath;
   int lastSep=fullPath.LastIndexOf('\\');
   if(lastSep<=3)return fullPath;
   string tail=fullPath.Substring(lastSep);
   string head=fullPath.Substring(0,Math.Min(3,lastSep));
   string[] parts=fullPath.Split('\\');
   if(parts.Length>=3){
    string candidate=head+"…"+tail;
    for(int i=parts.Length-2;i>=1;i--){
     string deeper=head+"…\\"+string.Join("\\",parts,i,parts.Length-i);
     if(TextRenderer.MeasureText(deeper,font,Size.Empty,flags).Width<=maxWidth)candidate=deeper;
     else break;
    }
    if(TextRenderer.MeasureText(candidate,font,Size.Empty,flags).Width<=maxWidth)return candidate;
   }
   return fullPath;
  }
 }

 internal sealed record PatchDetailRow(string Label,string Value,Color ValueColor,bool Mono,bool FullWidth);

 internal sealed class PatchDetailContent {
  public readonly List<PatchDetailRow> Rows;
  public readonly string Footer;
  public readonly string PlainText;
  public PatchDetailContent(List<PatchDetailRow> rows,string footer,string plainText){Rows=rows??new List<PatchDetailRow>();Footer=footer??"";PlainText=plainText??"";}
  public static PatchDetailContent Notice(string text,Color color,string footer)=>new PatchDetailContent(
   new List<PatchDetailRow>{new PatchDetailRow("",text??"",color,false,true)},
   footer,
   string.IsNullOrEmpty(footer)?(text??""):((text??"")+"\r\n"+footer));
 }

 // Structured key-value detail renderer for TabPatch: unified 3-column grid (icon, label, value),
 // separator-aware path wrapping, semantic status glyphs, hairline dividers, tooltip & copy menu.
 internal sealed class PatchDetailPanel:Surface {
  PatchDetailContent content=new PatchDetailContent(new List<PatchDetailRow>(),"","");
  readonly List<(Rectangle Bounds,PatchDetailRow Row)> rowHits=new List<(Rectangle,PatchDetailRow)>();
  readonly ToolTip tip=Theme.CreateToolTip(8000);
  int hoverRow=-1;

  public PatchDetailPanel(){
   BackColor=Theme.Card;TabStop=false;SetStyle(ControlStyles.Selectable,false);
   var menu=new ContextMenuStrip();
   Theme.StyleContextMenu(menu);
   var copyRow=new ToolStripMenuItem("",null,(_,__)=>{
    if(hoverRow>=0&&hoverRow<rowHits.Count){
     var r=rowHits[hoverRow].Row;
     if(!string.IsNullOrWhiteSpace(r.Value))MainForm.TryCopyText(r.Value);
    }
   });
   var copyAll=new ToolStripMenuItem("",null,(_,__)=>{
    if(!string.IsNullOrWhiteSpace(Text))MainForm.TryCopyText(Text);
   });
   menu.Items.Add(copyRow);
   menu.Items.Add(copyAll);
   menu.Opening+=(_,__)=>{
    copyRow.Text=L.T("Копировать значение");
    copyAll.Text=L.T("Копировать подробности");
    copyRow.Visible=hoverRow>=0&&hoverRow<rowHits.Count&&!string.IsNullOrWhiteSpace(rowHits[hoverRow].Row.Value);
    copyAll.Enabled=!string.IsNullOrWhiteSpace(Text);
   };
   ContextMenuStrip=menu;
  }

  protected override void Dispose(bool disposing){
   if(disposing){tip.Dispose();var cms=ContextMenuStrip;ContextMenuStrip=null;var cf=cms?.Font;cms?.Dispose();cf?.Dispose();}
   base.Dispose(disposing);
  }

  public override string Text{get=>content?.PlainText??"";set{content=PatchDetailContent.Notice(value??"",Theme.LogText,"");Invalidate();}}
  public void SetContent(PatchDetailContent next){content=next??new PatchDetailContent(new List<PatchDetailRow>(),"","");hoverRow=-1;tip.SetToolTip(this,"");Invalidate();}

  const TextFormatFlags WrapFlags=TextFormatFlags.WordBreak|TextFormatFlags.NoPrefix|TextFormatFlags.NoPadding|TextFormatFlags.TextBoxControl;
  const TextFormatFlags SingleFlags=TextFormatFlags.SingleLine|TextFormatFlags.NoPrefix|TextFormatFlags.NoPadding|TextFormatFlags.EndEllipsis;
  const TextFormatFlags MeasureSingle=TextFormatFlags.SingleLine|TextFormatFlags.NoPrefix|TextFormatFlags.NoPadding;

  static int MeasureTextHeight(string text,Font font,int width){
   if(string.IsNullOrEmpty(text))return font.Height;
   return Math.Max(font.Height,TextRenderer.MeasureText(text,font,new Size(Math.Max(20,width),int.MaxValue/4),WrapFlags).Height);
  }

  static int MeasureSingleWidth(string text,Font font)=>string.IsNullOrEmpty(text)?0:TextRenderer.MeasureText(text,font,Size.Empty,MeasureSingle).Width;

  // Breaks long Windows/POSIX file paths cleanly after '\' or '/' separators so folder/file names never split mid-word.
  internal static string WrapPathForDisplay(string raw,Font font,int maxWidth){
   if(string.IsNullOrEmpty(raw)||maxWidth<=24)return raw??"";
   string[] paragraphs=raw.Replace("\r\n","\n").Replace("\r","\n").Split('\n');
   var outLines=new List<string>();
   foreach(string para in paragraphs){
    if(string.IsNullOrEmpty(para)){outLines.Add("");continue;}
    if(MeasureSingleWidth(para,font)<=maxWidth){outLines.Add(para);continue;}
    // Tokenize keeping trailing '\' or '/' attached to the segment; spaces also act as break boundaries.
    var tokens=new List<string>();
    int start=0;
    for(int i=0;i<para.Length;i++){
     char c=para[i];
     if(c=='\\'||c=='/'||c==' '){
      tokens.Add(para.Substring(start,i-start+1));
      start=i+1;
     }
    }
    if(start<para.Length)tokens.Add(para.Substring(start));
    string line="";
    foreach(string tok in tokens){
     if(line.Length==0){
      if(MeasureSingleWidth(tok,font)<=maxWidth){line=tok;}
      else{
       // Single token wider than column: split cleanly at character boundary.
       string rem=tok;
       while(rem.Length>0){
        if(MeasureSingleWidth(rem,font)<=maxWidth){line=rem;break;}
        int take=Math.Max(1,rem.Length-1);
        int lo=1,hi=rem.Length-1;
        while(lo<hi){
         int mid=(lo+hi+1)/2;
         if(MeasureSingleWidth(rem.Substring(0,mid),font)<=maxWidth)lo=mid;else hi=mid-1;
        }
        take=lo;
        outLines.Add(rem.Substring(0,take));
        rem=rem.Substring(take);
       }
      }
     }else{
      string cand=line+tok;
      if(MeasureSingleWidth(cand,font)<=maxWidth){line=cand;}
      else{
       outLines.Add(line.TrimEnd(' '));
       string next=tok.TrimStart(' ');
       if(MeasureSingleWidth(next,font)<=maxWidth){line=next;}
       else{
        line="";
        string rem=next;
        while(rem.Length>0){
         if(MeasureSingleWidth(rem,font)<=maxWidth){line=rem;break;}
         int lo=1,hi=rem.Length-1;
         while(lo<hi){
          int mid=(lo+hi+1)/2;
          if(MeasureSingleWidth(rem.Substring(0,mid),font)<=maxWidth)lo=mid;else hi=mid-1;
         }
         outLines.Add(rem.Substring(0,lo));
         rem=rem.Substring(lo);
        }
       }
      }
     }
    }
    if(line.Length>0)outLines.Add(line.TrimEnd(' '));
   }
   return string.Join("\n",outLines);
  }

  static bool HasStatusGlyph(Color c)=>c==Theme.Green||c==Theme.Amber||c==Theme.Red;

  static void DrawStatusGlyph(Graphics g,Color tone,float x,float y,float sz){
   float cx=x+sz/2f,cy=y+sz/2f;
   if(tone==Theme.Green){
    using var pen=new Pen(Theme.Green,Math.Max(1.3f,sz*0.16f)){StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round};
    g.DrawLines(pen,new[]{new PointF(cx-sz*0.30f,cy+sz*0.02f),new PointF(cx-sz*0.06f,cy+sz*0.26f),new PointF(cx+sz*0.32f,cy-sz*0.22f)});
   }else if(tone==Theme.Amber){
    using var pen=new Pen(Theme.Amber,Math.Max(1.3f,sz*0.16f)){StartCap=LineCap.Round,EndCap=LineCap.Round};
    g.DrawLine(pen,cx,cy-sz*0.32f,cx,cy+sz*0.06f);
    using var b=new SolidBrush(Theme.Amber);
    float d=Math.Max(1.8f,sz*0.18f);
    g.FillEllipse(b,cx-d/2f,cy+sz*0.20f,d,d);
   }else if(tone==Theme.Red){
    using var pen=new Pen(Theme.Red,Math.Max(1.3f,sz*0.16f)){StartCap=LineCap.Round,EndCap=LineCap.Round};
    float r=sz*0.25f;
    g.DrawLine(pen,cx-r,cy-r,cx+r,cy+r);
    g.DrawLine(pen,cx+r,cy-r,cx-r,cy+r);
   }
  }

  static IconKind IconForRow(string label){
   if(string.IsNullOrEmpty(label))return IconKind.Info;
   if(label.StartsWith("Файл",StringComparison.OrdinalIgnoreCase)||label.StartsWith("File",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Другие",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Other",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Где искать",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Where to look",StringComparison.OrdinalIgnoreCase))return IconKind.Folder;
   if(label.StartsWith("CLI",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Связанный",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Linked",StringComparison.OrdinalIgnoreCase))return IconKind.Cli;
   if(label.StartsWith("Версия",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Version",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Сборка",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Build",StringComparison.OrdinalIgnoreCase))return IconKind.Layers;
   if(label.StartsWith("Подпись",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Signature",StringComparison.OrdinalIgnoreCase))return IconKind.Award;
   if(label.StartsWith("Резервная",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Копия",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Копии",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Backup",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Copies",StringComparison.OrdinalIgnoreCase))return IconKind.Database;
   if(label.StartsWith("Результат",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Result",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Анализ",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Analysis",StringComparison.OrdinalIgnoreCase))return IconKind.Search;
   if(label.StartsWith("Совместимость",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Compatibility",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Права",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Permissions",StringComparison.OrdinalIgnoreCase))return IconKind.Shield;
   if(label.StartsWith("Итог",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Outcome",StringComparison.OrdinalIgnoreCase))return IconKind.Patch;
   if(label.StartsWith("Изменения",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Changes",StringComparison.OrdinalIgnoreCase))return IconKind.Sliders;
   if(label.StartsWith("Ошибка",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Error",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Причина",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Reason",StringComparison.OrdinalIgnoreCase))return IconKind.Wrench;
   if(label.StartsWith("Сообщение",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Message",StringComparison.OrdinalIgnoreCase))return IconKind.Info;
   if(label.StartsWith("Кэш Electron",StringComparison.OrdinalIgnoreCase)||label.StartsWith("Electron cache",StringComparison.OrdinalIgnoreCase))return IconKind.Spark;
   return IconKind.Info;
  }

  int ComputeKeyWidth(int contentW,int iconCol,Font keyFont,float k){
   int minW=(int)Math.Round(74*k);
   int maxW=Math.Max(minW,Math.Min((int)Math.Round(104*k),(int)Math.Round((contentW-iconCol)*0.34f)));
   int best=minW;
   foreach(var r in content.Rows){
    if(string.IsNullOrEmpty(r.Label)||r.FullWidth)continue;
    int lw=MeasureSingleWidth(r.Label,keyFont)+(int)Math.Ceiling(4*k);
    if(lw>best)best=lw;
   }
   return Math.Clamp(best,minW,maxW);
  }

  string PrepareValue(PatchDetailRow r,Font vf,int availW)=>
   r.Mono?WrapPathForDisplay(r.Value??"",vf,availW):(r.Value??"");

  protected override void OnMouseMove(MouseEventArgs e){
   base.OnMouseMove(e);
   int hit=-1;
   for(int i=0;i<rowHits.Count;i++){
    if(rowHits[i].Bounds.Contains(e.Location)){hit=i;break;}
   }
   if(hit!=hoverRow){
    hoverRow=hit;
    if(hit>=0){
     var row=rowHits[hit].Row;
     string tipText=row.Mono||(!string.IsNullOrEmpty(row.Value)&&row.Value.Length>36)
      ?(string.IsNullOrEmpty(row.Label)?row.Value:(row.Label+": "+row.Value))
      :"";
     tip.SetToolTip(this,tipText);
    }else{
     tip.SetToolTip(this,"");
    }
    Invalidate();
   }
  }

  protected override void OnMouseLeave(EventArgs e){
   base.OnMouseLeave(e);
   if(hoverRow!=-1){hoverRow=-1;tip.SetToolTip(this,"");Invalidate();}
  }

  (int TotalHeight,int RowPadV) MeasureLayout(int width,float scale,int availableHeight){
   float k=Math.Max(1f,scale);
   int padX=(int)Math.Round(9*k),padY=(int)Math.Round(4*k);
   int w=Math.Max(60,width-2*padX);
   int iconCol=(int)Math.Round(19*k);
   var keyFont=Theme.CachedPaintFont(7.75f,k);
   var valFont=Theme.CachedPaintFont(8f,k);
   var monoFont=Theme.CachedMonoFont(7.5f,k);
   var footFont=Theme.CachedPaintFont(7.5f,k);
   int keyW=ComputeKeyWidth(w,iconCol,keyFont,k);
   int gap=(int)Math.Round(8*k),valW=Math.Max(48,w-iconCol-keyW-gap);
   int iconH=(int)Math.Round(15*k);
   int y=padY;
   // Use 4f*k (matching Math.Round(4.5f)=4 at 96 DPI) so 168 DPI doesn't jump to 8px and push 5-row IDE cards over minBodyH.
   int baseRowPadV=(int)Math.Round(4f*k);
   foreach(var r in content.Rows){
    Font vf=r.Mono?monoFont:valFont;
    bool hasLabel=!string.IsNullOrEmpty(r.Label);
    int glyphW=HasStatusGlyph(r.ValueColor)?(int)Math.Round(13*k):0;
    if(r.FullWidth||!hasLabel){
     int colW=hasLabel?w-iconCol:w;
     int lh=hasLabel?Math.Max(iconH,keyFont.Height)+(int)Math.Round(2*k):0;
     string valTxt=PrepareValue(r,vf,Math.Max(20,colW-glyphW));
     int vh=MeasureTextHeight(valTxt,vf,Math.Max(20,colW-glyphW));
     y+=baseRowPadV+lh+vh+baseRowPadV;
    }else{
     int lh=Math.Max(iconH,MeasureTextHeight(r.Label,keyFont,keyW));
     string valTxt=PrepareValue(r,vf,Math.Max(20,valW-glyphW));
     int vh=MeasureTextHeight(valTxt,vf,Math.Max(20,valW-glyphW));
     y+=baseRowPadV+Math.Max(lh,vh)+baseRowPadV;
    }
   }
   if(!string.IsNullOrWhiteSpace(content.Footer)){
    y+=(int)Math.Round(6*k)+MeasureTextHeight(content.Footer,footFont,w)+(int)Math.Round(3*k);
   }
   // Share spare space between rows. Keep normal line spacing for long diagnostics.
   int sides=2*content.Rows.Count;
   int padV=baseRowPadV;
   if(sides>0){
    int extra=Math.Clamp((availableHeight-y-padY)/sides,0,(int)Math.Round(5*k));
    padV+=extra;
    y+=sides*extra;
   }
   return (Math.Max((int)Math.Round(40*k),y+padY),padV);
  }

  public int MeasureHeight(int width,float scale,int availableHeight)=>
   MeasureLayout(width,scale,availableHeight).TotalHeight;

  protected override void OnPaint(PaintEventArgs e){
   var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;
   float k=K;
   int rowPadV=MeasureLayout(Width,k,Height).RowPadV;
   rowHits.Clear();
   var boxRf=new RectangleF(0,0,Math.Max(1,Width-1),Math.Max(1,Height-1));
   using(var bp=Theme.Round(boxRf,Theme.RadiusMd*k))using(var bg=new SolidBrush(Theme.Field))using(var bpen=new Pen(Theme.Divider,1f)){g.FillPath(bg,bp);g.DrawPath(bpen,bp);}
   int padX=(int)Math.Round(9*k),padY=(int)Math.Round(4*k);
   int w=Math.Max(60,Width-2*padX);
   int iconCol=(int)Math.Round(19*k);
   var keyFont=Theme.CachedPaintFont(7.75f,k);
   var valFont=Theme.CachedPaintFont(8f,k);
   var monoFont=Theme.CachedMonoFont(7.5f,k);
   var footFont=Theme.CachedPaintFont(7.5f,k);
   int keyW=ComputeKeyWidth(w,iconCol,keyFont,k);
   int gap=(int)Math.Round(8*k),valW=Math.Max(48,w-iconCol-keyW-gap);
   float ib=12f*k;
   int iconH=(int)Math.Round(15*k);
   int y=padY;
   using var divPen=new Pen(Theme.Divider,1f);
   for(int i=0;i<content.Rows.Count;i++){
    var r=content.Rows[i];
    int rowStartY=y;
    if(i>0)g.DrawLine(divPen,padX,y,Width-padX,y);
    Font vf=r.Mono?monoFont:valFont;
    int top=y+rowPadV;
    bool hasLabel=!string.IsNullOrEmpty(r.Label);
    int leftX=padX+(hasLabel?iconCol:0),colW=hasLabel?w-iconCol:w;
    bool hasGlyph=HasStatusGlyph(r.ValueColor);
    int glyphW=hasGlyph?(int)Math.Round(13*k):0;
    int nextY;
    if(r.FullWidth||!hasLabel){
     int lh=hasLabel?Math.Max(iconH,keyFont.Height)+(int)Math.Round(2*k):0;
     string valTxt=PrepareValue(r,vf,Math.Max(20,colW-glyphW));
     int vh=MeasureTextHeight(valTxt,vf,Math.Max(20,colW-glyphW));
     nextY=top+lh+vh+rowPadV;
     var hitRect=new Rectangle(padX/2,rowStartY+1,Math.Max(1,Width-padX),Math.Max(1,nextY-rowStartY-2));
     rowHits.Add((hitRect,r));
     if(i==hoverRow)using(var hp=Theme.Round(new RectangleF(hitRect.X,hitRect.Y,hitRect.Width,hitRect.Height),Theme.RadiusSm*k))using(var hb=new SolidBrush(Color.FromArgb(110,Theme.RowHover)))g.FillPath(hb,hp);
     if(hasLabel){
      Color iconTint=HasStatusGlyph(r.ValueColor)?r.ValueColor:Theme.Muted;
      Icons.Draw(g,IconForRow(r.Label),new RectangleF(padX+1*k,top+(iconH-ib)/2f,ib,ib),iconTint);
      TextRenderer.DrawText(g,r.Label,keyFont,new Rectangle(leftX,top+(iconH-keyFont.Height)/2,colW,keyFont.Height),Theme.Muted,SingleFlags);
      top+=lh;
     }
     if(hasGlyph)DrawStatusGlyph(g,r.ValueColor,leftX,top+Math.Max(0,(vf.Height-9.5f*k)/2f),9.5f*k);
     TextRenderer.DrawText(g,valTxt,vf,new Rectangle(leftX+glyphW,top,Math.Max(1,colW-glyphW),vh),r.ValueColor,WrapFlags);
    }else{
     int lh=MeasureTextHeight(r.Label,keyFont,keyW);
     string valTxt=PrepareValue(r,vf,Math.Max(20,valW-glyphW));
     int vh=MeasureTextHeight(valTxt,vf,Math.Max(20,valW-glyphW));
     int rh=Math.Max(iconH,Math.Max(lh,vh));
     nextY=top+rh+rowPadV;
     var hitRect=new Rectangle(padX/2,rowStartY+1,Math.Max(1,Width-padX),Math.Max(1,nextY-rowStartY-2));
     rowHits.Add((hitRect,r));
     if(i==hoverRow)using(var hp=Theme.Round(new RectangleF(hitRect.X,hitRect.Y,hitRect.Width,hitRect.Height),Theme.RadiusSm*k))using(var hb=new SolidBrush(Color.FromArgb(110,Theme.RowHover)))g.FillPath(hb,hp);
     Color iconTint=HasStatusGlyph(r.ValueColor)?r.ValueColor:Theme.Muted;
     int singleOffset=rh<=iconH+2?(rh-iconH)/2:0;
     Icons.Draw(g,IconForRow(r.Label),new RectangleF(padX+1*k,top+singleOffset+(iconH-ib)/2f,ib,ib),iconTint);
     int labelTop=lh<=iconH?top+(iconH-lh)/2:top;
     TextRenderer.DrawText(g,r.Label,keyFont,new Rectangle(leftX,labelTop,keyW,lh),Theme.Muted,WrapFlags);
     int valTop=vh<=iconH?top+(iconH-vh)/2:top;
     int vx=leftX+keyW+gap;
     if(hasGlyph)DrawStatusGlyph(g,r.ValueColor,vx,valTop+Math.Max(0,(vf.Height-9.5f*k)/2f),9.5f*k);
     TextRenderer.DrawText(g,valTxt,vf,new Rectangle(vx+glyphW,valTop,Math.Max(1,valW-glyphW),vh),r.ValueColor,WrapFlags);
    }
    y=nextY;
   }
   if(!string.IsNullOrWhiteSpace(content.Footer)){
    if(content.Rows.Count>0)g.DrawLine(divPen,padX,y,Width-padX,y);
    int fTop=y+(int)Math.Round(6*k);
    int fh=MeasureTextHeight(content.Footer,footFont,w);
    TextRenderer.DrawText(g,content.Footer,footFont,new Rectangle(padX,fTop,w,fh),Theme.Muted,WrapFlags);
   }
  }
 }
}
