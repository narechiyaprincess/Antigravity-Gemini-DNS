using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace AGDNS {
 public sealed partial class MainForm {
  bool betaTogglesUpdating,betaOpen,betaSvcHooked;
  readonly PillButton betaBack=new PillButton();
  RoundPanel betaSafeCard,betaAdvancedCard,betaPreviewCard;
  Label betaTitle,betaSafeCap,betaAdvCap,betaAdvNote,betaProxyDirectLabel;
  Panel betaAdvDivider;
  string betaCachedUpstreamProtected;
  bool betaCachedHasUpstream;
  enum BetaQuickNoticeKind { None, SaveFailedEnable, SaveFailedDisable, SavedSyncFailed, StoppedUnsaved }
  BetaQuickNoticeKind betaQuickNoticeKind;
  string betaQuickNoticeDetail;
  bool betaStoppedUnsaved;
  string betaLastSyncError;
#if TESTS
  internal Func<AppSettings,bool> BetaSyncOverrideForTest;
  internal bool BetaStoppedUnsavedForTest=>betaStoppedUnsaved;
  internal bool StopBetaServicesForTest()=>StopBetaServicesFromUi();
  internal void SetBetaServiceForTest(BetaServiceController ctrl){betaSvc=ctrl;}
#endif
  string FormatBetaQuickNotice(){
   string d=betaQuickNoticeDetail??"";
   return betaQuickNoticeKind switch{
    BetaQuickNoticeKind.SaveFailedEnable=>L.F("Не сохранено: функция осталась выключена, служба не запускалась. ({0})",d),
    BetaQuickNoticeKind.SaveFailedDisable=>L.F("Не сохранено: функция осталась включена, служба продолжает работать. ({0})",d),
    BetaQuickNoticeKind.SavedSyncFailed=>L.T("Настройки сохранены, но локальная служба не обновилась. ")+d,
    BetaQuickNoticeKind.StoppedUnsaved=>string.IsNullOrEmpty(d)
     ?L.T("Службы остановлены. После перезапуска могут включиться снова")
     :L.F("Службы остановлены. После перезапуска могут включиться снова ({0})",d),
    _=>null
   };
  }
  void SetBetaQuickNotice(BetaQuickNoticeKind kind,string detail){betaQuickNoticeKind=kind;betaQuickNoticeDetail=detail;}
  void ClearBetaQuickNotice(){betaQuickNoticeKind=BetaQuickNoticeKind.None;betaQuickNoticeDetail=null;}
  bool HasSavedBetaServiceFlag()=>settings.BetaFeaturesEnabled&&(settings.BetaLocalProxy||settings.BetaLocalDnsRelay||settings.BetaLoopbackDoor);
  void ShowBetaSettings(bool open){
   if(betaOpen==open)return;
   var pg=pages[TabSettings];
   pg.SuspendLayout();
   try{
    betaOpen=open;
    // H14: keep an unresolved unsaved-stop warning visible across leaving and reopening Beta settings.
    if(!open&&!betaStoppedUnsaved)ClearBetaQuickNotice();
    pg.AutoScrollPosition=Point.Empty;
    pg.AutoScrollMinSize=Size.Empty;
    settingsCardA.Visible=settingsCardB.Visible=resetSettingsRow.Visible=!open;
    betaTitle.Visible=betaBack.Visible=betaCard.Visible=betaSafeCard.Visible=betaAdvancedCard.Visible=open;
    if(open){UpdateBetaToggleState();UpdateBetaPreview();}
   }finally{pg.ResumeLayout(true);}
   LayoutSettings();
   if(nav.Selected==TabSettings){if(open)betaBack.Focus();else betaRow.Focus();}
  }
  void BuildBeta(Panel pg){
   int inPad=12,iw=W-2*Theme.ContentInset-2*inPad;
   pg.Disposed+=(_,__)=>betaTip.Dispose();
   Btn(pg,betaBack,"",Rectangle.Empty,Theme.Raised,()=>ShowBetaSettings(false));
   betaBack.Icon=IconKind.Back;betaBack.Font=Theme.F(8.5f,true);betaBack.AccessibleName=L.T("Назад");betaBack.Visible=false;
   betaTitle=MakeLabel(L.T("Бета-функции"),Theme.Text,Theme.FontPageTitle(),new Rectangle(Theme.ContentInset+32,4,230,28),ContentAlignment.MiddleLeft);
   betaTitle.Visible=false;pg.Controls.Add(betaTitle);
   RoundPanel Card(){var c=new RoundPanel{Fill=Theme.Card,Border=Theme.Divider,Radius=Theme.SurfaceRadius,Visible=false};pg.Controls.Add(c);return c;}
   void T(RoundPanel c,ToggleRow t,IconKind icon,string text,string sub,bool divider=true){t.Icon=icon;t.ShowIconTile=false;t.Text=text;t.Subtitle=sub;t.SubtitleColor=Theme.Muted;t.Divider=divider;t.Font=Theme.FontBody();t.Bounds=new Rectangle(inPad,0,iw,34);c.Controls.Add(t);}
   // Block 1: master toggle
   betaCard=Card();
   T(betaCard,tgBetaFeatures,IconKind.Spark,L.T("Включить бета-функции"),L.T("Только на этом компьютере"),divider:false);
   tgBetaFeatures.Font=Theme.FontBody(true);
   // Block 2: safe tools (no manual app configuration required)
   betaSafeCard=Card();
   betaSafeCap=MakeLabel(L.T("БЕЗОПАСНЫЕ"),Theme.Muted,Theme.FontSection(),new Rectangle(inPad,8,iw,16));betaSafeCard.Controls.Add(betaSafeCap);
   T(betaSafeCard,tgBetaHideExperimental,IconKind.Layers,L.T("Скрыть тестовые DNS"),L.T("Убирает тестовые профили из списка"));
   T(betaSafeCard,tgBetaAutoReserve,IconKind.Refresh,L.T("Запасной DNS при сбое"),L.T("До 3 попыток за час (возможен UAC)"));
   T(betaSafeCard,tgBetaBuildWatcher,IconKind.Download,L.T("Обновления приложений"),L.T("Только уведомления, без автопатча"));
   T(betaSafeCard,tgBetaLogs,IconKind.Search,L.T("Искать ошибки в журналах"),L.T("Только чтение, файлы не меняются"),divider:false);
   // Block 3: advanced tools requiring manual app settings (no deferred browser extension block)
   betaAdvancedCard=Card();
   betaAdvCap=MakeLabel(L.T("ДЛЯ ОПЫТНЫХ"),Theme.Muted,Theme.FontSection(),new Rectangle(inPad,8,iw,16));betaAdvancedCard.Controls.Add(betaAdvCap);
   betaAdvNote=MakeLabel(L.T("Только при ручной настройке адреса в приложении."),Theme.Muted,Theme.FontMeta(),new Rectangle(inPad,24,iw,24));betaAdvNote.UseMnemonic=false;betaAdvNote.AutoEllipsis=false;betaAdvancedCard.Controls.Add(betaAdvNote);
   T(betaAdvancedCard,tgBetaLocalProxy,IconKind.Server,L.T("Прокси для приложений"),L.T("Адрес 127.0.0.1:53129"),divider:false);
   betaProxyDirectLabel=MakeLabel(L.T("Внешний прокси не задан — трафик идёт напрямую"),Theme.Amber,Theme.FontMeta(),new Rectangle(inPad,0,iw,28));betaProxyDirectLabel.UseMnemonic=false;betaProxyDirectLabel.AutoEllipsis=false;betaProxyDirectLabel.Visible=false;betaAdvancedCard.Controls.Add(betaProxyDirectLabel);
   betaAdvDivider=new Panel{BackColor=Theme.Divider,Height=1};betaAdvancedCard.Controls.Add(betaAdvDivider);
   T(betaAdvancedCard,tgBetaDnsRelay,IconKind.Globe,L.T("Локальный DNS"),L.T("Адрес 127.0.0.53:53"),divider:false);
   openBetaCenterBtn.Text=L.T("Настроить и проверить");openBetaCenterBtn.Icon=IconKind.Sliders;openBetaCenterBtn.Font=Theme.FontBody(true);openBetaCenterBtn.SetFill(Theme.Accent);openBetaCenterBtn.Bounds=new Rectangle(inPad,0,iw,32);openBetaCenterBtn.Click+=(_,__)=>OpenBetaCenterDialog();betaAdvancedCard.Controls.Add(openBetaCenterBtn);
   betaPreviewCard=new RoundPanel{Fill=Theme.Field,Border=Theme.Divider,Radius=Theme.RadiusMd,Visible=false};
   betaPreviewLabel=MakeLabel("",Theme.Muted,Theme.FontMeta(),new Rectangle(8,6,Math.Max(1,iw-16),32));betaPreviewLabel.UseMnemonic=false;betaPreviewLabel.AutoEllipsis=false;betaPreviewCard.Controls.Add(betaPreviewLabel);
   betaAdvancedCard.Controls.Add(betaPreviewCard);
   UpdateBetaTips();
  }
  bool HasConfiguredBetaUpstream(){
   string prot=settings?.BetaUpstreamProxyProtected??"";
   if(string.IsNullOrWhiteSpace(prot)){
    betaCachedUpstreamProtected="";
    betaCachedHasUpstream=false;
    return false;
   }
   if(string.Equals(prot,betaCachedUpstreamProtected,StringComparison.Ordinal))return betaCachedHasUpstream;
   string dec=BetaUpstreamProxy.Unprotect(prot);
   betaCachedUpstreamProtected=prot;
   betaCachedHasUpstream=!string.IsNullOrWhiteSpace(dec)&&BetaUpstreamProxy.TryParse(dec,out _,out _);
   return betaCachedHasUpstream;
  }
  void EnsureBetaService(){
   if(betaSvc!=null)return;
   betaSvc=new BetaServiceController(Path.Combine(AppSettings.UserDataDir,"beta-relay.log"));
   if(!betaSvcHooked){
    betaSvc.StateUpdated+=OnBetaServiceStateUpdated;
    betaSvcHooked=true;
   }
  }
  void OnBetaServiceStateUpdated(){
   if(windowSession?.Interactive!=true||IsDisposed||Disposing||!IsHandleCreated)return;
   try{
    BeginInvoke(new Action(()=>{
     if(IsDisposed||Disposing||!betaOpen)return;
     UpdateBetaProxySubtitle();
     UpdateBetaPreview();
     LayoutSettings();
    }));
   }catch{}
  }
  void SyncBetaQuickTogglesFromSettings(){
   tgBetaAutoReserve.Checked=settings.BetaAutoReserve;
   tgBetaHideExperimental.Checked=settings.BetaHideExperimentalProfiles;
   tgBetaLogs.Checked=settings.BetaClientLogDiagnostics;
   tgBetaLocalProxy.Checked=settings.BetaLocalProxy;
   tgBetaDnsRelay.Checked=settings.BetaLocalDnsRelay;
   tgBetaBuildWatcher.Checked=settings.BetaBuildWatcher;
  }
  void HandleQuickBetaToggle(ToggleRow row,Action<bool> set,bool affectsProfiles=false){
   if(betaTogglesUpdating)return;
   bool next=row.Checked,prev=!next;
   set(next);
   bool saved=SaveSettings(showAlert:false);
   if(!saved){
    set(prev);
    betaTogglesUpdating=true;
    try{row.Checked=prev;}finally{betaTogglesUpdating=false;}
    string detail=BetaLogScrubber.Scrub(settings.LastSaveError??"SAVE_FAILED");
    // H14: do not let a subsequent failed toggle mask an unresolved unsaved-stop warning.
    if(!betaStoppedUnsaved)SetBetaQuickNotice(next?BetaQuickNoticeKind.SaveFailedEnable:BetaQuickNoticeKind.SaveFailedDisable,detail);
    else betaQuickNoticeDetail=detail;
    string msg=FormatBetaQuickNotice();
    if(windowSession?.Interactive==true)Tell(msg);
    Log(msg);
    UpdateBetaToggleState();UpdateBetaProxySubtitle();UpdateBetaPreview();
    if(affectsProfiles)RebuildProfilesPreservingSelection();
    LayoutSettings();
    return;
   }
   if(betaStoppedUnsaved){
    // H14: clear the unsaved-stop state only when no beta service flag remains saved as enabled;
    // otherwise keep stopped services stopped and preserve the next-launch warning.
    if(!HasSavedBetaServiceFlag()){
     betaStoppedUnsaved=false;
     bool resolvedSync=SyncBetaServicesIfInteractive();
     if(!resolvedSync)SetBetaQuickNotice(BetaQuickNoticeKind.SavedSyncFailed,betaLastSyncError??"");
     else ClearBetaQuickNotice();
    }else{
     SetBetaQuickNotice(BetaQuickNoticeKind.StoppedUnsaved,betaQuickNoticeDetail);
    }
    UpdateBetaToggleState();UpdateBetaProxySubtitle();UpdateBetaPreview();
    if(affectsProfiles)RebuildProfilesPreservingSelection();
    LayoutSettings();
    return;
   }
   bool synced=SyncBetaServicesIfInteractive();
   if(!synced)SetBetaQuickNotice(BetaQuickNoticeKind.SavedSyncFailed,betaLastSyncError??"");
   else ClearBetaQuickNotice();
   UpdateBetaToggleState();UpdateBetaProxySubtitle();UpdateBetaPreview();
   if(affectsProfiles)RebuildProfilesPreservingSelection();
   LayoutSettings();
  }
  internal bool StopBetaServicesFromUi(){
   bool prevProxy=settings.BetaLocalProxy,prevDns=settings.BetaLocalDnsRelay,prevDoor=settings.BetaLoopbackDoor;
   betaTogglesUpdating=true;
   try{
    settings.BetaLocalProxy=false;settings.BetaLocalDnsRelay=false;settings.BetaLoopbackDoor=false;
    SyncBetaQuickTogglesFromSettings();
   }finally{betaTogglesUpdating=false;}
   bool saved=SaveSettings(showAlert:false);
   // H14: always stop running services immediately, even when persisting flags fails.
   try{betaSvc?.StopAll();}catch{}
   if(!saved){
    betaTogglesUpdating=true;
    try{
     settings.BetaLocalProxy=prevProxy;settings.BetaLocalDnsRelay=prevDns;settings.BetaLoopbackDoor=prevDoor;
     SyncBetaQuickTogglesFromSettings();
    }finally{betaTogglesUpdating=false;}
    betaStoppedUnsaved=true;
    string detail=BetaLogScrubber.Scrub(settings.LastSaveError??"SAVE_FAILED");
    SetBetaQuickNotice(BetaQuickNoticeKind.StoppedUnsaved,detail);
    string notice=FormatBetaQuickNotice();
    if(windowSession?.Interactive==true)Tell(notice);
    Log(notice);
   }else{
    betaStoppedUnsaved=false;
    bool synced=SyncBetaServicesIfInteractive();
    if(!synced)SetBetaQuickNotice(BetaQuickNoticeKind.SavedSyncFailed,betaLastSyncError??"");
    else ClearBetaQuickNotice();
   }
   UpdateBetaToggleState();UpdateBetaProxySubtitle();UpdateBetaPreview();LayoutSettings();
   return saved;
  }
  void WireBetaQuickToggleEvents(){
   void Wire(ToggleRow row,Action<bool> set){
    row.CheckedChanged+=(_,__)=>HandleQuickBetaToggle(row,set);
   }
   Wire(tgBetaLogs,v=>settings.BetaClientLogDiagnostics=v);
   Wire(tgBetaLocalProxy,v=>settings.BetaLocalProxy=v);
   Wire(tgBetaDnsRelay,v=>settings.BetaLocalDnsRelay=v);
   Wire(tgBetaBuildWatcher,v=>settings.BetaBuildWatcher=v);
  }
  void InitBetaServicesIfEnabled(){
   if(windowSession?.Interactive!=true)return;
   if(!settings.BetaFeaturesEnabled)return;
   SyncBetaServicesIfInteractive();
  }
  bool SyncBetaServicesIfInteractive(){
   // H14: never silently restart stopped services while an unsaved stop is pending resolution.
   if(betaStoppedUnsaved)return true;
#if TESTS
   if(BetaSyncOverrideForTest!=null){
    try{
     if(BetaSyncOverrideForTest(settings)){betaLastSyncError=null;return true;}
     betaLastSyncError="SERVICE_SYNC_FAILED";
    }catch(Exception ex){betaLastSyncError=BetaLogScrubber.Scrub(ex.Message);}
    LogEvent(L.T("Локальные сервисы: ")+betaLastSyncError,"Beta service sync failed: "+betaLastSyncError,"ERR");
    return false;
   }
#endif
   if(windowSession?.Interactive!=true)return true;
   try{
    if(settings.BetaFeaturesEnabled&&(settings.BetaLocalProxy||settings.BetaLocalDnsRelay||settings.BetaLoopbackDoor||settings.BetaClientLogDiagnostics||settings.BetaBuildWatcher)){
     EnsureBetaService();
     betaSvc.Sync(settings);
     foreach(var blocker in betaSvc.CurrentBlockers){
      LogEvent(L.T("Локальные сервисы: ")+BetaPortDiagnostics.LocalizeHint(blocker),"Beta bind blocker: "+blocker.Slot+" "+blocker.Protocol+":"+blocker.Port+" "+blocker.Cause+" "+blocker.Hint,"WARN");
     }
    }else if(betaSvc!=null){
     betaSvc.StopAll();
    }
    betaLastSyncError=null;
    return true;
   }catch(Exception ex){
    betaLastSyncError=BetaLogScrubber.Scrub(ex.Message);
    LogEvent(L.T("Локальные сервисы: ")+betaLastSyncError,"Beta service error: "+betaLastSyncError,"ERR");
    return false;
   }
  }
  void OpenBetaCenterDialog(){
   if(!settings.BetaFeaturesEnabled||IsDisposed)return;
   if(windowSession?.Interactive==true){
    EnsureBetaService();
   }
   using var dlg=new BetaWorkspaceForm(settings,betaSvc,()=>{
    betaTogglesUpdating=true;
    try{SyncBetaQuickTogglesFromSettings();}finally{betaTogglesUpdating=false;}
    UpdateBetaToggleState();UpdateBetaProxySubtitle();UpdateBetaPreview();LayoutSettings();
   },BetaClientSummary());
   dlg.ShowDialog(this);
   if(!IsDisposed){
    if(dlg.StoppedUnsaved){
     if(!betaStoppedUnsaved)betaQuickNoticeDetail=null;
     betaStoppedUnsaved=true;
     SetBetaQuickNotice(BetaQuickNoticeKind.StoppedUnsaved,betaQuickNoticeDetail);
    }else if(dlg.Changed){
     // H14: keep an unresolved unsaved-stop state if beta service flags remain saved as enabled.
     if(!betaStoppedUnsaved||!HasSavedBetaServiceFlag()){
      betaStoppedUnsaved=false;
      ClearBetaQuickNotice();
     }else{
      SetBetaQuickNotice(BetaQuickNoticeKind.StoppedUnsaved,betaQuickNoticeDetail);
     }
    }
    betaTogglesUpdating=true;
    try{SyncBetaQuickTogglesFromSettings();}finally{betaTogglesUpdating=false;}
    UpdateBetaToggleState();UpdateBetaProxySubtitle();UpdateBetaPreview();LayoutSettings();
   }
  }
  void UpdateBetaProxySubtitle(){
   if(tgBetaLocalProxy==null)return;
   if(settings.BetaFeaturesEnabled&&betaSvc?.ProxyRunning==true&&betaSvc.ProxyPort>0){
    tgBetaLocalProxy.Subtitle=L.F("127.0.0.1:{0} · активен",betaSvc.ProxyPort);
    tgBetaLocalProxy.SubtitleColor=Theme.Green;
   }else if(settings.BetaFeaturesEnabled&&settings.BetaLocalProxy&&betaSvc?.CurrentBlockers.Any(b=>b.Slot=="proxy")==true){
    tgBetaLocalProxy.Subtitle=L.T("Порт занят или недоступен");
    tgBetaLocalProxy.SubtitleColor=Theme.Amber;
   }else{
    tgBetaLocalProxy.Subtitle=L.T("Адрес 127.0.0.1:53129");
    tgBetaLocalProxy.SubtitleColor=Theme.Muted;
   }
   if(tgBetaDnsRelay!=null){
    if(settings.BetaFeaturesEnabled&&betaSvc?.DnsRelayRunning==true&&betaSvc.DnsRelayPort>0){
     tgBetaDnsRelay.Subtitle=L.F("127.0.0.53:{0} · активен",betaSvc.DnsRelayPort);
     tgBetaDnsRelay.SubtitleColor=Theme.Green;
    }else if(settings.BetaFeaturesEnabled&&settings.BetaLocalDnsRelay&&betaSvc?.CurrentBlockers.Any(b=>b.Slot=="dns")==true){
     tgBetaDnsRelay.Subtitle=L.T("Порт занят или недоступен");
     tgBetaDnsRelay.SubtitleColor=Theme.Amber;
    }else{
     tgBetaDnsRelay.Subtitle=L.T("Адрес 127.0.0.53:53");
     tgBetaDnsRelay.SubtitleColor=Theme.Muted;
    }
   }
   if(betaProxyDirectLabel!=null){
    bool proxyRequestedOrRunning=settings.BetaFeaturesEnabled&&(settings.BetaLocalProxy||betaSvc?.ProxyRunning==true);
    bool unreadable=!string.IsNullOrWhiteSpace(settings?.BetaUpstreamProxyProtected)&&!HasConfiguredBetaUpstream();
    if(proxyRequestedOrRunning&&unreadable){
     betaProxyDirectLabel.Text=L.T("Укажите прокси заново или удалите адрес");
     betaProxyDirectLabel.Visible=true;
    }else if(proxyRequestedOrRunning&&!HasConfiguredBetaUpstream()){
     betaProxyDirectLabel.Text=L.T("Без внешнего прокси подключение прямое");
     betaProxyDirectLabel.Visible=true;
    }else{
     betaProxyDirectLabel.Text="";
     betaProxyDirectLabel.Visible=false;
    }
   }
  }
  void UpdateBetaTips(){
   betaTip.SetToolTip(tgBetaFeatures,L.T("Только на этом компьютере"));
   betaTip.SetToolTip(tgBetaAutoReserve,L.T("До 3 попыток в час. Возможен UAC"));
   betaTip.SetToolTip(tgBetaHideExperimental,L.T("Текущий мост останется подключён"));
   betaTip.SetToolTip(tgBetaLogs,L.T("Читать журналы без изменения файлов"));
   betaTip.SetToolTip(tgBetaBuildWatcher,L.T("Сообщать об изменениях файлов"));
   betaTip.SetToolTip(tgBetaLocalProxy,L.T("Укажите этот адрес в приложении"));
   betaTip.SetToolTip(tgBetaDnsRelay,L.T("DNS Windows останется прежним"));
   betaTip.SetToolTip(openBetaCenterBtn,L.T("Настройки подключения, проверка приложений и отчёт"));
  }
  void UpdateBetaToggleState(){
   bool on=settings.BetaFeaturesEnabled;
   tgBetaAutoReserve.Enabled=on;
   tgBetaHideExperimental.Enabled=on;
   tgBetaLogs.Enabled=on;
   tgBetaLocalProxy.Enabled=on;
   tgBetaDnsRelay.Enabled=on;
   tgBetaBuildWatcher.Enabled=on;
   openBetaCenterBtn.Enabled=on;
   betaRow.RightValue=on?L.T("Вкл."):L.T("Выкл.");
   betaRow.AccessibleDescription=betaRow.RightValue;
   UpdateBetaProxySubtitle();
  }
  void OnBetaFeatureToggled(){
   HandleQuickBetaToggle(tgBetaFeatures,v=>settings.BetaFeaturesEnabled=v,affectsProfiles:true);
  }
  void RebuildProfilesPreservingSelection(){
   string keep=Current?.SelectionId??settings.Profile;
   int keepSel=profileSelect.SelectedIndex;
   BuildProfiles();
   int idx=profiles.FindIndex(p=>p.SelectionId==keep);
   if(idx<0)idx=profiles.FindIndex(p=>p.SelectionId==settings.Profile);
   profileSelect.SetSelectedSilently(idx<0?Math.Max(0,Math.Min(keepSel,profiles.Count-1)):idx);
   UpdateDetailsText();UpdatePrecisionProfile();MarkSelectedRow();UpdateButtons();
   if(betaOpen){UpdateBetaPreview();LayoutSettings();}
  }
  void RelabelBetaPage(){
   if(betaCard==null)return;
   betaTitle.Text=L.T("Бета-функции");
   betaBack.Text="";betaBack.AccessibleName=L.T("Назад");
   tgBetaFeatures.Text=L.T("Включить бета-функции");
   tgBetaFeatures.Subtitle=L.T("Только на этом компьютере");
   betaSafeCap.Text=L.T("БЕЗОПАСНЫЕ");
   tgBetaHideExperimental.Text=L.T("Скрыть тестовые DNS");
   tgBetaHideExperimental.Subtitle=L.T("Убирает тестовые профили из списка");
   tgBetaAutoReserve.Text=L.T("Запасной DNS при сбое");
   tgBetaAutoReserve.Subtitle=L.T("До 3 попыток за час (возможен UAC)");
   tgBetaBuildWatcher.Text=L.T("Обновления приложений");
   tgBetaBuildWatcher.Subtitle=L.T("Только уведомления, без автопатча");
   tgBetaLogs.Text=L.T("Искать ошибки в журналах");
   tgBetaLogs.Subtitle=L.T("Только чтение, файлы не меняются");
   betaAdvCap.Text=L.T("ДЛЯ ОПЫТНЫХ");
   betaAdvNote.Text=L.T("Только при ручной настройке адреса в приложении.");
   tgBetaLocalProxy.Text=L.T("Прокси для приложений");
   tgBetaDnsRelay.Text=L.T("Локальный DNS");
   openBetaCenterBtn.Text=L.T("Настроить и проверить");
   UpdateBetaToggleState();
   UpdateBetaTips();
   UpdateBetaPreview();
   LayoutSettings();
  }
  void UpdateBetaPreview(){
   if(betaPreviewLabel==null)return;
   var lines=new List<string>();
   string notice=FormatBetaQuickNotice();
   if(!string.IsNullOrEmpty(notice))lines.Add(notice);
   if(settings.BetaFeaturesEnabled){
    if(betaSvc!=null){
     if(betaSvc.LoopbackDoorRunning)lines.Add(L.T("Порт 443 активен"));
     foreach(var blocker in betaSvc.CurrentBlockers){
      string hint=BetaPortDiagnostics.LocalizeHint(blocker);
      if(!string.IsNullOrWhiteSpace(hint))lines.Add(hint);
     }
    }
    if(settings.BetaBuildWatcher&&betaSvc?.LastBuildAlerts?.Length>0){
     lines.Add(L.T("Изменились файлы: ")+string.Join(", ",betaSvc.LastBuildAlerts));
    }
    if(settings.BetaClientLogDiagnostics&&windowSession?.Interactive==true){
     // G12: read cached background summary instead of scanning log files on the UI thread.
     var logs=betaSvc?.LastLogSummary??new BetaLogSummary();
     var v=BetaStatusEngine.Evaluate(new BetaStatusInput{NowUtc=DateTime.UtcNow,BetaEnabled=true,ProxyWanted=settings.BetaLocalProxy,Logs=logs,Gate=BetaGateSnapshot.TryRead()});
     string label=BetaStatusLocalizer.Title(v);
     if(v.Code!="READY_UNPROVEN")lines.Add(label);
    }
   }
   betaPreviewLabel.Text=string.Join("\n",lines);
   betaPreviewLabel.ForeColor=
    betaQuickNoticeKind==BetaQuickNoticeKind.SaveFailedEnable||betaQuickNoticeKind==BetaQuickNoticeKind.SaveFailedDisable
     ?Theme.Red
     :(betaQuickNoticeKind==BetaQuickNoticeKind.StoppedUnsaved||betaQuickNoticeKind==BetaQuickNoticeKind.SavedSyncFailed?Theme.Amber:Theme.Muted);
  }
  string BetaClientSummary(){
   if(patchStatuses!=null&&patchStatuses.Count>0){
    var parts=new List<string>();
    foreach(var kv in patchStatuses){
     var st=kv.Value;if(st==null||st.State==PatchState.NotInstalled)continue;
     string kind=PatchTargetCatalog.Get(st.TargetId).IsElectronJs?"JS":"PE";
     parts.Add(st.DisplayName+" · "+kind+" · v"+(string.IsNullOrWhiteSpace(st.Version)?"?":st.Version)+" · "+PatcherMessages.StateLabel(st.State));
    }
    return string.Join("\n",parts);
   }
   return "";
  }
  void LayoutBeta(){
   var page=pages[TabSettings];
   int savedY=-page.AutoScrollPosition.Y;
   if(page.AutoScrollMinSize!=Size.Empty)page.AutoScrollMinSize=Size.Empty;
   int need=LayoutBetaCore(page);
   if(need>page.ClientSize.Height){
    page.AutoScrollMinSize=new Size(0,need);
    if(savedY>0)page.AutoScrollPosition=new Point(0,savedY);
    // Re-run after vertical scrollbar appears so cardW shrinks cleanly and never triggers a horizontal scrollbar.
    int need2=LayoutBetaCore(page);
    if(need2!=need)page.AutoScrollMinSize=need2>page.ClientSize.Height?new Size(0,need2):Size.Empty;
   }
  }
  int LayoutBetaCore(Panel page){
   float s=LayoutScale;int R(int v)=>(int)Math.Round(v*s);
   int margin=R(Theme.ContentInset),inPad=R(12),gap=R(6),scroll=page.AutoScrollPosition.Y;
   int availW=Math.Max(R(220),page.ClientSize.Width);
   int cardW=Math.Max(1,availW-2*margin),iwPx=Math.Max(1,cardW-2*inPad);
   int backSz=R(28);
   betaBack.SetBounds(margin,scroll+R(4),backSz,backSz);
   betaTitle.SetBounds(margin+backSz+R(8),scroll+R(4),Math.Max(1,cardW-backSz-R(8)),backSz);
   betaBack.TabIndex=0;betaCard.TabIndex=1;betaSafeCard.TabIndex=2;betaAdvancedCard.TabIndex=3;
   bool compact=page.ClientSize.Height<R(440);
   int RowH(ToggleRow row){
    int baseH=R(compact?32:34);
    string sub=row.Subtitle;
    if(string.IsNullOrEmpty(sub))return R(compact?28:30);
    var sf=Theme.CachedPaintFont(Theme.RowSubPt,s);
    int titleH=TextRenderer.MeasureText(string.IsNullOrEmpty(row.Text)?"Ag":row.Text,row.Font,Size.Empty,TextFormatFlags.SingleLine|TextFormatFlags.NoPadding).Height;
    int subH=TextRenderer.MeasureText(string.IsNullOrEmpty(sub)?"Ag":sub,sf,Size.Empty,TextFormatFlags.SingleLine|TextFormatFlags.NoPadding).Height;
    return Math.Max(baseH,titleH+subH+R(5));
   }
   int WrapH(Label lbl){
    if(lbl==null||!lbl.Visible||string.IsNullOrEmpty(lbl.Text))return 0;
    return FitWrappedLabelHeight(lbl,Math.Max(1,iwPx),R(13),s);
   }
   // Block 1: master switch
   int y1=R(2);
   tgBetaFeatures.TabIndex=0;
   int mh=RowH(tgBetaFeatures);tgBetaFeatures.Bounds=new Rectangle(inPad,y1,iwPx,mh);y1+=mh+R(2);
   betaCard.Bounds=new Rectangle(margin,R(36)+scroll,cardW,y1);
   // Block 2: safe tools
   int y2=R(6);
   betaSafeCap.Bounds=new Rectangle(inPad,y2,iwPx,R(14));y2+=R(15);
   int safeTab=0;
   foreach(var row in new[]{tgBetaHideExperimental,tgBetaAutoReserve,tgBetaBuildWatcher,tgBetaLogs}){
    row.TabIndex=safeTab++;
    int h=RowH(row);row.Bounds=new Rectangle(inPad,y2,iwPx,h);y2+=h;
   }
   betaSafeCard.Bounds=new Rectangle(margin,betaCard.Bottom+gap,cardW,y2+R(3));
   // Block 3: advanced tools requiring manual app settings
   int y3=R(6);
   betaAdvCap.Bounds=new Rectangle(inPad,y3,iwPx,R(14));y3+=R(15);
   betaAdvNote.Visible=true;int noteH=WrapH(betaAdvNote);betaAdvNote.Bounds=new Rectangle(inPad,y3,iwPx,noteH);y3+=noteH+R(2);
   tgBetaLocalProxy.TabIndex=0;
   int ph=RowH(tgBetaLocalProxy);tgBetaLocalProxy.Bounds=new Rectangle(inPad,y3,iwPx,ph);y3+=ph;
   if(betaProxyDirectLabel.Visible){
    int dNoteH=WrapH(betaProxyDirectLabel);
    betaProxyDirectLabel.Bounds=new Rectangle(inPad,y3,iwPx,dNoteH);y3+=dNoteH+R(2);
   }else{y3+=R(2);}
   betaAdvDivider.Bounds=new Rectangle(inPad,y3,iwPx,1);y3+=R(3);
   tgBetaDnsRelay.TabIndex=1;
   int dh=RowH(tgBetaDnsRelay);tgBetaDnsRelay.Bounds=new Rectangle(inPad,y3,iwPx,dh);y3+=dh+R(4);
   openBetaCenterBtn.TabIndex=2;
   openBetaCenterBtn.Bounds=new Rectangle(inPad,y3,iwPx,R(30));y3+=openBetaCenterBtn.Height+R(4);
   bool hasPrev=!string.IsNullOrEmpty(betaPreviewLabel.Text);
   betaPreviewLabel.Visible=hasPrev;
   if(betaPreviewCard!=null){
    betaPreviewCard.Visible=hasPrev;
    if(hasPrev){
     int px=R(10),py=R(6);
     int h=FitWrappedLabelHeight(betaPreviewLabel,Math.Max(1,iwPx-2*px),R(14),s);
     betaPreviewLabel.Bounds=new Rectangle(px,py,Math.Max(1,iwPx-2*px),h);
     betaPreviewCard.Bounds=new Rectangle(inPad,y3,iwPx,h+2*py);
     y3+=betaPreviewCard.Height+R(4);
    }
   }else if(hasPrev){
    int h=WrapH(betaPreviewLabel);
    betaPreviewLabel.Bounds=new Rectangle(inPad,y3,iwPx,h);
    y3+=h+R(4);
   }
   betaAdvancedCard.Bounds=new Rectangle(margin,betaSafeCard.Bottom+gap,cardW,y3+R(3));
   return betaAdvancedCard.Bottom-scroll+R(4);
  }
 }
}
