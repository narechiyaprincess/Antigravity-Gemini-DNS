using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 public sealed partial class MainForm {
  readonly ToggleRow tgAnimations=new ToggleRow();
  readonly ToolTip settingsTip=Theme.CreateToolTip(8000);
  void BuildSettings(Panel pg){
   int pad=14,cw=W-2*pad,inPad=12,iw=cw-2*inPad;
   var a=settingsCardA=new RoundPanel{Fill=Theme.Card,Border=Theme.Divider,Radius=Theme.SurfaceRadius,Bounds=new Rectangle(pad,0,cw,196)};pg.Controls.Add(a);
   pg.ClientSizeChanged+=(_,__)=>LayoutSettings();
   pg.Disposed+=(_,__)=>settingsTip.Dispose();
   a.Controls.Add(MakeLabel(L.T("ЗАПУСК И ТРЕЙ"),Theme.Muted,Theme.FontSection(),new Rectangle(inPad,10,iw,16)));
   void T(ToggleRow t,IconKind icon,string text,string tip,int y,bool divider=true){t.Icon=icon;t.ShowIconTile=false;t.Text=text;t.Subtitle="";t.Divider=divider;t.Font=Theme.FontBody();t.Bounds=new Rectangle(inPad,y,iw,31);a.Controls.Add(t);if(!string.IsNullOrEmpty(tip))settingsTip.SetToolTip(t,tip);}
   T(tgAutostart,IconKind.Power,L.T("Запуск вместе с Windows"),"",28);
   tgAutostart.CheckedChanged+=(_,__)=>{tgQuiet.Enabled=!busy&&!elevatedBusy&&tgAutostart.Checked;};
   T(tgElevated,IconKind.Shield,L.T("Запуск от имени администратора"),"",59);
   T(tgQuiet,IconKind.Tray,L.T("Запускать свёрнутым"),"",90);
   T(tgCloseTray,IconKind.Minimize,L.T("Сворачивать в трей"),"",121);
   T(tgNotify,IconKind.Bell,L.T("Уведомления о сбоях"),"",152,divider:false);
   prevCopy.Divider=false;prevCopy.Visible=false;a.Controls.Add(prevCopy);
   prevDelete.Visible=false;
   var b=settingsCardB=new RoundPanel{Fill=Theme.Card,Border=Theme.Divider,Radius=Theme.SurfaceRadius,Bounds=new Rectangle(pad,206,cw,284)};pg.Controls.Add(b);
   b.Paint+=(_,e)=>{
    using var pen=new Pen(Theme.Divider);
    if(langRow!=null&&langSel!=null&&langRow.Visible){
     int left=langRow.Left+(int)(26*LayoutScale),right=langSel.Right,y=langRow.Bottom-1;
     if(right>left)e.Graphics.DrawLine(pen,left,y,right,y);
    }
    if(updateChannelRow!=null&&updateChannelSel!=null&&updateChannelRow.Visible){
     int left=updateChannelRow.Left+(int)(26*LayoutScale),right=updateChannelSel.Right,y=updateChannelRow.Bottom-1;
     if(right>left)e.Graphics.DrawLine(pen,left,y,right,y);
    }
   };
   b.Controls.Add(MakeLabel(L.T("ПРОГРАММА"),Theme.Muted,Theme.FontSection(),new Rectangle(inPad,10,iw,16)));
   langRow.Icon=IconKind.Globe;langRow.ShowIconTile=false;langRow.Text=L.T("Язык");langRow.Subtitle="";langRow.Font=Theme.FontBody();langRow.Cursor=Cursors.Default;langRow.AccessibleRole=AccessibleRole.StaticText;langRow.Bounds=new Rectangle(inPad,28,iw-150,31);langRow.ShowChevron=false;langRow.Divider=false;langRow.TabStop=false;b.Controls.Add(langRow);
   langSel.Items=new[]{"Русский","English"};langSel.Font=Theme.F(8.25f,true);langSel.Bounds=new Rectangle(inPad+iw-142,30,142,26);b.Controls.Add(langSel);langSel.BringToFront();
   tgAnimations.Icon=IconKind.Spark;tgAnimations.ShowIconTile=false;tgAnimations.Text=L.T("Анимации интерфейса");tgAnimations.Subtitle="";tgAnimations.Font=Theme.FontBody();tgAnimations.Divider=true;tgAnimations.Bounds=new Rectangle(inPad,59,iw,31);b.Controls.Add(tgAnimations);
   settingsTip.SetToolTip(tgAnimations,L.T("Плавные переходы окон, меню, вкладок и статусов"));
   tgAnimations.Checked=settings.AnimationsEnabled;tgAnimations.CheckedChanged+=(_,__)=>{settings.AnimationsEnabled=tgAnimations.Checked;Motion.SetUserEnabled(settings.AnimationsEnabled);SaveSettings();};
   browserRow.Icon=IconKind.Compass;browserRow.ShowIconTile=false;browserRow.Text=L.T("Браузер для Google");browserRow.Subtitle="";browserRow.Font=Theme.FontBody();browserRow.ShowChevron=true;browserRow.Cursor=Cursors.Hand;browserRow.AccessibleRole=AccessibleRole.Link;browserRow.TabStop=true;browserRow.Divider=true;browserRow.Bounds=new Rectangle(inPad,90,iw,31);b.Controls.Add(browserRow);UpdateBrowserRow();
   browserRow.Click+=(_,__)=>{if(!busy&&!benchRunning&&!updateInstalling)ShowBrowserPanel(false);};
   customProfilesRow.Icon=IconKind.Server;customProfilesRow.ShowIconTile=false;customProfilesRow.Text=L.T("Свои DNS-профили");customProfilesRow.Subtitle="";customProfilesRow.Font=Theme.FontBody();customProfilesRow.ShowChevron=true;customProfilesRow.Cursor=Cursors.Hand;customProfilesRow.AccessibleRole=AccessibleRole.Link;customProfilesRow.TabStop=true;customProfilesRow.Divider=true;customProfilesRow.Bounds=new Rectangle(inPad,121,iw,31);b.Controls.Add(customProfilesRow);UpdateCustomProfilesRow();
   customProfilesRow.Click+=(_,__)=>OpenCustomProfilesDialog();
   // v1.3 opt-in: a confirmed provider failure is offered, never switched
   tgFailover.Icon=IconKind.Sliders;tgFailover.ShowIconTile=false;tgFailover.Text=L.T("Предлагать резерв");tgFailover.Subtitle="";tgFailover.Font=Theme.FontBody();tgFailover.Divider=true;tgFailover.Bounds=new Rectangle(inPad,152,iw,31);b.Controls.Add(tgFailover);
   settingsTip.SetToolTip(tgFailover,L.T("Только предложение, без переключения"));
   tgFailover.Checked=settings.AutoFailover;tgFailover.CheckedChanged+=(_,__)=>{settings.AutoFailover=tgFailover.Checked;SaveSettings();};
   tgAutoUpdate.Icon=IconKind.Download;tgAutoUpdate.ShowIconTile=false;tgAutoUpdate.Text=L.T("Проверять обновления");tgAutoUpdate.Subtitle="";tgAutoUpdate.Font=Theme.FontBody();tgAutoUpdate.Divider=true;tgAutoUpdate.Bounds=new Rectangle(inPad,183,iw,31);b.Controls.Add(tgAutoUpdate);
   settingsTip.SetToolTip(tgAutoUpdate,L.T("При запуске и каждые 6 часов на GitHub"));
   tgAutoUpdate.Checked=settings.AutoCheckUpdates;tgAutoUpdate.CheckedChanged+=(_,__)=>{settings.AutoCheckUpdates=tgAutoUpdate.Checked;SaveSettings();};
   updateChannelRow.Icon=IconKind.Layers;updateChannelRow.ShowIconTile=false;updateChannelRow.Text=L.T("Канал обновлений");updateChannelRow.Subtitle="";updateChannelRow.Font=Theme.FontBody();updateChannelRow.Cursor=Cursors.Default;updateChannelRow.AccessibleRole=AccessibleRole.StaticText;updateChannelRow.Bounds=new Rectangle(inPad,214,iw-150,31);updateChannelRow.ShowChevron=false;updateChannelRow.Divider=false;updateChannelRow.TabStop=false;b.Controls.Add(updateChannelRow);
   updateChannelSel.Items=new[]{L.T("Релиз"),L.T("Бета")};updateChannelSel.Font=Theme.F(8.25f,true);updateChannelSel.AccessibleName=L.T("Канал обновлений");updateChannelSel.Bounds=new Rectangle(inPad+iw-142,216,142,26);b.Controls.Add(updateChannelSel);updateChannelSel.BringToFront();
   string chTip=L.T("Стабильный канал — только проверенные релизы; Бета — ранние тестовые сборки");
   settingsTip.SetToolTip(updateChannelRow,chTip);
   settingsTip.SetToolTip(updateChannelSel,chTip);
   resetSettingsRow.Icon=IconKind.Refresh;resetSettingsRow.ShowIconTile=false;resetSettingsRow.Text=L.T("Сбросить настройки по умолчанию");resetSettingsRow.Subtitle="";resetSettingsRow.Font=Theme.FontBody();resetSettingsRow.Divider=false;resetSettingsRow.ShowChevron=true;resetSettingsRow.Bounds=new Rectangle(inPad,245,iw,31);b.Controls.Add(resetSettingsRow);
   resetSettingsRow.Click+=(_,__)=>ResetSettingsToDefaults();
  }
  void UpdateCustomProfilesRow(){
   if(customProfilesRow==null)return;
   int count=profiles.Count(p=>p.Custom);
   customProfilesRow.Text=count>0?L.F("Свои DNS-профили ({0})",count):L.T("Свои DNS-профили");
   customProfilesRow.Subtitle="";
   settingsTip?.SetToolTip(customProfilesRow,L.T("Добавить, проверить (L1–L4), импортировать или удалить локальные DoH-профили"));
  }
  void OpenCustomProfilesDialog(){
   if(busy||benchRunning||updateInstalling||IsDisposed)return;
   string prevId=settings.Profile;
   string prevName=Current?.Name;
   string prevTmpl=Current?.Template;
   string[] prevSrvs=(Current?.Servers??Array.Empty<string>()).ToArray();
   using var dlg=new CustomProfilesForm();
   dlg.ShowDialog(this);
   if(!dlg.Changed||IsDisposed)return;
   BuildProfiles();
   int idx=profiles.FindIndex(p=>p.SelectionId==prevId);
   if(idx<0){
    if((isActive||needsRestore)&&!string.IsNullOrWhiteSpace(activeTemplate)&&profiles.All(p=>!string.Equals(p.Template,activeTemplate,StringComparison.OrdinalIgnoreCase))){
     idx=AddRetiredItem(string.IsNullOrWhiteSpace(prevName)?(string.IsNullOrWhiteSpace(prevId)?activeTemplate:prevId):prevName,activeTemplate);
    }else{
     settings.Profile=ProfileCatalog.BuiltIn.Default;
     SaveSettings();
     idx=profiles.FindIndex(p=>p.SelectionId==settings.Profile);
    }
   }
   profileSelect.SetSelectedSilently(idx<0?0:idx);
   bool curChanged=!string.Equals(Current?.Template,prevTmpl,StringComparison.OrdinalIgnoreCase)||
                   !(Current?.Servers??Array.Empty<string>()).SequenceEqual(prevSrvs,StringComparer.OrdinalIgnoreCase);
   if(curChanged)InvalidateNetworkEvidence();
   else lock(pings){pings.Clear();pingPending.Clear();}
   UpdateCustomProfilesRow();UpdateDetailsText();UpdateButtons();UpdatePrecisionProfile();MarkSelectedRow();
   Log(L.T("Список пользовательских DNS-профилей обновлён."));
  }
  partial void ConfirmResetSettingsForTests(bool bridgeActive,ref bool? decision);
  internal bool ResetSettingsToDefaults(){
   if(busy||benchRunning||elevatedBusy||updateInstalling||PatchBusyOrPreflight||IsDisposed)return false;
   bool bridgeActive=isActive||needsRestore||recoveryNeeded||altHostsActive;
   bool? decision=null;ConfirmResetSettingsForTests(bridgeActive,ref decision);
   if(decision==null){
    string msg=bridgeActive
     ?L.T("Мост сейчас активен — его работа и системные правила DNS не будут затронуты.\n\nСбросить только безопасные настройки интерфейса (язык, трей, уведомления, кэш замеров и браузер) к значениям по умолчанию? Сохранённое доверие к активному провайдеру, свои профили (custom-profiles.json), автозапуск и хранилище патчера сохранятся.")
     :L.T("Сбросить настройки программы, кэш замеров и сохранённое доверие к провайдерам к значениям по умолчанию?\n\nСвои профили (custom-profiles.json), автозапуск Windows и хранилище патчера не затрагиваются.");
    decision=CompactDialog.Confirm(this,L.T("Сброс настроек"),msg,L.En?"Reset":"Сбросить",L.En?"Cancel":"Отмена",danger:true,defaultNo:true);
   }
   if(decision!=true)return false;
   string keepProfile=bridgeActive?(profiles.FirstOrDefault(p=>!p.Retired&&string.Equals(p.Template,activeTemplate,StringComparison.OrdinalIgnoreCase))?.SelectionId??settings.Profile):null;
   settings.ResetToDefaults(preserveActiveBridgeScope:bridgeActive,preserveProfile:keepProfile);
   if(windowSession.Interactive){
    AppSettings.ClearLocalUserCache(AppSettings.UserDataDir);
    if(!bridgeActive)ConnectionTrust.Revoke();
   }
   SaveSettings();
   tgCloseTray.Checked=settings.CloseToTray;
   tgQuiet.Checked=settings.StartHidden;
   tgNotify.Checked=settings.Notify;
   tgAnimations.Checked=settings.AnimationsEnabled;
   Motion.SetUserEnabled(settings.AnimationsEnabled);
   tgFailover.Checked=settings.AutoFailover;
   tgAutoUpdate.Checked=settings.AutoCheckUpdates;
   updateChannelSel.SelectedIndex=settings.UpdateChannel==UpdateChecker.ChannelBeta?1:0;
   CancelPendingUpdateCheck();
   dismissedUpdateVersion="";lastConfirmedUpdate=null;
   updateState=new UpdateCheckResult{State=UpdateState.NotChecked,CurrentVersion=AppInfo.Version,Channel=settings.UpdateChannel};
   nav.UpdateAvailable=false;
   if(!bridgeActive){
    SetScope(BridgeScope.Core|BridgeScope.Ide|BridgeScope.Cli);
    int defIdx=profiles.FindIndex(p=>p.SelectionId==ProfileCatalog.BuiltIn.Default);
    profileSelect.SetSelectedSilently(defIdx<0?0:defIdx);
   }
   lastBench=null;lastBenchStale=false;benchHistory.Clear();
   foreach(var r in benchRows){r.Result=null;r.Stale=false;r.Note=null;}
   bench.Invalidate();
   BenchStatus(()=>L.T("Замер ничего не меняет в системе: только DoH-запросы и проверка TLS."));
   offer=null;speed=null;lock(pings){pings.Clear();}
   CancelPatchBackgroundScan();
   patchStatuses.Clear();patchSummaries.Clear();patchViewedCopies.Clear();patchScanned=false;
   PatchScanner.InvalidateScanCache();
   langSel.SelectedIndex=settings.Language=="en"?1:0;
   ApplyLanguage(settings.Language=="en");
   RenderPatchTarget();
   if(bridgeActive&&!string.IsNullOrEmpty(activeTemplate)&&profiles.All(p=>!string.Equals(p.Template,activeTemplate,StringComparison.OrdinalIgnoreCase))){
    int ret=AddRetiredItem(string.IsNullOrWhiteSpace(keepProfile)?activeTemplate:keepProfile,activeTemplate);
    profileSelect.SetSelectedSilently(ret);
   }
   UpdateBrowserRow();UpdateDetailsText();UpdateButtons();UpdatePrecisionProfile();
   Log(bridgeActive?"Настройки интерфейса сброшены по умолчанию (активный мост сохранён)":"Настройки сброшены по умолчанию");
   return true;
  }
  void OnLanguageSelected(){
   string want=langSel.SelectedIndex==1?"en":"ru";
   if(settings.Language==want)return;
   if(busy||benchRunning||updateInstalling||PatchBusyOrPreflight){langSel.SelectedIndex=L.En?1:0;return;}
   settings.Language=want;SaveSettings();
   ApplyLanguage(want=="en");
  }
  void OnUpdateChannelSelected(){
   string want=updateChannelSel.SelectedIndex==1?UpdateChecker.ChannelBeta:UpdateChecker.ChannelStable;
   if(settings.UpdateChannel==want)return;
   if(busy||benchRunning||updateInstalling||PatchBusyOrPreflight){
    updateChannelSel.SelectedIndex=settings.UpdateChannel==UpdateChecker.ChannelBeta?1:0;
    return;
   }
   settings.Channel=want;
   settings.ClearUpdateCache();
   CancelPendingUpdateCheck();
   dismissedUpdateVersion="";
   lastConfirmedUpdate=null;
   updateState=new UpdateCheckResult{State=UpdateState.NotChecked,CurrentVersion=AppInfo.Version,Channel=want};
   nav.UpdateAvailable=false;
   SaveSettings();
   RenderUpdateState();
   if(IsHandleCreated)FitServiceViewport();else LayoutInfo();
   if(windowSession.Interactive)_=RunUpdateCheckAsync(isManual:true);
  }
  internal void ApplyLanguage(bool en){
   bool keepLangFocus=langSel.Focused;
   L.En=en;
   if(!string.IsNullOrWhiteSpace(lastInstruction))lastInstruction=Recovery.BuildInstruction(ReadRecoveryJournal())??lastInstruction;
   SuspendLayout();
   try{
    SwapTexts(this,en);
    settingsTip.SetToolTip(tgAnimations,L.T("Плавные переходы окон, меню, вкладок и статусов"));
    settingsTip.SetToolTip(tgFailover,L.T("Только предложение, без переключения"));
    settingsTip.SetToolTip(tgAutoUpdate,L.T("При запуске и каждые 6 часов на GitHub"));
    string chTip=L.T("Стабильный канал — только проверенные релизы; Бета — ранние тестовые сборки");
    settingsTip.SetToolTip(updateChannelRow,chTip);
    settingsTip.SetToolTip(updateChannelSel,chTip);
    updateChannelSel.AccessibleName=L.T("Канал обновлений");
    settingsTip.SetToolTip(tgElevated,elevatedInfo?.State==ElevatedStartupState.Stale?L.T("Запускаемая при входе копия в Program Files не совпадает с текущей версией. Включите переключатель для обновления с UAC."):"");
    profileCaption.Text=L.En?"DNS profile":"DNS-профиль";scopeCaption.Text=ScopeNote;scopeSel.AccessibleDescription=ScopeNote;
    BuildProfiles();int pi=profiles.FindIndex(x=>x.SelectionId==settings.Profile);profileSelect.SetSelectedSilently(pi<0?0:pi);
    scopeSel.Items=ScopeItems();
    nav.AccessibleName=L.T(NavBar.Labels[nav.Selected]);
    scopeSel.Tips=ScopeTips();
    if(titleFn!=null)statusLabel.Text=titleFn();
    if(benchFn!=null)benchStatus.Text=benchFn();
    RelabelInfoPage();RelabelLogsPanel();RelabelDiagnosticView();
    UpdateDetailsText();UpdateButtons();UpdateAutostartNote();UpdateBrowserRow();UpdateCustomProfilesRow();RelabelPatchPage();
    LayoutSettings();FitServiceViewport();
    if(lastBench!=null)ApplyBenchResults(lastBench);
    if(trayOpen!=null){trayOpen.Text=L.T("Открыть окно");trayFix.Text=L.T("Починить мост");trayExit.Text=L.T("Выход");}
    if(detailsPanel!=null&&detailsPanel.Visible)ShowDetails(detailsProfile,detailsExtra);
    if(browserPanel!=null&&browserPanel.Visible)RelabelBrowserPanel();
   }finally{ResumeLayout(true);}
   if(keepLangFocus&&langSel.CanFocus)langSel.Focus();
   Invalidate(true);
  }
  static void SwapTexts(Control root,bool en){
   foreach(Control c in root.Controls){
    switch(c){
     case PillButton b:b.Text=L.Swap(b.Text,en);break;
     case ToggleRow t:t.Text=L.Swap(t.Text,en);t.Subtitle=L.Swap(t.Subtitle,en);break;
     case LinkRow r:r.Text=L.Swap(r.Text,en);r.Subtitle=L.Swap(r.Subtitle,en);break;
     case Segmented s:s.Items=s.Items.Select(x=>L.Swap(x,en)).ToArray();s.Tips=s.Tips.Select(x=>L.Swap(x,en)).ToArray();break;
     case ServicePicker:break;   // the picker is relabelled by ApplyLanguage (the browser's own name stays)
     case UpdateBanner:break;    // the update banner is relabelled by RelabelInfoPage -> RenderUpdateState
     case Label l:l.Text=L.Swap(l.Text,en);break;
    }
    if(c.HasChildren)SwapTexts(c,en);
   }
  }
  string AutostartExe=>!string.IsNullOrWhiteSpace(settings.AutostartPath)&&File.Exists(settings.AutostartPath)?settings.AutostartPath:Environment.ProcessPath;
  partial void PickAutostartFileForTests(ref bool handled,ref string path);
  void ChooseAutostartFile(){
   bool handled=false;string path=null;PickAutostartFileForTests(ref handled,ref path);
   if(!handled){
    using var dlg=new OpenFileDialog{Title=L.T("Файл автозапуска"),Filter=L.T("Программа")+" (*.exe)|*.exe",CheckFileExists=true,RestoreDirectory=true};
    try{var cur=AutostartHelper.CurrentTarget()??AutostartExe;dlg.InitialDirectory=Path.GetDirectoryName(cur);dlg.FileName=Path.GetFileName(cur);}catch{}
    if(dlg.ShowDialog(this)!=DialogResult.OK)return;
    path=dlg.FileName;
   }
   if(string.IsNullOrWhiteSpace(path)||!File.Exists(path))return;
   if(!AutostartHelper.SetEnabled(true,path)){Tell(L.T("Не удалось обновить запись автозапуска в реестре."));return;}
   settings.AutostartPath=AutostartHelper.SamePath(path,Environment.ProcessPath??"")?"":path;
   if(!string.IsNullOrEmpty(settings.PreviousCopy)&&AutostartHelper.SamePath(settings.PreviousCopy,path))settings.PreviousCopy="";
   SaveSettings();Log("Автозапуск: "+path);
   autostartUpdating=true;tgAutostart.Checked=true;autostartUpdating=false;
   UpdateAutostartNote();
  }
  bool dualAutostartWarned;
  void UpdateAutostartNote(){
   string target=AutostartHelper.CurrentTarget();
   if(elevatedInfo!=null&&elevatedInfo.State==ElevatedStartupState.On&&!elevatedBusy&&target!=null){
    if(AutostartHelper.RemoveOwnedRunEntry(out string cleanedRun)){
     Log("Удалена дублирующая запись автозапуска (Run): "+cleanedRun);
     target=AutostartHelper.CurrentTarget();
    }
   }
   autostartRow.Subtitle=target==null||!windowSession.Interactive?L.T("Не задан: нажмите, чтобы выбрать .exe"):target;
   bool elevatedActive=elevatedInfo!=null&&(elevatedInfo.State==ElevatedStartupState.On||elevatedInfo.State==ElevatedStartupState.Stale);
   bool dual=elevatedActive&&target!=null;
   bool other=target!=null&&!AutostartHelper.SamePath(target,AutostartExe??"");
   tgAutostart.Subtitle=(dual||other)?L.T("Требуется восстановление"):"";
   tgAutostart.SubtitleColor=(dual||other)?Theme.Amber:Theme.Muted;
   if(settingsTip!=null){
    settingsTip.SetToolTip(tgAutostart,dual?L.T("Найдена лишняя запись автозапуска (Run) при задаче администратора"):other?L.T("Запись автозапуска указывает на другую программу или недоступна. Нажмите, чтобы обновить запись на текущую копию AGDNS."):"");
   }
   if(dual&&!dualAutostartWarned){dualAutostartWarned=true;Log("Внимание: обнаружены одновременно запись Run ("+target+") и задача планировщика администратора.");}
   else if(!dual)dualAutostartWarned=false;
   tgQuiet.Enabled=!busy&&!elevatedBusy&&tgAutostart.Checked;
   if(!string.IsNullOrEmpty(settings.PreviousCopy)&&(!File.Exists(settings.PreviousCopy)||AutostartHelper.SamePath(settings.PreviousCopy,Environment.ProcessPath??""))){settings.PreviousCopy="";SaveSettings();}
   prevCopy.Visible=false;prevDelete.Visible=false;tgAutostart.Divider=true;
   LayoutSettings();
  }
  void LayoutSettings(){
   if(settingsCardA==null||settingsLayingOut)return;
   settingsLayingOut=true;
   try{
    var page=pages[TabSettings];
    int savedY=-page.AutoScrollPosition.Y;
    if(page.AutoScrollMinSize!=Size.Empty)page.AutoScrollMinSize=Size.Empty;
    int need=LayoutSettingsCore();
    if(need>page.ClientSize.Height){
     page.AutoScrollMinSize=new Size(0,need);
     if(savedY>0)page.AutoScrollPosition=new Point(0,savedY);
     LayoutSettingsCore();
    }
   }finally{settingsLayingOut=false;}
  }
  int LayoutSettingsCore(){
   float s=LayoutScale;int R(int v)=>(int)Math.Round(v*s);
   var page=pages[TabSettings];
   int availW=Math.Max(R(220),page.ClientSize.Width),margin=R(Theme.ContentInset),inPad=R(12);
   int cardW=Math.Max(1,availW-2*margin),iwPx=Math.Max(1,cardW-2*inPad);
   int scroll=page.AutoScrollPosition.Y;
   int RowH(Control row,string title,string sub,int textAvailW){
    int baseH=R(29);
    if(string.IsNullOrEmpty(sub))return baseH;
    using var sf=Theme.PaintFont(7.5f,s);
    int titleH=TextRenderer.MeasureText(string.IsNullOrEmpty(title)?"Ag":title,row.Font,Size.Empty,TextFormatFlags.SingleLine|TextFormatFlags.NoPadding).Height;
    int subH=TextRenderer.MeasureText("Ag",sf,Size.Empty,TextFormatFlags.SingleLine|TextFormatFlags.NoPadding).Height;
    return Math.Max(R(34),titleH+subH+R(5));
   }

   int yA=R(8);
   var capA=settingsCardA.Controls.OfType<Label>().FirstOrDefault();
   if(capA!=null)capA.Bounds=new Rectangle(inPad,yA,iwPx,R(14));
   yA+=R(17);
   int togTextW=Math.Max(1,iwPx-R(72));
   int hAuto=RowH(tgAutostart,tgAutostart.Text,tgAutostart.Subtitle,togTextW);
   tgAutostart.Bounds=new Rectangle(inPad,yA,iwPx,hAuto);yA+=hAuto;
   int hElev=RowH(tgElevated,tgElevated.Text,tgElevated.Subtitle,togTextW);
   tgElevated.Bounds=new Rectangle(inPad,yA,iwPx,hElev);yA+=hElev;
   int hQuiet=RowH(tgQuiet,tgQuiet.Text,tgQuiet.Subtitle,togTextW);
   tgQuiet.Bounds=new Rectangle(inPad,yA,iwPx,hQuiet);yA+=hQuiet;
   int hTray=RowH(tgCloseTray,tgCloseTray.Text,tgCloseTray.Subtitle,togTextW);
   tgCloseTray.Bounds=new Rectangle(inPad,yA,iwPx,hTray);yA+=hTray;
   int hNotify=RowH(tgNotify,tgNotify.Text,tgNotify.Subtitle,togTextW);
   tgNotify.Bounds=new Rectangle(inPad,yA,iwPx,hNotify);yA+=hNotify;
   int cardAH=yA+R(5);
   settingsCardA.Bounds=new Rectangle(margin,R(4)+scroll,cardW,cardAH);

   int yB=R(8);
   var capB=settingsCardB.Controls.OfType<Label>().FirstOrDefault();
   if(capB!=null)capB.Bounds=new Rectangle(inPad,yB,iwPx,R(14));
   yB+=R(17);
   int langW=Math.Min(R(142),Math.Max(R(110),iwPx/2));
   int langRowW=Math.Max(1,iwPx-langW-R(8));
   int hLang=Math.Max(R(30),RowH(langRow,langRow.Text,langRow.Subtitle,langRowW-R(26)));
   langRow.Bounds=new Rectangle(inPad,yB,langRowW,hLang);
   langSel.Bounds=new Rectangle(inPad+iwPx-langW,yB+(hLang-R(26))/2,langW,R(26));
   yB+=hLang;
   int hAnim=RowH(tgAnimations,tgAnimations.Text,tgAnimations.Subtitle,togTextW);
   tgAnimations.Bounds=new Rectangle(inPad,yB,iwPx,hAnim);yB+=hAnim;
   int hBrowser=R(29);
   browserRow.Bounds=new Rectangle(inPad,yB,iwPx,hBrowser);yB+=hBrowser;
   int hCustom=R(29);
   customProfilesRow.Bounds=new Rectangle(inPad,yB,iwPx,hCustom);yB+=hCustom;
   int hFail=RowH(tgFailover,tgFailover.Text,tgFailover.Subtitle,togTextW);
   tgFailover.Bounds=new Rectangle(inPad,yB,iwPx,hFail);yB+=hFail;
   int hUpd=RowH(tgAutoUpdate,tgAutoUpdate.Text,tgAutoUpdate.Subtitle,togTextW);
   tgAutoUpdate.Bounds=new Rectangle(inPad,yB,iwPx,hUpd);yB+=hUpd;
   int chW=Math.Min(R(142),Math.Max(R(110),iwPx/2));
   int chRowW=Math.Max(1,iwPx-chW-R(8));
   int hChan=Math.Max(R(30),RowH(updateChannelRow,updateChannelRow.Text,updateChannelRow.Subtitle,chRowW-R(26)));
   updateChannelRow.Bounds=new Rectangle(inPad,yB,chRowW,hChan);
   updateChannelSel.Bounds=new Rectangle(inPad+iwPx-chW,yB+(hChan-R(26))/2,chW,R(26));
   yB+=hChan;
   int hReset=R(29);
   resetSettingsRow.Bounds=new Rectangle(inPad,yB,iwPx,hReset);yB+=hReset;
   int cardBH=yB+R(5);
   settingsCardB.Bounds=new Rectangle(margin,R(4)+cardAH+R(8)+scroll,cardW,cardBH);

   return settingsCardB.Bottom-scroll+R(4);
  }
  partial void ConfirmPreviousCopyForTests(string path,ref bool? decision);
  bool ConfirmPreviousCopy(string path){
   bool? decision=null;ConfirmPreviousCopyForTests(path,ref decision);
   return decision??CompactDialog.Confirm(this,L.T("Прежняя копия"),L.T("Удалить файл прежней копии?\n")+path+L.T("\n\nУдалится только этот файл программы, больше ничего."),L.En?"Delete":"Удалить",L.En?"Cancel":"Отмена",danger:true,defaultNo:true);
  }
  partial void NoticeForTests(string text,ref bool handled);
  void Tell(string text){bool handled=false;NoticeForTests(text,ref handled);if(!handled)CompactDialog.Alert(this,Text,text);}
  partial void RunningProbeForTests(ref Func<string,bool> probe);
  partial void InitializeElevatedBackendForTests();
  partial void OverrideElevatedBackendForTests(ref IElevatedStartupBackend backend);
  IElevatedStartupBackend StartupBackend{get{var backend=elevatedBackend;OverrideElevatedBackendForTests(ref backend);return backend;}}
  bool ElevatedUiAvailable=>!IsDisposed&&!Disposing&&!exiting;
  bool ElevatedUiCurrent(int revision)=>ElevatedUiAvailable&&revision==elevatedRevision;
  static bool UnderInstallDir(string path){try{return path!=null&&Path.GetFullPath(path).StartsWith(Path.GetFullPath(ElevatedStartup.InstallDir)+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase);}catch{return false;}}
  internal static string ElevatedMessage(int code)=>code switch{
   ElevatedStartup.Cancelled=>L.T("Операция автозапуска отменена."),
   StartupProtocol.Pending=>L.T("Предыдущая операция автозапуска ещё не завершена. Повторный запуск временно запрещён."),
   StartupProtocol.Unconfirmed=>L.T("Результат операции автозапуска не подтверждён. Повторный запуск запрещён до подтверждения завершения."),
   StartupProtocol.Expired=>L.T("Срок подтверждения операции автозапуска истёк."),
   ElevatedStartup.AccountMismatch=>L.T("Подтвердите запрос Windows от той же учётной записи, под которой открыта программа."),
   ElevatedStartup.CopyFailed=>L.T("Не удалось подготовить защищённую копию программы (возможно, она запущена): закройте её и повторите."),
   ElevatedStartup.UnsafeFolder=>L.T("Папка защищённой копии доступна обычным пользователям: задача не создана."),
   ElevatedStartup.TaskFailed or ElevatedStartup.VerifyFailed=>L.T("Не удалось подтвердить изменение задачи входа. Проверьте текущее состояние автозапуска."),
   _=>L.T("Не удалось изменить автозапуск с правами администратора.")};
  Task elevatedQueryTask;
  void RefreshElevatedStartup(){if(StartupBackend!=null)elevatedQueryTask=RefreshElevatedStartupAsync();}
  async Task RefreshElevatedStartupAsync(){
   var backend=StartupBackend;if(backend==null||elevatedBusy||!ElevatedUiAvailable)return;int revision=++elevatedRevision;
   try{var info=await backend.QueryAsync(lifeCts.Token);if(ElevatedUiCurrent(revision)&&!elevatedBusy)ApplyElevatedInfo(info);}catch{if(ElevatedUiCurrent(revision)&&!elevatedBusy)ApplyElevatedInfo(new ElevatedStartupInfo(ElevatedStartupState.Unknown,null,"QUERY_FAILED"));}
  }
  bool staleElevatedNotified;
  internal void ApplyElevatedInfo(ElevatedStartupInfo info){
   elevatedInfo=info;elevatedUpdating=true;
   try{
    tgElevated.Checked=info.State==ElevatedStartupState.On;
    tgElevated.Subtitle=info.State switch{
     ElevatedStartupState.Stale=>L.T("Копия устарела: включите, чтобы обновить"),
     ElevatedStartupState.Unknown=>info.Detail=="STARTUP_OPERATION_UNCONFIRMED"?L.T("Предыдущая операция автозапуска не подтверждена"):L.T("Не удалось проверить задачу"),
     _=>""};
    tgElevated.SubtitleColor=info.State==ElevatedStartupState.Stale||info.State==ElevatedStartupState.Unknown?Theme.Amber:Theme.Muted;
    if(info.State==ElevatedStartupState.On||info.State==ElevatedStartupState.Stale){autostartUpdating=true;try{tgAutostart.Checked=true;}finally{autostartUpdating=false;}}
   }finally{elevatedUpdating=false;}
   if(settingsTip!=null)settingsTip.SetToolTip(tgElevated,info.State==ElevatedStartupState.Stale?L.T("Запускаемая при входе копия в Program Files не совпадает с текущей версией. Включите переключатель для обновления с UAC."):"");
   if(info.State==ElevatedStartupState.Stale){
    bool alreadyNotifiedVersion=string.Equals(settings.StaleElevatedNotifiedVersion,AppInfo.Version,StringComparison.OrdinalIgnoreCase);
    if(!staleElevatedNotified&&!alreadyNotifiedVersion){
     staleElevatedNotified=true;
     settings.StaleElevatedNotifiedVersion=AppInfo.Version;
     if(windowSession.Interactive)SaveSettings();
     Log(L.T("Копия автозапуска в Program Files устарела относительно текущей версии; включите «Запуск от имени администратора» в Настройках для обновления."));
     if(windowSession.Interactive&&settings.Notify&&tray!=null)try{tray.ShowBalloonTip(4000,"AGDNS",L.T("Копия автозапуска устарела. Включите «Запуск от имени администратора» в Настройках, чтобы обновить её."),ToolTipIcon.Warning);}catch{}
    }
   }else{
    staleElevatedNotified=false;
    if(!string.IsNullOrEmpty(settings.StaleElevatedNotifiedVersion)){settings.StaleElevatedNotifiedVersion="";if(windowSession.Interactive)SaveSettings();}
   }
   tgQuiet.Enabled=!busy&&!elevatedBusy&&tgAutostart.Checked;
   UpdateAutostartNote();
  }
  void OnElevatedToggled(){
   if(elevatedUpdating||!ElevatedUiAvailable)return;
   if(StartupBackend==null||busy||elevatedBusy){elevatedUpdating=true;try{tgElevated.Checked=elevatedInfo?.State==ElevatedStartupState.On;}finally{elevatedUpdating=false;}return;}
   _=SwitchElevatedAsync(tgElevated.Checked,false);
  }
  internal async Task SwitchElevatedAsync(bool want,bool fromAutostartOff){
   var backend=StartupBackend;if(backend==null||elevatedBusy||!ElevatedUiAvailable)return;
   int revision=++elevatedRevision;elevatedBusy=true;
   try{
    tgElevated.Subtitle=L.T("Требуется подтверждение прав администратора (UAC)");
    tgElevated.SubtitleColor=Theme.Muted;
    LayoutSettings();
    UpdateButtons();int code;
    try{code=backend is IStartupChangeBackend protocol?await protocol.ChangeAsync(want,fromAutostartOff,lifeCts.Token):want?await backend.EnableAsync(lifeCts.Token):await backend.DisableAsync(lifeCts.Token);}catch(Exception ex){if(ElevatedUiAvailable)Log("Автозапуск с правами администратора: "+ex.GetType().Name);code=ElevatedStartup.Failed;}
    if(code==ElevatedStartup.Ok){
     if(want){if(backend is not IStartupChangeBackend)AutostartHelper.DisableOwnedOrAbsent();if(ElevatedUiAvailable)Log("Автозапуск с правами администратора включён (защищённая копия)");}   // the task replaces the plain entry: both would start two copies
     else if(fromAutostartOff){if(backend is not IStartupChangeBackend)AutostartHelper.DisableOwnedOrAbsent();if(ElevatedUiAvailable)Log("Автозапуск выключен (задача удалена)");}
     else if(!UnderInstallDir(Environment.ProcessPath)){if(backend is not IStartupChangeBackend)AutostartHelper.EnableForCurrent(Environment.ProcessPath,out _);if(ElevatedUiAvailable)Log("Задача администратора удалена; обычный автозапуск восстановлен");}
     else if(ElevatedUiAvailable)Log("Задача администратора удалена");
    }else{
     if(ElevatedUiAvailable){LogEvent(ElevatedMessage(code),"Изменение автозапуска с правами администратора не подтверждено, код "+code,"WARN");Tell(ElevatedMessage(code));}
    }
    if(!ElevatedUiCurrent(revision))return;
    try{var info=await backend.QueryAsync(default);if(ElevatedUiCurrent(revision))ApplyElevatedInfo(info);}catch{if(ElevatedUiCurrent(revision))ApplyElevatedInfo(new ElevatedStartupInfo(ElevatedStartupState.Unknown,null,"QUERY_FAILED"));}
    if(!ElevatedUiCurrent(revision))return;
    if(code!=ElevatedStartup.Ok&&(code==ElevatedStartup.Cancelled||code==ElevatedStartup.AccountMismatch||code==ElevatedStartup.NotAdmin)&&elevatedInfo?.State==ElevatedStartupState.Off){
     tgElevated.Subtitle=L.T("Нужны права администратора (UAC)");tgElevated.SubtitleColor=Theme.Amber;LayoutSettings();
    }else if((code==StartupProtocol.Unconfirmed||code==StartupProtocol.Pending)&&elevatedInfo?.State==ElevatedStartupState.Unknown){
     tgElevated.Subtitle=L.T("Предыдущая операция автозапуска не подтверждена");tgElevated.SubtitleColor=Theme.Amber;LayoutSettings();
    }
    if(code==ElevatedStartup.Ok&&!want){autostartUpdating=true;try{tgAutostart.Checked=AutostartHelper.IsEnabled(AutostartExe);}finally{autostartUpdating=false;}}
    UpdateAutostartNote();
   }finally{elevatedBusy=false;if(ElevatedUiAvailable)UpdateButtons();}
  }
  async void OnAutostartToggled(){
   if(autostartUpdating)return;
   bool want=tgAutostart.Checked;
   if(windowSession.Interactive&&StartupBackend!=null&&elevatedInfo==null){
    var pending=elevatedQueryTask??RefreshElevatedStartupAsync();
    try{await pending;}catch{}
    if(!ElevatedUiAvailable||elevatedBusy)return;
    autostartUpdating=true;try{tgAutostart.Checked=want;}finally{autostartUpdating=false;}
   }
   if(!want&&elevatedInfo!=null&&(elevatedInfo.State==ElevatedStartupState.On||elevatedInfo.State==ElevatedStartupState.Stale)){_=SwitchElevatedAsync(false,true);return;}
   if(want&&elevatedInfo!=null&&elevatedInfo.State==ElevatedStartupState.On){
    autostartUpdating=true;try{tgAutostart.Checked=true;}finally{autostartUpdating=false;}
    UpdateAutostartNote();return;
   }
   try{
    if(want){
     string exe=AutostartExe;
     if(!AutostartHelper.EnableForCurrent(exe,out string previous))throw new InvalidOperationException(L.T("Не удалось обновить запись автозапуска в реестре."));
     if(previous!=null){settings.PreviousCopy=previous;SaveSettings();Log("Автозапуск переведён на эту копию: "+exe+"; прежняя: "+previous);}
     else Log("Автозапуск включён: "+exe);
    }else{
     if(!AutostartHelper.SetEnabled(false))throw new InvalidOperationException(L.T("Не удалось обновить запись автозапуска в реестре."));
     Log("Автозапуск выключен");
    }
    UpdateAutostartNote();
   }catch(Exception ex){CompactDialog.Alert(this,Text,L.T("Автозапуск не изменён: ")+ex.Message,danger:true);autostartUpdating=true;tgAutostart.Checked=!want;autostartUpdating=false;}
  }
  void OnDeletePreviousCopy(){
   string path=settings.PreviousCopy;if(string.IsNullOrEmpty(path))return;
   if(!ConfirmPreviousCopy(path))return;
   Func<string,bool> probe=null;RunningProbeForTests(ref probe);
   var r=AutostartHelper.RemovePreviousCopy(path,Environment.ProcessPath,probe);
   switch(r){
    case AutostartHelper.CopyRemoval.Removed:Log("Прежняя копия удалена: "+path);settings.PreviousCopy="";SaveSettings();break;
    case AutostartHelper.CopyRemoval.AlreadyGone:settings.PreviousCopy="";SaveSettings();break;
    case AutostartHelper.CopyRemoval.Running:Tell(L.T("Прежняя копия сейчас запущена. Закройте её и повторите."));break;
    case AutostartHelper.CopyRemoval.NotOurs:Tell(L.T("Это не файл этой программы: ничего не удалено."));settings.PreviousCopy="";SaveSettings();break;
    case AutostartHelper.CopyRemoval.ThisCopy:settings.PreviousCopy="";SaveSettings();break;
    default:Tell(L.T("Не удалось удалить файл: ")+path);break;
   }
   UpdateAutostartNote();
  }
  bool SaveSettings(bool retainForSession=true){
   bool ok=settings.Save();if(!ok&&!IsDisposed){string message=L.En?"Settings were not saved. Check folder access and retry.":"Настройки не сохранены. Проверьте доступ к папке и повторите.";
    if(retainForSession)message+=L.En?" Changes apply to this session only.":" Изменения действуют только в этом сеансе.";
    Log(message+" ("+settings.LastSaveError+")");
    if(windowSession.Interactive)CompactDialog.Alert(this,Text,message,danger:true);
   }
   return ok;
  }
 }
}
