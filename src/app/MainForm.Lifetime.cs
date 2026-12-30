using System;
using System.Drawing;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 public sealed partial class MainForm {
  const int DwmCloak=13; // DWMWA_CLOAK
  const uint RedrawFirstFrame=0x0001|0x0004|0x0080|0x0100; // RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW
  [DllImport("user32.dll")]static extern bool RedrawWindow(IntPtr hwnd,IntPtr updateRect,IntPtr updateRegion,uint flags);
  [DllImport("user32.dll")]static extern bool SetForegroundWindow(IntPtr hwnd);
  [DllImport("dwmapi.dll")]static extern int DwmFlush();
  bool firstFramePublished,firstFrameCloaked;
  System.Windows.Forms.Timer startupTimer,trayClickTimer;
  partial void LifetimeInteractiveForTests(ref bool? value);
  partial void LifetimeAlertForTests(string message,ref bool handled);
  partial void LifetimeConfirmForTests(string message,ref bool? decision);
  bool LifetimeInteractive{get{bool? value=null;LifetimeInteractiveForTests(ref value);return value??windowSession.Interactive;}}
  void LifetimeAlert(string message){bool handled=false;LifetimeAlertForTests(message,ref handled);if(!handled)CompactDialog.Alert(this,Text,message,danger:true);}
  bool LifetimeConfirm(string message){bool? decision=null;LifetimeConfirmForTests(message,ref decision);return decision??CompactDialog.Confirm(this,Text,message,L.En?"Yes":"Да",L.En?"No":"Нет",danger:true,defaultNo:true);}
  protected override bool ShowWithoutActivation=>windowSession?.ShowWithoutActivation??false;
  void InitTray(bool visible=true){
   var menu=new ContextMenuStrip();
   Theme.StyleContextMenu(menu);
   var pad=new Padding(4,5,4,5);
   var open=trayOpen=new ToolStripMenuItem(L.T("Открыть окно")){ForeColor=Theme.Text,Padding=pad};open.Click+=(_,__)=>ShowWindow();
   trayStatus=new ToolStripMenuItem(L.T("Мост: проверяю…")){Enabled=false,ForeColor=Theme.Muted,Padding=pad};
   trayToggle=new ToolStripMenuItem(L.T("Подключить мост")){ForeColor=Theme.Text,Padding=pad};trayToggle.Click+=async(_,__)=>{try{if(!busy&&known){if(altHostsActive&&!needsRestore){await RollbackConflictsFromUiAsync();return;}if(HasBlockingPolicyConflict){ShowWindow();await RefreshStatus(conflictCheck:true);if(!IsDisposed&&!busy&&HasBlockingPolicyConflict)OpenBridgeDetails(false);return;}if(HasPendingScopeChange){ShowWindow();await Mutate("enable");}else await Mutate(needsRestore?"restore":"enable");}}catch(Exception e){Log("Ошибка: "+e.Message);}};
   trayFix=new ToolStripMenuItem(L.T("Починить мост")){ForeColor=Theme.Amber,Padding=pad,Visible=false};trayFix.Click+=async(_,__)=>{try{if(!busy&&known&&health!=null&&health.CanFix)await Mutate("enable",true);}catch(Exception e){Log("Ошибка: "+e.Message);}};
   var exit=trayExit=new ToolStripMenuItem(L.T("Выход")){ForeColor=Theme.Text,Padding=pad};exit.Click+=(_,__)=>{if(needsRestore)Log(L.T("Выход из программы: активные правила DNS сохраняются в Windows."));else if(altHostsActive)Log(L.T("Выход из программы: активные записи hosts (Альтернативный режим) сохраняются в Windows."));exiting=true;Close();};
   menu.Items.AddRange(new ToolStripItem[]{open,trayStatus,new ToolStripSeparator(),trayFix,trayToggle});
   AddServiceTray(menu);
   if(trayDoctor!=null)trayDoctor.Padding=pad;
   menu.Items.Add(new ToolStripSeparator());
   menu.Items.Add(exit);
   trayOff=new Icon(iconOff,SystemInformation.SmallIconSize);
   tray=new NotifyIcon{Icon=trayOff,Text="AGDNS",Visible=visible,ContextMenuStrip=menu};
   trayClickTimer=new System.Windows.Forms.Timer{Interval=Math.Max(150,SystemInformation.DoubleClickTime)};
   trayClickTimer.Tick+=(_,__)=>{
    trayClickTimer?.Stop();
    if(!IsDisposed&&!Disposing&&!exiting&&Visible&&WindowState!=FormWindowState.Minimized)Hide();
   };
   tray.MouseClick+=(_,e)=>{
    if(e.Button!=MouseButtons.Left)return;
    if(!Visible||WindowState==FormWindowState.Minimized){trayClickTimer?.Stop();ShowWindow();return;}
    if(trayClickTimer!=null){trayClickTimer.Stop();trayClickTimer.Interval=Math.Max(150,SystemInformation.DoubleClickTime);trayClickTimer.Start();}
   };
   tray.MouseDoubleClick+=(_,e)=>{if(e.Button==MouseButtons.Left){trayClickTimer?.Stop();ShowWindow();}};
   tray.BalloonTipClicked+=(_,__)=>{if(updateBalloonPending){updateBalloonPending=false;ShowWindow();if(updateState==null||!updateState.CanSelfUpdate)ShowUpdateDetailsDialog();}};
   tray.BalloonTipClosed+=(_,__)=>{updateBalloonPending=false;};
  }
  void ToggleWindow(){if(Visible&&WindowState!=FormWindowState.Minimized)Hide();else ShowWindow();}
  public void ShowWindow(){
   if(IsDisposed||Disposing)return;
   bool wasHiddenOrMinimized=!Visible||WindowState==FormWindowState.Minimized;
   if(WindowState==FormWindowState.Minimized)WindowState=FormWindowState.Normal;
   if(windowSession.Interactive&&!ShowWithoutActivation){
    var screens=Screen.AllScreens.Select(s=>s.WorkingArea).ToArray();
    if(screens.Length>0&&!TitleBarOnScreen(Bounds,screens)){
     var work=Screen.PrimaryScreen.WorkingArea;
     Location=new Point(work.Left+Math.Max(0,(work.Width-Width)/2),work.Top+Math.Max(0,(work.Height-Height)/2));
    }
   }
   bool wasHidden=!Visible;
   if(wasHidden){
    if(Motion.Enabled&&windowSession.Interactive&&!ShowWithoutActivation)Opacity=0;
    Show();
   }
   UpdateDetailsText();UpdateButtons();
   Activate();BringToFront();
   try{SetForegroundWindow(Handle);}catch{}
   if(wasHidden&&Opacity<1){
    if(!Motion.Enabled){Opacity=1;}
    else{
     long start=System.Diagnostics.Stopwatch.GetTimestamp();
     Motion.Run(()=>{
      if(IsDisposed||!Visible){if(!IsDisposed)Opacity=1;return false;}
      if(!Motion.Enabled){Opacity=1;return false;}
      float t=(float)((System.Diagnostics.Stopwatch.GetTimestamp()-start)*1000.0/System.Diagnostics.Stopwatch.Frequency/140.0);
      if(t>=1f){Opacity=1;return false;}
      Opacity=Motion.Ease(t);
      return true;
     });
    }
   }
   FlushDeferredLaunchEnvironmentNotice();
   if(wasHiddenOrMinimized&&windowSession.Interactive)_=CheckUpdatesPeriodicAsync();
  }
  internal static void Flash(PillButton b,string text,int ms=1400){
   var prev=b.Tag as Tuple<string,System.Windows.Forms.Timer>;string orig=prev?.Item1??b.Text;
   if(prev!=null){prev.Item2.Stop();prev.Item2.Dispose();}
   var t=new System.Windows.Forms.Timer{Interval=ms};b.Tag=Tuple.Create(orig,t);b.Text=text;
   t.Tick+=(_,__)=>{t.Stop();t.Dispose();if(b.IsDisposed)return;b.Tag=null;b.Text=L.Swap(L.Swap(orig,false),L.En);};t.Start();
  }
  public void RegisterShowEvent(EventWaitHandle evt){
   // A duplicate can signal before the form is constructed. Keep that signal queued until
   // there is a window handle to dispatch it to, including during start-to-tray.
   _=Handle;
   showRegistration?.Unregister(null);
   showRegistration=ThreadPool.RegisterWaitForSingleObject(evt,(_,__)=>{
    try{if(IsHandleCreated&&!IsDisposed)BeginInvoke(new Action(ShowWindow));}catch(Exception ex) when(ex is InvalidOperationException||ex is ObjectDisposedException){}
   },null,-1,false);
  }
  void Notify(string text){if(tray!=null&&settings.Notify&&!Visible){updateBalloonPending=false;try{tray.ShowBalloonTip(2500,"AGDNS",text,ToolTipIcon.Info);}catch{}}}
  protected override void SetVisibleCore(bool value){
   if(value&&hideOnStart){hideOnStart=false;if(!IsHandleCreated)CreateHandle();value=false;}
   base.SetVisibleCore(value);
  }
  protected override void OnHandleCreated(EventArgs e){
   base.OnHandleCreated(e);
   try{
    int one=1;
    // Let DWM compose the first complete native paint before showing the new window.
    if(windowSession?.Interactive==true&&!firstFramePublished)firstFrameCloaked=DwmSetWindowAttribute(Handle,DwmCloak,ref one,4)==0;
    WindowsCapabilities.ApplyDarkChrome(Handle,Theme.Bg,Theme.Text);
   }catch{}
  }
  protected override void OnPaint(PaintEventArgs e){
   base.OnPaint(e);
   if(!WindowsCapabilities.SupportsDwmBorderColor){
    using var pen=new Pen(Theme.Line,1f);
    e.Graphics.DrawRectangle(pen,0,0,ClientSize.Width-1,ClientSize.Height-1);
   }
  }
  void PublishFirstFrame(){
   firstFramePublished=true;
   if(!firstFrameCloaked||!IsHandleCreated)return;
   var hwnd=Handle;
   try{
    RedrawWindow(hwnd,IntPtr.Zero,IntPtr.Zero,RedrawFirstFrame);
    DwmFlush();
   }finally{
    int off=0;
    int result=DwmSetWindowAttribute(hwnd,DwmCloak,ref off,4);
    firstFrameCloaked=false;
    if(result==0&&Visible&&!ShowWithoutActivation)Activate();
   }
  }
  bool PatchWriteBusy=>patchBusyKind==PatchBusyKind.Applying||patchBusyKind==PatchBusyKind.Restoring;
  bool PatchReadBusy=>!PatchWriteBusy&&(patchBusyKind==PatchBusyKind.Scanning||patchBusyKind==PatchBusyKind.DryRun||patchBusyKind==PatchBusyKind.ClosingApps||patchPreflightActive||patchBgScanning);
  string pendingLaunchEnvAlert;
  void FlushDeferredLaunchEnvironmentNotice(){
   if(string.IsNullOrEmpty(pendingLaunchEnvAlert)||IsDisposed||!Visible||!windowSession.Interactive)return;
   string msg=pendingLaunchEnvAlert;
   pendingLaunchEnvAlert=null;
   try{BeginInvoke(new Action(()=>{if(!IsDisposed&&Visible)CompactDialog.Alert(this,Text,msg,danger:false);}));}catch{}
  }
  void ShowLaunchEnvironmentNotice(){
   try{
    var env=LaunchEnvironment.Inspect();
    string alertMsg=null;
    if(env.RunningFromArchiveTemp){
     LogEvent(L.T("Запуск из временной папки ZIP-архива"),"LaunchEnvironment: running from archive temp ("+Environment.ProcessPath+")","WARN");
     alertMsg=L.T("AGDNS запущен прямо из ZIP-архива без распаковки.\n\nРаспакуйте архив в постоянную локальную папку (например, в Документы или на Рабочий стол), иначе автозапуск и обновления не будут работать корректно.");
    }else if(env.RunningFromNetwork){
     LogEvent(L.T("Запуск с сетевого диска (UNC)"),"LaunchEnvironment: running from network path ("+Environment.ProcessPath+")","WARN");
     alertMsg=L.T("AGDNS запущен с сетевого диска или UNC-пути.\n\nДля надёжной работы UAC, DNS-моста и патчера скопируйте AGDNS.exe на локальный диск (например, в Документы или на Рабочий стол).");
    }else if(env.UserDataUnwritable){
     LogEvent(L.T("Папка данных пользователя недоступна для записи"),"LaunchEnvironment: user data directory unwritable ("+AppSettings.UserDataDir+")","WARN");
    }
    if(!string.IsNullOrEmpty(alertMsg)){
     if(Visible)CompactDialog.Alert(this,Text,alertMsg,danger:false);
     else pendingLaunchEnvAlert=alertMsg;
    }
   }catch{}
  }
  internal bool AbortedBusyOnClose{get;private set;}
  void OnFormClosing(object s,FormClosingEventArgs e){
   SaveWindowPosition(showAlert:e.CloseReason==CloseReason.UserClosing);
   if(PatchWriteBusy&&LifetimeInteractive&&e.CloseReason==CloseReason.UserClosing){
    e.Cancel=true;exiting=false;
    if(!Visible)ShowWindow();
    LifetimeAlert(L.T("Идёт запись или восстановление файла патча. Дождитесь завершения операции, чтобы избежать повреждения файла."));
    return;
   }
   if(LifetimeInteractive&&!exiting&&e.CloseReason==CloseReason.UserClosing&&settings.CloseToTray&&tray!=null){
    if(patchPreflightActive&&!PatchWriteBusy)patchCts?.Cancel();
    e.Cancel=true;Hide();
    if(!settings.TrayHintShown){settings.TrayHintShown=true;SaveSettings();try{tray.ShowBalloonTip(3000,"AGDNS",L.T("Программа осталась в трее. Выход — в меню значка."),ToolTipIcon.Info);}catch{}}
    return;
   }
   // Windows shutdown or log-off is never held by a dialog: the operation is cancelled and its journal is recovered on the next start.
   bool activeUpdate=updateInstalling&&!updateLaunching;
   if(busy||benchRunning||elevatedBusy||activeUpdate){
    if(LifetimeInteractive&&e.CloseReason==CloseReason.UserClosing){
     if(!Visible)ShowWindow();
     if(!LifetimeConfirm(L.T("Операция ещё идёт. Прервать её и закрыть программу?"))){e.Cancel=true;exiting=false;return;}
    }
    if(busy||elevatedBusy)AbortedBusyOnClose=true;
    reportCts?.Cancel();currentCts?.Cancel();benchCts?.Cancel();
    if(!updateLaunching)updateCts?.Cancel();
   }
   else if(reportRunning||doctorRunning){reportCts?.Cancel();doctorCts?.Cancel();}
   else if(!updateLaunching&&updateChecking){updateCts?.Cancel();}
   if(PatchWriteBusy)AbortedBusyOnClose=true;
   if(PatchReadBusy){patchCts?.Cancel();patchBgCts?.Cancel();}
   trayClickTimer?.Stop();
   try{betaSvc?.StopAll();}catch{}
  }
  void OnUserPreferenceChanged(object s,Microsoft.Win32.UserPreferenceChangedEventArgs e){
   Motion.Configure(windowSession.Interactive,settings.AnimationsEnabled);
   try{if(IsHandleCreated&&!IsDisposed)BeginInvoke(new Action(()=>{if(!IsDisposed){UpdateButtons();Invalidate(true);}}));}catch{}
  }
  void OnPowerModeChanged(object s,Microsoft.Win32.PowerModeChangedEventArgs e){
   if(e.Mode!=Microsoft.Win32.PowerModes.Resume||!windowSession.Interactive||IsDisposed||Disposing)return;
   _=Task.Run(async()=>{
    try{
     await Task.Delay(3000,lifeCts.Token).ConfigureAwait(false);
     if(!IsDisposed&&!Disposing&&IsHandleCreated)BeginInvoke(new Action(()=>{if(!IsDisposed&&!Disposing)_=CheckUpdatesPeriodicAsync();}));
    }catch{}
   });
  }
  protected override void Dispose(bool disposing){
   if(disposing){
    try{Microsoft.Win32.SystemEvents.UserPreferenceChanged-=OnUserPreferenceChanged;}catch{}
    try{Microsoft.Win32.SystemEvents.PowerModeChanged-=OnPowerModeChanged;}catch{}
    try{currentCts?.Cancel();currentCts?.Dispose();}catch(ObjectDisposedException){}
    try{benchCts?.Cancel();benchCts?.Dispose();}catch(ObjectDisposedException){}
    try{patchCts?.Cancel();patchCts?.Dispose();}catch(ObjectDisposedException){}
    try{patchBgCts?.Cancel();patchBgCts?.Dispose();}catch(ObjectDisposedException){}
    try{updateCts?.Cancel();updateCts?.Dispose();}catch(ObjectDisposedException){}
    try{reportCts?.Cancel();reportCts?.Dispose();}catch(ObjectDisposedException){}
    try{doctorCts?.Cancel();doctorCts?.Dispose();}catch(ObjectDisposedException){}
    try{lifeCts.Cancel();lifeCts.Dispose();}catch(ObjectDisposedException){}
    showRegistration?.Unregister(null);showRegistration=null;StopHealth();assistedBackend?.Dispose();if(betaSvc!=null){betaSvc.StateUpdated-=OnBetaServiceStateUpdated;betaSvc.Dispose();betaSvc=null;}
    currentCts=null;benchCts=null;patchCts=null;patchBgCts=null;updateCts=null;reportCts=null;doctorCts=null;trayClickTimer?.Stop();trayClickTimer?.Dispose();trayClickTimer=null;startupTimer?.Stop();startupTimer?.Dispose();startupTimer=null;updateTimer?.Stop();updateTimer?.Dispose();updateTimer=null;benchCooldownTimer?.Stop();benchCooldownTimer?.Dispose();benchCooldownTimer=null;benchTimer.Dispose();pingTimer?.Dispose();if(tray!=null){tray.Visible=false;var tm=tray.ContextMenuStrip;tray.ContextMenuStrip=null;tm?.Font?.Dispose();tm?.Dispose();tray.Dispose();}
    serviceBrowserIcon?.Dispose();serviceBrowserIcon=null;scopeSel.BrowserIcon=null;
    Icon=null;iconOn?.Dispose();iconOff?.Dispose();iconOn=iconOff=null;trayOff?.Dispose();foreach(var dot in trayDots.Values)dot.Dispose();trayDots.Clear();
   }
   base.Dispose(disposing);
   if(disposing){serviceFonts?.Dispose();serviceFonts=null;}
  }
  Control overlayFocusOrigin;
  bool AnyOverlayVisible=>(detailsPanel?.Visible==true)||(logsPanel?.Visible==true)||(changelogPanel?.Visible==true)||(diagnosticPanel?.Visible==true)||(browserPanel?.Visible==true);
  bool IsOverlayControl(Control c){
   for(var cur=c;cur!=null;cur=cur.Parent){
    if(cur==detailsPanel||cur==logsPanel||cur==changelogPanel||cur==diagnosticPanel||cur==browserPanel)return true;
   }
   return false;
  }
  void EnterOverlayFocus(Control initialFocus){
   if(overlayFocusOrigin==null&&ActiveControl!=null&&!IsOverlayControl(ActiveControl))overlayFocusOrigin=ActiveControl;
   if(pages!=null)foreach(var p in pages)if(p!=null)p.Enabled=false;
   if(updateBanner!=null&&updateBanner.Visible)updateBanner.Visible=false;
   if(initialFocus!=null&&initialFocus.CanFocus)initialFocus.Focus();
  }
  void LeaveOverlayFocus(){
   if(AnyOverlayVisible)return;
   if(pages!=null)foreach(var p in pages)if(p!=null)p.Enabled=true;
   if(IsHandleCreated)FitServiceViewport(allTabs:false);
   var target=overlayFocusOrigin;overlayFocusOrigin=null;
   if(target!=null&&!target.IsDisposed&&target.Visible&&target.Enabled&&target.CanFocus)target.Focus();
  }
  protected override bool ProcessCmdKey(ref Message msg,Keys keyData){
   if(keyData==Keys.Escape&&diagnosticPanel!=null&&diagnosticPanel.Visible){CloseDiagnosticPanel(restoreTab:true);return true;}
   if(keyData==Keys.Escape&&logsPanel!=null&&logsPanel.Visible){logsPanel.Visible=false;LeaveOverlayFocus();return true;}
   if(keyData==Keys.Escape&&changelogPanel!=null&&changelogPanel.Visible){CloseChangelogScreen();return true;}
   if(keyData==Keys.Escape&&browserPanel!=null&&browserPanel.Visible){CloseBrowserPanel(false);return true;}
   if(keyData==Keys.Escape&&detailsPanel!=null&&detailsPanel.Visible){detailsPanel.Visible=false;LeaveOverlayFocus();return true;}
   if(keyData==Keys.Escape&&betaOpen){ShowBetaSettings(false);return true;}
   if(keyData==Keys.Escape&&doctorRunning){doctorCts?.Cancel();return true;}
   if(keyData==Keys.Escape&&reportRunning){reportCts?.Cancel();return true;}
   if(keyData==Keys.Escape&&busy){reportCts?.Cancel();currentCts?.Cancel();return true;}
   if(keyData==Keys.Escape&&PatchWriteBusy)return true;
   if(keyData==Keys.Escape&&PatchReadBusy){patchCts?.Cancel();patchBgCts?.Cancel();return true;}
   if(keyData==Keys.Escape&&(updateChecking||updateInstalling)){updateCts?.Cancel();return true;}
   if(keyData==Keys.F6){var _=DoctorAsync();return true;}
   if(keyData==Keys.F5&&!busy){var _=RefreshStatus();return true;}
   if((keyData&Keys.Control)==Keys.Control){int n=(int)(keyData&Keys.KeyCode)-(int)Keys.D1;if(n>=0&&n<NavBar.Count&&(keyData&~Keys.KeyCode)==Keys.Control){nav.Selected=n;return true;}}
   return base.ProcessCmdKey(ref msg,keyData);
  }
  void SaveWindowPosition(bool showAlert=true){
   if(!windowSession.Interactive||WindowState!=FormWindowState.Normal||!Visible)return;
   if(settings.WinX!=Left||settings.WinY!=Top){settings.WinX=Left;settings.WinY=Top;SaveSettings(showAlert:showAlert);}
  }
  internal static bool TitleBarOnScreen(Rectangle r,Rectangle[] screens)=>screens.Any(s=>s.Contains(new Point(r.Left+40,r.Top+10))&&s.Contains(new Point(r.Right-40,r.Top+10)));
  void RestoreWindowPosition(){
   if(settings.WinX==int.MinValue)return;
   var r=new Rectangle(settings.WinX,settings.WinY,Width,Height);
   if(!TitleBarOnScreen(r,Screen.AllScreens.Select(s=>s.WorkingArea).ToArray()))return;
   StartPosition=FormStartPosition.Manual;Location=r.Location;
  }
  internal Icon TrayIconFor(bool active,TrayState state){
   int size=SystemInformation.SmallIconSize.Width;
   var key=(active,state,size);
   if(!trayDots.TryGetValue(key,out var icon)){icon=TrayColor.Compose(active?iconOn:iconOff,state,size);trayDots[key]=icon;}
   return icon;
  }
 }
}
