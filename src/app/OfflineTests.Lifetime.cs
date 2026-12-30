using System;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace AGDNS {
 public static partial class OfflineTests {
  static void RunLifetimeTests(){
   bool previousEnglish=L.En;
   string dir=Path.Combine(Path.GetTempPath(),"agdns-h59-"+Guid.NewGuid().ToString("N"));
   BetaServiceController ctrl=null;
   BetaConnectProxy proxy=null;
   try{
    L.En=false;
    Directory.CreateDirectory(dir);
    string sid=SingleInstanceIpc.CurrentUserSid();
    Check(ElevatedStartup.ValidSid(sid),"H59: valid user SID is available for the guarded IPC fixture");
    ctrl=new BetaServiceController(Path.Combine(dir,"beta.log"),Path.Combine(dir,"gate.json"));
    proxy=new BetaConnectProxy(ctrl.Routes);
    Check(proxy.Start(0)&&proxy.IsRunning,"H59: synthetic beta proxy binds an ephemeral loopback port");
    ctrl.ProxyForTest=()=>proxy;
    ctrl.StartProxyForTest=_=>true;
    ctrl.Sync(new AppSettings{BetaFeaturesEnabled=true,BetaLocalProxy=true,BetaStrictSystemRouting=true,BetaKeepLogsCompact=true,NoSave=true});
    Check(ctrl.ProxyRunning&&ctrl.ActiveWatchTimerCountForTest==1,"H59: synthetic beta proxy runs with one watcher timer");

    string tag="h59-"+Guid.NewGuid().ToString("N");
    Check(SingleInstanceIpc.TryAcquire(tag,false,out var uiMutex,out var showEvent),
     "H59: primary instance acquires a guarded UI mutex and show event");
    using(uiMutex)
    using(showEvent)
    using(var form=new MainForm(true)){
     form.InitTrayForTest();
     form.SetTrayHintShownForTest(true);
     form.LifetimeInteractiveOverrideForTest=true;
     form.RegisterShowEvent(showEvent);
     var registration=form.ShowRegistrationForTest;
     var tray=form.TrayForTest;
     var trayTimer=form.TrayClickTimerForTest;
     Check(registration!=null&&tray!=null&&trayTimer!=null,"H59: tray and show wait registration are created once");
     form.SmokeState("active");
     form.AttachBetaServiceForTest(ctrl);
     form.Show();Application.DoEvents();
     Check(form.Visible&&!form.IsDisposed,"H59: primary window is visible before hiding to tray");

     form.Close();Application.DoEvents();
     Check(!form.IsDisposed&&!form.Visible,"H59: close-to-tray hides the window without disposing it");
     Check(ReferenceEquals(form.BetaServiceForTest,ctrl)&&ctrl.ProxyRunning&&proxy.IsRunning&&ctrl.ActiveWatchTimerCountForTest==1,
      "H59: hiding to tray keeps exactly one local beta listener and watcher");
     Check(ReferenceEquals(form.ShowRegistrationForTest,registration)&&ReferenceEquals(form.TrayForTest,tray)&&ReferenceEquals(form.TrayClickTimerForTest,trayTimer),
      "H59: hiding to tray does not duplicate the show listener, tray icon or click timer");

     bool second=SingleInstanceIpc.TryAcquire(tag,false,out var secondMutex,out var secondEvent);
     try{
      Check(!second&&secondMutex==null&&secondEvent==null,"H59: second launch is rejected without creating another UI instance");
     }finally{secondMutex?.Dispose();secondEvent?.Dispose();}
     Check(PumpUntil(()=>form.Visible,3000),"H59: second launch restores a window hidden in the tray");
     Check(ctrl.ProxyRunning&&ctrl.ActiveWatchTimerCountForTest==1&&ReferenceEquals(form.ShowRegistrationForTest,registration)&&
           ReferenceEquals(form.TrayForTest,tray)&&ReferenceEquals(form.TrayClickTimerForTest,trayTimer),
      "H59: restoring the hidden window keeps one listener, tray icon and timer");

     form.Hide();Application.DoEvents();
     Check(!form.Visible,"H59: explicit hide hides the window");
     showEvent.Set();
     Check(PumpUntil(()=>form.Visible,3000),"H59: existing show listener still restores after repeated hide and show");
     Check(ReferenceEquals(form.ShowRegistrationForTest,registration),"H59: repeated hide and show reuses one show listener");
     form.WindowState=FormWindowState.Minimized;Application.DoEvents();
     showEvent.Set();
     Check(PumpUntil(()=>form.Visible&&form.WindowState==FormWindowState.Normal,3000),"H59: second-launch signal restores a minimized window");

     int confirms=0;string confirmMessage=null;
     form.LifetimeConfirmHook=message=>{confirms++;confirmMessage=message;return false;};
     form.SetBusyForTest(true);
     form.ClickTrayExitForTest();Application.DoEvents();
     Check(!form.IsDisposed&&form.Visible&&!form.ExitingForTest&&!form.AbortedBusyOnClose&&confirms==1&&
           ctrl.ProxyRunning&&proxy.IsRunning&&ctrl.ActiveWatchTimerCountForTest==1&&
           (confirmMessage??"").Contains("Операция ещё идёт",StringComparison.Ordinal),
      "H59: cancelling explicit exit during an operation keeps the window and local services running");

     bool exitStopped=false,exitBridgePreserved=false;
     string expectedExit="Выход из программы: активные правила DNS сохраняются в Windows.";
     form.FormClosing+=(s,e)=>{
      if(e.Cancel)return;
      exitStopped=!ctrl.ProxyRunning&&!proxy.IsRunning&&ctrl.ActiveWatchTimerCountForTest==0;
      exitBridgePreserved=form.BridgeActive&&form.NeedsRestoreForTest&&form.LogTextForTest.Contains(expectedExit,StringComparison.Ordinal);
     };
     form.LifetimeConfirmHook=message=>{confirms++;return true;};
     form.ClickTrayExitForTest();Application.DoEvents();
     Check(form.AbortedBusyOnClose&&exitStopped&&exitBridgePreserved&&confirms==2,
      "H59: explicit tray exit stops local beta services while preserving active main bridge state");
    }

    foreach(bool restoring in new[]{false,true}){
     using var form=new MainForm(true);
     form.InitTrayForTest();
     form.SetTrayHintShownForTest(true);
     form.LifetimeInteractiveOverrideForTest=true;
     form.SmokeState("active");
     form.Show();Application.DoEvents();
     int alerts=0;string lastAlert=null;
     form.LifetimeAlertHook=message=>{alerts++;lastAlert=message;};
     form.SetPatchWriteBusyForTest(restoring);
     if(restoring){
      form.Hide();Application.DoEvents();
      form.ClickTrayExitForTest();Application.DoEvents();
      Check(!form.IsDisposed&&form.Visible&&!form.ExitingForTest&&alerts==1&&(lastAlert??"").Contains("файла патча",StringComparison.Ordinal),
       "H59: patch restore blocks tray exit, resets exiting and reveals the hidden window");
     }else{
      form.Close();Application.DoEvents();
      Check(!form.IsDisposed&&form.Visible&&alerts==1&&(lastAlert??"").Contains("файла патча",StringComparison.Ordinal),
       "H59: patch apply blocks window close instead of hiding to tray");
      form.ClickTrayExitForTest();Application.DoEvents();
      Check(!form.IsDisposed&&form.Visible&&!form.ExitingForTest&&alerts==2,
       "H59: patch apply also blocks explicit tray exit and clears exiting");
      form.ClearPatchWriteBusyForTest();
      form.ClickTrayExitForTest();Application.DoEvents();
      Check(form.IsDisposed,"H59: exit proceeds after patch write finishes");
     }
    }
   }finally{
    L.En=previousEnglish;
    try{ctrl?.Dispose();}catch{}
    try{proxy?.Dispose();}catch{}
    try{Directory.Delete(dir,true);}catch{}
   }
  }
 }
}
