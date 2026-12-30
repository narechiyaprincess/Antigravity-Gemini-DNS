using System;
using System.Windows.Forms;

namespace AGDNS {
 public sealed partial class MainForm {
  internal bool? LifetimeInteractiveOverrideForTest;
  internal Action<string> LifetimeAlertHook;
  internal Func<string,bool> LifetimeConfirmHook;
  partial void LifetimeInteractiveForTests(ref bool? value){if(LifetimeInteractiveOverrideForTest.HasValue)value=LifetimeInteractiveOverrideForTest.Value;}
  partial void LifetimeAlertForTests(string message,ref bool handled){if(LifetimeAlertHook!=null){handled=true;LifetimeAlertHook(message);}}
  partial void LifetimeConfirmForTests(string message,ref bool? decision){if(LifetimeConfirmHook!=null)decision=LifetimeConfirmHook(message);}
  internal object ShowRegistrationForTest=>showRegistration;
  internal NotifyIcon TrayForTest=>tray;
  internal System.Windows.Forms.Timer TrayClickTimerForTest=>trayClickTimer;
  internal BetaServiceController AttachBetaServiceForTest(BetaServiceController ctrl){betaSvc=ctrl;return betaSvc;}
  internal BetaServiceController BetaServiceForTest=>betaSvc;
  internal bool NeedsRestoreForTest=>needsRestore;
  internal bool ExitingForTest=>exiting;
  internal void SetPatchWriteBusyForTest(bool restoring)=>patchBusyKind=restoring?PatchBusyKind.Restoring:PatchBusyKind.Applying;
  internal void ClearPatchWriteBusyForTest()=>patchBusyKind=PatchBusyKind.None;
  internal void SetTrayHintShownForTest(bool value)=>settings.TrayHintShown=value;
 }
}
