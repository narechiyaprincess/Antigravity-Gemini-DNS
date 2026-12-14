using System.Diagnostics;
using System.Drawing;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 // Product owns the contract and live adapter. Returned bitmaps are owned/disposed by the form.
 // Orchestration (including the elevated-launch veto) stays in MainForm.
 internal interface IBrowserUiServices {
  IBrowserEnv Environment {get;}
  bool IsElevated {get;}
  Bitmap LoadIcon(string executable);
  void LaunchSettings(BrowserInfo browser);
  void CopySettingsAddress(string address);
  BrowserInjectStatus InspectInjectStatus();
  Task<BrowserInjectResult> InjectAsync(string[] browserIds,bool quicCompat,bool firefoxDirect,CancellationToken ct);
  Task<BrowserInjectResult> RollbackAsync(string onlyBrowserId,CancellationToken ct);
 }
 internal sealed class LiveBrowserUiServices:IBrowserUiServices {
  public IBrowserEnv Environment {get;}=new LiveBrowserEnv();
  public bool IsElevated=>Program.IsAdmin();
  public Bitmap LoadIcon(string executable)=>BrowserCatalog.IconOf(executable);
  public void LaunchSettings(BrowserInfo browser) {
   var start=new ProcessStartInfo(browser.Exe){UseShellExecute=false};
   if(!string.IsNullOrEmpty(browser.SettingsUrl))start.ArgumentList.Add(browser.SettingsUrl);
   Process.Start(start);
  }
  public void CopySettingsAddress(string address)=>Clipboard.SetText(address);
  public BrowserInjectStatus InspectInjectStatus()=>BrowserPolicyInjector.InspectStatus(null,BrowserCatalog.Detect(Environment));
  public Task<BrowserInjectResult> InjectAsync(string[] browserIds,bool quicCompat,bool firefoxDirect,CancellationToken ct)=>
   BrowserPolicyInjector.ExecuteInjectAsync(browserIds,quicCompat,firefoxDirect,ct);
  public Task<BrowserInjectResult> RollbackAsync(string onlyBrowserId,CancellationToken ct)=>
   BrowserPolicyInjector.ExecuteRollbackAsync(onlyBrowserId,ct);
 }
}
