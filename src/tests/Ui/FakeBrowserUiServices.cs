using System;
using System.Drawing;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 internal sealed class FakeBrowserUiServices:IBrowserUiServices {
  internal IBrowserEnv BrowserEnvironment;
  internal Action<BrowserInfo> Launcher;
  internal Func<bool> Elevated;
  internal Func<string,Bitmap> Icons;
  internal Action<string> Clipboard;
  internal Func<BrowserInjectStatus> InjectStatusSource{get;set;}
  internal Func<string[],bool,bool,CancellationToken,Task<BrowserInjectResult>> InjectHandler{get;set;}
  internal Func<string,CancellationToken,Task<BrowserInjectResult>> RollbackHandler{get;set;}
  public IBrowserEnv Environment=>BrowserEnvironment;
  public bool IsElevated=>Elevated?.Invoke()??Program.IsAdmin();
  public Bitmap LoadIcon(string executable)=>Icons?.Invoke(executable);
  public void LaunchSettings(BrowserInfo browser)=>Launcher?.Invoke(browser);
  public void CopySettingsAddress(string address)=>Clipboard?.Invoke(address);
  public BrowserInjectStatus InspectInjectStatus()=>InjectStatusSource?.Invoke()??new BrowserInjectStatus();
  public Task<BrowserInjectResult> InjectAsync(string[] browserIds,bool quicCompat,bool firefoxDirect,CancellationToken ct)=>
   InjectHandler!=null?InjectHandler(browserIds,quicCompat,firefoxDirect,ct):Task.FromResult(new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_APPLIED",AppliedBrowserIds=browserIds??Array.Empty<string>()});
  public Task<BrowserInjectResult> RollbackAsync(string onlyBrowserId,CancellationToken ct)=>
   RollbackHandler!=null?RollbackHandler(onlyBrowserId,ct):Task.FromResult(new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_ROLLED_BACK"});
 }
}
