using System;
using System.Linq;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 public sealed class Candidate {
  public string Server; public bool DohValidated; public bool PlainValidated; public bool TargetTlsFailed;
  public string ProfileId; public string Template; public string Transport; public string NetworkRevision; public bool ContextStale;
  public string[] TargetA; public string[] TargetAAAA;
  public Dictionary<string,string[]> TargetAnswers; public Dictionary<string,string[]> TargetAnswersV6;
  public Dictionary<string,string> TargetValidatedA;
  public Dictionary<string,string[]> TargetValidatedAddresses;
  public Dictionary<string,string[]> TargetValidatedAddressesV6;
  public Dictionary<string,string> TargetTls;
  public string PlainAssessment;
  public string DohTls; public string DohTlsV6; public string PlainTls;
  public string Ipv6Status;
  public bool ProxyRefused=>Program.HasProxyRefusal(this);
  public Reply[] Probes;
 }
 // One version number: <Version> in the .csproj, read back from the assembly (window, --version, diagnostics, archive name).
 // Product identity. The display name, executable and assembly follow the product name. StorageName keeps the first releases' identifier
 // (Antigravity DNS Unlocker): data folders, the restore journal, the Run value, the trust key and the window mutex are shared with copies
 // already installed, so this version reads and cleans up what they wrote. See docs/COMPATIBILITY-IDENTIFIERS.md.
 public static class AppIdentity {
  public const string Name="AGDNS";
  public const string StorageName="AntigravityDnsUnlocker";
  // ProductName of this build and of the older builds: "delete previous copy" accepts every released name, so an
  // AGDNS build still recognises (and can repoint autostart away from) Antigravity-Gemini DNS and first-release copies.
  public static readonly string[] ProductNames={Name,"Antigravity-Gemini DNS",StorageName};
 }
 public static class AppInfo {
  public static string Version{get{
   var asm=System.Reflection.Assembly.GetEntryAssembly()??typeof(AppInfo).Assembly;
   string v=asm.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute),false).OfType<System.Reflection.AssemblyInformationalVersionAttribute>().Select(a=>a.InformationalVersion).FirstOrDefault()??asm.GetName().Version.ToString(3);
   int plus=v.IndexOf('+');return plus>0?v.Substring(0,plus):v;
  }}
  // For people (the "Инфо" page): "1.0" for 1.0.0; a patch release shows all three parts.
  public static string Display=>DisplayOf(Version);
  public static string DisplayOf(string v){var p=(v??"").Split('.');return p.Length==3&&p[2]=="0"?p[0]+"."+p[1]:v;}
 }
 public static partial class AutostartHelper {
  const string RealKeyName=@"Software\Microsoft\Windows\CurrentVersion\Run";
  static partial void OverrideRegistryKeyForTests(ref string key);
  internal static string RegistryKeyName{get{string key=RealKeyName;OverrideRegistryKeyForTests(ref key);return key;}}
  public const string ValueName=AppIdentity.StorageName;   // the Run value keeps the first releases' name: an older copy's entry is recognised and replaced, not duplicated
  public static string ExtractPath(string v){
   v=v.Trim();
   if(v.StartsWith("\"")){int i=v.IndexOf('"',1);return i>0?v.Substring(1,i-1):v.Trim('"');}
   int sp=v.IndexOf(" --",StringComparison.Ordinal);return sp>0?v.Substring(0,sp):v;
  }
  // Path the autostart entry points at (null when there is no entry), whatever it is.
  public static string CurrentTarget() {
   try {
    using var key=Microsoft.Win32.Registry.CurrentUser.OpenSubKey(RegistryKeyName,false);
    var val=key?.GetValue(ValueName) as string;
    return string.IsNullOrWhiteSpace(val)?null:ExtractPath(val);
   }catch{return null;}
  }
  public static bool IsEnabled(string expectedPath=null) {
   try {
    using var key=Microsoft.Win32.Registry.CurrentUser.OpenSubKey(RegistryKeyName,false);
    if(key==null)return false;
    var val=key.GetValue(ValueName) as string;
    if(string.IsNullOrWhiteSpace(val))return false;
    string target=expectedPath??Environment.ProcessPath;
    if(string.IsNullOrWhiteSpace(target))return false;
    return SamePath(ExtractPath(val),target);   // the same comparison as everywhere else: normalised, case and quotes ignored
   }catch{return false;}
  }
  public static bool SetEnabled(bool enable,string targetPath=null) {
   try {
    using var key=Microsoft.Win32.Registry.CurrentUser.CreateSubKey(RegistryKeyName);
    if(key==null)return false;
    if(enable){
     string exe=targetPath??Environment.ProcessPath;
     if(string.IsNullOrWhiteSpace(exe)||!Path.IsPathFullyQualified(exe)||exe.Contains('"')||!File.Exists(exe)||!string.Equals(Path.GetExtension(exe),".exe",StringComparison.OrdinalIgnoreCase))return false;
     key.SetValue(ValueName,$"\"{exe}\" --minimized",Microsoft.Win32.RegistryValueKind.String);
    }else{
     key.DeleteValue(ValueName,false);
    }
    return true;
   }catch{return false;}
  }
  public static bool SamePath(string a,string b) {
   try{return string.Equals(Path.GetFullPath(a.Trim().Trim('"')),Path.GetFullPath(b.Trim().Trim('"')),StringComparison.OrdinalIgnoreCase);}catch{return false;}
  }
  // The entry exists but its file is gone (the exe was moved or deleted): quietly point it at this copy. An entry whose file exists is another copy's and is left alone.
  public static bool RepointIfMissing(string currentExe) {
   try {
    string target=CurrentTarget();
    if(target==null||string.IsNullOrWhiteSpace(currentExe)||!File.Exists(currentExe)||File.Exists(target)||SamePath(target,currentExe))return false;
    // a drive or share that is not there right now (a USB stick, an offline share) does not mean the file is gone: the entry is left alone
    string root=Path.GetPathRoot(Path.GetFullPath(target));
    if(string.IsNullOrEmpty(root)||!Directory.Exists(root))return false;
    return SetEnabled(true,currentExe);
   }catch{return false;}
  }
  // A new build was started while the entry names another copy of this same program that still exists: the entry follows the copy the user runs now, silently.
  // Only a file whose ProductName is this program's is replaced; a foreign exe, a missing one (RepointIfMissing) and a switched-off autostart (no entry) are left alone.
  public static bool RebindOwnCopy(string currentExe) {
   try {
    string target=CurrentTarget();
    if(target==null||string.IsNullOrWhiteSpace(currentExe)||!File.Exists(currentExe)||!File.Exists(target)||SamePath(target,currentExe))return false;
    if(!AppIdentity.ProductNames.Contains(ProductOf(currentExe)??"",StringComparer.Ordinal)||!AppIdentity.ProductNames.Contains(ProductOf(target)??"",StringComparer.Ordinal))return false;
    return EnableForCurrent(currentExe,out _);
   }catch{return false;}
  }
  // Turning autostart on always names the running exe. Returns the file the entry named before when that is another copy that still exists (shown as «Прежняя копия»), else null.
  public static bool EnableForCurrent(string currentExe,out string previousCopy) {
   previousCopy=null;
   string old=CurrentTarget();
   if(!SetEnabled(true,currentExe))return false;
   if(old!=null&&!SamePath(old,currentExe)&&File.Exists(old))previousCopy=old;
   return true;
  }
  public static bool IsOwnedTarget(string target) {
   if(string.IsNullOrWhiteSpace(target))return false;
   string cur=Environment.ProcessPath??"";
   if(!string.IsNullOrWhiteSpace(cur)&&SamePath(target,cur))return true;
   if(SamePath(target,ElevatedStartup.InstalledExe))return true;
   return File.Exists(target)&&!string.IsNullOrEmpty(ProductOf(target))&&AppIdentity.ProductNames.Contains(ProductOf(target),StringComparer.Ordinal);
  }
  public static bool RemoveOwnedRunEntry(out string removedTarget) {
   removedTarget=null;
   string target=CurrentTarget();
   if(string.IsNullOrWhiteSpace(target)||!IsOwnedTarget(target))return false;
   if(!SetEnabled(false))return false;
   if(CurrentTarget()!=null)return false;
   removedTarget=target;
   return true;
  }
  public static bool DisableOwnedOrAbsent() {
   string target=CurrentTarget();
   if(string.IsNullOrWhiteSpace(target))return true;
   if(!IsOwnedTarget(target))return true;
   return SetEnabled(false);
  }
  public static string ProductOf(string exe){try{return FileVersionInfo.GetVersionInfo(exe).ProductName;}catch{return null;}}
  public static bool IsRunning(string exe) {
   try {
    string want=Path.GetFullPath(exe);string name=Path.GetFileNameWithoutExtension(want);
    foreach(var p in Process.GetProcessesByName(name))using(p){try{if(string.Equals(p.MainModule?.FileName,want,StringComparison.OrdinalIgnoreCase))return true;}catch{return true;}}   // a process whose path cannot be read counts as running: nothing is deleted on a guess
    return false;
   }catch{return true;}
  }
  public enum CopyRemoval{Removed,AlreadyGone,NotOurs,Running,ThisCopy,Failed}
  // Deletes a previous copy of this program, and only that: the file must exist, carry this program's ProductName, not be the running exe and not be running.
  public static CopyRemoval RemovePreviousCopy(string path,string currentExe,Func<string,bool> isRunning=null) {
   try {
    if(string.IsNullOrWhiteSpace(path))return CopyRemoval.AlreadyGone;
    if(!File.Exists(path))return CopyRemoval.AlreadyGone;
    if(SamePath(path,currentExe))return CopyRemoval.ThisCopy;
    string product=ProductOf(currentExe);
    if(string.IsNullOrEmpty(product)||!AppIdentity.ProductNames.Contains(product,StringComparer.Ordinal)||!AppIdentity.ProductNames.Contains(ProductOf(path)??"",StringComparer.Ordinal))return CopyRemoval.NotOurs;
    if((isRunning??IsRunning)(path))return CopyRemoval.Running;
    File.Delete(path);
    return File.Exists(path)?CopyRemoval.Failed:CopyRemoval.Removed;
   }catch{return CopyRemoval.Failed;}
  }
  public static object GetStatus(string targetPath=null) {
   string exe=targetPath??Environment.ProcessPath??Path.Combine(AppContext.BaseDirectory,"AGDNS.exe");
   bool enabled=IsEnabled(exe);
   string rawVal=null;
   try{using var key=Microsoft.Win32.Registry.CurrentUser.OpenSubKey(RegistryKeyName,false);rawVal=key?.GetValue(ValueName) as string;}catch{}
   return new{Enabled=enabled,NonElevated=true,EntryName=ValueName,RegistryKey=@"HKCU\"+RegistryKeyName,Target=exe,CurrentValue=rawVal};
  }
 }
 public sealed class ConflictActionOptions {
  public bool Stale,Nrpt,Hosts,Doh,Firewall,AltHosts,Zapret,PermanentCleanup;
 }
 public sealed class BrowserActionOptions {
  public string[] BrowserIds;
  public bool QuicCompat;
  public bool FirefoxDirect;
  public string OnlyBrowserId;
 }
 public static partial class Program {
  // Short deadline of the unelevated CIM pre-check that runs before any UAC prompt.
  public static readonly TimeSpan GuardDeadline=TimeSpan.FromSeconds(10);
  // enable/resolve-conflicts can validate DoH+TLS answers or re-apply policies; restore/rollback-conflicts can remove 18+ rules + conflict backups.
  internal static bool BrowserScopeRemoved(string output){
   try{using var doc=JsonDocument.Parse(output);return doc.RootElement.TryGetProperty("BrowserScopeRemoved",out var flag)&&flag.ValueKind==JsonValueKind.True;}
   catch{return false;}
  }
  internal static BrowserInjectResult RestoreUserBrowser(){
   try{return BrowserPolicyInjector.RollbackOperaLocalState();}
   catch(Exception ex){return new BrowserInjectResult{Ok=false,Code="ENGINE_ERROR",Detail=ex.Message};}
  }
  internal static (int Code,string Output) CompleteUserRollback(string action,(int Code,string Output) result,Func<BrowserInjectResult> restore){
   if(result.Code!=0||!(action=="restore"||action=="enable"&&BrowserScopeRemoved(result.Output)))return result;
   var user=restore();
   if(user.Ok&&!user.RequiresClose&&user.DriftedKeysRetained.Length==0)return result;
   return (1,JsonSerializer.Serialize(new{State="Browser rollback incomplete",Code=user.Ok?"BROWSER_POLICY_FOREIGN_CONFLICT":user.Code,user.Detail,user.RequiresClose,user.DriftedKeysRetained,NativeResult=result.Output},JsonOptions));
  }
  public static TimeSpan Deadline(string action)=>action=="enable"||action=="resolve-conflicts"?TimeSpan.FromSeconds(150):action=="diagnose"||action=="restore"||action=="rollback-conflicts"?TimeSpan.FromSeconds(90):action=="browser-inject"||action=="browser-rollback"?TimeSpan.FromSeconds(60):TimeSpan.FromSeconds(30);
  // The window waits for the elevated child longer than the child's own engine deadline (including room for UAC approval), so the child's timeout receipt is read instead of a bare "may still be running".
  public static readonly TimeSpan ElevationGrace=TimeSpan.FromSeconds(30);
  public static TimeSpan ElevationWait(string action)=>Deadline(action)+ElevationGrace;
  // Target domains and the default profile come from the embedded profiles.json only.
  // "Также для Gemini": the only way the target set grows. There is no way to name a host on the command line; the extra hosts come from the catalog (geminiTargets).
  static readonly AsyncLocal<int?> operationScope=new();
  static volatile bool selectedGemini,selectedGoogle,selectedCore=true,selectedIde,selectedCli;
  public static bool Gemini {get=>operationScope.Value is int mask?(mask&2)!=0:selectedGemini;set{if(operationScope.Value is int mask)operationScope.Value=value?mask|2:mask&~2;else selectedGemini=value;}}
  // "Браузер" (--browser): the catalog's Google suffixes. Suffixes are NRPT namespaces only; every check runs on Hosts. Independent of the other services.
  public static bool Google {get=>operationScope.Value is int mask?(mask&4)!=0:selectedGoogle;set{if(operationScope.Value is int mask)operationScope.Value=value?mask|4:mask&~4;else selectedGoogle=value;}}
  // "Antigravity": the core hosts. On unless --no-core; at least one of the services is always selected.
  public static bool Core {get=>operationScope.Value is int mask?(mask&1)!=0:selectedCore;set{if(operationScope.Value is int mask)operationScope.Value=value?mask|1:mask&~1;else selectedCore=value;}}
  // "Antigravity IDE" (--ide) and "CLI (agy)" (--cli): share the catalog's core hosts via EffectiveCore.
  public static bool Ide {get=>operationScope.Value is int mask?(mask&8)!=0:selectedIde;set{if(operationScope.Value is int mask)operationScope.Value=value?mask|8:mask&~8;else selectedIde=value;}}
  public static bool Cli {get=>operationScope.Value is int mask?(mask&16)!=0:selectedCli;set{if(operationScope.Value is int mask)operationScope.Value=value?mask|16:mask&~16;else selectedCli=value;}}
  public static bool EffectiveCore=>Core||Ide||Cli;
  public static string[] TargetsOf(bool core,bool gemini,bool google){
   var catalog=ProfileCatalog.BuiltIn;var list=new List<string>();
   if(core)list.AddRange(catalog.Targets);
   if(gemini)list.AddRange(catalog.GeminiTargets??new string[0]);
   if(google)list.AddRange(catalog.GoogleTargets??new string[0]);
   return list.ToArray();
  }
  public static string[] TargetsOf(bool core,bool gemini,bool ide,bool cli,bool google)=>TargetsOf(core||ide||cli,gemini,google);
  public static string[] Targets=>TargetsOf(EffectiveCore,Gemini,Google);
  // Exact host names of the selection. With only the browser selected there is no exact name, so the provider is checked on the catalog's own hosts (all under the suffixes).
  public static string[] Hosts=>ProbeHostsForTargets(Targets);
  internal static string[] ProbeHostsForTargets(IEnumerable<string> targets){
   var list=targets?.ToArray()??Array.Empty<string>();
   var hosts=list.Where(t=>!ProfileCatalog.IsSuffix(t)).ToList();
   if(list.Length==0)return Array.Empty<string>();
   if(hosts.Count==0)return TargetsOf(true,true,false);
   // When browser Google scope (.google.com + .clients6.google.com + ...) is enabled without Gemini Desktop,
   // still probe Gemini web hosts so browser Gemini reachability is actually verified.
   if(HasGoogle(list)){
    foreach(string g in ProfileCatalog.BuiltIn.GeminiTargets??Array.Empty<string>()){
     if(!hosts.Contains(g,StringComparer.OrdinalIgnoreCase))hosts.Add(g);
    }
   }
   return hosts.ToArray();
  }
  // Legacy 5-suffix Google Browser scope from AGDNS 1.2.2/1.2.3 (recognized for seamless scope upgrade on reconnect).
  internal static readonly string[] LegacyGoogleTargets={".google.com",".googleapis.com",".gstatic.com",".googleusercontent.com",".google"};
  internal static string[] LegacyCoreTargets=>ProfileCatalog.BuiltIn.Targets.Take(2).ToArray();
  public static bool HasLegacyCoreScope(IEnumerable<string> targets)=>targets!=null&&LegacyCoreTargets.All(g=>targets.Contains(g,StringComparer.OrdinalIgnoreCase))&&ProfileCatalog.BuiltIn.Targets.Count(g=>targets.Contains(g,StringComparer.OrdinalIgnoreCase))==LegacyCoreTargets.Length;
  public static bool HasCore(IEnumerable<string> targets)=>targets!=null&&ProfileCatalog.BuiltIn.Targets.Length>0&&(ProfileCatalog.BuiltIn.Targets.All(g=>targets.Contains(g,StringComparer.OrdinalIgnoreCase))||HasLegacyCoreScope(targets));
  // A scope the engine and the native policy accept: a non-empty union of the three catalog groups
  // (plus the exact legacy 5-suffix Google group from 1.2.2/1.2.3 so existing bridges upgrade cleanly).
  public static bool IsKnownScope(IEnumerable<string> targets){
   if(targets==null)return false;var list=targets.ToArray();if(list.Length==0||list.Distinct(StringComparer.OrdinalIgnoreCase).Count()!=list.Length)return false;
   var catalog=ProfileCatalog.BuiltIn;var all=new List<string>();
   foreach(var group in new[]{catalog.Targets,catalog.GeminiTargets??new string[0]}){
    if(group.Length==0)continue;int present=group.Count(x=>list.Contains(x,StringComparer.OrdinalIgnoreCase));
    if(present!=0&&present!=group.Length&&!(group==catalog.Targets&&HasLegacyCoreScope(list)))return false;all.AddRange(group);
   }
   var currentGoogle=catalog.GoogleTargets??Array.Empty<string>();
   if(currentGoogle.Length>0){
    int presentCurrent=currentGoogle.Count(x=>list.Contains(x,StringComparer.OrdinalIgnoreCase));
    bool exactLegacy=presentCurrent==LegacyGoogleTargets.Length&&LegacyGoogleTargets.All(x=>list.Contains(x,StringComparer.OrdinalIgnoreCase));
    if(presentCurrent!=0&&presentCurrent!=currentGoogle.Length&&!exactLegacy)return false;
    all.AddRange(currentGoogle);
   }
   return list.All(t=>all.Contains(t,StringComparer.OrdinalIgnoreCase));
  }
  public static bool HasCurrentGoogle(IEnumerable<string> targets)=>targets!=null&&ProfileCatalog.BuiltIn.GoogleTargets.Length>0&&ProfileCatalog.BuiltIn.GoogleTargets.All(g=>targets.Contains(g,StringComparer.OrdinalIgnoreCase));
  public static bool HasLegacyGoogleScope(IEnumerable<string> targets)=>targets!=null&&!HasCurrentGoogle(targets)&&LegacyGoogleTargets.All(g=>targets.Contains(g,StringComparer.OrdinalIgnoreCase));
  public static bool HasGoogle(IEnumerable<string> targets)=>HasCurrentGoogle(targets)||HasLegacyGoogleScope(targets);
  public static bool HasGemini(IEnumerable<string> targets)=>targets!=null&&ProfileCatalog.BuiltIn.GeminiTargets.Length>0&&ProfileCatalog.BuiltIn.GeminiTargets.All(g=>targets.Contains(g,StringComparer.OrdinalIgnoreCase));
  internal static (bool Core,bool Gemini,bool Google) ScopeFlagsCovering(IEnumerable<string> targets){
   if(targets==null)return (false,false,false);
   var list=targets.ToArray();if(list.Length==0)return (false,false,false);
   var c=ProfileCatalog.BuiltIn;
   bool core=c.Targets.Any(g=>list.Contains(g,StringComparer.OrdinalIgnoreCase));
   bool gemini=(c.GeminiTargets??Array.Empty<string>()).Any(g=>list.Contains(g,StringComparer.OrdinalIgnoreCase));
   bool google=(c.GoogleTargets??Array.Empty<string>()).Any(g=>list.Contains(g,StringComparer.OrdinalIgnoreCase));
   return (core,gemini,google);
  }
  public static string Target=>Hosts[0];
  public static string[] Servers=>ProfileCatalog.BuiltIn.DefaultProfile.Servers;
  public static string DefaultTemplate=>ProfileCatalog.BuiltIn.DefaultProfile.Template;
  public static readonly JsonSerializerOptions JsonOptions=new JsonSerializerOptions{WriteIndented=true,IncludeFields=true};
  public static string PowerShell=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),@"WindowsPowerShell\v1.0\powershell.exe");
  // Every PowerShell this exe starts (the engine runs elevated) searches only the system's module folder: the inherited PSModulePath begins with the user's own
  // Documents folder (or whatever HKCU\Environment says), and a module there would be loaded the first time the script names a cmdlet of it.
  public static string SystemModulePath=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),@"WindowsPowerShell\v1.0\Modules");
  public static ProcessStartInfo SystemModulesOnly(ProcessStartInfo info){info.Environment["PSModulePath"]=SystemModulePath;return info;}
  // The engine works on its own catalog scope, which can be wider than the current selection (a failed profile
  // switch puts the previous, wider bridge back). The service answers for exactly that scope: only it is live
  // while the answer is computed. Async-flow-local overrides isolate concurrent worker requests and
  // allow compensation to check a previous profile with a different scope in the same engine session.
  internal static T InScope<T>(bool core,bool gemini,bool google,Func<T> work) {
   var saved=operationScope.Value;operationScope.Value=(core?1:0)|(gemini?2:0)|(google?4:0);
   try{return work();}finally{operationScope.Value=saved;}
  }
  internal static async Task<T> InScopeAsync<T>(bool core,bool gemini,bool google,Func<Task<T>> work) {
   var saved=operationScope.Value;operationScope.Value=(core?1:0)|(gemini?2:0)|(google?4:0);
   try{return await work().ConfigureAwait(false);}finally{operationScope.Value=saved;}
  }
  [DllImport("kernel32.dll")]static extern bool FreeConsole();
#if !TESTS
  [DllImport("kernel32.dll")]static extern bool AttachConsole(uint processId);
  [DllImport("kernel32.dll")]static extern IntPtr GetStdHandle(int stream);
  [DllImport("kernel32.dll")]static extern bool SetStdHandle(int stream,IntPtr handle);
  [DllImport("kernel32.dll")]static extern uint GetFileType(IntPtr handle);
  static void AttachCommandLineConsole(){
   const int stdin=-10,stdout=-11,stderr=-12;
   IntPtr input=GetStdHandle(stdin),output=GetStdHandle(stdout),error=GetStdHandle(stderr);
   bool hasInput=GetFileType(input)!=0,hasOutput=GetFileType(output)!=0,hasError=GetFileType(error)!=0;
   if((hasInput&&hasOutput&&hasError)||!AttachConsole(uint.MaxValue))return;
   // Attaching may replace valid inherited streams. Keep each pipe or file the caller supplied.
   if(hasInput)SetStdHandle(stdin,input);
   if(hasOutput)SetStdHandle(stdout,output);
   if(hasError)SetStdHandle(stderr,error);
  }
#endif
  public static bool PublicIp(string value)=>AddressPolicy.ProviderAddress(value);
  internal static string ClassifyHttpsFailure(Exception ex) {
   for(var cur=ex;cur!=null;cur=cur.InnerException){
    if(cur is System.Security.Authentication.AuthenticationException||cur is System.Security.Cryptography.CryptographicException)return "HTTPS_TLS_FAILURE";
    if(cur is HttpRequestException hre&&hre.HttpRequestError==HttpRequestError.SecureConnectionError)return "HTTPS_TLS_FAILURE";
    if(cur is TimeoutException||cur is OperationCanceledException)return "HTTPS_TIMEOUT";
   }
   return "HTTPS_TCP_FAILURE";
  }
  internal static bool IsGlobalUnicastIpv6(IPAddress addr)=>addr!=null&&addr.AddressFamily==AddressFamily.InterNetworkV6&&AddressPolicy.Classify(addr)==AddressKind.GlobalUnicast;
  internal static bool HasActiveIpv6Connectivity() {
   try{
    int bestIf=EvidenceContext.BestInterfaceFor(IPAddress.Parse("2606:4700:4700::1111"));
    if(bestIf<0)return false;
    foreach(var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()){
     if(nic.OperationalStatus!=System.Net.NetworkInformation.OperationalStatus.Up||nic.NetworkInterfaceType==System.Net.NetworkInformation.NetworkInterfaceType.Loopback)continue;
     var ipProps=nic.GetIPProperties();
     int idx=-1;
     try{idx=ipProps.GetIPv6Properties()?.Index??-1;}catch{}
     if(idx!=bestIf)continue;
     bool hasGlobalV6=ipProps.UnicastAddresses.Any(a=>IsGlobalUnicastIpv6(a.Address));
     if(hasGlobalV6&&(ipProps.GatewayAddresses.Any(g=>g.Address.AddressFamily==AddressFamily.InterNetworkV6)||nic.NetworkInterfaceType==System.Net.NetworkInformation.NetworkInterfaceType.Tunnel))return true;
    }
   }catch{}
   return false;
  }
  internal static string ClassifyTlsHttpResponse(HttpResponseMessage response) {
   int code=(int)response.StatusCode;
   if(code>=300&&code<400) {
    string loc=response.Headers.Location?.OriginalString;
    if(string.IsNullOrEmpty(loc)&&response.Headers.TryGetValues("Location",out var locs))loc=string.Join(" ",locs);
    if(!string.IsNullOrEmpty(loc)&&loc.IndexOf("/sorry",StringComparison.OrdinalIgnoreCase)>=0)return "TLS_OK_HTTP_"+code+"_ANTIBOT";
   }
   if(code==429){
     string retry="";
     var ra=response.Headers.RetryAfter;
     if(ra!=null) {
      long sec=ra.Delta.HasValue?(long)ra.Delta.Value.TotalSeconds:ra.Date.HasValue?(long)(ra.Date.Value.UtcDateTime-DateTime.UtcNow).TotalSeconds:0;
      if(sec>0)retry=";RETRY_AFTER_"+Math.Min(sec,3600);
     }
     return "TLS_OK_HTTP_429_RATELIMIT"+retry;
    }
   return "TLS_OK_HTTP_"+code;
  }
  internal static bool ShouldProbeGetAfterHead(string host,int headStatus)=>(headStatus==204||headStatus==405||headStatus==501)&&(string.Equals(host,"gemini.google.com",StringComparison.OrdinalIgnoreCase)||string.Equals(host,"www.google.com",StringComparison.OrdinalIgnoreCase));
  internal static async Task<string> Tls(string ip,string host=null,CancellationToken ct=default) {
   host=host??Target;
   if(!AddressPolicy.ProtectedDestination(ip))return AnswerSanity.IsBogus(ip)?AnswerSanity.Code:"DNS_UNEXPECTED_ANSWER";
   var addr=IPAddress.Parse(ip);
   if(!NetworkLifetime.IsWorker&&!IPAddress.IsLoopback(addr)) {
    try{return await NetworkLifetime.Run<string>("head",new{Ip=ip,Host=host},6000,ct);}
    catch(NetworkAdmissionTimeoutException) when(!ct.IsCancellationRequested){return "NETWORK_ADMISSION_TIMEOUT";}
    catch(TimeoutException) when(!ct.IsCancellationRequested){return "HTTPS_TIMEOUT";}
    catch(OperationCanceledException) when(!ct.IsCancellationRequested){return "HTTPS_TIMEOUT";}
   }
   try {
    using(var handler=new SocketsHttpHandler{UseProxy=false,AllowAutoRedirect=false}) {
     handler.SslOptions.RemoteCertificateValidationCallback=CertRevocation.Callback;
     handler.ConnectCallback=async (ctx,ct)=>{var s=new Socket(addr.AddressFamily,SocketType.Stream,ProtocolType.Tcp){NoDelay=true};try{await s.ConnectAsync(addr,443,ct);return new NetworkStream(s,true);}catch{s.Dispose();throw;}};
     using(var client=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(6)}) {
      using var request=new HttpRequestMessage(HttpMethod.Head,"https://"+host+"/");
      using var response=await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,ct);
      int status=(int)response.StatusCode;
      // Google web frontends (e.g. gemini.google.com, www.google.com) can reply 204/405/501 to HEAD even when GET redirects to /sorry/index.
      if(ShouldProbeGetAfterHead(host,status)) {
       try {
        using var getCts=CancellationTokenSource.CreateLinkedTokenSource(ct);
        getCts.CancelAfter(TimeSpan.FromMilliseconds(2500));
        using var getReq=new HttpRequestMessage(HttpMethod.Get,"https://"+host+"/");
        using var getResp=await client.SendAsync(getReq,HttpCompletionOption.ResponseHeadersRead,getCts.Token);
        return ClassifyTlsHttpResponse(getResp);
       }catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
       catch{return ClassifyTlsHttpResponse(response);}
      }
      return ClassifyTlsHttpResponse(response);
     }
    }
   }catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
   catch(OperationCanceledException){return "HTTPS_TIMEOUT";}
   catch(Exception ex){return ClassifyHttpsFailure(ex);}
  }
  // A provider's answer for a Google host can list several proxy addresses and one of them may be down (GeoHide's pool did on 2026-10-11).
  // Validation passes when at least one of the first four answer addresses completes a certificate-valid TLS handshake for that host;
  // checking only the first address made enabling fail at random. All answer addresses must still be public (checked by the caller).
  static readonly AsyncLocal<System.Collections.Concurrent.ConcurrentDictionary<string,string>> validatedIpsScope=new();
  static readonly AsyncLocal<System.Collections.Concurrent.ConcurrentDictionary<string,string[]>> validatedIpSetsScope=new();
  static async Task<string> FirstTls(string[] addresses,string host,CancellationToken ct) {
   var tested=addresses.Take(4).ToArray();
   var results=await Task.WhenAll(tested.Select(a=>Tls(a,host,ct)));
   string detail=SelectTlsResult(results,out int chosen);
   if(chosen>=0&&validatedIpsScope.Value is {} bag)bag[host]=tested[chosen];
   if(validatedIpSetsScope.Value is {} setBag){
    var okSet=tested.Where((_,idx)=>results[idx].StartsWith("TLS_OK",StringComparison.Ordinal)&&!ProxyBlocked(results[idx])).Distinct(StringComparer.Ordinal).ToArray();
    if(okSet.Length>0)setBag[host]=okSet;
   }
   return detail;
  }
  // Keep the clean IP for a hosts pin, but retain warnings from siblings for Doctor and failover.
  static string WithHttpWarnings(string selected,IEnumerable<string> results)=>
   string.Join("; ",results.Where(Doctor.IsHttpRefusal).Prepend(selected).Distinct(StringComparer.Ordinal));
  internal static string SelectTlsResult(string[] results,out int chosen) {
   chosen=Array.FindIndex(results,r=>r.StartsWith("TLS_OK",StringComparison.Ordinal)&&!Doctor.IsHttpRefusal(r));
   if(chosen<0)chosen=Array.FindIndex(results,r=>r.StartsWith("TLS_OK",StringComparison.Ordinal));
   return chosen>=0?WithHttpWarnings(results[chosen],results):results.FirstOrDefault(r=>r=="NETWORK_ADMISSION_TIMEOUT")??results[0];
  }
  internal static bool ProxyBlocked(string detail)=>Doctor.IsAntiBotRedirect(detail)||Doctor.HttpStatusCodes(detail).Contains(429);
  internal static bool HasProxyRefusal(Candidate c)=>c!=null&&(ProxyBlocked(c.DohTls)||ProxyBlocked(c.PlainTls)||ProxyBlocked(c.DohTlsV6)||c.TargetTls?.Values.Any(ProxyBlocked)==true);
  internal static async Task<Candidate> CheckCandidate(string ip,string template=null,bool includePlain=false,CancellationToken ct=default,IBenchTransport transport=null,Func<string[],string,CancellationToken,Task<string>> tlsProbe=null,Func<bool> ipv6Active=null,Func<string,int,string,bool,int,CancellationToken,Task<Reply>> plainProbe=null) {
   if(!NetworkLifetime.IsWorker&&transport==null&&tlsProbe==null&&plainProbe==null) {
    using var session=NetworkLifetime.OpenSession();
    // One batch per pin. The worker runs host/type queries concurrently and preserves every existing
    // DoH/TLS verdict. The envelope covers the original DNS + TLS phases (and explicit plain diagnostics).
    int envelopeMs=13000+(includePlain?(Hosts.Length+1)*6000:0);
    return await NetworkLifetime.Run<Candidate>("candidate",new{Ip=ip,Template=template??DefaultTemplate,IncludePlain=includePlain},envelopeMs,ct);
   }
   using var owner=CancellationTokenSource.CreateLinkedTokenSource(ct);ct=owner.Token;
   var owned=new List<Task>();
   Task<T> Track<T>(Task<T> work){owned.Add(work);return work;}
   using var live=new LiveTransport();
   transport??=live;
   var runPlain=plainProbe??Wire.ProbeAsync;
   try {
   var spec=new ProfileSpec{Id="preflight",Template=template??DefaultTemplate,Servers=new[]{ip}};
   var tasks=new List<Task<Reply>>();
   // A truncated UDP query may finish over TCP. Distinguish the requests by origin,
   // preserving the actual transport of each reply in the diagnostic output.
   var plainA=new Dictionary<string,(Task<Reply> Udp,Task<Reply> Tcp)>();
   var allHosts=Hosts.Concat(new[]{"www.microsoft.com"}).ToArray();
   foreach(string h in allHosts)foreach(int type in new[]{1,28}) {
    if(includePlain) {
     var udp=Track(runPlain(h,type,ip,false,1800,ct));var tcp=Track(runPlain(h,type,ip,true,1800,ct));
     tasks.Add(udp);tasks.Add(tcp);
     if(type==1)plainA[h]=(udp,tcp);
    }
    tasks.Add(Track(transport.QueryAsync(spec,ip,h,type,6000,ct)));
   }
   var replies=await Task.WhenAll(tasks);
   var d=replies.FirstOrDefault(r=>r.Host==Target&&r.Type==1&&r.Transport.StartsWith("DoH"));
   bool v6Live=(ipv6Active??HasActiveIpv6Connectivity)();
   var validatedIps=new System.Collections.Concurrent.ConcurrentDictionary<string,string>(StringComparer.OrdinalIgnoreCase);
   var validatedIpSets=new System.Collections.Concurrent.ConcurrentDictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
   var prevValidatedBag=validatedIpsScope.Value;validatedIpsScope.Value=validatedIps;
   var prevValidatedSets=validatedIpSetsScope.Value;validatedIpSetsScope.Value=validatedIpSets;
   var tlsByHost=new Dictionary<string,Task<string>>();
   try {
   foreach(string host in Hosts){
    var h0=replies.FirstOrDefault(r=>r.Host==host&&r.Type==1&&r.Transport.StartsWith("DoH"));
    bool hasAddrs=h0!=null&&h0.Code=="DNS_OK"&&h0.Addresses!=null&&h0.Addresses.Length>0;
    if(!hasAddrs)tlsByHost[host]=Track(Task.FromResult("Not tested: "+(h0?.Code??"NO_DOH_REPLY")));
    else if(!h0.Addresses.All(AddressPolicy.ProtectedDestination))tlsByHost[host]=Track(Task.FromResult(AnswerSanity.Code));
    else tlsByHost[host]=Track((tlsProbe??FirstTls)(h0.Addresses,host,ct));
   }
   } finally { validatedIpsScope.Value=prevValidatedBag;validatedIpSetsScope.Value=prevValidatedSets; }
   // Probe IPv6 TLS on all target hosts returning public AAAA when host IPv6 is active, or on the first AAAA host for diagnostics.
   var validatedV6Ips=new System.Collections.Concurrent.ConcurrentDictionary<string,string>(StringComparer.OrdinalIgnoreCase);
   var validatedV6Sets=new System.Collections.Concurrent.ConcurrentDictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
   var prevV6Bag=validatedIpsScope.Value;validatedIpsScope.Value=validatedV6Ips;
   var prevV6Sets=validatedIpSetsScope.Value;validatedIpSetsScope.Value=validatedV6Sets;
   var tls6ByHost=new Dictionary<string,Task<string>>();
   try {
   foreach(string host in Hosts){
    var h6=replies.FirstOrDefault(r=>r.Host==host&&r.Type==28&&r.Transport.StartsWith("DoH"));
    if(h6!=null&&h6.Code=="DNS_OK"&&h6.Addresses!=null&&h6.Addresses.Length>0&&h6.Addresses.All(AddressPolicy.ProtectedDestination)){
     if(v6Live||tls6ByHost.Count==0||string.Equals(host,Target,StringComparison.OrdinalIgnoreCase)){
      tls6ByHost[host]=Track((tlsProbe??FirstTls)(h6.Addresses,host,ct));
     }
    }
   }
   } finally { validatedIpsScope.Value=prevV6Bag;validatedIpSetsScope.Value=prevV6Sets; }
   string normTemplate=DohTemplatePolicy.Normalize(template??DefaultTemplate);
   string matchedProfileId=ProfileCatalog.BuiltIn.Profiles.FirstOrDefault(p=>DohTemplatePolicy.AreEqual(p.Template,normTemplate))?.Id;
   string dt=await tlsByHost[Target];
   // IPv4 A/DoH validation must not be killed by AAAA SERVFAIL/REFUSED/timeout on Smart DNS providers without IPv6.
   bool dohAllOk=d!=null&&d.Code=="DNS_OK"&&replies.Where(r=>r.Transport.StartsWith("DoH")&&r.Host!="www.microsoft.com"&&r.Type==1).All(r=>r.Code=="DNS_OK");
   bool dValid=dohAllOk&&dt.StartsWith("TLS_OK");
   var targetTls=new Dictionary<string,string>();
   var targetValidatedA=new Dictionary<string,string>();
   var targetValidatedAddresses=new Dictionary<string,string[]>();
   var targetValidatedAddressesV6=new Dictionary<string,string[]>();
   bool hostsAnsweredPublic=true;
   var targetAnswers=new Dictionary<string,string[]>();
   foreach(string host in Hosts){
    var hd=replies.FirstOrDefault(r=>r.Host==host&&r.Type==1&&r.Transport.StartsWith("DoH"));
    bool answeredPublic=hd!=null&&hd.Code=="DNS_OK"&&hd.Addresses!=null&&hd.Addresses.Length>0&&hd.Addresses.All(AddressPolicy.ProtectedDestination);
    hostsAnsweredPublic&=answeredPublic;
    string hostTls=await tlsByHost[host];
    targetTls[host]=hostTls;
    bool tlsD=answeredPublic&&hostTls.StartsWith("TLS_OK")&&!ProxyBlocked(hostTls);
    if(tlsD){
     if(validatedIpSets.TryGetValue(host,out var vset)&&vset!=null&&vset.Length>0){
      var cleanV4=vset.Where(a=>IPAddress.TryParse(a,out var parsed)&&parsed.AddressFamily==AddressFamily.InterNetwork&&AddressPolicy.ProtectedDestination(a)).Distinct(StringComparer.Ordinal).ToArray();
      if(cleanV4.Length>0)targetValidatedAddresses[host]=cleanV4;
     }
     if(validatedIps.TryGetValue(host,out var vip)&&!string.IsNullOrEmpty(vip)&&IPAddress.TryParse(vip,out var vipParsed)&&vipParsed.AddressFamily==AddressFamily.InterNetwork&&AddressPolicy.ProtectedDestination(vip)){
      targetValidatedA[host]=vip;
      if(!targetValidatedAddresses.ContainsKey(host))targetValidatedAddresses[host]=new[]{vip};
     }
    }
    dValid&=tlsD;
    targetAnswers[host]=dValid&&hd!=null&&hd.Addresses!=null?hd.Addresses:Array.Empty<string>();
   }
   bool targetTlsFailed=!dValid&&dohAllOk&&hostsAnsweredPublic&&targetTls.Values.Any(v=>!v.StartsWith("TLS_OK",StringComparison.Ordinal)&&!v.StartsWith("Not tested:",StringComparison.Ordinal)&&!v.StartsWith("DNS_",StringComparison.Ordinal)&&v!=AnswerSanity.Code);
   string[] targetA=dValid&&d!=null&&d.Addresses!=null?d.Addresses:Array.Empty<string>();

   var d6=replies.FirstOrDefault(r=>r.Host==Target&&r.Type==28&&r.Transport.StartsWith("DoH"));
   var targetAnswersV6=new Dictionary<string,string[]>();
   bool anyBogusV6=false;
   bool anyPublicV6=false;
   foreach(string host in Hosts){
    var hd6=replies.FirstOrDefault(r=>r.Host==host&&r.Type==28&&r.Transport.StartsWith("DoH"));
    targetAnswersV6[host]=hd6!=null&&hd6.Addresses!=null?hd6.Addresses:Array.Empty<string>();
    if(hd6!=null&&hd6.Code=="DNS_OK"&&hd6.Addresses!=null&&hd6.Addresses.Length>0){
     if(!hd6.Addresses.All(AddressPolicy.ProtectedDestination))anyBogusV6=true;
     else anyPublicV6=true;
    }
   }
   string[] targetAAAA=d6!=null&&d6.Addresses!=null?d6.Addresses:Array.Empty<string>();
   bool anyV6QueryErr=replies.Any(r=>r.Transport.StartsWith("DoH")&&r.Host!="www.microsoft.com"&&r.Type==28&&r.Code!="DNS_OK"&&r.Code!="DNS_NODATA");
   string dt6=anyV6QueryErr?"Not tested: AAAA_UNAVAILABLE":"Not tested: NODATA";
   string ipv6Status=anyV6QueryErr?"AAAA unavailable (dual-stack clients fall back to validated IPv4)":"NODATA (dual-stack clients fall back to validated IPv4)";
   if(anyBogusV6){
    dt6="DNS_UNEXPECTED_ANSWER: Bogon/private IPv6";
    ipv6Status="Warning: AAAA contains non-public IPv6 addresses";
    dValid=false;
   }else if(anyPublicV6&&tls6ByHost.Count>0){
    bool allV6Ok=true;
    string firstV6Fail=null;
    var v6Results=new List<string>();
    foreach(var kv in tls6ByHost){
     string res;
     try{res=await kv.Value;}
     catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
     catch(Exception ex){res=ex is OperationCanceledException?"HTTPS_TIMEOUT":ClassifyHttpsFailure(ex);}
     v6Results.Add(res);
     if(!res.StartsWith("TLS_OK",StringComparison.Ordinal)){allV6Ok=false;firstV6Fail??=res;}
     else if(!ProxyBlocked(res)&&validatedV6Sets.TryGetValue(kv.Key,out var v6set)&&v6set!=null&&v6set.Length>0){
      var cleanV6=v6set.Where(a=>IPAddress.TryParse(a,out var parsed)&&parsed.AddressFamily==AddressFamily.InterNetworkV6&&AddressPolicy.ProtectedDestination(a)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
      if(cleanV6.Length>0)targetValidatedAddressesV6[kv.Key]=cleanV6;
     }
    }
    dt6=WithHttpWarnings(firstV6Fail??v6Results[0],v6Results);
    if(allV6Ok){
     ipv6Status="Validated (IPv6 TLS passed)";
    }else if(v6Live){
     ipv6Status="IPV6_TARGET_TLS_FAILURE: AAAA present and host IPv6 is active, but IPv6 TLS returned "+(firstV6Fail??dt6);
     if(dohAllOk&&hostsAnsweredPublic)targetTlsFailed=true;
     dValid=false;
     targetValidatedAddressesV6.Clear();
    }else{
     ipv6Status="Warning: AAAA present but IPv6 TLS returned "+(firstV6Fail??dt6)+" (host IPv6 inactive/unreachable)";
    }
   }
   if(!dValid){
    targetA=Array.Empty<string>();
    foreach(string host in Hosts)targetAnswers[host]=Array.Empty<string>();
    targetValidatedA.Clear();
    targetValidatedAddresses.Clear();
    targetValidatedAddressesV6.Clear();
   }

   bool pValid=false;
   string pt="Not tested: standard preflight enforces encrypted DoH";
   string plainAssessment="Plaintext probes disabled in standard DoH preflight; explicit opt-in required";
   if(includePlain) {
    var u=await plainA[Target].Udp;
    var tcp=await plainA[Target].Tcp;
    var plainValidatedIps=new System.Collections.Concurrent.ConcurrentDictionary<string,string>(StringComparer.OrdinalIgnoreCase);
    var plainValidatedSets=new System.Collections.Concurrent.ConcurrentDictionary<string,string[]>(StringComparer.OrdinalIgnoreCase);
    var prevPlainBag=validatedIpsScope.Value;validatedIpsScope.Value=plainValidatedIps;
    var prevPlainSets=validatedIpSetsScope.Value;validatedIpSetsScope.Value=plainValidatedSets;
    var plainTlsByHost=new Dictionary<string,Task<string>>();
    var plainTcpTlsByHost=new Dictionary<string,Task<string>>();
    try {
     foreach(string host in Hosts){
      var hu=await plainA[host].Udp;
      var ht=await plainA[host].Tcp;
      bool hasAddrs=hu!=null&&hu.Code=="DNS_OK"&&hu.Addresses!=null&&hu.Addresses.Length>0;
      if(!hasAddrs)plainTlsByHost[host]=Track(Task.FromResult("Not tested: "+(hu?.Code??"NO_UDP_REPLY")));
      else if(!hu.Addresses.All(AddressPolicy.ProtectedDestination))plainTlsByHost[host]=Track(Task.FromResult(AnswerSanity.Code));
      else plainTlsByHost[host]=Track((tlsProbe??FirstTls)(hu.Addresses,host,ct));
      bool hasTcpAddrs=ht!=null&&ht.Code=="DNS_OK"&&ht.Addresses!=null&&ht.Addresses.Length>0;
      if(!hasTcpAddrs)plainTcpTlsByHost[host]=Track(Task.FromResult("Not tested: "+(ht?.Code??"NO_TCP_REPLY")));
      else if(!ht.Addresses.All(AddressPolicy.ProtectedDestination))plainTcpTlsByHost[host]=Track(Task.FromResult(AnswerSanity.Code));
      else if(hasAddrs&&hu.Addresses.Order().SequenceEqual(ht.Addresses.Order()))plainTcpTlsByHost[host]=plainTlsByHost[host];
      else plainTcpTlsByHost[host]=Track((tlsProbe??FirstTls)(ht.Addresses,host,ct));
     }
    } finally { validatedIpsScope.Value=prevPlainBag;validatedIpSetsScope.Value=prevPlainSets; }
    pt=await plainTlsByHost[Target];
    pValid=u!=null&&u.Code=="DNS_OK"&&tcp!=null&&tcp.Code=="DNS_OK"&&pt.StartsWith("TLS_OK")&&u.Addresses!=null&&tcp.Addresses!=null&&u.Addresses.All(AddressPolicy.ProtectedDestination)&&tcp.Addresses.All(AddressPolicy.ProtectedDestination)&&replies.Where(r=>(r.Transport=="UDP"||r.Transport=="TCP")&&r.Host!="www.microsoft.com").All(r=>r.Type!=1||r.Code=="DNS_OK");
    bool same=true;
    var plainResults=new List<string>();
    foreach(string host in Hosts){
     var hd=replies.FirstOrDefault(r=>r.Host==host&&r.Type==1&&r.Transport.StartsWith("DoH"));
     var hu=await plainA[host].Udp;
     var ht=await plainA[host].Tcp;
     string hostPlainTls=await plainTlsByHost[host];
     string hostTcpTls=await plainTcpTlsByHost[host];
     plainResults.Add(hostPlainTls);plainResults.Add(hostTcpTls);
     bool udpOk=hu!=null&&hu.Code=="DNS_OK"&&hu.Addresses!=null&&hu.Addresses.Length>0&&hu.Addresses.All(AddressPolicy.ProtectedDestination)&&hostPlainTls.StartsWith("TLS_OK");
     bool tcpOk=ht!=null&&ht.Code=="DNS_OK"&&ht.Addresses!=null&&ht.Addresses.Length>0&&ht.Addresses.All(AddressPolicy.ProtectedDestination)&&hostTcpTls.StartsWith("TLS_OK");
     bool udpTcpConsistent=udpOk&&tcpOk&&(
      hu.Addresses.Order().SequenceEqual(ht.Addresses.Order())||
      (hu.Addresses.All(a=>!Wire.IsDirectGoogleIpv4(a))&&ht.Addresses.All(a=>!Wire.IsDirectGoogleIpv4(a))));
     pValid&=udpTcpConsistent;
     bool dohPlainConsistent=false;
     if(hd!=null&&hd.Addresses!=null&&hd.Addresses.Length>0&&udpOk&&tcpOk){
      bool covered=hu.Addresses.Concat(ht.Addresses).All(a=>hd.Addresses.Contains(a,StringComparer.Ordinal));
      bool rotatingSniPool=hd.Addresses.All(a=>AddressPolicy.ProtectedDestination(a)&&!Wire.IsDirectGoogleIpv4(a))&&
       hu.Addresses.All(a=>!Wire.IsDirectGoogleIpv4(a))&&ht.Addresses.All(a=>!Wire.IsDirectGoogleIpv4(a));
      dohPlainConsistent=covered||rotatingSniPool;
     }
     same&=dohPlainConsistent;
     // Unavailable AAAA does not invalidate working IPv4. Positive plain AAAA answers
     // need public, encrypted corroboration to avoid a second, unchecked resolver path.
     foreach(var v6 in replies.Where(r=>r.Host==host&&r.Type==28&&(r.Transport=="UDP"||r.Transport=="TCP"))){
      if(v6.Addresses==null||v6.Addresses.Length==0)continue;
      if(!dValid||v6.Code!="DNS_OK"||!v6.Addresses.All(a=>AddressPolicy.ProtectedDestination(a)&&targetAnswersV6[host].Contains(a,StringComparer.OrdinalIgnoreCase))){
       pValid=false;same=false;
      }
     }
    }
    pt=WithHttpWarnings(pt,plainResults);
    if(dValid&&!same)pValid=false;
    if(pValid&&!dValid){
     // Populate TargetAnswers, TargetValidatedA and TargetValidatedAddresses from validated UDP/TCP answers when DoH failed in Plain DNS mode.
     targetA=u!=null&&u.Addresses!=null?u.Addresses:Array.Empty<string>();
     foreach(string host in Hosts){
      var hu=await plainA[host].Udp;
      targetAnswers[host]=hu!=null&&hu.Addresses!=null?hu.Addresses:Array.Empty<string>();
      if(plainValidatedSets.TryGetValue(host,out var pvset)&&pvset!=null&&pvset.Length>0){
       var cleanPv=pvset.Where(a=>IPAddress.TryParse(a,out var parsed)&&parsed.AddressFamily==AddressFamily.InterNetwork&&AddressPolicy.ProtectedDestination(a)).Distinct(StringComparer.Ordinal).ToArray();
       if(cleanPv.Length>0)targetValidatedAddresses[host]=cleanPv;
      }
      if(plainValidatedIps.TryGetValue(host,out var pvip)&&!string.IsNullOrEmpty(pvip)&&IPAddress.TryParse(pvip,out var pvipParsed)&&pvipParsed.AddressFamily==AddressFamily.InterNetwork&&AddressPolicy.ProtectedDestination(pvip)){
       targetValidatedA[host]=pvip;
       if(!targetValidatedAddresses.ContainsKey(host))targetValidatedAddresses[host]=new[]{pvip};
      }
     }
    }
    plainAssessment=dValid&&!same?"DNS_UNEXPECTED_ANSWER: UDP/TCP differ from pinned encrypted DoH; possible DNS interception/TUN":pValid?"Plaintext probes validated (diagnostic mode only)":"Plaintext validation failed";
   }

   ct.ThrowIfCancellationRequested();
   string candTransport=includePlain?(dValid&&pValid?"DoH+Plain":pValid?"Plain DNS":dValid?"DoH":"DoH+Plain"):"DoH";
   return new Candidate{Server=ip,ProfileId=matchedProfileId,Template=normTemplate,Transport=candTransport,DohValidated=dValid,PlainValidated=pValid,TargetTlsFailed=targetTlsFailed,TargetA=targetA,TargetAAAA=targetAAAA,TargetAnswers=targetAnswers,TargetAnswersV6=targetAnswersV6,TargetValidatedA=targetValidatedA,TargetValidatedAddresses=targetValidatedAddresses,TargetValidatedAddressesV6=targetValidatedAddressesV6,TargetTls=targetTls,DohTls=dt,DohTlsV6=dt6,PlainTls=pt,Ipv6Status=ipv6Status,Probes=replies,PlainAssessment=plainAssessment};
   } finally {
    owner.Cancel();
    // Every started host/IPv6 task remains owned even when an earlier sibling faults.
    try{await Task.WhenAll(owned);}catch{ /* Preserve the original result/fault after observing all siblings. */ }
   }
  }
  public static async Task<Candidate[]> NetworkCandidates(string[] servers=null,string template=null,bool includePlain=false,CancellationToken ct=default) {
   string[] targetServers=servers!=null&&servers.Length>0?servers
    :(string.IsNullOrWhiteSpace(template)||DohTemplatePolicy.AreEqual(template,DefaultTemplate)?Servers:await Bootstrap.PinnedAsync(template,ct).ConfigureAwait(false));
   if(targetServers==null||targetServers.Length==0)return Array.Empty<Candidate>();
   // One read-only worker for the whole preflight instead of one process per DNS/TLS query.
   using var session=NetworkLifetime.OpenSession();
   var results=await Task.WhenAll(targetServers.Select(ip=>CheckCandidate(ip,template,includePlain,ct)));
   ct.ThrowIfCancellationRequested();return results;
  }
  internal static string SummarizeIpv6(Candidate[] candidates,bool hostIpv6Active) {
   var list=candidates??Array.Empty<Candidate>();
   var v6Addrs=list.SelectMany(c=>(c.TargetAAAA??Array.Empty<string>()).Concat(c.TargetAnswersV6!=null?c.TargetAnswersV6.Values.SelectMany(v=>v??Array.Empty<string>()):Array.Empty<string>())).Where(s=>!string.IsNullOrWhiteSpace(s)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
   bool unavailable=list.Any(c=>c.DohTlsV6=="Not tested: AAAA_UNAVAILABLE"||
    (c.Probes??Array.Empty<Reply>()).Any(r=>r.Type==28&&r.Host!="www.microsoft.com"&&r.Transport?.StartsWith("DoH",StringComparison.Ordinal)==true&&r.Code!="DNS_OK"&&r.Code!="DNS_NODATA"));
   if(v6Addrs.Length==0){
    if(unavailable||list.Length==0)return "AAAA_UNAVAILABLE: No complete AAAA result from the resolver.";
    return "DNS_NODATA: No AAAA records returned by resolver; dual-stack clients fall back to validated IPv4 path.";
   }
   bool anyBogus=list.Any(c=>(c.DohTlsV6??"").StartsWith("DNS_UNEXPECTED_ANSWER",StringComparison.Ordinal)||(c.Ipv6Status??"").Contains("non-public",StringComparison.OrdinalIgnoreCase));
   if(anyBogus){
    return "IPV6_BOGUS_ANSWER: Resolver returned non-public or bogus AAAA records ("+string.Join(", ",v6Addrs.Take(4))+").";
   }
   var withAnswers=list.Where(c=>c.TargetAAAA?.Length>0||c.TargetAnswersV6?.Values.Any(v=>v?.Length>0)==true).ToArray();
   if(withAnswers.All(c=>(c.DohTlsV6??"").StartsWith("TLS_OK",StringComparison.Ordinal))){
    if(unavailable)return "AAAA_UNAVAILABLE: Some AAAA queries failed; other addresses passed IPv6 TLS.";
    return "DUAL_STACK_ACTIVE: Resolver returned AAAA records ("+string.Join(", ",v6Addrs.Take(4))+") and IPv6 TLS handshake succeeded.";
   }
   string sampleErr=withAnswers.Select(c=>c.DohTlsV6).FirstOrDefault(s=>!string.IsNullOrWhiteSpace(s)&&!s.StartsWith("TLS_OK",StringComparison.Ordinal)&&!s.StartsWith("Not tested",StringComparison.Ordinal))??"HTTPS_TCP_FAILURE";
   if(hostIpv6Active){
    return "IPV6_TARGET_TLS_FAILURE: Resolver returned AAAA records ("+string.Join(", ",v6Addrs.Take(4))+"), host IPv6 is active, and IPv6 TLS failed ("+sampleErr+").";
   }
   return "IPV6_UNREACHABLE_FALLBACK_IPV4: Resolver returned AAAA records ("+string.Join(", ",v6Addrs.Take(4))+"), but host IPv6 is inactive/unreachable ("+sampleErr+"); clients fall back to validated IPv4.";
  }
  public static async Task<object> Network(string[] servers=null,string template=null,bool includePlain=false,CancellationToken ct=default) {
   string beforeRev=EvidenceContext.NetworkRevision();
   var candidates=await NetworkCandidates(servers,template,includePlain,ct);
   string afterRev=EvidenceContext.NetworkRevision();
   bool contextStale=!string.IsNullOrEmpty(beforeRev)&&!string.IsNullOrEmpty(afterRev)&&!string.Equals(beforeRev,afterRev,StringComparison.Ordinal);
   string normResolver=DohTemplatePolicy.Normalize(!string.IsNullOrWhiteSpace(template)?template:DefaultTemplate);
   foreach(var c in candidates){
    if(c==null)continue;
    c.NetworkRevision=afterRev??beforeRev;
    if(string.IsNullOrEmpty(c.Template))c.Template=normResolver;
    if(contextStale){
     c.ContextStale=true;
     c.DohValidated=false;
     c.PlainValidated=false;
     c.TargetA=Array.Empty<string>();
     c.TargetAnswers?.Clear();
     c.TargetAnswersV6?.Clear();
     c.TargetValidatedA?.Clear();
     c.TargetValidatedAddresses?.Clear();
     c.TargetValidatedAddressesV6?.Clear();
    }
   }
   string ipv6Report=SummarizeIpv6(candidates,HasActiveIpv6Connectivity());
   bool proxyRefused=candidates.Any(HasProxyRefusal);
   bool anyOk=!contextStale&&candidates.Any(c=>(c.DohValidated||c.PlainValidated)&&!c.TargetTlsFailed&&!HasProxyRefusal(c)&&!c.ContextStale);
   string l4Verdict=contextStale?"STALE_CONTEXT":
    proxyRefused?"ANTIBOT_OR_HTTP_REFUSAL":
    anyOk?"OK":
    candidates.Any(c=>(c.DohTls??"").Contains("TIMEOUT",StringComparison.OrdinalIgnoreCase)||(c.PlainTls??"").Contains("TIMEOUT",StringComparison.OrdinalIgnoreCase))?"TIMEOUT":
    "TLS_FAILURE";
   return new {Version=AppInfo.Version,TimestampUtc=DateTime.UtcNow,Resolver=normResolver,NetworkRevision=afterRev??beforeRev,ContextStale=contextStale,Target,Protocol="RFC8484 HTTP/2 with default TLS validation",ProxyRefused=proxyRefused,L4Verdict=l4Verdict,Candidates=candidates,Ipv6=ipv6Report,Application="AUTH_REQUIRED_FOR_E2E_TEST",Trust="Provider can route selected TLS through its SNI proxy; deployed infrastructure not independently audited"};
  }
  internal static async Task<(ProcessStartInfo Info,Action Verify)> PrepareReaderLaunch(string[] servers,string template,string profileName,string[] targets,string nonce) {
   if(IsAdmin())throw new InvalidOperationException("READ_SESSION_ADMIN_FORBIDDEN");
   if(!IsKnownScope(targets)||!System.Text.RegularExpressions.Regex.IsMatch(nonce,"^[a-f0-9]{32}$"))throw new ArgumentException("READ_SESSION_SCOPE_INVALID");
   var staged=await Task.Run(()=>ScriptStore.Prepare(false));ScriptStore.Verify(staged);
   var info=SystemModulesOnly(new ProcessStartInfo(PowerShell){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,StandardInputEncoding=new UTF8Encoding(false),StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8});
   foreach(string a in new[]{"-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",staged.Script("Engine.ps1"),"-Action","prepare","-ReadOnlySession","-ReadSessionId",nonce,"-Targets",string.Join(",",targets)})info.ArgumentList.Add(a);
   if(servers?.Length>0){info.ArgumentList.Add("-Servers");info.ArgumentList.Add(string.Join(",",servers));}
   if(!string.IsNullOrWhiteSpace(template)){info.ArgumentList.Add("-Template");info.ArgumentList.Add(template);}
   if(!string.IsNullOrWhiteSpace(profileName)){info.ArgumentList.Add("-ProfileName");info.ArgumentList.Add(profileName);}
   return(info,()=>ScriptStore.Verify(staged));
  }
  public static async Task<(int Code,string Output)> Engine(string action,bool trust=false,bool plain=false,string[] servers=null,string template=null,string profileName=null,CancellationToken cancellationToken=default,TimeSpan? deadline=null,bool repair=false,string expectedRevision=null,string[] targetScope=null,long? expectedUntilMs=null,long? notAfterMs=null,string expectedRouteContext=null,string[] expectedRouteDestinations=null,ConflictActionOptions conflictOptions=null,BrowserActionOptions browserOptions=null) {
   bool mutating=action=="enable"||action=="restore"||action=="resolve-conflicts"||action=="rollback-conflicts"||action=="browser-inject"||action=="browser-rollback";
   if(mutating&&!ReceiptHold.Admitted)return(1,"{\"Code\":\"DURABLE_ADMISSION_FAILED\"}");
   TimeSpan limit=deadline??Deadline(action);
   cancellationToken.ThrowIfCancellationRequested();
   ScriptStore.Prepared prepared;
   try{bool admin=IsAdmin();prepared=await Task.Run(()=>ScriptStore.Prepare(admin));ScriptStore.Verify(prepared);}
   catch(Exception ex){return(1,JsonSerializer.Serialize(new{State="Failed (restorable)",Code=ex.Message.StartsWith("SCRIPT_TAMPERED")?"SCRIPT_TAMPERED":"SCRIPT_STORE_FAILED",Detail=ex.Message},JsonOptions));}
   var info=SystemModulesOnly(new ProcessStartInfo(PowerShell){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,StandardInputEncoding=new UTF8Encoding(false),StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8});
   // -WriterVersion: the engine stamps it into the journal, so an older program can tell that a newer one wrote the bridge.
   // -EngineService: the engine asks this process for its read-only network work (preflight, Windows resolver
   // answers, route context) over the two pipes above instead of starting this exe again for every question.
   foreach(string a in new[]{"-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",prepared.Script("Engine.ps1"),"-Action",action,"-ExePath",prepared.ExePath,"-WriterVersion",AppInfo.Version,"-EngineService"})info.ArgumentList.Add(a);
   if(trust)info.ArgumentList.Add("-TrustProxy");if(plain)info.ArgumentList.Add("-Plain");if(repair&&action=="enable")info.ArgumentList.Add("-Repair");
   if(conflictOptions!=null&&(action=="resolve-conflicts"||action=="rollback-conflicts")){
    if(conflictOptions.Stale)info.ArgumentList.Add("-ResolveStale");
    if(conflictOptions.Nrpt)info.ArgumentList.Add("-ResolveNrpt");
    if(conflictOptions.Hosts)info.ArgumentList.Add("-ResolveHosts");
    if(conflictOptions.Doh)info.ArgumentList.Add("-ResolveDoh");
    if(conflictOptions.Firewall)info.ArgumentList.Add("-ResolveFirewall");
    if(conflictOptions.AltHosts)info.ArgumentList.Add("-AltHosts");
    if(conflictOptions.Zapret)info.ArgumentList.Add("-ResolveZapret");
    if(conflictOptions.PermanentCleanup)info.ArgumentList.Add("-PermanentCleanup");
   }
   if(browserOptions!=null&&(action=="browser-inject"||action=="browser-rollback")){
    if(action=="browser-inject"&&browserOptions.BrowserIds!=null&&browserOptions.BrowserIds.Length>0){info.ArgumentList.Add("-BrowserIds");info.ArgumentList.Add(string.Join(",",browserOptions.BrowserIds));}
    if(action=="browser-inject"&&browserOptions.QuicCompat)info.ArgumentList.Add("-BrowserQuicCompat");
    if(action=="browser-inject"&&browserOptions.FirefoxDirect)info.ArgumentList.Add("-FirefoxDirect");
    if(action=="browser-rollback"&&!string.IsNullOrWhiteSpace(browserOptions.OnlyBrowserId)){info.ArgumentList.Add("-OnlyBrowserId");info.ArgumentList.Add(browserOptions.OnlyBrowserId);}
   }
   // Targets and the default profile are handed to the engine from the one catalog; the engine holds no copy of its own.
   if(targetScope!=null&&!IsKnownScope(targetScope))throw new ArgumentException("Unsupported native scope");
   info.ArgumentList.Add("-Targets");info.ArgumentList.Add(string.Join(",",targetScope??Targets));
   if((servers==null||servers.Length==0)&&string.IsNullOrWhiteSpace(template))servers=Servers;
   if(string.IsNullOrWhiteSpace(template))template=DefaultTemplate;
   if(servers!=null&&servers.Length>0){info.ArgumentList.Add("-Servers");info.ArgumentList.Add(string.Join(",",servers));}
   info.ArgumentList.Add("-Template");info.ArgumentList.Add(template);
   if(!string.IsNullOrWhiteSpace(profileName)){info.ArgumentList.Add("-ProfileName");info.ArgumentList.Add(profileName);}
   if(expectedRevision!=null){if(!System.Text.RegularExpressions.Regex.IsMatch(expectedRevision,"^[A-F0-9]{64}$")||expectedUntilMs==null)throw new ArgumentException("Invalid prepared native revision/window");info.ArgumentList.Add("-ExpectedRevision");info.ArgumentList.Add(expectedRevision);info.ArgumentList.Add("-ExpectedUntilMs");info.ArgumentList.Add(expectedUntilMs.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));}
   if(notAfterMs!=null){info.ArgumentList.Add("-NotAfterMs");info.ArgumentList.Add(notAfterMs.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));}
   if(expectedRevision!=null&&expectedRouteContext!=null){if(!System.Text.RegularExpressions.Regex.IsMatch(expectedRouteContext,"^[A-F0-9]{64}$"))throw new ArgumentException("Invalid prepared route context");info.ArgumentList.Add("-ExpectedRouteContext");info.ArgumentList.Add(expectedRouteContext);}
   if(expectedRouteDestinations!=null){info.ArgumentList.Add("-ExpectedRouteDestinations");info.ArgumentList.Add(PreparedRouteArgument(expectedRevision,expectedRouteContext,expectedRouteDestinations));}
   var launch=StartEngineProcess(info);
   if(launch.Process==null)return(1,launch.Failure);
   using(var p=launch.Process){
    PerfLog.ChildStarted(p);
    using(var cts=CancellationTokenSource.CreateLinkedTokenSource(cancellationToken)){
     cts.CancelAfter(limit);
     var stdout=p.StandardOutput.ReadToEndAsync(cts.Token);
     // Started before the first answer can be asked for: the channel drains stderr from here on.
     bool allowZapretMutation=IsAdmin()&&ReceiptHold.Admitted&&((action=="resolve-conflicts"&&conflictOptions?.Zapret==true)||action=="rollback-conflicts"||action=="restore");
     bool allowBrowserMutation=IsAdmin()&&ReceiptHold.Admitted&&action=="browser-inject";
     bool allowBrowserRollback=IsAdmin()&&ReceiptHold.Admitted&&(action=="enable"||action=="browser-rollback"||action=="restore");
     using var channel=new EngineChannel.Attached(p,cts.Token,allowZapretMutation,allowBrowserMutation,allowBrowserRollback);
     try{
      await p.WaitForExitAsync(cts.Token);
      string output=await stdout;string err=channel.Errors;
      if(mutating)return MutationEngineResult(action,p.ExitCode,output,err);
      if(string.IsNullOrWhiteSpace(output))output=JsonSerializer.Serialize(new{State="Failed (restorable)",Code="ENGINE_ERROR",Detail=err},JsonOptions);
      return(p.ExitCode,output);
     }catch(OperationCanceledException){
      bool terminal=await Recovery.TerminateChild(p);
      bool drained=channel.WaitForDrain(2000);
      if(!terminal||!drained)ReceiptHold.Uncertain=true;
      // The caller cancelled (window closed / operation replaced): that is not a Windows timeout and must never read as "WMI does not answer".
      if(cancellationToken.IsCancellationRequested)throw;
      bool confirmed=terminal&&drained;
      return(1460,JsonSerializer.Serialize(new{State="Failed (restorable)",Code=confirmed?"ENGINE_TIMEOUT":"ENGINE_TERMINATION_UNCONFIRMED",Detail=confirmed?"Engine deadline elapsed; terminal exit confirmed":"Engine deadline elapsed; terminal exit is unconfirmed. Durable uncertainty retained."},JsonOptions));
     }
    }
   }
  }
  // O1-02 (C01/R03): additive structured snapshot view on --status output. Every pre-existing
   // field is preserved; the Snapshot object is the same StatusProjection the window, tray and
   // Doctor read. Status readback is not wire proof, so layers stay Unknown unless the engine's
   // TransportProof says otherwise — --status alone never claims TransportVerified.
   internal static string AppendSnapshotProjection(string statusJson){
    try{
     var node=System.Text.Json.Nodes.JsonNode.Parse(statusJson) as System.Text.Json.Nodes.JsonObject;
     if(node==null)return statusJson;
     string Text(string name)=>node.TryGetPropertyValue(name,out var v)&&v!=null?v.ToString():"";
     string state=Text("State"),phase=Text("JournalPhase"),protocol=Text("Protocol"),proof=Text("TransportProof");
     bool active=node.TryGetPropertyValue("Active",out var av)&&av!=null&&av.GetValue<bool>();
     bool alt=node.TryGetPropertyValue("AltHostsActive",out var al)&&al!=null&&al.GetValue<bool>();
     string rev=EvidenceContext.Hash(state+"|"+phase+"|"+protocol+"|"+(active?"1":"0")+"|"+(alt?"1":"0"))??"unknown";
     var ctx=new SnapshotContext("cli-status",rev,rev,0,null,DateTimeOffset.UtcNow);
     var layerState=proof.Length>0&&!proof.Equals("Not verified on wire",StringComparison.OrdinalIgnoreCase)?VerificationState.Verified:VerificationState.Unknown;
     var layers=new[]{new LayerVerification("dns",layerState,"",null,ctx.CapturedUtc),new LayerVerification("tls",layerState,"",null,ctx.CapturedUtc)};
     var snap=new StateSnapshot(ctx,
      state=="Not configured"?ConfigurationState.Unconfigured:ConfigurationState.Ready,
      phase=="Active"?SystemChangesState.Applied:phase=="Applying"?SystemChangesState.Applying:phase=="Restoring"?SystemChangesState.Restoring:phase=="Restored"?SystemChangesState.NoOwnedChanges:phase=="Failed"?SystemChangesState.Partial:SystemChangesState.Unknown,
      alt?ConnectionModeState.HostsReserve:protocol=="DoH"?ConnectionModeState.ManagedDoH:protocol=="Plain DNS"?ConnectionModeState.Direct:ConnectionModeState.Uncertain,
      ClientState.Unknown,PatcherState.Unchecked,
      phase=="Failed"||phase=="Restoring"?RecoveryState.Required:RecoveryState.None,
      BackgroundTaskState.Terminal,UpdateAreaState.Unknown,layers);
     var proj=StatusProjection.Project(snap,ctx,new[]{"dns","tls"});
     node["Snapshot"]=new System.Text.Json.Nodes.JsonObject{
      ["Configured"]=proj.Configured,["Checking"]=proj.Checking,["TransportVerified"]=proj.TransportVerified,["ClientResponded"]=proj.ClientResponded,
      ["SemanticStage"]=proj.SemanticStage,["Verdict"]=proj.Verdict.ToString(),["ReasonCode"]=proj.ReasonCode};
     return node.ToJsonString();
    }catch{return statusJson;}
   }
   internal static (Process Process,string Failure) StartEngineProcess(ProcessStartInfo info) {
   static string Failure(string detail)=>JsonSerializer.Serialize(new{State="Not changed",Code="ENGINE_START_FAILED",Detail=detail},JsonOptions);
   try {
    var process=Process.Start(info);
    return process==null?(null,Failure("Could not start PowerShell process")):(process,null);
   }catch(System.ComponentModel.Win32Exception ex){return(null,Failure(ex.Message));}
  }
  internal static (int Code,string Output) MutationEngineResult(string action,int exitCode,string output,string error) {
   try {
    if(!string.IsNullOrWhiteSpace(output)){
     using var doc=JsonDocument.Parse(output);
     var root=doc.RootElement;
     if(root.ValueKind==JsonValueKind.Object&&
      ((root.TryGetProperty("State",out var state)&&state.ValueKind==JsonValueKind.String)||
       (action=="restore"&&root.TryGetProperty("Result",out var result)&&result.ValueKind==JsonValueKind.String)))return(exitCode,output);
    }
   }catch(JsonException){}
   static string Bounded(string text)=>text==null?null:text[..Math.Min(text.Length,2048)];
   return(exitCode==0?1:exitCode,JsonSerializer.Serialize(new{State="Failed (restorable)",Code="ENGINE_ERROR",
    Reason="INVALID_ENGINE_RESPONSE",EngineExitCode=exitCode,EngineOutput=Bounded(output),Detail=Bounded(error)},JsonOptions));
  }
  internal static bool IsAdmin()=>new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
  static partial void OverrideMutationReceiptForTests(string id,ref bool handled,ref string path);
  static string MutationReceipt(string id){bool handled=false;string path=null;OverrideMutationReceiptForTests(id,ref handled,ref path);return handled?path:Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),AppIdentity.StorageName,"operation-"+id+".json");}
  internal static string MutationReceiptPath(string id)=>MutationReceipt(id);
  // `started` runs right after Windows created the elevated process, i.e. after the user confirmed the UAC prompt (the window says what is happening now).
  // The command line of the elevated child. --not-after-ms is the moment this window stops waiting: a UAC prompt left open can still be
  // approved later, and the child then refuses (ELEVATION_EXPIRED) instead of changing Windows unobserved.
  static string PreparedRouteArgument(string revision,string route,string[] destinations) {
   var addresses=RouteContext.CanonicalAddresses(destinations);
   if(string.IsNullOrEmpty(revision)||string.IsNullOrEmpty(route)||addresses==null||addresses.Any(a=>!PublicIp(a)))throw new ArgumentException("Invalid prepared route destinations");
   return string.Join(",",addresses);
  }
  internal static string QuoteWin32Arg(string value,bool alwaysQuote=true) {
   if(string.IsNullOrEmpty(value))return "\"\"";
   if(!alwaysQuote&&!value.Any(c=>char.IsWhiteSpace(c)||c=='"'||c=='\\'))return value;
   var sb=new StringBuilder("\"");
   int backslashes=0;
   foreach(char c in value) {
    if(c=='\\'){backslashes++;}
    else if(c=='"'){sb.Append('\\',backslashes*2+1);sb.Append('"');backslashes=0;}
    else{if(backslashes>0){sb.Append('\\',backslashes);backslashes=0;}sb.Append(c);}
   }
   if(backslashes>0)sb.Append('\\',backslashes*2);
   sb.Append('"');
   return sb.ToString();
  }
  internal static string ElevatedArguments(string action,bool trust,bool plain,string[] servers,string template,string profileName,bool repair,string expectedRevision,long? expectedUntilMs,string operationId,DateTimeOffset notAfter,string expectedRouteContext=null,string[] expectedRouteDestinations=null,ConflictActionOptions conflictOptions=null,BrowserActionOptions browserOptions=null) {
   if(servers!=null&&servers.Any(s=>string.IsNullOrEmpty(s)||s.Contains('"')||s.Any(char.IsControl)||s.Any(char.IsWhiteSpace)))throw new ArgumentException("Invalid server argument");
   if(template!=null&&(template.Contains('"')||template.Any(char.IsControl)))throw new ArgumentException("Invalid template argument");
   if(profileName!=null&&(profileName.Contains('"')||profileName.Any(char.IsControl)))throw new ArgumentException("Invalid profile argument");
   if(expectedRouteContext!=null&&(expectedRouteContext.Contains('"')||expectedRouteContext.Any(char.IsControl)))throw new ArgumentException("Invalid route context argument");
   string srvArg=servers!=null&&servers.Length>0?" --servers "+string.Join(",",servers):"";
   string tmplArg=!string.IsNullOrWhiteSpace(template)?" --template "+QuoteWin32Arg(template):"";
   string profArg=!string.IsNullOrWhiteSpace(profileName)?" --profile "+QuoteWin32Arg(profileName):"";
   string conflictArgs=conflictOptions==null?"":
    (conflictOptions.Stale?" --resolve-stale":"")+(conflictOptions.Nrpt?" --resolve-nrpt":"")+(conflictOptions.Hosts?" --resolve-hosts":"")+
    (conflictOptions.Doh?" --resolve-doh":"")+(conflictOptions.Firewall?" --resolve-firewall":"")+(conflictOptions.AltHosts?" --alt-hosts":"")+(conflictOptions.Zapret?" --resolve-zapret":"")+(conflictOptions.PermanentCleanup?" --permanent-cleanup":"");
   string browserArgs="";
   if(browserOptions!=null){
    if(action=="browser-inject"){
     string ids=browserOptions.BrowserIds!=null&&browserOptions.BrowserIds.Length>0?string.Join(",",browserOptions.BrowserIds):"all";
     browserArgs=" "+QuoteWin32Arg(ids)+(browserOptions.QuicCompat?" --browser-quic-compat":"")+(browserOptions.FirefoxDirect?" --firefox-direct":"");
    }else if(action=="browser-rollback"&&!string.IsNullOrWhiteSpace(browserOptions.OnlyBrowserId)){
     browserArgs=" --browser-id "+QuoteWin32Arg(browserOptions.OnlyBrowserId);
    }
   }
   string actionFlag=action=="browser-rollback"?"--browser-inject-rollback":"--"+action;
   return actionFlag+browserArgs+(trust?" --trust-proxy":"")+(plain?" --plain":"")+(repair&&action=="enable"?" --repair":"")+conflictArgs+(Gemini?" --gemini":"")+(Google?" --browser":"")+(EffectiveCore?"":" --no-core")+srvArg+tmplArg+profArg+
    (expectedRevision!=null?" --prepared-revision "+expectedRevision+" --prepared-until-ms "+expectedUntilMs.Value.ToString(System.Globalization.CultureInfo.InvariantCulture)+(expectedRouteContext!=null?" --route-expected "+expectedRouteContext:""):"")+" --operation-id "+operationId+
    " --not-after-ms "+notAfter.ToUnixTimeMilliseconds().ToString(System.Globalization.CultureInfo.InvariantCulture)+
    (expectedRouteDestinations==null?"":" --route-destinations "+PreparedRouteArgument(expectedRevision,expectedRouteContext,expectedRouteDestinations));
  }
  static partial void BeforeElevationSpawnForTests();
  internal static string EnableAdmission(string action,string inheritedId=null,long? inheritedNotAfterMs=null) {
   if(action!="enable"&&action!="resolve-conflicts"&&action!="rollback-conflicts"&&action!="browser-inject"&&action!="browser-rollback")return null;
   var pending=PendingElevation.InspectPrior(inheritedId,action,inheritedNotAfterMs);
   return pending==PendingElevation.State.Busy?"OPERATION_IN_PROGRESS":pending==PendingElevation.State.Unresolved?"PREVIOUS_CHILD_OR_RECOVERY_UNCONFIRMED":null;
  }
  public static async Task<(int Code,string Output)> Elevate(string action,bool trust=false,bool plain=false,string[] servers=null,string template=null,string profileName=null,CancellationToken cancellationToken=default,bool repair=false,Action started=null,string expectedRevision=null,long? expectedUntilMs=null,long? requestedNotAfterMs=null,string expectedRouteContext=null,string[] expectedRouteDestinations=null,ConflictActionOptions conflictOptions=null,BrowserActionOptions browserOptions=null) {
   cancellationToken.ThrowIfCancellationRequested();
   string admission=EnableAdmission(action);
   if(admission!=null)return(1,JsonSerializer.Serialize(new{State="Not changed",Code=admission},JsonOptions));
   if(expectedRevision!=null&&(!System.Text.RegularExpressions.Regex.IsMatch(expectedRevision,"^[A-F0-9]{64}$")||expectedUntilMs==null))throw new ArgumentException("Invalid prepared native revision/window");
   string id=Guid.NewGuid().ToString("N");var notAfter=DateTimeOffset.UtcNow.Add(ElevationWait(action));
   if(requestedNotAfterMs!=null&&requestedNotAfterMs.Value<notAfter.ToUnixTimeMilliseconds())notAfter=DateTimeOffset.FromUnixTimeMilliseconds(requestedNotAfterMs.Value);
   if(DateTimeOffset.UtcNow>=notAfter)return(1,"{\"Code\":\"ELEVATION_EXPIRED\"}");
   var info=new ProcessStartInfo(Environment.ProcessPath){UseShellExecute=true,Verb="runas",WindowStyle=ProcessWindowStyle.Hidden,
    Arguments=ElevatedArguments(action,trust,plain,servers,template,profileName,repair,expectedRevision,expectedUntilMs,id,notAfter,expectedRouteContext,expectedRouteDestinations,conflictOptions,browserOptions)};
   try {
    cancellationToken.ThrowIfCancellationRequested();
    // Marked before the UAC prompt, cleared only when the outcome is known: a restart of this window still knows about an unfinished child.
    try{PendingElevation.Mark(id,action,notAfter);}catch(Exception ex){return(1,JsonSerializer.Serialize(new{State="Not changed",Code="DURABLE_ADMISSION_FAILED",Detail=ex.Message},JsonOptions));}
    BeforeElevationSpawnForTests();
    if(cancellationToken.IsCancellationRequested){PendingElevation.Clear(id);cancellationToken.ThrowIfCancellationRequested();}
    Process p;
    try{p=await Task.Run(()=>Process.Start(info));}
    catch(System.ComponentModel.Win32Exception ex) when(ex.NativeErrorCode!=1223){
     PendingElevation.Clear(id);
     return(1,JsonSerializer.Serialize(new{State="Not changed",Code="ELEVATION_START_FAILED",NativeError=ex.NativeErrorCode},JsonOptions));
    }
    PerfLog.ChildStarted(p);
    try{
     if(p!=null)Recovery.TrackChild(p);
     if(p!=null)started?.Invoke();
     if(p==null){
      // Child handle unavailable (ShellExecuteEx returned null): an elevated child may still have been started;
      // retain the pending marker as durable uncertainty rather than clearing it prematurely.
      return(1,JsonSerializer.Serialize(new{State="Failed (restorable)",Code="NO_MATCHING_OPERATION_RECEIPT",OperationId=id,ReceiptState="CHILD_HANDLE_UNAVAILABLE"},JsonOptions));
     }
     using(var cts=CancellationTokenSource.CreateLinkedTokenSource(cancellationToken)){
      cts.CancelAfter(ElevationWait(action));
      try{
       await p.WaitForExitAsync(cts.Token);
      }catch(OperationCanceledException){
       // A non-elevated parent cannot terminate an elevated child; it may still be finishing. Never claim otherwise.
       return(1460,JsonSerializer.Serialize(new{State="Failed (restorable)",Code="ELEVATION_TIMEOUT",Note="Waiting deadline ("+(int)ElevationWait(action).TotalSeconds+"s) elapsed; the elevated operation may still be running. Re-check status."},JsonOptions));
      }
     }
     int childExit=p.ExitCode;
     // This code is emitted only by this executable before it can launch an engine.
     // The parent has just observed its exact child exit, even if the receipt store was unavailable.
     if(childExit==MutationAdmissionRejectedExit&&(action=="enable"||action=="restore"||action=="resolve-conflicts"||action=="rollback-conflicts"||action=="browser-inject"||action=="browser-rollback")){
      PendingElevation.Clear(id);
      return(1,JsonSerializer.Serialize(new{State="Not changed",Code="DURABLE_ADMISSION_FAILED",OperationId=id},JsonOptions));
     }
     string receiptState="IDENTITY_OR_EXIT_MISMATCH";
     try {
      string output=File.ReadAllText(MutationReceipt(id));
      using(var doc=JsonDocument.Parse(output)){
       if(PendingElevation.Terminal(doc.RootElement,id,action)&&doc.RootElement.GetProperty("ExitCode").GetInt32()==childExit)
        {PendingElevation.Clear(id);return(childExit,output);}
       if(doc.RootElement.ValueKind==JsonValueKind.Object&&doc.RootElement.TryGetProperty("Status",out var status)&&status.ValueKind==JsonValueKind.String&&status.GetString()=="Started")
        receiptState="STARTED_ONLY";
      }
     }catch(FileNotFoundException){receiptState="MISSING";}
     catch(DirectoryNotFoundException){receiptState="MISSING";}
     catch(JsonException){receiptState="INVALID_JSON";}
     catch(UnauthorizedAccessException){receiptState="ACCESS_DENIED";}
     catch(IOException){receiptState="READ_FAILED";}
     return(childExit==0?1:childExit,JsonSerializer.Serialize(new{State="Failed (restorable)",Code="NO_MATCHING_OPERATION_RECEIPT",
      OperationId=id,ReceiptState=receiptState,ChildExitCode=childExit,Note="Check actual status; this action's result is unknown"},JsonOptions));
    }finally{Recovery.ReleaseCompletedChildren();}
   }catch(System.ComponentModel.Win32Exception ex) when(ex.NativeErrorCode==1223){PendingElevation.Clear(id);return(1223,JsonSerializer.Serialize(new{State="Operation cancelled",Code="UAC_CANCELLED",Note="No elevated operation was started"},JsonOptions));}
  }
  public static string Receipt=Path.Combine(AppPaths.SafeLocalAppData(),AppIdentity.StorageName,"last-operation.json");
  static void SaveReport(string output) {Directory.CreateDirectory(Path.GetDirectoryName(Receipt));if(output.Length<=262144)File.WriteAllText(Receipt,output,new UTF8Encoding(false));}
  // Never reuse an engine or shell exit code for this pre-engine IPC result.
  internal const int MutationAdmissionRejectedExit=0x41474401;
  static string SaveMutation(string output,string id,int code) {
   if(!Guid.TryParseExact(id,"N",out _))throw new ArgumentException("Invalid operation ID");
   var data=JsonSerializer.Deserialize<Dictionary<string,JsonElement>>(output);data["OperationId"]=JsonSerializer.SerializeToElement(id);data["ExitCode"]=JsonSerializer.SerializeToElement(code);data["Action"]=JsonSerializer.SerializeToElement(ReceiptHold.Action);data["Quiescent"]=JsonSerializer.SerializeToElement(true);string text=JsonSerializer.Serialize(data,JsonOptions);
   string file=MutationReceipt(id);string directory=Path.GetDirectoryName(file);
   if(!Directory.Exists(directory))throw new IOException("Protected journal directory not initialized; operation receipt unavailable");
   if(!ReceiptHold.TryFinish(id,text))throw new IOException("No admitted operation receipt");
   PendingElevation.Clear(id);
   // A parent under another account can still need this receipt. Age/count does not prove acknowledgement;
   // retain terminal metadata rather than turn an unacknowledged operation into a missing-receipt latch.
   return text;
  }
  internal static async Task<(int Code,string Output)> RunAdmittedAdminMutationAsync(string action,bool trustProxy,bool plain,string[] servers,string template,string profileName,CancellationToken cancellationToken,bool repair=false,ConflictActionOptions conflictOptions=null,string expectedRevision=null,long? expectedUntilMs=null,BrowserActionOptions browserOptions=null,string expectedRouteContext=null,string[] expectedRouteDestinations=null) {
   string id=Guid.NewGuid().ToString("N");
   DateTimeOffset deadline=DateTimeOffset.UtcNow.Add(ElevationWait(action));
   string admission=EnableAdmission(action,id,deadline.ToUnixTimeMilliseconds());
   if(admission!=null){
    string refusal=JsonSerializer.Serialize(new{State="Not changed",Code=admission},JsonOptions);
    bool createdMarker=false;
    try{createdMarker=PendingElevation.EnsureMarked(id,action,deadline);ReceiptHold.Begin(id,action);refusal=SaveMutation(refusal,id,1);}
    catch(Exception ex){ReceiptHold.ReleaseUncertain(id);if(createdMarker&&!File.Exists(MutationReceipt(id)))PendingElevation.Clear(id);return(MutationAdmissionRejectedExit,JsonSerializer.Serialize(new{State="Not changed",Code="DURABLE_ADMISSION_FAILED",Detail=ex.Message},JsonOptions));}
    return(1,refusal);
   }
   bool createdMainMarker=false;
   try{createdMainMarker=PendingElevation.EnsureMarked(id,action,deadline);ReceiptHold.Begin(id,action);}
   catch(Exception ex){ReceiptHold.ReleaseUncertain(id);if(createdMainMarker&&!File.Exists(MutationReceipt(id)))PendingElevation.Clear(id);return(MutationAdmissionRejectedExit,JsonSerializer.Serialize(new{State="Not changed",Code="DURABLE_ADMISSION_FAILED",Detail=ex.Message},JsonOptions));}
   try {
    var result=await Engine(action,trustProxy,plain,servers,template,profileName,cancellationToken,null,repair,expectedRevision,expectedUntilMs:expectedUntilMs,notAfterMs:deadline.ToUnixTimeMilliseconds(),expectedRouteContext:expectedRouteContext,expectedRouteDestinations:expectedRouteDestinations,conflictOptions:conflictOptions,browserOptions:browserOptions).ConfigureAwait(false);
    if(action=="restore"&&result.Code==1460)result=(1,Recovery.UnconfirmedJson("ENGINE_TIMEOUT",Recovery.ReadJournal()));
    if(result.Code==MutationAdmissionRejectedExit)result=(1,result.Output);
    string output=SaveMutation(result.Output,id,result.Code);
    return(result.Code,output);
   }catch(OperationCanceledException) {
    // Always release ReceiptHold.held on cancellation or fault.
    if(!ReceiptHold.Uncertain){
     try{SaveMutation(JsonSerializer.Serialize(new{State="Not changed",Code="UAC_CANCELLED"},JsonOptions),id,1);}
     catch{ReceiptHold.ReleaseUncertain(id);}
    }else{ReceiptHold.ReleaseUncertain(id);}
    throw;
   }catch(Exception ex) {
    if(!ReceiptHold.Uncertain&&ReceiptHold.Admitted){
     try{SaveMutation(JsonSerializer.Serialize(new{State="Failed (restorable)",Code="ENGINE_ERROR",Detail=ex.Message},JsonOptions),id,1);}
     catch{ReceiptHold.ReleaseUncertain(id);}
    }else{ReceiptHold.ReleaseUncertain(id);}
    throw;
   }
  }
  // Built from the embedded, versioned profiles.json (ids, P-slots and aliases all resolve to the same pinned servers + DoH template).
  public static readonly Dictionary<string,(string[] Servers,string Template)> KnownProfiles=BuildKnownProfiles();
  static Dictionary<string,(string[] Servers,string Template)> BuildKnownProfiles() {
   var map=new Dictionary<string,(string[],string)>(StringComparer.OrdinalIgnoreCase);
   foreach(var p in ProfileCatalog.BuiltIn.Profiles) {
    var value=(p.Servers,p.Template);
    map[p.Id]=value;if(!string.IsNullOrEmpty(p.Slot))map[p.Slot]=value;
    foreach(string alias in p.Aliases??new string[0])map[alias]=value;
   }
   return map;
  }
  public static void ValidateCliArgs(string[] args) {
   if(args==null||args.Length==0)return;
   if(args.Any(a=>a.StartsWith("--prepared-",StringComparison.OrdinalIgnoreCase))) {
    int revision=Array.IndexOf(args,"--prepared-revision"),until=Array.IndexOf(args,"--prepared-until-ms");
    if(revision<0||until<0||revision+1>=args.Length||until+1>=args.Length||args.Count(a=>a.StartsWith("--prepared-",StringComparison.OrdinalIgnoreCase))!=2||
     !System.Text.RegularExpressions.Regex.IsMatch(args[revision+1],"^[A-F0-9]{64}$")||!long.TryParse(args[until+1],System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out _)||
     args.Count(a=>a=="--enable"||a=="--restore"||a=="--resolve-conflicts"||a=="--rollback-conflicts")!=1)throw new ArgumentException("Prepared native mutation requires canonical revision and expiry");
    var allowed=new[]{"--enable","--restore","--resolve-conflicts","--rollback-conflicts","--resolve-stale","--resolve-nrpt","--resolve-hosts","--resolve-doh","--resolve-firewall","--alt-hosts","--resolve-zapret","--permanent-cleanup","--trust-proxy","--plain","--repair","--servers","--template","--profile","--operation-id","--prepared-revision","--prepared-until-ms","--not-after-ms","--route-expected","--route-destinations"};
    for(int i=0;i<args.Length;i++) {
     if(!allowed.Contains(args[i],StringComparer.Ordinal))throw new ArgumentException("Prepared native helper cannot mix other commands");
     if(new[]{"--servers","--template","--profile","--operation-id","--prepared-revision","--prepared-until-ms","--not-after-ms","--route-expected","--route-destinations"}.Contains(args[i],StringComparer.Ordinal))i++;
    }
   }
   if(args.Any(a=>a.StartsWith("--assisted-",StringComparison.OrdinalIgnoreCase))) {
    var commands=new[]{"--assisted-connect","--assisted-native","--assisted-direct","--assisted-disable","--assisted-do-nothing","--assisted-observe","--assisted-inspect","--assisted-contract-test"};
    if(!commands.Contains(args[0],StringComparer.Ordinal)||args.Count(a=>a.StartsWith("--assisted-",StringComparison.OrdinalIgnoreCase))!=1)throw new ArgumentException("Assisted commands must be standalone with canonical spelling");
    if(args.Count(a=>a=="--profile")>1||args.Count(a=>a=="--trust-proxy")>1||args.Count(a=>a=="--repair")>1)throw new ArgumentException("Duplicate assisted option");
    for(int i=1;i<args.Length;i++) {
     if(args[i]=="--profile"&&i+1<args.Length&&!args[i+1].StartsWith("--",StringComparison.Ordinal)){i++;continue;}
     if(args[i]=="--trust-proxy"&&(args[0]=="--assisted-connect"||args[0]=="--assisted-native"))continue;
     if(args[i]=="--repair"&&args[0]=="--assisted-native")continue;
     throw new ArgumentException("Unsupported argument for assisted command");
    }
    if((args[0]=="--assisted-contract-test"||args[0]=="--assisted-do-nothing")&&args.Length!=1)throw new ArgumentException("Pure assisted command takes no options");
    return;
   }
   if(args.Any(a=>a.StartsWith("--custom-profile-",StringComparison.OrdinalIgnoreCase))) {
    var cmds=new[]{"--custom-profile-list","--custom-profile-add","--custom-profile-remove","--custom-profile-test","--custom-profile-export","--custom-profile-import","--custom-profile-reset"};
    if(!cmds.Contains(args[0],StringComparer.Ordinal)||args.Count(a=>a.StartsWith("--custom-profile-",StringComparison.OrdinalIgnoreCase))!=1)
     throw new ArgumentException("Custom profile commands must be standalone with canonical spelling");
    if(args[0]=="--custom-profile-list"||args[0]=="--custom-profile-reset"){
     if(args.Length>2||(args.Length==2&&!string.Equals(args[1],"--en",StringComparison.OrdinalIgnoreCase)))throw new ArgumentException(args[0]+" takes no arguments");
     return;
    }
    if(args[0]=="--custom-profile-remove"||args[0]=="--custom-profile-test"||args[0]=="--custom-profile-export"){
     if(args.Length<2||args[1].StartsWith("--",StringComparison.Ordinal))throw new ArgumentException(args[0]+" requires a value");
     for(int ci=2;ci<args.Length;ci++)if(!string.Equals(args[ci],"--en",StringComparison.OrdinalIgnoreCase))throw new ArgumentException("Unsupported argument: "+args[ci]);
     return;
    }
    if(args[0]=="--custom-profile-import"){
     if(args.Length<2||args[1].StartsWith("--",StringComparison.Ordinal))throw new ArgumentException("--custom-profile-import requires a file path");
     for(int ci=2;ci<args.Length;ci++)if(args[ci]!="--replace"&&!string.Equals(args[ci],"--en",StringComparison.OrdinalIgnoreCase))throw new ArgumentException("Unsupported argument: "+args[ci]);
     return;
    }
    if(args[0]=="--custom-profile-add"){
     bool hasTmpl=false;
     for(int ci=1;ci<args.Length;ci++){
      if((args[ci]=="--name"||args[ci]=="--template"||args[ci]=="--servers"||args[ci]=="--note"||args[ci]=="--id")&&ci+1<args.Length&&!args[ci+1].StartsWith("--",StringComparison.Ordinal)){
       if(args[ci]=="--template")hasTmpl=true;
       ci++;
      }else if(string.Equals(args[ci],"--en",StringComparison.OrdinalIgnoreCase)){}
      else throw new ArgumentException("Unsupported argument for --custom-profile-add: "+args[ci]);
     }
     if(!hasTmpl)throw new ArgumentException("--custom-profile-add requires --template <https-url>");
     return;
    }
   }
   if(CatalogCli.IsCommand(args)){CatalogCli.Validate(args);return;}
   if(PatcherCli.IsCommand(args)){PatcherCli.Validate(args);return;}
   if(BetaCli.IsCommand(args)){BetaCli.Validate(args);return;}
   if(args.Any(a=>string.Equals(a,"--apply-update",StringComparison.OrdinalIgnoreCase))){
    if(args[0]!="--apply-update")throw new ArgumentException("--apply-update must be standalone");
    bool hasT=false,hasP=false,hasS=false;
    for(int ui=1;ui<args.Length;ui++){
     if(args[ui]=="--update-target"&&ui+1<args.Length){hasT=true;ui++;}
     else if(args[ui]=="--update-pid"&&ui+1<args.Length&&int.TryParse(args[ui+1],out int upid)&&upid>0){hasP=true;ui++;}
     else if(args[ui]=="--update-parent-start"&&ui+1<args.Length&&long.TryParse(args[ui+1],out long ust)&&ust>0){ui++;}
     else if(args[ui]=="--update-expected-sha"&&ui+1<args.Length&&System.Text.RegularExpressions.Regex.IsMatch(args[ui+1],"^[a-fA-F0-9]{64}$")){hasS=true;ui++;}
     else if(args[ui]=="--update-minimized"){}
     else throw new ArgumentException("Unsupported argument for --apply-update: "+args[ui]);
    }
    if(!hasT||!hasP||!hasS)throw new ArgumentException("--apply-update requires --update-target, --update-pid, and --update-expected-sha");
    return;
   }
   if(args.Any(a=>a.StartsWith("--scenario-",StringComparison.OrdinalIgnoreCase))) {
    bool standalone=args.Length==1&&(args[0]=="--scenario-contract-test"||args[0]=="--scenario-probe-system")||args.Length==2&&args[0]=="--scenario-probe-provider"&&!args[1].StartsWith("--",StringComparison.Ordinal);
    if(!standalone)throw new ArgumentException("Scenario probes must be standalone with canonical spelling");
    return;
   }
   if(args.Any(a=>a.StartsWith("--policy-",StringComparison.OrdinalIgnoreCase))) {
    bool standalone=args.Length==1&&(args[0]=="--policy-contract-test"||args[0]=="--policy-legacy-preview"||args[0]=="--policy-direct-preview")||args.Length==2&&args[0]=="--policy-dry-run"&&!args[1].StartsWith("--",StringComparison.Ordinal);
    if(!standalone)throw new ArgumentException("Policy preview commands must be used standalone with canonical spelling");
   }
   if(HasCliFlag(args,"--help")||HasCliFlag(args,"-h")||args.Contains("/?"))return;
   var knownFlags=new HashSet<string>(StringComparer.OrdinalIgnoreCase){
    "--network","--route-context","--plain","--trust-proxy","--integration","--port53","--doctor","--policy-legacy-preview","--policy-direct-preview",
    "--diagnose","--export-report","--enable","--restore","--resolve-conflicts","--rollback-conflicts","--resolve-stale","--resolve-nrpt","--resolve-hosts","--resolve-doh","--resolve-firewall","--alt-hosts","--resolve-zapret","--permanent-cleanup","--status",
    "--browser-detect","--browser-inject-rollback","--browser-quic-compat","--firefox-direct",
    "--autostart-status","--autostart-enable","--autostart-disable","--en",
    "--benchmark","--no-history","--profiles-list","--verify-scripts","--version","--preflight","--codes-list","--repair","--minimized","--antigravity","--ide","--cli","--gemini-desktop","--gemini","--google","--browser","--no-core"
#if TESTS
    ,"--self-test","--conflict-resolution-test","--patcher-self-test","--policy-contract-test","--bench","--states","--ui-surfaces","--ui-stress"
#endif
   };
   if(args.Length==4&&args[0]=="--tls-probe")return;
   var knownValuedFlags=new HashSet<string>(StringComparer.OrdinalIgnoreCase){
    "--servers","--template","--profile","--probe-domain","--export-icon","--bootstrap","--policy-dry-run","--prepared-revision","--prepared-until-ms","--not-after-ms","--route-expected","--route-destinations",
    "--attempts","--budget","--only","--bootstrap-resolvers","--export-scripts","--config-export","--config-import","--recovery-instructions","--post-update-cleanup","--update-ready-ack","--update-op-id","--update-recover","--browser-inject","--browser-id"
#if TESTS
    ,"--ui-smoke","--dpi","--benchmark-synthetic","--connect-synthetic","--bootstrap-synthetic","--alternative-synthetic","--health-synthetic"
#endif
   };
   for(int i=0;i<args.Length;i++){
    string arg=args[i];
    if(arg=="--system-dns"||arg=="--system-dns-batch"){
     if(i+2>=args.Length||args[i+1].StartsWith("--")||args[i+2].StartsWith("--"))throw new ArgumentException("--system-dns requires domain and record type");
     i+=2;continue;
    }
    if(arg=="--operation-id"){
     if(i+1<args.Length&&!args[i+1].StartsWith("--"))i++;
     continue;
    }
    if(knownValuedFlags.Contains(arg)){
     if(i+1>=args.Length||args[i+1].StartsWith("--"))throw new ArgumentException("Missing value for "+arg+" argument.");
     string val=args[i+1];
     if(string.Equals(arg,"--browser-inject",StringComparison.OrdinalIgnoreCase)){
      var bIds=val.Split(new[]{',',';'},StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries);
      if(bIds.Length==0)throw new ArgumentException("Empty or separators-only --browser-inject selection.");
      if(bIds.Length>1&&bIds.Any(id=>string.Equals(id,"all",StringComparison.OrdinalIgnoreCase)))throw new ArgumentException("Cannot mix 'all' with explicit browser IDs in --browser-inject.");
     }else if(string.Equals(arg,"--browser-id",StringComparison.OrdinalIgnoreCase)){
      if(string.IsNullOrWhiteSpace(val))throw new ArgumentException("--browser-id cannot be blank or whitespace-only.");
     }
     i++;continue;
    }
    if(!knownFlags.Contains(arg))throw new ArgumentException("Unknown argument: "+arg);
   }
   // F15 (G08): one browser selection, decided before any action or UAC. Mixed-case spellings are
   // accepted by the validators, so the parser must resolve them identically (never silently widen).
   int browserIdCount=args.Count(a=>string.Equals(a,"--browser-id",StringComparison.OrdinalIgnoreCase));
   bool hasBrowserInject=args.Any(a=>string.Equals(a,"--browser-inject",StringComparison.OrdinalIgnoreCase));
   bool hasBrowserRollback=args.Any(a=>string.Equals(a,"--browser-inject-rollback",StringComparison.OrdinalIgnoreCase));
   if(browserIdCount>1)throw new ArgumentException("Duplicate --browser-id argument.");
   if(hasBrowserInject&&hasBrowserRollback)throw new ArgumentException("Conflicting actions: --browser-inject and --browser-inject-rollback cannot be combined.");
   if(browserIdCount==1&&!hasBrowserRollback)throw new ArgumentException("--browser-id requires --browser-inject-rollback.");
   var primaryActions=new List<string>();
   foreach(string act in new[]{"--status","--enable","--restore","--rollback-conflicts","--browser-inject","--browser-inject-rollback","--network","--doctor","--port53","--browser-detect","--preflight","--benchmark","--bootstrap","--autostart-status","--autostart-enable","--autostart-disable","--version","--codes-list","--profiles-list","--verify-scripts","--export-scripts","--export-icon","--config-export","--config-import","--recovery-instructions","--update-recover","--bootstrap-resolvers","--route-context","--system-dns","--system-dns-batch","--probe-domain","--integration"})
    if(HasCliFlag(args,act))primaryActions.Add(act);
   if(HasCliFlag(args,"--diagnose")||HasCliFlag(args,"--export-report"))primaryActions.Add("--diagnose");
   if(HasCliFlag(args,"--resolve-conflicts")||HasCliFlag(args,"--resolve-zapret"))primaryActions.Add("--resolve-conflicts");
   if(primaryActions.Count>1)throw new ArgumentException("Conflicting actions: "+string.Join(" and ",primaryActions)+" cannot be combined.");
   // H09: informational actions are standalone except for the optional --en; both orders must be refused before dispatch.
   if(HasCliFlag(args,"--version")||HasCliFlag(args,"--codes-list")){
    foreach(string infoArg in args)
     if(!string.Equals(infoArg,"--version",StringComparison.OrdinalIgnoreCase)&&!string.Equals(infoArg,"--codes-list",StringComparison.OrdinalIgnoreCase)&&!string.Equals(infoArg,"--en",StringComparison.OrdinalIgnoreCase))
      throw new ArgumentException("Informational actions --version and --codes-list must be standalone (optional --en only).");
   }
   if(HasCliFlag(args,"--network")){
    var allowedInNetwork=new HashSet<string>(StringComparer.OrdinalIgnoreCase){
     "--network","--plain","--servers","--template","--profile","--operation-id","--antigravity","--ide","--cli","--gemini-desktop","--gemini","--google","--browser","--no-core","--en"
    };
    for(int i=0;i<args.Length;i++){
     string a=args[i];
     if(a.StartsWith("--")&&!allowedInNetwork.Contains(a))throw new ArgumentException("Unrecognized argument for --network: "+a);
     if(string.Equals(a,"--servers",StringComparison.OrdinalIgnoreCase)||string.Equals(a,"--template",StringComparison.OrdinalIgnoreCase)||string.Equals(a,"--profile",StringComparison.OrdinalIgnoreCase))i++;
     else if(string.Equals(a,"--operation-id",StringComparison.OrdinalIgnoreCase)&&i+1<args.Length&&!args[i+1].StartsWith("--"))i++;
    }
   }
  }
  internal static bool HasCliFlag(string[] args,string flag)=>args!=null&&args.Any(a=>string.Equals(a,flag,StringComparison.OrdinalIgnoreCase));
  static int FindCliFlagIndex(string[] args,string flag)=>args==null?-1:Array.FindIndex(args,a=>string.Equals(a,flag,StringComparison.OrdinalIgnoreCase));
  static int[] CliFlagIndices(string[] args,string flag)=>args!=null?args.Select((a,i)=>string.Equals(a,flag,StringComparison.OrdinalIgnoreCase)?i:-1).Where(i=>i>=0).ToArray():Array.Empty<int>();
  // F15 (G08): single resolution of the browser selection for both actions, before admission/UAC.
  // Any ambiguity (duplicate flag, two actions, blank/unknown/unsupported id, 'all' mixed with ids)
  // is an explicit refusal; a missing --browser-id filter must never widen a rollback to all browsers.
  internal static bool TryParseBrowserAction(string[] args,string action,out BrowserActionOptions opts,out string error) {
   opts=null;error=null;
   var biIdx=CliFlagIndices(args,"--browser-inject");
   var bidIdx=CliFlagIndices(args,"--browser-id");
   bool hasRollback=HasCliFlag(args,"--browser-inject-rollback");
   string ValueAfter(int[] idx)=>idx.Length==1&&idx[0]+1<args.Length?args[idx[0]+1]:"";
   if(action=="browser-inject") {
    if(hasRollback){error="Conflicting actions: --browser-inject and --browser-inject-rollback cannot be combined.";return false;}
    if(bidIdx.Length>0){error="--browser-id is only valid with --browser-inject-rollback.";return false;}
    if(biIdx.Length!=1){error="--browser-inject requires exactly one value.";return false;}
    string rawBi=ValueAfter(biIdx);
    var bIds=rawBi.Split(new[]{',',';'},StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries);
    if(bIds.Length==0){error="Empty or separators-only browser ID list";return false;}
    if(bIds.Length>1&&bIds.Any(id=>string.Equals(id,"all",StringComparison.OrdinalIgnoreCase))){error="Cannot mix 'all' with explicit browser IDs";return false;}
    opts=new BrowserActionOptions{BrowserIds=bIds,QuicCompat=HasCliFlag(args,"--browser-quic-compat"),FirefoxDirect=HasCliFlag(args,"--firefox-direct")};
    return true;
   }
   if(action=="browser-rollback") {
    if(biIdx.Length>0){error="Conflicting actions: --browser-inject and --browser-inject-rollback cannot be combined.";return false;}
    if(bidIdx.Length>1){error="Duplicate --browser-id argument.";return false;}
    string onlyBid=null;
    if(bidIdx.Length==1) {
     string rawBid=ValueAfter(bidIdx);
     if(string.IsNullOrWhiteSpace(rawBid)){error="--browser-id cannot be blank or whitespace-only";return false;}
     onlyBid=rawBid.Trim();
     var known=BrowserCatalog.FindKnownById(onlyBid);
     if(known==null){error="Unknown browser ID: "+onlyBid;return false;}
     if(known.IsMsixArc){error="Unsupported browser ID for policy rollback: "+onlyBid;return false;}
    }
    opts=new BrowserActionOptions{OnlyBrowserId=onlyBid,QuicCompat=HasCliFlag(args,"--browser-quic-compat"),FirefoxDirect=HasCliFlag(args,"--firefox-direct")};
    return true;
   }
   error="Unsupported browser action: "+action;return false;
  }
  public static (string[] Servers,string Template,bool Plain) ParseNetworkArgs(string[] args) {
   ValidateCliArgs(args);
   bool hasServers=HasCliFlag(args,"--servers");
   bool hasTemplate=HasCliFlag(args,"--template");
   bool hasProfile=HasCliFlag(args,"--profile");
   bool plain=HasCliFlag(args,"--plain");
   string[] profServers=null;
   string profTemplate=null;
   if(hasProfile){
    int pIdx=FindCliFlagIndex(args,"--profile");
    if(pIdx+1>=args.Length||args[pIdx+1].StartsWith("--"))throw new ArgumentException("Missing value for --profile argument.");
    string pName=args[pIdx+1].Trim().Trim('"', '\'');
    if(string.IsNullOrWhiteSpace(pName))throw new ArgumentException("Empty profile name provided to --profile.");
    if(!KnownProfiles.TryGetValue(pName,out var pInfo)){
     var customMatch=CustomProfileStore.Find(pName);
     if(customMatch!=null){
      pInfo=(customMatch.Servers??Array.Empty<string>(),customMatch.Template);
     }else{
      throw new ArgumentException((ProfileCatalog.BuiltIn.FindRetired(pName)!=null?"Profile retired from the catalog: ":"Unknown profile: ")+pName);
     }
    }
    profServers=pInfo.Servers;profTemplate=pInfo.Template;
   }
   string[] servers=null;
   if(hasServers){
    int sIdx=FindCliFlagIndex(args,"--servers");
    if(sIdx+1>=args.Length||args[sIdx+1].StartsWith("--"))throw new ArgumentException("Missing value for --servers argument.");
    string raw=args[sIdx+1].Trim().Trim('"', '\'');
    if(string.IsNullOrWhiteSpace(raw))throw new ArgumentException("Empty server list provided to --servers.");
    string[] parts=raw.Split(new[]{',',';',' '},StringSplitOptions.RemoveEmptyEntries);
    if(parts.Length==0)throw new ArgumentException("Empty server list provided to --servers.");
    var list=new List<string>();
    foreach(var p in parts){
     string clean=p.Trim().Trim('[',']','"', '\'');
     if(!IPAddress.TryParse(clean,out var ip)||(ip.AddressFamily!=AddressFamily.InterNetwork&&ip.AddressFamily!=AddressFamily.InterNetworkV6))
      throw new ArgumentException("Invalid IP address in --servers: "+p);
     list.Add(ip.ToString());
    }
    servers=list.ToArray();
   }else if(hasProfile){
    servers=profServers;
   }
   string template=null;
   if(hasTemplate){
    int tIdx=FindCliFlagIndex(args,"--template");
    if(tIdx+1>=args.Length||args[tIdx+1].StartsWith("--"))throw new ArgumentException("Missing value for --template argument.");
    string raw=args[tIdx+1].Trim().Trim('"', '\'');
    if(string.IsNullOrWhiteSpace(raw))throw new ArgumentException("Empty template URL provided to --template.");
    if(!Uri.TryCreate(raw,UriKind.Absolute,out var uri)||uri.Scheme!=Uri.UriSchemeHttps)
     throw new ArgumentException("Invalid DoH template URL in --template. Must be an absolute https:// URL: "+raw);
    template=uri.AbsoluteUri;
   }else if(hasProfile){
    template=profTemplate;
   }
   return(servers,template,plain);
  }
  internal static int RunCustomProfileExport(string requestedPath) {
   string full;
   try {
    full = Path.GetFullPath(requestedPath);
    PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: true);
   } catch (Exception ex) {
    Console.WriteLine(JsonSerializer.Serialize(new { Ok = false, Code = "REPARSE_REJECTED", Message = ex.Message }, JsonOptions));
    return 1;
   }
   if (!CustomProfileStore.TryExportJson(out string json, out string loadError)) {
    Console.WriteLine(JsonSerializer.Serialize(new { Ok = false, Code = loadError ?? "READ_FAILED", Message = "Custom profiles could not be read; export refused." }, JsonOptions));
    return 1;
   }
   byte[] data = new UTF8Encoding(false).GetBytes(json);
   string tmp = full + "." + Guid.NewGuid().ToString("N") + ".tmp";
   try {
    try {
     using var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
     fs.Write(data, 0, data.Length);
     fs.Flush(true);
    } catch (Exception ex) {
     Console.WriteLine(JsonSerializer.Serialize(new { Ok = false, Code = "WRITE_FAILED", Message = ex.Message }, JsonOptions));
     return 1;
    }
    if (File.Exists(full)) File.Replace(tmp, full, null, ignoreMetadataErrors: true);
    else File.Move(tmp, full);
   } catch (Exception ex) {
    Console.WriteLine(JsonSerializer.Serialize(new { Ok = false, Code = "WRITE_FAILED", Message = ex.Message }, JsonOptions));
    return 1;
   } finally { try { if (File.Exists(tmp)) File.Delete(tmp); } catch { } }
   Console.WriteLine("CUSTOM_PROFILES_EXPORTED " + requestedPath);
   return 0;
  }
  internal static (int Code,object Response)? RunAutostartCli(string[] args) {
   if(HasCliFlag(args,"--autostart-status"))return(0,AutostartHelper.GetStatus());
   if(HasCliFlag(args,"--autostart-enable")){bool ok=AutostartHelper.SetEnabled(true);return(ok?0:1,new{Success=ok,Action="Enable",Status=AutostartHelper.GetStatus()});}
   if(HasCliFlag(args,"--autostart-disable")){bool ok=AutostartHelper.SetEnabled(false);return(ok?0:1,new{Success=ok,Action="Disable",Status=AutostartHelper.GetStatus()});}
   return null;
  }
  // Commands only the test build implements; the release build names them explicitly instead of "unknown command".
  internal static readonly string[] TestStandCommands={"--uikit-boundary-contract-test","--ui-session-contract-test","--ui-seam-contract-test","--autostart-registry-contract-test","--autostart-registry-fixture","--startup-protocol-contract-test","--startup-process-contract-test","--startup-runner-parent-fixture","--elevated-ui-contract-test","--autostart-ui-contract-test","--trust-dependency-contract-test","--durable-path-contract-test","--recovery-ui-contract-test","--mutation-ui-contract-test","--diagnostic-ui-contract-test","--read-ui-contract-test","--browser-contract-test","--foundation-test","--self-test","--ui-smoke","--ui-stress","--ui-surfaces",
   "--prepare-reader-fixture","--prepare-reader-parent-fixture","--beta-guide-fixture","--semantic-trust-test","--catalog-evidence-test",
   "--benchmark-coverage-test","--prepare-reader-test","--prepare-reader-live-test","--network-lifetime-test",
   "--route-contract-test","--state-snapshot-contract-test","--transport-comparison-test","--legacy-admission-test","--legacy-expired-admission-test",
   "--assisted-contract-test","--scenario-contract-test","--policy-contract-test","--conflict-resolution-test","--patcher-self-test","--benchmark-synthetic",
   "--bootstrap-synthetic","--alternative-synthetic","--health-synthetic","--connect-synthetic","--catalog-contract-test","--all-contract-tests"};
  static bool IsTestStandCommand(string arg)=>TestStandCommands.Any(c=>string.Equals(c,arg,StringComparison.OrdinalIgnoreCase));
  [STAThread]public static int Main(string[] args) {
#if !TESTS
   bool suppressConsole=args.Length==0||HasCliFlag(args,"--apply-update")||HasCliFlag(args,"--post-update-cleanup")
    ||string.Equals(args[0],"--elevated-startup-enable",StringComparison.OrdinalIgnoreCase)
    ||string.Equals(args[0],"--elevated-startup-disable",StringComparison.OrdinalIgnoreCase)
    ||(HasCliFlag(args,"--minimized")&&!HasCliFlag(args,"--help")&&!HasCliFlag(args,"-h")&&!args.Contains("/?"));
   if(!suppressConsole)AttachCommandLineConsole();
#endif
   Console.OutputEncoding=Encoding.UTF8;
   if(args.Length>0&&args[0]=="--network-worker")return NetworkWorker.Run(args);
   if(args.Length>0&&args[0]=="--apply-update")return UpdateChecker.RunApplyUpdateCli(args);
#if !TESTS
   if(args.Any(IsTestStandCommand)){Console.Error.WriteLine("TEST_STAND_NOT_IN_RELEASE: this program carries no test stand; --self-test and --ui-* run from the test build");return 3;}
   // The experimental broker is excluded from release builds; fail explicitly on its commands.
   if(args.Any(a=>a.StartsWith("--broker-",StringComparison.OrdinalIgnoreCase))){Console.Error.WriteLine("BROKER_NOT_IN_RELEASE: the experimental broker is not part of the shipped program");return 3;}
#endif
#if TESTS
   if((args.Length==1||args.Length==2)&&args[0]=="--all-contract-tests")return OfflineTests.RunAllContractTests(args.Length==2?args[1]:null);
   if(args.Length==1&&args[0]=="--patcher-self-test")return OfflineTests.RunPatcherOnly();
   if((args.Length==1||args.Length==2)&&args[0]=="--uikit-boundary-contract-test")return OfflineTests.RunUiKitBoundaryContracts(args.Length==2?args[1]:null);
   if((args.Length==1||args.Length==2)&&args[0]=="--ui-session-contract-test")return OfflineTests.RunUiSessionBoundaryContracts(args.Length==2?args[1]:null);
   if((args.Length==1||args.Length==2)&&args[0]=="--ui-seam-contract-test")return OfflineTests.RunUiSeamBoundaryContracts(args.Length==2?args[1]:null);
   if(args.Length>0&&new[]{"--autostart-enable","--autostart-disable","--autostart-status"}.Any(args.Contains)&&!AutostartHelper.ValidCliFixtureKey()){Console.Error.WriteLine("TEST_RUN_KEY_REQUIRED");return 3;}
   if(args.Length==2&&args[0]=="--autostart-registry-fixture")return OfflineTests.RunAutostartRegistryFixture(args[1]);
   if((args.Length==1||args.Length==2)&&args[0]=="--autostart-registry-contract-test")return OfflineTests.RunAutostartRegistryContracts(args.Length==2?args[1]:null);
   if((args.Length==1||args.Length==2)&&args[0]=="--startup-protocol-contract-test")return OfflineTests.RunStartupProtocolContracts(args.Length==2?args[1]:null);
   if((args.Length==1||args.Length==2)&&args[0]=="--startup-process-contract-test")return OfflineTests.RunStartupProcessContracts(args.Length==2?args[1]:null);
   if(args.Length==2&&args[0]=="--startup-runner-parent-fixture")return OfflineTests.StartupRunnerParentFixture(args[1]);
   if((args.Length==1||args.Length==2)&&args[0]=="--elevated-ui-contract-test")return OfflineTests.RunElevatedUiBoundaryContracts(args.Length==2?args[1]:null);
   if((args.Length==1||args.Length==2)&&args[0]=="--autostart-ui-contract-test")return OfflineTests.RunAutostartUiBoundaryContracts(args.Length==2?args[1]:null);
   if((args.Length==1||args.Length==2)&&args[0]=="--trust-dependency-contract-test")return OfflineTests.RunTrustDependencyContracts(args.Length==2?args[1]:null);
   if((args.Length==1||args.Length==2)&&args[0]=="--durable-path-contract-test")return OfflineTests.RunDurablePathBoundaryContracts(args.Length==2?args[1]:null);
   if((args.Length==1||args.Length==2)&&args[0]=="--recovery-ui-contract-test")return OfflineTests.RunRecoveryUiBoundaryContracts(args.Length==2?args[1]:null);
   if((args.Length==1||args.Length==2)&&args[0]=="--mutation-ui-contract-test")return OfflineTests.RunMutationBoundaryContracts(args.Length==2?args[1]:null);
   if((args.Length==1||args.Length==2)&&args[0]=="--diagnostic-ui-contract-test")return OfflineTests.RunDiagnosticBoundaryContracts(args.Length==2?args[1]:null);
   if((args.Length==1||args.Length==2)&&args[0]=="--read-ui-contract-test")return OfflineTests.RunReadOnlyBoundaryContracts(args.Length==2?args[1]:null);
   if((args.Length==1||args.Length==2)&&args[0]=="--browser-contract-test")return OfflineTests.RunBrowserBoundaryContracts(args.Length==2?args[1]:null);
   if(args.Length==1&&args[0]=="--foundation-test")return OfflineTests.RunFoundationContracts();
   if(args.Length==3&&args[0]=="--prepare-reader-fixture")return OfflineTests.PrepareReaderFixture(args[1],args[2]);
   if(args.Length==2&&args[0]=="--prepare-reader-parent-fixture")return OfflineTests.RunPrepareReaderParentFixture(args[1]).GetAwaiter().GetResult();
   if(args.Length==2&&args[0]=="--beta-guide-fixture")return OfflineTests.WriteBetaGuideFixture(args[1]);
   if(args.Length==1&&args[0]=="--semantic-trust-test")return OfflineTests.RunSemanticTrustTests();
   if(args.Length==1&&args[0]=="--catalog-evidence-test")return OfflineTests.RunCatalogEvidenceTests();
   if(args.Length==1&&args[0]=="--benchmark-coverage-test")return OfflineTests.RunBenchmarkCoverageTests();
   if(args.Length==1&&args[0]=="--prepare-reader-test")return OfflineTests.RunPrepareReaderContracts().GetAwaiter().GetResult();
   if(args.Length==2&&args[0]=="--prepare-reader-live-test"&&(args[1]=="session"||args[1]=="one-shot"))return OfflineTests.RunPrepareReaderLive(args[1]=="session").GetAwaiter().GetResult();
   if(args.Length==1&&args[0]=="--network-lifetime-test")return OfflineTests.RunNetworkLifetimeContracts().GetAwaiter().GetResult();
   if(args.Length==1&&args[0]=="--route-contract-test")return OfflineTests.RunRouteContextContracts();
   if(args.Length==1&&args[0]=="--state-snapshot-contract-test")return OfflineTests.RunStateSnapshotContracts();
   if(args.Length==2&&args[0]=="--transport-comparison-test")return OfflineTests.RunTransportComparison(args[1]).GetAwaiter().GetResult();
   if(args.Length==1&&args[0]=="--legacy-admission-test")return OfflineTests.RunLegacyAdmissionContracts();
   if(args.Length==1&&args[0]=="--legacy-expired-admission-test")return OfflineTests.RunLegacyExpiredAdmissionContracts();
#endif
   PerfLog.Mark("main");
#if TESTS
   if(Broker.TryRun(args,out int brokerExit))return brokerExit;
#endif
   if(args.Length>=1&&(args[0]=="--elevated-startup-enable"||args[0]=="--elevated-startup-disable"||args[0]=="--elevated-startup-xml"))return ElevatedStartup.RunCli(args);
   string catalogUiIdentity=null;
   int ackAt=Array.IndexOf(args,"--update-ready-ack");int ackOpAt=Array.IndexOf(args,"--update-op-id");
    if(ackAt>=0&&ackAt+1<args.Length&&ackOpAt>=0&&ackOpAt+1<args.Length){
     UpdateChecker.PendingAckPath=args[ackAt+1];UpdateChecker.PendingAckOpId=args[ackOpAt+1];
     var kept=new List<string>();
     for(int ai=0;ai<args.Length;ai++){if(ai==ackAt||ai==ackAt+1||ai==ackOpAt||ai==ackOpAt+1)continue;kept.Add(args[ai]);}
     args=kept.ToArray();
    }
    int recoverAt=Array.IndexOf(args,"--update-recover");
    if(recoverAt>=0&&recoverAt+1<args.Length&&!args[recoverAt+1].StartsWith("--")){
     bool recovered=UpdateChecker.RecoverFromReceipt(args[recoverAt+1],out string recErr);
     Console.WriteLine(recovered?"UPDATE_RECOVERED":"UPDATE_RECOVER_REFUSED "+recErr);
     return recovered?0:2;
    }
    int cleanupIdx=Array.IndexOf(args,"--post-update-cleanup");
   if(cleanupIdx>=0&&cleanupIdx+1<args.Length){
    UpdateChecker.SchedulePostUpdateCleanup(args[cleanupIdx+1]);
    var filtered=new List<string>(args.Length);
    for(int ci=0;ci<args.Length;ci++){if(ci==cleanupIdx){ci++;continue;}filtered.Add(args[ci]);}
    args=filtered.ToArray();
   }
   bool minimized=HasCliFlag(args,"--minimized");if(minimized)args=args.Where(x=>!string.Equals(x,"--minimized",StringComparison.OrdinalIgnoreCase)).ToArray();
   // --no-core drops all core-domain profiles (Antigravity, IDE, CLI); explicit core flags re-enable their respective profile.
   if(args.Any(x=>string.Equals(x,"--no-core",StringComparison.OrdinalIgnoreCase))){Core=false;Ide=false;Cli=false;args=args.Where(x=>!string.Equals(x,"--no-core",StringComparison.OrdinalIgnoreCase)).ToArray();}
   if(args.Any(x=>string.Equals(x,"--antigravity",StringComparison.OrdinalIgnoreCase))){Core=true;args=args.Where(x=>!string.Equals(x,"--antigravity",StringComparison.OrdinalIgnoreCase)).ToArray();}
   if(args.Any(x=>string.Equals(x,"--ide",StringComparison.OrdinalIgnoreCase))){Ide=true;args=args.Where(x=>!string.Equals(x,"--ide",StringComparison.OrdinalIgnoreCase)).ToArray();}
   if(args.Any(x=>string.Equals(x,"--cli",StringComparison.OrdinalIgnoreCase))){Cli=true;args=args.Where(x=>!string.Equals(x,"--cli",StringComparison.OrdinalIgnoreCase)).ToArray();}
   // gemini / gemini-desktop (also handed to the elevated copy) adds the catalog's Gemini hosts to every operation of this process; it takes no value.
   if(args.Any(x=>string.Equals(x,"--gemini",StringComparison.OrdinalIgnoreCase)||string.Equals(x,"--gemini-desktop",StringComparison.OrdinalIgnoreCase))){Gemini=true;args=args.Where(x=>!string.Equals(x,"--gemini",StringComparison.OrdinalIgnoreCase)&&!string.Equals(x,"--gemini-desktop",StringComparison.OrdinalIgnoreCase)).ToArray();}
   // browser adds the catalog's Google suffixes; --no-core drops the core hosts. Both take no value.
   if(args.Any(x=>string.Equals(x,"--browser",StringComparison.OrdinalIgnoreCase))){Google=true;args=args.Where(x=>!string.Equals(x,"--browser",StringComparison.OrdinalIgnoreCase)).ToArray();}
   // google is the older spelling of "everything": the Gemini hosts and the Google suffixes together.
   if(args.Any(x=>string.Equals(x,"--google",StringComparison.OrdinalIgnoreCase))){Gemini=true;Google=true;args=args.Where(x=>!string.Equals(x,"--google",StringComparison.OrdinalIgnoreCase)).ToArray();}
   bool openingWindow=false;
   try {
    if(args.Length>0&&(HasCliFlag(args,"--help")||HasCliFlag(args,"-h")||args.Contains("/?"))){
     bool helpEn=args.Any(a=>string.Equals(a,"--en",StringComparison.OrdinalIgnoreCase));
     if(helpEn){
      Console.WriteLine("AGDNS: command line (no arguments opens the window)\n  [--en]   English CLI output / help\n\nBridge (--enable, --restore, and conflict resolution prompt UAC):\n  --status | --diagnose | --enable [--repair] | --restore\n      --repair: re-apply a bridge that stopped passing verification\n  --resolve-conflicts [--resolve-nrpt] [--resolve-hosts] [--resolve-doh] [--resolve-firewall] [--resolve-stale] [--resolve-zapret] [--alt-hosts] [--permanent-cleanup]\n  --resolve-zapret   shortcut for scoped Zapret exclusions\n  --rollback-conflicts   roll back backed-up conflict edits and hosts fallback\n  --browser-detect   inspect installed browsers, Secure DNS / VPN bypass, and inject status (read-only)\n  --browser-inject <ids|all> [--browser-quic-compat] [--firefox-direct]   apply reversible DNS policy for browser(s)\n  --browser-inject-rollback [--browser-id <id>]   roll back AGDNS browser policies cleanly\n  --network [--servers <csv>] [--template <url>] [--profile <name>] [--plain]   provider probe (read-only)\n\nStartup:\n  --autostart-status | --autostart-enable | --autostart-disable\n\nProfiles (read-only):\n  --profiles-list\n  --benchmark [--attempts N] [--budget SECONDS] [--only <profiles>] [--no-history]   catalog benchmark\n  --bootstrap <host|https-url>   discover addresses and check name TLS + DoH on all domains\n  --bootstrap-resolvers <host>   show resolvers and providers queried for host (no network)\n\nService scope:\n  --antigravity   core Antigravity domains (enabled by default)\n  --ide           Antigravity IDE (uses core domains)\n  --cli           CLI (agy) (uses core domains)\n  --gemini | --gemini-desktop   include Gemini domains from catalog\n  --browser       include Google suffixes from catalog (.google.com etc.)\n  --no-core       disable core Antigravity / IDE / CLI domains\n  --google        legacy alias: Gemini domains + Google suffixes together\n\nUtilities:\n  --version | --verify-scripts | --export-scripts <dir> | --export-icon <file> | --codes-list | --port53 | --doctor | --export-report\n  --preflight   check WMI before prompting UAC; exit 1 means WMI is not responding\n  --recovery-instructions <state.json|->   manual recovery steps from journal (- = current journal)\n  --update-recover <receipt.json>   recover interrupted self-update from receipt\n  --config-export <file> | --config-import <file>\n\nPatcher (--patcher-apply and --patcher-restore prompt UAC when needed):\n  --patcher-scan [antigravity|ide|cli] [--patcher-rules <file>] [--patcher-vault <dir>] [--patcher-pending-root <dir>] [--en]\n  --patcher-status [antigravity|ide|cli] [--patcher-rules <file>] [--patcher-vault <dir>] [--patcher-pending-root <dir>] [--en]\n  --patcher-dry-run <antigravity|ide|cli> [--rule <id>] [--en]\n  --patcher-apply <antigravity|ide|cli> --rule <id> [--expected-hash <sha256>] [--en]\n  --patcher-restore <antigravity|ide|cli> [--en]");
      Console.WriteLine("\nCustom DNS profiles (local JSON store; never mutates Windows DNS):\n  --custom-profile-list\n  --custom-profile-add --template <https-url> [--name <name>] [--servers <csv>] [--note <text>] [--id <custom.id>]\n  --custom-profile-remove <id> | --custom-profile-test <id> | --custom-profile-reset\n  --custom-profile-export <file> | --custom-profile-import <file> [--replace]");
      Console.WriteLine("\nS02 policy preview (no system writes or network requests):\n  --policy-legacy-preview [--gemini | --browser | --google]   catalog compatibility; trust/capabilities unverified\n  --policy-direct-preview [--gemini | --browser | --google]   Direct without changes; scenario readiness unchecked\n  --policy-dry-run <request.json>   bounded JSON contract simulation only");
      Console.WriteLine("\nLocal test signed catalog (no native policy or TrustGrant changes):\n  --catalog-local-ui <dir> <roots.json>   window with local verified scenarios\n  --catalog-local-status <dir> <roots.json>\n  --catalog-local-import <dir> <roots.json> <signed.json>\n  --catalog-local-rollback <dir> <roots.json>");
      Console.WriteLine("\nBeta diagnostics (read-only; never mutates system DNS):\n  --beta-diag | --beta-log-scan   one-time read of client logs by your explicit command (ignores background UI toggle)\n  --beta-targets | --beta-pac-preview | --beta-egress\n  --beta-check-bypass <host[:port]> | --beta-report-save <path> | --beta-native-host (extension experiment deferred in 1.2.5.1)");
#if TESTS
      Console.WriteLine("\nTest stand (Test build only):\n  --self-test | --all-contract-tests [assembly] | --conflict-resolution-test | --patcher-self-test | --policy-contract-test | --catalog-contract-test\n  --assisted-contract-test | --scenario-contract-test | --foundation-test\n  --ui-smoke <output.png> [--bench] [--states] [--en] [--dpi N]   window snapshots (--states: offline fixtures, --bench: live benchmark)\n  --ui-surfaces | --ui-stress   dialog, tray and clipboard checks\n  --patcher-test-root <dir>   isolated test root for patcher");
#endif
     }else{
      Console.WriteLine("AGDNS: командная строка (без аргументов открывается окно)\n  [--en]   английский вывод CLI и справки\n\nМост (--enable, --restore и устранение конфликтов просят права администратора):\n  --status | --diagnose | --enable [--repair] | --restore\n      --repair: заново применить мост, который перестал проходить проверку\n  --resolve-conflicts [--resolve-nrpt] [--resolve-hosts] [--resolve-doh] [--resolve-firewall] [--resolve-stale] [--resolve-zapret] [--alt-hosts] [--permanent-cleanup]\n  --resolve-zapret   сокращение для точечных исключений Zapret\n  --rollback-conflicts   откатить сохранённые правки конфликтов и запасной режим hosts\n  --browser-detect   диагностика установленных браузеров, Secure DNS / VPN и статуса Inject (только чтение)\n  --browser-inject <ids|all> [--browser-quic-compat] [--firefox-direct]   применить обратимую политику DNS для браузеров\n  --browser-inject-rollback [--browser-id <id>]   откатить политики AGDNS для браузеров\n  --network [--servers <csv>] [--template <url>] [--profile <имя>] [--plain]   проверка провайдера, только чтение\n\nАвтозапуск:\n  --autostart-status | --autostart-enable | --autostart-disable\n\nПрофили (только чтение):\n  --profiles-list\n  --benchmark [--attempts N] [--budget СЕКУНДЫ] [--only <профили>] [--no-history]   замер каталога\n  --bootstrap <хост|https-ссылка>   найти адреса и проверить: TLS по имени, DoH для всех доменов\n  --bootstrap-resolvers <хост>   какие резолверы и провайдеры опросят для хоста (без сети)\n\nОбласть служб:\n  --antigravity   базовые домены Antigravity (включено по умолчанию)\n  --ide           Antigravity IDE (использует базовые домены)\n  --cli           CLI (agy) (использует базовые домены)\n  --gemini | --gemini-desktop   добавить к команде домены Gemini из каталога\n  --browser       добавить суффиксы Google из каталога (.google.com и др.)\n  --no-core       отключить базовые домены Antigravity / IDE / CLI\n  --google        устаревший алиас: домены Gemini и суффиксы Google вместе\n\nСлужебное:\n  --version | --verify-scripts | --export-scripts <папка> | --export-icon <файл> | --codes-list | --port53 | --doctor | --export-report\n  --preflight   проверка WMI перед запросом UAC; код 1 значит, что WMI не отвечает\n  --recovery-instructions <state.json|->   шаги ручного восстановления по журналу (- = текущий журнал)\n  --update-recover <receipt.json>   восстановление прерванного обновления по квитанции\n  --config-export <файл> | --config-import <файл>\n\nPatcher (--patcher-apply и --patcher-restore при необходимости запрашивают UAC):\n  --patcher-scan [antigravity|ide|cli] [--patcher-rules <файл>] [--patcher-vault <папка>] [--patcher-pending-root <папка>] [--en]\n  --patcher-status [antigravity|ide|cli] [--patcher-rules <файл>] [--patcher-vault <папка>] [--patcher-pending-root <папка>] [--en]\n  --patcher-dry-run <antigravity|ide|cli> [--rule <id>] [--en]\n  --patcher-apply <antigravity|ide|cli> --rule <id> [--expected-hash <sha256>] [--en]\n  --patcher-restore <antigravity|ide|cli> [--en]");
      Console.WriteLine("\nСвои DNS-профили (локальное хранилище JSON; без изменения DNS Windows):\n  --custom-profile-list\n  --custom-profile-add --template <https-ссылка> [--name <имя>] [--servers <csv>] [--note <заметка>] [--id <custom.id>]\n  --custom-profile-remove <id> | --custom-profile-test <id> | --custom-profile-reset\n  --custom-profile-export <файл> | --custom-profile-import <файл> [--replace]");
      Console.WriteLine("\nS02, только предварительный план (без применения и сетевых запросов):\n  --policy-legacy-preview [--gemini | --browser | --google]   совместимость каталога; trust/capabilities пока не подтверждены\n  --policy-direct-preview [--gemini | --browser | --google]   Direct без изменений; готовность сценария не проверяется\n  --policy-dry-run <request.json>   ограниченный контракт JSON, только моделирование");
      Console.WriteLine("\nЛокальный тестовый подписанный каталог (без изменения native policy и TrustGrant):\n  --catalog-local-ui <папка> <roots.json>   окно с локальными проверенными сценариями\n  --catalog-local-status <папка> <roots.json>\n  --catalog-local-import <папка> <roots.json> <signed.json>\n  --catalog-local-rollback <папка> <roots.json>");
      Console.WriteLine("\nБета-диагностика (только чтение; системный DNS не меняется):\n  --beta-diag | --beta-log-scan   разовое чтение журналов клиентов по вашей команде (не зависит от фонового переключателя UI)\n  --beta-targets | --beta-pac-preview | --beta-egress\n  --beta-check-bypass <хост[:порт]> | --beta-report-save <путь> | --beta-native-host (эксперимент расширения отложен в 1.2.5.1)");
#if TESTS
      Console.WriteLine("\nТестовый стенд (только Test-сборка):\n  --self-test | --all-contract-tests [сборка] | --conflict-resolution-test | --patcher-self-test | --policy-contract-test | --catalog-contract-test\n  --assisted-contract-test | --scenario-contract-test | --foundation-test\n  --ui-smoke <output.png> [--bench] [--states] [--en] [--dpi N]   снимки окна (--states: офлайн-фикстуры, --bench: живой сетевой замер)\n  --ui-surfaces | --ui-stress   проверка диалогов, трея и буфера обмена\n  --patcher-test-root <папка>   изолированный корень для тестов patcher");
#endif
     }
     return 0;
    }
    ValidateCliArgs(args);
    if(args.Any(a=>string.Equals(a,"--en",StringComparison.OrdinalIgnoreCase)))L.En=true;
    if(args.Length==3&&args[0]=="--catalog-local-ui"){RuntimeCatalog.Configure(args[1],args[2]);catalogUiIdentity=EvidenceContext.Hash(Path.GetFullPath(args[1])+"|"+Path.GetFullPath(args[2]));args=Array.Empty<string>();}
    if(CatalogCli.TryRun(args,out int catalogExit))return catalogExit;
    if(args.Length>=1&&args[0].StartsWith("--custom-profile-",StringComparison.Ordinal)){
     if(args[0]=="--custom-profile-list"){
      var read=CustomProfileStore.Read();
      Console.WriteLine(JsonSerializer.Serialize(new{Schema=CustomProfileStore.ExportSchema,Version=CustomProfileStore.CurrentSchema,Path=CustomProfileStore.ActivePath,Ok=read.Ok,LoadNote=read.Code??CustomProfileStore.LastLoadNote,read.CollisionCount,read.CollisionIds,Profiles=read.Profiles},JsonOptions));
      return read.Ok?0:1;
     }
     if(args[0]=="--custom-profile-reset"){
      var res=CustomProfileStore.ResetAll();
      Console.WriteLine(JsonSerializer.Serialize(new{res.Ok,res.Code,res.Message},JsonOptions));
      return res.Ok?0:1;
     }
     if(args[0]=="--custom-profile-remove"){
      var res=CustomProfileStore.Remove(args[1]);
      Console.WriteLine(JsonSerializer.Serialize(new{res.Ok,res.Code,res.Message},JsonOptions));
      return res.Ok?0:1;
     }
     if(args[0]=="--custom-profile-export"){
      return RunCustomProfileExport(args[1]);
     }
     if(args[0]=="--custom-profile-import"){
      string full=Path.GetFullPath(args[1]);
      PatcherNativeIo.VerifyNoReparseInPath(full);
      string text;
      using(var fs=new FileStream(full,FileMode.Open,FileAccess.Read,FileShare.Read)){
       if(fs.Length>CustomProfileStore.MaxFileBytes)throw new FormatException("Custom profiles file exceeds 256 KiB");
       using(var sr=new StreamReader(fs,new UTF8Encoding(false,true)))text=sr.ReadToEnd();
      }
      var res=CustomProfileStore.ImportJson(text,replace:args.Contains("--replace"));
      Console.WriteLine(JsonSerializer.Serialize(new{res.Ok,res.Code,res.Message,res.ImportedCount},JsonOptions));
      return res.Ok?0:1;
     }
     if(args[0]=="--custom-profile-add"){
      string Val(string flag){int i=Array.IndexOf(args,flag);return i>=0&&i+1<args.Length?args[i+1]:"";}
      var res=CustomProfileStore.Upsert(Val("--id"),Val("--name"),Val("--servers"),Val("--template"),Val("--note"));
      Console.WriteLine(JsonSerializer.Serialize(new{res.Ok,res.Code,res.Message,res.Entry},JsonOptions));
      return res.Ok?0:1;
     }
     if(args[0]=="--custom-profile-test"){
      var entry=CustomProfileStore.Find(args[1]);
      if(entry==null){Console.WriteLine(JsonSerializer.Serialize(new{Ok=false,Code="CUSTOM_PROFILE_NOT_FOUND",Detail="Custom profile not found: "+args[1]},JsonOptions));return 1;}
      var vres=CustomProfileStore.VerifyProfileAsync(entry.Template,entry.Servers).GetAwaiter().GetResult();
      Console.WriteLine(JsonSerializer.Serialize(vres,JsonOptions));
      return vres.Ok?0:1;
     }
    }
    if(PatcherCli.TryHandle(args,out int patcherExit))return patcherExit;
    if(BetaCli.IsCommand(args))return BetaCli.Run(args);
    #if TESTS
if(args.Length==1&&args[0]=="--assisted-contract-test")return OfflineTests.RunAssistedTests();
#endif
    if(args.Length>0&&args[0].StartsWith("--assisted-",StringComparison.Ordinal)) {
     using var backend=new LiveAssistedBackend();var coordinator=new AssistedCoordinator(backend);
     string profile=ProfileCatalog.BuiltIn.Default;int at=Array.IndexOf(args,"--profile");if(at>=0)profile=args[at+1];
     var p=ProfileCatalog.BuiltIn.Find(profile)??throw new ArgumentException("Assisted CLI requires an embedded catalog profile");
     var mode=args[0] switch{"--assisted-connect"=>AssistedMode.Auto,"--assisted-native"=>AssistedMode.Native,"--assisted-direct"=>AssistedMode.Direct,
      "--assisted-disable"=>AssistedMode.Disable,"--assisted-do-nothing"=>AssistedMode.DoNothing,_=>AssistedMode.Observe};
     var request=new AssistedRequest(mode,p.Id,p.Template,p.Servers.ToImmutableArray(),Targets.ToImmutableArray(),Gemini,Google,args.Contains("--repair"),EffectiveCore);
     if(args[0]=="--assisted-inspect"){Console.WriteLine(PolicyJson.Write(backend.Capture(request,default).GetAwaiter().GetResult()));return 2;}
     var result=coordinator.Run(request,(preview,ct)=>Task.FromResult(args.Contains("--trust-proxy")&&!ct.IsCancellationRequested)).GetAwaiter().GetResult();
     Console.WriteLine(PolicyJson.Write(result));return result.Outcome==AssistedOutcome.NativeVerified||result.Outcome==AssistedOutcome.DisabledVerified||result.Outcome==AssistedOutcome.NoChange?0:result.Outcome==AssistedOutcome.DirectVerified?2:1;
    }
    // Bounded diagnostics: no settings write, engine staging, elevation, or repair.
    #if TESTS
if(args.Length==1&&args[0]=="--scenario-contract-test")return OfflineTests.RunScenarioTests();
#endif
    if(args.Length>0&&(args[0]=="--scenario-probe-system"||args[0]=="--scenario-probe-provider")) {
     var transport=new LiveScenarioTransport(args.Length==2?args[1]:null);
     using var epoch=new ScenarioNetworkEpoch();var context=epoch.Capture(transport.ProviderRevision);
     var receipt=ScenarioProbes.Run(transport,context,()=>epoch.Capture(transport.ProviderRevision),args.Length==2).GetAwaiter().GetResult();
     Console.WriteLine(PolicyJson.Write(receipt));return 2; // Transport evidence alone cannot establish application readiness.
    }
    // Pure entry points: no settings load/save, probes, engine staging or elevation.
    if(args.Any(a=>a.StartsWith("--policy-",StringComparison.OrdinalIgnoreCase))) {
     #if TESTS
if(args.Length==1&&args[0]=="--policy-contract-test")return OfflineTests.RunPolicyContracts();
#endif
     CompileRequest previewRequest;
     if(args.Length==2&&args[0]=="--policy-dry-run") {
      if(new FileInfo(args[1]).Length>262144)throw new FormatException("Policy document exceeds 256 KiB");
      previewRequest=PolicyJson.Read<CompileRequest>(File.ReadAllText(args[1]));
     }else if(args.Length==1&&(args[0]=="--policy-legacy-preview"||args[0]=="--policy-direct-preview")) {
      var migration=LegacyScenarioAdapter.Migrate(ProfileCatalog.BuiltIn,new AppSettings{NoSave=true,Core=EffectiveCore,Gemini=Gemini,Ide=Ide,Cli=Cli,Google=Google});
      var scenario=migration.Pack.Scenarios.Single(x=>x.Id==migration.SelectedScenario);
      var scope=migration.Pack.Dependencies.Where(x=>scenario.Critical.Contains(x.Id)).Select(x=>x.Namespace).ToImmutableArray();
      bool directPreview=args[0]=="--policy-direct-preview";
      previewRequest=new CompileRequest(1,migration.Pack,System.Collections.Immutable.ImmutableArray.Create(new BindingRequest(scenario.Id,directPreview?RouteKind.Direct:RouteKind.NativeDoh,directPreview?"":ProfileCatalog.BuiltIn.Default,"preview",scope,System.Collections.Immutable.ImmutableArray<string>.Empty)),migration.Providers,System.Collections.Immutable.ImmutableArray<TrustGrant>.Empty,SharedDomainPolicy.Reject,new PolicyContext("unobserved-preview","unobserved-preview",System.Collections.Immutable.ImmutableArray<PolicyResource>.Empty));
     }else throw new ArgumentException("Policy preview commands must be used standalone");
     var preview=PolicyCompiler.Compile(previewRequest,DateTimeOffset.UtcNow);Console.WriteLine(PolicyJson.Write(preview));return preview.Blocked?2:0;
    }
    if((args.Length==1||(args.Length==2&&HasCliFlag(args,"--en")))&&HasCliFlag(args,"--version")){Console.WriteLine(AppInfo.Version);return 0;}
    if((args.Length==1||(args.Length==2&&HasCliFlag(args,"--en")))&&HasCliFlag(args,"--codes-list")){Console.WriteLine(JsonSerializer.Serialize(CodeTable.All.Select(i=>new{i.Code,i.Title,i.Text,i.Action,Kind=i.Kind.ToString()}).ToArray(),JsonOptions));return 0;}
    // Read-only: who listens on local port 53 (owner PID, process name). Exit 0 = port free, 1 = busy; the JSON lists the holders.
    if((args.Length==1||(args.Length==2&&HasCliFlag(args,"--en")))&&HasCliFlag(args,"--port53")){var holders=LocalPort53.Find();Console.WriteLine(JsonSerializer.Serialize(holders,JsonOptions));return holders.Length==0?0:1;}
    // Read-only, unelevated: Doctor's layers as JSON. Exit 0 = off or complete bounded network evidence; 1 = measured failure; 2 = incomplete/stale evidence.
    if((args.Length==1||(args.Length==2&&HasCliFlag(args,"--en")))&&HasCliFlag(args,"--doctor")){var rep=Doctor.RunAsync(new LiveDoctorProbe(),default).GetAwaiter().GetResult();Console.WriteLine(rep.ToJson());return rep.ExitCode;}
    // Read-only, unelevated: installed browsers, Secure DNS / built-in VPN verdicts, and Browser Inject status.
    if((args.Length==1||(args.Length==2&&HasCliFlag(args,"--en")))&&HasCliFlag(args,"--browser-detect")){
     var benv=new LiveBrowserEnv();
     var bstore=new LiveBrowserPolicyStore();
     var detected=BrowserCatalog.Detect(benv);
     var injSt=BrowserPolicyInjector.InspectStatus(bstore,detected);
     var rows=detected.Select(b=>{
      var v=BrowserCatalog.Evaluate(b,benv);
      var mech=BrowserPolicyInjector.MechanismFor(b);
      return new{b.Id,b.Name,b.Exe,Family=b.Family.ToString(),b.IsDefault,b.InstallHash,b.SettingsUrl,Mechanism=mech.ToString(),CanInject=mech!=BrowserInjectMechanism.None,
       Status=v.Status.ToString(),v.Code,v.ByPolicy,v.BuiltInDnsClientEnabled,v.BuiltInVpnActive,v.BuiltInVpnName,v.ExcludedDomainsCoverGoogle,v.PolicySource,
       InjectApplied=injSt.AppliedBrowserIds.Contains(b.Id,StringComparer.OrdinalIgnoreCase),
       PendingRestart=injSt.PendingRestartBrowserIds.Contains(b.Id,StringComparer.OrdinalIgnoreCase)};
     }).ToArray();
     Console.WriteLine(JsonSerializer.Serialize(new{Version=AppInfo.Version,InjectStatus=injSt,Browsers=rows},JsonOptions));
     return 0;
    }
    // Preferences in one file (v1.4). Touches only settings.json: the bridge, autostart and the journal are not changed. A running window keeps its own copy until it saves.
    if(args.Length==2&&string.Equals(args[0],"--config-export",StringComparison.OrdinalIgnoreCase)){
     string full=Path.GetFullPath(args[1]);
     PatcherNativeIo.VerifyNoReparseInPath(full,allowMissingTail:true);
     byte[] data=new UTF8Encoding(false).GetBytes(ConfigFile.Export(AppSettings.Load()));
     string tmp=full+"."+Guid.NewGuid().ToString("N")+".tmp";
     try{
      using(var fs=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough)){fs.Write(data,0,data.Length);fs.Flush(true);}
      if(File.Exists(full))File.Replace(tmp,full,null,ignoreMetadataErrors:true);else File.Move(tmp,full);
     }finally{try{if(File.Exists(tmp))File.Delete(tmp);}catch{}}
     Console.WriteLine("CONFIG_EXPORTED "+args[1]);return 0;
    }
    if(args.Length==2&&string.Equals(args[0],"--config-import",StringComparison.OrdinalIgnoreCase)){string full=Path.GetFullPath(args[1]);PatcherNativeIo.VerifyNoReparseInPath(full);string text;using(var fs=new FileStream(full,FileMode.Open,FileAccess.Read,FileShare.Read)){if(fs.Length>512*1024)throw new FormatException("Config file exceeds 512 KiB");using(var sr=new StreamReader(fs,new UTF8Encoding(false,true)))text=sr.ReadToEnd();}var res=ConfigFile.ImportAndSave(text,AppSettings.Load(),s=>s.SaveChecked());Console.WriteLine(JsonSerializer.Serialize(new{res.Ok,res.Code,res.Text,res.ResetWarning},JsonOptions));return res.Ok?0:1;}
    // Read-only: the same pre-check that gates every UAC prompt. Exit 0 = CIM answered, 1 = blocked (nothing is changed either way).
    if((args.Length==1||(args.Length==2&&HasCliFlag(args,"--en")))&&HasCliFlag(args,"--preflight")){var guard=Recovery.CheckCimAsync(null,null,null,default).GetAwaiter().GetResult();Console.WriteLine(JsonSerializer.Serialize(guard,JsonOptions));return guard.Allowed?0:1;}
    // Read-only: the manual recovery text generated from an ownership journal (default: the live journal path; nothing is executed or written).
    if(args.Length==2&&string.Equals(args[0],"--recovery-instructions",StringComparison.OrdinalIgnoreCase)){
     bool useLive=args[1]=="-"||string.Equals(Path.GetFullPath(args[1]),Path.GetFullPath(Recovery.StatePath),StringComparison.OrdinalIgnoreCase);
     var ins=useLive?Recovery.InspectLive():Recovery.InspectFromDirectory(args[1],Path.GetDirectoryName(Path.GetFullPath(args[1])));
     Console.WriteLine(ins.Instruction??"NOTHING_TO_RECOVER");
     return ins.HasRecovery?0:1;
    }
    int idIndex=FindCliFlagIndex(args,"--operation-id");string operationId=idIndex>=0&&idIndex+1<args.Length?args[idIndex+1]:Guid.NewGuid().ToString("N");
    if(idIndex>=0&&!Guid.TryParseExact(operationId,"N",out _)){Console.Error.WriteLine("Invalid operation ID");return 1;}   // before anything is started: a mutation must not run and then lose its receipt
    bool hasServers=HasCliFlag(args,"--servers");int serversIdx=FindCliFlagIndex(args,"--servers");
    bool hasTemplate=HasCliFlag(args,"--template");int tmplIdx=FindCliFlagIndex(args,"--template");
    // Read-only route context for the given DoH addresses, queried by the elevated engine before writing.
    if(args.Length>=1&&string.Equals(args[0],"--route-context",StringComparison.OrdinalIgnoreCase)){
     int si=FindCliFlagIndex(args,"--servers");string[] pins=si>=0&&si+1<args.Length?args[si+1].Split(',',StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries):Array.Empty<string>();
     string route=EvidenceContext.RouteContext(pins);Console.WriteLine(JsonSerializer.Serialize(new{RouteContext=route},JsonOptions));return route==null?1:0;
    }
    if(HasCliFlag(args,"--network")){
     var netArgs=ParseNetworkArgs(args);
     Console.WriteLine(JsonSerializer.Serialize(Network(netArgs.Servers,netArgs.Template,netArgs.Plain).GetAwaiter().GetResult(),JsonOptions));
     return 0;
    }
    // Engine helper: every host and record type of one check in a single start of the exe, queried in parallel. Hosts are limited as for --system-dns.
    if(args.Length==3&&args[0]=="--system-dns-batch"){
     var hosts=args[1].Split(',',StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
     var types=args[2].Split(',',StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries).Select(t=>t=="AAAA"?28:t=="A"?1:throw new ArgumentException("type")).Distinct().ToArray();
     if(hosts.Length<1||hosts.Length>8||types.Length<1)throw new ArgumentException("--system-dns-batch <host,host...> <A|AAAA|A,AAAA>");
     var jobs=hosts.SelectMany(h=>types.Select(t=>Task.Run(()=>Wire.SystemQuery(h,t)))).ToArray();
     Console.WriteLine(JsonSerializer.Serialize(Task.WhenAll(jobs).GetAwaiter().GetResult(),JsonOptions));return 0;
    }
    if(args.Length==3&&args[0]=="--system-dns"){Console.WriteLine(JsonSerializer.Serialize(Wire.SystemQuery(args[1],args[2]=="AAAA"?28:1),JsonOptions));return 0;}
    if(args.Length==2&&args[0]=="--probe-domain"){Console.WriteLine(JsonSerializer.Serialize(new{Host=args[1],DoH=Servers.Select(ip=>Wire.Doh(args[1],1,ip,6)).ToArray(),System=(args[1]=="www.microsoft.com"||Hosts.Contains(args[1])?Wire.SystemQuery(args[1],1):(object)"SKIPPED: system query limited to known hosts")},JsonOptions));return 0;}
    if(args.Length==4&&args[0]=="--tls-probe"){if(!int.TryParse(args[2],out int tp)||!IPAddress.TryParse(args[1],out _))throw new ArgumentException("--tls-probe <ip> <port> <sni>");Console.WriteLine(JsonSerializer.Serialize(Probing.TlsAsync(args[1],tp,args[3],6000).GetAwaiter().GetResult(),JsonOptions));return 0;}
    if(HasCliFlag(args,"--profiles-list")){var cat=ProfileCatalog.BuiltIn;Console.WriteLine(JsonSerializer.Serialize(new{cat.Schema,cat.Version,cat.Updated,Targets=Targets,cat.GeminiTargets,cat.GoogleTargets,Profiles=cat.Profiles.Select(p=>new{p.Id,p.Slot,p.Template,p.Servers,p.Origin,KnownIssue=p.KnownIssueFor(L.En),p.Experimental,p.Reserve,p.Evidence}).ToArray(),CustomProfiles=CustomProfileStore.Load(),cat.Pending},JsonOptions));return 0;}
    if(HasCliFlag(args,"--verify-scripts")){var prep=ScriptStore.Prepare(false);ScriptStore.Verify(prep);Console.WriteLine(JsonSerializer.Serialize(new{Verified=true,prep.Directory,prep.Fingerprint,prep.Hashes,Exe=prep.ExePath},JsonOptions));return 0;}
    if(args.Length==2&&string.Equals(args[0],"--export-scripts",StringComparison.OrdinalIgnoreCase)){ScriptStore.Export(args[1]);Console.WriteLine("SCRIPTS_EXPORTED "+args[1]);return 0;}
#if TESTS
    if(args.Length==2&&args[0]=="--benchmark-synthetic"){
     var synthetic=SyntheticTransport.Load(File.ReadAllText(args[1]));
     Console.WriteLine(JsonSerializer.Serialize(Benchmark.RunAsync(synthetic.Profiles,synthetic.Options,synthetic,null,default,true).GetAwaiter().GetResult(),JsonOptions));return 0;
    }
    if(args.Length==2&&args[0]=="--bootstrap-synthetic"){Console.WriteLine(JsonSerializer.Serialize(SyntheticScenarios.BootstrapScenario(File.ReadAllText(args[1])),JsonOptions));return 0;}
#endif
    if(args.Length==2&&args[0]=="--bootstrap-resolvers"){Console.WriteLine(JsonSerializer.Serialize(LiveBootstrapNet.Resolvers(args[1]),JsonOptions));return 0;}
#if TESTS
    if(args.Length==2&&args[0]=="--alternative-synthetic"){Console.WriteLine(JsonSerializer.Serialize(SyntheticScenarios.Alternative(File.ReadAllText(args[1])),JsonOptions));return 0;}
    if(args.Length==2&&args[0]=="--health-synthetic"){Console.WriteLine(JsonSerializer.Serialize(SyntheticScenarios.Health(File.ReadAllText(args[1])),JsonOptions));return 0;}
    if(args.Length==2&&args[0]=="--connect-synthetic"){Console.WriteLine(JsonSerializer.Serialize(SyntheticScenarios.Connect(File.ReadAllText(args[1])),JsonOptions));return 0;}
#endif
    if(HasCliFlag(args,"--benchmark")){
     var bo=new BenchOptions();
     int ai=FindCliFlagIndex(args,"--attempts");if(ai>=0){if(!int.TryParse(args[ai+1],out bo.Attempts)||bo.Attempts<1||bo.Attempts>20)throw new ArgumentException("--attempts must be 1..20");}
     int bi=FindCliFlagIndex(args,"--budget");if(bi>=0){if(!int.TryParse(args[bi+1],out int sec)||sec<5||sec>120)throw new ArgumentException("--budget must be 5..120 seconds");bo.TotalBudgetMs=sec*1000;}
     var specs=ProfileCatalog.BuiltIn.Profiles.AsEnumerable();
     int oi=FindCliFlagIndex(args,"--only");if(oi>=0){var wanted=args[oi+1].Split(',',StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries);specs=wanted.Select(w=>ProfileCatalog.BuiltIn.Find(w)??CustomProfileStore.Find(w)?.ToProfileSpec()??throw new ArgumentException("Unknown profile: "+w)).Distinct();}
     var specList=specs.ToList();
     if(bi<0)bo.TotalBudgetMs=Math.Max(25000,Math.Min(65000,specList.Count*3500));
     BenchRun benchRun;
     using(var live=new LiveTransport())benchRun=Benchmark.RunAsync(specList,bo,live).GetAwaiter().GetResult();
     if(!HasCliFlag(args,"--no-history"))Benchmark.AppendHistory(benchRun);
     Console.WriteLine(JsonSerializer.Serialize(benchRun,JsonOptions));return 0;
    }
    if(args.Length==2&&args[0]=="--bootstrap"){Console.WriteLine(JsonSerializer.Serialize(Bootstrap.RunAsync(args[1]).GetAwaiter().GetResult(),JsonOptions));return 0;}
    var autostart=RunAutostartCli(args);if(autostart!=null){Console.WriteLine(JsonSerializer.Serialize(autostart.Value.Response,JsonOptions));return autostart.Value.Code;}
#if TESTS
    if(args.Contains("--self-test")){InitWinForms();return OfflineTests.Run();}
    if(args.Contains("--conflict-resolution-test")){InitWinForms();return OfflineTests.RunConflictResolutionOnly();}
    if(args.Length==1&&args[0]=="--ui-stress"){InitWinForms();return UiSurfaceCheck.Stress();}
    if(args.Length==1&&args[0]=="--ui-surfaces"){InitWinForms();return UiSurfaceCheck.Run();}
#endif
    if(args.Length==2&&args[0]=="--export-icon"){File.WriteAllBytes(args[1],Branding.IcoBytes());Console.WriteLine("ICON_EXPORTED "+args[1]);return 0;}
#if TESTS
    if(args.Length>=2&&args[0]=="--ui-smoke") {
     // ui-smoke <png> [--bench]: renders every tab; with --bench also runs the real (read-only) benchmark through the UI and captures it mid-run and at the end.
     InitWinForms();
     if(args.Contains("--en"))L.En=true;   // en: the same shots in English
     int dpiAt=Array.IndexOf(args,"--dpi");int smokeDpi=0;if(dpiAt>=0&&(dpiAt+1>=args.Length||!int.TryParse(args[dpiAt+1],out smokeDpi)||smokeDpi<96||smokeDpi>480))throw new ArgumentException("--dpi needs a whole number from 96 to 480");
     string baseName=Path.ChangeExtension(args[1],null);
     using(var form=new MainForm(true)){
      form.Show();Application.DoEvents();PerfLog.Mark("smoke.shown");if(smokeDpi>0)UiSurfaceCheck.ChangeDpi(form,smokeDpi);
      using(var bitmap=new Bitmap(form.Width,form.Height)){
       Action<string> shot=path=>{form.DrawToBitmap(bitmap,new Rectangle(Point.Empty,bitmap.Size));form.OverlayDetails(bitmap);bitmap.Save(path);};
       shot(args[1]);PerfLog.Mark("smoke.rendered");
       for(int tab=1;tab<form.TabCount;tab++){PerfLog.Mark("smoke.tab.input");form.SelectTab(tab);Application.DoEvents();shot(baseName+"_tab"+tab+".png");PerfLog.Mark("smoke.tab.rendered");}
       form.SelectTab(0);
       if(args.Contains("--states")){
        var fixedUtc=new DateTime(2026,10,12,12,30,0,DateTimeKind.Utc);
        var presentationStates=new List<Dictionary<string,object>>();
        UiSurfaceCheck.CheckVisualContracts(form);
        form.SmokeVisualBenchmark(true);shot(baseName+"_benchmark_running.png");
        form.SmokeVisualBenchmark(false);shot(baseName+"_benchmark_results.png");
        form.SmokeBenchmarkReserveScrolled();shot(baseName+"_benchmark_reserve_scrolled.png");
        form.SmokeBenchmarkPreviousRun();shot(baseName+"_benchmark_previous_run.png");
        using(var ddMain=form.SmokeProfileDropdown(false))ddMain?.Save(baseName+"_profile_dropdown_main.png");
        using(var ddRes=form.SmokeProfileDropdown(true))ddRes?.Save(baseName+"_profile_dropdown_reserve.png");
        form.SmokeVisualLogs();shot(baseName+"_logs.png");
        form.KeyForTest(Keys.Escape);
        // Every main-page state and the details panel, rendered without touching the system (the 5 default shots stay unchanged).
        foreach(string mode in new[]{"idle","checking","busy","disconnecting","active","active-checked","partial","upgrade-available","alt-hosts","active-unchecked","recovery","conflict","conflict-hosts","conflict-vpn","wmi","drift","switch","noprovider","fallback-active","allfailed","selection-timeout"}){form.SmokeState(mode);shot(baseName+"_state_"+mode+".png");presentationStates.Add(form.SmokePresentationSnapshot(mode));}
        // The levels of «Через мост» (each highlights from the left) and the browser panel with every kind of answer.
        form.SmokeState("active");form.SetScopeForTest(MainForm.BridgeScope.CoreGemini);shot(baseName+"_state_active_gemini.png");
        form.SetScopeForTest(MainForm.BridgeScope.All);shot(baseName+"_state_active_google.png");form.SetScopeForTest(MainForm.BridgeScope.Core);
        form.SmokeState("conflict");form.SmokeOpenBridgeDetails();shot(baseName+"_details_conflict_resolve.png");form.KeyForTest(Keys.Escape);
        form.SmokeState("idle");form.SmokeBrowserPanel(null,true);shot(baseName+"_browser_none.png");
        foreach(string bid in new[]{"chrome","edge","firefox","brave","other"}){form.SmokeBrowserPanel(bid,true);shot(baseName+"_browser_"+bid+".png");}
        form.SmokeBrowserPanel("chrome",false);shot(baseName+"_browser_settings_mode.png");form.BrowserCancelForTest();
        form.SelectTab(3);Application.DoEvents();shot(baseName+"_tab4_browser_chosen.png");form.SelectTab(0);
        form.SmokeState("idle");form.SmokeDetails("dns.zapret.moe",false);shot(baseName+"_details_provider.png");
        form.SmokeState("recovery");form.SmokeDetails(null,true);shot(baseName+"_details_recovery.png");
        form.SmokeState("idle");
        // The support report preview, rendered from sample personal data that must come out redacted.
        var sampleCtx=new RedactionContext{UserName="ivan",MachineName="DESKTOP-IVAN01",ProfileDir=@"C:\Users\ivan",Ssids=new[]{"HomeWiFi-5G"}};
        var sampleInput=new ReportInput{GeneratedUtc=fixedUtc,ExeVersion=AppInfo.Version,CatalogVersion=ProfileCatalog.BuiltIn.Version,CatalogUpdated=ProfileCatalog.BuiltIn.Updated,Os=Environment.OSVersion.VersionString,JournalPhase="Active",Profile=ProfileCatalog.BuiltIn.Default,HealthKind="Drift",HealthCode="HEALTH_PROVIDER_DOWN",HealthUtc="12.10 18:00",
         Operations=new[]{new OperationEntry{Utc="2026-10-12T15:30:00Z",Action="enable",Code="DNS_CONFIGURED_APPLICATION_NOT_TESTED",Ok=true,Profile=ProfileCatalog.BuiltIn.Default},new OperationEntry{Utc="2026-10-12T17:10:00Z",Action="health",Code="HEALTH_PROVIDER_DOWN",Ok=false,Profile=ProfileCatalog.BuiltIn.Default}},
         DiagnosisJson=null,DiagnosisCode=null};
        using(var preview=form.SmokePreview(SupportReport.Sanitize(SupportReport.Build(sampleInput)+"\nC:\\Users\\ivan\\Desktop\\x.txt  DESKTOP-IVAN01  HomeWiFi-5G (sample, redacted)\n",sampleCtx),smokeDpi))preview.Save(baseName+"_report_preview.png");
        // Doctor's window from invented layer inputs: a warning in conflicts and port 53, a warning for a browser's Secure DNS, the rest ok or skipped.
        var sampleDoctorInput=new DoctorInput{ContextRevision="synthetic-doctor",ConfigurationKnown=true,NetworkUp=true,JournalPhase="Active",BridgeOn=true,RulesOk=true,ForeignConflicts=new[]{"sample.example"},Port53=new[]{new LocalPort53.Holder{Protocol="UDP",Address="127.0.0.1",Port=53,Pid=4242,Process="sample-dns"}},Servers=new[]{"192.0.2.10","192.0.2.11"},Targets=new[]{"protected.example.test"},Provider=new ProviderProbe{Validated=new[]{"192.0.2.10","192.0.2.11"},Answers=new Dictionary<string,string[]>{{"protected.example.test",new[]{"192.0.2.20"}}}},BrowsersWithSecureDns=new[]{"Chrome"}};
        foreach(string id in new[]{Doctor.IdNetwork,Doctor.IdJournal,Doctor.IdRules,Doctor.IdConflicts,Doctor.IdPort53,Doctor.IdProvider,Doctor.IdAnswers,Doctor.IdTls,Doctor.IdVpn,Doctor.IdBrowser})Doctor.Record(sampleDoctorInput,id,"synthetic fixture","fixed local test data","synthetic",fixedUtc);
        var sampleDoctor=Doctor.Evaluate(sampleDoctorInput,fixedUtc);
        using(var doctorShot=form.SmokeDoctor(sampleDoctor,smokeDpi))doctorShot.Save(baseName+"_state_doctor.png");
        using(var doctorExpShot=form.SmokeDoctorExpanded(sampleDoctor,smokeDpi))doctorExpShot.Save(baseName+"_state_doctor_expanded.png");
        using(var consent=new ProviderConsentForm(L.T("Разрешённые провайдеры"),
         L.T("Разрешить этим провайдерам обработку запросов выбранных сервисов? Если выбранный профиль недоступен, мост проверит разрешённые альтернативы. TLS-сертификаты проверяются. Доверие можно отозвать в настройках.")+"\r\n\r\n"+
         string.Join("\r\n\r\n",ProfileCatalog.BuiltIn.Profiles.Where(p=>!p.Experimental).Take(4).Select(p=>p.Id+"\r\n"+p.Template+"\r\n"+string.Join(", ",p.Servers)))+"\r\n\r\n"+string.Join("\r\n",ProfileCatalog.BuiltIn.TargetsForGoogle()))){
         consent.PrepareForCapture();consent.Show();Application.DoEvents();if(smokeDpi>0)UiSurfaceCheck.ChangeDpi(consent,smokeDpi);consent.FitToWorkArea();Application.DoEvents();
         using(var consentShot=new Bitmap(consent.Width,consent.Height)){consent.DrawToBitmap(consentShot,new Rectangle(Point.Empty,consentShot.Size));consentShot.Save(baseName+"_provider_consent.png");}consent.Close();
        }
        // the tray icon in each colour, as the tray shows it (the cached icons stay owned by the window)
        var defProfile=ProfileCatalog.BuiltIn.Profiles.First(p=>p.Id==ProfileCatalog.BuiltIn.Default);
        var coreTargets=ProfileCatalog.BuiltIn.Targets;
        var conflictInput=new ConflictScanInput{
         EngineCode="NRPT_CONFLICT",Targets=coreTargets,
         Servers=defProfile.Servers,Template=defProfile.Template,
         AgDnsProcessRunning=true,AgDnsLoopbackConnections=new[]{"language_server.exe -> 127.0.0.1:53129"},
         NrptConflicts=new[]{new NrptConflictRecord{Name="{22222222-2222-2222-2222-222222222222}",Namespace=coreTargets[0],Kind="SameNamespace",Comment="AG_UNLOCKER_NRPT_V2",Source="AgUnlockerMarker"}},
         FirewallDefaultOutboundBlock=false,FirewallBlockRules=new[]{new FirewallBlockRecord{Name="Blk443",DisplayName="Block HTTPS",Program="Any",Protocol="6",RemotePort="443"}},
         Amnezia=new AmneziaState{Installed=true,ServiceRunning=true,AdapterUp=true,StrictKillSwitch=true,SplitTunnelEnabled=true,AdapterNames=new[]{"AmneziaVPN"}},
         Proxy=new ProxyState{WinInetEnabled=true,ProxyServer="127.0.0.1:59999",IsLoopback=true,LoopbackReachable=false}
        };
        using(var cf=new ConflictResolveForm(ConflictResolver.Scan(conflictInput))){
         cf.PrepareForCapture();cf.Show();Application.DoEvents();cf.FitToWorkArea();Application.DoEvents();
         using(var cs=new Bitmap(cf.Width,cf.Height)){cf.DrawToBitmap(cs,new Rectangle(Point.Empty,cs.Size));cs.Save(baseName+"_conflict_resolve_simple.png");}
         typeof(ConflictResolveForm).GetMethod("ToggleAdvanced",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic)?.Invoke(cf,null);
         Application.DoEvents();
         using(var ca=new Bitmap(cf.Width,cf.Height)){cf.DrawToBitmap(ca,new Rectangle(Point.Empty,ca.Size));ca.Save(baseName+"_conflict_resolve_advanced.png");}
         cf.Close();
        }
        foreach(var trayState in new[]{TrayState.Gray,TrayState.Green,TrayState.Yellow,TrayState.Red})using(var trayShot=form.TrayIconFor(true,trayState).ToBitmap())trayShot.Save(baseName+"_tray_"+trayState.ToString().ToLowerInvariant()+".png");
        form.SmokeState("active");
        using(var trayMenuShot=form.SmokeTrayMenu()){trayMenuShot?.Save(baseName+"_tray_menu.png");}
        using(var resetDlg=CompactDialog.CreateConfirmForTest(form,L.T("Сброс настроек"),
         L.T("Сбросить настройки программы, кэш замеров и сохранённое доверие к провайдерам к значениям по умолчанию?\n\nТакже будут сброшены локальные бета-настройки, защищённый адрес прокси, исключения, ручные папки установок и выбранные пути патчера. Свои профили (custom-profiles.json), автозапуск Windows и хранилище патчера не затрагиваются."),
         L.En?"Reset":"Сбросить",L.En?"Cancel":"Отмена",danger:true,defaultNo:true)){
         resetDlg.PrepareForCapture();resetDlg.Show();Application.DoEvents();if(smokeDpi>0)UiSurfaceCheck.ChangeDpi(resetDlg,smokeDpi);resetDlg.FitToWorkArea();Application.DoEvents();
         using(var rs=new Bitmap(resetDlg.Width,resetDlg.Height)){resetDlg.DrawToBitmap(rs,new Rectangle(Point.Empty,rs.Size));rs.Save(baseName+"_reset_settings_dialog.png");}
         resetDlg.Close();
        }
        using(var patchConfirmDlg=CompactDialog.CreateConfirmForTest(form,L.T("Применить патч"),
         L.T("Применить патч к файлу приложения?")+"\n\n"+L.T("Цель: ")+"CLI (agy)\nC:\\Users\\user\\AppData\\Local\\agy\\bin\\agy.exe\n"+L.T("Правило: ")+"agy-cli-eligibility-1530-x64\n"+L.T("Цифровая подпись: изменение файла нарушит цифровую подпись Authenticode.")+"\n"+L.T("Права: если файл находится в защищённой папке, Windows запросит UAC.")+"\n"+L.T("Резервная копия: оригинал сохраняется в хранилище AGDNS и может быть возвращён кнопкой «Восстановить оригинал»."),
         L.En?"Yes":"Да",L.En?"No":"Нет",danger:false,defaultNo:true)){
         patchConfirmDlg.PrepareForCapture();patchConfirmDlg.Show();Application.DoEvents();if(smokeDpi>0)UiSurfaceCheck.ChangeDpi(patchConfirmDlg,smokeDpi);patchConfirmDlg.FitToWorkArea();Application.DoEvents();
         using(var ps=new Bitmap(patchConfirmDlg.Width,patchConfirmDlg.Height)){patchConfirmDlg.DrawToBitmap(ps,new Rectangle(Point.Empty,ps.Size));ps.Save(baseName+"_patcher_confirm_dialog.png");}
         patchConfirmDlg.Close();
        }
        form.SelectTab(3);
        form.ApplyElevatedInfo(new ElevatedStartupInfo(ElevatedStartupState.Stale,null,"FAKE"));
        Application.DoEvents();shot(baseName+"_settings_stale.png");
        form.OpenBetaForTest();shot(baseName+"_settings_beta.png");
        form.BetaFeaturesToggleForTest.Checked=true;Application.DoEvents();shot(baseName+"_settings_beta_on.png");
        {
         var betaPages=(Panel[])typeof(MainForm).GetField("pages",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic)?.GetValue(form);
         var betaPage=betaPages?[3];
         if(betaPage!=null&&betaPage.VerticalScroll.Visible){
          betaPage.AutoScrollPosition=new Point(0,betaPage.VerticalScroll.Maximum);
          Application.DoEvents();
         }
         shot(baseName+"_settings_beta_on_bottom.png");
         if(betaPage!=null){betaPage.AutoScrollPosition=Point.Empty;Application.DoEvents();}
        }
        form.BetaFeaturesToggleForTest.Checked=false;Application.DoEvents();
        {
         const System.Reflection.BindingFlags bf=System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic;
         var tForm=typeof(MainForm);
         var fKind=tForm.GetField("betaQuickNoticeKind",bf);
         var fDetail=tForm.GetField("betaQuickNoticeDetail",bf);
         var fStopped=tForm.GetField("betaStoppedUnsaved",bf);
         var fUpd=tForm.GetField("betaTogglesUpdating",bf);
         var fSettings=tForm.GetField("settings",bf);
         var fHide=tForm.GetField("tgBetaHideExperimental",bf);
         var mPreview=tForm.GetMethod("UpdateBetaPreview",bf);
         var mToggleState=tForm.GetMethod("UpdateBetaToggleState",bf);
         var mLayout=tForm.GetMethod("LayoutSettings",bf);
         var mBuildProf=tForm.GetMethod("BuildProfiles",bf);
         if(fKind!=null&&fDetail!=null&&fStopped!=null&&fSettings!=null&&fHide!=null&&mPreview!=null&&mToggleState!=null&&mLayout!=null&&mBuildProf!=null){
          object origKind=fKind.GetValue(form),origDetail=fDetail.GetValue(form),origStopped=fStopped.GetValue(form);
          var formSettings=(AppSettings)fSettings.GetValue(form);
          string origProf=formSettings.Profile;bool origHide=formSettings.BetaHideExperimentalProfiles;
          var hideToggle=(ToggleRow)fHide.GetValue(form);
          try{
           form.BetaFeaturesToggleForTest.Checked=true;Application.DoEvents();
           fKind.SetValue(form,Enum.Parse(fKind.FieldType,"SaveFailedEnable"));
           fDetail.SetValue(form,"IOException");
           mPreview.Invoke(form,null);mLayout.Invoke(form,null);Application.DoEvents();
           shot(baseName+"_settings_beta_save_failed.png");
           fStopped.SetValue(form,true);
           fKind.SetValue(form,Enum.Parse(fKind.FieldType,"StoppedUnsaved"));
           fDetail.SetValue(form,"IOException");
           mPreview.Invoke(form,null);mLayout.Invoke(form,null);Application.DoEvents();
           shot(baseName+"_settings_beta_stopped_unsaved.png");
           fStopped.SetValue(form,false);
           fKind.SetValue(form,Enum.Parse(fKind.FieldType,"None"));
           fDetail.SetValue(form,null);
           formSettings.Profile="dns.magicdns.ru";
           formSettings.BetaHideExperimentalProfiles=true;
           if(fUpd!=null)fUpd.SetValue(form,true);
           try{hideToggle.Checked=true;}finally{if(fUpd!=null)fUpd.SetValue(form,false);}
           mBuildProf.Invoke(form,null);
           mToggleState.Invoke(form,null);mPreview.Invoke(form,null);mLayout.Invoke(form,null);Application.DoEvents();
           shot(baseName+"_settings_beta_hide_exp_active.png");
          }finally{
           formSettings.Profile=origProf;formSettings.BetaHideExperimentalProfiles=origHide;
           if(fUpd!=null)fUpd.SetValue(form,true);
           try{hideToggle.Checked=origHide;}finally{if(fUpd!=null)fUpd.SetValue(form,false);}
           mBuildProf.Invoke(form,null);
           fStopped.SetValue(form,origStopped);fKind.SetValue(form,origKind);fDetail.SetValue(form,origDetail);
           mToggleState.Invoke(form,null);mPreview.Invoke(form,null);mLayout.Invoke(form,null);
           form.BetaFeaturesToggleForTest.Checked=false;Application.DoEvents();
          }
         }
        }
        using(var bw=new BetaWorkspaceForm(new AppSettings{BetaFeaturesEnabled=true,NoSave=true},null,null)){
         bw.SuppressBackgroundProbeForTest=true;
         bw.ConfirmDiscardForTest=()=>true;
         bw.PrepareForCapture();bw.Show();Application.DoEvents();if(smokeDpi>0)UiSurfaceCheck.ChangeDpi(bw,smokeDpi);bw.FitToWorkArea();bw.LoadSampleRoutesForCapture();Application.DoEvents();
         using(var bws=new Bitmap(bw.Width,bw.Height)){bw.DrawToBitmap(bws,new Rectangle(Point.Empty,bws.Size));bws.Save(baseName+"_beta_center.png");}
         bw.CheckSectionsForTest(i=>{
          using var section=new Bitmap(bw.Width,bw.Height);
          bw.DrawToBitmap(section,new Rectangle(Point.Empty,section.Size));
          section.Save(baseName+"_beta_section_"+i+".png");
         });
         bw.CaptureSectionBottomForTest(1,i=>{
          using var section=new Bitmap(bw.Width,bw.Height);
          bw.DrawToBitmap(section,new Rectangle(Point.Empty,section.Size));
          section.Save(baseName+"_beta_section_"+i+"_bottom.png");
         });
         bw.ScrollBodyToBottomForTest();
         using(var bwb=new Bitmap(bw.Width,bw.Height)){bw.DrawToBitmap(bwb,new Rectangle(Point.Empty,bwb.Size));bwb.Save(baseName+"_beta_center_bottom.png");}
         bw.CaptureBetaStatesForTest(tag=>{
          using var stBmp=new Bitmap(bw.Width,bw.Height);
          bw.DrawToBitmap(stBmp,new Rectangle(Point.Empty,stBmp.Size));
          stBmp.Save(baseName+"_beta_"+tag+".png");
         });
         bw.Close();
        }
        // Render the three target states without discovering software paths on the host.
        var patchStates=UiSurfaceCheck.PatchCaptureStates();
        form.SelectTab(2);
        var matched=UiSurfaceCheck.PatchCaptureMatchedStates();
        Rectangle[] baselineCards=null;
        for(int i=0;i<matched.Length;i++){
         form.SmokePatchTarget(i,false,matched);
         baselineCards??=form.PatchCards;
         if(!baselineCards.SequenceEqual(form.PatchCards))throw new InvalidOperationException("PATCH_CARD_SHIFT target="+i+" "+string.Join(" ",form.PatchCards.Select(r=>r.ToString())));
         shot(baseName+"_patch_matched_"+i+".png");
        }
        Console.WriteLine("PATCH_CARDS_PASS "+string.Join(" ",baselineCards.Select(r=>r.ToString())));
        form.SmokePatchTarget(0,false,patchStates);shot(baseName+"_tab2_antigravity.png");
        form.SmokePatchTarget(0,true,patchStates);shot(baseName+"_tab2_antigravity_expanded.png");
        form.SmokePatchTarget(1,false,patchStates);shot(baseName+"_tab2_ide.png");
        form.SmokePatchTarget(2,false,patchStates);shot(baseName+"_tab2_cli.png");
        form.SmokePatchTarget(2,true,patchStates);shot(baseName+"_tab2_cli_expanded.png");
        var readyPatchStates=UiSurfaceCheck.PatchCaptureReadyStates();
        form.SmokePatchTarget(0,true,readyPatchStates);shot(baseName+"_tab2_unpatched_ready.png");
        var extraPatchStates=new[]{
         new PatchTargetStatus(PatchTargetId.Antigravity,"Antigravity",PatchState.NotInstalled,PatcherMessages.StateLabel(PatchState.NotInstalled),
          null,null,null,null,0,false,false,false,null,PatcherCodes.NotInstalled,L.F("{0} не найден в разрешённых папках установки.","Antigravity"),PatcherMessages.ServerLimitationNote,ImmutableArray<PatchRuleSummary>.Empty),
         new PatchTargetStatus(PatchTargetId.AntigravityIde,"Antigravity IDE",PatchState.IncompatibleVersion,PatcherMessages.StateLabel(PatchState.IncompatibleVersion),
          @"C:\Users\demo\AppData\Local\Programs\Antigravity IDE\resources\app\out\main.js","3.0.0","ProductJson","AAAA",12345,true,false,false,null,PatcherCodes.NoVerifiedRuleForBuild,PatcherMessages.NoVerifiedRuleMessage,PatcherMessages.ServerLimitationNote,
          ImmutableArray.Create(new PatchRuleSummary("antigravity-ide-region-js","JS · Обход региона (main.js)","",false,PatcherMessages.NoVerifiedRuleMessage))),
         new PatchTargetStatus(PatchTargetId.CliAgy,"CLI (agy)",PatchState.RecoveryNeeded,PatcherMessages.StateLabel(PatchState.RecoveryNeeded),
          @"C:\Users\demo\.gemini\bin\agy.exe","1.5.30","AgyVersionJson","BBBB",300578048,true,false,true,"agy-cli-eligibility-1530-x64",PatcherCodes.PendingOperationUnresolved,L.T("Прошлая операция патчера не завершена; используйте восстановление."),PatcherMessages.ServerLimitationNote,
          ImmutableArray.Create(new PatchRuleSummary("agy-cli-eligibility-1530-x64","x64 · Экран региона (agy 1.5.30+)","",false,L.T("Прошлая операция патчера не завершена; используйте восстановление."))))
        };
        form.SmokePatchTarget(0,true,extraPatchStates);shot(baseName+"_tab2_not_installed.png");
        form.SmokePatchTarget(1,false,extraPatchStates);shot(baseName+"_tab2_incompatible.png");
        form.SmokePatchTarget(2,false,extraPatchStates);shot(baseName+"_tab2_recovery.png");
        {
         string staleDiagMsg=L.F("Файл изменился после установки патча (старое правило {0}, версия {1}). Оригинал прошлой сборки валиден в хранилище AGDNS (SHA-256 {2}); путь: {3}. Старый файл не подставляется в новую сборку. Скопируйте оригинал вручную из vault при необходимости или нажмите «Пересканировать сборку» для нового плана.",
          "agy-cli-region-1530-x64","1.6.1","D198EFC2F2B164E5",@"%LOCALAPPDATA%\AntigravityDnsUnlocker\patcher\backups\D198EFC2F2B164E5.bin")+" "+
          L.T("Версия не определена в режиме администратора: перезапустите AGDNS без прав администратора, чтобы прочитать версию подписанного CLI.")+" "+
          L.F("Рядом найден файл .new ({0}) — возможно, автообновление CLI не завершилось.",L.En?"222.8 MB":"222.8 МБ");
         var staleCliStates=new[]{
          new PatchTargetStatus(
           PatchTargetId.CliAgy,"CLI (agy)",PatchState.StaleAfterUpdate,PatcherMessages.StateLabel(PatchState.StaleAfterUpdate),
           @"C:\Users\demo\AppData\Local\agy\bin\agy.exe",null,null,"3F01A04D",332987400,true,false,false,
           "agy-cli-region-1530-x64",PatcherCodes.StaleAfterUpdate,staleDiagMsg,PatcherMessages.ServerLimitationNote,
           ImmutableArray.Create(new PatchRuleSummary("agy-cli-region-1530-x64","1.5.30+ x64 · Full region bypass","",false,PatcherCodes.UnknownVersion)),
           PatchSignatureState.Valid,"Authenticode Valid (Google LLC)",
           ImmutableArray.Create(@"C:\Users\demo\.gemini\bin\agy.exe"),"x64",true,PatchExternalBackupState.None,null,null,false,true,
           "D198EFC2F2B164E5","1.6.1","Google LLC",
           ImmutableArray.Create(new PatchCopyStatus(@"C:\Users\demo\.gemini\bin\agy.exe",PatchState.Unpatched,"1.5.30",true,false,false,true)))
         };
         form.SmokePatchTarget(2,true,staleCliStates);Application.DoEvents();
         var dryB=(PillButton)typeof(MainForm).GetField("patchDryBtn",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic)?.GetValue(form);
         var restB=(PillButton)typeof(MainForm).GetField("patchRestoreBtn",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic)?.GetValue(form);
         if(dryB!=null&&dryB.Width<dryB.CompactWidth())throw new InvalidOperationException($"PATCH_BTN_CLIP dry={dryB.Width}<{dryB.CompactWidth()} text='{dryB.Text}' dpi={smokeDpi} en={L.En}");
         if(restB!=null&&restB.Width<restB.CompactWidth())throw new InvalidOperationException($"PATCH_BTN_CLIP rest={restB.Width}<{restB.CompactWidth()} text='{restB.Text}' dpi={smokeDpi} en={L.En}");
         shot(baseName+"_tab2_cli_stale.png");
        }
        var sampleUpdate=new UpdateCheckResult{
         State=UpdateState.UpdateAvailable,CurrentVersion=AppInfo.Version,LatestVersion="1.3.0",
         ReleaseName="AGDNS 1.3.0",
         ReleaseNotes="<img width=\"1916\" height=\"821\" alt=\"AGDNS\" src=\"https://github.com/user-attachments/assets/sample\" />\r\n\r\n> Стабилизационный релиз с улучшенной проверкой маршрута.\r\n\r\n## What's New\r\n- **DNS Bridge:** improved DNS bridge stability and route verification\r\n- **Benchmark:** faster DoH benchmark with `L1–L5` diagnostics\r\n- **Patcher:** updated rules for latest IDE/CLI builds",
         PublishedUtc="2026-12-08T10:00:00Z",
         AssetName="AGDNS-1.3.0-win-x64.zip",AssetSize=19200000,
         AssetUrl="https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/download/v1.3.0/AGDNS-1.3.0-win-x64.zip",
         AssetDigestSha256="A1B2C3D4E5F60718293A4B5C6D7E8F90123456789ABCDEF0123456789ABCDEF0",
         ChecksumAssetName="SHA256SUMS.txt",
         ChecksumAssetUrl="https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/download/v1.3.0/SHA256SUMS.txt",
         ReleaseUrl="https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.3.0"
        };
        form.SelectTab(4);form.SetUpdateStateForTest(sampleUpdate);
        Application.DoEvents();shot(baseName+"_info_update.png");
        form.SetUpdateStateForTest(new UpdateCheckResult{State=UpdateState.UpToDate,CurrentVersion=AppInfo.Version,LatestVersion=AppInfo.Version});
        Application.DoEvents();shot(baseName+"_info_uptodate.png");
        form.SetUpdateStateForTest(new UpdateCheckResult{State=UpdateState.AheadOfRelease,CurrentVersion=AppInfo.Version,LatestVersion="1.2.1",ReleaseUrl=UpdateChecker.ReleasesPageUrl});
        Application.DoEvents();shot(baseName+"_info_ahead.png");
        form.SetUpdateStateForTest(new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=AppInfo.Version,ErrorCode="network".ToUpperInvariant()});
        Application.DoEvents();shot(baseName+"_info_error.png");
        form.SetUpdateInstallingForTest(L.T("Скачивание обновления…"),"1.3.0 · 48%",0.48f);
        Application.DoEvents();shot(baseName+"_info_installing.png");
        form.SetUpdateStateForTest(new UpdateCheckResult{State=UpdateState.UpToDate,CurrentVersion=AppInfo.Version,LatestVersion=AppInfo.Version});
        form.OpenChangelogForTest();
        Application.DoEvents();shot(baseName+"_info_changelog.png");
        form.CloseChangelogForTest();
        form.SetUpdateStateForTest(sampleUpdate);
        Application.DoEvents();
        using(var ud=new UpdateDetailsDialog(sampleUpdate,true)){
         ud.PrepareForCapture();ud.Show();Application.DoEvents();if(smokeDpi>0)UiSurfaceCheck.ChangeDpi(ud,smokeDpi);ud.FitToWorkArea();Application.DoEvents();
         using(var us=new Bitmap(ud.Width,ud.Height)){ud.DrawToBitmap(us,new Rectangle(Point.Empty,us.Size));us.Save(baseName+"_update_details.png");}ud.Close();
        }
        {
         void DeleteSmokeStore(string path){
          try{if(File.Exists(path))File.Delete(path);}catch{}
          try{string d=Path.GetDirectoryName(path),n=Path.GetFileName(path);if(!string.IsNullOrEmpty(d)&&Directory.Exists(d))foreach(string x in Directory.EnumerateFiles(d,n+".broken-*"))try{File.Delete(x);}catch{}}catch{}
         }
         string cpPath=Path.Combine(Path.GetTempPath(),"agdns_smoke_custom_profiles_"+Guid.NewGuid().ToString("N")+".json");
         string cpColPath=Path.Combine(Path.GetTempPath(),"agdns_smoke_custom_profiles_col_"+Guid.NewGuid().ToString("N")+".json");
         string cpDirtyPath=Path.Combine(Path.GetTempPath(),"agdns_smoke_custom_profiles_dirty_"+Guid.NewGuid().ToString("N")+".json");
         try{
          using(var cp=new CustomProfilesForm(cpPath)){
           cp.PrepareForCapture();cp.Show();Application.DoEvents();if(smokeDpi>0)UiSurfaceCheck.ChangeDpi(cp,smokeDpi);cp.FitToWorkArea();Application.DoEvents();
           using(var cps=new Bitmap(cp.Width,cp.Height)){cp.DrawToBitmap(cps,new Rectangle(Point.Empty,cps.Size));cps.Save(baseName+"_custom_profiles.png");}cp.Close();
          }
          File.WriteAllText(cpColPath,"{\"Schema\":\""+CustomProfileStore.ExportSchema+"\",\"Version\":"+CustomProfileStore.CurrentSchema+",\"Profiles\":[{\"Id\":\"custom.p31\",\"Name\":\"ru.magicdns.ru\",\"Template\":\"https://ru.magicdns.ru/dns-query\",\"Servers\":[],\"Note\":\"H06 collision fixture\"}]}",new UTF8Encoding(false));
          using(var cp=new CustomProfilesForm(cpColPath)){
           cp.PrepareForCapture();cp.Show();Application.DoEvents();if(smokeDpi>0)UiSurfaceCheck.ChangeDpi(cp,smokeDpi);cp.FitToWorkArea();Application.DoEvents();
           using(var cps=new Bitmap(cp.Width,cp.Height)){cp.DrawToBitmap(cps,new Rectangle(Point.Empty,cps.Size));cps.Save(baseName+"_custom_profiles_collision.png");}cp.Close();
          }
          File.WriteAllText(cpDirtyPath,"{\"Schema\":\""+CustomProfileStore.ExportSchema+"\",\"Version\":"+CustomProfileStore.CurrentSchema+",\"Profiles\":[{\"Id\":\"custom.one\",\"Name\":\"Fixture One\",\"Template\":\"https://dns1.example/dns-query\",\"Servers\":[],\"Note\":\"\"},{\"Id\":\"custom.two\",\"Name\":\"Fixture Two\",\"Template\":\"https://dns2.example/dns-query\",\"Servers\":[],\"Note\":\"\"}]}",new UTF8Encoding(false));
          using(var cp=new CustomProfilesForm(cpDirtyPath)){
           cp.ConfirmDiscardForTest=_=>true;
           cp.PrepareForCapture();cp.Show();Application.DoEvents();if(smokeDpi>0)UiSurfaceCheck.ChangeDpi(cp,smokeDpi);cp.FitToWorkArea();
           cp.SelectedIndexForTest=0;cp.NameTextForTest="Fixture One (edited draft)";Application.DoEvents();
           using(var cps=new Bitmap(cp.Width,cp.Height)){cp.DrawToBitmap(cps,new Rectangle(Point.Empty,cps.Size));cps.Save(baseName+"_custom_profiles_dirty.png");}cp.Close();
          }
         }finally{DeleteSmokeStore(cpPath);DeleteSmokeStore(cpColPath);DeleteSmokeStore(cpDirtyPath);}
        }
        form.SelectTab(3);form.ApplyElevatedInfo(new ElevatedStartupInfo(ElevatedStartupState.On,ElevatedStartup.InstalledExe,"OK"));Application.DoEvents();shot(baseName+"_tab4_settings.png");
        form.SelectTab(0);
        File.WriteAllText(baseName+"_presentation.json",JsonSerializer.Serialize(presentationStates,new JsonSerializerOptions{WriteIndented=true}),new UTF8Encoding(false));
       }
       if(args.Contains("--bench")){form.RunBenchmarkForSmoke(tag=>{shot(baseName+"_bench_"+tag+".png");return true;},2500);}
      }
      Console.WriteLine("UI_SMOKE_PASS: native form created and rendered; tabs "+form.TabCount+"; client "+form.ClientSize+"; dpi "+form.DeviceDpi);
      if(smokeDpi>0){var problems=form.ScaleProblems();foreach(var p in problems)Console.WriteLine("SCALE_PROBLEM "+p);Console.WriteLine(problems.Count==0?"SCALE_PASS "+form.DeviceDpi+" dpi":"SCALE_FAIL "+form.DeviceDpi+" dpi");form.Close();return problems.Count==0&&form.DeviceDpi==smokeDpi?0:1;}
      form.Close();
     }
     return 0;
    }
#endif
    if(HasCliFlag(args,"--integration")) {
     long? integrationUntil=null;int integrationAt=Array.IndexOf(args,"--not-after-ms");
     if(integrationAt>=0)integrationUntil=long.Parse(args[integrationAt+1],System.Globalization.CultureInfo.InvariantCulture);
     if(!IsAdmin()){var elevated=Elevate("integration",requestedNotAfterMs:integrationUntil).GetAwaiter().GetResult();Console.WriteLine(elevated.Output);return elevated.Code;}
     bool createdIntMarker=false;
     try{
      createdIntMarker=PendingElevation.EnsureMarked(operationId,"integration",integrationUntil.HasValue?DateTimeOffset.FromUnixTimeMilliseconds(integrationUntil.Value):DateTimeOffset.UtcNow.Add(ElevationWait("integration")));
      ReceiptHold.Begin(operationId,"integration");
     }catch(Exception ex){
      ReceiptHold.ReleaseUncertain(operationId);
      if(createdIntMarker&&!File.Exists(MutationReceipt(operationId)))PendingElevation.Clear(operationId);
      Console.WriteLine(JsonSerializer.Serialize(new{State="Not changed",Code="DURABLE_ADMISSION_FAILED",Detail=ex.Message},JsonOptions));
      return idIndex>=0?MutationAdmissionRejectedExit:1;
     }
     if(integrationUntil.HasValue&&DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()>integrationUntil.Value){Console.WriteLine(SaveMutation("{\"Code\":\"ELEVATION_EXPIRED\"}",operationId,1));return 1;}
     var integrationScripts=ScriptStore.Prepare(true);ScriptStore.Verify(integrationScripts);
     var psi=SystemModulesOnly(new ProcessStartInfo(PowerShell){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,StandardInputEncoding=new UTF8Encoding(false),StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8});
     foreach(string a in new[]{"-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",integrationScripts.Script("Integration.ps1"),"-EngineService"})psi.ArgumentList.Add(a);
     if(integrationUntil.HasValue){psi.ArgumentList.Add("-NotAfterMs");psi.ArgumentList.Add(integrationUntil.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));}
     var intLaunch=StartEngineProcess(psi);
     if(intLaunch.Process==null){Console.WriteLine(SaveMutation(intLaunch.Failure,operationId,1));return 1;}
     using(var p=intLaunch.Process){
      var stdout=p.StandardOutput.ReadToEndAsync();
      using var channel=new EngineChannel.Attached(p);
      using(var cts=new CancellationTokenSource(TimeSpan.FromSeconds(180))){
       try{
        p.WaitForExitAsync(cts.Token).GetAwaiter().GetResult();
        string output=stdout.GetAwaiter().GetResult();string err=channel.Errors;
        var norm=MutationEngineResult("integration",p.ExitCode,output,err);
        string saved=SaveMutation(norm.Output,operationId,norm.Code);
        Console.WriteLine(saved);Console.Error.WriteLine(err);return norm.Code;
       }catch(OperationCanceledException){
        bool terminal=Recovery.TerminateChild(p).GetAwaiter().GetResult();
        bool drained=channel.WaitForDrain(2000);
        bool confirmed=terminal&&drained;
        if(!confirmed)ReceiptHold.Uncertain=true;
        if(confirmed)Console.WriteLine(SaveMutation("{\"Code\":\"ENGINE_TIMEOUT\"}",operationId,1460));
        Console.Error.WriteLine(confirmed?"Integration deadline elapsed; terminal exit confirmed":"Integration terminal exit unconfirmed; Started receipt retained");
        return 1460;
       }
      }
     }
    }
    string action=HasCliFlag(args,"--diagnose")||HasCliFlag(args,"--export-report")?"diagnose":HasCliFlag(args,"--enable")?"enable":HasCliFlag(args,"--restore")?"restore":HasCliFlag(args,"--resolve-conflicts")||HasCliFlag(args,"--resolve-zapret")?"resolve-conflicts":HasCliFlag(args,"--rollback-conflicts")?"rollback-conflicts":HasCliFlag(args,"--browser-inject")?"browser-inject":HasCliFlag(args,"--browser-inject-rollback")?"browser-rollback":HasCliFlag(args,"--status")?"status":null;
    if(action!=null) {
     if((action=="enable"||action=="resolve-conflicts")&&Targets.Length==0)throw new ArgumentException("ENGINE_TARGETS_MISSING: select at least one service");
     var netArgs=ParseNetworkArgs(args);
     int profIdx=FindCliFlagIndex(args,"--profile");
     string rawProf=profIdx>=0&&profIdx+1<args.Length?args[profIdx+1]:null;
     string trimmedProf=rawProf?.Trim().Trim('"','\'');
     string profName=!string.IsNullOrWhiteSpace(trimmedProf)&&KnownProfiles.ContainsKey(trimmedProf)?trimmedProf:null;
     bool mutation=action=="enable"||action=="restore"||action=="resolve-conflicts"||action=="rollback-conflicts"||action=="browser-inject"||action=="browser-rollback";
     var conflictOpts=action=="resolve-conflicts"||action=="rollback-conflicts"?new ConflictActionOptions{
      Stale=HasCliFlag(args,"--resolve-stale"),Nrpt=HasCliFlag(args,"--resolve-nrpt"),Hosts=HasCliFlag(args,"--resolve-hosts"),
      Doh=HasCliFlag(args,"--resolve-doh"),Firewall=HasCliFlag(args,"--resolve-firewall"),AltHosts=HasCliFlag(args,"--alt-hosts"),
      Zapret=HasCliFlag(args,"--resolve-zapret"),PermanentCleanup=HasCliFlag(args,"--permanent-cleanup")
     }:null;
     BrowserActionOptions browserOpts=null;
     if(action=="browser-inject"||action=="browser-rollback"){
      if(!TryParseBrowserAction(args,action,out browserOpts,out string browserParseError)){Console.WriteLine(JsonSerializer.Serialize(new{Ok=false,Code="INVALID_BROWSER_SELECTION",Detail=browserParseError},JsonOptions));return 1;}
     }
     string expectedNative=null;long? expectedUntil=null;int preparedAt=Array.IndexOf(args,"--prepared-revision");
     if(preparedAt>=0){expectedNative=args[preparedAt+1];expectedUntil=long.Parse(args[Array.IndexOf(args,"--prepared-until-ms")+1],System.Globalization.CultureInfo.InvariantCulture);if(!mutation)throw new ArgumentException("Prepared revision requires a canonical native mutation");}
     int routeAt=Array.IndexOf(args,"--route-expected");string routeExpected=routeAt>=0?args[routeAt+1]:null;
     if(routeExpected!=null&&(expectedNative==null||!System.Text.RegularExpressions.Regex.IsMatch(routeExpected,"^[A-F0-9]{64}$")))throw new ArgumentException("--route-expected requires a prepared revision and a canonical hash");
     int routeDestinationsAt=Array.IndexOf(args,"--route-destinations");
     string[] routeDestinations=routeDestinationsAt<0?null:args[routeDestinationsAt+1].Split(',');
     if(routeDestinations!=null){if(action!="enable")throw new ArgumentException("--route-destinations requires enable");PreparedRouteArgument(expectedNative,routeExpected,routeDestinations);}
     long? notAfter=null;int notAfterAt=Array.IndexOf(args,"--not-after-ms");
     if(notAfterAt>=0){if(!mutation||!long.TryParse(args[notAfterAt+1],System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out long na))throw new ArgumentException("--not-after-ms requires a native mutation and a whole number");notAfter=na;}
     string admission=EnableAdmission(action,IsAdmin()&&idIndex>=0?operationId:null,IsAdmin()&&idIndex>=0?notAfter:null);
     if(admission!=null){
      string refusal=JsonSerializer.Serialize(new{State="Not changed",Code=admission},JsonOptions);
      // A parent is already waiting for this elevated request's terminal receipt.
      // Refusing another pending operation must not strand our own admission.
      if(IsAdmin()&&idIndex>=0) {
       bool createdRefusalMarker=false;
       try{createdRefusalMarker=PendingElevation.EnsureMarked(operationId,action,notAfter.HasValue?DateTimeOffset.FromUnixTimeMilliseconds(notAfter.Value):DateTimeOffset.UtcNow.Add(ElevationWait(action)));ReceiptHold.Begin(operationId,action);refusal=SaveMutation(refusal,operationId,1);}
       catch(Exception ex){ReceiptHold.ReleaseUncertain(operationId);if(createdRefusalMarker&&!File.Exists(MutationReceipt(operationId)))PendingElevation.Clear(operationId);Console.WriteLine(JsonSerializer.Serialize(new{State="Not changed",Code="DURABLE_ADMISSION_FAILED",Detail=ex.Message},JsonOptions));return MutationAdmissionRejectedExit;}
      }
      Console.WriteLine(refusal);return 1;
     }
     if(mutation&&notAfter!=null&&DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()>notAfter&&!IsAdmin()){Console.WriteLine("{\"Code\":\"ELEVATION_EXPIRED\"}");return 1;}
     bool needAutoIpBootstrap=(action=="enable"||(action=="resolve-conflicts"&&conflictOpts?.AltHosts==true))
      &&!string.IsNullOrWhiteSpace(netArgs.Template)
      &&!DohTemplatePolicy.AreEqual(netArgs.Template,DefaultTemplate)
      &&(netArgs.Servers==null||netArgs.Servers.Length==0);
     if(action=="browser-inject"&&idIndex<0){
      var biRes=BrowserPolicyInjector.ExecuteInjectAsync(browserOpts?.BrowserIds,browserOpts?.QuicCompat==true,browserOpts?.FirefoxDirect==true,default).GetAwaiter().GetResult();
      Console.WriteLine(JsonSerializer.Serialize(biRes,JsonOptions));
      return biRes.Ok?0:1;
     }
     if(action=="browser-rollback"&&idIndex<0){
      var brRes=BrowserPolicyInjector.ExecuteRollbackAsync(browserOpts?.OnlyBrowserId,default).GetAwaiter().GetResult();
      Console.WriteLine(JsonSerializer.Serialize(brRes,JsonOptions));
      return brRes.Ok?0:1;
     }
     if(mutation&&!IsAdmin()){
      // no UAC prompt and no mutation while CIM/WMI does not answer.
      var guard=Recovery.CheckCimAsync(netArgs.Servers,netArgs.Template,profName,default).GetAwaiter().GetResult();
      if(!guard.Allowed){Console.WriteLine(Recovery.BlockedJson(action,guard,Recovery.ReadJournal()));return 1;}
      if(needAutoIpBootstrap){
       try{
        var discovered=Bootstrap.PinnedAsync(netArgs.Template).GetAwaiter().GetResult();
        if(discovered==null||discovered.Length==0){
         Console.WriteLine(JsonSerializer.Serialize(new{State="Not changed",Code="NO_ADDRESSES_FOR_PROFILE",Detail="No public TLS-verified IPv4 addresses discovered for "+netArgs.Template},JsonOptions));
         return 1;
        }
        netArgs=(discovered,netArgs.Template,netArgs.Plain);
       }catch(BootstrapTimeoutException){
        Console.WriteLine(JsonSerializer.Serialize(new{State="Not changed",Code="BOOTSTRAP_TIMEOUT",Detail="Timed out discovering IPv4 addresses for "+netArgs.Template},JsonOptions));
        return 1;
       }
      }
      var elevated=Elevate(action,HasCliFlag(args,"--trust-proxy"),HasCliFlag(args,"--plain"),netArgs.Servers,netArgs.Template,profName,default,HasCliFlag(args,"--repair"),null,expectedNative,expectedUntil,expectedRouteContext:routeExpected,requestedNotAfterMs:notAfter,expectedRouteDestinations:routeDestinations,conflictOptions:conflictOpts,browserOptions:browserOpts).GetAwaiter().GetResult();
      if(action=="restore"&&elevated.Code==1460){Console.WriteLine(Recovery.UnconfirmedJson("ELEVATION_TIMEOUT",Recovery.ReadJournal()));return 1;}
      elevated=CompleteUserRollback(action,elevated,RestoreUserBrowser);
      Console.WriteLine(elevated.Output);return elevated.Code;
     }
     // A child started by a window (it has the window's operation id): its receipt exists as Started from here on and stays open while it runs.
     if(mutation) {
      bool createdCliMarker=false;
      try{createdCliMarker=PendingElevation.EnsureMarked(operationId,action,notAfter.HasValue?DateTimeOffset.FromUnixTimeMilliseconds(notAfter.Value):DateTimeOffset.UtcNow.Add(ElevationWait(action)));ReceiptHold.Begin(operationId,action);}
      catch(Exception ex){ReceiptHold.ReleaseUncertain(operationId);if(createdCliMarker&&!File.Exists(MutationReceipt(operationId)))PendingElevation.Clear(operationId);Console.WriteLine(JsonSerializer.Serialize(new{State="Not changed",Code="DURABLE_ADMISSION_FAILED",Detail=ex.Message},JsonOptions));return idIndex>=0?MutationAdmissionRejectedExit:1;}
     }
     try {
      // The requesting window stopped waiting at --not-after-ms: a late UAC approval changes nothing, and still leaves the receipt the window looks for.
      if(notAfter!=null&&DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()>notAfter){string late=JsonSerializer.Serialize(new{State="Not changed",Code="ELEVATION_EXPIRED",Detail="approved after the requesting window stopped waiting; nothing was changed"},JsonOptions);Console.WriteLine(SaveMutation(late,operationId,1));return 1;}
      if(needAutoIpBootstrap){
       try{
        var discovered=Bootstrap.PinnedAsync(netArgs.Template).GetAwaiter().GetResult();
        if(discovered==null||discovered.Length==0){
         string noAddr=JsonSerializer.Serialize(new{State="Not changed",Code="NO_ADDRESSES_FOR_PROFILE",Detail="No public TLS-verified IPv4 addresses discovered for "+netArgs.Template},JsonOptions);
         if(mutation)noAddr=SaveMutation(noAddr,operationId,1);
         Console.WriteLine(noAddr);return 1;
        }
        netArgs=(discovered,netArgs.Template,netArgs.Plain);
       }catch(BootstrapTimeoutException){
        string btErr=JsonSerializer.Serialize(new{State="Not changed",Code="BOOTSTRAP_TIMEOUT",Detail="Timed out discovering IPv4 addresses for "+netArgs.Template},JsonOptions);
        if(mutation)btErr=SaveMutation(btErr,operationId,1);
        Console.WriteLine(btErr);return 1;
       }
      }
      var result=Engine(action,HasCliFlag(args,"--trust-proxy"),HasCliFlag(args,"--plain"),netArgs.Servers,netArgs.Template,profName,default,null,HasCliFlag(args,"--repair"),expectedNative,expectedUntilMs:expectedUntil,notAfterMs:notAfter,expectedRouteContext:routeExpected,expectedRouteDestinations:routeDestinations,conflictOptions:conflictOpts,browserOptions:browserOpts).GetAwaiter().GetResult();
      // A UAC child must never touch the elevated account’s Opera profile.
      if(idIndex<0)result=CompleteUserRollback(action,result,RestoreUserBrowser);
      // An engine restore that ran out of time did not finish: say so with the manual steps instead of a bare timeout.
      if(action=="restore"&&result.Code==1460)result=(1,Recovery.UnconfirmedJson("ENGINE_TIMEOUT",Recovery.ReadJournal()));
      // The engine exit code must never impersonate the wrapper's pre-engine refusal.
      if(mutation&&result.Code==MutationAdmissionRejectedExit)result=(1,result.Output);
      string output=result.Output;if(action=="status")output=AppendSnapshotProjection(output);if(mutation)output=SaveMutation(output,operationId,result.Code);else SaveReport(output);Console.WriteLine(output);return result.Code;
     }catch(Exception ex) when(mutation&&ReceiptHold.Admitted) {
      if(!ReceiptHold.Uncertain){
       try{
        string errJson=SaveMutation(JsonSerializer.Serialize(new{State="Failed (restorable)",Code="ENGINE_ERROR",Detail=ex.Message},JsonOptions),operationId,1);
        Console.WriteLine(errJson);return 1;
       }catch{ReceiptHold.ReleaseUncertain(operationId);}
      }else{ReceiptHold.ReleaseUncertain(operationId);}
      throw;
     }
    }
    if(args.Length>0){throw new ArgumentException("Unknown CLI command or arguments: "+string.Join(" ",args));}
    openingWindow=true;
    FreeConsole();
    if(!SingleInstanceIpc.TryAcquire(catalogUiIdentity,minimized,out var uiMutex,out var showEvent))return 0;
    using(showEvent)
    using(uiMutex){
     InitWinForms();
     // Write the stack of UI handler failures to ui-errors.log.
     Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);Application.ThreadException+=(s,e)=>UiDiag.Thread(e.Exception);
     // Judge the previous window session, then mark this one as running.
     CrashGuard.Start();
     bool abortedBusy=false;
     using(var form=new MainForm(startHidden:minimized)){form.RegisterShowEvent(showEvent);UpdateChecker.WriteReadyAck();Application.Run(form);abortedBusy=form.AbortedBusyOnClose;}
     if(!abortedBusy)CrashGuard.MarkClean();
    }
    return 0;
   }catch(Exception e){
    if(openingWindow){
     UiDiag.Enabled=true;UiDiag.Thread(e);
     MessageBox.Show(L.En?"AGDNS could not open. See ui-errors.log in the application data folder.":"Не удалось открыть AGDNS. Подробности записываются в ui-errors.log в папке данных приложения.","AGDNS",MessageBoxButtons.OK,MessageBoxIcon.Error);
    }else Console.Error.WriteLine(e.GetType().Name+": "+e.Message);
    return e.Message.Contains("TEST_STAND_NOT_IN_RELEASE",StringComparison.Ordinal)?3:1;
   }
  }

  static bool winFormsInitialized;
  static void InitWinForms() {
   if(!winFormsInitialized){
    winFormsInitialized=true;
    Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
    Application.EnableVisualStyles();
    try{Application.SetCompatibleTextRenderingDefault(false);}catch(InvalidOperationException){}
   }
  }
 }

 // Single GUI IPC per user SID + session, independent of copy path/version and elevation/MIC.
 internal static class SingleInstanceIpc {
  const int ErrorAlreadyExists=183;
  const uint SddlRevision1=1,SeKernelObject=6,OwnerSecurityInformation=1,LabelSecurityInformation=0x00000010,EventModifyState=0x0002,ReadControl=0x00020000,Synchronize=0x00100000;
  const byte SystemMandatoryLabelAceType=0x11;
  const uint MediumMandatoryRid=0x2000;
  [StructLayout(LayoutKind.Sequential)]struct SECURITY_ATTRIBUTES{public int nLength;public IntPtr lpSecurityDescriptor;public int bInheritHandle;}
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl,uint rev,out IntPtr sd,out uint sdSize);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool ConvertSidToStringSidW(IntPtr pSid,out IntPtr strSid);
  [DllImport("advapi32.dll",SetLastError=true)]static extern uint GetSecurityInfo(IntPtr handle,uint objType,uint secInfo,out IntPtr pSidOwner,out IntPtr pSidGroup,out IntPtr pDacl,out IntPtr pSacl,out IntPtr pSecDesc);
  [DllImport("advapi32.dll",SetLastError=true)]static extern bool GetAce(IntPtr pAcl,uint dwAceIndex,out IntPtr pAce);
  [DllImport("user32.dll",SetLastError=true)]static extern bool AllowSetForegroundWindow(uint dwProcessId);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern Microsoft.Win32.SafeHandles.SafeWaitHandle CreateEventW(ref SECURITY_ATTRIBUTES sa,bool manualReset,bool initialState,string name);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern Microsoft.Win32.SafeHandles.SafeWaitHandle OpenEventW(uint access,bool inherit,string name);
  [DllImport("kernel32.dll",SetLastError=true)]static extern bool SetEvent(Microsoft.Win32.SafeHandles.SafeWaitHandle hEvent);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern Microsoft.Win32.SafeHandles.SafeWaitHandle CreateMutexW(ref SECURITY_ATTRIBUTES sa,bool initialOwner,string name);
  [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr LocalFree(IntPtr hMem);

  internal static string CurrentUserSid(){
   try{return System.Security.Principal.WindowsIdentity.GetCurrent()?.User?.Value;}catch{return null;}
  }
  internal static string BuildInstanceName(string kind,string userSid,string catalogUiIdentity=null){
   string sidHash=string.IsNullOrWhiteSpace(userSid)?"UNKNOWN":Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(userSid.Trim().ToUpperInvariant()))).Substring(0,16);
   string cat=string.IsNullOrWhiteSpace(catalogUiIdentity)?"":"-catalog-"+catalogUiIdentity;
   return @"Local\"+AppIdentity.StorageName+"-"+kind+"-v2-"+sidHash+cat;
  }
  internal static string BuildInstanceSddl(string userSid,bool isEvent){
   if(!ElevatedStartup.ValidSid(userSid))throw new ArgumentException("INVALID_USER_SID");
   string userAccess=isEvent?"0x001F0003":"0x001F0001";
   // Restrict DACL strictly to SYSTEM, Builtin Admins, and target User SID; stamp Medium Mandatory Label (NO_WRITE_UP)
   // so Medium and High IL processes of the same user can coordinate across UIPI/MIC while Low IL / other users cannot.
   return $"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;{userAccess};;;{userSid})S:(ML;;NW;;;ME)";
  }
  static bool HasTrustedMandatoryLabel(IntPtr pSacl){
   if(pSacl==IntPtr.Zero)return false;
   ushort aceCount=(ushort)Marshal.ReadInt16(pSacl,4);
   for(uint i=0;i<aceCount;i++){
    if(!GetAce(pSacl,i,out IntPtr pAce)||pAce==IntPtr.Zero)continue;
    byte aceType=Marshal.ReadByte(pAce,0);
    if(aceType!=SystemMandatoryLabelAceType)continue;
    IntPtr pLabelStr=IntPtr.Zero;
    try{
     if(!ConvertSidToStringSidW(IntPtr.Add(pAce,8),out pLabelStr)||pLabelStr==IntPtr.Zero)return false;
     string labelSid=Marshal.PtrToStringUni(pLabelStr)??"";
     if(!labelSid.StartsWith("S-1-16-",StringComparison.Ordinal))return false;
     if(!uint.TryParse(labelSid.Substring(7),System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out uint rid))return false;
     return rid>=MediumMandatoryRid;
    }finally{if(pLabelStr!=IntPtr.Zero)LocalFree(pLabelStr);}
   }
   return false;
  }
  internal static bool IsTrustedOwner(Microsoft.Win32.SafeHandles.SafeWaitHandle handle,string expectedUserSid){
   if(handle==null||handle.IsInvalid||!ElevatedStartup.ValidSid(expectedUserSid))return false;
   IntPtr pSecDesc=IntPtr.Zero,pStr=IntPtr.Zero;
   try{
    uint rc=GetSecurityInfo(handle.DangerousGetHandle(),SeKernelObject,OwnerSecurityInformation|LabelSecurityInformation,out IntPtr pOwner,out _,out _,out IntPtr pSacl,out pSecDesc);
    if(rc!=0||pOwner==IntPtr.Zero)return false;
    if(!ConvertSidToStringSidW(pOwner,out pStr)||pStr==IntPtr.Zero)return false;
    string owner=Marshal.PtrToStringUni(pStr)??"";
    bool ownerOk=string.Equals(owner,expectedUserSid,StringComparison.OrdinalIgnoreCase)||
                 string.Equals(owner,"S-1-5-18",StringComparison.OrdinalIgnoreCase)||
                 string.Equals(owner,"S-1-5-32-544",StringComparison.OrdinalIgnoreCase);
    return ownerOk&&HasTrustedMandatoryLabel(pSacl);
   }finally{
    if(pStr!=IntPtr.Zero)LocalFree(pStr);
    if(pSecDesc!=IntPtr.Zero)LocalFree(pSecDesc);
   }
  }
  internal static bool TryCreateGuardedEvent(string name,string userSid,out Microsoft.Win32.SafeHandles.SafeWaitHandle handle,out bool createdNew){
   handle=null;createdNew=false;
   IntPtr pSd=IntPtr.Zero;
   try{
    string sddl=BuildInstanceSddl(userSid,isEvent:true);
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SddlRevision1,out pSd,out _))return false;
    var sa=new SECURITY_ATTRIBUTES{nLength=Marshal.SizeOf<SECURITY_ATTRIBUTES>(),lpSecurityDescriptor=pSd,bInheritHandle=0};
    var h=CreateEventW(ref sa,false,false,name);
    int err=Marshal.GetLastWin32Error();
    if(h==null||h.IsInvalid){h?.Dispose();return false;}
    if(!IsTrustedOwner(h,userSid)){h.Dispose();return false;}
    createdNew=err!=ErrorAlreadyExists;handle=h;return true;
   }finally{if(pSd!=IntPtr.Zero)LocalFree(pSd);}
  }
  internal static bool TryCreateGuardedMutex(string name,string userSid,out Microsoft.Win32.SafeHandles.SafeWaitHandle handle,out bool createdNew){
   handle=null;createdNew=false;
   IntPtr pSd=IntPtr.Zero;
   try{
    string sddl=BuildInstanceSddl(userSid,isEvent:false);
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SddlRevision1,out pSd,out _))return false;
    var sa=new SECURITY_ATTRIBUTES{nLength=Marshal.SizeOf<SECURITY_ATTRIBUTES>(),lpSecurityDescriptor=pSd,bInheritHandle=0};
    var h=CreateMutexW(ref sa,false,name);
    int err=Marshal.GetLastWin32Error();
    if(h==null||h.IsInvalid){h?.Dispose();return false;}
    if(!IsTrustedOwner(h,userSid)){h.Dispose();return false;}
    createdNew=err!=ErrorAlreadyExists;handle=h;return true;
   }finally{if(pSd!=IntPtr.Zero)LocalFree(pSd);}
  }
  internal static bool TrySignalExistingShowEvent(string showName,string userSid){
   for(int attempt=0;attempt<5;attempt++){
    using var h=OpenEventW(EventModifyState|Synchronize|ReadControl,false,showName);
    int err=Marshal.GetLastWin32Error();
    if(h!=null&&!h.IsInvalid){
     if(!IsTrustedOwner(h,userSid))return false;
     try{AllowSetForegroundWindow(unchecked((uint)-1));}catch{}
     return SetEvent(h);
    }
    // Primary instance may still be between CreateMutexW and CreateEventW during simultaneous startup.
    if(err!=2||attempt==4)return false;
    Thread.Sleep(20);
   }
   return false;
  }
  internal static bool TryAcquire(string catalogUiIdentity,bool minimized,out Mutex uiMutex,out EventWaitHandle showEvent){
   uiMutex=null;showEvent=null;
   string sid=CurrentUserSid();
   if(!ElevatedStartup.ValidSid(sid))return false;
   string showName=BuildInstanceName("Show",sid,catalogUiIdentity);
   string mutexName=BuildInstanceName("UI",sid,catalogUiIdentity);
   if(!TryCreateGuardedMutex(mutexName,sid,out var mutexHandle,out bool createdNew)){
    if(!minimized)TrySignalExistingShowEvent(showName,sid);
    return false;
   }
   if(!createdNew){
    mutexHandle.Dispose();
    if(!minimized)TrySignalExistingShowEvent(showName,sid);
    return false;
   }
   if(!TryCreateGuardedEvent(showName,sid,out var showHandle,out _)){
    mutexHandle.Dispose();
    return false;
   }
   showEvent=new EventWaitHandle(false,EventResetMode.AutoReset);
   var oldEv=showEvent.SafeWaitHandle;showEvent.SafeWaitHandle=showHandle;oldEv?.Dispose();
   uiMutex=new Mutex(false);
   var oldMu=uiMutex.SafeWaitHandle;uiMutex.SafeWaitHandle=mutexHandle;oldMu?.Dispose();
   return true;
  }
 }
}
