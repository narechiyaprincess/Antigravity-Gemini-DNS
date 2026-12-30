using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 // Offline unit, contract, and UI regression tests for AGDNS 1.2.4 Browser DNS & Reversible Browser Policy Inject (BO-01..BO-06).
 public static partial class OfflineTests {
  // Pure in-memory IBrowserPolicyStore so all registry, policies.json, and Opera Local State contracts run offline with zero host mutations.
  sealed class MemoryBrowserPolicyStore:IBrowserPolicyStore {
   public string MachineBackupPath{get;}=@"M:\ProgramData\AntigravityDnsUnlocker\browser-policy-backup.json";
   public string UserBackupPath{get;}=@"M:\LocalAppData\AntigravityDnsUnlocker\browser-user-backup.json";
   public string AppDataDir{get;}=@"M:\AppData";
   public string LocalAppDataDir{get;}=@"M:\LocalAppData";
   public readonly HashSet<string> MachineKeys=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   public readonly HashSet<string> UserKeys=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   public readonly Dictionary<string,(object Value,string Kind)> MachineValues=new Dictionary<string,(object,string)>(StringComparer.OrdinalIgnoreCase);
   public readonly Dictionary<string,(object Value,string Kind)> UserValues=new Dictionary<string,(object,string)>(StringComparer.OrdinalIgnoreCase);
   public readonly Dictionary<string,byte[]> Files=new Dictionary<string,byte[]>(StringComparer.OrdinalIgnoreCase);
   public readonly HashSet<string> Dirs=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   public readonly HashSet<string> RunningProcesses=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   public readonly Dictionary<string,DateTime> ProcessStartTimesUtc=new Dictionary<string,DateTime>(StringComparer.OrdinalIgnoreCase);
   public int WriteCount;
   public string FailWritePath;
   public string NullReadPath;
   public Action<string> AfterWrite;
   public Action<string> BeforeRegWrite;

   static string VKey(string subKey,string name)=>subKey.Trim('\\')+"|"+(name??"");
   public MemoryBrowserPolicyStore SetReg(bool machine,string subKey,string name,object val,string kind){
    var keys=machine?MachineKeys:UserKeys;
    var vals=machine?MachineValues:UserValues;
    string cur="";
    foreach(string part in subKey.Split('\\',StringSplitOptions.RemoveEmptyEntries)){cur=cur.Length==0?part:cur+"\\"+part;keys.Add(cur);}
    vals[VKey(subKey,name)]=(val,kind);
    return this;
   }
   public MemoryBrowserPolicyStore SetFile(string path,string text){
    Files[path]=new UTF8Encoding(false).GetBytes(text);
    string dir=Path.GetDirectoryName(path);
    while(!string.IsNullOrEmpty(dir)){Dirs.Add(dir);string p=Path.GetDirectoryName(dir);if(p==dir)break;dir=p;}
    return this;
   }
   public bool RegKeyExists(bool machine,string subKey)=>(machine?MachineKeys:UserKeys).Contains(subKey.Trim('\\'));
   public bool TryGetRegValue(bool machine,string subKey,string name,out object value,out string kind){
    var vals=machine?MachineValues:UserValues;
    if(vals.TryGetValue(VKey(subKey,name),out var e)){value=e.Value;kind=e.Kind;return true;}
    value=null;kind=null;return false;
   }
   public string[] EnsureRegSubKeyChain(string subKey){
    var created=new List<string>();string cur="";
    foreach(string part in subKey.Split('\\',StringSplitOptions.RemoveEmptyEntries)){
     cur=cur.Length==0?part:cur+"\\"+part;
     if(MachineKeys.Add(cur)){created.Add(cur);WriteCount++;}
    }
    created.Reverse();return created.ToArray();
   }
   public void SetRegValue(string subKey,string name,object value,string kind){
    BeforeRegWrite?.Invoke(name);
    EnsureRegSubKeyChain(subKey);
    MachineValues[VKey(subKey,name)]=(value,kind);WriteCount++;
   }
   public void DeleteRegValue(string subKey,string name){if(MachineValues.Remove(VKey(subKey,name)))WriteCount++;}
   public bool IsRegKeyEmpty(string subKey){
    string norm=subKey.Trim('\\');
    if(!MachineKeys.Contains(norm))return false;
    bool hasVal=MachineValues.Keys.Any(k=>k.StartsWith(norm+"|",StringComparison.OrdinalIgnoreCase));
    bool hasSub=MachineKeys.Any(k=>k.StartsWith(norm+"\\",StringComparison.OrdinalIgnoreCase));
    return !hasVal&&!hasSub;
   }
   public void DeleteEmptyRegSubKey(string subKey){if(IsRegKeyEmpty(subKey)){MachineKeys.Remove(subKey.Trim('\\'));WriteCount++;}}
   public bool FileExists(string path)=>Files.ContainsKey(path);
   public bool DirectoryExists(string path)=>Dirs.Contains(path)||Files.Keys.Any(f=>f.StartsWith(path.TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase));
   public void VerifyNoReparse(string path,bool allowMissingTail){}
   public byte[] ReadFileBytes(string path,int maxBytes){
    if(path!=null&&string.Equals(path,NullReadPath,StringComparison.OrdinalIgnoreCase))return null;
    if(!Files.TryGetValue(path,out var b))return null;
    if(b.Length>maxBytes)throw new IOException("fixture read bound");
    return (byte[])b.Clone();
   }
   public void WriteFileBytesAtomic(string path,byte[] content,bool protectMachineAcl=false){
    if(path==FailWritePath)throw new IOException("fixture write failure");
    Files[path]=(byte[])content.Clone();WriteCount++;
    string dir=Path.GetDirectoryName(path);
    while(!string.IsNullOrEmpty(dir)){Dirs.Add(dir);string p=Path.GetDirectoryName(dir);if(p==dir)break;dir=p;}
    AfterWrite?.Invoke(path);
   }
   public void DeleteFileIfExists(string path){if(Files.Remove(path))WriteCount++;}
   public bool IsDirectoryEmpty(string path){
    string pref=path.TrimEnd('\\')+"\\";
    return Dirs.Contains(path)&&!Files.Keys.Any(f=>f.StartsWith(pref,StringComparison.OrdinalIgnoreCase))&&!Dirs.Any(d=>d.StartsWith(pref,StringComparison.OrdinalIgnoreCase));
   }
   public void DeleteEmptyDirectory(string path){if(IsDirectoryEmpty(path)){Dirs.Remove(path);WriteCount++;}}
   public bool IsProcessRunning(string exePath,string processName)=>
    (!string.IsNullOrEmpty(exePath)&&RunningProcesses.Contains(exePath))||(!string.IsNullOrEmpty(processName)&&RunningProcesses.Contains(processName));
   public bool IsProcessRunningSinceBefore(string exePath,string processName,DateTime appliedUtc){
    if(!IsProcessRunning(exePath,processName))return false;
    DateTime? st=null;
    if(!string.IsNullOrEmpty(exePath)&&ProcessStartTimesUtc.TryGetValue(exePath,out var s1))st=s1;
    else if(!string.IsNullOrEmpty(processName)&&ProcessStartTimesUtc.TryGetValue(processName,out var s2))st=s2;
    return !st.HasValue||st.Value.ToUniversalTime()<=appliedUtc.ToUniversalTime().AddSeconds(2);
   }

   // Mirror registry and file state into a MemoryBrowserEnv for end-to-end Evaluate() verification!
   public MemoryBrowserEnv ToBrowserEnv(params string[] existingExes){
    var env=new MemoryBrowserEnv();
    foreach(string exe in existingExes)env.AddFile(exe);
    foreach(var kv in MachineValues){
     int bar=kv.Key.IndexOf('|');string sk=kv.Key.Substring(0,bar),vn=kv.Key.Substring(bar+1);
     if(string.Equals(kv.Value.Kind,"DWord",StringComparison.OrdinalIgnoreCase))env.SetReg(true,sk,vn,Convert.ToInt32(kv.Value.Value));
     else env.SetReg(true,sk,vn,Convert.ToString(kv.Value.Value));
    }
    foreach(var kv in UserValues){
     int bar=kv.Key.IndexOf('|');string sk=kv.Key.Substring(0,bar),vn=kv.Key.Substring(bar+1);
     if(string.Equals(kv.Value.Kind,"DWord",StringComparison.OrdinalIgnoreCase))env.SetReg(false,sk,vn,Convert.ToInt32(kv.Value.Value));
     else env.SetReg(false,sk,vn,Convert.ToString(kv.Value.Value));
    }
    foreach(var kv in Files){
     string mapped=kv.Key.Replace(AppDataDir,env.AppData).Replace(LocalAppDataDir,env.LocalAppData);
     env.SetText(mapped,new UTF8Encoding(false).GetString(kv.Value));
    }
    return env;
   }
  }

  static void RunBrowserInjectTests() {
   var saved=(Program.Core,Program.Gemini,Program.Ide,Program.Cli,Program.Google);
   try{RunBrowserInjectCases();}
   finally{(Program.Core,Program.Gemini,Program.Ide,Program.Cli,Program.Google)=saved;}
  }
  static void RunBrowserInjectCases() {
   int rollbackCalls=0;
   BrowserInjectResult FailedRollback(){rollbackCalls++;return new BrowserInjectResult{Ok=false,Code="BROWSER_POLICY_FOREIGN_CONFLICT"};}
   Check(Program.CompleteUserRollback("restore",(0,"{}"),FailedRollback).Code!=0&&
    Program.CompleteUserRollback("enable",(0,"{\"BrowserScopeRemoved\":true}"),FailedRollback).Code!=0&&
    Program.CompleteUserRollback("enable",(0,"{}"),FailedRollback).Code==0&&
    Program.CompleteUserRollback("restore",(1,"{}"),FailedRollback).Code==1&&rollbackCalls==2,
    "user browser rollback is required on verified restore or browser scope removal only");
   // F15 (G08): unified CLI browser selection — mixed case resolves identically or refuses explicitly.
   Check(Program.TryParseBrowserAction(new[]{"--browser-inject-rollback","--Browser-ID","edge"},"browser-rollback",out var f15a,out _)&&f15a.OnlyBrowserId=="edge",
    "F15: mixed-case --Browser-ID resolves to exactly the named browser");
   Check(!Program.TryParseBrowserAction(new[]{"--browser-inject-rollback","--browser-id","edge","--browser-id","chrome"},"browser-rollback",out _,out var f15dup)&&f15dup.Contains("Duplicate"),
    "F15: duplicate --browser-id is an explicit refusal");
   Check(!Program.TryParseBrowserAction(new[]{"--browser-inject-rollback","--browser-id","no-such-browser"},"browser-rollback",out _,out var f15unk)&&f15unk.Contains("Unknown"),
    "F15: unknown --browser-id is an explicit refusal");
   Check(!Program.TryParseBrowserAction(new[]{"--browser-inject-rollback","--browser-id","arc"},"browser-rollback",out _,out var f15arc)&&f15arc.Contains("Unsupported"),
    "F15: diagnostic-only Arc id is refused for rollback");
   Check(!Program.TryParseBrowserAction(new[]{"--browser-inject","all","--browser-id","edge"},"browser-inject",out _,out _),
    "F15: --browser-id with inject action is refused (no silent widening)");
   Check(!Program.TryParseBrowserAction(new[]{"--browser-inject","all,chrome"},"browser-inject",out _,out _)&&
         Program.TryParseBrowserAction(new[]{"--Browser-Inject","all"},"browser-inject",out var f15all,out _)&&f15all.BrowserIds.SequenceEqual(new[]{"all"}),
    "F15: 'all' mixed with ids refused; mixed-case action flag resolves");
   bool f15ValidateThrew=false;try{Program.ValidateCliArgs(new[]{"--browser-inject-rollback","--browser-id","edge","--Browser-ID","chrome"});}catch(ArgumentException){f15ValidateThrew=true;}
   Check(f15ValidateThrew,"F15: ValidateCliArgs rejects duplicate --browser-id before UAC");
   Check(MainForm.BrowserRollbackScopeId("edge",new[]{"chrome","edge"})=="edge"&&MainForm.BrowserRollbackScopeId("brave",new[]{"chrome","edge"})==null&&MainForm.BrowserRollbackScopeId(null,new[]{"chrome"})==null,
    "F15/F16: UI rollback scope is the selected applied browser only");
   // F16: scoped rollback on the memory store restores only the chosen browser; neighbours stay intact.
   {
    var bChrome=new BrowserInfo{Id="chrome",Name="Google Chrome",Exe=ChromeExe,Family=BrowserFamily.Chromium,SupportsRegistryPolicy=true};
    var bEdge=new BrowserInfo{Id="edge",Name="Microsoft Edge",Exe=EdgeExe,Family=BrowserFamily.Chromium,SupportsRegistryPolicy=true};
    var bBrave=new BrowserInfo{Id="brave",Name="Brave",Exe=@"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",Family=BrowserFamily.Chromium,SupportsRegistryPolicy=true};
    var threeStore=new MemoryBrowserPolicyStore();
    var threeEnv=threeStore.ToBrowserEnv(ChromeExe,EdgeExe,bBrave.Exe);
    var threeInj=BrowserPolicyInjector.ApplyMachinePolicies(new[]{bChrome,bEdge,bBrave},threeEnv,threeStore);
    bool threeApplied=threeInj.Ok
     &&threeStore.TryGetRegValue(true,ChromePolicyKey,"DnsOverHttpsMode",out _,out _)
     &&threeStore.TryGetRegValue(true,EdgePolicyKey,"DnsOverHttpsMode",out _,out _)
     &&threeStore.TryGetRegValue(true,@"SOFTWARE\Policies\BraveSoftware\Brave","DnsOverHttpsMode",out _,out _);
    var threeRb=BrowserPolicyInjector.RollbackMachinePolicies(threeStore,"edge");
    Check(threeApplied&&threeRb.Ok&&threeRb.RolledBackBrowserIds.Contains("edge")
     &&!threeStore.TryGetRegValue(true,EdgePolicyKey,"DnsOverHttpsMode",out _,out _)
     &&threeStore.TryGetRegValue(true,ChromePolicyKey,"DnsOverHttpsMode",out var keepChrome,out _)&&Convert.ToString(keepChrome)=="off"
     &&threeStore.TryGetRegValue(true,@"SOFTWARE\Policies\BraveSoftware\Brave","DnsOverHttpsMode",out _,out _),
     "F16: rollback of Edge only restores Edge data; Chrome and Brave policies remain intact");
    var threeRbAll=BrowserPolicyInjector.RollbackMachinePolicies(threeStore);
    Check(threeRbAll.Ok&&!threeStore.TryGetRegValue(true,ChromePolicyKey,"DnsOverHttpsMode",out _,out _)
     &&!threeStore.TryGetRegValue(true,@"SOFTWARE\Policies\BraveSoftware\Brave","DnsOverHttpsMode",out _,out _),
     "F16: unscoped rollback still removes the remaining browsers");
   }
   // BR-MOCK coverage for the remaining catalog browsers on the memory store (apply -> verify -> rollback).
   {
    void ChromiumFamily(string id,string name,string exe,string policyKey){
     var info=new BrowserInfo{Id=id,Name=name,Exe=exe,Family=BrowserFamily.Chromium,SupportsRegistryPolicy=true};
     var st=new MemoryBrowserPolicyStore();
     var inj=BrowserPolicyInjector.ApplyMachinePolicies(new[]{info},st.ToBrowserEnv(exe),st);
     bool applied=inj.Ok&&st.TryGetRegValue(true,policyKey,"DnsOverHttpsMode",out var v,out _)&&Convert.ToString(v)=="off";
     var rb=BrowserPolicyInjector.RollbackMachinePolicies(st);
     Check(applied&&rb.Ok&&!st.TryGetRegValue(true,policyKey,"DnsOverHttpsMode",out _,out _),
      "BR-MOCK "+id+": registry policy applies (DnsOverHttpsMode=off) and rolls back cleanly on the memory store");
    }
    ChromiumFamily("brave","Brave", @"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe", @"SOFTWARE\Policies\BraveSoftware\Brave");
    ChromiumFamily("yandex","Yandex Browser", @"C:\Users\u\AppData\Local\Yandex\YandexBrowser\Application\browser.exe", @"SOFTWARE\Policies\YandexBrowser");
    ChromiumFamily("vivaldi","Vivaldi", @"C:\Program Files\Vivaldi\Application\vivaldi.exe", @"SOFTWARE\Policies\Vivaldi");
    ChromiumFamily("thorium","Thorium", @"C:\Users\u\AppData\Local\Thorium\Application\thorium.exe", @"SOFTWARE\Policies\Chromium");
    {
     var info=new BrowserInfo{Id="floorp",Name="Floorp",Exe=@"C:\Program Files\Floorp\floorp.exe",Family=BrowserFamily.Firefox,SupportsRegistryPolicy=true,SupportsPoliciesJson=true};
     var st=new MemoryBrowserPolicyStore();
     var inj=BrowserPolicyInjector.ApplyMachinePolicies(new[]{info},new MemoryBrowserEnv(),st,new BrowserInjectOptions{FirefoxSplitMode=true});
     bool applied=inj.Ok&&(st.TryGetRegValue(true,@"SOFTWARE\Policies\Mozilla\Floorp","Preferences",out _,out _)
      ||st.FileExists(@"C:\Program Files\Floorp\distribution\policies.json"));
     var rb=BrowserPolicyInjector.RollbackMachinePolicies(st);
     Check(applied&&rb.Ok&&!st.RegKeyExists(true,@"SOFTWARE\Policies\Mozilla\Floorp")&&!st.FileExists(st.MachineBackupPath),
      "BR-MOCK floorp: own registry root policy applies and rolls back cleanly");
    }
    {
     string lwExe=@"C:\Program Files\LibreWolf\librewolf.exe";
     var info=new BrowserInfo{Id="librewolf",Name="LibreWolf",Exe=lwExe,Family=BrowserFamily.Firefox,SupportsPoliciesJson=true};
     var st=new MemoryBrowserPolicyStore();
     var inj=BrowserPolicyInjector.ApplyMachinePolicies(new[]{info},new MemoryBrowserEnv(),st,new BrowserInjectOptions{FirefoxSplitMode=true});
     string lwPol=@"C:\Program Files\LibreWolf\distribution\policies.json";
     bool applied=inj.Ok&&st.FileExists(lwPol)&&BrowserCatalog.Evaluate(info,st.ToBrowserEnv(lwExe)).Code=="POLICY_EXCLUDED_DOMAINS";
     var rb=BrowserPolicyInjector.RollbackMachinePolicies(st);
     Check(applied&&rb.Ok&&!st.FileExists(lwPol),
      "BR-MOCK librewolf: policies.json inject applies and rolls back cleanly");
    }
    {
     string airExe=@"C:\Users\u\AppData\Local\Programs\Opera Air\opera.exe";
     var airEnv=new MemoryBrowserEnv().AddFile(airExe);
     airEnv.SetReg(false,@"SOFTWARE\Clients\StartMenuInternet\OperaAirStable\shell\open\command",null,"\""+airExe+"\"");
     var det=BrowserCatalog.Detect(airEnv);
     var airInfo=det.FirstOrDefault(b=>b.Id=="opera-air");
     var st=new MemoryBrowserPolicyStore();
     string airLs=st.AppDataDir+@"\Opera Software\Opera Air Stable\Local State";
     st.SetFile(airLs,"{\"dns_over_https\":{\"mode\":\"secure\",\"opera\":{\"custom_servers\":\"https://dns.quad9.net/dns-query\"}}}");
     Check(airInfo!=null&&airInfo.Id=="opera-air","BR-MOCK opera-air: detected as its own catalog browser");
     var inj=BrowserPolicyInjector.ApplyOperaLocalState(airInfo,st);
     Check(inj.Ok&&BrowserCatalog.Evaluate(airInfo,st.ToBrowserEnv(airExe)).Status==BypassStatus.Follows,
      "BR-MOCK opera-air: Local State patch applies when closed (code="+(inj.Code??"null")+" detail="+(inj.Detail??"")+ ")");
     var rb=BrowserPolicyInjector.RollbackOperaLocalState(st);
     Check(rb.Ok&&BrowserCatalog.Evaluate(airInfo,st.ToBrowserEnv(airExe)).Code=="USER_ON",
      "BR-MOCK opera-air: rollback restores the original mode");
    }
   }
   // 1. Regression: BuiltInDnsClientEnabled=0 + DnsOverHttpsMode="secure" MUST return Bypasses (not Follows)!
   {
    var chrome=new BrowserInfo{Id="chrome",Name="Google Chrome",Exe=ChromeExe,Family=BrowserFamily.Chromium,SettingsUrl="chrome://settings/security"};
    var polSecure=new MemoryBrowserEnv()
     .SetReg(true,ChromePolicyKey,"BuiltInDnsClientEnabled",0)
     .SetReg(true,ChromePolicyKey,"DnsOverHttpsMode","secure")
     .SetReg(true,ChromePolicyKey,"DnsOverHttpsTemplates","https://cloudflare-dns.com/dns-query");
    var v1=BrowserCatalog.Evaluate(chrome,polSecure);
    Check(v1.Status==BypassStatus.Bypasses&&v1.Code=="POLICY_ON"&&v1.ByPolicy&&v1.BuiltInDnsClientEnabled==false,
     "1.2.4 browser: BuiltInDnsClientEnabled=0 + policy DnsOverHttpsMode=secure MUST return Bypasses");

    var lsSecure=new MemoryBrowserEnv()
     .SetReg(true,ChromePolicyKey,"BuiltInDnsClientEnabled",0)
     .SetText(new MemoryBrowserEnv().LocalAppData+@"\Google\Chrome\User Data\Local State",
      "{\"async_dns\":{\"enabled\":false},\"dns_over_https\":{\"mode\":\"secure\",\"templates\":\"https://dns.google/dns-query\"}}");
    var v2=BrowserCatalog.Evaluate(chrome,lsSecure);
    Check(v2.Status==BypassStatus.Bypasses&&v2.Code=="USER_ON"&&v2.BuiltInDnsClientEnabled==false,
     "1.2.4 browser: BuiltInDnsClientEnabled=0 + Local State secure DoH MUST return Bypasses");

    var polOff=new MemoryBrowserEnv()
     .SetReg(true,ChromePolicyKey,"BuiltInDnsClientEnabled",0)
     .SetReg(true,ChromePolicyKey,"DnsOverHttpsMode","off");
    var v3=BrowserCatalog.Evaluate(chrome,polOff);
    Check(v3.Status==BypassStatus.Follows&&v3.Code=="POLICY_OFF"&&v3.BuiltInDnsClientEnabled==false,
     "1.2.4 browser: BuiltInDnsClientEnabled=0 + DnsOverHttpsMode=off returns Follows");
   }

   // 2. Opera & Opera GX: separate detection, opera.custom_servers, freedom.proxy_switcher.enabled VPN, BO-06 closed check, atomic patch & drift-safe rollback
   {
    string opExe=@"C:\Users\u\AppData\Local\Programs\Opera\opera.exe";
    string gxExe=@"C:\Users\u\AppData\Local\Programs\Opera GX\opera.exe";
    var dEnv=new MemoryBrowserEnv().AddFile(opExe).AddFile(gxExe);
    dEnv.SetReg(false,@"SOFTWARE\Clients\StartMenuInternet\OperaStable\shell\open\command",null,"\""+opExe+"\"");
    dEnv.SetReg(false,@"SOFTWARE\Clients\StartMenuInternet\OperaGXStable\shell\open\command",null,"\""+gxExe+"\"");
    var det=BrowserCatalog.Detect(dEnv);
    Check(det.Any(b=>b.Id=="opera")&&det.Any(b=>b.Id=="opera-gx"),"1.2.4 browser: Opera and Opera GX detected as distinct browsers");

    var opGx=det.First(b=>b.Id=="opera-gx");
    var csEnv=new MemoryBrowserEnv().SetText(new MemoryBrowserEnv().AppData+@"\Opera Software\Opera GX Stable\Local State",
     "{\"dns_over_https\":{\"mode\":\"secure\",\"templates\":\"\",\"opera\":{\"custom_servers\":\"https://dns.quad9.net/dns-query\"}}}");
    var vCs=BrowserCatalog.Evaluate(opGx,csEnv);
    Check(vCs.Status==BypassStatus.Bypasses&&vCs.Code=="USER_ON","1.2.4 browser: Opera GX dns_over_https.opera.custom_servers detected as Bypasses");

    var vpnEnv=new MemoryBrowserEnv()
     .SetText(new MemoryBrowserEnv().AppData+@"\Opera Software\Opera GX Stable\Local State","{\"dns_over_https\":{\"mode\":\"off\"}}")
     .SetText(new MemoryBrowserEnv().AppData+@"\Opera Software\Opera GX Stable\Preferences","{\"freedom\":{\"proxy_switcher\":{\"enabled\":true}}}");
    var vVpn=BrowserCatalog.Evaluate(opGx,vpnEnv);
    Check(vVpn.Status==BypassStatus.Bypasses&&vVpn.Code=="USER_VPN_ON"&&vVpn.BuiltInVpnActive&&vVpn.BuiltInVpnName=="Opera VPN",
     "1.2.4 browser: Opera built-in VPN (freedom.proxy_switcher.enabled) detected as BuiltInVpnActive");

    // BO-06: refuse when Opera is running
    var store=new MemoryBrowserPolicyStore();
    string gxLs=store.AppDataDir+@"\Opera Software\Opera GX Stable\Local State";
    string origLs="{\"dns_over_https\":{\"mode\":\"secure\",\"opera\":{\"custom_servers\":\"https://dns.quad9.net/dns-query\"}}}";
    store.SetFile(gxLs,origLs);
    store.RunningProcesses.Add(gxExe);
    int w0=store.WriteCount;
    var runRes=BrowserPolicyInjector.ApplyOperaLocalState(opGx,store);
    Check(!runRes.Ok&&runRes.Code=="BROWSER_INJECT_CLOSE_REQUIRED"&&runRes.RequiresClose&&store.WriteCount==w0,
     "1.2.4 BO-06: Opera Local State patch refused with BROWSER_INJECT_CLOSE_REQUIRED while opera.exe is running (0 writes)");

    // Opera closed: atomic patch -> verify Follows -> symmetric rollback -> exact restore
    store.RunningProcesses.Clear();
    var okRes=BrowserPolicyInjector.ApplyOperaLocalState(opGx,store);
    Check(okRes.Ok&&okRes.Code=="BROWSER_INJECT_APPLIED"&&store.FileExists(store.UserBackupPath),
     "1.2.4 BO-05: Opera Local State patched cleanly when closed and backed up to browser-user-backup.json");
    int noOpWrites=store.WriteCount;
    var noOpRes=BrowserPolicyInjector.ApplyOperaLocalState(opGx,store);
    Check(noOpRes.Ok&&noOpRes.IsNoChangeSuccess&&noOpRes.Code=="BROWSER_INJECT_NO_CHANGES"&&noOpRes.AppliedBrowserIds.Length==0&&store.WriteCount==noOpWrites,
     "H52: repeated Opera apply reports BROWSER_INJECT_NO_CHANGES with no writes");
    var afterEnv=store.ToBrowserEnv(gxExe);
    var vAfter=BrowserCatalog.Evaluate(opGx,afterEnv);
    Check(vAfter.Status==BypassStatus.Follows&&vAfter.Code=="USER_OFF",
     "1.2.4 browser: Opera GX evaluates as Follows (USER_OFF) after Local State inject");
    var rbRes=BrowserPolicyInjector.RollbackOperaLocalState(store);
    Check(rbRes.Ok&&rbRes.Code=="BROWSER_INJECT_ROLLED_BACK"&&!store.FileExists(store.UserBackupPath),
     "1.2.4 BO-04: Opera Local State rolled back cleanly and backup removed");
    int opRbWrites=store.WriteCount;
    var opRbAgain=BrowserPolicyInjector.RollbackOperaLocalState(store);
    Check(opRbAgain.Ok&&opRbAgain.Code=="BROWSER_INJECT_ROLLED_BACK"&&opRbAgain.RolledBackBrowserIds.Length==0&&store.WriteCount==opRbWrites&&!store.FileExists(store.UserBackupPath),
     "H53: repeated Opera rollback is a no-op and does not restore twice");
    var vBack=BrowserCatalog.Evaluate(opGx,store.ToBrowserEnv(gxExe));
    Check(vBack.Status==BypassStatus.Bypasses&&vBack.Code=="USER_ON",
     "1.2.4 BO-04: Opera GX original mode='secure' restored faithfully");

    // Opera drift after inject: user changes mode to "automatic" -> rollback preserves user's manual change
    BrowserPolicyInjector.ApplyOperaLocalState(opGx,store);
    store.SetFile(gxLs,"{\"dns_over_https\":{\"mode\":\"automatic\"}}");
    int beforeReapply=store.WriteCount;
    Check(BrowserPolicyInjector.InspectStatus(store).NeedsAttention&&!BrowserPolicyInjector.InspectStatus(store).AnyActive
      &&!BrowserPolicyInjector.ApplyOperaLocalState(opGx,store).Ok&&store.WriteCount==beforeReapply,
     "1.2.5 BO-04: Opera manual change invalidates active and blocks reapply without writes");
    var driftRb=BrowserPolicyInjector.RollbackOperaLocalState(store);
    int driftWrites=store.WriteCount;
    var driftBackup=BrowserPolicyInjector.ReadUserBackup(store);
    var driftRb2=BrowserPolicyInjector.RollbackOperaLocalState(store);
    Check(driftRb.Ok&&driftRb.DriftedKeysRetained.Length==1&&Encoding.UTF8.GetString(store.Files[gxLs]).Contains("\"automatic\"")
      &&store.FileExists(store.UserBackupPath)&&driftBackup!=null&&driftBackup.OperaEntries.Count==1
      &&BrowserPolicyInjector.InspectStatus(store).NeedsAttention
      &&driftRb2.Ok&&driftRb2.DriftedKeysRetained.Length==1&&driftRb2.RolledBackBrowserIds.Length==0
      &&store.WriteCount==driftWrites&&Encoding.UTF8.GetString(store.Files[gxLs]).Contains("\"automatic\"")
      &&BrowserPolicyInjector.ReadUserBackup(store)?.OperaEntries.Count==1,
     "H53: Opera rollback keeps external edit and residual journal on repeated rollback");

    var fault=new MemoryBrowserPolicyStore().SetFile(gxLs,origLs);
    fault.FailWritePath=fault.UserBackupPath;
    Check(!BrowserPolicyInjector.ApplyOperaLocalState(opGx,fault).Ok&&fault.WriteCount==0,
     "1.2.5 BO-03: Opera cannot mutate profile when user backup cannot be committed");
    fault.FailWritePath=null;
    fault.AfterWrite=path=>{if(path==fault.UserBackupPath)fault.RunningProcesses.Add(gxExe);};
    Check(!BrowserPolicyInjector.ApplyOperaLocalState(opGx,fault).Ok&&Encoding.UTF8.GetString(fault.Files[gxLs])==origLs,
     "1.2.5 BO-06: Opera starting between plan and replace prevents writes to Local State");
    fault.AfterWrite=null;fault.RunningProcesses.Clear();
    Check(BrowserPolicyInjector.ApplyOperaLocalState(opGx,fault).Ok,"1.2.5 BO-06: Opera apply after late-start retry");
    var broken=new MemoryBrowserPolicyStore().SetFile(gxLs,origLs);
    BrowserPolicyInjector.ApplyOperaLocalState(opGx,broken);
    var damaged=BrowserPolicyInjector.ReadUserBackup(broken);
    damaged.OperaEntries[0].PreviousMode=null;
    broken.SetFile(broken.UserBackupPath,JsonSerializer.Serialize(damaged));
    int startWrites=broken.WriteCount;
    Check(!BrowserPolicyInjector.RollbackOperaLocalState(broken).Ok&&broken.WriteCount==startWrites&&broken.FileExists(broken.UserBackupPath)
      &&BrowserPolicyInjector.InspectStatus(broken).NeedsAttention,"Astra Opera inconsistent previous mode blocks rollback");
    var mixed=new MemoryBrowserPolicyStore().SetFile(gxLs,origLs);
    BrowserPolicyInjector.ApplyOperaLocalState(opGx,mixed);
    var chromium=new BrowserInfo{Id="chrome",Name="Chrome",Exe=ChromeExe,Family=BrowserFamily.Chromium,SupportsRegistryPolicy=true};
    var machine=BrowserPolicyInjector.ApplyMachinePolicies(new[]{chromium},new MemoryBrowserEnv(),mixed);
    startWrites=mixed.WriteCount;
    var cancelled=Sync(()=>BrowserPolicyInjector.ExecuteRollbackCoreAsync(mixed,null,_=>Task.FromResult((1223,"{\"Code\":\"UAC_CANCELLED\"}"))));
    Check(machine.Ok&&!cancelled.Ok&&mixed.WriteCount==startWrites&&mixed.FileExists(mixed.UserBackupPath)&&mixed.FileExists(mixed.MachineBackupPath),
     "Astra mixed rollback cancelled before Opera changes");
    bool tokenStopped=false;
    try{Sync(()=>BrowserPolicyInjector.ExecuteRollbackCoreAsync(fault,null,_=>throw new InvalidOperationException(),new CancellationToken(true)));}
    catch(OperationCanceledException){tokenStopped=true;}
    Check(tokenStopped&&fault.FileExists(fault.UserBackupPath),"Astra cancelled Opera rollback keeps user backup");
    byte[] patchedLs=fault.Files[gxLs];
    fault.SetFile(gxLs,"{broken");
    Check(!BrowserPolicyInjector.RollbackOperaLocalState(fault).Ok&&fault.FileExists(fault.UserBackupPath),
     "1.2.5 BO-04: unreadable Opera Local State keeps rollback journal");
    fault.Files[gxLs]=patchedLs;
    fault.FailWritePath=gxLs;
    Check(!BrowserPolicyInjector.RollbackOperaLocalState(fault).Ok&&fault.FileExists(fault.UserBackupPath),
     "1.2.5 BO-04: failed Opera restore retains backup, not silent success");
    fault.FailWritePath=null;
    Check(BrowserPolicyInjector.RollbackOperaLocalState(fault).Ok&&Encoding.UTF8.GetString(fault.Files[gxLs])==origLs,
     "1.2.5 BO-04: retry restores original Opera setting");
    fault.SetFile(fault.UserBackupPath,"{}");
    int beforeCorrupt=fault.WriteCount;
    Check(!BrowserPolicyInjector.RollbackOperaLocalState(fault).Ok&&!BrowserPolicyInjector.ApplyOperaLocalState(opGx,fault).Ok
      &&BrowserPolicyInjector.InspectStatus(fault).NeedsAttention&&fault.WriteCount==beforeCorrupt,
     "1.2.5 BO-03: corrupt Opera backup blocks apply and rollback");
   }

   // 3. Edge Secure Network & Yandex Browser (Full=true, policy, SettingsUrl, DNSCrypt)
   {
    var edge=Browser("edge");
    var edgeAvail=new MemoryBrowserEnv()
     .SetText(new MemoryBrowserEnv().LocalAppData+@"\Microsoft\Edge\User Data\Local State","{\"browser\":{}}")
     .SetText(new MemoryBrowserEnv().LocalAppData+@"\Microsoft\Edge\User Data\Default\Preferences","{\"secure_network\":{\"available\":true,\"enabled\":false}}");
    Check(BrowserCatalog.Evaluate(edge,edgeAvail).Status==BypassStatus.Unknown&&!BrowserCatalog.Evaluate(edge,edgeAvail).BuiltInVpnActive,
     "1.2.4 browser: Edge secure_network.available=true alone does NOT trigger BuiltInVpnActive");

    var edgeVpn=new MemoryBrowserEnv()
     .SetText(new MemoryBrowserEnv().LocalAppData+@"\Microsoft\Edge\User Data\Local State","{\"browser\":{}}")
     .SetText(new MemoryBrowserEnv().LocalAppData+@"\Microsoft\Edge\User Data\Default\Preferences","{\"secure_network\":{\"enabled\":true}}");
    var vEv=BrowserCatalog.Evaluate(edge,edgeVpn);
    Check(vEv.Status==BypassStatus.Bypasses&&vEv.Code=="USER_VPN_ON"&&vEv.BuiltInVpnActive&&vEv.BuiltInVpnName=="Microsoft Edge Secure Network",
     "1.2.4 browser: Edge Secure Network enabled detected as BuiltInVpnActive");

    string yExe=@"C:\Users\u\AppData\Local\Yandex\YandexBrowser\Application\browser.exe";
    var yInfo=new BrowserInfo{Id="yandex",Name="Yandex Browser",Exe=yExe,Family=BrowserFamily.Chromium,SettingsUrl="browser://settings/security"};
    var yPol=new MemoryBrowserEnv().AddFile(yExe).SetReg(true,@"SOFTWARE\Policies\YandexBrowser","DnsOverHttpsMode","off");
    Check(BrowserCatalog.Evaluate(yInfo,yPol).Status==BypassStatus.Follows&&BrowserCatalog.Evaluate(yInfo,yPol).Code=="POLICY_OFF"&&BrowserCatalog.CanOpenSettings(yInfo,yPol),
     "1.2.4 browser: Yandex Browser supports Full=true, SOFTWARE\\Policies\\YandexBrowser, and browser://settings/security");

    var yDnscrypt=new MemoryBrowserEnv()
     .SetText(new MemoryBrowserEnv().LocalAppData+@"\Yandex\YandexBrowser\User Data\Local State","{\"browser\":{}}")
     .SetText(new MemoryBrowserEnv().LocalAppData+@"\Yandex\YandexBrowser\User Data\Default\Preferences","{\"protect\":{\"dnscrypt_enabled\":true}}");
    Check(BrowserCatalog.Evaluate(yInfo,yDnscrypt).Status==BypassStatus.Bypasses&&BrowserCatalog.Evaluate(yInfo,yDnscrypt).Code=="USER_DNSCRYPT_ON",
     "1.2.4 browser: Yandex Protect DNSCrypt detected as Bypasses");
   }

   // 4. Firefox: CityHash64 v1.0.0, multi-install preservation, ExcludedDomains Smart Split, PendingRestart, Gecko policies.json
   {
    Check(BrowserCatalog.MozillaInstallHash(@"C:\Program Files\Mozilla Firefox")=="308046B0AF4A39CB"
     &&BrowserCatalog.MozillaInstallHash(@"C:\Program Files\Firefox Developer Edition")=="CA9422711AE1A81C"
     &&BrowserCatalog.MozillaInstallHash(@"C:\Program Files (x86)\Mozilla Firefox")=="E7CF176E110C211B",
     "1.2.4 browser: CityHash64 v1.0.0 matches Mozilla official Windows install hashes");

    string ffRel=@"C:\Program Files\Mozilla Firefox\firefox.exe";
    string ffDev=@"C:\Program Files\Firefox Developer Edition\firefox.exe";
    var ffEnv=new MemoryBrowserEnv().AddFile(ffRel).AddFile(ffDev);
    ffEnv.SetReg(true,@"SOFTWARE\Clients\StartMenuInternet\FIREFOX.EXE\shell\open\command",null,"\""+ffRel+"\"");
    ffEnv.SetReg(true,@"SOFTWARE\Clients\StartMenuInternet\FIREFOX.EXE",null,"Mozilla Firefox");
    ffEnv.SetReg(true,@"SOFTWARE\Clients\StartMenuInternet\Firefox-CA9422711AE1A81C\shell\open\command",null,"\""+ffDev+"\"");
    ffEnv.SetReg(true,@"SOFTWARE\Clients\StartMenuInternet\Firefox-CA9422711AE1A81C",null,"Firefox Developer Edition");
    // Set Firefox Developer Edition as Windows default browser via UserChoice!
    ffEnv.SetReg(false,@"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice","ProgId","FirefoxURL-CA9422711AE1A81C");
    ffEnv.SetReg(true,@"SOFTWARE\Classes\FirefoxURL-CA9422711AE1A81C\shell\open\command",null,"\""+ffDev+"\" -url \"%1\"");

    string root=ffEnv.AppData+@"\Mozilla\Firefox";
    ffEnv.SetText(root+@"\profiles.ini",
     "[Install308046B0AF4A39CB]\nDefault=Profiles/rel.default\nLocked=1\n"
     +"[InstallCA9422711AE1A81C]\nDefault=Profiles/dev.default\nLocked=1\n");
    ffEnv.SetText(root+@"\Profiles\rel.default\prefs.js","user_pref(\"network.trr.mode\", 5);\n");
    ffEnv.SetText(root+@"\Profiles\dev.default\prefs.js","user_pref(\"network.trr.mode\", 3);\nuser_pref(\"network.trr.excluded-domains\", \"corp.local\");\n");

    var ffDet=BrowserCatalog.Detect(ffEnv);
    Check(ffDet.Count==2&&ffDet[0].Id=="firefox-dev"&&ffDet[0].IsDefault&&ffDet[1].Id=="firefox"&&!ffDet[1].IsDefault,
     "1.2.4 browser: multi-install Firefox preserved AND default UserChoice browser sorted first");
    Check(BrowserCatalog.Evaluate(ffDet[1],ffEnv).Status==BypassStatus.Follows&&BrowserCatalog.Evaluate(ffDet[0],ffEnv).Status==BypassStatus.Bypasses,
     "1.2.4 browser: CityHash64 picks exact profile per Firefox install (Release Follows, Dev Edition Bypasses)");

    var onlyRelease=new MemoryBrowserEnv();
    onlyRelease.SetText(root+@"\profiles.ini","[Install308046B0AF4A39CB]\nDefault=Profiles/rel.default\n");
    onlyRelease.SetText(root+@"\Profiles\rel.default\prefs.js","user_pref(\"network.trr.mode\", 5);\n");
    Check(BrowserCatalog.Evaluate(ffDet[0],onlyRelease).Status==BypassStatus.Unknown,"Astra Firefox unmatched installation cannot inherit Release DNS settings");
    // Smart Split Mode Inject on running Firefox Developer Edition -> merges corp.local + 14 Google domains -> PendingRestart -> Rollback clean
    var ffStore=new MemoryBrowserPolicyStore();
    ffStore.RunningProcesses.Add("firefox");
    var ffInj=BrowserPolicyInjector.ApplyMachinePolicies(new[]{ffDet[0]},ffEnv,ffStore,new BrowserInjectOptions{FirefoxSplitMode=true});
    Check(ffInj.Ok&&ffInj.Code=="BROWSER_INJECT_RESTART_REQUIRED"&&ffInj.RequiresRestart&&ffInj.RestartRequiredBrowserIds.Contains("firefox-dev"),
     "1.2.4 browser: Firefox Smart Split Inject marks PendingRestart when firefox.exe is running");
    Check(ffStore.TryGetRegValue(true,@"SOFTWARE\Policies\Mozilla\Firefox","Preferences",out var prefVal,out _)
     &&Convert.ToString(prefVal).Contains("corp.local")&&Convert.ToString(prefVal).Contains("google.dev")&&Convert.ToString(prefVal).Contains("goog"),
     "1.2.4 browser: Firefox Smart Split preserves user's corp.local and injects all 14 Google/AI excluded domains");
    var ffAfterEnv=ffStore.ToBrowserEnv(ffDev);
    var ffAfterVerdict=BrowserCatalog.Evaluate(ffDet[0],ffAfterEnv);
    Check(ffAfterVerdict.Status==BypassStatus.Follows&&ffAfterVerdict.Code=="POLICY_EXCLUDED_DOMAINS"&&ffAfterVerdict.ExcludedDomainsCoverGoogle,
     "1.2.4 browser: Firefox with full Google excluded-domains evaluates as Follows (POLICY_EXCLUDED_DOMAINS)");
    var ffStatus=BrowserPolicyInjector.InspectStatus(ffStore);
    Check(ffStatus.PendingRestartBrowserIds.Contains("firefox-dev"),"1.2.4 browser: InspectStatus reports firefox-dev as PendingRestart while running");
    var ffRb=BrowserPolicyInjector.RollbackMachinePolicies(ffStore);
    Check(ffRb.Ok&&!ffStore.RegKeyExists(true,@"SOFTWARE\Policies\Mozilla\Firefox")&&!ffStore.FileExists(ffStore.MachineBackupPath),
     "1.2.4 BO-04: Firefox Smart Split rollback removes Preferences value, empty parent keys, and backup");

    // Gecko fork (Zen Browser): distribution\policies.json merge-safe write + rollback
    string zenExe=@"C:\Program Files\Zen Browser\zen.exe";
    var zenInfo=new BrowserInfo{Id="zen",Name="Zen Browser",Exe=zenExe,Family=BrowserFamily.Firefox,SettingsUrl="about:preferences#privacy",SupportsPoliciesJson=true};
    var zenStore=new MemoryBrowserPolicyStore();
    var zenInj=BrowserPolicyInjector.ApplyMachinePolicies(new[]{zenInfo},new MemoryBrowserEnv(),zenStore,new BrowserInjectOptions{FirefoxSplitMode=true});
    string zenPolPath=@"C:\Program Files\Zen Browser\distribution\policies.json";
    Check(zenInj.Ok&&zenStore.FileExists(zenPolPath)&&BrowserCatalog.Evaluate(zenInfo,zenStore.ToBrowserEnv(zenExe)).Code=="POLICY_EXCLUDED_DOMAINS",
     "1.2.4 browser: Zen Browser policies.json inject produces POLICY_EXCLUDED_DOMAINS");
    var zenRb=BrowserPolicyInjector.RollbackMachinePolicies(zenStore);
    Check(zenRb.Ok&&!zenStore.FileExists(zenPolPath)&&!zenStore.DirectoryExists(@"C:\Program Files\Zen Browser\distribution"),
     "1.2.4 BO-04: Zen Browser policies.json rollback removes created file and empty distribution folder");
    byte[] original=Encoding.UTF8.GetBytes("\uFEFF{\"policies\":{\"DisableTelemetry\":true}}");
    zenStore.Files[zenPolPath]=original;
    var direct=BrowserPolicyInjector.ApplyMachinePolicies(new[]{zenInfo},new MemoryBrowserEnv(),zenStore,new BrowserInjectOptions{FirefoxSplitMode=false,QuicCompat=true});
    var split=BrowserPolicyInjector.ApplyMachinePolicies(new[]{zenInfo},new MemoryBrowserEnv(),zenStore);
    string switched=Encoding.UTF8.GetString(zenStore.Files[zenPolPath]);
    Check(direct.Ok&&split.Ok&&switched.Contains("DisableTelemetry")&&switched.Contains("network.trr.excluded-domains")
      &&!switched.Contains("DNSOverHTTPS")&&!switched.Contains("DisableEncryptedClientHello")&&!switched.Contains("network.http.http3.enable"),
     "1.2.5 BO-02: Gecko direct+QUIC to Smart Split drops obsolete keys and keeps original policy");
    var badZen=new MemoryBrowserPolicyStore();
    badZen.Files[zenPolPath]=original;
    BrowserPolicyInjector.ApplyMachinePolicies(new[]{zenInfo},new MemoryBrowserEnv(),badZen);
    var badBackup=BrowserPolicyInjector.ReadMachineBackup(badZen);
    badBackup.PoliciesJsonEntries[0].FileExistedBefore=false;
    badZen.SetFile(badZen.MachineBackupPath,JsonSerializer.Serialize(badBackup));
    int priorWrites=badZen.WriteCount;
    Check(!BrowserPolicyInjector.RollbackMachinePolicies(badZen).Ok&&badZen.WriteCount==priorWrites&&badZen.FileExists(zenPolPath)
      &&badZen.FileExists(badZen.MachineBackupPath)&&BrowserPolicyInjector.InspectStatus(badZen).NeedsAttention,"Astra Gecko contradictory preimage cannot remove a preexisting file");
    Check(BrowserPolicyInjector.RollbackMachinePolicies(zenStore).Ok&&original.SequenceEqual(zenStore.Files[zenPolPath]),
     "1.2.5 BO-04: policies.json is restored byte-for-byte with original BOM");
    BrowserPolicyInjector.ApplyMachinePolicies(new[]{zenInfo},new MemoryBrowserEnv(),zenStore);
    zenStore.SetFile(zenPolPath,"{\"policies\":{\"DisableTelemetry\":false}}");
    var zenDriftRb=BrowserPolicyInjector.RollbackMachinePolicies(zenStore);
    int zenDriftWrites=zenStore.WriteCount;
    var zenDriftBackup=BrowserPolicyInjector.ReadMachineBackup(zenStore);
    var zenDriftRb2=BrowserPolicyInjector.RollbackMachinePolicies(zenStore);
    Check(!BrowserPolicyInjector.ApplyMachinePolicies(new[]{zenInfo},new MemoryBrowserEnv(),zenStore).Ok
      &&BrowserPolicyInjector.InspectStatus(zenStore).NeedsAttention&&zenStore.WriteCount==zenDriftWrites
      &&zenDriftRb.Ok&&zenDriftRb.DriftedKeysRetained.Contains(zenPolPath)
      &&Encoding.UTF8.GetString(zenStore.Files[zenPolPath]).Contains("false")
      &&zenStore.FileExists(zenStore.MachineBackupPath)&&zenDriftBackup!=null
      &&zenDriftBackup.PoliciesJsonEntries.Count==1&&zenDriftBackup.RegistryEntries.Count==0&&zenDriftBackup.AppliedBrowsers.Count==1
      &&zenDriftRb2.Ok&&zenDriftRb2.DriftedKeysRetained.Contains(zenPolPath)&&zenDriftRb2.RolledBackBrowserIds.Length==0
      &&zenStore.WriteCount==zenDriftWrites
      &&Encoding.UTF8.GetString(zenStore.Files[zenPolPath]).Contains("false")
      &&BrowserPolicyInjector.ReadMachineBackup(zenStore)?.PoliciesJsonEntries.Count==1,
     "H53: Gecko external policy change stays intact with residual journal across repeated rollback");
   }

   // 5. Chrome/Edge/Brave/Yandex Registry Inject -> Verify -> Clean Rollback + BO-02 Foreign GPO Conflict + BO-04 Manual Drift
   {
    var chrome=new BrowserInfo{Id="chrome",Name="Google Chrome",Exe=ChromeExe,Family=BrowserFamily.Chromium,SettingsUrl="chrome://settings/security",SupportsRegistryPolicy=true};
    var store=new MemoryBrowserPolicyStore();
    string lsPath=store.LocalAppDataDir+@"\Google\Chrome\User Data\Local State";
    store.SetFile(lsPath,"{\"dns_over_https\":{\"mode\":\"secure\",\"templates\":\"https://dns.example/dns-query\"}}");

    // Apply basic dynamic DoH-off inject
    var inj=BrowserPolicyInjector.ApplyMachinePolicies(new[]{chrome},store.ToBrowserEnv(ChromeExe),store,new BrowserInjectOptions{QuicCompat=false});
    Check(inj.Ok&&inj.Code=="BROWSER_INJECT_APPLIED"&&!inj.RequiresRestart,
     "1.2.4 browser: Chrome registry write while closed needs no restart flag");
    var vOk=BrowserCatalog.Evaluate(chrome,store.ToBrowserEnv(ChromeExe));
    Check(vOk.Status==BypassStatus.Follows&&vOk.Code=="POLICY_OFF"&&vOk.ByPolicy&&vOk.BuiltInDnsClientEnabled==false,
     "1.2.4 browser: Chrome evaluates as Follows (POLICY_OFF) after Registry Inject");

    // Clean rollback deletes owned values AND empty parent keys (removes "Managed by your organization"!)
    var rb=BrowserPolicyInjector.RollbackMachinePolicies(store);
    Check(rb.Ok&&rb.Code=="BROWSER_INJECT_ROLLED_BACK"
     &&!store.TryGetRegValue(true,ChromePolicyKey,"DnsOverHttpsMode",out _,out _)
     &&!store.TryGetRegValue(true,ChromePolicyKey,"BuiltInDnsClientEnabled",out _,out _)
     &&!store.RegKeyExists(true,ChromePolicyKey)
     &&!store.RegKeyExists(true,@"SOFTWARE\Policies\Google")
     &&!store.FileExists(store.MachineBackupPath),
     "1.2.4 BO-04: Chrome rollback removes owned values and empty AGDNS-created parent keys cleanly");
    int rbWrites=store.WriteCount;
    var rbAgain=BrowserPolicyInjector.RollbackMachinePolicies(store);
    Check(rbAgain.Ok&&rbAgain.Code=="BROWSER_INJECT_ROLLED_BACK"&&rbAgain.RolledBackBrowserIds.Length==0&&store.WriteCount==rbWrites&&!store.FileExists(store.MachineBackupPath),
     "H53: repeated machine rollback is a no-op and does not claim a second restore");

    // BO-02: Foreign GPO conflict -> fail-closed with 0 writes!
    var foreignStore=new MemoryBrowserPolicyStore().SetReg(true,ChromePolicyKey,"DnsOverHttpsMode","secure","String");
    int fw0=foreignStore.WriteCount;
    var fRes=BrowserPolicyInjector.ApplyMachinePolicies(new[]{chrome},foreignStore.ToBrowserEnv(ChromeExe),foreignStore);
    Check(!fRes.Ok&&fRes.Code=="BROWSER_POLICY_FOREIGN_CONFLICT"&&fRes.ForeignConflictBrowserIds.Contains("chrome")&&foreignStore.WriteCount==fw0,
     "1.2.4 BO-02: Foreign GPO DnsOverHttpsMode=secure refuses with BROWSER_POLICY_FOREIGN_CONFLICT and 0 mutations");

    // BO-02: Foreign GPO already "off" is preserved untouched and NEVER deleted by rollback!
    var corpOffStore=new MemoryBrowserPolicyStore().SetReg(true,ChromePolicyKey,"DnsOverHttpsMode","off","String");
    BrowserPolicyInjector.ApplyMachinePolicies(new[]{chrome},corpOffStore.ToBrowserEnv(ChromeExe),corpOffStore);
    BrowserPolicyInjector.RollbackMachinePolicies(corpOffStore);
    Check(corpOffStore.TryGetRegValue(true,ChromePolicyKey,"DnsOverHttpsMode",out var keptOff,out _)&&Convert.ToString(keptOff)=="off",
     "1.2.4 BO-02/BO-04: Pre-existing foreign DnsOverHttpsMode=off is never claimed or deleted by rollback");

    // BO-04: Manual drift after Inject -> rollback preserves user's manual change!
    var driftStore=new MemoryBrowserPolicyStore();
    BrowserPolicyInjector.ApplyMachinePolicies(new[]{chrome},driftStore.ToBrowserEnv(ChromeExe),driftStore);
    driftStore.SetRegValue(ChromePolicyKey,"DnsOverHttpsMode","automatic","String");
    int drWrites=driftStore.WriteCount;
    var driftStatus=BrowserPolicyInjector.InspectStatus(driftStore);
    Check(!driftStatus.AnyActive&&driftStatus.NeedsAttention&&driftStatus.HasMachineBackup
      &&BrowserPolicyInjector.ApplyMachinePolicies(new[]{chrome},driftStore.ToBrowserEnv(ChromeExe),driftStore).Code=="BROWSER_POLICY_FOREIGN_CONFLICT"
      &&driftStore.WriteCount==drWrites,
     "1.2.5 BO-02: reapply after GPO refresh refuses before any write, stale backup cannot imply active");
    var drRb=BrowserPolicyInjector.RollbackMachinePolicies(driftStore);
    int drAfterRollbackWrites=driftStore.WriteCount;
    var drKeptBackup=BrowserPolicyInjector.ReadMachineBackup(driftStore);
    var drRb2=BrowserPolicyInjector.RollbackMachinePolicies(driftStore);
    Check(drRb.Ok&&drRb.DriftedKeysRetained.Length==1
     &&driftStore.TryGetRegValue(true,ChromePolicyKey,"DnsOverHttpsMode",out var driftedVal,out _)&&Convert.ToString(driftedVal)=="automatic"
     &&!driftStore.TryGetRegValue(true,ChromePolicyKey,"BuiltInDnsClientEnabled",out _,out _)
     &&driftStore.FileExists(driftStore.MachineBackupPath)&&drKeptBackup!=null
     &&drKeptBackup.RegistryEntries.Count==1&&drKeptBackup.RegistryEntries[0].ValueName=="DnsOverHttpsMode"
     &&drKeptBackup.PoliciesJsonEntries.Count==0&&drKeptBackup.AppliedBrowsers.Count==1
     &&drRb2.Ok&&drRb2.DriftedKeysRetained.Length==1&&drRb2.RolledBackBrowserIds.Length==0
     &&driftStore.WriteCount==drAfterRollbackWrites
     &&driftStore.TryGetRegValue(true,ChromePolicyKey,"DnsOverHttpsMode",out var driftStill,out _)&&Convert.ToString(driftStill)=="automatic"
     &&!driftStore.TryGetRegValue(true,ChromePolicyKey,"BuiltInDnsClientEnabled",out _,out _)
     &&BrowserPolicyInjector.ReadMachineBackup(driftStore)?.RegistryEntries.Count==1,
     "H53: manual policy drift stays intact with residual journal across repeated machine rollback");

    // Optional QUIC/ECH compat mode
    var quicStore=new MemoryBrowserPolicyStore();quicStore.RunningProcesses.Add("chrome");
    var qRes=BrowserPolicyInjector.ApplyMachinePolicies(new[]{chrome},quicStore.ToBrowserEnv(ChromeExe),quicStore,new BrowserInjectOptions{QuicCompat=true});
    Check(qRes.Ok&&qRes.Code=="BROWSER_INJECT_RESTART_REQUIRED"
     &&quicStore.TryGetRegValue(true,ChromePolicyKey,"QuicAllowed",out var qa,out _)&&Convert.ToInt32(qa)==0
     &&quicStore.TryGetRegValue(true,ChromePolicyKey,"EncryptedClientHelloEnabled",out var ech,out _)&&Convert.ToInt32(ech)==0,
     "1.2.4 browser: QuicCompat writes QuicAllowed=0 and EncryptedClientHelloEnabled=0 and flags restart");
    BrowserPolicyInjector.RollbackMachinePolicies(quicStore);
    Check(!quicStore.RegKeyExists(true,ChromePolicyKey),"1.2.4 BO-04: QuicCompat rollback cleans all 4 values and empty key");

    var runStore=new MemoryBrowserPolicyStore();runStore.RunningProcesses.Add("chrome");
    var basic=BrowserPolicyInjector.ApplyMachinePolicies(new[]{chrome},runStore.ToBrowserEnv(ChromeExe),runStore);
    Check(basic.Ok&&basic.RequiresRestart&&BrowserPolicyInjector.InspectStatus(runStore).PendingRestartBrowserIds.Contains("chrome"),
     "1.2.5 Chromium: live process cannot confirm policy reload from registry alone");
    runStore.ProcessStartTimesUtc["chrome"]=DateTime.UtcNow.AddMinutes(1);
    Check(!BrowserPolicyInjector.InspectStatus(runStore).PendingRestartBrowserIds.Contains("chrome"),
     "1.2.5 Chromium: process opened after policy write clears pending restart");
    var broken=new MemoryBrowserPolicyStore();broken.FailWritePath=broken.MachineBackupPath;
    Check(!BrowserPolicyInjector.ApplyMachinePolicies(new[]{chrome},broken.ToBrowserEnv(ChromeExe),broken).Ok&&broken.WriteCount==0,
     "1.2.5 BO-03: machine journal failure prevents even registry key creation");
    broken.FailWritePath=null;
    broken.SetFile(broken.MachineBackupPath,"{}");
    Check(!BrowserPolicyInjector.ApplyMachinePolicies(new[]{chrome},broken.ToBrowserEnv(ChromeExe),broken).Ok
      &&!BrowserPolicyInjector.RollbackMachinePolicies(broken).Ok&&BrowserPolicyInjector.InspectStatus(broken).NeedsAttention&&broken.WriteCount==0,
     "1.2.5 BO-03: malformed machine backup cannot be replaced or reported restored");
    var interrupted=new MemoryBrowserPolicyStore();
    bool pendingWritten=false;
    interrupted.BeforeRegWrite=name=>{
     pendingWritten=BrowserPolicyInjector.ReadMachineBackup(interrupted).RegistryEntries.Any(e=>e.ValueName==name&&e.PendingValue!=null);
     if(name=="BuiltInDnsClientEnabled")throw new IOException("late write fault");
    };
    Check(!BrowserPolicyInjector.ApplyMachinePolicies(new[]{chrome},interrupted.ToBrowserEnv(ChromeExe),interrupted).Ok
      &&pendingWritten&&interrupted.MachineValues.Count==1&&BrowserPolicyInjector.InspectStatus(interrupted).NeedsAttention
      &&BrowserPolicyInjector.RollbackMachinePolicies(interrupted).Ok&&interrupted.MachineValues.Count==0&&!interrupted.FileExists(interrupted.MachineBackupPath),
     "1.2.5 BO-03: partial HKLM write has preimage and retry rolls back only committed values");
    var pendingStore=new MemoryBrowserPolicyStore();
    BrowserPolicyInjector.ApplyMachinePolicies(new[]{chrome},pendingStore.ToBrowserEnv(ChromeExe),pendingStore);
    var pendingBackup=BrowserPolicyInjector.ReadMachineBackup(pendingStore);
    var pendingEntry=pendingBackup.RegistryEntries.First(e=>e.ValueName=="DnsOverHttpsMode");
    pendingEntry.PendingValue=pendingEntry.AppliedValue;pendingEntry.AppliedValue=null;
    pendingStore.SetFile(pendingStore.MachineBackupPath,JsonSerializer.Serialize(pendingBackup));
    int pendingWrites=pendingStore.WriteCount;
    var pendingRb1=BrowserPolicyInjector.RollbackMachinePolicies(pendingStore);
    var pendingRb2=BrowserPolicyInjector.RollbackMachinePolicies(pendingStore);
    Check(!pendingRb1.Ok&&!pendingRb2.Ok&&pendingRb1.Detail!=null&&pendingRb1.Detail.Contains("Pending")
      &&pendingStore.WriteCount==pendingWrites&&pendingStore.FileExists(pendingStore.MachineBackupPath)
      &&BrowserPolicyInjector.ReadMachineBackup(pendingStore)?.RegistryEntries.Count==pendingBackup.RegistryEntries.Count
      &&pendingStore.TryGetRegValue(true,ChromePolicyKey,"DnsOverHttpsMode",out var pendingVal,out _)&&Convert.ToString(pendingVal)=="off",
     "H53: pending rollback entry remains in journal on repeated rollback without policy writes");
    Check(new[]{"","{","{}","{\"Code\":\"BROWSER_INJECT_APPLIED\"}"}.All(payload=>!BrowserPolicyInjector.ParseEngineInjectResult(0,payload,"BROWSER_INJECT_ROLLED_BACK").Ok),
     "1.2.5 BO-04: missing, malformed or wrong-operation receipt cannot confirm rollback");
   }

   // 6. EngineChannel admission & MachineRoot boundary for browser-inject / browser-rollback
   {
    using var req=JsonDocument.Parse("{\"Svc\":1,\"Id\":91,\"Op\":\"browser-inject\",\"BrowserIds\":[\"chrome\"],\"MachineRoot\":\"C:\\\\ProgramData\\\\AntigravityDnsUnlocker\"}");
    bool refused=false;
    try{EngineChannel.Dispatch("browser-inject",req.RootElement,allowBrowserMutation:false);}
    catch(UnauthorizedAccessException ex){refused=ex.Message=="ENGINE_BROWSER_NOT_ADMITTED";}
    Check(refused,"1.2.4 channel: browser-inject refused without explicit allowBrowserMutation admission");

    using var badRoot=JsonDocument.Parse("{\"Svc\":1,\"Id\":92,\"Op\":\"browser-rollback\",\"MachineRoot\":\"C:\\\\Temp\\\\Evil\"}");
    bool badRefused=false;
    try{EngineChannel.Dispatch("browser-rollback",badRoot.RootElement,allowBrowserMutation:true);}
    catch(UnauthorizedAccessException ex){badRefused=ex.Message=="ENGINE_ZAPRET_ROOT_REJECTED";}
    Check(badRefused,"1.2.4 channel: browser-rollback rejects non-canonical MachineRoot");
   }

   // 7. Expanded 14-suffix Google domains catalog + legacy 5-suffix migration + FirefoxExcludedDomains
   {
    var cat=ProfileCatalog.BuiltIn;
    Check(cat.GoogleTargets.Length==14
     &&cat.GoogleTargets.Contains(".google.dev")&&cat.GoogleTargets.Contains(".goog")&&cat.GoogleTargets.Contains(".withgoogle.com")
     &&cat.GoogleTargets.Contains(".deepmind.com")&&cat.GoogleTargets.Contains(".ai.studio")&&cat.GoogleTargets.Contains(".ai.dev")
     &&cat.GoogleTargets.Contains(".gvt1.com")&&cat.GoogleTargets.Contains(".ggpht.com")&&cat.GoogleTargets.Contains(".recaptcha.net")
     &&!cat.GoogleTargets.Contains(".youtube.com")&&!cat.GoogleTargets.Contains(".googlevideo.com")&&!cat.GoogleTargets.Contains(".run.app"),
     "1.2.4 catalog: 14 confirmed Google/AI suffixes included; YouTube and multi-tenant .run.app excluded");

    var legacySet=cat.Targets.Concat(Program.LegacyGoogleTargets).ToArray();
    Check(Program.HasLegacyCoreScope(Program.LegacyCoreTargets)&&Program.IsKnownScope(Program.LegacyCoreTargets)
     &&!Program.IsKnownScope(ProfileCatalog.BuiltIn.Targets.Take(3)),"legacy Core remains valid, truncated new Core does not");
    Check(Program.HasGoogle(legacySet)&&Program.HasLegacyGoogleScope(legacySet)&&Program.IsKnownScope(legacySet),
     "1.2.4 catalog: legacy 5-suffix 1.2.2/1.2.3 journal recognized for seamless upgrade");
    var fullSet=cat.TargetsForGoogle();
    Check(Program.HasGoogle(fullSet)&&!Program.HasLegacyGoogleScope(fullSet)&&Program.IsKnownScope(fullSet),
     "1.2.4 catalog: current 14-suffix scope recognized without upgrade flag");
    var ffEx=cat.FirefoxExcludedDomains();
    Check(ffEx.Length==14&&ffEx.All(d=>!d.StartsWith("."))&&BrowserCatalog.ExcludedDomainsCoverGoogle(ffEx),
     "1.2.4 catalog: FirefoxExcludedDomains strips leading dots and passes ExcludedDomainsCoverGoogle");
   }

   // 8. UI Browser tile honest states (Verified / Pending / Configured) + Doctor BrowserInject layer + CLI validation
   {
    Program.ValidateCliArgs(new[]{"--browser-detect"});
    Program.ValidateCliArgs(new[]{"--browser-detect","--en"});
    Program.ValidateCliArgs(new[]{"--browser-inject","chrome,edge","--browser-quic-compat"});
    Program.ValidateCliArgs(new[]{"--browser-inject","all","--firefox-direct"});
    Program.ValidateCliArgs(new[]{"--browser-inject-rollback"});
    Program.ValidateCliArgs(new[]{"--browser-inject-rollback","--browser-id","chrome"});
    Check(true,"1.2.4 CLI: --browser-detect, --browser-inject, and --browser-inject-rollback arguments validate cleanly");
    foreach(string[] badArgs in new[]{
     new[]{"--browser-inject",""},
     new[]{"--browser-inject",","},
     new[]{"--browser-inject","   "},
     new[]{"--browser-inject","all,chrome"},
     new[]{"--browser-inject-rollback","--browser-id",""},
     new[]{"--browser-inject-rollback","--browser-id","   "}
    }){
     bool rejected=false;
     try{Program.ValidateCliArgs(badArgs);}catch(ArgumentException){rejected=true;}
     Check(rejected,"G08 CLI: rejects invalid selection: "+string.Join(" ",badArgs.Select(a=>"'"+a+"'")));
    }
    var arcRes=BrowserPolicyInjector.ExecuteInjectAsync(new[]{"arc"},false,false,CancellationToken.None).GetAwaiter().GetResult();
    Check(!arcRes.Ok&&arcRes.Code=="INVALID_BROWSER_SELECTION","G08: unsupported browser id 'arc' refused before UAC");

    var now=new DateTime(2026,12,14,12,0,0,DateTimeKind.Utc);
    DoctorInput BaseDoc(){
     var d=new DoctorInput{ContextRevision="r1",ConfigurationKnown=true,NetworkUp=true,JournalPhase="Active",BridgeOn=true,RulesOk=true,
      Servers=new[]{"192.0.2.10"},Targets=ProfileCatalog.BuiltIn.TargetsForGoogle(),
      Provider=new ProviderProbe{Validated=new[]{"192.0.2.10"},Answers=new Dictionary<string,string[]>{{ProfileCatalog.BuiltIn.Targets[0],new[]{"192.0.2.20"}},{ProfileCatalog.BuiltIn.Targets[1],new[]{"192.0.2.20"}}}},
      SystemAnswersMatch=true};
     foreach(string id in new[]{Doctor.IdNetwork,Doctor.IdJournal,Doctor.IdRules,Doctor.IdConflicts,Doctor.IdPort53,Doctor.IdProvider,Doctor.IdAnswers,Doctor.IdTls,Doctor.IdVpn,Doctor.IdBrowser})
      Doctor.Record(d,id,"test","test","test",now);
     return d;
    }
    var docInj=BaseDoc();docInj.BrowserInjectApplied=new[]{"chrome"};
    var repInj=Doctor.Evaluate(docInj,now);
    Check(repInj.Layers.Single(l=>l.Id==Doctor.IdBrowser).Level==DoctorLevel.Ok,"1.2.4 Doctor: BrowserInjectApplied reports IdBrowser = Ok");

    var docPr=BaseDoc();docPr.BrowserInjectApplied=new[]{"firefox"};docPr.BrowserInjectPendingRestart=new[]{"firefox"};
    var repPr=Doctor.Evaluate(docPr,now);
    Check(repPr.Layers.Single(l=>l.Id==Doctor.IdBrowser).Level==DoctorLevel.Warning,"1.2.4 Doctor: BrowserInjectPendingRestart reports IdBrowser = Warning");

    var docVpn=BaseDoc();docVpn.BrowsersWithBuiltInVpn=new[]{"Opera GX (Opera VPN)"};
    var repVpn=Doctor.Evaluate(docVpn,now);
    Check(repVpn.Layers.Single(l=>l.Id==Doctor.IdBrowser).Level==DoctorLevel.Warning,"1.2.4 Doctor: BrowsersWithBuiltInVpn reports IdBrowser = Warning");

    // MainForm tile i==4 honest states: Verified (Follows), Pending (Bypasses / PendingRestart), Configured (Other)
    using(var form=new MainForm(true)){
     form.Show();Application.DoEvents();
     bool savedGoog=Program.Google;
     try{
      form.SmokeState("active-checked");
      form.SetScopeForTest(MainForm.BridgeScope.All);
      // Edge in SmokeBrowsers() is Follows -> tile 4 MUST be Verified (green checkmark)!
      form.SmokeBrowserPanel("edge",true);form.BrowserContinueForTest();
      form.SmokeState("active-checked");
      form.SetScopeForTest(MainForm.BridgeScope.All);
      Check(form.ScopePicker.TileStateOf(4)==ServiceTileState.Verified,
       "1.2.4 UI: Browser tile shows honest Verified (green checkmark) when bridge verified and browser Follows (got "+form.ScopePicker.TileStateOf(4)+")");

      // Chrome in SmokeBrowsers() has secure DoH (Bypasses) -> tile 4 MUST be Pending (amber)!
      form.SmokeBrowserPanel("chrome",true);form.BrowserContinueForTest();
      form.SmokeState("active-checked");
      form.SetScopeForTest(MainForm.BridgeScope.All);
      Check(form.StatusInkForTest!=Theme.Green&&form.ProfileLineDotForTest==Theme.Amber,"Secure DNS bypass prevents green global status and shows an amber subtitle dot even with recent DNS evidence");
      Check(form.ScopePicker.TileStateOf(4)==ServiceTileState.Pending,
       "1.2.4 UI: Browser tile shows Pending (amber) when selected browser bypasses bridge (got "+form.ScopePicker.TileStateOf(4)+")");

      // Other -> tile 4 MUST be Configured (blue)!
      form.SmokeBrowserPanel("other",true);form.BrowserContinueForTest();
      form.SmokeState("active-checked");
      form.SetScopeForTest(MainForm.BridgeScope.All);
      Check(form.ScopePicker.TileStateOf(4)==ServiceTileState.Configured,
       "1.2.4 UI: Browser tile shows Configured (blue) for Other/unknown browser (got "+form.ScopePicker.TileStateOf(4)+")");

      // 9. Exact screenshot regression: active bridge + SetBusy(true, "enable") MUST show update copy (RU & EN), NEVER restore/disconnect!
      var setBusy2=typeof(MainForm).GetMethod("SetBusy",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic,null,new[]{typeof(bool),typeof(string)},null);
      var subField=typeof(MainForm).GetField("subLabel",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      var capField=typeof(MainForm).GetField("scopeCaption",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      var lastCodeField=typeof(MainForm).GetField("lastCode",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      var activeTargetsField=typeof(MainForm).GetField("activeTargets",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      var updateBtns=typeof(MainForm).GetMethod("UpdateButtons",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      bool savedEn=L.En;
      try{
       foreach(bool en in new[]{false,true}){
        form.ApplyLanguage(en);
        setBusy2.Invoke(form,new object[]{true,"enable"});
        string subDuringEnable=((System.Windows.Forms.Label)subField.GetValue(form)).Text;
        string capDuringEnable=((System.Windows.Forms.Label)capField.GetValue(form)).Text;
        Check(subDuringEnable==L.T("Обновление системных правил DNS…")&&form.BridgeText==L.T("Обновление моста…")&&capDuringEnable==L.T("Обновление DNS-моста…"),
         "1.2.4 UX: active bridge enable busy shows Updating copy, never Restoring/Disconnect en="+en+" (sub='"+subDuringEnable+"', btn='"+form.BridgeText+"', cap='"+capDuringEnable+"')");
        setBusy2.Invoke(form,new object[]{false,null});
       }

       // Anti-deadlock: active bridge with legacy 5-suffix scope + lastCode=JOURNAL_FROM_NEWER_VERSION shows "Восстановить"/"Restore", NOT stuck "Применить к мосту"!
       form.ApplyLanguage(false);
       activeTargetsField.SetValue(form,ProfileCatalog.BuiltIn.Targets.Concat(Program.LegacyGoogleTargets).ToArray());
       lastCodeField.SetValue(form,"JOURNAL_FROM_NEWER_VERSION");
       updateBtns.Invoke(form,null);
       Check(form.BridgeText==L.T("Восстановить"),"1.2.4 UX: JOURNAL_FROM_NEWER_VERSION on legacy active bridge exposes Restore button instead of Apply deadlock (got '"+form.BridgeText+"')");
       lastCodeField.SetValue(form,"");
      }finally{form.ApplyLanguage(savedEn);}
     }finally{Program.Google=savedGoog;form.Close();}
    }

    // 10. Autonomous self-healing connection state machine contracts
    {
     Check(MainForm.DetectPreConnectAutoHealReason("{\"Phase\":\"Active\",\"WriterVersion\":\"1.3.0\",\"Targets\":[\".google.com\"]}","1.2.4")=="JOURNAL_FROM_NEWER_VERSION",
      "1.2.4 self-heal: detects newer WriterVersion 1.3.0 proactively before elevation");
     Check(MainForm.DetectPreConnectAutoHealReason("{\"Phase\":\"Active\",\"WriterVersion\":\"1.2.4\",\"Targets\":[\"daily-cloudcode-pa.googleapis.com\",\"generativelanguage.googleapis.com\"]}","1.2.4")==null,
      "1.2.4 self-heal: matching WriterVersion + known scope needs no pre-reset");
     Check(MainForm.DetectPreConnectAutoHealReason("{\"Phase\":\"Applying\",\"WriterVersion\":\"1.2.4\"}","1.2.4")=="UNFINISHED_NATIVE_JOURNAL",
      "1.2.4 self-heal: detects interrupted Applying journal proactively");
     Check(MainForm.DetectPreConnectAutoHealReason("{\"Phase\":\"Active\",\"WriterVersion\":\"1.2.4\",\"Targets\":[\"unknown.legacy.example\"]}","1.2.4")=="RESTORE_BEFORE_SCOPE_UPGRADE",
      "1.2.4 self-heal: detects unknown legacy scope proactively");
     Check(MainForm.DetectPreConnectAutoHealReason("{\"Phase\":\"Active\",\"LeaseManaged\":true,\"WriterVersion\":\"1.3.0\"}","1.2.4")==null,
      "1.2.4 self-heal: never auto-resets durable broker LeaseManaged journals");

     Check(MainForm.IsAutoHealRestoreCode("JOURNAL_FROM_NEWER_VERSION")&&MainForm.IsAutoHealRestoreCode("RESTORE_BEFORE_SCOPE_UPGRADE")
      &&MainForm.IsAutoHealRestoreCode("UNFINISHED_NATIVE_JOURNAL")&&MainForm.IsAutoHealRestoreCode("ASSISTED_PLAIN_POLICY_REQUIRES_RESTORE")
      &&!MainForm.IsAutoHealRestoreCode("OWNED_RULE_CHANGED")&&!MainForm.IsAutoHealRestoreCode("NRPT_CONFLICT")&&!MainForm.IsAutoHealRestoreCode("UAC_CANCELLED"),
      "1.2.4 self-heal: IsAutoHealRestoreCode covers only own-journal blockers and stays fail-closed on foreign/user refusals");

     // Proactive heal: newer version -> restore once -> enable once -> NativeVerified
     int restores=0,enables=0,delays=0;var stages=new List<string>();
     var okNative=new AssistedResult(AssistedOutcome.NativeVerified,"NATIVE_VERIFIED_APPLICATION_UNKNOWN",true,"NATIVE_POLICY_AND_RESOLVER","{}");
     var okOff=new AssistedResult(AssistedOutcome.DisabledVerified,"DISABLED_VERIFIED",true,"NATIVE_OFF","{}");
     var rPro=MainForm.RunEnableWithSelfHealAsync("JOURNAL_FROM_NEWER_VERSION",
      _=>{enables++;return Task.FromResult(okNative);},
      _=>{restores++;return Task.FromResult(okOff);},
      (ms,_)=>{delays++;return Task.CompletedTask;},
      (s,c)=>stages.Add(s+":"+c),CancellationToken.None).GetAwaiter().GetResult();
     Check(rPro.Outcome==AssistedOutcome.NativeVerified&&restores==1&&enables==1&&delays==0&&stages.SequenceEqual(new[]{"heal-reset:JOURNAL_FROM_NEWER_VERSION","heal-reconnect:JOURNAL_FROM_NEWER_VERSION"}),
      "1.2.4 self-heal: proactive newer-version reset heals and connects in 1 restore + 1 enable");

     // Reactive heal: first enable refuses RESTORE_BEFORE_SCOPE_UPGRADE -> restore -> enable -> NativeVerified
     restores=0;enables=0;stages.Clear();
     var rReact=MainForm.RunEnableWithSelfHealAsync(null,
      _=>{enables++;return Task.FromResult(enables==1?new AssistedResult(AssistedOutcome.Refused,"NATIVE_REFUSED_NO_CHANGE",false,"NONE","{\"Code\":\"RESTORE_BEFORE_SCOPE_UPGRADE\"}"):okNative);},
      _=>{restores++;return Task.FromResult(okOff);},
      (ms,_)=>{delays++;return Task.CompletedTask;},
      (s,c)=>stages.Add(s+":"+c),CancellationToken.None).GetAwaiter().GetResult();
     Check(rReact.Outcome==AssistedOutcome.NativeVerified&&restores==1&&enables==2,
      "1.2.4 self-heal: reactive RESTORE_BEFORE_SCOPE_UPGRADE auto-restores and reconnects cleanly");

     // Transient StalePreview retry (2 stale -> 3rd succeeds)
     restores=0;enables=0;delays=0;
     var rStale=MainForm.RunEnableWithSelfHealAsync(null,
      _=>{enables++;return Task.FromResult(enables<3?new AssistedResult(AssistedOutcome.StalePreview,"PREVIEW_CONTEXT_CHANGED",false,"NONE",null):okNative);},
      _=>{restores++;return Task.FromResult(okOff);},
      (ms,_)=>{delays++;return Task.CompletedTask;},
      null,CancellationToken.None).GetAwaiter().GetResult();
     Check(rStale.Outcome==AssistedOutcome.NativeVerified&&restores==0&&enables==3&&delays==2,
      "1.2.4 self-heal: transient StalePreview retries automatically up to 2 times and succeeds");

     // UAC cancel on enable after proactive reset MUST report Changed=true so UI resyncs instead of keeping stale active state
     restores=0;enables=0;
     var rCanc=MainForm.RunEnableWithSelfHealAsync("JOURNAL_FROM_NEWER_VERSION",
      _=>{enables++;return Task.FromResult(new AssistedResult(AssistedOutcome.CancelledNoChange,"UAC_CANCELLED",false,"NONE",null));},
      _=>{restores++;return Task.FromResult(okOff);},
      (ms,_)=>Task.CompletedTask,null,CancellationToken.None).GetAwaiter().GetResult();
     Check(rCanc.Outcome==AssistedOutcome.CancelledNoChange&&rCanc.Changed&&restores==1&&enables==1,
      "1.2.4 self-heal: cancelled enable after successful reset marks Changed=true for UI resync");

     // Failed restore stops immediately (zero infinite loop)
     restores=0;enables=0;
     var rFailReset=MainForm.RunEnableWithSelfHealAsync("JOURNAL_FROM_NEWER_VERSION",
      _=>{enables++;return Task.FromResult(okNative);},
      _=>{restores++;return Task.FromResult(new AssistedResult(AssistedOutcome.Refused,"DISABLE_REFUSED_NO_CHANGE",false,"NONE","{\"Code\":\"UAC_CANCELLED\"}"));},
      (ms,_)=>Task.CompletedTask,null,CancellationToken.None).GetAwaiter().GetResult();
     Check(rFailReset.Outcome==AssistedOutcome.Refused&&restores==1&&enables==0,
      "1.2.4 self-heal: refused/cancelled reset stops immediately without running enable");

     // Foreign conflict never triggers auto-restore
     restores=0;enables=0;
     var rForeign=MainForm.RunEnableWithSelfHealAsync(null,
      _=>{enables++;return Task.FromResult(new AssistedResult(AssistedOutcome.Refused,"FOREIGN_POLICY_CONFLICT",false,"NONE","{\"Code\":\"NRPT_CONFLICT\"}"));},
      _=>{restores++;return Task.FromResult(okOff);},
      (ms,_)=>Task.CompletedTask,null,CancellationToken.None).GetAwaiter().GetResult();
     Check(rForeign.Outcome==AssistedOutcome.Refused&&restores==0&&enables==1,
      "1.2.4 self-heal: foreign NRPT_CONFLICT never auto-restores");

     // AssistedDisplayCode rollback preservation
     Check(MainForm.AssistedDisplayCode(new AssistedResult(AssistedOutcome.RecoveredVerified,"APPLY_FAILED",true,"BASELINE_RESTORED","{\"Code\":\"APPLY_FAILED_ROLLED_BACK:VPN_DNS_BLOCKED: private answer\"}"))=="VPN_DNS_BLOCKED",
      "1.2.4 UX: AssistedDisplayCode preserves inner VPN_DNS_BLOCKED reason on clean rollback");
    }

    // 11. Adversarial polish regression tests (Opera versioned child dir, PendingRestart clearing, Firefox Direct Locked=1 + QuicCompat + mode switch + BO-02 zero-clobber + multi-install shared root, trailing-dot dedup, UTF-8 BOM, Brave/Edge/Yandex VPN/DNSCrypt, 8-element UI consistency & Browser overlay feedback tone)
    {
     // 11a. Opera versioned child subdir matching vs sibling install isolation (BO-06)
     Check(LiveBrowserPolicyStore.MatchesProcessInstallDir(@"C:\Users\u\AppData\Local\Programs\Opera\opera.exe",@"C:\Users\u\AppData\Local\Programs\Opera\114.0.5282.185\opera.exe"),
      "1.2.4 audit: MatchesProcessInstallDir matches Opera versioned child directory");
     Check(!LiveBrowserPolicyStore.MatchesProcessInstallDir(@"C:\Users\u\AppData\Local\Programs\Opera\opera.exe",@"C:\Users\u\AppData\Local\Programs\Opera GX\114.0.5282.185\opera.exe"),
      "1.2.4 audit: MatchesProcessInstallDir never matches sibling Opera GX install");
     Check(LiveBrowserPolicyStore.MatchesProcessInstallDir(@"C:\Users\u\AppData\Local\Programs\Opera\opera.exe",null),
      "1.2.4 audit: MatchesProcessInstallDir fails closed when module path unavailable");

     // 11b. Trailing-dot domain normalization
     var trailSet=BrowserCatalog.SplitDomainList("GOOGLE.COM., .google.dev.,  .goog. ");
     Check(trailSet.Contains("google.com")&&trailSet.Contains("google.dev")&&trailSet.Contains("goog"),
      "1.2.4 audit: SplitDomainList strips trailing dots cleanly");
     string mergedDots=BrowserPolicyInjector.BuildMergedFirefoxExcludedDomains("corp.local., .GOOGLE.COM.");
     Check(mergedDots.Split(',').Count(x=>x=="google.com")==1&&mergedDots.Split(',').Contains("corp.local"),
      "1.2.4 audit: BuildMergedFirefoxExcludedDomains normalizes trailing dots without duplicates");

     // 11c. Brave VPN numeric enum false-positive regression + Edge enabled_globally + Yandex DNSCrypt under POLICY_OFF
     var braveInfo=new BrowserInfo{Id="brave",Name="Brave",Exe=@"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",Family=BrowserFamily.Chromium,SettingsUrl="brave://settings/security"};
     var braveDisc=new MemoryBrowserEnv()
      .SetText(new MemoryBrowserEnv().LocalAppData+@"\BraveSoftware\Brave-Browser\User Data\Local State","{\"browser\":{}}")
      .SetText(new MemoryBrowserEnv().LocalAppData+@"\BraveSoftware\Brave-Browser\User Data\Default\Preferences","{\"brave_vpn\":{\"connection_state\":1}}");
     var vBraveDisc=BrowserCatalog.Evaluate(braveInfo,braveDisc);
     Check(!vBraveDisc.BuiltInVpnActive&&vBraveDisc.Status==BypassStatus.Unknown,
      "1.2.4 audit: Brave numeric connection_state=1 (DISCONNECTED) never false-positives as Brave VPN active");
     var braveConn=new MemoryBrowserEnv()
      .SetText(new MemoryBrowserEnv().LocalAppData+@"\BraveSoftware\Brave-Browser\User Data\Local State","{\"browser\":{}}")
      .SetText(new MemoryBrowserEnv().LocalAppData+@"\BraveSoftware\Brave-Browser\User Data\Default\Preferences","{\"brave_vpn\":{\"connection_state\":\"connected\"}}");
     Check(BrowserCatalog.Evaluate(braveInfo,braveConn).BuiltInVpnActive,
      "1.2.4 audit: Brave string connection_state=connected detected as Brave VPN active");

     var edgeInfo=Browser("edge");
     var edgeGlob=new MemoryBrowserEnv()
      .SetText(new MemoryBrowserEnv().LocalAppData+@"\Microsoft\Edge\User Data\Local State","{\"browser\":{}}")
      .SetText(new MemoryBrowserEnv().LocalAppData+@"\Microsoft\Edge\User Data\Default\Preferences","{\"edge_vpn\":{\"enabled_globally\":true}}");
     Check(BrowserCatalog.Evaluate(edgeInfo,edgeGlob).BuiltInVpnActive,
      "1.2.4 audit: Edge edge_vpn.enabled_globally=true detected as BuiltInVpnActive");

     string yExe2=@"C:\Users\u\AppData\Local\Yandex\YandexBrowser\Application\browser.exe";
     var yInfo2=new BrowserInfo{Id="yandex",Name="Yandex Browser",Exe=yExe2,Family=BrowserFamily.Chromium,SettingsUrl="browser://settings/security"};
     var yPolAndDnscrypt=new MemoryBrowserEnv().AddFile(yExe2)
      .SetReg(true,@"SOFTWARE\Policies\YandexBrowser","DnsOverHttpsMode","off")
      .SetText(new MemoryBrowserEnv().LocalAppData+@"\Yandex\YandexBrowser\User Data\Default\Preferences","{\"protect\":{\"dnscrypt_enabled\":true}}");
     Check(BrowserCatalog.Evaluate(yInfo2,yPolAndDnscrypt).Code=="USER_DNSCRYPT_ON",
      "1.2.4 audit: Yandex Protect DNSCrypt still flagged even when Chromium DnsOverHttpsMode=off policy exists");

     // 11d. Firefox Direct Mode (Enabled=0 + Locked=1 + QuicCompat), mode switch Split<->Direct, PendingRestart auto-clearing after restart
     string ffExeRel=@"C:\Program Files\Mozilla Firefox\firefox.exe";
     string ffExeDev=@"C:\Program Files\Firefox Developer Edition\firefox.exe";
     var multiEnv=new MemoryBrowserEnv().AddFile(ffExeRel).AddFile(ffExeDev);
     multiEnv.SetReg(true,@"SOFTWARE\Clients\StartMenuInternet\FIREFOX.EXE\shell\open\command",null,"\""+ffExeRel+"\"");
     multiEnv.SetReg(true,@"SOFTWARE\Clients\StartMenuInternet\Firefox-CA9422711AE1A81C\shell\open\command",null,"\""+ffExeDev+"\"");
     string ffRootDir=multiEnv.AppData+@"\Mozilla\Firefox";
     multiEnv.SetText(ffRootDir+@"\profiles.ini","[Install308046B0AF4A39CB]\nDefault=Profiles/rel\n[InstallCA9422711AE1A81C]\nDefault=Profiles/dev\n");
     multiEnv.SetText(ffRootDir+@"\Profiles\rel\prefs.js","user_pref(\"network.trr.excluded-domains\", \"rel.corp\");\n");
     multiEnv.SetText(ffRootDir+@"\Profiles\dev\prefs.js","user_pref(\"network.trr.excluded-domains\", \"dev.corp\");\n");
     var multiDet=BrowserCatalog.Detect(multiEnv);
     var ffRelObj=multiDet.First(b=>b.Id=="firefox");
     var ffDevObj=multiDet.First(b=>b.Id=="firefox-dev");

     var mStore=new MemoryBrowserPolicyStore();
     mStore.RunningProcesses.Add(ffExeDev);
     mStore.ProcessStartTimesUtc[ffExeDev]=DateTime.UtcNow.AddMinutes(-10);
     var splitRes=BrowserPolicyInjector.ApplyMachinePolicies(new[]{ffRelObj,ffDevObj},multiEnv,mStore,new BrowserInjectOptions{FirefoxSplitMode=true});
     Check(splitRes.Ok&&mStore.TryGetRegValue(true,@"SOFTWARE\Policies\Mozilla\Firefox","Preferences",out var mPref,out _)
      &&Convert.ToString(mPref).Contains("rel.corp")&&Convert.ToString(mPref).Contains("dev.corp"),
      "1.2.4 audit: multi-install Firefox merges custom excluded domains from BOTH Release and Developer Edition");

     var stBeforeRestart=BrowserPolicyInjector.InspectStatus(mStore,multiDet);
     Check(stBeforeRestart.PendingRestartBrowserIds.Contains("firefox-dev")&&!stBeforeRestart.PendingRestartBrowserIds.Contains("firefox"),
      "1.2.4 audit: PendingRestart flags only running Firefox install started before apply");
     mStore.ProcessStartTimesUtc[ffExeDev]=DateTime.UtcNow.AddSeconds(10);
     var stAfterRestart=BrowserPolicyInjector.InspectStatus(mStore,multiDet);
     Check(!stAfterRestart.PendingRestartBrowserIds.Contains("firefox-dev"),
      "1.2.4 audit: PendingRestart clears automatically once browser restarts after AppliedUtc");

     var partRb=BrowserPolicyInjector.RollbackMachinePolicies(mStore,"firefox-dev");
     Check(partRb.Ok&&mStore.TryGetRegValue(true,@"SOFTWARE\Policies\Mozilla\Firefox","Preferences",out _,out _),
      "1.2.4 audit: partial rollback of firefox-dev retains shared HKLM Firefox policy for remaining firefox install");
     Check(!partRb.RolledBackBrowserIds.Contains("firefox-dev",StringComparer.OrdinalIgnoreCase)&&
      partRb.DriftedKeysRetained.Any(k=>k.Contains("SHARED_POLICY_RETAINED",StringComparison.Ordinal)),
      "G08: shared-root partial rollback does not claim firefox-dev was removed from HKLM");
     var finalRb=BrowserPolicyInjector.RollbackMachinePolicies(mStore,"firefox");
     Check(finalRb.Ok&&!mStore.RegKeyExists(true,@"SOFTWARE\Policies\Mozilla\Firefox"),
      "1.2.4 audit: rolling back last Firefox install removes shared HKLM Firefox key cleanly");

     // Firefox Direct Mode sets Enabled=0 AND Locked=1 (+ QuicCompat DisableEncryptedClientHello=1) + mode switch prunes obsolete values
     var dirStore=new MemoryBrowserPolicyStore();
     var dirRes=BrowserPolicyInjector.ApplyMachinePolicies(new[]{ffRelObj},multiEnv,dirStore,new BrowserInjectOptions{FirefoxSplitMode=false,QuicCompat=true});
     Check(dirRes.Ok
      &&dirStore.TryGetRegValue(true,@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS","Enabled",out var dEn,out _)&&Convert.ToInt32(dEn)==0
      &&dirStore.TryGetRegValue(true,@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS","Locked",out var dLk,out _)&&Convert.ToInt32(dLk)==1
      &&dirStore.TryGetRegValue(true,@"SOFTWARE\Policies\Mozilla\Firefox","DisableEncryptedClientHello",out var dEch,out _)&&Convert.ToInt32(dEch)==1,
      "1.2.4 audit: Firefox Direct Mode writes DNSOverHTTPS Enabled=0 + Locked=1 + QuicCompat DisableEncryptedClientHello=1");
     var swRes=BrowserPolicyInjector.ApplyMachinePolicies(new[]{ffRelObj},multiEnv,dirStore,new BrowserInjectOptions{FirefoxSplitMode=true,QuicCompat=false});
     Check(swRes.Ok
      &&!dirStore.TryGetRegValue(true,@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS","Enabled",out _,out _)
      &&!dirStore.TryGetRegValue(true,@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS","Locked",out _,out _)
      &&!dirStore.TryGetRegValue(true,@"SOFTWARE\Policies\Mozilla\Firefox","DisableEncryptedClientHello",out _,out _)
      &&dirStore.TryGetRegValue(true,@"SOFTWARE\Policies\Mozilla\Firefox","Preferences",out _,out _),
      "1.2.4 audit: switching Firefox Direct+Quic -> Split cleanly prunes obsolete AGDNS-owned keys");
     BrowserPolicyInjector.RollbackMachinePolicies(dirStore);

     // 11e. BO-02 zero-clobber on pre-existing foreign Firefox Preferences covering Google + deprecated Preferences subkey conflict
     var corpFfStore=new MemoryBrowserPolicyStore();
     string corpBlob="{\"network.trr.excluded-domains\":{\"Value\":\""+string.Join(",",ProfileCatalog.BuiltIn.FirefoxExcludedDomains())+"\",\"Status\":\"locked\"},\"corp.keep\":{\"Value\":true,\"Status\":\"locked\"}}";
     corpFfStore.SetReg(true,@"SOFTWARE\Policies\Mozilla\Firefox","Preferences",corpBlob,"String");
     BrowserPolicyInjector.ApplyMachinePolicies(new[]{ffRelObj},multiEnv,corpFfStore,new BrowserInjectOptions{FirefoxSplitMode=true});
     BrowserPolicyInjector.RollbackMachinePolicies(corpFfStore);
     Check(corpFfStore.TryGetRegValue(true,@"SOFTWARE\Policies\Mozilla\Firefox","Preferences",out var keptCorp,out _)&&Convert.ToString(keptCorp)==corpBlob,
      "1.2.4 audit BO-02: pre-existing foreign Firefox Preferences covering Google is never clobbered or deleted on rollback");

     var subKeyStore=new MemoryBrowserPolicyStore();
     subKeyStore.SetReg(true,@"SOFTWARE\Policies\Mozilla\Firefox\Preferences","dummy","1","String");
     int sw0=subKeyStore.WriteCount;
     var subRes=BrowserPolicyInjector.ApplyMachinePolicies(new[]{ffRelObj},multiEnv,subKeyStore,new BrowserInjectOptions{FirefoxSplitMode=true});
     Check(!subRes.Ok&&subRes.Code=="BROWSER_POLICY_FOREIGN_CONFLICT"&&subKeyStore.WriteCount==sw0,
      "1.2.4 audit BO-02: deprecated HKLM Firefox\\Preferences subkey triggers BROWSER_POLICY_FOREIGN_CONFLICT with 0 writes");

     // 11f. Opera Local State with UTF-8 BOM + Gecko policies.json Direct Mode Locked=true + QuicCompat
     var bomStore=new MemoryBrowserPolicyStore();
     string opExeBom=@"C:\Users\u\AppData\Local\Programs\Opera\opera.exe";
     var opBom=new BrowserInfo{Id="opera",Name="Opera",Exe=opExeBom,Family=BrowserFamily.Chromium,SettingsUrl="opera://settings/?search=dns",SupportsLocalStatePatch=true};
     string bomPath=bomStore.AppDataDir+@"\Opera Software\Opera Stable\Local State";
     byte[] bomPayload=new byte[]{0xEF,0xBB,0xBF}.Concat(Encoding.UTF8.GetBytes("{\"dns_over_https\":{\"mode\":\"secure\",\"templates\":\"https://dns.google/dns-query\"}}")).ToArray();
     bomStore.Files[bomPath]=bomPayload;
     var bomRes=BrowserPolicyInjector.ApplyOperaLocalState(opBom,bomStore);
     Check(bomRes.Ok&&!(bomStore.Files[bomPath].Length>=3&&bomStore.Files[bomPath][0]==0xEF&&bomStore.Files[bomPath][1]==0xBB&&bomStore.Files[bomPath][2]==0xBF),
      "1.2.4 audit: Opera Local State with UTF-8 BOM patches cleanly and writes clean UTF-8 without BOM");
     Check(BrowserPolicyInjector.RollbackOperaLocalState(bomStore).Ok,"1.2.4 audit: Opera Local State BOM rollback succeeds");

     string zenExe2=@"C:\Program Files\Zen Browser\zen.exe";
     var zen2=new BrowserInfo{Id="zen",Name="Zen Browser",Exe=zenExe2,Family=BrowserFamily.Firefox,SettingsUrl="about:preferences#privacy",SupportsPoliciesJson=true};
     var zDirStore=new MemoryBrowserPolicyStore();
     var zDirRes=BrowserPolicyInjector.ApplyMachinePolicies(new[]{zen2},new MemoryBrowserEnv(),zDirStore,new BrowserInjectOptions{FirefoxSplitMode=false,QuicCompat=true});
     string zPol=Encoding.UTF8.GetString(zDirStore.Files[@"C:\Program Files\Zen Browser\distribution\policies.json"]);
     Check(zDirRes.Ok&&zPol.Contains("\"Enabled\": false")&&zPol.Contains("\"Locked\": true")&&zPol.Contains("\"DisableEncryptedClientHello\": true"),
      "1.2.4 audit: Gecko policies.json Direct Mode sets Enabled=false, Locked=true, and QuicCompat");

     // 11g. 8-element UI state consistency (RequiresRestoreAction + drift HeroTone) & Browser overlay error feedback tone
     using(var form=new MainForm(true)){
      form.Show();Application.DoEvents();
      var lastCodeField=typeof(MainForm).GetField("lastCode",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      var updateBtns=typeof(MainForm).GetMethod("UpdateButtons",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      var heroToneM=typeof(MainForm).GetMethod("ResolveHeroTone",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      var bridgeTitleP=typeof(MainForm).GetProperty("BridgeTitle",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      form.SmokeState("active-checked");
      lastCodeField.SetValue(form,"JOURNAL_FROM_NEWER_VERSION");
      updateBtns.Invoke(form,null);
      Check(heroToneM.Invoke(form,null).ToString()=="Error"&&((string)bridgeTitleP.GetValue(form))!=L.T("Мост подключён"),
       "1.2.4 audit UI: RequiresRestoreAction sets HeroTone=Error and non-connected BridgeTitle consistently");
      lastCodeField.SetValue(form,"");

      form.SmokeState("drift");
      Check(heroToneM.Invoke(form,null).ToString()=="Error",
       "1.2.4 audit UI: active bridge drift sets HeroTone=Error consistently with red status and Fix button");

      form.SmokeBrowserPanel("chrome",true);
      var fbField=typeof(MainForm).GetField("browserInjectFeedback",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      var fbErrField=typeof(MainForm).GetField("browserInjectFeedbackError",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      var noteField=typeof(MainForm).GetField("browserNote",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      var updNote=typeof(MainForm).GetMethod("UpdateBrowserNote",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      updNote.Invoke(form,null);
      var chromeHint=((System.Windows.Forms.Label)noteField.GetValue(form)).Text;
      Check(chromeHint.Contains(L.En?"may need to restart":"Может потребоваться перезапуск"),"Chromium policy hint allows for delayed reload");
      fbField.SetValue(form,"UAC cancelled");fbErrField.SetValue(form,true);
      updNote.Invoke(form,null);
      Check(((System.Windows.Forms.Label)noteField.GetValue(form)).ForeColor==Theme.Amber,
       "1.2.4 audit UI: Browser overlay error/cancel feedback renders in Theme.Amber, never Theme.Green");
      form.BrowserCancelForTest();
      form.Close();
     }
    }

    // 12. T-W1: PendingElevation durable admission accepts all 7 mutating actions including browser-inject & browser-rollback
    {
     string admRoot=Path.Combine(Path.GetTempPath(),"agdns-tw1-"+Guid.NewGuid().ToString("N"));
     string markers=Path.Combine(admRoot,"markers"),receipts=Path.Combine(admRoot,"receipts");
     Directory.CreateDirectory(markers);Directory.CreateDirectory(receipts);
     string savedRoot=PendingElevation.Root;var savedReceipt=PendingElevation.ReceiptPath;
     PendingElevation.Root=markers;PendingElevation.ReceiptPath=id=>Path.Combine(receipts,"operation-"+id+".json");
     try {
      string[] allSeven={"enable","restore","integration","resolve-conflicts","rollback-conflicts","browser-inject","browser-rollback"};
      foreach(string act in allSeven){
       string id=Guid.NewGuid().ToString("N");
       var expiry=DateTimeOffset.FromUnixTimeMilliseconds(DateTimeOffset.UtcNow.AddMinutes(2).ToUnixTimeMilliseconds());
       PendingElevation.Mark(id,act,expiry);
       bool createdAgain=PendingElevation.EnsureMarked(id,act,expiry);
       bool busyForOthers=PendingElevation.Inspect()==PendingElevation.State.Busy;
       bool omittedForSelf=PendingElevation.InspectPrior(id,act,expiry.ToUnixTimeMilliseconds())==PendingElevation.State.None;
       string admBusy=act=="enable"||act=="resolve-conflicts"||act=="rollback-conflicts"||act=="browser-inject"||act=="browser-rollback"?Program.EnableAdmission(act):null;
       string admSelf=act=="enable"||act=="resolve-conflicts"||act=="rollback-conflicts"||act=="browser-inject"||act=="browser-rollback"?Program.EnableAdmission(act,id,expiry.ToUnixTimeMilliseconds()):null;
       string recJson=JsonSerializer.Serialize(new{OperationId=id,Action=act,Quiescent=true,ExitCode=0});
       File.WriteAllText(PendingElevation.ReceiptPath(id),recJson);
       using var rdoc=JsonDocument.Parse(recJson);
       bool termOk=PendingElevation.Terminal(rdoc.RootElement,id,act);
       bool cleared=PendingElevation.Inspect()==PendingElevation.State.None&&!File.Exists(Path.Combine(markers,"pending-"+id+".json"));
       Check(!createdAgain&&busyForOthers&&omittedForSelf&&termOk&&cleared&&(act=="restore"||act=="integration"||(admBusy=="OPERATION_IN_PROGRESS"&&admSelf==null)),
        "1.2.4.2 T-W1: PendingElevation Mark/EnsureMarked/InspectPrior/Terminal/EnableAdmission works for "+act);
      }
      bool bogusRejected=false;
      try{PendingElevation.Mark(Guid.NewGuid().ToString("N"),"browser-unknown",DateTimeOffset.UtcNow.AddMinutes(1));}catch(ArgumentException){bogusRejected=true;}
      Check(bogusRejected,"1.2.4.2 T-W1: PendingElevation.Mark still rejects unknown actions");
     } finally {
      PendingElevation.Root=savedRoot;PendingElevation.ReceiptPath=savedReceipt;
      try{Directory.Delete(admRoot,true);}catch{}
     }
    }

    // 13. Polish 1.2.5 (S3.2): corrupt machine backup must never block independent user-context Opera Local State rollback
    {
     var indStore=new MemoryBrowserPolicyStore();
     string opExe=@"C:\Users\u\AppData\Local\Programs\Opera\opera.exe";
     var opInfo=new BrowserInfo{Id="opera",Name="Opera",Exe=opExe,Family=BrowserFamily.Chromium,SettingsUrl="opera://settings/?search=dns",SupportsLocalStatePatch=true};
     string lsPath=indStore.AppDataDir+@"\Opera Software\Opera Stable\Local State";
     byte[] origLs=Encoding.UTF8.GetBytes("{\"dns_over_https\":{\"mode\":\"secure\",\"templates\":\"https://dns.google/dns-query\"}}");
     indStore.Files[lsPath]=origLs;
     Check(BrowserPolicyInjector.ApplyOperaLocalState(opInfo,indStore).Ok,"polish125 S3.2: Opera Local State apply succeeds");
     indStore.Files[indStore.MachineBackupPath]=Encoding.UTF8.GetBytes("{corrupt-json");
     bool machineCalled=false;
     var rbRes=BrowserPolicyInjector.ExecuteRollbackCoreAsync(indStore,null,_=>{machineCalled=true;return Task.FromResult((0,"{}"));}).GetAwaiter().GetResult();
     Check(!rbRes.Ok&&!machineCalled&&rbRes.RolledBackBrowserIds.Contains("opera",StringComparer.OrdinalIgnoreCase)&&indStore.Files[lsPath].SequenceEqual(origLs),
      "polish125 S3.2: corrupt machine backup does not block independent Opera Local State rollback");
    }

    // 14. Polish 1.2.5: strict BrowserIds validation in EngineChannel and ExecuteElevatedInject + shared-key rollback feedback
    {
     var prevRootValidator=EngineChannel.MachineRootValidatorOverride;
     EngineChannel.MachineRootValidatorOverride=_=>true;
     try{
      foreach(string badPayload in new[]{
       "{\"Svc\":1,\"Id\":93,\"Op\":\"browser-inject\",\"BrowserIds\":[123],\"MachineRoot\":\"C:\\\\ProgramData\\\\AntigravityDnsUnlocker\"}",
       "{\"Svc\":1,\"Id\":94,\"Op\":\"browser-inject\",\"MachineRoot\":\"C:\\\\ProgramData\\\\AntigravityDnsUnlocker\"}"
      }){
       using var badDoc=JsonDocument.Parse(badPayload);
       bool threw=false;
       try{EngineChannel.Dispatch("browser-inject",badDoc.RootElement,allowBrowserMutation:true);}
       catch(InvalidDataException ex){threw=ex.Message=="ENGINE_SERVICE_FIELD: BrowserIds";}
       Check(threw,"polish125: EngineChannel browser-inject strictly rejects non-string/missing BrowserIds");
      }
     }finally{EngineChannel.MachineRootValidatorOverride=prevRootValidator;}
     Check(new[]{Array.Empty<string>(),new[]{"  "},new[]{"all","chrome"}}.All(sel=>{
      var er=BrowserPolicyInjector.ExecuteElevatedInject(sel,false,true,@"C:\ProgramData\AntigravityDnsUnlocker");
      return !er.Ok&&er.Code=="INVALID_BROWSER_SELECTION";
     }),"polish125: ExecuteElevatedInject rejects empty, whitespace, and mixed 'all'+ID selections");
     string sharedMsg=MainForm.FormatBrowserRollbackFeedback(new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_ROLLED_BACK",DriftedKeysRetained=new[]{"firefox:SHARED_POLICY_RETAINED_FOR_firefox-dev"}},"firefox","Mozilla Firefox",english:false);
     string bothMsg=MainForm.FormatBrowserRollbackFeedback(new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_ROLLED_BACK",DriftedKeysRetained=new[]{"firefox:SHARED_POLICY_RETAINED_FOR_firefox-dev",@"HKLM\SOFTWARE\Policies\Google\Chrome\DnsOverHttpsMode"}},"firefox","Mozilla Firefox",english:true);
     string extMsg=MainForm.FormatBrowserRollbackFeedback(new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_ROLLED_BACK",DriftedKeysRetained=new[]{@"HKLM\SOFTWARE\Policies\Google\Chrome\DnsOverHttpsMode"}},"chrome","Google Chrome",english:false);
     Check(sharedMsg.Contains("Общая политика")&&!sharedMsg.Contains("Сторонние изменения")
      &&bothMsg.Contains("Shared policy")&&bothMsg.Contains("external changes")
      &&extMsg.Contains("Сторонние изменения"),
      "polish125: FormatBrowserRollbackFeedback distinguishes shared sibling retention from external drift");
    }

    // H52: Browser Inject distinguishes no-change success, applied success and partial result (UI service seam)
    {
     bool prevEnH52=L.En;
     try{
      Check(new BrowserInjectResult{Ok=true}.IsNoChangeSuccess&&!new BrowserInjectResult{Ok=true}.IsPartial
       &&new BrowserInjectResult{Ok=true,AppliedBrowserIds=new[]{"chrome"}}.HasAppliedChanges
       &&new BrowserInjectResult{Ok=false,AppliedBrowserIds=new[]{"chrome"}}.IsPartial&&!new BrowserInjectResult{Ok=false}.IsPartial,
       "H52: BrowserInjectResult classifies empty success, applied success and partial outcome");
      string[] h52Targets={"chrome","opera"};
      foreach(bool en in new[]{false,true}){
       L.En=en;
       using var form=new MainForm(true);
       form.Show();Application.DoEvents();
       form.SmokeBrowserPanel("chrome",false);
       void PumpH52(Task t){
        var sw=System.Diagnostics.Stopwatch.StartNew();
        while(!t.IsCompleted&&sw.ElapsedMilliseconds<5000){Application.DoEvents();Thread.Sleep(5);}
        if(!t.IsCompleted)throw new TimeoutException("H52 UI task did not finish");
        t.GetAwaiter().GetResult();Application.DoEvents();
       }
       var svc=form.BrowserTestServicesForTest;
       string[] seen=null;
       svc.InjectHandler=(ids,q,f,ct)=>{seen=ids;return Task.FromResult(new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_APPLIED",AppliedBrowserIds=Array.Empty<string>()});};
       PumpH52(form.BrowserInjectTargetsForTestAsync(new[]{"chrome"}));
       string noChange=form.BrowserInjectFeedbackForTest;
       Check(seen!=null&&seen.SequenceEqual(new[]{"chrome"})&&
             !form.BrowserInjectFeedbackErrorForTest&&form.BrowserInjectFeedbackNeutralForTest&&
             form.BrowserInjectNoteTextForTest==noChange&&form.BrowserInjectFeedbackColorForTest==Theme.Muted&&
             (en?noChange.Contains("No changes were needed")&&noChange.Contains("Google Chrome")&&noChange.Contains("Check DNS")&&!noChange.Contains("Policy written for")
                :noChange.Contains("Изменений не потребовалось")&&noChange.Contains("Google Chrome")&&noChange.Contains("Проверьте DNS")&&!noChange.Contains("Политика записана")),
        "H52 en="+en+": Ok=true with empty AppliedBrowserIds is shown as no changes, not as a write");

       svc.InjectHandler=(ids,q,f,ct)=>{seen=ids;return Task.FromResult(new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_APPLIED",AppliedBrowserIds=new[]{"chrome"}});};
       PumpH52(form.BrowserInjectTargetsForTestAsync(new[]{"chrome"}));
       string full=form.BrowserInjectFeedbackForTest;
       Check(seen!=null&&seen.SequenceEqual(new[]{"chrome"})&&
             !form.BrowserInjectFeedbackErrorForTest&&!form.BrowserInjectFeedbackNeutralForTest&&
             form.BrowserInjectNoteTextForTest==full&&form.BrowserInjectFeedbackColorForTest==Theme.Green&&
             (en?full.Contains("Policy written for: Google Chrome")&&full.Contains("Check DNS")
                :full.Contains("Политика записана для: Google Chrome")&&full.Contains("Проверьте DNS")),
        "H52 en="+en+": full write names the actual changed browser and next action");

       svc.InjectHandler=(ids,q,f,ct)=>{seen=ids;return Task.FromResult(new BrowserInjectResult{Ok=false,Code="BROWSER_INJECT_CLOSE_REQUIRED",Detail="Opera started before write",AppliedBrowserIds=new[]{"chrome"},CloseRequiredBrowserIds=new[]{"opera"}});};
       PumpH52(form.BrowserInjectTargetsForTestAsync(h52Targets));
       string part=form.BrowserInjectFeedbackForTest;
       Check(seen!=null&&seen.SequenceEqual(h52Targets)&&
             form.BrowserInjectFeedbackErrorForTest&&!form.BrowserInjectFeedbackNeutralForTest&&
             form.BrowserInjectNoteTextForTest==part&&form.BrowserInjectFeedbackColorForTest==Theme.Amber&&
             (en?part.Contains("Partially configured")&&part.Contains("Changed: Google Chrome")&&part.Contains("Still to configure: Opera")&&part.Contains("Close Opera")&&part.Contains("Roll back policy")
                :part.Contains("Настроено частично")&&part.Contains("Изменено: Google Chrome")&&part.Contains("Осталось настроить: Opera")&&part.Contains("Закройте Opera")&&part.Contains("Откатить политику")),
        "H52 en="+en+": failure after machine phase names applied Chrome, remaining Opera and next actions");

       var rs=MainForm.FormatBrowserInjectFeedback(new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_RESTART_REQUIRED",AppliedBrowserIds=new[]{"chrome","edge"},RequiresRestart=true,RestartRequiredBrowserIds=new[]{"edge"}},new[]{"chrome","edge"},en);
       Check(!rs.Error&&!rs.Neutral&&rs.Text.Contains("Google Chrome")&&rs.Text.Contains("Microsoft Edge")&&
             (en?rs.Text.Contains("Restart: Microsoft Edge")&&rs.Text.Contains("Check DNS"):rs.Text.Contains("Перезапустите: Microsoft Edge")&&rs.Text.Contains("проверьте DNS")),
        "H52 en="+en+": restart success names written browsers and restart target");
       form.Close();
      }
     }finally{L.En=prevEnH52;}
    }

    // H52 (direct): ApplyMachinePolicies repeat-apply reports BROWSER_INJECT_NO_CHANGES with 0 writes;
    // ParseEngineInjectResult forwards CloseRequiredBrowserIds/ForeignConflictBrowserIds/BROWSER_INJECT_NO_CHANGES.
    // Note: BrowserPolicyInjector.ExecuteInjectAsync instantiates LiveBrowserEnv/LiveBrowserPolicyStore directly (no DI seam),
    // so multi-phase partial aggregation is verified via ParseEngineInjectResult + MainForm.FormatBrowserInjectFeedback.
    {
     string chExe=@"C:\Program Files\Google\Chrome\Application\chrome.exe";
     var chInfo=new BrowserInfo{Id="chrome",Name="Google Chrome",Exe=chExe,Family=BrowserFamily.Chromium,SettingsUrl="chrome://settings/security",SupportsRegistryPolicy=true};
     var repStore=new MemoryBrowserPolicyStore();
     var firstCh=BrowserPolicyInjector.ApplyMachinePolicies(new[]{chInfo},repStore.ToBrowserEnv(chExe),repStore);
     int wAfterFirstCh=repStore.WriteCount;
     var secondCh=BrowserPolicyInjector.ApplyMachinePolicies(new[]{chInfo},repStore.ToBrowserEnv(chExe),repStore);
     Check(firstCh.Ok&&firstCh.Code=="BROWSER_INJECT_APPLIED"&&
           secondCh.Ok&&secondCh.IsNoChangeSuccess&&secondCh.Code=="BROWSER_INJECT_NO_CHANGES"&&
           secondCh.AppliedBrowserIds.Length==0&&repStore.WriteCount==wAfterFirstCh,
      "H52: direct ApplyMachinePolicies repeat-apply (Chromium HKLM) returns BROWSER_INJECT_NO_CHANGES with 0 writes");

     string zExe=@"C:\Program Files\Zen Browser\zen.exe";
     var zInfo=new BrowserInfo{Id="zen",Name="Zen Browser",Exe=zExe,Family=BrowserFamily.Firefox,SettingsUrl="about:preferences#privacy",SupportsPoliciesJson=true};
     var zRepStore=new MemoryBrowserPolicyStore();
     var firstZ=BrowserPolicyInjector.ApplyMachinePolicies(new[]{zInfo},new MemoryBrowserEnv(),zRepStore,new BrowserInjectOptions{FirefoxSplitMode=true});
     int wAfterFirstZ=zRepStore.WriteCount;
     var secondZ=BrowserPolicyInjector.ApplyMachinePolicies(new[]{zInfo},new MemoryBrowserEnv(),zRepStore,new BrowserInjectOptions{FirefoxSplitMode=true});
     Check(firstZ.Ok&&secondZ.Ok&&secondZ.IsNoChangeSuccess&&secondZ.Code=="BROWSER_INJECT_NO_CHANGES"&&
           secondZ.AppliedBrowserIds.Length==0&&zRepStore.WriteCount==wAfterFirstZ,
      "H52: direct ApplyMachinePolicies repeat-apply (Gecko policies.json) returns BROWSER_INJECT_NO_CHANGES with 0 writes");

     string noChgJson="{\"Code\":\"BROWSER_INJECT_NO_CHANGES\",\"Detail\":\"already matches\",\"AppliedBrowserIds\":[],\"RestartRequiredBrowserIds\":[]}";
     var parsedNoChg=BrowserPolicyInjector.ParseEngineInjectResult(0,noChgJson,"BROWSER_INJECT_APPLIED");
     Check(parsedNoChg.Ok&&parsedNoChg.IsNoChangeSuccess&&parsedNoChg.Code=="BROWSER_INJECT_NO_CHANGES"&&parsedNoChg.AppliedBrowserIds.Length==0,
      "H52: ParseEngineInjectResult accepts BROWSER_INJECT_NO_CHANGES for BROWSER_INJECT_APPLIED");

     string partialJson="{\"Code\":\"BROWSER_INJECT_CLOSE_REQUIRED\",\"Detail\":\"opera open\",\"RequiresRestart\":true,\"AppliedBrowserIds\":[\"chrome\"],\"RestartRequiredBrowserIds\":[\"chrome\"],\"CloseRequiredBrowserIds\":[\"opera\"],\"ForeignConflictBrowserIds\":[\"edge\"]}";
     var parsedPartial=BrowserPolicyInjector.ParseEngineInjectResult(1,partialJson,"BROWSER_INJECT_APPLIED");
     Check(!parsedPartial.Ok&&parsedPartial.IsPartial&&parsedPartial.Code=="BROWSER_INJECT_CLOSE_REQUIRED"&&
           parsedPartial.RequiresRestart&&
           parsedPartial.AppliedBrowserIds.SequenceEqual(new[]{"chrome"})&&
           parsedPartial.RestartRequiredBrowserIds.SequenceEqual(new[]{"chrome"})&&
           parsedPartial.CloseRequiredBrowserIds.SequenceEqual(new[]{"opera"})&&
           parsedPartial.ForeignConflictBrowserIds.SequenceEqual(new[]{"edge"}),
      "H52: ParseEngineInjectResult forwards Applied, RestartRequired, CloseRequired, and ForeignConflict browser IDs");
     var partFmt=MainForm.FormatBrowserInjectFeedback(parsedPartial,new[]{"chrome","opera"},english:true);
     Check(partFmt.Error&&!partFmt.Neutral&&partFmt.Text.Contains("Google Chrome")&&partFmt.Text.Contains("Opera"),
      "H52: parsed partial receipt with Applied+CloseRequired renders both applied and remaining browsers");
    }

    // H53: early Failure(...) rollback branches persist already-rolled-back entries and retain drifted/pending entries
    // (BrowserPolicyInjector.cs:1309-1315 registry pending, :1355-1371 policies.json unreadable & pending).
    {
     string chExe=@"C:\Program Files\Google\Chrome\Application\chrome.exe";
     var chInfo=new BrowserInfo{Id="chrome",Name="Google Chrome",Exe=chExe,Family=BrowserFamily.Chromium,SettingsUrl="chrome://settings/security",SupportsRegistryPolicy=true};

     // Branch A: registry pending on entry[2] after entry[0] drifted (kept in keepReg) and entry[1] rolled back (dropped).
     var regEarly=new MemoryBrowserPolicyStore();
     var regInj=BrowserPolicyInjector.ApplyMachinePolicies(new[]{chInfo},regEarly.ToBrowserEnv(chExe),regEarly,new BrowserInjectOptions{QuicCompat=true});
     var regBk=BrowserPolicyInjector.ReadMachineBackup(regEarly);
     Check(regInj.Ok&&regBk!=null&&regBk.RegistryEntries.Count>=3,"H53: QuicCompat fixture seeds >=3 registry backup entries");
     var driftedE=regBk.RegistryEntries[0];
     var rolledE=regBk.RegistryEntries[1];
     var pendingE=regBk.RegistryEntries[2];
     regEarly.SetReg(true,driftedE.SubKey,driftedE.ValueName,"user-manual-override",driftedE.ValueKind);
     pendingE.PendingValue=pendingE.AppliedValue;
     regEarly.SetFile(regEarly.MachineBackupPath,JsonSerializer.Serialize(regBk));
     var regRb=BrowserPolicyInjector.RollbackMachinePolicies(regEarly);
     var regBkAfter=BrowserPolicyInjector.ReadMachineBackup(regEarly);
     Check(!regRb.Ok&&regRb.Detail!=null&&regRb.Detail.Contains("Pending")&&regBkAfter!=null&&
           regBkAfter.RegistryEntries.Any(e=>e.ValueName==driftedE.ValueName)&&
           !regBkAfter.RegistryEntries.Any(e=>e.ValueName==rolledE.ValueName)&&
           !regEarly.TryGetRegValue(true,rolledE.SubKey,rolledE.ValueName,out _,out _)&&
           regBkAfter.RegistryEntries.Any(e=>e.ValueName==pendingE.ValueName)&&
           regBkAfter.RegistryEntries.Count==regBk.RegistryEntries.Count-1,
      "H53: registry early Pending rollback drops already-rolled-back entry while retaining drifted and pending entries");

     // Branch B: policies.json ReadFileBytes returns null after Chrome registry rolled back (backupChanged=true).
     string zExe=@"C:\Program Files\Zen Browser\zen.exe";
     string zPol=@"C:\Program Files\Zen Browser\distribution\policies.json";
     var zInfo=new BrowserInfo{Id="zen",Name="Zen Browser",Exe=zExe,Family=BrowserFamily.Firefox,SettingsUrl="about:preferences#privacy",SupportsPoliciesJson=true};
     var jsonNullStore=new MemoryBrowserPolicyStore();
     var jnInj=BrowserPolicyInjector.ApplyMachinePolicies(new[]{chInfo,zInfo},jsonNullStore.ToBrowserEnv(chExe,zExe),jsonNullStore,new BrowserInjectOptions{FirefoxSplitMode=true});
     jsonNullStore.NullReadPath=zPol;
     var jnRb=BrowserPolicyInjector.RollbackMachinePolicies(jsonNullStore);
     var jnBkAfter=BrowserPolicyInjector.ReadMachineBackup(jsonNullStore);
     Check(jnInj.Ok&&!jnRb.Ok&&jnRb.Detail!=null&&jnRb.Detail.Contains("disappeared")&&jnBkAfter!=null&&
           jnBkAfter.RegistryEntries.Count==0&&jnBkAfter.PoliciesJsonEntries.Count==1&&
           jnBkAfter.PoliciesJsonEntries[0].Path==zPol,
      "H53: policies.json unreadable early rollback persists rolled-back registry entries and retains pending JSON entry");

     // Branch C: policies.json PendingSha256 match after Chrome registry rolled back (backupChanged=true).
     var jsonPendStore=new MemoryBrowserPolicyStore();
     var jpInj=BrowserPolicyInjector.ApplyMachinePolicies(new[]{chInfo,zInfo},jsonPendStore.ToBrowserEnv(chExe,zExe),jsonPendStore,new BrowserInjectOptions{FirefoxSplitMode=true});
     var jpBk=BrowserPolicyInjector.ReadMachineBackup(jsonPendStore);
     jpBk.PoliciesJsonEntries[0].PendingSha256=jpBk.PoliciesJsonEntries[0].PostimageSha256;
     jsonPendStore.SetFile(jsonPendStore.MachineBackupPath,JsonSerializer.Serialize(jpBk));
     var jpRb=BrowserPolicyInjector.RollbackMachinePolicies(jsonPendStore);
     var jpBkAfter=BrowserPolicyInjector.ReadMachineBackup(jsonPendStore);
     Check(jpInj.Ok&&!jpRb.Ok&&jpRb.Detail!=null&&jpRb.Detail.Contains("Pending browser file")&&jpBkAfter!=null&&
           jpBkAfter.RegistryEntries.Count==0&&jpBkAfter.PoliciesJsonEntries.Count==1&&
           jsonPendStore.FileExists(zPol),
      "H53: policies.json PendingSha256 early rollback persists rolled-back registry entries and retains pending JSON entry");
    }
   }
  }
 }
}
