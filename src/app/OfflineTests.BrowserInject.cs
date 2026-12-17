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
   public byte[] ReadFileBytes(string path,int maxBytes)=>Files.TryGetValue(path,out var b)?(byte[])b.Clone():null;
   public void WriteFileBytesAtomic(string path,byte[] content,bool protectMachineAcl=false){
    Files[path]=(byte[])content.Clone();WriteCount++;
    string dir=Path.GetDirectoryName(path);
    while(!string.IsNullOrEmpty(dir)){Dirs.Add(dir);string p=Path.GetDirectoryName(dir);if(p==dir)break;dir=p;}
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
    var afterEnv=store.ToBrowserEnv(gxExe);
    var vAfter=BrowserCatalog.Evaluate(opGx,afterEnv);
    Check(vAfter.Status==BypassStatus.Follows&&vAfter.Code=="USER_OFF",
     "1.2.4 browser: Opera GX evaluates as Follows (USER_OFF) after Local State inject");
    var rbRes=BrowserPolicyInjector.RollbackOperaLocalState(store);
    Check(rbRes.Ok&&rbRes.Code=="BROWSER_INJECT_ROLLED_BACK"&&!store.FileExists(store.UserBackupPath),
     "1.2.4 BO-04: Opera Local State rolled back cleanly and backup removed");
    var vBack=BrowserCatalog.Evaluate(opGx,store.ToBrowserEnv(gxExe));
    Check(vBack.Status==BypassStatus.Bypasses&&vBack.Code=="USER_ON",
     "1.2.4 BO-04: Opera GX original mode='secure' restored faithfully");

    // Opera drift after inject: user changes mode to "automatic" -> rollback preserves user's manual change
    BrowserPolicyInjector.ApplyOperaLocalState(opGx,store);
    store.SetFile(gxLs,"{\"dns_over_https\":{\"mode\":\"automatic\"}}");
    var driftRb=BrowserPolicyInjector.RollbackOperaLocalState(store);
    Check(driftRb.Ok&&driftRb.DriftedKeysRetained.Length==1&&Encoding.UTF8.GetString(store.Files[gxLs]).Contains("\"automatic\""),
     "1.2.4 BO-04: Opera rollback preserves manual user drift instead of overwriting");
   }

   // 3. Edge Secure Network & Yandex Browser (Full=true, policy, SettingsUrl, DNSCrypt)
   {
    var edge=Browser("edge");
    var edgeAvail=new MemoryBrowserEnv()
     .SetText(new MemoryBrowserEnv().LocalAppData+@"\Microsoft\Edge\User Data\Local State","{\"browser\":{}}")
     .SetText(new MemoryBrowserEnv().LocalAppData+@"\Microsoft\Edge\User Data\Default\Preferences","{\"secure_network\":{\"available\":true,\"enabled\":false}}");
    Check(BrowserCatalog.Evaluate(edge,edgeAvail).Status==BypassStatus.Follows&&!BrowserCatalog.Evaluate(edge,edgeAvail).BuiltInVpnActive,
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
     "1.2.4 browser: Chrome basic Registry Inject applies dynamically without restart");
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
    var drRb=BrowserPolicyInjector.RollbackMachinePolicies(driftStore);
    Check(drRb.Ok&&drRb.DriftedKeysRetained.Length==1
     &&driftStore.TryGetRegValue(true,ChromePolicyKey,"DnsOverHttpsMode",out var driftedVal,out _)&&Convert.ToString(driftedVal)=="automatic"
     &&!driftStore.TryGetRegValue(true,ChromePolicyKey,"BuiltInDnsClientEnabled",out _,out _),
     "1.2.4 BO-04: Manual drift on DnsOverHttpsMode preserved on rollback while unedited BuiltInDnsClientEnabled is cleanly removed");

    // Optional QUIC/ECH compat mode
    var quicStore=new MemoryBrowserPolicyStore();quicStore.RunningProcesses.Add("chrome");
    var qRes=BrowserPolicyInjector.ApplyMachinePolicies(new[]{chrome},quicStore.ToBrowserEnv(ChromeExe),quicStore,new BrowserInjectOptions{QuicCompat=true});
    Check(qRes.Ok&&qRes.Code=="BROWSER_INJECT_RESTART_REQUIRED"
     &&quicStore.TryGetRegValue(true,ChromePolicyKey,"QuicAllowed",out var qa,out _)&&Convert.ToInt32(qa)==0
     &&quicStore.TryGetRegValue(true,ChromePolicyKey,"EncryptedClientHelloEnabled",out var ech,out _)&&Convert.ToInt32(ech)==0,
     "1.2.4 browser: QuicCompat writes QuicAllowed=0 and EncryptedClientHelloEnabled=0 and flags restart");
    BrowserPolicyInjector.RollbackMachinePolicies(quicStore);
    Check(!quicStore.RegKeyExists(true,ChromePolicyKey),"1.2.4 BO-04: QuicCompat rollback cleans all 4 values and empty key");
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
     Check(!vBraveDisc.BuiltInVpnActive&&vBraveDisc.Status==BypassStatus.Follows,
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
   }
  }
 }
}
