using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace AGDNS {
 // Does a browser take its DNS from Windows (and so go through the bridge for "All Google") or does it bring its own secure DNS (DoH) or built-in VPN and skip the
 // bridge's rules? Read-only inspection: registry policies, browser Local State / Preferences / policies.json / prefs.js / user.js.
 // Sources: Chrome/Edge/Brave/Yandex enterprise policy docs (DnsOverHttpsMode, DnsOverHttpsTemplates, BuiltInDnsClientEnabled), Mozilla policy templates
 // (DNSOverHTTPS, Preferences, CityHash64 install hash), Opera Local State (dns_over_https.opera.custom_servers, freedom.proxy_switcher.enabled).
 public enum BrowserFamily{Chromium,Firefox,Other}
 public enum BypassStatus{Follows,Bypasses,Unknown}

 public sealed class BrowserInfo {
  public string Id,Name,Exe,SettingsUrl;
  public BrowserFamily Family;
  public bool IsDefault;
  public string InstallHash;
  public string PolicyKey;
  public bool SupportsRegistryPolicy;
  public bool SupportsPoliciesJson;
  public bool SupportsLocalStatePatch;
 }

 public sealed class BrowserVerdict {
  public BypassStatus Status;
  public string Code;       // POLICY_ON, POLICY_OFF, POLICY_EXCLUDED_DOMAINS, USER_ON, USER_OFF, USER_EXCLUDED_DOMAINS, USER_VPN_ON, USER_ROLLOUT_ON, NO_CUSTOM_DNS, ...
  public bool ByPolicy;     // the setting comes from a policy, so the browser's own settings page cannot change it
  public bool? BuiltInDnsClientEnabled;
  public bool BuiltInVpnActive;
  public string BuiltInVpnName;
  public bool ExcludedDomainsCoverGoogle;
  public string PolicySource;
 }

 // The places the check reads from. Live = this computer; a memory one stands in for tests and for the window's smoke renders.
 public interface IBrowserEnv {
  string RegString(bool machine,string subKey,string name);   // null when the key or value is missing; name null = the default value
  int? RegDword(bool machine,string subKey,string name);
  string[] RegSubKeys(bool machine,string subKey);
  string ReadText(string path);                               // null when the file is missing or cannot be read
  bool FileExists(string path);
  string Dir(string which);                                   // LocalAppData, AppData
  string[] RegValueNames(bool machine,string subKey)=>Array.Empty<string>();
  string[] ListDirs(string path,string pattern)=>Array.Empty<string>();
 }

 public sealed class LiveBrowserEnv:IBrowserEnv {
  static IEnumerable<RegistryKey> Open(bool machine,string subKey) {
   if(machine){
    foreach(var view in new[]{RegistryView.Registry64,RegistryView.Registry32}){
     RegistryKey k=null;
     try{using var baseKey=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,view);k=baseKey.OpenSubKey(subKey,false);}catch{}
     if(k!=null)yield return k;
    }
   }else{
    RegistryKey k=null;try{k=Registry.CurrentUser.OpenSubKey(subKey,false);}catch{}
    if(k!=null)yield return k;
   }
  }
  public string RegString(bool machine,string subKey,string name) {
   foreach(var k in Open(machine,subKey))using(k){try{object v=k.GetValue(name);if(v is string s)return s;if(v is string[] arr)return string.Join("\n",arr);}catch{}}
   return null;
  }
  public int? RegDword(bool machine,string subKey,string name) {
   foreach(var k in Open(machine,subKey))using(k){try{if(k.GetValue(name) is int v)return v;}catch{}}
   return null;
  }
  public string[] RegSubKeys(bool machine,string subKey) {
   var all=new List<string>();
   foreach(var k in Open(machine,subKey))using(k){try{all.AddRange(k.GetSubKeyNames());}catch{}}
   return all.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
  }
  public string[] RegValueNames(bool machine,string subKey) {
   var all=new List<string>();
   foreach(var k in Open(machine,subKey))using(k){try{all.AddRange(k.GetValueNames());}catch{}}
   return all.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
  }
  public string ReadText(string path) {
   try{
    var fi=new FileInfo(path);if(!fi.Exists||fi.Length>16*1024*1024)return null;
    using(var fs=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))using(var sr=new StreamReader(fs,new UTF8Encoding(false),true))return sr.ReadToEnd();
   }catch{return null;}
  }
  public bool FileExists(string path){try{return File.Exists(path);}catch{return false;}}
  public string Dir(string which)=>which=="AppData"?Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData):Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
  public string[] ListDirs(string path,string pattern){try{return Directory.Exists(path)?Directory.GetDirectories(path,pattern):Array.Empty<string>();}catch{return Array.Empty<string>();}}
 }

 public static class BrowserCatalog {
  internal sealed class Known {
   public string Id,Name,Exe,Policy,PolicyRoot,Url,FirefoxRoot;
   public BrowserFamily Family;
   public string[] LocalState;
   public string[] PreferencesPaths;
   public bool Roaming;
   public string PathHint;       // when set, the exe counts as this browser only if its path contains this text
   public string[] PathExcludes; // when set, the exe does NOT match if its path contains any of these substrings
   public bool Full;             // policy and settings names confirmed for this browser; false = only a found value is trusted, "nothing found" stays unknown
   public bool SupportsRegistryPolicy;
   public bool SupportsPoliciesJson;
   public bool SupportsLocalStatePatch;
   public bool IsMsixArc;
  }

  // Order here defines display priority after the user's default browser (Chrome, Edge, Firefox, Opera, Opera GX, Brave, Yandex, then extended browsers).
  internal static readonly Known[] List={
   new Known{Id="chrome",Name="Google Chrome",Exe="chrome.exe",PathExcludes=new[]{@"\Chromium\"},Family=BrowserFamily.Chromium,LocalState=new[]{@"Google\Chrome\User Data\Local State"},Policy=@"SOFTWARE\Policies\Google\Chrome",PolicyRoot=@"SOFTWARE\Policies\Google\Chrome",Url="chrome://settings/security",Full=true,SupportsRegistryPolicy=true},
   new Known{Id="edge",Name="Microsoft Edge",Exe="msedge.exe",Family=BrowserFamily.Chromium,LocalState=new[]{@"Microsoft\Edge\User Data\Local State"},PreferencesPaths=new[]{@"Microsoft\Edge\User Data\Default\Preferences"},Policy=@"SOFTWARE\Policies\Microsoft\Edge",PolicyRoot=@"SOFTWARE\Policies\Microsoft\Edge",Url="edge://settings/privacy/security",Full=true,SupportsRegistryPolicy=true},
   new Known{Id="firefox",Name="Mozilla Firefox",Exe="firefox.exe",Family=BrowserFamily.Firefox,Policy=@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS",PolicyRoot=@"SOFTWARE\Policies\Mozilla\Firefox",Url="about:preferences#privacy",FirefoxRoot=@"Mozilla\Firefox",Full=true,SupportsRegistryPolicy=true,SupportsPoliciesJson=true},
   new Known{Id="opera",Name="Opera",Exe="opera.exe",PathExcludes=new[]{"Opera GX","Opera Air"},Family=BrowserFamily.Chromium,LocalState=new[]{@"Opera Software\Opera Stable\Local State"},PreferencesPaths=new[]{@"Opera Software\Opera Stable\Preferences"},Roaming=true,Url="opera://settings/?search=dns",Full=true,SupportsLocalStatePatch=true},
   new Known{Id="opera-gx",Name="Opera GX",Exe="opera.exe",PathHint="Opera GX",Family=BrowserFamily.Chromium,LocalState=new[]{@"Opera Software\Opera GX Stable\Local State"},PreferencesPaths=new[]{@"Opera Software\Opera GX Stable\Preferences"},Roaming=true,Url="opera://settings/?search=dns",Full=true,SupportsLocalStatePatch=true},
   new Known{Id="opera-air",Name="Opera Air",Exe="opera.exe",PathHint="Opera Air",Family=BrowserFamily.Chromium,LocalState=new[]{@"Opera Software\Opera Air Stable\Local State"},PreferencesPaths=new[]{@"Opera Software\Opera Air Stable\Preferences"},Roaming=true,Url="opera://settings/?search=dns",Full=true,SupportsLocalStatePatch=true},
   new Known{Id="brave",Name="Brave",Exe="brave.exe",Family=BrowserFamily.Chromium,LocalState=new[]{@"BraveSoftware\Brave-Browser\User Data\Local State"},PreferencesPaths=new[]{@"BraveSoftware\Brave-Browser\User Data\Default\Preferences"},Policy=@"SOFTWARE\Policies\BraveSoftware\Brave",PolicyRoot=@"SOFTWARE\Policies\BraveSoftware\Brave",Url="brave://settings/security",Full=true,SupportsRegistryPolicy=true},
   new Known{Id="yandex",Name="Yandex Browser",Exe="browser.exe",PathHint=@"\Yandex\",Family=BrowserFamily.Chromium,LocalState=new[]{@"Yandex\YandexBrowser\User Data\Local State"},PreferencesPaths=new[]{@"Yandex\YandexBrowser\User Data\Default\Preferences"},Policy=@"SOFTWARE\Policies\YandexBrowser",PolicyRoot=@"SOFTWARE\Policies\YandexBrowser",Url="browser://settings/security",Full=true,SupportsRegistryPolicy=true},
   new Known{Id="vivaldi",Name="Vivaldi",Exe="vivaldi.exe",Family=BrowserFamily.Chromium,LocalState=new[]{@"Vivaldi\User Data\Local State"},Policy=@"SOFTWARE\Policies\Vivaldi",PolicyRoot=@"SOFTWARE\Policies\Vivaldi",Url="vivaldi://settings/privacy/",Full=false,SupportsRegistryPolicy=true},
   new Known{Id="waterfox",Name="Waterfox",Exe="waterfox.exe",Family=BrowserFamily.Firefox,Url="about:preferences#privacy",FirefoxRoot="Waterfox",SupportsPoliciesJson=true},
   new Known{Id="zen",Name="Zen Browser",Exe="zen.exe",Family=BrowserFamily.Firefox,Url="about:preferences#privacy",FirefoxRoot="zen",SupportsPoliciesJson=true},
   new Known{Id="librewolf",Name="LibreWolf",Exe="librewolf.exe",Family=BrowserFamily.Firefox,Url="about:preferences#privacy",FirefoxRoot="librewolf",SupportsPoliciesJson=true},
   new Known{Id="floorp",Name="Floorp",Exe="floorp.exe",Family=BrowserFamily.Firefox,Policy=@"SOFTWARE\Policies\Mozilla\Floorp\DNSOverHTTPS",PolicyRoot=@"SOFTWARE\Policies\Mozilla\Floorp",Url="about:preferences#privacy",FirefoxRoot="Floorp",SupportsRegistryPolicy=true,SupportsPoliciesJson=true},
   new Known{Id="thorium",Name="Thorium",Exe="thorium.exe",Family=BrowserFamily.Chromium,LocalState=new[]{@"Thorium\User Data\Local State"},Policy=@"SOFTWARE\Policies\Chromium",PolicyRoot=@"SOFTWARE\Policies\Chromium",Url="chrome://settings/security",Full=false,SupportsRegistryPolicy=true},
   new Known{Id="chromium",Name="Chromium",Exe="chrome.exe",PathHint=@"\Chromium\",Family=BrowserFamily.Chromium,LocalState=new[]{@"Chromium\User Data\Local State"},Policy=@"SOFTWARE\Policies\Chromium",PolicyRoot=@"SOFTWARE\Policies\Chromium",Url="chrome://settings/security",Full=false,SupportsRegistryPolicy=true},
   new Known{Id="arc",Name="Arc",Exe="Arc.exe",Family=BrowserFamily.Chromium,LocalState=new[]{@"Arc\User Data\Local State"},Url="arc://settings/security",Full=false,IsMsixArc=true},
  };

  public const string OtherId="other";
  public static string NameOf(string id){
   if(string.IsNullOrEmpty(id))return L.T("Не выбран");
   if(id==OtherId)return L.T("Другой / не знаю");
   if(id=="firefox-dev")return "Firefox Developer Edition";
   if(id=="firefox-nightly")return "Firefox Nightly";
   if(id=="firefox-esr")return "Firefox ESR";
   if(id.StartsWith("firefox-",StringComparison.OrdinalIgnoreCase))return "Mozilla Firefox";
   return List.FirstOrDefault(k=>string.Equals(k.Id,id,StringComparison.OrdinalIgnoreCase))?.Name??(id.StartsWith("exe:")?id.Substring(4):id);
  }

  internal static Known FindKnownById(string id) {
   if(string.IsNullOrEmpty(id))return null;
   var exact=List.FirstOrDefault(k=>string.Equals(k.Id,id,StringComparison.OrdinalIgnoreCase));
   if(exact!=null)return exact;
   if(id.StartsWith("firefox-",StringComparison.OrdinalIgnoreCase))return List.FirstOrDefault(k=>k.Id=="firefox");
   return null;
  }

  internal static Known ByExe(string exePath){
   string f=Path.GetFileName(exePath??"");
   if(string.IsNullOrEmpty(f))return null;
   // Check entries with a specific PathHint first (e.g. Opera GX before Opera, Chromium before Chrome, Yandex browser.exe).
   foreach(var k in List.OrderByDescending(x=>x.PathHint!=null?1:0)){
    if(!string.Equals(k.Exe,f,StringComparison.OrdinalIgnoreCase))continue;
    if(k.PathHint!=null&&(exePath??"").IndexOf(k.PathHint,StringComparison.OrdinalIgnoreCase)<0)continue;
    if(k.PathExcludes!=null&&k.PathExcludes.Any(ex=>(exePath??"").IndexOf(ex,StringComparison.OrdinalIgnoreCase)>=0))continue;
    return k;
   }
   return null;
  }

  // The path of the program in a registry command line: "C:\x\a.exe" --arg  |  C:\x\a.exe  |  C:\x y\a.exe -flag
  public static string ExeOfCommand(string cmd) {
   if(string.IsNullOrWhiteSpace(cmd))return null;
   cmd=Environment.ExpandEnvironmentVariables(cmd.Trim());
   if(cmd.StartsWith("\"")){int q=cmd.IndexOf('"',1);return q>1?cmd.Substring(1,q-1):null;}
   int e=cmd.IndexOf(".exe",StringComparison.OrdinalIgnoreCase);
   return e>0?cmd.Substring(0,e+4):null;
  }

  // CityHash64 v1.0.0 — matches Mozilla's toolkit/xre/Common.cpp GetInstallHash() (UTF-16-LE install directory, uppercase hex).
  // Verified against real Firefox hashes: "C:\Program Files\Mozilla Firefox" -> 308046B0AF4A39CB,
  // "C:\Program Files\Firefox Developer Edition" -> CA9422711AE1A81C.
  public static string MozillaInstallHash(string installDir) {
   if(string.IsNullOrWhiteSpace(installDir))return null;
   string clean=installDir.Trim().TrimEnd('\\','/');
   if(clean.Length==0)return null;
   byte[] bytes=Encoding.Unicode.GetBytes(clean);
   ulong h=CityHash64V100(bytes);
   return h.ToString("X");
  }

  const ulong K0=0xc3a5c85c97cb3127UL,K1=0xb492b66fbe98f273UL,K2=0x9ae16a3b2f90404fUL,K3=0xc949d7c7509e6557UL;
  static ulong Fetch64(byte[] b,int off)=>BitConverter.ToUInt64(b,off);
  static uint Fetch32(byte[] b,int off)=>BitConverter.ToUInt32(b,off);
  static ulong Rotate(ulong val,int shift)=>shift==0?val:(val>>shift)|(val<<(64-shift));
  static ulong ShiftMix(ulong val)=>val^(val>>47);
  static ulong HashLen16(ulong u,ulong v){
   const ulong kMul=0x9ddfea08eb382d69UL;
   ulong a=(u^v)*kMul;a^=(a>>47);
   ulong b=(v^a)*kMul;b^=(b>>47);
   return b*kMul;
  }
  static ulong HashLen0To16(byte[] b){
   int n=b.Length;
   if(n>8){ulong a=Fetch64(b,0),c=Fetch64(b,n-8);return HashLen16(a,Rotate(c+(ulong)n,n))^c;}
   if(n>=4){ulong a=Fetch32(b,0);return HashLen16((ulong)n+(a<<3),Fetch32(b,n-4));}
   if(n>0){
    uint a=b[0],bb=b[n>>1],c=b[n-1];
    uint y=a+(bb<<8),z=(uint)n+(c<<2);
    return ShiftMix(((ulong)y*K2)^((ulong)z*K3))*K2;
   }
   return K2;
  }
  static ulong HashLen17To32(byte[] b){
   int n=b.Length;
   ulong a=Fetch64(b,0)*K1,bb=Fetch64(b,8),c=Fetch64(b,n-8)*K2,d=Fetch64(b,n-16)*K0;
   return HashLen16(Rotate(a-bb,43)+Rotate(c,30)+d,a+Rotate(bb^K3,20)-c+(ulong)n);
  }
  static (ulong First,ulong Second) WeakHashLen32WithSeeds(ulong w,ulong x,ulong y,ulong z,ulong a,ulong b){
   a+=w;b=Rotate(b+a+z,21);ulong c=a;a+=x;a+=y;b+=Rotate(a,44);return (a+z,b+c);
  }
  static (ulong First,ulong Second) WeakHashLen32WithSeeds(byte[] b,int off,ulong a,ulong bb)=>
   WeakHashLen32WithSeeds(Fetch64(b,off),Fetch64(b,off+8),Fetch64(b,off+16),Fetch64(b,off+24),a,bb);
  static ulong HashLen33To64(byte[] b){
   int n=b.Length;
   ulong z=Fetch64(b,24),a=Fetch64(b,0)+((ulong)n+Fetch64(b,n-16))*K0;
   ulong bb=Rotate(a+z,52),c=Rotate(a,37);
   a+=Fetch64(b,8);c+=Rotate(a,7);a+=Fetch64(b,16);
   ulong vf=a+z,vs=bb+Rotate(a,31)+c;
   a=Fetch64(b,16)+Fetch64(b,n-32);z=Fetch64(b,n-8);
   bb=Rotate(a+z,52);c=Rotate(a,37);
   a+=Fetch64(b,n-24);c+=Rotate(a,7);a+=Fetch64(b,n-16);
   ulong wf=a+z,ws=bb+Rotate(a,31)+c;
   ulong r=ShiftMix((vf+ws)*K2+(wf+vs)*K0);
   return ShiftMix(r*K0+vs)*K2;
  }
  internal static ulong CityHash64V100(byte[] b){
   int n=b.Length;
   if(n<=32)return n<=16?HashLen0To16(b):HashLen17To32(b);
   if(n<=64)return HashLen33To64(b);
   ulong x=Fetch64(b,0);
   ulong y=Fetch64(b,n-16)^K1;
   ulong z=Fetch64(b,n-56)^K0;
   var v=WeakHashLen32WithSeeds(b,n-64,(ulong)n,y);
   var w=WeakHashLen32WithSeeds(b,n-32,(ulong)n*K1,K0);
   z+=ShiftMix(v.Second)*K1;
   x=Rotate(z+x,39)*K1;
   y=Rotate(y,33)*K1;
   int rem=(n-1)&~63,off=0;
   do{
    x=Rotate(x+y+v.First+Fetch64(b,off+16),37)*K1;
    y=Rotate(y+v.Second+Fetch64(b,off+48),42)*K1;
    x^=w.Second;
    y^=v.First;
    z=Rotate(z^w.First,33);
    v=WeakHashLen32WithSeeds(b,off,v.Second*K1,x+w.First);
    w=WeakHashLen32WithSeeds(b,off+32,z+w.Second,y);
    (z,x)=(x,z);
    off+=64;rem-=64;
   }while(rem!=0);
   return HashLen16(HashLen16(v.First,w.First)+ShiftMix(y)*K1+z,HashLen16(v.Second,w.Second)+x);
  }

  // Detect default HTTPS browser from HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice\ProgId.
  internal static (string ProgId,string Exe) ReadDefaultBrowser(IBrowserEnv env) {
   string progId=env.RegString(false,@"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice","ProgId");
   if(string.IsNullOrWhiteSpace(progId))return (null,null);
   string cmd=env.RegString(false,@"Software\Classes\"+progId+@"\shell\open\command",null)
    ??env.RegString(true,@"SOFTWARE\Classes\"+progId+@"\shell\open\command",null);
   return (progId,ExeOfCommand(cmd));
  }

  static bool ProgIdMatchesBrowser(string progId,BrowserInfo b) {
   if(string.IsNullOrWhiteSpace(progId)||b==null)return false;
   if(progId.StartsWith("ChromeHTML",StringComparison.OrdinalIgnoreCase))return b.Id=="chrome";
   if(progId.StartsWith("MSEdgeHTM",StringComparison.OrdinalIgnoreCase))return b.Id=="edge";
   if(progId.StartsWith("BraveHTML",StringComparison.OrdinalIgnoreCase))return b.Id=="brave";
   if(progId.StartsWith("YandexHTML",StringComparison.OrdinalIgnoreCase)||progId.StartsWith("YandexBrowser",StringComparison.OrdinalIgnoreCase))return b.Id=="yandex";
   if(progId.StartsWith("OperaGXStable",StringComparison.OrdinalIgnoreCase))return b.Id=="opera-gx";
   if(progId.StartsWith("OperaAirStable",StringComparison.OrdinalIgnoreCase))return b.Id=="opera-air";
   if(progId.StartsWith("OperaStable",StringComparison.OrdinalIgnoreCase))return b.Id=="opera";
   if(progId.StartsWith("VivaldiHTM",StringComparison.OrdinalIgnoreCase))return b.Id=="vivaldi";
   if(progId.StartsWith("FirefoxURL",StringComparison.OrdinalIgnoreCase)&&!string.IsNullOrEmpty(b.InstallHash)&&progId.IndexOf(b.InstallHash,StringComparison.OrdinalIgnoreCase)>=0)return true;
   if(progId.StartsWith("FirefoxURL",StringComparison.OrdinalIgnoreCase))return b.Id=="firefox";
   if(progId.StartsWith("ZenURL",StringComparison.OrdinalIgnoreCase))return b.Id=="zen";
   if(progId.StartsWith("WaterfoxURL",StringComparison.OrdinalIgnoreCase))return b.Id=="waterfox";
   if(progId.StartsWith("LibreWolfURL",StringComparison.OrdinalIgnoreCase))return b.Id=="librewolf";
   if(progId.StartsWith("FloorpURL",StringComparison.OrdinalIgnoreCase))return b.Id=="floorp";
   return false;
  }

  // Installed browsers, from Windows "Web browser" registrations, App Paths, and default UserChoice. Nothing is launched or changed.
  public static List<BrowserInfo> Detect(IBrowserEnv env) {
   var found=new List<BrowserInfo>();
   void Add(string exe,string displayName) {
    if(string.IsNullOrWhiteSpace(exe)||!env.FileExists(exe))return;
    string file=Path.GetFileName(exe);
    if(string.Equals(file,"iexplore.exe",StringComparison.OrdinalIgnoreCase))return;
    if(found.Any(b=>string.Equals(b.Exe,exe,StringComparison.OrdinalIgnoreCase)))return;
    var k=ByExe(exe);
    if(k!=null){
     string id=k.Id,name=k.Name;
     string hash=k.Family==BrowserFamily.Firefox?MozillaInstallHash(Path.GetDirectoryName(exe)):null;
     if(k.Id=="firefox"){
      // Preserve distinct Firefox channels / installs (Release, Developer Edition, Nightly, ESR, per-user).
      string hint=(exe+" "+(displayName??""));
      if(hint.IndexOf("Developer Edition",StringComparison.OrdinalIgnoreCase)>=0){id="firefox-dev";name="Firefox Developer Edition";}
      else if(hint.IndexOf("Nightly",StringComparison.OrdinalIgnoreCase)>=0){id="firefox-nightly";name="Firefox Nightly";}
      else if(hint.IndexOf("ESR",StringComparison.OrdinalIgnoreCase)>=0){id="firefox-esr";name="Firefox ESR";}
      if(found.Any(b=>string.Equals(b.Id,id,StringComparison.OrdinalIgnoreCase))){
       string shortHash=!string.IsNullOrEmpty(hash)?hash.Substring(0,Math.Min(8,hash.Length)).ToLowerInvariant():found.Count.ToString();
       id=id+"-"+shortHash;
       if(!string.IsNullOrWhiteSpace(displayName)&&!string.Equals(displayName,name,StringComparison.OrdinalIgnoreCase))name=displayName;
      }
     }else{
      if(found.Any(b=>string.Equals(b.Id,id,StringComparison.OrdinalIgnoreCase)))return;
     }
     found.Add(new BrowserInfo{
      Id=id,Name=name,Exe=exe,Family=k.Family,SettingsUrl=k.Url,InstallHash=hash,
      PolicyKey=k.PolicyRoot??k.Policy,SupportsRegistryPolicy=k.SupportsRegistryPolicy,
      SupportsPoliciesJson=k.SupportsPoliciesJson,SupportsLocalStatePatch=k.SupportsLocalStatePatch
     });
    }else{
     found.Add(new BrowserInfo{Id="exe:"+file.ToLowerInvariant(),Name=string.IsNullOrWhiteSpace(displayName)?Path.GetFileNameWithoutExtension(file):displayName,Exe=exe,Family=BrowserFamily.Other});
    }
   }
   foreach(bool machine in new[]{true,false})
    foreach(string name in env.RegSubKeys(machine,@"SOFTWARE\Clients\StartMenuInternet"))
     Add(ExeOfCommand(env.RegString(machine,@"SOFTWARE\Clients\StartMenuInternet\"+name+@"\shell\open\command",null)),env.RegString(machine,@"SOFTWARE\Clients\StartMenuInternet\"+name,null));
   foreach(string exeName in List.Select(k=>k.Exe).Distinct(StringComparer.OrdinalIgnoreCase))
    foreach(bool machine in new[]{true,false}){
     string p=env.RegString(machine,@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\"+exeName,null)?.Trim('"');
     if(!string.IsNullOrWhiteSpace(p))Add(p,ByExe(p)?.Name);
    }
   var def=ReadDefaultBrowser(env);
   if(!string.IsNullOrWhiteSpace(def.Exe))Add(def.Exe,null);
   if(!string.IsNullOrWhiteSpace(def.Exe)){
    var byPath=found.FirstOrDefault(b=>string.Equals(b.Exe,def.Exe,StringComparison.OrdinalIgnoreCase));
    if(byPath!=null)byPath.IsDefault=true;
   }
   if(!found.Any(b=>b.IsDefault)&&!string.IsNullOrWhiteSpace(def.ProgId)){
    var byProg=found.FirstOrDefault(b=>ProgIdMatchesBrowser(def.ProgId,b));
    if(byProg!=null)byProg.IsDefault=true;
   }
   int order(BrowserInfo b){
    string baseId=b.Id.StartsWith("firefox-",StringComparison.OrdinalIgnoreCase)?"firefox":b.Id;
    int i=Array.FindIndex(List,k=>string.Equals(k.Id,baseId,StringComparison.OrdinalIgnoreCase));
    return i<0?100:i;
   }
   return found.OrderByDescending(b=>b.IsDefault).ThenBy(order).ThenBy(b=>b.Name,StringComparer.OrdinalIgnoreCase).ToList();
  }

  // The verdict for one browser. "Bypasses" when the browser has its own secure DNS servers, built-in VPN, or active DoH rollout;
  // "Follows" when settings are confirmed to follow OS DNS (or Firefox excluded-domains cover all Google/AI domains); otherwise "Unknown".
  public static BrowserVerdict Evaluate(BrowserInfo b,IBrowserEnv env) {
   if(b==null||b.Family==BrowserFamily.Other)return V(BypassStatus.Unknown,"OTHER");
   var k=FindKnownById(b.Id);
   if(k==null)return V(BypassStatus.Unknown,"OTHER");
   try{return b.Family==BrowserFamily.Firefox?EvaluateFirefox(b,k,env):EvaluateChromium(b,k,env);}
   catch(Exception){return V(BypassStatus.Unknown,"NO_PROFILE");}
  }

  // The program that the settings button may start: a rooted path to an existing file whose name is that of a known browser.
  public static bool CanOpenSettings(BrowserInfo b,IBrowserEnv env)=>b!=null&&b.Family!=BrowserFamily.Other&&!string.IsNullOrEmpty(b.SettingsUrl)&&ByExe(b.Exe)!=null&&Path.IsPathRooted(b.Exe??"")&&env.FileExists(b.Exe);
  static BrowserVerdict V(BypassStatus s,string code,bool policy=false,bool? builtInDnsClientEnabled=null,bool vpnActive=false,string vpnName=null,bool excludedCoversGoogle=false,string policySource=null)=>
   new BrowserVerdict{Status=s,Code=code,ByPolicy=policy,BuiltInDnsClientEnabled=builtInDnsClientEnabled,BuiltInVpnActive=vpnActive,BuiltInVpnName=vpnName,ExcludedDomainsCoverGoogle=excludedCoversGoogle,PolicySource=policySource};

  // Chromium: the policy wins over the user's own setting. BuiltInDnsClientEnabled=0 does NOT disable DoH!
  // A built-in secure resolver is used when mode is "secure"/"custom" with servers, or "automatic" with servers given explicitly;
  // Without an explicit off setting a local file cannot prove how automatic upgrades behave on this installation.
  static BrowserVerdict Classify(string mode,string templates,bool policy,bool? builtInDnsClientEnabled=null,string policySource=null) {
   mode=(mode??"").Trim().ToLowerInvariant();bool servers=!string.IsNullOrWhiteSpace(templates);
   string src=policy?"POLICY":"USER";
   if(mode=="secure"||mode=="custom")return servers?V(BypassStatus.Bypasses,src+"_ON",policy,builtInDnsClientEnabled,policySource:policySource):V(BypassStatus.Unknown,"SECURE_NO_TEMPLATES",policy,builtInDnsClientEnabled,policySource:policySource);
   if(mode=="automatic"||(mode.Length==0&&servers))return servers?V(BypassStatus.Bypasses,src+"_ON",policy,builtInDnsClientEnabled,policySource:policySource):V(BypassStatus.Unknown,src+"_AUTOMATIC",policy,builtInDnsClientEnabled,policySource:policySource);
   if(mode=="off")return V(BypassStatus.Follows,src+"_OFF",policy,builtInDnsClientEnabled,policySource:policySource);
   return V(BypassStatus.Unknown,"DEFAULT_UNKNOWN",policy,builtInDnsClientEnabled,policySource:policySource);
  }

  static string ExtractOperaCustomServers(JsonElement dohObj) {
   if(!dohObj.TryGetProperty("opera",out var op)||op.ValueKind!=JsonValueKind.Object)return null;
   if(!op.TryGetProperty("custom_servers",out var cs))return null;
   if(cs.ValueKind==JsonValueKind.String)return cs.GetString();
   if(cs.ValueKind==JsonValueKind.Array){
    var list=new List<string>();
    foreach(var item in cs.EnumerateArray()){
     if(item.ValueKind==JsonValueKind.String&&!string.IsNullOrWhiteSpace(item.GetString()))list.Add(item.GetString().Trim());
     else if(item.ValueKind==JsonValueKind.Object){
      if(item.TryGetProperty("url",out var u)&&u.ValueKind==JsonValueKind.String&&!string.IsNullOrWhiteSpace(u.GetString()))list.Add(u.GetString().Trim());
      else if(item.TryGetProperty("address",out var a)&&a.ValueKind==JsonValueKind.String&&!string.IsNullOrWhiteSpace(a.GetString()))list.Add(a.GetString().Trim());
     }
    }
    return list.Count>0?string.Join(" ",list):null;
   }
   return null;
  }

  static bool JsonPropTrue(JsonElement obj,params string[] path) {
   var cur=obj;
   foreach(string seg in path){
    if(cur.ValueKind!=JsonValueKind.Object||!cur.TryGetProperty(seg,out cur))return false;
   }
   if(cur.ValueKind==JsonValueKind.True)return true;
   if(cur.ValueKind==JsonValueKind.Number&&cur.TryGetInt32(out int iv))return iv!=0;
   if(cur.ValueKind==JsonValueKind.String){
    string sv=cur.GetString()??"";
    return string.Equals(sv,"true",StringComparison.OrdinalIgnoreCase)||string.Equals(sv,"connected",StringComparison.OrdinalIgnoreCase)||string.Equals(sv,"on",StringComparison.OrdinalIgnoreCase);
   }
   return false;
  }

  static bool JsonPropStringEquals(JsonElement obj,string expected,params string[] path) {
   var cur=obj;
   foreach(string seg in path){
    if(cur.ValueKind!=JsonValueKind.Object||!cur.TryGetProperty(seg,out cur))return false;
   }
   return cur.ValueKind==JsonValueKind.String&&string.Equals(cur.GetString(),expected,StringComparison.OrdinalIgnoreCase);
  }

  static (bool Active,string Name) DetectChromiumBuiltInVpn(Known k,IBrowserEnv env,JsonElement? localStateRoot) {
   string baseDir=env.Dir(k.Roaming?"AppData":"LocalAppData");
   if(k.Id=="brave"){
    int? vpnDisabled=env.RegDword(true,k.Policy,"BraveVPNDisabled")??env.RegDword(false,k.Policy,"BraveVPNDisabled");
    if(vpnDisabled==1)return (false,null);
    if(localStateRoot.HasValue&&(JsonPropTrue(localStateRoot.Value,"brave","brave_vpn","connected")||JsonPropTrue(localStateRoot.Value,"brave_vpn","connected")))
     return (true,"Brave VPN");
   }
   if(k.PreferencesPaths==null)return (false,null);
   foreach(string rel in k.PreferencesPaths){
    string text=env.ReadText(Path.Combine(baseDir,rel));
    if(string.IsNullOrWhiteSpace(text))continue;
    try{
     using var doc=JsonDocument.Parse(text);
     var root=doc.RootElement;
     if(root.ValueKind!=JsonValueKind.Object)continue;
     if(k.Id=="opera"||k.Id=="opera-gx"||k.Id=="opera-air"){
      if(JsonPropTrue(root,"freedom","proxy_switcher","enabled")||JsonPropTrue(root,"freedom","vpn_enabled"))
       return (true,"Opera VPN");
     }else if(k.Id=="edge"){
      // Edge Secure Network: check explicit enabled/connected/active flags (never merely "available"/"eligible").
      if(JsonPropTrue(root,"secure_network","enabled")||JsonPropTrue(root,"secure_network","connected")||JsonPropTrue(root,"secure_network","active")
       ||JsonPropTrue(root,"edge_vpn","enabled")||JsonPropTrue(root,"edge_vpn","enabled_globally")||JsonPropTrue(root,"edge_vpn","connected")||JsonPropTrue(root,"edge_vpn","active")
       ||JsonPropTrue(root,"edge","secure_network","enabled")||JsonPropTrue(root,"edge","secure_network","connected"))
       return (true,"Microsoft Edge Secure Network");
     }else if(k.Id=="brave"){
      // Brave VPN: connection_state is a numeric enum where 0=CONNECTED and 1=DISCONNECTED, so never treat non-zero ints as active.
      if(JsonPropTrue(root,"brave","brave_vpn","connected")||JsonPropTrue(root,"brave_vpn","connected")
       ||JsonPropStringEquals(root,"connected","brave_vpn","connection_state")||JsonPropStringEquals(root,"connected","brave","brave_vpn","connection_state"))
       return (true,"Brave VPN");
     }
    }catch{}
   }
   return (false,null);
  }

  static bool DetectYandexDnscrypt(Known k,IBrowserEnv env,JsonElement? localStateRoot) {
   if(k.Id!="yandex")return false;
   if(localStateRoot.HasValue){
    var r=localStateRoot.Value;
    if(JsonPropTrue(r,"dns_crypt","enabled")||JsonPropTrue(r,"dnscrypt","enabled")||JsonPropTrue(r,"yandex","dnscrypt","enabled"))return true;
   }
   if(k.PreferencesPaths==null)return false;
   string baseDir=env.Dir("LocalAppData");
   foreach(string rel in k.PreferencesPaths){
    string text=env.ReadText(Path.Combine(baseDir,rel));
    if(string.IsNullOrWhiteSpace(text))continue;
    try{
     using var doc=JsonDocument.Parse(text);
     var r=doc.RootElement;
     if(r.ValueKind==JsonValueKind.Object&&(JsonPropTrue(r,"dns_crypt","enabled")||JsonPropTrue(r,"dnscrypt","enabled")||JsonPropTrue(r,"protect","dnscrypt_enabled")||JsonPropTrue(r,"yandex","dns_encryption","enabled")))
      return true;
    }catch{}
   }
   return false;
  }

  static string ReadLocalStateText(BrowserInfo b,Known k,IBrowserEnv env) {
   var candidates=k.LocalState??Array.Empty<string>();
   string baseDir=env.Dir(k.Roaming?"AppData":"LocalAppData");
   foreach(string rel in candidates){
    string s=env.ReadText(Path.Combine(baseDir,rel));
    if(s!=null)return s;
   }
   if(k.IsMsixArc){
    string packages=Path.Combine(env.Dir("LocalAppData"),"Packages");
    foreach(string pkg in env.ListDirs(packages,"TheBrowserCompany.Arc_*")){
     string s=env.ReadText(Path.Combine(pkg,"LocalCache","Local","Arc","User Data","Local State"));
     if(s!=null)return s;
    }
   }
   return null;
  }

  static BrowserVerdict EvaluateChromium(BrowserInfo b,Known k,IBrowserEnv env) {
   int? builtInPolicy=null;
   if(k.Policy!=null)
    foreach(bool machine in new[]{true,false}){
     builtInPolicy=env.RegDword(machine,k.Policy,"BuiltInDnsClientEnabled");
     if(builtInPolicy.HasValue)break;
    }
   bool? policyBuiltIn=builtInPolicy.HasValue?(bool?)(builtInPolicy.Value!=0):null;

   // Read Local State first if available so built-in VPN checks can inspect both Local State and Preferences.
   string state=ReadLocalStateText(b,k,env);
   JsonDocument stateDoc=null;
   try{
    if(state!=null){try{stateDoc=JsonDocument.Parse(state);}catch{stateDoc=null;}}
    JsonElement? rootElem=stateDoc!=null&&stateDoc.RootElement.ValueKind==JsonValueKind.Object?stateDoc.RootElement:(JsonElement?)null;

    // Built-in VPN (Edge Secure Network / Opera VPN / Brave VPN) bypasses Windows NRPT regardless of DoH policy!
    var vpn=DetectChromiumBuiltInVpn(k,env,rootElem);
    if(vpn.Active)return V(BypassStatus.Bypasses,"USER_VPN_ON",false,policyBuiltIn,vpnActive:true,vpnName:vpn.Name,policySource:"Preferences");

    // Yandex Protect DNSCrypt runs independently of Chromium's DnsOverHttpsMode policy.
    if(DetectYandexDnscrypt(k,env,rootElem))
     return V(BypassStatus.Bypasses,"USER_DNSCRYPT_ON",false,policyBuiltIn,policySource:"Preferences");

    // Registry policy: ALWAYS check DnsOverHttpsMode even when BuiltInDnsClientEnabled == 0 (Chromium still uses DoH when mode is secure!).
    if(k.Policy!=null){
     foreach(bool machine in new[]{true,false}){
      string mode=env.RegString(machine,k.Policy,"DnsOverHttpsMode");
      if(mode!=null){
       string tpl=env.RegString(machine,k.Policy,"DnsOverHttpsTemplates");
       return Classify(mode,tpl,true,policyBuiltIn,machine?"HKLM":"HKCU");
      }
     }
    }

    if(state==null)return V(BypassStatus.Unknown,"NO_PROFILE",false,policyBuiltIn);
    if(rootElem==null)return V(BypassStatus.Unknown,"NO_PROFILE",false,policyBuiltIn);

    var r=rootElem.Value;
    bool? builtInLocal=null;
    if(r.TryGetProperty("async_dns",out var ad)&&ad.ValueKind==JsonValueKind.Object&&ad.TryGetProperty("enabled",out var ade)&&(ade.ValueKind==JsonValueKind.True||ade.ValueKind==JsonValueKind.False))builtInLocal=ade.GetBoolean();
    else if(r.TryGetProperty("built_in_dns_client_enabled",out var bd)&&(bd.ValueKind==JsonValueKind.True||bd.ValueKind==JsonValueKind.False))builtInLocal=bd.GetBoolean();
    bool? builtInEffective=policyBuiltIn??builtInLocal;

    // Do NOT return early when builtInEffective == false — check dns_over_https first!
    if(r.TryGetProperty("dns_over_https",out var d)&&d.ValueKind==JsonValueKind.Object){
     string mode=d.TryGetProperty("mode",out var m)&&m.ValueKind==JsonValueKind.String?m.GetString():null;
     string tpl=d.TryGetProperty("templates",out var t)&&t.ValueKind==JsonValueKind.String?t.GetString():null;
     if(string.IsNullOrWhiteSpace(tpl)&&(k.Id=="opera"||k.Id=="opera-gx"||k.Id=="opera-air"))
      tpl=ExtractOperaCustomServers(d);
     if(mode!=null||!string.IsNullOrWhiteSpace(tpl)){
      var res=Classify(mode,tpl,false,builtInEffective,"Local State");
      if(res.Status==BypassStatus.Bypasses||k.Full)return res;
      return V(BypassStatus.Unknown,"NOT_VERIFIED",false,builtInEffective,policySource:"Local State");
     }
    }

    return k.Full?V(BypassStatus.Unknown,"NO_CUSTOM_DNS",false,builtInEffective,policySource:"Local State"):V(BypassStatus.Unknown,"NOT_VERIFIED",false,builtInEffective,policySource:"Local State");
   }finally{stateDoc?.Dispose();}
  }

  internal static HashSet<string> SplitDomainList(string raw) {
   var set=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   if(string.IsNullOrWhiteSpace(raw))return set;
   foreach(string part in raw.Split(new[]{',',';',' ','\t','\r','\n'},StringSplitOptions.RemoveEmptyEntries)){
    string clean=part.Trim().Trim('.').ToLowerInvariant();
    if(clean.Length>0)set.Add(clean);
   }
   return set;
  }

  public static bool ExcludedDomainsCoverGoogle(IEnumerable<string> excluded) {
   if(excluded==null)return false;
   var set=new HashSet<string>(excluded.Where(x=>!string.IsNullOrWhiteSpace(x)).Select(x=>x.Trim().Trim('.').ToLowerInvariant()).Where(x=>x.Length>0),StringComparer.OrdinalIgnoreCase);
   if(set.Count==0)return false;
   var required=ProfileCatalog.BuiltIn.FirefoxExcludedDomains();
   if(required.Length==0)return false;
   foreach(string req in required){
    bool covered=set.Any(ex=>string.Equals(req,ex,StringComparison.OrdinalIgnoreCase)||req.EndsWith("."+ex,StringComparison.OrdinalIgnoreCase));
    if(!covered)return false;
   }
   return true;
  }

  static string ReadFirefoxPrefPolicyString(IBrowserEnv env,bool machine,string prefsKey,string prefName) {
   // Mozilla Windows Registry Policies support two formats for Preferences:
   // (a) Preferences key value named prefName containing JSON {"Value":"...","Status":"..."}
   // (b) Preferences\<prefName> subkey with Value string (older/direct style) or Preferences JSON blob at Preferences default/value.
   string raw=env.RegString(machine,prefsKey,prefName);
   if(!string.IsNullOrWhiteSpace(raw)){
    string trimmed=raw.Trim();
    if(trimmed.StartsWith("{")){
     try{
      using var doc=JsonDocument.Parse(trimmed);
      if(doc.RootElement.ValueKind==JsonValueKind.Object&&doc.RootElement.TryGetProperty("Value",out var v)&&v.ValueKind==JsonValueKind.String)return v.GetString();
     }catch{}
    }
    return raw;
   }
   string subVal=env.RegString(machine,prefsKey+@"\"+prefName,"Value");
   if(!string.IsNullOrWhiteSpace(subVal))return subVal;
   string blob=env.RegString(machine,Path.GetDirectoryName(prefsKey)??prefsKey,"Preferences");
   if(!string.IsNullOrWhiteSpace(blob)&&blob.Trim().StartsWith("{")){
    try{
     using var doc=JsonDocument.Parse(blob);
     if(doc.RootElement.ValueKind==JsonValueKind.Object&&doc.RootElement.TryGetProperty(prefName,out var p)){
      if(p.ValueKind==JsonValueKind.String)return p.GetString();
      if(p.ValueKind==JsonValueKind.Object&&p.TryGetProperty("Value",out var v)&&v.ValueKind==JsonValueKind.String)return v.GetString();
     }
    }catch{}
   }
   return null;
  }

  static List<string> ReadRegExcludedDomains(IBrowserEnv env,bool machine,string dohKey) {
   var list=new List<string>();
   string exKey=dohKey+@"\ExcludedDomains";
   foreach(string vn in env.RegValueNames(machine,exKey)){
    string v=env.RegString(machine,exKey,vn);
    if(!string.IsNullOrWhiteSpace(v))list.AddRange(SplitDomainList(v));
   }
   // Also check indexed "1", "2", ... directly in case a MemoryBrowserEnv didn't populate RegValueNames.
   for(int idx=1;idx<=64;idx++){
    string v=env.RegString(machine,exKey,idx.ToString());
    if(v==null)break;
    list.AddRange(SplitDomainList(v));
   }
   return list;
  }

  // Firefox: policy (registry DNSOverHTTPS + Preferences, then distribution\policies.json), then prefs.js + user.js of the exact install profile (CityHash64).
  static BrowserVerdict EvaluateFirefox(BrowserInfo b,Known k,IBrowserEnv env) {
   var policyExcluded=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   string policyRoot=k.PolicyRoot??(k.Policy!=null?Path.GetDirectoryName(k.Policy):null);
   string prefsKey=policyRoot!=null?policyRoot+@"\Preferences":null;

   // 1. Registry policies (HKLM before HKCU).
   if(k.Policy!=null){
    foreach(bool machine in new[]{true,false}){
     string src=machine?"HKLM":"HKCU";
     if(prefsKey!=null){
      string exStr=ReadFirefoxPrefPolicyString(env,machine,prefsKey,"network.trr.excluded-domains");
      if(!string.IsNullOrWhiteSpace(exStr))policyExcluded.UnionWith(SplitDomainList(exStr));
     }
     policyExcluded.UnionWith(ReadRegExcludedDomains(env,machine,k.Policy));
     int? en=env.RegDword(machine,k.Policy,"Enabled");
     if(en.HasValue){
      if(en.Value==0)return V(BypassStatus.Follows,"POLICY_OFF",true,policySource:src);
      if(ExcludedDomainsCoverGoogle(policyExcluded))
       return V(BypassStatus.Follows,"POLICY_EXCLUDED_DOMAINS",true,excludedCoversGoogle:true,policySource:src);
      return V(BypassStatus.Bypasses,"POLICY_ON",true,policySource:src);
     }
     if(ExcludedDomainsCoverGoogle(policyExcluded))
      return V(BypassStatus.Follows,"POLICY_EXCLUDED_DOMAINS",true,excludedCoversGoogle:true,policySource:src);
    }
   }

   // 2. <installDir>\distribution\policies.json
   string installDir=Path.GetDirectoryName(b.Exe)??"";
   string pj=env.ReadText(Path.Combine(installDir,"distribution","policies.json"));
   if(pj!=null){
    try{
     using(var doc=JsonDocument.Parse(pj))
      if(doc.RootElement.ValueKind==JsonValueKind.Object&&doc.RootElement.TryGetProperty("policies",out var ps)&&ps.ValueKind==JsonValueKind.Object){
       if(ps.TryGetProperty("Preferences",out var prefsObj)&&prefsObj.ValueKind==JsonValueKind.Object&&prefsObj.TryGetProperty("network.trr.excluded-domains",out var exPref)){
        string exVal=exPref.ValueKind==JsonValueKind.String?exPref.GetString()
         :(exPref.ValueKind==JsonValueKind.Object&&exPref.TryGetProperty("Value",out var vv)&&vv.ValueKind==JsonValueKind.String?vv.GetString():null);
        if(!string.IsNullOrWhiteSpace(exVal))policyExcluded.UnionWith(SplitDomainList(exVal));
       }
       if(ps.TryGetProperty("DNSOverHTTPS",out var d)&&d.ValueKind==JsonValueKind.Object){
        if(d.TryGetProperty("ExcludedDomains",out var exArr)&&exArr.ValueKind==JsonValueKind.Array){
         foreach(var item in exArr.EnumerateArray())if(item.ValueKind==JsonValueKind.String)policyExcluded.UnionWith(SplitDomainList(item.GetString()));
        }
        if(d.TryGetProperty("Enabled",out var e)&&(e.ValueKind==JsonValueKind.True||e.ValueKind==JsonValueKind.False)){
         if(e.ValueKind==JsonValueKind.False)return V(BypassStatus.Follows,"POLICY_OFF",true,policySource:"policies.json");
         if(ExcludedDomainsCoverGoogle(policyExcluded))
          return V(BypassStatus.Follows,"POLICY_EXCLUDED_DOMAINS",true,excludedCoversGoogle:true,policySource:"policies.json");
         return V(BypassStatus.Bypasses,"POLICY_ON",true,policySource:"policies.json");
        }
       }
       if(ExcludedDomainsCoverGoogle(policyExcluded))
        return V(BypassStatus.Follows,"POLICY_EXCLUDED_DOMAINS",true,excludedCoversGoogle:true,policySource:"policies.json");
      }
    }catch{}
   }

   // 3. Profile prefs.js + user.js (exact install match via MozillaInstallHash CityHash64).
   string root=Path.Combine(env.Dir("AppData"),k.FirefoxRoot);
   string profilesIni=env.ReadText(Path.Combine(root,"profiles.ini"));
   string installsIni=env.ReadText(Path.Combine(root,"installs.ini"));
   string profile=FirefoxProfileDir(profilesIni,root,installDir,installsIni);
   if(profile==null)return V(BypassStatus.Unknown,"NO_PROFILE");
   string prefs=env.ReadText(Path.Combine(profile,"prefs.js"));
   string userJs=env.ReadText(Path.Combine(profile,"user.js"));
   if(prefs==null&&userJs==null)return V(BypassStatus.Unknown,"NO_PROFILE");

   // Firefox applies user.js on top of prefs.js at every startup, so check user.js last (winning).
   string combined=(prefs??"")+"\n"+(userJs??"");
   var exMatches=Regex.Matches(combined,@"(?m)^[ \t]*user_pref\(\s*""network\.trr\.excluded-domains""\s*,\s*""([^""]*)""\s*\)\s*;");
   var userExcluded=new HashSet<string>(policyExcluded,StringComparer.OrdinalIgnoreCase);
   if(exMatches.Count>0)userExcluded.UnionWith(SplitDomainList(exMatches[exMatches.Count-1].Groups[1].Value));
   if(ExcludedDomainsCoverGoogle(userExcluded))
    return V(BypassStatus.Follows,"USER_EXCLUDED_DOMAINS",false,excludedCoversGoogle:true,policySource:"prefs.js");

   var m=Regex.Matches(combined,@"(?m)^[ \t]*user_pref\(\s*""network\.trr\.mode""\s*,\s*(\d+)\s*\)\s*;");
   if(m.Count>0){
    if(!int.TryParse(m[m.Count-1].Groups[1].Value,out int mode))return V(BypassStatus.Unknown,"DEFAULT_UNKNOWN");
    if(mode==2||mode==3)return V(BypassStatus.Bypasses,"USER_ON",policySource:"prefs.js");
    if(mode==5)return V(BypassStatus.Follows,"USER_OFF",policySource:"prefs.js");
    // Firefox mode 0 defers to the rollout preference. Only explicit mode 5 overrides it.
    if(mode!=0)return V(BypassStatus.Unknown,"DEFAULT_UNKNOWN");
   }
   var rm=Regex.Matches(combined,@"(?m)^[ \t]*user_pref\(\s*""doh-rollout\.mode""\s*,\s*(\d+)\s*\)\s*;");
   if(rm.Count==0&&m.Count>0)return V(BypassStatus.Follows,"USER_OFF",policySource:"prefs.js");
   if(rm.Count>0&&int.TryParse(rm[rm.Count-1].Groups[1].Value,out int rmode)){
    if(rmode==2||rmode==3)return V(BypassStatus.Bypasses,"USER_ROLLOUT_ON",policySource:"prefs.js");
    if(rmode==0||rmode==5)return V(BypassStatus.Follows,"USER_OFF",policySource:"prefs.js");
   }
   return V(BypassStatus.Unknown,"DEFAULT_UNKNOWN");
  }

  // Backward-compatible overload: selects first [Install...] section, else Default=1, else first profile.
  public static string FirefoxProfileDir(string ini,string root)=>FirefoxProfileDir(ini,root,null,null);

  // profiles.ini + installs.ini: matches exact [Install<CityHash64>] (or [<CityHash64>] in installs.ini) for installDir when available;
  // otherwise falls back to first [Install...], then [ProfileN] Default=1, then first [ProfileN].
  public static string FirefoxProfileDir(string ini,string root,string installDir,string installsIni=null) {
   static (List<string> Names,List<Dictionary<string,string>> Sections) ParseIni(string text) {
    var sections=new List<Dictionary<string,string>>();var names=new List<string>();Dictionary<string,string> cur=null;
    if(text==null)return (names,sections);
    foreach(string raw in text.Replace("\r","").Split('\n')){
     string line=raw.Trim();
     if(line.StartsWith("[")&&line.EndsWith("]")){cur=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);sections.Add(cur);names.Add(line.Substring(1,line.Length-2));}
     else if(cur!=null){int eq=line.IndexOf('=');if(eq>0)cur[line.Substring(0,eq).Trim()]=line.Substring(eq+1).Trim();}
    }
    return (names,sections);
   }
   string Resolve(string path,bool rel)=>rel?Path.Combine(root,path.Replace('/','\\')):path.Replace('/','\\');
   string hash=MozillaInstallHash(installDir);
   if(!string.IsNullOrEmpty(hash)){
    bool hasInstallMap=false;
    if(!string.IsNullOrEmpty(installsIni)){
     var inst=ParseIni(installsIni);
     hasInstallMap=inst.Sections.Count>0;
     for(int i=0;i<inst.Sections.Count;i++)
      if(string.Equals(inst.Names[i],hash,StringComparison.OrdinalIgnoreCase)&&inst.Sections[i].TryGetValue("Default",out var d)&&d.Length>0)
       return Resolve(d,!Path.IsPathRooted(d));
    }
    if(ini!=null){
     var p=ParseIni(ini);
     hasInstallMap|=p.Names.Any(n=>n.StartsWith("Install",StringComparison.OrdinalIgnoreCase));
     string want="Install"+hash;
     for(int i=0;i<p.Sections.Count;i++)
      if(string.Equals(p.Names[i],want,StringComparison.OrdinalIgnoreCase)&&p.Sections[i].TryGetValue("Default",out var d)&&d.Length>0)
       return Resolve(d,!Path.IsPathRooted(d));
    }
    if(hasInstallMap)return null;
   }
   if(ini==null)return null;
   var parsed=ParseIni(ini);
   for(int i=0;i<parsed.Sections.Count;i++)if(parsed.Names[i].StartsWith("Install",StringComparison.OrdinalIgnoreCase)&&parsed.Sections[i].TryGetValue("Default",out var d)&&d.Length>0)return Resolve(d,!Path.IsPathRooted(d));
   var profiles=new List<Dictionary<string,string>>();
   for(int i=0;i<parsed.Sections.Count;i++)if(parsed.Names[i].StartsWith("Profile",StringComparison.OrdinalIgnoreCase)&&parsed.Sections[i].ContainsKey("Path"))profiles.Add(parsed.Sections[i]);
   var pick=profiles.FirstOrDefault(p=>p.TryGetValue("Default",out var df)&&df=="1")??profiles.FirstOrDefault();
   return pick==null?null:Resolve(pick["Path"],!pick.TryGetValue("IsRelative",out var ir)||ir!="0");
  }

  // The browser's own icon for the list; null when Windows cannot give one (the list then draws a plain mark).
  public static Bitmap IconOf(string exe) {
   try{using(var ic=Icon.ExtractAssociatedIcon(exe)){return ic?.ToBitmap();}}catch{return null;}
  }
 }
}
