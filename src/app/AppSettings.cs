using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;

namespace AGDNS {
 public sealed class AppSettings {
  public bool CloseToTray=true;
  public bool StartHidden=true;
  public bool Notify=true;
  public bool Core=true;   // Antigravity: the catalog's core hosts; on by default
  public bool Gemini;   // Gemini Desktop: the catalog's extra Gemini hosts; off by default
  bool? ide,cli;
  public bool Ide{get=>ide??Core;set=>ide=value;}   // Antigravity IDE: shares core hosts; legacy configs inherit Core
  public bool Cli{get=>cli??Core;set=>cli=value;}   // CLI (agy): shares core hosts; legacy configs inherit Core
  public bool Google;   // Browser: the catalog's Google suffixes; off by default, independent of the others
  [System.Text.Json.Serialization.JsonIgnore]public bool EffectiveCore=>Core||Ide||Cli;
  public string Language="ru";   // "ru" or "en"; switching restarts the program
  [System.Text.Json.Serialization.JsonIgnore]public bool NoSave;   // a render run or the self-test works on defaults and never writes the owner's file
  public string Browser="";   // the browser used for Google (BrowserCatalog id, "other" or empty); only read from the system, never changed there
  public bool TrayHintShown;
  public string AutostartPath="";              // the exe the user chose for autostart («Файл автозапуска»); empty = this running copy
  public string PreviousCopy="";               // the exe the autostart entry named before it was moved here; offered for deletion, never deleted on its own
  public string Profile=ProfileCatalog.BuiltIn.Default;
  public string CustomName="";
  public string CustomServers="";
  public string CustomTemplate="";
  public int WinX=int.MinValue,WinY=int.MinValue;   // last window position (screen pixels); restored only if it is still on a screen
  // Where the addresses of the last successful connect came from: "pinned" or "found" (bootstrap) at LastAddrTime (UTC, round-trip format).
  public string LastAddrSource="",LastAddrTime="",LastAddrServers="",LastAddrTemplate="";
  // up to four addresses per profile that an earlier bootstrap found, with the date; tried after the pins and before a new bootstrap.
  public List<SavedAddr> SavedAddrs=new List<SavedAddr>();
  // v1.3: the Top-3 working profiles of the last measurement (checked first on a switch) and the opt-in offer of a working provider after a confirmed failure
  public List<PoolEntry> Pool=new List<PoolEntry>();
  public int SettingsVersion=SettingsRecovery.CurrentVersion;   // a file from a newer program is not read (see SettingsRecovery)
  public bool AutoFailover;   // off by default: a confirmed provider failure is offered, never switched by itself
  public bool AnimationsEnabled=true;
  public bool AutoCheckUpdates=true;
  public bool BetaFeaturesEnabled=false;   // local only: experimental features are off unless explicitly enabled on this computer
  public bool BetaAutoReserve=false;       // effective only with BetaFeaturesEnabled; off by default
  public bool BetaHideExperimentalProfiles=false;   // effective only with BetaFeaturesEnabled; off by default
  public bool BetaClientLogDiagnostics=false;       // read-only Desktop/IDE/CLI/extension glog analyzer & status ladder
  public bool BetaLocalProxy=false;                 // local non-MITM loopback HTTP CONNECT proxy with adaptive route table
  public bool BetaLocalDnsRelay=false;              // opt-in loopback UDP DNS relay (DoH/DoT/custom pool, no automatic NRPT edits)
  public bool BetaLoopbackDoor=false;               // opt-in per-host loopback :443 forwarder into BetaLocalProxy (no TLS termination)
  public bool BetaDnsRotation=true;                 // race enabled custom DNS pool resolvers when BetaLocalDnsRelay is active
  public bool BetaStrictSystemRouting=false;        // skip ISP IP_UNICAST_IF pinning (cooperate with VPN split-tunnel/kill-switch)
  public bool BetaBuildWatcher=false;               // read-only client build-change & updater-busy watcher (never auto-patches)
  public bool BetaBrowserExtension=false;           // legacy flag kept false: MV3 extension and PAC are deferred and disabled
  public bool BetaKeepLogsCompact=true;             // 64 KiB rolling beta diagnostic log with duplicate collapse & scrubbing
  public string BetaUpstreamProxyProtected="";      // DPAPI-protected BYO HTTP CONNECT upstream proxy URI (never exported)
  public string BetaDirectBypassRules="";           // user-defined direct-bypass IP/CIDR/domain[:port] rules for local proxy
  public string BetaCustomDnsPool="";               // custom DNS pool (IPv4 / https:// DoH / tls:// DoT)
  public string BetaDisabledDnsProviders="";        // comma-separated deny-list for built-in beta pool providers
  public string BetaDnsProviderOrder="";            // comma-separated priority order for beta pool providers
  public List<string> BetaManualInstalls=new List<string>(); // user-added install root paths (canonicalized)
  public string Channel=UpdateChecker.ChannelStable;   // legacy local field, normalized on load
  [System.Text.Json.Serialization.JsonIgnore]public string UpdateChannel{get=>UpdateChecker.NormalizeChannel(Channel);set=>Channel=UpdateChecker.NormalizeChannel(value);}
  public int UpdateCheckIntervalHours=0;
  public string LastUpdateCheckUtc="",LastUpdateLatestVersion="",LastUpdateReleaseUrl="";
  public string LastUpdateAssetName="",LastUpdateAssetUrl="",LastUpdateAssetDigestSha256="",LastUpdateChecksumName="",LastUpdateChecksumUrl="";
  public long LastUpdateAssetSize;
  public string LastUpdateETag="",LastUpdateReleaseName="",LastUpdateReleaseNotes="",LastUpdatePublishedUtc="",LastUpdateRateLimitResetUtc="";
  public string LastUpdateChannel="";
  public bool LastUpdateIsPrerelease;
  public string LastNotifiedUpdateVersion="";
  public string PatchAntigravityPath="",PatchIdePath="",PatchCliPath="";
  public string StaleElevatedNotifiedVersion="";
  public static string UserDataDir=>Path.Combine(AppPaths.SafeLocalAppData(),AppIdentity.StorageName);
  internal static string FilePath=>Path.Combine(UserDataDir,"settings.json");
  internal static string ResolveDefaultLanguage(string cultureName)=>
   !string.IsNullOrWhiteSpace(cultureName)&&cultureName.Trim().StartsWith("ru",StringComparison.OrdinalIgnoreCase)?"ru":"en";
  static AppSettings CreateFirstLaunchDefaults()=>new AppSettings{Language=ResolveDefaultLanguage(System.Globalization.CultureInfo.CurrentUICulture?.Name)};
  // a file that cannot be used (broken, wrong types, a newer version) gives the defaults; the file is kept as a dated copy and the reason is noted in LoadNote
  public static string LoadNote;
  static System.Threading.Mutex OpenSettingsMutex(string path) {
   string key=Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(Path.GetFullPath(path).ToUpperInvariant()))).Substring(0,16);
   return new System.Threading.Mutex(false,"AgDnsSettings-"+key,new System.Threading.NamedWaitHandleOptions{CurrentUserOnly=true,CurrentSessionOnly=false});
  }
  static string ReadTextSharedWithRetry(string path) {
   int[] backoff={30,60,120,200};
   for(int attempt=0;;attempt++){
    try{
     using var fs=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
     using var sr=new StreamReader(fs,System.Text.Encoding.UTF8);
     return sr.ReadToEnd();
    }catch(IOException ex) when(attempt<backoff.Length&&((ex.HResult&0xffff)==32||(ex.HResult&0xffff)==33||(ex.HResult&0xffff)==1175||(ex.HResult&0xffff)==1176)){
     System.Threading.Thread.Sleep(backoff[attempt]);
    }
   }
  }
  public static AppSettings Load()=>LoadFrom(FilePath,updateLoadNote:true);
  internal static AppSettings TryReadWithoutSideEffects(string path)=>LoadFrom(path,updateLoadNote:false);
  internal static AppSettings LoadFrom(string path,bool updateLoadNote) {
   try{
    PatcherNativeIo.VerifyNoReparseInPath(path,allowMissingTail:true);
    if(!File.Exists(path))return updateLoadNote?CreateFirstLaunchDefaults():new AppSettings();
    using var mutex=OpenSettingsMutex(path);
    bool held=false;
    try{
     try{held=mutex.WaitOne(2000);}catch(System.Threading.AbandonedMutexException){held=true;}
     if(!held){if(updateLoadNote)LoadNote="READ_FAILED";return updateLoadNote?CreateFirstLaunchDefaults():new AppSettings();}
     PatcherNativeIo.VerifyNoReparseInPath(path,allowMissingTail:true);
     if(!File.Exists(path))return updateLoadNote?CreateFirstLaunchDefaults():new AppSettings();
     var parsed=SettingsRecovery.Parse(ReadTextSharedWithRetry(path));
     if(parsed.Settings!=null)return parsed.Settings;
     if(updateLoadNote){
      SettingsRecovery.Quarantine(path,parsed.Reason,DateTime.UtcNow);
      LoadNote=parsed.Reason;
     }
    }finally{if(held)mutex.ReleaseMutex();}
   }catch{if(updateLoadNote)LoadNote="READ_FAILED";}
   return updateLoadNote?CreateFirstLaunchDefaults():new AppSettings();
  }
  public const string CustomProfileId="__custom__";
  public int ProfileIdentityVersion;
  [System.Text.Json.Serialization.JsonIgnore]public string LastSaveError {get;private set;}
  // Old files used the display name as identity, including names colliding with built-ins.
  // Preserve that user's endpoint on migration; subsequent selections use an explicit ID.
  // A built-in that left the catalog (retired providers such as xbox-dns.ru) or any unknown name selects the default; the own profile's fields stay as they are.
  public void NormalizeProfileIdentity(){
   ide??=Core;cli??=Core;
   if(!EffectiveCore&&!Gemini&&!Google)Core=true;
   if(Language!="ru"&&Language!="en")Language="ru";
   // Retire old subscriptions and their validators without changing local feature choices.
   if(UpdateChecker.NormalizeChannel(Channel)==UpdateChecker.ChannelBeta||
      UpdateChecker.NormalizeChannel(LastUpdateChannel)==UpdateChecker.ChannelBeta||
      LastUpdateIsPrerelease||UpdateChecker.IsPrereleaseVersion(LastUpdateLatestVersion))ClearUpdateCache();
   Channel=UpdateChecker.ChannelStable;
   if(ProfileIdentityVersion<1){if(!string.IsNullOrWhiteSpace(CustomTemplate)&&string.Equals((Profile??"").Trim(),(CustomName??"").Trim(),StringComparison.OrdinalIgnoreCase))Profile=CustomProfileId;ProfileIdentityVersion=1;}
   BetaManualInstalls??=new List<string>();
   BetaManualInstalls.RemoveAll(string.IsNullOrWhiteSpace);
   BetaUpstreamProxyProtected??="";BetaDirectBypassRules??="";BetaCustomDnsPool??="";
   BetaDisabledDnsProviders??="";BetaDnsProviderOrder??="";
   if(Profile==CustomProfileId&&!MainForm.TryParseCustom(CustomName,CustomServers,CustomTemplate,out _,out _,out _,out _))Profile=ProfileCatalog.BuiltIn.Default;
   if(Profile!=CustomProfileId&&ProfileCatalog.BuiltIn.Find(Profile??"")==null&&!(CustomProfileStore.IsCustomId(Profile)&&CustomProfileStore.Find(Profile)!=null))Profile=ProfileCatalog.BuiltIn.Default;
  }
  public void ResetToDefaults(bool preserveActiveBridgeScope=false,string preserveProfile=null){
   CloseToTray=true;StartHidden=true;Notify=true;
   Language=ResolveDefaultLanguage(System.Globalization.CultureInfo.CurrentUICulture?.Name);Browser="";TrayHintShown=false;AutostartPath="";PreviousCopy="";
   CustomName="";CustomServers="";CustomTemplate="";
   WinX=int.MinValue;WinY=int.MinValue;
   LastAddrSource="";LastAddrTime="";LastAddrServers="";LastAddrTemplate="";
   SavedAddrs=new List<SavedAddr>();Pool=new List<PoolEntry>();
   SettingsVersion=SettingsRecovery.CurrentVersion;ProfileIdentityVersion=1;
   AutoFailover=false;AnimationsEnabled=true;AutoCheckUpdates=true;Channel=UpdateChecker.ChannelStable;UpdateCheckIntervalHours=0;
   BetaFeaturesEnabled=false;BetaAutoReserve=false;BetaHideExperimentalProfiles=false;
   BetaClientLogDiagnostics=false;BetaLocalProxy=false;BetaLocalDnsRelay=false;BetaLoopbackDoor=false;
   BetaDnsRotation=true;BetaStrictSystemRouting=false;BetaBuildWatcher=false;BetaBrowserExtension=false;
   BetaKeepLogsCompact=true;BetaUpstreamProxyProtected="";BetaDirectBypassRules="";BetaCustomDnsPool="";
   BetaDisabledDnsProviders="";BetaDnsProviderOrder="";BetaManualInstalls=new List<string>();
   ClearUpdateCache();
   PatchAntigravityPath="";PatchIdePath="";PatchCliPath="";
   StaleElevatedNotifiedVersion="";
   if(!preserveActiveBridgeScope){
    Core=true;Ide=true;Cli=true;Gemini=false;Google=false;
    Profile=ProfileCatalog.BuiltIn.Default;
   }else{
    bool keepCustom=CustomProfileStore.IsCustomId(preserveProfile)&&CustomProfileStore.Find(preserveProfile)!=null;
    Profile=!string.IsNullOrWhiteSpace(preserveProfile)&&(ProfileCatalog.BuiltIn.Find(preserveProfile)!=null||keepCustom)?preserveProfile:ProfileCatalog.BuiltIn.Default;
   }
  }
  public void ClearUpdateCache(){
   LastUpdateCheckUtc="";LastUpdateLatestVersion="";LastUpdateReleaseUrl="";
   LastUpdateAssetName="";LastUpdateAssetUrl="";LastUpdateAssetSize=0;LastUpdateAssetDigestSha256="";LastUpdateChecksumName="";LastUpdateChecksumUrl="";
   LastUpdateETag="";LastUpdateReleaseName="";LastUpdateReleaseNotes="";LastUpdatePublishedUtc="";LastUpdateRateLimitResetUtc="";
   LastUpdateChannel="";LastUpdateIsPrerelease=false;
   LastNotifiedUpdateVersion="";
  }
  public static void ClearLocalUserCache(string userDataDir){
   if(string.IsNullOrWhiteSpace(userDataDir)||!Directory.Exists(userDataDir))return;
   try{PatcherNativeIo.VerifyNoReparseInPath(userDataDir,allowMissingTail:false);}catch{return;}
   foreach(string name in new[]{"benchmark-history.json","operations.json","last-operation.json","ui-errors.log","settings-recovery.log"}){
    try{string p=Path.Combine(userDataDir,name);if(File.Exists(p)){PatcherNativeIo.AssertLeafNotReparse(p,expectDirectory:false);File.Delete(p);}}catch{}
   }
   try{
    foreach(string pattern in new[]{"settings.json.broken-*","custom-profiles.json.broken-*"}){
     foreach(string broken in Directory.EnumerateFiles(userDataDir,pattern,SearchOption.TopDirectoryOnly)){
      try{PatcherNativeIo.AssertLeafNotReparse(broken,expectDirectory:false);File.Delete(broken);}catch{}
     }
    }
   }catch{}
  }
  public bool Save()=>TrySaveTo(FilePath);
#if TESTS
  internal Func<string,bool> SaveOverrideForTest;
#endif
  internal bool TrySaveTo(string path){
#if TESTS
   if(SaveOverrideForTest!=null){
    try{bool ok=SaveOverrideForTest(path);LastSaveError=ok?null:"SYNTHETIC_SAVE_FAILURE";return ok;}
    catch(Exception e) when(e is IOException||e is UnauthorizedAccessException||e is System.Security.SecurityException){LastSaveError=e.GetType().Name;return false;}
   }
#endif
   try{SaveTo(path);LastSaveError=null;return true;}
   catch(Exception e) when(e is IOException||e is UnauthorizedAccessException||e is System.Security.SecurityException){LastSaveError=e.GetType().Name;return false;}
  }
  internal void SaveChecked()=>SaveTo(FilePath);
  internal void SaveTo(string path){
   if(NoSave)return;
   PatcherNativeIo.VerifyNoReparseInPath(path,allowMissingTail:true);
   Directory.CreateDirectory(Path.GetDirectoryName(path));
   PatcherNativeIo.VerifyNoReparseInPath(path,allowMissingTail:true);
   using var mutex=OpenSettingsMutex(path);
   bool held=false;
   try{
    try{held=mutex.WaitOne(2000);}catch(System.Threading.AbandonedMutexException){held=true;}
    if(!held)throw new IOException("Settings file is busy in another instance.");
    string tmp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
    try{
     byte[] bytes=System.Text.Encoding.UTF8.GetBytes(JsonSerializer.Serialize(this,Program.JsonOptions));
     using(var fs=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough)){
      fs.Write(bytes,0,bytes.Length);
      fs.Flush(true);
     }
     int[] backoff={30,60,120,200};
     for(int attempt=0;;attempt++){
      try{
       if(File.Exists(path))File.Replace(tmp,path,null,ignoreMetadataErrors:true);
       else File.Move(tmp,path);
       break;
      }catch(Exception ex) when(attempt<backoff.Length&&((ex is IOException io&&((io.HResult&0xffff)==32||(io.HResult&0xffff)==33||(io.HResult&0xffff)==1175||(io.HResult&0xffff)==1176))||(ex is UnauthorizedAccessException&&File.Exists(path)))){
       System.Threading.Thread.Sleep(backoff[attempt]);
      }
     }
    }finally{try{if(File.Exists(tmp))File.Delete(tmp);}catch{}}
   }finally{if(held)mutex.ReleaseMutex();}
  }
 }

 internal static class AppPaths {
  internal static string SafeLocalAppData(Func<string> specialFolder=null,Func<string,string> readEnv=null,Func<string> userProfile=null,Func<string> tempPath=null){
   string[] candidates={
    SafeCall(specialFolder??(()=>Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData))),
    SafeCall(()=>(readEnv??Environment.GetEnvironmentVariable)("LOCALAPPDATA")),
    CombineProfile(SafeCall(userProfile??(()=>Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)))),
    SafeCall(tempPath??Path.GetTempPath)
   };
   foreach(string c in candidates){
    if(!string.IsNullOrWhiteSpace(c)&&Path.IsPathFullyQualified(c.Trim())){
     try{return Path.GetFullPath(c.Trim());}catch{}
    }
   }
   return Path.GetTempPath();
  }
  static string CombineProfile(string prof)=>string.IsNullOrWhiteSpace(prof)?null:Path.Combine(prof,"AppData","Local");
  static string SafeCall(Func<string> fn){try{return fn?.Invoke();}catch{return null;}}
 }

 internal sealed record LaunchEnvironmentCheck(bool RunningFromArchiveTemp,bool RunningFromNetwork,bool ExeDirReadOnly,bool UserDataUnwritable);

 internal static class LaunchEnvironment {
  static readonly System.Text.RegularExpressions.Regex ExplorerZipTempRx=new System.Text.RegularExpressions.Regex(@"\\Temp\\Temp\d+_[^\\]+\.zip\\",System.Text.RegularExpressions.RegexOptions.IgnoreCase|System.Text.RegularExpressions.RegexOptions.CultureInvariant|System.Text.RegularExpressions.RegexOptions.Compiled);
  static readonly System.Text.RegularExpressions.Regex SevenZipTempRx=new System.Text.RegularExpressions.Regex(@"\\Temp\\(?:7z[A-Z0-9]+|Rar\$[^\\]+)\\",System.Text.RegularExpressions.RegexOptions.IgnoreCase|System.Text.RegularExpressions.RegexOptions.CultureInvariant|System.Text.RegularExpressions.RegexOptions.Compiled);

  internal static LaunchEnvironmentCheck Inspect(string exePath=null,string userDataDir=null,Func<string,DriveType> driveTypeProbe=null,Func<string,bool> dirWritableProbe=null){
   string exe=string.IsNullOrWhiteSpace(exePath)?(Environment.ProcessPath??""):exePath.Trim();
   bool fromNetwork=false;
   bool fromArchive=false;
   bool exeReadOnly=false;
   if(!string.IsNullOrWhiteSpace(exe)){
    if(exe.StartsWith(@"\\",StringComparison.Ordinal)||exe.StartsWith("//",StringComparison.Ordinal)){
     fromNetwork=true;
    }else{
     try{
      string full=Path.GetFullPath(exe);
      string root=Path.GetPathRoot(full);
      if(!string.IsNullOrWhiteSpace(root)){
       var dt=driveTypeProbe!=null?driveTypeProbe(root):new DriveInfo(root).DriveType;
       if(dt==DriveType.Network)fromNetwork=true;
       if(dt==DriveType.CDRom)exeReadOnly=true;
      }
      fromArchive=ExplorerZipTempRx.IsMatch(full)||SevenZipTempRx.IsMatch(full)||
                  full.IndexOf(@"\INetCache\",StringComparison.OrdinalIgnoreCase)>=0||
                  full.IndexOf(@"\Temporary Internet Files\",StringComparison.OrdinalIgnoreCase)>=0;
      if(!exeReadOnly){
       string exeDir=Path.GetDirectoryName(full);
       if(!string.IsNullOrEmpty(exeDir)&&dirWritableProbe!=null)exeReadOnly=!dirWritableProbe(exeDir);
      }
     }catch{}
    }
   }
   string dataDir=string.IsNullOrWhiteSpace(userDataDir)?AppSettings.UserDataDir:userDataDir;
   bool dataUnwritable=dirWritableProbe!=null?!dirWritableProbe(dataDir):!CanWriteDirectoryProbe(dataDir);
   return new LaunchEnvironmentCheck(fromArchive,fromNetwork,exeReadOnly,dataUnwritable);
  }

  static bool CanWriteDirectoryProbe(string dir){
   if(string.IsNullOrWhiteSpace(dir))return false;
   try{
    string full=Path.GetFullPath(dir);
    PatcherNativeIo.VerifyNoReparseInPath(full,allowMissingTail:true);
    Directory.CreateDirectory(full);
    string probe=Path.Combine(full,".agdns-probe-"+Guid.NewGuid().ToString("N")+".tmp");
    using(new FileStream(probe,FileMode.CreateNew,FileAccess.Write,FileShare.None,1,FileOptions.DeleteOnClose)){}
    return true;
   }catch{
    return false;
   }
  }
 }
}
