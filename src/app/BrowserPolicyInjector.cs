using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace AGDNS {
 // Managed, selective, fully reversible Browser Policy Injector.
 // Ownership invariants:
 //   BO-01: Never injects third-party DoH servers for all traffic, never installs Root CA or kernel drivers.
 //   BO-02: Zero Foreign Policy Clobber — refuses with BROWSER_POLICY_FOREIGN_CONFLICT before writing if a foreign GPO/policy conflicts.
 //   BO-03: Pre-image backup in %ProgramData%\AntigravityDnsUnlocker\browser-policy-backup.json (machine) and
 //          %LOCALAPPDATA%\AntigravityDnsUnlocker\browser-user-backup.json (Opera Local State), keeping state.json (JC-1) untouched.
 //   BO-04: Symmetric rollback checks AppliedValue / drift before deleting owned values and empty parent keys created by AGDNS.
 //   BO-05: Reparse-point check, 16 MiB size cap, and atomic WriteThrough + Flush(true) + File.Replace on every file mutation.
 //   BO-06: Opera/Opera GX/Opera Air Local State is patched only when no opera.exe from that install directory is running.

 public enum BrowserInjectMechanism {
  None,
  ChromiumRegistry,
  FirefoxRegistry,
  GeckoPoliciesJson,
  OperaLocalState
 }

 public sealed class BrowserInjectOptions {
  public bool QuicCompat;        // optional: QuicAllowed=0 + EncryptedClientHelloEnabled=0 (Chromium) / DisableEncryptedClientHello + http3=false (Firefox)
  public bool FirefoxSplitMode=true; // default true: exclude only Google/AI domains from Firefox DoH so user's DoH keeps working on other sites
 }

 public sealed class BrowserInjectItemPlan {
  public string BrowserId,BrowserName,Exe;
  public BrowserInjectMechanism Mechanism;
  public bool CanInject;
  public bool RequiresElevation;
  public bool RequiresRestart;
  public bool RequiresClose;
  public bool ProcessRunning;
  public bool ForeignConflict;
  public string ForeignConflictKey;
  public bool AlreadyAppliedByAgdns;
  public string TargetDescription;
  public string[] PlannedKeys=Array.Empty<string>();
 }

 public sealed class BrowserInjectPlan {
  public BrowserInjectItemPlan[] Items=Array.Empty<BrowserInjectItemPlan>();
  public bool AnyRequiresElevation=>Items.Any(i=>i.CanInject&&i.RequiresElevation);
  public bool AnyForeignConflict=>Items.Any(i=>i.ForeignConflict);
  public bool AnyRequiresClose=>Items.Any(i=>i.CanInject&&i.RequiresClose&&i.ProcessRunning);
  public bool AnyRequiresRestart=>Items.Any(i=>i.CanInject&&i.RequiresRestart);
 }

 public sealed class BrowserRegistryBackupEntry {
  public string BrowserId{get;set;}
  public string SubKey{get;set;}
  public string ValueName{get;set;}
  public string ValueKind{get;set;} // "String" | "DWord"
  public string AppliedValue{get;set;}
  public string PendingValue{get;set;}
  [System.Text.Json.Serialization.JsonRequired] public bool ExistedBefore{get;set;}
  public string PreviousValue{get;set;}
  public string PreviousKind{get;set;}
  public string[] CreatedSubKeys{get;set;}=Array.Empty<string>(); // deepest first for clean empty-key removal
  public string AppliedUtc{get;set;}
 }

 public sealed class BrowserPoliciesJsonBackupEntry {
  public string BrowserId{get;set;}
  public string Path{get;set;}
  [System.Text.Json.Serialization.JsonRequired] public bool FileExistedBefore{get;set;}
  [System.Text.Json.Serialization.JsonRequired] public bool DistributionDirCreated{get;set;}
  public string PreimageSha256{get;set;}
  public string PostimageSha256{get;set;}
  public string PendingSha256{get;set;}
  public string OriginalContent{get;set;}
  public string Mode{get;set;} // "SplitExcludedDomains" | "DirectDisable"
  public string AppliedExcludedDomains{get;set;}
  public bool QuicCompat{get;set;}
  public string AppliedUtc{get;set;}
 }

 public sealed class BrowserAppliedSummary {
  public string BrowserId{get;set;}
  public string BrowserName{get;set;}
  public string Exe{get;set;}
  public string Mechanism{get;set;}
  public string Mode{get;set;}
  public bool RequiresRestart{get;set;}
  public bool RunningAtApply{get;set;}
  public bool QuicCompat{get;set;}
  public string AppliedUtc{get;set;}
 }

 public sealed class BrowserMachineBackup {
  internal string SourceHash;
  public int Schema{get;set;}=1;
  public string UpdatedUtc{get;set;}
  public List<BrowserRegistryBackupEntry> RegistryEntries{get;set;}=new List<BrowserRegistryBackupEntry>();
  public List<BrowserPoliciesJsonBackupEntry> PoliciesJsonEntries{get;set;}=new List<BrowserPoliciesJsonBackupEntry>();
  public List<BrowserAppliedSummary> AppliedBrowsers{get;set;}=new List<BrowserAppliedSummary>();
 }

 public sealed class OperaLocalStateBackupEntry {
  public string BrowserId{get;set;}
  public string BrowserName{get;set;}
  public string ExePath{get;set;}
  public string LocalStatePath{get;set;}
  public string PreimageSha256{get;set;}
  public string PostimageSha256{get;set;}
  [System.Text.Json.Serialization.JsonRequired] public bool HadDohSection{get;set;}
  [System.Text.Json.Serialization.JsonRequired] public bool HadModeProperty{get;set;}
  public string PreviousMode{get;set;}
  public string AppliedMode{get;set;}="off";
  public bool Pending{get;set;}
  public string AppliedUtc{get;set;}
 }

 public sealed class BrowserUserBackup {
  internal string SourceHash;
  public int Schema{get;set;}=1;
  public string UpdatedUtc{get;set;}
  public List<OperaLocalStateBackupEntry> OperaEntries{get;set;}=new List<OperaLocalStateBackupEntry>();
 }

 public sealed class BrowserInjectResult {
  public bool Ok;
  public string Code;
  public string Detail;
  public bool RequiresRestart;
  public bool RequiresClose;
  public string[] AppliedBrowserIds=Array.Empty<string>();
  public string[] RestartRequiredBrowserIds=Array.Empty<string>();
  public string[] CloseRequiredBrowserIds=Array.Empty<string>();
  public string[] ForeignConflictBrowserIds=Array.Empty<string>();
  public string[] RolledBackBrowserIds=Array.Empty<string>();
  public string[] DriftedKeysRetained=Array.Empty<string>();
  [System.Text.Json.Serialization.JsonIgnore]
  public bool HasAppliedChanges=>AppliedBrowserIds!=null&&AppliedBrowserIds.Any(id=>!string.IsNullOrWhiteSpace(id));
  [System.Text.Json.Serialization.JsonIgnore]
  public bool IsNoChangeSuccess=>Ok&&!HasAppliedChanges;
  [System.Text.Json.Serialization.JsonIgnore]
  public bool IsPartial=>!Ok&&HasAppliedChanges;
 }

 public sealed class BrowserInjectStatus {
  public bool NeedsAttention;
  public bool HasMachineBackup;
  public bool HasUserBackup;
  public string[] AppliedBrowserIds=Array.Empty<string>();
  public string[] PendingRestartBrowserIds=Array.Empty<string>();
  public string[] AppliedPolicyRoots=Array.Empty<string>();
  public bool AnyActive=>AppliedBrowserIds.Length>0;
 }

 // Abstraction seam for registry, filesystem, and process inspection so all BO-01..BO-06 contracts run offline without mutating the host.
 public interface IBrowserPolicyStore {
  string MachineBackupPath{get;}
  string UserBackupPath{get;}
  string AppDataDir{get;}
  string LocalAppDataDir{get;}
  bool RegKeyExists(bool machine,string subKey);
  bool TryGetRegValue(bool machine,string subKey,string name,out object value,out string kind);
  string[] EnsureRegSubKeyChain(string subKey); // creates missing HKLM subkeys and returns newly created subkeys (deepest first)
  void SetRegValue(string subKey,string name,object value,string kind);
  void DeleteRegValue(string subKey,string name);
  bool IsRegKeyEmpty(string subKey);
  void DeleteEmptyRegSubKey(string subKey);
  bool FileExists(string path);
  bool DirectoryExists(string path);
  void VerifyNoReparse(string path,bool allowMissingTail);
  byte[] ReadFileBytes(string path,int maxBytes);
  void WriteFileBytesAtomic(string path,byte[] content,bool protectMachineAcl=false);
  void DeleteFileIfExists(string path);
  bool IsDirectoryEmpty(string path);
  void DeleteEmptyDirectory(string path);
  bool IsProcessRunning(string exePath,string processName);
  IDisposable LockUserBackup()=>null;
  bool IsProcessRunningSinceBefore(string exePath,string processName,DateTime appliedUtc)=>IsProcessRunning(exePath,processName);
 }

 public sealed class LiveBrowserPolicyStore:IBrowserPolicyStore {
  public string MachineBackupPath{get;}
  public string UserBackupPath{get;}
  public string AppDataDir=>Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
  public string LocalAppDataDir=>Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

  public LiveBrowserPolicyStore(string machineRoot=null,string userRoot=null) {
   string mRoot=string.IsNullOrWhiteSpace(machineRoot)
    ?Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),AppIdentity.StorageName)
    :machineRoot;
   string uRoot=string.IsNullOrWhiteSpace(userRoot)
    ?Path.Combine(AppPaths.SafeLocalAppData(),AppIdentity.StorageName)
    :userRoot;
   MachineBackupPath=Path.Combine(mRoot,"browser-policy-backup.json");
   UserBackupPath=Path.Combine(uRoot,"browser-user-backup.json");
  }

  public bool RegKeyExists(bool machine,string subKey) {
   try{
    if(machine){
     using var b64=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64);
     using var k=b64.OpenSubKey(subKey,false);
     return k!=null;
    }
    using var ku=Registry.CurrentUser.OpenSubKey(subKey,false);
    return ku!=null;
   }catch(Exception e){throw new IOException("Cannot inspect policy key: "+subKey,e);}
  }

  // User profile edits run outside the machine's elevated operation.lock. Serialize
  // both the profile and its undo journal across all UI/CLI instances of this user.
  public IDisposable LockUserBackup() {
   string path=UserBackupPath+".lock";
   VerifyNoReparse(path,allowMissingTail:true);
   Directory.CreateDirectory(Path.GetDirectoryName(path));
   VerifyNoReparse(path,allowMissingTail:true);
   return new FileStream(path,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
  }

  public bool TryGetRegValue(bool machine,string subKey,string name,out object value,out string kind) {
   value=null;kind=null;
   try{
    if(machine){
     foreach(var view in new[]{RegistryView.Registry64,RegistryView.Registry32}){
      using var baseKey=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,view);
      using var k=baseKey.OpenSubKey(subKey,false);
      if(k==null)continue;
      var v=k.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames);
      if(v==null)continue;
      var rk=k.GetValueKind(name);
      value=v;kind=rk.ToString();
      return true;
     }
     return false;
    }else{
     using var k=Registry.CurrentUser.OpenSubKey(subKey,false);
     if(k==null)return false;
     var v=k.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames);
     if(v==null)return false;
     var rk=k.GetValueKind(name);
     value=v;kind=rk.ToString();
     return true;
    }
   }catch(Exception e){throw new IOException("Cannot inspect policy value: "+subKey+"\\"+name,e);}
  }

  public string[] EnsureRegSubKeyChain(string subKey) {
   var parts=(subKey??"").Split('\\',StringSplitOptions.RemoveEmptyEntries);
   var created=new List<string>();
   using var root=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64);
   string cur="";
   foreach(string part in parts){
    cur=cur.Length==0?part:cur+"\\"+part;
    using var existing=root.OpenSubKey(cur,false);
    if(existing==null){
     using var k=root.CreateSubKey(cur,true);
     if(k==null)throw new IOException("Failed to create registry key: HKLM\\"+cur);
     created.Add(cur);
    }
   }
   created.Reverse();
   return created.ToArray();
  }

  public void SetRegValue(string subKey,string name,object value,string kind) {
   using var root=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64);
   using var k=root.CreateSubKey(subKey,true)??throw new IOException("Cannot open registry key for write: HKLM\\"+subKey);
   if(string.Equals(kind,"DWord",StringComparison.OrdinalIgnoreCase))
    k.SetValue(name,Convert.ToInt32(value),RegistryValueKind.DWord);
   else
    k.SetValue(name,Convert.ToString(value)??"",RegistryValueKind.String);
  }

  public void DeleteRegValue(string subKey,string name) {
   using var root=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64);
   using var k=root.OpenSubKey(subKey,true);
   if(k==null)return;
   k.DeleteValue(name,false);
  }

  public bool IsRegKeyEmpty(string subKey) {
   try{
    using var root=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64);
    using var k=root.OpenSubKey(subKey,false);
    if(k==null)return false;
    return k.ValueCount==0&&k.SubKeyCount==0;
   }catch{return false;}
  }

  public void DeleteEmptyRegSubKey(string subKey) {
   if(!IsRegKeyEmpty(subKey))return;
   int slash=subKey.LastIndexOf('\\');
   if(slash<=0)return;
   string parent=subKey.Substring(0,slash),leaf=subKey.Substring(slash+1);
   using var root=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64);
   using var pk=root.OpenSubKey(parent,true);
   if(pk==null)return;
   pk.DeleteSubKey(leaf,false);
  }

  public bool FileExists(string path){
   try{File.GetAttributes(path);return true;}
   catch(FileNotFoundException){return false;}
   catch(DirectoryNotFoundException){return false;}
  }
  public bool DirectoryExists(string path){try{return Directory.Exists(path);}catch{return false;}}

  public void VerifyNoReparse(string path,bool allowMissingTail) {
   PatcherNativeIo.VerifyNoReparseInPath(path,allowMissingTail);
  }

  public byte[] ReadFileBytes(string path,int maxBytes) {
   if(!FileExists(path))return null;
   VerifyNoReparse(path,allowMissingTail:false);
   using var fs=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete);
   if(fs.Length>maxBytes)throw new InvalidDataException("File exceeds safety limit ("+maxBytes+" bytes): "+path);
   byte[] buf=new byte[fs.Length];
   int read=0;
   while(read<buf.Length){int n=fs.Read(buf,read,buf.Length-read);if(n<=0)break;read+=n;}
   if(read!=buf.Length)throw new EndOfStreamException(path);
   return buf;
  }

  public void WriteFileBytesAtomic(string path,byte[] content,bool protectMachineAcl=false) {
   if(content.Length>BrowserPolicyInjector.MaxFileBytes)throw new InvalidDataException("Browser file exceeds safety limit");
   string full=Path.GetFullPath(path);
   VerifyNoReparse(full,allowMissingTail:true);
   string dir=Path.GetDirectoryName(full);
   if(!string.IsNullOrEmpty(dir)&&!Directory.Exists(dir))Directory.CreateDirectory(dir);
   VerifyNoReparse(dir,allowMissingTail:false);
   string tmp=full+".agdns-tmp-"+Guid.NewGuid().ToString("N");
   try{
    using(var fs=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough)){
     fs.Write(content,0,content.Length);
     fs.Flush(true);
    }
    if(protectMachineAcl||string.Equals(full,UserBackupPath,StringComparison.OrdinalIgnoreCase)){
      var fsSec=new FileSecurity();
      fsSec.SetAccessRuleProtection(true,false);
      fsSec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-5-18"),FileSystemRights.FullControl,AccessControlType.Allow));
      fsSec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-5-32-544"),FileSystemRights.FullControl,AccessControlType.Allow));
      if(protectMachineAcl)fsSec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-5-32-545"),FileSystemRights.ReadAndExecute,AccessControlType.Allow));
      else{
       using var user=WindowsIdentity.GetCurrent();
       fsSec.AddAccessRule(new FileSystemAccessRule(user.User,FileSystemRights.FullControl,AccessControlType.Allow));
      }
      new FileInfo(tmp).SetAccessControl(fsSec);
    }
    VerifyNoReparse(full,allowMissingTail:true);
    if(FileExists(full))File.Replace(tmp,full,null,false);
    else File.Move(tmp,full);
   }finally{
    try{if(File.Exists(tmp))File.Delete(tmp);}catch{}
   }
  }

  public void DeleteFileIfExists(string path) {
   if(!FileExists(path))return;
   VerifyNoReparse(path,allowMissingTail:false);
   File.Delete(path);
  }

  public bool IsDirectoryEmpty(string path) {
   try{return Directory.Exists(path)&&!Directory.EnumerateFileSystemEntries(path).Any();}catch{return false;}
  }

  public void DeleteEmptyDirectory(string path) {
   try{
    if(!IsDirectoryEmpty(path))return;
    VerifyNoReparse(path,allowMissingTail:false);
    Directory.Delete(path,false);
   }catch{}
  }

  // Matches exact install directory OR any versioned child subdirectory (e.g. Opera\114.0.5282.185\opera.exe
  // for launcher Opera\opera.exe), while never matching a sibling install like Opera GX\114.0.x\opera.exe.
  internal static bool MatchesProcessInstallDir(string targetExe,string runningModulePath) {
   if(string.IsNullOrWhiteSpace(targetExe))return true;
   if(string.IsNullOrWhiteSpace(runningModulePath))return true; // conservative per BO-06
   try{
    string targetDir=(Path.GetDirectoryName(Path.GetFullPath(targetExe))??"").TrimEnd('\\','/');
    string procDir=(Path.GetDirectoryName(Path.GetFullPath(runningModulePath))??"").TrimEnd('\\','/');
    if(targetDir.Length==0)return true;
    if(string.Equals(procDir,targetDir,StringComparison.OrdinalIgnoreCase))return true;
    return procDir.StartsWith(targetDir+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase);
   }catch{return true;}
  }

  public bool IsProcessRunning(string exePath,string processName)=>IsProcessRunningCore(exePath,processName,null);
  public bool IsProcessRunningSinceBefore(string exePath,string processName,DateTime appliedUtc)=>IsProcessRunningCore(exePath,processName,appliedUtc);

  static bool IsProcessRunningCore(string exePath,string processName,DateTime? startedBeforeUtc) {
   try{
    string name=!string.IsNullOrWhiteSpace(processName)?processName:(!string.IsNullOrWhiteSpace(exePath)?Path.GetFileNameWithoutExtension(exePath):null);
    if(string.IsNullOrWhiteSpace(name))return false;
    var procs=Process.GetProcessesByName(name);
    if(procs.Length==0)return false;
    try{
     DateTime cutoffUtc=startedBeforeUtc.HasValue?startedBeforeUtc.Value.ToUniversalTime().AddSeconds(2):DateTime.MaxValue;
     foreach(var p in procs){
      try{
       string mod=p.MainModule?.FileName;
       if(!MatchesProcessInstallDir(exePath,mod))continue;
       if(startedBeforeUtc.HasValue){
        DateTime stUtc=p.StartTime.ToUniversalTime();
        if(stUtc>cutoffUtc)continue; // restarted after policy was written!
       }
       return true;
      }catch{
       // Cannot inspect MainModule or StartTime (e.g. privilege boundary): conservative true so BO-06 / PendingRestart fails closed!
       return true;
      }
     }
     return false;
    }finally{foreach(var p in procs)try{p.Dispose();}catch{}}
   }catch{return true;}
  }
 }

 public static class BrowserPolicyInjector {
  public const int MaxFileBytes=16*1024*1024;
  static readonly Encoding Utf8NoBom=new UTF8Encoding(false,true);
  static readonly JsonSerializerOptions JsonOpts=new JsonSerializerOptions{WriteIndented=true,IncludeFields=true};
  const int MaxBackupPoliciesJsonBytes=262144;

  internal static string DecodeUtf8StripBom(byte[] bytes) {
   if(bytes==null||bytes.Length==0)return "";
   int off=(bytes.Length>=3&&bytes[0]==0xEF&&bytes[1]==0xBB&&bytes[2]==0xBF)?3:0;
   return Utf8NoBom.GetString(bytes,off,bytes.Length-off);
  }

  internal static string Sha256Hex(byte[] data)=>Convert.ToHexString(SHA256.HashData(data??Array.Empty<byte>()));

  public static BrowserInjectMechanism MechanismFor(BrowserInfo b) {
   if(b==null||b.Family==BrowserFamily.Other)return BrowserInjectMechanism.None;
   var k=BrowserCatalog.FindKnownById(b.Id);
   if(k==null)return BrowserInjectMechanism.None;
   if(k.SupportsLocalStatePatch)return BrowserInjectMechanism.OperaLocalState;
   if(b.Family==BrowserFamily.Firefox){
    if(k.SupportsRegistryPolicy&&!string.IsNullOrEmpty(k.PolicyRoot))return BrowserInjectMechanism.FirefoxRegistry;
    if(k.SupportsPoliciesJson)return BrowserInjectMechanism.GeckoPoliciesJson;
    return BrowserInjectMechanism.None;
   }
   if(k.SupportsRegistryPolicy&&!string.IsNullOrEmpty(k.Policy))return BrowserInjectMechanism.ChromiumRegistry;
   return BrowserInjectMechanism.None;
  }

  public static bool CanInject(BrowserInfo b)=>MechanismFor(b)!=BrowserInjectMechanism.None;

  static bool BackupHash(string value)=>value?.Length==64&&value.All(Uri.IsHexDigit);
  static bool ValidPolicyImages(BrowserPoliciesJsonBackupEntry e){
   if(e.PostimageSha256!=null&&!BackupHash(e.PostimageSha256)||e.PendingSha256!=null&&!BackupHash(e.PendingSha256))return false;
   if(!e.FileExistedBefore)return e.PreimageSha256==null&&e.OriginalContent==null;
   return BackupHash(e.PreimageSha256)&&OriginalPoliciesBytes(e)!=null;
  }

  public static BrowserMachineBackup ReadMachineBackup(IBrowserPolicyStore store=null) {
   store??=new LiveBrowserPolicyStore();
   try{
    if(!store.FileExists(store.MachineBackupPath))return null;
    byte[] bytes=store.ReadFileBytes(store.MachineBackupPath,MaxFileBytes);
    if(bytes==null||bytes.Length==0)return null;
    using var doc=JsonDocument.Parse(DecodeUtf8StripBom(bytes));
    if(!doc.RootElement.TryGetProperty("Schema",out var schema)||schema.GetInt32()!=1
      ||!doc.RootElement.TryGetProperty("RegistryEntries",out _)||!doc.RootElement.TryGetProperty("PoliciesJsonEntries",out _)
      ||!doc.RootElement.TryGetProperty("AppliedBrowsers",out _))return null;
    var b=doc.RootElement.Deserialize<BrowserMachineBackup>(JsonOpts);
    if(b.RegistryEntries==null||b.PoliciesJsonEntries==null||b.AppliedBrowsers==null
      ||b.RegistryEntries.Any(e=>!ValidRegistryBackup(e))
      ||b.PoliciesJsonEntries.Any(e=>e?.Path==null||!Path.IsPathFullyQualified(e.Path)
         ||BrowserCatalog.FindKnownById(e.BrowserId)?.SupportsPoliciesJson!=true
         ||!e.Path.EndsWith(@"\distribution\policies.json",StringComparison.OrdinalIgnoreCase)
         ||(e.PostimageSha256==null&&e.PendingSha256==null)||!ValidPolicyImages(e))
      ||b.AppliedBrowsers.Any(e=>e?.BrowserId==null))return null;
    b.SourceHash=Sha256Hex(bytes);
    return b;
   }catch{return null;}
  }

  public static BrowserUserBackup ReadUserBackup(IBrowserPolicyStore store=null) {
   store??=new LiveBrowserPolicyStore();
   try{
    if(!store.FileExists(store.UserBackupPath))return null;
    byte[] bytes=store.ReadFileBytes(store.UserBackupPath,MaxFileBytes);
    if(bytes==null||bytes.Length==0)return null;
    using var doc=JsonDocument.Parse(DecodeUtf8StripBom(bytes));
    if(!doc.RootElement.TryGetProperty("Schema",out var schema)||schema.GetInt32()!=1
      ||!doc.RootElement.TryGetProperty("OperaEntries",out _))return null;
    var b=doc.RootElement.Deserialize<BrowserUserBackup>(JsonOpts);
    if(b.OperaEntries==null||b.OperaEntries.Any(e=>e?.BrowserId==null||string.IsNullOrEmpty(e.ExePath)
      ||!BackupHash(e.PreimageSha256)||!BackupHash(e.PostimageSha256)
      ||e.HadModeProperty!=(e.PreviousMode!=null)||e.HadModeProperty&&!e.HadDohSection
      ||e.AppliedMode!="off"||!MatchesAnyOperaLocalStatePath(e.BrowserId,e.LocalStatePath,store)
      ||BrowserCatalog.FindKnownById(e.BrowserId)?.SupportsLocalStatePatch!=true))return null;
    b.SourceHash=Sha256Hex(bytes);
    return b;
   }catch{return null;}
  }

  static bool MatchesAnyOperaLocalStatePath(string browserId,string localStatePath,IBrowserPolicyStore store){
   if(string.IsNullOrWhiteSpace(localStatePath))return false;
   var k=BrowserCatalog.FindKnownById(browserId);
   if(k==null||k.LocalState==null||k.LocalState.Length==0)return false;
   string baseDir=k.Roaming?store.AppDataDir:store.LocalAppDataDir;
   foreach(string rel in k.LocalState){
    if(string.IsNullOrWhiteSpace(rel))continue;
    string cand=Path.Combine(baseDir,rel);
    if(string.Equals(localStatePath,cand,StringComparison.OrdinalIgnoreCase))return true;
   }
   return false;
  }

  static BrowserInjectResult Failure(string detail,string code="ENGINE_ERROR")=>new BrowserInjectResult{Ok=false,Code=code,Detail=detail};
  static bool BackupPresent(IBrowserPolicyStore store,string path){
   try{return store.FileExists(path);}catch{return true;} // unreadable is never absent
  }

  static bool ValidRegistryBackup(BrowserRegistryBackupEntry e){
   if(e?.SubKey==null||string.IsNullOrEmpty(e.BrowserId)||(e.AppliedValue==null&&e.PendingValue==null))return false;
   if(e.ExistedBefore?(e.PreviousValue==null||e.PreviousKind!="DWord"&&e.PreviousKind!="String"||e.PreviousKind=="DWord"&&!int.TryParse(e.PreviousValue,out _))
      :e.PreviousValue!=null||e.PreviousKind!=null)return false;
   string root=SharedPolicyRootForBrowser(e.BrowserId);
   if(string.IsNullOrEmpty(root)||!string.Equals(root,PolicyRootForSubKey(e.SubKey),StringComparison.OrdinalIgnoreCase)
      ||e.CreatedSubKeys==null||e.CreatedSubKeys.Any(k=>string.IsNullOrWhiteSpace(k)||!(e.SubKey+"\\").StartsWith(k+"\\",StringComparison.OrdinalIgnoreCase)))return false;
   if(e.SubKey!=root)return e.SubKey==root+@"\DNSOverHTTPS"&&e.ValueKind=="DWord"&&(e.ValueName=="Enabled"||e.ValueName=="Locked");
   if(e.ValueKind=="String")return e.ValueName=="DnsOverHttpsMode"||e.ValueName=="Preferences";
   return e.ValueKind=="DWord"&&(e.ValueName=="BuiltInDnsClientEnabled"||e.ValueName=="EncryptedClientHelloEnabled"||e.ValueName=="QuicAllowed"||e.ValueName=="DisableEncryptedClientHello");
  }

  // The machine operation lock and the user lock serialize AGDNS. Detect a
  // different writer or an unconfirmed file replacement before using a backup.
  static string CommitBackup(IBrowserPolicyStore store,string path,string expected,string json,bool machine){
   if(!FileStillMatches(store,path,expected))throw new IOException("Browser backup changed concurrently");
   string next=null;
   if(json==null)store.DeleteFileIfExists(path);
   else{
    var bytes=Utf8NoBom.GetBytes(json);
    if(bytes.Length>MaxFileBytes)throw new IOException("Browser backup exceeds safety limit");
    next=Sha256Hex(bytes);
    store.WriteFileBytesAtomic(path,bytes,protectMachineAcl:machine);
   }
   if(!FileStillMatches(store,path,next))throw new IOException("Browser backup commit unconfirmed");
   return next;
  }

  static void SaveMachineBackup(IBrowserPolicyStore store,BrowserMachineBackup backup) {
   bool empty=(backup.RegistryEntries==null||backup.RegistryEntries.Count==0)
    &&(backup.PoliciesJsonEntries==null||backup.PoliciesJsonEntries.Count==0)
    &&(backup.AppliedBrowsers==null||backup.AppliedBrowsers.Count==0);
   backup.UpdatedUtc=DateTime.UtcNow.ToString("o");
   backup.SourceHash=CommitBackup(store,store.MachineBackupPath,backup.SourceHash,empty?null:JsonSerializer.Serialize(backup,JsonOpts),true);
  }

  static void SaveUserBackup(IBrowserPolicyStore store,BrowserUserBackup backup) {
   bool empty=backup.OperaEntries==null||backup.OperaEntries.Count==0;
   backup.UpdatedUtc=DateTime.UtcNow.ToString("o");
   backup.SourceHash=CommitBackup(store,store.UserBackupPath,backup.SourceHash,empty?null:JsonSerializer.Serialize(backup,JsonOpts),false);
  }

  static string PolicyRootForSubKey(string subKey) {
   if(string.IsNullOrWhiteSpace(subKey))return "";
   string norm=subKey.Trim('\\');
   if(norm.EndsWith(@"\DNSOverHTTPS",StringComparison.OrdinalIgnoreCase))
    return norm.Substring(0,norm.Length-@"\DNSOverHTTPS".Length);
   return norm;
  }

  static string SharedPolicyRootForBrowser(string browserId) {
   var k=BrowserCatalog.FindKnownById(browserId);
   if(k==null)return null;
   if(!string.IsNullOrEmpty(k.PolicyRoot))return k.PolicyRoot.Trim('\\');
   if(!string.IsNullOrEmpty(k.Policy))return PolicyRootForSubKey(k.Policy);
   return null;
  }

  static bool IsProcessPendingRestart(IBrowserPolicyStore store,string exe,string appliedUtcStr) {
   if(string.IsNullOrEmpty(exe))return false;
   string procName=Path.GetFileNameWithoutExtension(exe);
   if(!string.IsNullOrWhiteSpace(appliedUtcStr)&&DateTime.TryParse(appliedUtcStr,System.Globalization.CultureInfo.InvariantCulture,System.Globalization.DateTimeStyles.RoundtripKind,out var appliedUtc))
    return store.IsProcessRunningSinceBefore(exe,procName,appliedUtc);
   return store.IsProcessRunning(exe,procName);
  }

  public static BrowserInjectStatus InspectStatus(IBrowserPolicyStore store=null,IEnumerable<BrowserInfo> detectedBrowsers=null) {
   store??=new LiveBrowserPolicyStore();
   var st=new BrowserInjectStatus();
   var mb=ReadMachineBackup(store);
   var ub=ReadUserBackup(store);
   st.HasMachineBackup=BackupPresent(store,store.MachineBackupPath);
   st.HasUserBackup=BackupPresent(store,store.UserBackupPath);
   st.NeedsAttention=(mb==null&&st.HasMachineBackup)||(ub==null&&st.HasUserBackup);
   var applied=new List<string>();
   var pendingRestart=new List<string>();
   var appliedRoots=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   var rootAppliedUtc=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
   if(mb!=null){
    var invalidRoots=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    foreach(var entry in mb.RegistryEntries){
     if(!RegistryEntryMatches(store,entry)||entry.PendingValue!=null)
      invalidRoots.Add(PolicyRootForSubKey(entry.SubKey));
    }
    if(invalidRoots.Count>0)st.NeedsAttention=true;
    foreach(var re in mb.RegistryEntries){
     string pr=PolicyRootForSubKey(re.SubKey);
     if(appliedRoots.Contains(pr))continue;
     var summary=mb.AppliedBrowsers.LastOrDefault(x=>string.Equals(SharedPolicyRootForBrowser(x.BrowserId),pr,StringComparison.OrdinalIgnoreCase));
     if(pr.Length>0&&!invalidRoots.Contains(pr)&&summary!=null&&RegistryDnsModeMatches(store,pr,summary)){
      appliedRoots.Add(pr);
      if(!string.IsNullOrEmpty(re.AppliedUtc)&&!rootAppliedUtc.ContainsKey(pr))rootAppliedUtc[pr]=re.AppliedUtc;
     }else st.NeedsAttention=true;
    }
    if(mb.PoliciesJsonEntries.Any(e=>!mb.AppliedBrowsers.Any(b=>b.BrowserId==e.BrowserId)||e.PendingSha256!=null))st.NeedsAttention=true;
    foreach(var b in mb.AppliedBrowsers){
     bool valid=b.Mechanism=="GeckoPoliciesJson"
      ?mb.PoliciesJsonEntries.Any(e=>e.BrowserId==b.BrowserId&&PoliciesFileMatches(store,e))
      :appliedRoots.Contains(SharedPolicyRootForBrowser(b.BrowserId));
     if(!valid){st.NeedsAttention=true;continue;}
     if(!string.IsNullOrEmpty(b.BrowserId)&&!applied.Contains(b.BrowserId,StringComparer.OrdinalIgnoreCase))applied.Add(b.BrowserId);
     if(IsProcessPendingRestart(store,b.Exe,b.AppliedUtc)){
      if(!pendingRestart.Contains(b.BrowserId,StringComparer.OrdinalIgnoreCase))pendingRestart.Add(b.BrowserId);
     }
    }
    // Shared policy roots (e.g. Mozilla Firefox + Firefox Developer Edition sharing HKLM\SOFTWARE\Policies\Mozilla\Firefox):
    // surface applied and pending-restart status consistently for all detected sibling installs sharing an AGDNS-owned policy root.
    if(detectedBrowsers!=null&&appliedRoots.Count>0){
     foreach(var det in detectedBrowsers){
      if(det==null||string.IsNullOrEmpty(det.Id))continue;
      var mech=MechanismFor(det);
      if(mech!=BrowserInjectMechanism.FirefoxRegistry&&mech!=BrowserInjectMechanism.ChromiumRegistry)continue;
      string pr=SharedPolicyRootForBrowser(det.Id);
      if(string.IsNullOrEmpty(pr)||!appliedRoots.Contains(pr))continue;
      if(!applied.Contains(det.Id,StringComparer.OrdinalIgnoreCase))applied.Add(det.Id);
      if(!pendingRestart.Contains(det.Id,StringComparer.OrdinalIgnoreCase)){
       // Only check sibling if it was not already explicitly tracked in AppliedBrowsers.
       bool tracked=mb.AppliedBrowsers.Any(x=>string.Equals(x.BrowserId,det.Id,StringComparison.OrdinalIgnoreCase));
       if(!tracked&&rootAppliedUtc.TryGetValue(pr,out var rUtc)&&IsProcessPendingRestart(store,det.Exe,rUtc))
        pendingRestart.Add(det.Id);
      }
     }
    }
   }
   if(ub!=null){
    foreach(var o in ub.OperaEntries){
     try{
      var state=JsonNode.Parse(DecodeUtf8StripBom(store.ReadFileBytes(o.LocalStatePath,MaxFileBytes)));
      if(o.Pending||state?["dns_over_https"]?["mode"]?.GetValue<string>()!=o.AppliedMode){st.NeedsAttention=true;continue;}
     }catch{st.NeedsAttention=true;continue;}
     if(!string.IsNullOrEmpty(o.BrowserId)&&!applied.Contains(o.BrowserId,StringComparer.OrdinalIgnoreCase))applied.Add(o.BrowserId);
    }
   }
   st.AppliedBrowserIds=applied.ToArray();
   st.PendingRestartBrowserIds=pendingRestart.ToArray();
   st.AppliedPolicyRoots=appliedRoots.ToArray();
   return st;
  }

  static string OperaLocalStatePathFor(BrowserInfo b,IBrowserPolicyStore store) {
   var k=BrowserCatalog.FindKnownById(b.Id);
   if(k==null||k.LocalState==null||k.LocalState.Length==0)return null;
   string baseDir=k.Roaming?store.AppDataDir:store.LocalAppDataDir;
   return Path.Combine(baseDir,k.LocalState[0]);
  }

  static string RegValueString(object value,string kind)=>string.Equals(kind,"DWord",StringComparison.OrdinalIgnoreCase)
   ?Convert.ToInt32(value).ToString(System.Globalization.CultureInfo.InvariantCulture)
   :(value is string[] arr?string.Join("\n",arr):(Convert.ToString(value)??""));

  static bool SameRegValue(object actual,string actualKind,string expected,string expectedKind) {
   if(!string.Equals(actualKind,expectedKind,StringComparison.OrdinalIgnoreCase))return false;
   string s=RegValueString(actual,actualKind);
   return string.Equals(s,expected,StringComparison.Ordinal);
  }

  static bool RegistryEntryMatches(IBrowserPolicyStore store,BrowserRegistryBackupEntry e){
   try{return store.TryGetRegValue(true,e.SubKey,e.ValueName,out var cur,out var kind)&&SameRegValue(cur,kind,e.AppliedValue,e.ValueKind);}
   catch{return false;}
  }

  // A pre-existing matching value is outside our undo log. It still has to
  // match at readback, e.g. corporate DnsOverHttpsMode=off changed to secure.
  static bool RegistryDnsModeMatches(IBrowserPolicyStore store,string root,BrowserAppliedSummary summary){
   bool Is(string key,string name,string expected,string kind)=>
    store.TryGetRegValue(true,key,name,out var current,out var type)&&SameRegValue(current,type,expected,kind);
   try{
    if(summary.Mechanism=="ChromiumRegistry")
     return Is(root,"DnsOverHttpsMode","off","String")&&Is(root,"BuiltInDnsClientEnabled","0","DWord");
    if(summary.Mechanism!="FirefoxRegistry")return false;
    if(summary.Mode=="DirectDisable")
     return Is(root+@"\DNSOverHTTPS","Enabled","0","DWord")&&Is(root+@"\DNSOverHTTPS","Locked","1","DWord");
    return summary.Mode=="SplitExcludedDomains"&&!store.RegKeyExists(true,root+@"\Preferences")
     &&store.TryGetRegValue(true,root,"Preferences",out var prefs,out var type)&&type=="String"&&FirefoxPrefBlobCoversGoogle(prefs as string);
   }catch{return false;}
  }

  static bool PoliciesFileMatches(IBrowserPolicyStore store,BrowserPoliciesJsonBackupEntry e){
   try{
    var bytes=store.ReadFileBytes(e.Path,MaxFileBytes);
    return e.PendingSha256==null&&bytes!=null&&Sha256Hex(bytes)==e.PostimageSha256;
   }catch{return false;}
  }

  static byte[] OriginalPoliciesBytes(BrowserPoliciesJsonBackupEntry entry){
   if(!entry.FileExistedBefore)return null;
   if(entry.OriginalContent!=null){
    byte[] bytes=Utf8NoBom.GetBytes(entry.OriginalContent);
    if(Sha256Hex(bytes)==entry.PreimageSha256)return bytes;
    // Older backups kept the text without its optional BOM.
    byte[] withBom=Utf8NoBom.GetBytes("\uFEFF"+entry.OriginalContent);
    if(Sha256Hex(withBom)==entry.PreimageSha256)return withBom;
   }
   throw new InvalidDataException("Invalid policies.json preimage: "+entry.Path);
  }

  static bool FileStillMatches(IBrowserPolicyStore store,string path,string sha){
   var current=store.ReadFileBytes(path,MaxFileBytes);
   return current==null?sha==null:Sha256Hex(current)==sha;
  }

  // Build preview plan before UAC / any write.
  public static BrowserInjectPlan Plan(IEnumerable<BrowserInfo> targets,IBrowserEnv env,IBrowserPolicyStore store=null,BrowserInjectOptions options=null) {
   store??=new LiveBrowserPolicyStore();
   options??=new BrowserInjectOptions();
   var mb=ReadMachineBackup(store);
   var ub=ReadUserBackup(store);
   var items=new List<BrowserInjectItemPlan>();
   foreach(var b in targets??Array.Empty<BrowserInfo>()){
    if(b==null)continue;
    var mech=MechanismFor(b);
    var item=new BrowserInjectItemPlan{BrowserId=b.Id,BrowserName=b.Name,Exe=b.Exe,Mechanism=mech,CanInject=mech!=BrowserInjectMechanism.None};
    if(!item.CanInject){items.Add(item);continue;}
    string procName=!string.IsNullOrWhiteSpace(b.Exe)?Path.GetFileNameWithoutExtension(b.Exe):null;
    item.ProcessRunning=store.IsProcessRunning(b.Exe,procName);
    if(mech==BrowserInjectMechanism.ChromiumRegistry||mech==BrowserInjectMechanism.FirefoxRegistry){
     string policyRoot=SharedPolicyRootForBrowser(b.Id);
     var stale=mb?.RegistryEntries.FirstOrDefault(e=>string.Equals(PolicyRootForSubKey(e.SubKey),policyRoot,StringComparison.OrdinalIgnoreCase)
       &&(e.PendingValue!=null||!RegistryEntryMatches(store,e)));
     if(stale!=null){
      item.ForeignConflict=true;
      item.ForeignConflictKey=@"HKLM\"+stale.SubKey+"\\"+stale.ValueName;
      items.Add(item);continue;
     }
    }
    if(mech==BrowserInjectMechanism.ChromiumRegistry){
     var k=BrowserCatalog.FindKnownById(b.Id);
     item.RequiresElevation=true;
     item.RequiresRestart=options.QuicCompat||item.ProcessRunning;
     item.TargetDescription=@"HKLM\"+k.Policy;
     var planned=new List<(string Name,string Value,string Kind)>{
      ("DnsOverHttpsMode","off","String"),
      ("BuiltInDnsClientEnabled","0","DWord")
     };
     if(options.QuicCompat){
      planned.Add(("EncryptedClientHelloEnabled","0","DWord"));
      planned.Add(("QuicAllowed","0","DWord"));
     }
     item.PlannedKeys=planned.Select(p=>@"HKLM\"+k.Policy+"\\"+p.Name+"="+p.Value).ToArray();
     item.AlreadyAppliedByAgdns=mb!=null&&mb.AppliedBrowsers.Any(a=>string.Equals(a.BrowserId,b.Id,StringComparison.OrdinalIgnoreCase));
     foreach(var p in planned){
      foreach(bool machine in new[]{true,false}){
       if(store.TryGetRegValue(machine,k.Policy,p.Name,out var curVal,out var curKind)){
        if(!SameRegValue(curVal,curKind,p.Value,p.Kind)){
         item.ForeignConflict=true;
         item.ForeignConflictKey=(machine?@"HKLM\":@"HKCU\")+k.Policy+"\\"+p.Name;
         break;
        }
       }
      }
      if(item.ForeignConflict)break;
     }
    }else if(mech==BrowserInjectMechanism.FirefoxRegistry){
     var k=BrowserCatalog.FindKnownById(b.Id);
     string root=k.PolicyRoot;
     item.RequiresElevation=true;
     item.RequiresRestart=true;
     item.TargetDescription=@"HKLM\"+root;
     item.AlreadyAppliedByAgdns=mb!=null&&mb.AppliedBrowsers.Any(a=>string.Equals(a.BrowserId,b.Id,StringComparison.OrdinalIgnoreCase));
     if(options.FirefoxSplitMode){
      item.PlannedKeys=options.QuicCompat
       ?new[]{@"HKLM\"+root+@"\Preferences (network.trr.excluded-domains, network.http.http3.enable=false)",@"HKLM\"+root+@"\DisableEncryptedClientHello=1"}
       :new[]{@"HKLM\"+root+@"\Preferences (network.trr.excluded-domains)"};
      {
       foreach(bool machine in new[]{true,false}){
        // Mozilla WindowsGPOParser.sys.mjs: a deprecated Preferences subkey overrides the Preferences JSON value.
        if(store.RegKeyExists(machine,root+@"\Preferences")){
         item.ForeignConflict=true;
         item.ForeignConflictKey=(machine?@"HKLM\":@"HKCU\")+root+@"\Preferences";
         break;
        }
        if(store.TryGetRegValue(machine,root,"Preferences",out var curVal,out var curKind)){
         // Check whether existing foreign Preferences already covers Google domains or conflicts.
         string existing=RegValueString(curVal,curKind);
         if(curKind!="String"||!FirefoxPrefBlobCoversGoogle(existing)){
          item.ForeignConflict=true;
          item.ForeignConflictKey=(machine?@"HKLM\":@"HKCU\")+root+@"\Preferences";
          break;
         }
        }
       }
      }
      if(!item.ForeignConflict&&options.QuicCompat){
       foreach(bool machine in new[]{true,false}){
        if(store.TryGetRegValue(machine,root,"DisableEncryptedClientHello",out var curEch,out var curEchKind)&&!SameRegValue(curEch,curEchKind,"1","DWord")){
         item.ForeignConflict=true;
         item.ForeignConflictKey=(machine?@"HKLM\":@"HKCU\")+root+@"\DisableEncryptedClientHello";
         break;
        }
       }
      }
      if(!item.ForeignConflict){
       // Also fail closed if a foreign DNSOverHTTPS\Enabled=1 + Locked=1 exists without Google exclusions.
       foreach(bool machine in new[]{true,false}){
        if(store.TryGetRegValue(machine,root+@"\DNSOverHTTPS","Enabled",out var enVal,out var enKind)&&SameRegValue(enVal,enKind,"1","DWord")){
         if(store.TryGetRegValue(machine,root+@"\DNSOverHTTPS","Locked",out var lkVal,out var lkKind)&&SameRegValue(lkVal,lkKind,"1","DWord")){
          var verdict=BrowserCatalog.Evaluate(b,env);
          if(!verdict.ExcludedDomainsCoverGoogle){
           item.ForeignConflict=true;
           item.ForeignConflictKey=(machine?@"HKLM\":@"HKCU\")+root+@"\DNSOverHTTPS";
           break;
          }
         }
        }
       }
      }
     }else{
      item.PlannedKeys=options.QuicCompat
       ?new[]{@"HKLM\"+root+@"\DNSOverHTTPS\Enabled=0",@"HKLM\"+root+@"\DNSOverHTTPS\Locked=1",@"HKLM\"+root+@"\DisableEncryptedClientHello=1"}
       :new[]{@"HKLM\"+root+@"\DNSOverHTTPS\Enabled=0",@"HKLM\"+root+@"\DNSOverHTTPS\Locked=1"};
      {
       foreach(bool machine in new[]{true,false}){
        if(store.TryGetRegValue(machine,root+@"\DNSOverHTTPS","Enabled",out var curVal,out var curKind)&&!SameRegValue(curVal,curKind,"0","DWord")){
         item.ForeignConflict=true;
         item.ForeignConflictKey=(machine?@"HKLM\":@"HKCU\")+root+@"\DNSOverHTTPS\Enabled";
         break;
        }
       }
      }
      if(!item.ForeignConflict){
       foreach(bool machine in new[]{true,false}){
        if(store.TryGetRegValue(machine,root+@"\DNSOverHTTPS","Locked",out var curVal,out var curKind)&&!SameRegValue(curVal,curKind,"1","DWord")){
         item.ForeignConflict=true;
         item.ForeignConflictKey=(machine?@"HKLM\":@"HKCU\")+root+@"\DNSOverHTTPS\Locked";
         break;
        }
       }
      }
      if(!item.ForeignConflict&&options.QuicCompat){
       foreach(bool machine in new[]{true,false}){
        if(store.TryGetRegValue(machine,root,"DisableEncryptedClientHello",out var curEch,out var curEchKind)&&!SameRegValue(curEch,curEchKind,"1","DWord")){
         item.ForeignConflict=true;
         item.ForeignConflictKey=(machine?@"HKLM\":@"HKCU\")+root+@"\DisableEncryptedClientHello";
         break;
        }
       }
      }
     }
    }else if(mech==BrowserInjectMechanism.GeckoPoliciesJson){
     string installDir=Path.GetDirectoryName(b.Exe??"")??"";
     string pPath=Path.Combine(installDir,"distribution","policies.json");
     item.RequiresElevation=true;
     item.RequiresRestart=true;
     item.TargetDescription=pPath;
     item.PlannedKeys=new[]{pPath};
     var previous=mb?.PoliciesJsonEntries.FirstOrDefault(e=>string.Equals(e.Path,pPath,StringComparison.OrdinalIgnoreCase));
     item.AlreadyAppliedByAgdns=previous!=null&&PoliciesFileMatches(store,previous);
     if(previous!=null&&(!item.AlreadyAppliedByAgdns||(previous.FileExistedBefore&&PoliciesJsonHasForeignConflict(previous.OriginalContent,options.FirefoxSplitMode,options.QuicCompat)))){
      item.ForeignConflict=true;
      item.ForeignConflictKey=pPath;
     }
     if(!item.AlreadyAppliedByAgdns&&store.FileExists(pPath)){
      try{
       byte[] raw=store.ReadFileBytes(pPath,MaxBackupPoliciesJsonBytes);
       if(raw==null){item.ForeignConflict=true;item.ForeignConflictKey=pPath;}
       else{
        string text=DecodeUtf8StripBom(raw);
        if(PoliciesJsonHasForeignConflict(text,options.FirefoxSplitMode,options.QuicCompat)){
         item.ForeignConflict=true;
         item.ForeignConflictKey=pPath;
        }
       }
      }catch{
       item.ForeignConflict=true;
       item.ForeignConflictKey=pPath;
      }
     }
    }else if(mech==BrowserInjectMechanism.OperaLocalState){
     string lsPath=OperaLocalStatePathFor(b,store);
     item.RequiresElevation=false;
     item.RequiresClose=true;
     item.TargetDescription=lsPath;
     item.PlannedKeys=new[]{lsPath+" (dns_over_https.mode=off)"};
     item.AlreadyAppliedByAgdns=ub!=null&&ub.OperaEntries.Any(e=>string.Equals(e.LocalStatePath,lsPath,StringComparison.OrdinalIgnoreCase));
    }
    items.Add(item);
   }
   return new BrowserInjectPlan{Items=items.ToArray()};
  }

  static bool FirefoxPrefBlobCoversGoogle(string jsonBlob) {
   if(string.IsNullOrWhiteSpace(jsonBlob))return false;
   try{
    using var doc=JsonDocument.Parse(jsonBlob);
    if(doc.RootElement.ValueKind!=JsonValueKind.Object)return false;
    if(!doc.RootElement.TryGetProperty("network.trr.excluded-domains",out var prop))return false;
    string val=prop.ValueKind==JsonValueKind.String?prop.GetString()
     :(prop.ValueKind==JsonValueKind.Object&&prop.TryGetProperty("Value",out var v)&&v.ValueKind==JsonValueKind.String?v.GetString():null);
    return BrowserCatalog.ExcludedDomainsCoverGoogle(BrowserCatalog.SplitDomainList(val));
   }catch{return false;}
  }

  static bool PoliciesJsonHasForeignConflict(string jsonText,bool splitMode,bool quicCompat=false) {
   try{
    using var doc=JsonDocument.Parse(jsonText);
    if(doc.RootElement.ValueKind!=JsonValueKind.Object)return true;
    if(!doc.RootElement.TryGetProperty("policies",out var ps))return false;
    if(ps.ValueKind!=JsonValueKind.Object)return true;
    if((splitMode||quicCompat)&&ps.TryGetProperty("Preferences",out var preferences)&&preferences.ValueKind!=JsonValueKind.Object)return true;
    if(ps.TryGetProperty("DNSOverHTTPS",out var dns)&&dns.ValueKind!=JsonValueKind.Object)return true;
    if(splitMode){
     if(ps.TryGetProperty("Preferences",out var prefs)&&prefs.ValueKind==JsonValueKind.Object&&prefs.TryGetProperty("network.trr.excluded-domains",out var ex)){
      string val=ex.ValueKind==JsonValueKind.String?ex.GetString()
       :(ex.ValueKind==JsonValueKind.Object&&ex.TryGetProperty("Value",out var v)&&v.ValueKind==JsonValueKind.String?v.GetString():null);
      if(!BrowserCatalog.ExcludedDomainsCoverGoogle(BrowserCatalog.SplitDomainList(val)))return true;
     }
     if(ps.TryGetProperty("DNSOverHTTPS",out var doh)&&doh.ValueKind==JsonValueKind.Object
      &&doh.TryGetProperty("Enabled",out var en)&&en.ValueKind==JsonValueKind.True
      &&doh.TryGetProperty("Locked",out var lk)&&lk.ValueKind==JsonValueKind.True){
      var exList=new List<string>();
      if(doh.TryGetProperty("ExcludedDomains",out var arr)&&arr.ValueKind==JsonValueKind.Array){
       foreach(var item in arr.EnumerateArray())if(item.ValueKind==JsonValueKind.String)exList.AddRange(BrowserCatalog.SplitDomainList(item.GetString()));
      }
      if(!BrowserCatalog.ExcludedDomainsCoverGoogle(exList))return true;
     }
    }else{
     if(ps.TryGetProperty("DNSOverHTTPS",out var doh)&&doh.ValueKind==JsonValueKind.Object){
       if(doh.TryGetProperty("Enabled",out var en)&&en.ValueKind!=JsonValueKind.False)return true;
       if(doh.TryGetProperty("Locked",out var lk)&&lk.ValueKind!=JsonValueKind.True)return true;
     }
    }
    if(quicCompat){
     if(ps.TryGetProperty("DisableEncryptedClientHello",out var ech)&&ech.ValueKind!=JsonValueKind.True)return true;
     if(ps.TryGetProperty("Preferences",out var prefs)&&prefs.ValueKind==JsonValueKind.Object
      &&prefs.TryGetProperty("network.http.http3.enable",out var h3)){
      if(h3.ValueKind!=JsonValueKind.False&&!(h3.ValueKind==JsonValueKind.Object&&h3.TryGetProperty("Value",out var h3v)&&h3v.ValueKind==JsonValueKind.False))return true;
     }
    }
    return false;
   }catch{return true;}
  }

  static string ReadExistingFirefoxUserExcludedDomains(BrowserInfo b,IBrowserEnv env) {
   var k=BrowserCatalog.FindKnownById(b.Id);
   if(k==null||string.IsNullOrEmpty(k.FirefoxRoot))return "";
   string root=Path.Combine(env.Dir("AppData"),k.FirefoxRoot);
   string installDir=Path.GetDirectoryName(b.Exe??"")??"";
   string prof=BrowserCatalog.FirefoxProfileDir(env.ReadText(Path.Combine(root,"profiles.ini")),root,installDir,env.ReadText(Path.Combine(root,"installs.ini")));
   if(string.IsNullOrEmpty(prof))return "";
   string combined=(env.ReadText(Path.Combine(prof,"prefs.js"))??"")+"\n"+(env.ReadText(Path.Combine(prof,"user.js"))??"");
   var m=System.Text.RegularExpressions.Regex.Matches(combined,@"(?m)^[ \t]*user_pref\(\s*""network\.trr\.excluded-domains""\s*,\s*""([^""]*)""\s*\)\s*;");
   return m.Count>0?m[m.Count-1].Groups[1].Value:"";
  }

  public static string BuildMergedFirefoxExcludedDomains(string existingUserDomains) {
   var list=new List<string>();
   void Add(string d){
    string clean=(d??"").Trim().Trim('.').ToLowerInvariant();
    if(clean.Length>0&&!list.Contains(clean,StringComparer.OrdinalIgnoreCase))list.Add(clean);
   }
   foreach(string ex in BrowserCatalog.SplitDomainList(existingUserDomains))Add(ex);
   foreach(string g in ProfileCatalog.BuiltIn.FirefoxExcludedDomains())Add(g);
   return string.Join(",",list);
  }

  // Elevated machine-policy injector (Chrome, Edge, Brave, Yandex, Vivaldi, Chromium, Thorium, Firefox, Gecko forks).
  // Runs under Engine.ps1 operation.lock or in unit tests with MemoryBrowserPolicyStore.
  public static BrowserInjectResult ApplyMachinePolicies(IEnumerable<BrowserInfo> targets,IBrowserEnv env,IBrowserPolicyStore store=null,BrowserInjectOptions options=null) {
   try{return ApplyMachineCore(targets,env,store,options);}
   catch(IOException ex) when(ex.Message.StartsWith("BROWSER_POLICY_FOREIGN_CONFLICT:",StringComparison.Ordinal)){return Failure(ex.Message,"BROWSER_POLICY_FOREIGN_CONFLICT");}
   catch(Exception ex){return Failure("Browser policies could not be applied: "+ex.Message);}
  }

  static BrowserInjectResult ApplyMachineCore(IEnumerable<BrowserInfo> targets,IBrowserEnv env,IBrowserPolicyStore store,BrowserInjectOptions options) {
   store??=new LiveBrowserPolicyStore();
   options??=new BrowserInjectOptions();
   var targetList=(targets??Array.Empty<BrowserInfo>()).Where(b=>b!=null&&MechanismFor(b)!=BrowserInjectMechanism.None&&MechanismFor(b)!=BrowserInjectMechanism.OperaLocalState).ToArray();
   if(targetList.Length==0){
     return Failure("No selected machine-policy browser is available","NO_BROWSERS_TO_INJECT");
   }

   // Phase 1: pre-flight plan & BO-02 foreign policy check BEFORE any write!
   var plan=Plan(targetList,env,store,options);
   var conflicts=plan.Items.Where(i=>i.ForeignConflict).ToArray();
   if(conflicts.Length>0){
    return new BrowserInjectResult{
     Ok=false,
     Code="BROWSER_POLICY_FOREIGN_CONFLICT",
     Detail=string.Join("; ",conflicts.Select(c=>c.BrowserName+": "+c.ForeignConflictKey)),
     ForeignConflictBrowserIds=conflicts.Select(c=>c.BrowserId).ToArray()
    };
   }

   // Phase 2: apply with pre-image backup (BO-03).
   var backup=ReadMachineBackup(store);
   if(backup==null&&BackupPresent(store,store.MachineBackupPath))return Failure("Browser policy backup is unreadable; retained");
   backup??=new BrowserMachineBackup();
   var appliedIds=new List<string>();
   var restartIds=new List<string>();
   string nowUtc=DateTime.UtcNow.ToString("o");

   // Helper: remove AGDNS-owned registry entries for a given policy root that are no longer desired on mode/option switch.
   void PruneObsoleteOwnedRegValues(string policyRoot,HashSet<string> desiredKeyTags) {
    var removed=new List<BrowserRegistryBackupEntry>();
    var candKeys=new List<string>();
    foreach(var entry in backup.RegistryEntries){
     if(!string.Equals(PolicyRootForSubKey(entry.SubKey),policyRoot,StringComparison.OrdinalIgnoreCase))continue;
     string tag=entry.SubKey+"|"+entry.ValueName;
     if(desiredKeyTags.Contains(tag))continue;
     if(!RegistryEntryMatches(store,entry))throw new IOException("BROWSER_POLICY_FOREIGN_CONFLICT: "+tag);
     if(entry.ExistedBefore&&entry.PreviousValue!=null){
      object prevObj=string.Equals(entry.PreviousKind,"DWord",StringComparison.OrdinalIgnoreCase)?(object)int.Parse(entry.PreviousValue,System.Globalization.CultureInfo.InvariantCulture):entry.PreviousValue;
      store.SetRegValue(entry.SubKey,entry.ValueName,prevObj,entry.PreviousKind);
     }else store.DeleteRegValue(entry.SubKey,entry.ValueName);
     removed.Add(entry);
     if(entry.CreatedSubKeys!=null)foreach(string sk in entry.CreatedSubKeys)if(!candKeys.Contains(sk,StringComparer.OrdinalIgnoreCase))candKeys.Add(sk);
    }
    foreach(var r in removed)backup.RegistryEntries.Remove(r);
    foreach(string sk in candKeys.OrderByDescending(s=>s.Count(c=>c=='\\')).ThenByDescending(s=>s.Length)){
     if(store.IsRegKeyEmpty(sk))store.DeleteEmptyRegSubKey(sk);
     else{
      // Changing mode may keep a sibling value under a parent we created.
      var successor=backup.RegistryEntries.FirstOrDefault(e=>(e.SubKey+"\\").StartsWith(sk+"\\",StringComparison.OrdinalIgnoreCase));
      if(successor!=null)successor.CreatedSubKeys=successor.CreatedSubKeys.Append(sk).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
     }
    }
   }

   // Pre-collect all detected Firefox/Gecko installs so shared HKLM\SOFTWARE\Policies\Mozilla\Firefox merges user exclusions across every install!
   BrowserInfo[] allDetectedForMerge=null;
   string CollectMergedFirefoxUserExclusions(string sharedPolicyRoot,BrowserInfo fallbackBrowser) {
    allDetectedForMerge??=BrowserCatalog.Detect(env).ToArray();
    var parts=new List<string>();
    foreach(var cand in allDetectedForMerge.Concat(targetList)){
     if(cand==null)continue;
     var ck=BrowserCatalog.FindKnownById(cand.Id);
     if(ck==null||!string.Equals(ck.PolicyRoot,sharedPolicyRoot,StringComparison.OrdinalIgnoreCase))continue;
     string ex=ReadExistingFirefoxUserExcludedDomains(cand,env);
     if(!string.IsNullOrWhiteSpace(ex))parts.Add(ex);
    }
    if(parts.Count==0&&fallbackBrowser!=null){
     string ex=ReadExistingFirefoxUserExcludedDomains(fallbackBrowser,env);
     if(!string.IsNullOrWhiteSpace(ex))parts.Add(ex);
    }
    return string.Join(",",parts);
   }

   // Deduplicate shared HKLM policy keys (e.g. multiple Firefox channels share SOFTWARE\Policies\Mozilla\Firefox).
   var writtenKeysThisRun=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   bool WriteOwnedReg(BrowserInfo browser,string subKey,string name,object value,string kind,out bool changed,bool splitPreferences=false){
    changed=false;
    string tag=subKey+"|"+name;
    if(writtenKeysThisRun.Contains(tag))return true;
    string expected=RegValueString(value,kind);
    var entry=backup.RegistryEntries.FirstOrDefault(e=>string.Equals(e.SubKey,subKey,StringComparison.OrdinalIgnoreCase)&&string.Equals(e.ValueName,name,StringComparison.OrdinalIgnoreCase));
    bool exists=store.TryGetRegValue(true,subKey,name,out var current,out var currentKind);
    if(entry!=null){
     if(!exists||!SameRegValue(current,currentKind,entry.AppliedValue,entry.ValueKind))
      throw new IOException("BROWSER_POLICY_FOREIGN_CONFLICT: "+tag);
     if(SameRegValue(current,currentKind,expected,kind)){writtenKeysThisRun.Add(tag);return true;}
    }else{
     if(exists){
      if(SameRegValue(current,currentKind,expected,kind)||(splitPreferences&&currentKind=="String"&&FirefoxPrefBlobCoversGoogle((string)current)))return false;
      throw new IOException("BROWSER_POLICY_FOREIGN_CONFLICT: "+tag);
     }
     entry=new BrowserRegistryBackupEntry{BrowserId=browser.Id,SubKey=subKey,ValueName=name,ValueKind=kind,AppliedUtc=nowUtc};
     backup.RegistryEntries.Add(entry);
    }
    // Never claim a value on intent alone. A pending-only match requires manual reconciliation.
    entry.PendingValue=expected;
    SaveMachineBackup(store,backup);
    if(!exists&&!store.RegKeyExists(true,subKey)){
     entry.CreatedSubKeys=store.EnsureRegSubKeyChain(subKey);
     SaveMachineBackup(store,backup);
    }
    if(store.TryGetRegValue(true,subKey,name,out current,out currentKind)!=exists||
       (exists&&!SameRegValue(current,currentKind,entry.AppliedValue,entry.ValueKind)))
     throw new IOException("BROWSER_POLICY_FOREIGN_CONFLICT: "+tag);
    store.SetRegValue(subKey,name,value,kind);
    entry.AppliedValue=expected;entry.PendingValue=null;entry.ValueKind=kind;entry.AppliedUtc=nowUtc;
    if(!RegistryEntryMatches(store,entry))throw new IOException("Browser registry verification failed: "+tag);
    SaveMachineBackup(store,backup);
    writtenKeysThisRun.Add(tag);
    changed=true;
    return true;
   }

   foreach(var b in targetList){
    var mech=MechanismFor(b);
    var k=BrowserCatalog.FindKnownById(b.Id);
    bool running=store.IsProcessRunning(b.Exe,Path.GetFileNameWithoutExtension(b.Exe??""));

    if(mech==BrowserInjectMechanism.ChromiumRegistry){
     var pairs=new List<(string Name,object Val,string Kind)>{
      ("DnsOverHttpsMode","off","String"),
      ("BuiltInDnsClientEnabled",0,"DWord")
     };
     if(options.QuicCompat){
      pairs.Add(("EncryptedClientHelloEnabled",0,"DWord"));
      pairs.Add(("QuicAllowed",0,"DWord"));
     }
     var desiredTags=new HashSet<string>(pairs.Select(p=>k.Policy+"|"+p.Name),StringComparer.OrdinalIgnoreCase);
     PruneObsoleteOwnedRegValues(PolicyRootForSubKey(k.Policy),desiredTags);
     bool anyChanged=false;
     foreach(var (vName,vObj,vKind) in pairs){
      WriteOwnedReg(b,k.Policy,vName,vObj,vKind,out bool pairChanged);
      if(pairChanged)anyChanged=true;
     }
     if(anyChanged){
      UpsertAppliedSummary(backup,new BrowserAppliedSummary{
       BrowserId=b.Id,BrowserName=b.Name,Exe=b.Exe,Mechanism="ChromiumRegistry",
       Mode=options.QuicCompat?"DohOff+QuicCompat":"DohOff",
       RequiresRestart=options.QuicCompat||running,RunningAtApply=running,QuicCompat=options.QuicCompat,AppliedUtc=nowUtc
      });
      appliedIds.Add(b.Id);
      if(running)restartIds.Add(b.Id);
     }
    }else if(mech==BrowserInjectMechanism.FirefoxRegistry){
     string root=k.PolicyRoot;
     string dohKey=root+@"\DNSOverHTTPS";
     var desiredTags=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
     if(options.FirefoxSplitMode){
      desiredTags.Add(root+"|Preferences");
      if(options.QuicCompat)desiredTags.Add(root+"|DisableEncryptedClientHello");
     }else{
      desiredTags.Add(dohKey+"|Enabled");
      desiredTags.Add(dohKey+"|Locked");
      if(options.QuicCompat)desiredTags.Add(root+"|DisableEncryptedClientHello");
     }
     PruneObsoleteOwnedRegValues(PolicyRootForSubKey(root),desiredTags);


     bool anyChanged=false;
     if(options.FirefoxSplitMode){
      string merged=BuildMergedFirefoxExcludedDomains(CollectMergedFirefoxUserExclusions(root,b));
      var prefObj=new JsonObject{
       ["network.trr.excluded-domains"]=new JsonObject{["Value"]=merged,["Status"]="locked"}
      };
      if(options.QuicCompat){
       prefObj["network.http.http3.enable"]=new JsonObject{["Value"]=false,["Status"]="locked"};
      }
      string prefJson=prefObj.ToJsonString();
      WriteOwnedReg(b,root,"Preferences",prefJson,"String",out bool pChg,splitPreferences:true);
      if(pChg)anyChanged=true;
      if(options.QuicCompat){WriteOwnedReg(b,root,"DisableEncryptedClientHello",1,"DWord",out bool eChg);if(eChg)anyChanged=true;}
     }else{
      // Mozilla Policies.sys.mjs requires Locked=1 alongside Enabled=0 so user_pref("network.trr.mode", 2/3) in prefs.js is overridden.
      WriteOwnedReg(b,dohKey,"Enabled",0,"DWord",out bool enChg);if(enChg)anyChanged=true;
      WriteOwnedReg(b,dohKey,"Locked",1,"DWord",out bool lkChg);if(lkChg)anyChanged=true;
      if(options.QuicCompat){WriteOwnedReg(b,root,"DisableEncryptedClientHello",1,"DWord",out bool eChg);if(eChg)anyChanged=true;}
     }
     if(anyChanged){
      UpsertAppliedSummary(backup,new BrowserAppliedSummary{
       BrowserId=b.Id,BrowserName=b.Name,Exe=b.Exe,Mechanism="FirefoxRegistry",
       Mode=options.FirefoxSplitMode?"SplitExcludedDomains":"DirectDisable",
       RequiresRestart=true,RunningAtApply=running,QuicCompat=options.QuicCompat,AppliedUtc=nowUtc
      });
      appliedIds.Add(b.Id);
      if(running)restartIds.Add(b.Id);
     }
    }else if(mech==BrowserInjectMechanism.GeckoPoliciesJson){
     string installDir=Path.GetDirectoryName(b.Exe??"")??"";
     string distDir=Path.Combine(installDir,"distribution");
     string pPath=Path.Combine(distDir,"policies.json");
     store.VerifyNoReparse(pPath,allowMissingTail:true);
     bool existed=store.FileExists(pPath);
     bool distCreated=!store.DirectoryExists(distDir);
     var exEntry=backup.PoliciesJsonEntries.FirstOrDefault(e=>string.Equals(e.Path,pPath,StringComparison.OrdinalIgnoreCase));
     if(exEntry!=null&&!PoliciesFileMatches(store,exEntry))return Failure(pPath,"BROWSER_POLICY_FOREIGN_CONFLICT");
     // Rebuild every mode from the same preimage. Merging into our last output
     // would leave DNSOverHTTPS.Locked or a previous QUIC override in place.
     byte[] origBytes=exEntry!=null?OriginalPoliciesBytes(exEntry):existed?store.ReadFileBytes(pPath,MaxBackupPoliciesJsonBytes):null;
     string origText=origBytes!=null?DecodeUtf8StripBom(origBytes):null;
     string origSha=origBytes!=null?Sha256Hex(origBytes):null;
     if(origText!=null&&PoliciesJsonHasForeignConflict(origText,options.FirefoxSplitMode,options.QuicCompat))
      return Failure(pPath,"BROWSER_POLICY_FOREIGN_CONFLICT");

     JsonObject rootObj=origText!=null?JsonNode.Parse(origText).AsObject():new JsonObject();
     if(!(rootObj["policies"] is JsonObject policiesObj)){policiesObj=new JsonObject();rootObj["policies"]=policiesObj;}
     string merged=null;
     if(options.FirefoxSplitMode){
      merged=BuildMergedFirefoxExcludedDomains(ReadExistingFirefoxUserExcludedDomains(b,env));
      if(!(policiesObj["Preferences"] is JsonObject prefsObj)){prefsObj=new JsonObject();policiesObj["Preferences"]=prefsObj;}
      if(!prefsObj.ContainsKey("network.trr.excluded-domains"))prefsObj["network.trr.excluded-domains"]=new JsonObject{["Value"]=merged,["Status"]="locked"};
      if(options.QuicCompat){
       if(!prefsObj.ContainsKey("network.http.http3.enable"))prefsObj["network.http.http3.enable"]=new JsonObject{["Value"]=false,["Status"]="locked"};
       policiesObj["DisableEncryptedClientHello"]=true;
      }
     }else{
      if(!(policiesObj["DNSOverHTTPS"] is JsonObject dohObj)){dohObj=new JsonObject();policiesObj["DNSOverHTTPS"]=dohObj;}
      dohObj["Enabled"]=false;
      dohObj["Locked"]=true;
      if(options.QuicCompat){
       policiesObj["DisableEncryptedClientHello"]=true;
       if(!(policiesObj["Preferences"] is JsonObject prefsObj)){prefsObj=new JsonObject();policiesObj["Preferences"]=prefsObj;}
       if(!prefsObj.ContainsKey("network.http.http3.enable"))prefsObj["network.http.http3.enable"]=new JsonObject{["Value"]=false,["Status"]="locked"};
      }
     }
     string outJson=rootObj.ToJsonString(JsonOpts);
     byte[] outBytes=Utf8NoBom.GetBytes(outJson);
     string postSha=Sha256Hex(outBytes);
     if(exEntry==null){
      exEntry=new BrowserPoliciesJsonBackupEntry{
       BrowserId=b.Id,Path=pPath,FileExistedBefore=existed,DistributionDirCreated=distCreated,
       PreimageSha256=origSha,OriginalContent=origText
      };
      backup.PoliciesJsonEntries.Add(exEntry);
     }
     bool fileChanged=postSha!=exEntry.PostimageSha256;
     if(fileChanged){
      exEntry.PendingSha256=postSha;
      SaveMachineBackup(store,backup);
      if(!FileStillMatches(store,pPath,exEntry.PostimageSha256??origSha))return Failure(pPath,"BROWSER_POLICY_FOREIGN_CONFLICT");
      store.WriteFileBytesAtomic(pPath,outBytes,protectMachineAcl:false);
      if(!FileStillMatches(store,pPath,postSha))return Failure("Browser file verification failed: "+pPath);
      exEntry.PostimageSha256=postSha;
      exEntry.PendingSha256=null;
     }
     if(fileChanged){
      exEntry.AppliedExcludedDomains=merged;exEntry.Mode=options.FirefoxSplitMode?"SplitExcludedDomains":"DirectDisable";exEntry.QuicCompat=options.QuicCompat;exEntry.AppliedUtc=nowUtc;
      UpsertAppliedSummary(backup,new BrowserAppliedSummary{
       BrowserId=b.Id,BrowserName=b.Name,Exe=b.Exe,Mechanism="GeckoPoliciesJson",
       Mode=options.FirefoxSplitMode?"SplitExcludedDomains":"DirectDisable",
       RequiresRestart=true,RunningAtApply=running,QuicCompat=options.QuicCompat,AppliedUtc=nowUtc
      });
      SaveMachineBackup(store,backup);
      appliedIds.Add(b.Id);
      if(running)restartIds.Add(b.Id);
     }
    }
   }

   SaveMachineBackup(store,backup);
   bool needsRestart=restartIds.Count>0;
   return new BrowserInjectResult{
    Ok=true,
    Code=appliedIds.Count==0?"BROWSER_INJECT_NO_CHANGES":(needsRestart?"BROWSER_INJECT_RESTART_REQUIRED":"BROWSER_INJECT_APPLIED"),
    Detail=appliedIds.Count==0?"Selected DNS settings already match; no values written":(needsRestart?"Policies applied; restart required for: "+string.Join(", ",restartIds):"Policies applied dynamically for: "+string.Join(", ",appliedIds)),
    RequiresRestart=needsRestart,
    AppliedBrowserIds=appliedIds.ToArray(),
    RestartRequiredBrowserIds=restartIds.ToArray()
   };
  }

  static void UpsertAppliedSummary(BrowserMachineBackup backup,BrowserAppliedSummary s) {
   backup.AppliedBrowsers.RemoveAll(x=>string.Equals(x.BrowserId,s.BrowserId,StringComparison.OrdinalIgnoreCase));
   backup.AppliedBrowsers.Add(s);
  }

  // Symmetric rollback of machine policies (BO-04): verifies each value still equals AppliedValue before removing!
  // Never removes a key manually modified by the user/admin after inject, and cleanly deletes empty parent keys created by AGDNS.
  public static BrowserInjectResult RollbackMachinePolicies(IBrowserPolicyStore store=null,string onlyBrowserId=null) {
   try{return RollbackMachineCore(store,onlyBrowserId);}
   catch(Exception ex){return Failure("Browser policy rollback incomplete; backup retained: "+ex.Message);}
  }

  static BrowserInjectResult RollbackMachineCore(IBrowserPolicyStore store,string onlyBrowserId) {
   store??=new LiveBrowserPolicyStore();
   var backup=ReadMachineBackup(store);
   if(backup==null&&BackupPresent(store,store.MachineBackupPath))return Failure("Browser policy backup is unreadable; retained");
   if(backup==null||(backup.RegistryEntries.Count==0&&backup.PoliciesJsonEntries.Count==0&&backup.AppliedBrowsers.Count==0)){
    return new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_ROLLED_BACK",Detail="No machine browser policies to roll back"};
   }
   var rolledBackIds=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   var drifted=new List<string>();
   var keepReg=new List<BrowserRegistryBackupEntry>();
   var keepJson=new List<BrowserPoliciesJsonBackupEntry>();
   var candidateEmptyKeys=new List<string>();
   bool backupChanged=false;

   var remainingBrowsers=string.IsNullOrEmpty(onlyBrowserId)
    ?new List<BrowserAppliedSummary>()
    :backup.AppliedBrowsers.Where(a=>!string.Equals(a.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase)).ToList();
   string onlyPolicyRoot=!string.IsNullOrEmpty(onlyBrowserId)?SharedPolicyRootForBrowser(onlyBrowserId):null;

   foreach(var entry in backup.RegistryEntries){
    if(!string.IsNullOrEmpty(onlyBrowserId)){
     string entryRoot=PolicyRootForSubKey(entry.SubKey);
     bool targetsEntry=string.Equals(entry.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase)
      ||(!string.IsNullOrEmpty(onlyPolicyRoot)&&string.Equals(entryRoot,onlyPolicyRoot,StringComparison.OrdinalIgnoreCase));
     if(!targetsEntry){keepReg.Add(entry);continue;}
     // Shared policy root safety (e.g. Firefox Release + Developer Edition): if another remaining browser still relies
     // on this shared policy root, re-assign ownership to that sibling instead of removing its active policy!
    var sibling=remainingBrowsers.FirstOrDefault(a=>string.Equals(SharedPolicyRootForBrowser(a.BrowserId),entryRoot,StringComparison.OrdinalIgnoreCase));
    if(sibling!=null){
     // G08: keep the shared HKLM policy active for sibling, and do NOT claim onlyBrowserId was rolled back from disk.
     if(!string.Equals(entry.BrowserId,sibling.BrowserId,StringComparison.OrdinalIgnoreCase))backupChanged=true;
     entry.BrowserId=sibling.BrowserId;
     keepReg.Add(entry);
     drifted.Add(onlyBrowserId+":SHARED_POLICY_RETAINED_FOR_"+sibling.BrowserId);
     continue;
    }
    }
    if(entry!=null&&store.TryGetRegValue(true,entry.SubKey,entry.ValueName,out var curVal,out var curKind)){
     if(entry.PendingValue!=null&&SameRegValue(curVal,curKind,entry.PendingValue,entry.ValueKind)){
      if(backupChanged){
       backup.RegistryEntries=keepReg.Concat(backup.RegistryEntries.Skip(backup.RegistryEntries.IndexOf(entry))).ToList();
       SaveMachineBackup(store,backup);
      }
      return Failure("Pending browser policy requires review (run Re-check / Retry rollback after confirming no other AGDNS instance is running): "+entry.SubKey+"\\"+entry.ValueName);
     }
     if(SameRegValue(curVal,curKind,entry.AppliedValue,entry.ValueKind)){
      if(entry.ExistedBefore&&entry.PreviousValue!=null){
       object prevObj=string.Equals(entry.PreviousKind,"DWord",StringComparison.OrdinalIgnoreCase)?(object)int.Parse(entry.PreviousValue,System.Globalization.CultureInfo.InvariantCulture):entry.PreviousValue;
       store.SetRegValue(entry.SubKey,entry.ValueName,prevObj,entry.PreviousKind);
      }else{
       store.DeleteRegValue(entry.SubKey,entry.ValueName);
       if(RegistryEntryMatches(store,entry))return Failure("Browser policy deletion unconfirmed: "+entry.SubKey+"\\"+entry.ValueName);
      }
      backupChanged=true;
      if(!string.IsNullOrEmpty(onlyBrowserId))rolledBackIds.Add(onlyBrowserId);
      else if(!string.IsNullOrEmpty(entry.BrowserId))rolledBackIds.Add(entry.BrowserId);
     }else{
      // User or administrator manually modified the key after inject -> preserve their edit (BO-04)
      // and keep the unfinished journal entry so repeated rollback still sees it.
      drifted.Add(@"HKLM\"+entry.SubKey+"\\"+entry.ValueName);
      keepReg.Add(entry);
     }
    }else{
     backupChanged=true;
     if(!string.IsNullOrEmpty(onlyBrowserId))rolledBackIds.Add(onlyBrowserId);
     else if(!string.IsNullOrEmpty(entry.BrowserId))rolledBackIds.Add(entry.BrowserId);
    }
    if(entry.CreatedSubKeys!=null){
     foreach(string sk in entry.CreatedSubKeys)if(!candidateEmptyKeys.Contains(sk,StringComparer.OrdinalIgnoreCase))candidateEmptyKeys.Add(sk);
    }
   }

   // Remove empty parent keys created by AGDNS (deepest path first) so "Managed by your organization" disappears cleanly!
   foreach(string sk in candidateEmptyKeys.OrderByDescending(s=>s.Count(c=>c=='\\')).ThenByDescending(s=>s.Length)){
    if(store.IsRegKeyEmpty(sk))store.DeleteEmptyRegSubKey(sk);
   }

   foreach(var entry in backup.PoliciesJsonEntries){
    if(!string.IsNullOrEmpty(onlyBrowserId)&&!string.Equals(entry.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase)){
     keepJson.Add(entry);continue;
    }
    if(store.FileExists(entry.Path)){
     byte[] curBytes=store.ReadFileBytes(entry.Path,MaxFileBytes);
     if(curBytes==null){
      if(backupChanged){
       backup.RegistryEntries=keepReg;
       backup.PoliciesJsonEntries=keepJson.Concat(backup.PoliciesJsonEntries.Skip(backup.PoliciesJsonEntries.IndexOf(entry))).ToList();
       SaveMachineBackup(store,backup);
      }
      return Failure("Browser policy disappeared during rollback: "+entry.Path);
     }
     string curSha=Sha256Hex(curBytes);
     if(entry.PendingSha256==curSha){
      if(backupChanged){
       backup.RegistryEntries=keepReg;
       backup.PoliciesJsonEntries=keepJson.Concat(backup.PoliciesJsonEntries.Skip(backup.PoliciesJsonEntries.IndexOf(entry))).ToList();
       SaveMachineBackup(store,backup);
      }
      return Failure("Pending browser file requires review (run Re-check / Retry rollback after confirming no other AGDNS instance is running): "+entry.Path);
     }
     if(string.Equals(curSha,entry.PostimageSha256,StringComparison.OrdinalIgnoreCase)){
      if(entry.FileExistedBefore){
       store.WriteFileBytesAtomic(entry.Path,OriginalPoliciesBytes(entry),protectMachineAcl:false);
       if(!FileStillMatches(store,entry.Path,entry.PreimageSha256))return Failure("Browser policy restore unconfirmed: "+entry.Path);
       if(!string.IsNullOrEmpty(entry.BrowserId))rolledBackIds.Add(entry.BrowserId);
      }else{
       store.DeleteFileIfExists(entry.Path);
       if(store.FileExists(entry.Path))return Failure("Browser policy deletion unconfirmed: "+entry.Path);
       if(entry.DistributionDirCreated){
        string distDir=Path.GetDirectoryName(entry.Path);
        if(!string.IsNullOrEmpty(distDir))store.DeleteEmptyDirectory(distDir);
       }
       if(!string.IsNullOrEmpty(entry.BrowserId))rolledBackIds.Add(entry.BrowserId);
      }
      backupChanged=true;
     }else{
      drifted.Add(entry.Path);
      keepJson.Add(entry);
     }
    }else{
     backupChanged=true;
     if(!string.IsNullOrEmpty(entry.BrowserId))rolledBackIds.Add(entry.BrowserId);
    }
   }

   var keptIds=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   foreach(var e in keepReg)if(!string.IsNullOrEmpty(e.BrowserId))keptIds.Add(e.BrowserId);
   foreach(var e in keepJson)if(!string.IsNullOrEmpty(e.BrowserId))keptIds.Add(e.BrowserId);
   int browsersBefore=backup.AppliedBrowsers.Count;
   if(string.IsNullOrEmpty(onlyBrowserId))
    backup.AppliedBrowsers.RemoveAll(a=>!keptIds.Contains(a.BrowserId));
   else
    backup.AppliedBrowsers.RemoveAll(a=>string.Equals(a.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase)&&!keptIds.Contains(a.BrowserId));
   if(backup.AppliedBrowsers.Count!=browsersBefore)backupChanged=true;
   backup.RegistryEntries=keepReg;
   backup.PoliciesJsonEntries=keepJson;

   if(backupChanged)SaveMachineBackup(store,backup);
   return new BrowserInjectResult{
    Ok=true,
    Code="BROWSER_INJECT_ROLLED_BACK",
    Detail=drifted.Count>0?"Rolled back owned browser policies; manually modified entries retained: "+string.Join(", ",drifted):"All AGDNS browser policies removed cleanly",
    RolledBackBrowserIds=rolledBackIds.ToArray(),
    DriftedKeysRetained=drifted.ToArray()
   };
  }

  // Non-elevated Opera / Opera GX / Opera Air Local State atomic patcher (BO-05, BO-06).
  public static BrowserInjectResult ApplyOperaLocalState(BrowserInfo b,IBrowserPolicyStore store=null) {
   try{
    store??=new LiveBrowserPolicyStore();
    using var userLock=store.LockUserBackup();
    return ApplyOperaCore(b,store);
   }catch(Exception ex){return Failure("Opera Local State apply failed: "+ex.Message);}
  }

  static BrowserInjectResult ApplyOperaCore(BrowserInfo b,IBrowserPolicyStore store) {
   if(b==null||MechanismFor(b)!=BrowserInjectMechanism.OperaLocalState){
    return new BrowserInjectResult{Ok=false,Code="BROWSER_POLICY_FOREIGN_CONFLICT",Detail="Not an Opera Local State target"};
   }
   // BO-06: strictly refuse while opera.exe from this install directory is running!
   if(store.IsProcessRunning(b.Exe,"opera")){
    return new BrowserInjectResult{
     Ok=false,
     Code="BROWSER_INJECT_CLOSE_REQUIRED",
     Detail=b.Name+" is currently running; close it before patching Local State",
     RequiresClose=true,
     CloseRequiredBrowserIds=new[]{b.Id}
    };
   }
   string lsPath=OperaLocalStatePathFor(b,store);
   if(string.IsNullOrEmpty(lsPath)||!store.FileExists(lsPath)){
    return new BrowserInjectResult{Ok=false,Code="BROWSER_POLICY_FOREIGN_CONFLICT",Detail="Opera Local State not found: "+(lsPath??"(null)")};
   }
   byte[] origBytes;
   try{
    store.VerifyNoReparse(lsPath,allowMissingTail:false);
    origBytes=store.ReadFileBytes(lsPath,MaxFileBytes);
   }catch(Exception ex){
    return new BrowserInjectResult{Ok=false,Code="BROWSER_POLICY_FOREIGN_CONFLICT",Detail="Opera Local State cannot be safely read: "+ex.Message};
   }
   if(origBytes==null)return new BrowserInjectResult{Ok=false,Code="BROWSER_POLICY_FOREIGN_CONFLICT",Detail="Opera Local State not found: "+lsPath};
   string origSha=Sha256Hex(origBytes);
   JsonObject root;
   try{root=JsonNode.Parse(DecodeUtf8StripBom(origBytes)) as JsonObject;}
   catch{return new BrowserInjectResult{Ok=false,Code="BROWSER_POLICY_FOREIGN_CONFLICT",Detail="Opera Local State JSON is unreadable"};}
   if(root==null)return new BrowserInjectResult{Ok=false,Code="BROWSER_POLICY_FOREIGN_CONFLICT",Detail="Opera Local State root is not a JSON object"};

   bool hadDoh=root["dns_over_https"] is JsonObject;
   if(!hadDoh&&root.ContainsKey("dns_over_https"))return Failure("Invalid Opera DNS section","BROWSER_POLICY_FOREIGN_CONFLICT");
   JsonObject dohObj=hadDoh?(JsonObject)root["dns_over_https"]:new JsonObject();
   if(!hadDoh)root["dns_over_https"]=dohObj;
   bool hadMode=dohObj.TryGetPropertyValue("mode",out var prevModeNode);
   string prevMode=prevModeNode?.GetValueKind()==JsonValueKind.String?prevModeNode.GetValue<string>():null;
   if(hadMode&&prevMode==null)return Failure("Invalid Opera DNS mode","BROWSER_POLICY_FOREIGN_CONFLICT");
   var ub=ReadUserBackup(store);
   if(ub==null&&BackupPresent(store,store.UserBackupPath))return Failure("Opera backup is unreadable; retained");
   ub??=new BrowserUserBackup();
   var existing=ub.OperaEntries.FirstOrDefault(e=>string.Equals(e.LocalStatePath,lsPath,StringComparison.OrdinalIgnoreCase));
   if(existing!=null&&(existing.Pending||prevMode!=existing.AppliedMode))
    return Failure("Opera DNS mode changed or previous write unconfirmed; review backup","BROWSER_POLICY_FOREIGN_CONFLICT");
   if(prevMode=="off")return new BrowserInjectResult{
    Ok=true,Code="BROWSER_INJECT_NO_CHANGES",Detail="Opera DNS already off",
    AppliedBrowserIds=Array.Empty<string>()
   };
   dohObj["mode"]="off";

   byte[] outBytes=Utf8NoBom.GetBytes(root.ToJsonString());
   if(outBytes.Length>MaxFileBytes)return Failure("Opera Local State exceeds safety limit");
   string postSha=Sha256Hex(outBytes);
   var entry=new OperaLocalStateBackupEntry{
    BrowserId=b.Id,BrowserName=b.Name,ExePath=b.Exe,LocalStatePath=lsPath,
    PreimageSha256=origSha,PostimageSha256=postSha,HadDohSection=hadDoh,HadModeProperty=hadMode,
    PreviousMode=prevMode,AppliedMode="off",AppliedUtc=DateTime.UtcNow.ToString("o"),Pending=true
   };
   ub.OperaEntries.Add(entry);
   SaveUserBackup(store,ub);
   bool unchanged=FileStillMatches(store,lsPath,origSha);
   bool opened=store.IsProcessRunning(b.Exe,"opera");
   if(!unchanged||opened){
    ub.OperaEntries.Remove(entry);
    SaveUserBackup(store,ub);
    if(opened)return new BrowserInjectResult{Ok=false,Code="BROWSER_INJECT_CLOSE_REQUIRED",Detail="Opera started before write",RequiresClose=true,CloseRequiredBrowserIds=new[]{b.Id}};
    return Failure("Local State changed before write","BROWSER_POLICY_FOREIGN_CONFLICT");
   }
   store.WriteFileBytesAtomic(lsPath,outBytes,protectMachineAcl:false);
   if(!FileStillMatches(store,lsPath,postSha))return Failure("Opera Local State write unconfirmed; backup retained");
   entry.Pending=false;
   SaveUserBackup(store,ub);
   return new BrowserInjectResult{
    Ok=true,
    Code="BROWSER_INJECT_APPLIED",
    Detail="Opera Local State patched cleanly (dns_over_https.mode=off)",
    AppliedBrowserIds=new[]{b.Id}
   };
  }

  // Symmetric rollback for Opera Local State (BO-04, BO-05, BO-06).
  public static BrowserInjectResult RollbackOperaLocalState(IBrowserPolicyStore store=null,string onlyBrowserId=null) {
   try{
    store??=new LiveBrowserPolicyStore();
    if(!BackupPresent(store,store.UserBackupPath))return new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_ROLLED_BACK",Detail="No Opera Local State changes to roll back"};
    using var userLock=store.LockUserBackup();
    return RollbackOperaCore(store,onlyBrowserId);
   }catch(Exception ex){return Failure("Opera rollback incomplete; backup retained: "+ex.Message);}
  }

  static BrowserInjectResult RollbackOperaCore(IBrowserPolicyStore store,string onlyBrowserId) {
   var ub=ReadUserBackup(store);
   if(ub==null&&BackupPresent(store,store.UserBackupPath))return Failure("Opera backup is unreadable; retained");
   if(ub==null||ub.OperaEntries.Count==0){
    return new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_ROLLED_BACK",Detail="No Opera Local State changes to roll back"};
   }
   var rolledBack=new List<string>();
   var closeRequired=new List<string>();
   var drifted=new List<string>();
   var keep=new List<OperaLocalStateBackupEntry>();
   bool pendingPostimageDetected=false;
   bool incomplete=false;
   bool backupChanged=false;

   foreach(var entry in ub.OperaEntries){
    if(!string.IsNullOrEmpty(onlyBrowserId)&&!string.Equals(entry.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase)){
     keep.Add(entry);continue;
    }
    if(store.IsProcessRunning(entry.ExePath,"opera")){
     closeRequired.Add(entry.BrowserId);
     keep.Add(entry);
     continue;
    }
    if(!store.FileExists(entry.LocalStatePath)){
     rolledBack.Add(entry.BrowserId);backupChanged=true;continue;
    }
    byte[] curBytes;
    try{
     store.VerifyNoReparse(entry.LocalStatePath,allowMissingTail:false);
     curBytes=store.ReadFileBytes(entry.LocalStatePath,MaxFileBytes);
    }catch{
     keep.Add(entry);incomplete=true;continue;
    }
    if(curBytes==null){keep.Add(entry);incomplete=true;continue;}
    if(entry.Pending){
     string curSha=Sha256Hex(curBytes);
     if(curSha!=entry.PreimageSha256){
      if(!string.IsNullOrEmpty(entry.PostimageSha256)&&string.Equals(curSha,entry.PostimageSha256,StringComparison.OrdinalIgnoreCase))
       pendingPostimageDetected=true;
      keep.Add(entry);incomplete=true;
     }else backupChanged=true;
     continue;
    }
    JsonObject root;
    try{root=JsonNode.Parse(DecodeUtf8StripBom(curBytes)) as JsonObject;}
    catch{keep.Add(entry);incomplete=true;continue;}
    if(root==null){keep.Add(entry);incomplete=true;continue;}
    if(root["dns_over_https"] is JsonObject dohObj&&dohObj.TryGetPropertyValue("mode",out var modeNode)&&modeNode?.GetValueKind()==JsonValueKind.String){
     string curMode=modeNode.GetValue<string>();
     if(!string.Equals(curMode,entry.AppliedMode,StringComparison.Ordinal)){
      // User changed dns_over_https.mode manually after inject -> preserve their setting and keep the journal entry.
      drifted.Add(entry.LocalStatePath+":dns_over_https.mode");
      keep.Add(entry);
      continue;
     }
     if(entry.HadModeProperty&&entry.PreviousMode!=null)dohObj["mode"]=entry.PreviousMode;
     else dohObj.Remove("mode");
     if(!entry.HadDohSection&&dohObj.Count==0)root.Remove("dns_over_https");
     byte[] outBytes=Utf8NoBom.GetBytes(root.ToJsonString());
     try{
      if(!FileStillMatches(store,entry.LocalStatePath,Sha256Hex(curBytes))){keep.Add(entry);incomplete=true;continue;}
      if(store.IsProcessRunning(entry.ExePath,"opera")){keep.Add(entry);closeRequired.Add(entry.BrowserId);continue;}
      store.WriteFileBytesAtomic(entry.LocalStatePath,outBytes,protectMachineAcl:false);
      if(!FileStillMatches(store,entry.LocalStatePath,Sha256Hex(outBytes))){keep.Add(entry);incomplete=true;continue;}
     }
     catch{keep.Add(entry);incomplete=true;continue;}
    }else{drifted.Add(entry.LocalStatePath+":dns_over_https.mode");keep.Add(entry);continue;}
    rolledBack.Add(entry.BrowserId);
    backupChanged=true;
   }

   ub.OperaEntries=keep;
   if(backupChanged)SaveUserBackup(store,ub);
   if(closeRequired.Count>0){
    return new BrowserInjectResult{
     Ok=false,
     Code="BROWSER_INJECT_CLOSE_REQUIRED",
     Detail="Close Opera to finish rolling back Local State: "+string.Join(", ",closeRequired),
     RequiresClose=true,
     CloseRequiredBrowserIds=closeRequired.ToArray(),
     RolledBackBrowserIds=rolledBack.ToArray(),
     DriftedKeysRetained=drifted.ToArray()
    };
   }
   if(pendingPostimageDetected)
    return Failure("Pending Opera write detected; inspect Local State / browser-user-backup.json before retrying");
   if(incomplete)
    return Failure("Opera Local State unreadable, locked or pending; backup retained for retry");
   return new BrowserInjectResult{
    Ok=true,
    Code="BROWSER_INJECT_ROLLED_BACK",
    Detail=drifted.Count>0?"Opera Local State rolled back; manually changed entries preserved":"Opera Local State restored cleanly",
    RolledBackBrowserIds=rolledBack.ToArray(),
    DriftedKeysRetained=drifted.ToArray()
   };
  }

  internal static bool TryNormalizeBrowserSelection(string[] browserIds,out string[] cleanIds,out bool all,out BrowserInjectResult error) {
   cleanIds=Array.Empty<string>();all=false;error=null;
   if(browserIds==null||browserIds.Length==0){
    error=new BrowserInjectResult{Ok=false,Code="INVALID_BROWSER_SELECTION",Detail="Browser selection is empty; specify browser IDs or 'all'."};
    return false;
   }
   var list=browserIds.Select(x=>(x??"").Trim()).Where(x=>x.Length>0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
   if(list.Length==0){
    error=new BrowserInjectResult{Ok=false,Code="INVALID_BROWSER_SELECTION",Detail="Browser selection contains only separators/whitespace."};
    return false;
   }
   all=list.Any(id=>string.Equals(id,"all",StringComparison.OrdinalIgnoreCase));
   if(all&&list.Length>1){
    error=new BrowserInjectResult{Ok=false,Code="INVALID_BROWSER_SELECTION",Detail="Cannot mix 'all' with explicit browser IDs."};
    return false;
   }
   cleanIds=list;
   return true;
  }

  // Helper invoked by EngineChannel under operation.lock (elevated).
  internal static BrowserInjectResult ExecuteElevatedInject(string[] browserIds,bool quicCompat,bool firefoxSplitMode,string machineRoot) {
   if(!TryNormalizeBrowserSelection(browserIds,out var cleanIds,out bool all,out var err))return err;
   var env=new LiveBrowserEnv();
   var store=new LiveBrowserPolicyStore(machineRoot);
   var detected=BrowserCatalog.Detect(env);
   var targets=detected.Where(b=>MechanismFor(b)!=BrowserInjectMechanism.None&&MechanismFor(b)!=BrowserInjectMechanism.OperaLocalState
     &&(all||cleanIds.Contains(b.Id,StringComparer.OrdinalIgnoreCase))).ToArray();
   if(!all&&cleanIds.Any(id=>!targets.Any(b=>string.Equals(id,b.Id,StringComparison.OrdinalIgnoreCase))))
    return Failure("Requested browser disappeared before policy apply","NO_BROWSERS_TO_INJECT");
   return ApplyMachinePolicies(targets,env,store,new BrowserInjectOptions{QuicCompat=quicCompat,FirefoxSplitMode=firefoxSplitMode});
  }

  internal static BrowserInjectResult ExecuteElevatedRollback(string machineRoot,string onlyBrowserId=null) {
   var store=new LiveBrowserPolicyStore(machineRoot);
   return RollbackMachinePolicies(store,onlyBrowserId);
  }

  internal static BrowserInjectResult ParseEngineInjectResult(int exitCode,string json,string fallbackCode) {
   if(string.IsNullOrWhiteSpace(json))return Failure("No browser policy receipt");
   try{
    using var doc=JsonDocument.Parse(json);
    var r=doc.RootElement;
    string code=r.TryGetProperty("Code",out var c)&&c.ValueKind==JsonValueKind.String?CodeTable.TokenOf(c.GetString()):"ENGINE_ERROR";
    string detail=r.TryGetProperty("Detail",out var d)&&d.ValueKind==JsonValueKind.String?d.GetString():(r.TryGetProperty("Code",out var rc)&&rc.ValueKind==JsonValueKind.String?rc.GetString():null);
    bool reqRestart=r.TryGetProperty("RequiresRestart",out var rr)&&rr.ValueKind==JsonValueKind.True;
    string[] Arr(string prop)=>r.TryGetProperty(prop,out var a)&&a.ValueKind==JsonValueKind.Array?a.EnumerateArray().Where(x=>x.ValueKind==JsonValueKind.String).Select(x=>x.GetString()).ToArray():Array.Empty<string>();
    bool okCode=code==fallbackCode||(fallbackCode=="BROWSER_INJECT_APPLIED"&&(code=="BROWSER_INJECT_RESTART_REQUIRED"||code=="BROWSER_INJECT_NO_CHANGES"));
    return new BrowserInjectResult{
     Ok=exitCode==0&&okCode,
     Code=string.IsNullOrEmpty(code)?"ENGINE_ERROR":code,
     Detail=detail,
     RequiresRestart=reqRestart||code=="BROWSER_INJECT_RESTART_REQUIRED",
     AppliedBrowserIds=Arr("AppliedBrowserIds"),
     RestartRequiredBrowserIds=Arr("RestartRequiredBrowserIds"),
     CloseRequiredBrowserIds=Arr("CloseRequiredBrowserIds"),
     ForeignConflictBrowserIds=Arr("ForeignConflictBrowserIds"),
     RolledBackBrowserIds=Arr("RolledBackBrowserIds"),
     DriftedKeysRetained=Arr("DriftedKeysRetained")
    };
   }catch{
    return Failure("Invalid browser policy receipt");
   }
  }

  // Unified high-level Inject coordinator: patches Opera/Opera GX/Opera Air Local State in user context (no UAC),
  // and delegates HKLM Registry / distribution\policies.json browsers through the elevated Engine under operation.lock.
  public static async System.Threading.Tasks.Task<BrowserInjectResult> ExecuteInjectAsync(string[] browserIds,bool quicCompat=false,bool firefoxDirect=false,System.Threading.CancellationToken ct=default) {
   var env=new LiveBrowserEnv();
   var store=new LiveBrowserPolicyStore();
   var (selected,operaTargets,machineTargets,preflightErr)=await System.Threading.Tasks.Task.Run(()=>{
    ct.ThrowIfCancellationRequested();
    var detected=BrowserCatalog.Detect(env);
    // G08: reject empty, separators-only, or mixed "all" + explicit IDs before any UAC call.
    if(!TryNormalizeBrowserSelection(browserIds,out var cleanIds,out bool all,out var selErr))
     return (Array.Empty<BrowserInfo>(),Array.Empty<BrowserInfo>(),Array.Empty<BrowserInfo>(),selErr);
    var unsupportedRequested=all?Array.Empty<string>():cleanIds.Where(id=>!detected.Any(b=>string.Equals(b.Id,id,StringComparison.OrdinalIgnoreCase)&&CanInject(b))).ToArray();
    var sel=all
     ?detected.Where(CanInject).ToArray()
     :detected.Where(b=>cleanIds.Contains(b.Id,StringComparer.OrdinalIgnoreCase)&&CanInject(b)).ToArray();
    if(sel.Length==0||unsupportedRequested.Length>0){
     string code=unsupportedRequested.Length>0?"INVALID_BROWSER_SELECTION":"NO_BROWSERS_TO_INJECT";
     string detail=unsupportedRequested.Length>0
      ?"Unsupported or unavailable browser IDs: "+string.Join(", ",unsupportedRequested)
      :"No supported injectable browsers found";
     return (sel,Array.Empty<BrowserInfo>(),Array.Empty<BrowserInfo>(),new BrowserInjectResult{Ok=false,Code=code,Detail=detail});
    }
    var op=sel.Where(b=>MechanismFor(b)==BrowserInjectMechanism.OperaLocalState).ToArray();
    var mc=sel.Where(b=>MechanismFor(b)!=BrowserInjectMechanism.OperaLocalState).ToArray();
    // Preflight under the requesting user too. A foreign HKCU policy or running
    // Opera must not trigger partial cross-browser changes before the UAC check.
    try{
     var plan=Plan(sel,env,store,new BrowserInjectOptions{QuicCompat=quicCompat,FirefoxSplitMode=!firefoxDirect});
     if(plan.AnyForeignConflict)return (sel,op,mc,new BrowserInjectResult{
      Ok=false,Code="BROWSER_POLICY_FOREIGN_CONFLICT",Detail=string.Join(", ",plan.Items.Where(i=>i.ForeignConflict).Select(i=>i.ForeignConflictKey)),
      ForeignConflictBrowserIds=plan.Items.Where(i=>i.ForeignConflict).Select(i=>i.BrowserId).ToArray()
     });
     if(plan.AnyRequiresClose)return (sel,op,mc,new BrowserInjectResult{
      Ok=false,Code="BROWSER_INJECT_CLOSE_REQUIRED",Detail="Close Opera before applying browser policies",RequiresClose=true,
      CloseRequiredBrowserIds=plan.Items.Where(i=>i.RequiresClose&&i.ProcessRunning).Select(i=>i.BrowserId).ToArray()
     });
     if((mc.Length>0&&BackupPresent(store,store.MachineBackupPath)&&ReadMachineBackup(store)==null)
        ||(op.Length>0&&BackupPresent(store,store.UserBackupPath)&&ReadUserBackup(store)==null))
      return (sel,op,mc,Failure("Browser backup unreadable; retained"));
    }catch(Exception e){return (sel,op,mc,Failure("Browser preflight failed: "+e.Message));}
    return (sel,op,mc,(BrowserInjectResult)null);
   },ct).ConfigureAwait(false);
   if(preflightErr!=null)return preflightErr;

   var applied=new List<string>();
   var restartIds=new List<string>();
   var closeIds=new List<string>();
   var conflictIds=new List<string>();
   var details=new List<string>();
   string firstErrCode=null;

   if(machineTargets.Length>0){
    var opts=new BrowserActionOptions{
     BrowserIds=machineTargets.Select(b=>b.Id).ToArray(),
     QuicCompat=quicCompat,
     FirefoxDirect=firefoxDirect
    };
    var (code,output)=Program.IsAdmin()
     ?await Program.RunAdmittedAdminMutationAsync("browser-inject",false,false,null,null,null,ct,browserOptions:opts).ConfigureAwait(false)
     :await Program.Elevate("browser-inject",cancellationToken:ct,browserOptions:opts).ConfigureAwait(false);
    var mr=ParseEngineInjectResult(code,output,"BROWSER_INJECT_APPLIED");
    if(mr.Ok){
     applied.AddRange(mr.AppliedBrowserIds);
     restartIds.AddRange(mr.RestartRequiredBrowserIds);
    }else{
     firstErrCode??=mr.Code;
     if(mr.AppliedBrowserIds!=null&&mr.AppliedBrowserIds.Length>0)applied.AddRange(mr.AppliedBrowserIds);
     if(mr.RestartRequiredBrowserIds!=null&&mr.RestartRequiredBrowserIds.Length>0)restartIds.AddRange(mr.RestartRequiredBrowserIds);
     if(!string.IsNullOrEmpty(mr.Detail))details.Add(mr.Detail);
     if(mr.ForeignConflictBrowserIds!=null)conflictIds.AddRange(mr.ForeignConflictBrowserIds);
     if(mr.CloseRequiredBrowserIds!=null)closeIds.AddRange(mr.CloseRequiredBrowserIds);
    }
   }

   // UAC cancellation or a machine-policy conflict must not patch Opera.
   if(firstErrCode==null)foreach(var op in operaTargets){
    ct.ThrowIfCancellationRequested();
    var r=ApplyOperaLocalState(op,store);
    if(r.Ok){applied.AddRange(r.AppliedBrowserIds);}
    else{
     firstErrCode??=r.Code;
     if(!string.IsNullOrEmpty(r.Detail))details.Add(r.Detail);
     closeIds.AddRange(r.CloseRequiredBrowserIds);
     conflictIds.AddRange(r.ForeignConflictBrowserIds);
    }
   }
   var appliedDistinct=applied.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
   bool ok=firstErrCode==null;
   bool partial=!ok&&appliedDistinct.Length>0;
   string finalCode=ok
    ?(appliedDistinct.Length==0?"BROWSER_INJECT_NO_CHANGES":(restartIds.Count>0?"BROWSER_INJECT_RESTART_REQUIRED":"BROWSER_INJECT_APPLIED"))
    :(firstErrCode??"ENGINE_ERROR");
   string remainingList=string.Join(", ",selected.Select(b=>b.Id).Where(id=>!appliedDistinct.Contains(id,StringComparer.OrdinalIgnoreCase)).Distinct(StringComparer.OrdinalIgnoreCase));
   string finalDetail=partial
    ?("Partial: applied "+string.Join(", ",appliedDistinct)+"; not applied "+(remainingList.Length>0?remainingList:"none")+(details.Count>0?"; "+string.Join("; ",details):""))
    :(details.Count>0?string.Join("; ",details):(ok?(appliedDistinct.Length>0?"Applied: "+string.Join(", ",appliedDistinct):"Selected DNS settings already match; no values written"):finalCode));
   return new BrowserInjectResult{
    Ok=ok,
    Code=finalCode,
    Detail=finalDetail,
    RequiresRestart=restartIds.Count>0,
    RequiresClose=closeIds.Count>0,
    AppliedBrowserIds=appliedDistinct,
    RestartRequiredBrowserIds=restartIds.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
    CloseRequiredBrowserIds=closeIds.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
    ForeignConflictBrowserIds=conflictIds.Distinct(StringComparer.OrdinalIgnoreCase).ToArray()
   };
  }

  public static System.Threading.Tasks.Task<BrowserInjectResult> ExecuteRollbackAsync(string onlyBrowserId=null,System.Threading.CancellationToken ct=default)=>
   ExecuteRollbackCoreAsync(new LiveBrowserPolicyStore(),onlyBrowserId,opts=>Program.IsAdmin()
    ?Program.RunAdmittedAdminMutationAsync("browser-rollback",false,false,null,null,null,ct,browserOptions:opts)
    :Program.Elevate("browser-rollback",cancellationToken:ct,browserOptions:opts),ct);

  internal static async System.Threading.Tasks.Task<BrowserInjectResult> ExecuteRollbackCoreAsync(IBrowserPolicyStore store,string onlyBrowserId,
    Func<BrowserActionOptions,System.Threading.Tasks.Task<(int Code,string Output)>> rollbackMachine,System.Threading.CancellationToken ct=default) {
   ct.ThrowIfCancellationRequested();
   var rolledBack=new List<string>();
   var drifted=new List<string>();
   var closeIds=new List<string>();
   var details=new List<string>();
   string firstErrCode=null;

   if(onlyBrowserId!=null&&string.IsNullOrWhiteSpace(onlyBrowserId)){
    return new BrowserInjectResult{Ok=false,Code="INVALID_BROWSER_SELECTION",Detail="Rollback --browser-id cannot be blank or whitespace-only."};
   }
   var mb=ReadMachineBackup(store);
   bool machineAttemptFailed=false;
   string onlyRoot=!string.IsNullOrEmpty(onlyBrowserId)?SharedPolicyRootForBrowser(onlyBrowserId):null;
   if(mb==null&&BackupPresent(store,store.MachineBackupPath)){
    firstErrCode??="ENGINE_ERROR";details.Add("Browser policy backup is unreadable; retained");
   }
   if(mb!=null&&(string.IsNullOrEmpty(onlyBrowserId)||mb.AppliedBrowsers.Any(a=>string.Equals(a.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase))||mb.RegistryEntries.Any(e=>string.Equals(e.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase)||(!string.IsNullOrEmpty(onlyRoot)&&string.Equals(PolicyRootForSubKey(e.SubKey),onlyRoot,StringComparison.OrdinalIgnoreCase)))||mb.PoliciesJsonEntries.Any(e=>string.Equals(e.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase)))){
    var opts=new BrowserActionOptions{OnlyBrowserId=onlyBrowserId};
    var (code,output)=await rollbackMachine(opts).ConfigureAwait(false);
    var mr=ParseEngineInjectResult(code,output,"BROWSER_INJECT_ROLLED_BACK");
    rolledBack.AddRange(mr.RolledBackBrowserIds);
    drifted.AddRange(mr.DriftedKeysRetained);
    if(!mr.Ok){machineAttemptFailed=true;firstErrCode??=mr.Code;if(!string.IsNullOrEmpty(mr.Detail))details.Add(mr.Detail);}
   }

   ct.ThrowIfCancellationRequested();
   if(!machineAttemptFailed&&BackupPresent(store,store.UserBackupPath)){
    var ur=RollbackOperaLocalState(store,onlyBrowserId);
    rolledBack.AddRange(ur.RolledBackBrowserIds);
    drifted.AddRange(ur.DriftedKeysRetained);
    if(!ur.Ok){firstErrCode??=ur.Code;closeIds.AddRange(ur.CloseRequiredBrowserIds);if(!string.IsNullOrEmpty(ur.Detail))details.Add(ur.Detail);}
   }

   return new BrowserInjectResult{
    Ok=firstErrCode==null,
    Code=firstErrCode??"BROWSER_INJECT_ROLLED_BACK",
    Detail=details.Count>0?string.Join("; ",details):drifted.Count>0?"Manually changed entries retained: "+string.Join(", ",drifted):"Browser policies rolled back cleanly",
    RequiresClose=closeIds.Count>0,
    CloseRequiredBrowserIds=closeIds.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
    RolledBackBrowserIds=rolledBack.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
    DriftedKeysRetained=drifted.Distinct(StringComparer.OrdinalIgnoreCase).ToArray()
   };
  }
 }
}
