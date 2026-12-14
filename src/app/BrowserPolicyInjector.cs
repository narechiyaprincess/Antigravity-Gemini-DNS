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
 // Managed, selective, fully reversible Browser Policy Injector (AGDNS 1.2.4).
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
  public bool ExistedBefore{get;set;}
  public string PreviousValue{get;set;}
  public string PreviousKind{get;set;}
  public string[] CreatedSubKeys{get;set;}=Array.Empty<string>(); // deepest first for clean empty-key removal
  public string AppliedUtc{get;set;}
 }

 public sealed class BrowserPoliciesJsonBackupEntry {
  public string BrowserId{get;set;}
  public string Path{get;set;}
  public bool FileExistedBefore{get;set;}
  public bool DistributionDirCreated{get;set;}
  public string PreimageSha256{get;set;}
  public string PostimageSha256{get;set;}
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
  public bool HadDohSection{get;set;}
  public bool HadModeProperty{get;set;}
  public string PreviousMode{get;set;}
  public string AppliedMode{get;set;}="off";
  public string AppliedUtc{get;set;}
 }

 public sealed class BrowserUserBackup {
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
 }

 public sealed class BrowserInjectStatus {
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
    ?Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),AppIdentity.StorageName)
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
   }catch{return false;}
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
      value=v is string[] arr?string.Join("\n",arr):v;kind=rk==RegistryValueKind.DWord?"DWord":"String";
      return true;
     }
     return false;
    }else{
     using var k=Registry.CurrentUser.OpenSubKey(subKey,false);
     if(k==null)return false;
     var v=k.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames);
     if(v==null)return false;
     var rk=k.GetValueKind(name);
     value=v is string[] arr?string.Join("\n",arr):v;kind=rk==RegistryValueKind.DWord?"DWord":"String";
     return true;
    }
   }catch{return false;}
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

  public bool FileExists(string path){try{return File.Exists(path);}catch{return false;}}
  public bool DirectoryExists(string path){try{return Directory.Exists(path);}catch{return false;}}

  public void VerifyNoReparse(string path,bool allowMissingTail) {
   PatcherNativeIo.VerifyNoReparseInPath(path,allowMissingTail);
  }

  public byte[] ReadFileBytes(string path,int maxBytes) {
   if(!File.Exists(path))return null;
   VerifyNoReparse(path,allowMissingTail:false);
   var fi=new FileInfo(path);
   if(!fi.Exists)return null;
   if(fi.Length>maxBytes)throw new InvalidDataException("File exceeds safety limit ("+maxBytes+" bytes): "+path);
   using var fs=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
   byte[] buf=new byte[fi.Length];
   int read=0;
   while(read<buf.Length){int n=fs.Read(buf,read,buf.Length-read);if(n<=0)break;read+=n;}
   if(read!=buf.Length)Array.Resize(ref buf,read);
   return buf;
  }

  public void WriteFileBytesAtomic(string path,byte[] content,bool protectMachineAcl=false) {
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
    if(protectMachineAcl){
     try{
      var fsSec=new FileSecurity();
      fsSec.SetAccessRuleProtection(true,false);
      fsSec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-5-18"),FileSystemRights.FullControl,AccessControlType.Allow));
      fsSec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-5-32-544"),FileSystemRights.FullControl,AccessControlType.Allow));
      fsSec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-5-32-545"),FileSystemRights.ReadAndExecute,AccessControlType.Allow));
      new FileInfo(tmp).SetAccessControl(fsSec);
     }catch{}
    }
    VerifyNoReparse(full,allowMissingTail:true);
    if(File.Exists(full))File.Replace(tmp,full,null,true);
    else File.Move(tmp,full);
   }finally{
    try{if(File.Exists(tmp))File.Delete(tmp);}catch{}
   }
  }

  public void DeleteFileIfExists(string path) {
   if(!File.Exists(path))return;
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
  static readonly Encoding Utf8NoBom=new UTF8Encoding(false);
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

  public static BrowserMachineBackup ReadMachineBackup(IBrowserPolicyStore store=null) {
   store??=new LiveBrowserPolicyStore();
   try{
    if(!store.FileExists(store.MachineBackupPath))return null;
    byte[] bytes=store.ReadFileBytes(store.MachineBackupPath,4*1024*1024);
    if(bytes==null||bytes.Length==0)return null;
    return JsonSerializer.Deserialize<BrowserMachineBackup>(DecodeUtf8StripBom(bytes),JsonOpts);
   }catch{return null;}
  }

  public static BrowserUserBackup ReadUserBackup(IBrowserPolicyStore store=null) {
   store??=new LiveBrowserPolicyStore();
   try{
    if(!store.FileExists(store.UserBackupPath))return null;
    byte[] bytes=store.ReadFileBytes(store.UserBackupPath,4*1024*1024);
    if(bytes==null||bytes.Length==0)return null;
    return JsonSerializer.Deserialize<BrowserUserBackup>(DecodeUtf8StripBom(bytes),JsonOpts);
   }catch{return null;}
  }

  static void SaveMachineBackup(IBrowserPolicyStore store,BrowserMachineBackup backup) {
   bool empty=(backup.RegistryEntries==null||backup.RegistryEntries.Count==0)
    &&(backup.PoliciesJsonEntries==null||backup.PoliciesJsonEntries.Count==0)
    &&(backup.AppliedBrowsers==null||backup.AppliedBrowsers.Count==0);
   if(empty){store.DeleteFileIfExists(store.MachineBackupPath);return;}
   backup.UpdatedUtc=DateTime.UtcNow.ToString("o");
   string json=JsonSerializer.Serialize(backup,JsonOpts);
   store.WriteFileBytesAtomic(store.MachineBackupPath,Utf8NoBom.GetBytes(json),protectMachineAcl:true);
  }

  static void SaveUserBackup(IBrowserPolicyStore store,BrowserUserBackup backup) {
   bool empty=backup.OperaEntries==null||backup.OperaEntries.Count==0;
   if(empty){store.DeleteFileIfExists(store.UserBackupPath);return;}
   backup.UpdatedUtc=DateTime.UtcNow.ToString("o");
   string json=JsonSerializer.Serialize(backup,JsonOpts);
   store.WriteFileBytesAtomic(store.UserBackupPath,Utf8NoBom.GetBytes(json),protectMachineAcl:false);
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
   var applied=new List<string>();
   var pendingRestart=new List<string>();
   var appliedRoots=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   var rootAppliedUtc=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
   if(mb!=null){
    st.HasMachineBackup=mb.RegistryEntries.Count>0||mb.PoliciesJsonEntries.Count>0||mb.AppliedBrowsers.Count>0;
    foreach(var re in mb.RegistryEntries){
     string pr=PolicyRootForSubKey(re.SubKey);
     if(pr.Length>0){
      appliedRoots.Add(pr);
      if(!string.IsNullOrEmpty(re.AppliedUtc)&&!rootAppliedUtc.ContainsKey(pr))rootAppliedUtc[pr]=re.AppliedUtc;
     }
    }
    foreach(var b in mb.AppliedBrowsers){
     if(!string.IsNullOrEmpty(b.BrowserId)&&!applied.Contains(b.BrowserId,StringComparer.OrdinalIgnoreCase))applied.Add(b.BrowserId);
     if(b.RequiresRestart&&b.RunningAtApply&&IsProcessPendingRestart(store,b.Exe,b.AppliedUtc)){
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
      if(mech==BrowserInjectMechanism.FirefoxRegistry&&!pendingRestart.Contains(det.Id,StringComparer.OrdinalIgnoreCase)){
       // Only check sibling if it was not already explicitly tracked in AppliedBrowsers.
       bool tracked=mb.AppliedBrowsers.Any(x=>string.Equals(x.BrowserId,det.Id,StringComparison.OrdinalIgnoreCase));
       if(!tracked&&rootAppliedUtc.TryGetValue(pr,out var rUtc)&&IsProcessPendingRestart(store,det.Exe,rUtc))
        pendingRestart.Add(det.Id);
      }
     }
    }
   }
   if(ub!=null){
    st.HasUserBackup=ub.OperaEntries.Count>0;
    foreach(var o in ub.OperaEntries){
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
   return string.Equals(s,expected,StringComparison.OrdinalIgnoreCase);
  }

  static bool IsOwnedRegistryEntry(BrowserMachineBackup backup,string subKey,string valueName)=>
   backup!=null&&backup.RegistryEntries.Any(e=>string.Equals(e.SubKey,subKey,StringComparison.OrdinalIgnoreCase)&&string.Equals(e.ValueName,valueName,StringComparison.OrdinalIgnoreCase));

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
    if(mech==BrowserInjectMechanism.ChromiumRegistry){
     var k=BrowserCatalog.FindKnownById(b.Id);
     item.RequiresElevation=true;
     item.RequiresRestart=options.QuicCompat;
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
      if(IsOwnedRegistryEntry(mb,k.Policy,p.Name))continue;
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
      if(!IsOwnedRegistryEntry(mb,root,"Preferences")){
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
         if(!FirefoxPrefBlobCoversGoogle(existing)){
          item.ForeignConflict=true;
          item.ForeignConflictKey=(machine?@"HKLM\":@"HKCU\")+root+@"\Preferences";
          break;
         }
        }
       }
      }
      if(!item.ForeignConflict&&options.QuicCompat&&!IsOwnedRegistryEntry(mb,root,"DisableEncryptedClientHello")){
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
        if(store.TryGetRegValue(machine,root+@"\DNSOverHTTPS","Enabled",out var enVal,out var enKind)&&SameRegValue(enVal,enKind,"1","DWord")&&!IsOwnedRegistryEntry(mb,root+@"\DNSOverHTTPS","Enabled")){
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
      if(!IsOwnedRegistryEntry(mb,root+@"\DNSOverHTTPS","Enabled")){
       foreach(bool machine in new[]{true,false}){
        if(store.TryGetRegValue(machine,root+@"\DNSOverHTTPS","Enabled",out var curVal,out var curKind)&&!SameRegValue(curVal,curKind,"0","DWord")){
         item.ForeignConflict=true;
         item.ForeignConflictKey=(machine?@"HKLM\":@"HKCU\")+root+@"\DNSOverHTTPS\Enabled";
         break;
        }
       }
      }
      if(!item.ForeignConflict&&!IsOwnedRegistryEntry(mb,root+@"\DNSOverHTTPS","Locked")){
       foreach(bool machine in new[]{true,false}){
        if(store.TryGetRegValue(machine,root+@"\DNSOverHTTPS","Locked",out var curVal,out var curKind)&&!SameRegValue(curVal,curKind,"1","DWord")){
         item.ForeignConflict=true;
         item.ForeignConflictKey=(machine?@"HKLM\":@"HKCU\")+root+@"\DNSOverHTTPS\Locked";
         break;
        }
       }
      }
      if(!item.ForeignConflict&&options.QuicCompat&&!IsOwnedRegistryEntry(mb,root,"DisableEncryptedClientHello")){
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
     item.AlreadyAppliedByAgdns=mb!=null&&mb.PoliciesJsonEntries.Any(e=>string.Equals(e.Path,pPath,StringComparison.OrdinalIgnoreCase));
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
    if(!doc.RootElement.TryGetProperty("policies",out var ps)||ps.ValueKind!=JsonValueKind.Object)return false;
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
      if(doh.TryGetProperty("Enabled",out var en)&&en.ValueKind==JsonValueKind.True)return true;
      if(doh.TryGetProperty("Locked",out var lk)&&lk.ValueKind==JsonValueKind.False)return true;
     }
    }
    if(quicCompat){
     if(ps.TryGetProperty("DisableEncryptedClientHello",out var ech)&&ech.ValueKind==JsonValueKind.False)return true;
     if(ps.TryGetProperty("Preferences",out var prefs)&&prefs.ValueKind==JsonValueKind.Object
      &&prefs.TryGetProperty("network.http.http3.enable",out var h3)){
      if(h3.ValueKind==JsonValueKind.True)return true;
      if(h3.ValueKind==JsonValueKind.Object&&h3.TryGetProperty("Value",out var h3v)&&h3v.ValueKind==JsonValueKind.True)return true;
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
   store??=new LiveBrowserPolicyStore();
   options??=new BrowserInjectOptions();
   var targetList=(targets??Array.Empty<BrowserInfo>()).Where(b=>b!=null&&MechanismFor(b)!=BrowserInjectMechanism.None&&MechanismFor(b)!=BrowserInjectMechanism.OperaLocalState).ToArray();
   if(targetList.Length==0){
    return new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_APPLIED",Detail="No machine-policy browsers selected"};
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
   var backup=ReadMachineBackup(store)??new BrowserMachineBackup();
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
     if(store.TryGetRegValue(true,entry.SubKey,entry.ValueName,out var curVal,out var curKind)&&SameRegValue(curVal,curKind,entry.AppliedValue,entry.ValueKind)){
      if(entry.ExistedBefore&&entry.PreviousValue!=null){
       object prevObj=string.Equals(entry.PreviousKind,"DWord",StringComparison.OrdinalIgnoreCase)?(object)int.Parse(entry.PreviousValue,System.Globalization.CultureInfo.InvariantCulture):entry.PreviousValue;
       store.SetRegValue(entry.SubKey,entry.ValueName,prevObj,entry.PreviousKind);
      }else store.DeleteRegValue(entry.SubKey,entry.ValueName);
     }
     removed.Add(entry);
     if(entry.CreatedSubKeys!=null)foreach(string sk in entry.CreatedSubKeys)if(!candKeys.Contains(sk,StringComparer.OrdinalIgnoreCase))candKeys.Add(sk);
    }
    foreach(var r in removed)backup.RegistryEntries.Remove(r);
    foreach(string sk in candKeys.OrderByDescending(s=>s.Count(c=>c=='\\')).ThenByDescending(s=>s.Length)){
     if(store.IsRegKeyEmpty(sk))store.DeleteEmptyRegSubKey(sk);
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
     bool anyWrittenOrOwned=false;
     foreach(var (vName,vObj,vKind) in pairs){
      string keyTag=k.Policy+"|"+vName;
      if(!writtenKeysThisRun.Add(keyTag)){anyWrittenOrOwned=true;continue;}
      string valStr=RegValueString(vObj,vKind);
      var existingBackup=backup.RegistryEntries.FirstOrDefault(e=>string.Equals(e.SubKey,k.Policy,StringComparison.OrdinalIgnoreCase)&&string.Equals(e.ValueName,vName,StringComparison.OrdinalIgnoreCase));
      if(existingBackup!=null){
       store.EnsureRegSubKeyChain(k.Policy);
       store.SetRegValue(k.Policy,vName,vObj,vKind);
       existingBackup.AppliedValue=valStr;
       existingBackup.ValueKind=vKind;
       existingBackup.AppliedUtc=nowUtc;
       anyWrittenOrOwned=true;
       continue;
      }
      // If foreign value already matches our desired value, do NOT touch or claim ownership (BO-02)!
      if(store.TryGetRegValue(true,k.Policy,vName,out var curVal,out var curKind)&&SameRegValue(curVal,curKind,valStr,vKind)){
       continue;
      }
      string[] created=store.EnsureRegSubKeyChain(k.Policy);
      store.SetRegValue(k.Policy,vName,vObj,vKind);
      backup.RegistryEntries.Add(new BrowserRegistryBackupEntry{
       BrowserId=b.Id,SubKey=k.Policy,ValueName=vName,ValueKind=vKind,AppliedValue=valStr,
       ExistedBefore=false,CreatedSubKeys=created,AppliedUtc=nowUtc
      });
      anyWrittenOrOwned=true;
     }
     if(anyWrittenOrOwned){
      UpsertAppliedSummary(backup,new BrowserAppliedSummary{
       BrowserId=b.Id,BrowserName=b.Name,Exe=b.Exe,Mechanism="ChromiumRegistry",
       Mode=options.QuicCompat?"DohOff+QuicCompat":"DohOff",
       RequiresRestart=options.QuicCompat,RunningAtApply=running,QuicCompat=options.QuicCompat,AppliedUtc=nowUtc
      });
      appliedIds.Add(b.Id);
      if(options.QuicCompat&&running)restartIds.Add(b.Id);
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

     bool WriteOwnedReg(string subKey,string vName,object vObj,string vKind,bool skipIfAnyForeignExists=false) {
      string keyTag=subKey+"|"+vName;
      if(!writtenKeysThisRun.Add(keyTag))return true;
      string valStr=RegValueString(vObj,vKind);
      var exEntry=backup.RegistryEntries.FirstOrDefault(e=>string.Equals(e.SubKey,subKey,StringComparison.OrdinalIgnoreCase)&&string.Equals(e.ValueName,vName,StringComparison.OrdinalIgnoreCase));
      if(exEntry!=null){
       store.EnsureRegSubKeyChain(subKey);
       store.SetRegValue(subKey,vName,vObj,vKind);
       exEntry.AppliedValue=valStr;exEntry.ValueKind=vKind;exEntry.AppliedUtc=nowUtc;
       return true;
      }
      if(store.TryGetRegValue(true,subKey,vName,out var curVal,out var curKind)){
       // BO-02: never clobber or claim ownership of a pre-existing foreign value!
       if(skipIfAnyForeignExists||SameRegValue(curVal,curKind,valStr,vKind))return false;
      }
      string[] created=store.EnsureRegSubKeyChain(subKey);
      store.SetRegValue(subKey,vName,vObj,vKind);
      backup.RegistryEntries.Add(new BrowserRegistryBackupEntry{
       BrowserId=b.Id,SubKey=subKey,ValueName=vName,ValueKind=vKind,AppliedValue=valStr,
       ExistedBefore=false,CreatedSubKeys=created,AppliedUtc=nowUtc
      });
      return true;
     }

     bool anyOwned=false;
     if(options.FirefoxSplitMode){
      string merged=BuildMergedFirefoxExcludedDomains(CollectMergedFirefoxUserExclusions(root,b));
      var prefObj=new JsonObject{
       ["network.trr.excluded-domains"]=new JsonObject{["Value"]=merged,["Status"]="locked"}
      };
      if(options.QuicCompat){
       prefObj["network.http.http3.enable"]=new JsonObject{["Value"]=false,["Status"]="locked"};
      }
      string prefJson=prefObj.ToJsonString();
      if(WriteOwnedReg(root,"Preferences",prefJson,"String",skipIfAnyForeignExists:true))anyOwned=true;
      if(options.QuicCompat&&WriteOwnedReg(root,"DisableEncryptedClientHello",1,"DWord"))anyOwned=true;
     }else{
      // Mozilla Policies.sys.mjs requires Locked=1 alongside Enabled=0 so user_pref("network.trr.mode", 2/3) in prefs.js is overridden.
      if(WriteOwnedReg(dohKey,"Enabled",0,"DWord"))anyOwned=true;
      if(WriteOwnedReg(dohKey,"Locked",1,"DWord"))anyOwned=true;
      if(options.QuicCompat&&WriteOwnedReg(root,"DisableEncryptedClientHello",1,"DWord"))anyOwned=true;
     }
     if(anyOwned){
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
     byte[] origBytes=existed?store.ReadFileBytes(pPath,MaxBackupPoliciesJsonBytes):null;
     string origText=origBytes!=null?DecodeUtf8StripBom(origBytes):null;
     string origSha=origBytes!=null?Sha256Hex(origBytes):null;

     JsonObject rootObj=existed?(JsonNode.Parse(origText) as JsonObject ?? new JsonObject()):new JsonObject();
     if(!(rootObj["policies"] is JsonObject policiesObj)){policiesObj=new JsonObject();rootObj["policies"]=policiesObj;}
     string merged=null;
     if(options.FirefoxSplitMode){
      merged=BuildMergedFirefoxExcludedDomains(ReadExistingFirefoxUserExcludedDomains(b,env));
      if(!(policiesObj["Preferences"] is JsonObject prefsObj)){prefsObj=new JsonObject();policiesObj["Preferences"]=prefsObj;}
      prefsObj["network.trr.excluded-domains"]=new JsonObject{["Value"]=merged,["Status"]="locked"};
      if(options.QuicCompat){
       prefsObj["network.http.http3.enable"]=new JsonObject{["Value"]=false,["Status"]="locked"};
       policiesObj["DisableEncryptedClientHello"]=true;
      }
     }else{
      if(!(policiesObj["DNSOverHTTPS"] is JsonObject dohObj)){dohObj=new JsonObject();policiesObj["DNSOverHTTPS"]=dohObj;}
      dohObj["Enabled"]=false;
      dohObj["Locked"]=true;
      if(options.QuicCompat){
       policiesObj["DisableEncryptedClientHello"]=true;
       if(!(policiesObj["Preferences"] is JsonObject prefsObj)){prefsObj=new JsonObject();policiesObj["Preferences"]=prefsObj;}
       prefsObj["network.http.http3.enable"]=new JsonObject{["Value"]=false,["Status"]="locked"};
      }
     }
     string outJson=rootObj.ToJsonString(JsonOpts);
     byte[] outBytes=Utf8NoBom.GetBytes(outJson);
     store.WriteFileBytesAtomic(pPath,outBytes,protectMachineAcl:false);
     string postSha=Sha256Hex(outBytes);

     var exEntry=backup.PoliciesJsonEntries.FirstOrDefault(e=>string.Equals(e.Path,pPath,StringComparison.OrdinalIgnoreCase));
     if(exEntry!=null){
      exEntry.PostimageSha256=postSha;exEntry.AppliedExcludedDomains=merged;exEntry.Mode=options.FirefoxSplitMode?"SplitExcludedDomains":"DirectDisable";exEntry.QuicCompat=options.QuicCompat;exEntry.AppliedUtc=nowUtc;
     }else{
      backup.PoliciesJsonEntries.Add(new BrowserPoliciesJsonBackupEntry{
       BrowserId=b.Id,Path=pPath,FileExistedBefore=existed,DistributionDirCreated=distCreated,
       PreimageSha256=origSha,PostimageSha256=postSha,OriginalContent=existed&&origText!=null&&origText.Length<=MaxBackupPoliciesJsonBytes?origText:null,
       Mode=options.FirefoxSplitMode?"SplitExcludedDomains":"DirectDisable",AppliedExcludedDomains=merged,QuicCompat=options.QuicCompat,AppliedUtc=nowUtc
      });
     }
     UpsertAppliedSummary(backup,new BrowserAppliedSummary{
      BrowserId=b.Id,BrowserName=b.Name,Exe=b.Exe,Mechanism="GeckoPoliciesJson",
      Mode=options.FirefoxSplitMode?"SplitExcludedDomains":"DirectDisable",
      RequiresRestart=true,RunningAtApply=running,QuicCompat=options.QuicCompat,AppliedUtc=nowUtc
     });
     appliedIds.Add(b.Id);
     if(running)restartIds.Add(b.Id);
    }
   }

   SaveMachineBackup(store,backup);
   bool needsRestart=restartIds.Count>0;
   return new BrowserInjectResult{
    Ok=true,
    Code=needsRestart?"BROWSER_INJECT_RESTART_REQUIRED":"BROWSER_INJECT_APPLIED",
    Detail=needsRestart?"Policies applied; restart required for: "+string.Join(", ",restartIds):"Policies applied dynamically for: "+string.Join(", ",appliedIds),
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
   store??=new LiveBrowserPolicyStore();
   var backup=ReadMachineBackup(store);
   if(backup==null||(backup.RegistryEntries.Count==0&&backup.PoliciesJsonEntries.Count==0&&backup.AppliedBrowsers.Count==0)){
    return new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_ROLLED_BACK",Detail="No machine browser policies to roll back"};
   }
   var rolledBackIds=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   var drifted=new List<string>();
   var keepReg=new List<BrowserRegistryBackupEntry>();
   var candidateEmptyKeys=new List<string>();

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
      entry.BrowserId=sibling.BrowserId;
      keepReg.Add(entry);
      rolledBackIds.Add(onlyBrowserId);
      continue;
     }
    }
    if(store.TryGetRegValue(true,entry.SubKey,entry.ValueName,out var curVal,out var curKind)){
     if(SameRegValue(curVal,curKind,entry.AppliedValue,entry.ValueKind)){
      if(entry.ExistedBefore&&entry.PreviousValue!=null){
       object prevObj=string.Equals(entry.PreviousKind,"DWord",StringComparison.OrdinalIgnoreCase)?(object)int.Parse(entry.PreviousValue,System.Globalization.CultureInfo.InvariantCulture):entry.PreviousValue;
       store.SetRegValue(entry.SubKey,entry.ValueName,prevObj,entry.PreviousKind);
      }else{
       store.DeleteRegValue(entry.SubKey,entry.ValueName);
      }
      if(!string.IsNullOrEmpty(onlyBrowserId))rolledBackIds.Add(onlyBrowserId);
      else if(!string.IsNullOrEmpty(entry.BrowserId))rolledBackIds.Add(entry.BrowserId);
     }else{
      // User or administrator manually modified the key after inject -> preserve their edit (BO-04)!
      drifted.Add(@"HKLM\"+entry.SubKey+"\\"+entry.ValueName);
     }
    }else{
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

   var keepJson=new List<BrowserPoliciesJsonBackupEntry>();
   foreach(var entry in backup.PoliciesJsonEntries){
    if(!string.IsNullOrEmpty(onlyBrowserId)&&!string.Equals(entry.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase)){
     keepJson.Add(entry);continue;
    }
    if(store.FileExists(entry.Path)){
     byte[] curBytes=store.ReadFileBytes(entry.Path,MaxFileBytes);
     string curSha=Sha256Hex(curBytes);
     if(string.Equals(curSha,entry.PostimageSha256,StringComparison.OrdinalIgnoreCase)){
      if(entry.FileExistedBefore){
       if(entry.OriginalContent!=null){
        store.WriteFileBytesAtomic(entry.Path,Utf8NoBom.GetBytes(entry.OriginalContent),protectMachineAcl:false);
        if(!string.IsNullOrEmpty(entry.BrowserId))rolledBackIds.Add(entry.BrowserId);
       }else{
        // Never delete a pre-existing policies.json if its original snapshot was unavailable.
        drifted.Add(entry.Path);
       }
      }else{
       store.DeleteFileIfExists(entry.Path);
       if(entry.DistributionDirCreated){
        string distDir=Path.GetDirectoryName(entry.Path);
        if(!string.IsNullOrEmpty(distDir))store.DeleteEmptyDirectory(distDir);
       }
       if(!string.IsNullOrEmpty(entry.BrowserId))rolledBackIds.Add(entry.BrowserId);
      }
     }else{
      drifted.Add(entry.Path);
     }
    }else{
     if(!string.IsNullOrEmpty(entry.BrowserId))rolledBackIds.Add(entry.BrowserId);
    }
   }

   backup.RegistryEntries=keepReg;
   backup.PoliciesJsonEntries=keepJson;
   if(string.IsNullOrEmpty(onlyBrowserId))backup.AppliedBrowsers.Clear();
   else backup.AppliedBrowsers.RemoveAll(a=>string.Equals(a.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase));

   SaveMachineBackup(store,backup);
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
   store??=new LiveBrowserPolicyStore();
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
   JsonObject dohObj=hadDoh?(JsonObject)root["dns_over_https"]:new JsonObject();
   if(!hadDoh)root["dns_over_https"]=dohObj;
   bool hadMode=dohObj.TryGetPropertyValue("mode",out var prevModeNode);
   string prevMode=prevModeNode?.GetValueKind()==JsonValueKind.String?prevModeNode.GetValue<string>():null;
   dohObj["mode"]="off";

   byte[] outBytes=Utf8NoBom.GetBytes(root.ToJsonString());
   try{
    store.WriteFileBytesAtomic(lsPath,outBytes,protectMachineAcl:false);
   }catch(Exception ex){
    return new BrowserInjectResult{Ok=false,Code="ENGINE_ERROR",Detail="Opera Local State write failed (read-only or locked): "+ex.Message};
   }
   string postSha=Sha256Hex(outBytes);

   var ub=ReadUserBackup(store)??new BrowserUserBackup();
   var existing=ub.OperaEntries.FirstOrDefault(e=>string.Equals(e.LocalStatePath,lsPath,StringComparison.OrdinalIgnoreCase));
   string nowUtc=DateTime.UtcNow.ToString("o");
   if(existing!=null){
    existing.PostimageSha256=postSha;existing.AppliedUtc=nowUtc;
   }else{
    ub.OperaEntries.Add(new OperaLocalStateBackupEntry{
     BrowserId=b.Id,BrowserName=b.Name,ExePath=b.Exe,LocalStatePath=lsPath,
     PreimageSha256=origSha,PostimageSha256=postSha,HadDohSection=hadDoh,HadModeProperty=hadMode,
     PreviousMode=prevMode,AppliedMode="off",AppliedUtc=nowUtc
    });
   }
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
   store??=new LiveBrowserPolicyStore();
   var ub=ReadUserBackup(store);
   if(ub==null||ub.OperaEntries.Count==0){
    return new BrowserInjectResult{Ok=true,Code="BROWSER_INJECT_ROLLED_BACK",Detail="No Opera Local State changes to roll back"};
   }
   var rolledBack=new List<string>();
   var closeRequired=new List<string>();
   var drifted=new List<string>();
   var keep=new List<OperaLocalStateBackupEntry>();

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
     rolledBack.Add(entry.BrowserId);continue;
    }
    byte[] curBytes;
    try{
     store.VerifyNoReparse(entry.LocalStatePath,allowMissingTail:false);
     curBytes=store.ReadFileBytes(entry.LocalStatePath,MaxFileBytes);
    }catch{
     drifted.Add(entry.LocalStatePath);continue;
    }
    if(curBytes==null){rolledBack.Add(entry.BrowserId);continue;}
    JsonObject root;
    try{root=JsonNode.Parse(DecodeUtf8StripBom(curBytes)) as JsonObject;}
    catch{drifted.Add(entry.LocalStatePath);continue;}
    if(root==null){drifted.Add(entry.LocalStatePath);continue;}
    if(root["dns_over_https"] is JsonObject dohObj&&dohObj.TryGetPropertyValue("mode",out var modeNode)&&modeNode?.GetValueKind()==JsonValueKind.String){
     string curMode=modeNode.GetValue<string>();
     if(!string.Equals(curMode,entry.AppliedMode,StringComparison.OrdinalIgnoreCase)){
      // User changed dns_over_https.mode manually after inject -> preserve their setting!
      drifted.Add(entry.LocalStatePath+":dns_over_https.mode");
      continue;
     }
     if(entry.HadModeProperty&&entry.PreviousMode!=null)dohObj["mode"]=entry.PreviousMode;
     else dohObj.Remove("mode");
     if(!entry.HadDohSection&&dohObj.Count==0)root.Remove("dns_over_https");
     byte[] outBytes=Utf8NoBom.GetBytes(root.ToJsonString());
     try{store.WriteFileBytesAtomic(entry.LocalStatePath,outBytes,protectMachineAcl:false);}
     catch{keep.Add(entry);drifted.Add(entry.LocalStatePath);continue;}
    }
    rolledBack.Add(entry.BrowserId);
   }

   ub.OperaEntries=keep;
   SaveUserBackup(store,ub);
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
   return new BrowserInjectResult{
    Ok=true,
    Code="BROWSER_INJECT_ROLLED_BACK",
    Detail=drifted.Count>0?"Opera Local State rolled back; manually changed entries preserved":"Opera Local State restored cleanly",
    RolledBackBrowserIds=rolledBack.ToArray(),
    DriftedKeysRetained=drifted.ToArray()
   };
  }

  // Helper invoked by EngineChannel under operation.lock (elevated).
  internal static BrowserInjectResult ExecuteElevatedInject(string[] browserIds,bool quicCompat,bool firefoxSplitMode,string machineRoot) {
   var env=new LiveBrowserEnv();
   var store=new LiveBrowserPolicyStore(machineRoot);
   var detected=BrowserCatalog.Detect(env);
   IEnumerable<BrowserInfo> targets=(browserIds==null||browserIds.Length==0||browserIds.Any(id=>string.Equals(id,"all",StringComparison.OrdinalIgnoreCase)))
    ?detected.Where(b=>MechanismFor(b)!=BrowserInjectMechanism.None&&MechanismFor(b)!=BrowserInjectMechanism.OperaLocalState)
    :detected.Where(b=>browserIds.Contains(b.Id,StringComparer.OrdinalIgnoreCase));
   return ApplyMachinePolicies(targets,env,store,new BrowserInjectOptions{QuicCompat=quicCompat,FirefoxSplitMode=firefoxSplitMode});
  }

  internal static BrowserInjectResult ExecuteElevatedRollback(string machineRoot,string onlyBrowserId=null) {
   var store=new LiveBrowserPolicyStore(machineRoot);
   return RollbackMachinePolicies(store,onlyBrowserId);
  }

  static BrowserInjectResult ParseEngineInjectResult(int exitCode,string json,string fallbackCode) {
   if(string.IsNullOrWhiteSpace(json))return new BrowserInjectResult{Ok=exitCode==0,Code=exitCode==0?fallbackCode:"ENGINE_ERROR"};
   try{
    using var doc=JsonDocument.Parse(json);
    var r=doc.RootElement;
    string code=r.TryGetProperty("Code",out var c)&&c.ValueKind==JsonValueKind.String?CodeTable.TokenOf(c.GetString()):(exitCode==0?fallbackCode:"ENGINE_ERROR");
    string detail=r.TryGetProperty("Detail",out var d)&&d.ValueKind==JsonValueKind.String?d.GetString():(r.TryGetProperty("Code",out var rc)&&rc.ValueKind==JsonValueKind.String?rc.GetString():null);
    bool reqRestart=r.TryGetProperty("RequiresRestart",out var rr)&&rr.ValueKind==JsonValueKind.True;
    string[] Arr(string prop)=>r.TryGetProperty(prop,out var a)&&a.ValueKind==JsonValueKind.Array?a.EnumerateArray().Where(x=>x.ValueKind==JsonValueKind.String).Select(x=>x.GetString()).ToArray():Array.Empty<string>();
    return new BrowserInjectResult{
     Ok=exitCode==0&&(code=="BROWSER_INJECT_APPLIED"||code=="BROWSER_INJECT_RESTART_REQUIRED"||code=="BROWSER_INJECT_ROLLED_BACK"),
     Code=string.IsNullOrEmpty(code)?fallbackCode:code,
     Detail=detail,
     RequiresRestart=reqRestart||code=="BROWSER_INJECT_RESTART_REQUIRED",
     AppliedBrowserIds=Arr("AppliedBrowserIds"),
     RestartRequiredBrowserIds=Arr("RestartRequiredBrowserIds"),
     RolledBackBrowserIds=Arr("RolledBackBrowserIds"),
     DriftedKeysRetained=Arr("DriftedKeysRetained")
    };
   }catch{
    return new BrowserInjectResult{Ok=exitCode==0,Code=exitCode==0?fallbackCode:"ENGINE_ERROR",Detail=json};
   }
  }

  // Unified high-level Inject coordinator: patches Opera/Opera GX/Opera Air Local State in user context (no UAC),
  // and delegates HKLM Registry / distribution\policies.json browsers through the elevated Engine under operation.lock.
  public static async System.Threading.Tasks.Task<BrowserInjectResult> ExecuteInjectAsync(string[] browserIds,bool quicCompat=false,bool firefoxDirect=false,System.Threading.CancellationToken ct=default) {
   var env=new LiveBrowserEnv();
   var store=new LiveBrowserPolicyStore();
   var detected=BrowserCatalog.Detect(env);
   bool all=browserIds==null||browserIds.Length==0||browserIds.Any(id=>string.Equals(id,"all",StringComparison.OrdinalIgnoreCase));
   var selected=all
    ?detected.Where(CanInject).ToArray()
    :detected.Where(b=>browserIds.Contains(b.Id,StringComparer.OrdinalIgnoreCase)&&CanInject(b)).ToArray();
   if(selected.Length==0)return new BrowserInjectResult{Ok=false,Code="NO_BROWSERS_TO_INJECT",Detail="No supported injectable browsers found"};

   var operaTargets=selected.Where(b=>MechanismFor(b)==BrowserInjectMechanism.OperaLocalState).ToArray();
   var machineTargets=selected.Where(b=>MechanismFor(b)!=BrowserInjectMechanism.OperaLocalState).ToArray();

   var applied=new List<string>();
   var restartIds=new List<string>();
   var closeIds=new List<string>();
   var conflictIds=new List<string>();
   var details=new List<string>();
   string firstErrCode=null;

   foreach(var op in operaTargets){
    var r=ApplyOperaLocalState(op,store);
    if(r.Ok){applied.AddRange(r.AppliedBrowserIds);}
    else{
     firstErrCode??=r.Code;
     if(!string.IsNullOrEmpty(r.Detail))details.Add(r.Detail);
     closeIds.AddRange(r.CloseRequiredBrowserIds);
     conflictIds.AddRange(r.ForeignConflictBrowserIds);
    }
   }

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
     if(!string.IsNullOrEmpty(mr.Detail))details.Add(mr.Detail);
     conflictIds.AddRange(mr.ForeignConflictBrowserIds);
    }
   }

   bool ok=firstErrCode==null&&applied.Count>0;
   string finalCode=ok
    ?(restartIds.Count>0?"BROWSER_INJECT_RESTART_REQUIRED":"BROWSER_INJECT_APPLIED")
    :(firstErrCode??"ENGINE_ERROR");
   return new BrowserInjectResult{
    Ok=ok,
    Code=finalCode,
    Detail=details.Count>0?string.Join("; ",details):(ok?"Applied: "+string.Join(", ",applied):finalCode),
    RequiresRestart=restartIds.Count>0,
    RequiresClose=closeIds.Count>0,
    AppliedBrowserIds=applied.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
    RestartRequiredBrowserIds=restartIds.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
    CloseRequiredBrowserIds=closeIds.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
    ForeignConflictBrowserIds=conflictIds.Distinct(StringComparer.OrdinalIgnoreCase).ToArray()
   };
  }

  public static async System.Threading.Tasks.Task<BrowserInjectResult> ExecuteRollbackAsync(string onlyBrowserId=null,System.Threading.CancellationToken ct=default) {
   var store=new LiveBrowserPolicyStore();
   var rolledBack=new List<string>();
   var drifted=new List<string>();
   var closeIds=new List<string>();
   var details=new List<string>();
   string firstErrCode=null;

   var ub=ReadUserBackup(store);
   if(ub!=null&&ub.OperaEntries.Any(e=>string.IsNullOrEmpty(onlyBrowserId)||string.Equals(e.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase))){
    var ur=RollbackOperaLocalState(store,onlyBrowserId);
    rolledBack.AddRange(ur.RolledBackBrowserIds);
    drifted.AddRange(ur.DriftedKeysRetained);
    if(!ur.Ok){firstErrCode??=ur.Code;closeIds.AddRange(ur.CloseRequiredBrowserIds);if(!string.IsNullOrEmpty(ur.Detail))details.Add(ur.Detail);}
   }

   var mb=ReadMachineBackup(store);
   string onlyRoot=!string.IsNullOrEmpty(onlyBrowserId)?SharedPolicyRootForBrowser(onlyBrowserId):null;
   if(mb!=null&&(string.IsNullOrEmpty(onlyBrowserId)||mb.AppliedBrowsers.Any(a=>string.Equals(a.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase))||mb.RegistryEntries.Any(e=>string.Equals(e.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase)||(!string.IsNullOrEmpty(onlyRoot)&&string.Equals(PolicyRootForSubKey(e.SubKey),onlyRoot,StringComparison.OrdinalIgnoreCase)))||mb.PoliciesJsonEntries.Any(e=>string.Equals(e.BrowserId,onlyBrowserId,StringComparison.OrdinalIgnoreCase)))){
    var opts=new BrowserActionOptions{OnlyBrowserId=onlyBrowserId};
    var (code,output)=Program.IsAdmin()
     ?await Program.RunAdmittedAdminMutationAsync("browser-rollback",false,false,null,null,null,ct,browserOptions:opts).ConfigureAwait(false)
     :await Program.Elevate("browser-rollback",cancellationToken:ct,browserOptions:opts).ConfigureAwait(false);
    var mr=ParseEngineInjectResult(code,output,"BROWSER_INJECT_ROLLED_BACK");
    rolledBack.AddRange(mr.RolledBackBrowserIds);
    drifted.AddRange(mr.DriftedKeysRetained);
    if(!mr.Ok){firstErrCode??=mr.Code;if(!string.IsNullOrEmpty(mr.Detail))details.Add(mr.Detail);}
   }

   return new BrowserInjectResult{
    Ok=firstErrCode==null,
    Code=firstErrCode??"BROWSER_INJECT_ROLLED_BACK",
    Detail=details.Count>0?string.Join("; ",details):"Browser policies rolled back cleanly",
    RequiresClose=closeIds.Count>0,
    CloseRequiredBrowserIds=closeIds.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
    RolledBackBrowserIds=rolledBack.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
    DriftedKeysRetained=drifted.Distinct(StringComparer.OrdinalIgnoreCase).ToArray()
   };
  }
 }
}
