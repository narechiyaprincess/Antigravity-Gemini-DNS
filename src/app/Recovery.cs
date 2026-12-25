using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 // Windows kernel boot identifier (SystemBootEnvironmentInformation = 90): immutable per OS boot,
 // immune to NTP / manual wall-clock jumps, accessible without admin privileges.
 internal static class BootIdentity {
  const int SystemBootEnvironmentInformation = 90;
  [StructLayout(LayoutKind.Sequential)]
  struct SYSTEM_BOOT_ENVIRONMENT_INFORMATION {
   public Guid BootIdentifier;
   public uint FirmwareType;
   public ulong BootFlags;
  }
  [DllImport("ntdll.dll")]
  static extern int NtQuerySystemInformation(int systemInformationClass, ref SYSTEM_BOOT_ENVIRONMENT_INFORMATION systemInformation, int systemInformationLength, out int returnLength);

  static readonly Lazy<string> cachedBootId = new Lazy<string>(() => {
   try {
    var info = new SYSTEM_BOOT_ENVIRONMENT_INFORMATION();
    int status = NtQuerySystemInformation(SystemBootEnvironmentInformation, ref info, Marshal.SizeOf<SYSTEM_BOOT_ENVIRONMENT_INFORMATION>(), out _);
    if (status == 0 && info.BootIdentifier != Guid.Empty) return info.BootIdentifier.ToString("D");
   } catch { }
   return null;
  });

  internal static string CurrentBootId() => cachedBootId.Value;
  internal static DateTimeOffset CurrentBootUtc() => DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);

  internal static bool IsFromPreviousBoot(JsonElement root, DateTimeOffset at, string currentBootId = null) {
   string curId = currentBootId ?? CurrentBootId();
   if (!string.IsNullOrEmpty(curId) &&
       root.TryGetProperty("BootId", out var idEl) &&
       idEl.ValueKind == JsonValueKind.String) {
    string markerBootId = idEl.GetString();
    if (!string.IsNullOrWhiteSpace(markerBootId)) {
     return !string.Equals(markerBootId, curId, StringComparison.OrdinalIgnoreCase);
    }
   }
   // Backward-compatible fallback for legacy v1.2.0 markers that lack BootId.
   if (!root.TryGetProperty("BootUtc", out var bootEl) || bootEl.ValueKind != JsonValueKind.String) return false;
   if (!bootEl.TryGetDateTimeOffset(out var markerBoot)) return false;
   var currentBoot = CurrentBootUtc();
   return (currentBoot - markerBoot).TotalSeconds > 120 && at >= currentBoot;
  }
 }
 internal static class DurableOperationIO {
  internal static void WriteChecked(Stream stream,string text,Action flush) {
   byte[] bytes=Encoding.UTF8.GetBytes(text);stream.Write(bytes);flush();stream.Position=0;
   using var reader=new StreamReader(stream,Encoding.UTF8,leaveOpen:true);
   if(reader.ReadToEnd()!=text)throw new IOException("Durable operation readback failed");
  }
 }
 public sealed class GuardResult {
  public bool Allowed;public string Code;public string Detail;public double Seconds;
 }

 // never start a mutation while the Windows CIM/WMI layer does not answer, and never leave an unfinished restore without telling
 // the user what is still there. Nothing in this file writes to the registry or calls a CIM cmdlet: the manual instruction is text only.
 public static class Recovery {
  // Retain exact process handles beyond an elevation timeout. PID reuse cannot prove quiescence.
  static readonly object childrenGate=new();
  static readonly List<System.Diagnostics.Process> children=new();
  internal static void TrackChild(System.Diagnostics.Process child){lock(childrenGate)children.Add(child);}
  internal static async Task<bool> TerminateChild(System.Diagnostics.Process child) {
   try{child.Kill(entireProcessTree:true);}catch{}
   try{using var drain=new CancellationTokenSource(TimeSpan.FromSeconds(5));await child.WaitForExitAsync(drain.Token);return child.HasExited;}catch{return false;}
  }
  internal static bool ReleaseCompletedChildren() {
   lock(childrenGate) {
    for(int i=children.Count-1;i>=0;i--) {
     try{if(!children[i].HasExited)continue;children[i].Dispose();children.RemoveAt(i);}catch{return false;}
    }
    return children.Count==0;
   }
  }
  internal static bool RetryJournalSafe(AssistedSnapshot snapshot) {
   try {
    using var doc=JsonDocument.Parse(snapshot.Output);var root=doc.RootElement;
    if(!root.TryGetProperty("Journal",out var journal))return false;
    if(snapshot.Phase=="Absent")return journal.ValueKind==JsonValueKind.Null&&!snapshot.Active;
    if(journal.ValueKind!=JsonValueKind.Object||Str(journal,"Phase")!=snapshot.Phase||!OwnerId.IsMatch(Str(journal,"Owner")??""))return false;
    if(!journal.TryGetProperty("Schema",out var schema)||!schema.TryGetInt32(out int version)||version<1||version>2)return false;
    if(version==2&&(!journal.TryGetProperty("LeaseVersion",out var leaseVersion)||!leaseVersion.TryGetInt32(out int lv)||lv!=1||!journal.TryGetProperty("LeaseManaged",out var managed)||managed.ValueKind!=JsonValueKind.False||
     !journal.TryGetProperty("Leases",out var leases)||leases.ValueKind!=JsonValueKind.Array||leases.GetArrayLength()!=0))return false;
    if(snapshot.Phase!="Active"&&snapshot.Phase!="Failed"&&snapshot.Phase!="Applying"&&snapshot.Phase!="Restoring"&&snapshot.Phase!="Restored")return false;
    if(!journal.TryGetProperty("Rules",out var rules)||rules.ValueKind!=JsonValueKind.Array||!journal.TryGetProperty("Doh",out var doh)||doh.ValueKind!=JsonValueKind.Array)return false;
    foreach(var row in doh.EnumerateArray())if(Str(row,"Ownership")=="Pending")return false;
    return snapshot.Phase!="Restored"||!snapshot.Active;
   }catch{return false;}
  }

  public const string WmiNotResponding="WMI_NOT_RESPONDING";
  public const string RestoreUnconfirmed="RESTORE_UNCONFIRMED";
  const string PolicyKey=@"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\";
  const string DohKey=@"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DohWellKnownServers\";
  static readonly Regex GuidName=new Regex(@"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$",RegexOptions.Compiled);
  static readonly Regex OwnerId=new Regex("^[a-f0-9]{32}$",RegexOptions.Compiled);

  public static string StatePath=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),AppIdentity.StorageName,"state.json");
  public static string ConflictBackupPath=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),AppIdentity.StorageName,"conflict-backup.json");
  public static string BrowserPolicyBackupPath=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),AppIdentity.StorageName,"browser-policy-backup.json");
  public static string BrowserUserBackupPath=>Path.Combine(AppPaths.SafeLocalAppData(),AppIdentity.StorageName,"browser-user-backup.json");
  public static string ZapretBackupPath=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),AppIdentity.StorageName,"zapret-backup.json");
  const long MaxBackupBytes=16L*1024L*1024L;

  public sealed class RecoveryInspection {
   public bool HasRecovery=>RemainingScopes.Length>0;
   public string Code="";
   public string JournalPhase;
   public string[] CompletedScopes=Array.Empty<string>();
   public string[] RemainingScopes=Array.Empty<string>();
   public string[] Details=Array.Empty<string>();
   public string NextStep="";
   public string Instruction;
  }

  sealed class BackupReadState {
   public bool Exists,Reparse,Unreadable;
   public string Content,Error;
   public static BackupReadState Missing=>new BackupReadState();
   public static BackupReadState FromString(string json)=>string.IsNullOrWhiteSpace(json)?Missing:new BackupReadState{Exists=true,Content=json};
  }

  static BackupReadState ReadBackupFileStatus(string path) {
   if(string.IsNullOrWhiteSpace(path))return BackupReadState.Missing;
   try {
    FileAttributes attrs;
    try{attrs=File.GetAttributes(path);}
    catch(FileNotFoundException){return BackupReadState.Missing;}
    catch(DirectoryNotFoundException){return BackupReadState.Missing;}
    if((attrs&FileAttributes.ReparsePoint)!=0)return new BackupReadState{Exists=true,Reparse=true,Error="reparse point"};
    if((attrs&FileAttributes.Directory)!=0)return new BackupReadState{Exists=true,Unreadable=true,Error="expected file, found directory"};
    using var fs=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
    if(fs.Length>MaxBackupBytes)return new BackupReadState{Exists=true,Unreadable=true,Error="file exceeds 16 MiB limit"};
    if(fs.Length==0)return new BackupReadState{Exists=true,Unreadable=true,Error="empty file"};
    using var sr=new StreamReader(fs,new UTF8Encoding(false,true));
    string text=sr.ReadToEnd().TrimStart('\uFEFF');
    if(string.IsNullOrWhiteSpace(text))return new BackupReadState{Exists=true,Unreadable=true,Error="empty file"};
    return new BackupReadState{Exists=true,Content=text};
   }catch(FileNotFoundException){return BackupReadState.Missing;}
   catch(DirectoryNotFoundException){return BackupReadState.Missing;}
   catch(Exception ex){return new BackupReadState{Exists=true,Unreadable=true,Error=ex.GetType().Name};}
  }

  // Attempts of the pre-check. A cold CIM provider (first query after boot or after an antivirus scan) can need more than ten seconds once and then answer in one:
  // one retry separates "slow once" from "hung", while a genuinely hung WMI costs two short deadlines instead of one.
  public const int GuardAttempts=2;

  static string CodeOf(string output) {
   try{using(var doc=JsonDocument.Parse(output)){if(doc.RootElement.TryGetProperty("Code",out var c)&&c.ValueKind==JsonValueKind.String)return c.GetString();}}catch{}
   return null;
  }

  // The unelevated pre-check: a read-only engine `status` with a short deadline. The Engine runs it through the same embedded, hash-verified script.
  // CIM answers (any JSON status, even "not configured") allow it. Timeout (after GuardAttempts tries) gives WMI_NOT_RESPONDING; any other engine failure is reported as is and not retried.
  // `run` is the seam for tests: it runs one status attempt with the given deadline. A caller's cancellation propagates as OperationCanceledException (it is not a hung WMI).
  public static async Task<GuardResult> CheckCimAsync(string[] servers,string template,string profileName,CancellationToken ct,TimeSpan? deadline=null,Func<TimeSpan,Task<(int Code,string Output)>> run=null) {
   var sw=System.Diagnostics.Stopwatch.StartNew();
   var limit=deadline??Program.GuardDeadline;
   run=run??(d=>Program.Engine("status",false,false,servers,template,profileName,ct,d));
   (int Code,string Output) result=default;string code=null;int attempts=0;
   while(attempts<GuardAttempts) {
    ct.ThrowIfCancellationRequested();attempts++;
    result=await run(limit);code=CodeOf(result.Output);
    if(!(result.Code==1460||code=="ENGINE_TIMEOUT"))break;
   }
   var g=new GuardResult{Seconds=Math.Round(sw.Elapsed.TotalSeconds,1)};
   if(result.Code==0){g.Allowed=true;g.Code=code??"";return g;}
   g.Code=result.Code==1460||code=="ENGINE_TIMEOUT"?WmiNotResponding:(string.IsNullOrWhiteSpace(code)?"ENGINE_ERROR":code);
   g.Detail=g.Code==WmiNotResponding?"The CIM/WMI status check did not answer within "+(int)limit.TotalSeconds+" s ("+attempts+" attempts); no change was started.":(code??"engine failed");
   return g;
  }

  // The journal phase read straight from state.json (readable by every user), for the moments when the engine's own status cannot answer (WMI hangs):
  // the window must still know that a restore is pending and keep "Восстановить" available. Null = no readable journal.
  public static string PhaseOfJournal(string journalJson) {
   if(string.IsNullOrWhiteSpace(journalJson))return null;
   try{using(var doc=JsonDocument.Parse(journalJson)){string ph=Str(doc.RootElement,"Phase");return ph=="Applying"||ph=="Active"||ph=="Restoring"||ph=="Restored"||ph=="Failed"?ph:null;}}catch{return null;}
  }

  // Text for the user, generated only from the ownership journal and separate backup files (never modifies the system).
  // 1-arg call inspects live backup files; explicit conflictBackupJson keeps the call pure in-memory unless browser/zapret JSONs are also passed.
  public static string BuildInstruction(string journalJson,string conflictBackupJson=null) {
   if(conflictBackupJson==null)return InspectRecovery(journalJson,useLivePaths:true).Instruction;
   return InspectRecovery(journalJson,conflictBackupJson,browserPolicyBackupJson:null,browserUserBackupJson:null,zapretBackupJson:null,useLivePaths:false).Instruction;
  }
  public static string BuildInstruction(string journalJson,string conflictBackupJson,string browserPolicyBackupJson,string browserUserBackupJson,string zapretBackupJson=null)=>
   InspectRecovery(journalJson,conflictBackupJson,browserPolicyBackupJson,browserUserBackupJson,zapretBackupJson,useLivePaths:false).Instruction;

  public static RecoveryInspection InspectLive(string journalJson=null) {
   var journalState=journalJson!=null?BackupReadState.FromString(journalJson):ReadBackupFileStatus(StatePath);
   return InspectStates(journalState,ReadBackupFileStatus(ConflictBackupPath),ReadBackupFileStatus(BrowserPolicyBackupPath),ReadBackupFileStatus(BrowserUserBackupPath),ReadBackupFileStatus(ZapretBackupPath),checkJournalFault:journalJson==null);
  }

  public static RecoveryInspection InspectFromDirectory(string journalPath,string backupDir) {
   string dir=string.IsNullOrWhiteSpace(backupDir)?null:Path.GetFullPath(backupDir);
   string Sibling(string name)=>dir==null?null:Path.Combine(dir,name);
   return InspectStates(
    ReadBackupFileStatus(journalPath),
    ReadBackupFileStatus(Sibling("conflict-backup.json")),
    ReadBackupFileStatus(Sibling("browser-policy-backup.json")),
    ReadBackupFileStatus(Sibling("browser-user-backup.json")),
    ReadBackupFileStatus(Sibling("zapret-backup.json")),
    checkJournalFault:true);
  }

  public static RecoveryInspection InspectRecovery(string journalJson,string conflictBackupJson=null,string browserPolicyBackupJson=null,string browserUserBackupJson=null,string zapretBackupJson=null,bool useLivePaths=false) {
   var jState=BackupReadState.FromString(journalJson);
   var cbState=conflictBackupJson!=null?BackupReadState.FromString(conflictBackupJson):(useLivePaths?ReadBackupFileStatus(ConflictBackupPath):BackupReadState.Missing);
   var bpState=browserPolicyBackupJson!=null?BackupReadState.FromString(browserPolicyBackupJson):(useLivePaths?ReadBackupFileStatus(BrowserPolicyBackupPath):BackupReadState.Missing);
   var buState=browserUserBackupJson!=null?BackupReadState.FromString(browserUserBackupJson):(useLivePaths?ReadBackupFileStatus(BrowserUserBackupPath):BackupReadState.Missing);
   var zState=zapretBackupJson!=null?BackupReadState.FromString(zapretBackupJson):(useLivePaths?ReadBackupFileStatus(ZapretBackupPath):BackupReadState.Missing);
   return InspectStates(jState,cbState,bpState,buState,zState,checkJournalFault:false);
  }

  static string Tr(string ru,string en)=>L.En?en:ru;
  static string SafeToken(string raw,int max=96){
   if(string.IsNullOrWhiteSpace(raw))return "";
   var sb=new StringBuilder();
   foreach(char ch in raw.Trim()){
    if(!char.IsControl(ch))sb.Append(ch);
    if(sb.Length>=max)break;
   }
   return sb.ToString();
  }
  static bool IsDisconnectPendingEntry(JsonElement item){
   if(item.ValueKind==JsonValueKind.String)return !string.IsNullOrWhiteSpace(item.GetString());
   if(item.ValueKind!=JsonValueKind.Object)return true;
   if(!item.TryGetProperty("RestorePolicy",out var rp)||rp.ValueKind!=JsonValueKind.String)return true;
   string val=rp.GetString();
   return string.IsNullOrWhiteSpace(val)||string.Equals(val,"RestoreOnDisconnect",StringComparison.Ordinal);
  }
  static int CountPendingEntries(JsonElement obj,string prop,out bool malformed,List<string> labels){
   malformed=false;
   if(!obj.TryGetProperty(prop,out var arr)||arr.ValueKind==JsonValueKind.Null)return 0;
   if(arr.ValueKind!=JsonValueKind.Array){malformed=true;return 0;}
   int count=0;
   foreach(var item in arr.EnumerateArray()){
    if(!IsDisconnectPendingEntry(item))continue;
    count++;
    if(labels!=null&&labels.Count<12){
     if(item.ValueKind==JsonValueKind.String){labels.Add(SafeToken(item.GetString()));}
     else if(item.ValueKind==JsonValueKind.Object){
      string label=null;
      if(prop=="DohEntries"){
       string ip=Str(item,"Server")??Str(item,"ServerAddress");
       if(ip!=null&&IPAddress.TryParse(ip,out var parsed)&&parsed.ToString()==ip)label=DohKey+ip;
      }else if(prop=="NrptRules"){
       string nm=Str(item,"Name");
       if(!string.IsNullOrEmpty(nm)&&GuidName.IsMatch(nm))label=PolicyKey+"{"+nm.Trim('{','}').ToLowerInvariant()+"}";
       else if(item.TryGetProperty("Namespace",out var ns)&&ns.ValueKind==JsonValueKind.Array){
        var nsItems=new List<string>();
        foreach(var x in ns.EnumerateArray())if(x.ValueKind==JsonValueKind.String&&nsItems.Count<3)nsItems.Add(SafeToken(x.GetString(),64));
        if(nsItems.Count>0)label=string.Join(", ",nsItems);
       }
      }else if(prop=="HostsEntries"){
       string act=Str(item,"Action")??"Removed";
       label=SafeToken(act,32);
      }else{
       string nm=Str(item,"Name");
       if(!string.IsNullOrEmpty(nm))label=SafeToken(nm);
      }
      if(!string.IsNullOrEmpty(label))labels.Add(label);
     }
    }
   }
   return count;
  }
  static void CollectBrowserIds(JsonElement obj,string prop,HashSet<string> ids,out int count,out bool malformed){
   count=0;malformed=false;
   if(!obj.TryGetProperty(prop,out var arr)||arr.ValueKind==JsonValueKind.Null)return;
   if(arr.ValueKind!=JsonValueKind.Array){malformed=true;return;}
   foreach(var item in arr.EnumerateArray()){
    count++;
    if(item.ValueKind==JsonValueKind.Object){
     string id=Str(item,"BrowserId")??Str(item,"BrowserName");
     if(!string.IsNullOrWhiteSpace(id))ids.Add(SafeToken(id,48));
    }
   }
  }

  static RecoveryInspection InspectStates(BackupReadState journalState,BackupReadState cbState,BackupReadState bpState,BackupReadState buState,BackupReadState zState,bool checkJournalFault) {
   JsonElement root=default;bool hasJournal=false,journalFault=false,journalReparse=false;string phase=null,owner=null,journalErr=null;
   var completed=new List<string>();
   var remaining=new List<string>();
   var details=new List<string>();
   var altLines=new List<string>();
   var nextSteps=new List<string>();
   bool altActiveEmpty=false;
   bool cbInvalid=false,cbReparse=false;
   bool hasNonJournalNonCbFault=false;
   int nrptPending=0,hostsPending=0,dohPending=0,fwAllowPending=0,fwBlockPending=0;
   var nrptLabels=new List<string>();var hostsLabels=new List<string>();var dohLabels=new List<string>();var fwLabels=new List<string>();
   var browserPolicyIds=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   int browserPolicyEntries=0;bool browserPolicyFault=false;string browserPolicyFaultMsg=null;
   var browserUserIds=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   int browserUserEntries=0;bool browserUserFault=false;string browserUserFaultMsg=null;
   bool zapretPending=false,zapretFault=false;string zapretFaultMsg=null;

   if(journalState.Exists){
    if(journalState.Reparse){
     if(checkJournalFault){journalFault=true;journalReparse=true;journalErr=journalState.Error;}
    }else if(journalState.Unreadable){
     if(checkJournalFault){journalFault=true;journalErr=journalState.Error;}
    }else{
     try{
      using var jDoc=JsonDocument.Parse(journalState.Content);
      root=jDoc.RootElement.Clone();
      if(root.ValueKind!=JsonValueKind.Object)throw new JsonException("not an object");
      phase=Str(root,"Phase");owner=Str(root,"Owner");
      if(phase=="Restored"){
       completed.Add("journal (state.json: Restored)");
      }else if(phase!=null&&owner!=null&&OwnerId.IsMatch(owner)){
       hasJournal=true;
      }else if(checkJournalFault){
       journalFault=true;journalErr="invalid phase or owner";
      }
     }catch(Exception ex){
      if(checkJournalFault){journalFault=true;journalErr=ex.GetType().Name;}
     }
    }
   }
   if(hasJournal||journalFault){
    remaining.Add("journal");
    if(journalFault){
     hasNonJournalNonCbFault=true;
     details.Add(journalReparse
      ?Tr("Журнал state.json является ссылкой (reparse point); файл сохранён и не использован.","Journal state.json is a reparse point; file retained and not used.")
      :Tr("Журнал state.json повреждён или нечитаем ("+SafeToken(journalErr,48)+"); сохраните файл для проверки.","Journal state.json is invalid or unreadable ("+SafeToken(journalErr,48)+"); retain the file for review."));
    }
   }

   if(cbState.Exists){
    if(cbState.Reparse){
     cbReparse=true;remaining.Add("conflict-backup");
     details.Add(Tr("Резервная копия conflict-backup.json является ссылкой (reparse point); файл сохранён.","Backup conflict-backup.json is a reparse point; file retained."));
    }else if(cbState.Unreadable){
     cbInvalid=true;remaining.Add("conflict-backup");
     details.Add(Tr("Резервная копия conflict-backup.json повреждена или нечитаема ("+SafeToken(cbState.Error,48)+"); файл сохранён.","Backup conflict-backup.json is invalid or unreadable ("+SafeToken(cbState.Error,48)+"); file retained."));
    }else{
     try{
      using var cbDoc=JsonDocument.Parse(cbState.Content);
      var cb=cbDoc.RootElement;
      if(cb.ValueKind!=JsonValueKind.Object)throw new JsonException("not an object");
      nrptPending=CountPendingEntries(cb,"NrptRules",out bool m1,nrptLabels);
      hostsPending=CountPendingEntries(cb,"HostsEntries",out bool m2,hostsLabels);
      dohPending=CountPendingEntries(cb,"DohEntries",out bool m3,dohLabels);
      fwAllowPending=CountPendingEntries(cb,"FirewallAllowRules",out bool m4,fwLabels);
      fwBlockPending=CountPendingEntries(cb,"FirewallDisabledBlockRules",out bool m5,fwLabels);
      if(m1||m2||m3||m4||m5)throw new JsonException("malformed backup array");
      bool altFlag=false;
      if(cb.TryGetProperty("AltHosts",out var ah)&&ah.ValueKind!=JsonValueKind.Null){
       if(ah.ValueKind!=JsonValueKind.Object)throw new JsonException("malformed AltHosts");
       altFlag=ah.TryGetProperty("Active",out var act)&&act.ValueKind==JsonValueKind.True;
       if(altFlag){
        altLines=ExtractAltHostsInstructionLines(cbState.Content);
        if(altLines.Count==0)altActiveEmpty=true;
       }
      }
      if(nrptPending>0){remaining.Add("conflict-nrpt");hasNonJournalNonCbFault=true;details.Add(Tr("NRPT (conflict-backup.json): записей для отката = "+nrptPending,"NRPT (conflict-backup.json): pending entries = "+nrptPending)+(nrptLabels.Count>0?" ("+string.Join("; ",nrptLabels)+")":""));}
      if(hostsPending>0){remaining.Add("conflict-hosts");hasNonJournalNonCbFault=true;details.Add(Tr("hosts (conflict-backup.json): записей для отката = "+hostsPending,"hosts (conflict-backup.json): pending entries = "+hostsPending)+(hostsLabels.Count>0?" ("+string.Join(", ",hostsLabels)+")":""));}
      if(dohPending>0){remaining.Add("conflict-doh");hasNonJournalNonCbFault=true;details.Add(Tr("DoH (conflict-backup.json): записей для отката = "+dohPending,"DoH (conflict-backup.json): pending entries = "+dohPending)+(dohLabels.Count>0?" ("+string.Join(", ",dohLabels)+")":""));}
      if(fwAllowPending>0||fwBlockPending>0){remaining.Add("conflict-firewall");hasNonJournalNonCbFault=true;details.Add(Tr("Брандмауэр Firewall (conflict-backup.json): allow="+fwAllowPending+", disabled-block="+fwBlockPending,"Firewall (conflict-backup.json): allow="+fwAllowPending+", disabled-block="+fwBlockPending)+(fwLabels.Count>0?" ("+string.Join(", ",fwLabels)+")":""));}
      if(altFlag){remaining.Add("alt-hosts");hasNonJournalNonCbFault=true;details.Add(altActiveEmpty
       ?Tr("Запасной режим hosts (AltHosts) помечен активным без списка строк; проверьте %SystemRoot%\\System32\\drivers\\etc\\hosts вручную и сохраните conflict-backup.json.","Fallback hosts mode (AltHosts) is marked active with no recorded lines; inspect %SystemRoot%\\System32\\drivers\\etc\\hosts manually and retain conflict-backup.json.")
       :Tr("Запасной режим hosts (AltHosts): активных строк = "+altLines.Count,"Fallback hosts mode (AltHosts): active entries = "+altLines.Count));}
     }catch(Exception ex){
      cbInvalid=true;remaining.Add("conflict-backup");
      details.Add(Tr("Резервная копия conflict-backup.json повреждена или имеет неверный формат ("+SafeToken(ex.GetType().Name,48)+"); файл сохранён.","Backup conflict-backup.json is invalid or malformed ("+SafeToken(ex.GetType().Name,48)+"); file retained."));
     }
    }
   }

   if(bpState.Exists){
    if(bpState.Reparse||bpState.Unreadable){
     browserPolicyFault=true;browserPolicyFaultMsg=bpState.Reparse?"reparse point":SafeToken(bpState.Error,48);
    }else{
     try{
      using var bpDoc=JsonDocument.Parse(bpState.Content);
      var bp=bpDoc.RootElement;
      if(bp.ValueKind!=JsonValueKind.Object)throw new JsonException("not an object");
      CollectBrowserIds(bp,"RegistryEntries",browserPolicyIds,out int c1,out bool mb1);
      CollectBrowserIds(bp,"PoliciesJsonEntries",browserPolicyIds,out int c2,out bool mb2);
      CollectBrowserIds(bp,"AppliedBrowsers",browserPolicyIds,out int c3,out bool mb3);
      CollectBrowserIds(bp,"Entries",browserPolicyIds,out int c4,out bool mb4);
      if(mb1||mb2||mb3||mb4)throw new JsonException("malformed browser backup array");
      browserPolicyEntries=c1+c2+c3+c4;
     }catch(Exception ex){
      browserPolicyFault=true;browserPolicyFaultMsg=SafeToken(ex.GetType().Name,48);
     }
    }
    if(browserPolicyFault){
     remaining.Add("browser-policy");hasNonJournalNonCbFault=true;
     details.Add(Tr("Браузерные политики (browser-policy-backup.json): файл повреждён или нечитаем ("+browserPolicyFaultMsg+"); файл сохранён.","Browser policies (browser-policy-backup.json): backup is invalid or unreadable ("+browserPolicyFaultMsg+"); file retained."));
    }else if(browserPolicyEntries>0){
     remaining.Add("browser-policy");hasNonJournalNonCbFault=true;
     details.Add(Tr("Браузерные политики (browser-policy-backup.json): записей = "+browserPolicyEntries,"Browser policies (browser-policy-backup.json): pending entries = "+browserPolicyEntries)+(browserPolicyIds.Count>0?" ("+string.Join(", ",browserPolicyIds)+")":""));
    }
   }

   if(buState.Exists){
    if(buState.Reparse||buState.Unreadable){
     browserUserFault=true;browserUserFaultMsg=buState.Reparse?"reparse point":SafeToken(buState.Error,48);
    }else{
     try{
      using var buDoc=JsonDocument.Parse(buState.Content);
      var bu=buDoc.RootElement;
      if(bu.ValueKind!=JsonValueKind.Object)throw new JsonException("not an object");
      CollectBrowserIds(bu,"OperaEntries",browserUserIds,out int cu1,out bool mbu1);
      if(mbu1)throw new JsonException("malformed Opera backup array");
      browserUserEntries=cu1;
     }catch(Exception ex){
      browserUserFault=true;browserUserFaultMsg=SafeToken(ex.GetType().Name,48);
     }
    }
    if(browserUserFault){
     remaining.Add("browser-user");hasNonJournalNonCbFault=true;
     details.Add(Tr("Пользовательские настройки браузера (browser-user-backup.json): файл повреждён или нечитаем ("+browserUserFaultMsg+"); файл сохранён.","Browser user settings (browser-user-backup.json): backup is invalid or unreadable ("+browserUserFaultMsg+"); file retained."));
    }else if(browserUserEntries>0){
     remaining.Add("browser-user");hasNonJournalNonCbFault=true;
     details.Add(Tr("Пользовательские настройки браузера (browser-user-backup.json): записей Opera = "+browserUserEntries,"Browser user settings (browser-user-backup.json): pending Opera entries = "+browserUserEntries)+(browserUserIds.Count>0?" ("+string.Join(", ",browserUserIds)+")":""));
    }
   }

   if(zState.Exists){
    if(zState.Reparse||zState.Unreadable){
     zapretFault=true;zapretFaultMsg=zState.Reparse?"reparse point":SafeToken(zState.Error,48);
    }else{
     try{
      using var zDoc=JsonDocument.Parse(zState.Content);
      var zb=zDoc.RootElement;
      if(zb.ValueKind!=JsonValueKind.Object)throw new JsonException("not an object");
      if(zb.TryGetProperty("ZapretTransaction",out var zt)&&zt.ValueKind!=JsonValueKind.Null)zapretPending=true;
      if(zb.TryGetProperty("ZapretFiles",out var zf)&&zf.ValueKind!=JsonValueKind.Null){
       if(zf.ValueKind!=JsonValueKind.Array)throw new JsonException("malformed ZapretFiles");
       foreach(var item in zf.EnumerateArray())if(IsDisconnectPendingEntry(item)){zapretPending=true;break;}
      }
     }catch(Exception ex){
      zapretFault=true;zapretFaultMsg=SafeToken(ex.GetType().Name,48);
     }
    }
    if(zapretFault||zapretPending){
     remaining.Add("zapret");hasNonJournalNonCbFault=true;
     details.Add(zapretFault
      ?Tr("Zapret (zapret-backup.json): файл повреждён или нечитаем ("+zapretFaultMsg+"); файл сохранён.","Zapret (zapret-backup.json): backup is invalid or unreadable ("+zapretFaultMsg+"); file retained.")
      :Tr("Zapret (zapret-backup.json): остались невыполненные правки.","Zapret (zapret-backup.json): pending rollback entries remain."));
    }
   }

   if(remaining.Count==0){
    return new RecoveryInspection{JournalPhase=phase,CompletedScopes=completed.ToArray()};
   }

   string code=journalFault&&remaining.Count==1?(journalReparse?"STATE_PATH_REPARSE_POINT":"STATE_INVALID")
    :(cbReparse&&!hasNonJournalNonCbFault&&!cbInvalid?"CONFLICT_BACKUP_REPARSE_POINT"
    :(cbInvalid&&!hasNonJournalNonCbFault?"CONFLICT_BACKUP_INVALID":"RECOVERY_REQUIRED"));

   if(hasJournal||nrptPending>0||hostsPending>0||dohPending>0||fwAllowPending>0||fwBlockPending>0||altLines.Count>0||altActiveEmpty||zapretPending)
    nextSteps.Add(Tr("Нажмите «Восстановить» или выполните AGDNS.exe --restore (для отдельных конфликтов: AGDNS.exe --rollback-conflicts).","Click Restore or run AGDNS.exe --restore (for conflict backups only: AGDNS.exe --rollback-conflicts)."));
   if(browserPolicyEntries>0||browserPolicyFault)
    nextSteps.Add(Tr("Для браузерных политик выполните AGDNS.exe --browser-inject-rollback или AGDNS.exe --restore.","For browser policies, run AGDNS.exe --browser-inject-rollback or AGDNS.exe --restore."));
   if(browserUserEntries>0||browserUserFault)
    nextSteps.Add(Tr("Закройте Opera и выполните AGDNS.exe --browser-inject-rollback из своей учётной записи пользователя.","Close Opera and run AGDNS.exe --browser-inject-rollback from your user account."));
   if(cbInvalid||cbReparse||journalFault||zapretFault)
    nextSteps.Add(Tr("Не удаляйте повреждённые или ссылочные файлы вручную; сохраните их для проверки и повторите восстановление после устранения причины.","Do not delete invalid or reparse backup files manually; retain them for review and retry --restore after resolving the cause."));
   if(nextSteps.Count==0)nextSteps.Add(Tr("Выполните AGDNS.exe --restore.","Run AGDNS.exe --restore."));
   string nextStepText=string.Join(" ",nextSteps);

   var sb=new StringBuilder();
   sb.AppendLine(hasJournal
    ?(L.T("Восстановление не завершилось автоматически (фаза журнала: ")+phase+L.T("). Что сделать:"))
    :L.T("Восстановление не завершилось автоматически. Что сделать:"));
   sb.AppendLine(Tr("Код исхода: ","Outcome code: ")+code);
   if(completed.Count>0)sb.AppendLine(Tr("Завершено: ","Completed: ")+string.Join(", ",completed));
   sb.AppendLine(Tr("Оставшиеся области: ","Remaining scopes: ")+string.Join(", ",remaining));
   sb.AppendLine(Tr("Следующий шаг: ","Next step: ")+nextStepText);
   sb.AppendLine(L.T("1. Закройте сторонний VPN и конфликтующие окна, затем нажмите «Восстановить» ещё раз."));
   sb.AppendLine(L.T("2. Если не помогло — перезагрузите Windows и снова нажмите «Восстановить»: программа сверит журнал и закроет его, когда её записей не останется."));
   sb.AppendLine(L.T("3. Если нужна помощь — нажмите «Копировать» и приложите текст к обращению."));
   sb.AppendLine(L.T("4. При неизвестном или изменённом состоянии сохраните записи и журнал; перезагрузка сама по себе не подтверждает восстановление — после неё нажмите «Восстановить»."));
   sb.AppendLine();
   sb.AppendLine(L.T("--- Технические данные журнала (для ручной проверки) ---"));
   if(details.Count>0){
    sb.AppendLine();
    sb.AppendLine(Tr("Оставшиеся резервные копии и области (хранятся отдельно от state.json):","Remaining backups and scopes (stored separately from state.json):"));
    foreach(string d in details)sb.AppendLine("  - "+d);
   }
   if(hasJournal){
    sb.AppendLine();
    var ruleLines=new List<string>();
    if(root.TryGetProperty("Rules",out var rules)&&rules.ValueKind==JsonValueKind.Array)
     foreach(var r in rules.EnumerateArray()) {
      string name=Str(r,"Name"),ns=Str(r,"Namespace");
      if(!string.IsNullOrEmpty(name)&&GuidName.IsMatch(name))ruleLines.Add("  "+PolicyKey+"{"+name.Trim('{','}').ToLowerInvariant()+L.T("}   (правило для ")+(ns??"?")+")");
      else if(string.IsNullOrEmpty(name))ruleLines.Add(L.T("  правило для ")+(ns??"?")+L.T(": имя в журнале не записано. Найдите в том же разделе ")+PolicyKey+L.T(" ключ, у которого значение Comment = AgDns:")+owner+".");
     }
    sb.AppendLine(L.T("Правила NRPT. Маркеры служат только для поиска: Comment = AgDns:")+owner+L.T(" и DisplayName = AgDns ")+owner+L.T(" . Они не подтверждают право удаления. Сохраните записи до проверки полного fingerprint:"));
    if(ruleLines.Count==0)sb.AppendLine(L.T("  (в журнале нет записанных правил)"));else foreach(string l in ruleLines)sb.AppendLine(l);
    sb.AppendLine(L.T("Полная проверка NRPT: точные Name, Namespace и NameServers из журнала, Comment и DisplayName владельца, а также fingerprint всех security, encoding и auxiliary policy fields по Assert-OwnedRule / Rule-Fingerprint. Совпадения маркеров недостаточно. Если fingerprint отсутствует или проверка невозможна, не удаляйте; используйте «Восстановить» или передайте журнал специалисту."));
    sb.AppendLine();
    var owned=new List<string>();var uncertain=new List<string>();var retained=new List<string>();
    if(root.TryGetProperty("Doh",out var doh)&&doh.ValueKind==JsonValueKind.Array)
     foreach(var d in doh.EnumerateArray()) {
      string ip=Str(d,"Server"),own=Str(d,"Ownership");bool created=d.TryGetProperty("Created",out var cr)&&cr.ValueKind==JsonValueKind.True;
      if(ip==null||!IPAddress.TryParse(ip,out var parsed)||parsed.ToString()!=ip||!created)continue;
      if(own=="Owned")owned.Add("  "+DohKey+ip);else if(own=="Pending")uncertain.Add("  "+DohKey+ip);else if(own=="Relinquished")retained.Add("  "+DohKey+ip);
     }
    sb.AppendLine(L.T("DoH-записи из журнала (Ownership=Owned). Это список для проверки, а не разрешение удаления:"));
    if(owned.Count==0)sb.AppendLine(L.T("  (нет)"));else foreach(string l in owned)sb.AppendLine(l);
    sb.AppendLine(L.T("Для DoH нужны Created=true и Ownership=Owned, ровно одна текущая регистрация, точный DohTemplate из журнала, AutoUpgrade=true и AllowFallbackToUdp=false. После удаления только подтверждённых своих NRPT проверьте все ссылки на IP: обычные и effective NRPT, DNS-серверы всех адаптеров. При любой ссылке, изменении flags/template, Pending, Relinquished или неизвестном результате сохраните регистрацию; не удаляйте её и не очищайте журнал вручную."));
    if(retained.Count>0){sb.AppendLine(L.T("  Сохранённые общие записи (Ownership=Relinquished): не удаляйте, они используются или могли измениться:"));foreach(string l in retained)sb.AppendLine(l);}
    if(uncertain.Count>0){sb.AppendLine(L.T("  Неоднозначные (Ownership=Pending: неизвестно, создала ли их программа). Без проверки не удаляйте:"));foreach(string l in uncertain)sb.AppendLine(l);}
    sb.AppendLine();
   }
   if(altLines.Count>0){
    sb.AppendLine();
    sb.AppendLine(L.T("Запасной режим hosts (%SystemRoot%\\System32\\drivers\\etc\\hosts):"));
    sb.AppendLine(L.T("  Удалите только блок между '# AGDNS_ALT_HOSTS_BEGIN' и '# AGDNS_ALT_HOSTS_END' (строки с меткой '# AGDNS_ALT'):"));
    foreach(string al in altLines)sb.AppendLine("  "+al);
    sb.AppendLine();
   }
   sb.AppendLine(L.T("Записи, которых нет в списке (адаптеры, hosts, VPN, чужие правила и DoH), программа не создавала."));
   return new RecoveryInspection{
    Code=code,
    JournalPhase=phase,
    CompletedScopes=completed.ToArray(),
    RemainingScopes=remaining.ToArray(),
    Details=details.ToArray(),
    NextStep=nextStepText,
    Instruction=sb.ToString()
   };
  }
  static List<string> ExtractAltHostsInstructionLines(string cbJson){
   var list=new List<string>();
   if(string.IsNullOrWhiteSpace(cbJson))return list;
   try{
    using var doc=JsonDocument.Parse(cbJson);
    if(doc.RootElement.TryGetProperty("AltHosts",out var ah)&&ah.ValueKind==JsonValueKind.Object&&
       ah.TryGetProperty("Active",out var act)&&act.ValueKind==JsonValueKind.True&&
       ah.TryGetProperty("Applied",out var arr)&&arr.ValueKind==JsonValueKind.Array){
     foreach(var row in arr.EnumerateArray()){
      string h=Str(row,"Host"),a=Str(row,"Address");
      if(!string.IsNullOrWhiteSpace(h)&&!string.IsNullOrWhiteSpace(a))list.Add(a+" "+h+" # AGDNS_ALT");
     }
    }
   }catch{}
   return list;
  }
  // Non-actionable summary remains available after Restored; never reopens recovery or authorizes deletion.
  public static string RetentionSummary(string journalJson) {
   try {
    using var doc=JsonDocument.Parse(journalJson);var root=doc.RootElement;
    if(root.ValueKind!=JsonValueKind.Object||!OwnerId.IsMatch(Str(root,"Owner")??"")||!root.TryGetProperty("Doh",out var doh)||doh.ValueKind!=JsonValueKind.Array)return null;
    int pending=0,retained=0;
    foreach(var d in doh.EnumerateArray())if(d.ValueKind==JsonValueKind.Object){if(Str(d,"Ownership")=="Pending")pending++;if(Str(d,"Ownership")=="Relinquished")retained++;}
    return pending+retained==0?null:L.F("Журнал DoH: Pending={0}; Relinquished={1}. Записи сохранены: неопределённое владение или общие ссылки. Не удаляйте вручную. Это снимок журнала, не проверка текущих ссылок.",pending,retained);
   }catch{return null;}
  }

  static string Str(JsonElement e,string name)=>e.ValueKind==JsonValueKind.Object&&e.TryGetProperty(name,out var v)&&v.ValueKind==JsonValueKind.String?v.GetString():null;

  public static string ReadJournal(string path=null) {
   var st=ReadBackupFileStatus(path??StatePath);
   return st.Exists&&!st.Reparse&&!st.Unreadable?st.Content:null;
  }
  public static string ReadConflictBackup(string path=null) {
   var st=ReadBackupFileStatus(path??ConflictBackupPath);
   return st.Exists&&!st.Reparse&&!st.Unreadable?st.Content:null;
  }

  internal static string FormatReasonSummary(string reason,string detail=null) {
   string tok=CodeTable.TokenOf(reason);
   string cleanDet=string.IsNullOrWhiteSpace(detail)?null:SupportReport.ScrubSecretsOnly(detail.Trim());
   if(cleanDet!=null&&cleanDet.Length>160)cleanDet=cleanDet.Substring(0,157)+"...";
   if(!string.IsNullOrEmpty(tok)&&CodeTable.Known(tok)){
    var ci=CodeTable.Lookup(tok);
    string head=tok+" — "+ci.Text;
    if(!string.IsNullOrWhiteSpace(cleanDet)&&!cleanDet.Equals(tok,StringComparison.OrdinalIgnoreCase)&&!ci.Text.Contains(cleanDet,StringComparison.OrdinalIgnoreCase))
     return head+" ("+cleanDet+")";
    return head;
   }
   string baseReason=!string.IsNullOrEmpty(tok)?tok:reason?.Trim();
   if(string.IsNullOrWhiteSpace(baseReason))return cleanDet;
   if(!string.IsNullOrWhiteSpace(cleanDet)&&!cleanDet.Equals(baseReason,StringComparison.OrdinalIgnoreCase))return baseReason+": "+cleanDet;
   return baseReason;
  }
  // Unknown completion preserves recovery. A retry must first prove child completion and current authority.
  internal static string ConnectUnconfirmedJson(string reason,string journalJson)=>ConnectUnconfirmedJson(reason,journalJson,null);
  internal static string ConnectUnconfirmedJson(string reason,string journalJson,string detail)=>JsonSerializer.Serialize(new{
   State="Failed (restorable)",Code="RECOVERY_REQUIRED",Reason=reason,ReasonText=FormatReasonSummary(reason,detail),Detail=detail,Instruction=BuildInstruction(journalJson),
   Note="The connect outcome is unknown. Restore requires proof of completion and current ownership."
  },Program.JsonOptions);
  public static string UnconfirmedJson(string reason,string journalJson)=>UnconfirmedJson(reason,journalJson,null);
  internal static string UnconfirmedJson(string reason,string journalJson,string detail) {
   string instruction=BuildInstruction(journalJson);
   return JsonSerializer.Serialize(new{State="Failed (restorable)",Code=RestoreUnconfirmed,Reason=reason,ReasonText=FormatReasonSummary(reason,detail),Detail=detail,Instruction=instruction,Note="Restore was not confirmed within the time limit. The journal is retained. Retry Restore after the previous child has exited; current ownership and context must be verified first."},Program.JsonOptions);
  }
  internal static string RecoveryFailureJson(string displayCode,string reason,string detail,string journalJson) {
   string instruction=BuildInstruction(journalJson);
   return JsonSerializer.Serialize(new{State="Failed (restorable)",Code=displayCode,Reason=reason,ReasonText=FormatReasonSummary(reason,detail),Detail=detail,Instruction=instruction,Note="Operation did not complete cleanly. The journal is retained; review the reason and instruction."},Program.JsonOptions);
  }
  public static string BlockedJson(string action,GuardResult g,string journalJson) {
   if(action=="restore"){
    string instruction=BuildInstruction(journalJson);
    if(instruction!=null)return JsonSerializer.Serialize(new{State="Failed (restorable)",Code=RestoreUnconfirmed,Reason=g.Code,Instruction=instruction,Note="Restore was not started because the CIM/WMI layer does not answer; nothing was changed."},Program.JsonOptions);
   }
   return JsonSerializer.Serialize(new{State="Failed (restorable)",Code=g.Code,Detail=g.Detail,Note="No change was started."},Program.JsonOptions);
  }
 }

 // An elevation whose completion this window did not see persists across restarts: marked per-user before UAC,
 // while the elevated child opens and holds its machine receipt exclusively until exit.
 public static partial class PendingElevation {
  public enum State { None, Busy, Unresolved }
  static readonly string LiveRoot=Path.Combine(AppPaths.SafeLocalAppData(),AppIdentity.StorageName);
  static partial void OverridePendingRootForTests(ref string root);
  static string PendingRoot{get{string root=LiveRoot;OverridePendingRootForTests(ref root);return root;}}
  static partial void OverridePendingReceiptForTests(string id,ref bool handled,ref string path);
  static string PendingReceipt(string id){bool handled=false;string path=null;OverridePendingReceiptForTests(id,ref handled,ref path);return handled?path:Program.MutationReceiptPath(id);}
  // A startup grace classifies waiting only; elapsed time never proves that a child did not start.
  internal static readonly TimeSpan StartGrace=TimeSpan.FromSeconds(30);
  static readonly Regex MarkerName=new(@"^pending-([a-f0-9]{32})\.json$",RegexOptions.CultureInvariant);
  static string MarkerPath(string id)=>Path.Combine(PendingRoot,"pending-"+id+".json");
  static bool IsFromPreviousBoot(JsonElement root,DateTimeOffset at)=>BootIdentity.IsFromPreviousBoot(root,at);
  public static void Mark(string id,string action,DateTimeOffset notAfter) {
   if(!Regex.IsMatch(id??"","^[a-f0-9]{32}$")||!ValidAction(action))throw new ArgumentException("Invalid pending operation");
   PatcherNativeIo.VerifyNoReparseInPath(PendingRoot,allowMissingTail:true);
   Directory.CreateDirectory(PendingRoot);
   PatcherNativeIo.AssertLeafNotReparse(PendingRoot,expectDirectory:true);
   string marker=MarkerPath(id);
   PatcherNativeIo.VerifyNoReparseInPath(marker,allowMissingTail:true);
   string text=JsonSerializer.Serialize(new{OperationId=id,Action=action,StartedUtc=DateTimeOffset.UtcNow,BootId=BootIdentity.CurrentBootId(),BootUtc=BootIdentity.CurrentBootUtc(),NotAfterUtc=notAfter});
   // CreateNew retains a failed/truncated admission as uncertainty; no child may start unless flush and readback succeed.
   using var fs=new FileStream(marker,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.Read,4096,FileOptions.WriteThrough);
   DurableOperationIO.WriteChecked(fs,text,()=>fs.Flush(true));
  }
  static bool ValidAction(string action)=>action=="enable"||action=="restore"||action=="integration"||action=="resolve-conflicts"||action=="rollback-conflicts"||action=="browser-inject"||action=="browser-rollback";
  internal static bool EnsureMarked(string id,string action,DateTimeOffset notAfter) {
   string path=MarkerPath(id);
   if(!File.Exists(path)){Mark(id,action,notAfter);return true;}
   PatcherNativeIo.AssertLeafNotReparse(PendingRoot,expectDirectory:true);
   PatcherNativeIo.AssertLeafNotReparse(path,expectDirectory:false);
   using var doc=JsonDocument.Parse(File.ReadAllText(path));var root=doc.RootElement;
   if(root.GetProperty("OperationId").GetString()!=id||root.GetProperty("Action").GetString()!=action||!ValidAction(action))throw new IOException("Pending operation identity mismatch");
   root.GetProperty("NotAfterUtc").GetDateTimeOffset();
   return false;
  }
  public static void Clear(string id){try{File.Delete(MarkerPath(id));}catch{}}
  // Busy: a child may still run (or a UAC prompt may still be answered). Unresolved: a child ended without its final receipt.
  // Only an identity-matched terminal receipt resolves a marker found on disk. The original parent can also
  // retire its own admission after the exact child reports a reserved pre-engine refusal exit.
  public static State Inspect(DateTimeOffset? now=null)=>InspectPrior(null,null,null,now);
  // Only the elevated receiver of this exact parent admission may omit
  // its own marker. An existing receipt (including Started) is never omitted.
  internal static State InspectPrior(string inheritedId,string inheritedAction,long? inheritedNotAfterMs,DateTimeOffset? now=null) {
   var at=now??DateTimeOffset.UtcNow;bool busy=false,unresolved=false;
   string[] markers;try{markers=Directory.GetFiles(PendingRoot,"pending-*.json");}catch(DirectoryNotFoundException){return State.None;}catch{return State.Unresolved;}
   foreach(string marker in markers) {
    var name=MarkerName.Match(Path.GetFileName(marker));if(!name.Success)continue;
    string id=name.Groups[1].Value;DateTimeOffset notAfter;
    string action;bool priorBoot=false;
    try{
     PatcherNativeIo.AssertLeafNotReparse(PendingRoot,expectDirectory:true);
     PatcherNativeIo.AssertLeafNotReparse(marker,expectDirectory:false);
     using var doc=JsonDocument.Parse(File.ReadAllText(marker));var root=doc.RootElement;
     if(root.GetProperty("OperationId").GetString()!=id)throw new JsonException("Marker identity mismatch");
     action=root.GetProperty("Action").GetString();if(!ValidAction(action))throw new JsonException("Marker action mismatch");
     notAfter=root.GetProperty("NotAfterUtc").GetDateTimeOffset();
     priorBoot=IsFromPreviousBoot(root,at);}catch{unresolved=true;continue;}
    string receipt=PendingReceipt(id);
    if(!File.Exists(receipt)){
     // Expired own children must still reach durable ELEVATION_EXPIRED finalization.
     if(id==inheritedId&&action==inheritedAction&&inheritedNotAfterMs==notAfter.ToUnixTimeMilliseconds())continue;
     if(priorBoot){Clear(id);continue;}
     if(at<=notAfter+StartGrace)busy=true;else unresolved=true;continue;
    }
    try {
     PatcherNativeIo.AssertLeafNotReparse(receipt,expectDirectory:false);
     string text;using(var fs=new FileStream(receipt,FileMode.Open,FileAccess.Read,FileShare.None))using(var sr=new StreamReader(fs,Encoding.UTF8))text=sr.ReadToEnd();
     using var doc=JsonDocument.Parse(text);
     if(Terminal(doc.RootElement,id,action)||priorBoot)Clear(id);else unresolved=true;
    }
    catch(IOException ex) when((ex.HResult&0xffff)==32||(ex.HResult&0xffff)==33){busy=true;}
    catch{unresolved=true;}
   }
   return busy?State.Busy:unresolved?State.Unresolved:State.None;
  }
  internal static bool Terminal(JsonElement root,string id,string action)=>root.ValueKind==JsonValueKind.Object&&
   root.TryGetProperty("OperationId",out var nonce)&&nonce.ValueKind==JsonValueKind.String&&nonce.GetString()==id&&
   root.TryGetProperty("Action",out var act)&&act.ValueKind==JsonValueKind.String&&act.GetString()==action&&
   root.TryGetProperty("Quiescent",out var quiet)&&quiet.ValueKind==JsonValueKind.True&&
   root.TryGetProperty("ExitCode",out var exit)&&exit.ValueKind==JsonValueKind.Number&&exit.TryGetInt32(out _);
  // An unlocked Started/corrupt/missing receipt is not terminal proof: its wrapper could have crashed with PowerShell alive.
  internal static bool Reconciliable()=>Inspect()==State.None;
  // Proof/readback alone cannot retire a crashed wrapper whose engine's terminal exit is unknown.
  public static void ClearResolved() {
   try{if(!Directory.Exists(PendingRoot))return;foreach(string marker in Directory.GetFiles(PendingRoot,"pending-*.json")){var name=MarkerName.Match(Path.GetFileName(marker));if(!name.Success)continue;
    string receipt=PendingReceipt(name.Groups[1].Value);
    try{using var fs=new FileStream(receipt,FileMode.Open,FileAccess.Read,FileShare.None);using var doc=JsonDocument.Parse(fs);
     using var markerDoc=JsonDocument.Parse(File.ReadAllText(marker));
     if(Terminal(doc.RootElement,name.Groups[1].Value,markerDoc.RootElement.GetProperty("Action").GetString()))Clear(name.Groups[1].Value);
    }catch{}}}catch{}
  }
 }

 // The elevated child's side: its receipt exists as Started from its first step and stays open (others may read, nobody may write or delete)
 // until the final receipt is written through the same handle.
 public static partial class ReceiptHold {
  static FileStream held;static string heldId;
  internal static bool Admitted=>held!=null;
  static partial void OverrideHeldReceiptForTests(string id,ref bool handled,ref string path);
  static string HeldReceipt(string id){bool handled=false;string path=null;OverrideHeldReceiptForTests(id,ref handled,ref path);return handled?path:Program.MutationReceiptPath(id);}
  internal static bool Uncertain;
  internal static string Action;
  internal static void Begin(string id,string action) {
   if(held!=null)throw new InvalidOperationException("Operation receipt already held");
   string path=HeldReceipt(id);
   ScriptStore.EnsureProtectedDirectory(Path.GetDirectoryName(path));
   try {
    held=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.Read,4096,FileOptions.WriteThrough);heldId=id;Action=action;Uncertain=false;
    string text=JsonSerializer.Serialize(new{OperationId=id,Status="Started",Action=action,StartedUtc=DateTimeOffset.UtcNow});
    DurableOperationIO.WriteChecked(held,text,()=>held.Flush(true));
   }catch{held?.Dispose();held=null;heldId=null;throw;}
  }
  internal static bool TryFinish(string id,string text) {
   if(held==null||heldId!=id)return false;
   if(Uncertain)throw new IOException("ENGINE_TERMINATION_UNCONFIRMED: Started receipt retained");
   try{byte[] b=new UTF8Encoding(false).GetBytes(text);held.SetLength(0);held.Seek(0,SeekOrigin.Begin);held.Write(b,0,b.Length);held.Flush(true);return true;}
   finally{held.Dispose();held=null;heldId=null;}
  }
  internal static void ReleaseUncertain(string id) {
   if(held==null||heldId!=id)return;
   try{held.Dispose();}catch{}
   finally{held=null;heldId=null;Uncertain=false;}
  }
 }
}
