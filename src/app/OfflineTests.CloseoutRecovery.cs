using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
namespace AGDNS {
 public static partial class OfflineTests {
  sealed class CloseoutRecoveryFixture:IAssistedBackend,IAssistedRecoveryBackend {
   internal readonly AssistedFixture Inner=new(){Child=new(1460,"NO_MATCHING_OPERATION_RECEIPT",false,true)};
   internal readonly List<string> Events=new();internal bool Quiet,Authority=true;internal Action Capturing;
   internal PendingElevation.State Persisted=PendingElevation.State.None;internal int ClearedPersisted;
   public PendingElevation.State PersistedUncertainty()=>Persisted;public void ClearPersistedUncertainty()=>ClearedPersisted++;
   public Task<bool> RecoveryQuiescent(CancellationToken token){Events.Add("Child:"+Quiet);return Task.FromResult(Quiet);}
   public bool RecoveryAuthority(AssistedSnapshot s){Events.Add("Authority:"+Authority);return Authority;}
   public Task<AssistedSnapshot> Capture(AssistedRequest r,CancellationToken token){Capturing?.Invoke();Events.Add("Capture:"+Inner.State.Phase+":"+Inner.State.Network+":"+Inner.State.Revision);return Inner.Capture(r,token);}
   public Task<AssistedProof> Direct(AssistedRequest r,AssistedSnapshot s,CancellationToken token)=>Inner.Direct(r,s,token);
   public Task<AssistedPrepared> Prepare(AssistedRequest r,AssistedSnapshot s,CancellationToken token)=>Inner.Prepare(r,s,token);
   public Task<AssistedChild> Apply(AssistedPrepared p,CancellationToken token){Events.Add("Apply");return Inner.Apply(p,token);}
   public Task<AssistedChild> Disable(AssistedRequest r,AssistedSnapshot s,CancellationToken token){Events.Add("Restore:"+s.Revision);return Inner.Disable(r,s,token);}
   public Task<AssistedProof> Verify(AssistedRequest r,AssistedSnapshot s,CancellationToken token){Events.Add("Verify:"+s.Phase);return Inner.Verify(r,s,token);}
   public Task<AssistedProof> Recover(AssistedPrepared p,CancellationToken token)=>Inner.Recover(p,token);
  }
  static void RunCloseoutRecoveryContracts() {
   foreach(bool stable in new[]{true,false}){
    var backend=new AssistedFixture{State=new("network-a","before","baseline","Active",true,false,"{}")};
    backend.DisableHook=f=>{
     f.State=f.State with{Network="network-b"};
     if(!stable)f.CaptureHook=b=>{if(b.Captures==4)b.State=b.State with{Network="network-c"};};
    };
    var coordinator=new AssistedCoordinator(backend,()=>backend.Now);
    var result=coordinator.Run(AssistedRequestFixture(AssistedMode.Disable),null).GetAwaiter().GetResult();
    Check(result.Outcome==(stable?AssistedOutcome.DisabledVerified:AssistedOutcome.RecoveryRequired),
     "terminal restore across a network switch requires stable fresh off readback stable="+stable);
   }
   foreach(string scenario in new[]{"live","ended-missing-receipt","ambiguous-journal","network-changed","revision-changed","already-restored"}) {
    var f=new CloseoutRecoveryFixture();var c=new AssistedCoordinator(f,()=>f.Inner.Now);var request=AssistedRequestFixture();
    var first=c.Run(request,AcceptAssisted).GetAwaiter().GetResult();
    Check(first.Outcome==AssistedOutcome.RecoveryRequired&&c.RecoveryPending,"closeout uncertain apply latches "+scenario);
    f.Quiet=scenario!="live";f.Authority=scenario!="ambiguous-journal";
    if(scenario=="network-changed")f.Inner.State=f.Inner.State with{Network="network-b"};
    if(scenario=="revision-changed"){int captures=0;f.Capturing=()=>{if(++captures==2)f.Inner.State=f.Inner.State with{Revision="external-edit"};};}
    if(scenario=="already-restored")f.Inner.State=f.Inner.State with{Phase="Restored",Active=false};
    f.Inner.Child=new(0,"RESTORED_RECEIPT",true,true);
    var retry=c.Run(request with{Mode=AssistedMode.Disable},null).GetAwaiter().GetResult();
    bool allowed=scenario=="ended-missing-receipt"||scenario=="already-restored";
    Check(allowed?retry.Outcome==AssistedOutcome.DisabledVerified&&!c.RecoveryPending:retry.Outcome==AssistedOutcome.RecoveryRequired&&c.RecoveryPending,"closeout same GUI recovery truth "+scenario);
    Check(f.Inner.Disables==(scenario=="ended-missing-receipt"?1:0),"closeout Restore admission "+scenario);
    if(allowed) {
     int disables=f.Inner.Disables;var repeated=c.Run(request with{Mode=AssistedMode.Disable},null).GetAwaiter().GetResult();
     Check(repeated.Outcome==AssistedOutcome.DisabledVerified&&!repeated.Changed&&f.Inner.Disables==disables,"closeout recovery repeat verified idempotent "+scenario);
    }
    Console.WriteLine("CLOSEOUT_RECOVERY "+scenario+" "+retry.Code+" "+string.Join(" > ",f.Events));
   }
   {
    var f=new CloseoutRecoveryFixture();var c=new AssistedCoordinator(f,()=>f.Inner.Now);var request=AssistedRequestFixture();c.Run(request,AcceptAssisted).GetAwaiter().GetResult();
    f.Quiet=true;int captures=f.Inner.Captures;var connect=c.Run(request,AcceptAssisted).GetAwaiter().GetResult();
    Check(connect.Outcome==AssistedOutcome.RecoveryRequired&&f.Inner.Applies==1&&f.Inner.Captures==captures,"closeout terminal child never silently grants reconnect permission");
   }
   foreach(string journal in new[]{"{}","{\"Journal\":null}","{\"Journal\":{\"Schema\":1,\"Owner\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"Phase\":\"Failed\",\"Rules\":[],\"Doh\":[{\"Ownership\":\"Pending\"}]}}"})
    Check(!Recovery.RetryJournalSafe(new("n","r","b","Failed",false,false,journal)),"closeout malformed or pending journal fails closed");
   Check(Recovery.RetryJournalSafe(new("n","r","b","Restored",false,false,"{\"Journal\":{\"Schema\":1,\"Owner\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"Phase\":\"Restored\",\"Rules\":[],\"Doh\":[]}}")),"closeout terminal protected journal authority recognized");
   foreach(string phase in new[]{"Applying","Restoring","Failed"}){
    var f=new CloseoutRecoveryFixture();var c=new AssistedCoordinator(f,()=>f.Inner.Now);var request=AssistedRequestFixture();c.Run(request,AcceptAssisted).GetAwaiter().GetResult();
    f.Quiet=true;f.Inner.State=f.Inner.State with{Phase=phase,Active=false};f.Inner.Child=new(0,"RESTORED_RECEIPT",true,true);
    var retry=c.Run(request with{Mode=AssistedMode.Disable},null).GetAwaiter().GetResult();
    Check(retry.Outcome==AssistedOutcome.DisabledVerified&&!c.RecoveryPending&&f.Inner.Disables==1,"closeout interrupted owned phase retries guarded Restore in same GUI "+phase);
   }
   var child=System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("powershell.exe","-NoProfile -NonInteractive -Command Start-Sleep -Milliseconds 700"){UseShellExecute=false,CreateNoWindow=true});
   Recovery.TrackChild(child);Check(!Recovery.ReleaseCompletedChildren(),"closeout exact live own process handle blocks recovery");child.WaitForExit();
   Check(Recovery.ReleaseCompletedChildren(),"closeout exact completed own process handle permits reconciliation");
   RunPersistedElevationContracts();
   RunF11RecoveryContracts();
  }
  static void RunF11RecoveryContracts() {
   var failures=new List<string>();
   void Expect(bool ok,string label){
    if(ok){Check(true,"F11: "+label);}
    else{Console.WriteLine("FAIL F11: "+label);failures.Add(label);}
   }
   string owner=new string('a',32);
   string restoredJournal="{\"Schema\":1,\"Owner\":\""+owner+"\",\"Phase\":\"Restored\",\"Protocol\":\"DoH\",\"Template\":\"https://dns.example/dns-query\",\"Targets\":[\"one.example.test\"],\"Servers\":[\"192.0.2.10\"],\"Rules\":[{\"Namespace\":\"one.example.test\",\"Name\":\"{11111111-1111-1111-1111-111111111111}\",\"Fingerprint\":\"fp\"}],\"Doh\":[{\"Server\":\"192.0.2.10\",\"Template\":\"https://dns.example/dns-query\",\"Created\":true,\"Ownership\":\"Owned\"}]}";
   string emptyCb="{\"Schema\":1,\"UpdatedUtc\":\"\",\"NrptRules\":[],\"HostsEntries\":[],\"DohEntries\":[],\"FirewallAllowRules\":[],\"FirewallDisabledBlockRules\":[],\"AltHosts\":{\"Active\":false,\"ProfileName\":\"\",\"Template\":\"\",\"UpdatedUtc\":\"\",\"Applied\":[],\"Skipped\":[]}}";
   string nrptCb="{\"Schema\":1,\"NrptRules\":[{\"Name\":\"{22222222-2222-2222-2222-222222222222}\",\"Namespace\":[\"one.example.test\"],\"RestorePolicy\":\"RestoreOnDisconnect\"}],\"HostsEntries\":[],\"DohEntries\":[],\"FirewallAllowRules\":[],\"FirewallDisabledBlockRules\":[],\"AltHosts\":{\"Active\":false,\"Applied\":[]}}";
   string hostsCb="{\"Schema\":1,\"NrptRules\":[],\"HostsEntries\":[{\"OriginalLine\":\"192.0.2.50 one.example.test\",\"LineIndex\":0,\"RestorePolicy\":\"RestoreOnDisconnect\"}],\"DohEntries\":[],\"FirewallAllowRules\":[],\"FirewallDisabledBlockRules\":[],\"AltHosts\":{\"Active\":false,\"Applied\":[]}}";
   string dohCb="{\"Schema\":1,\"NrptRules\":[],\"HostsEntries\":[],\"DohEntries\":[{\"ServerAddress\":\"192.0.2.10\",\"PreviousTemplate\":\"https://old.example/dns-query\",\"RestorePolicy\":\"RestoreOnDisconnect\"}],\"FirewallAllowRules\":[],\"FirewallDisabledBlockRules\":[],\"AltHosts\":{\"Active\":false,\"Applied\":[]}}";
   string fwAllowCb="{\"Schema\":1,\"NrptRules\":[],\"HostsEntries\":[],\"DohEntries\":[],\"FirewallAllowRules\":[\"AGDNS-Compat-1\"],\"FirewallDisabledBlockRules\":[],\"AltHosts\":{\"Active\":false,\"Applied\":[]}}";
   string fwBlockCb="{\"Schema\":1,\"NrptRules\":[],\"HostsEntries\":[],\"DohEntries\":[],\"FirewallAllowRules\":[],\"FirewallDisabledBlockRules\":[{\"Name\":\"Block-1\",\"RestorePolicy\":\"RestoreOnDisconnect\"}],\"AltHosts\":{\"Active\":false,\"Applied\":[]}}";
   string altEmptyCb="{\"Schema\":1,\"NrptRules\":[],\"HostsEntries\":[],\"DohEntries\":[],\"FirewallAllowRules\":[],\"FirewallDisabledBlockRules\":[],\"AltHosts\":{\"Active\":true,\"Applied\":[]}}";
   string altAppliedCb="{\"Schema\":1,\"NrptRules\":[],\"HostsEntries\":[],\"DohEntries\":[],\"FirewallAllowRules\":[],\"FirewallDisabledBlockRules\":[],\"AltHosts\":{\"Active\":true,\"Applied\":[{\"Host\":\"one.example.test\",\"Address\":\"192.0.2.77\"}]}}";
   string multiCb="{\"Schema\":1,\"NrptRules\":[{\"Name\":\"{22222222-2222-2222-2222-222222222222}\",\"Namespace\":[\"one.example.test\"],\"RestorePolicy\":\"RestoreOnDisconnect\"}],\"HostsEntries\":[{\"OriginalLine\":\"192.0.2.50 one.example.test\",\"LineIndex\":0,\"RestorePolicy\":\"RestoreOnDisconnect\"}],\"DohEntries\":[{\"ServerAddress\":\"192.0.2.10\",\"PreviousTemplate\":\"https://old.example/dns-query\",\"RestorePolicy\":\"RestoreOnDisconnect\"}],\"FirewallAllowRules\":[\"AGDNS-Compat-1\"],\"FirewallDisabledBlockRules\":[],\"AltHosts\":{\"Active\":false,\"Applied\":[]}}";
   string browserBackup="{\"Schema\":1,\"UpdatedUtc\":\"2026-12-22T00:00:00Z\",\"Entries\":[{\"BrowserId\":\"chrome\",\"KeyPath\":\"HKLM\\\\SOFTWARE\\\\Policies\\\\Google\\\\Chrome\",\"Name\":\"DnsOverHttpsMode\",\"HadPrevious\":false,\"AppliedValue\":\"automatic\"}]}";
   bool HasNextStep(string s)=>!string.IsNullOrEmpty(s)&&Regex.IsMatch(s,@"(--restore|--browser-rollback|restore|восстановит|устранит)",RegexOptions.IgnoreCase);
   bool HasCorruptSignal(string s)=>!string.IsNullOrEmpty(s)&&Regex.IsMatch(s,@"(invalid|corrupt|unreadable|malformed|CONFLICT_BACKUP_INVALID|нечитаем|поврежд|ошибк)",RegexOptions.IgnoreCase);
   bool HasCompletedSignal(string s)=>!string.IsNullOrEmpty(s)&&Regex.IsMatch(s,@"(completed|already restored|done|заверш|выполнен|восстановлен)",RegexOptions.IgnoreCase);
   bool HasRemainingSignal(string s)=>!string.IsNullOrEmpty(s)&&Regex.IsMatch(s,@"(remaining|left|pending|incomplete|остал|не заверш|требуется)",RegexOptions.IgnoreCase);
   bool HasFirewall(string s)=>!string.IsNullOrEmpty(s)&&Regex.IsMatch(s,@"(firewall|брандмауэр)",RegexOptions.IgnoreCase);
   bool HasBrowser(string s)=>!string.IsNullOrEmpty(s)&&Regex.IsMatch(s,@"(browser|браузер)",RegexOptions.IgnoreCase);
   bool HasCode(string s)=>!string.IsNullOrEmpty(s)&&Regex.IsMatch(s,@"(RECOVERY_REQUIRED|RESTORE_UNCONFIRMED|CONFLICT_BACKUP_INVALID|CONFLICT_BACKUP_REPARSE_POINT)");

   // Group A: pure in-memory Recovery.BuildInstruction (never reads ProgramData)
   bool oldEn=L.En;
   try{
    foreach(bool en in new[]{false,true}){
     L.En=en;
     string tag="en="+en;
     Expect(Recovery.BuildInstruction(restoredJournal,emptyCb)==null,"BuildInstruction clean Restored+emptyCb returns null "+tag);
     var singleCases=new[]{
      ("nrpt",nrptCb,"NRPT"),
      ("hosts",hostsCb,"hosts"),
      ("doh",dohCb,"DoH"),
      ("fw-allow",fwAllowCb,"firewall"),
      ("fw-disabled",fwBlockCb,"firewall"),
      ("althosts-empty",altEmptyCb,"hosts")
     };
     foreach(var (name,cb,token) in singleCases){
      string txt=Recovery.BuildInstruction(restoredJournal,cb);
      bool matchesToken=token=="firewall"?HasFirewall(txt):(!string.IsNullOrEmpty(txt)&&txt.IndexOf(token,StringComparison.OrdinalIgnoreCase)>=0);
      Expect(txt!=null&&matchesToken&&HasNextStep(txt)&&HasCode(txt),"BuildInstruction Restored+"+name+" reports scope+code+nextStep "+tag);
      if(en&&txt!=null)Expect(!txt.Any(c=>c>='А'&&c<='я'),"BuildInstruction "+name+" English complete");
     }
     string altTxt=Recovery.BuildInstruction(restoredJournal,altAppliedCb);
     Expect(altTxt!=null&&altTxt.Contains("AGDNS_ALT")&&altTxt.Contains("one.example.test"),"BuildInstruction Restored+AltHosts(applied) retains instructions "+tag);
     foreach(var (cname,ccb) in new[]{("malformed","{ broken json"),("wrong-root","[]")}){
      string ctxt=Recovery.BuildInstruction(restoredJournal,ccb);
      Expect(ctxt!=null&&HasCorruptSignal(ctxt)&&HasNextStep(ctxt),"BuildInstruction Restored+corrupt cb ("+cname+") fails safely "+tag);
      if(en&&ctxt!=null)Expect(!ctxt.Any(c=>c>='А'&&c<='я'),"BuildInstruction corrupt "+cname+" English complete");
     }
     string mtxt=Recovery.BuildInstruction(restoredJournal,multiCb);
     Expect(mtxt!=null&&mtxt.IndexOf("NRPT",StringComparison.OrdinalIgnoreCase)>=0&&mtxt.IndexOf("hosts",StringComparison.OrdinalIgnoreCase)>=0&&mtxt.IndexOf("DoH",StringComparison.OrdinalIgnoreCase)>=0&&HasFirewall(mtxt)&&HasCompletedSignal(mtxt)&&HasRemainingSignal(mtxt)&&HasNextStep(mtxt),"BuildInstruction multi-scope partial separates completed vs remaining scopes "+tag);
    }
   }finally{L.En=oldEn;}

   // Group B: CLI --recovery-instructions <tempDir>\state.json (isolated sibling backup directory)
   string tempRoot=Path.Combine(Path.GetTempPath(),"agdns-f11-"+Guid.NewGuid().ToString("N"));
   Directory.CreateDirectory(tempRoot);
   try{
    (int Code,string Output) RunRecoveryCli(string statePath){
     string procPath=Environment.ProcessPath;
     var psi=new ProcessStartInfo{UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8};
     if(Path.GetFileName(procPath).Equals("dotnet.exe",StringComparison.OrdinalIgnoreCase)){
      psi.FileName=procPath;
      psi.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory,"AGDNS.dll"));
     }else{
      psi.FileName=procPath;
     }
     psi.ArgumentList.Add("--recovery-instructions");
     psi.ArgumentList.Add(statePath);
     using var p=Process.Start(psi);
     string stdout=p.StandardOutput.ReadToEnd();
     string stderr=p.StandardError.ReadToEnd();
     p.WaitForExit(15000);
     return (p.ExitCode,(stdout+stderr).Trim());
    }
    string MakeCaseDir(string name,string stateContent,string cbContent=null,string browserContent=null){
     string d=Path.Combine(tempRoot,name);
     Directory.CreateDirectory(d);
     string sp=Path.Combine(d,"state.json");
     if(stateContent!=null)File.WriteAllText(sp,stateContent,new UTF8Encoding(false));
     if(cbContent!=null)File.WriteAllText(Path.Combine(d,"conflict-backup.json"),cbContent,new UTF8Encoding(false));
     if(browserContent!=null)File.WriteAllText(Path.Combine(d,"browser-policy-backup.json"),browserContent,new UTF8Encoding(false));
     return sp;
    }

    var cleanRes=RunRecoveryCli(MakeCaseDir("cli-clean",restoredJournal));
    Expect(cleanRes.Code==1&&cleanRes.Output=="NOTHING_TO_RECOVER","CLI clean Restored returns NOTHING_TO_RECOVER (exit 1)");

    var cliSingles=new[]{
     ("cli-nrpt",nrptCb,(string)null,"NRPT"),
     ("cli-hosts",hostsCb,(string)null,"hosts"),
     ("cli-doh",dohCb,(string)null,"DoH"),
     ("cli-fw-allow",fwAllowCb,(string)null,"firewall"),
     ("cli-fw-disabled",fwBlockCb,(string)null,"firewall"),
     ("cli-althosts-empty",altEmptyCb,(string)null,"hosts"),
     ("cli-browser",(string)null,browserBackup,"browser")
    };
    foreach(var (name,cb,br,tok) in cliSingles){
     var res=RunRecoveryCli(MakeCaseDir(name,restoredJournal,cb,br));
     bool okTok=tok=="firewall"?HasFirewall(res.Output):tok=="browser"?HasBrowser(res.Output):res.Output.IndexOf(tok,StringComparison.OrdinalIgnoreCase)>=0;
     Expect(res.Code==0&&!res.Output.Contains("NOTHING_TO_RECOVER")&&okTok&&HasNextStep(res.Output),"CLI "+name+" does not return NOTHING_TO_RECOVER and reports scope+nextStep");
    }

    var corruptCbRes=RunRecoveryCli(MakeCaseDir("cli-corrupt-cb",restoredJournal,"{ broken"));
    Expect(corruptCbRes.Code==0&&!corruptCbRes.Output.Contains("NOTHING_TO_RECOVER")&&HasCorruptSignal(corruptCbRes.Output),"CLI corrupt conflict-backup.json fails safely");

    var corruptBrRes=RunRecoveryCli(MakeCaseDir("cli-corrupt-br",restoredJournal,null,"{ broken"));
    Expect(corruptBrRes.Code==0&&!corruptBrRes.Output.Contains("NOTHING_TO_RECOVER")&&HasCorruptSignal(corruptBrRes.Output),"CLI corrupt browser-policy-backup.json fails safely");

    var corruptStateRes=RunRecoveryCli(MakeCaseDir("cli-corrupt-state","{ broken"));
    Expect(corruptStateRes.Code==0&&!corruptStateRes.Output.Contains("NOTHING_TO_RECOVER")&&HasCorruptSignal(corruptStateRes.Output),"CLI corrupt state.json fails safely");

    string lockedState=MakeCaseDir("cli-locked-br",restoredJournal,null,browserBackup);
    string lockedBr=Path.Combine(Path.GetDirectoryName(lockedState),"browser-policy-backup.json");
    (int Code,string Output) lockedRes;
    using(var fs=new FileStream(lockedBr,FileMode.Open,FileAccess.ReadWrite,FileShare.None)){
     lockedRes=RunRecoveryCli(lockedState);
    }
    Expect(lockedRes.Code==0&&!lockedRes.Output.Contains("NOTHING_TO_RECOVER")&&HasCorruptSignal(lockedRes.Output),"CLI locked unreadable browser-policy-backup.json fails safely");

    var partialCli=RunRecoveryCli(MakeCaseDir("cli-partial",restoredJournal,nrptCb,browserBackup));
    Expect(partialCli.Code==0&&!partialCli.Output.Contains("NOTHING_TO_RECOVER")&&partialCli.Output.IndexOf("NRPT",StringComparison.OrdinalIgnoreCase)>=0&&HasBrowser(partialCli.Output)&&HasCompletedSignal(partialCli.Output)&&HasRemainingSignal(partialCli.Output)&&HasNextStep(partialCli.Output),"CLI partial multi-scope (NRPT+browser) reports completed vs remaining scopes");

    // Group C: EmergencyRestore.ps1 without EngineService (embedded scripts, F01-isolated non-admin PS 5.1)
    string psDir=Path.Combine(tempRoot,"er-scripts");
    string psState=Path.Combine(tempRoot,"er-state");
    Directory.CreateDirectory(psDir);
    Directory.CreateDirectory(psState);
    string erText=Encoding.UTF8.GetString(ScriptStore.Embedded("EmergencyRestore.ps1"));
    string engText=Encoding.UTF8.GetString(ScriptStore.Embedded("Engine.ps1"));
    string profText=Encoding.UTF8.GetString(ScriptStore.Embedded("profiles.json"));
    File.WriteAllText(Path.Combine(psDir,"EmergencyRestore.ps1"),erText,new UTF8Encoding(false));
    File.WriteAllText(Path.Combine(psDir,"Engine.ps1"),engText,new UTF8Encoding(false));
    File.WriteAllText(Path.Combine(psDir,"profiles.json"),profText,new UTF8Encoding(false));

    string erCodeOnly=Regex.Replace(erText,@"(?m)^\s*#.*$","");
    int idxModPath=erCodeOnly.IndexOf("$env:PSModulePath",StringComparison.Ordinal);
    int idxAddType=erCodeOnly.IndexOf("Add-Type -AssemblyName",StringComparison.Ordinal);
    Expect(idxModPath>=0&&idxAddType>idxModPath,"EmergencyRestore preserves PSModulePath hardening before Add-Type");
    Expect(erText.Contains("Engine.ps1")&&erText.Contains("$Action='restore'"),"EmergencyRestore retains Engine.ps1 restore path");
    bool noSecondWriter=!Regex.IsMatch(erText,@"\b(Set-ItemProperty|New-ItemProperty|Remove-ItemProperty|reg\.exe|Microsoft\.Win32\.Registry)\b",RegexOptions.IgnoreCase);
    Expect(noSecondWriter,"EmergencyRestore has no direct browser/registry writer outside Engine");
    bool delegatesToExe=Regex.IsMatch(erText,@"AGDNS\.exe",RegexOptions.IgnoreCase)&&Regex.IsMatch(erText,@"--restore",RegexOptions.IgnoreCase);
    Expect(delegatesToExe,"EmergencyRestore delegates to adjacent AGDNS.exe --restore when present");

    string harness=Path.Combine(tempRoot,"run-er-harness.ps1");
    string harnessCode=@"
param($ScriptsDir, $StateDir, $WithBrowserBackup)
$ErrorActionPreference='Stop'
$PSModuleAutoLoadingPreference='None'
Microsoft.PowerShell.Core\Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility -ErrorAction Stop
$forbidden=@('DnsClient','NetSecurity','NetTCPIP','NetAdapter','ScheduledTasks')
function Assert-Clean($stage){
 $bad=@(Microsoft.PowerShell.Core\Get-Module | Where-Object { $_.Name -in $forbidden } | ForEach-Object { $_.Name })
 if($bad.Count -gt 0){throw ""ISOLATION_BREACH($stage): $($bad -join ',')""}
}
Assert-Clean 'start'
$global:Shown=@()
$global:MockMessageBox={ param($Text,$Title) $global:Shown+=[pscustomobject]@{Title=[string]$Title;Text=[string]$Text}; return 0 }
function Start-Process { throw 'UNEXPECTED_START_PROCESS' }

$hostsFx=Join-Path $StateDir 'hosts'
[IO.File]::WriteAllText($hostsFx,""127.0.0.1 localhost`r`n"",[Text.UTF8Encoding]::new($false))
$restored='{""Schema"":1,""Owner"":""" + owner + @""",""Phase"":""Restored"",""Protocol"":""DoH"",""Template"":""https://dns.example/dns-query"",""Targets"":[""one.example.test""],""Servers"":[""192.0.2.10""],""Rules"":[{""Namespace"":""one.example.test"",""Name"":""{11111111-1111-1111-1111-111111111111}"",""Fingerprint"":""fp""}],""Doh"":[{""Server"":""192.0.2.10"",""Template"":""https://dns.example/dns-query"",""Created"":true,""Ownership"":""Owned""}]}'
[IO.File]::WriteAllText((Join-Path $StateDir 'state.json'),$restored,[Text.UTF8Encoding]::new($false))
$brPath=Join-Path $StateDir 'browser-policy-backup.json'
if(Test-Path -LiteralPath $brPath){Remove-Item -LiteralPath $brPath -Force}
$cbPath=Join-Path $StateDir 'conflict-backup.json'
if(Test-Path -LiteralPath $cbPath){Remove-Item -LiteralPath $cbPath -Force}
if($WithBrowserBackup -eq '1'){
 [IO.File]::WriteAllText($brPath,'{""Schema"":1,""UpdatedUtc"":""2026-12-22T00:00:00Z"",""Entries"":[{""BrowserId"":""chrome"",""KeyPath"":""HKLM\\SOFTWARE\\Policies\\Google\\Chrome"",""Name"":""DnsOverHttpsMode"",""HadPrevious"":false,""AppliedValue"":""automatic""}]}',[Text.UTF8Encoding]::new($false))
}

$inject=@'
$script:Root = __STATEDIR__
$script:StatePath = Join-Path __STATEDIR__ 'state.json'
$script:ConflictBackupPath = Join-Path __STATEDIR__ 'conflict-backup.json'
$script:TestHostsPath = __HOSTSFX__
function Test-Admin { return $true }
function Initialize-StateDirectory { }
function Open-OperationLock { return $null }
function Test-DohCmdletsAvailable { return $true }
function Test-NrptCmdletsAvailable { return $true }
function Get-Rules { return @() }
function Get-Effective { return @() }
function Get-Doh { return @() }
function Get-DnsClientServerAddress { return @() }
function Get-FwAllAgdnsCompatRules { return @() }
function Test-HasAnyAgdnsFirewallRegistryRule { return $false }
function Clear-DnsResolverCache { return $true }
function Get-NetFirewallRule { return @() }
function Get-NetFirewallProfile { return @() }
function Get-NetFirewallSecurityFilter { return @() }
function New-NetFirewallRule { throw 'UNEXPECTED_REAL_CALL' }
function Remove-NetFirewallRule { throw 'UNEXPECTED_REAL_CALL' }
function Enable-NetFirewallRule { throw 'UNEXPECTED_REAL_CALL' }
function Disable-NetFirewallRule { throw 'UNEXPECTED_REAL_CALL' }
function Add-DnsClientNrptRule { throw 'UNEXPECTED_REAL_CALL' }
function Remove-DnsClientNrptRule { throw 'UNEXPECTED_REAL_CALL' }
function Add-DnsClientDohServerAddress { throw 'UNEXPECTED_REAL_CALL' }
function Set-DnsClientDohServerAddress { throw 'UNEXPECTED_REAL_CALL' }
function Remove-DnsClientDohServerAddress { throw 'UNEXPECTED_REAL_CALL' }
foreach($fn in @('Test-Admin','Get-Rules','Get-Doh','Get-Effective','Get-DnsClientServerAddress','Get-FwAllAgdnsCompatRules','Test-HasAnyAgdnsFirewallRegistryRule','Clear-DnsResolverCache','Get-NetFirewallRule','New-NetFirewallRule','Remove-NetFirewallRule')){
 $c=Microsoft.PowerShell.Core\Get-Command $fn -ErrorAction Stop
 if($c.CommandType -ne 'Function' -or $c.ModuleName){throw ""MOCK_ORIGIN_FAIL:$fn""}
}
'@
$sq=[string][char]39;$inject=$inject.Replace('__STATEDIR__',($sq+$StateDir.Replace($sq,$sq+$sq)+$sq)).Replace('__HOSTSFX__',($sq+$hostsFx.Replace($sq,$sq+$sq)+$sq))

$erRaw=[IO.File]::ReadAllText((Join-Path $ScriptsDir 'EmergencyRestore.ps1'),[Text.UTF8Encoding]::new($false))
$erPatched=$erRaw.Replace('[Windows.Forms.MessageBox]::Show(','$global:MockMessageBox.Invoke(')
$erPatched=[regex]::Replace($erPatched,'\$admin=\(\[Security\.Principal\.WindowsPrincipal\][^\r\n]+','$admin=$true')
$erPatched=[regex]::Replace($erPatched,'(\.\s*\(\[IO\.Path\]::Combine\(\$PSScriptRoot,''Engine\.ps1''\)\)[^\r\n]*)',""`$1`r`n$inject"")
$erPatched=$erPatched -replace '\bexit\s+(\$[A-Za-z0-9_.]+|\d+)','return [int]($1)'
$erTemp=Join-Path $ScriptsDir 'EmergencyRestore.harness.ps1'
[IO.File]::WriteAllText($erTemp,$erPatched,[Text.UTF8Encoding]::new($true))
$code=& $erTemp -Language en
Assert-Clean 'end'
$msg=($global:Shown | ForEach-Object { $_.Text }) -join ' | '
[Console]::Out.WriteLine('EXIT=' + $code)
[Console]::Out.WriteLine('BROWSER_EXISTS=' + (Test-Path -LiteralPath $brPath))
[Console]::Out.WriteLine('MSG=' + ($msg -replace '[\r\n]+',' '))
";
    File.WriteAllText(harness,harnessCode,new UTF8Encoding(false));
    string psExe=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe");
    (int Exit,string Out) RunErHarness(string withBr){
     var psi=new ProcessStartInfo(psExe){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8};
     foreach(string a in new[]{"-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",harness,"-ScriptsDir",psDir,"-StateDir",psState,"-WithBrowserBackup",withBr})psi.ArgumentList.Add(a);
     using var p=Process.Start(psi);
     string so=p.StandardOutput.ReadToEnd();string se=p.StandardError.ReadToEnd();
     p.WaitForExit(20000);
     return (p.ExitCode,(so+se).Trim());
    }
    var erWithBr=RunErHarness("1");
    int erWithBrCode=int.TryParse(Regex.Match(erWithBr.Out,@"EXIT=(-?\d+)").Groups[1].Value,out int c1)?c1:-999;
    bool erBrExists=erWithBr.Out.Contains("BROWSER_EXISTS=True");
    Expect(erWithBr.Exit==0&&erWithBrCode!=0&&erBrExists&&HasBrowser(erWithBr.Out)&&HasNextStep(erWithBr.Out)&&erWithBr.Out.Contains("RECOVERY_REQUIRED")&&!erWithBr.Out.Contains("NOT_CONFIGURED")&&erWithBr.Out.Contains("BrowserPoliciesRetained"),"EmergencyRestore fallback with browser-policy-backup.json exits non-zero and reports remaining browser scope+nextStep+RECOVERY_REQUIRED (got exit="+erWithBrCode+" raw="+erWithBr.Out+")");

    var erClean=RunErHarness("0");
    int erCleanCode=int.TryParse(Regex.Match(erClean.Out,@"EXIT=(-?\d+)").Groups[1].Value,out int c2)?c2:-999;
    Expect(erClean.Exit==0&&erCleanCode==0&&erClean.Out.Contains("ROLLED_BACK"),"EmergencyRestore fallback clean Restored exits 0 with ROLLED_BACK (got exit="+erCleanCode+")");
   }finally{try{Directory.Delete(tempRoot,true);}catch{}}

   Check(failures.Count==0,"F11 recovery contracts failed count="+failures.Count+": "+string.Join("; ",failures));
  }
 }
}
