using System;
using System.Collections.Generic;
using System.Linq;

namespace AGDNS {
 // v1.2 Doctor: every layer from fixtures with the clock passed in. Nothing here reads the system; the live probe is covered by the --doctor run.
 public static partial class OfflineTests {
  static readonly string[] DoctorOrder={"network","journal","rules","conflicts","port53","provider","answers","tls","vpn","browser","patcher"};

  static DoctorInput HealthyDoctorInput() {var input=new DoctorInput{
   NetworkUp=true,JournalPhase="Active",BridgeOn=true,ConfigurationKnown=true,RulesOk=true,EngineCode="DNS_CONFIGURED_APPLICATION_NOT_TESTED",SystemAnswersMatch=true,
   Servers=new[]{"192.0.2.10","192.0.2.11"},Template="https://dns.example/dns-query",Targets=new[]{"protected.example.test"},
   Provider=new ProviderProbe{Validated=new[]{"192.0.2.10","192.0.2.11"},Answers=new Dictionary<string,string[]>{{"protected.example.test",new[]{"192.0.2.20"}}}}
  };
   input.ContextRevision="fixture-network-policy-provider-client-v1";
   foreach(string id in DoctorOrder)Doctor.Record(input,id,"fixture","deterministic observation","fixture-system-path",DateTime.UtcNow);
   return input;
  }
  static DoctorReport DoctorWith(Action<DoctorInput> change) {var i=HealthyDoctorInput();change(i);return Doctor.Evaluate(i,DateTime.UtcNow);}
  static DoctorLevel LevelOf(DoctorReport r,string id)=>r.Layers.Single(l=>l.Id==id).Level;

  static void RunDoctorTests() {
   var healthy=DoctorWith(i=>{});
   Check(DoctorWith(i=>i.PlainDns=true).LayerSummary.Contains("L1(Plain DNS)")&&healthy.LayerSummary.Contains("L3(TLS):SKIP"),"plain transport and unmeasured TLS are labelled separately");
   Check(LevelOf(DoctorWith(i=>{i.BrowserInjectNeedsAttention=true;i.BrowserInjectApplied=new[]{"edge"};}),Doctor.IdBrowser)==DoctorLevel.Warning,"unconfirmed browser backup cannot pass on applied id alone");
   var unconfirmed=DoctorWith(i=>i.BrowserRouteUnknown=true).Layers.Single(l=>l.Id==Doctor.IdBrowser);
   Check(unconfirmed.Level==DoctorLevel.Warning&&unconfirmed.Summary.Contains("Secure DNS"),"unknown resolver is distinguished from corrupt injection backup");
   var ipv6Input=HealthyDoctorInput();
   string[] sixHosts=Enumerable.Range(1,6).Select(n=>"host"+n).ToArray();
   bool v6Complete=Sync(()=>LiveDoctorProbe.CheckSystemIpv6Async(ipv6Input,sixHosts,false,(host,aware,ct)=>System.Threading.Tasks.Task.FromResult(host=="host6"?new[]{"2001:4860:4860::8888"}:Array.Empty<string>()),default));
   Check(!v6Complete&&ipv6Input.Ipv6LeakHosts.Single().StartsWith("host6"),"Doctor also catches AAAA mismatch on the sixth protected host");
   Sync(()=>LiveDoctorProbe.CheckSystemIpv6Async(ipv6Input,sixHosts,true,(host,aware,ct)=>System.Threading.Tasks.Task.FromResult<string[]>(aware?null:Array.Empty<string>()),default));
   Check(ipv6Input.SystemAnswersMatch==null,"hosts-aware AAAA timeout invalidates positive IPv4 proof");
   Check(healthy.Layers.Select(l=>l.Id).SequenceEqual(DoctorOrder),"doctor: eleven layers in the fixed order");
   Check(healthy.FirstFailedId==null&&healthy.Readiness.State==ReadinessState.LikelyReady&&healthy.Readiness.Completeness==EvidenceCompleteness.Complete&&healthy.Verdict==L.T("Сетевые проверки пройдены; работа приложения не проверена"),"doctor: complete network evidence is likely ready, with the application explicitly unverified");
   Check(LevelOf(DoctorWith(i=>i.SystemAnswersMatch=null),Doctor.IdAnswers)==DoctorLevel.Skipped&&
    LevelOf(DoctorWith(i=>i.SystemAnswersMatch=false),Doctor.IdAnswers)==DoctorLevel.Fail,"doctor: direct provider success cannot substitute for matching Windows DNS answers");
   Check(LevelOf(healthy,"browser")==DoctorLevel.Skipped,"doctor: absent browser settings evidence cannot prove no Secure DNS bypass");
   Check(!healthy.Layers.Single(l=>l.Id=="vpn").Summary.Contains("Активен VPN"),"doctor: adapter inventory does not assert an active VPN route");
   Check(LevelOf(healthy,"tls")==DoctorLevel.Skipped&&healthy.Layers.All(l=>l.Level!=DoctorLevel.Fail),"doctor: TLS is skipped (not measured separately) and nothing fails when healthy");

   // one failure per layer, each on its own input
   Check(LevelOf(DoctorWith(i=>i.NetworkUp=false),"network")==DoctorLevel.Fail&&DoctorWith(i=>i.NetworkUp=false).FirstFailedId=="network","doctor: no network is a failure of the network layer");
   Check(LevelOf(DoctorWith(i=>i.NetworkUp=null),"network")==DoctorLevel.Skipped,"doctor: a network that was not asked is skipped, not failed");
   var crashed=DoctorWith(i=>i.Crash=CrashGuard.Kind.InterruptedChange);
   Check(LevelOf(crashed,"journal")==DoctorLevel.Fail&&crashed.Verdict==L.T("Прерванное изменение: нажмите «Восстановить»"),"doctor: an interrupted change is a journal failure with the Restore instruction");
   Check(LevelOf(DoctorWith(i=>{i.JournalPhase="Applying";i.BridgeOn=false;}),"journal")==DoctorLevel.Fail,"doctor: a journal left in Applying is a failure even with the bridge off");
   Check(LevelOf(DoctorWith(i=>i.RulesOk=false),"rules")==DoctorLevel.Fail,"doctor: own NRPT rules that are not in effect fail the rules layer");
   Check(LevelOf(DoctorWith(i=>i.ForeignConflicts=new[]{"sample.example"}),"conflicts")==DoctorLevel.Warning,"doctor: a foreign NRPT policy is a conflicts warning");
   Check(LevelOf(DoctorWith(i=>i.Provider.Validated=new string[0]),"provider")==DoctorLevel.Fail,"doctor: no provider address answering over DoH and TLS fails the provider layer");
   Check(LevelOf(DoctorWith(i=>i.Provider.Validated=new[]{"192.0.2.10"}),"provider")==DoctorLevel.Warning,"doctor: one of two provider addresses answering is a warning");
   Check(LevelOf(DoctorWith(i=>i.Provider.Answers["protected.example.test"]=new string[0]),"answers")==DoctorLevel.Fail,"doctor: a protected host without any answer fails the answers layer");
   var wider=DoctorWith(i=>i.Targets=new[]{"protected.example.test","wider.example.test"});
   Check(LevelOf(wider,"answers")==DoctorLevel.Skipped&&wider.Readiness.Completeness==EvidenceCompleteness.Partial&&wider.Layers.Single(l=>l.Id=="answers").Detail.Contains("wider.example.test"),"doctor: unmeasured critical scope is partial, never a complete success or measured failure");
   Check(LevelOf(DoctorWith(i=>{i.Targets=new[]{"wider.example.test"};i.Provider.Answers.Clear();}),"answers")==DoctorLevel.Skipped,"doctor: when no protected host was measured the answers layer is skipped");
   Check(LevelOf(DoctorWith(i=>i.TlsOk=false),"tls")==DoctorLevel.Fail&&LevelOf(DoctorWith(i=>i.TlsOk=true),"tls")==DoctorLevel.Ok,"doctor: a separately measured TLS result decides the tls layer");
   Check(LevelOf(DoctorWith(i=>{i.TlsOk=false;i.TlsFailureClass="certificate";}),Doctor.IdTls)==DoctorLevel.Fail&&DoctorWith(i=>{i.TlsOk=false;i.TlsFailureClass="certificate";}).Layers.Single(l=>l.Id==Doctor.IdTls).Summary==L.T("TLS не проходит: ошибка сертификата"),"O2-04 doctor: certificate failure is classified distinctly from generic TLS failure");
   Check(LevelOf(DoctorWith(i=>{}),"patcher")==DoctorLevel.Skipped,"O3-06 doctor: unmeasured patcher side is skipped, never a bridge failure");
   Check(LevelOf(DoctorWith(i=>{i.PatchInventory=new[]{new PatchInventoryEntry(PatchTargetId.CliAgy,@"C:\x\agy.exe","0123456789abcdef","discovery","1.5.25","AgyVersionJson",false,false)};i.PatchBackupInstallIds=new[]{"0123456789abcdef"};Doctor.Record(i,Doctor.IdPatcher,"fixture","shallow inventory","fixture",DateTime.UtcNow);}),"patcher")==DoctorLevel.Ok,"O3-06 doctor: found install with vault original is patcher-ok");
   Check(LevelOf(DoctorWith(i=>{i.PatchInventory=new[]{new PatchInventoryEntry(PatchTargetId.CliAgy,@"C:\x\agy.exe","0123456789abcdef","discovery","1.5.25","AgyVersionJson",false,false)};Doctor.Record(i,Doctor.IdPatcher,"fixture","shallow inventory","fixture",DateTime.UtcNow);}),"patcher")==DoctorLevel.Warning,"O3-06 doctor: found install without vault original is a patcher warning");
   var unknownPatchStatus=new PatchTargetStatus(PatchTargetId.CliAgy,"CLI (agy)",PatchState.IncompatibleVersion,PatcherMessages.StateLabel(PatchState.IncompatibleVersion),@"C:\x\agy.exe",null,"none","AAAA",12345,true,false,false,null,PatcherCodes.UnknownVersion,"version missing",null,System.Collections.Immutable.ImmutableArray<PatchRuleSummary>.Empty);
   var unknownPatchDoc=DoctorWith(i=>{i.PatchInventory=new PatchInventoryEntry[0];i.PatchStatuses=new[]{unknownPatchStatus};Doctor.Record(i,Doctor.IdPatcher,"fixture","deep diagnostics","fixture",DateTime.UtcNow);});
   var unknownPatchLayer=unknownPatchDoc.Layers.Single(l=>l.Id==Doctor.IdPatcher);
   Check(LevelOf(unknownPatchDoc,"patcher")==DoctorLevel.Warning&&unknownPatchLayer.Detail.Contains("type=PE")&&unknownPatchLayer.Detail.Contains("size=12345")&&unknownPatchLayer.Detail.Contains("source=none")&&unknownPatchLayer.Detail.Contains("why=UNKNOWN_VERSION"),
    "1.2.5 T6: Doctor patcher diagnostics report file type, size, version source and why no rule was selected");
   var partialPatchStatus=new PatchTargetStatus(PatchTargetId.CliAgy,"CLI (agy)",PatchState.RecoveryNeeded,PatcherMessages.StateLabel(PatchState.RecoveryNeeded),@"C:\x\agy.exe","1.5.30","AgyVersionJson","BBBB",12345,true,false,true,null,PatcherCodes.PartialPatchDetected,"partial after crash",null,System.Collections.Immutable.ImmutableArray<PatchRuleSummary>.Empty);
   var partialPatchDoc=DoctorWith(i=>{i.PatchInventory=new PatchInventoryEntry[0];i.PatchStatuses=new[]{partialPatchStatus};Doctor.Record(i,Doctor.IdPatcher,"fixture","deep diagnostics","fixture",DateTime.UtcNow);});
   Check(LevelOf(partialPatchDoc,"patcher")==DoctorLevel.Warning&&partialPatchDoc.Layers.Single(l=>l.Id==Doctor.IdPatcher).Summary.Contains(L.T("Восстановить частичный патч")),
    "1.2.5 T5: Doctor exposes the explicit «Восстановить частичный патч» action for partial patch state");
   // A1: Doctor must reflect the worst status across PatchStatuses (incl. AdditionalCopies) even when a vault backup exists.
   var invBacked=new[]{new PatchInventoryEntry(PatchTargetId.CliAgy,@"C:\x\agy.exe","0123456789abcdef","discovery","1.5.30","AgyVersionJson",false,false)};
   var invBackedId=new[]{invBacked[0].InstallId};
   var stalePatchStatus=new PatchTargetStatus(PatchTargetId.CliAgy,"CLI (agy)",PatchState.StaleAfterUpdate,PatcherMessages.StateLabel(PatchState.StaleAfterUpdate),@"C:\x\agy.exe","1.5.31","AgyVersionJson","CCCC",12345,true,false,true,null,PatcherCodes.StaleAfterUpdate,"updated after patch",null,System.Collections.Immutable.ImmutableArray<PatchRuleSummary>.Empty);
   var stalePatchDoc=DoctorWith(i=>{i.PatchInventory=invBacked;i.PatchBackupInstallIds=invBackedId;i.PatchStatuses=new[]{stalePatchStatus};Doctor.Record(i,Doctor.IdPatcher,"fixture","deep diagnostics","fixture",DateTime.UtcNow);});
   Check(LevelOf(stalePatchDoc,Doctor.IdPatcher)!=DoctorLevel.Ok&&stalePatchDoc.Layers.Single(l=>l.Id==Doctor.IdPatcher).Summary.Contains(L.En?"Rescan":"Пересканировать"),
    "A1 doctor: StaleAfterUpdate with valid vault backup is Warning/Fail (never Ok) with rescan action (got: "+stalePatchDoc.Layers.Single(l=>l.Id==Doctor.IdPatcher).Summary+")");
   var recUnresolvedStatus=new PatchTargetStatus(PatchTargetId.CliAgy,"CLI (agy)",PatchState.RecoveryNeeded,PatcherMessages.StateLabel(PatchState.RecoveryNeeded),@"C:\x\agy.exe","1.5.30","AgyVersionJson","DDDD",12345,true,false,true,null,PatcherCodes.PendingOperationUnresolved,"unresolved pending op",null,System.Collections.Immutable.ImmutableArray<PatchRuleSummary>.Empty);
   var recUnresolvedDoc=DoctorWith(i=>{i.PatchInventory=invBacked;i.PatchBackupInstallIds=invBackedId;i.PatchStatuses=new[]{recUnresolvedStatus};Doctor.Record(i,Doctor.IdPatcher,"fixture","deep diagnostics","fixture",DateTime.UtcNow);});
   Check(LevelOf(recUnresolvedDoc,Doctor.IdPatcher)!=DoctorLevel.Ok&&recUnresolvedDoc.Layers.Single(l=>l.Id==Doctor.IdPatcher).Summary.Contains(L.En?"recovery":"восстановлен"),
    "A1 doctor: RecoveryNeeded (PENDING_OPERATION_UNRESOLVED) with valid vault backup is Warning/Fail (never Ok) with recovery action (got: "+recUnresolvedDoc.Layers.Single(l=>l.Id==Doctor.IdPatcher).Summary+")");
   var extPatchStatus=new PatchTargetStatus(PatchTargetId.CliAgy,"CLI (agy)",PatchState.ExternalPatch,PatcherMessages.StateLabel(PatchState.ExternalPatch),@"C:\x\agy.exe","1.5.30","AgyVersionJson","EEEE",12345,true,false,true,null,PatcherCodes.ExternalPatchDetected,"external patch",null,System.Collections.Immutable.ImmutableArray<PatchRuleSummary>.Empty);
   var extPatchDoc=DoctorWith(i=>{i.PatchInventory=invBacked;i.PatchBackupInstallIds=invBackedId;i.PatchStatuses=new[]{extPatchStatus};Doctor.Record(i,Doctor.IdPatcher,"fixture","deep diagnostics","fixture",DateTime.UtcNow);});
   Check(LevelOf(extPatchDoc,Doctor.IdPatcher)!=DoctorLevel.Ok,
    "A1 doctor: ExternalPatch with valid vault backup is Warning/Fail (never Ok)");
   var siblingBadStatus=new PatchTargetStatus(PatchTargetId.CliAgy,"CLI (agy)",PatchState.Patched,PatcherMessages.StateLabel(PatchState.Patched),@"C:\x\agy.exe","1.5.30","AgyVersionJson","FFFF",12345,true,false,true,"agy-cli-eligibility-1530-x64",PatcherCodes.AlreadyPatched,"ok",null,System.Collections.Immutable.ImmutableArray<PatchRuleSummary>.Empty,
    AdditionalCopies:System.Collections.Immutable.ImmutableArray.Create(new PatchCopyStatus(@"C:\y\agy.exe",PatchState.RecoveryNeeded,"1.5.30",false,true,false)));
   var siblingBadDoc=DoctorWith(i=>{i.PatchInventory=invBacked;i.PatchBackupInstallIds=invBackedId;i.PatchStatuses=new[]{siblingBadStatus};Doctor.Record(i,Doctor.IdPatcher,"fixture","deep diagnostics","fixture",DateTime.UtcNow);});
   Check(LevelOf(siblingBadDoc,Doctor.IdPatcher)!=DoctorLevel.Ok,
    "A1 doctor: Patched primary with RecoveryNeeded sibling copy is Warning/Fail (never Ok)");
   Check(PatcherMessages.StatusSeverity(stalePatchStatus)==PatchSeverity.Warning&&
         PatcherMessages.StatusSeverity(recUnresolvedStatus)==PatchSeverity.Fail&&
         PatcherMessages.StatusSeverity(extPatchStatus)==PatchSeverity.Warning&&
         PatcherMessages.StatusSeverity(siblingBadStatus)==PatchSeverity.Fail,
    "B3: shared StatusSeverity classifies Stale/External as Warning and Recovery/sibling Recovery as Fail");
   var patcherReport=SupportReport.Build(new ReportInput{GeneratedUtc=DateTime.UtcNow,ExeVersion="1.2.5",CatalogVersion=ProfileCatalog.BuiltIn.Version,Os="fixture",PatchStatuses=new[]{unknownPatchStatus}});
   Check(patcherReport.Contains("type=PE")&&patcherReport.Contains("size=12345")&&patcherReport.Contains("verSource=none")&&patcherReport.Contains("why="),
    "1.2.5 T6: SupportReport patcher section includes file type, size, version source and rule-decision reason");
   Check(Doctor.LayerForCode("VAULT_CAS_MISMATCH")==Doctor.IdPatcher&&Doctor.LayerForCode("TARGET_IN_USE")==Doctor.IdPatcher&&Doctor.LayerForCode("PATCH_APPLIED")==Doctor.IdPatcher,"O3-06 doctor: patcher failure codes route to the patcher layer");
   Check(Doctor.RetryAfterSeconds("TLS_OK_HTTP_429_RATELIMIT;RETRY_AFTER_600")==600&&Doctor.RetryAfterSeconds("TLS_OK_HTTP_429_RATELIMIT;RETRY_AFTER_99999")==3600&&Doctor.RetryAfterSeconds("TLS_OK_HTTP_429")==0,"O2-04 doctor: Retry-After is parsed and capped at 3600 seconds");
   Check(DoctorWith(i=>i.Provider.TransportDetails["protected.example.test"]="TLS_OK_HTTP_429_RATELIMIT;RETRY_AFTER_600").Verdict.Contains("429")&&DoctorWith(i=>i.Provider.TransportDetails["protected.example.test"]="TLS_OK_HTTP_429_RATELIMIT;RETRY_AFTER_600").Verdict.Contains("10"),"O2-04 doctor: 429 verdict carries capped Retry-After guidance");
   Check(Doctor.LayerForCode("NRPT_NOT_EFFECTIVE")==Doctor.IdRules&&Doctor.LayerForCode("DOH_NO_VALIDATED_ENDPOINT")==Doctor.IdProvider&&Doctor.LayerForCode("CERT_REVOKED")==Doctor.IdTls&&Doctor.LayerForCode("RECOVERY_REQUIRED")==Doctor.IdJournal&&Doctor.LayerForCode("SOMETHING_ELSE")==null,"O2-04 doctor: failure codes route to their owning layer");
   Check(LevelOf(DoctorWith(i=>i.VpnAdapters=new[]{"Wintun"}),"vpn")==DoctorLevel.Warning,"doctor: an active VPN/TUN adapter is a warning");
   Check(LevelOf(DoctorWith(i=>i.BrowsersWithSecureDns=new[]{"Chrome"}),"browser")==DoctorLevel.Warning,"doctor: a browser with its own Secure DNS is a warning");

   // a foreign port 53 listener is never a failure
   var port=DoctorWith(i=>i.Port53=new[]{new LocalPort53.Holder{Protocol="UDP",Address="127.0.0.1",Port=53,Pid=4242,Process="sample-dns"}});
   Check(LevelOf(port,"port53")==DoctorLevel.Warning&&port.FirstFailedId==null,"doctor: a listener on port 53 is a warning and never a failure");
   var noHolders=LocalPort53.Find(53,(_,_)=>new byte[4],out bool complete);
   Check(complete&&noHolders.Length==0,"doctor: four successful empty socket tables prove no port 53 listeners");
   var partialHolders=LocalPort53.Find(53,(tcp,af)=>!tcp&&af==23?null:new byte[4],out bool partialComplete);
   var noSocketEvidence=DoctorWith(i=>{
    i.Port53=partialHolders;
    i.Observations[Doctor.IdPort53].Outcome=partialComplete?ObservationOutcome.Passed:ObservationOutcome.Unknown;
   });
   Check(partialHolders.Length==0&&!partialComplete&&LevelOf(noSocketEvidence,"port53")==DoctorLevel.Skipped,
    "doctor: an unread socket table cannot prove port 53 is free");
   var portAndDown=DoctorWith(i=>{i.Port53=new[]{new LocalPort53.Holder{Protocol="TCP",Address="127.0.0.1",Port=53,Pid=7,Process="x"}};i.Provider.Validated=new string[0];});
   Check(portAndDown.FirstFailedId=="provider","doctor: with a port 53 listener and a dead provider the failure is the provider, not the port");

   // the first failure wins over later ones
   var two=DoctorWith(i=>{i.Crash=CrashGuard.Kind.InterruptedChange;i.Provider.Validated=new string[0];});
   Check(two.FirstFailedId=="journal","doctor: the first failing layer in order is the one named");

   // a bridge that is off: the bridge layers are skipped and the verdict says so, not an error
   var off=DoctorWith(i=>{i.BridgeOn=false;i.JournalPhase=null;i.RulesOk=false;i.Provider=null;i.Targets=new string[0];});
   Check(new[]{"rules","provider","answers","tls"}.All(id=>LevelOf(off,id)==DoctorLevel.Skipped),"doctor: with the bridge off rules, provider, answers and tls are skipped");
   Check(off.FirstFailedId==null&&off.Verdict==L.T("Мост отключён"),"doctor: with the bridge off the verdict is «bridge is off», not a failure");
   const string fieldConflict="{\"State\":\"Conflict\",\"Code\":\"NRPT_CONFLICT\",\"Active\":false,\"JournalPhase\":\"Absent\",\"Conflicts\":[{\"Namespace\":[\"daily-cloudcode-pa.googleapis.com\"],\"Source\":\"AgUnlockerMarker\"}]}";
   var blocked=DoctorWith(i=>{i.BridgeOn=false;Doctor.ApplyStatus(i,fieldConflict,0);});
   Check(blocked.FirstFailedId=="conflicts"&&blocked.ExitCode==1&&blocked.Readiness.State==ReadinessState.Failed
    &&blocked.Layers.Single(l=>l.Id=="conflicts").Detail.Contains("AG_UNLOCKER_NRPT_V2"),"doctor: a fresh NRPT refusal is reported while the bridge is off");
   Check(Doctor.HasAgUnlockerMarker("{\"Status\":"+fieldConflict+"}")&&!Doctor.HasAgUnlockerMarker("{\"Comment\":\"AG_UNLOCKER_NRPT_V2\"}"),
    "doctor: only the projected conflict marker is shown in prepared status");
   Check(Doctor.HasAgUnlockerMarker("{\"ConflictSources\":[\"AgUnlockerMarker\"],\"Status\":{}}")
    &&!Doctor.HasAgUnlockerMarker("{\"ConflictSources\":[],\"Status\":"+fieldConflict+"}"),
    "doctor: requested scope wins over currently applied status when they differ");

   var routeSignals=Interference.Routes(new[]{"192.0.2.8","2001:db8::8","192.0.2.8"},ip=>ip.ToString()=="192.0.2.8"?17:-1);
   var envSignals=Interference.ProxySignals(key=>key=="HTTPS_PROXY"?"https://user:password@example.test":null);
   var ideSignals=Interference.IdeSignals("{/* jsonc */\"http.proxy\":\"https://user:password@example.test\",\"jetski.cloudCodeUrl\":\"  \",}");
   var vpnDiagnosis=DoctorWith(i=>{i.VpnAdapters=new[]{"local-vpn-name"};i.NetworkSignals=envSignals.Concat(ideSignals).ToArray();i.ProviderRoutes=routeSignals;});
   string vpnReport=SupportReport.Sanitize(vpnDiagnosis.ToText(),new RedactionContext());
   Check(routeSignals.SequenceEqual(new[]{"192.0.2.8 → 17","2001:db8::8 → UNKNOWN"})&&LevelOf(vpnDiagnosis,"vpn")==DoctorLevel.Warning
    &&vpnDiagnosis.Readiness.State==ReadinessState.LikelyReady,"doctor: route lookup preserves IPv4/IPv6, deduplicates, and does not raise interference to failure");
   Check(!vpnReport.Contains("local-vpn-name")&&!vpnReport.Contains("192.0.2.8")&&!vpnReport.Contains("2001:db8::8")&&!vpnDiagnosis.ToText().Contains("password")
    &&vpnReport.Contains("HTTPS_PROXY")&&vpnReport.Contains("http.proxy")&&vpnReport.Contains("→ 17"),
    "doctor: support copy masks adapter names and endpoints while retaining route indices and settings names");
   Check(SupportReport.Sanitize("DNS [::ffff:192.0.2.8]:53, fe80::8%12. At 12:00:01",new RedactionContext())=="DNS [<ip>]:53, <ip>. At 12:00:01",
    "support report: IPv6 masking covers mapped and scoped addresses without masking timestamps");

   // an engine that did not answer: the layers that need it are skipped, not failed
   var silent=DoctorWith(i=>{i.EngineReason="WMI_NOT_RESPONDING";i.RulesOk=false;i.ForeignConflicts=new string[0];i.Provider=null;});
   Check(LevelOf(silent,"rules")==DoctorLevel.Skipped&&LevelOf(silent,"conflicts")==DoctorLevel.Skipped&&LevelOf(silent,"answers")==DoctorLevel.Skipped&&silent.FirstFailedId==null,"doctor: a WMI timeout skips the engine-based layers instead of failing them");

   // the engine status (JSON) into the input, from the shape the engine prints
   var st=new DoctorInput();
   Doctor.ApplyStatus(st,"{\"State\":\"DNS active\",\"Code\":\"DNS_CONFIGURED_APPLICATION_NOT_TESTED\",\"Active\":true,\"JournalPhase\":\"Active\",\"Servers\":[\"192.0.2.10\",\"192.0.2.11\"],\"Template\":\"https://dns.example/dns-query\",\"Targets\":[\"protected.example.test\"],\"Conflicts\":[{\"Namespace\":[\"sample.example\"],\"NameServers\":[\"10.0.0.1\"]}]}",0);
   Check(st.BridgeOn&&st.RulesOk&&st.Servers.Length==2&&st.Targets.Length==1&&st.Template.StartsWith("https://")&&st.ForeignConflicts.SequenceEqual(new[]{"sample.example"})&&st.EngineReason==null,"doctor: the engine status fills bridge, rules, servers, targets and foreign conflicts");
   var drift=new DoctorInput();
   Doctor.ApplyStatus(drift,"{\"State\":\"Failed (restorable)\",\"Code\":\"NRPT_NOT_EFFECTIVE\",\"Active\":false,\"JournalPhase\":\"Active\"}",0);
   Check(drift.BridgeOn&&!drift.RulesOk&&drift.EngineCode=="NRPT_NOT_EFFECTIVE","doctor: a bridge the journal says is active but the status does not confirm is configured and not in effect");
   var none=new DoctorInput();
   Doctor.ApplyStatus(none,"{\"State\":\"Not configured\",\"Code\":\"ROLLED_BACK\",\"Active\":false,\"JournalPhase\":\"Absent\"}",0);
   Check(!none.BridgeOn&&!none.RulesOk,"doctor: no bridge in the status means the bridge layers are off");
   var wmi=new DoctorInput();Doctor.ApplyStatus(wmi,null,1460);
   Check(wmi.EngineReason=="WMI_NOT_RESPONDING","doctor: exit 1460 from the engine is a silent WMI, not an engine error");
   var timeout=new DoctorInput();Doctor.ApplyStatus(timeout,"{\"Code\":\"ENGINE_TIMEOUT\"}",0);
   Check(timeout.EngineReason=="WMI_NOT_RESPONDING","doctor: an ENGINE_TIMEOUT answer is a silent WMI");
   var garbage=new DoctorInput();Doctor.ApplyStatus(garbage,"not json",0);
   Check(garbage.EngineReason=="ENGINE_ERROR"&&!garbage.BridgeOn,"doctor: a status that is not JSON is an engine error, nothing is assumed");

   var missing=DoctorWith(i=>i.Provider=null);
   Check(missing.Readiness.State==ReadinessState.Partial&&missing.ExitCode==2&&missing.Verdict!=L.T("Всё работает"),"doctor evidence: missing provider is incomplete, CLI returns unknown rather than success");
   Check(silent.Readiness.State==ReadinessState.Partial&&silent.ExitCode==2,"doctor evidence: WMI timeout is unknown evidence, never a measured provider failure or success");
   Check(DoctorWith(i=>i.NetworkUp=null).Readiness.Completeness==EvidenceCompleteness.Partial,"doctor evidence: skipped critical network cannot be complete");
   Check(DoctorWith(i=>i.Targets=Array.Empty<string>()).Readiness.State!=ReadinessState.LikelyReady,"doctor evidence: empty scope cannot pass vacuously");
   var now=DateTime.UtcNow;var oldInput=HealthyDoctorInput();
   foreach(var stamp in oldInput.Observations.Values){stamp.ObservedUtc=now-Doctor.Freshness;stamp.ExpiresUtc=now;}
   var expired=Doctor.Evaluate(oldInput,now);
   Check(expired.Readiness.State==ReadinessState.Degraded&&expired.ExitCode==2,"doctor evidence: expiry boundary is stale, not fresh");
   var changedInput=HealthyDoctorInput();changedInput.ContextRevision="different-network";
   Check(Doctor.Evaluate(changedInput,DateTime.UtcNow).Readiness.State==ReadinessState.Degraded,"doctor evidence: old network/policy revision cannot confirm the new context");
   var noMetadata=HealthyDoctorInput();noMetadata.Observations.Clear();
   Check(Doctor.Evaluate(noMetadata,DateTime.UtcNow).Readiness.State==ReadinessState.Unknown,"doctor evidence: missing provenance and time are unknown, not stamped fresh during evaluation");
   var missingSource=HealthyDoctorInput();missingSource.Observations["network"].Source="";
   Check(Doctor.Evaluate(missingSource,DateTime.UtcNow).Readiness.State==ReadinessState.Partial,"doctor evidence: timestamps alone cannot replace the required source/method/client-path provenance");
   var futureInput=HealthyDoctorInput();foreach(var stamp in futureInput.Observations.Values){stamp.ObservedUtc=now.AddMinutes(1);stamp.ExpiresUtc=now.AddMinutes(6);}
   Check(Doctor.Evaluate(futureInput,now).Readiness.State==ReadinessState.Degraded,"doctor evidence: future observations cannot pass after a clock rollback");
   foreach(int status in new[]{401,403,429,503}){
    var refused=DoctorWith(i=>i.Provider.TransportDetails["protected.example.test"]="TLS_OK_HTTP_"+status);
    Check(refused.Readiness.State==ReadinessState.LikelyReady&&refused.HasWarnings&&refused.Verdict.Contains(L.T("Причина не установлена"))&&refused.Observations.Any(o=>o.Layer=="http"&&o.Outcome==ObservationOutcome.Unknown),"doctor evidence: HTTP "+status+" preserves TLS proof and marks HasWarnings without inventing application or region success");
   }
   Check(DoctorWith(i=>i.Provider.TransportDetails["protected.example.test"]="TLS_OK_HTTP_403").Verdict.Contains("403"),"doctor evidence: HTTP 403 stays distinct");
   Check(DoctorWith(i=>i.Provider.TransportDetails["protected.example.test"]="TLS_OK_HTTP_429").Verdict.Contains("429"),"doctor evidence: HTTP 429 stays distinct");
   Check(DoctorWith(i=>i.Provider.TransportDetails["protected.example.test"]="TLS_OK_HTTP_503").Verdict.Contains("5xx"),"doctor evidence: HTTP 5xx stays distinct");
   var http404=DoctorWith(i=>i.Provider.TransportDetails["protected.example.test"]="TLS_OK_HTTP_404");
   Check(!http404.HasWarnings&&http404.Verdict==L.T("Сетевые проверки пройдены; работа приложения не проверена"),"doctor evidence: expected HTTP 404 on Google API root is not treated as refusal warning");
   var antibot=DoctorWith(i=>i.Provider.TransportDetails["gemini.google.com"]="TLS_OK_HTTP_302_ANTIBOT");
   Check(antibot.Readiness.State==ReadinessState.LikelyReady&&antibot.HasWarnings&&antibot.Verdict.Contains("/sorry")&&Doctor.IsAntiBotRedirect("TLS_OK_HTTP_302_ANTIBOT")&&Doctor.IsHttpRefusal("TLS_OK_HTTP_302_ANTIBOT"),"doctor evidence: Google /sorry anti-bot redirect surfaces warning instead of clean success");
   using(var sorryResp=new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.Found)){
    sorryResp.Headers.Location=new Uri("https://www.google.com/sorry/index?continue=https://gemini.google.com/&q=abc");
    Check(Program.ClassifyTlsHttpResponse(sorryResp)=="TLS_OK_HTTP_302_ANTIBOT","tls classification: 302 redirect to /sorry/index is tagged TLS_OK_HTTP_302_ANTIBOT");
   }
   using(var okResp=new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.Found)){
    okResp.Headers.Location=new Uri("https://gemini.google.com/app");
    Check(Program.ClassifyTlsHttpResponse(okResp)=="TLS_OK_HTTP_302","tls classification: normal 302 redirect keeps TLS_OK_HTTP_302");
   }
   var splitGemini=DoctorWith(i=>i.Targets=ProfileCatalog.BuiltIn.TargetsFor(gemini:true));
   var browserLayer=splitGemini.Layers.FirstOrDefault(l=>l.Id==Doctor.IdBrowser);
   Check(browserLayer!=null&&browserLayer.Detail!=null&&browserLayer.Detail.Contains("/sorry"),"doctor evidence: Gemini-without-Browser scope documents /sorry IP mismatch guidance");
   var withSuffix=DoctorWith(i=>i.Targets=new[]{"protected.example.test",".google.com",".googleapis.com"});
   Check(LevelOf(withSuffix,"answers")==DoctorLevel.Ok&&withSuffix.Readiness.Completeness==EvidenceCompleteness.Complete,"doctor: suffix namespaces do not keep answers Skipped when exact hosts passed");
   var suffixOnly=DoctorWith(i=>i.Targets=new[]{".google.com",".googleapis.com"});
   Check(LevelOf(suffixOnly,"answers")==DoctorLevel.Ok&&suffixOnly.Readiness.Completeness==EvidenceCompleteness.Complete,"doctor: suffix-only scope with answered probe hosts marks answers Ok");
   var proxyOnly=DoctorWith(i=>i.SystemProxy="127.0.0.1:3067");
   Check(LevelOf(proxyOnly,"vpn")==DoctorLevel.Warning&&proxyOnly.HasWarnings,"doctor: active Windows system proxy surfaces warning");
   var sanitized=SupportReport.Sanitize("Authorization: Bearer secret123\napi_key=mykey99\neyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig12345\n192.168.1.50\nD:\\Tools\\bin\\app.exe\n",new RedactionContext{UserName="ivan",ProfileDir=@"C:\Users\ivan"});
   Check(!sanitized.Contains("secret123")&&!sanitized.Contains("mykey99")&&!sanitized.Contains("eyJ")&&!sanitized.Contains("192.168.1.50")&&!sanitized.Contains("D:\\Tools"),"support report: scrubs secrets, JWTs, IPs and non-profile paths");
   Check(SupportReport.Sanitize(sanitized,new RedactionContext{UserName="ivan",ProfileDir=@"C:\Users\ivan"})==sanitized,"support report: redaction is idempotent");
   var unmaskedNet=SupportReport.Sanitize("Bearer secret123 192.168.1.50",new RedactionContext(),false);
   Check(!unmaskedNet.Contains("secret123")&&unmaskedNet.Contains("192.168.1.50"),"support report: unmasked network option still scrubs auth secrets");
   var failedAndMissing=DoctorWith(i=>{i.NetworkUp=false;i.Provider=null;});
   Check(failedAndMissing.Readiness.State==ReadinessState.Failed&&failedAndMissing.FirstFailedId=="network"&&failedAndMissing.ExitCode==1,"doctor evidence: measured current failure takes precedence over unknown");
   var localUnknown=DoctorWith(i=>i.Observations["browser"].Outcome=ObservationOutcome.Unknown);
   Check(LevelOf(localUnknown,"browser")==DoctorLevel.Skipped,"doctor evidence: failed source collection never becomes a clean browser observation");
   var projection=missing.ToJson();using(var json=System.Text.Json.JsonDocument.Parse(projection)){
    Check(json.RootElement.GetProperty("Verdict").GetString()==missing.Verdict&&missing.ToText().StartsWith(missing.Verdict)&&json.RootElement.GetProperty("Readiness").GetProperty("State").GetString()==missing.Readiness.State.ToString(),"doctor evidence: CLI JSON, UI report and copied text use one reducer result");
   }
   Check(healthy.Observations.Where(o=>o.Critical).All(o=>o.Fresh(healthy.Utc,healthy.ContextRevision)&&!string.IsNullOrEmpty(o.Source)&&!string.IsNullOrEmpty(o.Method)),"doctor evidence: complete result exposes source, method, path, times and revision for each critical observation");
   foreach(string journal in new[]{"{broken","{\"Phase\":\"future-phase\"}",null}){
    var unknownJournal=HealthyDoctorInput();bool readable=Doctor.ApplyJournal(unknownJournal,journal,true);
    unknownJournal.Observations["journal"].Outcome=ObservationOutcome.Unknown;
    Doctor.ApplyStatus(unknownJournal,"{\"Code\":\"STATE_INVALID\"}",1);
    var r=Doctor.Evaluate(unknownJournal,DateTime.UtcNow);
    Check(!readable&&!unknownJournal.ConfigurationKnown&&r.Readiness.State==ReadinessState.Unknown&&r.ExitCode==2&&r.Verdict!=L.T("Мост отключён")&&unknownJournal.EngineReason=="STATE_INVALID","doctor evidence: existing corrupt/unreadable/future journal is unknown ownership, never confirmed Off");
   }
   var absentJournal=HealthyDoctorInput();Doctor.ApplyJournal(absentJournal,null,false);
   Doctor.ApplyStatus(absentJournal,"{\"State\":\"Not configured\",\"Active\":false,\"JournalPhase\":\"Absent\"}",0);
   Check(Doctor.Evaluate(absentJournal,DateTime.UtcNow).Readiness.State==ReadinessState.Off,"doctor evidence: fresh confirmed journal absence and inactive engine remain Off");
   var absentWmi=HealthyDoctorInput();Doctor.ApplyJournal(absentWmi,null,false);Doctor.ApplyStatus(absentWmi,null,1460);
   Check(Doctor.Evaluate(absentWmi,DateTime.UtcNow).ExitCode==2,"doctor evidence: absent journal plus unavailable Windows status cannot prove Off");
   var absentEngineFailure=HealthyDoctorInput();Doctor.ApplyJournal(absentEngineFailure,null,false);Doctor.ApplyStatus(absentEngineFailure,null,1);
   Check(Doctor.Evaluate(absentEngineFailure,DateTime.UtcNow).ExitCode==2&&!absentEngineFailure.ConfigurationKnown,"doctor evidence: thrown engine startup errors use the same unknown-configuration path");
   var schemaRejected=HealthyDoctorInput();Doctor.ApplyJournal(schemaRejected,"{\"Schema\":2,\"Phase\":\"Active\"}",true);
   Doctor.ApplyStatus(schemaRejected,"{\"Code\":\"STATE_INVALID\"}",1);
   Check(LevelOf(Doctor.Evaluate(schemaRejected,DateTime.UtcNow),"journal")==DoctorLevel.Skipped,"doctor evidence: engine schema rejection invalidates phase-only journal observation");

   var partialSt=HealthyDoctorInput();
   Doctor.ApplyStatus(partialSt,"{\"State\":\"Partial active\",\"Active\":true,\"JournalPhase\":\"Active\",\"Partial\":true,\"AppliedTargets\":[\"generativelanguage.googleapis.com\"],\"SkippedTargets\":[\"daily-cloudcode-pa.googleapis.com\"],\"Servers\":[\"203.0.113.2\"],\"Targets\":[\"daily-cloudcode-pa.googleapis.com\",\"generativelanguage.googleapis.com\"],\"Template\":\"https://dns.example.test/dns-query\",\"StaleAgdnsRules\":[{\"Name\":\"stale1\"}]}",0);
   partialSt.Targets=new[]{"daily-cloudcode-pa.googleapis.com","generativelanguage.googleapis.com"};
   var partialDoc=Doctor.Evaluate(partialSt,DateTime.UtcNow);
   Check(partialSt.RulesOk&&partialSt.PartialBridge&&partialSt.StaleAgdnsCount==1&&LevelOf(partialDoc,"rules")==DoctorLevel.Warning&&partialDoc.Readiness.State==ReadinessState.Partial,"doctor: Partial active status evaluates as ReadinessState.Partial with rules warning");

   // virtual adapters: a tunnel type or a VPN/TUN name that is up; a down adapter never counts
   var vpn=Doctor.VpnNames(new[]{("Ethernet","Intel Ethernet",false,true),("Wintun Userspace Tunnel","WireGuard",true,true),("OpenVPN TAP","TAP-Windows",false,true),("Wi-Fi","VPN-like name",false,false),("vEthernet","Hyper-V virtual",false,true),("Teredo Tunneling Pseudo-Interface","Microsoft Teredo Tunneling Adapter",true,true)});
   Check(vpn.SequenceEqual(new[]{"Wintun Userspace Tunnel","OpenVPN TAP"}),"doctor: VPN/TUN adapters are found by tunnel type or name, only when up, excluding Teredo");

   // the text for the clipboard and the support report: the verdict first, every layer with its word
   var text=DoctorWith(i=>i.Crash=CrashGuard.Kind.InterruptedChange).ToText();
   Check(text.StartsWith(L.T("Прерванное изменение: нажмите «Восстановить»"))&&text.Contains("[")&&DoctorOrder.All(id=>text.Contains(" "+id+": ")),"doctor: the text starts with the verdict and names every layer");

   // IMP-07 (F-004, F-010): tri-state Dnscache + direct local blocking conflicts preserved even when engine is silent
   var prevSvcOverride=ConflictResolver.QueryServiceRunStateOverride;
   try{
    ConflictResolver.QueryServiceRunStateOverride=name=>name=="Dnscache"?ConflictResolver.ServiceRunState.Unknown:ConflictResolver.ServiceRunState.Running;
    Check(ConflictResolver.QueryServiceRunState("Dnscache")==ConflictResolver.ServiceRunState.Unknown,"IMP-07: QueryServiceRunState surfaces Unknown when SCM access fails");
    ConflictResolver.QueryServiceRunStateOverride=_=>ConflictResolver.ServiceRunState.Stopped;
    Check(ConflictResolver.QueryServiceRunState("Dnscache")==ConflictResolver.ServiceRunState.Stopped,"IMP-07: QueryServiceRunState distinguishes Stopped from Unknown");
   }finally{ConflictResolver.QueryServiceRunStateOverride=prevSvcOverride;}

   var unknownSvc=DoctorWith(i=>i.DnsClientServiceState=ConflictResolver.ServiceRunState.Unknown);
   Check(LevelOf(unknownSvc,"conflicts")==DoctorLevel.Ok,"IMP-07: Unknown Dnscache state does not falsely fail conflicts");

   var stoppedSvc=DoctorWith(i=>i.DnsClientServiceState=ConflictResolver.ServiceRunState.Stopped);
   Check(LevelOf(stoppedSvc,"conflicts")==DoctorLevel.Fail&&stoppedSvc.ExitCode==1,"IMP-07: Stopped Dnscache fails conflicts cleanly");

   foreach(var (label,mut) in new (string,Action<DoctorInput>)[]{
    ("firewall",i=>i.FirewallBlocked=true),
    ("ag-unlocker",i=>i.AgUnlockerLoopback=true),
    ("ide-proxy",i=>i.DeadIdeProxy=true),
    ("local-proxy",i=>i.DeadLocalProxy=true)
   }){
    var di=DoctorWith(i=>{i.EngineReason="WMI_NOT_RESPONDING";mut(i);});
    Check(di.Readiness.State==ReadinessState.Failed&&di.ExitCode==1&&LevelOf(di,"conflicts")==DoctorLevel.Fail,
     "IMP-07: local blocking failure "+label+" stays Failed even when engine is silent");
   }

   // 1.2.4.2: IPv6 (AAAA) leak, cloudcode-pa endpoint warning, stale Antigravity process warning, Fail > Warning precedence, direct-Google IP classifier, and Zapret Antigravity Core exclusions
   var ipv6Leak=DoctorWith(i=>i.Ipv6LeakHosts=new[]{"daily-cloudcode-pa.googleapis.com -> 2a00:1450:4010:c0e::5f"});
   Check(LevelOf(ipv6Leak,"answers")==DoctorLevel.Warning&&ipv6Leak.HasWarnings&&ipv6Leak.Layers.Single(l=>l.Id=="answers").Detail.Contains("2a00:1450"),"1.2.4.2 doctor: IPv6 AAAA leak surfaces warning on answers layer");

   var ccWarn=DoctorWith(i=>i.AntigravityEndpointWarning="cloudcode-pa.googleapis.com direct Google IP");
   Check(LevelOf(ccWarn,"answers")==DoctorLevel.Warning&&ccWarn.HasWarnings,"1.2.4.2 doctor: Antigravity endpoint warning surfaces on answers layer");

   var staleProc=DoctorWith(i=>i.StaleAntigravityProcesses=new[]{"language_server.exe (PID 4242)"});
   Check(LevelOf(staleProc,"answers")==DoctorLevel.Warning&&staleProc.HasWarnings&&staleProc.Layers.Single(l=>l.Id=="answers").Detail.Contains("4242"),"1.2.4.2 doctor: Antigravity process started before bridge surfaces restart warning");

   var failOverWarn=DoctorWith(i=>{i.SystemAnswersMatch=false;i.Ipv6LeakHosts=new[]{"daily-cloudcode-pa.googleapis.com -> 2a00:1450::1"};i.StaleAntigravityProcesses=new[]{"language_server.exe (PID 1)"};});
   Check(LevelOf(failOverWarn,"answers")==DoctorLevel.Fail&&failOverWarn.ExitCode==1,"1.2.4.2 doctor: answers Fail always takes precedence over IPv6/stale-process Warning");

   var proxyHint=DoctorWith(i=>i.SystemProxy="127.0.0.1:7890");
   Check(proxyHint.Layers.Single(l=>l.Id=="vpn").Detail.Contains("HTTP_PROXY"),"1.2.4.2 doctor: active system proxy explains direct AGDNS check vs Antigravity proxy behavior");

   Check(Wire.IsDirectGoogleIpv4("142.250.74.78")&&Wire.IsDirectGoogleIpv4("172.217.113.4")&&Wire.IsDirectGoogleIpv4("172.253.148.95")&&Wire.IsDirectGoogleIpv4("64.233.162.113")&&
    !Wire.IsDirectGoogleIpv4("46.183.16.7")&&!Wire.IsDirectGoogleIpv4("194.110.174.114")&&!Wire.IsDirectGoogleIpv4("144.31.159.147")&&!Wire.IsDirectGoogleIpv4("143.20.64.55"),
    "1.2.4.2 wire: IsDirectGoogleIpv4 distinguishes direct Google IPs from SNI proxy IPs");

   var zapCore=ConflictResolver.DesiredZapretHosts("https://free.pereval.top/dns-query",new[]{"daily-cloudcode-pa.googleapis.com","generativelanguage.googleapis.com"});
   Check(zapCore.Contains("cloudcode-pa.googleapis.com")&&zapCore.Contains("antigravity-pa.googleapis.com")&&zapCore.Contains("antigravity-unleash.goog")&&zapCore.Contains("antigravity.google")&&zapCore.Contains("free.pereval.top"),
    "1.2.4.2 zapret: Core-only Zapret exclusions include full Antigravity production hosts");

   // T-W5 Doctor: 3-IP rotating SNI pool passes SystemAnswersMatch (union + TLS) and primary consistency check without false cache warning
   {
    string h1="daily-cloudcode-pa.googleapis.com",h2="generativelanguage.googleapis.com";
    var initAns=new Dictionary<string,string[]>{{h1,new[]{"193.233.112.11"}},{h2,new[]{"193.233.112.11"}}};
    var unionPool=new Dictionary<string,HashSet<string>>(StringComparer.OrdinalIgnoreCase);
    var matchRot=LiveDoctorProbe.VerifySystemAnswersWithPoolAsync(
     new[]{h1,h2},initAns,
     (h,_)=>System.Threading.Tasks.Task.FromResult(h==h1?new[]{"193.233.112.12"}:new[]{"193.233.112.13"}),
     _=>System.Threading.Tasks.Task.FromResult(new ProviderProbe{Validated=new[]{"193.233.112.9"},Answers=new Dictionary<string,string[]>{{h1,new[]{"193.233.112.12"}},{h2,new[]{"193.233.112.12"}}}}),
     (ip,h,_)=>System.Threading.Tasks.Task.FromResult<bool?>(ip=="193.233.112.13"),
     unionPool,default).GetAwaiter().GetResult();
    Check(matchRot==true&&unionPool[h1].Contains("193.233.112.11")&&unionPool[h1].Contains("193.233.112.12")&&unionPool[h2].Contains("193.233.112.13"),
     "1.2.4.2 T-W5 Doctor: 3-IP rotating SNI pool passes VerifySystemAnswersWithPoolAsync via union + TLS");
    bool primRotOk=LiveDoctorProbe.IsPrimaryAnswerConsistentWithPoolAsync(h1,new[]{"193.233.112.13"},unionPool[h1],(ip,h,_)=>System.Threading.Tasks.Task.FromResult<bool?>(ip=="193.233.112.13"),default).GetAwaiter().GetResult();
    bool primDirectBad=LiveDoctorProbe.IsPrimaryAnswerConsistentWithPoolAsync(h1,new[]{"142.250.74.78"},unionPool[h1],(ip,h,_)=>System.Threading.Tasks.Task.FromResult<bool?>(true),default).GetAwaiter().GetResult();
    Check(primRotOk&&!primDirectBad,"1.2.4.2 T-W5 Doctor: rotating SNI primary IP avoids false cache warning while direct Google IP triggers warning");
    var matchAdmissionNull=LiveDoctorProbe.VerifySystemAnswersWithPoolAsync(
     new[]{h1},initAns,
     (_,__)=>System.Threading.Tasks.Task.FromResult(new[]{"193.233.112.99"}),
     _=>System.Threading.Tasks.Task.FromResult(new ProviderProbe{Incomplete=false,Answers=initAns}),
     (_,__,___)=>System.Threading.Tasks.Task.FromResult<bool?>(null),
     null,default).GetAwaiter().GetResult();
    var matchFreshIncomplete=LiveDoctorProbe.VerifySystemAnswersWithPoolAsync(
     new[]{h1},initAns,
     (_,__)=>System.Threading.Tasks.Task.FromResult(new[]{"193.233.112.99"}),
     _=>System.Threading.Tasks.Task.FromResult(new ProviderProbe{Incomplete=true,Answers=initAns}),
     (_,__,___)=>System.Threading.Tasks.Task.FromResult<bool?>(false),
     null,default).GetAwaiter().GetResult();
    bool primAdmissionNull=LiveDoctorProbe.IsPrimaryAnswerConsistentWithPoolAsync(h1,new[]{"193.233.112.99"},unionPool[h1],(_,__,___)=>System.Threading.Tasks.Task.FromResult<bool?>(null),default).GetAwaiter().GetResult();
    Check(matchAdmissionNull==null&&matchFreshIncomplete==null&&primAdmissionNull,
     "1.2.4.2 T-W5 Doctor: NETWORK_ADMISSION_TIMEOUT / Incomplete refresh returns Skipped (null) instead of false Fail or cache warning");
    int ipv6TlsCalls=0;
    var ipv6InARes=LiveDoctorProbe.VerifySystemAnswersWithPoolAsync(
     new[]{h1},initAns,
     (_,__)=>System.Threading.Tasks.Task.FromResult(new[]{"2a12:bec4:1bb0:2a30::20"}),
     null,
     (_,__,___)=>{ipv6TlsCalls++;return System.Threading.Tasks.Task.FromResult<bool?>(true);},
     null,default).GetAwaiter().GetResult();
    Check(ipv6InARes==false&&ipv6TlsCalls==0,
     "polish125: VerifySystemAnswersWithPoolAsync rejects non-IPv4 address in A-answer slot without TLS probe");
    Check(MainForm.DetectPreConnectAutoHealReason("{\"Phase\":\"Active\",\"WriterVersion\":\"1.2.4.3-beta.1\",\"Targets\":[\"daily-cloudcode-pa.googleapis.com\",\"generativelanguage.googleapis.com\"]}","1.2.4.2")=="JOURNAL_FROM_NEWER_VERSION"&&
          MainForm.DetectPreConnectAutoHealReason("{\"Phase\":\"Active\",\"WriterVersion\":\"1.2.4.2-beta.1\",\"Targets\":[\"daily-cloudcode-pa.googleapis.com\",\"generativelanguage.googleapis.com\"]}","1.2.4.2")==null,
     "1.2.4.2 pre-connect: DetectPreConnectAutoHealReason compares prerelease beta WriterVersion using SemVer");
   }

   // T-W6/W7 Doctor: TARGET_TLS_FAILURE routes to IdTls (while TARGET_IN_USE stays IdPatcher) + non-443 DoH port warning
   Check(Doctor.LayerForCode("TARGET_TLS_FAILURE")==Doctor.IdTls&&Doctor.LayerForCode("TARGET_IN_USE")==Doctor.IdPatcher,
    "1.2.4.2 T-W7 Doctor: TARGET_TLS_FAILURE routes to IdTls while TARGET_IN_USE stays IdPatcher");
   var non443=DoctorWith(i=>i.Template="https://dns.example.test:8443/dns-query");
   var non443Layer=non443.Layers.Single(l=>l.Id==Doctor.IdProvider);
   Check(non443Layer.Level==DoctorLevel.Warning&&non443Layer.Detail.Contains(":8443")&&non443Layer.Detail.Contains("Windows 11")
    &&LevelOf(DoctorWith(i=>i.Template="https://dns.example.test/dns-query"),Doctor.IdProvider)==DoctorLevel.Ok,
    "1.2.4.2 T-W6 Doctor: non-443 DoH port triggers Windows 11 auto-upgrade warning on provider layer while 443 stays Ok");
   // G06: if A passed TLS and B failed TLS, SelectVerifiedAnswers returns only [A] so Windows returning [B] is never Healthy.
   {
    string g6Host="daily-cloudcode-pa.googleapis.com";
    var g6Cand=new Candidate{
     Server="193.233.112.1",DohValidated=true,
     TargetAnswers=new Dictionary<string,string[]>{{g6Host,new[]{"193.233.112.10","193.233.112.11"}}},
     TargetValidatedAddresses=new Dictionary<string,string[]>{{g6Host,new[]{"193.233.112.10"}}}
    };
    var g6Selected=HealthMonitor.SelectVerifiedAnswers(g6Cand,g6Host);
    Check(g6Selected.Length==1&&g6Selected[0]=="193.233.112.10",
     "G06: SelectVerifiedAnswers excludes sibling IP that failed TLS");
    var g6Probe=new G6OnlyBProbe(g6Host,g6Selected);
    var g6Mon=new HealthMonitor(g6Probe,new HealthOptions{Targets=new[]{g6Host}},()=>new DateTime(2026,12,21,12,0,0,DateTimeKind.Utc));
    var g6Rep1=g6Mon.CheckAsync(HealthTrigger.Periodic,default).GetAwaiter().GetResult();
    var g6Rep2=g6Mon.CheckAsync(HealthTrigger.Periodic,default).GetAwaiter().GetResult();
    Check(g6Rep1.Kind!=HealthKind.Healthy&&g6Rep2.Kind==HealthKind.Drift&&g6Rep2.Code==HealthMonitor.ResolverMismatch,
     "G06: Windows returning unverified sibling IP B never reports Healthy");
   }
   RunF12UnifiedAddressTests();
  }
  static void RunF12UnifiedAddressTests() {
   var f12Fails=new List<string>();
   void F12Check(bool ok,string label,string detail=""){
    if(ok){Check(true,"F12: "+label);}
    else{string msg="F12_FAIL: "+label+(string.IsNullOrEmpty(detail)?"":" :: "+detail);f12Fails.Add(msg);Console.WriteLine(msg);}
   }
   const string ipA="193.233.112.10",ipB="193.233.112.11",ipC="193.233.112.12",ipDirectGoogle="142.250.74.78",v6A="2a12:bec4:1bb0:2a30::20",v6B="2a12:bec4:1bb0:2a30::21";
   string h=Program.Target;
   string[] coreHosts=ProfileCatalog.BuiltIn.Targets;

   // F12-CS-1: HealthMonitor.SelectVerifiedAnswers MUST fail closed when TargetValidatedAddresses/TargetValidatedA are absent (never fall back to raw TargetAnswers).
   {
    var rawOnly=new Candidate{
     Server="153.80.200.170",DohValidated=true,
     TargetAnswers=new Dictionary<string,string[]>{{h,new[]{ipA,ipB}}}
    };
    var sel=HealthMonitor.SelectVerifiedAnswers(rawOnly,h);
    F12Check(sel.Length==0,"SelectVerifiedAnswers refuses raw TargetAnswers without validated proof","got=["+string.Join(",",sel)+"]");
   }

   // F12-CS-2: HealthMonitor.CheckAsync rejects B-only, A+B mixed, unvalidated AAAA, fake/direct-Google answer, unprobed rotated IP, timeout, cancel, and mid-check profile switch (P9->P25, P11->P27->P29).
   {
    var t0=new DateTime(2026,12,22,12,0,0,DateTimeKind.Utc);
    HealthMonitor MakeMon(F12HealthProbe p)=>new HealthMonitor(p,new HealthOptions{Targets=new[]{h}},()=>t0);

    // B-only when only A validated
    var pB=new F12HealthProbe(h,new[]{ipA},Array.Empty<string>(),new[]{ipB},Array.Empty<string>(),(_,__,___)=>System.Threading.Tasks.Task.FromResult<bool?>(false));
    var monB=MakeMon(pB);var mb1=Sync(()=>monB.CheckAsync(HealthTrigger.Periodic,default));var mb2=Sync(()=>monB.CheckAsync(HealthTrigger.Periodic,default));
    F12Check(mb1.Kind!=HealthKind.Healthy&&mb2.Kind==HealthKind.Drift&&mb2.Code==HealthMonitor.ResolverMismatch,"HealthMonitor rejects B-only when only A is validated");

    // A+B mixed when only A validated
    var monAB=MakeMon(new F12HealthProbe(h,new[]{ipA},Array.Empty<string>(),new[]{ipA,ipB},Array.Empty<string>(),(_,__,___)=>System.Threading.Tasks.Task.FromResult<bool?>(false)));
    var mab1=Sync(()=>monAB.CheckAsync(HealthTrigger.Periodic,default));var mab2=Sync(()=>monAB.CheckAsync(HealthTrigger.Periodic,default));
    F12Check(mab1.Kind!=HealthKind.Healthy&&mab2.Kind==HealthKind.Drift&&mab2.Code==HealthMonitor.ResolverMismatch,"HealthMonitor rejects A+B mixed when only A is validated");

    // AAAA unvalidated when only A validated
    var monV6=MakeMon(new F12HealthProbe(h,new[]{ipA},Array.Empty<string>(),new[]{ipA},new[]{v6A},(_,__,___)=>System.Threading.Tasks.Task.FromResult<bool?>(false)));
    var mv1=Sync(()=>monV6.CheckAsync(HealthTrigger.Periodic,default));var mv2=Sync(()=>monV6.CheckAsync(HealthTrigger.Periodic,default));
    F12Check(mv1.Kind!=HealthKind.Healthy&&mv2.Kind==HealthKind.Drift&&mv2.Code==HealthMonitor.ResolverMismatch,"HealthMonitor rejects unvalidated AAAA when only A is validated");

    // Rotated C requires its own TLS probe; fake loopback/direct Google rejected without TLS probe
    int fakeTlsCalls=0;
    var monRotFail=MakeMon(new F12HealthProbe(h,new[]{ipA},Array.Empty<string>(),new[]{ipC},Array.Empty<string>(),(ip,__,___)=>{fakeTlsCalls++;return System.Threading.Tasks.Task.FromResult<bool?>(false);}));
    var mr1=Sync(()=>monRotFail.CheckAsync(HealthTrigger.Periodic,default));var mr2=Sync(()=>monRotFail.CheckAsync(HealthTrigger.Periodic,default));
    F12Check(mr1.Kind!=HealthKind.Healthy&&mr2.Kind==HealthKind.Drift&&fakeTlsCalls>=1,"HealthMonitor probes rotated IP C and rejects on TLS failure");

    int okRotCalls=0;
    var monRotOk=MakeMon(new F12HealthProbe(h,new[]{ipA},Array.Empty<string>(),new[]{ipC},Array.Empty<string>(),(ip,__,___)=>{if(ip==ipC)okRotCalls++;return System.Threading.Tasks.Task.FromResult<bool?>(ip==ipC);}));
    F12Check(Sync(()=>monRotOk.CheckAsync(HealthTrigger.Periodic,default)).Kind==HealthKind.Healthy&&okRotCalls==1,"HealthMonitor accepts rotated non-Google IP C after its own TLS proof");

    int directCalls=0;
    var monDirect=MakeMon(new F12HealthProbe(h,new[]{ipA},Array.Empty<string>(),new[]{ipDirectGoogle},Array.Empty<string>(),(_,__,___)=>{directCalls++;return System.Threading.Tasks.Task.FromResult<bool?>(true);}));
    F12Check(Sync(()=>monDirect.CheckAsync(HealthTrigger.Periodic,default)).Kind!=HealthKind.Healthy&&directCalls==0,"HealthMonitor rejects direct Google answer without probing TLS");

    int loopCalls=0;
    var monLoop=MakeMon(new F12HealthProbe(h,new[]{ipA},Array.Empty<string>(),new[]{"127.0.0.53"},Array.Empty<string>(),(_,__,___)=>{loopCalls++;return System.Threading.Tasks.Task.FromResult<bool?>(true);}));
    F12Check(Sync(()=>monLoop.CheckAsync(HealthTrigger.Periodic,default)).Kind!=HealthKind.Healthy&&loopCalls==0,"HealthMonitor rejects fake loopback 127.0.0.53 without probing TLS");

    // Timeout (non-user cancel) -> Unknown, NOT Healthy; User cancellation -> OperationCanceledException
    var monTimeout=MakeMon(new F12HealthProbe(h,new[]{ipA},Array.Empty<string>(),new[]{ipA},Array.Empty<string>(),null){ThrowSysTimeout=true});
    var mt=Sync(()=>monTimeout.CheckAsync(HealthTrigger.Periodic,default));
    F12Check(mt.Kind==HealthKind.Unknown&&mt.Code==HealthMonitor.Unknown,"HealthMonitor maps system DNS timeout to Unknown");

    bool userCanceled=false;
    using(var cts=new System.Threading.CancellationTokenSource()){
     cts.Cancel();
     try{Sync(()=>MakeMon(new F12HealthProbe(h,new[]{ipA},Array.Empty<string>(),new[]{ipA},Array.Empty<string>(),null)).CheckAsync(HealthTrigger.Periodic,cts.Token));}
     catch(OperationCanceledException){userCanceled=true;}
    }
    F12Check(userCanceled,"HealthMonitor propagates user cancellation");

    // Mid-check profile switch on shared IPs: P9 -> P25 (same IP 153.80.200.170), P11 -> P27 / P29 (shared IPs)
    foreach(var (fromTpl,toTpl,srv,label) in new[]{
     ("https://free.pereval.top/dns-query","https://pereval.portbuddy.tech/dns-query","153.80.200.170","P9->P25"),
     ("https://dns.magicdns.ru/dns-query","https://dns.magicdns.ru:8443/dns-query","109.120.187.249","P11->P27"),
     ("https://dns.magicdns.ru/dns-query","https://api.magicinfo.art/rpc","109.120.187.249","P11->P29")
    }){
     var pSwitch=new F12HealthProbe(h,new[]{ipA},Array.Empty<string>(),new[]{ipA},Array.Empty<string>(),null){JournalTemplate=fromTpl,SwitchJournalTemplateAfterProvider=toTpl,ServerIp=srv};
     var rs=Sync(()=>MakeMon(pSwitch).CheckAsync(HealthTrigger.Periodic,default));
     F12Check(rs.Kind==HealthKind.Unknown&&rs.Detail=="ACTIVE_CONFIGURATION_CHANGED","HealthMonitor rejects stale proof across "+label+" switch");
    }
   }

   // F12-CS-3: Program.CheckCandidate clears validated sets on failure & never claims unvalidated AAAA/A passed.
   {
    var fakeTx=new F12CandidateTransport(coreHosts,h,new[]{ipA,ipB},new[]{v6A,v6B});
    // Case A: host1 passes TLS, host2 fails TLS -> dValid=false, TargetValidatedA/TargetValidatedAddresses/TargetAnswersV6 MUST NOT advertise unvalidated entries.
    var candPartialFail=Sync(()=>Program.InScopeAsync(true,false,false,()=>Program.CheckCandidate(
     "153.80.200.170","https://free.pereval.top/dns-query",false,default,fakeTx,
     (addrs,host,ct)=>System.Threading.Tasks.Task.FromResult(host==h?"TLS_OK_HTTP_200":"HTTPS_TCP_FAILURE"),
     ()=>false)));
    F12Check(!candPartialFail.DohValidated&&
     (candPartialFail.TargetValidatedA==null||candPartialFail.TargetValidatedA.Count==0)&&
     (candPartialFail.TargetValidatedAddresses==null||candPartialFail.TargetValidatedAddresses.Count==0),
     "CheckCandidate clears TargetValidatedA and TargetValidatedAddresses when candidate fails overall validation",
     "dohValid="+candPartialFail.DohValidated+" valA="+(candPartialFail.TargetValidatedA?.Count??0)+" valSet="+(candPartialFail.TargetValidatedAddresses?.Count??0));

    // Case B: A passes TLS, AAAA fails TLS while IPv6 is active -> dValid=false and validated A cleared.
    var candV6Fail=Sync(()=>Program.InScopeAsync(true,false,false,()=>Program.CheckCandidate(
     "153.80.200.170","https://free.pereval.top/dns-query",false,default,fakeTx,
     (addrs,host,ct)=>System.Threading.Tasks.Task.FromResult(addrs.Any(a=>a.Contains(':'))?"HTTPS_TCP_FAILURE":"TLS_OK_HTTP_200"),
     ()=>true)));
    F12Check(!candV6Fail.DohValidated&&
     (candV6Fail.TargetValidatedA==null||candV6Fail.TargetValidatedA.Count==0)&&
     (candV6Fail.TargetValidatedAddresses==null||candV6Fail.TargetValidatedAddresses.Count==0),
     "CheckCandidate clears validated A when active-IPv6 AAAA TLS fails",
     "dohValid="+candV6Fail.DohValidated+" valA="+(candV6Fail.TargetValidatedA?.Count??0)+" valSet="+(candV6Fail.TargetValidatedAddresses?.Count??0));

    // Case C: A passes TLS, custom tlsProbe does NOT populate validatedIpsScope -> MUST NOT fabricate hd.Addresses[0] as validated!
    var candNoProof=Sync(()=>Program.InScopeAsync(true,false,false,()=>Program.CheckCandidate(
     "153.80.200.170","https://free.pereval.top/dns-query",false,default,fakeTx,
     (addrs,host,ct)=>System.Threading.Tasks.Task.FromResult("TLS_OK_HTTP_200"),
     ()=>false)));
    F12Check(candNoProof.TargetValidatedAddresses!=null&&candNoProof.TargetValidatedAddresses.Count==0&&
     (candNoProof.TargetValidatedA==null||candNoProof.TargetValidatedA.Count==0),
     "CheckCandidate does not fabricate TargetValidatedA[0] when tlsProbe supplies no per-IP proof",
     "valA="+(candNoProof.TargetValidatedA?.Count??0)+" valSet="+(candNoProof.TargetValidatedAddresses?.Count??0));

    // Case D: A fails TLS, AAAA passes TLS (v6Live=true) -> dValid=false, A empty.
    var candOnlyV6Ok=Sync(()=>Program.InScopeAsync(true,false,false,()=>Program.CheckCandidate(
     "153.80.200.170","https://free.pereval.top/dns-query",false,default,fakeTx,
     (addrs,host,ct)=>System.Threading.Tasks.Task.FromResult(addrs.Any(a=>a.Contains(':'))?"TLS_OK_HTTP_200":"HTTPS_TCP_FAILURE"),
     ()=>true)));
    F12Check(!candOnlyV6Ok.DohValidated&&(candOnlyV6Ok.TargetA==null||candOnlyV6Ok.TargetA.Length==0)&&
     (candOnlyV6Ok.TargetValidatedAddresses==null||candOnlyV6Ok.TargetValidatedAddresses.Count==0),
     "CheckCandidate rejects A when only AAAA passed TLS");

    // Case E: Timeout and pre-canceled token on CheckCandidate
    var timeoutTx=new F12CandidateTransport(coreHosts,h,new[]{ipA},Array.Empty<string>()){ForceCode="HTTPS_TIMEOUT"};
    var candTimeout=Sync(()=>Program.InScopeAsync(true,false,false,()=>Program.CheckCandidate(
     "153.80.200.170","https://free.pereval.top/dns-query",false,default,timeoutTx,
     (addrs,host,ct)=>System.Threading.Tasks.Task.FromResult("TLS_OK_HTTP_200"),
     ()=>false)));
    F12Check(!candTimeout.DohValidated&&(candTimeout.TargetA==null||candTimeout.TargetA.Length==0)&&
     (candTimeout.TargetValidatedAddresses==null||candTimeout.TargetValidatedAddresses.Count==0),
     "CheckCandidate fails closed on HTTPS_TIMEOUT");

    bool candCanceled=false;
    using(var cts=new System.Threading.CancellationTokenSource()){
     cts.Cancel();
     try{
      Sync(()=>Program.InScopeAsync(true,false,false,()=>Program.CheckCandidate(
       "153.80.200.170","https://free.pereval.top/dns-query",false,cts.Token,fakeTx,
       (addrs,host,ct)=>System.Threading.Tasks.Task.FromResult("TLS_OK_HTTP_200"),
       ()=>false)));
     }catch(OperationCanceledException){candCanceled=true;}
    }
    F12Check(candCanceled,"CheckCandidate propagates cancellation");
   }

   // F12-CS-4: Doctor VerifySystemAnswersWithPoolAsync & CheckSystemIpv6Async negative checks
   {
    var initPool=new Dictionary<string,string[]>{{h,new[]{ipA}}};
    bool? docB=Sync(()=>LiveDoctorProbe.VerifySystemAnswersWithPoolAsync(new[]{h},initPool,
     (_,_)=>System.Threading.Tasks.Task.FromResult(new[]{ipB}),
     _=>System.Threading.Tasks.Task.FromResult(new ProviderProbe{Validated=new[]{"153.80.200.170"},Answers=new Dictionary<string,string[]>{{h,new[]{ipA}}}}),
     (_,__,___)=>System.Threading.Tasks.Task.FromResult<bool?>(false),null,default));
    F12Check(docB==false,"Doctor VerifySystemAnswersWithPoolAsync rejects B-only when only A validated");

    bool? docAB=Sync(()=>LiveDoctorProbe.VerifySystemAnswersWithPoolAsync(new[]{h},initPool,
     (_,_)=>System.Threading.Tasks.Task.FromResult(new[]{ipA,ipB}),
     _=>System.Threading.Tasks.Task.FromResult(new ProviderProbe{Validated=new[]{"153.80.200.170"},Answers=new Dictionary<string,string[]>{{h,new[]{ipA}}}}),
     (_,__,___)=>System.Threading.Tasks.Task.FromResult<bool?>(false),null,default));
    F12Check(docAB==false,"Doctor VerifySystemAnswersWithPoolAsync rejects A+B mixed when only A validated");

    int docLoopCalls=0;
    bool? docLoop=Sync(()=>LiveDoctorProbe.VerifySystemAnswersWithPoolAsync(new[]{h},initPool,
     (_,_)=>System.Threading.Tasks.Task.FromResult(new[]{"127.0.0.53"}),
     _=>System.Threading.Tasks.Task.FromResult(new ProviderProbe{Validated=new[]{"153.80.200.170"},Answers=new Dictionary<string,string[]>{{h,new[]{ipA}}}}),
     (_,__,___)=>{docLoopCalls++;return System.Threading.Tasks.Task.FromResult<bool?>(true);},null,default));
    F12Check(docLoop==false&&docLoopCalls==0,"Doctor rejects fake 127.0.0.53 without probing TLS");

    var docV6In=HealthyDoctorInput();docV6In.Provider.AnswersV6=new Dictionary<string,string[]>();
    bool v6Unval=Sync(()=>LiveDoctorProbe.CheckSystemIpv6Async(docV6In,new[]{h},false,(_,__,___)=>System.Threading.Tasks.Task.FromResult(new[]{v6A}),default));
    F12Check(!v6Unval&&docV6In.Ipv6LeakHosts.Length==1,"Doctor CheckSystemIpv6Async flags unvalidated AAAA as leak");

    var docV6Mix=HealthyDoctorInput();docV6Mix.Provider.AnswersV6=new Dictionary<string,string[]>{{h,new[]{v6A}}};
    bool v6MixOk=Sync(()=>LiveDoctorProbe.CheckSystemIpv6Async(docV6Mix,new[]{h},false,(_,__,___)=>System.Threading.Tasks.Task.FromResult(new[]{v6A,v6B}),default));
    F12Check(!v6MixOk&&docV6Mix.Ipv6LeakHosts.Length==1,"Doctor CheckSystemIpv6Async flags mixed AAAA with unvalidated v6B as leak");

    // F12 new contract fields: ContextStale, Template mismatch, SelectVerifiedAnswersV6, ExpectedIpv6For
    var staleDocIn=HealthyDoctorInput();
    staleDocIn.Provider.Template="https://free.pereval.top/dns-query";
    staleDocIn.Provider.AnswersV6=new Dictionary<string,string[]>{{h,new[]{v6A}}};
    staleDocIn.Provider.ValidatedAnswersV6=new Dictionary<string,string[]>();
    bool v6RawRejected=Sync(()=>LiveDoctorProbe.CheckSystemIpv6Async(staleDocIn,new[]{h},false,(_,__,___)=>System.Threading.Tasks.Task.FromResult(new[]{v6A}),default));
    F12Check(!v6RawRejected&&staleDocIn.Ipv6LeakHosts.Length==1,"Doctor CheckSystemIpv6Async ignores raw AnswersV6 when ValidatedAnswersV6 is empty");

    var staleProvIn=HealthyDoctorInput();staleProvIn.Provider.ContextStale=true;
    bool staleV6Incomplete=Sync(()=>LiveDoctorProbe.CheckSystemIpv6Async(staleProvIn,new[]{h},false,(_,__,___)=>System.Threading.Tasks.Task.FromResult(new[]{v6A}),default));
    F12Check(!staleV6Incomplete&&staleProvIn.SystemAnswersMatch==null,"Doctor CheckSystemIpv6Async treats ContextStale provider as incomplete");

    var staleEval=DoctorWith(i=>{i.Provider.ContextStale=true;});
    F12Check(LevelOf(staleEval,Doctor.IdProvider)!=DoctorLevel.Ok,"Doctor Evaluate refuses Ok on ContextStale provider");

    var tplMismatchEval=DoctorWith(i=>{i.Template="https://pereval.portbuddy.tech/dns-query";i.Provider.Template="https://free.pereval.top/dns-query";});
    F12Check(LevelOf(tplMismatchEval,Doctor.IdProvider)!=DoctorLevel.Ok,"Doctor Evaluate refuses Ok on P9->P25 template mismatch");

    var v6Cand=new Candidate{Server="153.80.200.170",DohValidated=true,TargetAnswersV6=new Dictionary<string,string[]>{{h,new[]{v6A,v6B}}},TargetValidatedAddressesV6=new Dictionary<string,string[]>{{h,new[]{v6A}}}};
    var selV6=HealthMonitor.SelectVerifiedAnswersV6(v6Cand,h);
    F12Check(selV6.Length==1&&selV6[0]==v6A,"SelectVerifiedAnswersV6 returns only validated IPv6 A");

    var ppNoValV6=new ProviderProbe{Template="https://free.pereval.top/dns-query",AnswersV6=new Dictionary<string,string[]>{{h,new[]{v6A}}},ValidatedAnswersV6=null};
    F12Check(HealthMonitor.ExpectedIpv6For(ppNoValV6,h)==null,"ExpectedIpv6For fails closed when Template is set and ValidatedAnswersV6 is null");

    var monStale=new HealthMonitor(new F12HealthProbe(h,new[]{ipA},Array.Empty<string>(),new[]{ipA},Array.Empty<string>(),null){ProviderContextStale=true},new HealthOptions{Targets=new[]{h}},()=>new DateTime(2026,12,22,12,0,0,DateTimeKind.Utc));
    var msRes=Sync(()=>monStale.CheckAsync(HealthTrigger.Periodic,default));
    F12Check(msRes.Kind==HealthKind.Unknown,"HealthMonitor refuses Healthy on ContextStale ProviderProbe");

    var monTplBad=new HealthMonitor(new F12HealthProbe(h,new[]{ipA},Array.Empty<string>(),new[]{ipA},Array.Empty<string>(),null){JournalTemplate="https://pereval.portbuddy.tech/dns-query",ProviderTemplate="https://free.pereval.top/dns-query"},new HealthOptions{Targets=new[]{h}},()=>new DateTime(2026,12,22,12,0,0,DateTimeKind.Utc));
    var mtpRes=Sync(()=>monTplBad.CheckAsync(HealthTrigger.Periodic,default));
    F12Check(mtpRes.Kind==HealthKind.Unknown,"HealthMonitor refuses Healthy on P9->P25 ProviderProbe template mismatch");

    F12Check(!HealthMonitor.MatchesIpv6(new[]{"::1"},new[]{"::1"})&&!HealthMonitor.MatchesIpv6(new[]{"fc00::1"},new[]{"fc00::1"})&&!HealthMonitor.MatchesIpv6(new[]{ipA},new[]{ipA}),"MatchesIpv6 rejects non-public IPv6 and IPv4 even if present in expected");
   }

   // F12-CS-5: All 11 active DNS-*-MOCK slots on synthetic Benchmark transport (zero network).
   {
    string[] expectedSlots={"P9","P6","P16","P11","P13","P7","P1","P25","P10","P29","P27"};
    var cat=ProfileCatalog.BuiltIn;
    var observedTemplates=new System.Collections.Concurrent.ConcurrentDictionary<string,System.Collections.Concurrent.ConcurrentBag<string>>(StringComparer.OrdinalIgnoreCase);
    var benchTx=new F12SlotBenchTransport(observedTemplates,ipA,ipB);
    var opts=new BenchOptions{Attempts=2,RequestTimeoutMs=1000,RetryTimeoutMs=500,TotalBudgetMs=5000,MaxParallel=4,AttemptGapMs=0};
    var run=Sync(()=>Program.InScopeAsync(true,false,false,()=>Benchmark.RunAsync(cat.Profiles,opts,benchTx,null,default,synthetic:true)));
    F12Check(run.Results.Length==11&&expectedSlots.All(sl=>cat.Profiles.Any(p=>p.Slot==sl)),"all 11 DNS-*-MOCK slots present in catalog and benchmark run");
    foreach(string slot in expectedSlots){
     var spec=cat.Profiles.Single(p=>p.Slot==slot);
     var res=run.Results.Single(r=>r.Slot==slot);
     observedTemplates.TryGetValue(spec.Id,out var seen);
     var expectedUri=new Uri(spec.Template);
     bool exactEndpoint=seen!=null&&seen.Count>0&&seen.All(t=>{
      if(!Uri.TryCreate(t,UriKind.Absolute,out var u))return false;
      return string.Equals(u.Scheme,"https",StringComparison.Ordinal)&&
             string.Equals(u.IdnHost,expectedUri.IdnHost,StringComparison.OrdinalIgnoreCase)&&
             u.Port==expectedUri.Port&&
             string.Equals(u.AbsolutePath,expectedUri.AbsolutePath,StringComparison.Ordinal);
     });
     bool slotOk=exactEndpoint&&res.Servers.SequenceEqual(spec.Servers,StringComparer.Ordinal)&&res.DomainsOk;
     if(slot=="P9")slotOk=slotOk&&res.AntiBotDetected&&!res.Recommendable&&!res.Best;
     else if(slot=="P1")slotOk=slotOk&&res.Pins.Length==2&&res.Servers[0]=="179.254.166.171";
     else if(slot=="P6")slotOk=slotOk&&res.Servers.SequenceEqual(new[]{"143.20.64.55","31.58.216.201"});
     else if(slot=="P16")slotOk=slotOk&&res.Servers.SequenceEqual(new[]{"185.236.10.189","178.18.158.197"})&&!res.Servers.Intersect(cat.Find("P6").Servers).Any();
     else if(slot=="P10")slotOk=slotOk&&res.Servers.SequenceEqual(new[]{"91.218.247.249"});
     else if(slot=="P27")slotOk=slotOk&&spec.Port==8443&&res.Template.Contains(":8443/");
     else if(slot=="P29")slotOk=slotOk&&expectedUri.AbsolutePath=="/rpc"&&res.Template.EndsWith("/rpc",StringComparison.Ordinal);
     else if(slot=="P25")slotOk=slotOk&&spec.Servers.SequenceEqual(cat.Find("P9").Servers)&&!string.Equals(spec.Template,cat.Find("P9").Template,StringComparison.OrdinalIgnoreCase);
     Console.WriteLine("DNS-"+slot+"-MOCK-CS "+(slotOk?"PASS":"FAIL")+" id="+spec.Id+" template="+spec.Template+" port="+spec.Port+" path="+expectedUri.AbsolutePath+" servers="+string.Join(",",res.Servers)+" verdict="+res.Verdict+" antibot="+res.AntiBotDetected);
     F12Check(slotOk,"DNS-"+slot+"-MOCK-CS ("+spec.Id+")");
    }
    F12Check(cat.Find("P11").Servers.SequenceEqual(cat.Find("P27").Servers)&&cat.Find("P11").Servers.SequenceEqual(cat.Find("P29").Servers)&&
     cat.Find("P11").Template!=cat.Find("P27").Template&&cat.Find("P11").Template!=cat.Find("P29").Template&&cat.Find("P27").Template!=cat.Find("P29").Template,
     "P11/P27/P29 share exact IPs with distinct port/path templates");
   }

   Check(f12Fails.Count==0,"F12 unified validated address suite ("+f12Fails.Count+" failures"+(f12Fails.Count>0?": "+f12Fails[0]:"")+")");
  }
  sealed class F12HealthProbe:IHealthProbe {
   readonly string host;readonly string[] ans,ansV6,sys,sys6;
   readonly Func<string,string,System.Threading.CancellationToken,System.Threading.Tasks.Task<bool?>> tls;
   public string JournalTemplate="https://free.pereval.top/dns-query";
   public string SwitchJournalTemplateAfterProvider;
   public string ServerIp="153.80.200.170";
   public bool ThrowSysTimeout;
   public bool ProviderContextStale;
   public string ProviderTemplate;
   bool switched;
   public F12HealthProbe(string h,string[] a,string[] a6,string[] s,string[] s6,Func<string,string,System.Threading.CancellationToken,System.Threading.Tasks.Task<bool?>> t){
    host=h;ans=a;ansV6=a6;sys=s;sys6=s6;tls=t;
   }
   string ActiveTemplate=>switched&&SwitchJournalTemplateAfterProvider!=null?SwitchJournalTemplateAfterProvider:JournalTemplate;
   public string Journal()=>"{\"Phase\":\"Active\",\"Servers\":[\""+ServerIp+"\"],\"Template\":\""+ActiveTemplate+"\",\"Targets\":[\""+host+"\"]}";
   public System.Threading.Tasks.Task<(int Code,string Output)> Status(TimeSpan d,System.Threading.CancellationToken ct)=>
    System.Threading.Tasks.Task.FromResult((0,"{\"Active\":true,\"State\":\"DNS active\",\"Servers\":[\""+ServerIp+"\"],\"Template\":\""+JournalTemplate+"\",\"Targets\":[\""+host+"\"]}"));
   public System.Threading.Tasks.Task<ProviderProbe> Provider(string[] s,string t,System.Threading.CancellationToken ct){
    if(SwitchJournalTemplateAfterProvider!=null)switched=true;
    var v6Dict=ansV6.Length>0?new Dictionary<string,string[]>{{host,ansV6}}:new Dictionary<string,string[]>();
    return System.Threading.Tasks.Task.FromResult(new ProviderProbe{
     Validated=new[]{ServerIp},
     Template=ProviderTemplate??JournalTemplate,
     ContextStale=ProviderContextStale,
     Answers=new Dictionary<string,string[]>{{host,ans}},
     AnswersV6=v6Dict,
     ValidatedAnswersV6=new Dictionary<string,string[]>(v6Dict)
    });
   }
   public System.Threading.Tasks.Task<string[]> SystemAnswers(string h,System.Threading.CancellationToken ct){
    if(ThrowSysTimeout)throw new OperationCanceledException("simulated DNS timeout");
    return System.Threading.Tasks.Task.FromResult(sys);
   }
   public System.Threading.Tasks.Task<string[]> SystemIpv6(string h,bool hostsAware,System.Threading.CancellationToken ct)=>
    System.Threading.Tasks.Task.FromResult(sys6);
   public System.Threading.Tasks.Task<bool?> VerifyAltHostTlsAsync(string ip,string h,System.Threading.CancellationToken ct)=>
    tls!=null?tls(ip,h,ct):System.Threading.Tasks.Task.FromResult<bool?>(false);
  }
  sealed class F12CandidateTransport:IBenchTransport {
   readonly string[] hosts;readonly string primary;readonly string[] aAddrs,aaaaAddrs;
   public string ForceCode;
   public F12CandidateTransport(string[] hs,string p,string[] a,string[] a6){hosts=hs;primary=p;aAddrs=a;aaaaAddrs=a6;}
   public System.Threading.Tasks.Task<TlsInfo> HandshakeAsync(ProfileSpec p,string server,int timeoutMs,System.Threading.CancellationToken ct)=>
    System.Threading.Tasks.Task.FromResult(new TlsInfo{Ok=true,ConnectMs=5,HandshakeMs=10});
   public System.Threading.Tasks.Task<Reply> QueryAsync(ProfileSpec p,string server,string host,int type,int timeoutMs,System.Threading.CancellationToken ct){
    ct.ThrowIfCancellationRequested();
    if(ForceCode!=null)return System.Threading.Tasks.Task.FromResult(new Reply{Code=ForceCode,Host=host,Type=type,Server=server,Transport="DoH",Addresses=Array.Empty<string>(),Milliseconds=5});
    string[] addrs=type==28?aaaaAddrs:(host=="www.microsoft.com"?new[]{"193.233.112.99"}:aAddrs);
    return System.Threading.Tasks.Task.FromResult(new Reply{Code=addrs.Length>0?"DNS_OK":"DNS_NODATA",Host=host,Type=type,Server=server,Transport="DoH",Addresses=addrs,Milliseconds=10});
   }
   public System.Threading.Tasks.Task<TlsInfo> AnswerTlsAsync(ProfileSpec p,string ip,string host,int timeoutMs,System.Threading.CancellationToken ct)=>
    System.Threading.Tasks.Task.FromResult(new TlsInfo{Ok=true,ConnectMs=5,HandshakeMs=10,HttpCode=200,HttpStatus="TLS_OK_HTTP_200"});
  }
  sealed class F12SlotBenchTransport:IBenchTransport {
   readonly System.Collections.Concurrent.ConcurrentDictionary<string,System.Collections.Concurrent.ConcurrentBag<string>> seen;
   readonly string ipA,ipB;
   public F12SlotBenchTransport(System.Collections.Concurrent.ConcurrentDictionary<string,System.Collections.Concurrent.ConcurrentBag<string>> s,string a,string b){seen=s;ipA=a;ipB=b;}
   void Record(ProfileSpec p)=>seen.GetOrAdd(p.Id,_=>new System.Collections.Concurrent.ConcurrentBag<string>()).Add(p.Template);
   public System.Threading.Tasks.Task<TlsInfo> HandshakeAsync(ProfileSpec p,string server,int timeoutMs,System.Threading.CancellationToken ct){
    Record(p);return System.Threading.Tasks.Task.FromResult(new TlsInfo{Ok=true,ConnectMs=5,HandshakeMs=10});
   }
   public System.Threading.Tasks.Task<Reply> QueryAsync(ProfileSpec p,string server,string host,int type,int timeoutMs,System.Threading.CancellationToken ct){
    Record(p);
    // P1: simulate one server timeout to verify dual-pin resilience.
    if(p.Slot=="P1"&&server=="164.5.224.81")
     return System.Threading.Tasks.Task.FromResult(new Reply{Code="HTTPS_TIMEOUT",Host=host,Type=type,Server=server,Transport="DoH",Addresses=Array.Empty<string>(),Milliseconds=100});
    return System.Threading.Tasks.Task.FromResult(new Reply{Code="DNS_OK",Host=host,Type=type,Server=server,Transport="DoH",Addresses=new[]{p.Slot=="P6"&&server=="31.58.216.201"?ipB:ipA},Milliseconds=15});
   }
   public System.Threading.Tasks.Task<TlsInfo> AnswerTlsAsync(ProfileSpec p,string ip,string host,int timeoutMs,System.Threading.CancellationToken ct){
    Record(p);
    if(p.Slot=="P9"){
     var ti=new TlsInfo{Ok=true,ConnectMs=5,HandshakeMs=10};ti.ApplyHttpProbe("TLS_OK_HTTP_302_ANTIBOT");
     return System.Threading.Tasks.Task.FromResult(ti);
    }
    var ok=new TlsInfo{Ok=true,ConnectMs=5,HandshakeMs=10};ok.ApplyHttpProbe("TLS_OK_HTTP_200");
    return System.Threading.Tasks.Task.FromResult(ok);
   }
  }
  sealed class G6OnlyBProbe:IHealthProbe {
   readonly string host;readonly string[] verified;
   public G6OnlyBProbe(string h,string[] v){host=h;verified=v;}
   public string Journal()=>"{\"Phase\":\"Active\",\"Servers\":[\"193.233.112.1\"],\"Template\":\"https://dns.example.test/dns-query\",\"Targets\":[\""+host+"\"]}";
   public System.Threading.Tasks.Task<(int Code,string Output)> Status(TimeSpan d,System.Threading.CancellationToken ct)=>
    System.Threading.Tasks.Task.FromResult((0,"{\"Active\":true,\"State\":\"DNS active\",\"Servers\":[\"193.233.112.1\"],\"Template\":\"https://dns.example.test/dns-query\",\"Targets\":[\""+host+"\"]}"));
   public System.Threading.Tasks.Task<ProviderProbe> Provider(string[] s,string t,System.Threading.CancellationToken ct)=>
    System.Threading.Tasks.Task.FromResult(new ProviderProbe{Validated=new[]{"193.233.112.1"},Answers=new Dictionary<string,string[]>{{host,verified}}});
   public System.Threading.Tasks.Task<string[]> SystemAnswers(string h,System.Threading.CancellationToken ct)=>
    System.Threading.Tasks.Task.FromResult(new[]{"193.233.112.11"});
   public System.Threading.Tasks.Task<string[]> SystemIpv6(string h,bool hostsAware,System.Threading.CancellationToken ct)=>
    System.Threading.Tasks.Task.FromResult(Array.Empty<string>());
   public System.Threading.Tasks.Task<bool?> VerifyAltHostTlsAsync(string ip,string h,System.Threading.CancellationToken ct)=>
    System.Threading.Tasks.Task.FromResult<bool?>(ip=="193.233.112.10");
  }
 }
}
