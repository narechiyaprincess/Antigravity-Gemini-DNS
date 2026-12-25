using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Net.NetworkInformation;

namespace AGDNS {
 public static partial class OfflineTests {
  internal static int RunRouteContextContracts() {
   int checks=0;
   void Assert(bool ok,string name){if(!ok)throw new Exception("B203_FAIL "+name);checks++;Console.WriteLine("PASS "+name);}
   EvidenceContext.NicView Nic(string id,int index,string address)=>new(id,NetworkInterfaceType.Ethernet,true,index,new[]{address},new[]{"192.168.0.1"},new[]{"192.168.0.1"},true,new[]{"192.168.0.1"});
   var primary=Nic("primary",5,"192.168.0.10");var provider=Nic("provider",11,"192.168.0.40");var target=Nic("target",17,"192.168.0.50");
   string[] pins={"8.8.8.8"};string[] targets={"8.8.8.8","1.1.1.1"};
   RouteContext Snapshot(EvidenceContext.NicView p,EvidenceContext.NicView t,IEnumerable<string> destinations,bool splitTarget=false,int secondaryIndex=11)=>
    RouteContext.Project(new[]{primary,p,t},5,destinations,ip=>new RouteContext.SelectedRoute(ip.ToString()=="1.1.1.1"&&splitTarget?17:secondaryIndex,ip.ToString()=="1.1.1.1"&&splitTarget?t:p));
   var before=Snapshot(provider,target,pins);
   Assert(before?.Hash!=null,"known provider route produces snapshot");
   foreach(var changed in new[]{provider with{Addresses=new[]{"192.168.0.99"}},provider with{Dns=new[]{"1.1.1.1"}},provider with{DhcpServers=new[]{"192.168.0.254"}},provider with{Id="replacement-provider"},provider with{Gateways=new[]{"192.168.0.254"}}})
    Assert(Snapshot(changed,target,pins)?.Hash!=before.Hash,"selected secondary identity change invalidates preview "+checks);
   bool unrelated=true;for(int n=0;n<20;n++)if(Snapshot(provider,target with{Up=n%2==0,Addresses=new[]{"192.168.0."+(60+n)}},pins)?.Hash!=before.Hash)unrelated=false;
   Assert(unrelated,"twenty genuinely unrelated secondary churn snapshots preserve route digest");
   var split=Snapshot(provider,target,targets,true);
   Assert(split?.Hash!=null&&split.Hash!=before.Hash,"target destinations are bound separately from provider pins");
   Assert(Snapshot(provider,target with{Addresses=new[]{"192.168.0.99"}},targets,true)?.Hash!=split.Hash,"target-only secondary same-gateway identity change invalidates preview");
   Assert(RouteContext.Project(new[]{primary,provider,target},5,targets,ip=>new RouteContext.SelectedRoute(ip.ToString()=="1.1.1.1"?5:11,ip.ToString()=="1.1.1.1"?primary:provider))?.Hash!=split.Hash,"target route move invalidates while provider/primary remain unchanged");
   var dual=Snapshot(provider,target,new[]{"8.8.8.8","2001:4860:4860::8888"},secondaryIndex:77);
   Assert(dual?.Routes.Length==2&&dual.Routes.All(r=>r.Contains("@77:")),"family-specific interface index may alias a captured NIC with another IPv4 index");
   Assert(Snapshot(provider,target,new[]{"2001:4860:4860::8888"},secondaryIndex:77)?.Hash!=null,"IPv6-only destination projection can be known without claiming application readiness");
   Assert(Snapshot(provider,target,targets.Reverse(),true)?.Hash==split.Hash&&Snapshot(provider,target,targets.Concat(targets),true)?.Hash==split.Hash,"destination order and duplicates do not change binding");
   Assert(Snapshot(provider,target,new[]{"2001:4860:4860:0:0:0:0:8888"})?.Hash==Snapshot(provider,target,new[]{"2001:4860:4860::8888"})?.Hash,"equivalent IPv6 text normalizes before hashing");
   Assert(RouteContext.Project(new[]{primary},5,pins,_=>null)==null&&RouteContext.Project(new[]{primary},5,pins,_=>new RouteContext.SelectedRoute(-1,primary))==null,"valid destination with failed route API remains Unknown");
   Assert(RouteContext.Project(new[]{primary},5,pins,_=>new RouteContext.SelectedRoute(5,null))==null&&RouteContext.Project(new[]{primary},5,pins,_=>new RouteContext.SelectedRoute(5,provider))==null,"missing or foreign snapshot interface is Unknown");
   Assert(Snapshot(provider with{Up=false},target,pins)==null,"down selected interface cannot produce a usable route hash");
   Assert(Snapshot(provider,target,Array.Empty<string>())==null&&Snapshot(provider,target,new[]{"not-an-ip"})==null,"empty or invalid destination set is Unknown");
   Assert(RouteContext.CanonicalAddresses(Enumerable.Range(1,129).Select(i=>"8.8.0."+i))==null,"oversized route set refuses rather than truncates");
   Candidate CandidateRow(string server,string address)=>new Candidate{Server=server,DohValidated=true,TargetAnswers=new Dictionary<string,string[]>{{"fixture.test",new[]{address}}},TargetValidatedAddresses=new Dictionary<string,string[]>{{"fixture.test",new[]{address}}}};
   var selected=CandidateRow("8.8.8.8","1.1.1.1");var other=CandidateRow("9.9.9.9","4.4.4.4");
   var bound=LiveAssistedBackend.PreparedRouteDestinations(pins,new[]{selected,other});
   Assert(bound.SequenceEqual(new[]{"1.1.1.1","8.8.8.8"}),"only selected validated provider target observations enter immutable preparation");
   selected.DohTlsV6="Not tested";selected.TargetAAAA=new[]{"2001:4860:4860::8888"};
   Assert(!LiveAssistedBackend.PreparedRouteDestinations(pins,new[]{selected}).Contains(selected.TargetAAAA[0]),"unvalidated optional IPv6 is not promoted to a verified route binding");
   selected.DohTlsV6="TLS_OK_HTTP_200";
   selected.TargetAnswersV6=new System.Collections.Generic.Dictionary<string,string[]>{{"second.example",new[]{"2606:4700:4700::1111"}}};
   // F12: raw TargetAnswersV6/TargetAAAA without TargetValidatedAddressesV6 must refuse, never promote unvalidated IPv6.
   bool refusedV6=false;try{LiveAssistedBackend.PreparedRouteDestinations(pins,new[]{selected});}catch(FormatException){refusedV6=true;}
   Assert(refusedV6,"F12: raw TargetAnswersV6/TargetAAAA without TargetValidatedAddressesV6 refused");
   selected.TargetValidatedAddressesV6=new System.Collections.Generic.Dictionary<string,string[]>{{"fixture.test",new[]{selected.TargetAAAA[0]}},{"second.example",new[]{"2606:4700:4700::1111"}}};
   Assert(LiveAssistedBackend.PreparedRouteDestinations(pins,new[]{selected}).Contains("2606:4700:4700::1111"),"additional IPv6 targets are bound before UAC");
   Assert(LiveAssistedBackend.PreparedRouteDestinations(pins,new[]{selected}).Contains(selected.TargetAAAA[0]),"explicitly validated first IPv6 destination is bound");
   selected.ContextStale=true;
   bool refusedStale=false;try{LiveAssistedBackend.PreparedRouteDestinations(pins,new[]{selected});}catch(FormatException){refusedStale=true;}
   Assert(refusedStale,"F12: ContextStale candidate refused for route preparation");
   selected.ContextStale=false;
   bool refused=false;try{LiveAssistedBackend.PreparedRouteDestinations(pins,new[]{CandidateRow("8.8.8.8","10.0.0.1")});}catch(FormatException){refused=true;}
   Assert(refused,"nonpublic target metadata cannot authorize route preview");
   refused=false;try{LiveAssistedBackend.PreparedRouteDestinations(pins,Array.Empty<Candidate>());}catch(FormatException){refused=true;}
   Assert(refused,"missing selected target observation refuses preparation");
   // F12: A+B mixed where only A is validated must not silently promote B into route destinations;
   // P9<->P25 and P11<->P27<->P29 share IPs with distinct endpoints.
   {
    var mixedAOnly=new Candidate{
     Server="153.80.200.170",DohValidated=true,
     TargetAnswers=new Dictionary<string,string[]>{{"fixture.test",new[]{"193.233.112.10","193.233.112.11"}}},
     TargetValidatedAddresses=new Dictionary<string,string[]>{{"fixture.test",new[]{"193.233.112.10"}}},
     TargetValidatedA=new Dictionary<string,string>{{"fixture.test","193.233.112.10"}}
    };
    var boundMixed=LiveAssistedBackend.PreparedRouteDestinations(new[]{"153.80.200.170"},new[]{mixedAOnly});
    Assert(boundMixed.Contains("193.233.112.10")&&!boundMixed.Contains("193.233.112.11"),"F12: PreparedRouteDestinations binds only validated IP A, excluding unvalidated sibling B");
   }
   Console.WriteLine("B203_ROUTE_AVAILABLE_PASS "+checks+"; native split/churn/next-hop qualification NOT VERIFIED");return 0;
  }
  internal static int RunStateSnapshotContracts() {
   int checks=0;
   void Assert(bool ok,string name){if(!ok)throw new Exception("O101_FAIL "+name);checks++;Console.WriteLine("PASS "+name);}
   var now=DateTimeOffset.UtcNow;
   SnapshotContext Ctx(string op="op1",string net="net-a",string cfg="cfg-1",long gen=7,IEnumerable<string> scope=null)=>
    new SnapshotContext(op,net,cfg,gen,scope??new[]{"antigravity","gemini"},now);
   LayerVerification Layer(string id,VerificationState state,string reason="",IEnumerable<string> scope=null)=>
    new LayerVerification(id,state,reason,scope??new[]{"antigravity","gemini"},now);
   StateSnapshot Snap(SnapshotContext ctx,params LayerVerification[] layers)=>
    new StateSnapshot(ctx,ConfigurationState.Ready,SystemChangesState.Applied,ConnectionModeState.ManagedDoH,
     ClientState.Installed,PatcherState.Unchecked,RecoveryState.None,BackgroundTaskState.Terminal,UpdateAreaState.Unknown,layers);
   string[] required={"dns","tls"};
   var current=Ctx();
   var allVerified=Snap(Ctx(),Layer("dns",VerificationState.Verified),Layer("tls",VerificationState.Verified));
   var verdict=allVerified.EvaluateVerification(current,required);
   Assert(verdict.Verdict==VerificationVerdict.Verified&&verdict.Reason=="ALL_LAYERS_VERIFIED","O1-01 current context with all layers verified and full scope is Verified");
   // Late positive answer after the network moved on (MODEL_BRIEF scenario): history, never current proof.
   var late=allVerified.EvaluateVerification(Ctx(net:"net-b"),required);
   Assert(late.Verdict==VerificationVerdict.Stale&&late.Reason==SnapshotReasons.NetworkChanged,"O1-01 late verified layers from network A are Stale after network B");
   var cfgLate=allVerified.EvaluateVerification(Ctx(cfg:"cfg-2"),required);
   Assert(cfgLate.Verdict==VerificationVerdict.Stale&&cfgLate.Reason==SnapshotReasons.ConfigChanged,"O1-01 profile/config change makes verified layers Stale");
   var genLate=allVerified.EvaluateVerification(Ctx(gen:8),required);
   Assert(genLate.Verdict==VerificationVerdict.Stale&&genLate.Reason==SnapshotReasons.Superseded,"O1-01 superseded generation is Stale");
   var scopeLate=allVerified.EvaluateVerification(Ctx(scope:new[]{"antigravity"}),required);
   Assert(scopeLate.Verdict==VerificationVerdict.Stale&&scopeLate.Reason==SnapshotReasons.ScopeChanged,"O1-01 scope change is Stale");
   var unknownCtx=allVerified.EvaluateVerification(Ctx(net:null),required);
   Assert(unknownCtx.Verdict!=VerificationVerdict.Verified&&unknownCtx.Reason==SnapshotReasons.ContextUnknown,"O1-01 unknown current context can never be Verified");
   var mixedScope=Snap(Ctx(),Layer("dns",VerificationState.Verified,scope:new[]{"antigravity"}),Layer("tls",VerificationState.Verified,scope:new[]{"antigravity"}));
   var mixed=mixedScope.EvaluateVerification(current,required);
   Assert(mixed.Verdict==VerificationVerdict.Partial&&mixed.Reason=="SCOPE_PARTIAL","O1-01 verified only for a subset of the requested scope is Partial, not Verified");
   var pending=Snap(Ctx(),Layer("dns",VerificationState.Running),Layer("tls",VerificationState.Verified));
   var pendingVerdict=pending.EvaluateVerification(current,required);
   Assert(pendingVerdict.Verdict==VerificationVerdict.Pending&&pendingVerdict.Reason=="LAYER_RUNNING:dns","O1-01 a running layer is Pending");
   var blocked=Snap(Ctx(),Layer("dns",VerificationState.Blocked,"DNS_BLOCKED_BY_POLICY"),Layer("tls",VerificationState.Verified));
   var blockedVerdict=blocked.EvaluateVerification(current,required);
   Assert(blockedVerdict.Verdict==VerificationVerdict.Blocked&&blockedVerdict.Reason=="DNS_BLOCKED_BY_POLICY","O1-01 blocked layer keeps its exact reason code");
   var degraded=Snap(Ctx(),Layer("dns",VerificationState.Degraded,"DNS_SLOW"),Layer("tls",VerificationState.Verified));
   Assert(degraded.EvaluateVerification(current,required).Verdict==VerificationVerdict.Degraded,"O1-01 degraded layer is Degraded, not Verified");
   var partial=Snap(Ctx(),Layer("dns",VerificationState.Verified),Layer("tls",VerificationState.Unknown));
   var partialVerdict=partial.EvaluateVerification(current,required);
   Assert(partialVerdict.Verdict==VerificationVerdict.Partial&&partialVerdict.Reason=="LAYER_INCOMPLETE:tls","O1-01 verified plus unknown is Partial");
   var missing=Snap(Ctx(),Layer("dns",VerificationState.Verified));
   var missingVerdict=missing.EvaluateVerification(current,required);
   Assert(missingVerdict.Verdict==VerificationVerdict.Partial&&missingVerdict.Reason=="LAYER_MISSING:tls","O1-01 missing required layer with one verified is Partial");
   var notRun=Snap(Ctx(),Layer("dns",VerificationState.NotRun),Layer("tls",VerificationState.NotRun));
   Assert(notRun.EvaluateVerification(current,required).Verdict==VerificationVerdict.NotRun,"O1-01 all NotRun layers are NotRun");
   var unknown=Snap(Ctx(),Layer("dns",VerificationState.Unknown),Layer("tls",VerificationState.Unknown));
   Assert(unknown.EvaluateVerification(current,required).Verdict==VerificationVerdict.Unknown,"O1-01 all Unknown layers are Unknown");
   var staleLayer=Snap(Ctx(),Layer("dns",VerificationState.Stale),Layer("tls",VerificationState.Unknown));
   Assert(staleLayer.EvaluateVerification(current,required).Reason=="LAYER_STALE:dns","O1-01 stale layer is reported with its layer id");
   var scopeList=new List<string>{"antigravity","gemini"};
   var immutableCtx=Ctx(scope:scopeList);scopeList.Add("browser");scopeList.Clear();
   Assert(immutableCtx.Scope.Length==2,"O1-01 context scope is a defensive copy");
   var layerList=new List<LayerVerification>{Layer("dns",VerificationState.Verified)};
   var immutableSnap=Snap(Ctx(),layerList.ToArray());layerList.Clear();
   Assert(immutableSnap.Verification.Length==1&&immutableSnap.Configuration==ConfigurationState.Ready&&immutableSnap.Connection==ConnectionModeState.ManagedDoH&&immutableSnap.Update==UpdateAreaState.Unknown,"O1-01 snapshot stores the nine spec areas immutably");
   // O1-02 projection: one pure function of (snapshot, current context) — every surface
   // reading it gets identical fields/codes; the four semantic stages stay distinct.
   var projVerified=StatusProjection.Project(allVerified,current,required);
   Assert(projVerified.Configured&&projVerified.TransportVerified&&!projVerified.ClientResponded&&projVerified.SemanticStage=="TRANSPORT_VERIFIED","O1-02 verified transport is not a client response");
   var clientSnap=Snap(Ctx(),Layer("dns",VerificationState.Verified),Layer("tls",VerificationState.Verified));
   var clientFull=new StateSnapshot(Ctx(),ConfigurationState.Ready,SystemChangesState.Applied,ConnectionModeState.ManagedDoH,ClientState.AppResponseObserved,PatcherState.Unchecked,RecoveryState.None,BackgroundTaskState.Terminal,UpdateAreaState.Unknown,clientSnap.Verification);
   var projClient=StatusProjection.Project(clientFull,current,required);
   Assert(projClient.ClientResponded&&projClient.SemanticStage=="CLIENT_RESPONDED","O1-02 only an actual client observation yields CLIENT_RESPONDED");
   var projLate=StatusProjection.Project(allVerified,Ctx(net:"net-b"),required);
   Assert(!projLate.TransportVerified&&projLate.Verdict==VerificationVerdict.Stale&&projLate.ReasonCode==SnapshotReasons.NetworkChanged&&projLate.SemanticStage=="CONFIGURED","O1-02 late verified layers from network A project as configured-but-stale on network B, never transport-verified");
   var projPending=StatusProjection.Project(pending,current,required);
   Assert(projPending.Checking&&!projPending.TransportVerified&&projPending.SemanticStage=="CHECKING","O1-02 running layers project as CHECKING");
   var unconfigured=new StateSnapshot(Ctx(),ConfigurationState.Unconfigured,SystemChangesState.NoOwnedChanges,ConnectionModeState.Direct,ClientState.NotSelected,PatcherState.Unchecked,RecoveryState.None,BackgroundTaskState.Terminal,UpdateAreaState.Unknown,Array.Empty<LayerVerification>());
   var projUnconfigured=StatusProjection.Project(unconfigured,current,required);
   Assert(!projUnconfigured.Configured&&projUnconfigured.SemanticStage=="NOT_CONFIGURED","O1-02 no configuration projects as NOT_CONFIGURED");
   // O1-02 remainder: Doctor and CLI surfaces read the same projection semantics.
   var dreport=new DoctorReport{Layers=new[]{new DoctorLayer{Id="dns",Level=DoctorLevel.Ok},new DoctorLayer{Id="tls",Level=DoctorLevel.Ok}},ContextRevision="ctx-1",Utc=DateTime.UtcNow};
   var dproj=dreport.SnapshotProjection();
   Assert(dproj.TransportVerified&&dproj.SemanticStage=="TRANSPORT_VERIFIED"&&!dproj.ClientResponded,"O1-02 Doctor surface: Ok layers verify transport, client response never claimed");
   var dreportBad=new DoctorReport{Layers=new[]{new DoctorLayer{Id="dns",Level=DoctorLevel.Fail},new DoctorLayer{Id="tls",Level=DoctorLevel.Ok}},ContextRevision="ctx-1",Utc=DateTime.UtcNow};
   Assert(dreportBad.SnapshotProjection().Verdict==VerificationVerdict.Blocked,"O1-02 Doctor surface: Fail layer blocks the verdict");
   var dreportSkip=new DoctorReport{Layers=new[]{new DoctorLayer{Id="dns",Level=DoctorLevel.Skipped},new DoctorLayer{Id="tls",Level=DoctorLevel.Ok}},ContextRevision="ctx-1",Utc=DateTime.UtcNow};
   Assert(!dreportSkip.SnapshotProjection().TransportVerified,"O1-02 Doctor surface: Skipped layer is Unknown, never a pass");
   string djson=dreport.ToJson();
   using(var djdoc=System.Text.Json.JsonDocument.Parse(djson)){
    Assert(djdoc.RootElement.TryGetProperty("Snapshot",out var dsnap)&&dsnap.GetProperty("SemanticStage").GetString()=="TRANSPORT_VERIFIED"&&djdoc.RootElement.TryGetProperty("Verdict",out _),"O1-02 Doctor CLI JSON carries the Snapshot projection additively, Verdict preserved");
   }
   var cliActive=Program.AppendSnapshotProjection("{\"State\":\"DNS_active\",\"Code\":\"OK\",\"Active\":true,\"JournalPhase\":\"Active\",\"Protocol\":\"DoH\",\"AltHostsActive\":false,\"TransportProof\":\"Not verified on wire\"}");
   using(var cdoc=System.Text.Json.JsonDocument.Parse(cliActive)){
    var snapEl=cdoc.RootElement.GetProperty("Snapshot");
    Assert(cdoc.RootElement.GetProperty("State").GetString()=="DNS_active"&&snapEl.GetProperty("Configured").GetBoolean()&&!snapEl.GetProperty("TransportVerified").GetBoolean()&&snapEl.GetProperty("SemanticStage").GetString()=="CONFIGURED","O1-02 CLI status surface: additive Snapshot, old fields intact, readback is not wire proof");
   }
   var cliOff=Program.AppendSnapshotProjection("{\"State\":\"Not configured\",\"Code\":\"NOT_CONFIGURED\",\"Active\":false,\"JournalPhase\":\"Restored\",\"Protocol\":\"Not configured\",\"AltHostsActive\":false,\"TransportProof\":\"Not verified on wire\"}");
   using(var cdoc2=System.Text.Json.JsonDocument.Parse(cliOff)){
    var snapEl2=cdoc2.RootElement.GetProperty("Snapshot");
    Assert(!snapEl2.GetProperty("Configured").GetBoolean()&&snapEl2.GetProperty("SemanticStage").GetString()=="NOT_CONFIGURED","O1-02 CLI status surface: unconfigured status projects NOT_CONFIGURED");
   }
   Assert(Program.AppendSnapshotProjection("not json")=="not json","O1-02 CLI status surface: unparsable engine output returned unchanged");
   Console.WriteLine("O101_STATE_SNAPSHOT_PASS "+checks);return 0;
  }
 }
}
