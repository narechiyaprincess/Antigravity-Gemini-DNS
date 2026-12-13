using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;

namespace AGDNS {
 // O1-01 (C01): immutable state snapshot over the nine spec areas
 // (docs/v1.3.0/STATE_DIAGNOSTICS_AND_RECOVERY.md). A snapshot captured under one
 // context is history only: once network/config/generation/scope move on it
 // classifies Stale and can never produce a Verified verdict for the new context.
 public enum ConfigurationState { Unconfigured, Ready, Invalid, Unsupported }
 public enum SystemChangesState { NoOwnedChanges, Applying, Applied, Partial, Restoring, Drift, Unknown }
 public enum ConnectionModeState { Direct, ManagedDoH, HostsReserve, Mixed, Uncertain }
 public enum VerificationState { NotRun, Running, Verified, Degraded, Blocked, Stale, Unknown }
 public enum ClientState { NotSelected, NotFound, Installed, Running, AppResponseObserved, Error, Unknown }
 public enum PatcherState { Unchecked, Scanning, Eligible, Unsupported, Patched, Superseded, InProgress, RecoveryRequired }
 public enum RecoveryState { None, Available, Required, BlockedByDrift, Running, Confirmed }
 public enum BackgroundTaskState { Queued, Running, CancelRequested, Reconciling, Terminal }
 public enum UpdateAreaState { Unknown, Checking, Available, Staged, AwaitingReady, Committed, RolledBack, RecoveryRequired }

 public enum SnapshotClassification { Current, Stale, Unknown }
 public enum VerificationVerdict { Verified, Degraded, Blocked, Pending, Partial, Stale, Unknown, NotRun }

 public static class SnapshotReasons {
  public const string ContextCurrent="CONTEXT_CURRENT";
  public const string ContextUnknown="CONTEXT_UNKNOWN";
  public const string NetworkChanged="NETWORK_REVISION_CHANGED";
  public const string ConfigChanged="CONFIG_REVISION_CHANGED";
  public const string Superseded="SNAPSHOT_SUPERSEDED";
  public const string ScopeChanged="SCOPE_CHANGED";
 }

 public sealed class SnapshotContext {
  public string OperationId{get;}
  public string NetworkRevision{get;}
  public string ConfigRevision{get;}
  public long Generation{get;}
  public ImmutableArray<string> Scope{get;}
  public DateTimeOffset CapturedUtc{get;}
  public SnapshotContext(string operationId,string networkRevision,string configRevision,long generation,IEnumerable<string> scope,DateTimeOffset capturedUtc){
   OperationId=operationId;NetworkRevision=networkRevision;ConfigRevision=configRevision;Generation=generation;
   Scope=NormalizeScope(scope);CapturedUtc=capturedUtc;
  }
  internal static ImmutableArray<string> NormalizeScope(IEnumerable<string> scope){
   if(scope==null)return ImmutableArray<string>.Empty;
   return scope.Where(s=>!string.IsNullOrWhiteSpace(s)).Select(s=>s.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(s=>s,StringComparer.OrdinalIgnoreCase).ToImmutableArray();
  }
  public bool HasIdentity=>!string.IsNullOrWhiteSpace(OperationId)&&!string.IsNullOrWhiteSpace(NetworkRevision)&&!string.IsNullOrWhiteSpace(ConfigRevision);
  public (SnapshotClassification Kind,string Reason) ClassifyAgainst(SnapshotContext current){
   if(current==null||!HasIdentity||!current.HasIdentity)return (SnapshotClassification.Unknown,SnapshotReasons.ContextUnknown);
   if(!string.Equals(NetworkRevision,current.NetworkRevision,StringComparison.Ordinal))return (SnapshotClassification.Stale,SnapshotReasons.NetworkChanged);
   if(!string.Equals(ConfigRevision,current.ConfigRevision,StringComparison.Ordinal))return (SnapshotClassification.Stale,SnapshotReasons.ConfigChanged);
   if(Generation!=current.Generation||!string.Equals(OperationId,current.OperationId,StringComparison.Ordinal))return (SnapshotClassification.Stale,SnapshotReasons.Superseded);
   if(!Scope.SequenceEqual(current.Scope,StringComparer.OrdinalIgnoreCase))return (SnapshotClassification.Stale,SnapshotReasons.ScopeChanged);
   return (SnapshotClassification.Current,SnapshotReasons.ContextCurrent);
  }
 }

 public sealed class LayerVerification {
  public string LayerId{get;}
  public VerificationState State{get;}
  public string ReasonCode{get;}
  public ImmutableArray<string> Scope{get;}
  public DateTimeOffset ObservedUtc{get;}
  public LayerVerification(string layerId,VerificationState state,string reasonCode,IEnumerable<string> scope,DateTimeOffset observedUtc){
   LayerId=layerId;State=state;ReasonCode=reasonCode??"";Scope=SnapshotContext.NormalizeScope(scope);ObservedUtc=observedUtc;
  }
 }

 public sealed class StateSnapshot {
  public SnapshotContext Context{get;}
  public ConfigurationState Configuration{get;}
  public SystemChangesState SystemChanges{get;}
  public ConnectionModeState Connection{get;}
  public ClientState Client{get;}
  public PatcherState Patcher{get;}
  public RecoveryState Recovery{get;}
  public BackgroundTaskState Background{get;}
  public UpdateAreaState Update{get;}
  public ImmutableArray<LayerVerification> Verification{get;}
  public StateSnapshot(SnapshotContext context,ConfigurationState configuration,SystemChangesState systemChanges,ConnectionModeState connection,
   ClientState client,PatcherState patcher,RecoveryState recovery,BackgroundTaskState background,UpdateAreaState update,IEnumerable<LayerVerification> verification){
   Context=context??throw new ArgumentNullException(nameof(context));
   Configuration=configuration;SystemChanges=systemChanges;Connection=connection;Client=client;Patcher=patcher;Recovery=recovery;Background=background;Update=update;
   Verification=verification==null?ImmutableArray<LayerVerification>.Empty:verification.ToImmutableArray();
  }
  // Truth table (O1-01/D01): stale/unknown context is never Verified. Blocked and
  // Degraded outrank Pending; Pending outranks Partial; Verified requires every
  // required layer present, Verified, and jointly covering the snapshot scope.
  public (VerificationVerdict Verdict,string Reason) EvaluateVerification(SnapshotContext current,IEnumerable<string> requiredLayers){
   var (kind,reason)=Context.ClassifyAgainst(current);
   if(kind!=SnapshotClassification.Current)return (VerificationVerdict.Stale,reason);
   var required=(requiredLayers??Enumerable.Empty<string>()).Where(s=>!string.IsNullOrWhiteSpace(s)).Select(s=>s.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
   if(required.Count==0)return (VerificationVerdict.Unknown,"LAYER_MISSING:none-required");
   var byId=new Dictionary<string,LayerVerification>(StringComparer.OrdinalIgnoreCase);
   foreach(var layer in Verification)if(layer!=null&&!string.IsNullOrWhiteSpace(layer.LayerId)&&!byId.ContainsKey(layer.LayerId))byId[layer.LayerId]=layer;
   var missing=required.FirstOrDefault(id=>!byId.ContainsKey(id));
   var present=required.Where(byId.ContainsKey).Select(id=>byId[id]).ToList();
   var blocked=present.FirstOrDefault(l=>l.State==VerificationState.Blocked);
   if(blocked!=null)return (VerificationVerdict.Blocked,ReasonOf(blocked,"LAYER_BLOCKED"));
   var degraded=present.FirstOrDefault(l=>l.State==VerificationState.Degraded);
   if(degraded!=null)return (VerificationVerdict.Degraded,ReasonOf(degraded,"LAYER_DEGRADED"));
   var running=present.FirstOrDefault(l=>l.State==VerificationState.Running);
   if(running!=null)return (VerificationVerdict.Pending,"LAYER_RUNNING:"+running.LayerId);
   if(missing!=null)return (present.Any(l=>l.State==VerificationState.Verified)?VerificationVerdict.Partial:VerificationVerdict.Unknown,"LAYER_MISSING:"+missing);
   if(present.All(l=>l.State==VerificationState.Verified)){
    var covered=new HashSet<string>(present.SelectMany(l=>l.Scope),StringComparer.OrdinalIgnoreCase);
    if(Context.Scope.Length>0&&Context.Scope.Any(s=>!covered.Contains(s)))return (VerificationVerdict.Partial,"SCOPE_PARTIAL");
    return (VerificationVerdict.Verified,"ALL_LAYERS_VERIFIED");
   }
   if(present.All(l=>l.State==VerificationState.NotRun))return (VerificationVerdict.NotRun,"LAYER_NOT_RUN:"+present[0].LayerId);
   if(present.Any(l=>l.State==VerificationState.Verified))return (VerificationVerdict.Partial,"LAYER_INCOMPLETE:"+present.First(l=>l.State!=VerificationState.Verified).LayerId);
   if(present.Any(l=>l.State==VerificationState.Stale))return (VerificationVerdict.Partial,"LAYER_STALE:"+present.First(l=>l.State==VerificationState.Stale).LayerId);
   return (VerificationVerdict.Unknown,"LAYER_UNKNOWN:"+present[0].LayerId);
  }
  static string ReasonOf(LayerVerification layer,string fallback)=>string.IsNullOrWhiteSpace(layer.ReasonCode)?fallback:layer.ReasonCode;
 }

 // O1-02 (C01/R03): the single semantic projection every surface must read instead of
 // recomputing its own booleans. The four stages are deliberately distinct:
 // Configured (a valid local configuration exists) is not Checking, Checking is not
 // TransportVerified, and TransportVerified (fresh DNS/TLS for the current context) is
 // not ClientResponded — only an actual client observation sets the last one.
 public sealed class StatusProjection {
  public VerificationVerdict Verdict{get;}
  public string ReasonCode{get;}
  public bool Configured{get;}
  public bool Checking{get;}
  public bool TransportVerified{get;}
  public bool ClientResponded{get;}
  StatusProjection(VerificationVerdict verdict,string reasonCode,bool configured,bool checking,bool transportVerified,bool clientResponded){
   Verdict=verdict;ReasonCode=reasonCode;Configured=configured;Checking=checking;TransportVerified=transportVerified;ClientResponded=clientResponded;
  }
  public string SemanticStage=>ClientResponded?"CLIENT_RESPONDED":TransportVerified?"TRANSPORT_VERIFIED":Checking?"CHECKING":Configured?"CONFIGURED":"NOT_CONFIGURED";
  public static StatusProjection Project(StateSnapshot snapshot,SnapshotContext current,IEnumerable<string> requiredLayers){
   if(snapshot==null)throw new ArgumentNullException(nameof(snapshot));
   var required=(requiredLayers??Enumerable.Empty<string>()).ToList();
   var (verdict,reason)=snapshot.EvaluateVerification(current,required);
   bool anyRunning=snapshot.Verification.Any(l=>l.State==VerificationState.Running&&required.Any(r=>string.Equals(r,l.LayerId,StringComparison.OrdinalIgnoreCase)));
   bool checking=verdict==VerificationVerdict.Pending||anyRunning
    ||snapshot.Background==BackgroundTaskState.Queued||snapshot.Background==BackgroundTaskState.Running
    ||snapshot.Background==BackgroundTaskState.CancelRequested||snapshot.Background==BackgroundTaskState.Reconciling;
   return new StatusProjection(verdict,reason,snapshot.Configuration==ConfigurationState.Ready,checking,
    verdict==VerificationVerdict.Verified,snapshot.Client==ClientState.AppResponseObserved);
  }
 }
}
