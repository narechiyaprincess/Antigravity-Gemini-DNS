using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 // Framed JSON service channel over the engine's stderr (requests) and stdin (responses):
 //   engine -> program (stderr): {"Svc":1,"Id":n,"Op":"...",...}
 //   program -> engine (stdin):  {"Id":n,"Ok":true,"Svc":1,"Result":...}
 // stdout stays reserved for the engine's final JSON result; non-request stderr lines are kept as error text.
 internal static class EngineChannel {
  internal const int Version=1;
  internal static bool CanPinExtraHost(string tls)=>tls!=null&&tls.StartsWith("TLS_OK",StringComparison.Ordinal)&&!Program.ProxyBlocked(tls);
  // Both directions are bounded like the worker protocol: a request or an answer never exceeds 1 MiB.
  internal const int MaximumLine=1024*1024;
  internal static readonly JsonSerializerOptions Compact=new JsonSerializerOptions{IncludeFields=true};
   // O1-03: process-wide single-flight admission for the only channel writers. The pump is
   // sequential per Attached instance, but Dispatch itself must never run two zapret mutations
   // concurrently (two channels / two callers in one process, or a future concurrent pump).
   static readonly SemaphoreSlim ZapretWriterGate=new(1,1);
   static readonly SemaphoreSlim BrowserWriterGate=new(1,1);
  const string RequestPrefix="{\"Svc\":";

  internal sealed class Attached:IDisposable {
   internal const int MaximumErrorChars=64*1024;
   readonly Process process; readonly Task pump; readonly StringBuilder errors=new StringBuilder(); readonly object writeGate=new object();
   readonly CancellationTokenSource channelCts;
   readonly bool allowZapretMutation;
   readonly bool allowBrowserMutation,allowBrowserRollback;
   IDisposable session; bool closed,errorsTruncated; int disposed,activeMutations;
   internal Attached(Process process,CancellationToken ct=default,bool allowZapretMutation=false,bool allowBrowserMutation=false,bool allowBrowserRollback=false) {
    this.process=process;
    this.allowZapretMutation=allowZapretMutation;
    this.allowBrowserMutation=allowBrowserMutation;
    this.allowBrowserRollback=allowBrowserRollback;
    channelCts=CancellationTokenSource.CreateLinkedTokenSource(ct);
    pump=Task.Run(PumpAsync);
   }
   // Everything the engine wrote to stderr that was not a service request: the terminating error text.
   internal string Errors {
    get {if(!pump.IsCompleted){try{pump.Wait(2000);}catch{}}lock(errors)return errors.ToString();}
   }
   internal Task Completion=>pump;
   // Reuse a single read-only network worker session for the entire engine run.
   void EnsureSession(JsonElement root,string operation=null) {
    lock(writeGate) {
     if(closed||Volatile.Read(ref disposed)!=0||channelCts.IsCancellationRequested)throw new IOException("ENGINE_SERVICE_CLOSED");
     if(session!=null&&!NetworkLifetime.IsCurrentSessionDead)return;
     if(session!=null){try{session.Dispose();}catch{}session=null;}
     bool hasFlags=root.TryGetProperty("Flags",out var fl)&&fl.ValueKind==JsonValueKind.Array;
     var scope=(operation=="tls-check"&&!hasFlags)?(Program.Core,Program.Gemini,Program.Google):RequestedScope(root);
     session=Program.InScope(scope.Core,scope.Gemini,scope.Google,()=>NetworkLifetime.OpenSession());
    }
   }
   // Only the marker at the very first byte makes a line a request: PowerShell's own error text never
   // starts like that, and a truncated request can never be mistaken for the engine's error output.
   internal static bool IsRequest(string line)=>line!=null&&line.StartsWith(RequestPrefix,StringComparison.Ordinal);

   void AppendErrorLine(string line) {
    lock(errors) {
     if(errorsTruncated)return;
     int remaining=MaximumErrorChars-errors.Length;
     if(remaining<=0){errorsTruncated=true;errors.Append("\n[stderr truncated]");return;}
     if(line.Length+2>remaining){
      errors.Append(line,0,Math.Max(0,remaining));
      errors.Append("\n[stderr truncated]");
      errorsTruncated=true;
      return;
     }
     errors.AppendLine(line);
    }
   }

   async Task PumpAsync() {
    try {
     string line;
     while((line=await process.StandardError.ReadLineAsync(channelCts.Token).ConfigureAwait(false))!=null) {
      if(!IsRequest(line)){AppendErrorLine(line);continue;}
      Answer(line);
     }
    }catch{}
   }
   void Answer(string line) {
    int id=0;object result=null;string error=null;bool ok=false;
    try {
     if(line.Length>MaximumLine)throw new InvalidDataException("ENGINE_SERVICE_INPUT_LIMIT");
     using var doc=JsonDocument.Parse(line);
     var root=doc.RootElement;
     if(root.ValueKind!=JsonValueKind.Object)throw new InvalidDataException("ENGINE_SERVICE_FRAME");
     if(root.TryGetProperty("Id",out var idElement)&&idElement.ValueKind==JsonValueKind.Number)id=idElement.GetInt32();
     string operation=root.TryGetProperty("Op",out var opElement)&&opElement.ValueKind==JsonValueKind.String?opElement.GetString():null;
     if(operation=="system"||operation=="system-batch"||operation=="system-hosts"||operation=="system-hosts-batch"||operation=="network"||operation=="alt-extra-resolve"||operation=="tls-check")EnsureSession(root,operation);
     bool isMut=operation=="zapret-apply"||operation=="zapret-rollback"||operation=="browser-inject"||operation=="browser-rollback";
     if(isMut)Interlocked.Increment(ref activeMutations);
     try{result=Dispatch(operation,root,channelCts.Token,allowZapretMutation,allowBrowserMutation||(allowBrowserRollback&&operation=="browser-rollback"));ok=true;}
     finally{if(isMut)Interlocked.Decrement(ref activeMutations);}
    }catch(Exception ex){error=Describe(ex);}
    Write(new{Id=id,Ok=ok,Svc=Version,Result=result,Error=ok?null:error});
   }
   void Write(object envelope) {
    string json;
    try{json=JsonSerializer.Serialize(envelope,Compact);}
    catch(Exception ex){json=JsonSerializer.Serialize(new{Id=0,Ok=false,Svc=Version,Error=Describe(ex)},Compact);}
    // A truncated answer would read as an unreadable one: refuse with a named error instead.
    if(json.Length>MaximumLine)json=JsonSerializer.Serialize(new{Id=0,Ok=false,Svc=Version,Error="ENGINE_SERVICE_OUTPUT_LIMIT"},Compact);
    lock(writeGate) {
     if(closed)return;
     try{process.StandardInput.WriteLine(json);process.StandardInput.Flush();}
     catch{closed=true;}
    }
   }
   internal bool WaitForDrain(int timeoutMs) {
    try{channelCts.Cancel();}catch{}
    lock(writeGate){closed=true;try{process.StandardInput.Close();}catch{}}
    bool done=pump.IsCompleted;
    if(!done){try{done=pump.Wait(timeoutMs);}catch{done=pump.IsCompleted;}}
    return done&&Volatile.Read(ref activeMutations)==0;
   }
   public void Dispose() {
    if(Interlocked.Exchange(ref disposed,1)!=0)return;
    try{channelCts.Cancel();}catch{}
    lock(writeGate){closed=true;try{process.StandardInput.Close();}catch{}}
    bool done=pump.IsCompleted;
    if(!done){try{done=pump.Wait(500);}catch{done=pump.IsCompleted;}}
    var owned=Interlocked.Exchange(ref session,null);try{owned?.Dispose();}catch{}
    if(done&&Volatile.Read(ref activeMutations)==0){try{channelCts.Dispose();}catch{}}
    else{pump.ContinueWith(_=>{try{channelCts.Dispose();}catch{}},TaskScheduler.Default);}
   }
  }

  static string Describe(Exception ex)=>ex.GetType().Name+": "+ex.Message;
  static InvalidDataException Frame(string name)=>new InvalidDataException("ENGINE_SERVICE_FIELD: "+name);

  static string Text(JsonElement root,string name) {
   if(!root.TryGetProperty(name,out var value)||value.ValueKind!=JsonValueKind.String)throw Frame(name);
   return value.GetString();
  }
  static string[] Texts(JsonElement root,string name) {
   if(!root.TryGetProperty(name,out var value)||value.ValueKind!=JsonValueKind.Array)throw Frame(name);
   var list=new List<string>();
   foreach(var item in value.EnumerateArray()) {
    if(item.ValueKind!=JsonValueKind.String)throw Frame(name);
    list.Add(item.GetString());
   }
   return list.ToArray();
  }
  static int Integer(JsonElement root,string name) {
   if(!root.TryGetProperty(name,out var value)||value.ValueKind!=JsonValueKind.Number)throw Frame(name);
   return value.GetInt32();
  }
  static int[] Integers(JsonElement root,string name) {
   if(!root.TryGetProperty(name,out var value)||value.ValueKind!=JsonValueKind.Array)throw Frame(name);
   var list=new List<int>();
   foreach(var item in value.EnumerateArray()) {
    if(item.ValueKind!=JsonValueKind.Number)throw Frame(name);
    list.Add(item.GetInt32());
   }
   return list.ToArray();
  }
  // The flags the engine derives from its own catalog scope (Get-GeminiArgs): they name exactly the target
  // group composition, so the program can run the preflight for the scope the engine is working on instead
  // of guessing it. At least one service is always selected, as in the window.
  internal static (bool Core,bool Gemini,bool Google) Scope(string[] flags) {
   bool gemini=flags.Contains("--gemini",StringComparer.Ordinal),google=flags.Contains("--browser",StringComparer.Ordinal),core=!flags.Contains("--no-core",StringComparer.Ordinal);
   if(!core&&!gemini&&!google)throw new ArgumentException("ENGINE_SERVICE_SCOPE");
   return (core,gemini,google);
  }

#if TESTS
  internal static Func<string,bool> MachineRootValidatorOverride;
  internal static Func<ZapretMachineVerification> MachineZapretVerifierOverride;
#endif

  static string ValidateMachineRoot(string machineRoot) {
   if(string.IsNullOrWhiteSpace(machineRoot))throw Frame("MachineRoot");
   string full=Path.GetFullPath(machineRoot);
#if TESTS
   if(MachineRootValidatorOverride!=null){
    if(!MachineRootValidatorOverride(full))throw new UnauthorizedAccessException("ENGINE_ZAPRET_ROOT_REJECTED");
    return full;
   }
#endif
   string expected=Path.GetFullPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),AppIdentity.StorageName));
   if(!string.Equals(full,expected,StringComparison.OrdinalIgnoreCase))throw new UnauthorizedAccessException("ENGINE_ZAPRET_ROOT_REJECTED");
   return full;
  }

  // The only writers on this channel. A second concurrent mutation is refused immediately
   // (never queued behind the first), and the gate is released on every outcome — fault included —
   // so a later retry is admitted once the first mutation reaches its terminal result.
   static object DispatchZapretMutation(string operation,JsonElement root,bool allowZapretMutation) {
    if(!allowZapretMutation)throw new UnauthorizedAccessException("ENGINE_ZAPRET_NOT_ADMITTED");
    if(!ZapretWriterGate.Wait(0))throw new InvalidOperationException("ENGINE_ZAPRET_MUTATION_IN_PROGRESS");
    try {
     if(operation=="zapret-apply") {
      string[] servers=Texts(root,"Servers");
      string template=Text(root,"Template");
      string[] targets=Texts(root,"Targets");
      string policy=Text(root,"RestorePolicy");
      string machineRoot=ValidateMachineRoot(Text(root,"MachineRoot"));
#if TESTS
      return ConflictResolver.ExecuteElevatedZapretApply(servers,template,targets,policy,machineRoot,MachineZapretVerifierOverride);
#else
      return ConflictResolver.ExecuteElevatedZapretApply(servers,template,targets,policy,machineRoot);
#endif
     }
     bool onlyRestoreOnDisconnect=root.TryGetProperty("OnlyRestoreOnDisconnect",out var o)&&o.ValueKind==JsonValueKind.True;
     string rollbackRoot=ValidateMachineRoot(Text(root,"MachineRoot"));
#if TESTS
     return ConflictResolver.ExecuteElevatedZapretRollback(onlyRestoreOnDisconnect,rollbackRoot,MachineZapretVerifierOverride);
#else
     return ConflictResolver.ExecuteElevatedZapretRollback(onlyRestoreOnDisconnect,rollbackRoot);
#endif
    }finally{ZapretWriterGate.Release();}
   }
   static object DispatchBrowserMutation(string operation,JsonElement root,bool allowBrowserMutation) {
    if(!allowBrowserMutation)throw new UnauthorizedAccessException("ENGINE_BROWSER_NOT_ADMITTED");
    if(!BrowserWriterGate.Wait(0))throw new InvalidOperationException("ENGINE_BROWSER_MUTATION_IN_PROGRESS");
    try {
     string machineRoot=ValidateMachineRoot(Text(root,"MachineRoot"));
     if(operation=="browser-inject") {
      string[] browserIds=Texts(root,"BrowserIds");
      bool quicCompat=root.TryGetProperty("QuicCompat",out var qc)&&qc.ValueKind==JsonValueKind.True;
      bool firefoxSplit=!root.TryGetProperty("FirefoxSplitMode",out var fs)||fs.ValueKind!=JsonValueKind.False;
      return BrowserPolicyInjector.ExecuteElevatedInject(browserIds,quicCompat,firefoxSplit,machineRoot);
     }
     string onlyId=root.TryGetProperty("OnlyBrowserId",out var oid)&&oid.ValueKind==JsonValueKind.String?oid.GetString():null;
     return BrowserPolicyInjector.ExecuteElevatedRollback(machineRoot,onlyId);
    }finally{BrowserWriterGate.Release();}
   }
   // One channel operation. Every answer is produced by vetted C# code; read-only queries work for all callers,
   // while privileged Zapret and browser policy operations require explicit admission from the elevated caller.
   internal static object Dispatch(string operation,JsonElement root,CancellationToken ct=default,bool allowZapretMutation=false,bool allowBrowserMutation=false) {
   ct.ThrowIfCancellationRequested();
   switch(operation) {
    case "system": {
     var host=Text(root,"Host");int type=Integer(root,"Type");
     var (core,gemini,google)=RequestedScope(root);
     return Program.InScope(core,gemini,google,()=>Wire.SystemQueryAsync(host,type,ct).GetAwaiter().GetResult());
    }
    case "system-hosts": {
     var host=Text(root,"Host");int type=Integer(root,"Type");
     var (core,gemini,google)=RequestedScope(root);
     return Program.InScope(core,gemini,google,()=>Wire.SystemHostsQueryAsync(host,type,ct).GetAwaiter().GetResult());
    }
    case "system-batch": {
     string[] hosts=Texts(root,"Hosts");int[] types=Integers(root,"Types");
     if(hosts.Length<1||hosts.Length>8)throw new ArgumentException("--system-dns-batch <host,host...> <A|AAAA|A,AAAA>");
     if(types.Length<1||types.Any(t=>t!=1&&t!=28))throw new ArgumentException("type");
     var (core,gemini,google)=RequestedScope(root);
     return Program.InScope(core,gemini,google,()=>{
      var jobs=hosts.Distinct(StringComparer.OrdinalIgnoreCase).SelectMany(h=>types.Distinct().Select(t=>Task.Run(()=>Wire.SystemQueryAsync(h,t,ct),ct))).ToArray();
      return Task.WhenAll(jobs).GetAwaiter().GetResult();
     });
    }
    case "system-hosts-batch": {
     string[] hosts=Texts(root,"Hosts");int[] types=Integers(root,"Types");
     if(hosts.Length<1||hosts.Length>8)throw new ArgumentException("--system-dns-batch <host,host...> <A|AAAA|A,AAAA>");
     if(types.Length<1||types.Any(t=>t!=1&&t!=28))throw new ArgumentException("type");
     var (core,gemini,google)=RequestedScope(root);
     return Program.InScope(core,gemini,google,()=>{
      var jobs=hosts.Distinct(StringComparer.OrdinalIgnoreCase).SelectMany(h=>types.Distinct().Select(t=>Task.Run(()=>Wire.SystemHostsQueryAsync(h,t,ct),ct))).ToArray();
      return Task.WhenAll(jobs).GetAwaiter().GetResult();
     });
    }
    case "network": {
     var (core,gemini,google)=RequestedScope(root);
     var servers=Texts(root,"Servers");
     string template=Text(root,"Template");
     bool includePlain=root.TryGetProperty("IncludePlain",out var plain)&&plain.ValueKind==JsonValueKind.True;
     return Program.InScope(core,gemini,google,()=>Program.Network(servers.Length>0?servers:null,string.IsNullOrWhiteSpace(template)?null:template,includePlain,ct).GetAwaiter().GetResult());
    }
    case "alt-extra-resolve": {
     var servers=Texts(root,"Servers");
     string template=Text(root,"Template");
     var hosts=Texts(root,"Hosts").Where(h=>!string.IsNullOrWhiteSpace(h)&&ConflictResolver.ExtraDiagnosticForeignHosts.Contains(h)).Distinct(StringComparer.OrdinalIgnoreCase).Take(6).ToArray();
     if(servers.Length==0||string.IsNullOrWhiteSpace(template)||hosts.Length==0)return Array.Empty<object>();
     var results=new List<object>();
     using var live=new LiveTransport();
     using var budget=CancellationTokenSource.CreateLinkedTokenSource(ct);
     budget.CancelAfter(TimeSpan.FromSeconds(7));
     var spec=new ProfileSpec{Id="alt-extra",Template=template,Servers=servers};
     var jobs=hosts.Select(async h=>{
      foreach(string srv in servers){
       try{
        var r=await live.QueryAsync(spec,srv,h,1,2800,budget.Token).ConfigureAwait(false);
        if(r.Code!="DNS_OK"||r.Addresses==null||r.Addresses.Length==0)continue;
        foreach(string ip in r.Addresses.Take(2)){
         if(!AddressPolicy.ProtectedDestination(ip)||Wire.IsDirectGoogleIpv4(ip))continue;
         string tls=await Program.Tls(ip,h,budget.Token).ConfigureAwait(false);
         if(CanPinExtraHost(tls))return (object)new{Host=h,Address=ip};
        }
       }catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
       catch{}
      }
      return null;
     }).ToArray();
     foreach(var item in Task.WhenAll(jobs).GetAwaiter().GetResult())if(item!=null)results.Add(item);
     return results.ToArray();
    }
    case "flush-dns":return new{Flushed=Wire.FlushResolverCache()};
    case "route":return new{RouteContext=EvidenceContext.RouteContext(Texts(root,"Servers"))};
    case "tls-check": {
     string host=Text(root,"Host");
     bool hasFlags=root.TryGetProperty("Flags",out var fl)&&fl.ValueKind==JsonValueKind.Array;
     bool allowed;
     if(hasFlags){
      var (core,gemini,google)=RequestedScope(root);
      allowed=!string.IsNullOrWhiteSpace(host)&&Program.InScope(core,gemini,google,()=>Wire.IsAllowedSystemQueryHost(host));
     }else{
      allowed=!string.IsNullOrWhiteSpace(host)&&Wire.IsAllowedSystemQueryHost(host);
     }
     if(!allowed)throw new ArgumentException("domain");
     var addrs=Texts(root,"Addresses").Where(s=>!string.IsNullOrWhiteSpace(s)).Distinct(StringComparer.Ordinal).ToArray();
     if(addrs.Length==0||addrs.Length>6||addrs.Any(ip=>!AddressPolicy.ProtectedDestination(ip)||Wire.IsDirectGoogleIpv4(ip)))
      return new{AllOk=false,Verified=Array.Empty<string>()};
     var jobs=addrs.Select(async ip=>{
      var res=await Probing.TlsAsync(ip,443,host,3500,ct).ConfigureAwait(false);
      return (Ip:ip,Ok:res!=null&&res.Ok&&!res.AntiBot&&!res.RateLimited);
     }).ToArray();
     var outcomes=Task.WhenAll(jobs).GetAwaiter().GetResult();
     return new{AllOk=outcomes.All(o=>o.Ok),Verified=outcomes.Where(o=>o.Ok).Select(o=>o.Ip).ToArray()};
    }
    case "zapret-apply":
     case "zapret-rollback":return DispatchZapretMutation(operation,root,allowZapretMutation);
    case "browser-inject":
     case "browser-rollback":return DispatchBrowserMutation(operation,root,allowBrowserMutation);
    default:throw new ArgumentException("Unknown operation");
   }
  }

  // The scope the engine works on. The flags name one catalog group composition, which is exactly the capability
  // the engine had when it called the command line with --gemini/--browser/--no-core; the hosts themselves are
  // never named by the request, so a foreign name has no path into a probe.
  static (bool Core,bool Gemini,bool Google) RequestedScope(JsonElement root)=>Scope(Texts(root,"Flags"));
 }
}
