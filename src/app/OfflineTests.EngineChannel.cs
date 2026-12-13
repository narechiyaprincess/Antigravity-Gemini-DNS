using System;
using System.IO;
using System.Text.Json;

namespace AGDNS {
 public static partial class OfflineTests {
  // v1.2.0 S2: the engine no longer starts this exe for its read-only network work. It asks the program that
  // started it over two pipes (EngineChannel). These checks stay offline: they exercise the request framing,
  // the scope guard and the route answer. The live transport itself is the command line's own code.
  static void RunEngineChannelTests() {
   Check(EngineChannel.Attached.IsRequest("{\"Svc\":1,\"Id\":1,\"Op\":\"system\"}"),"engine channel: a service request is recognised by its marker at the first byte");
   Check(!EngineChannel.Attached.IsRequest("Exception calling \"Invoke-Engine\": NETWORK_PROBE_FAILED")
    &&!EngineChannel.Attached.IsRequest("")
    &&!EngineChannel.Attached.IsRequest(null)
    &&!EngineChannel.Attached.IsRequest(" {\"Svc\":1,\"Id\":1}"),"engine channel: engine error text is never read as a request");

   var plain=EngineChannel.Scope(Array.Empty<string>());
   var gemini=EngineChannel.Scope(new[]{"--gemini"});
   var browser=EngineChannel.Scope(new[]{"--browser","--no-core"});
   Check(plain.Core&&!plain.Gemini&&!plain.Google&&gemini.Core&&gemini.Gemini&&!gemini.Google&&!browser.Core&&!browser.Gemini&&browser.Google,"engine channel: the engine's scope flags name exactly one catalog group composition");
   Reject(()=>EngineChannel.Scope(new[]{"--no-core"}),"engine channel: a scope that names no service is refused");

   // A request must name the scope composition it belongs to; without it the program would have to guess which
   // host group to probe. The hosts themselves are never taken from the request.
   bool scopeRefused=false;
   try {
    using var doc=JsonDocument.Parse("{\"Svc\":1,\"Id\":1,\"Op\":\"network\",\"Servers\":[\"192.0.2.1\"],\"Template\":\"https://example.invalid/dns-query\"}");
    EngineChannel.Dispatch("network",doc.RootElement);
   }catch(InvalidDataException){scopeRefused=true;}
   Check(scopeRefused,"engine channel: a preflight without its scope flags is refused instead of guessed");

   using(var doc=JsonDocument.Parse("{\"Svc\":1,\"Id\":3,\"Op\":\"system-batch\",\"Hosts\":[\"a\",\"b\",\"c\",\"d\",\"e\",\"f\",\"g\",\"h\",\"i\"],\"Types\":[1],\"Flags\":[]}"))
    Reject(()=>EngineChannel.Dispatch("system-batch",doc.RootElement),"engine channel: the resolver batch keeps the host limit of the command line");
   using(var doc=JsonDocument.Parse("{\"Svc\":1,\"Id\":4,\"Op\":\"system-batch\",\"Hosts\":[\"a\"],\"Types\":[15],\"Flags\":[]}"))
    Reject(()=>EngineChannel.Dispatch("system-batch",doc.RootElement),"engine channel: the resolver batch keeps the record-type limit of the command line");
   using(var doc=JsonDocument.Parse("{\"Svc\":1,\"Id\":5,\"Op\":\"system\",\"Host\":\"host.invalid\",\"Type\":1,\"Flags\":[]}"))
    Reject(()=>EngineChannel.Dispatch("system",doc.RootElement),"engine channel: a resolver question for a host outside the bridge set is refused (same limit as the command line)");

   bool fieldRefused=false;
   try{using var doc=JsonDocument.Parse("{\"Svc\":1,\"Id\":6,\"Op\":\"system\",\"Type\":1}");EngineChannel.Dispatch("system",doc.RootElement);}
   catch(InvalidDataException){fieldRefused=true;}
   Check(fieldRefused,"engine channel: a request without its host field is refused instead of guessed");

   string RouteOf(string json) {
    using var doc=JsonDocument.Parse(json);
    var reply=EngineChannel.Dispatch("route",doc.RootElement);
    var property=reply.GetType().GetProperty("RouteContext");
    return property==null?null:property.GetValue(reply) as string;
   }
   Check(RouteOf("{\"Svc\":1,\"Id\":7,\"Op\":\"route\",\"Servers\":[\"127.0.0.1\",\"127.0.0.2\"]}")==EvidenceContext.RouteContext(new[]{"127.0.0.1","127.0.0.2"}),"engine channel: the route answer is the same projection the window prepared against");
   Check(RouteOf("{\"Svc\":1,\"Id\":8,\"Op\":\"route\",\"Servers\":[\"not-an-address\"]}")==null,"engine channel: an unreadable route answer stays unknown, never a pass");

   bool core=Program.Core,gem=Program.Gemini,google=Program.Google;
   string seen=Program.InScope(false,true,false,()=>Program.Core+"/"+Program.Gemini+"/"+Program.Google);
   Check(seen=="False/True/False"&&Program.Core==core&&Program.Gemini==gem&&Program.Google==google,"engine channel: a scoped answer runs in the engine's scope and the process selection is restored afterwards");

   // Hardening v1.2.1 (F-CHAN-01): cancellation propagates through Dispatch and stderr accumulation is bounded.
   using(var preCancelled=new System.Threading.CancellationTokenSource()){
    preCancelled.Cancel();
    bool cancelledDispatch=false;
    try{
     using var doc=JsonDocument.Parse("{\"Svc\":1,\"Id\":9,\"Op\":\"network\",\"Servers\":[\"192.0.2.1\"],\"Template\":\"https://example.invalid/dns-query\",\"Flags\":[]}");
     EngineChannel.Dispatch("network",doc.RootElement,preCancelled.Token);
    }catch(OperationCanceledException){cancelledDispatch=true;}
    Check(cancelledDispatch,"F-CHAN-01: EngineChannel.Dispatch honours CancellationToken before starting network probes");
   }
   {
    var psi=new System.Diagnostics.ProcessStartInfo(Program.PowerShell,"-NoProfile -NonInteractive -Command \"1..200 | ForEach-Object { [Console]::Error.WriteLine(('E'*1024)) }\""){
     UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true
    };
    using var proc=System.Diagnostics.Process.Start(psi);
    using var ch=new EngineChannel.Attached(proc);
    proc.WaitForExit(15000);
    string errs=ch.Errors;
    Check(errs.Length<=EngineChannel.Attached.MaximumErrorChars+64&&errs.Contains("[stderr truncated]"),
     "F-CHAN-01: EngineChannel.Attached caps accumulated stderr buffer cleanly ("+errs.Length+" chars)");
    // O1-03: zapret writer admission is single-flight; a concurrent duplicate is refused
    // immediately (never queued), and the gate is released on completion and on fault.
    {
     string machRoot=Path.Combine(Path.GetTempPath(),"agdns-o103-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(machRoot);
     var entered=new System.Threading.ManualResetEventSlim();var release=new System.Threading.ManualResetEventSlim();
     System.Func<ZapretMachineVerification> verifier=()=>{entered.Set();release.Wait(TimeSpan.FromSeconds(15));return new ZapretMachineVerification{Ok=false,Code="O103_TEST_BLOCKED"};};
     EngineChannel.MachineRootValidatorOverride=_=>true;
     EngineChannel.MachineZapretVerifierOverride=()=>verifier();
     string Frame(string op)=>"{\"Id\":1,\"Op\":\""+op+"\",\"Servers\":[\"192.0.2.1\"],\"Template\":\"https://fixture.invalid/dns-query\",\"Targets\":[\"a.invalid\"],\"RestorePolicy\":\"RestoreOnDisconnect\",\"MachineRoot\":\""+machRoot.Replace('\\','/')+"\"}";
     try {
      using var doc1=JsonDocument.Parse(Frame("zapret-apply"));
      var first=System.Threading.Tasks.Task.Run(()=>EngineChannel.Dispatch("zapret-apply",doc1.RootElement,default,true));
      Check(entered.Wait(TimeSpan.FromSeconds(10)),"O1-03: first zapret mutation entered the writer gate");
      bool refused=false;
      try{using var doc2=JsonDocument.Parse(Frame("zapret-apply"));EngineChannel.Dispatch("zapret-apply",doc2.RootElement,default,true);}
      catch(InvalidOperationException ex) when(ex.Message=="ENGINE_ZAPRET_MUTATION_IN_PROGRESS"){refused=true;}
      Check(refused,"O1-03: concurrent zapret mutation refused immediately, not queued");
      release.Set();
      var firstResult=first.GetAwaiter().GetResult();
      Check(firstResult!=null,"O1-03: first zapret mutation completes after release");
      verifier=()=>throw new InvalidOperationException("O103_TEST_FAULT");
      bool faulted=false;
      try{using var doc3=JsonDocument.Parse(Frame("zapret-apply"));EngineChannel.Dispatch("zapret-apply",doc3.RootElement,default,true);}
      catch(InvalidOperationException ex) when(ex.Message=="O103_TEST_FAULT"){faulted=true;}
      Check(faulted,"O1-03: zapret mutation fault propagates to its caller");
      verifier=()=>new ZapretMachineVerification{Ok=false,Code="O103_TEST_BLOCKED"};
      object retry=null;bool retryRefused=false;
      try{using var doc4=JsonDocument.Parse(Frame("zapret-apply"));retry=EngineChannel.Dispatch("zapret-apply",doc4.RootElement,default,true);}
      catch(InvalidOperationException ex) when(ex.Message=="ENGINE_ZAPRET_MUTATION_IN_PROGRESS"){retryRefused=true;}
      Check(retry!=null&&!retryRefused,"O1-03: writer gate released after fault; retry admitted");
     }finally {
      release.Set();EngineChannel.MachineZapretVerifierOverride=null;EngineChannel.MachineRootValidatorOverride=null;
      try{Directory.Delete(machRoot,true);}catch{}
     }
    }
   }
  }
 }
}
