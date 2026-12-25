using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Text.Json;
using System.Diagnostics;

namespace AGDNS {
 public static partial class OfflineTests {
  static void RunB501DiagnosticsContracts(string journal) {
   bool old=L.En;
   try {
    foreach(bool en in new[]{false,true}) {
     L.En=en;
     string text=Recovery.BuildInstruction(journal);
     foreach(string field in new[]{"fingerprint","NameServers","Namespace","security","encoding","auxiliary","AutoUpgrade=true","AllowFallbackToUdp=false","Pending","Relinquished"})
      Check(text.Contains(field),"B501 recovery requires full contract "+field+" en="+en);
     Check(en?text.Contains("effective NRPT")&&text.Contains("all adapters")&&text.Contains("do not delete"):
      text.Contains("effective NRPT")&&text.Contains("всех адаптеров")&&text.Contains("не удаляйте"),"B501 all-reference unknown retention en="+en);
     Check(!text.Contains(en?"Remove the key only if its template":"Удаляйте ключ, только если шаблон")&&!text.Contains(en?"Remove the whole key only if Comment":"Удаляйте ключ целиком, только если у него Comment"),"B501 no marker/template-only removal authority en="+en);
     Check(Recovery.BuildInstruction(journal.Replace("\"Ownership\":\"Owned\"","\"Ownership\":\"Relinquished\"")).Contains(en?"Retained shared entries":"Сохранённые общие записи"),"B501 relinquished visibility en="+en);
     string restored=journal.Replace("Restoring","Restored").Replace("\"Ownership\":\"Owned\"","\"Ownership\":\"Relinquished\"");
     var retainedInput=HealthyDoctorInput();Doctor.ApplyJournal(retainedInput,restored,true);
     Check(Recovery.BuildInstruction(restored)==null&&Recovery.RetentionSummary(restored).Contains("Relinquished=2"),"B501 restored retained summary never reopens recovery en="+en);
     Check(Doctor.Evaluate(retainedInput,DateTime.UtcNow).Layers.Single(l=>l.Id=="journal").Detail.Contains("Relinquished=2"),"B501 restored retained visible in doctor en="+en);
     string retainedReport=SupportReport.Build(new ReportInput{GeneratedUtc=DateTime.UtcNow,JournalJson=restored,CustomProfile=true});
     using(var privateJournal=JsonDocument.Parse(restored))Check(retainedReport.Contains("Relinquished=2")&&!retainedReport.Contains(privateJournal.RootElement.GetProperty("Servers")[0].GetString()),"B501 restored retained report counts preserve custom privacy en="+en);
     if(en)Check(!text.Any(c=>c>='А'&&c<='я'),"B501 recovery guidance English complete");
     foreach(string variant in new[]{"DnsSecValidationRequired","NameEncoding","changed Namespace","changed NameServers","AutoUpgrade=false","AllowFallbackToUdp=true","adapter reference","effective NRPT reference","missing fingerprint"}) {
      // The offline journal cannot prove current state. Even plausible owner markers never grant deletion.
      string changed=journal.Replace("\"Fingerprint\":\"x\"","\"Fingerprint\":\""+variant+"\"");
      string guidance=Recovery.BuildInstruction(changed);
      Check(guidance.Contains("Rule-Fingerprint")&&guidance.Contains("AllowFallbackToUdp=false")&&guidance.Contains(en?"retain":"сохраните"),"B501 drift remains conditional "+variant+" en="+en);
     }
     var report=SupportReport.Prepare(new ReportInput{GeneratedUtc=DateTime.UtcNow,DiagnosisJson="{\"Network\":{\"Candidates\":[{\"Server\":\"1.1.1.1\"}]}}"},new RedactionContext());
     Check(report.Contains("UNKNOWN")&&report.Contains("Cloudflare")&&report.Contains("Quad9")&&LiveBootstrapNet.Resolvers("bootstrap-fixture.invalid").All(r=>report.Contains(r.Name.Split(' ')[0])||ProfileCatalog.BuiltIn.Profiles.Any(p=>p.Id==r.Name)),"B501 report missing probe unknown plus bootstrap disclosure en="+en);
     foreach(string admission in new[]{"\"Probes\":[{\"Code\":\"NETWORK_ADMISSION_TIMEOUT\"}]","\"TargetTls\":{\"host\":\"NETWORK_ADMISSION_TIMEOUT\"}"}) {
      string shape="{\"Network\":{\"Candidates\":[{\"DohValidated\":false,"+admission+"}]}}";
      string summary=SupportReport.Build(new ReportInput{GeneratedUtc=DateTime.UtcNow,DiagnosisJson=shape});
      Check(summary.Contains("DoH UNKNOWN"),"B501 actual false plus admission producer shape stays unknown en="+en);
     }
     using(var preview=new ReportPreviewForm(report))Check(preview.Box.ReadOnly&&preview.Box.Text.Replace("\r\n","\n")==report.Replace("\r\n","\n"),"B501 exact redacted preview en="+en);
    }
    L.En=false;
    var input=HealthyDoctorInput();input.Provider.Incomplete=true;input.Provider.Validated=Array.Empty<string>();
    var result=Doctor.Evaluate(input,DateTime.UtcNow);
    Check(result.FirstFailedId==null&&new[]{"provider","answers","tls"}.All(id=>LevelOf(result,id)==DoctorLevel.Skipped),"B501 incomplete admission unknown, not measured failure");
    Check(LevelOf(result,"rules")==DoctorLevel.Ok&&result.Readiness.State!=ReadinessState.LikelyReady,"B501 incomplete transport retains separate policy proof");
    input=HealthyDoctorInput();input.Provider.Incomplete=true;
    Check(Doctor.Evaluate(input,DateTime.UtcNow).Readiness.State!=ReadinessState.LikelyReady,"B501 partial success cannot complete admission evidence");
    var sw=Stopwatch.StartNew();double first=0;
    for(int n=0;n<30;n++){Recovery.BuildInstruction(journal);if(n==0)first=sw.Elapsed.TotalMilliseconds;}
    Console.WriteLine("B501_GUIDANCE_SYNTHETIC first_response_ms="+first.ToString("F3",System.Globalization.CultureInfo.InvariantCulture)+" full_30_ms="+sw.Elapsed.TotalMilliseconds.ToString("F3",System.Globalization.CultureInfo.InvariantCulture));
   }finally{L.En=old;}
   RunOperationHistoryContracts();
  }
  // O2-05: bounded local history — ids, scope fingerprints, aging, multi-writer safety,
  // corrupt-line tolerance, legacy array migration, unwritable destination, query filters.
  static void RunOperationHistoryContracts() {
   string dir=Path.Combine(Path.GetTempPath(),"agdns-hist-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(dir);
   try{
    string path=Path.Combine(dir,"operations.json");
    var h=new OperationHistory(path);
    var now=DateTime.UtcNow;
    h.Append("enable","DNS_ACTIVE",true,"free.pereval.top",now);
    h.Append("diagnose","ENGINE_ERROR",false,"custom",now);
    var loaded=h.Load();
    Check(loaded.Length==2&&loaded.All(e=>!string.IsNullOrWhiteSpace(e.Id)&&e.Id.Length==32),"O2-05 history: entries carry operation ids");
    Check(loaded[0].Scope!=loaded[1].Scope&&loaded[0].Scope.Length==12,"O2-05 history: scope fingerprint differs per profile");
    h.Append("old","OLD",true,"custom",now.AddDays(-31));
    h.Append("fresh","OK",true,"custom",now);
    loaded=h.Load();
    Check(loaded.All(e=>e.Action!="old")&&loaded.Any(e=>e.Action=="fresh"),"O2-05 history: entries older than the term age out");
    var writers=Enumerable.Range(0,4).Select(_=>new OperationHistory(path)).ToArray();
    System.Threading.Tasks.Parallel.For(0,40,i=>writers[i%4].Append("bulk","C"+i,i%2==0,"custom"));
    loaded=h.Load();
    Check(loaded.Length<=OperationHistory.MaxEntries&&loaded.Select(e=>e.Id).Distinct().Count()==loaded.Length,"O2-05 history: bounded under multi-writer appends, ids unique");
    string corrupt=Path.Combine(dir,"corrupt.json");
    File.WriteAllText(corrupt,"{\"Utc\":\""+now.ToString("o")+"\",\"Action\":\"good1\",\"Code\":\"OK\",\"Ok\":true,\"Profile\":\"custom\",\"Id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"Scope\":\"0123456789ab\"}\n{broken line\n{\"Utc\":\""+now.ToString("o")+"\",\"Action\":\"good2\",\"Code\":\"FAIL\",\"Ok\":false,\"Profile\":\"custom\"}\n",new UTF8Encoding(false));
    var hc=new OperationHistory(corrupt).Load();
    Check(hc.Length==2&&hc[0].Action=="good1"&&hc[1].Action=="good2","O2-05 history: corrupt line skipped, valid entries survive");
    string legacy=Path.Combine(dir,"legacy.json");
    File.WriteAllText(legacy,"[{\"Utc\":\""+now.ToString("o")+"\",\"Action\":\"legacy\",\"Code\":\"OK\",\"Ok\":true,\"Profile\":\"custom\"}]",new UTF8Encoding(false));
    var hl=new OperationHistory(legacy).Load();
    Check(hl.Length==1&&hl[0].Action=="legacy","O2-05 history: legacy JSON-array file still loads");
    string blocker=Path.Combine(dir,"blocker");File.WriteAllText(blocker,"keep-me");
    var hb=new OperationHistory(Path.Combine(blocker,"operations.json"));
    hb.Append("enable","OK",true,"custom");
    Check(File.ReadAllText(blocker)=="keep-me","O2-05 history: unwritable destination is swallowed without touching the blocker file");
    var q=h.Query(actions:new[]{"diagnose"},failuresOnly:true);
    Check(q.Length==1&&q[0].Action=="diagnose","O2-05 history: query filters by subsystem action and failure");
    var qp=h.Query(fromUtc:now.AddMinutes(-1));
    Check(qp.Length>=1&&qp.All(e=>DateTime.Parse(e.Utc)>=now.AddMinutes(-1)),"O2-05 history: query filters by period");
    string rpath=Path.Combine(dir,"reasons.json");
    var hr=new OperationHistory(rpath);
    hr.Append("enable","NATIVE_VERIFIED_APPLICATION_UNKNOWN",true,"free.pereval.top",now);
    hr.Append("enable","ALL_PROVIDERS_UNAVAILABLE",false,"free.pereval.top",now,new[]{"free.pereval.top:DOH_NO_VALIDATED_ENDPOINT (153.80.200.170=DNS_TIMEOUT)"});
    string rawReasons=File.ReadAllText(rpath,Encoding.UTF8);
    var loadedR=hr.Load();
    Check(loadedR.Length==2&&loadedR[0].Reasons==null&&!rawReasons.Split('\n')[0].Contains("\"Reasons\"")&&
     loadedR[1].Reasons!=null&&loadedR[1].Reasons.Length==1&&loadedR[1].Reasons[0].Contains("153.80.200.170=DNS_TIMEOUT"),
     "1.2.5 P1-2 history: additive Reasons persisted on refusal and omitted when absent");
    string repMasked=SupportReport.Prepare(new ReportInput{GeneratedUtc=now,Operations=loadedR,MaskSensitive=true},new RedactionContext());
    Check(repMasked.Contains("DOH_NO_VALIDATED_ENDPOINT")&&repMasked.Contains("DNS_TIMEOUT")&&!repMasked.Contains("153.80.200.170"),
     "1.2.5 P1-2 report: SupportReport includes refusal reason codes and masks IPs when MaskSensitive is enabled");
   }finally{try{Directory.Delete(dir,true);}catch{}}
  }
 }
}
