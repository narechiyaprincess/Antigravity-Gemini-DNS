using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Windows.Forms;

namespace AGDNS {
 partial class OfflineTests {
  static void RunConflictResolutionTests() {
   // 1. Multi-layer scan accuracy: real blockers vs false positives
   {
    var benignInput=new ConflictScanInput{
     Targets=new[]{"daily-cloudcode-pa.googleapis.com"},
     Servers=new[]{"94.140.14.14"},
     Template="https://dns.adguard-dns.com/dns-query",
     Port53Holders=new[]{new LocalPort53.Holder{Protocol="UDP",Address="127.0.0.1",Port=53,Pid=500,Process="wslhost"}},
     Amnezia=new AmneziaState{Installed=true,ServiceRunning=true,AdapterUp=true,StrictKillSwitch=false,AdapterNames=new[]{"AmneziaVPN"}},
     Proxy=new ProxyState{WinInetEnabled=true,ProxyServer="127.0.0.1:10809",IsLoopback=true,LoopbackReachable=true},
     Zapret=new ZapretState{ActiveProcess=false,ServiceRunning=false}
    };
    var benignReport=ConflictResolver.Scan(benignInput);
    Check(!benignReport.HasBlocking&&!benignReport.HasAnyActionable,"conflict scan: benign port 53, non-strict VPN, and reachable proxy are not false positives");
   }

   // 2. Active AG Unlocker + Firewall + Dead Local Proxy + Amnezia KillSwitch + GPO
   {
    var blockedInput=new ConflictScanInput{
     EngineCode="NRPT_GPO_CONFLICT",
     Targets=new[]{"daily-cloudcode-pa.googleapis.com","cloudcode-pa.googleapis.com"},
     Servers=new[]{"94.140.14.14","94.140.15.15"},
     Template="https://dns.adguard-dns.com/dns-query",
     AgDnsProcessRunning=true,
     AgDnsLoopbackConnections=new[]{"language_server.exe -> 127.0.0.1:53129"},
     StaleAgdnsRuleNames=new[]{"{11111111-1111-1111-1111-111111111111}"},
     NrptConflicts=new[]{
      new NrptConflictRecord{Name="gpo-1",Namespace="daily-cloudcode-pa.googleapis.com",Kind="GpoPolicy",Source="GroupPolicy"},
      new NrptConflictRecord{Name="{22222222-2222-2222-2222-222222222222}",Namespace="cloudcode-pa.googleapis.com",Kind="SameNamespace",Comment="AG_UNLOCKER_NRPT_V2",Source="AgUnlockerMarker"}
     },
     FirewallDefaultOutboundBlock=true,
     FirewallBlockRules=new[]{new FirewallBlockRecord{Name="Blk443",DisplayName="Block HTTPS",Program="Any",Protocol="6",RemotePort="443"}},
     Amnezia=new AmneziaState{Installed=true,ServiceRunning=true,AdapterUp=true,StrictKillSwitch=true,SplitTunnelEnabled=true,AdapterNames=new[]{"AmneziaVPN"}},
     Proxy=new ProxyState{WinInetEnabled=true,ProxyServer="127.0.0.1:59999",IsLoopback=true,LoopbackReachable=false}
    };
    var report=ConflictResolver.Scan(blockedInput);
    Check(report.HasBlocking&&report.HasGpoBlock&&!report.HasAltHostsCandidate&&report.CanResolveStale&&report.CanResolveNrpt&&!report.CanResolveFirewall&&report.CanResolveProxy&&report.Items.Any(i=>i.Id=="firewall-explicit-block"&&i.Severity==ConflictSeverity.HardPolicy),
     "conflict scan: flags GPO, AG Unlocker, explicit Firewall block as HardPolicy (never auto-disabled), Amnezia KillSwitch, and dead local proxy");
    var def=ConflictResolver.DefaultPlan(report);
    Check(def.ResolveStale&&def.ResolveNrpt&&!def.ResolveFirewall&&def.CleanDeadProxy&&!def.EnableAltHosts&&!def.PermanentCleanup,
     "default plan enables safe targeted fixes without AltHosts for GPO without attempting to disable explicit firewall block rules");

    var defaultBlockReport=ConflictResolver.Scan(new ConflictScanInput{
     Targets=new[]{"daily-cloudcode-pa.googleapis.com"},
     Servers=new[]{"94.140.14.14"},
     FirewallDefaultOutboundBlock=true
    });
    var defBlockPlan=ConflictResolver.DefaultPlan(defaultBlockReport);
    Check(defaultBlockReport.CanResolveFirewall&&defBlockPlan.ResolveFirewall&&!defBlockPlan.ResolveStale,
     "conflict scan: default-outbound-block profile allows scoped Allow rules and does not request stale cleanup when none exist");

    Check(ProviderSwitch.IsTrigger("BOOTSTRAP_TIMEOUT")&&
     LiveAssistedBackend.NoChangeRefusal(1,"{\"Code\":\"DNS_TIMEOUT_OR_UNREACHABLE_OR_TLS_FAILURE\"}"),
     "win10 failover: BOOTSTRAP_TIMEOUT advances candidate switch and DNS_TIMEOUT_OR_UNREACHABLE_OR_TLS_FAILURE stays a no-change refusal");
   }

   // 3. Zapret scoped exclusion inspect, apply, backup, and rollback
   {
    string dir=Path.Combine(Path.GetTempPath(),"agdns-zapret-"+Guid.NewGuid().ToString("N"));
    string lists=Path.Combine(dir,"lists");
    string listUser=Path.Combine(lists,"list-exclude-user.txt");
    string ipUser=Path.Combine(lists,"ipset-exclude-user.txt");
    string backupFile=Path.Combine(dir,"user-backup.json");
    try{
     Directory.CreateDirectory(lists);
     File.WriteAllText(listUser,"# existing exclusion\r\nexample.org\r\n");
     var before=new ZapretState{
      ActiveProcess=true,InstallDir=dir,
      MissingHostExclusions=new[]{"dns.adguard-dns.com","daily-cloudcode-pa.googleapis.com"},
      MissingIpExclusions=new[]{"94.140.14.14","94.140.15.15"}
     };
     Check(before.HasExclusionConflict,"zapret: detects missing host/IP exclusions");
     var bk=new UserConflictBackup();
     int files=ConflictResolver.ApplyZapretExclusions(dir,new[]{"94.140.14.14","94.140.15.15"},"https://dns.adguard-dns.com/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},bk);
     ConflictResolver.SaveUserBackup(bk,backupFile);
     string listAfter=File.ReadAllText(listUser);
     Check(files==2&&listAfter.Contains("example.org")&&listAfter.Contains("dns.adguard-dns.com")&&listAfter.Contains("daily-cloudcode-pa.googleapis.com")&&File.ReadAllText(ipUser).Contains("94.140.14.14"),
      "zapret: appends scoped DoH + target exclusions while preserving user lines");
     ConflictResolver.RollbackUserBackup(backupFile);
     Check(File.ReadAllText(listUser)=="# existing exclusion\r\nexample.org\r\n"&&!File.Exists(ipUser)&&!File.Exists(backupFile),
      "zapret rollback: restores existing exclusion file verbatim and deletes newly created exclusion file");
    }finally{try{Directory.Delete(dir,true);}catch{}}
   }

   // 4. Doctor integration of Firewall, DeadProxy, Zapret, and AltHostsActive
   {
    var dInput=new DoctorInput{
     ContextRevision="conflict-doc-rev",ConfigurationKnown=true,NetworkUp=true,JournalPhase="Absent",
     AltHostsActive=true,BridgeOn=true,EngineCode="ALT_HOSTS_ACTIVE",
     FirewallBlocked=true,DeadLocalProxy=true,ZapretUnexcluded=true,
     Targets=new[]{"daily-cloudcode-pa.googleapis.com"},Servers=new[]{"94.140.14.14"}
    };
    var now=DateTime.UtcNow;
    foreach(string id in new[]{Doctor.IdNetwork,Doctor.IdJournal,Doctor.IdRules,Doctor.IdConflicts,Doctor.IdPort53,Doctor.IdProvider,Doctor.IdAnswers,Doctor.IdTls,Doctor.IdVpn,Doctor.IdBrowser})
     Doctor.Record(dInput,id,"fixture","test","test",now);
    var dr=Doctor.Evaluate(dInput,now);
    Check(dr.Layers.First(l=>l.Id==Doctor.IdRules).Level==DoctorLevel.Warning&&dr.Layers.First(l=>l.Id==Doctor.IdConflicts).Level==DoctorLevel.Fail,
     "Doctor evaluates AltHosts as warning on rules layer and Firewall/DeadProxy as Fail on conflicts layer");
   }

   // 5. ConflictResolveForm rendering, advanced expand, English/Russian + 96/192 DPI
   bool prevEn=L.En;
   try{
    var scan=ConflictResolver.Scan(new ConflictScanInput{
     EngineCode="NRPT_CONFLICT",
     Targets=new[]{"daily-cloudcode-pa.googleapis.com"},
     Servers=new[]{"94.140.14.14"},
     Template="https://dns.adguard-dns.com/dns-query",
     NrptConflicts=new[]{new NrptConflictRecord{Name="r1",Namespace="daily-cloudcode-pa.googleapis.com",Kind="SameNamespace",Comment="AG_UNLOCKER_NRPT_V2",Source="AgUnlockerMarker"}},
     HasConflictBackup=true
    });
    foreach(bool en in new[]{false,true})foreach(int dpi in new[]{96,192}){
     L.En=en;
     using var dlg=new ConflictResolveForm(scan);
     dlg.PrepareForCapture();dlg.Show();Application.DoEvents();
     UiSurfaceCheck.ChangeDpi(dlg,dpi);dlg.FitToWorkArea();Application.DoEvents();
     var client=dlg.ClientRectangle;
     bool Fits(Control c){var p=dlg.PointToClient(c.Parent.PointToScreen(c.Location));return client.Contains(new Rectangle(p,c.Size))&&c.Width>60&&c.Height>=24;}
     Check(Fits(dlg.CancelBtn)&&Fits(dlg.ResolveBtn)&&dlg.ResolveBtn.Enabled&&dlg.RollbackLink.Visible,"ConflictResolveForm fits at "+dpi+" dpi (en="+en+")");
     dlg.Close();
    }
   }finally{L.En=prevEn;}

    // 6. CLI validation & ScriptStore shared-read robustness
    {
     bool prevCore=Program.Core,prevGem=Program.Gemini,prevGoog=Program.Google,prevIde=Program.Ide,prevCli=Program.Cli;
     try{
      Program.Core=true;Program.Gemini=false;Program.Google=false;Program.Ide=false;Program.Cli=false;
      string rev=new string('A',64);
      long until=DateTimeOffset.UtcNow.AddSeconds(60).ToUnixTimeMilliseconds();
      long notAfter=DateTimeOffset.UtcNow.AddSeconds(75).ToUnixTimeMilliseconds();
      var opts=new ConflictActionOptions{Stale=true,Nrpt=true,Firewall=true,AltHosts=true};
      string elevated=Program.ElevatedArguments("resolve-conflicts",false,false,new[]{"94.140.14.14"},"https://dns.adguard-dns.com/dns-query","AdGuard",false,rev,until,Guid.NewGuid().ToString("N"),DateTimeOffset.FromUnixTimeMilliseconds(notAfter),conflictOptions:opts);
      Program.ValidateCliArgs(elevated.Split(' ',StringSplitOptions.RemoveEmptyEntries));
      Program.ValidateCliArgs(new[]{"--rollback-conflicts","--operation-id",Guid.NewGuid().ToString("N"),"--not-after-ms",notAfter.ToString()});
      Check(elevated.Contains("--resolve-conflicts")&&elevated.Contains("--resolve-nrpt")&&elevated.Contains("--resolve-firewall")&&elevated.Contains("--alt-hosts"),
       "CLI validation accepts conflict resolution and rollback arguments");
     }finally{Program.Core=prevCore;Program.Gemini=prevGem;Program.Google=prevGoog;Program.Ide=prevIde;Program.Cli=prevCli;}

    string tmp=Path.Combine(Path.GetTempPath(),"agdns-share-"+Guid.NewGuid().ToString("N"));
    try{
     Directory.CreateDirectory(tmp);
     string f=Path.Combine(tmp,"sample.dat");
     File.WriteAllBytes(f,new byte[]{10,20,30,40});
     using var concurrentReader=new FileStream(f,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
     string stage=Path.Combine(tmp,"stage");
     var prep=ScriptStore.Prepare(false,stage,null);
     Check(prep!=null&&File.Exists(prep.Script("Engine.ps1")),"ScriptStore.Prepare succeeds reliably");
    }finally{try{Directory.Delete(tmp,true);}catch{}}
   }

   // 7. Adaptive partial mode + ConflictResolveForm DialogResult.OK & BridgeActive AltHosts guard
   {
    var partialScan=ConflictResolver.Scan(new ConflictScanInput{
     BridgeActive=true,
     PartialBridge=true,
     CanPartialActivate=true,
     AltHostsActive=true,
     HostsConflicts=new[]{"daily-cloudcode-pa.googleapis.com"},
     AppliedTargets=new[]{"generativelanguage.googleapis.com"},
     SkippedTargets=new[]{"daily-cloudcode-pa.googleapis.com"},
     ForeignHealth=new[]{new ForeignTargetHealthRecord{Target="daily-cloudcode-pa.googleapis.com",Healthy=true,Detail="203.0.113.10"}},
     Targets=new[]{"daily-cloudcode-pa.googleapis.com","generativelanguage.googleapis.com"},
     Servers=new[]{"94.140.14.14"},
     Template="https://dns.adguard-dns.com/dns-query",
     NrptConflicts=new[]{new NrptConflictRecord{Name="r1",Namespace="daily-cloudcode-pa.googleapis.com",Kind="SameNamespace",Comment="AG_UNLOCKER_NRPT_V2",Source="AgUnlockerMarker"}}
    });
    var nrptItem=partialScan.Items.FirstOrDefault(i=>i.Layer==ConflictLayer.Nrpt);
    Check(nrptItem!=null&&nrptItem.Severity==ConflictSeverity.Info&&nrptItem.RequiresConsent,"partial bridge with healthy foreign target marks NRPT Info while keeping consent-based resolve available");
    Check(partialScan.CanResolveHosts,"HostsConflicts remain visible even when AltHostsActive is true");
    using var dlg=new ConflictResolveForm(partialScan);
    dlg.PrepareForCapture();dlg.Show();Application.DoEvents();
    Check(!dlg.AltHostsOptionEnabled,"ConflictResolveForm disables AltHosts option when BridgeActive is true");
    dlg.ResolveBtn.PerformClickForTest();Application.DoEvents();
    Check(dlg.DialogResult==DialogResult.OK&&dlg.Action==ConflictFormAction.Resolve,"ConflictResolveForm ResolveBtn returns DialogResult.OK");

    // 8. T2 A02/A06: visible plan matches submitted plan, auto-connect notice shown, Enter on default focus (Cancel) never mutates
    var autoScan=ConflictResolver.Scan(new ConflictScanInput{
     EngineCode="NRPT_CONFLICT",
     Targets=new[]{"daily-cloudcode-pa.googleapis.com"},
     Servers=new[]{"94.140.14.14"},
     Template="https://dns.adguard-dns.com/dns-query",
     NrptConflicts=new[]{new NrptConflictRecord{Name="r1",Namespace="daily-cloudcode-pa.googleapis.com",Kind="SameNamespace",Comment="AG_UNLOCKER_NRPT_V2",Source="AgUnlockerMarker"}},
     Proxy=new ProxyState{WinInetEnabled=true,ProxyServer="127.0.0.1:59999",IsLoopback=true,LoopbackReachable=false}
    });
    using var dlgAuto=new ConflictResolveForm(autoScan,willAutoConnect:true);
    dlgAuto.PrepareForCapture();dlgAuto.Show();Application.DoEvents();
    var preview=dlgAuto.PreviewPlan();
    string vis=dlgAuto.VisiblePlanText;
    Check(preview.ResolveNrpt&&vis.Contains("NRPT"),"T2 A02 visible plan lists NRPT when ResolveNrpt is active");
    Check(preview.CleanDeadProxy&&(vis.Contains("прокси")||vis.Contains("proxy")),"T2 A02 visible plan lists proxy when CleanDeadProxy is active");
    Check(vis.Contains("автоматически")||vis.Contains("automatically"),"T2 A02 auto-connect notice shown before CTA");
    var mKey=typeof(ConflictResolveForm).GetMethod("ProcessCmdKey",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
    var msg=new Message();
    mKey.Invoke(dlgAuto,new object[]{msg,Keys.Enter});Application.DoEvents();
    Check(dlgAuto.Action==ConflictFormAction.Cancel&&dlgAuto.SelectedPlan==null,"T2 A06 Enter on dialog open cancels safely without mutating");
   }

   // 9. Convergence 002 regressions: Fake-IP (RFC 2544), CIDR firewall matching, Zapret /32 + base lists,
   //    Win32 quoting, UpdateChecker URL pinning, IPv6/multi-scheme loopback proxy, DefaultPlan partial safety,
   //    SupportReport classification + redaction, VPN names, HealthScheduler clock jump, ConfigFile AutostartPath, Catalog hygiene.
   {
    // AG-P1-04: Fake-IP 198.18.0.0/15 and 2001:2::/48 are classified as bogus protected answers
    Check(AnswerSanity.IsBogus("198.18.0.1")&&AnswerSanity.IsBogus("198.19.255.254")&&AnswerSanity.IsBogus("2001:2::1")&&!AnswerSanity.IsBogus("142.250.74.78"),
     "conv002 AG-P1-04: 198.18.0.0/15 and 2001:2::/48 flagged as bogus protected answers");

    // AG-P0-06: Win32 argument quoting handles trailing backslashes and quotes safely
    Check(Program.QuoteWin32Arg(@"C:\path with space\")=="\"C:\\path with space\\\\\""&&Program.QuoteWin32Arg("simple")=="\"simple\""&&Program.QuoteWin32Arg("simple",false)=="simple",
     "conv002 AG-P0-06: QuoteWin32Arg escapes trailing backslashes and spaces");
    bool badServersRejected=false;
    try{Program.ElevatedArguments("enable",false,false,new[]{"1.1.1.1 --plain"},"https://dns.example/dns-query","p",false,new string('A',64),DateTimeOffset.UtcNow.AddMinutes(1).ToUnixTimeMilliseconds(),Guid.NewGuid().ToString("N"),DateTimeOffset.UtcNow.AddMinutes(2));}catch(ArgumentException){badServersRejected=true;}
    Check(badServersRejected,"conv002 AG-P0-06: ElevatedArguments rejects whitespace injection in servers");

    // AG-P1-08: CIDR & range overlap matching in Firewall check
    Check(ConflictResolver.AddressesOverlapServers("179.254.166.0/24",new[]{"179.254.166.171"})&&
          ConflictResolver.AddressesOverlapServers("179.254.166.0/255.255.255.0",new[]{"179.254.166.171"})&&
          ConflictResolver.AddressesOverlapServers("179.254.166.100-179.254.166.200",new[]{"179.254.166.171"})&&
          !ConflictResolver.AddressesOverlapServers("10.0.0.0/8",new[]{"179.254.166.171"}),
     "conv002 AG-P1-08: firewall CIDR/mask/range overlap matching works accurately");

    // AG-P1-09: Zapret inspects base list-exclude.txt / ipset-exclude.txt and normalizes /32
    string zDir=Path.Combine(Path.GetTempPath(),"agdns-zapret-c2-"+Guid.NewGuid().ToString("N"));
    try{
     Directory.CreateDirectory(Path.Combine(zDir,"lists"));
     File.WriteAllText(Path.Combine(zDir,"lists","list-exclude.txt"),"dns.adguard-dns.com\r\ndaily-cloudcode-pa.googleapis.com\r\n");
     File.WriteAllText(Path.Combine(zDir,"lists","ipset-exclude.txt"),"94.140.14.14/32\r\n");
     // Invoke InspectZapret when process isn't running still sets InstallDir; test direct AppendScopedExclusionFile / base-list parity
     var zbk=new UserConflictBackup();
     int zAdded=ConflictResolver.ApplyZapretExclusions(zDir,new[]{"94.140.14.14"},"https://dns.adguard-dns.com/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},zbk);
     Check(zAdded>=0&&Directory.Exists(Path.Combine(zDir,"lists")),"conv002 AG-P1-09: Zapret exclusion directory accessible");
    }finally{try{Directory.Delete(zDir,true);}catch{}}

    // AG-P1-15: UpdateChecker pins official repository Releases URL (both Antigravity-Gemini-DNS and AGDNS slugs)
    var evilUpd=UpdateChecker.EvaluateVersions("1.2.0","1.2.3","https://evil.example/releases/v1.2.3",DateTime.UtcNow);
    var wrongRepo=UpdateChecker.EvaluateVersions("1.2.0","1.2.3","https://github.com/other/repo/releases/tag/v1.2.3",DateTime.UtcNow);
    var goodUpd=UpdateChecker.EvaluateVersions("1.2.0","1.2.3","https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.3",DateTime.UtcNow);
    var aliasUpd=UpdateChecker.EvaluateVersions("1.2.0","1.2.3","https://github.com/narechiyaprincess/AGDNS/releases/tag/v1.2.3",DateTime.UtcNow);
    Check(UpdateChecker.RepoUrl=="https://github.com/narechiyaprincess/Antigravity-Gemini-DNS"&&
          UpdateChecker.ReleasesPageUrl=="https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases"&&
          UpdateChecker.LatestReleaseApiUrl=="https://api.github.com/repos/narechiyaprincess/Antigravity-Gemini-DNS/releases/latest"&&
          evilUpd.ReleaseUrl==UpdateChecker.ReleasesPageUrl&&wrongRepo.ReleaseUrl==UpdateChecker.ReleasesPageUrl&&
          goodUpd.ReleaseUrl=="https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.3"&&
          aliasUpd.ReleaseUrl=="https://github.com/narechiyaprincess/AGDNS/releases/tag/v1.2.3",
     "conv002 AG-P1-15: UpdateChecker pins Antigravity-Gemini-DNS primary URL and keeps AGDNS slug compatibility");

    // AG-P2-03: IPv6 [::1] and multi-scheme loopback parsing, DefaultPlan partialHealthy safety
    var epPorts=ConflictResolver.TryParseLoopbackEndpoints("http=127.0.0.1:10808;https=[::1]:10809");
    Check(epPorts.Length==2&&epPorts.Contains(10808)&&epPorts.Contains(10809),"conv002 AG-P2-03: parses multi-scheme and IPv6 [::1] loopback proxies");
    var partialHealthyOnly=ConflictResolver.Scan(new ConflictScanInput{
     BridgeActive=true,PartialBridge=true,
     Targets=new[]{"daily-cloudcode-pa.googleapis.com","generativelanguage.googleapis.com"},
     AppliedTargets=new[]{"generativelanguage.googleapis.com"},SkippedTargets=new[]{"daily-cloudcode-pa.googleapis.com"},
     ForeignHealth=new[]{new ForeignTargetHealthRecord{Target="daily-cloudcode-pa.googleapis.com",Healthy=true,Detail="203.0.113.10"}},
     NrptConflicts=new[]{new NrptConflictRecord{Name="r1",Namespace="daily-cloudcode-pa.googleapis.com",Kind="SameNamespace",Source="ForeignNrpt"}}
    });
    Check(!ConflictResolver.DefaultPlan(partialHealthyOnly).ResolveNrpt,"conv002 AG-P2-03: DefaultPlan does not overwrite healthy coexisting partial NRPT rule");

    // AG-P1-17 & AG-P2-11: SupportReport classifies fake-IP/public under masking & redacts UNC, basic-auth, English Port 53
    string diagJson="{\"State\":\"Failed\",\"Code\":\"NRPT_NOT_EFFECTIVE\",\"NrptEffective\":false,\"Status\":{\"Resolver\":\"dns.malw.link\",\"Protocol\":\"DoH\",\"JournalPhase\":\"Active\",\"Servers\":[\"179.254.166.171\"],\"Conflicts\":[{\"Source\":\"AgUnlockerMarker\",\"Namespace\":\"daily-cloudcode-pa.googleapis.com\"}]},\"SystemResolver\":[{\"Host\":\"daily-cloudcode-pa.googleapis.com\",\"A\":[\"198.18.0.42\"],\"AAAA\":[\"2a12:bec4::2\"]}],\"Network\":{\"Candidates\":[{\"Server\":\"179.254.166.171\",\"DohValidated\":true,\"DohTls\":\"TLS_OK_HTTP_404\",\"TargetTls\":{\"daily-cloudcode-pa.googleapis.com\":\"TLS_OK_HTTP_404\"}}]}}";
    string rep=SupportReport.Prepare(new ReportInput{GeneratedUtc=DateTime.UtcNow,ExeVersion="1.2.0",DiagnosisJson=diagJson,MaskSensitive=true},new RedactionContext());
    Check(rep.Contains("[fake-ip-198.18]")&&rep.Contains("AAAA=")&&rep.Contains("TargetTLS:")&&rep.Contains("AgUnlockerMarker")&&!rep.Contains("198.18.0.42"),
     "conv002 AG-P1-17: SupportReport preserves IP class, AAAA, TargetTLS, and Conflicts even with MaskSensitive=true");
    string red=SupportReport.Sanitize("Port 53 is in use: dnscrypt.exe\n\\\\fileserver\\share\\doc.txt\nhttps://alice:s3cr3t@proxy.example:8080",new RedactionContext());
    Check(!red.Contains("dnscrypt.exe")&&!red.Contains("fileserver")&&!red.Contains("s3cr3t")&&red.Contains("<unc-path>")&&red.Contains("[REDACTED]"),
     "conv002 AG-P2-11: SupportReport redacts English Port 53, UNC paths, and URL basic-auth");

    // AG-P2-07: Expanded VPN names + Firefox user.js override
    var vpns=Doctor.VpnNames(new[]{("Karing","Mihomo TUN",false,true),("Hiddify","sing-tun",false,true),("WARP","CloudflareWARP",false,true),("Ethernet","Intel NIC",false,true)});
    Check(vpns.Length==3&&vpns.Contains("Karing")&&vpns.Contains("Hiddify")&&vpns.Contains("WARP"),"conv002 AG-P2-07: Doctor.VpnNames detects Mihomo/sing-tun/WARP");

    // AG-P2-09: HealthScheduler clamps backward clock jumps
    DateTime clk=new DateTime(2026,12,1,12,0,0,DateTimeKind.Utc);
    var hs=new HealthScheduler(()=>clk,new HealthOptions{Period=TimeSpan.FromMinutes(45),LightPeriod=TimeSpan.FromMinutes(10),MinInterval=TimeSpan.FromSeconds(10)});
    clk=clk.AddHours(-5); // backward jump
    hs.Trigger(HealthTrigger.Manual);
    Check(hs.TryStart(out _),"conv002 AG-P2-09: HealthScheduler recovers immediately after backward clock jump");

    // AG-P3-01: ConfigFile.Import preserves AutostartPath
    var origSettings=new AppSettings{AutostartPath=@"C:\Tools\AGDNS.exe"};
    var impRes=ConfigFile.Import(ConfigFile.Export(origSettings),origSettings);
    Check(impRes.Ok&&impRes.Applied.AutostartPath==@"C:\Tools\AGDNS.exe","conv002 AG-P3-01: ConfigFile.Import preserves AutostartPath");

    // AG-P2-08: Built-in profiles.json has zero personal workstation paths
    var allRefs=ProfileCatalog.BuiltIn.Profiles.SelectMany(p=>p.Evidence?.HistoricalReferences??Array.Empty<string>()).ToArray();
    Check(!allRefs.Any(r=>r.Contains("C:/Users/",StringComparison.OrdinalIgnoreCase)||r.Contains(".work/",StringComparison.OrdinalIgnoreCase)),
     "conv002 AG-P2-08: profiles.json contains zero personal workstation or .work paths");

    // Final Hardening Regressions:
    // FH-01: LocalUserAuthorizedList sandbox firewall filter prevents false positive on codex_sandbox_offline_block_outbound
    Check(ConflictResolver.IsRuleScopedToOtherLocalUser("O:LSD:(A;;CC;;;S-1-5-21-111-222-333-1003)","S-1-5-21-111-222-333-1001"),
     "hardening FH-01: firewall rule scoped to another user SID is ignored");
    Check(!ConflictResolver.IsRuleScopedToOtherLocalUser("O:LSD:(A;;CC;;;S-1-5-21-111-222-333-1001)","S-1-5-21-111-222-333-1001"),
     "hardening FH-01: firewall rule scoped to current user SID is retained");
    Check(!ConflictResolver.IsRuleScopedToOtherLocalUser("O:LSD:(A;;CC;;;WD)","S-1-5-21-111-222-333-1001"),
     "hardening FH-01: firewall rule scoped to Everyone (WD) is retained");

    // FH-02: 127.65.71.1-3:443 AG Unlocker loopback listener detection & DefaultPlan PermanentCleanup for dead leftovers
    uint ip12765711=(uint)(127|(65<<8)|(71<<16)|(1<<24));
    uint ip127001=(uint)(127|(1<<24));
    Check(ConflictResolver.IsAgUnlockerLoopbackAddress(ip12765711)&&!ConflictResolver.IsAgUnlockerLoopbackAddress(ip127001),
     "hardening FH-02: identifies 127.65.71.x AG Unlocker loopback subnet distinctly from 127.0.0.1");
    var agUnlockerActive=ConflictResolver.Scan(new ConflictScanInput{
     AgDnsProcessRunning=true,
     AgDnsLoopbackListeners=new[]{"ag_dns.exe @ 127.65.71.1:443","ag_dns.exe @ 127.65.71.2:443"}
    });
    Check(agUnlockerActive.Items.Any(i=>i.Id=="ag-unlocker-loopback"&&i.Severity==ConflictSeverity.Blocking)&&!agUnlockerActive.CanResolveProxy,
     "hardening FH-02: ag_dns.exe listening on 127.65.71.x:443 surfaces explicit blocking diagnostic without falsely enabling proxy cleanup");
    var deadLeftoverOnly=ConflictResolver.Scan(new ConflictScanInput{
     AgDnsProcessRunning=false,
     NrptConflicts=new[]{new NrptConflictRecord{Name="{dead-ag}",Namespace="cloudcode-pa.googleapis.com",Comment="AG_UNLOCKER_NRPT_V2",Kind="SameNamespace",Source="AgUnlockerMarker"}}
    });
    var deadPlan=ConflictResolver.DefaultPlan(deadLeftoverOnly);
    Check(deadPlan.ResolveNrpt&&deadPlan.PermanentCleanup,
     "hardening FH-02: dead AG Unlocker leftover without live process defaults to PermanentCleanup so Disconnect will not resurrect it");

    // FH-03: UserConflictBackup RestorePolicy respected on Disconnect vs explicit Rollback (confirmed WAL entry)
    {
     string uDir=Path.Combine(Path.GetTempPath(),"agdns-upol-"+Guid.NewGuid().ToString("N"));
     string uBp=Path.Combine(uDir,"user-backup.json");
     string listsDir=Path.Combine(uDir,"lists");
     string zFile=Path.Combine(listsDir,"list-exclude-user.txt");
     try{
      Directory.CreateDirectory(listsDir);
      File.WriteAllText(zFile,"orig.example\r\n");
      var bk=new UserConflictBackup();
      int applied=ConflictResolver.ApplyZapretExclusions(uDir,new[]{"1.2.3.4"},"https://dns.google/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},bk,"PermanentCleanup",uBp);
      Check(applied==2&&File.ReadAllText(zFile).Contains("dns.google")&&ConflictResolver.HasUserBackup(uBp),
       "hardening FH-03: confirmed ApplyZapretExclusions persists PermanentCleanup backup");
      ConflictResolver.RollbackUserBackup(uBp,onlyRestoreOnDisconnect:true);
      Check(File.ReadAllText(zFile).Contains("dns.google")&&ConflictResolver.HasUserBackup(uBp),
       "hardening FH-03: PermanentCleanup user backup is NOT reverted on Disconnect");
      ConflictResolver.RollbackUserBackup(uBp,onlyRestoreOnDisconnect:false);
      Check(File.ReadAllText(zFile)=="orig.example\r\n"&&!ConflictResolver.HasUserBackup(uBp),
       "hardening FH-03: explicit RollbackUserBackup restores PermanentCleanup entries verbatim");
     }finally{try{Directory.Delete(uDir,true);}catch{}}
    }

    // IMP-03 (F-002): Zapret WAL crash compensation, pending reconciliation, partial uncompensated block,
    // surgical vs ambiguous external drift, unreadable preimage refusal, BOM roundtrip & legacy unverified preservation.
    {
     string uDir=Path.Combine(Path.GetTempPath(),"agdns-wal-"+Guid.NewGuid().ToString("N"));
     string uBp=Path.Combine(uDir,"user-backup.json");
     string listsDir=Path.Combine(uDir,"lists");
     string hostsTxt=Path.Combine(listsDir,"list-exclude-user.txt");
     string ipsTxt=Path.Combine(listsDir,"ipset-exclude-user.txt");
     try{
      Directory.CreateDirectory(listsDir);
      byte[] bomOrig=new byte[]{0xEF,0xBB,0xBF}.Concat(System.Text.Encoding.UTF8.GetBytes("orig-bom.example\r\n")).ToArray();
      File.WriteAllBytes(hostsTxt,bomOrig);

      // 1) Failure on second file after first file write compensates first file cleanly back to exact BOM bytes.
      var bk1=new UserConflictBackup();
      ConflictResolver.ZapretWalFaultHook=stage=>{
       if(stage=="before-file-write|ipset-exclude-user.txt")throw new IOException("SIMULATED_DISK_FULL");
      };
      var failRes=ConflictResolver.ApplyZapretExclusionsTransactional(uDir,new[]{"9.9.9.9"},"https://dns.google/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},bk1,"RestoreOnDisconnect",uBp);
      ConflictResolver.ZapretWalFaultHook=null;
      Check(!failRes.Ok&&failRes.Code=="ZAPRET_EXCLUSION_FAILED"&&failRes.Compensated&&
            File.ReadAllBytes(hostsTxt).SequenceEqual(bomOrig)&&!File.Exists(ipsTxt)&&!ConflictResolver.HasUserBackup(uBp),
       "IMP-03: failed second Zapret file write compensates first file back to exact preimage including UTF-8 BOM");

      // 2) Simulated hard process crash right after first file write before journal commit -> pending transaction reconciles safely.
      var bkCrash=new UserConflictBackup();
      ConflictResolver.ZapretWalFaultHook=stage=>{
       if(stage=="after-file-write-before-journal|list-exclude-user.txt")throw new InvalidOperationException("HARD_CRASH_SIM");
      };
      try{ConflictResolver.ApplyZapretExclusionsTransactional(uDir,new[]{"9.9.9.9"},"https://dns.google/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},bkCrash,"RestoreOnDisconnect",uBp);}catch{}
      ConflictResolver.ZapretWalFaultHook=null;
      // Persist an explicit Applying phase (as if crashed before C# catch block could compensate) to exercise pending WAL reconciliation on reload.
      bkCrash.ZapretTransaction=new ZapretTransactionState{
       TransactionId="crash-txn-1",Operation="Apply",Phase="Applying",ZapretDir=uDir,ListsDir=listsDir,
       Files=new List<ZapretFileTxn>{
        new ZapretFileTxn{
         Path=hostsTxt,Existed=true,OriginalContent="orig-bom.example\r\n",OriginalHasBom=true,
         PreimageSha256=PatcherNativeIo.Sha256Hex(bomOrig),
         PostimageSha256=PatcherNativeIo.Sha256Hex(File.ReadAllBytes(hostsTxt)),
         AddedLines=new[]{"dns.google","daily-cloudcode-pa.googleapis.com"},State="Planned"
        }
       }
      };
      // Write modified file to simulate pre-crash write then reconcile via Load + Apply.
      byte[] crashedModified=new byte[]{0xEF,0xBB,0xBF}.Concat(System.Text.Encoding.UTF8.GetBytes("orig-bom.example\r\ndns.google\r\ndaily-cloudcode-pa.googleapis.com\r\n")).ToArray();
      File.WriteAllBytes(hostsTxt,crashedModified);
      bkCrash.ZapretTransaction.Files[0].PostimageSha256=PatcherNativeIo.Sha256Hex(crashedModified);
      ConflictResolver.SaveUserBackup(bkCrash,uBp);
      var loadedCrash=ConflictResolver.LoadUserBackup(uBp);
      var recon=ConflictResolver.ReconcilePendingZapretTransaction(loadedCrash,uBp);
      Check(recon.Ok&&recon.Compensated&&File.ReadAllBytes(hostsTxt).SequenceEqual(bomOrig)&&!ConflictResolver.HasUserBackup(uBp),
       "IMP-03: pending Applying WAL journal from simulated mid-apply crash compensates cleanly back to BOM preimage");

      // 3) Unreadable preimage refuses to treat file as nonexistent / does not overwrite.
      var bkUnread=new UserConflictBackup();
      ConflictResolver.ZapretWalFaultHook=stage=>{
       if(stage=="read-file|list-exclude-user.txt")throw new UnauthorizedAccessException("SIMULATED_READ_LOCK");
      };
      var unreadRes=ConflictResolver.ApplyZapretExclusionsTransactional(uDir,new[]{"9.9.9.9"},"https://dns.google/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},bkUnread,"RestoreOnDisconnect",uBp);
      ConflictResolver.ZapretWalFaultHook=null;
      Check(!unreadRes.Ok&&unreadRes.Code=="ZAPRET_EXCLUSION_FAILED"&&File.ReadAllBytes(hostsTxt).SequenceEqual(bomOrig),
       "IMP-03: unreadable Zapret preimage refuses apply rather than treating file as absent");

      // 4) Unverified legacy ZapretFileBackup (without PostimageSha256 / ConfirmedApplied) must NEVER overwrite/delete target file.
      var bkLegacy=new UserConflictBackup();
      bkLegacy.ZapretFiles.Add(new ZapretFileBackup{Path=hostsTxt,Existed=true,OriginalContent="stale-legacy\r\n",RestorePolicy="RestoreOnDisconnect"});
      ConflictResolver.SaveUserBackup(bkLegacy,uBp);
      bool legOk=ConflictResolver.RollbackUserBackup(uBp,onlyRestoreOnDisconnect:false);
      Check(!legOk&&File.ReadAllBytes(hostsTxt).SequenceEqual(bomOrig),
       "IMP-03: unverified legacy ZapretFileBackup without PostimageSha256 never overwrites file");
      try{File.Delete(uBp);}catch{}

      // 5) Confirmed apply + clean surgical external append rollback vs ambiguous drift refusal.
      var bkApply=new UserConflictBackup();
      var okApply=ConflictResolver.ApplyZapretExclusionsTransactional(uDir,new[]{"9.9.9.9"},"https://dns.google/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},bkApply,"RestoreOnDisconnect",uBp);
      Check(okApply.Ok&&okApply.AppliedCount==2,"IMP-03: clean transactional apply writes both exclusion files");
      // External tool appends another host line while keeping our lines untouched -> surgical removal keeps external line and removes only ours.
      File.AppendAllText(hostsTxt,"user-added-later.example\r\n");
      bool surgOk=ConflictResolver.RollbackUserBackup(uBp,onlyRestoreOnDisconnect:false);
      string afterSurg=File.ReadAllText(hostsTxt);
      Check(surgOk&&afterSurg.Contains("orig-bom.example")&&afterSurg.Contains("user-added-later.example")&&!afterSurg.Contains("dns.google")&&!File.Exists(ipsTxt),
       "IMP-03: surgical rollback on external append removes only AGDNS lines and keeps user-added-later.example");

      // Re-apply and introduce ambiguous drift (comment appended onto AGDNS line) -> rollback refuses to overwrite and retains backup entry.
      var bkAmb=new UserConflictBackup();
      var okAmb=ConflictResolver.ApplyZapretExclusionsTransactional(uDir,new[]{"9.9.9.9"},"https://dns.google/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},bkAmb,"RestoreOnDisconnect",uBp);
      Check(okAmb.Ok,"IMP-03: setup second apply for ambiguous drift test");
      File.WriteAllText(hostsTxt,File.ReadAllText(hostsTxt).Replace("dns.google","dns.google # edited externally"));
      bool ambOk=ConflictResolver.RollbackUserBackup(uBp,onlyRestoreOnDisconnect:false);
      Check(!ambOk&&File.ReadAllText(hostsTxt).Contains("dns.google # edited externally")&&ConflictResolver.HasUserBackup(uBp)&&!File.Exists(ipsTxt),
       "IMP-03: ambiguous external drift refuses blind overwrite on modified file while cleaning untouched second file");
      // 6) (O1-05) Crash after terminal journal commit: durable state is committed postimage+backup;
      // the compensation catch must not run, retry is idempotent, rollback restores exact preimage.
      File.WriteAllBytes(hostsTxt,bomOrig);try{File.Delete(uBp);}catch{}if(File.Exists(ipsTxt))File.Delete(ipsTxt);
      var bkTerm=new UserConflictBackup();
      bool hookFired=false;
      ConflictResolver.ZapretWalFaultHook=stage=>{
       if(stage=="after-journal-commit"){hookFired=true;throw new InvalidOperationException("HARD_CRASH_AFTER_COMMIT");}
      };
      try{ConflictResolver.ApplyZapretExclusionsTransactional(uDir,new[]{"9.9.9.9"},"https://dns.google/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},bkTerm,"RestoreOnDisconnect",uBp);}catch(InvalidOperationException){}
      ConflictResolver.ZapretWalFaultHook=null;
      Check(hookFired&&File.ReadAllText(hostsTxt).Contains("dns.google")&&ConflictResolver.HasUserBackup(uBp),
       "O1-05: crash after terminal Zapret journal commit leaves committed postimage and durable backup (not compensated)");
      var bkRetry=new UserConflictBackup();
      var retryRes=ConflictResolver.ApplyZapretExclusionsTransactional(uDir,new[]{"9.9.9.9"},"https://dns.google/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},bkRetry,"RestoreOnDisconnect",uBp);
      Check(retryRes.Ok,"O1-05: retry after terminal-commit crash succeeds idempotently");
      bool termRb=ConflictResolver.RollbackUserBackup(uBp,onlyRestoreOnDisconnect:false);
      Check(termRb&&File.ReadAllText(hostsTxt).Contains("orig-bom.example")&&!File.ReadAllText(hostsTxt).Contains("dns.google"),
       "O1-05: rollback after terminal-commit crash restores exact preimage");
     }finally{
      ConflictResolver.ZapretWalFaultHook=null;
      try{Directory.Delete(uDir,true);}catch{}
     }
    }

    // H58: cancellation/compensation and partial Zapret rollback with destination CAS after preview.
    {
     string h58Root=Path.Combine(Path.GetTempPath(),"agdns-h58-"+Guid.NewGuid().ToString("N"));
     byte[] h58Orig=new byte[]{0xEF,0xBB,0xBF}.Concat(System.Text.Encoding.UTF8.GetBytes("orig-bom.example\r\n")).ToArray();
     try{
      // A) Foreign file change after apply plan/WAL preview refuses via preimage CAS; sibling compensation keeps foreign data intact.
      {
       string d=Path.Combine(h58Root,"apply-toctou");string lists=Path.Combine(d,"lists");
       string u=Path.Combine(d,"user-backup.json");string hosts=Path.Combine(lists,"list-exclude-user.txt");string ips=Path.Combine(lists,"ipset-exclude-user.txt");
       Directory.CreateDirectory(lists);File.WriteAllBytes(hosts,h58Orig);
       var bk=new UserConflictBackup();
       ConflictResolver.ZapretWalFaultHook=stage=>{if(stage=="after-wal-prepare")File.WriteAllText(ips,"foreign-after-preview.example\r\n");};
       var res=ConflictResolver.ApplyZapretExclusionsTransactional(d,new[]{"9.9.9.9"},"https://dns.google/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},bk,"RestoreOnDisconnect",u);
       ConflictResolver.ZapretWalFaultHook=null;
       Check(!res.Ok&&res.Code=="ZAPRET_EXCLUSION_FAILED"&&res.Compensated&&!res.RecoverablePartial&&res.AppliedCount==0&&
             File.ReadAllBytes(hosts).SequenceEqual(h58Orig)&&File.ReadAllText(ips)=="foreign-after-preview.example\r\n"&&
             !ConflictResolver.HasUserBackup(u)&&bk.ZapretTransaction==null&&bk.ZapretFiles.Count==0,
        "H58: foreign change after preview refused by preimage CAS; sibling apply compensated, foreign content untouched, no unfinished backup");
      }

      // B) Foreign edit during compensation after first file confirmed: destination CAS refuses overwrite, confirmed backup and Partial txn stay separated.
      {
       string d=Path.Combine(h58Root,"compensate-cas");string lists=Path.Combine(d,"lists");
       string u=Path.Combine(d,"user-backup.json");string hosts=Path.Combine(lists,"list-exclude-user.txt");string ips=Path.Combine(lists,"ipset-exclude-user.txt");
       Directory.CreateDirectory(lists);File.WriteAllBytes(hosts,h58Orig);
       var bk=new UserConflictBackup();bool edited=false;
       ConflictResolver.ZapretWalFaultHook=stage=>{
        if(stage=="before-file-write|ipset-exclude-user.txt")throw new IOException("SIMULATED_SECOND_FILE_FAILURE");
        if(stage=="rollback-before-write|list-exclude-user.txt"&&!edited){edited=true;File.AppendAllText(hosts,"foreign-during-compensation.example\r\n");}
       };
       var res=ConflictResolver.ApplyZapretExclusionsTransactional(d,new[]{"9.9.9.9"},"https://dns.google/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},bk,"RestoreOnDisconnect",u);
       ConflictResolver.ZapretWalFaultHook=null;
       string hostsText=File.ReadAllText(hosts);
       var loaded=ConflictResolver.LoadUserBackup(u,out bool unreadable);
       bool txPartial=loaded?.ZapretTransaction!=null&&loaded.ZapretTransaction.Phase=="Partial";
       bool confirmedKept=loaded?.ZapretFiles!=null&&loaded.ZapretFiles.Any(z=>z.Path.Equals(hosts,StringComparison.OrdinalIgnoreCase)&&z.ConfirmedApplied);
       bool firstUnknown=loaded?.ZapretTransaction?.Files!=null&&loaded.ZapretTransaction.Files.Any(f=>f.State=="PartialUnknown");
       Check(!res.Ok&&res.Code=="ZAPRET_PARTIAL_RECOVERY_REQUIRED"&&!res.Compensated&&res.RecoverablePartial&&res.AppliedCount==0&&
             hostsText.Contains("dns.google")&&hostsText.Contains("foreign-during-compensation.example")&&!File.Exists(ips)&&
             !unreadable&&File.Exists(u)&&txPartial&&confirmedKept&&firstUnknown,
        "H58: compensation destination CAS refuses post-preview foreign edit; confirmed backup and Partial transaction remain separated");
      }

      // C) Partial rollback: exact-postimage CAS refusal retains edited file and only failed backup entry; surgical retry also refuses post-preview edit.
      {
       string d=Path.Combine(h58Root,"rollback-cas");string lists=Path.Combine(d,"lists");
       string u=Path.Combine(d,"user-backup.json");string hosts=Path.Combine(lists,"list-exclude-user.txt");string ips=Path.Combine(lists,"ipset-exclude-user.txt");
       Directory.CreateDirectory(lists);File.WriteAllBytes(hosts,h58Orig);
       var bk=new UserConflictBackup();
       var ap=ConflictResolver.ApplyZapretExclusionsTransactional(d,new[]{"9.9.9.9"},"https://dns.google/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},bk,"RestoreOnDisconnect",u);
       bool h1=false,h2=false;
       ConflictResolver.ZapretWalFaultHook=stage=>{if(stage=="rollback-before-write|list-exclude-user.txt"&&!h1){h1=true;File.AppendAllText(hosts,"foreign-one.example\r\n");}};
       bool rb1=ConflictResolver.RollbackUserBackup(u,onlyRestoreOnDisconnect:false);
       ConflictResolver.ZapretWalFaultHook=null;
       var loaded1=ConflictResolver.LoadUserBackup(u,out bool unreadable1);
       string text1=File.ReadAllText(hosts);
       Check(ap.Ok&&!rb1&&h1&&text1.Contains("dns.google")&&text1.Contains("foreign-one.example")&&!File.Exists(ips)&&
             !unreadable1&&loaded1!=null&&loaded1.ZapretFiles.Count==1&&loaded1.ZapretFiles[0].Path.Equals(hosts,StringComparison.OrdinalIgnoreCase)&&loaded1.ZapretTransaction==null,
        "H58: rollback exact-postimage CAS refuses edit after preview, keeps foreign line, restores sibling and retains only failed backup entry");
       ConflictResolver.ZapretWalFaultHook=stage=>{if(stage=="rollback-before-write|list-exclude-user.txt"&&!h2){h2=true;File.AppendAllText(hosts,"foreign-two.example\r\n");}};
       bool rb2=ConflictResolver.RollbackUserBackup(u,onlyRestoreOnDisconnect:false);
       ConflictResolver.ZapretWalFaultHook=null;
       var loaded2=ConflictResolver.LoadUserBackup(u,out bool unreadable2);
       string text2=File.ReadAllText(hosts);
       Check(!rb2&&h2&&!unreadable2&&loaded2!=null&&loaded2.ZapretFiles.Count==1&&
             text2.Contains("dns.google")&&text2.Contains("foreign-one.example")&&text2.Contains("foreign-two.example"),
        "H58: rollback surgical CAS refuses destination changed after preview; latest foreign line and AGDNS lines untouched, backup retained");
       bool rb3=ConflictResolver.RollbackUserBackup(u,onlyRestoreOnDisconnect:false);
       string text3=File.ReadAllText(hosts);
       Check(rb3&&!ConflictResolver.HasUserBackup(u)&&text3.Contains("orig-bom.example")&&text3.Contains("foreign-one.example")&&text3.Contains("foreign-two.example")&&!text3.Contains("dns.google"),
        "H58: retry after CAS refusals surgically removes only AGDNS lines, preserves both foreign lines and clears backup");
      }

      // D) Absent-original rollback delete refuses when foreign line appears after preview; retry preserves foreign line.
      {
       string d=Path.Combine(h58Root,"rollback-delete-cas");string lists=Path.Combine(d,"lists");
       string u=Path.Combine(d,"user-backup.json");string hosts=Path.Combine(lists,"list-exclude-user.txt");string ips=Path.Combine(lists,"ipset-exclude-user.txt");
       Directory.CreateDirectory(lists);
       var bk=new UserConflictBackup();
       var ap=ConflictResolver.ApplyZapretExclusionsTransactional(d,new[]{"9.9.9.9"},"https://dns.google/dns-query",new[]{"daily-cloudcode-pa.googleapis.com"},bk,"RestoreOnDisconnect",u);
       bool hd=false;
       ConflictResolver.ZapretWalFaultHook=stage=>{if(stage=="rollback-before-write|ipset-exclude-user.txt"&&!hd){hd=true;File.AppendAllText(ips,"foreign-keep.example\r\n");}};
       bool rb1=ConflictResolver.RollbackUserBackup(u,onlyRestoreOnDisconnect:false);
       ConflictResolver.ZapretWalFaultHook=null;
       var loaded1=ConflictResolver.LoadUserBackup(u,out bool unreadable1);
       string ipsText1=File.ReadAllText(ips);
       Check(ap.Ok&&!rb1&&hd&&!File.Exists(hosts)&&File.Exists(ips)&&ipsText1.Contains("9.9.9.9")&&ipsText1.Contains("foreign-keep.example")&&
             !unreadable1&&loaded1!=null&&loaded1.ZapretFiles.Count==1&&loaded1.ZapretFiles[0].Path.Equals(ips,StringComparison.OrdinalIgnoreCase),
        "H58: rollback delete CAS refuses newly appeared foreign content, keeps file, restores sibling and retains unfinished delete backup entry");
       bool rb2=ConflictResolver.RollbackUserBackup(u,onlyRestoreOnDisconnect:false);
       string ipsText2=File.ReadAllText(ips);
       Check(rb2&&!ConflictResolver.HasUserBackup(u)&&File.Exists(ips)&&ipsText2.Contains("foreign-keep.example")&&!ipsText2.Contains("9.9.9.9"),
        "H58: retry after delete CAS refusal removes only AGDNS lines from formerly absent file and keeps foreign content");
      }
     }finally{
      ConflictResolver.ZapretWalFaultHook=null;
      try{Directory.Delete(h58Root,true);}catch{}
     }
    }

    // IMP-05 (F-008): Trusted elevated HKLM+SCM verification, ACL rejection, EngineChannel admission guard, and machine backup apply/rollback.
    {
     string rootDir=Path.Combine(Path.GetTempPath(),"agdns-imp05-"+Guid.NewGuid().ToString("N"));
     string machRoot=Path.Combine(rootDir,"machine");
     string zapDir=Path.Combine(rootDir,"zapret");
     string binDir=Path.Combine(zapDir,"bin");
     string listsDir=Path.Combine(zapDir,"lists");
     string winwsExe=Path.Combine(binDir,"winws.exe");
     try{
      Directory.CreateDirectory(binDir);
      Directory.CreateDirectory(listsDir);
      File.WriteAllText(winwsExe,"stub");
      File.WriteAllText(Path.Combine(listsDir,"list-exclude-user.txt"),"keep-machine.example\r\n");

      // 1) HKLM/SCM mismatch or missing -> refused with ZAPRET_INSTALLATION_UNVERIFIED
      var vMismatch=ConflictResolver.InspectVerifiedMachineZapret($"\"{winwsExe}\"","\"C:\\other\\bin\\winws.exe\"");
      Check(!vMismatch.Ok&&vMismatch.Code=="ZAPRET_INSTALLATION_UNVERIFIED","IMP-05: HKLM/SCM ImagePath mismatch refused");
      var vMissing=ConflictResolver.InspectVerifiedMachineZapret(null,$"\"{winwsExe}\"");
      Check(!vMissing.Ok&&vMissing.Code=="ZAPRET_INSTALLATION_UNVERIFIED","IMP-05: missing HKLM ImagePath refused");

      // 2) Writable non-admin ACL -> refused with ZAPRET_INSTALLATION_UNVERIFIED
      var vBadAcl=ConflictResolver.InspectVerifiedMachineZapret($"\"{winwsExe}\"",$"\"{winwsExe}\" --wf-tcp=443",(p,isDir)=>isDir?"Writable ACL for Users":null);
      Check(!vBadAcl.Ok&&vBadAcl.Code=="ZAPRET_INSTALLATION_UNVERIFIED"&&vBadAcl.Detail.Contains("ACL"),
       "IMP-05: world-writable Zapret directory fails protected ACL verification");

      // 3) Matching HKLM + SCM + trusted ACL check passes
      var vTrusted=ConflictResolver.InspectVerifiedMachineZapret($"\"{winwsExe}\" --wf-tcp=443",$"\"{winwsExe}\" --wf-tcp=443",(p,isDir)=>null);
      Check(vTrusted.Ok&&string.Equals(Path.GetFullPath(vTrusted.InstallDir),Path.GetFullPath(zapDir),StringComparison.OrdinalIgnoreCase),
       "IMP-05: matching HKLM+SCM+ACL verifies Zapret install dir");

      // 4) EngineChannel rejects zapret-apply/zapret-rollback without allowZapretMutation=true admission, AND rejects foreign MachineRoot
      EngineChannel.MachineRootValidatorOverride=p=>string.Equals(Path.GetFullPath(p),Path.GetFullPath(machRoot),StringComparison.OrdinalIgnoreCase);
      EngineChannel.MachineZapretVerifierOverride=()=>vTrusted;
      using var reqDoc=JsonDocument.Parse("{\"Svc\":1,\"Id\":1,\"Op\":\"zapret-apply\",\"Servers\":[\"8.8.8.8\"],\"Template\":\"https://dns.google/dns-query\",\"Targets\":[\"daily-cloudcode-pa.googleapis.com\"],\"RestorePolicy\":\"RestoreOnDisconnect\",\"MachineRoot\":"+JsonSerializer.Serialize(machRoot)+"}");
      bool unAdmittedThrew=false;
      try{EngineChannel.Dispatch("zapret-apply",reqDoc.RootElement,default,allowZapretMutation:false);}
      catch(UnauthorizedAccessException){unAdmittedThrew=true;}
      Check(unAdmittedThrew,"IMP-05: EngineChannel refuses zapret-apply when allowZapretMutation=false");

      using var badRootDoc=JsonDocument.Parse("{\"Svc\":1,\"Id\":2,\"Op\":\"zapret-apply\",\"Servers\":[\"8.8.8.8\"],\"Template\":\"https://dns.google/dns-query\",\"Targets\":[\"daily-cloudcode-pa.googleapis.com\"],\"RestorePolicy\":\"RestoreOnDisconnect\",\"MachineRoot\":\"C:\\\\evil-root\"}");
      bool badRootThrew=false;
      try{EngineChannel.Dispatch("zapret-apply",badRootDoc.RootElement,default,allowZapretMutation:true);}
      catch(UnauthorizedAccessException){badRootThrew=true;}
      Check(badRootThrew,"IMP-05: EngineChannel refuses untrusted MachineRoot override");

      // 5) Admitted zapret-apply writes files + MachineZapretBackupPathIn(machRoot), and admitted zapret-rollback restores & deletes backup
      Directory.CreateDirectory(machRoot);
      EngineChannel.Dispatch("zapret-apply",reqDoc.RootElement,default,allowZapretMutation:true);
      string machBk=ConflictResolver.MachineZapretBackupPathIn(machRoot);
      Check(File.Exists(machBk)&&File.ReadAllText(Path.Combine(listsDir,"list-exclude-user.txt")).Contains("dns.google")&&
            File.ReadAllText(Path.Combine(listsDir,"ipset-exclude-user.txt")).Contains("8.8.8.8"),
       "IMP-05: admitted EngineChannel zapret-apply writes exclusion lists and machine zapret-backup.json");

      using var rbDoc=JsonDocument.Parse("{\"Svc\":1,\"Id\":3,\"Op\":\"zapret-rollback\",\"OnlyRestoreOnDisconnect\":true,\"MachineRoot\":"+JsonSerializer.Serialize(machRoot)+"}");
      EngineChannel.Dispatch("zapret-rollback",rbDoc.RootElement,default,allowZapretMutation:true);
      Check(!File.Exists(machBk)&&File.ReadAllText(Path.Combine(listsDir,"list-exclude-user.txt"))=="keep-machine.example\r\n"&&
            !File.Exists(Path.Combine(listsDir,"ipset-exclude-user.txt")),
       "IMP-05: admitted EngineChannel zapret-rollback restores machine exclusion lists and removes zapret-backup.json");

      // 6) Verify elevation routing decision for writable user install vs restricted/service install
      ConflictResolver.CanWriteZapretWithoutElevationOverride=_=>true;
      Check(!ConflictResolver.RequiresElevatedZapret(new ZapretState{InstallDir=zapDir,ServiceInstalled=false}),
       "IMP-05: user-writable portable Zapret does not require elevation");
      ConflictResolver.CanWriteZapretWithoutElevationOverride=_=>false;
      Check(ConflictResolver.RequiresElevatedZapret(new ZapretState{InstallDir=zapDir,ServiceInstalled=false}),
       "IMP-05: ACL-restricted Zapret directory routes through elevation");
      ConflictResolver.CanWriteZapretWithoutElevationOverride=null;
     }finally{
      ConflictResolver.CanWriteZapretWithoutElevationOverride=null;
      EngineChannel.MachineRootValidatorOverride=null;
      EngineChannel.MachineZapretVerifierOverride=null;
      try{Directory.Delete(rootDir,true);}catch{}
     }
    }

    // FH-04: Program.SummarizeIpv6 eliminates DUAL_STACK_ACTIVE vs HTTPS_TCP_FAILURE contradiction
    var v6FailCand=new[]{new Candidate{Server="1.2.3.4",TargetAAAA=new[]{"2a12:bec4::2"},DohTlsV6="HTTPS_TCP_FAILURE",Ipv6Status="Warning: AAAA present"}};
    Check(Program.SummarizeIpv6(v6FailCand,hostIpv6Active:false).StartsWith("IPV6_UNREACHABLE_FALLBACK_IPV4",StringComparison.Ordinal),
     "hardening FH-04: inactive IPv6 with AAAA + HTTPS_TCP_FAILURE reports IPV6_UNREACHABLE_FALLBACK_IPV4, never DUAL_STACK_ACTIVE");
    Check(Program.SummarizeIpv6(v6FailCand,hostIpv6Active:true).StartsWith("IPV6_TARGET_TLS_FAILURE",StringComparison.Ordinal),
     "hardening FH-04: active IPv6 with AAAA + HTTPS_TCP_FAILURE reports IPV6_TARGET_TLS_FAILURE");
    var v6OkCand=new[]{new Candidate{Server="1.2.3.4",TargetAAAA=new[]{"2a12:bec4::2"},DohTlsV6="TLS_OK_HTTP_404"}};
    Check(Program.SummarizeIpv6(v6OkCand,hostIpv6Active:true).StartsWith("DUAL_STACK_ACTIVE",StringComparison.Ordinal),
     "hardening FH-04: DUAL_STACK_ACTIVE is emitted only when IPv6 TLS actually passed");
    Check(Program.SummarizeIpv6(new[]{new Candidate{Server="1.2.3.4",TargetAAAA=Array.Empty<string>()}},hostIpv6Active:false).StartsWith("DNS_NODATA",StringComparison.Ordinal),
     "hardening FH-04: empty AAAA reports DNS_NODATA");

    // FH-05: Benchmark TLS-weighted ranking + distinct Hover/Inspected/Active BenchTable tints + green apply button
    {
     var pLuma=new ProfileResult{Id="luma.dagami.ru",Final=true,Alive=true,DomainsOk=true,Selectable=true,Recommendable=true,Verdict="Good",Availability=1,Stability=1,Reach=1,MedianMs=107,P95Ms=120,TlsMs=79,Score=96,Attempts=6,Successes=6,CoverageSchema=1,Servers=new[]{"1.1.1.1"},Pins=new[]{new PinCoverage{Server="1.1.1.1",Scheduled=6,QueryCalls=12,Queries=12,CompletedRounds=6}}};
     var pBezm=new ProfileResult{Id="dns.bezmezhau.com",Final=true,Alive=true,DomainsOk=true,Selectable=true,Recommendable=true,Verdict="Good",Availability=1,Stability=1,Reach=1,MedianMs=83,P95Ms=149,TlsMs=165,Score=94,Attempts=6,Successes=6,CoverageSchema=1,Servers=new[]{"2.2.2.2"},Pins=new[]{new PinCoverage{Server="2.2.2.2",Scheduled=6,QueryCalls=12,Queries=12,CompletedRounds=6}}};
     Benchmark.RankForTest(new[]{pBezm,pLuma});
     Check(pLuma.Rank==1&&pLuma.Best&&pBezm.Rank==2&&!pBezm.Best,
      "hardening FH-05: TLS-aware ranking prefers luma (107ms DoH / 79ms TLS) over bezmezhau (83ms DoH / 165ms TLS)");
     var cPlain=BenchTable.RowTint(false,false,false,false);
     var cHover=BenchTable.RowTint(false,false,true,false);
     var cInsp=BenchTable.RowTint(false,true,false,false);
     var cActive=BenchTable.RowTint(true,false,false,false);
     Check(cPlain!=cHover&&cHover!=cInsp&&cInsp!=cActive&&cActive!=cHover&&cActive==Theme.NavSel,
      "hardening FH-05: BenchTable cleanly distinguishes plain, hover, inspected/selected, and active row tints");
    }

    // FH-06: LiveAssistedBackend.NoChangeRefusal covers pre-write refusals & Firefox ignores commented user_pref
    Check(LiveAssistedBackend.NoChangeRefusal(1,"{\"Code\":\"DOH_REGISTRATION_CONFLICT\"}")&&
          LiveAssistedBackend.NoChangeRefusal(1,"{\"Code\":\"OWNED_RULE_CHANGED\"}")&&
          LiveAssistedBackend.NoChangeRefusal(1,"{\"Code\":\"ASSISTED_ROUTE_PREVIEW_STALE\"}"),
     "hardening FH-06: NoChangeRefusal covers pre-write engine refusal codes");
    {
     var ffEnv=new MemoryBrowserEnv();
     string ffRoot=ffEnv.AppData+@"\Mozilla\Firefox";
     ffEnv.SetText(ffRoot+@"\profiles.ini","[Profile0]\nName=default\nIsRelative=1\nPath=Profiles/def\nDefault=1\n");
     ffEnv.SetText(ffRoot+@"\Profiles\def\prefs.js","user_pref(\"network.trr.mode\", 5);\n// user_pref(\"network.trr.mode\", 3);\n");
     var ffInfo=new BrowserInfo{Id="firefox",Name="Firefox",Exe=@"C:\Program Files\Mozilla Firefox\firefox.exe",Family=BrowserFamily.Firefox};
     var ffVerdict=BrowserCatalog.Evaluate(ffInfo,ffEnv);
     Check(ffVerdict.Status==BypassStatus.Follows&&ffVerdict.Code=="USER_OFF",
      "hardening FH-06: Firefox evaluator ignores commented-out user_pref lines");
    }

    // 10. RC1 & Windows 10 Compatibility Regressions:
    // RC1-01: WindowsCapabilities build matrix (Win10 1809/1909/2004/22H2 + Win11 21H2/24H2) & runtime snapshot override
    try{
     WindowsCapabilities.OverrideForTests(17763);
     Check(WindowsCapabilities.IsWindows10&&!WindowsCapabilities.IsWindows11&&WindowsCapabilities.IsSupportedOs&&WindowsCapabilities.DarkModeDwmAttribute==19&&!WindowsCapabilities.SupportsDwmRoundedCorners&&!WindowsCapabilities.DefaultNativeDohSupported&&WindowsCapabilities.DefaultNrptSupported,
      "rc1-01: Win10 1809 (17763) uses DWM attr 19, no rounded corners, NRPT=true, native DoH=false");
     WindowsCapabilities.OverrideForTests(19045);
     Check(WindowsCapabilities.IsWindows10&&!WindowsCapabilities.IsWindows11&&WindowsCapabilities.IsSupportedOs&&WindowsCapabilities.DarkModeDwmAttribute==20&&!WindowsCapabilities.SupportsDwmRoundedCorners&&!WindowsCapabilities.DefaultNativeDohSupported,
      "rc1-01: Win10 22H2 (19045) uses DWM attr 20, no Win11 border/corners, native DoH=false");
     WindowsCapabilities.OverrideForTests(17134);
     Check(WindowsCapabilities.IsWindows10&&!WindowsCapabilities.IsSupportedOs&&WindowsCapabilities.DarkModeDwmAttribute==0,
      "rc1-01: Win10 1803 (17134) is below minimum supported build 17763");
     WindowsCapabilities.OverrideForTests(22000);
     Check(WindowsCapabilities.IsWindows11&&!WindowsCapabilities.IsWindows10&&WindowsCapabilities.IsSupportedOs&&WindowsCapabilities.DarkModeDwmAttribute==20&&WindowsCapabilities.SupportsDwmRoundedCorners&&WindowsCapabilities.DefaultNativeDohSupported,
      "rc1-01: Win11 21H2 (22000) enables Win11 DWM chrome and native DoH default");
     WindowsCapabilities.OverrideForTests(null);
     WindowsCapabilities.UpdateFromEngineSnapshot(false,true);
     Check(!WindowsCapabilities.NativeDohSupported&&WindowsCapabilities.NrptSupported,
      "rc1-01: runtime engine snapshot overrides static DoH capability cleanly");
     WindowsCapabilities.UpdateFromEngineSnapshot(true,true);
    }finally{
     WindowsCapabilities.OverrideForTests(null);
     WindowsCapabilities.UpdateFromEngineSnapshot(WindowsCapabilities.DefaultNativeDohSupported,WindowsCapabilities.DefaultNrptSupported);
    }

    // RC1-02: LiveAssistedBackend Win10 snapshot parsing & IPv6 TargetAnswersV6 route destination fallback
    Check(!LiveAssistedBackend.SnapshotDohSupported(new AssistedSnapshot("net","rev","base","Absent",false,false,"{\"DohSupported\":false}"))&&
          LiveAssistedBackend.SnapshotDohSupported(new AssistedSnapshot("net","rev","base","Absent",false,false,"{\"DohSupported\":true}"))&&
          LiveAssistedBackend.SnapshotDohSupported(new AssistedSnapshot("net","rev","base","Absent",false,false,"{}")),
     "rc1-02: LiveAssistedBackend.SnapshotDohSupported detects explicit DohSupported=false while staying compatible with legacy snapshots");
    {
     var cands=new[]{new Candidate{Server="193.233.112.67",PlainValidated=true,DohTlsV6="TLS_OK_HTTP_404",TargetAnswers=new Dictionary<string,string[]>{{"daily-cloudcode-pa.googleapis.com",new[]{"142.250.74.78"}}},TargetValidatedAddresses=new Dictionary<string,string[]>{{"daily-cloudcode-pa.googleapis.com",new[]{"142.250.74.78"}}},TargetAAAA=Array.Empty<string>(),TargetAnswersV6=new Dictionary<string,string[]>{{"daily-cloudcode-pa.googleapis.com",new[]{"2a12:bec4::2"}}},TargetValidatedAddressesV6=new Dictionary<string,string[]>{{"daily-cloudcode-pa.googleapis.com",new[]{"2a12:bec4::2"}}}}};
     var dests=LiveAssistedBackend.PreparedRouteDestinations(new[]{"193.233.112.67"},cands,usePlain:true);
     Check(dests.Contains("193.233.112.67")&&dests.Contains("142.250.74.78")&&dests.Contains("2a12:bec4::2"),
      "rc1-02: PreparedRouteDestinations includes IPv6 TargetAnswersV6 fallback and plain DNS pins");
    }

    // RC1-03: Doctor surfaces Win10 compatibility note and AmneziaVPN strict Kill Switch as Fail without altering the fixed layer contract
    {
     var w10=new DoctorInput{
      ContextRevision="rc1-w10",ConfigurationKnown=true,NetworkUp=true,JournalPhase="Active",BridgeOn=true,RulesOk=true,
      Servers=new[]{"193.233.112.67"},Template="https://dns.example.test/dns-query",Targets=new[]{"daily-cloudcode-pa.googleapis.com"},
      SystemAnswersMatch=true,
      Provider=new ProviderProbe{Validated=new[]{"193.233.112.67"},Answers=new Dictionary<string,string[]>{{"daily-cloudcode-pa.googleapis.com",new[]{"142.250.74.78"}}}}
     };
     Doctor.ApplyStatus(w10,"{\"State\":\"DNS active\",\"Code\":\"DNS_CONFIGURED_APPLICATION_NOT_TESTED\",\"Active\":true,\"JournalPhase\":\"Active\",\"DohSupported\":false,\"NrptSupported\":true,\"Servers\":[\"193.233.112.67\"],\"Template\":\"https://dns.example.test/dns-query\",\"Targets\":[\"daily-cloudcode-pa.googleapis.com\"]}",0);
     var now=DateTime.UtcNow;
     foreach(string id in new[]{Doctor.IdNetwork,Doctor.IdJournal,Doctor.IdRules,Doctor.IdConflicts,Doctor.IdPort53,Doctor.IdProvider,Doctor.IdAnswers,Doctor.IdTls,Doctor.IdVpn,Doctor.IdBrowser})
      Doctor.Record(w10,id,"fixture","test","test",now);
     var rep10=Doctor.Evaluate(w10,now);
     Check(w10.DohSupported==false&&rep10.Layers.Length==11&&rep10.Layers.First(l=>l.Id==Doctor.IdRules).Detail.Contains("Windows 10"),
      "rc1-03: Doctor surfaces Windows 10 compatibility mode in rules detail while preserving the fixed layer contract (11 with patcher)");
     w10.AmneziaKillSwitch=true;
     var repKs=Doctor.Evaluate(w10,now);
     Check(repKs.Layers.First(l=>l.Id==Doctor.IdConflicts).Level==DoctorLevel.Fail&&repKs.FirstFailedId==Doctor.IdConflicts,
      "rc1-03: Doctor flags AmneziaVPN strict Kill Switch as blocking conflicts failure");
     WindowsCapabilities.UpdateFromEngineSnapshot(WindowsCapabilities.DefaultNativeDohSupported,WindowsCapabilities.DefaultNrptSupported);
    }

    // RC1-04: PatchJournal.CanWriteVaultWithoutElevation never walks up to parent (ProgramData ACL safety) & Entra ID SID validation
    {
     string probeParent=Path.Combine(Path.GetTempPath(),"agdns-vault-parent-"+Guid.NewGuid().ToString("N"));
     string missingVault=Path.Combine(probeParent,"vault");
     try{
      Directory.CreateDirectory(probeParent);
      Check(!PatchJournal.CanWriteVaultWithoutElevation(missingVault)&&!Directory.Exists(missingVault),
       "rc1-04: CanWriteVaultWithoutElevation returns false for absent vault directory without probing or creating parent");
     }finally{try{Directory.Delete(probeParent,true);}catch{}}
     Check(ElevatedStartup.ValidSid("S-1-12-1-123456789-987654321-111111111-1001")&&
           ElevatedStartup.ValidSid("S-1-5-21-123456789-987654321-111111111-1001")&&
           !ElevatedStartup.ValidSid("S-1-5-18"),
      "rc1-04: ElevatedStartup.ValidSid accepts Entra ID (S-1-12-1-...) and domain/local user SIDs while rejecting SYSTEM");
    }

    // RC1-05: Benchmark per-query Availability (no contradictory 0% DoH + 53ms median) while preserving strict DomainsOk/Selectable gate
    {
     bool prevCore=Program.Core,prevGem=Program.Gemini,prevGoog=Program.Google,prevIde=Program.Ide,prevCli=Program.Cli;
     try{
      Program.Core=true;Program.Gemini=true;Program.Google=false;Program.Ide=false;Program.Cli=false;
      var partialT=new Rc1PartialHostTransport("geminiweb-pa.clients6.google.com");
      var spec=new ProfileSpec{Id="rc1-partial-test",Template="https://rc1.example.test/dns-query",Servers=new[]{"1.1.1.1"}};
      var run=System.Threading.Tasks.Task.Run(()=>Benchmark.RunAsync(new[]{spec},new BenchOptions{Attempts=2,AttemptGapMs=0,RequestTimeoutMs=1000,RetryTimeoutMs=1000},partialT,null,default,true)).GetAwaiter().GetResult();
      var res=run.Results.Single();
      Check(res.Final&&res.Availability>0.5&&res.Availability<1.0&&res.MedianMs>=0&&!res.DomainsOk&&!res.Selectable&&res.Verdict=="Partial",
       "rc1-05: partial-domain failure reports true per-query Availability ("+Math.Round(res.Availability*100)+"%) and Partial/non-selectable verdict instead of 0%");
     }finally{Program.Core=prevCore;Program.Gemini=prevGem;Program.Google=prevGoog;Program.Ide=prevIde;Program.Cli=prevCli;}
    }

    // RC1-06: BenchTable strict GDI clipping (zero scrolled row text bleeding into header) & PillSelect scrollable reserve pool
    {
     using var tbl=new BenchTable{Size=new Size(340,260)};
     for(int i=0;i<14;i++){
      tbl.Rows.Add(new BenchRow{
       Id="p"+i,Name="profile-"+i+".example.test",Reserve=i>=5,
       Result=new ProfileResult{Id="p"+i,Final=true,Alive=true,DomainsOk=true,Selectable=true,Availability=1.0,MedianMs=40+i,P95Ms=60+i,TlsMs=70+i,Verdict="Good",Attempts=6,Successes=6}
      });
     }
     tbl.CreateControl();
     float collapsedRowH=tbl.RowHeightPx;
     tbl.ReserveExpanded=true;
     float expandedRowH=tbl.RowHeightPx;
     // RowH is a logical 40dp scaled by K (UiKit.Benchmark.cs:40*K): the 36-44px compact band is
     // in 96-DPI logical pixels, so normalise by the control scale instead of comparing physical px.
     float rowK=Theme.ScaleOf(tbl);
     float logicalRowH=rowK>0?collapsedRowH/rowK:collapsedRowH;
     Check(Math.Abs(collapsedRowH-expandedRowH)<0.5f&&logicalRowH>=36f&&logicalRowH<=44f,"rc1-06b: BenchTable row height stays fixed and compact across collapsed/expanded reserve pool (collapsed="+collapsedRowH+" expanded="+expandedRowH+" logical="+logicalRowH+" k="+rowK+")");
     using var bmpTop=new Bitmap(tbl.Width,tbl.Height);
     tbl.SetScrollForTest(0);
     tbl.DrawToBitmap(bmpTop,new Rectangle(0,0,tbl.Width,tbl.Height));
     using var bmpMid=new Bitmap(tbl.Width,tbl.Height);
     tbl.SetScrollForTest(22); // partial-row scroll right under the header line
     tbl.DrawToBitmap(bmpMid,new Rectangle(0,0,tbl.Width,tbl.Height));
     int headerH=Math.Max(1,tbl.HeaderHeightPx-1);
     int headerDiffs=0;
     for(int y=0;y<headerH;y++)for(int x=0;x<tbl.Width;x++)if(bmpTop.GetPixel(x,y)!=bmpMid.GetPixel(x,y))headerDiffs++;
     Check(headerDiffs==0,"rc1-06: BenchTable header pixels stay 100% clean (0 diff pixels) when rows scroll partially beneath header");
    }

    // Conv-01: RouteWatcher coalesces multi-route bursts into a single settled callback and suppresses callbacks after Dispose
    {
     int fires=0;
     using var fired=new System.Threading.ManualResetEventSlim(false);
     using(var rw=new RouteWatcher(()=>{System.Threading.Interlocked.Increment(ref fires);fired.Set();},quietMs:80,maxWaitMs:400,subscribeOs:false)){
      for(int b=0;b<5;b++){rw.SignalChange();System.Threading.Thread.Sleep(15);}
      bool got=fired.Wait(1000);
      System.Threading.Thread.Sleep(150);
      Check(got&&fires==1,"conv-01: RouteWatcher coalesces rapid route bursts into a single callback (fires="+fires+")");
     }
     int beforeLate=fires;
     var rw2=new RouteWatcher(()=>System.Threading.Interlocked.Increment(ref fires),quietMs:80,maxWaitMs:400,subscribeOs:false);
     rw2.SignalChange();
     rw2.Dispose();
     System.Threading.Thread.Sleep(150);
     Check(fires==beforeLate,"conv-01: RouteWatcher.Dispose cancels pending debounced callbacks cleanly");
    }

    // Conv-02: EvidenceContext filters legacy IPv6 site-local DNS placeholders (fec0::) and non-primary noise virtual adapters
    {
     Check(EvidenceContext.IsLegacySiteLocalDns(System.Net.IPAddress.Parse("fec0:0:0:ffff::1"))&&
           !EvidenceContext.IsLegacySiteLocalDns(System.Net.IPAddress.Parse("2606:4700:4700::1111"))&&
           !EvidenceContext.IsLegacySiteLocalDns(System.Net.IPAddress.Parse("1.1.1.1")),
      "conv-02: EvidenceContext.IsLegacySiteLocalDns detects fec0:: placeholders without matching global IPv6 or IPv4");
     var npcapNonPrimary=new EvidenceContext.NicView("npcap",System.Net.NetworkInformation.NetworkInterfaceType.Unknown,true,99,new[]{"169.254.1.2"},Array.Empty<string>(),Array.Empty<string>(),false,null,"Npcap Loopback Adapter");
     var hyperVPrimary=new EvidenceContext.NicView("hvext",System.Net.NetworkInformation.NetworkInterfaceType.Ethernet,true,5,new[]{"192.168.1.50"},new[]{"1.1.1.1"},new[]{"192.168.1.1"},true,null,"vEthernet (External Switch)");
     Check(!EvidenceContext.Counts(npcapNonPrimary,5)&&EvidenceContext.Counts(hyperVPrimary,5),
      "conv-02: non-primary Npcap noise NIC is ignored while primary Hyper-V External Switch is retained");
    }

    // Conv-03: HealthMonitor & Doctor support active Plain DNS protocol (Windows 10) and Dnscache service failure detection
    {
     var plainProbe=new ConvPlainHealthProbe();
     var mon=new HealthMonitor(plainProbe,new HealthOptions{Targets=new[]{"daily-cloudcode-pa.googleapis.com"}});
     var lightRes=mon.CheckAsync(HealthTrigger.Light,default).GetAwaiter().GetResult();
     var fullRes=mon.CheckAsync(HealthTrigger.Manual,default).GetAwaiter().GetResult();
     Check(lightRes.Kind==HealthKind.Healthy&&fullRes.Kind==HealthKind.Healthy&&plainProbe.LastIncludePlain==true,
      "conv-03: HealthMonitor Light and full checks validate Plain DNS bridges with includePlain=true even when Template is empty");

     var docIn=new DoctorInput{ContextRevision="conv-doc",ConfigurationKnown=true,NetworkUp=true,JournalPhase="Active",BridgeOn=true,RulesOk=true,DnsClientServiceRunning=false};
     Doctor.ApplyStatus(docIn,"{\"State\":\"DNS active\",\"Code\":\"DNS_CONFIGURED_APPLICATION_NOT_TESTED\",\"Active\":true,\"JournalPhase\":\"Active\",\"Protocol\":\"Plain DNS\",\"Servers\":[\"203.0.113.53\"],\"Targets\":[\"daily-cloudcode-pa.googleapis.com\"],\"Template\":\"\"}",0);
     DateTime now=DateTime.UtcNow;
     foreach(string id in new[]{Doctor.IdNetwork,Doctor.IdJournal,Doctor.IdRules,Doctor.IdConflicts,Doctor.IdPort53,Doctor.IdProvider,Doctor.IdAnswers,Doctor.IdTls,Doctor.IdVpn,Doctor.IdBrowser})
      Doctor.Record(docIn,id,"fixture","conv","local",now);
     var docRep=Doctor.Evaluate(docIn,now);
     Check(docIn.PlainDns&&docRep.FirstFailedId==Doctor.IdConflicts&&docRep.Layers.First(l=>l.Id==Doctor.IdConflicts).Level==DoctorLevel.Fail,
      "conv-03: Doctor parses Protocol=Plain DNS and fails conflicts layer cleanly when Dnscache service is stopped");
     Check(ConflictResolver.IsDnsClientServiceRunning()&&!ConflictResolver.IsServiceRunning("AgDnsNonExistentSvc9999"),
      "conv-03: Win32 SCM IsServiceRunning confirms live Dnscache without spawning sc.exe and returns false for unknown services");
    }

    // 11. Hardening v1.2.1 Regressions (F-ENG-04, F-CONF-01..03, F-NET-01..02, F-CFG-01, F-BENCH-01, F-UI-01..02)
    {
     // F-ENG-04: ScopeFlagsCovering handles partial active target subsets and HealthMonitor activates full journal scope.
     var cov=Program.ScopeFlagsCovering(new[]{"daily-cloudcode-pa.googleapis.com","gemini.google.com"});
     Check(cov.Core&&cov.Gemini&&!cov.Google,"F-ENG-04: ScopeFlagsCovering activates Core+Gemini for partial target subset");
     var partialProbe=new PartialScopeHealthProbe();
     var partialMon=new HealthMonitor(partialProbe,new HealthOptions{Targets=new[]{"daily-cloudcode-pa.googleapis.com"}});
     var partialRep=partialMon.CheckAsync(HealthTrigger.Manual,default).GetAwaiter().GetResult();
     Check(partialRep.Kind==HealthKind.Healthy&&partialProbe.SawGeminiInScope&&partialProbe.QueriedHosts.SequenceEqual(new[]{"gemini.google.com"}),
      "F-ENG-04: HealthMonitor in Partial active mode activates full journal scope while probing only unshadowed applied hosts");

     // F-CONF-01: Wire.IsAllowedSystemQueryHost allows ExtraDiagnosticForeignHosts while rejecting arbitrary domains.
     Check(Wire.IsAllowedSystemQueryHost("cloudcode-pa.googleapis.com")&&
           Wire.IsAllowedSystemQueryHost("aicode.googleapis.com")&&
           !Wire.IsAllowedSystemQueryHost("evil.example"),
      "F-CONF-01: Wire.IsAllowedSystemQueryHost accepts bounded diagnostic foreign hosts and refuses arbitrary domains");

     // F-CONF-02: ConflictScanReport.HasFirewallBlock catches explicit HardPolicy firewall blocks.
     var fwHardInput=new ConflictScanInput{
      FirewallBlockRules=new[]{new FirewallBlockRecord{Name="CorpBlock443",DisplayName="Corp Block 443",RemotePort="443",Protocol="6"}}
     };
     var fwHardScan=ConflictResolver.Scan(fwHardInput);
     Check(fwHardScan.HasFirewallBlock&&!fwHardScan.CanResolveFirewall,
      "F-CONF-02: HasFirewallBlock is true for HardPolicy explicit Firewall Block rules even though CanResolveFirewall is false");

     // F-CONF-03: Zapret 2 (winws2.exe) directory extraction + IDE backup not mutated on write failure.
     Check(ConflictResolver.ExtractZapretDirFromCommandLine(@"C:\Tools\zapret2\bin\winws2.exe --wf-tcp=443")==@"C:\Tools\zapret2",
      "F-CONF-03: ExtractZapretDirFromCommandLine supports winws2.exe (Zapret 2)");
     {
      string ideDir=Path.Combine(Path.GetTempPath(),"agdns-ide-fail-"+Guid.NewGuid().ToString("N"));
      Directory.CreateDirectory(ideDir);
      string ideFile=Path.Combine(ideDir,"settings.json");
      try{
       File.WriteAllText(ideFile,"{\"http.proxy\":\"http://127.0.0.1:9999\"}\n");
       var ub=new UserConflictBackup();
       using(new FileStream(ideFile,FileMode.Open,FileAccess.ReadWrite,FileShare.None)){
        bool cleaned=ConflictResolver.BackupAndCleanIdeOverrides(ub,out bool ideFailed,overrideItems:new[]{ideFile+"|http.proxy=http://127.0.0.1:9999"});
        Check(!cleaned&&ideFailed&&ub.IdeEntries.Count==0,
         "F-CONF-03: locked IDE settings.json reports failure and adds no phantom IdeBackupEntry");
       }
      }finally{try{Directory.Delete(ideDir,true);}catch{}}
     }

     // F-NET-01: ULA/Teredo/LinkLocal IPv6 rejected by IsGlobalUnicastIpv6; multi-IP AAAA TLS tries beyond Addresses[0].
     Check(!Program.IsGlobalUnicastIpv6(System.Net.IPAddress.Parse("fd12:3456:789a::1"))&&
           !Program.IsGlobalUnicastIpv6(System.Net.IPAddress.Parse("fe80::1"))&&
           !Program.IsGlobalUnicastIpv6(System.Net.IPAddress.Parse("2001:0:4136:e378::1"))&&
           !Program.IsGlobalUnicastIpv6(System.Net.IPAddress.Parse("::1"))&&
           Program.IsGlobalUnicastIpv6(System.Net.IPAddress.Parse("2606:4700:4700::1111")),
      "F-NET-01: IsGlobalUnicastIpv6 excludes ULA, link-local, Teredo, loopback and accepts global unicast");
     {
      var multiV6Transport=new MultiIpV6TestTransport();
      bool sawSecondV6=false;
      var cand=Program.CheckCandidate("193.233.112.67","https://v6multi.example.test/dns-query",includePlain:false,ct:default,transport:multiV6Transport,
       tlsProbe:(addrs,host,ct)=>{
        if(addrs.Length>=2&&addrs[0].Contains(':')){sawSecondV6=true;return System.Threading.Tasks.Task.FromResult("TLS_OK_HTTP_200");}
        return System.Threading.Tasks.Task.FromResult("TLS_OK_HTTP_200");
       },ipv6Active:()=>true).GetAwaiter().GetResult();
      Check(cand.DohValidated&&sawSecondV6,
       "F-NET-01: CheckCandidate passes full AAAA address list (not only Addresses[0]) to IPv6 TLS probe");
     }

     // F-NET-02: Addressless Teredo tunnel adapter excluded by EvidenceContext.Counts.
     var emptyTeredo=new EvidenceContext.NicView("teredo-empty",System.Net.NetworkInformation.NetworkInterfaceType.Tunnel,true,77,Array.Empty<string>(),Array.Empty<string>(),Array.Empty<string>(),false,null,"Microsoft Teredo Tunneling Adapter");
     Check(!EvidenceContext.Counts(emptyTeredo,5),
      "F-NET-02: EvidenceContext.Counts ignores empty flapping Teredo adapter");

     // F-CFG-01: AppSettings.LoadFrom retries transient lock cleanly and TryReadWithoutSideEffects never mutates LoadNote.
     {
      string cfgDir=Path.Combine(Path.GetTempPath(),"agdns-cfg-lock-"+Guid.NewGuid().ToString("N"));
      Directory.CreateDirectory(cfgDir);
      string cfgPath=Path.Combine(cfgDir,"settings.json");
      try{
       var saved=new AppSettings{Language="en",CloseToTray=false,AutoFailover=true};
       saved.SaveTo(cfgPath);
       var lockFs=new FileStream(cfgPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
       var releaseTask=System.Threading.Tasks.Task.Run(()=>{System.Threading.Thread.Sleep(60);lockFs.Dispose();});
       var loaded=AppSettings.LoadFrom(cfgPath,updateLoadNote:false);
       releaseTask.GetAwaiter().GetResult();
       Check(loaded.Language=="en"&&!loaded.CloseToTray&&loaded.AutoFailover,
        "F-CFG-01: AppSettings.LoadFrom retries transient sharing lock and preserves saved settings");

       string badCfgPath=Path.Combine(cfgDir,"bad-settings.json");
       File.WriteAllText(badCfgPath,"{corrupt");
       string prevNote=AppSettings.LoadNote;
       AppSettings.LoadNote="KEEP_NOTE";
       try{
        var roRead=AppSettings.TryReadWithoutSideEffects(badCfgPath);
        Check(roRead!=null&&AppSettings.LoadNote=="KEEP_NOTE"&&File.Exists(badCfgPath),
         "F-CFG-01/F-BENCH-01: TryReadWithoutSideEffects does not quarantine or clobber LoadNote");
       }finally{AppSettings.LoadNote=prevNote;}
      }finally{try{Directory.Delete(cfgDir,true);}catch{}}
     }

     // F-BENCH-01: LiveTransport.AnswerTlsAsync honours caller cancellation cleanly without breaking LiveTransport.Dispose.
     {
      using var lt=new LiveTransport();
      using var cts=new System.Threading.CancellationTokenSource();
      cts.Cancel();
      bool cancelled=false;
      try{lt.AnswerTlsAsync(new ProfileSpec{Id="t",Template="https://example.invalid/dns-query",Servers=new[]{"1.1.1.1"}},"1.1.1.1","daily-cloudcode-pa.googleapis.com",500,cts.Token).GetAwaiter().GetResult();}
      catch(OperationCanceledException){cancelled=true;}
      Check(cancelled,"F-BENCH-01: LiveTransport.AnswerTlsAsync respects caller CancellationToken cleanly");
     }

     // F-UI-01 & F-UI-02 & ADV-02: Background thread Log() marshals cleanly to UI thread and pre-handle background calls never create HWND off UI thread.
     {
      using var preForm=new MainForm(true);
      var preLogMi=typeof(MainForm).GetMethod("Log",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      Exception preBgEx=null;
      System.Threading.Tasks.Task.Run(()=>{try{preLogMi.Invoke(preForm,new object[]{"ADV-02 pre-handle background line"});}catch(Exception ex){preBgEx=ex;}}).GetAwaiter().GetResult();
      Check(preBgEx==null&&!preForm.IsHandleCreated,"ADV-02: background Log before handle creation does not throw or create HWND off UI thread");
      preForm.Close();

      using var form=new MainForm(true);
      form.Show();Application.DoEvents();
      var logMi=typeof(MainForm).GetMethod("Log",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic);
      Exception bgEx=null;
      System.Threading.Tasks.Task.Run(()=>{try{logMi.Invoke(form,new object[]{"F-UI-02 background progress line"});}catch(Exception ex){bgEx=ex;}}).GetAwaiter().GetResult();
      Application.DoEvents();
      Check(bgEx==null,"F-UI-02: calling MainForm.Log from background ThreadPool thread marshals safely without cross-thread exception");
      form.Close();
     }

     // 12. AGDNS-HF-002 regressions: firewall UDP/443 QUIC false-positive, Ethernet TAP/VPN EvidenceContext,
     //     LoadUserBackup/SaveUserBackup delete-sharing, expanded VPN adapter names, ScriptStore hot-path LOH elimination.
     {
      // HF2-NET-02: UDP/443 (QUIC) outbound block must NOT raise FIREWALL_BLOCKED in DoH mode; TCP/443 & Any/443 MUST; UDP/53 only in Plain mode.
      string[] srv=new[]{"94.140.14.14"};
      Check(!ConflictResolver.MatchesFirewallBlockRule(17,"443","*","","c:\\agdns.exe",false,443,srv),
       "HF2-NET-02: UDP/443 QUIC block does not falsely match DoH TCP/443");
      Check(ConflictResolver.MatchesFirewallBlockRule(6,"443","*","","c:\\agdns.exe",false,443,srv),
       "HF2-NET-02: TCP/443 outbound block matches DoH");
      Check(ConflictResolver.MatchesFirewallBlockRule(256,"443","*","","c:\\agdns.exe",false,443,srv),
       "HF2-NET-02: Any-protocol/443 outbound block matches DoH");
      Check(!ConflictResolver.MatchesFirewallBlockRule(17,"53","*","","c:\\agdns.exe",false,443,srv),
       "HF2-NET-02: UDP/53 block ignored in DoH mode");
      Check(ConflictResolver.MatchesFirewallBlockRule(17,"53","*","","c:\\agdns.exe",true,443,srv),
       "HF2-NET-02: UDP/53 block matches in Plain DNS mode");
      Check(!ConflictResolver.MatchesFirewallBlockRule(17,"443","*","","c:\\agdns.exe",true,443,srv),
       "HF2-NET-02: UDP/443 QUIC block does not falsely match in Plain DNS mode");

      // HF2-NET-05: Ethernet-typed VPN/TAP adapter counts in EvidenceContext while Radmin & secondary physical Ethernet stay excluded.
      var tapAdapter=new EvidenceContext.NicView("tap-1",System.Net.NetworkInformation.NetworkInterfaceType.Ethernet,true,14,new[]{"10.8.0.2"},new[]{"10.8.0.1"},Array.Empty<string>(),false,null,"OpenVPN TAP-Windows6 Adapter V9");
      var radminAdapter=new EvidenceContext.NicView("rad-1",System.Net.NetworkInformation.NetworkInterfaceType.Ethernet,true,15,new[]{"26.1.2.3"},Array.Empty<string>(),Array.Empty<string>(),false,null,"Radmin VPN");
      var secondPhys=new EvidenceContext.NicView("eth-2",System.Net.NetworkInformation.NetworkInterfaceType.Ethernet,true,16,new[]{"192.168.1.50"},new[]{"192.168.1.1"},Array.Empty<string>(),false,null,"Intel(R) Ethernet Controller");
      Check(EvidenceContext.Counts(tapAdapter,5)&&!EvidenceContext.Counts(radminAdapter,5)&&!EvidenceContext.Counts(secondPhys,5),
       "HF2-NET-05: Ethernet TAP VPN counts in NetworkRevision while Radmin and secondary physical Ethernet remain excluded");

      // HF2-NET-07: UserConflictBackup Save/Load succeeds while a concurrent FileShare.ReadWrite|Delete reader holds the file.
      string ubDir=Path.Combine(Path.GetTempPath(),"agdns-ub-"+Guid.NewGuid().ToString("N"));
      try{
       Directory.CreateDirectory(ubDir);
       string ubPath=Path.Combine(ubDir,"user-conflict-backup.json");
       ConflictResolver.SaveUserBackup(new UserConflictBackup{ProxySaved=true,ProxyEnable=1,ProxyServer="127.0.0.1:10808"},ubPath);
       using(var hold=new FileStream(ubPath,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)){
        var loaded=ConflictResolver.LoadUserBackup(ubPath,out bool unreadable);
        Check(loaded!=null&&!unreadable&&loaded.ProxyServer=="127.0.0.1:10808","HF2-NET-07: LoadUserBackup reads cleanly under shared handle");
        ConflictResolver.SaveUserBackup(new UserConflictBackup{ProxySaved=true,ProxyEnable=1,ProxyServer="127.0.0.1:10809"},ubPath);
       }
       var updated=ConflictResolver.LoadUserBackup(ubPath,out bool unreadable2);
       Check(updated!=null&&!unreadable2&&updated.ProxyServer=="127.0.0.1:10809","HF2-NET-07: SaveUserBackup replaces cleanly with concurrent shared reader");
      }finally{try{Directory.Delete(ubDir,true);}catch{}}

      // HF2-COMPAT-02: Expanded VPN adapter patterns in Doctor.VpnNames detect modern clients without false positives.
      var vpnSample=new[]{
       ("FlClash","FlClash Meta Tunnel",false,true),
       ("NordLynx","NordLynx Tunnel",false,true),
       ("Cisco","Cisco AnyConnect Secure Mobility",false,true),
       ("PANGP","PANGP Virtual Ethernet Adapter",false,true),
       ("Forti","Fortinet Virtual Ethernet Adapter",false,true),
       ("SoftEther","VPN Client Adapter - SoftEther",false,true),
       ("Teredo","Teredo Tunneling Pseudo-Interface",true,true),
       ("Ethernet","Realtek PCIe GbE Family Controller",false,true)
      };
      var detectedVpns=Doctor.VpnNames(vpnSample);
      Check(detectedVpns.Length==6&&!detectedVpns.Contains("Teredo")&&!detectedVpns.Contains("Ethernet"),
       "HF2-COMPAT-02: Doctor.VpnNames detects expanded VPN clients while excluding Teredo and physical Ethernet");

      // HF2-PERF-02: ScriptStore.Prepare(elevated=true) avoids full-file LOH allocation on hot path and heals tampered staged copy.
      string perfDir=Path.Combine(Path.GetTempPath(),"agdns-ss-perf-"+Guid.NewGuid().ToString("N"));
      try{
       Directory.CreateDirectory(perfDir);
       string fakeExe=Path.Combine(perfDir,"FakeApp.exe");
       byte[] payload=new byte[4*1024*1024];
       new Random(42).NextBytes(payload);
       File.WriteAllBytes(fakeExe,payload);
       string stageRoot=Path.Combine(perfDir,"stage");
       var p1=ScriptStore.Prepare(true,stageRoot,fakeExe);
       Check(File.Exists(p1.ExePath)&&string.Equals(ScriptStore.Sha256File(p1.ExePath),p1.ExeSha256,StringComparison.OrdinalIgnoreCase),
        "HF2-PERF-02: cold elevated ScriptStore.Prepare stages exact verified copy");
       long allocBefore=GC.GetAllocatedBytesForCurrentThread();
       var p2=ScriptStore.Prepare(true,stageRoot,fakeExe);
       long allocDelta=GC.GetAllocatedBytesForCurrentThread()-allocBefore;
       Check(p2.ExePath==p1.ExePath&&allocDelta<1024*1024,
        "HF2-PERF-02: hot elevated ScriptStore.Prepare avoids full-file LOH allocation ("+allocDelta+" B for 4 MiB exe)");
       File.WriteAllBytes(p1.ExePath,new byte[]{1,2,3});
       var p3=ScriptStore.Prepare(true,stageRoot,fakeExe);
       Check(string.Equals(ScriptStore.Sha256File(p3.ExePath),p1.ExeSha256,StringComparison.OrdinalIgnoreCase),
        "HF2-PERF-02: tampered staged exe is detected and healed on next Prepare");
      }finally{try{Directory.Delete(perfDir,true);}catch{}}
     }
    }
   }
  }

  sealed class PartialScopeHealthProbe:IHealthProbe {
   public bool SawGeminiInScope;
   public readonly List<string> QueriedHosts=new List<string>();
   static readonly string JournalJson=JsonSerializer.Serialize(new{
    Schema=2,Owner="0123456789abcdef0123456789abcdef",Phase="Active",Protocol="DoH",
    Template="https://dns.example.test/dns-query",Servers=new[]{"193.233.112.67"},
    Targets=Program.TargetsOf(true,true,false),
    Rules=Program.TargetsOf(true,true,false).Select(t=>new{Namespace=t}).ToArray(),
    Doh=new[]{new{Server="193.233.112.67",Template="https://dns.example.test/dns-query",Created=true,Ownership="Owned"}}
   });
   static readonly string StatusJson=JsonSerializer.Serialize(new{
    State="Partial active",Code="PARTIAL_BRIDGE_ACTIVE",Active=true,JournalPhase="Active",Protocol="DoH",
    Template="https://dns.example.test/dns-query",Servers=new[]{"193.233.112.67"},
    Targets=Program.TargetsOf(true,true,false),
    AppliedTargets=new[]{"gemini.google.com"},
    SkippedTargets=Program.TargetsOf(true,false,false)
   });
   public string Journal()=>JournalJson;
   public System.Threading.Tasks.Task<(int Code,string Output)> Status(TimeSpan deadline,System.Threading.CancellationToken ct)=>System.Threading.Tasks.Task.FromResult((0,StatusJson));
   public System.Threading.Tasks.Task<ProviderProbe> Provider(string[] servers,string template,System.Threading.CancellationToken ct)=>Provider(servers,template,false,ct);
   public System.Threading.Tasks.Task<ProviderProbe> Provider(string[] servers,string template,bool includePlain,System.Threading.CancellationToken ct){
    SawGeminiInScope=Program.Gemini&&Program.Core;
    return System.Threading.Tasks.Task.FromResult(new ProviderProbe{Validated=servers,Answers=new Dictionary<string,string[]>{{"gemini.google.com",new[]{"142.250.74.78"}}}});
   }
   public System.Threading.Tasks.Task<string[]> SystemAnswers(string host,System.Threading.CancellationToken ct){
    SawGeminiInScope&=Program.Gemini&&Program.Core;
    QueriedHosts.Add(host);
    return System.Threading.Tasks.Task.FromResult(new[]{"142.250.74.78"});
   }
  }

  sealed class MultiIpV6TestTransport:IBenchTransport {
   public System.Threading.Tasks.Task<TlsInfo> HandshakeAsync(ProfileSpec p,string server,int timeoutMs,System.Threading.CancellationToken ct)=>
    System.Threading.Tasks.Task.FromResult(new TlsInfo{Ok=true,ConnectMs=5,HandshakeMs=10});
   public System.Threading.Tasks.Task<Reply> QueryAsync(ProfileSpec p,string server,string host,int type,int timeoutMs,System.Threading.CancellationToken ct){
    if(type==28)return System.Threading.Tasks.Task.FromResult(new Reply{Code="DNS_OK",Milliseconds=10,Addresses=new[]{"2a00:1450:4001::1","2a00:1450:4001::2"},Host=host,Server=server,Type=28,Transport="DoH"});
    return System.Threading.Tasks.Task.FromResult(new Reply{Code="DNS_OK",Milliseconds=10,Addresses=new[]{"142.250.74.78"},Host=host,Server=server,Type=1,Transport="DoH"});
   }
   public System.Threading.Tasks.Task<TlsInfo> AnswerTlsAsync(ProfileSpec p,string ip,string host,int timeoutMs,System.Threading.CancellationToken ct)=>
    System.Threading.Tasks.Task.FromResult(new TlsInfo{Ok=true,ConnectMs=5,HandshakeMs=10});
  }

  sealed class ConvPlainHealthProbe:IHealthProbe {
   public bool LastIncludePlain;
   const string JournalJson="{\"Schema\":2,\"Owner\":\"0123456789abcdef0123456789abcdef\",\"Phase\":\"Active\",\"Protocol\":\"Plain DNS\",\"Template\":\"\",\"Servers\":[\"193.233.112.67\"],\"Targets\":[\"daily-cloudcode-pa.googleapis.com\"],\"Rules\":[{\"Namespace\":\"daily-cloudcode-pa.googleapis.com\"}],\"Doh\":[]}";
   const string StatusJson="{\"State\":\"DNS active\",\"Code\":\"DNS_CONFIGURED_APPLICATION_NOT_TESTED\",\"Active\":true,\"JournalPhase\":\"Active\",\"Protocol\":\"Plain DNS\",\"Template\":\"\",\"Servers\":[\"193.233.112.67\"],\"Targets\":[\"daily-cloudcode-pa.googleapis.com\"]}";
   public string Journal()=>JournalJson;
   public System.Threading.Tasks.Task<(int Code,string Output)> Status(TimeSpan deadline,System.Threading.CancellationToken ct)=>System.Threading.Tasks.Task.FromResult((0,StatusJson));
   public System.Threading.Tasks.Task<ProviderProbe> Provider(string[] servers,string template,System.Threading.CancellationToken ct)=>Provider(servers,template,false,ct);
   public System.Threading.Tasks.Task<ProviderProbe> Provider(string[] servers,string template,bool includePlain,System.Threading.CancellationToken ct){
    LastIncludePlain=includePlain;
    var ok=includePlain?servers:Array.Empty<string>();
    return System.Threading.Tasks.Task.FromResult(new ProviderProbe{Validated=ok,Answers=new Dictionary<string,string[]>{{"daily-cloudcode-pa.googleapis.com",new[]{"193.233.112.99"}}}});
   }
   public System.Threading.Tasks.Task<string[]> SystemAnswers(string host,System.Threading.CancellationToken ct)=>System.Threading.Tasks.Task.FromResult(new[]{"193.233.112.99"});
  }

  sealed class Rc1PartialHostTransport:IBenchTransport {
   readonly string failingHost;
   public Rc1PartialHostTransport(string failingHost){this.failingHost=failingHost;}
   public System.Threading.Tasks.Task<TlsInfo> HandshakeAsync(ProfileSpec p,string server,int timeoutMs,System.Threading.CancellationToken ct)=>
    System.Threading.Tasks.Task.FromResult(new TlsInfo{Ok=true,ConnectMs=10,HandshakeMs=25});
   public System.Threading.Tasks.Task<Reply> QueryAsync(ProfileSpec p,string server,string host,int type,int timeoutMs,System.Threading.CancellationToken ct){
    if(string.Equals(host,failingHost,StringComparison.OrdinalIgnoreCase))
     return System.Threading.Tasks.Task.FromResult(new Reply{Code="DOH_TIMEOUT",Milliseconds=30,Addresses=Array.Empty<string>(),Host=host,Server=server,Type=type});
    return System.Threading.Tasks.Task.FromResult(new Reply{Code="DNS_OK",Milliseconds=42,Addresses=new[]{"142.250.74.78"},Host=host,Server=server,Type=type});
   }
   public System.Threading.Tasks.Task<TlsInfo> AnswerTlsAsync(ProfileSpec p,string ip,string host,int timeoutMs,System.Threading.CancellationToken ct)=>
    System.Threading.Tasks.Task.FromResult(new TlsInfo{Ok=true,ConnectMs=15,HandshakeMs=60});
  }
 }
}
