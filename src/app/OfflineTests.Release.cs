using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Windows.Forms;

namespace AGDNS {
 // v1.4 Final: tray colour, the configuration file and unusable settings. Clock and paths are passed in; no host state is read or written except a scratch folder.
 public static partial class OfflineTests {
  static void RunReleaseTests() {
   // D1 tray colour: the table, and that every combination lands on one of the four states
   Check(TrayColor.From(false,false,false,false,false)==TrayState.Gray,"tray: bridge off and quiet is grey");
   Check(TrayColor.From(true,false,false,false,false)==TrayState.Green,"tray: bridge on and quiet is green");
   Check(TrayColor.From(true,true,false,false,false)==TrayState.Yellow&&TrayColor.From(false,false,true,false,false)==TrayState.Yellow,"tray: a check or an operation in progress is yellow, whether the bridge is up or not");
   Check(TrayColor.From(false,false,false,true,false)==TrayState.Red&&TrayColor.From(true,false,false,false,true)==TrayState.Red,"tray: a recovery need or a repair offer is red, also while the bridge is up");
   Check(TrayColor.From(true,true,true,true,true)==TrayState.Red,"tray: a recovery need beats a running check");
   int combos=0;var seen=new HashSet<TrayState>();
   foreach(bool a in new[]{false,true})foreach(bool b in new[]{false,true})foreach(bool c in new[]{false,true})foreach(bool d in new[]{false,true})foreach(bool e in new[]{false,true}){combos++;seen.Add(TrayColor.From(a,b,c,d,e));}
   Check(combos==32&&seen.Count==4,"tray: all 32 input combinations map to the four states");
   using(var baseIcon=Branding.IconSet(true)){
    foreach(TrayState st in new[]{TrayState.Green,TrayState.Yellow,TrayState.Red,TrayState.Gray}){
     using(var icon=TrayColor.Compose(baseIcon,st,16))using(var bmp=icon.ToBitmap()){
      var px=bmp.GetPixel(12,12);var want=TrayColor.DotOf(st);
      Check(Math.Abs(px.R-want.R)<=24&&Math.Abs(px.G-want.G)<=24&&Math.Abs(px.B-want.B)<=24,"tray: the "+st+" dot is drawn in its colour at the lower right corner");
     }
    }
    foreach(int sz in new[]{16,20,24})foreach(Color bg in new[]{Color.FromArgb(243,243,243),Color.FromArgb(28,28,28)}){
     int darkKeyPixels=0;
     using(var icon=TrayColor.Compose(baseIcon,TrayState.Green,sz))using(var bmp=icon.ToBitmap()){
      for(int py=0;py<sz;py++)for(int px=0;px<sz;px++){var c=bmp.GetPixel(px,py);if(c.A>150&&c.R<45&&c.G<45&&c.B<45)darkKeyPixels++;}
      Check(darkKeyPixels>=4,"tray: "+sz+"px on bg("+bg.R+") preserves dark outer keyline around micro-A");
     }
    }
   }

   // D2 configuration file: what travels, what never does, and an import that either applies completely or changes nothing
   var cur=new AppSettings{Language="ru",Notify=false,CloseToTray=false,StartHidden=false,Gemini=true,Google=false,Profile="dns.bezmezhau.com",
    CustomName="Мой DoH",CustomServers="8.8.4.4",CustomTemplate="https://dns.example.test/dns-query",AutoFailover=true,
    Browser="chrome",TrayHintShown=true,PreviousCopy="C:\\old\\AGDNS.exe",WinX=120,WinY=80,LastAddrServers="8.8.4.4",LastAddrTemplate="https://dns.example.test/dns-query",
    SavedAddrs=new List<SavedAddr>{new SavedAddr()},Pool=new List<PoolEntry>{new PoolEntry{Id="x",Utc=DateTime.UtcNow.ToString("o")}}};
   var file=ConfigFile.Export(cur);
   foreach(var secret in new[]{"SavedAddrs","Pool","WinX","WinY","PreviousCopy","LastAddr","Browser","TrayHintShown","SettingsVersion"})
    Check(!file.Contains("\""+secret),"config: "+secret+" never leaves this computer");
   Check(file.Contains("\"Schema\": \"agdns-config\"")&&file.Contains("\"Version\": 1")&&file.Contains("\"CustomTemplate\": \"https://dns.example.test/dns-query\""),"config: the file names its schema and version and carries the own DoH");
   var fresh=new AppSettings{Language="en",Notify=true,WinX=500,WinY=300,SavedAddrs=new List<SavedAddr>{new SavedAddr()},Pool=new List<PoolEntry>(),Browser="edge",PreviousCopy="D:\\mine.exe"};
   var round=ConfigFile.Import(file,fresh);
   Check(round.Ok&&round.Applied.Language=="ru"&&!round.Applied.Notify&&round.Applied.Gemini&&round.Applied.AutoFailover&&round.Applied.Profile=="dns.bezmezhau.com"&&round.Applied.CustomTemplate=="https://dns.example.test/dns-query","config: round-trip brings the preferences back");
   Check(round.Applied.WinX==500&&round.Applied.Browser=="edge"&&round.Applied.PreviousCopy=="D:\\mine.exe"&&round.Applied.SavedAddrs.Count==1,"config: this computer's own data is kept on import, never overwritten by the file");
   Check(fresh.Language=="en"&&fresh.Notify,"config: a successful import works on a copy; the settings passed in are not changed");

   void Refused(string text,string code,string label){var r=ConfigFile.Import(text,fresh);Check(!r.Ok&&r.Code==code&&r.Applied==null&&fresh.Language=="en","config: "+label);}
   Refused("{ not json","NOT_JSON","broken JSON is refused and changes nothing");
   Refused("{\"Schema\":\"other\",\"Version\":1,\"Settings\":{}}","NOT_A_CONFIG","a file of another schema is refused");
   Refused("{\"Schema\":\"agdns-config\",\"Version\":2,\"Settings\":{\"Language\":\"ru\"}}","FUTURE_VERSION","a file from a newer version is refused, nothing is guessed");
   Refused("{\"Schema\":\"agdns-config\",\"Settings\":{}}","BAD_VERSION","a file without a version is refused");
   Refused("{\"Schema\":\"agdns-config\",\"Version\":1}","BAD_SETTINGS","a file without a settings block is refused");
   Refused("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"Notify\":\"yes\"}}","BAD_SETTINGS","a wrong value type is refused");
   foreach(var field in new[]{"Language","Profile","CustomName","CustomServers","CustomTemplate"})foreach(var invalid in new[]{"123","true","{}","[]"}){
    Refused("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"Notify\":false,\""+field+"\":"+invalid+"}}","BAD_SETTINGS","wrong string type in "+field+" refuses the entire import");
    Check(fresh.Notify,"config: malformed string field leaves existing preferences intact");
   }
   Check(ConfigFile.Import("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"Language\":null}}",fresh).Ok,"config: legacy null optional string retains compatibility");
   var nullCustom=new AppSettings{CustomName=null,CustomServers=null,CustomTemplate=null};
   var partialNull=ConfigFile.Import("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{}}",nullCustom);
   Check(partialNull.Ok&&partialNull.Applied.CustomTemplate==""&&nullCustom.CustomTemplate==null,"config: partial import normalizes inherited null custom fields without changing current settings");
   var templateOnly=ConfigFile.Import("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"CustomTemplate\":\"https://dns.example.test/dns-query\"}}",nullCustom);
   Check(templateOnly.Ok&&templateOnly.Applied.CustomServers=="","config: template import accepts null inherited server list as empty");
   var fiveScope=new AppSettings{Core=false,Gemini=true,Ide=true,Cli=false,Google=true};
   var fiveFile=ConfigFile.Export(fiveScope);
   var fiveRound=ConfigFile.Import(fiveFile,new AppSettings());
   Check(fiveRound.Ok&&!fiveRound.Applied.Core&&fiveRound.Applied.Gemini&&fiveRound.Applied.Ide&&!fiveRound.Applied.Cli&&fiveRound.Applied.Google,"config: 5-scope export/import preserves Core, Gemini, Ide, Cli, Google independently");
   var legacyTrue=ConfigFile.Import("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"Core\":true,\"Gemini\":false}}",new AppSettings{Ide=false,Cli=false});
   var legacyFalse=ConfigFile.Import("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"Core\":false,\"Gemini\":true}}",new AppSettings{Ide=true,Cli=true});
   Check(legacyTrue.Ok&&legacyTrue.Applied.Core&&legacyTrue.Applied.Ide&&legacyTrue.Applied.Cli&&!legacyTrue.Applied.Gemini,"config: legacy import without Ide/Cli defaults them to Core=true");
   Check(legacyFalse.Ok&&!legacyFalse.Applied.Core&&!legacyFalse.Applied.Ide&&!legacyFalse.Applied.Cli&&legacyFalse.Applied.Gemini,"config: legacy import without Ide/Cli defaults them to Core=false");
   Refused("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"Language\":\"fr\"}}","BAD_LANGUAGE","an unknown language is refused");
   Refused("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"CustomTemplate\":\"http://dns.example.test/dns-query\"}}","BAD_TEMPLATE","an own DoH without https is refused by the same check as the window");
   Refused("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"CustomTemplate\":\"https://192.0.2.5/dns-query\"}}","BAD_TEMPLATE","an own DoH given as an IP address is refused");
   Refused("{\"Schema\":\"agdns-config\",\"Version\":1,\"Settings\":{\"CustomTemplate\":\"https://dns.example.test/dns-query\",\"CustomServers\":\"10.0.0.5\"}}","BAD_TEMPLATE","a private address in the own DoH is refused");

   // D3 unusable settings: defaults, the reason named, nothing thrown
   var okParse=SettingsRecovery.Parse("{\"SettingsVersion\":1,\"Notify\":false,\"Pool\":[{\"Id\":\"a\",\"Utc\":\"2026-10-14T12:00:00.0000000Z\"}]}");
   Check(okParse.Settings!=null&&okParse.Reason==null&&!okParse.Settings.Notify&&okParse.Settings.Pool.Count==1,"settings: a valid file is read as it is");
   Check(SettingsRecovery.Parse("{ broken").Reason=="BROKEN"&&SettingsRecovery.Parse("[1,2]").Reason=="BROKEN"&&SettingsRecovery.Parse("{\"Notify\":\"yes\"}").Reason=="BROKEN","settings: broken JSON, a non-object and a wrong value type are BROKEN");
   Check(SettingsRecovery.Parse("{\"SettingsVersion\":2,\"Notify\":false}").Reason=="FUTURE_VERSION"&&SettingsRecovery.Parse("{\"SettingsVersion\":2}").Settings==null,"settings: a file from a newer version gives no settings and says FUTURE_VERSION");
   Check(SettingsRecovery.Parse("").Reason=="EMPTY"&&SettingsRecovery.Parse(null).Settings==null,"settings: an empty file gives no settings");
   var scratch=Path.Combine(Path.GetTempPath(),"agdns-release-"+Guid.NewGuid().ToString("N"));
   try{
    Directory.CreateDirectory(scratch);
    var path=Path.Combine(scratch,"settings.json");File.WriteAllText(path,"{ broken");
    string blocked=Path.Combine(scratch,"blocked");File.WriteAllText(blocked,"preserve");
    var failedImport=ConfigFile.ImportAndSave(file,fresh,s=>s.SaveTo(Path.Combine(blocked,"settings.json")));
    Check(!failedImport.Ok&&failedImport.Code=="SAVE_FAILED"&&failedImport.Applied==null&&File.ReadAllText(blocked)=="preserve"&&fresh.Notify,"config: actual filesystem persistence failure refuses success and preserves existing data");
    string imported=Path.Combine(scratch,"imported.json");
    var savedImport=ConfigFile.ImportAndSave(file,fresh,s=>s.SaveTo(imported));
    Check(savedImport.Ok&&SettingsRecovery.Parse(File.ReadAllText(imported)).Settings.Language=="ru","config: success follows confirmed persistence");
    SettingsRecovery.Quarantine(path,"BROKEN",new DateTime(2026,10,15,12,0,0,DateTimeKind.Utc));
    var copy=Path.Combine(scratch,"settings.json.broken-20261015-120000");
    Check(File.Exists(copy)&&File.ReadAllText(copy)=="{ broken"&&File.Exists(path),"settings: the unusable file is kept as a dated copy and stays in place");
    Check(File.ReadAllText(Path.Combine(scratch,"settings-recovery.log")).Contains("BROKEN"),"settings: the reason is written to settings-recovery.log");

    // O5-01 asset contract: replay of the real public 1.2.2 payload shape, staged names, and refusal paths.
    {
     var now=new DateTime(2026,12,11,0,0,0,DateTimeKind.Utc);
     string hex64=new string('C',64);
     string pastJson="{\"tag_name\":\"v1.2.2\",\"draft\":false,\"prerelease\":false,\"html_url\":\"https://github.com/narechiyaprincess/AGDNS/releases/tag/v1.2.2\",\"assets\":["
      +"{\"name\":\"AGDNS.v1.2.2.exe\",\"size\":19761471,\"digest\":\"sha256:"+hex64+"\",\"browser_download_url\":\"https://github.com/narechiyaprincess/AGDNS/releases/download/v1.2.2/AGDNS.v1.2.2.exe\"},"
      +"{\"name\":\"SHA256SUMS.txt\",\"size\":208,\"browser_download_url\":\"https://github.com/narechiyaprincess/AGDNS/releases/download/v1.2.2/SHA256SUMS.txt\"}]}";
     var past=UpdateChecker.ParseGitHubReleaseJson(pastJson,"1.2.1",now);
     Check(past.State==UpdateState.UpdateAvailable&&past.AssetName=="","O5-01: real 1.2.2 payload name AGDNS.v1.2.2.exe yields empty selection (manual bootstrap, no guessed asset)");
     var replay=UpdateChecker.ParseGitHubReleaseJson(pastJson,"1.3.0",now);
     Check(replay.State!=UpdateState.UpdateAvailable,"O5-01: replayed older tag is not offered as an update");
     string stagedJson="{\"tag_name\":\"v1.3.0\",\"draft\":false,\"prerelease\":false,\"assets\":["
      +"{\"name\":\"AGDNS-1.3.0-win-x64.zip\",\"size\":21500000,\"digest\":\"sha256:"+hex64+"\",\"browser_download_url\":\"https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/AGDNS-1.3.0-win-x64.zip\"},"
      +"{\"name\":\"SHA256SUMS.txt\",\"size\":120,\"browser_download_url\":\"https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/SHA256SUMS.txt\"}]}";
     var staged=UpdateChecker.ParseGitHubReleaseJson(stagedJson,"1.2.2",now);
     Check(staged.State==UpdateState.UpdateAvailable&&staged.AssetName=="AGDNS-1.3.0-win-x64.zip"&&staged.AssetSize==21500000&&staged.AssetDigestSha256==hex64&&staged.ChecksumAssetName=="SHA256SUMS.txt","O5-01: staged exact win-x64 zip is selected with size/digest carried");
     string armJson=stagedJson.Replace("AGDNS-1.3.0-win-x64.zip","AGDNS-1.3.0-win-arm64.zip");
     Check(UpdateChecker.ParseGitHubReleaseJson(armJson,"1.2.2",now).AssetName=="","O5-01: wrong-arch (arm64) payload yields empty selection");
     string preJson=stagedJson.Replace("\"prerelease\":false","\"prerelease\":true");
     var pre=UpdateChecker.ParseGitHubReleaseJson(preJson,"1.2.2",now);
     Check(pre.State==UpdateState.Error&&pre.ErrorCode=="NO_STABLE_RELEASE"&&pre.AssetName=="","O5-01: prerelease channel is refused");
     string badUrlJson=stagedJson.Replace("https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/AGDNS-1.3.0-win-x64.zip","http://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/AGDNS-1.3.0-win-x64.zip");
     Check(UpdateChecker.ParseGitHubReleaseJson(badUrlJson,"1.2.2",now).AssetName=="","O5-01: non-https download URL yields empty selection");
     string badDigestJson=stagedJson.Replace(hex64,"sha256:not-hex");
     var badDigest=UpdateChecker.ParseGitHubReleaseJson(badDigestJson,"1.2.2",now);
     Check(badDigest.AssetName=="AGDNS-1.3.0-win-x64.zip"&&badDigest.AssetDigestSha256=="","O5-01: malformed digest is normalized away, never trusted");
     string collisionJson="{\"tag_name\":\"v1.3.0\",\"draft\":false,\"prerelease\":false,\"assets\":["
      +"{\"name\":\"AGDNS-1.3.0-win-x64.zip\",\"size\":1,\"browser_download_url\":\"https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/AGDNS-1.3.0-win-x64.zip\"},"
      +"{\"name\":\"AGDNS-1.3.0-win-x64.zip\",\"size\":2,\"browser_download_url\":\"https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/other/AGDNS-1.3.0-win-x64.zip\"}]}";
     Check(UpdateChecker.ParseGitHubReleaseJson(collisionJson,"1.2.2",now).AssetName=="","O5-01: same-name assets with different URLs are a refused collision");
     // 1.2.3 release contract on Antigravity-Gemini-DNS: ZIP preferred over standalone EXE, standalone EXE fallback works, API redirects safe.
     string rel123Json="{\"tag_name\":\"v1.2.3\",\"draft\":false,\"prerelease\":false,\"html_url\":\"https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.3\",\"assets\":["
      +"{\"name\":\"AGDNS-1.2.3-src.zip\",\"size\":1500000,\"browser_download_url\":\"https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/download/v1.2.3/AGDNS-1.2.3-src.zip\"},"
      +"{\"name\":\"AGDNS-1.2.3-win-x64.exe\",\"size\":19500000,\"digest\":\"sha256:"+hex64+"\",\"browser_download_url\":\"https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/download/v1.2.3/AGDNS-1.2.3-win-x64.exe\"},"
      +"{\"name\":\"AGDNS-1.2.3-win-x64.zip\",\"size\":14200000,\"digest\":\"sha256:"+hex64+"\",\"browser_download_url\":\"https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/download/v1.2.3/AGDNS-1.2.3-win-x64.zip\"},"
      +"{\"name\":\"SHA256SUMS.txt\",\"size\":240,\"browser_download_url\":\"https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/download/v1.2.3/SHA256SUMS.txt\"}]}";
     var parsed123=UpdateChecker.ParseGitHubReleaseJson(rel123Json,"1.2.2",now);
     Check(parsed123.State==UpdateState.UpdateAvailable&&parsed123.LatestVersion=="1.2.3"&&parsed123.AssetName=="AGDNS-1.2.3-win-x64.zip"&&
           parsed123.AssetUrl.Contains("/narechiyaprincess/Antigravity-Gemini-DNS/releases/download/v1.2.3/AGDNS-1.2.3-win-x64.zip")&&
           parsed123.ChecksumAssetName=="SHA256SUMS.txt"&&parsed123.AssetDigestSha256==hex64&&parsed123.CanSelfUpdate,
      "123-UPD: v1.2.3 on Antigravity-Gemini-DNS selects AGDNS-1.2.3-win-x64.zip with SHA256SUMS.txt and digest");
     string exeOnly123Json="{\"tag_name\":\"v1.2.3\",\"draft\":false,\"prerelease\":false,\"html_url\":\"https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.3\",\"assets\":["
      +"{\"name\":\"AGDNS-1.2.3-win-x64.exe\",\"size\":19500000,\"digest\":\"sha256:"+hex64+"\",\"browser_download_url\":\"https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/download/v1.2.3/AGDNS-1.2.3-win-x64.exe\"}]}";
     var parsedExe123=UpdateChecker.ParseGitHubReleaseJson(exeOnly123Json,"1.2.2",now);
     Check(parsedExe123.State==UpdateState.UpdateAvailable&&parsedExe123.AssetName=="AGDNS-1.2.3-win-x64.exe"&&parsedExe123.AssetDigestSha256==hex64&&parsedExe123.CanSelfUpdate,
      "123-UPD: standalone AGDNS-1.2.3-win-x64.exe with GitHub digest is supported when ZIP is absent");
     Check(UpdateChecker.IsSafeApiRedirectUri(new Uri("https://api.github.com/repositories/123456789/releases/latest"))&&
           UpdateChecker.IsSafeApiRedirectUri(new Uri("https://api.github.com/repos/narechiyaprincess/AGDNS/releases/latest"))&&
           UpdateChecker.IsSafeApiRedirectUri(new Uri("https://api.github.com/repos/narechiyaprincess/Antigravity-Gemini-DNS/releases/latest"))&&
           !UpdateChecker.IsSafeApiRedirectUri(new Uri("https://api.github.com/repos/evil/other/releases/latest"))&&
           !UpdateChecker.IsSafeApiRedirectUri(new Uri("https://evil.example/repos/narechiyaprincess/AGDNS/releases/latest")),
      "123-UPD: IsSafeApiRedirectUri allows GitHub repo-rename redirects on api.github.com and refuses foreign repos/hosts");
     using(var hRedir=new FakeUpdateHandler((req,_)=>{
      if(req.RequestUri.AbsoluteUri==UpdateChecker.LatestReleaseApiUrl){
       var r=new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.MovedPermanently);
       r.Headers.Location=new Uri("https://api.github.com/repositories/999001/releases/latest");
       return System.Threading.Tasks.Task.FromResult(r);
      }
      if(req.RequestUri.AbsoluteUri=="https://api.github.com/repositories/999001/releases/latest"){
       return System.Threading.Tasks.Task.FromResult(new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK){Content=new System.Net.Http.StringContent(rel123Json,System.Text.Encoding.UTF8,"application/json")});
      }
      return System.Threading.Tasks.Task.FromResult(new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.NotFound));
     })){
      var rRedir=UpdateChecker.CheckAsync("1.2.2",System.Threading.CancellationToken.None,hRedir).GetAwaiter().GetResult();
      Check(rRedir.State==UpdateState.UpdateAvailable&&rRedir.LatestVersion=="1.2.3"&&rRedir.AssetName=="AGDNS-1.2.3-win-x64.zip",
       "123-UPD: CheckAsync follows safe api.github.com 301 repository-rename redirect cleanly");
     }
    }

    // O5-02 descriptor: DEV test root only; absent production pin (K03) fail-closes.
    {
     byte[] staged=System.Text.Encoding.UTF8.GetBytes("synthetic-update-1.3.0");
     string stagedHash=Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(staged));
     using var root=System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
     string pub=Convert.ToBase64String(root.ExportSubjectPublicKeyInfo());
     string Mk(long seq,string exp,System.Security.Cryptography.ECDsa signer,string channel="stable",string hash=null){
      hash=hash??stagedHash;
      string canon=string.Join("|","agdns-update-descriptor",channel,"1.3.0","win-x64","NARECHIYA-test",staged.Length,hash,"1.2.0","1.3.0",seq,"2026-12-01T00:00:00Z",exp);
      string sig=Convert.ToBase64String(signer.SignData(System.Text.Encoding.UTF8.GetBytes(canon),System.Security.Cryptography.HashAlgorithmName.SHA256,System.Security.Cryptography.DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
      return "{\"schema\":\"agdns-update-descriptor\",\"channel\":\""+channel+"\",\"version\":\"1.3.0\",\"platform\":\"win-x64\",\"publisher\":\"NARECHIYA-test\",\"size\":"+staged.Length+",\"sha256\":\""+hash+"\",\"minVersion\":\"1.2.0\",\"maxVersion\":\"1.3.0\",\"sequence\":"+seq+",\"issuedUtc\":\"2026-12-01T00:00:00Z\",\"expiresUtc\":\""+exp+"\",\"signature\":\""+sig+"\"}";
     }
     var now2=new DateTime(2026,12,11,0,0,0,DateTimeKind.Utc);
     string exp="2027-01-01T00:00:00Z";
     Check(UpdateChecker.TryParseUpdateDescriptor(Mk(7,exp,root),out var desc)&&UpdateChecker.VerifyUpdateDescriptor(desc,staged,"stable","1.2.2",6,now2,pub,out string e0)&&e0=="","O5-02: signed descriptor verifies against pinned DEV root (channel/version/hash/size/compat/sequence)");
     Check(!UpdateChecker.VerifyUpdateDescriptor(desc,staged,"stable","1.2.2",7,now2,pub,out string eReplay)&&eReplay=="DESCRIPTOR_REPLAY","O5-02: replayed sequence is refused");
     Check(UpdateChecker.TryParseUpdateDescriptor(Mk(8,exp,root),out var d2)&&!UpdateChecker.VerifyUpdateDescriptor(d2,staged,"stable","1.2.2",6,now2,null,out string eRoot)&&eRoot=="NO_TRUST_ROOT","O5-02: absent trust root fail-closes (production without K03)");
     using var other=System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
     Check(UpdateChecker.TryParseUpdateDescriptor(Mk(9,exp,other),out var dWrongRoot)&&!UpdateChecker.VerifyUpdateDescriptor(dWrongRoot,staged,"stable","1.2.2",6,now2,pub,out string eSig)&&eSig=="DESCRIPTOR_SIGNATURE","O5-02: signature from wrong root is refused");
     Check(UpdateChecker.TryParseUpdateDescriptor(Mk(10,exp,root,hash:new string('D',64)),out var dBadHash)&&!UpdateChecker.VerifyUpdateDescriptor(dBadHash,staged,"stable","1.2.2",6,now2,pub,out string eHash)&&eHash=="DESCRIPTOR_HASH","O5-02: byte hash mismatch against descriptor is refused");
     Check(UpdateChecker.TryParseUpdateDescriptor(Mk(11,"2026-01-01T00:00:00Z",root),out var dExp)&&!UpdateChecker.VerifyUpdateDescriptor(dExp,staged,"stable","1.2.2",6,now2,pub,out string eExp)&&eExp=="DESCRIPTOR_EXPIRED","O5-02: expired descriptor is refused");
     Check(UpdateChecker.TryParseUpdateDescriptor(Mk(12,exp,root,channel:"beta"),out var dBeta)&&!UpdateChecker.VerifyUpdateDescriptor(dBeta,staged,"stable","1.2.2",6,now2,pub,out string eCh)&&eCh=="DESCRIPTOR_CHANNEL","O5-02: wrong channel is refused for the stable caller");
     Check(UpdateChecker.TryParseUpdateDescriptor(Mk(13,exp,root),out var dCompat)&&!UpdateChecker.VerifyUpdateDescriptor(dCompat,staged,"stable","1.1.0",6,now2,pub,out string eCompat)&&eCompat=="DESCRIPTOR_INCOMPATIBLE","O5-02: current version below descriptor minimum is refused");
     string okJson=Mk(14,exp,root);
     Check(UpdateChecker.TryParseUpdateDescriptor(okJson,out var dOk)&&UpdateChecker.TryParseUpdateDescriptor(okJson.Replace(dOk.Signature,Convert.ToBase64String(new byte[64])),out var dCorrupt)&&!UpdateChecker.VerifyUpdateDescriptor(dCorrupt,staged,"stable","1.2.2",6,now2,pub,out string eCor)&&eCor=="DESCRIPTOR_SIGNATURE","O5-02: corrupted signature is refused");
     Check(!UpdateChecker.TryParseUpdateDescriptor(Mk(15,exp,root).Replace("\"signature\"","\"signatureX\""),out _),"O5-02: closed schema rejects unknown/missing signature field");
     Check(!UpdateChecker.TryParseUpdateDescriptor(Mk(15,exp,root).Replace("win-x64","win-arm64"),out _),"O5-02: closed schema rejects non-win-x64 platform");
     Check(!UpdateChecker.TryParseUpdateDescriptor(Mk(16,exp,root).Replace("\"channel\":\"stable\"","\"channel\":\"stable\",\"channel\":\"beta\""),out _),"OX-05: duplicate descriptor keys are refused");
     Check(!UpdateChecker.TryParseUpdateDescriptor(Mk(16,exp,root).Replace("\"schema\"","\"Schema\""),out _),"OX-05: case-variant descriptor field names are refused (closed schema is exact-case)");
    }

    // O5-03 channel admission: stable refuses beta/prerelease; opt-in beta admits verified beta/stable updates; unknown channel fail-closes before any network work.
    {
     var rel=new UpdateCheckResult{State=UpdateState.UpdateAvailable,CurrentVersion="1.2.2",LatestVersion="1.3.0",Channel="stable",AssetName="AGDNS-1.3.0-win-x64.zip",AssetUrl="https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/AGDNS-1.3.0-win-x64.zip",ChecksumAssetUrl="https://github.com/narechiyaprincess/AGDNS/releases/download/v1.3.0/SHA256SUMS.txt"};
     var betaRel=new UpdateCheckResult{State=UpdateState.UpdateAvailable,CurrentVersion="1.2.4.2",LatestVersion="1.2.4.3-beta.1",Channel="beta",IsPrerelease=true,AssetName="AGDNS-1.2.4.3-beta.1-win-x64.zip",AssetUrl="https://github.com/narechiyaprincess/AGDNS-beta/releases/download/v1.2.4.3-beta.1/AGDNS-1.2.4.3-beta.1-win-x64.zip",ChecksumAssetUrl="https://github.com/narechiyaprincess/AGDNS-beta/releases/download/v1.2.4.3-beta.1/SHA256SUMS.txt"};
     Check(UpdateChecker.UpdateAdmissionRefusal(betaRel,"stable")=="BETA_ON_STABLE_CHANNEL","O5-03: stable channel refuses beta/prerelease updates fail-closed");
     Check(UpdateChecker.UpdateAdmissionRefusal(betaRel,"beta")==""&&UpdateChecker.UpdateAdmissionRefusal(rel,"beta")=="","O5-03: opt-in beta channel admits beta and newer stable releases");
     Check(UpdateChecker.UpdateAdmissionRefusal(rel,"nightly")=="CHANNEL_UNKNOWN","O5-03: unknown channel identity fail-closes");
     Check(UpdateChecker.UpdateAdmissionRefusal(rel,"stable")==""&&UpdateChecker.UpdateAdmissionRefusal(rel,null)=="","O5-03: stable/default channel admits a ready release");
     Check(UpdateChecker.UpdateAdmissionRefusal(new UpdateCheckResult{State=UpdateState.UpToDate},"stable")=="NO_UPDATE_AVAILABLE","O5-03: no update available is refused");
     Check(UpdateChecker.UpdateAdmissionRefusal(new UpdateCheckResult{State=UpdateState.UpdateAvailable},"stable")=="ASSET_UNAVAILABLE","O5-03: update without a selected asset is refused");
     bool netCalled=false;
     var guardHandler=new FakeUpdateHandler((_,__)=>{netCalled=true;return System.Threading.Tasks.Task.FromException<System.Net.Http.HttpResponseMessage>(new InvalidOperationException("network must not be touched"));});
     var refusedBetaOnStable=UpdateChecker.DownloadAndStageAsync(betaRel,null,System.Threading.CancellationToken.None,guardHandler,Path.Combine(Path.GetTempPath(),"agdns-o503-"+Guid.NewGuid().ToString("N")),channel:"stable").GetAwaiter().GetResult();
     Check(!refusedBetaOnStable.Ok&&refusedBetaOnStable.ErrorCode=="BETA_ON_STABLE_CHANNEL"&&!netCalled,"O5-03: DownloadAndStageAsync refuses beta artifact on stable channel before any network call");
     var refusedUnknown=UpdateChecker.DownloadAndStageAsync(rel,null,System.Threading.CancellationToken.None,guardHandler,Path.Combine(Path.GetTempPath(),"agdns-o503-"+Guid.NewGuid().ToString("N")),channel:"nightly").GetAwaiter().GetResult();
     Check(!refusedUnknown.Ok&&refusedUnknown.ErrorCode=="CHANNEL_UNKNOWN"&&!netCalled,"O5-03: DownloadAndStageAsync refuses unknown channel before any network call");
     var betaSettings=new AppSettings{Channel="beta",LastUpdateETag="old",LastUpdateLatestVersion="1.2.6-beta.1",BetaFeaturesEnabled=true};
     Check(!ConfigFile.Export(betaSettings).Contains("\"Channel\""),"O5-03: channel identity never leaves this computer via config export");
     string chanPath=Path.Combine(Path.GetTempPath(),"agdns-o503-settings-"+Guid.NewGuid().ToString("N")+".json");
     try{
      Check(betaSettings.TrySaveTo(chanPath),"Legacy preferences fixture saved");
      var migrated=SettingsRecovery.Parse(File.ReadAllText(chanPath)).Settings;
      Check(migrated.Channel=="stable"&&migrated.LastUpdateETag==""&&migrated.LastUpdateLatestVersion==""&&migrated.BetaFeaturesEnabled,
       "Legacy subscription and cache retired while preserving local features");
      Check(SettingsRecovery.Parse("{\"SettingsVersion\":1}").Settings.Channel=="stable","O5-03: legacy settings without channel default to stable");
     }finally{try{File.Delete(chanPath);}catch{}}
    }

    // H54: four-component 1.2.5.1 ordering in online fixture responses and cache, no network
    {
     var h54Now=new DateTime(2026,12,28,12,0,0,DateTimeKind.Utc);
     string h54Hex=new string('D',64);
     Check(UpdateChecker.CompareVersions("1.2.5.1","v1.2.5")>0&&
           UpdateChecker.CompareVersions("1.2.5.1","v1.2.5.1")==0&&
           UpdateChecker.CompareVersions("1.2.5.1","v1.2.5.2")<0&&
           UpdateChecker.CompareVersions("1.2.5.1","v1.2.5.10")<0&&
           UpdateChecker.CompareVersions("1.2.5.1","v1.2.5.2-beta.1")>0&&
           UpdateChecker.CompareVersions("1.2.5.1-beta.1","1.2.5.1")<0,
      "H54: four-component 1.2.5.1 ordering is numeric across 1.2.5, 1.2.5.1, 1.2.5.2, 1.2.5.10 and prerelease");
     string H54Json(string tag,bool pre){
      string v=tag.StartsWith("v",StringComparison.OrdinalIgnoreCase)?tag.Substring(1):tag;
      string asset="AGDNS-"+v+"-win-x64.zip";
      return "{\"tag_name\":\""+tag+"\",\"draft\":false,\"prerelease\":"+(pre?"true":"false")+",\"html_url\":\"https://github.com/narechiyaprincess/AGDNS/releases/tag/"+tag+"\",\"assets\":[{\"name\":\""+asset+"\",\"size\":123456,\"digest\":\"sha256:"+h54Hex+"\",\"browser_download_url\":\"https://github.com/narechiyaprincess/AGDNS/releases/download/"+tag+"/"+asset+"\"},{\"name\":\"SHA256SUMS.txt\",\"size\":120,\"browser_download_url\":\"https://github.com/narechiyaprincess/AGDNS/releases/download/"+tag+"/SHA256SUMS.txt\"}]}";
     }
     var h54OnlineCases=new (string Tag,UpdateState Expected)[]{
      ("v1.2.5",UpdateState.AheadOfRelease),
      ("v1.2.5.1",UpdateState.UpToDate),
      ("v1.2.5.2",UpdateState.UpdateAvailable),
      ("v1.2.5.10",UpdateState.UpdateAvailable),
      ("v1.2.5.2-beta.1",UpdateState.Error)
     };
     foreach(var h54Case in h54OnlineCases){
      int h54Calls=0;
      string h54Body=H54Json(h54Case.Tag,h54Case.Tag.Contains("-beta",StringComparison.OrdinalIgnoreCase));
      using var h54Handler=new FakeUpdateHandler((req,_)=>{
       h54Calls++;
       if(!req.RequestUri.AbsoluteUri.Contains("/releases/latest",StringComparison.OrdinalIgnoreCase))
        return System.Threading.Tasks.Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
       return System.Threading.Tasks.Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(h54Body,System.Text.Encoding.UTF8,"application/json")});
      });
      var h54Res=UpdateChecker.CheckAsync("1.2.5.1",CancellationToken.None,h54Handler,null,null,null,UpdateChecker.ChannelStable).GetAwaiter().GetResult();
      string h54Version=h54Case.Tag.Substring(1);
      bool h54Ok=h54Calls==1&&h54Res.State==h54Case.Expected&&
       (h54Case.Expected!=UpdateState.UpdateAvailable||(h54Res.LatestVersion==h54Version&&h54Res.AssetName=="AGDNS-"+h54Version+"-win-x64.zip"&&h54Res.CanSelfUpdate&&!h54Res.IsBeta))&&
       (h54Case.Expected!=UpdateState.Error||(h54Res.ErrorCode=="NO_STABLE_RELEASE"&&!h54Res.CanSelfUpdate&&string.IsNullOrEmpty(h54Res.AssetName)));
      Check(h54Ok,"H54 online fixture "+h54Case.Tag+" against 1.2.5.1 -> expected "+h54Case.Expected+" (got "+h54Res.State+"/"+(h54Res.ErrorCode??"")+", calls="+h54Calls+")");
     }
     AppSettings H54Cache(string version,bool pre,string settingsChannel,string cachedChannel,string repo){
      string tag="v"+version;
      string asset="AGDNS-"+version+"-win-x64.zip";
      string baseUrl="https://github.com/narechiyaprincess/"+repo;
      return new AppSettings{
       Channel=settingsChannel,
       LastUpdateCheckUtc=h54Now.ToString("o"),
       LastUpdateLatestVersion=version,
       LastUpdateIsPrerelease=pre,
       LastUpdateChannel=cachedChannel,
       LastUpdateReleaseUrl=baseUrl+"/releases/tag/"+tag,
       LastUpdateAssetName=asset,
       LastUpdateAssetUrl=baseUrl+"/releases/download/"+tag+"/"+asset,
       LastUpdateAssetSize=123456,
       LastUpdateAssetDigestSha256=h54Hex,
       LastUpdateChecksumName="SHA256SUMS.txt",
       LastUpdateChecksumUrl=baseUrl+"/releases/download/"+tag+"/SHA256SUMS.txt"
      };
     }
     var h54CacheCases=new (string Version,bool Pre,UpdateState Expected)[]{
      ("1.2.5",false,UpdateState.AheadOfRelease),
      ("1.2.5.1",false,UpdateState.UpToDate),
      ("1.2.5.2",false,UpdateState.UpdateAvailable),
      ("1.2.5.10",false,UpdateState.UpdateAvailable),
      ("1.2.5.2-beta.1",true,UpdateState.NotChecked)
     };
     foreach(var h54Case in h54CacheCases){
      var h54Res=UpdateChecker.FromCache(H54Cache(h54Case.Version,h54Case.Pre,"stable","stable","AGDNS"),"1.2.5.1");
      Check(h54Res.State==h54Case.Expected&&
            (h54Case.Expected!=UpdateState.UpdateAvailable||(h54Res.CanSelfUpdate&&h54Res.AssetName=="AGDNS-"+h54Case.Version+"-win-x64.zip"))&&
            (h54Case.Expected==UpdateState.UpdateAvailable||!h54Res.CanSelfUpdate),
       "H54 cache 1.2.5.1 vs "+h54Case.Version+" -> expected "+h54Case.Expected+" (got "+h54Res.State+")");
     }
     var h54OldBeta=UpdateChecker.FromCache(H54Cache("1.2.5.10-beta.1",true,"stable","beta","AGDNS-beta"),"1.2.5.1");
     var h54LegacyBeta=UpdateChecker.FromCache(H54Cache("1.2.5.10-beta.1",false,"stable","","AGDNS-beta"),"1.2.5.1");
     var h54StableLookingBeta=UpdateChecker.FromCache(H54Cache("1.2.5.10",false,"stable","","AGDNS-beta"),"1.2.5.1");
     var h54BetaChannelPre=UpdateChecker.FromCache(H54Cache("1.2.5.10-beta.1",true,"beta","beta","AGDNS-beta"),"1.2.5.1");
     Check(h54OldBeta.State==UpdateState.NotChecked&&!h54OldBeta.CanSelfUpdate&&
           h54LegacyBeta.State==UpdateState.NotChecked&&!h54LegacyBeta.CanSelfUpdate&&
           h54StableLookingBeta.State==UpdateState.NotChecked&&!h54StableLookingBeta.CanSelfUpdate&&
           h54BetaChannelPre.State==UpdateState.NotChecked&&!h54BetaChannelPre.CanSelfUpdate,
      "H54: old beta/prerelease caches never offer an install from cache");
     var h54Migrate=H54Cache("1.2.5.10-beta.1",true,"beta","beta","AGDNS-beta");
     h54Migrate.NormalizeProfileIdentity();
     Check(h54Migrate.Channel=="stable"&&h54Migrate.LastUpdateLatestVersion==""&&h54Migrate.LastUpdateChannel==""&&!h54Migrate.LastUpdateIsPrerelease,
      "H54: legacy beta settings migration retires beta cache and resets to stable");
     var h54EvalStable=UpdateChecker.EvaluateVersions("1.2.5.1","v1.2.5.2-beta.1","https://github.com/narechiyaprincess/AGDNS/releases/tag/v1.2.5.2-beta.1",h54Now,UpdateChecker.ChannelStable);
     var h54EvalBeta=UpdateChecker.EvaluateVersions("1.2.5.1","v1.2.5.2-beta.1","https://github.com/narechiyaprincess/AGDNS-beta/releases/tag/v1.2.5.2-beta.1",h54Now,UpdateChecker.ChannelBeta);
     Check(h54EvalStable.State==UpdateState.Error&&h54EvalStable.ErrorCode=="NO_STABLE_RELEASE"&&!h54EvalStable.CanSelfUpdate&&
           h54EvalBeta.State==UpdateState.UpdateAvailable&&h54EvalBeta.IsPrerelease&&h54EvalBeta.Channel==UpdateChecker.ChannelBeta,
      "H54: EvaluateVersions refuses prerelease on stable channel while preserving explicit beta evaluation");
     var h54StaleBetaCache=new UpdateCheckResult{State=UpdateState.UpdateAvailable,CurrentVersion="1.2.5.1",LatestVersion="1.2.5.10-beta.1",Channel=UpdateChecker.ChannelBeta,IsPrerelease=true,ETag="\"old-beta\"",AssetName="AGDNS-1.2.5.10-beta.1-win-x64.zip",AssetUrl="https://github.com/narechiyaprincess/AGDNS-beta/releases/download/v1.2.5.10-beta.1/AGDNS-1.2.5.10-beta.1-win-x64.zip"};
     int h54H304Calls=0;
     using(var h54H304=new FakeUpdateHandler((_,_)=>{
      h54H304Calls++;
      var resp=new HttpResponseMessage(HttpStatusCode.NotModified);
      resp.Headers.ETag=new System.Net.Http.Headers.EntityTagHeaderValue("\"old-beta\"");
      return System.Threading.Tasks.Task.FromResult(resp);
     })){
      var h54RefreshBeta=UpdateChecker.CheckAsync("1.2.5.1",CancellationToken.None,h54H304,null,"\"old-beta\"",h54StaleBetaCache,UpdateChecker.ChannelStable).GetAwaiter().GetResult();
      Check(h54RefreshBeta.State==UpdateState.Error&&h54RefreshBeta.ErrorCode=="HTTP_304"&&!h54RefreshBeta.CanSelfUpdate&&!h54RefreshBeta.IsBeta&&h54H304Calls==2,
       "H54: stable 304 cannot reuse legacy beta cache");
     }
     var h54StableCache=new UpdateCheckResult{State=UpdateState.UpdateAvailable,CurrentVersion="1.2.5.1",LatestVersion="1.2.5.10",Channel=UpdateChecker.ChannelStable,ETag="\"stable-12510\"",CheckedUtc=h54Now.AddHours(-1)};
     using(var h54H304Stable=new FakeUpdateHandler((_,_)=>{
      var resp=new HttpResponseMessage(HttpStatusCode.NotModified);
      resp.Headers.ETag=new System.Net.Http.Headers.EntityTagHeaderValue("\"stable-12510\"");
      return System.Threading.Tasks.Task.FromResult(resp);
     })){
      var h54RefreshStable=UpdateChecker.CheckAsync("1.2.5.1",CancellationToken.None,h54H304Stable,null,"\"stable-12510\"",h54StableCache,UpdateChecker.ChannelStable).GetAwaiter().GetResult();
      Check(h54RefreshStable.State==UpdateState.UpdateAvailable&&h54RefreshStable.LatestVersion=="1.2.5.10"&&h54RefreshStable.CheckedUtc.HasValue&&h54RefreshStable.CheckedUtc.Value>h54StableCache.CheckedUtc.Value,
       "H54: stable 304 refresh keeps newer four-component version available");
     }
    }

    // OX-03 local-format resilience: redaction, future-schema downgrade safety, import cannot smuggle local identity.
    {
      var ctx = new RedactionContext { UserName = "ivan.petrov", MachineName = "DESKTOP-IVAN01", ProfileDir = @"C:\Users\ivan.petrov\AppData\Local\AGDNS" };
      string dirtyReport = "user ivan.petrov pc DESKTOP-IVAN01 path C:\\Users\\ivan.petrov\\Desktop\\secret.txt profile C:\\Users\\ivan.petrov\\AppData\\Local\\AGDNS\\settings.json env AGDNS_TOKEN=hunter2secret url https://dns.malw.link/dns-query?access_token=hunter2secret provider https://dns.malw.link/dns-query";
      string cleanReport = SupportReport.Sanitize(dirtyReport, ctx);
      Check(!cleanReport.Contains("ivan.petrov") && !cleanReport.Contains("DESKTOP-IVAN01") && !cleanReport.Contains("hunter2secret") && cleanReport.Contains("dns.malw.link"),
       "OX-03: report redaction removes user/machine/profile paths and secret values, keeps provider hosts (got=" + cleanReport + ")");
      string futPath = Path.Combine(Path.GetTempPath(), "agdns-ox03-future-" + Guid.NewGuid().ToString("N") + ".json");
      try {
       File.WriteAllText(futPath, "{\"SettingsVersion\":99}");
       var fut = SettingsRecovery.Parse(File.ReadAllText(futPath));
       Check(fut.Reason == "FUTURE_VERSION" && fut.Settings == null && File.ReadAllText(futPath).Contains("99"),
        "OX-03: future settings schema is refused without touching the file (downgrade stays safe)");
      } finally { try { File.Delete(futPath); } catch { } }
      var localBeta = new AppSettings { Channel = "beta" };
      var importedOx03 = ConfigFile.Import(file, localBeta);
      Check(importedOx03.Ok && importedOx03.Applied.Channel == "stable" && localBeta.Channel == "beta",
       "OX-03: config import cannot smuggle the local channel identity (export carries none)");
     }

    // M2 S5.1-S5.3: ReleaseNotesFormatter tab-delimited numbered lists, CanSwitchToStable dialog/info state,
    // hop-0 unsafe URL rejection, and rollback --post-update-cleanup staging argument.
    {
     // 1. S5.2: tab-delimited numbered list bullet parsing and rendering
     var tabParsed = ReleaseNotesFormatter.Parse("1.\tFirst tab item\n2.\tSecond\titem");
     Check(tabParsed.Count == 2 && tabParsed[0].Kind == ReleaseNoteBlockKind.Bullet && tabParsed[0].Text.Contains("1. First tab item"),
      "M2-S5.2: Parse handles tab-delimited numbered list items");
     var directTabBlocks = new[] {
      new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "1.\tTab delimited item"),
      new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "2.\tSecond\titem")
     };
     string plainTab = ReleaseNotesFormatter.FormatPlainText(directTabBlocks);
     Check(plainTab.Contains("1.\tTab delimited item") && plainTab.Contains("2.\tSecond\titem"),
      "M2-S5.2: FormatPlainText handles tab-delimited numbered bullets without throwing");
     using (var rtb = new RichTextBox { Multiline = true, WordWrap = true, Size = new Size(360, 180) }) {
      _ = rtb.Handle;
      ReleaseNotesFormatter.RenderToRichTextBox(rtb, directTabBlocks, 8.5f);
      Check(rtb.Text.Contains("1.\tTab delimited item") && rtb.Text.Contains("2.\tSecond\titem"),
       "M2-S5.2: RenderToRichTextBox renders 1.\\tItem without ArgumentOutOfRangeException");
     }

     // 2. S5.3: CanSwitchToStable exposed in UpdateDetailsDialog and MainForm.Info + DPI-scaled tooltip offset
     Check(UpdateDetailsDialog.TooltipOffsetYForScaleTest(1.0f) == 28 &&
           UpdateDetailsDialog.TooltipOffsetYForScaleTest(1.5f) == 42 &&
           UpdateDetailsDialog.TooltipOffsetYForScaleTest(2.0f) == 56,
      "M2-S5.3: UpdateDetailsDialog tooltip Y offset scales linearly with DPI");
     var switchStableRel = new UpdateCheckResult {
      State = UpdateState.AheadOfRelease,
      CurrentVersion = "1.2.5-beta.1",
      LatestVersion = "1.2.5",
      ReleaseName = "AGDNS 1.2.5",
      ReleaseNotes = "1.\tStable release fix",
      ReleaseUrl = "https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.5",
      AssetName = "AGDNS-1.2.5-win-x64.zip",
      AssetUrl = "https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/download/v1.2.5/AGDNS-1.2.5-win-x64.zip",
      ChecksumAssetName = "SHA256SUMS.txt",
      ChecksumAssetUrl = "https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/download/v1.2.5/SHA256SUMS.txt",
      Channel = UpdateChecker.ChannelStable,
      IsPrerelease = false
     };
     Check(switchStableRel.CanSwitchToStable && !switchStableRel.CanSelfUpdate,
      "M2-S5.3: CanSwitchToStable fixture preconditions hold");
     bool en0 = L.En;
     try {
      foreach (bool en in new[] { false, true }) {
       L.En = en;
       string expectedBtnText = en ? "Switch to stable" : "Перейти на стабильную";
       using (var dlg = new UpdateDetailsDialog(switchStableRel, allowInstall: true)) {
        dlg.Show(); Application.DoEvents();
        Check(dlg.IsActionableUpdateForTest && dlg.CanInstallForTest && dlg.ShaBadgeVisibleForTest &&
              !dlg.NoticeVisibleForTest && dlg.InstallButtonVisibleForTest && dlg.InstallButtonEnabledForTest &&
              dlg.InstallButtonTextForTest == expectedBtnText,
         "M2-S5.3: UpdateDetailsDialog exposes CanSwitchToStable with localized Switch to stable button (en=" + en + ")");
        dlg.Close();
       }
       using (var dlgBlocked = new UpdateDetailsDialog(switchStableRel, allowInstall: false)) {
        dlgBlocked.Show(); Application.DoEvents();
        Check(dlgBlocked.IsActionableUpdateForTest && !dlgBlocked.CanInstallForTest &&
              dlgBlocked.InstallButtonVisibleForTest && !dlgBlocked.InstallButtonEnabledForTest,
         "M2-S5.3: UpdateDetailsDialog keeps CanSwitchToStable button visible but disabled when allowInstall=false (en=" + en + ")");
        dlgBlocked.Close();
       }
       using (var form = new MainForm(true)) {
        form.Show(); Application.DoEvents();
        form.ApplyLanguage(en);
        form.SelectTab(4);
        form.SetUpdateStateForTest(switchStableRel);
        Application.DoEvents();
        var probs = form.InfoLayoutProblems();
        Check(form.UpdateInstallLinkVisibleForTest && form.UpdateDetailsLinkVisibleForTest && probs.Count == 0,
         "M2-S5.3: Info tab shows Details + Switch to stable links for CanSwitchToStable (en=" + en + ", probs=" + string.Join("; ", probs) + ")");
        using (var createdDlg = form.CreateUpdateDetailsDialogForTest()) {
         createdDlg.Show(); Application.DoEvents();
         Check(createdDlg != null && createdDlg.InstallButtonVisibleForTest && createdDlg.InstallButtonTextForTest == expectedBtnText,
          "M2-S5.3: MainForm.ShowUpdateDetailsDialog builds CanSwitchToStable dialog (en=" + en + ")");
         createdDlg.Close();
        }
       }
      }
     } finally { L.En = en0; }

     // 3. S5.3: hop-0 unsafe initial URL rejection before any HTTP request is sent
     bool netCalled = false;
     using (var hHop0 = new FakeUpdateHandler((_, __) => {
      netCalled = true;
      return System.Threading.Tasks.Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
     }))
     using (var client = new HttpClient(hHop0)) {
      foreach (string badAssetUrl in new[] {
       "", "not-a-url",
       "http://github.com/narechiyaprincess/AGDNS/releases/download/v1.2.5/AGDNS.zip",
       "https://evil.example/AGDNS.zip",
       "https://user:pass@github.com/narechiyaprincess/AGDNS/releases/download/v1.2.5/AGDNS.zip",
       "https://github.com:8443/narechiyaprincess/AGDNS/releases/download/v1.2.5/AGDNS.zip"
      }) {
       bool rejected = false;
       try { UpdateChecker.SendWithSafeRedirectsForTestAsync(client, badAssetUrl, "AGDNS/1.2.5", "*/*", CancellationToken.None).GetAwaiter().GetResult(); }
       catch (InvalidOperationException ex) when (ex.Message == "UNSAFE_REDIRECT") { rejected = true; }
       Check(rejected && !netCalled, "M2-S5.3: hop-0 asset URL rejected before HTTP send: " + badAssetUrl);
      }
      foreach (string badApiUrl in new[] {
       "", "not-a-url",
       "http://api.github.com/repos/narechiyaprincess/AGDNS/releases/latest",
       "https://evil.example/repos/narechiyaprincess/AGDNS/releases/latest",
       "https://api.github.com/repos/evil/other/releases/latest",
       "https://user@api.github.com/repos/narechiyaprincess/AGDNS/releases/latest",
       "https://api.github.com:8443/repos/narechiyaprincess/AGDNS/releases/latest"
      }) {
       bool rejected = false;
       try { UpdateChecker.SendApiGetWithSafeRedirectsForTestAsync(client, badApiUrl, "AGDNS/1.2.5", null, CancellationToken.None).GetAwaiter().GetResult(); }
       catch (InvalidOperationException ex) when (ex.Message == "UNSAFE_REDIRECT") { rejected = true; }
       Check(rejected && !netCalled, "M2-S5.3: hop-0 API URL rejected before HTTP send: " + badApiUrl);
      }
     }

     // 4. S5.1: rollback TryStartOriginalExe passes --post-update-cleanup "<stageDir>" when staged EXE lives in stage-<guid>
     {
      byte[] MakePe(byte marker) {
       byte[] pe = new byte[1024];
       pe[0] = 0x4D; pe[1] = 0x5A;
       BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
       pe[0x80] = 0x50; pe[0x81] = 0x45;
       BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, 0x84);
       BitConverter.GetBytes((ushort)0x00F0).CopyTo(pe, 0x80 + 20);
       BitConverter.GetBytes((ushort)0x0022).CopyTo(pe, 0x80 + 22);
       BitConverter.GetBytes((ushort)0x020B).CopyTo(pe, 0x80 + 24);
       pe[pe.Length - 1] = marker;
       return pe;
      }
      string updRoot = Path.Combine(scratch, "m2-rollback");
      string stageDir = Path.Combine(updRoot, "stage-" + Guid.NewGuid().ToString("N"));
      string nonStageDir = Path.Combine(updRoot, "other-stage");
      string installDir = Path.Combine(updRoot, "install");
      Directory.CreateDirectory(stageDir);
      Directory.CreateDirectory(nonStageDir);
      Directory.CreateDirectory(installDir);
      Check(UpdateChecker.IsStageDirName(stageDir) && !UpdateChecker.IsStageDirName(nonStageDir) && !UpdateChecker.IsStageDirName(null),
       "M2-S5.1: IsStageDirName validates stage-<guid> strictly");
      string stagedExe = Path.Combine(stageDir, "AGDNS.exe");
      string nonStageExe = Path.Combine(nonStageDir, "AGDNS.exe");
      string targetExe = Path.Combine(installDir, "AGDNS.exe");
      string errLog = Path.Combine(updRoot, "rollback-err.log");
      byte[] oldPe = MakePe(0x11);
      byte[] newPe = MakePe(0x22);
      File.WriteAllBytes(targetExe, oldPe);
      File.WriteAllBytes(stagedExe, newPe);
      File.WriteAllBytes(nonStageExe, newPe);
      string newSha = UpdateChecker.ComputeFileSha256(stagedExe);
      string oldSha = UpdateChecker.ComputeFileSha256(targetExe);
      ProcessStartInfo capturedPsi = null;
      try {
       UpdateChecker.TryStartOriginalExeHookForTest = psi => capturedPsi = psi;
       bool ok = UpdateChecker.ApplyUpdateFromStage(stagedExe, targetExe, 0, newSha, launchUpdated: true, minimized: true, out string rbErr, errorLogPath: errLog);
       Check(!ok && rbErr == "RELAUNCH_FAILED" && UpdateChecker.ComputeFileSha256(targetExe) == oldSha && capturedPsi != null,
        "M2-S5.1: rollback from failed relaunch restores original EXE and invokes TryStartOriginalExe");
       int cleanupIdx = capturedPsi.ArgumentList.IndexOf("--post-update-cleanup");
       Check(cleanupIdx >= 0 && cleanupIdx + 1 < capturedPsi.ArgumentList.Count &&
             string.Equals(capturedPsi.ArgumentList[cleanupIdx + 1], Path.GetFullPath(stageDir), StringComparison.OrdinalIgnoreCase) &&
             capturedPsi.ArgumentList.Contains("--minimized"),
        "M2-S5.1: rollback TryStartOriginalExe passes --post-update-cleanup <stageDir> and --minimized");

       capturedPsi = null;
       bool okNonStage = UpdateChecker.ApplyUpdateFromStage(nonStageExe, targetExe, 0, newSha, launchUpdated: true, minimized: false, out string rbErr2, errorLogPath: errLog);
       Check(!okNonStage && rbErr2 == "RELAUNCH_FAILED" && capturedPsi != null && !capturedPsi.ArgumentList.Contains("--post-update-cleanup"),
        "M2-S5.1: rollback omits --post-update-cleanup when staged EXE parent is not a stage-<guid> directory");
      } finally {
       UpdateChecker.TryStartOriginalExeHookForTest = null;
      }
     }
    }
   }finally{try{Directory.Delete(scratch,true);}catch{}}
  }
 }
}
