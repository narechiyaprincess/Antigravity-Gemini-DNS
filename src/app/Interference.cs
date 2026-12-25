using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace AGDNS {
 internal static class Interference {
  static readonly string[] ProxyVariables={"HTTPS_PROXY","HTTP_PROXY","ALL_PROXY","NO_PROXY","AG_LS_PROXY","CLOUD_CODE_URL"};
  static readonly string[] IdeKeys={"http.proxy","jetski.cloudCodeUrl"};
  static readonly string[] Services={"zapret","WinDivert","WinDivert14","GoodbyeDPI","CloudflareWARP","AdGuard Service","dnscrypt-proxy","YogaDNS","AcrylicDNSProxySvc","NextDNSService","AmneziaVPN-service","AmneziaWGTunnel$AmneziaVPN","AmneziaVPNSplitTunnel"};

  internal static string[] Observe() {
   var signals=new List<string>();
   foreach(string process in new[]{"winws","winws2","goodbyedpi","ciadpi","byedpi","spoofdpi","ag_dns","ag_unlocker","AmneziaVPN","sing-box","mihomo","clash","clash-verge","xray","v2ray","v2rayN","hiddify","nekobox","nekoray","throne","flclash","karing","happ","warp-svc","AdGuardSvc","dnscrypt-proxy","YogaDNS","AcrylicService","NextDNS"}) {
    try {
     var running=Process.GetProcessesByName(process);
     if(running.Length!=0)signals.Add("Process: "+process+".exe");
     foreach(var instance in running)instance.Dispose();
    }catch{}
   }
   foreach(var service in Services) {
    try {
     using var key=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+service);
     if(key!=null){
      var state=ConflictResolver.QueryServiceRunState(service);
      if(state==ConflictResolver.ServiceRunState.Running)signals.Add("Running service: "+service);
      else if(state==ConflictResolver.ServiceRunState.Stopped)signals.Add("Registered service (stopped): "+service);
      else signals.Add("Registered service: "+service);
     }
    }catch{}
   }
   foreach(var (hive,subKey) in new[]{(Registry.LocalMachine,@"SOFTWARE\AmneziaVPN\AmneziaVPN"),(Registry.LocalMachine,@"SOFTWARE\AmneziaVPN.ORG\AmneziaVPN"),(Registry.CurrentUser,@"Software\AmneziaVPN.ORG\AmneziaVPN\Conf")}){
    try {
     using var amKey=hive.OpenSubKey(subKey);
     if(amKey!=null){
      object ks=amKey.GetValue("strictKillSwitchEnabled")??amKey.GetValue("killSwitchEnabled");
      if(ks is int ki&&ki!=0||ks is string kstr&&kstr.Equals("true",StringComparison.OrdinalIgnoreCase))signals.Add("AmneziaVPN: strictKillSwitchEnabled=1");
      object st=amKey.GetValue("splitTunnelingEnabled")??amKey.GetValue("appSplitTunnelingEnabled");
      if(st is int si&&si!=0||st is string sstr&&sstr.Equals("true",StringComparison.OrdinalIgnoreCase))signals.Add("AmneziaVPN: splitTunnelingEnabled=1");
     }
    }catch{}
   }
   signals.AddRange(ProxySignals(Environment.GetEnvironmentVariable));
   try {
    string wslStateJson = null;
    string appDataRoot = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    if (!string.IsNullOrEmpty(appDataRoot)) {
     string wslPath = Path.Combine(appDataRoot, "Antigravity", "wsl_state.json");
     if (File.Exists(wslPath)) {
      using var wf = new FileStream(wslPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
      const int wslLimit = 16 * 1024;
      if (wf.Length <= wslLimit) {
       var wb = new byte[wslLimit + 1];
       int wc = wf.ReadAtLeast(wb, wb.Length, false);
       if (wc <= wslLimit) wslStateJson = Encoding.UTF8.GetString(wb, 0, wc);
      }
     }
    }
    signals.AddRange(AntigravityWslSignals(Environment.GetEnvironmentVariable, wslStateJson));
   } catch (IOException) { } catch (UnauthorizedAccessException) { }
   try {
    string root=Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    if(!string.IsNullOrEmpty(root)) {
     foreach(string directory in Directory.EnumerateDirectories(root,"Antigravity*").Take(16)) {
      try {
       string path=Path.Combine(directory,"User","settings.json");
       // The diagnostics report records keys only. Allow a concurrent editor to replace the file.
       using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
       const int limit=256*1024;
       if(file.Length>limit)continue;
       var bytes=new byte[limit+1];
       int count=file.ReadAtLeast(bytes,bytes.Length,false);
       if(count<=limit)signals.AddRange(IdeSignals(Encoding.UTF8.GetString(bytes,0,count)));
      }catch(IOException){}catch(UnauthorizedAccessException){}
     }
    }
   }catch(IOException){}catch(UnauthorizedAccessException){}
   return signals.Distinct(StringComparer.Ordinal).ToArray();
  }

  internal static IEnumerable<string> ProxySignals(Func<string,string> read)=>ProxyVariables
   .Where(key=>!string.IsNullOrWhiteSpace(read(key))).Select(key=>"AGDNS environment: "+key);

  internal static string[] AntigravityWslSignals(Func<string,string> readEnv,string wslStateJson) {
   var list=new List<string>();
   if(readEnv!=null&&!string.IsNullOrWhiteSpace(readEnv("ANTIGRAVITY_WSL_DISTRO")))list.Add("Antigravity WSL backend: ANTIGRAVITY_WSL_DISTRO");
   if(!string.IsNullOrWhiteSpace(wslStateJson)) {
    try {
     using var doc=JsonDocument.Parse(wslStateJson.TrimStart('\uFEFF'),new JsonDocumentOptions{AllowTrailingCommas=true,CommentHandling=JsonCommentHandling.Skip});
     if(doc.RootElement.ValueKind==JsonValueKind.Object&&doc.RootElement.TryGetProperty("distro",out var d)&&d.ValueKind==JsonValueKind.String&&!string.IsNullOrWhiteSpace(d.GetString())) {
      list.Add("Antigravity WSL backend: wsl_state.json");
     }
    } catch(JsonException) { }
   }
   return list.ToArray();
  }

  internal static string[] IdeSignals(string json) {
   try {
    using var doc=JsonDocument.Parse(json.TrimStart('\uFEFF'),new JsonDocumentOptions{AllowTrailingCommas=true,CommentHandling=JsonCommentHandling.Skip});
    var settings=doc.RootElement;
    return settings.ValueKind==JsonValueKind.Object?IdeKeys.Where(key=>settings.TryGetProperty(key,out var value)
     && value.ValueKind==JsonValueKind.String&&!string.IsNullOrWhiteSpace(value.GetString())).Select(key=>"Antigravity User setting: "+key).ToArray():Array.Empty<string>();
   }catch(JsonException){return Array.Empty<string>();}
  }

  internal static string[] Routes(IEnumerable<string> servers,Func<IPAddress,int> resolve) =>
   (RouteContext.CanonicalAddresses(servers)??Array.Empty<string>()).Select(address=>{
    int index=resolve(IPAddress.Parse(address));
    return address+" → "+(index>0?index.ToString(System.Globalization.CultureInfo.InvariantCulture):"UNKNOWN");
   }).ToArray();
 }
}
