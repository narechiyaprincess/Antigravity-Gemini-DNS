using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace AGDNS {
 public enum ConflictLayer {
  Nrpt,
  Hosts,
  Doh,
  Port53,
  Firewall,
  Zapret,
  Vpn,
  Proxy,
  Routing
 }

 public enum ConflictSeverity {
  Info,       // detected background software that is currently compatible / non-blocking
  AutoSafe,   // stale AGDNS leftover; safe to remove without changing active third-party settings
  Blocking,   // actively blocks bridge or endpoint resolution; consent + backup recommended
  HardPolicy  // Windows GPO or VPN strict kill switch that cannot be overridden via local NRPT
 }

 public sealed class ConflictItem {
  public string Id;
  public ConflictLayer Layer;
  public ConflictSeverity Severity;
  public string Source;         // e.g., AgUnlockerMarker, Zapret, AmneziaVPN, WindowsFirewall, GroupPolicy, Proxy, System
  public string Title;
  public string Detail;
  public string ActionHint;
  public bool CanAutoResolve;
  public bool RequiresConsent;
  public bool SuggestAltHosts;
  public string[] AffectedTargets=Array.Empty<string>();
 }

 public sealed class ForeignTargetHealthRecord {
  public string Target;
  public bool Healthy;
  public string Detail;
 }

 public sealed class NrptConflictRecord {
  public string Name,Namespace,NameServers,DisplayName,Comment,Kind,Source;
 }

 public sealed class FirewallBlockRecord {
  public string Name,DisplayName,Program,Protocol,RemotePort;
 }

 public sealed class ZapretState {
  public bool ActiveProcess;
  public bool ServiceInstalled;
  public bool ServiceRunning;
  public string InstallDir;
  public string StrategySummary;
  public string[] MissingHostExclusions=Array.Empty<string>();
  public string[] MissingIpExclusions=Array.Empty<string>();
  public bool HasExclusionConflict=>MissingHostExclusions.Length>0||MissingIpExclusions.Length>0;
 }

 public sealed class AmneziaState {
  public bool Installed;
  public bool ServiceRunning;
  public bool AdapterUp;
  public bool StrictKillSwitch;
  public bool SplitTunnelEnabled;
  public string[] AdapterNames=Array.Empty<string>();
 }

 public sealed class ProxyState {
  public bool WinInetEnabled;
  public string ProxyServer;
  public string AutoConfigUrl;
  public string WinHttpProxy;
  public bool IsLoopback;
  public bool? LoopbackReachable;
  public string[] EnvVars=Array.Empty<string>();
  public string[] IdeOverrides=Array.Empty<string>(); // "filePath|key=value"
  public bool IdeOverridesProbed;
  public string[] DeadIdeOverrides=Array.Empty<string>();
  public bool HasDeadLocalProxy=>WinInetEnabled&&IsLoopback&&LoopbackReachable==false;
 }

 public sealed class ConflictScanInput {
  public string EngineCode;
  public string JournalPhase;
  public bool BridgeActive;
  public bool PartialBridge;
  public bool CanPartialActivate;
  public bool UpgradeAvailable;
  public bool AltHostsActive;
  public bool HasConflictBackup;
  public bool PlainDnsMode;
  public string[] Targets=Array.Empty<string>();
  public string[] AppliedTargets=Array.Empty<string>();
  public string[] SkippedTargets=Array.Empty<string>();
  public string[] NarrowerForeignTargets=Array.Empty<string>();
  public ForeignTargetHealthRecord[] ForeignHealth=Array.Empty<ForeignTargetHealthRecord>();
  public string[] Servers=Array.Empty<string>();
  public string Template;
  public NrptConflictRecord[] NrptConflicts=Array.Empty<NrptConflictRecord>();
  public string[] StaleAgdnsRuleNames=Array.Empty<string>();
  public string[] HostsConflicts=Array.Empty<string>();
  public LocalPort53.Holder[] Port53Holders=Array.Empty<LocalPort53.Holder>();
  public bool AgDnsProcessRunning;
  public string[] AgDnsLoopbackConnections=Array.Empty<string>();
  public string[] AgDnsLoopbackListeners=Array.Empty<string>();
  public bool FirewallDefaultOutboundBlock;
  public FirewallBlockRecord[] FirewallBlockRules=Array.Empty<FirewallBlockRecord>();
  public ZapretState Zapret=new ZapretState();
  public AmneziaState Amnezia=new AmneziaState();
  public string[] OtherVpnAdapters=Array.Empty<string>();
  public ProxyState Proxy=new ProxyState();
  public string[] ProviderRoutes=Array.Empty<string>();
  public bool DohRegistrationConflict;
  public bool HasUserBackup;
 }

 public sealed class ConflictScanReport {
  public ConflictScanInput Input;
  public ConflictItem[] Items=Array.Empty<ConflictItem>();
  public bool HasAnyActionable=>Items.Any(i=>i.Severity!=ConflictSeverity.Info);
  public bool HasBlocking=>Items.Any(i=>i.Severity==ConflictSeverity.Blocking||i.Severity==ConflictSeverity.HardPolicy);
  public bool HasGpoBlock=>Items.Any(i=>i.Source=="GroupPolicy"||i.Id=="nrpt-gpo");
  public bool HasAltHostsCandidate=>!HasGpoBlock&&Items.Any(i=>i.SuggestAltHosts);
  public bool CanResolveStale=>Items.Any(i=>i.Severity==ConflictSeverity.AutoSafe);
  public bool CanResolveNrpt=>Items.Any(i=>i.Layer==ConflictLayer.Nrpt&&i.RequiresConsent);
  public bool CanResolveHosts=>Items.Any(i=>i.Layer==ConflictLayer.Hosts&&i.Severity==ConflictSeverity.Blocking);
  public bool CanResolveDoh=>Items.Any(i=>i.Layer==ConflictLayer.Doh&&i.Severity==ConflictSeverity.Blocking);
  public bool CanResolveFirewall=>Items.Any(i=>i.Layer==ConflictLayer.Firewall&&i.Severity==ConflictSeverity.Blocking&&i.RequiresConsent);
  public bool HasFirewallBlock=>Items.Any(i=>i.Layer==ConflictLayer.Firewall&&(i.Severity==ConflictSeverity.Blocking||i.Severity==ConflictSeverity.HardPolicy));
  public bool CanResolveZapret=>Items.Any(i=>i.Layer==ConflictLayer.Zapret&&i.Severity==ConflictSeverity.Blocking);
  public bool CanResolveProxy=>Items.Any(i=>i.Layer==ConflictLayer.Proxy&&i.Severity==ConflictSeverity.Blocking&&i.RequiresConsent);
  public bool HasAnyBackup=>(Input?.HasConflictBackup??false)||(Input?.HasUserBackup??false);
 }

 public sealed class ConflictResolutionPlan {
  public bool ResolveStale=true;
  public bool ResolveNrpt;
  public bool ResolveHosts;
  public bool ResolveDoh;
  public bool ResolveFirewall;
  public bool ResolveZapret;
  public bool CleanDeadProxy;
  public bool CleanIdeProxy;
  public bool EnableAltHosts;
  public bool PermanentCleanup;
 }

 public sealed class ConflictResolutionOutcome {
  public bool Ok;
  public string Code;
  public string Message;
  public string EngineJson;
  public bool AltHostsActive;
  public int AppliedZapretFiles;
  public bool CleanedProxy;
 }

 internal sealed class UserConflictBackup {
  public int Schema{get;set;}=1;
  public string UpdatedUtc{get;set;}
  public string ProxyRestorePolicy{get;set;}="RestoreOnDisconnect";
  public int? ProxyEnable{get;set;}
  public string ProxyServer{get;set;}
  public string AutoConfigUrl{get;set;}
  public bool ProxySaved{get;set;}
  public List<IdeBackupEntry> IdeEntries{get;set;}=new List<IdeBackupEntry>();
  public List<ZapretFileBackup> ZapretFiles{get;set;}=new List<ZapretFileBackup>();
  public ZapretTransactionState ZapretTransaction{get;set;}
 }

 internal sealed class IdeBackupEntry {
  public string Path{get;set;}
  public string Key{get;set;}
  public string OriginalJsonValue{get;set;}
  public bool Existed{get;set;}
  public string RestorePolicy{get;set;}="RestoreOnDisconnect";
 }

 internal sealed class ZapretFileBackup {
  public string Path{get;set;}
  public bool Existed{get;set;}
  public string OriginalContent{get;set;}
  public bool OriginalHasBom{get;set;}
  public string RestorePolicy{get;set;}="RestoreOnDisconnect";
  public string TransactionId{get;set;}
  public string PreimageSha256{get;set;}
  public string PostimageSha256{get;set;}
  public string[] AddedLines{get;set;}=Array.Empty<string>();
  public bool ConfirmedApplied{get;set;}
  public string DirIdentity{get;set;}
  public string FileIdentity{get;set;}
  [System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
  public bool UserDrifted{get;set;}
 }

 internal sealed class ZapretTransactionState {
  public string TransactionId{get;set;}
  public string Operation{get;set;} // Apply | Rollback
  public string Phase{get;set;}     // Applying | Applied | Compensating | Partial | RolledBack
  public string ZapretDir{get;set;}
  public string ListsDir{get;set;}
  public string DirIdentity{get;set;}
  public string RestorePolicy{get;set;}="RestoreOnDisconnect";
  public string UpdatedUtc{get;set;}
  public string LastErrorCode{get;set;}
  public List<ZapretFileTxn> Files{get;set;}=new List<ZapretFileTxn>();
  public List<ZapretFileBackup> PreSnapshot{get;set;}
 }

 internal sealed class ZapretFileTxn {
  public string Path{get;set;}
  public string DirIdentity{get;set;}
  public string FileIdentity{get;set;}
  public bool Existed{get;set;}
  public string PreimageSha256{get;set;}
  public string OriginalContent{get;set;}
  public bool OriginalHasBom{get;set;}
  public string PostimageSha256{get;set;}
  public string[] AddedLines{get;set;}=Array.Empty<string>();
  public string State{get;set;} // Planned | Writing | Verified | Compensated | PartialUnknown | DriftRetained | RolledBack
 }

 internal sealed class ZapretTxnResult {
  public bool Ok;
  public string Code="CONFLICT_RESOLVED";
  public string Detail;
  public int AppliedCount;
  public bool Compensated;
  public bool RecoverablePartial;
 }

 internal sealed class ZapretMachineVerification {
  public bool Ok;
  public string Code;
  public string Detail;
  public string InstallDir;
  public string ExePath;
  public string ListsDir;
 }

 public static class ConflictResolver {
  internal static string UserBackupPath=>Path.Combine(AppPaths.SafeLocalAppData(),AppIdentity.StorageName,"conflict-user-backup.json");
  internal static string MachineZapretBackupPath=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),AppIdentity.StorageName,"zapret-backup.json");
  internal static string MachineZapretBackupPathIn(string machineRoot)=>Path.Combine(string.IsNullOrWhiteSpace(machineRoot)?Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),AppIdentity.StorageName):machineRoot,"zapret-backup.json");

  static bool IsEn=>L.En;
  static string T(string ru,string en)=>IsEn?en:ru;

  public static ConflictScanReport Scan(ConflictScanInput input) {
   if(input==null)throw new ArgumentNullException(nameof(input));
   var items=new List<ConflictItem>();

   // 1. Auto-safe stale AGDNS remnants
   if(input.StaleAgdnsRuleNames.Length>0){
    items.Add(new ConflictItem{
     Id="nrpt-stale-agdns",Layer=ConflictLayer.Nrpt,Severity=ConflictSeverity.AutoSafe,Source="AgDnsStale",
     Title=T("Устаревшие правила AGDNS ("+input.StaleAgdnsRuleNames.Length+")","Stale AGDNS rules ("+input.StaleAgdnsRuleNames.Length+")"),
     Detail=T("Оставшиеся правила прошлого запуска безопасно удалятся автоматически.","Leftover rules from an earlier run can be safely removed automatically."),
     CanAutoResolve=true,RequiresConsent=false
    });
   }

   // 2. Active/leftover NRPT conflicts
   var gpo=input.NrptConflicts.Where(r=>r.Kind=="GpoPolicy").ToArray();
   if(gpo.Length>0){
    var gpoTargets=gpo.Select(g=>g.Namespace).Where(x=>!string.IsNullOrEmpty(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    items.Add(new ConflictItem{
     Id="nrpt-gpo",Layer=ConflictLayer.Nrpt,Severity=ConflictSeverity.HardPolicy,Source="GroupPolicy",
     Title=T("Политика Windows (NRPT GPO)","Windows Group Policy (NRPT)"),
     Detail=string.Join(", ",gpoTargets),
     ActionHint=T("Обратитесь к администратору групповой политики Windows.","Contact the Windows Group Policy administrator."),
     SuggestAltHosts=false,
     AffectedTargets=gpoTargets
    });
   }

   var nonGpo=input.NrptConflicts.Where(r=>r.Kind!="GpoPolicy"&&r.Kind!="OwnedRuleDrifted").ToArray();
   if(nonGpo.Length>0){
    bool hasAgUnlocker=nonGpo.Any(r=>r.Source=="AgUnlockerMarker"||(r.Comment??"").Contains("AG_UNLOCKER",StringComparison.OrdinalIgnoreCase));
    string owner=hasAgUnlocker?(input.AgDnsProcessRunning?T("AG Unlocker (активен ag_dns.exe)","AG Unlocker (active ag_dns.exe)"):T("Оставшиеся правила AG Unlocker","Leftover AG Unlocker rules")):T("Стороннее правило NRPT","Third-party NRPT rule");
    var affected=nonGpo.Select(r=>r.Namespace).Where(x=>!string.IsNullOrEmpty(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    string ns=string.Join(", ",affected.Take(4));
    bool partialHealthy=input.PartialBridge&&input.ForeignHealth!=null&&input.ForeignHealth.Length>0&&input.ForeignHealth.All(h=>h.Healthy);
    items.Add(new ConflictItem{
     Id=hasAgUnlocker?"nrpt-ag-unlocker":"nrpt-foreign",Layer=ConflictLayer.Nrpt,
     Severity=partialHealthy?ConflictSeverity.Info:ConflictSeverity.Blocking,
     Source=hasAgUnlocker?"AgUnlockerMarker":"ForeignNrpt",
     Title=partialHealthy?(owner+T(" (сосуществует в частичном режиме)"," (coexisting in partial mode)")):owner,
     Detail=ns+(hasAgUnlocker&&input.AgDnsProcessRunning?T(" (перехватывает DNS через 127.0.0.53 / 53129)"," (intercepting DNS via 127.0.0.53 / 53129)"):"")
      +(input.AgDnsLoopbackConnections.Length>0?T("; активные сокеты: "," ; active sockets: ")+string.Join(", ",input.AgDnsLoopbackConnections):""),
     RequiresConsent=true,
     AffectedTargets=affected
    });
   }

   var drifted=input.NrptConflicts.Where(r=>r.Kind=="OwnedRuleDrifted").ToArray();
   if(drifted.Length>0){
    var driftTargets=drifted.Select(d=>d.Namespace).Where(x=>!string.IsNullOrEmpty(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    items.Add(new ConflictItem{
     Id="nrpt-owned-drifted",Layer=ConflictLayer.Nrpt,Severity=ConflictSeverity.Blocking,Source="OwnedRuleDrifted",
     Title=T("Правило AGDNS изменено извне","AGDNS NRPT rule modified externally"),
     Detail=string.Join(", ",driftTargets),
     ActionHint=T("Используйте «Восстановить» или разрешите сброс правила.","Use Restore or allow rule repair."),
     AffectedTargets=driftTargets
    });
   }

   // 3. Hosts conflicts (Engine.ps1 already ignores AGDNS_ALT_HOSTS_BEGIN..END)
   if(input.HostsConflicts.Length>0){
    items.Add(new ConflictItem{
     Id="hosts-conflict",Layer=ConflictLayer.Hosts,Severity=ConflictSeverity.Blocking,Source="Hosts",
     Title=T("Конфликтующие записи в файле hosts","Conflicting hosts file entries"),
     Detail=string.Join(", ",input.HostsConflicts.Take(4)),
     RequiresConsent=true
    });
   }

   // 4. DoH registration conflict
   if(input.DohRegistrationConflict||input.EngineCode=="DOH_REGISTRATION_CONFLICT"){
    items.Add(new ConflictItem{
     Id="doh-conflict",Layer=ConflictLayer.Doh,Severity=ConflictSeverity.Blocking,Source="WindowsDoh",
     Title=T("Чужая DoH-регистрация в Windows","Conflicting Windows DoH server registration"),
     Detail=T("Адрес DNS уже зарегистрирован с другим шаблоном DoH или разрешён fallback на UDP.","Server IP already registered with another DoH template or UDP fallback enabled."),
     RequiresConsent=true
    });
   }

   // 5. Port 53 / ag_dns.exe & 127.65.71.x:443 loopback proxy analysis
   if(input.AgDnsLoopbackListeners!=null&&input.AgDnsLoopbackListeners.Length>0){
    items.Add(new ConflictItem{
     Id="ag-unlocker-loopback",Layer=ConflictLayer.Proxy,
     Severity=ConflictSeverity.Blocking,
     Source="AgUnlocker",
     Title=T("Сторонний процесс AG Unlocker (ag_dns.exe) слушает 127.65.71.x:443","Third-party AG Unlocker (ag_dns.exe) is listening on 127.65.71.x:443"),
     Detail=string.Join(", ",input.AgDnsLoopbackListeners.Take(4)),
     ActionHint=T("Это не процесс AGDNS. Остановите или деактивируйте AG Unlocker (ag_dns.exe), чтобы убрать перехват HTTPS и ошибки 502 / TLS Reset.","This is not AGDNS. Stop or deactivate AG Unlocker (ag_dns.exe) to clear HTTPS interception and 502 / TLS Reset errors."),
     RequiresConsent=false
    });
   }
   if(input.Port53Holders.Length>0){
    bool agDnsOn53=input.Port53Holders.Any(h=>(h.Process??"").Contains("ag_dns",StringComparison.OrdinalIgnoreCase));
    items.Add(new ConflictItem{
     Id=agDnsOn53?"port53-agdns":"port53-info",Layer=ConflictLayer.Port53,
     Severity=ConflictSeverity.Info,
     Source=agDnsOn53?"AgUnlocker":"LocalPort53",
     Title=agDnsOn53?T("Порт 53 занят AG Unlocker (ag_dns.exe)","Port 53 held by AG Unlocker (ag_dns.exe)"):T("Порт 53 занят локальной службой (не мешает DoH)","Port 53 held by local service (does not block DoH)"),
     Detail=LocalPort53.Describe(input.Port53Holders),
     RequiresConsent=false
    });
   }

   // 6. Windows Firewall
   if(input.FirewallBlockRules.Length>0){
    string detail=string.Join(", ",input.FirewallBlockRules.Select(r=>string.IsNullOrEmpty(r.DisplayName)?r.Name:r.DisplayName).Take(3));
    items.Add(new ConflictItem{
     Id="firewall-explicit-block",Layer=ConflictLayer.Firewall,Severity=ConflictSeverity.HardPolicy,Source="WindowsFirewall",
     Title=T("Явная блокировка в Windows Firewall","Explicit Windows Firewall outbound block"),
     Detail=detail,
     ActionHint=T("Явное правило Block имеет приоритет над Allow; AGDNS не отключает правила безопасности. Разрешите DoH (порт 443) в брандмауэре Windows вручную.","An explicit Block rule overrides Allow rules; AGDNS does not disable security rules. Allow DoH (port 443) in Windows Firewall manually."),
     RequiresConsent=false
    });
   }else if(input.FirewallDefaultOutboundBlock){
    items.Add(new ConflictItem{
     Id="firewall-outbound-block",Layer=ConflictLayer.Firewall,Severity=ConflictSeverity.Blocking,Source="WindowsFirewall",
     Title=T("Блокировка в Windows Firewall","Windows Firewall outbound block"),
     Detail=T("Активный профиль Windows Firewall блокирует исходящий трафик по умолчанию","Active Windows Firewall profile defaults to Outbound Block"),
     ActionHint=T("Добавить точечные правила Allow для выбранного DoH (порт 443) без отключения защиты Windows.","Add scoped Outbound Allow rules for DoH (port 443) without disabling Windows Firewall."),
     RequiresConsent=true
    });
   }

   // 7. Zapret (winws.exe / zapret service)
   if(input.Zapret!=null&&(input.Zapret.ActiveProcess||input.Zapret.ServiceRunning)){
    bool needsExcl=input.Zapret.HasExclusionConflict;
    items.Add(new ConflictItem{
     Id=needsExcl?"zapret-no-exclusion":"zapret-compatible",Layer=ConflictLayer.Zapret,
     Severity=needsExcl?ConflictSeverity.Blocking:ConflictSeverity.Info,
     Source="Zapret",
     Title=needsExcl?T("Zapret (winws) может вмешиваться в DoH/HTTPS","Zapret (winws) may interfere with DoH/HTTPS"):T("Zapret активен с исключениями для моста","Zapret active with bridge exclusions"),
     Detail=needsExcl?T("Не хватает исключений: ","Missing exclusions: ")+string.Join(", ",input.Zapret.MissingHostExclusions.Concat(input.Zapret.MissingIpExclusions).Take(4)):(input.Zapret.StrategySummary??"list-exclude-user.txt / ipset-exclude-user.txt"),
     RequiresConsent=needsExcl
    });
   }

   // 8. AmneziaVPN & routing
   if(input.Amnezia!=null&&(input.Amnezia.AdapterUp||input.Amnezia.ServiceRunning)){
    bool realVpnProblem=input.Amnezia.StrictKillSwitch||input.EngineCode=="VPN_DNS_BLOCKED"||(input.PlainDnsMode&&input.Amnezia.AdapterUp);
    if(realVpnProblem){
     items.Add(new ConflictItem{
      Id=input.Amnezia.StrictKillSwitch?"amnezia-killswitch":"amnezia-dns-block",Layer=ConflictLayer.Vpn,
      Severity=input.Amnezia.StrictKillSwitch?ConflictSeverity.HardPolicy:ConflictSeverity.Blocking,
      Source="AmneziaVPN",
      Title=input.Amnezia.StrictKillSwitch?T("AmneziaVPN Kill Switch ограничивает трафик","AmneziaVPN Kill Switch restricts non-tunnel traffic"):T("AmneziaVPN блокирует порт 53 или перехватывает DNS","AmneziaVPN blocks port 53 or intercepts DNS"),
      Detail=string.Join("; ",new[]{input.Amnezia.AdapterNames.Length>0?string.Join(", ",input.Amnezia.AdapterNames):null,input.Amnezia.SplitTunnelEnabled?T("Split tunneling включён","Split tunneling enabled"):null}.Where(s=>!string.IsNullOrEmpty(s))),
      ActionHint=T("Включите DoH (443) или запасной режим hosts (без отключения kill switch).","Use DoH (443) or Scoped Alternative hosts mode (kill switch stays enabled)."),
      SuggestAltHosts=true
     });
     }else{
     items.Add(new ConflictItem{
      Id="amnezia-info",Layer=ConflictLayer.Vpn,Severity=ConflictSeverity.Info,Source="AmneziaVPN",
      Title=T("AmneziaVPN активен (без жёсткого kill switch)","AmneziaVPN active (no strict kill switch)"),
      Detail=string.Join(", ",input.Amnezia.AdapterNames)
     });
    }
   }

   if(input.OtherVpnAdapters!=null&&input.OtherVpnAdapters.Length>0){
    bool vpnBlocked=input.EngineCode=="VPN_DNS_BLOCKED"||input.PlainDnsMode;
    items.Add(new ConflictItem{
     Id="vpn-other-active",Layer=ConflictLayer.Vpn,
     Severity=vpnBlocked?ConflictSeverity.Blocking:ConflictSeverity.Info,
     Source="VpnAdapter",
     Title=vpnBlocked?T("Активный VPN/TUN может перехватывать DNS","Active VPN/TUN adapter may intercept DNS"):T("Обнаружен активный VPN/TUN-адаптер","Active VPN/TUN adapter detected"),
     Detail=string.Join(", ",input.OtherVpnAdapters.Take(4)),
     ActionHint=vpnBlocked?T("Проверьте split-tunneling, fake-IP (198.18.0.0/15) и системный DNS в настройках VPN-клиента.","Check split-tunneling, fake-IP (198.18.0.0/15), and system DNS settings in your VPN client."):null,
     SuggestAltHosts=vpnBlocked
    });
   }

   // 9. Proxy & IDE settings
   if(input.Proxy!=null){
    if(input.Proxy.HasDeadLocalProxy){
     items.Add(new ConflictItem{
      Id="proxy-dead-local",Layer=ConflictLayer.Proxy,Severity=ConflictSeverity.Blocking,Source="SystemProxy",
      Title=T("Неработающий локальный системный прокси","Unreachable local system proxy"),
      Detail=input.Proxy.ProxyServer+T(" не отвечает"," is unreachable"),
      RequiresConsent=true
     });
    }else if(input.Proxy.WinInetEnabled&&!string.IsNullOrEmpty(input.Proxy.ProxyServer)){
     items.Add(new ConflictItem{
      Id="proxy-active-info",Layer=ConflictLayer.Proxy,Severity=ConflictSeverity.Info,Source="SystemProxy",
      Title=T("Активен системный прокси","System proxy is active"),
      Detail=input.Proxy.ProxyServer
     });
    }
    if(!string.IsNullOrWhiteSpace(input.Proxy.AutoConfigUrl)){
     items.Add(new ConflictItem{
      Id="proxy-pac-info",Layer=ConflictLayer.Proxy,Severity=ConflictSeverity.Info,Source="SystemProxy",
      Title=T("Настроен PAC-скрипт прокси (AutoConfigURL)","Proxy PAC script configured (AutoConfigURL)"),
      Detail=input.Proxy.AutoConfigUrl
     });
    }
    if(!string.IsNullOrWhiteSpace(input.Proxy.WinHttpProxy)){
     items.Add(new ConflictItem{
      Id="proxy-winhttp-info",Layer=ConflictLayer.Proxy,Severity=ConflictSeverity.Info,Source="WinHttpProxy",
      Title=T("Настроен системный WinHTTP-прокси","System WinHTTP proxy is configured"),
      Detail=input.Proxy.WinHttpProxy
     });
    }
    if(input.Proxy.EnvVars!=null&&input.Proxy.EnvVars.Length>0){
     items.Add(new ConflictItem{
      Id="proxy-env-info",Layer=ConflictLayer.Proxy,Severity=ConflictSeverity.Info,Source="EnvProxy",
      Title=T("Заданы переменные окружения прокси","Proxy environment variables detected"),
      Detail=string.Join(", ",input.Proxy.EnvVars.Take(4))
     });
    }
    if(input.Proxy.IdeOverrides.Length>0){
     bool deadIde=input.Proxy.IdeOverridesProbed
      ?input.Proxy.DeadIdeOverrides.Length>0
      :input.Proxy.IdeOverrides.Any(o=>o.Contains("127.0.0.1")||o.Contains("localhost")||o.Contains("::1"));
     items.Add(new ConflictItem{
      Id="proxy-ide-override",Layer=ConflictLayer.Proxy,
      Severity=deadIde?ConflictSeverity.Blocking:ConflictSeverity.Info,
      Source="IdeSettings",
      Title=deadIde?T("Неработающий локальный прокси/URL в настройках Antigravity","Unreachable localhost proxy/URL override in Antigravity settings"):T("Настройки прокси в Antigravity","Proxy settings in Antigravity"),
      Detail=string.Join("; ",(deadIde&&input.Proxy.DeadIdeOverrides.Length>0?input.Proxy.DeadIdeOverrides:input.Proxy.IdeOverrides).Take(3)),
      RequiresConsent=deadIde
     });
    }
   }

   return new ConflictScanReport{Input=input,Items=items.ToArray()};
  }

  public static ConflictResolutionPlan DefaultPlan(ConflictScanReport report) {
   bool resolveNrpt=report.Items.Any(i=>i.Layer==ConflictLayer.Nrpt&&i.RequiresConsent&&i.Severity!=ConflictSeverity.Info);
   bool cleanDeadProxy=report.Input?.Proxy?.HasDeadLocalProxy??false;
   bool cleanIdeProxy=(report.Input?.Proxy!=null&&(report.Input.Proxy.IdeOverridesProbed?report.Input.Proxy.DeadIdeOverrides.Length>0:report.Input.Proxy.IdeOverrides.Any(o=>o.Contains("127.0.0.1")||o.Contains("localhost")||o.Contains("::1"))));
   bool onlyDeadAgUnlockerLeftover=
    resolveNrpt&&!report.CanResolveHosts&&!report.CanResolveDoh&&!report.CanResolveFirewall&&!report.CanResolveZapret&&!report.HasGpoBlock&&
    !(report.Input?.AgDnsProcessRunning??false)&&
    (report.Input?.AgDnsLoopbackListeners==null||report.Input.AgDnsLoopbackListeners.Length==0)&&
    report.Input?.NrptConflicts!=null&&report.Input.NrptConflicts.Length>0&&
    report.Input.NrptConflicts.All(r=>r.Source=="AgUnlockerMarker"||(r.Comment??"").Contains("AG_UNLOCKER",StringComparison.OrdinalIgnoreCase));
   bool onlyDeadLocalProxy=!resolveNrpt&&!report.CanResolveHosts&&!report.CanResolveDoh&&!report.CanResolveFirewall&&!report.CanResolveZapret&&!report.HasGpoBlock&&(cleanDeadProxy||cleanIdeProxy);
   var plan=new ConflictResolutionPlan{
    ResolveStale=report.CanResolveStale,
    ResolveNrpt=resolveNrpt,
    ResolveHosts=report.CanResolveHosts,
    ResolveDoh=report.CanResolveDoh,
    ResolveFirewall=report.CanResolveFirewall,
    ResolveZapret=report.CanResolveZapret,
    CleanDeadProxy=cleanDeadProxy,
    CleanIdeProxy=cleanIdeProxy,
    EnableAltHosts=false,
    PermanentCleanup=onlyDeadAgUnlockerLeftover||onlyDeadLocalProxy
   };
   return plan;
  }

  public static async Task<ConflictScanReport> ScanLiveAsync(string statusJson,string[] servers,string template,string[] targets,bool plainMode,CancellationToken ct) {
   var input=new ConflictScanInput{
    PlainDnsMode=plainMode,
    Servers=servers??Program.Servers,
    Template=string.IsNullOrWhiteSpace(template)?Program.DefaultTemplate:template,
    Targets=(targets!=null&&targets.Length>0)?targets:Program.Targets,
    HasUserBackup=HasUserBackup()
   };
   ParseEngineStatus(input,statusJson);
   await Task.Run(async ()=>{
    ct.ThrowIfCancellationRequested();
    try{input.Port53Holders=LocalPort53.Find(53,out _);}catch{}
    input.AgDnsProcessRunning=HasRunningProcess("ag_dns")||HasRunningProcess("ag_unlocker");
    input.AgDnsLoopbackListeners=FindAgDnsLoopbackListeners();
    if(input.AgDnsProcessRunning||input.AgDnsLoopbackListeners.Length>0){
     input.AgDnsLoopbackConnections=FindLoopbackConnectionsToPorts(new[]{53,443,53129,53130});
    }
    input.ProviderRoutes=Interference.Routes(input.Servers,EvidenceContext.BestInterfaceFor);
    ReadFirewallState(input);
   var zapretIps=new List<string>(input.Servers??Array.Empty<string>());
   if(input.BridgeActive||input.AltHostsActive){
    foreach(string probeHost in ProfileCatalog.BuiltIn.Targets.Append("cloudcode-pa.googleapis.com").Distinct(StringComparer.OrdinalIgnoreCase)){
     ct.ThrowIfCancellationRequested();
     try{
      using var dnsCts=CancellationTokenSource.CreateLinkedTokenSource(ct);
      dnsCts.CancelAfter(TimeSpan.FromSeconds(2));
      var addrs=await Dns.GetHostAddressesAsync(probeHost,dnsCts.Token).ConfigureAwait(false);
      foreach(var addr in addrs){
       if(addr.AddressFamily!=AddressFamily.InterNetwork)continue;
       string ip=addr.ToString();
       if(AddressPolicy.ProtectedDestination(ip)&&!Wire.IsDirectGoogleIpv4(ip)&&!zapretIps.Contains(ip,StringComparer.Ordinal))zapretIps.Add(ip);
      }
     }catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}catch{}
    }
   }
   input.Zapret=InspectZapret(zapretIps.ToArray(),input.Template,input.Targets);
    input.Amnezia=InspectAmnezia();
    input.OtherVpnAdapters=InspectOtherVpns(input.Amnezia);
   },ct).ConfigureAwait(false);
   input.Proxy=await InspectProxyAsync(ct).ConfigureAwait(false);
   if((input.SkippedTargets.Length>0||input.NarrowerForeignTargets.Length>0)&&input.ForeignHealth.Length==0){
    input.ForeignHealth=await ProbeForeignTargetsAsync(input.SkippedTargets.Concat(input.NarrowerForeignTargets),ct).ConfigureAwait(false);
   }
   return Scan(input);
  }

  internal static readonly HashSet<string> ExtraDiagnosticForeignHosts=new HashSet<string>(StringComparer.OrdinalIgnoreCase){
   "cloudcode-pa.googleapis.com","aicode.googleapis.com","antigravity-pa.googleapis.com","antigravity.googleapis.com","antigravity-unleash.goog","antigravity.google"
  };

  static async Task<ForeignTargetHealthRecord[]> ProbeForeignTargetsAsync(IEnumerable<string> targets,CancellationToken ct) {
   var list=new List<ForeignTargetHealthRecord>();
   var hosts=targets.Select(t=>(t??"").Trim().TrimStart('.')).Where(h=>!string.IsNullOrEmpty(h)&&(Program.Hosts.Contains(h)||ExtraDiagnosticForeignHosts.Contains(h))).Distinct(StringComparer.OrdinalIgnoreCase).Take(8).ToArray();
   if(hosts.Length==0)return list.ToArray();
   using var _=NetworkLifetime.OpenSession();
   foreach(string h in hosts){
    ct.ThrowIfCancellationRequested();
    try{
     object res=await Wire.SystemQueryAsync(h,1,ct).ConfigureAwait(false);
     string[] addrs=Array.Empty<string>();
     if(res is JsonElement je&&je.TryGetProperty("Addresses",out var ae)&&ae.ValueKind==JsonValueKind.Array){
      addrs=ae.EnumerateArray().Select(x=>x.GetString()).Where(s=>!string.IsNullOrEmpty(s)).ToArray();
     }
     bool anyBogus=addrs.Any(a=>AnswerSanity.IsBogus(a));
     bool ok=addrs.Length>0&&!anyBogus;
     list.Add(new ForeignTargetHealthRecord{Target=h,Healthy=ok,Detail=ok?string.Join(", ",addrs.Take(2)):(addrs.Length==0?"no A record":"bogus/loopback: "+string.Join(", ",addrs.Take(2)))});
    }catch(OperationCanceledException) when(ct.IsCancellationRequested){throw;}
    catch(Exception ex){list.Add(new ForeignTargetHealthRecord{Target=h,Healthy=false,Detail=ex.Message});}
   }
   return list.ToArray();
  }

  internal static void ParseEngineStatus(ConflictScanInput input,string statusJson) {
   if(string.IsNullOrWhiteSpace(statusJson))return;
   try{
    using var doc=JsonDocument.Parse(statusJson);
    var root=doc.RootElement;
    if(root.ValueKind!=JsonValueKind.Object)return;
    if(root.TryGetProperty("Status",out var nested)&&nested.ValueKind==JsonValueKind.Object)root=nested;
    input.EngineCode=Str(root,"Code");
    input.JournalPhase=Str(root,"JournalPhase");
    input.BridgeActive=Bool(root,"Active");
    input.PartialBridge=Bool(root,"Partial");
    input.CanPartialActivate=Bool(root,"CanPartialActivate");
    input.UpgradeAvailable=Bool(root,"UpgradeAvailable");
    input.AltHostsActive=Bool(root,"AltHostsActive");
    input.HasConflictBackup=Bool(root,"HasConflictBackup");
    input.DohRegistrationConflict=input.EngineCode=="DOH_REGISTRATION_CONFLICT";
    input.AppliedTargets=StrArray(root,"AppliedTargets");
    input.SkippedTargets=StrArray(root,"SkippedTargets");
    input.NarrowerForeignTargets=StrArray(root,"NarrowerForeignTargets");
    if(root.TryGetProperty("ForeignHealth",out var fh)&&fh.ValueKind==JsonValueKind.Array){
     var fhList=new List<ForeignTargetHealthRecord>();
     foreach(var f in fh.EnumerateArray()){
      if(f.ValueKind!=JsonValueKind.Object)continue;
      string host=Str(f,"Host")??Str(f,"Target");
      string fhSt=Str(f,"Status")??"";
      if(!string.IsNullOrEmpty(host))fhList.Add(new ForeignTargetHealthRecord{Target=host,Healthy=fhSt=="Public",Detail=fhSt});
     }
     input.ForeignHealth=fhList.ToArray();
    }
    if(root.TryGetProperty("Conflicts",out var cf)&&cf.ValueKind==JsonValueKind.Array){
     var list=new List<NrptConflictRecord>();
     foreach(var c in cf.EnumerateArray()){
      if(c.ValueKind!=JsonValueKind.Object)continue;
      string ns=c.TryGetProperty("Namespace",out var nsv)?(nsv.ValueKind==JsonValueKind.Array?string.Join(",",nsv.EnumerateArray().Select(x=>x.GetString())):nsv.GetString()):"";
      string srv=c.TryGetProperty("NameServers",out var sv)?(sv.ValueKind==JsonValueKind.Array?string.Join(",",sv.EnumerateArray().Select(x=>x.GetString())):sv.GetString()):"";
      list.Add(new NrptConflictRecord{Name=Str(c,"Name"),Namespace=ns,NameServers=srv,DisplayName=Str(c,"DisplayName"),Comment=Str(c,"Comment"),Kind=Str(c,"Kind"),Source=Str(c,"Source")});
     }
     input.NrptConflicts=list.ToArray();
    }
    if(root.TryGetProperty("StaleAgdnsRules",out var st)&&st.ValueKind==JsonValueKind.Array){
     input.StaleAgdnsRuleNames=st.EnumerateArray().Select(s=>s.ValueKind==JsonValueKind.Object?Str(s,"Name"):s.GetString()).Where(s=>!string.IsNullOrEmpty(s)).ToArray();
    }
    if(root.TryGetProperty("HostsConflicts",out var hc)&&hc.ValueKind==JsonValueKind.Array){
     input.HostsConflicts=hc.EnumerateArray().Select(h=>h.ValueKind==JsonValueKind.Object?(Str(h,"Host")??Str(h,"Target")):h.GetString()).Where(s=>!string.IsNullOrEmpty(s)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }
   }catch{}
  }

  [ComImport,Guid("E2B3C97F-6AE1-41AC-817A-F6F92166D7DD")]
  sealed class NetFwPolicy2Com {}
  [ComImport,Guid("98325047-C671-4174-8D81-DEFCD3F03186"),InterfaceType(ComInterfaceType.InterfaceIsDual)]
  interface INetFwPolicy2 {
   int CurrentProfileTypes { get; }
   bool get_FirewallEnabled(int profileType);
   void put_FirewallEnabled(int profileType,bool enabled);
   object get_ExcludedInterfaces(int profileType);
   void put_ExcludedInterfaces(int profileType,object interfaces);
   bool get_BlockAllInboundTraffic(int profileType);
   void put_BlockAllInboundTraffic(int profileType,bool block);
   bool get_NotificationsDisabled(int profileType);
   void put_NotificationsDisabled(int profileType,bool disabled);
   bool get_UnicastResponsesToMulticastBroadcastDisabled(int profileType);
   void put_UnicastResponsesToMulticastBroadcastDisabled(int profileType,bool disabled);
   INetFwRules Rules { [return: MarshalAs(UnmanagedType.Interface)] get; }
   object ServiceRestriction { [return: MarshalAs(UnmanagedType.Interface)] get; }
   void EnableRuleGroup(int profileTypesBitmask,string group,bool enable);
   bool IsRuleGroupEnabled(int profileTypesBitmask,string group);
   void RestoreLocalFirewallDefaults();
   int get_DefaultInboundAction(int profileType);
   void put_DefaultInboundAction(int profileType,int action);
   int get_DefaultOutboundAction(int profileType);
   void put_DefaultOutboundAction(int profileType,int action);
  }
  [ComImport,Guid("9C4C6277-5027-441E-AFAE-CA1F542DA009"),InterfaceType(ComInterfaceType.InterfaceIsDual)]
  interface INetFwRules {
   int Count { get; }
   void Add([MarshalAs(UnmanagedType.Interface)] INetFwRule rule);
   void Remove(string name);
   [return: MarshalAs(UnmanagedType.Interface)] INetFwRule Item(string name);
   [DispId(-4)][return: MarshalAs(UnmanagedType.IUnknown)] object GetNewEnum();
  }
  [ComImport,Guid("00020404-0000-0000-C000-000000000046"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IEnumVariantRaw {
   [PreserveSig] int Next(int celt,[Out,MarshalAs(UnmanagedType.LPArray,SizeParamIndex=0)] object[] rgVar,out int pceltFetched);
  }
  [ComImport,Guid("AF230D27-BABA-4E42-ACED-F524F22CFCE2"),InterfaceType(ComInterfaceType.InterfaceIsDual)]
  interface INetFwRule {
   string Name { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string Description { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string ApplicationName { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string serviceName { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   int Protocol { get; set; }
   string LocalPorts { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string RemotePorts { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string LocalAddresses { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string RemoteAddresses { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string IcmpTypesAndCodes { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   int Direction { get; set; }
   object Interfaces { get; set; }
   string InterfaceTypes { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   bool Enabled { [return: MarshalAs(UnmanagedType.VariantBool)] get; [param: MarshalAs(UnmanagedType.VariantBool)] set; }
   string Grouping { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   int Profiles { get; set; }
   bool EdgeTraversal { [return: MarshalAs(UnmanagedType.VariantBool)] get; [param: MarshalAs(UnmanagedType.VariantBool)] set; }
   int Action { get; set; }
  }
  [ComImport,Guid("B21563FF-D696-4222-AB46-4E89B73AB34A"),InterfaceType(ComInterfaceType.InterfaceIsDual)]
  interface INetFwRule3 {
   string Name { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string Description { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string ApplicationName { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string serviceName { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   int Protocol { get; set; }
   string LocalPorts { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string RemotePorts { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string LocalAddresses { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string RemoteAddresses { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string IcmpTypesAndCodes { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   int Direction { get; set; }
   object Interfaces { get; set; }
   string InterfaceTypes { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   bool Enabled { [return: MarshalAs(UnmanagedType.VariantBool)] get; [param: MarshalAs(UnmanagedType.VariantBool)] set; }
   string Grouping { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   int Profiles { get; set; }
   bool EdgeTraversal { [return: MarshalAs(UnmanagedType.VariantBool)] get; [param: MarshalAs(UnmanagedType.VariantBool)] set; }
   int Action { get; set; }
   int EdgeTraversalOptions { get; set; }
   string LocalAppPackageId { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string LocalUserOwner { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
   string LocalUserAuthorizedList { [return: MarshalAs(UnmanagedType.BStr)] get; set; }
  }

  static void ReadFirewallState(ConflictScanInput input) {
   INetFwPolicy2 fw=null;INetFwRules rules=null;IEnumVariantRaw enumerator=null;
   try{
    fw=(INetFwPolicy2)(object)new NetFwPolicy2Com();
    int activeTypes=fw.CurrentProfileTypes;
    if((activeTypes&1)!=0&&fw.get_DefaultOutboundAction(1)==0)input.FirewallDefaultOutboundBlock=true;
    if((activeTypes&2)!=0&&fw.get_DefaultOutboundAction(2)==0)input.FirewallDefaultOutboundBlock=true;
    if((activeTypes&4)!=0&&fw.get_DefaultOutboundAction(4)==0)input.FirewallDefaultOutboundBlock=true;
    var blocks=new List<FirewallBlockRecord>();
    string exeLow=(Environment.ProcessPath??"").ToLowerInvariant();
    string currentSid=null;try{currentSid=System.Security.Principal.WindowsIdentity.GetCurrent()?.User?.Value;}catch{}
    rules=fw.Rules;
    enumerator=(IEnumVariantRaw)rules.GetNewEnum();
    var batch=new object[32];
    int fetched;
    while(enumerator.Next(batch.Length,batch,out fetched)>=0&&fetched>0){
     for(int i=0;i<fetched;i++){
      object rawRule=batch[i];batch[i]=null;
      if(rawRule==null)continue;
      try{
       var rule=(INetFwRule)rawRule;
       if(!rule.Enabled)continue;
       if(rule.Direction!=2)continue; // NET_FW_RULE_DIR_OUT = 2
       if(rule.Action!=0)continue;    // NET_FW_ACTION_BLOCK = 0
       int rProfiles=rule.Profiles;
       if(activeTypes!=0&&rProfiles!=0&&(rProfiles&activeTypes)==0)continue;
       int proto=rule.Protocol;
       if(proto!=6&&proto!=17&&proto!=256)continue;
       var rule3=rawRule as INetFwRule3;
       string pkg=null;try{pkg=rule3?.LocalAppPackageId;}catch{}
       if(!string.IsNullOrEmpty(pkg))continue; // AppContainer/UWP rules never apply to desktop binaries
       string owner=null;try{owner=rule3?.LocalUserOwner;}catch{}
       if(!string.IsNullOrEmpty(owner)&&!string.IsNullOrEmpty(currentSid)&&!owner.Equals(currentSid,StringComparison.OrdinalIgnoreCase))continue;
       string authUsers=null;try{authUsers=rule3?.LocalUserAuthorizedList;}catch{}
       if(IsRuleScopedToOtherLocalUser(authUsers,currentSid))continue;
       string svc=null;try{svc=rule.serviceName;}catch{}
       if(!string.IsNullOrEmpty(svc)&&!svc.Equals("*",StringComparison.OrdinalIgnoreCase)&&!svc.Equals("Dnscache",StringComparison.OrdinalIgnoreCase))continue;
       string raddr="*";try{raddr=rule.RemoteAddresses??"*";}catch{}
       if(IsLoopbackOnlyAddressSpec(raddr))continue;
       string rawApp=rule.ApplicationName??"";
       string app=Environment.ExpandEnvironmentVariables(rawApp).ToLowerInvariant();
       string rports=rule.RemotePorts??"";
       int dohPort=443;
       if(!string.IsNullOrWhiteSpace(input.Template)&&Uri.TryCreate(input.Template,UriKind.Absolute,out var tu)&&tu.Port>0&&tu.Port<=65535)dohPort=tu.Port;
       if(MatchesFirewallBlockRule(proto,rports,raddr,app,exeLow,input.PlainDnsMode,dohPort,input.Servers)){
        string rname=rule.Name;
        blocks.Add(new FirewallBlockRecord{Name=rname,DisplayName=rname,Program=app,Protocol=proto.ToString(),RemotePort=rports});
       }
      }catch{}
      finally{try{if(Marshal.IsComObject(rawRule))Marshal.FinalReleaseComObject(rawRule);}catch{}}
     }
    }
    input.FirewallBlockRules=blocks.ToArray();
   }catch{}
   finally{
    try{if(enumerator!=null&&Marshal.IsComObject(enumerator))Marshal.FinalReleaseComObject(enumerator);}catch{}
    try{if(rules!=null&&Marshal.IsComObject(rules))Marshal.FinalReleaseComObject(rules);}catch{}
    try{if(fw!=null&&Marshal.IsComObject(fw))Marshal.FinalReleaseComObject(fw);}catch{}
   }
  }
  // DoH uses HTTPS over TCP/443 (never UDP/443 QUIC); a UDP-only 443 QUIC block must not raise FIREWALL_BLOCKED.
  internal static bool MatchesFirewallBlockRule(int proto,string rports,string raddr,string app,string exeLow,bool plainDnsMode,int dohPort,string[] servers) {
   if(proto!=6&&proto!=17&&proto!=256)return false;
   bool tcpOrAny=proto==6||proto==256;
   bool matchApp=string.IsNullOrEmpty(app)||app==exeLow||app.Contains("svchost.exe")||app.Contains("antigravity")||app.Contains("language_server");
   bool matchDoh=tcpOrAny&&(PortMatches(rports,dohPort)||(dohPort!=443&&PortMatches(rports,443)));
   bool match53=PortMatches(rports,53);
   bool matchPort=plainDnsMode?(match53||matchDoh):matchDoh;
   return matchApp&&matchPort&&AddressesOverlapServers(raddr,servers);
  }
  internal static bool IsRuleScopedToOtherLocalUser(string authorizedUsersSddl,string currentSid){
   if(string.IsNullOrWhiteSpace(authorizedUsersSddl)||authorizedUsersSddl=="*"||authorizedUsersSddl.Equals("Any",StringComparison.OrdinalIgnoreCase))return false;
   if(string.IsNullOrWhiteSpace(currentSid))return false;
   // SDDL format e.g. O:LSD:(A;;CC;;;S-1-5-21-...) — applies to current user only if currentSid or a universal well-known SID is listed.
   if(authorizedUsersSddl.IndexOf(currentSid,StringComparison.OrdinalIgnoreCase)>=0)return false;
   if(Regex.IsMatch(authorizedUsersSddl,@";;;(?:WD|AU|BU|BA|SY)\b",RegexOptions.IgnoreCase))return false;
   return Regex.IsMatch(authorizedUsersSddl,@"S-1-5-\d+",RegexOptions.IgnoreCase);
  }
  static bool PortMatches(string spec,int target){
   if(string.IsNullOrWhiteSpace(spec)||spec=="*")return true;
   foreach(string part in spec.Split(new[]{','},StringSplitOptions.RemoveEmptyEntries)){
    string s=part.Trim();
    if(int.TryParse(s,out int p)&&p==target)return true;
    int dash=s.IndexOf('-');
    if(dash>0&&int.TryParse(s.Substring(0,dash),out int lo)&&int.TryParse(s.Substring(dash+1),out int hi)&&target>=lo&&target<=hi)return true;
   }
   return false;
  }
  static bool IsLoopbackOnlyAddressSpec(string raddr){
   if(string.IsNullOrWhiteSpace(raddr)||raddr=="*")return false;
   var parts=raddr.Split(new[]{','},StringSplitOptions.RemoveEmptyEntries);
   return parts.Length>0&&parts.All(p=>{string s=p.Trim();return s.StartsWith("127.",StringComparison.Ordinal)||s=="::1"||s.StartsWith("::1/",StringComparison.Ordinal)||s.StartsWith("fe80:",StringComparison.OrdinalIgnoreCase)||s.StartsWith("169.254.",StringComparison.Ordinal);});
  }
  internal static bool AddressesOverlapServers(string raddr,string[] servers){
   if(string.IsNullOrWhiteSpace(raddr)||raddr=="*"||servers==null||servers.Length==0)return true;
   var parts=raddr.Split(new[]{','},StringSplitOptions.RemoveEmptyEntries).Select(x=>x.Trim()).ToArray();
   if(parts.Any(p=>p=="*"||p=="0.0.0.0/0.0.0.0"||p=="0.0.0.0/0"||p=="::/0"))return true;
   foreach(string srv in servers){
    if(!IPAddress.TryParse(srv,out var srvIp))continue;
    foreach(string p in parts){
     if(IpSpecMatches(p,srvIp))return true;
    }
   }
   return false;
  }
  static bool IpSpecMatches(string spec,IPAddress target){
   if(string.IsNullOrWhiteSpace(spec))return false;
   int slash=spec.IndexOf('/');
   if(slash>0){
    if(!IPAddress.TryParse(spec.Substring(0,slash),out var net)||net.AddressFamily!=target.AddressFamily)return false;
    string maskPart=spec.Substring(slash+1);
    byte[] tb=target.GetAddressBytes(),nb=net.GetAddressBytes();
    if(int.TryParse(maskPart,out int prefix)){
     int bits=tb.Length*8;if(prefix<0||prefix>bits)return false;
     int full=prefix/8,rem=prefix%8;
     for(int i=0;i<full;i++)if(tb[i]!=nb[i])return false;
     if(rem>0){byte m=(byte)(0xFF<<(8-rem));if((tb[full]&m)!=(nb[full]&m))return false;}
     return true;
    }
    if(IPAddress.TryParse(maskPart,out var maskIp)&&maskIp.AddressFamily==target.AddressFamily){
     byte[] mb=maskIp.GetAddressBytes();
     for(int i=0;i<tb.Length;i++)if((tb[i]&mb[i])!=(nb[i]&mb[i]))return false;
     return true;
    }
    return false;
   }
   int dash=spec.IndexOf('-');
   if(dash>0){
    if(!IPAddress.TryParse(spec.Substring(0,dash),out var lo)||!IPAddress.TryParse(spec.Substring(dash+1),out var hi))return false;
    if(lo.AddressFamily!=target.AddressFamily||hi.AddressFamily!=target.AddressFamily)return false;
    byte[] tb=target.GetAddressBytes(),lb=lo.GetAddressBytes(),hb=hi.GetAddressBytes();
    int Cmp(byte[] a,byte[] b){for(int i=0;i<a.Length;i++){if(a[i]!=b[i])return a[i].CompareTo(b[i]);}return 0;}
    return Cmp(tb,lb)>=0&&Cmp(tb,hb)<=0;
   }
   return IPAddress.TryParse(spec,out var single)&&single.Equals(target);
  }

  internal static ZapretState InspectZapret(string[] servers,string template,string[] targets,string overrideDir=null) {
   var z=new ZapretState{ActiveProcess=HasRunningProcess("winws")||HasRunningProcess("winws2")};
   string imgPath=null;
   try{
    using var svcKey=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\zapret");
    if(svcKey!=null){z.ServiceInstalled=true;imgPath=svcKey.GetValue("ImagePath") as string;}
   }catch{}
   z.ServiceRunning=z.ServiceInstalled&&IsServiceRunning("zapret");
   string dir=overrideDir;
   if(string.IsNullOrEmpty(dir)&&!string.IsNullOrEmpty(imgPath))dir=ExtractZapretDirFromCommandLine(imgPath);
   if(string.IsNullOrEmpty(dir)&&z.ActiveProcess)dir=TryGetProcessDirectory("winws")??TryGetProcessDirectory("winws2");
   z.InstallDir=dir;
   if(!z.ActiveProcess&&!z.ServiceRunning)return z;
   var desiredHosts=DesiredZapretHosts(template,targets);
   var desiredIps=servers??Array.Empty<string>();
   if(!string.IsNullOrEmpty(dir)&&Directory.Exists(dir)){
    string listBase=Path.Combine(dir,"lists","list-exclude.txt");
    string listUser=Path.Combine(dir,"lists","list-exclude-user.txt");
    string ipBase=Path.Combine(dir,"lists","ipset-exclude.txt");
    string ipUser=Path.Combine(dir,"lists","ipset-exclude-user.txt");
    var hostSet=ReadLinesSet(listUser);hostSet.UnionWith(ReadLinesSet(listBase));
    var rawIpSet=ReadLinesSet(ipUser);rawIpSet.UnionWith(ReadLinesSet(ipBase));
    var ipSet=new HashSet<string>(rawIpSet.Select(NormalizeZapretIp),StringComparer.OrdinalIgnoreCase);
    z.MissingHostExclusions=desiredHosts.Where(h=>!hostSet.Contains(h)).ToArray();
    z.MissingIpExclusions=desiredIps.Where(ip=>!ipSet.Contains(NormalizeZapretIp(ip))).ToArray();
    bool hasListGoogle=File.Exists(Path.Combine(dir,"lists","list-google.txt"));
    z.StrategySummary="dir="+Path.GetFileName(dir)+"; host-exclusions="+(desiredHosts.Length-z.MissingHostExclusions.Length)+"/"+desiredHosts.Length
     +(hasListGoogle?"; list-google.txt present (restart winws after changes)":"");
   }else{
    z.MissingHostExclusions=desiredHosts;z.MissingIpExclusions=desiredIps;
    z.StrategySummary="winws active (directory unknown)";
   }
   return z;
  }
  static string NormalizeZapretIp(string ip){
   string s=(ip??"").Trim();
   if(s.EndsWith("/32",StringComparison.Ordinal))s=s.Substring(0,s.Length-3);
   else if(s.EndsWith("/128",StringComparison.Ordinal))s=s.Substring(0,s.Length-4);
   return s;
  }

  internal static string[] DesiredZapretHosts(string template,string[] targets) {
   var list=new List<string>();
   if(Uri.TryCreate(template,UriKind.Absolute,out var u)&&!string.IsNullOrWhiteSpace(u.IdnHost)&&!IPAddress.TryParse(u.IdnHost,out _)){
    list.Add(u.IdnHost.ToLowerInvariant());
   }
   string primaryCore=ProfileCatalog.BuiltIn.Targets.Length>0?ProfileCatalog.BuiltIn.Targets[0]:"";
   bool hasCore=false,hasGoogleApis=false;
   foreach(string t in targets??Array.Empty<string>()){
    if(string.IsNullOrWhiteSpace(t))continue;
    string clean=t.Trim().TrimStart('.').ToLowerInvariant();
    if(!string.IsNullOrEmpty(primaryCore)&&clean==primaryCore)hasCore=true;
    if(clean=="googleapis.com")hasGoogleApis=true;
    list.Add(clean);
   }
   if(hasCore&&!hasGoogleApis){
    foreach(string extra in new[]{"cloudcode-pa.googleapis.com","antigravity-pa.googleapis.com","antigravity.googleapis.com","antigravity-unleash.goog","antigravity.google"}){
     list.Add(extra);
    }
   }
   return list.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
  }

  internal static string ExtractZapretDirFromCommandLine(string cmd) {
   if(string.IsNullOrWhiteSpace(cmd))return null;
   var m=Regex.Match(cmd,"([A-Za-z]:\\\\[^\"\\r\\n]+?\\\\(?:bin\\\\winws2?\\.exe|winws2?\\.exe))",RegexOptions.IgnoreCase);
   if(!m.Success)return null;
   string exe=m.Groups[1].Value;
   string dir=Path.GetDirectoryName(exe);
   if(dir!=null&&Path.GetFileName(dir).Equals("bin",StringComparison.OrdinalIgnoreCase))dir=Path.GetDirectoryName(dir);
   return dir;
  }

  static AmneziaState InspectAmnezia() {
   var a=new AmneziaState();
   bool explicitStrictKs=false,regularKs=false;
   try{
    foreach(string sub in new[]{@"SOFTWARE\AmneziaVPN.ORG\AmneziaVPN",@"SOFTWARE\AmneziaVPN\AmneziaVPN"}){
     using var key=Registry.LocalMachine.OpenSubKey(sub);
     if(key!=null){
      a.Installed=true;
      if(key.GetValue("strictKillSwitchEnabled")!=null)explicitStrictKs|=ReadBoolOrInt(key.GetValue("strictKillSwitchEnabled"));
      if(key.GetValue("killSwitchEnabled")!=null)regularKs|=ReadBoolOrInt(key.GetValue("killSwitchEnabled"));
      a.SplitTunnelEnabled|=ReadBoolOrInt(key.GetValue("splitTunnelingEnabled"))||ReadBoolOrInt(key.GetValue("appSplitTunnelingEnabled"))||ReadBoolOrInt(key.GetValue("sitesSplitTunnelingEnabled"))||ReadBoolOrInt(key.GetValue("appsSplitTunnelingEnabled"));
     }
    }
   }catch{}
   try{
    using var cu=Registry.CurrentUser.OpenSubKey(@"Software\AmneziaVPN.ORG\AmneziaVPN\Conf");
    if(cu!=null){
     a.Installed=true;
     object ks=cu.GetValue("killSwitchEnabled");
     if(ks!=null)regularKs|=ReadBoolOrInt(ks);
     object sks=cu.GetValue("strictKillSwitchEnabled");
     if(sks!=null)explicitStrictKs|=ReadBoolOrInt(sks);
     a.SplitTunnelEnabled|=ReadBoolOrInt(cu.GetValue("sitesSplitTunnelingEnabled"))||ReadBoolOrInt(cu.GetValue("appsSplitTunnelingEnabled"))||ReadBoolOrInt(cu.GetValue("splitTunnelingEnabled"));
    }
   }catch{}
   a.ServiceRunning=IsServiceRunning("AmneziaVPN-service")||IsServiceRunning("AmneziaWGTunnel$AmneziaVPN")||IsServiceRunning("AmneziaWG");
   try{
    var nics=NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.OperationalStatus==OperationalStatus.Up&&((n.Name+" "+n.Description).Contains("Amnezia",StringComparison.OrdinalIgnoreCase)||((a.Installed||a.ServiceRunning)&&(n.Name+" "+n.Description).Contains("WireGuard",StringComparison.OrdinalIgnoreCase)))).ToArray();
    a.AdapterNames=nics.Select(n=>n.Name).ToArray();
    a.AdapterUp=nics.Length>0;
   }catch{}
   // Regular killSwitchEnabled only restricts traffic while the tunnel is active; strictKillSwitchEnabled applies even when disconnected.
   a.StrictKillSwitch=explicitStrictKs||(a.AdapterUp&&regularKs);
   return a;
  }

  static string[] InspectOtherVpns(AmneziaState amnezia) {
   try{
    var amnSet=new HashSet<string>(amnezia?.AdapterNames??Array.Empty<string>(),StringComparer.OrdinalIgnoreCase);
    var nics=NetworkInterface.GetAllNetworkInterfaces().Select(n=>(n.Name,n.Description,n.NetworkInterfaceType==NetworkInterfaceType.Tunnel,n.OperationalStatus==OperationalStatus.Up));
    return Doctor.VpnNames(nics).Where(name=>!amnSet.Contains(name)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
   }catch{return Array.Empty<string>();}
  }

  [StructLayout(LayoutKind.Sequential)]
  struct WINHTTP_PROXY_INFO {
   public uint dwAccessType;
   public IntPtr lpszProxy;
   public IntPtr lpszProxyBypass;
  }
  [DllImport("winhttp.dll",SetLastError=true)]
  static extern bool WinHttpGetDefaultProxyConfiguration(ref WINHTTP_PROXY_INFO proxyInfo);
  [DllImport("kernel32.dll",SetLastError=true)]
  static extern IntPtr GlobalFree(IntPtr hMem);

  static string ReadWinHttpDefaultProxy() {
   var info=new WINHTTP_PROXY_INFO();
   try{
    if(!WinHttpGetDefaultProxyConfiguration(ref info))return null;
    if(info.dwAccessType==3&&info.lpszProxy!=IntPtr.Zero){ // WINHTTP_ACCESS_TYPE_NAMED_PROXY = 3
     string px=Marshal.PtrToStringUni(info.lpszProxy);
     return string.IsNullOrWhiteSpace(px)?null:px.Trim();
    }
   }catch{}
   finally{
    if(info.lpszProxy!=IntPtr.Zero)try{GlobalFree(info.lpszProxy);}catch{}
    if(info.lpszProxyBypass!=IntPtr.Zero)try{GlobalFree(info.lpszProxyBypass);}catch{}
   }
   return null;
  }

  static async Task<ProxyState> InspectProxyAsync(CancellationToken ct) {
   var p=new ProxyState{EnvVars=Interference.ProxySignals(Environment.GetEnvironmentVariable).ToArray(),WinHttpProxy=ReadWinHttpDefaultProxy()};
   try{
    using var key=Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings",false);
    if(key!=null){
     p.WinInetEnabled=key.GetValue("ProxyEnable") is int en&&en==1;
     p.ProxyServer=key.GetValue("ProxyServer") as string;
     p.AutoConfigUrl=key.GetValue("AutoConfigURL") as string;
    }
   }catch{}
   if(p.WinInetEnabled&&!string.IsNullOrWhiteSpace(p.ProxyServer)){
    var targets=TryParseLoopbackTargets(p.ProxyServer);
    if(targets.Length>0){
     p.IsLoopback=true;
     bool anyAlive=false;
     foreach(var ep in targets){if(await ProbeLoopbackTargetAsync(ep.Address,ep.Port,300,ct).ConfigureAwait(false)){anyAlive=true;break;}}
     p.LoopbackReachable=anyAlive;
    }
   }
   p.IdeOverrides=InspectIdeOverrides();
   p.IdeOverridesProbed=true;
   var deadIde=new List<string>();
   foreach(string item in p.IdeOverrides){
    int sep=item.IndexOf('|');
    int eq=sep>=0?item.IndexOf('=',sep+1):item.IndexOf('=');
    if(eq<0||eq+1>=item.Length)continue;
    string val=item.Substring(eq+1);
    var targets=TryParseLoopbackTargets(val);
    if(targets.Length==0)continue;
    bool anyAlive=false;
    foreach(var ep in targets){if(await ProbeLoopbackTargetAsync(ep.Address,ep.Port,300,ct).ConfigureAwait(false)){anyAlive=true;break;}}
    if(!anyAlive)deadIde.Add(item);
   }
   p.DeadIdeOverrides=deadIde.ToArray();
   return p;
  }

  internal static string[] InspectIdeOverrides() {
   var found=new List<string>();
   try{
    string root=Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    if(string.IsNullOrEmpty(root)||!Directory.Exists(root))return found.ToArray();
    foreach(string dir in Directory.EnumerateDirectories(root,"Antigravity*").Take(16)){
     string path=Path.Combine(dir,"User","settings.json");
     if(!File.Exists(path))continue;
     try{
      using var fs=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
      if(fs.Length>256*1024)continue;
      using var sr=new StreamReader(fs,Encoding.UTF8);
      using var doc=JsonDocument.Parse(sr.ReadToEnd().TrimStart('\uFEFF'),new JsonDocumentOptions{AllowTrailingCommas=true,CommentHandling=JsonCommentHandling.Skip});
      if(doc.RootElement.ValueKind!=JsonValueKind.Object)continue;
      foreach(string key in new[]{"http.proxy","jetski.cloudCodeUrl"}){
       if(doc.RootElement.TryGetProperty(key,out var v)&&v.ValueKind==JsonValueKind.String&&!string.IsNullOrWhiteSpace(v.GetString())){
        found.Add(path+"|"+key+"="+v.GetString());
       }
      }
     }catch{}
    }
   }catch{}
   return found.ToArray();
  }

  internal static (IPAddress Address,int Port)[] TryParseLoopbackTargets(string proxyServer) {
   var eps=new List<(IPAddress,int)>();
   var seen=new HashSet<string>(StringComparer.Ordinal);
   if(string.IsNullOrWhiteSpace(proxyServer))return Array.Empty<(IPAddress,int)>();
   foreach(string part in proxyServer.Split(';')){
    string raw=part.Trim();
    if(string.IsNullOrEmpty(raw))continue;
    int schemeSep=raw.IndexOf("://",StringComparison.Ordinal);
    int eq=raw.IndexOf('=');
    string ep=(eq>=0&&(schemeSep<0||eq<schemeSep))?raw.Substring(eq+1).Trim():raw;
    if(string.IsNullOrEmpty(ep))continue;
    if(!Uri.TryCreate(ep.Contains("://")?ep:"http://"+ep,UriKind.Absolute,out var u))continue;
    if(u.Port<=0||u.Port>65535)continue;
    string host=u.DnsSafeHost;
    IPAddress parsed=null;
    if(host.Equals("localhost",StringComparison.OrdinalIgnoreCase)){
     string k="localhost:"+u.Port;
     if(seen.Add(k))eps.Add((null,u.Port));
    }else if(IPAddress.TryParse(host,out parsed)&&IPAddress.IsLoopback(parsed)){
     string k=parsed+":"+u.Port;
     if(seen.Add(k))eps.Add((parsed,u.Port));
    }
   }
   return eps.ToArray();
  }

  internal static int[] TryParseLoopbackEndpoints(string proxyServer) {
   return TryParseLoopbackTargets(proxyServer).Select(x=>x.Port).Distinct().ToArray();
  }

  static async Task<bool> ProbeLoopbackTargetAsync(IPAddress addr,int port,int timeoutMs,CancellationToken ct) {
   var addrs=addr!=null?new[]{addr}:new[]{IPAddress.Loopback,IPAddress.IPv6Loopback};
   foreach(var a in addrs){
    try{
     using var tcp=new TcpClient(a.AddressFamily);
     using var linked=CancellationTokenSource.CreateLinkedTokenSource(ct);
     linked.CancelAfter(timeoutMs);
     await tcp.ConnectAsync(a,port,linked.Token).ConfigureAwait(false);
     return true;
    }catch(OperationCanceledException){if(ct.IsCancellationRequested)throw;}
    catch{}
   }
   return false;
  }

  public static async Task<ConflictResolutionOutcome> ExecuteAsync(ConflictResolutionPlan plan,ConflictScanReport scan,string[] servers,string template,CancellationToken ct,string profileName=null) {
   if(plan==null)throw new ArgumentNullException(nameof(plan));
   bool elevatedZapret=plan.ResolveZapret&&scan?.Input?.Zapret!=null&&RequiresElevatedZapret(scan.Input.Zapret);
   bool needEngine=plan.ResolveStale||plan.ResolveNrpt||plan.ResolveHosts||plan.ResolveDoh||plan.ResolveFirewall||plan.EnableAltHosts||elevatedZapret;
   string engineJson=null;string code="CONFLICT_RESOLVED";bool altHostsActive=false;int zapretApplied=0;
   if((plan.EnableAltHosts||plan.ResolveDoh||plan.ResolveFirewall||plan.ResolveZapret)&&(servers==null||servers.Length==0)&&!string.IsNullOrWhiteSpace(template)){
    try{
     var discovered=await Bootstrap.PinnedAsync(template,ct).ConfigureAwait(false);
     if(discovered!=null&&discovered.Length>0)servers=discovered;
     else if(plan.EnableAltHosts)return new ConflictResolutionOutcome{Ok=false,Code="NO_ADDRESSES_FOR_PROFILE",Message=L.Code(CodeTable.Lookup("NO_ADDRESSES_FOR_PROFILE")).Text};
    }catch(BootstrapTimeoutException){
     if(plan.EnableAltHosts)return new ConflictResolutionOutcome{Ok=false,Code="BOOTSTRAP_TIMEOUT",Message=L.Code(CodeTable.Lookup("BOOTSTRAP_TIMEOUT")).Text};
    }
   }
   if(needEngine){
    var opts=new ConflictActionOptions{
     Stale=plan.ResolveStale,Nrpt=plan.ResolveNrpt,Hosts=plan.ResolveHosts,
     Doh=plan.ResolveDoh,Firewall=plan.ResolveFirewall,AltHosts=plan.EnableAltHosts,
     Zapret=elevatedZapret,PermanentCleanup=plan.PermanentCleanup
    };
    string preparedRev=null;long? preparedUntil=null;
    bool plain=scan?.Input?.PlainDnsMode??!WindowsCapabilities.NativeDohSupported;
    var prep=await Program.Engine("prepare",false,plain,servers,template,profileName,ct).ConfigureAwait(false);
    if(prep.Code!=0||string.IsNullOrWhiteSpace(prep.Output)){
     string prepCode=ExtractCode(prep.Output);
     return new ConflictResolutionOutcome{Ok=false,Code=prepCode,Message=L.Code(CodeTable.Lookup(prepCode)).Text,EngineJson=prep.Output};
    }
    try{
     using(var doc=JsonDocument.Parse(prep.Output)){
      if(doc.RootElement.TryGetProperty("Revision",out var r)&&r.ValueKind==JsonValueKind.String)preparedRev=r.GetString();
      if(doc.RootElement.TryGetProperty("ExpiresUtcMs",out var u)&&u.TryGetInt64(out long uv))preparedUntil=uv;
     }
    }catch{
     return new ConflictResolutionOutcome{Ok=false,Code="ENGINE_INVALID_RESPONSE",Message=L.Code(CodeTable.Lookup("ENGINE_INVALID_RESPONSE")).Text,EngineJson=prep.Output};
    }
    preparedUntil??=DateTimeOffset.UtcNow.AddSeconds(240).ToUnixTimeMilliseconds();
    var res=Program.IsAdmin()
     ?await Program.RunAdmittedAdminMutationAsync("resolve-conflicts",false,plain,servers,template,profileName,ct,false,opts,preparedRev,preparedUntil).ConfigureAwait(false)
     :await Program.Elevate("resolve-conflicts",false,plain,servers,template,profileName,ct,false,null,preparedRev,preparedUntil,null,null,null,opts).ConfigureAwait(false);
    engineJson=res.Output;
    code=ExtractCode(res.Output);
    if(!string.IsNullOrWhiteSpace(res.Output)){
     try{
      using var rdoc=JsonDocument.Parse(res.Output);
      if(rdoc.RootElement.TryGetProperty("ResolvedZapretFiles",out var zProp)&&zProp.TryGetInt32(out int zCount)&&zCount>0){
       zapretApplied=zCount;
      }
     }catch{}
    }
    bool engineOk=res.Code==0&&(code=="CONFLICT_RESOLVED"||code=="ALT_HOSTS_ACTIVE");
    if(!engineOk){
     return new ConflictResolutionOutcome{
      Ok=false,Code=code,Message=L.Code(CodeTable.Lookup(code)).Text,EngineJson=res.Output,
      AltHostsActive=code=="ALT_HOSTS_ACTIVE",AppliedZapretFiles=zapretApplied
     };
    }
    altHostsActive=code=="ALT_HOSTS_ACTIVE";
   }

   bool cleanedProxy=false;bool zapretFailed=false;string zapretErrorCode="ZAPRET_EXCLUSION_FAILED";bool proxyFailed=false;bool userBackupUnreadable=false;
   string userPolicy=plan.PermanentCleanup?"PermanentCleanup":"RestoreOnDisconnect";
   bool needUserZapret=plan.ResolveZapret&&!elevatedZapret;
   bool needUserWork=plan.CleanDeadProxy||plan.CleanIdeProxy||needUserZapret;
   if(needUserWork){
    await Task.Run(()=>{
     WithUserBackupLock(()=>{
      var loaded=LoadUserBackup(null,out bool unreadable);
      if(unreadable){userBackupUnreadable=true;return;}
      var backup=loaded??new UserConflictBackup();
      try{
       Action persistBackup=()=>SaveUserBackup(backup);
       if(plan.CleanDeadProxy){cleanedProxy|=BackupAndCleanWinInetProxy(backup,out bool winInetFailed,userPolicy,persistBackup);proxyFailed|=winInetFailed;}
       if(plan.CleanIdeProxy){
        string[] deadOnly=scan?.Input?.Proxy!=null&&scan.Input.Proxy.IdeOverridesProbed?scan.Input.Proxy.DeadIdeOverrides:null;
        cleanedProxy|=BackupAndCleanIdeOverrides(backup,out bool ideFailed,deadOnly,userPolicy,null,persistBackup);
        proxyFailed|=ideFailed;
       }
       if(needUserZapret){
        if(scan?.Input?.Zapret!=null&&!string.IsNullOrEmpty(scan.Input.Zapret.InstallDir)){
         var effectiveIps=(servers??Array.Empty<string>()).Concat(scan.Input.Zapret.MissingIpExclusions??Array.Empty<string>()).Where(x=>!string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.Ordinal).ToArray();
         var zres=ApplyZapretExclusionsTransactional(scan.Input.Zapret.InstallDir,effectiveIps,template,scan.Input.Targets,backup,userPolicy);
         zapretApplied+=zres.AppliedCount;
         if(!zres.Ok){zapretFailed=true;zapretErrorCode=string.IsNullOrEmpty(zres.Code)?"ZAPRET_EXCLUSION_FAILED":zres.Code;}
         else if(zres.AppliedCount==0&&scan.Input.Zapret.HasExclusionConflict){zapretFailed=true;zapretErrorCode="ZAPRET_EXCLUSION_FAILED";}
        }else{zapretFailed=true;zapretErrorCode="ZAPRET_EXCLUSION_FAILED";}
       }
      }finally{SaveUserBackup(backup);}
     });
    },ct).ConfigureAwait(false);
   }

   if(userBackupUnreadable){
    return new ConflictResolutionOutcome{
     Ok=false,Code="USER_BACKUP_UNREADABLE",
     Message=T("Файл пользовательской резервной копии повреждён (conflict-user-backup.json). Удалите или проверьте его вручную перед изменением прокси/Zapret.","User conflict backup file is corrupt (conflict-user-backup.json). Remove or inspect it before modifying proxy/Zapret settings."),
     EngineJson=engineJson,AltHostsActive=altHostsActive,AppliedZapretFiles=zapretApplied,CleanedProxy=cleanedProxy
    };
   }

   if(needUserZapret&&zapretFailed){
    string zMsg=zapretErrorCode=="ZAPRET_PARTIAL_RECOVERY_REQUIRED"
     ?T("Запись исключений Zapret оборвалась на полпути и не может быть безопасно компенсирована. Проверьте список исключений и conflict-user-backup.json вручную.","Zapret exclusion update failed mid-flight and could not be cleanly compensated. Inspect the exclusion lists and conflict-user-backup.json manually.")
     :T("Не удалось записать исключения Zapret (папка не найдена, нет прав записи или путь отклонён).","Could not write Zapret exclusions (folder unknown, access denied, or path rejected).");
    return new ConflictResolutionOutcome{
     Ok=false,Code=zapretErrorCode,Message=zMsg,
     EngineJson=engineJson,AltHostsActive=altHostsActive,AppliedZapretFiles=zapretApplied,CleanedProxy=cleanedProxy
    };
   }

   if((plan.CleanDeadProxy||plan.CleanIdeProxy)&&proxyFailed){
    return new ConflictResolutionOutcome{
     Ok=false,Code="USER_PROXY_CLEANUP_FAILED",
     Message=T("Не удалось очистить системный прокси или настройки IDE (нет прав записи или файл занят).","Could not clean system proxy or IDE overrides (access denied or file locked)."),
     EngineJson=engineJson,AltHostsActive=altHostsActive,AppliedZapretFiles=zapretApplied,CleanedProxy=cleanedProxy
    };
   }

   string okMsg=L.Code(CodeTable.Lookup(code)).Text;
   if(zapretApplied>0){
    okMsg+=" "+T("Перезапустите Zapret/winws, чтобы новые исключения вступили в силу.","Restart Zapret/winws for the new exclusions to take effect.");
   }
   return new ConflictResolutionOutcome{
    Ok=true,Code=code,Message=okMsg,EngineJson=engineJson,
    AltHostsActive=altHostsActive,AppliedZapretFiles=zapretApplied,CleanedProxy=cleanedProxy
   };
  }

  public static async Task<ConflictResolutionOutcome> RollbackAllAsync(string[] servers,string template,CancellationToken ct) {
   string machineBackup=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),AppIdentity.StorageName,"conflict-backup.json");
   bool hasMachineWork=File.Exists(machineBackup)||File.Exists(MachineZapretBackupPath);
   if(!hasMachineWork&&HasUserBackup()){
    bool userOk=await Task.Run(()=>RollbackUserBackup(),ct).ConfigureAwait(false);
    if(!userOk)return new ConflictResolutionOutcome{Ok=false,Code="USER_BACKUP_ROLLBACK_FAILED",Message=T("Не удалось откатить часть пользовательских настроек (прокси/Zapret). Проверьте права доступа и conflict-user-backup.json.","Could not roll back some user settings (proxy/Zapret). Check permissions and conflict-user-backup.json.")};
    return new ConflictResolutionOutcome{Ok=true,Code="CONFLICT_ROLLBACK_DONE",Message=L.Code(CodeTable.Lookup("CONFLICT_ROLLBACK_DONE")).Text};
   }
   var res=Program.IsAdmin()
    ?await Program.RunAdmittedAdminMutationAsync("rollback-conflicts",false,false,servers,template,null,ct).ConfigureAwait(false)
    :await Program.Elevate("rollback-conflicts",false,false,servers,template,null,ct).ConfigureAwait(false);
   string code=ExtractCode(res.Output);
   bool ok=res.Code==0;
   if(ok&&HasUserBackup()){
    bool userOk=await Task.Run(()=>RollbackUserBackup(),ct).ConfigureAwait(false);
    if(!userOk)return new ConflictResolutionOutcome{Ok=false,Code="USER_BACKUP_ROLLBACK_FAILED",Message=T("Системные правила восстановлены, но не удалось откатить пользовательские настройки (прокси/Zapret).","System rules were restored, but user settings (proxy/Zapret) could not be rolled back."),EngineJson=res.Output};
   }
   return new ConflictResolutionOutcome{Ok=ok,Code=code,Message=L.Code(CodeTable.Lookup(code)).Text,EngineJson=res.Output};
  }

  [DllImport("wininet.dll",SetLastError=true)]
  static extern bool InternetSetOption(IntPtr hInternet,int dwOption,IntPtr lpBuffer,int dwBufferLength);
  static void NotifyWinInetProxyChanged(){
   try{
    InternetSetOption(IntPtr.Zero,39,IntPtr.Zero,0); // INTERNET_OPTION_SETTINGS_CHANGED
    InternetSetOption(IntPtr.Zero,37,IntPtr.Zero,0); // INTERNET_OPTION_REFRESH
   }catch{}
  }

  internal static bool BackupAndCleanWinInetProxy(UserConflictBackup backup,string restorePolicy="RestoreOnDisconnect")=>
   BackupAndCleanWinInetProxy(backup,out _,restorePolicy);

  internal static bool BackupAndCleanWinInetProxy(UserConflictBackup backup,out bool failed,string restorePolicy="RestoreOnDisconnect",Action persistBackup=null) {
   failed=false;
   bool prevSaved=backup.ProxySaved;string prevPolicy=backup.ProxyRestorePolicy;int? prevEnable=backup.ProxyEnable;string prevServer=backup.ProxyServer;string prevPac=backup.AutoConfigUrl;
   bool addedToBackup=false;
   try{
    using var key=Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings",true);
    if(key==null){failed=true;return false;}
    int? en=key.GetValue("ProxyEnable") as int?;
    string srv=key.GetValue("ProxyServer") as string;
    if(en!=1)return false;
    if(!backup.ProxySaved){
     backup.ProxySaved=true;backup.ProxyRestorePolicy=restorePolicy;backup.ProxyEnable=en;backup.ProxyServer=srv;backup.AutoConfigUrl=null;
     addedToBackup=true;
     persistBackup?.Invoke();
    }
    key.SetValue("ProxyEnable",0,RegistryValueKind.DWord);
    NotifyWinInetProxyChanged();
    return true;
   }catch{
    if(addedToBackup){
     backup.ProxySaved=prevSaved;backup.ProxyRestorePolicy=prevPolicy;backup.ProxyEnable=prevEnable;backup.ProxyServer=prevServer;backup.AutoConfigUrl=prevPac;
     try{persistBackup?.Invoke();}catch{}
    }
    failed=true;return false;
   }
  }

  static Dictionary<string,JsonElement> ParseJsonObjectMap(string raw) {
   return JsonSerializer.Deserialize<Dictionary<string,JsonElement>>(raw.TrimStart('\uFEFF'),new JsonSerializerOptions{AllowTrailingCommas=true,ReadCommentHandling=JsonCommentHandling.Skip});
  }

  internal static bool BackupAndCleanIdeOverrides(UserConflictBackup backup,string[] onlyDeadItems=null,string restorePolicy="RestoreOnDisconnect")=>
   BackupAndCleanIdeOverrides(backup,out _,onlyDeadItems,restorePolicy);

  internal static bool BackupAndCleanIdeOverrides(UserConflictBackup backup,out bool failed,string[] onlyDeadItems=null,string restorePolicy="RestoreOnDisconnect",string[] overrideItems=null,Action persistBackup=null) {
   bool any=false;failed=false;
   var allowedDead=onlyDeadItems!=null?new HashSet<string>(onlyDeadItems,StringComparer.OrdinalIgnoreCase):null;
   foreach(string item in overrideItems??InspectIdeOverrides()){
    if(allowedDead!=null&&!allowedDead.Contains(item))continue;
    int sep=item.IndexOf('|');int eq=item.IndexOf('=',sep+1);
    if(sep<=0||eq<=sep)continue;
    string path=item.Substring(0,sep),keyName=item.Substring(sep+1,eq-sep-1),val=item.Substring(eq+1);
    if(TryParseLoopbackEndpoints(val).Length==0)continue;
    IdeBackupEntry addedEntry=null;
    try{
     PatcherNativeIo.VerifyNoReparseInPath(path,allowMissingTail:false);
     string raw;
     using(var fs=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)){
      if(fs.Length>256*1024){failed=true;continue;}
      using var sr=new StreamReader(fs,Encoding.UTF8);
      raw=sr.ReadToEnd();
     }
     var map=ParseJsonObjectMap(raw);
     if(map==null||!map.TryGetValue(keyName,out var existing))continue;
     string origJsonValue=existing.GetRawText();
     // Preserve JSONC comments when the target property is a single line; otherwise fall back to re-serialization.
     string propPattern=@"(?m)^[ \t]*"""+Regex.Escape(keyName)+@"""[ \t]*:[ \t]*""(?:\\.|[^""\\])*""[ \t]*,?[ \t]*(?://[^\r\n]*)?\r?\n?";
     string edited=Regex.Replace(raw,propPattern,"");
     bool validEdited=edited!=raw;
     if(validEdited){try{using var check=JsonDocument.Parse(edited.TrimStart('\uFEFF'),new JsonDocumentOptions{AllowTrailingCommas=true,CommentHandling=JsonCommentHandling.Skip});validEdited=!check.RootElement.TryGetProperty(keyName,out _);}catch{validEdited=false;}}
     if(!backup.IdeEntries.Any(e=>e.Path.Equals(path,StringComparison.OrdinalIgnoreCase)&&e.Key==keyName)){
      addedEntry=new IdeBackupEntry{Path=path,Key=keyName,OriginalJsonValue=origJsonValue,Existed=true,RestorePolicy=restorePolicy};
      backup.IdeEntries.Add(addedEntry);
      persistBackup?.Invoke();
     }
     if(validEdited){WriteTextAtomic(path,edited);}
     else{map.Remove(keyName);WriteTextAtomic(path,JsonSerializer.Serialize(map,new JsonSerializerOptions{WriteIndented=true}));}
     any=true;
    }catch{
     if(addedEntry!=null){
      backup.IdeEntries.Remove(addedEntry);
      try{persistBackup?.Invoke();}catch{}
     }
     failed=true;
    }
   }
   return any;
  }

#if TESTS
  internal static Action<string> ZapretWalFaultHook;
  internal static Func<string,bool> CanWriteZapretWithoutElevationOverride;
#endif

  sealed class ZapretWalStore {
   public List<ZapretFileBackup> Files;
   public Func<ZapretTransactionState> GetTxn;
   public Action<ZapretTransactionState> SetTxn;
   public Action Persist;
  }

  static bool IsPathUnderUserProfile(string path){
   if(string.IsNullOrWhiteSpace(path))return false;
   try{
    string full=Path.GetFullPath(path).TrimEnd('\\')+"\\";
    string profile=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    if(!string.IsNullOrEmpty(profile)&&full.StartsWith(Path.GetFullPath(profile).TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase))return true;
    string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    return !string.IsNullOrEmpty(local)&&full.StartsWith(Path.GetFullPath(local).TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase);
   }catch{return false;}
  }

  internal static bool CanWriteZapretWithoutElevation(string zapretDir){
#if TESTS
   if(CanWriteZapretWithoutElevationOverride!=null)return CanWriteZapretWithoutElevationOverride(zapretDir);
#endif
   if(string.IsNullOrWhiteSpace(zapretDir))return false;
   try{
    string fullDir=Path.GetFullPath(zapretDir);
    PatcherNativeIo.VerifyNoReparseInPath(fullDir,allowMissingTail:false);
    string listsDir=Path.Combine(fullDir,"lists");
    if(Directory.Exists(listsDir)){
     PatcherNativeIo.VerifyNoReparseInPath(listsDir,allowMissingTail:false);
     if(!PatcherNativeIo.CurrentUserCanWriteDirectory(listsDir))return false;
     foreach(string name in new[]{"list-exclude-user.txt","ipset-exclude-user.txt"}){
      string f=Path.Combine(listsDir,name);
      if(File.Exists(f)&&!PatcherNativeIo.CurrentUserCanWritePath(f))return false;
     }
     return true;
    }
    return PatcherNativeIo.CurrentUserCanWriteDirectory(fullDir);
   }catch{return false;}
  }

  internal static bool RequiresElevatedZapret(ZapretState z){
   if(z==null)return false;
   if(string.IsNullOrWhiteSpace(z.InstallDir))return z.ServiceInstalled;
   if(z.ServiceInstalled&&!IsPathUnderUserProfile(z.InstallDir))return true;
#if TESTS
   if(CanWriteZapretWithoutElevationOverride!=null)return !CanWriteZapretWithoutElevationOverride(z.InstallDir);
#endif
   if(Program.IsAdmin())return !PatcherNativeIo.IsWritableByNonAdmin(z.InstallDir);
   return !CanWriteZapretWithoutElevation(z.InstallDir);
  }

  internal static int ApplyZapretExclusions(string zapretDir,string[] servers,string template,string[] targets,UserConflictBackup backup,string restorePolicy="RestoreOnDisconnect",string journalPath=null) {
   var res=ApplyZapretExclusionsTransactional(zapretDir,servers,template,targets,backup,restorePolicy,journalPath);
   return res.Ok?res.AppliedCount:0;
  }

  internal static ZapretTxnResult ApplyZapretExclusionsTransactional(string zapretDir,string[] servers,string template,string[] targets,UserConflictBackup backup,string restorePolicy="RestoreOnDisconnect",string journalPath=null) {
   if(backup==null)throw new ArgumentNullException(nameof(backup));
   var store=new ZapretWalStore{
    Files=backup.ZapretFiles,
    GetTxn=()=>backup.ZapretTransaction,
    SetTxn=t=>{backup.ZapretTransaction=t;},
    Persist=()=>{SaveUserBackup(backup,journalPath);}
   };
   return ApplyZapretExclusionsWithStore(zapretDir,servers,template,targets,store,restorePolicy);
  }

  static ZapretTxnResult ApplyZapretExclusionsWithStore(string zapretDir,string[] servers,string template,string[] targets,ZapretWalStore store,string restorePolicy="RestoreOnDisconnect") {
   var recon=ReconcilePendingZapretTransaction(store);
   if(!recon.Ok)return recon;
   try{
    if(string.IsNullOrWhiteSpace(zapretDir))return new ZapretTxnResult{Ok=false,Code="ZAPRET_EXCLUSION_FAILED",Detail="Empty Zapret directory"};
    string fullDir=Path.GetFullPath(zapretDir);
    PatcherNativeIo.VerifyNoReparseInPath(fullDir,allowMissingTail:false);
    if(!Directory.Exists(fullDir))return new ZapretTxnResult{Ok=false,Code="ZAPRET_EXCLUSION_FAILED",Detail="Zapret directory does not exist"};

    string listsDir=Path.Combine(fullDir,"lists");
    PatcherNativeIo.VerifyNoReparseInPath(listsDir,allowMissingTail:true);
    if(!Directory.Exists(listsDir)){
     Directory.CreateDirectory(listsDir);
    }
    PatcherNativeIo.VerifyNoReparseInPath(listsDir,allowMissingTail:false);
    string dirId=GetDirectoryIdentity(listsDir);
    if(string.IsNullOrEmpty(dirId))return new ZapretTxnResult{Ok=false,Code="ZAPRET_EXCLUSION_FAILED",Detail="Could not inspect lists directory handle"};

    var planSpecs=new[]{
     (Path:Path.Combine(listsDir,"list-exclude-user.txt"),Entries:(IEnumerable<string>)DesiredZapretHosts(template,targets)),
     (Path:Path.Combine(listsDir,"ipset-exclude-user.txt"),Entries:(IEnumerable<string>)(servers??Array.Empty<string>()))
    };
    var planned=new List<(ZapretFileTxn Txn,byte[] PostBytes,ZapretFileBackup PriorBackup)>();
    foreach(var spec in planSpecs){
     var toAdd=spec.Entries.Where(e=>!string.IsNullOrWhiteSpace(e)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
     if(toAdd.Length==0)continue;
     if(!TryReadZapretFileSafe(spec.Path,out bool existed,out byte[] origBytes,out string origSha,out string fileId,out string readErr)){
      return new ZapretTxnResult{Ok=false,Code="ZAPRET_EXCLUSION_FAILED",Detail=readErr};
     }
     bool hadBom=false;
     string origText=existed?DecodeUtf8Exact(origBytes,out hadBom):"";
     var existingSet=ParseZapretNormalizedLines(origText);
     var missing=toAdd.Where(e=>!existingSet.Contains(NormalizeZapretEntryForCompare(e))).ToArray();
     if(missing.Length==0)continue;

     string nl=origText.Contains("\r\n")||!existed?"\r\n":"\n";
     var sb=new StringBuilder(origText);
     if(sb.Length>0&&!origText.EndsWith("\n",StringComparison.Ordinal))sb.Append(nl);
     foreach(string item in missing)sb.Append(item).Append(nl);
     byte[] bodyBytes=new UTF8Encoding(false).GetBytes(sb.ToString());
     byte[] postBytes=hadBom?new byte[]{0xEF,0xBB,0xBF}.Concat(bodyBytes).ToArray():bodyBytes;
     string postSha=PatcherNativeIo.Sha256Hex(postBytes);
     var existingEntry=store.Files.FirstOrDefault(z=>z.Path.Equals(spec.Path,StringComparison.OrdinalIgnoreCase));
     var ftxn=new ZapretFileTxn{
      Path=spec.Path,
      DirIdentity=dirId,
      FileIdentity=fileId,
      Existed=existed,
      PreimageSha256=origSha,
      OriginalContent=origText,
      OriginalHasBom=hadBom,
      PostimageSha256=postSha,
      AddedLines=missing,
      State="Planned"
     };
     planned.Add((ftxn,postBytes,existingEntry));
    }

    if(planned.Count==0)return new ZapretTxnResult{Ok=true,Code="CONFLICT_RESOLVED",AppliedCount=0};

    var preSnapshot=store.Files.Select(CloneZapretBackup).ToList();
    string txnId=Guid.NewGuid().ToString("N");
    var txn=new ZapretTransactionState{
     TransactionId=txnId,
     Operation="Apply",
     Phase="Applying",
     ZapretDir=fullDir,
     ListsDir=listsDir,
     DirIdentity=dirId,
     RestorePolicy=restorePolicy,
     UpdatedUtc=DateTime.UtcNow.ToString("o"),
     Files=planned.Select(p=>p.Txn).ToList(),
     PreSnapshot=preSnapshot.Select(CloneZapretBackup).ToList()
    };
    store.SetTxn(txn);
    store.Persist();
#if TESTS
    ZapretWalFaultHook?.Invoke("after-wal-prepare");
#endif

    int applied=0;ZapretTxnResult txnResult;
    try{
     foreach(var item in planned){
      var ftxn=item.Txn;
#if TESTS
      ZapretWalFaultHook?.Invoke("before-file-write|"+Path.GetFileName(ftxn.Path));
      if(ZapretWalFaultHook!=null)ZapretWalFaultHook("after-dir-id-check|"+Path.GetFileName(ftxn.Path));
#endif
      string curDirId=GetDirectoryIdentity(listsDir);
      if(!string.Equals(curDirId,ftxn.DirIdentity,StringComparison.Ordinal))throw new IOException("ZAPRET_DIR_IDENTITY_MISMATCH");

      if(!TryReadZapretFileSafe(ftxn.Path,out bool curExisted,out _,out string curSha,out string curFileId,out string curErr))throw new IOException("ZAPRET_TOCTOU_READ:"+curErr);
      if(curExisted!=ftxn.Existed||(curExisted&&(!string.Equals(curSha,ftxn.PreimageSha256,StringComparison.Ordinal)||(!string.IsNullOrEmpty(ftxn.FileIdentity)&&!string.Equals(curFileId,ftxn.FileIdentity,StringComparison.Ordinal))))){
       throw new IOException("ZAPRET_TOCTOU_PREIMAGE_MISMATCH");
      }

      ftxn.State="Writing";
      txn.UpdatedUtc=DateTime.UtcNow.ToString("o");
      store.Persist();

      WriteBytesAtomicWithReadback(ftxn.Path,item.PostBytes,ftxn.PostimageSha256,out string newFileId,expectedDestinationSha256:curExisted?curSha:null,expectAbsent:!curExisted);
#if TESTS
      ZapretWalFaultHook?.Invoke("after-file-write-before-verify|"+Path.GetFileName(ftxn.Path));
#endif

      if(!TryReadZapretFileSafe(ftxn.Path,out bool postExisted,out byte[] readBack,out string readBackSha,out string verifiedFileId,out string rbErr)||
         !postExisted||!string.Equals(readBackSha,ftxn.PostimageSha256,StringComparison.Ordinal)){
       throw new IOException("ZAPRET_POSTIMAGE_VERIFY_FAILED:"+rbErr);
      }

#if TESTS
      ZapretWalFaultHook?.Invoke("after-file-write-before-journal|"+Path.GetFileName(ftxn.Path));
#endif
      ftxn.State="Verified";
      ftxn.FileIdentity=string.IsNullOrEmpty(verifiedFileId)?newFileId:verifiedFileId;
      UpsertConfirmedZapretBackup(store.Files,ftxn,txnId,restorePolicy);
      txn.UpdatedUtc=DateTime.UtcNow.ToString("o");
      store.Persist();
      applied++;
     }

#if TESTS
     ZapretWalFaultHook?.Invoke("before-journal-commit");
#endif
     store.SetTxn(null);
     store.Persist();
     txnResult=new ZapretTxnResult{Ok=true,Code="CONFLICT_RESOLVED",AppliedCount=applied};
    }catch(Exception ex){
     bool compOk=CompensateFailedApply(txn,store,preSnapshot,ex.Message);
     txnResult=new ZapretTxnResult{
      Ok=false,
      Code=compOk?"ZAPRET_EXCLUSION_FAILED":"ZAPRET_PARTIAL_RECOVERY_REQUIRED",
      Detail=ex.Message,
      Compensated=compOk,
      RecoverablePartial=!compOk
     };
    }
#if TESTS
    // O1-05 terminal seam: fired after the durable commit/compensate outcome is persisted and
    // outside the compensation catch, so a simulated crash here cannot be compensated away.
    ZapretWalFaultHook?.Invoke(txnResult.Ok?"after-journal-commit":"after-compensation");
#endif
    return txnResult;
   }catch(Exception ex){
    return new ZapretTxnResult{Ok=false,Code="ZAPRET_EXCLUSION_FAILED",Detail=ex.Message};
   }
  }

  static bool CompensateFailedApply(ZapretTransactionState txn,ZapretWalStore store,List<ZapretFileBackup> preSnapshot,string cause) {
   try{
    txn.Operation="Apply";
    txn.Phase="Compensating";
    txn.LastErrorCode=cause;
    txn.UpdatedUtc=DateTime.UtcNow.ToString("o");
    store.SetTxn(txn);
    try{store.Persist();}catch{}
    bool allCompensated=true;
    for(int i=txn.Files.Count-1;i>=0;i--){
     var ftxn=txn.Files[i];
     if(ftxn.State=="Planned"||ftxn.State=="Compensated"){
      ftxn.State="Compensated";
      continue;
     }
     if(!CompensateOrRollbackTxnFile(ftxn,out string err)){
      allCompensated=false;
      ftxn.State="PartialUnknown";
      txn.LastErrorCode=err;
     }else{
      ftxn.State="Compensated";
     }
    }
    if(allCompensated){
     store.Files.Clear();
     if(preSnapshot!=null)store.Files.AddRange(preSnapshot);
     store.SetTxn(null);
     store.Persist();
     return true;
    }
    txn.Phase="Partial";
    txn.UpdatedUtc=DateTime.UtcNow.ToString("o");
    store.SetTxn(txn);
    try{store.Persist();}catch{}
    return false;
   }catch{
    try{txn.Phase="Partial";store.SetTxn(txn);store.Persist();}catch{}
    return false;
   }
  }

  internal static ZapretTxnResult ReconcilePendingZapretTransaction(UserConflictBackup backup,string journalPath=null) {
   var store=new ZapretWalStore{
    Files=backup.ZapretFiles,
    GetTxn=()=>backup.ZapretTransaction,
    SetTxn=t=>{backup.ZapretTransaction=t;},
    Persist=()=>{SaveUserBackup(backup,journalPath);}
   };
   return ReconcilePendingZapretTransaction(store);
  }

  static ZapretTxnResult ReconcilePendingZapretTransaction(ZapretWalStore store) {
   var txn=store.GetTxn();
   if(txn==null)return new ZapretTxnResult{Ok=true,Code="CONFLICT_RESOLVED"};
   if(txn.Phase=="Partial"){
    // Try to finish compensating any uncompensated files in Partial/Apply state before reporting failure.
    bool recovered=true;
    foreach(var ftxn in txn.Files){
     if(ftxn.State=="Compensated"||ftxn.State=="RolledBack")continue;
     if(ftxn.State=="Planned"&&!PlannedFileMatchesPostimage(ftxn)){ftxn.State="Compensated";continue;}
     if(!CompensateOrRollbackTxnFile(ftxn,out string err)){recovered=false;txn.LastErrorCode=err;}
     else ftxn.State="Compensated";
    }
    if(!recovered){
     txn.UpdatedUtc=DateTime.UtcNow.ToString("o");
     try{store.Persist();}catch{}
     return new ZapretTxnResult{Ok=false,Code="ZAPRET_PARTIAL_RECOVERY_REQUIRED",Detail=txn.LastErrorCode,RecoverablePartial=true};
    }
    if(txn.Operation=="Apply"&&txn.PreSnapshot!=null){
     store.Files.Clear();
     store.Files.AddRange(txn.PreSnapshot.Select(CloneZapretBackup));
    }
    store.SetTxn(null);
    store.Persist();
    return new ZapretTxnResult{Ok=true,Code="CONFLICT_RESOLVED",Compensated=true};
   }
   if(txn.Operation=="Apply"&&(txn.Phase=="Applying"||txn.Phase=="Compensating")){
    txn.Phase="Compensating";
    bool allOk=true;
    for(int i=txn.Files.Count-1;i>=0;i--){
     var ftxn=txn.Files[i];
     if(ftxn.State=="Compensated")continue;
     if(ftxn.State=="Planned"&&!PlannedFileMatchesPostimage(ftxn)){
      ftxn.State="Compensated";
      continue;
     }
     if(!CompensateOrRollbackTxnFile(ftxn,out string err)){
      allOk=false;ftxn.State="PartialUnknown";txn.LastErrorCode=err;
     }else{
      ftxn.State="Compensated";
      if(txn.PreSnapshot==null){
       var existing=store.Files.FirstOrDefault(z=>z.Path.Equals(ftxn.Path,StringComparison.OrdinalIgnoreCase)&&string.Equals(z.TransactionId,txn.TransactionId,StringComparison.Ordinal));
       if(existing!=null&&existing.PreimageSha256==ftxn.PreimageSha256)store.Files.Remove(existing);
      }
     }
    }
    if(!allOk){
     txn.Phase="Partial";
     txn.UpdatedUtc=DateTime.UtcNow.ToString("o");
     store.SetTxn(txn);
     try{store.Persist();}catch{}
     return new ZapretTxnResult{Ok=false,Code="ZAPRET_PARTIAL_RECOVERY_REQUIRED",Detail=txn.LastErrorCode,RecoverablePartial=true};
    }
    if(txn.PreSnapshot!=null){
     store.Files.Clear();
     store.Files.AddRange(txn.PreSnapshot.Select(CloneZapretBackup));
    }
    store.SetTxn(null);
    store.Persist();
    return new ZapretTxnResult{Ok=true,Code="CONFLICT_RESOLVED",Compensated=true};
   }
   if(txn.Operation=="Rollback"&&txn.Phase=="RollingBack"){
    bool allOk=true;
    foreach(var ftxn in txn.Files){
     if(ftxn.State=="RolledBack")continue;
     if(!CompensateOrRollbackTxnFile(ftxn,out string err)){allOk=false;ftxn.State="PartialUnknown";txn.LastErrorCode=err;}
     else{
      ftxn.State="RolledBack";
      store.Files.RemoveAll(z=>z.Path.Equals(ftxn.Path,StringComparison.OrdinalIgnoreCase));
     }
    }
    if(!allOk){
     txn.Phase="Partial";txn.UpdatedUtc=DateTime.UtcNow.ToString("o");
     store.SetTxn(txn);try{store.Persist();}catch{}
     return new ZapretTxnResult{Ok=false,Code="ZAPRET_ROLLBACK_FAILED",Detail=txn.LastErrorCode};
    }
    store.SetTxn(null);store.Persist();
    return new ZapretTxnResult{Ok=true,Code="CONFLICT_ROLLBACK_DONE"};
   }
   return new ZapretTxnResult{Ok=false,Code="ZAPRET_PARTIAL_RECOVERY_REQUIRED",Detail="Unknown pending Zapret transaction phase: "+txn.Phase,RecoverablePartial=true};
  }

  static bool PlannedFileMatchesPostimage(ZapretFileTxn ftxn) {
   if(ftxn==null||string.IsNullOrEmpty(ftxn.PostimageSha256))return false;
   return TryReadZapretFileSafe(ftxn.Path,out bool curExisted,out _,out string curSha,out _,out _)&&
          curExisted&&string.Equals(curSha,ftxn.PostimageSha256,StringComparison.Ordinal);
  }

  static bool CompensateOrRollbackTxnFile(ZapretFileTxn ftxn,out string err) {
   err=null;
   if(ftxn==null){return true;}
   var entry=new ZapretFileBackup{
    Path=ftxn.Path,
    Existed=ftxn.Existed,
    OriginalContent=ftxn.OriginalContent,
    OriginalHasBom=ftxn.OriginalHasBom,
    PreimageSha256=ftxn.PreimageSha256,
    PostimageSha256=ftxn.PostimageSha256,
    AddedLines=ftxn.AddedLines??Array.Empty<string>(),
    ConfirmedApplied=true,
    DirIdentity=ftxn.DirIdentity,
    FileIdentity=ftxn.FileIdentity,
    TransactionId=null
   };
   return RollbackSingleZapretEntry(entry,out err,isCompensation:true);
  }

  static void UpsertConfirmedZapretBackup(List<ZapretFileBackup> list,ZapretFileTxn ftxn,string txnId,string restorePolicy){
   var existing=list.FirstOrDefault(z=>z.Path.Equals(ftxn.Path,StringComparison.OrdinalIgnoreCase));
   if(existing==null){
    list.Add(new ZapretFileBackup{
     Path=ftxn.Path,
     Existed=ftxn.Existed,
     OriginalContent=ftxn.OriginalContent,
     OriginalHasBom=ftxn.OriginalHasBom,
     RestorePolicy=restorePolicy,
     TransactionId=txnId,
     PreimageSha256=ftxn.PreimageSha256,
     PostimageSha256=ftxn.PostimageSha256,
     AddedLines=ftxn.AddedLines??Array.Empty<string>(),
     ConfirmedApplied=true,
     DirIdentity=ftxn.DirIdentity,
     FileIdentity=ftxn.FileIdentity
    });
   }else{
    if(!string.IsNullOrEmpty(existing.PostimageSha256)&&!string.Equals(ftxn.PreimageSha256,existing.PostimageSha256,StringComparison.Ordinal)){
     existing.UserDrifted=true;
    }
    existing.PostimageSha256=ftxn.PostimageSha256;
    existing.ConfirmedApplied=true;
    existing.TransactionId=txnId;
    if(!string.Equals(existing.RestorePolicy,"RestoreOnDisconnect",StringComparison.Ordinal))existing.RestorePolicy=restorePolicy;
    existing.FileIdentity=ftxn.FileIdentity;
    if(!string.IsNullOrEmpty(ftxn.DirIdentity))existing.DirIdentity=ftxn.DirIdentity;
    existing.AddedLines=(existing.AddedLines??Array.Empty<string>()).Concat(ftxn.AddedLines??Array.Empty<string>()).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
   }
  }

  static ZapretFileBackup CloneZapretBackup(ZapretFileBackup b)=>new ZapretFileBackup{
   Path=b.Path,Existed=b.Existed,OriginalContent=b.OriginalContent,OriginalHasBom=b.OriginalHasBom,RestorePolicy=b.RestorePolicy,
   TransactionId=b.TransactionId,PreimageSha256=b.PreimageSha256,PostimageSha256=b.PostimageSha256,
   AddedLines=(b.AddedLines??Array.Empty<string>()).ToArray(),ConfirmedApplied=b.ConfirmedApplied,
   DirIdentity=b.DirIdentity,FileIdentity=b.FileIdentity,UserDrifted=b.UserDrifted
  };

  static bool RollbackSingleZapretEntry(ZapretFileBackup z,out string err,bool isCompensation=false) {
   err=null;
   if(z==null)return true;
   // Never overwrite or delete unless this backup was verified applied.
   if(!z.ConfirmedApplied||string.IsNullOrEmpty(z.PostimageSha256)){
    err="ZAPRET_UNVERIFIED_LEGACY_BACKUP";
    return false;
   }
   try{
    string fullPath=Path.GetFullPath(z.Path);
    string listsDir=Path.GetDirectoryName(fullPath);
    PatcherNativeIo.VerifyNoReparseInPath(listsDir,allowMissingTail:true);
    if(!string.IsNullOrEmpty(z.DirIdentity)&&Directory.Exists(listsDir)){
     string curDirId=GetDirectoryIdentity(listsDir);
     if(string.IsNullOrEmpty(curDirId)||!string.Equals(curDirId,z.DirIdentity,StringComparison.Ordinal)){
      err="ZAPRET_DIR_IDENTITY_MISMATCH";
      return false;
     }
    }
    if(!TryReadZapretFileSafe(fullPath,out bool curExisted,out byte[] curBytes,out string curSha,out string curFileId,out string readErr)){
     err="ZAPRET_ROLLBACK_READ_FAILED:"+readErr;
     return false;
    }
    // Already absent when file originally did not exist: idempotent clean state.
    if(!curExisted&&!z.Existed)return true;
    // Absent when original file existed: external deletion -> cannot fabricate missing file safely if it wasn't ours.
    if(!curExisted&&z.Existed){
     if(isCompensation){err="ZAPRET_PREIMAGE_MISSING_ON_COMPENSATE";return false;}
     err="ZAPRET_PREIMAGE_MISSING_EXTERNALLY";
     return false;
    }
    // Exact preimage match: already restored.
    if(!string.IsNullOrEmpty(z.PreimageSha256)&&string.Equals(curSha,z.PreimageSha256,StringComparison.Ordinal)){
     return true;
    }
    // Exact postimage match (without intervening user edits): safe full rollback / compensation.
    if(!z.UserDrifted&&string.Equals(curSha,z.PostimageSha256,StringComparison.Ordinal)){
#if TESTS
     ZapretWalFaultHook?.Invoke("rollback-before-write|"+Path.GetFileName(fullPath));
#endif
     if(!z.Existed){
      if(!TryReadZapretFileSafe(fullPath,out bool stillExisted,out _,out string liveSha,out _,out _)||!stillExisted||!string.Equals(liveSha,curSha,StringComparison.Ordinal)){err="ZAPRET_TOCTOU_DESTINATION_MISMATCH";return false;}
      File.Delete(fullPath);
      if(File.Exists(fullPath)){err="ZAPRET_DELETE_VERIFY_FAILED";return false;}
     }else{
      byte[] preBody=new UTF8Encoding(false).GetBytes(z.OriginalContent??"");
      byte[] preBytes=z.OriginalHasBom?new byte[]{0xEF,0xBB,0xBF}.Concat(preBody).ToArray():preBody;
      WriteBytesAtomicWithReadback(fullPath,preBytes,z.PreimageSha256,out _,expectedDestinationSha256:curSha);
     }
#if TESTS
     ZapretWalFaultHook?.Invoke("rollback-after-write-before-journal|"+Path.GetFileName(fullPath));
#endif
     return true;
    }

    // External drift detected: attempt strictly surgical removal of confirmed AddedLines only.
    if(!TryBuildSurgicalRemovalBytes(curBytes,z.AddedLines,out byte[] surgicalBytes,out string surgicalSha,out string driftErr)){
     err=driftErr;
     return false;
    }
#if TESTS
    ZapretWalFaultHook?.Invoke("rollback-before-write|"+Path.GetFileName(fullPath));
#endif
    WriteBytesAtomicWithReadback(fullPath,surgicalBytes,surgicalSha,out _,expectedDestinationSha256:curSha);
#if TESTS
    ZapretWalFaultHook?.Invoke("rollback-after-write-before-journal|"+Path.GetFileName(fullPath));
#endif
    return true;
   }catch(Exception ex){
    err=ex.Message;
    return false;
   }
  }

  static bool TryBuildSurgicalRemovalBytes(byte[] curBytes,string[] addedLines,out byte[] outBytes,out string outSha,out string err) {
   outBytes=null;outSha=null;err=null;
   if(addedLines==null||addedLines.Length==0){err="ZAPRET_DRIFT_AMBIGUOUS_NO_ADDED_LINES";return false;}
   bool hasBom=curBytes.Length>=3&&curBytes[0]==0xEF&&curBytes[1]==0xBB&&curBytes[2]==0xBF;
   int offset=hasBom?3:0;
   string text;
   try{
    var strictUtf8=new UTF8Encoding(false,true);
    text=strictUtf8.GetString(curBytes,offset,curBytes.Length-offset);
   }catch{
    err="ZAPRET_DRIFT_NON_UTF8";
    return false;
   }
   string nl=text.Contains("\r\n")?"\r\n":"\n";
   bool trailingNl=text.EndsWith("\n",StringComparison.Ordinal);
   string[] rawLines=text.Replace("\r\n","\n").Split('\n');
   int effectiveLen=(trailingNl&&rawLines.Length>0&&rawLines[rawLines.Length-1]=="")?rawLines.Length-1:rawLines.Length;

   var targetCounts=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
   foreach(string raw in addedLines){
    string k=(raw??"").Trim();
    if(string.IsNullOrEmpty(k)){err="ZAPRET_DRIFT_AMBIGUOUS_EMPTY_ADDED";return false;}
    targetCounts[k]=targetCounts.TryGetValue(k,out int c)?c+1:1;
   }

   // Count exact standalone line matches vs comment-bearing / modified matches.
   var exactIndices=new List<int>();
   var foundCounts=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
   for(int i=0;i<effectiveLen;i++){
    string trimmed=rawLines[i].Trim();
    if(targetCounts.ContainsKey(trimmed)){
     foundCounts[trimmed]=foundCounts.TryGetValue(trimmed,out int c)?c+1:1;
     exactIndices.Add(i);
     continue;
    }
    string noComment=rawLines[i].Split('#')[0].Trim();
    if(targetCounts.ContainsKey(noComment)){
     err="ZAPRET_DRIFT_AMBIGUOUS_MODIFIED_LINE:"+noComment;
     return false;
    }
   }
   // If any added line appears more than expected or none of our added lines remain intact -> ambiguous drift, keep file untouched.
   if(exactIndices.Count==0){err="ZAPRET_DRIFT_AMBIGUOUS_ADDED_LINES_MISSING";return false;}
   foreach(var kv in foundCounts){
    if(kv.Value>targetCounts[kv.Key]){err="ZAPRET_DRIFT_AMBIGUOUS_DUPLICATE_LINE:"+kv.Key;return false;}
   }
   if(foundCounts.Count!=targetCounts.Count){
    err="ZAPRET_DRIFT_AMBIGUOUS_PARTIAL_MODIFICATION";
    return false;
   }

   var removeSet=new HashSet<int>(exactIndices);
   var kept=new List<string>();
   for(int i=0;i<effectiveLen;i++){
    if(!removeSet.Contains(i))kept.Add(rawLines[i]);
   }
   string rebuilt=string.Join(nl,kept);
   if(kept.Count>0&&trailingNl)rebuilt+=nl;
   byte[] body=new UTF8Encoding(false).GetBytes(rebuilt);
   outBytes=hasBom?new byte[]{0xEF,0xBB,0xBF}.Concat(body).ToArray():body;
   outSha=PatcherNativeIo.Sha256Hex(outBytes);
   return true;
  }

  static bool TryReadZapretFileSafe(string fullPath,out bool existed,out byte[] bytes,out string sha256,out string fileIdentity,out string err) {
   existed=false;bytes=Array.Empty<byte>();sha256="";fileIdentity=null;err=null;
   try{
#if TESTS
    if(ZapretWalFaultHook!=null)ZapretWalFaultHook("read-file|"+Path.GetFileName(fullPath));
#endif
    string canonical=Path.GetFullPath(fullPath);
    PatcherNativeIo.VerifyNoReparseInPath(canonical,allowMissingTail:true);
    using(var probe=CreateFileW(canonical,FileReadAttributes,FileShareAll,IntPtr.Zero,OpenExisting,FileFlagOpenReparsePoint,IntPtr.Zero)){
     if(probe.IsInvalid){
      int win32=Marshal.GetLastWin32Error();
      if(win32==2||win32==3){existed=false;return true;} // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND
      err="Win32="+win32;
      return false;
     }
     PatcherNativeIo.AssertHandleNotReparse(probe,canonical,expectDirectory:false);
     fileIdentity=GetIdentityFromHandle(probe);
    }
    existed=true;
    bytes=PatcherNativeIo.ReadAllBytesSafe(canonical,out sha256);
    return true;
   }catch(Exception ex){
    existed=true;
    err=ex.Message;
    return false;
   }
  }

  static void WriteBytesAtomicWithReadback(string path,byte[] content,string expectedSha256,out string fileIdentity,string expectedDestinationSha256=null,bool expectAbsent=false) {
   string fullPath=Path.GetFullPath(path);
   PatcherNativeIo.VerifyNoReparseInPath(fullPath,allowMissingTail:true);
   string tmp=fullPath+"."+Guid.NewGuid().ToString("N")+".tmp";
   byte[] bytes=content??Array.Empty<byte>();
   try{
    using(var h=CreateFileW(tmp,GenericWriteAccess,FileShareNone,IntPtr.Zero,CreateNewDisposition,FileFlagWriteThrough|FileFlagOpenReparsePoint,IntPtr.Zero)){
     if(h.IsInvalid){int w32=Marshal.GetLastWin32Error();throw new IOException("Create temp failed Win32="+w32);}
     using var fs=new FileStream(h,FileAccess.Write,4096,isAsync:false);
     fs.Write(bytes,0,bytes.Length);
     fs.Flush(true);
    }
    for(int attempt=0;;attempt++){
     try{
      if(expectAbsent&&File.Exists(fullPath))throw new IOException("ZAPRET_TOCTOU_DESTINATION_MISMATCH");
      if(!expectAbsent&&!string.IsNullOrEmpty(expectedDestinationSha256)){
       if(!File.Exists(fullPath))throw new IOException("ZAPRET_TOCTOU_DESTINATION_MISMATCH");
       string liveDestSha;
       try{liveDestSha=PatcherNativeIo.ComputeSha256Safe(fullPath);}catch(Exception rex){throw new IOException("ZAPRET_TOCTOU_DESTINATION_MISMATCH",rex);}
       if(!string.Equals(liveDestSha,expectedDestinationSha256,StringComparison.Ordinal))throw new IOException("ZAPRET_TOCTOU_DESTINATION_MISMATCH");
      }
      if(File.Exists(fullPath))File.Replace(tmp,fullPath,null,true);
      else File.Move(tmp,fullPath);
      break;
     }catch(Exception ex) when((ex is IOException||ex is UnauthorizedAccessException)&&attempt<5&&!(ex is IOException ie&&ie.Message=="ZAPRET_TOCTOU_DESTINATION_MISMATCH")){
      System.Threading.Thread.Sleep(25*(attempt+1));
     }
    }
    byte[] rb=PatcherNativeIo.ReadAllBytesSafe(fullPath,out string actualSha);
    if(!string.IsNullOrEmpty(expectedSha256)&&!string.Equals(actualSha,expectedSha256,StringComparison.Ordinal)){
     throw new IOException("ZAPRET_READBACK_SHA_MISMATCH");
    }
    using var hInfo=CreateFileW(fullPath,FileReadAttributes,FileShareAll,IntPtr.Zero,OpenExisting,FileFlagOpenReparsePoint,IntPtr.Zero);
    fileIdentity=!hInfo.IsInvalid?GetIdentityFromHandle(hInfo):null;
   }finally{try{if(File.Exists(tmp))File.Delete(tmp);}catch{}}
  }

  static string DecodeUtf8Exact(byte[] bytes,out bool hadBom){
   hadBom=bytes!=null&&bytes.Length>=3&&bytes[0]==0xEF&&bytes[1]==0xBB&&bytes[2]==0xBF;
   if(bytes==null||bytes.Length==0)return "";
   int off=hadBom?3:0;
   return new UTF8Encoding(false,true).GetString(bytes,off,bytes.Length-off);
  }

  static HashSet<string> ParseZapretNormalizedLines(string text){
   return new HashSet<string>((text??"").Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries).Select(l=>NormalizeZapretEntryForCompare(l.Split('#')[0])),StringComparer.OrdinalIgnoreCase);
  }

  static string NormalizeZapretEntryForCompare(string clean){
   string s=(clean??"").Trim();
   if(s.EndsWith("/32",StringComparison.Ordinal))s=s.Substring(0,s.Length-3);
   else if(s.EndsWith("/128",StringComparison.Ordinal))s=s.Substring(0,s.Length-4);
   return s;
  }

  static string GetDirectoryIdentity(string dirPath){
   try{
    PatcherNativeIo.VerifyNoReparseInPath(dirPath,allowMissingTail:false);
    using var h=CreateFileW(Path.GetFullPath(dirPath),FileReadAttributes,FileShareAll,IntPtr.Zero,OpenExisting,FileFlagBackupSemantics|FileFlagOpenReparsePoint,IntPtr.Zero);
    if(h.IsInvalid)return null;
    PatcherNativeIo.AssertHandleNotReparse(h,dirPath,expectDirectory:true);
    return GetIdentityFromHandle(h);
   }catch{return null;}
  }

  static string GetIdentityFromHandle(SafeFileHandle h){
   if(h==null||h.IsInvalid)return null;
   if(!GetFileInformationByHandle(h,out var info))return null;
   return info.dwVolumeSerialNumber.ToString("X8")+":"+info.nFileIndexHigh.ToString("X8")+info.nFileIndexLow.ToString("X8");
  }

  internal static bool IsSafeAdminUserIdeBackupPath(string path) {
   if(string.IsNullOrWhiteSpace(path))return false;
   try{
    string full=Path.GetFullPath(path);
    if(!string.Equals(Path.GetFileName(full),"settings.json",StringComparison.OrdinalIgnoreCase))return false;
    string userDir=Path.GetDirectoryName(full);
    if(string.IsNullOrEmpty(userDir)||!string.Equals(Path.GetFileName(userDir),"User",StringComparison.OrdinalIgnoreCase))return false;
    string appDir=Path.GetDirectoryName(userDir);
    string appData=Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    if(string.IsNullOrEmpty(appDir)||string.IsNullOrEmpty(appData))return false;
    string appDataFull=Path.GetFullPath(appData).TrimEnd(Path.DirectorySeparatorChar)+Path.DirectorySeparatorChar;
    if(!full.StartsWith(appDataFull,StringComparison.OrdinalIgnoreCase))return false;
    if(!Path.GetFileName(appDir).StartsWith("Antigravity",StringComparison.OrdinalIgnoreCase))return false;
    PatcherNativeIo.VerifyNoReparseInPath(full,allowMissingTail:false);
    return PatcherNativeIo.IsWritableByNonAdmin(full);
   }catch{return false;}
  }

  internal static bool IsSafeAdminUserZapretPath(string path) {
   if(string.IsNullOrWhiteSpace(path))return false;
   try{
    string full=Path.GetFullPath(path);
    string leaf=Path.GetFileName(full);
    if(!string.Equals(leaf,"list-exclude-user.txt",StringComparison.OrdinalIgnoreCase)&&!string.Equals(leaf,"ipset-exclude-user.txt",StringComparison.OrdinalIgnoreCase))return false;
    string listsDir=Path.GetDirectoryName(full);
    if(string.IsNullOrEmpty(listsDir)||!string.Equals(Path.GetFileName(listsDir),"lists",StringComparison.OrdinalIgnoreCase))return false;
    PatcherNativeIo.VerifyNoReparseInPath(listsDir,allowMissingTail:true);
    if(File.Exists(full))return PatcherNativeIo.IsWritableByNonAdmin(full);
    if(Directory.Exists(listsDir))return PatcherNativeIo.IsWritableByNonAdmin(listsDir);
    return false;
   }catch{return false;}
  }

  internal static bool RollbackUserBackup(string backupPath=null,bool onlyRestoreOnDisconnect=false,bool useUserMutex=true,Func<string,bool> entryPathGuard=null) {
   string bp=backupPath??UserBackupPath;
   bool elevatedLiveUserBackup=Program.IsAdmin()&&backupPath==null;
   Func<string,bool> effectiveZapretGuard=entryPathGuard??(elevatedLiveUserBackup?(Func<string,bool>)IsSafeAdminUserZapretPath:null);
   bool allOk=true;
   Action run=()=>{
    var backup=LoadUserBackup(bp,out bool unreadable);
    if(unreadable){allOk=false;return;}
    if(backup==null)return;
    var remaining=new UserConflictBackup();
    if(backup.ProxySaved){
     bool shouldRestore=!onlyRestoreOnDisconnect||string.IsNullOrEmpty(backup.ProxyRestorePolicy)||backup.ProxyRestorePolicy=="RestoreOnDisconnect";
     if(!shouldRestore){
      remaining.ProxySaved=true;remaining.ProxyRestorePolicy=backup.ProxyRestorePolicy;remaining.ProxyEnable=backup.ProxyEnable;remaining.ProxyServer=backup.ProxyServer;remaining.AutoConfigUrl=backup.AutoConfigUrl;
     }else{
      try{
       using var key=Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings",true);
       if(key==null)throw new UnauthorizedAccessException("Internet Settings key unavailable");
       if(backup.ProxyEnable.HasValue)key.SetValue("ProxyEnable",backup.ProxyEnable.Value,RegistryValueKind.DWord);
       if(backup.ProxyServer!=null)key.SetValue("ProxyServer",backup.ProxyServer,RegistryValueKind.String);
       if(backup.AutoConfigUrl!=null)key.SetValue("AutoConfigURL",backup.AutoConfigUrl,RegistryValueKind.String);
       NotifyWinInetProxyChanged();
      }catch{
       allOk=false;
       remaining.ProxySaved=true;remaining.ProxyRestorePolicy=backup.ProxyRestorePolicy;remaining.ProxyEnable=backup.ProxyEnable;remaining.ProxyServer=backup.ProxyServer;remaining.AutoConfigUrl=backup.AutoConfigUrl;
      }
     }
    }
    foreach(var ide in backup.IdeEntries){
     bool shouldRestore=!onlyRestoreOnDisconnect||string.IsNullOrEmpty(ide.RestorePolicy)||ide.RestorePolicy=="RestoreOnDisconnect";
     if(!shouldRestore){remaining.IdeEntries.Add(ide);continue;}
     try{
      if(elevatedLiveUserBackup&&!IsSafeAdminUserIdeBackupPath(ide.Path)){allOk=false;remaining.IdeEntries.Add(ide);continue;}
      if(!File.Exists(ide.Path))continue;
      PatcherNativeIo.VerifyNoReparseInPath(ide.Path,allowMissingTail:false);
      var map=ParseJsonObjectMap(File.ReadAllText(ide.Path,Encoding.UTF8))??new Dictionary<string,JsonElement>();
      if(ide.Existed){using var vdoc=JsonDocument.Parse(ide.OriginalJsonValue);map[ide.Key]=vdoc.RootElement.Clone();}
      else map.Remove(ide.Key);
      WriteTextAtomic(ide.Path,JsonSerializer.Serialize(map,new JsonSerializerOptions{WriteIndented=true}));
     }catch{allOk=false;remaining.IdeEntries.Add(ide);}
    }
    var zapStore=new ZapretWalStore{
     Files=backup.ZapretFiles,
     GetTxn=()=>backup.ZapretTransaction,
     SetTxn=t=>{backup.ZapretTransaction=t;},
     Persist=()=>{SaveUserBackup(backup,bp);}
    };
    allOk&=RollbackZapretWithStore(zapStore,remaining.ZapretFiles,t=>{remaining.ZapretTransaction=t;},onlyRestoreOnDisconnect,effectiveZapretGuard);
    SaveUserBackup(remaining,bp);
   };
   try{
    if(useUserMutex)WithUserBackupLock(run);
    else run();
   }catch{allOk=false;}
   return allOk;
  }

  static bool RollbackZapretWithStore(ZapretWalStore store,List<ZapretFileBackup> remainingFiles,Action<ZapretTransactionState> setRemainingTxn,bool onlyRestoreOnDisconnect,Func<string,bool> entryPathGuard=null) {
   bool allOk=true;
   var pendingTxn=store.GetTxn();
   if(pendingTxn!=null&&entryPathGuard!=null&&pendingTxn.Files!=null&&pendingTxn.Files.Any(f=>!entryPathGuard(f.Path))){
    allOk=false;
    setRemainingTxn(pendingTxn);
   }else{
    var recon=ReconcilePendingZapretTransaction(store);
    if(!recon.Ok){
     allOk=false;
     setRemainingTxn(store.GetTxn());
    }
   }
   foreach(var z in store.Files){
    bool shouldRestore=!onlyRestoreOnDisconnect||string.IsNullOrEmpty(z.RestorePolicy)||z.RestorePolicy=="RestoreOnDisconnect";
    if(!shouldRestore){remainingFiles.Add(z);continue;}
    if((entryPathGuard!=null&&!entryPathGuard(z.Path))||!RollbackSingleZapretEntry(z,out _)){
     allOk=false;
     remainingFiles.Add(z);
    }
   }
   return allOk;
  }

  static void WithUserBackupLock(Action action){
   Mutex m=null;bool acquired=false;
   try{
    m=new Mutex(false,@"Local\"+AppIdentity.StorageName+"UserConflictBackup");
    try{acquired=m.WaitOne(5000);}catch(AbandonedMutexException){acquired=true;}
    if(!acquired)throw new TimeoutException("USER_BACKUP_LOCK_TIMEOUT");
    action();
   }finally{
    if(acquired){try{m?.ReleaseMutex();}catch{}}
    m?.Dispose();
   }
  }

  internal static bool HasUserBackup(string backupPath=null) {
   var b=LoadUserBackup(backupPath,out bool unreadable);
   return unreadable||(b!=null&&(b.ProxySaved||b.IdeEntries.Count>0||b.ZapretFiles.Count>0||b.ZapretTransaction!=null));
  }

  internal static UserConflictBackup LoadUserBackup(string backupPath=null)=>LoadUserBackup(backupPath,out _);

  internal static UserConflictBackup LoadUserBackup(string backupPath,out bool unreadable) {
   unreadable=false;
   string bp=backupPath??UserBackupPath;
   for(int attempt=0;attempt<3;attempt++){
    try{
     if(!File.Exists(bp))return null;
     using var fs=new FileStream(bp,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
     using var sr=new StreamReader(fs,Encoding.UTF8);
     var parsed=JsonSerializer.Deserialize<UserConflictBackup>(sr.ReadToEnd());
     if(parsed==null){unreadable=true;return null;}
     return parsed;
    }catch(FileNotFoundException){return null;}
    catch(DirectoryNotFoundException){return null;}
    catch(IOException) when(attempt<2){System.Threading.Thread.Sleep(20*(attempt+1));}
    catch{unreadable=File.Exists(bp);return null;}
   }
   unreadable=File.Exists(bp);return null;
  }

  internal static void SaveUserBackup(UserConflictBackup backup,string backupPath=null) {
   string bp=backupPath??UserBackupPath;
   if(backup==null||(!backup.ProxySaved&&backup.IdeEntries.Count==0&&backup.ZapretFiles.Count==0&&backup.ZapretTransaction==null)){
    try{if(File.Exists(bp))File.Delete(bp);}catch{}
    return;
   }
   backup.UpdatedUtc=DateTime.UtcNow.ToString("o");
   Directory.CreateDirectory(Path.GetDirectoryName(bp));
   WriteTextAtomic(bp,JsonSerializer.Serialize(backup,new JsonSerializerOptions{WriteIndented=true}));
  }

  static void WriteTextAtomic(string path,string content) {
   PatcherNativeIo.VerifyNoReparseInPath(path,allowMissingTail:true);
   string tmp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
   byte[] bytes=new UTF8Encoding(false).GetBytes(content??"");
   try{
    using(var fs=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough)){fs.Write(bytes,0,bytes.Length);fs.Flush(true);}
    for(int attempt=0;;attempt++){
     try{
      if(File.Exists(path))File.Replace(tmp,path,null,true);else File.Move(tmp,path);
      break;
     }catch(Exception ex) when((ex is IOException||ex is UnauthorizedAccessException)&&attempt<5){
      System.Threading.Thread.Sleep(25*(attempt+1));
     }
    }
    string expected=PatcherNativeIo.Sha256Hex(bytes);
    PatcherNativeIo.ReadAllBytesSafe(path,out string actual);
    if(!string.Equals(actual,expected,StringComparison.Ordinal))throw new IOException("CONFLICT_BACKUP_READBACK_MISMATCH");
   }finally{try{if(File.Exists(tmp))File.Delete(tmp);}catch{}}
  }

  static HashSet<string> ReadLinesSet(string path) {
   var set=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   try{
    if(!File.Exists(path))return set;
    foreach(string line in File.ReadAllLines(path,Encoding.UTF8)){
     string clean=line.Split('#')[0].Trim();
     if(!string.IsNullOrEmpty(clean))set.Add(clean);
    }
   }catch{}
   return set;
  }

  static bool HasRunningProcess(string name) {
   try{var p=Process.GetProcessesByName(name);bool any=p.Length>0;foreach(var x in p)x.Dispose();return any;}
   catch{return false;}
  }

  static string TryGetProcessDirectory(string name) {
   Process[] procs=null;
   try{
    procs=Process.GetProcessesByName(name);
    foreach(var p in procs){
     try{string fn=p.MainModule?.FileName;if(!string.IsNullOrEmpty(fn)){string d=Path.GetDirectoryName(fn);if(d!=null&&Path.GetFileName(d).Equals("bin",StringComparison.OrdinalIgnoreCase))d=Path.GetDirectoryName(d);return d;}}catch{}
    }
   }catch{}
   finally{if(procs!=null)foreach(var p in procs)try{p.Dispose();}catch{}}
   return null;
  }

  const uint GenericWriteAccess=0x40000000;
  const uint FileReadAttributes=0x0080;
  const uint FileShareNone=0;
  const uint FileShareAll=0x00000007;
  const uint CreateNewDisposition=1;
  const uint OpenExisting=3;
  const uint FileFlagBackupSemantics=0x02000000;
  const uint FileFlagOpenReparsePoint=0x00200000;
  const uint FileFlagWriteThrough=0x80000000;

  [StructLayout(LayoutKind.Sequential)]
  struct BY_HANDLE_FILE_INFORMATION {
   public uint dwFileAttributes,ftCreationLow,ftCreationHigh,ftLastAccessLow,ftLastAccessHigh,ftLastWriteLow,ftLastWriteHigh;
   public uint dwVolumeSerialNumber,nFileSizeHigh,nFileSizeLow,nNumberOfLinks,nFileIndexHigh,nFileIndexLow;
  }
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
  static extern SafeFileHandle CreateFileW(string lpFileName,uint dwDesiredAccess,uint dwShareMode,IntPtr lpSecurityAttributes,uint dwCreationDisposition,uint dwFlagsAndAttributes,IntPtr hTemplateFile);
  [DllImport("kernel32.dll",SetLastError=true)]
  static extern bool GetFileInformationByHandle(SafeFileHandle hFile,out BY_HANDLE_FILE_INFORMATION lpFileInformation);

  const uint ScManagerConnect=0x0001;
  const uint ServiceQueryStatus=0x0004;
  const uint ServiceQueryConfig=0x0001;
  const uint ServiceRunningState=0x00000004;
  [StructLayout(LayoutKind.Sequential)]
  struct SERVICE_STATUS {
   public uint dwServiceType,dwCurrentState,dwControlsAccepted,dwWin32ExitCode,dwServiceSpecificExitCode,dwCheckPoint,dwWaitHint;
  }
  [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
  struct QUERY_SERVICE_CONFIG {
   public uint dwServiceType,dwStartType,dwErrorControl;
   public IntPtr lpBinaryPathName,lpLoadOrderGroup;
   public uint dwTagId;
   public IntPtr lpDependencies,lpServiceStartName,lpDisplayName;
  }
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
  static extern IntPtr OpenSCManagerW(string machineName,string databaseName,uint desiredAccess);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
  static extern IntPtr OpenServiceW(IntPtr scm,string serviceName,uint desiredAccess);
  [DllImport("advapi32.dll",SetLastError=true)]
  static extern bool QueryServiceStatus(IntPtr service,out SERVICE_STATUS status);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
  static extern bool QueryServiceConfigW(IntPtr service,IntPtr buffer,int cbBufSize,out int pcbBytesNeeded);
  [DllImport("advapi32.dll",SetLastError=true)]
  static extern bool CloseServiceHandle(IntPtr handle);

  internal static string QueryServiceBinaryPath(string serviceName){
   if(string.IsNullOrWhiteSpace(serviceName))return null;
   IntPtr scm=IntPtr.Zero,svc=IntPtr.Zero,buf=IntPtr.Zero;
   try{
    scm=OpenSCManagerW(null,null,ScManagerConnect);
    if(scm==IntPtr.Zero)return null;
    svc=OpenServiceW(scm,serviceName,ServiceQueryConfig);
    if(svc==IntPtr.Zero)return null;
    QueryServiceConfigW(svc,IntPtr.Zero,0,out int needed);
    if(needed<=0)return null;
    buf=Marshal.AllocHGlobal(needed);
    if(!QueryServiceConfigW(svc,buf,needed,out _))return null;
    var cfg=Marshal.PtrToStructure<QUERY_SERVICE_CONFIG>(buf);
    return cfg.lpBinaryPathName!=IntPtr.Zero?Marshal.PtrToStringUni(cfg.lpBinaryPathName):null;
   }catch{return null;}
   finally{
    if(buf!=IntPtr.Zero)Marshal.FreeHGlobal(buf);
    if(svc!=IntPtr.Zero)try{CloseServiceHandle(svc);}catch{}
    if(scm!=IntPtr.Zero)try{CloseServiceHandle(scm);}catch{}
   }
  }

  internal static string ExtractZapretExeFromCommandLine(string cmd){
   if(string.IsNullOrWhiteSpace(cmd))return null;
   var m=Regex.Match(cmd,"([A-Za-z]:\\\\[^\"\\r\\n]+?\\\\(?:bin\\\\winws2?\\.exe|winws2?\\.exe))",RegexOptions.IgnoreCase);
   return m.Success?Path.GetFullPath(m.Groups[1].Value):null;
  }

  const string TrustedInstallerSid="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

  internal static bool AssertProtectedMachineAcl(string path,bool isDirectory,out string reason){
   reason=null;
   try{
    FileSystemSecurity sec=isDirectory
     ?(FileSystemSecurity)new DirectoryInfo(path).GetAccessControl()
     :(FileSystemSecurity)new FileInfo(path).GetAccessControl();
    var owner=sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
    if(owner==null){reason="Missing ACL owner on "+path;return false;}
    string ownerSid=owner.Value;
    bool trustedOwner=ownerSid=="S-1-5-18"||ownerSid=="S-1-5-32-544"||string.Equals(ownerSid,TrustedInstallerSid,StringComparison.OrdinalIgnoreCase);
    if(!trustedOwner){reason="Untrusted owner SID "+ownerSid+" on "+path;return false;}
    FileSystemRights dangerous=FileSystemRights.WriteData|FileSystemRights.AppendData|FileSystemRights.WriteAttributes|FileSystemRights.WriteExtendedAttributes|FileSystemRights.Delete|FileSystemRights.DeleteSubdirectoriesAndFiles|FileSystemRights.ChangePermissions|FileSystemRights.TakeOwnership;
    const uint genericWriteMask=0x50000000u; // GENERIC_ALL | GENERIC_WRITE
    foreach(FileSystemAccessRule rule in sec.GetAccessRules(true,true,typeof(SecurityIdentifier))){
     if(rule.AccessControlType!=AccessControlType.Allow)continue;
     if((rule.FileSystemRights&dangerous)==0&&(((uint)rule.FileSystemRights)&genericWriteMask)==0)continue;
     string sid=(rule.IdentityReference as SecurityIdentifier)?.Value??"";
     bool allowedCreatorOwner=sid=="S-1-3-0"&&(rule.PropagationFlags&PropagationFlags.InheritOnly)!=0;
     bool allowedAdmin=sid=="S-1-5-18"||sid=="S-1-5-32-544"||string.Equals(sid,TrustedInstallerSid,StringComparison.OrdinalIgnoreCase)||allowedCreatorOwner;
     if(!allowedAdmin){reason="Writable ACL for non-admin SID "+sid+" on "+path;return false;}
    }
    return true;
   }catch(Exception ex){
    reason="ACL check failed on "+path+": "+ex.Message;
    return false;
   }
  }

  static bool AssertProtectedAncestorsBelowRoot(string dir,Func<string,bool,string> checkAcl,out string reason){
   reason=null;
   string full=Path.GetFullPath(dir).TrimEnd('\\');
   string root=(Path.GetPathRoot(full)??"").TrimEnd('\\');
   string cur=Path.GetDirectoryName(full);
   while(!string.IsNullOrEmpty(cur)){
    string norm=cur.TrimEnd('\\');
    if(string.Equals(norm,root,StringComparison.OrdinalIgnoreCase))break;
    string err=checkAcl(cur,true);
    if(!string.IsNullOrEmpty(err)){reason=err;return false;}
    string next=Path.GetDirectoryName(norm);
    if(string.Equals(next,cur,StringComparison.OrdinalIgnoreCase))break;
    cur=next;
   }
   return true;
  }

  internal static ZapretMachineVerification InspectVerifiedMachineZapret(string hklmImagePath,string scmBinaryPath,Func<string,bool,string> customAclChecker=null){
   var v=new ZapretMachineVerification{Ok=false,Code="ZAPRET_INSTALLATION_UNVERIFIED"};
   string hklmExe=ExtractZapretExeFromCommandLine(hklmImagePath);
   string scmExe=ExtractZapretExeFromCommandLine(scmBinaryPath);
   if(string.IsNullOrEmpty(hklmExe)||string.IsNullOrEmpty(scmExe)){
    v.Detail="HKLM ImagePath or SCM binary path missing/unrecognized";
    return v;
   }
   if(!string.Equals(hklmExe,scmExe,StringComparison.OrdinalIgnoreCase)){
    v.Detail="HKLM ImagePath does not match SCM binary path";
    return v;
   }
   string exeDir=Path.GetDirectoryName(scmExe);
   string dir=exeDir;
   if(dir!=null&&Path.GetFileName(dir).Equals("bin",StringComparison.OrdinalIgnoreCase))dir=Path.GetDirectoryName(dir);
   if(string.IsNullOrEmpty(dir)){
    v.Detail="Could not resolve Zapret install directory";
    return v;
   }
   try{
    PatcherNativeIo.VerifyNoReparseInPath(scmExe,allowMissingTail:false);
    PatcherNativeIo.VerifyNoReparseInPath(dir,allowMissingTail:false);
    string listsDir=Path.Combine(dir,"lists");
    PatcherNativeIo.VerifyNoReparseInPath(listsDir,allowMissingTail:true);
    if(!File.Exists(scmExe)){v.Detail="Zapret binary missing on disk";return v;}
    if(!Directory.Exists(dir)){v.Detail="Zapret install dir missing on disk";return v;}
    Func<string,bool,string> checkAcl=customAclChecker??((p,isDir)=>AssertProtectedMachineAcl(p,isDir,out string r)?null:r);
    if(!AssertProtectedAncestorsBelowRoot(dir,checkAcl,out string errAnc)){v.Detail=errAnc;return v;}
    string errExe=checkAcl(scmExe,false);if(!string.IsNullOrEmpty(errExe)){v.Detail=errExe;return v;}
    if(!string.IsNullOrEmpty(exeDir)&&!string.Equals(exeDir,dir,StringComparison.OrdinalIgnoreCase)){
     string errBin=checkAcl(exeDir,true);if(!string.IsNullOrEmpty(errBin)){v.Detail=errBin;return v;}
    }
    string errDir=checkAcl(dir,true);if(!string.IsNullOrEmpty(errDir)){v.Detail=errDir;return v;}
    if(Directory.Exists(listsDir)){
     string errLists=checkAcl(listsDir,true);if(!string.IsNullOrEmpty(errLists)){v.Detail=errLists;return v;}
     foreach(string name in new[]{"list-exclude-user.txt","ipset-exclude-user.txt"}){
      string fp=Path.Combine(listsDir,name);
      if(File.Exists(fp)){
       PatcherNativeIo.VerifyNoReparseInPath(fp,allowMissingTail:false);
       string errFile=checkAcl(fp,false);if(!string.IsNullOrEmpty(errFile)){v.Detail=errFile;return v;}
      }
     }
    }
    v.Ok=true;v.Code="CONFLICT_RESOLVED";v.InstallDir=dir;v.ExePath=scmExe;v.ListsDir=listsDir;
    return v;
   }catch(Exception ex){
    v.Detail=ex.Message;
    return v;
   }
  }

  internal static ZapretMachineVerification InspectLiveMachineZapret(){
   string hklmImg=null;
   try{using var k=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\zapret");if(k!=null)hklmImg=k.GetValue("ImagePath") as string;}catch{}
   string scmBin=QueryServiceBinaryPath("zapret");
   return InspectVerifiedMachineZapret(hklmImg,scmBin);
  }

  internal static object ExecuteElevatedZapretApply(string[] servers,string template,string[] targets,string restorePolicy,string machineRoot,Func<ZapretMachineVerification> verifierOverride=null){
   string bp=MachineZapretBackupPathIn(machineRoot);
   try{
    PatcherNativeIo.VerifyNoReparseInPath(bp,allowMissingTail:true);
   }catch(Exception ex){
    return new{Ok=false,Code="ZAPRET_EXCLUSION_FAILED",Detail=ex.Message,AppliedCount=0};
   }
   var v=verifierOverride!=null?verifierOverride():InspectLiveMachineZapret();
   if(!v.Ok){
    return new{Ok=false,Code=v.Code??"ZAPRET_INSTALLATION_UNVERIFIED",Detail=v.Detail,AppliedCount=0};
   }
   var effectiveServers=new List<string>(servers??Array.Empty<string>());
   if(verifierOverride==null){
    var dnsBudget=System.Diagnostics.Stopwatch.StartNew();
    const int overallBudgetMs=4000;
    foreach(string probeHost in ProfileCatalog.BuiltIn.Targets.Append("cloudcode-pa.googleapis.com").Distinct(StringComparer.OrdinalIgnoreCase)){
     int remainingMs=overallBudgetMs-(int)dnsBudget.ElapsedMilliseconds;
     if(remainingMs<=0)break;
     try{
      using var dnsCts=new CancellationTokenSource(Math.Min(2000,remainingMs));
      foreach(var addr in Dns.GetHostAddressesAsync(probeHost,dnsCts.Token).GetAwaiter().GetResult()){
       if(addr.AddressFamily!=AddressFamily.InterNetwork)continue;
       string ip=addr.ToString();
       if(AddressPolicy.ProtectedDestination(ip)&&!Wire.IsDirectGoogleIpv4(ip)&&!effectiveServers.Contains(ip,StringComparer.Ordinal))effectiveServers.Add(ip);
      }
     }catch{}
    }
   }
   servers=effectiveServers.ToArray();
   var loaded=LoadUserBackup(bp,out bool unreadable);
   if(unreadable){return new{Ok=false,Code="ZAPRET_PARTIAL_RECOVERY_REQUIRED",Detail="Machine zapret-backup.json unreadable",AppliedCount=0};}
   var backup=loaded??new UserConflictBackup();
   var res=ApplyZapretExclusionsTransactional(v.InstallDir,servers,template,targets,backup,restorePolicy??"RestoreOnDisconnect",bp);
   return new{Ok=res.Ok,Code=res.Code,Detail=res.Detail,AppliedCount=res.AppliedCount};
  }

  internal static object ExecuteElevatedZapretRollback(bool onlyRestoreOnDisconnect,string machineRoot,Func<ZapretMachineVerification> verifierOverride=null){
   string bp=MachineZapretBackupPathIn(machineRoot);
   try{
    PatcherNativeIo.VerifyNoReparseInPath(bp,allowMissingTail:true);
   }catch(Exception ex){
    return new{Ok=false,Code="ZAPRET_ROLLBACK_FAILED",Detail=ex.Message,AppliedCount=0};
   }
   if(!HasUserBackup(bp)){
    return new{Ok=true,Code="CONFLICT_ROLLBACK_DONE",Detail="No machine zapret backup entries",AppliedCount=0};
   }
   ZapretMachineVerification verified=null;
   if(verifierOverride!=null){
    verified=verifierOverride();
    if(verified==null||!verified.Ok){
     return new{Ok=false,Code="ZAPRET_ROLLBACK_FAILED",Detail=verified?.Detail??"Machine Zapret verifier rejected rollback",AppliedCount=0};
    }
   }
   Func<string,bool> guard=targetPath=>{
    if(string.IsNullOrWhiteSpace(targetPath))return false;
    try{
     string full=Path.GetFullPath(targetPath);
     PatcherNativeIo.VerifyNoReparseInPath(full,allowMissingTail:true);
     string listsDir=Path.GetDirectoryName(full);
     if(string.IsNullOrEmpty(listsDir))return false;
     if(verified!=null){
      string expectedLists=Path.GetFullPath(verified.ListsDir).TrimEnd('\\');
      return string.Equals(listsDir.TrimEnd('\\'),expectedLists,StringComparison.OrdinalIgnoreCase);
     }
     if(!AssertProtectedAncestorsBelowRoot(listsDir,(p,isDir)=>AssertProtectedMachineAcl(p,isDir,out string r)?null:r,out _))return false;
     if(Directory.Exists(listsDir)&&!AssertProtectedMachineAcl(listsDir,true,out _))return false;
     if(File.Exists(full)&&!AssertProtectedMachineAcl(full,false,out _))return false;
     return true;
    }catch{return false;}
   };
   bool ok=RollbackUserBackup(bp,onlyRestoreOnDisconnect,useUserMutex:false,entryPathGuard:guard);
   return new{Ok=ok,Code=ok?"CONFLICT_ROLLBACK_DONE":"ZAPRET_ROLLBACK_FAILED",Detail=ok?"":"Machine Zapret rollback failed or drift detected",AppliedCount=0};
  }

  internal enum ServiceRunState { Unknown, Running, Stopped }
#if TESTS
  internal static Func<string,ServiceRunState> QueryServiceRunStateOverride;
#endif

  internal static bool IsDnsClientServiceRunning()=>QueryServiceRunState("Dnscache")==ServiceRunState.Running;

  internal static ServiceRunState QueryServiceRunState(string serviceName) {
#if TESTS
   if(QueryServiceRunStateOverride!=null)return QueryServiceRunStateOverride(serviceName);
#endif
   if(string.IsNullOrWhiteSpace(serviceName))return ServiceRunState.Unknown;
   IntPtr scm=IntPtr.Zero,svc=IntPtr.Zero;
   try{
    scm=OpenSCManagerW(null,null,ScManagerConnect);
    if(scm==IntPtr.Zero)return ServiceRunState.Unknown;
    svc=OpenServiceW(scm,serviceName,ServiceQueryStatus);
    if(svc==IntPtr.Zero)return ServiceRunState.Unknown;
    if(!QueryServiceStatus(svc,out var st))return ServiceRunState.Unknown;
    return st.dwCurrentState==ServiceRunningState?ServiceRunState.Running:ServiceRunState.Stopped;
   }catch{return ServiceRunState.Unknown;}
   finally{
    if(svc!=IntPtr.Zero)try{CloseServiceHandle(svc);}catch{}
    if(scm!=IntPtr.Zero)try{CloseServiceHandle(scm);}catch{}
   }
  }

  // Direct Win32 SCM query: locale-independent, zero subprocess spawn, works unelevated with SERVICE_QUERY_STATUS.
  internal static bool IsServiceRunning(string serviceName)=>QueryServiceRunState(serviceName)==ServiceRunState.Running;

  static bool ReadBoolOrInt(object v)=>v is int iv?iv!=0:v is string sv&&(sv.Equals("true",StringComparison.OrdinalIgnoreCase)||sv=="1");

  [DllImport("iphlpapi.dll",SetLastError=true)]
  static extern uint GetExtendedTcpTable(IntPtr table,ref int size,bool order,int af,int tableClass,uint reserved);
  static string FormatIpv4LittleEndian(uint addr) =>
   (addr&0xFF)+"."+((addr>>8)&0xFF)+"."+((addr>>16)&0xFF)+"."+((addr>>24)&0xFF);

  internal static bool IsAgUnlockerLoopbackAddress(uint addrLittleEndian) =>
   (addrLittleEndian&0xFF)==127&&((addrLittleEndian>>8)&0xFF)==65&&((addrLittleEndian>>16)&0xFF)==71;

  static bool TryReadExtendedTcpTable(out IntPtr buf,out int size) {
   buf=IntPtr.Zero;size=0;
   for(int attempt=0;attempt<4;attempt++){
    uint rc=GetExtendedTcpTable(IntPtr.Zero,ref size,false,2,5,0);
    if(size<=4)return false;
    IntPtr mem=Marshal.AllocHGlobal(size);
    rc=GetExtendedTcpTable(mem,ref size,false,2,5,0);
    if(rc==0){buf=mem;return true;}
    Marshal.FreeHGlobal(mem);
    if(rc!=122)return false; // ERROR_INSUFFICIENT_BUFFER
   }
   return false;
  }

  static string[] FindAgDnsLoopbackListeners() {
   var found=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   try{
    if(!TryReadExtendedTcpTable(out IntPtr buf,out int size))return Array.Empty<string>();
    try{
     int count=Marshal.ReadInt32(buf);int rowSize=24;
     for(int i=0;i<count&&4+(i+1)*rowSize<=size;i++){
      IntPtr row=IntPtr.Add(buf,4+i*rowSize);
      int state=Marshal.ReadInt32(row,0);if(state!=2)continue; // MIB_TCP_STATE_LISTEN = 2
      uint lAddr=(uint)Marshal.ReadInt32(row,4);
      int lPort=((Marshal.ReadByte(row,8)<<8)|Marshal.ReadByte(row,9));
      int pid=Marshal.ReadInt32(row,20);
      string procName="pid "+pid;
      try{using var pr=Process.GetProcessById(pid);procName=pr.ProcessName+".exe";}catch{}
      bool isAgDnsProc=procName.Contains("ag_dns",StringComparison.OrdinalIgnoreCase)||procName.Contains("ag_unlocker",StringComparison.OrdinalIgnoreCase);
      if(IsAgUnlockerLoopbackAddress(lAddr)||(isAgDnsProc&&(lAddr&0xFF)==127)){
       found.Add(procName+" @ "+FormatIpv4LittleEndian(lAddr)+":"+lPort);
      }
     }
    }finally{Marshal.FreeHGlobal(buf);}
   }catch{}
   return found.ToArray();
  }

  static string[] FindLoopbackConnectionsToPorts(int[] remotePorts) {
   var found=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   try{
    if(!TryReadExtendedTcpTable(out IntPtr buf,out int size))return Array.Empty<string>();
    try{
     int count=Marshal.ReadInt32(buf);int rowSize=24;
     for(int i=0;i<count&&4+(i+1)*rowSize<=size;i++){
      IntPtr row=IntPtr.Add(buf,4+i*rowSize);
      int state=Marshal.ReadInt32(row,0);if(state!=5)continue; // MIB_TCP_STATE_ESTAB
      uint rAddr=(uint)Marshal.ReadInt32(row,12);
      if((rAddr&0xFF)!=127)continue;
      int rPort=((Marshal.ReadByte(row,16)<<8)|Marshal.ReadByte(row,17));
      if(!IsAgUnlockerLoopbackAddress(rAddr)&&!remotePorts.Contains(rPort))continue;
      int pid=Marshal.ReadInt32(row,20);
      try{using var pr=Process.GetProcessById(pid);found.Add(pr.ProcessName+".exe -> "+FormatIpv4LittleEndian(rAddr)+":"+rPort);}catch{}
     }
    }finally{Marshal.FreeHGlobal(buf);}
   }catch{}
   return found.ToArray();
  }

  static string Str(JsonElement e,string name)=>e.TryGetProperty(name,out var v)&&v.ValueKind==JsonValueKind.String?v.GetString():null;
  static bool Bool(JsonElement e,string name)=>e.TryGetProperty(name,out var v)&&v.ValueKind==JsonValueKind.True;
  static string[] StrArray(JsonElement e,string name){
   if(!e.TryGetProperty(name,out var v)||v.ValueKind!=JsonValueKind.Array)return Array.Empty<string>();
   return v.EnumerateArray().Where(x=>x.ValueKind==JsonValueKind.String).Select(x=>x.GetString()).Where(s=>!string.IsNullOrEmpty(s)).ToArray();
  }
  static string ExtractCode(string json){
   if(string.IsNullOrWhiteSpace(json))return "ENGINE_ERROR";
   try{
    using var doc=JsonDocument.Parse(json);
    string raw=Str(doc.RootElement,"Code");
    if(string.IsNullOrWhiteSpace(raw))return "ENGINE_ERROR";
    var m=Regex.Match(raw,"^[A-Z][A-Z0-9_]+");
    return m.Success?m.Value:raw;
   }
   catch{return "ENGINE_ERROR";}
  }
 }
}
