using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace AGDNS {
 public enum UpdateState {
  NotChecked,
  Checking,
  UpToDate,
  UpdateAvailable,
  AheadOfRelease,
  Error
 }

 public sealed class UpdateCheckResult {
  public UpdateState State;
  public string CurrentVersion="";
  public string LatestVersion="";
  public string ReleaseUrl="";
  public DateTime? CheckedUtc;
  public string ErrorCode="";
  public string AssetName="";
  public string AssetUrl="";
  public long AssetSize;
  public string AssetDigestSha256="";
  public string ChecksumAssetName="";
  public string ChecksumAssetUrl="";
  public string ETag="";
  public string ReleaseName="";
  public string ReleaseNotes="";
  public string PublishedUtc="";
  public string RateLimitResetUtc="";
  public bool NotModified;
  public bool FromCache;
  public bool CanSelfUpdate=>
   State==UpdateState.UpdateAvailable&&
   !string.IsNullOrWhiteSpace(AssetUrl)&&
   (!string.IsNullOrWhiteSpace(ChecksumAssetUrl)||!string.IsNullOrWhiteSpace(AssetDigestSha256));
 }

 public sealed class UpdateProgress {
  public string Stage="";
  public long BytesReceived;
  public long? TotalBytes;
  public int Percent=>TotalBytes.HasValue&&TotalBytes.Value>0?(int)Math.Clamp(BytesReceived*100L/TotalBytes.Value,0,100):-1;
 }

 public sealed class UpdateStageResult {
  public bool Ok;
  public string ErrorCode="";
  public string Detail="";
  public string Version="";
  public string StageDir="";
  public string StagedExePath="";
  public string StagedExeSha256="";
  public string PackageSha256="";
 }

 public static class UpdateChecker {
  public const string RepoUrl="https://github.com/narechiyaprincess/Antigravity-Gemini-DNS";
  public const string ReleasesPageUrl="https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases";
  public const string LatestReleaseApiUrl="https://api.github.com/repos/narechiyaprincess/Antigravity-Gemini-DNS/releases/latest";
  public const string TelegramNewsUrl="https://t.me/sexelysium";
  public const int DefaultAutoCheckIntervalHours=12;
  public const int MinAutoCheckIntervalHours=1,MaxAutoCheckIntervalHours=168;
  public static readonly TimeSpan AutoCheckInterval=TimeSpan.FromHours(DefaultAutoCheckIntervalHours);
  public static readonly TimeSpan RequestTimeout=TimeSpan.FromSeconds(10);
  public static readonly TimeSpan DownloadTimeout=TimeSpan.FromMinutes(3);
  public const int MaxResponseBytes=256*1024;
  public const int MaxChecksumBytes=64*1024;
  public const int MaxReleaseNotesBytes=64*1024;
  public const long MaxPackageBytes=150L*1024*1024;
  const int MaxRedirects=5;
  const int MaxApiRedirects=3;
  const string AllowedApiHost="api.github.com";

  const string AllowedReleaseHost="github.com";
  // The public GitHub repository currently lives at narechiyaprincess/Antigravity-Gemini-DNS.
  // Both Antigravity-Gemini-DNS and AGDNS prefixes remain accepted so releases and self-update
  // keep working seamlessly if the repository is later renamed to AGDNS.
  static readonly string[] AllowedReleasePathPrefixes={
   "/narechiyaprincess/Antigravity-Gemini-DNS/releases/",
   "/narechiyaprincess/AGDNS/releases/"
  };
  static readonly string[] AllowedDownloadPathPrefixes={
   "/narechiyaprincess/Antigravity-Gemini-DNS/releases/download/",
   "/narechiyaprincess/AGDNS/releases/download/"
  };
  static readonly string[] AllowedRedirectHosts={
   "github.com",
   "objects.githubusercontent.com",
   "release-assets.githubusercontent.com",
   "github-releases.githubusercontent.com"
  };
  static readonly Regex Sha256HexRx=new Regex("^[a-fA-F0-9]{64}$",RegexOptions.Compiled);
  static readonly Regex StageDirNameRx=new Regex("^stage-[a-f0-9]{32}$",RegexOptions.Compiled|RegexOptions.IgnoreCase);
  static readonly Regex TrailingNumRx=new Regex("^([^0-9]+)([0-9]+)$",RegexOptions.Compiled);

  public static string UpdatesRootDir=>Path.Combine(AppSettings.UserDataDir,"updates");
  public static string ProtectedUpdatesRootDir=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),AppIdentity.StorageName,"updates");
  public static string LastUpdateErrorLog=>Path.Combine(AppSettings.UserDataDir,"last-update-error.log");

  public static string NormalizeVersion(string raw) {
   string s=(raw??"").Trim();
   if(s.StartsWith("v",StringComparison.OrdinalIgnoreCase))s=s.Substring(1).TrimStart();
   return s;
  }

  public static bool TryParseVersion(string raw,out int[] parts,out string prerelease) {
   parts=null;prerelease="";
   string s=NormalizeVersion(raw);
   if(string.IsNullOrEmpty(s))return false;
   int plus=s.IndexOf('+');
   if(plus>=0)s=s.Substring(0,plus);
   int dash=s.IndexOf('-');
   if(dash>=0){
    prerelease=s.Substring(dash+1).Trim();
    s=s.Substring(0,dash);
   }
   if(string.IsNullOrEmpty(s))return false;
   string[] segs=s.Split('.');
   parts=new int[segs.Length];
   for(int i=0;i<segs.Length;i++){
    if(segs[i].Length==0||!int.TryParse(segs[i],NumberStyles.None,CultureInfo.InvariantCulture,out int n)||n<0){
     parts=null;prerelease="";return false;
    }
    parts[i]=n;
   }
   return true;
  }

  static int ComparePrereleaseIdentifier(string a,string b) {
   bool numA=ulong.TryParse(a,NumberStyles.None,CultureInfo.InvariantCulture,out ulong na);
   bool numB=ulong.TryParse(b,NumberStyles.None,CultureInfo.InvariantCulture,out ulong nb);
   if(numA&&numB)return na.CompareTo(nb);
   if(numA!=numB)return numA?-1:1;
   var ma=TrailingNumRx.Match(a);
   var mb=TrailingNumRx.Match(b);
   if(ma.Success&&mb.Success&&string.Equals(ma.Groups[1].Value,mb.Groups[1].Value,StringComparison.OrdinalIgnoreCase)&&
    ulong.TryParse(ma.Groups[2].Value,NumberStyles.None,CultureInfo.InvariantCulture,out ulong ta)&&
    ulong.TryParse(mb.Groups[2].Value,NumberStyles.None,CultureInfo.InvariantCulture,out ulong tb)){
    int tc=ta.CompareTo(tb);
    if(tc!=0)return tc;
   }
   return string.Compare(a,b,StringComparison.OrdinalIgnoreCase);
  }

  static int ComparePrerelease(string preA,string preB) {
   string[] sa=preA.Split('.');
   string[] sb=preB.Split('.');
   int n=Math.Min(sa.Length,sb.Length);
   for(int i=0;i<n;i++){
    int c=ComparePrereleaseIdentifier(sa[i],sb[i]);
    if(c!=0)return c;
   }
   return sa.Length.CompareTo(sb.Length);
  }

  public static int CompareVersions(string left,string right) {
   if(!TryParseVersion(left,out int[] a,out string preA)||!TryParseVersion(right,out int[] b,out string preB))
    throw new FormatException("Invalid version format.");
   int len=Math.Max(a.Length,b.Length);
   for(int i=0;i<len;i++){
    int av=i<a.Length?a[i]:0;
    int bv=i<b.Length?b[i]:0;
    if(av!=bv)return av<bv?-1:1;
   }
   bool hasA=!string.IsNullOrEmpty(preA),hasB=!string.IsNullOrEmpty(preB);
   if(!hasA&&!hasB)return 0;
   if(!hasA)return 1;
   if(!hasB)return -1;
   return ComparePrerelease(preA,preB);
  }

  public static TimeSpan EffectiveAutoCheckInterval(AppSettings settings) {
   if(settings==null||settings.UpdateCheckIntervalHours<=0)return AutoCheckInterval;
   return TimeSpan.FromHours(Math.Clamp(settings.UpdateCheckIntervalHours,MinAutoCheckIntervalHours,MaxAutoCheckIntervalHours));
  }

  static bool IsInRateLimitBackoff(AppSettings settings,DateTime utcNow) {
   if(settings==null||string.IsNullOrWhiteSpace(settings.LastUpdateRateLimitResetUtc))return false;
   if(!DateTime.TryParse(settings.LastUpdateRateLimitResetUtc,CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind,out DateTime resetUtc))return false;
   if(resetUtc.Kind!=DateTimeKind.Utc)resetUtc=resetUtc.ToUniversalTime();
   if(resetUtc>utcNow.AddHours(2).AddMinutes(1))return false;
   return utcNow<resetUtc;
  }

  public static bool ShouldCheckOnLaunch(AppSettings settings,DateTime utcNow) {
   if(settings==null||!settings.AutoCheckUpdates)return false;
   return !IsInRateLimitBackoff(settings,utcNow);
  }

  public static bool ShouldAutoCheck(AppSettings settings,DateTime utcNow,string currentVersion=null) {
   if(settings==null||!settings.AutoCheckUpdates)return false;
   if(IsInRateLimitBackoff(settings,utcNow))return false;
   if(string.IsNullOrWhiteSpace(settings.LastUpdateCheckUtc))return true;
   if(!DateTime.TryParse(settings.LastUpdateCheckUtc,CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind,out DateTime last))return true;
   if(last.Kind!=DateTimeKind.Utc)last=last.ToUniversalTime();
   if(last>utcNow.AddMinutes(5))return true;
   if(!string.IsNullOrWhiteSpace(settings.LastUpdateLatestVersion)){
    var cached=FromCache(settings,currentVersion??AppInfo.Version);
    // Refresh legacy caches (no ETag) promptly when asset metadata is missing, while throttling live releases without self-update assets to avoid 15-min polling storms.
    if(cached.State==UpdateState.UpdateAvailable&&!cached.CanSelfUpdate&&(string.IsNullOrWhiteSpace(settings.LastUpdateETag)||utcNow-last>=TimeSpan.FromHours(1)))return true;
   }
   return utcNow-last>=EffectiveAutoCheckInterval(settings);
  }

  public static UpdateCheckResult FromCache(AppSettings settings,string currentVersion) {
   string cur=NormalizeVersion(currentVersion);
   if(settings==null||string.IsNullOrWhiteSpace(settings.LastUpdateCheckUtc)||string.IsNullOrWhiteSpace(settings.LastUpdateLatestVersion))
    return new UpdateCheckResult{State=UpdateState.NotChecked,CurrentVersion=cur};
   if(!DateTime.TryParse(settings.LastUpdateCheckUtc,CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind,out DateTime checkedUtc))
    return new UpdateCheckResult{State=UpdateState.NotChecked,CurrentVersion=cur};
   if(checkedUtc.Kind!=DateTimeKind.Utc)checkedUtc=checkedUtc.ToUniversalTime();
   var evaluated=EvaluateVersions(cur,settings.LastUpdateLatestVersion,settings.LastUpdateReleaseUrl,checkedUtc);
   if(evaluated.State==UpdateState.Error)return new UpdateCheckResult{State=UpdateState.NotChecked,CurrentVersion=cur};
   evaluated.AssetName=(settings.LastUpdateAssetName??"").Trim();
   evaluated.AssetUrl=SafeDownloadUrl(settings.LastUpdateAssetUrl);
   evaluated.AssetSize=settings.LastUpdateAssetSize>0&&settings.LastUpdateAssetSize<=MaxPackageBytes?settings.LastUpdateAssetSize:0;
   evaluated.AssetDigestSha256=NormalizeDigestSha256(settings.LastUpdateAssetDigestSha256);
   evaluated.ChecksumAssetName=(settings.LastUpdateChecksumName??"").Trim();
   evaluated.ChecksumAssetUrl=SafeDownloadUrl(settings.LastUpdateChecksumUrl);
   evaluated.ETag=(settings.LastUpdateETag??"").Trim();
   evaluated.ReleaseName=(settings.LastUpdateReleaseName??"").Trim();
   evaluated.ReleaseNotes=NormalizeReleaseNotes(settings.LastUpdateReleaseNotes);
   evaluated.PublishedUtc=NormalizePublishedUtc(settings.LastUpdatePublishedUtc);
   evaluated.FromCache=true;
   return evaluated;
  }

  public static UpdateCheckResult EvaluateVersions(string currentVersion,string latestTag,string releaseUrl,DateTime? checkedUtc) {
   string cur=NormalizeVersion(currentVersion);
   string lat=NormalizeVersion(latestTag);
   string url=SafeReleaseUrl(releaseUrl);
   if(!TryParseVersion(cur,out _,out _)||!TryParseVersion(lat,out _,out _))
    return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,LatestVersion=lat,ReleaseUrl=url,CheckedUtc=checkedUtc,ErrorCode="INVALID_VERSION"};
   int cmp=CompareVersions(cur,lat);
   UpdateState state=cmp<0?UpdateState.UpdateAvailable:cmp==0?UpdateState.UpToDate:UpdateState.AheadOfRelease;
   return new UpdateCheckResult{State=state,CurrentVersion=cur,LatestVersion=lat,ReleaseUrl=url,CheckedUtc=checkedUtc};
  }

  sealed class ReleaseAssetCandidate {
   public string Name="";
   public string Url="";
   public long Size;
   public string DigestSha256="";
  }

  static string NormalizeDigestSha256(string raw) {
   if(string.IsNullOrWhiteSpace(raw))return "";
   string s=raw.Trim();
   if(s.StartsWith("sha256:",StringComparison.OrdinalIgnoreCase))s=s.Substring(7).Trim();
   return Sha256HexRx.IsMatch(s)?s.ToUpperInvariant():"";
  }

  static bool IsExcludedAssetName(string name) {
   string low=name.ToLowerInvariant();
   return low.Contains("source")||low.Contains("-src")||low.Contains("tests")||low.Contains("symbols")||low.Contains(".pdb")||low.Contains("arm64")||low.Contains("win-x86");
  }

  static void PopulateReleaseAssets(JsonElement root,UpdateCheckResult result) {
   if(result==null||!root.TryGetProperty("assets",out var assetsEl)||assetsEl.ValueKind!=JsonValueKind.Array)return;
   var assets=new List<ReleaseAssetCandidate>();
   foreach(var a in assetsEl.EnumerateArray()){
    if(a.ValueKind!=JsonValueKind.Object)continue;
    string name=a.TryGetProperty("name",out var n)&&n.ValueKind==JsonValueKind.String?(n.GetString()??"").Trim():"";
    string dl=a.TryGetProperty("browser_download_url",out var u)&&u.ValueKind==JsonValueKind.String?(u.GetString()??"").Trim():"";
    long size=a.TryGetProperty("size",out var sz)&&sz.ValueKind==JsonValueKind.Number&&sz.TryGetInt64(out long sv)?sv:0;
    string digest=a.TryGetProperty("digest",out var dg)&&dg.ValueKind==JsonValueKind.String?NormalizeDigestSha256(dg.GetString()):"";
    string safeDl=SafeDownloadUrl(dl);
    if(string.IsNullOrEmpty(name)||string.IsNullOrEmpty(safeDl))continue;
    assets.Add(new ReleaseAssetCandidate{Name=name,Url=safeDl,Size=size,DigestSha256=digest});
   }
   if(assets.Count==0)return;
   string exactZip="AGDNS-"+result.LatestVersion+"-win-x64.zip";
   string exactExe="AGDNS-"+result.LatestVersion+"-win-x64.exe";
   // Legacy asset names (AntigravityGeminiDns-*) stay acceptable during the rename transition: an old build
   // publishing under the previous name must remain installable by this checker, and vice versa for one cycle.
   string legacyExactZip="AntigravityGeminiDns-"+result.LatestVersion+"-win-x64.zip";
   string legacyExactExe="AntigravityGeminiDns-"+result.LatestVersion+"-win-x64.exe";
   ReleaseAssetCandidate chosen=
    assets.FirstOrDefault(x=>string.Equals(x.Name,exactZip,StringComparison.OrdinalIgnoreCase))??
    assets.FirstOrDefault(x=>string.Equals(x.Name,legacyExactZip,StringComparison.OrdinalIgnoreCase))??
    assets.FirstOrDefault(x=>x.Name.EndsWith(".zip",StringComparison.OrdinalIgnoreCase)&&(x.Name.StartsWith("AGDNS",StringComparison.OrdinalIgnoreCase)||x.Name.StartsWith("AntigravityGeminiDns",StringComparison.OrdinalIgnoreCase))&&x.Name.Contains("win-x64",StringComparison.OrdinalIgnoreCase)&&!IsExcludedAssetName(x.Name))??
    assets.FirstOrDefault(x=>string.Equals(x.Name,"AGDNS.exe",StringComparison.OrdinalIgnoreCase))??
    assets.FirstOrDefault(x=>string.Equals(x.Name,"AntigravityGeminiDns.exe",StringComparison.OrdinalIgnoreCase))??
    assets.FirstOrDefault(x=>string.Equals(x.Name,exactExe,StringComparison.OrdinalIgnoreCase))??
    assets.FirstOrDefault(x=>string.Equals(x.Name,legacyExactExe,StringComparison.OrdinalIgnoreCase));
   // Collision: two assets sharing the chosen name but pointing at different URLs is ambiguous payload — refuse.
   if(chosen!=null){
    var twins=assets.Where(x=>string.Equals(x.Name,chosen.Name,StringComparison.OrdinalIgnoreCase)).ToList();
    if(twins.Count>1&&twins.Select(x=>x.Url).Distinct(StringComparer.OrdinalIgnoreCase).Count()>1)chosen=null;
   }
   if(chosen!=null){
    result.AssetName=chosen.Name;
    result.AssetUrl=chosen.Url;
    result.AssetSize=chosen.Size;
    result.AssetDigestSha256=chosen.DigestSha256;
   }
   ReleaseAssetCandidate sums=
    assets.FirstOrDefault(x=>string.Equals(x.Name,"SHA256SUMS.txt",StringComparison.OrdinalIgnoreCase))??
    assets.FirstOrDefault(x=>string.Equals(x.Name,"SHA256SUMS",StringComparison.OrdinalIgnoreCase))??
    (chosen!=null?assets.FirstOrDefault(x=>string.Equals(x.Name,chosen.Name+".sha256",StringComparison.OrdinalIgnoreCase)):null);
   if(sums!=null){
    result.ChecksumAssetName=sums.Name;
    result.ChecksumAssetUrl=sums.Url;
   }
  }

  static string NormalizeReleaseNotes(string raw) {
   if(string.IsNullOrEmpty(raw))return "";
   string s=raw.Replace("\r\n","\n").Replace("\r","\n").Replace("\n","\r\n").Trim();
   if(s.Length==0)return "";
   if(Encoding.UTF8.GetByteCount(s)<=MaxReleaseNotesBytes)return s;
   int len=s.Length;
   int lo=0,hi=len;
   while(lo<hi){
    int mid=(lo+hi+1)/2;
    if(Encoding.UTF8.GetByteCount(s.AsSpan(0,mid))<=MaxReleaseNotesBytes)lo=mid;
    else hi=mid-1;
   }
   if(lo>0&&lo<s.Length&&char.IsHighSurrogate(s[lo-1])&&char.IsLowSurrogate(s[lo]))lo--;
   return s.Substring(0,lo).TrimEnd();
  }

  static string NormalizePublishedUtc(string raw) {
   if(string.IsNullOrWhiteSpace(raw))return "";
   if(!DateTime.TryParse(raw.Trim(),CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind,out DateTime dt))return "";
   if(dt.Kind!=DateTimeKind.Utc)dt=dt.ToUniversalTime();
   return dt.ToString("O",CultureInfo.InvariantCulture);
  }

  public static UpdateCheckResult ParseGitHubReleaseJson(string json,string currentVersion,DateTime utcNow) {
   string cur=NormalizeVersion(currentVersion);
   if(string.IsNullOrWhiteSpace(json))
    return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="INVALID_RESPONSE"};
   try {
    using var doc=JsonDocument.Parse(json);
    var root=doc.RootElement;
    if(root.ValueKind!=JsonValueKind.Object)
     return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="INVALID_RESPONSE"};
    bool isDraft=root.TryGetProperty("draft",out var d)&&d.ValueKind==JsonValueKind.True;
    bool isPre=root.TryGetProperty("prerelease",out var p)&&p.ValueKind==JsonValueKind.True;
    if(isDraft||isPre)
     return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="NO_STABLE_RELEASE"};
    string tag=root.TryGetProperty("tag_name",out var t)&&t.ValueKind==JsonValueKind.String?t.GetString():null;
    if(string.IsNullOrWhiteSpace(tag))
     return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="INVALID_RESPONSE"};
    string htmlUrl=root.TryGetProperty("html_url",out var u)&&u.ValueKind==JsonValueKind.String?u.GetString():null;
    var evaluated=EvaluateVersions(cur,tag,htmlUrl,utcNow);
    if(evaluated.State!=UpdateState.Error){
     PopulateReleaseAssets(root,evaluated);
     evaluated.ReleaseName=root.TryGetProperty("name",out var nm)&&nm.ValueKind==JsonValueKind.String?(nm.GetString()??"").Trim():"";
     evaluated.ReleaseNotes=root.TryGetProperty("body",out var bd)&&bd.ValueKind==JsonValueKind.String?NormalizeReleaseNotes(bd.GetString()):"";
     evaluated.PublishedUtc=root.TryGetProperty("published_at",out var pa)&&pa.ValueKind==JsonValueKind.String?NormalizePublishedUtc(pa.GetString()):"";
    }
    return evaluated;
   }catch(JsonException){
    return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="INVALID_RESPONSE"};
   }
  }

  public static string SafeReleaseUrl(string url) {
   if(!string.IsNullOrWhiteSpace(url)&&Uri.TryCreate(url.Trim(),UriKind.Absolute,out var uri)&&
    uri.Scheme==Uri.UriSchemeHttps&&string.IsNullOrEmpty(uri.UserInfo)&&uri.Port==443&&
    uri.Host.Equals(AllowedReleaseHost,StringComparison.OrdinalIgnoreCase)&&
    (uri.AbsolutePath.Equals("/narechiyaprincess/AGDNS/releases",StringComparison.OrdinalIgnoreCase)||
     uri.AbsolutePath.Equals("/narechiyaprincess/Antigravity-Gemini-DNS/releases",StringComparison.OrdinalIgnoreCase)||
     AllowedReleasePathPrefixes.Any(p=>uri.AbsolutePath.StartsWith(p,StringComparison.OrdinalIgnoreCase))))
    return uri.AbsoluteUri;
   return ReleasesPageUrl;
  }

  public static string SafeDownloadUrl(string url) {
   if(!string.IsNullOrWhiteSpace(url)&&Uri.TryCreate(url.Trim(),UriKind.Absolute,out var uri)&&
    uri.Scheme==Uri.UriSchemeHttps&&string.IsNullOrEmpty(uri.UserInfo)&&uri.Port==443&&
    uri.Host.Equals(AllowedReleaseHost,StringComparison.OrdinalIgnoreCase)&&
    AllowedDownloadPathPrefixes.Any(p=>uri.AbsolutePath.StartsWith(p,StringComparison.OrdinalIgnoreCase)))
    return uri.AbsoluteUri;
   return "";
  }

  public static bool IsSafeAssetRedirectUri(Uri uri) {
   if(uri==null||!uri.IsAbsoluteUri||uri.Scheme!=Uri.UriSchemeHttps||!string.IsNullOrEmpty(uri.UserInfo)||uri.Port!=443)return false;
   return AllowedRedirectHosts.Any(h=>uri.Host.Equals(h,StringComparison.OrdinalIgnoreCase));
  }

  public static bool TryParseSha256Sums(string text,string assetName,out string sha256) {
   sha256="";
   if(string.IsNullOrWhiteSpace(text)||string.IsNullOrWhiteSpace(assetName))return false;
   string target=Path.GetFileName(assetName.Trim());
   foreach(string rawLine in text.TrimStart('\uFEFF').Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries)){
    string line=rawLine.Trim().TrimStart('\uFEFF');
    if(line.Length<66||line.StartsWith("#",StringComparison.Ordinal))continue;
    int sp=0;
    while(sp<line.Length&&!char.IsWhiteSpace(line[sp]))sp++;
    if(sp!=64)continue;
    string hash=line.Substring(0,64);
    if(!Sha256HexRx.IsMatch(hash))continue;
    string rest=line.Substring(sp).Trim();
    if(rest.StartsWith("*",StringComparison.Ordinal))rest=rest.Substring(1).TrimStart();
    if(rest.StartsWith("./",StringComparison.Ordinal)||rest.StartsWith(".\\",StringComparison.Ordinal))rest=rest.Substring(2);
    string entryName=Path.GetFileName(rest.Replace('\\','/'));
    if(string.Equals(entryName,target,StringComparison.OrdinalIgnoreCase)){
     sha256=hash.ToUpperInvariant();
     return true;
    }
   }
   return false;
  }

  // O5-02 closed update descriptor: signed provenance is verified separately from the byte hash.
  // No production trust root exists until K03, so verification fail-closes (NO_TRUST_ROOT) unless the
  // caller pins a key; DEV/tests pin a locally generated test root only.
  public sealed class UpdateDescriptor {
   public string Schema="",Channel="",Version="",Platform="",Publisher="",Sha256="",MinVersion="",MaxVersion="",IssuedUtc="",ExpiresUtc="",Signature="";
   public long Size,Sequence;
  }
  static readonly HashSet<string> DescriptorFields=new HashSet<string>(StringComparer.Ordinal){"schema","channel","version","platform","publisher","size","sha256","minVersion","maxVersion","sequence","issuedUtc","expiresUtc","signature"};
  public static bool TryParseUpdateDescriptor(string json,out UpdateDescriptor d) {
   d=null;if(string.IsNullOrWhiteSpace(json))return false;
   try{
    using var doc=JsonDocument.Parse(json);var r=doc.RootElement;if(r.ValueKind!=JsonValueKind.Object)return false;
    var seenFields=new HashSet<string>(StringComparer.Ordinal);
    foreach(var p in r.EnumerateObject()){if(!DescriptorFields.Contains(p.Name)||!seenFields.Add(p.Name))return false;}
    string S(string n)=>r.TryGetProperty(n,out var v)&&v.ValueKind==JsonValueKind.String?v.GetString()??"":null;
    bool L(string n,out long v){v=0;return r.TryGetProperty(n,out var e)&&e.ValueKind==JsonValueKind.Number&&e.TryGetInt64(out v);}
    string schema=S("schema"),channel=S("channel"),version=S("version"),platform=S("platform"),publisher=S("publisher"),sha=S("sha256"),min=S("minVersion"),max=S("maxVersion"),issued=S("issuedUtc"),expires=S("expiresUtc"),sig=S("signature");
    if(schema!="agdns-update-descriptor"||string.IsNullOrWhiteSpace(channel)||string.IsNullOrWhiteSpace(publisher))return false;
    if(platform!="win-x64"||sha==null||NormalizeDigestSha256(sha)==""||!L("size",out long size)||size<=0||!L("sequence",out long seq)||seq<0)return false;
    if(version==null||!TryParseVersion(version,out _,out _)||min==null||!TryParseVersion(min,out _,out _)||max==null||!TryParseVersion(max,out _,out _))return false;
    if(string.IsNullOrWhiteSpace(issued)||string.IsNullOrWhiteSpace(expires)||string.IsNullOrWhiteSpace(sig))return false;
    d=new UpdateDescriptor{Schema=schema,Channel=channel,Version=NormalizeVersion(version),Platform=platform,Publisher=publisher,Size=size,Sha256=NormalizeDigestSha256(sha),MinVersion=NormalizeVersion(min),MaxVersion=NormalizeVersion(max),Sequence=seq,IssuedUtc=issued,ExpiresUtc=expires,Signature=sig};
    return true;
   }catch{return false;}
  }
  internal static string DescriptorCanonical(UpdateDescriptor d)=>string.Join("|",d.Schema,d.Channel,NormalizeVersion(d.Version),d.Platform,d.Publisher,d.Size.ToString(CultureInfo.InvariantCulture),d.Sha256.ToUpperInvariant(),NormalizeVersion(d.MinVersion),NormalizeVersion(d.MaxVersion),d.Sequence.ToString(CultureInfo.InvariantCulture),d.IssuedUtc,d.ExpiresUtc);
  public static bool VerifyUpdateDescriptor(UpdateDescriptor d,byte[] stagedBytes,string expectedChannel,string currentVersion,long lastSequence,DateTime utcNow,string pinnedPublicKeySpkiB64,out string errorCode) {
   errorCode="DESCRIPTOR_INVALID";
   if(d==null||stagedBytes==null||stagedBytes.Length==0)return false;
   if(string.IsNullOrWhiteSpace(pinnedPublicKeySpkiB64)){errorCode="NO_TRUST_ROOT";return false;}
   if(!string.Equals(d.Channel,expectedChannel??"",StringComparison.OrdinalIgnoreCase)){errorCode="DESCRIPTOR_CHANNEL";return false;}
   if(!DateTimeOffset.TryParse(d.ExpiresUtc,CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal,out var exp))return false;
   if(exp.UtcDateTime<=utcNow){errorCode="DESCRIPTOR_EXPIRED";return false;}
   if(d.Sequence<=lastSequence){errorCode="DESCRIPTOR_REPLAY";return false;}
   string cur=NormalizeVersion(currentVersion);
   if(CompareVersions(cur,NormalizeVersion(d.MinVersion))<0||CompareVersions(cur,NormalizeVersion(d.MaxVersion))>0){errorCode="DESCRIPTOR_INCOMPATIBLE";return false;}
   if(stagedBytes.LongLength!=d.Size){errorCode="DESCRIPTOR_SIZE";return false;}
   string actual=Convert.ToHexString(SHA256.HashData(stagedBytes));
   if(!string.Equals(actual,d.Sha256,StringComparison.OrdinalIgnoreCase)){errorCode="DESCRIPTOR_HASH";return false;}
   try{
    using var ecdsa=ECDsa.Create();
    ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(pinnedPublicKeySpkiB64),out _);
    byte[] data=Encoding.UTF8.GetBytes(DescriptorCanonical(d));
    if(!ecdsa.VerifyData(data,Convert.FromBase64String(d.Signature),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation)){errorCode="DESCRIPTOR_SIGNATURE";return false;}
   }catch{errorCode="DESCRIPTOR_SIGNATURE";return false;}
   errorCode="";return true;
  }

  public static bool ValidatePeX64(string filePath,out string reasonCode) {
   reasonCode="";
   try{
    if(string.IsNullOrWhiteSpace(filePath)||!File.Exists(filePath)){reasonCode="INVALID_EXECUTABLE";return false;}
    var fi=new FileInfo(filePath);
    if(fi.Length<512||fi.Length>MaxPackageBytes){reasonCode="INVALID_EXECUTABLE";return false;}
    byte[] head=new byte[(int)Math.Min(4096,fi.Length)];
    using(var fs=new FileStream(filePath,FileMode.Open,FileAccess.Read,FileShare.Read)){
     int got=0;
     while(got<head.Length){
      int n=fs.Read(head,got,head.Length-got);
      if(n<=0)break;
      got+=n;
     }
     if(got<0x40||head[0]!=0x4D||head[1]!=0x5A){reasonCode="INVALID_EXECUTABLE";return false;}
     int peOff=BitConverter.ToInt32(head,0x3C);
     if(peOff<0x40||peOff>fi.Length-26){reasonCode="INVALID_EXECUTABLE";return false;}
     byte[] hdr=new byte[26];
     if(peOff<=got-26){
      Buffer.BlockCopy(head,peOff,hdr,0,26);
     }else{
      fs.Seek(peOff,SeekOrigin.Begin);
      int hGot=0;
      while(hGot<26){
       int n=fs.Read(hdr,hGot,26-hGot);
       if(n<=0)break;
       hGot+=n;
      }
      if(hGot!=26){reasonCode="INVALID_EXECUTABLE";return false;}
     }
     if(hdr[0]!=0x50||hdr[1]!=0x45||hdr[2]!=0||hdr[3]!=0){reasonCode="INVALID_EXECUTABLE";return false;}
     ushort machine=BitConverter.ToUInt16(hdr,4);
     if(machine!=0x8664){reasonCode="UNSUPPORTED_ARCH";return false;}
     ushort optSize=BitConverter.ToUInt16(hdr,20);
     ushort characteristics=BitConverter.ToUInt16(hdr,22);
     ushort optMagic=BitConverter.ToUInt16(hdr,24);
     if((characteristics&0x0002)==0||(characteristics&0x2000)!=0){reasonCode="INVALID_EXECUTABLE";return false;}
     if(optSize<0x70||(long)peOff+24L+optSize>fi.Length||optMagic!=0x020B){reasonCode=optMagic==0x010B?"UNSUPPORTED_ARCH":"INVALID_EXECUTABLE";return false;}
     return true;
    }
   }catch{reasonCode="INVALID_EXECUTABLE";return false;}
  }

  static async Task<HttpResponseMessage> SendWithSafeRedirectsAsync(HttpClient client,string initialUrl,string userAgent,string accept,CancellationToken ct) {
   Uri current=new Uri(initialUrl,UriKind.Absolute);
   for(int hop=0;hop<=MaxRedirects;hop++){
    using var req=new HttpRequestMessage(HttpMethod.Get,current);
    req.Headers.TryAddWithoutValidation("User-Agent",userAgent);
    if(!string.IsNullOrEmpty(accept))req.Headers.TryAddWithoutValidation("Accept",accept);
    var resp=await client.SendAsync(req,HttpCompletionOption.ResponseHeadersRead,ct).ConfigureAwait(false);
    int code=(int)resp.StatusCode;
    if(code==301||code==302||code==303||code==307||code==308){
     var loc=resp.Headers.Location;
     resp.Dispose();
     if(loc==null)throw new InvalidOperationException("UNSAFE_REDIRECT");
     Uri next=loc.IsAbsoluteUri?loc:new Uri(current,loc);
     if(!IsSafeAssetRedirectUri(next))throw new InvalidOperationException("UNSAFE_REDIRECT");
     current=next;
     continue;
    }
    return resp;
   }
   throw new InvalidOperationException("TOO_MANY_REDIRECTS");
  }

  public static bool IsSafeApiRedirectUri(Uri uri) {
   if(uri==null||!uri.IsAbsoluteUri||uri.Scheme!=Uri.UriSchemeHttps||!string.IsNullOrEmpty(uri.UserInfo)||uri.Port!=443||
      !uri.Host.Equals(AllowedApiHost,StringComparison.OrdinalIgnoreCase))return false;
   string p=uri.AbsolutePath??"";
   return p.StartsWith("/repos/narechiyaprincess/Antigravity-Gemini-DNS/",StringComparison.OrdinalIgnoreCase)||
          p.StartsWith("/repos/narechiyaprincess/AGDNS/",StringComparison.OrdinalIgnoreCase)||
          p.StartsWith("/repositories/",StringComparison.OrdinalIgnoreCase);
  }

  static string ExtractETag(HttpResponseMessage resp) {
   if(resp?.Headers==null)return "";
   if(resp.Headers.ETag!=null)return resp.Headers.ETag.ToString().Trim();
   if(resp.Headers.TryGetValues("ETag",out var vals)){
    foreach(string v in vals)if(!string.IsNullOrWhiteSpace(v))return v.Trim();
   }
   return "";
  }

  static string ParseRateLimitResetUtc(HttpResponseMessage resp,DateTime utcNow) {
   if(resp?.Headers==null)return "";
   DateTime? reset=null;
   if(resp.Headers.RetryAfter!=null){
    if(resp.Headers.RetryAfter.Delta.HasValue)reset=utcNow.Add(resp.Headers.RetryAfter.Delta.Value);
    else if(resp.Headers.RetryAfter.Date.HasValue)reset=resp.Headers.RetryAfter.Date.Value.UtcDateTime;
   }
   if(!reset.HasValue&&resp.Headers.TryGetValues("X-RateLimit-Reset",out var vals)){
    foreach(string v in vals){
     if(long.TryParse((v??"").Trim(),NumberStyles.Integer,CultureInfo.InvariantCulture,out long epoch)&&epoch>0){
      reset=DateTimeOffset.FromUnixTimeSeconds(epoch).UtcDateTime;
      break;
     }
    }
   }
   if(!reset.HasValue)return "";
   DateTime minReset=utcNow.AddMinutes(1);
   DateTime maxReset=utcNow.AddHours(2);
   DateTime clamped=reset.Value<minReset?minReset:(reset.Value>maxReset?maxReset:reset.Value);
   return clamped.ToString("O",CultureInfo.InvariantCulture);
  }

  static async Task<HttpResponseMessage> SendApiGetWithSafeRedirectsAsync(HttpClient client,string initialUrl,string userAgent,string ifNoneMatch,CancellationToken ct) {
   Uri current=new Uri(initialUrl,UriKind.Absolute);
   for(int hop=0;hop<=MaxApiRedirects;hop++){
    using var req=new HttpRequestMessage(HttpMethod.Get,current);
    req.Headers.TryAddWithoutValidation("User-Agent",userAgent);
    req.Headers.TryAddWithoutValidation("Accept","application/vnd.github+json");
    req.Headers.TryAddWithoutValidation("X-GitHub-Api-Version","2022-11-28");
    if(!string.IsNullOrWhiteSpace(ifNoneMatch))
     req.Headers.TryAddWithoutValidation("If-None-Match",ifNoneMatch.Trim());
    var resp=await client.SendAsync(req,HttpCompletionOption.ResponseHeadersRead,ct).ConfigureAwait(false);
    int code=(int)resp.StatusCode;
    if(code==301||code==302||code==303||code==307||code==308){
     var loc=resp.Headers.Location;
     resp.Dispose();
     if(loc==null)throw new InvalidOperationException("UNSAFE_REDIRECT");
     Uri next=loc.IsAbsoluteUri?loc:new Uri(current,loc);
     if(!IsSafeApiRedirectUri(next))throw new InvalidOperationException("UNSAFE_REDIRECT");
     current=next;
     continue;
    }
    return resp;
   }
   throw new InvalidOperationException("TOO_MANY_REDIRECTS");
  }

  public sealed class UpdateCheckFlight {
   internal readonly object Gate=new object();
   internal Task<UpdateCheckResult> InFlight;
  }

  static readonly UpdateCheckFlight DefaultCheckFlight=new UpdateCheckFlight();

  public static Task<UpdateCheckResult> CheckSingleFlightAsync(
   string currentVersion,
   CancellationToken ct,
   HttpMessageHandler handlerOverride=null,
   TimeSpan? timeout=null,
   string ifNoneMatch=null,
   UpdateCheckResult cachedOnNotModified=null
  ) {
   if(handlerOverride!=null)
    return CheckAsync(currentVersion,ct,handlerOverride,timeout,ifNoneMatch,cachedOnNotModified);
   return CheckDeduplicatedAsync(
    DefaultCheckFlight,
    token=>CheckAsync(currentVersion,token,null,timeout,ifNoneMatch,cachedOnNotModified),
    ct);
  }

  public static async Task<UpdateCheckResult> CheckDeduplicatedAsync(
   UpdateCheckFlight flight,
   Func<CancellationToken,Task<UpdateCheckResult>> checkFactory,
   CancellationToken ct
  ) {
   if(checkFactory==null)throw new ArgumentNullException(nameof(checkFactory));
   flight??=DefaultCheckFlight;
   Task<UpdateCheckResult> shared;
   lock(flight.Gate){
    shared=flight.InFlight;
    if(shared==null||shared.IsCompleted){
     shared=RunFlightAndClearAsync(flight,checkFactory);
     flight.InFlight=shared;
    }
   }
   return await shared.WaitAsync(ct).ConfigureAwait(false);
  }

  static async Task<UpdateCheckResult> RunFlightAndClearAsync(UpdateCheckFlight flight,Func<CancellationToken,Task<UpdateCheckResult>> checkFactory) {
   try{
    return await checkFactory(CancellationToken.None).ConfigureAwait(false);
   }finally{
    lock(flight.Gate){
     if(flight.InFlight!=null&&flight.InFlight.IsCompleted)flight.InFlight=null;
    }
   }
  }

  public static Task<UpdateCheckResult> CheckAsync(string currentVersion,CancellationToken ct,HttpMessageHandler handlerOverride=null,TimeSpan? timeout=null)=>
   CheckAsync(currentVersion,ct,handlerOverride,timeout,null,null);

  public static async Task<UpdateCheckResult> CheckAsync(string currentVersion,CancellationToken ct,HttpMessageHandler handlerOverride,TimeSpan? timeout,string ifNoneMatch,UpdateCheckResult cachedOnNotModified=null) {
   string cur=NormalizeVersion(currentVersion);
   var callerToken=ct;
   using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);
   deadline.CancelAfter(timeout??RequestTimeout);
   ct=deadline.Token;
   HttpClientHandler ownedHandler=null;
   try {
    HttpMessageHandler handler=handlerOverride;
    if(handler==null){
     ownedHandler=new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,ServerCertificateCustomValidationCallback=CertRevocation.Callback};
     handler=ownedHandler;
    }
    using var client=new HttpClient(handler,disposeHandler:false){Timeout=Timeout.InfiniteTimeSpan};
    string userAgent="AGDNS/"+(string.IsNullOrEmpty(cur)?"1.0":cur);
    string sendETag=string.IsNullOrWhiteSpace(ifNoneMatch)?null:ifNoneMatch.Trim();
    for(int attempt=0;attempt<2;attempt++){
     using var resp=await SendApiGetWithSafeRedirectsAsync(client,LatestReleaseApiUrl,userAgent,sendETag,ct).ConfigureAwait(false);
     if(resp.StatusCode==HttpStatusCode.NotModified){
      bool hasValidCache=cachedOnNotModified!=null&&
       cachedOnNotModified.State!=UpdateState.Error&&
       cachedOnNotModified.State!=UpdateState.NotChecked&&
       !string.IsNullOrWhiteSpace(cachedOnNotModified.LatestVersion)&&
       TryParseVersion(cur,out _,out _)&&
       TryParseVersion(cachedOnNotModified.LatestVersion,out _,out _);
      if(hasValidCache){
       var evaluated=EvaluateVersions(cur,cachedOnNotModified.LatestVersion,cachedOnNotModified.ReleaseUrl,DateTime.UtcNow);
       string respETag=ExtractETag(resp);
       evaluated.ETag=!string.IsNullOrWhiteSpace(respETag)?respETag:(cachedOnNotModified.ETag??"").Trim();
       if(string.IsNullOrWhiteSpace(evaluated.ETag)&&!string.IsNullOrWhiteSpace(sendETag))evaluated.ETag=sendETag;
       evaluated.ReleaseName=(cachedOnNotModified.ReleaseName??"").Trim();
       evaluated.ReleaseNotes=NormalizeReleaseNotes(cachedOnNotModified.ReleaseNotes);
       evaluated.PublishedUtc=NormalizePublishedUtc(cachedOnNotModified.PublishedUtc);
       evaluated.AssetName=(cachedOnNotModified.AssetName??"").Trim();
       evaluated.AssetUrl=SafeDownloadUrl(cachedOnNotModified.AssetUrl);
       evaluated.AssetSize=cachedOnNotModified.AssetSize>0&&cachedOnNotModified.AssetSize<=MaxPackageBytes?cachedOnNotModified.AssetSize:0;
       evaluated.AssetDigestSha256=NormalizeDigestSha256(cachedOnNotModified.AssetDigestSha256);
       evaluated.ChecksumAssetName=(cachedOnNotModified.ChecksumAssetName??"").Trim();
       evaluated.ChecksumAssetUrl=SafeDownloadUrl(cachedOnNotModified.ChecksumAssetUrl);
       evaluated.NotModified=true;
       return evaluated;
      }
      if(!string.IsNullOrWhiteSpace(sendETag)&&attempt==0){
       sendETag=null;
       continue;
      }
      return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="HTTP_304"};
     }
     if(resp.StatusCode==HttpStatusCode.NotFound)
      return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="NO_RELEASE"};
     if(resp.StatusCode==HttpStatusCode.Forbidden||resp.StatusCode==(HttpStatusCode)429){
      string resetUtc=ParseRateLimitResetUtc(resp,DateTime.UtcNow);
      return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="RATE_LIMIT",RateLimitResetUtc=resetUtc};
     }
     if(!resp.IsSuccessStatusCode)
      return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="HTTP_"+(int)resp.StatusCode};
     if(resp.Content.Headers.ContentLength.HasValue&&resp.Content.Headers.ContentLength.Value>MaxResponseBytes)
      return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="RESPONSE_TOO_LARGE"};
     using var stream=await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
     using var ms=new MemoryStream();
     var buf=new byte[8192];int read;
     while((read=await stream.ReadAsync(buf,0,buf.Length,ct).ConfigureAwait(false))>0){
      if(ms.Length+read>MaxResponseBytes)return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="RESPONSE_TOO_LARGE"};
      ms.Write(buf,0,read);
     }
     string body=Encoding.UTF8.GetString(ms.ToArray());
     var parsed=ParseGitHubReleaseJson(body,cur,DateTime.UtcNow);
     if(parsed.State!=UpdateState.Error)parsed.ETag=ExtractETag(resp);
     return parsed;
    }
    return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="UNKNOWN"};
   }catch(OperationCanceledException) when(callerToken.IsCancellationRequested){
    throw;
   }catch(OperationCanceledException){
    return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="TIMEOUT"};
   }catch(InvalidOperationException ex) when(ex.Message=="UNSAFE_REDIRECT"||ex.Message=="TOO_MANY_REDIRECTS"){
    return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode=ex.Message};
   }catch(HttpRequestException){
    return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="NETWORK"};
   }catch{
    return new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=cur,ErrorCode="UNKNOWN"};
   }finally{
    ownedHandler?.Dispose();
   }
  }

  // O5-03 admission guard: evaluated before any network/staging work. A Beta-configured copy of this
  // Stable build is read-only for updates; an unknown channel identity fail-closes the same way.
  public static string UpdateAdmissionRefusal(UpdateCheckResult release,string channel) {
   string ch=(channel??"").Trim().ToLowerInvariant();
   if(ch=="beta")return "BETA_READ_ONLY";
   if(ch!=""&&ch!="stable")return "CHANNEL_UNKNOWN";
   if(release==null||release.State!=UpdateState.UpdateAvailable)return "NO_UPDATE_AVAILABLE";
   if(string.IsNullOrWhiteSpace(release.AssetName))return "ASSET_UNAVAILABLE";
   return "";
  }

  public static async Task<UpdateStageResult> DownloadAndStageAsync(
   UpdateCheckResult release,
   IProgress<UpdateProgress> progress,
   CancellationToken ct,
   HttpMessageHandler handlerOverride=null,
   string updatesRoot=null,
   Func<string,CancellationToken,Task<string>> versionProbeOverride=null,
   TimeSpan? timeout=null,
   string channel=null
  ) {
   string admission=UpdateAdmissionRefusal(release,channel);
   if(admission!="")return new UpdateStageResult{Ok=false,ErrorCode=admission};
   if(string.IsNullOrWhiteSpace(release.LatestVersion)||!TryParseVersion(release.LatestVersion,out _,out _)||
      (!string.IsNullOrWhiteSpace(release.CurrentVersion)&&TryParseVersion(release.CurrentVersion,out _,out _)&&CompareVersions(release.CurrentVersion,release.LatestVersion)>=0))
    return new UpdateStageResult{Ok=false,ErrorCode="NO_UPDATE_AVAILABLE"};
   string safeAssetUrl=SafeDownloadUrl(release.AssetUrl);
   if(string.IsNullOrEmpty(safeAssetUrl)||string.IsNullOrWhiteSpace(release.AssetName))
    return new UpdateStageResult{Ok=false,ErrorCode="ASSET_UNAVAILABLE"};
   string safeSumsUrl=string.IsNullOrWhiteSpace(release.ChecksumAssetUrl)?"":SafeDownloadUrl(release.ChecksumAssetUrl);
   string apiDigest=NormalizeDigestSha256(release.AssetDigestSha256);
   if(string.IsNullOrEmpty(safeSumsUrl)&&string.IsNullOrEmpty(apiDigest))
    return new UpdateStageResult{Ok=false,ErrorCode="CHECKSUM_MISSING"};

   bool useProtectedRoot=string.IsNullOrWhiteSpace(updatesRoot)&&Program.IsAdmin();
   string root=Path.GetFullPath(useProtectedRoot?ProtectedUpdatesRootDir:(string.IsNullOrWhiteSpace(updatesRoot)?UpdatesRootDir:updatesRoot));
   string stageDir=Path.Combine(root,"stage-"+Guid.NewGuid().ToString("N"));
   string partPath=Path.Combine(stageDir,"download.part");
   string stagedExe=Path.Combine(stageDir,"AGDNS.exe");
   bool keepStage=false;
   var callerToken=ct;
   using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);
   deadline.CancelAfter(timeout??DownloadTimeout);
   ct=deadline.Token;
   HttpClientHandler ownedHandler=null;
   try {
    if(useProtectedRoot){
     string parent=Path.GetDirectoryName(root);
     if(!string.IsNullOrEmpty(parent))PatchJournal.EnsureProtectedDirectory(parent);
     PatchJournal.EnsureProtectedDirectory(root);
     PatchJournal.EnsureProtectedDirectory(stageDir);
    }else{
     PatcherNativeIo.VerifyNoReparseInPath(root,allowMissingTail:true);
     Directory.CreateDirectory(stageDir);
     PatcherNativeIo.VerifyNoReparseInPath(stageDir,allowMissingTail:false);
    }
    long estSize=release.AssetSize>0?release.AssetSize:(24L*1024*1024);
    long requiredStageBytes=Math.Max(64L*1024*1024,Math.Min(MaxPackageBytes*2,estSize*3));
    if(!HasSufficientDiskSpace(stageDir,requiredStageBytes))
     return new UpdateStageResult{Ok=false,ErrorCode="INSUFFICIENT_DISK_SPACE"};

    HttpMessageHandler handler=handlerOverride;
    if(handler==null){
     ownedHandler=new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,ServerCertificateCustomValidationCallback=CertRevocation.Callback};
     handler=ownedHandler;
    }
    string ua="AGDNS/"+(string.IsNullOrEmpty(release.CurrentVersion)?AppInfo.Version:release.CurrentVersion);
    using var client=new HttpClient(handler,disposeHandler:false){Timeout=Timeout.InfiniteTimeSpan};

    // 1. Resolve expected SHA-256 fail-closed before trusting any binary bytes.
    string expectedSha="";
    if(!string.IsNullOrEmpty(safeSumsUrl)){
     progress?.Report(new UpdateProgress{Stage="checksum"});
     using var sumResp=await SendWithSafeRedirectsAsync(client,safeSumsUrl,ua,"text/plain, application/octet-stream",ct).ConfigureAwait(false);
     if(sumResp.StatusCode==HttpStatusCode.Forbidden||sumResp.StatusCode==(HttpStatusCode)429)
      return new UpdateStageResult{Ok=false,ErrorCode="RATE_LIMIT"};
     if(!sumResp.IsSuccessStatusCode)
      return new UpdateStageResult{Ok=false,ErrorCode="CHECKSUM_DOWNLOAD_FAILED",Detail="HTTP_"+(int)sumResp.StatusCode};
     if(sumResp.Content.Headers.ContentLength.HasValue&&sumResp.Content.Headers.ContentLength.Value>MaxChecksumBytes)
      return new UpdateStageResult{Ok=false,ErrorCode="CHECKSUM_TOO_LARGE"};
     using var sumStream=await sumResp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
     using var ms=new MemoryStream();
     var sbuf=new byte[4096];int sr;
     while((sr=await sumStream.ReadAsync(sbuf,0,sbuf.Length,ct).ConfigureAwait(false))>0){
      if(ms.Length+sr>MaxChecksumBytes)return new UpdateStageResult{Ok=false,ErrorCode="CHECKSUM_TOO_LARGE"};
      ms.Write(sbuf,0,sr);
     }
     string sumsText=Encoding.UTF8.GetString(ms.ToArray());
     if(!TryParseSha256Sums(sumsText,release.AssetName,out expectedSha))
      return new UpdateStageResult{Ok=false,ErrorCode="CHECKSUM_MISSING"};
     if(!string.IsNullOrEmpty(apiDigest)&&!string.Equals(expectedSha,apiDigest,StringComparison.OrdinalIgnoreCase))
      return new UpdateStageResult{Ok=false,ErrorCode="CHECKSUM_MISMATCH"};
    }else{
     expectedSha=apiDigest;
    }
    if(string.IsNullOrEmpty(expectedSha))
     return new UpdateStageResult{Ok=false,ErrorCode="CHECKSUM_MISSING"};

    // 2. Stream package download with incremental SHA-256 and bounded size.
    progress?.Report(new UpdateProgress{Stage="download",BytesReceived=0,TotalBytes=release.AssetSize>0?release.AssetSize:(long?)null});
    string actualPackageSha;
    using(var pkgResp=await SendWithSafeRedirectsAsync(client,safeAssetUrl,ua,"application/octet-stream",ct).ConfigureAwait(false)){
     if(pkgResp.StatusCode==HttpStatusCode.Forbidden||pkgResp.StatusCode==(HttpStatusCode)429)
      return new UpdateStageResult{Ok=false,ErrorCode="RATE_LIMIT"};
     if(pkgResp.StatusCode==HttpStatusCode.NotFound)
      return new UpdateStageResult{Ok=false,ErrorCode="ASSET_UNAVAILABLE"};
     if(!pkgResp.IsSuccessStatusCode)
      return new UpdateStageResult{Ok=false,ErrorCode="HTTP_"+(int)pkgResp.StatusCode};
     long? totalLen=pkgResp.Content.Headers.ContentLength??(release.AssetSize>0?release.AssetSize:(long?)null);
     if(totalLen.HasValue&&totalLen.Value>MaxPackageBytes)
      return new UpdateStageResult{Ok=false,ErrorCode="PACKAGE_TOO_LARGE"};

     using var netStream=await pkgResp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
     using var fileStream=new FileStream(partPath,FileMode.CreateNew,FileAccess.Write,FileShare.None,65536,FileOptions.WriteThrough);
     using var hasher=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
     byte[] buf=new byte[65536];
     long received=0;
     int read;
     long lastReport=0;
     while((read=await netStream.ReadAsync(buf,0,buf.Length,ct).ConfigureAwait(false))>0){
      received+=read;
      if(received>MaxPackageBytes)return new UpdateStageResult{Ok=false,ErrorCode="PACKAGE_TOO_LARGE"};
      hasher.AppendData(buf,0,read);
      await fileStream.WriteAsync(buf,0,read,ct).ConfigureAwait(false);
      if(received-lastReport>=131072||(totalLen.HasValue&&received>=totalLen.Value)){
       lastReport=received;
       progress?.Report(new UpdateProgress{Stage="download",BytesReceived=received,TotalBytes=totalLen});
      }
     }
     if(pkgResp.Content.Headers.ContentLength.HasValue&&received!=pkgResp.Content.Headers.ContentLength.Value)
      return new UpdateStageResult{Ok=false,ErrorCode="DOWNLOAD_TRUNCATED"};
     fileStream.Flush(true);
     actualPackageSha=Convert.ToHexString(hasher.GetHashAndReset());
    }

    progress?.Report(new UpdateProgress{Stage="verify"});
    if(!string.Equals(actualPackageSha,expectedSha,StringComparison.OrdinalIgnoreCase))
     return new UpdateStageResult{Ok=false,ErrorCode="CHECKSUM_MISMATCH"};

    // 3. Extract AGDNS.exe safely (Zip Slip & bomb guarded) or move standalone EXE.
    if(release.AssetName.EndsWith(".zip",StringComparison.OrdinalIgnoreCase)){
     try{
      using var zip=ZipFile.OpenRead(partPath);
      ZipArchiveEntry exeEntry=null;
      foreach(var entry in zip.Entries){
       string norm=(entry.FullName??"").Replace('\\','/');
       if(norm.StartsWith("/",StringComparison.Ordinal)||norm.Contains("..",StringComparison.Ordinal))
        return new UpdateStageResult{Ok=false,ErrorCode="ARCHIVE_INVALID"};
       if(string.Equals(norm,"AGDNS.exe",StringComparison.OrdinalIgnoreCase)||string.Equals(norm,"AntigravityGeminiDns.exe",StringComparison.OrdinalIgnoreCase)){
        if(exeEntry!=null)return new UpdateStageResult{Ok=false,ErrorCode="ARCHIVE_INVALID"};
        exeEntry=entry;
       }
      }
      if(exeEntry==null||exeEntry.Length<=0||exeEntry.Length>MaxPackageBytes)
       return new UpdateStageResult{Ok=false,ErrorCode="ARCHIVE_MISSING_EXE"};
      using(var es=exeEntry.Open())
      using(var outFs=new FileStream(stagedExe,FileMode.CreateNew,FileAccess.Write,FileShare.None,65536,FileOptions.WriteThrough)){
       byte[] buf=new byte[65536];long total=0;int n;
       while((n=await es.ReadAsync(buf,0,buf.Length,ct).ConfigureAwait(false))>0){
        total+=n;
        if(total>MaxPackageBytes)return new UpdateStageResult{Ok=false,ErrorCode="PACKAGE_TOO_LARGE"};
        await outFs.WriteAsync(buf,0,n,ct).ConfigureAwait(false);
       }
       outFs.Flush(true);
      }
     }catch(InvalidDataException){
      return new UpdateStageResult{Ok=false,ErrorCode="ARCHIVE_INVALID"};
     }
     try{File.Delete(partPath);}catch{}
    }else if(release.AssetName.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)){
     File.Move(partPath,stagedExe);
    }else{
     return new UpdateStageResult{Ok=false,ErrorCode="ASSET_UNAVAILABLE"};
    }

    // 4. Validate extracted PE x64 header and reported --version.
    if(!ValidatePeX64(stagedExe,out string peErr))
     return new UpdateStageResult{Ok=false,ErrorCode=peErr};

    string probedVersion=versionProbeOverride!=null
     ?await versionProbeOverride(stagedExe,ct).ConfigureAwait(false)
     :await ProbeExeVersionAsync(stagedExe,ct).ConfigureAwait(false);
    ct.ThrowIfCancellationRequested();
    if(string.IsNullOrWhiteSpace(probedVersion))
     return new UpdateStageResult{Ok=false,ErrorCode="VERSION_PROBE_FAILED"};
    if(!TryParseVersion(probedVersion,out _,out _)||CompareVersions(probedVersion,release.LatestVersion)!=0)
     return new UpdateStageResult{Ok=false,ErrorCode="VERSION_PROBE_MISMATCH",Detail=probedVersion};

    string stagedExeSha=ComputeFileSha256(stagedExe);
    keepStage=true;
    return new UpdateStageResult{
     Ok=true,
     Version=release.LatestVersion,
     StageDir=stageDir,
     StagedExePath=stagedExe,
     StagedExeSha256=stagedExeSha,
     PackageSha256=actualPackageSha
    };
   }catch(OperationCanceledException) when(callerToken.IsCancellationRequested){
    throw;
   }catch(OperationCanceledException){
    return new UpdateStageResult{Ok=false,ErrorCode="TIMEOUT"};
   }catch(InvalidOperationException ex) when(ex.Message=="UNSAFE_REDIRECT"||ex.Message=="TOO_MANY_REDIRECTS"){
    return new UpdateStageResult{Ok=false,ErrorCode=ex.Message};
   }catch(HttpRequestException){
    return new UpdateStageResult{Ok=false,ErrorCode="NETWORK"};
   }catch(PatcherException ex){
    return new UpdateStageResult{Ok=false,ErrorCode=ex.Code,Detail=ex.Message};
   }catch(Exception ex){
    return new UpdateStageResult{Ok=false,ErrorCode="UPDATE_STAGE_FAILED",Detail=ex.Message};
   }finally{
    ownedHandler?.Dispose();
    if(!keepStage)TryDeleteDirectory(stageDir);
   }
  }

  static async Task<string> ReadBoundedAsync(StreamReader reader,int maxChars,CancellationToken ct) {
   var sb=new StringBuilder();
   var buf=new char[512];
   while(true){
    int n=await reader.ReadAsync(buf.AsMemory(0,buf.Length),ct).ConfigureAwait(false);
    if(n<=0)break;
    int take=Math.Min(n,Math.Max(0,maxChars-sb.Length));
    if(take>0)sb.Append(buf,0,take);
   }
   return sb.ToString();
  }

  static async Task<string> ProbeExeVersionAsync(string exePath,CancellationToken ct) {
   try{
    var psi=new ProcessStartInfo(exePath){
     UseShellExecute=false,CreateNoWindow=true,WindowStyle=ProcessWindowStyle.Hidden,
     RedirectStandardOutput=true,RedirectStandardError=true
    };
    psi.ArgumentList.Add("--version");
    using var proc=Process.Start(psi);
    if(proc==null)return "";
    using var timeoutCts=CancellationTokenSource.CreateLinkedTokenSource(ct);
    timeoutCts.CancelAfter(TimeSpan.FromSeconds(10));
    var outTask=ReadBoundedAsync(proc.StandardOutput,4096,timeoutCts.Token);
    var errTask=ReadBoundedAsync(proc.StandardError,4096,timeoutCts.Token);
    try{
     await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
     if(proc.ExitCode!=0)return "";
     string text=(await outTask.ConfigureAwait(false)??"").Trim();
     try{await errTask.ConfigureAwait(false);}catch{}
     return text;
    }catch{
     try{if(!proc.HasExited){proc.Kill(true);proc.WaitForExit(500);}}catch{}
     return "";
    }
   }catch{return "";}
  }

  public static string ComputeFileSha256(string path) {
   using var fs=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
   using var sha=SHA256.Create();
   return Convert.ToHexString(sha.ComputeHash(fs));
  }

  internal static Func<string,long?> AvailableFreeSpaceOverride { get; set; }
  internal static bool HasSufficientDiskSpace(string path,long requiredBytes) {
   if(requiredBytes<=0)return true;
   try{
    string full=Path.GetFullPath(path);
    long? avail=AvailableFreeSpaceOverride!=null?AvailableFreeSpaceOverride(full):null;
    if(!avail.HasValue){
     string rootPath=Path.GetPathRoot(full);
     if(string.IsNullOrEmpty(rootPath))return true;
     var di=new DriveInfo(rootPath);
     if(!di.IsReady)return true;
     avail=di.AvailableFreeSpace;
    }
    return avail.Value>=requiredBytes;
   }catch{
    // If drive geometry cannot be queried (e.g. UNC/virtual FS), let the actual write decide rather than false-blocking.
    return true;
   }
  }

  public static bool CanReplaceInPlace(string targetExePath,out string reasonCode) {
   reasonCode="";
   if(string.IsNullOrWhiteSpace(targetExePath)||!Path.IsPathFullyQualified(targetExePath)||
    !targetExePath.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)){
    reasonCode="INVALID_TARGET";return false;
   }
   string full=Path.GetFullPath(targetExePath);
   if(!File.Exists(full)){reasonCode="TARGET_MISSING";return false;}
   try{
    PatcherNativeIo.VerifyNoReparseInPath(full,allowMissingTail:false);
   }catch{
    reasonCode="REPARSE_REJECTED";return false;
   }
   string dir=Path.GetDirectoryName(full);
   if(string.IsNullOrEmpty(dir)||!Directory.Exists(dir)){reasonCode="TARGET_MISSING";return false;}
   try{
    string probe=Path.Combine(dir,".agdns-upd-probe-"+Guid.NewGuid().ToString("N")+".tmp");
    using(new FileStream(probe,FileMode.CreateNew,FileAccess.Write,FileShare.None,1,FileOptions.DeleteOnClose)){}
    return true;
   }catch(UnauthorizedAccessException){
    reasonCode="TARGET_NOT_WRITABLE";return false;
   }catch(IOException){
    reasonCode="TARGET_NOT_WRITABLE";return false;
   }
  }

  public static bool TryLaunchApplyUpdate(UpdateStageResult staged,string targetExePath,bool minimized,out string errorCode) {
   errorCode="";
   if(staged==null||!staged.Ok||string.IsNullOrWhiteSpace(staged.StagedExePath)||!File.Exists(staged.StagedExePath)){
    errorCode="STAGED_MISSING";return false;
   }
   if(!CanReplaceInPlace(targetExePath,out errorCode))return false;
   try{
    long parentStartTicks=0;
    try{using var cur=Process.GetCurrentProcess();parentStartTicks=cur.StartTime.ToUniversalTime().Ticks;}catch{}
    var psi=new ProcessStartInfo(staged.StagedExePath){
     UseShellExecute=false,
     WorkingDirectory=Path.GetDirectoryName(staged.StagedExePath)??""
    };
    psi.ArgumentList.Add("--apply-update");
    psi.ArgumentList.Add("--update-target");psi.ArgumentList.Add(Path.GetFullPath(targetExePath));
    psi.ArgumentList.Add("--update-pid");psi.ArgumentList.Add(Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
    if(parentStartTicks>0){psi.ArgumentList.Add("--update-parent-start");psi.ArgumentList.Add(parentStartTicks.ToString(CultureInfo.InvariantCulture));}
    psi.ArgumentList.Add("--update-expected-sha");psi.ArgumentList.Add(staged.StagedExeSha256);
    if(minimized)psi.ArgumentList.Add("--update-minimized");
    var proc=Process.Start(psi);
    if(proc==null){errorCode="HELPER_START_FAILED";return false;}
    proc.Dispose();
    return true;
   }catch{
    errorCode="HELPER_START_FAILED";return false;
   }
  }

  // Post-update readiness ack channel: set from --update-ready-ack/--update-op-id in Program.Main.
  // While pending, MainForm suppresses settings migration and autostart repoint (no writes before commit).
  public static string PendingAckPath="",PendingAckOpId="";
  public static bool UpdateAckPending=>PendingAckPath!=""&&PendingAckOpId!="";
  public static bool TryReadReadyAck(string ackPath,string opId,string expectedSha256) {
   try{
    if(string.IsNullOrWhiteSpace(ackPath)||!File.Exists(ackPath))return false;
    using var doc=JsonDocument.Parse(File.ReadAllText(ackPath));
    var r=doc.RootElement;if(r.ValueKind!=JsonValueKind.Object)return false;
    string gotOp=r.TryGetProperty("OperationId",out var o)&&o.ValueKind==JsonValueKind.String?o.GetString():"";
    string gotSha=r.TryGetProperty("Sha256",out var s)&&s.ValueKind==JsonValueKind.String?s.GetString():"";
    return string.Equals(gotOp,opId,StringComparison.Ordinal)&&string.Equals(gotSha,expectedSha256,StringComparison.OrdinalIgnoreCase);
   }catch{return false;}
  }
  public static void WriteReadyAck() {
   if(!UpdateAckPending)return;
   try{
    string self=Environment.ProcessPath;if(string.IsNullOrEmpty(self))return;
    string json=JsonSerializer.Serialize(new{OperationId=PendingAckOpId,Sha256=ComputeFileSha256(self),Path=self,Pid=Environment.ProcessId});
    string dir=Path.GetDirectoryName(PendingAckPath);if(!string.IsNullOrEmpty(dir))Directory.CreateDirectory(dir);
    using var fs=new FileStream(PendingAckPath,FileMode.Create,FileAccess.Write,FileShare.None);
    byte[] bytes=Encoding.UTF8.GetBytes(json);fs.Write(bytes,0,bytes.Length);fs.Flush(true);
   }catch{}
  }

  // O5-05: autonomous recovery from a durable intent receipt. Runs from any copy (previous EXE),
  // restores only the exact postimage the receipt binds; an externally replaced target is left untouched.
  public static bool RecoverFromReceipt(string receiptPath,out string errorCode) {
   errorCode="RECEIPT_INVALID";
   try{
    if(string.IsNullOrWhiteSpace(receiptPath)||!File.Exists(receiptPath))return false;
    using var doc=JsonDocument.Parse(File.ReadAllText(receiptPath));
    var r=doc.RootElement;if(r.ValueKind!=JsonValueKind.Object)return false;
    string S(string n)=>r.TryGetProperty(n,out var v)&&v.ValueKind==JsonValueKind.String?v.GetString()??"":"";
    var seenRec=new HashSet<string>(StringComparer.Ordinal);
    foreach(var p in r.EnumerateObject())if(!seenRec.Add(p.Name))return false;
    string opId=S("OperationId"),target=S("TargetPath"),oldSha=S("OldSha256"),newSha=S("NewSha256"),backup=S("BackupPath");
    if(opId==""||target==""||backup==""||!Sha256HexRx.IsMatch(oldSha)||!Sha256HexRx.IsMatch(newSha))return false;
    string targetFull=Path.GetFullPath(target),backupFull=Path.GetFullPath(backup);
    // Namespace binding: backup must live beside the target it claims to restore.
    if(!string.Equals(Path.GetDirectoryName(targetFull),Path.GetDirectoryName(backupFull),StringComparison.OrdinalIgnoreCase)||string.Equals(targetFull,backupFull,StringComparison.OrdinalIgnoreCase)){errorCode="RECEIPT_NAMESPACE_MISMATCH";return false;}
    if(!File.Exists(backupFull)){errorCode="RECEIPT_BACKUP_MISSING";return false;}
    if(!string.Equals(ComputeFileSha256(backupFull),oldSha,StringComparison.OrdinalIgnoreCase)){errorCode="RECEIPT_BACKUP_HASH_MISMATCH";return false;}
    string curSha=File.Exists(targetFull)?ComputeFileSha256(targetFull):"";
    if(string.Equals(curSha,oldSha,StringComparison.OrdinalIgnoreCase)){
     // Already original (idempotent re-entry after offline restart): consume backup + receipt.
     try{File.Delete(backupFull);}catch{}
     try{File.Delete(receiptPath);}catch{}
     errorCode="";return true;
    }
    if(!string.Equals(curSha,newSha,StringComparison.OrdinalIgnoreCase)){errorCode="TARGET_EXTERNALLY_CHANGED";return false;}
    var attrs=File.GetAttributes(targetFull);
    if((attrs&FileAttributes.ReadOnly)!=0)File.SetAttributes(targetFull,attrs&~FileAttributes.ReadOnly);
    RetryFileOp(()=>File.Replace(backupFull,targetFull,null,ignoreMetadataErrors:true));
    if(!string.Equals(ComputeFileSha256(targetFull),oldSha,StringComparison.OrdinalIgnoreCase)){errorCode="RECOVERY_VERIFY_FAILED";return false;}
    try{File.Delete(receiptPath);}catch{}
    errorCode="";return true;
   }catch{return false;}
  }

  public static bool ApplyUpdateFromStage(
   string stagedExePath,
   string targetExePath,
   int parentPid,
   string expectedSha256,
   bool launchUpdated,
   bool minimized,
   out string errorCode,
   Action beforeReplaceHook=null,
   string errorLogPath=null,
   long parentStartUtcTicks=0
  ) {
   errorCode="";
   string opId=Guid.NewGuid().ToString("N").Substring(0,12);
   string targetFull=null,stagedFull=null,backupPath=null,newTmpPath=null,origSha=null,receiptPath=null,ackPath=null;
   bool targetSafeToRelaunch=false,targetWasReadOnly=false;
   errorLogPath??=LastUpdateErrorLog;
   string FailEarly(string code,string detail) {
    WriteUpdateErrorLog(errorLogPath,code,detail);
    if(targetSafeToRelaunch&&launchUpdated&&parentPid>0&&!string.IsNullOrWhiteSpace(targetFull)&&File.Exists(targetFull)&&WaitForProcessExit(parentPid,20000,parentStartUtcTicks)){
     TryStartOriginalExe(targetFull,minimized);
    }
    return code;
   }
   try{
    if(!string.IsNullOrWhiteSpace(targetExePath)){try{targetFull=Path.GetFullPath(targetExePath);}catch{}}
    if(string.IsNullOrWhiteSpace(stagedExePath)||!File.Exists(stagedExePath)){errorCode=FailEarly("STAGED_MISSING","Staged executable is missing.");return false;}
    if(string.IsNullOrWhiteSpace(expectedSha256)||!Sha256HexRx.IsMatch(expectedSha256)){errorCode=FailEarly("INVALID_SHA","Expected SHA-256 is invalid.");return false;}
    stagedFull=Path.GetFullPath(stagedExePath);
    targetFull=Path.GetFullPath(targetExePath);
    if(!CanReplaceInPlace(targetFull,out string replaceErr)){errorCode=FailEarly(replaceErr,"Target executable cannot be replaced in place.");return false;}
    targetSafeToRelaunch=true;
    try{PatcherNativeIo.VerifyNoReparseInPath(stagedFull,allowMissingTail:false);}
    catch{errorCode=FailEarly("REPARSE_REJECTED","Staged path contains a reparse point.");return false;}

    string actualStagedSha=ComputeFileSha256(stagedFull);
    if(!string.Equals(actualStagedSha,expectedSha256,StringComparison.OrdinalIgnoreCase)){
     errorCode=FailEarly("STAGED_HASH_MISMATCH","Staged executable hash mismatch.");return false;
    }
    if(!ValidatePeX64(stagedFull,out string peErr)){errorCode=FailEarly(peErr,"Staged executable failed x64 PE validation.");return false;}

    // Wait for parent app instance to exit so target EXE lock is released.
    if(parentPid>0&&!WaitForProcessExit(parentPid,20000,parentStartUtcTicks)){
     errorCode="PARENT_STILL_RUNNING";
     WriteUpdateErrorLog(errorLogPath,errorCode,"The previous instance did not exit.");
     return false;
    }

    string targetDir=Path.GetDirectoryName(targetFull);
    receiptPath=Path.Combine(targetDir,"AGDNS-update-"+opId+".json");
    ackPath=receiptPath+".ack";
    long stagedLen=new FileInfo(stagedFull).Length;
    if(!HasSufficientDiskSpace(targetDir,stagedLen*2+8L*1024*1024)){
     errorCode=FailEarly("INSUFFICIENT_DISK_SPACE","Insufficient free disk space in target directory.");return false;
    }
    backupPath=Path.Combine(targetDir,Path.GetFileName(targetFull)+".old-"+opId+".bak");
    newTmpPath=Path.Combine(targetDir,Path.GetFileName(targetFull)+".new-"+opId+".tmp");

    origSha=ComputeFileSha256(targetFull);
    CopyFileDurable(stagedFull,newTmpPath);
    if(!string.Equals(ComputeFileSha256(newTmpPath),expectedSha256,StringComparison.OrdinalIgnoreCase)){
     errorCode=FailEarly("STAGE_COPY_VERIFY_FAILED","Copied staging executable failed hash verification.");return false;
    }

    // Durable intent receipt before touching the target: after a crash here the backup + receipt are
    // the recovery record (O5-05), deleted only after verified commit or completed rollback.
    try{
     string receiptJson=JsonSerializer.Serialize(new{OperationId=opId,TargetPath=targetFull,OldSha256=origSha,NewSha256=expectedSha256.ToUpperInvariant(),BackupPath=backupPath,StagedPath=stagedFull,CreatedUtc=DateTime.UtcNow.ToString("o")});
     using(var fs=new FileStream(receiptPath,FileMode.CreateNew,FileAccess.Write,FileShare.None)){byte[] bytes=Encoding.UTF8.GetBytes(receiptJson);fs.Write(bytes,0,bytes.Length);fs.Flush(true);}
    }catch{try{File.Delete(receiptPath);}catch{}errorCode=FailEarly("RECEIPT_FAILED","Could not write durable update receipt.");return false;}

    beforeReplaceHook?.Invoke();

    for(int attempt=0;attempt<15;attempt++){
     try{
      if(!string.Equals(ComputeFileSha256(targetFull),origSha,StringComparison.OrdinalIgnoreCase)){
       errorCode="TARGET_CHANGED";
       throw new IOException("The installed executable changed before replacement.");
      }
      var attrs=File.GetAttributes(targetFull);
      if((attrs&FileAttributes.ReadOnly)!=0){
       targetWasReadOnly=true;
       File.SetAttributes(targetFull,attrs&~FileAttributes.ReadOnly);
      }
      // Capture the exact file displaced by this replacement for rollback.
      File.Replace(newTmpPath,targetFull,backupPath,ignoreMetadataErrors:true);
      break;
     }catch(Exception ex) when((ex is IOException||ex is UnauthorizedAccessException)&&errorCode!="TARGET_CHANGED"){
      if(attempt==14||File.Exists(backupPath)){
       if(targetWasReadOnly&&File.Exists(targetFull)){try{File.SetAttributes(targetFull,File.GetAttributes(targetFull)|FileAttributes.ReadOnly);}catch{}}
       throw;
      }
      Thread.Sleep(300);
     }
    }
    if(!string.Equals(ComputeFileSha256(backupPath),origSha,StringComparison.OrdinalIgnoreCase)){
     errorCode="TARGET_CHANGED";
     throw new IOException("The file displaced by replacement had changed.");
    }

    string finalSha=ComputeFileSha256(targetFull);
    if(!string.Equals(finalSha,expectedSha256,StringComparison.OrdinalIgnoreCase)){
     throw new IOException("POST_VERIFY_MISMATCH");
    }

    if(launchUpdated){
     string stageDir=Path.GetDirectoryName(stagedFull);
     var psi=new ProcessStartInfo(targetFull){UseShellExecute=false,WorkingDirectory=targetDir};
     if(!string.IsNullOrWhiteSpace(stageDir)){
      psi.ArgumentList.Add("--post-update-cleanup");
      psi.ArgumentList.Add(stageDir);
     }
     psi.ArgumentList.Add("--update-ready-ack");psi.ArgumentList.Add(ackPath);
     psi.ArgumentList.Add("--update-op-id");psi.ArgumentList.Add(opId);
     if(minimized)psi.ArgumentList.Add("--minimized");
     errorCode="RELAUNCH_FAILED";
     try{if(!string.IsNullOrEmpty(ackPath))File.Delete(ackPath);}catch{}
     using var process=Process.Start(psi)??throw new IOException("Could not start the updated executable.");
     // Readiness is an explicit ack binding OperationId + new EXE hash, never mere process survival.
     bool ready=false;
     var ackDeadline=DateTime.UtcNow.AddSeconds(15);
     while(DateTime.UtcNow<ackDeadline){
      if(process.HasExited)break;
      if(TryReadReadyAck(ackPath,opId,expectedSha256)){ready=true;break;}
      Thread.Sleep(100);
     }
     if(!ready)throw new IOException("UPDATE_NOT_READY");
     errorCode="";
    }
    try{File.Delete(backupPath);}catch{}
    try{File.Delete(receiptPath);}catch{}
    try{File.Delete(ackPath);}catch{}
    try{PatcherNativeIo.VerifyNoReparseInPath(errorLogPath,allowMissingTail:true);if(File.Exists(errorLogPath))File.Delete(errorLogPath);}catch{}
    return true;
   }catch(Exception ex){
    if(string.IsNullOrEmpty(errorCode))errorCode=ex.Message=="POST_VERIFY_MISMATCH"?"POST_VERIFY_MISMATCH":"REPLACE_FAILED";
    WriteUpdateErrorLog(errorLogPath,errorCode,ex.Message);
    if(backupPath!=null&&File.Exists(backupPath)){
     try{
      string curTargetSha=File.Exists(targetFull)?RetryFileFunc(()=>ComputeFileSha256(targetFull)):"";
      if(curTargetSha.Length==0){
       RetryFileOp(()=>File.Move(backupPath,targetFull));
      }else if(string.Equals(curTargetSha,expectedSha256,StringComparison.OrdinalIgnoreCase)){
       RetryFileOp(()=>File.Replace(backupPath,targetFull,null,ignoreMetadataErrors:true));
      }else if(string.Equals(curTargetSha,RetryFileFunc(()=>ComputeFileSha256(backupPath)),StringComparison.OrdinalIgnoreCase)){
       File.Delete(backupPath);
      }else{
       throw new IOException("The installed executable changed during rollback.");
      }
      if(targetWasReadOnly&&File.Exists(targetFull)){try{File.SetAttributes(targetFull,File.GetAttributes(targetFull)|FileAttributes.ReadOnly);}catch{}}
     }catch(Exception rollbackError){
      errorCode="ROLLBACK_FAILED";
      WriteUpdateErrorLog(errorLogPath,errorCode,rollbackError.Message+" Backup: "+Path.GetFileName(backupPath));
      return false;
     }
    }
    // Rollback completed above (backup restored or already-original): the intent receipt has served its purpose.
    try{if(!string.IsNullOrEmpty(receiptPath))File.Delete(receiptPath);}catch{}
    try{if(!string.IsNullOrEmpty(ackPath))File.Delete(ackPath);}catch{}
    if(launchUpdated&&origSha!=null&&errorCode!="TARGET_CHANGED"){
     try{
      if(string.Equals(ComputeFileSha256(targetFull),origSha,StringComparison.OrdinalIgnoreCase)){
       TryStartOriginalExe(targetFull,minimized);
      }
     }catch{}
    }
    return false;
   }finally{
    try{if(!string.IsNullOrEmpty(newTmpPath)&&File.Exists(newTmpPath))File.Delete(newTmpPath);}catch{}
   }
  }

  static void RetryFileOp(Action op) {
   for(int attempt=0;attempt<15;attempt++){
    try{op();return;}
    catch(Exception ex) when((ex is IOException||ex is UnauthorizedAccessException)&&attempt<14){Thread.Sleep(300);}
   }
  }

  static T RetryFileFunc<T>(Func<T> op) {
   for(int attempt=0;;attempt++){
    try{return op();}
    catch(Exception ex) when((ex is IOException||ex is UnauthorizedAccessException)&&attempt<14){Thread.Sleep(300);}
   }
  }

  static void TryStartOriginalExe(string targetFull,bool minimized) {
   try{
    var psi=new ProcessStartInfo(targetFull){UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(targetFull)??""};
    if(minimized)psi.ArgumentList.Add("--minimized");
    Process.Start(psi)?.Dispose();
   }catch{}
  }

  public static int RunApplyUpdateCli(string[] args) {
   string target=null,expectedSha=null;
   int pid=0;
   long parentStart=0;
   bool minimized=false;
   for(int i=1;i<args.Length;i++){
    if(args[i]=="--update-target"&&i+1<args.Length){target=args[++i];}
    else if(args[i]=="--update-pid"&&i+1<args.Length){if(!int.TryParse(args[++i],NumberStyles.None,CultureInfo.InvariantCulture,out pid))return 2;}
    else if(args[i]=="--update-parent-start"&&i+1<args.Length){if(!long.TryParse(args[++i],NumberStyles.None,CultureInfo.InvariantCulture,out parentStart))return 2;}
    else if(args[i]=="--update-expected-sha"&&i+1<args.Length){expectedSha=args[++i];}
    else if(args[i]=="--update-minimized"){minimized=true;}
    else return 2;
   }
   if(string.IsNullOrWhiteSpace(target)||string.IsNullOrWhiteSpace(expectedSha))return 2;
   bool ok=ApplyUpdateFromStage(Environment.ProcessPath,target,pid,expectedSha,launchUpdated:true,minimized:minimized,out string err,parentStartUtcTicks:parentStart);
   if(!ok){try{Console.Error.WriteLine("UPDATE_APPLY_FAILED: "+err);}catch{}}
   return ok?0:1;
  }

  public static string ConsumeLastUpdateError(string errorLogPath=null) {
   string path=string.IsNullOrWhiteSpace(errorLogPath)?LastUpdateErrorLog:errorLogPath;
   try{
    if(!File.Exists(path))return null;
    PatcherNativeIo.VerifyNoReparseInPath(path,allowMissingTail:false);
    string text=File.ReadAllText(path,Encoding.UTF8).Trim();
    try{File.Delete(path);}catch{}
    return string.IsNullOrWhiteSpace(text)?null:text;
   }catch{return null;}
  }

  static bool IsDirectStageChildOfRoot(string full,string root,bool strictGuid=true) {
   string normFull=Path.GetFullPath(full).TrimEnd(Path.DirectorySeparatorChar,Path.AltDirectorySeparatorChar);
   string normRoot=Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar,Path.AltDirectorySeparatorChar);
   string parent=Path.GetDirectoryName(normFull);
   string name=Path.GetFileName(normFull);
   if(string.IsNullOrEmpty(parent)||!string.Equals(parent.TrimEnd(Path.DirectorySeparatorChar,Path.AltDirectorySeparatorChar),normRoot,StringComparison.OrdinalIgnoreCase))return false;
   if(string.IsNullOrEmpty(name))return false;
   return strictGuid?StageDirNameRx.IsMatch(name):Regex.IsMatch(name,@"^stage-[A-Za-z0-9_-]{1,64}$");
  }

  public static void SchedulePostUpdateCleanup(string stageDir,string updatesRoot=null) {
   if(string.IsNullOrWhiteSpace(stageDir))return;
   string full;
   try{full=Path.GetFullPath(stageDir);}catch{return;}
   bool elevatedDefault=string.IsNullOrWhiteSpace(updatesRoot)&&Program.IsAdmin();
   string expectedRoot=!string.IsNullOrWhiteSpace(updatesRoot)
    ?Path.GetFullPath(updatesRoot)
    :Path.GetFullPath(elevatedDefault?ProtectedUpdatesRootDir:UpdatesRootDir);
   if(!IsDirectStageChildOfRoot(full,expectedRoot))return;
   try{
    if(elevatedDefault&&Directory.Exists(expectedRoot))PatchJournal.VerifyVaultDirectoryTrust(expectedRoot);
    PatcherNativeIo.VerifyNoReparseInPath(full,allowMissingTail:true);
   }catch{return;}
   _ = Task.Run(async()=>{
    for(int i=0;i<15;i++){
     if(!Directory.Exists(full))return;
     try{
      if(elevatedDefault)PatchJournal.VerifyVaultDirectoryTrust(expectedRoot);
      PatcherNativeIo.VerifyNoReparseInPath(full,allowMissingTail:false);
      TryDeleteDirectory(full);
     }catch{return;}
     if(!Directory.Exists(full))return;
     await Task.Delay(400).ConfigureAwait(false);
    }
   });
  }

  public static void CleanupStaleStageDirectories(TimeSpan? maxAge=null,string updatesRoot=null) {
   var cutoff=DateTime.UtcNow-(maxAge??TimeSpan.FromHours(1));
   string currentProcDir="";
   try{currentProcDir=Path.GetDirectoryName(Path.GetFullPath(Environment.ProcessPath??""))??"";}catch{}
   bool elevatedDefault=string.IsNullOrWhiteSpace(updatesRoot)&&Program.IsAdmin();
   string root=!string.IsNullOrWhiteSpace(updatesRoot)
    ?Path.GetFullPath(updatesRoot)
    :Path.GetFullPath(elevatedDefault?ProtectedUpdatesRootDir:UpdatesRootDir);
   try{
    if(!Directory.Exists(root))return;
    PatcherNativeIo.VerifyNoReparseInPath(root,allowMissingTail:false);
    if(elevatedDefault)PatchJournal.VerifyVaultDirectoryTrust(root);
    string procNorm=string.IsNullOrEmpty(currentProcDir)?"":(currentProcDir.TrimEnd('\\','/')+Path.DirectorySeparatorChar);
    foreach(string dir in Directory.EnumerateDirectories(root,"stage-*")){
     try{
      string full=Path.GetFullPath(dir);
      if(!IsDirectStageChildOfRoot(full,root,strictGuid:false))continue;
      string fullNorm=full.TrimEnd('\\','/')+Path.DirectorySeparatorChar;
      if(!string.IsNullOrEmpty(procNorm)&&procNorm.StartsWith(fullNorm,StringComparison.OrdinalIgnoreCase))continue;
      PatcherNativeIo.VerifyNoReparseInPath(full,allowMissingTail:false);
      if(Directory.GetLastWriteTimeUtc(full)<cutoff)TryDeleteDirectory(full);
     }catch{}
    }
   }catch{}
  }

  static void CopyFileDurable(string source,string destination) {
   using var src=new FileStream(source,FileMode.Open,FileAccess.Read,FileShare.Read);
   using var dst=new FileStream(destination,FileMode.CreateNew,FileAccess.Write,FileShare.None,65536,FileOptions.WriteThrough);
   src.CopyTo(dst,65536);
   dst.Flush(true);
  }

  static bool WaitForProcessExit(int pid,int timeoutMs,long expectedStartUtcTicks=0) {
   if(pid==Environment.ProcessId)return false;
   try{
    using var p=Process.GetProcessById(pid);
    if(expectedStartUtcTicks>0){
     try{
      long actual=p.StartTime.ToUniversalTime().Ticks;
      if(Math.Abs(actual-expectedStartUtcTicks)>TimeSpan.TicksPerSecond*2)return true; // PID was reused by an unrelated process.
     }catch(System.ComponentModel.Win32Exception){return true;} // Inaccessible reused system/elevated PID.
     catch(InvalidOperationException){return true;}
    }
    return p.WaitForExit(timeoutMs);
   }catch(ArgumentException){return true;} // The parent has already exited.
   catch(InvalidOperationException){return true;}
   catch{return false;}
  }

  static void TryDeleteDirectory(string path) {
   try{if(!string.IsNullOrWhiteSpace(path)&&Directory.Exists(path))Directory.Delete(path,true);}catch{}
  }

  static void WriteUpdateErrorLog(string path,string code,string detail) {
   try{
    PatcherNativeIo.VerifyNoReparseInPath(path,allowMissingTail:true);
    Directory.CreateDirectory(Path.GetDirectoryName(path));
    PatcherNativeIo.VerifyNoReparseInPath(path,allowMissingTail:true);
    File.WriteAllText(path,DateTime.UtcNow.ToString("o")+" "+code+": "+(detail??""),new UTF8Encoding(false));
   }catch{}
  }
 }
}
