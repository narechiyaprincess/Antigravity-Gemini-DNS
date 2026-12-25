#requires -Version 5.1
param(
 [Parameter(Mandatory=$true)][string]$ZipPath,
 [string]$SumsPath='',
 [string]$ExpectedExeSha256='',
 [string]$SourceZipPath='',
 [string]$ExpectedVersion='',
 [string]$SourceManifestPath='',
 [switch]$StrictReleaseSet
)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$allowed=@('AGDNS.exe','LICENSE','docs/licenses/AGDNS-SANS-OFL.txt','docs/licenses/DOTNET-LICENSE.txt','docs/licenses/DOTNET-THIRD-PARTY-NOTICES.txt','docs/licenses/WINDOWS-DESKTOP-LICENSE.txt','docs/licenses/WINDOWS-DESKTOP-THIRD-PARTY-NOTICES.txt','README.md','README.en.md')
$requiredPortable=@('AGDNS.exe','LICENSE','docs/licenses/AGDNS-SANS-OFL.txt','docs/licenses/DOTNET-LICENSE.txt','docs/licenses/DOTNET-THIRD-PARTY-NOTICES.txt','docs/licenses/WINDOWS-DESKTOP-LICENSE.txt','docs/licenses/WINDOWS-DESKTOP-THIRD-PARTY-NOTICES.txt')
$requiredStrict=@('AGDNS.exe','README.md','LICENSE','docs/licenses/AGDNS-SANS-OFL.txt','docs/licenses/DOTNET-LICENSE.txt','docs/licenses/DOTNET-THIRD-PARTY-NOTICES.txt','docs/licenses/WINDOWS-DESKTOP-LICENSE.txt','docs/licenses/WINDOWS-DESKTOP-THIRD-PARTY-NOTICES.txt')
$required=if($StrictReleaseSet){$requiredStrict}else{$requiredPortable}
# Mirrors the package-source.ps1 selection outside Write-SourceManifest inputs (F27).
$sourceExtraRoot=@('README.md','README.en.md','CHANGELOG.md','LICENSE','NOTICE','SECURITY.md','CONTRIBUTING.md','global.json','.gitignore','.gitattributes','.editorconfig','NuGet.Config','nuget.config','Directory.Build.props','Directory.Build.targets','Directory.Packages.props')
$sourceExtraDocs=@('ARCHITECTURE.md','ATTRIBUTION.md','BETA_AND_UPDATES_GUIDE.md','BUILD.md','BUILD_FOOTPRINT_AUDIT.md','BUILD_OPTIMIZATION_REPORT.md','BUILD_REGRESSION_REPORT.md','COMPATIBILITY-IDENTIFIERS.md','INTERFACES.md','NETWORK_COMPATIBILITY_FIELD_TEST.md','RELEASE_SIGNING_GUIDE.md','TESTING.md','TEST_STAND.md')

function Fail([string]$code){ throw ('PACKAGE_CONTRACT_FAIL '+$code) }

function Get-EntrySha256($entryBytes){
  $sha=[Security.Cryptography.SHA256]::Create()
  try{return ([BitConverter]::ToString($sha.ComputeHash($entryBytes)).Replace('-',''))}finally{$sha.Dispose()}
}

function Get-ZipMap([string]$path,[string]$label){
  $zip=[IO.Compression.ZipFile]::OpenRead($path)
  $map=@{}
  try{
    foreach($e in $zip.Entries){
      $n=$e.FullName.Replace('\','/')
      if($n.StartsWith('/') -or $n -match '^[A-Za-z]:' -or $n.Split('/') -contains '..'){Fail ($label+'_UNSAFE_ENTRY '+$n)}
      if($map.ContainsKey($n)){Fail ($label+'_DUPLICATE_ENTRY '+$n)}
      $stream=$e.Open()
      try{$ms=New-Object IO.MemoryStream;try{$stream.CopyTo($ms);$map[$n]=[pscustomobject]@{Length=$e.Length;Bytes=$ms.ToArray()}}finally{$ms.Dispose()}}finally{$stream.Dispose()}
    }
  }finally{$zip.Dispose()}
  return $map
}

function Test-MarkdownLinks($map,[string]$label){
  $names=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach($k in $map.Keys){[void]$names.Add($k)}
  foreach($name in @($map.Keys)){
    if(-not $name.EndsWith('.md',[StringComparison]::OrdinalIgnoreCase)){continue}
    $entry=$map[$name]
    $text=[Text.Encoding]::UTF8.GetString($entry.Bytes)
    foreach($m in [regex]::Matches($text,']\(([^)\s]+)(?:\s+"[^"]*")?\)')){
      $target=$m.Groups[1].Value.Trim().Trim('<','>')
      if([string]::IsNullOrWhiteSpace($target)){continue}
      if($target -match '^[A-Za-z][A-Za-z0-9+.-]*:' -or $target.StartsWith('#') -or $target.StartsWith('/')){continue}
      $pathPart=($target -split '[#?]',2)[0]
      if([string]::IsNullOrWhiteSpace($pathPart)){continue}
      try{$pathPart=[Uri]::UnescapeDataString($pathPart)}catch{}
      $dir=''
      $slash=$name.LastIndexOf('/')
      if($slash -ge 0){$dir=$name.Substring(0,$slash)}
      $joined=if($dir){$dir+'/'+$pathPart}else{$pathPart}
      $parts=New-Object 'System.Collections.Generic.List[string]'
      $escaped=$false
      foreach($seg in $joined.Split('/')){
        if($seg -eq '' -or $seg -eq '.'){continue}
        if($seg -eq '..'){if($parts.Count -eq 0){$escaped=$true;break};$parts.RemoveAt($parts.Count-1);continue}
        $parts.Add($seg)
      }
      $resolved=($parts -join '/')
      if($escaped -or -not $names.Contains($resolved)){Fail ('BROKEN_MD_LINK '+$label+' '+$name+' -> '+$target)}
    }
  }
}

try{
  $zipPath=[IO.Path]::GetFullPath($ZipPath)
  if(-not (Test-Path -LiteralPath $zipPath)){Fail 'ZIP_MISSING'}
  $zipName=[IO.Path]::GetFileName($zipPath)
  if($StrictReleaseSet){
    # F27: strict mode requires a coherent portable name pair; the external EXE pin is
    # enforced after the sums checks below so each failure reports its own reason.
    if($zipName -notmatch '^AGDNS-(.+)-win-x64\.zip$'){Fail ('NAME_PAIR_MISMATCH '+$zipName)}
    $pairVersion=$Matches[1]
    if($ExpectedVersion -and $pairVersion -cne $ExpectedVersion){Fail ('EXPECTED_VERSION_MISMATCH '+$pairVersion+' != '+$ExpectedVersion)}
  }
  $portableMap=Get-ZipMap $zipPath 'PORTABLE'
  $names=@($portableMap.Keys)
  $extra=@($names|Where-Object{$_ -notin $allowed})
  if($extra.Count -gt 0){Fail ('EXTRA_ENTRY '+($extra -join ','))}
  $missing=@($required|Where-Object{$_ -notin $names})
  if($missing.Count -gt 0){Fail ('MISSING_ENTRY '+($missing -join ','))}
  if($StrictReleaseSet -and $names.Count -ne $requiredStrict.Count){Fail 'STRICT_ENTRY_COUNT_MISMATCH'}
  $exe=$portableMap['AGDNS.exe']
  if($null -eq $exe -or $exe.Length -le 0){Fail 'EXE_EMPTY'}
  if($ExpectedExeSha256){
    $inside=Get-EntrySha256 $exe.Bytes
    if($inside -ine $ExpectedExeSha256){Fail 'EXE_HASH_MISMATCH'}
  }
  if($StrictReleaseSet){
    # F27: required documents must be substantial, not merely present.
    if($portableMap['LICENSE'].Length -lt 100){Fail 'LICENSE_TRIVIAL'}
    foreach($n in $requiredStrict){
      if($n.StartsWith('docs/licenses/') -and $portableMap[$n].Length -lt 100){Fail ('NOTICE_TRIVIAL '+$n)}
    }
    if($portableMap['README.md'].Length -lt 1000){Fail 'README_TRIVIAL'}
  }

  $sums=if($SumsPath){[IO.Path]::GetFullPath($SumsPath)}else{Join-Path ([IO.Path]::GetDirectoryName($zipPath)) 'SHA256SUMS.txt'}
  if($StrictReleaseSet -and -not (Test-Path -LiteralPath $sums)){Fail 'SUMS_MISSING'}
  if(Test-Path -LiteralPath $sums){
    $zipHash=(Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
    $srcFull=''
    $srcHash=''
    $srcName=''
    if($SourceZipPath){
      $srcFull=[IO.Path]::GetFullPath($SourceZipPath)
      if(-not (Test-Path -LiteralPath $srcFull)){Fail 'SOURCE_ZIP_MISSING'}
      $srcHash=(Get-FileHash -LiteralPath $srcFull -Algorithm SHA256).Hash
      $srcName=[IO.Path]::GetFileName($srcFull)
    }elseif($StrictReleaseSet){
      $candSrc=Join-Path ([IO.Path]::GetDirectoryName($zipPath)) ($zipName -replace '-win-x64\.zip$','-src.zip')
      if(-not (Test-Path -LiteralPath $candSrc)){Fail 'SOURCE_ZIP_MISSING'}
      $srcFull=$candSrc
      $srcHash=(Get-FileHash -LiteralPath $srcFull -Algorithm SHA256).Hash
      $srcName=[IO.Path]::GetFileName($srcFull)
    }
    $entries=@{}
    $lineCount=0
    foreach($line in @(Get-Content -LiteralPath $sums)){
      if([string]::IsNullOrWhiteSpace($line)){continue}
      $lineCount++
      if($line -notmatch '^([0-9A-Fa-f]{64})[ ]{1,2}(\*?)(.+)$'){Fail ('SUMS_MALFORMED '+$line)}
      $h=$Matches[1]
      $nm=$Matches[3].Trim()
      if($entries.ContainsKey($nm)){Fail ('SUMS_DUPLICATE_ENTRY '+$nm)}
      $entries[$nm]=$h
    }
    if(-not $entries.ContainsKey($zipName)){Fail 'SUMS_MISSING_ZIP_ENTRY'}
    if($entries[$zipName] -ine $zipHash){Fail 'SUMS_ZIP_HASH_MISMATCH'}
    if($StrictReleaseSet){
      if($lineCount -ne 2){Fail ('SUMS_LINE_COUNT_MISMATCH '+$lineCount)}
      if(-not $entries.ContainsKey($srcName)){Fail 'SUMS_MISSING_SOURCE_ENTRY'}
      if($entries[$srcName] -ine $srcHash){Fail 'SUMS_SOURCE_HASH_MISMATCH'}
      if($srcName -notmatch '^AGDNS-(.+)-src\.zip$'){Fail ('NAME_PAIR_MISMATCH '+$srcName)}
      if($Matches[1] -cne $pairVersion){Fail ('NAME_PAIR_VERSION_MISMATCH portable='+$pairVersion+' source='+$Matches[1])}
    }elseif($srcName){
      if(-not $entries.ContainsKey($srcName)){Fail 'SUMS_MISSING_SOURCE_ENTRY'}
      if($entries[$srcName] -ine $srcHash){Fail 'SUMS_SOURCE_HASH_MISMATCH'}
    }
  }

  if($StrictReleaseSet){
    if([string]::IsNullOrWhiteSpace($ExpectedExeSha256)){Fail 'EXPECTED_EXE_SHA_MISSING'}
    if($ExpectedExeSha256 -notmatch '^[0-9A-Fa-f]{64}$'){Fail 'EXPECTED_EXE_SHA_MALFORMED'}
    if(-not $srcFull){Fail 'SOURCE_ZIP_MISSING'}
    # F27: source contents are verified against an independently produced manifest, not the sums alone.
    if([string]::IsNullOrWhiteSpace($SourceManifestPath) -or -not (Test-Path -LiteralPath $SourceManifestPath)){Fail 'SOURCE_MANIFEST_MISSING'}
    $sourceMap=Get-ZipMap $srcFull 'SOURCE'
    foreach($n in @($sourceMap.Keys)){
      $leaf=$n.Split('/')[-1]
      if($n -match '\.(exe|dll|zip|pfx|p12|key|pem)$' -or $leaf -like '.env*'){Fail ('SOURCE_FORBIDDEN_ENTRY '+$n)}
    }
    foreach($anchor in @('src/app/AGDNS.csproj','src/app/Program.cs','README.md','LICENSE','global.json')){
      if(-not $sourceMap.ContainsKey($anchor)){Fail ('SOURCE_CONTENT_MISSING '+$anchor)}
    }
    $manifest=Get-Content -LiteralPath $SourceManifestPath -Raw | ConvertFrom-Json
    if($null -eq $manifest -or $null -eq $manifest.Files){Fail 'SOURCE_MANIFEST_MALFORMED'}
    $manifestPaths=@{}
    foreach($f in $manifest.Files){
      $p=([string]$f.Path).Replace('\','/')
      $manifestPaths[$p]=([string]$f.SHA256)
      if(-not $sourceMap.ContainsKey($p)){Fail ('SOURCE_MANIFEST_MISMATCH missing '+$p)}
      $actual=Get-EntrySha256 $sourceMap[$p].Bytes
      if($actual -ine ([string]$f.SHA256)){Fail ('SOURCE_MANIFEST_MISMATCH hash '+$p)}
    }
    foreach($n in @($sourceMap.Keys)){
      if($manifestPaths.ContainsKey($n)){continue}
      $allowedExtra=$false
      if($n -in $sourceExtraRoot){$allowedExtra=$true}
      elseif($n.StartsWith('docs/licenses/')){$allowedExtra=$true}
      elseif($n.StartsWith('.github/')){$allowedExtra=$true}
      elseif($n.StartsWith('docs/') -and $n.Substring(5) -in $sourceExtraDocs){$allowedExtra=$true}
      if(-not $allowedExtra){Fail ('SOURCE_UNEXPECTED_ENTRY '+$n)}
    }
    Test-MarkdownLinks $portableMap 'portable'
    Test-MarkdownLinks $sourceMap 'source'
  }
  Write-Output ('PACKAGE_CONTRACT_PASS '+$zipPath)
}catch{
  [Console]::Error.WriteLine($_.Exception.Message)
  exit 1
}
