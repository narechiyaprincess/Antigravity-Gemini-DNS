param(
 [string]$ExePath=(Join-Path $PSScriptRoot '..\.work\build\AGDNS.exe'),
 [string]$OutputDirectory=(Join-Path $PSScriptRoot '..\.work\dist'),
 [string]$ReadmePath='', [string]$SourceZipPath='', [int]$TimeoutSeconds=30, [string]$CancellationFile='', [string]$ExpectedVersion=''
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\tools\BoundedProcess.ps1')
$root=(Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
. (Join-Path $root 'tools\TestStand.Paths.ps1')
$standReg=Read-TestStandRegistration
$OutputDirectory=[IO.Path]::GetFullPath($OutputDirectory)
Assert-TestStandNoReparse $OutputDirectory
Assert-TestStandOutside $OutputDirectory $standReg
[IO.Directory]::CreateDirectory($OutputDirectory)|Out-Null
$receiptPath=Join-Path $OutputDirectory ('package-receipt-'+[guid]::NewGuid().ToString('N')+'.json')
$receipt=[ordered]@{Status='FAIL';TimestampUtc=[DateTime]::UtcNow.ToString('o');ExePath=$ExePath;Process=$null;ZipPath=$null;ExeSHA256=$null;ZipSHA256=$null;SourceZipPath=$null;SourceZipSHA256=$null;Error=$null}
$temp=$null
try{
 if($ExpectedVersion){
  if($ExpectedVersion -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$'){throw "Invalid ExpectedVersion: '$ExpectedVersion'"}
  $version=$ExpectedVersion
 }else{
  $version=[regex]::Match((Get-Content -LiteralPath (Join-Path $PSScriptRoot 'AGDNS.csproj') -Raw),'<Version>([^<]+)</Version>').Groups[1].Value
 }
 if(-not $version){throw 'Missing project version'}
 $ExePath=(Resolve-Path -LiteralPath $ExePath).Path
 Assert-TestStandNoReparse $ExePath
 Assert-TestStandOutside $ExePath $standReg
 $r=Invoke-BoundedProcess -FilePath $ExePath -Arguments '--version' -WorkingDirectory ([IO.Path]::GetDirectoryName($ExePath)) -TimeoutMilliseconds ($TimeoutSeconds*1000) -CancellationFile $CancellationFile
 $receipt.Process=$r
 if($r.ExitCode -ne 0){throw ('Version probe failed: exit '+$r.ExitCode+' '+$r.Error)}
 if($r.Stdout.Trim() -ne $version){throw 'Version mismatch; rebuild the candidate'}
 $zipPath=Join-Path $OutputDirectory "AGDNS-$version-win-x64.zip"
 $sumsPath=Join-Path $OutputDirectory 'SHA256SUMS.txt'
 if((Test-Path -LiteralPath $zipPath) -or (Test-Path -LiteralPath $sumsPath)){throw 'OUTPUT_ALREADY_EXISTS: choose a new output directory; previous packages are preserved'}
 $resolvedSourceZip=$null
 if($SourceZipPath){
  if([IO.Path]::GetExtension($SourceZipPath) -ine '.zip'){throw 'SourceZipPath must be a .zip file'}
  $resolvedSourceZip=(Resolve-Path -LiteralPath $SourceZipPath).Path
  Assert-TestStandNoReparse $resolvedSourceZip
  Assert-TestStandOutside $resolvedSourceZip $standReg
  if([IO.Path]::GetFileName($resolvedSourceZip) -ieq [IO.Path]::GetFileName($zipPath)){throw 'SourceZipPath collides with portable ZIP name'}
 }
 Add-Type -AssemblyName System.IO.Compression
 Add-Type -AssemblyName System.IO.Compression.FileSystem
 $temp=Join-Path $OutputDirectory ([guid]::NewGuid().ToString('N')+'.partial.zip')
 $zip=[IO.Compression.ZipFile]::Open($temp,[IO.Compression.ZipArchiveMode]::Create)
 try{
  [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$ExePath,'AGDNS.exe',[IO.Compression.CompressionLevel]::Optimal)
  $notices=@('LICENSE','docs/licenses/AGDNS-SANS-OFL.txt','docs/licenses/DOTNET-LICENSE.txt','docs/licenses/DOTNET-THIRD-PARTY-NOTICES.txt','docs/licenses/WINDOWS-DESKTOP-LICENSE.txt','docs/licenses/WINDOWS-DESKTOP-THIRD-PARTY-NOTICES.txt')
  foreach($name in $notices){
   $noticePath=(Resolve-Path -LiteralPath (Join-Path $root $name)).Path
   Assert-TestStandNoReparse $noticePath
   Assert-TestStandOutside $noticePath $standReg
   [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$noticePath,$name,[IO.Compression.CompressionLevel]::Optimal)
  }
  if($ReadmePath){
   if([IO.Path]::GetExtension($ReadmePath) -notin '.md','.txt'){throw 'Readme must be a Markdown or text file'}
   if((Split-Path -Leaf $ReadmePath) -in (@('AGDNS.exe')+$notices)){throw 'Readme entry collides with a required file'}
   $readme=(Resolve-Path -LiteralPath $ReadmePath).Path
   Assert-TestStandNoReparse $readme
   Assert-TestStandOutside $readme $standReg
   [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$readme,(Split-Path -Leaf $ReadmePath),[IO.Compression.CompressionLevel]::Optimal)
  }
 }finally{$zip.Dispose()}
 # Verify bytes inside the archive, independently of the source hash.
 $receipt.ExeSHA256=(Get-FileHash -LiteralPath $ExePath -Algorithm SHA256).Hash
 $check=[IO.Compression.ZipFile]::OpenRead($temp)
 try{$stream=$check.GetEntry('AGDNS.exe').Open();try{$sha=[Security.Cryptography.SHA256]::Create();try{$inside=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','')}finally{$sha.Dispose()}}finally{$stream.Dispose()}}finally{$check.Dispose()}
 if($inside -ne $receipt.ExeSHA256){throw 'Archive executable hash mismatch'}
 [IO.File]::Move($temp,$zipPath);$temp=$null
 $receipt.ZipPath=$zipPath;$receipt.ZipSHA256=(Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
 $sumLines=@($receipt.ZipSHA256+'  '+[IO.Path]::GetFileName($zipPath))
 if($resolvedSourceZip){
  $receipt.SourceZipPath=$resolvedSourceZip
  $receipt.SourceZipSHA256=(Get-FileHash -LiteralPath $resolvedSourceZip -Algorithm SHA256).Hash
  $sumLines+=($receipt.SourceZipSHA256+'  '+[IO.Path]::GetFileName($resolvedSourceZip))
 }
 [IO.File]::WriteAllText($sumsPath,(($sumLines -join "`r`n")+"`r`n"),[Text.UTF8Encoding]::new($false))
 $receipt.Status='PASS';Write-Output ('PACKAGE_PASS '+$zipPath)
}catch{$receipt.Error=$_.Exception.Message;Write-Error -ErrorAction Continue $receipt.Error}
finally{
 if($temp -and [IO.File]::Exists($temp)){[IO.File]::Delete($temp)}
 $receipt | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $receiptPath -Encoding UTF8
 Write-Output ('Receipt: '+$receiptPath)
}
if($receipt.Status -ne 'PASS'){exit 1}
