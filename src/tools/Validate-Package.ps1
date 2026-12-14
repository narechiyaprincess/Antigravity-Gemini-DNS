#requires -Version 5.1
param(
 [Parameter(Mandatory=$true)][string]$ZipPath,
 [string]$SumsPath='',
 [string]$ExpectedExeSha256=''
)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$allowed=@('AGDNS.exe','LICENSE','docs/licenses/AGDNS-SANS-OFL.txt','docs/licenses/DOTNET-LICENSE.txt','docs/licenses/DOTNET-THIRD-PARTY-NOTICES.txt','docs/licenses/WINDOWS-DESKTOP-LICENSE.txt','docs/licenses/WINDOWS-DESKTOP-THIRD-PARTY-NOTICES.txt','README.md','README.en.md')
$required=@('AGDNS.exe','LICENSE','docs/licenses/AGDNS-SANS-OFL.txt','docs/licenses/DOTNET-LICENSE.txt','docs/licenses/DOTNET-THIRD-PARTY-NOTICES.txt','docs/licenses/WINDOWS-DESKTOP-LICENSE.txt','docs/licenses/WINDOWS-DESKTOP-THIRD-PARTY-NOTICES.txt')

function Fail([string]$code){ throw ('PACKAGE_CONTRACT_FAIL '+$code) }

try{
 $zipPath=[IO.Path]::GetFullPath($ZipPath)
 if(-not (Test-Path -LiteralPath $zipPath)){Fail 'ZIP_MISSING'}
 $zip=[IO.Compression.ZipFile]::OpenRead($zipPath)
 try{
  $names=@()
  foreach($e in $zip.Entries){
   $n=$e.FullName.Replace('\','/')
   if($n.StartsWith('/') -or $n -match '^[A-Za-z]:' -or $n.Split('/') -contains '..'){Fail ('UNSAFE_ENTRY '+$n)}
   $names+=$n
  }
  $dupes=@($names|Group-Object|Where-Object{$_.Count -gt 1}|ForEach-Object{$_.Name})
  if($dupes.Count -gt 0){Fail ('DUPLICATE_ENTRY '+($dupes -join ','))}
  $extra=@($names|Where-Object{$_ -notin $allowed})
  if($extra.Count -gt 0){Fail ('EXTRA_ENTRY '+($extra -join ','))}
  $missing=@($required|Where-Object{$_ -notin $names})
  if($missing.Count -gt 0){Fail ('MISSING_ENTRY '+($missing -join ','))}
  $exe=$zip.Entries|Where-Object{$_.FullName.Replace('\','/') -eq 'AGDNS.exe'}|Select-Object -First 1
  if($null -eq $exe -or $exe.Length -le 0){Fail 'EXE_EMPTY'}
  if($ExpectedExeSha256){
   $stream=$exe.Open()
   try{$sha=[Security.Cryptography.SHA256]::Create();try{$inside=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','')}finally{$sha.Dispose()}}finally{$stream.Dispose()}
   if($inside -ine $ExpectedExeSha256){Fail 'EXE_HASH_MISMATCH'}
  }
 }finally{$zip.Dispose()}

 $sums=if($SumsPath){[IO.Path]::GetFullPath($SumsPath)}else{Join-Path ([IO.Path]::GetDirectoryName($zipPath)) 'SHA256SUMS.txt'}
 if(Test-Path -LiteralPath $sums){
  $zipHash=(Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
  $zipName=[IO.Path]::GetFileName($zipPath)
  $found=$false
  foreach($line in @(Get-Content -LiteralPath $sums)){
   if([string]::IsNullOrWhiteSpace($line)){continue}
   if($line -notmatch '^([0-9A-Fa-f]{64})[ ]{1,2}(\*?)(.+)$'){Fail ('SUMS_MALFORMED '+$line)}
   if($Matches[3].Trim() -eq $zipName){
    $found=$true
    if($Matches[1] -ine $zipHash){Fail 'SUMS_ZIP_HASH_MISMATCH'}
   }
  }
  if(-not $found){Fail 'SUMS_MISSING_ZIP_ENTRY'}
 }
 Write-Output ('PACKAGE_CONTRACT_PASS '+$zipPath)
}catch{
 [Console]::Error.WriteLine($_.Exception.Message)
 exit 1
}
