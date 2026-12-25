param([string]$OutputPath='',[switch]$AllowOverwrite)
$ErrorActionPreference='Stop'
$src=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$repo=(Resolve-Path (Join-Path $src '..')).Path
. (Join-Path $repo 'tools\TestStand.Paths.ps1')
if(-not $OutputPath){$OutputPath=Join-Path $repo 'source code.zip'}
$OutputPath=ConvertTo-TestStandPath ([IO.Path]::GetFullPath($OutputPath))
if([IO.Path]::GetExtension($OutputPath) -ine '.zip'){throw 'SOURCE_PACKAGE_OUTPUT_MUST_BE_ZIP'}
Assert-TestStandOutside $OutputPath (Read-TestStandRegistration)
Assert-TestStandNoReparse $OutputPath
if((-not $AllowOverwrite) -and (Test-Path -LiteralPath $OutputPath)){throw ('SOURCE_PACKAGE_OUTPUT_EXISTS '+$OutputPath)}

$rootNames=@('README.md','README.en.md','CHANGELOG.md','LICENSE','NOTICE','SECURITY.md','CONTRIBUTING.md','global.json','.gitignore','.gitattributes','.editorconfig','NuGet.Config','nuget.config','Directory.Build.props','Directory.Build.targets','Directory.Packages.props')
$files=@(Get-ChildItem -LiteralPath $repo -File -Force | Where-Object { $_.Name -in $rootNames })
$files+=Get-ChildItem -LiteralPath $src -File | Where-Object {$_.Extension -in '.md','.json'}
# Sources include their actual resources, documentation and attribution. Never include
# build outputs, local state, signing keys or historical executables.
foreach($folder in 'app','tests','tools'){
 $files+=Get-ChildItem -LiteralPath (Join-Path $src $folder) -Recurse -File -Force | Where-Object{
  $relative=$_.FullName.Substring($src.Length+1)
  $relative -notmatch '[\\/](bin|obj|\.work(?:-[^\\/]+)?|\.vs|__pycache__)[\\/]' -and $_.Extension -notin '.pyc','.pdb','.log'
 }
}
# Include the root tools covered by Write-SourceManifest.ps1.
$files+=Get-ChildItem -LiteralPath (Join-Path $repo 'tools') -Recurse -File -Force | Where-Object {
 $relative=$_.FullName.Substring($repo.Length+1)
 $relative -notmatch '(^|[\\/])(\.[^\\/]*|bin|obj|node_modules)([\\/]|$)'
}
# Release documentation is selected explicitly. Private work queues and previous receipts stay in the checkout.
$publicDocs=@('ARCHITECTURE.md','ATTRIBUTION.md','BETA_AND_UPDATES_GUIDE.md','BUILD.md','BUILD_FOOTPRINT_AUDIT.md','BUILD_OPTIMIZATION_REPORT.md','BUILD_REGRESSION_REPORT.md','COMPATIBILITY-IDENTIFIERS.md','INTERFACES.md','NETWORK_COMPATIBILITY_FIELD_TEST.md','RELEASE_SIGNING_GUIDE.md','TESTING.md','TEST_STAND.md')
foreach($name in $publicDocs){$files+=Get-Item -LiteralPath (Join-Path $repo ('docs/'+$name))}
$files+=Get-ChildItem -LiteralPath (Join-Path $repo 'docs/licenses') -File
if(Test-Path -LiteralPath (Join-Path $repo '.github')){$files+=Get-ChildItem -LiteralPath (Join-Path $repo '.github') -Recurse -File -Force}
$files=@($files | Sort-Object FullName -Unique)
foreach($file in $files){
 $relative=$file.FullName.Substring($repo.Length+1)
 if((Test-TestStandAssetName $file.Name) -or $relative -match '(^|[\\/])(?:vm-private|vm-artifacts)([\\/]|$)'){
  throw "TEST_STAND_ASSET_IN_SOURCE_SELECTION: $relative"
 }
 Assert-TestStandNoReparse $file.FullName
}
if(@($files | Where-Object {$_.Extension -in '.pfx','.p12','.key','.pem','.exe','.dll','.zip' -or $_.Name -like '.env*'}).Count){throw 'Unexpected binary or secret-bearing file in source selection; inspect before packaging'}
if(@($files | Where-Object{$_.FullName -eq $OutputPath}).Count){throw 'Output path overlaps a source file'}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$parent=[IO.Path]::GetDirectoryName($OutputPath)
[IO.Directory]::CreateDirectory($parent)|Out-Null
$temp=Join-Path $parent ([IO.Path]::GetRandomFileName()+'.zip')
try{
 $zip=[IO.Compression.ZipFile]::Open($temp,[IO.Compression.ZipArchiveMode]::Create)
 try{
  foreach($file in $files){
   $entry=$file.FullName.Substring($repo.Length+1).Replace('\','/')
   [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$file.FullName,$entry,[IO.Compression.CompressionLevel]::Optimal)
  }
 }finally{$zip.Dispose()}
 $check=[IO.Compression.ZipFile]::OpenRead($temp)
 try{if($check.Entries.Count -ne $files.Count){throw 'Archive entry count mismatch'}}finally{$check.Dispose()}
 Assert-TestStandNoReparse $OutputPath
 if([IO.File]::Exists($OutputPath)){[IO.File]::Replace($temp,$OutputPath,[NullString]::Value)}
 else{[IO.File]::Move($temp,$OutputPath)}
}finally{if([IO.File]::Exists($temp)){[IO.File]::Delete($temp)}}
'SOURCE_PACKAGE_PASS files='+$files.Count
'SHA256 '+(Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256).Hash
$OutputPath
