param([string]$EvidenceDirectory=(Join-Path $PSScriptRoot '..\.work\tooling-fixtures'))
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\tools\BoundedProcess.ps1')
$EvidenceDirectory=[IO.Path]::GetFullPath($EvidenceDirectory)
[IO.Directory]::CreateDirectory($EvidenceDirectory)|Out-Null
$scratch=Join-Path $EvidenceDirectory ('synthetic tree '+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($scratch)|Out-Null
$count=0
function Check([bool]$value,[string]$name){if(-not $value){throw ('FIXTURE_FAIL '+$name)};$script:count++;Write-Output ('PASS '+$name)}
$shell=Get-WindowsPowerShellPath
function Run-Code([string]$code,[int]$deadline=5000,[string]$cancel=''){
 $enc=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
 Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -EncodedCommand '+$enc) -TimeoutMilliseconds $deadline -CancellationFile $cancel -WindowsPowerShell
}
$r=Run-Code '[Console]::WriteLine("success");[Console]::Error.WriteLine("diagnostic");exit 0'
Check ($r.ExitCode -eq 0 -and $r.Stdout.Contains('success') -and $r.Stderr.Contains('diagnostic')) 'success and both pipes'
$r=Run-Code 'exit 7';Check ($r.ExitCode -eq 7) 'nonzero exit'
$r=Run-Code '$x="x"*65536;1..24|%{[Console]::WriteLine($x);[Console]::Error.WriteLine($x)}'
Check ($r.ExitCode -eq 0 -and $r.Stdout.Length -gt 1MB -and $r.Stderr.Length -gt 1MB) 'large stdout and stderr drain concurrently'
$r=Run-Code 'Start-Sleep -Seconds 60' 300
Check ($r.ExitCode -eq 124 -and $r.ElapsedMilliseconds -lt 3000 -and -not (Get-Process -Id $r.Pid -ErrorAction SilentlyContinue)) 'deadline terminates owned root'
# Parent exits while descendant holds the inherited output pipe. Job lifetime must cover it.
$pidfile=Join-Path $scratch 'descendant.pid'
$descExe=Join-Path $scratch 'descendant fixture.exe'
$descSrc=@'
using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
class DescendantFixture {
 static void Main(string[] args) {
  File.WriteAllText(args[0], Process.GetCurrentProcess().Id.ToString());
  Thread.Sleep(60000);
 }
}
'@
Add-Type -TypeDefinition $descSrc -OutputAssembly $descExe -OutputType ConsoleApplication
$r=Invoke-BoundedProcess -FilePath (Join-Path $env:WINDIR 'System32\cmd.exe') -Arguments ('/c start /b "" "'+$descExe+'" "'+$pidfile+'"') -TimeoutMilliseconds 1500
Check ($r.TimedOut -and $r.ExitCode -eq 124 -and $r.ElapsedMilliseconds -lt 4500) 'inherited pipe deadline is finite'
if(Test-Path -LiteralPath $pidfile){$descendant=[int](Get-Content -LiteralPath $pidfile);Check (-not (Get-Process -Id $descendant -ErrorAction SilentlyContinue)) 'no orphan descendant'}else{throw 'Descendant fixture did not start'}
$cancel=Join-Path $scratch 'cancel';[IO.File]::WriteAllText($cancel,'cancel')
$r=Run-Code 'Start-Sleep 60' 5000 $cancel
Check ($r.ExitCode -eq 125 -and $r.Cancelled -and $r.ElapsedMilliseconds -lt 3000) 'cancellation is bounded'
# Both packagers validate the version against the product project.
$projectFile=Join-Path $PSScriptRoot '..\app\AGDNS.csproj'
$productVersion=[regex]::Match((Get-Content -LiteralPath $projectFile -Raw),'<Version>([^<]+)</Version>').Groups[1].Value
if($productVersion -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?$'){throw 'Expected a numeric product version'}
$fixture=Join-Path $scratch 'version fixture.exe'
$fixtureSource='using System; class Fixture { static void Main(){Console.WriteLine("PRODUCT_VERSION");} }'
Add-Type -TypeDefinition ($fixtureSource.Replace('PRODUCT_VERSION',$productVersion)) -OutputAssembly $fixture -OutputType ConsoleApplication
$project=Join-Path $scratch 'project root';[IO.Directory]::CreateDirectory((Join-Path $project 'release'))|Out-Null
$old=Join-Path $project 'release\AGDNS.exe';[IO.File]::WriteAllText($old,'old candidate')
$lnk=Join-Path $project 'Открыть AGDNS.lnk';[IO.File]::WriteAllText($lnk,'old shortcut')
$unknown=Join-Path $project 'release\unknown DNS backup.txt';[IO.File]::WriteAllText($unknown,'protected')
$similar=Join-Path $project 'Открыть чужой DNS.lnk';[IO.File]::WriteAllText($similar,'protected shortcut')
$historical=Join-Path $project '.package-backups\historical\history.txt';[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($historical))|Out-Null;[IO.File]::WriteAllText($historical,'protected history')
$tool=(Resolve-Path (Join-Path $PSScriptRoot '..\tools\package-release.ps1')).Path
$args='-NoProfile -ExecutionPolicy Bypass -File "'+$tool+'" -ExePath "'+$fixture+'" -ProjectRoot "'+$project+'"'
$dry=Join-Path $scratch 'dry.json';$r=Invoke-BoundedProcess -FilePath $shell -Arguments ($args+' -WhatIf -ReceiptPath "'+$dry+'"') -WindowsPowerShell
$d=Get-Content -Raw -LiteralPath $dry|ConvertFrom-Json
Check ($r.ExitCode -eq 0 -and $d.Status -eq 'DRY_RUN' -and (Get-Content -Raw $old) -eq 'old candidate' -and @($d.Actions).Count -eq 0) 'dry run only writes receipt'
# Read-only exact shortcut causes a failure after EXE replacement; rollback must restore both preimages.
[IO.File]::SetAttributes($lnk,[IO.FileAttributes]::ReadOnly)
$failed=Join-Path $scratch 'failed.json';$r=Invoke-BoundedProcess -FilePath $shell -Arguments ($args+' -ReceiptPath "'+$failed+'"') -WindowsPowerShell
$f=Get-Content -Raw -LiteralPath $failed|ConvertFrom-Json
Check ($r.ExitCode -ne 0 -and $f.Status -eq 'FAIL' -and (Get-Content -Raw $old) -eq 'old candidate' -and (Get-Content -Raw $lnk) -eq 'old shortcut') 'partial failure preserves and rolls back previous candidate'
[IO.File]::SetAttributes($lnk,[IO.FileAttributes]::Normal)
$actual=Join-Path $scratch 'actual.json';$r=Invoke-BoundedProcess -FilePath $shell -Arguments ($args+' -ReceiptPath "'+$actual+'"') -WindowsPowerShell
$a=Get-Content -Raw -LiteralPath $actual|ConvertFrom-Json
Check ($r.ExitCode -eq 0 -and $a.Status -eq 'PASS' -and (Get-FileHash $old).Hash -eq (Get-FileHash $fixture).Hash) 'exact candidate replacement'
Check ((@($d.Plan.Path)-join '|') -eq (@($a.Actions.Path)-join '|')) 'dry run and actual actions agree'
Check ((Get-Content -Raw $unknown) -eq 'protected' -and (Get-Content -Raw $similar) -eq 'protected shortcut' -and (Get-Content -Raw $historical) -eq 'protected history') 'unknown files similar shortcuts and historical backups preserved'
Check (@($a.Plan|Where-Object{Test-Path -LiteralPath $_.Backup}).Count -eq 2) 'both original exact files retained as preimages'
# Portable archive succeeds, verifies its embedded EXE, and refuses existing artifacts.
$packTool=(Resolve-Path (Join-Path $PSScriptRoot '..\app\Package.ps1')).Path
$packOut=Join-Path $scratch 'portable package'
$packArgs='-NoProfile -File "'+$packTool+'" -ExePath "'+$fixture+'" -OutputDirectory "'+$packOut+'"'
$r=Invoke-BoundedProcess -FilePath $shell -Arguments $packArgs -WindowsPowerShell
$zipPath=Join-Path $packOut "AGDNS-$productVersion-win-x64.zip"
Check ($r.ExitCode -eq 0 -and (Test-Path -LiteralPath $zipPath)) 'portable archive success and embedded identity'
$sumLines=@(Get-Content -LiteralPath (Join-Path $packOut 'SHA256SUMS.txt'))
Check ($sumLines.Count -eq 1 -and $sumLines[0] -eq ((Get-FileHash -LiteralPath $zipPath).Hash+'  '+[IO.Path]::GetFileName($zipPath))) 'portable checksum covers the delivered archive without absent files'
$zipHash=(Get-FileHash -LiteralPath $zipPath).Hash
$r=Invoke-BoundedProcess -FilePath $shell -Arguments $packArgs -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and (Get-FileHash -LiteralPath $zipPath).Hash -eq $zipHash) 'portable package preserves previous archive'
# O6-02 package contract validator: synthetic portable archive passes; extra/missing/duplicate/sums variants fail.
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$validator=(Resolve-Path (Join-Path $PSScriptRoot '..\tools\Validate-Package.ps1')).Path
$fixtureHash=(Get-FileHash -LiteralPath $fixture).Hash
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+$zipPath+'" -ExpectedExeSha256 "'+$fixtureHash+'"') -WindowsPowerShell
Check ($r.ExitCode -eq 0 -and $r.Stdout.Contains('PACKAGE_CONTRACT_PASS')) 'O6-02 validator accepts synthetic portable archive with matching exe hash'
function New-FixtureZip([string]$dest,[string[]]$entryNames){
 $z=[IO.Compression.ZipFile]::Open($dest,[IO.Compression.ZipArchiveMode]::Create)
 try{
  foreach($n in $entryNames){
   if($n -eq 'AGDNS.exe'){$src=$fixture}else{$src=Join-Path $scratch ('notice-'+[guid]::NewGuid().ToString('N')+'.txt');[IO.File]::WriteAllText($src,'fixture notice')}
   [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z,$src,$n,[IO.Compression.CompressionLevel]::Optimal)
  }
 }finally{$z.Dispose()}
}
$requiredEntries=@('AGDNS.exe','LICENSE','docs/licenses/AGDNS-SANS-OFL.txt','docs/licenses/DOTNET-LICENSE.txt','docs/licenses/DOTNET-THIRD-PARTY-NOTICES.txt','docs/licenses/WINDOWS-DESKTOP-LICENSE.txt','docs/licenses/WINDOWS-DESKTOP-THIRD-PARTY-NOTICES.txt')
$extraZip=Join-Path $scratch 'extra.zip';New-FixtureZip $extraZip ($requiredEntries+@('evil.txt'))
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+$extraZip+'"') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'EXTRA_ENTRY') 'O6-02 validator rejects extra entry'
$missingZip=Join-Path $scratch 'missing.zip';New-FixtureZip $missingZip @($requiredEntries|Where-Object{$_ -ne 'LICENSE'})
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+$missingZip+'"') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'MISSING_ENTRY') 'O6-02 validator rejects missing required notice'
$dupZip=Join-Path $scratch 'dup.zip';New-FixtureZip $dupZip ($requiredEntries+@('AGDNS.exe'))
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+$dupZip+'"') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'DUPLICATE_ENTRY') 'O6-02 validator rejects duplicate entry'
$tamperDir=Join-Path $scratch 'tamper';[IO.Directory]::CreateDirectory($tamperDir)|Out-Null
Copy-Item -LiteralPath $zipPath -Destination (Join-Path $tamperDir ([IO.Path]::GetFileName($zipPath)))
$tamperSums=Join-Path $tamperDir 'SHA256SUMS.txt'
$sumText=Get-Content -Raw -LiteralPath (Join-Path $packOut 'SHA256SUMS.txt')
$flipped=if($sumText[0] -eq '0'){'1'}else{'0'}
[IO.File]::WriteAllText($tamperSums,($flipped+$sumText.Substring(1)))
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+(Join-Path $tamperDir ([IO.Path]::GetFileName($zipPath)))+'"') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'SUMS_ZIP_HASH_MISMATCH') 'O6-02 validator rejects tampered SHA256SUMS'
$partial=Join-Path $scratch 'partial package'
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$packTool+'" -ExePath "'+$fixture+'" -OutputDirectory "'+$partial+'" -ReadmePath "'+(Join-Path $scratch 'absent readme.txt')+'"') -WindowsPowerShell
$pr=Get-ChildItem -LiteralPath $partial -Filter 'package-receipt-*.json'|ForEach-Object{Get-Content -Raw -LiteralPath $_.FullName|ConvertFrom-Json}
Check ($r.ExitCode -ne 0 -and $pr.Status -eq 'FAIL' -and @(Get-ChildItem -LiteralPath $partial -Filter '*.zip').Count -eq 0) 'partial portable package fails with receipt and no archive'
$hang=Join-Path $scratch 'hanging version.exe'
Add-Type -TypeDefinition 'using System; using System.Threading; class HangFixture { static void Main(){Console.WriteLine("start");Thread.Sleep(60000);} }' -OutputAssembly $hang -OutputType ConsoleApplication
$hangOut=Join-Path $scratch 'timeout package'
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$packTool+'" -ExePath "'+$hang+'" -OutputDirectory "'+$hangOut+'" -TimeoutSeconds 1') -TimeoutMilliseconds 15000 -WindowsPowerShell
$pr=Get-ChildItem -LiteralPath $hangOut -Filter 'package-receipt-*.json'|ForEach-Object{Get-Content -Raw -LiteralPath $_.FullName|ConvertFrom-Json}
Check ($r.ExitCode -ne 0 -and $pr.Status -eq 'FAIL' -and $pr.Process.TimedOut -and -not (Get-Process -Id $pr.Process.Pid -ErrorAction SilentlyContinue)) 'package version stdout cannot bypass timeout and leaves no orphan'
# Unsupported Feature must fail during initialization AND create the ordinary receipt.
$e2e=(Resolve-Path (Join-Path $PSScriptRoot 'run_offline_e2e_tests.ps1')).Path
$filterReceipt=Join-Path $scratch 'filter-receipt.json'
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$e2e+'" -Feature F01 -ReceiptPath "'+$filterReceipt+'"') -WindowsPowerShell
$e=Get-Content -LiteralPath $filterReceipt -Raw|ConvertFrom-Json
Check ($r.ExitCode -ne 0 -and -not $e.Completed -and $e.TotalTests -eq 0 -and $e.FatalError -match 'UNSUPPORTED_FEATURE_FILTER' -and $null -eq $e.HostUnchanged) 'unsupported filter gives FAIL initialization receipt and no invented host PASS'
# A missing product and an unverified stand must fail before the real registry fixture is allowed to start.
$missingReceipt=Join-Path $scratch 'missing-exe.json';$savedExe=$env:AGDNS_EXE
$standVars='AGDNS_TEST_EXE','AGDNS_TEST_EXE_SHA256','AGDNS_TEST_EXE_BYTES'
$savedStand=@{}
try{
 $env:AGDNS_EXE=Join-Path $scratch 'does not exist.exe'
 foreach($name in $standVars){$savedStand[$name]=[Environment]::GetEnvironmentVariable($name,'Process');[Environment]::SetEnvironmentVariable($name,$null,'Process')}
 $r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$e2e+'" -Tier 1 -ReceiptPath "'+$missingReceipt+'"') -TimeoutMilliseconds 120000 -WindowsPowerShell
}finally{
 $env:AGDNS_EXE=$savedExe
 foreach($name in $savedStand.Keys){[Environment]::SetEnvironmentVariable($name,$savedStand[$name],'Process')}
}
$e=Get-Content -LiteralPath $missingReceipt -Raw|ConvertFrom-Json
Check ($r.ExitCode -ne 0 -and -not $e.Completed -and $e.FatalError -eq 'VERIFIED_TEST_STAND_REQUIRED' -and $e.HostUnchanged -and
 @($e.Results|Where-Object{$_.TestId -eq 'T1_F03_05' -and -not $_.Passed}).Count -eq 1 -and
 @($e.Results|Where-Object{$_.TestId -eq 'T1_S6_05'}).Count -eq 0) 'missing EXE fails tier 1 and unverified stand cannot reach the registry fixture'
# The quick developer loop must propagate the self-test exit, not the successful Select-Object pipeline.
$devRoot=Join-Path $scratch 'dev fixture';$devTools=Join-Path $devRoot 'tools';$devApp=Join-Path $devRoot 'app';$devTests=Join-Path $devRoot 'tests';$devTestOut=Join-Path $devRoot '.work\build-dev\tests'
foreach($folder in @($devTools,$devApp,$devTests,$devTestOut)){[IO.Directory]::CreateDirectory($folder)|Out-Null}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\tools\dev.ps1') -Destination $devTools
[IO.File]::WriteAllText((Join-Path $devApp 'Build.ps1'),'exit 0')
[IO.File]::WriteAllText((Join-Path $devTests 'Build-Tests.ps1'),'exit 0')
$failSelf=Join-Path $devTestOut 'AGDNS.exe'
Add-Type -TypeDefinition 'using System; class FailedSelfTestFixture { static int Main(){Console.WriteLine("SELFTEST FAILED");return 7;} }' -OutputAssembly $failSelf -OutputType ConsoleApplication
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+(Join-Path $devTools 'dev.ps1')+'"') -WindowsPowerShell
Check ($r.ExitCode -eq 7 -and $r.Stdout.Contains('SELFTEST FAILED')) 'developer loop preserves nonzero self-test exit'
# IMP-14 F-028: test.ps1 preflight refusal on preexisting empty HKCU:\Software\AgDnsTest must preserve it in finally.
$regTestPath='HKCU:\Software\AgDnsTest'
$regWasPresent=Test-Path -LiteralPath $regTestPath
$guardTag='guard-'+([guid]::NewGuid().ToString('N').Substring(0,8))
try{
 if(-not $regWasPresent){New-Item -Path $regTestPath -Force|Out-Null}
 $testRunner=(Resolve-Path (Join-Path $PSScriptRoot '..\tools\test.ps1')).Path
 $r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+$testRunner+'" -Mode FAST -Tag "'+$guardTag+'"') -TimeoutMilliseconds 60000 -WindowsPowerShell
 Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'PREEXISTING_TEST_REGISTRY' -and (Test-Path -LiteralPath $regTestPath)) 'test.ps1 preserves preexisting HKCU\Software\AgDnsTest on preflight refusal'
}finally{
 $guardLog=Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..')).Path ('.work\logs\'+$guardTag)
 if(Test-Path -LiteralPath $guardLog){Remove-Item -LiteralPath $guardLog -Recurse -Force -ErrorAction SilentlyContinue}
 if(-not $regWasPresent -and (Test-Path -LiteralPath $regTestPath)){
  $rk=Get-Item -LiteralPath $regTestPath -ErrorAction SilentlyContinue
  if($rk -and $rk.SubKeyCount -eq 0 -and $rk.ValueCount -eq 0){Remove-Item -LiteralPath $regTestPath -Force -ErrorAction SilentlyContinue}
 }
}
# IMP-15 (VS-24 / RB-06): Package.ps1 with -SourceZipPath produces canonical 2-line SHA256SUMS.txt covering both portable and source ZIPs.
$dualOut=Join-Path $scratch 'dual package'
[IO.Directory]::CreateDirectory($dualOut)|Out-Null
$fakeSrcZip=Join-Path $dualOut "AGDNS-$productVersion-src.zip"
[IO.File]::WriteAllBytes($fakeSrcZip,[byte[]](0x50,0x4B,0x05,0x06,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0))
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$packTool+'" -ExePath "'+$fixture+'" -OutputDirectory "'+$dualOut+'" -SourceZipPath "'+$fakeSrcZip+'"') -WindowsPowerShell
$dualPortZip=Join-Path $dualOut "AGDNS-$productVersion-win-x64.zip"
$dualSums=@(Get-Content -LiteralPath (Join-Path $dualOut 'SHA256SUMS.txt'))
Check ($r.ExitCode -eq 0 -and $dualSums.Count -eq 2 -and $dualSums[0] -eq ((Get-FileHash -LiteralPath $dualPortZip).Hash+'  '+[IO.Path]::GetFileName($dualPortZip)) -and $dualSums[1] -eq ((Get-FileHash -LiteralPath $fakeSrcZip).Hash+'  '+[IO.Path]::GetFileName($fakeSrcZip))) 'portable package with -SourceZipPath writes exact two-line SHA256SUMS.txt'
# G14: strict release-set packaging validator (positive + negative cases) and package-source.ps1 overwrite refusal.
$strictDir=Join-Path $scratch 'strict release set';[IO.Directory]::CreateDirectory($strictDir)|Out-Null
$strictReadme=Join-Path $scratch 'README.md';[IO.File]::WriteAllText($strictReadme,('# AGDNS fixture readme '+$productVersion+' '+('fixture line with enough substance. '*60)))
$strictSrcZip=Join-Path $strictDir "AGDNS-$productVersion-src.zip"
$srcPackTool=(Resolve-Path (Join-Path $PSScriptRoot '..\tools\package-source.ps1')).Path
# F27: the strict fixture source ZIP carries the anchor inputs and an independent manifest with their hashes.
$fixtureSrcEntries=[ordered]@{'src/app/AGDNS.csproj'='<Project></Project>';'src/app/Program.cs'='class Program{}';'README.md'='# fixture source readme';'LICENSE'='MIT fixture license text';'global.json'='{"sdk":{"version":"10.0.403"}}'}
$fixtureManifestFiles=@()
$fixtureSrcZipObj=[IO.Compression.ZipFile]::Open($strictSrcZip,[IO.Compression.ZipArchiveMode]::Create)
try{
  foreach($entryName in $fixtureSrcEntries.Keys){
    $entryBytes=[Text.Encoding]::UTF8.GetBytes($fixtureSrcEntries[$entryName])
    $entryTmp=Join-Path $scratch ('src-entry-'+[guid]::NewGuid().ToString('N')+'.txt');[IO.File]::WriteAllBytes($entryTmp,$entryBytes)
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($fixtureSrcZipObj,$entryTmp,$entryName,[IO.Compression.CompressionLevel]::Optimal)
    $fixtureManifestFiles+=[ordered]@{Path=$entryName;Bytes=$entryBytes.Length;SHA256=([BitConverter]::ToString(([Security.Cryptography.SHA256]::Create()).ComputeHash($entryBytes)).Replace('-',''))}
  }
}finally{$fixtureSrcZipObj.Dispose()}
$strictManifest=Join-Path $strictDir 'source-manifest.json'
[IO.File]::WriteAllText($strictManifest,([ordered]@{Schema=1;Algorithm='SHA256';Files=@($fixtureManifestFiles)}|ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$packTool+'" -ExePath "'+$fixture+'" -OutputDirectory "'+$strictDir+'" -ReadmePath "'+$strictReadme+'" -SourceZipPath "'+$strictSrcZip+'"') -WindowsPowerShell
$strictPortZip=Join-Path $strictDir "AGDNS-$productVersion-win-x64.zip"
$strictSums=Join-Path $strictDir 'SHA256SUMS.txt'
Check ($r.ExitCode -eq 0 -and (Test-Path -LiteralPath $strictPortZip)) 'G14: strict package with README and SourceZip created'
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+$strictPortZip+'" -SumsPath "'+$strictSums+'" -SourceZipPath "'+$strictSrcZip+'" -ExpectedExeSha256 "'+$fixtureHash+'" -ExpectedVersion "'+$productVersion+'" -SourceManifestPath "'+$strictManifest+'" -StrictReleaseSet') -WindowsPowerShell
Check ($r.ExitCode -eq 0 -and $r.Stdout.Contains('PACKAGE_CONTRACT_PASS')) 'G14/F27: Validate-Package -StrictReleaseSet accepts complete dual-zip release set with manifest'
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+$strictPortZip+'" -SumsPath "'+(Join-Path $strictDir 'missing.txt')+'" -SourceZipPath "'+$strictSrcZip+'" -StrictReleaseSet') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'SUMS_MISSING') 'G14: StrictReleaseSet rejects missing SHA256SUMS.txt'
$bad2Dir=Join-Path $scratch 'strict-zero-src';[IO.Directory]::CreateDirectory($bad2Dir)|Out-Null
$bad2Sums=Join-Path $bad2Dir 'SHA256SUMS.txt'
$pHash=(Get-FileHash -LiteralPath $strictPortZip).Hash
[IO.File]::WriteAllText($bad2Sums,($pHash+'  '+[IO.Path]::GetFileName($strictPortZip)+"`n"+('0'*64)+'  '+[IO.Path]::GetFileName($strictSrcZip)+"`n"))
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+$strictPortZip+'" -SumsPath "'+$bad2Sums+'" -SourceZipPath "'+$strictSrcZip+'" -StrictReleaseSet') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'SUMS_SOURCE_HASH_MISMATCH') 'G14: StrictReleaseSet rejects zeroed source ZIP hash line'
$dupSums=Join-Path $bad2Dir 'DUP_SUMS.txt'
[IO.File]::WriteAllText($dupSums,($pHash+'  '+[IO.Path]::GetFileName($strictPortZip)+"`n"+$pHash+'  '+[IO.Path]::GetFileName($strictPortZip)+"`n"))
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+$strictPortZip+'" -SumsPath "'+$dupSums+'" -SourceZipPath "'+$strictSrcZip+'" -StrictReleaseSet') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'SUMS_DUPLICATE_ENTRY') 'G14: StrictReleaseSet rejects duplicate SHA256SUMS entry'
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+$strictPortZip+'" -SumsPath "'+$strictSums+'" -SourceZipPath "'+$strictSrcZip+'" -ExpectedExeSha256 "'+('0'*64)+'" -StrictReleaseSet') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'EXE_HASH_MISMATCH') 'G14: StrictReleaseSet rejects wrong ExpectedExeSha256'
# F27 negative probes: no exe pin, version-name mismatch, placeholder source, empty LICENSE.
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+$strictPortZip+'" -SumsPath "'+$strictSums+'" -SourceZipPath "'+$strictSrcZip+'" -SourceManifestPath "'+$strictManifest+'" -StrictReleaseSet') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'EXPECTED_EXE_SHA_MISSING') 'F27: StrictReleaseSet without external EXE SHA pin fails closed'
$mismatchDir=Join-Path $scratch 'strict-mismatch';[IO.Directory]::CreateDirectory($mismatchDir)|Out-Null
Copy-Item -LiteralPath $strictPortZip -Destination (Join-Path $mismatchDir ([IO.Path]::GetFileName($strictPortZip)))
$wrongSrcName="AGDNS-1.2.4-src.zip";Copy-Item -LiteralPath $strictSrcZip -Destination (Join-Path $mismatchDir $wrongSrcName)
[IO.File]::WriteAllText((Join-Path $mismatchDir 'SHA256SUMS.txt'),((Get-FileHash -LiteralPath $strictPortZip).Hash+'  '+[IO.Path]::GetFileName($strictPortZip)+"`n"+(Get-FileHash -LiteralPath (Join-Path $mismatchDir $wrongSrcName)).Hash+'  '+$wrongSrcName+"`n"))
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+(Join-Path $mismatchDir ([IO.Path]::GetFileName($strictPortZip)))+'" -SumsPath "'+(Join-Path $mismatchDir 'SHA256SUMS.txt')+'" -SourceZipPath "'+(Join-Path $mismatchDir $wrongSrcName)+'" -ExpectedExeSha256 "'+$fixtureHash+'" -SourceManifestPath "'+$strictManifest+'" -StrictReleaseSet') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'NAME_PAIR_VERSION_MISMATCH') 'F27: mismatched portable/source version names fail even with consistent sums'
$badSrcDir=Join-Path $scratch 'strict-bad-source';[IO.Directory]::CreateDirectory($badSrcDir)|Out-Null
$badSrcZip=Join-Path $badSrcDir "AGDNS-$productVersion-src.zip"
$badSrcObj=[IO.Compression.ZipFile]::Open($badSrcZip,[IO.Compression.ZipArchiveMode]::Create)
try{$placeholderTmp=Join-Path $scratch 'placeholder.txt';[IO.File]::WriteAllText($placeholderTmp,'placeholder');[void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($badSrcObj,$placeholderTmp,'placeholder.txt',[IO.Compression.CompressionLevel]::Optimal)}finally{$badSrcObj.Dispose()}
Copy-Item -LiteralPath $strictPortZip -Destination (Join-Path $badSrcDir ([IO.Path]::GetFileName($strictPortZip)))
[IO.File]::WriteAllText((Join-Path $badSrcDir 'SHA256SUMS.txt'),((Get-FileHash -LiteralPath $strictPortZip).Hash+'  '+[IO.Path]::GetFileName($strictPortZip)+"`n"+(Get-FileHash -LiteralPath $badSrcZip).Hash+'  '+[IO.Path]::GetFileName($badSrcZip)+"`n"))
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+(Join-Path $badSrcDir ([IO.Path]::GetFileName($strictPortZip)))+'" -SumsPath "'+(Join-Path $badSrcDir 'SHA256SUMS.txt')+'" -SourceZipPath "'+$badSrcZip+'" -ExpectedExeSha256 "'+$fixtureHash+'" -SourceManifestPath "'+$strictManifest+'" -StrictReleaseSet') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'SOURCE_CONTENT_MISSING') 'F27: placeholder-only source ZIP fails even with consistent sums and a manifest'
$emptyLicZip=Join-Path $scratch "AGDNS-$productVersion-win-x64.zip"
$emptyLicObj=[IO.Compression.ZipFile]::Open($emptyLicZip,[IO.Compression.ZipArchiveMode]::Create)
try{
  [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($emptyLicObj,$fixture,'AGDNS.exe',[IO.Compression.CompressionLevel]::Optimal)
  $emptyFile=Join-Path $scratch 'empty-license.txt';[IO.File]::WriteAllText($emptyFile,'')
  [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($emptyLicObj,$emptyFile,'LICENSE',[IO.Compression.CompressionLevel]::Optimal)
  foreach($n in @($requiredEntries|Where-Object{$_ -ne 'AGDNS.exe' -and $_ -ne 'LICENSE'})){
    $noticeTmp=Join-Path $scratch ('notice-'+[guid]::NewGuid().ToString('N')+'.txt');[IO.File]::WriteAllText($noticeTmp,'fixture notice with enough substance for a license file placeholder text')
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($emptyLicObj,$noticeTmp,$n,[IO.Compression.CompressionLevel]::Optimal)
  }
  [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($emptyLicObj,$strictReadme,'README.md',[IO.Compression.CompressionLevel]::Optimal)
}finally{$emptyLicObj.Dispose()}
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+$emptyLicZip+'" -ExpectedExeSha256 "'+$fixtureHash+'" -StrictReleaseSet') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'LICENSE_TRIVIAL') 'F27: empty LICENSE fails the strict content check'
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$validator+'" -ZipPath "'+$zipPath+'" -SourceZipPath "'+$strictSrcZip+'" -SumsPath "'+$strictSums+'" -StrictReleaseSet') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'MISSING_ENTRY|README') 'G14: StrictReleaseSet rejects archive missing README.md'
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -File "'+$srcPackTool+'" -OutputPath "'+$strictSrcZip+'"') -WindowsPowerShell
Check ($r.ExitCode -ne 0 -and ($r.Stdout+$r.Stderr+$r.Error) -match 'SOURCE_PACKAGE_OUTPUT_EXISTS') 'G14: package-source.ps1 refuses to overwrite existing output ZIP without -AllowOverwrite'
# U4/U5/U6: publish-update.ps1 -DryRun validates beta & CustomManifest offline with zero network calls and build.yml supports 4-part versions.
$pubTool=(Resolve-Path (Join-Path $PSScriptRoot '..\tools\publish-update.ps1')).Path
$betaFixture=Join-Path $scratch 'beta version fixture.exe'
$betaVer="$productVersion-beta.1"
Add-Type -TypeDefinition ($fixtureSource.Replace('PRODUCT_VERSION',$betaVer)) -OutputAssembly $betaFixture -OutputType ConsoleApplication
$betaOut=Join-Path $scratch 'publish-beta-dry'
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -ExecutionPolicy Bypass -File "'+$pubTool+'" -Channel beta -ExePath "'+$betaFixture+'" -OutputDirectory "'+$betaOut+'" -DryRun -SkipVerifyScripts') -WindowsPowerShell
$betaPlanPath=Join-Path $betaOut 'publish-plan.json'
$betaPlan=if(Test-Path -LiteralPath $betaPlanPath){Get-Content -Raw -LiteralPath $betaPlanPath|ConvertFrom-Json}else{$null}
$betaZip=Join-Path $betaOut "AGDNS-$betaVer-win-x64.zip"
$betaSums=Join-Path $betaOut 'SHA256SUMS.txt'
Check ($r.ExitCode -eq 0 -and $r.Stdout.Contains('PUBLISH_DRYRUN_PASS') -and $null -ne $betaPlan -and $betaPlan.DryRun -and $betaPlan.Channel -eq 'beta' -and $betaPlan.BetaBackend -eq 'MainRepoPrerelease' -and $betaPlan.TargetRepo -eq 'narechiyaprincess/Antigravity-Gemini-DNS' -and $betaPlan.IsPrerelease -and $betaPlan.Version -eq $betaVer -and (Test-Path -LiteralPath $betaZip) -and (Test-Path -LiteralPath $betaSums)) 'U4/U6: publish-update.ps1 -Channel beta -DryRun defaults to MainRepoPrerelease and validates ZIP + SHA256SUMS.txt offline'
$betaRepoOut=Join-Path $scratch 'publish-beta-repo-dry'
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -ExecutionPolicy Bypass -File "'+$pubTool+'" -Channel beta -BetaBackend GitHubBetaRepo -ExePath "'+$betaFixture+'" -OutputDirectory "'+$betaRepoOut+'" -DryRun -SkipVerifyScripts') -WindowsPowerShell
$betaRepoPlanPath=Join-Path $betaRepoOut 'publish-plan.json'
$betaRepoPlan=if(Test-Path -LiteralPath $betaRepoPlanPath){Get-Content -Raw -LiteralPath $betaRepoPlanPath|ConvertFrom-Json}else{$null}
Check ($r.ExitCode -eq 0 -and $r.Stdout.Contains('PUBLISH_DRYRUN_PASS') -and $null -ne $betaRepoPlan -and $betaRepoPlan.TargetRepo -eq 'narechiyaprincess/AGDNS-beta' -and $betaRepoPlan.Version -eq $betaVer) 'U4/U6: publish-update.ps1 -BetaBackend GitHubBetaRepo -DryRun targets AGDNS-beta offline'
$customOut=Join-Path $scratch 'publish-custom-dry'
$r=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -ExecutionPolicy Bypass -File "'+$pubTool+'" -Channel beta -BetaBackend CustomManifest -BaseDownloadUrl "https://updates.example.test/agdns/beta" -ExePath "'+$betaFixture+'" -OutputDirectory "'+$customOut+'" -DryRun -SkipVerifyScripts') -WindowsPowerShell
$customManifest=Join-Path $customOut 'beta-manifest.json'
$cm=if(Test-Path -LiteralPath $customManifest){Get-Content -Raw -LiteralPath $customManifest|ConvertFrom-Json}else{$null}
Check ($r.ExitCode -eq 0 -and $r.Stdout.Contains('PUBLISH_DRYRUN_PASS') -and $null -ne $cm -and $cm.schema -eq 'agdns-beta-manifest' -and $cm.version -eq $betaVer -and $cm.sha256 -eq (Get-FileHash -LiteralPath (Join-Path $customOut "AGDNS-$betaVer-win-x64.zip")).Hash) 'U4/U6: publish-update.ps1 -BetaBackend CustomManifest -DryRun emits valid beta-manifest.json'
$wfPath=Join-Path $PSScriptRoot '..\..\.github\workflows\build.yml'
$wfText=Get-Content -Raw -LiteralPath $wfPath
Check ($wfText.Contains('^\d+\.\d+\.\d+(?:\.\d+)?$') -and $wfText.Contains('^v\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$') -and $wfText.Contains('release_version') -and $wfText.Contains('-InformationalVersion $relVer') -and $wfText.Contains('-ExpectedVersion $relVer')) 'U5: .github/workflows/build.yml accepts 4-part versions (1.2.4.2) and builds/packages prerelease tags with matching InformationalVersion'
$rBadVer=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -ExecutionPolicy Bypass -File "'+$pubTool+'" -Channel beta -Version "1.2.4.3-beta..1" -DryRun -SkipVerifyScripts') -WindowsPowerShell
Check ($rBadVer.ExitCode -ne 0 -and ($rBadVer.Stdout+$rBadVer.Stderr+$rBadVer.Error) -match 'INVALID_VERSION') 'U4/P1-2: publish-update.ps1 rejects empty dot-segment prerelease version (1.2.4.3-beta..1)'
$rSign51=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -ExecutionPolicy Bypass -File "'+$pubTool+'" -Channel beta -ExePath "'+$betaFixture+'" -OutputDirectory "'+(Join-Path $scratch 'publish-sign51')+'" -SigningKeyPath "C:\nonexistent\key.pem" -DryRun -SkipVerifyScripts') -WindowsPowerShell
Check ($rSign51.ExitCode -ne 0 -and ($rSign51.Stdout+$rSign51.Stderr+$rSign51.Error) -match 'PWSH_REQUIRED_FOR_SIGNING') 'U4/P2-8: publish-update.ps1 -SigningKeyPath fails clearly on Windows PowerShell 5.1'
$tsTool=Join-Path $PSScriptRoot '..\..\tools\TestStand.Qemu.ps1'
$pwshExe=(Get-Command pwsh.exe -ErrorAction SilentlyContinue).Source
if($pwshExe -and (Test-Path -LiteralPath $tsTool)){
 $parityScript='Set-Location '''+(Split-Path -Parent (Split-Path -Parent $PSScriptRoot))+'''; . '''+$tsTool+'''; $s=Get-TestStandHostSnapshot; [pscustomobject]@{LocalNrpt=$s.LocalNrpt;EffectiveNrpt=$s.EffectiveNrpt;DoH=$s.DoH;InterfaceDns=$s.InterfaceDns;FirewallAgdns=$s.FirewallAgdns} | ConvertTo-Json -Compress'
 $r51=Invoke-BoundedProcess -FilePath $shell -Arguments ('-NoProfile -ExecutionPolicy Bypass -Command "'+$parityScript.Replace('"','\"')+'"') -WindowsPowerShell
 $r7=Invoke-BoundedProcess -FilePath $pwshExe -Arguments ('-NoProfile -ExecutionPolicy Bypass -Command "'+$parityScript.Replace('"','\"')+'"')
 Check ($r51.ExitCode -eq 0 -and $r7.ExitCode -eq 0 -and $r51.Stdout.Trim() -ceq $r7.Stdout.Trim()) 'S8.1: TestStand.Qemu.ps1 Hash-Rows snapshot hashes match identically between PS 5.1 and PS 7'
}
Write-Output ('TOOLING_FIXTURES_PASS '+$count+' scratch='+$scratch)
