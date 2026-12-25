#requires -Version 5.1
<#
.SYNOPSIS
  Unified 4-mode offline verification runner for AGDNS.
  Modes: FAST | STANDARD | RELEASE | EXTENDED (non-admin Windows host safe, zero QEMU required for FAST/STANDARD).
#>
[CmdletBinding()]
param(
  [ValidateSet('FAST', 'STANDARD', 'RELEASE', 'EXTENDED')][string]$Mode = 'STANDARD',
  [string]$Tag = '',
  [switch]$NoBuild,
  [switch]$Publish,
  [string]$Dotnet = '',
  [string]$DisposableProfileSid = '',
  [string]$OwnerProfileSid = '',
  [switch]$VerifyNativeReadiness,
  [switch]$OwnerApprovedVmStand,
  [string]$MutantSpec = '',
  [string]$RestoreSource = ''
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'BoundedProcess.ps1')

$srcRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$repoRoot = (Resolve-Path (Join-Path $srcRoot '..')).Path
$dn = if ($Dotnet) { $Dotnet } elseif ($env:AGDNS_DOTNET) { $env:AGDNS_DOTNET } else { 'dotnet' }
$ps = Get-WindowsPowerShellPath
if (-not $Tag) { $Tag = ($Mode.ToLowerInvariant() + '-' + [DateTime]::UtcNow.ToString('yyyyMMddHHmmss') + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 6))) }
if ($Tag -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$') { throw 'INVALID_LOG_TAG' }

if ($Publish -and $Mode -notin @('RELEASE', 'EXTENDED')) {
  throw 'PUBLISH_REQUIRES_RELEASE_MODE: use -Mode RELEASE or EXTENDED before publishing'
}

$logRoot = Join-Path $srcRoot ('.work\logs\' + $Tag)
if (Test-Path -LiteralPath $logRoot) { throw "LOG_TAG_ALREADY_EXISTS: $logRoot" }
[IO.Directory]::CreateDirectory($logRoot) | Out-Null

$swAll = [Diagnostics.Stopwatch]::StartNew()
$steps = New-Object 'System.Collections.Generic.List[object]'
$skipped = New-Object 'System.Collections.Generic.List[string]'
$script:ownedTestRegistrySession = $false
$sourceManifestSha256 = $null
$sourceStable = $null
$releaseBytes = $null
$releaseSha256 = $null
$testBytes = $null
$testSha256 = $null
$savedVars = @{}
foreach ($v in @('AGDNS_EXE', 'AGDNS_TEST_EXE', 'AGDNS_TEST_EXE_SHA256', 'AGDNS_TEST_EXE_BYTES', 'AGDNS_TEST_DLL_SHA256', 'AGDNS_TEST_DLL_BYTES', 'AGDNS_SELFTEST_LOG', 'AGDNS_POLICY_CONTRACT_LOG', 'AGDNS_UI_SMOKE_PLAIN_DIR', 'AGDNS_UI_SMOKE_PLAIN_LOG', 'AGDNS_UI_SMOKE_STATES_DIR', 'AGDNS_UI_SMOKE_STATES_LOG', 'AGDNS_UI_SMOKE_EN_LOG', 'AGDNS_UI_STRESS_LOG', 'AGDNS_SKIP_UI_STRESS')) {
  $savedVars[$v] = [Environment]::GetEnvironmentVariable($v, 'Process')
}

function Invoke-Step {
  param([string]$Name, [string]$File, [string]$Arguments, [string]$LogName, [int]$TimeoutSec = 600, [switch]$WinPS)
  $stepSw = [Diagnostics.Stopwatch]::StartNew()
  $r = Invoke-BoundedProcess -FilePath $File -Arguments $Arguments -WorkingDirectory $srcRoot -TimeoutMilliseconds ($TimeoutSec * 1000) -WindowsPowerShell:$WinPS
  $stepSw.Stop()
  $logPath = Join-Path $logRoot $LogName
  [IO.File]::WriteAllText($logPath, ($r.Stdout + $r.Stderr + $r.Error), [Text.Encoding]::UTF8)
  $steps.Add([ordered]@{ Name = $Name; ExitCode = $r.ExitCode; ElapsedMs = [int]$stepSw.ElapsedMilliseconds; Log = $LogName })
  Write-Host ("[{0}] {1} exit={2} ({3} ms)" -f $Mode, $Name, $r.ExitCode, $stepSw.ElapsedMilliseconds)
  if ($r.ExitCode -ne 0) { throw ("STEP_FAILED: {0} (exit={1}, see {2})" -f $Name, $r.ExitCode, $logPath) }
  return [pscustomobject]@{ Result = $r; LogPath = $logPath; Out = ($r.Stdout + $r.Stderr) }
}

function Assert-TestRegistryClean {
  if (Test-Path -LiteralPath 'HKCU:\Software\AgDnsTest') {
    $k = Get-Item -LiteralPath 'HKCU:\Software\AgDnsTest' -ErrorAction SilentlyContinue
    if ($k -and $k.SubKeyCount -eq 0 -and $k.ValueCount -eq 0) { Remove-Item -LiteralPath 'HKCU:\Software\AgDnsTest' -Force }
  }
}

try {
  if ($Mode -eq 'RELEASE' -or $Mode -eq 'EXTENDED') {
    $vArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSScriptRoot\verify.ps1`" -Tag `"$Tag-verify`""
    if ($NoBuild) { $vArgs += ' -NoBuild' }
    if ($Publish) { $vArgs += ' -Publish' }
    if ($Dotnet) { $vArgs += " -Dotnet `"$Dotnet`"" }
    if ($DisposableProfileSid) { $vArgs += " -DisposableProfileSid `"$DisposableProfileSid`"" }
    if ($OwnerProfileSid) { $vArgs += " -OwnerProfileSid `"$OwnerProfileSid`"" }
    $null = Invoke-Step -Name 'RELEASE_GATE' -File $ps -Arguments $vArgs -LogName 'release_gate.txt' -TimeoutSec 2400 -WinPS
    if ($VerifyNativeReadiness) {
      $verifyReleaseExe = if ($NoBuild) {
        Join-Path $srcRoot '.work\build\AGDNS.exe'
      } else {
        Join-Path $srcRoot (".work\logs\$Tag-verify\release\AGDNS.exe")
      }
      $readinessArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSScriptRoot\Prepare-NativeCampaign.ps1`" -ExePath `"$verifyReleaseExe`""
      if ($OwnerApprovedVmStand) { $readinessArgs += ' -OwnerApprovedVmStand' }
      $null = Invoke-Step -Name 'NATIVE_READINESS' -File $ps -Arguments $readinessArgs -LogName 'native_readiness.txt' -TimeoutSec 120 -WinPS
    }
    if ($Mode -eq 'EXTENDED') {
      $verifyTestsExe = Join-Path $srcRoot (".work\logs\$Tag-verify\tests\AGDNS.exe")
      if (-not (Test-Path -LiteralPath $verifyTestsExe)) { throw "MISSING_TEST_EXE_FOR_EXTENDED: $verifyTestsExe" }
      $mutScript = Join-Path $PSScriptRoot 'mutate.py'
      if ($MutantSpec -and (Test-Path -LiteralPath $mutScript) -and (Test-Path -LiteralPath $MutantSpec)) {
        $null = Invoke-Step -Name 'MUTATE_PY' -File 'python' -Arguments "`"$mutScript`" `"$MutantSpec`"" -LogName 'mutate_py.txt' -TimeoutSec 600
      } elseif (Test-Path -LiteralPath $mutScript) {
        $null = Invoke-Step -Name 'MUTATE_SYNTAX' -File 'python' -Arguments "-m py_compile `"$mutScript`"" -LogName 'mutate_syntax.txt' -TimeoutSec 60
      }
    }
  } else {
    # FAST & STANDARD modes (non-admin desktop safe, zero QEMU, zero host mutation)
    if (Test-Path -LiteralPath 'HKCU:\Software\AgDnsTest') { throw 'PREEXISTING_TEST_REGISTRY: preserve HKCU\Software\AgDnsTest before running tests' }
    $script:ownedTestRegistrySession = $true
    $sourceBeforePath = Join-Path $logRoot 'source-before.json'
    & (Join-Path $repoRoot 'tools\Write-SourceManifest.ps1') -Destination $sourceBeforePath | Out-Null
    $sourceManifestSha256 = (Get-FileHash -LiteralPath $sourceBeforePath -Algorithm SHA256).Hash
    $testDir = Join-Path $logRoot 'tests'
    $testExe = Join-Path $testDir 'AGDNS.exe'
    $releaseDir = Join-Path $logRoot 'release'
    $releaseExe = Join-Path $releaseDir 'AGDNS.exe'

    $restoreScriptArg = if ($RestoreSource) { " -RestoreSource `"$RestoreSource`"" } else { '' }
    if (-not $NoBuild) {
      $null = Invoke-Step -Name 'BUILD_TESTS' -File $ps -Arguments "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$srcRoot\tests\Build-Tests.ps1`" -Dotnet `"$dn`" -OutputDirectory `"$testDir`"$restoreScriptArg" -LogName 'build_tests.txt' -TimeoutSec 900 -WinPS
    } else {
      $skipped.Add('BUILD_TESTS')
      $candidateTest = Join-Path $srcRoot '.work\tests\AGDNS.exe'
      if (-not (Test-Path -LiteralPath $candidateTest)) { throw "NO_BUILD_TEST_EXE_MISSING: $candidateTest" }
      $testExe = $candidateTest
    }
    $env:AGDNS_TEST_EXE = $testExe
    $env:AGDNS_TEST_EXE_SHA256 = (Get-FileHash -LiteralPath $testExe -Algorithm SHA256).Hash
    $env:AGDNS_TEST_EXE_BYTES = [string](Get-Item -LiteralPath $testExe).Length
    $testSha256 = $env:AGDNS_TEST_EXE_SHA256
    $testBytes = [int64]$env:AGDNS_TEST_EXE_BYTES
    $testDll = Join-Path (Split-Path -Parent $testExe) 'AGDNS.dll'
    if (Test-Path -LiteralPath $testDll) {
      $env:AGDNS_TEST_DLL_SHA256 = (Get-FileHash -LiteralPath $testDll -Algorithm SHA256).Hash
      $env:AGDNS_TEST_DLL_BYTES = [string](Get-Item -LiteralPath $testDll).Length
    } else {
      Remove-Item Env:AGDNS_TEST_DLL_SHA256, Env:AGDNS_TEST_DLL_BYTES -ErrorAction SilentlyContinue
    }

    # Level 1: single unified C# offline suite + fast static doc/manifest/cleanup invariants
    $st = Invoke-Step -Name 'SELF_TEST' -File $testExe -Arguments '--self-test' -LogName 'self_test.txt' -TimeoutSec 600
    $stMatch = [regex]::Match($st.Out, 'OFFLINE_WIRE_PASS (\d+)')
    if (-not $stMatch.Success -or [int]$stMatch.Groups[1].Value -lt 3800) { throw 'SELF_TEST_MISSING_OR_TRUNCATED_PASS_MARKER' }
    $env:AGDNS_SELFTEST_LOG = $st.LogPath
    $null = Invoke-Step -Name 'OWNERSHIP_DOC' -File $ps -Arguments "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$srcRoot\tests\Ownership.Doc.Tests.ps1`" -ScratchPath `"$logRoot\ownership_doc`"" -LogName 'ownership_doc.txt' -TimeoutSec 60 -WinPS
    $null = Invoke-Step -Name 'SOURCE_MANIFEST' -File $ps -Arguments "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$srcRoot\tests\SourceManifest.Tests.ps1`" -ScratchRoot `"$logRoot\source_manifest`"" -LogName 'source_manifest.txt' -TimeoutSec 60 -WinPS
    $null = Invoke-Step -Name 'FREEZE_CLEANUP' -File $ps -Arguments "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$srcRoot\tests\FreezeCleanup.Tests.ps1`" -ScratchRoot `"$logRoot\freeze_cleanup`"" -LogName 'freeze_cleanup.txt' -TimeoutSec 60 -WinPS

    if ($Mode -eq 'STANDARD') {
      if (-not $NoBuild) {
        $null = Invoke-Step -Name 'BUILD_RELEASE' -File $ps -Arguments "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$srcRoot\app\Build.ps1`" -Dotnet `"$dn`" -OutputDirectory `"$releaseDir`"$restoreScriptArg" -LogName 'build_release.txt' -TimeoutSec 900 -WinPS
      } else {
        $skipped.Add('BUILD_RELEASE')
        $fallbackRel = Join-Path $srcRoot '.work\build\AGDNS.exe'
        if (-not (Test-Path -LiteralPath $fallbackRel)) { throw "NO_BUILD_RELEASE_EXE_MISSING: $fallbackRel" }
        $releaseExe = $fallbackRel
      }
      $env:AGDNS_EXE = $releaseExe

      # Release budget (21,500,000 B per A5/B5 decision in docs/v1.2.5/DECISIONS.md) + Release CLI test-stand/broker rejection & --version / --help --en check
      $releaseBytes = (Get-Item -LiteralPath $releaseExe).Length
      $releaseSha256 = (Get-FileHash -LiteralPath $releaseExe -Algorithm SHA256).Hash
      if ($releaseBytes -gt 21500000) { throw ("RELEASE_SIZE_EXCEEDED: {0} > 21500000" -f $releaseBytes) }
      $relCliSw = [Diagnostics.Stopwatch]::StartNew()
      $relCliLog = New-Object 'System.Text.StringBuilder'
      foreach ($chk in @(
        @{ Args = '--self-test'; Exit = 3; Marker = 'TEST_STAND_NOT_IN_RELEASE' },
        @{ Args = '--conflict-resolution-test'; Exit = 3; Marker = 'TEST_STAND_NOT_IN_RELEASE' },
        @{ Args = '--patcher-self-test'; Exit = 3; Marker = 'TEST_STAND_NOT_IN_RELEASE' },
        @{ Args = '--policy-contract-test'; Exit = 3; Marker = 'TEST_STAND_NOT_IN_RELEASE' },
        @{ Args = '--all-contract-tests'; Exit = 3; Marker = 'TEST_STAND_NOT_IN_RELEASE' },
        @{ Args = '--broker-status'; Exit = 3; Marker = 'BROKER_NOT_IN_RELEASE' },
        @{ Args = '--version'; Exit = 0; Marker = '' },
        @{ Args = '--help --en'; Exit = 0; Marker = '--en' }
      )) {
        $cr = Invoke-BoundedProcess -FilePath $releaseExe -Arguments $chk.Args -WorkingDirectory $srcRoot -TimeoutMilliseconds 30000
        $combined = $cr.Stdout + $cr.Stderr
        [void]$relCliLog.AppendLine(("{0} => exit={1}`n{2}" -f $chk.Args, $cr.ExitCode, $combined.Trim()))
        if ($cr.ExitCode -ne $chk.Exit -or ($chk.Marker -and -not $combined.Contains($chk.Marker))) {
          throw ("RELEASE_CLI_CHECK_FAILED: args={0} exit={1}" -f $chk.Args, $cr.ExitCode)
        }
      }
      $relCliSw.Stop()
      [IO.File]::WriteAllText((Join-Path $logRoot 'release_cli.txt'), $relCliLog.ToString(), [Text.Encoding]::UTF8)
      $steps.Add([ordered]@{ Name = 'RELEASE_SIZE_AND_CLI'; ExitCode = 0; ElapsedMs = [int]$relCliSw.ElapsedMilliseconds; Log = 'release_cli.txt' })
      Write-Host ("[{0}] RELEASE_SIZE_AND_CLI bytes={1} exit=0 ({2} ms)" -f $Mode, $releaseBytes, $relCliSw.ElapsedMilliseconds)

      # Standalone EMPTYDIR verification: Release EXE works alone in an empty directory without adjacent files
      $emptySw = [Diagnostics.Stopwatch]::StartNew()
      $emptyDir = Join-Path ([IO.Path]::GetTempPath()) ('agdns-empty-' + [guid]::NewGuid().ToString('N'))
      [IO.Directory]::CreateDirectory($emptyDir) | Out-Null
      try {
        $loneExe = Join-Path $emptyDir 'AGDNS.exe'
        Copy-Item -LiteralPath $releaseExe -Destination $loneExe
        $csvVer = [regex]::Match((Get-Content -LiteralPath (Join-Path $srcRoot 'app\AGDNS.csproj') -Raw), '<Version>([^<]+)</Version>').Groups[1].Value
        $eVer = Invoke-BoundedProcess -FilePath $loneExe -Arguments '--version' -WorkingDirectory $emptyDir -TimeoutMilliseconds 30000
        $eScr = Invoke-BoundedProcess -FilePath $loneExe -Arguments '--verify-scripts' -WorkingDirectory $emptyDir -TimeoutMilliseconds 60000
        $eRef = Invoke-BoundedProcess -FilePath $loneExe -Arguments '--self-test' -WorkingDirectory $emptyDir -TimeoutMilliseconds 30000
        $emptyOut = "version exit=$($eVer.ExitCode) out=$($eVer.Stdout.Trim()) (csproj $csvVer)`nverify-scripts exit=$($eScr.ExitCode) out=$($eScr.Stdout.Trim())`nself-test exit=$($eRef.ExitCode) out=$(($eRef.Stdout + $eRef.Stderr).Trim())"
        [IO.File]::WriteAllText((Join-Path $logRoot 'emptydir.txt'), $emptyOut, [Text.Encoding]::UTF8)
        if ($eVer.ExitCode -ne 0 -or $eVer.Stdout.Trim() -ne $csvVer -or $eScr.ExitCode -ne 0 -or $eScr.Stdout -notmatch '"Verified": true' -or $eRef.ExitCode -ne 3 -or ($eRef.Stdout + $eRef.Stderr) -notmatch 'TEST_STAND_NOT_IN_RELEASE') {
          throw ("EMPTYDIR_FAILED: " + $emptyOut)
        }
        $emptySw.Stop()
        $steps.Add([ordered]@{ Name = 'EMPTYDIR'; ExitCode = 0; ElapsedMs = [int]$emptySw.ElapsedMilliseconds; Log = 'emptydir.txt' })
        Write-Host ("[{0}] EMPTYDIR version={1} exit=0 ({2} ms)" -f $Mode, $csvVer, $emptySw.ElapsedMilliseconds)
      } finally {
        $tmpRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
        $resEmpty = [IO.Path]::GetFullPath($emptyDir)
        if ($resEmpty.StartsWith($tmpRoot, [StringComparison]::OrdinalIgnoreCase) -and (Split-Path -Leaf $resEmpty) -match '^agdns-empty-[a-f0-9]{32}$' -and -not ((Get-Item -LiteralPath $resEmpty).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
          Remove-Item -LiteralPath $resEmpty -Recurse -Force -ErrorAction SilentlyContinue
        }
      }

      # Plain Release DLL without test stand + static NO_TEST_STAND scan
      $scanDir = Join-Path $logRoot 'release-dll'
      $dllRestoreArg = if ($RestoreSource) { " `"-p:RestoreSources=$RestoreSource`"" } else { '' }
      $null = Invoke-Step -Name 'BUILD_RELEASE_DLL' -File $dn -Arguments "build `"$srcRoot\app\AGDNS.csproj`" -c Release -r win-x64 --nologo `"-p:BaseOutputPath=$scanDir/bin/`" `"-p:BaseIntermediateOutputPath=$scanDir/obj/`"$dllRestoreArg" -LogName 'release_dll_build.txt' -TimeoutSec 600
      $relDll = Join-Path $scanDir 'bin\Release\net10.0-windows\win-x64\AGDNS.dll'
      if (-not (Test-Path -LiteralPath $relDll)) { throw "MISSING_RELEASE_DLL: $relDll" }
      $standMarkers = @('OfflineTests','SyntheticScenarios','UiSurfaceCheck','SyntheticTransport','BrokerProtocol','BrokerNative','MemoryBrowserEnv','FakeBrowserUiServices','BrowserSmokeMessage','FakeReadOnlyUiServices','FakeDiagnosticUiServices')
      $dllText = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($relDll))
      $leaks = @($standMarkers | Where-Object { $dllText.Contains($_) })
      if ($leaks.Count -gt 0) { throw ("NO_TEST_STAND_FAILED: " + ($leaks -join ',')) }

      # Consolidated contracts (1 process spawn via --all-contract-tests)
      $allContractArgs = "--all-contract-tests `"$relDll`""
      $acTest = Invoke-BoundedProcess -FilePath $testExe -Arguments $allContractArgs -WorkingDirectory $srcRoot -TimeoutMilliseconds 300000
      if ($acTest.ExitCode -eq 0 -and ($acTest.Stdout + $acTest.Stderr) -match 'ALL_CONTRACTS_PASS ') {
        [IO.File]::WriteAllText((Join-Path $logRoot 'all_contracts.txt'), ($acTest.Stdout + $acTest.Stderr), [Text.Encoding]::UTF8)
        $steps.Add([ordered]@{ Name = 'ALL_CONTRACTS'; ExitCode = 0; ElapsedMs = [int]$acTest.ElapsedMilliseconds; Log = 'all_contracts.txt' })
        Write-Host ("[{0}] ALL_CONTRACTS exit=0 ({1} ms)" -f $Mode, $acTest.ElapsedMilliseconds)
      } else {
        throw ("ALL_CONTRACTS_FAILED: exit={0} out={1} err={2}" -f $acTest.ExitCode, $acTest.Stdout, $acTest.Stderr)
      }
      Assert-TestRegistryClean

      $null = Invoke-Step -Name 'REGISTRY_STAND' -File $ps -Arguments "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$srcRoot\tests\RegistryStand.Contracts.Tests.ps1`" -StandPath `"$testExe`" -ProductPath `"$releaseExe`" -ProductAssemblyPath `"$relDll`" -DebugProductPath `"$releaseExe`" -ScratchRoot `"$logRoot\registry-stand`"" -LogName 'registry_stand.txt' -TimeoutSec 180 -WinPS
      $null = Invoke-Step -Name 'ENGINE_PS' -File $ps -Arguments "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$srcRoot\tests\run_engine_ps_tests.ps1`" -ScratchRoot `"$logRoot\engine-ps`" -ReceiptPath `"$logRoot\engine_ps_receipt.json`"" -LogName 'engine_ps.txt' -TimeoutSec 600 -WinPS
      $null = Invoke-Step -Name 'GATE_EVIDENCE' -File $ps -Arguments "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$srcRoot\tests\GateEvidence.Tests.ps1`" -ScratchRoot `"$logRoot\gate_evidence`"" -LogName 'gate_evidence.txt' -TimeoutSec 120 -WinPS
      $null = Invoke-Step -Name 'GATE_WRAPPER' -File $ps -Arguments "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$srcRoot\tests\GateEvidence.Wrapper.Tests.ps1`" -ScratchRoot `"$logRoot\wrapper-fixtures`"" -LogName 'gate_wrapper.txt' -TimeoutSec 180 -WinPS
      $null = Invoke-Step -Name 'TOOLING_TESTS' -File $ps -Arguments "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$srcRoot\tests\Tooling.Tests.ps1`" -EvidenceDirectory `"$logRoot\tooling-fixtures`"" -LogName 'tooling.txt' -TimeoutSec 300 -WinPS

      # Off-screen UI smoke / states / surfaces / scale (non-mutating clipboard via IClipboard)
      $uiDir = Join-Path $logRoot 'ui'
      $uiPlain = Join-Path $uiDir 'plain'
      $uiStates = Join-Path $uiDir 'states'
      $uiDpi = Join-Path $uiDir 'states-dpi'
      [IO.Directory]::CreateDirectory($uiPlain) | Out-Null
      [IO.Directory]::CreateDirectory($uiStates) | Out-Null
      [IO.Directory]::CreateDirectory($uiDpi) | Out-Null

      $uPlain = Invoke-Step -Name 'UI_SMOKE' -File $testExe -Arguments "--ui-smoke `"$uiPlain\smoke.png`"" -LogName 'ui_smoke.txt' -TimeoutSec 240
      $env:AGDNS_UI_SMOKE_PLAIN_DIR = $uiPlain; $env:AGDNS_UI_SMOKE_PLAIN_LOG = $uPlain.LogPath

      $uStates = Invoke-Step -Name 'UI_SMOKE_STATES' -File $testExe -Arguments "--ui-smoke `"$uiStates\smoke.png`" --states" -LogName 'ui_states.txt' -TimeoutSec 240
      $env:AGDNS_UI_SMOKE_STATES_DIR = $uiStates; $env:AGDNS_UI_SMOKE_STATES_LOG = $uStates.LogPath

      $null = Invoke-Step -Name 'UI_SURFACES' -File $testExe -Arguments '--ui-surfaces' -LogName 'ui_surfaces.txt' -TimeoutSec 120

      foreach ($d in 96, 120, 144, 168, 192) {
        foreach ($en in '', '--en') {
          $tagDpi = "ui_scale_$d$en"
          $sOut = Invoke-Step -Name ("UI_SCALE_$d$en") -File $testExe -Arguments "--ui-smoke `"$uiDpi\s$d$en.png`" --states --dpi $d $en" -LogName ($tagDpi + '.txt') -TimeoutSec 240
          if ($d -eq 96 -and $en -eq '--en') { $env:AGDNS_UI_SMOKE_EN_LOG = $sOut.LogPath }
        }
      }

      # Deduplicated offline E2E (reuses SELF_TEST, UI_SMOKE, skips --ui-stress in STANDARD)
      $env:AGDNS_SKIP_UI_STRESS = '1'
      $skipped.Add('UI_STRESS')
      $null = Invoke-Step -Name 'E2E_OFFLINE' -File $ps -Arguments "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$srcRoot\tests\run_offline_e2e_tests.ps1`" -CustomScratchPath `"$logRoot\e2e-scratch`" -ReceiptPath `"$logRoot\offline_e2e_receipt.json`"" -LogName 'e2e.txt' -TimeoutSec 900 -WinPS
      Assert-TestRegistryClean
    }
  }

  if ($sourceManifestSha256) {
    $sourceAfterPath = Join-Path $logRoot 'source-after.json'
    & (Join-Path $repoRoot 'tools\Write-SourceManifest.ps1') -Destination $sourceAfterPath | Out-Null
    $afterHash = (Get-FileHash -LiteralPath $sourceAfterPath -Algorithm SHA256).Hash
    $sourceStable = ($afterHash -eq $sourceManifestSha256)
    if (-not $sourceStable) { throw 'SOURCE_DRIFT_DURING_TEST_RUN' }
  }

  $swAll.Stop()
  $summary = [ordered]@{
    Schema = 1
    Mode = $Mode
    Status = 'PASS'
    Tag = $Tag
    TimestampUtc = [DateTime]::UtcNow.ToString('o')
    TotalElapsedMs = [int]$swAll.ElapsedMilliseconds
    SourceManifestSHA256 = $sourceManifestSha256
    SourceStable = $sourceStable
    ReleaseExeBytes = $releaseBytes
    ReleaseExeSHA256 = $releaseSha256
    TestExeBytes = $testBytes
    TestExeSHA256 = $testSha256
    Skipped = @($skipped.ToArray())
    Steps = @($steps.ToArray())
  }
  $summaryPath = Join-Path $logRoot 'test-summary.json'
  [IO.File]::WriteAllText($summaryPath, ($summary | ConvertTo-Json -Depth 6), [Text.Encoding]::UTF8)
  Write-Host ("TEST_MODE_PASS mode={0} elapsed_ms={1} summary={2}" -f $Mode, $swAll.ElapsedMilliseconds, $summaryPath)
  exit 0
} finally {
  foreach ($k in $savedVars.Keys) { [Environment]::SetEnvironmentVariable($k, $savedVars[$k], 'Process') }
  if ($script:ownedTestRegistrySession) { Assert-TestRegistryClean }
}
