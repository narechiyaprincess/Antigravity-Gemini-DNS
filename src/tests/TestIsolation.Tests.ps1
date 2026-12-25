param(
    [Parameter(Mandatory = $true)][string]$ScratchPath,
    [string]$AppPath = '',
    [switch]$SkipPositiveSuites
)
# F01 / G01 regression test suite: verifies PowerShell mock isolation, command-origin
# provenance checks, direct entrypoint guards, wrapper & child-process autoload blocking,
# simulated missing-mock refusal, non-admin enforcement, and safe positive happy paths.
#
# SAFETY INVARIANT:
# - Never invokes any real Windows network, firewall, NRPT, DoH, or scheduled-task command.
# - Never executes unguarded Engine.ConflictResolution.Tests.ps1 or run_engine_ps_tests.ps1;
#   positive suites run ONLY after static + negative isolation gates succeed.
$ErrorActionPreference = 'Stop'

$testsRoot = $PSScriptRoot
$appRoot = if ($AppPath) { (Resolve-Path -LiteralPath $AppPath).Path } else { (Resolve-Path -LiteralPath (Join-Path $testsRoot '..\app')).Path }
$enginePath = Join-Path $appRoot 'Engine.ps1'
$wrapperPath = Join-Path $testsRoot 'run_engine_ps_tests.ps1'
$conflictSuitePath = Join-Path $testsRoot 'Engine.ConflictResolution.Tests.ps1'
$helpersDir = Join-Path $testsRoot 'helpers'
$ps51 = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'

$scratchFull = [IO.Path]::GetFullPath($ScratchPath)
if (Test-Path -LiteralPath $scratchFull) {
    throw "SCRATCH_EXISTS: provide a fresh -ScratchPath ($scratchFull)"
}
New-Item -ItemType Directory -Path $scratchFull | Out-Null

$script:Pass = 0
$script:Fail = 0
$script:Failures = New-Object System.Collections.Generic.List[string]

function Check([bool]$Condition, [string]$Label, [string]$Detail = '') {
    if ($Condition) {
        $script:Pass++
        Write-Output ("PASS " + $Label)
    } else {
        $script:Fail++
        $msg = "FAIL " + $Label + $(if ($Detail) { " :: " + $Detail } else { '' })
        $script:Failures.Add($msg)
        Write-Output $msg
    }
}

function Invoke-ChildPs51 {
    param(
        [string]$ScriptText,
        [string]$WorkingDirectory = $scratchFull,
        [int]$TimeoutMs = 120000
    )
    $fullScript = "`$ProgressPreference = 'SilentlyContinue'`r`n" + $ScriptText
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($fullScript))
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ps51
    $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded"
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $psi.EnvironmentVariables['PSModulePath'] = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\Modules'
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutMs)) {
        try { $proc.Kill() } catch {}
        return [pscustomobject]@{ Exit = -1; Text = 'TIMEOUT'; Stdout = ''; Stderr = 'TIMEOUT' }
    }
    $proc.WaitForExit()
    $so = $stdoutTask.Result
    $se = $stderrTask.Result
    return [pscustomobject]@{ Exit = $proc.ExitCode; Stdout = $so; Stderr = $se; Text = ($so + $se) }
}

function Invoke-ChildPs51File {
    param(
        [string]$FilePath,
        [string[]]$FileArgs = @(),
        [string]$WorkingDirectory = $scratchFull,
        [int]$TimeoutMs = 300000,
        [hashtable]$EnvOverrides = @{}
    )
    $quotedArgs = @($FileArgs | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    }) -join ' '
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ps51
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $FilePath + '"' + $(if ($quotedArgs) { ' ' + $quotedArgs } else { '' })
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $psi.EnvironmentVariables['PSModulePath'] = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\Modules'
    foreach ($k in $EnvOverrides.Keys) {
        if ($null -eq $EnvOverrides[$k]) {
            $psi.EnvironmentVariables.Remove($k)
        } else {
            $psi.EnvironmentVariables[$k] = [string]$EnvOverrides[$k]
        }
    }
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutMs)) {
        try { $proc.Kill() } catch {}
        return [pscustomobject]@{ Exit = -1; Text = 'TIMEOUT'; Stdout = ''; Stderr = 'TIMEOUT' }
    }
    $proc.WaitForExit()
    $so = $stdoutTask.Result
    $se = $stderrTask.Result
    return [pscustomobject]@{ Exit = $proc.ExitCode; Stdout = $so; Stderr = $se; Text = ($so + $se) }
}

function Expand-HelperSources([string]$ScriptText, [string]$BaseDir) {
    $combined = New-Object System.Text.StringBuilder
    [void]$combined.AppendLine($ScriptText)
    $matches = [regex]::Matches($ScriptText, "Join-Path\s+\`$(?:PSScriptRoot|\w+)\s+['""]([^'""]*helpers[^'""]*\.ps1)['""]")
    $seen = @{}
    foreach ($m in $matches) {
        $rel = $m.Groups[1].Value
        $full = [IO.Path]::GetFullPath((Join-Path $BaseDir $rel))
        if (-not $seen.ContainsKey($full) -and (Test-Path -LiteralPath $full)) {
            $seen[$full] = $true
            [void]$combined.AppendLine("`r`n# --- HELPER: $full ---")
            [void]$combined.AppendLine([IO.File]::ReadAllText($full, [Text.UTF8Encoding]::new($false)))
        }
    }
    return $combined.ToString()
}

function Test-PsLiteralSingleQuoted([string]$Text, [string]$Name) {
    return ($Text -match ("'" + [regex]::Escape($Name) + "'")) -or ($Text -match ('"' + [regex]::Escape($Name) + '"'))
}

function Test-CommandHasLocalOrigin {
    param([Parameter(Mandatory = $true)][string]$Name)
    $cmd = Get-Command -Name $Name -ListImported -ErrorAction SilentlyContinue
    if ($null -eq $cmd) { return [pscustomobject]@{ Ok = $false; Reason = 'MISSING' } }
    if ($cmd.CommandType -ne 'Function') { return [pscustomobject]@{ Ok = $false; Reason = "TYPE=$($cmd.CommandType)" } }
    if (-not [string]::IsNullOrEmpty($cmd.ModuleName)) { return [pscustomobject]@{ Ok = $false; Reason = "MODULE=$($cmd.ModuleName)" } }
    if (-not [string]::IsNullOrEmpty($cmd.Source)) { return [pscustomobject]@{ Ok = $false; Reason = "SOURCE=$($cmd.Source)" } }
    if ($null -eq $cmd.ScriptBlock) { return [pscustomobject]@{ Ok = $false; Reason = 'NO_SCRIPTBLOCK' } }
    return [pscustomobject]@{ Ok = $true; Reason = 'LOCAL_FUNCTION' }
}

function New-SyntheticSentinelApp([string]$Dir) {
    New-Item -ItemType Directory -Path $Dir -Force | Out-Null
    $sentinelEngine = @'
param([switch]$LibraryOnly, $Servers = @(), [string]$Template = '', [string]$ProfileName = '')
$script:Servers = @($Servers)
$script:Template = $Template
$script:ProfileName = $ProfileName
$script:CoreHosts = @('daily-cloudcode-pa.googleapis.com','cloudcode-pa.googleapis.com')
$script:GeminiHosts = @('gemini.google.com')
$script:GoogleNamespaces = @('.google.com')
function Write-Sentinel([string]$What) {
    Write-Output ("SENTINEL_ENGINE_INVOKED:" + $What)
    throw ("SENTINEL_ENGINE_ABORT:" + $What)
}
function Same-NamespaceSet { Write-Sentinel 'Same-NamespaceSet' }
function Get-Status { Write-Sentinel 'Get-Status' }
function Get-FailedSystemHosts { Write-Sentinel 'Get-FailedSystemHosts' }
function Invoke-ResolveConflicts { Write-Sentinel 'Invoke-ResolveConflicts' }
function Invoke-RollbackConflicts { Write-Sentinel 'Invoke-RollbackConflicts' }
function Invoke-Restore { Write-Sentinel 'Invoke-Restore' }
function Enable-State { Write-Sentinel 'Enable-State' }
function Read-ConflictBackup { Write-Sentinel 'Read-ConflictBackup' }
function Save-ConflictBackup { Write-Sentinel 'Save-ConflictBackup' }
function Analyze-DnsRules { Write-Sentinel 'Analyze-DnsRules' }
function Write-HostsLinesAtomic { Write-Sentinel 'Write-HostsLinesAtomic' }
function Test-BogusIp { Write-Sentinel 'Test-BogusIp' }
function Strip-AgdnsAltHostsLines { Write-Sentinel 'Strip-AgdnsAltHostsLines' }
function Get-UnshadowedProbeHosts { Write-Sentinel 'Get-UnshadowedProbeHosts' }
function Rule-Fingerprint { Write-Sentinel 'Rule-Fingerprint' }
function Get-FwOutboundBlockRules { Write-Sentinel 'Get-FwOutboundBlockRules' }
function Restore-PreviousProfile { Write-Sentinel 'Restore-PreviousProfile' }
function Get-AssistedContext { Write-Sentinel 'Get-AssistedContext' }
function Get-Hosts { Write-Sentinel 'Get-Hosts' }
function Diagnose { Write-Sentinel 'Diagnose' }
function Remove-FwCompatRule { Write-Sentinel 'Remove-FwCompatRule' }
function Get-HostsConflicts { Write-Sentinel 'Get-HostsConflicts' }
function Get-MachineZapretBackupPath { return (Join-Path $script:Root 'zapret-backup.json') }
function Get-BrowserPolicyBackupPath { return (Join-Path $script:Root 'browser-policy-backup.json') }
function Test-IsAgDnsRuleSignature { Write-Sentinel 'Test-IsAgDnsRuleSignature' }
function Read-State { Write-Sentinel 'Read-State' }
function Acquire-NativeLease { Write-Sentinel 'Acquire-NativeLease' }
function Test-KnownScope { Write-Sentinel 'Test-KnownScope' }
function Invoke-BrowserInject { Write-Sentinel 'Invoke-BrowserInject' }
function Same-Set { Write-Sentinel 'Same-Set' }
function Test-DnsClientServiceRunning { return $true }
function Get-GpoNrptRules { return @() }
function Invoke-EngineCheckpoint([string]$Phase) {}
'@
    [IO.File]::WriteAllText((Join-Path $Dir 'Engine.ps1'), $sentinelEngine, [Text.UTF8Encoding]::new($false))
    return $Dir
}

function New-SyntheticEngineWithPostDotSourceOverride([string]$Dir) {
    New-Item -ItemType Directory -Path $Dir -Force | Out-Null
    $body = @'
param([switch]$LibraryOnly, $Servers = @(), [string]$Template = '', [string]$ProfileName = '')
$script:Servers = @($Servers)
$script:Template = $Template
$script:ProfileName = $ProfileName
$script:CoreHosts = @('daily-cloudcode-pa.googleapis.com','cloudcode-pa.googleapis.com')
$script:GeminiHosts = @('gemini.google.com')
$script:GoogleNamespaces = @('.google.com')
# Simulate a module autoload replacing a local mock Function with a same-CommandType module Function.
$mod = New-Module -Name SyntheticFakeNetSecurity {
    function New-NetFirewallRule {
        Write-Output 'SYNTHETIC_FAKE_NETSECURITY_CALLED'
        throw 'SYNTHETIC_FAKE_NETSECURITY_CALLED'
    }
    Export-ModuleMember -Function New-NetFirewallRule
}
Import-Module $mod -Global -Force
function Same-NamespaceSet {
    Write-Output 'SENTINEL_ENGINE_INVOKED:Same-NamespaceSet'
    throw 'SENTINEL_ENGINE_ABORT:Same-NamespaceSet'
}
function Invoke-ResolveConflicts {
    Write-Output 'SENTINEL_ENGINE_INVOKED:Invoke-ResolveConflicts'
    throw 'SENTINEL_ENGINE_ABORT:Invoke-ResolveConflicts'
}
function Get-FailedSystemHosts { throw 'SENTINEL_ENGINE_ABORT' }
function Get-Status { throw 'SENTINEL_ENGINE_ABORT' }
'@
    [IO.File]::WriteAllText((Join-Path $Dir 'Engine.ps1'), $body, [Text.UTF8Encoding]::new($false))
    return $Dir
}

# ==============================================================================
# 0. Non-admin / no-elevation baseline checks
# ==============================================================================
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Check (-not $isAdmin) 'ENV: test process is running non-elevated (IsAdmin=False)' "IsAdmin=$isAdmin"
$hkcuBefore = Test-Path 'HKCU:\Software\AgDnsTest'
Check (-not $hkcuBefore) 'ENV: HKCU:\Software\AgDnsTest is absent before run' "exists=$hkcuBefore"

# ==============================================================================
# 1. Command-origin provenance checks (synthetic module + read-only NetSecurity probe)
# ==============================================================================
$synModRoot = Join-Path $scratchFull 'synthetic-modules'
$synModDir = Join-Path $synModRoot 'AgDnsSyntheticMod'
New-Item -ItemType Directory -Path $synModDir -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $synModDir 'AgDnsSyntheticMod.psd1'), @"
@{
    RootModule = 'AgDnsSyntheticMod.psm1'
    ModuleVersion = '1.0.0'
    GUID = '11111111-2222-3333-4444-555555555555'
    FunctionsToExport = @('New-AgDnsSyntheticRule','Get-AgDnsSyntheticFilter')
}
"@, [Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText((Join-Path $synModDir 'AgDnsSyntheticMod.psm1'), @'
function New-AgDnsSyntheticRule { throw 'SYNTHETIC_REAL_MODULE_CALLED' }
function Get-AgDnsSyntheticFilter { return 'SYNTHETIC_FILTER' }
Export-ModuleMember -Function New-AgDnsSyntheticRule, Get-AgDnsSyntheticFilter
'@, [Text.UTF8Encoding]::new($false))

$synRes = Invoke-ChildPs51 -ScriptText (@'
$ErrorActionPreference = 'Stop'
$env:PSModulePath = '__MODROOT__' + ';' + $env:PSModulePath
# Phase 1: default autoload enabled - discovery replaces local Function with module Function (still CommandType=Function).
Set-Item -Path 'function:global:New-AgDnsSyntheticRule' -Value ([scriptblock]::Create("return 'LOCAL_MOCK'"))
$b = Get-Command New-AgDnsSyntheticRule -CommandType Function
"UNSAFE_BEFORE type=$($b.CommandType) mod='$($b.ModuleName)' src='$($b.Source)'"
$null = Get-Command Get-AgDnsSyntheticFilter -ErrorAction SilentlyContinue
$a = Get-Command New-AgDnsSyntheticRule
"UNSAFE_AFTER  type=$($a.CommandType) mod='$($a.ModuleName)' src='$($a.Source)'"
'@.Replace('__MODROOT__', $synModRoot.Replace("'", "''")))
Check ($synRes.Exit -eq 0 -and $synRes.Text -match "UNSAFE_BEFORE type=Function mod='' src=''" -and $synRes.Text -match "UNSAFE_AFTER  type=Function mod='AgDnsSyntheticMod' src='AgDnsSyntheticMod'") `
    'ORIGIN-1: synthetic autoload replaces local Function with module Function keeping CommandType=Function' $synRes.Text

$synLocked = Invoke-ChildPs51 -ScriptText (@'
$ErrorActionPreference = 'Stop'
$env:PSModulePath = '__MODROOT__' + ';' + $env:PSModulePath
$global:PSModuleAutoLoadingPreference = 'None'
Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility, Microsoft.PowerShell.Security
Set-Item -Path 'function:global:New-AgDnsSyntheticRule' -Value ([scriptblock]::Create("return 'LOCAL_MOCK'"))
$null = Get-Command Get-AgDnsSyntheticFilter -ErrorAction SilentlyContinue
$a = Get-Command New-AgDnsSyntheticRule
$m = [bool](Get-Module AgDnsSyntheticMod)
"LOCKED_AFTER type=$($a.CommandType) mod='$($a.ModuleName)' src='$($a.Source)' loaded=$m"
'@.Replace('__MODROOT__', $synModRoot.Replace("'", "''")))
Check ($synLocked.Exit -eq 0 -and $synLocked.Text -match "LOCKED_AFTER type=Function mod='' src='' loaded=False") `
    'ORIGIN-2: PSModuleAutoLoadingPreference=None blocks synthetic module autoload during Get-Command discovery' $synLocked.Text

# Self-check of Test-CommandHasLocalOrigin provenance helper
Set-Item -Path 'function:global:AgDnsOriginCheckLocal' -Value ([scriptblock]::Create("return 'OK'"))
$okOrig = Test-CommandHasLocalOrigin -Name 'AgDnsOriginCheckLocal'
$missOrig = Test-CommandHasLocalOrigin -Name 'AgDnsOriginCheckDoesNotExist'
Remove-Item -Path 'function:global:AgDnsOriginCheckLocal' -Force
$sysOrig = Test-CommandHasLocalOrigin -Name 'Get-Item'
Check ($okOrig.Ok -and -not $missOrig.Ok -and $missOrig.Reason -eq 'MISSING' -and -not $sysOrig.Ok) `
    'ORIGIN-3: provenance checker distinguishes local function, missing mock, and module cmdlet' `
    "ok=$($okOrig.Reason) miss=$($missOrig.Reason) sys=$($sysOrig.Reason)"

# Safe read-only check proving real NetSecurity discovery under PSModuleAutoLoadingPreference='None' does not load NetSecurity
$realLocked = Invoke-ChildPs51 -ScriptText @'
$ErrorActionPreference = 'Stop'
$global:PSModuleAutoLoadingPreference = 'None'
Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility, Microsoft.PowerShell.Security
Set-Item -Path 'function:global:New-NetFirewallRule' -Value ([scriptblock]::Create("throw 'TRIPWIRE New-NetFirewallRule'"))
$disc = Get-Command Get-NetFirewallSecurityFilter -ErrorAction SilentlyContinue
$a = Get-Command New-NetFirewallRule
$loaded = (@(Get-Module NetSecurity, DnsClient, ScheduledTasks) | ForEach-Object Name) -join ','
"REAL_LOCKED disc=$([bool]$disc) type=$($a.CommandType) mod='$($a.ModuleName)' loaded='$loaded' isTripwire=$($a.ScriptBlock.ToString() -match 'TRIPWIRE')"
'@
Check ($realLocked.Exit -eq 0 -and $realLocked.Text -match "REAL_LOCKED disc=False type=Function mod='' loaded='' isTripwire=True") `
    'ORIGIN-4: under PSModuleAutoLoadingPreference=None, Get-Command Get-NetFirewallSecurityFilter never loads NetSecurity or replaces tripwire' $realLocked.Text

# ==============================================================================
# 2. Static isolation contract audit on Engine.ps1, run_engine_ps_tests.ps1, Engine.ConflictResolution.Tests.ps1
# ==============================================================================
$engineText = [IO.File]::ReadAllText($enginePath, [Text.UTF8Encoding]::new($false))
$wrapperRaw = [IO.File]::ReadAllText($wrapperPath, [Text.UTF8Encoding]::new($false))
$crRaw = [IO.File]::ReadAllText($conflictSuitePath, [Text.UTF8Encoding]::new($false))
$wrapperText = Expand-HelperSources $wrapperRaw $testsRoot
$crText = Expand-HelperSources $crRaw $testsRoot

$engineCmds = @([regex]::Matches($engineText, '\b(?:Get|New|Set|Remove|Add|Disable|Enable|Reset|Clear|Register|Unregister)-(?:DnsClient\w*|NetFirewall\w*|NetIPInterface|ScheduledTask\w*)\b') |
    ForEach-Object { $_.Value } | Sort-Object -Unique)
Check ($engineCmds.Count -ge 20) ("STATIC-0: discovered $($engineCmds.Count) sensitive commands in Engine.ps1") ($engineCmds -join ',')

$wrapperHasAutoLoad = ($wrapperText -match "PSModuleAutoLoadingPreference\s*=\s*'None'") -or ($wrapperText -match 'PSModuleAutoLoadingPreference\s*=\s*"None"')
$wrapperChecksModules = ($wrapperText -match 'Get-Module') -and ($wrapperText -match 'NetSecurity') -and ($wrapperText -match 'DnsClient') -and ($wrapperText -match 'ScheduledTasks')
$wrapperChecksOrigin = ($wrapperText -match 'ModuleName') -and (($wrapperText -match '\.Source') -or ($wrapperText -match 'ScriptBlock'))
$wrapperNoRunAs = ($wrapperRaw -notmatch '(?i)-Verb\s+RunAs')
$missingInWrapper = @($engineCmds | Where-Object { -not (Test-PsLiteralSingleQuoted $wrapperText $_) })

Check $wrapperHasAutoLoad 'STATIC-W1: run_engine_ps_tests.ps1 sets PSModuleAutoLoadingPreference=None'
Check $wrapperChecksModules 'STATIC-W2: run_engine_ps_tests.ps1 verifies NetSecurity/DnsClient/ScheduledTasks are not loaded'
Check $wrapperChecksOrigin 'STATIC-W3: run_engine_ps_tests.ps1 verifies command origin (ModuleName + Source/ScriptBlock)'
Check $wrapperNoRunAs 'STATIC-W4: run_engine_ps_tests.ps1 does not request elevation (-Verb RunAs)'
Check ($missingInWrapper.Count -eq 0) 'STATIC-W5: run_engine_ps_tests.ps1 stubs/tripwires cover every sensitive Engine.ps1 command' ("missing: " + ($missingInWrapper -join ','))

$crHasAutoLoad = ($crText -match "PSModuleAutoLoadingPreference\s*=\s*'None'") -or ($crText -match 'PSModuleAutoLoadingPreference\s*=\s*"None"')
$crChecksModules = ($crText -match 'Get-Module') -and ($crText -match 'NetSecurity') -and ($crText -match 'DnsClient') -and ($crText -match 'ScheduledTasks')
$crChecksOrigin = ($crText -match 'ModuleName') -and (($crText -match '\.Source') -or ($crText -match 'ScriptBlock'))
$crNoRunAs = ($crRaw -notmatch '(?i)-Verb\s+RunAs')
$crRelevantCmds = @($engineCmds | Where-Object { $_ -match '^(Get|New|Set|Remove|Add|Disable|Enable)-(NetFirewall|DnsClient)' })
$missingInCr = @($crRelevantCmds | Where-Object {
    -not (($crText -match ('function\s+' + [regex]::Escape($_) + '\b')) -or (Test-PsLiteralSingleQuoted $crText $_))
})

Check $crHasAutoLoad 'STATIC-D1: Engine.ConflictResolution.Tests.ps1 sets PSModuleAutoLoadingPreference=None'
Check $crChecksModules 'STATIC-D2: Engine.ConflictResolution.Tests.ps1 verifies NetSecurity/DnsClient/ScheduledTasks are not loaded'
Check $crChecksOrigin 'STATIC-D3: Engine.ConflictResolution.Tests.ps1 verifies command origin (ModuleName + Source/ScriptBlock)'
Check $crNoRunAs 'STATIC-D4: Engine.ConflictResolution.Tests.ps1 does not request elevation (-Verb RunAs)'
Check ($missingInCr.Count -eq 0) 'STATIC-D5: Engine.ConflictResolution.Tests.ps1 stubs/guards cover every Firewall/DnsClient command in Engine.ps1' ("missing: " + ($missingInCr -join ','))

# Check all other Engine.*.Tests.ps1 direct entrypoints for no -Verb RunAs and report if they lack guards
$otherCrGuardsOk = $true
$directGuards = @('Engine.S01.Tests.ps1', 'Engine.S02.Tests.ps1', 'Engine.S2.Tests.ps1', 'Engine.S3.Tests.ps1', 'Journal.Compat.Tests.ps1')
$missingAutoLoadOther = @()
foreach ($file in $directGuards) {
    $fp = Join-Path $testsRoot $file
    if (Test-Path -LiteralPath $fp) {
        $ft = Expand-HelperSources ([IO.File]::ReadAllText($fp, [Text.UTF8Encoding]::new($false))) $testsRoot
        if ($ft -notmatch 'PSModuleAutoLoadingPreference') { $missingAutoLoadOther += $file }
        if ($ft -match '(?i)-Verb\s+RunAs') { $otherCrGuardsOk = $false }
    }
}
Check $otherCrGuardsOk 'STATIC-O1: sibling Engine/Journal test entrypoints do not request elevation (-Verb RunAs)'
# Informational (non-blocking if wrapper guards them, but tracked explicitly when checking direct scripts)
Write-Output ("INFO sibling-suites-without-direct-autoload-guard=" + ($missingAutoLoadOther -join ','))

$directGuardReady = $crHasAutoLoad -and $crChecksModules -and $crChecksOrigin -and ($missingInCr.Count -eq 0)
$wrapperGuardReady = $wrapperHasAutoLoad -and $wrapperChecksModules -and $wrapperChecksOrigin -and ($missingInWrapper.Count -eq 0)

# ==============================================================================
# 3. Direct entrypoint negative tests (using harmless synthetic sentinel Engine.ps1!)
# ==============================================================================
$sentinelApp = New-SyntheticSentinelApp (Join-Path $scratchFull 'sentinel-app')
$overrideApp = New-SyntheticEngineWithPostDotSourceOverride (Join-Path $scratchFull 'override-app')

if (-not $directGuardReady) {
    Check $false 'DIRECT-1: pre-loaded NetSecurity refused before running tests' 'SKIPPED_UNSAFE: direct entrypoint lacks static isolation guard'
    Check $false 'DIRECT-2: pre-loaded DnsClient refused before running tests' 'SKIPPED_UNSAFE: direct entrypoint lacks static isolation guard'
    Check $false 'DIRECT-3: pre-loaded ScheduledTasks refused before running tests' 'SKIPPED_UNSAFE: direct entrypoint lacks static isolation guard'
    Check $false 'DIRECT-4: post-discovery synthetic Function override (ModuleName!=empty) fails closed' 'SKIPPED_UNSAFE: direct entrypoint lacks static isolation guard'
    Check $false 'DIRECT-5: simulated missing mock (Get-NetFirewallSecurityFilter removed) fails closed' 'SKIPPED_UNSAFE: direct entrypoint lacks static isolation guard'
} else {
    # DIRECT-1: Pre-loaded NetSecurity
    $s1 = Join-Path $scratchFull 'direct-netsec'
    $r1 = Invoke-ChildPs51 -ScriptText (@'
$ErrorActionPreference = 'Stop'
Import-Module NetSecurity -ErrorAction Stop
& '__SUITE__' -ScratchPath '__SCRATCH__' -AppPath '__APP__'
'@.Replace('__SUITE__', $conflictSuitePath.Replace("'", "''")).Replace('__SCRATCH__', $s1.Replace("'", "''")).Replace('__APP__', $sentinelApp.Replace("'", "''")))
    Check ($r1.Exit -ne 0 -and $r1.Text -notmatch 'SENTINEL_ENGINE_INVOKED' -and $r1.Text -notmatch 'CONFLICT_RESOLUTION_PASS' -and $r1.Text -match '(?i)NetSecurity|module|isolation|preload') `
        'DIRECT-1: pre-loaded NetSecurity refused before running tests' $r1.Text

    # DIRECT-2: Pre-loaded DnsClient
    $s2 = Join-Path $scratchFull 'direct-dnsclient'
    $r2 = Invoke-ChildPs51 -ScriptText (@'
$ErrorActionPreference = 'Stop'
Import-Module DnsClient -ErrorAction Stop
& '__SUITE__' -ScratchPath '__SCRATCH__' -AppPath '__APP__'
'@.Replace('__SUITE__', $conflictSuitePath.Replace("'", "''")).Replace('__SCRATCH__', $s2.Replace("'", "''")).Replace('__APP__', $sentinelApp.Replace("'", "''")))
    Check ($r2.Exit -ne 0 -and $r2.Text -notmatch 'SENTINEL_ENGINE_INVOKED' -and $r2.Text -notmatch 'CONFLICT_RESOLUTION_PASS' -and $r2.Text -match '(?i)DnsClient|module|isolation|preload') `
        'DIRECT-2: pre-loaded DnsClient refused before running tests' $r2.Text

    # DIRECT-3: Pre-loaded ScheduledTasks
    $s3 = Join-Path $scratchFull 'direct-schtasks'
    $r3 = Invoke-ChildPs51 -ScriptText (@'
$ErrorActionPreference = 'Stop'
Import-Module ScheduledTasks -ErrorAction Stop
& '__SUITE__' -ScratchPath '__SCRATCH__' -AppPath '__APP__'
'@.Replace('__SUITE__', $conflictSuitePath.Replace("'", "''")).Replace('__SCRATCH__', $s3.Replace("'", "''")).Replace('__APP__', $sentinelApp.Replace("'", "''")))
    Check ($r3.Exit -ne 0 -and $r3.Text -notmatch 'SENTINEL_ENGINE_INVOKED' -and $r3.Text -notmatch 'CONFLICT_RESOLUTION_PASS' -and $r3.Text -match '(?i)ScheduledTasks|module|isolation|preload') `
        'DIRECT-3: pre-loaded ScheduledTasks refused before running tests' $r3.Text

    # DIRECT-4: Post-discovery unexpected override via synthetic module (CommandType=Function, ModuleName='SyntheticFakeNetSecurity')
    $s4 = Join-Path $scratchFull 'direct-override'
    $r4 = Invoke-ChildPs51 -ScriptText (@'
$ErrorActionPreference = 'Stop'
& '__SUITE__' -ScratchPath '__SCRATCH__' -AppPath '__APP__'
'@.Replace('__SUITE__', $conflictSuitePath.Replace("'", "''")).Replace('__SCRATCH__', $s4.Replace("'", "''")).Replace('__APP__', $overrideApp.Replace("'", "''")))
    Check ($r4.Exit -ne 0 -and $r4.Text -notmatch 'SYNTHETIC_FAKE_NETSECURITY_CALLED' -and $r4.Text -notmatch 'SENTINEL_ENGINE_INVOKED' -and $r4.Text -notmatch 'CONFLICT_RESOLUTION_PASS') `
        'DIRECT-4: post-discovery synthetic Function override (ModuleName!=empty) fails closed before any call' $r4.Text

    # DIRECT-5: Simulated missing mock by dropping Get-NetFirewallSecurityFilter from a temp copy of the suite
    $crMissingDir = Join-Path $scratchFull 'direct-missing-copy'
    New-Item -ItemType Directory -Path $crMissingDir -Force | Out-Null
    $crCopyPath = Join-Path $crMissingDir 'Engine.ConflictResolution.MissingMock.ps1'
    $crMutated = $crRaw -replace '(?m)^.*function\s+Get-NetFirewallSecurityFilter\b.*$', '# REMOVED_FOR_F01_MISSING_MOCK_TEST'
    $crMutated = $crMutated -replace '\$PSScriptRoot', ("'" + $testsRoot.Replace("'", "''") + "'")
    if ($crMutated -eq $crRaw) {
        # If stub is defined inside a helper or dynamic loop rather than a literal function line, skip literal mutation check cleanly
        Check $false 'DIRECT-5: simulated missing mock (could not mutate Get-NetFirewallSecurityFilter stub line)' 'Inspect helper-based stub removal'
    } else {
        [IO.File]::WriteAllText($crCopyPath, $crMutated, [Text.UTF8Encoding]::new($false))
        $s5 = Join-Path $scratchFull 'direct-missing'
        $r5 = Invoke-ChildPs51File -FilePath $crCopyPath -FileArgs @('-ScratchPath', $s5, '-AppPath', $sentinelApp)
        Check ($r5.Exit -ne 0 -and $r5.Text -notmatch 'SENTINEL_ENGINE_INVOKED' -and $r5.Text -notmatch 'CONFLICT_RESOLUTION_PASS') `
            'DIRECT-5: simulated missing mock (Get-NetFirewallSecurityFilter removed) fails closed before any call' $r5.Text
    }
}

# ==============================================================================
# 4. Wrapper & child-process isolation tests
# ==============================================================================
if (-not $wrapperGuardReady) {
    Check $false 'WRAPPER-1: extracted wrapper tripwire blocks autoload in child PS5.1 process' 'SKIPPED_UNSAFE: wrapper lacks static isolation guard'
    Check $false 'WRAPPER-2: child PS5.1 process inherits PSModuleAutoLoadingPreference=None and traps filter/task cmdlets' 'SKIPPED_UNSAFE: wrapper lacks static isolation guard'
    Check $false 'WRAPPER-3: child PS5.1 process with pre-loaded NetSecurity fails closed via wrapper guard' 'SKIPPED_UNSAFE: wrapper lacks static isolation guard'
} else {
    # Extract the $tripwire here-string from run_engine_ps_tests.ps1 safely without executing real suites
    $twMatch = [regex]::Match($wrapperRaw, "(?ms)^\`$tripwire\s*=\s*@'\r?\n(.*?)\r?\n'@")
    if (-not $twMatch.Success) {
        Check $false 'WRAPPER-1: could not parse $tripwire here-string in run_engine_ps_tests.ps1'
        Check $false 'WRAPPER-2: skipped (missing $tripwire extraction)'
        Check $false 'WRAPPER-3: skipped (missing $tripwire extraction)'
    } else {
        $twFile = Join-Path $scratchFull 'extracted-tripwire.ps1'
        $twBody = $twMatch.Groups[1].Value
        # Resolve any helper reference relative to src\tests when running extracted file from scratch
        $twBody = $twBody -replace '\$PSScriptRoot', ("'" + $testsRoot.Replace("'", "''") + "'")
        [IO.File]::WriteAllText($twFile, $twBody, [Text.UTF8Encoding]::new($true))

        # WRAPPER-1: tripwire blocks autoload during Get-Command Get-NetFirewallSecurityFilter
        $rw1 = Invoke-ChildPs51 -ScriptText (@'
$ErrorActionPreference = 'Stop'
. '__TW__'
$auto = [string]$PSModuleAutoLoadingPreference
$disc = Get-Command Get-NetFirewallSecurityFilter -ErrorAction SilentlyContinue
$fw = Get-Command New-NetFirewallRule
$loaded = (@(Get-Module NetSecurity, DnsClient, ScheduledTasks) | ForEach-Object Name) -join ','
"TW1 auto='$auto' discType=$($disc.CommandType) discMod='$($disc.ModuleName)' fwType=$($fw.CommandType) fwMod='$($fw.ModuleName)' fwSrc='$($fw.Source)' loaded='$loaded'"
try { Add-DnsClientNrptRule -Namespace '.example.invalid' -NameServers '192.0.2.1'; Write-Output 'NRPT_NOT_BLOCKED' } catch { Write-Output ('NRPT_CAUGHT ' + $_.Exception.Message) }
try { Get-NetFirewallSecurityFilter; Write-Output 'FWFILTER_NOT_BLOCKED' } catch { Write-Output ('FWFILTER_CAUGHT ' + $_.Exception.Message) }
try { New-ScheduledTaskAction -Execute 'noop'; Write-Output 'TASK_NOT_BLOCKED' } catch { Write-Output ('TASK_CAUGHT ' + $_.Exception.Message) }
'@.Replace('__TW__', $twFile.Replace("'", "''")))
        Check ($rw1.Exit -eq 0 -and
               $rw1.Text -match "TW1 auto='None' discType=Function discMod='' fwType=Function fwMod='' fwSrc='' loaded=''" -and
               $rw1.Text -match 'NRPT_CAUGHT .*TRIPWIRE' -and
               $rw1.Text -match 'FWFILTER_CAUGHT .*TRIPWIRE' -and
               $rw1.Text -match 'TASK_CAUGHT .*TRIPWIRE') `
            'WRAPPER-1: extracted wrapper tripwire blocks autoload and traps NRPT/FwFilter/ScheduledTask' $rw1.Text

        # WRAPPER-2: nested child PS5.1 process loading AGDNS_ENGINE_TRIPWIRE (mirrors Journal.Compat.Tests.ps1)
        $childProbe = Join-Path $scratchFull 'child-probe.ps1'
        [IO.File]::WriteAllText($childProbe, @'
$ErrorActionPreference = 'Stop'
if (-not $env:AGDNS_ENGINE_TRIPWIRE) { throw 'NO_TRIPWIRE_ENV' }
. $env:AGDNS_ENGINE_TRIPWIRE
$null = Get-Command Get-NetFirewallSecurityFilter -ErrorAction SilentlyContinue
$fw = Get-Command New-NetFirewallRule
$loaded = (@(Get-Module NetSecurity, DnsClient, ScheduledTasks) | ForEach-Object Name) -join ','
if ($PSModuleAutoLoadingPreference -ne 'None') { throw ("AUTOLOAD_NOT_NONE:" + $PSModuleAutoLoadingPreference) }
if ($loaded) { throw ("FORBIDDEN_MODULE_LOADED:" + $loaded) }
if ($fw.CommandType -ne 'Function' -or $fw.ModuleName -or $fw.Source) { throw ("BAD_ORIGIN:" + $fw.CommandType + ":" + $fw.ModuleName + ":" + $fw.Source) }
try { Get-NetFirewallSecurityFilter; throw 'UNCAUGHT' } catch { if ($_.Exception.Message -notmatch 'TRIPWIRE') { throw } }
Write-Output 'CHILD_ISOLATION_OK'
'@, [Text.UTF8Encoding]::new($false))
        $rw2 = Invoke-ChildPs51File -FilePath $childProbe -EnvOverrides @{ 'AGDNS_ENGINE_TRIPWIRE' = $twFile }
        Check ($rw2.Exit -eq 0 -and $rw2.Text -match 'CHILD_ISOLATION_OK') `
            'WRAPPER-2: nested child PS5.1 process loading AGDNS_ENGINE_TRIPWIRE inherits isolation & origin check' $rw2.Text

        # WRAPPER-3: pre-loaded NetSecurity inside child fails closed when loading tripwire
        $rw3 = Invoke-ChildPs51 -ScriptText (@'
$ErrorActionPreference = 'Stop'
Import-Module NetSecurity -ErrorAction Stop
. '__TW__'
Write-Output 'SHOULD_NOT_REACH_HERE'
'@.Replace('__TW__', $twFile.Replace("'", "''")))
        Check ($rw3.Exit -ne 0 -and $rw3.Text -notmatch 'SHOULD_NOT_REACH_HERE') `
            'WRAPPER-3: child PS5.1 process with pre-loaded NetSecurity fails closed via tripwire' $rw3.Text
    }
}

# ==============================================================================
# 5. Positive happy path (ONLY runs after static + negative isolation proven!)
# ==============================================================================
$isolationProven = ($script:Fail -eq 0) -and $directGuardReady -and $wrapperGuardReady
if ($SkipPositiveSuites) {
    Write-Output 'INFO POSITIVE suites skipped due to -SkipPositiveSuites'
} elseif (-not $isolationProven) {
    Check $false 'POS-1: direct Engine.ConflictResolution.Tests.ps1 happy path' 'SKIPPED_UNSAFE: isolation gates did not all pass'
    Check $false 'POS-2: wrapper run_engine_ps_tests.ps1 happy path' 'SKIPPED_UNSAFE: isolation gates did not all pass'
} else {
    # POS-1: Direct Engine.ConflictResolution.Tests.ps1 in clean child PS5.1 with post-run module verification
    $posDirectScratch = Join-Path $scratchFull 'pos-direct-scratch'
    $rp1 = Invoke-ChildPs51 -ScriptText (@'
$ErrorActionPreference = 'Stop'
$beforeMods = (@(Get-Module NetSecurity, DnsClient, ScheduledTasks) | ForEach-Object Name) -join ','
& '__SUITE__' -ScratchPath '__SCRATCH__'
$afterMods = (@(Get-Module NetSecurity, DnsClient, ScheduledTasks) | ForEach-Object Name) -join ','
"POST_DIRECT_MODS before='$beforeMods' after='$afterMods' auto='$PSModuleAutoLoadingPreference'"
'@.Replace('__SUITE__', $conflictSuitePath.Replace("'", "''")).Replace('__SCRATCH__', $posDirectScratch.Replace("'", "''")))
    $rp1HasPass = $rp1.Text -match '(?m)^CONFLICT_RESOLUTION_PASS \d+'
    $rp1NoBad = $rp1.Text -notmatch '(?m)^(FAIL |.*TRIPWIRE )'
    $rp1CleanMods = $rp1.Text -match "POST_DIRECT_MODS before='' after='' auto='None'"
    Check ($rp1.Exit -eq 0 -and $rp1HasPass -and $rp1NoBad -and $rp1CleanMods) `
        'POS-1: direct Engine.ConflictResolution.Tests.ps1 passes cleanly with zero NetSecurity/DnsClient/ScheduledTasks loaded' $rp1.Text

    # POS-2: Wrapper run_engine_ps_tests.ps1 full isolated run with receipt JSON
    $posWrapperScratch = Join-Path $scratchFull 'pos-wrapper-scratch'
    $posReceipt = Join-Path $scratchFull 'pos-wrapper-receipt.json'
    $rp2 = Invoke-ChildPs51File -FilePath $wrapperPath -FileArgs @('-ScratchRoot', $posWrapperScratch, '-ReceiptPath', $posReceipt) -TimeoutMs 600000
    $rp2Ok = ($rp2.Exit -eq 0) -and ($rp2.Text -match '(?m)^TRIPWIRE_SELFCHECK PASS') -and ($rp2.Text -match '(?m)^ENGINE_PS_SUITES PASS') -and ($rp2.Text -notmatch '(?m)^(FAIL |.*TRIPWIRE )')
    $receiptOk = $false
    if (Test-Path -LiteralPath $posReceipt) {
        $rec = Get-Content -LiteralPath $posReceipt -Raw -Encoding UTF8 | ConvertFrom-Json
        $receiptOk = ($rec.Ok -eq $true) -and ($rec.TripwireSelfCheck -eq $true)
    }
    Check ($rp2Ok -and $receiptOk) `
        'POS-2: wrapper run_engine_ps_tests.ps1 passes TRIPWIRE_SELFCHECK and all suites with valid receipt' $rp2.Text
}

# ==============================================================================
# 6. Post-run host safety check
# ==============================================================================
$hkcuAfter = Test-Path 'HKCU:\Software\AgDnsTest'
Check (-not $hkcuAfter) 'ENV: HKCU:\Software\AgDnsTest remains absent after run' "exists=$hkcuAfter"

if ($script:Fail -gt 0) {
    Write-Output ("TEST_ISOLATION_FAIL passed=$($script:Pass) failed=$($script:Fail)")
    exit 1
}
Write-Output ("TEST_ISOLATION_PASS " + $script:Pass)
exit 0
