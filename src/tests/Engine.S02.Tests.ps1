param([Parameter(Mandatory=$true)][string]$ScratchPath,[string]$AppPath='')
# S02 (v1.2.0): restore continues over owned rules and keeps DoH untouched until none is left; an elevation approved too late changes
# nothing; the apply receipt carries the engine's own context revision (P2-B fast path). Mock boundary of Engine.Tests.ps1, real journal IO.
$ErrorActionPreference='Stop'
# Direct-entrypoint F01 isolation guard (no-op re-init when already wrapped by run_engine_ps_tests.ps1).
if(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'ISOLATION_FAIL: Engine.S02.Tests.ps1 must not run elevated (Administrator)'}
if($PSVersionTable.PSEdition -ne 'Core'){$env:PSModulePath=[IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell\v1.0\Modules')}
Microsoft.PowerShell.Core\Import-Module -Name @('Microsoft.PowerShell.Management','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security') -ErrorAction Stop
$global:PSModuleAutoLoadingPreference='None';$PSModuleAutoLoadingPreference='None'
if(@(Microsoft.PowerShell.Core\Get-Module -ErrorAction SilentlyContinue | Where-Object {$_.Name -in @('NetSecurity','DnsClient','ScheduledTasks','NetAdapter','NetTCPIP','NetConnection','DnsServer') -or $_.Path -match '(?i)\\(?:NetSecurity|DnsClient|ScheduledTasks|NetAdapter|NetTCPIP|NetConnection|DnsServer)\\'}).Count -gt 0){throw 'ISOLATION_FAIL: forbidden network/task module already loaded'}
if($null -eq (Microsoft.PowerShell.Core\Get-Command -Name 'Get-NetAdapter' -ErrorAction SilentlyContinue)){Set-Item -Path 'function:global:Get-NetAdapter' -Value ([scriptblock]::Create('[CmdletBinding()] param(); return @()'))}
foreach($twName in 'Add-DnsClientNrptRule','Remove-DnsClientNrptRule','Set-DnsClientNrptRule','Get-DnsClientNrptRule','Get-DnsClientNrptPolicy','Add-DnsClientDohServerAddress','Remove-DnsClientDohServerAddress','Set-DnsClientDohServerAddress','Get-DnsClientDohServerAddress','Get-DnsClientServerAddress','Set-DnsClientServerAddress','Reset-DnsClientServerAddress','Clear-DnsClientCache','Set-DnsClientGlobalSetting','Set-NetIPInterface','Get-NetFirewallProfile','Get-NetFirewallRule','Get-NetFirewallApplicationFilter','Get-NetFirewallPortFilter','Get-NetFirewallSecurityFilter','Get-NetFirewallServiceFilter','Get-NetFirewallAddressFilter','New-NetFirewallRule','Remove-NetFirewallRule','Set-NetFirewallRule','Disable-NetFirewallRule','Enable-NetFirewallRule','Get-ScheduledTask','New-ScheduledTaskAction','New-ScheduledTaskTrigger','New-ScheduledTaskPrincipal','New-ScheduledTaskSettingsSet','Register-ScheduledTask','Unregister-ScheduledTask'){if($null -eq (Microsoft.PowerShell.Core\Get-Command -Name $twName -ErrorAction SilentlyContinue)){Set-Item -Path ('function:global:'+$twName) -Value ([scriptblock]::Create("[Console]::Error.WriteLine('TRIPWIRE $twName reached the host'); throw 'TRIPWIRE $twName reached the host'"))}}
if(!$AppPath){$AppPath=Join-Path $PSScriptRoot '..\app'};$AppPath=(Resolve-Path $AppPath).Path
$harness=Get-Content -LiteralPath (Join-Path $AppPath 'Engine.Tests.ps1') -Raw -Encoding UTF8
$first=[regex]::Match($harness,'(?m)^Reset-Mocks\r?$');if(!$first.Success){throw 'Engine.Tests.ps1 mock boundary missing'}
$script:S02AppPath=$AppPath
. ([scriptblock]::Create($harness.Substring(0,$first.Index).Replace('$PSScriptRoot','$script:S02AppPath'))) -ScratchPath $ScratchPath
function Test-Admin {return $true}   # Invoke-Engine requires an elevated run; here every mutation is mocked
# One rule removal fails while $script:FailRemoveName names it.
$script:FailRemoveName=$null;$script:MockRemoveRule=${function:Remove-DnsClientNrptRule}
function Remove-DnsClientNrptRule {param($Name,[switch]$Force,$ErrorAction);if($script:FailRemoveName -and $Name -eq $script:FailRemoveName){throw 'SIMULATED_REMOVE_FAILURE'};& $script:MockRemoveRule -Name $Name -Force:$Force -ErrorAction $ErrorAction}

# S02-T08: a rule that cannot be removed does not keep the other owned rule in place, and no DoH registration is touched.
Reset-Mocks;Enable-State $true $false | Out-Null
$owner='AgDns:'+(Read-State).Owner;$doh=@($script:FakeDoh).Count
$script:FailRemoveName=$script:FakeRules[0].Name;$kept=$script:FailRemoveName
$message='';try{Restore-State (Read-State) | Out-Null}catch{$message=$_.Exception.Message}
$s=Read-State
Check ($message -like 'OWNED_RULES_REMAIN*') 'a failed rule removal still reports OWNED_RULES_REMAIN'
Check (@($script:FakeRules | Where-Object {$_.Comment -eq $owner}).Count -eq 1 -and $script:FakeRules[0].Name -eq $kept) 'the other owned rule was removed; only the failing one is left'
Check (@($script:FakeDoh).Count -eq $doh -and @($s.Doh | Where-Object {$_.Ownership -ne 'Owned'}).Count -eq 0) 'DoH registrations stay untouched and Owned while an owned rule remains (no Relinquished leak)'
Check ($s.Phase -eq 'Restoring' -and @($s.RestoreFailures).Count -eq 1 -and $s.RestoreFailures[0].Code -eq 'OWNED_RULES_REMAIN') 'the journal stays Restoring and lists the failure'
$script:FailRemoveName=$null;Restore-State (Read-State) | Out-Null;$s=Read-State
Check ($s.Phase -eq 'Restored' -and $script:FakeRules.Count -eq 0 -and $script:FakeDoh.Count -eq 0 -and !$s.PSObject.Properties['RestoreFailures']) 'a later restore removes the rest and clears RestoreFailures'

# S02-T05: the requesting window stopped waiting; a late approval changes nothing.
Reset-Mocks;$script:TrustProxy=$true;$script:Plain=$false;$script:ExpectedRevision='';$script:Action='enable'
$script:NotAfterMs=[DateTimeOffset]::UtcNow.AddSeconds(-1).ToUnixTimeMilliseconds()
Reject {Invoke-Engine} 'ELEVATION_EXPIRED' 'an elevation approved after not-after is refused'
Check ($script:Writes -eq 0 -and !(Test-Path -LiteralPath $script:StatePath)) 'the refusal writes nothing'
$script:NotAfterMs=[DateTimeOffset]::UtcNow.AddMinutes(2).ToUnixTimeMilliseconds()
Invoke-Engine | Out-Null
Check ((Read-State).Phase -eq 'Active') 'within not-after the same request applies'
$script:Action='restore';$script:NotAfterMs=[DateTimeOffset]::UtcNow.AddSeconds(-1).ToUnixTimeMilliseconds();$writes=$script:Writes
Reject {Invoke-Engine} 'ELEVATION_EXPIRED' 'a late restore approval is refused as well'
Check ($script:Writes -eq $writes -and (Read-State).Phase -eq 'Active') 'the late restore changes nothing'
$script:NotAfterMs=0;Invoke-Engine | Out-Null
Check ((Read-State).Phase -eq 'Restored') 'without not-after (EmergencyRestore) restore runs'

# S02-T03: the receipt of a fresh apply carries the engine's own context revision right after the apply.
Reset-Mocks;$r=Enable-State $true $false
Check ($r.ContextRevision -and $r.ContextRevision -ceq (Get-AssistedContext).Revision) 'apply receipt ContextRevision equals the assisted context after the apply'
$writes=$script:Writes;$again=Enable-State $true $false
Check (!$again.PSObject.Properties['ContextRevision'] -and $script:Writes -eq $writes) 'an identical-request read-back has no ContextRevision (no fast path without a fresh verified apply)'

# S02-T01 (P2-A): the revision no longer carries the adapter list; the route to the provider is checked through the exe's own projection.
Reset-Mocks;$ctx=Get-AssistedContext
Check (!$ctx.PSObject.Properties['Network']) 'the assisted context no longer reports a raw adapter list'
$script:RouteNow='A'*64;function Get-RouteContext {return $script:RouteNow}
$script:ExpectedRevision=$ctx.Revision;$script:ExpectedUntilMs=[DateTimeOffset]::UtcNow.AddMinutes(2).ToUnixTimeMilliseconds()
$script:ExpectedRouteContext='A'*64;Assert-AssistedRoute;Check $true 'an unchanged route context passes'
$script:RouteNow='B'*64;Reject {Assert-AssistedRoute} 'ASSISTED_PREVIEW_STALE' 'a moved route to the provider is a stale preview'
$script:RouteNow=$null;Reject {Assert-AssistedRoute} 'ASSISTED_PREVIEW_STALE' 'an unreadable route context is a stale preview, never a pass'
$script:ExpectedRouteContext='not-a-hash';Reject {Assert-AssistedRoute} 'ASSISTED_PREVIEW_INVALID' 'a malformed expected route context is refused'
$script:ExpectedRouteContext='';$script:RouteNow=$null;Assert-AssistedRoute;Check $true 'without an expected route (legacy CLI) the route is not checked'
$script:RouteNow='B'*64;$script:ExpectedRouteContext='A'*64;$writes=$script:Writes
Reject {Enable-State $true $false} 'ASSISTED_PREVIEW_STALE' 'enable refuses a moved route after the provider preflight'
Check ($script:Writes -eq $writes -and !(Test-Path -LiteralPath $script:StatePath)) 'the route refusal writes nothing'
$script:ExpectedRevision='';$script:ExpectedRouteContext=''

# A changed DNS pool on the same route must not be compared to the old address-set hash.
$script:ExpectedRevision='D'*64;$script:ExpectedRouteContext='A'*64
$script:PreparedRouteDestinations=(($script:Servers -join ',')+',8.8.4.4') -split ','
function Get-RouteContext($Network,$Destinations=$null) {
 if($null -ne $Destinations){if($Script:MovedOriginal){return 'B'*64}else{return 'A'*64}}
 if(!$Network.MissingRoute){return 'C'*64}
}
$script:MovedOriginal=$false
Assert-AssistedRoute @{MissingRoute=$false}
Check $true 'a new DNS address set is allowed when original routes still match and fresh routes are known'
Reject {Assert-AssistedRoute @{MissingRoute=$true}} 'ASSISTED_PREVIEW_STALE' 'a fresh destination without usable route is rejected'
$script:MovedOriginal=$true
Reject {Assert-AssistedRoute @{MissingRoute=$false}} 'ASSISTED_PREVIEW_STALE' 'a route change to the original destination is still rejected'
$script:PreparedRouteDestinations=@();$script:ExpectedRevision='';$script:ExpectedRouteContext=''
function Get-RouteContext {return $script:RouteNow}

# B2-03: repeated admission of an unchanged mocked route hash (changed NIC snapshots are tested in C#).
Reset-Mocks;$ctx=Get-AssistedContext
$script:ExpectedRevision=$ctx.Revision;$script:ExpectedUntilMs=[DateTimeOffset]::UtcNow.AddMinutes(2).ToUnixTimeMilliseconds()
$script:ExpectedRouteContext='A'*64;$script:RouteNow='A'*64
$churnFailures=0
for($i=1;$i -le 20;$i++){
 try{Assert-AssistedRoute}catch{$churnFailures++}
}
Check ($churnFailures -eq 0) '20 repeated unchanged route context checks produce 0 false stales'

# B2-03: relevant route change under lock halts mutation with 0 writes and no journal persistence
$script:RouteNow='C'*64;$script:ExpectedRouteContext='A'*64
$writes=$script:Writes
Reject {Enable-State $true $false} 'ASSISTED_PREVIEW_STALE' 'enable halts under lock on relevant route change'
Check ($script:Writes -eq $writes -and !(Test-Path -LiteralPath $script:StatePath)) 'enable route refusal produces 0 writes and no journal persistence'

$script:LeaseId='a'*32;$script:LeaseOwner='AgDnsTest';$script:LeaseUntilMs=[DateTimeOffset]::UtcNow.AddMinutes(5).ToUnixTimeMilliseconds()
$script:TrustProxy=$true;$script:Plain=$false
$writes=$script:Writes
Reject {Acquire-NativeLease} 'ASSISTED_PREVIEW_STALE' 'lease acquisition halts under lock on relevant route change'
Check ($script:Writes -eq $writes -and !(Test-Path -LiteralPath $script:StatePath)) 'lease route refusal produces 0 writes and no journal persistence'

# B2-03: route refusal through the actual production entrypoint, proving its lock is
# still held when the last route observation occurs. Open-OperationLock only touches
# the harness scratch path; all Windows mutation boundaries remain mocked.
$script:S02RouteReader=${function:Get-RouteContext}
function Get-RouteContext($network) {
 $script:S02RouteCalls++
 if(!$network -or @($network.Candidates).Count -eq 0){throw 'ROUTE_OBSERVATION_MISSING_FRESH_NETWORK'}
 $destinations=@(Get-PreparedRouteAddresses $network)
 if($destinations.Count -le @($script:Servers).Count){throw 'ROUTE_OBSERVATION_MISSING_VALIDATED_TARGETS'}
 $script:S02RouteTargetsObserved=$true
 $nested=$null
 try{$nested=Open-OperationLock;throw 'ROUTE_OBSERVED_WITHOUT_OPERATION_LOCK'}
 catch {if($_.Exception.Message -notlike '*OPERATION_IN_PROGRESS*'){throw};$script:S02RouteLockObserved=$true}
 finally{if($nested){$nested.Dispose()}}
 return $script:RouteNow
}
try {
 foreach($entryAction in @('enable','lease-acquire')) {
  foreach($routeCase in @('changed','unknown')) {
   Reset-Mocks
   $script:Action=$entryAction;$script:TrustProxy=$true;$script:Plain=$false;$script:NotAfterMs=0
   $script:LeaseId='a'*32;$script:LeaseOwner='AgDnsTest';$script:LeaseUntilMs=[DateTimeOffset]::UtcNow.AddMinutes(5).ToUnixTimeMilliseconds()
   $script:ExpectedRevision=(Get-AssistedContext).Revision;$script:ExpectedUntilMs=[DateTimeOffset]::UtcNow.AddMinutes(2).ToUnixTimeMilliseconds()
   $script:ExpectedRouteContext='A'*64;$script:RouteNow=if($routeCase -eq 'changed'){'B'*64}else{$null}
   $script:S02RouteCalls=0;$script:S02RouteLockObserved=$false;$script:S02RouteTargetsObserved=$false
   Reject {Invoke-Engine} 'ASSISTED_PREVIEW_STALE' ("production $entryAction refuses $routeCase route before native mutation")
   Check ($script:S02RouteCalls -eq 1 -and $script:S02RouteLockObserved -and $script:S02RouteTargetsObserved) ("production $entryAction observes $routeCase route with validated target destinations while holding its exact operation lock")
   Check ($script:Writes -eq 0 -and !(Test-Path -LiteralPath $script:StatePath) -and $script:FakeRules.Count -eq 0 -and $script:FakeDoh.Count -eq 0) ("production $entryAction $routeCase route refusal preserves absent journal and native baseline")
   # The refusal's finally must release the same lock; no grace period is needed.
   $released=Open-OperationLock;$released.Dispose()
   Check $true ("production $entryAction $routeCase refusal releases operation lock at return")
  }
 }
}finally{Set-Item Function:Get-RouteContext -Value $script:S02RouteReader;$script:ExpectedRevision='';$script:ExpectedRouteContext='';$script:Action='status'}

# Exercise the production selector without any route API or network traffic.
$script:S02SelectorServers=@($script:Servers)
try {
 $script:Servers=@('8.8.8.8','1.1.1.1')
 function New-S02RouteCandidate($server,$first,$second) {
  $ans=[pscustomobject]@{'first.example'=@($first);'second.example'=@($second)}
  return [pscustomobject]@{Server=$server;Template=[string]$script:Template;DohValidated=$true;TargetAnswers=$ans;TargetValidatedAddresses=$ans;DohTlsV6='HTTPS_CONNECTIVITY_FAILURE';TargetAAAA=@('2001:4860:4860::8888','2606:4700:4700::1111');TargetValidatedAddressesV6=[pscustomobject]@{'first.example'=@('2001:4860:4860::8888','2606:4700:4700::1111')}}
 }
 $first=New-S02RouteCandidate '8.8.8.8' '9.9.9.9' '149.112.112.112'
 $second=New-S02RouteCandidate '1.1.1.1' '9.9.9.9' '208.67.222.222'
 $unrelated=New-S02RouteCandidate '4.2.2.2' '4.2.2.3' '4.2.2.4'
 $rejected=New-S02RouteCandidate '8.8.8.8' '4.2.2.5' '4.2.2.6';$rejected.DohValidated=$false
 $network=[pscustomobject]@{Candidates=@($first,$second,$unrelated,$rejected)}
 $selected=@(Get-PreparedRouteAddresses $network)
 Check (Same-Set $selected @('8.8.8.8','1.1.1.1','9.9.9.9','149.112.112.112','208.67.222.222')) 'route destination selector unions every selected validated pin target and excludes unrelated or rejected candidates'
 Check (@($selected | Where-Object {$_ -like '*:*'}).Count -eq 0) 'route destination selector excludes unvalidated optional IPv6 answers'
 $first.DohTlsV6='TLS_OK_HTTP_200';$selectedV6=@(Get-PreparedRouteAddresses $network)
 Check ('2001:4860:4860::8888' -in $selectedV6 -and '2606:4700:4700::1111' -in $selectedV6 -and $selectedV6.Count -eq ($selected.Count+2)) 'route destination selector binds every possible IPv6 destination of a validated pool'
 $second.TargetAnswers.'second.example'=@('208.67.220.220');$second.TargetValidatedAddresses.'second.example'=@('208.67.220.220');$changed=@(Get-PreparedRouteAddresses $network)
 Check ('208.67.220.220' -in $changed -and '208.67.222.222' -notin $changed -and !(Same-Set $selectedV6 $changed)) 'route destination selector changes the exact guarded set when fresh selected target answers change'
 $first.TargetAAAA=@();$first.TargetValidatedAddressesV6=[pscustomobject]@{};Check ($null -eq (Get-PreparedRouteAddresses $network)) 'route destination selector refuses claimed IPv6 proof without its target metadata'
 $first.DohTlsV6='HTTPS_CONNECTIVITY_FAILURE';$second.PSObject.Properties.Remove('TargetAnswers');$second.PSObject.Properties.Remove('TargetValidatedAddresses')
 Check ($null -eq (Get-PreparedRouteAddresses $network)) 'route destination selector refuses a selected pin with missing target metadata'
 $second | Add-Member NoteProperty TargetAnswers ([pscustomobject]@{'first.example'=@()})
 $second | Add-Member NoteProperty TargetValidatedAddresses ([pscustomobject]@{'first.example'=@()})
 Check ($null -eq (Get-PreparedRouteAddresses $network)) 'route destination selector refuses an empty required target answer set'
 $network.Candidates=@($first,$rejected)
 Check ($null -eq (Get-PreparedRouteAddresses $network)) 'route destination selector refuses when any selected pin lacks a validated candidate'
}finally{$script:Servers=$script:S02SelectorServers}

# B2-03: provider-independent restore under missing or corrupted route context
$script:ExpectedRevision='';$script:ExpectedRouteContext=''
Reset-Mocks;Enable-State $true $false | Out-Null
Check ((Read-State).Phase -eq 'Active') 'bridge active prior to restore'
$script:RouteNow=$null;$script:ExpectedRouteContext='CORRUPTED_OR_NULL'
$restored=Restore-State (Read-State)
$s=Read-State
Check ($s.Phase -eq 'Restored' -and $restored.Code -eq 'ROLLED_BACK' -and $script:FakeRules.Count -eq 0 -and $script:FakeDoh.Count -eq 0) 'restore succeeds provider-independently with missing or corrupted route context'
$script:ExpectedRevision='';$script:ExpectedRouteContext=''

# Exercise that recovery guarantee through Invoke-Engine as well: neither provider
# preflight nor route lookup is permitted to run on this restore path.
Reset-Mocks;Enable-State $true $false | Out-Null
$script:S02NetworkReader=${function:Get-Network};$script:S02RestoreRouteReader=${function:Get-RouteContext}
function Get-Network {throw 'RESTORE_MUST_NOT_PROBE_PROVIDER'}
function Get-RouteContext {throw 'RESTORE_MUST_NOT_REQUIRE_ROUTE'}
try {
 $script:ExpectedRevision='';$script:ExpectedRouteContext='CORRUPTED_OR_NULL';$script:RouteNow=$null;$script:Action='restore';$script:NotAfterMs=0
 $restored=Invoke-Engine;$s=Read-State
 Check ($s.Phase -eq 'Restored' -and $restored.Code -eq 'ROLLED_BACK' -and $script:FakeRules.Count -eq 0 -and $script:FakeDoh.Count -eq 0) 'production restore removes only owned resources without provider preflight or readable route'
 $released=Open-OperationLock;$released.Dispose();Check $true 'production provider-independent restore releases operation lock at return'
}finally{Set-Item Function:Get-Network -Value $script:S02NetworkReader;Set-Item Function:Get-RouteContext -Value $script:S02RestoreRouteReader;$script:ExpectedRevision='';$script:ExpectedRouteContext='';$script:Action='status'}

# B4-01B: observation reuse is confined to one prepare, never a cache across
# calls or a reason to omit standalone status/fresh privileged context reads.
Reset-Mocks;Enable-State $true $false | Out-Null
$script:B4ReadState=${function:Read-State};$script:B4ReadRules=${function:Get-Rules}
$script:B4ReadEffective=${function:Get-Effective};$script:B4ReadDoh=${function:Get-Doh}
$script:B4Reads=@{State=0;Rules=0;Effective=0;Doh=0};$script:B4FailDoh=$false
function Read-State {$script:B4Reads.State++;& $script:B4ReadState}
function Get-Rules {$script:B4Reads.Rules++;& $script:B4ReadRules}
function Get-Effective {$script:B4Reads.Effective++;& $script:B4ReadEffective}
function Get-Doh {$script:B4Reads.Doh++;if($script:B4FailDoh){throw 'B4_SIMULATED_DOH_READ_FAILURE'};& $script:B4ReadDoh}
try {
 $first=Get-AssistedContext
 Check ($script:B4Reads.State -eq 1 -and $script:B4Reads.Rules -eq 1 -and $script:B4Reads.Effective -eq 1 -and $script:B4Reads.Doh -eq 1) 'prepare reads state/rules/effective/DoH exactly once including nested status'
 Check ($first.Status.Active -and $first.Status.JournalPhase -eq $first.Phase -and (Same-Set $first.Status.Servers $first.Journal.Servers)) 'prepare status and revision describe the same observed active journal'
 $standalone=Get-Status
 Check ($script:B4Reads.State -eq 2 -and $script:B4Reads.Rules -eq 2 -and $script:B4Reads.Effective -eq 2 -and $script:B4Reads.Doh -eq 2) 'standalone status performs fresh reads after prepare'
 Check (($standalone | ConvertTo-Json -Depth 12 -Compress) -ceq ($first.Status | ConvertTo-Json -Depth 12 -Compress)) 'same observations preserve full standalone and nested status output'
 $script:FakeDoh[0].AllowFallbackToUdp=$true
 $second=Get-AssistedContext
 Check ($script:B4Reads.State -eq 3 -and $script:B4Reads.Rules -eq 3 -and $script:B4Reads.Effective -eq 3 -and $script:B4Reads.Doh -eq 3) 'next prepare independently refreshes every observation'
 Check ($second.Revision -cne $first.Revision -and !$second.Status.Active -and $second.Status.Code -eq 'DOH_REGISTRATION_CONFLICT' -and $first.Status.Active) 'next prepare observes external DoH drift without rewriting the earlier status'
 $script:FakeDoh[0].AllowFallbackToUdp=$false
 $fresh=Get-Status
 Check ($fresh.Active -and $script:B4Reads.State -eq 4 -and $script:B4Reads.Doh -eq 4) 'standalone status observes a later recovery instead of reusing failed prepare state'
 # Directly exercise projection with supplied observation, including an empty
 # DoH set: neither absence nor emptiness may silently trigger another read.
 $observedState=& $script:B4ReadState
 $observedRules=@(& $script:B4ReadRules);$observedEffective=@(& $script:B4ReadEffective)
 $beforeReads=($script:B4Reads | ConvertTo-Json -Compress)
 $projected=Get-StatusFromObservation $observedState $observedRules $observedEffective @() $true
 Check (!$projected.Active -and $projected.Code -eq 'DOH_REGISTRATION_CONFLICT') 'explicitly observed empty DoH set refuses active status'
 Check (($script:B4Reads | ConvertTo-Json -Compress) -ceq $beforeReads) 'status projection does not acquire state/rules/effective/DoH observations'
 $script:B4FailDoh=$true
 $failed=Get-Status
 Check (!$failed.Active -and $failed.Code -eq 'B4_SIMULATED_DOH_READ_FAILURE' -and $failed.State -eq 'Failed (restorable)') 'standalone DoH read failure remains a truthful restorable status'
 Reject {Get-AssistedContext} 'B4_SIMULATED_DOH_READ_FAILURE' 'prepare acquisition failure cannot reuse an earlier valid observation'
 $script:B4FailDoh=$false
 $script:FakeRules[0].DnsSecValidationRequired=$true
 $drifted=Get-AssistedContext
 Check (!$drifted.Status.Active -and $drifted.Status.Code -like 'OWNED_RULE_CHANGED*' -and $drifted.ForeignConflict) 'fresh fingerprint drift is retained and invalidates prepare status without a second read'
}finally{
 Set-Item Function:Read-State -Value $script:B4ReadState;Set-Item Function:Get-Rules -Value $script:B4ReadRules
 Set-Item Function:Get-Effective -Value $script:B4ReadEffective;Set-Item Function:Get-Doh -Value $script:B4ReadDoh
}

# 1.2.5: the engine must not green-light unvalidated refresh, stray AAAA or an ambiguous restore.
Reset-Mocks
$script:ExpectedRevision='';$script:ExpectedRouteContext=''
$legacy=@('daily-cloudcode-pa.googleapis.com','generativelanguage.googleapis.com')
Check ((Test-KnownScope $legacy) -and (Test-KnownScope ($legacy+$script:GoogleNamespaces)) -and !(Test-KnownScope ($legacy+@('aicode.googleapis.com'))) -and (Test-KnownScope $script:CoreHosts)) 'exact legacy Core accepts upgrade but a truncated new Core is not a known journal'
$h=$legacy[0];$ip=$script:Servers[0]
$probe=[pscustomobject]@{Server=$ip;Template=[string]$script:Template;DohValidated=$false;PlainValidated=$true;TargetAnswers=[pscustomobject]@{$h=@('179.254.166.174')};TargetValidatedAddresses=[pscustomobject]@{$h=@('179.254.166.174')};TargetAnswersV6=[pscustomobject]@{$h=@('2606:4700:4700::1111')};TargetValidatedAddressesV6=[pscustomobject]@{$h=@('2606:4700:4700::1111')};DohTlsV6='TLS_OK_HTTP_200'}
$netFixture=[pscustomobject]@{Candidates=@($probe)}
$row=[pscustomobject]@{Host=$h;A=@('179.254.166.174');AAAA=@()}
Check (@(Get-FailedSystemHosts @($row) $netFixture @($ip) $false $true).Count -eq 1) 'DoH proof rejects answers from a failed DoH candidate even with matching IPv4'
Check (@(Get-FailedSystemHosts @($row) $netFixture @($ip) $true $true).Count -eq 0) 'plain proof uses PlainValidated independently'
$probe.DohValidated=$true
$row.AAAA=@('2606:4700:4700::1111','2001:4860:4860::8888')
Check (@(Get-FailedSystemHosts @($row) $netFixture @($ip) $false $true).Count -eq 1) 'one out-of-pool Windows AAAA blocks matching IPv4'
$row.AAAA=@('2606:4700:4700::1111')
Check (@(Get-FailedSystemHosts @($row) $netFixture @($ip) $false $true).Count -eq 0) 'in-pool AAAA coexists with matching IPv4'
Set-SystemIpv6Result $h ([pscustomobject]@{Code='WINDOWS_DNS_STATUS_1460'})
$row.AAAA=@()
Check (@(Get-FailedSystemHosts @($row) $netFixture @($ip) $false $true).Count -eq 1) 'timeout is not proof of absent AAAA'
Set-SystemIpv6Result $h ([pscustomobject]@{Code='WINDOWS_DNS_STATUS_9501'})
Check (@(Get-FailedSystemHosts @($row) $netFixture @($ip) $false $true).Count -eq 0) 'NO_RECORDS is valid for an IPv4-only route'
$row.AAAA=@('fd00::7')
Check (Test-VpnDnsInterception @($row) @('Wintun')) 'a ULA answer on an active tunnel is a VPN diagnostic signal'
Reset-Mocks
$null=Enable-State $true $false
$prior=[IO.File]::ReadAllBytes($script:StatePath)
$null=Restore-State (Read-State)
[IO.File]::WriteAllBytes($script:StatePath,$prior)
$beforeWrites=$script:Writes
Reject {Apply-State $script:Servers (Get-Network) $false} 'STATE_CHANGED_CONCURRENTLY' 'a replacement active journal cannot be adopted between selection and apply'
Check ($script:Writes -eq $beforeWrites -and (Get-BytesHash $prior) -eq (Get-BytesHash ([IO.File]::ReadAllBytes($script:StatePath)))) 'stale apply leaves the concurrent owner intact'
Reset-Mocks
$script:S02ProbeReader=${function:Get-Network}
$script:ExpectedRevision=(Get-AssistedContext).Revision
$script:ExpectedUntilMs=[DateTimeOffset]::UtcNow.AddMinutes(2).ToUnixTimeMilliseconds()
function Get-Network {
 $f=& $script:S02ProbeReader
 $f.Candidates[$script:NetworkCalls % 2].DohValidated=$false
 return $f
}
try{
 Reject {Enable-State $true $false} 'ASSISTED_PROVIDER_CHANGED' 'complementary partial post-UAC samples cannot independently prove the selected set'
 Check ($script:NetworkCalls -eq 2 -and $script:Writes -eq 0) 'two partial probes leave the machine unchanged'
}finally{Set-Item Function:Get-Network -Value $script:S02ProbeReader;$script:ExpectedRevision=''}
Reset-Mocks
Initialize-StateDirectory
[IO.File]::WriteAllText((Get-BrowserPolicyBackupPath),'{}')
$script:EngineService=$true
function Invoke-EngineService($op,$payload){
 if($op -ne 'browser-rollback'){throw 'unexpected browser service operation'}
 return [pscustomobject]@{Ok=$false;Code='BROWSER_POLICY_FOREIGN_CONFLICT';Detail='fixture'}
}
Reject {Invoke-Restore} 'BROWSER_POLICY_FOREIGN_CONFLICT' 'browser policy restore failure is terminal even with an absent DNS journal'
Check ((Get-Status).HasDisconnectRollbackPending) 'machine browser backup keeps guarded restore retry available'
$script:EngineService=$false
# Split Effective propagation, journal replacement during final readback and checked scope withdrawal.
Reset-Mocks
$null=Enable-State $true $false
$script:RestoreEffectiveMaxAttempts=3
$script:RestoreEffectiveRetryDelayMs=0
$script:EffReads=0;$script:FinalEffReads=0;$script:FinalEffCheck=$false
function Invoke-EngineCheckpoint([string]$Phase){if($Phase -eq 'BeforeRemoveDoh'){$script:FinalEffCheck=$true}}
$script:SavedEffReader=${function:Get-Effective}
function Get-Effective {
 if($script:FinalEffCheck){$script:FinalEffCheck=$false;$script:FinalEffReads++;return @()}
 $script:EffReads++
 if($script:EffReads -le 2){return @([pscustomobject]@{Namespace=$script:CoreHosts[0];NameServers=$script:Servers})}
 if($script:EffReads -le 4){return @([pscustomobject]@{Namespace=$script:CoreHosts[0];NameServers=$script:Servers[1]})}
 return @()
}
$rest=Restore-State (Read-State)
Check ($script:EffReads -eq 5 -and $script:FinalEffReads -eq 2 -and $rest.Code -eq 'ROLLED_BACK' -and @($script:FakeDoh).Count -eq 0) 'Independent lag on two DoH addresses, five propagation reads plus two final ownership checks, no orphan'
Set-Item Function:Get-Effective -Value $script:SavedEffReader
Reset-Mocks
function Invoke-EngineCheckpoint([string]$Phase) {
 if($Phase -eq 'ActiveJournal'){
  $s=[IO.File]::ReadAllText($script:StatePath) | ConvertFrom-Json
  $s.Generation=[long]$s.Generation+1
  $script:Replacement=($s | ConvertTo-Json -Depth 20 -Compress)
  [IO.File]::WriteAllText($script:StatePath,$script:Replacement,[Text.UTF8Encoding]::new($false))
 }
}
Reject {Enable-State $true $false} 'STATE_CHANGED_CONCURRENTLY' 'CAS conflict on readback'
Check ($script:Replacement -ceq [IO.File]::ReadAllText($script:StatePath) -and @($script:FakeRules).Count -gt 0) 'Refuses compensation over a new journal'
function Invoke-EngineCheckpoint([string]$Phase) {}
Reset-Mocks
$script:Targets=@($script:CoreHosts)+@($script:GoogleNamespaces)
$null=Enable-State $true $false
$script:Targets=@($script:CoreHosts)
$changed=Enable-State $true $false
Check ($changed.Active -and $changed.BrowserScopeRemoved -and $script:FakeRules.Count -eq $script:CoreHosts.Count) 'Switch to Core alone signals user rollback after verified commit'
$null=Invoke-Restore
# Change only the generation between consent validation and the first restore write.
function Replace-TestGeneration {
 $j=[IO.File]::ReadAllText($script:StatePath)|ConvertFrom-Json
 $j.Generation=[long]$j.Generation+1
 $script:Replacement=$j|ConvertTo-Json -Compress -Depth 20
 [IO.File]::WriteAllText($script:StatePath,$script:Replacement)
}
Reset-Mocks
$null=Enable-State $true $false
$script:ExpectedRevision=(Get-AssistedContext).Revision
$script:ExpectedUntilMs=[DateTimeOffset]::UtcNow.AddMinutes(2).ToUnixTimeMilliseconds()
$approvedWrites=$script:Writes
$script:OriginalAssert=${function:Assert-AssistedRevision}
function Assert-AssistedRevision($Context){& $script:OriginalAssert $Context;Replace-TestGeneration}
$refusal=''
try{$null=Invoke-Restore}catch{$refusal=$_.Exception.Message}finally{Set-Item Function:Assert-AssistedRevision -Value $script:OriginalAssert;$script:ExpectedRevision=''}
$casOk=$refusal -like '*STATE_CHANGED_CONCURRENTLY*' -and $approvedWrites -eq $script:Writes -and $script:Replacement -ceq [IO.File]::ReadAllText($script:StatePath)
Write-Output "Restore CAS: $refusal writes=$($script:Writes-$approvedWrites)"
Reset-Mocks
$null=Enable-State $true $false
$initial=@($script:Servers)
$script:Servers=@('9.9.9.9')
function Invoke-EngineCheckpoint([string]$Phase){if($Phase -eq 'RestoredJournal'){Replace-TestGeneration}}
$refusal=''
try{$null=Enable-State $true $false}catch{$refusal=$_.Exception.Message}finally{$script:Servers=$initial}
function Invoke-EngineCheckpoint([string]$Phase){}
Write-Output "Switch CAS: $refusal"
Check ($refusal -like '*STATE_CHANGED_CONCURRENTLY*' -and $script:Replacement -ceq [IO.File]::ReadAllText($script:StatePath) -and !$script:FakeRules.Count) 'Switch never compensates over another generation'
Check $casOk 'Restore remains bound to approved journal'
# A failed switch may not claim recovery with only one previously active server.
Reset-Mocks
$prev=Enable-State $true $false
$null=Restore-State (Read-State)
$script:PriorProbe=${function:Get-Network}
function Get-Network {$sample=& $script:PriorProbe;$sample.Candidates[1].DohValidated=$false;return $sample}
$failure=''
try{Restore-PreviousProfile $prev 'fixture'}catch{$failure=$_.Exception.Message}finally{Set-Item Function:Get-Network -Value $script:PriorProbe}
Write-Output "Compensation: $failure"
Reset-Mocks
$null=Enable-State $true $false
function Invoke-EngineCheckpoint([string]$Phase){
 if($Phase -eq 'BeforeRemoveDoh'){$script:FakeDoh[0].DohTemplate='https://changed.example/dns-query'}
}
$drift=''
try{$null=Restore-State (Read-State)}catch{$drift=$_.Exception.Message}
Write-Output "BeforeRemoveDoh: $drift retained=$($script:FakeDoh.Count)"
$protected=$drift -like 'DOH_CHANGED_INDEPENDENTLY*' -and $script:FakeDoh.Count -eq 2
Reset-Mocks
$script:LagReads=0;$script:HideNew=$false;$script:PriorDoh=${function:Get-Doh}
function Invoke-EngineCheckpoint([string]$Phase){if($Phase -eq 'AfterAddDoh'){$script:HideNew=$true}}
function Get-Doh {
 if($script:HideNew){$script:HideNew=$false;$script:LagReads++;return @()}
 return (& $script:PriorDoh)
}
$lag='';$applied=$null
try{$applied=Enable-State $true $false}catch{$lag=$_.Exception.Message}finally{Set-Item Function:Get-Doh -Value $script:PriorDoh}
function Invoke-EngineCheckpoint([string]$Phase){}
Write-Output "AfterAddDoh: $lag missed=$script:LagReads"
Check ($failure -like 'RECOVERY_REQUIRED*') 'Compensation requires the entire previous address set'
Check $protected 'Restore preserves a registration changed immediately before removal'
Check ($applied.Active -and $script:LagReads -eq 2 -and $script:DohAdds -eq 2) 'Delayed DoH visibility after each add requires reads only'
$null=Invoke-Restore
# Gray code changes a single service at a time, including shared Core and the last removal.
Reset-Mocks
$script:Targets=@($script:LegacyCoreHosts)+@($script:GeminiHosts)+@($script:GoogleNamespaces)
$legacy=Enable-State $true $false
$script:Targets=@($script:CoreHosts)+@($script:GeminiHosts)+@($script:GoogleNamespaces)
$full=Enable-State $true $false
Check ($legacy.AppliedTargets.Count -eq 18 -and $full.AppliedTargets.Count -eq 20 -and $script:FakeRules.Count -eq 20) 'Legacy 18 to 20 with browser active'
$null=Invoke-Restore
for($n=1;$n -le 31;$n++){
 $mask=$n -bxor ($n -shr 1)
 $script:Targets=@(if($mask -band 7){$script:CoreHosts};if($mask -band 8){$script:GeminiHosts};if($mask -band 16){$script:GoogleNamespaces})
 $writesBefore=$script:Writes
 $same=$n -gt 1 -and (Same-Set $scopeBefore $script:Targets)
 $r=Enable-State $true $false
 Check ($r.Active -and !$r.Partial -and (Same-Set $r.AppliedTargets $script:Targets) -and $script:FakeRules.Count -eq $script:Targets.Count -and (!$same -or $writesBefore -eq $script:Writes)) "Gray scope mask=$mask active, unchanged Core is read-only"
 $scopeBefore=@($script:Targets)
}
$null=Invoke-Restore
$writesBefore=$script:Writes
$null=Invoke-Restore
Check ($script:Writes -eq $writesBefore -and !$script:FakeRules.Count -and !$script:FakeDoh.Count) 'Gray scope mask=0 disconnect twice'
Reset-Mocks
$script:Targets=@($script:CoreHosts)
$profileA=Enable-State $true $false
$originalTemplate=$script:Template
$script:Servers=@('9.9.9.9');$script:Template='https://dns.quad9.net/dns-query'
$profileB=Enable-State $true $false
$script:Servers=$initial;$script:Template=$originalTemplate
$back=Enable-State $true $false
Check ($profileB.Active -and $back.Active -and $profileB.Template -ne $profileA.Template -and $back.Template -eq $profileA.Template -and $back.JournalGeneration -gt $profileB.JournalGeneration -and (Same-Set $back.Servers $initial)) 'A to B to A commits the expected generation and servers'
$null=Invoke-Restore
Reset-Mocks
$script:WarmReader=${function:Get-SystemAnswers}
$script:VpnReader=${function:Get-ActiveVpnAdapters}
function Get-ActiveVpnAdapters {return @()}
function Get-SystemAnswers($Domain,$Type='A'){
 if($script:CacheFlushRuleCounts.Count -eq 1 -and $Type -eq 'A'){return @()}
 return (& $script:WarmReader $Domain $Type)
}
try{
 $r=Enable-State $true $false
 $warm=Enable-State $true $false
 Check ($r.Active -and $warm.Active -and $script:CacheFlushRuleCounts.Count -eq 2) 'Cold cache empty A then valid A and AAAA NODATA, warm reconnect does not flush'
}finally{Set-Item Function:Get-SystemAnswers -Value $script:WarmReader;Set-Item Function:Get-ActiveVpnAdapters -Value $script:VpnReader}
$null=Invoke-Restore
$disabledCount=& { . (Join-Path $AppPath 'Engine.ps1') -LibraryOnly -Targets ''; @($script:Targets).Count }
Write-Output "Disabled targets: $disabledCount"
Check ($disabledCount -eq 0) 'Explicit empty mask never enables default Core'
Write-Output ('ENGINE_S02_PASS '+$script:Tests)
