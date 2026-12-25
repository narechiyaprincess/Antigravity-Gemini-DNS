param([Parameter(Mandatory=$true)][string]$ScratchRoot,[string]$ReceiptPath='',[int]$TimeoutSeconds=300,[string]$AppPath='')
# Runs the four Engine PowerShell suites and the JC-1 journal compatibility test (all Windows mutation cmdlets mocked) in separate
# Windows PowerShell 5.1 processes.
# A tripwire layer sits under the suites' own mocks: any mutating DnsClient/scheduler/registry call that a suite did not mock throws
# instead of reaching the host. Registry writes are allowed only below HKCU:\Software\AgDns* (the suites' own fixture keys);
# fixture keys created during this run are removed afterwards. Exit 0 only when every suite reports its PASS marker,
# no FAIL/TRIPWIRE line appears, the GAP count matches the recorded baseline and the tripwire self-check fires.
$ErrorActionPreference='Stop'
# Enforce non-elevated execution and block module auto-loading in the wrapper process itself.
if(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
 [Console]::Error.WriteLine('ISOLATION_FAIL: run_engine_ps_tests.ps1 must not run elevated (Administrator)')
 throw 'ISOLATION_FAIL: run_engine_ps_tests.ps1 must not run elevated (Administrator)'
}
if($PSVersionTable.PSEdition -ne 'Core'){
 $env:PSModulePath=[IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell\v1.0\Modules')
}
Microsoft.PowerShell.Core\Import-Module -Name @('Microsoft.PowerShell.Management','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security') -ErrorAction Stop
$global:PSModuleAutoLoadingPreference='None'
$PSModuleAutoLoadingPreference='None'
foreach($fm in @(Microsoft.PowerShell.Core\Get-Module -ErrorAction SilentlyContinue | Where-Object {
 $_.Name -in @('NetSecurity','DnsClient','ScheduledTasks','NetAdapter','NetTCPIP','NetConnection','DnsServer') -or
 $_.Path -match '(?i)\\(?:NetSecurity|DnsClient|ScheduledTasks|NetAdapter|NetTCPIP|NetConnection|DnsServer)\\'
})){
 $msg='ISOLATION_FAIL [wrapper-start]: forbidden module already loaded: '+$fm.Name+' ('+$fm.Path+')'
 [Console]::Error.WriteLine($msg)
 throw $msg
}
. (Join-Path $PSScriptRoot '..\tools\BoundedProcess.ps1')
# -AppPath points at another copy of src\app (used to prove the tripwire with a deliberately removed mock).
$app=if($AppPath){(Resolve-Path $AppPath).Path}else{(Resolve-Path (Join-Path $PSScriptRoot '..\app')).Path}
$scratchFull=[IO.Path]::GetFullPath($ScratchRoot)
if(Test-Path -LiteralPath $scratchFull){throw 'SCRATCH_EXISTS: give a fresh -ScratchRoot so evidence of earlier runs is kept'}
New-Item -ItemType Directory -Path $scratchFull | Out-Null
# Engine.Gaps reports the known ENG-GAP findings of 1.1.0 as GAP lines; a change in that number is a change in engine behaviour.
$suites=@(
 @{Name='Engine.Tests';File='Engine.Tests.ps1';Marker='ENGINE_OFFLINE_PASS'},
 @{Name='Engine.S05.Tests';File='Engine.S05.Tests.ps1';Marker='ENGINE_S05_PASS'},
 @{Name='Engine.Gaps.Tests';File='Engine.Gaps.Tests.ps1';Marker='ENGINE_GAPS_PASS'},
 @{Name='AssistedNative.Tests';File='AssistedNative.Tests.ps1';Marker='ASSISTED_NATIVE_FIXTURE_PASS'},
 # JC-1: every journal of the current engine must be readable and restorable by the released 1.1.0 engine (src\tests\fixtures\release-1.1.0).
 @{Name='Journal.Compat.Tests';File='Journal.Compat.Tests.ps1';Marker='JOURNAL_COMPAT_PASS';Dir=$PSScriptRoot},
 # v1.2.0 S01: journal compare-and-swap, Generation/WriterVersion, held journal, newer-writer gate, operation.lock ACL.
 @{Name='Engine.S01.Tests';File='Engine.S01.Tests.ps1';Marker='ENGINE_S01_PASS';Dir=$PSScriptRoot},
 # v1.2.0 S02: restore over owned rules without a DoH leak, late elevation refused, apply receipt context revision.
 @{Name='Engine.S02.Tests';File='Engine.S02.Tests.ps1';Marker='ENGINE_S02_PASS';Dir=$PSScriptRoot},
 # v1.2.0 S2: the engine asks the starting program for network work; no reverse shell-out, no unvalidated answer.
 @{Name='Engine.S2.Tests';File='Engine.S2.Tests.ps1';Marker='ENGINE_S2_PASS';Dir=$PSScriptRoot},
 # v1.2.0 S3-A: one observation per engine run (status, repeated connect, diagnose, restore readback).
 @{Name='Engine.S3.Tests';File='Engine.S3.Tests.ps1';Marker='ENGINE_S3_PASS';Dir=$PSScriptRoot},
 # v1.2.0 Conflict Resolution: foreign NRPT/hosts/DoH/firewall/alt-hosts backup & rollback and false-positive fixes.
 @{Name='Engine.ConflictResolution.Tests';File='Engine.ConflictResolution.Tests.ps1';Marker='CONFLICT_RESOLUTION_PASS';Dir=$PSScriptRoot},
 # src\OWNERSHIP.md: every outcome code has one bridge state; every test an invariant names exists.
 @{Name='Ownership.Doc.Tests';File='Ownership.Doc.Tests.ps1';Marker='OWNERSHIP_DOC_PASS';Dir=$PSScriptRoot}
)
$expectedGaps=if($env:AGDNS_ENGINE_EXPECTED_GAPS -match '^\d+$'){[int]$env:AGDNS_ENGINE_EXPECTED_GAPS}else{0}
$tripwire=@'
$ErrorActionPreference='Stop'
if(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
 [Console]::Error.WriteLine('ISOLATION_FAIL: Engine offline tests must not run elevated (Administrator)')
 throw 'ISOLATION_FAIL: Engine offline tests must not run elevated (Administrator)'
}
if($PSVersionTable.PSEdition -ne 'Core'){
 $env:PSModulePath=[IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell\v1.0\Modules')
}
Microsoft.PowerShell.Core\Import-Module -Name @('Microsoft.PowerShell.Management','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security') -ErrorAction Stop
$global:PSModuleAutoLoadingPreference='None'
$PSModuleAutoLoadingPreference='None'
$global:AgDnsForbiddenModules=@('NetSecurity','DnsClient','ScheduledTasks','NetAdapter','NetTCPIP','NetConnection','DnsServer')
$global:AgDnsForbiddenPathRx='(?i)\\(?:NetSecurity|DnsClient|ScheduledTasks|NetAdapter|NetTCPIP|NetConnection|DnsServer)\\'
$global:AgDnsSystemModulesPathRx='(?i)\\(?:WindowsPowerShell\\v\d+\.\d+|PowerShell\\\d+)\\Modules\\'
$global:AgDnsTripwireCommands=@(
 'Add-DnsClientNrptRule','Remove-DnsClientNrptRule','Set-DnsClientNrptRule','Get-DnsClientNrptRule','Get-DnsClientNrptPolicy',
 'Add-DnsClientDohServerAddress','Remove-DnsClientDohServerAddress','Set-DnsClientDohServerAddress','Get-DnsClientDohServerAddress',
 'Get-DnsClientServerAddress','Set-DnsClientServerAddress','Reset-DnsClientServerAddress',
 'Clear-DnsClientCache','Set-DnsClientGlobalSetting',
 'Set-NetIPInterface',
 'Get-NetFirewallProfile','Get-NetFirewallRule','Get-NetFirewallApplicationFilter','Get-NetFirewallPortFilter',
 'Get-NetFirewallSecurityFilter','Get-NetFirewallServiceFilter','Get-NetFirewallAddressFilter',
 'New-NetFirewallRule','Remove-NetFirewallRule','Set-NetFirewallRule','Disable-NetFirewallRule','Enable-NetFirewallRule',
 'Get-ScheduledTask','New-ScheduledTaskAction','New-ScheduledTaskTrigger','New-ScheduledTaskPrincipal',
 'New-ScheduledTaskSettingsSet','Register-ScheduledTask','Unregister-ScheduledTask',
 'Clear-DnsResolverCache','Invoke-ScheduledTaskTool','Get-LegacyAutostartTask'
)
function global:Assert-AgDnsNoForbiddenModules([string]$Phase){
 foreach($fm in @(Microsoft.PowerShell.Core\Get-Module -ErrorAction SilentlyContinue | Where-Object {
  $_.Name -in $global:AgDnsForbiddenModules -or $_.Path -match $global:AgDnsForbiddenPathRx
 })){
  $msg='ISOLATION_FAIL ['+$Phase+']: forbidden module loaded: '+$fm.Name+' ('+$fm.Path+')'
  [Console]::Error.WriteLine($msg)
  throw $msg
 }
}
function global:Assert-AgDnsCommandIsolation([string]$Phase){
 if($global:PSModuleAutoLoadingPreference -ne 'None' -or $PSModuleAutoLoadingPreference -ne 'None'){
  $msg='ISOLATION_FAIL ['+$Phase+']: PSModuleAutoLoadingPreference is not None'
  [Console]::Error.WriteLine($msg)
  throw $msg
 }
 Assert-AgDnsNoForbiddenModules $Phase
 foreach($n in (@($global:AgDnsTripwireCommands)+@('Get-NetAdapter'))){
  $win=Microsoft.PowerShell.Core\Get-Command -Name $n -ErrorAction SilentlyContinue
  if($null -eq $win){
   $msg='ISOLATION_FAIL ['+$Phase+']: missing mock/tripwire for '+$n
   [Console]::Error.WriteLine($msg)
   throw $msg
  }
  $all=@(Microsoft.PowerShell.Core\Get-Command -Name $n -CommandType All -ErrorAction SilentlyContinue)
  foreach($cand in $all){
   $cMod=if($cand.PSObject.Properties['ModuleName']){[string]$cand.ModuleName}else{''}
   $cSrc=if($cand.PSObject.Properties['Source']){[string]$cand.Source}else{''}
   $cModObj=if($cand.PSObject.Properties['Module']){$cand.Module}else{$null}
   $cSb=if($cand.PSObject.Properties['ScriptBlock']){$cand.ScriptBlock}else{$null}
   $cSbMod=if($null -ne $cSb){$cSb.Module}else{$null}
   $cSbFile=if($null -ne $cSb -and $cSb.File){[string]$cSb.File}else{''}
   if($cand.CommandType -ne 'Function' -or
      -not [string]::IsNullOrEmpty($cMod) -or
      -not [string]::IsNullOrEmpty($cSrc) -or
      $null -ne $cModObj -or
      $null -eq $cSb -or
      $null -ne $cSbMod -or
      ($cSbFile -and $cSbFile -match $global:AgDnsSystemModulesPathRx)){
    $msg='ISOLATION_FAIL ['+$Phase+']: unsafe command origin for '+$n+' (type='+$cand.CommandType+' mod='+$cMod+' src='+$cSrc+' file='+$cSbFile+')'
    [Console]::Error.WriteLine($msg)
    throw $msg
   }
  }
 }
}
Assert-AgDnsNoForbiddenModules 'tripwire-preinit'
foreach($n in $global:AgDnsTripwireCommands){
 Set-Item -Path ('function:global:'+$n) -Value ([scriptblock]::Create("[Console]::Error.WriteLine('TRIPWIRE $n reached the host: the suite did not mock it'); throw 'TRIPWIRE $n reached the host: the suite did not mock it'"))
}
function global:Get-NetAdapter { [CmdletBinding()] param(); return @() }
function global:Test-AgDnsFixturePath([string]$Path){return $Path -match '^(?i)HKCU:\\Software\\AgDns[A-Za-z0-9-]*(\\|$)'}
function global:Set-ItemProperty {param([string]$LiteralPath,[string]$Path,$Name,$Value,$Type,$ErrorAction)
 $p=if($LiteralPath){$LiteralPath}else{$Path};if(!(Test-AgDnsFixturePath $p)){[Console]::Error.WriteLine('TRIPWIRE Set-ItemProperty outside fixture keys: '+$p);throw ('TRIPWIRE Set-ItemProperty outside fixture keys: '+$p)}
 if(!(Test-Path -LiteralPath $p)){New-Item -Path $p -Force | Out-Null};Microsoft.PowerShell.Management\Set-ItemProperty -LiteralPath $p -Name $Name -Value $Value -Type $Type -ErrorAction Stop}
function global:Remove-ItemProperty {param([string]$LiteralPath,[string]$Path,$Name,$ErrorAction)
 $p=if($LiteralPath){$LiteralPath}else{$Path};if(!(Test-AgDnsFixturePath $p)){[Console]::Error.WriteLine('TRIPWIRE Remove-ItemProperty outside fixture keys: '+$p);throw ('TRIPWIRE Remove-ItemProperty outside fixture keys: '+$p)}
 Microsoft.PowerShell.Management\Remove-ItemProperty -LiteralPath $p -Name $Name -ErrorAction SilentlyContinue}
function global:New-ItemProperty {[Console]::Error.WriteLine('TRIPWIRE New-ItemProperty reached the host');throw 'TRIPWIRE New-ItemProperty reached the host'}
Assert-AgDnsCommandIsolation -Phase 'tripwire-init'
'@
function Invoke-Wrapped([string]$Name,[string]$Body){
 $dir=Join-Path $scratchFull $Name;New-Item -ItemType Directory -Path $dir | Out-Null
 $wrapper=Join-Path $dir 'run.ps1'
 $guarded=$tripwire+"`r`n"+'try {'+"`r`n"+$Body+"`r`n"+'} finally {'+"`r`n"+' Assert-AgDnsCommandIsolation -Phase ''post-suite'''+"`r`n"+'}'
 [IO.File]::WriteAllText($wrapper,$guarded,[Text.UTF8Encoding]::new($true))
 $r=Invoke-BoundedProcess -FilePath (Get-WindowsPowerShellPath) -Arguments ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+$wrapper+'"') -WorkingDirectory $dir -TimeoutMilliseconds ($TimeoutSeconds*1000) -WindowsPowerShell
 $text=[string]$r.Stdout+[string]$r.Stderr+[string]$r.Error
 [IO.File]::WriteAllText((Join-Path $dir 'output.txt'),$text,[Text.UTF8Encoding]::new($true))
 return [pscustomobject]@{Exit=$r.ExitCode;Text=$text;Dir=$dir}
}
# Suites that start their own child processes (Journal.Compat) load the same tripwire through this file.
$tripwireFile=Join-Path $scratchFull 'tripwire.ps1'
[IO.File]::WriteAllText($tripwireFile,$tripwire,[Text.UTF8Encoding]::new($true))
$savedTripwire=[Environment]::GetEnvironmentVariable('AGDNS_ENGINE_TRIPWIRE','Process')
$env:AGDNS_ENGINE_TRIPWIRE=$tripwireFile
$before=@(Get-ChildItem HKCU:\Software | Where-Object {$_.PSChildName -like 'AgDns*'} | ForEach-Object {$_.PSChildName})
$results=@();$bad=0
try{
 # The tripwire must fire for an unmocked mutation and keep autoloading locked during discovery.
 $self=Invoke-Wrapped 'tripwire-selfcheck' "try{Add-DnsClientNrptRule -Namespace '.example.invalid' -NameServers '192.0.2.1'}catch{Write-Output ('CAUGHT '+`$_.Exception.Message)}; `$disc=Microsoft.PowerShell.Core\Get-Command Get-NetFirewallSecurityFilter -ErrorAction SilentlyContinue; `$fw=Microsoft.PowerShell.Core\Get-Command New-NetFirewallRule; Assert-AgDnsCommandIsolation -Phase 'selfcheck-post-discovery'; Write-Output ('SELFCHECK_STATE auto='+[string]`$PSModuleAutoLoadingPreference+' discMod='+[string]`$disc.ModuleName+' fwMod='+[string]`$fw.ModuleName)"
 $selfOk=($self.Exit -eq 0) -and ($self.Text -match 'CAUGHT TRIPWIRE Add-DnsClientNrptRule') -and ($self.Text -match 'SELFCHECK_STATE auto=None discMod= fwMod=')
 if(!$selfOk){$bad++}
 "TRIPWIRE_SELFCHECK "+$(if($selfOk){'PASS'}else{'FAIL'})
 foreach($s in $suites){
  $scratch=Join-Path $scratchFull ($s.Name+'-scratch')
  $dir=if($s.Dir){$s.Dir}else{$app}
  $extra=if($s.Dir -and $AppPath){" -AppPath '"+$app.Replace("'","''")+"'"}else{''}
  $body="& '"+(Join-Path $dir $s.File).Replace("'","''")+"' -ScratchPath '"+$scratch.Replace("'","''")+"'"+$extra
  $o=Invoke-Wrapped $s.Name $body
  $marker=[regex]::Match($o.Text,'(?m)^'+$s.Marker+' (\d+)(?: GAPS (\d+))?')
  $fails=@([regex]::Matches($o.Text,'(?m)^(FAIL |.*TRIPWIRE |.*ISOLATION_FAIL).*$') | ForEach-Object {$_.Value.Trim()})
  $gaps=@([regex]::Matches($o.Text,'(?m)^GAP .*$') | ForEach-Object {$_.Value.Trim()})
  $passed=if($marker.Success){[int]$marker.Groups[1].Value}else{0}
  $ok=($o.Exit -eq 0 -and $marker.Success -and $fails.Count -eq 0)
  if($s.Name -eq 'Engine.Gaps.Tests' -and $gaps.Count -ne $expectedGaps){$ok=$false}
  if(!$ok){$bad++}
  $results+=[pscustomobject]@{Suite=$s.Name;Exit=$o.Exit;Passed=$passed;Gaps=$gaps;Failures=$fails;Ok=$ok;Output=(Join-Path $o.Dir 'output.txt')}
  ('{0} exit={1} passed={2} gaps={3} failures={4} -> {5}' -f $s.Name,$o.Exit,$passed,$gaps.Count,$fails.Count,$(if($ok){'PASS'}else{'FAIL'}))
  foreach($line in @($gaps)+@($fails)){'  '+$line}
 }
}finally{
 [Environment]::SetEnvironmentVariable('AGDNS_ENGINE_TRIPWIRE',$savedTripwire,'Process')
 # Remove only fixture keys that this run created; anything that existed before is left as it was.
 foreach($k in @(Get-ChildItem HKCU:\Software | Where-Object {$_.PSChildName -like 'AgDns*'} | ForEach-Object {$_.PSChildName})){
  if($k -notin $before -and $k -match '^AgDnsTaskOwnershipFixture-[a-f0-9]{32}$'){Remove-Item -LiteralPath ('HKCU:\Software\'+$k) -Recurse -Force}
 }
 $left=@(Get-ChildItem HKCU:\Software | Where-Object {$_.PSChildName -like 'AgDns*' -and $_.PSChildName -notin $before} | ForEach-Object {$_.PSChildName})
 if($left.Count -gt 0){$bad++;'LEFTOVER_REGISTRY '+($left -join ',')}
}
$total=($results | Measure-Object Passed -Sum).Sum
"ENGINE_PS_SUITES "+$(if($bad -eq 0){'PASS'}else{'FAIL'})+" checks=$total"
if($ReceiptPath){[pscustomobject]@{Ok=($bad -eq 0);Checks=$total;TripwireSelfCheck=$selfOk;ExpectedGaps=$expectedGaps;Suites=$results} | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 -LiteralPath $ReceiptPath}
if($bad -ne 0){exit 1}
