param([Parameter(Mandatory=$true)][string]$ScratchPath,[ValidateSet('Main','Produce','Consume','Cleanup')][string]$Mode='Main',[string]$AppPath='',[string]$LegacyPath='',[string]$SnapshotFile='')
# JC-1: every journal the current engine leaves on disk, at every commit and every crash checkpoint, must be readable AND restorable
# by the released 1.1.0 engine (fixtures\release-1.1.0). Produce runs the current src\app\Engine.ps1, Consume runs the 1.1.0 copy,
# each in its own Windows PowerShell process, both with the in-memory cmdlet mocks of Engine.Tests.ps1 (no Windows state is touched).
# Accepted restore outcomes for 1.1.0: RESTORED (no owned rule left, Phase Restored) or RETAINED_PENDING (DOH_OWNERSHIP_UNCERTAIN:
# a DoH registration in Pending stays by design). STATE_INVALID, OWNED_RULE_CHANGED or any other error is a JC-1 failure.
$ErrorActionPreference='Stop'
# Direct-entrypoint F01 isolation guard (no-op re-init when already wrapped by run_engine_ps_tests.ps1).
$script:JcGuard=@'
if(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'ISOLATION_FAIL: Journal.Compat.Tests.ps1 must not run elevated (Administrator)'}
if($PSVersionTable.PSEdition -ne 'Core'){$env:PSModulePath=[IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell\v1.0\Modules')}
Microsoft.PowerShell.Core\Import-Module -Name @('Microsoft.PowerShell.Management','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security') -ErrorAction Stop
$global:PSModuleAutoLoadingPreference='None';$PSModuleAutoLoadingPreference='None'
if(@(Microsoft.PowerShell.Core\Get-Module -ErrorAction SilentlyContinue | Where-Object {$_.Name -in @('NetSecurity','DnsClient','ScheduledTasks','NetAdapter','NetTCPIP','NetConnection','DnsServer') -or $_.Path -match '(?i)\\(?:NetSecurity|DnsClient|ScheduledTasks|NetAdapter|NetTCPIP|NetConnection|DnsServer)\\'}).Count -gt 0){throw 'ISOLATION_FAIL: forbidden network/task module already loaded'}
if($null -eq (Microsoft.PowerShell.Core\Get-Command -Name 'Get-NetAdapter' -ErrorAction SilentlyContinue)){Set-Item -Path 'function:global:Get-NetAdapter' -Value ([scriptblock]::Create('[CmdletBinding()] param(); return @()'))}
foreach($twName in 'Add-DnsClientNrptRule','Remove-DnsClientNrptRule','Set-DnsClientNrptRule','Get-DnsClientNrptRule','Get-DnsClientNrptPolicy','Add-DnsClientDohServerAddress','Remove-DnsClientDohServerAddress','Set-DnsClientDohServerAddress','Get-DnsClientDohServerAddress','Get-DnsClientServerAddress','Set-DnsClientServerAddress','Reset-DnsClientServerAddress','Clear-DnsClientCache','Set-DnsClientGlobalSetting','Set-NetIPInterface','Get-NetFirewallProfile','Get-NetFirewallRule','Get-NetFirewallApplicationFilter','Get-NetFirewallPortFilter','Get-NetFirewallSecurityFilter','Get-NetFirewallServiceFilter','Get-NetFirewallAddressFilter','New-NetFirewallRule','Remove-NetFirewallRule','Set-NetFirewallRule','Disable-NetFirewallRule','Enable-NetFirewallRule','Get-ScheduledTask','New-ScheduledTaskAction','New-ScheduledTaskTrigger','New-ScheduledTaskPrincipal','New-ScheduledTaskSettingsSet','Register-ScheduledTask','Unregister-ScheduledTask'){if($null -eq (Microsoft.PowerShell.Core\Get-Command -Name $twName -ErrorAction SilentlyContinue)){Set-Item -Path ('function:global:'+$twName) -Value ([scriptblock]::Create("[Console]::Error.WriteLine('TRIPWIRE $twName reached the host'); throw 'TRIPWIRE $twName reached the host'"))}}
'@
. ([scriptblock]::Create($script:JcGuard))
$here=$PSScriptRoot
if(!$AppPath){$AppPath=Join-Path $here '..\app'};$AppPath=(Resolve-Path $AppPath).Path
if(!$LegacyPath){$LegacyPath=Join-Path $here 'fixtures\release-1.1.0'};$LegacyPath=(Resolve-Path $LegacyPath).Path

# The mock declarations of Engine.Tests.ps1 (everything before its first test), with Engine.ps1 dot-sourced from $engineDir.
function Get-MockHarness([string]$engineDir){
 $text=Get-Content -LiteralPath (Join-Path $AppPath 'Engine.Tests.ps1') -Raw -Encoding UTF8
 $first=[regex]::Match($text,'(?m)^Reset-Mocks\r?$');if(!$first.Success){throw 'Engine.Tests.ps1 mock boundary missing'}
 $script:HarnessEngineDir=$engineDir
 return [scriptblock]::Create($text.Substring(0,$first.Index).Replace('$PSScriptRoot','$script:HarnessEngineDir'))
}

# run_engine_ps_tests.ps1 hands its tripwire to the child processes: an unmocked mutation throws there too.
if($Mode -ne 'Main' -and $env:AGDNS_ENGINE_TRIPWIRE){. $env:AGDNS_ENGINE_TRIPWIRE}

if($Mode -eq 'Produce'){
 . (Get-MockHarness $AppPath) -ScratchPath $ScratchPath
 $script:Snaps=New-Object Collections.ArrayList;$script:Scenario=''
 function Add-Snap([string]$Label){
  $journal=if(Test-Path -LiteralPath $script:StatePath){[IO.File]::ReadAllText($script:StatePath)}else{$null}
  [void]$script:Snaps.Add([pscustomobject]@{Scenario=$script:Scenario;Label=$Label;Journal=$journal;Rules=(ConvertTo-Json -InputObject @($script:FakeRules) -Depth 6 -Compress);Doh=(ConvertTo-Json -InputObject @($script:FakeDoh) -Depth 6 -Compress)})
 }
 function Invoke-EngineCheckpoint([string]$Phase){Add-Snap ('checkpoint:'+$Phase)}
 $script:OriginalSave=${function:Save-State}
 function Save-State($State){& $script:OriginalSave $State;Add-Snap ('commit:'+$State.Phase)}
 $defaultServers=$script:Servers;$defaultTemplate=$script:Template
 # Journals as the program writes them: with the fields 1.2 adds (Generation, WriterVersion), which 1.1.0 must tolerate.
 if(Test-Path function:Test-NewerWriter){$script:WriterVersion='1.2.0'}
 function Use-Default {$script:Servers=$defaultServers;$script:Template=$defaultTemplate;$script:ProfileName=''}
 function Run([string]$Name,[scriptblock]$Body){$script:Scenario=$Name;Use-Default;try{& $Body}catch{Add-Snap ('error:'+$_.Exception.Message.Split(':')[0])}}
 Run 'fresh-enable-then-restore' {Reset-Mocks;Enable-State $true $false | Out-Null;Restore-State (Read-State) | Out-Null}
 Run 'crash-after-rule-rollback' {Reset-Mocks;$script:FailAfterRule=$true;Enable-State $true $false | Out-Null}
 Run 'second-doh-fails-rollback' {Reset-Mocks;$script:FailDohAt=2;Enable-State $true $false | Out-Null}
 Run 'profile-switch' {
  Reset-Mocks;Enable-State $true $false | Out-Null
  $script:Servers=@('195.133.25.16','212.109.195.93');$script:Template='https://dns.comss.one/dns-query';$script:ProfileName='dns.comss.one'
  Enable-State $true $false | Out-Null;Restore-State (Read-State) | Out-Null
 }
 Run 'shared-doh' {
  Reset-Mocks;$script:FakeDoh=@([pscustomobject]@{ServerAddress=$script:Servers[0];DohTemplate=$script:Template;AllowFallbackToUdp=$false;AutoUpgrade=$true})
  Enable-State $true $false | Out-Null;Restore-State (Read-State) | Out-Null
 }
 Run 'legacy-schema1-restore' {
  Reset-Mocks;Enable-State $true $false | Out-Null
  $s=Get-Content -LiteralPath $script:StatePath -Raw -Encoding UTF8 | ConvertFrom-Json
  foreach($n in 'LeaseVersion','LeaseManaged','Leases'){$s.PSObject.Properties.Remove($n)};$s.Schema=1
  [IO.File]::WriteAllText($script:StatePath,($s | ConvertTo-Json -Depth 10),[Text.UTF8Encoding]::new($false));Add-Snap 'fixture:schema1-active'
  Restore-State (Read-State) | Out-Null
 }
 # v1.2.0 S02-T08: a restore that could remove only some owned rules leaves Restoring + RestoreFailures; 1.1.0 must finish it.
 $script:FailRemoveName=$null;$script:MockRemoveRule=${function:Remove-DnsClientNrptRule}
 function Remove-DnsClientNrptRule {param($Name,[switch]$Force,$ErrorAction);if($script:FailRemoveName -and $Name -eq $script:FailRemoveName){throw 'SIMULATED_REMOVE_FAILURE'};& $script:MockRemoveRule -Name $Name -Force:$Force -ErrorAction $ErrorAction}
 Run 'restore-one-rule-fails' {
  Reset-Mocks;Enable-State $true $false | Out-Null
  $script:FailRemoveName=$script:FakeRules[0].Name
  try{Restore-State (Read-State) | Out-Null}catch{Add-Snap ('error:'+$_.Exception.Message.Split(':')[0])}finally{$script:FailRemoveName=$null}
  Restore-State (Read-State) | Out-Null
 }
 ConvertTo-Json -InputObject @($script:Snaps) -Depth 6 | Set-Content -LiteralPath $SnapshotFile -Encoding UTF8
 'PRODUCED '+$script:Snaps.Count
 return
}

if($Mode -eq 'Consume'){
 . (Get-MockHarness $LegacyPath) -ScratchPath $ScratchPath
 function Invoke-EngineCheckpoint([string]$Phase){}
 # Windows PowerShell 5.1 emits a parsed JSON array as ONE pipeline object; assigning first and enumerating the variable unrolls it.
 function From-JsonArray([string]$Text){$v=ConvertFrom-Json -InputObject $Text;return @($v | ForEach-Object {$_})}
 $snaps=From-JsonArray (Get-Content -LiteralPath $SnapshotFile -Raw -Encoding UTF8)
 $script:Tests=0;$fails=0;$retained=0;$checked=0
 foreach($snap in $snaps){
  if($null -eq $snap.Journal){continue}
  $checked++;$id=$snap.Scenario+' / '+$snap.Label
  Reset-Mocks;[IO.Directory]::CreateDirectory($script:Root) | Out-Null
  [IO.File]::WriteAllText($script:StatePath,$snap.Journal,[Text.UTF8Encoding]::new($false))
  $script:FakeRules=From-JsonArray $snap.Rules;$script:FakeDoh=From-JsonArray $snap.Doh
  try{$s=Read-State}catch{Write-Output ('FAIL JC-1(a) 1.1.0 Read-State rejects '+$id+' :: '+$_.Exception.Message);$fails++;continue}
  if($s.Phase -eq 'Restored'){Write-Output ('PASS '+$id+' :: readable, Restored');$script:Tests++;continue}
  $owner='AgDns:'+$s.Owner
  try{
   Restore-State $s | Out-Null
   $left=@($script:FakeRules | Where-Object {$_.Comment -eq $owner}).Count
   if((Read-State).Phase -ne 'Restored' -or $left -ne 0){Write-Output ('FAIL JC-1(b) '+$id+' :: restore ended in '+(Read-State).Phase+' with '+$left+' owned rule(s)');$fails++;continue}
   Write-Output ('PASS '+$id+' :: readable, restored by 1.1.0');$script:Tests++
  }catch{
   $m=$_.Exception.Message
   if($m -like 'DOH_OWNERSHIP_UNCERTAIN*'){Write-Output ('PASS '+$id+' :: readable, 1.1.0 retains Pending DoH by design');$retained++;$script:Tests++}
   else{Write-Output ('FAIL JC-1(b) 1.1.0 cannot restore '+$id+' :: '+$m);$fails++}
  }
 }
 Write-Output ('CONSUMED '+$checked+' FAILS '+$fails+' RETAINED '+$retained)
 if($fails -ne 0){exit 1}
 return
}

if($Mode -eq 'Cleanup'){
 . (Get-MockHarness $AppPath) -ScratchPath $ScratchPath
 $script:H57Pass=0;$script:H57Fail=0
 function Check-H57([bool]$Cond,[string]$Label){
  if($Cond){$script:H57Pass++;Write-Output ('PASS H57: '+$Label)}else{$script:H57Fail++;Write-Output ('FAIL H57: '+$Label)}
 }
 function New-H57Rule([string]$Name,[string]$Owner,[string]$Namespace,[string]$Server,[string]$NameEncoding='Disable'){
  return [pscustomobject]@{Name=$Name;Namespace=@($Namespace);NameServers=@($Server);DisplayName=('AgDns '+$Owner);Comment=('AgDns:'+$Owner);DirectAccessEnabled=$false;DirectAccessDnsServers=@();DirectAccessProxyName='';DirectAccessProxyType='';DirectAccessQueryIPsecEncryption='';DirectAccessQueryIPsecRequired=$false;DnsSecEnabled=$false;DnsSecQueryIPsecEncryption='';DnsSecQueryIPsecRequired=$false;DnsSecValidationRequired=$false;IPsecCARestriction='';NameEncoding=$NameEncoding}
 }
 function New-H57Journal($Owner,$Phase,$Rules,$Server){
  return [pscustomobject]@{Schema=2;LeaseVersion=1;LeaseManaged=$false;Leases=@();Owner=$Owner;Phase=$Phase;Protocol='DoH';Template=$script:Template;Servers=@($Server);Targets=@('daily-cloudcode-pa.googleapis.com');Rules=@($Rules);Doh=@()}
 }
 $owner='0123456789abcdef0123456789abcdef'
 $other='fedcba9876543210fedcba9876543210'
 $name='{11111111-1111-1111-1111-111111111111}'
 $otherName='{22222222-2222-2222-2222-222222222222}'
 $server='192.0.2.99'
 $ns='daily-cloudcode-pa.googleapis.com'
 $expected=New-H57Rule $name $owner $ns $server
 $intent=[pscustomobject]@{Namespace=$ns;Name=$name;Fingerprint=(Rule-Fingerprint $expected)}
 $restored=New-H57Journal $owner 'Restored' @($intent) $server

 # Absent journal: no fingerprint authority, exact-looking rule retained; restore no-op.
 Reset-Mocks
 $script:FakeRules=@((New-H57Rule $name $owner $ns $server))
 $rAbsent1=@(Remove-StaleAgdnsRules $script:FakeRules $null)
 $rAbsent2=@(Remove-StaleAgdnsRules $script:FakeRules $null)
 $rsAbsent=Restore-State $null
 Check-H57 ($rAbsent1.Count -eq 0 -and $rAbsent2.Count -eq 0 -and $rsAbsent.Code -eq 'ROLLED_BACK' -and $script:Writes -eq 0 -and @($script:FakeRules).Count -eq 1) 'Absent journal retains exact-looking owned rule on first/repeated cleanup and restore, zero writes'

 # Restored journal: marker-only match (same owner markers, no matching journal intent name) retained.
 Reset-Mocks
 $markerOnly=New-H57Rule $name $owner $ns $server
 $markerIntent=[pscustomobject]@{Namespace=$ns;Name=$otherName;Fingerprint=(Rule-Fingerprint $markerOnly)}
 $markerJournal=New-H57Journal $owner 'Restored' @($markerIntent) $server
 $script:FakeRules=@($markerOnly)
 $rMarker1=@(Remove-StaleAgdnsRules $script:FakeRules $markerJournal)
 $rMarker2=@(Remove-StaleAgdnsRules $script:FakeRules $markerJournal)
 Check-H57 ($rMarker1.Count -eq 0 -and $rMarker2.Count -eq 0 -and $script:Writes -eq 0 -and @($script:FakeRules).Count -eq 1) 'Restored journal retains marker-only rule without matching intent on first/repeated cleanup'

 # Restored journal: signature-valid but fingerprint drifted (NameEncoding changed) retained.
 Reset-Mocks
 $drifted=New-H57Rule $name $owner $ns $server ''
 $script:FakeRules=@($drifted)
 $rDrift1=@(Remove-StaleAgdnsRules $script:FakeRules $restored)
 $rDrift2=@(Remove-StaleAgdnsRules $script:FakeRules $restored)
 Check-H57 ((Test-IsAgDnsRuleSignature $drifted) -and $rDrift1.Count -eq 0 -and $rDrift2.Count -eq 0 -and $script:Writes -eq 0 -and @($script:FakeRules).Count -eq 1) 'Restored journal retains signature-valid rule with changed fingerprint on first/repeated cleanup'

 # Restored journal: correct shape/name but wrong ownership markers retained.
 Reset-Mocks
 $wrongOwner=New-H57Rule $name $other $ns $server
 $script:FakeRules=@($wrongOwner)
 $rWrong1=@(Remove-StaleAgdnsRules $script:FakeRules $restored)
 $rWrong2=@(Remove-StaleAgdnsRules $script:FakeRules $restored)
 Check-H57 ((Test-IsAgDnsRuleSignature $wrongOwner) -and $rWrong1.Count -eq 0 -and $rWrong2.Count -eq 0 -and $script:Writes -eq 0 -and @($script:FakeRules).Count -eq 1) 'Restored journal retains rule owned by another owner on first/repeated cleanup'

 # Restored journal: stale candidate matches journal, but live rule fingerprint changed after scan -> retained.
 Reset-Mocks
 $script:FakeRules=@((New-H57Rule $name $owner $ns $server ''))
 $rLive1=@(Remove-StaleAgdnsRules @($expected) $restored)
 $rLive2=@(Remove-StaleAgdnsRules @($expected) $restored)
 Check-H57 ($rLive1.Count -eq 0 -and $rLive2.Count -eq 0 -and $script:Writes -eq 0 -and @($script:FakeRules).Count -eq 1) 'Live fingerprint revalidation retains rule changed after stale snapshot on first/repeated cleanup'

 # Restored journal: exact ownership+fingerprint removed once; repeat with same stale list is a no-op.
 Reset-Mocks
 $script:FakeRules=@((New-H57Rule $name $owner $ns $server))
 $rExact1=@(Remove-StaleAgdnsRules $script:FakeRules $restored)
 $writesAfterExact=$script:Writes
 $rExact2=@(Remove-StaleAgdnsRules @($expected) $restored)
 Check-H57 ($rExact1.Count -eq 1 -and $rExact1[0] -eq $name -and @($script:FakeRules).Count -eq 0 -and $writesAfterExact -eq 1 -and $rExact2.Count -eq 0 -and $script:Writes -eq 1 -and @($script:CacheFlushRuleCounts).Count -eq 1) 'Restored journal exact rule removes once; repeat stale list is no-op with no write/cache flush'

 # Mixed list: exact confirmed removed, drifted and foreign retained; repeat safe; Restored restore no-op.
 Reset-Mocks
 $exactMixed=New-H57Rule $otherName $owner $ns $server
 $mixedIntent=[pscustomobject]@{Namespace=$ns;Name=$otherName;Fingerprint=(Rule-Fingerprint $exactMixed)}
 $mixedJournal=New-H57Journal $owner 'Restored' @($mixedIntent) $server
 $foreign=[pscustomobject]@{Name='{44444444-4444-4444-4444-444444444444}';Namespace=@($ns);NameServers=@('203.0.113.9');DisplayName='Corp';Comment='Corp'}
 $script:FakeRules=@($drifted,$exactMixed,$foreign)
 $mixedList=@($drifted,$exactMixed,$foreign)
 $rMixed1=@(Remove-StaleAgdnsRules $mixedList $mixedJournal)
 $rMixed2=@(Remove-StaleAgdnsRules $mixedList $mixedJournal)
 $rsRestored1=Restore-State $restored
 $rsRestored2=Restore-State $restored
 $namesLeft=@($script:FakeRules | ForEach-Object {[string]$_.Name})
 Check-H57 ($rMixed1.Count -eq 1 -and $rMixed1[0] -eq $otherName -and $rMixed2.Count -eq 0 -and $script:Writes -eq 1 -and $namesLeft.Count -eq 2 -and ($namesLeft -contains $name) -and ($namesLeft -contains '{44444444-4444-4444-4444-444444444444}') -and $rsRestored1.Code -eq 'ROLLED_BACK' -and $rsRestored2.Code -eq 'ROLLED_BACK' -and @($script:FakeRules).Count -eq 2) 'Mixed stale list removes only confirmed exact rule, repeat/restore are safe no-ops and retain doubtful/foreign data'

 Write-Output ('CLEANUP_BOUNDARIES_PASS '+$script:H57Pass)
 if($script:H57Fail -ne 0){exit 1}
 return
}

# Main: Produce with the current engine, Consume with 1.1.0, one process each.
. (Join-Path $here '..\tools\BoundedProcess.ps1')
$scratchFull=[IO.Path]::GetFullPath($ScratchPath)
if(Test-Path -LiteralPath $scratchFull){throw 'SCRATCH_EXISTS: give a fresh -ScratchPath'}
New-Item -ItemType Directory -Path $scratchFull | Out-Null
$snapFile=Join-Path $scratchFull 'snapshots.json'
$self=$PSCommandPath
function Step([string]$mode,[string]$sub){
 $argl='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+$self+'" -Mode '+$mode+' -ScratchPath "'+(Join-Path $scratchFull $sub)+'" -AppPath "'+$AppPath+'" -LegacyPath "'+$LegacyPath+'" -SnapshotFile "'+$snapFile+'"'
 $r=Invoke-BoundedProcess -FilePath (Get-WindowsPowerShellPath) -Arguments $argl -WorkingDirectory $scratchFull -TimeoutMilliseconds 240000 -WindowsPowerShell
 return [pscustomobject]@{Exit=$r.ExitCode;Text=([string]$r.Stdout+[string]$r.Stderr+[string]$r.Error)}
}
$savedJcTripwire=[Environment]::GetEnvironmentVariable('AGDNS_ENGINE_TRIPWIRE','Process')
if(!$savedJcTripwire){
 $jcTwFile=Join-Path $scratchFull 'tripwire.ps1'
 [IO.File]::WriteAllText($jcTwFile,$script:JcGuard,[Text.UTF8Encoding]::new($true))
 $env:AGDNS_ENGINE_TRIPWIRE=$jcTwFile
}
try{
 $p=Step 'Produce' 'produce';$p.Text
 if($p.Exit -ne 0 -or $p.Text -notmatch 'PRODUCED (\d+)'){'FAIL producer did not finish';exit 1}
 $c=Step 'Consume' 'consume';$c.Text
 $b=Step 'Cleanup' 'cleanup';$b.Text
}finally{
 [Environment]::SetEnvironmentVariable('AGDNS_ENGINE_TRIPWIRE',$savedJcTripwire,'Process')
}
$m=[regex]::Match($c.Text,'CONSUMED (\d+) FAILS (\d+)')
$passed=@([regex]::Matches($c.Text,'(?m)^PASS ')).Count
if($c.Exit -ne 0 -or !$m.Success -or [int]$m.Groups[2].Value -ne 0 -or [int]$m.Groups[1].Value -lt 1){'FAIL JC-1';exit 1}
$bMatch=[regex]::Match($b.Text,'CLEANUP_BOUNDARIES_PASS (\d+)')
$bFails=@([regex]::Matches($b.Text,'(?m)^FAIL ')).Count
if($b.Exit -ne 0 -or !$bMatch.Success -or $bFails -ne 0 -or [int]$bMatch.Groups[1].Value -lt 1){'FAIL H57 cleanup boundaries';exit 1}
$passed+=[int]$bMatch.Groups[1].Value
'JOURNAL_COMPAT_PASS '+$passed
