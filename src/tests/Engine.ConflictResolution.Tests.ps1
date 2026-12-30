param([Parameter(Mandatory=$true)][string]$ScratchPath,[string]$AppPath='')
$ErrorActionPreference='Stop'
# F01/G01 direct-entrypoint isolation guard: refuse elevation, pin module path, pre-import only safe built-in
# modules, disable autoloading, verify forbidden modules are absent, install global tripwires, and verify
# command provenance before/after Engine.ps1 load, discovery, and writes.
if(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
 [Console]::Error.WriteLine('ISOLATION_FAIL: Engine.ConflictResolution.Tests.ps1 must not run elevated (Administrator)')
 throw 'ISOLATION_FAIL: Engine.ConflictResolution.Tests.ps1 must not run elevated (Administrator)'
}
if($PSVersionTable.PSEdition -ne 'Core'){
 $env:PSModulePath=[IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell\v1.0\Modules')
}
Microsoft.PowerShell.Core\Import-Module -Name @('Microsoft.PowerShell.Management','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security') -ErrorAction Stop
$global:PSModuleAutoLoadingPreference='None'
$PSModuleAutoLoadingPreference='None'
$script:AgDnsForbiddenModules=@('NetSecurity','DnsClient','ScheduledTasks','NetAdapter','NetTCPIP','NetConnection','DnsServer')
$script:AgDnsForbiddenPathRx='(?i)\\(?:NetSecurity|DnsClient|ScheduledTasks|NetAdapter|NetTCPIP|NetConnection|DnsServer)\\'
$script:AgDnsSystemModulesPathRx='(?i)\\(?:WindowsPowerShell\\v\d+\.\d+|PowerShell\\\d+)\\Modules\\'
$script:AgDnsTripwireCommands=@(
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
$script:AgDnsRequiredMocks=@(
 'Get-DnsClientNrptRule','Get-DnsClientNrptPolicy','Add-DnsClientNrptRule','Set-DnsClientNrptRule','Remove-DnsClientNrptRule',
 'Get-DnsClientDohServerAddress','Add-DnsClientDohServerAddress','Set-DnsClientDohServerAddress','Remove-DnsClientDohServerAddress',
 'Get-DnsClientServerAddress',
 'Get-NetFirewallProfile','Get-NetFirewallRule','Get-NetFirewallApplicationFilter','Get-NetFirewallPortFilter',
 'Get-NetFirewallSecurityFilter','Get-NetFirewallServiceFilter','Get-NetFirewallAddressFilter',
 'New-NetFirewallRule','Disable-NetFirewallRule','Enable-NetFirewallRule','Remove-NetFirewallRule',
 'Get-NetAdapter','Clear-DnsResolverCache'
)
function Assert-AgDnsNoForbiddenModules([string]$Phase){
 foreach($fm in @(Microsoft.PowerShell.Core\Get-Module -ErrorAction SilentlyContinue | Where-Object {
  $_.Name -in $script:AgDnsForbiddenModules -or $_.Path -match $script:AgDnsForbiddenPathRx
 })){
  $msg='ISOLATION_FAIL ['+$Phase+']: forbidden module loaded: '+$fm.Name+' ('+$fm.Path+')'
  [Console]::Error.WriteLine($msg)
  throw $msg
 }
}
function Assert-AgDnsIsolationState([string]$Phase,[bool]$RequireMocks=$false){
 if($global:PSModuleAutoLoadingPreference -ne 'None' -or $PSModuleAutoLoadingPreference -ne 'None'){
  $msg='ISOLATION_FAIL ['+$Phase+']: PSModuleAutoLoadingPreference is not None'
  [Console]::Error.WriteLine($msg)
  throw $msg
 }
 Assert-AgDnsNoForbiddenModules $Phase
 $toCheck=@($script:AgDnsTripwireCommands)+@('Get-NetAdapter')
 foreach($n in $toCheck){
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
      ($cSbFile -and $cSbFile -match $script:AgDnsSystemModulesPathRx)){
    $msg='ISOLATION_FAIL ['+$Phase+']: unsafe command origin for '+$n+' (type='+$cand.CommandType+' mod='+$cMod+' src='+$cSrc+' file='+$cSbFile+')'
    [Console]::Error.WriteLine($msg)
    throw $msg
   }
  }
  if($RequireMocks -and ($n -in $script:AgDnsRequiredMocks)){
   $sbFile=[string]$win.ScriptBlock.File
   $sbText=[string]$win.ScriptBlock.ToString()
   if(($sbFile -and $sbFile -match '(?i)\\Engine\.ps1$') -or ($sbText -match '\bTRIPWIRE\b')){
    $msg='ISOLATION_FAIL ['+$Phase+']: required suite mock missing or overridden by tripwire/Engine.ps1 for '+$n
    [Console]::Error.WriteLine($msg)
    throw $msg
   }
  }
 }
}
Assert-AgDnsNoForbiddenModules 'pre-init'
foreach($n in $script:AgDnsTripwireCommands){
 if($null -eq (Microsoft.PowerShell.Core\Get-Command -Name $n -ErrorAction SilentlyContinue)){
  Set-Item -Path ('function:global:'+$n) -Value ([scriptblock]::Create("[Console]::Error.WriteLine('TRIPWIRE $n reached the host: the suite did not mock it'); throw 'TRIPWIRE $n reached the host: the suite did not mock it'"))
 }
}
if($null -eq (Microsoft.PowerShell.Core\Get-Command -Name 'Get-NetAdapter' -ErrorAction SilentlyContinue)){
 Set-Item -Path 'function:global:Get-NetAdapter' -Value ([scriptblock]::Create('[CmdletBinding()] param(); return @()'))
}
Assert-AgDnsIsolationState -Phase 'pre-engine' -RequireMocks:$false

. (Join-Path $PSScriptRoot '..\tools\BoundedProcess.ps1')
$srcRoot=if($AppPath){$AppPath}else{(Resolve-Path (Join-Path $PSScriptRoot '..\app')).Path}
$engine=Join-Path $srcRoot 'Engine.ps1'

New-Item -ItemType Directory -Path $ScratchPath -Force | Out-Null
$script:Root=Join-Path $ScratchPath 'state'
$script:HostsFixture=Join-Path $ScratchPath 'hosts'
[IO.File]::WriteAllText($script:HostsFixture,"127.0.0.1 localhost`r`n::1 localhost`r`n",[Text.UTF8Encoding]::new($false))

. $engine -LibraryOnly -Servers @('94.140.14.14','94.140.15.15') -Template 'https://dns.adguard-dns.com/dns-query' -ProfileName 'AdGuard'
Assert-AgDnsIsolationState -Phase 'post-engine' -RequireMocks:$false
$script:Root=Join-Path $ScratchPath 'state'
$script:StatePath=Join-Path $script:Root 'state.json'
$script:ConflictBackupPath=Join-Path $script:Root 'conflict-backup.json'
$script:MachineZapretBackupPath=Join-Path $script:Root 'zapret-backup.json'
$script:TestHostsPath=$script:HostsFixture

$script:FakeRules=@()
$script:FakeEffective=@()
$script:FakeDoh=@()
$script:FakeFwProfiles=@()
$script:FakeFwRules=@()
$script:FwRuleQueryCalls=0
$script:FakeNet=$null
$script:SysAnswers=@{}
$script:NetCalls=0
$script:CacheFlushes=0
$script:NextGuid=1

function Test-Admin { return $true }
function Initialize-StateDirectory { [IO.Directory]::CreateDirectory($script:Root) | Out-Null }
function Protect-ConflictBackupFile([string]$Path) {}
# Never let DnsClient module discovery auto-import live cmdlets over the mocks.
function Test-NrptCmdletsAvailable {return $true}
function Test-DohCmdletsAvailable {return $true}
function Assert-Capabilities($Encrypted) {}
function Get-Rules { return @($script:FakeRules) }
function Get-Doh { return @($script:FakeDoh) }
function Get-DnsClientNrptRule { [CmdletBinding()] param() return @($script:FakeRules) }
function Get-DnsClientNrptPolicy { [CmdletBinding()] param([switch]$Effective) return @($script:FakeEffective) }
function Get-DnsClientDohServerAddress { [CmdletBinding()] param() return @($script:FakeDoh) }
function Get-DnsClientServerAddress { [CmdletBinding()] param() return @() }
function Add-DnsClientNrptRule {
 [CmdletBinding()] param($Namespace,$NameServers,$DisplayName,$Comment,$NameEncoding,$DAProxyType,$DAIPsecEncryptionType,$DnsSecIPsecEncryptionType,$DAEnable,$DAIPsecRequired,$DnsSecEnable,$DnsSecValidationRequired,$DnsSecIPsecRequired,[switch]$PassThru,[Parameter(ValueFromRemainingArguments=$true)]$Rest)
 $id=('{00000000-0000-0000-0000-'+'{0:d12}' -f $script:NextGuid)+'}'
 $script:NextGuid++
 $r=[pscustomobject]@{Name=$id;Namespace=@($Namespace);NameServers=@($NameServers);DisplayName=$DisplayName;Comment=$Comment;DirectAccessEnabled=$false;DirectAccessProxyType='';DnsSecEnabled=$false;DnsSecValidationRequired=$false;NameEncoding=if($NameEncoding){$NameEncoding}else{'Disable'}}
 $script:FakeRules+= $r
 return $r
}
function Set-DnsClientNrptRule {
 [CmdletBinding()] param($Name,$Namespace,$NameServers,$DisplayName,$Comment)
 foreach($r in @($script:FakeRules)){
  if($r.Name -eq $Name){
   if($PSBoundParameters.ContainsKey('Namespace')){$r.Namespace=@($Namespace)}
   if($PSBoundParameters.ContainsKey('NameServers')){$r.NameServers=@($NameServers)}
  }
 }
}
function Remove-DnsClientNrptRule {
 [CmdletBinding()] param($Name,[switch]$Force)
 $script:FakeRules=@($script:FakeRules | Where-Object {$_.Name -ne $Name})
}
function Add-DnsClientDohServerAddress {
 [CmdletBinding()] param($ServerAddress,$DohTemplate,[bool]$AllowFallbackToUdp,[bool]$AutoUpgrade)
 $script:FakeDoh=@($script:FakeDoh | Where-Object {$_.ServerAddress -ne $ServerAddress})
 $script:FakeDoh+= [pscustomobject]@{ServerAddress=$ServerAddress;DohTemplate=$DohTemplate;AllowFallbackToUdp=$AllowFallbackToUdp;AutoUpgrade=$AutoUpgrade}
}
function Set-DnsClientDohServerAddress {
 [CmdletBinding()] param($ServerAddress,$DohTemplate,[bool]$AllowFallbackToUdp,[bool]$AutoUpgrade)
 $found=$false
 foreach($d in @($script:FakeDoh)){
  if($d.ServerAddress -eq $ServerAddress){
   if($PSBoundParameters.ContainsKey('DohTemplate')){$d.DohTemplate=$DohTemplate}
   if($PSBoundParameters.ContainsKey('AllowFallbackToUdp')){$d.AllowFallbackToUdp=$AllowFallbackToUdp}
   if($PSBoundParameters.ContainsKey('AutoUpgrade')){$d.AutoUpgrade=$AutoUpgrade}
   $found=$true
  }
 }
 if(!$found){throw ('DoH server not found: '+$ServerAddress)}
}
function Remove-DnsClientDohServerAddress {
 [CmdletBinding()] param($ServerAddress)
 $script:FakeDoh=@($script:FakeDoh | Where-Object {$_.ServerAddress -ne $ServerAddress})
}
function Clear-DnsResolverCache { $script:CacheFlushes++; return $true }
function Invoke-ScheduledTaskTool { [CmdletBinding()] param([string[]]$Arguments) [Console]::Error.WriteLine('TRIPWIRE Invoke-ScheduledTaskTool reached the host'); throw 'TRIPWIRE Invoke-ScheduledTaskTool reached the host' }
function Get-LegacyAutostartTask { [CmdletBinding()] param() [Console]::Error.WriteLine('TRIPWIRE Get-LegacyAutostartTask reached the host'); throw 'TRIPWIRE Get-LegacyAutostartTask reached the host' }
function Get-NetAdapter { [CmdletBinding()] param() return @() }
function Get-Effective {
 $eff=@()
 foreach($r in @($script:FakeRules)){$eff+=[pscustomobject]@{Namespace=$r.Namespace;NameServers=$r.NameServers}}
 foreach($e in @($script:FakeEffective)){$eff+=$e}
 return @($eff)
}
function Test-HasAnyAgdnsFirewallRegistryRule {
 return (@($script:FakeFwRules | Where-Object {$_.Name -like '*AGDNS-Compat-*' -or $_.Group -eq 'AGDNS'}).Count -gt 0)
}
function Get-NetFirewallProfile { [CmdletBinding()] param() return @($script:FakeFwProfiles) }
function Get-NetFirewallRule {
 [CmdletBinding()] param($Name,$Direction,$Enabled,$Action,$Group)
 $script:FwRuleQueryCalls++
 return @($script:FakeFwRules | Where-Object {
  (!$Name -or $_.Name -eq $Name) -and
  (!$Direction -or $_.Direction -eq $Direction) -and
  (!$Enabled -or [string]$_.Enabled -eq [string]$Enabled) -and
  (!$Action -or $_.Action -eq $Action) -and
  (!$Group -or $_.Group -eq $Group)
 })
}
function Get-NetFirewallApplicationFilter { [CmdletBinding()] param($AssociatedNetFirewallRule) return [pscustomobject]@{Program=$AssociatedNetFirewallRule.Program} }
function Get-NetFirewallPortFilter { [CmdletBinding()] param($AssociatedNetFirewallRule) return [pscustomobject]@{Protocol=$AssociatedNetFirewallRule.Protocol;RemotePort=$AssociatedNetFirewallRule.RemotePort} }
function Get-NetFirewallSecurityFilter { [CmdletBinding()] param($AssociatedNetFirewallRule) if($AssociatedNetFirewallRule -and $AssociatedNetFirewallRule.PSObject.Properties['LocalUser']){return [pscustomobject]@{LocalUser=$AssociatedNetFirewallRule.LocalUser}}; return [pscustomobject]@{LocalUser='Any'} }
function Get-NetFirewallServiceFilter { [CmdletBinding()] param($AssociatedNetFirewallRule) if($AssociatedNetFirewallRule -and $AssociatedNetFirewallRule.PSObject.Properties['Service']){return [pscustomobject]@{Service=$AssociatedNetFirewallRule.Service}}; return [pscustomobject]@{Service=''} }
function Get-NetFirewallAddressFilter { [CmdletBinding()] param($AssociatedNetFirewallRule) if($AssociatedNetFirewallRule -and $AssociatedNetFirewallRule.PSObject.Properties['RemoteAddress']){return [pscustomobject]@{RemoteAddress=$AssociatedNetFirewallRule.RemoteAddress}}; return [pscustomobject]@{RemoteAddress='Any'} }
function New-NetFirewallRule {
 [CmdletBinding()] param($Name,$DisplayName,$Group,$Direction,$Action,$Enabled,$Profile,$Protocol,$Program,$RemoteAddress,$RemotePort,$Service)
 Assert-AgDnsNoForbiddenModules 'New-NetFirewallRule'
 $script:FakeFwRules=@($script:FakeFwRules | Where-Object {$_.Name -ne $Name})
 $script:FakeFwRules+= [pscustomobject]@{Name=$Name;DisplayName=$DisplayName;Group=$Group;Direction=$Direction;Action=$Action;Enabled=$Enabled;Program=$Program;Protocol=$Protocol;RemotePort=$RemotePort;Service=$Service}
}
function Set-NetFirewallRule { [CmdletBinding()] param([Parameter(ValueFromRemainingArguments=$true)]$Rest) [Console]::Error.WriteLine('TRIPWIRE Set-NetFirewallRule reached the host'); throw 'TRIPWIRE Set-NetFirewallRule reached the host' }
function Disable-NetFirewallRule { [CmdletBinding()] param($Name) Assert-AgDnsNoForbiddenModules 'Disable-NetFirewallRule'; foreach($r in @($script:FakeFwRules)){if($r.Name -eq $Name){$r.Enabled='False'}} }
function Enable-NetFirewallRule { [CmdletBinding()] param($Name) Assert-AgDnsNoForbiddenModules 'Enable-NetFirewallRule'; foreach($r in @($script:FakeFwRules)){if($r.Name -eq $Name){$r.Enabled='True'}} }
function Remove-NetFirewallRule { [CmdletBinding()] param($Name) Assert-AgDnsNoForbiddenModules 'Remove-NetFirewallRule'; $script:FakeFwRules=@($script:FakeFwRules | Where-Object {$_.Name -ne $Name}) }
function Get-Network([bool]$IncludePlain=$false) {
 $script:NetCalls++
 if($script:FakeNet -is [scriptblock]){return (& $script:FakeNet $script:NetCalls $IncludePlain)}
 return $script:FakeNet
}
function Get-SystemAnswers([string]$Domain,[string]$Type='A') {
    if ($Type -eq 'AAAA') { return @() }
 if($script:SysAnswers.ContainsKey($Domain)){return @($script:SysAnswers[$Domain])}
 return @()
}

$script:Pass=0
function Check([bool]$Cond,[string]$Msg){if(!$Cond){throw ('FAIL '+$Msg)};$script:Pass++;Write-Output ('PASS '+$Msg)}

function Reset-All {
 if(Test-Path -LiteralPath $script:Root){Remove-Item -LiteralPath $script:Root -Recurse -Force}
 [IO.File]::WriteAllText($script:HostsFixture,"127.0.0.1 localhost`r`n::1 localhost`r`n",[Text.UTF8Encoding]::new($false))
 $script:FakeRules=@();$script:FakeEffective=@();$script:FakeDoh=@()
 $script:FakeFwProfiles=@();$script:FakeFwRules=@();$script:FwRuleQueryCalls=0
 $script:NetCalls=0;$script:CacheFlushes=0;$script:SysAnswers=@{}
 $script:Targets=@('daily-cloudcode-pa.googleapis.com','cloudcode-pa.googleapis.com')
 $script:Servers=@('94.140.14.14','94.140.15.15')
 $script:Template='https://dns.adguard-dns.com/dns-query'
 $script:FakeNet=[pscustomobject]@{
  Candidates=@(
   [pscustomobject]@{Server='94.140.14.14';Template=[string]$script:Template;DohValidated=$true;PlainValidated=$false;Validated=$true;TargetAnswers=[pscustomobject]@{'daily-cloudcode-pa.googleapis.com'=@('142.250.1.10');'cloudcode-pa.googleapis.com'=@('142.250.1.11')};TargetValidatedAddresses=[pscustomobject]@{'daily-cloudcode-pa.googleapis.com'=@('142.250.1.10');'cloudcode-pa.googleapis.com'=@('142.250.1.11')}},
   [pscustomobject]@{Server='94.140.15.15';Template=[string]$script:Template;DohValidated=$true;PlainValidated=$false;Validated=$true;TargetAnswers=[pscustomobject]@{'daily-cloudcode-pa.googleapis.com'=@('142.250.1.10');'cloudcode-pa.googleapis.com'=@('142.250.1.11')};TargetValidatedAddresses=[pscustomobject]@{'daily-cloudcode-pa.googleapis.com'=@('142.250.1.10');'cloudcode-pa.googleapis.com'=@('142.250.1.11')}}
  )
 }
 $script:SysAnswers=@{'daily-cloudcode-pa.googleapis.com'=@('142.250.1.10');'cloudcode-pa.googleapis.com'=@('142.250.1.11')}
}

# Verify all mocks are installed with clean local origin before AND after discovery, before any test runs.
Assert-AgDnsIsolationState -Phase 'post-mocks' -RequireMocks:$true
Assert-AgDnsIsolationState -Phase 'pre-discovery' -RequireMocks:$true
$secFilterCmd=Microsoft.PowerShell.Core\Get-Command -Name 'Get-NetFirewallSecurityFilter' -ErrorAction SilentlyContinue
if($null -eq $secFilterCmd -or $secFilterCmd.CommandType -ne 'Function' -or -not [string]::IsNullOrEmpty($secFilterCmd.ModuleName) -or -not [string]::IsNullOrEmpty($secFilterCmd.Source) -or $null -ne $secFilterCmd.Module){
 $msg='ISOLATION_FAIL [discovery]: Get-NetFirewallSecurityFilter did not resolve to local mock function'
 [Console]::Error.WriteLine($msg)
 throw $msg
}
Assert-AgDnsIsolationState -Phase 'post-discovery' -RequireMocks:$true

# 1. False-positive fix: Same-NamespaceSet handles trailing dot + case
Reset-All
Check (Same-NamespaceSet @('DAILY-CLOUDCODE-PA.GOOGLEAPIS.COM.') @('daily-cloudcode-pa.googleapis.com')) 'Same-NamespaceSet ignores case and trailing dot'

# 2. False-positive fix: DoH SNI IP rotation succeeds on re-query while bogus 127.0.0.53 refuses
Reset-All
$rotatedCalls=0
$script:FakeNet={
 param($n,$p)
 $ip=if($n -eq 1){'142.250.1.10'}else{'172.217.5.10'}
 [pscustomobject]@{Candidates=@([pscustomobject]@{Server='94.140.14.14';Template=[string]$script:Template;DohValidated=$true;Validated=$true;TargetAnswers=[pscustomobject]@{'daily-cloudcode-pa.googleapis.com'=@($ip);'cloudcode-pa.googleapis.com'=@($ip)};TargetValidatedAddresses=[pscustomobject]@{'daily-cloudcode-pa.googleapis.com'=@($ip);'cloudcode-pa.googleapis.com'=@($ip)}})}
}
$firstNet=Get-Network $false
$rotAnswers=@([pscustomobject]@{Host='daily-cloudcode-pa.googleapis.com';A=@('172.217.5.10')})
$badRot=Get-FailedSystemHosts $rotAnswers $firstNet @('94.140.14.14') $false
Check (@($badRot).Count -eq 0 -and $script:NetCalls -eq 2) 'DoH IP rotation between preflight and Windows check passes after one provider re-query'

$bogusAnswers=@([pscustomobject]@{Host='daily-cloudcode-pa.googleapis.com';A=@('127.0.0.53')})
$badBogus=Get-FailedSystemHosts $bogusAnswers $firstNet @('94.140.14.14') $false
Check (@($badBogus).Count -eq 1 -and $script:NetCalls -eq 2) 'Bogus loopback answer fails without bypass re-query'

# 3. AG Unlocker multi-namespace NRPT strip & single-namespace backup + automatic disconnect rollback
Reset-All
$script:FakeRules=@(
 [pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000001}';Namespace=@('daily-cloudcode-pa.googleapis.com','keep-unrelated.example.com');NameServers='127.0.0.53,83.220.169.155';DisplayName='AG Unlocker Multi';Comment='AG_UNLOCKER_NRPT_V2'},
 [pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000002}';Namespace=@('cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='AG Unlocker Single';Comment='AG_UNLOCKER_NRPT_V2'}
)
$st0=Get-Status
Check ($st0.State -eq 'Conflict' -and $st0.Conflicts[0].Source -eq 'AgUnlockerMarker') 'AG_UNLOCKER_NRPT_V2 detected with AgUnlockerMarker source'
$script:ResolveNrpt=$true;$script:ResolveStale=$true;$script:ResolveHosts=$false;$script:ResolveDoh=$false;$script:ResolveFirewall=$false;$script:AltHosts=$false;$script:PermanentCleanup=$false
$res=Invoke-ResolveConflicts
$script:ResolveNrpt=$false
Check ($res.Code -eq 'CONFLICT_RESOLVED' -and $res.ResolvedNrpt.Count -eq 2 -and $res.HasConflictBackup) 'AG Unlocker rules resolved with backup saved'
$kept=@($script:FakeRules | Where-Object {$_.Name -eq '{aaaaaaaa-0000-0000-0000-000000000001}'})
Check ($kept.Count -eq 1 -and (@($kept[0].Namespace) -join ',') -eq 'keep-unrelated.example.com') 'multi-namespace foreign rule stripped only overlapping namespace'
Check ((@($script:FakeRules | Where-Object {$_.Name -eq '{aaaaaaaa-0000-0000-0000-000000000002}'})).Count -eq 0) 'single-namespace foreign rule removed cleanly'
$enRes=Enable-State $true $false
Check ($enRes.Active -and $enRes.State -eq 'DNS active') 'bridge connects cleanly after NRPT conflict resolution'
$restRes=Invoke-Restore
Check ($restRes.Code -eq 'ROLLED_BACK' -and ($restRes.ConflictRollback.RestoredNrpt -eq 2)) 'disconnect restores AGDNS bridge AND automatically rolls back foreign NRPT rules'
$restoredMulti=@($script:FakeRules | Where-Object {$_.Name -eq '{aaaaaaaa-0000-0000-0000-000000000001}'})
Check ($restoredMulti.Count -eq 1 -and 'daily-cloudcode-pa.googleapis.com' -in @($restoredMulti[0].Namespace) -and 'keep-unrelated.example.com' -in @($restoredMulti[0].Namespace)) 'multi-namespace foreign rule restored verbatim'
Check ((@($script:FakeRules | Where-Object {$_.Comment -eq 'AG_UNLOCKER_NRPT_V2'})).Count -eq 2 -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'all foreign rules back and conflict-backup.json cleaned'

# 4. PermanentCleanup keeps leftover deleted on Disconnect AND retains backup for explicit rollback (AG-P0-03)
Reset-All
$script:FakeRules=@([pscustomobject]@{Name='{bbbbbbbb-0000-0000-0000-000000000001}';Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='Leftover';Comment='AG_UNLOCKER_NRPT'})
$script:ResolveNrpt=$true;$script:PermanentCleanup=$true
$permRes=Invoke-ResolveConflicts
$script:ResolveNrpt=$false;$script:PermanentCleanup=$false
Enable-State $true $false | Out-Null
$permRest=Invoke-Restore
$permCb=Read-ConflictBackup
Check ($script:FakeRules.Count -eq 0 -and (Test-Path -LiteralPath $script:ConflictBackupPath) -and @($permCb.NrptRules).Count -eq 1) 'PermanentCleanup keeps leftover deleted on Disconnect and retains backup for explicit rollback'
$permExplicit=Invoke-RollbackConflicts
Check ($permExplicit.RestoredNrpt -eq 1 -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'Explicit rollback still restores PermanentCleanup entry and cleans backup'

# 5. Hosts conflict cleaning & exact rollback preserving unrelated entries
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,"127.0.0.1 localhost`r`n# AG_UNLOCKER_HOSTS_BEGIN`r`n83.220.169.155 cloudcode-pa.googleapis.com`r`n# AG_UNLOCKER_HOSTS_END`r`n127.0.0.1 keep-me.local`r`n",[Text.UTF8Encoding]::new($false))
Check ((Get-Status).Code -eq 'HOSTS_CONFLICT') 'AG Unlocker hosts block triggers HOSTS_CONFLICT'
$script:ResolveHosts=$true
$hRes=Invoke-ResolveConflicts
$script:ResolveHosts=$false
$hContent=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
Check ($hContent -notmatch 'AG_UNLOCKER_HOSTS' -and $hContent -match 'keep-me\.local') 'hosts cleanup removes marker block and preserves unrelated hosts'
$rbHosts=Invoke-RollbackConflicts
$hRestored=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
Check ($rbHosts.RestoredHosts -eq 3 -and $hRestored -match '83\.220\.169\.155 cloudcode-pa\.googleapis\.com' -and $hRestored -match 'keep-me\.local') 'rollback restores backed-up hosts lines verbatim'

# 6. DoH conflict replacement, third-party drift protection & rollback
Reset-All
$script:FakeDoh=@([pscustomobject]@{ServerAddress='94.140.14.14';DohTemplate='https://other.invalid/dns-query';AllowFallbackToUdp=$true;AutoUpgrade=$false})
$script:ResolveDoh=$true
$dohRes=Invoke-ResolveConflicts
$script:ResolveDoh=$false
$curDoh=@($script:FakeDoh | Where-Object {$_.ServerAddress -eq '94.140.14.14'})[0]
Check ($curDoh.DohTemplate -eq 'https://dns.adguard-dns.com/dns-query' -and $curDoh.AutoUpgrade -and !$curDoh.AllowFallbackToUdp) 'ResolveDoh upgrades conflicting DoH template securely'
$null=Invoke-RollbackConflicts
$oldDoh=@($script:FakeDoh | Where-Object {$_.ServerAddress -eq '94.140.14.14'})[0]
Check ($oldDoh.DohTemplate -eq 'https://other.invalid/dns-query' -and $oldDoh.AllowFallbackToUdp -and !$oldDoh.AutoUpgrade) 'Rollback restores exact prior DoH registration'

# 6b. DoH rollback refuses to overwrite independent third-party edit and retains backup
Reset-All
$script:FakeDoh=@([pscustomobject]@{ServerAddress='94.140.14.14';DohTemplate='https://other.invalid/dns-query';AllowFallbackToUdp=$true;AutoUpgrade=$false})
$script:ResolveDoh=$true;$null=Invoke-ResolveConflicts;$script:ResolveDoh=$false
$script:FakeDoh[0].DohTemplate='https://third-party.example/dns-query'
$dohDriftErr=''
try{ $null=Invoke-RollbackConflicts }catch{ $dohDriftErr=$_.Exception.Message }
Check ($dohDriftErr -match 'DOH_CHANGED_INDEPENDENTLY' -and $script:FakeDoh[0].DohTemplate -eq 'https://third-party.example/dns-query' -and (Test-Path -LiteralPath $script:ConflictBackupPath)) 'Rollback refuses to overwrite independently edited DoH registration and keeps backup'

# 6c. Re-resolving owned DoH (e.g. shared-IP profile switch) updates AppliedTemplate while keeping original backup
Reset-All
$script:FakeDoh=@([pscustomobject]@{ServerAddress='94.140.14.14';DohTemplate='https://other.invalid/dns-query';AllowFallbackToUdp=$true;AutoUpgrade=$false})
$script:ResolveDoh=$true;$null=Invoke-ResolveConflicts
$script:Template='https://family.adguard-dns.com/dns-query'
$null=Invoke-ResolveConflicts;$script:ResolveDoh=$false
Check ($script:FakeDoh[0].DohTemplate -eq 'https://family.adguard-dns.com/dns-query') 'Re-resolving owned DoH updates template without losing original backup'
$null=Invoke-RollbackConflicts
Check ($script:FakeDoh[0].DohTemplate -eq 'https://other.invalid/dns-query' -and $script:FakeDoh[0].AllowFallbackToUdp -and !$script:FakeDoh[0].AutoUpgrade -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'Rollback after DoH re-resolve restores original third-party registration'

# 6d. PartialStrip NRPT rollback refuses when stripped rule was edited independently
Reset-All
$script:FakeRules=@([pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000009}';Namespace=@('daily-cloudcode-pa.googleapis.com','keep-unrelated.example.com');NameServers='127.0.0.53';DisplayName='Multi';Comment='AG_UNLOCKER_NRPT_V2'})
$script:ResolveNrpt=$true;$null=Invoke-ResolveConflicts;$script:ResolveNrpt=$false
$script:FakeRules[0].Namespace=@('edited-by-admin.example.com')
$nrptDriftErr=''
try{ $null=Invoke-RollbackConflicts }catch{ $nrptDriftErr=$_.Exception.Message }
Check ($nrptDriftErr -match 'NRPT_CONFLICT' -and (@($script:FakeRules[0].Namespace) -join ',') -eq 'edited-by-admin.example.com' -and (Test-Path -LiteralPath $script:ConflictBackupPath)) 'PartialStrip rollback refuses to overwrite independently edited foreign NRPT rule'

# G04 regression (LAB_HOSTS): mixed line preserves unrelated host, IP, comment, exact BOM/CRLF/duplicates/order on rollback, and refuses unpaired markers
Reset-All
$mixedRaw="127.0.0.1 localhost`r`n192.0.2.1 daily-cloudcode-pa.googleapis.com unrelated.local # comment`r`n127.0.0.1 other.local`r`n127.0.0.1 other.local`r`n"
$mixedBytes=[Text.UTF8Encoding]::new($false).GetBytes($mixedRaw)
[IO.File]::WriteAllBytes($script:HostsFixture,$mixedBytes)
$origHostsSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
$script:ResolveHosts=$true;$null=Invoke-ResolveConflicts;$script:ResolveHosts=$false
$midHosts=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
Check ($midHosts -match '192\.0\.2\.1 unrelated\.local # comment' -and $midHosts -notmatch 'daily-cloudcode-pa\.googleapis\.com') 'G04 (LAB_HOSTS): mixed hosts line removes only target domain and keeps IP, unrelated host, and comment'
$null=Invoke-RollbackConflicts
$afterHostsSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
Check ($afterHostsSha -eq $origHostsSha) 'G04 (LAB_HOSTS): rollback restores exact byte-for-byte hosts SHA (order, duplicates, CRLF, trailing newline)'

# G04: unpaired marker block fails closed without modifying hosts
Reset-All
$unpairedRaw="127.0.0.1 localhost`r`n# AG_UNLOCKER_HOSTS_BEGIN`r`n192.0.2.1 daily-cloudcode-pa.googleapis.com`r`n127.0.0.1 keep.local`r`n"
[IO.File]::WriteAllText($script:HostsFixture,$unpairedRaw,[Text.UTF8Encoding]::new($false))
$unpairedErr=''
$script:ResolveHosts=$true
try{ $null=Invoke-ResolveConflicts }catch{ $unpairedErr=$_.Exception.Message }
$script:ResolveHosts=$false
Check ($unpairedErr -match 'HOSTS_CONFLICT' -and [IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false)) -eq $unpairedRaw) 'G04: ambiguous unpaired AG_UNLOCKER_HOSTS marker fails closed without editing hosts'

# G05 regression (LAB_DOH): path case drift refused; host case normalization accepted
Reset-All
$script:FakeDoh=@([pscustomobject]@{ServerAddress='94.140.14.14';DohTemplate='https://other.invalid/dns-query';AllowFallbackToUdp=$true;AutoUpgrade=$false})
$script:ResolveDoh=$true;$null=Invoke-ResolveConflicts;$script:ResolveDoh=$false
$script:FakeDoh[0].DohTemplate='https://dns.adguard-dns.com/DNS-query'
$dohCaseErr=''
try{ $null=Invoke-RollbackConflicts }catch{ $dohCaseErr=$_.Exception.Message }
Check ($dohCaseErr -match 'DOH_CHANGED_INDEPENDENTLY' -and $script:FakeDoh[0].DohTemplate -ceq 'https://dns.adguard-dns.com/DNS-query' -and (Test-Path -LiteralPath $script:ConflictBackupPath)) 'G05 (LAB_DOH): DoH path case drift is detected and backup is retained'
$script:FakeDoh[0].DohTemplate='HTTPS://DNS.ADGUARD-DNS.COM:443/dns-query'
$null=Invoke-RollbackConflicts
Check ($script:FakeDoh[0].DohTemplate -ceq 'https://other.invalid/dns-query' -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'G05 (LAB_DOH): scheme/host case and default :443 normalize identically on rollback'

# G05 regression (LAB_NRPT): NameServers drift on PartialStrip rule refused; backup missing AppliedPostRule refused
Reset-All
$script:FakeRules=@([pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000010}';Namespace=@('daily-cloudcode-pa.googleapis.com','keep-unrelated.example.com');NameServers='127.0.0.53';DisplayName='Multi2';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$false})
$script:ResolveNrpt=$true;$null=Invoke-ResolveConflicts;$script:ResolveNrpt=$false
$script:FakeRules[0].NameServers='192.0.2.5'
$nrptNsErr=''
try{ $null=Invoke-RollbackConflicts }catch{ $nrptNsErr=$_.Exception.Message }
Check ($nrptNsErr -match 'NRPT_CONFLICT' -and (@($script:FakeRules[0].Namespace) -join ',') -eq 'keep-unrelated.example.com' -and $script:FakeRules[0].NameServers -eq '192.0.2.5' -and (Test-Path -LiteralPath $script:ConflictBackupPath)) 'G05 (LAB_NRPT): NameServers drift on PartialStrip refuses rollback and retains rule and backup'
$script:FakeRules[0].NameServers='127.0.0.53'
$script:FakeRules[0].DnsSecEnabled=$true
$nrptFlagErr=''
try{ $null=Invoke-RollbackConflicts }catch{ $nrptFlagErr=$_.Exception.Message }
Check ($nrptFlagErr -match 'NRPT_CONFLICT' -and $script:FakeRules[0].DnsSecEnabled -eq $true -and (Test-Path -LiteralPath $script:ConflictBackupPath)) 'G05 (LAB_NRPT): DNSSEC flag drift on PartialStrip refuses rollback and retains backup'
$script:FakeRules[0].DnsSecEnabled=$false
$cbLegacyNrpt=Read-ConflictBackup
$cbLegacyNrpt.NrptRules[0].PSObject.Properties.Remove('AppliedPostRule')
Save-ConflictBackup $cbLegacyNrpt
$nrptOldErr=''
try{ $null=Invoke-RollbackConflicts }catch{ $nrptOldErr=$_.Exception.Message }
Check ($nrptOldErr -match 'NRPT_CONFLICT' -and (Test-Path -LiteralPath $script:ConflictBackupPath)) 'G05 (LAB_NRPT): legacy PartialStrip backup missing AppliedPostRule fails closed and retains backup'

# 7. Firewall default-outbound-block adds scoped Allow + rollback; explicit Outbound Block rules are NEVER disabled
Assert-AgDnsIsolationState -Phase 'pre-firewall-tests' -RequireMocks:$true
Reset-All
$script:FakeFwProfiles=@([pscustomobject]@{Name='Private';Enabled=$true;DefaultInboundAction='Block';DefaultOutboundAction='Block'})
$script:FakeFwRules=@()
$script:ResolveFirewall=$true
$fwRes=Invoke-ResolveConflicts
$script:ResolveFirewall=$false
$allows=@($script:FakeFwRules | Where-Object {$_.Group -eq 'AGDNS'})
Check ($allows.Count -eq 2 -and $script:FakeFwProfiles[0].DefaultOutboundAction -eq 'Block') 'Firewall default-outbound-block adds scoped Allow rules and preserves DefaultOutboundAction'
$null=Invoke-RollbackConflicts
Check ((@($script:FakeFwRules | Where-Object {$_.Group -eq 'AGDNS'})).Count -eq 0) 'Firewall rollback removes AGDNS scoped Allow rules cleanly'

Reset-All
$script:FakeFwProfiles=@([pscustomobject]@{Name='Private';Enabled=$true;DefaultInboundAction='Block';DefaultOutboundAction='Block'})
$script:FakeFwRules=@([pscustomobject]@{Name='Block-443';DisplayName='Custom Block 443';Group='ThirdParty';Direction='Outbound';Action='Block';Enabled='True';Program='Any';Protocol='TCP';RemotePort='443';Profile='Private'})
$script:ResolveFirewall=$true
$fwBlockErr=''
try{ $null=Invoke-ResolveConflicts }catch{ $fwBlockErr=$_.Exception.Message }
$script:ResolveFirewall=$false
$blk=@($script:FakeFwRules | Where-Object {$_.Name -eq 'Block-443'})[0]
Check ($fwBlockErr -match 'FIREWALL_BLOCKED' -and $blk.Enabled -eq 'True' -and (@($script:FakeFwRules | Where-Object {$_.Group -eq 'AGDNS'})).Count -eq 0) 'Explicit outbound Block rule refuses with FIREWALL_BLOCKED and is never disabled'

# 7b. Firewall Plain DNS mode adds scoped UDP/TCP 53 Allow rules for Dnscache under DefaultOutboundAction=Block
Reset-All
$script:FakeFwProfiles=@([pscustomobject]@{Name='Private';Enabled=$true;DefaultInboundAction='Block';DefaultOutboundAction='Block'})
$script:FakeFwRules=@([pscustomobject]@{Name='Block-Domain-Only';DisplayName='Domain Only Block';Group='Corp';Direction='Outbound';Action='Block';Enabled='True';Program='Any';Protocol='TCP';RemotePort='443';Profile='Domain'})
$script:Plain=$true;$script:ResolveFirewall=$true
$null=Invoke-ResolveConflicts
$script:Plain=$false;$script:ResolveFirewall=$false
$plainAllows=@($script:FakeFwRules | Where-Object {$_.Group -eq 'AGDNS'})
Check ($plainAllows.Count -eq 4 -and (@($plainAllows | Where-Object {$_.RemotePort -eq '53'}).Count -eq 2)) 'Plain DNS firewall resolution ignores inactive Domain block and adds scoped port 53 Allow rules'
$null=Invoke-RollbackConflicts

# 8. Scoped Alternative hosts Mode refuses GPO conflict + JC-1 preserved + Disconnect cleanup + NRPT switch cleanup
Reset-All
$script:Targets=@('daily-cloudcode-pa.googleapis.com','cloudcode-pa.googleapis.com','.google.com')
$script:FakeEffective=@([pscustomobject]@{Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers='10.0.0.1'})
$gpoSt=Get-Status
Check ($gpoSt.Code -eq 'NRPT_GPO_CONFLICT') 'Effective GPO policy detected as NRPT_GPO_CONFLICT'
$script:AltHosts=$true;$script:ResolveNrpt=$true
$beforeGpo=[IO.File]::ReadAllText($script:HostsFixture)
$denied=$false
try{$null=Invoke-ResolveConflicts}catch{$denied=$_.Exception.Message -like 'NRPT_GPO_CONFLICT*'}
Check ($denied -and $beforeGpo -ceq [IO.File]::ReadAllText($script:HostsFixture) -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'GPO prevents hosts override before any write'
$script:FakeEffective=@()
$altRes=Invoke-ResolveConflicts
$script:AltHosts=$false;$script:ResolveNrpt=$false
$altHostsText=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
Check ($altRes.Code -eq 'ALT_HOSTS_ACTIVE' -and $altRes.AltHostsActive -and $altHostsText -match '# AGDNS_ALT_HOSTS_BEGIN' -and $altHostsText -match '142\.250\.1\.10 daily-cloudcode-pa\.googleapis\.com' -and !($altHostsText -match '\.google\.com') -and !(Test-Path -LiteralPath $script:StatePath)) 'AltHosts writes validated IPs for exact hosts only, skips suffix targets, keeps state.json clean (JC-1)'
$altRest=Invoke-Restore
$afterAltHostsText=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
Check ($altRest.ConflictRollback.RemovedAltHosts -and !($afterAltHostsText -match 'AGDNS_ALT_HOSTS') -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'Invoke-Restore cleans AltHosts even when state.json is Absent'

# 9. AG-P0-01: Assisted Invoke-Restore with ExpectedRevision + conflict-backup.json succeeds and rolls back
Reset-All
$script:FakeRules=@([pscustomobject]@{Name='{cccccccc-0000-0000-0000-000000000001}';Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='AG';Comment='AG_UNLOCKER_NRPT_V2'})
$script:ResolveNrpt=$true;$null=Invoke-ResolveConflicts;$script:ResolveNrpt=$false
Enable-State $true $false | Out-Null
$assistedCtx=Get-AssistedContext
$script:ExpectedRevision=$assistedCtx.Revision
$script:ExpectedUntilMs=[DateTimeOffset]::UtcNow.AddMinutes(5).ToUnixTimeMilliseconds()
$assistedRest=Invoke-Restore
$script:ExpectedRevision=$null;$script:ExpectedUntilMs=0
Check ($assistedRest.Code -eq 'ROLLED_BACK' -and $assistedRest.ConflictRollback.RestoredNrpt -eq 1 -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'AG-P0-01: Assisted Invoke-Restore with ExpectedRevision succeeds and rolls back conflict-backup'

# 10. AG-P0-02: Sequential Save-ConflictBackup overwrites cleanly on PS 5.1 (no File.Replace $null crash)
Reset-All
$script:FakeRules=@([pscustomobject]@{Name='{dddddddd-0000-0000-0000-000000000001}';Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='AG';Comment='AG_UNLOCKER_NRPT_V2'})
[IO.File]::WriteAllText($script:HostsFixture,"127.0.0.1 localhost`r`n127.0.0.1 cloudcode-pa.googleapis.com`r`n",[Text.UTF8Encoding]::new($false))
$script:ResolveNrpt=$true;$null=Invoke-ResolveConflicts;$script:ResolveNrpt=$false
$script:ResolveHosts=$true;$null=Invoke-ResolveConflicts;$script:ResolveHosts=$false
$seqCb=Read-ConflictBackup
Check (@($seqCb.NrptRules).Count -eq 1 -and @($seqCb.HostsEntries).Count -eq 1) 'AG-P0-02: Second resolve-conflicts updates conflict-backup.json without PS5.1 File.Replace crash'

# 11. AG-P1-06: Multi-namespace local NRPT rule is NOT misclassified as GPO
Reset-All
$script:FakeRules=@([pscustomobject]@{Name='{eeeeeeee-0000-0000-0000-000000000001}';Namespace=@('daily-cloudcode-pa.googleapis.com','unrelated.example.com');NameServers='127.0.0.53';DisplayName='LocalMulti';Comment='LOCAL_MULTI'})
$multiAna=Analyze-DnsRules (Get-Rules) (Get-Effective) $null $script:Targets $script:Servers @() $false $script:Template
Check ($multiAna.ConflictCode -eq 'NRPT_CONFLICT' -and @($multiAna.Conflicts | Where-Object {$_.Kind -eq 'GpoPolicy'}).Count -eq 0) 'AG-P1-06: Multi-namespace local NRPT rule classified as local NRPT_CONFLICT, not GpoPolicy'

# 12. AG-P1-05: a later GPO invalidates AltHosts proof while allowing rollback
Reset-All
$script:AltHosts=$true;$null=Invoke-ResolveConflicts;$script:AltHosts=$false
$script:FakeEffective=@([pscustomobject]@{Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers='10.0.0.1'})
$altSt=Get-Status
Check (!$altSt.AltHostsActive -and $altSt.State -eq 'Conflict' -and $altSt.Code -eq 'NRPT_GPO_CONFLICT' -and $altSt.HasDisconnectRollbackPending) 'GPO invalidates an already active hosts fallback'
Check ((Invoke-Restore).ConflictRollback.RemovedAltHosts) 'GPO does not prevent withdrawal of our own hosts block'

# 12b. Resolve can discover exact Core hosts outside the requested profile. GPO covers those too.
Reset-All
$origTrans=$script:EngineServiceTransport;$origEngSvc=$script:EngineService
try{
 $script:AltHosts=$true;$script:EngineService=$true
 $script:EngineServiceTransport={
  param($Line)
  $q=$Line | ConvertFrom-Json
  if($q.Op -ne 'alt-extra-resolve' -or 'antigravity.google' -notin $q.Hosts){throw 'unexpected service request'}
  return (@{Id=$q.Id;Ok=$true;Svc=1;Result=@(@{Host='antigravity.google';Address='94.140.14.20'},@{Host='outside.example';Address='94.140.14.21'})} | ConvertTo-Json -Depth 6 -Compress)
 }
 $managedExtra=[pscustomobject]@{Namespace=@('antigravity.google');NameServers='10.0.0.1'}
 $script:FakeEffective=@($managedExtra)
 $beforeExtra=[IO.File]::ReadAllText($script:HostsFixture)
 $denied=$false
 try{$null=Invoke-ResolveConflicts}catch{$denied=$_.Exception.Message -like 'NRPT_GPO_CONFLICT*'}
 Check ($denied -and $beforeExtra -ceq [IO.File]::ReadAllText($script:HostsFixture) -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'GPO limited to an extra name blocks the hosts write and backup'
 $script:FakeEffective=@()
 $extraResult=Invoke-ResolveConflicts
 Check ($extraResult.AltHostsActive -and 'antigravity.google' -in $extraResult.Status.AltHostsTargets -and 'outside.example' -notin $extraResult.Status.AltHostsTargets) 'only requested extra names are written'
 $script:FakeEffective=@($managedExtra)
 $afterGpo=Get-Status
 Check (!$afterGpo.AltHostsActive -and $afterGpo.Code -eq 'NRPT_GPO_CONFLICT' -and $afterGpo.HasDisconnectRollbackPending) 'GPO for an already pinned extra name invalidates the hosts status'
 Check ((Invoke-Restore).ConflictRollback.RemovedAltHosts -and $beforeExtra.Trim() -ceq [IO.File]::ReadAllText($script:HostsFixture).Trim()) 'extra name GPO still permits withdrawal of the owned block'
 $script:FakeEffective=@()
 $writeFixture=${function:Write-HostsLinesAtomic}
 try{
  function Write-HostsLinesAtomic([string]$HostsFile,[string[]]$Lines,[byte[]]$RawBytes=$null,[string]$ExpectedOrigSha256=''){
   & $writeFixture $HostsFile $Lines -RawBytes $RawBytes -ExpectedOrigSha256 $ExpectedOrigSha256
   $script:FakeEffective=@($managedExtra)
  }
  $readbackDenied=$false
  try{$null=Invoke-ResolveConflicts}catch{$readbackDenied=$_.Exception.Message -like 'NRPT_GPO_CONFLICT*'}
  Check ($readbackDenied -and (Get-Status).HasDisconnectRollbackPending) 'GPO arriving after the hosts write cannot produce a successful receipt'
 }finally{Set-Item -Path function:Write-HostsLinesAtomic -Value $writeFixture}
 Check ((Invoke-Restore).ConflictRollback.RemovedAltHosts -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'late GPO keeps the backup usable for rollback'
}finally{
 $script:AltHosts=$false;$script:FakeEffective=@()
 $script:EngineServiceTransport=$origTrans;$script:EngineService=$origEngSvc
}

# 13. AG-P1-04: Test-BogusIp catches 198.18.0.0/15 fake-IP TUN range and ::
Check ((Test-BogusIp '198.18.0.1') -and (Test-BogusIp '198.19.255.254') -and (Test-BogusIp '::') -and !(Test-BogusIp '142.250.1.10')) 'AG-P1-04: Test-BogusIp catches 198.18.0.0/15 fake-IP and ::'

# 14. ResolveFirewall matches unexpanded %SystemRoot%\system32\svchost.exe (refusing FIREWALL_BLOCKED without disabling) while ignoring unrelated DiagTrack and IP-scoped 443 rules
Reset-All
$script:FakeFwRules=@(
 [pscustomobject]@{Name='Block-Dnscache-Unexp';DisplayName='Block Dnscache';Group='ThirdParty';Direction='Outbound';Action='Block';Enabled='True';Program='%SystemRoot%\system32\svchost.exe';Protocol='TCP';RemotePort='80-443';Service='Dnscache';RemoteAddress='Any'},
 [pscustomobject]@{Name='Block-DiagTrack';DisplayName='Block DiagTrack';Group='Privacy';Direction='Outbound';Action='Block';Enabled='True';Program='%SystemRoot%\system32\svchost.exe';Protocol='TCP';RemotePort='443';Service='DiagTrack';RemoteAddress='Any'},
 [pscustomobject]@{Name='Block-Malicious-IP';DisplayName='Block Bad IP';Group='Security';Direction='Outbound';Action='Block';Enabled='True';Program='Any';Protocol='TCP';RemotePort='443';Service='Any';RemoteAddress='203.0.113.99'}
)
$script:ResolveFirewall=$true;$unexpErr=''
try{ $null=Invoke-ResolveConflicts }catch{ $unexpErr=$_.Exception.Message }
$script:ResolveFirewall=$false
$rDns=@($script:FakeFwRules | Where-Object {$_.Name -eq 'Block-Dnscache-Unexp'})[0]
$rDiag=@($script:FakeFwRules | Where-Object {$_.Name -eq 'Block-DiagTrack'})[0]
$rBad=@($script:FakeFwRules | Where-Object {$_.Name -eq 'Block-Malicious-IP'})[0]
Check ($unexpErr -match 'FIREWALL_BLOCKED' -and $rDns.Enabled -eq 'True' -and $rDiag.Enabled -eq 'True' -and $rBad.Enabled -eq 'True') 'ResolveFirewall refuses %SystemRoot% Dnscache block without disabling any firewall rule'
$script:FakeFwRules=@($rDiag,$rBad)
$script:ResolveFirewall=$true;$nonBlockingOk=$true
try{ $null=Invoke-ResolveConflicts }catch{ $nonBlockingOk=$false }
$script:ResolveFirewall=$false
Check ($nonBlockingOk) 'ResolveFirewall ignores unrelated DiagTrack and non-overlapping IP-scoped 443 rules'

# 15. AG-P2-04: Unclosed BEGIN marker does not eat rest of hosts, and ResolveHosts skips AGDNS_ALT block
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,"127.0.0.1 localhost`r`n# AGDNS_ALT_HOSTS_BEGIN`r`n127.0.0.1 keep-after-unclosed.local`r`n",[Text.UTF8Encoding]::new($false))
$unclosedStripped=@(Strip-AgdnsAltHostsLines ([IO.File]::ReadAllLines($script:HostsFixture)))
Check (($unclosedStripped -join "`n") -match 'keep-after-unclosed\.local') 'AG-P2-04: Unclosed AGDNS_ALT_HOSTS_BEGIN does not delete remainder of hosts file'

# 16. AG-P1-11: Get-UnshadowedProbeHosts keeps explicitly applied exact host when broader suffix is skipped
$unsh=@(Get-UnshadowedProbeHosts @('daily-cloudcode-pa.googleapis.com') @('.googleapis.com') @())
Check ($unsh.Count -eq 1 -and $unsh[0] -eq 'daily-cloudcode-pa.googleapis.com') 'AG-P1-11: Applied exact FQDN is not shadowed by skipped broader suffix'

# 17. (O1-04) Out-of-scope stale AgDns:* rules without journal confirmation are retained and reported by Invoke-Restore; foreign rules untouched
Reset-All
$script:FakeRules=@(
 [pscustomobject]@{Name='{stale-out-of-scope}';Namespace=@('orphan.example.test');NameServers=@('193.233.112.67');DisplayName='AgDns deadbeef01';Comment='AgDns:deadbeef01'},
 [pscustomobject]@{Name='{foreign-keep}';Namespace=@('vpn.internal.corp');NameServers=@('10.0.0.53');DisplayName='Corp VPN';Comment='CorpVpn'}
)
$restOut=Invoke-Restore
Check ((@($script:FakeRules | Where-Object {$_.Name -eq '{stale-out-of-scope}'}).Count -eq 1) -and (@($script:FakeRules | Where-Object {$_.Name -eq '{foreign-keep}'}).Count -eq 1) -and ($restOut.StaleAgdnsSuspectsRetained -contains '{stale-out-of-scope}') -and !$restOut.PSObject.Properties['StaleRulesCleaned']) 'O1-04 FH-17: Invoke-Restore retains signature-only stale rule without journal confirmation and reports it as suspect; foreign rules untouched'

# 17b. (O1-04) A stale rule confirmed by the journal (owner + intent name + fingerprint) is swept on Restore.
Reset-All
[IO.Directory]::CreateDirectory($script:Root) | Out-Null
$owner='0123456789abcdef0123456789abcdef'
$confirmedRule=[pscustomobject]@{Name='{11111111-1111-1111-1111-111111111111}';Namespace=@('orphan2.example.test');NameServers=@('193.233.112.67');DisplayName=('AgDns '+$owner);Comment=('AgDns:'+$owner);NameEncoding='Disable'}
$script:FakeRules=@($confirmedRule,[pscustomobject]@{Name='{foreign-keep2}';Namespace=@('vpn2.internal.corp');NameServers=@('10.0.0.53');DisplayName='Corp VPN';Comment='CorpVpn'})
$confirmedState=[pscustomobject]@{Schema=2;LeaseVersion=1;LeaseManaged=$false;Leases=@();Owner=$owner;Phase='Restored';Protocol='DoH';Template='https://dns.adguard-dns.com/dns-query';Servers=@('193.233.112.67');Targets=@('orphan2.example.test');Rules=@([pscustomobject]@{Namespace='orphan2.example.test';Name='{11111111-1111-1111-1111-111111111111}';Fingerprint=(Rule-Fingerprint $confirmedRule)});Doh=@([pscustomobject]@{Server='193.233.112.67';Template='https://dns.adguard-dns.com/dns-query';Created=$true;Ownership='Owned'})}
[IO.File]::WriteAllText($script:StatePath,($confirmedState | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
$restConfirmed=Invoke-Restore
Check ((@($script:FakeRules | Where-Object {$_.Name -eq '{11111111-1111-1111-1111-111111111111}'}).Count -eq 0) -and (@($script:FakeRules | Where-Object {$_.Name -eq '{foreign-keep2}'}).Count -eq 1) -and ($restConfirmed.StaleRulesCleaned -contains '{11111111-1111-1111-1111-111111111111}')) 'O1-04: Invoke-Restore sweeps journal-confirmed stale rule (owner+intent+fingerprint); foreign untouched'

# 18. Final Hardening: Get-FwOutboundBlockRules skips loopback-only RemoteAddress and foreign LocalUser sandbox rules
Reset-All
$script:FakeFwRules=@(
 [pscustomobject]@{Name='codex_sandbox_offline_block_outbound';DisplayName='codex_sandbox_offline_block_outbound';Group='';Direction='Outbound';Action='Block';Enabled='True';Program='Any';Protocol='Any';RemotePort='Any';Service='Any';RemoteAddress='Any';LocalUser='O:LSD:(A;;CC;;;S-1-5-21-999-888-777-1003)'},
 [pscustomobject]@{Name='loopback_only_block';DisplayName='loopback_only_block';Group='';Direction='Outbound';Action='Block';Enabled='True';Program='Any';Protocol='TCP';RemotePort='443';Service='Any';RemoteAddress='127.0.0.1'},
 [pscustomobject]@{Name='real_443_block';DisplayName='real_443_block';Group='';Direction='Outbound';Action='Block';Enabled='True';Program='Any';Protocol='TCP';RemotePort='443';Service='Any';RemoteAddress='Any'}
)
$fwBlocks=@(Get-FwOutboundBlockRules)
Check (($fwBlocks.Count -eq 1) -and ($fwBlocks[0].Name -eq 'real_443_block')) 'Hardening FH-18: Get-FwOutboundBlockRules skips foreign LocalUser sandbox rule and loopback-only block'

# 19. Final Hardening: Restore-PreviousProfile does not crash under StrictMode on $plain variable order
Reset-All
$prevMock=[pscustomobject]@{Targets=@('antigravity-pa.googleapis.com');Servers=@('193.233.112.67');Template='';ProfileName='TestPrev';Protocol='DoH'}
$strictMsg=''
try{ Restore-PreviousProfile $prevMock 'SIMULATED_SWITCH_FAIL' }catch{ $strictMsg=$_.Exception.Message }
Check ($strictMsg -notmatch 'cannot be retrieved because it has not been set' -and ($strictMsg -match 'PROFILE_SWITCH_FAILED_PREVIOUS_RESTORED|RECOVERY_REQUIRED')) 'Hardening FH-19: Restore-PreviousProfile executes cleanly under StrictMode without undefined $plain crash'

# 20. RC1 Win10 Compatibility: Engine works cleanly when DoH cmdlets are absent (Windows 10)
Reset-All
$origDohAvail=(Get-Item function:Test-DohCmdletsAvailable).ScriptBlock
$origAssertCap=(Get-Item function:Assert-Capabilities).ScriptBlock
try {
 Set-Item -Path function:Test-DohCmdletsAvailable -Value { return $false }
 Set-Item -Path function:Assert-Capabilities -Value { param([bool]$Encrypted=$true); if(!(Test-NrptCmdletsAvailable)){throw 'NRPT_UNSUPPORTED_BY_OS'}; if($Encrypted -and !(Test-DohCmdletsAvailable)){throw 'DOH_UNSUPPORTED_BY_OS'} }
 $w10Ctx=Get-AssistedContext
 Check ($w10Ctx.DohSupported -eq $false -and $w10Ctx.NrptSupported -eq $true -and $w10Ctx.OsBuild -gt 0) 'RC1-W10: Get-AssistedContext succeeds on Windows 10 without DoH cmdlets and reports DohSupported=false'
 $w10St=Get-Status
 Check ($w10St.DohSupported -eq $false -and $w10St.State -eq 'Not configured') 'RC1-W10: Get-Status succeeds on Windows 10 without DoH cmdlets'
 $script:AltHosts=$true
 $w10Alt=Invoke-ResolveConflicts
 $script:AltHosts=$false
 Check ($w10Alt.Code -eq 'ALT_HOSTS_ACTIVE' -and $w10Alt.AltHostsActive) 'RC1-W10: AltHosts fallback works on Windows 10 without DoH cmdlets'
 $null=Invoke-Restore
 $dohErr=''
 $script:ResolveDoh=$true
 try { $null=Invoke-ResolveConflicts } catch { $dohErr=$_.Exception.Message }
 $script:ResolveDoh=$false
 Check ($dohErr -match 'DOH_UNSUPPORTED_BY_OS') 'RC1-W10: -ResolveDoh cleanly refuses with DOH_UNSUPPORTED_BY_OS when DoH cmdlets are absent'
} finally {
 Set-Item -Path function:Test-DohCmdletsAvailable -Value $origDohAvail
 Set-Item -Path function:Assert-Capabilities -Value $origAssertCap
}

# 21. RC1 Fixes: ReadOnly hosts atomic write + Browser-only Get-Hosts includes Gemini hosts + IPsecTrustAuthority NRPT rollback
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,"127.0.0.1 localhost`r`n",[Text.UTF8Encoding]::new($false))
[IO.File]::SetAttributes($script:HostsFixture, ([IO.File]::GetAttributes($script:HostsFixture) -bor [IO.FileAttributes]::ReadOnly))
try {
 Write-HostsLinesAtomic $script:HostsFixture @('127.0.0.1 localhost','142.250.74.78 daily-cloudcode-pa.googleapis.com')
 $roAttr=([IO.File]::GetAttributes($script:HostsFixture) -band [IO.FileAttributes]::ReadOnly) -ne 0
 $roText=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
 Check ($roAttr -and $roText -match 'daily-cloudcode-pa\.googleapis\.com') 'RC1-RO: Write-HostsLinesAtomic updates ReadOnly hosts file and preserves ReadOnly attribute'
} finally {
 [IO.File]::SetAttributes($script:HostsFixture, ([IO.File]::GetAttributes($script:HostsFixture) -band (-bnot [IO.FileAttributes]::ReadOnly)))
}
$browserHosts=@(Get-Hosts @('.google.com','.googleapis.com'))
Check (('gemini.google.com' -in $browserHosts) -and ('geminiweb-pa.clients6.google.com' -in $browserHosts)) 'RC1-SCOPE: Get-Hosts for Browser-only scope includes gemini.google.com and geminiweb-pa.clients6.google.com'

# 22. Convergence Hardening: Dnscache stopped guard + direct GPO NRPT registry detection + AV-locked hosts fallback + single-snapshot Restore-State
Reset-All
$origSvcRunning=(Get-Item function:Test-DnsClientServiceRunning).ScriptBlock
$origAssertCap2=(Get-Item function:Assert-Capabilities).ScriptBlock
try {
 Set-Item -Path function:Test-DnsClientServiceRunning -Value { return $false }
 Set-Item -Path function:Assert-Capabilities -Value { param([bool]$Encrypted=$true); if(!(Test-NrptCmdletsAvailable)){throw 'NRPT_UNSUPPORTED_BY_OS'}; if($Encrypted -and !(Test-DohCmdletsAvailable)){throw 'DOH_UNSUPPORTED_BY_OS'}; if(!(Test-DnsClientServiceRunning)){throw 'DNS_SERVICE_STOPPED: Windows DNS Client (Dnscache) service is not running'} }
 $svcErr=''
 $writesBeforeSvc=$script:FakeRules.Count
 try { $null=Enable-State $true $false } catch { $svcErr=$_.Exception.Message }
 Check ($svcErr -match 'DNS_SERVICE_STOPPED' -and $script:FakeRules.Count -eq $writesBeforeSvc) 'Convergence-Dnscache: stopped Dnscache service refuses Apply before any mutation'
} finally {
 Set-Item -Path function:Test-DnsClientServiceRunning -Value $origSvcRunning
 Set-Item -Path function:Assert-Capabilities -Value $origAssertCap2
}

Reset-All
$origGpoFn=(Get-Item function:Get-GpoNrptRules).ScriptBlock
try {
 Set-Item -Path function:Get-GpoNrptRules -Value { return @([pscustomobject]@{Name='{gpo-0001}';Namespace=@('.googleapis.com');NameServers=@('192.0.2.53')}) }
 $gpoAnalysis=Analyze-DnsRules @() @() $null $script:Targets @($script:Servers) @() $true $script:Template
 Check ($gpoAnalysis.HasBlockingConflict -and $gpoAnalysis.ConflictCode -eq 'NRPT_GPO_CONFLICT') 'Convergence-GPO: direct GPO NRPT store overlap triggers NRPT_GPO_CONFLICT'
} finally {
 Set-Item -Path function:Get-GpoNrptRules -Value $origGpoFn
}

Reset-All
[IO.File]::WriteAllText($script:HostsFixture,"127.0.0.1 localhost`r`n",[Text.UTF8Encoding]::new($false))
# Hold hosts open with ReadWrite sharing (simulates AV/filter driver blocking File.Replace while allowing in-place write)
$avHold=[IO.FileStream]::new($script:HostsFixture,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
try {
 Write-HostsLinesAtomic $script:HostsFixture @('127.0.0.1 localhost','203.0.113.10 daily-cloudcode-pa.googleapis.com')
} finally {
 $avHold.Dispose()
}
$avAfter=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
Check ($avAfter -match '203\.0\.113\.10 daily-cloudcode-pa\.googleapis\.com') 'Convergence-HostsAV: Write-HostsLinesAtomic succeeds via in-place fallback when replace is blocked by share-read holder'

# 23. Hardening v1.2.1 (F-ENG-02 & F-ENG-03): missing hosts file recreated on rollback; firewall rollback failures never falsely succeed.
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,"127.0.0.1 localhost`r`n83.220.169.155 cloudcode-pa.googleapis.com`r`n",[Text.UTF8Encoding]::new($false))
$script:ResolveHosts=$true
$null=Invoke-ResolveConflicts
$script:ResolveHosts=$false
Remove-Item -LiteralPath $script:HostsFixture -Force
Check (!(Test-Path -LiteralPath $script:HostsFixture)) 'F-ENG-02 setup: hosts file removed before rollback'
$rbMissing=Invoke-RollbackConflicts
$recreated=if(Test-Path -LiteralPath $script:HostsFixture){[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))}else{''}
Check ($rbMissing.Code -eq 'CONFLICT_ROLLBACK_DONE' -and $rbMissing.RestoredHosts -eq 1 -and $recreated -match '83\.220\.169\.155 cloudcode-pa\.googleapis\.com') 'F-ENG-02: Invoke-RollbackConflicts recreates missing hosts file instead of discarding user backup'

Reset-All
$script:FakeFwProfiles=@([pscustomobject]@{Name='Private';Enabled=$true;DefaultInboundAction='Block';DefaultOutboundAction='Block'})
$script:FakeFwRules=@()
$script:ResolveFirewall=$true
$null=Invoke-ResolveConflicts
$script:ResolveFirewall=$false
$origRemoveFw=(Get-Item function:Remove-NetFirewallRule).ScriptBlock
try {
 Set-Item -Path function:Remove-NetFirewallRule -Value { [CmdletBinding()] param($Name) throw 'FIREWALL_SERVICE_UNAVAILABLE' }
 $fwFailErr=''
 try { $null=Invoke-RollbackConflicts } catch { $fwFailErr=$_.Exception.Message }
 $cbAfterFwFail=Read-ConflictBackup
 Check ($fwFailErr -match 'ENGINE_ERROR' -and $fwFailErr -match 'firewall rollback failed' -and $null -ne $cbAfterFwFail -and @($cbAfterFwFail.FirewallAllowRules).Count -eq 2) 'F-ENG-03: failed firewall rollback throws ENGINE_ERROR and preserves backup entries'

 $script:FakeFwRules=@()
 Set-Item -Path function:Remove-NetFirewallRule -Value { [CmdletBinding()] param($Name) Write-Error -Message 'No MSFT_NetFirewallRule objects found' -Category ObjectNotFound -ErrorAction Stop }
 $fwIdemp=Invoke-RollbackConflicts
 Check ($fwIdemp.Code -eq 'CONFLICT_ROLLBACK_DONE' -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'F-ENG-03: already-absent firewall rule (ObjectNotFound) rolls back idempotently'
} finally {
 Set-Item -Path function:Remove-NetFirewallRule -Value $origRemoveFw
}

# 24. HF2-NET-01 (O1-04): Orphaned AGDNS_ALT_HOSTS block (without conflict-backup.json) is retained and cannot yield full success (no preimage, no marker-only delete).
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,"127.0.0.1 localhost`r`n# AGDNS_ALT_HOSTS_BEGIN`r`n142.250.1.10 daily-cloudcode-pa.googleapis.com`r`n# AGDNS_ALT_HOSTS_END`r`n",[Text.UTF8Encoding]::new($false))
Check (!(Test-Path -LiteralPath $script:ConflictBackupPath)) 'HF2-NET-01 setup: conflict-backup.json absent while orphaned AltHosts block exists'
$orphanHits=@(Get-HostsConflicts $script:Targets)
Check ($orphanHits.Count -gt 0 -and $orphanHits[0].Host -eq 'daily-cloudcode-pa.googleapis.com') 'Orphaned hosts comments do not authorize bypass of the conflict scan'
$beforeOrphan=[IO.File]::ReadAllText($script:HostsFixture)
$okAltSt=$null;$orphanError=''
try{$okAltSt=Enable-State $true $false}catch{$orphanError=$_.Exception.Message}
Check (($orphanError -match 'HOSTS_CONFLICT') -or ($okAltSt -and $okAltSt.Partial -and 'daily-cloudcode-pa.googleapis.com' -in $okAltSt.SkippedTargets)) 'Orphaned hosts block prevents full NRPT success'
$null=Invoke-Restore
Check ([IO.File]::ReadAllText($script:HostsFixture) -ceq $beforeOrphan) 'Orphaned hosts block retained byte for byte'

# 25. HF2-VM-01: Real CIM NRPT rule with $null DirectAccessDnsServers serializes as [] (never {}) and rolls back under strict Windows DAEnable/DnsSecEnable cmdlet constraints (including legacy 1.2.0 backups with "{}").
Reset-All
$origAddNrpt=(Get-Item function:Add-DnsClientNrptRule).ScriptBlock
try {
 Set-Item -Path function:Add-DnsClientNrptRule -Value {
  [CmdletBinding()]
  param($Namespace,$NameServers,$DisplayName,$Comment,$NameEncoding,$DAEnable,$DANameServers,$DAProxyServerName,$DAProxyType,$DAIPsecEncryptionType,$DAIPsecRequired,$DnsSecEnable,$DnsSecIPsecEncryptionType,$DnsSecIPsecRequired,$DnsSecValidationRequired,$IPsecTrustAuthority,[switch]$PassThru)
  if(($PSBoundParameters.ContainsKey('DANameServers') -or $PSBoundParameters.ContainsKey('DAProxyType') -or $PSBoundParameters.ContainsKey('DAProxyServerName') -or $PSBoundParameters.ContainsKey('DAIPsecEncryptionType') -or $PSBoundParameters.ContainsKey('DAIPsecRequired')) -and !$DAEnable){
   throw 'REAL_WIN_ERR: To configure DANameServers/DAProxyType/DAIPsec* specify DAEnable.'
  }
  if(($PSBoundParameters.ContainsKey('DnsSecIPsecEncryptionType') -or $PSBoundParameters.ContainsKey('DnsSecIPsecRequired') -or $PSBoundParameters.ContainsKey('DnsSecValidationRequired')) -and !$DnsSecEnable){
   throw 'REAL_WIN_ERR: To configure DnsSec* specify DnsSecEnable.'
  }
  $r=[pscustomobject]@{Name=('{'+[guid]::NewGuid().ToString()+'}');Namespace=@($Namespace);NameServers=@($NameServers);DisplayName=$DisplayName;Comment=$Comment;NameEncoding=$NameEncoding}
  $script:FakeRules+=$r
  if($PassThru){return $r}
 }
 $cimRule=[pscustomobject]@{Name='{ffffffff-0000-0000-0000-000000000025}';Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers=@('127.0.0.53');DisplayName='AG Unlocker';Comment='AG_UNLOCKER_NRPT_V2';NameEncoding='Disable';DirectAccessEnabled=$false;DirectAccessDnsServers=$null;DirectAccessProxyName=$null;DirectAccessProxyType=$null;DirectAccessQueryIPsecEncryption=$null;DirectAccessQueryIPsecRequired=$null;DnsSecEnabled=$false;DnsSecQueryIPsecEncryption=$null;DnsSecQueryIPsecRequired=$null;DnsSecValidationRequired=$null;IPsecCARestriction=$null}
 $script:FakeRules=@($cimRule)
 $script:ResolveNrpt=$true;$null=Invoke-ResolveConflicts;$script:ResolveNrpt=$false
 $rawCb=[IO.File]::ReadAllText($script:ConflictBackupPath,[Text.UTF8Encoding]::new($false))
 Check (($rawCb -match '"DirectAccessDnsServers"\s*:\s*\[\s*\]') -and !($rawCb -match '"DirectAccessDnsServers"\s*:\s*\{')) 'HF2-VM-01: DirectAccessDnsServers serializes as JSON array [] instead of PS5.1 AutomationNull object {}'
 $rbCim=Invoke-RollbackConflicts
 Check ($rbCim.Code -eq 'CONFLICT_ROLLBACK_DONE' -and $rbCim.RestoredNrpt -eq 1 -and $script:FakeRules.Count -eq 1) 'HF2-VM-01: foreign NRPT rollback passes strict Windows DAEnable/DnsSecEnable cmdlet constraints'

 # Also verify backward-compatible rollback of a legacy 1.2.0 backup file containing "DirectAccessDnsServers": {}
 $script:FakeRules=@()
 [IO.File]::WriteAllText($script:ConflictBackupPath,'{"Schema":1,"UpdatedUtc":"2026-12-03T00:00:00Z","NrptRules":[{"RestorePolicy":"RestoreOnDisconnect","Name":"{ffffffff-0000-0000-0000-000000000026}","Namespace":["daily-cloudcode-pa.googleapis.com"],"NameServers":["127.0.0.53"],"DisplayName":"Legacy","Comment":"AG_UNLOCKER_NRPT_V2","NameEncoding":"Disable","DirectAccessEnabled":false,"DirectAccessDnsServers":{},"DirectAccessProxyType":"NoProxy","DnsSecEnabled":false,"DnsSecValidationRequired":false,"Action":"Removed","RemainingNamespaces":[]}],"HostsEntries":[],"DohEntries":[],"FirewallAllowRules":[],"FirewallDisabledBlockRules":[],"AltHosts":{"Active":false}}',[Text.UTF8Encoding]::new($false))
 $rbLegacy=Invoke-RollbackConflicts
 Check ($rbLegacy.Code -eq 'CONFLICT_ROLLBACK_DONE' -and $rbLegacy.RestoredNrpt -eq 1 -and $script:FakeRules.Count -eq 1) 'HF2-VM-01: legacy 1.2.0 conflict-backup.json with DirectAccessDnsServers={} rolls back cleanly'
} finally {
 Set-Item -Path function:Add-DnsClientNrptRule -Value $origAddNrpt
}

# 26. IMP-05: Elevated -ResolveZapret invokes zapret-apply via EngineChannel and rolls back on Invoke-Restore & Invoke-RollbackConflicts even without conflict-backup.json entries.
Reset-All
$script:ResolveZapret=$true
$zapCalls=@()
$origEngSvc=$script:EngineService
$script:EngineService=$true
$origTrans=$script:EngineServiceTransport
$script:EngineServiceTransport={
 param($Line)
 $req=$Line | ConvertFrom-Json
 if($req.Op -eq 'zapret-apply'){
  $script:zapCalls+=$req
  [IO.File]::WriteAllText((Get-MachineZapretBackupPath),'{"Schema":1,"ZapretFiles":[{"Path":"C:\\zap\\lists\\list-exclude-user.txt","ConfirmedApplied":true,"PostimageSha256":"AA"}]}',[Text.UTF8Encoding]::new($false))
  return (@{Id=$req.Id;Ok=$true;Svc=1;Result=@{Ok=$true;Code='CONFLICT_RESOLVED';AppliedCount=2};Error=$null} | ConvertTo-Json -Depth 6 -Compress)
 }
 if($req.Op -eq 'zapret-rollback'){
  $script:zapCalls+=$req
  $mzPath=Get-MachineZapretBackupPath
  if(Test-Path -LiteralPath $mzPath){Remove-Item -LiteralPath $mzPath -Force}
  return (@{Id=$req.Id;Ok=$true;Svc=1;Result=@{Ok=$true;Code='CONFLICT_ROLLBACK_DONE';AppliedCount=0};Error=$null} | ConvertTo-Json -Depth 6 -Compress)
 }
 return (& $origTrans $Line)
}
try{
 $zApplyRes=Invoke-ResolveConflicts
 $script:ResolveZapret=$false
 Check ($zApplyRes.Code -eq 'CONFLICT_RESOLVED' -and $zApplyRes.ResolvedZapretFiles -eq 2 -and $zApplyRes.HasConflictBackup -and (Test-Path -LiteralPath (Get-MachineZapretBackupPath))) 'IMP-05: Invoke-ResolveConflicts -ResolveZapret applies via EngineChannel without requiring NRPT/hosts/DoH flags'
 $zRbRes=Invoke-RollbackConflicts
 Check ($zRbRes.Code -eq 'CONFLICT_ROLLBACK_DONE' -and !(Test-Path -LiteralPath (Get-MachineZapretBackupPath)) -and @($script:zapCalls | Where-Object {$_.Op -eq 'zapret-rollback'}).Count -eq 1) 'IMP-05: Invoke-RollbackConflicts triggers zapret-rollback even when conflict-backup.json has zero entries'
}finally{
 $script:ResolveZapret=$false
 $script:EngineService=$origEngSvc
 $script:EngineServiceTransport=$origTrans
 $mzCleanup=Get-MachineZapretBackupPath
 if(Test-Path -LiteralPath $mzCleanup){Remove-Item -LiteralPath $mzCleanup -Force -ErrorAction SilentlyContinue}
}

# 27. IMP-06 (F-005, R-001, R-002): Get-Status verifies complete AltHosts block & absence of shadowing lines; Diagnose detects resolver mismatch;
# Rollback refuses unowned firewall rule names and retains backup safely.
Reset-All
$script:AltHosts=$true
$altOkRes=Invoke-ResolveConflicts
$script:AltHosts=$false
Check ($altOkRes.Code -eq 'ALT_HOSTS_ACTIVE' -and (Get-Status).Code -eq 'ALT_HOSTS_ACTIVE' -and (Get-Status).AltHostsState -eq 'ActiveExact') 'IMP-06: complete intact AltHosts block evaluates as ALT_HOSTS_ACTIVE / ActiveExact'

# Deleting END marker or modifying IP inside block breaks ActiveExact -> RECOVERY_REQUIRED / PartialOrDrifted/Missing
$hOrig=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText($script:HostsFixture,($hOrig -replace '142\.250\.1\.10','203.0.113.77'),[Text.UTF8Encoding]::new($false))
$stDrifted=Get-Status
Check (!$stDrifted.AltHostsActive -and $stDrifted.AltHostsState -eq 'PartialOrDrifted' -and $stDrifted.Code -eq 'RECOVERY_REQUIRED') 'IMP-06: edited IP inside AltHosts block invalidates ALT_HOSTS_ACTIVE (PartialOrDrifted)'

# Earlier shadowing foreign entry inside hosts invalidates ActiveExact too
[IO.File]::WriteAllText($script:HostsFixture,("127.0.0.99 daily-cloudcode-pa.googleapis.com`r`n"+$hOrig),[Text.UTF8Encoding]::new($false))
$stShadow=Get-Status
Check (!$stShadow.AltHostsActive -and $stShadow.AltHostsState -eq 'PartialOrDrifted') 'IMP-06: earlier shadowing hosts line invalidates ALT_HOSTS_ACTIVE'

# Restore valid hosts block and verify Diagnose catches resolver mismatch when Windows resolver returns wrong IP
[IO.File]::WriteAllText($script:HostsFixture,$hOrig,[Text.UTF8Encoding]::new($false))
$origSysDiag=(Get-Item function:Get-SystemAnswers).ScriptBlock
try{
 Set-Item -Path function:Get-SystemAnswers -Value { param($Domain) return @('203.0.113.55') }
 $diagMismatch=Diagnose
 Check (!$diagMismatch.Status.AltHostsActive -and $diagMismatch.Status.Code -eq 'HOSTS_CONFLICT' -and $diagMismatch.NrptEffective -match 'ALT_HOSTS_MISMATCH') 'IMP-06: Diagnose detects Windows resolver answer mismatch under AltHosts mode'
}finally{
 Set-Item -Path function:Get-SystemAnswers -Value $origSysDiag
}
$null=Invoke-RollbackConflicts

# Firewall rollback refuses unowned non-AGDNS-Compat rule name and retains entry
Reset-All
Initialize-StateDirectory
[IO.File]::WriteAllText($script:ConflictBackupPath,'{"Schema":1,"UpdatedUtc":"2026-12-05T00:00:00Z","NrptRules":[],"HostsEntries":[],"DohEntries":[],"FirewallAllowRules":[{"RestorePolicy":"RestoreOnDisconnect","Name":"ForeignUserRule"}],"FirewallDisabledBlockRules":[],"AltHosts":{"Active":false}}',[Text.UTF8Encoding]::new($false))
$unownedFwErr=''
try{$null=Invoke-RollbackConflicts}catch{$unownedFwErr=$_.Exception.Message}
Check ($unownedFwErr -match 'unowned:ForeignUserRule' -and (Test-Path -LiteralPath $script:ConflictBackupPath)) 'IMP-06: Firewall rollback refuses unowned rule name and retains backup'

# 28. IMP-06 (R-001/R-002): Foreign or edited entries inside AGDNS_ALT_HOSTS markers are preserved on rollback; foreign firewall rule sharing AGDNS-Compat-* name is refused.
Reset-All
$script:AltHosts=$true
$null=Invoke-ResolveConflicts
$script:AltHosts=$false
$hActive=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
$hInjected=$hActive -replace '# AGDNS_ALT_HOSTS_END',"198.51.100.42 user-foreign-inside-block.local`r`n# AGDNS_ALT_HOSTS_END"
[IO.File]::WriteAllText($script:HostsFixture,$hInjected,[Text.UTF8Encoding]::new($false))
$null=Invoke-RollbackConflicts
$hAfterRb=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
Check (($hAfterRb -match '198\.51\.100\.42 user-foreign-inside-block\.local') -and !($hAfterRb -match '# AGDNS_ALT')) 'IMP-06 R-002: Rollback preserves foreign user line inserted between AGDNS_ALT_HOSTS markers while removing owned entries'

Reset-All
$script:FakeFwProfiles=@([pscustomobject]@{Name='Private';Enabled=$true;DefaultInboundAction='Block';DefaultOutboundAction='Block'})
$script:FakeFwRules=@([pscustomobject]@{Name='AGDNS-Compat-App-HTTPS';DisplayName='Foreign Same Name';Group='ThirdPartyCorp';Direction='Outbound';Action='Allow';Enabled='True';Program='Any';Protocol='TCP';RemotePort='443';Profile='Private'})
$fwMismatchErr=''
try{Remove-FwCompatRule 'AGDNS-Compat-App-HTTPS'}catch{$fwMismatchErr=$_.Exception.Message}
Check ($fwMismatchErr -match 'FIREWALL_OWNERSHIP_MISMATCH' -and (@($script:FakeFwRules | Where-Object {$_.Name -eq 'AGDNS-Compat-App-HTTPS' -and $_.Group -eq 'ThirdPartyCorp'})).Count -eq 1) 'IMP-06 R-002: Remove-FwCompatRule refuses foreign rule sharing AGDNS-Compat-* name'

# 29. Consolidation 1.2.2 (BUG-03): Invoke-Restore with missing conflict-backup.json preserves foreign user lines inside AGDNS_ALT_HOSTS markers
Reset-All
$script:AltHosts=$true
$null=Invoke-ResolveConflicts
$script:AltHosts=$false
$hActive2=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
$hInjected2=$hActive2 -replace '# AGDNS_ALT_HOSTS_END',"198.51.100.77 user-preserved-without-backup.local`r`n# AGDNS_ALT_HOSTS_END"
[IO.File]::WriteAllText($script:HostsFixture,$hInjected2,[Text.UTF8Encoding]::new($false))
if(Test-Path -LiteralPath $script:ConflictBackupPath){Remove-Item -LiteralPath $script:ConflictBackupPath -Force}
$restNoBackup=Invoke-Restore
$hAfterRestore=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
Check (($hAfterRestore -match '198\.51\.100\.77 user-preserved-without-backup\.local') -and ($hAfterRestore -match '# AGDNS_ALT') -and $restNoBackup.AltHostsSuspectsRetained -eq $true) 'O1-04 C122 BUG-03: Invoke-Restore without conflict-backup.json retains the whole AGDNS_ALT block (foreign line included) and reports AltHostsSuspectsRetained instead of deleting by marker'

# 29b. (O1-04) Firewall sweep without a readable conflict backup preserves AGDNS-Compat rules and reports them.
Reset-All
$script:FakeFwRules=@([pscustomobject]@{Name='AGDNS-Compat-App-HTTPS';DisplayName='AGDNS DoH Outbound Allow';Group='AGDNS';Direction='Outbound';Action='Allow';Enabled='True';Program='Any';Protocol='TCP';RemotePort='443';Profile='Any'})
$restFw=Invoke-Restore
Check (((@($script:FakeFwRules | Where-Object {$_.Name -eq 'AGDNS-Compat-App-HTTPS'}).Count -eq 1)) -and ($restFw.FirewallCompatSuspectsRetained -contains 'AGDNS-Compat-App-HTTPS')) 'O1-04: Invoke-Restore without conflict-backup.json preserves AGDNS-Compat firewall rule and reports it as suspect'

# 30. Deep Technical Hardening Audit 1.2.2 (Waves 1-5)
Reset-All
# 30.1 Test-IsAgDnsRuleSignature rejects DirectAccess / DNSSEC / IPsec / NameEncoding rules even with matching Comment/DisplayName
$daRule=[pscustomobject]@{Name='{da-rule}';Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers=@('193.233.112.67');DisplayName='AgDns 0123456789abcdef';Comment='AgDns:0123456789abcdef';DirectAccessDnsServers=@('fd00::1');DnsSecValidationRequired=$false}
$dnssecRule=[pscustomobject]@{Name='{dnssec-rule}';Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers=@('193.233.112.67');DisplayName='AgDns 0123456789abcdef';Comment='AgDns:0123456789abcdef';DnsSecValidationRequired=$true}
$cleanAgRule=[pscustomobject]@{Name='{clean-ag}';Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers=@('193.233.112.67');DisplayName='AgDns 0123456789abcdef';Comment='AgDns:0123456789abcdef'}
Check (!(Test-IsAgDnsRuleSignature $daRule) -and !(Test-IsAgDnsRuleSignature $dnssecRule) -and (Test-IsAgDnsRuleSignature $cleanAgRule)) 'Audit122-A: Test-IsAgDnsRuleSignature rejects DirectAccess and DNSSEC rules while accepting clean AgDns rule'

# 30.2 Read-ConflictBackup & Invoke-Restore fail closed on empty/null/corrupt conflict-backup.json
Reset-All
Initialize-StateDirectory
[IO.File]::WriteAllText($script:ConflictBackupPath,'',[Text.UTF8Encoding]::new($false))
$cbEmptyErr='';try{$null=Read-ConflictBackup}catch{$cbEmptyErr=$_.Exception.Message}
[IO.File]::WriteAllText($script:ConflictBackupPath,'null',[Text.UTF8Encoding]::new($false))
$cbNullErr='';try{$null=Read-ConflictBackup}catch{$cbNullErr=$_.Exception.Message}
$restoreCorruptCbErr='';try{$null=Invoke-Restore}catch{$restoreCorruptCbErr=$_.Exception.Message}
Check ($cbEmptyErr -match 'CONFLICT_BACKUP_INVALID' -and $cbNullErr -match 'CONFLICT_BACKUP_INVALID' -and $restoreCorruptCbErr -match 'CONFLICT_BACKUP_INVALID' -and (Test-Path -LiteralPath $script:ConflictBackupPath)) 'Audit122-A: Read-ConflictBackup and Invoke-Restore fail closed with CONFLICT_BACKUP_INVALID on empty/null backup and retain file'

# 30.3 Test-AltHostsBlockState rejects duplicate marker blocks and duplicate host keys inside block
Reset-All
$script:AltHosts=$true;$null=Invoke-ResolveConflicts;$script:AltHosts=$false
$hGood=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText($script:HostsFixture,($hGood+"`r`n# AGDNS_ALT_HOSTS_BEGIN`r`n142.250.1.10 daily-cloudcode-pa.googleapis.com # AGDNS_ALT`r`n# AGDNS_ALT_HOSTS_END`r`n"),[Text.UTF8Encoding]::new($false))
$stDupBlock=Get-Status
Check (!$stDupBlock.AltHostsActive -and $stDupBlock.AltHostsState -eq 'PartialOrDrifted') 'Audit122-B: Duplicate AGDNS_ALT_HOSTS blocks invalidate AltHostsActive (PartialOrDrifted)'
$hDupKey=$hGood -replace '# AGDNS_ALT_HOSTS_END',"203.0.113.88 daily-cloudcode-pa.googleapis.com # AGDNS_ALT`r`n# AGDNS_ALT_HOSTS_END"
[IO.File]::WriteAllText($script:HostsFixture,$hDupKey,[Text.UTF8Encoding]::new($false))
$stDupKey=Get-Status
Check (!$stDupKey.AltHostsActive -and $stDupKey.AltHostsState -eq 'PartialOrDrifted') 'Audit122-B: Duplicate host key inside AGDNS_ALT_HOSTS block invalidates AltHostsActive'

# 30.4 Diagnose detects extra shadowing IP returned by Windows resolver under AltHosts
[IO.File]::WriteAllText($script:HostsFixture,$hGood,[Text.UTF8Encoding]::new($false))
$origSysDiag2=(Get-Item function:Get-SystemAnswers).ScriptBlock
try{
 Set-Item -Path function:Get-SystemAnswers -Value { param($Domain) return @('142.250.1.10','203.0.113.55') }
 $diagExtra=Diagnose
 Check (!$diagExtra.Status.AltHostsActive -and $diagExtra.NrptEffective -match 'ALT_HOSTS_MISMATCH') 'Audit122-B: Diagnose fails ALT_HOSTS_MISMATCH when Windows resolver returns extra shadowing IP'
}finally{
 Set-Item -Path function:Get-SystemAnswers -Value $origSysDiag2
}
$null=Invoke-RollbackConflicts

# 30.3b (O2-03) ALT address age: exact block with aged UpdatedUtc is Stale (never verified);
# inside the term it is ActiveExact again; explicit Restore removes it and Enable transitions to managed DoH.
Reset-All
$script:AltHosts=$true;$null=Invoke-ResolveConflicts;$script:AltHosts=$false
$stFresh=Get-Status
Check ($stFresh.AltHostsActive -and $stFresh.AltHostsState -eq 'ActiveExact') 'O2-03 setup: freshly applied ALT block is ActiveExact'
$cbAge=Read-ConflictBackup;$cbAge.AltHosts.UpdatedUtc=([DateTime]::UtcNow.AddDays(-30).ToString('o'));Save-ConflictBackup $cbAge
$stStale=Get-Status
Check (!$stStale.AltHostsActive -and $stStale.AltHostsState -eq 'Stale') 'O2-03: aged ALT addresses are Stale and never AltHostsActive'
$cbAge2=Read-ConflictBackup;$cbAge2.AltHosts.UpdatedUtc=([DateTime]::UtcNow.AddDays(-1).ToString('o'));Save-ConflictBackup $cbAge2
$stFreshAgain=Get-Status
Check ($stFreshAgain.AltHostsActive -and $stFreshAgain.AltHostsState -eq 'ActiveExact') 'O2-03: ALT block inside the 7-day term is ActiveExact again'
$cbAge3=Read-ConflictBackup;$cbAge3.AltHosts.UpdatedUtc=([DateTime]::UtcNow.AddDays(-30).ToString('o'));Save-ConflictBackup $cbAge3
$null=Invoke-Restore
$dohSt=Enable-State $true $false
Check (([IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false)) -notmatch '# AGDNS_ALT_HOSTS_BEGIN') -and $dohSt.Active) 'O2-03: explicit Restore removes aged ALT block (backup-confirmed) and Enable transitions to managed DoH'

# 30.5 ResolveFirewall refuses foreign rule colliding with AGDNS-Compat-App-HTTPS name without overwriting
Reset-All
$script:FakeFwProfiles=@([pscustomobject]@{Name='Private';Enabled=$true;DefaultInboundAction='Block';DefaultOutboundAction='Block'})
$script:FakeFwRules=@([pscustomobject]@{Name='AGDNS-Compat-App-HTTPS';DisplayName='Foreign Same Name';Group='ThirdPartyCorp';Direction='Outbound';Action='Allow';Enabled='True';Program='Any';Protocol='TCP';RemotePort='443';Profile='Private'})
$script:ResolveFirewall=$true;$fwColErr=''
try{$null=Invoke-ResolveConflicts}catch{$fwColErr=$_.Exception.Message}
$script:ResolveFirewall=$false
Check ($fwColErr -match 'FIREWALL_OWNERSHIP_MISMATCH' -and (@($script:FakeFwRules | Where-Object {$_.Name -eq 'AGDNS-Compat-App-HTTPS' -and $_.Group -eq 'ThirdPartyCorp'})).Count -eq 1) 'Audit122-A: ResolveFirewall refuses foreign rule colliding with AGDNS-Compat-App-HTTPS name'

# 30.6 Read-State rethrows STATE_VERSION_UNSUPPORTED (not collapsed to STATE_INVALID) & validates Leases ExpiresUtcMs
Reset-All
Initialize-StateDirectory
[IO.File]::WriteAllText($script:StatePath,'{"Schema":99,"Owner":"0123456789abcdef0123456789abcdef","Phase":"Active","Protocol":"DoH","Template":"https://dns.adguard-dns.com/dns-query","Servers":["193.233.112.67"],"Targets":["daily-cloudcode-pa.googleapis.com"],"Rules":[{"Namespace":"daily-cloudcode-pa.googleapis.com","Name":"{11111111-1111-1111-1111-111111111111}"}],"Doh":[{"Server":"193.233.112.67","Template":"https://dns.adguard-dns.com/dns-query","Created":true,"Ownership":"Owned"}]}',[Text.UTF8Encoding]::new($false))
$verErr='';try{$null=Read-State}catch{$verErr=$_.Exception.Message}
Check ($verErr -match 'STATE_VERSION_UNSUPPORTED') 'Audit122-A: Read-State preserves STATE_VERSION_UNSUPPORTED instead of collapsing to STATE_INVALID'
[IO.File]::WriteAllText($script:StatePath,'{"Schema":2,"Owner":"0123456789abcdef0123456789abcdef","Phase":"Active","Protocol":"DoH","Template":"https://dns.adguard-dns.com/dns-query","Servers":["193.233.112.67"],"Targets":["daily-cloudcode-pa.googleapis.com"],"Rules":[{"Namespace":"daily-cloudcode-pa.googleapis.com","Name":"{11111111-1111-1111-1111-111111111111}"}],"Doh":[{"Server":"193.233.112.67","Template":"https://dns.adguard-dns.com/dns-query","Created":true,"Ownership":"Owned"}],"LeaseVersion":1,"LeaseManaged":true,"Leases":[{"Id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","Owner":"o1","ExpiresUtcMs":"not-a-number","Policy":"RestoreWhenUnreferenced"}]}',[Text.UTF8Encoding]::new($false))
$badLeaseErr='';try{$null=Read-State}catch{$badLeaseErr=$_.Exception.Message}
Check ($badLeaseErr -match 'STATE_INVALID' -and $badLeaseErr -match 'lease') 'Audit122-A: Read-State catches non-numeric Lease ExpiresUtcMs under PS 5.1 precedence'

# 30.7 Acquire-NativeLease refuses state written by newer WriterVersion
Reset-All
Initialize-StateDirectory
[IO.File]::WriteAllText($script:StatePath,'{"Schema":2,"WriterVersion":"9.9.9","Owner":"0123456789abcdef0123456789abcdef","Phase":"Active","Protocol":"DoH","Template":"https://dns.adguard-dns.com/dns-query","Servers":["193.233.112.67"],"Targets":["daily-cloudcode-pa.googleapis.com"],"Rules":[{"Namespace":"daily-cloudcode-pa.googleapis.com","Name":"{11111111-1111-1111-1111-111111111111}","Fingerprint":""}],"Doh":[{"Server":"193.233.112.67","Template":"https://dns.adguard-dns.com/dns-query","Created":true,"Ownership":"Owned"}],"LeaseVersion":1,"LeaseManaged":true,"Leases":[]}',[Text.UTF8Encoding]::new($false))
$origLeaseId=$LeaseId;$origLeaseOwner=$LeaseOwner;$origLeaseUntil=$LeaseUntilMs;$origTrust=$TrustProxy;$origWriter=$script:WriterVersion
try{
 $LeaseId='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';$LeaseOwner='owner-1';$LeaseUntilMs=[DateTimeOffset]::UtcNow.AddMinutes(5).ToUnixTimeMilliseconds();$TrustProxy=$true;$script:WriterVersion='1.2.2'
 $newerLeaseErr='';try{$null=Acquire-NativeLease}catch{$newerLeaseErr=$_.Exception.Message}
 Check ($newerLeaseErr -match 'JOURNAL_FROM_NEWER_VERSION') 'Audit122-A: Acquire-NativeLease refuses state written by newer WriterVersion'
}finally{
 $LeaseId=$origLeaseId;$LeaseOwner=$origLeaseOwner;$LeaseUntilMs=$origLeaseUntil;$TrustProxy=$origTrust;$script:WriterVersion=$origWriter
}

# 31. Final Hardening 1.2.2: HasDisconnectRollbackPending distinguishes PermanentCleanup-only backups from pending disconnect rollbacks
Reset-All
$script:FakeRules=@([pscustomobject]@{Name='{ffffffff-0000-0000-0000-000000000001}';Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='AG';Comment='AG_UNLOCKER_NRPT_V2'})
$script:ResolveNrpt=$true;$script:PermanentCleanup=$true
$null=Invoke-ResolveConflicts
$script:ResolveNrpt=$false;$script:PermanentCleanup=$false
$stPerm=Get-Status
Check ($stPerm.HasConflictBackup -and !$stPerm.HasDisconnectRollbackPending) 'Hardening122-FH: PermanentCleanup-only backup sets HasConflictBackup=true and HasDisconnectRollbackPending=false'

Reset-All
$script:FakeRules=@([pscustomobject]@{Name='{ffffffff-0000-0000-0000-000000000002}';Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='AG';Comment='AG_UNLOCKER_NRPT_V2'})
$script:ResolveNrpt=$true;$script:PermanentCleanup=$false
$null=Invoke-ResolveConflicts
$script:ResolveNrpt=$false
$stRest=Get-Status
Check ($stRest.HasConflictBackup -and $stRest.HasDisconnectRollbackPending) 'Hardening122-FH: RestoreOnDisconnect backup sets HasDisconnectRollbackPending=true'
$null=Invoke-RollbackConflicts

Reset-All
Initialize-StateDirectory
[IO.File]::WriteAllText($script:ConflictBackupPath,'{ corrupt-json',[Text.UTF8Encoding]::new($false))
$stBadCb=Get-Status
Check ($stBadCb.HasConflictBackup -and $stBadCb.HasDisconnectRollbackPending) 'Hardening122-FH: Corrupt conflict-backup.json fails closed with HasDisconnectRollbackPending=true'

# 32. AGDNS 1.2.4: Legacy 5-suffix Google scope migration + Browser Inject & automatic rollback on Invoke-Restore
Reset-All
$legacy5=@('.google.com','.googleapis.com','.gstatic.com','.googleusercontent.com','.google')
Check ((Test-KnownScope (@($script:CoreHosts)+$legacy5)) -and (Test-KnownScope (@($script:CoreHosts)+@($script:GoogleNamespaces))) -and !(Test-KnownScope (@($script:CoreHosts)+@('.google.com','.goog')))) '1.2.4 scope: Test-KnownScope accepts both legacy 5-suffix and current 14-suffix Google sets while refusing partial subsets'

$origSvcFn=if(Test-Path function:Invoke-EngineService){${function:Invoke-EngineService}}else{$null}
$origEngSvc=$script:EngineService
try{
 $script:EngineService=$true
 $script:LastBrowserSvcOp=$null;$script:LastBrowserSvcPayload=$null;$script:BrowserSvcFail=$false
 function Invoke-EngineService([string]$Op,$Payload){
  $script:LastBrowserSvcOp=$Op;$script:LastBrowserSvcPayload=$Payload
  if($Op -eq 'browser-inject'){
   if($script:BrowserSvcFail){return [pscustomobject]@{Ok=$false;Code='BROWSER_POLICY_FOREIGN_CONFLICT';Detail='HKLM\SOFTWARE\Policies\Google\Chrome\DnsOverHttpsMode'}}
   return [pscustomobject]@{Ok=$true;Code='BROWSER_INJECT_APPLIED';Detail='applied';RequiresRestart=$false;AppliedBrowserIds=@($Payload.BrowserIds);RestartRequiredBrowserIds=@()}
  }
  if($Op -eq 'browser-rollback'){
   if(Test-Path -LiteralPath (Get-BrowserPolicyBackupPath)){Remove-Item -LiteralPath (Get-BrowserPolicyBackupPath) -Force}
   return [pscustomobject]@{Ok=$true;Code='BROWSER_INJECT_ROLLED_BACK';Detail='rolled back';RolledBackBrowserIds=@('chrome');DriftedKeysRetained=@()}
  }
  if($origSvcFn){return (& $origSvcFn $Op $Payload)}
  return $null
 }
 $BrowserIds=@('chrome','edge');$BrowserQuicCompat=$false;$FirefoxDirect=$false
 $injOut=Invoke-BrowserInject
 Check ($injOut.Code -eq 'BROWSER_INJECT_APPLIED' -and $script:LastBrowserSvcOp -eq 'browser-inject' -and $script:LastBrowserSvcPayload.FirefoxSplitMode -eq $true -and $script:LastBrowserSvcPayload.MachineRoot -eq $script:Root) '1.2.4 engine: Invoke-BrowserInject forwards payload over EngineService and returns BROWSER_INJECT_APPLIED'

 $script:BrowserSvcFail=$true;$foreignErr=''
 try{$null=Invoke-BrowserInject}catch{$foreignErr=$_.Exception.Message}
 $script:BrowserSvcFail=$false
 Check ($foreignErr -match 'BROWSER_POLICY_FOREIGN_CONFLICT') '1.2.4 engine: Invoke-BrowserInject fails closed on BROWSER_POLICY_FOREIGN_CONFLICT'

 # Automatic browser policy rollback inside Invoke-Restore when browser-policy-backup.json exists
 Reset-All;Initialize-StateDirectory
 Enable-State $true $false | Out-Null
 [IO.File]::WriteAllText((Get-BrowserPolicyBackupPath),'{"Schema":1,"AppliedBrowsers":[{"BrowserId":"chrome"}]}',[Text.UTF8Encoding]::new($false))
 $script:LastBrowserSvcOp=$null
 $restBr=Invoke-Restore
 Check ($restBr.Code -eq 'ROLLED_BACK' -and $script:LastBrowserSvcOp -eq 'browser-rollback' -and $restBr.BrowserRollback.Code -eq 'BROWSER_INJECT_ROLLED_BACK' -and !(Test-Path -LiteralPath (Get-BrowserPolicyBackupPath))) '1.2.4 engine: Invoke-Restore automatically rolls back browser-policy-backup.json while keeping state.json clean'
}finally{
 $script:EngineService=$origEngSvc
 if($origSvcFn){Set-Item -Path function:Invoke-EngineService -Value $origSvcFn}
}

# T-W2b: 20-rule Invoke-Restore without conflict-backup.json and without AGDNS-Compat-* skips NetSecurity (0 Get-NetFirewallRule calls)
Reset-All
$script:Targets=@($script:CoreHosts)+@($script:GeminiHosts)+@($script:GoogleNamespaces)
$ans18=@{}
foreach($h in @(Get-Hosts $script:Targets)){$ans18[$h]=@('142.250.1.10');$script:SysAnswers[$h]=@('142.250.1.10')}
$script:FakeNet=[pscustomobject]@{
 Candidates=@(
  [pscustomobject]@{Server='94.140.14.14';Template=[string]$script:Template;DohValidated=$true;PlainValidated=$false;Validated=$true;TargetAnswers=[pscustomobject]$ans18;TargetValidatedAddresses=[pscustomobject]$ans18},
  [pscustomobject]@{Server='94.140.15.15';Template=[string]$script:Template;DohValidated=$true;PlainValidated=$false;Validated=$true;TargetAnswers=[pscustomobject]$ans18;TargetValidatedAddresses=[pscustomobject]$ans18}
 )
}
$en18=Enable-State $true $false
Check ($en18.Active -and $script:FakeRules.Count -eq 20 -and (Same-Set @($script:FakeRules | ForEach-Object {$_.Namespace}) $script:Targets)) '1.2.5: 20-rule bridge covers every current Core, Gemini and browser target'
$script:FwRuleQueryCalls=0
$rest18=Invoke-Restore
Check ($en18.Active -and $rest18.Code -eq 'ROLLED_BACK' -and $script:FakeRules.Count -eq 0 -and $script:FakeDoh.Count -eq 0 -and $script:FwRuleQueryCalls -eq 0) '1.2.4.2 T-W2b: 20-rule Invoke-Restore without conflict-backup or AGDNS-Compat registry rules makes 0 NetSecurity calls'

# INV-01: an external writer can race even after restore preflight.
Reset-All
$null=Enable-State $true $false
$script:foreignName=$script:FakeRules[0].Name
$script:changed=$false
function Invoke-EngineCheckpoint([string]$Phase){
 if($Phase -eq 'BeforeRemoveRule' -and !$script:changed){
  $script:changed=$true
  $script:FakeRules[0].Comment='Administrator'
  $script:FakeRules[0].NameServers=@('9.9.9.9')
 }
}
$msg=''
try{$result=Restore-State (Read-State);$msg=$result.Code}catch{$msg=$_.Exception.Message}
Write-Output ("Late NRPT drift result="+$msg+" retained="+$script:FakeRules.Count)
Check ($msg -like 'OWNED_RULE_CHANGED*' -and @($script:FakeRules|Where-Object {$_.Name -eq $script:foreignName -and $_.Comment -eq 'Administrator'}).Count -eq 1) 'Late NRPT change preserved'

# 33. R2 F05 (control + double): hosts cleanup preserves independent edits, duplicates, order, and rollbackability
Reset-All
$f05Utf=[Text.UTF8Encoding]::new($false)
$f05PrevPath=Join-Path $script:Root 'conflict-backup.previous.json'
$f05Start="127.0.0.1 localhost`r`n192.0.2.1 daily-cloudcode-pa.googleapis.com keep.old # first`r`n"
[IO.File]::WriteAllText($script:HostsFixture,$f05Start,$f05Utf)
$f05StartSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
$script:ResolveHosts=$true
try{
 $f05CtrlA=Invoke-ResolveConflicts
}finally{
 $script:ResolveHosts=$false
}
$f05CtrlMid=[IO.File]::ReadAllText($script:HostsFixture,$f05Utf)
Check ($f05CtrlA.Code -eq 'CONFLICT_RESOLVED' -and $f05CtrlMid -ceq "127.0.0.1 localhost`r`n192.0.2.1 keep.old # first`r`n" -and (Test-Path -LiteralPath $script:ConflictBackupPath)) 'R2 F05 (control): hosts resolve strips target and saves conflict-backup.json'
$f05CtrlRb=Invoke-RollbackConflicts
$f05CtrlAfterSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
Check ($f05CtrlRb.Code -eq 'CONFLICT_ROLLBACK_DONE' -and $f05CtrlAfterSha -ceq $f05StartSha -and !(Test-Path -LiteralPath $script:ConflictBackupPath) -and !(Test-Path -LiteralPath $f05PrevPath)) 'R2 F05 (control): rollback restores exact original bytes/CRLF and cleans backups'

# R2 F05 (double): independent edit between two ResolveHosts calls must never be destroyed on rollback
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,$f05Start,$f05Utf)
$f05DblA=$null;$f05DblB=$null;$f05DblBErr='';$f05DblRb=$null;$f05DblRbErr=''
$script:ResolveHosts=$true
try{
 $f05DblA=Invoke-ResolveConflicts
 [IO.File]::AppendAllText($script:HostsFixture,"192.0.2.2 keep.new`r`n192.0.2.3 cloudcode-pa.googleapis.com`r`n",$f05Utf)
 try{$f05DblB=Invoke-ResolveConflicts}catch{$f05DblBErr=$_.Exception.Message}
}finally{
 $script:ResolveHosts=$false
}
$f05DblMid=[IO.File]::ReadAllText($script:HostsFixture,$f05Utf)
Check ($f05DblA.Code -eq 'CONFLICT_RESOLVED' -and $f05DblMid -match '192\.0\.2\.2 keep\.new') 'R2 F05 (double): independent keep.new survives second ResolveHosts'
if($f05DblBErr){
 Check ($f05DblBErr -match 'HOSTS_CONFLICT' -and $f05DblMid -match '192\.0\.2\.3 cloudcode-pa\.googleapis\.com' -and (Test-Path -LiteralPath $script:ConflictBackupPath)) 'R2 F05 (double): refused second ResolveHosts preserves new edits and backup'
}
try{$f05DblRb=Invoke-RollbackConflicts}catch{$f05DblRbErr=$_.Exception.Message}
$f05DblAfter=[IO.File]::ReadAllText($script:HostsFixture,$f05Utf)
$f05DblHasKeepNew=$f05DblAfter -match '192\.0\.2\.2 keep\.new'
$f05DblSafeOk=if($f05DblRbErr){
 ($f05DblRbErr -match 'HOSTS_CONFLICT') -and $f05DblHasKeepNew -and (Test-Path -LiteralPath $script:ConflictBackupPath)
}else{
 $f05DblHasKeepNew -and
 ($f05DblAfter -match '192\.0\.2\.1 daily-cloudcode-pa\.googleapis\.com keep\.old # first') -and
 ($f05DblAfter -match '192\.0\.2\.3 cloudcode-pa\.googleapis\.com') -and
 !(Test-Path -LiteralPath $script:ConflictBackupPath)
}
Check $f05DblSafeOk ('R2 F05 (double): rollback never destroys keep.new or drops cloudcode-pa.googleapis.com/backups (bErr='+$f05DblBErr+' rbErr='+$f05DblRbErr+' backup='+(Test-Path -LiteralPath $script:ConflictBackupPath)+' hasKeepNew='+$f05DblHasKeepNew+')')

# R2 F05 (double-duplicates-order): duplicate lines and relative order survive double cleanup + rollback
Reset-All
$f05DupStart="127.0.0.1 localhost`r`n127.0.0.1 dup.local`r`n192.0.2.1 daily-cloudcode-pa.googleapis.com keep.old # first`r`n127.0.0.1 dup.local # second`r`n"
[IO.File]::WriteAllText($script:HostsFixture,$f05DupStart,$f05Utf)
$f05DupBErr='';$f05DupRbErr=''
$script:ResolveHosts=$true
try{
 $null=Invoke-ResolveConflicts
 [IO.File]::AppendAllText($script:HostsFixture,"192.0.2.2 keep.new`r`n192.0.2.3 cloudcode-pa.googleapis.com`r`n",$f05Utf)
 try{$null=Invoke-ResolveConflicts}catch{$f05DupBErr=$_.Exception.Message}
}finally{
 $script:ResolveHosts=$false
}
try{$null=Invoke-RollbackConflicts}catch{$f05DupRbErr=$_.Exception.Message}
$f05DupAfter=[IO.File]::ReadAllText($script:HostsFixture,$f05Utf)
$f05DupLines=@($f05DupAfter -split "\r?\n" | Where-Object {$_})
$f05IdxDup1=$f05DupLines.IndexOf('127.0.0.1 dup.local')
$f05IdxDup2=$f05DupLines.IndexOf('127.0.0.1 dup.local # second')
$f05IdxKeepNew=$f05DupLines.IndexOf('192.0.2.2 keep.new')
$f05DupSafe=($f05IdxDup1 -ge 0 -and $f05IdxDup2 -gt $f05IdxDup1 -and $f05IdxKeepNew -ge 0) -and (
 ($f05DupRbErr -match 'HOSTS_CONFLICT' -and (Test-Path -LiteralPath $script:ConflictBackupPath)) -or
 (!$f05DupRbErr -and ($f05DupAfter -match '192\.0\.2\.1 daily-cloudcode-pa\.googleapis\.com keep\.old # first') -and ($f05DupAfter -match '192\.0\.2\.3 cloudcode-pa\.googleapis\.com'))
)
Check $f05DupSafe ('R2 F05 (double-duplicates-order): duplicates, order, and keep.new survive double resolve + rollback (bErr='+$f05DupBErr+' rbErr='+$f05DupRbErr+')')

# R2 F05 (rollback-after-drift): independent edit after ResolveHosts is preserved and backup stays usable
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,$f05Start,$f05Utf)
$script:ResolveHosts=$true
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveHosts=$false}
[IO.File]::WriteAllText($script:HostsFixture,"127.0.0.1 localhost`r`n192.0.2.1 keep.old # edited-by-admin`r`n192.0.2.9 admin-added.local`r`n",$f05Utf)
$f05DriftRbErr=''
try{$null=Invoke-RollbackConflicts}catch{$f05DriftRbErr=$_.Exception.Message}
$f05DriftAfter=[IO.File]::ReadAllText($script:HostsFixture,$f05Utf)
Check ($f05DriftRbErr -match 'HOSTS_CONFLICT' -and $f05DriftAfter -match 'keep\.old # edited-by-admin' -and $f05DriftAfter -match 'admin-added\.local' -and (Test-Path -LiteralPath $script:ConflictBackupPath)) 'R2 F05 (rollback-after-drift): independent post-resolve edit preserved and backup retained'

# R2 F05 (double-no-drift): sequential ResolveHosts over two disjoint targets without external drift restores exact original SHA
Reset-All
$f05SeqStart="127.0.0.1 localhost`r`n192.0.2.1 daily-cloudcode-pa.googleapis.com`r`n192.0.2.2 cloudcode-pa.googleapis.com`r`n"
[IO.File]::WriteAllText($script:HostsFixture,$f05SeqStart,$f05Utf)
$f05SeqSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
$script:Targets=@('daily-cloudcode-pa.googleapis.com')
$script:ResolveHosts=$true
try{
 $null=Invoke-ResolveConflicts
 $script:Targets=@('cloudcode-pa.googleapis.com')
 $null=Invoke-ResolveConflicts
}finally{
 $script:ResolveHosts=$false
}
$f05SeqRbErr=''
try{$null=Invoke-RollbackConflicts}catch{$f05SeqRbErr=$_.Exception.Message}
$f05SeqAfterSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
Check ((!$f05SeqRbErr -and $f05SeqAfterSha -ceq $f05SeqSha -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) -or ($f05SeqRbErr -match 'HOSTS_CONFLICT' -and (Test-Path -LiteralPath $script:ConflictBackupPath))) ('R2 F05 (double-no-drift): sequential cleanups without drift restore exact SHA or refuse safely (rbErr='+$f05SeqRbErr+')')

# 34. R2 F10 (blank, empty, interrupted, byte[] 0/1/many): empty byte[] typing & idempotent interrupted rollback
# R2 F10 (byte-typing): 0, 1, and many bytes preserve [byte[]] and unambiguous SHA-256
Reset-All
$f10ShaEmpty=''
$f10ShaOne=''
$f10ShaMany=''
$f10BytesEmpty=$null
$f10ErrTyping=''
try{
 $f10BytesEmpty=Build-HostsBytesFromItems @() $false "`r`n" $false
 $f10ShaEmpty=Get-BytesSha256Hex ([byte[]]@())
 $f10ShaOne=Get-BytesSha256Hex ([byte[]]@(0x61))
 $f10ShaMany=Get-BytesSha256Hex ([byte[]]@(0x61,0x62,0x63))
}catch{
 $f10ErrTyping=$_.Exception.Message
}
Check (!$f10ErrTyping -and $f10BytesEmpty -is [byte[]] -and $f10BytesEmpty.Length -eq 0 -and $f10ShaEmpty -ceq 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855' -and $f10ShaOne -ceq 'CA978112CA1BBDCAFAC231B39A23DC4DA786EFF8147C4E72B9807785AFEE48BB' -and $f10ShaMany -ceq 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD') ('R2 F10 (byte-typing): 0/1/many bytes keep byte[] and valid SHA-256 (err='+$f10ErrTyping+')')

# R2 F10 (blank): Read-HostsRawInfo on 0-byte and 1-byte hosts files
Reset-All
$f10BlankErr=''
$f10BlankInfo=$null
$f10OneInfo=$null
try{
 [IO.File]::WriteAllBytes($script:HostsFixture,[byte[]]@())
 $f10BlankInfo=Read-HostsRawInfo $script:HostsFixture
 [IO.File]::WriteAllBytes($script:HostsFixture,[byte[]]@(0x23))
 $f10OneInfo=Read-HostsRawInfo $script:HostsFixture
}catch{
 $f10BlankErr=$_.Exception.Message
}
Check (!$f10BlankErr -and $null -ne $f10BlankInfo -and $f10BlankInfo.RawBytes -is [byte[]] -and $f10BlankInfo.RawBytes.Length -eq 0 -and $f10BlankInfo.Sha256 -ceq 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855' -and $null -ne $f10OneInfo -and $f10OneInfo.RawBytes.Length -eq 1) ('R2 F10 (blank): Read-HostsRawInfo handles 0-byte and 1-byte hosts files (err='+$f10BlankErr+')')

# R2 F10 (empty): removing the sole target line yields 0-byte file and rolls back byte-for-byte
Reset-All
$f10EmptyStart="192.0.2.1 daily-cloudcode-pa.googleapis.com`r`n"
[IO.File]::WriteAllText($script:HostsFixture,$f10EmptyStart,$f05Utf)
$f10EmptyOrigSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
$f10EmptyErr='';$f10EmptyMidLen=-1;$f10EmptyRb=$null
$script:ResolveHosts=$true
try{
 $null=Invoke-ResolveConflicts
 $f10EmptyMidLen=([IO.File]::ReadAllBytes($script:HostsFixture)).Length
}catch{
 $f10EmptyErr=$_.Exception.Message
}finally{
 $script:ResolveHosts=$false
}
if(!$f10EmptyErr){
 try{$f10EmptyRb=Invoke-RollbackConflicts}catch{$f10EmptyErr=$_.Exception.Message}
}
$f10EmptyAfterSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
Check (!$f10EmptyErr -and $f10EmptyMidLen -eq 0 -and $null -ne $f10EmptyRb -and $f10EmptyRb.Code -eq 'CONFLICT_ROLLBACK_DONE' -and $f10EmptyAfterSha -ceq $f10EmptyOrigSha -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 F10 (empty): removing sole line writes 0 bytes and rolls back exact SHA (err='+$f10EmptyErr+' midLen='+$f10EmptyMidLen+')')

# R2 F10 (interrupted): rollback when hosts already matches proven original SHA confirms restored without duplicate insert
Reset-All
$f10IntStart="127.0.0.1 localhost`r`n192.0.2.1 daily-cloudcode-pa.googleapis.com`r`n"
[IO.File]::WriteAllText($script:HostsFixture,$f10IntStart,$f05Utf)
$f10IntOrigSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
$script:ResolveHosts=$true
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveHosts=$false}
# Simulate interrupted rollback: original bytes are already restored on disk while conflict-backup.json remains.
[IO.File]::WriteAllText($script:HostsFixture,$f10IntStart,$f05Utf)
$f10IntRbErr='';$f10IntRb=$null
try{$f10IntRb=Invoke-RollbackConflicts}catch{$f10IntRbErr=$_.Exception.Message}
$f10IntAfter=[IO.File]::ReadAllText($script:HostsFixture,$f05Utf)
$f10IntAfterSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
$f10IntCount=@([regex]::Matches($f10IntAfter,'daily-cloudcode-pa\.googleapis\.com')).Count
Check (!$f10IntRbErr -and $null -ne $f10IntRb -and $f10IntRb.Code -eq 'CONFLICT_ROLLBACK_DONE' -and $f10IntCount -eq 1 -and $f10IntAfterSha -ceq $f10IntOrigSha -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 F10 (interrupted): already-restored original SHA confirms without duplicate line (count='+$f10IntCount+' err='+$f10IntRbErr+')')

# R2 F10 (interrupted-preserves-other-records): confirming hosts preimage must not drop PermanentCleanup NRPT records
Reset-All
$script:FakeRules=@([pscustomobject]@{Name='{f1000000-0000-0000-0000-000000000001}';Namespace=@('cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='Perm';Comment='AG_UNLOCKER_NRPT_V2'})
[IO.File]::WriteAllText($script:HostsFixture,$f10IntStart,$f05Utf)
$script:ResolveNrpt=$true;$script:PermanentCleanup=$true
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveNrpt=$false;$script:PermanentCleanup=$false}
$script:ResolveHosts=$true
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveHosts=$false}
[IO.File]::WriteAllText($script:HostsFixture,$f10IntStart,$f05Utf)
$f10MixErr=''
try{$null=Invoke-RollbackConflicts -OnlyRestoreOnDisconnect}catch{$f10MixErr=$_.Exception.Message}
$f10MixCb=Read-ConflictBackup
$f10MixAfter=[IO.File]::ReadAllText($script:HostsFixture,$f05Utf)
$f10MixCount=@([regex]::Matches($f10MixAfter,'daily-cloudcode-pa\.googleapis\.com')).Count
Check (!$f10MixErr -and $f10MixCount -eq 1 -and $null -ne $f10MixCb -and @($f10MixCb.NrptRules).Count -eq 1 -and @($f10MixCb.HostsEntries).Count -eq 0) ('R2 F10 (interrupted-preserves-other-records): PermanentCleanup NRPT entry kept while interrupted hosts confirmed without duplicate (count='+$f10MixCount+' err='+$f10MixErr+')')

# 35. R2 F06 (alt, altfail, in-place held stream, foreign block, readonly, locked): byte-exact AltHosts contract
# R2 F06 (alt): UTF-8 BOM, LF, comment, and missing final newline survive AltHosts enable + rollback byte-for-byte
Reset-All
$f06UtfBom=[Text.UTF8Encoding]::new($true)
$f06Start="127.0.0.1 localhost`n# keep"
[IO.File]::WriteAllText($script:HostsFixture,$f06Start,$f06UtfBom)
$f06OrigBytes=[IO.File]::ReadAllBytes($script:HostsFixture)
$f06OrigSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
$f06AltErr='';$f06AltRb=$null
$script:AltHosts=$true
try{
 $f06AltRes=Invoke-ResolveConflicts
}catch{
 $f06AltErr=$_.Exception.Message
}finally{
 $script:AltHosts=$false
}
if(!$f06AltErr){
 try{$f06AltRb=Invoke-RollbackConflicts}catch{$f06AltErr=$_.Exception.Message}
}
$f06AfterBytes=[IO.File]::ReadAllBytes($script:HostsFixture)
$f06AfterSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
$f06HasBom=($f06AfterBytes.Length -ge 3 -and $f06AfterBytes[0] -eq 0xEF -and $f06AfterBytes[1] -eq 0xBB -and $f06AfterBytes[2] -eq 0xBF)
Check (!$f06AltErr -and $f06HasBom -and $f06AfterSha -ceq $f06OrigSha -and $f06AfterBytes.Length -eq $f06OrigBytes.Length -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 F06 (alt): BOM, LF, comment, and missing final newline preserved byte-for-byte (err='+$f06AltErr+' bom='+$f06HasBom+' origLen='+$f06OrigBytes.Length+' afterLen='+$f06AfterBytes.Length+')')

# R2 F06 (altfail): exception immediately after physical hosts write MUST retain intent and backup so rollback recovers exact bytes
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,$f06Start,$f06UtfBom)
$f06OrigSha2=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
$f06OrigWriter=${function:Write-HostsLinesAtomic}
$f06FailErr=''
try{
 function Write-HostsLinesAtomic([string]$HostsFile,[string[]]$Lines,[byte[]]$RawBytes=$null,[string]$ExpectedOrigSha256=''){
  & $f06OrigWriter $HostsFile $Lines -RawBytes $RawBytes -ExpectedOrigSha256 $ExpectedOrigSha256
  throw 'LAB_AFTER_REPLACE'
 }
 $script:AltHosts=$true
 try{$null=Invoke-ResolveConflicts}catch{$f06FailErr=$_.Exception.Message}
}finally{
 $script:AltHosts=$false
 Set-Item -Path function:Write-HostsLinesAtomic -Value $f06OrigWriter
}
$f06MidText=[IO.File]::ReadAllText($script:HostsFixture,$f06UtfBom)
$f06HasBlock=$f06MidText -match '# AGDNS_ALT_HOSTS_BEGIN'
$f06CbKept=Test-Path -LiteralPath $script:ConflictBackupPath
$f06CbObj=if($f06CbKept){Read-ConflictBackup}else{$null}
$f06IntentKept=($null -ne $f06CbObj -and $null -ne $f06CbObj.AltHosts -and [bool]$f06CbObj.AltHosts.Active)
Check ($f06FailErr -match 'LAB_AFTER_REPLACE' -and $f06HasBlock -and $f06CbKept -and $f06IntentKept) ('R2 F06 (altfail): exception after write retains conflict-backup.json and AltHosts intent (err='+$f06FailErr+' hasBlock='+$f06HasBlock+' backup='+$f06CbKept+' intent='+$f06IntentKept+')')
if($f06CbKept -and $f06IntentKept){
 $null=Invoke-RollbackConflicts
 $f06RecSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
 Check ($f06RecSha -ceq $f06OrigSha2 -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'R2 F06 (altfail-recover): rollback after altfail restores exact original SHA and cleans backup'
}

# R2 F06 (inplace-version-check): in-place fallback under ReadWrite holder enforces ExpectedOrigSha256 on held stream
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,$f06Start,$f06UtfBom)
$f06StaleSha='0000000000000000000000000000000000000000000000000000000000000000'
$f06Hold=[IO.FileStream]::new($script:HostsFixture,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
$f06InplaceErr=''
try{
 $f06NewBytes=$f06UtfBom.GetBytes("127.0.0.1 localhost`n203.0.113.10 bad.local")
 try{Write-HostsLinesAtomic $script:HostsFixture @() -RawBytes $f06NewBytes -ExpectedOrigSha256 $f06StaleSha}catch{$f06InplaceErr=$_.Exception.Message}
}finally{
 $f06Hold.Dispose()
}
$f06AfterInplace=[IO.File]::ReadAllText($script:HostsFixture,$f06UtfBom)
Check ($f06InplaceErr -match 'HOSTS_CONFLICT' -and $f06AfterInplace -ceq $f06Start) ('R2 F06 (inplace-version-check): held-stream in-place fallback refuses stale ExpectedOrigSha256 without overwriting (err='+$f06InplaceErr+')')

# R2 F06 (foreign-block-preserved): foreign entry inside AltHosts block survives rollback with BOM/LF/no trailing newline preserved
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,$f06Start,$f06UtfBom)
$script:AltHosts=$true
try{$null=Invoke-ResolveConflicts}finally{$script:AltHosts=$false}
$f06CurRaw=Read-HostsRawInfo $script:HostsFixture
$f06WithForeign=$f06CurRaw.Lines | ForEach-Object {
 if(([string]$_.Text).Trim() -eq '# AGDNS_ALT_HOSTS_END'){
  [pscustomobject]@{Text='198.51.100.42 user-foreign-lf.local';Ending=$f06CurRaw.Newline}
 }
 $_
}
$f06ForeignBytes=Build-HostsBytesFromItems @($f06WithForeign) $f06CurRaw.HasBom $f06CurRaw.Newline $f06CurRaw.EndsWithNewline
[IO.File]::WriteAllBytes($script:HostsFixture,$f06ForeignBytes)
$null=Invoke-RollbackConflicts
$f06FbAfterBytes=[IO.File]::ReadAllBytes($script:HostsFixture)
$f06FbHasBom=($f06FbAfterBytes.Length -ge 3 -and $f06FbAfterBytes[0] -eq 0xEF -and $f06FbAfterBytes[1] -eq 0xBB -and $f06FbAfterBytes[2] -eq 0xBF)
$f06FbAfterText=$f06UtfBom.GetString($f06FbAfterBytes,$(if($f06FbHasBom){3}else{0}),$(if($f06FbHasBom){$f06FbAfterBytes.Length-3}else{$f06FbAfterBytes.Length}))
Check ($f06FbHasBom -and ($f06FbAfterText -match '198\.51\.100\.42 user-foreign-lf\.local') -and ($f06FbAfterText -notmatch '# AGDNS_ALT') -and !$f06FbAfterText.Contains("`r`n")) 'R2 F06 (foreign-block-preserved): foreign line preserved without adding CRLF or dropping BOM'

# R2 F06 (readonly-and-locked): ReadOnly preserves attr + SHA; exclusively locked hosts refuses safely without leaving active intent
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,$f06Start,$f06UtfBom)
$f06RoSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
[IO.File]::SetAttributes($script:HostsFixture,([IO.File]::GetAttributes($script:HostsFixture) -bor [IO.FileAttributes]::ReadOnly))
$f06RoErr=''
try{
 $script:AltHosts=$true
 try{$null=Invoke-ResolveConflicts}finally{$script:AltHosts=$false}
 $f06RoAttrMid=([IO.File]::GetAttributes($script:HostsFixture) -band [IO.FileAttributes]::ReadOnly) -ne 0
 $null=Invoke-RollbackConflicts
 $f06RoAttrAfter=([IO.File]::GetAttributes($script:HostsFixture) -band [IO.FileAttributes]::ReadOnly) -ne 0
 $f06RoShaAfter=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
 Check ($f06RoAttrMid -and $f06RoAttrAfter -and $f06RoShaAfter -ceq $f06RoSha -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'R2 F06 (readonly): AltHosts apply + rollback preserves ReadOnly attribute and exact BOM/LF SHA'
}finally{
 if(Test-Path -LiteralPath $script:HostsFixture){
  [IO.File]::SetAttributes($script:HostsFixture,([IO.File]::GetAttributes($script:HostsFixture) -band (-bnot [IO.FileAttributes]::ReadOnly)))
 }
}

Reset-All
[IO.File]::WriteAllText($script:HostsFixture,$f06Start,$f06UtfBom)
$f06LockErr=''
$f06ExLock=[IO.FileStream]::new($script:HostsFixture,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
try{
 $script:AltHosts=$true
 try{$null=Invoke-ResolveConflicts}catch{$f06LockErr=$_.Exception.Message}finally{$script:AltHosts=$false}
}finally{
 $f06ExLock.Dispose()
}
$f06LockAfter=[IO.File]::ReadAllText($script:HostsFixture,$f06UtfBom)
$f06LockCb=if(Test-Path -LiteralPath $script:ConflictBackupPath){Read-ConflictBackup}else{$null}
$f06LockIntentActive=($null -ne $f06LockCb -and $null -ne $f06LockCb.AltHosts -and [bool]$f06LockCb.AltHosts.Active)
Check ($f06LockErr -ne '' -and $f06LockAfter -ceq $f06Start -and !$f06LockIntentActive) ('R2 F06 (locked): exclusive file lock refuses cleanly without mutating hosts or leaving false Active intent (err='+$f06LockErr+' intent='+$f06LockIntentActive+')')

# R2 F06 (tampered-alt-preimage): tampered AltHosts.PreimageBase64 fails rollback and MUST keep AltHosts.Active=true and conflict-backup.json
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,$f06Start,$f06UtfBom)
$script:AltHosts=$true
try{$null=Invoke-ResolveConflicts}finally{$script:AltHosts=$false}
$f06MidAltSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
$f06TamperCb=Read-ConflictBackup
$f06TamperCb.AltHosts.PreimageBase64=[Convert]::ToBase64String($f06UtfBom.GetBytes('TAMPERED'))
Save-ConflictBackup $f06TamperCb
$f06TamperErr=''
try{$null=Invoke-RollbackConflicts}catch{$f06TamperErr=$_.Exception.Message}
$f06AfterTamperCb=if(Test-Path -LiteralPath $script:ConflictBackupPath){Read-ConflictBackup}else{$null}
$f06AfterTamperSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
Check ($f06TamperErr -match 'HOSTS_CONFLICT' -and $f06AfterTamperSha -ceq $f06MidAltSha -and $null -ne $f06AfterTamperCb -and $null -ne $f06AfterTamperCb.AltHosts -and [bool]$f06AfterTamperCb.AltHosts.Active -and @($f06AfterTamperCb.AltHosts.Applied).Count -gt 0) ('R2 F06 (tampered-alt-preimage): failed AltHosts preimage SHA retains Active=true and Applied entries (err='+$f06TamperErr+' active='+$(if($f06AfterTamperCb -and $f06AfterTamperCb.AltHosts){$f06AfterTamperCb.AltHosts.Active}else{'NULL'})+')')

# 36. R2 F07 (doh): Set-DnsClientDohServerAddress failure after mutation distinguishes original/expected/third/unreadable states
# R2 F07 (doh-after-set): Set mutates DoH then throws LAB_AFTER_SET -> backup retained, rollback restores original
Reset-All
$script:FakeDoh=@([pscustomobject]@{ServerAddress='94.140.14.14';DohTemplate='https://other.invalid/query';AllowFallbackToUdp=$true;AutoUpgrade=$false})
$f07OrigSetDoh=${function:Set-DnsClientDohServerAddress}
$f07OrigGetDoh=${function:Get-Doh}
$f07AfterSetErr=''
try{
 function Set-DnsClientDohServerAddress {
  [CmdletBinding()] param($ServerAddress,$DohTemplate,[bool]$AllowFallbackToUdp,[bool]$AutoUpgrade)
  $script:FakeDoh[0].DohTemplate=$DohTemplate
  $script:FakeDoh[0].AllowFallbackToUdp=$AllowFallbackToUdp
  $script:FakeDoh[0].AutoUpgrade=$AutoUpgrade
  throw 'LAB_AFTER_SET'
 }
 $script:ResolveDoh=$true
 try{$null=Invoke-ResolveConflicts}catch{$f07AfterSetErr=$_.Exception.Message}finally{$script:ResolveDoh=$false}
}finally{
 Set-Item -Path function:Set-DnsClientDohServerAddress -Value $f07OrigSetDoh
}
$f07CbKept=Test-Path -LiteralPath $script:ConflictBackupPath
Check ($f07AfterSetErr -match 'LAB_AFTER_SET' -and $f07CbKept -and $script:FakeDoh[0].DohTemplate -ceq 'https://dns.adguard-dns.com/dns-query' -and $script:FakeDoh[0].AutoUpgrade -and !$script:FakeDoh[0].AllowFallbackToUdp) ('R2 F07 (doh-after-set): mutated DoH after throw retains backup (err='+$f07AfterSetErr+' backup='+$f07CbKept+')')
if($f07CbKept){
 $null=Invoke-RollbackConflicts
 Check ($script:FakeDoh[0].DohTemplate -ceq 'https://other.invalid/query' -and $script:FakeDoh[0].AllowFallbackToUdp -and !$script:FakeDoh[0].AutoUpgrade -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'R2 F07 (doh-after-set-recover): rollback restores exact original DoH registration and cleans backup'
}

# R2 F07 (doh-original-confirmed): Set throws WITHOUT mutating -> original confirmed -> intent/backup cleaned
Reset-All
$script:FakeDoh=@([pscustomobject]@{ServerAddress='94.140.14.14';DohTemplate='https://other.invalid/query';AllowFallbackToUdp=$true;AutoUpgrade=$false})
$f07NoMutErr=''
try{
 function Set-DnsClientDohServerAddress {
  [CmdletBinding()] param($ServerAddress,$DohTemplate,[bool]$AllowFallbackToUdp,[bool]$AutoUpgrade)
  throw 'LAB_BEFORE_SET'
 }
 $script:ResolveDoh=$true
 try{$null=Invoke-ResolveConflicts}catch{$f07NoMutErr=$_.Exception.Message}finally{$script:ResolveDoh=$false}
}finally{
 Set-Item -Path function:Set-DnsClientDohServerAddress -Value $f07OrigSetDoh
}
Check ($f07NoMutErr -match 'LAB_BEFORE_SET' -and $script:FakeDoh[0].DohTemplate -ceq 'https://other.invalid/query' -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 F07 (doh-original-confirmed): confirmed unchanged original cleans backup (backup='+(Test-Path -LiteralPath $script:ConflictBackupPath)+')')

# R2 F07 (doh-third-state): Set mutates to third/unexpected state then throws -> backup retained, rollback refuses to overwrite third state
Reset-All
$script:FakeDoh=@([pscustomobject]@{ServerAddress='94.140.14.14';DohTemplate='https://other.invalid/query';AllowFallbackToUdp=$true;AutoUpgrade=$false})
$f07ThirdErr=''
try{
 function Set-DnsClientDohServerAddress {
  [CmdletBinding()] param($ServerAddress,$DohTemplate,[bool]$AllowFallbackToUdp,[bool]$AutoUpgrade)
  $script:FakeDoh[0].DohTemplate='https://third-party.invalid/query'
  $script:FakeDoh[0].AllowFallbackToUdp=$true
  $script:FakeDoh[0].AutoUpgrade=$true
  throw 'LAB_THIRD_STATE'
 }
 $script:ResolveDoh=$true
 try{$null=Invoke-ResolveConflicts}catch{$f07ThirdErr=$_.Exception.Message}finally{$script:ResolveDoh=$false}
}finally{
 Set-Item -Path function:Set-DnsClientDohServerAddress -Value $f07OrigSetDoh
}
$f07ThirdCb=Test-Path -LiteralPath $script:ConflictBackupPath
$f07ThirdRbErr=''
if($f07ThirdCb){
 try{$null=Invoke-RollbackConflicts}catch{$f07ThirdRbErr=$_.Exception.Message}
}
Check ($f07ThirdErr -match 'LAB_THIRD_STATE' -and $f07ThirdCb -and $f07ThirdRbErr -match 'DOH_CHANGED_INDEPENDENTLY' -and $script:FakeDoh[0].DohTemplate -ceq 'https://third-party.invalid/query' -and (Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 F07 (doh-third-state): third state retains backup and rollback refuses overwrite (backup='+$f07ThirdCb+' rbErr='+$f07ThirdRbErr+')')

# R2 F07 (doh-unreadable): readback throws during catch verification -> never clear backup
Reset-All
$script:FakeDoh=@([pscustomobject]@{ServerAddress='94.140.14.14';DohTemplate='https://other.invalid/query';AllowFallbackToUdp=$true;AutoUpgrade=$false})
$f07SetCalled=$false
$f07UnrErr=''
try{
 function Set-DnsClientDohServerAddress {
  [CmdletBinding()] param($ServerAddress,$DohTemplate,[bool]$AllowFallbackToUdp,[bool]$AutoUpgrade)
  $script:f07SetCalled=$true
  $script:FakeDoh[0].DohTemplate=$DohTemplate
  throw 'LAB_SET_FAIL'
 }
 function Get-Doh {
  if($script:f07SetCalled){throw 'DOH_READ_UNAVAILABLE'}
  return (& $f07OrigGetDoh)
 }
 $script:ResolveDoh=$true
 try{$null=Invoke-ResolveConflicts}catch{$f07UnrErr=$_.Exception.Message}finally{$script:ResolveDoh=$false}
}finally{
 Set-Item -Path function:Set-DnsClientDohServerAddress -Value $f07OrigSetDoh
 Set-Item -Path function:Get-Doh -Value $f07OrigGetDoh
}
Check ($f07UnrErr -match 'LAB_SET_FAIL' -and (Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 F07 (doh-unreadable): unreadable post-Set state retains backup (backup='+(Test-Path -LiteralPath $script:ConflictBackupPath)+')')

# R2 F07 (doh-second-set-shared-ip): second Set on shared IP mutates then throws -> original preimage preserved and backup retained
Reset-All
$script:FakeDoh=@([pscustomobject]@{ServerAddress='94.140.14.14';DohTemplate='https://other.invalid/query';AllowFallbackToUdp=$true;AutoUpgrade=$false})
$script:ResolveDoh=$true
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveDoh=$false}
$script:Template='https://family.adguard-dns.com/dns-query'
$f07SecErr=''
try{
 function Set-DnsClientDohServerAddress {
  [CmdletBinding()] param($ServerAddress,$DohTemplate,[bool]$AllowFallbackToUdp,[bool]$AutoUpgrade)
  $script:FakeDoh[0].DohTemplate=$DohTemplate
  $script:FakeDoh[0].AllowFallbackToUdp=$AllowFallbackToUdp
  $script:FakeDoh[0].AutoUpgrade=$AutoUpgrade
  throw 'LAB_SECOND_SET'
 }
 $script:ResolveDoh=$true
 try{$null=Invoke-ResolveConflicts}catch{$f07SecErr=$_.Exception.Message}finally{$script:ResolveDoh=$false}
}finally{
 Set-Item -Path function:Set-DnsClientDohServerAddress -Value $f07OrigSetDoh
}
$f07SecCb=if(Test-Path -LiteralPath $script:ConflictBackupPath){Read-ConflictBackup}else{$null}
$f07SecOrigPreserved=($null -ne $f07SecCb -and @($f07SecCb.DohEntries).Count -eq 1 -and $f07SecCb.DohEntries[0].DohTemplate -ceq 'https://other.invalid/query')
$f07SecRbErr=''
try{$null=Invoke-RollbackConflicts}catch{$f07SecRbErr=$_.Exception.Message}
$f07SecSafe=(!$f07SecRbErr -and $script:FakeDoh[0].DohTemplate -ceq 'https://other.invalid/query' -and $script:FakeDoh[0].AllowFallbackToUdp -and !$script:FakeDoh[0].AutoUpgrade -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) -or ($f07SecRbErr -match 'DOH_CHANGED_INDEPENDENTLY' -and (Test-Path -LiteralPath $script:ConflictBackupPath))
Check ($f07SecErr -match 'LAB_SECOND_SET' -and $f07SecOrigPreserved -and $f07SecSafe) ('R2 F07 (doh-second-set-shared-ip): second Set failure keeps original preimage and safe rollback (origKept='+$f07SecOrigPreserved+' rbErr='+$f07SecRbErr+')')

# 37. R2 F08 (nrpt, drift, nrpt2, new-guid full match/ambiguous, add readback, same-guid drift): full normalized NRPT contract
# R2 F08 (nrpt): Removed + no-op Add-DnsClientNrptRule must NOT report RestoredNrpt=1 or drop backup
Reset-All
$f08OrigAdd=${function:Add-DnsClientNrptRule}
$f08BaseRule=[pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000002}';Namespace=@('cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='Single';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$false}
$script:FakeRules=@($f08BaseRule)
$script:ResolveNrpt=$true
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveNrpt=$false}
$f08NoopErr='';$f08NoopRb=$null
try{
 function Add-DnsClientNrptRule { [CmdletBinding()] param($Namespace,$NameServers,$DisplayName,$Comment,$NameEncoding) $script:f08Noop=$true }
 try{$f08NoopRb=Invoke-RollbackConflicts}catch{$f08NoopErr=$_.Exception.Message}
}finally{
 Set-Item -Path function:Add-DnsClientNrptRule -Value $f08OrigAdd
}
Check ($f08NoopErr -match 'NRPT_READBACK_FAILED' -and $null -eq $f08NoopRb -and $script:FakeRules.Count -eq 0 -and (Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 F08 (nrpt): no-op Add fails NRPT_READBACK_FAILED and retains backup (err='+$f08NoopErr+' count='+$script:FakeRules.Count+' backup='+(Test-Path -LiteralPath $script:ConflictBackupPath)+')')

# R2 F08 (drift-dnssec): different GUID with altered DnsSecEnabled MUST be refused and backup retained
Reset-All
$f08Rule2=[pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000002}';Namespace=@('cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='Single';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$false}
$script:FakeRules=@($f08Rule2)
$script:ResolveNrpt=$true
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveNrpt=$false}
$script:FakeRules=@([pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000009}';Namespace=@('cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='Single';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$true})
$f08DriftErr=''
try{$null=Invoke-RollbackConflicts}catch{$f08DriftErr=$_.Exception.Message}
Check ($f08DriftErr -match 'NRPT_CONFLICT|NRPT_READBACK_FAILED' -and $script:FakeRules.Count -eq 1 -and $script:FakeRules[0].DnsSecEnabled -eq $true -and (Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 F08 (drift-dnssec): altered DNSSEC under new GUID refused and backup retained (err='+$f08DriftErr+')')

# R2 F08 (drift-directaccess): different GUID with altered DirectAccessEnabled MUST be refused and backup retained
Reset-All
$f08RuleDa=[pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000002}';Namespace=@('cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='Single';Comment='AG_UNLOCKER_NRPT_V2';DirectAccessEnabled=$false;DnsSecEnabled=$false}
$script:FakeRules=@($f08RuleDa)
$script:ResolveNrpt=$true
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveNrpt=$false}
$script:FakeRules=@([pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000010}';Namespace=@('cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='Single';Comment='AG_UNLOCKER_NRPT_V2';DirectAccessEnabled=$true;DnsSecEnabled=$false})
$f08DaErr=''
try{$null=Invoke-RollbackConflicts}catch{$f08DaErr=$_.Exception.Message}
Check ($f08DaErr -match 'NRPT_CONFLICT|NRPT_READBACK_FAILED' -and $script:FakeRules.Count -eq 1 -and $script:FakeRules[0].DirectAccessEnabled -eq $true -and (Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 F08 (drift-directaccess): altered DirectAccess under new GUID refused and backup retained (err='+$f08DaErr+')')

# R2 F08 (nrpt2): repeated PartialStrip after server change + added name must NOT rebind old names onto new server or lose added name
Reset-All
$f08RuleM=[pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000002}';Namespace=@('cloudcode-pa.googleapis.com','keep.local');NameServers='127.0.0.53';DisplayName='Multi';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$false}
$script:FakeRules=@($f08RuleM)
$f08Nrpt2BErr='';$f08Nrpt2RbErr=''
$script:ResolveNrpt=$true
try{
 $null=Invoke-ResolveConflicts
 $script:FakeRules[0].Namespace+=@('daily-cloudcode-pa.googleapis.com')
 $script:FakeRules[0].NameServers='192.0.2.55'
 try{$null=Invoke-ResolveConflicts}catch{$f08Nrpt2BErr=$_.Exception.Message}
}finally{
 $script:ResolveNrpt=$false
}
try{$null=Invoke-RollbackConflicts}catch{$f08Nrpt2RbErr=$_.Exception.Message}
$f08CurNs=@($script:FakeRules[0].Namespace)
$f08CurSrv=[string]($script:FakeRules[0].NameServers -join ',')
$f08Nrpt2Safe=($f08Nrpt2BErr -match 'NRPT_CONFLICT' -or $f08Nrpt2RbErr -match 'NRPT_CONFLICT') -and ($f08CurSrv -ceq '192.0.2.55') -and ('daily-cloudcode-pa.googleapis.com' -in $f08CurNs) -and (Test-Path -LiteralPath $script:ConflictBackupPath)
Check $f08Nrpt2Safe ('R2 F08 (nrpt2): drifted repeated PartialStrip refuses cleanly without losing added name or rebinding server (bErr='+$f08Nrpt2BErr+' rbErr='+$f08Nrpt2RbErr+' srv='+$f08CurSrv+' ns='+($f08CurNs -join ',')+')')

# R2 F08 (new-guid-full-match): unambiguous full normalized contract match under new GUID succeeds without duplicating
Reset-All
$f08RuleOk=[pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000002}';Namespace=@('cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='Single';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$false;DirectAccessEnabled=$false;NameEncoding='Disable'}
$script:FakeRules=@($f08RuleOk)
$script:ResolveNrpt=$true
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveNrpt=$false}
$script:FakeRules=@([pscustomobject]@{Name='{bbbbbbbb-0000-0000-0000-000000000099}';Namespace=@('CLOUDCODE-PA.GOOGLEAPIS.COM.');NameServers=@('127.0.0.53');DisplayName='Single';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$false;DirectAccessEnabled=$false;NameEncoding='Disable'})
$f08MatchErr='';$f08MatchRb=$null
try{$f08MatchRb=Invoke-RollbackConflicts}catch{$f08MatchErr=$_.Exception.Message}
Check (!$f08MatchErr -and $null -ne $f08MatchRb -and $f08MatchRb.RestoredNrpt -eq 1 -and $script:FakeRules.Count -eq 1 -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 F08 (new-guid-full-match): unambiguous full match under new GUID accepted without duplicate (err='+$f08MatchErr+' count='+$script:FakeRules.Count+')')

# R2 F08 (new-guid-ambiguous): two matching rules under new GUIDs refuse safely and retain backup
Reset-All
$f08RuleAmb=[pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000002}';Namespace=@('cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='Single';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$false;DirectAccessEnabled=$false;NameEncoding='Disable'}
$script:FakeRules=@($f08RuleAmb)
$script:ResolveNrpt=$true
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveNrpt=$false}
$script:FakeRules=@(
 [pscustomobject]@{Name='{bbbbbbbb-0000-0000-0000-000000000098}';Namespace=@('cloudcode-pa.googleapis.com');NameServers=@('127.0.0.53');DisplayName='Single';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$false;DirectAccessEnabled=$false;NameEncoding='Disable'},
 [pscustomobject]@{Name='{bbbbbbbb-0000-0000-0000-000000000099}';Namespace=@('cloudcode-pa.googleapis.com');NameServers=@('127.0.0.53');DisplayName='Single';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$false;DirectAccessEnabled=$false;NameEncoding='Disable'}
)
$f08AmbErr=''
try{$null=Invoke-RollbackConflicts}catch{$f08AmbErr=$_.Exception.Message}
Check ($f08AmbErr -match 'NRPT_CONFLICT' -and $script:FakeRules.Count -eq 2 -and (Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 F08 (new-guid-ambiguous): duplicate full matches under new GUIDs refuse safely (err='+$f08AmbErr+' count='+$script:FakeRules.Count+')')

# R2 F08 (add-wrong-contract): Add creates rule with altered DnsSecEnabled -> NRPT_READBACK_FAILED and backup retained
Reset-All
$f08RuleAdd=[pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000002}';Namespace=@('cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='Single';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$false}
$script:FakeRules=@($f08RuleAdd)
$script:ResolveNrpt=$true
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveNrpt=$false}
$f08AddBadErr=''
try{
 function Add-DnsClientNrptRule {
  [CmdletBinding()] param($Namespace,$NameServers,$DisplayName,$Comment,$NameEncoding)
  $script:FakeRules+=[pscustomobject]@{Name='{cccccccc-0000-0000-0000-000000000077}';Namespace=@($Namespace);NameServers=@($NameServers);DisplayName=$DisplayName;Comment=$Comment;NameEncoding=if($NameEncoding){$NameEncoding}else{'Disable'};DnsSecEnabled=$true;DirectAccessEnabled=$false}
 }
 try{$null=Invoke-RollbackConflicts}catch{$f08AddBadErr=$_.Exception.Message}
}finally{
 Set-Item -Path function:Add-DnsClientNrptRule -Value $f08OrigAdd
}
Check ($f08AddBadErr -match 'NRPT_READBACK_FAILED' -and (Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 F08 (add-wrong-contract): post-Add contract mismatch fails NRPT_READBACK_FAILED and retains backup (err='+$f08AddBadErr+')')

# R2 F08 (same-guid-drift): same GUID with altered DnsSecEnabled/DisplayName refuses NRPT_CONFLICT and retains backup
Reset-All
$f08RuleSame=[pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000002}';Namespace=@('cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='Single';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$false}
$script:FakeRules=@($f08RuleSame)
$script:ResolveNrpt=$true
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveNrpt=$false}
$script:FakeRules=@([pscustomobject]@{Name='{aaaaaaaa-0000-0000-0000-000000000002}';Namespace=@('cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='Single-AdminEdited';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$true})
$f08SameErr=''
try{$null=Invoke-RollbackConflicts}catch{$f08SameErr=$_.Exception.Message}
Check ($f08SameErr -match 'NRPT_CONFLICT' -and $script:FakeRules[0].DnsSecEnabled -eq $true -and (Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 F08 (same-guid-drift): same GUID with altered DisplayName/DNSSEC refused and backup retained (err='+$f08SameErr+')')

# 38. R2 Edge Matrix: mixed temp/perm policies, invalid UTF-8, readonly/locked ResolveHosts, parallel operation.lock, legacy 0-byte HostsMeta, old journal without new fields
# R2 Edge (mixed-temp-perm): RestoreOnDisconnect rolled back while PermanentCleanup retained across NRPT/hosts/DoH
Reset-All
$script:FakeRules=@(
 [pscustomobject]@{Name='{e0000000-0000-0000-0000-000000000001}';Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='PermRule';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$false},
 [pscustomobject]@{Name='{e0000000-0000-0000-0000-000000000002}';Namespace=@('cloudcode-pa.googleapis.com');NameServers='127.0.0.53';DisplayName='TempRule';Comment='AG_UNLOCKER_NRPT_V2';DnsSecEnabled=$false}
)
$script:FakeDoh=@([pscustomobject]@{ServerAddress='94.140.14.14';DohTemplate='https://other.invalid/query';AllowFallbackToUdp=$true;AutoUpgrade=$false})
[IO.File]::WriteAllText($script:HostsFixture,"127.0.0.1 localhost`r`n192.0.2.1 daily-cloudcode-pa.googleapis.com`r`n",$f05Utf)
$script:Targets=@('daily-cloudcode-pa.googleapis.com')
$script:ResolveNrpt=$true;$script:ResolveHosts=$true;$script:PermanentCleanup=$true
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveNrpt=$false;$script:ResolveHosts=$false;$script:PermanentCleanup=$false}
$script:Targets=@('cloudcode-pa.googleapis.com')
$script:ResolveNrpt=$true;$script:ResolveDoh=$true;$script:PermanentCleanup=$false
try{$null=Invoke-ResolveConflicts}finally{$script:ResolveNrpt=$false;$script:ResolveDoh=$false}
$script:Targets=@('daily-cloudcode-pa.googleapis.com','cloudcode-pa.googleapis.com')
$null=Invoke-Restore
$eMixCb=Read-ConflictBackup
$eMixSt=Get-Status
$eMixHosts=[IO.File]::ReadAllText($script:HostsFixture,$f05Utf)
Check ((@($script:FakeRules | Where-Object {$_.DisplayName -eq 'TempRule' -and 'cloudcode-pa.googleapis.com' -in @($_.Namespace)}).Count -eq 1) -and (@($script:FakeRules | Where-Object {$_.DisplayName -eq 'PermRule'}).Count -eq 0) -and ($script:FakeDoh[0].DohTemplate -ceq 'https://other.invalid/query') -and ($eMixHosts -notmatch 'daily-cloudcode-pa\.googleapis\.com') -and (@($eMixCb.NrptRules).Count -eq 1) -and (@($eMixCb.HostsEntries).Count -eq 1) -and (@($eMixCb.DohEntries).Count -eq 0) -and $eMixSt.HasConflictBackup -and !$eMixSt.HasDisconnectRollbackPending) 'R2 Edge (mixed-temp-perm): RestoreOnDisconnect entries rolled back and PermanentCleanup entries retained across NRPT/hosts/DoH'

# R2 Edge (invalid-utf8): invalid UTF-8 bytes fail closed before any write on Read-HostsRawInfo, ResolveHosts, and AltHosts
Reset-All
$eBadUtf8=[byte[]]@(0xFF,0xFE,0x00,0x80)
[IO.File]::WriteAllBytes($script:HostsFixture,$eBadUtf8)
$eBadSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
$eRawErr='';$eResErr='';$eAltErr=''
try{$null=Read-HostsRawInfo $script:HostsFixture}catch{$eRawErr=$_.Exception.Message}
$script:ResolveHosts=$true
try{$null=Invoke-ResolveConflicts}catch{$eResErr=$_.Exception.Message}finally{$script:ResolveHosts=$false}
$script:AltHosts=$true
try{$null=Invoke-ResolveConflicts}catch{$eAltErr=$_.Exception.Message}finally{$script:AltHosts=$false}
$eBadAfterSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
Check ($eRawErr -ne '' -and $eResErr -ne '' -and $eAltErr -ne '' -and $eBadAfterSha -ceq $eBadSha -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 Edge (invalid-utf8): invalid UTF-8 fails closed before write on raw/ResolveHosts/AltHosts (rawErr='+$eRawErr+' resErr='+$eResErr+' altErr='+$eAltErr+')')

# R2 Edge (resolvehosts-readonly): ReadOnly hosts preserves attribute and exact SHA through ResolveHosts + rollback
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,$f05Start,$f05Utf)
$eRoSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
[IO.File]::SetAttributes($script:HostsFixture,([IO.File]::GetAttributes($script:HostsFixture) -bor [IO.FileAttributes]::ReadOnly))
try{
 $script:ResolveHosts=$true
 try{$null=Invoke-ResolveConflicts}finally{$script:ResolveHosts=$false}
 $eRoMid=([IO.File]::GetAttributes($script:HostsFixture) -band [IO.FileAttributes]::ReadOnly) -ne 0
 $null=Invoke-RollbackConflicts
 $eRoAfter=([IO.File]::GetAttributes($script:HostsFixture) -band [IO.FileAttributes]::ReadOnly) -ne 0
 $eRoAfterSha=(Get-FileHash -LiteralPath $script:HostsFixture -Algorithm SHA256).Hash
 Check ($eRoMid -and $eRoAfter -and $eRoAfterSha -ceq $eRoSha -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) 'R2 Edge (resolvehosts-readonly): ReadOnly attribute and exact SHA preserved through ResolveHosts + rollback'
}finally{
 if(Test-Path -LiteralPath $script:HostsFixture){
  [IO.File]::SetAttributes($script:HostsFixture,([IO.File]::GetAttributes($script:HostsFixture) -band (-bnot [IO.FileAttributes]::ReadOnly)))
 }
}

# R2 Edge (resolvehosts-locked): exclusive lock on hosts refuses ResolveHosts before mutating file or creating backup
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,$f05Start,$f05Utf)
$eLockErr=''
$eLock=[IO.FileStream]::new($script:HostsFixture,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
try{
 $script:ResolveHosts=$true
 try{$null=Invoke-ResolveConflicts}catch{$eLockErr=$_.Exception.Message}finally{$script:ResolveHosts=$false}
}finally{
 $eLock.Dispose()
}
Check ($eLockErr -ne '' -and [IO.File]::ReadAllText($script:HostsFixture,$f05Utf) -ceq $f05Start -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 Edge (resolvehosts-locked): exclusive lock refuses ResolveHosts without mutating hosts or creating backup (err='+$eLockErr+')')

# R2 Edge (parallel-lock): holding operation.lock refuses concurrent request with OPERATION_IN_PROGRESS
Reset-All
Initialize-StateDirectory
$eOpLockPath=Join-Path $script:Root 'operation.lock'
$eOpLock=[IO.File]::Open($eOpLockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
$eParErr=''
try{
 try{$null=Open-OperationLock}catch{$eParErr=$_.Exception.Message}
}finally{
 $eOpLock.Dispose()
}
Check ($eParErr -eq 'OPERATION_IN_PROGRESS') ('R2 Edge (parallel-lock): concurrent Open-OperationLock refused with OPERATION_IN_PROGRESS (err='+$eParErr+')')

# R2 Edge (legacy-hostsmeta-empty): legacy HostsMeta-only backup (no HostsSteps) with 0-byte PreimageBase64='' rolls back cleanly to 0 bytes
Reset-All
Initialize-StateDirectory
$eZeroSha='E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855'
$ePostBytes=$f05Utf.GetBytes("192.0.2.1 daily-cloudcode-pa.googleapis.com`r`n")
[IO.File]::WriteAllBytes($script:HostsFixture,$ePostBytes)
$ePostSha=Get-BytesSha256Hex $ePostBytes
$eLegacyCb=[pscustomobject]@{
 Schema=1;UpdatedUtc='2026-12-01T00:00:00Z';NrptRules=@();
 HostsEntries=@([pscustomobject]@{RestorePolicy='RestoreOnDisconnect';Line='192.0.2.1 daily-cloudcode-pa.googleapis.com';LineIndex=0;Target='daily-cloudcode-pa.googleapis.com';Action='Removed';RewrittenLine='';OrigEnding="`r`n"});
 HostsMeta=[pscustomobject]@{PreimageBase64='';PreimageSha256=$eZeroSha;PostimageSha256=$ePostSha;HasBom=$false;Newline="`r`n";EndsWithNewline=$false};
 DohEntries=@();FirewallAllowRules=@();FirewallDisabledBlockRules=@();
 AltHosts=[pscustomobject]@{Active=$false;ProfileName='';Template='';UpdatedUtc='';Applied=@();Skipped=@()}
}
[IO.File]::WriteAllText($script:ConflictBackupPath,($eLegacyCb | ConvertTo-Json -Depth 6),$f05Utf)
$eLegacyMetaErr=''
try{$null=Invoke-RollbackConflicts}catch{$eLegacyMetaErr=$_.Exception.Message}
$eLegacyAfterBytes=[IO.File]::ReadAllBytes($script:HostsFixture)
Check (!$eLegacyMetaErr -and $eLegacyAfterBytes.Length -eq 0 -and !(Test-Path -LiteralPath $script:ConflictBackupPath)) ('R2 Edge (legacy-hostsmeta-empty): legacy HostsMeta-only 0-byte PreimageBase64 restores 0 bytes (err='+$eLegacyMetaErr+' len='+$eLegacyAfterBytes.Length+')')

# R2 Edge (old-journal-no-new-fields): old Schema 1 state.json without Generation/WriterVersion/Lease* reads and restores cleanly
Reset-All
Initialize-StateDirectory
$eOldOwner='abcdef0123456789abcdef0123456789'
$eOldRule=[pscustomobject]@{Name='{e0000000-0000-0000-0000-000000000099}';Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers=@('94.140.14.14');DisplayName=('AgDns '+$eOldOwner);Comment=('AgDns:'+$eOldOwner);NameEncoding='Disable'}
$script:FakeRules=@($eOldRule)
$eOldState=[pscustomobject]@{Schema=1;UpdatedUtc='2026-12-01T00:00:00Z';Owner=$eOldOwner;Phase='Active';Protocol='DoH';Template='https://dns.adguard-dns.com/dns-query';Servers=@('94.140.14.14');Targets=@('daily-cloudcode-pa.googleapis.com');Rules=@([pscustomobject]@{Namespace='daily-cloudcode-pa.googleapis.com';Name='{e0000000-0000-0000-0000-000000000099}';Fingerprint=(Rule-Fingerprint $eOldRule)});Doh=@([pscustomobject]@{Server='94.140.14.14';Template='https://dns.adguard-dns.com/dns-query';Created=$false;Ownership='Shared'})}
[IO.File]::WriteAllText($script:StatePath,($eOldState | ConvertTo-Json -Depth 6),$f05Utf)
$eOldRestErr='';$eOldRest=$null
try{$eOldRest=Invoke-Restore}catch{$eOldRestErr=$_.Exception.Message}
Check (!$eOldRestErr -and $null -ne $eOldRest -and $eOldRest.Code -eq 'ROLLED_BACK' -and $script:FakeRules.Count -eq 0 -and (Read-State).Phase -eq 'Restored') ('R2 Edge (old-journal-no-new-fields): Schema 1 journal without Generation/WriterVersion/Lease* reads and restores cleanly (err='+$eOldRestErr+')')

# 39. R2 F11 Engine.ps1 mock tests: Restored + single-scope leftovers (browser/NRPT/hosts/DoH/firewall/corrupt) never report NOT_CONFIGURED or silent ROLLED_BACK
$f11BaseRestored='{"Schema":2,"UpdatedUtc":"2026-12-01T00:00:00Z","LeaseVersion":1,"LeaseManaged":false,"Leases":[],"Owner":"0123456789abcdef0123456789abcdef","Phase":"Restored","Protocol":"DoH","Template":"https://dns.adguard-dns.com/dns-query","Servers":["94.140.14.14"],"Targets":["daily-cloudcode-pa.googleapis.com"],"Rules":[{"Namespace":"daily-cloudcode-pa.googleapis.com","Name":"","Fingerprint":""}],"Doh":[{"Server":"94.140.14.14","Template":"https://dns.adguard-dns.com/dns-query","Created":false,"Ownership":"Shared"}]}'

# R2 F11 (restored-clean-control): clean Restored with zero backups still reports NOT_CONFIGURED
Reset-All;Initialize-StateDirectory
[IO.File]::WriteAllText($script:StatePath,$f11BaseRestored,$f05Utf)
$f11CleanSt=Get-Status
Check ($f11CleanSt.State -eq 'Not configured' -and $f11CleanSt.Code -eq 'NOT_CONFIGURED' -and !$f11CleanSt.HasDisconnectRollbackPending) 'R2 F11 (restored-clean-control): clean Restored with no leftovers reports NOT_CONFIGURED'

# R2 F11 (restored-browser-only): Get-Status reports RECOVERY_REQUIRED; Invoke-Restore without EngineService retains backup & returns structured RECOVERY_REQUIRED
Reset-All;Initialize-StateDirectory
[IO.File]::WriteAllText($script:StatePath,$f11BaseRestored,$f05Utf)
$f11BrPath=Get-BrowserPolicyBackupPath
[IO.File]::WriteAllText($f11BrPath,'{"Schema":1,"AppliedBrowsers":[{"BrowserId":"chrome"}]}',$f05Utf)
$f11BrSt=Get-Status
Check ($f11BrSt.Code -eq 'RECOVERY_REQUIRED' -and $f11BrSt.State -eq 'Failed (restorable)' -and $f11BrSt.HasDisconnectRollbackPending) ('R2 F11 (restored-browser-only status): Restored + browser backup reports RECOVERY_REQUIRED (code='+$f11BrSt.Code+' state='+$f11BrSt.State+')')
$f11OrigEngSvc=$script:EngineService
try{
 $script:EngineService=$false
 $f11BrRest=Invoke-Restore
}finally{
 $script:EngineService=$f11OrigEngSvc
}
$f11HasRem=($null -ne $f11BrRest -and $f11BrRest.PSObject.Properties['RemainingScopes'] -and (@($f11BrRest.RemainingScopes) -join ',') -match 'browser')
$f11HasNext=($null -ne $f11BrRest -and $f11BrRest.PSObject.Properties['NextStep'] -and [string]$f11BrRest.NextStep -ne '')
Check ($null -ne $f11BrRest -and $f11BrRest.Code -eq 'RECOVERY_REQUIRED' -and $f11BrRest.State -eq 'Failed (restorable)' -and [bool]$f11BrRest.BrowserPoliciesRetained -and $f11HasRem -and $f11HasNext -and (Test-Path -LiteralPath $f11BrPath)) ('R2 F11 (restored-browser-only restore): Invoke-Restore without EngineService retains browser backup and reports structured RECOVERY_REQUIRED (code='+$(if($f11BrRest){$f11BrRest.Code}else{'NULL'})+' rem='+$(if($f11BrRest -and $f11BrRest.PSObject.Properties['RemainingScopes']){(@($f11BrRest.RemainingScopes) -join ',')}else{'NONE'})+')')

# R2 F11 (restored single-scope conflict-backup leftovers: NRPT, hosts, DoH, firewall, corrupt)
$f11Cases=@(
 @{Name='nrpt';Json='{"Schema":1,"UpdatedUtc":"2026-12-22T00:00:00Z","NrptRules":[{"RestorePolicy":"RestoreOnDisconnect","Name":"{f1100000-0000-0000-0000-000000000001}","Namespace":["daily-cloudcode-pa.googleapis.com"],"NameServers":["127.0.0.53"],"Action":"Removed"}],"HostsEntries":[],"DohEntries":[],"FirewallAllowRules":[],"FirewallDisabledBlockRules":[],"AltHosts":{"Active":false}}'},
 @{Name='hosts';Json='{"Schema":1,"UpdatedUtc":"2026-12-22T00:00:00Z","NrptRules":[],"HostsEntries":[{"RestorePolicy":"RestoreOnDisconnect","Line":"192.0.2.1 daily-cloudcode-pa.googleapis.com","LineIndex":0,"Action":"Removed"}],"DohEntries":[],"FirewallAllowRules":[],"FirewallDisabledBlockRules":[],"AltHosts":{"Active":false}}'},
 @{Name='doh';Json='{"Schema":1,"UpdatedUtc":"2026-12-22T00:00:00Z","NrptRules":[],"HostsEntries":[],"DohEntries":[{"RestorePolicy":"RestoreOnDisconnect","Server":"94.140.14.14","Existed":true,"DohTemplate":"https://other.invalid/query","AutoUpgrade":false,"AllowFallbackToUdp":true}],"FirewallAllowRules":[],"FirewallDisabledBlockRules":[],"AltHosts":{"Active":false}}'},
 @{Name='firewall';Json='{"Schema":1,"UpdatedUtc":"2026-12-22T00:00:00Z","NrptRules":[],"HostsEntries":[],"DohEntries":[],"FirewallAllowRules":[{"RestorePolicy":"RestoreOnDisconnect","Name":"AGDNS-Compat-App-HTTPS"}],"FirewallDisabledBlockRules":[],"AltHosts":{"Active":false}}'},
 @{Name='corrupt-cb';Json='{ broken json'}
)
foreach($fc in $f11Cases){
 Reset-All;Initialize-StateDirectory
 [IO.File]::WriteAllText($script:StatePath,$f11BaseRestored,$f05Utf)
 [IO.File]::WriteAllText($script:ConflictBackupPath,$fc.Json,$f05Utf)
 $fSt=Get-Status
 $okCode=if($fc.Name -eq 'corrupt-cb'){$fSt.Code -in @('CONFLICT_BACKUP_INVALID','RECOVERY_REQUIRED')}else{$fSt.Code -eq 'RECOVERY_REQUIRED'}
 Check ($okCode -and $fSt.State -ne 'Not configured' -and $fSt.HasDisconnectRollbackPending) ('R2 F11 (restored-'+$fc.Name+'-only): reports '+$fSt.Code+' instead of NOT_CONFIGURED (state='+$fSt.State+')')
}

# 40. R4 F12 (G06) unified validated address tests + all 12 DNS-*-MOCK slot checks (P9, P6, P16, P11, P13, P7, P1, P25, P10, P29, P27, P31)
$f12Failures=New-Object System.Collections.Generic.List[string]
function F12Check([bool]$Cond,[string]$Msg){
 if($Cond){$script:Pass++;Write-Output ('PASS '+$Msg)}
 else{$f12Failures.Add($Msg);Write-Output ('FAIL '+$Msg)}
}
$f12H='daily-cloudcode-pa.googleapis.com'
$f12H2='cloudcode-pa.googleapis.com'
$f12A='203.0.113.10'
$f12B='203.0.113.11'
$f12C='203.0.113.12'
$f12V6='2001:db8::20'
$f12V6B='2001:db8::21'
$f12Direct='142.250.74.78'

# F12-ENG-1: Windows returns only B, or A+B mixed, or unvalidated AAAA when only A is validated -> MUST fail (count=1)
Reset-All
$script:Servers=@('153.80.200.170')
$script:Template='https://free.pereval.top/dns-query'
$script:ProfileName='free.pereval.top'
$script:Targets=@($f12H,$f12H2)
$script:EngineService=$false
$f12NetAB=[pscustomobject]@{
 Resolver=$script:Template
 Candidates=@(
  [pscustomobject]@{
   Server='153.80.200.170';Template=$script:Template;DohValidated=$true;PlainValidated=$false;Validated=$true
   TargetAnswers=[pscustomobject]@{$f12H=@($f12A,$f12B);$f12H2=@($f12A)}
   TargetValidatedA=[pscustomobject]@{$f12H=$f12A;$f12H2=$f12A}
   TargetValidatedAddresses=[pscustomobject]@{$f12H=@($f12A);$f12H2=@($f12A)}
   TargetAnswersV6=[pscustomobject]@{$f12H=@($f12V6);$f12H2=@()}
   DohTlsV6='HTTPS_TCP_FAILURE'
  }
 )
}
$f12BadA=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12A)}) $f12NetAB @('153.80.200.170') $false $true)
$f12BadB=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12B)}) $f12NetAB @('153.80.200.170') $false $true)
$f12BadMix=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12A,$f12B)}) $f12NetAB @('153.80.200.170') $false $true)
$f12BadV6=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12A);AAAA=@($f12V6)}) $f12NetAB @('153.80.200.170') $false $true)
$f12BadLoop=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@('127.0.0.53')}) $f12NetAB @('153.80.200.170') $false $true)
F12Check ($f12BadA.Count -eq 0) ('R4 F12 (A-only validated passes): count='+$f12BadA.Count)
F12Check ($f12BadB.Count -eq 1) ('R4 F12 (B-only unvalidated fails): count='+$f12BadB.Count)
F12Check ($f12BadMix.Count -eq 1) ('R4 F12 (A+B mixed fails when only A validated): count='+$f12BadMix.Count)
F12Check ($f12BadV6.Count -eq 1) ('R4 F12 (unvalidated AAAA fails when only A validated): count='+$f12BadV6.Count)
F12Check ($f12BadLoop.Count -eq 1) ('R4 F12 (fake loopback 127.0.0.53 fails): count='+$f12BadLoop.Count)

# F12-ENG-2: Raw TargetAnswers without TargetValidatedAddresses MUST fail closed (no fallback to unvalidated answers)
$f12NetNoVal=[pscustomobject]@{
 Resolver=$script:Template
 Candidates=@(
  [pscustomobject]@{
   Server='153.80.200.170';Template=$script:Template;DohValidated=$true;PlainValidated=$false;Validated=$true
   TargetAnswers=[pscustomobject]@{$f12H=@($f12A,$f12B);$f12H2=@($f12A)}
  }
 )
}
$f12BadNoVal=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12A)}) $f12NetNoVal @('153.80.200.170') $false $true)
F12Check ($f12BadNoVal.Count -eq 1) ('R4 F12 (TargetAnswers without TargetValidatedAddresses fails closed): count='+$f12BadNoVal.Count)

# F12-ENG-3: AAAA validated when A is NOT validated -> A must still fail
$f12NetOnlyV6=[pscustomobject]@{
 Resolver=$script:Template
 Candidates=@(
  [pscustomobject]@{
   Server='153.80.200.170';Template=$script:Template;DohValidated=$false;PlainValidated=$false;Validated=$false
   TargetAnswers=[pscustomobject]@{$f12H=@($f12A)}
   TargetAnswersV6=[pscustomobject]@{$f12H=@($f12V6)}
   TargetValidatedAddressesV6=[pscustomobject]@{$f12H=@($f12V6)}
   DohTlsV6='TLS_OK_HTTP_200'
  }
 )
}
$f12BadOnlyV6=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12A);AAAA=@($f12V6)}) $f12NetOnlyV6 @('153.80.200.170') $false $true)
F12Check ($f12BadOnlyV6.Count -eq 1) ('R4 F12 (AAAA validated when A is unvalidated still fails): count='+$f12BadOnlyV6.Count)

# F12-ENG-4: Rotated address C requires its own TLS probe; fake/direct Google never probed; refresh timeout fails closed
$f12OrigSvc=$script:EngineService
$f12OrigTrans=$script:EngineServiceTransport
$f12OrigNet=$script:FakeNet
$f12TlsCalls=0
$f12TlsAllow=$false
try{
 $script:EngineService=$true
 $script:EngineServiceTransport={
  param($Line)
  $q=$Line | ConvertFrom-Json
  if($q.Op -eq 'tls-check'){
   $script:f12TlsCalls++
   $ok=[bool]$script:f12TlsAllow
   return (@{Id=$q.Id;Ok=$true;Svc=1;Result=@{AllOk=$ok;Verified=@(if($ok){$q.Addresses}else{})}} | ConvertTo-Json -Depth 6 -Compress)
  }
  return (& $f12OrigTrans $Line)
 }
 $script:FakeNet={param($n,$p) return $f12NetAB}
 $f12TlsCalls=0;$f12TlsAllow=$false
 $f12RotFail=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12C)}) $f12NetAB @('153.80.200.170') $false $false)
 F12Check ($f12RotFail.Count -eq 1 -and $f12TlsCalls -eq 1) ('R4 F12 (rotated IP C refused when tls-check fails): count='+$f12RotFail.Count+' tlsCalls='+$f12TlsCalls)
 $f12TlsCalls=0;$f12TlsAllow=$true
 $f12RotOk=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12C)}) $f12NetAB @('153.80.200.170') $false $false)
 F12Check ($f12RotOk.Count -eq 0 -and $f12TlsCalls -eq 1) ('R4 F12 (rotated non-Google IP C accepted only after own tls-check): count='+$f12RotOk.Count+' tlsCalls='+$f12TlsCalls)
 $f12TlsCalls=0;$f12TlsAllow=$true
 $f12DirectBad=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12Direct)}) $f12NetAB @('153.80.200.170') $false $false)
 F12Check ($f12DirectBad.Count -eq 1 -and $f12TlsCalls -eq 0) ('R4 F12 (direct Google IP rejected without tls-check): count='+$f12DirectBad.Count+' tlsCalls='+$f12TlsCalls)
 $f12TlsCalls=0;$f12TlsAllow=$true
 $f12FakeIpBad=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@('198.18.0.1')}) $f12NetAB @('153.80.200.170') $false $false)
 F12Check ($f12FakeIpBad.Count -eq 1 -and $f12TlsCalls -eq 0) ('R4 F12 (fake-IP TUN 198.18.0.1 rejected without tls-check): count='+$f12FakeIpBad.Count+' tlsCalls='+$f12TlsCalls)
 $script:FakeNet={param($n,$p) throw 'SIMULATED_NETWORK_TIMEOUT'}
 $f12TlsCalls=0;$f12TlsAllow=$false
 $f12ToutBad=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12B)}) $f12NetAB @('153.80.200.170') $false $false)
 F12Check ($f12ToutBad.Count -eq 1) ('R4 F12 (refresh timeout fails closed on B): count='+$f12ToutBad.Count)
 $f12ToutC=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12C)}) $f12NetAB @('153.80.200.170') $false $false)
 F12Check ($f12ToutC.Count -eq 1) ('R4 F12 (refresh timeout fails closed on rotated C): count='+$f12ToutC.Count)
}finally{
 $script:EngineService=$f12OrigSvc
 $script:EngineServiceTransport=$f12OrigTrans
 $script:FakeNet=$f12OrigNet
}

# F12-ENG-5: Single-server failure in 2-server profile (P6): failed server's B MUST NOT enter validated pool
$f12NetSingleSrv=[pscustomobject]@{
 Resolver='https://dns.bezmezhau.com/dns-query'
 Candidates=@(
  [pscustomobject]@{Server='143.20.64.55';Template='https://dns.bezmezhau.com/dns-query';DohValidated=$true;PlainValidated=$false;TargetAnswers=[pscustomobject]@{$f12H=@($f12A)};TargetValidatedAddresses=[pscustomobject]@{$f12H=@($f12A)}},
  [pscustomobject]@{Server='31.58.216.201';Template='https://dns.bezmezhau.com/dns-query';DohValidated=$false;PlainValidated=$false;TargetAnswers=[pscustomobject]@{$f12H=@($f12B)};TargetValidatedAddresses=[pscustomobject]@{$f12H=@($f12B)}}
 )
}
$script:Template='https://dns.bezmezhau.com/dns-query'
$f12SingleBad=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12B)}) $f12NetSingleSrv @('143.20.64.55','31.58.216.201') $false $true)
F12Check ($f12SingleBad.Count -eq 1) ('R4 F12 (single-server failure excludes unvalidated server B): count='+$f12SingleBad.Count)

# F12-ENG-6: Changed profile / endpoint mismatch on shared IPs (P9<->P25, P11<->P27<->P29, /rpc vs /RPC, :8443 vs :443)
$f12MismatchCases=@(
 @{Name='P9->P25';Srv='153.80.200.170';CandTpl='https://free.pereval.top/dns-query';CurTpl='https://pereval.portbuddy.tech/dns-query'},
 @{Name='P11->P27';Srv='109.120.187.249';CandTpl='https://dns.magicdns.ru/dns-query';CurTpl='https://dns.magicdns.ru:8443/dns-query'},
 @{Name='P11->P29';Srv='109.120.187.249';CandTpl='https://dns.magicdns.ru/dns-query';CurTpl='https://api.magicinfo.art/rpc'},
 @{Name='P29-rpc-case';Srv='109.120.187.249';CandTpl='https://api.magicinfo.art/RPC';CurTpl='https://api.magicinfo.art/rpc'}
)
foreach($mc in $f12MismatchCases){
 $script:Servers=@($mc.Srv);$script:Template=$mc.CurTpl
 $mcNet=[pscustomobject]@{
  Resolver=$mc.CandTpl
  Candidates=@([pscustomobject]@{Server=$mc.Srv;Template=$mc.CandTpl;DohValidated=$true;PlainValidated=$false;TargetAnswers=[pscustomobject]@{$f12H=@($f12A)};TargetValidatedAddresses=[pscustomobject]@{$f12H=@($f12A)}})
 }
 $mcBad=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12A)}) $mcNet @($mc.Srv) $false $true)
 F12Check ($mcBad.Count -eq 1) ('R4 F12 (template mismatch '+$mc.Name+' rejected): count='+$mcBad.Count)
}

# F12-ENG-7: Enable-State MUST NOT become Active when Windows returns only B (or unvalidated AAAA)
Reset-All
$script:Servers=@('153.80.200.170');$script:Template='https://free.pereval.top/dns-query';$script:ProfileName='free.pereval.top';$script:Targets=@($f12H,$f12H2)
$script:FakeNet=$f12NetAB
$script:SysAnswers=@{$f12H=@($f12B);$f12H2=@($f12A)}
$f12EnErr=''
$f12OrigAnsAttempts=$script:ApplyAnswerMaxAttempts
$f12OrigAnsDelay=$script:ApplyAnswerRetryDelayMs
try{
 $script:ApplyAnswerMaxAttempts=1;$script:ApplyAnswerRetryDelayMs=0
 try{$null=Enable-State $true $false}catch{$f12EnErr=$_.Exception.Message}
}finally{
 $script:ApplyAnswerMaxAttempts=$f12OrigAnsAttempts;$script:ApplyAnswerRetryDelayMs=$f12OrigAnsDelay
}
F12Check ($f12EnErr -match 'NRPT_NOT_EFFECTIVE' -and $script:FakeRules.Count -eq 0) ('R4 F12 (Enable-State refuses Active when Windows returns unvalidated B): err='+$f12EnErr+' rules='+$script:FakeRules.Count)

# F12-ENG-8: Diagnose MUST mark Active=$false / NRPT_NOT_EFFECTIVE when Windows returns only B
Reset-All
$script:Servers=@('153.80.200.170');$script:Template='https://free.pereval.top/dns-query';$script:ProfileName='free.pereval.top';$script:Targets=@($f12H,$f12H2)
$script:FakeNet=[pscustomobject]@{
 Resolver=$script:Template
 Candidates=@([pscustomobject]@{
  Server='153.80.200.170';Template=$script:Template;DohValidated=$true;PlainValidated=$false;Validated=$true
  TargetAnswers=[pscustomobject]@{$f12H=@($f12A);$f12H2=@($f12A)}
  TargetValidatedA=[pscustomobject]@{$f12H=$f12A;$f12H2=$f12A}
  TargetValidatedAddresses=[pscustomobject]@{$f12H=@($f12A);$f12H2=@($f12A)}
 })
}
$script:SysAnswers=@{$f12H=@($f12A);$f12H2=@($f12A)}
$f12EnOk=Enable-State $true $false
$script:FakeNet=$f12NetAB
$script:SysAnswers=@{$f12H=@($f12B);$f12H2=@($f12A)}
$f12DiagB=Diagnose
F12Check ($f12EnOk.Active -and !$f12DiagB.Status.Active -and $f12DiagB.Status.Code -eq 'NRPT_NOT_EFFECTIVE') ('R4 F12 (Diagnose refuses Active on unvalidated B): active='+$f12DiagB.Status.Active+' code='+$f12DiagB.Status.Code)
$null=Invoke-Restore

# F12-SLOTS: All 12 active DNS-*-MOCK slots from independent expected set (P9, P6, P16, P11, P13, P7, P1, P25, P10, P29, P27, P31)
$f12Catalog=Get-Content -LiteralPath (Join-Path $srcRoot 'profiles.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$f12SlotOrder=@('P9','P6','P16','P11','P13','P7','P1','P25','P10','P29','P27','P31')
$f12CatalogProfiles=@($f12Catalog.profiles)
$f12CatalogSlots=@($f12CatalogProfiles | ForEach-Object {[string]$_.slot})
$f12DuplicateSlots=@($f12CatalogSlots | Group-Object | Where-Object {$_.Count -ne 1} | ForEach-Object {$_.Name})
$f12MissingExpected=@($f12SlotOrder | Where-Object {$_ -cnotin $f12CatalogSlots})
$f12UnexpectedCatalog=@($f12CatalogSlots | Where-Object {$_ -cnotin $f12SlotOrder})
F12Check ($f12SlotOrder.Count -eq 12 -and @($f12SlotOrder | Select-Object -Unique).Count -eq 12 -and $f12CatalogProfiles.Count -eq 12 -and $f12CatalogSlots.Count -eq 12 -and $f12DuplicateSlots.Count -eq 0 -and $f12MissingExpected.Count -eq 0 -and $f12UnexpectedCatalog.Count -eq 0) ('F12 slot matrix matches independent 12-slot set without duplicates (profiles='+$f12CatalogProfiles.Count+' unique='+@($f12CatalogSlots | Select-Object -Unique).Count+' missing='+($f12MissingExpected -join ',')+' unexpected='+($f12UnexpectedCatalog -join ',')+' duplicates='+($f12DuplicateSlots -join ','))
$f12OrigGetSys=(Get-Item function:Get-SystemAnswers).ScriptBlock
$f12SysV6=@{}
function Get-SystemAnswers([string]$Domain,[string]$Type='A'){
 if($Type -eq 'AAAA'){if($f12SysV6.ContainsKey($Domain)){return @($f12SysV6[$Domain])};return @()}
 if($script:SysAnswers.ContainsKey($Domain)){return @($script:SysAnswers[$Domain])}
 return @()
}
function New-F12SlotNet($Profile,[string]$IpA,[string]$IpB='',[string[]]$V6=@(),[bool]$V6Validated=$false,[bool]$ProxyRefused=$false,[string]$FailServer=''){
 $cands=@()
 foreach($srv in @($Profile.servers)){
  $ok=($srv -ne $FailServer)
  $ansObj=@{};$valObj=@{};$valAObj=@{};$v6Obj=@{};$valV6Obj=@{}
  foreach($hn in @($f12H,$f12H2)){
   $useIp=if($srv -ne @($Profile.servers)[0] -and $IpB){$IpB}else{$IpA}
   $ansObj[$hn]=@($useIp)
   if($ok -and !$ProxyRefused){$valObj[$hn]=@($useIp);$valAObj[$hn]=$useIp}
   $v6Obj[$hn]=@($V6)
   if($V6Validated -and $ok -and !$ProxyRefused){$valV6Obj[$hn]=@($V6)}
  }
  $cands+=[pscustomobject]@{
   Server=[string]$srv;Template=[string]$Profile.template;DohValidated=($ok -and !$ProxyRefused);PlainValidated=$false;Validated=($ok -and !$ProxyRefused);ProxyRefused=$ProxyRefused
   TargetAnswers=[pscustomobject]$ansObj;TargetValidatedA=[pscustomobject]$valAObj;TargetValidatedAddresses=[pscustomobject]$valObj
   TargetAnswersV6=[pscustomobject]$v6Obj;TargetValidatedAddressesV6=[pscustomobject]$valV6Obj
   DohTlsV6=$(if($V6Validated){'TLS_OK_HTTP_200'}elseif($V6.Count -gt 0){'HTTPS_TCP_FAILURE'}else{'Not tested: NODATA'})
  }
 }
 return [pscustomobject]@{Resolver=[string]$Profile.template;Candidates=@($cands)}
}
try{
 foreach($slotId in $f12SlotOrder){
  $prof=@($f12Catalog.profiles | Where-Object {$_.slot -eq $slotId})[0]
  if($null -eq $prof){F12Check $false ('DNS-'+$slotId+'-MOCK (missing from profiles.json)');continue}
  $slotOk=$true;$slotDetail=''
  try{
   Reset-All;$f12SysV6=@{}
   $foreignKeep=[pscustomobject]@{Name='{f1200000-0000-0000-0000-000000000001}';Namespace=@('corp.internal.example');NameServers=@('10.0.0.53');DisplayName='Corp';Comment='CorpForeign'}
   $foreignOverlap=[pscustomobject]@{Name='{f1200000-0000-0000-0000-000000000002}';Namespace=@($f12H);NameServers=@('127.0.0.53');DisplayName='ForeignHit';Comment='AG_UNLOCKER_NRPT_V2'}
   $script:Targets=@($f12H,$f12H2);$script:Servers=@($prof.servers);$script:Template=[string]$prof.template;$script:ProfileName=[string]$prof.id
   $script:FakeNet=New-F12SlotNet $prof $f12A $f12B
   $script:SysAnswers=@{$f12H=@($f12A);$f12H2=@($f12A)}

   # 1. Refusal on foreign overlapping NRPT covering all targets preserves foreign state verbatim with zero AGDNS writes
   $foreignOverlap2=[pscustomobject]@{Name='{f1200000-0000-0000-0000-000000000003}';Namespace=@($f12H2);NameServers=@('127.0.0.53');DisplayName='ForeignHit2';Comment='AG_UNLOCKER_NRPT_V2'}
   $script:FakeRules=@($foreignKeep,$foreignOverlap,$foreignOverlap2)
   $refErr=''
   try{$null=Enable-State $true $false}catch{$refErr=$_.Exception.Message}
   if(!$refErr -or @($script:FakeRules | Where-Object {$_.Comment -eq 'CorpForeign'}).Count -ne 1 -or @($script:FakeRules | Where-Object {$_.Comment -eq 'AG_UNLOCKER_NRPT_V2'}).Count -ne 2 -or @($script:FakeRules | Where-Object {$_.Comment -like 'AgDns:*'}).Count -ne 0){
    $slotOk=$false;$slotDetail+='refusal-failed(err='+$refErr+');'
   }

   # 2. Clean connect preserves exact template (port/path) in FakeDoh + state.json, preserves unrelated foreign rule
   Reset-All;$f12SysV6=@{}
   $script:Targets=@($f12H,$f12H2);$script:Servers=@($prof.servers);$script:Template=[string]$prof.template;$script:ProfileName=[string]$prof.id
   $script:FakeNet=New-F12SlotNet $prof $f12A $f12B
   $script:SysAnswers=@{$f12H=@($f12A);$f12H2=@($f12A)}
   $script:FakeRules=@($foreignKeep)
   $en=Enable-State $true $false
   $st=Read-State
   $dohRec=@($script:FakeDoh | Where-Object {$_.ServerAddress -eq $prof.servers[0]})[0]
   if(!$en.Active -or $st.Template -cne [string]$prof.template -or $null -eq $dohRec -or $dohRec.DohTemplate -cne [string]$prof.template -or !$dohRec.AutoUpgrade -or $dohRec.AllowFallbackToUdp){
    $slotOk=$false;$slotDetail+='connect-template-mismatch;'
   }

   # 3. Slot-specific contract checks
   if($slotId -eq 'P9'){
    $refNet=New-F12SlotNet $prof $f12A '' @() $false $true
    $p9Bad=@($refNet.Candidates | Where-Object {Test-EligibleCandidate $_ $false}).Count
    if($p9Bad -ne 0){$slotOk=$false;$slotDetail+='p9-sorry-not-refused;'}
    # P9 -> P25 -> P9 on exact same IP 153.80.200.170
    $p25=@($f12Catalog.profiles | Where-Object {$_.slot -eq 'P25'})[0]
    $script:Template=[string]$p25.template;$script:ProfileName=[string]$p25.id;$script:FakeNet=New-F12SlotNet $p25 $f12A
    $en25=Enable-State $true $false
    $doh25=@($script:FakeDoh | Where-Object {$_.ServerAddress -eq '153.80.200.170'})[0]
    if(!$en25.Active -or $doh25.DohTemplate -cne [string]$p25.template){$slotOk=$false;$slotDetail+='p9-to-p25-failed;'}
    $script:Template=[string]$prof.template;$script:ProfileName=[string]$prof.id;$script:FakeNet=New-F12SlotNet $prof $f12A
    $en9=Enable-State $true $false
    $doh9=@($script:FakeDoh | Where-Object {$_.ServerAddress -eq '153.80.200.170'})[0]
    if(!$en9.Active -or $doh9.DohTemplate -cne [string]$prof.template){$slotOk=$false;$slotDetail+='p25-to-p9-failed;'}
   }elseif($slotId -eq 'P6'){
    $p6Net=New-F12SlotNet $prof $f12A $f12B @() $false $false '31.58.216.201'
    $p6Bad=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12B)}) $p6Net @($prof.servers) $false $true)
    if($p6Bad.Count -ne 1){$slotOk=$false;$slotDetail+='p6-single-fail-accepted-B;'}
   }elseif($slotId -eq 'P16'){
    $p6Ref=@($f12Catalog.profiles | Where-Object {$_.slot -eq 'P6'})[0]
    if($prof.id -eq $p6Ref.id -or @($prof.servers | Where-Object {$_ -in @($p6Ref.servers)}).Count -ne 0){$slotOk=$false;$slotDetail+='p16-not-distinct-from-p6;'}
   }elseif($slotId -eq 'P11'){
    # P11 -> P27 -> P29 -> P11 on shared IPs 109.120.187.249, 217.144.190.216
    foreach($nextId in @('P27','P29','P11')){
     $np=@($f12Catalog.profiles | Where-Object {$_.slot -eq $nextId})[0]
     $script:Template=[string]$np.template;$script:ProfileName=[string]$np.id;$script:FakeNet=New-F12SlotNet $np $f12A
     $enn=Enable-State $true $false
     $dn=@($script:FakeDoh | Where-Object {$_.ServerAddress -eq '109.120.187.249'})[0]
     if(!$enn.Active -or $dn.DohTemplate -cne [string]$np.template){$slotOk=$false;$slotDetail+='switch-'+$nextId+'-failed;'}
    }
   }elseif($slotId -eq 'P13'){
    $lumaV6='2a01:ecc0:400:463::2'
    $p13NetUnval=New-F12SlotNet $prof $f12A '' @($lumaV6) $false
    $p13Bad=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12A);AAAA=@($lumaV6)}) $p13NetUnval @($prof.servers) $false $true)
    if($p13Bad.Count -ne 1){$slotOk=$false;$slotDetail+='p13-unval-aaaa-accepted;'}
    $p13NetVal=New-F12SlotNet $prof $f12A '' @($lumaV6) $true
    $p13Good=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12A);AAAA=@($lumaV6)}) $p13NetVal @($prof.servers) $false $true)
    if($p13Good.Count -ne 0){$slotOk=$false;$slotDetail+='p13-val-aaaa-rejected;'}
   }elseif($slotId -eq 'P7'){
    if(@($st.Servers).Count -ne 2 -or '188.114.96.1' -notin @($st.Servers) -or '188.114.97.1' -notin @($st.Servers)){$slotOk=$false;$slotDetail+='p7-missing-pin;'}
   }elseif($slotId -eq 'P1'){
    $p1Net=New-F12SlotNet $prof $f12A '' @() $false $false '164.5.224.81'
    $p1Bad=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12Direct)}) $p1Net @($prof.servers) $false $true)
    if(@($p1Net.Candidates | Where-Object {Test-EligibleCandidate $_ $false}).Count -ne 1 -or $p1Bad.Count -ne 1){$slotOk=$false;$slotDetail+='p1-timeout-or-direct-bad;'}
   }elseif($slotId -eq 'P10'){
    $p13=@($f12Catalog.profiles | Where-Object {$_.slot -eq 'P13'})[0]
    $script:Servers=@($p13.servers);$script:Template=[string]$p13.template;$script:ProfileName=[string]$p13.id;$script:FakeNet=New-F12SlotNet $p13 $f12A
    $en13=Enable-State $true $false
    if(!$en13.Active -or $en13.Template -cne [string]$p13.template){$slotOk=$false;$slotDetail+='p10-to-p13-failed;'}
   }elseif($slotId -eq 'P29'){
    if($st.Template -cnotlike '*/rpc'){$slotOk=$false;$slotDetail+='p29-rpc-path-lost;'}
    if(Same-DohTemplate 'https://api.magicinfo.art/rpc' 'https://api.magicinfo.art/RPC'){$slotOk=$false;$slotDetail+='p29-path-case-collapsed;'}
   }elseif($slotId -eq 'P27'){
    if($st.Template -notmatch ':8443/dns-query$'){$slotOk=$false;$slotDetail+='p27-port-lost;'}
   }elseif($slotId -eq 'P31'){
    $p31Id='ru.magicdns.ru';$p31Template='https://ru.magicdns.ru/dns-query';$p31Pin='170.168.16.84'
    $p31Servers=@($prof.servers);$p31StateServers=@($st.Servers)
    if([string]$prof.id -cne $p31Id -or [string]$prof.template -cne $p31Template -or -not [bool]$prof.reserve -or -not [bool]$prof.experimental -or $p31Servers.Count -ne 1 -or [string]$p31Servers[0] -cne $p31Pin){
     $slotOk=$false;$slotDetail+='p31-catalog-metadata-mismatch;'
    }
    $p31GoodNet=New-F12SlotNet $prof $f12A
    $p31GoodBad=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12A)}) $p31GoodNet @($p31Pin) $false $true $null $p31Template)
    if(@($p31GoodNet.Candidates).Count -ne 1 -or @($p31GoodNet.Candidates | Where-Object {Test-EligibleCandidate $_ $false $p31Template}).Count -ne 1 -or $p31GoodBad.Count -ne 0){
     $slotOk=$false;$slotDetail+='p31-positive-fixture-rejected;'
    }
    $p31WrongTemplate='https://ru.magicdns.ru/wrong-query'
    $p31BadTplNet=[pscustomobject]@{
     Resolver=$p31Template
     Candidates=@([pscustomobject]@{Server=$p31Pin;Template=$p31WrongTemplate;DohValidated=$true;PlainValidated=$false;Validated=$true;TargetAnswers=[pscustomobject]@{$f12H=@($f12A)};TargetValidatedAddresses=[pscustomobject]@{$f12H=@($f12A)}})
    }
    $p31BadTpl=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12A)}) $p31BadTplNet @($p31Pin) $false $true $null $p31Template)
    if($p31BadTpl.Count -ne 1){$slotOk=$false;$slotDetail+='p31-negative-template-accepted;'}
    $p31WrongPin='170.168.16.85'
    $p31BadPinNet=[pscustomobject]@{
     Resolver=$p31Template
     Candidates=@([pscustomobject]@{Server=$p31WrongPin;Template=$p31Template;DohValidated=$true;PlainValidated=$false;Validated=$true;TargetAnswers=[pscustomobject]@{$f12H=@($f12A)};TargetValidatedAddresses=[pscustomobject]@{$f12H=@($f12A)}})
    }
    $p31BadPin=@(Get-FailedSystemHosts @([pscustomobject]@{Host=$f12H;A=@($f12A)}) $p31BadPinNet @($p31Pin) $false $true $null $p31Template)
    if($p31BadPin.Count -ne 1 -or @($p31BadPinNet.Candidates | Where-Object {Test-EligibleCandidate $_ $false $p31Template}).Count -ne 1){$slotOk=$false;$slotDetail+='p31-negative-pin-accepted;'}
    if($p31StateServers.Count -ne 1 -or [string]$p31StateServers[0] -cne $p31Pin){$slotOk=$false;$slotDetail+='p31-pin-not-applied;'}
    if($null -eq $dohRec -or [string]$dohRec.ServerAddress -cne $p31Pin -or [string]$dohRec.DohTemplate -cne $p31Template){$slotOk=$false;$slotDetail+='p31-doh-binding-mismatch;'}
   }

   # 4. Restore cleanly removes owned rules & DoH and preserves unrelated foreign rule verbatim
   $rest=Invoke-Restore
   if($rest.Code -ne 'ROLLED_BACK' -or @($script:FakeRules | Where-Object {$_.Comment -like 'AgDns:*'}).Count -ne 0 -or @($script:FakeRules | Where-Object {$_.Comment -eq 'CorpForeign'}).Count -ne 1){
    $slotOk=$false;$slotDetail+='restore-failed;'
   }

   # 5. P27 extra: pre-existing foreign DoH registration on shared IP restored verbatim via ResolveDoh + RollbackConflicts
   if($slotId -eq 'P27'){
    Reset-All
    $script:Servers=@($prof.servers);$script:Template=[string]$prof.template;$script:ProfileName=[string]$prof.id;$script:Targets=@($f12H,$f12H2)
    $script:FakeDoh=@([pscustomobject]@{ServerAddress='109.120.187.249';DohTemplate='https://other.invalid/dns-query';AllowFallbackToUdp=$true;AutoUpgrade=$false})
    $script:ResolveDoh=$true;$null=Invoke-ResolveConflicts;$script:ResolveDoh=$false
    $cur27=@($script:FakeDoh | Where-Object {$_.ServerAddress -eq '109.120.187.249'})[0]
    if($cur27.DohTemplate -cne [string]$prof.template){$slotOk=$false;$slotDetail+='p27-resolve-doh-port-lost;'}
    $null=Invoke-RollbackConflicts
    $rb27=@($script:FakeDoh | Where-Object {$_.ServerAddress -eq '109.120.187.249'})[0]
    if($rb27.DohTemplate -cne 'https://other.invalid/dns-query' -or !$rb27.AllowFallbackToUdp -or $rb27.AutoUpgrade){$slotOk=$false;$slotDetail+='p27-doh-rollback-failed;'}
   }
  }catch{
   $slotOk=$false;$slotDetail+='EXCEPTION:'+$_.Exception.Message
  }
  Write-Output ('DNS-'+$slotId+'-MOCK '+$(if($slotOk){'PASS'}else{'FAIL'})+' id='+$prof.id+' template='+$prof.template+$(if($slotDetail){' detail='+$slotDetail}else{''}))
  F12Check $slotOk ('DNS-'+$slotId+'-MOCK ('+$prof.id+') '+$slotDetail)
 }
}finally{
 Set-Item -Path function:Get-SystemAnswers -Value $f12OrigGetSys
}

if($f12Failures.Count -gt 0){
 throw ('FAIL R4 F12 suite had '+$f12Failures.Count+' failure(s): '+($f12Failures -join ' | '))
}

Assert-AgDnsIsolationState -Phase 'post-suite' -RequireMocks:$true
Write-Output ('CONFLICT_RESOLUTION_PASS '+$script:Pass)
