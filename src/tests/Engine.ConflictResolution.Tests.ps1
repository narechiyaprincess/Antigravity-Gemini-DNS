param([Parameter(Mandatory=$true)][string]$ScratchPath,[string]$AppPath='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\tools\BoundedProcess.ps1')
$srcRoot=if($AppPath){$AppPath}else{(Resolve-Path (Join-Path $PSScriptRoot '..\app')).Path}
$engine=Join-Path $srcRoot 'Engine.ps1'

New-Item -ItemType Directory -Path $ScratchPath -Force | Out-Null
$script:Root=Join-Path $ScratchPath 'state'
$script:HostsFixture=Join-Path $ScratchPath 'hosts'
[IO.File]::WriteAllText($script:HostsFixture,"127.0.0.1 localhost`r`n::1 localhost`r`n",[Text.UTF8Encoding]::new($false))

. $engine -LibraryOnly -Servers @('94.140.14.14','94.140.15.15') -Template 'https://dns.adguard-dns.com/dns-query' -ProfileName 'AdGuard'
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
function New-NetFirewallRule {
 [CmdletBinding()] param($Name,$DisplayName,$Group,$Direction,$Action,$Enabled,$Profile,$Protocol,$Program,$RemoteAddress,$RemotePort,$Service)
 $script:FakeFwRules=@($script:FakeFwRules | Where-Object {$_.Name -ne $Name})
 $script:FakeFwRules+= [pscustomobject]@{Name=$Name;DisplayName=$DisplayName;Group=$Group;Direction=$Direction;Action=$Action;Enabled=$Enabled;Program=$Program;Protocol=$Protocol;RemotePort=$RemotePort;Service=$Service}
}
function Disable-NetFirewallRule { [CmdletBinding()] param($Name) foreach($r in @($script:FakeFwRules)){if($r.Name -eq $Name){$r.Enabled='False'}} }
function Enable-NetFirewallRule { [CmdletBinding()] param($Name) foreach($r in @($script:FakeFwRules)){if($r.Name -eq $Name){$r.Enabled='True'}} }
function Remove-NetFirewallRule { [CmdletBinding()] param($Name) $script:FakeFwRules=@($script:FakeFwRules | Where-Object {$_.Name -ne $Name}) }
function Get-Network([bool]$IncludePlain=$false) {
 $script:NetCalls++
 if($script:FakeNet -is [scriptblock]){return (& $script:FakeNet $script:NetCalls $IncludePlain)}
 return $script:FakeNet
}
function Get-SystemAnswers([string]$Domain,[string]$Type='A') {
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
   [pscustomobject]@{Server='94.140.14.14';DohValidated=$true;PlainValidated=$false;Validated=$true;TargetAnswers=[pscustomobject]@{'daily-cloudcode-pa.googleapis.com'=@('142.250.1.10');'cloudcode-pa.googleapis.com'=@('142.250.1.11')}},
   [pscustomobject]@{Server='94.140.15.15';DohValidated=$true;PlainValidated=$false;Validated=$true;TargetAnswers=[pscustomobject]@{'daily-cloudcode-pa.googleapis.com'=@('142.250.1.10');'cloudcode-pa.googleapis.com'=@('142.250.1.11')}}
  )
 }
 $script:SysAnswers=@{'daily-cloudcode-pa.googleapis.com'=@('142.250.1.10');'cloudcode-pa.googleapis.com'=@('142.250.1.11')}
}

# 1. False-positive fix: Same-NamespaceSet handles trailing dot + case
Reset-All
Check (Same-NamespaceSet @('DAILY-CLOUDCODE-PA.GOOGLEAPIS.COM.') @('daily-cloudcode-pa.googleapis.com')) 'Same-NamespaceSet ignores case and trailing dot'

# 2. False-positive fix: DoH SNI IP rotation succeeds on re-query while bogus 127.0.0.53 refuses
Reset-All
$rotatedCalls=0
$script:FakeNet={
 param($n,$p)
 $ip=if($n -eq 1){'142.250.1.10'}else{'172.217.5.10'}
 [pscustomobject]@{Candidates=@([pscustomobject]@{Server='94.140.14.14';DohValidated=$true;Validated=$true;TargetAnswers=[pscustomobject]@{'daily-cloudcode-pa.googleapis.com'=@($ip);'cloudcode-pa.googleapis.com'=@($ip)}})}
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

# 7. Firewall default-outbound-block adds scoped Allow + rollback; explicit Outbound Block rules are NEVER disabled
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

# 8. Scoped Alternative hosts Mode for GPO conflict + JC-1 preserved + Disconnect cleanup + NRPT switch cleanup
Reset-All
$script:Targets=@('daily-cloudcode-pa.googleapis.com','cloudcode-pa.googleapis.com','.google.com')
$script:FakeEffective=@([pscustomobject]@{Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers='10.0.0.1'})
$gpoSt=Get-Status
Check ($gpoSt.Code -eq 'NRPT_GPO_CONFLICT') 'Effective GPO policy detected as NRPT_GPO_CONFLICT'
$script:AltHosts=$true;$script:ResolveNrpt=$true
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

# 12. AG-P1-05: AltHosts status stays ALT_HOSTS_ACTIVE even when GPO/NRPT conflict is present
Reset-All
$script:FakeEffective=@([pscustomobject]@{Namespace=@('daily-cloudcode-pa.googleapis.com');NameServers='10.0.0.1'})
$script:AltHosts=$true;$null=Invoke-ResolveConflicts;$script:AltHosts=$false
$altSt=Get-Status
Check ($altSt.AltHostsActive -and $altSt.State -eq 'Alternative active' -and $altSt.Code -eq 'ALT_HOSTS_ACTIVE') 'AG-P1-05: Get-Status reports ALT_HOSTS_ACTIVE even over GPO conflict'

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

# 24. HF2-NET-01 (O1-04): Orphaned AGDNS_ALT_HOSTS block (without conflict-backup.json) is preserved on failed NRPT apply rollback and retained after verified apply (no preimage, no marker-only delete).
Reset-All
[IO.File]::WriteAllText($script:HostsFixture,"127.0.0.1 localhost`r`n# AGDNS_ALT_HOSTS_BEGIN`r`n142.250.1.10 daily-cloudcode-pa.googleapis.com`r`n# AGDNS_ALT_HOSTS_END`r`n",[Text.UTF8Encoding]::new($false))
Check (!(Test-Path -LiteralPath $script:ConflictBackupPath)) 'HF2-NET-01 setup: conflict-backup.json absent while orphaned AltHosts block exists'
$origSysAns=(Get-Item function:Get-SystemAnswers).ScriptBlock
try {
 Set-Item -Path function:Get-SystemAnswers -Value { param($Domain) return @('10.0.0.1') }
 $failAltErr=''
 try { $null=Enable-State $true $false } catch { $failAltErr=$_.Exception.Message }
 $hostsAfterFail=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
 Check ($failAltErr -match 'APPLY_FAILED_ROLLED_BACK' -and $hostsAfterFail -match '# AGDNS_ALT_HOSTS_BEGIN') 'HF2-NET-01: failed NRPT apply rollback preserves orphaned AltHosts block'
} finally {
 Set-Item -Path function:Get-SystemAnswers -Value $origSysAns
}
$okAltSt=Enable-State $true $false
$hostsAfterOk=[IO.File]::ReadAllText($script:HostsFixture,[Text.UTF8Encoding]::new($false))
Check ($okAltSt.Active -and ($hostsAfterOk -match 'AGDNS_ALT_HOSTS_BEGIN') -and ($hostsAfterOk -match 'daily-cloudcode-pa.googleapis.com')) 'O1-04 HF2-NET-01: verified NRPT apply retains orphaned AltHosts block without backup preimage; explicit ResolveHosts is the removal path'
$null=Invoke-Restore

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

# T-W2b: 18-rule Invoke-Restore without conflict-backup.json and without AGDNS-Compat-* skips NetSecurity (0 Get-NetFirewallRule calls)
Reset-All
$script:Targets=@($script:CoreHosts)+@($script:GeminiHosts)+@($script:GoogleNamespaces)
$ans18=@{}
foreach($h in @(Get-Hosts $script:Targets)){$ans18[$h]=@('142.250.1.10');$script:SysAnswers[$h]=@('142.250.1.10')}
$script:FakeNet=[pscustomobject]@{
 Candidates=@(
  [pscustomobject]@{Server='94.140.14.14';DohValidated=$true;PlainValidated=$false;Validated=$true;TargetAnswers=[pscustomobject]$ans18},
  [pscustomobject]@{Server='94.140.15.15';DohValidated=$true;PlainValidated=$false;Validated=$true;TargetAnswers=[pscustomobject]$ans18}
 )
}
$en18=Enable-State $true $false
$script:FwRuleQueryCalls=0
$rest18=Invoke-Restore
Check ($en18.Active -and $rest18.Code -eq 'ROLLED_BACK' -and $script:FakeRules.Count -eq 0 -and $script:FakeDoh.Count -eq 0 -and $script:FwRuleQueryCalls -eq 0) '1.2.4.2 T-W2b: 18-rule Invoke-Restore without conflict-backup or AGDNS-Compat registry rules makes 0 NetSecurity calls'

Write-Output ('CONFLICT_RESOLUTION_PASS '+$script:Pass)
