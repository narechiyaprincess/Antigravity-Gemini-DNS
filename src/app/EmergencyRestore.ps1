param([ValidateSet('ru','en')][string]$Language=$(if([Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName -eq 'ru'){'ru'}else{'en'}))
$English=$Language -eq 'en'
$ErrorActionPreference='Stop'
# This script elevates itself: only the system's module folder is searched, set before the first cmdlet (Add-Type would be autoloaded from the user's folders).
$env:PSModulePath=[IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell\v1.0\Modules')
Add-Type -AssemblyName System.Windows.Forms
$exePath=[IO.Path]::Combine($PSScriptRoot,'AGDNS.exe')
if([IO.File]::Exists($exePath) -and !([IO.File]::GetAttributes($exePath) -band [IO.FileAttributes]::ReparsePoint)){
 $prevEap=$ErrorActionPreference
 $ErrorActionPreference='Continue'
 try {
  $exeOut=(& $exePath --restore 2>&1 | Out-String).Trim()
  $exeExit=$LASTEXITCODE
 } finally {
  $ErrorActionPreference=$prevEap
 }
 if([string]::IsNullOrWhiteSpace($exeOut)){$exeOut=if($English){"AGDNS.exe --restore exited with code $exeExit."}else{"AGDNS.exe --restore завершился с кодом $exeExit."}}
 $exeTitle=if($exeExit -eq 0){'Restore AGDNS'}elseif($English){'Restore AGDNS — review required'}else{'Restore AGDNS — требуется проверка'}
 [Windows.Forms.MessageBox]::Show($exeOut,$exeTitle) | Out-Null
 exit $exeExit
}
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(!$admin){
 try {$argsText='-NoProfile -ExecutionPolicy Bypass -File "'+$PSCommandPath+'" -Language '+$Language;$p=Start-Process -FilePath (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe') -ArgumentList $argsText -Verb RunAs -WindowStyle Hidden -PassThru;$p.WaitForExit();exit $p.ExitCode}catch{$message=if($English){'UAC was not approved. Network settings were not changed.'}else{'UAC не подтверждён. Сетевые настройки не изменены.'};[Windows.Forms.MessageBox]::Show($message,'Restore AGDNS') | Out-Null;exit 1}
}
try {
 . ([IO.Path]::Combine($PSScriptRoot,'Engine.ps1')) -LibraryOnly
 $Action='restore'
 $result=Invoke-Engine
 $remaining=@()
 if($result -and $result.PSObject.Properties['RemainingScopes'] -and $null -ne $result.RemainingScopes){$remaining=@($result.RemainingScopes | Where-Object {$_} | ForEach-Object {[string]$_})}
 $bpPath=if(Get-Command Get-BrowserPolicyBackupPath -ErrorAction SilentlyContinue){Get-BrowserPolicyBackupPath}else{[IO.Path]::Combine([Environment]::GetFolderPath('CommonApplicationData'),'AntigravityDnsUnlocker','browser-policy-backup.json')}
 if([IO.File]::Exists($bpPath) -and 'browser-policy' -notin $remaining){$remaining+='browser-policy'}
 $defaultMachineRoot=[IO.Path]::Combine([Environment]::GetFolderPath('CommonApplicationData'),'AntigravityDnsUnlocker')
 $buPath=if($script:Root -and !([string]::Equals([IO.Path]::GetFullPath([string]$script:Root),[IO.Path]::GetFullPath($defaultMachineRoot),[StringComparison]::OrdinalIgnoreCase))){[IO.Path]::Combine([string]$script:Root,'browser-user-backup.json')}else{[IO.Path]::Combine([Environment]::GetFolderPath('LocalApplicationData'),'AntigravityDnsUnlocker','browser-user-backup.json')}
 if([IO.File]::Exists($buPath) -and 'browser-user' -notin $remaining){$remaining+='browser-user'}
 $incompleteCodes=@('RECOVERY_REQUIRED','CONFLICT_BACKUP_INVALID','CONFLICT_BACKUP_REPARSE_POINT','ZAPRET_ROLLBACK_FAILED','ZAPRET_PARTIAL_RECOVERY_REQUIRED','ENGINE_ERROR')
 $resCode=if($result -and $result.PSObject.Properties['Code']){[string]$result.Code}else{''}
 $statusObj=if($result -and $result.PSObject.Properties['Status']){$result.Status}else{$null}
 $statusCode=if($statusObj -and $statusObj.PSObject.Properties['Code']){[string]$statusObj.Code}else{''}
 $statusPending=($null -ne $statusObj -and $statusObj.PSObject.Properties['HasDisconnectRollbackPending'] -and [bool]$statusObj.HasDisconnectRollbackPending)
 $retained=($null -ne $result -and $result.PSObject.Properties['BrowserPoliciesRetained'] -and [bool]$result.BrowserPoliciesRetained)
 $incomplete=($remaining.Count -gt 0) -or $retained -or ($resCode -in $incompleteCodes) -or $statusPending -or ($statusCode -in $incompleteCodes)
 if($incomplete){
  if($null -eq $result){$result=[pscustomobject]@{State='Failed (restorable)';Code='RECOVERY_REQUIRED'}}
  if($remaining.Count -gt 0 -or !$result.PSObject.Properties['RemainingScopes']){$result | Add-Member -NotePropertyName RemainingScopes -NotePropertyValue @($remaining) -Force}
  if(!$result.PSObject.Properties['CompletedScopes'] -and $statusObj -and $statusObj.PSObject.Properties['JournalPhase'] -and [string]$statusObj.JournalPhase -eq 'Restored'){$result | Add-Member -NotePropertyName CompletedScopes -NotePropertyValue @('journal (state.json: Restored)') -Force}
  if(!$result.PSObject.Properties['NextStep']){$nextMsg=if($English){'Run AGDNS.exe --restore or AGDNS.exe --browser-inject-rollback to complete remaining scopes.'}else{'Выполните AGDNS.exe --restore или AGDNS.exe --browser-inject-rollback для завершения оставшихся областей.'};$result | Add-Member -NotePropertyName NextStep -NotePropertyValue $nextMsg -Force}
  if(!$result.PSObject.Properties['Code'] -or $resCode -notin $incompleteCodes){$result | Add-Member -NotePropertyName Code -NotePropertyValue 'RECOVERY_REQUIRED' -Force}
  $title=if($English){'Restore AGDNS — review required'}else{'Restore AGDNS — требуется проверка'}
  [Windows.Forms.MessageBox]::Show(($result | ConvertTo-Json -Depth 10),$title) | Out-Null
  exit 1
 }
 [Windows.Forms.MessageBox]::Show(($result | ConvertTo-Json -Depth 10),'Restore AGDNS') | Out-Null
 exit 0
}catch{$title=if($English){'Restore AGDNS — review required'}else{'Restore AGDNS — требуется проверка'};[Windows.Forms.MessageBox]::Show($_.Exception.Message,$title) | Out-Null;exit 1}
