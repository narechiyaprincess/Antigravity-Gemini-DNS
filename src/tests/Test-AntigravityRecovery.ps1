#requires -Version 5.1
<#
.SYNOPSIS
  Verify a restored Antigravity desktop installation without changing it or starting a VM.
.DESCRIPTION
  Run as the desktop user. Supply a trusted local AGDNS executable. The default check
  requires the installed file to match the Restored journal entry and Google's signature.
  Login hints are independent of file integrity. A missing hint is not proof of access.
#>
[CmdletBinding()]
param(
 [Parameter(Mandatory)][string]$ExePath,
 [switch]$RequireRunning,
 [ValidateSet('license_required','location_unavailable')][string]$ExpectedLoginFailure
)
$ErrorActionPreference='Stop'
$exe=(Resolve-Path -LiteralPath $ExePath).Path
$journal=Join-Path $env:LOCALAPPDATA 'AntigravityDnsUnlocker\patcher\patcher-journal.json'
$target=Join-Path $env:LOCALAPPDATA 'Programs\antigravity\resources\bin\language_server.exe'
$initial=(Get-FileHash -LiteralPath $journal -Algorithm SHA256).Hash
$doc=Get-Content -LiteralPath $journal -Raw -Encoding UTF8 | ConvertFrom-Json
$rows=@($doc.Entries | Where-Object { $_.TargetId -eq 'Antigravity' -and $_.TargetPath -eq $target })
if($rows.Count -ne 1 -or $rows[0].Phase -ne 'Restored'){throw 'EXPECTED_ONE_RESTORED_DESKTOP_ENTRY'}
$expected=$rows[0].OrigHash
if($expected -notmatch '^[A-Fa-f0-9]{64}$' -or (Get-FileHash -LiteralPath $target).Hash -ne $expected){
 throw 'ORIGINAL_HASH_MISMATCH_OR_APP_UPDATED'
}
$signature=Get-AuthenticodeSignature -LiteralPath $target
if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.GetNameInfo(
 [Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -ne 'Google LLC'){
 throw 'ORIGINAL_GOOGLE_SIGNATURE_NOT_VALID'
}
$json=& $exe --patcher-scan antigravity | Out-String
if($LASTEXITCODE -ne 0){throw 'READ_ONLY_SCAN_FAILED'}
$scan=$json | ConvertFrom-Json
if($scan.TargetPath -ne $target -or $scan.CurrentSha256 -ne $expected -or $scan.State -ne 'Unpatched' -or
   $scan.CanRestore -or $scan.SignatureState -ne 'Valid'){throw 'RESTORED_SCAN_MISMATCH'}
$running=@(Get-Process -Name language_server -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $target }).Count
if($RequireRunning -and !$running){throw 'DESKTOP_SERVER_NOT_RUNNING'}
if((Get-FileHash -LiteralPath $journal).Hash -ne $initial -or (Get-FileHash -LiteralPath $target).Hash -ne $expected){
 throw 'STATE_CHANGED_DURING_CHECK'
}
if($ExpectedLoginFailure -and $ExpectedLoginFailure -ne $scan.LastLoginFailure){throw 'LOGIN_HINT_MISMATCH'}
[pscustomobject]@{
 FileCheck='RESTORED_GOOGLE_ORIGINAL_PASS'
 Version=$scan.Version
 Sha256=$expected
 RunningCopies=$running
 LastLoginFailure=$scan.LastLoginFailure
 ModelAccess='NOT_TESTED'
}
