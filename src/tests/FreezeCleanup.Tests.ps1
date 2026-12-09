param([Parameter(Mandatory=$true)][string]$ScratchRoot)
$ErrorActionPreference='Stop'
$fixture=[IO.Path]::GetFullPath($ScratchRoot)
if(Test-Path -LiteralPath $fixture){throw 'FRESH_FIXTURE_REQUIRED'}
[IO.Directory]::CreateDirectory((Join-Path $fixture 'tools'))|Out-Null
[IO.File]::Copy((Join-Path $PSScriptRoot '..\..\tools\freeze-cleanup.ps1'),(Join-Path $fixture 'tools\freeze-cleanup.ps1'),$false)
$helper=Join-Path $fixture 'tools\TestStand.Paths.ps1'
[IO.File]::Copy((Join-Path $PSScriptRoot '..\..\tools\TestStand.Paths.ps1'),$helper,$false)
$local=Join-Path $fixture 'synthetic-stand'
[IO.Directory]::CreateDirectory($local)|Out-Null
# Redirect only the copied helper. No real registration or disk is opened by this fixture.
[IO.File]::AppendAllText($helper,("`r`nfunction Get-TestStandRoot {{ '{0}' }}`r`n" -f $local.Replace("'","''")))
$paths=@('.work\v1.2.0\build\S4\S4_MEASUREMENT_RECEIPT.md','.work\v1.2.0\build\S9\S9_RECEIPT.md',
 '.work\v1.2.0\build\S5\S5_RECEIPT.md','.work\v1.2.0\build\HANDOFF_20261110.md',
 '.work\raw.json','src\.work\raw.png','release\candidate.exe','src\app\obj\generated.txt','src\app\bin\generated.txt')
foreach($p in $paths){$file=Join-Path $fixture $p;[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file))|Out-Null;[IO.File]::WriteAllText($file,'fixture')}
& (Join-Path $fixture 'tools\freeze-cleanup.ps1') -Apply | Out-Null
foreach($p in $paths[0..6]){if(-not (Test-Path -LiteralPath (Join-Path $fixture $p))){throw "RAW_EVIDENCE_LOST: $p"}}
if((Test-Path -LiteralPath (Join-Path $fixture 'src\app\obj')) -or (Test-Path -LiteralPath (Join-Path $fixture 'src\app\bin'))){throw 'BUILD_CLEANUP_FAILED'}
foreach($p in $paths[0..3]){if(-not (Test-Path -LiteralPath (Join-Path $fixture ('docs\evidence\'+[IO.Path]::GetFileName($p))))){throw "RECEIPT_NOT_PRESERVED: $p"}}
$obj=Join-Path $fixture 'src\app\obj';[IO.Directory]::CreateDirectory($obj)|Out-Null
[IO.File]::WriteAllText((Join-Path $fixture 'docs\evidence\S9_RECEIPT.md'),'conflicting receipt')
$refused=$false
try{& (Join-Path $fixture 'tools\freeze-cleanup.ps1') -Apply | Out-Null}catch{if($_.Exception.Message -notlike 'EVIDENCE_DESTINATION_CONFLICT:*'){throw};$refused=$true}
if(-not $refused -or -not (Test-Path -LiteralPath $obj)){throw 'CONFLICT_DID_NOT_STOP_BEFORE_DELETION'}
[IO.File]::WriteAllText((Join-Path $fixture 'docs\evidence\S9_RECEIPT.md'),'fixture')

function Assert-CleanupRefusal([string]$Expected) {
 $refusal=$null
 try{& (Join-Path $fixture 'tools\freeze-cleanup.ps1') -Apply | Out-Null}
 catch{$refusal=$_.Exception.Message}
 if($refusal -notlike "$Expected*"){throw "EXPECTED $Expected, got: $refusal"}
 if(-not (Test-Path -LiteralPath $obj)){throw 'CLEANUP_RAN_BEFORE_PREFLIGHT_COMPLETED'}
}

$registrationPath=Join-Path $local 'stand.json'
[IO.File]::WriteAllText($registrationPath,'{invalid')
Assert-CleanupRefusal 'TEST_STAND_REGISTRATION_UNREADABLE'
$registration=[ordered]@{
 Schema=1; Id='4351bb66-def4-4c67-a172-5225b7db3b1a'; Network='Isolated'
 StorageRoot=(Join-Path $fixture 'machine')
 Qemu=(Join-Path $local 'qemu-system-x86_64.exe'); QemuImg=(Join-Path $local 'qemu-img.exe')
 Firmware=(Join-Path $local 'uefi.fd'); Nvram=(Join-Path $local 'vars.fd')
 Chain=@((Join-Path $local 'working.qcow2'), (Join-Path $obj 'parent-without-extension'))
}
$backing=$registration.Chain[1]
[IO.File]::WriteAllText($backing,'synthetic backing bytes')
[IO.File]::WriteAllText($registrationPath,($registration | ConvertTo-Json))
Assert-CleanupRefusal 'TEST_STAND_PROTECTED_PATH'
if([IO.File]::ReadAllText($backing) -cne 'synthetic backing bytes'){throw 'BACKING_FILE_CHANGED'}
$registration.Schema=2
$registration.Id=[guid]::NewGuid().ToString()
$registration.Accelerator='whpx'
$registration.CpuCount=4
$registration.MemoryMiB=8192
$registration.Chain=@($backing)
[IO.File]::WriteAllText($registrationPath,($registration | ConvertTo-Json))
Assert-CleanupRefusal 'TEST_STAND_PROTECTED_PATH'
if([IO.File]::ReadAllText($backing) -cne 'synthetic backing bytes'){throw 'STANDALONE_DISK_CHANGED'}
[IO.File]::Delete($registrationPath)
$unregistered=Join-Path $obj 'unregistered.qcow2'
[IO.File]::WriteAllText($unregistered,'synthetic marker')
Assert-CleanupRefusal 'TEST_STAND_ASSET_IN_CLEANUP'
[IO.File]::Delete($unregistered)
foreach($secretOrMeta in @('guest-admin.dpapi','running.json','installation-complete.json')){
 $guarded=Join-Path $obj $secretOrMeta
 [IO.File]::WriteAllText($guarded,'synthetic guard marker')
 Assert-CleanupRefusal 'TEST_STAND_ASSET_IN_CLEANUP'
 [IO.File]::Delete($guarded)
}
# Storage safety refuses both repo checkout overlap and system temp/cache directories.
. $helper
$tempBlocked=$false
try{Assert-TestStandSafeStorage (Join-Path ([IO.Path]::GetTempPath()) 'agdns-unsafe-stand') $fixture}catch{if($_.Exception.Message -like 'TEST_STAND_STORAGE_IN_TEMP_CACHE:*'){$tempBlocked=$true}else{throw}}
if(-not $tempBlocked){throw 'TEMP_STORAGE_NOT_BLOCKED'}
$repoBlocked=$false
try{Assert-TestStandSafeStorage (Join-Path $fixture 'stand-inside-repo') $fixture}catch{if($_.Exception.Message -eq 'TEST_STAND_STORAGE_OVERLAPS_CHECKOUT'){$repoBlocked=$true}else{throw}}
if(-not $repoBlocked){throw 'REPO_STORAGE_NOT_BLOCKED'}

# Create a junction within the fixture, using ordinary user rights.
$junction=Join-Path $obj 'forward-to-stand'
$null=New-Item -ItemType Junction -Path $junction -Target $local
Assert-CleanupRefusal 'NESTED_REPARSE_POINT'
[IO.Directory]::Delete($junction)
$linkParent=Join-Path $fixture 'src\tools'
$null=New-Item -ItemType Junction -Path $linkParent -Target $local
Assert-CleanupRefusal 'TEST_STAND_REPARSE_POINT'
if(-not (Test-Path -LiteralPath $local)){throw 'JUNCTION_TARGET_LOST'}
[IO.Directory]::Delete($linkParent)
'FREEZE_CLEANUP_PASS raw-preserved receipts-additive conflict-fails-before-delete stand-guard preflight'
