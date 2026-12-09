#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('status','doctor','check','register','start','stop','restart','wait-ready','screen','link-down','link-up','host-snapshot','verify-host')][string]$Action = 'status',
    [string]$FromReceipt,
    [string]$InstallMedia,
    [string]$SeedMedia,
    [string]$SnapshotPath,
    [string]$BaselinePath,
    [int]$TimeoutSeconds = 180,
    [switch]$Headless,
    [switch]$Nat,
    [switch]$Png
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'TestStand.Paths.ps1')
. (Join-Path $PSScriptRoot 'TestStand.Qemu.ps1')
. (Join-Path $PSScriptRoot '..\src\tools\BoundedProcess.ps1')

$qmpActions = @('start','stop','restart','wait-ready','screen','link-down','link-up')
if ($PSVersionTable.PSVersion.Major -lt 7 -and $Action -in $qmpActions) {
    $pwsh = Resolve-TestStandPwsh
    if (-not $pwsh) {
        $fallback = [ordered]@{
            Schema = 1
            CheckedUtc = [DateTime]::UtcNow.ToString('o')
            Status = 'BLOCKED'
            Blockers = @("TEST_STAND_POWERSHELL_7_REQUIRED: action '$Action' requires PowerShell 7 (pwsh.exe) for QMP UNIX domain sockets")
        }
        $fallback | ConvertTo-Json -Depth 6
        exit 2
    }
    $forward = @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$PSCommandPath,'-Action',$Action)
    if ($FromReceipt) { $forward += @('-FromReceipt',$FromReceipt) }
    if ($InstallMedia) { $forward += @('-InstallMedia',$InstallMedia) }
    if ($SeedMedia) { $forward += @('-SeedMedia',$SeedMedia) }
    if ($SnapshotPath) { $forward += @('-SnapshotPath',$SnapshotPath) }
    if ($BaselinePath) { $forward += @('-BaselinePath',$BaselinePath) }
    if ($PSBoundParameters.ContainsKey('TimeoutSeconds')) { $forward += @('-TimeoutSeconds',[string]$TimeoutSeconds) }
    if ($Headless) { $forward += '-Headless' }
    if ($Nat) { $forward += '-Nat' }
    if ($Png) { $forward += '-Png' }
    & $pwsh @forward
    exit $LASTEXITCODE
}

$repo = ConvertTo-TestStandPath (Join-Path $PSScriptRoot '..')
$registrationPath = Join-Path (Get-TestStandRoot) 'stand.json'
$report = [ordered]@{
    Schema = 1
    Id = '4351bb66-def4-4c67-a172-5225b7db3b1a'
    CheckedUtc = [DateTime]::UtcNow.ToString('o')
    Registration = $registrationPath
    Status = 'BLOCKED'
    Blockers = @()
}

if ($Action -eq 'host-snapshot') {
    try {
        $snap = Get-TestStandHostSnapshot
        $standForGuard = Read-TestStandRegistration
        if ($standForGuard) { $report.Id = $standForGuard.Id }
        if ($SnapshotPath) {
            $outFull = ConvertTo-TestStandPath ([IO.Path]::GetFullPath($SnapshotPath))
            Assert-TestStandNoReparse $outFull
            if ((Test-TestStandWithin $outFull $repo)) { throw "TEST_STAND_SNAPSHOT_IN_REPO: $outFull" }
            if ($standForGuard -and (Test-TestStandWithin $outFull (ConvertTo-TestStandPath $standForGuard.StorageRoot))) {
                throw "TEST_STAND_SNAPSHOT_IN_VM_STORAGE: $outFull"
            }
            [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($outFull)) | Out-Null
            [IO.File]::WriteAllText($outFull, ($snap | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
            $report.SnapshotPath = $outFull
        }
        $report.Status = 'HOST_SNAPSHOT_CAPTURED'
        $report.HostSnapshot = $snap
    } catch {
        $report.Status = 'BLOCKED'
        $report.Blockers += $_.Exception.Message
    }
    $report | ConvertTo-Json -Depth 9
    if ($report.Status -eq 'BLOCKED') { exit 2 }
    exit 0
}

if ($Action -eq 'verify-host') {
    try {
        $standForGuard = Read-TestStandRegistration
        if ($standForGuard) { $report.Id = $standForGuard.Id }
        if (-not $BaselinePath) { throw 'TEST_STAND_BASELINE_PATH_REQUIRED' }
        $baseFull = ConvertTo-TestStandPath ([IO.Path]::GetFullPath($BaselinePath))
        Assert-TestStandNoReparse $baseFull
        if (-not (Test-Path -LiteralPath $baseFull -PathType Leaf)) { throw "TEST_STAND_BASELINE_MISSING: $baseFull" }
        $baseline = Get-Content -LiteralPath $baseFull -Raw | ConvertFrom-Json
        $current = Get-TestStandHostSnapshot
        $cmp = Compare-TestStandHostSnapshots $baseline $current
        $report.BaselinePath = $baseFull
        $report.HostComparison = $cmp
        if ($cmp.AllUnchanged) {
            $report.Status = 'HOST_ISOLATION_VERIFIED'
        } else {
            $report.Status = 'BLOCKED'
            $report.Blockers += ('HOST_ISOLATION_DRIFT: ' + ($cmp.DriftedFields -join ', '))
        }
        if ($SnapshotPath) {
            $outFull = ConvertTo-TestStandPath ([IO.Path]::GetFullPath($SnapshotPath))
            Assert-TestStandNoReparse $outFull
            if ((Test-TestStandWithin $outFull $repo)) { throw "TEST_STAND_SNAPSHOT_IN_REPO: $outFull" }
            [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($outFull)) | Out-Null
            [IO.File]::WriteAllText($outFull, ($report | ConvertTo-Json -Depth 9), [Text.UTF8Encoding]::new($false))
            $report.SnapshotPath = $outFull
        }
    } catch {
        $report.Status = 'BLOCKED'
        $report.Blockers += $_.Exception.Message
    }
    $report | ConvertTo-Json -Depth 9
    if ($report.Status -eq 'BLOCKED') { exit 2 }
    exit 0
}

$lock = [Threading.Mutex]::new($false, 'Local\AGDNS-TestStand-Lifecycle')
$held = $false
try {
    try { $held = $lock.WaitOne(12000) }
    catch [Threading.AbandonedMutexException] { $held = $true }
    if (-not $held) { throw 'TEST_STAND_COMMAND_IN_PROGRESS' }
    $report.QemuProcessIds = @(Get-Process -Name 'qemu-system-*' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id)
    if ($Action -eq 'register') {
        if (-not $FromReceipt) { throw 'TEST_STAND_RECOVERY_RECEIPT_REQUIRED' }
        Assert-TestStandNoReparse $registrationPath
        if (Read-TestStandRegistration) { throw 'TEST_STAND_REGISTRATION_EXISTS: preserve the current registration' }
        $stand = Read-TestStandRegistration (ConvertTo-TestStandPath ([IO.Path]::GetFullPath($FromReceipt)))
        if (-not $stand) { throw 'TEST_STAND_RECOVERY_RECEIPT_MISSING' }
    } else {
        $stand = Read-TestStandRegistration
    }
    if (-not $stand) {
        $report.Blockers += 'TEST_STAND_NOT_REGISTERED: register the provisioned disk, its complete lineage, NVRAM and the trusted runtime'
    } else {
        $storage = ConvertTo-TestStandPath $stand.StorageRoot
        $files = @($stand.Qemu, $stand.QemuImg, $stand.Firmware, $stand.Nvram) + @($stand.Chain)
        try {
            Assert-TestStandSafeStorage $storage $repo
        } catch {
            $report.Blockers += $_.Exception.Message
        }
        foreach ($file in $files) {
            $full = ConvertTo-TestStandPath $file
            Assert-TestStandNoReparse $full
            if (-not (Test-TestStandWithin $full $storage)) { $report.Blockers += "TEST_STAND_FILE_OUTSIDE_STORAGE: $full" }
            if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { $report.Blockers += "TEST_STAND_MISSING_FILE: $full" }
        }
        $report.Id = $stand.Id
        $report.RegistrationSchema = $stand.Schema
        $report.Network = $stand.Network
        $report.ExpectedChain = @($stand.Chain)
        if ($stand.Schema -eq 2) {
            $receiptPath = Join-Path $storage 'installation-complete.json'
            Assert-TestStandNoReparse $receiptPath
            $receipt = if (Test-Path -LiteralPath $receiptPath -PathType Leaf) {
                Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
            }
            $report.GuestInstalled = $receipt.Id -eq $stand.Id -and
                $receipt.Guest.os -match '^Microsoft Windows 11' -and
                $receipt.Guest.sid -and $receipt.Guest.sid -eq $receipt.Guest.explorerSid -and
                $receipt.Guest.uac -eq 1 -and $receipt.Guest.admin -eq $false
        }
        $live = if ($stand.Schema -eq 2) { Get-TestStandRun $stand }
        if ($live -and -not $report.Blockers.Count) {
            $report.RunDirectory = $live.Directory
            $report.ProcessId = $live.Process.Id
            $report.Network = $live.Network
            switch ($Action) {
                'start' { throw 'TEST_STAND_ALREADY_RUNNING' }
                'check' { throw 'TEST_STAND_RUNNING_CANNOT_OFFLINE_CHECK' }
                'stop' {
                    $null = Invoke-TestStandQmp $stand $live 'system_powerdown'
                    if (-not $live.Process.WaitForExit([Math]::Max(30, $TimeoutSeconds) * 1000)) { throw 'TEST_STAND_ACPI_SHUTDOWN_TIMEOUT' }
                    if ($live.Process.ExitCode -ne 0) { throw "TEST_STAND_QEMU_EXIT_$($live.Process.ExitCode)" }
                    $report.Status = 'GUEST_SHUTDOWN_COMPLETE'
                }
                'restart' {
                    $wasNat = $Nat.IsPresent -or ($live.Network -eq 'Nat')
                    $null = Invoke-TestStandQmp $stand $live 'system_powerdown'
                    if (-not $live.Process.WaitForExit([Math]::Max(30, $TimeoutSeconds) * 1000)) { throw 'TEST_STAND_ACPI_SHUTDOWN_TIMEOUT' }
                    if ($live.Process.ExitCode -ne 0) { throw "TEST_STAND_QEMU_EXIT_$($live.Process.ExitCode)" }
                    $child = ConvertTo-TestStandPath $stand.Chain[0]
                    $chk = Invoke-BoundedProcess -FilePath $stand.QemuImg -Arguments ('check -f qcow2 "' + $child + '"') -TimeoutMilliseconds 60000
                    if ($chk.ExitCode -ne 0) { throw "TEST_STAND_IMAGE_CHECK_FAILED: $($chk.Stdout.Trim()) $($chk.Stderr.Trim())" }
                    $report.ImageCheck = $chk.Stdout.Trim()
                    $report.Run = Start-TestStandGuest $stand '' $SeedMedia $Headless.IsPresent $wasNat
                    $report.RunDirectory = $report.Run.Directory
                    $report.ProcessId = $report.Run.ProcessId
                    $report.Network = $report.Run.Network
                    $report.Status = 'COLD_RESTARTED'
                }
                'wait-ready' {
                    $report.GuestReady = Wait-TestStandGuestReady $stand $live $TimeoutSeconds
                    $report.Status = 'GUEST_READY'
                }
                'screen' {
                    $screen = Join-Path $live.Directory ([guid]::NewGuid().ToString('N') + '.ppm')
                    $null = Invoke-TestStandQmp $stand $live 'screendump' @{ filename = $screen.Replace('\','/') }
                    $report.Screen = $screen
                    if ($Png) {
                        $report.Png = Convert-TestStandPpmToPng $screen
                    }
                    $report.Status = 'SCREEN_CAPTURED'
                }
                'link-down' {
                    if ($live.Network -ne 'Nat') { throw 'TEST_STAND_LINK_REQUIRES_NAT' }
                    $null = Invoke-TestStandQmp $stand $live 'set_link' @{ name = 'guestnet0'; up = $false }
                    $report.LinkUp = $false
                    $report.Status = 'GUEST_LINK_DOWN'
                }
                'link-up' {
                    if ($live.Network -ne 'Nat') { throw 'TEST_STAND_LINK_REQUIRES_NAT' }
                    $null = Invoke-TestStandQmp $stand $live 'set_link' @{ name = 'guestnet0'; up = $true }
                    $report.LinkUp = $true
                    $report.Status = 'GUEST_LINK_UP'
                }
                default {
                    $report.Status = 'RUNNING'
                    if ($PSVersionTable.PSVersion.Major -ge 7) {
                        $report.QmpStatus = (Invoke-TestStandQmp $stand $live 'query-status').status
                    }
                }
            }
        } elseif ($Action -in 'stop','screen','wait-ready','link-down','link-up' -and -not $report.Blockers.Count) {
            throw 'TEST_STAND_NOT_RUNNING'
        } elseif ($Action -ne 'status' -and -not $report.Blockers.Count) {
            foreach ($binary in $stand.Qemu, $stand.QemuImg) {
                $version = Invoke-BoundedProcess -FilePath $binary -Arguments '--version' -TimeoutMilliseconds 30000
                if ($version.ExitCode -ne 0) { throw "TEST_STAND_RUNTIME_FAILED: $binary" }
                $report[[IO.Path]::GetFileNameWithoutExtension($binary)] = ($version.Stdout -split '\r?\n')[0]
            }
            $child = ConvertTo-TestStandPath $stand.Chain[0]
            $probe = Invoke-BoundedProcess -FilePath $stand.QemuImg -Arguments ('info --output=json --backing-chain -f qcow2 "' + $child + '"') -TimeoutMilliseconds 30000
            if ($probe.ExitCode -ne 0) { throw "TEST_STAND_CHAIN_PROBE_FAILED: $($probe.Stderr.Trim())" }
            $chain = @(($probe.Stdout | ConvertFrom-Json) | ForEach-Object { $_ })
            if ($chain.Count -ne @($stand.Chain).Count) { throw 'TEST_STAND_CHAIN_LENGTH_MISMATCH' }
            for ($i = 0; $i -lt $chain.Count; $i++) {
                if ($chain[$i].format -ne 'qcow2' -or $chain[$i].'format-specific'.data.'data-file' -or
                    (ConvertTo-TestStandPath $chain[$i].filename) -ine (ConvertTo-TestStandPath $stand.Chain[$i])) {
                    throw "TEST_STAND_CHAIN_MISMATCH: entry $i"
                }
            }
            $report.Chain = @($chain | Select-Object filename,format,'virtual-size',snapshots)
            $report.Status = 'OFFLINE_CHAIN_VERIFIED'
            if ($Action -eq 'check') {
                $checks = @()
                foreach ($imgPath in $stand.Chain) {
                    $fullImg = ConvertTo-TestStandPath $imgPath
                    $chk = Invoke-BoundedProcess -FilePath $stand.QemuImg -Arguments ('check -f qcow2 "' + $fullImg + '"') -TimeoutMilliseconds 60000
                    if ($chk.ExitCode -ne 0) { throw "TEST_STAND_IMAGE_CHECK_FAILED ($fullImg): $($chk.Stdout.Trim()) $($chk.Stderr.Trim())" }
                    $checks += [ordered]@{ Path = $fullImg; ExitCode = $chk.ExitCode; Output = $chk.Stdout.Trim() }
                }
                $report.ImageChecks = $checks
                $report.Status = 'OFFLINE_IMAGE_CHECK_PASSED'
            }
            if ($Action -eq 'register') {
                $stand | Add-Member -NotePropertyName LastConfirmedUtc -NotePropertyValue $report.CheckedUtc -Force
                $stand | Add-Member -NotePropertyName LastConfirmedState -NotePropertyValue $report.Status -Force
                $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($stand | ConvertTo-Json -Depth 10))
                [IO.Directory]::CreateDirectory((Get-TestStandRoot)) | Out-Null
                Assert-TestStandNoReparse $registrationPath
                $pending = Join-Path (Get-TestStandRoot) ([guid]::NewGuid().ToString('N') + '.pending')
                $handle = [IO.File]::Open($pending, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                try {
                    try { $handle.Write($bytes, 0, $bytes.Length); $handle.Flush($true) }
                    finally { $handle.Dispose() }
                    [IO.File]::Move($pending, $registrationPath)
                } finally {
                    if ([IO.File]::Exists($pending)) { [IO.File]::Delete($pending) }
                }
            }
            if ($Action -in 'start','restart') {
                if ($Action -eq 'restart') {
                    $chk = Invoke-BoundedProcess -FilePath $stand.QemuImg -Arguments ('check -f qcow2 "' + $child + '"') -TimeoutMilliseconds 60000
                    if ($chk.ExitCode -ne 0) { throw "TEST_STAND_IMAGE_CHECK_FAILED: $($chk.Stdout.Trim()) $($chk.Stderr.Trim())" }
                    $report.ImageCheck = $chk.Stdout.Trim()
                }
                $report.Run = Start-TestStandGuest $stand $InstallMedia $SeedMedia $Headless.IsPresent $Nat.IsPresent
                $report.RunDirectory = $report.Run.Directory
                $report.ProcessId = $report.Run.ProcessId
                $report.Network = $report.Run.Network
                $report.Status = if ($Action -eq 'restart') { 'COLD_RESTARTED' } else { 'RUNNING' }
            }
        } elseif (-not $report.Blockers.Count) {
            $report.Status = 'REGISTERED_FILES_PRESENT'
        }
    }

    if ($Action -eq 'doctor' -and $report.Status -eq 'BLOCKED') {
        $build = Join-Path $repo '.work\v1.2.0\build'
        $known = @(
            (Join-Path $build 'S8-QEMU-STABLE-20261114\runtime\ucrt64\bin\qemu-system-x86_64.exe'),
            (Join-Path $build 'S8-PROVISION-20261114c\guest-overlay.qcow2'),
            (Join-Path $build 'NATIVE-RC-20261125-r8\guest-overlay.qcow2'),
            (Join-Path $env:SystemDrive 'AGDNA-CLEANUP-20261124\preserve\chain\guest.qcow2'),
            (Join-Path $env:SystemDrive 'AGDNA-CLEANUP-20261124\preserve\chain\guest-overlay.qcow2')
        )
        $report.HistoricalPaths = @($known | ForEach-Object {
            [ordered]@{ Path = $_; Present = (Test-Path -LiteralPath $_ -PathType Leaf) }
        })
    }
} catch {
    $report.Status = 'BLOCKED'
    $report.Blockers += $_.Exception.Message
} finally {
    if ($held) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
$report | ConvertTo-Json -Depth 9
if ($report.Status -eq 'BLOCKED') { exit 2 }
exit 0
