#requires -Version 5.1

function Get-TestStandRoot {
    Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'AGDNS\TestStand'
}

function ConvertTo-TestStandPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:[\\/]' -or $Path.Substring(2) -match '[:*?"<>|]') {
        throw "TEST_STAND_INVALID_PATH: $Path"
    }
    $full = [IO.Path]::GetFullPath($Path)
    if ($full -match '[ .](?:[\\/]|$)') { throw "TEST_STAND_AMBIGUOUS_PATH: $Path" }
    $full
}

function Test-TestStandWithin([string]$Path, [string]$Root) {
    $Path -ieq $Root -or $Path.StartsWith($Root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Assert-TestStandNoReparse([string]$Path) {
    for ($cursor = ConvertTo-TestStandPath $Path; $cursor; $cursor = [IO.Path]::GetDirectoryName($cursor)) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue -ErrorVariable lookupError
        if ($lookupError -and $lookupError[0].CategoryInfo.Category -ne 'ObjectNotFound') { throw $lookupError[0] }
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "TEST_STAND_REPARSE_POINT: $cursor"
        }
    }
}

function Read-TestStandRegistration([string]$Path = (Join-Path (Get-TestStandRoot) 'stand.json')) {
    Assert-TestStandNoReparse $path
    try { $registration = [IO.File]::ReadAllText($path) | ConvertFrom-Json }
    catch [IO.FileNotFoundException] { return }
    catch [IO.DirectoryNotFoundException] { return }
    catch { throw "TEST_STAND_REGISTRATION_UNREADABLE: $path ($($_.Exception.Message))" }
    $legacy = $registration.Schema -eq 1 -and $registration.Id -eq '4351bb66-def4-4c67-a172-5225b7db3b1a' -and @($registration.Chain).Count -ge 2
    $modern = $registration.Schema -eq 2 -and $registration.Id -match '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -and
        @($registration.Chain).Count -ge 1 -and $registration.Accelerator -in 'whpx','tcg' -and
        $registration.CpuCount -in 2..8 -and $registration.MemoryMiB -in 4096,6144,8192,12288,16384
    if ((-not $legacy -and -not $modern) -or $registration.Network -notin 'Isolated','Nat') {
        throw "TEST_STAND_REGISTRATION_INVALID: $path"
    }
    $paths = @($registration.StorageRoot, $registration.Qemu, $registration.QemuImg,
        $registration.Firmware, $registration.Nvram) + @($registration.Chain)
    $canonical = @($paths | ForEach-Object { ConvertTo-TestStandPath $_ })
    if (@($canonical | Sort-Object -Unique).Count -ne $paths.Count -or
        (Split-Path -Leaf $registration.Qemu) -ine 'qemu-system-x86_64.exe' -or
        (Split-Path -Leaf $registration.QemuImg) -ine 'qemu-img.exe') {
        throw "TEST_STAND_REGISTRATION_INVALID: $path"
    }
    $registration
}

function Test-TestStandAssetName([string]$Name) {
    $Name -match '(?i)\.(?:qcow2?|qed|vhdx?|vmdk|vdi|iso|raw|img|fd|nvram|vmem|vmss|vmsn|vmx|vmrs|vmcx|sav|avhdx?|dpapi)$' -or
    $Name -match '(?i)^(?:stand\.json|prepared-image\.json|backing-chain\.json|running\.json|installation-complete\.json|qemu(?:-.*)?\.exe)$'
}

function Get-TestStandUnsafeCacheRoots {
    $candidates = @(
        [IO.Path]::GetTempPath(),
        $env:TEMP,
        $env:TMP,
        (Join-Path $env:SystemRoot 'Temp')
    )
    $roots = New-Object 'System.Collections.Generic.List[string]'
    foreach ($candidate in $candidates) {
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        try {
            $full = ConvertTo-TestStandPath $candidate
            if (-not $roots.Contains($full)) { $roots.Add($full) }
        } catch { }
    }
    @($roots.ToArray())
}

function Assert-TestStandSafeStorage([string]$StorageRoot, [string]$RepoRoot) {
    $storage = ConvertTo-TestStandPath $StorageRoot
    $repo = ConvertTo-TestStandPath $RepoRoot
    if ((Test-TestStandWithin $storage $repo) -or (Test-TestStandWithin $repo $storage)) {
        throw 'TEST_STAND_STORAGE_OVERLAPS_CHECKOUT'
    }
    foreach ($cacheRoot in (Get-TestStandUnsafeCacheRoots)) {
        if ((Test-TestStandWithin $storage $cacheRoot) -or (Test-TestStandWithin $cacheRoot $storage)) {
            throw "TEST_STAND_STORAGE_IN_TEMP_CACHE: $storage overlaps $cacheRoot"
        }
    }
}

function Resolve-TestStandPwsh {
    $candidates = New-Object 'System.Collections.Generic.List[string]'
    $cmd = Get-Command pwsh.exe -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { $candidates.Add($cmd.Source) }
    foreach ($known in @(
        (Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'),
        (Join-Path $env:ProgramFiles 'PowerShell\7-preview\pwsh.exe'),
        (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Microsoft\WindowsApps\pwsh.exe')
    )) {
        if ($known -and -not $candidates.Contains($known)) { $candidates.Add($known) }
    }
    foreach ($path in $candidates) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        try {
            $ver = & $path -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.Major' 2>$null
            if ($LASTEXITCODE -eq 0 -and [int]$ver -ge 7) { return $path }
        } catch { }
    }
    return $null
}

function Assert-TestStandOutside([string]$Path, $Registration) {
    $target = ConvertTo-TestStandPath $Path
    $protected = @(Get-TestStandRoot)
    if ($Registration) {
        $protected += @($Registration.StorageRoot, $Registration.Qemu, $Registration.QemuImg,
            $Registration.Firmware, $Registration.Nvram) + @($Registration.Chain)
    }
    foreach ($entry in $protected) {
        $full = ConvertTo-TestStandPath $entry
        if ((Test-TestStandWithin $target $full) -or (Test-TestStandWithin $full $target)) {
            throw "TEST_STAND_PROTECTED_PATH: $target overlaps $full"
        }
    }
}
