#requires -Version 5.1
<#
.SYNOPSIS
  Zero-commit local publisher for AGDNS stable and beta updates.
.DESCRIPTION
  Validates a locally built AGDNS.exe (--version and --verify-scripts), packages
  AGDNS-<ver>-win-x64.zip + SHA256SUMS.txt (plus optional beta-manifest.json and
  ECDSA P-256 update-descriptor.json), validates the package contract, and either
  prints the full offline plan (-DryRun) or publishes binary-only release assets
  via gh CLI / GITHUB_TOKEN without running git commit, git tag, or git push.
#>
[CmdletBinding()]
param(
  [ValidateSet('beta', 'stable')][string]$Channel = 'beta',
  [ValidateSet('MainRepoPrerelease', 'GitHubBetaRepo', 'CustomManifest')][string]$BetaBackend = 'MainRepoPrerelease',
  [string]$ExePath = '',
  [string]$Version = '',
  [int]$BetaNumber = 0,
  [string]$BetaSuffix = '',
  [string]$Notes = '',
  [string]$NotesFile = '',
  [string]$OutputDirectory = '',
  [string]$Repo = '',
  [string]$BaseDownloadUrl = '',
  [string]$SigningKeyPath = '',
  [long]$Sequence = 0,
  [switch]$Build,
  [switch]$IncludeSourceZip,
  [switch]$PublishLive,
  [switch]$DryRun,
  [switch]$SkipVerifyScripts
)

$ErrorActionPreference = 'Stop'

$srcRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$repoRoot = (Resolve-Path (Join-Path $srcRoot '..')).Path
. (Join-Path $PSScriptRoot 'BoundedProcess.ps1')
. (Join-Path $repoRoot 'tools\TestStand.Paths.ps1')

$standReg = Read-TestStandRegistration
$ps = Get-WindowsPowerShellPath

function Resolve-CandidateExe([string]$explicit) {
  if ($explicit) {
    return (Resolve-Path -LiteralPath $explicit).Path
  }
  $logsDir = Join-Path $srcRoot '.work\logs'
  if (Test-Path -LiteralPath $logsDir) {
    $latest = Get-ChildItem -LiteralPath $logsDir -Directory -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTimeUtc -Descending |
      ForEach-Object { Join-Path $_.FullName 'release\AGDNS.exe' } |
      Where-Object { Test-Path -LiteralPath $_ } |
      Select-Object -First 1
    if ($latest) { return [IO.Path]::GetFullPath($latest) }
  }
  $fallback = Join-Path $srcRoot '.work\build\AGDNS.exe'
  if (Test-Path -LiteralPath $fallback) { return [IO.Path]::GetFullPath($fallback) }
  throw 'EXE_NOT_FOUND: pass -ExePath or build Release AGDNS.exe first (src\app\Build.ps1)'
}

$csprojPath = Join-Path $srcRoot 'app\AGDNS.csproj'
$csprojVersion = [regex]::Match((Get-Content -LiteralPath $csprojPath -Raw), '<Version>([^<]+)</Version>').Groups[1].Value

if ($Version -and $Version -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$') {
  throw "INVALID_VERSION: '$Version'"
}
if ($BetaSuffix -and $BetaSuffix -notmatch '^(?=.{1,32}$)[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*$') {
  throw "INVALID_BETA_SUFFIX: '$BetaSuffix'"
}
if ($Channel -eq 'stable' -and ($Version -match '-' -or $BetaNumber -gt 0 -or $BetaSuffix)) {
  throw "STABLE_CHANNEL_FORBIDS_PRERELEASE: '$Version'"
}

$buildStagingDir = ''
if ($Build) {
  if ($ExePath) {
    throw 'AMBIGUOUS_INPUT: pass either -Build or -ExePath, not both'
  }
  $buildTargetVer = $Version
  if (-not $buildTargetVer) {
    if ($Channel -eq 'beta') {
      if ($BetaSuffix) {
        $buildTargetVer = "$csprojVersion-$BetaSuffix"
      } elseif ($BetaNumber -gt 0) {
        $buildTargetVer = "$csprojVersion-beta.$BetaNumber"
      } else {
        throw 'BETA_VERSION_REQUIRED_WITH_BUILD: pass -Version (e.g. 1.2.4.3-beta.1), -BetaSuffix, or -BetaNumber when using -Build on the beta channel'
      }
    } else {
      $buildTargetVer = $csprojVersion
    }
  }
  if ($Channel -eq 'beta' -and $buildTargetVer -notmatch '-') {
    throw "BETA_VERSION_MUST_BE_PRERELEASE: '$buildTargetVer' (use e.g. 1.2.4.3-beta.1)"
  }
  $Version = $buildTargetVer
  $buildStamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 6))
  $buildStagingDir = Join-Path $srcRoot (".work\dist-publish\_build-$Version-$buildStamp")
  Assert-TestStandNoReparse $buildStagingDir
  Assert-TestStandOutside $buildStagingDir $standReg
  [IO.Directory]::CreateDirectory($buildStagingDir) | Out-Null
  $buildScript = Join-Path $srcRoot 'app\Build.ps1'
  $buildArgs = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $buildScript + '" -OutputDirectory "' + $buildStagingDir + '" -InformationalVersion "' + $Version + '"'
  $br = Invoke-BoundedProcess -FilePath $ps -Arguments $buildArgs -WorkingDirectory $repoRoot -TimeoutMilliseconds 600000 -WindowsPowerShell
  if ($br.ExitCode -ne 0) {
    throw ('BUILD_FAILED: ' + $br.Stdout + ' ' + $br.Stderr)
  }
  $ExePath = Join-Path $buildStagingDir 'AGDNS.exe'
}

$resolvedExe = Resolve-CandidateExe $ExePath
Assert-TestStandNoReparse $resolvedExe
Assert-TestStandOutside $resolvedExe $standReg

# 1. Verify --version and --verify-scripts on the candidate executable.
$verProbe = Invoke-BoundedProcess -FilePath $resolvedExe -Arguments '--version' -WorkingDirectory ([IO.Path]::GetDirectoryName($resolvedExe)) -TimeoutMilliseconds 30000
if ($verProbe.ExitCode -ne 0) {
  throw ('VERSION_PROBE_FAILED: exit=' + $verProbe.ExitCode + ' ' + $verProbe.Stderr + ' ' + $verProbe.Error)
}
$probedVersion = $verProbe.Stdout.Trim()
if ($probedVersion -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$') {
  throw "INVALID_PROBED_VERSION: '$probedVersion'"
}

if (-not $SkipVerifyScripts) {
  $scrProbe = Invoke-BoundedProcess -FilePath $resolvedExe -Arguments '--verify-scripts' -WorkingDirectory ([IO.Path]::GetDirectoryName($resolvedExe)) -TimeoutMilliseconds 60000
  if ($scrProbe.ExitCode -ne 0 -or $scrProbe.Stdout -notmatch '"Verified": true') {
    throw ('VERIFY_SCRIPTS_FAILED: exit=' + $scrProbe.ExitCode + ' ' + $scrProbe.Stdout.Trim() + ' ' + $scrProbe.Stderr.Trim())
  }
}

if (-not $Version) {
  if ($Channel -eq 'beta' -and $BetaSuffix -and $probedVersion -notmatch '-') {
    $Version = "$probedVersion-$BetaSuffix"
  } elseif ($Channel -eq 'beta' -and $BetaNumber -gt 0 -and $probedVersion -notmatch '-') {
    $Version = "$probedVersion-beta.$BetaNumber"
  } else {
    $Version = $probedVersion
  }
}
if ($Version -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$') {
  throw "INVALID_VERSION: '$Version'"
}
if ($Channel -eq 'stable' -and $Version -match '-') {
  throw "STABLE_CHANNEL_FORBIDS_PRERELEASE: '$Version'"
}
if ($Channel -eq 'beta' -and $BetaBackend -eq 'MainRepoPrerelease' -and $Version -notmatch '-') {
  throw "MAIN_REPO_BETA_REQUIRES_PRERELEASE_VERSION: '$Version' (use e.g. 1.2.4.3-beta.1 so stable-channel users stay isolated)"
}
if ($probedVersion -cne $Version) {
  throw "VERSION_MISMATCH: EXE reports '$probedVersion' but requested version is '$Version'. Rebuild with Build.ps1 -InformationalVersion $Version (or pass -Build -Version $Version)"
}

# 2. Load release notes (optional).
$releaseNotesText = ''
if ($NotesFile) {
  $nf = (Resolve-Path -LiteralPath $NotesFile).Path
  Assert-TestStandNoReparse $nf
  $releaseNotesText = (Get-Content -LiteralPath $nf -Raw -Encoding UTF8).Trim()
} elseif ($Notes) {
  $releaseNotesText = $Notes.Trim()
} else {
  $releaseNotesText = if ($Channel -eq 'beta') {
    "AGDNS $Version (beta channel binary-only build)."
  } else {
    "AGDNS $Version release."
  }
}

# 3. Prepare clean staging directory under src\.work\dist-publish\.
if (-not $OutputDirectory) {
  $stamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 6))
  $OutputDirectory = Join-Path $srcRoot (".work\dist-publish\$Channel-$Version-$stamp")
}
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
Assert-TestStandNoReparse $OutputDirectory
Assert-TestStandOutside $OutputDirectory $standReg
[IO.Directory]::CreateDirectory($OutputDirectory) | Out-Null

# 4. Package portable ZIP (+ optional source ZIP for stable) and SHA256SUMS.txt.
$artifacts = New-Object 'System.Collections.Generic.List[string]'
$srcZipPath = ''
if ($Channel -eq 'stable' -or $IncludeSourceZip) {
  $srcZipPath = Join-Path $OutputDirectory "AGDNS-$Version-src.zip"
  $srcPack = Join-Path $PSScriptRoot 'package-source.ps1'
  $sp = Invoke-BoundedProcess -FilePath $ps -Arguments ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $srcPack + '" -OutputPath "' + $srcZipPath + '"') -WorkingDirectory $repoRoot -TimeoutMilliseconds 180000 -WindowsPowerShell
  if ($sp.ExitCode -ne 0) {
    throw ('SOURCE_PACKAGE_FAILED: ' + $sp.Stdout + ' ' + $sp.Stderr)
  }
}

$packScript = Join-Path $srcRoot 'app\Package.ps1'
$readmePath = Join-Path $repoRoot 'README.md'
$packArgList = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $packScript + '" -ExePath "' + $resolvedExe + '" -OutputDirectory "' + $OutputDirectory + '" -ReadmePath "' + $readmePath + '" -ExpectedVersion "' + $Version + '"'
if ($srcZipPath) {
  $packArgList += ' -SourceZipPath "' + $srcZipPath + '"'
}
$pr = Invoke-BoundedProcess -FilePath $ps -Arguments $packArgList -WorkingDirectory $repoRoot -TimeoutMilliseconds 180000 -WindowsPowerShell
if ($pr.ExitCode -ne 0) {
  throw ('PACKAGE_FAILED: ' + $pr.Stdout + ' ' + $pr.Stderr)
}

$zipName = "AGDNS-$Version-win-x64.zip"
$zipPath = Join-Path $OutputDirectory $zipName
$sumsPath = Join-Path $OutputDirectory 'SHA256SUMS.txt'
$exeSha = (Get-FileHash -LiteralPath $resolvedExe -Algorithm SHA256).Hash
$zipSha = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
$zipBytes = (Get-Item -LiteralPath $zipPath).Length
$sumsSha = (Get-FileHash -LiteralPath $sumsPath -Algorithm SHA256).Hash

# 5. Validate package contract and SHA256SUMS.txt.
$validator = Join-Path $PSScriptRoot 'Validate-Package.ps1'
$vr = Invoke-BoundedProcess -FilePath $ps -Arguments ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $validator + '" -ZipPath "' + $zipPath + '" -SumsPath "' + $sumsPath + '" -ExpectedExeSha256 "' + $exeSha + '"') -WorkingDirectory $repoRoot -TimeoutMilliseconds 60000 -WindowsPowerShell
if ($vr.ExitCode -ne 0 -or -not $vr.Stdout.Contains('PACKAGE_CONTRACT_PASS')) {
  throw ('PACKAGE_VALIDATION_FAILED: ' + $vr.Stdout + ' ' + $vr.Stderr)
}

$artifacts.Add($zipPath)
if ($srcZipPath -and (Test-Path -LiteralPath $srcZipPath)) { $artifacts.Add($srcZipPath) }
$artifacts.Add($sumsPath)

# 6. Resolve target backend, repository, tag, and URLs.
$tag = "v$Version"
$isPrerelease = ($Channel -eq 'beta') -or ($Version -match '-')
$isDraft = ($Channel -eq 'stable') -and (-not $PublishLive)
$targetRepo = $Repo
if (-not $targetRepo) {
  if ($Channel -eq 'beta' -and $BetaBackend -eq 'GitHubBetaRepo') {
    $targetRepo = 'narechiyaprincess/AGDNS-beta'
  } elseif ($Channel -eq 'beta' -and $BetaBackend -eq 'CustomManifest') {
    $targetRepo = 'custom-https-manifest'
  } else {
    $targetRepo = 'narechiyaprincess/Antigravity-Gemini-DNS'
  }
}

$targetReleaseUrl = if ($Channel -eq 'beta' -and $BetaBackend -eq 'CustomManifest') {
  if ($BaseDownloadUrl) { $BaseDownloadUrl.TrimEnd('/') + '/beta-manifest.json' } else { 'https://<your-host>/agdns/beta-manifest.json' }
} else {
  "https://github.com/$targetRepo/releases/tag/$tag"
}

# 7. Emit Variant B beta-manifest.json when requested.
$manifestPath = ''
if ($Channel -eq 'beta' -and $BetaBackend -eq 'CustomManifest') {
  $dlBase = if ($BaseDownloadUrl) { $BaseDownloadUrl.TrimEnd('/') } else { 'https://updates.example.invalid/agdns/beta' }
  $manifestObj = [ordered]@{
    schema       = 'agdns-beta-manifest'
    channel      = 'beta'
    version      = $Version
    prerelease   = $true
    releaseName  = "AGDNS $Version"
    releaseUrl   = $dlBase + '/beta-manifest.json'
    releaseNotes = $releaseNotesText
    publishedUtc = [DateTime]::UtcNow.ToString('o')
    assetName    = $zipName
    assetUrl     = "$dlBase/$zipName"
    assetSize    = [int64]$zipBytes
    sha256       = $zipSha
    checksumName = 'SHA256SUMS.txt'
    checksumUrl  = "$dlBase/SHA256SUMS.txt"
  }
  $manifestPath = Join-Path $OutputDirectory 'beta-manifest.json'
  [IO.File]::WriteAllText($manifestPath, ($manifestObj | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
  $artifacts.Add($manifestPath)
}

# 8. Optional ECDSA P-256 signed update-descriptor.json (private key strictly outside repo).
$descriptorPath = ''
if ($SigningKeyPath) {
  if ($PSVersionTable.PSEdition -ne 'Core') {
    throw 'PWSH_REQUIRED_FOR_SIGNING: -SigningKeyPath uses .NET 5+ ECDsa.ImportFromPem/DSASignatureFormat; re-run with PowerShell 7+ (pwsh.exe)'
  }
  $resolvedKey = (Resolve-Path -LiteralPath $SigningKeyPath).Path
  Assert-TestStandNoReparse $resolvedKey
  $normRepo = [IO.Path]::GetFullPath($repoRoot).TrimEnd('\') + '\'
  if ([IO.Path]::GetFullPath($resolvedKey).StartsWith($normRepo, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'REFUSE_SIGNING_KEY_IN_REPO: private signing key must live strictly outside the repository'
  }
  $seq = if ($Sequence -gt 0) { $Sequence } else { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
  $issuedUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
  $expiresUtc = [DateTime]::UtcNow.AddDays(90).ToString('yyyy-MM-ddTHH:mm:ssZ')
  $minVer = '1.2.0'
  $maxVer = $Version
  $canon = (@('agdns-update-descriptor', $Channel, $Version, 'win-x64', 'narechiyaprincess', [string]$zipBytes, $zipSha.ToUpperInvariant(), $minVer, $maxVer, [string]$seq, $issuedUtc, $expiresUtc) -join '|')
  $pemText = Get-Content -LiteralPath $resolvedKey -Raw -Encoding ASCII
  $ecdsa = [Security.Cryptography.ECDsa]::Create()
  try {
    $ecdsa.ImportFromPem($pemText)
    $sigBytes = $ecdsa.SignData([Text.Encoding]::UTF8.GetBytes($canon), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.DSASignatureFormat]::IeeeP1363FixedFieldConcatenation)
    $sigB64 = [Convert]::ToBase64String($sigBytes)
  } finally {
    $ecdsa.Dispose()
  }
  $descObj = [ordered]@{
    schema     = 'agdns-update-descriptor'
    channel    = $Channel
    version    = $Version
    platform   = 'win-x64'
    publisher  = 'narechiyaprincess'
    size       = [int64]$zipBytes
    sha256     = $zipSha.ToUpperInvariant()
    minVersion = $minVer
    maxVersion = $maxVer
    sequence   = [int64]$seq
    issuedUtc  = $issuedUtc
    expiresUtc = $expiresUtc
    signature  = $sigB64
  }
  $descriptorPath = Join-Path $OutputDirectory 'update-descriptor.json'
  [IO.File]::WriteAllText($descriptorPath, ($descObj | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
  $artifacts.Add($descriptorPath)
}

$plan = [ordered]@{
  Status           = if ($DryRun) { 'DRY_RUN' } else { 'READY_TO_PUBLISH' }
  DryRun           = [bool]$DryRun
  TimestampUtc     = [DateTime]::UtcNow.ToString('o')
  Channel          = $Channel
  BetaBackend      = $BetaBackend
  Version          = $Version
  ProjectVersion   = $csprojVersion
  Tag              = $tag
  TargetRepo       = $targetRepo
  TargetReleaseUrl = $targetReleaseUrl
  IsPrerelease     = [bool]$isPrerelease
  IsDraft          = [bool]$isDraft
  GitMutations     = 'NONE (zero-commit binary-only publish)'
  ExePath          = $resolvedExe
  ExeSHA256        = $exeSha
  ZipPath          = $zipPath
  ZipBytes         = [int64]$zipBytes
  ZipSHA256        = $zipSha
  SumsPath         = $sumsPath
  SumsSHA256       = $sumsSha
  ManifestPath     = $manifestPath
  DescriptorPath   = $descriptorPath
  Artifacts        = @($artifacts.ToArray())
}

$planPath = Join-Path $OutputDirectory 'publish-plan.json'
[IO.File]::WriteAllText($planPath, ($plan | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))

Write-Output ('Channel:     ' + $Channel + ' (backend=' + $BetaBackend + ')')
Write-Output ('Version:     ' + $Version + ' (tag=' + $tag + ', prerelease=' + $isPrerelease + ', draft=' + $isDraft + ')')
Write-Output ('Target:      ' + $targetReleaseUrl)
Write-Output ('EXE SHA256:  ' + $exeSha)
Write-Output ('ZIP SHA256:  ' + $zipSha + ' (' + $zipBytes + ' bytes)')
Write-Output ('SHA256SUMS:  ' + $sumsPath)
Write-Output ('Plan JSON:   ' + $planPath)

if ($DryRun) {
  Write-Output ('PUBLISH_DRYRUN_PASS ' + $zipPath)
  exit 0
}

if ($Channel -eq 'beta' -and $BetaBackend -eq 'CustomManifest') {
  Write-Output ('CUSTOM_MANIFEST_ARTIFACTS_READY ' + $OutputDirectory)
  Write-Output 'Upload the generated ZIP, SHA256SUMS.txt, and beta-manifest.json to your pinned HTTPS host (e.g. Cloudflare R2 / S3 / static VPS).'
  exit 0
}

# 9. Explicit live publish (no git commit, no git tag, no git push on the main source repo).
$ghCmd = Get-Command 'gh' -ErrorAction SilentlyContinue
if ($ghCmd) {
  $notesTmp = Join-Path $OutputDirectory 'release-notes.md'
  [IO.File]::WriteAllText($notesTmp, $releaseNotesText, [Text.UTF8Encoding]::new($false))
  $ghArgs = @('release', 'create', $tag, '--repo', $targetRepo, '--title', "AGDNS $Version", '--notes-file', $notesTmp)
  if ($isPrerelease) { $ghArgs += '--prerelease' }
  if ($isDraft) { $ghArgs += '--draft' }
  foreach ($art in $artifacts) { $ghArgs += $art }
  & $ghCmd.Source @ghArgs
  if ($LASTEXITCODE -ne 0) { throw ("GH_RELEASE_CREATE_FAILED: exit=$LASTEXITCODE") }
  Write-Output ('PUBLISH_PASS ' + $targetReleaseUrl)
  exit 0
}

$token = [Environment]::GetEnvironmentVariable('GITHUB_TOKEN')
if (-not $token) { $token = [Environment]::GetEnvironmentVariable('GH_TOKEN') }
if (-not $token) {
  throw 'AUTH_REQUIRED: install/login with GitHub CLI (gh auth login) or set GITHUB_TOKEN in the environment (never store tokens in repo)'
}

$headers = @{
  'Authorization'        = 'Bearer ' + $token
  'Accept'               = 'application/vnd.github+json'
  'X-GitHub-Api-Version' = '2022-11-28'
  'User-Agent'           = 'AGDNS-Publisher/' + $Version
}
$createBody = @{
  tag_name   = $tag
  name       = "AGDNS $Version"
  body       = $releaseNotesText
  draft      = [bool]$isDraft
  prerelease = [bool]$isPrerelease
} | ConvertTo-Json -Depth 4

$relResp = Invoke-RestMethod -Method Post -Uri "https://api.github.com/repos/$targetRepo/releases" -Headers $headers -Body ([Text.Encoding]::UTF8.GetBytes($createBody)) -ContentType 'application/json; charset=utf-8'
$uploadBase = ($relResp.upload_url -replace '\{\?name,label\}$', '')
foreach ($art in $artifacts) {
  $leaf = [IO.Path]::GetFileName($art)
  $ct = if ($leaf.EndsWith('.zip')) { 'application/zip' } elseif ($leaf.EndsWith('.json')) { 'application/json' } else { 'text/plain; charset=utf-8' }
  $uUri = $uploadBase + '?name=' + [Uri]::EscapeDataString($leaf)
  $bytes = [IO.File]::ReadAllBytes($art)
  $null = Invoke-RestMethod -Method Post -Uri $uUri -Headers $headers -Body $bytes -ContentType $ct
}
Write-Output ('PUBLISH_PASS ' + $relResp.html_url)
exit 0
