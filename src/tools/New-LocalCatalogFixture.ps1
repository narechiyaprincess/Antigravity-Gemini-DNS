param(
 [Parameter(Mandatory=$true)][string]$AssemblyPath,
 [Parameter(Mandatory=$true)][string]$OutputDirectory,
 [long]$Sequence=1
)
$ErrorActionPreference='Stop'
# Run with PowerShell 7 on .NET 10. This creates a disposable local-test root only.
if($Sequence -lt 1){throw 'Sequence must be positive'}
if(Test-Path -LiteralPath $OutputDirectory){throw 'OutputDirectory must be new; existing data is preserved'}
Add-Type -Path ([IO.Path]::GetFullPath($AssemblyPath))
$key=[Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
try {
 $now=[DateTimeOffset]::UtcNow
 $settings=[AGDNS.AppSettings]::new();$settings.NoSave=$true
 $pack=[AGDNS.LegacyScenarioAdapter]::Migrate([AGDNS.ProfileCatalog]::BuiltIn,$settings).Pack
 $pack=[AGDNS.PackValidator]::Validate($pack)
 $payload=[Text.Json.JsonSerializer]::Serialize($pack,[AGDNS.ScenarioPack],[AGDNS.PolicyJson]::Options)
 $root=[AGDNS.CatalogRoot]::new('explicit-local-test-key',[Convert]::ToBase64String($key.ExportSubjectPublicKeyInfo()),$now.AddDays(-1),$now.AddDays(30),$false)
 $manifest=[AGDNS.CatalogManifest]::new(1,'local-test',$Sequence,$root.Id,'ECDSA-P256-SHA256-P1363',$now.AddMinutes(-1),$now.AddDays(7),1,1,1,[AGDNS.CatalogVerifier]::Hash($payload))
 $signature=$key.SignData([AGDNS.CatalogVerifier]::SignedBytes($manifest),[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.DSASignatureFormat]::IeeeP1363FixedFieldConcatenation)
 $document=[AGDNS.SignedCatalogDocument]::new($manifest,$payload,[Convert]::ToBase64String($signature))
 # Use the strict parser after writing, so the fixture exercises the same wire envelope as import.
 New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
 $roots=[ordered]@{Schema=1;Channel='local-test';Roots=@($root)} | ConvertTo-Json -Depth 8
 [IO.File]::WriteAllText((Join-Path $OutputDirectory 'roots.local-test.json'),$roots,[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $OutputDirectory 'catalog.local-test.json'),[Text.Json.JsonSerializer]::Serialize($document,[AGDNS.SignedCatalogDocument],[AGDNS.PolicyJson]::Options),[Text.UTF8Encoding]::new($false))
 # No private key is written. Regenerate a new fixture directory when testing key rotation.
 $verifier=[AGDNS.CatalogVerifier]::new([AGDNS.CatalogRoot[]]@($root),'local-test',1)
 $null=$verifier.Verify([AGDNS.CatalogStore]::ReadLocal((Join-Path $OutputDirectory 'catalog.local-test.json')),$now)
 Write-Output ('LOCAL_TEST_CATALOG_FIXTURE_PASS '+[IO.Path]::GetFullPath($OutputDirectory))
} finally {$key.Dispose()}
