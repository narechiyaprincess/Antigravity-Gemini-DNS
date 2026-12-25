# Compatibility identifiers

The product is **AGDNS**. Earlier builds were published as *Antigravity-Gemini DNS* (1.2.x, ProductName
`Antigravity-Gemini DNS`) and before that as *Antigravity DNS Unlocker* / *Antigravity DNS* (ProductName
`AntigravityDnsUnlocker`; public 1.0.0 and later local internal iterations). The display name, executable, assembly, project file,
namespace, scripts and documentation use the current name. The identifiers below deliberately keep the old values. They are
shared with copies that are already installed and with system state those copies wrote; changing them would make this
version blind to that state. The same rule applied to the Antigravity-Gemini DNS → AGDNS rename: code, assembly and package
names changed, but nothing in the table below did, and `AppIdentity.ProductNames` accepts all three released ProductNames.

| Identifier | Value | Why it stays |
|---|---|---|
| Data folder (per user) | `%LocalAppData%\AntigravityDnsUnlocker\` | settings, benchmark history, operation history, crash marker. Upgrading keeps the user's choices without a migration step that could half-fail. |
| Data folder (machine) | `%ProgramData%\AntigravityDnsUnlocker\` | the restore journal (`state.json`) and operation receipts. A bridge connected by an older version must be found and removed by this one. |
| Autostart Run value | `HKCU\...\Run` → `AntigravityDnsUnlocker` | an older copy's entry is recognised ("autostart points to another copy") and replaced, never duplicated. |
| Legacy logon task | `AntigravityDnsUnlockerLogon` | detected and removed only after the executable, current principal and task action prove ownership; foreign/unknown tasks are retained. |
| Trust store | `HKCU\Software\AntigravityDnsUnlocker\ConnectionTrustV2` | provider trust granted earlier stays valid. |
| NRPT rule tags | `Comment = AgDns:<owner>`, `DisplayName = AgDns <owner>` | stable lookup markers, not sufficient ownership proof: normal journal-based restore also checks the rule name and canonical policy fingerprint. The marker-only stale-cleanup gap is recorded in [the 1.2.2 findings](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/master/docs/v1.2.2/FINDINGS_AND_RISKS.md#ownership-evidence). |
| Config export schema | `agdns-config` | files exported by older versions keep importing. |
| Window mutex / show event | `Local\AntigravityDnsUnlocker-UI-v2-<sidHash>`, `…-Show-v2-<sidHash>` (legacy: `Local\AntigravityDnsUnlockerUI-…`) | 1.2.2 (`IMP-09` / `F-012`) enforces one GUI per user/session across copies with explicit DACL (`SY`/`BA`/UserSID) and Medium `NO_WRITE_UP` MIC. |
| Optional broker (experimental) | service `AntigravityDnsBrokerV1`, pipe `AntigravityDnsUnlocker.Broker.v1`, `%ProgramData%\AntigravityDnsUnlocker\broker-v1` | an installed broker service must remain addressable for removal. |
| Previous-copy check | `AGDNS`, `Antigravity-Gemini DNS` and `AntigravityDnsUnlocker` are all accepted ProductNames | "Delete previous copy" keeps working for copies of every released build. |
| Test-only names | `HKCU\Software\AgDnsTest`, `AGDNS_*` environment variables | developer tooling; `AgDns` / `AGDNS` reads as **A**ntigravity-**G**emini **DNS**. |

In code these values live in `AppIdentity` (`src/app/Program.cs`); the PowerShell engine (`src/app/Engine.ps1`) repeats
the folder, Run value and task names with a comment pointing here.

## Upgrading from an older build

1. Settings, history and trust carry over: the folders above are reused as they are.
2. If enabled autostart points at a recognised previous copy, normal GUI startup can repoint the same Run value
   to the running copy. Synthetic UI tests do not perform this change; foreign executables are retained.
3. A bridge connected by an older build is found by the new one (same journal) and can be restored by it. Once the new
   version writes the journal it uses Schema 2, which 1.0.x cannot read; disconnect with the version that connected
   before switching back to an old build.
