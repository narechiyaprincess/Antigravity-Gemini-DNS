# Build Regression & Validation Report — AGDNS 1.2.1 (`AGDNS-121-BUILD-OPT-001`)

> **Статус:** исторический отчёт проверки сборки этапа оптимизации `1.2.1` (`19,291,028 B`, `SHA-256: 78FFD228...`, до последующих правок рабочего дерева и смены шрифта на `Segoe UI`). Не заменяет актуальную верификацию текущего рабочего дерева ([v1.2.2/AUDIT_AND_BASELINE.md](v1.2.2/AUDIT_AND_BASELINE.md)) и нативную приёмку `1.2.2`.

## 1. Zero-Regression Guarantee Summary

All six priority layers (**1. Correctness -> 2. Security -> 3. Stability -> 4. Compatibility -> 5. Performance -> 6. Build Size**) have been preserved or improved in the optimized Selective-R2R `19,291,028 B` (`18.40 MiB`) single-file build (`SHA-256: 78FFD22850CA3ACDCC0DD3793C3DB14B231FB45D54B25115542614A9A2B84B4E`).

---

## 2. Clean `.NET`-Free Windows Sandbox Validation (`wsb.exe`)

Executed inside an isolated Windows Sandbox (`Microsoft Windows NT 10.0.28000.0`, `IsAdmin=True`, `DotnetInPath=False`, `DotnetFolder=False` — zero `.NET` runtime preinstalled):

| Check | Command / Action | Result |
|---|---|---|
| Standalone runtime independence | `AntigravityGeminiDns.exe --version` | `ec=0`, output `1.2.1`, **0 temp files extracted** (`BUNDLE_EXTRACT_COUNT=0`) |
| Embedded PowerShell scripts integrity | `--verify-scripts` | `ec=0`, `"Verified": true` (`Engine.ps1`, `Integration.ps1`, `EmergencyRestore.ps1`) |
| DNS profile catalog & services | `--profiles-list` | `ec=0`, `22` profiles (`10` primary + `12` backup), `2` targets |
| Status / Codes / Preflight / Diagnose / Patcher | `--codes-list`, `--status`, `--preflight`, `--diagnose`, `--patcher-scan` | All `ec=0`, valid UTF-8 JSON output |
| Release security boundary (`NO_TEST_STAND` / `NO_BROKER`) | `--self-test`, `--broker-status` | Both fail closed with `ec=3` (`TEST_STAND_NOT_IN_RELEASE`, `BROKER_NOT_IN_RELEASE`) |
| Typed COM `[ComImport]` Firewall audit (`ConflictResolver`) | Synthetic `netsh advfirewall` block rule `AGDNS_SANDBOX_BLK_TEST` (`179.254.166.171:443`) + `--doctor` | Detected live Firewall block: `ec=1`, `FirstFailedId="conflicts"`, `Readiness.State="Failed"`, `"Level":"Fail"`, `"Reason":"Блокировка Windows Firewall"` |
| Atomic Self-Update on `ReadOnly` binary (`UpdateChecker`) | `1.2.0` (`52,464,816 B`, `ReadOnly`) -> `--apply-update` -> `1.2.1` | `Update exited=True`, `ec=0`, `afterVer=1.2.1`, `hashMatch=True` |
| GUI startup & resource usage in clean VM | Direct launch (`4s` session) + `WaitForInputIdle` benchmark | Alive (`True`), cold `331 ms` / warm `345 ms` (`WaitForInputIdle`, vs `481 / 430 ms` baseline), `121.22 MB` WS / `61.72 MB` Private (vs `218.93 MB` / `130.12 MB` baseline) |

---

## 3. UI Contracts, Stress & Visual Fidelity Verification

Executed on the matching Selective-R2R test build (`src/tests/AntigravityGeminiDns.Tests.csproj`) validating the extracted Release `AntigravityGeminiDns.dll`:

- **`--all-contract-tests <ReleaseDLL>` (`CONTRACTS_EC=0`):** **`ALL_CONTRACTS_PASS 860`**
  - `UI_SEAM_BOUNDARY_PASS 64`: confirms Release assembly retains zero test hooks while preserving exact UI geometry, `WindowWorkArea` / `FixWindowSize` bounds (`640x480`, `3840x2160`, `100%..300%` DPI), and compact window chrome (`MIN`, restore, close).
  - `MUTATION_UI_BOUNDARY_PASS 638`, `STARTUP_PROTOCOL_BOUNDARY_PASS 224`, `BROWSER_UI_BOUNDARY_PASS 860`, and `UI_SESSION` boundary contracts: all **PASS**.
- **`--ui-stress` (`UISTRESS_EC=0`):** **`UI_RESOURCE_SOAK_PASS`** + **`UI_STRESS_PASS`**
  - Live DPI changes (`96 -> 120 -> 144 -> 168 -> 192 -> 96` DPI), language switches (`RU/EN`), question dialogs, resize cycles: **`0` paint failures, `0` exceptions**.
  - 5-cycle soak across 15 forms (`warmup=6_forms`): private bytes slope `456,763 B/cycle` (limit `4,194,304 B`), handles `-1.71/cycle`, GDI `+0.29/cycle`, USER `-0.26/cycle` (`UI_RESOURCE_TEARDOWN injected_gdi_released=0`).

---

## 4. Security, Symbol Scrubbing & Binary Integrity Audit

- **PE32+ Security Mitigations (`AntigravityGeminiDns.exe`):** `Magic=0x020b` (x64), `DllCharacteristics=0xc160` -> `HIGH_ENTROPY_VA=True`, `DYNAMIC_BASE=True` (ASLR), `NX_COMPAT=True` (DEP), `GUARD_CF=True` (Control Flow Guard).
- **Zero Debug PDB / Donor / Test-Stand Leakage:**
  - `RSDS` CodeView records across all 74 extracted bundle entries: `0`.
  - UTF-8 and UTF-16LE scan of Release `AntigravityGeminiDns.dll` and `.exe`: `OfflineTests=False`, `UiSurfaceCheck=False`, `BrokerHost=False`, `donors/=False`, `dns-switcher=False`, `dnsChanger=False`, `Microsoft.CSharp.dll=False`, `System.Xml.Linq.dll=False`, `Newtonsoft.Json=False`; `TEST_STAND_NOT_IN_RELEASE=True`, `BROKER_NOT_IN_RELEASE=True`.
- **Host Safety & Functional Invariants:** Zero host NRPT/DoH/`hosts`/Run-key mutations performed; `JC-1` state journal format, ACL/reparse validation, CAS semantics, 5 UI tabs, and 22 DNS profiles preserved identically.

---

## 5. Deterministic & Clean-Source Reproducibility Verification

Verified by packaging the source archive with `src/tools/package-source.ps1` (`297` tracked source, resource, test, and doc files, `~1.32 MiB`), extracting to an isolated clean directory outside the Git tree, building via `src/app/Build.ps1`, and comparing against both the working-copy build and the executable extracted from `AntigravityGeminiDns-1.2.1-win-x64.zip`:

| Artifact / Build Path | Exact Size (Bytes) | SHA-256 | Match |
|---|---:|---|---|
| Working-copy `src/app/Build.ps1` EXE | `19,291,028` | `78FFD22850CA3ACDCC0DD3793C3DB14B231FB45D54B25115542614A9A2B84B4E` | Reference |
| Clean `src.zip` extract `Build.ps1` EXE | `19,291,028` | `78FFD22850CA3ACDCC0DD3793C3DB14B231FB45D54B25115542614A9A2B84B4E` | **Byte-identical (`True`)** |
| Extracted EXE from `AntigravityGeminiDns-1.2.1-win-x64.zip` (`13,901,134 B`) | `19,291,028` | `78FFD22850CA3ACDCC0DD3793C3DB14B231FB45D54B25115542614A9A2B84B4E` | **Byte-identical (`True`)** |

---

## 6. Full Repository Test Gate Suite (`src/tools/test.ps1 -Mode STANDARD`)

Executed cleanly without host network/registry mutations (`standard-20261203193010-e5e50b`, total `763,297 ms` vs `873,982 ms` without R2R):

- **All `27 / 27` gates exited with `ExitCode=0` (`TEST_MODE_PASS mode=STANDARD`):**
  - `BUILD_TESTS` (`109,892 ms`), `BUILD_RELEASE` (`60,500 ms`), `BUILD_RELEASE_DLL` (`40,119 ms`)
  - `SELF_TEST`: **`3,433`** checks (`OFFLINE_WIRE_PASS 3433`, `204,503 ms`)
  - `ALL_CONTRACTS`: **`860`** Release-DLL boundary & UI seam/browser contracts (`ALL_CONTRACTS_PASS 860`, `48,324 ms`)
  - `ENGINE_PS`: **`751`** PowerShell engine/conflict/ownership checks (`ENGINE_PS_SUITES PASS checks=751`, `81,057 ms`)
  - `E2E_OFFLINE`: **`437 / 437`** passed, `0` defects, `0` failures (`120,920 ms`)
  - `OWNERSHIP_DOC_PASS 6`, `SOURCE_MANIFEST_PASS`, `FREEZE_CLEANUP_PASS`, `REGISTRY_STAND`, `GATE_EVIDENCE`, `GATE_WRAPPER`, `TOOLING_FIXTURES_PASS 21`
  - `UI_SMOKE_PASS` (`5` tabs, `376x564`, `96` DPI), `UI_PRESENTATION_CONTRACTS_PASS`, `UI_SURFACES_PASS` (`8` surfaces, `failed=0`, `skipped=0`), and `UI_SCALE` RU + EN at `96`, `120`, `144`, `168`, `192` DPI (`10 / 10` passed).
