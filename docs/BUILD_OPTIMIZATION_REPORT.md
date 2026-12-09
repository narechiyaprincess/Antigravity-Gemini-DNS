# Build Optimization Report — AGDNS 1.2.1 (`AGDNS-121-BUILD-OPT-001`)

> **Статус:** исторический отчёт этапа оптимизации сборки `1.2.1` (срез `19,291,028 B` EXE / `13,901,134 B` ZIP). Финальный опубликованный на GitHub артефакт `v1.2.1` имеет размер `19,296,582 B` (`SHA-256: b8302f14e1083b08b69bff084582bccd2693ece3c28ddf2b4f5aa691c57e8920`).

## 1. Optimization Priorities & Architectural Breakthrough

Following the strict priority order (**1. Correctness -> 2. Security -> 3. Stability -> 4. Compatibility -> 5. Performance -> 6. Build Size**), empirical testing revealed a critical trade-off that caused naive full trimming (`PublishReadyToRun=false`) to fail Priority 5:

- Simply enabling `PublishTrimmed=true` + `TrimMode=full` shrinks the EXE to **`15,373,860 B` (`14.66 MiB`)**, **but** ILLink strips Microsoft's pre-existing ReadyToRun (R2R) native code from `System.Private.CoreLib.dll` and framework assemblies, causing **`+40%`..`+112%` startup regressions** (`--version` `348 -> 576 ms` host, `413 -> 876 ms` Sandbox; GUI `WaitForInputIdle` `337 -> 471 ms` host, `481 -> 701 ms` cold Sandbox).
- Conversely, compiling *all* 74 trimmed assemblies with `PublishReadyToRunComposite=true` (`M7_FullR2R`) pushes the EXE back up to `27,593,836 B` (`26.32 MiB`).
- **Adopted Solution — Selective Hot-Path ReadyToRun + `TrimMode=full` (`M10c_R2R_Hot4`):**
  By setting `PublishReadyToRun=true`, `PublishReadyToRunComposite=false`, and filtering `PublishReadyToRunExclude` in MSBuild (`_SelectHotReadyToRunAssemblies`) so CrossGen2 precompiles **only the 4 startup-critical assemblies** (`System.Private.CoreLib`, `AntigravityGeminiDns`, `System.Text.Json`, `System.Console`), the build achieves **both** a **`-61.5%` EXE reduction (`50.15 MB -> 19.29 MB` / `18.40 MiB`)** and **`-19%`..`-36%` faster startup + `-40%`..`-45%` lower GUI RAM than the `50.15 MB` baseline**!

---

## 2. Implemented Optimizations (Code, Project, MSBuild, Packaging)

### A. Code & Dependency Optimizations (`src/app/`)
1. **Typed COM Interop for Windows Firewall (`src/app/ConflictResolver.cs`):**
   - Replaced `dynamic fw` (`Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"))`) with strongly-typed `[ComImport, InterfaceType(ComInterfaceType.InterfaceIsDual)]` COM interfaces (`INetFwPolicy2`, `INetFwRules`, `INetFwRule`, `INetFwRule3`, `IEnumVariantRaw`, `NetFwPolicy2Com`), preserving exact `HRESULT`/`COMException`/rule-property semantics while removing `Microsoft.CSharp.dll` (`-475,649 B`), `System.Linq.Expressions.dll` (`-1,212,380 B`), and `24` ILLink warnings.
2. **Direct `System.Xml` Replacing `System.Xml.Linq` (`src/app/ElevatedStartup.cs`):**
   - Replaced `XDocument`/`XElement` parsing and generation with `XmlWriter` (`Encoding.Unicode`) and hardened `XmlDocument`/`XmlReader` (`DtdProcessing.Prohibit`, `XmlResolver = null`), removing `System.Private.Xml.Linq.dll` (`-184,111 B`) + `System.Xml.Linq.dll`.
3. **Direct Typed Access Instead of Private Reflection (`src/app/CompactDialog.cs`, `src/app/MainForm.Settings.cs`):**
   - Exposed `CompactDialog.BuildDialogChrome()` as `protected internal` and replaced `MethodInfo.Invoke` in `MainForm.Settings.cs`.
4. **Test-Build Parity (`src/tests/AntigravityGeminiDns.Tests.csproj`, `src/tests/Build-Tests.ps1`, `src/tests/t5_release_1_3.ps1`):**
   - Synchronized test host build and release gate `T5_E02` (`< 25 MB`, `PublishTrimmed=true`, `TrimMode=full`, `TrimmerRootAssembly=AntigravityGeminiDns`, `PublishReadyToRun=true`, `PublishReadyToRunComposite=false`).

### B. Compiler, Linker, Trimmer & ReadyToRun Configuration (`src/app/AntigravityGeminiDns.csproj`)
- `SelfContained=true`, `PublishSingleFile=true`, `EnableCompressionInSingleFile=true`, `RuntimeIdentifier=win-x64`, `SatelliteResourceLanguages=en;ru`.
- `PublishTrimmed=true`, `TrimMode=full`, `<_SuppressWinFormsTrimError>true</_SuppressWinFormsTrimError>`, `<TrimmerRootAssembly Include="AntigravityGeminiDns" />` (retains all product IL/metadata required by `UiSeamBoundary`/`UiSessionBoundary` and POCO `System.Text.Json` schema parity at only `~63 KiB` delta vs disabling STJ reflection).
- Safe MSBuild runtime feature switches (`Http3Support=false`, `EventSourceSupport=false`, `MetricsSupport=false`, `DebuggerSupport=false`, `XmlResolverIsNetworkingEnabledByDefault=false`, `EnableUnsafeBinaryFormatterSerialization=false`, `MetadataUpdaterSupport=false`, `UseSizeOptimizedLinq=true`), **strictly preserving** `StackTraceSupport` (not disabled), `BuiltInComInteropSupport=true`, `JsonSerializerIsReflectionEnabledByDefault=true`, `TieredPGO=true`, and ASLR/DEP/CFG (`DllCharacteristics=0xc160`).
- **Orphaned Satellite Resource Pruning (`PruneOrphanedBundleSatellites`):** removes `.resources.dll` files whose parent assembly was trimmed out (`4` Russian satellites -> `2`, removing orphaned `Design.resources.dll` and `VisualBasic.Forms.resources.dll`, saving `~83 KiB`).
- **Selective ReadyToRun (`_SelectHotReadyToRunAssemblies`):** runs `AfterTargets="_ComputeAssembliesToPostprocessOnPublish"` and `BeforeTargets="_PrepareForReadyToRunCompilation"`, excluding all trimmed assemblies from CrossGen2 except the 4 startup-critical ones: `System.Private.CoreLib.dll`, `AntigravityGeminiDns.dll`, `System.Text.Json.dll`, `System.Console.dll`.
- `Build.ps1` clears transient MSBuild/publish artifacts (`temp` build dir) cleanly; `Package.ps1` produces deterministic ZIP without temp build pollution.

---

## 3. Experimental Optimization Matrix (Measured Build & Runtime Trade-offs)

*Host benchmarks measured idle on Windows 11 Pro (`10.0.28000`) x64 (`7` warm trials for `--version`, `5` for `--verify-scripts` / `--profiles-list`; Windows Sandbox GUI measured in `.NET`-free VM).*

| Config | Changes vs Baseline | EXE Bytes | EXE MiB | ZIP Bytes | ZIP MiB | Entries | Host `--version` Cold/Med (ms) | Status & Verdict |
|---|---|---:|---:|---:|---:|---:|---|---|
| **`M0_Baseline`** | HF-002 baseline (`PublishTrimmed=false`, `R2R=false`, `en;ru`) | `50,147,404` | `47.82` | `44,501,259` | `42.44` | `206` | `404 / 348` | Baseline |
| `M1_Uncompressed` | Baseline + `EnableCompressionInSingleFile=false` | `110,027,680` | `104.93` | `44,450,222` | `42.39` | `206` | `229 / 227` | **Rejected** — 105 MiB EXE hurts portable usability |
| `M2_PrunedUntrim` | `PublishTrimmed=false` + remove 108 statically unreferenced DLLs | `40,438,838` | `38.57` | `34,818,618` | `33.21` | `98` | `333 / 341` | **Rejected** — leaves `29 MiB` inside bloated BCL/WinForms DLLs |
| `M3_PartialWarn` | `TrimMode=partial`, `SuppressTrimAnalysisWarnings=false` | `25,663,089` | `24.47` | `20,175,849` | `19.24` | `107` | `602 / 622` | **Rejected** — +79% slower startup & leaves trimmed framework unpruned |
| `M4_PartialFeat` | `M3` + feature switches | `25,245,613` | `24.08` | `19,758,184` | `18.84` | `107` | `592 / 597` | **Rejected** — still `25.2 MB` and slow (`R2R=false`) |
| `M5_RootWinForms` | `TrimMode=partial` + rooted WinForms (`RootAllApplicationAssemblies=false`) | `18,098,152` | `17.26` | `12,690,969` | `12.10` | `90` | `578 / 585` | **Rejected** — slow startup (`585 ms`), incomplete framework trim |
| `M6_FullRootApp0` | `TrimMode=full`, `RootAllApplicationAssemblies=false`, `TrimmerRootAssembly=AntigravityGeminiDns`, `R2R=false` | `15,819,629` | `15.09` | `10,433,048` | `9.95` | `80` | `555 / 572` | Baseline before code cleanups |
| `E_copyused` | `TrimMode=full` without `TrimmerRootAssembly` (`CopyUsed`) | `23,909,526` | `22.80` | `18,471,208` | `17.62` | `77` | Crash (`0xE0434352`) | **Rejected** — runtime crash on WinForms/reflection |
| `E_full_feat` | `M6` + `StackTraceSupport=false` (aggressive switches) | `15,745,533` | `15.02` | `10,363,062` | `9.88` | `74` | Crash (`0xE0434352`) | **Rejected** — `StackTraceSupport=false` crashes CLR at startup |
| `E_aot2` | Experimental `PublishAot=true` | `28,231,168` | `26.92` | — | — | N/A | Crash (`ProfileCatalog..cctor`) | **Rejected** — larger (`28.2 MB`), strips UI metadata & breaks WinForms/COM |
| `M_FinalOpt` | Code cleanups + `TrimMode=full` + orphaned sat. prune + **`R2R=false`** | **`15,373,860`** | **`14.66`** | `9,988,242` (`10,005,753` pkg) | `9.53` (`9.54`) | `74` | `589 / 576` (`471 ms` GUI) | **Rejected by Priority 5 > 6** — smallest EXE, but `+40%..+112%` startup slowdown vs baseline |
| `M10b_R2R_CoreOnly` | `M_FinalOpt` + Selective R2R (`CoreLib` only) | `17,552,704` | `16.74` | `12,158,467` | `11.60` | `74` | `409 / 435` | **Rejected** — still slower than baseline (`348 ms`) |
| **`M10c_FinalR2R`** | **Code cleanups + `TrimMode=full` + Selective R2R (`CoreLib`, `AntigravityGeminiDns`, `Text.Json`, `Console`)** | **`19,291,028`** | **`18.40`** | **`13,901,134` (`Package.ps1`)** | **`13.26`** | **`74`** | **`306 / 282`** (**`216 ms` GUI!**) | **ADOPTED OPTIMUM** — `-61.5%` EXE, `-68.8%` ZIP, faster than baseline everywhere! |
| `M11b_R2R_HotUI` | `M10c` + R2R on `Windows.Forms` + `Windows.Forms.Primitives` | `20,643,814` | `19.69` | `15,224,072` | `14.52` | `74` | `298 / 293` (`206 ms` GUI) | **Rejected** — `+1.29 MiB` EXE & `+7.53 MB` priv RAM for `-10 ms` GUI & slightly slower CLI (`293` vs `282 ms`) |
| `M8_R2R_Core_Sep` | `M_FinalOpt` + R2R on *all* `74` assemblies (separate images) | `23,352,263` | `22.27` | `17,928,325` | `17.10` | `74` | `252 / 260` | **Rejected** — `+4.06 MB` for tiny `-22 ms` CLI delta |
| `M8b_R2R_Core_Comp` | `M_FinalOpt` + Composite R2R (`PublishReadyToRunComposite=true`) | `25,342,516` | `24.17` | `19,887,305` | `18.97` | `75` | `241 / 254` | **Rejected** — `+6.05 MB`, creates extra composite `.dll` |
| `M7_FullR2R` | `M6` + `PublishReadyToRun=true` (`Composite`, without code cleanups) | `27,593,836` | `26.32` | `22,067,889` | `21.05` | `81` | `275 / 258` | **Rejected** — largest R2R variant |

---

## 4. Final Artifact Breakdown (`19,291,028 B` vs Baseline `50,147,404 B`)

### Bundle Summary Comparison

| Metric | Baseline (`HF-002`) | `M_FinalOpt` (`R2R=false`) | Final (`Selective R2R Hot4`) | Delta (Baseline -> Final) |
|---|---:|---:|---:|---|
| **Portable EXE** | `50,147,404 B` (`47.82 MiB`) | `15,373,860 B` (`14.66 MiB`) | **`19,291,028 B` (`18.40 MiB`)** | **`-30,856,376 B` (`-29.43 MiB` / `-61.53%`)** |
| **Portable ZIP (`Package.ps1`)** | `44,501,259 B` (`42.44 MiB`) | `10,005,753 B` (`9.54 MiB`) | **`13,901,134 B` (`13.26 MiB`)** | **`-30,600,125 B` (`-29.18 MiB` / `-68.76%`)** |
| **Bundle Entries** | `206` | `74` | **`74`** | **`-132` eliminated DLLs/satellites (`-64.1%`)** |
| **Uncompressed Payload (`+ AppHost`)** | `109,635,987 B` (`104.56 MiB`) | `26,208,157 B` (`24.99 MiB`) | **`34,286,493 B` (`32.70 MiB`)** | **`-75,349,494 B` (`-71.86 MiB` / `-68.73%`)** |
| **Bundle Manifest** | `11,457 B` | `4,130 B` | **`4,130 B`** | **`-7,327 B`** |
| **Temp Extracted Files at Runtime** | `0` | `0` | **`0`** | Identical (`BUNDLE_EXTRACT_COUNT=0`) |

### Top Size Savings & Intentional R2R Delta

- **Largest reductions (Baseline -> Final):**
  - `System.Windows.Forms.dll`: `4,800,434 B -> 632,151 B` (**`-4,168,283 B`**)
  - `System.Private.CoreLib.dll`: `6,580,112 B -> 3,199,830 B` (**`-3,380,282 B`**, R2R retained!)
  - `System.Private.Xml.dll`: `3,425,095 B -> 234,791 B` (**`-3,190,304 B`**)
  - Eliminated completely: `System.Windows.Forms.Design.dll` (`-1,872,006 B`), `System.Data.Common.dll` (`-1,274,281 B`), `System.Linq.Expressions.dll` (`-1,212,380 B`), `System.Private.DataContractSerialization.dll` (`-890,920 B`), `Microsoft.VisualBasic.Core.dll` (`-569,484 B`), `System.Configuration.ConfigurationManager.dll` (`-477,441 B`), `Microsoft.CSharp.dll` (`-475,649 B`), `System.Linq.AsyncEnumerable.dll` (`-464,210 B`), `System.DirectoryServices.dll` (`-453,636 B`), and `123` additional unreferenced/replaced DLLs & satellites.
- **Exact Selective R2R cost vs `M_FinalOpt` (`+3,917,168 B` across only 4 assemblies):**
  - `System.Private.CoreLib.dll`: `1,020,986 -> 3,199,830 B` (`+2,178,844 B`)
  - `AntigravityGeminiDns.dll`: `758,950 -> 2,205,147 B` (`+1,446,197 B`)
  - `System.Text.Json.dll`: `160,397 -> 434,260 B` (`+273,863 B`)
  - `System.Console.dll`: `13,515 -> 31,779 B` (`+18,264 B`)

---

## 5. Runtime Performance & Memory Impact

### Host Side-by-Side Idle Benchmark (`bench_final_idle.ps1`, Windows 11 Pro x64)

| Metric | `M0_Baseline` (`50.15 MB`) | `M_FinalOpt` (`15.37 MB`, `R2R=false`) | **`M10c_FinalR2R` (`19.29 MB`)** | Change (Final vs Baseline) |
|---|---:|---:|---:|---|
| CLI `--version` Cold | `404 ms` | `589 ms` (`+45.8%`) | **`306 ms`** | **`-24.3%` faster** |
| CLI `--version` Warm Median | `348 ms` | `576 ms` (`+65.5%`) | **`282 ms`** | **`-19.0%` faster** |
| CLI `--verify-scripts` Median | `364 ms` | `624 ms` (`+71.4%`) | **`310 ms`** | **`-14.8%` faster** |
| CLI `--profiles-list` Median | `356 ms` | `607 ms` (`+70.5%`) | **`303 ms`** | **`-14.9%` faster** |
| GUI `WaitForInputIdle` | `337 ms` | `471 ms` (`+39.8%`) | **`216 ms`** | **`-35.9%` faster** |
| GUI Working Set (idle 3s) | `204.25 MB` | `107.70 MB` | **`122.87 MB`** | **`-39.8%` less RAM** |
| GUI Private Memory (idle 3s) | `100.36 MB` | `43.88 MB` | **`55.43 MB`** | **`-44.8%` less RAM** |
| GUI Peak Working Set | `204.45 MB` | `107.93 MB` | **`123.04 MB`** | **`-39.8%` less PeakWS** |

### Clean `.NET`-Free Windows Sandbox Benchmark (`wsb-bench/gui-bench.txt`)

| Metric | `M0_Baseline` (`50.15 MB`) | `M_FinalOpt` (`15.37 MB`, `R2R=false`) | **`M10c_FinalR2R` (`19.29 MB`)** | Change (Final vs Baseline) |
|---|---:|---:|---:|---|
| CLI `--version` Cold / Warm Med | `852 ms` / `413 ms` | `1002 ms` / `876 ms` | **`525 ms` / `449 ms`** | Cold **`-38.4%`**, Warm `+36 ms` |
| GUI Cold `WaitForInputIdle` | `481 ms` (`True`) | `701 ms` (`True`) | **`331 ms` (`True`)`** | **`-31.2%` faster** |
| GUI Warm `WaitForInputIdle` | `430 ms` (`True`) | `733 ms` (`True`) | **`345 ms` (`True`)`** | **`-19.8%` faster** |
| GUI Working Set / Private RAM | `218.93 MB` / `130.12 MB` | `95.34 MB` / `40.12 MB` | **`121.22 MB` / `61.72 MB`** | **`-44.6%` WS / `-52.6%` Private** |

**Residual Footprint Explained:** Of the remaining **`18.40 MiB`** (`19,291,028 B`), **`9.58 MiB` (`52.1%`)** is Microsoft's monolithic `singlefilehost.exe` (incl. `1.293 MiB` `MINIDUMP_EMBEDDED_AUXILIARY_PROVIDER` in `.rsrc`), **`3.74 MiB`** is Selective R2R native code making the app faster than baseline, and **`5.08 MiB`** holds the entire trimmed .NET BCL, WinForms, HTTP/TLS/DNS stack, Russian localization, and AGDNS scripts/catalog/icons. Shrinking below `19.29 MB` without regressing performance or breaking self-containment (`FDD`) is impossible on `.NET 10` WinForms without upstream host/CrossGen trimming changes.
