# Build Footprint Audit — AGDNS 1.2.1 (`AGDNS-121-BUILD-OPT-001`)

> **Статус:** исторический отчёт этапа оптимизации сборки `1.2.1` (промежуточный срез `19,291,028 B`). Финальный опубликованный на GitHub артефакт `v1.2.1` (`AntigravityGeminiDns.exe`) имеет размер `19,296,582 B` (`SHA-256: b8302f14e1083b08b69bff084582bccd2693ece3c28ddf2b4f5aa691c57e8920`). Актуальный срез рабочего дерева — в [v1.2.2/AUDIT_AND_BASELINE.md](v1.2.2/AUDIT_AND_BASELINE.md).

## 1. Audited Baseline Snapshot

- **Repository state prior to `AGDNS-121-BUILD-OPT-001`:** captured via `tools/Write-SourceManifest.ps1` (`276` tracked source/documentation files, manifest SHA-256 anchored in local audit scratch).
- **Toolchain & Target:** `.NET SDK 10.0.403`, C# / Windows Forms (`net10.0-windows`), `win-x64`, `Configuration=Release`, `Deterministic=true`, `ContinuousIntegrationBuild=true`, no third-party NuGet dependencies (only `Microsoft.NETCore.App` and `Microsoft.WindowsDesktop.App` `10.0.14` runtime packs).
- **Pre-optimization HF-002 baseline binary (`_local/rc-1.2.1-hf002/`):**
  - `AntigravityGeminiDns.exe`: **`50,147,404 B` (`47.82 MiB`)**, SHA-256 `EF28C6DDCCA428A047E0A54380BD28D20D0683ED48FFC254561DE3E394C80CA6`
  - `AntigravityGeminiDns-1.2.1-win-x64.zip`: **`44,501,259 B` (`42.44 MiB`)**, SHA-256 `124F867F7AD9BCCD77EEE3DD27FD046288F209D7E4A40438ECA2A908BD5A5B25`
  - `AntigravityGeminiDns-1.2.1-src.zip`: **`1,365,613 B` (`1.30 MiB`)**, SHA-256 `2C3B071D5A0CF10AE3E54B390A7C77AE5F7FA8EC33CB6D65CD32EA0E6FE5F400`
- **Public 1.2.0 reference binary (`_local/baseline-1.2.0-bin/AntigravityGeminiDns.exe`):** **`52,464,816 B` (`50.03 MiB`)**, SHA-256 `52BBFA90A9D0D4675C677C513CDC60B6B927EC40E5484C77DDDB52E612B1CFAC` (HF-002 previously reduced size by `2.21 MiB` solely via `<SatelliteResourceLanguages>en;ru</SatelliteResourceLanguages>` while keeping `PublishTrimmed=false`).

---

## 2. Exact Baseline Single-File Bundle v6 & PE Decomposition (`50,147,404 B`)

Binary inspection via custom `.NET` Single-File Bundle v6 parser (`Microsoft.NET.HostModel` signature, PE32+ headers, `.rsrc` resource tree, and static IL assembly reference graph):

| Component / Category | Entries | Stored Bytes | Stored MiB | % of EXE | Uncompressed Bytes | Key Finding |
|---|---:|---:|---:|---:|---:|---|
| **AppHost (`singlefilehost.exe`)** | PE host | `10,049,024` | `9.58` | `20.04%` | `10,049,024` | Statically linked native CoreCLR + JIT + HostFxr + Compression + Win32 `.rsrc` (`1,415,680 B`) |
| **`BCL_Other`** (Data, Serialization, CodePages, Collections, RegEx, VB, etc.) | `95` | `9,204,885` | `8.78` | `18.36%` | `22,016,136` | Majority statically unreferenced when `PublishTrimmed=false` |
| **`Xml_Data_Expr_Meta`** (`System.Private.Xml`, `Data`, `Linq.Expressions`, `DataContractSerialization`, `Xml.Linq`) | `32` | `8,977,143` | `8.56` | `17.90%` | `20,559,896` | `System.Private.Xml.dll` alone is `3,425,095 B` compressed (`7.43 MiB` raw); `Linq.Expressions` (`1,212,380 B`) pulled only by `dynamic` COM |
| **`WinForms_Drawing_VB`** (`System.Windows.Forms*`, `Design`, `Drawing.Common`, `VisualBasic.Forms`) | `13` | `8,865,778` | `8.46` | `17.68%` | `26,043,936` | Includes `System.Windows.Forms.Design.dll` (`1,872,006 B`) & `Microsoft.VisualBasic.Forms.dll` (`113,524 B`), unused at runtime |
| **`CoreLib_Runtime`** (`System.Private.CoreLib.dll` + facades) | `21` | `7,097,892` | `6.77` | `14.15%` | `17,170,864` | `System.Private.CoreLib.dll` = `6,580,112 B` compressed (`16,033,616 B` raw, incl. pre-built R2R) |
| **`Networking`** (`System.Net.Http`, `Security`, `HttpListener`, `Sockets`, `Mail`, `Quic`, etc.) | `19` | `2,567,034` | `2.45` | `5.12%` | `5,474,576` | Includes unused `HttpListener`, `Mail`, `Quic`, `WebSockets`, `ServicePoint` |
| **`Security_Crypto`** (`Cryptography`, `Pkcs`, `Xml`, `AccessControl`, etc.) | `19` | `2,374,968` | `2.26` | `4.74%` | `5,372,608` | Includes unused `Cryptography.Xml`, `Pkcs`, `OpenSsl` |
| **`AppFiles`** (`AntigravityGeminiDns.dll` + `deps.json` + `runtimeconfig.json`) | `3` | `791,163` | `0.75` | `1.58%` | `2,137,739` | **`AntigravityGeminiDns.dll` = `759,280 B` (`2,105,856 B` raw) — only `1.51%` of the baseline EXE!** |
| **`SatelliteResources` (`ru`)** | `4` | `208,060` | `0.20` | `0.41%` | `811,208` | Contains 2 orphaned satellites (`ru/System.Windows.Forms.Design.resources.dll`, `ru/Microsoft.VisualBasic.Forms.resources.dll`) |
| **Bundle v6 Header + Manifest** | — | `11,457` | `0.01` | `0.02%` | `11,457` | Offset `50,135,947` -> `50,147,404` |
| **`NativeBinary` Entries (for temp extraction)** | `0` | `0` | `0.00` | `0.00%` | `0` | Verified zero temp extraction (`BUNDLE_EXTRACT_COUNT=0`) |
| **TOTAL (Baseline HF-002)** | **`206`** | **`50,147,404`** | **`47.82`** | **`100.00%`** | **`109,635,987`** (`104.56 MiB`) | `singlefilehost.exe` (`9.58 MiB`) + `40.09 MiB` payload + `0.01 MiB` manifest |

### AppHost PE32+ Sections (`singlefilehost.exe`, `10,049,024 B`, identical across baseline and trimmed builds)

| Section | Raw Size | Raw MiB | Virtual Size | File Pointer | Notes |
|---|---:|---:|---:|---|---|
| `.text` | `6,714,880` | `6.40` | `6,714,748` | `0x00000400` | Statically linked CoreCLR + JIT + single-file host native code |
| `.rdata` | `1,628,672` | `1.55` | `1,628,336` | `0x00667c00` | Read-only host metadata, CLR tables, import descriptors |
| `.rsrc` | `1,415,680` | `1.35` | `1,415,352` | `0x00834200` | `1,356,120 B` (`1.293 MiB`) Microsoft `MINIDUMP_EMBEDDED_AUXILIARY_PROVIDER` (`singlefilehost.exe`) + `56,692 B` app icons + `1,088 B` version + `552 B` manifest |
| `.pdata` | `235,008` | `0.22` | `234,504` | `0x007fa800` | x64 unwind / exception handling metadata |
| `.reloc` | `31,232` | `0.03` | `30,980` | `0x0098dc00` | ASLR base relocations |
| `.data` | `20,992` | `0.02` | `97,688` | `0x007f5600` | Mutable static host data |
| `.CLR_UEF` / `.didat` / `Section` | `1,536` | `0.00` | `279` | — | Unhandled exception filter & delay-load stubs |

---

## 3. Dependency, IL Reachability, Resource & Donor Audit

1. **Static Reachability Graph (`PublishTrimmed=false` waste):**
   - Out of `206` bundled entries in Baseline, **`108` framework DLLs** (`~24.39 MiB` uncompressed) had **zero static assembly references** from `AntigravityGeminiDns.dll` or its transitive static runtime closure (e.g., `Microsoft.VisualBasic.Core.dll`, `System.Data.Common.dll`, `System.Private.DataContractSerialization.dll`, `System.DirectoryServices.dll`, `System.Net.HttpListener.dll`, `System.Net.Mail.dll`, `System.Net.Quic.dll`, `System.Threading.Tasks.Dataflow.dll`, `System.Linq.AsyncEnumerable.dll`).
   - Pruning only those `108` unreferenced DLLs without ILLink (`M2_PrunedUntrim`) leaves `98` files and reduces EXE size to **`40,438,838 B` (`38.57 MiB`)**, because the remaining `~30 MiB` compressed bloat sits *inside* huge dual-purpose assemblies (`System.Private.CoreLib.dll` `6.58 MB`, `System.Windows.Forms.dll` `4.80 MB`, `System.Private.Xml.dll` `3.43 MB`, `System.Windows.Forms.Design.dll` `1.87 MB`, `System.Linq.Expressions.dll` `1.21 MB`).
2. **Code-Level Dependency Bloat Found in `src/app/`:**
   - `ConflictResolver.cs` used C# `dynamic` (`Activator.CreateInstance` on `HNetCfg.FwPolicy2`), forcing **`Microsoft.CSharp.dll` (`475,649 B` stored)** and **`System.Linq.Expressions.dll` (`1,212,380 B` stored)** into every build and generating **`24` ILLink warnings (`IL2026`/`IL2072`)**.
   - `ElevatedStartup.cs` used `System.Xml.Linq` (`XDocument`/`XElement`) solely to format/validate Task Scheduler XML, pulling `System.Private.Xml.Linq.dll` (`184,111 B` stored) + `System.Xml.Linq.dll`.
   - `MainForm.Settings.cs` invoked `CompactDialog.BuildDialogChrome()` via `BindingFlags.NonPublic` reflection instead of a `protected internal` direct call.
   - Zero third-party NuGet dependencies exist (`Newtonsoft.Json` absent; standard `System.Text.Json` only).
3. **Resource, Icon & Asset Audit (`src/app/`):**
   - **7 embedded managed resources inside `AntigravityGeminiDns.dll`** (`234,124 B` raw / **`67,759 B` deflate-9**):
     - `Engine.ps1`: `161,688 B` raw (`42,854 B` deflated)
     - `profiles.json` (22 DNS profiles + metadata): `51,192 B` raw (`7,511 B` deflated)
     - `Integration.ps1`: `5,202 B` raw (`2,152 B` deflated)
     - `EmergencyRestore.ps1`: `1,783 B` raw (`983 B` deflated)
     - `Service.Antigravity.png`: `3,337 B` (clean PNG chunks: `IHDR`, `sRGB`, `gAMA`, `pHYs`, `IDAT`, `IEND` — zero text/EXIF bloat)
     - `Service.AntigravityIDE.png`: `5,542 B` (clean PNG chunks)
     - `Service.Gemini.png`: `5,380 B` (clean PNG chunks)
   - **Win32 App Icon (`app.ico`):** `56,574 B` raw (`26,578 B` deflated), 8 required resolution frames (`16x16`..`64x64` 32bpp DIB/BMP + `256x256` PNG). Combined deflate-9 size of **all** AGDNS assets, scripts, JSON profiles, and icon frames is only **`94,337 B` (`92.1 KiB`)**.
   - **HostModel Compression Efficiency:** Re-compressing all compressed entries of `E_full_feat` (`5,692,366 B` stored) with maximum Python `zlib` level 9 yields `5,672,510 B` — a total theoretical delta of only **`-19,856 B` (`19.4 KiB`)**. Custom external recompression or packers would break PE/HostModel assumptions for `< 20 KiB`.
4. **MIT / External Donor & Debug/Test Exclusion Audit:**
   - `donors/` directories are excluded from `.csproj`, `Write-SourceManifest.ps1`, `package-source.ps1`, and shipped binaries (verified by UTF-8/UTF-16LE scan of `AntigravityGeminiDns.dll` and `.exe`). Zero third-party code or assets were copied from `donors/` (`docs/ATTRIBUTION.md` and `docs/licenses/` remain intact in both portable and source packages).
   - Debug symbols: `DebugType=none`, `DebugSymbols=false`, `RSDS` CodeView records = **`0` across all managed assemblies in the bundle** (only the standard `112 B` PE debug directory inside Microsoft's prebuilt `singlefilehost.exe`).
   - Test stand & broker (`OfflineTests*`, `UiSurfaceCheck*`, `Broker*`): completely excluded from Release EXE (`TEST_STAND_NOT_IN_RELEASE` / `BROKER_NOT_IN_RELEASE`, exit code `3`).
   - **Primary Root Cause Diagnosed:** The `~50 MB` (`47.82 MiB`) baseline size is **not** application bloat or large graphics — **`98.4%`** came from bundling `singlefilehost.exe` (`9.58 MiB`) plus `200` completely untrimmed `.NET 10` & Windows Forms framework assemblies (`38.24 MiB` compressed / `95.3 MiB` uncompressed), previously retained because HF-002 only tested `TrimMode=partial` (`E6`, `893 ms` slowdown) without selective R2R or COM/XML cleanup.
